/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gp5_internal.h"
#include "utils.h"

static int skip_file(const char *path)
{
    static const char *const omit[] = {
        "naps_pkg_layout.dat", "pfs_image.dat", "sce_sys/keystone",
        "sce_sys/license.dat", "sce_sys/license.info", "sce_sys/pfs-version.dat",
        "sce_sys/imagedigs.dat", "sce_sys/param.sfo", "sce_sys/pfs-region-hints.json"
    };
    for (size_t i = 0; i < sizeof(omit) / sizeof(*omit); ++i)
        if (!strcasecmp(path, omit[i])) return 1;
    const char *ext = strrchr(path, '.');
    return !strncasecmp(path, "sce_sc/", 7) || !strncasecmp(path, "sce_suppl/", 10) ||
           (ext && (!strcasecmp(ext, ".gp5") || !strcasecmp(ext, ".auth_info")));
}

void gp5_record(gp5_files_t *files, const char *relative, uint64_t size)
{
    if (files->error || skip_file(relative)) return;
    if (files->count == files->capacity) {
        size_t cap = files->capacity ? files->capacity * 2 : 128;
        if (cap > SIZE_MAX / sizeof(*files->items)) { files->error = EOVERFLOW; return; }
        void *items = realloc(files->items, cap * sizeof(*files->items));
        if (!items) { files->error = ENOMEM; return; }
        files->items = items;
        files->capacity = cap;
    }
    char *name = strdup(relative);
    if (!name) { files->error = ENOMEM; return; }
    files->items[files->count++] = (struct gp5_file){
        .path = name, .size = size, .afid = UINT32_MAX
    };
}

void gp5_reset_layout(gp5_files_t *files)
{
    for (size_t i = 0; i < files->count; ++i) {
        struct gp5_file *file = &files->items[i];
        file->afid = UINT32_MAX;
        file->compressed = 0;
        while (file->hints) {
            struct gp5_hint *next = file->hints->next;
            free(file->hints);
            file->hints = next;
        }
    }
}

void gp5_clear(gp5_files_t *files)
{
    gp5_reset_layout(files);
    for (size_t i = 0; i < files->count; ++i) free(files->items[i].path);
    free(files->items);
    *files = (gp5_files_t){0};
}

int gp5_compare_paths(const void *a, const void *b)
{
    return strcmp(((const struct gp5_file *)a)->path, ((const struct gp5_file *)b)->path);
}

static int collect(gp5_files_t *files, const char *path, size_t prefix)
{
    DIR *dir = opendir(path);
    if (!dir) return -1;
    int rc = 0;
    while (!rc) {
        if (abort_requested()) { errno = ECANCELED; rc = -1; break; }
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { if (errno) rc = -1; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char *child;
        if (asprintf(&child, "%s/%s", path, entry->d_name) < 0) { rc = -1; break; }
        struct stat st;
        rc = lstat(child, &st);
        if (!rc && S_ISDIR(st.st_mode)) rc = collect(files, child, prefix);
        else if (!rc && S_ISREG(st.st_mode)) {
            gp5_record(files, child + prefix, st.st_size);
            if (files->error) { errno = files->error; rc = -1; }
        }
        free(child);
    }
    int saved = errno;
    closedir(dir);
    errno = saved;
    return rc;
}

int gp5_attribute(FILE *out, const char *value, int windows)
{
    for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
        switch (*p) {
        case '&': fputs("&amp;", out); break;
        case '<': fputs("&lt;", out); break;
        case '>': fputs("&gt;", out); break;
        case '"': fputs("&quot;", out); break;
        case '\t': fputs("&#9;", out); break;
        case '\n': fputs("&#10;", out); break;
        case '\r': fputs("&#13;", out); break;
        case '/': fputc(windows ? '\\' : '/', out); break;
        default:
            if (*p < 32 || (windows && *p == '\\')) { errno = EINVAL; return -1; }
            fputc(*p, out);
        }
    }
    return ferror(out) ? -1 : 0;
}

static int write_project(FILE *out, const char *base, const char *folder, int dlc,
                         gp5_files_t *files, const char *logpath)
{
    fprintf(out, "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n"
                 "<psproject fmt=\"gp5\" version=\"1000\">\n"
                 "  <volume>\n    <volume_type>%s</volume_type>\n"
                 "    <package passcode=\"00000000000000000000000000000000\"/>\n",
                 dlc ? "prospero_ac" : "prospero_app");
    int playgo = dlc ? 0 : gp5_write_playgo(out, folder, files, logpath);
    if (playgo < 0) return -1;
    size_t written = 0;
    fputs("  </volume>\n  <files>\n", out);
    for (size_t i = 0; i < files->count; ++i) {
        if (abort_requested()) { errno = ECANCELED; return -1; }
        const struct gp5_file *file = &files->items[i];
        if (playgo && gp5_playgo_input(file->path)) continue;
        ++written;
        fputs("    <file dst_path=\"", out);
        if (gp5_attribute(out, file->path, 0)) return -1;
        fputs("\" src_path=\"..\\", out);
        if (gp5_attribute(out, base, 1)) return -1;
        fputc('\\', out);
        if (gp5_attribute(out, file->path, 1)) return -1;
        fputc('"', out);
        if (playgo) fprintf(out, " chunk=\"%u\"", (unsigned)file->chunk);
        if (file->compressed || file->hints) fputs(" pfs_compression=\"enable\"", out);
        if (!file->hints) { fputs("/>\n", out); continue; }
        fputs(">\n      <cmp_hints>\n", out);
        for (const struct gp5_hint *h = file->hints; h; h = h->next)
            fprintf(out, "        <hint offset=\"%" PRIu64 "\" length=\"%" PRIu64
                         "\" shuffle=\"SCE_PFS_SHUFFLE_PATTERN_%s\"/>\n",
                    h->offset, h->length, h->pattern);
        fputs("      </cmp_hints>\n    </file>\n", out);
    }
    fputs("  </files>\n</psproject>\n", out);
    if (ferror(out)) return -1;
    write_log(logpath, "GP5: %zu project files", written);
    return 0;
}

int gp5_export(const char *folder, const char *metadata, int is_dlc,
               gp5_files_t *streamed, const char *pfs_image_path,
               int skip_layout, const char *logpath)
{
    gp5_files_t files = {0};
    if (streamed) { files = *streamed; *streamed = (gp5_files_t){0}; }
    const char *base = strrchr(folder, '/');
    base = base ? base + 1 : folder;
    char *dest = NULL, *temp = NULL;
    int rc = -1;
    if (files.error) { errno = files.error; goto done; }
    if (collect(&files, folder, strlen(folder) + 1)) goto done;
    if (!files.count) { errno = ENOENT; goto done; }
    qsort(files.items, files.count, sizeof(*files.items), gp5_compare_paths);
    for (size_t i = 1; i < files.count; ++i) {
        if (!gp5_compare_paths(&files.items[i - 1], &files.items[i])) { errno = EEXIST; goto done; }
    }
    if (skip_layout)
        write_log(logpath, "GP5: NAPS/PFS layout deferred to avoid blocking mounted PFS reads");
    else if (gp5_apply_layout(&files, metadata, folder, pfs_image_path, logpath)) {
        if (abort_requested()) { errno = ECANCELED; goto done; }
        write_log(logpath, "GP5: layout unavailable (%s); using path order without hints", strerror(errno));
        gp5_reset_layout(&files);
        qsort(files.items, files.count, sizeof(*files.items), gp5_compare_paths);
    }
    if (asprintf(&dest, "%s/%s.gp5", metadata, base) < 0 ||
        asprintf(&temp, "%s.XXXXXX", dest) < 0) goto done;
    int fd = mkstemp(temp);
    if (fd < 0) goto done;
    FILE *out = fdopen(fd, "w");
    if (out) {
        rc = write_project(out, base, folder, is_dlc, &files, logpath);
        if (fclose(out)) rc = -1;
    } else close(fd);
    if (!rc) rc = rename(temp, dest);
    if (rc) unlink(temp);
    else write_log(logpath, "GP5: wrote %s", dest);
done:
    {
        int saved = errno;
        free(dest);
        free(temp);
        gp5_clear(&files);
        errno = saved;
    }
    return rc;
}
