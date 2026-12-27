/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <archive.h>
#include <archive_entry.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "archive_backup.h"
#include "ps5_pkg.h"
#include "utils.h"

#define ARCHIVE_IO_SIZE (1024u * 1024u)
#define ARCHIVE_ROOT_MAX 2

typedef struct {
    char name[160];
    char path[768];
    int optional;
} archive_root_t;

typedef struct {
    struct archive *writer;
    void *buffer;
    archive_root_t roots[ARCHIVE_ROOT_MAX];
    size_t root_count;
    int active;
    int defer_executables;
    int defer_all;
    int collect_gp5;
    gp5_files_t gp5;
    int failed;
    char failure[192];
    char stage[768];
    char partial[1040];
    char final[1024];
} archive_context_t;

static archive_context_t g_archive;

static void set_error(char *err, size_t err_size, const char *fmt, ...)
{
    if (!err || !err_size) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static const char *archive_error(struct archive *archive)
{
    const char *message = archive_error_string(archive);
    return message ? message : "unknown archive error";
}

static int fail_archive(const char *fmt, ...)
{
    if (!g_archive.failed) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(g_archive.failure, sizeof(g_archive.failure), fmt, ap);
        va_end(ap);
        g_archive.failed = 1;
    }
    return -1;
}

static int safe_component(const char *name)
{
    if (!name || !*name || !strcmp(name, ".") || !strcmp(name, "..")) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) return 0;
    }
    return 1;
}

int archive_backup_target_supported(const char *path,
                                    char *err, size_t err_size)
{
    struct statfs fs;
    if (path && statfs(path, &fs) == 0 &&
        !strcmp(fs.f_fstypename, "msdosfs")) {
        set_error(err, err_size,
                  "ZIP64 backups require exFAT, NTFS or UFS (FAT32 has a 4 GB file limit)");
        return -1;
    }
    return 0;
}

static char *join_path(const char *left, const char *right)
{
    size_t a = strlen(left), b = strlen(right);
    int slash = a && left[a - 1] != '/';
    if (a > SIZE_MAX - b - (size_t)slash - 1) return NULL;
    char *path = malloc(a + b + (size_t)slash + 1);
    if (!path) return NULL;
    memcpy(path, left, a);
    if (slash) path[a++] = '/';
    memcpy(path + a, right, b + 1);
    return path;
}

static int remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlink(path);

    DIR *dir = opendir(path);
    if (!dir) return -1;
    int rc = 0;
    struct dirent *entry;
    while (!rc && (entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char *child = join_path(path, entry->d_name);
        if (!child) rc = -1;
        else { rc = remove_tree(child); free(child); }
    }
    closedir(dir);
    return rc ? rc : rmdir(path);
}

static int plan_roots(const app_entry_t *app,
                      int ps4_split_mode,
                      archive_root_t *roots, size_t *root_count,
                      char *base_name, size_t base_name_size,
                      char *err, size_t err_size)
{
    *root_count = 0;
    if (!app) { set_error(err, err_size, "missing application metadata"); return -1; }

    if (!app->is_ps4) {
        const char *name = app->dir;
        if (app->is_dlc && safe_component(app->content_id)) name = app->content_id;
        if (!safe_component(name)) {
            set_error(err, err_size, "unsafe PS5 output folder"); return -1;
        }
        snprintf(roots[0].name, sizeof(roots[0].name), "%s", name);
        snprintf(roots[1].name, sizeof(roots[1].name), "%s%s", name, PS5_PKG_METADATA_SUFFIX);
        roots[1].optional = 1;
        snprintf(base_name, base_name_size, "%s", name);
        *root_count = 2;
        return 0;
    }

    if (!safe_component(app->title_id)) {
        set_error(err, err_size, "unsafe PS4 output folder"); return -1;
    }
    snprintf(base_name, base_name_size, "%s", app->title_id);
    if (ps4_split_mode < 0 || ps4_split_mode > 3) {
        set_error(err, err_size, "invalid PS4 split mode"); return -1;
    }
    if (ps4_split_mode == 0) {
        snprintf(roots[0].name, sizeof(roots[0].name), "%s", app->title_id);
        *root_count = 1;
        return 0;
    }
    if (ps4_split_mode & 1)
        snprintf(roots[(*root_count)++].name, sizeof(roots[0].name),
                 "%s-app0", app->title_id);
    if (ps4_split_mode == 2 && !app->patch_dir[0]) {
        set_error(err, err_size, "the PS4 application has no mounted patch");
        return -1;
    }
    if ((ps4_split_mode & 2) && app->patch_dir[0])
        snprintf(roots[(*root_count)++].name, sizeof(roots[0].name),
                 "%s-patch0", app->title_id);
    return 0;
}

static const char *stage_relative(const char *path)
{
    size_t len = strlen(g_archive.stage);
    if (!g_archive.active || strncmp(path, g_archive.stage, len) ||
        path[len] != '/' || !path[len + 1]) return NULL;
    return path + len + 1;
}

static int executable_path(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *dot = strrchr(slash ? slash + 1 : path, '.');
    return dot && (!strcasecmp(dot, ".elf") || !strcasecmp(dot, ".self") ||
                   !strcasecmp(dot, ".prx") || !strcasecmp(dot, ".sprx") ||
                   !strcasecmp(dot, ".bin"));
}

static int self_at(int fd, uint64_t offset)
{
    unsigned char magic[4];
    if (offset > INT64_MAX || pread(fd, magic, sizeof(magic), (off_t)offset) != sizeof(magic))
        return 0;
    return !memcmp(magic, "\x54\x14\xf5\xee", 4) ||
           !memcmp(magic, "\x4f\x15\x3d\x1d", 4);
}

static int should_stage(const char *relative)
{
    if (g_archive.defer_all) return 1;
    const char *inside = strchr(relative, '/');
    if (!inside || !inside[1]) return 1;
    inside++;
    /* Keep layout inputs readable through project generation, just like sce_sys. */
    if (g_archive.collect_gp5 && (!strcmp(inside, "naps_pkg_layout.dat") ||
                                 !strcmp(inside, "pfs_image.dat"))) return 1;
    if (!strncmp(inside, "sce_sys/", 8) || !strcmp(inside, "sce_sys")) return 1;
    return g_archive.defer_executables && executable_path(inside);
}

static int ensure_parent(const char *path)
{
    char *copy = strdup(path);
    if (!copy) return -1;
    char *slash = strrchr(copy, '/');
    if (slash) { *slash = '\0'; mkdirs(copy); }
    free(copy);
    return 0;
}

static int write_archive_data(int fd, uint64_t size)
{
    if (size == 0) return 0;
    if (!g_archive.buffer) g_archive.buffer = malloc(ARCHIVE_IO_SIZE);
    if (!g_archive.buffer) return -1;
    void *buffer = g_archive.buffer;
    uint64_t remaining = size;
    while (remaining) {
        if (abort_requested()) return -1;
        size_t want = remaining < ARCHIVE_IO_SIZE ? (size_t)remaining : ARCHIVE_IO_SIZE;
        ssize_t got;
        do { got = read(fd, buffer, want); } while (got < 0 && errno == EINTR);
        if (got <= 0) return -1;
        size_t offset = 0;
        while (offset < (size_t)got) {
            la_ssize_t written = archive_write_data(
                g_archive.writer, (const char *)buffer + offset,
                (size_t)got - offset);
            if (written <= 0) return -1;
            offset += (size_t)written;
        }
        copy_progress_add((uint64_t)got);
        remaining -= (uint64_t)got;
    }
    return 0;
}

static int add_fd_entry(int fd, uint64_t size, mode_t mode, time_t mtime,
                        const char *entry_path)
{
    if (size > INT64_MAX || strchr(entry_path, '\\')) return -1;
    struct archive_entry *entry = archive_entry_new();
    if (!entry) return -1;
    archive_entry_set_pathname(entry, entry_path);
    archive_entry_set_filetype(entry, AE_IFREG);
    archive_entry_set_perm(entry, mode & 07777);
    archive_entry_set_size(entry, (la_int64_t)size);
    archive_entry_set_mtime(entry, mtime, 0);
    copy_progress_set_file(entry_path);

    int rc = archive_write_header(g_archive.writer, entry) < ARCHIVE_WARN ? -1 : 0;
    if (!rc && write_archive_data(fd, size) != 0) rc = -1;
    if (!rc && archive_write_finish_entry(g_archive.writer) < ARCHIVE_WARN) rc = -1;
    if (!rc && g_archive.collect_gp5) {
        size_t n = strlen(g_archive.roots[0].name);
        if (!strncmp(entry_path, g_archive.roots[0].name, n) && entry_path[n] == '/')
            gp5_record(&g_archive.gp5, entry_path + n + 1, size);
    }
    archive_entry_free(entry);
    return rc;
}

static int copy_range_to_stage(int src_fd, uint64_t offset,
                               const char *dst, uint64_t size, mode_t mode)
{
    if (src_fd < 0 || offset > INT64_MAX || size > (uint64_t)INT64_MAX - offset ||
        ensure_parent(dst) != 0) {
        if (src_fd >= 0) close(src_fd);
        return -1;
    }
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode | 0600);
    if (out < 0) { close(src_fd); return -1; }
    if (size && !g_archive.buffer) g_archive.buffer = malloc(ARCHIVE_IO_SIZE);
    if (size && !g_archive.buffer) { close(out); close(src_fd); return -1; }
    void *buffer = g_archive.buffer;

    int rc = 0;
    uint64_t copied = 0;
    while (copied < size) {
        if (abort_requested()) { rc = -1; break; }
        size_t want = size - copied < ARCHIVE_IO_SIZE
                    ? (size_t)(size - copied) : ARCHIVE_IO_SIZE;
        size_t got = 0;
        while (got < want) {
            ssize_t n = pread(src_fd, (char *)buffer + got, want - got,
                              (off_t)(offset + copied + got));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { rc = -1; break; }
            got += (size_t)n;
        }
        if (rc) break;
        size_t done = 0;
        while (done < want) {
            ssize_t wrote = write(out, (const char *)buffer + done, want - done);
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) { rc = -1; break; }
            done += (size_t)wrote;
        }
        if (rc) break;
        copied += want;
        copy_progress_add(want);
    }
    if (close(out) != 0) rc = -1;
    close(src_fd);
    if (rc != 0) unlink(dst);
    return rc;
}

static int add_disk_entry(const char *disk_path, const char *entry_path,
                          char *err, size_t err_size)
{
    if (abort_requested()) return -1;
    if (strchr(entry_path, '\\')) {
        set_error(err, err_size, "invalid ZIP entry name: %.120s", entry_path);
        return -1;
    }
    struct stat st;
    if (lstat(disk_path, &st) != 0) {
        set_error(err, err_size, "cannot inspect %.120s: %s",
                  disk_path, strerror(errno)); return -1;
    }

    struct archive_entry *entry = archive_entry_new();
    if (!entry) return -1;
    archive_entry_copy_stat(entry, &st);
    archive_entry_set_pathname(entry, entry_path);
    char *link_target = NULL;
    if (S_ISLNK(st.st_mode)) {
        if (st.st_size > 0 && (uint64_t)st.st_size > SIZE_MAX - 2) {
            archive_entry_free(entry);
            return -1;
        }
        size_t cap = st.st_size > 0 ? (size_t)st.st_size + 2 : 4096;
        link_target = malloc(cap);
        if (!link_target) { archive_entry_free(entry); return -1; }
        ssize_t len = readlink(disk_path, link_target, cap - 1);
        if (len < 0 || (size_t)len >= cap - 1) {
            free(link_target); archive_entry_free(entry); return -1;
        }
        link_target[len] = '\0';
        archive_entry_set_symlink(entry, link_target);
        archive_entry_set_size(entry, 0);
    }
    copy_progress_set_file(entry_path);
    int rc = archive_write_header(g_archive.writer, entry) < ARCHIVE_WARN ? -1 : 0;
    if (rc) {
        set_error(err, err_size, "cannot add %.120s: %s",
                  entry_path, archive_error(g_archive.writer));
    } else if (S_ISREG(st.st_mode) && st.st_size > 0) {
        int fd = open(disk_path, O_RDONLY);
        if (fd < 0 || write_archive_data(fd, (uint64_t)st.st_size) != 0) {
            set_error(err, err_size, "cannot archive %.120s", disk_path);
            rc = -1;
        }
        if (fd >= 0) close(fd);
    }
    if (!rc && archive_write_finish_entry(g_archive.writer) < ARCHIVE_WARN) rc = -1;
    free(link_target);
    archive_entry_free(entry);
    if (rc || !S_ISDIR(st.st_mode)) return rc;

    DIR *dir = opendir(disk_path);
    if (!dir) {
        set_error(err, err_size, "cannot open ZIP staging directory %.120s", disk_path);
        return -1;
    }
    while (!rc) {
        errno = 0;
        struct dirent *child = readdir(dir);
        if (!child) {
            if (errno) {
                set_error(err, err_size, "cannot read ZIP staging directory %.120s", disk_path);
                rc = -1;
            }
            break;
        }
        if (!strcmp(child->d_name, ".") || !strcmp(child->d_name, "..")) continue;
        char *child_disk = join_path(disk_path, child->d_name);
        char *child_entry = join_path(entry_path, child->d_name);
        if (!child_disk || !child_entry) rc = -1;
        else rc = add_disk_entry(child_disk, child_entry, err, err_size);
        free(child_disk);
        free(child_entry);
    }
    if (closedir(dir) != 0 && rc == 0) {
        set_error(err, err_size, "cannot close ZIP staging directory %.120s", disk_path);
        rc = -1;
    }
    return rc;
}

static uint64_t tree_size(const char *path)
{
    if (abort_requested()) return 0;
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISREG(st.st_mode)) return st.st_size > 0 ? (uint64_t)st.st_size : 0;
    if (!S_ISDIR(st.st_mode)) return 0;
    DIR *dir = opendir(path);
    if (!dir) return 0;
    uint64_t total = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char *child = join_path(path, entry->d_name);
        if (child) {
            uint64_t child_size = tree_size(child);
            total = UINT64_MAX - total < child_size ? UINT64_MAX : total + child_size;
            free(child);
        }
    }
    closedir(dir);
    return total;
}

int archive_backup_begin(const app_entry_t *app, const char *dest,
                         int ps4_split_mode, int defer_executables,
                         char *archive_path, size_t archive_path_size,
                         char *err, size_t err_size)
{
    if (g_archive.active) { set_error(err, err_size, "an archive is already open"); return -1; }
    if (!dest || !*dest ||
        archive_backup_target_supported(dest, err, err_size) != 0) return -1;

    memset(&g_archive, 0, sizeof(g_archive));
    char base[160];
    if (plan_roots(app, ps4_split_mode,
                   g_archive.roots, &g_archive.root_count,
                   base, sizeof(base), err, err_size) != 0) return -1;
    g_archive.collect_gp5 = !app->is_ps4;
    if (snprintf(g_archive.stage, sizeof(g_archive.stage),
                 "%s/.ps5-app-dumper-stage-XXXXXX", dest) >= (int)sizeof(g_archive.stage) ||
        snprintf(g_archive.final, sizeof(g_archive.final), "%s/%s.zip", dest, base) >=
            (int)sizeof(g_archive.final)) {
        set_error(err, err_size, "ZIP destination path is too long");
        return -1;
    }

    if (!mkdtemp(g_archive.stage)) {
        set_error(err, err_size, "cannot create ZIP staging directory: %s", strerror(errno));
        return -1;
    }
    snprintf(g_archive.partial, sizeof(g_archive.partial), "%s/backup.zip.partial", g_archive.stage);
    for (size_t i = 0; i < g_archive.root_count; i++) {
        if (snprintf(g_archive.roots[i].path, sizeof(g_archive.roots[i].path),
                     "%s/%s", g_archive.stage, g_archive.roots[i].name) >=
            (int)sizeof(g_archive.roots[i].path)) {
            set_error(err, err_size, "ZIP staging path is too long");
            (void)remove_tree(g_archive.stage);
            return -1;
        }
    }

    g_archive.writer = archive_write_new();
    if (!g_archive.writer ||
        archive_write_set_format_zip(g_archive.writer) != ARCHIVE_OK ||
        archive_write_set_format_option(g_archive.writer, "zip", "zip64", "1") < ARCHIVE_WARN ||
        archive_write_set_format_option(g_archive.writer, "zip", "compression", "deflate") < ARCHIVE_WARN ||
        archive_write_set_format_option(g_archive.writer, "zip", "compression-level", "1") < ARCHIVE_WARN ||
        archive_write_open_filename(g_archive.writer, g_archive.partial) != ARCHIVE_OK) {
        set_error(err, err_size, "cannot initialize ZIP64 writer: %s",
                  g_archive.writer ? archive_error(g_archive.writer) : "out of memory");
        if (g_archive.writer) archive_write_free(g_archive.writer);
        g_archive.writer = NULL;
        (void)unlink(g_archive.partial);
        (void)remove_tree(g_archive.stage);
        return -1;
    }
    g_archive.defer_executables = defer_executables;
    g_archive.defer_all = app->is_ps4 && ps4_split_mode == 0 && app->patch_dir[0];
    g_archive.active = 1;
    if (archive_path && archive_path_size)
        snprintf(archive_path, archive_path_size, "%s", g_archive.final);
    write_log(g_log_path, "Streaming ZIP64 backup opened: %s", g_archive.partial);
    return 0;
}

int archive_backup_active(void) { return g_archive.active; }

int archive_backup_failed(void) { return g_archive.active && g_archive.failed; }

gp5_files_t *archive_backup_gp5_files(void)
{
    return g_archive.active && g_archive.collect_gp5 ? &g_archive.gp5 : NULL;
}

const char *archive_backup_work_dest(void)
{
    return g_archive.active ? g_archive.stage : NULL;
}

int archive_backup_route_file(const char *src, const char *staged_dst)
{
    const char *relative = staged_dst ? stage_relative(staged_dst) : NULL;
    if (!relative) return ARCHIVE_BACKUP_NOT_ACTIVE;
    struct stat st;
    int fd = open(src, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return fail_archive("cannot open %.120s", src);
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return fail_archive("cannot inspect %.120s", src);
    }
    int rc;
    if (should_stage(relative) || (g_archive.defer_executables && self_at(fd, 0)))
        rc = copy_range_to_stage(fd, 0, staged_dst,
                                 (uint64_t)st.st_size, st.st_mode);
    else {
        rc = add_fd_entry(fd, (uint64_t)st.st_size, st.st_mode,
                          st.st_mtime, relative);
        close(fd);
    }
    return rc ? fail_archive("cannot write %.120s to ZIP backup", relative) : 0;
}

int archive_backup_route_range(int src_fd, uint64_t offset,
                               const char *staged_dst, uint64_t size,
                               mode_t mode)
{
    const char *relative = staged_dst ? stage_relative(staged_dst) : NULL;
    if (!relative) return ARCHIVE_BACKUP_NOT_ACTIVE;
    if (offset > INT64_MAX || size > (uint64_t)INT64_MAX - offset)
        return fail_archive("invalid source range for %.120s", relative);
    copy_progress_set_file(relative);
    if (should_stage(relative) || (g_archive.defer_executables && self_at(src_fd, offset))) {
        int duplicate = dup(src_fd);
        int rc = duplicate < 0 ? -1
               : copy_range_to_stage(duplicate, offset, staged_dst, size, mode);
        return rc ? fail_archive("cannot stage %.120s", relative) : 0;
    }
    if (lseek(src_fd, (off_t)offset, SEEK_SET) < 0)
        return fail_archive("cannot seek source for %.120s", relative);
    return add_fd_entry(src_fd, size, mode, time(NULL), relative) == 0 ? 0
         : fail_archive("cannot write %.120s to ZIP backup", relative);
}

int archive_backup_finish(char *err, size_t err_size)
{
    gp5_clear(&g_archive.gp5);
    if (!g_archive.active || !g_archive.writer) {
        set_error(err, err_size, "no ZIP64 backup is active"); return -1;
    }
    if (g_archive.failed) {
        set_error(err, err_size, "%s",
                  g_archive.failure[0] ? g_archive.failure : "ZIP streaming failed");
        archive_backup_cancel();
        return -1;
    }
    for (size_t i = 0; i < g_archive.root_count; i++)
        copy_progress_add_total(tree_size(g_archive.roots[i].path));

    int rc = 0;
    for (size_t i = 0; i < g_archive.root_count && !rc; i++) {
        const archive_root_t *root = &g_archive.roots[i];
        struct stat st;
        int stat_rc = lstat(root->path, &st);
        if (stat_rc != 0 && errno == ENOENT && root->optional) continue;
        if (stat_rc != 0 || !S_ISDIR(st.st_mode)) {
            set_error(err, err_size, "invalid ZIP staging root: %.120s", root->name);
            rc = -1;
        } else {
            rc = add_disk_entry(root->path, root->name, err, err_size);
        }
    }
    if (!rc && archive_write_close(g_archive.writer) != ARCHIVE_OK) {
        set_error(err, err_size, "cannot finalize ZIP64 archive: %s",
                  archive_error(g_archive.writer));
        rc = -1;
    }
    archive_write_free(g_archive.writer);
    g_archive.writer = NULL;
    free(g_archive.buffer);
    g_archive.buffer = NULL;
    if (rc || abort_requested()) {
        (void)unlink(g_archive.partial);
        (void)remove_tree(g_archive.stage);
        g_archive.active = 0;
        return -1;
    }
    if (rename(g_archive.partial, g_archive.final) != 0) {
        set_error(err, err_size, "cannot publish ZIP64 archive: %s", strerror(errno));
        (void)unlink(g_archive.partial);
        (void)remove_tree(g_archive.stage);
        g_archive.active = 0;
        return -1;
    }
    if (remove_tree(g_archive.stage) != 0)
        write_log(g_log_path, "Warning: could not remove ZIP staging directory %s",
                  g_archive.stage);
    copy_progress_set_file(g_archive.final);
    g_archive.active = 0;
    return 0;
}

void archive_backup_cancel(void)
{
    gp5_clear(&g_archive.gp5);
    if (g_archive.writer) {
        (void)archive_write_close(g_archive.writer);
        archive_write_free(g_archive.writer);
    }
    g_archive.writer = NULL;
    free(g_archive.buffer);
    if (g_archive.partial[0]) (void)unlink(g_archive.partial);
    if (g_archive.stage[0]) (void)remove_tree(g_archive.stage);
    memset(&g_archive, 0, sizeof(g_archive));
}
