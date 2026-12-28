/* Copyright (C) 2025 EchoStretch

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include "app_scan.h"
#include "app_mount.h"
#include "utils.h"

/* Mount points that may hold a dump, probed in this order. */
static const char *g_candidate_mounts[] = {
    "/mnt/usb0", "/mnt/usb1", "/mnt/usb2", "/mnt/usb3",
    "/mnt/usb4", "/mnt/usb5", "/mnt/usb6", "/mnt/usb7",
    "/mnt/ext0", "/mnt/ext1",
    NULL
};


/* ------------------------------------------------------------------ */
/*  param.sfo (PS4 titles)                                             */
/* ------------------------------------------------------------------ */

#define SFO_MAGIC 0x46535000u  /* "\0PSF" little endian */

struct sfo_header {
    uint32_t magic;
    uint32_t version;
    uint32_t key_table_offset;
    uint32_t data_table_offset;
    uint32_t num_entries;
};

struct sfo_index {
    uint16_t key_offset;
    uint16_t param_fmt;
    uint32_t param_len;
    uint32_t param_max_len;
    uint32_t data_offset;
};

/* Reads a UTF-8 string value out of a param.sfo. Returns 0 on success. */
static int sfo_read_string(const char *path, const char *key,
                           char *out, size_t out_size)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    struct sfo_header hdr;
    int ret = -1;

    if (fread(&hdr, sizeof(hdr), 1, f) != 1) goto done;
    if (hdr.magic != SFO_MAGIC) goto done;
    if (hdr.num_entries == 0 || hdr.num_entries > 1024) goto done;

    for (uint32_t i = 0; i < hdr.num_entries; i++) {
        struct sfo_index idx;

        if (fseek(f, sizeof(hdr) + i * sizeof(idx), SEEK_SET) != 0) goto done;
        if (fread(&idx, sizeof(idx), 1, f) != 1) goto done;

        /* the key table holds NUL terminated names back to back */
        char name[64] = {0};
        if (fseek(f, hdr.key_table_offset + idx.key_offset, SEEK_SET) != 0) goto done;
        size_t got = fread(name, 1, sizeof(name) - 1, f);
        if (got == 0) continue;
        name[got] = '\0';

        if (strcmp(name, key) != 0) continue;
        if (idx.param_fmt != 0x0204) goto done;   /* not a UTF-8 string */

        size_t len = idx.param_len;
        if (len == 0) goto done;
        if (len > out_size - 1) len = out_size - 1;

        if (fseek(f, hdr.data_table_offset + idx.data_offset, SEEK_SET) != 0) goto done;
        if (fread(out, 1, len, f) != len) goto done;

        out[len] = '\0';
        ret = 0;
        break;
    }

done:
    fclose(f);
    return ret;
}

/* ------------------------------------------------------------------ */
/*  param.json (PS5 titles)                                            */
/* ------------------------------------------------------------------ */

/* Skip quoted values so key names inside strings cannot be mistaken for fields. */
static const char *json_string_value(const char *p, const char *key, int root_only)
{
    size_t key_len = strlen(key);
    size_t depth = 0;
    while (*p) {
        char ch = *p++;
        if (ch == '{' || ch == '[') depth++;
        if ((ch == '}' || ch == ']') && depth != 0) depth--;
        if (ch != '"') continue;

        const char *start = p;
        while (*p && *p != '"') p += *p == '\\' && p[1] ? 2 : 1;
        if (!*p) break;
        size_t len = (size_t)(p++ - start);
        if ((root_only && depth != 1) || len != key_len || memcmp(start, key, key_len) != 0)
            continue;

        const char *value = p + strspn(p, " \t\r\n");
        if (*value != ':') continue;
        value++;
        value += strspn(value, " \t\r\n");
        if (*value == '"') return value + 1;
    }
    return NULL;
}

static int json_read_string(const char *path, const char *key,
                            char *out, size_t out_size, int root_only)
{
    if (!out || out_size < 2) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size >= SIZE_MAX) {
        fclose(f);
        return -1;
    }

    char small[4096];
    size_t size = (size_t)st.st_size;
    char *buf = size < sizeof(small) ? small : malloc(size + 1);
    size_t n = buf ? fread(buf, 1, size, f) : 0;
    fclose(f);
    if (n != 0) buf[n] = '\0';
    const char *p = n == size ? json_string_value(buf, key, root_only) : NULL;
    if (!p) {
        if (buf != small) free(buf);
        return -1;
    }

    size_t i = 0;
    while (*p && *p != '"' && i < out_size - 1) {
        if (*p == '\\' && p[1]) p++;   /* keep escaped characters verbatim */
        out[i++] = *p++;
    }
    out[i] = '\0';
    int rc = i != 0 && *p != '\0' ? 0 : -1;
    if (buf != small) free(buf);
    return rc;
}

int app_read_content_id(const char *param_path, char *out, size_t out_size)
{
    return json_read_string(param_path, "contentId", out, out_size, 1);
}

static void normalize_ps5_version(char *version, size_t size)
{
    unsigned a, b, c;
    char tail;
    if (!version || !version[0] ||
        sscanf(version, "%u.%u.%u%c", &a, &b, &c, &tail) != 3 ||
        a > 999 || b > 999 || c > 999) return;

    char normalized[24];
    snprintf(normalized, sizeof(normalized), "%03u.%03u.%03u", a, b, c);
    snprintf(version, size, "%s", normalized);
}

static uint32_t parse_ps5_sdk_major(const char *raw)
{
    if (!raw || strlen(raw) < 4 || raw[0] != '0' ||
        (raw[1] != 'x' && raw[1] != 'X') ||
        raw[2] < '0' || raw[2] > '9' || raw[3] < '0' || raw[3] > '9') return 0;
    return (uint32_t)(raw[2] - '0') * 10u + (uint32_t)(raw[3] - '0');
}

static uint32_t read_ps5_sdk(char dirs[][256], int dir_count)
{
    for (int i = 0; i < dir_count; i++) {
        char path[320], raw[32];
        snprintf(path, sizeof(path), "%s/param.json", dirs[i]);
        if (json_read_string(path, "sdkVersion", raw, sizeof(raw), 0) == 0) {
            uint32_t sdk = parse_ps5_sdk_major(raw);
            if (sdk) return sdk;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Metadata lookup                                                    */
/* ------------------------------------------------------------------ */

/* sce_sys lives in the mount itself; appmeta copies are the fallback for
   titles whose sandbox does not expose the metadata. */
static void meta_dirs(const app_entry_t *app, char dirs[3][256])
{
    snprintf(dirs[0], 256, "%s/%s/sce_sys", SANDBOX_PATH, app->dir);
    snprintf(dirs[1], 256, "/system_data/priv/appmeta/%s", app->title_id);
    snprintf(dirs[2], 256, "/user/appmeta/%s", app->title_id);
}

/* Reads title and version out of the first directory that carries them. */
static void read_metadata(char dirs[][256], int dir_count, int is_ps4,
                          char *title, size_t title_size,
                          char *version, size_t version_size)
{
    for (int i = 0; i < dir_count; i++) {
        char path[320];

        if (is_ps4) {
            snprintf(path, sizeof(path), "%s/param.sfo", dirs[i]);
            if (!file_exists(path)) continue;

            if (!title[0])   sfo_read_string(path, "TITLE", title, title_size);
            if (!version[0]) sfo_read_string(path, "APP_VER", version, version_size);
        } else {
            snprintf(path, sizeof(path), "%s/param.json", dirs[i]);
            if (!file_exists(path)) continue;

            if (!title[0])   json_read_string(path, "titleName", title, title_size, 0);
            if (!version[0]) json_read_string(path, "contentVersion", version, version_size, 0);
        }

        if (title[0] && version[0]) break;
    }
}

/* The appmeta copies, which exist whether or not the title is running. */
static void appmeta_dirs(const char *title_id, char dirs[2][256])
{
    snprintf(dirs[0], 256, "/system_data/priv/appmeta/%s", title_id);
    snprintf(dirs[1], 256, "/user/appmeta/%s", title_id);
}

static void app_read_metadata(app_entry_t *app)
{
    char dirs[3][256];
    meta_dirs(app, dirs);

    read_metadata(dirs, 3, app->is_ps4,
                  app->title, sizeof(app->title),
                  app->version, sizeof(app->version));

    char icon[512];
    app->has_icon = (app_icon_path(app, icon, sizeof(icon)) == 0);
}

int app_icon_path(const app_entry_t *app, char *out, size_t out_size)
{
    if (!app || !out || out_size == 0) return -1;

    char dirs[3][256];
    meta_dirs(app, dirs);

    for (int i = 0; i < 3; i++) {
        snprintf(out, out_size, "%s/icon0.png", dirs[i]);
        if (file_exists(out)) return 0;
    }

    out[0] = '\0';
    return -1;
}

/* ------------------------------------------------------------------ */
/*  App discovery                                                      */
/* ------------------------------------------------------------------ */

/* Turns "PPSA01234-app0" into a filled entry. Returns 0 when the folder
   name describes an app mount. */
static int app_from_dirname(const char *name, app_entry_t *out)
{
    size_t len = strlen(name);
    if (len <= 5 || len >= sizeof(out->dir)) return -1;

    int is_ppsa = (strncmp(name, "PPSA", 4) == 0);
    int is_cusa = (strncmp(name, "CUSA", 4) == 0);
    if (!is_ppsa && !is_cusa) return -1;

    int is_app = len >= 5 && strcmp(name + len - 5, "-app0") == 0;
    int is_dlc = is_ppsa && len >= 9 && strcmp(name + len - 9, "-addcont0") == 0;
    if (!is_app && !is_dlc) return -1;

    memset(out, 0, sizeof(*out));
    out->install.percent = -1;
    strncpy(out->dir, name, sizeof(out->dir) - 1);
    out->is_ps4 = is_cusa;
    out->is_dlc = is_dlc;

    size_t id_len = is_dlc ? len - 9 : len - 5;
    if (id_len >= sizeof(out->title_id)) id_len = sizeof(out->title_id) - 1;
    memcpy(out->title_id, name, id_len);
    out->title_id[id_len] = '\0';

    app_mount_status_t mounted;
    if (app_mount_describe_dir(name, &mounted) == 0) {
        out->is_dlc = mounted.is_dlc;
        snprintf(out->title, sizeof(out->title), "%s", mounted.title);
        snprintf(out->content_id, sizeof(out->content_id), "%s",
                 mounted.content_id[0] ? mounted.content_id : mounted.dir_name);
        snprintf(out->pkg_path, sizeof(out->pkg_path), "%s", mounted.package_path);
    } else if (is_dlc) return -1;

    return 0;
}

/* PS4 titles keep their update data in a separate -patch0 mount. */
static int is_mounted_path(const char *path);

static void app_find_patch(app_entry_t *app)
{
    if (!app->is_ps4) return;

    char patch[128], path[320];
    snprintf(patch, sizeof(patch), "%s-patch0", app->title_id);
    snprintf(path, sizeof(path), "%s/%s", SANDBOX_PATH, patch);

    if (is_mounted_path(path))
        strncpy(app->patch_dir, patch, sizeof(app->patch_dir) - 1);
}

int app_scan(app_entry_t *out, int max)
{
    if (!out || max <= 0) return 0;

    DIR *d = opendir(SANDBOX_PATH);
    if (!d) return 0;

    int count = 0;
    struct dirent *dp;

    while ((dp = readdir(d)) && count < max) {
        if (dp->d_type != DT_DIR && dp->d_type != DT_UNKNOWN) continue;
        if (app_from_dirname(dp->d_name, &out[count]) != 0) continue;
        if (dp->d_type == DT_UNKNOWN) {
            struct stat st;
            if (fstatat(dirfd(d), dp->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
                continue;
        }

        app_find_patch(&out[count]);
        app_read_metadata(&out[count]);
        if (!out[count].is_dlc)
            title_install_progress(out[count].title_id, &out[count].install);
        count++;
    }

    closedir(d);
    return count;
}

int app_find(const char *dir, app_entry_t *out)
{
    if (!dir || !out) return -1;
    if (app_from_dirname(dir, out) != 0) return -1;

    char path[320];
    snprintf(path, sizeof(path), "%s/%s", SANDBOX_PATH, dir);
    if (!dir_exists(path)) return -1;

    app_find_patch(out);
    app_read_metadata(out);
    if (!out->is_dlc) title_install_progress(out->title_id, &out->install);
    return 0;
}

uint64_t app_size(const app_entry_t *app)
{
    if (!app) return 0;

    size_t total = 0;
    char path[320];

    snprintf(path, sizeof(path), "%s/%s", SANDBOX_PATH, app->dir);
    if (size_walker(path, &total, 0) != 0) return 0;

    if (app->patch_dir[0]) {
        snprintf(path, sizeof(path), "%s/%s", SANDBOX_PATH, app->patch_dir);
        if (size_walker(path, &total, 0) != 0) return 0;
    }

    return (uint64_t)total;
}

/* ------------------------------------------------------------------ */
/*  Storage targets                                                    */
/* ------------------------------------------------------------------ */

int target_scan(target_entry_t *out, int max)
{
    if (!out || max <= 0) return 0;

    int count = 0;

    for (int i = 0; g_candidate_mounts[i] && count < max; i++) {
        const char *mount = g_candidate_mounts[i];
        if (!dir_exists(mount)) continue;

        target_entry_t *t = &out[count];
        memset(t, 0, sizeof(*t));
        strncpy(t->mount, mount, sizeof(t->mount) - 1);

        struct statfs sf;
        if (statfs(mount, &sf) == 0) {
            /* Unused mount points exist as empty directories on the root
               file system, so they answer statfs with the root's own type
               and a couple of megabytes - not somewhere a dump can go. */
            if (strcmp(sf.f_fstypename, "exfatfs") != 0 &&
                strcmp(sf.f_fstypename, "msdosfs") != 0 &&
                strcmp(sf.f_fstypename, "ntfs")    != 0 &&
                strcmp(sf.f_fstypename, "ufs")     != 0 &&
                strcmp(sf.f_fstypename, "fusefs")  != 0)
                continue;

            uint64_t total = (uint64_t)sf.f_blocks * sf.f_bsize;
            if (total < 64ull * 1024 * 1024) continue;

            strncpy(t->fs, sf.f_fstypename, sizeof(t->fs) - 1);
            t->total_bytes = total;
            t->free_bytes  = (uint64_t)sf.f_bavail * sf.f_bsize;
            t->writable    = (sf.f_flags & MNT_RDONLY) ? 0 : 1;
        } else {
            /* statfs is unavailable for this mount - assume it is usable
               and let the dump report the real error. */
            t->writable = 1;
        }

        count++;
    }

    return count;
}

int target_is_known(const char *mount)
{
    if (!mount || !mount[0]) return -1;

    /* checked against the scan so a placeholder mount cannot be selected */
    target_entry_t list[TARGET_SCAN_MAX];
    int count = target_scan(list, TARGET_SCAN_MAX);

    for (int i = 0; i < count; i++)
        if (strcmp(mount, list[i].mount) == 0) return 0;

    return -1;
}

/* ------------------------------------------------------------------ */
/*  Installed titles                                                   */
/* ------------------------------------------------------------------ */

/* Where the console keeps installed applications. */
static const struct { const char *path, *label; } g_app_roots[] = {
    { "/user/app",          "internal" },
    { "/mnt/ext0/user/app", "ext0"     },
    { "/mnt/ext1/user/app", "ext1"     },
    { "/mnt/ext0/ps5/user/app", "ext0" },
    { "/mnt/ext1/ps5/user/app", "ext1" },
    { NULL, NULL }
};

void title_install_progress(const char *title_id, install_progress_t *out)
{
    if (!out) return;
    *out = (install_progress_t){ .percent = -1 };
    for (int r = 0; g_app_roots[r].path; r++) {
        install_progress_t progress;
        install_progress_read(g_app_roots[r].path, title_id, &progress);
        if (progress.percent >= 0) { *out = progress; return; }
    }
}

/* "PPSA01234" / "CUSA01234" - anything else is not a game folder. */
static int is_title_id(const char *name)
{
    if (!name) return 0;
    if (strlen(name) != 9) return 0;
    if (strncmp(name, "PPSA", 4) != 0 && strncmp(name, "CUSA", 4) != 0) return 0;

    for (int i = 4; i < 9; i++)
        if (name[i] < '0' || name[i] > '9') return 0;

    return 1;
}

int library_icon_path(const char *title_id, char *out, size_t out_size)
{
    if (!title_id || !out || out_size == 0) return -1;

    char dirs[2][256];
    appmeta_dirs(title_id, dirs);

    for (int i = 0; i < 2; i++) {
        snprintf(out, out_size, "%s/icon0.png", dirs[i]);
        if (file_exists(out)) return 0;
    }

    out[0] = '\0';
    return -1;
}

static int library_seen(const library_entry_t *list, int count, const char *title_id)
{
    for (int i = 0; i < count; i++)
        if (strcmp(list[i].title_id, title_id) == 0) return 1;
    return 0;
}

static int is_mounted_path(const char *path)
{
    struct statfs fs;
    return statfs(path, &fs) == 0 && strcmp(fs.f_mntonname, path) == 0;
}

int library_scan(library_entry_t *out, int max)
{
    if (!out || max <= 0) return 0;

    int count = 0;

    for (int r = 0; g_app_roots[r].path && count < max; r++) {
        DIR *d = opendir(g_app_roots[r].path);
        if (!d) continue;

        struct dirent *dp;
        while ((dp = readdir(d)) && count < max) {
            if (!is_title_id(dp->d_name)) continue;
            if (library_seen(out, count, dp->d_name)) continue;

            library_entry_t *e = &out[count];
            memset(e, 0, sizeof(*e));
            strncpy(e->title_id, dp->d_name, sizeof(e->title_id) - 1);
            strncpy(e->source, g_app_roots[r].label, sizeof(e->source) - 1);
            e->is_ps4 = (strncmp(dp->d_name, "CUSA", 4) == 0);
            install_progress_read(g_app_roots[r].path, e->title_id, &e->install);

            char package_path[512];
            struct stat package_st;
            snprintf(package_path, sizeof(package_path), "%s/%s/app.pkg",
                     g_app_roots[r].path, e->title_id);
            if (stat(package_path, &package_st) == 0 &&
                package_st.st_size >= 0 && S_ISREG(package_st.st_mode))
                e->package_size = (uint64_t)package_st.st_size;

            char dirs[2][256];
            appmeta_dirs(e->title_id, dirs);
            read_metadata(dirs, 2, e->is_ps4,
                          e->title, sizeof(e->title),
                          e->version, sizeof(e->version));
            if (!e->is_ps4) {
                normalize_ps5_version(e->version, sizeof(e->version));
                e->sdk_major = read_ps5_sdk(dirs, 2);
            }

            char icon[512];
            e->has_icon = (library_icon_path(e->title_id, icon, sizeof(icon)) == 0);

            char mounted[320];
            snprintf(mounted, sizeof(mounted), "%s/%s-app0", SANDBOX_PATH, e->title_id);
            /* Failed PPR mounts can leave an empty mount directory behind. */
            e->is_running = is_mounted_path(mounted);

            count++;
        }
        closedir(d);
    }

    return count;
}
