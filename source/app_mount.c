/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <dlfcn.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

#include "app_mount.h"
#include "app_scan.h"
#include "npdrm_license.h"
#include "utils.h"

#define APP_DB       "/system_data/priv/mms/app.db"
#define ADDCONT_DB   "/system_data/priv/mms/addcont.db"
#define MOUNT_STATE  "/data/ps5-app-dumper-ppr.state"
#define OUTER_MOUNT  "/mnt/ps5-app-dumper-ppr"
#define PPR_BLOCK    0x10000u
#define PPR_PLAINTEXT_MARKER_OFFSET 0x370u
#define CNT_ENTRY_SIZE 0x20u
#define CNT_IMAGE_KEY_ENTRY 0x20u
#define CNT_NPDRM_INFO_SIZE 0x410u
#define PPR_EEKPFS_MAX_SIZE 0x800u

static const uint8_t g_ppr_plaintext_marker[16] = "PPRPLAIN-NOAUTH!";

/* Exact 9.40 libSceFsInternalForVsh ABI, matching ps5-ppr-mount. */
typedef struct {
    const char *stage1_img;
    const char *stage2_mount_path;
    const char *budgetid;
    uint64_t stage1_arg;
    uint64_t stage1_sblock_sel;
    uint64_t stage1_tail_size;
    uint64_t stage2_sblock_sel;
    uint32_t mount_mode;
    uint32_t package_flags;
    uint64_t context_40;
    uint64_t ppkg_qword_48;
    uint64_t context_50;
    uint8_t ppkg_template[32];
    uint32_t sector_size;
    uint32_t reserved_7c;
    const char *stage1_mount_path;
    const char *stage2_img;
} SceFsMountPprPkgOpt;

typedef struct {
    const char *stage2_path;
    uint8_t flags;
    uint8_t reserved_09[3];
    int32_t stage1_unit;
    int32_t stage2_unit;
    uint32_t reserved_14;
    const char *stage1_path;
} SceFsUmountPprPkgOpt;

_Static_assert(sizeof(SceFsMountPprPkgOpt) == 0x90, "mount option ABI");
_Static_assert(sizeof(SceFsUmountPprPkgOpt) == 0x20, "unmount option ABI");

typedef int (*init_mount_fn)(SceFsMountPprPkgOpt *);
typedef int (*mount_fn)(SceFsMountPprPkgOpt *, unsigned int *, int *);
typedef int (*init_umount_fn)(SceFsUmountPprPkgOpt *);
typedef int (*umount_fn)(SceFsUmountPprPkgOpt *);
typedef int (*init_umount_game_fn)(int *);
typedef int (*umount_game_fn)(int *, const char *, int, int);

typedef struct {
    void *handle;
    init_mount_fn init_mount;
    mount_fn mount;
    init_umount_fn init_umount;
    umount_fn umount;
    init_umount_game_fn init_umount_game;
    umount_game_fn umount_game;
} fs_api_t;

typedef struct {
    uint64_t file_size;
    uint64_t image_offset;
    uint64_t image_size;
    uint64_t outer_sblock;
    uint64_t stage1_tail_size;
    uint64_t stage2_sblock;
    uint64_t sector_size;
    uint32_t content_type;
    uint32_t package_flags;
    uint16_t pfs_mode;
    uint8_t finalized;
    uint8_t key_version_lsb;
    uint8_t alternate_key_version;
} package_geometry_t;

typedef struct {
    uint8_t eekpfs[PPR_EEKPFS_MAX_SIZE];
    uint32_t eekpfs_size;
    char content_id[0x31];
} package_mount_context_t;

typedef struct {
    app_mount_status_t public;
    char outer_path[320];
    int32_t stage1_unit;
    int32_t stage2_unit;
    uint32_t mount_mode;
    uint64_t boot_sec;
    uint32_t boot_usec;
} saved_state_t;

static int read_geometry(const char *path, package_geometry_t *g,
                         char *err, size_t err_size);
static int read_mount_context(const char *path, const char *expected_content_id,
                              package_mount_context_t *context,
                              char *err, size_t err_size);
static int derive_mount_mode(const package_geometry_t *geometry, uint32_t *mode);
static int mount_path_live(const char *path);

static pthread_mutex_t g_mount_mtx = PTHREAD_MUTEX_INITIALIZER;
static unsigned int g_dump_users;

static void set_error(char *err, size_t size, const char *fmt, ...)
{
    if (!err || !size) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, size, fmt, ap);
    va_end(ap);
}

static void copy_text(char *dst, size_t size, const unsigned char *src)
{
    snprintf(dst, size, "%s", src ? (const char *)src : "");
    for (char *p = dst; *p; p++)
        if (*p == '\r' || *p == '\n') *p = ' ';
}

static int json_string(const unsigned char *json, const char *key,
                       char *out, size_t out_size)
{
    if (!json || !key || !out || out_size == 0) return -1;
    char needle[64];
    int len = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (len < 0 || (size_t)len >= sizeof(needle)) return -1;

    const char *p = strstr((const char *)json, needle);
    if (!p) return -1;
    p += (size_t)len;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '\"') return -1;
    p++;

    size_t used = 0;
    while (*p && *p != '\"') {
        if (*p == '\\' && p[1]) p++;
        if (used + 1 >= out_size) return -1;
        out[used++] = *p++;
    }
    if (*p != '\"' || used == 0) return -1;
    out[used] = '\0';
    return 0;
}

static void format_content_version(const char *raw, char *out, size_t out_size)
{
    unsigned a, b, c;
    char tail;
    if (raw && sscanf(raw, "%u.%u.%u%c", &a, &b, &c, &tail) == 3 &&
        a <= 999 && b <= 999 && c <= 999) {
        snprintf(out, out_size, "%03u.%03u.%03u", a, b, c);
    } else {
        snprintf(out, out_size, "%s", raw ? raw : "");
    }
}

static uint32_t parse_sdk_major(const char *raw)
{
    if (!raw || strlen(raw) < 4 || raw[0] != '0' ||
        (raw[1] != 'x' && raw[1] != 'X') ||
        raw[2] < '0' || raw[2] > '9' || raw[3] < '0' || raw[3] > '9') return 0;
    return (uint32_t)(raw[2] - '0') * 10u + (uint32_t)(raw[3] - '0');
}

static int valid_title_id(const char *id)
{
    if (!id || strlen(id) != 9 || strncmp(id, "PPSA", 4)) return 0;
    for (int i = 4; i < 9; i++)
        if (id[i] < '0' || id[i] > '9') return 0;
    return 1;
}

static int valid_dir_name(const char *name)
{
    if (!name || !*name || strlen(name) >= 64) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++)
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) return 0;
    return 1;
}

static int regular_file(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static void resolve_app_path(const char *id, char *out, size_t size)
{
    static const char *roots[] = {
        "/user/app", "/mnt/ext0/user/app", "/mnt/ext1/user/app",
        "/mnt/ext0/ps5/user/app", "/mnt/ext1/ps5/user/app", NULL
    };
    out[0] = '\0';
    for (int i = 0; roots[i]; i++) {
        char path[320];
        snprintf(path, sizeof(path), "%s/%s/app.pkg", roots[i], id);
        if (regular_file(path)) { snprintf(out, size, "%s", path); return; }
    }
}

static void resolve_dlc_path(const char *id, const char *dir,
                             char *out, size_t size)
{
    static const char *roots[] = {
        "/user/addcont", "/mnt/ext0/user/addcont", "/mnt/ext1/user/addcont",
        "/mnt/ext0/ps5/user/addcont", "/mnt/ext1/ps5/user/addcont", NULL
    };
    out[0] = '\0';
    for (int i = 0; roots[i]; i++) {
        char path[320];
        snprintf(path, sizeof(path), "%s/%s/%s/ac.pkg", roots[i], id, dir);
        if (regular_file(path)) { snprintf(out, size, "%s", path); return; }
    }
}

static int open_readonly(const char *path, sqlite3 **db,
                         char *err, size_t err_size)
{
    int rc = sqlite3_open_v2(path, db, SQLITE_OPEN_READONLY, NULL);
    if (rc != SQLITE_OK) {
        set_error(err, err_size, "cannot open %s: %s", path,
                  *db ? sqlite3_errmsg(*db) : "sqlite error");
        if (*db) { sqlite3_close(*db); *db = NULL; }
        return -1;
    }
    sqlite3_busy_timeout(*db, 1000);
    return 0;
}

static int active_matches(const saved_state_t *state,
                          const mount_catalog_entry_t *entry)
{
    return state->public.active &&
           state->public.is_dlc == entry->is_dlc &&
           strcmp(state->public.title_id, entry->title_id) == 0 &&
           strcmp(state->public.dir_name, entry->dir_name) == 0;
}

static int parse_i32(const char *text, int32_t *value)
{
    char *end = NULL;
    errno = 0;
    long parsed = strtol(text, &end, 0);
    if (errno || !end || end == text || *end || parsed < 0 || parsed > INT32_MAX)
        return -1;
    *value = (int32_t)parsed;
    return 0;
}

static int parse_u32(const char *text, uint32_t *value)
{
    char *end = NULL;
    errno = 0;
    unsigned long parsed = strtoul(text, &end, 0);
    if (errno || !end || end == text || *end || parsed > UINT32_MAX) return -1;
    *value = (uint32_t)parsed;
    return 0;
}

static int parse_u64(const char *text, uint64_t *value)
{
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(text, &end, 0);
    if (errno || !end || end == text || *end) return -1;
    *value = (uint64_t)parsed;
    return 0;
}

static int boot_time(struct timeval *out)
{
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    size_t size = sizeof(*out);
    if (sysctl(mib, 2, out, &size, NULL, 0) != 0 || size != sizeof(*out) ||
        out->tv_sec <= 0 || out->tv_usec < 0 || out->tv_usec >= 1000000)
        return -1;
    return 0;
}

static int load_state(saved_state_t *state)
{
    FILE *fp = fopen(MOUNT_STATE, "r");
    if (!fp) return -1;

    struct stat state_st;
    if (fstat(fileno(fp), &state_st) != 0) { fclose(fp); return -1; }

    memset(state, 0, sizeof(*state));
    state->stage1_unit = state->stage2_unit = -1;
    char line[768];
    unsigned seen = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq++ = '\0';
        if (!strcmp(line, "title_id")) {
            snprintf(state->public.title_id, sizeof(state->public.title_id), "%s", eq); seen |= 1;
        } else if (!strcmp(line, "dir_name")) {
            snprintf(state->public.dir_name, sizeof(state->public.dir_name), "%s", eq); seen |= 2;
        } else if (!strcmp(line, "content_id")) {
            snprintf(state->public.content_id, sizeof(state->public.content_id), "%s", eq);
        } else if (!strcmp(line, "title")) {
            snprintf(state->public.title, sizeof(state->public.title), "%s", eq);
        } else if (!strcmp(line, "package_path")) {
            snprintf(state->public.package_path, sizeof(state->public.package_path), "%s", eq); seen |= 4;
        } else if (!strcmp(line, "mount_dir")) {
            snprintf(state->public.mount_dir, sizeof(state->public.mount_dir), "%s", eq); seen |= 8;
        } else if (!strcmp(line, "mount_path")) {
            snprintf(state->public.mount_path, sizeof(state->public.mount_path), "%s", eq); seen |= 16;
        } else if (!strcmp(line, "outer_path")) {
            snprintf(state->outer_path, sizeof(state->outer_path), "%s", eq); seen |= 32;
        } else if (!strcmp(line, "is_dlc")) {
            if (strcmp(eq, "0") && strcmp(eq, "1")) { fclose(fp); return -1; }
            state->public.is_dlc = eq[0] == '1'; seen |= 64;
        } else if (!strcmp(line, "stage1_unit")) {
            if (parse_i32(eq, &state->stage1_unit)) { fclose(fp); return -1; }
            seen |= 128;
        } else if (!strcmp(line, "stage2_unit")) {
            if (parse_i32(eq, &state->stage2_unit)) { fclose(fp); return -1; }
            seen |= 256;
        } else if (!strcmp(line, "mount_mode")) {
            if (parse_u32(eq, &state->mount_mode)) { fclose(fp); return -1; }
            seen |= 512;
        } else if (!strcmp(line, "boot_sec")) {
            if (parse_u64(eq, &state->boot_sec)) { fclose(fp); return -1; }
            seen |= 1024;
        } else if (!strcmp(line, "boot_usec")) {
            if (parse_u32(eq, &state->boot_usec) || state->boot_usec >= 1000000) {
                fclose(fp); return -1;
            }
            seen |= 2048;
        }
    }
    fclose(fp);
    char expected_dir[128], expected_path[320];
    snprintf(expected_dir, sizeof(expected_dir), "%s-%s", state->public.title_id,
             state->public.is_dlc ? "addcont0" : "app0");
    snprintf(expected_path, sizeof(expected_path), "%s/%s", SANDBOX_PATH, expected_dir);
    if ((seen & 1023u) != 1023u ||
        ((seen & 3072u) != 0 && (seen & 3072u) != 3072u) ||
        !valid_title_id(state->public.title_id) ||
        (state->public.is_dlc && !valid_dir_name(state->public.dir_name)) ||
        (!state->public.is_dlc && state->public.dir_name[0]) ||
        state->stage1_unit < 0 || state->stage2_unit < 0 ||
        strcmp(state->public.mount_dir, expected_dir) ||
        strcmp(state->public.mount_path, expected_path) ||
        strcmp(state->outer_path, OUTER_MOUNT) ||
        (state->public.is_dlc
            ? (state->mount_mode != 0x103 && state->mount_mode != 0x106 &&
               state->mount_mode != 0x10c && state->mount_mode != 0x10d)
            : (state->mount_mode != 0x101 && state->mount_mode != 0x104 &&
               state->mount_mode != 0x109 && state->mount_mode != 0x10a &&
               state->mount_mode != 0x10c && state->mount_mode != 0x10d)))
        return -1;
    struct timeval boot;
    if (boot_time(&boot) == 0) {
        if ((seen & 3072u) == 3072u) {
            if (state->boot_sec != (uint64_t)boot.tv_sec ||
                state->boot_usec != (uint32_t)boot.tv_usec)
                return -2;
        } else if (state_st.st_mtime < boot.tv_sec) {
            /* Legacy state did not record the boot stamp. Its file timestamp
               still proves it predates the current boot in the usual case. */
            return -2;
        }
    }
    state->public.active = 1;
    return 0;
}

static int save_state(const saved_state_t *state)
{
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s.tmp", MOUNT_STATE);
    FILE *fp = fopen(tmp, "w");
    if (!fp) return -1;
    struct timeval boot = {0};
    int have_boot = boot_time(&boot) == 0;
    int bad = fprintf(fp,
        "title_id=%s\ndir_name=%s\ncontent_id=%s\ntitle=%s\n"
        "package_path=%s\nmount_dir=%s\nmount_path=%s\nouter_path=%s\n"
        "is_dlc=%d\nstage1_unit=%d\nstage2_unit=%d\nmount_mode=0x%x\n",
        state->public.title_id, state->public.dir_name,
        state->public.content_id, state->public.title,
        state->public.package_path, state->public.mount_dir,
        state->public.mount_path, state->outer_path, state->public.is_dlc,
        state->stage1_unit, state->stage2_unit, state->mount_mode) < 0;
    if (!bad && have_boot && fprintf(fp, "boot_sec=%" PRIu64 "\nboot_usec=%u\n",
                                     (uint64_t)boot.tv_sec, (unsigned)boot.tv_usec) < 0)
        bad = 1;
    if (!bad && (fflush(fp) || fsync(fileno(fp)))) bad = 1;
    if (fclose(fp)) bad = 1;
    if (bad || rename(tmp, MOUNT_STATE)) { unlink(tmp); return -1; }
    return 0;
}

void app_mount_get_status(app_mount_status_t *out)
{
    if (!out) return;
    pthread_mutex_lock(&g_mount_mtx);
    saved_state_t state;
    if (load_state(&state) == 0) *out = state.public;
    else memset(out, 0, sizeof(*out));
    pthread_mutex_unlock(&g_mount_mtx);
}

int app_mount_describe_dir(const char *mount_dir, app_mount_status_t *out)
{
    if (!mount_dir || !out) return -1;
    app_mount_get_status(out);
    return out->active && strcmp(out->mount_dir, mount_dir) == 0 ? 0 : -1;
}

int app_mount_outer_path(const char *mount_dir, const char *package_path,
                         char *out, size_t out_size)
{
    if (!mount_dir || !package_path || !out || !out_size) return -1;

    saved_state_t state;
    pthread_mutex_lock(&g_mount_mtx);
    int matches = load_state(&state) == 0 && state.public.active &&
        strcmp(state.public.mount_dir, mount_dir) == 0 &&
        strcmp(state.public.package_path, package_path) == 0;
    pthread_mutex_unlock(&g_mount_mtx);

    out[0] = '\0';
    if (!matches || strlen(state.outer_path) >= out_size) return -1;
    snprintf(out, out_size, "%s", state.outer_path);
    return 0;
}

int app_mount_dump_acquire(const char *mount_dir)
{
    if (!mount_dir || !*mount_dir) return -1;
    pthread_mutex_lock(&g_mount_mtx);

    saved_state_t state;
    struct stat st;
    int result = 1;
    if (stat(MOUNT_STATE, &st) == 0) {
        if (load_state(&state) != 0 ||
            strcmp(state.public.mount_dir, mount_dir) != 0 ||
            mount_path_live(state.public.mount_path) != 1)
            result = -1;
    } else if (errno != ENOENT) {
        result = -1;
    }
    if (result > 0) g_dump_users++;

    pthread_mutex_unlock(&g_mount_mtx);
    return result;
}

void app_mount_dump_release(void)
{
    pthread_mutex_lock(&g_mount_mtx);
    if (g_dump_users) g_dump_users--;
    pthread_mutex_unlock(&g_mount_mtx);
}

static int fill_app_entry(sqlite3_stmt *stmt, mount_catalog_entry_t *entry)
{
    memset(entry, 0, sizeof(*entry));
    copy_text(entry->title_id, sizeof(entry->title_id), sqlite3_column_text(stmt, 0));
    if (!valid_title_id(entry->title_id)) return -1;
    copy_text(entry->content_id, sizeof(entry->content_id), sqlite3_column_text(stmt, 1));
    copy_text(entry->title, sizeof(entry->title), sqlite3_column_text(stmt, 2));
    entry->size = (uint64_t)sqlite3_column_int64(stmt, 3);
    const unsigned char *app_info = sqlite3_column_text(stmt, 4);
    char raw[32];
    if (json_string(app_info, "CONTENT_VERSION", raw, sizeof(raw)) == 0)
        format_content_version(raw, entry->version, sizeof(entry->version));
    if (json_string(app_info, "SDK_VERSION", raw, sizeof(raw)) == 0)
        entry->sdk_major = parse_sdk_major(raw);
    resolve_app_path(entry->title_id, entry->package_path, sizeof(entry->package_path));
    entry->available = entry->package_path[0] != '\0';
    return 0;
}

static int fill_dlc_entry(sqlite3_stmt *stmt, mount_catalog_entry_t *entry)
{
    memset(entry, 0, sizeof(*entry));
    copy_text(entry->title_id, sizeof(entry->title_id), sqlite3_column_text(stmt, 0));
    copy_text(entry->dir_name, sizeof(entry->dir_name), sqlite3_column_text(stmt, 1));
    if (!valid_title_id(entry->title_id) || !valid_dir_name(entry->dir_name)) return -1;
    copy_text(entry->content_id, sizeof(entry->content_id), sqlite3_column_text(stmt, 2));
    copy_text(entry->title, sizeof(entry->title), sqlite3_column_text(stmt, 3));
    copy_text(entry->version, sizeof(entry->version), sqlite3_column_text(stmt, 4));
    entry->size = (uint64_t)sqlite3_column_int64(stmt, 5);
    entry->is_dlc = 1;
    resolve_dlc_path(entry->title_id, entry->dir_name,
                     entry->package_path, sizeof(entry->package_path));
    entry->available = entry->package_path[0] != '\0';
    return 0;
}

/* Keep the web catalog consistent with app_mount_start(): entries without a
   package, plaintext PPR images and every other package that fails the mount
   preflight are omitted instead of being displayed as unusable rows. */
static int catalog_entry_mountable(mount_catalog_entry_t *entry)
{
    if (!entry || !entry->available || !entry->package_path[0]) return 0;

    package_geometry_t geometry;
    char ignored[128];
    if (read_geometry(entry->package_path, &geometry, ignored, sizeof(ignored)) != 0)
        return 0;
    entry->package_size = geometry.file_size;

    uint32_t mount_mode;
    if (derive_mount_mode(&geometry, &mount_mode) != 0) return 0;
    if ((!entry->is_dlc && geometry.content_type == 0x21) ||
        (entry->is_dlc && geometry.content_type != 0x21)) return 0;
    return 1;
}

int app_mount_catalog(mount_catalog_entry_t *out, int max,
                      char *err, size_t err_size)
{
    if (!out || max <= 0) return 0;
    saved_state_t active;
    memset(&active, 0, sizeof(active));
    pthread_mutex_lock(&g_mount_mtx);
    (void)load_state(&active);
    pthread_mutex_unlock(&g_mount_mtx);

    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int count = 0;
    if (open_readonly(APP_DB, &db, err, err_size)) return -1;
    const char *sql =
        "SELECT titleId,contentId,titleName,size,AppInfoJson FROM tbl_contentinfo "
        "WHERE titleId LIKE 'PPSA%' AND appFormatType=1 ORDER BY titleName COLLATE NOCASE";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        set_error(err, err_size, "cannot query app.db: %s", sqlite3_errmsg(db));
        sqlite3_close(db); return -1;
    }
    int step_rc = SQLITE_DONE;
    while (count < max && (step_rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        mount_catalog_entry_t *e = &out[count];
        if (fill_app_entry(stmt, e) != 0) continue;
        if (!catalog_entry_mountable(e)) continue;
        e->mounted = active_matches(&active, e);
        count++;
    }
    if (count < max && step_rc != SQLITE_DONE) {
        set_error(err, err_size, "cannot read app.db: %s", sqlite3_errmsg(db));
        sqlite3_finalize(stmt); sqlite3_close(db); return -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    if (count >= max) return count;
    db = NULL; stmt = NULL;
    if (open_readonly(ADDCONT_DB, &db, err, err_size)) return count;
    sql = "SELECT title_id,dir_name,content_id,COALESCE(NULLIF(title,''),"
          "NULLIF(titles_ENGLISH_US,''),dir_name),ac_version,size "
          "FROM addcont WHERE title_id LIKE 'PPSA%' ORDER BY title_id,title COLLATE NOCASE";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        set_error(err, err_size, "cannot query addcont.db: %s", sqlite3_errmsg(db));
        sqlite3_close(db); return count;
    }
    step_rc = SQLITE_DONE;
    while (count < max && (step_rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        mount_catalog_entry_t *e = &out[count];
        if (fill_dlc_entry(stmt, e) != 0) continue;
        if (!catalog_entry_mountable(e)) continue;
        e->mounted = active_matches(&active, e);
        count++;
    }
    if (count < max && step_rc != SQLITE_DONE) {
        set_error(err, err_size, "cannot read addcont.db: %s", sqlite3_errmsg(db));
        sqlite3_finalize(stmt); sqlite3_close(db); return -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return count;
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[3] | ((uint32_t)p[2] << 8) |
           ((uint32_t)p[1] << 16) | ((uint32_t)p[0] << 24);
}

static uint64_t le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8u * i);
    return v;
}

static int pread_exact(int fd, void *buf, size_t size, uint64_t offset)
{
    uint8_t *out = buf;
    for (size_t done = 0; done < size;) {
        ssize_t rc = pread(fd, out + done, size - done, (off_t)(offset + done));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return -1;
        done += (size_t)rc;
    }
    return 0;
}

static int add_fits(uint64_t a, uint64_t b, uint64_t limit)
{
    return a <= limit && b <= limit - a;
}

/* Reproduce AppSubcontainerGetEEKpfs() and the package-header part of
 * AppSubcontainerCheckAndGetPkgHeaderInfo() used by SceShellCore before
 * sceFsMountPprPkg().  Entry 0x20 is deliberately kept opaque: on retail
 * packages it is the wrapped 0x800-byte EEKpfs object consumed by the mount
 * stack, not a raw PFS key. */
static int read_mount_context(const char *path, const char *expected_content_id,
                              package_mount_context_t *context,
                              char *err, size_t err_size)
{
    uint8_t fih[0x100];
    uint8_t cnt[0x78];
    uint8_t entry[CNT_ENTRY_SIZE];
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        set_error(err, err_size, "cannot open package context: %s", strerror(errno));
        return -1;
    }

    int rc = -1;
    if (fstat(fd, &st) || st.st_size < 0 ||
        pread_exact(fd, fih, sizeof(fih), 0) ||
        memcmp(fih, "\x7f" "FIH", 4)) {
        set_error(err, err_size, "cannot read the package FIH context");
        goto done;
    }

    uint64_t file_size = (uint64_t)st.st_size;
    uint64_t cnt_offset = le64(fih + 0x58);
    if (!add_fits(cnt_offset, sizeof(cnt), file_size) ||
        pread_exact(fd, cnt, sizeof(cnt), cnt_offset) ||
        memcmp(cnt, "\x7f" "CNT", 4)) {
        set_error(err, err_size, "embedded CNT header is invalid");
        goto done;
    }

    memset(context, 0, sizeof(*context));
    memcpy(context->content_id, cnt + 0x40, 0x30);
    context->content_id[0x30] = '\0';
    if (!memchr(context->content_id, '\0', 0x30)) {
        set_error(err, err_size, "CNT content id is not terminated");
        goto done;
    }
    if (!context->content_id[0] ||
        (expected_content_id && expected_content_id[0] &&
         strcmp(context->content_id, expected_content_id))) {
        set_error(err, err_size, "CNT/database content id mismatch (%s)",
                  context->content_id[0] ? context->content_id : "empty");
        goto done;
    }

    uint32_t entry_count = be32(cnt + 0x10);
    uint32_t table_offset = be32(cnt + 0x18);
    uint64_t table_size = (uint64_t)entry_count * CNT_ENTRY_SIZE;
    if (!entry_count || entry_count > 0x10000u ||
        !add_fits(cnt_offset, table_offset, file_size) ||
        !add_fits(cnt_offset + table_offset, table_size, file_size)) {
        set_error(err, err_size, "CNT entry table is invalid");
        goto done;
    }

    for (uint32_t i = 0; i < entry_count; i++) {
        uint64_t entry_offset = cnt_offset + table_offset +
                                (uint64_t)i * CNT_ENTRY_SIZE;
        if (pread_exact(fd, entry, sizeof(entry), entry_offset)) {
            set_error(err, err_size, "cannot read the CNT entry table");
            goto done;
        }
        if (be32(entry) != CNT_IMAGE_KEY_ENTRY) continue;

        uint32_t flags = be32(entry + 0x08);
        uint32_t data_offset = be32(entry + 0x10);
        uint32_t data_size = be32(entry + 0x14);
        if (!data_size || data_size > sizeof(context->eekpfs) ||
            (flags & 0x80000000u) ||
            !add_fits(cnt_offset, data_offset, file_size) ||
            !add_fits(cnt_offset + data_offset, data_size, file_size)) {
            set_error(err, err_size, "CNT EEKpfs entry is invalid or unsupported");
            goto done;
        }
        if (pread_exact(fd, context->eekpfs, data_size,
                        cnt_offset + data_offset)) {
            set_error(err, err_size, "cannot read the CNT EEKpfs entry");
            goto done;
        }
        context->eekpfs_size = data_size;
        rc = 0;
        goto done;
    }

    set_error(err, err_size, "CNT EEKpfs entry 0x20 was not found");
done:
    close(fd);
    return rc;
}

static int read_geometry(const char *path, package_geometry_t *g,
                         char *err, size_t err_size)
{
    uint8_t fih[0x100], cnt[CNT_NPDRM_INFO_SIZE], mode[2];
    uint8_t marker[sizeof(g_ppr_plaintext_marker)];
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0) { set_error(err, err_size, "cannot open package: %s", strerror(errno)); return -1; }
    if (fstat(fd, &st) || st.st_size < 0 || pread_exact(fd, fih, sizeof(fih), 0)) {
        close(fd); set_error(err, err_size, "cannot read the FIH header"); return -1;
    }
    memset(g, 0, sizeof(*g));
    g->file_size = (uint64_t)st.st_size;
    if (memcmp(fih, "\x7f" "FIH", 4)) {
        close(fd); set_error(err, err_size, "installed package is not an FIH image"); return -1;
    }
    g->image_offset = le64(fih + 0x10);
    g->image_size = le64(fih + 0x18);
    g->outer_sblock = le64(fih + 0x20);
    uint64_t outer_sblock_size = le64(fih + 0x28);
    uint64_t data_blocks = le64(fih + 0x50);
    uint64_t cnt_offset = le64(fih + 0x58);
    g->sector_size = le64(fih + 0x60);
    uint64_t inner_blocks = le32(fih + 0x90);
    uint64_t inner_logical_size = le64(fih + 0xa0);
    uint64_t image_end = 0;
    if (!add_fits(g->image_offset, g->image_size, g->file_size)) goto bad;
    image_end = g->image_offset + g->image_size;
    if (g->image_offset != PPR_BLOCK || !g->image_size ||
        outer_sblock_size != PPR_BLOCK || g->sector_size != PPR_BLOCK ||
        (g->image_size & (PPR_BLOCK - 1)) ||
        g->outer_sblock < g->image_offset ||
        !add_fits(g->outer_sblock, outer_sblock_size, image_end) ||
        !inner_blocks || inner_blocks > g->image_size / g->sector_size ||
        !inner_logical_size || (inner_logical_size & (g->sector_size - 1)) ||
        cnt_offset != image_end || !add_fits(cnt_offset, sizeof(cnt), g->file_size) ||
        data_blocks > UINT64_MAX / g->sector_size) goto bad;
    g->stage1_tail_size = image_end - g->outer_sblock;
    g->stage2_sblock = data_blocks * g->sector_size;
    if (pread_exact(fd, cnt, sizeof(cnt), cnt_offset) ||
        memcmp(cnt, "\x7f" "CNT", 4) ||
        pread_exact(fd, mode, sizeof(mode), g->outer_sblock + 0x1c) ||
        pread_exact(fd, marker, sizeof(marker),
                    g->outer_sblock + PPR_PLAINTEXT_MARKER_OFFSET)) goto bad;
    close(fd);
    g->content_type = be32(cnt + 0x74);
    /* Match sceNpDrmContentGetInfo() -> GetPkgHeaderInfoByContentInfo().
     * These are the exact values SceShellCore copies into mount_mode and
     * package_flags before calling sceFsMountPprPkg(). */
    uint32_t content_flags = be32(cnt + 0x78);
    g->finalized = ((content_flags | ((cnt[0x04] & 0x80u)
                                      ? 0x80000000u : 0x08000000u)) &
                    0x80000000u) != 0;
    g->key_version_lsb = (cnt[0x04] & 0x01u) != 0;
    g->alternate_key_version = (content_flags & 0x00010000u) != 0;
    if (cnt[0x78] & 0x04u) g->package_flags |= 0x00010000u;
    if (cnt[0x04] & 0x02u) g->package_flags |= 0x80000000u;
    if (cnt[0x04] & 0x01u) g->package_flags |= 0x00000001u;
    if (cnt[0x40d]) g->package_flags |= 0x40000000u;
    if (cnt[0x408] & 0x40u) g->package_flags |= 0x20000000u;
    g->pfs_mode = le16(mode);
    if (memcmp(marker, g_ppr_plaintext_marker, sizeof(marker)) == 0) {
        set_error(err, err_size, "plaintext PPR images are not allowed");
        return -1;
    }
    if (g->pfs_mode != 0x000d) {
        set_error(err, err_size, "unsupported native PFS mode 0x%04x", g->pfs_mode);
        return -1;
    }
    return 0;
bad:
    close(fd);
    set_error(err, err_size, "FIH geometry is invalid or unsupported");
    return -1;
}

static int derive_mount_mode(const package_geometry_t *geometry, uint32_t *mode)
{
    if (!geometry || !mode) return -1;
    /* ShellCore 13.20 checks H+0x38 bit 16 before the content-type table. */
    if (geometry->alternate_key_version) {
        *mode = geometry->finalized ? 0x10du : 0x10cu;
        return 0;
    }
    switch (geometry->content_type) {
        case 0x20:
        case 0x26:
            *mode = geometry->key_version_lsb && geometry->finalized
                  ? 0x104u : 0x101u;
            return 0;
        case 0x21:
            *mode = geometry->finalized ? 0x106u : 0x103u;
            return 0;
        case 0x27:
            *mode = geometry->finalized ? 0x10au : 0x109u;
            return 0;
        default: return -1;
    }
}

static int load_fs_api(fs_api_t *api, char *err, size_t err_size)
{
    memset(api, 0, sizeof(*api));
    api->handle = dlopen("libSceFsInternalForVsh.sprx", RTLD_NOW);
    if (!api->handle) { set_error(err, err_size, "PPR mount library is unavailable"); return -1; }
    api->init_mount = (init_mount_fn)dlsym(api->handle, "sceFsInitMountPprPkgOpt");
    api->mount = (mount_fn)dlsym(api->handle, "sceFsMountPprPkg");
    api->init_umount = (init_umount_fn)dlsym(api->handle, "sceFsInitUmountPprPkgOpt");
    api->umount = (umount_fn)dlsym(api->handle, "sceFsUmountPprPkg");
    api->init_umount_game = (init_umount_game_fn)dlsym(api->handle, "sceFsInitUmountGamePkgOpt");
    api->umount_game = (umount_game_fn)dlsym(api->handle, "sceFsUmountGamePkg");
    if (!api->init_mount || !api->mount || !api->init_umount || !api->umount) {
        dlclose(api->handle); memset(api, 0, sizeof(*api));
        set_error(err, err_size, "required PPR mount functions are unavailable"); return -1;
    }
    return 0;
}

static int unmount_with_api(const fs_api_t *api, const saved_state_t *state)
{
    SceFsUmountPprPkgOpt opt;
    int rc = api->init_umount(&opt);
    if (rc < 0) return rc;
    opt.stage2_path = state->public.mount_path;
    opt.flags = 1;
    opt.stage1_unit = state->stage1_unit;
    opt.stage2_unit = state->stage2_unit;
    opt.stage1_path = state->outer_path;
    return api->umount(&opt);
}

/* The PPR wrapper calls this once for the nested image, then once for the
 * outer package. Keep stage 1 mounted while its NAPS/PFS metadata is read. */
static int unmount_one_stage(const fs_api_t *api, const char *path, int unit)
{
    if (!api->init_umount_game || !api->umount_game) return -1;
    int opt = 0;
    int rc = api->init_umount_game(&opt);
    if (rc < 0) return rc;
    opt = 0; /* sceFsUmountPprPkg clears this field after init as well. */
    return api->umount_game(&opt, path, unit, 1);
}

int app_mount_detach_inner_for_metadata(const char *mount_dir,
                                        const char *package_path,
                                        char *err, size_t err_size)
{
    pthread_mutex_lock(&g_mount_mtx);
    saved_state_t state;
    if (!mount_dir || !package_path || g_dump_users != 1 || load_state(&state) != 0 ||
        strcmp(state.public.mount_dir, mount_dir) != 0 ||
        strcmp(state.public.package_path, package_path) != 0) {
        set_error(err, err_size, "PPR metadata detach requires the active dump mount");
        pthread_mutex_unlock(&g_mount_mtx);
        return -1;
    }
    if (mount_path_live(state.public.mount_path) != 1 ||
        mount_path_live(state.outer_path) != 1) {
        set_error(err, err_size, "both PPR stages must be mounted before metadata detach");
        pthread_mutex_unlock(&g_mount_mtx);
        return -1;
    }
    fs_api_t api;
    if (load_fs_api(&api, err, err_size)) {
        pthread_mutex_unlock(&g_mount_mtx);
        return -1;
    }
    if (!api.init_umount_game || !api.umount_game) {
        set_error(err, err_size, "single-stage PPR unmount functions are unavailable");
        dlclose(api.handle);
        pthread_mutex_unlock(&g_mount_mtx);
        return -1;
    }
    write_log(g_log_path, "Web UI: detaching inner PPR before NAPS/PFS metadata: %s (unit=%d)",
              state.public.mount_path, state.stage2_unit);
    int rc = unmount_one_stage(&api, state.public.mount_path, state.stage2_unit);
    dlclose(api.handle);
    if (rc < 0 || mount_path_live(state.public.mount_path) != 0 ||
        mount_path_live(state.outer_path) != 1) {
        set_error(err, err_size, "inner PPR detach failed or mount state changed: 0x%08x", (uint32_t)rc);
        pthread_mutex_unlock(&g_mount_mtx);
        return -1;
    }
    write_log(g_log_path, "Web UI: inner PPR detached; outer package remains mounted at %s",
              state.outer_path);
    pthread_mutex_unlock(&g_mount_mtx);
    return 0;
}

static int mkdir_one(const char *path)
{
    if (mkdir(path, 0755) == 0 || errno == EEXIST) {
        struct stat st;
        return stat(path, &st) == 0 && S_ISDIR(st.st_mode) ? 0 : -1;
    }
    return -1;
}

static int directory_empty(const char *path)
{
    DIR *dir = opendir(path);
    if (!dir) return -1;
    int empty = 1;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            empty = 0;
            break;
        }
    }
    closedir(dir);
    return empty;
}

static void remove_empty_mount_dirs(const saved_state_t *state)
{
    /* rmdir leaves a mounted or nonempty path alone. */
    (void)rmdir(state->public.mount_path);
    (void)rmdir(state->outer_path);
}

/* A persisted mount record can survive its mounts (for example after the
 * payload host is killed). A successful statfs on a plain directory reports
 * its parent filesystem, so compare the mounted-on path as well. */
static int mount_path_live(const char *path)
{
    struct statfs fs;
    if (statfs(path, &fs) == 0)
        return strcmp(fs.f_mntonname, path) == 0;
    return errno == ENOENT ? 0 : -1;
}

static int find_catalog_entry(const char *title_id, const char *dir_name,
                              mount_catalog_entry_t *found,
                              char *err, size_t err_size)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int is_dlc = dir_name && *dir_name;
    const char *db_path = is_dlc ? ADDCONT_DB : APP_DB;
    if (open_readonly(db_path, &db, err, err_size)) return -1;

    const char *sql = is_dlc
        ? "SELECT title_id,dir_name,content_id,COALESCE(NULLIF(title,''),"
          "NULLIF(titles_ENGLISH_US,''),dir_name),ac_version,size "
          "FROM addcont WHERE title_id=?1 AND dir_name=?2 LIMIT 1"
        : "SELECT titleId,contentId,titleName,size,AppInfoJson FROM tbl_contentinfo "
          "WHERE titleId=?1 AND appFormatType=1 LIMIT 1";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 1, title_id, -1, SQLITE_STATIC) != SQLITE_OK ||
        (is_dlc && sqlite3_bind_text(stmt, 2, dir_name, -1, SQLITE_STATIC) != SQLITE_OK)) {
        set_error(err, err_size, "cannot query %s: %s", db_path, sqlite3_errmsg(db));
        if (stmt) sqlite3_finalize(stmt);
        sqlite3_close(db);
        return -1;
    }

    int step_rc = sqlite3_step(stmt);
    int rc = -1;
    if (step_rc == SQLITE_ROW) {
        rc = is_dlc ? fill_dlc_entry(stmt, found) : fill_app_entry(stmt, found);
        if (rc != 0) set_error(err, err_size, "database entry is malformed");
    } else if (step_rc == SQLITE_DONE) {
        set_error(err, err_size, "content is not present in the application database");
    } else {
        set_error(err, err_size, "cannot read %s: %s", db_path, sqlite3_errmsg(db));
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int app_mount_start(const char *title_id, const char *dir_name,
                    char *err, size_t err_size)
{
    if (!valid_title_id(title_id) || (dir_name && *dir_name && !valid_dir_name(dir_name))) {
        set_error(err, err_size, "invalid application or DLC id"); return -1;
    }
    mount_catalog_entry_t entry;
    if (find_catalog_entry(title_id, dir_name, &entry, err, err_size)) return -1;
    if (!entry.available) { set_error(err, err_size, "the BFS package file was not found"); return -1; }

    pthread_mutex_lock(&g_mount_mtx);
    if (g_dump_users) {
        set_error(err, err_size, "a dump is using the mount namespace");
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    saved_state_t old;
    struct stat state_st;
    if (stat(MOUNT_STATE, &state_st) == 0) {
        int state_rc = load_state(&old);
        if (state_rc == -2) {
            if (unlink(MOUNT_STATE) != 0 && errno != ENOENT) {
                set_error(err, err_size, "cannot clear prior-boot mount state: %s", strerror(errno));
                pthread_mutex_unlock(&g_mount_mtx); return -1;
            }
            write_log(g_log_path,
                      "Web UI: cleared prior-boot PPR state; saved units are not valid after reboot");
        } else if (state_rc == 0) {
            set_error(err, err_size, "%s is already mounted; unmount it first",
                      old.public.title[0] ? old.public.title : old.public.title_id);
            pthread_mutex_unlock(&g_mount_mtx); return -1;
        } else {
            set_error(err, err_size, "mount state is invalid or stale: %s", MOUNT_STATE);
            pthread_mutex_unlock(&g_mount_mtx); return -1;
        }
    } else if (errno != ENOENT) {
        set_error(err, err_size, "cannot inspect mount state: %s", strerror(errno));
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }

    package_geometry_t geometry;
    if (read_geometry(entry.package_path, &geometry, err, err_size)) {
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    uint32_t mount_mode;
    if (derive_mount_mode(&geometry, &mount_mode)) {
        set_error(err, err_size, "unsupported package content type 0x%x", geometry.content_type);
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    if ((!entry.is_dlc && geometry.content_type == 0x21) ||
        (entry.is_dlc && geometry.content_type != 0x21)) {
        set_error(err, err_size, "database/package content type mismatch");
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    package_mount_context_t mount_context;
    if (read_mount_context(entry.package_path, entry.content_id, &mount_context,
                           err, err_size)) {
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }

    saved_state_t state;
    memset(&state, 0, sizeof(state));
    state.public.active = 1;
    state.public.is_dlc = entry.is_dlc;
    snprintf(state.public.title_id, sizeof(state.public.title_id), "%s", entry.title_id);
    snprintf(state.public.dir_name, sizeof(state.public.dir_name), "%s", entry.dir_name);
    snprintf(state.public.content_id, sizeof(state.public.content_id), "%s", entry.content_id);
    snprintf(state.public.title, sizeof(state.public.title), "%s", entry.title);
    snprintf(state.public.package_path, sizeof(state.public.package_path), "%s", entry.package_path);
    snprintf(state.public.mount_dir, sizeof(state.public.mount_dir), "%s-%s",
             entry.title_id, entry.is_dlc ? "addcont0" : "app0");
    snprintf(state.public.mount_path, sizeof(state.public.mount_path), "%s/%s",
             SANDBOX_PATH, state.public.mount_dir);
    snprintf(state.outer_path, sizeof(state.outer_path), "%s", OUTER_MOUNT);
    state.mount_mode = mount_mode;
    state.stage1_unit = state.stage2_unit = -1;

    if (mkdir_one(SANDBOX_PATH) || mkdir_one(state.outer_path) ||
        mkdir_one(state.public.mount_path)) {
        set_error(err, err_size, "cannot create PPR mount directories: %s", strerror(errno));
        remove_empty_mount_dirs(&state);
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    if (directory_empty(state.outer_path) != 1 ||
        directory_empty(state.public.mount_path) != 1) {
        set_error(err, err_size, "a PPR mount directory is already in use");
        remove_empty_mount_dirs(&state);
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }

    char stage2_image[384];
    snprintf(stage2_image, sizeof(stage2_image), "%s/pfs_image.dat", state.outer_path);
    fs_api_t api;
    if (load_fs_api(&api, err, err_size)) {
        remove_empty_mount_dirs(&state);
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }

    /* Select the indexed ordinary HDD RIF before the protected PFS request. */
    char license_err[192] = {0};
    char license_path[160] = {0};
    int license_rc = npdrm_prepare_hdd_license(entry.content_id,
                                               license_path, sizeof(license_path),
                                               license_err, sizeof(license_err));
    if (license_rc == 0) {
        write_log(g_log_path, "Web UI: HDD RIF prepared for %s from %s",
                  entry.content_id, license_path);
    } else {
        /* An existing entitlement may still be registered by ShellCore, but
           a protected retail image can fail its NPDRM 0x201 request here. */
        write_log(g_log_path,
                  "Web UI: HDD RIF was not prepared for %s: %s",
                  entry.content_id, license_err);
    }

    SceFsMountPprPkgOpt opt;
    int rc = api.init_mount(&opt);
    if (rc < 0) {
        set_error(err, err_size, "sceFsInitMountPprPkgOpt: 0x%08x", (uint32_t)rc);
        dlclose(api.handle); remove_empty_mount_dirs(&state);
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    opt.stage1_img = entry.package_path;
    opt.stage2_mount_path = state.public.mount_path;
    opt.budgetid = "game";
    opt.stage1_arg = geometry.image_offset;
    opt.stage1_sblock_sel = geometry.outer_sblock;
    opt.stage1_tail_size = geometry.stage1_tail_size;
    opt.stage2_sblock_sel = geometry.stage2_sblock;
    opt.mount_mode = mount_mode;
    opt.package_flags = geometry.package_flags;
    opt.context_40 = (uint64_t)(uintptr_t)mount_context.eekpfs;
    opt.ppkg_qword_48 = (uint64_t)(uintptr_t)mount_context.content_id;
    opt.context_50 = mount_context.eekpfs_size;
    opt.sector_size = (uint32_t)geometry.sector_size;
    opt.stage1_mount_path = state.outer_path;
    opt.stage2_img = stage2_image;
    unsigned int stage1 = UINT32_MAX;
    int stage2 = -1;
    write_log(g_log_path,
              "Web UI: PPR mount %s type=0x%x finalized=%u key_lsb=%u alternate=%u mode=0x%x flags=0x%08x eekpfs=0x%x",
              entry.content_id, geometry.content_type, geometry.finalized,
               geometry.key_version_lsb, geometry.alternate_key_version,
               mount_mode, geometry.package_flags,
              mount_context.eekpfs_size);
    rc = api.mount(&opt, &stage1, &stage2);
    if (rc < 0 || stage1 > INT32_MAX || stage2 < 0) {
        if (license_rc != 0)
            set_error(err, err_size,
                      "sceFsMountPprPkg: 0x%08x (units %u/%d; RIF: %s)",
                      (uint32_t)rc, stage1, stage2, license_err);
        else
            set_error(err, err_size, "sceFsMountPprPkg: 0x%08x (units %u/%d)",
                      (uint32_t)rc, stage1, stage2);
        write_log(g_log_path, "Web UI: %s", err && err[0] ? err : "PPR mount failed");
        dlclose(api.handle); remove_empty_mount_dirs(&state);
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    state.stage1_unit = (int32_t)stage1;
    state.stage2_unit = stage2;
    if (save_state(&state)) {
        int undo_rc = unmount_with_api(&api, &state);
        if (undo_rc < 0) {
            if (save_state(&state) == 0) {
                set_error(err, err_size,
                          "mount succeeded but rollback failed (0x%08x); recovery state retained",
                          (uint32_t)undo_rc);
            } else {
                set_error(err, err_size,
                          "CRITICAL: mount succeeded, rollback failed (0x%08x), and state was not saved",
                          (uint32_t)undo_rc);
            }
        } else {
            set_error(err, err_size, "mount state could not be saved; mount was rolled back");
            remove_empty_mount_dirs(&state);
        }
        dlclose(api.handle); pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    dlclose(api.handle);
    write_log(g_log_path, "Web UI: mounted %s directly from BFS at %s",
              entry.content_id[0] ? entry.content_id : entry.title_id,
              state.public.mount_path);
    printf_notification("Mounted %s", entry.title[0] ? entry.title : entry.title_id);
    pthread_mutex_unlock(&g_mount_mtx);
    return 0;
}

int app_mount_stop(char *err, size_t err_size)
{
    pthread_mutex_lock(&g_mount_mtx);
    if (g_dump_users) {
        set_error(err, err_size, "mounted content is being dumped");
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    saved_state_t state;
    struct stat state_st;
    if (stat(MOUNT_STATE, &state_st) != 0) {
        if (errno == ENOENT)
            set_error(err, err_size, "nothing is mounted by this payload");
        else
            set_error(err, err_size, "cannot inspect the mount state: %s", strerror(errno));
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    int state_rc = load_state(&state);
    if (state_rc == -2) {
        if (unlink(MOUNT_STATE) != 0 && errno != ENOENT) {
            set_error(err, err_size, "cannot clear prior-boot mount state: %s", strerror(errno));
            pthread_mutex_unlock(&g_mount_mtx); return -1;
        }
        write_log(g_log_path,
                  "Web UI: cleared prior-boot PPR state without touching current mounts");
        pthread_mutex_unlock(&g_mount_mtx);
        return 0;
    }
    if (state_rc != 0) {
        set_error(err, err_size, "mount state is invalid or stale: %s", MOUNT_STATE);
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    int inner_live = mount_path_live(state.public.mount_path);
    int outer_live = mount_path_live(state.outer_path);
    if (inner_live == 0 && outer_live == 0) {
        if (unlink(MOUNT_STATE) != 0 && errno != ENOENT) {
            set_error(err, err_size, "both PPR mounts are absent, but state cleanup failed: %s",
                      strerror(errno));
            pthread_mutex_unlock(&g_mount_mtx); return -1;
        }
        remove_empty_mount_dirs(&state);
        write_log(g_log_path, "Web UI: cleared stale PPR state for %s; both mounts were already absent",
                  state.public.content_id);
        pthread_mutex_unlock(&g_mount_mtx);
        return 0;
    }
    if (inner_live < 0 || outer_live < 0 || (inner_live == 1 && outer_live == 0)) {
        set_error(err, err_size, "PPR mount state cannot be safely unmounted");
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    write_log(g_log_path, "Web UI: unmount PPR inner=%s (unit=%d) outer=%s (unit=%d)",
              state.public.mount_path, state.stage2_unit,
              state.outer_path, state.stage1_unit);
    fs_api_t api;
    if (load_fs_api(&api, err, err_size)) {
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    int rc = inner_live == 0
           ? unmount_one_stage(&api, state.outer_path, state.stage1_unit)
           : unmount_with_api(&api, &state);
    dlclose(api.handle);
    if (rc < 0) {
        set_error(err, err_size, "%s: 0x%08x",
                  inner_live == 0 ? "sceFsUmountGamePkg(outer)" : "sceFsUmountPprPkg",
                  (uint32_t)rc);
        write_log(g_log_path, "Web UI: PPR unmount failed: %s", err && err[0] ? err : "unknown error");
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    if (unlink(MOUNT_STATE) != 0 && errno != ENOENT) {
        set_error(err, err_size, "unmounted, but state cleanup failed: %s", strerror(errno));
        pthread_mutex_unlock(&g_mount_mtx); return -1;
    }
    (void)rmdir(state.public.mount_path);
    (void)rmdir(state.outer_path);
    write_log(g_log_path, "Web UI: unmounted %s", state.public.content_id);
    printf_notification("Unmounted %s",
                        state.public.title[0] ? state.public.title : state.public.title_id);
    pthread_mutex_unlock(&g_mount_mtx);
    return 0;
}
