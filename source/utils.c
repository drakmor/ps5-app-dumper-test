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
#include <ctype.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdarg.h>
#include <time.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <errno.h>
#include <limits.h>

#include "utils.h"
#include "archive_backup.h"
#include "dump_temp.h"
#include "fs_browse.h"

static copy_progress_t g_progress;
static pthread_mutex_t g_progress_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_progress_wake = PTHREAD_COND_INITIALIZER;
static pthread_t g_progress_thread;
static int g_progress_running;

static _Atomic(const char *) g_usb_homebrew = "";

/* ------------------------------------------------------------------ */
/*  In-memory log ring                                                 */
/* ------------------------------------------------------------------ */

static char     g_log_ring[LOG_RING_CAPACITY][LOG_LINE_MAX];
static unsigned g_log_ring_seq = 0;   /* sequence number of the newest line */
static pthread_mutex_t g_log_ring_mtx = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ */
/*  Cooperative abort                                                  */
/* ------------------------------------------------------------------ */

static atomic_int g_abort_requested = 0;

atomic_int g_enable_logging = 1;
char g_log_path[512] = {0};
static pthread_mutex_t g_log_path_mtx = PTHREAD_MUTEX_INITIALIZER;

void log_ring_push(const char *line)
{
    if (!line || !*line) return;

    pthread_mutex_lock(&g_log_ring_mtx);
    g_log_ring_seq++;
    char *slot = g_log_ring[g_log_ring_seq % LOG_RING_CAPACITY];
    strncpy(slot, line, LOG_LINE_MAX - 1);
    slot[LOG_LINE_MAX - 1] = '\0';

    /* newlines would break the one-line-per-entry contract of the UI */
    for (char *p = slot; *p; p++)
        if (*p == '\n' || *p == '\r') *p = ' ';

    pthread_mutex_unlock(&g_log_ring_mtx);
}

unsigned log_ring_seq(void)
{
    pthread_mutex_lock(&g_log_ring_mtx);
    unsigned seq = g_log_ring_seq;
    pthread_mutex_unlock(&g_log_ring_mtx);
    return seq;
}

void log_ring_walk(unsigned since, log_line_cb cb, void *ctx)
{
    if (!cb) return;

    pthread_mutex_lock(&g_log_ring_mtx);
    unsigned newest = g_log_ring_seq;
    unsigned oldest = (newest > LOG_RING_CAPACITY) ? newest - LOG_RING_CAPACITY + 1 : 1;
    if (since + 1 > oldest) oldest = since + 1;

    for (unsigned seq = oldest; seq <= newest; seq++) {
        char copy[LOG_LINE_MAX];
        strncpy(copy, g_log_ring[seq % LOG_RING_CAPACITY], sizeof(copy) - 1);
        copy[sizeof(copy) - 1] = '\0';

        pthread_mutex_unlock(&g_log_ring_mtx);
        cb(ctx, seq, copy);
        pthread_mutex_lock(&g_log_ring_mtx);
    }
    pthread_mutex_unlock(&g_log_ring_mtx);
}

void request_abort(void) { atomic_store_explicit(&g_abort_requested, 1, memory_order_relaxed); }
void clear_abort(void)   { atomic_store_explicit(&g_abort_requested, 0, memory_order_relaxed); }
int  abort_requested(void) { return atomic_load_explicit(&g_abort_requested, memory_order_relaxed); }

int find_usb_and_setup(void)
{
    static const char *const homebrew_paths[] = {
        "/mnt/usb0/homebrew", "/mnt/usb1/homebrew", "/mnt/usb2/homebrew", "/mnt/usb3/homebrew",
        "/mnt/usb4/homebrew", "/mnt/usb5/homebrew", "/mnt/usb6/homebrew", "/mnt/usb7/homebrew"
    };
    int selected = -1;
    int readonly = -1;

    for (size_t i = 0; i < sizeof(homebrew_paths) / sizeof(*homebrew_paths); i++) {
        char root[32], config[128], probe[128];
        struct statfs fs;
        const char *homebrew = homebrew_paths[i];

        snprintf(root, sizeof(root), "/mnt/usb%zu", i);
        if (statfs(root, &fs) != 0 || strcmp(fs.f_mntonname, root) != 0) continue;
        snprintf(config, sizeof(config), "%s/config.ini", homebrew);

        char output[128];
        if (fs_prepare_subdir(root, "homebrew", output, sizeof(output)) != 0) continue;
        if (readonly < 0 && file_exists(config)) readonly = (int)i;
        int fd = open_dump_temp(config, probe, sizeof(probe));
        if (fd < 0) continue;
        ssize_t written = write(fd, "1", 1);
        int close_rc = close(fd);
        unlink(probe);

        if (written == 1 && close_rc == 0) {
            selected = (int)i;
            break;
        }
    }

    int index = selected >= 0 ? selected : readonly;
    if (index < 0) return -1;

    const char *homebrew = homebrew_paths[index];
    atomic_store(&g_usb_homebrew, homebrew);
    char path[128];
    snprintf(path, sizeof(path), "%s/log.txt", homebrew);
    pthread_mutex_lock(&g_log_path_mtx);
    if (!g_log_path[0]) snprintf(g_log_path, sizeof(g_log_path), "%s", path);
    pthread_mutex_unlock(&g_log_path_mtx);

    if (selected < 0) {
        printf_notification("USB (read-only fallback): %s", homebrew);
    } else if (config_path(path, sizeof(path)) == 0 && !file_exists(path)) {
        dumper_config_t defaults;
        config_defaults(&defaults);
        (void)config_save(&defaults);
    }
    write_log(g_log_path, "USB detected at %s", homebrew);
    return index;
}

const char *detect_fs_type(const char *mountpoint)
{
    struct statfs fs;
    if (mountpoint && statfs(mountpoint, &fs) == 0) {
        if (!strcmp(fs.f_fstypename, "exfatfs")) return "exFAT";
        if (!strcmp(fs.f_fstypename, "msdosfs")) return "FAT32";
        if (!strcmp(fs.f_fstypename, "ntfs")) return "NTFS";
        if (!strcmp(fs.f_fstypename, "ufs")) return "UFS";
    }
    return "unknown";
}

void debug_list_usbs(void) {
    FILE *fp = popen("mount | grep usb", "r");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        printf_notification("Mounted USB: %s", line);
    }
    pclose(fp);
}

const char* get_usb_homebrew_path(void) {
    return atomic_load(&g_usb_homebrew);
}

int read_decrypter_config(void)
{
    dumper_config_t cfg;
    config_load(&cfg);
    return cfg.enable_decrypter;
}

int read_logging_config(void)
{
    dumper_config_t cfg;
    config_load(&cfg);
    return cfg.enable_logging;
}

int read_backport_config(void)
{
    dumper_config_t cfg;
    config_load(&cfg);
    return cfg.enable_backport;
}

int read_elf2fself_config(void)
{
    dumper_config_t cfg;
    config_load(&cfg);
    return cfg.enable_elf2fself;
}

static int parse_config_int(const char *text, int fallback)
{
    if (!text) return fallback;

    char *end = NULL;
    errno = 0;
    long parsed = strtol(text, &end, 10);
    if (errno || end == text || parsed < INT_MIN || parsed > INT_MAX)
        return fallback;
    while (*end && isspace((unsigned char)*end)) end++;
    return *end ? fallback : (int)parsed;
}

int read_split_config(void)
{
    dumper_config_t cfg;
    config_load(&cfg);
    return cfg.split;
}

/* ------------------------------------------------------------------ */
/*  Configuration                                                      */
/* ------------------------------------------------------------------ */

void config_defaults(dumper_config_t *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->enable_decrypter   = 1;
    cfg->enable_backport    = 0;
    cfg->ps4_backport_level = 4;
    cfg->ps5_backport_level = 1;
    cfg->enable_elf2fself   = 0;
    cfg->enable_logging     = 1;
    cfg->enable_compression = 0;
    cfg->split              = 3;
    cfg->enable_webui       = 1;
    cfg->web_port           = 8081;   /* 8080 usually belongs to websrv */
    cfg->auto_start         = 0;
    strncpy(cfg->dump_subdir, "homebrew", sizeof(cfg->dump_subdir) - 1);
}

int config_path(char *out, size_t out_size)
{
    if (!out || !out_size) return -1;
    const char *homebrew = get_usb_homebrew_path();
    if (!*homebrew) {
        out[0] = '\0';
        return -1;
    }
    int length = snprintf(out, out_size, "%s/config.ini", homebrew);
    return length < 0 || (size_t)length >= out_size ? -1 : 0;
}

static int config_split_line(char *line, char **key, char **value)
{
    char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == ';' || *p == '#' || *p == '\n' || *p == '\r' || *p == '\0') return -1;

    char *eq = strchr(p, '=');
    if (!eq) return -1;
    *eq = '\0';

    char *k_end = eq;
    while (k_end > p && (k_end[-1] == ' ' || k_end[-1] == '\t')) k_end--;
    *k_end = '\0';
    if (!*p) return -1;

    char *v = eq + 1;
    while (*v == ' ' || *v == '\t') v++;

    char *v_end = v + strlen(v);
    while (v_end > v && (v_end[-1] == '\n' || v_end[-1] == '\r' ||
                         v_end[-1] == ' '  || v_end[-1] == '\t')) v_end--;
    *v_end = '\0';

    /* A quoted path may contain comment characters and leading or trailing spaces. */
    if (*v == '"' && v_end > v + 1 && v_end[-1] == '"') {
        v_end[-1] = '\0';
        *key = p;
        *value = v + 1;
        return 0;
    }
    char *c = strpbrk(v, ";#");
    if (c) {
        char *e = c;
        while (e > v && (e[-1] == ' ' || e[-1] == '\t')) e--;
        *e = '\0';
    }

    *key = p;
    *value = v;
    return 0;
}

static int clamp_int(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }

void config_load(dumper_config_t *cfg)
{
    if (!cfg) return;
    config_defaults(cfg);

    char path[512];
    if (config_path(path, sizeof(path)) != 0) return;

    FILE *f = fopen(path, "r");
    if (!f) return;

    char line[256], *key, *val;
    while (fgets(line, sizeof(line), f)) {
        if (config_split_line(line, &key, &val) != 0) continue;

        if      (!strcmp(key, "enable_decrypter"))   cfg->enable_decrypter   = parse_config_int(val, cfg->enable_decrypter) ? 1 : 0;
        else if (!strcmp(key, "enable_backport"))    cfg->enable_backport    = parse_config_int(val, cfg->enable_backport) ? 1 : 0;
        else if (!strcmp(key, "ps4_backport_level")) cfg->ps4_backport_level = clamp_int(parse_config_int(val, cfg->ps4_backport_level), 1, 6);
        else if (!strcmp(key, "ps5_backport_level")) cfg->ps5_backport_level = clamp_int(parse_config_int(val, cfg->ps5_backport_level), 1, 10);
        else if (!strcmp(key, "enable_elf2fself"))   cfg->enable_elf2fself   = parse_config_int(val, cfg->enable_elf2fself) ? 1 : 0;
        else if (!strcmp(key, "enable_logging"))     cfg->enable_logging     = parse_config_int(val, cfg->enable_logging) ? 1 : 0;
        else if (!strcmp(key, "enable_compression")) cfg->enable_compression = parse_config_int(val, cfg->enable_compression) ? 1 : 0;
        else if (!strcmp(key, "split"))              cfg->split              = clamp_int(parse_config_int(val, cfg->split), 0, 3);
        else if (!strcmp(key, "enable_webui"))       cfg->enable_webui       = parse_config_int(val, cfg->enable_webui) ? 1 : 0;
        else if (!strcmp(key, "web_port"))           cfg->web_port           = clamp_int(parse_config_int(val, cfg->web_port), 1024, 65535);
        else if (!strcmp(key, "auto_start"))         cfg->auto_start         = parse_config_int(val, cfg->auto_start) ? 1 : 0;
        else if (!strcmp(key, "dump_subdir") && fs_path_is_safe(val)) {
            strncpy(cfg->dump_subdir, val, sizeof(cfg->dump_subdir) - 1);
            cfg->dump_subdir[sizeof(cfg->dump_subdir) - 1] = '\0';
        }
    }
    fclose(f);
}

int config_save(const dumper_config_t *cfg)
{
    if (!cfg || !fs_path_is_safe(cfg->dump_subdir)) return -1;

    char path[512], temp[512];
    if (config_path(path, sizeof(path)) != 0) return -1;

    int fd = open_dump_temp(path, temp, sizeof(temp));
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(temp);
        return -1;
    }
    (void)fchmod(fd, 0644);

    int written = fprintf(f,
        "; PS5 App Dumper Config\n"
        "; Managed by the web UI - hand edits are picked up on the next start.\n"
        "\n"
        "; === Web UI ===\n"
        "; enable_webui = 1 -> serve the web interface (default)\n"
        "; enable_webui = 0 -> headless, dump the running app right away\n"
        "; auto_start   = 1 -> dump immediately even when the web UI is enabled\n"
        "; web_port          -> first TCP port tried for the web interface (default 8081)\n"
        "enable_webui = %d\n"
        "auto_start = %d\n"
        "web_port = %d\n"
        "\n"
        "; === Destination ===\n"
        "; dump_subdir -> folder below the mount point that receives the dump\n"
        "dump_subdir = \"%s\"\n"
        "\n"
        "; === Decrypt App ===\n"
        "; enable_decrypter = 1  -> decrypt ELF files (default)\n"
        "; enable_decrypter = 0  -> disable decryption\n"
        "enable_decrypter = %d\n"
        "\n"
        "; === Backport Options PS4/PS5 ===\n"
        "; enable_backport = 1 -> enable SDK patching\n"
        "; enable_backport = 0 -> disable SDK patching (default)\n"
        "; ps4_backport_level = 1-6 -> predefined SDK pair (default: 4 (PS4 9.00) )\n"
        "; ps5_backport_level = 1-10 -> predefined SDK pair (default: 1 (PS5 1.00) )\n"
        "; >>>> BACKPORTING IS FOR ADVANCED USERS MAY NOT WORK <<<<\n"
        "enable_backport = %d\n"
        "ps4_backport_level = %d\n"
        "ps5_backport_level = %d\n"
        "\n"
        "; === FSELF Files ===\n"
        "; enable_elf2fself = 1 -> enable fself ELF files\n"
        "; enable_elf2fself = 0 -> disable fself (default)\n"
        "enable_elf2fself = %d\n"
        "\n"
        "; === Logging ===\n"
        "; enable_logging = 1 -> write log.txt (default)\n"
        "; enable_logging = 0 -> disable logging\n"
        "enable_logging = %d\n"
        "\n"
        "; === Compression ===\n"
        "; enable_compression = 1 -> stream the backup directly into a universal ZIP64 archive\n"
        "; enable_compression = 0 -> keep normal folders (default)\n"
        "; A failed or stopped backup removes the incomplete .zip.partial file.\n"
        "enable_compression = %d\n"
        "\n"
        "; === PS4 Split Mode ===\n"
        "; 0 = no split (CUSAxxxxx/)\n"
        "; 1 = app only (CUSAxxxxx-app/)\n"
        "; 2 = patch only (CUSAxxxxx-patch/)\n"
        "; 3 = both split (CUSAxxxxx-app/ + CUSAxxxxx-patch/)\n"
        "split = %d\n",
        cfg->enable_webui, cfg->auto_start, cfg->web_port,
        cfg->dump_subdir,
        cfg->enable_decrypter,
        cfg->enable_backport, cfg->ps4_backport_level, cfg->ps5_backport_level,
        cfg->enable_elf2fself,
        cfg->enable_logging,
        cfg->enable_compression,
        cfg->split);

    int ok = written >= 0 && fflush(f) == 0 && fsync(fd) == 0;
    if (fclose(f) != 0) ok = 0;
    if (ok && rename(temp, path) == 0) return 0;
    unlink(temp);
    return -1;
}

int dir_exists(const char *path)
{
    struct stat st;
    return (stat(path, &st) == 0 && S_ISDIR(st.st_mode));
}

int file_exists(const char *path)
{
    struct stat st;
    return (stat(path, &st) == 0 && S_ISREG(st.st_mode));
}

static int mkdir_if_missing(const char *path)
{
    if (mkdir(path, 0777) == 0) return 0;
    if (errno != EEXIST) return -1;
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    if (S_ISDIR(st.st_mode)) return 0;
    errno = ENOTDIR;
    return -1;
}

int mkdirs(const char *path)
{
    if (!path || !*path) {
        errno = EINVAL;
        return -1;
    }

    char tmp[PATH_MAX];
    size_t len = strnlen(path, sizeof(tmp));
    if (len >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(tmp, path, len + 1);

    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (mkdir_if_missing(tmp) != 0) return -1;
        *p = '/';
    }
    return mkdir_if_missing(tmp);
}

void set_log_path(const char *path)
{
    pthread_mutex_lock(&g_log_path_mtx);
    snprintf(g_log_path, sizeof(g_log_path), "%s", path);
    pthread_mutex_unlock(&g_log_path_mtx);
}

void get_log_path(char *path, size_t size)
{
    pthread_mutex_lock(&g_log_path_mtx);
    snprintf(path, size, "%s", g_log_path);
    pthread_mutex_unlock(&g_log_path_mtx);
}

int write_log(const char *log_file_path, const char *fmt, ...)
{
    char msg[LOG_LINE_MAX];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    /* the ring backs the live console of the web UI and stays alive even
       when file logging is turned off */
    log_ring_push(msg);

    if (!g_enable_logging || !log_file_path) return 0;
    char path[sizeof(g_log_path)];
    if (log_file_path == g_log_path) {
        get_log_path(path, sizeof(path));
        log_file_path = path;
    }
    if (!log_file_path[0]) return 0;

    FILE *f = fopen(log_file_path, "a");
    if (!f) return -1;

    char timestamp[64];
    time_t t = time(NULL);
    struct tm tm;
    if (!localtime_r(&t, &tm) ||
        strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", &tm) == 0)
        snprintf(timestamp, sizeof(timestamp), "%lld", (long long)t);

    int written = fprintf(f, "[%s] %s\n", timestamp, msg);
    int close_rc = fclose(f);
    return written >= 0 && close_rc == 0 ? 0 : -1;
}

void printf_notification(const char *fmt, ...)
{
    SceNotificationRequest noti;
    memset(&noti, 0, sizeof(noti));

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(noti.message, sizeof(noti.message), fmt, ap);
    va_end(ap);

    noti.type = 0;
    noti.use_icon_image_uri = 1;
    noti.target_id = -1;
    strncpy(noti.uri, "cxml://psnotification/tex_icon_system", sizeof(noti.uri)-1);

    sceKernelSendNotificationRequest(0, &noti, sizeof(noti), 0);
    printf("%s\n", noti.message);
    log_ring_push(noti.message);
}

int read_npwr_id(const char *npbind_path, char *npwr_out, size_t out_size)
{
    if (!npbind_path || !npwr_out || out_size == 0) return -1;

    FILE *fp = fopen(npbind_path, "rb");
    if (!fp) return -1;

    unsigned char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);

    for (size_t i = 0; i + 12 <= n; i++) {
        if (memcmp(buf + i, "NPWR", 4) != 0) continue;
        size_t end = i + 4;
        while (end < n && isdigit(buf[end])) end++;
        if (end < i + 9 || n - end < 3 || buf[end] != '_' ||
            !isdigit(buf[end + 1]) || !isdigit(buf[end + 2])) continue;
        size_t length = end + 3 - i;
        if (length >= out_size) continue;
        memcpy(npwr_out, buf + i, length);
        npwr_out[length] = '\0';
        return 0;
    }

    return -1;
}

#define COPY_BUFFER_SIZE 0x100000

static int fs_nread(int fd, void *buf, size_t n)
{
    unsigned char *p = buf;
    size_t done = 0;

    while (done < n) {
        ssize_t r = read(fd, p + done, n - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)r;
    }
    return 0;
}

static int fs_nwrite(int fd, const void *buf, size_t n)
{
    const unsigned char *p = buf;
    size_t done = 0;

    while (done < n) {
        ssize_t r = write(fd, p + done, n - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)r;
    }
    return 0;
}

static int fs_ncopy(int fd_in, int fd_out, uint64_t size,
                    const char *src, const char *dst)
{
    size_t capacity = size < COPY_BUFFER_SIZE ? (size_t)size : COPY_BUFFER_SIZE;
    unsigned char *buf;
    uint64_t copied = 0;

    if (capacity == 0) return 0;
    buf = malloc(capacity);
    if (!buf) {
        write_log(g_log_path, "Copy buffer allocation failed: %s -> %s", src, dst);
        return -1;
    }

    while (copied < size) {
        if (abort_requested()) {
            errno = ECANCELED;
            free(buf);
            return -1;
        }

        uint64_t remaining = size - copied;
        size_t n = remaining < capacity ? (size_t)remaining : capacity;

        if (fs_nread(fd_in, buf, n) != 0) {
            int saved_errno = errno;
            write_log(g_log_path, "Copy read failed: %s at offset %llu (errno=0x%x)",
                      src, (unsigned long long)copied, saved_errno);
            free(buf);
            errno = saved_errno;
            return -2;
        }
        if (fs_nwrite(fd_out, buf, n) != 0) {
            int saved_errno = errno;
            write_log(g_log_path, "Copy write failed: %s at offset %llu (errno=0x%x)",
                      dst, (unsigned long long)copied, saved_errno);
            free(buf);
            errno = saved_errno;
            return -1;
        }

        copy_progress_add(n);
        copied += n;
    }
    free(buf);
    return 0;
}

static int fs_copy_file_ex(const char *src, const char *dst, int *source_error)
{
    if (source_error) *source_error = 0;
    int archive_rc = archive_backup_route_file(src, dst);
    if (archive_rc != ARCHIVE_BACKUP_NOT_ACTIVE) {
        if (archive_rc != 0) {
            int saved_errno = errno;
            write_log(g_log_path, "Copy archive failed: %s -> %s (errno=0x%x)", src, dst, saved_errno);
            errno = saved_errno;
        }
        return archive_rc;
    }

    int src_fd = open(src, O_RDONLY | O_NONBLOCK);
    if (src_fd < 0) {
        int saved_errno = errno;
        write_log(g_log_path, "Copy open source failed: %s (errno=0x%x)", src, saved_errno);
        if (source_error) *source_error = saved_errno;
        errno = saved_errno;
        return -1;
    }

    char temp_path[PATH_MAX];
    struct stat st;
    int stat_rc = fstat(src_fd, &st);
    if (stat_rc != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        int saved_errno = stat_rc != 0 ? errno : EINVAL;
        write_log(g_log_path, "Copy source stat failed: %s (errno=0x%x)", src, saved_errno);
        close(src_fd);
        if (source_error) *source_error = saved_errno;
        errno = saved_errno;
        return -1;
    }
    int dst_fd = open_dump_temp(dst, temp_path, sizeof(temp_path));
    if (dst_fd < 0) {
        int saved_errno = errno;
        write_log(g_log_path, "Copy open destination failed: %s (errno=0x%x)", dst, saved_errno);
        close(src_fd);
        errno = saved_errno;
        return -1;
    }
    (void)fchmod(dst_fd, (st.st_mode & 0777) | 0600);
    copy_progress_set_file(src);

    int rc = fs_ncopy(src_fd, dst_fd, (uint64_t)st.st_size, src, dst);
    int copy_errno = errno;
    int close_rc = close(dst_fd);
    int close_errno = errno;
    close(src_fd);
    int rename_rc = -1;
    if (rc == 0 && close_rc == 0 && !abort_requested())
        rename_rc = rename(temp_path, dst);
    int rename_errno = errno;
    if (rc == 0 && close_rc == 0 && rename_rc == 0)
        return 0;
    int saved_errno = abort_requested() ? ECANCELED :
                      rc != 0 ? copy_errno : close_rc != 0 ? close_errno : rename_errno;
    if (rc == -2 && close_rc == 0 && !abort_requested() && source_error)
        *source_error = saved_errno;
    if (rc == 0 && !abort_requested())
        write_log(g_log_path, "Copy %s failed: %s (errno=0x%x)",
                  close_rc != 0 ? "close destination" : "rename destination", dst, saved_errno);
    unlink(temp_path);
    errno = saved_errno;
    return -1;
}

int fs_copy_file(const char *src, const char *dst)
{
    return fs_copy_file_ex(src, dst, NULL);
}

int copy_file_track(const char *src, const char *dst)
{
    return fs_copy_file(src, dst);
}

/* Preserve the tree layout when the game's mounted source cannot be read.
   A destination error must still fail the dump. */
static int copy_file_or_placeholder(const char *src, const char *dst, unsigned *placeholders)
{
    int source_error = 0;
    copy_progress_set_file(src);
    if (fs_copy_file_ex(src, dst, &source_error) == 0) return 0;
    if (!source_error || abort_requested()) return -1;

    char temp_path[PATH_MAX];
    int out = open_dump_temp(dst, temp_path, sizeof(temp_path));
    if (out < 0) {
        int saved_errno = errno;
        write_log(g_log_path, "Copy placeholder open failed: %s (errno=0x%x)", dst, saved_errno);
        errno = saved_errno;
        return -1;
    }
    int close_rc = close(out);
    int close_errno = errno;
    int rename_rc = close_rc == 0 ? rename(temp_path, dst) : -1;
    if (close_rc != 0 || rename_rc != 0) {
        int saved_errno = errno;
        if (close_rc != 0) saved_errno = close_errno;
        write_log(g_log_path, "Copy placeholder %s failed: %s (errno=0x%x)",
                  close_rc != 0 ? "close" : "rename", dst, saved_errno);
        unlink(temp_path);
        errno = saved_errno;
        return -1;
    }
    write_log(g_log_path,
              "WARNING: unreadable source saved as zero-byte placeholder: %s -> %s (source errno=0x%x)",
              src, dst, source_error);
    if (placeholders) (*placeholders)++;
    return 0;
}

/* Returns the next entry other than "." and ".."; errno is set only on error. */
static struct dirent *next_entry(DIR *dir)
{
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry || (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")))
            return entry;
    }
}

static int copy_dir(const char *src, const char *dst, copy_dir_filter_t filter,
                    unsigned *placeholders)
{
    DIR *dir = opendir(src);
    if (!dir) {
        int saved_errno = errno;
        write_log(g_log_path, "Copy open directory failed: %s (errno=0x%x)", src, saved_errno);
        errno = saved_errno;
        return -1;
    }

    int rc = mkdir_if_missing(dst);
    if (rc != 0) {
        int saved_errno = errno;
        write_log(g_log_path, "Copy create directory failed: %s (errno=0x%x)", dst, saved_errno);
        errno = saved_errno;
    }
    struct dirent *entry;
    char src_path[PATH_MAX], dst_path[PATH_MAX];
    while (rc == 0) {
        if (abort_requested() || archive_backup_failed()) {
            errno = abort_requested() ? ECANCELED : EIO;
            rc = -1;
            break;
        }
        entry = next_entry(dir);
        if (!entry) {
            if (errno) {
                int saved_errno = errno;
                write_log(g_log_path, "Copy read directory failed: %s (errno=0x%x)", src, saved_errno);
                errno = saved_errno;
                rc = -1;
            }
            break;
        }
        if (snprintf(src_path, sizeof(src_path), "%s/%s", src, entry->d_name) >=
                (int)sizeof(src_path) ||
            snprintf(dst_path, sizeof(dst_path), "%s/%s", dst, entry->d_name) >=
                (int)sizeof(dst_path)) {
            errno = ENAMETOOLONG;
            write_log(g_log_path, "Copy path too long in directory: %s (errno=0x%x)", src, ENAMETOOLONG);
            errno = ENAMETOOLONG;
            rc = -1;
            break;
        }

        struct stat st;
        if (lstat(src_path, &st) != 0) {
            int saved_errno = errno;
            write_log(g_log_path, "Copy source stat failed: %s (errno=0x%x)", src_path, saved_errno);
            if (placeholders && entry->d_type == DT_REG && !abort_requested()) {
                if (copy_file_or_placeholder(src_path, dst_path, placeholders) == 0) continue;
                saved_errno = errno;
            }
            errno = saved_errno;
            rc = -1;
            break;
        }
        int is_directory = S_ISDIR(st.st_mode);
        if (!is_directory && !S_ISREG(st.st_mode)) continue;
        if (filter) {
            int decision = filter(src_path, is_directory);
            if (decision < 0) {
                int saved_errno = errno;
                write_log(g_log_path, "Copy source filter failed: %s (errno=0x%x)", src_path, saved_errno);
                errno = saved_errno;
                rc = -1;
                break;
            }
            if (decision > 0) continue;
        }
        rc = is_directory ? copy_dir(src_path, dst_path, filter, placeholders)
             : placeholders ? copy_file_or_placeholder(src_path, dst_path, placeholders)
                            : copy_file_track(src_path, dst_path);
    }

    int saved_errno = errno;
    if (closedir(dir) != 0 && rc == 0) {
        saved_errno = errno;
        write_log(g_log_path, "Copy close directory failed: %s (errno=0x%x)", src, saved_errno);
        errno = saved_errno;
        return -1;
    }
    if (rc != 0) errno = saved_errno;
    return rc;
}

int copy_dir_recursive_filtered(const char *src, const char *dst, copy_dir_filter_t filter)
{
    if (mkdirs(dst) != 0) return -1;
    return copy_dir(src, dst, filter, NULL);
}

int copy_dir_recursive_filtered_lenient(const char *src, const char *dst,
                                         copy_dir_filter_t filter, unsigned *placeholders)
{
    if (!placeholders) { errno = EINVAL; return -1; }
    *placeholders = 0;
    if (mkdirs(dst) != 0) return -1;
    return copy_dir(src, dst, filter, placeholders);
}

int copy_dir_recursive_tracked(const char *src, const char *dst)
{
    return copy_dir_recursive_filtered(src, dst, NULL);
}

int size_walker_filtered(const char *path, size_t *acc, int cancellable,
                         copy_dir_filter_t filter)
{
    DIR *dir = opendir(path);
    if (!dir) return -1;

    int rc = 0;
    struct dirent *entry;
    char child[PATH_MAX];
    while ((entry = next_entry(dir)) != NULL) {
        if (cancellable && abort_requested()) {
            errno = ECANCELED;
            rc = -1;
            break;
        }
        if (snprintf(child, sizeof(child), "%s/%s", path, entry->d_name) >= (int)sizeof(child)) {
            errno = ENAMETOOLONG;
            rc = -1;
            break;
        }
        struct stat st;
        if (lstat(child, &st) != 0) {
            rc = -1;
            break;
        }
        if (filter && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) {
            int decision = filter(child, S_ISDIR(st.st_mode));
            if (decision < 0) { rc = -1; break; }
            if (decision > 0) continue;
        }
        if (S_ISDIR(st.st_mode)) {
            rc = size_walker_filtered(child, acc, cancellable, filter);
            if (rc != 0) break;
        } else if (S_ISREG(st.st_mode) && st.st_size >= 0) {
            uint64_t bytes = (uint64_t)st.st_size;
            *acc = bytes > SIZE_MAX - *acc ? SIZE_MAX : *acc + (size_t)bytes;
        }
    }
    if (!entry && errno) rc = -1;
    int saved_errno = errno;
    if (closedir(dir) != 0 && rc == 0) return -1;
    if (rc != 0) errno = saved_errno;
    return rc;
}

int size_walker(const char *path, size_t *acc, int cancellable)
{
    return size_walker_filtered(path, acc, cancellable, NULL);
}

void copy_progress_reset(uint64_t total)
{
    pthread_mutex_lock(&g_progress_mtx);
    g_progress = (copy_progress_t){ .total_bytes = total, .started = time(NULL) };
    pthread_mutex_unlock(&g_progress_mtx);
}

void copy_progress_add_total(uint64_t bytes)
{
    pthread_mutex_lock(&g_progress_mtx);
    g_progress.total_bytes = bytes > UINT64_MAX - g_progress.total_bytes
        ? UINT64_MAX : g_progress.total_bytes + bytes;
    pthread_mutex_unlock(&g_progress_mtx);
}

void copy_progress_add(uint64_t bytes)
{
    pthread_mutex_lock(&g_progress_mtx);
    g_progress.copied_bytes = bytes > UINT64_MAX - g_progress.copied_bytes
        ? UINT64_MAX : g_progress.copied_bytes + bytes;
    pthread_mutex_unlock(&g_progress_mtx);
}

void copy_progress_set_file(const char *file)
{
    pthread_mutex_lock(&g_progress_mtx);
    snprintf(g_progress.file, sizeof(g_progress.file), "%s", file);
    pthread_mutex_unlock(&g_progress_mtx);
}

void copy_progress_snapshot(copy_progress_t *out)
{
    pthread_mutex_lock(&g_progress_mtx);
    *out = g_progress;
    pthread_mutex_unlock(&g_progress_mtx);
}

static void notify_progress(const copy_progress_t *progress)
{
    if (!progress->total_bytes || !progress->started) return;
    uint64_t remaining = progress->copied_bytes < progress->total_bytes
        ? progress->total_bytes - progress->copied_bytes : 0;
    double elapsed = difftime(time(NULL), progress->started);
    double speed = elapsed > 0 ? (double)progress->copied_bytes / (1024.0 * 1024.0 * elapsed) : 0;
    double seconds = speed > 0 ? (double)remaining / (1024.0 * 1024.0 * speed) : 0;
    int eta = seconds > INT_MAX ? INT_MAX : (int)seconds;
    int pct = remaining == 0 ? 100 : (int)(100.0 * progress->copied_bytes / progress->total_bytes);
    double copied_gb = (double)progress->copied_bytes / (1024.0 * 1024.0 * 1024.0);
    double total_gb = (double)progress->total_bytes / (1024.0 * 1024.0 * 1024.0);
    printf_notification(
        "Copying: %s\nProgress: %d%%\n%.2fGB of %.2fGB\nAverage speed: %.2f MB/s\nETA: %02d:%02d:%02d",
        progress->file, pct, copied_gb, total_gb, speed, eta / 3600, eta / 60 % 60, eta % 60);
    if (g_enable_logging)
        write_log(g_log_path, "Progress: %d%% Copied: %.2f/%.2f GB Average speed: %.2f MB/s ETA: %02d:%02d:%02d",
                  pct, copied_gb, total_gb, speed, eta / 3600, eta / 60 % 60, eta % 60);
}

static void *progress_status_func(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&g_progress_mtx);
    while (g_progress_running) {
        struct timespec deadline;
        if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) break;
        deadline.tv_sec += 7;
        int status = pthread_cond_timedwait(&g_progress_wake, &g_progress_mtx, &deadline);
        if (status != 0 && status != ETIMEDOUT) break;
        if (!g_progress_running || status != ETIMEDOUT) continue;
        copy_progress_t snapshot = g_progress;
        pthread_mutex_unlock(&g_progress_mtx);
        notify_progress(&snapshot);
        pthread_mutex_lock(&g_progress_mtx);
    }
    pthread_mutex_unlock(&g_progress_mtx);
    return NULL;
}

int copy_progress_start(void)
{
    pthread_mutex_lock(&g_progress_mtx);
    g_progress_running = 1;
    int rc = pthread_create(&g_progress_thread, NULL, progress_status_func, NULL);
    if (rc != 0) g_progress_running = 0;
    pthread_mutex_unlock(&g_progress_mtx);
    return rc;
}

void copy_progress_stop(void)
{
    pthread_mutex_lock(&g_progress_mtx);
    int running = g_progress_running;
    g_progress_running = 0;
    pthread_cond_signal(&g_progress_wake);
    pthread_mutex_unlock(&g_progress_mtx);
    if (running) pthread_join(g_progress_thread, NULL);
}
