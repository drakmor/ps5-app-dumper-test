/* GPU decryption runner for firmware 14.xx. The helper is built from the
   dumper14xx selfprobe sources and delivered to the local elfldr. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <ps5/kernel.h>

#include "app_scan.h"
#include "app_launch.h"
#include "elf_section_fixup.h"
#include "elf2fself.h"
#include "gpudec.h"
#include "ps4_backport.h"
#include "ps5_backport.h"
#include "utils.h"

#define USED_FILE GPUDEC_WORK "/last-boot"
#define QUIET_MAX 400
#define ELFLDR_PORT 9021
#define RESULT_IO_CHUNK 0x40000

extern const unsigned char gpudec_elf[];
extern const size_t gpudec_elf_len;
static int g_failed, g_runs;

int gpudec_available(void) { return gpudec_firmware(kernel_get_fw_version() >> 16); }

int gpudec_game_running(void)
{
    /* Match the helper's game check before spending time copying a title. */
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size > SIZE_MAX - 0x4000) return 0;
    size += 0x4000;
    unsigned char *buf = malloc(size);
    if (!buf) return 0;
    int found = 0;
    if (sysctl(mib, 4, buf, &size, NULL, 0) == 0) {
        for (size_t off = 0; off + 460 < size; ) {
            int record;
            memcpy(&record, buf + off, sizeof(record));
            if (record <= 0 || (size_t)record > size - off) break;
            if (record >= 447 + (int)sizeof("eboot.bin") &&
                !memcmp(buf + off + 447, "eboot.bin", sizeof("eboot.bin"))) { found = 1; break; }
            off += (size_t)record;
        }
    }
    free(buf);
    return found;
}

static long boot_time(void)
{
    struct timeval tv = {0};
    size_t n = sizeof(tv);
    return sysctlbyname("kern.boottime", &tv, &n, NULL, 0) ? 0 : (long)tv.tv_sec;
}

int gpudec_used(void)
{
    long then = 0, now = boot_time();
    int runs = 0, failed = 1;
    FILE *f = fopen(USED_FILE, "r");
    if (f) {
        int n = fscanf(f, "%ld %d %d", &then, &runs, &failed);
        fclose(f);
        if (n >= 1 && now && labs(now - then) < 60) {
            if (runs > g_runs) g_runs = runs;
            g_failed |= n == 3 ? failed : 1;
        }
    }
    return g_failed;
}

static void mark(int failed)
{
    g_failed = failed;
    mkdirs(GPUDEC_WORK);
    FILE *f = fopen(USED_FILE, "w");
    if (f) { fprintf(f, "%ld %d %d\n", boot_time(), g_runs, failed); fclose(f); }
}

static int select_target(const char *app_dir)
{
    if (strlen(app_dir) != 14 ||
        (strncmp(app_dir, "PPSA", 4) && strncmp(app_dir, "CUSA", 4)) ||
        strspn(app_dir + 4, "0123456789") != 5 || strcmp(app_dir + 9, "-app0")) return -1;
    if (mkdirs(GPUDEC_WORK) != 0) return -1;
    FILE *f = fopen(GPUDEC_TARGET, "w");
    if (!f) return -1;
    int ok = fprintf(f, "%s\n", app_dir) > 0 && fflush(f) == 0;
    if (fclose(f) != 0) ok = 0;
    return ok ? 0 : -1;
}

static int remove_stale(const char *path, int depth)
{
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlink(path);
    if (depth > 16) return -1;
    DIR *dir = opendir(path);
    if (!dir) return -1;
    int rc = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char child[PATH_MAX];
        if (snprintf(child, sizeof(child), "%s/%s", path, entry->d_name) >= (int)sizeof(child) ||
            remove_stale(child, depth + 1) != 0) { rc = -1; break; }
    }
    closedir(dir);
    return rc == 0 ? rmdir(path) : -1;
}

static int start_helper(char *err, size_t err_size)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(ELFLDR_PORT) };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0 || connect(s, (struct sockaddr *)&addr, sizeof(addr))) {
        snprintf(err, err_size, "elfldr is unavailable on port %d", ELFLDR_PORT);
        if (s >= 0) close(s);
        return -1;
    }
    for (size_t off = 0; off < gpudec_elf_len; ) {
        ssize_t n = send(s, gpudec_elf + off, gpudec_elf_len - off, MSG_NOSIGNAL);
        if (n <= 0) { snprintf(err, err_size, "could not send GPU helper"); close(s); return -1; }
        off += (size_t)n;
    }
    shutdown(s, SHUT_WR);
    return s;
}

static int copy_result(const char *from, const char *to, unsigned long size)
{
    char tmp[PATH_MAX];
    unsigned char magic[4] = {0};
    if (snprintf(tmp, sizeof(tmp), "%s.part", to) >= (int)sizeof(tmp)) return -1;
    unsigned char *buf = malloc(RESULT_IO_CHUNK);
    if (!buf) return -1;
    int in = open(from, O_RDONLY);
    int out = in < 0 ? -1 : open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    ssize_t n = -1;
    unsigned long done = 0;
    if (out >= 0) while ((n = read(in, buf, RESULT_IO_CHUNK)) > 0) {
        if (!done && n >= 4) memcpy(magic, buf, 4);
        ssize_t used = 0;
        while (used < n) {
            ssize_t k = write(out, buf + used, (size_t)(n - used));
            if (k <= 0) { n = -1; break; }
            used += k;
        }
        if (n < 0) break;
        done += (unsigned long)n;
    }
    int ok = n == 0 && done == size && !memcmp(magic, "\x7f" "ELF", 4) && !fsync(out);
    if (in >= 0) close(in);
    if (out >= 0 && close(out)) ok = 0;
    free(buf);
    if (ok && rename(tmp, to) == 0) return 0;
    unlink(tmp);
    return -1;
}

static int same_file(const char *a, const char *b)
{
    unsigned char *buf = malloc(2 * RESULT_IO_CHUNK);
    if (!buf) return 0;
    unsigned char *x = buf, *y = buf + RESULT_IO_CHUNK;
    int fa = open(a, O_RDONLY), fb = open(b, O_RDONLY), ok = fa >= 0 && fb >= 0;
    while (ok) {
        ssize_t n = read(fa, x, RESULT_IO_CHUNK);
        if (n < 0) { ok = 0; break; }
        ssize_t got = 0;
        while (got < n) {
            ssize_t k = read(fb, y + got, (size_t)(n - got));
            if (k <= 0) { ok = 0; break; }
            got += k;
        }
        if (!ok) break;
        if (!n) { ok = read(fb, y, 1) == 0; break; }
        if (memcmp(x, y, (size_t)n)) ok = 0;
    }
    if (fa >= 0) close(fa);
    if (fb >= 0) close(fb);
    free(buf);
    return ok;
}

static int save_plain(const char *file, const char *dump, const char *rel)
{
    char copy[PATH_MAX], parent[PATH_MAX];
    if (snprintf(copy, sizeof(copy), "%s/decrypted/%s", dump, rel) >= (int)sizeof(copy)) return -1;
    snprintf(parent, sizeof(parent), "%s", copy);
    char *slash = strrchr(parent, '/');
    if (!slash) return -1;
    *slash = '\0';
    return mkdirs(parent) == 0 ? fs_copy_file(file, copy) : -1;
}

int gpudec_file_encrypted(const char *path)
{
    unsigned char h[4096];
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    ssize_t n;
    do { n = pread(fd, h, 32, 0); } while (n < 0 && errno == EINTR);
    if (n < 0) { int saved = errno; close(fd); errno = saved; return -1; }
    if (n < 4 || (memcmp(h, "\x54\x14\xf5\xee", 4) &&
                  memcmp(h, "\x4f\x15\x3d\x1d", 4))) { close(fd); return 0; }
    if (n < 32) { close(fd); return 1; }
    size_t segs = (size_t)(h[24] | h[25] << 8);
    size_t header_size = 32 + segs * 32;
    if (!segs || header_size > sizeof(h)) { close(fd); return 1; }
    size_t have = (size_t)n;
    while (have < header_size) {
        do { n = pread(fd, h + have, header_size - have, (off_t)have); }
        while (n < 0 && errno == EINTR);
        if (n < 0) { int saved = errno; close(fd); errno = saved; return -1; }
        if (n == 0) { close(fd); return 1; }
        have += (size_t)n;
    }
    if (close(fd) != 0) return -1;
    for (size_t i = 0; i < segs; i++) if (h[32 + i * 32] & 2) return 1;
    return 0;
}

static int count_encrypted(const char *dir, int depth)
{
    if (!dir[0]) return 0;
    if (depth > 16) return -1;
    DIR *d = opendir(dir);
    if (!d) return -1;
    int count = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") ||
            (depth == 0 && !strcmp(e->d_name, "decrypted"))) continue;
        char path[PATH_MAX];
        struct stat st;
        if (snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= (int)sizeof(path) ||
            lstat(path, &st)) { count = -1; break; }
        int n = S_ISDIR(st.st_mode) ? count_encrypted(path, depth + 1)
              : S_ISREG(st.st_mode) ? gpudec_file_encrypted(path) : 0;
        if (n < 0) { count = -1; break; }
        if (S_ISREG(st.st_mode) && n > 0)
            write_log(g_log_path, "Encrypted SELF remains: %s", path);
        count += n;
    }
    closedir(d);
    return count;
}

int gpudec_check_dump(const char *dir) { return count_encrypted(dir, 0); }

static int strip_encrypted(const char *dir, int depth, int *removed)
{
    if (depth > 16) return -1;
    DIR *d = opendir(dir);
    if (!d) return -1;
    int rc = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char path[PATH_MAX];
        struct stat st;
        if (snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= (int)sizeof(path) ||
            lstat(path, &st) != 0) { rc = -1; break; }
        if (S_ISDIR(st.st_mode)) rc = strip_encrypted(path, depth + 1, removed);
        else if (S_ISREG(st.st_mode)) {
            int encrypted = gpudec_file_encrypted(path);
            if (encrypted < 0) rc = -1;
            else if (encrypted) {
                if (unlink(path) != 0) rc = -1;
                else {
                    ++*removed;
                    write_log(g_log_path, "Mounted files: removed encrypted SELF: %s", path);
                }
            }
        }
        if (rc != 0) break;
    }
    if (closedir(d) != 0) rc = -1;
    return rc;
}

int gpudec_strip_encrypted(const char *dir, int *removed)
{
    if (!dir || !removed) return -1;
    *removed = 0;
    return strip_encrypted(dir, 0, removed);
}

typedef struct {
    const char *mount[2], *dump[2];
    char **updated;
    size_t updated_count, updated_capacity;
    int fself, backport, is_ps4, right_game, ended;
    const char *content_id;
    gpudec_step_t step;
    gpudec_result_t *res;
    char *err;
    size_t err_size;
    char **lines;
    int nlines, capacity;
} run_t;

static void free_updated(run_t *r)
{
    for (size_t i = 0; i < r->updated_count; i++) free(r->updated[i]);
    free(r->updated);
    r->updated = NULL;
    r->updated_count = r->updated_capacity = 0;
}

static int compare_updated(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* In a merged PS4 dump, the update replaces matching base files. Record its
   paths while the game is mounted, before the GPU helper closes the game. */
static int collect_updated(run_t *r, const char *relative, int depth)
{
    char dir_path[PATH_MAX];
    if (depth > 16 ||
        snprintf(dir_path, sizeof(dir_path), SANDBOX_PATH "/%s%s%s", r->mount[1],
                 relative[0] ? "/" : "", relative) >= (int)sizeof(dir_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    DIR *dir = opendir(dir_path);
    if (!dir) return -1;
    int rc = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { rc = errno ? -1 : 0; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char child[PATH_MAX], path[PATH_MAX];
        struct stat st;
        if (snprintf(child, sizeof(child), "%s%s%s", relative,
                     relative[0] ? "/" : "", entry->d_name) >= (int)sizeof(child) ||
            snprintf(path, sizeof(path), "%s/%s", dir_path, entry->d_name) >= (int)sizeof(path)) {
            errno = ENAMETOOLONG;
            rc = -1;
            break;
        }
        if (lstat(path, &st) != 0) { rc = -1; break; }
        if (S_ISDIR(st.st_mode)) {
            if (collect_updated(r, child, depth + 1) != 0) { rc = -1; break; }
        } else if (S_ISREG(st.st_mode)) {
            const char *ext = strrchr(entry->d_name, '.');
            if (!ext || (strcmp(ext, ".prx") && strcmp(ext, ".sprx") &&
                         strcmp(ext, ".bin") && strcmp(ext, ".elf") &&
                         strcmp(ext, ".self"))) continue;
            if (r->updated_count == r->updated_capacity) {
                size_t capacity = r->updated_capacity ? r->updated_capacity * 2 : 32;
                if (capacity < r->updated_capacity || capacity > SIZE_MAX / sizeof(*r->updated)) {
                    errno = ENOMEM; rc = -1; break;
                }
                char **more = realloc(r->updated, capacity * sizeof(*r->updated));
                if (!more) { rc = -1; break; }
                r->updated = more;
                r->updated_capacity = capacity;
            }
            char *copy = strdup(child);
            if (!copy) { rc = -1; break; }
            r->updated[r->updated_count++] = copy;
        }
    }
    int saved_errno = errno;
    if (closedir(dir) != 0 && !rc) { rc = -1; saved_errno = errno; }
    errno = saved_errno;
    return rc;
}

static int is_updated(const run_t *r, const char *relative)
{
    return r->updated_count && bsearch(&relative, r->updated, r->updated_count,
                                       sizeof(*r->updated), compare_updated) != NULL;
}

static void place_line(run_t *r, char *line, int half)
{
    const char *mount = r->mount[half], *dump = r->dump[half];
    size_t len = strlen(mount);
    char *rel = line + 5, *saved = strrchr(rel, ','), *bytes;
    if (!len || strncmp(rel, mount, len) || rel[len] != '/' || !saved || strcmp(saved, ", saved")) return;
    rel += len + 1;
    *saved = '\0';
    bytes = strrchr(rel, ',');
    if (!bytes) return;
    *bytes = '\0';
    if (!r->right_game || !dump[0] || !rel[0] || rel[0] == '/' || strstr(rel, "..")) return;
    unsigned long size = strtoul(bytes + 1, NULL, 10);
    char from[PATH_MAX], to[PATH_MAX];
    if (snprintf(from, sizeof(from), GPUDEC_WORK "/%s/%s%s", mount, rel,
                 line[0] == 'G' ? "" : ".unverified") >= (int)sizeof(from) ||
        snprintf(to, sizeof(to), "%s/%s", dump, rel) >= (int)sizeof(to)) return;
    if (!half && is_updated(r, rel)) {
        write_log(g_log_path, "Skipping base executable replaced by PS4 update: %s", rel);
        unlink(from);
        if (r->res->files > 0) r->res->files--;
        return;
    }
    if (copy_result(from, to, size) || !same_file(from, to)) {
        write_log(g_log_path, "GPU result could not be placed or read back: %s; saved at %s", rel, from);
        r->res->misplaced++;
        return;
    }
    if (!r->is_ps4) {
        int fixed = elf_fix_missing_sections(to);
        if (fixed < 0) {
            write_log(g_log_path, "GPU ELF section header fix failed: %s (%s); original saved at %s",
                      rel, strerror(errno), from);
            r->res->misplaced++;
            return;
        }
        if (fixed) write_log(g_log_path, "GPU ELF: removed absent section table references: %s", rel);
    }
    unlink(from);
    if ((r->backport || r->fself) && save_plain(to, dump, rel) != 0) {
        write_log(g_log_path, "Could not save plain ELF: %s", rel);
        r->res->misplaced++;
        return;
    }
    if (r->backport && (r->is_ps4 ? ps4_backport_sdk_file(to) : ps5_backport_sdk_file(to)) != 0) {
        write_log(g_log_path, "Backport failed: %s", rel);
        r->res->misplaced++;
        return;
    }
    if (line[0] == 'G') r->res->good++;
    else if (line[0] == 'P') r->res->uncheckable++;
    else r->res->unverified++;
    if (r->fself && elf2fself(to, to, r->is_ps4, r->content_id) != 0) {
        write_log(g_log_path, "FSELF conversion failed: %s", rel);
        r->res->misplaced++;
    }
}

static void on_line(run_t *r, char *line)
{
    int a, b;
    char *p;
    if (!strncmp(line, "> ", 2)) line += 2;
    else if (!strncmp(line, "PROBE ", 6)) {
        line += 6;
        write_log(g_log_path, "%s", line);
    }
    else return;
    if (!strncmp(line, "STEP A", 6) && (p = strstr(line, "executables of "))) {
        r->right_game = !strcmp(p + 15, r->mount[0]);
    } else if (sscanf(line, "%d files, %d MB", &a, &b) == 2) {
        r->res->files = a;
        write_log(g_log_path, "GPU helper: %d executables, %d MB", a, b);
    } else if (sscanf(line, "load %d of %d:", &a, &b) == 2) {
        if (r->step) r->step("Preparing GPU decryption - keep game open", a - 1, b);
    } else if (strstr(line, "CLOSE THE GAME NOW")) {
        char reason[128] = {0};
        sleep(3);
        if (app_running_id() > 0 && app_close_running(reason, sizeof(reason)) == 0) {
            write_log(g_log_path, "Closing game for GPU decryption");
        } else {
            write_log(g_log_path, "Close the game manually: %s", reason);
            printf_notification("Close the game now (PS button, Options, Close Game), then stay on the home screen");
        }
        if (r->step) r->step("Close the game now", 0, 0);
    } else if (!strncmp(line, "game closed", 11)) {
        if (r->step) r->step("Game closed - wait on home screen", 0, 0);
    } else if (!strncmp(line, "STEP C", 6)) {
        if (r->step) r->step("GPU decrypting", 0, r->res->files);
    } else if (!strncmp(line, "GOOD ", 5) || !strncmp(line, "PART ", 5) || !strncmp(line, "BAD  ", 5)) {
        if (r->nlines == r->capacity) {
            int capacity = r->capacity + 128;
            char **more = realloc(r->lines, (size_t)capacity * sizeof(*more));
            if (more) { r->lines = more; r->capacity = capacity; }
        }
        if (r->nlines < r->capacity && (r->lines[r->nlines] = strdup(line))) r->nlines++;
        if (r->step) r->step("GPU decrypting", r->nlines, r->res->files);
    } else if (!strncmp(line, "STOP", 4)) {
        snprintf(r->err, r->err_size, "%s", line + 4 + (line[4] == ' '));
    } else if (!strncmp(line, "END ", 4)) r->ended = 1;
    else if (!strncmp(line, "NOTE ", 5) || !strncmp(line, "CLEANUP", 7))
        write_log(g_log_path, "GPU helper: %s", line);
}

int gpudec_run(const char *app_dir, const char *dump, const char *patch_dir, const char *patch_dump,
               int fself, int backport, int is_ps4, const char *content_id,
               gpudec_step_t step, gpudec_result_t *res, char *err, size_t err_size)
{
    run_t r = { .mount = {app_dir, patch_dir}, .dump = {dump, patch_dump},
                .fself = fself, .backport = backport, .is_ps4 = is_ps4, .content_id = content_id,
                .step = step, .res = res, .err = err, .err_size = err_size };
    char line[1024];
    size_t have = 0;
    memset(res, 0, sizeof(*res));
    if (!err || !err_size) return -1;
    err[0] = '\0';
    if (!gpudec_available()) { snprintf(err, err_size, "unsupported GPU firmware"); return -1; }
    if (gpudec_used()) { snprintf(err, err_size, "restart the PS5 before GPU decryption"); return -1; }
    if (is_ps4 && patch_dir && patch_dir[0] && dump && dump[0] &&
        patch_dump && !strcmp(dump, patch_dump)) {
        if (collect_updated(&r, "", 0) != 0) {
            snprintf(err, err_size, "could not inspect PS4 update before GPU decryption");
            free_updated(&r);
            return -1;
        }
        if (r.updated_count > 1)
            qsort(r.updated, r.updated_count, sizeof(*r.updated), compare_updated);
        write_log(g_log_path, "Merged PS4 update: %zu executable paths override the base game",
                  r.updated_count);
    }
    if (remove_stale(GPUDEC_WORK "/encrypted", 0) != 0) {
        snprintf(err, err_size, "could not clear stale encrypted helper copies");
        free_updated(&r);
        return -1;
    }
    if (select_target(app_dir) != 0) {
        snprintf(err, err_size, "could not select the running game");
        free_updated(&r);
        return -1;
    }
    unlink(GPUDEC_ONLY);
    unsigned fw = kernel_get_fw_version() >> 16;
    if (!gpudec_proven(fw))
        write_log(g_log_path, "GPU decryption is experimental on %x.%02x", fw >> 8, fw & 0xff);
    if (fw == 0x1442)
        write_log(g_log_path, "14.42 GPU decryption is experimental: a kernel panic was reported");
    if (step) step("Preparing GPU decryption - keep game open", 0, 0);
    int s = start_helper(err, err_size);
    if (s < 0) { unlink(GPUDEC_TARGET); free_updated(&r); return -1; }
    g_runs++;
    mark(1);
    for (;;) {
        struct pollfd pf = { .fd = s, .events = POLLIN };
        int rc = poll(&pf, 1, QUIET_MAX * 1000);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) { snprintf(err, err_size, "GPU helper stopped answering"); break; }
        char buf[512];
        ssize_t n = read(s, buf, sizeof(buf));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') {
                while (have && line[have - 1] == '\r') have--;
                line[have] = '\0';
                on_line(&r, line);
                have = 0;
            } else if (have < sizeof(line) - 1) line[have++] = buf[i];
        }
    }
    close(s);
    unlink(GPUDEC_TARGET);
    write_log(g_log_path, "GPU helper exited: completed=%d, results=%d; placing verified files",
              r.ended, r.nlines);
    if (r.ended) mark(0);
    if (!r.right_game) snprintf(err, err_size, "GPU helper saw another running game");
    else if (!r.ended && !err[0]) snprintf(err, err_size, "GPU helper ended early");
    for (int half = 0; half < 2; half++) for (int i = 0; i < r.nlines; i++) {
        char *copy = strdup(r.lines[i]);
        if (copy) { place_line(&r, copy, half); free(copy); }
    }
    for (int i = 0; i < r.nlines; i++) free(r.lines[i]);
    free(r.lines);
    free_updated(&r);
    int app_left = count_encrypted(dump, 0);
    int patch_left = dump[0] && !strcmp(dump, patch_dump) ? 0 : count_encrypted(patch_dump, 0);
    if (app_left < 0 || patch_left < 0) {
        if (!err[0]) snprintf(err, err_size, "could not check decrypted files");
    } else res->encrypted = app_left + patch_left;
    write_log(g_log_path, "GPU decryption: %d good, %d uncheckable, %d unverified, %d misplaced",
              res->good, res->uncheckable, res->unverified, res->misplaced);
    if (res->misplaced && !err[0]) snprintf(err, err_size, "%d GPU results could not be placed", res->misplaced);
    if (res->encrypted && !err[0]) snprintf(err, err_size, "%d executables remain encrypted", res->encrypted);
    if (res->unverified && !err[0]) snprintf(err, err_size, "%d decrypted executables failed verification", res->unverified);
    return r.ended && r.right_game && !err[0] ? 0 : -1;
}
