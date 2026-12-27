/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "npdrm_license.h"

#define NPDRM_DEVICE           "/dev/npdrm"
#define RIF_RECORD_SIZE        0x400u
#define RIF_CONTENT_ID_OFFSET  0x20u
#define RIF_CONTENT_ID_SIZE    0x30u
#define RIF_TYPE_OFFSET        0x50u
#define IDX_HEADER_SIZE        0x20u
#define IDX_ENTRY_SIZE         0x30u
#define IDX_MAX_ENTRIES        4096u
#define PS5_KINFO_PID_OFFSET   72u
#define PS5_KINFO_NAME_OFFSET  447u
#define SHELLCORE_PROCESS_NAME "SceShellCore"

/* ShellCore 9.40 sub_1627270: command-6 HDD variant. */
#define NPDRM_IOCTL_PARSE_RIF_HDD 0xC0204E16u

typedef struct {
    void *key_blob;
    void *parsed_info;
    const void *rif;
    int32_t result;
    uint32_t reserved;
} npdrm_parse_rif_req_t;

_Static_assert(sizeof(npdrm_parse_rif_req_t) == 0x20, "NPDRM parse ABI");
_Static_assert(offsetof(npdrm_parse_rif_req_t, result) == 0x18,
               "NPDRM parse result offset");

/* Changing a process ucred affects every thread. Serialize the window in
 * which the license files and /dev/npdrm are used with ShellCore's credentials. */
static pthread_mutex_t g_npdrm_session_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    pid_t self;
    uint64_t authid;
    uint8_t caps[16];
    uint8_t attrs[32];
    int auth_changed;
    int caps_changed;
    int attrs_changed;
    int active;
} npdrm_session_t;

static void set_error(char *err, size_t size, const char *fmt, ...)
{
    if (!err || !size) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, size, fmt, ap);
    va_end(ap);
}

static void secure_zero(void *buffer, size_t size)
{
    volatile uint8_t *p = buffer;
    while (size--) *p++ = 0;
}

static int find_process(const char *wanted, pid_t *found)
{
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t size = 0;
    *found = -1;

    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return -1;
    uint8_t *buffer = malloc(size);
    if (!buffer) return -1;
    if (sysctl(mib, 4, buffer, &size, NULL, 0) != 0) {
        free(buffer);
        return -1;
    }

    size_t wanted_len = strlen(wanted);
    uint8_t *end = buffer + size;
    for (uint8_t *record = buffer; record + sizeof(int) <= end;) {
        int record_size;
        memcpy(&record_size, record, sizeof(record_size));
        if (record_size <= 0 || (size_t)(end - record) < (size_t)record_size)
            break;
        if ((size_t)record_size > PS5_KINFO_NAME_OFFSET + wanted_len &&
            (size_t)record_size >= PS5_KINFO_PID_OFFSET + sizeof(pid_t)) {
            const char *name = (const char *)record + PS5_KINFO_NAME_OFFSET;
            pid_t pid;
            memcpy(&pid, record + PS5_KINFO_PID_OFFSET, sizeof(pid));
            if (memcmp(name, wanted, wanted_len) == 0 &&
                name[wanted_len] == '\0') {
                *found = pid;
                break;
            }
        }
        record += record_size;
    }
    free(buffer);
    return *found > 0 ? 0 : -1;
}

static int restore_credentials(npdrm_session_t *session)
{
    int failed = 0;
    if (session->attrs_changed &&
        kernel_set_ucred_attrs(session->self, session->attrs) != 0)
        failed = 1;
    if (session->caps_changed &&
        kernel_set_ucred_caps(session->self, session->caps) != 0)
        failed = 1;
    if (session->auth_changed &&
        kernel_set_ucred_authid(session->self, session->authid) != 0)
        failed = 1;
    if (session->active) pthread_mutex_unlock(&g_npdrm_session_lock);
    secure_zero(session, sizeof(*session));
    return failed ? -1 : 0;
}

static int open_npdrm(npdrm_session_t *session)
{
    pid_t shell_pid;
    memset(session, 0, sizeof(*session));
    if (find_process(SHELLCORE_PROCESS_NAME, &shell_pid) != 0) {
        errno = ESRCH;
        return -1;
    }

    uint8_t shell_caps[16];
    uint8_t shell_attrs[32];
    pthread_mutex_lock(&g_npdrm_session_lock);
    session->active = 1;
    session->self = getpid();
    session->authid = kernel_get_ucred_authid(session->self);
    uint64_t shell_authid = kernel_get_ucred_authid(shell_pid);
    if (!session->authid || !shell_authid ||
        kernel_get_ucred_caps(session->self, session->caps) != 0 ||
        kernel_get_ucred_caps(shell_pid, shell_caps) != 0 ||
        kernel_get_ucred_attrs(session->self, session->attrs) != 0 ||
        kernel_get_ucred_attrs(shell_pid, shell_attrs) != 0)
        goto fail;

    if (kernel_set_ucred_authid(session->self, shell_authid) != 0) goto fail;
    session->auth_changed = 1;
    if (kernel_set_ucred_caps(session->self, shell_caps) != 0) goto fail;
    session->caps_changed = 1;
    if (kernel_set_ucred_attrs(session->self, shell_attrs) != 0) goto fail;
    session->attrs_changed = 1;

    int fd = open(NPDRM_DEVICE, O_RDWR);
    int operation_errno = errno;
    secure_zero(shell_caps, sizeof(shell_caps));
    secure_zero(shell_attrs, sizeof(shell_attrs));
    if (fd < 0) {
        (void)restore_credentials(session);
        errno = operation_errno;
    }
    return fd;

fail:
    secure_zero(shell_caps, sizeof(shell_caps));
    secure_zero(shell_attrs, sizeof(shell_attrs));
    (void)restore_credentials(session);
    errno = EPERM;
    return -1;
}

static int close_npdrm(int fd, npdrm_session_t *session)
{
    int close_result = close(fd);
    int close_errno = errno;
    int restore_result = restore_credentials(session);
    if (restore_result != 0) {
        errno = EPERM;
        return -1;
    }
    errno = close_errno;
    return close_result;
}

static int read_exact_at(int fd, void *buffer, size_t size, off_t offset)
{
    uint8_t *out = buffer;
    size_t done = 0;
    while (done < size) {
        ssize_t n = pread(fd, out + done, size - done, offset + (off_t)done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value |= (uint64_t)p[i] << (8u * i);
    return value;
}

static int valid_content_id(const char *content_id)
{
    if (!content_id || strlen(content_id) != 36 ||
        content_id[6] != '-' || content_id[19] != '-') return 0;
    for (const unsigned char *p = (const unsigned char *)content_id; *p; p++)
        if (!(('A' <= *p && *p <= 'Z') || ('0' <= *p && *p <= '9') ||
              *p == '-' || *p == '_')) return 0;
    return 1;
}

static int is_user_home_name(const char *name)
{
    if (!name || strlen(name) != 8) return 0;
    for (unsigned i = 0; i < 8; i++) {
        char ch = name[i];
        if (!(('0' <= ch && ch <= '9') || ('a' <= ch && ch <= 'f') ||
              ('A' <= ch && ch <= 'F'))) return 0;
    }
    return 1;
}

static int read_indexed_rif(const char *content_id, const char *root,
                            uint8_t rif[RIF_RECORD_SIZE],
                            char *rif_path, size_t path_size,
                            char *err, size_t err_size)
{
    char idx_path[160];
    int n = snprintf(rif_path, path_size, "%s/%.*s.rif", root, 19, content_id);
    int m = snprintf(idx_path, sizeof(idx_path), "%s/%.*s.idx", root, 19, content_id);
    if (n <= 0 || (size_t)n >= path_size || m <= 0 ||
        (size_t)m >= sizeof(idx_path)) {
        set_error(err, err_size, "RIF path is too long");
        return -1;
    }

    int idx_fd = open(idx_path, O_RDONLY);
    if (idx_fd < 0) {
        set_error(err, err_size, "ordinary IDX is unavailable: %s", idx_path);
        return errno == ENOENT ? -2 : -1;
    }
    int rif_fd = open(rif_path, O_RDONLY);
    if (rif_fd < 0) {
        set_error(err, err_size, "ordinary RIF is unavailable: %s", rif_path);
        close(idx_fd);
        return -1;
    }

    int result = -1;
    struct stat idx_st, rif_st;
    uint8_t idx_header[IDX_HEADER_SIZE], rif_header[RIF_RECORD_SIZE];
    if (fstat(idx_fd, &idx_st) || fstat(rif_fd, &rif_st) ||
        idx_st.st_size < (off_t)IDX_HEADER_SIZE ||
        rif_st.st_size < (off_t)(2 * RIF_RECORD_SIZE) ||
        read_exact_at(idx_fd, idx_header, sizeof(idx_header), 0) ||
        read_exact_at(rif_fd, rif_header, sizeof(rif_header), 0) ||
        memcmp(idx_header, "ridx", 4) || memcmp(rif_header, "rifa", 4) ||
        memcmp(idx_header + 9, content_id, 19) ||
        memcmp(rif_header + 4, content_id, 19)) {
        set_error(err, err_size, "ordinary RIF/IDX headers are invalid: %s", rif_path);
        goto done;
    }

    uint32_t count = read_le32(idx_header + 4);
    if (!count || count > IDX_MAX_ENTRIES ||
        (uint64_t)idx_st.st_size < IDX_HEADER_SIZE + (uint64_t)count * IDX_ENTRY_SIZE) {
        set_error(err, err_size, "ordinary IDX count or size is invalid: %s", idx_path);
        goto done;
    }

    uint8_t expected[RIF_CONTENT_ID_SIZE] = {0};
    memcpy(expected, content_id, 36);
    for (uint32_t i = 0; i < count; i++) {
        uint8_t entry[IDX_ENTRY_SIZE];
        off_t entry_offset = (off_t)(IDX_HEADER_SIZE + (uint64_t)i * IDX_ENTRY_SIZE);
        if (read_exact_at(idx_fd, entry, sizeof(entry), entry_offset)) {
            set_error(err, err_size, "cannot read ordinary IDX entry: %s", idx_path);
            goto done;
        }
        if (memcmp(entry, content_id + 20, 16)) continue;

        uint64_t offset = read_le64(entry + 0x10);
        uint64_t size = read_le64(entry + 0x18);
        if (size != RIF_RECORD_SIZE || offset < RIF_RECORD_SIZE ||
            offset > (uint64_t)rif_st.st_size - RIF_RECORD_SIZE ||
            read_exact_at(rif_fd, rif, RIF_RECORD_SIZE, (off_t)offset) ||
            memcmp(rif, "RIF\0", 4) ||
            memcmp(rif + RIF_CONTENT_ID_OFFSET, expected, sizeof(expected))) {
            set_error(err, err_size, "indexed ordinary RIF is invalid: %s", rif_path);
            goto done;
        }
        if (rif[RIF_TYPE_OFFSET] == 2 && rif[RIF_TYPE_OFFSET + 1] == 0) {
            set_error(err, err_size, "unsupported RIF type in ordinary license: %s", rif_path);
            goto done;
        }
        result = 0;
        goto done;
    }
    set_error(err, err_size, "content ID is absent from ordinary IDX: %s", idx_path);
done:
    close(rif_fd);
    close(idx_fd);
    return result;
}

int npdrm_prepare_hdd_license(const char *content_id,
                              char *selected_path, size_t selected_path_size,
                              char *err, size_t err_size)
{
    if (selected_path && selected_path_size) selected_path[0] = '\0';
    if (!valid_content_id(content_id)) {
        set_error(err, err_size, "invalid NPDRM content id");
        return -1;
    }

    npdrm_session_t session;
    int fd = open_npdrm(&session);
    if (fd < 0) {
        set_error(err, err_size, "cannot open %s: %s", NPDRM_DEVICE,
                  strerror(errno));
        return -1;
    }

    uint8_t rif[RIF_RECORD_SIZE] = {0};
    char rif_path[160] = {0};
    static const char *const roots[] = {
        "/user/license", "/preinst/license", "/mnt/ntb/license"
    };
    int found = 0;
    char first_error[192] = {0};

    /* ShellCore class 1 uses /user/home/<user-id:08x>/license. Scan only
     * eight-digit user directories; the IDX must still match the full ID. */
    DIR *homes = opendir("/user/home");
    if (homes) {
        struct dirent *entry;
        while ((entry = readdir(homes)) != NULL) {
            if (!is_user_home_name(entry->d_name)) continue;
            char root[96];
            int n = snprintf(root, sizeof(root),
                             "/user/home/%s/license", entry->d_name);
            if (n <= 0 || (size_t)n >= sizeof(root)) continue;
            char candidate_error[192] = {0};
            int read_rc = read_indexed_rif(content_id, root, rif, rif_path,
                                           sizeof(rif_path), candidate_error,
                                           sizeof(candidate_error));
            if (read_rc == 0) {
                found = 1;
                break;
            }
            if (read_rc != -2 && !first_error[0])
                snprintf(first_error, sizeof(first_error), "%s", candidate_error);
        }
        closedir(homes);
    } else if (errno != ENOENT) {
        snprintf(first_error, sizeof(first_error),
                 "cannot list /user/home: %s", strerror(errno));
    }

    for (size_t i = 0; !found && i < sizeof(roots) / sizeof(roots[0]); i++) {
        char candidate_error[192] = {0};
        int read_rc = read_indexed_rif(content_id, roots[i], rif, rif_path,
                                       sizeof(rif_path), candidate_error,
                                       sizeof(candidate_error));
        if (read_rc == 0) {
            found = 1;
            break;
        }
        if (read_rc != -2 && !first_error[0])
            snprintf(first_error, sizeof(first_error), "%s", candidate_error);
    }
    if (!found) {
        secure_zero(rif, sizeof(rif));
        if (close_npdrm(fd, &session) != 0) {
            set_error(err, err_size, "cannot restore credentials after RIF lookup");
            return -1;
        }
        if (first_error[0])
            set_error(err, err_size, "%s", first_error);
        else
            set_error(err, err_size,
                      "ordinary indexed RIF is absent for %.36s in user and system license roots",
                      content_id);
        return -1;
    }

    /* Exact request shape used by ShellCore's OnHDD branch: output slot 0 is
     * NULL, slot 1 receives normalized data, slot 2 is the 0x400-byte RIF. */
    uint8_t parsed_info[0xa8] = {0};
    npdrm_parse_rif_req_t request = {
        .key_blob = NULL,
        .parsed_info = parsed_info,
        .rif = rif,
    };
    int ioctl_rc = ioctl(fd, NPDRM_IOCTL_PARSE_RIF_HDD, &request);
    int ioctl_errno = errno;
    int32_t result = request.result;

    secure_zero(parsed_info, sizeof(parsed_info));
    secure_zero(rif, sizeof(rif));
    if (close_npdrm(fd, &session) != 0) {
        set_error(err, err_size, "cannot restore credentials after RIF preparation");
        return -1;
    }
    if (ioctl_rc < 0) {
        set_error(err, err_size, "HDD RIF ioctl failed: %s", strerror(ioctl_errno));
        return -1;
    }
    if (result < 0) {
        set_error(err, err_size, "HDD RIF preparation failed: 0x%08x",
                  (uint32_t)result);
        return -1;
    }
    if (selected_path && selected_path_size)
        snprintf(selected_path, selected_path_size, "%s", rif_path);
    return 0;
}
