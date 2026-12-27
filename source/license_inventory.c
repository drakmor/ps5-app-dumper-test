/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "license_inventory.h"

#ifndef LICENSE_HOME_ROOT
#define LICENSE_HOME_ROOT "/user/home"
#endif

static int user_directory_name(const char *name)
{
    if (strlen(name) != 8) return 0;
    for (unsigned i = 0; i < 8; i++) {
        char ch = name[i];
        if (!(('0' <= ch && ch <= '9') || ('a' <= ch && ch <= 'f') ||
              ('A' <= ch && ch <= 'F'))) return 0;
    }
    return 1;
}

static int ordinary_rif_name(const char *name)
{
    if (strlen(name) != 23 || strcmp(name + 19, ".rif") != 0 ||
        name[6] != '-' || name[16] != '_') return 0;
    for (unsigned i = 0; i < 19; i++) {
        char ch = name[i];
        if (!(('A' <= ch && ch <= 'Z') || ('0' <= ch && ch <= '9') ||
              ch == '-' || ch == '_')) return 0;
    }
    return 1;
}

static int read_at(int fd, void *buffer, size_t size, off_t offset)
{
    unsigned char *p = buffer;
    for (size_t done = 0; done < size;) {
        ssize_t got = pread(fd, p + done, size - done, offset + (off_t)done);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -1;
        done += (size_t)got;
    }
    return 0;
}

static uint64_t le64(const unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static uint64_t be64(const unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value = (value << 8) | p[i];
    return value;
}

static uint16_t be16(const unsigned char *p)
{
    return ((uint16_t)p[0] << 8) | p[1];
}

static int valid_suffix(const unsigned char *suffix)
{
    for (unsigned i = 0; i < 16; i++) {
        unsigned char ch = suffix[i];
        if (!(('A' <= ch && ch <= 'Z') || ('0' <= ch && ch <= '9') ||
              ch == '_')) return 0;
    }
    return 1;
}

static void set_title_id(license_inventory_entry_t *row)
{
    const char *id = row->content_id + 7;
    if (strncmp(id, "PPSA", 4) != 0 && strncmp(id, "CUSA", 4) != 0)
        return;
    for (unsigned i = 4; i < 9; i++)
        if (id[i] < '0' || id[i] > '9') return;
    memcpy(row->title_id, id, 9);
    row->title_id[9] = '\0';
}

static license_inventory_entry_t *add_row(license_inventory_entry_t *out,
                                          size_t capacity, int *count,
                                          int *truncated, const char *user,
                                          const char *rif_path,
                                          unsigned record_index)
{
    if ((size_t)*count >= capacity) {
        *truncated = 1;
        return NULL;
    }
    license_inventory_entry_t *row = &out[(*count)++];
    memset(row, 0, sizeof(*row));
    snprintf(row->user_id, sizeof(row->user_id), "%s", user);
    snprintf(row->rif_path, sizeof(row->rif_path), "%s", rif_path);
    row->record_index = record_index;
    return row;
}

static void scan_pair(license_inventory_entry_t *out, size_t capacity,
                      int *count, int *truncated, const char *user,
                      const char *directory, const char *name)
{
    char rif_path[192], idx_path[192];
    int a = snprintf(rif_path, sizeof(rif_path), "%s/%s", directory, name);
    int b = snprintf(idx_path, sizeof(idx_path), "%s/%.*s.idx", directory, 19, name);
    if (a <= 0 || (size_t)a >= sizeof(rif_path) ||
        b <= 0 || (size_t)b >= sizeof(idx_path)) return;

    int rif_fd = open(rif_path, O_RDONLY);
    int idx_fd = open(idx_path, O_RDONLY);
    if (rif_fd < 0 || idx_fd < 0) {
        license_inventory_entry_t *row = add_row(out, capacity, count,
                                                  truncated, user, rif_path, 0);
        if (row) snprintf(row->error, sizeof(row->error), "%s",
                          idx_fd < 0 ? "matching IDX is unavailable" :
                                       "RIF cannot be opened");
        if (rif_fd >= 0) close(rif_fd);
        if (idx_fd >= 0) close(idx_fd);
        return;
    }

    struct stat rif_st, idx_st;
    unsigned char rif_header[0x400], idx_header[0x20];
    int headers_ok = fstat(rif_fd, &rif_st) == 0 &&
        fstat(idx_fd, &idx_st) == 0 && S_ISREG(rif_st.st_mode) &&
        S_ISREG(idx_st.st_mode) &&
        read_at(rif_fd, rif_header, sizeof(rif_header), 0) == 0 &&
        read_at(idx_fd, idx_header, sizeof(idx_header), 0) == 0 &&
        memcmp(rif_header, "rifa", 4) == 0 &&
        memcmp(idx_header, "ridx", 4) == 0 &&
        memcmp(rif_header + 4, name, 19) == 0 &&
        memcmp(idx_header + 9, name, 19) == 0;
    unsigned count_in_file = headers_ok ?
        (unsigned)idx_header[4] | ((unsigned)idx_header[5] << 8) |
        ((unsigned)idx_header[6] << 16) | ((unsigned)idx_header[7] << 24) : 0;
    if (!headers_ok || !count_in_file || count_in_file > 4096 ||
        (uint64_t)idx_st.st_size < 0x20u + 0x30u * (uint64_t)count_in_file) {
        license_inventory_entry_t *row = add_row(out, capacity, count,
                                                  truncated, user, rif_path, 0);
        if (row) snprintf(row->error, sizeof(row->error), "%s",
                          "invalid RIFA/IDX header or count");
        goto done;
    }

    for (unsigned i = 0; i < count_in_file && !*truncated; i++) {
        unsigned char entry[0x30], record[0x400];
        license_inventory_entry_t *row = add_row(out, capacity, count,
                                                  truncated, user, rif_path, i);
        if (!row) break;
        if (read_at(idx_fd, entry, sizeof(entry),
                    (off_t)(0x20u + i * 0x30u)) != 0) {
            snprintf(row->error, sizeof(row->error), "cannot read IDX entry");
            continue;
        }
        if (!valid_suffix(entry)) {
            snprintf(row->error, sizeof(row->error), "invalid Content ID suffix");
            continue;
        }
        memcpy(row->content_id, name, 19);
        row->content_id[19] = '-';
        memcpy(row->content_id + 20, entry, 16);
        row->content_id[36] = '\0';
        set_title_id(row);
        uint64_t offset = le64(entry + 0x10);
        uint64_t size = le64(entry + 0x18);
        if (size != 0x400 || offset < 0x400 ||
            offset > (uint64_t)rif_st.st_size ||
            size > (uint64_t)rif_st.st_size - offset ||
            read_at(rif_fd, record, sizeof(record), (off_t)offset) != 0 ||
            memcmp(record, "RIF\0", 4) != 0 ||
            memcmp(record + 0x20, row->content_id, 36) != 0) {
            snprintf(row->error, sizeof(row->error), "invalid indexed RIF record");
            continue;
        }
        row->rif_type = be16(record + 0x50);
        row->content_type = be16(record + 0x54);
        if (row->rif_type == 0x200) {
            snprintf(row->error, sizeof(row->error), "unsupported license type");
            continue;
        }
        row->starts_at = be64(record + 0x10);
        row->ends_at = be64(record + 0x18);
        row->parsed = 1;
    }

done:
    close(idx_fd);
    close(rif_fd);
}

int license_inventory_scan(license_inventory_entry_t *out, size_t capacity,
                           int *truncated, int *skipped_user_dirs,
                           char *err, size_t err_size)
{
    if (!out || !capacity || !truncated || !skipped_user_dirs) return -1;
    *truncated = 0;
    *skipped_user_dirs = 0;
    int count = 0;
    DIR *homes = opendir(LICENSE_HOME_ROOT);
    if (!homes) {
        if (err && err_size) snprintf(err, err_size,
                                      "cannot list " LICENSE_HOME_ROOT ": %s", strerror(errno));
        return -1;
    }
    struct dirent *user;
    while ((user = readdir(homes)) != NULL && !*truncated) {
        if (!user_directory_name(user->d_name)) continue;
        char directory[96];
        int n = snprintf(directory, sizeof(directory),
                         LICENSE_HOME_ROOT "/%s/license", user->d_name);
        if (n <= 0 || (size_t)n >= sizeof(directory)) continue;
        DIR *licenses = opendir(directory);
        if (!licenses) {
            if (errno != ENOENT) ++*skipped_user_dirs;
            continue;
        }
        struct dirent *file;
        while ((file = readdir(licenses)) != NULL && !*truncated) {
            if (!ordinary_rif_name(file->d_name)) continue;
            scan_pair(out, capacity, &count, truncated, user->d_name,
                      directory, file->d_name);
        }
        closedir(licenses);
    }
    closedir(homes);
    return count;
}
