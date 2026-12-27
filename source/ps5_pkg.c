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
#include <unistd.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <sys/stat.h>
#include <errno.h>

#include "dump_temp.h"
#include "ps5_pkg.h"
#include "sha3_256.h"
#include "naps_raw.h"
#include "utils.h"

#define CNT_MAGIC 0x544E437FU
#define CNT_HEADER_REGION_SIZE 0x5A0U
#define FIH_CNT_OFFSET 0x58
#define FIH_NAPS_SIZE_OFFSET 0xA8
#define FIH_NAPS_DIGEST_OFFSET 0xB0
#define ENABLE_NAPS_DUMP 0
#define FIH_FIELDS_SIZE (FIH_NAPS_DIGEST_OFFSET + SHA3_256_SIZE)
#define CNT_NAME_TABLE 0x0200U
#define CNT_ENTRY_ENCRYPTED 0x80000000U
#define MAX_CNT_ENTRIES 0x10000U
#define NAME_CACHE_LIMIT (256 * 1024)
#define EXTRACT_BUF_SIZE (1024 * 1024)

static int range_fits(uint64_t offset, uint64_t size, uint64_t limit)
{
    return offset <= limit && size <= limit - offset;
}

/* A negative offset selects an ordinary sequential read from a mounted file. */
static int read_exact(int fd, void *data, size_t size, off_t offset)
{
    unsigned char *buf = data;
    size_t done = 0;
    while (done < size) {
        ssize_t n = offset < 0 ? read(fd, buf + done, size - done)
                               : pread(fd, buf + done, size - done, offset + (off_t)done);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static uint64_t read_le64(const unsigned char *data)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value |= (uint64_t)data[i] << (8 * i);
    return value;
}

static int read_cnt_header(int fd, uint64_t pkg_size, uint64_t *cnt_offset,
                           struct cnt_pkg_main_header *header,
                           unsigned char fih[FIH_FIELDS_SIZE])
{
    uint32_t magic;
    if (read_exact(fd, &magic, sizeof(magic), 0) != 0) return -1;

    *cnt_offset = 0;
    if (magic == PS5_PKG_MAGIC) {
        // FIH stores the CNT position as a little-endian 64-bit file offset.
        if (read_exact(fd, fih, FIH_FIELDS_SIZE, 0) != 0) return -1;
        *cnt_offset = read_le64(fih + FIH_CNT_OFFSET);
        if (*cnt_offset < FIH_FIELDS_SIZE)
            return -1;
    } else if (magic != CNT_MAGIC) {
        return -1;
    }

    if (!range_fits(*cnt_offset, sizeof(*header), pkg_size) ||
        read_exact(fd, header, sizeof(*header), (off_t)*cnt_offset) != 0 ||
        header->magic != CNT_MAGIC)
        return -1;
    return 0;
}

static int safe_entry_name(const char *name)
{
    if (!name || !name[0] || name[0] == '/' || strchr(name, '\\') || strchr(name, ':'))
        return 0;

    const char *part = name;
    for (const char *p = name;; ++p) {
        if (*p != '/' && *p != '\0') continue;
        size_t len = (size_t)(p - part);
        if (len == 0 || (len == 1 && part[0] == '.') ||
            (len == 2 && part[0] == '.' && part[1] == '.'))
            return 0;
        if (*p == '\0') break;
        part = p + 1;
    }
    return 1;
}

static void clean_entry_name(char *name)
{
    if (strncmp(name, "/sce_sys/", 9) == 0)
        memmove(name, name + 9, strlen(name + 9) + 1);
    else if (strncmp(name, "sce_sys/", 8) == 0)
        memmove(name, name + 8, strlen(name + 8) + 1);
}

typedef enum {
    EXTRACT_OK,
    EXTRACT_SOURCE_ERROR,
    EXTRACT_DIGEST_MISMATCH,
    EXTRACT_OUTPUT_ERROR,
    EXTRACT_RESTORE_ERROR
} extract_result_t;

static extract_result_t extract_range(int src_fd, off_t offset, uint64_t size,
                                      const char *dst_path, unsigned char *buf,
                                      const unsigned char *expected_digest)
{
    sha3_256_ctx_t digest = {0};
    char temp_path[PATH_MAX];
    int out_fd = open_dump_temp(dst_path, temp_path, sizeof(temp_path));
    if (out_fd < 0) return EXTRACT_OUTPUT_ERROR;
    (void)fchmod(out_fd, 0644);

    extract_result_t rc = EXTRACT_OUTPUT_ERROR;
    int saved_errno;
    while (size != 0) {
        if (abort_requested()) {
            errno = ECANCELED;
            goto done;
        }
        size_t chunk = size < EXTRACT_BUF_SIZE ? (size_t)size : EXTRACT_BUF_SIZE;
        if (read_exact(src_fd, buf, chunk, offset) != 0) {
            rc = EXTRACT_SOURCE_ERROR;
            goto done;
        }
        if (expected_digest) sha3_256_update(&digest, buf, chunk);

        size_t written = 0;
        while (written < chunk) {
            ssize_t n = write(out_fd, buf + written, chunk - written);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) goto done;
            if (n == 0) {
                errno = EIO;
                goto done;
            }
            written += (size_t)n;
        }
        if (offset >= 0) offset += (off_t)chunk;
        size -= chunk;
    }

    if (expected_digest) {
        unsigned char actual[SHA3_256_SIZE];
        sha3_256_final(&digest, actual);
        if (memcmp(actual, expected_digest, SHA3_256_SIZE) != 0) {
            rc = EXTRACT_DIGEST_MISMATCH;
            goto done;
        }
    }
    if (abort_requested()) {
        errno = ECANCELED;
        goto done;
    }
    rc = EXTRACT_OK;

done:
    saved_errno = errno;
    if (close(out_fd) != 0 && rc == EXTRACT_OK) {
        rc = EXTRACT_OUTPUT_ERROR;
        saved_errno = errno;
    }
    if (rc == EXTRACT_OK && rename(temp_path, dst_path) != 0) {
        rc = EXTRACT_OUTPUT_ERROR;
        saved_errno = errno;
    }
    if (rc != EXTRACT_OK) {
        unlink(temp_path);
        errno = saved_errno;
    }
    return rc;
}

/* Keep the inode in raw mode only while reading into memory. Hashing and
 * destination I/O happen after naps_raw_read has restored the shared flag. */
static extract_result_t extract_raw_naps(int src_fd, uint64_t size,
                                         const char *dst_path,
                                         const unsigned char expected_digest[SHA3_256_SIZE])
{
    unsigned char *bytes = NULL;
    size_t length = 0;
    enum naps_raw_result raw = naps_raw_read(src_fd, size, &bytes, &length);
    if (raw == NAPS_RAW_RESTORE_FAILED) return EXTRACT_RESTORE_ERROR;
    if (raw != NAPS_RAW_OK) return EXTRACT_SOURCE_ERROR;

    sha3_256_ctx_t digest = {0};
    unsigned char actual[SHA3_256_SIZE];
    sha3_256_update(&digest, bytes, length);
    sha3_256_final(&digest, actual);
    if (memcmp(actual, expected_digest, SHA3_256_SIZE) != 0) {
        free(bytes);
        return EXTRACT_DIGEST_MISMATCH;
    }
    if (abort_requested()) { free(bytes); errno = ECANCELED; return EXTRACT_SOURCE_ERROR; }

    char temp_path[PATH_MAX];
    int out_fd = open_dump_temp(dst_path, temp_path, sizeof(temp_path));
    if (out_fd < 0) { free(bytes); return EXTRACT_OUTPUT_ERROR; }
    (void)fchmod(out_fd, 0644);
    extract_result_t result = EXTRACT_OUTPUT_ERROR;
    int saved_error = EIO;
    size_t written = 0;
    while (written < length) {
        if (abort_requested()) { saved_error = ECANCELED; goto done; }
        ssize_t count = write(out_fd, bytes + written, length - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { saved_error = count < 0 ? errno : EIO; goto done; }
        written += (size_t)count;
    }
    result = EXTRACT_OK;
done:
    if (close(out_fd) != 0 && result == EXTRACT_OK) {
        result = EXTRACT_OUTPUT_ERROR;
        saved_error = errno;
    }
    if (result == EXTRACT_OK && rename(temp_path, dst_path) != 0) {
        result = EXTRACT_OUTPUT_ERROR;
        saved_error = errno;
    }
    if (result != EXTRACT_OK) {
        unlink(temp_path);
        errno = saved_error;
    }
    free(bytes);
    return result;
}

/* ------------------- Fallback Name Mapping ------------------- */
static const char *get_entry_name_by_type(uint32_t type) {
    switch (type) {
        case 0x0400: return "license.dat";
        case 0x0401: return "license.info";
        case 0x0402: return "nptitle.dat";
        case 0x0403: return "npbind.dat";
        case 0x0404: return "selfinfo.dat";
        case 0x0406: return "imageinfo.dat";
        case 0x0407: return "target-deltainfo.dat";
        case 0x0408: return "origin-deltainfo.dat";
        case 0x0409: return "psreserved.dat";
        case 0x040A: return "imagedigs.dat";
        case 0x040B: return "psreserved.dat";
        case 0x1000: return "param.sfo";
        case 0x1001: return "playgo-chunk.dat";
        case 0x1002: return "playgo-chunk.sha";
        case 0x1003: return "playgo-manifest.xml";
        case 0x1004: return "pronunciation.xml";
        case 0x1005: return "pronunciation.sig";
        case 0x1006: return "pic1.png";
        case 0x1007: return "pubtoolinfo.dat";
        case 0x100D: return "save_data.png";
        case 0x1200: return "icon0.png";
        case 0x1220: return "pic0.png";
        case 0x1240: return "snd0.at9";
        case 0x1260: return "changeinfo/changeinfo.xml";
        case 0x1280: return "icon0.dds";
        case 0x12A0: return "pic0.dds";
        case 0x12C0: return "pic1.dds";
        case 0x1480: return "trophy2/trophy00.ucp";
        case 0x14A0: return "uds/uds00.ucp";
        case 0x2000: return "param.json";
        case 0x2010: return "playgo-hash-table.dat";
        case 0x2011: return "playgo-ficm.dat";
        case 0x2020: return "uds/npbind.dat";
        case 0x2021: return "trophy2/npbind.dat";
        case 0x2040: return "pic2.png";
        case 0x2060: return "pic2.dds";
        case 0x3000: return "playgo-scenario.json";
        default: return NULL;
    }
}

typedef struct {
    uint64_t pkg_size;
    uint64_t cnt_offset;
    uint64_t cnt_size;
    uint64_t body_offset;
    uint32_t table_offset;
    uint32_t entry_count;
    const unsigned char *fih;
    const struct cnt_pkg_main_header *header;
    const struct cnt_pkg_table_entry *entries;
} pkg_report_t;

/* CNT ranges are relative to the CNT. The supplement starts on a 16-byte boundary. */
static uint64_t report_cnt_size(const pkg_report_t *pkg)
{
    uint64_t end = __builtin_bswap64(pkg->header->body_offset) +
                   __builtin_bswap64(pkg->header->body_size);
    uint64_t table_end = pkg->table_offset + (uint64_t)pkg->entry_count * sizeof(*pkg->entries);
    if (end < table_end) end = table_end;
    if (end < CNT_HEADER_REGION_SIZE) end = CNT_HEADER_REGION_SIZE;
    for (uint32_t i = 0; i < pkg->entry_count; i++) {
        uint64_t entry_end = (uint64_t)pkg->entries[i].offset + pkg->entries[i].size;
        if (end < entry_end) end = entry_end;
    }
    return (end + 15) & ~UINT64_C(15);
}

static void report_content_id(FILE *file, const struct cnt_pkg_main_header *header)
{
    fputc('"', file);
    for (size_t i = 0; i < sizeof(header->content_id) && header->content_id[i]; i++) {
        unsigned int ch = header->content_id[i];
        if (ch < 0x20 || ch > 0x7e || ch == '"' || ch == '\\')
            fprintf(file, "\\u%04x", ch);
        else
            fputc((int)ch, file);
    }
    fputc('"', file);
}

static int write_pkg_report(const char *path, const pkg_report_t *pkg,
                            const char *param_status, const char *naps_status)
{
    char temp_path[PATH_MAX];
    int fd = open_dump_temp(path, temp_path, sizeof(temp_path));
    if (fd < 0) return -1;
    (void)fchmod(fd, 0644);
    FILE *file = fdopen(fd, "w");
    if (!file) {
        close(fd);
        unlink(temp_path);
        return -1;
    }

    fprintf(file, "{\n  \"format\": \"%s\",\n  \"package_size\": %" PRIu64
                  ",\n  \"content_id\": ", pkg->fih ? "FIH" : "CNT", pkg->pkg_size);
    report_content_id(file, pkg->header);
    fputs(",\n  \"fih\": ", file);
    if (pkg->fih) {
        const unsigned char *fih = pkg->fih;
        fprintf(file, "{\"outer_pfs_offset\": %" PRIu64 ", \"outer_pfs_size\": %" PRIu64
                      ", \"outer_superblock_offset\": %" PRIu64 ", \"outer_superblock_size\": %" PRIu64
                      ", \"inner_logical_size\": %" PRIu64 ", \"naps_layout_size\": %" PRIu64
                      ", \"naps_layout_sha3_256\": \"",
                read_le64(fih + 0x10), read_le64(fih + 0x18), read_le64(fih + 0x20),
                read_le64(fih + 0x28), read_le64(fih + 0xA0), read_le64(fih + FIH_NAPS_SIZE_OFFSET));
        for (size_t i = 0; i < SHA3_256_SIZE; i++) fprintf(file, "%02x", (unsigned)fih[FIH_NAPS_DIGEST_OFFSET + i]);
        fputs("\"}", file);
    } else {
        fputs("null", file);
    }

    uint64_t cnt_size = report_cnt_size(pkg);
    fprintf(file, ",\n  \"cnt\": {\"offset\": %" PRIu64 ", \"size\": %" PRIu64
                  ", \"body_offset\": %" PRIu64 ", \"body_size\": %" PRIu64
                  ", \"entry_table_offset\": %u, \"entry_count\": %u},\n  \"si\": ",
            pkg->cnt_offset, cnt_size, __builtin_bswap64(pkg->header->body_offset),
            __builtin_bswap64(pkg->header->body_size), pkg->table_offset, pkg->entry_count);
    if (range_fits(pkg->cnt_offset, cnt_size, pkg->pkg_size)) {
        uint64_t si_offset = pkg->cnt_offset + cnt_size;
        fprintf(file, "{\"offset\": %" PRIu64 ", \"size\": %" PRIu64 "}",
                si_offset, pkg->pkg_size - si_offset);
    } else {
        fputs("null", file);
    }

    fprintf(file, ",\n  \"param_json\": \"%s\",\n  \"naps_layout\": \"%s\",\n  \"entries\": [\n",
            param_status, naps_status);
    for (uint32_t i = 0; i < pkg->entry_count && !ferror(file) && !abort_requested(); i++) {
        const struct cnt_pkg_table_entry *entry = &pkg->entries[i];
        fprintf(file, "    {\"id\": \"0x%08x\", \"flags1\": \"0x%08x\", \"flags2\": \"0x%08x\", "
                      "\"offset\": %u, \"size\": %u, \"name_table_offset\": %u}%s\n",
                entry->type, entry->flags1, entry->flags2, entry->offset, entry->size,
                entry->name_table_offset, i + 1 == pkg->entry_count ? "" : ",");
    }
    fputs("  ]\n}\n", file);
    int rc = ferror(file) ? -1 : 0;
    if (fclose(file) != 0) rc = -1;
    if (abort_requested()) { errno = ECANCELED; rc = -1; }
    if (rc == 0 && rename(temp_path, path) == 0) return 0;
    int saved_errno = errno;
    unlink(temp_path);
    errno = saved_errno;
    return -1;
}

static int export_naps_layout(const pkg_report_t *pkg, const ps5_pkg_metadata_output_t *output,
                              const char *dest, unsigned char *buf, const char **status)
{
    *status = "not_declared";
    if (!pkg->fih) return 0;
    const unsigned char *digest = pkg->fih + FIH_NAPS_DIGEST_OFFSET;
    uint64_t size = read_le64(pkg->fih + FIH_NAPS_SIZE_OFFSET);
    if (size == 0) return 0;
    uint64_t outer_size = read_le64(pkg->fih + 0x18);
    uint64_t outer_offset = read_le64(pkg->fih + 0x10);
    if (size < 16 || size > outer_size || !range_fits(outer_offset, outer_size, pkg->cnt_offset) ||
        memcmp(digest, (unsigned char[SHA3_256_SIZE]){0}, SHA3_256_SIZE) == 0) {
        *status = "invalid_fih";
        return 0;
    }

    *status = "not_found";
    /* A mounted PPR-PFS vnode can block indefinitely during open/fstat, even
     * with O_NONBLOCK and after the nested image has been detached. Never
     * probe it in the dump worker. CNT metadata remains available directly
     * from the package; NAPS requires an independent offline reader. */
    if (output->outer_mount && *output->outer_mount) {
        *status = "deferred_mounted_pfs";
        write_log(g_log_path,
                  "unpkg: NAPS read deferred: mounted outer PFS vnode may block; no path probe attempted");
        return 0;
    }
    const char *mounts[] = { output->outer_mount, output->nested_mount };
    const char *prefixes[] = { "", "uroot/" };
    for (size_t i = 0; i < sizeof(mounts) / sizeof(*mounts); i++) {
        if (!mounts[i] || !*mounts[i]) continue;
        for (size_t j = 0; j < sizeof(prefixes) / sizeof(*prefixes); j++) {
            if (abort_requested()) { errno = ECANCELED; return -1; }
            char path[PATH_MAX];
            if (snprintf(path, sizeof(path), "%s/%snaps_pkg_layout.dat", mounts[i], prefixes[j]) >=
                (int)sizeof(path)) continue;

            write_log(g_log_path, "unpkg: probing NAPS layout: %s", path);
            int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
            if (fd < 0) {
                if (errno != ENOENT && errno != ENOTDIR) *status = "unreadable";
                continue;
            }
            struct stat st;
            extract_result_t result = EXTRACT_SOURCE_ERROR;
            int raw_view = 0;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0) {
                if ((uint64_t)st.st_size == size) {
                    write_log(g_log_path, "unpkg: reading NAPS layout directly: %s (%" PRIu64 " bytes)", path, size);
                    result = extract_range(fd, -1, size, dest, buf, digest);
                } else if ((uint64_t)st.st_size > size) {
                    raw_view = 1;
                    write_log(g_log_path, "unpkg: reading stored NAPS layout via inode: %s (logical=%" PRIu64 ", stored=%" PRIu64 ")",
                              path, (uint64_t)st.st_size, size);
                    result = extract_raw_naps(fd, size, dest, digest);
                }
            }
            int saved_errno = errno;
            close(fd);
            if (result == EXTRACT_OUTPUT_ERROR || result == EXTRACT_RESTORE_ERROR) {
                if (result == EXTRACT_RESTORE_ERROR)
                    write_log(g_log_path, "unpkg: CRITICAL: could not verify NAPS inode flag restoration: %s", path);
                errno = saved_errno;
                return -1;
            }
            if (result == EXTRACT_OK) {
                *status = "verified";
                if (raw_view)
                    write_log(g_log_path, "unpkg: verified %" PRIu64 " stored NAPS bytes from %s", size, path);
                return 0;
            }
            *status = result == EXTRACT_DIGEST_MISMATCH ? "digest_mismatch" : "unreadable";
            write_log(g_log_path, "unpkg: NAPS layout %s: %s", *status, path);
        }
    }
    return 0;
}

static int export_pkg_metadata(int fd, const pkg_report_t *pkg,
                               const ps5_pkg_metadata_output_t *output,
                               const struct cnt_pkg_table_entry *param,
                               unsigned char *buf)
{
    if (abort_requested()) { errno = ECANCELED; return -1; }
    if (mkdirs(output->directory) != 0) return -1;

    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/param.json", output->directory) >= (int)sizeof(path))
        return -1;

    const char *param_status = "not_found";
    if (param && (param->flags1 & CNT_ENTRY_ENCRYPTED)) {
        param_status = "encrypted";
    } else if (param) {
        if (param->offset < pkg->body_offset || !range_fits(param->offset, param->size, pkg->cnt_size)) {
            errno = EINVAL;
            return -1;
        }
        write_log(g_log_path, "unpkg: exporting separate param.json (%u bytes)", param->size);
        if (extract_range(fd, (off_t)(pkg->cnt_offset + param->offset), param->size,
                          path, buf, NULL) != EXTRACT_OK) return -1;
        param_status = "exported";
    }
    if (strcmp(param_status, "exported") != 0 && unlink(path) != 0 && errno != ENOENT) return -1;

    if (snprintf(path, sizeof(path), "%s/naps_pkg_layout.dat", output->directory) >= (int)sizeof(path))
        return -1;
    const char *naps_status = "disabled";
    if (ENABLE_NAPS_DUMP) {
        write_log(g_log_path, "unpkg: exporting NAPS layout (if available)");
        if (export_naps_layout(pkg, output, path, buf, &naps_status) != 0) return -1;
    } else {
        write_log(g_log_path, "unpkg: NAPS layout dump is disabled");
    }
    if (strcmp(naps_status, "verified") != 0 && unlink(path) != 0 && errno != ENOENT) return -1;

    if (snprintf(path, sizeof(path), "%s/package.json", output->directory) >= (int)sizeof(path))
        return -1;
    write_log(g_log_path, "unpkg: writing package.json (NAPS layout: %s)", naps_status);
    if (write_pkg_report(path, pkg, param_status, naps_status) != 0) return -1;
    write_log(g_log_path, "unpkg: saved package report (param.json: %s, NAPS layout: %s) to %s",
              param_status, naps_status, output->directory);
    return 0;
}

/* ------------------- PKG Validation ------------------- */
int isfpkg_ps5(const char *pkgfn) {
    write_log(g_log_path, "isfpkg: Checking %s", pkgfn);

    int fd = open(pkgfn, O_RDONLY);
    if (fd == -1) {
        write_log(g_log_path, "isfpkg: open failed (errno: %d)", errno);
        return 1;
    }

    uint8_t header[4];
    if (read(fd, header, 4) != 4) {
        write_log(g_log_path, "isfpkg: read failed (errno: %d)", errno);
        close(fd);
        return 2;
    }
    close(fd);

    uint32_t magic = (uint32_t)header[0] | ((uint32_t)header[1] << 8) |
                     ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);

    if (magic == PS5_PKG_MAGIC || magic == CNT_MAGIC) {
        write_log(g_log_path, "isfpkg: Valid PKG Header");
        return 0;
    }

    write_log(g_log_path, "isfpkg: Invalid magic 0x%08X", magic);
    return 2;
}

int unpkg_ps5(const char *pkgfn, const char *tidpath,
              char content_id[PS5_CONTENT_ID_LENGTH + 1],
              const ps5_pkg_metadata_output_t *metadata)
{
    if (content_id) content_id[0] = '\0';
    write_log(g_log_path, "unpkg: Processing %s", pkgfn);

    int fd = open(pkgfn, O_RDONLY);
    if (fd < 0) {
        write_log(g_log_path, "unpkg: Could not open package: %s", strerror(errno));
        return -1;
    }

    int rc = -1;
    struct cnt_pkg_table_entry *entries = NULL;
    char *name_cache = NULL;
    unsigned char *buf = NULL;
    struct stat pkg_stat;
    struct cnt_pkg_main_header header;
    uint64_t cnt_offset;
    unsigned char fih[FIH_FIELDS_SIZE];
    if (fstat(fd, &pkg_stat) != 0 || pkg_stat.st_size < 0 ||
        read_cnt_header(fd, (uint64_t)pkg_stat.st_size, &cnt_offset, &header, fih) != 0) {
        write_log(g_log_path, "unpkg: Invalid or missing CNT header in %s", pkgfn);
        goto done;
    }

    uint64_t cnt_size = (uint64_t)pkg_stat.st_size - cnt_offset;
    uint64_t body_offset = __builtin_bswap64(header.body_offset);
    uint64_t body_size = __builtin_bswap64(header.body_size);
    if (!range_fits(body_offset, body_size, cnt_size)) {
        write_log(g_log_path, "unpkg: CNT body exceeds the package size");
        goto done;
    }
    if (body_size != 0) cnt_size = body_offset + body_size;
    else body_offset = 0;

    uint32_t table_offset = __builtin_bswap32(header.file_table_offset);
    uint32_t entry_count = __builtin_bswap32(header.table_entries_num);
    uint64_t table_size = (uint64_t)entry_count * sizeof(*entries);
    if (entry_count == 0 || entry_count > MAX_CNT_ENTRIES ||
        table_offset < sizeof(header) || !range_fits(table_offset, table_size, cnt_size)) {
        write_log(g_log_path, "unpkg: Invalid CNT file table");
        goto done;
    }

    entries = malloc((size_t)table_size);
    if (!entries) goto done;
    if (read_exact(fd, entries, (size_t)table_size, (off_t)(cnt_offset + table_offset)) != 0) {
        write_log(g_log_path, "unpkg: Failed reading CNT file table");
        goto done;
    }

    const struct cnt_pkg_table_entry *param = NULL;
    for (uint32_t i = 0; i < entry_count; i++) {
        struct cnt_pkg_table_entry *entry = &entries[i];
        entry->type = __builtin_bswap32(entry->type);
        entry->name_table_offset = __builtin_bswap32(entry->name_table_offset);
        entry->flags1 = __builtin_bswap32(entry->flags1);
        entry->flags2 = __builtin_bswap32(entry->flags2);
        entry->offset = __builtin_bswap32(entry->offset);
        entry->size = __builtin_bswap32(entry->size);
        if (!param && entry->type == 0x2000 && entry->size != 0) param = entry;
    }

    const struct cnt_pkg_table_entry *names = NULL;
    for (uint32_t i = 0; i < entry_count; i++) {
        const struct cnt_pkg_table_entry *entry = &entries[i];
        if (entry->type != CNT_NAME_TABLE || entry->size == 0) continue;
        if (entry->flags1 & CNT_ENTRY_ENCRYPTED) break;
        if (entry->offset < body_offset || !range_fits(entry->offset, entry->size, cnt_size)) {
            write_log(g_log_path, "unpkg: Invalid CNT name table");
            goto done;
        }
        names = entry;
        if (names->size <= NAME_CACHE_LIMIT) {
            name_cache = malloc(names->size);
            if (name_cache && read_exact(fd, name_cache, names->size,
                                         (off_t)(cnt_offset + names->offset)) != 0) {
                write_log(g_log_path, "unpkg: Failed reading the CNT name table");
                goto done;
            }
        }
        break;
    }

    int extracted = 0;
    unsigned int encrypted = 0;
    for (uint32_t i = 0; i < entry_count; i++) {
        const struct cnt_pkg_table_entry *entry = &entries[i];
        if (entry->type < 0x0400 || entry->size == 0) continue;

        if (entry->flags1 & CNT_ENTRY_ENCRYPTED) {
            encrypted++;
            continue;
        }

        char clean[512] = {0};
        uint32_t name_offset = entry->name_table_offset;
        if (names && name_offset != 0 && name_offset < names->size) {
            size_t length = names->size - name_offset;
            if (length > sizeof(clean)) length = sizeof(clean);
            if (name_cache) {
                memcpy(clean, name_cache + name_offset, length);
            } else if (read_exact(fd, clean, length, (off_t)(cnt_offset + names->offset + name_offset)) != 0) {
                write_log(g_log_path, "unpkg: Failed reading a CNT entry name");
                goto done;
            }
            if (!memchr(clean, '\0', length)) clean[0] = '\0';
        }
        if (!clean[0]) {
            const char *name = get_entry_name_by_type(entry->type);
            if (!name) continue;
            snprintf(clean, sizeof(clean), "%s", name);
        }
        clean_entry_name(clean);
        if (!safe_entry_name(clean)) continue;
        if (!param && entry->type == 0x1000 && strcmp(clean, "param.json") == 0) param = entry;
        /* The second pass writes package metadata without copying CNT entries. */
        if (!tidpath) continue;

        char full[512];
        if (snprintf(full, sizeof(full), "%s/sce_sys/%s", tidpath, clean) >=
            (int)sizeof(full)) {
            write_log(g_log_path, "unpkg: Destination path too long for %s", clean);
            goto done;
        }

        if (entry->offset < body_offset || !range_fits(entry->offset, entry->size, cnt_size)) {
            write_log(g_log_path, "unpkg: %s lies outside the CNT", clean);
            goto done;
        }

        if (!buf) {
            buf = malloc(EXTRACT_BUF_SIZE);
            if (!buf) goto done;
        }
        write_log(g_log_path, "unpkg: extracting CNT entry %u/%u id=0x%x path=%s size=%u",
                  i + 1, entry_count, entry->type, clean, entry->size);
        char *slash = strrchr(full, '/');
        *slash = '\0';
        int dir_rc = mkdirs(full);
        *slash = '/';
        if (dir_rc != 0 || extract_range(fd, (off_t)(cnt_offset + entry->offset), entry->size,
                                         full, buf, NULL) != EXTRACT_OK) {
            write_log(g_log_path, "unpkg: Failed to extract %s: %s", clean, strerror(errno));
            goto done;
        }
        extracted++;
        write_log(g_log_path, "Extracted directly: %s (%u bytes)", clean, entry->size);
    }

    if (metadata) {
        write_log(g_log_path, "unpkg: CNT entries complete; preparing separate package metadata");
        if (!buf) {
            buf = malloc(EXTRACT_BUF_SIZE);
            if (!buf) goto done;
        }
        const pkg_report_t report = {
            .pkg_size = (uint64_t)pkg_stat.st_size,
            .cnt_offset = cnt_offset,
            .cnt_size = cnt_size,
            .body_offset = body_offset,
            .table_offset = table_offset,
            .entry_count = entry_count,
            .fih = cnt_offset != 0 ? fih : NULL,
            .header = &header,
            .entries = entries
        };
        if (export_pkg_metadata(fd, &report, metadata, param, buf) != 0) {
            write_log(g_log_path, "unpkg: Failed writing package report: %s", strerror(errno));
            goto done;
        }
    }

    write_log(g_log_path, "unpkg: Extracted %d metadata files, skipped %u encrypted entries",
              extracted, encrypted);
    if (content_id && header.content_id[PS5_CONTENT_ID_LENGTH] == '\0')
        memcpy(content_id, header.content_id, PS5_CONTENT_ID_LENGTH + 1);
    rc = 0;

done:
    free(buf);
    free(name_cache);
    free(entries);
    close(fd);
    return rc;
}
