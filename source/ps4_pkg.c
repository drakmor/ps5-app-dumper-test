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
#include <sys/stat.h>
#include <errno.h>

#include "ps4_pkg.h"
#include "dump_temp.h"
#include "utils.h"

#define EXTRACT_BUF_SIZE (1024 * 1024)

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

static int extract_range(int src_fd, uint64_t src_size, uint64_t offset,
                         uint64_t size, const char *dst_path, unsigned char *buf)
{
    if (offset > src_size || size > src_size - offset || offset > INT64_MAX) {
        errno = EINVAL;
        return -1;
    }
    char temp_path[544];
    int out_fd = open_dump_temp(dst_path, temp_path, sizeof(temp_path));
    if (out_fd < 0) return -1;
    (void)fchmod(out_fd, 0644);

    uint64_t done = 0;
    int rc = 0;
    while (done < size) {
        if (abort_requested()) { rc = -1; break; }
        uint64_t remaining = size - done;
        size_t chunk = remaining < EXTRACT_BUF_SIZE ? (size_t)remaining : EXTRACT_BUF_SIZE;
        size_t got = 0;
        while (got < chunk) {
            ssize_t n = pread(src_fd, buf + got, chunk - got, (off_t)(offset + done + got));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { rc = -1; goto done; }
            got += (size_t)n;
        }
        size_t written = 0;
        while (written < chunk) {
            ssize_t n = write(out_fd, buf + written, chunk - written);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { rc = -1; goto done; }
            written += (size_t)n;
        }
        done += chunk;
    }

done:
    if (close(out_fd) != 0) rc = -1;
    if (rc == 0 && !abort_requested() && rename(temp_path, dst_path) == 0) return 0;
    unlink(temp_path);
    return -1;
}

/* ------------------- Endian Swap ------------------- */
static inline uint16_t bswap_16(uint16_t v) {
    return (uint16_t)(((v & 0x00FFU) << 8) | ((v & 0xFF00U) >> 8));
}

static inline uint32_t bswap_32(uint32_t v) {
    return (uint32_t)(((v & 0x000000FFUL) << 24) |
           ((v & 0x0000FF00UL) <<  8) |
           ((v & 0x00FF0000UL) >>  8) |
           ((v & 0xFF000000UL) >> 24));
}

/* ------------------- Read Null-Terminated String ------------------- */

/* ------------------- Fallback Name Mapping ------------------- */
static char *get_entry_name_by_type(uint32_t type) {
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
        case 0x1000: return "param.sfo";
        case 0x1001: return "playgo-chunk.dat";
        case 0x1002: return "playgo-chunk.sha";
        case 0x1003: return "playgo-manifest.xml";
        case 0x1004: return "pronunciation.xml";
        case 0x1005: return "pronunciation.sig";
        case 0x1006: return "pic1.png";
        case 0x1007: return "pubtoolinfo.dat";
        case 0x1200: return "icon0.png";
        case 0x1220: return "pic0.png";
        case 0x1240: return "snd0.at9";
        case 0x1260: return "changeinfo/changeinfo.xml";
        case 0x1280: return "icon0.dds";
        case 0x12A0: return "pic0.dds";
        case 0x12C0: return "pic1.dds";
        default: return NULL;
    }
}

/* ------------------- PKG Validation ------------------- */
int isfpkg_ps4(const char *pkgfn) {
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
    write_log(g_log_path, "isfpkg: Raw bytes: %02X %02X %02X %02X → magic: 0x%08X",
              header[0], header[1], header[2], header[3], magic);

    if (magic != bswap_32(PS4_PKG_MAGIC)) {
        write_log(g_log_path, "isfpkg: Invalid magic 0x%08X (expected 0x%08X)", magic, bswap_32(PS4_PKG_MAGIC));
        return 2;
    }

    write_log(g_log_path, "isfpkg: Valid PS4 PKG");
    return 0;
}

/* Package names may carry a leading path; the dump wants the bare name
   below sce_sys. */
static void clean_entry_name(char *name)
{
    if (strncmp(name, "/sce_sys/", 9) == 0)      memmove(name, name + 9, strlen(name + 9) + 1);
    else if (strncmp(name, "sce_sys/", 8) == 0)  memmove(name, name + 8, strlen(name + 8) + 1);

    if (strncmp(name, "/mnt/usb0/", 10) == 0)    memmove(name, name + 10, strlen(name + 10) + 1);
    else if (strncmp(name, "mnt/usb0/", 9) == 0) memmove(name, name + 9, strlen(name + 9) + 1);

    if (name[0] == '/') memmove(name, name + 1, strlen(name));
}

/* ------------------- Main Extractor ------------------- */
int unpkg_ps4(const char *pkgfn, const char *tidpath) {
    write_log(g_log_path, "unpkg: Opening %s", pkgfn);
    int fdin = open(pkgfn, O_RDONLY);
    if (fdin == -1) { write_log(g_log_path, "unpkg: open failed (errno: %d)", errno); return 1; }

    struct stat pkg_stat;
    if (fstat(fdin, &pkg_stat) != 0 || pkg_stat.st_size < 0) {
        close(fdin);
        return 2;
    }
    uint64_t pkg_size = (uint64_t)pkg_stat.st_size;

    struct cnt_pkg_main_header hdr;
    if (read(fdin, &hdr, sizeof(hdr)) != sizeof(hdr)) { close(fdin); return 2; }

    if (hdr.magic != bswap_32(PS4_PKG_MAGIC)) { close(fdin); return 3; }
    write_log(g_log_path, "unpkg: Valid PS4 PKG");

    uint32_t table_offset = bswap_32(hdr.file_table_offset);
    uint16_t n_entries = bswap_16(hdr.table_entries_num);
    write_log(g_log_path, "unpkg: Table: %d entries @ 0x%X", n_entries, table_offset);

    if (table_offset > pkg_size ||
        (uint64_t)n_entries * sizeof(struct cnt_pkg_table_entry) > pkg_size - table_offset ||
        lseek(fdin, table_offset, SEEK_SET) < 0) {
        close(fdin);
        return 7;
    }
    struct cnt_pkg_table_entry *entries = calloc(n_entries, sizeof(*entries));
    if (!entries) { close(fdin); return 6; }
    if (read(fdin, entries, sizeof(*entries) * n_entries) != sizeof(*entries) * n_entries) {
        free(entries); close(fdin); return 7;
    }

    for (int i = 0; i < n_entries; i++) {
        entries[i].type              = bswap_32(entries[i].type);
        entries[i].name_table_offset = bswap_32(entries[i].name_table_offset);
        entries[i].offset            = bswap_32(entries[i].offset);
        entries[i].size              = bswap_32(entries[i].size);
    }

    char out_dir[512];
    if (snprintf(out_dir, sizeof(out_dir), "%s/sce_sys", tidpath) >= (int)sizeof(out_dir) ||
        mkdirs(out_dir) != 0) {
        free(entries);
        close(fdin);
        return 8;
    }

    /* The name table is one blob of NUL terminated strings; every entry
       points into it by byte offset. Handing the strings out in sequence
       instead - as this used to - shifts the names by one as soon as a
       single entry is named by its type, so files end up under each
       other's names. */
    char  *name_blob = NULL;
    size_t name_blob_size = 0;

    for (int i = 0; i < n_entries; i++) {
        if (entries[i].type != PS4_PKG_ENTRY_TYPE_NAME_TABLE) continue;
        if (entries[i].size == 0 || entries[i].size > 64 * 1024) break;

        name_blob = malloc(entries[i].size + 1);
        if (!name_blob) break;

        if (entries[i].offset > pkg_size || entries[i].size > pkg_size - entries[i].offset ||
            lseek(fdin, entries[i].offset, SEEK_SET) < 0 ||
            read(fdin, name_blob, entries[i].size) != (ssize_t)entries[i].size) {
            free(name_blob);
            name_blob = NULL;
            break;
        }

        name_blob[entries[i].size] = '\0';   /* so a damaged table cannot run off */
        name_blob_size = entries[i].size;
        break;
    }

    // === EXTRACT FILES ===
    int extracted = 0;
    int failed = 0;
    unsigned char *buf = NULL;

    for (int i = 0; i < n_entries; i++) {
        uint32_t type = entries[i].type;
        uint32_t off  = entries[i].offset;
        uint32_t sz   = entries[i].size;

        if (type < 0x0400 || sz == 0 || sz > 100*1024*1024) continue;
        if (abort_requested()) { failed = 1; break; }

        /* the table name wins: it is what the package itself says */
        const char *name = NULL;
        if (name_blob && entries[i].name_table_offset < name_blob_size) {
            const char *candidate = name_blob + entries[i].name_table_offset;
            size_t remaining = name_blob_size - entries[i].name_table_offset;
            if (memchr(candidate, '\0', remaining)) name = candidate;
        }
        if (!name || !name[0])
            name = get_entry_name_by_type(type);
        if (!name || !name[0]) continue;
        if (strnlen(name, 256) >= 256) continue;

        char clean[256];
        strncpy(clean, name, sizeof(clean) - 1);
        clean[sizeof(clean) - 1] = '\0';
        clean_entry_name(clean);
        if (!safe_entry_name(clean)) continue;

        char full[512];
        if (snprintf(full, sizeof(full), "%s/%s", out_dir, clean) >= (int)sizeof(full))
            continue;

        char *p = strrchr(full, '/');
        *p = '\0';
        int dir_rc = mkdirs(full);
        *p = '/';
        if (dir_rc != 0) { failed = 1; break; }
        if (!buf) {
            buf = malloc(EXTRACT_BUF_SIZE);
            if (!buf) { failed = 1; break; }
        }

        if (extract_range(fdin, pkg_size, off, sz, full, buf) == 0) {
            extracted++;
            write_log(g_log_path, "unpkg: Extracted %s (%u bytes)", clean, sz);
        } else {
            write_log(g_log_path, "unpkg: Failed to extract %s", clean);
            failed = 1;
        }
    }

    free(buf);
    free(name_blob);
    free(entries);
    close(fdin);

    if (failed) {
        write_log(g_log_path, "unpkg: FAILED after extracting %d files", extracted);
        return 8;
    }
    write_log(g_log_path, "unpkg: SUCCESS - %d files extracted", extracted);
    return 0;
}
