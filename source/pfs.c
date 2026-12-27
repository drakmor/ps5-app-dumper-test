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

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#include "pfs.h"
#include "archive_backup.h"
#include "dump_temp.h"
#include "utils.h"

#define BUFFER_SIZE   0x100000   /* 1 MB */

static int pread_full(int fd, void *buf, size_t size, uint64_t offset)
{
    unsigned char *p = buf;
    size_t done = 0;

    if (offset > INT64_MAX || size > (uint64_t)INT64_MAX - offset) {
        errno = EOVERFLOW;
        return -1;
    }
    while (done < size) {
        ssize_t n = pread(fd, p + done, size - done, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t size)
{
    const unsigned char *p = buf;
    size_t done = 0;

    while (done < size) {
        ssize_t n = write(fd, p + done, size - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

/* ----------------------------------------------------------------- */
/*  Helper: safe string concatenation                                */
/* ----------------------------------------------------------------- */
static char *strcat_alloc(const char *a, const char *b)
{
    if (!a) a = "";
    if (!b) b = "";
    size_t len_a = strlen(a);
    size_t len_b = strlen(b);
    if (len_b > SIZE_MAX - 2 || len_a > SIZE_MAX - len_b - 2) return NULL;
    char *out = malloc(len_a + len_b + 2);
    if (!out) return NULL;
    memcpy(out, a, len_a);
    if (len_a && len_b) out[len_a] = '/';
    memcpy(out + len_a + (len_a && len_b ? 1 : 0), b, len_b);
    out[len_a + (len_a && len_b ? 1 : 0) + len_b] = '\0';
    return out;
}

/* ----------------------------------------------------------------- */
/*  Copy chunk with progress                                         */
/* ----------------------------------------------------------------- */
static void report_progress(pfs_progress_cb cb)
{
    if (!cb) return;
    copy_progress_t progress;
    copy_progress_snapshot(&progress);
    cb(progress.copied_bytes, progress.total_bytes, progress.file);
}

static int copy_chunk(int pfs_fd, uint64_t src_off, const char *dst_path,
                      uint64_t size, pfs_progress_cb progress)
{
    int archive_rc = archive_backup_route_range(pfs_fd, src_off, dst_path,
                                                size, 0777);
    if (archive_rc != ARCHIVE_BACKUP_NOT_ACTIVE) {
        if (archive_rc == 0) report_progress(progress);
        return archive_rc;
    }

    char temp_path[PATH_MAX];
    int out_fd = open_dump_temp(dst_path, temp_path, sizeof(temp_path));
    if (out_fd < 0) return -1;
    (void)fchmod(out_fd, 0755);
    copy_progress_set_file(dst_path);

    size_t capacity = size > BUFFER_SIZE ? BUFFER_SIZE : (size_t)size;
    char *buf = capacity ? malloc(capacity) : NULL;

    uint64_t copied = 0;
    int rc = capacity && !buf ? -1 : 0;
    while (rc == 0 && size) {
        if (abort_requested()) {
            errno = ECANCELED;
            rc = -1;
            break;
        }
        size_t chunk = size > capacity ? capacity : (size_t)size;
        if (src_off > UINT64_MAX - copied ||
            pread_full(pfs_fd, buf, chunk, src_off + copied) != 0 ||
            write_full(out_fd, buf, chunk) != 0) {
            rc = -1;
            break;
        }

        copied += chunk;
        size   -= chunk;

        copy_progress_add(chunk);
        report_progress(progress);
    }

    free(buf);
    if (close(out_fd) != 0) rc = -1;
    if (rc == 0 && !abort_requested() && rename(temp_path, dst_path) == 0) return 0;
    unlink(temp_path);
    return -1;
}

/* ----------------------------------------------------------------- */
/*  Recursive parser with progress                                   */
/* ----------------------------------------------------------------- */
static int parse_dir(int pfs_fd, uint64_t pfs_size, const struct pfs_header_t *hdr,
                      const struct di_d32 *inodes,
                      size_t inode_count,
                      uint32_t ino, int level,
                      const char *parent_path,
                      int dry_run,
                      pfs_progress_cb progress,
                      uint64_t *total_size)
{
    if (ino >= inode_count || level > 128) return -1;
    const struct di_d32 *node = &inodes[ino];

    for (uint32_t b = 0; b < node->blocks; ++b) {
        if (archive_backup_failed() || abort_requested()) return -1;
        uint64_t logical_offset = (uint64_t)b * hdr->blocksz;
        if (logical_offset >= node->size) break;
        if (node->db[0] > UINT32_MAX - b) return -1;
        uint32_t db  = node->db[0] + b;
        uint64_t pos = (uint64_t)hdr->blocksz * db;
        uint64_t block_bytes = node->size - logical_offset;
        if (block_bytes > hdr->blocksz) block_bytes = hdr->blocksz;
        if (block_bytes > UINT64_MAX - pos) return -1;
        uint64_t end = pos + block_bytes;
        if (end > pfs_size) return -1;

        while (pos < end) {
            struct dirent_t ent;
            if (end - pos < sizeof(ent) ||
                pread_full(pfs_fd, &ent, sizeof(ent), pos) != 0)
                return -1;

            if (ent.type == 0) break;
            if (ent.entsize < sizeof(ent) || ent.entsize > end - pos ||
                ent.namelen > ent.entsize - sizeof(ent) || ent.ino >= inode_count)
                return -1;

            char *name = malloc((size_t)ent.namelen + 1);
            if (!name) return -1;
            name[ent.namelen] = '\0';
            if (level > 0) {
                if (ent.namelen == 0) {
                    free(name);
                    return -1;
                }
                if (pread_full(pfs_fd, name, ent.namelen, pos + sizeof(ent)) != 0) {
                    free(name);
                    return -1;
                }
                if (memchr(name, '\0', ent.namelen) || strchr(name, '/') || strchr(name, '\\') ||
                    strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
                    free(name);
                    return -1;
                }
            } else {
                name[0] = '\0';
            }

            char *full_path = strcat_alloc(parent_path, name);
            free(name);
            if (!full_path) return -1;

            if (ent.type == 2 && level > 0) {
                if (dry_run) {
                    if (UINT64_MAX - *total_size < inodes[ent.ino].size) {
                        free(full_path);
                        return -1;
                    }
                    *total_size += inodes[ent.ino].size;
                } else {
                    uint64_t off = (uint64_t)hdr->blocksz * inodes[ent.ino].db[0];
                    if (off > pfs_size || inodes[ent.ino].size > pfs_size - off ||
                        copy_chunk(pfs_fd, off, full_path, inodes[ent.ino].size, progress) != 0) {
                        free(full_path);
                        return -1;
                    }
                }
            } else if (ent.type == 3) {
                if (!dry_run && mkdir(full_path, 0777) != 0 && errno != EEXIST) {
                    free(full_path);
                    return -1;
                }
                if (parse_dir(pfs_fd, pfs_size, hdr, inodes, inode_count,
                              ent.ino, level + 1, full_path, dry_run,
                              progress, total_size) != 0) {
                    free(full_path);
                    return -1;
                }
            }

            free(full_path);
            pos += ent.entsize;
        }
    }
    return 0;
}

/* ----------------------------------------------------------------- */
/*  Public entry point – with progress                               */
/* ----------------------------------------------------------------- */
int unpfs(const char *pfs_path, const char *out_dir, pfs_progress_cb progress)
{
    if (!pfs_path || !out_dir) return -1;

    int pfs_fd = open(pfs_path, O_RDONLY, 0);
    if (pfs_fd < 0) return -1;

    struct stat pfs_stat;
    if (fstat(pfs_fd, &pfs_stat) != 0 || pfs_stat.st_size < 0) {
        close(pfs_fd);
        return -1;
    }
    uint64_t pfs_size = (uint64_t)pfs_stat.st_size;

    struct pfs_header_t *hdr = malloc(sizeof(*hdr));
    if (!hdr) { close(pfs_fd); return -1; }

    if (pread_full(pfs_fd, hdr, sizeof(*hdr), 0) != 0) {
        free(hdr); close(pfs_fd); return -1;
    }

    if (hdr->blocksz < sizeof(struct di_d32) || hdr->ndinode == 0 ||
        hdr->ndinode > SIZE_MAX / sizeof(struct di_d32) ||
        hdr->superroot_ino >= hdr->ndinode) {
        free(hdr); close(pfs_fd); return -1;
    }
    size_t inode_count = (size_t)hdr->ndinode;
    size_t per_block = hdr->blocksz / sizeof(struct di_d32);
    uint64_t required_blocks = (inode_count - 1) / per_block + 1;
    if (required_blocks > hdr->ndinodeblock || required_blocks >= pfs_size / hdr->blocksz +
        (pfs_size % hdr->blocksz != 0)) {
        free(hdr); close(pfs_fd); return -1;
    }
    struct di_d32 *inodes = calloc(inode_count, sizeof(struct di_d32));
    if (!inodes) { free(hdr); close(pfs_fd); return -1; }

    size_t ix = 0;
    int rc = -1;
    for (uint64_t i = 0; i < hdr->ndinodeblock && ix < inode_count; ++i) {
        if (abort_requested() || i + 1 > pfs_size / hdr->blocksz) goto cleanup;
        uint64_t off = (uint64_t)hdr->blocksz * (i + 1);
        size_t count = inode_count - ix < per_block ? inode_count - ix : per_block;
        size_t bytes = count * sizeof(*inodes);
        if (bytes > pfs_size - off || pread_full(pfs_fd, &inodes[ix], bytes, off) != 0)
            goto cleanup;
        ix += count;
    }
    if (ix != inode_count) goto cleanup;

    /* === DRY RUN: calculate total size === */
    uint64_t total_size = 0;
    if (parse_dir(pfs_fd, pfs_size, hdr, inodes, inode_count,
                  (uint32_t)hdr->superroot_ino, 0, out_dir, 1, NULL,
                  &total_size) != 0)
        goto cleanup;

    /* === SET GLOBAL PROGRESS STATE === */
    copy_progress_add_total(total_size);

    /* === CREATE ROOT DIR === */
    if (mkdirs(out_dir) != 0) goto cleanup;

    /* === REAL EXTRACTION WITH PROGRESS === */
    if (parse_dir(pfs_fd, pfs_size, hdr, inodes, inode_count,
                  (uint32_t)hdr->superroot_ino, 0, out_dir, 0, progress,
                  NULL) != 0)
        goto cleanup;
    rc = 0;

cleanup:
    free(inodes);
    free(hdr);
    close(pfs_fd);
    return rc;
}
