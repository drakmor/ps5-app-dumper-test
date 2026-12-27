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

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dump_temp.h"
#include "elf2fself.h"
#include "sha256.h"
#include "utils.h"

#define SELF_PS5_MAGIC      0xEEF51454

#define PT_SCE_DYNLIBDATA   0x61000000
#define PT_SCE_RELRO        0x61000010
#define PT_SCE_COMMENT      0x6FFFFF00
#define PT_SCE_VERSION      0x6FFFFF01

#define META_ENTRY_SIZE     0x4000
#define SELF_DIGEST_FLAGS   0x10004U
#define SELF_BLOCK_FLAGS    0x2804U
#define SELF_SEGMENT_SHIFT  20
#define ROUND_UP(val, alignment) \
    (((uint64_t)(val) + ((uint64_t)(alignment) - 1U)) & \
     ~((uint64_t)(alignment) - 1U))

typedef struct self_head {
    uint32_t magic;
    uint8_t  version;
    uint8_t  mode;
    uint8_t  endian;
    uint8_t  attrs;
    uint32_t key_type;
    uint16_t header_size;
    uint16_t meta_size;
    uint64_t file_size;
    uint16_t num_entries;
    uint16_t flags;
    uint8_t  pad[4];
} self_head_t;

typedef struct self_entry {
    uint64_t flags;
    uint64_t offset;
    uint64_t enc_size;
    uint64_t dec_size;
} self_entry_t;

typedef struct self_exinfo {
    uint64_t authid;
    uint64_t type;
    uint64_t app_version;
    uint64_t fw_version;
    uint8_t  digest[0x20];
} self_exinfo_t;

typedef struct self_npdrm_block {
    uint16_t type;
    uint8_t  unknown[0x0e];
    uint8_t  content_id_prefix[0x13];
    uint8_t  random_pad[0x0d];
} self_npdrm_block_t;

typedef struct self_meta_block {
    uint8_t unknown[0x50];
} self_meta_block_t;

typedef struct self_meta_foot {
    uint8_t  unknown0[0x30];
    int32_t  unknown1;
    uint8_t  unknown2[0x1c];
} self_meta_foot_t;

_Static_assert(sizeof(self_head_t) == 0x20, "SELF header layout");
_Static_assert(sizeof(self_entry_t) == 0x20, "SELF entry layout");
_Static_assert(sizeof(self_npdrm_block_t) == 0x30, "NPDRM control block layout");

/* ====================== Helper Functions ====================== */

static const char *get_fname(const char *path)
{
    const char *fname = strrchr(path, '/');
    return fname ? fname + 1 : path;
}

static int has_segment_data(const Elf64_Phdr *phdr)
{
    return phdr->p_filesz != 0 &&
        (phdr->p_type == PT_LOAD || phdr->p_type == PT_SCE_RELRO ||
         phdr->p_type == PT_SCE_DYNLIBDATA || phdr->p_type == PT_SCE_COMMENT);
}

static int fs_nread(int fd, void *buf, size_t n)
{
    uint8_t *p = buf;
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
    const uint8_t *p = buf;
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

static int fs_ncopy(int fd_in, int fd_out, uint64_t size)
{
    uint64_t copied = 0;
    char buf[0x4000];

    while (copied < size) {
        if (abort_requested()) {
            errno = ECANCELED;
            return -1;
        }
        uint64_t remaining = size - copied;
        size_t n = remaining < sizeof(buf) ? (size_t)remaining : sizeof(buf);

        if (fs_nread(fd_in, buf, n)) return -1;
        if (fs_nwrite(fd_out, buf, n)) return -1;
        copied += n;
    }
    return 0;
}

/* alignment is either 1 or 16 for SELF entries. */
static int advance_aligned(uint64_t *offset, uint64_t size, uint64_t alignment)
{
    if (size > INT64_MAX - *offset || *offset + size > INT64_MAX - (alignment - 1))
        return -1;
    *offset = ROUND_UP(*offset + size, alignment);
    return 0;
}

static int fs_sha256sum(int fd, uint64_t size, uint8_t hash[SHA256_BLOCK_SIZE])
{
    uint8_t buf[META_ENTRY_SIZE];
    SHA256_CTX ctx;

    if (lseek(fd, 0, SEEK_SET) < 0) return -1;

    sha256_init(&ctx);
    while (size != 0) {
        if (abort_requested()) {
            errno = ECANCELED;
            return -1;
        }
        size_t chunk = size < sizeof(buf) ? (size_t)size : sizeof(buf);
        if (fs_nread(fd, buf, chunk) != 0) return -1;
        sha256_update(&ctx, buf, chunk);
        size -= chunk;
    }
    sha256_final(&ctx, hash);
    return 0;
}

int elf2fself(const char *elf_path, const char *fself_path, int is_ps4,
              const char *content_id)
{
    self_head_t head = {
        .magic    = SELF_PS5_MAGIC,
        .version  = is_ps4 ? 0 : 0x10,
        .mode     = 1,
        .endian   = 1,
        .attrs    = 0x12,
        .key_type = is_ps4 ? 0x101 : 0x10000101,
        .flags    = is_ps4 ? 0x22 : 0x32
    };
    self_exinfo_t exinfo = { .authid = 0x3100000000000002, .type = 1 };
    self_npdrm_block_t npdrm = { .type = 3 };
    self_meta_foot_t metafoot = { .unknown1 = is_ps4 ? 0x10000 : 0 };
    const self_meta_block_t metablk = {0};
    const uint8_t zeroes[0x220] = {0};
    size_t signature_size = is_ps4 ? 0x200 : sizeof(zeroes);

    if (!is_ps4 && content_id && strlen(content_id) >= sizeof(npdrm.content_id_prefix))
        memcpy(npdrm.content_id_prefix, content_id, sizeof(npdrm.content_id_prefix));

    int elf_fd = open(elf_path, O_RDONLY);
    if (elf_fd < 0) {
        write_log(g_log_path, "elf2fself: open(%s) failed: %s", elf_path, strerror(errno));
        return -1;
    }

    int rc = -1;
    int self_fd = -1;
    char temp_path[PATH_MAX];
    int temp_created = 0;
    uint8_t *elf_headers = NULL;
    self_entry_t *entries = NULL;
    struct stat input;
    Elf64_Ehdr ehdr;
    if (fstat(elf_fd, &input) != 0 || !S_ISREG(input.st_mode) ||
        input.st_size < (off_t)sizeof(ehdr) || fs_nread(elf_fd, &ehdr, sizeof(ehdr)) != 0) {
        write_log(g_log_path, "elf2fself: Could not read the ELF header from %s", elf_path);
        goto done;
    }

    uint64_t elf_size = (uint64_t)input.st_size;
    size_t phdrs_size = (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr);
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 || ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_ehsize != sizeof(ehdr) || ehdr.e_phentsize != sizeof(Elf64_Phdr) ||
        ehdr.e_phnum == 0 || ehdr.e_phoff < sizeof(ehdr) || ehdr.e_phoff > elf_size ||
        phdrs_size > elf_size - ehdr.e_phoff || ehdr.e_phoff + phdrs_size > UINT16_MAX) {
        write_log(g_log_path, "elf2fself: Invalid ELF header or program header table");
        goto done;
    }

    size_t elf_headers_size = (size_t)ehdr.e_phoff + phdrs_size;
    elf_headers = malloc(elf_headers_size);
    if (!elf_headers) goto done;
    memcpy(elf_headers, &ehdr, sizeof(ehdr));
    if (fs_nread(elf_fd, elf_headers + sizeof(ehdr), elf_headers_size - sizeof(ehdr)) != 0) {
        write_log(g_log_path, "elf2fself: Could not read the ELF program headers: %s", strerror(errno));
        goto done;
    }

    const uint8_t *phdrs = elf_headers + ehdr.e_phoff;
    /* The embedded ELF headers must fit in the 16-bit SELF header size. */
    uint16_t phdr_indices[UINT16_MAX / sizeof(Elf64_Phdr)];
    size_t segment_count = 0;
    Elf64_Phdr version = {0};
    for (size_t i = 0; i < ehdr.e_phnum; i++) {
        Elf64_Phdr phdr;
        memcpy(&phdr, phdrs + i * sizeof(phdr), sizeof(phdr));
        if (phdr.p_type == PT_SCE_VERSION && phdr.p_filesz != 0) version = phdr;
        if (!has_segment_data(&phdr)) continue;

        if (phdr.p_offset > elf_size || phdr.p_filesz > elf_size - phdr.p_offset) {
            write_log(g_log_path, "elf2fself: ELF segment %zu exceeds the input size", i);
            goto done;
        }
        phdr_indices[segment_count++] = (uint16_t)i;
    }
    if (segment_count == 0) {
        write_log(g_log_path, "elf2fself: ELF has no supported loadable segments");
        goto done;
    }
    if (version.p_filesz != 0 &&
        (version.p_offset > elf_size || version.p_filesz > elf_size - version.p_offset)) {
        write_log(g_log_path, "elf2fself: Invalid PT_SCE_VERSION segment");
        goto done;
    }

    head.num_entries = (uint16_t)(segment_count * 2);
    size_t entry_bytes = head.num_entries * sizeof(*entries);
    size_t unaligned_header = sizeof(head) + entry_bytes + elf_headers_size;
    size_t padded_header = ROUND_UP(unaligned_header, 0x10);
    size_t header_size = padded_header + sizeof(exinfo) + sizeof(npdrm);
    size_t meta_size = head.num_entries * sizeof(metablk) + sizeof(metafoot) + signature_size;
    if (header_size > UINT16_MAX || meta_size > UINT16_MAX) {
        write_log(g_log_path, "elf2fself: SELF header or metadata is too large");
        goto done;
    }
    head.header_size = (uint16_t)header_size;
    head.meta_size = (uint16_t)meta_size;

    entries = calloc(head.num_entries, sizeof(*entries));
    if (!entries) goto done;
    uint64_t offset = header_size + meta_size;
    for (size_t i = 0; i < segment_count; i++) {
        size_t phdr_index = phdr_indices[i];
        size_t digest_index = i * 2;
        size_t block_index = digest_index + 1;
        Elf64_Phdr phdr;
        memcpy(&phdr, phdrs + phdr_index * sizeof(phdr), sizeof(phdr));

        uint64_t digest_size = ROUND_UP(phdr.p_filesz, META_ENTRY_SIZE) /
            META_ENTRY_SIZE * SHA256_BLOCK_SIZE;
        entries[digest_index] = (self_entry_t){
            .flags = ((uint64_t)block_index << SELF_SEGMENT_SHIFT) | SELF_DIGEST_FLAGS,
            .offset = offset,
            .enc_size = digest_size,
            .dec_size = digest_size
        };
        if (advance_aligned(&offset, digest_size, 0x10) != 0) {
            write_log(g_log_path, "elf2fself: SELF digest layout overflow");
            goto done;
        }
        entries[block_index] = (self_entry_t){
            .flags = ((uint64_t)phdr_index << SELF_SEGMENT_SHIFT) | SELF_BLOCK_FLAGS,
            .offset = offset,
            .enc_size = phdr.p_filesz,
            .dec_size = phdr.p_filesz
        };
        uint64_t alignment = is_ps4 || i + 1 < segment_count ? 0x10 : 1;
        if (advance_aligned(&offset, phdr.p_filesz, alignment) != 0) {
            write_log(g_log_path, "elf2fself: SELF segment layout overflow");
            goto done;
        }
    }
    head.file_size = offset;
    if (version.p_filesz > INT64_MAX - head.file_size) {
        write_log(g_log_path, "elf2fself: SELF version trailer exceeds the output size limit");
        goto done;
    }
    if (fs_sha256sum(elf_fd, elf_size, exinfo.digest) != 0) {
        write_log(g_log_path, "elf2fself: Could not hash %s: %s", elf_path, strerror(errno));
        goto done;
    }

    self_fd = open_dump_temp(fself_path, temp_path, sizeof(temp_path));
    if (self_fd < 0) {
        write_log(g_log_path, "elf2fself: Could not create temporary output for %s: %s",
                  fself_path, strerror(errno));
        goto done;
    }
    temp_created = 1;
    (void)fchmod(self_fd, 0755);

    if (fs_nwrite(self_fd, &head, sizeof(head)) != 0 ||
        fs_nwrite(self_fd, entries, entry_bytes) != 0 ||
        fs_nwrite(self_fd, elf_headers, elf_headers_size) != 0 ||
        fs_nwrite(self_fd, zeroes, padded_header - unaligned_header) != 0 ||
        fs_nwrite(self_fd, &exinfo, sizeof(exinfo)) != 0 ||
        fs_nwrite(self_fd, &npdrm, sizeof(npdrm)) != 0) {
        write_log(g_log_path, "elf2fself: Could not write the SELF header: %s", strerror(errno));
        goto done;
    }

    for (size_t i = 0; i < head.num_entries; i++) {
        if (fs_nwrite(self_fd, &metablk, sizeof(metablk)) != 0) {
            write_log(g_log_path, "elf2fself: Could not write a SELF metadata block: %s", strerror(errno));
            goto done;
        }
    }
    if (fs_nwrite(self_fd, &metafoot, sizeof(metafoot)) != 0 ||
        fs_nwrite(self_fd, zeroes, signature_size) != 0) {
        write_log(g_log_path, "elf2fself: Could not write the SELF metadata footer: %s", strerror(errno));
        goto done;
    }

    /* Digest and data entries alternate. Digest slots are zero-filled by the file gaps. */
    for (size_t i = 0; i < segment_count; i++) {
        const self_entry_t *entry = &entries[i * 2 + 1];
        size_t phdr_index = phdr_indices[i];
        Elf64_Phdr phdr;
        memcpy(&phdr, phdrs + phdr_index * sizeof(phdr), sizeof(phdr));
        if (lseek(elf_fd, (off_t)phdr.p_offset, SEEK_SET) < 0 ||
            lseek(self_fd, (off_t)entry->offset, SEEK_SET) < 0 ||
            fs_ncopy(elf_fd, self_fd, entry->enc_size) != 0) {
            write_log(g_log_path, "elf2fself: Could not copy ELF segment %zu: %s",
                      phdr_index, strerror(errno));
            goto done;
        }
    }

    if (ftruncate(self_fd, (off_t)head.file_size) != 0) {
        write_log(g_log_path, "elf2fself: Could not finalize the SELF payload: %s", strerror(errno));
        goto done;
    }

    if (version.p_filesz != 0 &&
        (lseek(elf_fd, (off_t)version.p_offset, SEEK_SET) < 0 ||
         lseek(self_fd, (off_t)head.file_size, SEEK_SET) < 0 ||
         fs_ncopy(elf_fd, self_fd, version.p_filesz) != 0)) {
        write_log(g_log_path, "elf2fself: Could not copy PT_SCE_VERSION: %s", strerror(errno));
        goto done;
    }

    if (abort_requested()) goto done;
    int close_rc = close(self_fd);
    self_fd = -1;
    if (close_rc != 0 || rename(temp_path, fself_path) != 0) {
        write_log(g_log_path, "elf2fself: Could not publish %s: %s", fself_path, strerror(errno));
        goto done;
    }
    temp_created = 0;

    const char *fname = get_fname(fself_path);
    write_log(g_log_path, "fself created: %s", fname);
    printf_notification("fself created: %s", fname);
    rc = 0;

done:
    if (self_fd >= 0) close(self_fd);
    if (temp_created) unlink(temp_path);
    close(elf_fd);
    free(entries);
    free(elf_headers);
    return rc;
}
