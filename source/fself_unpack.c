#include <elf.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fself_unpack.h"

#define PS5_SELF_MAGIC 0xEEF51454U
#define PS5_FSELF_KEY_TYPE 0x10000101U
#define SELF_BLOCK_FLAGS 0x2804U
#define SELF_INDEX_SHIFT 20
#define SELF_FLAG_MASK ((1U << SELF_INDEX_SHIFT) - 1)
#define PT_SCE_DYNLIBDATA 0x61000000U
#define PT_SCE_RELRO 0x61000010U
#define PT_SCE_COMMENT 0x6FFFFF00U
#define PT_SCE_VERSION 0x6FFFFF01U
#define MAX_FSELF_PHDRS 1024U

typedef struct {
    uint32_t magic;
    uint8_t version, mode, endian, attrs;
    uint32_t key_type;
    uint16_t header_size, meta_size;
    uint64_t file_size;
    uint16_t num_entries, flags;
    uint8_t pad[4];
} fself_head_t;

typedef struct {
    uint64_t flags, offset, enc_size, dec_size;
} fself_entry_t;

_Static_assert(sizeof(fself_head_t) == 0x20, "FSELF header layout");
_Static_assert(sizeof(fself_entry_t) == 0x20, "FSELF entry layout");

static int range_in(uint64_t offset, uint64_t size, uint64_t limit)
{
    return offset <= limit && size <= limit - offset;
}

static int read_exact(int fd, void *data, size_t size, uint64_t offset,
                      int (*is_cancelled)(void))
{
    uint8_t *p = data;
    while (size) {
        if (is_cancelled && is_cancelled()) { errno = ECANCELED; return -1; }
        if (offset > INT64_MAX) { errno = EOVERFLOW; return -1; }
        size_t chunk = size < 0x100000 ? size : 0x100000;
        ssize_t got = pread(fd, p, chunk, (off_t)offset);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { if (got == 0) errno = EIO; return -1; }
        p += got;
        size -= (size_t)got;
        offset += (uint64_t)got;
    }
    return 0;
}

static int stored_segment(const Elf64_Phdr *p)
{
    return p->p_filesz && (p->p_type == PT_LOAD ||
           p->p_type == PT_SCE_DYNLIBDATA || p->p_type == PT_SCE_RELRO ||
           p->p_type == PT_SCE_COMMENT);
}

int fself_unpack(int fd, char **out_data, uint64_t *out_size,
                 int (*is_cancelled)(void))
{
    fself_head_t head;
    Elf64_Ehdr elf;
    Elf64_Phdr *phdrs = NULL;
    fself_entry_t *entries = NULL;
    char *output = MAP_FAILED;
    uint64_t size = 0;
    struct stat st;

    if (!out_data || !out_size) { errno = EINVAL; return -1; }
    *out_data = NULL;
    *out_size = 0;
    ssize_t n = pread(fd, &head, sizeof(head), 0);
    if (n < 0) return -1;
    if (n != sizeof(head) || head.magic != PS5_SELF_MAGIC ||
        head.key_type != PS5_FSELF_KEY_TYPE) return 1;

    if (fstat(fd, &st) || st.st_size < 0 || head.version != 0x10 ||
        head.mode != 1 || head.endian != 1 || !head.num_entries ||
        !range_in(sizeof(head), (uint64_t)head.num_entries * sizeof(fself_entry_t),
                  head.header_size) ||
        !range_in(head.header_size, head.meta_size, head.file_size) ||
        head.file_size > (uint64_t)st.st_size) {
        errno = EINVAL;
        return -1;
    }

    uint64_t elf_at = sizeof(head) + (uint64_t)head.num_entries * sizeof(fself_entry_t);
    if (!range_in(elf_at, sizeof(elf), head.header_size) ||
        read_exact(fd, &elf, sizeof(elf), elf_at, is_cancelled)) goto fail;
    if (memcmp(elf.e_ident, ELFMAG, SELFMAG) ||
        elf.e_ident[EI_CLASS] != ELFCLASS64 || elf.e_ident[EI_DATA] != ELFDATA2LSB ||
        elf.e_ehsize != sizeof(elf) || elf.e_phentsize != sizeof(Elf64_Phdr) ||
        !elf.e_phnum || elf.e_phnum > MAX_FSELF_PHDRS ||
        elf.e_phoff < sizeof(elf)) {
        errno = EINVAL;
        goto fail;
    }
    uint64_t phdr_bytes = (uint64_t)elf.e_phnum * sizeof(Elf64_Phdr);
    uint64_t header_bytes = elf.e_phoff + phdr_bytes;
    if (header_bytes < elf.e_phoff || !range_in(elf_at, header_bytes, head.header_size)) {
        errno = EINVAL;
        goto fail;
    }

    phdrs = malloc((size_t)phdr_bytes);
    entries = malloc((size_t)head.num_entries * sizeof(*entries));
    if (!phdrs || !entries) goto fail;
    if (read_exact(fd, phdrs, (size_t)phdr_bytes, elf_at + elf.e_phoff, is_cancelled) ||
        read_exact(fd, entries, (size_t)head.num_entries * sizeof(*entries),
                   sizeof(head), is_cancelled)) goto fail;

    for (unsigned i = 0; i < elf.e_phnum; i++) {
        Elf64_Phdr *p = &phdrs[i];
        if (p->p_offset > UINT64_MAX - p->p_filesz) { errno = EINVAL; goto fail; }
        uint64_t end = p->p_offset + p->p_filesz;
        if (end > size) size = end;
    }
    if (size < header_bytes || size > SIZE_MAX) { errno = EINVAL; goto fail; }
    output = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE,
                  MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (output == MAP_FAILED) goto fail;
    if (read_exact(fd, output, (size_t)header_bytes, elf_at, is_cancelled)) goto fail;

    for (unsigned i = 0; i < elf.e_phnum; i++) {
        const Elf64_Phdr *p = &phdrs[i];
        if (!stored_segment(p)) continue;
        const fself_entry_t *found = NULL;
        for (unsigned j = 0; j < head.num_entries; j++) {
            const fself_entry_t *entry = &entries[j];
            if ((entry->flags & SELF_FLAG_MASK) != SELF_BLOCK_FLAGS ||
                (entry->flags >> SELF_INDEX_SHIFT) != i) continue;
            if (found) { errno = EINVAL; goto fail; }
            found = entry;
        }
        if (!found || found->enc_size != p->p_filesz ||
            found->dec_size != p->p_filesz ||
            found->offset < (uint64_t)head.header_size + head.meta_size ||
            !range_in(found->offset, found->enc_size, head.file_size)) {
            errno = EINVAL;
            goto fail;
        }
        if (read_exact(fd, output + p->p_offset, (size_t)p->p_filesz,
                       found->offset, is_cancelled)) goto fail;
    }

    for (unsigned i = 0; i < elf.e_phnum; i++) {
        const Elf64_Phdr *p = &phdrs[i];
        if (p->p_type != PT_SCE_VERSION || !p->p_filesz) continue;
        if (!range_in(head.file_size, p->p_filesz, (uint64_t)st.st_size)) {
            errno = EINVAL;
            goto fail;
        }
        if (read_exact(fd, output + p->p_offset, (size_t)p->p_filesz,
                       head.file_size, is_cancelled)) goto fail;
    }

    free(entries);
    free(phdrs);
    *out_data = output;
    *out_size = size;
    return 0;

fail: {
        int saved_errno = errno ? errno : EINVAL;
        if (output != MAP_FAILED) munmap(output, (size_t)size);
        free(entries);
        free(phdrs);
        errno = saved_errno;
        return -1;
    }
}
