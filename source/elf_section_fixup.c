#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "elf_section_fixup.h"

int elf_fix_missing_sections(const char *path)
{
    int fd = open(path, O_RDWR | O_NOFOLLOW);
    if (fd < 0) return -1;

    int rc = -1;
    struct stat st;
    Elf64_Ehdr h;
    ssize_t n;
    if (fstat(fd, &st) != 0) goto done;
    if (!S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(h)) {
        errno = EINVAL;
        goto done;
    }
    do { n = pread(fd, &h, sizeof(h), 0); } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(h)) {
        if (n >= 0) errno = EIO;
        goto done;
    }
    if (memcmp(h.e_ident, ELFMAG, SELFMAG) != 0 ||
        h.e_ident[EI_CLASS] != ELFCLASS64 || h.e_ident[EI_DATA] != ELFDATA2LSB ||
        h.e_ehsize != sizeof(h)) {
        errno = EINVAL;
        goto done;
    }

    uint64_t size = (uint64_t)st.st_size;
    int missing = h.e_shoff > size ||
        (h.e_shoff != 0 && h.e_shnum != 0 &&
         (h.e_shentsize == 0 || (uint64_t)h.e_shnum * h.e_shentsize > size - h.e_shoff));
    if (!missing) { rc = 0; goto done; }

    h.e_shoff = 0;
    h.e_shentsize = 0;
    h.e_shnum = 0;
    h.e_shstrndx = SHN_UNDEF;
    const unsigned char *bytes = (const unsigned char *)&h;
    size_t written = 0;
    while (written < sizeof(h)) {
        n = pwrite(fd, bytes + written, sizeof(h) - written, (off_t)written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n == 0) errno = EIO;
            goto done;
        }
        written += (size_t)n;
    }
    if (fsync(fd) != 0) goto done;
    rc = 1;

done:
    {
        int saved = errno;
        if (close(fd) != 0 && rc >= 0) { rc = -1; saved = errno; }
        if (rc < 0) errno = saved;
    }
    return rc;
}
