/* SPDX-License-Identifier: GPL-3.0-or-later
 * Read only the metadata tail of an ordinary, expanded PPR-PFS image. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gp5_internal.h"
#include "utils.h"

enum { BLOCK = 65536, INODE = 0xa8, UROOT = 4, MOD_MASK = 0x3ffff };

typedef struct {
    const uint8_t *fidx, *cbi;
    uint32_t slots, blocks, patterns;
    char pattern[16][9];
} layout_t;

static uint64_t le(const uint8_t *p, unsigned bytes)
{
    uint64_t value = 0;
    while (bytes) value = (value << 8) | p[--bytes];
    return value;
}

int gp5_open_view_path(gp5_view_t *v, const char *path, uint64_t offset, uint64_t end)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (end && (uint64_t)st.st_size != end) || (uint64_t)st.st_size <= offset ||
        (uint64_t)st.st_size - offset > SIZE_MAX) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    v->size = (size_t)(st.st_size - offset);
    v->start = offset;
    void *ptr = mmap(NULL, v->size, PROT_READ, MAP_PRIVATE, fd, (off_t)offset);
    int saved = errno;
    close(fd);
    if (ptr == MAP_FAILED) { errno = saved; return -1; }
    v->data = ptr;
    return 0;
}

int gp5_open_view(gp5_view_t *v, const char *meta, const char *folder, const char *name,
                  uint64_t offset, uint64_t end)
{
    const char *dirs[] = {meta, folder};
    for (size_t i = 0; i < 2 && dirs[i]; i++) {
        char path[PATH_MAX];
        if (snprintf(path, sizeof(path), "%s/%s", dirs[i], name) >= (int)sizeof(path)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        if (gp5_open_view_path(v, path, offset, end) == 0) return 0;
        if (errno != ENOENT) return -1;
    }
    return -1;
}

void gp5_close_view(gp5_view_t *v)
{
    if (v->data) munmap((void *)v->data, v->size);
    *v = (gp5_view_t){0};
}

static uint64_t boundary(const layout_t *l, uint32_t index)
{
    return le(l->fidx + 6 * index, 5);
}

static int decode_layout(layout_t *l, const gp5_view_t *view)
{
    if (view->size < 16) return -1;
    const uint8_t *p = view->data;
    uint32_t count = le(p, 3) + 1;
    if (count < 3 || (p[6] & 0x80) || p[7] || p[14] || p[15]) return -1;
    l->slots = count - 3; /* data end, metadata start and logical image end */
    l->blocks = le(p + 11, 3) + 2;
    l->patterns = p[3] >> 4;
    size_t patterns = 16 + le(p + 8, 3) * 8;
    size_t fidx = patterns + l->patterns * 8;
    size_t u2c = fidx + count * 6;
    size_t cbi = (u2c + ((le(p + 4, 3) + 8) / 8) * 10 + 7) & ~(size_t)7;
    if (cbi + l->blocks * 9 > view->size) return -1;
    l->fidx = p + fidx;
    l->cbi = p + cbi;
    for (uint32_t i = 0; i < l->patterns; i++) {
        const uint8_t *fields = p + patterns + i * 8;
        char *name = l->pattern[i + 1];
        for (int j = 0; j < 8; j++) {
            if (fields[j] > 8 || (j && fields[j] && !fields[j - 1])) return -1;
            if (fields[j]) name[j] = '0' + fields[j];
        }
        static const char *const known[] = {
            "44", "224", "116", "11111111", "8224", "116224",
            "116116", "4444", "88", "844", "26", "2626", NULL
        };
        size_t k = 0;
        while (known[k] && strcmp(known[k], name)) ++k;
        if (!known[k]) return -1;
    }
    for (uint32_t i = 1; i < count; ++i)
        if (boundary(l, i) < boundary(l, i - 1)) return -1;
    return boundary(l, count - 2) % BLOCK ? -1 : 0;
}

static const uint8_t *inode_at(const uint8_t *table, uint32_t n)
{
    /* Inodes never straddle a 64 KiB table block. */
    return table + (size_t)(n / (BLOCK / INODE)) * BLOCK + n % (BLOCK / INODE) * INODE;
}

static int map_files(gp5_files_t *files, const layout_t *l, const gp5_view_t *pfs)
{
    const uint8_t *sb = pfs->data;
    if (pfs->size < BLOCK || le(sb, 8) != 2 || le(sb + 8, 8) != 20130315 ||
        le(sb + 0x20, 4) != BLOCK || !(sb[0x1c] & 0x10)) return -1;
    uint64_t count = le(sb + 0x30, 8), first = le(sb + 0xd8, 8);
    if (count <= UROOT || count > 0xffffff || first <= pfs->start / BLOCK) return -1;
    first -= pfs->start / BLOCK;
    if (first >= pfs->size / BLOCK || count > (pfs->size / BLOCK - first) * (BLOCK / INODE))
        return -1;
    const uint8_t *table = sb + first * BLOCK;
    if ((inode_at(table, UROOT)[1] & 0xf0) != 0x40) return -1;
    for (uint32_t i = UROOT + 1; i < count; i++) {
        if (abort_requested()) return -1;
        const uint8_t *file = inode_at(table, i);
        if ((file[1] & 0xf0) != 0x80) continue;
        uint32_t afid = le(file + 0x68, 4);
        uint64_t size = le(file + 8, 8);
        if (size && (afid >= l->slots || le(file + 0x60, 8) != boundary(l, afid) ||
                     size != boundary(l, afid + 1) - boundary(l, afid))) return -1;
        /* The PPR tail points back to the exact entry inside the parent directory. */
        char path[PATH_MAX];
        char *name = path + sizeof(path) - 1;
        *name = 0;
        for (uint32_t n = i; n != UROOT; ) {
            const uint8_t *node = inode_at(table, n);
            uint32_t parent = le(node + 0x6c, 4), pos = le(node + 0x70, 4);
            if (parent < UROOT || parent >= count) return -1;
            const uint8_t *dir = inode_at(table, parent);
            uint64_t base = le(dir + 0x60, 8), length = le(dir + 8, 8);
            if ((dir[1] & 0xf0) != 0x40 || base < pfs->start || length > pfs->size ||
                base - pfs->start > pfs->size - length || pos + 17ULL > length) return -1;
            const uint8_t *entry = sb + (base - pfs->start) + pos;
            uint32_t len = le(entry + 8, 4), record = le(entry + 12, 4);
            if (le(entry, 4) != n || !len || len > 255 || record < 17 + len ||
                record > length - pos || (size_t)(name - path) < len + 1 ||
                memchr(entry + 16, '/', len) || memchr(entry + 16, 0, len)) return -1;
            name -= len;
            memcpy(name, entry + 16, len);
            *--name = '/';
            n = parent;
        }
        struct gp5_file key = {.path = name + 1};
        struct gp5_file *match = bsearch(&key, files->items, files->count,
                                         sizeof(*files->items), gp5_compare_paths);
        if (match) {
            if (match->afid != UINT32_MAX) return -1;
            match->afid = afid;
        }
    }
    return 0;
}

static int by_afid(const void *a, const void *b)
{
    uint32_t x = ((const struct gp5_file *)a)->afid, y = ((const struct gp5_file *)b)->afid;
    return x == y ? gp5_compare_paths(a, b) : (x < y ? -1 : 1);
}

/* CBI offsets wrap every 256 KiB. A RUN record changes the physical base
 * and is skipped when locating the next logical boundary. */
static int apply_spans(gp5_files_t *files, const layout_t *l, const char *logpath)
{
    size_t mapped = 0, changed = 0, hints = 0;
    uint32_t j = 0;
    qsort(files->items, files->count, sizeof(*files->items), by_afid);
    for (uint32_t id = 0; id < l->slots + 2; ++id) {
        if (abort_requested()) return -1;
        uint64_t start = boundary(l, id), end = boundary(l, id + 1);
        struct gp5_file *file = NULL;
        if (mapped < files->count && files->items[mapped].afid == id) {
            file = &files->items[mapped++];
            if (id >= l->slots || (mapped < files->count && files->items[mapped].afid == id))
                return -1;
            if (file->size != end - start) { ++changed; file = NULL; }
        }
        if (l->fidx[id * 6 + 5] & 0x40) continue;
        struct gp5_hint *last = NULL;
        for (uint64_t pos = start; pos < end; ) {
            if (j < l->blocks && (l->cbi[j * 9 + 2] & 4)) ++j;
            if (j + 1 >= l->blocks) return -1;
            const uint8_t *block = l->cbi + 9 * j;
            uint32_t next = j + 1 + !!(block[11] & 4);
            if (next >= l->blocks || (block[2] & 12) || (l->cbi[next * 9 + 2] & 4)) return -1;
            unsigned shuffle = block[8] >> 4;
            if (shuffle > l->patterns || ((le(block + 2, 3) >> 4) & MOD_MASK) != (pos & MOD_MASK))
                return -1;
            uint64_t limit = le(l->cbi + next * 9 + 2, 3) >> 4;
            uint64_t len = ((limit - pos - 1) & MOD_MASK) + 1;
            if (len > end - pos) return -1;
            if (file) {
                uint64_t packed = ((le(block + 9, 3) - le(block, 3) - 1) & MOD_MASK) + 1;
                if (packed < len) file->compressed = 1;
                if (shuffle) {
                    const char *pattern = l->pattern[shuffle];
                    if (last && last->offset + last->length == pos - start && !strcmp(last->pattern, pattern))
                        last->length += len;
                    else {
                        struct gp5_hint *hint = calloc(1, sizeof(*hint));
                        if (!hint) return -1;
                        hint->offset = pos - start;
                        hint->length = len;
                        strcpy(hint->pattern, pattern);
                        if (last) last->next = hint;
                        else file->hints = hint;
                        last = hint;
                        ++hints;
                    }
                }
            }
            pos += len;
            j = next;
        }
    }
    if (j + 1 != l->blocks || (l->cbi[j * 9 + 2] & 12) != 8) return -1;
    write_log(logpath, "GP5: %zu mapped data files, %zu resized, %zu shuffle hints", mapped, changed, hints);
    return 0;
}

int gp5_apply_layout(gp5_files_t *files, const char *metadata, const char *folder,
                     const char *pfs_image_path, const char *logpath)
{
    gp5_view_t naps = {0}, pfs = {0};
    layout_t layout = {0};
    int rc = -1;
    if (gp5_open_view(&naps, metadata, folder, "naps_pkg_layout.dat", 0, 0)) {
        write_log(logpath, "GP5: cannot read naps_pkg_layout.dat");
        return -1;
    }
    errno = EINVAL;
    if (decode_layout(&layout, &naps)) {
        write_log(logpath, "GP5: invalid NAPS header or boundary table");
        goto done;
    }
    if ((pfs_image_path && *pfs_image_path
             ? gp5_open_view_path(&pfs, pfs_image_path,
                                  boundary(&layout, layout.slots + 1),
                                  boundary(&layout, layout.slots + 2))
             : gp5_open_view(&pfs, metadata, folder, "pfs_image.dat",
                             boundary(&layout, layout.slots + 1),
                             boundary(&layout, layout.slots + 2)))) {
        write_log(logpath, "GP5: missing, unreadable or wrong-sized expanded pfs_image.dat");
        goto done;
    }
    errno = EINVAL;
    if (map_files(files, &layout, &pfs))
        write_log(logpath, "GP5: unsupported PPR metadata or PFS and NAPS disagree");
    else {
        rc = apply_spans(files, &layout, logpath);
        if (rc) write_log(logpath, "GP5: failed to resolve NAPS spans");
    }
done:
    {
        int saved = errno;
        gp5_close_view(&pfs);
        gp5_close_view(&naps);
        errno = saved;
    }
    return rc;
}
