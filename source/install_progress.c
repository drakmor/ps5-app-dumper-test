#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "install_progress.h"

#define PBM_HEADER 256
#define PBM_DIGEST 32
#define PBM_CACHE_SLOTS 384
#define PBM_CACHE_SECONDS 5

/* app.pbm has one MSB-first bit for each 64 KiB block of app.pkg. A zero bit
   means the block is absent; the bitmap does not say why it is absent. */
static int pbm_percent(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    unsigned char head[PBM_HEADER], buf[8192];
    int percent = -1;
    if (fread(head, 1, sizeof(head), f) == sizeof(head) &&
        memcmp(head, "pdbm", 4) == 0) {
        uint32_t blocks = (uint32_t)head[0x22] | ((uint32_t)head[0x23] << 8) |
                          ((uint32_t)head[0x24] << 16) | ((uint32_t)head[0x25] << 24);
        struct stat st;
        uint64_t bitmap_size = ((uint64_t)blocks + 7) / 8;
        if (blocks && fstat(fileno(f), &st) == 0 && st.st_size >= 0 &&
            (uint64_t)st.st_size >= PBM_HEADER + bitmap_size + PBM_DIGEST) {
            uint64_t seen = 0, present = 0;
            while (seen < blocks) {
                size_t want = bitmap_size < sizeof(buf) ? (size_t)bitmap_size : sizeof(buf);
                size_t got = fread(buf, 1, want, f);
                if (!got) break;
                bitmap_size -= got;
                for (size_t i = 0; i < got && seen < blocks; i++)
                    for (int bit = 0; bit < 8 && seen < blocks; bit++, seen++)
                        if (buf[i] & (0x80u >> bit)) present++;
            }
            if (seen == blocks) {
                percent = (int)(present * 100 / blocks);
                if (percent == 100 && present != blocks) percent = 99;
            }
        }
    }
    fclose(f);
    return percent;
}

typedef struct {
    char path[320];
    time_t mtime, read_at;
    off_t size;
    int percent;
} pbm_cache_t;

/* Allocate this cache on first use, after the payload has started. Keeping
   384 entries in .bss needlessly grows the ELF image loaded by elfldr. */
static pbm_cache_t *g_cache;
static pthread_mutex_t g_cache_mtx = PTHREAD_MUTEX_INITIALIZER;

static int cached_percent(const char *path, const struct stat *st)
{
    int slot = -1, spare = -1;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_cache_mtx);
    if (!g_cache) g_cache = calloc(PBM_CACHE_SLOTS, sizeof(*g_cache));
    if (!g_cache) {
        pthread_mutex_unlock(&g_cache_mtx);
        return pbm_percent(path);
    }
    for (int i = 0; i < PBM_CACHE_SLOTS; i++) {
        if (!strcmp(g_cache[i].path, path)) { slot = i; break; }
        if (spare < 0 && !g_cache[i].path[0]) spare = i;
    }
    /* A short cache avoids rereading the same bitmap for simultaneous API
       requests. Its expiry does not classify the package as installing. */
    if (slot >= 0 && g_cache[slot].mtime == st->st_mtime &&
        g_cache[slot].size == st->st_size &&
        difftime(now, g_cache[slot].read_at) >= 0 &&
        difftime(now, g_cache[slot].read_at) < PBM_CACHE_SECONDS) {
        int percent = g_cache[slot].percent;
        pthread_mutex_unlock(&g_cache_mtx);
        return percent;
    }
    pthread_mutex_unlock(&g_cache_mtx);

    int percent = pbm_percent(path);
    pthread_mutex_lock(&g_cache_mtx);
    if (slot < 0) slot = spare;
    if (slot >= 0) {
        snprintf(g_cache[slot].path, sizeof(g_cache[slot].path), "%s", path);
        g_cache[slot].mtime = st->st_mtime;
        g_cache[slot].size = st->st_size;
        g_cache[slot].read_at = now;
        g_cache[slot].percent = percent;
    }
    pthread_mutex_unlock(&g_cache_mtx);
    return percent;
}

void install_progress_read(const char *root, const char *title_id,
                           install_progress_t *out)
{
    if (!out) return;
    *out = (install_progress_t){ .percent = -1 };
    if (!root || !title_id || !*title_id) return;
    char path[320];
    if (snprintf(path, sizeof(path), "%s/%s/app.pbm", root, title_id) >= (int)sizeof(path))
        return;
    struct stat st;
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) out->percent = cached_percent(path, &st);
}
