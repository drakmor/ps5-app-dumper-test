/* SPDX-License-Identifier: GPL-3.0-or-later
 * Convert existing PlayGo descriptors into a self-contained GP5 chunk map. */
#include <errno.h>
#include <string.h>

#include "gp5_internal.h"
#include "utils.h"

static const char *const inputs[] = {
    "sce_sys/playgo-chunk.dat", "sce_sys/playgo-hash-table.dat", "sce_sys/playgo-ficm.dat",
    "sce_sys/app/playgo-chunk.dat"
};
static const char *const languages[] = {
    "ja-JP", "en-US", "fr-FR", "es-ES", "de-DE", "it-IT", "nl-NL", "pt-PT",
    "ru-RU", "ko-KR", "zh-Hant", "zh-Hans", "fi-FI", "sv-SE", "da-DK", "no-NO",
    "pl-PL", "pt-BR", "en-GB", "tr-TR", "es-419", "ar-AE", "fr-CA", "cs-CZ",
    "hu-HU", "el-GR", "ro-RO", "th-TH", "vi-VN", "id-ID", "uk-UA"
};
enum { LANGUAGE_COUNT = sizeof(languages) / sizeof(*languages), MAX_CHUNKS = 255 };
#define LANGUAGE_BIT(id) (UINT64_C(0x8000000000000000) >> (id))

int gp5_playgo_input(const char *path)
{
    for (size_t i = 0; i < sizeof(inputs) / sizeof(*inputs); ++i)
        if (!strcmp(path, inputs[i])) return 1;
    return 0;
}

static uint16_t u16(const uint8_t *p) { return p[0] | p[1] << 8; }
static uint32_t u32(const uint8_t *p) { return u16(p) | (uint32_t)u16(p + 2) << 16; }
static uint64_t u64(const uint8_t *p) { return u32(p) | (uint64_t)u32(p + 4) << 32; }

static uint64_t rol(uint64_t word, unsigned n)
{
    return (word << n) | (word >> (64 - n));
}

/* FLT uses uppercase ASCII over image-relative UTF-8 paths. The final word
 * is mixed with the second table seed even for exact multiples of 8 bytes. */
static uint64_t path_hash(const char *path, uint64_t seed, uint64_t final_seed)
{
    uint64_t a = seed, b = rol(seed, 11), c = rol(seed, 23);
    while (*path == '/' || *path == '\\') ++path;
    for (;;) {
        for (int i = 0; i < 8 && *path; i++) {
            unsigned char ch = *path++;
            if (ch >= 'a' && ch <= 'z') ch -= 'a' - 'A';
            if (ch == '\\') ch = '/';
            a ^= (uint64_t)ch << (8 * i);
        }
        if (!*path) a ^= final_seed;
        uint64_t x = rol(rol(c ^ b, 5) ^ a, 53);
        uint64_t y = rol(rol(c ^ a, 17) ^ b, 11);
        uint64_t z = rol(rol(b ^ a, 1) ^ c, 59);
        a = (~y & z) ^ x ^ UINT64_C(0x8000000080008081);
        if (!*path) return a;
        b = (~z & x) ^ y;
        c = (~x & y) ^ z;
    }
}

typedef struct {
    const uint8_t *data;
    uint32_t size;
} section_t;

typedef struct {
    section_t chunks, labels, scenarios, refs, titles;
    unsigned count, scenario_count, default_id, language, modes;
    uint64_t mask;
} playgo_t;

static const char *label(section_t s, const uint8_t *row)
{
    uint32_t off = u32(row + 0x1c);
    if (off >= s.size) return NULL;
    const uint8_t *p = s.data + off, *end = s.data + s.size;
    /* Reject invalid UTF-8 and characters forbidden in XML 1.0 before
     * committing to explicit assignments. No locale is required. */
    while (p < end && *p) {
        uint32_t ch = *p++;
        if (ch < 0x80) {
            if (ch < 32 && ch != '\t' && ch != '\n' && ch != '\r') return NULL;
            continue;
        }
        if (ch < 0xc2 || ch > 0xf4) return NULL;
        int extra = ch < 0xe0 ? 1 : ch < 0xf0 ? 2 : 3;
        ch &= 0x7f >> (extra + 1);
        for (int i = 0; i < extra; ++i) {
            if (p == end || (*p & 0xc0) != 0x80) return NULL;
            ch = (ch << 6) | (*p++ & 0x3f);
        }
        if ((extra == 2 && ch < 0x800) || (extra == 3 && ch < 0x10000) ||
            (ch >= 0xd800 && ch <= 0xdfff) || ch == 0xfffe || ch == 0xffff ||
            ch > 0x10ffff) return NULL;
    }
    if (p == end) return NULL;
    return (const char *)s.data + off;
}

/* Validate all sections before writing anything, so a bad table cannot
 * leave a partial chunk_info overriding the original source files. */
static int descriptor(const gp5_view_t *view, playgo_t *p)
{
    const uint8_t *h = view->data;
    if (view->size < 0x100 || memcmp(h, "plgx", 4) || u32(h + 4) != 0x1000 ||
        u32(h + 0x10) != view->size) return -1;
    p->count = u16(h + 0xa);
    p->scenario_count = u16(h + 0xe);
    p->default_id = u16(h + 0x14);
    p->language = u16(h + 0x24);
    p->modes = u16(h + 0x32);
    if (!p->count || p->count > MAX_CHUNKS || p->scenario_count > 5 ||
        p->default_id >= p->scenario_count || p->modes > 7) return -1;

    const int ptr[] = {0xc0, 0xd0, 0xe0, 0xe8, 0xf0};
    section_t *parts[] = {&p->chunks, &p->labels, &p->scenarios, &p->refs, &p->titles};
    for (size_t i = 0; i < sizeof(ptr) / sizeof(*ptr); ++i) {
        uint32_t off = u32(h + ptr[i]), len = u32(h + ptr[i] + 4);
        if (off < 0x100 || !len || (uint64_t)off + len > view->size) return -1;
        for (size_t j = 0; j < i; ++j)
            if (h + off < parts[j]->data + parts[j]->size && parts[j]->data < h + off + len)
                return -1;
        *parts[i] = (section_t){h + off, len};
    }
    if (p->chunks.size != p->count * 32 || p->scenarios.size != p->scenario_count * 32 ||
        (p->refs.size & 1)) return -1;
    unsigned modes = 0;
    for (unsigned i = 0; i < p->count; ++i) {
        const uint8_t *row = p->chunks.data + 32 * i;
        uint64_t mask = u64(row + 0x10);
        if (!mask || (mask != UINT64_MAX && (mask & (LANGUAGE_BIT(LANGUAGE_COUNT - 1) - 1))) ||
            !label(p->labels, row)) return -1;
        p->mask |= mask;
        modes |= u16(row + 0xa);
    }
    if (modes != p->modes || p->language >= LANGUAGE_COUNT || !(p->mask & LANGUAGE_BIT(p->language)))
        return -1;
    for (unsigned i = 0; i < p->scenario_count; ++i) {
        const uint8_t *row = p->scenarios.data + 32 * i;
        unsigned n = u16(row + 0x16), start = u32(row + 0x18);
        if (!n || n > p->count || u16(row + 0x14) > n || (start & 1) ||
            (uint64_t)start + n * 2 > p->refs.size || !label(p->titles, row)) return -1;
        uint8_t seen[MAX_CHUNKS] = {0};
        for (unsigned k = 0; k < n; ++k) {
            unsigned id = u16(p->refs.data + start + k * 2);
            if (id >= p->count || seen[id]) return -1;
            seen[id] = 1;
        }
    }
    return 0;
}

static int assign_files(const gp5_view_t *flt, const gp5_view_t *ficm,
                        unsigned chunks, gp5_files_t *files, const char *logpath)
{
    const uint8_t *h = flt->data, *m = ficm->data;
    if (flt->size < 0x38 || ficm->size < 16 || u32(h) != 1 || u32(h + 8) != 0x38 ||
        memcmp(h + 0x18, "\x7f" "FLT", 4) || u32(m) != 1 || u32(m + 8) != 16) return -1;
    size_t count = u32(h + 0x24);
    if (!count || u32(h + 12) != count * 8 || flt->size != 0x38 + count * 8 ||
        u32(m + 12) != count * 2 || ficm->size != 16 + count * 2) return -1;
    const uint8_t *hashes = h + 0x38, *ids = m + 16;
    int nonzero = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!(i & 4095) && abort_requested()) return -1;
        unsigned id = u16(ids + 2 * i);
        if (id >= chunks || (i && u64(hashes + 8 * (i - 1)) >= u64(hashes + 8 * i)))
            return -1;
        if (id) nonzero = 1;
    }
    if (chunks > 1 && !nonzero) return -1;

    size_t matched = 0, missing = 0;
    for (size_t i = 0; i < files->count; ++i) {
        if (abort_requested()) return -1;
        struct gp5_file *file = &files->items[i];
        if (gp5_playgo_input(file->path)) continue;
        uint64_t hash = path_hash(file->path, u64(h + 0x28), u64(h + 0x30));
        size_t lo = 0, hi = count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (u64(hashes + 8 * mid) < hash) lo = mid + 1;
            else hi = mid;
        }
        if (lo < count && u64(hashes + 8 * lo) == hash) {
            file->chunk = (uint8_t)u16(ids + 2 * lo);
            ++matched;
        } else {
            file->chunk = 0;
            if (strncmp(file->path, "sce_sys/", 8)) ++missing;
        }
    }
    if (!matched && chunks > 1) return -1;
    write_log(logpath, "GP5: PlayGo %u chunks, %zu files matched, %zu unmatched data files default to chunk 0",
              chunks, matched, missing);
    return 0;
}

static void write_languages(FILE *out, uint64_t mask)
{
    int first = 1;
    for (int i = 0; i < LANGUAGE_COUNT; ++i) {
        if (!(mask & LANGUAGE_BIT(i))) continue;
        if (!first) fputc(' ', out);
        fputs(languages[i], out);
        first = 0;
    }
}

static int write_info(FILE *out, const playgo_t *p)
{
    fprintf(out, "    <chunk_info chunk_count=\"%u\" scenario_count=\"%u\">\n"
                 "      <chunks default_language=\"%s\" supported_languages=\"",
            p->count, p->scenario_count, languages[p->language]);
    write_languages(out, p->mask);
    fputs("\">\n", out);
    for (unsigned i = 0; i < p->count; ++i) {
        const uint8_t *row = p->chunks.data + 32 * i;
        fprintf(out, "        <chunk id=\"%u\" label=\"", i);
        if (gp5_attribute(out, label(p->labels, row), 0)) return -1;
        fputs("\" layer_no=\"0\" languages=\"", out);
        write_languages(out, u64(row + 0x10));
        fputs("\"/>\n", out);
    }
    fputs("      </chunks>\n", out);
    if (p->modes) {
        const char *const names[] = {"2:1", "ps5_base", "trinity"};
        fputs("      <application_operation_modes>\n", out);
        for (unsigned mode = 0; mode < 3; ++mode) {
            if (!(p->modes & (1u << mode))) continue;
            fprintf(out, "        <application_operation_mode mode=\"%s\">", names[mode]);
            int first = 1;
            for (unsigned i = 0; i < p->count; ++i) {
                if (!(u16(p->chunks.data + 32 * i + 0xa) & (1u << mode))) continue;
                fprintf(out, "%s%u", first ? "" : " ", i);
                first = 0;
            }
            fputs("</application_operation_mode>\n", out);
        }
        fputs("      </application_operation_modes>\n", out);
    }
    fprintf(out, "      <scenarios default_id=\"%u\">\n", p->default_id);
    for (unsigned i = 0; i < p->scenario_count; ++i) {
        const uint8_t *row = p->scenarios.data + 32 * i;
        const uint8_t *refs = p->refs.data + u32(row + 0x18);
        fprintf(out, "        <scenario id=\"%u\" type=\"playmode\" initial_chunk_count=\"%u\" label=\"",
                i, (unsigned)u16(row + 0x14));
        if (gp5_attribute(out, label(p->titles, row), 0)) return -1;
        fputs("\">", out);
        for (unsigned j = 0; j < u16(row + 0x16); ++j)
            fprintf(out, "%s%u", j ? " " : "", (unsigned)u16(refs + 2 * j));
        fputs("</scenario>\n", out);
    }
    fputs("      </scenarios>\n    </chunk_info>\n", out);
    return ferror(out) ? -1 : 1;
}

int gp5_write_playgo(FILE *out, const char *folder, gp5_files_t *files, const char *logpath)
{
    gp5_view_t chunk = {0}, flt = {0}, ficm = {0};
    playgo_t p = {0};
    int rc = 0;
    if (gp5_open_view(&chunk, folder, NULL, inputs[0], 0, 0) &&
        (errno != ENOENT || gp5_open_view(&chunk, folder, NULL, inputs[3], 0, 0))) {
        write_log(logpath, "GP5: PlayGo descriptor unavailable; no explicit assignments");
        return 0;
    }
    if (descriptor(&chunk, &p))
        write_log(logpath, "GP5: invalid PlayGo descriptor or scenario data; retaining source files");
    else if (gp5_open_view(&flt, folder, NULL, inputs[1], 0, 0) ||
             gp5_open_view(&ficm, folder, NULL, inputs[2], 0, 0) ||
             assign_files(&flt, &ficm, p.count, files, logpath))
        write_log(logpath, "GP5: missing or inconsistent PlayGo file map; retaining source files");
    else
        rc = write_info(out, &p);
    gp5_close_view(&chunk);
    gp5_close_view(&flt);
    gp5_close_view(&ficm);
    return rc;
}
