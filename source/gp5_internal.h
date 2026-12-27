/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef GP5_INTERNAL_H
#define GP5_INTERNAL_H

#include "gp5.h"
#include <stdio.h>

struct gp5_hint {
    uint64_t offset, length;
    char pattern[9];
    struct gp5_hint *next;
};

struct gp5_file {
    char *path;
    uint64_t size;
    uint32_t afid;
    uint8_t chunk;
    int compressed;
    struct gp5_hint *hints;
};

typedef struct {
    const uint8_t *data;
    size_t size;
    uint64_t start;
} gp5_view_t;

int gp5_open_view(gp5_view_t *view, const char *folder, const char *fallback,
                  const char *name, uint64_t offset, uint64_t end);
int gp5_open_view_path(gp5_view_t *view, const char *path,
                       uint64_t offset, uint64_t end);
void gp5_close_view(gp5_view_t *view);
int gp5_attribute(FILE *out, const char *value, int windows);
int gp5_playgo_input(const char *path);
/* 1 if embedded, 0 to retain the input tables, -1 on output error. */
int gp5_write_playgo(FILE *out, const char *folder, gp5_files_t *files, const char *logpath);

/* Input sorted by path. On success, mapped files come first in AFID order. */
int gp5_apply_layout(gp5_files_t *files, const char *metadata, const char *folder,
                     const char *pfs_image_path, const char *logpath);
void gp5_reset_layout(gp5_files_t *files);
int gp5_compare_paths(const void *a, const void *b);
#endif
