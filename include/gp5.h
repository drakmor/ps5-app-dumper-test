/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef GP5_H
#define GP5_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    struct gp5_file *items;
    size_t count, capacity;
    int error;
} gp5_files_t;

/* Record files already written to the ZIP and absent from its staging tree. */
void gp5_record(gp5_files_t *files, const char *relative, uint64_t size);
void gp5_clear(gp5_files_t *files);

/* Consumes the optional ZIP inventory. All other paths come from the output tree. */
int gp5_export(const char *folder, const char *metadata, int is_dlc,
               gp5_files_t *streamed, const char *pfs_image_path,
               int skip_layout, const char *logpath);
#endif
