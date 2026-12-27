/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef ARCHIVE_BACKUP_H
#define ARCHIVE_BACKUP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "app_scan.h"
#include "gp5.h"

/* Returns -1 for filesystems that cannot hold one large archive file. */
int archive_backup_target_supported(const char *path,
                                    char *err, size_t err_size);

#define ARCHIVE_BACKUP_NOT_ACTIVE 1

/* Opens the final ZIP64 backup before dumping starts.  Mutable files are
   routed through a small staging tree; all other data is compressed directly
   into the archive as the dumper reads it. */
int archive_backup_begin(const app_entry_t *app, const char *dest,
                         int ps4_split_mode, int defer_executables,
                         char *archive_path, size_t archive_path_size,
                         char *err, size_t err_size);

int         archive_backup_active(void);
int         archive_backup_failed(void);
const char *archive_backup_work_dest(void);
gp5_files_t *archive_backup_gp5_files(void);

/* These hooks return ARCHIVE_BACKUP_NOT_ACTIVE when normal filesystem copy
   should proceed, zero when the active archive handled the file, and -1 on
   error. */
int archive_backup_route_file(const char *src, const char *staged_dst);
int archive_backup_route_range(int src_fd, uint64_t offset,
                               const char *staged_dst, uint64_t size,
                               mode_t mode);

/* Adds deferred files, closes the central directory and publishes .zip. */
int  archive_backup_finish(char *err, size_t err_size);
void archive_backup_cancel(void);

#endif /* ARCHIVE_BACKUP_H */
