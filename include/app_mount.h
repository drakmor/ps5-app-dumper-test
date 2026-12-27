/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef APP_MOUNT_H
#define APP_MOUNT_H

#include <stddef.h>
#include <stdint.h>

#define MOUNT_CATALOG_MAX 384

typedef struct {
    char title_id[16];
    char dir_name[64];       /* empty for the base application */
    char content_id[64];
    char title[128];
    char version[24];
    uint32_t sdk_major;      /* zero when AppInfoJson has no SDK version */
    char package_path[320];
    uint64_t size;           /* size reported by the application database */
    uint64_t package_size;   /* actual BFS package file size */
    int is_dlc;
    int available;           /* the installed package is present on BFS */
    int mounted;
} mount_catalog_entry_t;

typedef struct {
    int active;
    int is_dlc;
    char title_id[16];
    char dir_name[64];
    char content_id[64];
    char title[128];
    char package_path[320];
    char mount_dir[128];     /* pfsmnt folder, not the full path */
    char mount_path[320];
} app_mount_status_t;

/* Reads PS5 applications from app.db and DLC from addcont.db. */
int app_mount_catalog(mount_catalog_entry_t *out, int max,
                      char *err, size_t err_size);

/* Mounts an installed APP (dir_name="") or AC directly from its existing
   BFS-backed package. No work package is created or copied. */
int app_mount_start(const char *title_id, const char *dir_name,
                    char *err, size_t err_size);
int app_mount_stop(char *err, size_t err_size);
void app_mount_get_status(app_mount_status_t *out);

/* Pins the mount lifecycle while a dump reads any content. Returns 1 when a
   lease was acquired and -1 when an existing mount state is unsafe. */
int app_mount_dump_acquire(const char *mount_dir);
void app_mount_dump_release(void);

/* Supplies metadata for a mount created by this module. */
int app_mount_describe_dir(const char *mount_dir, app_mount_status_t *out);
int app_mount_outer_path(const char *mount_dir, const char *package_path,
                         char *out, size_t out_size);
/* After content reads finish, detach only the nested pfs_image.dat stage.
   The outer package stays mounted for NAPS/PFS metadata reads. */
int app_mount_detach_inner_for_metadata(const char *mount_dir,
                                        const char *package_path,
                                        char *err, size_t err_size);

#endif /* APP_MOUNT_H */
