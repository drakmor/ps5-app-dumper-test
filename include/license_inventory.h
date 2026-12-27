/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef LICENSE_INVENTORY_H
#define LICENSE_INVENTORY_H

#include <stddef.h>
#include <stdint.h>

#define LICENSE_INVENTORY_MAX 4096

typedef struct {
    char user_id[9];
    char content_id[37];
    char title_id[10];
    char rif_path[192];
    char error[96];
    uint64_t starts_at;
    uint64_t ends_at;
    uint16_t rif_type;
    uint16_t content_type;
    unsigned record_index;
    int parsed;
} license_inventory_entry_t;

/* Lists ordinary RIFA/IDX pairs for every local user. Reads files only;
 * does not call NPDRM, change entitlement state, or contact PSN. */
int license_inventory_scan(license_inventory_entry_t *out, size_t capacity,
                           int *truncated, int *skipped_user_dirs,
                           char *err, size_t err_size);

#endif /* LICENSE_INVENTORY_H */
