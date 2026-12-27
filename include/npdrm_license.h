/* Copyright (C) 2025 EchoStretch
 * SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef NPDRM_LICENSE_H
#define NPDRM_LICENSE_H

#include <stddef.h>

/* Select an installed HDD RIF through its IDX, then pass the exact 0x400-byte
 * record to NPDRM command 6. This does not perform KDC activation. */
int npdrm_prepare_hdd_license(const char *content_id,
                              char *selected_path, size_t selected_path_size,
                              char *err, size_t err_size);

#endif /* NPDRM_LICENSE_H */
