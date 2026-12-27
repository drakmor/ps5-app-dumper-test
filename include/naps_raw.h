/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NAPS_RAW_H
#define NAPS_RAW_H

#include <stddef.h>
#include <stdint.h>

enum naps_raw_result {
    NAPS_RAW_OK = 0,
    NAPS_RAW_UNAVAILABLE = 1,
    NAPS_RAW_RESTORE_FAILED = 2,
};

/* Return the stored bytes of a mounted compressed PPR-PFS layout inode.
 * The caller owns *data only on success. A restore failure is fatal for the
 * current dump because the shared mount may still be in raw mode. */
enum naps_raw_result naps_raw_read(int fd, uint64_t expected_size,
                                   unsigned char **data, size_t *length);

#endif
