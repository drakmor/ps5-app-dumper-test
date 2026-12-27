/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SHA3_256_H
#define SHA3_256_H

#include <stddef.h>
#include <stdint.h>

#define SHA3_256_SIZE 32

/* Initialize to zero before the first update. */
typedef struct {
    union {
        uint64_t lanes[25];
        uint8_t bytes[200];
    } state;
    size_t used;
} sha3_256_ctx_t;

void sha3_256_update(sha3_256_ctx_t *ctx, const void *data, size_t size);
void sha3_256_final(sha3_256_ctx_t *ctx, uint8_t digest[SHA3_256_SIZE]);

#endif /* SHA3_256_H */
