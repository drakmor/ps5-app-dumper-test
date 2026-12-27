#ifndef FSELF_UNPACK_H
#define FSELF_UNPACK_H

#include <stdint.h>

/* Return 0 for an unpacked PS5 FSELF, 1 for another input, -1 on error.
   Successful output is an mmap allocation owned by the caller. */
int fself_unpack(int fd, char **out_data, uint64_t *out_size,
                 int (*is_cancelled)(void));

#endif
