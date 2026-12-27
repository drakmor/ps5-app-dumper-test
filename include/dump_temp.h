/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef DUMP_TEMP_H
#define DUMP_TEMP_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A short name in the destination directory also works for NAME_MAX filenames. */
static inline int open_dump_temp(const char *destination, char *path, size_t size)
{
    const char *separator = strrchr(destination, '/');
    size_t dir_size = separator ? (size_t)(separator + 1 - destination) : 0;
    static const char name[] = ".dump-XXXXXX";
    if (size < sizeof(name) || dir_size > size - sizeof(name)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(path, destination, dir_size);
    memcpy(path + dir_size, name, sizeof(name));
    return mkstemp(path);
}

#endif /* DUMP_TEMP_H */
