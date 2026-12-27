/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "naps_raw.h"
#include "utils.h"

enum {
    VNODE_DATA = 0x10,
    NODE_INO = 0x30,
    NODE_MODE = 0x60,
    NODE_STORED_SIZE = 0x68,
    NODE_LOGICAL_SIZE = 0x70,
    NODE_FLAGS = 0x84,
    NAPS_RAW_MAX_SIZE = 64 * 1024 * 1024,
};

static pthread_mutex_t raw_inode_lock = PTHREAD_MUTEX_INITIALIZER;

static int kernel_pointer(uint64_t value)
{
    return value >= UINT64_C(0xffff800000000000) && (value & 7) == 0;
}

static int kernel_read(uint64_t address, void *target, size_t length)
{
    return kernel_copyout((intptr_t)address, target, length) == 0;
}

static int kernel_write_byte(uint64_t address, uint8_t value)
{
    return kernel_setchar((intptr_t)address, value) == 0;
}

enum naps_raw_result naps_raw_read(int fd, uint64_t expected_size,
                                   unsigned char **data, size_t *length)
{
    if (!data || !length) { errno = EINVAL; return NAPS_RAW_UNAVAILABLE; }
    *data = NULL;
    *length = 0;
    if (expected_size < 16 || expected_size > NAPS_RAW_MAX_SIZE) {
        errno = EFBIG;
        return NAPS_RAW_UNAVAILABLE;
    }

    struct stat original_stat, raw_stat, restored_stat;
    uint64_t vnode, node = 0, ino = 0, stored = 0, logical = 0;
    uint16_t mode = 0;
    uint8_t original_flags = 0;
    if (fstat(fd, &original_stat) != 0 || !S_ISREG(original_stat.st_mode))
        return NAPS_RAW_UNAVAILABLE;
    vnode = (uint64_t)kernel_get_proc_file(getpid(), fd);
    if (!kernel_pointer(vnode) ||
        !kernel_read(vnode + VNODE_DATA, &node, sizeof(node)) || !kernel_pointer(node) ||
        !kernel_read(node + NODE_MODE, &mode, sizeof(mode)) ||
        !kernel_read(node + NODE_INO, &ino, sizeof(ino)) ||
        !kernel_read(node + NODE_STORED_SIZE, &stored, sizeof(stored)) ||
        !kernel_read(node + NODE_LOGICAL_SIZE, &logical, sizeof(logical)) ||
        !kernel_read(node + NODE_FLAGS, &original_flags, sizeof(original_flags)) ||
        ino != (uint64_t)original_stat.st_ino ||
        (mode & 0777) != (original_stat.st_mode & 0777) ||
        logical != (uint64_t)original_stat.st_size ||
        stored != expected_size || stored >= logical ||
        (original_flags & 1) == 0) {
        errno = EINVAL;
        return NAPS_RAW_UNAVAILABLE;
    }

    unsigned char *bytes = malloc((size_t)stored);
    if (!bytes) return NAPS_RAW_UNAVAILABLE;
    int lock_error = pthread_mutex_lock(&raw_inode_lock);
    if (lock_error) {
        free(bytes);
        errno = lock_error;
        return NAPS_RAW_UNAVAILABLE;
    }
    sigset_t blocked, previous;
    int masked = 0, changed = 0, saved_error = EIO;
    enum naps_raw_result result = NAPS_RAW_UNAVAILABLE;
    sigfillset(&blocked);
    int mask_error = pthread_sigmask(SIG_BLOCK, &blocked, &previous);
    if (mask_error) { saved_error = mask_error; goto done; }
    masked = 1;

    /* A failed write may still have changed the byte; always try to restore. */
    changed = 1;
    if (!kernel_write_byte(node + NODE_FLAGS, original_flags & (uint8_t)~1u))
        goto done;
    uint8_t observed = 0;
    if (!kernel_read(node + NODE_FLAGS, &observed, sizeof(observed)) ||
        observed != (uint8_t)(original_flags & ~1u) ||
        fstat(fd, &raw_stat) != 0 || (uint64_t)raw_stat.st_size != stored)
        goto done;

    size_t read_total = 0;
    while (read_total < (size_t)stored) {
        if (abort_requested()) { saved_error = ECANCELED; goto done; }
        ssize_t got = pread(fd, bytes + read_total, (size_t)stored - read_total,
                            (off_t)read_total);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { saved_error = got < 0 ? errno : EIO; goto done; }
        read_total += (size_t)got;
    }
    result = NAPS_RAW_OK;

done:
    if (changed) {
        uint8_t observed = 0;
        if (!kernel_write_byte(node + NODE_FLAGS, original_flags) ||
            !kernel_read(node + NODE_FLAGS, &observed, sizeof(observed)) ||
            observed != original_flags ||
            fstat(fd, &restored_stat) != 0 ||
            (uint64_t)restored_stat.st_size != logical) {
            result = NAPS_RAW_RESTORE_FAILED;
            saved_error = EIO;
        }
    }
    if (masked) {
        int unmask_error = pthread_sigmask(SIG_SETMASK, &previous, NULL);
        if (unmask_error && result != NAPS_RAW_RESTORE_FAILED) {
            result = NAPS_RAW_UNAVAILABLE;
            saved_error = unmask_error;
        }
    }
    pthread_mutex_unlock(&raw_inode_lock);
    if (result != NAPS_RAW_OK) {
        free(bytes);
        errno = saved_error;
        return result;
    }
    *data = bytes;
    *length = (size_t)stored;
    return NAPS_RAW_OK;
}
