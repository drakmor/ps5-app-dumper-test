/* Copyright (C) 2025 EchoStretch

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

#include "fs_browse.h"

/* dump_subdir stores the relative path in a 64-byte config field. */
#define FS_REL_MAX 63

static int component_is_safe(const char *name, size_t length)
{
    if (!length || length >= FS_NAME_MAX ||
        (length == 1 && name[0] == '.') ||
        (length == 2 && name[0] == '.' && name[1] == '.')) return 0;
    for (size_t i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)name[i];
        if (ch < 0x20 || ch == 0x7f || ch == '/' || ch == '\\' || ch == '"') return 0;
    }
    return 1;
}

int fs_name_is_safe(const char *name)
{
    return name && component_is_safe(name, strlen(name));
}

int fs_path_is_safe(const char *rel)
{
    if (!rel || strlen(rel) > FS_REL_MAX) return 0;
    if (!*rel) return 1;

    const char *part = rel;
    for (;;) {
        size_t length = strcspn(part, "/");
        if (!component_is_safe(part, length)) return 0;
        if (!part[length]) return 1;
        part += length + 1;
    }
}

static int open_child(int parent, const char *name, int create)
{
    int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
    int fd = openat(parent, name, flags);
    if (fd >= 0 || !create || errno != ENOENT) return fd;
    if (mkdirat(parent, name, 0777) != 0 && errno != EEXIST) return -1;
    return openat(parent, name, flags);
}

static int open_subdir(const char *mount, const char *rel, int create)
{
    if (!mount || !fs_path_is_safe(rel)) {
        errno = EINVAL;
        return -1;
    }

    int fd = open(mount, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) return -1;
    while (*rel) {
        char name[FS_REL_MAX + 1];
        size_t length = strcspn(rel, "/");
        memcpy(name, rel, length);
        name[length] = '\0';
        int child = open_child(fd, name, create);
        int saved_errno = errno;
        close(fd);
        if (child < 0) {
            errno = saved_errno;
            return -1;
        }
        fd = child;
        rel += length;
        if (*rel == '/') rel++;
    }
    return fd;
}

int fs_prepare_subdir(const char *mount, const char *rel, char *out, size_t size)
{
    if (!mount || !rel || !out || !size) return -1;
    int n = *rel ? snprintf(out, size, "%s/%s", mount, rel)
                 : snprintf(out, size, "%s", mount);
    if (n <= 0 || (size_t)n >= size) return -1;
    int fd = open_subdir(mount, rel, 1);
    if (fd < 0) return -1;
    return close(fd);
}

static int is_hidden_dir(const char *name)
{
    return name[0] == '.' || name[0] == '$' ||
        !strcasecmp(name, "System Volume Information") || !strcasecmp(name, "FOUND.000");
}

static int name_cmp(const void *a, const void *b)
{
    return strcasecmp((const char *)a, (const char *)b);
}

int fs_list_dirs(const char *mount, const char *rel,
                 char out[][FS_NAME_MAX], int max)
{
    if (!out || max <= 0) return -1;
    int fd = open_subdir(mount, rel, 0);
    if (fd < 0) return -1;
    DIR *dir = fdopendir(fd);
    if (!dir) {
        close(fd);
        return -1;
    }

    int count = 0;
    while (count < max) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno) count = -1;
            break;
        }
        if (is_hidden_dir(entry->d_name) || !fs_name_is_safe(entry->d_name)) continue;
        struct stat st;
        if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
            continue;

        snprintf(out[count++], FS_NAME_MAX, "%s", entry->d_name);
    }
    if (closedir(dir) != 0 || count < 0) return -1;
    qsort(out, (size_t)count, FS_NAME_MAX, name_cmp);
    return count;
}

int fs_make_subdir(const char *mount, const char *rel, const char *name,
                   char *out_rel, size_t out_size)
{
    if (!out_rel || out_size == 0 || !fs_path_is_safe(rel) || !fs_name_is_safe(name))
        return -1;

    int length = *rel ? snprintf(out_rel, out_size, "%s/%s", rel, name)
                      : snprintf(out_rel, out_size, "%s", name);
    if (length <= 0 || (size_t)length >= out_size || length > FS_REL_MAX) {
        out_rel[0] = '\0';
        return -1;
    }

    int parent = open_subdir(mount, rel, 0);
    if (parent >= 0) {
        int child = open_child(parent, name, 1);
        close(parent);
        if (child >= 0 && close(child) == 0) return 0;
    }
    out_rel[0] = '\0';
    return -1;
}
