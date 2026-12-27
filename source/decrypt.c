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
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/elf64.h>

#include "utils.h"
#include "decrypt.h"
#include "dump_temp.h"
#include "ps4_backport.h"
#include "ps5_backport.h"
#include "elf2fself.h"
#include "fself_unpack.h"
#include "selfpager.h"
#include "gpudec.h"

/*=====================================================================
 *  Global progress
 *====================================================================*/
int g_total_files  = 0;
int g_current_file = 0;

/*=====================================================================
 *  Forward declarations (updated with is_ps4 parameter)
 *====================================================================*/
static int count_files_recursive(const char *dir_path);
static int process_file(const char *input_path, const char *output_path,
                        const char *root_dst, int do_elf2fself, int do_backport,
                        int is_ps4, const char *content_id);
static int decrypt_and_process_all(const char *input_dir, const char *output_dir,
                                   const char *root_dst, int do_elf2fself, int do_backport,
                                   int is_ps4, const char *content_id);

static int write_full(int fd, const void *buf, size_t size)
{
    const unsigned char *p = buf;
    size_t done = 0;

    while (done < size) {
        if (abort_requested()) {
            errno = ECANCELED;
            return -1;
        }
        size_t remaining = size - done;
        size_t chunk = remaining < 0x100000 ? remaining : 0x100000;
        ssize_t n = write(fd, p + done, chunk);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static int write_dump_output(const char *path, const void *data, size_t size)
{
    char temp_path[PATH_MAX];
    const char *slash = strrchr(path, '/');
    if (slash && slash != path) {
        size_t length = (size_t)(slash - path);
        if (length >= sizeof(temp_path)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(temp_path, path, length);
        temp_path[length] = '\0';
        if (mkdirs(temp_path) != 0) return -1;
    }

    int fd = open_dump_temp(path, temp_path, sizeof(temp_path));
    if (fd < 0) return -1;
    (void)fchmod(fd, 0644);

    int rc = write_full(fd, data, size);
    int close_rc = close(fd);
    if (rc == 0 && close_rc == 0 && !abort_requested() && rename(temp_path, path) == 0)
        return 0;
    int saved_errno = abort_requested() ? ECANCELED : errno;
    unlink(temp_path);
    errno = saved_errno;
    return -1;
}

static int executable_name(const char *name)
{
    const char *ext = strrchr(name, '.');
    return ext && (!strcasecmp(ext, ".elf") || !strcasecmp(ext, ".self") ||
                   !strcasecmp(ext, ".prx") || !strcasecmp(ext, ".sprx") ||
                   !strcasecmp(ext, ".bin"));
}

static int skip_union_folder(const char *path)
{
    static const char prefix[] = "/mnt/sandbox/pfsmnt/";
    static const char suffix[] = "-app0-patch0-union";
    const char *name = strrchr(path, '/');
    if (!name || strncmp(path, prefix, sizeof(prefix) - 1) != 0) return 0;
    name++;
    return strlen(name) == 9 + sizeof(suffix) - 1 && strcmp(name + 9, suffix) == 0;
}

int ps5_decrypt_copy_filter(const char *path, int is_directory)
{
    if (is_directory) return skip_union_folder(path);

    const char *name = strrchr(path, '/');
    if (!executable_name(name ? name + 1 : path)) return 0;

    static const unsigned char ps5_magic[] = {0x54, 0x14, 0xf5, 0xee};
    static const unsigned char ps4_magic[] = {0x4f, 0x15, 0x3d, 0x1d};
    unsigned char magic[sizeof(ps5_magic)];
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;

    size_t read_size = 0;
    while (read_size < sizeof(magic)) {
        ssize_t got = read(fd, magic + read_size, sizeof(magic) - read_size);
        if (got < 0) {
            if (errno == EINTR) continue;
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
        if (got == 0) break;
        read_size += (size_t)got;
    }
    if (close(fd) != 0) return -1;
    return read_size == sizeof(magic) &&
           (memcmp(magic, ps5_magic, sizeof(magic)) == 0 ||
            memcmp(magic, ps4_magic, sizeof(magic)) == 0);
}

int ps5_gpu_copy_filter(const char *path, int is_directory)
{
    /* The GPU helper needs the encrypted executables in the copied dump. */
    return is_directory ? skip_union_folder(path) : 0;
}

static int mounted_files_filter(const char *path, int is_directory, int log_skip)
{
    if (is_directory) return skip_union_folder(path);
    int encrypted = gpudec_file_encrypted(path);
    if (encrypted > 0) {
        if (log_skip) write_log(g_log_path, "Mounted files: skipping encrypted SELF: %s", path);
        return 1;
    }
    /* A failed header read still reaches the lenient copier, which records
       an unreadable source as a zero-byte placeholder. */
    return 0;
}

int ps5_mounted_files_filter(const char *path, int is_directory)
{
    return mounted_files_filter(path, is_directory, 1);
}

int ps5_mounted_size_filter(const char *path, int is_directory)
{
    return mounted_files_filter(path, is_directory, 0);
}

int ps5_binary_copy_filter(const char *path, int is_directory)
{
    if (is_directory) return skip_union_folder(path);
    const char *name = strrchr(path, '/');
    if (!executable_name(name ? name + 1 : path)) return 1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0; /* let the copier log and place a placeholder */
    unsigned char magic[4] = {0};
    size_t have = 0;
    while (have < sizeof(magic)) {
        ssize_t n = read(fd, magic + have, sizeof(magic) - have);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); return 0; }
        if (n == 0) break;
        have += (size_t)n;
    }
    int close_rc = close(fd);
    if (close_rc != 0) return 0;
    if (have != sizeof(magic)) return 1;
    return memcmp(magic, "\x54\x14\xf5\xee", 4) &&
           memcmp(magic, "\x4f\x15\x3d\x1d", 4) &&
           memcmp(magic, "\x7f" "ELF", 4);
}

/*=====================================================================
 *  Public entry point - NOW WITH is_ps4 parameter
 *====================================================================*/
int decrypt_all(const char *src_game, const char *dst_game,
                int do_elf2fself, int do_backport, int is_ps4, const char *content_id)
{
    g_total_files = is_ps4 ? count_files_recursive(src_game) : 0;
    g_current_file = 0;
    if (abort_requested()) return -1;

    int ret = decrypt_and_process_all(src_game, dst_game, dst_game,
                                      do_elf2fself, do_backport, is_ps4, content_id);

    /* Executable backport happens per file before optional FSELF signing.
       Patch the PS4 metadata after all files are processed. */
    if (ret == 0 && do_backport && is_ps4) {
        write_log(g_log_path, "Starting PS4 metadata backport on %s", dst_game);

        // Backport param.sfo after all executable files were processed.
        char sfo_path[PATH_MAX];
        snprintf(sfo_path, sizeof(sfo_path), "%s/sce_sys/param.sfo", dst_game);

        if (access(sfo_path, F_OK) == 0) {
            if (ps4_backport_param_sfo(sfo_path) != 0) {
                write_log(g_log_path, "PS4 param.sfo backport failed");
                return -1;
            }
        } else {
            write_log(g_log_path, "param.sfo not found at %s - skipping SDK backport in SFO", sfo_path);
        }
    }

    /* Patch PS5 metadata after all executable files are processed. */
    if (ret == 0 && do_backport && !is_ps4) {
        write_log(g_log_path, "Starting PS5 metadata backport on %s", dst_game);

        // Backport param.json after all executable files were processed.
        char json_path[PATH_MAX];
        snprintf(json_path, sizeof(json_path), "%s/sce_sys/param.json", dst_game);

        if (access(json_path, F_OK) == 0) {
            if (ps5_backport_param_json(json_path) != 0) {
                write_log(g_log_path, "PS5 param.json backport failed");
                return -1;
            }
        } else {
            write_log(g_log_path, "param.json not found at %s - skipping PS5 param backport", json_path);
        }
    }

    return ret;
}

/*=====================================================================
 *  Count ELF files
 *====================================================================*/
static int count_files_recursive(const char *dir_path)
{
    int total = 0;
    DIR *dir = opendir(dir_path);
    if (!dir) return 0;

    struct dirent *ent;
    char full[PATH_MAX];

    while (!abort_requested() && (ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        if (snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name) >=
            (int)sizeof(full))
            continue;

        int is_dir = ent->d_type == DT_DIR;
        int is_reg = ent->d_type == DT_REG;
        if (ent->d_type == DT_UNKNOWN) {
            struct stat st;
            if (stat(full, &st) != 0) continue;
            is_dir = S_ISDIR(st.st_mode);
            is_reg = S_ISREG(st.st_mode);
        }

        if (is_dir) {
            total += count_files_recursive(full);
        } else if (is_reg && executable_name(ent->d_name)) {
            total++;
        }
    }
    closedir(dir);
    return total;
}

/*=====================================================================
 *  Process ONE file: decrypt → copy → backport → fself
 *====================================================================*/
static int process_file(const char *input_path, const char *output_path,
                        const char *root_dst, int do_elf2fself, int do_backport,
                        int is_ps4, const char *content_id)
{
    /* --- 1. DECRYPT --- */
    int fd = open(input_path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat input_stat;
    uint64_t input_size = 0;
    if (!is_ps4 && fstat(fd, &input_stat) == 0 && input_stat.st_size > 0)
        input_size = (uint64_t)input_stat.st_size;

    uint64_t out_size = 0;
    char *out_data = NULL;
    /* A plaintext PS5 FSELF already contains the ELF segments. Asking the
       kernel SELF pager to decrypt it can fail with ENOMEM (-6). */
    int direct = is_ps4 ? 1 : fself_unpack(fd, &out_data, &out_size, abort_requested);
    int res;
    if (direct == 0) {
        write_log(g_log_path, "Unpacked PS5 FSELF without SELF pager: %s", input_path);
        res = 0;
    } else if (direct < 0) {
        int saved_errno = errno;
        write_log(g_log_path, "Could not unpack PS5 FSELF: %s (%s)", input_path,
                  strerror(saved_errno));
        res = DECRYPT_ERROR_INTERNAL;
    } else {
        res = decrypt_self(fd, &out_data, &out_size);
    }
    close(fd);
    if (is_ps4 && res == DECRYPT_ERROR_INPUT_NOT_SELF) return 0;
    if (res != 0) return res;

    int copy_rc = -1;
    if (out_size <= SIZE_MAX) {
        copy_rc = write_dump_output(output_path, out_data, (size_t)out_size);
        if (copy_rc == 0 && (do_elf2fself || do_backport)) {
            const char *rel = output_path + strlen(root_dst);
            if (*rel == '/') rel++;

            char dest_path[PATH_MAX];
            if (snprintf(dest_path, sizeof(dest_path), "%s/decrypted/%s", root_dst, rel) >=
                (int)sizeof(dest_path)) {
                errno = ENAMETOOLONG;
                copy_rc = -1;
            } else {
                copy_rc = write_dump_output(dest_path, out_data, (size_t)out_size);
            }
        }
    }
    munmap(out_data, (size_t)out_size);
    if (copy_rc != 0 || abort_requested()) return -1;

    /* --- 3. BACKPORT THE RAW ELF BEFORE SIGNING IT --- */
    if (do_backport) {
        int backport_rc = is_ps4 ? ps4_backport_sdk_file(output_path)
                                 : ps5_backport_sdk_file(output_path);
        if (backport_rc != 0) return -1;
    }

    /* --- 4. FSELF --- */
    if (do_elf2fself && elf2fself(output_path, output_path, is_ps4, content_id) != 0)
        return -1;

    if (!is_ps4) copy_progress_add(input_size);
    return 0;
}

/*=====================================================================
 *  Walk and process each file in order
 *====================================================================*/
static int decrypt_and_process_all(const char *input_dir, const char *output_dir,
                                   const char *root_dst, int do_elf2fself, int do_backport,
                                   int is_ps4, const char *content_id)
{
    DIR *dir = opendir(input_dir);
    if (!dir) return -1;

    struct dirent *ent;
    char in_path[PATH_MAX];
    char out_path[PATH_MAX];

    while (!abort_requested()) {
        errno = 0;
        ent = readdir(dir);
        if (!ent) {
            int read_error = errno;
            return closedir(dir) != 0 || read_error ? -1 : 0;
        }

        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;

        if (snprintf(in_path, sizeof(in_path), "%s/%s", input_dir, name) >=
                (int)sizeof(in_path) ||
            snprintf(out_path, sizeof(out_path), "%s/%s", output_dir, name) >=
                (int)sizeof(out_path)) {
            closedir(dir);
            return -1;
        }

        int is_dir = ent->d_type == DT_DIR;
        int is_reg = ent->d_type == DT_REG;
        if (ent->d_type == DT_UNKNOWN) {
            struct stat st;
            if (lstat(in_path, &st) != 0) {
                closedir(dir);
                return -1;
            }
            is_dir = S_ISDIR(st.st_mode);
            is_reg = S_ISREG(st.st_mode);
        }

        if (is_dir) {
            if (skip_union_folder(in_path)) continue;
            int rc = decrypt_and_process_all(in_path, out_path, root_dst,
                                             do_elf2fself, do_backport, is_ps4, content_id);
            if (rc != 0) {
                closedir(dir);
                return rc;
            }
            continue;
        }

        if (!is_reg) continue;

        int selected = is_ps4 ? executable_name(name) : ps5_decrypt_copy_filter(in_path, 0);
        if (selected < 0) {
            write_log(g_log_path, "Could not read executable header for %s: %s",
                      in_path, strerror(errno));
            closedir(dir);
            return -1;
        }
        if (!selected) continue;

        if (is_ps4)
            printf_notification("Decrypting %d/%d: %s", ++g_current_file, g_total_files, name);
        else
            printf_notification("Decrypting: %s", name);
        copy_progress_set_file(in_path);

        int rc = process_file(in_path, out_path, root_dst, do_elf2fself,
                              do_backport, is_ps4, content_id);
        if (rc != 0) {
            write_log(g_log_path, "Executable processing failed for %s (error %d)", in_path, rc);
            closedir(dir);
            return rc;
        }
    }

    closedir(dir);
    return -1;
}
