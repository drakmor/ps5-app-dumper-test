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

#include "pfs.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <pthread.h>

#include "ps4_dumper.h"
#include "archive_backup.h"
#include "decrypt.h"
#include "gpudec.h"
#include "ps4_backport.h"
#include "ps4_pkg.h"
#include "utils.h"

/* ----------------------------------------------------------------- */
/*  Helper: extract title ID from folder name                        */
/* ----------------------------------------------------------------- */
static void extract_title_from_folder(const char *folder, char *out_title, size_t out_size)
{
    if (!folder || !out_title || out_size == 0) return;
    size_t i = 0;
    while (folder[i] && folder[i] != '-' && i + 1 < out_size) {
        out_title[i] = folder[i];
        i++;
    }
    out_title[i] = '\0';
}

/* ----------------------------------------------------------------- */
/*  Helper: check if path contains '/'                               */
/* ----------------------------------------------------------------- */
static int is_path_like(const char *s)
{
    return s && strchr(s, '/') != NULL;
}

/* ----------------------------------------------------------------- */
/*  Helper: copy meta files                                          */
/* ----------------------------------------------------------------- */
static void copy_meta_file(const char *tmpl, const char *title_id,
                           const char *dst_base, const char *logpath)
{
    char src[1024], dst[1024];
    snprintf(src, sizeof(src), tmpl, title_id);
    const char *fname = tmpl;
    const char *slash = strrchr(tmpl, '/');
    if (slash) fname = slash + 1;
    snprintf(dst, sizeof(dst), "%s/sce_sys/%s", dst_base, fname);

    if (file_exists(src) && fs_copy_file(src, dst) == 0) {
        write_log(logpath, "Copied meta: %s", dst);
    } else {
        write_log(logpath, "Warning: Failed to copy %s", src);
    }
}

/* ----------------------------------------------------------------- */
/*  Extract PFS image with progress                                  */
/* ----------------------------------------------------------------- */
static int extract_files(const char *pfs_path, const char *mounted_path,
                         const char *dst_dir, const char *type, const char *logpath)
{
    int has_pfs = file_exists(pfs_path);
    if (!has_pfs) {
        size_t total = 0;
        if (size_walker(mounted_path, &total, 1) != 0) {
            write_log(logpath, "ERROR: could not read mounted %s files: %s", type, mounted_path);
            return -1;
        }
        copy_progress_add_total(total);
    }

    printf_notification("Extracting %s filesystem...", type);
    if (copy_progress_start() != 0)
        write_log(logpath, "ERROR: could not start the progress thread");
    int rc = has_pfs ? unpfs(pfs_path, dst_dir, NULL)
                     : copy_dir_recursive_tracked(mounted_path, dst_dir);
    copy_progress_stop();

    if (rc != 0 || archive_backup_failed()) {
        write_log(logpath, "ERROR: failed to extract %s: %s", type, has_pfs ? pfs_path : mounted_path);
        return -1;
    }
    write_log(logpath, "Extracted %s files to %s", type, dst_dir);
    return 0;
}

/* ----------------------------------------------------------------- */
/*  Decrypt SELFs if requested                                       */
/* ----------------------------------------------------------------- */
static int decrypt_if_needed(const char *sandbox_root, const char *title_id,
                             const char *suffix, const char *dst_dir,
                             int do_decrypt, int do_elf2fself, int do_backport,
                             const char *logpath)
{
    if (!do_decrypt || gpudec_available()) return 0;

    char src_dir[1024];
    snprintf(src_dir, sizeof(src_dir), "%s/%s-%s", sandbox_root, title_id, suffix);

    if (!dir_exists(src_dir)) {
        write_log(logpath, "Info: No sandbox dir to decrypt: %s", src_dir);
        return 0;
    }

    printf_notification("Decrypting %s SELFs...", suffix);
    if (decrypt_all(src_dir, dst_dir, do_elf2fself, do_backport, 1, NULL) != 0) {
        write_log(logpath, "ERROR: decrypt_all failed for %s", src_dir);
        return -1;
    }

    write_log(logpath, "Decrypted %s -> %s", src_dir, dst_dir);
    return 0;
}

/* ----------------------------------------------------------------- */
/*  Main dump function                                               */
/* ----------------------------------------------------------------- */
int dump_ps4_cusa_app(
    const char *title_id_param,
    const char *app_folder,
    const char *patch_folder,
    const char *usb_path,
    int split_mode,
    int do_decrypt,
    int do_elf2fself,
    int do_backport
)
{
    int has_patch = patch_folder && *patch_folder;
    if (split_mode < 0 || split_mode > 3 || (split_mode == 2 && !has_patch)) {
        write_log(g_log_path, "ERROR: requested PS4 dump parts are unavailable");
        return -1;
    }
    if (split_mode == 3 && !has_patch) split_mode = 1;
    if (gpudec_available() && !gpudec_game_running()) {
        write_log(g_log_path, "14.xx GPU decryption requires a running game");
        return -1;
    }
    copy_progress_reset(0);

    char title_id[128] = {0};
    char sandbox_root[1024] = {0};
    const char *default_sandbox_root = "/mnt/sandbox/pfsmnt";

    if (is_path_like(title_id_param)) {
        strncpy(sandbox_root, title_id_param, sizeof(sandbox_root)-1);
        if (app_folder && app_folder[0]) {
            extract_title_from_folder(app_folder, title_id, sizeof(title_id));
        } else {
            write_log(g_log_path, "ERROR: app_folder required when passing sandbox path");
            printf_notification("ERROR: app_folder required");
            return -1;
        }
    } else {
        strncpy(title_id, title_id_param ? title_id_param : "", sizeof(title_id)-1);
        strncpy(sandbox_root, default_sandbox_root, sizeof(sandbox_root)-1);
    }

    const char *usb_base = usb_path ? usb_path : "/mnt/usb0";

    char logpath[512];
    if (archive_backup_active())
        get_log_path(logpath, sizeof(logpath));
    else
        snprintf(logpath, sizeof(logpath), "%s/log.txt", usb_base);
    write_log(logpath, "Starting dump for %s (split=%d) [sandbox=%s]", title_id, split_mode, sandbox_root);

    char base_path[1024] = {0};
    char dst_app[1024]   = {0};
    char dst_pat[1024]   = {0};

    if (!title_id[0] ||
        snprintf(base_path, sizeof(base_path), "%s/%s", usb_base, title_id) >=
            (int)sizeof(base_path) - (int)sizeof("-patch0")) {
        write_log(logpath, "ERROR: invalid PS4 dump destination");
        return -1;
    }

    if (split_mode == 0) {
        snprintf(dst_app, sizeof(dst_app), "%s", base_path);
        snprintf(dst_pat, sizeof(dst_pat), "%s", base_path);
        mkdirs(dst_app);
    } else {
        if (split_mode & 1) {
            snprintf(dst_app, sizeof(dst_app), "%s-app0", base_path);
            mkdirs(dst_app);
        }
        if (split_mode & 2) {
            snprintf(dst_pat, sizeof(dst_pat), "%s-patch0", base_path);
            mkdirs(dst_pat);
        }
    }

    /* === APP BLOCK === */
    if ((!split_mode) || (split_mode & 1)) {
        char src_pkg[1024] = {0};

        const char *pkg_paths[] = {
            "/user/app/%s/app.pkg",
            "/mnt/ext1/user/app/%s/app.pkg",
            "/mnt/ext0/user/app/%s/app.pkg",
            NULL
        };

        for (int i = 0; pkg_paths[i]; ++i) {
            snprintf(src_pkg, sizeof(src_pkg), pkg_paths[i], title_id);
            if (file_exists(src_pkg) && isfpkg_ps4(src_pkg) == 0) {
                printf_notification("Extracting app package...");
                if (unpkg_ps4(src_pkg, dst_app) != 0) {
                    write_log(logpath, "ERROR: app package extraction failed: %s", src_pkg);
                    return -1;
                }
                break;
            }
        }

        char sce_sys[1024];
        snprintf(sce_sys, sizeof(sce_sys), "%s/sce_sys", dst_app);
        mkdirs(sce_sys);

        copy_meta_file("/system_data/priv/appmeta/%s/nptitle.dat", title_id, dst_app, logpath);
        copy_meta_file("/system_data/priv/appmeta/%s/npbind.dat",  title_id, dst_app, logpath);

        char pfs_path[1024], mounted_path[1024];
        if (snprintf(mounted_path, sizeof(mounted_path), "%s/%s-app0", sandbox_root, title_id) >=
                (int)sizeof(mounted_path) ||
            snprintf(pfs_path, sizeof(pfs_path), "%s-nest/pfs_image.dat", mounted_path) >=
                (int)sizeof(pfs_path) ||
            extract_files(pfs_path, mounted_path, dst_app, "app", logpath) != 0)
            return -1;

        if (decrypt_if_needed(sandbox_root, title_id, "app0", dst_app,
                              do_decrypt, do_elf2fself, do_backport, logpath) != 0)
            return -1;
    }

    /* === PATCH BLOCK === */
    if (has_patch && (!split_mode || (split_mode & 2))) {
        char src_pkg[1024] = {0};

        const char *pkg_paths[] = {
            "/user/patch/%s/patch.pkg",
            "/mnt/ext1/user/patch/%s/patch.pkg",
            "/mnt/ext0/user/patch/%s/patch.pkg",
            NULL
        };

        for (int i = 0; pkg_paths[i]; ++i) {
            snprintf(src_pkg, sizeof(src_pkg), pkg_paths[i], title_id);
            if (file_exists(src_pkg) && isfpkg_ps4(src_pkg) == 0) {
                printf_notification("Extracting patch package...");
                if (unpkg_ps4(src_pkg, dst_pat) != 0) {
                    write_log(logpath, "ERROR: patch package extraction failed: %s", src_pkg);
                    return -1;
                }
                break;
            }
        }

        char sce_sys[1024];
        snprintf(sce_sys, sizeof(sce_sys), "%s/sce_sys", dst_pat);
        mkdirs(sce_sys);

        copy_meta_file("/system_data/priv/appmeta/%s/nptitle.dat", title_id, dst_pat, logpath);
        copy_meta_file("/system_data/priv/appmeta/%s/npbind.dat",  title_id, dst_pat, logpath);

        char pfs_path[1024], mounted_path[1024];
        if (snprintf(mounted_path, sizeof(mounted_path), "%s/%s-patch0", sandbox_root, title_id) >=
                (int)sizeof(mounted_path) ||
            snprintf(pfs_path, sizeof(pfs_path), "%s-nest/pfs_image.dat", mounted_path) >=
                (int)sizeof(pfs_path) ||
            extract_files(pfs_path, mounted_path, dst_pat, "patch", logpath) != 0)
            return -1;

        if (decrypt_if_needed(sandbox_root, title_id, "patch0", dst_pat,
                              do_decrypt, do_elf2fself, do_backport, logpath) != 0)
            return -1;
    }

    /* === Trophy Copy === */
    char npwr_id[32] = {0};
    const char *npbind_path = NULL;
    char npbind_local[1024];

    if (dst_app[0]) {
        snprintf(npbind_local, sizeof(npbind_local), "%s/sce_sys/npbind.dat", dst_app);
        if (file_exists(npbind_local)) npbind_path = npbind_local;
    }
    if (!npbind_path && dst_pat[0]) {
        snprintf(npbind_local, sizeof(npbind_local), "%s/sce_sys/npbind.dat", dst_pat);
        if (file_exists(npbind_local)) npbind_path = npbind_local;
    }

    if (npbind_path && read_npwr_id(npbind_path, npwr_id, sizeof(npwr_id)) == 0 && npwr_id[0]) {
        char src_t[512];
        snprintf(src_t, sizeof(src_t), "/user/trophy/conf/%s/TROPHY.TRP", npwr_id);

        write_log(logpath, "NPWR ID: %s", npwr_id);

        if (file_exists(src_t)) {
            if (dst_app[0]) {
                char dst_dir[512], dst_file[512];
                snprintf(dst_dir, sizeof(dst_dir), "%s/sce_sys/trophy", dst_app);
                snprintf(dst_file, sizeof(dst_file), "%s/trophy00.trp", dst_dir);
                mkdirs(dst_dir);
                if (copy_file_track(src_t, dst_file) == 0) {
                    write_log(logpath, "Copied trophy to APP: %s", dst_file);
                }
            }
            if (dst_pat[0] && strcmp(dst_app, dst_pat) != 0) {
                char dst_dir[512], dst_file[512];
                snprintf(dst_dir, sizeof(dst_dir), "%s/sce_sys/trophy", dst_pat);
                snprintf(dst_file, sizeof(dst_file), "%s/trophy00.trp", dst_dir);
                mkdirs(dst_dir);
                if (copy_file_track(src_t, dst_file) == 0) {
                    write_log(logpath, "Copied trophy to PATCH: %s", dst_file);
                }
            }
        }
    }

    if (do_decrypt && gpudec_available()) {
        gpudec_result_t result;
        char reason[192];
        if (gpudec_run(app_folder, dst_app, patch_folder ? patch_folder : "", dst_pat,
                       do_elf2fself, do_backport, 1, NULL, NULL, &result, reason, sizeof(reason)) != 0) {
            write_log(logpath, "GPU decryption failed: %s", reason);
            return -1;
        }
        if (do_backport) {
            char sfo[1024];
            const char *dirs[2] = {dst_app, dst_pat};
            for (int i = 0; i < 2; i++) {
                if (!dirs[i][0] || (i && !strcmp(dirs[0], dirs[1]))) continue;
                if (snprintf(sfo, sizeof(sfo), "%s/sce_sys/param.sfo", dirs[i]) >= (int)sizeof(sfo)) return -1;
                if (file_exists(sfo) && ps4_backport_param_sfo(sfo) != 0) return -1;
            }
        }
    }
    write_log(logpath, "Dump complete - split=%d", split_mode);
    printf_notification("Dump complete: %s", title_id);
    return 0;
}

/* ----------------------------------------------------------------- */
/*  Entry Points                                                     */
/* ----------------------------------------------------------------- */
int ps4_dumper_start(
    const char *title_id,
    const char *app_folder,
    const char *patch_folder,
    const char *usb_path,
    int do_decrypt,
    int do_elf2fself,
    int do_backport
)
{
    return dump_ps4_cusa_app(title_id, app_folder, patch_folder, usb_path,
                            read_split_config(), do_decrypt, do_elf2fself, do_backport);
}
