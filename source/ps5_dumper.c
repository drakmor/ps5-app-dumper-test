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
#include <pthread.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

#include "ps5_dumper.h"
#include "ps5_pkg.h"
#include "app_mount.h"
#include "app_scan.h"
#include "archive_backup.h"
#include "gp5.h"
#include "decrypt.h"
#include "gpudec.h"
#include "ps5_backport.h"
#include "utils.h"

static int safe_output_folder(const char *name)
{
    if (!name || !*name) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) return 0;
    }
    return 1;
}

static int valid_content_id(const char *id)
{
    return strlen(id) == PS5_CONTENT_ID_LENGTH &&
        strspn(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") ==
            PS5_CONTENT_ID_LENGTH;
}


/* --------------------------------------------------------------------- */
/*  dump_ps5_ppsa_app() – main entry point                               */
/* --------------------------------------------------------------------- */
int dump_ps5_ppsa_content(
    const char *sandbox,          /* e.g. "/mnt/sandbox/pfsmnt"                */
    const char *app_folder,       /* e.g. "PPSA12345-app0"                     */
    const char *usb_path,         /* e.g. "/mnt/usb0"                          */
    int do_decrypt,
    int do_elf2fself,
    int do_backport,
    int is_dlc,
    const char *pkg_path,
    const char *output_folder,
    int binary_only)
{
    /* ------------------- 1. LOG & PATH SETUP ------------------- */
    char logpath[512];
    if (archive_backup_active())
        get_log_path(logpath, sizeof(logpath));
    else
        snprintf(logpath, sizeof(logpath), "%s/log.txt", usb_path);
    write_log(logpath, "=== dump_ps5_ppsa_app (FLAT) started === App: %s", app_folder);
    if (binary_only) do_decrypt = 1;
    app_mount_status_t mounted;
    int database_mounted = !is_dlc && app_mount_describe_dir(app_folder, &mounted) == 0;
    int mounted_14xx = database_mounted && gpudec_available();
    if (mounted_14xx)
        write_log(logpath, "WARNING: mounted 14.xx files only; no GPU decryption; encrypted SELF files will be omitted");
    if (binary_only && (is_dlc || database_mounted)) {
        write_log(logpath, "Binaries-only requires a running PS5 game");
        return -1;
    }
    if (binary_only && !gpudec_game_running()) {
        write_log(logpath, "Binaries-only requires a running game process");
        return -1;
    }
    if (!is_dlc && gpudec_available() && !mounted_14xx && !gpudec_game_running()) {
        write_log(logpath, "14.xx GPU decryption requires a running game");
        return -1;
    }

    char binary_folder[32];
    if (binary_only)
        snprintf(binary_folder, sizeof(binary_folder), "%.9s-binaries", app_folder);
    const char *dump_folder = binary_only ? binary_folder : app_folder;
    if (is_dlc && safe_output_folder(output_folder)) {
        dump_folder = output_folder;
    }

    char src_game[1024], dst_game[1024];
    if (snprintf(src_game, sizeof(src_game), "%s/%s", sandbox, app_folder) >= (int)sizeof(src_game) ||
        snprintf(dst_game, sizeof(dst_game), "%s/%s", usb_path, dump_folder) >= (int)sizeof(dst_game)) {
        write_log(logpath, "ERROR: application dump path is too long");
        return -1;
    }
    char dst_sys[sizeof(dst_game) + sizeof("/sce_sys")];
    snprintf(dst_sys, sizeof(dst_sys), "%s/sce_sys", dst_game);

    if (mkdirs(dst_game) != 0) return -1;

    /* Extract PPSA Short ID once at top */
    char ppsa_short[32] = {0};
    const char *dash = strchr(app_folder, '-');
    if (dash) {
        size_t n = (size_t)(dash - app_folder);
        if (n >= sizeof(ppsa_short)) n = sizeof(ppsa_short) - 1;
        memcpy(ppsa_short, app_folder, n);
        ppsa_short[n] = '\0';
    } else {
        strncpy(ppsa_short, app_folder, sizeof(ppsa_short) - 1);
    }

    /* A mounted batch item supplies its own package path. */
    char src_pkg[1024] = {0};
    const char *pkg_paths[] = {
        "/user/app/%s/app.pkg",
        "/mnt/ext1/user/app/%s/app.pkg",
        "/mnt/ext0/user/app/%s/app.pkg",
        "/mnt/disc/app/%s/app_sc.pkg",
        NULL
    };

    if (pkg_path && pkg_path[0] && file_exists(pkg_path)) {
        if (snprintf(src_pkg, sizeof(src_pkg), "%s", pkg_path) >= (int)sizeof(src_pkg)) {
            write_log(logpath, "ERROR: package path is too long");
            return -1;
        }
    } else if (is_dlc) {
        write_log(logpath, "ERROR: DLC package is unavailable: %s",
                  pkg_path && pkg_path[0] ? pkg_path : "(no package path)");
        printf_notification("DLC package is unavailable");
        return -1;
    } else {
        for (int i = 0; pkg_paths[i]; ++i) {
            snprintf(src_pkg, sizeof(src_pkg), pkg_paths[i], ppsa_short);
            if (file_exists(src_pkg)) break;
            src_pkg[0] = '\0';
        }
    }

    size_t total = 0;
    if ((binary_only ? size_walker_filtered(src_game, &total, 1, ps5_binary_copy_filter)
                     : mounted_14xx ? size_walker_filtered(src_game, &total, 1,
                                                            ps5_mounted_size_filter)
                                    : size_walker(src_game, &total, 1)) != 0) {
        write_log(logpath, "Could not measure mounted content: %s", src_game);
        return -1;
    }

    copy_progress_reset(total);
    copy_progress_set_file(app_folder);
    if (copy_progress_start() != 0)
        write_log(logpath, "ERROR: pthread_create(progress) failed");

    /* ------------------- 5. COPY MAIN APP ------------------- */
    write_log(logpath, "Copying mounted content: %s -> %s", src_game, dst_game);
    unsigned unreadable_files = 0;
    copy_dir_filter_t filter = mounted_14xx ? ps5_mounted_files_filter :
                               binary_only ? ps5_binary_copy_filter :
                               do_decrypt ? (gpudec_available() ? ps5_gpu_copy_filter
                                                              : ps5_decrypt_copy_filter) : NULL;
    int copy_rc = copy_dir_recursive_filtered_lenient(src_game, dst_game,
                                                      filter,
                                                      &unreadable_files);
    int copy_error = errno;

    /* ------------------- 6. STOP PROGRESS THREAD ------------------- */
    copy_progress_stop();

    if (copy_rc != 0) {
        write_log(logpath, "ERROR: mounted content copy failed: %s (%s)",
                  src_game, strerror(copy_error));
        printf_notification("Mounted content copy failed");
        return -1;
    }

    if (unreadable_files) {
        write_log(logpath, "WARNING: mounted content copied with %u unreadable files saved as zero-byte placeholders",
                  unreadable_files);
        printf_notification("Copied with %u unreadable files (see log)", unreadable_files);
    } else {
        write_log(logpath, "Mounted content copy complete.");
        printf_notification("Mounted content copy complete.");
    }
    if (archive_backup_failed()) {
        write_log(logpath, "ERROR: ZIP64 writer failed while copying mounted content");
        return -1;
    }

    char pkg_content_id[PS5_CONTENT_ID_LENGTH + 1] = {0};
    char report_dir[sizeof(dst_game) + sizeof(PS5_PKG_METADATA_SUFFIX)];
    char outer_mount[320] = {0};
    int decryption_failed = 0;
    snprintf(report_dir, sizeof(report_dir), "%s%s", dst_game, PS5_PKG_METADATA_SUFFIX);
    if (!binary_only && !mounted_14xx && src_pkg[0]) {
        (void)app_mount_outer_path(app_folder, src_pkg, outer_mount, sizeof(outer_mount));
        write_log(logpath, "Extracting CNT files: %s", src_pkg);
        if (unpkg_ps5(src_pkg, dst_game, pkg_content_id, NULL) != 0) {
            write_log(logpath, "ERROR: CNT extraction failed: %s", src_pkg);
            printf_notification("CNT extraction failed");
            return -1;
        }
    }

    /* Parent application metadata does not belong in an add-content dump. */
    if (is_dlc || binary_only || mounted_14xx) goto optional_decryption;

    /* ------------------- 7. ENSURE sce_sys SUBDIRS ------------------- */
    char trophy_dir[sizeof(dst_sys) + sizeof("/trophy2")];
    char uds_dir[sizeof(dst_sys) + sizeof("/uds")];
    snprintf(trophy_dir, sizeof(trophy_dir), "%s/trophy2", dst_sys);
    snprintf(uds_dir, sizeof(uds_dir), "%s/uds", dst_sys);
    if (mkdirs(trophy_dir) != 0 || mkdirs(uds_dir) != 0) return -1;

    /* ------------------- 8. TROPHY & UDS (via npbind.dat) ------------------- */
    char npbind_src1[512], npbind_src2[512];
    snprintf(npbind_src1, sizeof(npbind_src1),
             "/system_data/priv/appmeta/%s/trophy2/npbind.dat", ppsa_short);
    snprintf(npbind_src2, sizeof(npbind_src2),
             "/system_data/priv/appmeta/%s/uds/npbind.dat", ppsa_short);

    const char *npbind_path = NULL;
    if (file_exists(npbind_src1)) npbind_path = npbind_src1;
    else if (file_exists(npbind_src2)) npbind_path = npbind_src2;

    if (npbind_path) {
        char npwr_id[32] = {0};
        if (read_npwr_id(npbind_path, npwr_id, sizeof(npwr_id)) == 0 && npwr_id[0]) {
            write_log(logpath, "NPWR ID extracted: %s", npwr_id);

            /* ---- Trophy ---- */
            char src_t[512], dst_t[sizeof(trophy_dir) + sizeof("/trophy00.ucp")];
            snprintf(src_t, sizeof(src_t), "/user/trophy2/nobackup/conf/%s/TROPHY.UCP", npwr_id);
            snprintf(dst_t, sizeof(dst_t), "%s/trophy00.ucp", trophy_dir);

            if (file_exists(src_t)) {
                write_log(logpath, "Copying trophy: %s -> %s", src_t, dst_t);
                if (copy_file_track(src_t, dst_t) != 0) {
                    write_log(logpath, "ERROR: trophy copy failed: %s", src_t);
                    return -1;
                }
            } else {
                write_log(logpath, "Trophy file not found: %s", src_t);
            }

            /* ---- UDS ---- */
            char src_u[512], dst_u[sizeof(uds_dir) + sizeof("/uds00.ucp")];
            snprintf(src_u, sizeof(src_u), "/user/np_uds/nobackup/conf/%s/uds.ucp", npwr_id);
            snprintf(dst_u, sizeof(dst_u), "%s/uds00.ucp", uds_dir);

            if (file_exists(src_u)) {
                write_log(logpath, "Copying UDS: %s -> %s", src_u, dst_u);
                if (copy_file_track(src_u, dst_u) != 0) {
                    write_log(logpath, "ERROR: UDS copy failed: %s", src_u);
                    return -1;
                }
            } else {
                write_log(logpath, "UDS file not found: %s", src_u);
            }
        } else {
            write_log(logpath, "Failed to read NPWR ID from %s", npbind_path);
        }
    } else {
        write_log(logpath, "npbind.dat not found in either location.");
    }

    /* ------------------- 9. OVERLAY APPMETA ------------------- */
    char src_user_meta[512], src_sys_meta[512];
    snprintf(src_user_meta, sizeof(src_user_meta), "/user/appmeta/%s", ppsa_short);
    snprintf(src_sys_meta, sizeof(src_sys_meta), "/system_data/priv/appmeta/%s", ppsa_short);

    if (dir_exists(src_user_meta)) {
        write_log(logpath, "Copying user appmeta (flat): %s -> %s", src_user_meta, dst_sys);
        if (copy_dir_recursive_tracked(src_user_meta, dst_sys) != 0) {
            write_log(logpath, "ERROR: user appmeta copy failed");
            return -1;
        }
    } else {
        write_log(logpath, "User appmeta not found: %s", src_user_meta);
    }

    if (dir_exists(src_sys_meta)) {
        write_log(logpath, "Copying system appmeta (flat): %s -> %s", src_sys_meta, dst_sys);
        if (copy_dir_recursive_tracked(src_sys_meta, dst_sys) != 0) {
            write_log(logpath, "ERROR: system appmeta copy failed");
            return -1;
        }
    } else {
        write_log(logpath, "System appmeta not found: %s", src_sys_meta);
    }

    /* ------------------- 10. OPTIONAL DECRYPTION ------------------- */
optional_decryption:
    if (mounted_14xx) {
        int removed = 0;
        if (gpudec_strip_encrypted(dst_game, &removed) != 0) {
            write_log(logpath, "Mounted files: could not verify that all encrypted SELF files were omitted");
            return -1;
        }
        write_log(logpath, "Mounted files only: encrypted SELF files omitted; %d stale encrypted files removed",
                  removed);
        if (do_elf2fself || do_backport)
            write_log(logpath, "Mounted files only: FSELF conversion and SDK backport require the running-game binaries dump");
    }
    if (do_decrypt && !gpudec_available()) {
        const char *content_id = NULL;
        char param_content_id[PS5_CONTENT_ID_LENGTH + 2];
        if (do_elf2fself) {
            char param_path[sizeof(dst_sys) + sizeof("/param.json")];
            snprintf(param_path, sizeof(param_path), "%s/sce_sys/param.json",
                     binary_only ? src_game : dst_game);
            if (app_read_content_id(param_path, param_content_id, sizeof(param_content_id)) == 0 &&
                valid_content_id(param_content_id)) {
                content_id = param_content_id;
            } else if (valid_content_id(pkg_content_id)) {
                content_id = pkg_content_id;
            } else {
                write_log(logpath, "No valid content ID in param.json or the PKG header for FSELF");
            }
        }

        write_log(logpath, "Starting decryption (elf2fself=%d, backport=%d)...", do_elf2fself, do_backport);
        printf_notification("Decrypting...");
        int dec_err = decrypt_all(src_game, dst_game, do_elf2fself, do_backport, 0, content_id);
        if (dec_err == 0) {
            write_log(logpath, "Decryption completed successfully.");
            printf_notification("Decryption complete.");
        } else {
            write_log(logpath, "Decryption failed with code %d", dec_err);
            printf_notification("Decryption failed (%d)", dec_err);
            decryption_failed = 1;
            goto finalize;
        }
    }

    if (is_dlc && do_decrypt && gpudec_available()) {
        int encrypted = gpudec_check_dump(dst_game);
        if (encrypted != 0) {
            if (encrypted < 0) write_log(logpath, "DLC copy could not be checked");
            else write_log(logpath, "DLC copy still has %d encrypted files", encrypted);
            decryption_failed = 1;
            goto finalize;
        }
        if (do_backport) {
            char json[sizeof(dst_sys) + sizeof("/param.json")];
            snprintf(json, sizeof(json), "%s/param.json", dst_sys);
            if (file_exists(json) && ps5_backport_param_json(json) != 0) return -1;
        }
    } else if (do_decrypt && gpudec_available() && !mounted_14xx) {
        gpudec_result_t result;
        char reason[192];
        char param_id[PS5_CONTENT_ID_LENGTH + 2] = {0};
        char param_path[sizeof(dst_sys) + sizeof("/param.json")];
        if (binary_only) snprintf(param_path, sizeof(param_path), "%s/sce_sys/param.json", src_game);
        else snprintf(param_path, sizeof(param_path), "%s/param.json", dst_sys);
        const char *content_id = valid_content_id(pkg_content_id) ? pkg_content_id : NULL;
        if (app_read_content_id(param_path, param_id, sizeof(param_id)) == 0 &&
            valid_content_id(param_id)) content_id = param_id;
        if (gpudec_run(app_folder, dst_game, "", "", do_elf2fself, do_backport, 0,
                                 content_id,
                                 NULL, &result, reason, sizeof(reason)) != 0) {
            write_log(logpath, "GPU decryption failed: %s", reason);
            decryption_failed = 1;
            goto finalize;
        }
        if (do_backport) {
            char json[sizeof(dst_sys) + sizeof("/param.json")];
            snprintf(json, sizeof(json), "%s/param.json", dst_sys);
            if (file_exists(json) && ps5_backport_param_json(json) != 0) return -1;
        }
    }

    /* ------------------- 11. FINALIZE ------------------- */
finalize:
    if (abort_requested()) return -1;
    if (!binary_only && !mounted_14xx && src_pkg[0]) {
        const ps5_pkg_metadata_output_t metadata = { report_dir, outer_mount, NULL };
        write_log(logpath, "Extracting package metadata from CNT: %s", src_pkg);
        printf_notification("Extracting package metadata...");
        if (unpkg_ps5(src_pkg, NULL, NULL, &metadata) != 0) {
            write_log(logpath, "ERROR: package metadata extraction failed: %s", src_pkg);
            decryption_failed = 1;
        }
    }
    if (!binary_only && !mounted_14xx &&
        (mkdirs(report_dir) != 0 ||
         gp5_export(dst_game, report_dir, is_dlc, archive_backup_gp5_files(),
                    NULL, 1, logpath) != 0))
        write_log(logpath, "Warning: GP5 export failed: %s", strerror(errno));
    if (abort_requested()) return -1;
    if (decryption_failed) {
        write_log(logpath, "=== Partial dump saved: %s; see decryption errors above ===", dst_game);
        printf_notification("Partial dump saved: %s (see log)", app_folder);
        return -1;
    }
    if (unreadable_files) {
        write_log(logpath, "=== Dump complete with %u zero-byte placeholders: %s ===",
                  unreadable_files, dst_game);
        printf_notification("Dump complete with %u unreadable files: %s", unreadable_files, app_folder);
    } else {
        write_log(logpath, "=== %s complete: %s ===",
                  binary_only ? "Binaries-only dump" : mounted_14xx ? "Mounted files dump" : "Dump (FLAT)",
                  dst_game);
        printf_notification("Dump complete: %s", app_folder);
    }

    return 0;
}

int dump_ps5_ppsa_app(
    const char *sandbox,
    const char *app_folder,
    const char *usb_path,
    int do_decrypt,
    int do_elf2fself,
    int do_backport)
{
    return dump_ps5_ppsa_content(sandbox, app_folder, usb_path,
                                 do_decrypt, do_elf2fself, do_backport,
                                 0, NULL, NULL, 0);
}
