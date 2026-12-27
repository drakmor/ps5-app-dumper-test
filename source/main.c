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
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/param.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include "app_launch.h"
#include "app_scan.h"
#include "fs_browse.h"
#include "archive_backup.h"
#include "http_server.h"
#include "ps4_dumper.h"
#include "ps5_dumper.h"
#include "utils.h"

#define VERSION "1.12"
#define PROCESS_NAME "ps5-app-dumper"

/* The kinfo_proc layout returned by the PS5 kernel is not the layout exposed
   by the SDK's sys/user.h: the PID and thread-name fields are at the offsets
   used by the platform's working ftpsrv implementation. */
#define PS5_KINFO_PID_OFFSET  72u
#define PS5_KINFO_NAME_OFFSET 447u

/* ------------------------------------------------------------------ */
/*  Single-instance process identity                                   */
/* ------------------------------------------------------------------ */

static int find_previous_instance(pid_t *found)
{
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t size = 0;
    *found = -1;

    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return -1;
    uint8_t *buf = malloc(size);
    if (!buf) return -1;
    if (sysctl(mib, 4, buf, &size, NULL, 0) != 0) {
        free(buf);
        return -1;
    }

    pid_t self = getpid();
    uint8_t *end = buf + size;
    for (uint8_t *p = buf; p + sizeof(int) <= end;) {
        int record_size;
        memcpy(&record_size, p, sizeof(record_size));
        if (record_size <= 0 || (size_t)(end - p) < (size_t)record_size) break;

        size_t name_len = strlen(PROCESS_NAME);
        if ((size_t)record_size > PS5_KINFO_NAME_OFFSET + name_len &&
            (size_t)record_size >= PS5_KINFO_PID_OFFSET + sizeof(pid_t)) {
            pid_t pid;
            const char *name = (const char *)p + PS5_KINFO_NAME_OFFSET;
            memcpy(&pid, p + PS5_KINFO_PID_OFFSET, sizeof(pid));
            if (pid != self && !memcmp(name, PROCESS_NAME, name_len) &&
                name[name_len] == '\0') {
                *found = pid;
                break;
            }
        }
        p += record_size;
    }

    free(buf);
    return 0;
}

static int replace_previous_instance(void)
{
    if (syscall(SYS_thr_set_name, -1, PROCESS_NAME) != 0) return -1;

    /* A stale or unkillable host can remain visible in KERN_PROC even after
       SIGKILL. Never hold the new payload here indefinitely. */
    for (unsigned attempt = 0; attempt < 10; attempt++) {
        pid_t pid;
        if (find_previous_instance(&pid) != 0) return -1;
        if (pid <= 0) return 0;
        fprintf(stderr, "[dumper-start] replacing previous pid=%d attempt=%u/10\n",
                (int)pid, attempt + 1);
        fflush(stderr);
        if (kill(pid, SIGKILL) != 0 && errno != ESRCH) return -1;
        sleep(1);
    }
    errno = EBUSY;
    return -1;
}

/* ------------------------------------------------------------------ */
/*  Headless mode - dump the running title and exit                    */
/* ------------------------------------------------------------------ */

static int run_headless(void)
{
    while (find_usb_and_setup() == -1) {
        printf_notification("Please insert USB (exFAT) into any port...");
        sleep(7);
    }

    dumper_config_t config;
    config_load(&config);
    const dumper_config_t *cfg = &config;
    g_enable_logging = cfg->enable_logging;

    const char *homebrew = get_usb_homebrew_path();
    const char *slash = strrchr(homebrew, '/');
    char mount[128], usb[384];
    if (!slash || (size_t)(slash - homebrew) >= sizeof(mount)) return 1;
    snprintf(mount, sizeof(mount), "%.*s", (int)(slash - homebrew), homebrew);
    if (fs_prepare_subdir(mount, cfg->dump_subdir, usb, sizeof(usb)) != 0) {
        printf_notification("Cannot create the dump destination on %s", mount);
        return 1;
    }

    if (cfg->enable_compression) {
        char archive_err[192] = {0};
        if (archive_backup_target_supported(usb, archive_err,
                                            sizeof(archive_err)) != 0) {
            printf_notification("Compression unavailable: %s", archive_err);
            return 1;
        }
    }

    char logpath[512];
    snprintf(logpath, sizeof(logpath), "%s/log.txt", usb);
    set_log_path(logpath);

    write_log(logpath, "=== PS5 App Dumper v%s ===", VERSION);

    app_entry_t apps[APP_SCAN_MAX];
    int count = app_scan(apps, APP_SCAN_MAX);

    if (count <= 0) {
        write_log(logpath, "Please start the App before running the payload...");
        printf_notification("Please start the App before running the payload...");
        return 1;
    }

    /* headless mode has no way to ask, so it takes the first mount */
    const app_entry_t *app = &apps[0];

    write_log(logpath, "Detected App: %s", app->dir);
    printf_notification("Detected: %s", app->title[0] ? app->title : app->dir);

    const char *work_dest = usb;
    char archive_path[1024] = {0};
    char archive_err[192] = {0};
    if (cfg->enable_compression) {
        if (archive_backup_begin(app, usb, cfg->split,
                                 cfg->enable_decrypter,
                                 archive_path, sizeof(archive_path),
                                 archive_err, sizeof(archive_err)) != 0) {
            write_log(logpath, "ERROR: cannot start ZIP64 backup: %s", archive_err);
            printf_notification("ZIP backup unavailable: %s", archive_err);
            return 1;
        }
        work_dest = archive_backup_work_dest();
    }

    int dump_rc;
    if (app->is_ps4) {
        dump_rc = dump_ps4_cusa_app(SANDBOX_PATH, app->dir, app->patch_dir, work_dest,
                                    cfg->split, cfg->enable_decrypter, cfg->enable_elf2fself,
                                    cfg->enable_backport);
    } else {
        dump_rc = dump_ps5_ppsa_app(SANDBOX_PATH, app->dir, work_dest,
                                    cfg->enable_decrypter, cfg->enable_elf2fself,
                                    cfg->enable_backport);
    }

    if (cfg->enable_compression) {
        if (dump_rc == 0 && !abort_requested())
            dump_rc = archive_backup_finish(archive_err, sizeof(archive_err));
        else {
            archive_backup_cancel();
            dump_rc = -1;
        }
        if (dump_rc != 0) {
            write_log(logpath, "ERROR: streaming ZIP64 backup failed: %s",
                      archive_err[0] ? archive_err : "dump failed");
            printf_notification("ZIP backup failed: %s",
                                archive_err[0] ? archive_err : app->title_id);
        } else {
            write_log(logpath, "Streaming ZIP64 backup complete: %s", archive_path);
        }
    }

    write_log(logpath, "=== PS5 App Dumper v%s finished ===", VERSION);
    printf_notification(dump_rc == 0 ? "Dump Complete!" : "Dump failed");
    return dump_rc == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------ */

/* Names the process the payload was loaded into. A payload lives only as
   long as its host, so when the web UI vanishes the moment a game starts,
   this line says which process took it down. */
static void log_host_process(void)
{
    struct kinfo_proc kp;
    size_t len = sizeof(kp);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getpid() };

    if (sysctl(mib, 4, &kp, &len, NULL, 0) == 0 && kp.ki_comm[0])
        write_log(g_log_path, "Running as pid %d inside \"%s\"", (int)getpid(), kp.ki_comm);
    else
        write_log(g_log_path, "Running as pid %d (host unknown)", (int)getpid());
}

int main(void)
{
    fprintf(stderr, "[dumper-start] checking previous instance\n");
    fflush(stderr);
    if (replace_previous_instance() != 0) {
        int saved_errno = errno;
        fprintf(stderr, "Cannot replace an existing %s instance: %s\n",
                PROCESS_NAME, strerror(saved_errno));
        printf_notification("PS5 App Dumper: previous instance did not exit (%s)",
                            strerror(saved_errno));
        return 1;
    }

    fprintf(stderr, "[dumper-start] notifying and identifying host\n");
    fflush(stderr);
    printf_notification("PS5 App Dumper v%s", VERSION);
    log_host_process();

    dumper_config_t cfg;

    /* One pass over the mount points so config.ini can be read; the web UI
       rescans on its own once a drive shows up later. */
    fprintf(stderr, "[dumper-start] scanning USB and loading config\n");
    fflush(stderr);
    find_usb_and_setup();
    config_load(&cfg);

    g_enable_logging = cfg.enable_logging;
    if (!cfg.enable_webui || cfg.auto_start) {
        fprintf(stderr, "[dumper-start] headless mode: enable_webui=%d auto_start=%d\n",
                cfg.enable_webui, cfg.auto_start);
        fflush(stderr);
        return run_headless();
    }

    fprintf(stderr, "[dumper-start] starting Web UI on port %d\n", cfg.web_port);
    fflush(stderr);
    if (http_server_run(cfg.web_port) != 0) {
        fprintf(stderr, "[dumper-start] Web UI failed to start\n");
        fflush(stderr);
        printf_notification("PS5 App Dumper: Web UI failed to start");
        return 1;
    }

    return 0;
}
