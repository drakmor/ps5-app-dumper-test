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
#include <stdarg.h>
#include <pthread.h>
#include <unistd.h>

#include "dump_job.h"
#include "app_scan.h"
#include "app_mount.h"
#include "gpudec.h"
#include "archive_backup.h"
#include "fs_browse.h"
#include "ps4_dumper.h"
#include "ps5_dumper.h"
#include "utils.h"

static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
/* serialises job_start() so two requests cannot both pass the active check */
static pthread_mutex_t g_start_mtx = PTHREAD_MUTEX_INITIALIZER;
static job_status_t    g_status;
static pthread_t       g_worker;
static int             g_worker_valid = 0;
static int             g_jobs_closed;

/* Snapshot of the job request, owned by the worker thread. */
typedef struct {
    app_entry_t     app;
    char            dest[384];
    dumper_config_t cfg;
    int             mount_lease;
} job_request_t;

typedef struct {
    unsigned          count;
    char              dest[384];
    dumper_config_t   cfg;
    batch_dump_item_t items[];
} batch_request_t;

const char *job_state_name(job_state_t state)
{
    switch (state) {
        case JOB_IDLE:      return "idle";
        case JOB_PREPARING: return "preparing";
        case JOB_RUNNING:   return "running";
        case JOB_DONE:      return "done";
        case JOB_FAILED:    return "failed";
        case JOB_ABORTED:   return "aborted";
    }
    return "unknown";
}

static void set_stage(const char *stage)
{
    pthread_mutex_lock(&g_mtx);
    strncpy(g_status.stage, stage, sizeof(g_status.stage) - 1);
    g_status.stage[sizeof(g_status.stage) - 1] = '\0';
    pthread_mutex_unlock(&g_mtx);
}

static int dump_app(const app_entry_t *app, const char *dest,
                    const dumper_config_t *cfg, char *err, size_t err_size)
{
    if (err && err_size) err[0] = '\0';
    g_enable_logging = cfg->enable_logging;
    app_mount_status_t mounted;
    if (cfg->enable_compression && gpudec_available() && !app->is_ps4 && !app->is_dlc &&
        app_mount_describe_dir(app->dir, &mounted) == 0) {
        if (err && err_size) snprintf(err, err_size, "ZIP64 is unavailable for mounted 14.xx game files");
        return -1;
    }
    char log_path[sizeof(g_log_path)];
    snprintf(log_path, sizeof(log_path), "%s/log.txt", dest);
    set_log_path(log_path);

    pthread_mutex_lock(&g_mtx);
    g_status.total_bytes = 0;
    g_status.copied_bytes = 0;
    g_status.current_file[0] = '\0';
    g_status.state = JOB_RUNNING;
    pthread_mutex_unlock(&g_mtx);

    const char *work_dest = dest;
    char archive_path[1024] = {0};
    if (cfg->enable_compression) {
        if (archive_backup_begin(app, dest, cfg->split,
                                 cfg->enable_decrypter,
                                 archive_path, sizeof(archive_path),
                                 err, err_size) != 0) {
            return -1;
        }
        work_dest = archive_backup_work_dest();
        pthread_mutex_lock(&g_mtx);
        snprintf(g_status.dest, sizeof(g_status.dest), "%s", archive_path);
        pthread_mutex_unlock(&g_mtx);
    }

    set_stage("Dumping");
    write_log(g_log_path, cfg->enable_compression
              ? "Web UI: streaming %s directly to %s"
              : "Web UI: dumping %s to %s",
              app->dir, cfg->enable_compression ? archive_path : dest);

    int rc;
    if (app->is_ps4) {
        rc = dump_ps4_cusa_app(SANDBOX_PATH, app->dir, app->patch_dir,
                               work_dest, cfg->split, cfg->enable_decrypter,
                               cfg->enable_elf2fself, cfg->enable_backport);
    } else {
        rc = dump_ps5_ppsa_content(SANDBOX_PATH, app->dir, work_dest,
                                   cfg->enable_decrypter,
                                   cfg->enable_elf2fself,
                                   cfg->enable_backport,
                                   app->is_dlc, app->pkg_path,
                                   app->is_dlc ? app->content_id : NULL,
                                   cfg->binary_only);
    }
    if (rc) {
        if (cfg->enable_compression) archive_backup_cancel();
        if (err && err_size) snprintf(err, err_size, "dump failed with code %d", rc);
        return rc;
    }
    if (!cfg->enable_compression) return abort_requested() ? -1 : 0;
    if (abort_requested()) {
        archive_backup_cancel();
        return -1;
    }

    set_stage("Finalizing ZIP64");
    rc = archive_backup_finish(err, err_size);
    if (rc != 0 && !abort_requested()) {
        write_log(g_log_path, "ERROR: ZIP64 backup failed for %s: %s",
                  app->title_id,
                  err && err[0] ? err : "unknown archive error");
        printf_notification("ZIP backup failed: %s",
                            err && err[0] ? err : app->title_id);
        return -1;
    }
    if (!rc) {
        write_log(g_log_path, "Streaming ZIP64 backup complete: %s", archive_path);
        printf_notification("ZIP backup complete: %s", app->title_id);
    }
    return rc;
}

static void finish(job_state_t state, const char *fmt, ...)
{
    char msg[sizeof(g_status.message)];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    pthread_mutex_lock(&g_mtx);
    copy_progress_t progress;
    copy_progress_snapshot(&progress);
    g_status.total_bytes = progress.total_bytes;
    g_status.copied_bytes = progress.copied_bytes;
    snprintf(g_status.current_file, sizeof(g_status.current_file), "%s", progress.file);
    g_status.state = state;
    g_status.finished = time(NULL);
    strncpy(g_status.message, msg, sizeof(g_status.message) - 1);
    g_status.message[sizeof(g_status.message) - 1] = '\0';
    strncpy(g_status.stage, job_state_name(state), sizeof(g_status.stage) - 1);
    g_status.stage[sizeof(g_status.stage) - 1] = '\0';
    pthread_mutex_unlock(&g_mtx);
}

static void *worker(void *arg)
{
    job_request_t *req = (job_request_t *)arg;
    char err[192] = {0};
    int rc = dump_app(&req->app, req->dest, &req->cfg, err, sizeof(err));

    if (req->mount_lease) {
        app_mount_dump_release();
        req->mount_lease = 0;
    }

    if (rc != 0 && abort_requested()) {
        finish(JOB_ABORTED, "Dump stopped, %s is incomplete", req->dest);
        printf_notification("Dump stopped by user");
    } else if (rc != 0) {
        finish(JOB_FAILED, "%s", err[0] ? err : "Dump failed");
    } else if (req->cfg.enable_compression) {
        finish(JOB_DONE, "Streaming ZIP64 backup complete");
    } else {
        finish(JOB_DONE, "Dump complete: %s", req->dest);
    }

    free(req);
    return NULL;
}

static void batch_set_item(const app_entry_t *app, unsigned index)
{
    pthread_mutex_lock(&g_mtx);
    g_status.batch_index = index;
    snprintf(g_status.app_dir, sizeof(g_status.app_dir), "%s", app->dir);
    snprintf(g_status.title, sizeof(g_status.title), "%s", app->title);
    snprintf(g_status.title_id, sizeof(g_status.title_id), "%s", app->title_id);
    pthread_mutex_unlock(&g_mtx);
}

static void batch_record_result(int failed)
{
    pthread_mutex_lock(&g_mtx);
    g_status.batch_completed++;
    if (failed) g_status.batch_failed++;
    pthread_mutex_unlock(&g_mtx);
}

static void *batch_worker(void *arg)
{
    batch_request_t *req = (batch_request_t *)arg;
    unsigned stopped_early = 0;
    char stop_error[192] = {0};

    g_enable_logging = req->cfg.enable_logging;
    char log_path[sizeof(g_log_path)];
    snprintf(log_path, sizeof(log_path), "%s/log.txt", req->dest);
    set_log_path(log_path);

    for (unsigned i = 0; i < req->count; i++) {
        char err[192] = {0};
        app_mount_status_t mounted;
        app_entry_t app;
        int lease = 0;
        int failed = 0;
        int dumped = 0;

        if (abort_requested()) break;

        pthread_mutex_lock(&g_mtx);
        copy_progress_reset(0);
        g_status.batch_index = i + 1;
        g_status.total_bytes = 0;
        g_status.copied_bytes = 0;
        g_status.current_file[0] = '\0';
        snprintf(g_status.dest, sizeof(g_status.dest), "%s", req->dest);
        snprintf(g_status.title_id, sizeof(g_status.title_id), "%s",
                 req->items[i].title_id);
        snprintf(g_status.title, sizeof(g_status.title), "%s",
                 req->items[i].title_id);
        snprintf(g_status.stage, sizeof(g_status.stage), "Mounting %u/%u",
                 i + 1, req->count);
        pthread_mutex_unlock(&g_mtx);

        if (app_mount_start(req->items[i].title_id, req->items[i].dir_name,
                            err, sizeof(err)) != 0) {
            write_log(g_log_path, "Batch: could not mount %s/%s: %s",
                      req->items[i].title_id, req->items[i].dir_name,
                      err[0] ? err : "unknown error");
            batch_record_result(1);
            app_mount_get_status(&mounted);
            /* app_mount_start leaves recovery state only when its own rollback
               failed.  Any other active state may belong to a manual mount
               that won the start race, even when it names the same item. */
            int same_mount = strstr(err, "recovery state retained") &&
                mounted.active &&
                strcmp(mounted.title_id, req->items[i].title_id) == 0 &&
                strcmp(mounted.dir_name, req->items[i].dir_name) == 0;
            if (same_mount) {
                char cleanup_err[192] = {0};
                if (app_mount_stop(cleanup_err, sizeof(cleanup_err)) != 0) {
                    write_log(g_log_path, "Batch: mount recovery failed: %s",
                              cleanup_err[0] ? cleanup_err : "unknown error");
                    snprintf(stop_error, sizeof(stop_error),
                             "mount cleanup failed: %.150s",
                             cleanup_err[0] ? cleanup_err : "unknown error");
                    stopped_early = 1;
                }
            } else if (mounted.active) {
                write_log(g_log_path,
                          "Batch: mount slot was taken by %s/%s; leaving it mounted",
                          mounted.title_id, mounted.dir_name);
                snprintf(stop_error, sizeof(stop_error),
                         "mount slot was taken by %.15s/%.63s",
                         mounted.title_id, mounted.dir_name);
                stopped_early = 1;
            }
            if (stopped_early) break;
            continue;
        }

        app_mount_get_status(&mounted);
        if (!mounted.active || app_find(mounted.mount_dir, &app) != 0) {
            snprintf(err, sizeof(err), "mounted content is not visible in the sandbox");
            failed = 1;
        } else {
            batch_set_item(&app, i + 1);
            if (!abort_requested()) {
                lease = app_mount_dump_acquire(mounted.mount_dir);
                if (lease <= 0) {
                    snprintf(err, sizeof(err), "could not pin the mounted content");
                    failed = 1;
                } else {
                    int rc = dump_app(&app, req->dest, &req->cfg,
                                      err, sizeof(err));
                    dumped = rc == 0;
                    if (rc != 0 && !abort_requested()) {
                        if (!err[0])
                            snprintf(err, sizeof(err), "dump failed with code %d", rc);
                        failed = 1;
                    }
                }
            }
        }

        if (lease > 0) app_mount_dump_release();

        pthread_mutex_lock(&g_mtx);
        snprintf(g_status.stage, sizeof(g_status.stage), "Unmounting %u/%u",
                 i + 1, req->count);
        pthread_mutex_unlock(&g_mtx);

        char unmount_err[192] = {0};
        if (app_mount_stop(unmount_err, sizeof(unmount_err)) != 0) {
            write_log(g_log_path, "Batch: could not unmount %s: %s",
                      req->items[i].title_id,
                      unmount_err[0] ? unmount_err : "unknown error");
            if (!failed) {
                snprintf(err, sizeof(err), "unmount failed: %.150s", unmount_err);
                failed = 1;
            }
            stopped_early = 1;
        }

        if (failed) {
            write_log(g_log_path, "Batch: %s/%s failed: %s",
                      req->items[i].title_id, req->items[i].dir_name, err);
        } else if (!abort_requested()) {
            write_log(g_log_path, "Batch: %s/%s complete",
                      req->items[i].title_id, req->items[i].dir_name);
        }
        if (dumped || failed) batch_record_result(failed);

        if (abort_requested() || stopped_early) break;
    }

    pthread_mutex_lock(&g_mtx);
    unsigned completed = g_status.batch_completed;
    unsigned failed = g_status.batch_failed;
    pthread_mutex_unlock(&g_mtx);

    if (abort_requested() && completed < req->count) {
        finish(JOB_ABORTED, "Batch stopped after %u of %u items (%u failed)",
               completed, req->count, failed);
        printf_notification("Batch dump stopped by user");
    } else if (stopped_early) {
        finish(JOB_FAILED, "Batch stopped after %u of %u items: %s",
               completed, req->count,
               stop_error[0] ? stop_error : "mount cleanup failed");
    } else if (failed) {
        finish(JOB_FAILED, "Batch complete: %u succeeded, %u failed",
               completed - failed, failed);
    } else {
        finish(JOB_DONE, "Batch complete: %u items", completed);
        printf_notification("Batch dump complete: %u items", completed);
    }

    free(req);
    return NULL;
}

int job_is_active(void)
{
    pthread_mutex_lock(&g_mtx);
    int active = (g_status.state == JOB_PREPARING || g_status.state == JOB_RUNNING);
    pthread_mutex_unlock(&g_mtx);
    return active;
}

int job_start(const char *app_dir, const char *mount,
              const dumper_config_t *cfg, char *err, size_t err_size)
{
    int mount_lease = 0;
    #define FAIL(msg) do { if (err && err_size) snprintf(err, err_size, "%s", msg); \
                           if (mount_lease > 0) app_mount_dump_release(); \
                           pthread_mutex_unlock(&g_start_mtx); return -1; } while (0)

    pthread_mutex_lock(&g_start_mtx);

    if (!app_dir || !mount || !cfg) FAIL("missing parameters");
    if (g_jobs_closed)              FAIL("the web server is stopping");
    if (job_is_active())            FAIL("a dump is already running");
    if (target_is_known(mount) != 0) FAIL("unknown destination");
    if (cfg->enable_compression &&
        archive_backup_target_supported(mount, err, err_size) != 0) {
        pthread_mutex_unlock(&g_start_mtx);
        return -1;
    }

    mount_lease = app_mount_dump_acquire(app_dir);
    if (mount_lease < 0) FAIL("mount state is invalid or unavailable");

    app_entry_t app;
    if (app_find(app_dir, &app) != 0)
        FAIL("app is no longer mounted, start the game first");

    app_mount_status_t mounted;
    int database_mounted = app_mount_describe_dir(app.dir, &mounted) == 0;
    int mounted_14xx = gpudec_available() && !app.is_ps4 && !app.is_dlc &&
                       database_mounted;
    if (cfg->enable_compression && mounted_14xx)
        FAIL("ZIP64 is unavailable for mounted 14.xx game files");

    if (cfg->binary_only) {
        if (app.is_ps4 || app.is_dlc || database_mounted)
            FAIL("binaries-only needs a running PS5 game");
        if (cfg->enable_compression)
            FAIL("binaries-only is unavailable with ZIP64 backup");
    }

    if (!dir_exists(mount)) FAIL("destination is not mounted");

    job_request_t *req = calloc(1, sizeof(*req));
    if (!req) FAIL("out of memory");

    req->app = app;
    req->cfg = *cfg;
    if (req->cfg.binary_only) req->cfg.enable_decrypter = 1;
    req->mount_lease = mount_lease;

    if (fs_prepare_subdir(mount, cfg->dump_subdir, req->dest, sizeof(req->dest)) != 0) {
        free(req);
        FAIL("cannot create the destination folder");
    }

    /* A finished worker is joined here so its resources are released before
       the next one starts. */
    if (g_worker_valid) {
        pthread_join(g_worker, NULL);
        g_worker_valid = 0;
    }

    clear_abort();

    /* the copy routines report progress through these globals */
    copy_progress_reset(0);

    pthread_mutex_lock(&g_mtx);
    memset(&g_status, 0, sizeof(g_status));
    g_status.state = JOB_PREPARING;
    g_status.started = time(NULL);
    strncpy(g_status.app_dir,  app.dir,      sizeof(g_status.app_dir) - 1);
    strncpy(g_status.title,    app.title,    sizeof(g_status.title) - 1);
    strncpy(g_status.title_id, app.title_id, sizeof(g_status.title_id) - 1);
    strncpy(g_status.dest,     req->dest,    sizeof(g_status.dest) - 1);
    strncpy(g_status.stage,    "Preparing",  sizeof(g_status.stage) - 1);
    pthread_mutex_unlock(&g_mtx);

    if (pthread_create(&g_worker, NULL, worker, req) != 0) {
        free(req);
        finish(JOB_FAILED, "could not start the worker thread");
        FAIL("could not start the worker thread");
    }

    g_worker_valid = 1;
    pthread_mutex_unlock(&g_start_mtx);
    return 0;

    #undef FAIL
}

int job_start_batch(const batch_dump_item_t *items, unsigned count,
                    const char *mount, const dumper_config_t *cfg,
                    char *err, size_t err_size)
{
    #define BATCH_FAIL(msg) do { \
        if (err && err_size) snprintf(err, err_size, "%s", msg); \
        pthread_mutex_unlock(&g_start_mtx); return -1; \
    } while (0)

    pthread_mutex_lock(&g_start_mtx);
    if (!items || !count || !mount || !cfg) BATCH_FAIL("missing parameters");
    if (g_jobs_closed) BATCH_FAIL("the web server is stopping");
    if (count > JOB_BATCH_MAX) BATCH_FAIL("too many batch items");
    if (job_is_active()) BATCH_FAIL("a dump is already running");
    if (target_is_known(mount) != 0) BATCH_FAIL("unknown destination");
    if (cfg->enable_compression &&
        archive_backup_target_supported(mount, err, err_size) != 0) {
        pthread_mutex_unlock(&g_start_mtx);
        return -1;
    }
    if (!dir_exists(mount)) BATCH_FAIL("destination is not mounted");

    app_mount_status_t existing;
    app_mount_get_status(&existing);
    if (existing.active) BATCH_FAIL("unmount the current item before starting a batch");

    batch_request_t *req = calloc(1, sizeof(*req) + count * sizeof(*items));
    if (!req) BATCH_FAIL("out of memory");
    memcpy(req->items, items, count * sizeof(*items));
    req->count = count;
    req->cfg = *cfg;
    if (fs_prepare_subdir(mount, cfg->dump_subdir, req->dest, sizeof(req->dest)) != 0) {
        free(req);
        BATCH_FAIL("cannot create the destination folder");
    }

    if (g_worker_valid) {
        pthread_join(g_worker, NULL);
        g_worker_valid = 0;
    }
    clear_abort();
    copy_progress_reset(0);

    pthread_mutex_lock(&g_mtx);
    memset(&g_status, 0, sizeof(g_status));
    g_status.state = JOB_PREPARING;
    g_status.started = time(NULL);
    g_status.is_batch = 1;
    g_status.batch_total = count;
    snprintf(g_status.dest, sizeof(g_status.dest), "%s", req->dest);
    snprintf(g_status.stage, sizeof(g_status.stage), "Preparing batch");
    pthread_mutex_unlock(&g_mtx);

    if (pthread_create(&g_worker, NULL, batch_worker, req) != 0) {
        free(req);
        finish(JOB_FAILED, "could not start the batch worker thread");
        BATCH_FAIL("could not start the batch worker thread");
    }

    g_worker_valid = 1;
    pthread_mutex_unlock(&g_start_mtx);
    return 0;

    #undef BATCH_FAIL
}

void job_abort(void)
{
    pthread_mutex_lock(&g_mtx);
    int active = g_status.state == JOB_RUNNING || g_status.state == JOB_PREPARING;
    if (active) {
        request_abort();
        snprintf(g_status.stage, sizeof(g_status.stage), "Stopping");
    }
    pthread_mutex_unlock(&g_mtx);
    if (active) write_log(g_log_path, "Web UI: stop requested");
}

void job_get_status(job_status_t *out)
{
    if (!out) return;

    pthread_mutex_lock(&g_mtx);
    *out = g_status;
    if (out->state == JOB_RUNNING || out->state == JOB_PREPARING) {
        copy_progress_t progress;
        copy_progress_snapshot(&progress);
        out->total_bytes = progress.total_bytes;
        out->copied_bytes = progress.copied_bytes;
        snprintf(out->current_file, sizeof(out->current_file), "%s", progress.file);
    }
    pthread_mutex_unlock(&g_mtx);
}

int job_close_if_idle(void)
{
    pthread_mutex_lock(&g_start_mtx);
    int idle = !job_is_active();
    if (idle) g_jobs_closed = 1;
    pthread_mutex_unlock(&g_start_mtx);
    return idle;
}

void job_wait_for_exit(void)
{
    pthread_mutex_lock(&g_start_mtx);
    g_jobs_closed = 1;
    if (g_worker_valid) {
        pthread_join(g_worker, NULL);
        g_worker_valid = 0;
    }
    pthread_mutex_unlock(&g_start_mtx);
}
