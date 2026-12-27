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

#ifndef UTILS_H
#define UTILS_H

#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <pthread.h>
#include <time.h>
#include <sys/types.h>

/* Full PS5 notification struct */
typedef struct {
    int type;                //0x00
    int req_id;              //0x04
    int priority;            //0x08
    int msg_id;              //0x0C
    int target_id;           //0x10
    int user_id;             //0x14
    int unk1;                //0x18
    int unk2;                //0x1C
    int app_id;              //0x20
    int error_num;           //0x24
    int unk3;                //0x28
    char use_icon_image_uri; //0x2C
    char message[1024];      //0x2D
    char uri[1024];          //0x42D
    char unkstr[1024];       //0x82D
} SceNotificationRequest;   //Size = 0xC30

int dir_exists(const char *path);
int file_exists(const char *path);
int mkdirs(const char *path);
int write_log(const char *log_file_path, const char *fmt, ...);
void printf_notification(const char *fmt, ...);
int sceKernelSendNotificationRequest(int device, SceNotificationRequest *req, size_t size, int blocking);

int read_npwr_id(const char *npbind_path, char *npwr_out, size_t out_size);
int fs_copy_file(const char *src, const char *dst);
int copy_file_track(const char *src, const char *dst);
/* Return 0 to copy the entry, a positive value to skip it, or -1 on error. */
typedef int (*copy_dir_filter_t)(const char *path, int is_directory);
int copy_dir_recursive_filtered(const char *src, const char *dst, copy_dir_filter_t filter);
/* Continue past unreadable regular source files, saving zero-byte placeholders. */
int copy_dir_recursive_filtered_lenient(const char *src, const char *dst,
                                         copy_dir_filter_t filter, unsigned *placeholders);
int copy_dir_recursive_tracked(const char *src, const char *dst);
int size_walker(const char *path, size_t *acc, int cancellable);
int size_walker_filtered(const char *path, size_t *acc, int cancellable,
                         copy_dir_filter_t filter);

typedef struct {
    uint64_t total_bytes;
    uint64_t copied_bytes;
    time_t started;
    char file[256];
} copy_progress_t;

void copy_progress_reset(uint64_t total);
void copy_progress_add_total(uint64_t bytes);
void copy_progress_add(uint64_t bytes);
void copy_progress_set_file(const char *file);
void copy_progress_snapshot(copy_progress_t *out);
int copy_progress_start(void);
void copy_progress_stop(void);

int  find_usb_and_setup(void);
int  read_decrypter_config(void);
int  read_logging_config(void); 
int  read_elf2fself_config(void);
int  read_backport_config(void);
int  read_split_config(void);          // NEW: 0-3 split mode
const char* get_usb_homebrew_path(void);

const char* detect_fs_type(const char *mountpoint);
void debug_list_usbs(void);

/* ------------------------------------------------------------------ */
/*  In-memory log ring (feeds the live console of the web UI)          */
/* ------------------------------------------------------------------ */

#define LOG_RING_CAPACITY 400
#define LOG_LINE_MAX      320

typedef void (*log_line_cb)(void *ctx, unsigned seq, const char *line);

void     log_ring_push(const char *line);
void     log_ring_walk(unsigned since, log_line_cb cb, void *ctx);
unsigned log_ring_seq(void);

/* ------------------------------------------------------------------ */
/*  Configuration                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    int  enable_decrypter;
    int  enable_backport;
    int  ps4_backport_level;   /* 1-6  */
    int  ps5_backport_level;   /* 1-10 */
    int  enable_elf2fself;
    int  enable_logging;
    int  enable_compression;    /* stream the backup directly into a ZIP64 file */
    int  binary_only;           /* this job: running PS5 executables only */
    int  split;                /* 0-3, PS4 only */
    int  enable_webui;         /* 1 -> serve the web UI instead of dumping right away */
    int  web_port;
    int  auto_start;           /* 1 -> legacy behaviour: dump the running app and exit */
    char dump_subdir[64];      /* folder below the mount point, e.g. "homebrew" */
} dumper_config_t;

void config_defaults(dumper_config_t *cfg);
void config_load(dumper_config_t *cfg);
int  config_save(const dumper_config_t *cfg);
int  config_path(char *out, size_t out_size);

/* ------------------------------------------------------------------ */
/*  Cooperative abort, honoured by the copy routines                   */
/* ------------------------------------------------------------------ */

void request_abort(void);
void clear_abort(void);
int  abort_requested(void);

extern atomic_int g_enable_logging;
extern char g_log_path[512];
void set_log_path(const char *path);
void get_log_path(char *path, size_t size);

#endif /* UTILS_H */
