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

#ifndef DECRYPT_H
#define DECRYPT_H

int ps5_decrypt_copy_filter(const char *path, int is_directory);
int ps5_gpu_copy_filter(const char *path, int is_directory);
int ps5_mounted_files_filter(const char *path, int is_directory);
int ps5_mounted_size_filter(const char *path, int is_directory);
int ps5_binary_copy_filter(const char *path, int is_directory);

int decrypt_all(const char *src_game, const char *dst_game,
                int do_elf2fself, int do_backport, int is_ps4, const char *content_id);

#endif /* DECRYPT_H */
