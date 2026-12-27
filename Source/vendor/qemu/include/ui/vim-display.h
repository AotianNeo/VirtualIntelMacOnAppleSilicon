/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef QEMU_VIM_DISPLAY_H
#define QEMU_VIM_DISPLAY_H
#include <stdbool.h>
#include <stdint.h>
typedef struct QemuConsole QemuConsole;
void vim_display_init(void);
bool vim_display_set_metal_scanout(QemuConsole *con,
                                   void *mtl_texture,
                                   void (*release_cb)(void *),
                                   uint32_t x, uint32_t y,
                                   uint32_t w, uint32_t h);
#endif
