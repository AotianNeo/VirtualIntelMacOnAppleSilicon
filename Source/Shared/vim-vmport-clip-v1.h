/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Pure C11 state machine for VMware Backdoor V1 clipboard commands (6..9):
 *   6 = GETSELLENGTH, 7 = GETNEXTPIECE, 8 = SETSELLENGTH, 9 = SETNEXTPIECE.
 *
 * Shared between QEMU hw/i386/vmport_ext and AppKit protocol/unit tests so
 * both execute identical framing and bounds checks.
 */

#ifndef VIM_VMPORT_CLIP_V1_H
#define VIM_VMPORT_CLIP_V1_H

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "vim-vmport-wire.h"

#define VIM_VMPORT_CLIP_V1_NOT_READY ((uint32_t)-1)

typedef struct VimVmportClipV1State {
    uint8_t *h2g_buf;
    uint32_t h2g_len;
    uint32_t h2g_pos;
    bool h2g_ready;

    uint8_t *g2h_buf;
    uint32_t g2h_len;
    uint32_t g2h_pos;
} VimVmportClipV1State;

static inline void vim_vmport_clip_v1_reset(VimVmportClipV1State *st)
{
    if (!st) {
        return;
    }
    free(st->h2g_buf);
    st->h2g_buf = NULL;
    st->h2g_len = 0;
    st->h2g_pos = 0;
    st->h2g_ready = false;

    free(st->g2h_buf);
    st->g2h_buf = NULL;
    st->g2h_len = 0;
    st->g2h_pos = 0;
}

static inline void vim_vmport_clip_v1_set_h2g(VimVmportClipV1State *st,
                                              const uint8_t *bytes,
                                              uint32_t len)
{
    uint32_t capped;

    if (!st) {
        return;
    }
    free(st->h2g_buf);
    st->h2g_buf = NULL;
    st->h2g_len = 0;
    st->h2g_pos = 0;
    st->h2g_ready = false;

    if (!bytes || len == 0) {
        return;
    }

    capped = (len > VIM_VMPORT_CLIP_V1_MAX_LEN) ? VIM_VMPORT_CLIP_V1_MAX_LEN : len;
    st->h2g_buf = (uint8_t *)malloc(capped);
    if (!st->h2g_buf) {
        return;
    }
    memcpy(st->h2g_buf, bytes, capped);
    st->h2g_len = capped;
    st->h2g_pos = 0;
    st->h2g_ready = true;
}

static inline uint32_t vim_vmport_clip_v1_get_sel_length(VimVmportClipV1State *st,
                                                         bool enabled)
{
    if (!st || !enabled || !st->h2g_ready || !st->h2g_buf) {
        return VIM_VMPORT_CLIP_V1_NOT_READY;
    }
    st->h2g_pos = 0;
    st->h2g_ready = false;
    return st->h2g_len;
}

static inline uint32_t vim_vmport_clip_v1_get_next_piece(VimVmportClipV1State *st,
                                                         bool enabled)
{
    uint32_t word = 0;
    uint32_t i;

    if (!st || !enabled || !st->h2g_buf || st->h2g_pos >= st->h2g_len) {
        return 0;
    }
    for (i = 0; i < 4u && st->h2g_pos < st->h2g_len; i++) {
        word |= (uint32_t)st->h2g_buf[st->h2g_pos++] << (i * 8u);
    }
    return word;
}

static inline void vim_vmport_clip_v1_set_sel_length(VimVmportClipV1State *st,
                                                     uint32_t len,
                                                     bool enabled)
{
    if (!st) {
        return;
    }
    free(st->g2h_buf);
    st->g2h_buf = NULL;
    st->g2h_len = 0;
    st->g2h_pos = 0;

    if (!enabled || len == 0 || len > VIM_VMPORT_CLIP_V1_MAX_LEN) {
        return;
    }
    st->g2h_buf = (uint8_t *)malloc(len);
    if (!st->g2h_buf) {
        return;
    }
    st->g2h_len = len;
}

static inline bool vim_vmport_clip_v1_set_next_piece(VimVmportClipV1State *st,
                                                     uint32_t word,
                                                     bool enabled,
                                                     uint8_t **out_buf,
                                                     uint32_t *out_len)
{
    uint32_t i;

    if (out_buf) {
        *out_buf = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    if (!st || !enabled || !st->g2h_buf || st->g2h_pos >= st->g2h_len) {
        return false;
    }

    for (i = 0; i < 4u && st->g2h_pos < st->g2h_len; i++) {
        st->g2h_buf[st->g2h_pos++] = (uint8_t)(word >> (i * 8u));
    }

    if (st->g2h_pos < st->g2h_len) {
        return false;
    }

    if (out_buf && out_len) {
        *out_buf = st->g2h_buf;
        *out_len = st->g2h_len;
        st->g2h_buf = NULL;
    } else {
        free(st->g2h_buf);
        st->g2h_buf = NULL;
    }
    st->g2h_len = 0;
    st->g2h_pos = 0;
    return true;
}

#endif /* VIM_VMPORT_CLIP_V1_H */
