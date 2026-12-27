/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef APPLE_GFX_APP_WIRE_H
#define APPLE_GFX_APP_WIRE_H
#include <stdint.h>
#ifdef __APPLE__
#include <mach/mach.h>
#endif
/* Private same-host ABI, little-endian on both supported architectures.
 * HELLO carries one SCM_RIGHTS frame descriptor. FRAME owns that memory until
 * the matching ACK. No frame pixels travel over this socket. */
#define APPLE_GFX_APP_MAGIC 0x56494d31u
enum { APPLE_GFX_APP_HELLO = 1, APPLE_GFX_APP_FRAME = 2,
       APPLE_GFX_APP_ACK = 3, APPLE_GFX_APP_CURSOR_STATE = 4,
       APPLE_GFX_APP_CURSOR_GLYPH = 5, APPLE_GFX_APP_SET_MODE = 6,
       APPLE_GFX_APP_DISPLAY_POWER = 7, APPLE_GFX_APP_POWER_FRAME = 8,
       APPLE_GFX_APP_GUEST_POWER = 9,
       APPLE_GFX_APP_SET_REFRESH = 10,
       APPLE_GFX_APP_WINDOW_VISIBILITY = 11,
       APPLE_GFX_APP_IOSURFACE_SLOT = 12,
       APPLE_GFX_APP_VSYNC_ARM = 14,
       APPLE_GFX_APP_COMPUTE_STATE = 15,
       APPLE_GFX_APP_VSYNC_TICK = 17 };
/* GUEST_POWER: width=asleep (0/1), remaining fields zero. Producer serializes
 * it with native power events and tags frames with the resulting epoch. */
/* DISPLAY_POWER: width=asleep (0/1), sequence=nonzero uint32 power epoch,
 * other fields zero; no ACK. POWER_FRAME is FRAME with reserved=power epoch.
 * ACK still uses the frame sequence, not its power epoch. Legacy FRAME has
 * reserved=0 and is accepted only before the first power transition. */
/* SET_MODE: width/height are requested backing pixels; stride=logical_scale;
 * remaining fields zero. */
/* SET_REFRESH: width is refresh rate in millihertz (24000..240000);
 * remaining fields zero. */
/* CURSOR_STATE: width is visibility (0/1); height/stride are the guest's own
 * tracked cursor position (x/y, in current-mode guest pixels - authoritative,
 * already past guest OS pointer acceleration); reserved is zero.
 * CURSOR_GLYPH: width=0, height=0, stride=0 releases hardware cursor ownership
 * (0 payload bytes); otherwise width/height <=256, stride packs hotspot
 * x(low16)/y(high16), followed by width*height BGRA bytes. Neither cursor
 * event expects an ACK. */
/* WINDOW_VISIBILITY (App->QEMU): width=visible(0/1), height=focused(0/1),
 * stride=host_hz(0 or 24..240), reserved=input_pulse(0/1), sequence=0. */
/* IOSURFACE_SLOT (QEMU->App): width=w, height=h, stride=slot_idx(0..3),
 * reserved=generation(>=1), sequence=seq. Mach port exported once per
 * (slot_idx, generation) over VIM_SURFACE_SERVICE. width=0/height=0 signals
 * ZC deactivation back to FRAME (no ACK); otherwise AppKit sends ACK(seq). */
/* VSYNC_ARM (QEMU->App): width=armed(0/1), height=target_hz(24..240 or 0). */
/* COMPUTE_STATE (QEMU->App): width=compute_active(0/1). */
/* VSYNC_TICK (App->QEMU): sequence=timestamp_ns, width=host_hz(0 or 24..240). */
typedef struct {
    uint32_t magic, operation;
    uint64_t sequence;
    uint32_t width, height, stride, reserved;
} AppleGFXAppMessage;
_Static_assert(sizeof(AppleGFXAppMessage) == 32, "App display wire ABI");

#ifdef __APPLE__
#define VIM_SURFACE_SLOT_MESSAGE 0x56494d55u /* 'VIMU' */
typedef struct AppleGFXAppSurfaceSlotMachMessage {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t surface;
    uint64_t generation;
    uint64_t ticket;
    uint32_t slot;
    uint32_t width;
    uint32_t height;
    uint32_t version;
} AppleGFXAppSurfaceSlotMachMessage;
_Static_assert(sizeof(AppleGFXAppSurfaceSlotMachMessage) == 72,
               "Mach surface slot message ABI");
#endif
#endif
