/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Contract B: Binary framed protocol between QEMU hw/i386/vmport_ext and the
 * native macOS AppKit VMware Tools controller (VIMVMwareToolsController) over
 * AF_UNIX SOCK_STREAM (VIM_VMPORT_SOCKET).
 *
 * All integers are little-endian (same-host arm64/x86_64 ABI).
 *
 * Wire framing:
 *   [VimVmportMsgHeader (16 bytes)] [payload_len bytes]
 *
 * Concurrency & message directions:
 *   - RPCI_REQ (QEMU->App, seq>0)  <-> RPCI_REP (App->QEMU, matching seq)
 *   - TCLO_POLL (QEMU->App, seq>0) <-> TCLO_CMD (App->QEMU, matching seq)
 *     While QEMU synchronously awaits RPCI_REP or TCLO_CMD, AppKit may send
 *     unsolicited STATE_SYNC frames (seq=0); QEMU consumes STATE_SYNC frames
 *     transparently until the matching seq reply arrives.
 *   - RESET (QEMU->App), SVGA_EVENT (QEMU->App), TCLO_CLOSE (QEMU->App),
 *     CLIP_V1_G2H (QEMU->App), CLIP_V1_H2G (App->QEMU), and
 *     STATE_SYNC (App->QEMU) are one-way notifications (seq=0, no reply).
 */

#ifndef VIM_VMPORT_WIRE_H
#define VIM_VMPORT_WIRE_H

#include <stdint.h>

#define VIM_VMPORT_MAGIC            0x564d5031u /* 'VMP1' */
#define VIM_VMPORT_WIRE_VERSION     1u
#define VIM_VMPORT_MAX_PAYLOAD      (1024u * 1024u) /* 1 MiB (GuestRPC max) */
#define VIM_VMPORT_CLIP_V1_MAX_LEN  ((1u << 16) - 100u)

enum VimVmportOp {
    VIM_VMPORT_RPCI_REQ    = 1,  /* QEMU -> App: raw RPCI request bytes from guest */
    VIM_VMPORT_RPCI_REP    = 2,  /* App -> QEMU: raw RPCI reply bytes to guest */
    VIM_VMPORT_TCLO_POLL   = 3,  /* QEMU -> App: VimVmportTcloPollHeader + prev reply bytes */
    VIM_VMPORT_TCLO_CMD    = 4,  /* App -> QEMU: next TCLO command bytes (0 bytes = idle) */
    VIM_VMPORT_RESET       = 5,  /* QEMU -> App: VM reset notification (0-byte payload) */
    VIM_VMPORT_STATE_SYNC  = 6,  /* App -> QEMU: VimVmportHostState */
    VIM_VMPORT_SVGA_EVENT  = 7,  /* QEMU -> App: VimVmportSvgaEvent */
    VIM_VMPORT_TCLO_CLOSE  = 8,  /* QEMU -> App: VimVmportTcloClose */
    VIM_VMPORT_CLIP_V1_H2G = 9,  /* App -> QEMU: legacy V1 text selection bytes */
    VIM_VMPORT_CLIP_V1_G2H = 10, /* QEMU -> App: legacy V1 guest selection bytes */
};

typedef struct VimVmportMsgHeader {
    uint32_t magic;       /* VIM_VMPORT_MAGIC */
    uint32_t op;          /* enum VimVmportOp */
    uint32_t seq;         /* Nonzero ID for REQ/REP & POLL/CMD; 0 for 1-way */
    uint32_t payload_len; /* Payload byte length (<= VIM_VMPORT_MAX_PAYLOAD) */
} VimVmportMsgHeader;

#define VIM_VMPORT_TCLO_FLAG_OPEN (1u << 0) /* First poll on opened/reconnected channel */

/*
 * Payload of VIM_VMPORT_TCLO_POLL:
 *   8-byte VimVmportTcloPollHeader followed immediately by
 *   (payload_len - sizeof(VimVmportTcloPollHeader)) raw guest reply bytes.
 */
typedef struct VimVmportTcloPollHeader {
    uint32_t channel_id;  /* 1-based GuestRPC channel identifier (1..128) */
    uint32_t flags;       /* VIM_VMPORT_TCLO_FLAG_* */
} VimVmportTcloPollHeader;

/* Payload of VIM_VMPORT_TCLO_CLOSE (one-way notification when channel closes). */
typedef struct VimVmportTcloClose {
    uint32_t channel_id;  /* 1-based GuestRPC channel identifier */
    uint32_t reserved;    /* 0 */
} VimVmportTcloClose;

/* Payload of VIM_VMPORT_STATE_SYNC (App -> QEMU). */
typedef struct VimVmportHostState {
    uint32_t host_refresh_hz;    /* Host display nominal Hz (24..240, or 0) */
    uint32_t effective_vsync_hz; /* Effective VSync Hz (24..240, or 0) */
    uint32_t hz_nudge_w;         /* Active ProMotion Hz-nudge width (or 0) */
    uint32_t hz_nudge_h;         /* Active ProMotion Hz-nudge height (or 0) */
} VimVmportHostState;

enum VimVmportSvgaEventKind {
    VIM_VMPORT_SVGA_EVENT_REQUEST_RES  = 1, /* Request guest resize to width x height */
    VIM_VMPORT_SVGA_EVENT_HZ_SYNC      = 2, /* Trigger ProMotion Hz nudge+restore at width x height */
    VIM_VMPORT_SVGA_EVENT_MODE_CHANGED = 3, /* Guest SVGA display mode changed to width x height */
};

/* Payload of VIM_VMPORT_SVGA_EVENT (QEMU -> App). */
typedef struct VimVmportSvgaEvent {
    uint32_t kind;        /* enum VimVmportSvgaEventKind */
    uint32_t width;       /* Width in pixels */
    uint32_t height;      /* Height in pixels */
    uint32_t refresh_hz;  /* Refresh rate in Hz (or 0) */
} VimVmportSvgaEvent;

#ifdef __cplusplus
static_assert(sizeof(VimVmportMsgHeader) == 16, "VimVmportMsgHeader size");
static_assert(sizeof(VimVmportTcloPollHeader) == 8, "VimVmportTcloPollHeader size");
static_assert(sizeof(VimVmportTcloClose) == 8, "VimVmportTcloClose size");
static_assert(sizeof(VimVmportHostState) == 16, "VimVmportHostState size");
static_assert(sizeof(VimVmportSvgaEvent) == 16, "VimVmportSvgaEvent size");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(VimVmportMsgHeader) == 16, "VimVmportMsgHeader size");
_Static_assert(sizeof(VimVmportTcloPollHeader) == 8, "VimVmportTcloPollHeader size");
_Static_assert(sizeof(VimVmportTcloClose) == 8, "VimVmportTcloClose size");
_Static_assert(sizeof(VimVmportHostState) == 16, "VimVmportHostState size");
_Static_assert(sizeof(VimVmportSvgaEvent) == 16, "VimVmportSvgaEvent size");
#endif

#endif /* VIM_VMPORT_WIRE_H */
