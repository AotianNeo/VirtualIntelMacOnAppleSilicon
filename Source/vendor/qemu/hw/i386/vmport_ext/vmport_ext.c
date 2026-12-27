/*
 * QEMU VMPort External Transport Device (AppKit VMware Tools Bridge)
 *
 * Minimal headless x86 backdoor port (0x5658 / 0x5659) and GuestRPC
 * (RPCI/TCLO) socket transport. All VMware Tools host business logic
 * (HGFS Shared Folders, CopyPaste V4, GuestInfo, Auto-Fit TCLO, Hz sync)
 * runs out-of-process in the macOS AppKit host over VIM_VMPORT_SOCKET.
 *
 * Copyright (C) 2007 Herve Poussineau
 * Copyright (c) 2026 VirtualIntelMac contributors
 *
 * SPDX-License-Identifier: MIT
 */

#include "qemu/osdep.h"
#include "hw/isa/isa.h"
#include "hw/i386/vmport.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/boards.h"
#include "system/system.h"
#include "system/hw_accel.h"
#include "system/qtest.h"
#include "accel/tcg/probe.h"
#include "accel/tcg/cpu-mmu-index.h"
#include "exec/cputlb.h"
#include "exec/target_page.h"
#include "target/i386/cpu.h"
#include "target/i386/host_freq.h"
#include "ui/input.h"
#include "ui/vim-host-bridge.h"
#include "qemu/bswap.h"
#include "qemu/cutils.h"
#include "qemu/log.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "qom/object.h"
#include "trace/trace-hw_i386.h"
#include "../../../../Shared/vim-vmport-wire.h"
#include "../../../../Shared/vim-vmport-clip-v1.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#define VMPORT_MAGIC                    0x564D5868u
#define VMPORT_IOPORT                   0x5658u
#define VMPORT_HB_IOPORT                0x5659u

#define VMPORT_EXT_CMD_GETMHZ           1
#define VMPORT_EXT_CMD_GETSELLENGTH     6
#define VMPORT_EXT_CMD_GETNEXTPIECE     7
#define VMPORT_EXT_CMD_SETSELLENGTH     8
#define VMPORT_EXT_CMD_SETNEXTPIECE     9
#define VMPORT_EXT_CMD_GETGUIOPTIONS    13
#define VMPORT_EXT_CMD_SETGUIOPTIONS    14
#define VMPORT_EXT_CMD_GETSCREENSIZE    15
#define VMPORT_EXT_CMD_GETHWVERSION     17
#define VMPORT_EXT_CMD_GETTIME          23
#define VMPORT_EXT_CMD_STOPCATCHUP      24
#define VMPORT_EXT_CMD_MESSAGE          30
#define VMPORT_EXT_CMD_ISMOUSEABSOLUTE  36
#define VMPORT_EXT_CMD_GETTIMEFULL      46
#define VMPORT_EXT_CMD_GETTIMEFULL_LAG  55
#define VMPORT_EXT_CMD_GET_SVGA_CAPS    75
#define VMPORT_EXT_COMMAND_COUNT        (VMPORT_EXT_CMD_GET_SVGA_CAPS + 1)

/* GuestRPC protocol constants (open-vm-tools guest_rpc / backdoor_def.h). */
#define VMPORT_GUESTRPC_PROTOCOL_RPCI   0x49435052u /* "RPCI" */
#define VMPORT_GUESTRPC_PROTOCOL_TCLO   0x4F4C4354u /* "TCLO" */
#define VMPORT_GUESTRPC_COOKIE_FLAG     0x80000000u
#define VMPORT_GUESTRPC_MAX_CHANNELS    128u
#define VMPORT_GUESTRPC_TIMEOUT_US      (80 * G_USEC_PER_SEC)

#define VMPORT_GUESTRPC_SUCCESS         0x0001u
#define VMPORT_GUESTRPC_DORECV          0x0002u
#define VMPORT_GUESTRPC_CLOSED          0x0004u
#define VMPORT_GUESTRPC_HB              0x0080u

/* GUI options bitmask (open-vm-tools tclodefs.h). */
#define VMWARE_GUI_AUTO_GRAB            0x001u
#define VMWARE_GUI_AUTO_UNGRAB          0x002u
#define VMWARE_GUI_EXCHANGE_SELECTIONS  0x010u
#define VMWARE_GUI_SYNC_TIME            0x400u
#define VMWARE_GUI_DEFAULT_OPTIONS      (VMWARE_GUI_AUTO_GRAB | \
                                         VMWARE_GUI_AUTO_UNGRAB | \
                                         VMWARE_GUI_EXCHANGE_SELECTIONS | \
                                         VMWARE_GUI_SYNC_TIME)

#define VMPORT_V1_SEL_NOT_READY         ((uint32_t)-1)

#define VMPORT_EXT_RPC_TIMEOUT_MS       5000
#define VMPORT_EXT_RECONNECT_BACKOFF_US 500000LL
#define VMPORT_EXT_RX_INIT_CAP          65536u

typedef enum VMPortGuestRPCType {
    VMPORT_GUESTRPC_OPEN,
    VMPORT_GUESTRPC_SENDSIZE,
    VMPORT_GUESTRPC_SENDPAYLOAD,
    VMPORT_GUESTRPC_RECVSIZE,
    VMPORT_GUESTRPC_RECVPAYLOAD,
    VMPORT_GUESTRPC_RECVSTATUS,
    VMPORT_GUESTRPC_CLOSE,
} VMPortGuestRPCType;

/* Compatibility flags for migration */
#define VMPORT_COMPAT_READ_SET_EAX_BIT              0
#define VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD_BIT    1
#define VMPORT_COMPAT_REPORT_VMX_TYPE_BIT           2
#define VMPORT_COMPAT_CMDS_V2_BIT                   3
#define VMPORT_COMPAT_READ_SET_EAX \
    (1u << VMPORT_COMPAT_READ_SET_EAX_BIT)
#define VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD \
    (1u << VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD_BIT)
#define VMPORT_COMPAT_REPORT_VMX_TYPE \
    (1u << VMPORT_COMPAT_REPORT_VMX_TYPE_BIT)
#define VMPORT_COMPAT_CMDS_V2 \
    (1u << VMPORT_COMPAT_CMDS_V2_BIT)

#define VCPU_INFO_LEGACY_X2APIC_BIT     3

typedef struct VMPortGuestRPCChannel {
    bool open;
    bool uses_cookie;
    bool tclo;
    bool tclo_open_notified;
    bool tclo_polled;
    uint16_t id;
    uint32_t cookie;
    int64_t last_activity;
    uint32_t request_size;
    uint32_t request_pos;
    uint32_t reply_size;
    uint32_t reply_pos;
    uint8_t *request;
    uint8_t *reply;
} VMPortGuestRPCChannel;

OBJECT_DECLARE_SIMPLE_TYPE(VMPortState, VMPORT)

struct VMPortState {
    ISADevice parent_obj;

    MemoryRegion io;
    MemoryRegion io_hb;
    VMPortReadFunc *func[VMPORT_EXT_COMMAND_COUNT];
    void *opaque[VMPORT_EXT_COMMAND_COUNT];

    uint32_t vmware_vmx_version;
    uint8_t vmware_vmx_type;
    uint32_t compat_flags;
    uint32_t gui_options;

    VMPortGuestRPCChannel guestrpc[VMPORT_GUESTRPC_MAX_CHANNELS];
    uint32_t next_cookie;

    /* External AppKit socket transport (VIM_VMPORT_SOCKET) */
    char *sock_path;
    int sock_fd;
    int64_t next_reconnect_us;
    uint32_t next_seq;
    uint32_t last_host_hz;
    uint32_t last_eff_hz;
    VimVmportClipV1State clip_v1;
    uint8_t *rx_buf;
    size_t rx_cap;
    size_t rx_len;
    bool debug_log;
    bool tx_in_poll;
    bool tx_disconnect_pending;
    uint64_t sock_gen;
};

static VMPortState *port_state;

static void vmport_ext_disconnect(VMPortState *s)
{
    uint32_t i;

    if (s->tx_in_poll) {
        s->tx_disconnect_pending = true;
        return;
    }
    if (s->sock_fd >= 0) {
        qemu_set_fd_handler(s->sock_fd, NULL, NULL, NULL);
        close(s->sock_fd);
        s->sock_fd = -1;
        s->sock_gen++;
    }
    s->tx_disconnect_pending = false;
    s->rx_len = 0;
    s->next_reconnect_us = g_get_monotonic_time() + VMPORT_EXT_RECONNECT_BACKOFF_US;
    qemu_vmport_set_host_state(s->last_host_hz, s->last_eff_hz, 0, 0);

    /* Ensure any future reconnection re-runs TCLO OPEN/reset handshake. */
    for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
        s->guestrpc[i].tclo_open_notified = false;
    }
}

static void vmport_ext_apply_host_state(VMPortState *s,
                                        const VimVmportHostState *st)
{
    s->last_host_hz = st->host_refresh_hz;
    s->last_eff_hz = st->effective_vsync_hz;
    qemu_vmport_set_host_state(st->host_refresh_hz, st->effective_vsync_hz,
                               st->hz_nudge_w, st->hz_nudge_h);
    if (st->host_refresh_hz >= 24 && st->host_refresh_hz <= 240 &&
        qemu_host_vsync_get_source_hz() == 0) {
        qemu_host_vsync_set_source_hz(st->host_refresh_hz);
    }
    if (s->debug_log) {
        fprintf(stderr, "vmport_ext: state_sync host=%u eff=%u nudge=%ux%u\n",
                st->host_refresh_hz, st->effective_vsync_hz,
                st->hz_nudge_w, st->hz_nudge_h);
    }
}

static void vmport_ext_handle_async_frame(VMPortState *s,
                                          const VimVmportMsgHeader *hdr,
                                          const uint8_t *payload)
{
    if (hdr->op == VIM_VMPORT_STATE_SYNC &&
        hdr->payload_len == sizeof(VimVmportHostState) && payload != NULL) {
        VimVmportHostState st;
        memcpy(&st, payload, sizeof(st));
        vmport_ext_apply_host_state(s, &st);
    } else if (hdr->op == VIM_VMPORT_CLIP_V1_H2G) {
        vim_vmport_clip_v1_set_h2g(&s->clip_v1, payload, hdr->payload_len);
    }
}

/*
 * Pop one complete frame from s->rx_buf.
 * Returns 1 if a frame was popped, 0 if incomplete, -1 on protocol error.
 */
static int vmport_ext_try_pop_frame(VMPortState *s,
                                    VimVmportMsgHeader *out_hdr,
                                    uint8_t **out_payload)
{
    VimVmportMsgHeader hdr;
    size_t total_len;
    uint8_t *payload = NULL;

    if (s->rx_len < sizeof(hdr)) {
        return 0;
    }
    memcpy(&hdr, s->rx_buf, sizeof(hdr));
    if (hdr.magic != VIM_VMPORT_MAGIC ||
        hdr.payload_len > VIM_VMPORT_MAX_PAYLOAD) {
        if (s->debug_log) {
            fprintf(stderr,
                    "vmport_ext: invalid frame hdr magic=0x%x op=%u len=%u\n",
                    hdr.magic, hdr.op, hdr.payload_len);
        }
        vmport_ext_disconnect(s);
        return -1;
    }

    total_len = sizeof(hdr) + (size_t)hdr.payload_len;
    if (s->rx_len < total_len) {
        return 0;
    }

    if (hdr.payload_len > 0 && out_payload != NULL) {
        payload = g_malloc(hdr.payload_len);
        memcpy(payload, s->rx_buf + sizeof(hdr), hdr.payload_len);
    }
    if (s->rx_len > total_len) {
        memmove(s->rx_buf, s->rx_buf + total_len, s->rx_len - total_len);
    }
    s->rx_len -= total_len;

    *out_hdr = hdr;
    if (out_payload != NULL) {
        *out_payload = payload;
    }
    return 1;
}

/*
 * Non-blocking fill into s->rx_buf.
 * Returns 1 if bytes were read, 0 on EAGAIN, -1 on EOF/error (disconnected).
 */
static int vmport_ext_fill_rx(VMPortState *s)
{
    size_t max_buf = sizeof(VimVmportMsgHeader) + VIM_VMPORT_MAX_PAYLOAD;
    ssize_t n;

    if (s->sock_fd < 0) {
        return -1;
    }
    if (!s->rx_buf) {
        s->rx_cap = VMPORT_EXT_RX_INIT_CAP;
        s->rx_buf = g_malloc(s->rx_cap);
    } else if (s->rx_cap - s->rx_len < 4096 && s->rx_cap < max_buf) {
        size_t new_cap = MIN(max_buf, MAX(s->rx_cap * 2, s->rx_len + 65536));
        s->rx_buf = g_realloc(s->rx_buf, new_cap);
        s->rx_cap = new_cap;
    }
    if (s->rx_len >= s->rx_cap) {
        vmport_ext_disconnect(s);
        return -1;
    }

    do {
        n = read(s->sock_fd, s->rx_buf + s->rx_len, s->rx_cap - s->rx_len);
    } while (n < 0 && errno == EINTR);

    if (n > 0) {
        s->rx_len += (size_t)n;
        return 1;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return 0;
    }
    vmport_ext_disconnect(s);
    return -1;
}

static void vmport_ext_drain_async(VMPortState *s)
{
    for (;;) {
        VimVmportMsgHeader hdr;
        uint8_t *payload = NULL;
        int rc = vmport_ext_try_pop_frame(s, &hdr, &payload);

        if (rc == 1) {
            vmport_ext_handle_async_frame(s, &hdr, payload);
            g_free(payload);
            continue;
        }
        if (rc < 0) {
            return;
        }
        if (vmport_ext_fill_rx(s) <= 0) {
            return;
        }
    }
}

static void vmport_ext_sock_read_cb(void *opaque)
{
    VMPortState *s = opaque;
    if (s->tx_in_poll) {
        return;
    }
    vmport_ext_drain_async(s);
}

static bool vmport_ext_connect(VMPortState *s, bool force_now)
{
    struct sockaddr_un addr;
    int fd;
    uid_t uid;
    gid_t gid;
    int one = 1;
    int flags;
    int64_t now;

    if (s->tx_in_poll) {
        return false;
    }
    if (s->sock_fd >= 0) {
        return true;
    }
    if (!s->sock_path || s->sock_path[0] == '\0') {
        return false;
    }

    now = g_get_monotonic_time();
    if (!force_now && now < s->next_reconnect_us) {
        return false;
    }

    if (strlen(s->sock_path) >= sizeof(addr.sun_path)) {
        s->next_reconnect_us = now + VMPORT_EXT_RECONNECT_BACKOFF_US;
        return false;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    pstrcpy(addr.sun_path, sizeof(addr.sun_path), s->sock_path);

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        s->next_reconnect_us = now + VMPORT_EXT_RECONNECT_BACKOFF_US;
        return false;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        getpeereid(fd, &uid, &gid) != 0 || uid != getuid()) {
        close(fd);
        s->next_reconnect_us = now + VMPORT_EXT_RECONNECT_BACKOFF_US;
        return false;
    }

    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    s->sock_fd = fd;
    s->sock_gen++;
    s->rx_len = 0;
    qemu_set_fd_handler(s->sock_fd, vmport_ext_sock_read_cb, NULL, s);
    return true;
}

static bool vmport_ext_write_all(VMPortState *s, const uint8_t *buf, size_t len,
                                 int64_t deadline_us)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(s->sock_fd, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int64_t rem_us = deadline_us - g_get_monotonic_time();
            struct pollfd pfd = { .fd = s->sock_fd, .events = POLLOUT };
            int wait_ms;
            int prc;

            if (rem_us <= 0) {
                vmport_ext_disconnect(s);
                return false;
            }
            wait_ms = (int)MAX(1LL, (rem_us + 999LL) / 1000LL);
            {
                int fd = s->sock_fd;
                uint64_t gen = s->sock_gen;
                /* Release QEMU's global BQL during blocking poll() so other vCPUs and display
                 * threads never stall on host bridge RPC latency; suppress fd handler while polling. */
                s->tx_in_poll = true;
                s->tx_disconnect_pending = false;
                qemu_set_fd_handler(fd, NULL, NULL, NULL);
                bql_unlock();
                prc = poll(&pfd, 1, wait_ms);
                bql_lock();
                s->tx_in_poll = false;
                if (s->tx_disconnect_pending || s->sock_fd != fd || s->sock_gen != gen) {
                    s->tx_disconnect_pending = false;
                    vmport_ext_disconnect(s);
                    return false;
                }
                qemu_set_fd_handler(fd, vmport_ext_sock_read_cb, NULL, s);
            }
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            if (prc <= 0) {
                vmport_ext_disconnect(s);
                return false;
            }
            continue;
        }
        vmport_ext_disconnect(s);
        return false;
    }
    return true;
}

static bool vmport_ext_send_frame(VMPortState *s, uint32_t op, uint32_t seq,
                                  const void *p1, size_t l1,
                                  const void *p2, size_t l2)
{
    size_t total = l1 + l2;
    VimVmportMsgHeader hdr;
    int64_t deadline_us;

    if (s->sock_fd < 0 || total > VIM_VMPORT_MAX_PAYLOAD) {
        return false;
    }

    hdr.magic = VIM_VMPORT_MAGIC;
    hdr.op = op;
    hdr.seq = seq;
    hdr.payload_len = (uint32_t)total;
    deadline_us = g_get_monotonic_time() +
                  (int64_t)VMPORT_EXT_RPC_TIMEOUT_MS * 1000LL;

    if (sizeof(hdr) + total <= 4096) {
        uint8_t stack_buf[4096];
        memcpy(stack_buf, &hdr, sizeof(hdr));
        if (l1 > 0 && p1 != NULL) {
            memcpy(stack_buf + sizeof(hdr), p1, l1);
        }
        if (l2 > 0 && p2 != NULL) {
            memcpy(stack_buf + sizeof(hdr) + l1, p2, l2);
        }
        return vmport_ext_write_all(s, stack_buf, sizeof(hdr) + total,
                                    deadline_us);
    }

    if (!vmport_ext_write_all(s, (const uint8_t *)&hdr, sizeof(hdr),
                              deadline_us)) {
        return false;
    }
    if (l1 > 0 && p1 != NULL &&
        !vmport_ext_write_all(s, p1, l1, deadline_us)) {
        return false;
    }
    if (l2 > 0 && p2 != NULL &&
        !vmport_ext_write_all(s, p2, l2, deadline_us)) {
        return false;
    }
    return true;
}

static bool vmport_ext_transact(VMPortState *s, uint32_t req_op,
                                uint32_t expected_rep_op,
                                const void *p1, size_t l1,
                                const void *p2, size_t l2,
                                uint8_t **out_rep, uint32_t *out_rep_len)
{
    uint32_t seq;
    int64_t deadline_us;

    *out_rep = NULL;
    *out_rep_len = 0;

    deadline_us = g_get_monotonic_time() +
                  (int64_t)VMPORT_EXT_RPC_TIMEOUT_MS * 1000LL;
    /* Serialize concurrent transactions without holding the global BQL while waiting. */
    while (s->tx_in_poll) {
        if (g_get_monotonic_time() >= deadline_us) {
            return false;
        }
        bql_unlock();
        g_usleep(1000);
        bql_lock();
    }
    if (!vmport_ext_connect(s, false)) {
        return false;
    }

    /* Consume any already-queued async frames before writing our request. */
    vmport_ext_drain_async(s);
    if (s->sock_fd < 0) {
        return false;
    }

    seq = ++s->next_seq;
    if (seq == 0) {
        seq = ++s->next_seq;
    }

    if (!vmport_ext_send_frame(s, req_op, seq, p1, l1, p2, l2)) {
        return false;
    }
    for (;;) {
        VimVmportMsgHeader hdr;
        uint8_t *payload = NULL;
        int rc = vmport_ext_try_pop_frame(s, &hdr, &payload);

        if (rc < 0) {
            return false;
        }
        if (rc == 1) {
            if (hdr.op == expected_rep_op && hdr.seq == seq) {
                *out_rep = payload;
                *out_rep_len = hdr.payload_len;
                /* Drain any trailing async STATE_SYNC already buffered. */
                vmport_ext_drain_async(s);
                return true;
            }
            if (hdr.op == VIM_VMPORT_STATE_SYNC ||
                hdr.op == VIM_VMPORT_CLIP_V1_H2G) {
                vmport_ext_handle_async_frame(s, &hdr, payload);
                g_free(payload);
                continue;
            }
            g_free(payload);
            vmport_ext_disconnect(s);
            return false;
        }

        rc = vmport_ext_fill_rx(s);
        if (rc < 0) {
            return false;
        }
        if (rc == 0) {
            int64_t rem_us = deadline_us - g_get_monotonic_time();
            struct pollfd pfd = { .fd = s->sock_fd, .events = POLLIN };
            int wait_ms;
            int prc;

            if (rem_us <= 0) {
                vmport_ext_disconnect(s);
                return false;
            }
            wait_ms = (int)MAX(1LL, (rem_us + 999LL) / 1000LL);
            {
                int fd = s->sock_fd;
                uint64_t gen = s->sock_gen;
                /* Release QEMU's global BQL during blocking poll() so other vCPUs and display
                 * threads never stall on host bridge RPC latency; suppress fd handler while polling. */
                s->tx_in_poll = true;
                s->tx_disconnect_pending = false;
                qemu_set_fd_handler(fd, NULL, NULL, NULL);
                bql_unlock();
                prc = poll(&pfd, 1, wait_ms);
                bql_lock();
                s->tx_in_poll = false;
                if (s->tx_disconnect_pending || s->sock_fd != fd || s->sock_gen != gen) {
                    s->tx_disconnect_pending = false;
                    vmport_ext_disconnect(s);
                    return false;
                }
                qemu_set_fd_handler(fd, vmport_ext_sock_read_cb, NULL, s);
            }
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            if (prc <= 0) {
                vmport_ext_disconnect(s);
                return false;
            }
        }
    }
}

/* =========================================================================
 * Host Bridge Integration (SVGA <-> VMPort <-> AppKit)
 * ========================================================================= */

static void vmport_ext_svga_cap_cb(void *opaque, bool active)
{
    (void)opaque;
    x86_vmvga_vmware_cpuid = active;
}

static void vmport_ext_svga_event_cb(void *opaque,
                                     QemuVmportSvgaEventKind kind,
                                     uint32_t width, uint32_t height,
                                     uint32_t refresh_hz)
{
    VMPortState *s = opaque;
    VimVmportSvgaEvent ev = {
        .kind = (uint32_t)kind,
        .width = width,
        .height = height,
        .refresh_hz = refresh_hz,
    };

    _Static_assert((uint32_t)QEMU_VMPORT_SVGA_EVENT_REQUEST_RES ==
                   VIM_VMPORT_SVGA_EVENT_REQUEST_RES,
                   "SVGA event REQUEST_RES mismatch");
    _Static_assert((uint32_t)QEMU_VMPORT_SVGA_EVENT_HZ_SYNC ==
                   VIM_VMPORT_SVGA_EVENT_HZ_SYNC,
                   "SVGA event HZ_SYNC mismatch");
    _Static_assert((uint32_t)QEMU_VMPORT_SVGA_EVENT_MODE_CHANGED ==
                   VIM_VMPORT_SVGA_EVENT_MODE_CHANGED,
                   "SVGA event MODE_CHANGED mismatch");

    if (s && vmport_ext_connect(s, false)) {
        (void)vmport_ext_send_frame(s, VIM_VMPORT_SVGA_EVENT, 0,
                                    &ev, sizeof(ev), NULL, 0);
    }
}

/* =========================================================================
 * GuestRPC Channel Framing (RPCI / TCLO over 0x5658 & 0x5659)
 * ========================================================================= */

static void vmport_guestrpc_set_reply_bytes(VMPortGuestRPCChannel *channel,
                                            uint8_t *reply, uint32_t size)
{
    g_free(channel->reply);
    channel->reply = reply;
    channel->reply_size = size;
    channel->reply_pos = 0;
}

static void vmport_guestrpc_reset_channel(VMPortState *s,
                                          VMPortGuestRPCChannel *channel,
                                          bool notify_close)
{
    uint16_t id = channel->id;

    if (notify_close && s && channel->open && channel->tclo &&
        channel->tclo_open_notified && vmport_ext_connect(s, false)) {
        VimVmportTcloClose msg = { .channel_id = id, .reserved = 0 };
        (void)vmport_ext_send_frame(s, VIM_VMPORT_TCLO_CLOSE, 0,
                                    &msg, sizeof(msg), NULL, 0);
    }

    g_free(channel->request);
    g_free(channel->reply);
    memset(channel, 0, sizeof(*channel));
    channel->id = id;
}

static void vmport_guestrpc_reset_all(VMPortState *s)
{
    uint32_t i;

    for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
        s->guestrpc[i].id = (uint16_t)(i + 1);
        vmport_guestrpc_reset_channel(s, &s->guestrpc[i], false);
    }
    s->next_cookie = 1;
    vim_vmport_clip_v1_reset(&s->clip_v1);
}

static uint32_t vmport_guestrpc_next_cookie(VMPortState *s)
{
    uint32_t cookie = s->next_cookie;
    if (!cookie) {
        cookie = 1;
    }
    s->next_cookie = cookie + 1;
    if (!s->next_cookie) {
        s->next_cookie = 1;
    }
    return cookie;
}

static void vmport_guestrpc_sweep_channels(VMPortState *s, int64_t now)
{
    uint32_t i;

    for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
        VMPortGuestRPCChannel *ch = &s->guestrpc[i];
        if (ch->open && now - ch->last_activity >= VMPORT_GUESTRPC_TIMEOUT_US) {
            vmport_guestrpc_reset_channel(s, ch, true);
        }
    }
}

static VMPortGuestRPCChannel *vmport_guestrpc_channel(VMPortState *s,
                                                       uint16_t id,
                                                       uint32_t cookie,
                                                       int64_t now)
{
    VMPortGuestRPCChannel *ch;

    if (id == 0 || id > VMPORT_GUESTRPC_MAX_CHANNELS) {
        return NULL;
    }
    ch = &s->guestrpc[id - 1];
    if (!ch->open || (ch->uses_cookie && ch->cookie != cookie)) {
        return NULL;
    }
    ch->last_activity = now;
    return ch;
}

static void vmport_ext_finish_request(VMPortState *s,
                                      VMPortGuestRPCChannel *ch)
{
    uint8_t *rep = NULL;
    uint32_t rep_len = 0;

    if (ch->tclo) {
        VimVmportTcloPollHeader poll_hdr = {
            .channel_id = ch->id,
            .flags = ch->tclo_open_notified ? 0u : VIM_VMPORT_TCLO_FLAG_OPEN,
        };
        bool ok = vmport_ext_transact(s, VIM_VMPORT_TCLO_POLL,
                                      VIM_VMPORT_TCLO_CMD,
                                      &poll_hdr, sizeof(poll_hdr),
                                      ch->request, ch->request_size,
                                      &rep, &rep_len);
        ch->tclo_polled = true;
        if (ok) {
            ch->tclo_open_notified = true;
            if (rep_len > 0) {
                vmport_guestrpc_set_reply_bytes(ch, rep, rep_len);
            } else {
                g_free(rep);
                vmport_guestrpc_set_reply_bytes(ch, NULL, 0);
            }
        } else {
            g_free(rep);
            vmport_guestrpc_set_reply_bytes(ch, NULL, 0);
        }
        return;
    }

    if (vmport_ext_transact(s, VIM_VMPORT_RPCI_REQ, VIM_VMPORT_RPCI_REP,
                            ch->request, ch->request_size, NULL, 0,
                            &rep, &rep_len) && rep != NULL && rep_len > 0) {
        vmport_guestrpc_set_reply_bytes(ch, rep, rep_len);
    } else {
        static const char fallback[] = "0 Unknown command";
        g_free(rep);
        vmport_guestrpc_set_reply_bytes(ch, (uint8_t *)g_strdup(fallback),
                                        sizeof(fallback) - 1);
    }
}

static uint32_t vmport_guestrpc_status(X86CPU *cpu, uint16_t status)
{
    CPUX86State *env = &cpu->env;

    env->regs[R_ECX] = (uint32_t)((env->regs[R_ECX] & 0xffffu) |
                                  ((uint32_t)status << 16));
    return env->regs[R_EAX];
}

static uint32_t vmport_cmd_message(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);
    CPUX86State *env = &cpu->env;
    uint16_t type = (env->regs[R_ECX] >> 16) & 0xffffu;
    uint16_t id = (env->regs[R_EDX] >> 16) & 0xffffu;
    uint32_t cookie = (uint32_t)(env->regs[R_EDI] & 0xffffu) |
                      ((uint32_t)(env->regs[R_ESI] & 0xffffu) << 16);
    int64_t now = g_get_monotonic_time();
    VMPortGuestRPCChannel *ch;
    uint32_t value, remaining, count, i;

    vmport_guestrpc_sweep_channels(s, now);

    switch (type) {
    case VMPORT_GUESTRPC_OPEN:
        value = env->regs[R_EBX];
        if ((value & ~VMPORT_GUESTRPC_COOKIE_FLAG) != VMPORT_GUESTRPC_PROTOCOL_RPCI &&
            (value & ~VMPORT_GUESTRPC_COOKIE_FLAG) != VMPORT_GUESTRPC_PROTOCOL_TCLO) {
            return vmport_guestrpc_status(cpu, 0);
        }
        for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
            if (!s->guestrpc[i].open) {
                ch = &s->guestrpc[i];
                vmport_guestrpc_reset_channel(s, ch, false);
                ch->open = true;
                ch->tclo = (value & ~VMPORT_GUESTRPC_COOKIE_FLAG) ==
                           VMPORT_GUESTRPC_PROTOCOL_TCLO;
                ch->uses_cookie = !!(value & VMPORT_GUESTRPC_COOKIE_FLAG);
                ch->last_activity = now;
                if (ch->uses_cookie) {
                    ch->cookie = vmport_guestrpc_next_cookie(s);
                }
                env->regs[R_EDX] = (uint32_t)((env->regs[R_EDX] & 0xffffu) |
                                              ((i + 1) << 16));
                env->regs[R_EDI] = ch->cookie & 0xffffu;
                env->regs[R_ESI] = (ch->cookie >> 16) & 0xffffu;
                return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);
            }
        }
        return vmport_guestrpc_status(cpu, 0);

    case VMPORT_GUESTRPC_SENDSIZE:
        ch = vmport_guestrpc_channel(s, id, cookie, now);
        if (!ch) {
            return vmport_guestrpc_status(cpu, 0);
        }
        value = env->regs[R_EBX];
        if (value > VIM_VMPORT_MAX_PAYLOAD) {
            return vmport_guestrpc_status(cpu, 0);
        }
        g_clear_pointer(&ch->request, g_free);
        g_clear_pointer(&ch->reply, g_free);
        ch->request_size = value;
        ch->request_pos = 0;
        ch->reply_size = 0;
        ch->reply_pos = 0;
        ch->tclo_polled = false;
        if (value > 0) {
            ch->request = g_try_malloc(value);
            if (!ch->request) {
                ch->request_size = 0;
                return vmport_guestrpc_status(cpu, 0);
            }
        } else {
            vmport_ext_finish_request(s, ch);
        }
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS |
                                      VMPORT_GUESTRPC_HB);

    case VMPORT_GUESTRPC_SENDPAYLOAD:
        ch = vmport_guestrpc_channel(s, id, cookie, now);
        if (!ch || !ch->request || ch->request_pos >= ch->request_size) {
            return vmport_guestrpc_status(cpu, 0);
        }
        value = env->regs[R_EBX];
        remaining = ch->request_size - ch->request_pos;
        count = MIN(remaining, 4u);
        for (i = 0; i < count; i++) {
            ch->request[ch->request_pos++] = (uint8_t)(value >> (i * 8));
        }
        if (ch->request_pos == ch->request_size) {
            vmport_ext_finish_request(s, ch);
        }
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);

    case VMPORT_GUESTRPC_RECVSIZE:
        ch = vmport_guestrpc_channel(s, id, cookie, now);
        if (!ch) {
            return vmport_guestrpc_status(cpu, 0);
        }
        if (ch->tclo && !ch->reply && !ch->tclo_polled) {
            vmport_ext_finish_request(s, ch);
        }
        ch->tclo_polled = false;
        if (!ch->reply) {
            return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);
        }
        ch->reply_pos = 0;
        env->regs[R_EBX] = ch->reply_size;
        env->regs[R_EDX] = (uint32_t)((env->regs[R_EDX] & 0xffffu) |
                                      (VMPORT_GUESTRPC_SENDSIZE << 16));
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS |
                                      VMPORT_GUESTRPC_DORECV |
                                      VMPORT_GUESTRPC_HB);

    case VMPORT_GUESTRPC_RECVPAYLOAD:
        ch = vmport_guestrpc_channel(s, id, cookie, now);
        if (!ch || !ch->reply || ch->reply_pos >= ch->reply_size) {
            return vmport_guestrpc_status(cpu, 0);
        }
        remaining = ch->reply_size - ch->reply_pos;
        count = MIN(remaining, 4u);
        value = 0;
        for (i = 0; i < count; i++) {
            value |= (uint32_t)ch->reply[ch->reply_pos++] << (i * 8);
        }
        env->regs[R_EBX] = value;
        env->regs[R_EDX] = (uint32_t)((env->regs[R_EDX] & 0xffffu) |
                                      (VMPORT_GUESTRPC_SENDPAYLOAD << 16));
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);

    case VMPORT_GUESTRPC_RECVSTATUS:
        ch = vmport_guestrpc_channel(s, id, cookie, now);
        if (!ch) {
            return vmport_guestrpc_status(cpu, 0);
        }
        vmport_guestrpc_set_reply_bytes(ch, NULL, 0);
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);

    case VMPORT_GUESTRPC_CLOSE:
        ch = vmport_guestrpc_channel(s, id, cookie, now);
        if (!ch) {
            return vmport_guestrpc_status(cpu, 0);
        }
        vmport_guestrpc_reset_channel(s, ch, true);
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS |
                                      VMPORT_GUESTRPC_CLOSED);

    default:
        return vmport_guestrpc_status(cpu, 0);
    }
}

/* =========================================================================
 * Low-Level VMware Backdoor Commands & Port 0x5658 / 0x5659 Handlers
 * ========================================================================= */

static uint32_t vmport_cmd_get_mhz(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t khz = cpu->env.tsc_khz
        ? (uint32_t)cpu->env.tsc_khz
        : x86_host_freq_tsc_khz(cpu->env.user_tsc_khz);
    return khz / 1000u;
}

static bool vmport_v1_cp_enabled(const VMPortState *s)
{
    return s != NULL &&
           g_strcmp0(getenv("VMPORT_COPYPASTE"), "0") != 0 &&
           (s->gui_options & VMWARE_GUI_EXCHANGE_SELECTIONS) != 0;
}

static uint32_t vmport_cmd_get_sel_length(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;

    (void)addr;
    if (!s) {
        return VMPORT_V1_SEL_NOT_READY;
    }
    if (vmport_ext_connect(s, false)) {
        vmport_ext_drain_async(s);
    }
    return vim_vmport_clip_v1_get_sel_length(&s->clip_v1,
                                             vmport_v1_cp_enabled(s));
}

static uint32_t vmport_cmd_get_next_piece(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;

    (void)addr;
    return vim_vmport_clip_v1_get_next_piece(&s->clip_v1,
                                             vmport_v1_cp_enabled(s));
}

static uint32_t vmport_cmd_set_sel_length(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t len = (uint32_t)cpu->env.regs[R_EBX];

    (void)addr;
    vim_vmport_clip_v1_set_sel_length(&s->clip_v1, len,
                                      vmport_v1_cp_enabled(s));
    return 0;
}

static uint32_t vmport_cmd_set_next_piece(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t word = (uint32_t)cpu->env.regs[R_EBX];
    uint8_t *done_buf = NULL;
    uint32_t done_len = 0;

    (void)addr;
    if (vim_vmport_clip_v1_set_next_piece(&s->clip_v1, word,
                                          vmport_v1_cp_enabled(s),
                                          &done_buf, &done_len)) {
        if (done_buf != NULL && done_len > 0 && vmport_ext_connect(s, false)) {
            (void)vmport_ext_send_frame(s, VIM_VMPORT_CLIP_V1_G2H, 0,
                                        done_buf, done_len, NULL, 0);
        }
        free(done_buf);
    }
    return 0;
}

static uint32_t vmport_cmd_noop_zero(void *opaque, uint32_t addr)
{
    return 0;
}

static uint32_t vmport_cmd_get_gui_options(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    uint32_t opts = s->gui_options;

    if (g_strcmp0(getenv("VMPORT_COPYPASTE"), "0") == 0) {
        opts &= ~VMWARE_GUI_EXCHANGE_SELECTIONS;
    }
    return opts;
}

static uint32_t vmport_cmd_set_gui_options(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);

    s->gui_options = (uint32_t)cpu->env.regs[R_EBX];
    return 0;
}

static uint32_t vmport_cmd_get_screen_size(void *opaque, uint32_t addr)
{
    uint32_t w = 0, h = 0;

    if (qemu_svga_get_screen_size(&w, &h)) {
        return ((w & 0xffffu) << 16) | (h & 0xffffu);
    }
    return 0;
}

static uint32_t vmport_cmd_get_hw_version(void *opaque, uint32_t addr)
{
    return 14;
}

static uint32_t vmport_cmd_is_mouse_absolute(void *opaque, uint32_t addr)
{
    return qemu_input_is_absolute(NULL) ? 1u : 0u;
}

static uint32_t vmport_cmd_get_time(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    int64_t now_us = g_get_real_time();
    uint64_t secs = now_us > 0 ? (uint64_t)(now_us / G_USEC_PER_SEC) : 0;
    uint32_t usecs = now_us > 0 ? (uint32_t)(now_us % G_USEC_PER_SEC) : 0;
    time_t t = (time_t)secs;
    struct tm lt;
    int32_t tz_west_min = 0;

    if (localtime_r(&t, &lt) != NULL) {
        tz_west_min = (int32_t)(-(lt.tm_gmtoff / 60));
    }

    cpu->env.regs[R_EBX] = usecs;
    cpu->env.regs[R_ECX] = 1000000u;
    cpu->env.regs[R_EDX] = (uint32_t)tz_west_min;
    return (uint32_t)secs;
}

static uint32_t vmport_cmd_get_time_full(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    int64_t now_us = g_get_real_time();
    uint64_t secs = now_us > 0 ? (uint64_t)(now_us / G_USEC_PER_SEC) : 0;
    uint32_t usecs = now_us > 0 ? (uint32_t)(now_us % G_USEC_PER_SEC) : 0;

    cpu->env.regs[R_EBX] = usecs;
    cpu->env.regs[R_ECX] = 1000000u;
    cpu->env.regs[R_EDX] = (uint32_t)(secs & 0xffffffffu);
    cpu->env.regs[R_ESI] = (uint32_t)(secs >> 32);
    return VMPORT_MAGIC;
}

static uint32_t vmport_cmd_get_time_full_with_lag(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t ret = vmport_cmd_get_time_full(opaque, addr);

    cpu->env.regs[R_EDI] = 0;
    return ret;
}

static uint32_t vmport_cmd_get_version(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);

    if (qtest_enabled()) {
        return -1;
    }
    cpu->env.regs[R_EBX] = VMPORT_MAGIC;
    if (port_state->compat_flags & VMPORT_COMPAT_REPORT_VMX_TYPE) {
        cpu->env.regs[R_ECX] = port_state->vmware_vmx_type;
    }
    return port_state->vmware_vmx_version;
}

static uint32_t vmport_cmd_get_bios_uuid(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t *uuid_parts = (uint32_t *)(qemu_uuid.data);

    cpu->env.regs[R_EAX] = le32_to_cpu(uuid_parts[0]);
    cpu->env.regs[R_EBX] = le32_to_cpu(uuid_parts[1]);
    cpu->env.regs[R_ECX] = le32_to_cpu(uuid_parts[2]);
    cpu->env.regs[R_EDX] = le32_to_cpu(uuid_parts[3]);
    return cpu->env.regs[R_EAX];
}

static uint32_t vmport_cmd_ram_size(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);

    if (qtest_enabled()) {
        return -1;
    }
    cpu->env.regs[R_EBX] = 0x1177;
    return current_machine->ram_size;
}

static uint32_t vmport_cmd_get_hz(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t khz = cpu->env.tsc_khz
        ? (uint32_t)cpu->env.tsc_khz
        : x86_host_freq_tsc_khz(cpu->env.user_tsc_khz);

    if (khz && cpu->env.apic_bus_freq) {
        uint64_t tsc_freq = (uint64_t)khz * 1000ULL;
        cpu->env.regs[R_ECX] = cpu->env.apic_bus_freq;
        cpu->env.regs[R_EBX] = (uint32_t)(tsc_freq >> 32);
        cpu->env.regs[R_EAX] = (uint32_t)tsc_freq;
    } else {
        cpu->env.regs[R_EBX] = UINT32_MAX;
    }
    return cpu->env.regs[R_EAX];
}

static uint32_t vmport_cmd_get_vcpu_info(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t ret = 0;

    if (cpu->env.features[FEAT_1_ECX] & CPUID_EXT_X2APIC) {
        ret |= 1u << VCPU_INFO_LEGACY_X2APIC_BIT;
    }
    return ret;
}

static uint32_t vmport_cmd_get_svga_capabilities(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t type = ((uint32_t)cpu->env.regs[R_ECX] >> 16) & 0xffffu;
    uint32_t value = 0;

    if (!qemu_svga_get_capability(type, &value)) {
        return UINT32_MAX;
    }
    cpu->env.regs[R_EBX] = VMPORT_MAGIC;
    return value;
}

void vmport_register(VMPortCommand command, VMPortReadFunc *func, void *opaque)
{
    assert((unsigned)command < VMPORT_EXT_COMMAND_COUNT);
    assert(port_state);

    trace_vmport_register(command, func, opaque);
    port_state->func[command] = func;
    port_state->opaque[command] = opaque;
}

static uint64_t vmport_ioport_read(void *opaque, hwaddr addr, unsigned size)
{
    VMPortState *s = opaque;
    CPUState *cs = current_cpu;
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env;
    unsigned char command;
    uint32_t eax;

    if (qtest_enabled()) {
        return -1;
    }

    /* vmport_ext_transact() briefly drops BQL during poll() with
     * disable_reentrancy_guard set; serialize concurrent vCPU port accesses. */
    while (s->tx_in_poll) {
        bql_unlock();
        g_usleep(1000);
        bql_lock();
    }

    env = &cpu->env;
    cpu_synchronize_state(cs);

    eax = env->regs[R_EAX];
    if (eax != VMPORT_MAGIC) {
        goto err;
    }

    command = env->regs[R_ECX];
    trace_vmport_command(command);
    if (command >= VMPORT_EXT_COMMAND_COUNT || !s->func[command]) {
        qemu_log_mask(LOG_UNIMP, "vmport: unknown command %x\n", command);
        goto err;
    }

    eax = s->func[command](s->opaque[command], addr);
    goto out;

err:
    if (s->compat_flags & VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD) {
        eax = UINT32_MAX;
    }

out:
    if (s->compat_flags & VMPORT_COMPAT_READ_SET_EAX) {
        cpu->env.regs[R_EAX] = eax;
    }
    return eax;
}

static void vmport_ioport_write(void *opaque, hwaddr addr,
                                uint64_t val, unsigned size)
{
    X86CPU *cpu = X86_CPU(current_cpu);

    if (qtest_enabled()) {
        return;
    }
    cpu->env.regs[R_EAX] = vmport_ioport_read(opaque, addr, 4);
}

static VMPortGuestRPCChannel *vmport_hb_channel(VMPortState *s,
                                                CPUX86State *env,
                                                bool is_write)
{
    uint16_t id;
    uint32_t cookie;
    VMPortGuestRPCChannel *ch;

    if ((uint32_t)env->regs[R_EAX] != VMPORT_MAGIC ||
        (env->regs[R_EBX] & 0xffffu) != 0) {
        return NULL;
    }
    /* Per open-vm-tools lib/message/message.c:
     * EDX.high is always chan->id.
     * HbOut (REP OUTSB, is_write): EDI = cookieLow, EBP = cookieHigh.
     * HbIn  (REP INSB, !is_write): EBP = cookieLow, ESI = cookieHigh. */
    id = (uint16_t)((env->regs[R_EDX] >> 16) & 0xffffu);
    if (id == 0 || id > VMPORT_GUESTRPC_MAX_CHANNELS) {
        return NULL;
    }
    ch = &s->guestrpc[id - 1];
    if (!ch->open) {
        return NULL;
    }
    if (ch->uses_cookie) {
        if (is_write) {
            cookie = (uint32_t)(env->regs[R_EDI] & 0xffffu) |
                     ((uint32_t)(env->regs[R_EBP] & 0xffffu) << 16);
        } else {
            cookie = (uint32_t)(env->regs[R_EBP] & 0xffffu) |
                     ((uint32_t)(env->regs[R_ESI] & 0xffffu) << 16);
        }
        if (cookie != ch->cookie) {
            return NULL;
        }
    }
    ch->last_activity = g_get_monotonic_time();
    return ch;
}

static uint64_t vmport_hb_read(void *opaque, hwaddr addr, unsigned size)
{
    VMPortState *s = opaque;
    CPUState *cs = current_cpu;
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    VMPortGuestRPCChannel *ch;
    uint32_t remaining, count, i, val = 0;

    if (qtest_enabled()) {
        return 0;
    }
    cpu_synchronize_state(cs);
    ch = vmport_hb_channel(s, env, false);
    if (!ch || !ch->reply || ch->reply_pos >= ch->reply_size) {
        env->regs[R_EBX] = 0;
        return 0;
    }
    remaining = ch->reply_size - ch->reply_pos;
    count = MIN(remaining, size);
    for (i = 0; i < count; i++) {
        val |= (uint32_t)ch->reply[ch->reply_pos++] << (i * 8);
    }
    if (ch->reply_pos == ch->reply_size) {
        env->regs[R_EBX] = (uint32_t)VMPORT_GUESTRPC_SUCCESS << 16;
    }
    return val;
}

static void vmport_hb_write(void *opaque, hwaddr addr,
                            uint64_t val, unsigned size)
{
    VMPortState *s = opaque;
    CPUState *cs = current_cpu;
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    VMPortGuestRPCChannel *ch;
    uint32_t remaining, count, i;

    if (qtest_enabled()) {
        return;
    }
    cpu_synchronize_state(cs);
    ch = vmport_hb_channel(s, env, true);
    if (!ch || !ch->request || ch->request_pos >= ch->request_size) {
        env->regs[R_EBX] = 0;
        return;
    }
    remaining = ch->request_size - ch->request_pos;
    count = MIN(remaining, size);
    for (i = 0; i < count; i++) {
        ch->request[ch->request_pos++] = (uint8_t)(val >> (i * 8));
    }
    if (ch->request_pos == ch->request_size) {
        vmport_ext_finish_request(s, ch);
        env->regs[R_EBX] = (uint32_t)VMPORT_GUESTRPC_SUCCESS << 16;
    }
}

bool vmport_hb_bulk_transfer(CPUState *cs, bool is_write, uint64_t addr,
                             uint64_t count, uint64_t *copied_out,
                             void (*note_write)(void *opaque, hwaddr gpa, uint64_t len),
                             void *note_opaque)
{
    VMPortState *s = port_state;
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    VMPortGuestRPCChannel *ch;
    uint64_t copied = 0;

    if (copied_out) {
        *copied_out = 0;
    }
    if (!s || qtest_enabled() || count == 0) {
        return false;
    }
    ch = vmport_hb_channel(s, env, is_write);
    if (!ch) {
        return false;
    }

    int mmu_idx = cpu_mmu_index(cs, false);
    if (!is_write) {
        if (!ch->reply || ch->reply_pos >= ch->reply_size) {
            return false;
        }
        uint64_t avail = ch->reply_size - ch->reply_pos;
        uint64_t todo = MIN(count, avail);
        uint64_t cur = addr;
        while (todo > 0) {
            uint64_t page_rem = TARGET_PAGE_SIZE - (cur & (TARGET_PAGE_SIZE - 1));
            uint64_t chunk = MIN(todo, page_rem);
            void *host_ptr = NULL;
            CPUTLBEntryFull *full = NULL;
            int flags = probe_access_full(env, (vaddr)cur, (int)chunk,
                                          MMU_DATA_STORE, mmu_idx, true,
                                          &host_ptr, &full, 0);
            if (flags != 0 || !host_ptr) {
                break;
            }
            memcpy(host_ptr, ch->reply + ch->reply_pos, (size_t)chunk);
            if (note_write && full) {
                note_write(note_opaque,
                           (full->phys_addr & TARGET_PAGE_MASK) | (cur & ~TARGET_PAGE_MASK),
                           chunk);
            }
            ch->reply_pos += (uint32_t)chunk;
            cur += chunk;
            copied += chunk;
            todo -= chunk;
        }
        if (ch->reply_pos == ch->reply_size) {
            env->regs[R_EBX] = (uint32_t)VMPORT_GUESTRPC_SUCCESS << 16;
        }
    } else {
        if (!ch->request || ch->request_pos >= ch->request_size) {
            return false;
        }
        uint64_t avail = ch->request_size - ch->request_pos;
        uint64_t todo = MIN(count, avail);
        uint64_t cur = addr;
        while (todo > 0) {
            uint64_t page_rem = TARGET_PAGE_SIZE - (cur & (TARGET_PAGE_SIZE - 1));
            uint64_t chunk = MIN(todo, page_rem);
            void *host_ptr = NULL;
            CPUTLBEntryFull *full = NULL;
            int flags = probe_access_full(env, (vaddr)cur, (int)chunk,
                                          MMU_DATA_LOAD, mmu_idx, true,
                                          &host_ptr, &full, 0);
            if (flags != 0 || !host_ptr) {
                break;
            }
            memcpy(ch->request + ch->request_pos, host_ptr, (size_t)chunk);
            ch->request_pos += (uint32_t)chunk;
            cur += chunk;
            copied += chunk;
            todo -= chunk;
        }
        if (ch->request_pos == ch->request_size) {
            vmport_ext_finish_request(s, ch);
            env->regs[R_EBX] = (uint32_t)VMPORT_GUESTRPC_SUCCESS << 16;
        }
    }

    if (copied_out) {
        *copied_out = copied;
    }
    return copied > 0;
}

static const MemoryRegionOps vmport_ops = {
    .read = vmport_ioport_read,
    .write = vmport_ioport_write,
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
    .endianness = DEVICE_LITTLE_ENDIAN,
};

static const MemoryRegionOps vmport_hb_ops = {
    .read = vmport_hb_read,
    .write = vmport_hb_write,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
    .endianness = DEVICE_LITTLE_ENDIAN,
};

static void vmport_realizefn(DeviceState *dev, Error **errp)
{
    ISADevice *isadev = ISA_DEVICE(dev);
    VMPortState *s = VMPORT(dev);

    memory_region_init_io(&s->io, OBJECT(s), &vmport_ops, s, "vmport", 1);
    s->io.disable_reentrancy_guard = true;
    isa_register_ioport(isadev, &s->io, VMPORT_IOPORT);

    memory_region_init_io(&s->io_hb, OBJECT(s), &vmport_hb_ops, s,
                          "vmport-hb", 1);
    isa_register_ioport(isadev, &s->io_hb, VMPORT_HB_IOPORT);

    x86_vmport_user_io_allowed = true;

    port_state = s;
    s->sock_fd = -1;
    s->sock_path = g_strdup(getenv("VIM_VMPORT_SOCKET"));
    s->debug_log = g_strcmp0(getenv("VMPORT_DEBUG"), "1") == 0;
    s->gui_options = VMWARE_GUI_DEFAULT_OPTIONS;

    vmport_guestrpc_reset_all(s);

    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETMHZ,
                    vmport_cmd_get_mhz, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETSELLENGTH,
                    vmport_cmd_get_sel_length, s);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETNEXTPIECE,
                    vmport_cmd_get_next_piece, s);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_SETSELLENGTH,
                    vmport_cmd_set_sel_length, s);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_SETNEXTPIECE,
                    vmport_cmd_set_next_piece, s);
    vmport_register(VMPORT_CMD_GETVERSION, vmport_cmd_get_version, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETGUIOPTIONS,
                    vmport_cmd_get_gui_options, s);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_SETGUIOPTIONS,
                    vmport_cmd_set_gui_options, s);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETSCREENSIZE,
                    vmport_cmd_get_screen_size, s);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETHWVERSION,
                    vmport_cmd_get_hw_version, NULL);
    vmport_register(VMPORT_CMD_GETRAMSIZE, vmport_cmd_ram_size, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETTIME,
                    vmport_cmd_get_time, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_STOPCATCHUP,
                    vmport_cmd_noop_zero, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_MESSAGE,
                    vmport_cmd_message, s);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_ISMOUSEABSOLUTE,
                    vmport_cmd_is_mouse_absolute, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETTIMEFULL,
                    vmport_cmd_get_time_full, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GETTIMEFULL_LAG,
                    vmport_cmd_get_time_full_with_lag, NULL);
    vmport_register((VMPortCommand)VMPORT_EXT_CMD_GET_SVGA_CAPS,
                    vmport_cmd_get_svga_capabilities, s);

    if (s->compat_flags & VMPORT_COMPAT_CMDS_V2) {
        vmport_register(VMPORT_CMD_GETBIOSUUID, vmport_cmd_get_bios_uuid, NULL);
        vmport_register(VMPORT_CMD_GETHZ, vmport_cmd_get_hz, NULL);
        vmport_register(VMPORT_CMD_GET_VCPU_INFO,
                        vmport_cmd_get_vcpu_info, NULL);
    }

    qemu_svga_register_capability_notifier(vmport_ext_svga_cap_cb, s);
    qemu_vmport_register_svga_event_consumer(vmport_ext_svga_event_cb, s);
    (void)vmport_ext_connect(s, true);
}

static void vmport_unrealizefn(DeviceState *dev)
{
    VMPortState *s = VMPORT(dev);

    qemu_svga_register_capability_notifier(NULL, NULL);
    qemu_vmport_register_svga_event_consumer(NULL, NULL);
    vmport_guestrpc_reset_all(s);
    vmport_ext_disconnect(s);
    g_clear_pointer(&s->sock_path, g_free);
    g_clear_pointer(&s->rx_buf, g_free);
    s->rx_cap = 0;
    if (port_state == s) {
        port_state = NULL;
    }
}

static void vmport_reset(DeviceState *dev)
{
    VMPortState *s = VMPORT(dev);

    vmport_guestrpc_reset_all(s);
    if (vmport_ext_connect(s, false)) {
        (void)vmport_ext_send_frame(s, VIM_VMPORT_RESET, 0, NULL, 0, NULL, 0);
    }
}

static const Property vmport_properties[] = {
    DEFINE_PROP_BIT("x-read-set-eax", VMPortState, compat_flags,
                    VMPORT_COMPAT_READ_SET_EAX_BIT, true),
    DEFINE_PROP_BIT("x-signal-unsupported-cmd", VMPortState, compat_flags,
                    VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD_BIT, true),
    DEFINE_PROP_BIT("x-report-vmx-type", VMPortState, compat_flags,
                    VMPORT_COMPAT_REPORT_VMX_TYPE_BIT, true),
    DEFINE_PROP_BIT("x-cmds-v2", VMPortState, compat_flags,
                    VMPORT_COMPAT_CMDS_V2_BIT, true),
    DEFINE_PROP_UINT32("vmware-vmx-version", VMPortState,
                       vmware_vmx_version, 6),
    /* Default to VMware Workstation (4) so vmhgfs.sys auto-starts at boot. */
    DEFINE_PROP_UINT8("vmware-vmx-type", VMPortState, vmware_vmx_type, 4),
};

static void vmport_class_initfn(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = vmport_realizefn;
    dc->unrealize = vmport_unrealizefn;
    device_class_set_legacy_reset(dc, vmport_reset);
    dc->user_creatable = false;
    device_class_set_props(dc, vmport_properties);
}

static const TypeInfo vmport_info = {
    .name          = TYPE_VMPORT,
    .parent        = TYPE_ISA_DEVICE,
    .instance_size = sizeof(VMPortState),
    .class_init    = vmport_class_initfn,
};

static void vmport_register_types(void)
{
    type_register_static(&vmport_info);
}

type_init(vmport_register_types)
