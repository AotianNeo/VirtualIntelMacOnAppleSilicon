/*
 * QEMU VMPort emulation
 *
 * Copyright (C) 2007 Hervé Poussineau
 *
 * Copyright (c) 2026 QEMU VMVGA (https://github.com/qemus/qemu-vmvga)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/*
 * Guest code that interacts with this virtual device can be found
 * in VMware open-vm-tools open-source project:
 * https://github.com/vmware/open-vm-tools
 */

#include "qemu/osdep.h"
#include "hw/isa/isa.h"
#include "hw/i386/vmport.h"
#include "hw/i386/vmport-vmvga.h"
#include "hw/i386/vmport_hgfs.h"
#include "ui/console.h"
#include "target/i386/cpu.h"

#ifndef QEMU_VERSION_MAJOR
#error "qemu-vmvga requires QEMU_VERSION_MAJOR from QEMU's build configuration"
#endif

#if QEMU_VERSION_MAJOR == 7 || QEMU_VERSION_MAJOR == 9
#include "hw/qdev-properties.h"
#include "hw/boards.h"
#include "sysemu/sysemu.h"
#include "sysemu/hw_accel.h"
#include "sysemu/qtest.h"
#elif QEMU_VERSION_MAJOR == 11
#include "hw/core/qdev-properties.h"
#include "hw/core/boards.h"
#include "system/system.h"
#include "system/hw_accel.h"
#include "system/qtest.h"
#else
#error "qemu-vmvga supports QEMU major versions 7, 9 and 11"
#endif

#include "qemu/bswap.h"
#include "qemu/log.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "ui/clipboard.h"
#include "ui/input.h"
#include "trace.h"
#include "qom/object.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-misc-i386.h"

#if QEMU_VERSION_MAJOR == 11
#define VMPORT_PROPERTY_QUALIFIER const
#define VMPORT_PROPERTY_END
#define VMPORT_CLASS_INIT_DATA const void *
#else
#define VMPORT_PROPERTY_QUALIFIER
#define VMPORT_PROPERTY_END DEFINE_PROP_END_OF_LIST(),
#define VMPORT_CLASS_INIT_DATA void *
#endif

#define VMPORT_MAGIC   0x564D5868
#define VMPORT_CMD_GET_SVGA_CAPABILITIES 75
#define VMPORT_COMMAND_COUNT (VMPORT_CMD_GET_SVGA_CAPABILITIES + 1)

/* Low-bandwidth VMware GuestRPC protocol used by RPCI and TCLO. */
#define VMPORT_GUESTRPC_CMD_MESSAGE    ((VMPortCommand)30)
#define VMPORT_GUESTRPC_PROTOCOL       0x49435052 /* "RPCI" */
/* Host -> guest command channel (VMware Tools RpcIn): the guest polls it by
 * sending its reply to the previous command and receiving the next one. */
#define VMPORT_GUESTRPC_PROTOCOL_TCLO  0x4f4c4354 /* "TCLO" */
#define VMPORT_TCLO_MAX_PENDING        64
#define VMPORT_TCLO_MAX_RPCS           128
#define VMPORT_RUN_PROGRAM_DONE_MAX    64
#define VMPORT_GUESTRPC_COOKIE_FLAG    0x80000000
#define VMPORT_GUESTRPC_MAX_CHANNELS   128
#define VMPORT_GUESTRPC_MAX_MESSAGE    (1024 * 1024)
#define VMPORT_GUESTRPC_TIMEOUT_US     (80 * G_USEC_PER_SEC)

/* VMware Tools GuestNicInfoV1 wire layout (open-vm-tools guestInfo.h). */
#define VMPORT_GUESTINFO_V1_MAX_NICS   16u
#define VMPORT_GUESTINFO_V1_MAX_IPS    8u
#define VMPORT_GUESTINFO_V1_MAC_SIZE   19u
#define VMPORT_GUESTINFO_V1_IP_SIZE    16u
#define VMPORT_GUESTINFO_V1_ENTRY_SIZE 152u /* 4 + 19 + 8*16 = 151 -> 4B align */

/* GUI options bitmask (open-vm-tools tclodefs.h). */
#define VMWARE_GUI_AUTO_GRAB              0x001u
#define VMWARE_GUI_AUTO_UNGRAB            0x002u
#define VMWARE_GUI_EXCHANGE_SELECTIONS    0x010u
#define VMWARE_GUI_SYNC_TIME              0x400u
#define VMWARE_GUI_DEFAULT_OPTIONS        (VMWARE_GUI_AUTO_GRAB |           \
                                           VMWARE_GUI_AUTO_UNGRAB |         \
                                           VMWARE_GUI_EXCHANGE_SELECTIONS | \
                                           VMWARE_GUI_SYNC_TIME)

/* Legacy V1 clipboard constants (open-vm-tools tclodefs.h). */
#define VMPORT_V1_MAX_SEL_LEN          ((1u << 16) - 100u)
#define VMPORT_V1_SEL_NOT_READY        ((uint32_t)-1)

/* CopyPaste V4 protocol definitions (open-vm-tools dndCPMsgV4.h / dnd.h). */
#define VMPORT_CP_CMD_PREFIX           "copypaste.transport "
#define VMPORT_CP_CMD_PREFIX_LEN       20u
#define VMPORT_CP_V4_HDR_SIZE          56u
#define VMPORT_CP_V4_MAX_PACKET        ((1u << 16) - 100u)
#define VMPORT_CP_V4_MAX_PAYLOAD       (VMPORT_CP_V4_MAX_PACKET - \
                                        VMPORT_CP_V4_HDR_SIZE)
#define VMPORT_CP_V4_MAX_BINARY        (1u << 22) /* 4 MiB */
#define VMPORT_CP_POLL_MS              1000
#define VMPORT_CP_POLL_TIMEOUT_US      (5 * G_USEC_PER_SEC)

/* DnDCPMsgV4 command IDs. */
#define DNDCP_CMD_INVALID              0u
#define DNDCP_CMD_PING                 1u
#define DNDCP_CMD_PING_REPLY           2u
#define DNDCP_CMD_REQUEST_NEXT         3u
#define DNDCP_CMP_REPLY                4u

#define CP_CMD_REQUEST_CLIPBOARD       2000u
#define CP_CMD_REQUEST_FILES           2001u
#define CP_CMD_RECV_CLIPBOARD          2002u
#define CP_CMD_SEND_CLIPBOARD          2003u

#define DND_CP_MSG_TYPE_CP             2u
#define DND_CP_MSG_SRC_HOST            1u
#define DND_CP_MSG_SRC_CONTROLLER      2u
#define DND_CP_MSG_SRC_GUEST           3u
#define DND_CP_MSG_STATUS_SUCCESS      0u

/* DnD/CP capability bits (dndCPMsgV4.h). */
#define DND_CP_CAP_VALID               (1u << 0)
#define DND_CP_CAP_CP                  (1u << 2)
#define DND_CP_CAP_PLAIN_TEXT_CP       (1u << 4)
#define DND_CP_CAP_IMAGE_CP            (1u << 8)
#define DND_CP_CAP_BIG_BUFFER          (1u << 15)

/* Cross-platform clipboard formats (dnd.h). */
#define CPFORMAT_TEXT                  1u
#define CPFORMAT_IMG_PNG               6u
#define CPFORMAT_SERIALIZE_MAX         7u /* formats 1..6, compat 10.x-13.x */

static const bool vmport_guestrpc_enable_vm3d_logging = false;

typedef enum VMPortGuestRPCType {
    VMPORT_GUESTRPC_OPEN,
    VMPORT_GUESTRPC_SENDSIZE,
    VMPORT_GUESTRPC_SENDPAYLOAD,
    VMPORT_GUESTRPC_RECVSIZE,
    VMPORT_GUESTRPC_RECVPAYLOAD,
    VMPORT_GUESTRPC_RECVSTATUS,
    VMPORT_GUESTRPC_CLOSE,
} VMPortGuestRPCType;

#define VMPORT_GUESTRPC_SUCCESS        0x0001
#define VMPORT_GUESTRPC_DORECV         0x0002
#define VMPORT_GUESTRPC_CLOSED         0x0004

typedef struct VMPortTcloMsg {
    uint8_t *data;
    size_t size;
    uint64_t rpc_id;
} VMPortTcloMsg;

typedef struct VMPortTcloRpc {
    uint64_t id;
    bool done;
    uint8_t *reply;
    size_t reply_len;
    char *error;
    int64_t created_us;
} VMPortTcloRpc;

typedef struct VMPortRunProgDoneEntry {
    char *request_name;
    int64_t vix_error;
    int64_t sys_error;
    int64_t exit_code;
    int64_t pid;
    int64_t timestamp_ms;
} VMPortRunProgDoneEntry;

typedef struct VMPortGuestRPCChannelState {
    bool open;
    bool uses_cookie;
    uint32_t cookie;
    int64_t last_activity;
    uint32_t request_size;
    uint32_t request_pos;
    uint32_t reply_size;
    uint32_t reply_pos;
    bool tclo;
    bool tclo_reset_sent;
    bool tclo_identified;
    bool tclo_last_was_topo;
    bool tclo_last_was_res;
    bool tclo_last_was_cp_poll;
    int64_t tclo_identified_at;
    uint64_t tclo_reply_rpc_id;
    uint64_t tclo_inflight_rpc_id;
    char tclo_app[32];
} VMPortGuestRPCChannelState;

typedef struct VMPortGuestRPCChannel {
    VMPortGuestRPCChannelState state;
    uint8_t *request;
    uint8_t *reply;
    GQueue tclo_queue;
} VMPortGuestRPCChannel;

typedef struct VMPortGuestRPCRuntimeState {
    uint32_t next_cookie;
    bool debug_resolved;
    bool debug_enabled;
} VMPortGuestRPCRuntimeState;

/* Compatibility flags for migration */
#define VMPORT_COMPAT_READ_SET_EAX_BIT              0
#define VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD_BIT    1
#define VMPORT_COMPAT_REPORT_VMX_TYPE_BIT           2
#define VMPORT_COMPAT_CMDS_V2_BIT                   3
#define VMPORT_COMPAT_READ_SET_EAX              \
    (1 << VMPORT_COMPAT_READ_SET_EAX_BIT)
#define VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD    \
    (1 << VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD_BIT)
#define VMPORT_COMPAT_REPORT_VMX_TYPE           \
    (1 << VMPORT_COMPAT_REPORT_VMX_TYPE_BIT)
#define VMPORT_COMPAT_CMDS_V2                   \
    (1 << VMPORT_COMPAT_CMDS_V2_BIT)

/* vCPU features reported by CMD_GET_VCPU_INFO */
#define VCPU_INFO_SLC64_BIT             0
#define VCPU_INFO_SYNC_VTSCS_BIT        1
#define VCPU_INFO_HV_REPLAY_OK_BIT      2
#define VCPU_INFO_LEGACY_X2APIC_BIT     3
#define VCPU_INFO_RESERVED_BIT          31

OBJECT_DECLARE_SIMPLE_TYPE(VMPortState, VMPORT)

struct VMPortState {
    ISADevice parent_obj;

    MemoryRegion io;
    VMPortReadFunc *func[VMPORT_COMMAND_COUNT];
    void *opaque[VMPORT_COMMAND_COUNT];

    VMPortSVGACapabilityFunc *svga_capability_func;
    void *svga_capability_opaque;

    VMPortScreenSizeFunc *screen_size_func;
    void *screen_size_opaque;

    uint32_t vmware_vmx_version;
    uint8_t vmware_vmx_type;

    uint32_t compat_flags;
    uint32_t gui_options;

    VMPortGuestRPCChannel guestrpc[VMPORT_GUESTRPC_MAX_CHANNELS];
    VMPortGuestRPCRuntimeState guestrpc_runtime;
    GHashTable *guestinfo;

    /* VMware Tools resolutionSet routing & capabilities */
    char res_server_app[32];
    bool guest_can_display_topology;
    bool guest_can_resolution_set;
    bool pending_res_active;
    bool pending_res_fallback;
    bool pending_res_restore;
    uint32_t pending_res_w;
    uint32_t pending_res_h;
    uint32_t pending_res_restore_w;
    uint32_t pending_res_restore_h;
    uint32_t pending_res_nudge_w;
    uint32_t pending_res_nudge_h;
    int64_t pending_res_nudge_until_us;
    uint32_t last_sent_res_w;
    uint32_t last_sent_res_h;
    uint32_t pending_res_retry_w;
    uint32_t pending_res_retry_h;
    uint8_t pending_res_retry_left;

    /* CopyPaste V4 + legacy V1 QEMU clipboard peer bridge */
    QemuClipboardPeer cbpeer;
    bool cbpeer_registered;
    bool cp_v4_ready;
    uint32_t cp_v4_caps;
    uint32_t cp_session_id;
    bool cp_poll_inflight;
    int64_t cp_poll_sent_us;
    QEMUTimer *cp_poll_timer;
    QEMUBH *cp_focus_bh;
    bool cp_focus_last;

    /* Multi-packet CopyPaste V4 TX (Host -> Guest) */
    uint8_t *cp_tx_buf;
    uint32_t cp_tx_total;
    uint32_t cp_tx_offset;
    uint32_t cp_tx_session;
    uint32_t cp_tx_cmd;

    /* Multi-packet CopyPaste V4 RX (Guest -> Host) */
    uint8_t *cp_rx_buf;
    uint32_t cp_rx_total;
    uint32_t cp_rx_offset;
    uint32_t cp_rx_session;
    uint32_t cp_rx_cmd;

    /* Echo suppression hashes (FNV-1a 64-bit) */
    uint64_t last_h2g_text_hash;
    uint32_t last_h2g_text_len;
    uint64_t last_h2g_png_hash;
    uint32_t last_h2g_png_len;

    /* Legacy V1 clipboard buffers */
    uint8_t *v1_h2g_buf;
    uint32_t v1_h2g_len;
    uint32_t v1_h2g_pos;
    bool v1_h2g_ready;
    uint8_t *v1_g2h_buf;
    uint32_t v1_g2h_len;
    uint32_t v1_g2h_pos;

    /* Tracked QMP TCLO RPC table (uint64_t *id -> VMPortTcloRpc *) */
    GHashTable *tclo_rpcs;
    uint64_t tclo_next_rpc_id;

    /* Ring buffer of Run_Program_Done RPCI completion events */
    GQueue run_prog_done;

    /* HGFS (Host-Guest File System) shared folders server */
    VMPortHgfsState *hgfs;
};

static VMPortState *port_state;

/* Legacy global TCLO queue for generic vmport_tclo_queue() calls made before
 * a TCLO channel connects. Only touched with BQL held. */
static GQueue vmport_tclo_global_pending = G_QUEUE_INIT;

static bool vmport_guestrpc_debug_enabled(VMPortState *s);
static void vmport_cp_v4_reset(VMPortState *s);
static void vmport_cp_poll_cb(void *opaque);
static bool vmport_cp_enabled(void);

static uint64_t vmport_fnv1a_64(const uint8_t *data, size_t len)
{
    uint64_t h = 14695981039346656037ULL;
    size_t i;

    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void vmport_tclo_msg_free(VMPortTcloMsg *msg)
{
    if (!msg) {
        return;
    }
    g_free(msg->data);
    g_free(msg);
}

static void vmport_tclo_rpc_free(gpointer p)
{
    VMPortTcloRpc *rpc = p;

    if (!rpc) {
        return;
    }
    g_free(rpc->reply);
    g_free(rpc->error);
    g_free(rpc);
}

static void vmport_run_prog_done_free(VMPortRunProgDoneEntry *entry)
{
    if (!entry) {
        return;
    }
    g_free(entry->request_name);
    g_free(entry);
}

static void vmport_tclo_rpc_fail(VMPortState *s, uint64_t rpc_id,
                                 const char *err_msg)
{
    VMPortTcloRpc *rpc;

    if (!s || !s->tclo_rpcs || rpc_id == 0) {
        return;
    }
    rpc = g_hash_table_lookup(s->tclo_rpcs, &rpc_id);
    if (!rpc || rpc->done) {
        return;
    }
    rpc->done = true;
    g_free(rpc->error);
    rpc->error = g_strdup(err_msg ? err_msg : "TCLO channel error");
}

static void vmport_tclo_rpc_complete(VMPortState *s, uint64_t rpc_id,
                                     const uint8_t *reply, size_t reply_len)
{
    VMPortTcloRpc *rpc;

    if (!s || !s->tclo_rpcs || rpc_id == 0) {
        return;
    }
    rpc = g_hash_table_lookup(s->tclo_rpcs, &rpc_id);
    if (!rpc || rpc->done) {
        return;
    }
    g_free(rpc->reply);
    rpc->reply = (reply && reply_len > 0) ? g_memdup2(reply, reply_len) : NULL;
    rpc->reply_len = reply ? reply_len : 0;
    rpc->done = true;
}

static void vmport_tclo_rpc_prune(VMPortState *s)
{
    GHashTableIter iter;
    gpointer key, value;
    uint64_t evict_id = 0;
    int64_t oldest_us = G_MAXINT64;
    bool found_done = false;

    if (!s || !s->tclo_rpcs ||
        g_hash_table_size(s->tclo_rpcs) < VMPORT_TCLO_MAX_RPCS) {
        return;
    }

    g_hash_table_iter_init(&iter, s->tclo_rpcs);
    while (g_hash_table_iter_next(&iter, &key, &value)) {
        VMPortTcloRpc *rpc = value;
        if (rpc->done && (!found_done || rpc->created_us < oldest_us)) {
            found_done = true;
            oldest_us = rpc->created_us;
            evict_id = rpc->id;
        } else if (!found_done && rpc->created_us < oldest_us) {
            oldest_us = rpc->created_us;
            evict_id = rpc->id;
        }
    }
    if (evict_id != 0) {
        g_hash_table_remove(s->tclo_rpcs, &evict_id);
    }
}

static void vmport_run_prog_done_record(VMPortState *s,
                                        const char *request_name,
                                        int64_t vix_error,
                                        int64_t sys_error,
                                        int64_t exit_code,
                                        int64_t pid)
{
    VMPortRunProgDoneEntry *entry;

    if (!s || !request_name || request_name[0] == '\0') {
        return;
    }
    while (g_queue_get_length(&s->run_prog_done) >= VMPORT_RUN_PROGRAM_DONE_MAX) {
        VMPortRunProgDoneEntry *old = g_queue_pop_head(&s->run_prog_done);
        vmport_run_prog_done_free(old);
    }
    entry = g_new0(VMPortRunProgDoneEntry, 1);
    entry->request_name = g_strdup(request_name);
    entry->vix_error = vix_error;
    entry->sys_error = sys_error;
    entry->exit_code = exit_code;
    entry->pid = pid;
    entry->timestamp_ms = g_get_monotonic_time() / 1000;
    g_queue_push_tail(&s->run_prog_done, entry);
}

static bool vmport_tclo_channel_enqueue_rpc(VMPortGuestRPCChannel *channel,
                                            const uint8_t *data, size_t size,
                                            uint64_t rpc_id)
{
    VMPortTcloMsg *msg;

    if (!channel || !data || size == 0 || size > VMPORT_GUESTRPC_MAX_MESSAGE) {
        return false;
    }
    if (g_queue_get_length(&channel->tclo_queue) >= VMPORT_TCLO_MAX_PENDING) {
        return false;
    }
    msg = g_new(VMPortTcloMsg, 1);
    msg->data = g_memdup2(data, size);
    msg->size = size;
    msg->rpc_id = rpc_id;
    g_queue_push_tail(&channel->tclo_queue, msg);
    return true;
}

static void vmport_tclo_channel_enqueue_bytes(VMPortGuestRPCChannel *channel,
                                              const uint8_t *data, size_t size)
{
    (void)vmport_tclo_channel_enqueue_rpc(channel, data, size, 0);
}

static void vmport_tclo_channel_enqueue_str(VMPortGuestRPCChannel *channel,
                                            const char *cmd)
{
    if (!cmd || cmd[0] == '\0') {
        return;
    }
    vmport_tclo_channel_enqueue_bytes(channel, (const uint8_t *)cmd,
                                      strlen(cmd));
}

static VMPortGuestRPCChannel *vmport_tclo_find_by_app(VMPortState *s,
                                                      const char *app)
{
    VMPortGuestRPCChannel *best = NULL;
    uint32_t i;

    if (!s || !app || app[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
        VMPortGuestRPCChannel *ch = &s->guestrpc[i];
        if (ch->state.open && ch->state.tclo && ch->state.tclo_identified &&
            strcmp(ch->state.tclo_app, app) == 0) {
            if (!best || ch->state.tclo_identified_at >= best->state.tclo_identified_at) {
                best = ch;
            }
        }
    }
    return best;
}

void vmport_tclo_request_resolution(uint32_t width, uint32_t height)
{
    if (port_state == NULL || width == 0 || height == 0) {
        return;
    }
    port_state->pending_res_w = width;
    port_state->pending_res_h = height;
    port_state->pending_res_active = true;
    port_state->pending_res_fallback = false;
    port_state->pending_res_restore = false;
    port_state->pending_res_nudge_w = 0;
    port_state->pending_res_nudge_h = 0;
    port_state->pending_res_nudge_until_us = 0;
    port_state->pending_res_retry_w = width;
    port_state->pending_res_retry_h = height;
    port_state->pending_res_retry_left = 2;
}

void vmport_tclo_request_hz_sync(uint32_t width, uint32_t height)
{
    uint32_t nudge_w;

    if (port_state == NULL) {
        return;
    }
    if (port_state->pending_res_restore &&
        port_state->pending_res_restore_w >= 640 &&
        port_state->pending_res_restore_h >= 480) {
        width = port_state->pending_res_restore_w;
        height = port_state->pending_res_restore_h;
    }
    if (width < 640 || height < 480) {
        return;
    }
    /* VMwareResolutionSet.exe skips DisplayTopology_Set when (x,y,w,h) equals
     * the current desktop rectangle. Briefly step +/-8 px and immediately restore
     * on OK so Windows CCD/WDDM re-evaluates FillTargetMode at the new host Hz. */
    nudge_w = width > 648 ? (width - 8) : (width + 8);
    nudge_w &= ~7u;
    if (nudge_w == width) {
        nudge_w = width + 8;
    }
    port_state->pending_res_w = nudge_w;
    port_state->pending_res_h = height;
    port_state->pending_res_active = true;
    port_state->pending_res_fallback = false;
    port_state->pending_res_restore = true;
    port_state->pending_res_restore_w = width;
    port_state->pending_res_restore_h = height;
    port_state->pending_res_nudge_w = nudge_w;
    port_state->pending_res_nudge_h = height;
    port_state->pending_res_nudge_until_us = g_get_monotonic_time() + 2000000LL;
    port_state->pending_res_retry_w = width;
    port_state->pending_res_retry_h = height;
    port_state->pending_res_retry_left = 2;
}

bool vmport_tclo_is_hz_nudge_size(uint32_t width, uint32_t height)
{
    if (port_state == NULL || port_state->pending_res_nudge_w == 0) {
        return false;
    }
    if (g_get_monotonic_time() > port_state->pending_res_nudge_until_us) {
        return false;
    }
    return port_state->pending_res_nudge_w == width &&
           port_state->pending_res_nudge_h == height;
}

void vmport_tclo_queue(const char *command)
{
    uint32_t w = 0, h = 0;

    if (command == NULL || command[0] == '\0') {
        return;
    }
    if (sscanf(command, "Resolution_Set %u %u", &w, &h) == 2 &&
        w > 0 && h > 0) {
        vmport_tclo_request_resolution(w, h);
        return;
    }
    if (port_state != NULL) {
        VMPortGuestRPCChannel *tb = vmport_tclo_find_by_app(port_state,
                                                            "toolbox");
        if (tb != NULL) {
            vmport_tclo_channel_enqueue_str(tb, command);
            return;
        }
    }
    if (g_queue_get_length(&vmport_tclo_global_pending) <
        VMPORT_TCLO_MAX_PENDING) {
        g_queue_push_tail(&vmport_tclo_global_pending, g_strdup(command));
    }
}

static void vmport_guestinfo_set_local(VMPortState *s, const char *key,
                                       const char *value)
{
    if (s == NULL || key == NULL || value == NULL) {
        return;
    }
    if (!s->guestinfo) {
        s->guestinfo = g_hash_table_new_full(g_str_hash, g_str_equal,
                                             g_free, g_free);
    }
    g_hash_table_replace(s->guestinfo, g_strdup(key), g_strdup(value));
}

/* Host-side guestinfo writer (read by guest agents via "info-get"). */
void vmport_guestinfo_set(const char *key, const char *value)
{
    vmport_guestinfo_set_local(port_state, key, value);
}

void vmport_register(VMPortCommand command, VMPortReadFunc *func, void *opaque)
{
    assert(command < VMPORT_COMMAND_COUNT);
    assert(port_state);

    trace_vmport_register(command, func, opaque);
    port_state->func[command] = func;
    port_state->opaque[command] = opaque;
}

bool vmport_register_svga_capability_provider(
    VMPortSVGACapabilityFunc *func, void *opaque)
{
    if (port_state == NULL) {
        return false;
    }

    port_state->svga_capability_func = func;
    port_state->svga_capability_opaque = opaque;
    x86_vmvga_vmware_cpuid = (func != NULL);
    return true;
}

bool vmport_register_screen_size_provider(
    VMPortScreenSizeFunc *func, void *opaque)
{
    if (port_state == NULL) {
        return false;
    }

    port_state->screen_size_func = func;
    port_state->screen_size_opaque = opaque;
    return true;
}

static int vmport_cp_runtime_override = -1; /* -1 env default, 0 off, 1 on */

static bool vmport_cp_enabled(void)
{
    int ov = qatomic_read(&vmport_cp_runtime_override);
    if (ov >= 0) {
        return ov != 0;
    }
    return g_strcmp0(getenv("VMPORT_COPYPASTE"), "0") != 0;
}

static uint64_t vmport_ioport_read(void *opaque, hwaddr addr,
                                   unsigned size)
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

    env = &cpu->env;
    cpu_synchronize_state(cs);

    eax = env->regs[R_EAX];
    if (eax != VMPORT_MAGIC) {
        goto err;
    }

    command = env->regs[R_ECX];
    trace_vmport_command(command);
    if (command >= VMPORT_COMMAND_COUNT || !s->func[command]) {
        if (vmport_guestrpc_debug_enabled(s)) {
            fprintf(stderr,
                    "vmport-unimplemented: command=%u reason=%s "
                    "eax=0x%" PRIx64 " ebx=0x%" PRIx64
                    " ecx=0x%" PRIx64 " edx=0x%" PRIx64
                    " esi=0x%" PRIx64 " edi=0x%" PRIx64 "\n",
                    command,
                    command >= VMPORT_COMMAND_COUNT ? "out-of-range" : "no-handler",
                    (uint64_t)env->regs[R_EAX],
                    (uint64_t)env->regs[R_EBX],
                    (uint64_t)env->regs[R_ECX],
                    (uint64_t)env->regs[R_EDX],
                    (uint64_t)env->regs[R_ESI],
                    (uint64_t)env->regs[R_EDI]);
        }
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
    /*
     * The call above to cpu_synchronize_state() gets vCPU registers values
     * to QEMU but also cause QEMU to write QEMU vCPU registers values to
     * vCPU implementation (e.g. Accelerator such as KVM) just before
     * resuming guest.
     *
     * Therefore, in order to make IOPort return value propagate to
     * guest EAX, we need to explicitly update QEMU EAX register value.
     */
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

static uint32_t vmport_guestrpc_status(X86CPU *cpu, uint16_t status)
{
    CPUX86State *env = &cpu->env;

    env->regs[R_ECX] = (uint32_t)((env->regs[R_ECX] & 0xffff) |
                                  ((uint32_t)status << 16));
    return env->regs[R_EAX];
}

static void vmport_guestrpc_reset_channel(VMPortState *s,
                                          VMPortGuestRPCChannel *channel)
{
    bool was_dnd = channel->state.open && channel->state.tclo &&
                   channel->state.tclo_identified &&
                   strcmp(channel->state.tclo_app, "toolbox-dnd") == 0;
    VMPortTcloMsg *msg;

    if (s) {
        vmport_tclo_rpc_fail(s, channel->state.tclo_inflight_rpc_id,
                             "TCLO channel closed/reset");
        vmport_tclo_rpc_fail(s, channel->state.tclo_reply_rpc_id,
                             "TCLO channel closed/reset");
    }

    while ((msg = g_queue_pop_head(&channel->tclo_queue)) != NULL) {
        if (s && msg->rpc_id != 0) {
            vmport_tclo_rpc_fail(s, msg->rpc_id, "TCLO channel closed/reset");
        }
        vmport_tclo_msg_free(msg);
    }
    g_free(channel->request);
    g_free(channel->reply);

    memset(channel, 0, sizeof(*channel));

    if (was_dnd && s && vmport_tclo_find_by_app(s, "toolbox-dnd") == NULL) {
        vmport_cp_v4_reset(s);
    }
}

static void vmport_guestrpc_reset_runtime(VMPortState *s)
{
    uint32_t i;
    char *gcmd;
    VMPortRunProgDoneEntry *rpd;

    for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
        vmport_guestrpc_reset_channel(s, &s->guestrpc[i]);
    }
    while ((gcmd = g_queue_pop_head(&vmport_tclo_global_pending)) != NULL) {
        g_free(gcmd);
    }
    while ((rpd = g_queue_pop_head(&s->run_prog_done)) != NULL) {
        vmport_run_prog_done_free(rpd);
    }
    if (s->tclo_rpcs) {
        GHashTableIter iter;
        gpointer key, value;
        g_hash_table_iter_init(&iter, s->tclo_rpcs);
        while (g_hash_table_iter_next(&iter, &key, &value)) {
            VMPortTcloRpc *rpc = value;
            if (!rpc->done) {
                rpc->done = true;
                g_free(rpc->error);
                rpc->error = g_strdup("VM reset");
            }
        }
    }

    memset(&s->guestrpc_runtime, 0, sizeof(s->guestrpc_runtime));
    s->guestrpc_runtime.next_cookie = 1;

    s->res_server_app[0] = '\0';
    s->guest_can_display_topology = false;
    s->guest_can_resolution_set = false;
    s->pending_res_active = false;
    s->pending_res_fallback = false;
    s->pending_res_restore = false;
    s->pending_res_restore_w = 0;
    s->pending_res_restore_h = 0;
    s->pending_res_nudge_w = 0;
    s->pending_res_nudge_h = 0;
    s->pending_res_nudge_until_us = 0;
    s->last_sent_res_w = 0;
    s->last_sent_res_h = 0;
    s->pending_res_retry_w = 0;
    s->pending_res_retry_h = 0;
    s->pending_res_retry_left = 0;
    s->last_h2g_text_hash = 0;
    s->last_h2g_text_len = 0;
    s->last_h2g_png_hash = 0;
    s->last_h2g_png_len = 0;
    g_clear_pointer(&s->v1_h2g_buf, g_free);
    s->v1_h2g_len = 0;
    s->v1_h2g_pos = 0;
    s->v1_h2g_ready = false;
    g_clear_pointer(&s->v1_g2h_buf, g_free);
    s->v1_g2h_len = 0;
    s->v1_g2h_pos = 0;
    vmport_cp_v4_reset(s);
}

static uint32_t vmport_guestrpc_next_cookie(VMPortState *s)
{
    uint32_t cookie = s->guestrpc_runtime.next_cookie;

    if (!cookie) {
        cookie = 1;
    }

    s->guestrpc_runtime.next_cookie = cookie + 1;
    if (!s->guestrpc_runtime.next_cookie) {
        s->guestrpc_runtime.next_cookie = 1;
    }

    return cookie;
}

static void vmport_guestrpc_sweep_channels(VMPortState *s, int64_t now)
{
    uint32_t i;

    for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
        VMPortGuestRPCChannel *channel = &s->guestrpc[i];

        if (channel->state.open &&
            now - channel->state.last_activity >=
            VMPORT_GUESTRPC_TIMEOUT_US) {
            vmport_guestrpc_reset_channel(s, channel);
        }
    }
}

static VMPortGuestRPCChannel *vmport_guestrpc_channel(VMPortState *s,
                                                       uint16_t id,
                                                       uint32_t cookie,
                                                       int64_t now)
{
    VMPortGuestRPCChannel *channel;

    if (id == 0 || id > VMPORT_GUESTRPC_MAX_CHANNELS) {
        return NULL;
    }

    channel = &s->guestrpc[id - 1];
    if (!channel->state.open ||
        (channel->state.uses_cookie && channel->state.cookie != cookie)) {
        return NULL;
    }

    channel->state.last_activity = now;
    return channel;
}

static bool vmport_guestrpc_debug_enabled(VMPortState *s)
{
    Object *vmvga;

    if (s->guestrpc_runtime.debug_resolved) {
        return s->guestrpc_runtime.debug_enabled;
    }

    if (g_strcmp0(getenv("VMPORT_DEBUG"), "1") == 0) {
        s->guestrpc_runtime.debug_enabled = true;
        s->guestrpc_runtime.debug_resolved = true;
        return true;
    }

    vmvga = object_resolve_path_type("", "vmware-svga", NULL);
    if (!vmvga) {
        return false;
    }

    s->guestrpc_runtime.debug_enabled =
        object_property_get_bool(vmvga, "debug", NULL);
    s->guestrpc_runtime.debug_resolved = true;

    return s->guestrpc_runtime.debug_enabled;
}

static const bool vmport_guestrpc_trace_rpc = true;

static GString *vmport_guestrpc_format_line(const char *prefix,
                                             const uint8_t *message,
                                             size_t size)
{
    GString *line = g_string_new(prefix);
    size_t i;
    size_t limit = MIN(size, (size_t)200);

    for (i = 0; i < limit; i++) {
        uint8_t c = message[i];

        switch (c) {
        case '\r':
            g_string_append(line, "\\r");
            break;
        case '\n':
            g_string_append(line, "\\n");
            break;
        case '\t':
            g_string_append(line, "\\t");
            break;
        default:
            if (c < 0x20 || c == 0x7f) {
                g_string_append_printf(line, "\\x%02x", c);
            } else {
                g_string_append_c(line, c);
            }
            break;
        }
    }
    if (size > limit) {
        g_string_append_printf(line, "...(%zuB)", size);
    }

    return line;
}

static void vmport_guestrpc_print_log(VMPortState *s,
                                        const uint8_t *message, size_t size)
{
    if (!vmport_guestrpc_debug_enabled(s)) {
        return;
    }

    GString *line = vmport_guestrpc_format_line("vmport-log: ",
                                                 message, size);

    fprintf(stderr, "%s\n", line->str);
    fflush(stderr);
    g_string_free(line, true);
}

static void vmport_guestrpc_print_rpc(VMPortState *s,
                                        const uint8_t *message, size_t size)
{
    if (!vmport_guestrpc_trace_rpc || !vmport_guestrpc_debug_enabled(s)) {
        return;
    }

    GString *line = vmport_guestrpc_format_line("vmport-rpc: ",
                                                 message, size);

    fprintf(stderr, "%s\n", line->str);
    fflush(stderr);
    g_string_free(line, true);
}

static void vmport_guestrpc_print_reply(VMPortState *s,
                                          const uint8_t *reply, size_t size)
{
    if (!vmport_guestrpc_trace_rpc || !vmport_guestrpc_debug_enabled(s)) {
        return;
    }

    GString *line = vmport_guestrpc_format_line("vmport-rpc-reply: ",
                                                 reply, size);

    fprintf(stderr, "%s\n", line->str);
    fflush(stderr);
    g_string_free(line, true);
}

static void vmport_guestrpc_set_reply_bytes(VMPortGuestRPCChannel *channel,
                                            uint8_t *reply, size_t size)
{
    g_free(channel->reply);
    channel->reply = reply;
    channel->state.reply_size = (uint32_t)size;
    channel->state.reply_pos = 0;
}

static void vmport_guestrpc_set_reply(VMPortGuestRPCChannel *channel,
                                       char *reply)
{
    size_t len = reply ? strlen(reply) : 0;

    vmport_guestrpc_set_reply_bytes(channel, (uint8_t *)reply, len);
}

/* =========================================================================
 * CopyPaste V4 + Legacy V1 <-> QemuClipboardPeer Bridge
 * ========================================================================= */

static void vmport_cp_v4_reset(VMPortState *s)
{
    s->cp_v4_ready = false;
    s->cp_v4_caps = 0;
    s->cp_poll_inflight = false;
    s->cp_poll_sent_us = 0;
    if (s->cp_poll_timer) {
        timer_del(s->cp_poll_timer);
    }
    g_clear_pointer(&s->cp_tx_buf, g_free);
    s->cp_tx_total = 0;
    s->cp_tx_offset = 0;
    s->cp_tx_session = 0;
    s->cp_tx_cmd = 0;

    g_clear_pointer(&s->cp_rx_buf, g_free);
    s->cp_rx_total = 0;
    s->cp_rx_offset = 0;
    s->cp_rx_session = 0;
    s->cp_rx_cmd = 0;
}

static void vmport_cp_v4_write_hdr(uint8_t *dst,
                                   uint32_t cmd,
                                   uint32_t session_id,
                                   uint32_t status,
                                   uint32_t p1, uint32_t p2,
                                   uint32_t p3, uint32_t p4,
                                   uint32_t binary_size,
                                   uint32_t payload_offset,
                                   uint32_t payload_size)
{
    stl_le_p(dst + 0,  cmd);
    stl_le_p(dst + 4,  DND_CP_MSG_TYPE_CP);
    stl_le_p(dst + 8,  DND_CP_MSG_SRC_CONTROLLER);
    stl_le_p(dst + 12, session_id);
    stl_le_p(dst + 16, status);
    stl_le_p(dst + 20, p1);
    stl_le_p(dst + 24, p2);
    stl_le_p(dst + 28, p3);
    stl_le_p(dst + 32, p4);
    stl_le_p(dst + 36, 0);
    stl_le_p(dst + 40, 0);
    stl_le_p(dst + 44, binary_size);
    stl_le_p(dst + 48, payload_offset);
    stl_le_p(dst + 52, payload_size);
}

static bool vmport_cp_v4_enqueue_packet(VMPortState *s,
                                        uint32_t cmd,
                                        uint32_t session_id,
                                        uint32_t status,
                                        uint32_t p1, uint32_t p2,
                                        uint32_t p3, uint32_t p4,
                                        uint32_t binary_size,
                                        uint32_t payload_offset,
                                        const uint8_t *payload,
                                        uint32_t payload_size)
{
    VMPortGuestRPCChannel *dnd_ch = vmport_tclo_find_by_app(s, "toolbox-dnd");
    size_t total_len;
    uint8_t *pkt;

    if (!dnd_ch || payload_size > VMPORT_CP_V4_MAX_PAYLOAD) {
        return false;
    }

    total_len = VMPORT_CP_CMD_PREFIX_LEN + VMPORT_CP_V4_HDR_SIZE + payload_size;
    if (total_len > VMPORT_GUESTRPC_MAX_MESSAGE) {
        return false;
    }

    pkt = g_malloc(total_len);
    memcpy(pkt, VMPORT_CP_CMD_PREFIX, VMPORT_CP_CMD_PREFIX_LEN);
    vmport_cp_v4_write_hdr(pkt + VMPORT_CP_CMD_PREFIX_LEN,
                           cmd, session_id, status,
                           p1, p2, p3, p4,
                           binary_size, payload_offset, payload_size);
    if (payload_size > 0 && payload != NULL) {
        memcpy(pkt + VMPORT_CP_CMD_PREFIX_LEN + VMPORT_CP_V4_HDR_SIZE,
               payload, payload_size);
    }

    vmport_tclo_channel_enqueue_bytes(dnd_ch, pkt, total_len);
    g_free(pkt);
    return true;
}

static bool vmport_cp_v4_send_next_chunk(VMPortState *s)
{
    uint32_t remain;
    uint32_t chunk;
    bool ok;

    if (!s->cp_tx_buf || s->cp_tx_offset >= s->cp_tx_total) {
        g_clear_pointer(&s->cp_tx_buf, g_free);
        s->cp_tx_total = 0;
        s->cp_tx_offset = 0;
        return false;
    }

    remain = s->cp_tx_total - s->cp_tx_offset;
    chunk = MIN(remain, VMPORT_CP_V4_MAX_PAYLOAD);

    ok = vmport_cp_v4_enqueue_packet(s, s->cp_tx_cmd, s->cp_tx_session,
                                     DND_CP_MSG_STATUS_SUCCESS,
                                     4, 0, 0, 0,
                                     s->cp_tx_total, s->cp_tx_offset,
                                     s->cp_tx_buf + s->cp_tx_offset, chunk);
    if (!ok) {
        g_clear_pointer(&s->cp_tx_buf, g_free);
        s->cp_tx_total = 0;
        s->cp_tx_offset = 0;
        return false;
    }

    s->cp_tx_offset += chunk;
    if (s->cp_tx_offset >= s->cp_tx_total) {
        g_clear_pointer(&s->cp_tx_buf, g_free);
        s->cp_tx_total = 0;
        s->cp_tx_offset = 0;
    }
    return true;
}

static uint8_t *vmport_cp_serialize_clip(const uint8_t *text_utf8,
                                         uint32_t text_len,
                                         const uint8_t *png_data,
                                         uint32_t png_len,
                                         uint32_t *out_len)
{
    GByteArray *arr = g_byte_array_new();
    uint8_t tmp4[4];
    uint8_t flag;
    uint32_t fmt;

    /* uint32 maxFmt (CPFORMAT_SERIALIZE_MAX = 7 -> formats 1..6) */
    stl_le_p(tmp4, CPFORMAT_SERIALIZE_MAX);
    g_byte_array_append(arr, tmp4, 4);

    for (fmt = 1; fmt < CPFORMAT_SERIALIZE_MAX; fmt++) {
        if (fmt == CPFORMAT_TEXT && text_utf8 != NULL && text_len > 0) {
            /* CPFORMAT_TEXT must be NUL-terminated UTF-8. */
            bool has_nul = (text_utf8[text_len - 1] == '\0');
            uint32_t wire_len = has_nul ? text_len : (text_len + 1u);

            flag = 1;
            g_byte_array_append(arr, &flag, 1);
            stl_le_p(tmp4, wire_len);
            g_byte_array_append(arr, tmp4, 4);
            g_byte_array_append(arr, text_utf8, text_len);
            if (!has_nul) {
                uint8_t nul = 0;
                g_byte_array_append(arr, &nul, 1);
            }
        } else if (fmt == CPFORMAT_IMG_PNG && png_data != NULL && png_len > 0) {
            flag = 1;
            g_byte_array_append(arr, &flag, 1);
            stl_le_p(tmp4, png_len);
            g_byte_array_append(arr, tmp4, 4);
            g_byte_array_append(arr, png_data, png_len);
        } else {
            flag = 0;
            g_byte_array_append(arr, &flag, 1);
            stl_le_p(tmp4, 0);
            g_byte_array_append(arr, tmp4, 4);
        }
    }

    /* Bool changed = TRUE (1 byte) */
    flag = 1;
    g_byte_array_append(arr, &flag, 1);

    *out_len = arr->len;
    return g_byte_array_free(arr, FALSE);
}

static uint8_t *vmport_normalize_crlf_to_lf(const uint8_t *src, size_t len,
                                            uint32_t *out_len)
{
    uint8_t *dst = g_malloc(len + 1);
    size_t i, j = 0;

    for (i = 0; i < len; i++) {
        if (src[i] == '\r' && i + 1 < len && src[i + 1] == '\n') {
            continue;
        }
        dst[j++] = src[i];
    }
    dst[j] = '\0';
    *out_len = (uint32_t)j;
    return dst;
}

static void vmport_cp_publish_guest_clip(VMPortState *s,
                                         const uint8_t *text_raw,
                                         uint32_t text_raw_len,
                                         const uint8_t *png_data,
                                         uint32_t png_len)
{
    uint8_t *norm_text = NULL;
    uint32_t norm_len = 0;
    bool publish_text = false;
    bool publish_png = false;

    if (text_raw != NULL && text_raw_len > 0) {
        size_t clean_len = text_raw_len;
        while (clean_len > 0 && text_raw[clean_len - 1] == '\0') {
            clean_len--;
        }
        if (clean_len > 0) {
            norm_text = vmport_normalize_crlf_to_lf(text_raw, clean_len,
                                                    &norm_len);
            uint64_t h = vmport_fnv1a_64(norm_text, norm_len);
            if (!(norm_len == s->last_h2g_text_len &&
                  h == s->last_h2g_text_hash)) {
                publish_text = true;
            }
        }
    }

    if (png_data != NULL && png_len >= 8 &&
        memcmp(png_data, "\x89PNG\r\n\x1a\n", 8) == 0) {
        uint64_t h = vmport_fnv1a_64(png_data, png_len);
        if (!(png_len == s->last_h2g_png_len && h == s->last_h2g_png_hash)) {
            publish_png = true;
        }
    }

    if ((publish_text || publish_png) && s->cbpeer_registered) {
        g_autoptr(QemuClipboardInfo) info =
            qemu_clipboard_info_new(&s->cbpeer,
                                    QEMU_CLIPBOARD_SELECTION_CLIPBOARD);
        if (publish_text) {
            qemu_clipboard_set_data(&s->cbpeer, info,
                                    QEMU_CLIPBOARD_TYPE_TEXT,
                                    norm_len, norm_text, false);
        }
        if (publish_png) {
            qemu_clipboard_set_data(&s->cbpeer, info,
                                    QEMU_CLIPBOARD_TYPE_IMAGE_PNG,
                                    png_len, png_data, false);
        }
        if (vmport_guestrpc_debug_enabled(s)) {
            fprintf(stderr,
                    "vmport-cp: guest->host clipboard published "
                    "(text=%uB png=%uB)\n",
                    publish_text ? norm_len : 0u,
                    publish_png ? png_len : 0u);
        }
        qemu_clipboard_update(info);
    }

    g_free(norm_text);
}

static void vmport_cp_v4_unserialize_and_publish(VMPortState *s,
                                                 const uint8_t *buf,
                                                 uint32_t len)
{
    uint32_t max_fmt;
    uint32_t fmt;
    size_t pos = 0;
    const uint8_t *text_ptr = NULL;
    uint32_t text_len = 0;
    const uint8_t *png_ptr = NULL;
    uint32_t png_len = 0;
    bool changed = true;

    if (!buf || len < 4) {
        return;
    }

    max_fmt = ldl_le_p(buf);
    pos = 4;
    if (max_fmt < 2 || max_fmt > 64) {
        return;
    }

    for (fmt = 1; fmt < max_fmt; fmt++) {
        uint8_t exists;
        uint32_t sz;

        if (pos + 5 > len) {
            return;
        }
        exists = buf[pos];
        sz = ldl_le_p(buf + pos + 1);
        pos += 5;

        if (exists && sz > 0) {
            if (sz > len - pos) {
                return;
            }
            if (fmt == CPFORMAT_TEXT) {
                text_ptr = buf + pos;
                text_len = sz;
            } else if (fmt == CPFORMAT_IMG_PNG) {
                png_ptr = buf + pos;
                png_len = sz;
            }
            pos += sz;
        }
    }

    if (pos + 1 == len) {
        changed = (buf[pos] != 0);
    }

    if (!changed) {
        return;
    }

    if (text_ptr != NULL || png_ptr != NULL) {
        vmport_cp_publish_guest_clip(s, text_ptr, text_len, png_ptr, png_len);
    }
}

static void vmport_cp_v4_dispatch(VMPortState *s,
                                  uint32_t cmd,
                                  uint32_t session_id,
                                  uint32_t p1, uint32_t p2, uint32_t p3,
                                  const uint8_t *binary,
                                  uint32_t binary_size)
{
    (void)p1;
    (void)p2;

    if (vmport_guestrpc_debug_enabled(s) &&
        !(cmd == CP_CMD_SEND_CLIPBOARD && binary_size <= 64)) {
        fprintf(stderr,
                "vmport-cp-v4: rx cmd=%u session=%u p3=0x%x binary=%uB\n",
                cmd, session_id, p3, binary_size);
    }

    switch (cmd) {
    case DNDCP_CMD_PING: {
        uint32_t host_caps = DND_CP_CAP_VALID | DND_CP_CAP_CP |
                             DND_CP_CAP_PLAIN_TEXT_CP | DND_CP_CAP_IMAGE_CP |
                             DND_CP_CAP_BIG_BUFFER;
        uint32_t resolved = (p3 & host_caps) | DND_CP_CAP_VALID;

        s->cp_v4_ready = true;
        s->cp_v4_caps = resolved;
        s->cp_poll_inflight = false;
        s->cp_focus_last = qemu_host_focus_is_active();

        vmport_cp_v4_enqueue_packet(s, DNDCP_CMD_PING_REPLY, 0,
                                    DND_CP_MSG_STATUS_SUCCESS,
                                    4, 0, resolved, 0,
                                    0, 0, NULL, 0);
        if (s->cp_poll_timer) {
            if (s->cp_focus_last) {
                timer_mod(s->cp_poll_timer,
                          qemu_clock_get_ms(QEMU_CLOCK_REALTIME) +
                          VMPORT_CP_POLL_MS);
            } else {
                timer_del(s->cp_poll_timer);
            }
        }
        break;
    }

    case DNDCP_CMD_REQUEST_NEXT:
        vmport_cp_v4_send_next_chunk(s);
        break;

    case CP_CMD_SEND_CLIPBOARD:
        s->cp_poll_inflight = false;
        if (binary != NULL && binary_size > 0) {
            vmport_cp_v4_unserialize_and_publish(s, binary, binary_size);
        }
        break;

    default:
        break;
    }
}

static void vmport_cp_v4_handle_rx(VMPortState *s,
                                   const uint8_t *packet,
                                   size_t packet_size)
{
    uint32_t cmd, session_id, p1, p2, p3;
    uint32_t binary_size, payload_offset, payload_size;

    if (!vmport_cp_enabled() || packet_size < VMPORT_CP_V4_HDR_SIZE ||
        packet_size > VMPORT_CP_V4_MAX_PACKET) {
        return;
    }

    cmd            = ldl_le_p(packet + 0);
    session_id     = ldl_le_p(packet + 12);
    p1             = ldl_le_p(packet + 20);
    p2             = ldl_le_p(packet + 24);
    p3             = ldl_le_p(packet + 28);
    binary_size    = ldl_le_p(packet + 44);
    payload_offset = ldl_le_p(packet + 48);
    payload_size   = ldl_le_p(packet + 52);

    if (payload_size > VMPORT_CP_V4_MAX_PAYLOAD ||
        VMPORT_CP_V4_HDR_SIZE + payload_size != packet_size ||
        binary_size > VMPORT_CP_V4_MAX_BINARY ||
        payload_offset > binary_size ||
        payload_size > binary_size - payload_offset) {
        return;
    }

    if (binary_size <= VMPORT_CP_V4_MAX_PAYLOAD) {
        if (payload_offset != 0 || payload_size != binary_size) {
            return;
        }
        vmport_cp_v4_dispatch(s, cmd, session_id, p1, p2, p3,
                              binary_size ? (packet + VMPORT_CP_V4_HDR_SIZE) : NULL,
                              binary_size);
        return;
    }

    /* Multi-packet reassembly */
    if (payload_offset == 0) {
        g_clear_pointer(&s->cp_rx_buf, g_free);
        s->cp_rx_buf = g_try_malloc(binary_size);
        if (!s->cp_rx_buf) {
            s->cp_rx_total = 0;
            s->cp_rx_offset = 0;
            return;
        }
        s->cp_rx_total = binary_size;
        s->cp_rx_offset = 0;
        s->cp_rx_session = session_id;
        s->cp_rx_cmd = cmd;
    } else if (!s->cp_rx_buf ||
               s->cp_rx_session != session_id ||
               s->cp_rx_total != binary_size ||
               s->cp_rx_offset != payload_offset) {
        g_clear_pointer(&s->cp_rx_buf, g_free);
        s->cp_rx_total = 0;
        s->cp_rx_offset = 0;
        return;
    }

    memcpy(s->cp_rx_buf + s->cp_rx_offset,
           packet + VMPORT_CP_V4_HDR_SIZE, payload_size);
    s->cp_rx_offset += payload_size;

    if (s->cp_rx_offset < s->cp_rx_total) {
        vmport_cp_v4_enqueue_packet(s, DNDCP_CMD_REQUEST_NEXT,
                                    s->cp_rx_session,
                                    DND_CP_MSG_STATUS_SUCCESS,
                                    s->cp_rx_cmd, s->cp_rx_total,
                                    s->cp_rx_offset, 0,
                                    0, 0, NULL, 0);
        return;
    }

    vmport_cp_v4_dispatch(s, s->cp_rx_cmd, s->cp_rx_session, 0, 0, 0,
                          s->cp_rx_buf, s->cp_rx_total);
    g_clear_pointer(&s->cp_rx_buf, g_free);
    s->cp_rx_total = 0;
    s->cp_rx_offset = 0;
}

static void vmport_cp_v4_send_host_clip(VMPortState *s,
                                        const uint8_t *text_utf8,
                                        uint32_t text_len,
                                        const uint8_t *png_data,
                                        uint32_t png_len)
{
    uint8_t *serialized;
    uint32_t serialized_len = 0;

    if (text_utf8 != NULL && text_len > 0) {
        uint32_t norm_len = 0;
        uint8_t *norm = vmport_normalize_crlf_to_lf(text_utf8, text_len,
                                                    &norm_len);
        s->last_h2g_text_hash = vmport_fnv1a_64(norm, norm_len);
        s->last_h2g_text_len = norm_len;
        g_free(norm);

        /* Also mirror into legacy V1 buffer for old guests. */
        uint32_t v1_len = MIN(text_len, VMPORT_V1_MAX_SEL_LEN);
        g_free(s->v1_h2g_buf);
        s->v1_h2g_buf = g_memdup2(text_utf8, v1_len);
        s->v1_h2g_len = v1_len;
        s->v1_h2g_pos = 0;
        s->v1_h2g_ready = true;
    }

    if (png_data != NULL && png_len > 0) {
        s->last_h2g_png_hash = vmport_fnv1a_64(png_data, png_len);
        s->last_h2g_png_len = png_len;
    }

    if (!s->cp_v4_ready || !vmport_cp_enabled()) {
        return;
    }

    serialized = vmport_cp_serialize_clip(text_utf8, text_len,
                                          png_data, png_len,
                                          &serialized_len);
    if (!serialized || serialized_len == 0 ||
        serialized_len > VMPORT_CP_V4_MAX_BINARY) {
        g_free(serialized);
        return;
    }

    s->cp_session_id++;
    if (s->cp_session_id == 0) {
        s->cp_session_id = 1;
    }

    if (vmport_guestrpc_debug_enabled(s)) {
        fprintf(stderr,
                "vmport-cp: host->guest push session=%u text=%uB png=%uB "
                "wire=%uB\n",
                s->cp_session_id, text_len, png_len, serialized_len);
    }

    if (serialized_len <= VMPORT_CP_V4_MAX_PAYLOAD) {
        vmport_cp_v4_enqueue_packet(s, CP_CMD_RECV_CLIPBOARD, s->cp_session_id,
                                    DND_CP_MSG_STATUS_SUCCESS,
                                    4, 0, 0, 0,
                                    serialized_len, 0,
                                    serialized, serialized_len);
        g_free(serialized);
    } else {
        g_free(s->cp_tx_buf);
        s->cp_tx_buf = serialized;
        s->cp_tx_total = serialized_len;
        s->cp_tx_offset = 0;
        s->cp_tx_session = s->cp_session_id;
        s->cp_tx_cmd = CP_CMD_RECV_CLIPBOARD;
        vmport_cp_v4_send_next_chunk(s);
    }
}

static bool vmport_cp_request_clipboard_once(VMPortState *s)
{
    VMPortGuestRPCChannel *dnd_ch;
    int64_t now;

    dnd_ch = vmport_tclo_find_by_app(s, "toolbox-dnd");
    if (!dnd_ch) {
        vmport_cp_v4_reset(s);
        return false;
    }

    now = g_get_monotonic_time();
    if (s->cp_poll_inflight &&
        now - s->cp_poll_sent_us >= VMPORT_CP_POLL_TIMEOUT_US) {
        s->cp_poll_inflight = false;
    }

    if (!s->cp_poll_inflight &&
        s->cp_tx_buf == NULL &&
        s->cp_rx_buf == NULL &&
        dnd_ch->state.tclo_inflight_rpc_id == 0 &&
        dnd_ch->state.tclo_reply_rpc_id == 0 &&
        g_queue_is_empty(&dnd_ch->tclo_queue)) {
        s->cp_session_id++;
        if (s->cp_session_id == 0) {
            s->cp_session_id = 1;
        }
        if (vmport_cp_v4_enqueue_packet(s, CP_CMD_REQUEST_CLIPBOARD,
                                        s->cp_session_id,
                                        DND_CP_MSG_STATUS_SUCCESS,
                                        4, 0, 0, 0,
                                        0, 0, NULL, 0)) {
            s->cp_poll_inflight = true;
            s->cp_poll_sent_us = now;
        }
    }

    return true;
}

static void vmport_cp_poll_cb(void *opaque)
{
    VMPortState *s = opaque;

    if (!s->cp_v4_ready || !vmport_cp_enabled()) {
        return;
    }

    if (!qemu_host_focus_is_active()) {
        if (s->cp_poll_timer) {
            timer_del(s->cp_poll_timer);
        }
        if (s->cp_focus_last) {
            s->cp_focus_last = false;
            vmport_cp_request_clipboard_once(s);
        }
        return;
    }

    s->cp_focus_last = true;
    if (!vmport_cp_request_clipboard_once(s)) {
        return;
    }

    timer_mod(s->cp_poll_timer,
              qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + VMPORT_CP_POLL_MS);
}

/* Called on BQL main loop when host window focus changes. */
static void vmport_cp_focus_bh_cb(void *opaque)
{
    VMPortState *s = opaque;
    bool focused = qemu_host_focus_is_active();

    if (!s->cp_v4_ready || !vmport_cp_enabled()) {
        s->cp_focus_last = focused;
        return;
    }

    if (focused) {
        /* Focus returned: immediately sync guest clipboard and resume 1 Hz poll. */
        s->cp_focus_last = true;
        if (s->cp_poll_timer) {
            vmport_cp_poll_cb(s);
        }
    } else {
        /*
         * Focus lost: stop periodic polling (0 Hz while unfocused), and do one
         * final guest clipboard pull so anything copied right before switching
         * out is synced to the host clipboard.
         */
        if (s->cp_poll_timer) {
            timer_del(s->cp_poll_timer);
        }
        if (s->cp_focus_last) {
            s->cp_focus_last = false;
            vmport_cp_request_clipboard_once(s);
        }
    }
}

/* May be called from AppKit main thread without BQL. */
static void vmport_cp_focus_cb(void *opaque, bool focused)
{
    VMPortState *s = opaque;

    (void)focused;
    if (s && s->cp_focus_bh) {
        qemu_bh_schedule(s->cp_focus_bh);
    }
}

static void vmport_clipboard_notify(Notifier *notifier, void *data)
{
    VMPortState *s = container_of(notifier, VMPortState, cbpeer.notifier);
    QemuClipboardNotify *notify = data;
    QemuClipboardInfo *info;

    if (notify->type != QEMU_CLIPBOARD_UPDATE_INFO) {
        return;
    }

    info = notify->info;
    if (!info || info->owner == &s->cbpeer ||
        info->selection != QEMU_CLIPBOARD_SELECTION_CLIPBOARD) {
        return;
    }

    /* Coexist peacefully with qemu-vdagent: never echo another guest agent. */
    if (info->owner && g_strcmp0(info->owner->name, "vdagent") == 0) {
        return;
    }

    if (!vmport_cp_enabled() || !s->cp_v4_ready) {
        return;
    }

    if (info->types[QEMU_CLIPBOARD_TYPE_TEXT].available) {
        QemuClipboardContent *t = &info->types[QEMU_CLIPBOARD_TYPE_TEXT];
        if (t->data != NULL && t->size > 0) {
            uint32_t max_txt = VMPORT_CP_V4_MAX_BINARY - 256u;
            vmport_cp_v4_send_host_clip(s, t->data, MIN(t->size, max_txt),
                                        NULL, 0);
        } else if (!t->requested) {
            qemu_clipboard_request(info, QEMU_CLIPBOARD_TYPE_TEXT);
        }
        return;
    }

    if ((s->cp_v4_caps & DND_CP_CAP_IMAGE_CP) &&
        info->types[QEMU_CLIPBOARD_TYPE_IMAGE_PNG].available) {
        QemuClipboardContent *p = &info->types[QEMU_CLIPBOARD_TYPE_IMAGE_PNG];
        if (p->data != NULL && p->size > 0 &&
            p->size <= VMPORT_CP_V4_MAX_BINARY - 256u) {
            vmport_cp_v4_send_host_clip(s, NULL, 0, p->data, p->size);
        } else if (!p->requested) {
            qemu_clipboard_request(info, QEMU_CLIPBOARD_TYPE_IMAGE_PNG);
        }
    }
}

static void vmport_clipboard_request(QemuClipboardInfo *info,
                                     QemuClipboardType type)
{
    /* Guest clipboard payloads are populated eagerly before
     * qemu_clipboard_update(), so lazy requests need no extra round-trip. */
    (void)info;
    (void)type;
}

/* =========================================================================
 * GuestInfo & TCLO / RPCI Protocol Engine
 * ========================================================================= */

static uint32_t vmport_host_refresh_hz;

static const char *vmport_guestrpc_guestinfo_override(const char *key)
{
    static char host_hz_buf[16];
    static char max_hz_buf[16];

    if (vmport_guestrpc_enable_vm3d_logging) {
        if (!strcmp(key, "guestinfo.svga.wddm.miniportLogging") ||
            !strcmp(key, "guestinfo.svga.wddm.usermodeLogging") ||
            !strcmp(key, "guestinfo.svga.wddm.verboseTopologyLogging")) {
            return "TRUE";
        }

        if (g_str_has_prefix(key, "guestinfo.loglevel.vm3d.")) {
            return "9";
        }
    }

    if (!strcmp(key, "guestinfo.svga.wddm.buildType")) {
        return "release";
    }

    /*
     * Host-side WDDM VSync pacing controls queried by vm3dmp.sys on boot via
     * guestinfo.svga.wddm.*:
     *
     * - vsyncDefaultHz: defaults to the host display's nominal refresh rate
     *   detected by ui/cocoa.m (e.g. 120 Hz on ProMotion, 75 Hz / 60 Hz on
     *   fixed-rate displays); explicit VMVGA_VSYNC_HZ always overrides.
     * - vsyncMaxHz: explicit VMVGA_VSYNC_MAX_HZ override, or automatically
     *   raised to match effective default Hz whenever > 120 Hz (driver built-in
     *   default is 120 Hz).
     * - vsyncThread: defaults to FALSE because vm3dmp.sys 9.17.11.4/.5's QPC
     *   thread contains an inverted wait condition that busy-spins 1 full vCPU
     *   (~100% host core) at idle. Still overridable via VMVGA_VSYNC_THREAD=TRUE.
     * - vsyncToleranceFactor: defaults to 128 (128/128 = 1.000x) to eliminate
     *   the driver's 122/128 (+4.9%) fast bias; overridable via
     *   VMVGA_VSYNC_TOLERANCE.
     */
    if (!strcmp(key, "guestinfo.svga.wddm.vsyncDefaultHz")) {
        const char *v = g_getenv("VMVGA_VSYNC_HZ");
        if (v != NULL && v[0] != '\0') {
            return v;
        }
        uint32_t hz = vmport_runtime_get_effective_vsync_hz();
        if (hz >= 24 && hz <= 240) {
            snprintf(host_hz_buf, sizeof(host_hz_buf), "%u", hz);
            return host_hz_buf;
        }
    }
    if (!strcmp(key, "guestinfo.svga.wddm.vsyncMaxHz")) {
        const char *v = g_getenv("VMVGA_VSYNC_MAX_HZ");
        if (v != NULL && v[0] != '\0') {
            return v;
        }
        uint32_t eff_hz = vmport_runtime_get_effective_vsync_hz();
        const char *env_hz = g_getenv("VMVGA_VSYNC_HZ");
        if (env_hz != NULL && env_hz[0] != '\0') {
            unsigned long parsed = strtoul(env_hz, NULL, 10);
            if (parsed >= 24 && parsed <= 240) {
                eff_hz = (uint32_t)parsed;
            }
        }
        if (eff_hz > 120 && eff_hz <= 240) {
            snprintf(max_hz_buf, sizeof(max_hz_buf), "%u", eff_hz);
            return max_hz_buf;
        }
    }
    if (!strcmp(key, "guestinfo.svga.wddm.vsyncThread")) {
        const char *v = g_getenv("VMVGA_VSYNC_THREAD");
        if (v != NULL && v[0] != '\0') {
            return v;
        }
        return "FALSE";
    }
    if (!strcmp(key, "guestinfo.svga.wddm.vsyncToleranceFactor")) {
        const char *v = g_getenv("VMVGA_VSYNC_TOLERANCE");
        if (v != NULL && v[0] != '\0') {
            return v;
        }
        return "128";
    }
    if (!strcmp(key, "guestinfo.svga.wddm.hostVsyncIrq")) {
        const char *v = g_getenv("VMVGA_HOST_VSYNC_IRQ");
        if (v != NULL && v[0] != '\0') {
            return v;
        }
        return "1";
    }

    return NULL;
}

static bool vmport_tclo_channel_owns_res(VMPortState *s,
                                         VMPortGuestRPCChannel *channel)
{
    if (s->res_server_app[0] != '\0') {
        return channel->state.tclo_identified &&
               strcmp(channel->state.tclo_app, s->res_server_app) == 0;
    }
    if (channel->state.tclo_identified) {
        return strcmp(channel->state.tclo_app, "toolbox") == 0;
    }
    return true;
}

static void vmport_tclo_dequeue_reply(VMPortState *s,
                                      VMPortGuestRPCChannel *channel)
{
    VMPortTcloMsg *msg;

    channel->state.tclo_reply_rpc_id = 0;

    if (!channel->state.tclo_reset_sent) {
        channel->state.tclo_reset_sent = true;
        vmport_guestrpc_set_reply(channel, g_strdup("reset"));
        if (vmport_guestrpc_debug_enabled(s)) {
            fprintf(stderr, "vmport-tclo: host sends \"reset\"\n");
        }
        return;
    }

    msg = g_queue_pop_head(&channel->tclo_queue);
    if (msg != NULL) {
        bool is_cp_poll = (msg->rpc_id == 0 &&
                           msg->size == VMPORT_CP_CMD_PREFIX_LEN + VMPORT_CP_V4_HDR_SIZE &&
                           memcmp(msg->data, VMPORT_CP_CMD_PREFIX,
                                  VMPORT_CP_CMD_PREFIX_LEN) == 0 &&
                           ldl_le_p(msg->data + VMPORT_CP_CMD_PREFIX_LEN) ==
                               CP_CMD_REQUEST_CLIPBOARD);
        channel->state.tclo_last_was_cp_poll = is_cp_poll;
        channel->state.tclo_reply_rpc_id = msg->rpc_id;
        vmport_guestrpc_set_reply_bytes(channel, msg->data, msg->size);
        msg->data = NULL;
        g_free(msg);
        if (vmport_guestrpc_debug_enabled(s) && !is_cp_poll) {
            GString *line = vmport_guestrpc_format_line(
                "vmport-tclo: host sends: ", channel->reply,
                channel->state.reply_size);
            fprintf(stderr, "%s\n", line->str);
            g_string_free(line, true);
        }
        return;
    }

    /* Drain legacy global queue onto "toolbox" (or unidentified) channel. */
    if (!g_queue_is_empty(&vmport_tclo_global_pending) &&
        (!channel->state.tclo_identified ||
         strcmp(channel->state.tclo_app, "toolbox") == 0)) {
        char *gcmd = g_queue_pop_head(&vmport_tclo_global_pending);
        vmport_guestrpc_set_reply(channel, gcmd);
        if (vmport_guestrpc_debug_enabled(s)) {
            fprintf(stderr, "vmport-tclo[%s]: host sends \"%s\"\n",
                    channel->state.tclo_app[0] ? channel->state.tclo_app : "?",
                    gcmd);
        }
        return;
    }

    /* Coalesced dynamic resolution change for the resolution-server channel. */
    if (s->pending_res_active && vmport_tclo_channel_owns_res(s, channel)) {
        uint32_t cur_w = 0, cur_h = 0;
        if (!s->pending_res_fallback && s->screen_size_func &&
            s->screen_size_func(s->screen_size_opaque, &cur_w, &cur_h) &&
            cur_w == s->pending_res_w && cur_h == s->pending_res_h) {
            s->pending_res_active = false;
            s->pending_res_retry_left = 0;
            vmport_guestrpc_set_reply_bytes(channel, NULL, 0);
            return;
        }
        char *cmd;
        bool use_topo = s->guest_can_display_topology &&
                        !s->pending_res_fallback &&
                        g_strcmp0(getenv("VMPORT_RES_CMD"),
                                  "Resolution_Set") != 0;

        if (use_topo) {
            cmd = g_strdup_printf("DisplayTopology_Set 1 , 0 0 %u %u",
                                  s->pending_res_w, s->pending_res_h);
        } else {
            cmd = g_strdup_printf("Resolution_Set %u %u",
                                  s->pending_res_w, s->pending_res_h);
        }
        s->last_sent_res_w = s->pending_res_w;
        s->last_sent_res_h = s->pending_res_h;
        s->pending_res_active = false;
        s->pending_res_fallback = false;
        channel->state.tclo_last_was_topo = use_topo;
        channel->state.tclo_last_was_res = true;

        vmport_guestrpc_set_reply(channel, cmd);
        fprintf(stderr, "vmport-tclo[%s]: host sends \"%s\"\n",
                channel->state.tclo_app[0] ? channel->state.tclo_app : "?",
                cmd);
        return;
    }

    vmport_guestrpc_set_reply_bytes(channel, NULL, 0);
}

static void vmport_tclo_on_guest_identified(VMPortState *s,
                                            VMPortGuestRPCChannel *channel,
                                            const char *app)
{
    g_strlcpy(channel->state.tclo_app, app, sizeof(channel->state.tclo_app));
    channel->state.tclo_identified = true;
    channel->state.tclo_identified_at = g_get_monotonic_time();

    fprintf(stderr, "vmport-tclo: channel identified as \"%s\"\n",
            channel->state.tclo_app);

    /* If a newer desktop session opens toolbox-dnd, reset V4 state cleanly. */
    if (strcmp(channel->state.tclo_app, "toolbox-dnd") == 0) {
        vmport_cp_v4_reset(s);
        if (!s->pending_res_active && s->pending_res_retry_left > 0 &&
            s->pending_res_retry_w > 0 && s->pending_res_retry_h > 0) {
            uint32_t cur_w = 0, cur_h = 0;
            if (!s->screen_size_func ||
                !s->screen_size_func(s->screen_size_opaque, &cur_w, &cur_h) ||
                cur_w != s->pending_res_retry_w ||
                cur_h != s->pending_res_retry_h) {
                s->pending_res_w = s->pending_res_retry_w;
                s->pending_res_h = s->pending_res_retry_h;
                s->pending_res_active = true;
                s->pending_res_fallback = false;
                s->pending_res_retry_left--;
            } else {
                s->pending_res_retry_left = 0;
            }
        }
    }

    /* Standard VMware Tools startup handshake:
     * 1. Ask the channel to register all plugin capabilities.
     * 2. Push initial Set_Option configuration for this service container. */
    vmport_tclo_channel_enqueue_str(channel, "Capabilities_Register");

    if (strcmp(channel->state.tclo_app, "toolbox") == 0) {
        vmport_tclo_channel_enqueue_str(
            channel, "Set_Option time.synchronize.tools.startup.backward 1");
        vmport_tclo_channel_enqueue_str(
            channel, "Set_Option time.synchronize.tools.startup 1");
        vmport_tclo_channel_enqueue_str(
            channel, "Set_Option time.synchronize.tools.slewCorrection 1");
        vmport_tclo_channel_enqueue_str(channel, "Set_Option synctime 1");
        vmport_tclo_channel_enqueue_str(channel, "Set_Option broadcastIP 1");
    } else if (strcmp(channel->state.tclo_app, "toolbox-dnd") == 0) {
        vmport_tclo_channel_enqueue_str(
            channel,
            vmport_cp_enabled() ? "Set_Option copypaste 1"
                                : "Set_Option copypaste 0");
        vmport_tclo_channel_enqueue_str(channel, "Set_Option enableDnD 0");
    }
}

static bool vmport_ip_is_preferred(const char *ip)
{
    if (!ip || ip[0] == '\0') {
        return false;
    }
    if (strcmp(ip, "0.0.0.0") == 0 || strcmp(ip, "unknown") == 0) {
        return false;
    }
    if (g_str_has_prefix(ip, "127.") || g_str_has_prefix(ip, "169.254.")) {
        return false;
    }
    return true;
}

static void vmport_guestrpc_handle_set_guest_info(VMPortState *s,
                                                  VMPortGuestRPCChannel *channel)
{
    const uint8_t *buf = channel->request;
    size_t len = channel->state.request_size;
    size_t pos = strlen("SetGuestInfo");
    unsigned int info_type = 0;
    bool have_digits = false;
    const uint8_t *payload;
    size_t payload_len;

    while (pos < len && buf[pos] == ' ') {
        pos++;
    }
    while (pos < len && buf[pos] >= '0' && buf[pos] <= '9') {
        info_type = info_type * 10u + (unsigned int)(buf[pos] - '0');
        have_digits = true;
        pos++;
    }
    if (!have_digits || pos >= len || buf[pos] != ' ') {
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
        return;
    }
    pos++; /* skip single delimiter space */
    payload = buf + pos;
    payload_len = len - pos;

    /* Reject XDR V2/V3 NIC payloads so open-vm-tools falls back immediately
     * to GuestNicInfoV1 (type 2), which has a fixed, simple binary layout. */
    if (info_type == 9 || info_type == 10) {
        vmport_guestrpc_set_reply(channel, g_strdup("0 Unknown command"));
        return;
    }

    if (info_type == 2) { /* INFO_IPADDRESS */
        if (payload_len >= 4 + VMPORT_GUESTINFO_V1_ENTRY_SIZE) {
            uint32_t num_nics = ldl_le_p(payload);
            uint32_t max_nics = (uint32_t)((payload_len - 4) /
                                           VMPORT_GUESTINFO_V1_ENTRY_SIZE);
            uint32_t n;
            char primary_ip[VMPORT_GUESTINFO_V1_IP_SIZE + 1] = { 0 };
            char fallback_ip[VMPORT_GUESTINFO_V1_IP_SIZE + 1] = { 0 };
            GString *nics_str = g_string_new("");

            num_nics = MIN(num_nics, MIN(max_nics, VMPORT_GUESTINFO_V1_MAX_NICS));
            for (n = 0; n < num_nics; n++) {
                const uint8_t *ent = payload + 4 +
                                     (size_t)n * VMPORT_GUESTINFO_V1_ENTRY_SIZE;
                uint32_t num_ips = MIN(ldl_le_p(ent),
                                       VMPORT_GUESTINFO_V1_MAX_IPS);
                char mac[VMPORT_GUESTINFO_V1_MAC_SIZE + 1];
                uint32_t j;

                memcpy(mac, ent + 4, VMPORT_GUESTINFO_V1_MAC_SIZE);
                mac[VMPORT_GUESTINFO_V1_MAC_SIZE] = '\0';
                if (nics_str->len > 0) {
                    g_string_append_c(nics_str, ';');
                }
                g_string_append_printf(nics_str, "%s=", mac);

                for (j = 0; j < num_ips; j++) {
                    char ip[VMPORT_GUESTINFO_V1_IP_SIZE + 1];
                    memcpy(ip,
                           ent + 4 + VMPORT_GUESTINFO_V1_MAC_SIZE +
                               (size_t)j * VMPORT_GUESTINFO_V1_IP_SIZE,
                           VMPORT_GUESTINFO_V1_IP_SIZE);
                    ip[VMPORT_GUESTINFO_V1_IP_SIZE] = '\0';
                    if (ip[0] == '\0') {
                        continue;
                    }
                    if (j > 0) {
                        g_string_append_c(nics_str, ',');
                    }
                    g_string_append(nics_str, ip);
                    if (fallback_ip[0] == '\0' && strcmp(ip, "0.0.0.0") != 0) {
                        g_strlcpy(fallback_ip, ip, sizeof(fallback_ip));
                    }
                    if (primary_ip[0] == '\0' && vmport_ip_is_preferred(ip)) {
                        g_strlcpy(primary_ip, ip, sizeof(primary_ip));
                    }
                }
            }
            if (primary_ip[0] != '\0') {
                vmport_guestinfo_set_local(s, "guestinfo.ip", primary_ip);
            } else if (fallback_ip[0] != '\0') {
                vmport_guestinfo_set_local(s, "guestinfo.ip", fallback_ip);
            }
            if (nics_str->len > 0) {
                vmport_guestinfo_set_local(s, "guestinfo.nics", nics_str->str);
            }
            if (vmport_guestrpc_debug_enabled(s)) {
                fprintf(stderr,
                        "vmport-guestinfo: GuestNicInfoV1 nics=%u ip=%s (%s)\n",
                        num_nics,
                        primary_ip[0] ? primary_ip : fallback_ip,
                        nics_str->str);
            }
            g_string_free(nics_str, TRUE);
        } else if (payload_len > 0) {
            size_t slen = strnlen((const char *)payload, payload_len);
            if (slen > 0 && slen < 64) {
                char *ip = g_strndup((const char *)payload, slen);
                if (strcmp(ip, "unknown") != 0) {
                    vmport_guestinfo_set_local(s, "guestinfo.ip", ip);
                }
                g_free(ip);
            }
        }
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
        return;
    }

    /* Text GuestInfo types (guestInfo.h). */
    const char *key_name = NULL;
    switch (info_type) {
    case 1:
        key_name = "guestinfo.dns_name";
        break;
    case 4:
        key_name = "guestinfo.build_number";
        break;
    case 5:
        key_name = "guestinfo.os_name_full";
        break;
    case 6:
        key_name = "guestinfo.os_name";
        break;
    case 7:
        key_name = "guestinfo.uptime";
        break;
    default:
        break;
    }
    if (key_name != NULL && payload_len > 0) {
        size_t slen = strnlen((const char *)payload, payload_len);
        char *val = g_strndup((const char *)payload, slen);
        vmport_guestinfo_set_local(s, key_name, val);
        if (vmport_guestrpc_debug_enabled(s)) {
            fprintf(stderr, "vmport-guestinfo: %s=\"%.120s\"\n",
                    key_name, val);
        }
        g_free(val);
    }
    vmport_guestrpc_set_reply(channel, g_strdup("1 "));
}

static void vmport_guestrpc_finish_request(VMPortState *s,
                                            VMPortGuestRPCChannel *channel)
{
    static const char info_get_prefix[] = "info-get ";
    static const char info_set_prefix[] = "info-set ";
    char *request;
    const char *key;
    const char *value;
    const char *separator;

    if (channel->state.tclo) {
        /* Deliver exact raw bytes (binary-safe, embedded NULs preserved) to
         * any tracked QMP TCLO RPC awaiting this guest reply. */
        if (channel->state.tclo_inflight_rpc_id != 0) {
            uint64_t done_id = channel->state.tclo_inflight_rpc_id;
            channel->state.tclo_inflight_rpc_id = 0;
            vmport_tclo_rpc_complete(s, done_id, channel->request,
                                     channel->state.request_size);
        }

        /* Guest's message is its reply to the previous TCLO command (or ""). */
        if (channel->state.request_size) {
            request = g_strndup((const char *)channel->request,
                                channel->state.request_size);
        } else {
            request = g_strdup("");
        }

        if (channel->state.request_size > 0) {
            if ((!channel->state.tclo_last_was_cp_poll &&
                 vmport_guestrpc_debug_enabled(s)) ||
                channel->state.tclo_last_was_res ||
                g_str_has_prefix(request, "OK ATR ")) {
                GString *line = vmport_guestrpc_format_line(
                    "vmport-tclo: guest replied: ",
                    channel->request, channel->state.request_size);
                fprintf(stderr, "[%s] %s\n",
                        channel->state.tclo_app[0] ? channel->state.tclo_app : "?",
                        line->str);
                g_string_free(line, true);
            }
            channel->state.tclo_last_was_cp_poll = false;

            if (g_str_has_prefix(request, "OK ATR ")) {
                const char *app = request + 7;
                char app_buf[32];
                size_t len = 0;

                while (app[len] != '\0' && app[len] != ' ' &&
                       app[len] != '\r' && app[len] != '\n' &&
                       len + 1 < sizeof(app_buf)) {
                    app_buf[len] = app[len];
                    len++;
                }
                app_buf[len] = '\0';
                if (len > 0) {
                    vmport_tclo_on_guest_identified(s, channel, app_buf);
                }
            } else if (channel->state.tclo_last_was_topo &&
                       !g_str_has_prefix(request, "OK")) {
                /* DisplayTopology_Set rejected by guest; retry Resolution_Set. */
                if (!s->pending_res_active && s->last_sent_res_w > 0 &&
                    s->last_sent_res_h > 0) {
                    s->pending_res_w = s->last_sent_res_w;
                    s->pending_res_h = s->last_sent_res_h;
                    s->pending_res_active = true;
                    s->pending_res_fallback = true;
                }
            } else if (channel->state.tclo_last_was_res &&
                       g_str_has_prefix(request, "OK")) {
                s->pending_res_retry_left = 0;
                if (s->pending_res_restore && !s->pending_res_active &&
                    s->pending_res_restore_w > 0 &&
                    s->pending_res_restore_h > 0) {
                    s->pending_res_w = s->pending_res_restore_w;
                    s->pending_res_h = s->pending_res_restore_h;
                    s->pending_res_active = true;
                    s->pending_res_fallback = false;
                    s->pending_res_restore = false;
                }
            } else if (channel->state.tclo_last_was_res &&
                       !g_str_has_prefix(request, "OK")) {
                uint32_t cur_w = 0, cur_h = 0;
                if (s->pending_res_restore && !s->pending_res_active &&
                    s->pending_res_restore_w > 0 &&
                    s->pending_res_restore_h > 0 &&
                    s->screen_size_func &&
                    s->screen_size_func(s->screen_size_opaque, &cur_w, &cur_h) &&
                    (cur_w != s->pending_res_restore_w ||
                     cur_h != s->pending_res_restore_h)) {
                    s->pending_res_w = s->pending_res_restore_w;
                    s->pending_res_h = s->pending_res_restore_h;
                    s->pending_res_active = true;
                    s->pending_res_fallback = false;
                }
                s->pending_res_restore = false;
            }
            channel->state.tclo_last_was_topo = false;
            channel->state.tclo_last_was_res = false;
        }

        vmport_tclo_dequeue_reply(s, channel);
        g_free(request);
        return;
    }

    /* Binary HGFS RPCI transport ("f <packet>"): handle before C-string conversion. */
    if (s->hgfs &&
        ((channel->state.request_size == 1 && channel->request[0] == 'f') ||
         (channel->state.request_size >= 2 &&
          channel->request[0] == 'f' && channel->request[1] == ' '))) {
        size_t hgfs_req_off = (channel->state.request_size >= 2) ? 2 : 1;
        size_t hgfs_reply_len = 0;
        uint8_t *hgfs_reply = vmport_hgfs_handle_request(
            s->hgfs,
            channel->request + hgfs_req_off,
            channel->state.request_size - hgfs_req_off,
            &hgfs_reply_len);
        if (hgfs_reply && hgfs_reply_len > 0) {
            vmport_guestrpc_set_reply_bytes(channel, hgfs_reply,
                                            hgfs_reply_len);
        } else {
            g_free(hgfs_reply);
            vmport_guestrpc_set_reply(channel, g_strdup("0 HGFS error"));
        }
        return;
    }

    /* Binary CopyPaste V4 RPCI transport: handle before C-string conversion. */
    if (channel->state.request_size > VMPORT_CP_CMD_PREFIX_LEN &&
        memcmp(channel->request, VMPORT_CP_CMD_PREFIX,
               VMPORT_CP_CMD_PREFIX_LEN) == 0) {
        vmport_cp_v4_handle_rx(
            s,
            channel->request + VMPORT_CP_CMD_PREFIX_LEN,
            channel->state.request_size - VMPORT_CP_CMD_PREFIX_LEN);
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
        return;
    }
    if (channel->state.request_size >= 14 &&
        memcmp(channel->request, "dnd.transport ", 14) == 0) {
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
        return;
    }
    /* SetGuestInfo may carry binary GuestNicInfoV1/XDR payloads. */
    if (channel->state.request_size >= 13 &&
        memcmp(channel->request, "SetGuestInfo ", 13) == 0) {
        vmport_guestrpc_handle_set_guest_info(s, channel);
        return;
    }

    if (channel->state.request_size) {
        request = g_strndup((const char *)channel->request,
                            channel->state.request_size);
    } else {
        request = g_strdup("");
    }

    if (!g_str_has_prefix(request, "log ")) {
        vmport_guestrpc_print_rpc(s, channel->request,
                                  channel->state.request_size);
    }

    if (g_str_has_prefix(request, info_get_prefix)) {
        key = request + sizeof(info_get_prefix) - 1;
        if (g_str_has_prefix(key, "guestinfo.")) {
            value = vmport_guestrpc_guestinfo_override(key);
            if (!value && s->guestinfo) {
                value = g_hash_table_lookup(s->guestinfo, key);
            }
            if (value) {
                vmport_guestrpc_set_reply(channel,
                                          g_strdup_printf("1 %s", value));
            } else {
                vmport_guestrpc_set_reply(channel,
                                          g_strdup("0 No value found"));
            }
        } else {
            vmport_guestrpc_set_reply(channel,
                                      g_strdup("0 Unknown command"));
        }
    } else if (g_str_has_prefix(request, info_set_prefix)) {
        key = request + sizeof(info_set_prefix) - 1;
        separator = strchr(key, ' ');
        if (separator && separator != key &&
            g_str_has_prefix(key, "guestinfo.")) {
            char *stored_key = g_strndup(key, separator - key);

            if (!s->guestinfo) {
                s->guestinfo = g_hash_table_new_full(g_str_hash, g_str_equal,
                                                      g_free, g_free);
            }
            g_hash_table_replace(s->guestinfo, stored_key,
                                 g_strdup(separator + 1));
            vmport_guestrpc_set_reply(channel, g_strdup("1 "));
        } else {
            vmport_guestrpc_set_reply(channel,
                                      g_strdup("0 Unknown command"));
        }
    } else if (channel->state.request_size >= 4 &&
               !memcmp(channel->request, "log ", 4)) {
        vmport_guestrpc_print_log(s, channel->request + 4,
                                  channel->state.request_size - 4);
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
    } else if (g_str_has_prefix(request, "vmx.capability.copypaste_version")) {
        /* Must return numeric version >= 1; open-vm-tools asserts atoi(reply)>=1. */
        vmport_guestrpc_set_reply(
            channel,
            g_strdup(vmport_cp_enabled() ? "1 4" : "1 1"));
    } else if (g_str_has_prefix(request, "vmx.capability.dnd_version")) {
        vmport_guestrpc_set_reply(channel, g_strdup("1 4"));
    } else if (g_str_has_prefix(request, "vmx.capability.tools_is_upgradable")) {
        vmport_guestrpc_set_reply(channel, g_strdup("1 0"));
    } else if (g_str_has_prefix(request, "vmx.capability.unified_loop")) {
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
    } else if (g_str_has_prefix(request, "dnd.is.active")) {
        vmport_guestrpc_set_reply(channel, g_strdup("1 0"));
    } else if (g_str_has_prefix(request, "tools.capability.resolution_server ")) {
        char srv[32] = { 0 };
        unsigned int val = 0;
        if (sscanf(request + strlen("tools.capability.resolution_server "),
                   "%31s %u", srv, &val) == 2) {
            if (val != 0) {
                g_strlcpy(s->res_server_app, srv, sizeof(s->res_server_app));
                fprintf(stderr, "vmport-rpc: resolution_server=\"%s\"\n",
                        s->res_server_app);
            } else if (strcmp(s->res_server_app, srv) == 0) {
                s->res_server_app[0] = '\0';
            }
        }
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
    } else if (g_str_has_prefix(request,
                                "tools.capability.display_topology_set ")) {
        unsigned int val = 0;
        if (sscanf(request + strlen("tools.capability.display_topology_set "),
                   "%u", &val) == 1) {
            s->guest_can_display_topology = (val >= 2);
        }
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
    } else if (g_str_has_prefix(request, "tools.capability.resolution_set ")) {
        unsigned int val = 0;
        if (sscanf(request + strlen("tools.capability.resolution_set "),
                   "%u", &val) == 1) {
            s->guest_can_resolution_set = (val != 0);
        }
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
    } else if (g_str_has_prefix(request, "Run_Program_Done ")) {
        char req_name[128] = { 0 };
        long long vix_err = 0, sys_err = 0, exit_code = 0, pid = -1;
        if (sscanf(request + strlen("Run_Program_Done "),
                   "%127s %lld %lld %lld %lld",
                   req_name, &vix_err, &sys_err, &exit_code, &pid) >= 4) {
            vmport_run_prog_done_record(s, req_name,
                                        (int64_t)vix_err,
                                        (int64_t)sys_err,
                                        (int64_t)exit_code,
                                        (int64_t)pid);
            if (vmport_guestrpc_debug_enabled(s)) {
                fprintf(stderr,
                        "vmport-rpc: Run_Program_Done req=%s err=%lld "
                        "sys=%lld exit=%lld pid=%lld\n",
                        req_name, vix_err, sys_err, exit_code, pid);
            }
        }
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
    } else if (g_str_has_prefix(request, "tools.") ||
               g_str_has_prefix(request, "SetGuestInfo") ||
               g_str_has_prefix(request, "SetGuestDiskInfo") ||
               g_str_has_prefix(request, "update.tools.health") ||
               g_str_has_prefix(request, "vmx.capability.")) {
        if (vmport_guestrpc_debug_enabled(s)) {
            fprintf(stderr, "vmport-rpc-tools: \"%.120s\"\n", request);
        }
        vmport_guestrpc_set_reply(channel, g_strdup("1 "));
    } else {
        vmport_guestrpc_set_reply(channel, g_strdup("0 Unknown command"));
    }

    if (!g_str_has_prefix(request, "log ")) {
        vmport_guestrpc_print_reply(s, channel->reply,
                                    channel->state.reply_size);
    }
    g_free(request);
}

/*
 * Implement only the low-bandwidth form of BDOOR_CMD_MESSAGE.  In particular,
 * never advertise MESSAGE_STATUS_HB, so guests send payloads as 4-byte chunks
 * through the normal 0x5658 port and do not switch to the 0x5659 HB port.
 */
static uint32_t vmport_cmd_message(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);
    CPUX86State *env = &cpu->env;
    uint16_t type = env->regs[R_ECX] >> 16;
    uint16_t id = env->regs[R_EDX] >> 16;
    uint32_t cookie = (uint32_t)(env->regs[R_EDI] & 0xffff) |
                      (uint32_t)((env->regs[R_ESI] & 0xffff) << 16);
    int64_t now = g_get_monotonic_time();
    VMPortGuestRPCChannel *channel;
    uint32_t value;
    uint32_t remaining;
    uint32_t count;
    uint32_t i;

    vmport_guestrpc_sweep_channels(s, now);

    switch (type) {
    case VMPORT_GUESTRPC_OPEN:

        value = env->regs[R_EBX];
        if ((value & ~VMPORT_GUESTRPC_COOKIE_FLAG) !=
                VMPORT_GUESTRPC_PROTOCOL &&
            (value & ~VMPORT_GUESTRPC_COOKIE_FLAG) !=
                VMPORT_GUESTRPC_PROTOCOL_TCLO) {
            return vmport_guestrpc_status(cpu, 0);
        }

        for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
            if (!s->guestrpc[i].state.open) {
                channel = &s->guestrpc[i];
                vmport_guestrpc_reset_channel(s, channel);
                channel->state.open = true;
                channel->state.tclo =
                    (value & ~VMPORT_GUESTRPC_COOKIE_FLAG) ==
                    VMPORT_GUESTRPC_PROTOCOL_TCLO;
                if (channel->state.tclo) {
                    /* Each TCLO channel tracks its own reset/app state. */
                    channel->state.tclo_reset_sent = false;
                    channel->state.tclo_identified = false;
                    if (vmport_guestrpc_debug_enabled(s)) {
                        fprintf(stderr,
                                "vmport-tclo: channel #%u opened\n", i + 1);
                    }
                }
                channel->state.uses_cookie =
                    !!(value & VMPORT_GUESTRPC_COOKIE_FLAG);
                channel->state.last_activity = now;
                if (channel->state.uses_cookie) {
                    channel->state.cookie = vmport_guestrpc_next_cookie(s);
                }
                env->regs[R_EDX] = (uint32_t)((env->regs[R_EDX] & 0xffff) |
                                              ((i + 1) << 16));
                env->regs[R_EDI] = channel->state.cookie & 0xffff;
                env->regs[R_ESI] = (channel->state.cookie >> 16) & 0xffff;
                return vmport_guestrpc_status(cpu,
                                              VMPORT_GUESTRPC_SUCCESS);
            }
        }
        return vmport_guestrpc_status(cpu, 0);

    case VMPORT_GUESTRPC_SENDSIZE:

        channel = vmport_guestrpc_channel(s, id, cookie, now);
        if (!channel) {
            return vmport_guestrpc_status(cpu, 0);
        }

        value = env->regs[R_EBX];
        if (value > VMPORT_GUESTRPC_MAX_MESSAGE) {
            return vmport_guestrpc_status(cpu, 0);
        }

        if (channel->state.tclo && channel->state.tclo_reply_rpc_id != 0) {
            vmport_tclo_rpc_fail(s, channel->state.tclo_reply_rpc_id,
                                 "TCLO reply superseded before guest ack");
            channel->state.tclo_reply_rpc_id = 0;
        }

        g_free(channel->request);
        g_free(channel->reply);
        channel->request = NULL;
        channel->state.request_size = value;
        channel->state.request_pos = 0;
        channel->reply = NULL;
        channel->state.reply_size = 0;
        channel->state.reply_pos = 0;

        if (value) {
            channel->request = g_try_malloc(value);
            if (!channel->request) {
                channel->state.request_size = 0;
                return vmport_guestrpc_status(cpu, 0);
            }
        } else {
            vmport_guestrpc_finish_request(s, channel);
        }
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);

    case VMPORT_GUESTRPC_SENDPAYLOAD:

        channel = vmport_guestrpc_channel(s, id, cookie, now);
        if (!channel || !channel->request ||
            channel->state.request_pos >= channel->state.request_size) {
            return vmport_guestrpc_status(cpu, 0);
        }

        value = env->regs[R_EBX];
        remaining = channel->state.request_size - channel->state.request_pos;
        count = MIN(remaining, 4u);
        for (i = 0; i < count; i++) {
            channel->request[channel->state.request_pos++] = value >> (i * 8);
        }
        if (channel->state.request_pos == channel->state.request_size) {
            vmport_guestrpc_finish_request(s, channel);
        }
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);

    case VMPORT_GUESTRPC_RECVSIZE:

        channel = vmport_guestrpc_channel(s, id, cookie, now);
        if (!channel) {
            return vmport_guestrpc_status(cpu, 0);
        }
        if (channel->state.tclo && !channel->reply) {
            vmport_tclo_dequeue_reply(s, channel);
        }
        if (!channel->reply) {
            return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);
        }

        channel->state.reply_pos = 0;
        env->regs[R_EBX] = channel->state.reply_size;
        env->regs[R_EDX] = (uint32_t)((env->regs[R_EDX] & 0xffff) |
                                      (VMPORT_GUESTRPC_SENDSIZE << 16));
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS |
                                      VMPORT_GUESTRPC_DORECV);

    case VMPORT_GUESTRPC_RECVPAYLOAD:

        channel = vmport_guestrpc_channel(s, id, cookie, now);
        if (!channel || !channel->reply ||
            channel->state.reply_pos >= channel->state.reply_size) {
            return vmport_guestrpc_status(cpu, 0);
        }

        remaining = channel->state.reply_size - channel->state.reply_pos;
        count = MIN(remaining, 4u);
        value = 0;
        for (i = 0; i < count; i++) {
            value |= (uint32_t)channel->reply[channel->state.reply_pos++]
                     << (i * 8);
        }
        env->regs[R_EBX] = value;
        env->regs[R_EDX] = (uint32_t)((env->regs[R_EDX] & 0xffff) |
                                      (VMPORT_GUESTRPC_SENDPAYLOAD << 16));
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);

    case VMPORT_GUESTRPC_RECVSTATUS:

        channel = vmport_guestrpc_channel(s, id, cookie, now);
        if (!channel) {
            return vmport_guestrpc_status(cpu, 0);
        }
        if (channel->state.tclo) {
            channel->state.tclo_inflight_rpc_id =
                channel->state.tclo_reply_rpc_id;
            channel->state.tclo_reply_rpc_id = 0;
        }
        g_clear_pointer(&channel->reply, g_free);
        channel->state.reply_size = 0;
        channel->state.reply_pos = 0;
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS);

    case VMPORT_GUESTRPC_CLOSE:

        channel = vmport_guestrpc_channel(s, id, cookie, now);
        if (!channel) {
            return vmport_guestrpc_status(cpu, 0);
        }
        vmport_guestrpc_reset_channel(s, channel);
        return vmport_guestrpc_status(cpu, VMPORT_GUESTRPC_SUCCESS |
                                      VMPORT_GUESTRPC_CLOSED);

    default:
        return vmport_guestrpc_status(cpu, 0);
    }
}

/* =========================================================================
 * Legacy V1 Clipboard Backdoor Commands (6-9)
 * ========================================================================= */

static uint32_t vmport_cmd_get_sel_length(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;

    if (!vmport_cp_enabled() || !s->v1_h2g_ready || !s->v1_h2g_buf) {
        return VMPORT_V1_SEL_NOT_READY;
    }
    s->v1_h2g_pos = 0;
    s->v1_h2g_ready = false;
    return s->v1_h2g_len;
}

static uint32_t vmport_cmd_get_next_piece(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    uint32_t word = 0;
    uint32_t i;

    if (!s->v1_h2g_buf || s->v1_h2g_pos >= s->v1_h2g_len) {
        return 0;
    }
    for (i = 0; i < 4 && s->v1_h2g_pos < s->v1_h2g_len; i++) {
        word |= (uint32_t)s->v1_h2g_buf[s->v1_h2g_pos++] << (i * 8);
    }
    return word;
}

static uint32_t vmport_cmd_set_sel_length(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t len = (uint32_t)cpu->env.regs[R_EBX];

    g_clear_pointer(&s->v1_g2h_buf, g_free);
    s->v1_g2h_len = 0;
    s->v1_g2h_pos = 0;

    if (!vmport_cp_enabled() || len == 0 || len > VMPORT_V1_MAX_SEL_LEN) {
        return 0;
    }
    s->v1_g2h_buf = g_try_malloc(len);
    if (!s->v1_g2h_buf) {
        return 0;
    }
    s->v1_g2h_len = len;
    return 0;
}

static uint32_t vmport_cmd_set_next_piece(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t word = (uint32_t)cpu->env.regs[R_EBX];
    uint32_t i;

    if (!s->v1_g2h_buf || s->v1_g2h_pos >= s->v1_g2h_len) {
        return 0;
    }
    for (i = 0; i < 4 && s->v1_g2h_pos < s->v1_g2h_len; i++) {
        s->v1_g2h_buf[s->v1_g2h_pos++] = (uint8_t)(word >> (i * 8));
    }
    if (s->v1_g2h_pos >= s->v1_g2h_len) {
        vmport_cp_publish_guest_clip(s, s->v1_g2h_buf, s->v1_g2h_len, NULL, 0);
        g_clear_pointer(&s->v1_g2h_buf, g_free);
        s->v1_g2h_len = 0;
        s->v1_g2h_pos = 0;
    }
    return 0;
}

/* =========================================================================
 * GUI Options, Screen Size, Hardware Version, Time Sync Backdoor Commands
 * ========================================================================= */

static uint32_t vmport_cmd_get_gui_options(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    uint32_t opts = s->gui_options;

    if (!vmport_cp_enabled()) {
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
    VMPortState *s = opaque;
    uint32_t w = 0, h = 0;

    if (s->screen_size_func &&
        s->screen_size_func(s->screen_size_opaque, &w, &h)) {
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
    cpu->env.regs[R_ECX] = 1000000u; /* maxTimeLag = 1s */
    cpu->env.regs[R_EDX] = (uint32_t)tz_west_min;
    return (uint32_t)secs;
}

static uint32_t vmport_cmd_stop_catchup(void *opaque, uint32_t addr)
{
    return 0;
}

static uint32_t vmport_cmd_get_time_full(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    int64_t now_us = g_get_real_time();
    uint64_t secs = now_us > 0 ? (uint64_t)(now_us / G_USEC_PER_SEC) : 0;
    uint32_t usecs = now_us > 0 ? (uint32_t)(now_us % G_USEC_PER_SEC) : 0;

    cpu->env.regs[R_EBX] = usecs;
    cpu->env.regs[R_ECX] = 1000000u; /* maxTimeLag = 1s */
    cpu->env.regs[R_EDX] = (uint32_t)(secs & 0xffffffffu);
    cpu->env.regs[R_ESI] = (uint32_t)(secs >> 32);
    /* Guest checks EAX == VMPORT_MAGIC for success. */
    return VMPORT_MAGIC;
}

static uint32_t vmport_cmd_get_time_full_with_lag(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    int64_t now_us = g_get_real_time();
    uint64_t secs = now_us > 0 ? (uint64_t)(now_us / G_USEC_PER_SEC) : 0;
    uint32_t usecs = now_us > 0 ? (uint32_t)(now_us % G_USEC_PER_SEC) : 0;

    cpu->env.regs[R_EBX] = usecs;
    cpu->env.regs[R_ECX] = 1000000u; /* maxTimeLag = 1s */
    cpu->env.regs[R_EDX] = (uint32_t)(secs & 0xffffffffu);
    cpu->env.regs[R_ESI] = (uint32_t)(secs >> 32);
    cpu->env.regs[R_EDI] = 0;        /* interruptLag = 0 */
    /* Guest checks EAX == VMPORT_MAGIC for success. */
    return VMPORT_MAGIC;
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

    if (cpu->env.tsc_khz && cpu->env.apic_bus_freq) {
        uint64_t tsc_freq = (uint64_t)cpu->env.tsc_khz * 1000;

        cpu->env.regs[R_ECX] = cpu->env.apic_bus_freq;
        cpu->env.regs[R_EBX] = (uint32_t)(tsc_freq >> 32);
        cpu->env.regs[R_EAX] = (uint32_t)tsc_freq;
    } else {
        /* Signal cmd as not supported */
        cpu->env.regs[R_EBX] = UINT32_MAX;
    }

    return cpu->env.regs[R_EAX];
}

static uint32_t vmport_cmd_get_svga_capabilities(void *opaque, uint32_t addr)
{
    VMPortState *s = opaque;
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t type = ((uint32_t)cpu->env.regs[R_ECX] >> 16) & 0xffff;
    uint32_t value;

    if (s->svga_capability_func == NULL ||
        !s->svga_capability_func(s->svga_capability_opaque, type, &value)) {
        if (vmport_guestrpc_debug_enabled(s)) {
            fprintf(stderr,
                    "vmport-svga-caps: type=%u result=unsupported\n",
                    type);
        }
        return UINT32_MAX;
    }

    cpu->env.regs[R_EBX] = VMPORT_MAGIC;
    if (vmport_guestrpc_debug_enabled(s)) {
        fprintf(stderr,
                "vmport-svga-caps: type=%u value=0x%08x\n",
                type, value);
    }
    return value;
}

static uint32_t vmport_cmd_get_vcpu_info(void *opaque, uint32_t addr)
{
    X86CPU *cpu = X86_CPU(current_cpu);
    uint32_t ret = 0;

    if (cpu->env.features[FEAT_1_ECX] & CPUID_EXT_X2APIC) {
        ret |= 1 << VCPU_INFO_LEGACY_X2APIC_BIT;
    }

    return ret;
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

static void vmport_realizefn(DeviceState *dev, Error **errp)
{
    ISADevice *isadev = ISA_DEVICE(dev);
    VMPortState *s = VMPORT(dev);

    memory_region_init_io(&s->io, OBJECT(s), &vmport_ops, s, "vmport", 1);
    isa_register_ioport(isadev, &s->io, 0x5658);

    /* Let ring 3 reach the backdoor, as it can on real VMware.
     * See helper_check_io() in target/i386/tcg/sysemu/seg_helper.c. */
    x86_vmport_user_io_allowed = true;

    port_state = s;
    s->gui_options = VMWARE_GUI_DEFAULT_OPTIONS;
    s->cp_poll_timer = timer_new_ms(QEMU_CLOCK_REALTIME, vmport_cp_poll_cb, s);
    s->cp_focus_bh = qemu_bh_new(vmport_cp_focus_bh_cb, s);
    s->cp_focus_last = qemu_host_focus_is_active();
    qemu_host_focus_register_cb(vmport_cp_focus_cb, s);
    s->tclo_rpcs = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                         g_free, vmport_tclo_rpc_free);
    s->tclo_next_rpc_id = 0;
    g_queue_init(&s->run_prog_done);
    s->hgfs = vmport_hgfs_init();

    s->cbpeer.name = "vmport";
    s->cbpeer.notifier.notify = vmport_clipboard_notify;
    s->cbpeer.request = vmport_clipboard_request;
    qemu_clipboard_peer_register(&s->cbpeer);
    s->cbpeer_registered = true;

    /* Register backdoor port commands */
    vmport_guestrpc_reset_runtime(s);
    vmport_register(VMPORT_CMD_GETSELLENGTH, vmport_cmd_get_sel_length, s);
    vmport_register(VMPORT_CMD_GETNEXTPIECE, vmport_cmd_get_next_piece, s);
    vmport_register(VMPORT_CMD_SETSELLENGTH, vmport_cmd_set_sel_length, s);
    vmport_register(VMPORT_CMD_SETNEXTPIECE, vmport_cmd_set_next_piece, s);
    vmport_register(VMPORT_CMD_GETVERSION, vmport_cmd_get_version, NULL);
    vmport_register(VMPORT_CMD_GETGUIOPTIONS, vmport_cmd_get_gui_options, s);
    vmport_register(VMPORT_CMD_SETGUIOPTIONS, vmport_cmd_set_gui_options, s);
    vmport_register(VMPORT_CMD_GETSCREENSIZE, vmport_cmd_get_screen_size, s);
    vmport_register(VMPORT_CMD_GETHWVERSION, vmport_cmd_get_hw_version, NULL);
    vmport_register(VMPORT_CMD_GETRAMSIZE, vmport_cmd_ram_size, NULL);
    vmport_register(VMPORT_CMD_GETTIME, vmport_cmd_get_time, NULL);
    vmport_register(VMPORT_CMD_STOPCATCHUP, vmport_cmd_stop_catchup, NULL);
    vmport_register(VMPORT_GUESTRPC_CMD_MESSAGE, vmport_cmd_message, s);
    vmport_register(VMPORT_CMD_ISMOUSEABSOLUTE, vmport_cmd_is_mouse_absolute,
                    NULL);
    vmport_register(VMPORT_CMD_GETTIMEFULL, vmport_cmd_get_time_full, NULL);
    vmport_register(VMPORT_CMD_GETTIMEFULL_WITH_LAG,
                    vmport_cmd_get_time_full_with_lag, NULL);
    vmport_register((VMPortCommand)VMPORT_CMD_GET_SVGA_CAPABILITIES,
                    vmport_cmd_get_svga_capabilities, s);
    if (s->compat_flags & VMPORT_COMPAT_CMDS_V2) {
        vmport_register(VMPORT_CMD_GETBIOSUUID, vmport_cmd_get_bios_uuid, NULL);
        vmport_register(VMPORT_CMD_GETHZ, vmport_cmd_get_hz, NULL);
        vmport_register(VMPORT_CMD_GET_VCPU_INFO, vmport_cmd_get_vcpu_info,
                        NULL);
    }
}

static VMPORT_PROPERTY_QUALIFIER Property vmport_properties[] = {
    /* Used to enforce compatibility for migration */
    DEFINE_PROP_BIT("x-read-set-eax", VMPortState, compat_flags,
                    VMPORT_COMPAT_READ_SET_EAX_BIT, true),
    DEFINE_PROP_BIT("x-signal-unsupported-cmd", VMPortState, compat_flags,
                    VMPORT_COMPAT_SIGNAL_UNSUPPORTED_CMD_BIT, true),
    DEFINE_PROP_BIT("x-report-vmx-type", VMPortState, compat_flags,
                    VMPORT_COMPAT_REPORT_VMX_TYPE_BIT, true),
    DEFINE_PROP_BIT("x-cmds-v2", VMPortState, compat_flags,
                    VMPORT_COMPAT_CMDS_V2_BIT, true),

    /* Default value taken from open-vm-tools code VERSION_MAGIC definition */
    DEFINE_PROP_UINT32("vmware-vmx-version", VMPortState,
                       vmware_vmx_version, 6),
    /*
     * Value determines which VMware product type host report itself to guest.
     *
     * Most guests are fine with exposing host as VMware ESX server.
     * Some legacy/proprietary guests hard-code a given type.
     *
     * For a complete list of values, refer to enum VMXType at open-vm-tools
     * project (Defined at lib/include/vm_vmx_type.h).
     *
     * Reasonable options:
     * 0 - Unset
     * 1 - VMware Express (deprecated)
     * 2 - VMware ESX Server
     * 3 - VMware Server (Deprecated)
     * 4 - VMware Workstation
     * 5 - ACE 1.x (Deprecated)
     */
    /*
     * Default to VMware Workstation (4) so official VMware Tools (hgfsServer)
     * automatically starts vmhgfs.sys at boot even with 0 initial shares,
     * allowing zero-reboot runtime shared folder hot-mount via Cocoa/QMP/vmrun.
     */
    DEFINE_PROP_UINT8("vmware-vmx-type", VMPortState, vmware_vmx_type, 4),

    VMPORT_PROPERTY_END
};

static void vmport_reset(DeviceState *dev)
{
    VMPortState *s = VMPORT(dev);

    vmport_guestrpc_reset_runtime(s);
    vmport_hgfs_reset(s->hgfs);
}

static void vmport_class_initfn(ObjectClass *klass, VMPORT_CLASS_INIT_DATA data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = vmport_realizefn;
#if QEMU_VERSION_MAJOR == 7 || \
    (QEMU_VERSION_MAJOR == 9 && QEMU_VERSION_MINOR < 2)
    dc->reset = vmport_reset;
#else
    device_class_set_legacy_reset(dc, vmport_reset);
#endif

    /* Reason: realize sets global port_state */
    dc->user_creatable = false;
    device_class_set_props(dc, vmport_properties);
}

static const TypeInfo vmport_info = {
    .name          = TYPE_VMPORT,
    .parent        = TYPE_ISA_DEVICE,
    .instance_size = sizeof(VMPortState),
    .class_init    = vmport_class_initfn,
};

/* =========================================================================
 * QMP Bridge for Host `vmrun` / VIX FoundryTools & GuestInfo Control
 * ========================================================================= */

VMPortTcloSendResult *qmp_x_vmport_tclo_send(const char *app,
                                             const char *payload_b64,
                                             Error **errp)
{
    VMPortState *s = port_state;
    const char *target_app = (app && app[0] != '\0') ? app : "toolbox";
    VMPortGuestRPCChannel *channel;
    guchar *decoded = NULL;
    gsize decoded_len = 0;
    uint64_t req_id;
    VMPortTcloRpc *rpc;
    VMPortTcloSendResult *res;

    if (!s) {
        error_setg(errp, "VMPort device is not realized");
        return NULL;
    }
    if (!payload_b64 || payload_b64[0] == '\0') {
        error_setg(errp, "payload-b64 must not be empty");
        return NULL;
    }

    channel = vmport_tclo_find_by_app(s, target_app);
    if (!channel) {
        error_setg(errp, "VMware Tools TCLO channel \"%s\" is not connected",
                   target_app);
        return NULL;
    }

    decoded = g_base64_decode(payload_b64, &decoded_len);
    if (!decoded || decoded_len == 0 ||
        decoded_len > VMPORT_GUESTRPC_MAX_MESSAGE) {
        g_free(decoded);
        error_setg(errp, "Invalid or oversized TCLO payload (%zu bytes)",
                   (size_t)decoded_len);
        return NULL;
    }

    vmport_tclo_rpc_prune(s);

    req_id = ++s->tclo_next_rpc_id;
    if (req_id == 0) {
        req_id = ++s->tclo_next_rpc_id;
    }

    if (!vmport_tclo_channel_enqueue_rpc(channel, decoded, decoded_len,
                                         req_id)) {
        g_free(decoded);
        error_setg(errp, "TCLO channel \"%s\" queue is full", target_app);
        return NULL;
    }
    g_free(decoded);

    rpc = g_new0(VMPortTcloRpc, 1);
    rpc->id = req_id;
    rpc->done = false;
    rpc->created_us = g_get_monotonic_time();
    g_hash_table_replace(s->tclo_rpcs, g_memdup2(&req_id, sizeof(req_id)), rpc);

    res = g_new0(VMPortTcloSendResult, 1);
    res->id = req_id;
    res->app = g_strdup(target_app);
    return res;
}

VMPortTcloPollResult *qmp_x_vmport_tclo_poll(uint64_t id,
                                             bool has_remove,
                                             bool remove,
                                             Error **errp)
{
    VMPortState *s = port_state;
    VMPortTcloRpc *rpc;
    VMPortTcloPollResult *res;

    if (!s || !s->tclo_rpcs) {
        error_setg(errp, "VMPort device is not realized");
        return NULL;
    }

    rpc = g_hash_table_lookup(s->tclo_rpcs, &id);
    if (!rpc) {
        error_setg(errp, "Unknown VMPort TCLO request id %" PRIu64, id);
        return NULL;
    }

    res = g_new0(VMPortTcloPollResult, 1);
    res->id = rpc->id;
    res->done = rpc->done;

    if (rpc->done) {
        if (rpc->error) {
            res->error = g_strdup(rpc->error);
        } else {
            res->reply_b64 = g_base64_encode(
                rpc->reply ? rpc->reply : (const guchar *)"",
                rpc->reply_len);
        }
        if (!has_remove || remove) {
            g_hash_table_remove(s->tclo_rpcs, &id);
        }
    }

    return res;
}

VMPortInfo *qmp_x_vmport_info(Error **errp)
{
    VMPortState *s = port_state;
    VMPortInfo *info;
    VMPortTcloChannelInfoList **ch_tail;
    VMPortKeyValueList **gi_tail;
    VMPortRunProgramDoneList **rpd_tail;
    int64_t now;
    uint32_t i;

    if (!s) {
        error_setg(errp, "VMPort device is not realized");
        return NULL;
    }

    now = g_get_monotonic_time();
    info = g_new0(VMPortInfo, 1);
    ch_tail = &info->channels;
    gi_tail = &info->guestinfo;
    rpd_tail = &info->run_program_done;

    for (i = 0; i < VMPORT_GUESTRPC_MAX_CHANNELS; i++) {
        VMPortGuestRPCChannel *ch = &s->guestrpc[i];
        VMPortTcloChannelInfo *item;

        if (!ch->state.open || !ch->state.tclo) {
            continue;
        }
        item = g_new0(VMPortTcloChannelInfo, 1);
        item->id = (uint16_t)(i + 1);
        item->app = g_strdup(ch->state.tclo_app);
        item->identified = ch->state.tclo_identified;
        item->queue_len = g_queue_get_length(&ch->tclo_queue);
        item->inflight_rpc_id = ch->state.tclo_inflight_rpc_id;
        item->last_activity_ms = (now - ch->state.last_activity) / 1000;
        QAPI_LIST_APPEND(ch_tail, item);
    }

    if (s->guestinfo) {
        GHashTableIter iter;
        gpointer k, v;

        g_hash_table_iter_init(&iter, s->guestinfo);
        while (g_hash_table_iter_next(&iter, &k, &v)) {
            VMPortKeyValue *kv = g_new0(VMPortKeyValue, 1);
            kv->key = g_strdup((const char *)k);
            kv->value = g_strdup((const char *)v);
            QAPI_LIST_APPEND(gi_tail, kv);
        }
    }

    for (GList *l = s->run_prog_done.head; l != NULL; l = l->next) {
        VMPortRunProgDoneEntry *src = l->data;
        VMPortRunProgramDone *dst = g_new0(VMPortRunProgramDone, 1);

        dst->request_name = g_strdup(src->request_name);
        dst->vix_error = src->vix_error;
        dst->sys_error = src->sys_error;
        dst->exit_code = src->exit_code;
        dst->pid = src->pid;
        dst->timestamp_ms = src->timestamp_ms;
        QAPI_LIST_APPEND(rpd_tail, dst);
    }

    return info;
}

VMPortGuestInfoValue *qmp_x_vmport_guestinfo_get(const char *key,
                                                 Error **errp)
{
    VMPortState *s = port_state;
    const char *val = NULL;
    VMPortGuestInfoValue *res;

    if (!s) {
        error_setg(errp, "VMPort device is not realized");
        return NULL;
    }
    if (!key || key[0] == '\0') {
        error_setg(errp, "key must not be empty");
        return NULL;
    }

    val = vmport_guestrpc_guestinfo_override(key);
    if (!val && s->guestinfo) {
        val = g_hash_table_lookup(s->guestinfo, key);
    }

    res = g_new0(VMPortGuestInfoValue, 1);
    res->found = (val != NULL);
    if (val != NULL) {
        res->value = g_strdup(val);
    }
    return res;
}

void qmp_x_vmport_guestinfo_set(const char *key,
                                const char *value,
                                Error **errp)
{
    VMPortState *s = port_state;

    if (!s) {
        error_setg(errp, "VMPort device is not realized");
        return;
    }
    if (!key || key[0] == '\0') {
        error_setg(errp, "key must not be empty");
        return;
    }
    vmport_guestinfo_set_local(s, key, value ? value : "");
}

/* =========================================================================
 * Runtime VMware Tools / HGFS Controls & QMP Commands
 * ========================================================================= */

bool vmport_runtime_available(void)
{
    return port_state != NULL && port_state->hgfs != NULL;
}

bool vmport_runtime_hgfs_is_enabled(void)
{
    if (!port_state || !port_state->hgfs) {
        return false;
    }
    return vmport_hgfs_is_enabled(port_state->hgfs);
}

bool vmport_runtime_hgfs_set_enabled(bool enabled, Error **errp)
{
    if (!port_state || !port_state->hgfs) {
        error_setg(errp, "VMPort HGFS server is not realized");
        return false;
    }
    vmport_hgfs_set_enabled(port_state->hgfs, enabled);
    return true;
}

bool vmport_runtime_hgfs_add_share(const char *name,
                                   const char *host_path,
                                   bool read_only,
                                   Error **errp)
{
    if (!port_state || !port_state->hgfs) {
        error_setg(errp, "VMPort HGFS server is not realized");
        return false;
    }
    return vmport_hgfs_add_share(port_state->hgfs, name, host_path,
                                 read_only, errp);
}

bool vmport_runtime_hgfs_remove_share(const char *name, Error **errp)
{
    if (!port_state || !port_state->hgfs) {
        error_setg(errp, "VMPort HGFS server is not realized");
        return false;
    }
    if (!name || name[0] == '\0') {
        error_setg(errp, "HGFS share name must not be empty");
        return false;
    }
    if (!vmport_hgfs_remove_share(port_state->hgfs, name)) {
        error_setg(errp, "HGFS share '%s' not found", name);
        return false;
    }
    return true;
}

bool vmport_runtime_hgfs_set_share_readonly(const char *name,
                                            bool read_only,
                                            Error **errp)
{
    if (!port_state || !port_state->hgfs) {
        error_setg(errp, "VMPort HGFS server is not realized");
        return false;
    }
    return vmport_hgfs_set_share_readonly(port_state->hgfs, name,
                                          read_only, errp);
}

GPtrArray *vmport_runtime_hgfs_list_shares(void)
{
    if (!port_state || !port_state->hgfs) {
        return g_ptr_array_new_with_free_func(vmport_hgfs_share_snapshot_free);
    }
    return vmport_hgfs_list_shares(port_state->hgfs);
}

bool vmport_runtime_cp_is_enabled(void)
{
    return vmport_cp_enabled();
}

void vmport_runtime_cp_set_enabled(bool enabled)
{
    VMPortState *s = port_state;

    qatomic_set(&vmport_cp_runtime_override, enabled ? 1 : 0);
    if (!s) {
        return;
    }

    if (!enabled) {
        s->cp_poll_inflight = false;
        if (s->cp_poll_timer) {
            timer_del(s->cp_poll_timer);
        }
        g_clear_pointer(&s->v1_h2g_buf, g_free);
        s->v1_h2g_len = 0;
        s->v1_h2g_pos = 0;
        s->v1_h2g_ready = false;
    } else if (s->cp_v4_ready && s->cp_poll_timer &&
               qemu_host_focus_is_active()) {
        s->cp_focus_last = true;
        timer_mod(s->cp_poll_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + VMPORT_CP_POLL_MS);
    }

    VMPortGuestRPCChannel *dnd_ch = vmport_tclo_find_by_app(s, "toolbox-dnd");
    if (dnd_ch) {
        vmport_tclo_channel_enqueue_str(
            dnd_ch,
            enabled ? "Set_Option copypaste 1" : "Set_Option copypaste 0");
    }
}

void vmport_runtime_set_host_refresh_hz(uint32_t hz)
{
    if (hz >= 24 && hz <= 240) {
        qatomic_set(&vmport_host_refresh_hz, hz);
    }
}

uint32_t vmport_runtime_get_host_refresh_hz(void)
{
    return qatomic_read(&vmport_host_refresh_hz);
}

uint32_t vmport_runtime_get_effective_vsync_hz(void)
{
    /* Pass through the host display's detected nominal refresh rate verbatim
     * (e.g. 60 Hz, 75 Hz, 120 Hz, 144 Hz); VMVGA_VSYNC_HZ overrides at callers. */
    return qatomic_read(&vmport_host_refresh_hz);
}

void qmp_x_vmport_set_host_refresh_hz(uint32_t hz, Error **errp)
{
    uint32_t old_hz;

    if (hz < 24 || hz > 240) {
        error_setg(errp, "Invalid refresh rate %u (expected 24..240 Hz)", hz);
        return;
    }
    old_hz = qatomic_read(&vmport_host_refresh_hz);
    qatomic_set(&vmport_host_refresh_hz, hz);
    qemu_host_vsync_notify_refresh_change(hz, old_hz, true);
}

void qmp_x_vmport_hgfs_add(const char *name,
                           const char *path,
                           bool has_readonly,
                           bool readonly,
                           Error **errp)
{
    vmport_runtime_hgfs_add_share(name, path, has_readonly ? readonly : false,
                                  errp);
}

void qmp_x_vmport_hgfs_remove(const char *name, Error **errp)
{
    vmport_runtime_hgfs_remove_share(name, errp);
}

VMPortHgfsListResult *qmp_x_vmport_hgfs_list(Error **errp)
{
    VMPortState *s = port_state;
    VMPortHgfsListResult *res;
    VMPortHgfsShareInfoList **tail;
    g_autoptr(GPtrArray) snaps = NULL;
    guint i;

    if (!s || !s->hgfs) {
        error_setg(errp, "VMPort HGFS server is not realized");
        return NULL;
    }

    res = g_new0(VMPortHgfsListResult, 1);
    res->enabled = vmport_hgfs_is_enabled(s->hgfs);
    tail = &res->shares;

    snaps = vmport_hgfs_list_shares(s->hgfs);
    for (i = 0; i < snaps->len; i++) {
        const VMPortHgfsShareSnapshot *snap = g_ptr_array_index(snaps, i);
        VMPortHgfsShareInfo *item = g_new0(VMPortHgfsShareInfo, 1);
        item->name = g_strdup(snap->name);
        item->path = g_strdup(snap->host_path);
        item->readonly = snap->read_only;
        QAPI_LIST_APPEND(tail, item);
    }

    return res;
}

void qmp_x_vmport_hgfs_enable(bool enabled, Error **errp)
{
    vmport_runtime_hgfs_set_enabled(enabled, errp);
}

static void vmport_register_types(void)
{
    type_register_static(&vmport_info);
}

type_init(vmport_register_types)
