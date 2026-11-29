#include "qemu/osdep.h"
#include "qapi/error.h"
#include "chardev/char.h"
#include "qemu/buffer.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/option.h"
#include "qemu/queue.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "qom/compat-properties.h"
#include "hw/core/qdev.h"
#include "hw/core/qdev-properties.h"
#include "migration/blocker.h"
#include "ui/clipboard.h"
#include "ui/console.h"
#include "ui/input.h"
#include "migration/vmstate.h"
#include "trace.h"

#include "qapi/qapi-types-char.h"
#include "qapi/qapi-types-ui.h"

#include "spice/vd_agent.h"

#define VDAGENT_BUFFER_LIMIT (1 * MiB)
#define VDAGENT_CLIPBOARD_BUFFER_LIMIT (32 * MiB)
#define VDAGENT_MAX_RECV_MSG_SIZE (64 * MiB)
#define VDAGENT_FILE_XFER_CHUNK_SIZE (32 * KiB)
#define VDAGENT_FILE_XFER_HIGHWATER  (256 * KiB)
#define VDAGENT_FILE_XFER_BURST      4
#define VDAGENT_MOUSE_DEFAULT true
#define VDAGENT_CLIPBOARD_DEFAULT false

typedef struct VDAgentFileXferTask {
    uint32_t id;
    int fd;
    char *basename;
    uint64_t total_size;
    uint64_t sent_bytes;
    bool start_sent;
    bool can_send;
    bool eof_sent;
    QTAILQ_ENTRY(VDAgentFileXferTask) next;
} VDAgentFileXferTask;

struct VDAgentChardev {
    Chardev parent;

    /* needed for machine versions < 10.1 when migration was not supported */
    Error *migration_blocker;
    bool migration_blocked;

    /* config */
    bool mouse;
    bool clipboard;

    /* guest vdagent */
    bool connected;
    uint32_t caps;
    VDIChunkHeader chunk;
    uint32_t chunksize;
    uint8_t *msgbuf;
    uint32_t msgsize;
    uint8_t *xbuf;
    uint32_t xoff, xsize;
    GByteArray *outbuf;

    /* mouse */
    DeviceState mouse_dev;
    uint32_t mouse_x;
    uint32_t mouse_y;
    uint32_t mouse_btn;
    uint32_t mouse_display;
    QemuInputHandlerState *mouse_hs;

    /* clipboard */
    QemuClipboardPeer cbpeer;
    uint32_t last_serial[QEMU_CLIPBOARD_SELECTION__COUNT];
    uint32_t cbpending[QEMU_CLIPBOARD_SELECTION__COUNT];

    /* file transfer (host -> guest drag-and-drop) */
    uint32_t xfer_next_id;
    QTAILQ_HEAD(, VDAgentFileXferTask) xfer_tasks;
    QEMUBH *xfer_bh;

    /* monitors config (dynamic guest resolution) */
    uint32_t last_mon_w;
    uint32_t last_mon_h;
    uint32_t pending_mon_req_w;
    uint32_t pending_mon_req_h;
    uint32_t last_sent_mon_w;
    uint32_t last_sent_mon_h;
    uint32_t mon_before_w;
    uint32_t mon_before_h;
    uint32_t mon_tried_mask;
    uint8_t mon_fallback_attempts;
    QEMUTimer *mon_verify_timer;

    QLIST_ENTRY(VDAgentChardev) list_next;
};
typedef struct VDAgentChardev VDAgentChardev;

static QLIST_HEAD(, VDAgentChardev) vdagent_list =
    QLIST_HEAD_INITIALIZER(vdagent_list);

#define TYPE_CHARDEV_QEMU_VDAGENT "chardev-qemu-vdagent"

DECLARE_INSTANCE_CHECKER(VDAgentChardev, QEMU_VDAGENT_CHARDEV,
                         TYPE_CHARDEV_QEMU_VDAGENT);

/* ------------------------------------------------------------------ */
/* names, for debug logging                                           */

static const char *cap_name[] = {
    [VD_AGENT_CAP_MOUSE_STATE]                    = "mouse-state",
    [VD_AGENT_CAP_MONITORS_CONFIG]                = "monitors-config",
    [VD_AGENT_CAP_REPLY]                          = "reply",
    [VD_AGENT_CAP_CLIPBOARD]                      = "clipboard",
    [VD_AGENT_CAP_DISPLAY_CONFIG]                 = "display-config",
    [VD_AGENT_CAP_CLIPBOARD_BY_DEMAND]            = "clipboard-by-demand",
    [VD_AGENT_CAP_CLIPBOARD_SELECTION]            = "clipboard-selection",
    [VD_AGENT_CAP_SPARSE_MONITORS_CONFIG]         = "sparse-monitors-config",
    [VD_AGENT_CAP_GUEST_LINEEND_LF]               = "guest-lineend-lf",
    [VD_AGENT_CAP_GUEST_LINEEND_CRLF]             = "guest-lineend-crlf",
    [VD_AGENT_CAP_MAX_CLIPBOARD]                  = "max-clipboard",
    [VD_AGENT_CAP_AUDIO_VOLUME_SYNC]              = "audio-volume-sync",
    [VD_AGENT_CAP_MONITORS_CONFIG_POSITION]       = "monitors-config-position",
    [VD_AGENT_CAP_FILE_XFER_DISABLED]             = "file-xfer-disabled",
    [VD_AGENT_CAP_FILE_XFER_DETAILED_ERRORS]      = "file-xfer-detailed-errors",
    [VD_AGENT_CAP_GRAPHICS_DEVICE_INFO]           = "graphics-device-info",
    [VD_AGENT_CAP_CLIPBOARD_NO_RELEASE_ON_REGRAB] = "clipboard-no-release-on-regrab",
    [VD_AGENT_CAP_CLIPBOARD_GRAB_SERIAL]          = "clipboard-grab-serial",
};

static const char *msg_name[] = {
    [VD_AGENT_MOUSE_STATE]           = "mouse-state",
    [VD_AGENT_MONITORS_CONFIG]       = "monitors-config",
    [VD_AGENT_REPLY]                 = "reply",
    [VD_AGENT_CLIPBOARD]             = "clipboard",
    [VD_AGENT_DISPLAY_CONFIG]        = "display-config",
    [VD_AGENT_ANNOUNCE_CAPABILITIES] = "announce-capabilities",
    [VD_AGENT_CLIPBOARD_GRAB]        = "clipboard-grab",
    [VD_AGENT_CLIPBOARD_REQUEST]     = "clipboard-request",
    [VD_AGENT_CLIPBOARD_RELEASE]     = "clipboard-release",
    [VD_AGENT_FILE_XFER_START]       = "file-xfer-start",
    [VD_AGENT_FILE_XFER_STATUS]      = "file-xfer-status",
    [VD_AGENT_FILE_XFER_DATA]        = "file-xfer-data",
    [VD_AGENT_CLIENT_DISCONNECTED]   = "client-disconnected",
    [VD_AGENT_MAX_CLIPBOARD]         = "max-clipboard",
    [VD_AGENT_AUDIO_VOLUME_SYNC]     = "audio-volume-sync",
    [VD_AGENT_GRAPHICS_DEVICE_INFO]  = "graphics-device-info",
};

static const char *sel_name[] = {
    [VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD] = "clipboard",
    [VD_AGENT_CLIPBOARD_SELECTION_PRIMARY]   = "primary",
    [VD_AGENT_CLIPBOARD_SELECTION_SECONDARY] = "secondary",
};

static const char *type_name[] = {
    [VD_AGENT_CLIPBOARD_NONE]       = "none",
    [VD_AGENT_CLIPBOARD_UTF8_TEXT]  = "text",
    [VD_AGENT_CLIPBOARD_IMAGE_PNG]  = "png",
    [VD_AGENT_CLIPBOARD_IMAGE_BMP]  = "bmp",
    [VD_AGENT_CLIPBOARD_IMAGE_TIFF] = "tiff",
    [VD_AGENT_CLIPBOARD_IMAGE_JPG]  = "jpg",
    [VD_AGENT_CLIPBOARD_FILE_LIST]  = "files",
};

#define GET_NAME(_m, _v) \
    (((_v) < ARRAY_SIZE(_m) && (_m[_v])) ? (_m[_v]) : "???")

/* ------------------------------------------------------------------ */
/* send messages                                                      */

static void vdagent_send_buf(VDAgentChardev *vd)
{
    uint32_t len;

    while (vd->outbuf->len) {
        len = qemu_chr_be_can_write(CHARDEV(vd));
        if (len == 0) {
            return;
        }
        if (len > vd->outbuf->len) {
            len = vd->outbuf->len;
        }
        qemu_chr_be_write(CHARDEV(vd), vd->outbuf->data, len);
        g_byte_array_remove_range(vd->outbuf, 0, len);
    }
}

static bool vdagent_send_msg(VDAgentChardev *vd, VDAgentMessage *msg)
{
    uint8_t *msgbuf = (void *)msg;
    uint32_t msgsize = sizeof(VDAgentMessage) + msg->size;
    uint32_t msgoff = 0;
    VDIChunkHeader chunk;

    trace_vdagent_send(GET_NAME(msg_name, msg->type));

    msg->protocol = VD_AGENT_PROTOCOL;

    uint32_t limit = (msg->type == VD_AGENT_CLIPBOARD)
                         ? VDAGENT_CLIPBOARD_BUFFER_LIMIT
                         : VDAGENT_BUFFER_LIMIT;

    if (vd->outbuf->len + msgsize > limit) {
        error_report("buffer full, dropping message");
        return false;
    }

    while (msgoff < msgsize) {
        chunk.port = VDP_CLIENT_PORT;
        chunk.size = msgsize - msgoff;
        if (chunk.size > 1024) {
            chunk.size = 1024;
        }
        g_byte_array_append(vd->outbuf, (void *)&chunk, sizeof(chunk));
        g_byte_array_append(vd->outbuf, msgbuf + msgoff, chunk.size);
        msgoff += chunk.size;
    }
    vdagent_send_buf(vd);
    return true;
}

static void vdagent_send_caps(VDAgentChardev *vd, bool request)
{
    g_autofree VDAgentMessage *msg = g_malloc0(sizeof(VDAgentMessage) +
                                               sizeof(VDAgentAnnounceCapabilities) +
                                               sizeof(uint32_t));
    VDAgentAnnounceCapabilities *caps = (void *)msg->data;

    msg->type = VD_AGENT_ANNOUNCE_CAPABILITIES;
    msg->size = sizeof(VDAgentAnnounceCapabilities) + sizeof(uint32_t);
    if (vd->mouse) {
        caps->caps[0] |= (1u << VD_AGENT_CAP_MOUSE_STATE);
    }
    caps->caps[0] |= (1u << VD_AGENT_CAP_MONITORS_CONFIG);
    caps->caps[0] |= (1u << VD_AGENT_CAP_MONITORS_CONFIG_POSITION);
    caps->caps[0] |= (1u << VD_AGENT_CAP_REPLY);
    if (vd->clipboard) {
        caps->caps[0] |= (1u << VD_AGENT_CAP_CLIPBOARD_BY_DEMAND);
        caps->caps[0] |= (1u << VD_AGENT_CAP_CLIPBOARD_SELECTION);
        caps->caps[0] |= (1u << VD_AGENT_CAP_CLIPBOARD_GRAB_SERIAL);
    }

    caps->request = request;
    vdagent_send_msg(vd, msg);
}

/* ------------------------------------------------------------------ */
/* mouse events                                                       */

static bool have_mouse(VDAgentChardev *vd)
{
    return vd->mouse &&
        (vd->caps & (1 << VD_AGENT_CAP_MOUSE_STATE));
}

static void vdagent_send_mouse(VDAgentChardev *vd)
{
    g_autofree VDAgentMessage *msg = g_malloc0(sizeof(VDAgentMessage) +
                                               sizeof(VDAgentMouseState));
    VDAgentMouseState *mouse = (void *)msg->data;

    msg->type = VD_AGENT_MOUSE_STATE;
    msg->size = sizeof(VDAgentMouseState);

    mouse->x          = vd->mouse_x;
    mouse->y          = vd->mouse_y;
    mouse->buttons    = vd->mouse_btn;
    mouse->display_id = vd->mouse_display;

    vdagent_send_msg(vd, msg);
}

static void vdagent_pointer_event(DeviceState *dev, QemuConsole *src,
                                  QemuInputEvent *evt)
{
    static const int bmap[INPUT_BUTTON__MAX] = {
        [INPUT_BUTTON_LEFT]        = VD_AGENT_LBUTTON_MASK,
        [INPUT_BUTTON_RIGHT]       = VD_AGENT_RBUTTON_MASK,
        [INPUT_BUTTON_MIDDLE]      = VD_AGENT_MBUTTON_MASK,
        [INPUT_BUTTON_WHEEL_UP]    = VD_AGENT_UBUTTON_MASK,
        [INPUT_BUTTON_WHEEL_DOWN]  = VD_AGENT_DBUTTON_MASK,
#ifdef VD_AGENT_EBUTTON_MASK
        [INPUT_BUTTON_SIDE]        = VD_AGENT_SBUTTON_MASK,
        [INPUT_BUTTON_EXTRA]       = VD_AGENT_EBUTTON_MASK,
#endif
    };

    VDAgentChardev *vd = container_of(dev, struct VDAgentChardev, mouse_dev);
    uint32_t xres, yres;

    switch (evt->type) {
    case INPUT_EVENT_KIND_ABS:
        xres = qemu_console_get_width(src, 1024);
        yres = qemu_console_get_height(src, 768);
        if (evt->abs.axis == INPUT_AXIS_X) {
            vd->mouse_x = qemu_input_scale_axis(evt->abs.value,
                                                INPUT_EVENT_ABS_MIN,
                                                INPUT_EVENT_ABS_MAX,
                                                0, xres);
        } else if (evt->abs.axis == INPUT_AXIS_Y) {
            vd->mouse_y = qemu_input_scale_axis(evt->abs.value,
                                                INPUT_EVENT_ABS_MIN,
                                                INPUT_EVENT_ABS_MAX,
                                                0, yres);
        }
        vd->mouse_display = qemu_console_get_index(src);
        break;

    case INPUT_EVENT_KIND_BTN:
        if (evt->btn.down) {
            vd->mouse_btn |= bmap[evt->btn.button];
        } else {
            vd->mouse_btn &= ~bmap[evt->btn.button];
        }
        break;

    default:
        /* keep gcc happy */
        break;
    }
}

static void vdagent_pointer_sync(DeviceState *dev)
{
    VDAgentChardev *vd = container_of(dev, struct VDAgentChardev, mouse_dev);

    if (vd->caps & (1 << VD_AGENT_CAP_MOUSE_STATE)) {
        vdagent_send_mouse(vd);
    }
}

static const QemuInputHandler vdagent_mouse_handler = {
    .name  = "vdagent mouse",
    .mask  = INPUT_EVENT_MASK_BTN | INPUT_EVENT_MASK_ABS,
    .event = vdagent_pointer_event,
    .sync  = vdagent_pointer_sync,
};

/* ------------------------------------------------------------------ */
/* clipboard                                                          */

static bool have_clipboard(VDAgentChardev *vd)
{
    return vd->clipboard &&
        (vd->caps & (1 << VD_AGENT_CAP_CLIPBOARD_BY_DEMAND));
}

static bool have_selection(VDAgentChardev *vd)
{
    return vd->caps & (1 << VD_AGENT_CAP_CLIPBOARD_SELECTION);
}

static bool have_clipboard_serial(VDAgentChardev *vd)
{
    return vd->caps & (1 << VD_AGENT_CAP_CLIPBOARD_GRAB_SERIAL);
}

static uint32_t type_qemu_to_vdagent(enum QemuClipboardType type)
{
    switch (type) {
    case QEMU_CLIPBOARD_TYPE_TEXT:
        return VD_AGENT_CLIPBOARD_UTF8_TEXT;
    case QEMU_CLIPBOARD_TYPE_IMAGE_PNG:
        return VD_AGENT_CLIPBOARD_IMAGE_PNG;
    case QEMU_CLIPBOARD_TYPE_IMAGE_TIFF:
        return VD_AGENT_CLIPBOARD_IMAGE_TIFF;
    case QEMU_CLIPBOARD_TYPE_IMAGE_BMP:
        return VD_AGENT_CLIPBOARD_IMAGE_BMP;
    default:
        return VD_AGENT_CLIPBOARD_NONE;
    }
}

static bool type_vdagent_to_qemu(uint32_t vd_type, QemuClipboardType *out)
{
    switch (vd_type) {
    case VD_AGENT_CLIPBOARD_UTF8_TEXT:
        *out = QEMU_CLIPBOARD_TYPE_TEXT;
        return true;
    case VD_AGENT_CLIPBOARD_IMAGE_PNG:
        *out = QEMU_CLIPBOARD_TYPE_IMAGE_PNG;
        return true;
    case VD_AGENT_CLIPBOARD_IMAGE_TIFF:
        *out = QEMU_CLIPBOARD_TYPE_IMAGE_TIFF;
        return true;
    case VD_AGENT_CLIPBOARD_IMAGE_BMP:
        *out = QEMU_CLIPBOARD_TYPE_IMAGE_BMP;
        return true;
    default:
        return false;
    }
}

static void vdagent_send_clipboard_grab(VDAgentChardev *vd,
                                        QemuClipboardInfo *info)
{
    g_autofree VDAgentMessage *msg =
        g_malloc0(sizeof(VDAgentMessage) +
                  sizeof(uint32_t) * (QEMU_CLIPBOARD_TYPE__COUNT + 1) +
                  sizeof(uint32_t));
    uint8_t *s = msg->data;
    uint32_t *data = (uint32_t *)msg->data;
    uint32_t q, type;

    if (have_selection(vd)) {
        *s = info->selection;
        data++;
        msg->size += sizeof(uint32_t);
    } else if (info->selection != QEMU_CLIPBOARD_SELECTION_CLIPBOARD) {
        return;
    }

    if (have_clipboard_serial(vd)) {
        if (!info->has_serial) {
            /* client should win */
            info->serial = vd->last_serial[info->selection]++;
            info->has_serial = true;
        }
        *data = info->serial;
        data++;
        msg->size += sizeof(uint32_t);
    }

    for (q = 0; q < QEMU_CLIPBOARD_TYPE__COUNT; q++) {
        type = type_qemu_to_vdagent(q);
        if (type != VD_AGENT_CLIPBOARD_NONE && info->types[q].available) {
            *data = type;
            data++;
            msg->size += sizeof(uint32_t);
        }
    }

    msg->type = VD_AGENT_CLIPBOARD_GRAB;
    vdagent_send_msg(vd, msg);
}

static void vdagent_send_clipboard_release(VDAgentChardev *vd,
                                           QemuClipboardInfo *info)
{
    g_autofree VDAgentMessage *msg = g_malloc0(sizeof(VDAgentMessage) +
                                               sizeof(uint32_t));

    if (have_selection(vd)) {
        uint8_t *s = msg->data;
        *s = info->selection;
        msg->size += sizeof(uint32_t);
    } else if (info->selection != QEMU_CLIPBOARD_SELECTION_CLIPBOARD) {
        return;
    }

    msg->type = VD_AGENT_CLIPBOARD_RELEASE;
    vdagent_send_msg(vd, msg);
}

static void vdagent_send_clipboard_data(VDAgentChardev *vd,
                                        QemuClipboardInfo *info,
                                        QemuClipboardType type)
{
    g_autofree VDAgentMessage *msg = g_malloc0(sizeof(VDAgentMessage) +
                                               sizeof(uint32_t) * 2 +
                                               info->types[type].size);

    uint8_t *s = msg->data;
    uint32_t *data = (uint32_t *)msg->data;

    if (have_selection(vd)) {
        *s = info->selection;
        data++;
        msg->size += sizeof(uint32_t);
    } else if (info->selection != QEMU_CLIPBOARD_SELECTION_CLIPBOARD) {
        return;
    }

    *data = type_qemu_to_vdagent(type);
    data++;
    msg->size += sizeof(uint32_t);

    if (info->types[type].size > 0 && info->types[type].data != NULL) {
        memcpy(data, info->types[type].data, info->types[type].size);
        msg->size += info->types[type].size;
    }

    msg->type = VD_AGENT_CLIPBOARD;
    vdagent_send_msg(vd, msg);
}

static void vdagent_send_empty_clipboard_data(VDAgentChardev *vd,
                                              QemuClipboardSelection selection,
                                              QemuClipboardType type)
{
    g_autoptr(QemuClipboardInfo) info = qemu_clipboard_info_new(&vd->cbpeer, selection);

    trace_vdagent_send_empty_clipboard();
    vdagent_send_clipboard_data(vd, info, type);
}

static void vdagent_clipboard_update_info(VDAgentChardev *vd,
                                          QemuClipboardInfo *info)
{
    QemuClipboardSelection s = info->selection;
    QemuClipboardType type;
    bool self_update = info->owner == &vd->cbpeer;

    if (info != qemu_clipboard_info(s)) {
        vd->cbpending[s] = 0;
        if (!self_update) {
            if (info->owner) {
                vdagent_send_clipboard_grab(vd, info);
            } else {
                vdagent_send_clipboard_release(vd, info);
            }
        }
        return;
    }

    if (self_update) {
        return;
    }

    for (type = 0; type < QEMU_CLIPBOARD_TYPE__COUNT; type++) {
        if (vd->cbpending[s] & (1 << type)) {
            vd->cbpending[s] &= ~(1 << type);
            vdagent_send_clipboard_data(vd, info, type);
        }
    }
}

static void vdagent_clipboard_reset_serial(VDAgentChardev *vd)
{
    Chardev *chr = CHARDEV(vd);

    if (!have_clipboard_serial(vd)) {
        return;
    }
    /* reopen the agent connection to reset the serial state */
    qemu_chr_be_event(chr, CHR_EVENT_CLOSED);
    /* OPENED again after the guest disconnected, see set_fe_open */
}

static void vdagent_clipboard_notify(Notifier *notifier, void *data)
{
    VDAgentChardev *vd =
        container_of(notifier, VDAgentChardev, cbpeer.notifier);
    QemuClipboardNotify *notify = data;

    switch (notify->type) {
    case QEMU_CLIPBOARD_UPDATE_INFO:
        vdagent_clipboard_update_info(vd, notify->info);
        return;
    case QEMU_CLIPBOARD_RESET_SERIAL:
        vdagent_clipboard_reset_serial(vd);
        return;
    }
}

static void vdagent_clipboard_request(QemuClipboardInfo *info,
                                      QemuClipboardType qtype)
{
    VDAgentChardev *vd = container_of(info->owner, VDAgentChardev, cbpeer);
    g_autofree VDAgentMessage *msg = g_malloc0(sizeof(VDAgentMessage) +
                                               sizeof(uint32_t) * 2);
    uint32_t type = type_qemu_to_vdagent(qtype);
    uint8_t *s = msg->data;
    uint32_t *data = (uint32_t *)msg->data;

    if (type == VD_AGENT_CLIPBOARD_NONE) {
        return;
    }

    if (have_selection(vd)) {
        *s = info->selection;
        data++;
        msg->size += sizeof(uint32_t);
    }

    *data = type;
    msg->size += sizeof(uint32_t);

    msg->type = VD_AGENT_CLIPBOARD_REQUEST;
    vdagent_send_msg(vd, msg);
}

static void vdagent_clipboard_recv_grab(VDAgentChardev *vd, uint8_t s, uint32_t size, void *data)
{
    g_autoptr(QemuClipboardInfo) info = NULL;

    trace_vdagent_cb_grab_selection(GET_NAME(sel_name, s));
    info = qemu_clipboard_info_new(&vd->cbpeer, s);
    if (have_clipboard_serial(vd)) {
        if (size < sizeof(uint32_t)) {
            /* this shouldn't happen! */
            return;
        }

        info->has_serial = true;
        info->serial = *(uint32_t *)data;
        if (info->serial < vd->last_serial[s]) {
            trace_vdagent_cb_grab_discard(GET_NAME(sel_name, s),
                                          vd->last_serial[s], info->serial);
            /* discard lower-ordering guest grab */
            return;
        }
        vd->last_serial[s] = info->serial;
        data += sizeof(uint32_t);
        size -= sizeof(uint32_t);
    }
    if (size > sizeof(uint32_t) * 10) {
        /*
         * spice has 6 types as of 2021. Limiting to 10 entries
         * so we have some wiggle room.
         */
        return;
    }
    while (size >= sizeof(uint32_t)) {
        uint32_t vd_type = *(uint32_t *)data;
        QemuClipboardType qtype;
        trace_vdagent_cb_grab_type(GET_NAME(type_name, vd_type));
        if (type_vdagent_to_qemu(vd_type, &qtype)) {
            info->types[qtype].available = true;
        }
        data += sizeof(uint32_t);
        size -= sizeof(uint32_t);
    }
    qemu_clipboard_update(info);
}

static void vdagent_clipboard_recv_request(VDAgentChardev *vd, uint8_t s, uint32_t size, void *data)
{
    QemuClipboardType type;
    QemuClipboardInfo *info;

    if (size < sizeof(uint32_t)) {
        return;
    }
    if (!type_vdagent_to_qemu(*(uint32_t *)data, &type)) {
        return;
    }

    info = qemu_clipboard_info(s);
    if (info && info->types[type].available && info->owner != &vd->cbpeer) {
        if (info->types[type].data) {
            vdagent_send_clipboard_data(vd, info, type);
        } else {
            vd->cbpending[s] |= (1 << type);
            qemu_clipboard_request(info, type);
        }
    } else {
        vdagent_send_empty_clipboard_data(vd, s, type);
    }
}

static void vdagent_clipboard_recv_data(VDAgentChardev *vd, uint8_t s, uint32_t size, void *data)
{
    QemuClipboardType type;
    uint32_t raw_type;

    if (size < sizeof(uint32_t)) {
        return;
    }
    raw_type = *(uint32_t *)data;
    if (raw_type == VD_AGENT_CLIPBOARD_NONE) {
        if (qemu_clipboard_peer_owns(&vd->cbpeer, s)) {
            QemuClipboardInfo *info = qemu_clipboard_info(s);
            for (int t = 0; info && t < QEMU_CLIPBOARD_TYPE__COUNT; t++) {
                if (info->types[t].requested && !info->types[t].data) {
                    qemu_clipboard_set_data(&vd->cbpeer, info, t, 0, NULL, true);
                }
            }
        }
        return;
    }
    if (!type_vdagent_to_qemu(raw_type, &type)) {
        return;
    }
    data += 4;
    size -= 4;

    if (qemu_clipboard_peer_owns(&vd->cbpeer, s)) {
        qemu_clipboard_set_data(&vd->cbpeer, qemu_clipboard_info(s),
                                type, size, data, true);
    }
}

static void vdagent_clipboard_recv_release(VDAgentChardev *vd, uint8_t s)
{
    qemu_clipboard_peer_release(&vd->cbpeer, s);
}

static void vdagent_chr_recv_clipboard(VDAgentChardev *vd, VDAgentMessage *msg)
{
    uint8_t s = VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD;
    uint32_t size = msg->size;
    void *data = msg->data;

    if (have_selection(vd)) {
        if (size < 4) {
            return;
        }
        s = *(uint8_t *)data;
        if (s >= QEMU_CLIPBOARD_SELECTION__COUNT) {
            return;
        }
        data += 4;
        size -= 4;
    }

    switch (msg->type) {
    case VD_AGENT_CLIPBOARD_GRAB:
        return vdagent_clipboard_recv_grab(vd, s, size, data);
    case VD_AGENT_CLIPBOARD_REQUEST:
        return vdagent_clipboard_recv_request(vd, s, size, data);
    case VD_AGENT_CLIPBOARD: /* data */
        return vdagent_clipboard_recv_data(vd, s, size, data);
    case VD_AGENT_CLIPBOARD_RELEASE:
        return vdagent_clipboard_recv_release(vd, s);
    default:
        g_assert_not_reached();
    }
}

/* ------------------------------------------------------------------ */
/* file transfer (host -> guest drag-and-drop)                        */

static const char *xfer_status_name(uint32_t status)
{
    switch (status) {
    case VD_AGENT_FILE_XFER_STATUS_CAN_SEND_DATA:
        return "can-send-data";
    case VD_AGENT_FILE_XFER_STATUS_CANCELLED:
        return "cancelled";
    case VD_AGENT_FILE_XFER_STATUS_ERROR:
        return "error";
    case VD_AGENT_FILE_XFER_STATUS_SUCCESS:
        return "success";
    case VD_AGENT_FILE_XFER_STATUS_NOT_ENOUGH_SPACE:
        return "not-enough-space";
    case VD_AGENT_FILE_XFER_STATUS_SESSION_LOCKED:
        return "session-locked";
    case VD_AGENT_FILE_XFER_STATUS_VDAGENT_NOT_CONNECTED:
        return "vdagent-not-connected";
    case VD_AGENT_FILE_XFER_STATUS_DISABLED:
        return "disabled";
    default:
        return "unknown";
    }
}

static char *vdagent_sanitize_filename(const char *path)
{
    g_autofree char *raw_base = g_path_get_basename(path);
    g_autofree char *norm = NULL;
    char *out;

    if (!raw_base || !raw_base[0] ||
        strcmp(raw_base, ".") == 0 || strcmp(raw_base, "..") == 0 ||
        strcmp(raw_base, "/") == 0) {
        return NULL;
    }

    if (g_utf8_validate(raw_base, -1, NULL)) {
        /* macOS APFS/HFS+ paths may be NFD; normalize to NFC for Windows. */
        norm = g_utf8_normalize(raw_base, -1, G_NORMALIZE_NFC);
    }

    out = g_strdup(norm ? norm : raw_base);
    for (char *p = out; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == '\\' || c == '/' || c == ':' ||
            c == '*' || c == '?' || c == '"' || c == '<' ||
            c == '>' || c == '|') {
            *p = '_';
        }
    }
    return out;
}

static VDAgentFileXferTask *vdagent_xfer_find(VDAgentChardev *vd, uint32_t id)
{
    VDAgentFileXferTask *task;

    QTAILQ_FOREACH(task, &vd->xfer_tasks, next) {
        if (task->id == id) {
            return task;
        }
    }
    return NULL;
}

static void vdagent_xfer_task_free(VDAgentChardev *vd,
                                   VDAgentFileXferTask *task)
{
    QTAILQ_REMOVE(&vd->xfer_tasks, task, next);
    if (task->fd >= 0) {
        close(task->fd);
        task->fd = -1;
    }
    g_free(task->basename);
    g_free(task);
}

static void vdagent_xfer_cancel_all(VDAgentChardev *vd)
{
    VDAgentFileXferTask *task, *tmp;

    if (vd->xfer_bh) {
        qemu_bh_cancel(vd->xfer_bh);
    }
    QTAILQ_FOREACH_SAFE(task, &vd->xfer_tasks, next, tmp) {
        vdagent_xfer_task_free(vd, task);
    }
}

static void vdagent_xfer_send_status(VDAgentChardev *vd, uint32_t id,
                                     uint32_t result)
{
    g_autofree VDAgentMessage *msg =
        g_malloc0(sizeof(VDAgentMessage) + sizeof(VDAgentFileXferStatusMessage));
    VDAgentFileXferStatusMessage st = {
        .id = id,
        .result = result,
    };

    msg->type = VD_AGENT_FILE_XFER_STATUS;
    msg->size = sizeof(st);
    memcpy(msg->data, &st, sizeof(st));
    (void)vdagent_send_msg(vd, msg);
}

static bool vdagent_xfer_send_start(VDAgentChardev *vd,
                                    VDAgentFileXferTask *task)
{
    g_autofree char *meta = g_strdup_printf(
        "[vdagent-file-xfer]\nname=%s\nsize=%" PRIu64 "\n",
        task->basename, task->total_size);
    size_t meta_len = strlen(meta) + 1; /* include NUL for vdagent-win */
    size_t payload = sizeof(VDAgentFileXferStartMessage) + meta_len;
    g_autofree VDAgentMessage *msg = g_malloc0(sizeof(VDAgentMessage) + payload);
    VDAgentFileXferStartMessage hdr = {
        .id = task->id,
    };

    if (vd->outbuf->len + sizeof(VDAgentMessage) + payload >
        VDAGENT_BUFFER_LIMIT) {
        return false;
    }

    msg->type = VD_AGENT_FILE_XFER_START;
    msg->size = (uint32_t)payload;
    memcpy(msg->data, &hdr, sizeof(hdr));
    memcpy(msg->data + sizeof(hdr), meta, meta_len);

    if (!vdagent_send_msg(vd, msg)) {
        return false;
    }
    task->start_sent = true;
    return true;
}

static void vdagent_xfer_pump(VDAgentChardev *vd)
{
    VDAgentFileXferTask *task, *tmp;
    int chunks_sent = 0;
    bool more_work = false;

    if (!vd->connected) {
        return;
    }

    /* 1. Flush any pending FILE_XFER_START control messages first. */
    QTAILQ_FOREACH(task, &vd->xfer_tasks, next) {
        if (!task->start_sent) {
            if (vd->outbuf->len >= VDAGENT_FILE_XFER_HIGHWATER) {
                return;
            }
            if (!vdagent_xfer_send_start(vd, task)) {
                return;
            }
        }
    }

    /* 2. Stream data chunks with bounded burst and outbuf backpressure. */
    QTAILQ_FOREACH_SAFE(task, &vd->xfer_tasks, next, tmp) {
        if (!task->start_sent || !task->can_send || task->eof_sent) {
            continue;
        }
        while (chunks_sent < VDAGENT_FILE_XFER_BURST &&
               vd->outbuf->len < VDAGENT_FILE_XFER_HIGHWATER) {
            if (task->total_size == 0) {
                g_autofree VDAgentMessage *msg =
                    g_malloc0(sizeof(VDAgentMessage) +
                              sizeof(VDAgentFileXferDataMessage));
                VDAgentFileXferDataMessage hdr = {
                    .id = task->id,
                    .size = 0,
                };
                msg->type = VD_AGENT_FILE_XFER_DATA;
                msg->size = sizeof(hdr);
                memcpy(msg->data, &hdr, sizeof(hdr));
                if (!vdagent_send_msg(vd, msg)) {
                    return;
                }
                task->eof_sent = true;
                chunks_sent++;
                break;
            }

            uint64_t rem = task->total_size - task->sent_bytes;
            if (rem == 0) {
                task->eof_sent = true;
                break;
            }

            size_t want = (size_t)MIN(rem, (uint64_t)VDAGENT_FILE_XFER_CHUNK_SIZE);
            size_t payload = sizeof(VDAgentFileXferDataMessage) + want;
            g_autofree VDAgentMessage *msg =
                g_malloc(sizeof(VDAgentMessage) + payload);
            ssize_t n;

            do {
                n = pread(task->fd,
                          msg->data + sizeof(VDAgentFileXferDataMessage),
                          want, (off_t)task->sent_bytes);
            } while (n < 0 && errno == EINTR);

            if (n < 0) {
                warn_report("vdagent: read failed for '%s': %s",
                            task->basename, strerror(errno));
                vdagent_xfer_send_status(vd, task->id,
                                         VD_AGENT_FILE_XFER_STATUS_ERROR);
                vdagent_xfer_task_free(vd, task);
                task = NULL;
                break;
            }
            if (n == 0) {
                warn_report("vdagent: unexpected EOF for '%s' "
                            "(sent %" PRIu64 "/%" PRIu64 ")",
                            task->basename, task->sent_bytes,
                            task->total_size);
                vdagent_xfer_send_status(vd, task->id,
                                         VD_AGENT_FILE_XFER_STATUS_CANCELLED);
                vdagent_xfer_task_free(vd, task);
                task = NULL;
                break;
            }

            memset(msg, 0, sizeof(VDAgentMessage));
            msg->type = VD_AGENT_FILE_XFER_DATA;
            msg->size = (uint32_t)(sizeof(VDAgentFileXferDataMessage) +
                                   (size_t)n);
            {
                VDAgentFileXferDataMessage hdr = {
                    .id = task->id,
                    .size = (uint64_t)n,
                };
                memcpy(msg->data, &hdr, sizeof(hdr));
            }
            if (!vdagent_send_msg(vd, msg)) {
                return;
            }
            task->sent_bytes += (uint64_t)n;
            chunks_sent++;
            if (task->sent_bytes >= task->total_size) {
                task->eof_sent = true;
                break;
            }
        }
        if (task && task->can_send && !task->eof_sent) {
            more_work = true;
        }
        if (chunks_sent >= VDAGENT_FILE_XFER_BURST ||
            vd->outbuf->len >= VDAGENT_FILE_XFER_HIGHWATER) {
            break;
        }
    }

    if (more_work && vd->outbuf->len < VDAGENT_FILE_XFER_HIGHWATER &&
        vd->xfer_bh) {
        qemu_bh_schedule(vd->xfer_bh);
    }
}

static void vdagent_xfer_bh(void *opaque)
{
    VDAgentChardev *vd = opaque;

    vdagent_xfer_pump(vd);
}

static void vdagent_chr_recv_file_xfer_status(VDAgentChardev *vd,
                                              VDAgentMessage *msg)
{
    VDAgentFileXferStatusMessage st;
    VDAgentFileXferTask *task;

    if (msg->size < sizeof(st)) {
        return;
    }
    memcpy(&st, msg->data, sizeof(st));

    task = vdagent_xfer_find(vd, st.id);
    if (!task) {
        return;
    }

    switch (st.result) {
    case VD_AGENT_FILE_XFER_STATUS_CAN_SEND_DATA:
        task->can_send = true;
        vdagent_xfer_pump(vd);
        break;
    case VD_AGENT_FILE_XFER_STATUS_SUCCESS:
        info_report("vdagent: transferred '%s' (%" PRIu64 " bytes) to guest",
                    task->basename, task->total_size);
        vdagent_xfer_task_free(vd, task);
        vdagent_xfer_pump(vd);
        break;
    case VD_AGENT_FILE_XFER_STATUS_NOT_ENOUGH_SPACE:
        if (msg->size >= sizeof(st) + sizeof(VDAgentFileXferStatusNotEnoughSpace)) {
            VDAgentFileXferStatusNotEnoughSpace nes;
            memcpy(&nes, msg->data + sizeof(st), sizeof(nes));
            warn_report("vdagent: file transfer '%s' failed: not enough space "
                        "(need %" PRIu64 ", free %" PRIu64 ")",
                        task->basename, task->total_size,
                        (uint64_t)nes.disk_free_space);
        } else {
            warn_report("vdagent: file transfer '%s' failed: not enough space",
                        task->basename);
        }
        vdagent_xfer_task_free(vd, task);
        vdagent_xfer_pump(vd);
        break;
    default:
        warn_report("vdagent: file transfer '%s' ended with status %s (%u)",
                    task->basename, xfer_status_name(st.result), st.result);
        vdagent_xfer_task_free(vd, task);
        vdagent_xfer_pump(vd);
        break;
    }
}

static VDAgentChardev *vdagent_find_connected(void)
{
    VDAgentChardev *vd;

    QLIST_FOREACH(vd, &vdagent_list, list_next) {
        if (vd->connected) {
            return vd;
        }
    }
    return NULL;
}

static int vdagent_send_file_impl(const char *path)
{
    VDAgentChardev *vd;
    struct stat st;
    int fd;
    char *basename;
    VDAgentFileXferTask *task;
    uint32_t id;

    if (!path || !path[0]) {
        return -EINVAL;
    }

    vd = vdagent_find_connected();
    if (!vd) {
        warn_report("vdagent: guest agent not connected; cannot send '%s'",
                    path);
        return -ENOTCONN;
    }
    if (vd->caps & (1u << VD_AGENT_CAP_FILE_XFER_DISABLED)) {
        warn_report("vdagent: file transfer disabled by guest agent");
        return -EPERM;
    }

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        warn_report("vdagent: cannot open '%s': %s", path, strerror(err));
        return -err;
    }
    if (fstat(fd, &st) < 0) {
        int err = errno;
        close(fd);
        warn_report("vdagent: fstat failed for '%s': %s", path, strerror(err));
        return -err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        warn_report("vdagent: skipping non-regular file '%s'", path);
        return S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
    }

    basename = vdagent_sanitize_filename(path);
    if (!basename) {
        close(fd);
        warn_report("vdagent: invalid filename '%s'", path);
        return -EINVAL;
    }

    id = ++vd->xfer_next_id;
    if (id == 0) {
        id = ++vd->xfer_next_id;
    }

    task = g_new0(VDAgentFileXferTask, 1);
    task->id = id;
    task->fd = fd;
    task->basename = basename;
    task->total_size = (uint64_t)st.st_size;
    QTAILQ_INSERT_TAIL(&vd->xfer_tasks, task, next);

    vdagent_xfer_pump(vd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* monitors config (dynamic guest display resolution)                 */

static bool have_monitors_config(VDAgentChardev *vd)
{
    return vd && vd->connected &&
           (vd->caps & (1u << VD_AGENT_CAP_MONITORS_CONFIG));
}

static bool vdagent_monitors_config_supported_impl(void)
{
    return have_monitors_config(vdagent_find_connected());
}

/*
 * Standard modes enumerated by non-QXL Windows display drivers (such as
 * VMware SVGA vm3dmp.sys). When vdagent-win rejects an arbitrary window size
 * via VD_AGENT_REPLY(VD_AGENT_ERROR) because custom_display_escape only works
 * on QXL, we fall back to the closest standard mode so dynamic window resize
 * still works seamlessly with zero extra guest software.
 */
static const struct {
    uint32_t w;
    uint32_t h;
} vdagent_std_modes[] = {
    {  640,  480 },
    {  800,  600 },
    { 1024,  768 },
    { 1152,  864 },
    { 1280,  768 },
    { 1280,  800 },
    { 1280, 1024 },
    { 1366,  768 },
    { 1440,  900 },
    { 1600,  900 },
    { 1600, 1200 },
    { 1680, 1050 },
    { 1920, 1080 },
    { 1920, 1200 },
    { 2560, 1440 },
    { 2560, 1600 },
    { 3840, 2160 },
};

static bool vdagent_is_std_mode(uint32_t w, uint32_t h)
{
    for (size_t i = 0; i < ARRAY_SIZE(vdagent_std_modes); i++) {
        if (vdagent_std_modes[i].w == w && vdagent_std_modes[i].h == h) {
            return true;
        }
    }
    return false;
}

static int vdagent_send_monitors_config_raw(VDAgentChardev *vd,
                                            uint32_t width, uint32_t height)
{
    size_t payload = sizeof(VDAgentMonitorsConfig) + sizeof(VDAgentMonConfig);
    g_autofree VDAgentMessage *msg = NULL;
    VDAgentMonitorsConfig cfg;
    VDAgentMonConfig mon;

    if (!have_monitors_config(vd)) {
        return -ENOTSUP;
    }
    if (width == 0 || height == 0) {
        return -EINVAL;
    }

    msg = g_malloc0(sizeof(VDAgentMessage) + payload);
    msg->type = VD_AGENT_MONITORS_CONFIG;
    msg->size = (uint32_t)payload;

    cfg.num_of_monitors = 1;
    cfg.flags = (vd->caps & (1u << VD_AGENT_CAP_MONITORS_CONFIG_POSITION))
                ? VD_AGENT_CONFIG_MONITORS_FLAG_USE_POS : 0;

    mon.height = height;
    mon.width  = width;
    mon.depth  = 32;
    mon.x      = 0;
    mon.y      = 0;

    memcpy(msg->data, &cfg, sizeof(cfg));
    memcpy(msg->data + sizeof(cfg), &mon, sizeof(mon));

    if (!vdagent_send_msg(vd, msg)) {
        return -EAGAIN;
    }
    vd->last_sent_mon_w = width;
    vd->last_sent_mon_h = height;
    return 0;
}

static int vdagent_pick_fallback_mode(VDAgentChardev *vd,
                                      uint32_t req_w, uint32_t req_h)
{
    int best = -1;
    double best_err = 1e9;
    double req_aspect = (double)req_w / (double)req_h;

    for (size_t i = 0; i < ARRAY_SIZE(vdagent_std_modes); i++) {
        uint32_t mw = vdagent_std_modes[i].w;
        uint32_t mh = vdagent_std_modes[i].h;
        double rw, rh, aspect, err;

        if (vd->mon_tried_mask & (1u << i)) {
            continue;
        }
        if (mw == req_w && mh == req_h) {
            continue;
        }
        rw = (double)mw / (double)req_w;
        rh = (double)mh / (double)req_h;
        aspect = (double)mw / (double)mh;
        err = (rw > 1.0 ? rw - 1.0 : 1.0 - rw) +
              (rh > 1.0 ? rh - 1.0 : 1.0 - rh) +
              0.5 * (aspect > req_aspect ? aspect - req_aspect
                                         : req_aspect - aspect);
        if (err < best_err) {
            best_err = err;
            best = (int)i;
        }
    }
    return best;
}

static void vdagent_try_fallback_mode(VDAgentChardev *vd, bool check_surface)
{
    QemuConsole *con = qemu_console_lookup_by_index(0);
    uint32_t cur_w = con ? (uint32_t)qemu_console_get_width(con, 0) : 0;
    uint32_t cur_h = con ? (uint32_t)qemu_console_get_height(con, 0) : 0;

    if (!vd->connected || vd->pending_mon_req_w == 0 ||
        vd->pending_mon_req_h == 0) {
        return;
    }

    if (check_surface && cur_w > 0 && cur_h > 0) {
        /* Guest switched (either exact match or via VMware Tools). */
        if ((cur_w == vd->last_sent_mon_w && cur_h == vd->last_sent_mon_h) ||
            (vd->mon_before_w > 0 &&
             (cur_w != vd->mon_before_w || cur_h != vd->mon_before_h))) {
            vd->mon_fallback_attempts = 0;
            vd->pending_mon_req_w = 0;
            vd->pending_mon_req_h = 0;
            return;
        }
    }

    if (vd->mon_fallback_attempts < 2) {
        int idx = vdagent_pick_fallback_mode(vd, vd->pending_mon_req_w,
                                             vd->pending_mon_req_h);
        if (idx >= 0) {
            uint32_t mw = vdagent_std_modes[idx].w;
            uint32_t mh = vdagent_std_modes[idx].h;
            vd->mon_tried_mask |= (1u << idx);
            vd->mon_fallback_attempts++;
            if (cur_w == mw && cur_h == mh) {
                /* Already displaying the closest standard mode. */
                vd->mon_fallback_attempts = 0;
                vd->pending_mon_req_w = 0;
                vd->pending_mon_req_h = 0;
                return;
            }
            if (vdagent_send_monitors_config_raw(vd, mw, mh) == 0) {
                return;
            }
        }
    }

    vd->last_mon_w = 0;
    vd->last_mon_h = 0;
    vd->pending_mon_req_w = 0;
    vd->pending_mon_req_h = 0;
}

static void vdagent_mon_verify_cb(void *opaque)
{
    VDAgentChardev *vd = opaque;

    vdagent_try_fallback_mode(vd, true);
}

static int vdagent_set_monitors_config_impl(uint32_t width, uint32_t height)
{
    VDAgentChardev *vd = vdagent_find_connected();
    QemuConsole *con;
    int ret;

    if (!have_monitors_config(vd)) {
        return -ENOTSUP;
    }
    if (width == 0 || height == 0) {
        return -EINVAL;
    }
    if (vd->last_mon_w == width && vd->last_mon_h == height) {
        return 0;
    }

    if (vd->mon_verify_timer) {
        timer_del(vd->mon_verify_timer);
    }
    con = qemu_console_lookup_by_index(0);
    vd->mon_before_w = con ? (uint32_t)qemu_console_get_width(con, 0) : 0;
    vd->mon_before_h = con ? (uint32_t)qemu_console_get_height(con, 0) : 0;
    vd->pending_mon_req_w = width;
    vd->pending_mon_req_h = height;
    vd->mon_tried_mask = 0;
    vd->mon_fallback_attempts = 0;

    ret = vdagent_send_monitors_config_raw(vd, width, height);
    if (ret == 0) {
        vd->last_mon_w = width;
        vd->last_mon_h = height;
    }
    return ret;
}

static void vdagent_chr_recv_reply(VDAgentChardev *vd, VDAgentMessage *msg)
{
    VDAgentReply reply;

    if (msg->size < sizeof(reply)) {
        return;
    }
    memcpy(&reply, msg->data, sizeof(reply));
    if (reply.type != VD_AGENT_MONITORS_CONFIG) {
        return;
    }
    if (reply.error != VD_AGENT_SUCCESS) {
        if (vd->mon_verify_timer) {
            timer_del(vd->mon_verify_timer);
        }
        vdagent_try_fallback_mode(vd, false);
        return;
    }

    /*
     * vdagent-win replies VD_AGENT_SUCCESS immediately even when set_displays()
     * fails with "No suitable mode found" on non-QXL adapters (e.g. vm3dmp.sys),
     * while an accepted WDDM mode switch completes asynchronously (~1-2s).
     * For non-standard requested sizes, verify after 500ms and snap once to the
     * closest standard mode; for standard modes (or after sending a fallback),
     * wait 2500ms so we never clobber an in-flight WDDM mode switch.
     */
    if (vd->mon_verify_timer && vd->pending_mon_req_w > 0 &&
        vd->pending_mon_req_h > 0) {
        int64_t delay_ms = 500;
        if (vd->mon_fallback_attempts > 0 ||
            vdagent_is_std_mode(vd->last_sent_mon_w, vd->last_sent_mon_h)) {
            delay_ms = 2500;
        }
        timer_mod(vd->mon_verify_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + delay_ms);
    }
}

static const QemuVDAgentOps vdagent_ui_ops = {
    .send_file = vdagent_send_file_impl,
    .set_monitors_config = vdagent_set_monitors_config_impl,
    .monitors_config_supported = vdagent_monitors_config_supported_impl,
};

/* ------------------------------------------------------------------ */
/* chardev backend                                                    */

static bool vdagent_chr_open(Chardev *chr, ChardevBackend *backend,
                             Error **errp)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(chr);
    ChardevQemuVDAgent *cfg = backend->u.qemu_vdagent.data;

#if HOST_BIG_ENDIAN
    /*
     * TODO: vdagent protocol is defined to be LE,
     * so we have to byteswap everything on BE hosts.
     */
    error_setg(errp, "vdagent is not supported on bigendian hosts");
    return false;
#endif

    if (vd->migration_blocked) {
        if (migrate_add_blocker(&vd->migration_blocker, errp) != 0) {
            return false;
        }
    }

    vd->mouse = VDAGENT_MOUSE_DEFAULT;
    if (cfg->has_mouse) {
        vd->mouse = cfg->mouse;
    }

    vd->clipboard = VDAGENT_CLIPBOARD_DEFAULT;
    if (cfg->has_clipboard) {
        vd->clipboard = cfg->clipboard;
    }

    if (vd->mouse) {
        vd->mouse_hs = qemu_input_handler_register(&vd->mouse_dev,
                                                   &vdagent_mouse_handler);
    }

    qemu_chr_be_event(chr, CHR_EVENT_OPENED);
    return true;
}

static void vdagent_clipboard_peer_register(VDAgentChardev *vd)
{
    if (vd->cbpeer.notifier.notify != NULL) {
        return;
    }

    vd->cbpeer.name = "vdagent";
    vd->cbpeer.notifier.notify = vdagent_clipboard_notify;
    vd->cbpeer.request = vdagent_clipboard_request;
    qemu_clipboard_peer_register(&vd->cbpeer);
}

static void vdagent_chr_recv_caps(VDAgentChardev *vd, VDAgentMessage *msg)
{
    VDAgentAnnounceCapabilities *caps = (void *)msg->data;
    int i;

    if (msg->size < (sizeof(VDAgentAnnounceCapabilities) +
                     sizeof(uint32_t))) {
        return;
    }

    for (i = 0; i < ARRAY_SIZE(cap_name); i++) {
        if (caps->caps[0] & (1 << i)) {
            trace_vdagent_peer_cap(GET_NAME(cap_name, i));
        }
    }

    vd->caps = caps->caps[0];
    if (caps->request) {
        vdagent_send_caps(vd, false);
    }
    if (have_mouse(vd) && vd->mouse_hs) {
        qemu_input_handler_activate(vd->mouse_hs);
    }

    memset(vd->last_serial, 0, sizeof(vd->last_serial));

    if (have_clipboard(vd)) {
        qemu_clipboard_reset_serial();
        vdagent_clipboard_peer_register(vd);
    }
}

static void vdagent_chr_recv_msg(VDAgentChardev *vd, VDAgentMessage *msg)
{
    trace_vdagent_recv_msg(GET_NAME(msg_name, msg->type), msg->size);

    switch (msg->type) {
    case VD_AGENT_ANNOUNCE_CAPABILITIES:
        vdagent_chr_recv_caps(vd, msg);
        break;
    case VD_AGENT_CLIPBOARD:
    case VD_AGENT_CLIPBOARD_GRAB:
    case VD_AGENT_CLIPBOARD_REQUEST:
    case VD_AGENT_CLIPBOARD_RELEASE:
        if (have_clipboard(vd)) {
            vdagent_chr_recv_clipboard(vd, msg);
        }
        break;
    case VD_AGENT_FILE_XFER_STATUS:
        vdagent_chr_recv_file_xfer_status(vd, msg);
        break;
    case VD_AGENT_REPLY:
        vdagent_chr_recv_reply(vd, msg);
        break;
    default:
        break;
    }
}

static void vdagent_reset_xbuf(VDAgentChardev *vd)
{
    g_clear_pointer(&vd->xbuf, g_free);
    vd->xoff = 0;
    vd->xsize = 0;
}

static void vdagent_chr_recv_chunk(VDAgentChardev *vd)
{
    VDAgentMessage *msg = (void *)vd->msgbuf;

    if (!vd->xsize) {
        if (vd->msgsize < sizeof(*msg)) {
            error_report("%s: message too small: %d < %zd", __func__,
                         vd->msgsize, sizeof(*msg));
            return;
        }
        if (vd->msgsize == msg->size + sizeof(*msg)) {
            vdagent_chr_recv_msg(vd, msg);
            return;
        }
    }

    if (!vd->xsize) {
        if (msg->size > VDAGENT_MAX_RECV_MSG_SIZE - sizeof(*msg)) {
            error_report("%s: message too large: %u", __func__, msg->size);
            return;
        }
        vd->xsize = msg->size + sizeof(*msg);
        vd->xbuf = g_malloc0(vd->xsize);
    }

    if (vd->xoff + vd->msgsize > vd->xsize) {
        error_report("%s: Oops: %d+%d > %d", __func__,
                     vd->xoff, vd->msgsize, vd->xsize);
        vdagent_reset_xbuf(vd);
        return;
    }

    memcpy(vd->xbuf + vd->xoff, vd->msgbuf, vd->msgsize);
    vd->xoff += vd->msgsize;
    if (vd->xoff < vd->xsize) {
        return;
    }

    msg = (void *)vd->xbuf;
    vdagent_chr_recv_msg(vd, msg);
    vdagent_reset_xbuf(vd);
}

static void vdagent_reset_bufs(VDAgentChardev *vd)
{
    memset(&vd->chunk, 0, sizeof(vd->chunk));
    vd->chunksize = 0;
    g_free(vd->msgbuf);
    vd->msgbuf = NULL;
    vd->msgsize = 0;
}

static int vdagent_chr_write(Chardev *chr, const uint8_t *buf, int len)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(chr);
    uint32_t copy, ret = len;

    while (len) {
        if (vd->chunksize < sizeof(vd->chunk)) {
            copy = sizeof(vd->chunk) - vd->chunksize;
            if (copy > len) {
                copy = len;
            }
            memcpy((void *)(&vd->chunk) + vd->chunksize, buf, copy);
            vd->chunksize += copy;
            buf += copy;
            len -= copy;
            if (vd->chunksize < sizeof(vd->chunk)) {
                break;
            }

            assert(vd->msgbuf == NULL);
            vd->msgbuf = g_malloc0(vd->chunk.size);
        }

        copy = vd->chunk.size - vd->msgsize;
        if (copy > len) {
            copy = len;
        }
        memcpy(vd->msgbuf + vd->msgsize, buf, copy);
        vd->msgsize += copy;
        buf += copy;
        len -= copy;

        if (vd->msgsize == vd->chunk.size) {
            trace_vdagent_recv_chunk(vd->chunk.size);
            vdagent_chr_recv_chunk(vd);
            vdagent_reset_bufs(vd);
        }
    }

    return ret;
}

static void vdagent_chr_accept_input(Chardev *chr)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(chr);

    vdagent_send_buf(vd);
    if (vd->connected && !QTAILQ_EMPTY(&vd->xfer_tasks) &&
        vd->outbuf->len < VDAGENT_FILE_XFER_HIGHWATER && vd->xfer_bh) {
        qemu_bh_schedule(vd->xfer_bh);
    }
}

static void vdagent_disconnect(VDAgentChardev *vd)
{
    trace_vdagent_disconnect();

    vd->connected = false;
    vdagent_xfer_cancel_all(vd);
    if (vd->mon_verify_timer) {
        timer_del(vd->mon_verify_timer);
    }
    vd->last_mon_w = 0;
    vd->last_mon_h = 0;
    vd->pending_mon_req_w = 0;
    vd->pending_mon_req_h = 0;
    vd->last_sent_mon_w = 0;
    vd->last_sent_mon_h = 0;
    vd->mon_before_w = 0;
    vd->mon_before_h = 0;
    vd->mon_tried_mask = 0;
    vd->mon_fallback_attempts = 0;
    g_byte_array_set_size(vd->outbuf, 0);
    vdagent_reset_bufs(vd);
    vd->caps = 0;
    if (vd->mouse_hs) {
        qemu_input_handler_deactivate(vd->mouse_hs);
    }
    if (vd->cbpeer.notifier.notify) {
        qemu_clipboard_peer_unregister(&vd->cbpeer);
        memset(&vd->cbpeer, 0, sizeof(vd->cbpeer));
    }
}

static void vdagent_chr_set_fe_open(struct Chardev *chr, int fe_open)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(chr);

    trace_vdagent_fe_open(fe_open);

    if (vd->connected == fe_open) {
        return;
    }

    if (!fe_open) {
        trace_vdagent_close();
        vdagent_disconnect(vd);
        /* To reset_serial, we CLOSED our side. Make sure the other end knows we
         * are ready again. */
        qemu_chr_be_event(chr, CHR_EVENT_OPENED);
        return;
    }

    vd->connected = true;
    vdagent_send_caps(vd, true);
}

static void vdagent_chr_parse(QemuOpts *opts, ChardevBackend *backend,
                              Error **errp)
{
    ChardevQemuVDAgent *cfg;

    backend->type = CHARDEV_BACKEND_KIND_QEMU_VDAGENT;
    cfg = backend->u.qemu_vdagent.data = g_new0(ChardevQemuVDAgent, 1);
    qemu_chr_parse_common(opts, qapi_ChardevQemuVDAgent_base(cfg));
    cfg->has_mouse = true;
    cfg->mouse = qemu_opt_get_bool(opts, "mouse", VDAGENT_MOUSE_DEFAULT);
    cfg->has_clipboard = true;
    cfg->clipboard = qemu_opt_get_bool(opts, "clipboard", VDAGENT_CLIPBOARD_DEFAULT);
}

/* ------------------------------------------------------------------ */

static bool get_migration_blocked(Object *o, Error **errp)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(o);
    return vd->migration_blocked;
}

static void set_migration_blocked(Object *o, bool migration_blocked,
                                   Error **errp)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(o);
    vd->migration_blocked = migration_blocked;
}

static void vdagent_chr_class_init(ObjectClass *oc, const void *data)
{
    ChardevClass *cc = CHARDEV_CLASS(oc);

    cc->chr_parse        = vdagent_chr_parse;
    cc->chr_open         = vdagent_chr_open;
    cc->chr_write        = vdagent_chr_write;
    cc->chr_set_fe_open  = vdagent_chr_set_fe_open;
    cc->chr_accept_input = vdagent_chr_accept_input;

    object_class_property_add_bool(oc, "x-migration-blocked",
                                   get_migration_blocked,
                                   set_migration_blocked);
}

static int post_load(void *opaque, int version_id)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(opaque);

    if (have_mouse(vd) && vd->mouse_hs) {
        qemu_input_handler_activate(vd->mouse_hs);
    }

    if (have_clipboard(vd)) {
        vdagent_clipboard_peer_register(vd);
    }

    return 0;
}

static const VMStateDescription vmstate_chunk = {
    .name = "vdagent/chunk",
    .version_id = 0,
    .minimum_version_id = 0,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32(port, VDIChunkHeader),
        VMSTATE_UINT32(size, VDIChunkHeader),
        VMSTATE_END_OF_LIST()
    }
};

struct CBInfoArray {
    uint32_t n;
    QemuClipboardInfo cbinfo[QEMU_CLIPBOARD_SELECTION__COUNT];
};

static const VMStateDescription vmstate_cbinfo_array = {
    .name = "cbinfoarray",
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32(n, struct CBInfoArray),
        VMSTATE_STRUCT_VARRAY_UINT32(cbinfo, struct CBInfoArray, n,
                                     0, vmstate_cbinfo, QemuClipboardInfo),
        VMSTATE_END_OF_LIST()
    }
};

static int put_cbinfo(QEMUFile *f, void *pv, size_t size,
                      const VMStateField *field, JSONWriter *vmdesc)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(pv);
    struct CBInfoArray cbinfo = {};
    int i;

    if (!have_clipboard(vd)) {
        return 0;
    }

    for (i = 0; i < QEMU_CLIPBOARD_SELECTION__COUNT; i++) {
        if (qemu_clipboard_peer_owns(&vd->cbpeer, i)) {
            cbinfo.cbinfo[cbinfo.n++] = *qemu_clipboard_info(i);
        }
    }

    return vmstate_save_state(f, &vmstate_cbinfo_array, &cbinfo, vmdesc,
                              &error_fatal);
}

static int get_cbinfo(QEMUFile *f, void *pv, size_t size,
                      const VMStateField *field)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(pv);
    struct CBInfoArray cbinfo = {};
    int i, ret;
    Error *local_err = NULL;

    if (!have_clipboard(vd)) {
        return 0;
    }

    vdagent_clipboard_peer_register(vd);

    ret = vmstate_load_state(f, &vmstate_cbinfo_array, &cbinfo, 0,
                             &local_err);
    if (ret) {
        error_report_err(local_err);
        return ret;
    }

    for (i = 0; i < cbinfo.n; i++) {
        g_autoptr(QemuClipboardInfo) info =
            qemu_clipboard_info_new(&vd->cbpeer, cbinfo.cbinfo[i].selection);
        /* this will steal clipboard data pointer from cbinfo.types */
        memcpy(info->types, cbinfo.cbinfo[i].types, sizeof(cbinfo.cbinfo[i].types));
        qemu_clipboard_update(info);
    }

    return 0;
}

static const VMStateInfo vmstate_cbinfos = {
    .name = "vdagent/cbinfos",
    .get  = get_cbinfo,
    .put  = put_cbinfo,
};

static const VMStateDescription vmstate_vdagent = {
    .name = "vdagent",
    .version_id = 0,
    .minimum_version_id = 0,
    .post_load = post_load,
    .fields = (const VMStateField[]) {
        VMSTATE_BOOL(connected, VDAgentChardev),
        VMSTATE_UINT32(caps, VDAgentChardev),
        VMSTATE_STRUCT(chunk, VDAgentChardev, 0, vmstate_chunk, VDIChunkHeader),
        VMSTATE_UINT32(chunksize, VDAgentChardev),
        VMSTATE_UINT32(msgsize, VDAgentChardev),
        VMSTATE_VBUFFER_ALLOC_UINT32(msgbuf, VDAgentChardev, 0, 0, msgsize),
        VMSTATE_UINT32(xsize, VDAgentChardev),
        VMSTATE_UINT32(xoff, VDAgentChardev),
        VMSTATE_VBUFFER_ALLOC_UINT32(xbuf, VDAgentChardev, 0, 0, xsize),
        VMSTATE_GBYTEARRAY(outbuf, VDAgentChardev, 0),
        VMSTATE_UINT32(mouse_x, VDAgentChardev),
        VMSTATE_UINT32(mouse_y, VDAgentChardev),
        VMSTATE_UINT32(mouse_btn, VDAgentChardev),
        VMSTATE_UINT32(mouse_display, VDAgentChardev),
        VMSTATE_UINT32_ARRAY(last_serial, VDAgentChardev,
                             QEMU_CLIPBOARD_SELECTION__COUNT),
        VMSTATE_UINT32_ARRAY(cbpending, VDAgentChardev,
                             QEMU_CLIPBOARD_SELECTION__COUNT),
        {
            .name         = "cbinfos",
            .info         = &vmstate_cbinfos,
            .flags        = VMS_SINGLE,
        },
        VMSTATE_END_OF_LIST()
    }
};

static void vdagent_chr_instance_init(Object *obj)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(obj);

    vd->outbuf = g_byte_array_new();
    QTAILQ_INIT(&vd->xfer_tasks);
    vd->xfer_bh = qemu_bh_new(vdagent_xfer_bh, vd);
    vd->mon_verify_timer = timer_new_ms(QEMU_CLOCK_REALTIME,
                                        vdagent_mon_verify_cb, vd);
    QLIST_INSERT_HEAD(&vdagent_list, vd, list_next);
    vmstate_register_any(NULL, &vmstate_vdagent, vd);
}

static void vdagent_post_init(Object *obj)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(obj);

    object_apply_compat_props(obj);

    if (vd->migration_blocked) {
        error_setg(&vd->migration_blocker,
                   "The vdagent chardev doesn't support migration with machine"
                   " version less than 10.1");
    }
}

static void vdagent_chr_fini(Object *obj)
{
    VDAgentChardev *vd = QEMU_VDAGENT_CHARDEV(obj);

    if (vd->migration_blocked) {
        migrate_del_blocker(&vd->migration_blocker);
    }
    QLIST_REMOVE(vd, list_next);
    vdagent_disconnect(vd);
    g_clear_pointer(&vd->mon_verify_timer, timer_free);
    g_clear_pointer(&vd->xfer_bh, qemu_bh_delete);
    if (vd->mouse_hs) {
        qemu_input_handler_unregister(vd->mouse_hs);
    }
    g_clear_pointer(&vd->outbuf, g_byte_array_unref);
}

static const TypeInfo vdagent_chr_type_info = {
    .name = TYPE_CHARDEV_QEMU_VDAGENT,
    .parent = TYPE_CHARDEV,
    .instance_size = sizeof(VDAgentChardev),
    .instance_init = vdagent_chr_instance_init,
    .instance_post_init = vdagent_post_init,
    .instance_finalize = vdagent_chr_fini,
    .class_init = vdagent_chr_class_init,
};

static void register_types(void)
{
    type_register_static(&vdagent_chr_type_info);
    qemu_vdagent_register_ops(&vdagent_ui_ops);
}

type_init(register_types);
