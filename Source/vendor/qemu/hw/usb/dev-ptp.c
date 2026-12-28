/*
 * QEMU USB HID Windows Precision Touchpad (PTP) device
 *
 * Exposes a Microsoft-compliant 5-finger Clickpad Precision Touchpad over USB
 * HID (Usage Page 0x0D / Usage 0x05 + required Mouse fallback collection +
 * 256-byte PTPHQA certification blob + Input Mode & Selective Reporting
 * feature reports). Windows 10/11 loads inbox hidusb.sys + hidclass.sys +
 * mtconfig.sys with zero guest driver installation.
 *
 * Host frontend connects via a Unix socket chardev and streams 34-byte binary
 * touch frames while receiving 8-byte guest InputMode/SelectiveReporting
 * status notifications.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-properties-system.h"
#include "hw/usb/usb.h"
#include "hw/usb/hid.h"
#include "chardev/char-fe.h"
#include "migration/vmstate.h"
#include "desc.h"
#include "qom/object.h"

#define PTP_MAX_CONTACTS            5u
#define PTP_LOGICAL_MAX_X           15600u  /* 156.00 mm @ 0.01 mm/unit */
#define PTP_LOGICAL_MAX_Y           9600u   /*  96.00 mm @ 0.01 mm/unit */
#define PTP_PHYSICAL_MAX_X_CM100    1560u   /* 15.60 cm (unit exponent -2) */
#define PTP_PHYSICAL_MAX_Y_CM100    960u    /*  9.60 cm (unit exponent -2) */

#define PTP_REPORT_ID_TOUCH         0x01u
#define PTP_REPORT_ID_MOUSE         0x02u
#define PTP_REPORT_ID_INPUT_MODE    0x03u
#define PTP_REPORT_ID_FUNC_SWITCH   0x04u
#define PTP_REPORT_ID_PTPHQA        0x05u
#define PTP_REPORT_ID_CAPS          0x06u

#define PTP_INPUT_MODE_MOUSE        0x00u
#define PTP_INPUT_MODE_TOUCHPAD     0x03u

#define PTP_FUNC_SURFACE_SWITCH     0x01u
#define PTP_FUNC_BUTTON_SWITCH      0x02u

#define PTP_CONTACT_CONFIDENCE      0x01u
#define PTP_CONTACT_TIP_SWITCH      0x02u

#define PTP_TOUCH_REPORT_SIZE       30u
#define PTP_MOUSE_REPORT_SIZE       8u
#define PTP_PTPHQA_BLOB_SIZE        256u
#define PTP_REPORT_DESC_LEN         543u

#define PTP_QUEUE_CAPACITY          64u
#define PTP_WATCHDOG_MS             120

#define PTP_WIRE_HOST_MAGIC_0       0x50u /* 'P' */
#define PTP_WIRE_HOST_MAGIC_1       0x54u /* 'T' */
#define PTP_WIRE_STATUS_MAGIC_0     0x50u /* 'P' */
#define PTP_WIRE_STATUS_MAGIC_1     0x53u /* 'S' */

#define PTP_WIRE_CMD_TOUCH_REPORT   0x01u
#define PTP_WIRE_CMD_LIFT_RESET     0x02u
#define PTP_WIRE_CMD_PING           0x03u

#define PTP_WIRE_FLAG_CANCEL        0x01u

typedef struct QEMU_PACKED PtpContactSlot {
    uint8_t  flags_id;
    uint16_t x;
    uint16_t y;
} PtpContactSlot;

typedef struct QEMU_PACKED PtpTouchReport {
    uint8_t        report_id;
    PtpContactSlot contacts[PTP_MAX_CONTACTS];
    uint16_t       scan_time;
    uint8_t        contact_count;
    uint8_t        button_switch;
} PtpTouchReport;

typedef struct QEMU_PACKED PtpWireHostMsg {
    uint8_t magic[2];
    uint8_t cmd;
    uint8_t flags;
    uint8_t report[PTP_TOUCH_REPORT_SIZE];
} PtpWireHostMsg;

typedef struct QEMU_PACKED PtpWireStatusMsg {
    uint8_t  magic[2];
    uint8_t  input_mode;
    uint8_t  func_switches;
    uint32_t delivered_reports;
} PtpWireStatusMsg;

QEMU_BUILD_BUG_ON(sizeof(PtpContactSlot) != 5);
QEMU_BUILD_BUG_ON(sizeof(PtpTouchReport) != PTP_TOUCH_REPORT_SIZE);
QEMU_BUILD_BUG_ON(sizeof(PtpWireHostMsg) != 34);
QEMU_BUILD_BUG_ON(sizeof(PtpWireStatusMsg) != 8);

struct USBPtpState {
    USBDevice dev;
    USBEndpoint *intr;
    CharFrontend cs;
    uint32_t usb_version;

    uint8_t input_mode;
    uint8_t func_switches;
    uint8_t idle;

    uint8_t queue[PTP_QUEUE_CAPACITY][PTP_TOUCH_REPORT_SIZE];
    uint32_t q_head;
    uint32_t q_count;

    bool active_down;
    PtpTouchReport last_down_report;
    PtpTouchReport last_report;
    uint32_t delivered_reports;

    uint8_t rx_buf[sizeof(PtpWireHostMsg)];
    uint32_t rx_len;

    QEMUTimer *watchdog;
};

#define TYPE_USB_PTP "usb-ptp"
OBJECT_DECLARE_SIMPLE_TYPE(USBPtpState, USB_PTP)

#define PTP_LE16(n) ((uint8_t)((n) & 0xFFu)), ((uint8_t)(((n) >> 8) & 0xFFu))

#define PTP_FINGER                                                         \
    0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02, /* Digitizers, Finger, Logical */  \
    0x15, 0x00, 0x25, 0x01,             /* 0..1 */                         \
    0x09, 0x47, 0x09, 0x42,             /* Confidence, Tip Switch */       \
    0x75, 0x01, 0x95, 0x02, 0x81, 0x02,                                    \
    0x09, 0x51, 0x25, 0x3F,             /* Contact Identifier, 0..63 */    \
    0x75, 0x06, 0x95, 0x01, 0x81, 0x02,                                    \
    0x05, 0x01, 0x75, 0x10,             /* Generic Desktop, 16 bits */     \
    0x65, 0x11, 0x55, 0x0E, 0x35, 0x00, /* 10^-2 cm, physical min 0 */     \
    0x09, 0x30, 0x26, PTP_LE16(PTP_LOGICAL_MAX_X),                         \
    0x46, PTP_LE16(PTP_PHYSICAL_MAX_X_CM100), 0x81, 0x02,                  \
    0x09, 0x31, 0x26, PTP_LE16(PTP_LOGICAL_MAX_Y),                         \
    0x46, PTP_LE16(PTP_PHYSICAL_MAX_Y_CM100), 0x81, 0x02,                  \
    0x65, 0x00, 0x55, 0x00, 0x45, 0x00,                                    \
    0xC0

static const uint8_t ptp_hid_report_descriptor[] = {
    /* Digitizers / Touch Pad */
    0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01,
    0x85, PTP_REPORT_ID_TOUCH,
    PTP_FINGER,
    PTP_FINGER,
    PTP_FINGER,
    PTP_FINGER,
    PTP_FINGER,

    0x05, 0x0D, 0x09, 0x56,             /* Scan Time */
    0x66, 0x01, 0x10, 0x55, 0x0C,       /* 10^-4 s */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00,
    0x35, 0x00, 0x47, 0xFF, 0xFF, 0x00, 0x00,
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x65, 0x00, 0x55, 0x00, 0x45, 0x00,

    0x09, 0x54, 0x25, PTP_MAX_CONTACTS,
    0x75, 0x08, 0x81, 0x02,             /* Contact Count */
    0x05, 0x09, 0x09, 0x01, 0x25, 0x01,
    0x75, 0x01, 0x81, 0x02,             /* Button 1 */
    0x95, 0x07, 0x81, 0x03,             /* Constant padding */

    0x05, 0x0D, 0x85, PTP_REPORT_ID_CAPS,
    0x75, 0x08, 0x95, 0x01,
    0x09, 0x55, 0x25, PTP_MAX_CONTACTS, 0xB1, 0x02,
    0x09, 0x59, 0x25, 0x01, 0xB1, 0x02, /* Pad Type: Clickpad (0) */

    0x06, 0x00, 0xFF, 0x85, PTP_REPORT_ID_PTPHQA,
    0x09, 0xC5, 0x15, 0x00, 0x26, 0xFF, 0x00,
    0x75, 0x08, 0x96, 0x00, 0x01, 0xB1, 0x02,
    0xC0,

    /* Digitizers / Configuration */
    0x05, 0x0D, 0x09, 0x0E, 0xA1, 0x01,
    0x85, PTP_REPORT_ID_INPUT_MODE,
    0x09, 0x22, 0xA1, 0x02,             /* Finger (Logical) */
    0x09, 0x52, 0x15, 0x00, 0x25, 0x0A,
    0x75, 0x08, 0x95, 0x01, 0xB1, 0x02,
    0xC0,
    0x09, 0x22, 0xA1, 0x00,             /* Finger (Physical) */
    0x85, PTP_REPORT_ID_FUNC_SWITCH,
    0x09, 0x57, 0x09, 0x58, 0x25, 0x01, /* Surface, Button */
    0x75, 0x01, 0x95, 0x02, 0xB1, 0x02,
    0x95, 0x06, 0xB1, 0x03,
    0xC0, 0xC0,

    /* Generic Desktop / Mouse (required PTP fallback collection) */
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01,
    0x85, PTP_REPORT_ID_MOUSE,
    0x09, 0x01, 0xA1, 0x00,             /* Pointer (Physical) */
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
    0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x03, 0x81, 0x02,
    0x95, 0x05, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38,
    0x16, 0x00, 0x80, 0x26, 0xFF, 0x7F, /* -32768..32767 */
    0x75, 0x10, 0x95, 0x03, 0x81, 0x06, /* Relative X, Y, Wheel */
    0xC0, 0xC0
};

QEMU_BUILD_BUG_ON(sizeof(ptp_hid_report_descriptor) != PTP_REPORT_DESC_LEN);

/* Microsoft default PTPHQA certification status blob (256 bytes, no Report ID) */
static const uint8_t ptp_msft_hqa_blob[PTP_PTPHQA_BLOB_SIZE] = {
    0xFC, 0x28, 0xFE, 0x84, 0x40, 0xCB, 0x9A, 0x87, 0x0D, 0xBE, 0x57, 0x3C, 0xB6, 0x70, 0x09, 0x88,
    0x07, 0x97, 0x2D, 0x2B, 0xE3, 0x38, 0x34, 0xB6, 0x6C, 0xED, 0xB0, 0xF7, 0xE5, 0x9C, 0xF6, 0xC2,
    0x2E, 0x84, 0x1B, 0xE8, 0xB4, 0x51, 0x78, 0x43, 0x1F, 0x28, 0x4B, 0x7C, 0x2D, 0x53, 0xAF, 0xFC,
    0x47, 0x70, 0x1B, 0x59, 0x6F, 0x74, 0x43, 0xC4, 0xF3, 0x47, 0x18, 0x53, 0x1A, 0xA2, 0xA1, 0x71,
    0xC7, 0x95, 0x0E, 0x31, 0x55, 0x21, 0xD3, 0xB5, 0x1E, 0xE9, 0x0C, 0xBA, 0xEC, 0xB8, 0x89, 0x19,
    0x3E, 0xB3, 0xAF, 0x75, 0x81, 0x9D, 0x53, 0xB9, 0x41, 0x57, 0xF4, 0x6D, 0x39, 0x25, 0x29, 0x7C,
    0x87, 0xD9, 0xB4, 0x98, 0x45, 0x7D, 0xA7, 0x26, 0x9C, 0x65, 0x3B, 0x85, 0x68, 0x89, 0xD7, 0x3B,
    0xBD, 0xFF, 0x14, 0x67, 0xF2, 0x2B, 0xF0, 0x2A, 0x41, 0x54, 0xF0, 0xFD, 0x2C, 0x66, 0x7C, 0xF8,
    0xC0, 0x8F, 0x33, 0x13, 0x03, 0xF1, 0xD3, 0xC1, 0x0B, 0x89, 0xD9, 0x1B, 0x62, 0xCD, 0x51, 0xB7,
    0x80, 0xB8, 0xAF, 0x3A, 0x10, 0xC1, 0x8A, 0x5B, 0xE8, 0x8A, 0x56, 0xF0, 0x8C, 0xAA, 0xFA, 0x35,
    0xE9, 0x42, 0xC4, 0xD8, 0x55, 0xC3, 0x38, 0xCC, 0x2B, 0x53, 0x5C, 0x69, 0x52, 0xD5, 0xC8, 0x73,
    0x02, 0x38, 0x7C, 0x73, 0xB6, 0x41, 0xE7, 0xFF, 0x05, 0xD8, 0x2B, 0x79, 0x9A, 0xE2, 0x34, 0x60,
    0x8F, 0xA3, 0x32, 0x1F, 0x09, 0x78, 0x62, 0xBC, 0x80, 0xE3, 0x0F, 0xBD, 0x65, 0x20, 0x08, 0x13,
    0xC1, 0xE2, 0xEE, 0x53, 0x2D, 0x86, 0x7E, 0xA7, 0x5A, 0xC5, 0xD3, 0x7D, 0x98, 0xBE, 0x31, 0x48,
    0x1F, 0xFB, 0xDA, 0xAF, 0xA2, 0xA8, 0x6A, 0x89, 0xD6, 0xBF, 0xF2, 0xD3, 0x32, 0x2A, 0x9A, 0xE4,
    0xCF, 0x17, 0xB7, 0xB8, 0xF4, 0xE1, 0x33, 0x08, 0x24, 0x8B, 0xC4, 0x43, 0xA5, 0xE5, 0x24, 0xC2
};

enum {
    STR_MANUFACTURER = 1,
    STR_PRODUCT_PTP,
    STR_CONFIG_PTP,
    STR_SERIAL_PTP,
};

static const USBDescStrings desc_strings_ptp = {
    [STR_MANUFACTURER] = "QEMU",
    [STR_PRODUCT_PTP]  = "ChimeraVM Precision Touchpad",
    [STR_CONFIG_PTP]   = "HID Precision Touchpad",
    [STR_SERIAL_PTP]   = "73421",
};

static const uint8_t ptp_hid_desc_bytes[9] = {
    0x09,                                /* u8  bLength */
    USB_DT_HID,                          /* u8  bDescriptorType */
    0x11, 0x01,                          /* u16 bcdHID (1.11) */
    0x00,                                /* u8  bCountryCode */
    0x01,                                /* u8  bNumDescriptors */
    USB_DT_REPORT,                       /* u8  bDescriptorType: Report */
    PTP_LE16(PTP_REPORT_DESC_LEN),       /* u16 wDescriptorLength */
};

static const USBDescIface desc_iface_ptp = {
    .bInterfaceNumber   = 0,
    .bNumEndpoints      = 1,
    .bInterfaceClass    = USB_CLASS_HID,
    .bInterfaceSubClass = 0x00,
    .bInterfaceProtocol = 0x00,
    .ndesc              = 1,
    .descs = (USBDescOther[]) {
        { .data = ptp_hid_desc_bytes },
    },
    .eps = (USBDescEndpoint[]) {
        {
            .bEndpointAddress = USB_DIR_IN | 0x01,
            .bmAttributes     = USB_ENDPOINT_XFER_INT,
            .wMaxPacketSize   = 64,
            .bInterval        = 1, /* Full-speed: 1 ms */
        },
    },
};

static const USBDescIface desc_iface_ptp2 = {
    .bInterfaceNumber   = 0,
    .bNumEndpoints      = 1,
    .bInterfaceClass    = USB_CLASS_HID,
    .bInterfaceSubClass = 0x00,
    .bInterfaceProtocol = 0x00,
    .ndesc              = 1,
    .descs = (USBDescOther[]) {
        { .data = ptp_hid_desc_bytes },
    },
    .eps = (USBDescEndpoint[]) {
        {
            .bEndpointAddress = USB_DIR_IN | 0x01,
            .bmAttributes     = USB_ENDPOINT_XFER_INT,
            .wMaxPacketSize   = 64,
            .bInterval        = 4, /* High-speed: 2^(4-1) * 125us = 1 ms */
        },
    },
};

static const USBDescDevice desc_device_ptp = {
    .bcdUSB             = 0x0110,
    .bMaxPacketSize0    = 8,
    .bNumConfigurations = 1,
    .confs = (USBDescConfig[]) {
        {
            .bNumInterfaces      = 1,
            .bConfigurationValue = 1,
            .iConfiguration      = STR_CONFIG_PTP,
            .bmAttributes        = USB_CFG_ATT_ONE | USB_CFG_ATT_WAKEUP,
            .bMaxPower           = 50,
            .nif                 = 1,
            .ifs                 = &desc_iface_ptp,
        },
    },
};

static const USBDescDevice desc_device_ptp2 = {
    .bcdUSB             = 0x0200,
    .bMaxPacketSize0    = 64,
    .bNumConfigurations = 1,
    .confs = (USBDescConfig[]) {
        {
            .bNumInterfaces      = 1,
            .bConfigurationValue = 1,
            .iConfiguration      = STR_CONFIG_PTP,
            .bmAttributes        = USB_CFG_ATT_ONE | USB_CFG_ATT_WAKEUP,
            .bMaxPower           = 50,
            .nif                 = 1,
            .ifs                 = &desc_iface_ptp2,
        },
    },
};

static const USBDescMSOS desc_msos_ptp = {
    .SelectiveSuspendEnabled = true,
};

static const USBDesc desc_ptp = {
    .id = {
        .idVendor      = 0x0627,
        .idProduct     = 0x0002,
        .bcdDevice     = 0x0100,
        .iManufacturer = STR_MANUFACTURER,
        .iProduct      = STR_PRODUCT_PTP,
        .iSerialNumber = STR_SERIAL_PTP,
    },
    .full = &desc_device_ptp,
    .str  = desc_strings_ptp,
    .msos = &desc_msos_ptp,
};

static const USBDesc desc_ptp2 = {
    .id = {
        .idVendor      = 0x0627,
        .idProduct     = 0x0002,
        .bcdDevice     = 0x0100,
        .iManufacturer = STR_MANUFACTURER,
        .iProduct      = STR_PRODUCT_PTP,
        .iSerialNumber = STR_SERIAL_PTP,
    },
    .full = &desc_device_ptp,
    .high = &desc_device_ptp2,
    .str  = desc_strings_ptp,
    .msos = &desc_msos_ptp,
};

static bool ptp_report_has_active_tip(const PtpTouchReport *r)
{
    uint8_t n = r->contact_count;
    if (n > PTP_MAX_CONTACTS) {
        n = PTP_MAX_CONTACTS;
    }
    for (uint8_t i = 0; i < n; i++) {
        if (r->contacts[i].flags_id & PTP_CONTACT_TIP_SWITCH) {
            return true;
        }
    }
    return false;
}

static void usb_ptp_send_status(USBPtpState *s)
{
    if (!qemu_chr_fe_backend_connected(&s->cs) ||
        !qemu_chr_fe_backend_open(&s->cs)) {
        return;
    }
    PtpWireStatusMsg msg;
    msg.magic[0] = PTP_WIRE_STATUS_MAGIC_0;
    msg.magic[1] = PTP_WIRE_STATUS_MAGIC_1;
    msg.input_mode = s->input_mode;
    msg.func_switches = s->func_switches;
    msg.delivered_reports = cpu_to_le32(s->delivered_reports);
    qemu_chr_fe_write(&s->cs, (const uint8_t *)&msg, sizeof(msg));
}

static void usb_ptp_enqueue_report(USBPtpState *s, const PtpTouchReport *rep,
                                   bool force_keep)
{
    if (s->q_count == PTP_QUEUE_CAPACITY) {
        if (force_keep) {
            /* Replace tail so a lift frame is never dropped */
            uint32_t tail = (s->q_head + s->q_count - 1) % PTP_QUEUE_CAPACITY;
            memcpy(s->queue[tail], rep, PTP_TOUCH_REPORT_SIZE);
        } else {
            /* Drop oldest to keep input latency bounded */
            s->q_head = (s->q_head + 1) % PTP_QUEUE_CAPACITY;
            s->q_count--;
            uint32_t tail = (s->q_head + s->q_count) % PTP_QUEUE_CAPACITY;
            memcpy(s->queue[tail], rep, PTP_TOUCH_REPORT_SIZE);
            s->q_count++;
        }
    } else {
        uint32_t tail = (s->q_head + s->q_count) % PTP_QUEUE_CAPACITY;
        memcpy(s->queue[tail], rep, PTP_TOUCH_REPORT_SIZE);
        s->q_count++;
    }
    s->last_report = *rep;
    usb_wakeup(s->intr, 0);
}

static void usb_ptp_emit_lift(USBPtpState *s, bool cancel)
{
    if (!s->active_down) {
        return;
    }
    PtpTouchReport lift = s->last_down_report;
    uint8_t n = lift.contact_count;
    if (n > PTP_MAX_CONTACTS) {
        n = PTP_MAX_CONTACTS;
    }
    for (uint8_t i = 0; i < n; i++) {
        if (cancel) {
            lift.contacts[i].flags_id &=
                (uint8_t)~(PTP_CONTACT_TIP_SWITCH | PTP_CONTACT_CONFIDENCE);
        } else {
            lift.contacts[i].flags_id &= (uint8_t)~PTP_CONTACT_TIP_SWITCH;
            lift.contacts[i].flags_id |= PTP_CONTACT_CONFIDENCE;
        }
    }
    lift.button_switch = 0;
    uint16_t st = le16_to_cpu(lift.scan_time);
    lift.scan_time = cpu_to_le16((uint16_t)(st + 50u));
    s->active_down = false;
    timer_del(s->watchdog);

    if (s->input_mode == PTP_INPUT_MODE_TOUCHPAD &&
        (s->func_switches & PTP_FUNC_SURFACE_SWITCH)) {
        usb_ptp_enqueue_report(s, &lift, true);
    }
}

static void usb_ptp_watchdog_cb(void *opaque)
{
    USBPtpState *s = opaque;
    usb_ptp_emit_lift(s, false);
}

static void usb_ptp_handle_wire_msg(USBPtpState *s, const PtpWireHostMsg *msg)
{
    switch (msg->cmd) {
    case PTP_WIRE_CMD_TOUCH_REPORT: {
        if (s->input_mode != PTP_INPUT_MODE_TOUCHPAD ||
            !(s->func_switches & PTP_FUNC_SURFACE_SWITCH)) {
            return;
        }
        PtpTouchReport rep;
        memcpy(&rep, msg->report, PTP_TOUCH_REPORT_SIZE);
        rep.report_id = PTP_REPORT_ID_TOUCH;
        if (rep.contact_count > PTP_MAX_CONTACTS) {
            rep.contact_count = PTP_MAX_CONTACTS;
        }
        if (!(s->func_switches & PTP_FUNC_BUTTON_SWITCH)) {
            rep.button_switch = 0;
        }
        bool has_tip = ptp_report_has_active_tip(&rep);
        if (has_tip) {
            PtpTouchReport active_only = {0};
            active_only.report_id = PTP_REPORT_ID_TOUCH;
            active_only.scan_time = rep.scan_time;
            active_only.button_switch = rep.button_switch;
            uint8_t active_n = 0;
            for (uint8_t i = 0; i < rep.contact_count; i++) {
                if (rep.contacts[i].flags_id & PTP_CONTACT_TIP_SWITCH) {
                    active_only.contacts[active_n++] = rep.contacts[i];
                }
            }
            active_only.contact_count = active_n;
            s->active_down = true;
            s->last_down_report = active_only;
            timer_mod(s->watchdog,
                      qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + PTP_WATCHDOG_MS);
            usb_ptp_enqueue_report(s, &rep, false);
        } else {
            s->active_down = false;
            timer_del(s->watchdog);
            usb_ptp_enqueue_report(s, &rep, true);
        }
        break;
    }
    case PTP_WIRE_CMD_LIFT_RESET:
        usb_ptp_emit_lift(s, (msg->flags & PTP_WIRE_FLAG_CANCEL) != 0);
        break;
    case PTP_WIRE_CMD_PING:
        usb_ptp_send_status(s);
        break;
    default:
        break;
    }
}

static int usb_ptp_chr_can_read(void *opaque)
{
    return 4096;
}

static void usb_ptp_chr_read(void *opaque, const uint8_t *buf, int size)
{
    USBPtpState *s = opaque;
    for (int i = 0; i < size; i++) {
        uint8_t b = buf[i];
        if (s->rx_len == 0) {
            if (b != PTP_WIRE_HOST_MAGIC_0) {
                continue;
            }
            s->rx_buf[s->rx_len++] = b;
        } else if (s->rx_len == 1) {
            if (b == PTP_WIRE_HOST_MAGIC_1) {
                s->rx_buf[s->rx_len++] = b;
            } else if (b == PTP_WIRE_HOST_MAGIC_0) {
                s->rx_buf[0] = b;
                s->rx_len = 1;
            } else {
                s->rx_len = 0;
            }
        } else {
            s->rx_buf[s->rx_len++] = b;
            if (s->rx_len == sizeof(PtpWireHostMsg)) {
                PtpWireHostMsg msg;
                memcpy(&msg, s->rx_buf, sizeof(msg));
                s->rx_len = 0;
                usb_ptp_handle_wire_msg(s, &msg);
            }
        }
    }
}

static void usb_ptp_chr_event(void *opaque, QEMUChrEvent event)
{
    USBPtpState *s = opaque;
    switch (event) {
    case CHR_EVENT_OPENED:
        s->rx_len = 0;
        usb_ptp_send_status(s);
        break;
    case CHR_EVENT_CLOSED:
        s->rx_len = 0;
        usb_ptp_emit_lift(s, false);
        break;
    default:
        break;
    }
}

static void usb_ptp_handle_reset(USBDevice *dev)
{
    USBPtpState *s = USB_PTP(dev);
    s->input_mode = PTP_INPUT_MODE_MOUSE;
    s->func_switches = PTP_FUNC_SURFACE_SWITCH | PTP_FUNC_BUTTON_SWITCH;
    s->idle = 0;
    s->q_head = 0;
    s->q_count = 0;
    s->active_down = false;
    memset(&s->last_report, 0, sizeof(s->last_report));
    s->last_report.report_id = PTP_REPORT_ID_TOUCH;
    if (s->watchdog) {
        timer_del(s->watchdog);
    }
    usb_ptp_send_status(s);
}

static void usb_ptp_handle_control(USBDevice *dev, USBPacket *p,
                                   int request, int value, int index,
                                   int length, uint8_t *data)
{
    USBPtpState *s = USB_PTP(dev);
    int ret = usb_desc_handle_control(dev, p, request, value, index, length, data);
    if (ret >= 0) {
        return;
    }

    switch (request) {
    case InterfaceRequest | USB_REQ_GET_DESCRIPTOR:
        switch (value >> 8) {
        case USB_DT_HID: {
            size_t n = MIN((size_t)length, sizeof(ptp_hid_desc_bytes));
            memcpy(data, ptp_hid_desc_bytes, n);
            p->actual_length = n;
            break;
        }
        case USB_DT_REPORT: {
            size_t n = MIN((size_t)length, sizeof(ptp_hid_report_descriptor));
            memcpy(data, ptp_hid_report_descriptor, n);
            p->actual_length = n;
            break;
        }
        default:
            goto fail;
        }
        break;

    case HID_GET_REPORT: {
        uint8_t rtype = (uint8_t)((value >> 8) & 0xFFu);
        uint8_t rid = (uint8_t)(value & 0xFFu);
        if (rtype == 0x03u) { /* Feature */
            switch (rid) {
            case PTP_REPORT_ID_INPUT_MODE: {
                uint8_t buf[2] = { PTP_REPORT_ID_INPUT_MODE, s->input_mode };
                size_t n = MIN((size_t)length, sizeof(buf));
                memcpy(data, buf, n);
                p->actual_length = n;
                break;
            }
            case PTP_REPORT_ID_FUNC_SWITCH: {
                uint8_t buf[2] = { PTP_REPORT_ID_FUNC_SWITCH, s->func_switches };
                size_t n = MIN((size_t)length, sizeof(buf));
                memcpy(data, buf, n);
                p->actual_length = n;
                break;
            }
            case PTP_REPORT_ID_PTPHQA: {
                uint8_t buf[1 + PTP_PTPHQA_BLOB_SIZE];
                buf[0] = PTP_REPORT_ID_PTPHQA;
                memcpy(buf + 1, ptp_msft_hqa_blob, PTP_PTPHQA_BLOB_SIZE);
                size_t n = MIN((size_t)length, sizeof(buf));
                memcpy(data, buf, n);
                p->actual_length = n;
                break;
            }
            case PTP_REPORT_ID_CAPS: {
                uint8_t buf[3] = { PTP_REPORT_ID_CAPS, PTP_MAX_CONTACTS, 0x00u };
                size_t n = MIN((size_t)length, sizeof(buf));
                memcpy(data, buf, n);
                p->actual_length = n;
                break;
            }
            default:
                goto fail;
            }
        } else if (rtype == 0x01u) { /* Input */
            if (rid == PTP_REPORT_ID_TOUCH || rid == 0x00u) {
                size_t n = MIN((size_t)length, PTP_TOUCH_REPORT_SIZE);
                memcpy(data, &s->last_report, n);
                p->actual_length = n;
            } else if (rid == PTP_REPORT_ID_MOUSE) {
                uint8_t buf[PTP_MOUSE_REPORT_SIZE] = { PTP_REPORT_ID_MOUSE };
                size_t n = MIN((size_t)length, sizeof(buf));
                memcpy(data, buf, n);
                p->actual_length = n;
            } else {
                goto fail;
            }
        } else {
            goto fail;
        }
        break;
    }

    case HID_SET_REPORT: {
        uint8_t rtype = (uint8_t)((value >> 8) & 0xFFu);
        uint8_t rid = (uint8_t)(value & 0xFFu);
        if (rtype != 0x03u) {
            goto fail;
        }
        if (rid == PTP_REPORT_ID_INPUT_MODE) {
            uint8_t mode = s->input_mode;
            if (length >= 2 && data[0] == PTP_REPORT_ID_INPUT_MODE) {
                mode = data[1];
            } else if (length >= 1) {
                mode = data[0];
            }
            if (mode != s->input_mode) {
                if (mode != PTP_INPUT_MODE_TOUCHPAD) {
                    s->active_down = false;
                    s->q_head = 0;
                    s->q_count = 0;
                    if (s->watchdog) {
                        timer_del(s->watchdog);
                    }
                }
                s->input_mode = mode;
                usb_ptp_send_status(s);
            }
        } else if (rid == PTP_REPORT_ID_FUNC_SWITCH) {
            uint8_t sw = s->func_switches;
            if (length >= 2 && data[0] == PTP_REPORT_ID_FUNC_SWITCH) {
                sw = data[1] & 0x03u;
            } else if (length >= 1) {
                sw = data[0] & 0x03u;
            }
            if (sw != s->func_switches) {
                if (!(sw & PTP_FUNC_SURFACE_SWITCH)) {
                    usb_ptp_emit_lift(s, false);
                }
                s->func_switches = sw;
                usb_ptp_send_status(s);
            }
        } else {
            goto fail;
        }
        break;
    }

    case HID_GET_IDLE:
        if (length >= 1) {
            data[0] = s->idle;
            p->actual_length = 1;
        }
        break;

    case HID_SET_IDLE:
        s->idle = (uint8_t)((value >> 8) & 0xFFu);
        break;

    default:
    fail:
        p->status = USB_RET_STALL;
        break;
    }
}

static void usb_ptp_handle_data(USBDevice *dev, USBPacket *p)
{
    USBPtpState *s = USB_PTP(dev);

    switch (p->pid) {
    case USB_TOKEN_IN:
        if (p->ep->nr != 1) {
            goto fail;
        }
        if (s->q_count == 0) {
            p->status = USB_RET_NAK;
            return;
        }
        {
            uint8_t report[PTP_TOUCH_REPORT_SIZE];
            memcpy(report, s->queue[s->q_head], PTP_TOUCH_REPORT_SIZE);
            s->q_head = (s->q_head + 1) % PTP_QUEUE_CAPACITY;
            s->q_count--;
            s->delivered_reports++;
            usb_packet_copy(p, report, MIN(p->iov.size, sizeof(report)));
        }
        break;

    case USB_TOKEN_OUT:
    default:
    fail:
        p->status = USB_RET_STALL;
        break;
    }
}

static void usb_ptp_realize(USBDevice *dev, Error **errp)
{
    USBPtpState *s = USB_PTP(dev);

    switch (s->usb_version) {
    case 1:
        dev->usb_desc = &desc_ptp;
        break;
    case 2:
        dev->usb_desc = &desc_ptp2;
        break;
    default:
        error_setg(errp, "Invalid usb_version %u for usb-ptp", s->usb_version);
        return;
    }

    usb_desc_create_serial(dev);
    usb_desc_init(dev);
    s->intr = usb_ep_get(dev, USB_TOKEN_IN, 1);
    s->watchdog = timer_new_ms(QEMU_CLOCK_REALTIME, usb_ptp_watchdog_cb, s);
    s->input_mode = PTP_INPUT_MODE_MOUSE;
    s->func_switches = PTP_FUNC_SURFACE_SWITCH | PTP_FUNC_BUTTON_SWITCH;
    s->last_report.report_id = PTP_REPORT_ID_TOUCH;

    if (qemu_chr_fe_backend_connected(&s->cs)) {
        qemu_chr_fe_set_handlers(&s->cs, usb_ptp_chr_can_read, usb_ptp_chr_read,
                                 usb_ptp_chr_event, NULL, s, NULL, true);
    }
}

static void usb_ptp_unrealize(USBDevice *dev)
{
    USBPtpState *s = USB_PTP(dev);
    if (s->watchdog) {
        timer_free(s->watchdog);
        s->watchdog = NULL;
    }
    if (qemu_chr_fe_backend_connected(&s->cs)) {
        qemu_chr_fe_set_handlers(&s->cs, NULL, NULL, NULL, NULL, NULL, NULL, false);
    }
}

static const VMStateDescription vmstate_usb_ptp = {
    .name = "usb-ptp",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_USB_DEVICE(dev, USBPtpState),
        VMSTATE_UINT8(input_mode, USBPtpState),
        VMSTATE_UINT8(func_switches, USBPtpState),
        VMSTATE_UINT8(idle, USBPtpState),
        VMSTATE_END_OF_LIST()
    }
};

static const Property usb_ptp_properties[] = {
    DEFINE_PROP_CHR("chardev", USBPtpState, cs),
    DEFINE_PROP_UINT32("usb_version", USBPtpState, usb_version, 2),
};

static void usb_ptp_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    USBDeviceClass *uc = USB_DEVICE_CLASS(klass);

    uc->product_desc   = "ChimeraVM Precision Touchpad";
    uc->usb_desc       = &desc_ptp2;
    uc->realize        = usb_ptp_realize;
    uc->unrealize      = usb_ptp_unrealize;
    uc->handle_reset   = usb_ptp_handle_reset;
    uc->handle_control = usb_ptp_handle_control;
    uc->handle_data    = usb_ptp_handle_data;
    dc->vmsd           = &vmstate_usb_ptp;
    device_class_set_props(dc, usb_ptp_properties);
    set_bit(DEVICE_CATEGORY_INPUT, dc->categories);
}

static const TypeInfo usb_ptp_info = {
    .name          = TYPE_USB_PTP,
    .parent        = TYPE_USB_DEVICE,
    .instance_size = sizeof(USBPtpState),
    .class_init    = usb_ptp_class_init,
};

static void usb_ptp_register_types(void)
{
    type_register_static(&usb_ptp_info);
}

type_init(usb_ptp_register_types)
