/*
 * Virtual ACPI Control Method Battery (PNP0C0A) and AC Adapter (ACPI0003)
 * with event-driven macOS host power status passthrough.
 *
 * Exposes standard ACPI 1.0b+ _STA / _BIF / _BST (BAT0) and _PSR (ADP1)
 * methods backed by an ISA I/O port register block (default 0x0A30..0x0A5F,
 * reserved via hidden PNP0C02 BTRS) and GPE0 bit 0 (_E00) SCI notifications
 * so Windows XP through Windows 11 (inbox CmBatt.sys / Acpi.sys) and Linux
 * mirror live host MacBook power and battery telemetry without guest drivers.
 *
 * On macOS hosts, IOKit IOPowerSources notifications and AppleSmartBattery
 * queries run exclusively on a lightweight private CFRunLoop thread (never
 * holding QEMU BQL), staging snapshots to the main loop via a QEMUBH.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/visitor.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/thread.h"
#include "hw/isa/isa.h"
#include "hw/core/qdev-properties.h"
#include "hw/acpi/acpi.h"
#include "hw/acpi/acpi_dev_interface.h"
#include "hw/acpi/aml-build.h"
#include "hw/acpi/battery.h"
#include "migration/vmstate.h"

#if defined(__APPLE__) && defined(__MACH__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/ps/IOPowerSources.h>
#include <IOKit/ps/IOPSKeys.h>
#endif

#define ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH 50000U
#define ACPI_BATTERY_DEFAULT_VOLTAGE_MV     11400U
/*
 * Gentle background telemetry refresh interval on the private Darwin thread
 * (ZERO BQL, ZERO SCI unless state or remaining capacity changed) to keep live
 * wattage/voltage fresh for Windows powercfg and time-remaining estimates.
 */
#define ACPI_BATTERY_DEFAULT_BG_POLL_MS     30000U

typedef struct AcpiBatterySnapshot {
    bool ac_online;
    bool battery_present;
    uint32_t bst_state;
    uint32_t bst_rate_mw;
    uint32_t bst_remaining_mwh;
    uint32_t bst_voltage_mv;
    uint32_t bif_design_cap_mwh;
    uint32_t bif_last_full_mwh;
    uint32_t bif_design_volt_mv;
    uint32_t bif_warn_cap_mwh;
    uint32_t bif_low_cap_mwh;
} AcpiBatterySnapshot;

struct AcpiBatteryState {
    ISADevice parent_obj;

    MemoryRegion io;
    QemuMutex lock;
    QEMUBH *update_bh;
    AcpiBatterySnapshot staged_snap;
    bool staged_valid;

#if defined(__APPLE__) && defined(__MACH__)
    QemuThread host_thread;
    QemuCond host_cond;
    CFRunLoopRef host_runloop;
    CFRunLoopSourceRef host_stop_src;
    bool host_thread_started;
    bool host_thread_ready;
    bool host_stopping;
#endif

    /* Device properties (usable on CLI and dynamically via qom-set) */
    uint32_t iobase;
    uint32_t poll_ms;
    bool use_host;
    bool prop_ac;
    bool prop_present;
    bool prop_charging;
    uint32_t prop_percent;
    uint32_t critical_percent;

    /* Live cached registers (read by guest AML under BQL) */
    uint32_t status;
    uint32_t bst_state;
    uint32_t bst_rate_mw;
    uint32_t bst_remaining_mwh;
    uint32_t bst_voltage_mv;
    uint32_t bif_design_cap_mwh;
    uint32_t bif_last_full_mwh;
    uint32_t bif_design_volt_mv;
    uint32_t bif_warn_cap_mwh;
    uint32_t bif_low_cap_mwh;
    uint32_t pending_events;
};

static void acpi_battery_fill_fallback(const AcpiBatteryState *s,
                                       AcpiBatterySnapshot *snap)
{
    uint32_t pct = MIN(s->prop_percent, 100U);

    snap->ac_online = s->prop_ac;
    snap->battery_present = s->prop_present;
    snap->bif_design_cap_mwh = ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH;
    snap->bif_last_full_mwh = ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH;
    snap->bif_design_volt_mv = ACPI_BATTERY_DEFAULT_VOLTAGE_MV;
    snap->bif_warn_cap_mwh = snap->bif_design_cap_mwh / 10U;
    snap->bif_low_cap_mwh = snap->bif_design_cap_mwh / 50U;
    snap->bst_voltage_mv = ACPI_BATTERY_DEFAULT_VOLTAGE_MV;

    if (!snap->battery_present) {
        snap->bst_state = 0;
        snap->bst_rate_mw = 0;
        snap->bst_remaining_mwh = 0;
        return;
    }

    snap->bst_remaining_mwh = (uint32_t)(((uint64_t)snap->bif_last_full_mwh *
                                          pct + 50U) / 100U);
    if (snap->ac_online) {
        if (s->prop_charging && pct < 100U) {
            snap->bst_state = ACPI_BATTERY_BST_CHARGING;
            snap->bst_rate_mw = 15000U;
        } else {
            snap->bst_state = 0;
            snap->bst_rate_mw = 0;
        }
    } else {
        snap->bst_state = ACPI_BATTERY_BST_DISCHARGING;
        if (s->critical_percent > 0 && pct <= s->critical_percent) {
            snap->bst_state |= ACPI_BATTERY_BST_CRITICAL;
        }
        snap->bst_rate_mw = 10000U;
    }
}

#if defined(__APPLE__) && defined(__MACH__)
static bool cf_dict_get_int64(CFDictionaryRef dict, CFStringRef key,
                              int64_t *out)
{
    if (!dict) {
        return false;
    }
    CFTypeRef val = CFDictionaryGetValue(dict, key);
    if (val && CFGetTypeID(val) == CFNumberGetTypeID()) {
        return CFNumberGetValue((CFNumberRef)val, kCFNumberSInt64Type, out);
    }
    return false;
}

static bool cf_dict_get_int64_either(CFDictionaryRef primary,
                                     CFDictionaryRef nested,
                                     CFStringRef key, int64_t *out)
{
    return cf_dict_get_int64(primary, key, out) ||
           cf_dict_get_int64(nested, key, out);
}

static bool cf_dict_get_bool(CFDictionaryRef dict, CFStringRef key, bool *out)
{
    if (!dict) {
        return false;
    }
    CFTypeRef val = CFDictionaryGetValue(dict, key);
    if (!val) {
        return false;
    }
    if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
        *out = CFBooleanGetValue((CFBooleanRef)val);
        return true;
    }
    if (CFGetTypeID(val) == CFNumberGetTypeID()) {
        int64_t num = 0;
        if (CFNumberGetValue((CFNumberRef)val, kCFNumberSInt64Type, &num)) {
            *out = (num != 0);
            return true;
        }
    }
    return false;
}

static uint32_t nominal_design_voltage_mv(uint32_t live_voltage_mv)
{
    /*
     * Apple Silicon SmartBattery omits DesignVoltage; snap live pack voltage
     * to standard Li-ion cell-series nominal voltage so _BIF capacities remain
     * rock-stable instead of jittering with real-time voltage load droop.
     */
    if (live_voltage_mv < 9500U) {
        return 7600U;  /* 2S Li-ion */
    }
    if (live_voltage_mv < 14000U) {
        return 11400U; /* 3S Li-ion (Apple Silicon MacBook Air / Pro) */
    }
    return 15200U;     /* 4S Li-ion */
}

static void acpi_battery_read_host_darwin(uint32_t critical_percent,
                                          AcpiBatterySnapshot *snap)
{
    bool has_iops_present = false;
    bool has_iops_ac = false;
    bool has_iops_charging = false;
    bool has_iops_charged = false;
    bool is_charging = false;
    bool is_charged = false;
    bool has_iops_pct = false;
    int64_t iops_cur = 100;
    int64_t iops_max = 100;
    bool has_raw_rem = false;
    uint32_t raw_rem_mwh = 0;
    bool has_rate = false;

    /* Safe desktop Mac defaults (AC online, no internal battery) */
    snap->ac_online = true;
    snap->battery_present = false;
    snap->bst_state = 0;
    snap->bst_rate_mw = 0;
    snap->bst_remaining_mwh = 0;
    snap->bst_voltage_mv = ACPI_BATTERY_DEFAULT_VOLTAGE_MV;
    snap->bif_design_cap_mwh = ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH;
    snap->bif_last_full_mwh = ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH;
    snap->bif_design_volt_mv = ACPI_BATTERY_DEFAULT_VOLTAGE_MV;

    /*
     * Step 1: Query official macOS IOPowerSources API for menu-bar-aligned
     * internal battery presence, AC state, charge %, and charging/charged flags.
     * Match strictly kIOPSInternalBatteryType so desktop UPS peripherals are not
     * misreported as an internal laptop battery.
     */
    CFTypeRef ps_info = IOPSCopyPowerSourcesInfo();
    if (ps_info) {
        CFArrayRef ps_list = IOPSCopyPowerSourcesList(ps_info);
        if (ps_list) {
            CFIndex count = CFArrayGetCount(ps_list);
            CFDictionaryRef chosen = NULL;

            for (CFIndex i = 0; i < count; i++) {
                CFTypeRef ps = CFArrayGetValueAtIndex(ps_list, i);
                CFDictionaryRef desc = IOPSGetPowerSourceDescription(ps_info,
                                                                     ps);
                if (!desc) {
                    continue;
                }
                CFTypeRef type = CFDictionaryGetValue(desc,
                                                      CFSTR(kIOPSTypeKey));
                if (type && CFGetTypeID(type) == CFStringGetTypeID() &&
                    CFEqual(type, CFSTR(kIOPSInternalBatteryType))) {
                    chosen = desc;
                    break;
                }
            }

            if (chosen) {
                bool present = false;
                if (cf_dict_get_bool(chosen, CFSTR(kIOPSIsPresentKey),
                                     &present)) {
                    snap->battery_present = present;
                } else {
                    snap->battery_present = true;
                }
                has_iops_present = true;

                CFTypeRef state = CFDictionaryGetValue(
                    chosen, CFSTR(kIOPSPowerSourceStateKey));
                if (state && CFGetTypeID(state) == CFStringGetTypeID()) {
                    if (CFEqual(state, CFSTR(kIOPSACPowerValue))) {
                        snap->ac_online = true;
                        has_iops_ac = true;
                    } else if (CFEqual(state, CFSTR(kIOPSBatteryPowerValue))) {
                        snap->ac_online = false;
                        has_iops_ac = true;
                    }
                }

                has_iops_charging = cf_dict_get_bool(
                    chosen, CFSTR(kIOPSIsChargingKey), &is_charging);
                has_iops_charged = cf_dict_get_bool(
                    chosen, CFSTR(kIOPSIsChargedKey), &is_charged);

                int64_t cur = 0, max = 0;
                if (cf_dict_get_int64(chosen, CFSTR(kIOPSCurrentCapacityKey),
                                      &cur) &&
                    cf_dict_get_int64(chosen, CFSTR(kIOPSMaxCapacityKey),
                                      &max) &&
                    max > 0) {
                    iops_cur = CLAMP(cur, 0, max);
                    iops_max = max;
                    has_iops_pct = true;
                }
            }

            CFRelease(ps_list);
        }
        CFRelease(ps_info);
    }

    /*
     * Step 2: Enrich with physical electrical telemetry (mAh, mV, mA) from
     * AppleSmartBattery in IORegistry (checking both top-level keys and the
     * Apple Silicon nested BatteryData dictionary). Preserve IOPowerSources
     * menu-bar boolean states whenever available.
     */
    io_service_t service = IOServiceGetMatchingService(
        MACH_PORT_NULL, IOServiceMatching("AppleSmartBattery"));
    if (service != IO_OBJECT_NULL) {
        CFMutableDictionaryRef props = NULL;
        if (IORegistryEntryCreateCFProperties(service, &props,
                                              kCFAllocatorDefault,
                                              0) == KERN_SUCCESS && props) {
            CFDictionaryRef bat_data = NULL;
            CFTypeRef bd_raw = CFDictionaryGetValue(props,
                                                    CFSTR("BatteryData"));
            if (bd_raw && CFGetTypeID(bd_raw) == CFDictionaryGetTypeID()) {
                bat_data = (CFDictionaryRef)bd_raw;
            }

            bool bval = false;
            int64_t val = 0;

            if (!has_iops_present &&
                cf_dict_get_bool(props, CFSTR("BatteryInstalled"), &bval)) {
                snap->battery_present = bval;
            }
            if (!has_iops_ac &&
                cf_dict_get_bool(props, CFSTR("ExternalConnected"), &bval)) {
                snap->ac_online = bval;
            }
            if (!has_iops_charging &&
                cf_dict_get_bool(props, CFSTR("IsCharging"), &bval)) {
                is_charging = bval;
            }
            if (!has_iops_charged &&
                cf_dict_get_bool(props, CFSTR("FullyCharged"), &bval)) {
                is_charged = bval;
            }

            if (cf_dict_get_int64(props, CFSTR("Voltage"), &val) &&
                val >= 1000 && val <= 30000) {
                snap->bst_voltage_mv = (uint32_t)val;
            }
            if (cf_dict_get_int64_either(props, bat_data,
                                         CFSTR("DesignVoltage"), &val) &&
                val >= 1000 && val <= 30000) {
                snap->bif_design_volt_mv = (uint32_t)val;
            } else {
                snap->bif_design_volt_mv =
                    nominal_design_voltage_mv(snap->bst_voltage_mv);
            }

            if (cf_dict_get_int64_either(props, bat_data,
                                         CFSTR("DesignCapacity"), &val) &&
                val > 100) {
                uint64_t mwh = ((uint64_t)val * snap->bif_design_volt_mv) /
                               1000ULL;
                if (mwh >= 1000ULL && mwh <= UINT32_MAX) {
                    snap->bif_design_cap_mwh = (uint32_t)mwh;
                }
            }

            int64_t raw_max_mah = 0;
            if ((cf_dict_get_int64_either(props, bat_data,
                                          CFSTR("AppleRawMaxCapacity"),
                                          &raw_max_mah) && raw_max_mah > 100) ||
                (cf_dict_get_int64_either(props, bat_data,
                                          CFSTR("FullChargeCapacity"),
                                          &raw_max_mah) && raw_max_mah > 100) ||
                (cf_dict_get_int64_either(props, bat_data,
                                          CFSTR("NominalChargeCapacity"),
                                          &raw_max_mah) && raw_max_mah > 100) ||
                (cf_dict_get_int64_either(props, bat_data,
                                          CFSTR("MaxCapacity"),
                                          &raw_max_mah) && raw_max_mah > 100)) {
                uint64_t mwh = ((uint64_t)raw_max_mah *
                                snap->bif_design_volt_mv) / 1000ULL;
                if (mwh >= 1000ULL && mwh <= UINT32_MAX) {
                    snap->bif_last_full_mwh = (uint32_t)mwh;
                }
            } else {
                snap->bif_last_full_mwh = snap->bif_design_cap_mwh;
            }

            int64_t raw_cur_mah = 0;
            if (cf_dict_get_int64_either(props, bat_data,
                                         CFSTR("AppleRawCurrentCapacity"),
                                         &raw_cur_mah) && raw_cur_mah >= 0) {
                uint64_t mwh = ((uint64_t)raw_cur_mah *
                                snap->bif_design_volt_mv) / 1000ULL;
                if (mwh <= UINT32_MAX) {
                    raw_rem_mwh = (uint32_t)mwh;
                    has_raw_rem = true;
                }
            }

            int64_t amp_ma = 0;
            if (cf_dict_get_int64(props, CFSTR("InstantAmperage"), &amp_ma) ||
                cf_dict_get_int64(props, CFSTR("Amperage"), &amp_ma)) {
                uint64_t abs_ma = (amp_ma < 0) ? (0ULL - (uint64_t)amp_ma) :
                                                 (uint64_t)amp_ma;
                uint64_t mw = (abs_ma * snap->bst_voltage_mv) / 1000ULL;
                if (mw <= 500000ULL) {
                    snap->bst_rate_mw = (uint32_t)mw;
                    has_rate = true;
                }
            }

            CFRelease(props);
        }
        IOObjectRelease(service);
    }

    /* Step 3: Reconcile capacity and ACPI _BST state */
    if (snap->bif_design_cap_mwh < 1000U) {
        snap->bif_design_cap_mwh = ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH;
    }
    if (snap->bif_last_full_mwh < 1000U) {
        snap->bif_last_full_mwh = snap->bif_design_cap_mwh;
    }
    snap->bif_warn_cap_mwh = snap->bif_design_cap_mwh / 10U;
    snap->bif_low_cap_mwh = snap->bif_design_cap_mwh / 50U;

    if (!snap->battery_present) {
        snap->bst_state = 0;
        snap->bst_rate_mw = 0;
        snap->bst_remaining_mwh = 0;
        return;
    }

    if (has_iops_pct && iops_max > 0) {
        snap->bst_remaining_mwh = (uint32_t)(
            ((uint64_t)snap->bif_last_full_mwh * (uint64_t)iops_cur +
             (uint64_t)(iops_max / 2)) / (uint64_t)iops_max);
    } else if (has_raw_rem) {
        snap->bst_remaining_mwh = MIN(raw_rem_mwh, snap->bif_last_full_mwh);
    } else {
        snap->bst_remaining_mwh = snap->bif_last_full_mwh;
    }

    if (snap->ac_online) {
        if (is_charging && !is_charged &&
            snap->bst_remaining_mwh < snap->bif_last_full_mwh) {
            snap->bst_state = ACPI_BATTERY_BST_CHARGING;
            if (!has_rate || snap->bst_rate_mw == 0) {
                snap->bst_rate_mw = ACPI_BATTERY_UNKNOWN_RATE;
            }
        } else {
            /* Plugged in, fully charged or optimized charging hold */
            snap->bst_state = 0;
            snap->bst_rate_mw = 0;
        }
    } else {
        snap->bst_state = ACPI_BATTERY_BST_DISCHARGING;
        /*
         * Only set ACPI Critical bit when explicitly requested (default 0 =
         * disabled) so Windows never abruptly force-hibernates behind macOS.
         */
        if (critical_percent > 0 && snap->bif_last_full_mwh > 0 &&
            (uint64_t)snap->bst_remaining_mwh * 100ULL <=
            (uint64_t)snap->bif_last_full_mwh * (uint64_t)critical_percent) {
            snap->bst_state |= ACPI_BATTERY_BST_CRITICAL;
        }
        if (!has_rate || snap->bst_rate_mw == 0) {
            snap->bst_rate_mw = ACPI_BATTERY_UNKNOWN_RATE;
        }
    }
}
#endif

static void acpi_battery_apply_snapshot(AcpiBatteryState *s,
                                        const AcpiBatterySnapshot *snap,
                                        bool notify)
{
    uint32_t new_status = 0;
    uint32_t events = 0;

    if (snap->ac_online) {
        new_status |= ACPI_BATTERY_STAT_AC_ONLINE;
    }
    if (snap->battery_present) {
        new_status |= ACPI_BATTERY_STAT_PRESENT;
    }

    if ((new_status & ACPI_BATTERY_STAT_AC_ONLINE) !=
        (s->status & ACPI_BATTERY_STAT_AC_ONLINE)) {
        events |= ACPI_BATTERY_EV_AC_CHANGED;
    }

    if ((new_status & ACPI_BATTERY_STAT_PRESENT) !=
        (s->status & ACPI_BATTERY_STAT_PRESENT) ||
        snap->bif_design_cap_mwh != s->bif_design_cap_mwh ||
        snap->bif_last_full_mwh != s->bif_last_full_mwh ||
        snap->bif_design_volt_mv != s->bif_design_volt_mv) {
        events |= ACPI_BATTERY_EV_BIF_CHANGED;
    }

    /*
     * Only notify the guest for meaningful _BST transitions (charge/discharge
     * state or remaining capacity changes), never for live mW/mV micro-jitter
     * which would otherwise wake idle vCPUs with continuous SCI storms.
     */
    if (snap->bst_state != s->bst_state ||
        snap->bst_remaining_mwh != s->bst_remaining_mwh) {
        events |= ACPI_BATTERY_EV_BST_CHANGED;
    }

    s->status = new_status;
    s->bst_state = snap->bst_state;
    s->bst_rate_mw = snap->bst_rate_mw;
    s->bst_remaining_mwh = snap->bst_remaining_mwh;
    s->bst_voltage_mv = snap->bst_voltage_mv;
    s->bif_design_cap_mwh = snap->bif_design_cap_mwh;
    s->bif_last_full_mwh = snap->bif_last_full_mwh;
    s->bif_design_volt_mv = snap->bif_design_volt_mv;
    s->bif_warn_cap_mwh = snap->bif_warn_cap_mwh;
    s->bif_low_cap_mwh = snap->bif_low_cap_mwh;

    if (notify && events) {
        Object *acpi_dev = object_resolve_path_type("", TYPE_ACPI_DEVICE_IF,
                                                    NULL);
        s->pending_events |= events;
        if (acpi_dev) {
            acpi_send_event(DEVICE(acpi_dev), ACPI_BATTERY_CHANGE_STATUS);
        }
    }
}

static void acpi_battery_bh_cb(void *opaque)
{
    AcpiBatteryState *s = opaque;
    AcpiBatterySnapshot snap;
    bool have = false;

    qemu_mutex_lock(&s->lock);
    if (s->staged_valid) {
        snap = s->staged_snap;
        s->staged_valid = false;
        have = true;
    }
    qemu_mutex_unlock(&s->lock);

    if (have && s->use_host) {
        acpi_battery_apply_snapshot(s, &snap, true);
    }
}

#if defined(__APPLE__) && defined(__MACH__)
static void acpi_battery_host_sample_and_stage(AcpiBatteryState *s)
{
    AcpiBatterySnapshot snap;
    uint32_t crit;

    qemu_mutex_lock(&s->lock);
    if (s->host_stopping) {
        qemu_mutex_unlock(&s->lock);
        return;
    }
    crit = s->critical_percent;
    qemu_mutex_unlock(&s->lock);

    acpi_battery_read_host_darwin(crit, &snap);

    qemu_mutex_lock(&s->lock);
    if (!s->host_stopping) {
        s->staged_snap = snap;
        s->staged_valid = true;
        qemu_bh_schedule(s->update_bh);
    }
    qemu_mutex_unlock(&s->lock);
}

static void acpi_battery_iops_cb(void *context)
{
    acpi_battery_host_sample_and_stage((AcpiBatteryState *)context);
}

static void acpi_battery_timer_cb(CFRunLoopTimerRef timer, void *info)
{
    (void)timer;
    acpi_battery_host_sample_and_stage((AcpiBatteryState *)info);
}

static void acpi_battery_stop_source_cb(void *info)
{
    (void)info;
    CFRunLoopStop(CFRunLoopGetCurrent());
}

static void *acpi_battery_host_thread_fn(void *opaque)
{
    AcpiBatteryState *s = opaque;
    CFRunLoopRef rl = CFRunLoopGetCurrent();
    CFRunLoopSourceContext stop_ctx = {
        .version = 0,
        .info = s,
        .perform = acpi_battery_stop_source_cb,
    };
    CFRunLoopSourceRef stop_src = CFRunLoopSourceCreate(kCFAllocatorDefault, 0,
                                                        &stop_ctx);
    CFRunLoopSourceRef ps_src = IOPSNotificationCreateRunLoopSource(
        acpi_battery_iops_cb, s);
    CFRunLoopTimerRef bg_timer = NULL;

    CFRetain(rl);
    if (stop_src) {
        CFRunLoopAddSource(rl, stop_src, kCFRunLoopDefaultMode);
    }
    if (ps_src) {
        CFRunLoopAddSource(rl, ps_src, kCFRunLoopDefaultMode);
    }
    if (s->poll_ms > 0) {
        CFRunLoopTimerContext tctx = { .info = s };
        double interval = (double)s->poll_ms / 1000.0;
        bg_timer = CFRunLoopTimerCreate(kCFAllocatorDefault,
                                        CFAbsoluteTimeGetCurrent() + interval,
                                        interval, 0, 0,
                                        acpi_battery_timer_cb, &tctx);
        if (bg_timer) {
            CFRunLoopAddTimer(rl, bg_timer, kCFRunLoopDefaultMode);
        }
    }

    qemu_mutex_lock(&s->lock);
    s->host_runloop = rl;
    s->host_stop_src = stop_src;
    s->host_thread_ready = true;
    qemu_cond_signal(&s->host_cond);
    bool stopping = s->host_stopping;
    qemu_mutex_unlock(&s->lock);

    if (!stopping && (stop_src || ps_src || bg_timer)) {
        for (;;) {
            qemu_mutex_lock(&s->lock);
            bool done = s->host_stopping;
            qemu_mutex_unlock(&s->lock);
            if (done) {
                break;
            }
            CFRunLoopRun();
        }
    }

    qemu_mutex_lock(&s->lock);
    s->host_runloop = NULL;
    s->host_stop_src = NULL;
    qemu_mutex_unlock(&s->lock);

    if (bg_timer) {
        CFRunLoopTimerInvalidate(bg_timer);
        CFRelease(bg_timer);
    }
    if (ps_src) {
        CFRunLoopRemoveSource(rl, ps_src, kCFRunLoopDefaultMode);
        CFRelease(ps_src);
    }
    if (stop_src) {
        CFRunLoopRemoveSource(rl, stop_src, kCFRunLoopDefaultMode);
        CFRelease(stop_src);
    }
    CFRelease(rl);
    return NULL;
}

static void acpi_battery_host_thread_start(AcpiBatteryState *s)
{
    if (s->host_thread_started) {
        return;
    }
    qemu_mutex_lock(&s->lock);
    s->host_stopping = false;
    s->host_thread_ready = false;
    qemu_mutex_unlock(&s->lock);

    s->host_thread_started = true;
    qemu_thread_create(&s->host_thread, "acpi-battery",
                       acpi_battery_host_thread_fn, s, QEMU_THREAD_JOINABLE);
}

static void acpi_battery_host_thread_stop(AcpiBatteryState *s)
{
    if (!s->host_thread_started) {
        return;
    }
    qemu_mutex_lock(&s->lock);
    while (!s->host_thread_ready) {
        qemu_cond_wait(&s->host_cond, &s->lock);
    }
    s->host_stopping = true;
    if (s->host_stop_src && s->host_runloop) {
        CFRunLoopSourceSignal(s->host_stop_src);
        CFRunLoopWakeUp(s->host_runloop);
    } else if (s->host_runloop) {
        CFRunLoopStop(s->host_runloop);
    }
    qemu_mutex_unlock(&s->lock);

    qemu_thread_join(&s->host_thread);
    s->host_thread_started = false;
    s->host_thread_ready = false;
}
#endif

static void acpi_battery_sync_now(AcpiBatteryState *s, bool notify)
{
    AcpiBatterySnapshot snap;

#if defined(__APPLE__) && defined(__MACH__)
    if (s->use_host) {
        acpi_battery_read_host_darwin(s->critical_percent, &snap);
    } else {
        acpi_battery_fill_fallback(s, &snap);
    }
#else
    acpi_battery_fill_fallback(s, &snap);
#endif

    acpi_battery_apply_snapshot(s, &snap, notify);
}

static uint64_t acpi_battery_io_read(void *opaque, hwaddr addr, unsigned size)
{
    AcpiBatteryState *s = opaque;
    uint32_t reg_off = addr & ~3U;
    uint32_t byte_off = addr & 3U;
    uint32_t val = 0;

    switch (reg_off) {
    case ACPI_BATTERY_REG_STATUS:
        val = s->status;
        break;
    case ACPI_BATTERY_REG_BST_STATE:
        val = s->bst_state;
        break;
    case ACPI_BATTERY_REG_BST_RATE:
        val = s->bst_rate_mw;
        break;
    case ACPI_BATTERY_REG_BST_REMAINING:
        val = s->bst_remaining_mwh;
        break;
    case ACPI_BATTERY_REG_BST_VOLTAGE:
        val = s->bst_voltage_mv;
        break;
    case ACPI_BATTERY_REG_BIF_DESIGN_CAP:
        val = s->bif_design_cap_mwh;
        break;
    case ACPI_BATTERY_REG_BIF_LAST_FULL:
        val = s->bif_last_full_mwh;
        break;
    case ACPI_BATTERY_REG_BIF_DESIGN_VLT:
        val = s->bif_design_volt_mv;
        break;
    case ACPI_BATTERY_REG_BIF_WARN_CAP:
        val = s->bif_warn_cap_mwh;
        break;
    case ACPI_BATTERY_REG_BIF_LOW_CAP:
        val = s->bif_low_cap_mwh;
        break;
    case ACPI_BATTERY_REG_EVENTS:
        val = s->pending_events;
        if (byte_off == 0) {
            s->pending_events = 0;
        }
        break;
    default:
        val = 0;
        break;
    }

    return (val >> (byte_off * 8U)) & ((1ULL << (size * 8U)) - 1ULL);
}

static void acpi_battery_io_write(void *opaque, hwaddr addr, uint64_t val,
                                  unsigned size)
{
    /* Read-only telemetry register block */
}

static const MemoryRegionOps acpi_battery_io_ops = {
    .read = acpi_battery_io_read,
    .write = acpi_battery_io_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
};

void acpi_battery_build_aml(AcpiBatteryState *s, Aml *dsdt)
{
    Aml *sb_scope, *gpe_scope, *dev, *crs, *field, *method, *pkg, *if_ctx;
    uint32_t iobase = s->iobase;

    sb_scope = aml_scope("\\_SB");

    /*
     * Reserve battery I/O ports on a hidden motherboard resource device
     * (PNP0C02) rather than BAT0._CRS, matching physical laptop DSDTs so
     * Windows CmBatt.sys (XP through Win11) binds without resource warnings.
     */
    dev = aml_device("BTRS");
    aml_append(dev, aml_name_decl("_HID", aml_eisaid("PNP0C02")));
    aml_append(dev, aml_name_decl("_UID", aml_string("Battery IO resources")));
    aml_append(dev, aml_name_decl("_STA", aml_int(0x0B)));
    crs = aml_resource_template();
    aml_append(crs, aml_io(AML_DECODE16, iobase, iobase, 0x01,
                           ACPI_BATTERY_IO_LEN));
    aml_append(dev, aml_name_decl("_CRS", crs));
    aml_append(sb_scope, dev);

    /* Control Method Battery: \_SB.BAT0 (PNP0C0A) */
    dev = aml_device("BAT0");
    aml_append(dev, aml_name_decl("_HID", aml_eisaid("PNP0C0A")));
    aml_append(dev, aml_name_decl("_UID", aml_int(0)));

    pkg = aml_package(1);
    aml_append(pkg, aml_name("\\_SB"));
    aml_append(dev, aml_name_decl("_PCL", pkg));

    aml_append(dev, aml_operation_region("BREG", AML_SYSTEM_IO,
                                         aml_int(iobase), ACPI_BATTERY_IO_LEN));
    field = aml_field("BREG", AML_DWORD_ACC, AML_NOLOCK, AML_PRESERVE);
    aml_append(field, aml_named_field("STAT", 32));
    aml_append(field, aml_named_field("BST0", 32));
    aml_append(field, aml_named_field("BRAT", 32));
    aml_append(field, aml_named_field("BREM", 32));
    aml_append(field, aml_named_field("BVOL", 32));
    aml_append(field, aml_named_field("DCAP", 32));
    aml_append(field, aml_named_field("LFCC", 32));
    aml_append(field, aml_named_field("DVOL", 32));
    aml_append(field, aml_named_field("WCAP", 32));
    aml_append(field, aml_named_field("LCAP", 32));
    aml_append(field, aml_named_field("EVTS", 32));
    aml_append(field, aml_named_field("RSVD", 32));
    aml_append(dev, field);

    /* _STA: 0x1F when battery present, 0x0F when slot present without battery */
    method = aml_method("_STA", 0, AML_NOTSERIALIZED);
    if_ctx = aml_if(aml_and(aml_name("STAT"),
                            aml_int(ACPI_BATTERY_STAT_PRESENT), NULL));
    aml_append(if_ctx, aml_return(aml_int(0x1F)));
    aml_append(method, if_ctx);
    aml_append(method, aml_return(aml_int(0x0F)));
    aml_append(dev, method);

    /* _BIF: Static/design battery information package (ACPI 1.0b+, 13 items) */
    pkg = aml_package(13);
    aml_append(pkg, aml_int(0)); /* 0: Power Unit (0 = mWh / mW) */
    aml_append(pkg, aml_int(ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH));
    aml_append(pkg, aml_int(ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH));
    aml_append(pkg, aml_int(1)); /* 3: Secondary (rechargeable) */
    aml_append(pkg, aml_int(ACPI_BATTERY_DEFAULT_VOLTAGE_MV));
    aml_append(pkg, aml_int(ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH / 10U));
    aml_append(pkg, aml_int(ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH / 50U));
    aml_append(pkg, aml_int(1)); /* 7: Capacity Granularity 1 */
    aml_append(pkg, aml_int(1)); /* 8: Capacity Granularity 2 */
    aml_append(pkg, aml_string("ChimeraVM Battery"));
    aml_append(pkg, aml_string("0001"));
    aml_append(pkg, aml_string("Li-ion"));
    aml_append(pkg, aml_string("Apple"));
    aml_append(dev, aml_name_decl("PBIF", pkg));

    method = aml_method("_BIF", 0, AML_SERIALIZED);
    aml_append(method, aml_store(aml_name("DCAP"),
                                 aml_index(aml_name("PBIF"), aml_int(1))));
    aml_append(method, aml_store(aml_name("LFCC"),
                                 aml_index(aml_name("PBIF"), aml_int(2))));
    aml_append(method, aml_store(aml_name("DVOL"),
                                 aml_index(aml_name("PBIF"), aml_int(4))));
    aml_append(method, aml_store(aml_name("WCAP"),
                                 aml_index(aml_name("PBIF"), aml_int(5))));
    aml_append(method, aml_store(aml_name("LCAP"),
                                 aml_index(aml_name("PBIF"), aml_int(6))));
    aml_append(method, aml_return(aml_name("PBIF")));
    aml_append(dev, method);

    /* _BST: Dynamic battery status package (4 items) */
    pkg = aml_package(4);
    aml_append(pkg, aml_int(0));
    aml_append(pkg, aml_int(0));
    aml_append(pkg, aml_int(ACPI_BATTERY_DEFAULT_DESIGN_CAP_MWH));
    aml_append(pkg, aml_int(ACPI_BATTERY_DEFAULT_VOLTAGE_MV));
    aml_append(dev, aml_name_decl("PBST", pkg));

    method = aml_method("_BST", 0, AML_SERIALIZED);
    aml_append(method, aml_store(aml_name("BST0"),
                                 aml_index(aml_name("PBST"), aml_int(0))));
    aml_append(method, aml_store(aml_name("BRAT"),
                                 aml_index(aml_name("PBST"), aml_int(1))));
    aml_append(method, aml_store(aml_name("BREM"),
                                 aml_index(aml_name("PBST"), aml_int(2))));
    aml_append(method, aml_store(aml_name("BVOL"),
                                 aml_index(aml_name("PBST"), aml_int(3))));
    aml_append(method, aml_return(aml_name("PBST")));
    aml_append(dev, method);

    aml_append(sb_scope, dev);

    /* AC Power Source: \_SB.ADP1 (ACPI0003) */
    dev = aml_device("ADP1");
    aml_append(dev, aml_name_decl("_HID", aml_string("ACPI0003")));
    aml_append(dev, aml_name_decl("_UID", aml_int(0)));
    aml_append(dev, aml_name_decl("_STA", aml_int(0x0F)));

    pkg = aml_package(1);
    aml_append(pkg, aml_name("\\_SB"));
    aml_append(dev, aml_name_decl("_PCL", pkg));

    method = aml_method("_PSR", 0, AML_NOTSERIALIZED);
    aml_append(method, aml_return(aml_and(aml_name("\\_SB.BAT0.STAT"),
                                          aml_int(ACPI_BATTERY_STAT_AC_ONLINE),
                                          NULL)));
    aml_append(dev, method);

    aml_append(sb_scope, dev);
    aml_append(dsdt, sb_scope);

    /* GPE0 bit 0 (_E00) SCI notification handler */
    gpe_scope = aml_scope("_GPE");
    method = aml_method("_E00", 0, AML_NOTSERIALIZED);
    aml_append(method, aml_store(aml_name("\\_SB.BAT0.EVTS"), aml_local(0)));

    if_ctx = aml_if(aml_and(aml_local(0),
                            aml_int(ACPI_BATTERY_EV_AC_CHANGED), NULL));
    aml_append(if_ctx, aml_notify(aml_name("\\_SB.ADP1"), aml_int(0x80)));
    aml_append(method, if_ctx);

    if_ctx = aml_if(aml_and(aml_local(0),
                            aml_int(ACPI_BATTERY_EV_BIF_CHANGED), NULL));
    aml_append(if_ctx, aml_notify(aml_name("\\_SB.BAT0"), aml_int(0x81)));
    aml_append(method, if_ctx);

    if_ctx = aml_if(aml_and(aml_local(0),
                            aml_int(ACPI_BATTERY_EV_BST_CHANGED), NULL));
    aml_append(if_ctx, aml_notify(aml_name("\\_SB.BAT0"), aml_int(0x80)));
    aml_append(method, if_ctx);

    aml_append(gpe_scope, method);
    aml_append(dsdt, gpe_scope);
}

/* ---- Dynamic QOM property accessors (support CLI and runtime qom-set) ---- */

static bool acpi_battery_get_use_host(Object *obj, Error **errp)
{
    return ACPI_BATTERY(obj)->use_host;
}

static void acpi_battery_set_use_host(Object *obj, bool val, Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);

    if (s->use_host == val) {
        return;
    }
    s->use_host = val;
    if (!DEVICE(s)->realized) {
        return;
    }
#if defined(__APPLE__) && defined(__MACH__)
    if (val) {
        acpi_battery_sync_now(s, true);
        acpi_battery_host_thread_start(s);
    } else {
        acpi_battery_host_thread_stop(s);
        qemu_mutex_lock(&s->lock);
        s->staged_valid = false;
        qemu_mutex_unlock(&s->lock);
        acpi_battery_sync_now(s, true);
    }
#else
    acpi_battery_sync_now(s, true);
#endif
}

static bool acpi_battery_get_ac(Object *obj, Error **errp)
{
    return ACPI_BATTERY(obj)->prop_ac;
}

static void acpi_battery_set_ac(Object *obj, bool val, Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);

    s->prop_ac = val;
    if (DEVICE(s)->realized && !s->use_host) {
        acpi_battery_sync_now(s, true);
    }
}

static bool acpi_battery_get_present(Object *obj, Error **errp)
{
    return ACPI_BATTERY(obj)->prop_present;
}

static void acpi_battery_set_present(Object *obj, bool val, Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);

    s->prop_present = val;
    if (DEVICE(s)->realized && !s->use_host) {
        acpi_battery_sync_now(s, true);
    }
}

static bool acpi_battery_get_charging(Object *obj, Error **errp)
{
    return ACPI_BATTERY(obj)->prop_charging;
}

static void acpi_battery_set_charging(Object *obj, bool val, Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);

    s->prop_charging = val;
    if (DEVICE(s)->realized && !s->use_host) {
        acpi_battery_sync_now(s, true);
    }
}

static void acpi_battery_get_percent(Object *obj, Visitor *v, const char *name,
                                     void *opaque, Error **errp)
{
    uint32_t value = ACPI_BATTERY(obj)->prop_percent;
    visit_type_uint32(v, name, &value, errp);
}

static void acpi_battery_set_percent(Object *obj, Visitor *v, const char *name,
                                     void *opaque, Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);
    uint32_t value = 0;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    s->prop_percent = MIN(value, 100U);
    if (DEVICE(s)->realized && !s->use_host) {
        acpi_battery_sync_now(s, true);
    }
}

static void acpi_battery_get_critical_percent(Object *obj, Visitor *v,
                                              const char *name, void *opaque,
                                              Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);
    uint32_t value = s->critical_percent;
    visit_type_uint32(v, name, &value, errp);
}

static void acpi_battery_set_critical_percent(Object *obj, Visitor *v,
                                              const char *name, void *opaque,
                                              Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);
    uint32_t value = 0;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    qemu_mutex_lock(&s->lock);
    s->critical_percent = MIN(value, 100U);
    qemu_mutex_unlock(&s->lock);
    if (DEVICE(s)->realized) {
        acpi_battery_sync_now(s, true);
    }
}

/* Read-only live telemetry QOM properties for diagnostics / QMP inspection */
static bool acpi_battery_get_live_ac(Object *obj, Error **errp)
{
    return (ACPI_BATTERY(obj)->status & ACPI_BATTERY_STAT_AC_ONLINE) != 0;
}

static bool acpi_battery_get_live_present(Object *obj, Error **errp)
{
    return (ACPI_BATTERY(obj)->status & ACPI_BATTERY_STAT_PRESENT) != 0;
}

static void acpi_battery_get_live_percent(Object *obj, Visitor *v,
                                          const char *name, void *opaque,
                                          Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);
    uint32_t pct = 0;

    if ((s->status & ACPI_BATTERY_STAT_PRESENT) && s->bif_last_full_mwh > 0) {
        pct = (uint32_t)(((uint64_t)s->bst_remaining_mwh * 100ULL +
                          s->bif_last_full_mwh / 2U) / s->bif_last_full_mwh);
        pct = MIN(pct, 100U);
    }
    visit_type_uint32(v, name, &pct, errp);
}

static void acpi_battery_get_live_u32(Object *obj, Visitor *v,
                                      const char *name, void *opaque,
                                      Error **errp)
{
    size_t offset = (size_t)(uintptr_t)opaque;
    uint32_t value = *(const uint32_t *)((const uint8_t *)ACPI_BATTERY(obj) +
                                         offset);
    visit_type_uint32(v, name, &value, errp);
}

static void acpi_battery_reset(DeviceState *dev)
{
    AcpiBatteryState *s = ACPI_BATTERY(dev);

    s->pending_events = 0;
    acpi_battery_sync_now(s, false);
}

static void acpi_battery_instance_init(Object *obj)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);

    qemu_mutex_init(&s->lock);
#if defined(__APPLE__) && defined(__MACH__)
    qemu_cond_init(&s->host_cond);
#endif
    s->use_host = true;
    s->prop_ac = true;
    s->prop_present = true;
    s->prop_charging = false;
    s->prop_percent = 100;
    s->critical_percent = 0;
}

static void acpi_battery_instance_finalize(Object *obj)
{
    AcpiBatteryState *s = ACPI_BATTERY(obj);

#if defined(__APPLE__) && defined(__MACH__)
    qemu_cond_destroy(&s->host_cond);
#endif
    qemu_mutex_destroy(&s->lock);
}

static void acpi_battery_realize(DeviceState *dev, Error **errp)
{
    AcpiBatteryState *s = ACPI_BATTERY(dev);
    bool ambiguous = false;
    Object *existing = object_resolve_path_type("", TYPE_ACPI_BATTERY,
                                                &ambiguous);

    if (ambiguous || (existing && existing != OBJECT(s))) {
        error_setg(errp, "only one %s device is supported", TYPE_ACPI_BATTERY);
        return;
    }

    if (s->iobase > 0xFFFFU - ACPI_BATTERY_IO_LEN) {
        error_setg(errp, "acpi-battery iobase 0x%x out of 16-bit I/O range",
                   s->iobase);
        return;
    }

    memory_region_init_io(&s->io, OBJECT(s), &acpi_battery_io_ops, s,
                          TYPE_ACPI_BATTERY, ACPI_BATTERY_IO_LEN);
    isa_register_ioport(&s->parent_obj, &s->io, s->iobase);

    s->update_bh = qemu_bh_new_guarded(acpi_battery_bh_cb, s,
                                       &dev->mem_reentrancy_guard);

    /* Populate initial telemetry once before vCPUs start */
    acpi_battery_sync_now(s, false);

#if defined(__APPLE__) && defined(__MACH__)
    if (s->use_host) {
        acpi_battery_host_thread_start(s);
    }
#endif
}

static void acpi_battery_unrealize(DeviceState *dev)
{
    AcpiBatteryState *s = ACPI_BATTERY(dev);

#if defined(__APPLE__) && defined(__MACH__)
    acpi_battery_host_thread_stop(s);
#endif
    if (s->update_bh) {
        qemu_bh_delete(s->update_bh);
        s->update_bh = NULL;
    }
}

static const VMStateDescription vmstate_acpi_battery = {
    .name = TYPE_ACPI_BATTERY,
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32(status, AcpiBatteryState),
        VMSTATE_UINT32(bst_state, AcpiBatteryState),
        VMSTATE_UINT32(bst_rate_mw, AcpiBatteryState),
        VMSTATE_UINT32(bst_remaining_mwh, AcpiBatteryState),
        VMSTATE_UINT32(bst_voltage_mv, AcpiBatteryState),
        VMSTATE_UINT32(bif_design_cap_mwh, AcpiBatteryState),
        VMSTATE_UINT32(bif_last_full_mwh, AcpiBatteryState),
        VMSTATE_UINT32(bif_design_volt_mv, AcpiBatteryState),
        VMSTATE_UINT32(bif_warn_cap_mwh, AcpiBatteryState),
        VMSTATE_UINT32(bif_low_cap_mwh, AcpiBatteryState),
        VMSTATE_UINT32(pending_events, AcpiBatteryState),
        VMSTATE_END_OF_LIST()
    },
};

static const Property acpi_battery_properties[] = {
    DEFINE_PROP_UINT32("iobase", AcpiBatteryState, iobase,
                       ACPI_BATTERY_DEFAULT_IOBASE),
    DEFINE_PROP_UINT32("poll-ms", AcpiBatteryState, poll_ms,
                       ACPI_BATTERY_DEFAULT_BG_POLL_MS),
};

static void acpi_battery_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = acpi_battery_realize;
    dc->unrealize = acpi_battery_unrealize;
    dc->vmsd = &vmstate_acpi_battery;
    device_class_set_legacy_reset(dc, acpi_battery_reset);
    device_class_set_props(dc, acpi_battery_properties);
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);

    object_class_property_add_bool(klass, "use-host",
                                   acpi_battery_get_use_host,
                                   acpi_battery_set_use_host);
    object_class_property_add_bool(klass, "ac",
                                   acpi_battery_get_ac,
                                   acpi_battery_set_ac);
    object_class_property_add_bool(klass, "present",
                                   acpi_battery_get_present,
                                   acpi_battery_set_present);
    object_class_property_add_bool(klass, "charging",
                                   acpi_battery_get_charging,
                                   acpi_battery_set_charging);
    object_class_property_add(klass, "percent", "uint32",
                              acpi_battery_get_percent,
                              acpi_battery_set_percent, NULL, NULL);
    object_class_property_add(klass, "critical-percent", "uint32",
                              acpi_battery_get_critical_percent,
                              acpi_battery_set_critical_percent, NULL, NULL);

    /* Read-only live telemetry properties */
    object_class_property_add_bool(klass, "live-ac",
                                   acpi_battery_get_live_ac, NULL);
    object_class_property_add_bool(klass, "live-present",
                                   acpi_battery_get_live_present, NULL);
    object_class_property_add(klass, "live-percent", "uint32",
                              acpi_battery_get_live_percent, NULL, NULL, NULL);
    object_class_property_add(klass, "live-bst-state", "uint32",
                              acpi_battery_get_live_u32, NULL, NULL,
                              (void *)(uintptr_t)offsetof(AcpiBatteryState,
                                                          bst_state));
    object_class_property_add(klass, "live-rate-mw", "uint32",
                              acpi_battery_get_live_u32, NULL, NULL,
                              (void *)(uintptr_t)offsetof(AcpiBatteryState,
                                                          bst_rate_mw));
    object_class_property_add(klass, "live-remaining-mwh", "uint32",
                              acpi_battery_get_live_u32, NULL, NULL,
                              (void *)(uintptr_t)offsetof(AcpiBatteryState,
                                                          bst_remaining_mwh));
    object_class_property_add(klass, "live-voltage-mv", "uint32",
                              acpi_battery_get_live_u32, NULL, NULL,
                              (void *)(uintptr_t)offsetof(AcpiBatteryState,
                                                          bst_voltage_mv));
    object_class_property_add(klass, "live-design-mwh", "uint32",
                              acpi_battery_get_live_u32, NULL, NULL,
                              (void *)(uintptr_t)offsetof(AcpiBatteryState,
                                                          bif_design_cap_mwh));
    object_class_property_add(klass, "live-full-mwh", "uint32",
                              acpi_battery_get_live_u32, NULL, NULL,
                              (void *)(uintptr_t)offsetof(AcpiBatteryState,
                                                          bif_last_full_mwh));
}

static const TypeInfo acpi_battery_info = {
    .name          = TYPE_ACPI_BATTERY,
    .parent        = TYPE_ISA_DEVICE,
    .instance_size = sizeof(AcpiBatteryState),
    .instance_init = acpi_battery_instance_init,
    .instance_finalize = acpi_battery_instance_finalize,
    .class_init    = acpi_battery_class_init,
};

static void acpi_battery_register_types(void)
{
    type_register_static(&acpi_battery_info);
}

type_init(acpi_battery_register_types)
