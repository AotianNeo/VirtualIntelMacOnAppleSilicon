/*
 * QEMU Cocoa CG display driver
 *
 * Copyright (c) 2008 Mike Kronenberg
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

#include "qemu/osdep.h"

#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <Metal/Metal.h>
#include <crt_externs.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/task_policy.h>

#include "qemu/help-texts.h"
#include "qemu-main.h"
#include "standard-headers/linux/input-event-codes.h"
#include "ui/clipboard.h"
#include "ui/console.h"
#include "ui/input.h"
#include "ui/kbd-state.h"
#include "system/system.h"
#include "system/runstate.h"
#include "system/runstate-action.h"
#include "system/cpu-throttle.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-block.h"
#include "qapi/qapi-commands-machine.h"
#include "qapi/qapi-commands-misc.h"
#include "system/blockdev.h"
#include "qemu-version.h"
#include "qemu/cutils.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include <Carbon/Carbon.h>
#include "hw/core/cpu.h"
#include "hw/i386/vmport_hgfs.h"

#ifndef MAC_OS_VERSION_14_0
#define MAC_OS_VERSION_14_0 140000
#endif

//#define DEBUG

#ifdef DEBUG
#define COCOA_DEBUG(...)  { (void) fprintf (stdout, __VA_ARGS__); }
#else
#define COCOA_DEBUG(...)  ((void) 0)
#endif

#define cgrect(nsrect) (*(CGRect *)&(nsrect))

#define UC_CTRL_KEY "\xe2\x8c\x83"
#define UC_ALT_KEY "\xe2\x8c\xa5"

typedef struct {
    int width;
    int height;
} QEMUScreen;

@class QemuCocoaPasteboardTypeOwner;

static void cocoa_update(DisplayChangeListener *dcl,
                         int x, int y, int w, int h);

static void cocoa_switch(DisplayChangeListener *dcl,
                         DisplaySurface *surface);

static void cocoa_refresh(DisplayChangeListener *dcl);
static bool cocoa_metal_active; /* BQL protected */
static void cocoa_metal_scanout(DisplayChangeListener *dcl, void *texture,
                                void (*done)(void *), void *opaque);
static void cocoa_mouse_set(DisplayChangeListener *dcl, int x, int y, bool on);
static void cocoa_cursor_define(DisplayChangeListener *dcl, QEMUCursor *cursor);

static const DisplayChangeListenerOps dcl_ops = {
    .dpy_name          = "cocoa",
    .dpy_metal_scanout = cocoa_metal_scanout,
    .dpy_gfx_update = cocoa_update,
    .dpy_gfx_switch = cocoa_switch,
    .dpy_refresh = cocoa_refresh,
    .dpy_mouse_set = cocoa_mouse_set,
    .dpy_cursor_define = cocoa_cursor_define,
};
static DisplayChangeListener dcl;
static QKbdState *kbd;
static int cursor_hide = 1;
static int left_command_key_enabled = 1;
static bool swap_opt_cmd;

static CGInterpolationQuality zoom_interpolation = kCGInterpolationNone;
static NSTextField *pauseLabel;

static bool allow_events;

static NSInteger cbchangecount = -1;
static QemuClipboardInfo *cbinfo;
static QemuMutex cblock;
static QemuCond cbcond;
static QemuCocoaPasteboardTypeOwner *cbowner;
static uint64_t cocoa_cb_gen;
static uint64_t cocoa_iosurf_last_seq_hint;
static QemuMutex cocoa_metal_lock;
static QemuMutex cocoa_metal_wake_lock;
static QemuCond cocoa_metal_cond;
static bool cocoa_metal_present_requested;
static bool cocoa_metal_force_requested;
static int cocoa_metal_wake_src;
static uint64_t cocoa_metal_wake_ns;
static bool cocoa_metal_stop;
static bool cocoa_metal_presenter_inited;
static NSThread *cocoa_metal_thread;
static dispatch_semaphore_t cocoa_metal_exit_sem;
static uint32_t cocoa_metal_layer_visible;
static uint32_t cocoa_iosurf_active_flag;
static uint32_t cocoa_metal_inflight;
static uint32_t cocoa_metal_deferred_present;
static uint32_t cocoa_iosurf_main_pending;
static uint32_t cocoa_iosurf_main_force;
static int cocoa_iosurf_main_wake_src;
static uint64_t cocoa_iosurf_main_wake_ns;
static uint32_t cocoa_window_visible_atomic = 1;
static QemuSpin cocoa_timing_spin;
static QemuSpin cocoa_policy_spin;
static QemuMutex cocoa_activity_lock;
static int cocoa_task_fg_cur = -1;
static QemuMutex cocoa_fb_lock;
static uint8_t *cocoa_fb_buf;
static size_t cocoa_fb_cap;
static size_t cocoa_fb_size;
static int cocoa_fb_w;
static int cocoa_fb_h;
static int cocoa_fb_stride;
static int cocoa_fb_bpp;
static uint32_t cocoa_fb_occluded_dirty;
static uint64_t cocoa_zc_ready_ns;
static uint64_t cocoa_zc_dt_us;
static uint64_t cocoa_trace_prev_pt_us;
static uint64_t cocoa_trace_prev_cb_ns;
static uint64_t cocoa_display_period_ns_atomic = 16666667ULL;
static uint32_t cocoa_display_id_atomic;

static void cocoa_metal_ensure_locks(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        qemu_mutex_init(&cocoa_metal_lock);
        qemu_mutex_init(&cocoa_metal_wake_lock);
        qemu_cond_init(&cocoa_metal_cond);
        qemu_mutex_init(&cocoa_fb_lock);
        qemu_mutex_init(&cocoa_activity_lock);
        qemu_spin_init(&cocoa_timing_spin);
        qemu_spin_init(&cocoa_policy_spin);
    });
}

static void cocoa_fb_copy_full_from_pixman(pixman_image_t *img)
{
    if (img == NULL) {
        return;
    }
    int w = pixman_image_get_width(img);
    int h = pixman_image_get_height(img);
    int stride = pixman_image_get_stride(img);
    int bpp = PIXMAN_FORMAT_BPP(pixman_image_get_format(img));
    const uint8_t *src = (const uint8_t *)pixman_image_get_data(img);
    if (src == NULL || w <= 0 || h <= 0 || stride <= 0 || bpp <= 0) {
        return;
    }
    size_t need = (size_t)stride * (size_t)h;
    cocoa_metal_ensure_locks();
    qemu_mutex_lock(&cocoa_fb_lock);
    if (need > cocoa_fb_cap) {
        cocoa_fb_buf = g_realloc(cocoa_fb_buf, need);
        cocoa_fb_cap = need;
    }
    memcpy(cocoa_fb_buf, src, need);
    cocoa_fb_w = w;
    cocoa_fb_h = h;
    cocoa_fb_stride = stride;
    cocoa_fb_bpp = bpp;
    cocoa_fb_size = need;
    qemu_mutex_unlock(&cocoa_fb_lock);
}

static void cocoa_fb_copy_rect_from_pixman(pixman_image_t *img,
                                           int x, int y, int w, int h)
{
    if (img == NULL) {
        return;
    }
    int img_w = pixman_image_get_width(img);
    int img_h = pixman_image_get_height(img);
    int stride = pixman_image_get_stride(img);
    int bpp = PIXMAN_FORMAT_BPP(pixman_image_get_format(img));
    const uint8_t *src = (const uint8_t *)pixman_image_get_data(img);
    if (src == NULL || img_w <= 0 || img_h <= 0 || stride <= 0 || bpp <= 0) {
        return;
    }
    size_t need = (size_t)stride * (size_t)img_h;
    cocoa_metal_ensure_locks();
    qemu_mutex_lock(&cocoa_fb_lock);
    if (cocoa_fb_buf == NULL || cocoa_fb_w != img_w || cocoa_fb_h != img_h ||
        cocoa_fb_stride != stride || cocoa_fb_bpp != bpp) {
        if (need > cocoa_fb_cap) {
            cocoa_fb_buf = g_realloc(cocoa_fb_buf, need);
            cocoa_fb_cap = need;
        }
        memcpy(cocoa_fb_buf, src, need);
        cocoa_fb_w = img_w;
        cocoa_fb_h = img_h;
        cocoa_fb_stride = stride;
        cocoa_fb_bpp = bpp;
        cocoa_fb_size = need;
        qemu_mutex_unlock(&cocoa_fb_lock);
        return;
    }
    int rx1 = x < 0 ? 0 : x;
    int ry1 = y < 0 ? 0 : y;
    int rx2 = x + w > img_w ? img_w : x + w;
    int ry2 = y + h > img_h ? img_h : y + h;
    if (rx2 > rx1 && ry2 > ry1) {
        size_t bpp_bytes = (size_t)DIV_ROUND_UP(bpp, 8);
        size_t row_off = (size_t)rx1 * bpp_bytes;
        size_t row_bytes = (size_t)(rx2 - rx1) * bpp_bytes;
        for (int row = ry1; row < ry2; row++) {
            size_t off = (size_t)row * (size_t)stride + row_off;
            if (off + row_bytes <= cocoa_fb_size) {
                memcpy(cocoa_fb_buf + off, src + off, row_bytes);
            }
        }
    }
    qemu_mutex_unlock(&cocoa_fb_lock);
}

typedef struct CocoaPendingMouse {
    bool has_abs;
    int abs_x;
    int abs_y;
    int abs_max_x;
    int abs_max_y;
    bool has_rel;
    int rel_dx;
    int rel_dy;
} CocoaPendingMouse;

static QemuMutex cocoa_mouse_lock;
static QEMUBH *cocoa_mouse_bh;
static QEMUBH *cocoa_activity_bh;
static CocoaPendingMouse cocoa_pending_mouse;
static bool cocoa_mouse_bh_ready;
static uint64_t cocoa_last_input_ns;
static uint64_t cocoa_last_2d_update_ns;
static uint64_t cocoa_dcl_cur_refresh_ns;
static bool cocoa_in_refresh;
static uint32_t cocoa_dcl_idle_throttled;
static uint32_t cocoa_vsync_idle_throttled;
static uint32_t cocoa_vsync_armed_atomic;
static uint32_t cocoa_vsync_target_hz_atomic = 60;
static uint32_t cocoa_vsync_cadl_cur_hz;
static uint32_t cocoa_app_nap_held_atomic;

static void cocoa_note_input_activity(void);
static void cocoa_note_2d_update(void);
static void cocoa_schedule_dcl_policy_update(void);
static void cocoa_sync_app_nap_activity_on_main(void);
static void cocoa_sync_app_nap_activity_async(void);
static void cocoa_request_view_redraw_async(void);

static const char *const cocoa_metal_quad_msl =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "struct CocoaQuadOut {\n"
    "    float4 pos [[position]];\n"
    "    float2 uv;\n"
    "};\n"
    "vertex CocoaQuadOut cocoa_quad_vs(uint vid [[vertex_id]]) {\n"
    "    float2 pos = float2((vid == 1) ? 3.0f : -1.0f,\n"
    "                        (vid == 2) ? -3.0f : 1.0f);\n"
    "    CocoaQuadOut o;\n"
    "    o.pos = float4(pos, 0.0f, 1.0f);\n"
    "    o.uv = float2(pos.x * 0.5f + 0.5f, 0.5f - pos.y * 0.5f);\n"
    "    return o;\n"
    "}\n"
    "fragment float4 cocoa_quad_fs(CocoaQuadOut in [[stage_in]],\n"
    "                              texture2d<float> tex [[texture(0)]],\n"
    "                              sampler smp [[sampler(0)]]) {\n"
    "    float4 c = tex.sample(smp, in.uv);\n"
    "    return float4(c.rgb, 1.0f);\n"
    "}\n";

static uint64_t cocoa_now_ns(void)
{
    static mach_timebase_info_data_t tb;
    if (tb.denom == 0) {
        mach_timebase_info(&tb);
    }
    return (uint64_t)(((__uint128_t)mach_absolute_time() * tb.numer) / tb.denom);
}

static uint64_t cocoa_now_us(void)
{
    return cocoa_now_ns() / 1000ULL;
}

static int cocoa_dynamic_res_override = -1;    /* -1 env default, 0 off, 1 on */
static int cocoa_clipboard_sync_override = -1; /* -1 env default, 0 off, 1 on */

static bool cocoa_dynamic_res_enabled(void)
{
    int ov = qatomic_read(&cocoa_dynamic_res_override);
    if (ov >= 0) {
        return ov != 0;
    }
    return g_strcmp0(getenv("VMVGA_DYNAMIC_RES"), "0") != 0;
}

static bool cocoa_clipboard_sync_enabled(void)
{
    int ov = qatomic_read(&cocoa_clipboard_sync_override);
    if (ov >= 0) {
        return ov != 0;
    }
    return g_strcmp0(getenv("VMPORT_COPYPASTE"), "0") != 0;
}

static bool cocoa_no_activate_enabled(void)
{
    return g_strcmp0(getenv("QEMU_COCOA_NO_ACTIVATE"), "1") == 0;
}

/* Match Parallels TaskPolicy::SetForeground: switch Mach task category between
 * TASK_FOREGROUND_APPLICATION when focused/active-compute and
 * TASK_DEFAULT_APPLICATION when unfocused+idle so macOS XNU enables timer
 * coalescing & energy-efficient placement automatically without throttling
 * active background compute bursts. */
static void cocoa_update_task_foreground_policy(bool foreground)
{
    int want = foreground ? 1 : 0;

    cocoa_metal_ensure_locks();
    qemu_spin_lock(&cocoa_policy_spin);
    if (cocoa_task_fg_cur == want) {
        qemu_spin_unlock(&cocoa_policy_spin);
        return;
    }
    cocoa_task_fg_cur = want;
    task_category_policy_data_t cat = {
        .role = foreground ? TASK_FOREGROUND_APPLICATION
                           : TASK_DEFAULT_APPLICATION
    };
    (void)task_policy_set(mach_task_self(), TASK_CATEGORY_POLICY,
                          (task_policy_t)&cat, TASK_CATEGORY_POLICY_COUNT);
    qemu_spin_unlock(&cocoa_policy_spin);
}

static bool cocoa_native_cursor_enabled(void)
{
    return g_strcmp0(getenv("QEMU_COCOA_NATIVE_CURSOR"), "0") != 0;
}

static bool cocoa_cursor_debug_enabled(void)
{
    return g_strcmp0(getenv("QEMU_COCOA_CURSOR_DEBUG"), "1") == 0;
}

static uint32_t cocoa_query_screen_refresh_hz(NSScreen *scr)
{
    double hz = 0.0;

    if (!scr) {
        scr = [NSScreen mainScreen];
    }
    if (!scr) {
        return 0;
    }

    /* macOS 12+ maximumFramesPerSecond accurately reports ProMotion (120 Hz)
     * as well as fixed-rate external monitors (60/75/144/240 Hz). */
    if (@available(macOS 12.0, *)) {
        NSInteger maxFps = [scr maximumFramesPerSecond];
        if (maxFps >= 24 && maxFps <= 240) {
            hz = (double)maxFps;
        }
    }

    if (hz < 24.0) {
        NSDictionary *desc = [scr deviceDescription];
        CGDirectDisplayID display =
            [[desc objectForKey:@"NSScreenNumber"] unsignedIntValue];
        if (display != 0) {
            CGDisplayModeRef mode = CGDisplayCopyDisplayMode(display);
            if (mode) {
                double modeHz = CGDisplayModeGetRefreshRate(mode);
                CGDisplayModeRelease(mode);
                if (modeHz >= 24.0 && modeHz <= 240.0) {
                    hz = modeHz;
                }
            }
            if (hz < 24.0) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                CVDisplayLinkRef displayLink = NULL;
                if (!CVDisplayLinkCreateWithCGDisplay(display, &displayLink) &&
                    displayLink) {
                    CVTime period =
                        CVDisplayLinkGetNominalOutputVideoRefreshPeriod(displayLink);
                    CVDisplayLinkRelease(displayLink);
                    if (!(period.flags & kCVTimeIsIndefinite) &&
                        period.timeValue > 0 && period.timeScale > 0) {
                        double linkHz = (double)period.timeScale /
                                        (double)period.timeValue;
                        if (linkHz >= 24.0 && linkHz <= 240.0) {
                            hz = linkHz;
                        }
                    }
                }
#pragma clang diagnostic pop
            }
        }
    }

    if (hz < 24.0) {
        return 0;
    }
    uint32_t rounded = (uint32_t)llround(hz);
    return CLAMP(rounded, 24u, 240u);
}

static uint64_t cocoa_query_screen_refresh_period_ns(NSScreen *scr,
                                                     uint32_t *out_hz)
{
    uint32_t rounded_hz;
    uint64_t period_ns = 0;

    if (!scr) {
        scr = [NSScreen mainScreen];
    }
    rounded_hz = cocoa_query_screen_refresh_hz(scr);
    if (out_hz) {
        *out_hz = rounded_hz;
    }
    if (!scr) {
        return 16666667ULL;
    }

    NSDictionary *desc = [scr deviceDescription];
    CGDirectDisplayID display =
        [[desc objectForKey:@"NSScreenNumber"] unsignedIntValue];
    if (display != 0) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CVDisplayLinkRef displayLink = NULL;
        if (!CVDisplayLinkCreateWithCGDisplay(display, &displayLink) &&
            displayLink) {
            CVTime period =
                CVDisplayLinkGetNominalOutputVideoRefreshPeriod(displayLink);
            CVDisplayLinkRelease(displayLink);
            if (!(period.flags & kCVTimeIsIndefinite) &&
                period.timeValue > 0 && period.timeScale > 0) {
                double cv_hz = (double)period.timeScale /
                               (double)period.timeValue;
                if (cv_hz >= 24.0 && cv_hz <= 240.0 &&
                    (rounded_hz == 0 ||
                     fabs(cv_hz - (double)rounded_hz) < 1.0)) {
                    period_ns = (uint64_t)(
                        ((__uint128_t)(uint64_t)period.timeValue *
                         1000000000ULL) /
                        (uint64_t)period.timeScale);
                    if (rounded_hz == 0 && out_hz) {
                        *out_hz = CLAMP((uint32_t)llround(cv_hz), 24u, 240u);
                    }
                }
            }
        }
#pragma clang diagnostic pop
    }

    if (period_ns == 0) {
        if (@available(macOS 12.0, *)) {
            NSTimeInterval minIv = [scr minimumRefreshInterval];
            if (minIv > (1.0 / 250.0) && minIv < (1.0 / 20.0)) {
                double min_hz = 1.0 / minIv;
                if (rounded_hz == 0 ||
                    fabs(min_hz - (double)rounded_hz) < 1.0) {
                    period_ns = (uint64_t)llround(minIv * 1000000000.0);
                    if (rounded_hz == 0 && out_hz) {
                        *out_hz = CLAMP((uint32_t)llround(min_hz), 24u, 240u);
                    }
                }
            }
        }
    }

    if (period_ns == 0) {
        uint32_t eff_hz = (out_hz && *out_hz >= 24) ? *out_hz : rounded_hz;
        period_ns = eff_hz >= 24 ? (1000000000ULL / eff_hz) : 16666667ULL;
    }

    {
        const char *vsync_env = getenv("VMVGA_VSYNC_HZ");
        if (vsync_env && vsync_env[0] != '\0') {
            char *end = NULL;
            unsigned long explicit_hz = strtoul(vsync_env, &end, 10);
            if (end != vsync_env && *end == '\0' &&
                explicit_hz >= 24 && explicit_hz <= 240) {
                uint32_t phys_hz =
                    (out_hz && *out_hz >= 24) ? *out_hz : rounded_hz;
                uint32_t capped_hz =
                    (phys_hz >= 24 && explicit_hz > phys_hz)
                        ? phys_hz
                        : (uint32_t)explicit_hz;
                if (out_hz) {
                    *out_hz = capped_hz;
                }
                return 1000000000ULL / (uint64_t)capped_hz;
            }
        }
    }
    return period_ns;
}

static CGDirectDisplayID cocoa_screen_display_id(NSScreen *scr)
{
    if (!scr) {
        scr = [NSScreen mainScreen];
    }
    if (scr) {
        NSDictionary *desc = [scr deviceDescription];
        CGDirectDisplayID did =
            [[desc objectForKey:@"NSScreenNumber"] unsignedIntValue];
        if (did != 0) {
            return did;
        }
    }
    return CGMainDisplayID();
}

static QemuMutex cocoa_vsync_lock;
static bool cocoa_vsync_inited;
static CVDisplayLinkRef cocoa_vsync_link;
static CGDirectDisplayID cocoa_vsync_display_id;
static NSScreen *cocoa_vsync_screen;
static uint32_t cocoa_vsync_hz;
static uint64_t cocoa_vsync_period_ns;
static uint64_t cocoa_vsync_period_ns_atomic;
static uint64_t cocoa_vsync_last_tick_ns;
static QemuSpin cocoa_vsync_tick_spin;
static bool cocoa_vsync_started;
static bool cocoa_vsync_wanted;
static id cocoa_app_nap_activity;
static CADisplayLink *cocoa_vsync_cadl API_AVAILABLE(macos(14.0));

static bool cocoa_want_app_nap_assertion(void)
{
    if (qemu_guest_compute_is_active()) {
        return true;
    }
    return (qatomic_read(&cocoa_window_visible_atomic) != 0) &&
           (qemu_host_focus_is_active() ||
            qatomic_read(&cocoa_vsync_armed_atomic) != 0);
}

/* Thread-safe App Nap assertion sync (NSProcessInfo beginActivity/endActivity
 * are documented thread-safe). Serializing under cocoa_activity_lock eliminates
 * the main-queue lost-update race and exits App Nap immediately when a hidden
 * vCPU enters a compute burst, without waiting for a pri=4 main runloop turn. */
static void cocoa_sync_app_nap_activity(void)
{
    cocoa_metal_ensure_locks();
    qemu_mutex_lock(&cocoa_activity_lock);
    bool want = cocoa_want_app_nap_assertion();
    if (want) {
        if (cocoa_app_nap_activity == nil) {
            @autoreleasepool {
                cocoa_app_nap_activity = [[[NSProcessInfo processInfo]
                    beginActivityWithOptions:NSActivityUserInitiatedAllowingIdleSystemSleep
                                      reason:@"QEMU VM display and VSync"]
                    retain];
            }
        }
        qatomic_set(&cocoa_app_nap_held_atomic,
                    cocoa_app_nap_activity != nil ? 1u : 0u);
    } else {
        if (cocoa_app_nap_activity != nil) {
            @autoreleasepool {
                [[NSProcessInfo processInfo] endActivity:cocoa_app_nap_activity];
                [cocoa_app_nap_activity release];
                cocoa_app_nap_activity = nil;
            }
        }
        qatomic_set(&cocoa_app_nap_held_atomic, 0u);
    }
    qemu_mutex_unlock(&cocoa_activity_lock);
}

static void cocoa_sync_app_nap_activity_on_main(void)
{
    cocoa_sync_app_nap_activity();
}

static void cocoa_sync_app_nap_activity_async(void)
{
    cocoa_sync_app_nap_activity();
}

static void cocoa_guest_compute_cb(bool active, void *opaque)
{
    (void)opaque;
    /* Switch Mach task category and NSActivity synchronously on the calling
     * vCPU thread so hidden/occluded 1T/8T bursts escape App Nap immediately. */
    cocoa_update_task_foreground_policy(
        active ? true : cocoa_want_app_nap_assertion());
    cocoa_sync_app_nap_activity();
}

static void cocoa_iosurf_schedule_present_src(bool force, int src);

static void cocoa_metal_schedule_fallback_present(bool force, int src);

static void cocoa_metal_reschedule_if_deferred(void)
{
    if (qatomic_xchg(&cocoa_metal_deferred_present, 0) != 0) {
        cocoa_metal_schedule_fallback_present(false, 1);
    }
}

static BOOL cocoa_metal_want_display_sync(BOOL inLiveResize)
{
    return !inLiveResize;
}

static bool cocoa_present_trace_enabled(void)
{
    static bool enabled;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        enabled = g_strcmp0(getenv("VMVGA_PRESENT_TRACE"), "1") == 0;
    });
    return enabled;
}

typedef struct CocoaWakeTLS {
    int src;
    uint64_t wake_ns;
} CocoaWakeTLS;

static __thread CocoaWakeTLS cocoa_wake_tls;

typedef struct CocoaPresentTraceRec {
    int refs;
    int wake_src;
    uint32_t inflight_before;
    uint64_t zc_seq;
    uint64_t wake_ns;
    uint64_t enter_ns;
    uint64_t nd_us;
    uint64_t commit_ns;
    uint64_t gpu_done_ns;
    uint64_t pt_cb_ns;
    uint64_t pt_us;
    uint64_t zc_ready_ns;
    uint64_t zc_dt_us;
} CocoaPresentTraceRec;

static void cocoa_present_trace_emit(CocoaPresentTraceRec *rec)
{
    uint64_t disp_dt_us = 0;
    uint64_t cb_dt_us = 0;
    uint64_t enc_us = rec->commit_ns > rec->enter_ns ?
                      (rec->commit_ns - rec->enter_ns) / 1000ULL : 0;
    uint64_t gpu_us = rec->gpu_done_ns > rec->commit_ns ?
                      (rec->gpu_done_ns - rec->commit_ns) / 1000ULL : 0;
    int64_t zc_to_com_us = rec->zc_ready_ns ?
                           ((int64_t)rec->commit_ns - (int64_t)rec->zc_ready_ns) / 1000LL : 0;

    cocoa_metal_ensure_locks();
    qemu_spin_lock(&cocoa_timing_spin);
    if (rec->pt_us > 0) {
        if (cocoa_trace_prev_pt_us > 0 && rec->pt_us >= cocoa_trace_prev_pt_us) {
            disp_dt_us = rec->pt_us - cocoa_trace_prev_pt_us;
        }
        cocoa_trace_prev_pt_us = rec->pt_us;
    }
    if (rec->pt_cb_ns > 0) {
        if (cocoa_trace_prev_cb_ns > 0 && rec->pt_cb_ns >= cocoa_trace_prev_cb_ns) {
            cb_dt_us = (rec->pt_cb_ns - cocoa_trace_prev_cb_ns) / 1000ULL;
        }
        cocoa_trace_prev_cb_ns = rec->pt_cb_ns;
    }
    qemu_spin_unlock(&cocoa_timing_spin);

    fprintf(stderr,
            "VMVGA-PRESENT-TRACE seq=%" PRIu64 " src=%d inf=%u vis=%u nd_us=%" PRIu64
            " enc_us=%" PRIu64 " gpu_us=%" PRIu64 " pt_us=%" PRIu64
            " disp_dt_us=%" PRIu64 " cb_dt_us=%" PRIu64 " zc_dt_us=%" PRIu64
            " zc2c_us=%" PRId64 "\n",
            rec->zc_seq, rec->wake_src, rec->inflight_before,
            qatomic_read(&cocoa_window_visible_atomic), rec->nd_us,
            enc_us, gpu_us, rec->pt_us, disp_dt_us, cb_dt_us, rec->zc_dt_us,
            zc_to_com_us);
}

static void cocoa_vsync_filter_and_notify_ts(uint64_t ts_us, uint64_t tts_us)
{
    uint64_t now_ns = cocoa_now_ns();
    uint64_t period_ns = qatomic_read(&cocoa_vsync_period_ns_atomic);
    /* Reject spurious half-period ticks (e.g. under ScreenCaptureKit/CA load)
     * while preserving normal display-link cadence and 24-240 Hz VRR range. */
    uint64_t min_gap_ns = period_ns ? (period_ns * 3ULL) / 4ULL : 0;
    (void)ts_us;
    (void)tts_us;

    qemu_spin_lock(&cocoa_vsync_tick_spin);
    if (cocoa_vsync_last_tick_ns != 0 && min_gap_ns > 0 &&
        (now_ns - cocoa_vsync_last_tick_ns) < min_gap_ns) {
        qemu_spin_unlock(&cocoa_vsync_tick_spin);
        return;
    }
    cocoa_vsync_last_tick_ns = now_ns;
    qemu_spin_unlock(&cocoa_vsync_tick_spin);

    qemu_host_vsync_notify();
}

static void cocoa_vsync_filter_and_notify(void)
{
    cocoa_vsync_filter_and_notify_ts(0, 0);
}

@interface QemuCocoaVsyncTarget : NSObject
- (void)vsyncTick:(id)sender;
@end

@implementation QemuCocoaVsyncTarget
- (void)vsyncTick:(id)sender
{
    uint64_t ts_us = 0;
    uint64_t tts_us = 0;
    if (@available(macOS 14.0, *)) {
        if (cocoa_vsync_cadl != nil && sender == cocoa_vsync_cadl) {
            CADisplayLink *dl = (CADisplayLink *)sender;
            if (!qatomic_read(&cocoa_vsync_armed_atomic) ||
                !qatomic_read(&cocoa_window_visible_atomic)) {
                qatomic_set(&cocoa_vsync_idle_throttled, 1u);
                dl.paused = YES;
                return;
            }
            uint32_t thz = qatomic_read(&cocoa_vsync_target_hz_atomic);
            if (thz < 24 || thz > 240) {
                thz = 60;
            }
            if (cocoa_vsync_cadl_cur_hz != thz) {
                float f = (float)thz;
                dl.preferredFrameRateRange = CAFrameRateRangeMake(f, f, f);
                cocoa_vsync_cadl_cur_hz = thz;
            }
            qatomic_set(&cocoa_vsync_idle_throttled, 0u);
            double ts = dl.timestamp;
            double tts = dl.targetTimestamp;
            if (ts > 0.0) {
                ts_us = (uint64_t)llround(ts * 1e6);
            }
            if (tts > 0.0) {
                tts_us = (uint64_t)llround(tts * 1e6);
            }
        }
    }
    cocoa_vsync_filter_and_notify_ts(ts_us, tts_us);
}
@end

static NSThread *cocoa_vsync_thread;
static CFRunLoopRef cocoa_vsync_runloop;
static dispatch_semaphore_t cocoa_vsync_ready_sem;
static dispatch_semaphore_t cocoa_vsync_exit_sem;
static QemuCocoaVsyncTarget *cocoa_vsync_target;
static bool cocoa_vsync_stop;

static void cocoa_vsync_thread_entry(void)
{
    @autoreleasepool {
        NSPort *keepalive = [NSPort port];
        NSRunLoop *nsrl = [NSRunLoop currentRunLoop];
        [nsrl addPort:keepalive forMode:NSDefaultRunLoopMode];
        cocoa_vsync_runloop = (CFRunLoopRef)CFRetain(CFRunLoopGetCurrent());
        dispatch_semaphore_signal(cocoa_vsync_ready_sem);

        while (!qatomic_read(&cocoa_vsync_stop)) {
            @autoreleasepool {
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1.0e10, false);
            }
        }

        if (@available(macOS 14.0, *)) {
            if (cocoa_vsync_cadl != nil) {
                [cocoa_vsync_cadl invalidate];
                [cocoa_vsync_cadl release];
                cocoa_vsync_cadl = nil;
            }
        }
        [nsrl removePort:keepalive forMode:NSDefaultRunLoopMode];
        dispatch_semaphore_signal(cocoa_vsync_exit_sem);
    }
}

static bool cocoa_vsync_ensure_thread_locked(void)
{
    if (cocoa_vsync_thread != nil && cocoa_vsync_runloop != NULL) {
        return true;
    }
    qatomic_set(&cocoa_vsync_stop, false);
    if (!cocoa_vsync_ready_sem) {
        cocoa_vsync_ready_sem = dispatch_semaphore_create(0);
    }
    if (!cocoa_vsync_exit_sem) {
        cocoa_vsync_exit_sem = dispatch_semaphore_create(0);
    }
    if (!cocoa_vsync_target) {
        cocoa_vsync_target = [[QemuCocoaVsyncTarget alloc] init];
    }
    NSThread *thr = [[NSThread alloc] initWithBlock:^{
        cocoa_vsync_thread_entry();
    }];
    thr.name = @"qemu-cocoa-vsync";
    thr.qualityOfService = NSQualityOfServiceUserInitiated;
    cocoa_vsync_thread = thr;
    [thr start];
    dispatch_semaphore_wait(cocoa_vsync_ready_sem, DISPATCH_TIME_FOREVER);
    return cocoa_vsync_runloop != NULL;
}

static CVReturn cocoa_vsync_callback(CVDisplayLinkRef displayLink,
                                     const CVTimeStamp *inNow,
                                     const CVTimeStamp *inOutputTime,
                                     CVOptionFlags flagsIn,
                                     CVOptionFlags *flagsOut,
                                     void *ctx)
{
    (void)displayLink;
    (void)inNow;
    (void)inOutputTime;
    (void)flagsIn;
    (void)flagsOut;
    (void)ctx;
    cocoa_vsync_filter_and_notify();
    return kCVReturnSuccess;
}

static void cocoa_vsync_rebuild_locked(NSScreen *scr, CGDirectDisplayID display_id,
                                       uint32_t hz, uint64_t period_ns)
{
    if (display_id == 0) {
        display_id = CGMainDisplayID();
    }
    bool same_display = (cocoa_vsync_display_id == display_id &&
                         cocoa_vsync_hz == hz &&
                         cocoa_vsync_period_ns == period_ns);
    cocoa_vsync_display_id = display_id;
    cocoa_vsync_hz = hz;
    cocoa_vsync_period_ns = period_ns;
    if (hz >= 24 && hz <= 240) {
        qatomic_set(&cocoa_vsync_target_hz_atomic, hz);
    }
    qatomic_set(&cocoa_display_id_atomic, (uint32_t)display_id);
    qatomic_set(&cocoa_vsync_period_ns_atomic, period_ns);
    if (period_ns > 0) {
        qatomic_set(&cocoa_display_period_ns_atomic, period_ns);
    }
    if (!same_display) {
        qemu_spin_lock(&cocoa_vsync_tick_spin);
        cocoa_vsync_last_tick_ns = 0;
        qemu_spin_unlock(&cocoa_vsync_tick_spin);
    }
    if (scr != cocoa_vsync_screen) {
        [cocoa_vsync_screen release];
        cocoa_vsync_screen = [scr retain];
    }
    if (!cocoa_vsync_wanted) {
        return;
    }

    if (@available(macOS 14.0, *)) {
        if (cocoa_vsync_screen != nil &&
            [cocoa_vsync_screen respondsToSelector:@selector(displayLinkWithTarget:selector:)]) {
            if (same_display && qatomic_read(&cocoa_vsync_started) &&
                cocoa_vsync_runloop != NULL) {
                return;
            }
            if (cocoa_vsync_ensure_thread_locked()) {
                NSScreen *capturedScr = [cocoa_vsync_screen retain];
                uint32_t targetHz = hz;
                QemuCocoaVsyncTarget *target = [cocoa_vsync_target retain];
                CFRunLoopRef rl = cocoa_vsync_runloop;
                dispatch_semaphore_t done = dispatch_semaphore_create(0);
                __block bool ok = false;

                CFRunLoopPerformBlock(rl, kCFRunLoopCommonModes, ^{
                    if (cocoa_vsync_cadl != nil) {
                        [cocoa_vsync_cadl invalidate];
                        [cocoa_vsync_cadl release];
                        cocoa_vsync_cadl = nil;
                    }
                    CADisplayLink *dl =
                        [capturedScr displayLinkWithTarget:target
                                                  selector:@selector(vsyncTick:)];
                    if (dl != nil) {
                        if (targetHz >= 24 && targetHz <= 240) {
                            float f = (float)targetHz;
                            dl.preferredFrameRateRange =
                                CAFrameRateRangeMake(f, f, f);
                            cocoa_vsync_cadl_cur_hz = targetHz;
                        }
                        bool start_active =
                            qatomic_read(&cocoa_vsync_armed_atomic) != 0 &&
                            qatomic_read(&cocoa_window_visible_atomic) != 0;
                        dl.paused = !start_active;
                        qatomic_set(&cocoa_vsync_idle_throttled,
                                    start_active ? 0u : 1u);
                        [dl addToRunLoop:[NSRunLoop currentRunLoop]
                                 forMode:NSRunLoopCommonModes];
                        cocoa_vsync_cadl = [dl retain];
                        ok = true;
                    }
                    [capturedScr release];
                    [target release];
                    dispatch_semaphore_signal(done);
                });
                CFRunLoopWakeUp(rl);
                dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
                dispatch_release(done);

                if (ok) {
                    if (cocoa_vsync_link != NULL) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                        CVDisplayLinkStop(cocoa_vsync_link);
                        CVDisplayLinkRelease(cocoa_vsync_link);
#pragma clang diagnostic pop
                        cocoa_vsync_link = NULL;
                    }
                    qatomic_set(&cocoa_vsync_started, true);
                    return;
                }
            }
        }
    }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    {
        bool want_run = qatomic_read(&cocoa_vsync_armed_atomic) != 0 &&
                        qatomic_read(&cocoa_window_visible_atomic) != 0;
        if (cocoa_vsync_link != NULL) {
            if (CVDisplayLinkGetCurrentCGDisplay(cocoa_vsync_link) == display_id) {
                if (want_run && !CVDisplayLinkIsRunning(cocoa_vsync_link)) {
                    if (CVDisplayLinkStart(cocoa_vsync_link) == kCVReturnSuccess) {
                        qatomic_set(&cocoa_vsync_started, true);
                    }
                } else if (!want_run && CVDisplayLinkIsRunning(cocoa_vsync_link)) {
                    CVDisplayLinkStop(cocoa_vsync_link);
                }
                qatomic_set(&cocoa_vsync_started, true);
                return;
            }
            CVDisplayLinkStop(cocoa_vsync_link);
            CVDisplayLinkRelease(cocoa_vsync_link);
            cocoa_vsync_link = NULL;
            qatomic_set(&cocoa_vsync_started, false);
        }

        CVDisplayLinkRef link = NULL;
        if (CVDisplayLinkCreateWithCGDisplay(display_id, &link) != kCVReturnSuccess ||
            link == NULL) {
            if (CVDisplayLinkCreateWithActiveCGDisplays(&link) != kCVReturnSuccess ||
                link == NULL) {
                return;
            }
        }
        CVDisplayLinkSetOutputCallback(link, cocoa_vsync_callback, NULL);
        cocoa_vsync_link = link;
        if (!want_run || CVDisplayLinkStart(link) == kCVReturnSuccess) {
            qatomic_set(&cocoa_vsync_started, true);
        }
    }
#pragma clang diagnostic pop
}

static void cocoa_vsync_apply_state_async(bool active)
{
    if (!qatomic_read(&cocoa_vsync_inited)) {
        return;
    }
    qemu_mutex_lock(&cocoa_vsync_lock);
    if (!qatomic_read(&cocoa_vsync_inited)) {
        qemu_mutex_unlock(&cocoa_vsync_lock);
        return;
    }
    if (cocoa_vsync_runloop != NULL) {
        CFRunLoopRef rl = cocoa_vsync_runloop;
        CFRunLoopPerformBlock(rl, kCFRunLoopCommonModes, ^{
            if (@available(macOS 14.0, *)) {
                if (cocoa_vsync_cadl != nil) {
                    bool want =
                        qatomic_read(&cocoa_vsync_armed_atomic) != 0 &&
                        qatomic_read(&cocoa_window_visible_atomic) != 0;
                    if (want) {
                        uint32_t thz = qatomic_read(&cocoa_vsync_target_hz_atomic);
                        if (thz < 24 || thz > 240) {
                            thz = 60;
                        }
                        if (cocoa_vsync_cadl_cur_hz != thz) {
                            float f = (float)thz;
                            cocoa_vsync_cadl.preferredFrameRateRange =
                                CAFrameRateRangeMake(f, f, f);
                            cocoa_vsync_cadl_cur_hz = thz;
                        }
                        if (cocoa_vsync_cadl.paused) {
                            cocoa_vsync_cadl.paused = NO;
                        }
                        qatomic_set(&cocoa_vsync_idle_throttled, 0u);
                    } else {
                        if (!cocoa_vsync_cadl.paused) {
                            cocoa_vsync_cadl.paused = YES;
                        }
                        qatomic_set(&cocoa_vsync_idle_throttled, 1u);
                    }
                }
            }
        });
        CFRunLoopWakeUp(rl);
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (cocoa_vsync_link != NULL) {
        bool want = active && qatomic_read(&cocoa_vsync_armed_atomic) != 0 &&
                    qatomic_read(&cocoa_window_visible_atomic) != 0;
        if (want) {
            if (!CVDisplayLinkIsRunning(cocoa_vsync_link)) {
                CVDisplayLinkStart(cocoa_vsync_link);
            }
            qatomic_set(&cocoa_vsync_idle_throttled, 0u);
        } else {
            if (CVDisplayLinkIsRunning(cocoa_vsync_link)) {
                CVDisplayLinkStop(cocoa_vsync_link);
            }
            qatomic_set(&cocoa_vsync_idle_throttled, 1u);
        }
    }
#pragma clang diagnostic pop
    qemu_mutex_unlock(&cocoa_vsync_lock);
}

static void cocoa_vsync_arm(bool armed)
{
    qatomic_set(&cocoa_vsync_armed_atomic, armed ? 1u : 0u);
    cocoa_update_task_foreground_policy(cocoa_want_app_nap_assertion());
    cocoa_sync_app_nap_activity_async();
    if (!qatomic_read(&cocoa_vsync_inited)) {
        return;
    }
    if (!armed) {
        if (qatomic_read(&cocoa_vsync_started)) {
            cocoa_vsync_apply_state_async(false);
        }
        return;
    }
    if (qatomic_read(&cocoa_vsync_started)) {
        cocoa_vsync_apply_state_async(true);
        return;
    }
    qemu_mutex_lock(&cocoa_vsync_lock);
    cocoa_vsync_wanted = true;
    cocoa_vsync_rebuild_locked(cocoa_vsync_screen, cocoa_vsync_display_id,
                               cocoa_vsync_hz, cocoa_vsync_period_ns);
    qemu_mutex_unlock(&cocoa_vsync_lock);
}

static uint32_t cocoa_last_physical_hz;

static void cocoa_vsync_update_display(NSScreen *scr)
{
    if (!qatomic_read(&cocoa_vsync_inited)) {
        return;
    }
    if (!scr) {
        scr = [NSScreen mainScreen];
    }
    CGDirectDisplayID display_id = cocoa_screen_display_id(scr);
    uint32_t hz = 0;
    uint64_t period_ns = cocoa_query_screen_refresh_period_ns(scr, &hz);
    if (hz >= 24) {
        qemu_host_vsync_set_source_hz(hz);
    }
    qemu_mutex_lock(&cocoa_vsync_lock);
    cocoa_vsync_rebuild_locked(scr, display_id, hz, period_ns);
    qemu_mutex_unlock(&cocoa_vsync_lock);
}

static void cocoa_vsync_init(NSScreen *init_scr)
{
    if (!init_scr) {
        init_scr = [NSScreen mainScreen];
    }
    uint32_t hz = 0;
    uint64_t period_ns = cocoa_query_screen_refresh_period_ns(init_scr, &hz);
    qemu_mutex_init(&cocoa_vsync_lock);
    qemu_spin_init(&cocoa_vsync_tick_spin);
    cocoa_vsync_screen = [init_scr retain];
    cocoa_vsync_display_id = cocoa_screen_display_id(init_scr);
    cocoa_vsync_hz = hz;
    cocoa_vsync_period_ns = period_ns;
    if (hz >= 24 && hz <= 240) {
        qatomic_set(&cocoa_vsync_target_hz_atomic, hz);
    }
    qatomic_set(&cocoa_display_id_atomic, (uint32_t)cocoa_vsync_display_id);
    qatomic_set(&cocoa_vsync_period_ns_atomic, period_ns);
    if (period_ns > 0) {
        qatomic_set(&cocoa_display_period_ns_atomic, period_ns);
    }
    cocoa_vsync_last_tick_ns = 0;
    cocoa_vsync_wanted = false;
    cocoa_vsync_link = NULL;
    qatomic_set(&cocoa_vsync_started, false);
    qatomic_set(&cocoa_vsync_inited, true);
    if (hz >= 24) {
        qatomic_set(&cocoa_last_physical_hz, hz);
        qemu_host_vsync_set_source_hz(hz);
    }
    qemu_host_vsync_register_source(cocoa_vsync_arm);
}

static void cocoa_vsync_shutdown(void)
{
    if (!qatomic_read(&cocoa_vsync_inited)) {
        return;
    }
    qemu_host_vsync_register_source(NULL);
    qatomic_set(&cocoa_vsync_inited, false);
    qemu_mutex_lock(&cocoa_vsync_lock);
    cocoa_vsync_wanted = false;
    if (cocoa_vsync_runloop != NULL) {
        CFRunLoopRef rl = cocoa_vsync_runloop;
        qatomic_set(&cocoa_vsync_stop, true);
        CFRunLoopStop(rl);
        CFRunLoopWakeUp(rl);
        dispatch_semaphore_wait(cocoa_vsync_exit_sem, DISPATCH_TIME_FOREVER);
        CFRelease(rl);
        cocoa_vsync_runloop = NULL;
    }
    if (cocoa_vsync_thread != nil) {
        [cocoa_vsync_thread release];
        cocoa_vsync_thread = nil;
    }
    if (cocoa_vsync_target != nil) {
        [cocoa_vsync_target release];
        cocoa_vsync_target = nil;
    }
    if (cocoa_vsync_ready_sem) {
        dispatch_release(cocoa_vsync_ready_sem);
        cocoa_vsync_ready_sem = NULL;
    }
    if (cocoa_vsync_exit_sem) {
        dispatch_release(cocoa_vsync_exit_sem);
        cocoa_vsync_exit_sem = NULL;
    }
    if (cocoa_vsync_screen != nil) {
        [cocoa_vsync_screen release];
        cocoa_vsync_screen = nil;
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (cocoa_vsync_link != NULL) {
        CVDisplayLinkStop(cocoa_vsync_link);
        CVDisplayLinkRelease(cocoa_vsync_link);
        cocoa_vsync_link = NULL;
    }
#pragma clang diagnostic pop
    qatomic_set(&cocoa_vsync_started, false);
    qemu_mutex_unlock(&cocoa_vsync_lock);
    qemu_mutex_destroy(&cocoa_vsync_lock);
}

static uint64_t cocoa_cursor_hash(const QEMUCursor *c, uint32_t sx_q, uint32_t sy_q)
{
    uint64_t h = 14695981039346656037ULL;
    uint32_t hdr[6] = {
        (uint32_t)c->width, (uint32_t)c->height,
        (uint32_t)c->hot_x, (uint32_t)c->hot_y,
        sx_q, sy_q
    };
    const uint8_t *p = (const uint8_t *)hdr;
    for (size_t i = 0; i < sizeof(hdr); i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    const uint8_t *px = (const uint8_t *)c->data;
    size_t nbytes = (size_t)c->width * (size_t)c->height * 4u;
    for (size_t i = 0; i < nbytes; i++) {
        h ^= px[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static NSCursor *cocoa_transparent_cursor(void)
{
    static NSCursor *hidden_cursor;
    if (!hidden_cursor) {
        NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
            initWithBitmapDataPlanes:NULL
                          pixelsWide:1
                          pixelsHigh:1
                       bitsPerSample:8
                     samplesPerPixel:4
                            hasAlpha:YES
                            isPlanar:NO
                      colorSpaceName:NSCalibratedRGBColorSpace
                        bitmapFormat:0
                         bytesPerRow:4
                        bitsPerPixel:32];
        if (rep) {
            memset([rep bitmapData], 0, 4);
            NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(1, 1)];
            [img addRepresentation:rep];
            hidden_cursor = [[NSCursor alloc] initWithImage:img
                                                    hotSpot:NSZeroPoint];
            [img release];
            [rep release];
        }
    }
    return hidden_cursor ?: [NSCursor arrowCursor];
}

static void cocoa_update_dcl_refresh_bql(DisplayChangeListener *dcl_arg,
                                         uint64_t now_ns)
{
    if (!dcl_arg || !dcl_arg->con) {
        return;
    }
    bool visible = qatomic_read(&cocoa_window_visible_atomic) != 0;
    bool focused = qemu_host_focus_is_active();
    bool zc_active = qemu_metal_zc_is_active();
    uint64_t active_ns = qatomic_read(&cocoa_display_period_ns_atomic);
    if (active_ns == 0) {
        active_ns = 16666667ULL;
    }
    uint64_t last_input = qatomic_read(&cocoa_last_input_ns);
    bool input_recent = visible && last_input > 0 && now_ns >= last_input &&
                        (now_ns - last_input) < 350000000ULL;
    uint64_t target_ns;
    uint32_t idle_state;

    if (zc_active) {
        if (input_recent) {
            target_ns = active_ns;
            idle_state = 0u;
        } else if (visible && focused) {
            target_ns = 1000000000ULL;
            idle_state = 1u;
        } else {
            target_ns = 3000000000ULL;
            idle_state = 1u;
        }
    } else {
        uint64_t last_2d = qatomic_read(&cocoa_last_2d_update_ns);
        bool upd_recent = visible && last_2d > 0 && now_ns >= last_2d &&
                          (now_ns - last_2d) < 1200000000ULL;
        if (visible && (input_recent || upd_recent)) {
            target_ns = active_ns;
            idle_state = 0u;
        } else {
            target_ns = 100000000ULL;
            idle_state = 1u;
        }
    }

    qatomic_set(&cocoa_dcl_idle_throttled, idle_state);
    if (cocoa_dcl_cur_refresh_ns != target_ns ||
        dcl_arg->update_interval_ns != target_ns) {
        cocoa_dcl_cur_refresh_ns = target_ns;
        qemu_console_listener_set_refresh_ns(dcl_arg, target_ns);
    }
}

static void cocoa_schedule_dcl_policy_update(void)
{
    if (cocoa_mouse_bh_ready && cocoa_activity_bh != NULL) {
        qemu_bh_schedule(cocoa_activity_bh);
    }
}

static void cocoa_activity_bh_cb(void *opaque)
{
    (void)opaque;
    if (dcl.con) {
        if (!qatomic_read(&cocoa_metal_active) &&
            !qemu_metal_zc_is_active() &&
            qatomic_read(&cocoa_window_visible_atomic) != 0 &&
            qatomic_xchg(&cocoa_fb_occluded_dirty, 0u) != 0) {
            DisplaySurface *surface = qemu_console_surface(dcl.con);
            if (surface && surface->image) {
                cocoa_fb_copy_full_from_pixman(surface->image);
                cocoa_request_view_redraw_async();
            }
        }
        cocoa_update_dcl_refresh_bql(&dcl, cocoa_now_ns());
    }
}

static void cocoa_note_input_activity(void)
{
    uint64_t now = cocoa_now_ns();
    qatomic_set(&cocoa_last_input_ns, now);
    qemu_host_vsync_note_input();
    if (qatomic_read(&cocoa_window_visible_atomic) != 0) {
        cocoa_sync_app_nap_activity_async();
        if (qatomic_cmpxchg(&cocoa_dcl_idle_throttled, 1u, 0u) == 1u) {
            cocoa_schedule_dcl_policy_update();
        }
    }
}

static void cocoa_note_2d_update(void)
{
    /* Never wake dcl or schedule cocoa_activity_bh when occluded: doing so
     * inside cocoa_refresh -> cocoa_update causes an infinite 0-us BH spin. */
    if (qatomic_read(&cocoa_window_visible_atomic) == 0) {
        return;
    }
    qatomic_set(&cocoa_last_2d_update_ns, cocoa_now_ns());
    if (!cocoa_in_refresh &&
        qatomic_cmpxchg(&cocoa_dcl_idle_throttled, 1u, 0u) == 1u) {
        cocoa_schedule_dcl_policy_update();
    }
}

static void cocoa_mouse_clear_pending(void)
{
    if (!cocoa_mouse_bh_ready) {
        return;
    }
    qemu_mutex_lock(&cocoa_mouse_lock);
    cocoa_pending_mouse.has_abs = false;
    cocoa_pending_mouse.has_rel = false;
    cocoa_pending_mouse.rel_dx = 0;
    cocoa_pending_mouse.rel_dy = 0;
    qemu_mutex_unlock(&cocoa_mouse_lock);
}

static void cocoa_mouse_bh_cb(void *opaque)
{
    CocoaPendingMouse pm;

    (void)opaque;
    qemu_mutex_lock(&cocoa_mouse_lock);
    pm = cocoa_pending_mouse;
    cocoa_pending_mouse.has_abs = false;
    cocoa_pending_mouse.has_rel = false;
    cocoa_pending_mouse.rel_dx = 0;
    cocoa_pending_mouse.rel_dy = 0;
    qemu_mutex_unlock(&cocoa_mouse_lock);

    if (!dcl.con || (!pm.has_abs && !pm.has_rel)) {
        return;
    }
    if (pm.has_abs) {
        qemu_input_queue_abs(dcl.con, INPUT_AXIS_X, pm.abs_x, 0, pm.abs_max_x);
        qemu_input_queue_abs(dcl.con, INPUT_AXIS_Y, pm.abs_y, 0, pm.abs_max_y);
    }
    if (pm.has_rel) {
        qemu_input_queue_rel(dcl.con, INPUT_AXIS_X, pm.rel_dx);
        qemu_input_queue_rel(dcl.con, INPUT_AXIS_Y, pm.rel_dy);
    }
    qemu_input_event_sync();
}

static int cocoa_scale_filter_mode(void)
{
    static int forced = -1; /* -1 unread, 0 auto, 1 nearest, 2 linear */
    if (forced < 0) {
        const char *f = getenv("VMVGA_SCALE_FILTER");
        forced = (f && !strcmp(f, "nearest")) ? 1 :
                 (f && !strcmp(f, "linear")) ? 2 : 0;
    }
    return forced;
}

static void cocoa_normalize_dynamic_res(uint32_t *w_io, uint32_t *h_io)
{
    uint32_t w = CLAMP(*w_io, 640u, 7680u);
    uint32_t h = CLAMP(*h_io, 480u, 4320u);
    const char *cap = getenv("VMVGA_DYNAMIC_RES_MAX");

    if (cap && cap[0]) {
        uint32_t max_w = 0, max_h = 0;
        if (sscanf(cap, "%ux%u", &max_w, &max_h) == 2 &&
            max_w >= 640 && max_h >= 480 && (w > max_w || h > max_h)) {
            double k = MIN((double)max_w / w, (double)max_h / h);
            w = (uint32_t)(w * k);
            h = (uint32_t)(h * k);
        }
    }
    *w_io = MAX(w, 640u) & ~7u;
    *h_io = MAX(h, 480u);
}

static void cocoa_clipboard_poll_main(void);
static void cocoa_iosurf_schedule_present(void);

// Utility functions to run specified code block with the BQL held
typedef void (^CodeBlock)(void);
typedef bool (^BoolCodeBlock)(void);

static void with_bql(CodeBlock block)
{
    bool locked = bql_locked();
    if (!locked) {
        bql_lock();
    }
    block();
    if (!locked) {
        bql_unlock();
    }
}

static bool bool_with_bql(BoolCodeBlock block)
{
    bool locked = bql_locked();
    bool val;

    if (!locked) {
        bql_lock();
    }
    val = block();
    if (!locked) {
        bql_unlock();
    }
    return val;
}

static void cocoa_apply_screen_refresh_on_main(NSScreen *scr)
{
    uint32_t screenHz = 0;
    uint32_t oldHz = vmport_runtime_get_host_refresh_hz();
    uint32_t oldSourceHz = qemu_host_vsync_get_source_hz();
    uint64_t periodNs;

    if (!scr) {
        scr = [NSScreen mainScreen];
    }
    periodNs = cocoa_query_screen_refresh_period_ns(scr, &screenHz);
    if (screenHz >= 24) {
        qatomic_set(&cocoa_last_physical_hz, screenHz);
        vmport_runtime_set_host_refresh_hz(screenHz);
        qemu_host_vsync_set_source_hz(screenHz);
    }
    if (periodNs > 0) {
        qatomic_set(&cocoa_display_period_ns_atomic, periodNs);
        with_bql(^{
            if (dcl.con) {
                cocoa_update_dcl_refresh_bql(&dcl, cocoa_now_ns());
            }
        });
    }
    cocoa_vsync_update_display(scr);
    if (screenHz >= 24 && oldHz >= 24 &&
        (screenHz != oldHz || screenHz != oldSourceHz)) {
        with_bql(^{
            qemu_host_vsync_notify_refresh_change(screenHz, oldHz, false);
        });
    }
}

static int cocoa_keycode_to_linux(int keycode)
{
    if (qemu_input_map_osx_to_linux_len <= keycode) {
        error_report("(cocoa) warning unknown keycode 0x%x", keycode);
        return 0;
    }
    return qemu_input_map_osx_to_linux[keycode];
}

/* Displays an alert dialog box with the specified message */
static void QEMU_Alert(NSString *message)
{
    NSAlert *alert;
    alert = [NSAlert new];
    [alert setMessageText: message];
    [alert runModal];
}

/* Handles any errors that happen with a device transaction */
static void handleAnyDeviceErrors(Error * err)
{
    if (err) {
        QEMU_Alert([NSString stringWithCString: error_get_pretty(err)
                                      encoding: NSASCIIStringEncoding]);
        error_free(err);
    }
}

/*
 ------------------------------------------------------
    QemuCocoaView
 ------------------------------------------------------
*/
@interface QemuCocoaView : NSView <NSDraggingDestination>
{
    QEMUScreen screen;
    /* The state surrounding mouse grabbing is potentially confusing.
     * isAbsoluteEnabled tracks qemu_input_is_absolute() [ie "is the emulated
     *   pointing device an absolute-position one?"], but is only updated on
     *   next refresh.
     * isMouseGrabbed tracks whether GUI events are directed to the guest;
     *   it controls whether special keys like Cmd get sent to the guest,
     *   and whether we capture the mouse when in non-absolute mode.
     */
    BOOL isMouseGrabbed;
    BOOL isAbsoluteEnabled;
    CFMachPortRef eventsTap;
    CGColorSpaceRef colorspace;
    CALayer *cursorLayer;
    CALayer *iosurfLayer;
    void *iosurfPinCur;
    void *iosurfPinPrev;
    uint32_t iosurfCurW;
    uint32_t iosurfCurH;
    CGRect iosurfLayerFrame;
    CGFloat iosurfLayerScale;
    BOOL iosurfLayerNearest;
    CAMetalLayer *metalLayer;
    id<MTLDevice> metalDevice;
    id<MTLCommandQueue> metalQueue;
    id<MTLRenderPipelineState> metalPipeline;
    id<MTLSamplerState> metalSamplerNearest;
    id<MTLSamplerState> metalSamplerLinear;
    uint64_t iosurfPresentedSeq;
    BOOL iosurfActive;
    BOOL metalLayerConfigured;
    CGRect metalLayerFrame;
    CGFloat metalLayerScale;
    BOOL metalLayerFramebufferOnly;
    CGSize metalLayerDrawableSize;
    BOOL metalLayerDisplaySync;
    BOOL metalGeoValid;
    CGRect metalGeoBounds;
    NSSize metalGeoFrameSize;
    CGFloat metalGeoScale;
    BOOL metalGeoInLiveResize;
    NSTimer *resizeDebounceTimer;
    uint32_t pendingResizeW;
    uint32_t pendingResizeH;
    uint32_t lastSentResizeW;
    uint32_t lastSentResizeH;
    NSSize programmaticResizeSize;
    int64_t programmaticResizeUntilMs;
    BOOL inProgrammaticResize;
    BOOL userResized;
    BOOL userResizedBeforeFullScreen;
    QEMUCursor *cursor;
    NSCursor *guestNSCursor;
    BOOL guestCursorTransparent;
    uint64_t guestCursorHash;
    CGFloat guestCursorScaleX;
    CGFloat guestCursorScaleY;
    BOOL hostCursorHidden;
    NSUInteger lastSyncedModifiers;
    int mouseX;
    int mouseY;
    bool mouseOn;
}
- (void) switchSurfaceWidth:(int)w height:(int)h;
- (void) presentMetal:(id<MTLTexture>)texture done:(void (*)(void *))done
               opaque:(void *)opaque;
- (void) presentIosurfaceForce:(BOOL)force;
- (void) presentIosurfaceOnPresenterForce:(BOOL)force;
- (void) presentIosurfaceLayerOnMainForce:(BOOL)force wakeSrc:(int)wakeSrc wakeNs:(uint64_t)wakeNs;
- (void) clearIosurfLayerOnMain;
- (void) syncMetalGeometrySnapshotOnMain;
- (void) syncMetalVisibilityOnMain;
- (BOOL) isIosurfaceActive;
- (void) syncMetalLayerFrameForLiveResize;
- (void) scheduleDynamicResize;
- (void) scheduleDynamicResizeWithDelay:(NSTimeInterval)delay;
- (void) resizeWindow;
- (void) resetWindowSize;
- (BOOL) hasUserResized;
- (void) captureUserResizedBeforeFullScreen;
- (void) restoreUserResizedAfterFullScreen;
- (void) grabMouse;
- (void) ungrabMouse;
- (BOOL) usesNativeHostCursor;
- (BOOL) isPointerInsideView;
- (void) applyNativeCursorState;
- (void) setFullGrab:(id)sender;
- (void) handleMonitorInput:(NSEvent *)event;
- (bool) handleEvent:(NSEvent *)event;
- (bool) handleEventLocked:(NSEvent *)event;
- (void) notifyMouseModeChange;
- (BOOL) isMouseGrabbed;
- (QEMUScreen) gscreen;
- (void) raiseAllKeys;
@end

QemuCocoaView *cocoaView;

static CGEventRef handleTapEvent(CGEventTapProxy proxy, CGEventType type, CGEventRef cgEvent, void *userInfo)
{
    QemuCocoaView *view = userInfo;
    NSEvent *event = [NSEvent eventWithCGEvent:cgEvent];
    if ([view isMouseGrabbed] && [view handleEvent:event]) {
        COCOA_DEBUG("Global events tap: qemu handled the event, capturing!\n");
        return NULL;
    }
    COCOA_DEBUG("Global events tap: qemu did not handle the event, letting it through...\n");

    return cgEvent;
}

@implementation QemuCocoaView
- (id)initWithFrame:(NSRect)frameRect
{
    COCOA_DEBUG("QemuCocoaView: initWithFrame\n");

    self = [super initWithFrame:frameRect];
    if (self) {

        NSTrackingAreaOptions options = NSTrackingActiveInKeyWindow |
                                        NSTrackingMouseEnteredAndExited |
                                        NSTrackingMouseMoved |
                                        NSTrackingCursorUpdate |
                                        NSTrackingInVisibleRect;

        NSTrackingArea *trackingArea =
            [[NSTrackingArea alloc] initWithRect:CGRectZero
                                         options:options
                                           owner:self
                                        userInfo:nil];

        [self addTrackingArea:trackingArea];
        [trackingArea release];
        screen.width = frameRect.size.width;
        screen.height = frameRect.size.height;
        colorspace = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
#if MAC_OS_X_VERSION_MAX_ALLOWED >= MAC_OS_VERSION_14_0
        [self setClipsToBounds:YES];
#endif
        [self setWantsLayer:YES];
        [self setLayerContentsRedrawPolicy:NSViewLayerContentsRedrawOnSetNeedsDisplay];
        [self setLayerContentsPlacement:NSViewLayerContentsPlacementScaleAxesIndependently];
        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
        cocoa_metal_ensure_locks();
        cursorLayer = [[CALayer alloc] init];
        [cursorLayer setAnchorPoint:CGPointMake(0, 1)];
        [cursorLayer setAutoresizingMask:kCALayerMaxXMargin |
                                         kCALayerMinYMargin];
        [[self layer] addSublayer:cursorLayer];

        iosurfLayer = [[CALayer alloc] init];
        iosurfLayer.opaque = YES;
        iosurfLayer.contentsGravity = kCAGravityResize;
        iosurfLayer.minificationFilter = kCAFilterLinear;
        iosurfLayer.magnificationFilter = kCAFilterLinear;
        iosurfLayer.autoresizingMask = kCALayerWidthSizable | kCALayerHeightSizable;
        iosurfLayer.hidden = YES;
        iosurfLayerFrame = CGRectZero;
        iosurfLayerScale = 0.0;
        iosurfLayerNearest = NO;
        [[self layer] insertSublayer:iosurfLayer below:cursorLayer];

        BOOL initDsync = cocoa_metal_want_display_sync(NO);
        metalLayer = [[CAMetalLayer alloc] init];
        metalLayer.pixelFormat = MTLPixelFormatBGRA8Unorm;
        metalLayer.framebufferOnly = YES;
        metalLayer.maximumDrawableCount = 3;
        metalLayer.presentsWithTransaction = NO;
        metalLayer.displaySyncEnabled = initDsync;
        metalLayer.autoresizingMask = kCALayerWidthSizable | kCALayerHeightSizable;
        metalLayer.hidden = YES;
        metalLayerDisplaySync = initDsync;
        [[self layer] insertSublayer:metalLayer below:iosurfLayer];
        metalLayerConfigured = NO;
        [self syncMetalGeometrySnapshotOnMain];
        lastSyncedModifiers = ~(NSUInteger)0;

    }
    return self;
}

- (void) dealloc
{
    COCOA_DEBUG("QemuCocoaView: dealloc\n");

    if (resizeDebounceTimer) {
        [resizeDebounceTimer invalidate];
        [resizeDebounceTimer release];
        resizeDebounceTimer = nil;
    }

    if (eventsTap) {
        CFRelease(eventsTap);
    }

    if (hostCursorHidden) {
        [NSCursor unhide];
        hostCursorHidden = NO;
    }
    [guestNSCursor release];
    CGColorSpaceRelease(colorspace);
    [cursorLayer setContents:nil];
    [cursorLayer release];
    if (iosurfLayer) {
        [iosurfLayer setContents:nil];
        [iosurfLayer release];
        iosurfLayer = nil;
    }
    [self clearIosurfLayerOnMain];
    cocoa_metal_ensure_locks();
    qemu_mutex_lock(&cocoa_metal_lock);
    [metalSamplerLinear release];
    metalSamplerLinear = nil;
    [metalSamplerNearest release];
    metalSamplerNearest = nil;
    [metalPipeline release];
    metalPipeline = nil;
    [metalQueue release];
    metalQueue = nil;
    [metalDevice release];
    metalDevice = nil;
    [metalLayer release];
    metalLayer = nil;
    iosurfActive = NO;
    qatomic_set(&cocoa_iosurf_active_flag, 0);
    qatomic_set(&cocoa_metal_layer_visible, 0);
    qemu_mutex_unlock(&cocoa_metal_lock);
    cursor_unref(cursor);
    [super dealloc];
}

- (BOOL) isOpaque
{
    return YES;
}

- (void) viewDidMoveToWindow
{
    [self resizeWindow];
}

- (void) selectConsoleLocked:(unsigned int)index
{
    QemuConsole *con = qemu_console_lookup_by_index(index);
    if (!con) {
        return;
    }

    qemu_console_unregister_listener(&dcl);
    qkbd_state_switch_console(kbd, con);
    qemu_console_register_listener(con, &dcl, &dcl_ops);
    [self notifyMouseModeChange];
    [self updateUIInfo];
}

- (void) hideCursor
{
    if (!cursor_hide || hostCursorHidden) {
        return;
    }
    [NSCursor hide];
    hostCursorHidden = YES;
}

- (void) unhideCursor
{
    if (!hostCursorHidden) {
        return;
    }
    [NSCursor unhide];
    hostCursorHidden = NO;
}

- (BOOL) usesNativeHostCursor
{
    return cocoa_native_cursor_enabled() && isAbsoluteEnabled;
}

- (void) getCursorScaleX:(CGFloat *)sxOut scaleY:(CGFloat *)syOut
{
    NSSize framePts = [self frame].size;
    CGFloat sx = (framePts.width > 0 && screen.width > 0)
                 ? ((CGFloat)screen.width / framePts.width) : 1.0;
    CGFloat sy = (framePts.height > 0 && screen.height > 0)
                 ? ((CGFloat)screen.height / framePts.height) : 1.0;
    *sxOut = CLAMP(sx, 0.5, 4.0);
    *syOut = CLAMP(sy, 0.5, 4.0);
}

- (BOOL) isPointerInsideView
{
    NSWindow *win = [self window];
    if (!win) {
        return NO;
    }
    NSPoint winPt = [win mouseLocationOutsideOfEventStream];
    NSPoint viewPt = [self convertPoint:winPt fromView:nil];
    return NSPointInRect(viewPt, [self bounds]);
}

- (NSCursor *) activeNativeCursor
{
    if (![self usesNativeHostCursor]) {
        return [NSCursor arrowCursor];
    }
    if (!mouseOn || guestCursorTransparent) {
        return cocoa_transparent_cursor();
    }
    if (guestNSCursor != nil) {
        return guestNSCursor;
    }
    return [NSCursor arrowCursor];
}

- (void) resetCursorRects
{
    [super resetCursorRects];
    if ([self usesNativeHostCursor]) {
        [self addCursorRect:[self bounds] cursor:[self activeNativeCursor]];
    }
}

- (void) cursorUpdate:(NSEvent *)event
{
    if ([self usesNativeHostCursor]) {
        [[self activeNativeCursor] set];
    } else {
        [super cursorUpdate:event];
    }
}

- (void) applyNativeCursorState
{
    BOOL native = [self usesNativeHostCursor];

    if (native) {
        if (![cursorLayer isHidden] || [cursorLayer contents] != nil) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            [cursorLayer setContents:nil];
            [cursorLayer setHidden:YES];
            [CATransaction commit];
        }
        [self unhideCursor];
    } else {
        BOOL wantHidden = !mouseOn;
        if ([cursorLayer isHidden] != wantHidden) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            [cursorLayer setHidden:wantHidden];
            [CATransaction commit];
        }
    }

    NSWindow *win = [self window];
    if (win) {
        [win invalidateCursorRectsForView:self];
    }

    if (native && !cocoa_no_activate_enabled() && [NSApp isActive] &&
        win && [win isKeyWindow] && [self isPointerInsideView]) {
        [[self activeNativeCursor] set];
    }
}

- (void) rebuildNativeCursorIfNeeded:(BOOL)force
{
    if (!cursor || cursor->width <= 0 || cursor->height <= 0) {
        [guestNSCursor release];
        guestNSCursor = nil;
        guestCursorTransparent = NO;
        guestCursorHash = 0;
        [self applyNativeCursorState];
        return;
    }

    CGFloat scaleX = 1.0, scaleY = 1.0;
    [self getCursorScaleX:&scaleX scaleY:&scaleY];
    uint32_t sx_q = (uint32_t)llround(scaleX * 100.0);
    uint32_t sy_q = (uint32_t)llround(scaleY * 100.0);
    uint64_t h = cocoa_cursor_hash(cursor, sx_q, sy_q);

    if (!force && h == guestCursorHash &&
        (guestNSCursor != nil || guestCursorTransparent)) {
        return;
    }

    int w = cursor->width;
    int h_px = cursor->height;
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:w
                      pixelsHigh:h_px
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                    bitmapFormat:0
                     bytesPerRow:w * 4
                    bitsPerPixel:32];
    if (!rep) {
        return;
    }

    uint8_t *dst = [rep bitmapData];
    size_t count = (size_t)w * (size_t)h_px;
    uint32_t nonZeroAlpha = 0;
    for (size_t i = 0; i < count; i++) {
        uint32_t px = cursor->data[i];
        uint8_t a = (uint8_t)((px >> 24) & 0xffu);
        uint8_t r = (uint8_t)((px >> 16) & 0xffu);
        uint8_t g = (uint8_t)((px >> 8) & 0xffu);
        uint8_t b = (uint8_t)(px & 0xffu);
        if (a != 0) {
            nonZeroAlpha++;
        }
        /* Premultiply straight ARGB -> RGBA for AppKit NSBitmapImageRep. */
        dst[i * 4 + 0] = (uint8_t)(((unsigned)r * a + 127u) / 255u);
        dst[i * 4 + 1] = (uint8_t)(((unsigned)g * a + 127u) / 255u);
        dst[i * 4 + 2] = (uint8_t)(((unsigned)b * a + 127u) / 255u);
        dst[i * 4 + 3] = a;
    }

    guestCursorHash = h;
    guestCursorScaleX = scaleX;
    guestCursorScaleY = scaleY;

    if (nonZeroAlpha == 0) {
        [guestNSCursor release];
        guestNSCursor = nil;
        guestCursorTransparent = YES;
        [rep release];
        if (cocoa_cursor_debug_enabled()) {
            fprintf(stderr, "cocoa-cursor: define %dx%d transparent native=%d on=%d\n",
                    w, h_px, [self usesNativeHostCursor] ? 1 : 0, mouseOn ? 1 : 0);
        }
        [self applyNativeCursorState];
        return;
    }

    CGFloat ptW = fmax(1.0, (CGFloat)w / scaleX);
    CGFloat ptH = fmax(1.0, (CGFloat)h_px / scaleY);
    CGFloat hotX = CLAMP((CGFloat)cursor->hot_x / scaleX, 0.0, ptW);
    CGFloat hotY = CLAMP((CGFloat)cursor->hot_y / scaleY, 0.0, ptH);

    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(ptW, ptH)];
    [img addRepresentation:rep];
    NSCursor *nc = [[NSCursor alloc] initWithImage:img
                                           hotSpot:NSMakePoint(hotX, hotY)];
    [img release];
    [rep release];

    [guestNSCursor release];
    guestNSCursor = nc;
    guestCursorTransparent = NO;

    if (cocoa_cursor_debug_enabled()) {
        fprintf(stderr,
                "cocoa-cursor: define %dx%d hot=(%d,%d) scale=%.2fx%.2f "
                "pt=%.1fx%.1f opaque=%u native=%d on=%d\n",
                w, h_px, cursor->hot_x, cursor->hot_y,
                (double)scaleX, (double)scaleY,
                (double)ptW, (double)ptH, nonZeroAlpha,
                [self usesNativeHostCursor] ? 1 : 0, mouseOn ? 1 : 0);
    }

    [self applyNativeCursorState];
}

- (void)setMouseX:(int)x y:(int)y on:(bool)on
{
    bool visChanged = (mouseOn != on);

    mouseX = x;
    mouseY = y;
    mouseOn = on;

    if ([self usesNativeHostCursor]) {
        /*
         * Native 120 Hz macOS hardware NSCursor handles pointer position with
         * 0 ms visual lag. Keep cursorLayer hidden and only refresh cursor
         * rects when the guest toggles visibility (e.g. text input / video).
         */
        if (![cursorLayer isHidden] || visChanged) {
            [self applyNativeCursorState];
        }
        return;
    }

    CGPoint position;
    position.x = mouseX;
    position.y = screen.height - mouseY;

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [cursorLayer setPosition:position];
    [cursorLayer setHidden:!mouseOn];
    [CATransaction commit];
}

- (void) updateFallbackCursorLayer
{
    if (!cursor) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        [cursorLayer setContents:nil];
        [cursorLayer setHidden:YES];
        [CATransaction commit];
        return;
    }

    CGRect bounds = CGRectZero;
    bounds.size.width = cursor->width;
    bounds.size.height = cursor->height;

    CFDataRef cursorData = CFDataCreate(
        kCFAllocatorDefault,
        (const UInt8 *)cursor->data,
        (CFIndex)cursor->width * (CFIndex)cursor->height * 4
    );
    if (!cursorData) {
        return;
    }
    CGDataProviderRef provider = CGDataProviderCreateWithCFData(cursorData);
    CFRelease(cursorData);
    if (!provider) {
        return;
    }

    CGImageRef image = CGImageCreate(
        cursor->width, //width
        cursor->height, //height
        8, //bitsPerComponent
        32, //bitsPerPixel
        cursor->width * 4, //bytesPerRow
        colorspace, //colorspace
        kCGBitmapByteOrder32Little | kCGImageAlphaFirst, //bitmapInfo
        provider, //provider
        NULL, //decode
        0, //interpolate
        kCGRenderingIntentDefault //intent
    );

    CGDataProviderRelease(provider);
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [cursorLayer setBounds:bounds];
    [cursorLayer setContents:(id)image];
    [cursorLayer setHidden:!mouseOn];
    [CATransaction commit];
    CGImageRelease(image);
}

- (void)setCursor:(QEMUCursor *)given_cursor
{
    cursor_unref(cursor);
    cursor = given_cursor;

    if (!cursor) {
        if (![self usesNativeHostCursor]) {
            [self updateFallbackCursorLayer];
        }
        [self rebuildNativeCursorIfNeeded:YES];
        return;
    }

    cursor_ref(cursor);

    if (![self usesNativeHostCursor]) {
        [self updateFallbackCursorLayer];
    } else if (![cursorLayer isHidden] || [cursorLayer contents] != nil) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        [cursorLayer setContents:nil];
        [cursorLayer setHidden:YES];
        [CATransaction commit];
    }

    [self rebuildNativeCursorIfNeeded:NO];
}

- (void) drawRect:(NSRect) rect
{
    if ((qatomic_read(&cocoa_metal_layer_visible) ||
         qatomic_read(&cocoa_metal_active)) &&
        ((metalLayer && !metalLayer.hidden) ||
         (iosurfLayer && !iosurfLayer.hidden))) {
        return;
    }

    COCOA_DEBUG("QemuCocoaView: drawRect\n");

    // get CoreGraphic context
    CGContextRef viewContextRef = [[NSGraphicsContext currentContext] CGContext];

    CGContextSetInterpolationQuality (viewContextRef, zoom_interpolation);
    CGContextSetShouldAntialias (viewContextRef, NO);

    // draw screen bitmap from a thread-safe immutable CFData snapshot so
    // QuartzCore's asynchronous CA::CG::Queue can never read a freed surface
    // or device-owned scanout buffer after switchSurface / ZC transitions.
    CFDataRef fbData = NULL;
    int w = 0, h = 0, bitsPerPixel = 0, stride = 0;
    cocoa_metal_ensure_locks();
    qemu_mutex_lock(&cocoa_fb_lock);
    if (cocoa_fb_buf != NULL && cocoa_fb_w > 0 && cocoa_fb_h > 0 &&
        cocoa_fb_stride > 0 && cocoa_fb_bpp > 0 &&
        cocoa_fb_size >= (size_t)cocoa_fb_stride * (size_t)cocoa_fb_h) {
        w = cocoa_fb_w;
        h = cocoa_fb_h;
        bitsPerPixel = cocoa_fb_bpp;
        stride = cocoa_fb_stride;
        fbData = CFDataCreate(kCFAllocatorDefault, cocoa_fb_buf,
                              (CFIndex)stride * (CFIndex)h);
    }
    qemu_mutex_unlock(&cocoa_fb_lock);

    if (!fbData) {
        // Draw request before any guest device has set up a framebuffer:
        // just draw an opaque black rectangle
        CGContextSetRGBFillColor(viewContextRef, 0, 0, 0, 1.0);
        CGContextFillRect(viewContextRef, NSRectToCGRect(rect));
    } else {
        CGDataProviderRef dataProviderRef =
            CGDataProviderCreateWithCFData(fbData);
        CFRelease(fbData);
        if (!dataProviderRef) {
            return;
        }
        CGImageRef imageRef = CGImageCreate(
            w, //width
            h, //height
            DIV_ROUND_UP(bitsPerPixel, 8) * 2, //bitsPerComponent
            bitsPerPixel, //bitsPerPixel
            stride, //bytesPerRow
            colorspace, //colorspace
            kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst, //bitmapInfo
            dataProviderRef, //provider
            NULL, //decode
            0, //interpolate
            kCGRenderingIntentDefault //intent
        );
        if (imageRef) {
            // selective drawing code (draws only dirty rectangles) (OS X >= 10.4)
            const NSRect *rectList;
            NSInteger rectCount;
            int i;
            CGImageRef clipImageRef;
            CGRect clipRect;

            [self getRectsBeingDrawn:&rectList count:&rectCount];
            for (i = 0; i < rectCount; i++) {
                clipRect = rectList[i];
                clipRect.origin.y = (float)h - (clipRect.origin.y + clipRect.size.height);
                clipImageRef = CGImageCreateWithImageInRect(
                                                            imageRef,
                                                            clipRect
                                                            );
                if (clipImageRef) {
                    CGContextDrawImage (viewContextRef, cgrect(rectList[i]), clipImageRef);
                    CGImageRelease (clipImageRef);
                }
            }
            CGImageRelease (imageRef);
        }
        CGDataProviderRelease(dataProviderRef);
    }
}

- (NSSize)fixAspectRatio:(NSSize)max
{
    NSSize scaled;
    NSSize fixed;

    scaled.width = screen.width * max.height;
    scaled.height = screen.height * max.width;

    /*
     * Here screen is our guest's output size, and max is the size of the
     * largest possible area of the screen we can display on.
     * We want to scale up (screen.width x screen.height) by either:
     *   1) max.height / screen.height
     *   2) max.width / screen.width
     * With the first scale factor the scale will result in an output height of
     * max.height (i.e. we will fill the whole height of the available screen
     * space and have black bars left and right) and with the second scale
     * factor the scaling will result in an output width of max.width (i.e. we
     * fill the whole width of the available screen space and have black bars
     * top and bottom). We need to pick whichever keeps the whole of the guest
     * output on the screen, which is to say the smaller of the two scale
     * factors.
     * To avoid doing more division than strictly necessary, instead of directly
     * comparing scale factors 1 and 2 we instead calculate and compare those
     * two scale factors multiplied by (screen.height * screen.width).
     */
    if (scaled.width < scaled.height) {
        fixed.width = scaled.width / screen.height;
        fixed.height = max.height;
    } else {
        fixed.width = max.width;
        fixed.height = scaled.height / screen.width;
    }

    return fixed;
}

- (NSSize) screenSafeAreaSize
{
    NSSize size = [[[self window] screen] frame].size;
    if (@available(macOS 12.0, *)) {
        NSEdgeInsets insets = [[[self window] screen] safeAreaInsets];
        size.width -= insets.left + insets.right;
        size.height -= insets.top + insets.bottom;
    }
    return size;
}

- (void) resizeWindow
{
    NSWindow *win = [self window];
    if (!win || screen.width <= 0 || screen.height <= 0 ||
        vmport_tclo_is_hz_nudge_size(screen.width, screen.height)) {
        return;
    }
    if (dcl.con && qemu_console_ui_info_supported(dcl.con) &&
        ([win styleMask] & NSWindowStyleMaskResizable)) {
        /* A native-resize guest follows the view, rather than constraining it. */
        [win setResizeIncrements:NSMakeSize(1, 1)];
        if (userResized || ([win styleMask] & NSWindowStyleMaskFullScreen) ||
            [win isZoomed]) {
            return;
        }
    } else if (userResized || ([win styleMask] & NSWindowStyleMaskFullScreen) ||
               [win isZoomed]) {
        return;
    }

    CGFloat scale = [win backingScaleFactor] ?: 1.0;
    CGFloat targetW = (CGFloat)screen.width / scale;
    CGFloat targetH = (CGFloat)screen.height / scale;

    NSScreen *scr = [win screen] ?: [NSScreen mainScreen];
    NSRect vis = NSZeroRect;
    BOOL haveVis = NO;
    if (scr) {
        vis = [scr visibleFrame];
        haveVis = (vis.size.width > 0 && vis.size.height > 0);
        NSRect maxContent = [win contentRectForFrameRect:vis];
        if (maxContent.size.width > 0 && maxContent.size.height > 0 &&
            (targetW > maxContent.size.width || targetH > maxContent.size.height)) {
            CGFloat k = MIN(maxContent.size.width / targetW,
                            maxContent.size.height / targetH);
            targetW = MAX(320.0, floor(targetW * k));
            targetH = MAX(240.0, floor(targetH * k));
        }
    }

    if (!([win styleMask] & NSWindowStyleMaskResizable)) {
        [win setContentAspectRatio:NSMakeSize(screen.width, screen.height)];
    }

    NSSize cur = [self frame].size;
    if (fabs(cur.width - targetW) < 1.0 && fabs(cur.height - targetH) < 1.0) {
        if (!userResized) {
            programmaticResizeSize = cur;
        }
        return;
    }

    if (resizeDebounceTimer) {
        [resizeDebounceTimer invalidate];
        [resizeDebounceTimer release];
        resizeDebounceTimer = nil;
    }
    NSRect curFrame = [win frame];
    NSRect newFrame = [win frameRectForContentRect:NSMakeRect(0, 0, targetW, targetH)];
    newFrame.origin.x = curFrame.origin.x;
    newFrame.origin.y = NSMaxY(curFrame) - newFrame.size.height;
    if (haveVis) {
        if (NSMaxX(newFrame) > NSMaxX(vis)) {
            newFrame.origin.x = NSMaxX(vis) - newFrame.size.width;
        }
        if (newFrame.origin.x < vis.origin.x) {
            newFrame.origin.x = vis.origin.x;
        }
        if (NSMaxY(newFrame) > NSMaxY(vis)) {
            newFrame.origin.y = NSMaxY(vis) - newFrame.size.height;
        }
        if (newFrame.origin.y < vis.origin.y) {
            newFrame.origin.y = vis.origin.y;
        }
    }
    inProgrammaticResize = YES;
    [win setFrame:newFrame display:YES];
    inProgrammaticResize = NO;
    /* Record the ACTUAL post-clamp content size macOS applied, not pre-clamp
     * targetW/targetH, so follow-up windowDidResize callbacks are ignored. */
    programmaticResizeSize = [self frame].size;
    programmaticResizeUntilMs = qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 1200;
    if (!([win styleMask] & NSWindowStyleMaskResizable)) {
        [win center];
    }
}

- (BOOL) hasUserResized
{
    return userResized;
}

- (void) captureUserResizedBeforeFullScreen
{
    userResizedBeforeFullScreen = userResized;
}

- (void) restoreUserResizedAfterFullScreen
{
    if (!userResizedBeforeFullScreen) {
        userResized = NO;
    }
    userResizedBeforeFullScreen = NO;
}

- (void) resetWindowSize
{
    userResized = NO;
    [self resizeWindow];
    [self updateBounds];
    if (iosurfActive) {
        [self presentIosurfaceForce:YES];
    }
}

- (void) updateBounds
{
    if (screen.width > 0 && screen.height > 0) {
        [self setBoundsSize:NSMakeSize(screen.width, screen.height)];
        [self syncMetalGeometrySnapshotOnMain];
        if ([self usesNativeHostCursor] && cursor != NULL &&
            !([self window] && [[self window] inLiveResize])) {
            CGFloat sx = 1.0, sy = 1.0;
            [self getCursorScaleX:&sx scaleY:&sy];
            if (fabs(sx - guestCursorScaleX) > 0.02 ||
                fabs(sy - guestCursorScaleY) > 0.02) {
                [self rebuildNativeCursorIfNeeded:NO];
            }
        }
    }
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

- (void) updateUIInfoLockedWithWidth:(uint32_t)reqW height:(uint32_t)reqH
                               delay:(bool)delay
{
    /* Must be called with the BQL, i.e. via updateUIInfo / fireDynamicResize */
    NSSize frameSize;
    QemuUIInfo info = { 0 };

    if (!dcl.con || !qemu_console_is_graphic(dcl.con)) {
        return;
    }

    if ([self window]) {
        NSDictionary *description = [[[self window] screen] deviceDescription];
        CGDirectDisplayID display = [[description objectForKey:@"NSScreenNumber"] unsignedIntValue];
        NSSize screenSize = [[[self window] screen] frame].size;
        CGSize screenPhysicalSize = CGDisplayScreenSize(display);
        bool isFullscreen = ([[self window] styleMask] & NSWindowStyleMaskFullScreen) != 0;
        frameSize = isFullscreen ? [self screenSafeAreaSize] : [self frame].size;

        uint32_t screenHz = 0;
        uint64_t periodNs = cocoa_query_screen_refresh_period_ns(
            [[self window] screen], &screenHz);
        uint32_t lastPhysHz = qatomic_read(&cocoa_last_physical_hz);
        bool physHzChanged = (screenHz >= 24 && lastPhysHz >= 24 &&
                              screenHz != lastPhysHz);
        if (screenHz >= 24 && (lastPhysHz == 0 || physHzChanged)) {
            uint32_t prevEffHz = vmport_runtime_get_host_refresh_hz();
            uint32_t prevSourceHz = qemu_host_vsync_get_source_hz();
            qatomic_set(&cocoa_last_physical_hz, screenHz);
            vmport_runtime_set_host_refresh_hz(screenHz);
            qemu_host_vsync_set_source_hz(screenHz);
            if (physHzChanged) {
                cocoa_vsync_update_display([[self window] screen]);
                if (screenHz != prevEffHz || screenHz != prevSourceHz) {
                    qemu_host_vsync_notify_refresh_change(screenHz,
                                                          prevEffHz, false);
                }
            }
        }
        if (periodNs > 0) {
            qatomic_set(&cocoa_display_id_atomic, (uint32_t)display);
            qatomic_set(&cocoa_display_period_ns_atomic, periodNs);
            cocoa_update_dcl_refresh_bql(&dcl, cocoa_now_ns());
            info.refresh_rate = (uint32_t)(
                (1000000000000ULL + (periodNs / 2)) / periodNs);
        }

        if (screenSize.width > 0 && screenSize.height > 0) {
            info.width_mm = frameSize.width / screenSize.width * screenPhysicalSize.width;
            info.height_mm = frameSize.height / screenSize.height * screenPhysicalSize.height;
        }
    } else {
        frameSize = [self frame].size;
        info.width_mm = 0;
        info.height_mm = 0;
    }

    info.xoff = 0;
    info.yoff = 0;
    if (reqW > 0 && reqH > 0) {
        info.width = reqW;
        info.height = reqH;
    } else {
        CGFloat scale = ([self window] &&
                         g_strcmp0(getenv("VMVGA_DYNAMIC_RES_LOGICAL"), "1") != 0)
                        ? ([[self window] backingScaleFactor] ?: 1.0)
                        : 1.0;
        info.width = (uint32_t)llround(frameSize.width * scale);
        info.height = (uint32_t)llround(frameSize.height * scale);
        cocoa_normalize_dynamic_res(&info.width, &info.height);
    }
    if (getenv("PVG_TRACE_UI")) {
        fprintf(stderr, "PVG UI points=%.0fx%.0f scale=%.1f pixels=%ux%u\n",
                frameSize.width, frameSize.height,
                [self window] ? [[self window] backingScaleFactor] : 1.0,
                info.width, info.height);
    }

    /*
     * Never push the initial startup/console-switch window dimensions into
     * qemu_console_set_ui_info() before the user has actually resized the
     * window: doing so queues a bogus Resolution_Set / guestinfo.qemu.resolution
     * that overwrites the guest's persisted display mode on boot.
     */
    if (reqW == 0 && reqH == 0 && !userResized && cocoa_dynamic_res_enabled()) {
        return;
    }

    qemu_console_set_ui_info(dcl.con, &info, delay);
}

- (void) updateUIInfoLocked
{
    [self updateUIInfoLockedWithWidth:0 height:0 delay:true];
}

#pragma clang diagnostic pop

- (void) updateUIInfo
{
    if (!allow_events) {
        /*
         * Don't try to tell QEMU about UI information in the application
         * startup phase -- we haven't yet registered dcl with the QEMU UI
         * layer.
         * When cocoa_display_init() does register the dcl, the UI layer
         * will call cocoa_switch(), which will call updateUIInfo, so
         * we don't lose any information here.
         */
        return;
    }

    with_bql(^{
        [self updateUIInfoLocked];
    });
}

- (void) fireDynamicResize:(NSTimer *)timer
{
    (void)timer;
    if (resizeDebounceTimer) {
        [resizeDebounceTimer invalidate];
        [resizeDebounceTimer release];
        resizeDebounceTimer = nil;
    }
    NSWindow *win = [self window];
    if (!allow_events || !win || [win isMiniaturized] ||
        !cocoa_dynamic_res_enabled()) {
        return;
    }
    if (pendingResizeW == 0 || pendingResizeH == 0) {
        return;
    }

    uint32_t w = pendingResizeW;
    uint32_t h = pendingResizeH;
    cocoa_normalize_dynamic_res(&w, &h);

    if (screen.width == (int)w && screen.height == (int)h &&
        ((lastSentResizeW == w && lastSentResizeH == h) ||
         lastSentResizeW == 0)) {
        lastSentResizeW = w;
        lastSentResizeH = h;
        return;
    }
    lastSentResizeW = w;
    lastSentResizeH = h;

    with_bql(^{
        if (!dcl.con || !qemu_console_is_graphic(dcl.con)) {
            return;
        }
        [self updateUIInfoLockedWithWidth:w height:h delay:false];
        if (qemu_console_get_index(dcl.con) == 0) {
            qemu_vdagent_set_monitors_config(w, h);
        }
    });
}

- (void) scheduleDynamicResize
{
    [self scheduleDynamicResizeWithDelay:0.25];
}

- (void) scheduleDynamicResizeWithDelay:(NSTimeInterval)delay
{
    NSWindow *win = [self window];
    if (!allow_events || !win || [win isMiniaturized] ||
        !cocoa_dynamic_res_enabled()) {
        return;
    }

    if (inProgrammaticResize) {
        return;
    }

    bool isFullscreen = ([win styleMask] & NSWindowStyleMaskFullScreen) != 0;
    NSSize frameSize = isFullscreen
                       ? [self screenSafeAreaSize]
                       : [self frame].size;
    if (frameSize.width <= 0 || frameSize.height <= 0) {
        return;
    }

    int64_t now = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    if (programmaticResizeUntilMs != 0 && now <= programmaticResizeUntilMs &&
        ![win inLiveResize]) {
        if ((fabs(frameSize.width - programmaticResizeSize.width) < 2.0 &&
             fabs(frameSize.height - programmaticResizeSize.height) < 2.0) ||
            !userResized) {
            return;
        }
    }

    /* Never treat a delayed AppKit layout/backing/screen notification at the
     * host window's unchanged programmatic size (e.g. during 1024x768 BIOS/boot)
     * as a manual user resize after the 1.2s timer expires. */
    if (!isFullscreen && !userResized && ![win inLiveResize]) {
        if (programmaticResizeSize.width > 0 &&
            programmaticResizeSize.height > 0 &&
            fabs(frameSize.width - programmaticResizeSize.width) < 2.0 &&
            fabs(frameSize.height - programmaticResizeSize.height) < 2.0) {
            return;
        }
    }

    CGFloat scale = (g_strcmp0(getenv("VMVGA_DYNAMIC_RES_LOGICAL"), "1") == 0)
                    ? 1.0
                    : ([win backingScaleFactor] > 0 ? [win backingScaleFactor]
                                                    : 1.0);
    NSSize pxSize = NSMakeSize(frameSize.width * scale,
                               frameSize.height * scale);
    if (pxSize.width <= 0 || pxSize.height <= 0) {
        return;
    }
    uint32_t normW = (uint32_t)llround(pxSize.width);
    uint32_t normH = (uint32_t)llround(pxSize.height);
    cocoa_normalize_dynamic_res(&normW, &normH);
    if (!isFullscreen && !userResized && ![win inLiveResize] &&
        screen.width == (int)normW && screen.height == (int)normH) {
        return;
    }

    userResized = YES;
    if (resizeDebounceTimer) {
        [resizeDebounceTimer invalidate];
        [resizeDebounceTimer release];
        resizeDebounceTimer = nil;
    }
    /* While the user is actively dragging a window edge, scale the Metal quad
     * smoothly without triggering mid-drag guest mode switches; fire promptly
     * when windowDidEndLiveResize fires. */
    if ([win inLiveResize]) {
        return;
    }
    pendingResizeW = normW;
    pendingResizeH = normH;

    resizeDebounceTimer = [[NSTimer scheduledTimerWithTimeInterval:delay
                                                            target:self
                                                          selector:@selector(fireDynamicResize:)
                                                          userInfo:nil
                                                           repeats:NO] retain];
}

- (void) clearIosurfLayerOnMain
{
    if (iosurfLayer) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        [iosurfLayer setContents:nil];
        [iosurfLayer setHidden:YES];
        [CATransaction commit];
    }
    if (iosurfPinPrev != NULL) {
        qemu_metal_zc_release_mtl_texture(iosurfPinPrev);
        iosurfPinPrev = NULL;
    }
    if (iosurfPinCur != NULL) {
        qemu_metal_zc_release_mtl_texture(iosurfPinCur);
        iosurfPinCur = NULL;
    }
    iosurfCurW = 0;
    iosurfCurH = 0;
}

- (void) switchSurfaceWidth:(int)w height:(int)h
{
    BOOL keepMetal = qemu_metal_zc_is_active();
    if (!keepMetal) {
        qemu_mutex_lock(&cocoa_metal_lock);
        iosurfActive = NO;
        qatomic_set(&cocoa_iosurf_active_flag, 0);
        qatomic_set(&cocoa_metal_layer_visible, 0);
        if (metalLayer) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            [metalLayer setHidden:YES];
            [CATransaction commit];
        }
        qemu_mutex_unlock(&cocoa_metal_lock);
        if ([NSThread isMainThread]) {
            [self clearIosurfLayerOnMain];
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (cocoaView != nil) {
                    [cocoaView clearIosurfLayerOnMain];
                }
            });
        }
    }
    COCOA_DEBUG("QemuCocoaView: switchSurface\n");

    if (w != screen.width || h != screen.height) {
        // Resize before we trigger the redraw, or we'll redraw at the wrong size
        COCOA_DEBUG("switchSurface: new size %d x %d\n", w, h);
        screen.width = w;
        screen.height = h;
        if (lastSentResizeW != (uint32_t)w || lastSentResizeH != (uint32_t)h) {
            /* Guest initiated a mode switch; clear lastSentResize so any
             * subsequent user window resize always re-emits the target size. */
            lastSentResizeW = 0;
            lastSentResizeH = 0;
        }
        [self resizeWindow];
        [self updateBounds];
        [self setMouseX:mouseX y:mouseY on:mouseOn];
    }

    if (keepMetal) {
        [self presentIosurfaceForce:YES];
    }
}

- (BOOL) ensureMetalPipelineForDeviceLocked:(id<MTLDevice>)dev
{
    if (!dev || !metalLayer) {
        return NO;
    }
    if (metalDevice == dev && metalQueue && metalPipeline &&
        metalSamplerNearest && metalSamplerLinear) {
        if (metalLayer.device != dev) {
            metalLayer.device = dev;
        }
        return YES;
    }

    [metalSamplerLinear release];
    metalSamplerLinear = nil;
    [metalSamplerNearest release];
    metalSamplerNearest = nil;
    [metalPipeline release];
    metalPipeline = nil;
    [metalQueue release];
    metalQueue = nil;
    [metalDevice release];
    metalDevice = [dev retain];

    metalLayer.device = dev;

    metalQueue = [dev newCommandQueue];
    if (!metalQueue) {
        return NO;
    }

    NSError *err = nil;
    NSString *src = [NSString stringWithUTF8String:cocoa_metal_quad_msl];
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
    if (!lib) {
        warn_report("(cocoa) Metal quad shader compile failed: %s",
                    err ? [[err localizedDescription] UTF8String] : "unknown");
        return NO;
    }
    id<MTLFunction> vs = [lib newFunctionWithName:@"cocoa_quad_vs"];
    id<MTLFunction> fs = [lib newFunctionWithName:@"cocoa_quad_fs"];
    MTLRenderPipelineDescriptor *pdesc = [[MTLRenderPipelineDescriptor alloc] init];
    pdesc.vertexFunction = vs;
    pdesc.fragmentFunction = fs;
    pdesc.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    metalPipeline = [dev newRenderPipelineStateWithDescriptor:pdesc error:&err];
    [pdesc release];
    [fs release];
    [vs release];
    [lib release];
    if (!metalPipeline) {
        warn_report("(cocoa) Metal render pipeline creation failed: %s",
                    err ? [[err localizedDescription] UTF8String] : "unknown");
        return NO;
    }

    MTLSamplerDescriptor *sdesc = [[MTLSamplerDescriptor alloc] init];
    sdesc.sAddressMode = MTLSamplerAddressModeClampToEdge;
    sdesc.tAddressMode = MTLSamplerAddressModeClampToEdge;
    sdesc.minFilter = MTLSamplerMinMagFilterNearest;
    sdesc.magFilter = MTLSamplerMinMagFilterNearest;
    metalSamplerNearest = [dev newSamplerStateWithDescriptor:sdesc];
    sdesc.minFilter = MTLSamplerMinMagFilterLinear;
    sdesc.magFilter = MTLSamplerMinMagFilterLinear;
    metalSamplerLinear = [dev newSamplerStateWithDescriptor:sdesc];
    [sdesc release];

    return metalSamplerNearest != nil && metalSamplerLinear != nil;
}

- (BOOL) wantNearestFilterForSrcW:(NSUInteger)sw srcH:(NSUInteger)sh
                             dstW:(NSUInteger)dw dstH:(NSUInteger)dh
{
    int forced = cocoa_scale_filter_mode();
    if (forced == 1) {
        return YES;
    }
    if (forced == 2 || zoom_interpolation == kCGInterpolationLow) {
        return NO;
    }
    if (sw > 0 && sh > 0 && dw > 0 && dh > 0) {
        double kx = (double)dw / (double)sw;
        double ky = (double)dh / (double)sh;
        double k = MIN(kx, ky);
        double r = (k >= 1.0) ? (k - (double)(int)(k + 0.5)) : 1.0;
        if (r > -0.01 && r < 0.01) {
            return YES;
        }
    }
    return NO;
}

- (void) syncMetalGeometrySnapshotOnMain
{
    cocoa_metal_ensure_locks();
    NSWindow *win = [self window];
    CGRect bounds = [self bounds];
    NSSize frameSize = [self frame].size;
    CGFloat scale = (win && [win backingScaleFactor] > 0)
                    ? [win backingScaleFactor]
                    : 1.0;
    BOOL inLiveResize = (win && [win inLiveResize]);
    if (win) {
        BOOL visNow = ![win isMiniaturized] &&
                      (([win occlusionState] & NSWindowOcclusionStateVisible) != 0);
        qatomic_set(&cocoa_window_visible_atomic, visNow ? 1u : 0u);
        qemu_metal_zc_set_visible(visNow);
    }

    qemu_mutex_lock(&cocoa_metal_lock);
    metalGeoBounds = bounds;
    metalGeoFrameSize = frameSize;
    metalGeoScale = scale;
    metalGeoInLiveResize = inLiveResize;
    metalGeoValid = YES;
    BOOL useMetalLayer = qatomic_read(&cocoa_metal_active) ||
                         (iosurfPinCur == NULL && iosurfLayer != nil &&
                          iosurfLayer.hidden);
    if (metalLayer != nil) {
        BOOL wantHidden = !qatomic_read(&cocoa_metal_active) &&
                          (!iosurfActive || !useMetalLayer);
        BOOL targetDsync = cocoa_metal_want_display_sync(inLiveResize);
        BOOL needGeo = !CGRectEqualToRect(metalLayerFrame, bounds) ||
                       metalLayerScale != scale ||
                       metalLayer.hidden != wantHidden ||
                       metalLayerDisplaySync != targetDsync;
        if (needGeo) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            metalLayer.frame = bounds;
            metalLayer.contentsScale = scale;
            metalLayer.displaySyncEnabled = targetDsync;
            metalLayer.hidden = wantHidden;
            [CATransaction commit];
            metalLayerFrame = bounds;
            metalLayerScale = scale;
            metalLayerDisplaySync = targetDsync;
        }
    }
    if (iosurfLayer != nil) {
        BOOL wantIoHidden = qatomic_read(&cocoa_metal_active) || !iosurfActive;
        if (wantIoHidden) {
            if (!iosurfLayer.hidden || iosurfLayer.contents != nil) {
                [CATransaction begin];
                [CATransaction setDisableActions:YES];
                iosurfLayer.contents = nil;
                iosurfLayer.hidden = YES;
                [CATransaction commit];
            }
        } else if (!CGRectEqualToRect(iosurfLayerFrame, bounds) ||
                   iosurfLayerScale != scale) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            iosurfLayer.frame = bounds;
            iosurfLayer.contentsScale = scale;
            [CATransaction commit];
            iosurfLayerFrame = bounds;
            iosurfLayerScale = scale;
        }
    }
    BOOL inactiveClear = !iosurfActive && !qatomic_read(&cocoa_metal_active);
    qemu_mutex_unlock(&cocoa_metal_lock);
    if (inactiveClear && (iosurfPinCur != NULL || iosurfPinPrev != NULL)) {
        [self clearIosurfLayerOnMain];
    }
}

- (void) syncMetalVisibilityOnMain
{
    [self syncMetalGeometrySnapshotOnMain];
    qemu_mutex_lock(&cocoa_metal_lock);
    BOOL active = iosurfActive || qatomic_read(&cocoa_metal_active);
    qemu_mutex_unlock(&cocoa_metal_lock);
    if (!active) {
        [self setNeedsDisplay:YES];
    }
}

- (BOOL) drawMetalFrameForTexture:(id<MTLTexture>)initialTexture
                      lateLatchZc:(BOOL)lateLatchZc
                            force:(BOOL)force
                           outSeq:(uint64_t *)outSeq
                     outMissingZc:(BOOL *)outMissingZc
                             done:(void (*)(void *))done
                           opaque:(void *)opaque
{
    if (outSeq != NULL) {
        *outSeq = 0;
    }
    if (outMissingZc != NULL) {
        *outMissingZc = NO;
    }
    if (!lateLatchZc && !initialTexture) {
        if (done) {
            done(opaque);
        }
        return NO;
    }

    if ([NSThread isMainThread]) {
        [self syncMetalGeometrySnapshotOnMain];
    }

    BOOL canSample = YES;
    if (!lateLatchZc) {
        canSample = ((initialTexture.usage & MTLTextureUsageShaderRead) != 0) ||
                    (initialTexture.usage == MTLTextureUsageUnknown);
    }
    BOOL targetFbOnly = canSample ? YES : NO;
    BOOL inLiveResize = NO;
    BOOL targetDisplaySync = YES;
    uint64_t enterNs = cocoa_now_ns();

    qemu_mutex_lock(&cocoa_metal_lock);
    id<MTLDevice> dev = lateLatchZc ? metalDevice : initialTexture.device;
    uint64_t prevSeq = iosurfPresentedSeq;
    BOOL wasActive = iosurfActive;
    if (!dev || ![self ensureMetalPipelineForDeviceLocked:dev]) {
        qemu_mutex_unlock(&cocoa_metal_lock);
        if (!lateLatchZc && done) {
            done(opaque);
        }
        return NO;
    }

    BOOL geoValid = metalGeoValid;
    NSSize viewFrame =
        geoValid
            ? metalGeoFrameSize
            : (initialTexture
                   ? NSMakeSize(initialTexture.width, initialTexture.height)
                   : NSMakeSize(1, 1));
    CGFloat scale = (geoValid && metalGeoScale > 0) ? metalGeoScale : 1.0;
    inLiveResize = geoValid ? metalGeoInLiveResize : NO;
    targetDisplaySync = cocoa_metal_want_display_sync(inLiveResize);

    NSSize backing = NSMakeSize(viewFrame.width * scale,
                                viewFrame.height * scale);
    NSUInteger dw = canSample ? MAX((NSUInteger)llround(backing.width), (NSUInteger)1)
                              : (initialTexture ? initialTexture.width : 1);
    NSUInteger dh = canSample ? MAX((NSUInteger)llround(backing.height), (NSUInteger)1)
                              : (initialTexture ? initialTexture.height : 1);
    CGSize targetDrawableSize =
        (inLiveResize && metalLayerConfigured && canSample)
            ? metalLayerDrawableSize
            : CGSizeMake((CGFloat)dw, (CGFloat)dh);

    if (!metalLayerConfigured ||
        metalLayerFramebufferOnly != targetFbOnly ||
        !CGSizeEqualToSize(metalLayerDrawableSize, targetDrawableSize) ||
        metalLayerDisplaySync != targetDisplaySync) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        metalLayer.framebufferOnly = targetFbOnly;
        metalLayer.displaySyncEnabled = targetDisplaySync;
        if (!metalLayerConfigured ||
            !CGSizeEqualToSize(metalLayerDrawableSize, targetDrawableSize)) {
            metalLayer.drawableSize = targetDrawableSize;
            metalLayerDrawableSize = targetDrawableSize;
        }
        [CATransaction commit];
        metalLayerFramebufferOnly = targetFbOnly;
        metalLayerDisplaySync = targetDisplaySync;
        metalLayerConfigured = YES;
    }

    CAMetalLayer *layer = [metalLayer retain];
    id<MTLCommandQueue> queue = [metalQueue retain];
    id<MTLRenderPipelineState> pipe = [metalPipeline retain];
    id<MTLSamplerState> smpNearest = [metalSamplerNearest retain];
    id<MTLSamplerState> smpLinear = [metalSamplerLinear retain];
    qemu_mutex_unlock(&cocoa_metal_lock);

    if (!geoValid) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (cocoaView != nil) {
                [cocoaView syncMetalGeometrySnapshotOnMain];
            }
        });
    }

    id<MTLTexture> texture = initialTexture;
    uint64_t seq = 0;
    if (lateLatchZc) {
        void *raw_tex = NULL;
        uint32_t tw = 0, th = 0;
        if (!qemu_metal_zc_acquire_mtl_texture(0, 0, &raw_tex, &tw, &th,
                                               &seq) ||
            raw_tex == NULL) {
            if (outMissingZc != NULL) {
                *outMissingZc = YES;
            }
            [smpLinear release];
            [smpNearest release];
            [pipe release];
            [queue release];
            [layer release];
            return NO;
        }
        (void)tw;
        (void)th;
        if (!force && wasActive && seq == prevSeq) {
            qemu_metal_zc_release_mtl_texture(raw_tex);
            [smpLinear release];
            [smpNearest release];
            [pipe release];
            [queue release];
            [layer release];
            return NO;
        }
        if (!force && wasActive &&
            qatomic_read(&cocoa_metal_inflight) >= 2u) {
            qatomic_set(&cocoa_metal_deferred_present, 1);
            qemu_metal_zc_release_mtl_texture(raw_tex);
            [smpLinear release];
            [smpNearest release];
            [pipe release];
            [queue release];
            [layer release];
            return NO;
        }
        texture = (id<MTLTexture>)raw_tex;
        done = qemu_metal_zc_release_mtl_texture;
        opaque = raw_tex;
        canSample = ((texture.usage & MTLTextureUsageShaderRead) != 0) ||
                    (texture.usage == MTLTextureUsageUnknown);
    }

    uint32_t displayId = qatomic_read(&cocoa_display_id_atomic);
    uint64_t nd0Ns = cocoa_now_ns();
    id<CAMetalDrawable> drawable =
        (displayId != 0 && CGDisplayIsAsleep((CGDirectDisplayID)displayId))
            ? nil
            : [layer nextDrawable];
    uint64_t nd1Ns = cocoa_now_ns();
    if (!drawable) {
        [smpLinear release];
        [smpNearest release];
        [pipe release];
        [queue release];
        [layer release];
        if (done) {
            done(opaque);
        }
        return NO;
    }

    if (lateLatchZc &&
        (texture.device != queue.device ||
         (!canSample &&
          (drawable.texture.width < texture.width ||
           drawable.texture.height < texture.height)))) {
        done(opaque);
        [smpLinear release];
        [smpNearest release];
        [pipe release];
        [queue release];
        [layer release];
        return NO;
    }

    id<MTLCommandBuffer> command = [queue commandBuffer];
    if (!command) {
        [smpLinear release];
        [smpNearest release];
        [pipe release];
        [queue release];
        [layer release];
        if (done) {
            done(opaque);
        }
        return NO;
    }

    if (canSample) {
        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
        rpd.colorAttachments[0].texture = drawable.texture;
        rpd.colorAttachments[0].loadAction = MTLLoadActionDontCare;
        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;

        id<MTLRenderCommandEncoder> enc = [command renderCommandEncoderWithDescriptor:rpd];
        BOOL nearest = [self wantNearestFilterForSrcW:texture.width
                                                 srcH:texture.height
                                                 dstW:drawable.texture.width
                                                 dstH:drawable.texture.height];
        [enc setRenderPipelineState:pipe];
        [enc setCullMode:MTLCullModeNone];
        [enc setFragmentTexture:texture atIndex:0];
        [enc setFragmentSamplerState:(nearest ? smpNearest : smpLinear)
                             atIndex:0];
        [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [enc endEncoding];
    } else {
        id<MTLBlitCommandEncoder> blit = [command blitCommandEncoder];
        [blit copyFromTexture:texture sourceSlice:0 sourceLevel:0
                 sourceOrigin:MTLOriginMake(0, 0, 0)
                   sourceSize:MTLSizeMake(texture.width, texture.height, 1)
                    toTexture:drawable.texture destinationSlice:0 destinationLevel:0
            destinationOrigin:MTLOriginMake(0, 0, 0)];
        [blit endEncoding];
    }

    uint32_t inflightBefore = qatomic_fetch_inc(&cocoa_metal_inflight);
    CocoaPresentTraceRec *traceRec = NULL;
    if (cocoa_present_trace_enabled()) {
        traceRec = g_new0(CocoaPresentTraceRec, 1);
        traceRec->refs = 1;
        traceRec->wake_src = cocoa_wake_tls.src;
        traceRec->inflight_before = inflightBefore;
        traceRec->zc_seq = seq;
        traceRec->wake_ns = cocoa_wake_tls.wake_ns;
        traceRec->enter_ns = enterNs;
        traceRec->nd_us = (nd1Ns > nd0Ns) ? (nd1Ns - nd0Ns) / 1000ULL : 0;
        qemu_spin_lock(&cocoa_timing_spin);
        traceRec->zc_ready_ns = cocoa_zc_ready_ns;
        traceRec->zc_dt_us = cocoa_zc_dt_us;
        qemu_spin_unlock(&cocoa_timing_spin);
    }

    if (@available(macOS 10.15.4, *)) {
        if ([drawable respondsToSelector:@selector(addPresentedHandler:)]) {
            if (traceRec != NULL) {
                traceRec->refs = 2;
            }
            [drawable addPresentedHandler:^(id<MTLDrawable> d) {
                CFTimeInterval ptime = d.presentedTime;
                qatomic_dec(&cocoa_metal_inflight);
                cocoa_metal_reschedule_if_deferred();
                if (traceRec != NULL) {
                    traceRec->pt_us =
                        ptime > 0.0 ? (uint64_t)llround(ptime * 1e6) : 0;
                    traceRec->pt_cb_ns = cocoa_now_ns();
                    if (qatomic_fetch_dec(&traceRec->refs) == 1) {
                        cocoa_present_trace_emit(traceRec);
                        g_free(traceRec);
                    }
                }
            }];
        } else {
            qatomic_dec(&cocoa_metal_inflight);
            cocoa_metal_reschedule_if_deferred();
        }
    } else {
        qatomic_dec(&cocoa_metal_inflight);
        cocoa_metal_reschedule_if_deferred();
    }

    if (traceRec != NULL) {
        traceRec->commit_ns = cocoa_now_ns();
    }
    [command presentDrawable:drawable];
    if (done || traceRec != NULL) {
        [command addCompletedHandler:^(id<MTLCommandBuffer> cb) {
            (void)cb;
            if (done) {
                done(opaque);
            }
            if (traceRec != NULL) {
                traceRec->gpu_done_ns = cocoa_now_ns();
                if (qatomic_fetch_dec(&traceRec->refs) == 1) {
                    cocoa_present_trace_emit(traceRec);
                    g_free(traceRec);
                }
            }
        }];
    }
    [command commit];
    [smpLinear release];
    [smpNearest release];
    [pipe release];
    [queue release];
    [layer release];
    if (outSeq != NULL) {
        *outSeq = seq;
    }
    return YES;
}

- (BOOL) drawMetalTexture:(id<MTLTexture>)texture done:(void (*)(void *))done
                   opaque:(void *)opaque
{
    return [self drawMetalFrameForTexture:texture
                              lateLatchZc:NO
                                    force:YES
                                   outSeq:NULL
                             outMissingZc:NULL
                                     done:done
                                   opaque:opaque];
}

- (BOOL) isIosurfaceActive
{
    return qatomic_read(&cocoa_iosurf_active_flag) != 0;
}

- (void) syncMetalLayerFrameForLiveResize
{
    cocoa_metal_ensure_locks();
    CGRect targetFrame = [self bounds];
    NSSize frameSize = [self frame].size;
    NSWindow *win = [self window];
    CGFloat scale = (win && [win backingScaleFactor] > 0)
                    ? [win backingScaleFactor]
                    : 1.0;

    qemu_mutex_lock(&cocoa_metal_lock);
    metalGeoBounds = targetFrame;
    metalGeoFrameSize = frameSize;
    metalGeoScale = scale;
    metalGeoInLiveResize = YES;
    metalGeoValid = YES;
    if (!iosurfActive) {
        qemu_mutex_unlock(&cocoa_metal_lock);
        return;
    }
    if (iosurfLayer && !iosurfLayer.hidden) {
        if (!CGRectEqualToRect(iosurfLayerFrame, targetFrame) ||
            iosurfLayerScale != scale) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            iosurfLayer.frame = targetFrame;
            iosurfLayer.contentsScale = scale;
            [CATransaction commit];
            iosurfLayerFrame = targetFrame;
            iosurfLayerScale = scale;
        }
    } else if (metalLayer &&
               (!CGRectEqualToRect(metalLayerFrame, targetFrame) ||
                metalLayer.hidden || metalLayerDisplaySync)) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        metalLayer.frame = targetFrame;
        metalLayer.displaySyncEnabled = NO;
        metalLayer.hidden = NO;
        [CATransaction commit];
        metalLayerFrame = targetFrame;
        metalLayerDisplaySync = NO;
    }
    qemu_mutex_unlock(&cocoa_metal_lock);
}

- (void) presentMetal:(id<MTLTexture>)texture done:(void (*)(void *))done
               opaque:(void *)opaque
{
    [self drawMetalTexture:texture done:done opaque:opaque];
}

- (void) hideMetalLayerIfInactive
{
    bool notify_hide = false;
    qemu_mutex_lock(&cocoa_metal_lock);
    if (iosurfActive && !qemu_metal_zc_is_active()) {
        iosurfActive = NO;
        qatomic_set(&cocoa_iosurf_active_flag, 0);
        qatomic_set(&cocoa_metal_layer_visible, 0);
        notify_hide = true;
    }
    qemu_mutex_unlock(&cocoa_metal_lock);
    if (notify_hide) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (cocoaView != nil) {
                [cocoaView syncMetalVisibilityOnMain];
            }
        });
    }
}

- (void) presentIosurfaceOnPresenterForce:(BOOL)force
{
    if (qatomic_read(&cocoa_metal_active)) {
        return;
    }

    if (!qemu_metal_zc_is_active()) {
        [self hideMetalLayerIfInactive];
        return;
    }

    qemu_mutex_lock(&cocoa_metal_lock);
    BOOL wasActive = iosurfActive;
    uint64_t prevSeq = iosurfPresentedSeq;
    BOOL canLateLatch = (metalDevice != nil && metalGeoValid);
    qemu_mutex_unlock(&cocoa_metal_lock);

    if (!force && wasActive && !qemu_metal_zc_has_new_frame(prevSeq)) {
        return;
    }

    uint64_t t0_us = cocoa_now_us();
    uint64_t seq = 0;
    BOOL ok = NO;
    if (canLateLatch) {
        BOOL missingZc = NO;
        ok = [self drawMetalFrameForTexture:nil
                                lateLatchZc:YES
                                      force:force
                                     outSeq:&seq
                               outMissingZc:&missingZc
                                       done:NULL
                                     opaque:NULL];
        if (!ok && missingZc) {
            [self hideMetalLayerIfInactive];
        }
    } else {
        void *raw_tex = NULL;
        uint32_t tw = 0, th = 0;
        if (!qemu_metal_zc_acquire_mtl_texture(0, 0, &raw_tex, &tw, &th,
                                               &seq) ||
            raw_tex == NULL) {
            [self hideMetalLayerIfInactive];
            return;
        }
        (void)tw;
        (void)th;
        if (!force && wasActive && seq == prevSeq) {
            qemu_metal_zc_release_mtl_texture(raw_tex);
            return;
        }
        id<MTLTexture> tex = (id<MTLTexture>)raw_tex;
        ok = [self drawMetalFrameForTexture:tex
                                lateLatchZc:NO
                                      force:force
                                     outSeq:NULL
                               outMissingZc:NULL
                                       done:qemu_metal_zc_release_mtl_texture
                                     opaque:raw_tex];
    }

    if (ok) {
        bool need_show = false;
        qemu_mutex_lock(&cocoa_metal_lock);
        iosurfActive = YES;
        iosurfPresentedSeq = seq;
        qatomic_set(&cocoa_iosurf_active_flag, 1);
        if (!qatomic_read(&cocoa_metal_layer_visible)) {
            qatomic_set(&cocoa_metal_layer_visible, 1);
            need_show = true;
        }
        qemu_mutex_unlock(&cocoa_metal_lock);
        qatomic_set(&cocoa_iosurf_last_seq_hint, seq);
        qemu_metal_zc_record_present(cocoa_now_us() - t0_us);
        if (need_show) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (cocoaView != nil) {
                    [cocoaView syncMetalVisibilityOnMain];
                }
            });
        }
    }
}

static void cocoa_metal_schedule_fallback_present(bool force, int src)
{
    if (!qatomic_read(&cocoa_metal_presenter_inited)) {
        return;
    }
    uint64_t now_ns = cocoa_now_ns();
    qemu_mutex_lock(&cocoa_metal_wake_lock);
    if (!cocoa_metal_present_requested || force) {
        cocoa_metal_wake_src = src;
        cocoa_metal_wake_ns = now_ns;
    }
    cocoa_metal_present_requested = true;
    if (force) {
        cocoa_metal_force_requested = true;
    }
    qemu_cond_signal(&cocoa_metal_cond);
    qemu_mutex_unlock(&cocoa_metal_wake_lock);
}

- (void) presentIosurfaceLayerOnMainForce:(BOOL)force wakeSrc:(int)wakeSrc wakeNs:(uint64_t)wakeNs
{
    if (qatomic_read(&cocoa_metal_active)) {
        return;
    }
    if (!qemu_metal_zc_is_active()) {
        [self hideMetalLayerIfInactive];
        return;
    }

    CGRect bounds = [self bounds];
    NSSize frameSize = [self frame].size;
    NSWindow *win = [self window];
    CGFloat scale = (win && [win backingScaleFactor] > 0)
                    ? [win backingScaleFactor]
                    : 1.0;
    BOOL inLiveResize = (win && [win inLiveResize]);
    if (win) {
        BOOL visNow = ![win isMiniaturized] &&
                      (([win occlusionState] & NSWindowOcclusionStateVisible) != 0);
        qatomic_set(&cocoa_window_visible_atomic, visNow ? 1u : 0u);
        qemu_metal_zc_set_visible(visNow);
        if (!visNow && !force) {
            return;
        }
    } else if (!force && !qatomic_read(&cocoa_window_visible_atomic)) {
        return;
    }

    qemu_mutex_lock(&cocoa_metal_lock);
    metalGeoBounds = bounds;
    metalGeoFrameSize = frameSize;
    metalGeoScale = scale;
    metalGeoInLiveResize = inLiveResize;
    metalGeoValid = YES;
    BOOL wasActive = iosurfActive;
    uint64_t prevSeq = iosurfPresentedSeq;
    qemu_mutex_unlock(&cocoa_metal_lock);

    if (!force && wasActive && !qemu_metal_zc_has_new_frame(prevSeq)) {
        return;
    }

    uint64_t t0_us = cocoa_now_us();
    void *raw_tex = NULL;
    uint32_t tw = 0, th = 0;
    uint64_t seq = 0;
    if (!qemu_metal_zc_acquire_mtl_texture(0, 0, &raw_tex, &tw, &th, &seq) ||
        raw_tex == NULL) {
        [self hideMetalLayerIfInactive];
        return;
    }
    if (!force && wasActive && seq == prevSeq) {
        qemu_metal_zc_release_mtl_texture(raw_tex);
        return;
    }

    id<MTLTexture> tex = (__bridge id<MTLTexture>)raw_tex;
    IOSurfaceRef surf = tex.iosurface;
    if (surf == NULL || iosurfLayer == nil) {
        qemu_metal_zc_release_mtl_texture(raw_tex);
        cocoa_metal_schedule_fallback_present(force ? true : false, wakeSrc);
        return;
    }

    NSUInteger dstW = MAX((NSUInteger)llround(bounds.size.width * scale), (NSUInteger)1);
    NSUInteger dstH = MAX((NSUInteger)llround(bounds.size.height * scale), (NSUInteger)1);
    BOOL nearest = [self wantNearestFilterForSrcW:tw srcH:th dstW:dstW dstH:dstH];

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    if (!CGRectEqualToRect(iosurfLayerFrame, bounds)) {
        iosurfLayer.frame = bounds;
        iosurfLayerFrame = bounds;
    }
    if (iosurfLayerScale != scale) {
        iosurfLayer.contentsScale = scale;
        iosurfLayerScale = scale;
    }
    if (iosurfLayerNearest != nearest || iosurfLayer.hidden) {
        iosurfLayer.magnificationFilter =
            nearest ? kCAFilterNearest : kCAFilterLinear;
        iosurfLayerNearest = nearest;
    }
    iosurfLayer.contents = (__bridge id)surf;
    if (iosurfLayer.hidden) {
        iosurfLayer.hidden = NO;
    }
    if (metalLayer && !metalLayer.hidden) {
        metalLayer.hidden = YES;
    }
    [CATransaction commit];

    void *oldPrev = iosurfPinPrev;
    iosurfPinPrev = iosurfPinCur;
    iosurfPinCur = raw_tex;
    iosurfCurW = tw;
    iosurfCurH = th;
    if (oldPrev != NULL) {
        qemu_metal_zc_release_mtl_texture(oldPrev);
    }

    qemu_mutex_lock(&cocoa_metal_lock);
    iosurfActive = YES;
    iosurfPresentedSeq = seq;
    qatomic_set(&cocoa_iosurf_active_flag, 1);
    qatomic_set(&cocoa_metal_layer_visible, 1);
    qemu_mutex_unlock(&cocoa_metal_lock);
    qatomic_set(&cocoa_iosurf_last_seq_hint, seq);

    uint64_t endUs = cocoa_now_us();
    qemu_metal_zc_record_present(endUs - t0_us);

    if (cocoa_present_trace_enabled()) {
        uint64_t zc_ready_ns = 0;
        uint64_t zc_dt_us = 0;
        qemu_spin_lock(&cocoa_timing_spin);
        zc_ready_ns = cocoa_zc_ready_ns;
        zc_dt_us = cocoa_zc_dt_us;
        qemu_spin_unlock(&cocoa_timing_spin);
        uint64_t now_ns = cocoa_now_ns();
        int64_t zc2c_us = zc_ready_ns ? ((int64_t)now_ns - (int64_t)zc_ready_ns) / 1000LL : 0;
        int64_t wake_us = wakeNs && now_ns >= wakeNs ? (int64_t)((now_ns - wakeNs) / 1000ULL) : 0;
        fprintf(stderr,
                "VMVGA-PRESENT-TRACE seq=%" PRIu64 " src=%d inf=0 vis=%u "
                "nd_us=0 enc_us=%" PRIu64 " gpu_us=0 mode=ca wake_us=%" PRId64
                " zc_dt_us=%" PRIu64 " zc2c_us=%" PRId64 "\n",
                seq, wakeSrc, qatomic_read(&cocoa_window_visible_atomic),
                endUs - t0_us, wake_us, zc_dt_us, zc2c_us);
    }
}

- (void) presentIosurfaceForce:(BOOL)force
{
    if ([NSThread isMainThread]) {
        [self syncMetalGeometrySnapshotOnMain];
        if (force) {
            [self presentIosurfaceLayerOnMainForce:YES
                                           wakeSrc:4
                                            wakeNs:cocoa_now_ns()];
            return;
        }
    }
    cocoa_iosurf_schedule_present_src(force ? true : false, force ? 4 : 3);
}

/* Native macOS Finder file drag-and-drop -> qemu-vdagent (VD_AGENT_FILE_XFER) */
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender
{
    NSPasteboard *pb = [sender draggingPasteboard];
    if ([pb canReadObjectForClasses:@[[NSURL class]]
                            options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}]) {
        return NSDragOperationCopy;
    }
    return NSDragOperationNone;
}

- (NSDragOperation)draggingUpdated:(id<NSDraggingInfo>)sender
{
    return [self draggingEntered:sender];
}

- (BOOL)prepareForDragOperation:(id<NSDraggingInfo>)sender
{
    return [self draggingEntered:sender] == NSDragOperationCopy;
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender
{
    NSPasteboard *pb = [sender draggingPasteboard];
    NSArray<NSURL *> *urls =
        [pb readObjectsForClasses:@[[NSURL class]]
                          options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    if (!urls || [urls count] == 0) {
        return NO;
    }

    __block BOOL queuedAny = NO;
    with_bql(^{
        for (NSURL *url in urls) {
            if (![url isFileURL]) {
                continue;
            }
            const char *path = [[url path] fileSystemRepresentation];
            if (path && path[0]) {
                int rc = qemu_vdagent_send_file(path);
                if (rc == 0) {
                    queuedAny = YES;
                } else if (rc != -EISDIR) {
                    COCOA_DEBUG("cocoa drop file failed path=%s rc=%d\n",
                                path, rc);
                }
            }
        }
    });
    return queuedAny;
}

- (void) setFullGrab:(id)sender
{
    COCOA_DEBUG("QemuCocoaView: setFullGrab\n");

    CGEventMask mask = CGEventMaskBit(kCGEventKeyDown) | CGEventMaskBit(kCGEventKeyUp) | CGEventMaskBit(kCGEventFlagsChanged);
    eventsTap = CGEventTapCreate(kCGHIDEventTap, kCGHeadInsertEventTap, kCGEventTapOptionDefault,
                                 mask, handleTapEvent, self);
    if (!eventsTap) {
        warn_report("Could not create event tap, system key combos will not be captured.\n");
        return;
    } else {
        COCOA_DEBUG("Global events tap created! Will capture system key combos.\n");
    }

    CFRunLoopRef runLoop = CFRunLoopGetCurrent();
    if (!runLoop) {
        warn_report("Could not obtain current CF RunLoop, system key combos will not be captured.\n");
        return;
    }

    CFRunLoopSourceRef tapEventsSrc = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, eventsTap, 0);
    if (!tapEventsSrc ) {
        warn_report("Could not obtain current CF RunLoop, system key combos will not be captured.\n");
        return;
    }

    CFRunLoopAddSource(runLoop, tapEventsSrc, kCFRunLoopDefaultMode);
    CFRelease(tapEventsSrc);
}

- (void) toggleKey: (unsigned int)keycode {
    qkbd_state_key_event(kbd, keycode, !qkbd_state_key_get(kbd, keycode));
}

// Does the work of sending input to the monitor
- (void) handleMonitorInput:(NSEvent *)event
{
    int keysym = 0;
    int control_key = 0;

    // if the control key is down
    if ([event modifierFlags] & NSEventModifierFlagControl) {
        control_key = 1;
    }

    /* translates Macintosh keycodes to QEMU's keysym */

    static const int without_control_translation[] = {
        [0 ... 0xff] = 0,   // invalid key

        [kVK_UpArrow]       = QEMU_KEY_UP,
        [kVK_DownArrow]     = QEMU_KEY_DOWN,
        [kVK_RightArrow]    = QEMU_KEY_RIGHT,
        [kVK_LeftArrow]     = QEMU_KEY_LEFT,
        [kVK_Home]          = QEMU_KEY_HOME,
        [kVK_End]           = QEMU_KEY_END,
        [kVK_PageUp]        = QEMU_KEY_PAGEUP,
        [kVK_PageDown]      = QEMU_KEY_PAGEDOWN,
        [kVK_ForwardDelete] = QEMU_KEY_DELETE,
        [kVK_Delete]        = QEMU_KEY_BACKSPACE,
    };

    static const int with_control_translation[] = {
        [0 ... 0xff] = 0,   // invalid key

        [kVK_UpArrow]       = QEMU_KEY_CTRL_UP,
        [kVK_DownArrow]     = QEMU_KEY_CTRL_DOWN,
        [kVK_RightArrow]    = QEMU_KEY_CTRL_RIGHT,
        [kVK_LeftArrow]     = QEMU_KEY_CTRL_LEFT,
        [kVK_Home]          = QEMU_KEY_CTRL_HOME,
        [kVK_End]           = QEMU_KEY_CTRL_END,
        [kVK_PageUp]        = QEMU_KEY_CTRL_PAGEUP,
        [kVK_PageDown]      = QEMU_KEY_CTRL_PAGEDOWN,
    };

    if (control_key != 0) { /* If the control key is being used */
        if ([event keyCode] < ARRAY_SIZE(with_control_translation)) {
            keysym = with_control_translation[[event keyCode]];
        }
    } else {
        if ([event keyCode] < ARRAY_SIZE(without_control_translation)) {
            keysym = without_control_translation[[event keyCode]];
        }
    }

    // if not a key that needs translating
    if (keysym == 0) {
        NSString *ks = [event characters];
        if ([ks length] > 0) {
            keysym = [ks characterAtIndex:0];
        }
    }

    if (keysym) {
        QemuTextConsole *con = QEMU_TEXT_CONSOLE(dcl.con);
        qemu_text_console_put_keysym(con, keysym);
    }
}

- (bool) handleEvent:(NSEvent *)event
{
    NSEventType type = [event type];
    NSUInteger mods = [event modifierFlags] &
                      (NSEventModifierFlagCapsLock |
                       NSEventModifierFlagShift |
                       NSEventModifierFlagControl |
                       NSEventModifierFlagOption |
                       NSEventModifierFlagCommand);

    switch (type) {
    case NSEventTypeKeyDown:
        if ((mods & (NSEventModifierFlagCommand |
                     NSEventModifierFlagControl |
                     NSEventModifierFlagShift)) != 0) {
            cocoa_clipboard_poll_main();
        }
        lastSyncedModifiers = mods;
        return bool_with_bql(^{
            return [self handleEventLocked:event];
        });
    case NSEventTypeFlagsChanged:
    case NSEventTypeKeyUp:
    case NSEventTypeScrollWheel:
        lastSyncedModifiers = mods;
        return bool_with_bql(^{
            return [self handleEventLocked:event];
        });
    default:
        /*
         * Fast-path out of QemuApplication:sendEvent: without acquiring BQL on
         * high-rate pointer motion (120-1000 Hz mouseMoved/mouseDragged), only
         * entering handleEventLocked: if a modifier state changed out-of-band.
         */
        if (mods == lastSyncedModifiers) {
            return false;
        }
        lastSyncedModifiers = mods;
        return bool_with_bql(^{
            return [self handleEventLocked:event];
        });
    }
}

- (bool) handleEventLocked:(NSEvent *)event
{
    /* Return true if we handled the event, false if it should be given to OSX */
    COCOA_DEBUG("QemuCocoaView: handleEvent\n");
    cocoa_note_input_activity();
    InputButton button;
    unsigned int keycode;
    NSUInteger modifiers = [event modifierFlags];

    /*
     * Check -[NSEvent modifierFlags] here.
     *
     * There is a NSEventType for an event notifying the change of
     * -[NSEvent modifierFlags], NSEventTypeFlagsChanged but these operations
     * are performed for any events because a modifier state may change while
     * the application is inactive (i.e. no events fire) and we don't want to
     * wait for another modifier state change to detect such a change.
     *
     * NSEventModifierFlagCapsLock requires a special treatment. The other flags
     * are handled in similar manners.
     *
     * NSEventModifierFlagCapsLock
     * ---------------------------
     *
     * If CapsLock state is changed, "up" and "down" events will be fired in
     * sequence, effectively updates CapsLock state on the guest.
     *
     * The other flags
     * ---------------
     *
     * If a flag is not set, fire "up" events for all keys which correspond to
     * the flag. Note that "down" events are not fired here because the flags
     * checked here do not tell what exact keys are down.
     *
     * If one of the keys corresponding to a flag is down, we rely on
     * -[NSEvent keyCode] of an event whose -[NSEvent type] is
     * NSEventTypeFlagsChanged to know the exact key which is down, which has
     * the following two downsides:
     * - It does not work when the application is inactive as described above.
     * - It malfactions *after* the modifier state is changed while the
     *   application is inactive. It is because -[NSEvent keyCode] does not tell
     *   if the key is up or down, and requires to infer the current state from
     *   the previous state. It is still possible to fix such a malfanction by
     *   completely leaving your hands from the keyboard, which hopefully makes
     *   this implementation usable enough.
     */
    if (!!(modifiers & NSEventModifierFlagCapsLock) !=
        qkbd_state_modifier_get(kbd, QKBD_MOD_CAPSLOCK)) {
        qkbd_state_key_event(kbd, KEY_CAPSLOCK, true);
        qkbd_state_key_event(kbd, KEY_CAPSLOCK, false);
    }

    if (!(modifiers & NSEventModifierFlagShift)) {
        qkbd_state_key_event(kbd, KEY_LEFTSHIFT, false);
        qkbd_state_key_event(kbd, KEY_RIGHTSHIFT, false);
    }
    if (!(modifiers & NSEventModifierFlagControl)) {
        qkbd_state_key_event(kbd, KEY_LEFTCTRL, false);
        qkbd_state_key_event(kbd, KEY_RIGHTCTRL, false);
    }
    if (!(modifiers & NSEventModifierFlagOption)) {
        if (swap_opt_cmd) {
            qkbd_state_key_event(kbd, KEY_LEFTMETA, false);
            qkbd_state_key_event(kbd, KEY_RIGHTMETA, false);
        } else {
            qkbd_state_key_event(kbd, KEY_LEFTALT, false);
            qkbd_state_key_event(kbd, KEY_RIGHTALT, false);
        }
    }
    if (!(modifiers & NSEventModifierFlagCommand)) {
        if (swap_opt_cmd) {
            qkbd_state_key_event(kbd, KEY_LEFTALT, false);
            qkbd_state_key_event(kbd, KEY_RIGHTALT, false);
        } else {
            qkbd_state_key_event(kbd, KEY_LEFTMETA, false);
            qkbd_state_key_event(kbd, KEY_RIGHTMETA, false);
        }
    }

    switch ([event type]) {
        case NSEventTypeFlagsChanged:
            switch ([event keyCode]) {
                case kVK_Shift:
                    if (!!(modifiers & NSEventModifierFlagShift)) {
                        [self toggleKey:KEY_LEFTSHIFT];
                    }
                    break;

                case kVK_RightShift:
                    if (!!(modifiers & NSEventModifierFlagShift)) {
                        [self toggleKey:KEY_RIGHTSHIFT];
                    }
                    break;

                case kVK_Control:
                    if (!!(modifiers & NSEventModifierFlagControl)) {
                        [self toggleKey:KEY_LEFTCTRL];
                    }
                    break;

                case kVK_RightControl:
                    if (!!(modifiers & NSEventModifierFlagControl)) {
                        [self toggleKey:KEY_RIGHTCTRL];
                    }
                    break;

                case kVK_Option:
                    if (!!(modifiers & NSEventModifierFlagOption)) {
                        if (swap_opt_cmd) {
                            [self toggleKey:KEY_LEFTMETA];
                        } else {
                            [self toggleKey:KEY_LEFTALT];
                        }
                    }
                    break;

                case kVK_RightOption:
                    if (!!(modifiers & NSEventModifierFlagOption)) {
                        if (swap_opt_cmd) {
                            [self toggleKey:KEY_RIGHTMETA];
                        } else {
                            [self toggleKey:KEY_RIGHTALT];
                        }
                    }
                    break;

                /* Don't pass command key changes to guest unless mouse is grabbed */
                case kVK_Command:
                    if (isMouseGrabbed &&
                        !!(modifiers & NSEventModifierFlagCommand) &&
                        left_command_key_enabled) {
                        if (swap_opt_cmd) {
                            [self toggleKey:KEY_LEFTALT];
                        } else {
                            [self toggleKey:KEY_LEFTMETA];
                        }
                    }
                    break;

                case kVK_RightCommand:
                    if (isMouseGrabbed &&
                        !!(modifiers & NSEventModifierFlagCommand)) {
                        if (swap_opt_cmd) {
                            [self toggleKey:KEY_RIGHTALT];
                        } else {
                            [self toggleKey:KEY_RIGHTMETA];
                        }
                    }
                    break;
            }
            return true;
        case NSEventTypeKeyDown:
            keycode = cocoa_keycode_to_linux([event keyCode]);

            // forward command key combos to the host UI unless the mouse is grabbed
            if (!isMouseGrabbed && ([event modifierFlags] & NSEventModifierFlagCommand)) {
                return false;
            }

            // default

            // handle control + alt Key Combos (ctrl+alt+[1..9,g] is reserved for QEMU)
            if (([event modifierFlags] & NSEventModifierFlagControl) && ([event modifierFlags] & NSEventModifierFlagOption)) {
                NSString *keychar = [event charactersIgnoringModifiers];
                if ([keychar length] == 1) {
                    char key = [keychar characterAtIndex:0];
                    switch (key) {

                        // enable graphic console
                        case '1' ... '9':
                            [self selectConsoleLocked:key - '0' - 1]; /* ascii math */
                            return true;

                        // release the mouse grab
                        case 'g':
                            [self ungrabMouse];
                            return true;

                        // reset window size to guest resolution (matches SDL2 Ctrl+Alt+0)
                        case '0':
                            [self resetWindowSize];
                            return true;
                    }
                }
            }

            if (qemu_console_is_graphic(dcl.con)) {
                qkbd_state_key_event(kbd, keycode, true);
            } else {
                [self handleMonitorInput: event];
            }
            return true;
        case NSEventTypeKeyUp:
            keycode = cocoa_keycode_to_linux([event keyCode]);

            // don't pass the guest a spurious key-up if we treated this
            // command-key combo as a host UI action
            if (!isMouseGrabbed && ([event modifierFlags] & NSEventModifierFlagCommand)) {
                return true;
            }

            if (qemu_console_is_graphic(dcl.con)) {
                qkbd_state_key_event(kbd, keycode, false);
            }
            return true;
        case NSEventTypeScrollWheel:
            /*
             * Send wheel events to the guest regardless of window focus.
             * This is in-line with standard Mac OS X UI behaviour.
             */

            /* Determine if this is a scroll up or scroll down event */
            if ([event deltaY] != 0) {
                button = ([event deltaY] > 0) ?
                    INPUT_BUTTON_WHEEL_UP : INPUT_BUTTON_WHEEL_DOWN;
            } else if ([event deltaX] != 0) {
                button = ([event deltaX] > 0) ?
                    INPUT_BUTTON_WHEEL_LEFT : INPUT_BUTTON_WHEEL_RIGHT;
            } else {
                /*
                 * We shouldn't have got a scroll event when deltaY and delta Y
                 * are zero, hence no harm in dropping the event
                 */
                return true;
            }

            qemu_input_queue_btn(dcl.con, button, true);
            qemu_input_event_sync();
            qemu_input_queue_btn(dcl.con, button, false);
            qemu_input_event_sync();

            return true;
        default:
            return false;
    }
}

- (bool) computeAbsMouseEvent:(NSEvent *)event
                            x:(int *)ixOut y:(int *)iyOut
                         maxX:(int *)maxXOut maxY:(int *)maxYOut
{
    NSRect bounds = [self bounds];
    if (bounds.size.width <= 0 || bounds.size.height <= 0 ||
        screen.width <= 0 || screen.height <= 0) {
        return false;
    }
    /*
     * Convert from window coordinates directly into view bounds so non-zero
     * view origins (e.g. fullscreen letterboxing) and independent X/Y
     * window-to-guest aspect ratios map pixel-accurately onto the guest screen.
     * Origin for Cocoa view coordinates is bottom-left, not top-left.
     */
    NSPoint p = [self convertPoint:[event locationInWindow] fromView:nil];
    CGFloat gx = (p.x - bounds.origin.x) *
                 ((CGFloat)screen.width / bounds.size.width);
    CGFloat gy = (CGFloat)screen.height -
                 (p.y - bounds.origin.y) *
                 ((CGFloat)screen.height / bounds.size.height);
    int max_x = MAX(screen.width - 1, 1);
    int max_y = MAX(screen.height - 1, 1);
    *ixOut = (int)llround(fmax(0.0, fmin(gx, (CGFloat)max_x)));
    *iyOut = (int)llround(fmax(0.0, fmin(gy, (CGFloat)max_y)));
    *maxXOut = max_x;
    *maxYOut = max_y;
    return true;
}

- (void) queueMousePositionLocked:(NSEvent *)event
{
    if (isAbsoluteEnabled) {
        int ix = 0, iy = 0, max_x = 1, max_y = 1;
        if ([self computeAbsMouseEvent:event x:&ix y:&iy maxX:&max_x maxY:&max_y]) {
            qemu_input_queue_abs(dcl.con, INPUT_AXIS_X, ix, 0, max_x);
            qemu_input_queue_abs(dcl.con, INPUT_AXIS_Y, iy, 0, max_y);
        }
    } else {
        qemu_input_queue_rel(dcl.con, INPUT_AXIS_X, [event deltaX]);
        qemu_input_queue_rel(dcl.con, INPUT_AXIS_Y, [event deltaY]);
    }
}

- (void) handleMouseEvent:(NSEvent *)event button:(InputButton)button down:(bool)down
{
    if (!isMouseGrabbed) {
        return;
    }
    cocoa_note_input_activity();

    with_bql(^{
        cocoa_mouse_clear_pending();
        [self queueMousePositionLocked:event];
        qemu_input_queue_btn(dcl.con, button, down);
        qemu_input_event_sync();
    });
}

- (void) handleMouseEvent:(NSEvent *)event
{
    if (!isMouseGrabbed) {
        return;
    }
    cocoa_note_input_activity();

    /*
     * Never block the AppKit main thread on BQL for high-rate pointer motion:
     * coalesce the latest absolute coordinate (or accumulate relative deltas)
     * under cocoa_mouse_lock and wake the QEMU I/O BH immediately.
     */
    if (cocoa_mouse_bh_ready) {
        if (isAbsoluteEnabled) {
            int ix = 0, iy = 0, max_x = 1, max_y = 1;
            if (![self computeAbsMouseEvent:event x:&ix y:&iy
                                       maxX:&max_x maxY:&max_y]) {
                return;
            }
            qemu_mutex_lock(&cocoa_mouse_lock);
            cocoa_pending_mouse.has_abs = true;
            cocoa_pending_mouse.abs_x = ix;
            cocoa_pending_mouse.abs_y = iy;
            cocoa_pending_mouse.abs_max_x = max_x;
            cocoa_pending_mouse.abs_max_y = max_y;
            qemu_mutex_unlock(&cocoa_mouse_lock);
        } else {
            int dx = (int)llround([event deltaX]);
            int dy = (int)llround([event deltaY]);
            if (dx == 0 && dy == 0) {
                return;
            }
            qemu_mutex_lock(&cocoa_mouse_lock);
            cocoa_pending_mouse.has_rel = true;
            cocoa_pending_mouse.rel_dx += dx;
            cocoa_pending_mouse.rel_dy += dy;
            qemu_mutex_unlock(&cocoa_mouse_lock);
        }
        qemu_bh_schedule(cocoa_mouse_bh);
        return;
    }

    with_bql(^{
        [self queueMousePositionLocked:event];
        qemu_input_event_sync();
    });
}

- (void) mouseExited:(NSEvent *)event
{
    if (isAbsoluteEnabled && isMouseGrabbed &&
        [NSEvent pressedMouseButtons] == 0) {
        [self ungrabMouse];
    }
}

- (void) mouseEntered:(NSEvent *)event
{
    cocoa_note_input_activity();
    cocoa_clipboard_poll_main();
    if (isAbsoluteEnabled && !isMouseGrabbed) {
        [self grabMouse];
    } else if ([self usesNativeHostCursor]) {
        [self applyNativeCursorState];
    }
}

- (void) mouseMoved:(NSEvent *)event
{
    if (isAbsoluteEnabled && !isMouseGrabbed && !cocoa_no_activate_enabled() &&
        [[self window] isKeyWindow]) {
        NSPoint p = [self convertPoint:[event locationInWindow] fromView:nil];
        if (NSPointInRect(p, [self bounds])) {
            [self grabMouse];
        }
    }
    [self handleMouseEvent:event];
}

- (void) mouseDown:(NSEvent *)event
{
    [self handleMouseEvent:event button:INPUT_BUTTON_LEFT down:true];
}

- (void) rightMouseDown:(NSEvent *)event
{
    cocoa_clipboard_poll_main();
    [self handleMouseEvent:event button:INPUT_BUTTON_RIGHT down:true];
}

- (void) otherMouseDown:(NSEvent *)event
{
    [self handleMouseEvent:event button:INPUT_BUTTON_MIDDLE down:true];
}

- (void) mouseDragged:(NSEvent *)event
{
    [self handleMouseEvent:event];
}

- (void) rightMouseDragged:(NSEvent *)event
{
    [self handleMouseEvent:event];
}

- (void) otherMouseDragged:(NSEvent *)event
{
    [self handleMouseEvent:event];
}

- (void) mouseUp:(NSEvent *)event
{
    if (!isMouseGrabbed) {
        [self grabMouse];
    }

    [self handleMouseEvent:event button:INPUT_BUTTON_LEFT down:false];
    if (isAbsoluteEnabled && isMouseGrabbed &&
        [NSEvent pressedMouseButtons] == 0 && ![self isPointerInsideView]) {
        [self ungrabMouse];
    }
}

- (void) rightMouseUp:(NSEvent *)event
{
    [self handleMouseEvent:event button:INPUT_BUTTON_RIGHT down:false];
    if (isAbsoluteEnabled && isMouseGrabbed &&
        [NSEvent pressedMouseButtons] == 0 && ![self isPointerInsideView]) {
        [self ungrabMouse];
    }
}

- (void) otherMouseUp:(NSEvent *)event
{
    [self handleMouseEvent:event button:INPUT_BUTTON_MIDDLE down:false];
    if (isAbsoluteEnabled && isMouseGrabbed &&
        [NSEvent pressedMouseButtons] == 0 && ![self isPointerInsideView]) {
        [self ungrabMouse];
    }
}

- (void) grabMouse
{
    COCOA_DEBUG("QemuCocoaView: grabMouse\n");

    if ([self usesNativeHostCursor]) {
        /*
         * Seamless absolute mode: keep macOS hardware NSCursor visible (0 ms
         * ProMotion latency) and let resetCursorRects / applyNativeCursorState
         * display the guest's cursor bitmap while cursorLayer remains hidden.
         */
        [self unhideCursor];
        CGAssociateMouseAndMouseCursorPosition(TRUE);
        isMouseGrabbed = TRUE;
        [self applyNativeCursorState];
        return;
    }

    if (qemu_name)
        [[self window] setTitle:[NSString stringWithFormat:@"QEMU %s - (Press  " UC_CTRL_KEY " " UC_ALT_KEY " G  to release Mouse)", qemu_name]];
    else
        [[self window] setTitle:@"QEMU - (Press  " UC_CTRL_KEY " " UC_ALT_KEY " G  to release Mouse)"];
    [self hideCursor];
    CGAssociateMouseAndMouseCursorPosition(isAbsoluteEnabled);
    isMouseGrabbed = TRUE; // while isMouseGrabbed = TRUE, QemuCocoaApp sends all events to [cocoaView handleEvent:]
}

- (void) ungrabMouse
{
    COCOA_DEBUG("QemuCocoaView: ungrabMouse\n");

    if (![self usesNativeHostCursor]) {
        if (qemu_name)
            [[self window] setTitle:[NSString stringWithFormat:@"QEMU %s", qemu_name]];
        else
            [[self window] setTitle:@"QEMU"];
    }
    [self unhideCursor];
    CGAssociateMouseAndMouseCursorPosition(TRUE);
    cocoa_mouse_clear_pending();
    isMouseGrabbed = FALSE;
    [self raiseAllButtons];
}

- (void) notifyMouseModeChange {
    bool tIsAbsoluteEnabled = bool_with_bql(^{
        return qemu_input_is_absolute(dcl.con);
    });

    if (tIsAbsoluteEnabled == isAbsoluteEnabled) {
        return;
    }

    isAbsoluteEnabled = tIsAbsoluteEnabled;

    if (isAbsoluteEnabled) {
        if (qemu_name) {
            [[self window] setTitle:[NSString stringWithFormat:@"QEMU %s", qemu_name]];
        } else {
            [[self window] setTitle:@"QEMU"];
        }
        [self unhideCursor];
        CGAssociateMouseAndMouseCursorPosition(TRUE);
        [self rebuildNativeCursorIfNeeded:NO];
        [self applyNativeCursorState];
        if (!isMouseGrabbed && !cocoa_no_activate_enabled() &&
            [[self window] isKeyWindow] && [self isPointerInsideView]) {
            [self grabMouse];
        }
    } else {
        if (isMouseGrabbed) {
            [self ungrabMouse];
        }
        [self updateFallbackCursorLayer];
        [self applyNativeCursorState];
    }
}
- (BOOL) isMouseGrabbed {return isMouseGrabbed;}
- (QEMUScreen) gscreen {return screen;}

/*
 * Makes the target think all down keys are being released.
 * This prevents a stuck key problem, since we will not see
 * key up events for those keys after we have lost focus.
 */
- (void) raiseAllKeys
{
    with_bql(^{
        qkbd_state_lift_all_keys(kbd);
    });
}

- (void) raiseAllButtons
{
    with_bql(^{
        qemu_input_queue_btn(dcl.con, INPUT_BUTTON_LEFT, false);
        qemu_input_queue_btn(dcl.con, INPUT_BUTTON_RIGHT, false);
        qemu_input_queue_btn(dcl.con, INPUT_BUTTON_MIDDLE, false);
    });
}
@end



/*
 ------------------------------------------------------
    QemuCocoaWindow (optional peek override for unoccluded testing)
 ------------------------------------------------------
*/
@interface QemuCocoaWindow : NSWindow
@end

@implementation QemuCocoaWindow
- (NSRect)constrainFrameRect:(NSRect)frameRect toScreen:(NSScreen *)screen
{
    if (g_strcmp0(getenv("VMVGA_TEST_PEEK"), "1") == 0) {
        return frameRect;
    }
    return [super constrainFrameRect:frameRect toScreen:screen];
}
@end

/*
 ------------------------------------------------------
    QemuCocoaAppController
 ------------------------------------------------------
*/
@interface QemuCocoaAppController : NSObject
                                       <NSWindowDelegate, NSApplicationDelegate>
{
}
- (void)doToggleFullScreen:(id)sender;
- (void)showQEMUDoc:(id)sender;
- (void)zoomToFit:(id) sender;
- (void)resetWindowSize:(id)sender;
- (void)displayConsole:(id)sender;
- (void)pauseQEMU:(id)sender;
- (void)resumeQEMU:(id)sender;
- (void)displayPause;
- (void)removePause;
- (void)restartQEMU:(id)sender;
- (void)powerDownQEMU:(id)sender;
- (void)ejectDeviceMedia:(id)sender;
- (void)changeDeviceMedia:(id)sender;
- (BOOL)verifyQuit;
- (void)openDocumentation:(NSString *)filename;
- (IBAction) do_about_menu_item: (id) sender;
- (void)adjustSpeed:(id)sender;
@end

static void cocoa_apply_window_power_state_on_main(NSWindow *win,
                                                   bool focus_override_valid,
                                                   bool focus_override,
                                                   bool force_hidden,
                                                   bool allow_present)
{
    bool prev_visible = qatomic_read(&cocoa_window_visible_atomic) != 0;
    bool prev_focused = qemu_host_focus_is_active();
    bool visible = !force_hidden && win != nil && ![win isMiniaturized] &&
                   (([win occlusionState] & NSWindowOcclusionStateVisible) != 0);
    bool focused;

    if (!visible || cocoa_no_activate_enabled()) {
        focused = false;
    } else if (focus_override_valid) {
        focused = focus_override;
    } else {
        focused = [NSApp isActive] && [win isKeyWindow];
    }

    qatomic_set(&cocoa_window_visible_atomic, visible ? 1u : 0u);
    qemu_metal_zc_set_visible(visible);
    qemu_host_focus_set(focused);
    cocoa_update_task_foreground_policy(cocoa_want_app_nap_assertion());
    cocoa_sync_app_nap_activity_on_main();

    if (!visible && prev_visible) {
        if (qatomic_read(&cocoa_vsync_started)) {
            cocoa_vsync_apply_state_async(false);
        }
        cocoa_schedule_dcl_policy_update();
    } else if (visible && !prev_visible) {
        cocoa_schedule_dcl_policy_update();
        if (allow_present && cocoaView != nil) {
            [cocoaView presentIosurfaceForce:YES];
            if (![cocoaView isIosurfaceActive]) {
                [cocoaView setNeedsDisplay:YES];
            }
        }
    } else if (focused != prev_focused) {
        cocoa_schedule_dcl_policy_update();
    }
}

@implementation QemuCocoaAppController
- (id)initWithInitialResizable:(BOOL)resizable
{
    NSWindow *window;

    COCOA_DEBUG("QemuCocoaAppController: init\n");

    self = [super init];
    if (self) {

        // create a view and add it to the window
        /* Size in host points, not Retina pixels. Leave room for host chrome. */
        NSSize available = [[NSScreen mainScreen] visibleFrame].size;
        CGFloat initialWidth = MIN(1280., floor(available.width * .85));
        CGFloat initialHeight = MIN(800., floor(available.height * .85));
        cocoaView = [[QemuCocoaView alloc] initWithFrame:
            NSMakeRect(0., 0., MAX(320., initialWidth), MAX(240., initialHeight))];
        if(!cocoaView) {
            error_report("(cocoa) can't create a view");
            exit(1);
        }

        // create a window
        window = [[QemuCocoaWindow alloc] initWithContentRect:[cocoaView frame]
            styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskClosable|
                      (resizable ? NSWindowStyleMaskResizable : 0)
            backing:NSBackingStoreBuffered defer:NO];
        if(!window) {
            error_report("(cocoa) can't create window");
            exit(1);
        }
        [window setAcceptsMouseMovedEvents:YES];
        [window setCollectionBehavior:NSWindowCollectionBehaviorFullScreenPrimary];
        [window setTitle:qemu_name ? [NSString stringWithFormat:@"QEMU %s", qemu_name] : @"QEMU"];
        [window setContentView:cocoaView];
        if (cocoa_no_activate_enabled()) {
            [window center];
            if (g_strcmp0(getenv("VMVGA_TEST_PEEK"), "1") == 0) {
                [window setFrameOrigin:NSMakePoint(0, 0)];
            }
            [window orderBack:self];
        } else {
            [window makeKeyAndOrderFront:self];
            [window center];
        }
        [window setDelegate: self];
        cocoa_apply_window_power_state_on_main(window,
                                               true,
                                               !cocoa_no_activate_enabled(),
                                               false,
                                               false);

        /* Used for displaying pause on the screen */
        pauseLabel = [NSTextField new];
        [pauseLabel setBezeled:YES];
        [pauseLabel setDrawsBackground:YES];
        [pauseLabel setBackgroundColor: [NSColor whiteColor]];
        [pauseLabel setEditable:NO];
        [pauseLabel setSelectable:NO];
        [pauseLabel setStringValue: @"Paused"];
        [pauseLabel setFont: [NSFont fontWithName: @"Helvetica" size: 90]];
        [pauseLabel setTextColor: [NSColor blackColor]];
        [pauseLabel sizeToFit];
    }
    return self;
}

- (void) dealloc
{
    COCOA_DEBUG("QemuCocoaAppController: dealloc\n");

    [cocoaView release];

    [super dealloc];
}

- (void)applicationDidFinishLaunching: (NSNotification *) note
{
    COCOA_DEBUG("QemuCocoaAppController: applicationDidFinishLaunching\n");
    allow_events = true;
}

- (void)applicationWillTerminate:(NSNotification *)aNotification
{
    COCOA_DEBUG("QemuCocoaAppController: applicationWillTerminate\n");

    with_bql(^{
        shutdown_action = SHUTDOWN_ACTION_POWEROFF;
        qemu_system_shutdown_request(SHUTDOWN_CAUSE_HOST_UI);
    });

    /*
     * Sleep here, because returning will cause OSX to kill us
     * immediately; the QEMU main loop will handle the shutdown
     * request and terminate the process.
     */
    [NSThread sleepForTimeInterval:INFINITY];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)theApplication
{
    return YES;
}

- (NSApplicationTerminateReply)applicationShouldTerminate:
                                                         (NSApplication *)sender
{
    COCOA_DEBUG("QemuCocoaAppController: applicationShouldTerminate\n");
    return [self verifyQuit];
}

/* Also handle Dock drop / kAEOpenDocuments AppleEvents -> qemu-vdagent */
- (void)application:(NSApplication *)sender openFiles:(NSArray<NSString *> *)filenames
{
    if (!allow_events) {
        [sender replyToOpenOrPrint:NSApplicationDelegateReplySuccess];
        return;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    __block BOOL queuedAny = NO;
    with_bql(^{
        for (NSString *file in filenames) {
            if (![file hasPrefix:@"/"] || ![fm fileExistsAtPath:file]) {
                continue;
            }
            const char *path = [file fileSystemRepresentation];
            if (path && path[0]) {
                int rc = qemu_vdagent_send_file(path);
                if (rc == 0) {
                    queuedAny = YES;
                } else if (rc != -EISDIR) {
                    COCOA_DEBUG("cocoa openFiles failed path=%s rc=%d\n",
                                path, rc);
                }
            }
        }
    });
    [sender replyToOpenOrPrint:queuedAny ? NSApplicationDelegateReplySuccess
                                         : NSApplicationDelegateReplyFailure];
}

- (void)windowDidChangeOcclusionState:(NSNotification *)notification
{
    (void)notification;
    NSWindow *win = [cocoaView window];
    if (win) {
        cocoa_apply_window_power_state_on_main(win, false, false, false, true);
    }
}

- (void)windowDidMiniaturize:(NSNotification *)notification
{
    (void)notification;
    NSWindow *win = [cocoaView window];
    cocoa_apply_window_power_state_on_main(win, true, false, true, false);
}

- (void)windowDidDeminiaturize:(NSNotification *)notification
{
    (void)notification;
    NSWindow *win = [cocoaView window];
    cocoa_apply_window_power_state_on_main(win, false, false, false, true);
}

- (void)windowDidChangeScreen:(NSNotification *)notification
{
    NSWindow *win = [cocoaView window];
    NSScreen *scr = win ? [win screen] : nil;
    cocoa_apply_screen_refresh_on_main(scr);
    if (win && (([win styleMask] & NSWindowStyleMaskFullScreen) ||
                [cocoaView hasUserResized])) {
        [cocoaView scheduleDynamicResize];
    } else {
        [cocoaView resizeWindow];
    }
    [cocoaView updateBounds];
    [cocoaView presentIosurfaceForce:YES];
}

- (void)applicationDidChangeScreenParameters:(NSNotification *)notification
{
    NSWindow *win = [cocoaView window];
    NSScreen *scr = win ? [win screen] : [NSScreen mainScreen];
    cocoa_apply_screen_refresh_on_main(scr);
}

- (void)windowDidChangeBackingProperties:(NSNotification *)notification
{
    NSWindow *win = [cocoaView window];
    if (win && (([win styleMask] & NSWindowStyleMaskFullScreen) ||
                [cocoaView hasUserResized])) {
        [cocoaView scheduleDynamicResize];
    } else {
        [cocoaView resizeWindow];
    }
    [cocoaView updateBounds];
    [cocoaView presentIosurfaceForce:YES];
}

- (void)windowDidEnterFullScreen:(NSNotification *)notification
{
    [cocoaView captureUserResizedBeforeFullScreen];
    [cocoaView grabMouse];
    [cocoaView updateBounds];
    [cocoaView scheduleDynamicResizeWithDelay:0.1];
    [cocoaView presentIosurfaceForce:YES];
}

- (void)windowDidExitFullScreen:(NSNotification *)notification
{
    [cocoaView restoreUserResizedAfterFullScreen];
    [cocoaView resizeWindow];
    [cocoaView updateBounds];
    [cocoaView ungrabMouse];
    if ([cocoaView hasUserResized]) {
        [cocoaView scheduleDynamicResizeWithDelay:0.1];
    }
    [cocoaView presentIosurfaceForce:YES];
}

- (void)windowDidResize:(NSNotification *)notification
{
    NSWindow *win = [notification object];
    [cocoaView updateBounds];
    [cocoaView scheduleDynamicResize];
    if (win && [win inLiveResize] && [cocoaView isIosurfaceActive]) {
        [cocoaView syncMetalLayerFrameForLiveResize];
    } else {
        [cocoaView presentIosurfaceForce:YES];
    }
}

- (void)windowDidEndLiveResize:(NSNotification *)notification
{
    [cocoaView updateBounds];
    [cocoaView scheduleDynamicResizeWithDelay:0.05];
    if ([cocoaView isIosurfaceActive]) {
        [cocoaView presentIosurfaceForce:YES];
    } else {
        [cocoaView presentIosurfaceForce:YES];
        if (![cocoaView isIosurfaceActive]) {
            [cocoaView setNeedsDisplay:YES];
        }
    }
}

- (void)windowDidBecomeKey:(NSNotification *)notification
{
    cocoa_apply_window_power_state_on_main([cocoaView window], true, true,
                                           false, true);
    cocoa_clipboard_poll_main();
    [cocoaView applyNativeCursorState];
    if ([cocoaView usesNativeHostCursor] && ![cocoaView isMouseGrabbed] &&
        !cocoa_no_activate_enabled() && [cocoaView isPointerInsideView]) {
        [cocoaView grabMouse];
    }
}

- (void)applicationDidBecomeActive:(NSNotification *)notification
{
    cocoa_apply_window_power_state_on_main([cocoaView window], true, true,
                                           false, true);
    cocoa_clipboard_poll_main();
}

- (void)applicationDidResignActive:(NSNotification *)notification
{
    cocoa_apply_window_power_state_on_main([cocoaView window], true, false,
                                           false, false);
}

/* Called when the user clicks on a window's close button */
- (BOOL)windowShouldClose:(id)sender
{
    COCOA_DEBUG("QemuCocoaAppController: windowShouldClose\n");
    [NSApp terminate: sender];
    /* If the user allows the application to quit then the call to
     * NSApp terminate will never return. If we get here then the user
     * cancelled the quit, so we should return NO to not permit the
     * closing of this window.
     */
    return NO;
}

- (NSApplicationPresentationOptions) window:(NSWindow *)window
                                     willUseFullScreenPresentationOptions:(NSApplicationPresentationOptions)proposedOptions;

{
    return (proposedOptions & ~(NSApplicationPresentationAutoHideDock | NSApplicationPresentationAutoHideMenuBar)) |
           NSApplicationPresentationHideDock | NSApplicationPresentationHideMenuBar;
}

/*
 * Called when QEMU goes into the background. Note that
 * [-NSWindowDelegate windowDidResignKey:] is used here instead of
 * [-NSApplicationDelegate applicationWillResignActive:] because it cannot
 * detect that the window loses focus when the deck is clicked on macOS 13.2.1.
 */
- (void) windowDidResignKey: (NSNotification *)aNotification
{
    COCOA_DEBUG("%s\n", __func__);
    cocoa_apply_window_power_state_on_main([cocoaView window], true, false,
                                           false, false);
    [cocoaView ungrabMouse];
    [cocoaView raiseAllKeys];
}

/* We abstract the method called by the Enter Fullscreen menu item
 * because Mac OS 10.7 and higher disables it. This is because of the
 * menu item's old selector's name toggleFullScreen:
 */
- (void) doToggleFullScreen:(id)sender
{
    [[cocoaView window] toggleFullScreen:sender];
}

- (void) setFullGrab:(id)sender
{
    COCOA_DEBUG("QemuCocoaAppController: setFullGrab\n");

    [cocoaView setFullGrab:sender];
}

/* Tries to find then open the specified filename */
- (void) openDocumentation: (NSString *) filename
{
    /* Where to look for local files */
    NSString *path_array[] = {@"../share/doc/qemu/", @"../doc/qemu/", @"docs/"};
    NSString *full_file_path;
    NSURL *full_file_url;

    /* iterate thru the possible paths until the file is found */
    int index;
    for (index = 0; index < ARRAY_SIZE(path_array); index++) {
        full_file_path = [[NSBundle mainBundle] executablePath];
        full_file_path = [full_file_path stringByDeletingLastPathComponent];
        full_file_path = [NSString stringWithFormat: @"%@/%@%@", full_file_path,
                          path_array[index], filename];
        full_file_url = [NSURL fileURLWithPath: full_file_path
                                   isDirectory: false];
        if ([[NSWorkspace sharedWorkspace] openURL: full_file_url] == YES) {
            return;
        }
    }

    /* If none of the paths opened a file */
    NSBeep();
    QEMU_Alert(@"Failed to open file");
}

- (void)showQEMUDoc:(id)sender
{
    COCOA_DEBUG("QemuCocoaAppController: showQEMUDoc\n");

    [self openDocumentation: @"index.html"];
}

/* Stretches video to fit host monitor size */
- (void)zoomToFit:(id) sender
{
    NSWindowStyleMask styleMask = [[cocoaView window] styleMask] ^ NSWindowStyleMaskResizable;

    [[cocoaView window] setStyleMask:styleMask];
    [sender setState:styleMask & NSWindowStyleMaskResizable ? NSControlStateValueOn : NSControlStateValueOff];
    [cocoaView resizeWindow];
    [cocoaView presentIosurfaceForce:YES];
}

- (void)resetWindowSize:(id)sender
{
    (void)sender;
    [cocoaView resetWindowSize];
}

- (void)toggleZoomInterpolation:(id) sender
{
    if (zoom_interpolation == kCGInterpolationNone) {
        zoom_interpolation = kCGInterpolationLow;
        [sender setState: NSControlStateValueOn];
    } else {
        zoom_interpolation = kCGInterpolationNone;
        [sender setState: NSControlStateValueOff];
    }
    [cocoaView presentIosurfaceForce:YES];
}

/* Displays the console on the screen */
- (void)displayConsole:(id)sender
{
    with_bql(^{
        [cocoaView selectConsoleLocked:[sender tag]];
    });
}

/* Pause the guest */
- (void)pauseQEMU:(id)sender
{
    with_bql(^{
        qmp_stop(NULL);
    });
    [sender setEnabled: NO];
    [[[sender menu] itemWithTitle: @"Resume"] setEnabled: YES];
    [self displayPause];
}

/* Resume running the guest operating system */
- (void)resumeQEMU:(id) sender
{
    with_bql(^{
        qmp_cont(NULL);
    });
    [sender setEnabled: NO];
    [[[sender menu] itemWithTitle: @"Pause"] setEnabled: YES];
    [self removePause];
}

/* Displays the word pause on the screen */
- (void)displayPause
{
    /* Coordinates have to be calculated each time because the window can change its size */
    int xCoord, yCoord, width, height;
    xCoord = ([cocoaView frame].size.width - [pauseLabel frame].size.width)/2;
    yCoord = [cocoaView frame].size.height - [pauseLabel frame].size.height - ([pauseLabel frame].size.height * .5);
    width = [pauseLabel frame].size.width;
    height = [pauseLabel frame].size.height;
    [pauseLabel setFrame: NSMakeRect(xCoord, yCoord, width, height)];
    [cocoaView addSubview: pauseLabel];
}

/* Removes the word pause from the screen */
- (void)removePause
{
    [pauseLabel removeFromSuperview];
}

/* Restarts QEMU */
- (void)restartQEMU:(id)sender
{
    with_bql(^{
        qmp_system_reset(NULL);
    });
}

/* Powers down QEMU */
- (void)powerDownQEMU:(id)sender
{
    with_bql(^{
        qmp_system_powerdown(NULL);
    });
}

/* Ejects the media.
 * Uses sender's tag to figure out the device to eject.
 */
- (void)ejectDeviceMedia:(id)sender
{
    NSString * drive;
    drive = [sender representedObject];
    if(drive == nil) {
        NSBeep();
        QEMU_Alert(@"Failed to find drive to eject!");
        return;
    }

    __block Error *err = NULL;
    with_bql(^{
        qmp_eject([drive cStringUsingEncoding: NSASCIIStringEncoding],
                  NULL, false, false, &err);
    });
    handleAnyDeviceErrors(err);
}

/* Displays a dialog box asking the user to select an image file to load.
 * Uses sender's represented object value to figure out which drive to use.
 */
- (void)changeDeviceMedia:(id)sender
{
    /* Find the drive name */
    NSString * drive;
    drive = [sender representedObject];
    if(drive == nil) {
        NSBeep();
        QEMU_Alert(@"Could not find drive!");
        return;
    }

    /* Display the file open dialog */
    NSOpenPanel * openPanel;
    openPanel = [NSOpenPanel openPanel];
    [openPanel setCanChooseFiles: YES];
    [openPanel setAllowsMultipleSelection: NO];
    if([openPanel runModal] == NSModalResponseOK) {
        NSString * file = [[[openPanel URLs] objectAtIndex: 0] path];
        if(file == nil) {
            NSBeep();
            QEMU_Alert(@"Failed to convert URL to file path!");
            return;
        }

        __block Error *err = NULL;
        with_bql(^{
            qmp_blockdev_change_medium([drive cStringUsingEncoding:
                                                  NSASCIIStringEncoding],
                                       NULL,
                                       [file cStringUsingEncoding:
                                                 NSASCIIStringEncoding],
                                       "raw",
                                       true, false,
                                       false, 0,
                                       &err);
        });
        handleAnyDeviceErrors(err);
    }
}

/* Verifies if the user really wants to quit */
- (BOOL)verifyQuit
{
    NSAlert *alert = [NSAlert new];
    [alert autorelease];
    [alert setMessageText: @"Are you sure you want to quit QEMU?"];
    [alert addButtonWithTitle: @"Cancel"];
    [alert addButtonWithTitle: @"Quit"];
    if([alert runModal] == NSAlertSecondButtonReturn) {
        return YES;
    } else {
        return NO;
    }
}

/* The action method for the About menu item */
- (IBAction) do_about_menu_item: (id) sender
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    char *icon_path_c = get_relocated_path(CONFIG_QEMU_ICONDIR "/hicolor/512x512/apps/qemu.png");
    NSString *icon_path = [NSString stringWithUTF8String:icon_path_c];
    g_free(icon_path_c);
    NSImage *icon = [[NSImage alloc] initWithContentsOfFile:icon_path];
    NSString *version = @"QEMU emulator version " QEMU_FULL_VERSION;
    NSString *copyright = @QEMU_COPYRIGHT;
    NSDictionary *options;
    if (icon) {
        options = @{
            NSAboutPanelOptionApplicationIcon : icon,
            NSAboutPanelOptionApplicationVersion : version,
            @"Copyright" : copyright,
        };
        [icon release];
    } else {
        options = @{
            NSAboutPanelOptionApplicationVersion : version,
            @"Copyright" : copyright,
        };
    }
    [NSApp orderFrontStandardAboutPanelWithOptions:options];
    [pool release];
}

/* Used by the Speed menu items */
- (void)adjustSpeed:(id)sender
{
    int throttle_pct; /* throttle percentage */
    NSMenu *menu;

    menu = [sender menu];
    if (menu != nil)
    {
        /* Unselect the currently selected item */
        for (NSMenuItem *item in [menu itemArray]) {
            if (item.state == NSControlStateValueOn) {
                [item setState: NSControlStateValueOff];
                break;
            }
        }
    }

    // check the menu item
    [sender setState: NSControlStateValueOn];

    // get the throttle percentage
    throttle_pct = [sender tag];

    with_bql(^{
        cpu_throttle_set(throttle_pct);
    });
    COCOA_DEBUG("cpu throttling at %d%c\n", cpu_throttle_get_percentage(), '%');
}

@end

@interface QemuVMToolsPanelDelegate : NSObject <NSOpenSavePanelDelegate, NSTextFieldDelegate>
{
    NSTextField *nameField;
    BOOL userEditedName;
}
- (instancetype)initWithNameField:(NSTextField *)field;
@end

@implementation QemuVMToolsPanelDelegate
- (instancetype)initWithNameField:(NSTextField *)field
{
    self = [super init];
    if (self) {
        nameField = [field retain];
        userEditedName = NO;
    }
    return self;
}

- (void)dealloc
{
    [nameField release];
    [super dealloc];
}

- (void)controlTextDidChange:(NSNotification *)notification
{
    (void)notification;
    userEditedName = ([[nameField stringValue] length] > 0);
}

- (void)panelSelectionDidChange:(id)sender
{
    if (userEditedName || ![sender isKindOfClass:[NSOpenPanel class]]) {
        return;
    }
    NSURL *url = [(NSOpenPanel *)sender URL];
    if (url) {
        NSString *leaf = [url lastPathComponent];
        if (leaf && [leaf length] > 0 && ![leaf isEqualToString:@"/"]) {
            [nameField setStringValue:leaf];
        }
    }
}
@end

@interface QemuVMToolsMenuController : NSObject <NSMenuDelegate>
@end

@implementation QemuVMToolsMenuController
- (void)menuNeedsUpdate:(NSMenu *)menu
{
    [menu removeAllItems];
    [menu setAutoenablesItems:NO];

    __block BOOL vmportAvail = NO;
    __block BOOL hgfsEnabled = NO;
    __block BOOL cpEnabled = cocoa_clipboard_sync_enabled();
    __block GPtrArray *shares = NULL;

    with_bql(^{
        vmportAvail = vmport_runtime_available();
        if (vmportAvail) {
            hgfsEnabled = vmport_runtime_hgfs_is_enabled();
            shares = vmport_runtime_hgfs_list_shares();
        }
    });

    NSMenuItem *enableItem = [[[NSMenuItem alloc]
        initWithTitle:@"Enable Shared Folders"
               action:@selector(toggleSharedFoldersEnabled:)
        keyEquivalent:@""] autorelease];
    [enableItem setTarget:self];
    [enableItem setEnabled:vmportAvail];
    [enableItem setState:hgfsEnabled ? NSControlStateValueOn : NSControlStateValueOff];
    [menu addItem:enableItem];

    NSMenuItem *addItem = [[[NSMenuItem alloc]
        initWithTitle:@"Add Shared Folder…"
               action:@selector(addSharedFolder:)
        keyEquivalent:@""] autorelease];
    [addItem setTarget:self];
    [addItem setEnabled:vmportAvail];
    [menu addItem:addItem];

    [menu addItem:[NSMenuItem separatorItem]];

    if (shares && shares->len > 0) {
        for (guint i = 0; i < shares->len; i++) {
            const VMPortHgfsShareSnapshot *snap = g_ptr_array_index(shares, i);
            NSString *shareName = [NSString stringWithUTF8String:snap->name] ?: @"";
            NSString *hostPath = [NSString stringWithUTF8String:snap->host_path] ?: @"";
            NSString *title = [NSString stringWithFormat:@"%@  [%@]  —  %@",
                               shareName,
                               snap->read_only ? @"RO" : @"RW",
                               hostPath];
            NSMenuItem *shItem = [[[NSMenuItem alloc]
                initWithTitle:title
                       action:nil
                keyEquivalent:@""] autorelease];
            NSMenu *sub = [[[NSMenu alloc] initWithTitle:shareName] autorelease];
            [sub setAutoenablesItems:NO];

            NSMenuItem *roItem = [[[NSMenuItem alloc]
                initWithTitle:@"Read-Only"
                       action:@selector(toggleSharedFolderReadOnly:)
                keyEquivalent:@""] autorelease];
            [roItem setTarget:self];
            [roItem setRepresentedObject:shareName];
            [roItem setTag:snap->read_only ? 1 : 0];
            [roItem setState:snap->read_only ? NSControlStateValueOn : NSControlStateValueOff];
            [sub addItem:roItem];

            NSMenuItem *revealItem = [[[NSMenuItem alloc]
                initWithTitle:@"Reveal in Finder"
                       action:@selector(revealSharedFolderInFinder:)
                keyEquivalent:@""] autorelease];
            [revealItem setTarget:self];
            [revealItem setRepresentedObject:hostPath];
            [sub addItem:revealItem];

            [sub addItem:[NSMenuItem separatorItem]];

            NSMenuItem *rmItem = [[[NSMenuItem alloc]
                initWithTitle:@"Remove"
                       action:@selector(removeSharedFolder:)
                keyEquivalent:@""] autorelease];
            [rmItem setTarget:self];
            [rmItem setRepresentedObject:shareName];
            [sub addItem:rmItem];

            [shItem setSubmenu:sub];
            [menu addItem:shItem];
        }
    } else {
        NSMenuItem *emptyItem = [[[NSMenuItem alloc]
            initWithTitle:vmportAvail ? @"No Shared Folders Configured"
                                      : @"Shared Folders Unavailable (No VMPort)"
                   action:nil
            keyEquivalent:@""] autorelease];
        [emptyItem setEnabled:NO];
        [menu addItem:emptyItem];
    }

    if (shares) {
        g_ptr_array_unref(shares);
    }

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *autoFitItem = [[[NSMenuItem alloc]
        initWithTitle:@"Auto-Fit Guest Resolution"
               action:@selector(toggleDynamicResolution:)
        keyEquivalent:@""] autorelease];
    [autoFitItem setTarget:self];
    [autoFitItem setState:cocoa_dynamic_res_enabled()
                          ? NSControlStateValueOn
                          : NSControlStateValueOff];
    [menu addItem:autoFitItem];

    NSMenuItem *cpItem = [[[NSMenuItem alloc]
        initWithTitle:@"Clipboard Sync"
               action:@selector(toggleClipboardSync:)
        keyEquivalent:@""] autorelease];
    [cpItem setTarget:self];
    [cpItem setState:cpEnabled ? NSControlStateValueOn : NSControlStateValueOff];
    [menu addItem:cpItem];
}

- (void)toggleSharedFoldersEnabled:(id)sender
{
    (void)sender;
    __block Error *err = NULL;
    with_bql(^{
        bool next = !vmport_runtime_hgfs_is_enabled();
        vmport_runtime_hgfs_set_enabled(next, &err);
    });
    if (err) {
        QEMU_Alert([NSString stringWithUTF8String:error_get_pretty(err)]);
        error_free(err);
    }
}

- (void)addSharedFolder:(id)sender
{
    (void)sender;
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    [panel setTitle:@"Add Shared Folder"];
    [panel setPrompt:@"Share"];
    [panel setCanChooseFiles:NO];
    [panel setCanChooseDirectories:YES];
    [panel setCanCreateDirectories:YES];
    [panel setAllowsMultipleSelection:NO];

    NSView *accessory = [[[NSView alloc] initWithFrame:NSMakeRect(0, 0, 380, 66)] autorelease];
    NSTextField *label = [[[NSTextField alloc] initWithFrame:NSMakeRect(8, 38, 88, 20)] autorelease];
    [label setStringValue:@"Share Name:"];
    [label setBezeled:NO];
    [label setDrawsBackground:NO];
    [label setEditable:NO];
    [label setSelectable:NO];
    [accessory addSubview:label];

    NSTextField *nameField = [[[NSTextField alloc] initWithFrame:NSMakeRect(100, 36, 272, 24)] autorelease];
    [nameField setPlaceholderString:@"Folder name shown in guest"];
    [accessory addSubview:nameField];

    NSButton *roCheck = [[[NSButton alloc] initWithFrame:NSMakeRect(100, 8, 272, 20)] autorelease];
    [roCheck setButtonType:NSButtonTypeSwitch];
    [roCheck setTitle:@"Read-Only (disallow guest writes)"];
    [roCheck setState:NSControlStateValueOff];
    [accessory addSubview:roCheck];

    QemuVMToolsPanelDelegate *panelDelegate =
        [[[QemuVMToolsPanelDelegate alloc] initWithNameField:nameField] autorelease];
    [nameField setDelegate:panelDelegate];
    [panel setDelegate:panelDelegate];
    [panel setAccessoryView:accessory];

    if ([panel runModal] != NSModalResponseOK) {
        [nameField setDelegate:nil];
        [panel setDelegate:nil];
        return;
    }
    [nameField setDelegate:nil];
    [panel setDelegate:nil];

    NSURL *url = [[panel URLs] firstObject];
    NSString *hostPath = [url path];
    if (!hostPath || [hostPath length] == 0) {
        QEMU_Alert(@"No host directory selected.");
        return;
    }

    NSString *rawName = [[nameField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!rawName || [rawName length] == 0) {
        rawName = [hostPath lastPathComponent];
    }
    bool readOnly = ([roCheck state] == NSControlStateValueOn);

    __block Error *err = NULL;
    __block bool ok = false;
    const char *cName = [rawName UTF8String];
    const char *cPath = [hostPath fileSystemRepresentation];
    with_bql(^{
        ok = vmport_runtime_hgfs_add_share(cName, cPath, readOnly, &err);
        if (ok && !vmport_runtime_hgfs_is_enabled()) {
            vmport_runtime_hgfs_set_enabled(true, NULL);
        }
    });
    if (!ok && err) {
        QEMU_Alert([NSString stringWithUTF8String:error_get_pretty(err)]);
        error_free(err);
    }
}

- (void)toggleSharedFolderReadOnly:(id)sender
{
    NSString *shareName = [sender representedObject];
    if (!shareName || [shareName length] == 0) {
        return;
    }
    bool nextRo = ([sender tag] == 0);
    __block Error *err = NULL;
    const char *cName = [shareName UTF8String];
    with_bql(^{
        vmport_runtime_hgfs_set_share_readonly(cName, nextRo, &err);
    });
    if (err) {
        QEMU_Alert([NSString stringWithUTF8String:error_get_pretty(err)]);
        error_free(err);
    }
}

- (void)revealSharedFolderInFinder:(id)sender
{
    NSString *hostPath = [sender representedObject];
    if (hostPath && [hostPath length] > 0) {
        [[NSWorkspace sharedWorkspace] selectFile:hostPath
                         inFileViewerRootedAtPath:@""];
    }
}

- (void)removeSharedFolder:(id)sender
{
    NSString *shareName = [sender representedObject];
    if (!shareName || [shareName length] == 0) {
        return;
    }
    __block Error *err = NULL;
    const char *cName = [shareName UTF8String];
    with_bql(^{
        vmport_runtime_hgfs_remove_share(cName, &err);
    });
    if (err) {
        QEMU_Alert([NSString stringWithUTF8String:error_get_pretty(err)]);
        error_free(err);
    }
}

- (void)toggleDynamicResolution:(id)sender
{
    (void)sender;
    bool next = !cocoa_dynamic_res_enabled();
    qatomic_set(&cocoa_dynamic_res_override, next ? 1 : 0);
    if (next && cocoaView) {
        NSWindow *win = [cocoaView window];
        if (win) {
            win.styleMask |= NSWindowStyleMaskResizable;
        }
        [cocoaView scheduleDynamicResizeWithDelay:0.05];
    }
}

- (void)toggleClipboardSync:(id)sender
{
    (void)sender;
    bool next = !cocoa_clipboard_sync_enabled();
    qatomic_set(&cocoa_clipboard_sync_override, next ? 1 : 0);
    with_bql(^{
        vmport_runtime_cp_set_enabled(next);
    });
    if (next) {
        cocoa_clipboard_poll_main();
    }
}
@end

static QemuVMToolsMenuController *vmToolsMenuController;

@interface QemuApplication : NSApplication
@end

@implementation QemuApplication
- (void)sendEvent:(NSEvent *)event
{
    COCOA_DEBUG("QemuApplication: sendEvent\n");
    if (![cocoaView handleEvent:event]) {
        [super sendEvent: event];
    }
}
@end

static void create_initial_menus(void)
{
    // Add menus
    NSMenu      *menu;
    NSMenuItem  *menuItem;

    [NSApp setMainMenu:[[NSMenu alloc] init]];
    [NSApp setServicesMenu:[[NSMenu alloc] initWithTitle:@"Services"]];

    // Application menu
    menu = [[NSMenu alloc] initWithTitle:@""];
    [menu addItemWithTitle:@"About QEMU" action:@selector(do_about_menu_item:) keyEquivalent:@""]; // About QEMU
    [menu addItem:[NSMenuItem separatorItem]]; //Separator
    menuItem = [menu addItemWithTitle:@"Services" action:nil keyEquivalent:@""];
    [menuItem setSubmenu:[NSApp servicesMenu]];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItemWithTitle:@"Hide QEMU" action:@selector(hide:) keyEquivalent:@"h"]; //Hide QEMU
    menuItem = (NSMenuItem *)[menu addItemWithTitle:@"Hide Others" action:@selector(hideOtherApplications:) keyEquivalent:@"h"]; // Hide Others
    [menuItem setKeyEquivalentModifierMask:(NSEventModifierFlagOption|NSEventModifierFlagCommand)];
    [menu addItemWithTitle:@"Show All" action:@selector(unhideAllApplications:) keyEquivalent:@""]; // Show All
    [menu addItem:[NSMenuItem separatorItem]]; //Separator
    [menu addItemWithTitle:@"Quit QEMU" action:@selector(terminate:) keyEquivalent:@"q"];
    menuItem = [[NSMenuItem alloc] initWithTitle:@"Apple" action:nil keyEquivalent:@""];
    [menuItem setSubmenu:menu];
    [[NSApp mainMenu] addItem:menuItem];
    [NSApp performSelector:@selector(setAppleMenu:) withObject:menu]; // Workaround (this method is private since 10.4+)

    // Machine menu
    menu = [[NSMenu alloc] initWithTitle: @"Machine"];
    [menu setAutoenablesItems: NO];
    [menu addItem: [[[NSMenuItem alloc] initWithTitle: @"Pause" action: @selector(pauseQEMU:) keyEquivalent: @""] autorelease]];
    menuItem = [[[NSMenuItem alloc] initWithTitle: @"Resume" action: @selector(resumeQEMU:) keyEquivalent: @""] autorelease];
    [menu addItem: menuItem];
    [menuItem setEnabled: NO];
    [menu addItem: [NSMenuItem separatorItem]];
    [menu addItem: [[[NSMenuItem alloc] initWithTitle: @"Reset" action: @selector(restartQEMU:) keyEquivalent: @""] autorelease]];
    [menu addItem: [[[NSMenuItem alloc] initWithTitle: @"Power Down" action: @selector(powerDownQEMU:) keyEquivalent: @""] autorelease]];
    menuItem = [[[NSMenuItem alloc] initWithTitle: @"Machine" action:nil keyEquivalent:@""] autorelease];
    [menuItem setSubmenu:menu];
    [[NSApp mainMenu] addItem:menuItem];

    // VMware Tools menu (dynamically populated via NSMenuDelegate on open)
    if (!vmToolsMenuController) {
        vmToolsMenuController = [[QemuVMToolsMenuController alloc] init];
    }
    menu = [[NSMenu alloc] initWithTitle:@"VMware Tools"];
    [menu setAutoenablesItems:NO];
    [menu setDelegate:vmToolsMenuController];
    menuItem = [[[NSMenuItem alloc] initWithTitle:@"VMware Tools" action:nil keyEquivalent:@""] autorelease];
    [menuItem setSubmenu:menu];
    [[NSApp mainMenu] addItem:menuItem];

    // View menu
    menu = [[NSMenu alloc] initWithTitle:@"View"];
    [menu addItem: [[[NSMenuItem alloc] initWithTitle:@"Enter Fullscreen" action:@selector(doToggleFullScreen:) keyEquivalent:@"f"] autorelease]]; // Fullscreen
    menuItem = [[[NSMenuItem alloc] initWithTitle:@"Zoom To Fit" action:@selector(zoomToFit:) keyEquivalent:@""] autorelease];
    [menuItem setState: [[cocoaView window] styleMask] & NSWindowStyleMaskResizable ? NSControlStateValueOn : NSControlStateValueOff];
    [menu addItem: menuItem];
    [menu addItem: [[[NSMenuItem alloc] initWithTitle:@"Reset Window Size" action:@selector(resetWindowSize:) keyEquivalent:@"0"] autorelease]];
    menuItem = [[[NSMenuItem alloc] initWithTitle:@"Zoom Interpolation" action:@selector(toggleZoomInterpolation:) keyEquivalent:@""] autorelease];
    [menuItem setState: zoom_interpolation == kCGInterpolationLow ? NSControlStateValueOn : NSControlStateValueOff];
    [menu addItem: menuItem];
    menuItem = [[[NSMenuItem alloc] initWithTitle:@"View" action:nil keyEquivalent:@""] autorelease];
    [menuItem setSubmenu:menu];
    [[NSApp mainMenu] addItem:menuItem];

    // Speed menu
    menu = [[NSMenu alloc] initWithTitle:@"Speed"];

    // Add the rest of the Speed menu items
    int p, percentage, throttle_pct;
    for (p = 10; p >= 0; p--)
    {
        percentage = p * 10 > 1 ? p * 10 : 1; // prevent a 0% menu item

        menuItem = [[[NSMenuItem alloc]
                   initWithTitle: [NSString stringWithFormat: @"%d%%", percentage] action:@selector(adjustSpeed:) keyEquivalent:@""] autorelease];

        if (percentage == 100) {
            [menuItem setState: NSControlStateValueOn];
        }

        /* Calculate the throttle percentage */
        throttle_pct = -1 * percentage + 100;

        [menuItem setTag: throttle_pct];
        [menu addItem: menuItem];
    }
    menuItem = [[[NSMenuItem alloc] initWithTitle:@"Speed" action:nil keyEquivalent:@""] autorelease];
    [menuItem setSubmenu:menu];
    [[NSApp mainMenu] addItem:menuItem];

    // Window menu
    menu = [[NSMenu alloc] initWithTitle:@"Window"];
    [menu addItem: [[[NSMenuItem alloc] initWithTitle:@"Minimize" action:@selector(performMiniaturize:) keyEquivalent:@"m"] autorelease]]; // Miniaturize
    menuItem = [[[NSMenuItem alloc] initWithTitle:@"Window" action:nil keyEquivalent:@""] autorelease];
    [menuItem setSubmenu:menu];
    [[NSApp mainMenu] addItem:menuItem];
    [NSApp setWindowsMenu:menu];

    // Help menu
    menu = [[NSMenu alloc] initWithTitle:@"Help"];
    [menu addItem: [[[NSMenuItem alloc] initWithTitle:@"QEMU Documentation" action:@selector(showQEMUDoc:) keyEquivalent:@"?"] autorelease]]; // QEMU Help
    menuItem = [[[NSMenuItem alloc] initWithTitle:@"Window" action:nil keyEquivalent:@""] autorelease];
    [menuItem setSubmenu:menu];
    [[NSApp mainMenu] addItem:menuItem];
}

/* Returns a name for a given console */
static NSString * getConsoleName(QemuConsole * console)
{
    g_autofree char *label = qemu_console_get_label(console);

    return [NSString stringWithUTF8String:label];
}

/* Add an entry to the View menu for each console */
static void add_console_menu_entries(void)
{
    NSMenu *menu;
    NSMenuItem *menuItem;
    int index = 0;

    menu = [[[NSApp mainMenu] itemWithTitle:@"View"] submenu];

    [menu addItem:[NSMenuItem separatorItem]];

    while (qemu_console_lookup_by_index(index) != NULL) {
        menuItem = [[[NSMenuItem alloc] initWithTitle: getConsoleName(qemu_console_lookup_by_index(index))
                                               action: @selector(displayConsole:) keyEquivalent: @""] autorelease];
        [menuItem setTag: index];
        [menu addItem: menuItem];
        index++;
    }
}

/* Make menu items for all removable devices.
 * Each device is given an 'Eject' and 'Change' menu item.
 */
static void addRemovableDevicesMenuItems(void)
{
    NSMenu *menu;
    NSMenuItem *menuItem;
    BlockInfoList *currentDevice, *pointerToFree;
    NSString *deviceName;

    currentDevice = qmp_query_block(false, false, NULL);
    pointerToFree = currentDevice;

    menu = [[[NSApp mainMenu] itemWithTitle:@"Machine"] submenu];

    // Add a separator between related groups of menu items
    [menu addItem:[NSMenuItem separatorItem]];

    // Set the attributes to the "Removable Media" menu item
    NSString *titleString = @"Removable Media";
    NSMutableAttributedString *attString=[[NSMutableAttributedString alloc] initWithString:titleString];
    NSColor *newColor = [NSColor blackColor];
    NSFontManager *fontManager = [NSFontManager sharedFontManager];
    NSFont *font = [fontManager fontWithFamily:@"Helvetica"
                                          traits:NSBoldFontMask|NSItalicFontMask
                                          weight:0
                                            size:14];
    [attString addAttribute:NSFontAttributeName value:font range:NSMakeRange(0, [titleString length])];
    [attString addAttribute:NSForegroundColorAttributeName value:newColor range:NSMakeRange(0, [titleString length])];
    [attString addAttribute:NSUnderlineStyleAttributeName value:[NSNumber numberWithInt: 1] range:NSMakeRange(0, [titleString length])];

    // Add the "Removable Media" menu item
    menuItem = [NSMenuItem new];
    [menuItem setAttributedTitle: attString];
    [menuItem setEnabled: NO];
    [menu addItem: menuItem];

    /* Loop through all the block devices in the emulator */
    while (currentDevice) {
        deviceName = [[NSString stringWithFormat: @"%s", currentDevice->value->device] retain];

        if(currentDevice->value->removable) {
            menuItem = [[NSMenuItem alloc] initWithTitle: [NSString stringWithFormat: @"Change %s...", currentDevice->value->device]
                                                  action: @selector(changeDeviceMedia:)
                                           keyEquivalent: @""];
            [menu addItem: menuItem];
            [menuItem setRepresentedObject: deviceName];
            [menuItem autorelease];

            menuItem = [[NSMenuItem alloc] initWithTitle: [NSString stringWithFormat: @"Eject %s", currentDevice->value->device]
                                                  action: @selector(ejectDeviceMedia:)
                                           keyEquivalent: @""];
            [menu addItem: menuItem];
            [menuItem setRepresentedObject: deviceName];
            [menuItem autorelease];
        }
        currentDevice = currentDevice->next;
    }
    qapi_free_BlockInfoList(pointerToFree);
}

static void cocoa_mouse_mode_change_notify(Notifier *notifier, void *data)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [cocoaView notifyMouseModeChange];
    });
}

static Notifier mouse_mode_change_notifier = {
    .notify = cocoa_mouse_mode_change_notify
};

static bool cocoa_data_is_png(NSData *data)
{
    static const uint8_t sig[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
    return data != nil && [data length] >= sizeof(sig) &&
           memcmp([data bytes], sig, sizeof(sig)) == 0;
}

static bool cocoa_data_is_tiff(NSData *data)
{
    if (data == nil || [data length] < 4) {
        return false;
    }
    const uint8_t *b = (const uint8_t *)[data bytes];
    return (b[0] == 'I' && b[1] == 'I' && b[2] == 0x2a && b[3] == 0x00) ||
           (b[0] == 'M' && b[1] == 'M' && b[2] == 0x00 && b[3] == 0x2a);
}

/* SPICE VD_AGENT_CLIPBOARD_IMAGE_BMP carries raw CF_DIB (without the 14-byte
 * BITMAPFILEHEADER). Wrap into a standard BMP so NSBitmapImageRep decodes it. */
static NSData *cocoa_dib_to_bmp_data(NSData *raw)
{
    if (raw == nil || [raw length] < 40) {
        return nil;
    }
    const uint8_t *b = (const uint8_t *)[raw bytes];
    if (b[0] == 'B' && b[1] == 'M') {
        return [[raw retain] autorelease];
    }

    uint32_t bi_size = ldl_le_p(b);
    if (bi_size < 40 || bi_size > [raw length]) {
        return nil;
    }
    uint16_t bpp = lduw_le_p(b + 14);
    uint32_t comp = ldl_le_p(b + 16);
    uint32_t clr_used = ldl_le_p(b + 32);
    uint32_t extra = 0;
    if (clr_used > 0) {
        extra = clr_used * 4u;
    } else if (bpp <= 8 && bpp > 0) {
        extra = (1u << bpp) * 4u;
    } else if (comp == 3u /* BI_BITFIELDS */ && bi_size == 40u) {
        extra = 12u;
    }
    uint32_t off_bits = 14u + bi_size + extra;
    uint32_t file_size = 14u + (uint32_t)[raw length];
    if (off_bits > file_size) {
        off_bits = 14u + bi_size;
    }

    uint8_t hdr[14];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 'B';
    hdr[1] = 'M';
    stl_le_p(hdr + 2, file_size);
    stl_le_p(hdr + 10, off_bits);

    NSMutableData *out = [NSMutableData dataWithCapacity:file_size];
    [out appendBytes:hdr length:sizeof(hdr)];
    [out appendData:raw];
    return out;
}

static NSData *cocoa_image_convert_to_png(NSData *src)
{
    if (src == nil || [src length] == 0) {
        return nil;
    }
    if (cocoa_data_is_png(src)) {
        return src;
    }
    NSData *decodable = src;
    if (!cocoa_data_is_tiff(src)) {
        NSData *bmp = cocoa_dib_to_bmp_data(src);
        if (bmp != nil) {
            decodable = bmp;
        }
    }
    NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:decodable];
    if (!rep) {
        return nil;
    }
    return [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
}

static NSData *cocoa_image_convert_to_tiff(NSData *src)
{
    if (src == nil || [src length] == 0) {
        return nil;
    }
    if (cocoa_data_is_tiff(src)) {
        return src;
    }
    NSData *decodable = src;
    if (!cocoa_data_is_png(src)) {
        NSData *bmp = cocoa_dib_to_bmp_data(src);
        if (bmp != nil) {
            decodable = bmp;
        }
    }
    NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:decodable];
    if (!rep) {
        return nil;
    }
    return [rep TIFFRepresentation];
}

/* Emit a universal Win32 CF_DIB (40-byte BITMAPINFOHEADER, 24-bit BI_RGB,
 * bottom-up, 4-byte-aligned rows) rather than AppKit's BITMAPV5HEADER/top-down
 * BMP so Win7/Win2022 vdagent-win, Paint, and PowerShell all accept it. */
static NSData *cocoa_image_convert_to_dib(NSData *src)
{
    if (src == nil || [src length] == 0) {
        return nil;
    }
    NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:src];
    if (!rep) {
        return nil;
    }
    CGImageRef cg = [rep CGImage];
    if (!cg) {
        return nil;
    }
    size_t w = CGImageGetWidth(cg);
    size_t h = CGImageGetHeight(cg);
    if (w == 0 || h == 0 || w > 16384 || h > 16384) {
        return nil;
    }

    size_t src_bpr = w * 4;
    uint8_t *bgra = (uint8_t *)g_try_malloc(src_bpr * h);
    if (!bgra) {
        return nil;
    }
    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGContextRef ctx = CGBitmapContextCreate(
        bgra, w, h, 8, src_bpr, cs,
        kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little);
    CGColorSpaceRelease(cs);
    if (!ctx) {
        g_free(bgra);
        return nil;
    }
    /* Composite onto opaque white so transparent PNGs paste cleanly in Win32 apps */
    CGContextSetRGBFillColor(ctx, 1.0, 1.0, 1.0, 1.0);
    CGContextFillRect(ctx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h));
    CGContextDrawImage(ctx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h), cg);
    CGContextRelease(ctx);

    size_t dst_stride = (w * 3 + 3u) & ~(size_t)3u;
    size_t img_bytes = dst_stride * h;
    size_t total = 40 + img_bytes;
    if (total > 64 * 1024 * 1024) {
        g_free(bgra);
        return nil;
    }

    NSMutableData *out = [NSMutableData dataWithLength:total];
    if (!out) {
        g_free(bgra);
        return nil;
    }
    uint8_t *dst = (uint8_t *)[out mutableBytes];
    uint8_t *hdr = dst;
    memset(hdr, 0, 40);
    stl_le_p(hdr + 0, 40u);                 /* biSize = BITMAPINFOHEADER */
    stl_le_p(hdr + 4, (uint32_t)w);         /* biWidth */
    stl_le_p(hdr + 8, (uint32_t)h);         /* biHeight > 0 (bottom-up) */
    stw_le_p(hdr + 12, 1u);                 /* biPlanes */
    stw_le_p(hdr + 14, 24u);                /* biBitCount = 24-bit BGR */
    stl_le_p(hdr + 16, 0u);                 /* biCompression = BI_RGB */
    stl_le_p(hdr + 20, (uint32_t)img_bytes);/* biSizeImage */
    stl_le_p(hdr + 24, 3780u);              /* biXPelsPerMeter (~96 DPI) */
    stl_le_p(hdr + 28, 3780u);              /* biYPelsPerMeter (~96 DPI) */

    uint8_t *pixels = dst + 40;
    for (size_t y = 0; y < h; y++) {
        const uint8_t *srow = bgra + (h - 1 - y) * src_bpr;
        uint8_t *drow = pixels + y * dst_stride;
        for (size_t x = 0; x < w; x++) {
            drow[x * 3 + 0] = srow[x * 4 + 0]; /* B */
            drow[x * 3 + 1] = srow[x * 4 + 1]; /* G */
            drow[x * 3 + 2] = srow[x * 4 + 2]; /* R */
        }
    }
    g_free(bgra);
    return out;
}

@interface QemuCocoaPasteboardTypeOwner : NSObject<NSPasteboardTypeOwner>
@end

@implementation QemuCocoaPasteboardTypeOwner

- (void)pasteboard:(NSPasteboard *)sender provideDataForType:(NSPasteboardType)type
{
    bool want_text = [type isEqualToString:NSPasteboardTypeString];
    bool want_png = [type isEqualToString:NSPasteboardTypePNG];
    bool want_tiff = [type isEqualToString:NSPasteboardTypeTIFF];
    if (!want_text && !want_png && !want_tiff) {
        return;
    }

    __block NSData *raw_data = nil;
    __block QemuClipboardType chosen_type = QEMU_CLIPBOARD_TYPE_TEXT;

    with_bql(^{
        if (!cbinfo) {
            return;
        }
        QemuClipboardInfo *info = qemu_clipboard_info_ref(cbinfo);
        bool have_src = false;
        if (want_text) {
            if (info->types[QEMU_CLIPBOARD_TYPE_TEXT].available) {
                chosen_type = QEMU_CLIPBOARD_TYPE_TEXT;
                have_src = true;
            }
        } else if (want_png) {
            if (info->types[QEMU_CLIPBOARD_TYPE_IMAGE_PNG].available) {
                chosen_type = QEMU_CLIPBOARD_TYPE_IMAGE_PNG;
                have_src = true;
            } else if (info->types[QEMU_CLIPBOARD_TYPE_IMAGE_TIFF].available) {
                chosen_type = QEMU_CLIPBOARD_TYPE_IMAGE_TIFF;
                have_src = true;
            } else if (info->types[QEMU_CLIPBOARD_TYPE_IMAGE_BMP].available) {
                chosen_type = QEMU_CLIPBOARD_TYPE_IMAGE_BMP;
                have_src = true;
            }
        } else if (want_tiff) {
            if (info->types[QEMU_CLIPBOARD_TYPE_IMAGE_TIFF].available) {
                chosen_type = QEMU_CLIPBOARD_TYPE_IMAGE_TIFF;
                have_src = true;
            } else if (info->types[QEMU_CLIPBOARD_TYPE_IMAGE_PNG].available) {
                chosen_type = QEMU_CLIPBOARD_TYPE_IMAGE_PNG;
                have_src = true;
            } else if (info->types[QEMU_CLIPBOARD_TYPE_IMAGE_BMP].available) {
                chosen_type = QEMU_CLIPBOARD_TYPE_IMAGE_BMP;
                have_src = true;
            }
        }

        if (have_src) {
            qemu_clipboard_request(info, chosen_type);
            int64_t deadline = qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 3000;
            while (info == cbinfo &&
                   info->types[chosen_type].available &&
                   info->types[chosen_type].data == NULL) {
                int64_t rem = deadline - qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
                if (rem <= 0) {
                    break;
                }
                qemu_mutex_lock(&cblock);
                bql_unlock();
                qemu_cond_timedwait(&cbcond, &cblock, (int)MIN(rem, 500));
                qemu_mutex_unlock(&cblock);
                bql_lock();
            }

            if (info == cbinfo &&
                info->types[chosen_type].data != NULL &&
                info->types[chosen_type].size > 0) {
                raw_data = [[NSData alloc] initWithBytes:info->types[chosen_type].data
                                                  length:info->types[chosen_type].size];
            }
        }
        qemu_clipboard_info_unref(info);
    });

    if (raw_data != nil) {
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSData *out = nil;
        if (want_text) {
            out = raw_data;
        } else if (want_png) {
            out = cocoa_image_convert_to_png(raw_data);
        } else if (want_tiff) {
            out = cocoa_image_convert_to_tiff(raw_data);
        }
        if (out != nil && [out length] > 0) {
            [sender setData:out forType:type];
        }
        [pool release];
        [raw_data release];
    }
}

@end

static void cocoa_clipboard_notify(Notifier *notifier, void *data);
static void cocoa_clipboard_request(QemuClipboardInfo *info,
                                    QemuClipboardType type);

static QemuClipboardPeer cbpeer = {
    .name = "cocoa",
    .notifier = { .notify = cocoa_clipboard_notify },
    .request = cocoa_clipboard_request
};

static void cocoa_clipboard_wake_waiters(void)
{
    qemu_mutex_lock(&cblock);
    qemu_cond_broadcast(&cbcond);
    qemu_mutex_unlock(&cblock);
}

static void cocoa_clipboard_update_info(QemuClipboardInfo *info)
{
    if (!cocoa_clipboard_sync_enabled() ||
        info->owner == &cbpeer ||
        info->selection != QEMU_CLIPBOARD_SELECTION_CLIPBOARD) {
        return;
    }

    if (info != cbinfo) {
        bool has_text = info->types[QEMU_CLIPBOARD_TYPE_TEXT].available;
        bool has_img = info->types[QEMU_CLIPBOARD_TYPE_IMAGE_PNG].available ||
                       info->types[QEMU_CLIPBOARD_TYPE_IMAGE_TIFF].available ||
                       info->types[QEMU_CLIPBOARD_TYPE_IMAGE_BMP].available;
        qemu_clipboard_info_unref(cbinfo);
        cbinfo = qemu_clipboard_info_ref(info);
        uint64_t expected_gen = qatomic_fetch_inc(&cocoa_cb_gen) + 1;

        dispatch_async(dispatch_get_main_queue(), ^{
            if (qatomic_read(&cocoa_cb_gen) != expected_gen) {
                return;
            }
            NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
            NSMutableArray<NSPasteboardType> *types = [NSMutableArray array];
            if (has_text) {
                [types addObject:NSPasteboardTypeString];
            }
            if (has_img) {
                [types addObject:NSPasteboardTypePNG];
                [types addObject:NSPasteboardTypeTIFF];
            }
            if ([types count] > 0 && cbowner != nil) {
                cbchangecount = [[NSPasteboard generalPasteboard]
                    declareTypes:types owner:cbowner];
            }
            [pool release];
        });
    }

    cocoa_clipboard_wake_waiters();
}

static void cocoa_clipboard_notify(Notifier *notifier, void *data)
{
    QemuClipboardNotify *notify = data;

    switch (notify->type) {
    case QEMU_CLIPBOARD_UPDATE_INFO:
        cocoa_clipboard_update_info(notify->info);
        return;
    case QEMU_CLIPBOARD_RESET_SERIAL:
        /* ignore */
        return;
    }
}

static void cocoa_clipboard_request(QemuClipboardInfo *info,
                                    QemuClipboardType type)
{
    qemu_clipboard_info_ref(info);
    dispatch_async(dispatch_get_main_queue(), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        NSData *payload = nil;

        switch (type) {
        case QEMU_CLIPBOARD_TYPE_TEXT:
            payload = [pb dataForType:NSPasteboardTypeString];
            break;
        case QEMU_CLIPBOARD_TYPE_IMAGE_PNG: {
            NSData *png = [pb dataForType:NSPasteboardTypePNG];
            if (png && [png length] > 0) {
                payload = png;
            } else {
                NSData *tiff = [pb dataForType:NSPasteboardTypeTIFF];
                if (tiff && [tiff length] > 0) {
                    payload = cocoa_image_convert_to_png(tiff);
                }
            }
            break;
        }
        case QEMU_CLIPBOARD_TYPE_IMAGE_TIFF: {
            NSData *tiff = [pb dataForType:NSPasteboardTypeTIFF];
            if (tiff && [tiff length] > 0) {
                payload = tiff;
            } else {
                NSData *png = [pb dataForType:NSPasteboardTypePNG];
                if (png && [png length] > 0) {
                    payload = cocoa_image_convert_to_tiff(png);
                }
            }
            break;
        }
        case QEMU_CLIPBOARD_TYPE_IMAGE_BMP: {
            NSData *img = [pb dataForType:NSPasteboardTypePNG];
            if (!img || [img length] == 0) {
                img = [pb dataForType:NSPasteboardTypeTIFF];
            }
            if (img && [img length] > 0) {
                payload = cocoa_image_convert_to_dib(img);
            }
            break;
        }
        default:
            break;
        }

        NSData *retained_payload = [payload retain];
        [pool release];

        with_bql(^{
            if (retained_payload != nil && [retained_payload length] > 0) {
                qemu_clipboard_set_data(&cbpeer, info, type,
                                        (uint32_t)[retained_payload length],
                                        [retained_payload bytes], true);
            } else {
                qemu_clipboard_set_data(&cbpeer, info, type, 0, NULL, true);
            }
            qemu_clipboard_info_unref(info);
        });
        [retained_payload release];
    });
}

static void cocoa_clipboard_poll_main(void)
{
    if (!allow_events || !cocoa_clipboard_sync_enabled()) {
        return;
    }

    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    NSInteger cc = [pb changeCount];
    if (cc == cbchangecount) {
        [pool release];
        return;
    }
    cbchangecount = cc;
    qatomic_inc(&cocoa_cb_gen);

    bool has_text = [pb availableTypeFromArray:@[NSPasteboardTypeString]] != nil;
    bool has_png = [pb availableTypeFromArray:@[NSPasteboardTypePNG]] != nil;
    bool has_tiff = [pb availableTypeFromArray:@[NSPasteboardTypeTIFF]] != nil;
    bool has_file_url = [pb availableTypeFromArray:@[NSPasteboardTypeFileURL]] != nil;
    /* Avoid hijacking Finder file-copy icon TIFFs when a file URL was copied. */
    bool has_image = has_png || (has_tiff && !has_file_url);
    [pool release];

    with_bql(^{
        qemu_clipboard_info_unref(cbinfo);
        cbinfo = qemu_clipboard_info_new(&cbpeer,
                                         QEMU_CLIPBOARD_SELECTION_CLIPBOARD);
        if (has_text) {
            cbinfo->types[QEMU_CLIPBOARD_TYPE_TEXT].available = true;
        }
        if (has_image) {
            cbinfo->types[QEMU_CLIPBOARD_TYPE_IMAGE_PNG].available = true;
            cbinfo->types[QEMU_CLIPBOARD_TYPE_IMAGE_TIFF].available = true;
            cbinfo->types[QEMU_CLIPBOARD_TYPE_IMAGE_BMP].available = true;
        }
        qemu_clipboard_update(cbinfo);
        cocoa_clipboard_wake_waiters();
    });
}

static void cocoa_metal_presenter_thread_entry(void)
{
    while (true) {
        qemu_mutex_lock(&cocoa_metal_wake_lock);
        while (!cocoa_metal_stop && !cocoa_metal_present_requested) {
            qemu_cond_wait(&cocoa_metal_cond, &cocoa_metal_wake_lock);
        }
        bool stop = cocoa_metal_stop;
        bool force = cocoa_metal_force_requested;
        int wakeSrc = cocoa_metal_wake_src;
        uint64_t wakeNs = cocoa_metal_wake_ns;
        cocoa_metal_present_requested = false;
        cocoa_metal_force_requested = false;
        cocoa_metal_wake_src = 0;
        cocoa_metal_wake_ns = 0;
        qemu_mutex_unlock(&cocoa_metal_wake_lock);

        if (stop) {
            break;
        }
        cocoa_wake_tls.src = wakeSrc;
        cocoa_wake_tls.wake_ns = wakeNs;
        @autoreleasepool {
            if (cocoaView != nil) {
                [cocoaView presentIosurfaceOnPresenterForce:(force ? YES : NO)];
            }
        }
        cocoa_wake_tls.src = 0;
        cocoa_wake_tls.wake_ns = 0;
    }
    if (cocoa_metal_exit_sem) {
        dispatch_semaphore_signal(cocoa_metal_exit_sem);
    }
}

static void cocoa_metal_presenter_init(void)
{
    cocoa_metal_ensure_locks();
    if (qatomic_read(&cocoa_metal_presenter_inited)) {
        return;
    }
    qemu_mutex_lock(&cocoa_metal_wake_lock);
    cocoa_metal_stop = false;
    cocoa_metal_present_requested = false;
    cocoa_metal_force_requested = false;
    qemu_mutex_unlock(&cocoa_metal_wake_lock);
    if (!cocoa_metal_exit_sem) {
        cocoa_metal_exit_sem = dispatch_semaphore_create(0);
    }
    NSThread *thr = [[NSThread alloc] initWithBlock:^{
        cocoa_metal_presenter_thread_entry();
    }];
    thr.name = @"qemu-cocoa-metal";
    thr.qualityOfService = NSQualityOfServiceUserInitiated;
    cocoa_metal_thread = thr;
    qatomic_set(&cocoa_metal_presenter_inited, true);
    [thr start];
}

static void cocoa_metal_presenter_shutdown(void)
{
    if (!qatomic_xchg(&cocoa_metal_presenter_inited, false)) {
        return;
    }
    qemu_mutex_lock(&cocoa_metal_wake_lock);
    cocoa_metal_stop = true;
    qemu_cond_signal(&cocoa_metal_cond);
    qemu_mutex_unlock(&cocoa_metal_wake_lock);
    if (cocoa_metal_exit_sem) {
        dispatch_semaphore_wait(cocoa_metal_exit_sem, DISPATCH_TIME_FOREVER);
        dispatch_release(cocoa_metal_exit_sem);
        cocoa_metal_exit_sem = NULL;
    }
    if (cocoa_metal_thread != nil) {
        [cocoa_metal_thread release];
        cocoa_metal_thread = nil;
    }
}

static void cocoa_iosurf_schedule_present_src(bool force, int src)
{
    if (!qatomic_read(&cocoa_metal_presenter_inited) ||
        qatomic_read(&cocoa_metal_active)) {
        return;
    }
    uint64_t now_ns = cocoa_now_ns();
    if (force) {
        qatomic_set(&cocoa_iosurf_main_force, 1);
    }
    if (qatomic_cmpxchg(&cocoa_iosurf_main_pending, 0, 1) == 0) {
        qatomic_set(&cocoa_iosurf_main_wake_src, src);
        qatomic_set(&cocoa_iosurf_main_wake_ns, now_ns);
        dispatch_async(dispatch_get_main_queue(), ^{
            bool f = qatomic_xchg(&cocoa_iosurf_main_force, 0) != 0;
            int wsrc = qatomic_xchg(&cocoa_iosurf_main_wake_src, 0);
            uint64_t wns = qatomic_xchg(&cocoa_iosurf_main_wake_ns, 0);
            qatomic_set(&cocoa_iosurf_main_pending, 0);
            if (cocoaView != nil) {
                [cocoaView presentIosurfaceLayerOnMainForce:(f ? YES : NO)
                                                    wakeSrc:wsrc
                                                     wakeNs:wns];
            }
        });
    }
}

static void cocoa_iosurf_schedule_present(void)
{
    cocoa_iosurf_schedule_present_src(false, 3);
}

static void cocoa_iosurf_on_zc_ready(void)
{
    uint64_t now_ns = cocoa_now_ns();
    cocoa_metal_ensure_locks();
    qemu_spin_lock(&cocoa_timing_spin);
    if (cocoa_zc_ready_ns > 0 && now_ns >= cocoa_zc_ready_ns) {
        cocoa_zc_dt_us = (now_ns - cocoa_zc_ready_ns) / 1000ULL;
    }
    cocoa_zc_ready_ns = now_ns;
    qemu_spin_unlock(&cocoa_timing_spin);

    if (qatomic_read(&cocoa_window_visible_atomic) != 0) {
        cocoa_iosurf_schedule_present_src(false, 1);
    }
}

static int cocoa_main(void)
{
    COCOA_DEBUG("Main thread: entering OSX run loop\n");
    [NSApp run];
    COCOA_DEBUG("Main thread: left OSX run loop, which should never happen\n");

    abort();
}



static void cocoa_request_view_redraw_async(void)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        if (cocoaView != nil) {
            [cocoaView setNeedsDisplay:YES];
        }
    });
}

#pragma mark qemu
static void cocoa_update(DisplayChangeListener *dcl,
                         int x, int y, int w, int h)
{
    if (qatomic_read(&cocoa_metal_active) || qemu_metal_zc_is_active()) {
        return;
    }
    if (qatomic_read(&cocoa_window_visible_atomic) == 0) {
        qatomic_set(&cocoa_fb_occluded_dirty, 1u);
        return;
    }
    DisplaySurface *surface = dcl->con ? qemu_console_surface(dcl->con) : NULL;
    if (surface && surface->image) {
        cocoa_fb_copy_rect_from_pixman(surface->image, x, y, w, h);
    }
    cocoa_note_2d_update();
    COCOA_DEBUG("qemu_cocoa: cocoa_update\n");

    dispatch_async(dispatch_get_main_queue(), ^{
        NSRect rect = NSMakeRect(x, [cocoaView gscreen].height - y - h, w, h);
        [cocoaView setNeedsDisplayInRect:rect];
    });
}

static void cocoa_switch(DisplayChangeListener *dcl,
                         DisplaySurface *surface)
{
    qatomic_set(&cocoa_metal_active, false);
    if (surface == NULL || surface->image == NULL) {
        return;
    }
    pixman_image_t *image = surface->image;
    int w = pixman_image_get_width(image);
    int h = pixman_image_get_height(image);

    COCOA_DEBUG("qemu_cocoa: cocoa_switch\n");

    /* Copy synchronously under BQL before the display device can free or
     * replace the underlying backing buffer (e.g. vmsvga_screen_base_clear). */
    cocoa_fb_copy_full_from_pixman(image);
    qatomic_set(&cocoa_fb_occluded_dirty, 0u);

    dispatch_async(dispatch_get_main_queue(), ^{
        if (cocoaView != nil) {
            [cocoaView switchSurfaceWidth:w height:h];
        }
    });
}

static void cocoa_refresh(DisplayChangeListener *dcl)
{
    uint64_t now_ns = cocoa_now_ns();
    COCOA_DEBUG("qemu_cocoa: cocoa_refresh\n");
    cocoa_in_refresh = true;
    if (!qatomic_read(&cocoa_metal_active)) {
        qemu_console_hw_update(dcl->con);
    }
    cocoa_in_refresh = false;

    if (!qatomic_read(&cocoa_metal_active) &&
        qatomic_read(&cocoa_window_visible_atomic) != 0) {
        if (qemu_metal_zc_is_active()) {
            if (qemu_metal_zc_has_new_frame(
                    qatomic_read(&cocoa_iosurf_last_seq_hint))) {
                cocoa_iosurf_schedule_present();
            }
        } else if (qatomic_xchg(&cocoa_fb_occluded_dirty, 0u) != 0) {
            DisplaySurface *surface =
                dcl->con ? qemu_console_surface(dcl->con) : NULL;
            if (surface && surface->image) {
                cocoa_fb_copy_full_from_pixman(surface->image);
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (cocoaView != nil) {
                        [cocoaView setNeedsDisplay:YES];
                    }
                });
            }
        }
    }

    cocoa_update_dcl_refresh_bql(dcl, now_ns);
}

static void cocoa_metal_scanout(DisplayChangeListener *dcl, void *texture,
                                void (*done)(void *), void *opaque)
{
    qatomic_set(&cocoa_metal_active, true);
    id<MTLTexture> retained = [(id<MTLTexture>)texture retain];
    dispatch_async(dispatch_get_main_queue(), ^{
        [cocoaView presentMetal:retained done:done opaque:opaque];
        [retained release];
    });
}

static void cocoa_mouse_set(DisplayChangeListener *dcl, int x, int y, bool on)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [cocoaView setMouseX:x y:y on:on];
    });
}

static void cocoa_cursor_define(DisplayChangeListener *dcl, QEMUCursor *cursor)
{
    (void)dcl;
    if (cursor) {
        cursor_ref(cursor);
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [cocoaView setCursor:cursor];
        if (cursor) {
            cursor_unref(cursor);
        }
    });
}

static void cocoa_display_init(DisplayState *ds, DisplayOptions *opts)
{
    NSAutoreleasePool * pool = [[NSAutoreleasePool alloc] init];

    COCOA_DEBUG("qemu_cocoa: cocoa_display_init\n");

    if (!cocoa_no_activate_enabled()) {
        // Pull this console process up to being a fully-fledged graphical
        // app with a menubar and Dock icon
        ProcessSerialNumber psn = { 0, kCurrentProcess };
        TransformProcessType(&psn, kProcessTransformToForegroundApplication);
    }

    [QemuApplication sharedApplication];
    if (cocoa_no_activate_enabled()) {
        /* Prohibited policy guarantees the process can never activate, steal
         * focus, show in the Dock, or trigger a Space switch while still
         * running the full AppKit event loop, pasteboard, and AX resize. */
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
    }

    // Create an Application controller
    QemuCocoaAppController *controller = [[QemuCocoaAppController alloc]
        initWithInitialResizable:opts->u.cocoa.has_zoom_to_fit && opts->u.cocoa.zoom_to_fit];
    [NSApp setDelegate:controller];

    /* if fullscreen mode is to be used */
    if (opts->has_full_screen && opts->full_screen) {
        [[cocoaView window] toggleFullScreen: nil];
    }
    if (opts->u.cocoa.has_full_grab && opts->u.cocoa.full_grab) {
        [controller setFullGrab: nil];
    }

    if (opts->has_show_cursor && opts->show_cursor) {
        cursor_hide = 0;
    }
    if (opts->u.cocoa.has_swap_opt_cmd) {
        swap_opt_cmd = opts->u.cocoa.swap_opt_cmd;
    }

    if (opts->u.cocoa.has_left_command_key && !opts->u.cocoa.left_command_key) {
        left_command_key_enabled = 0;
    }

    if ((opts->u.cocoa.has_zoom_to_fit && opts->u.cocoa.zoom_to_fit) ||
        cocoa_dynamic_res_enabled()) {
        [cocoaView window].styleMask |= NSWindowStyleMaskResizable;
    }

    if (opts->u.cocoa.has_zoom_interpolation && opts->u.cocoa.zoom_interpolation) {
        zoom_interpolation = kCGInterpolationLow;
    }

    create_initial_menus();
    /*
     * Create the menu entries which depend on QEMU state (for consoles
     * and removable devices). These make calls back into QEMU functions,
     * which is OK because at this point we know that the second thread
     * holds the BQL and is synchronously waiting for us to
     * finish.
     */
    add_console_menu_entries();
    addRemovableDevicesMenuItems();

    qatomic_set(&cocoa_last_input_ns, 0);
    qatomic_set(&cocoa_last_2d_update_ns, cocoa_now_ns());
    qemu_mutex_init(&cocoa_mouse_lock);
    cocoa_mouse_bh = qemu_bh_new(cocoa_mouse_bh_cb, NULL);
    cocoa_activity_bh = qemu_bh_new(cocoa_activity_bh_cb, NULL);
    cocoa_mouse_bh_ready = true;

    qemu_console_register_listener(qemu_console_lookup_default(),
                                   &dcl, &dcl_ops);
    /* Probe host display nominal refresh rate (e.g. 120 Hz ProMotion, 75 Hz,
     * 60 Hz) before guest boot so vm3dmp.sys gets the exact host cadence via
     * guestinfo.svga.wddm.vsyncDefaultHz and dcl pumps at matching interval. */
    {
        NSScreen *initScreen = ([cocoaView window] ? [[cocoaView window] screen] : nil)
                               ?: [NSScreen mainScreen];
        uint32_t hostHz = 0;
        uint64_t periodNs = cocoa_query_screen_refresh_period_ns(initScreen,
                                                                 &hostHz);
        if (hostHz >= 24) {
            vmport_runtime_set_host_refresh_hz(hostHz);
        }
        if (periodNs > 0) {
            qatomic_set(&cocoa_display_period_ns_atomic, periodNs);
        }
        cocoa_dcl_cur_refresh_ns = periodNs;
        qemu_console_listener_set_refresh_ns(&dcl, periodNs);
        qemu_guest_compute_register_cb(cocoa_guest_compute_cb, NULL);
        cocoa_sync_app_nap_activity_on_main();
        cocoa_update_task_foreground_policy(cocoa_want_app_nap_assertion());
        cocoa_vsync_init(initScreen);
        cocoa_update_dcl_refresh_bql(&dcl, cocoa_now_ns());
    }
    kbd = qkbd_state_init(dcl.con);
    qemu_add_mouse_mode_change_notifier(&mouse_mode_change_notifier);
    [cocoaView notifyMouseModeChange];
    [cocoaView syncMetalGeometrySnapshotOnMain];
    [cocoaView updateUIInfo];

    qemu_mutex_init(&cblock);
    qemu_cond_init(&cbcond);
    cbowner = [[QemuCocoaPasteboardTypeOwner alloc] init];
    qemu_clipboard_peer_register(&cbpeer);

    cocoa_metal_presenter_init();
    qemu_metal_zc_set_notify_cb(cocoa_iosurf_on_zc_ready);
    qemu_metal_zc_set_frontend_ready(true);

    [pool release];

    /*
     * The Cocoa UI will run the NSApplication runloop on the main thread
     * rather than the default Core Foundation one.
     */
    qemu_main = cocoa_main;
}

static void cocoa_display_cleanup(void)
{
    if (!kbd) {
        return;
    }

    qemu_guest_compute_register_cb(NULL, NULL);
    qemu_metal_zc_set_frontend_ready(false);
    qemu_metal_zc_set_notify_cb(NULL);
    cocoa_metal_presenter_shutdown();
    cocoa_vsync_shutdown();
    cocoa_metal_ensure_locks();
    qemu_mutex_lock(&cocoa_fb_lock);
    g_free(cocoa_fb_buf);
    cocoa_fb_buf = NULL;
    cocoa_fb_cap = 0;
    cocoa_fb_size = 0;
    cocoa_fb_w = 0;
    cocoa_fb_h = 0;
    cocoa_fb_stride = 0;
    cocoa_fb_bpp = 0;
    qemu_mutex_unlock(&cocoa_fb_lock);
    qemu_mutex_lock(&cocoa_activity_lock);
    if (cocoa_app_nap_activity) {
        [[NSProcessInfo processInfo] endActivity:cocoa_app_nap_activity];
        [cocoa_app_nap_activity release];
        cocoa_app_nap_activity = nil;
    }
    qatomic_set(&cocoa_app_nap_held_atomic, 0u);
    qemu_mutex_unlock(&cocoa_activity_lock);
    cocoa_mouse_bh_ready = false;
    if (cocoa_activity_bh) {
        qemu_bh_delete(cocoa_activity_bh);
        cocoa_activity_bh = NULL;
    }
    if (cocoa_mouse_bh) {
        qemu_bh_delete(cocoa_mouse_bh);
        cocoa_mouse_bh = NULL;
    }

    qemu_console_unregister_listener(&dcl);
    g_clear_pointer(&kbd, qkbd_state_free);
    qemu_remove_mouse_mode_change_notifier(&mouse_mode_change_notifier);
    qemu_clipboard_peer_unregister(&cbpeer);
    g_clear_pointer(&cbinfo, qemu_clipboard_info_unref);
    cocoa_clipboard_wake_waiters();
    qemu_cond_destroy(&cbcond);
    qemu_mutex_destroy(&cblock);
    [cbowner release];
    cbowner = nil;
}

static QemuDisplay qemu_display_cocoa = {
    .type       = DISPLAY_TYPE_COCOA,
    .init       = cocoa_display_init,
    .cleanup    = cocoa_display_cleanup,
};

static void register_cocoa(void)
{
    qemu_display_register(&qemu_display_cocoa);
}

type_init(register_cocoa);
