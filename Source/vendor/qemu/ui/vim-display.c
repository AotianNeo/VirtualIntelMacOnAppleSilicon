/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Out-of-process AppKit display bridge: supports both zero-copy IOSurface
 * slot presentation (when vmsvga3d Metal ZC is active + VIM_SURFACE_SERVICE
 * is provided) and shared-memory framebuffer presentation (BIOS/UEFI/fallback),
 * plus hardware cursor, VSync, window visibility/focus, compute-state App Nap
 * assertions, and idle/occlusion refresh throttling. */
#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "qemu/main-loop.h"
#include "qemu/cutils.h"
#include "qemu/timer.h"
#include "ui/console.h"
#include "ui/vim-display.h"
#include "ui/vim-host-bridge.h"
#include "system/system.h"
#ifdef CONFIG_OPENGL
#include <epoxy/egl.h>
#include <epoxy/gl.h>
#include "ui/egl-helpers.h"
#endif
#include "hw/display/apple-gfx-app-wire.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <servers/bootstrap.h>
#include <mach/mach.h>
#if defined(__aarch64__)
#include <arm_neon.h>
#endif

typedef void (*vim_metal_surface_release_cb)(void *opaque, uint64_t ack_ns);

extern bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                        uint32_t x, uint32_t y,
                                        uint32_t w, uint32_t h,
                                        void *dst, uint32_t dst_stride);
extern bool vim_metal_surface_submit(void *mtl_texture,
                                     uint32_t x, uint32_t y,
                                     uint32_t w, uint32_t h,
                                     vim_metal_surface_release_cb release_cb,
                                     void *release_opaque,
                                     bool *out_busy);
extern void vim_metal_surface_bump_generation(void);

#define VIM_FRAME_SIZE (8192u * 8192u * 4u)
#define VIM_ZC_SLOTS 4u
#define VIM_IDLE_HOLD_NS  (500ULL * SCALE_MS)
#define VIM_IDLE_EVENT_NS (1000ULL * SCALE_MS)
#define VIM_IDLE_POLL_NS  (100ULL * SCALE_MS)

typedef struct VIMDisplay {
    DisplayChangeListener dcl;
    uint8_t *frame;
    int socket;
    bool dirty, busy;
    bool event_driven, refreshing;
    QEMUBH *event_bh;
    QEMUBH *bridge_bh;
    uint64_t sequence;
    AppleGFXAppMessage input;
    size_t input_used;
    QEMUCursor *cursor;
    bool cursor_owned, cursor_dirty, visibility_dirty, cursor_visible;
    /* Authoritative guest-tracked cursor position (dpy_mouse_set x/y),
     * forwarded alongside visibility for relative mouse mode sprite tracking. */
    int cursor_x, cursor_y;
    uint8_t *output;
    size_t output_size, output_sent;

    /* Zero-copy IOSurface slot transport (VIM_SURFACE_SERVICE, SVGA3D 'VIMU'). */
    DisplayGLCtx glctx;
    mach_port_t surface_port;
    bool zc_frontend_ready;
    bool zc_was_active;
    bool zc_dirty;
    bool zc_inflight;
    int zc_inflight_slot;
    uint32_t zc_inflight_gen;
    uint64_t zc_last_seq;
    uint32_t zc_exported_gen[VIM_ZC_SLOTS];
    uint32_t zc_exported_w[VIM_ZC_SLOTS];
    uint32_t zc_exported_h[VIM_ZC_SLOTS];

    /* Native Metal / GL scanout state (VirtIO-GPU Neptune 'VIMS' / Venus GL). */
    void *metal_handle;
    void (*metal_release)(void *);
    uint32_t metal_x, metal_y, metal_w, metal_h;
    uint32_t req_width, req_height, req_scale, req_refresh_mhz;
    int surface_in_flight;
    uint64_t surface_acks, surface_ack_ns, surface_ack_max;
#ifdef CONFIG_OPENGL
    EGLDisplay egl_dpy;
    EGLConfig egl_cfg;
    EGLSurface egl_surf;
    EGLContext egl_ctx;
    GLuint gl_tex_id;
    GLuint gl_fbo;
    uint8_t *gl_readback_buf;
    size_t gl_readback_cap;
    bool gl_y_0_top;
    uint32_t gl_x, gl_y, gl_w, gl_h, gl_backing_h;
    unsigned gl_timing_frames;
    bool gl_logged_scanout, gl_logged_readback;
#endif

    /* Visibility, focus, input pulse, refresh throttling, VSync, compute. */
    bool window_visible;
    bool window_focused;
    bool idle_throttle;
    uint64_t last_activity_ns;
    uint64_t explicit_refresh_ns;
    uint32_t host_hz;
    uint64_t cur_refresh_ns;

    bool vsync_arm_dirty;
    uint32_t vsync_arm_pending_val;
    bool vsync_sent_once;
    bool vsync_last_sent_armed;
    uint32_t vsync_last_sent_hz;

    bool compute_dirty;
    uint32_t compute_pending_val;
    bool compute_sent_once;
    bool compute_last_sent;

    /* Explicit numeric diagnosis only; no pixel capture or normal logging. */
    bool timing;
    uint64_t timing_start, last_refresh, frame_sent;
    uint64_t refreshes, frames, updates, update_bytes, busy_refreshes;
    uint64_t refresh_gaps, refresh_gap_ns, refresh_gap_max, refresh_work_ns, copy_ns;
    uint64_t acks, ack_ns, ack_max;
} VIMDisplay;

static VIMDisplay *vim_primary_display;

static void vim_read(void *opaque);
static void vim_bridge_bh(void *opaque);
static void vim_update_dcl_refresh(VIMDisplay *s);

static G_NORETURN void vim_fail(const char *reason)
{
    error_report("Virtual Intel Mac installer display: %s", reason);
    exit(1);
}

static void vim_kick_pending(VIMDisplay *s)
{
    /* Coalesce notifications; an owned shared frame is never overwritten.
     * ACK or completion of a partial metadata write wakes pending work. */
    if ((s->event_driven || qatomic_read(&s->zc_dirty)) &&
        !s->refreshing && !s->output) {
        if (qatomic_read(&s->zc_dirty) || qatomic_read(&s->vsync_arm_dirty) ||
            qatomic_read(&s->compute_dirty)) {
            qemu_bh_schedule(s->bridge_bh);
        }
        if (s->event_driven && s->window_visible &&
            (s->cursor_dirty || s->visibility_dirty ||
             (qatomic_read(&s->dirty) && !s->busy))) {
            qemu_bh_schedule(s->event_bh);
        }
    }
}

static void vim_kick(VIMDisplay *s)
{
    if (s->window_visible && s->idle_throttle) {
        s->last_activity_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
        /* The refresh callback itself recalculates the interval on return. */
        if (!s->refreshing && s->cur_refresh_ns >= VIM_IDLE_POLL_NS) {
            vim_update_dcl_refresh(s);
        }
    }
    vim_kick_pending(s);
}

static void vim_write(void *opaque)
{
    VIMDisplay *s = opaque;
    while (s->output_sent < s->output_size) {
        ssize_t n = write(s->socket, s->output + s->output_sent,
                          s->output_size - s->output_sent);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            qemu_set_fd_handler(s->socket, vim_read, vim_write, s);
            return;
        }
        if (n <= 0) {
            error_report("Virtual Intel Mac display connection closed");
            exit(1);
        }
        s->output_sent += n;
    }
    g_clear_pointer(&s->output, g_free);
    s->output_size = s->output_sent = 0;
    qemu_set_fd_handler(s->socket, vim_read, NULL, s);
    if (qatomic_read(&s->compute_dirty) || qatomic_read(&s->vsync_arm_dirty) ||
        qatomic_read(&s->zc_dirty) || s->cursor_dirty || s->visibility_dirty ||
        (qatomic_read(&s->dirty) && !s->busy)) {
        qemu_bh_schedule(s->bridge_bh);
    }
    vim_kick_pending(s);
}

static void vim_send(VIMDisplay *s, const AppleGFXAppMessage *message,
                     const void *pixels, size_t bytes)
{
    assert(!s->output);
    s->output_size = sizeof(*message) + bytes;
    s->output = g_malloc(s->output_size);
    memcpy(s->output, message, sizeof(*message));
    if (bytes) {
        memcpy(s->output + sizeof(*message), pixels, bytes);
    }
    vim_write(s);
}

static void vim_zc_notify_cb(void)
{
    VIMDisplay *s = qatomic_read(&vim_primary_display);

    if (s != NULL) {
        qatomic_set(&s->zc_dirty, true);
        qemu_bh_schedule(s->bridge_bh);
    }
}

static void vim_vsync_arm_cb(bool armed)
{
    VIMDisplay *s = qatomic_read(&vim_primary_display);

    if (s != NULL) {
        qatomic_set(&s->vsync_arm_pending_val, armed ? 1u : 0u);
        qatomic_set(&s->vsync_arm_dirty, true);
        qemu_bh_schedule(s->bridge_bh);
    }
}

static void vim_guest_compute_cb(bool active, void *opaque)
{
    VIMDisplay *s = opaque;

    if (s != NULL) {
        qatomic_set(&s->compute_pending_val, active ? 1u : 0u);
        qatomic_set(&s->compute_dirty, true);
        qemu_bh_schedule(s->bridge_bh);
    }
}

static void vim_metal_surface_released(void *opaque, uint64_t ack_ns)
{
    VIMDisplay *s = opaque;
    qatomic_dec(&s->surface_in_flight);
    if (ack_ns == 0) {
        /* Failed/aborted VIMS submit: retry on next refresh/kick. */
        qatomic_set(&s->dirty, true);
    }
    if (s->timing && ack_ns > 0) {
        qatomic_inc(&s->surface_acks);
        qatomic_add(&s->surface_ack_ns, ack_ns);
        uint64_t prev = qatomic_read(&s->surface_ack_max);
        while (ack_ns > prev &&
               qatomic_cmpxchg(&s->surface_ack_max, prev, ack_ns) != prev) {
            prev = qatomic_read(&s->surface_ack_max);
        }
    }
    if (s->event_bh) {
        qemu_bh_schedule(s->event_bh);
    }
}

#ifdef CONFIG_OPENGL
static void vim_copy_rgba_to_bgra(uint8_t *dst_base, unsigned dst_stride,
                                  const uint8_t *src_base, size_t src_stride,
                                  unsigned w, unsigned h, bool y_0_top)
{
#if defined(__aarch64__)
    static const uint8_t kPerm[16] = {
        2, 1, 0, 3,  6, 5, 4, 7,
        10, 9, 8, 11, 14, 13, 12, 15
    };
    static const uint8_t kAlpha[16] = {
        0, 0, 0, 0xFF, 0, 0, 0, 0xFF,
        0, 0, 0, 0xFF, 0, 0, 0, 0xFF
    };
    uint8x16_t perm = vld1q_u8(kPerm);
    uint8x16_t alpha_ff = vld1q_u8(kAlpha);
#endif
    for (unsigned y = 0; y < h; y++) {
        unsigned src_y = y_0_top ? (h - 1 - y) : y;
        const uint8_t *src = src_base + src_y * src_stride;
        uint8_t *dst = dst_base + (size_t)y * dst_stride;
        unsigned x = 0;
#if defined(__aarch64__)
        for (; x + 4 <= w; x += 4, src += 16, dst += 16) {
            uint8x16_t v = vld1q_u8(src);
            vst1q_u8(dst, vorrq_u8(vqtbl1q_u8(v, perm), alpha_ff));
        }
#endif
        for (; x < w; x++, src += 4, dst += 4) {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = 0xFF;
        }
    }
}
#endif

static void vim_release_metal(VIMDisplay *s)
{
    if (s->metal_handle) {
        void *h = s->metal_handle;
        void (*cb)(void *) = s->metal_release;
        s->metal_handle = NULL;
        s->metal_release = NULL;
        s->metal_x = s->metal_y = s->metal_w = s->metal_h = 0;
        if (cb) {
            cb(h);
        }
    }
}

bool vim_display_set_metal_scanout(QemuConsole *con,
                                   void *mtl_texture,
                                   void (*release_cb)(void *),
                                   uint32_t x, uint32_t y,
                                   uint32_t w, uint32_t h)
{
    VIMDisplay *s = qatomic_read(&vim_primary_display);
    if (!s || !mtl_texture || (con && s->dcl.con != con)) {
        return false;
    }
    bool scanout_changed = false;
#ifdef CONFIG_OPENGL
    if (s->gl_tex_id != 0) {
        scanout_changed = true;
    }
    s->gl_tex_id = 0;
    s->gl_backing_h = 0;
#endif
    if (s->metal_w != w || s->metal_h != h || s->metal_x != x || s->metal_y != y) {
        scanout_changed = true;
    }
    vim_release_metal(s);
    if (scanout_changed) {
        /* Only bump VIMS generation on actual transport/geometry change so
         * trailing GPU completions for routine same-size pageflips aren't dropped. */
        vim_metal_surface_bump_generation();
    }
    s->metal_handle = mtl_texture;
    s->metal_release = release_cb;
    s->metal_x = x;
    s->metal_y = y;
    s->metal_w = w;
    s->metal_h = h;
    qatomic_set(&s->dirty, true);
    vim_kick(s);
    return true;
}

static void vim_gl_scanout_disable(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    vim_release_metal(s);
    vim_metal_surface_bump_generation();
#ifdef CONFIG_OPENGL
    s->gl_tex_id = 0;
#endif
    qatomic_set(&s->dirty, true);
    vim_kick(s);
}

static void vim_gl_scanout_texture(DisplayChangeListener *dcl,
                                   uint32_t backing_id,
                                   bool backing_y_0_top,
                                   uint32_t backing_width,
                                   uint32_t backing_height,
                                   uint32_t x, uint32_t y,
                                   uint32_t w, uint32_t h,
                                   void *d3d_tex2d)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    (void)backing_width;
    (void)backing_height;
    (void)d3d_tex2d;
    vim_release_metal(s);
    vim_metal_surface_bump_generation();
#ifdef CONFIG_OPENGL
    if (s->timing && !s->gl_logged_scanout && backing_id) {
        fprintf(stderr, "vim-display: scanout_texture id=%u %ux%u y0top=%d\n",
                backing_id, w, h, (int)backing_y_0_top);
        s->gl_logged_scanout = true;
    }
    s->gl_tex_id = backing_id;
    s->gl_y_0_top = backing_y_0_top;
    s->gl_x = x;
    s->gl_y = y;
    s->gl_w = w;
    s->gl_h = h;
    s->gl_backing_h = backing_height;
#else
    (void)backing_id;
    (void)backing_y_0_top;
    (void)x;
    (void)y;
    (void)w;
    (void)h;
#endif
    qatomic_set(&s->dirty, true);
    vim_kick(s);
}

static void vim_gl_update(DisplayChangeListener *dcl,
                          uint32_t x, uint32_t y, uint32_t w, uint32_t h)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    (void)x;
    (void)y;
    (void)w;
    (void)h;
    qatomic_set(&s->dirty, true);
    vim_kick(s);
}

static QEMUGLContext vim_gl_create_context(DisplayGLCtx *dgc, QEMUGLParams *params)
{
#ifdef CONFIG_OPENGL
    VIMDisplay *s = container_of(dgc, VIMDisplay, glctx);
    if (s->egl_dpy != EGL_NO_DISPLAY) {
        EGLint ctx_attribs[] = {
            EGL_CONTEXT_MAJOR_VERSION, 3,
            EGL_CONTEXT_MINOR_VERSION, 0,
            EGL_NONE,
        };
        eglBindAPI(EGL_OPENGL_ES_API);
        EGLContext ctx = eglCreateContext(s->egl_dpy, s->egl_cfg, s->egl_ctx, ctx_attribs);
        if (ctx != EGL_NO_CONTEXT) {
            return (QEMUGLContext)ctx;
        }
        EGLint ctx_attribs2[] = {
            EGL_CONTEXT_MAJOR_VERSION, 2,
            EGL_NONE,
        };
        ctx = eglCreateContext(s->egl_dpy, s->egl_cfg, s->egl_ctx, ctx_attribs2);
        if (ctx == EGL_NO_CONTEXT) {
            error_report("vim-display: eglCreateContext failed: 0x%x", eglGetError());
        }
        return (QEMUGLContext)ctx;
    }
#endif
    (void)dgc;
    (void)params;
    return NULL;
}

static void vim_gl_destroy_context(DisplayGLCtx *dgc, QEMUGLContext ctx)
{
#ifdef CONFIG_OPENGL
    VIMDisplay *s = container_of(dgc, VIMDisplay, glctx);
    if (s->egl_dpy != EGL_NO_DISPLAY && ctx && (EGLContext)ctx != s->egl_ctx) {
        eglDestroyContext(s->egl_dpy, (EGLContext)ctx);
    }
#else
    (void)dgc;
    (void)ctx;
#endif
}

static int vim_gl_make_context_current(DisplayGLCtx *dgc, QEMUGLContext ctx)
{
#ifdef CONFIG_OPENGL
    VIMDisplay *s = container_of(dgc, VIMDisplay, glctx);
    if (s->egl_dpy != EGL_NO_DISPLAY) {
        EGLSurface surf = ctx ? s->egl_surf : EGL_NO_SURFACE;
        return eglMakeCurrent(s->egl_dpy, surf, surf, (EGLContext)ctx) ? 0 : -1;
    }
#endif
    (void)dgc;
    (void)ctx;
    return -1;
}

static bool vim_gl_is_compatible_dcl(DisplayGLCtx *dgc, DisplayChangeListener *dcl)
{
    (void)dgc;
    return dcl->ops->dpy_gl_update != NULL;
}

static const DisplayGLCtxOps vim_gl_ctx_ops = {
    .dpy_gl_ctx_is_compatible_dcl = vim_gl_is_compatible_dcl,
    .dpy_gl_ctx_create = vim_gl_create_context,
    .dpy_gl_ctx_destroy = vim_gl_destroy_context,
    .dpy_gl_ctx_make_current = vim_gl_make_context_current,
};

static bool vim_has_push_scanout(const VIMDisplay *s)
{
    if (s->metal_handle) {
        return true;
    }
#ifdef CONFIG_OPENGL
    if (s->gl_tex_id) {
        return true;
    }
#endif
    return false;
}

static void vim_update_dcl_refresh(VIMDisplay *s)
{
    uint64_t target_ns;

    if (!s || !s->dcl.con) {
        return;
    }

    /* The console refresh timer is separate from the guest VBlank IRQ. */
    if (s->window_visible && s->window_focused) {
        uint32_t hz = s->host_hz >= 24 && s->host_hz <= 240 ? s->host_hz : 60;
        target_ns = s->explicit_refresh_ns ? s->explicit_refresh_ns
                                           : NANOSECONDS_PER_SECOND / hz;
    } else if (qemu_metal_zc_is_active()) {
        /* Completed zero-copy frames already notify the bridge directly. */
        target_ns = 3000000000ULL;
    } else if (!s->window_visible && qemu_svga_has_capability_provider()) {
        /* Keep the existing one-second SVGA service poll in 2D mode. */
        target_ns = NANOSECONDS_PER_SECOND;
    } else {
        target_ns = s->window_visible ? VIM_IDLE_POLL_NS :
                    (uint64_t)GUI_REFRESH_INTERVAL_IDLE * SCALE_MS;
    }

    /* Keep the focused SVGA path at host cadence, including its 2D fallback.
     * Neptune/GL page flips wake us directly. Software VGA still needs a
     * periodic dirty-VRAM scan even with event delivery enabled. */
    if (s->idle_throttle && s->window_visible && !s->busy &&
        !qatomic_read(&s->dirty) && !qatomic_read(&s->surface_in_flight) &&
        !s->cursor_dirty && !s->visibility_dirty) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
        if (now >= s->last_activity_ns &&
            now - s->last_activity_ns >= VIM_IDLE_HOLD_NS &&
            !qemu_svga_has_capability_provider()) {
            uint64_t idle_ns = s->event_driven && vim_has_push_scanout(s) ?
                               VIM_IDLE_EVENT_NS : VIM_IDLE_POLL_NS;
            target_ns = MAX(target_ns, idle_ns);
        }
    }

    if (s->cur_refresh_ns != target_ns ||
        s->dcl.update_interval_ns != target_ns) {
        s->cur_refresh_ns = target_ns;
        qemu_console_listener_set_refresh_ns(&s->dcl, target_ns);
    }
}

static bool vim_flush_cursor(VIMDisplay *s)
{
    if (s->output) {
        return false;
    }
    if (s->cursor_dirty) {
        if (s->cursor) {
            QEMUCursor *c = s->cursor;
            if (c->width > 0 && c->width <= 256 &&
                c->height > 0 && c->height <= 256) {
                uint32_t hx = (uint32_t)MIN(MAX(c->hot_x, 0), (int)c->width - 1);
                uint32_t hy = (uint32_t)MIN(MAX(c->hot_y, 0), (int)c->height - 1);
                AppleGFXAppMessage cursor = {
                    .magic = APPLE_GFX_APP_MAGIC,
                    .operation = APPLE_GFX_APP_CURSOR_GLYPH,
                    .width = c->width,
                    .height = c->height,
                    .stride = hx | (hy << 16),
                };
                vim_send(s, &cursor, c->data, (size_t)c->width * c->height * 4);
            }
        } else {
            AppleGFXAppMessage clear = {
                .magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_CURSOR_GLYPH,
            };
            vim_send(s, &clear, NULL, 0);
        }
        s->cursor_dirty = false;
        if (s->output) {
            return false;
        }
    }
    if (s->visibility_dirty) {
        if (s->cursor_owned) {
            AppleGFXAppMessage state = {
                .magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_CURSOR_STATE,
                .width = s->cursor_visible,
                .height = (uint32_t)MAX(s->cursor_x, 0),
                .stride = (uint32_t)MAX(s->cursor_y, 0),
            };
            vim_send(s, &state, NULL, 0);
        }
        s->visibility_dirty = false;
        if (s->output) {
            return false;
        }
    }
    return true;
}

static bool vim_flush_control(VIMDisplay *s)
{
    if (s->output) {
        return false;
    }
    if (qatomic_xchg(&s->compute_dirty, false)) {
        bool active = qatomic_read(&s->compute_pending_val) != 0;
        if (!s->compute_sent_once || active != s->compute_last_sent) {
            AppleGFXAppMessage msg = {
                .magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_COMPUTE_STATE,
                .width = active ? 1u : 0u,
            };
            s->compute_sent_once = true;
            s->compute_last_sent = active;
            vim_send(s, &msg, NULL, 0);
            if (s->output) {
                return false;
            }
        }
    }
    if (qatomic_xchg(&s->vsync_arm_dirty, false)) {
        bool armed = qatomic_read(&s->vsync_arm_pending_val) != 0;
        uint32_t thz = qemu_host_vsync_get_source_hz();
        if (thz < 24 || thz > 240) {
            thz = s->host_hz >= 24 && s->host_hz <= 240 ? s->host_hz : 60;
        }
        if (!s->vsync_sent_once ||
            armed != s->vsync_last_sent_armed ||
            (armed && thz != s->vsync_last_sent_hz)) {
            AppleGFXAppMessage msg = {
                .magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_VSYNC_ARM,
                .width = armed ? 1u : 0u,
                .height = armed ? thz : 0u,
            };
            s->vsync_sent_once = true;
            s->vsync_last_sent_armed = armed;
            s->vsync_last_sent_hz = armed ? thz : 0u;
            vim_send(s, &msg, NULL, 0);
            if (s->output) {
                return false;
            }
        }
    }
    return true;
}

static bool vim_try_send_zc_frame(VIMDisplay *s)
{
    if (!s->zc_frontend_ready || s->surface_port == MACH_PORT_NULL) {
        return false;
    }
    if (!qemu_metal_zc_is_active()) {
        if (s->zc_was_active) {
            if (s->busy || s->output) {
                return true;
            }
            s->zc_was_active = false;
            qatomic_set(&s->dirty, true);
            AppleGFXAppMessage deactivated = {
                .magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_IOSURFACE_SLOT,
                .sequence = ++s->sequence,
                .width = 0,
                .height = 0,
                .stride = 0,
                .reserved = 0,
            };
            vim_send(s, &deactivated, NULL, 0);
            if (s->output) {
                return true;
            }
        }
        return false;
    }

    s->zc_was_active = true;
    qatomic_set(&s->zc_dirty, false);

    if (s->busy || s->output) {
        if (s->timing && qemu_metal_zc_has_new_frame(s->zc_last_seq)) {
            s->busy_refreshes++;
        }
        return true;
    }
    if (!qemu_metal_zc_has_new_frame(s->zc_last_seq)) {
        return true;
    }

    int slot = -1;
    uint32_t w = 0, h = 0, gen = 0;
    uint64_t zc_seq = 0;
    if (!qemu_metal_zc_acquire_slot(&slot, &w, &h, &gen, &zc_seq)) {
        return true;
    }
    if (slot < 0 || slot >= (int)VIM_ZC_SLOTS || w == 0 || h == 0 || gen == 0) {
        qemu_metal_zc_release_slot(slot, gen);
        return true;
    }
    if (zc_seq == s->zc_last_seq) {
        qemu_metal_zc_release_slot(slot, gen);
        return true;
    }

    if (s->zc_exported_gen[slot] != gen ||
        s->zc_exported_w[slot] != w ||
        s->zc_exported_h[slot] != h) {
        uint32_t ew = 0, eh = 0, egen = 0;
        mach_port_t cap =
            qemu_metal_zc_export_slot_mach_port(slot, &ew, &eh, &egen);
        if (cap == MACH_PORT_NULL || egen != gen || ew != w || eh != h) {
            if (cap != MACH_PORT_NULL) {
                mach_port_deallocate(mach_task_self(), cap);
            }
            qemu_metal_zc_release_slot(slot, gen);
            qatomic_set(&s->zc_dirty, true);
            qemu_bh_schedule(s->bridge_bh);
            return true;
        }
        AppleGFXAppSurfaceSlotMachMessage m;
        memset(&m, 0, sizeof(m));
        m.header.msgh_bits = MACH_MSGH_BITS_COMPLEX |
            MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
        m.header.msgh_size = sizeof(m);
        m.header.msgh_remote_port = s->surface_port;
        m.header.msgh_local_port = MACH_PORT_NULL;
        m.header.msgh_id = VIM_SURFACE_SLOT_MESSAGE;
        m.body.msgh_descriptor_count = 1;
        m.surface.name = cap;
        m.surface.disposition = MACH_MSG_TYPE_COPY_SEND;
        m.surface.type = MACH_MSG_PORT_DESCRIPTOR;
        m.generation = gen;
        m.ticket = 0;
        m.slot = (uint32_t)slot;
        m.width = w;
        m.height = h;
        m.version = 2;
        kern_return_t kr = mach_msg(&m.header,
                                    MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                                    sizeof(m), 0, MACH_PORT_NULL, 1000,
                                    MACH_PORT_NULL);
        mach_port_deallocate(mach_task_self(), cap);
        if (kr != KERN_SUCCESS) {
            error_report("Virtual Intel Mac display: Mach slot %d export failed (%d)",
                         slot, (int)kr);
            qemu_metal_zc_release_slot(slot, gen);
            return true;
        }
        s->zc_exported_gen[slot] = gen;
        s->zc_exported_w[slot] = w;
        s->zc_exported_h[slot] = h;
    }

    s->zc_last_seq = zc_seq;
    s->zc_inflight = true;
    s->zc_inflight_slot = slot;
    s->zc_inflight_gen = gen;
    s->busy = true;
    qatomic_set(&s->dirty, false);

    AppleGFXAppMessage msg = {
        .magic = APPLE_GFX_APP_MAGIC,
        .operation = APPLE_GFX_APP_IOSURFACE_SLOT,
        .sequence = ++s->sequence,
        .width = w,
        .height = h,
        .stride = (uint32_t)slot,
        .reserved = gen,
    };
    vim_send(s, &msg, NULL, 0);
    if (s->timing) {
        s->frames++;
        s->frame_sent = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    }
    return true;
}

static void vim_bridge_bh(void *opaque)
{
    VIMDisplay *s = opaque;

    if (!vim_flush_control(s) || !s->window_visible) {
        return;
    }
    if (!vim_flush_cursor(s)) {
        return;
    }
    (void)vim_try_send_zc_frame(s);
}

static void vim_cursor_clear(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    if (s->cursor) {
        cursor_unref(s->cursor);
        s->cursor = NULL;
    }
    if (s->cursor_owned) {
        s->cursor_owned = false;
        s->cursor_visible = false;
        s->cursor_x = 0;
        s->cursor_y = 0;
        s->visibility_dirty = false;
        s->cursor_dirty = true;
        vim_kick(s);
    }
}

static void vim_cursor_define(DisplayChangeListener *dcl, QEMUCursor *cursor)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    if (!cursor) {
        vim_cursor_clear(dcl);
        return;
    }
    if (s->cursor) {
        cursor_unref(s->cursor);
    }
    s->cursor = cursor_ref(cursor);
    s->cursor_owned = true;
    s->cursor_dirty = true;
    vim_kick(s);
}

static void vim_mouse_set(DisplayChangeListener *dcl, int x, int y, bool on)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    if (!s->cursor_owned) {
        return;
    }
    s->cursor_visible = on;
    s->cursor_x = x;
    s->cursor_y = y;
    s->visibility_dirty = true;
    vim_kick(s);
}

static void vim_read(void *opaque)
{
    VIMDisplay *s = opaque;
    for (;;) {
        ssize_t n = read(s->socket, (char *)&s->input + s->input_used,
                         sizeof(s->input) - s->input_used);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        }
        if (n <= 0) {
            vim_fail("app connection closed");
        }
        s->input_used += n;
        if (s->input_used != sizeof(s->input)) {
            continue;
        }
        AppleGFXAppMessage *m = &s->input;
        if (m->magic != APPLE_GFX_APP_MAGIC) {
            vim_fail("invalid app message");
        }
        if (m->operation == APPLE_GFX_APP_ACK) {
            if (m->reserved || !s->busy || m->sequence != s->sequence ||
                m->width || m->height || m->stride) {
                vim_fail("invalid frame acknowledgement");
            }
            if (s->zc_inflight) {
                qemu_metal_zc_release_slot(s->zc_inflight_slot,
                                             s->zc_inflight_gen);
                s->zc_inflight = false;
            }
            s->busy = false;
            if (s->timing && s->frame_sent) {
                uint64_t elapsed =
                    qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - s->frame_sent;
                s->acks++;
                s->ack_ns += elapsed;
                s->ack_max = MAX(s->ack_max, elapsed);
                if (s->zc_was_active) {
                    qemu_metal_zc_record_present(elapsed / 1000ULL);
                }
            }
            if ((qemu_metal_zc_is_active() &&
                 qemu_metal_zc_has_new_frame(s->zc_last_seq)) ||
                (!qemu_metal_zc_is_active() && s->zc_was_active)) {
                qatomic_set(&s->zc_dirty, true);
                qemu_bh_schedule(s->bridge_bh);
            }
            vim_kick_pending(s);
        } else if (m->operation == APPLE_GFX_APP_SET_MODE) {
            if (m->reserved || m->sequence || m->stride > 2 ||
                m->width > 8192 || m->height > 8192) {
                vim_fail("invalid mode request");
            }
            bool same_mode = s->req_width == m->width &&
                             s->req_height == m->height &&
                             s->req_scale == m->stride;
            s->req_width = m->width;
            s->req_height = m->height;
            s->req_scale = m->stride;
            if (qemu_console_ui_info_supported(s->dcl.con)) {
                const QemuUIInfo *cur = qemu_console_get_ui_info(s->dcl.con);
                QemuUIInfo info = {.width = m->width, .height = m->height,
                                   .logical_scale = m->stride,
                                   .refresh_rate = s->req_refresh_mhz};
                /* The initial mode may predate guest driver startup. */
                if (m->width && m->height &&
                    (same_mode || (cur && cur->width == m->width &&
                                   cur->height == m->height))) {
                    if (s->timing) {
                        fprintf(stderr, "vim-display: reannounce ui info %ux%u@%umHz\n",
                                m->width, m->height, s->req_refresh_mhz);
                    }
                    qemu_console_reannounce_ui_info(s->dcl.con, &info);
                } else {
                    qemu_console_set_ui_info(s->dcl.con, &info, false);
                }
            }
        } else if (m->operation == APPLE_GFX_APP_SET_REFRESH) {
            if (m->sequence || m->height || m->stride || m->reserved ||
                m->width < 24000 || m->width > 240000) {
                vim_fail("invalid refresh rate request");
            }
            /* A live rate overrides the launch interval. Keep fractional
             * refresh precision for the console, unlike the host IRQ bridge. */
            bool rate_changed = s->req_refresh_mhz != m->width;
            s->req_refresh_mhz = m->width;
            s->explicit_refresh_ns = 1000000000000ULL / s->req_refresh_mhz;
            uint32_t hz = (m->width + 500u) / 1000u;
            if (hz >= 24 && hz <= 240) {
                uint32_t old_hz = qemu_host_vsync_get_source_hz();
                s->host_hz = hz;
                if (old_hz != hz) {
                    qemu_host_vsync_set_source_hz(hz);
                    qemu_host_vsync_notify_refresh_change(hz, old_hz, false);
                }
            }
            if (rate_changed && qemu_console_ui_info_supported(s->dcl.con)) {
                uint32_t w = s->req_width;
                uint32_t h = s->req_height;
                if ((!w || !h) && s->metal_handle && s->metal_w && s->metal_h) {
                    w = s->metal_w;
                    h = s->metal_h;
                }
                if (!w || !h) {
                    const QemuUIInfo *cur = qemu_console_get_ui_info(s->dcl.con);
                    if (cur && cur->width && cur->height) {
                        w = cur->width;
                        h = cur->height;
                    }
                }
                if (!w || !h) {
                    DisplaySurface *surf = qemu_console_surface(s->dcl.con);
                    if (surf && !surface_is_placeholder(surf)) {
                        w = surface_width(surf);
                        h = surface_height(surf);
                    }
                }
                if (w >= 320 && h >= 200 && w <= 8192 && h <= 8192) {
                    QemuUIInfo info = {.width = w, .height = h,
                                       .logical_scale = s->req_scale,
                                       .refresh_rate = s->req_refresh_mhz};
                    qemu_console_reannounce_ui_info(s->dcl.con, &info);
                }
            }
            vim_update_dcl_refresh(s);
        } else if (m->operation == APPLE_GFX_APP_WINDOW_VISIBILITY) {
            if (m->sequence || m->width > 1 || m->height > 1 ||
                (m->stride != 0 && (m->stride < 24 || m->stride > 240)) ||
                m->reserved > 1) {
                vim_fail("invalid visibility message");
            }
            bool prev_visible = s->window_visible;
            bool prev_focused = s->window_focused;
            s->window_visible = (m->width != 0);
            s->window_focused = (m->height != 0);
            qemu_metal_zc_set_visible(s->window_visible);
            qemu_host_focus_set(s->window_focused);
            if (m->reserved != 0) {
                qemu_host_vsync_note_input();
            }
            if (m->stride >= 24 && m->stride <= 240) {
                uint32_t old_hz = qemu_host_vsync_get_source_hz();
                s->host_hz = m->stride;
                if (old_hz != m->stride) {
                    qemu_host_vsync_set_source_hz(m->stride);
                    qemu_host_vsync_notify_refresh_change(m->stride, old_hz,
                                                          false);
                    if (qemu_host_vsync_is_armed()) {
                        qatomic_set(&s->vsync_arm_pending_val, 1u);
                        qatomic_set(&s->vsync_arm_dirty, true);
                        qemu_bh_schedule(s->bridge_bh);
                    }
                }
            }
            if (s->window_visible && (!prev_visible || m->reserved ||
                                      (!prev_focused && s->window_focused))) {
                /* Hidden consoles skip hardware scans. Refresh even if no
                 * damage callback was delivered while the window was away. */
                if (!prev_visible && !qemu_metal_zc_is_active()) {
                    qatomic_set(&s->dirty, true);
                }
                vim_kick(s);
            }
            vim_update_dcl_refresh(s);
        } else if (m->operation == APPLE_GFX_APP_VSYNC_TICK) {
            if (m->height || m->stride || m->reserved ||
                (m->width != 0 && (m->width < 24 || m->width > 240))) {
                vim_fail("invalid vsync tick message");
            }
            if (m->width >= 24 && m->width <= 240) {
                uint32_t old_hz = qemu_host_vsync_get_source_hz();
                s->host_hz = m->width;
                if (old_hz != m->width) {
                    qemu_host_vsync_set_source_hz(m->width);
                    qemu_host_vsync_notify_refresh_change(m->width, old_hz,
                                                          false);
                }
            }
            qemu_host_vsync_notify();
        } else if (m->operation == APPLE_GFX_APP_GUEST_POWER ||
                   m->operation == APPLE_GFX_APP_DISPLAY_POWER) {
            if (m->reserved) {
                vim_fail("invalid power message");
            }
        } else {
            vim_fail("unknown app message");
        }
        s->input_used = 0;
    }
}

static void vim_update(DisplayChangeListener *dcl, int x, int y, int w, int h)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    (void)x;
    (void)y;
    if (qemu_metal_zc_is_active() || !s->window_visible) {
        return;
    }
    qatomic_set(&s->dirty, true);
    vim_kick(s);
    if (s->timing && w > 0 && h > 0) {
        s->updates++;
        s->update_bytes += (uint64_t)w * h * 4;
    }
}

static void vim_switch(DisplayChangeListener *dcl, DisplaySurface *surface)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    (void)surface;
    if (s->window_visible) {
        qatomic_set(&s->dirty, true);
        vim_kick(s);
    }
}

static void vim_refresh_work_inner(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    if (!s->window_visible) {
        /* SVGA also drains FIFO work, IRQs and GPU queries from gfx_update. */
        if (qemu_svga_has_capability_provider()) {
            qemu_console_hw_update(dcl->con);
        }
        /* VSync arm and compute-state changes must still reach AppKit. */
        vim_flush_control(s);
        return;
    }
    qemu_console_hw_update(dcl->con);
    /* Latest cursor/control state coalesce while the app is backpressured.
     * Complete any partial message before another header; never block TCG. */
    if (!vim_flush_control(s) || !vim_flush_cursor(s)) {
        return;
    }
    if (vim_try_send_zc_frame(s)) {
        return;
    }
    if (!qatomic_read(&s->dirty) || s->busy) {
        if (s->timing && qatomic_read(&s->dirty) && s->busy) {
            s->busy_refreshes++;
        }
        return;
    }
    if (s->metal_handle) {
        unsigned w = s->metal_w, h = s->metal_h;
        if (w < 320 || h < 200 || w > 8192 || h > 8192) {
            qatomic_set(&s->dirty, false);
            return;
        }
        uint64_t started = s->timing ? qemu_clock_get_ns(QEMU_CLOCK_REALTIME) : 0;
        bool surf_busy = false;
        qatomic_set(&s->dirty, false);
        qatomic_inc(&s->surface_in_flight);
        if (vim_metal_surface_submit(s->metal_handle, s->metal_x, s->metal_y,
                                     w, h, vim_metal_surface_released, s,
                                     &surf_busy)) {
            if (s->timing) {
                s->copy_ns += qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - started;
                s->frames++;
            }
            return;
        }
        qatomic_dec(&s->surface_in_flight);
        qatomic_set(&s->dirty, true);
        if (surf_busy) {
            if (s->timing) {
                s->busy_refreshes++;
            }
            return;
        }
        unsigned stride = (w * 4 + 255) & ~255u;
        if (!vim_metal_texture_copy_bgra(s->metal_handle, s->metal_x, s->metal_y,
                                         w, h, s->frame, stride)) {
            return;
        }
        if (s->timing) {
            s->copy_ns += qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - started;
        }
        AppleGFXAppMessage message = {
            .magic = APPLE_GFX_APP_MAGIC,
            .operation = APPLE_GFX_APP_FRAME,
            .sequence = ++s->sequence,
            .width = w,
            .height = h,
            .stride = stride,
        };
        vim_send(s, &message, NULL, 0);
        s->busy = true;
        qatomic_set(&s->dirty, false);
        if (s->timing) {
            s->frames++;
            s->frame_sent = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
        }
        return;
    }
#ifdef CONFIG_OPENGL
    if (s->gl_tex_id && s->egl_dpy != EGL_NO_DISPLAY && s->egl_ctx != EGL_NO_CONTEXT) {
        unsigned w = s->gl_w, h = s->gl_h;
        if (w < 320 || h < 200 || w > 8192 || h > 8192) {
            qatomic_set(&s->dirty, false);
            return;
        }
        unsigned stride = (w * 4 + 255) & ~255u;
        EGLDisplay prev_dpy = eglGetCurrentDisplay();
        EGLContext prev_ctx = eglGetCurrentContext();
        EGLSurface prev_draw = eglGetCurrentSurface(EGL_DRAW);
        EGLSurface prev_read = eglGetCurrentSurface(EGL_READ);
        bool switched = (prev_ctx != s->egl_ctx || prev_dpy != s->egl_dpy);
        if (switched && !eglMakeCurrent(s->egl_dpy, s->egl_surf, s->egl_surf, s->egl_ctx)) {
            return;
        }
        if (!s->gl_fbo) {
            glGenFramebuffers(1, &s->gl_fbo);
        }
        GLint prev_fbo = 0;
        glGetIntegerv(GL_FRAMEBUFFER_BINDING, &prev_fbo);
        glBindFramebuffer(GL_FRAMEBUFFER, s->gl_fbo);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
                               GL_TEXTURE_2D, s->gl_tex_id, 0);
        GLenum fbo_status = glCheckFramebufferStatus(GL_FRAMEBUFFER);
        if (s->timing && !s->gl_logged_readback) {
            fprintf(stderr, "vim-display: gl readback tex=%u %ux%u fbo_status=0x%x\n",
                    s->gl_tex_id, w, h, (unsigned)fbo_status);
            s->gl_logged_readback = true;
        }
        if (fbo_status == GL_FRAMEBUFFER_COMPLETE) {
            size_t tight_row = (size_t)w * 4;
            size_t need = tight_row * h;
            if (s->gl_readback_cap < need) {
                s->gl_readback_buf = (uint8_t *)g_realloc(s->gl_readback_buf, need);
                s->gl_readback_cap = need;
            }
            uint8_t *tmp = s->gl_readback_buf;
            GLint read_y = (GLint)s->gl_y;
            if (s->gl_y_0_top && s->gl_backing_h >= s->gl_y + h) {
                read_y = (GLint)(s->gl_backing_h - s->gl_y - h);
            }
            glPixelStorei(GL_PACK_ALIGNMENT, 1);
            glReadPixels((GLint)s->gl_x, read_y, (GLsizei)w, (GLsizei)h,
                         GL_RGBA, GL_UNSIGNED_BYTE, tmp);
            if (s->timing && s->gl_timing_frames < 3) {
                unsigned nz = 0;
                for (size_t i = 0; i < need; i += 4) {
                    if (tmp[i] | tmp[i + 1] | tmp[i + 2]) {
                        nz++;
                    }
                }
                fprintf(stderr, "vim-display: gl frame #%u tex=%u %ux%u nonzero_px=%u\n",
                        s->gl_timing_frames++, s->gl_tex_id, w, h, nz);
            }
            vim_copy_rgba_to_bgra(s->frame, stride, tmp, tight_row,
                                  w, h, s->gl_y_0_top);
            glBindFramebuffer(GL_FRAMEBUFFER, (GLuint)prev_fbo);
            if (switched) {
                EGLDisplay restore_dpy = prev_dpy != EGL_NO_DISPLAY ? prev_dpy : s->egl_dpy;
                eglMakeCurrent(restore_dpy, prev_draw, prev_read, prev_ctx);
            }
            AppleGFXAppMessage message = {
                .magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_FRAME,
                .sequence = ++s->sequence,
                .width = w,
                .height = h,
                .stride = stride,
            };
            vim_send(s, &message, NULL, 0);
            s->busy = true;
            qatomic_set(&s->dirty, false);
            if (s->timing) {
                s->frames++;
                s->frame_sent = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
            }
            return;
        }
        glBindFramebuffer(GL_FRAMEBUFFER, (GLuint)prev_fbo);
        if (switched) {
            EGLDisplay restore_dpy = prev_dpy != EGL_NO_DISPLAY ? prev_dpy : s->egl_dpy;
            eglMakeCurrent(restore_dpy, prev_draw, prev_read, prev_ctx);
        }
    }
#endif
    DisplaySurface *surface = qemu_console_surface(dcl->con);
    if (!surface || surface_is_placeholder(surface)) {
        /* QEMU's text placeholder is not guest output. Keep AppKit black until
         * firmware/guest video is initialized; never flash that ASCII message. */
        qatomic_set(&s->dirty, false);
        return;
    }
    unsigned w = surface_width(surface), h = surface_height(surface);
    if (w < 320 || h < 200 || w > 8192 || h > 8192) {
        qatomic_set(&s->dirty, false);
        return;
    }
    unsigned stride = (w * 4 + 255) & ~255u;
    uint64_t started = s->timing ? qemu_clock_get_ns(QEMU_CLOCK_REALTIME) : 0;
    pixman_image_t *dest = pixman_image_create_bits(PIXMAN_a8r8g8b8, w, h,
                                                   (uint32_t *)s->frame, stride);
    if (!dest) {
        vim_fail("cannot map software framebuffer");
    }
    pixman_image_composite32(PIXMAN_OP_SRC, surface->image, NULL, dest,
                            0, 0, 0, 0, 0, 0, w, h);
    pixman_image_unref(dest);
    if (s->timing) {
        s->copy_ns += qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - started;
    }
    AppleGFXAppMessage message = {
        .magic = APPLE_GFX_APP_MAGIC,
        .operation = APPLE_GFX_APP_FRAME,
        .sequence = ++s->sequence,
        .width = w,
        .height = h,
        .stride = stride,
    };
    /* Tiny metadata-only write. Never block the emulator on presentation. */
    vim_send(s, &message, NULL, 0);
    s->busy = true;
    qatomic_set(&s->dirty, false);
    if (s->timing) {
        s->frames++;
        s->frame_sent = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    }
}

static void vim_refresh_work(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    /* Device refresh can synchronously notify this listener. It is already
     * being drained here; never turn that notification into a busy BH loop. */
    s->refreshing = true;
    vim_refresh_work_inner(dcl);
    s->refreshing = false;
}

static void vim_refresh(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    if (!s->timing) {
        vim_refresh_work(dcl);
        vim_update_dcl_refresh(s);
        return;
    }
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (!s->timing_start) {
        s->timing_start = now;
    }
    if (s->last_refresh) {
        uint64_t gap = now - s->last_refresh;
        s->refresh_gaps++;
        s->refresh_gap_ns += gap;
        s->refresh_gap_max = MAX(s->refresh_gap_max, gap);
    }
    s->last_refresh = now;
    s->refreshes++;
    vim_refresh_work(dcl);
    uint64_t end = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    vim_update_dcl_refresh(s);
    s->refresh_work_ns += end - now;
    if (end - s->timing_start >= 2 * NANOSECONDS_PER_SECOND) {
        uint64_t surf_acks = qatomic_xchg(&s->surface_acks, 0);
        uint64_t surf_ack_ns = qatomic_xchg(&s->surface_ack_ns, 0);
        uint64_t surf_ack_max = qatomic_xchg(&s->surface_ack_max, 0);
        uint64_t total_acks = s->acks + surf_acks;
        uint64_t total_ack_ns = s->ack_ns + surf_ack_ns;
        uint64_t total_ack_max = MAX(s->ack_max, surf_ack_max);
        /* Aggregate at most once per two seconds. Includes actual callback
         * gaps, not an assumed refresh rate. ACK time also includes host
         * scheduling and QEMU servicing delays; it is not GPU time alone. */
        fprintf(stderr, "VIM display timing: seconds=%.3f refreshes=%" PRIu64
                " frames=%" PRIu64 " updates=%" PRIu64 " update-MiB=%.3f"
                " busy=%" PRIu64 " gap-ms=%.3f max-gap-ms=%.3f"
                " work-ms=%.3f copy-ms=%.3f acks=%" PRIu64
                " ack-ms=%.3f max-ack-ms=%.3f surf-acks=%" PRIu64 "\n",
                (end - s->timing_start) / 1e9, s->refreshes, s->frames,
                s->updates, s->update_bytes / 1048576.0, s->busy_refreshes,
                s->refresh_gap_ns / (1e6 * MAX(s->refresh_gaps, 1)),
                s->refresh_gap_max / 1e6,
                s->refresh_work_ns / (1e6 * MAX(s->refreshes, 1)),
                s->copy_ns / (1e6 * MAX(s->frames, 1)), total_acks,
                total_ack_ns / (1e6 * MAX(total_acks, 1)), total_ack_max / 1e6,
                surf_acks);
        s->timing_start = end;
        s->refreshes = s->frames = s->updates = s->update_bytes = s->busy_refreshes = 0;
        s->refresh_gaps = s->refresh_gap_ns = s->refresh_gap_max = s->refresh_work_ns = s->copy_ns = 0;
        s->acks = s->ack_ns = s->ack_max = 0;
    }
}

static void vim_event_refresh(void *opaque)
{
    VIMDisplay *s = opaque;
    vim_refresh(&s->dcl);
}

static const DisplayChangeListenerOps vim_ops = {
    .dpy_name = "virtual-intel-mac-installer",
    .dpy_gfx_update = vim_update,
    .dpy_gfx_switch = vim_switch,
    .dpy_refresh = vim_refresh,
    .dpy_cursor_define = vim_cursor_define,
    .dpy_cursor_clear = vim_cursor_clear,
    .dpy_mouse_set = vim_mouse_set,
    .dpy_gfx_check_format = qemu_pixman_check_format,
    .dpy_gl_scanout_disable = vim_gl_scanout_disable,
    .dpy_gl_scanout_texture = vim_gl_scanout_texture,
    .dpy_gl_update = vim_gl_update,
};

void vim_display_init(void)
{
    const char *path = getenv("VIM_INSTALLER_DISPLAY_SOCKET");
    if (!path || !*path) {
        return;
    }
    VIMDisplay *s = g_new0(VIMDisplay, 1);
    s->window_visible = true;
    s->window_focused = true;
    s->host_hz = 60;
    s->timing = g_strcmp0(getenv("VIM_DISPLAY_TIMING"), "1") == 0;
    s->event_driven = g_strcmp0(getenv("VIM_DISPLAY_EVENT_DRIVEN"), "1") == 0;
    s->idle_throttle = g_strcmp0(getenv("VIM_DISPLAY_IDLE_THROTTLE"), "0") != 0;
    s->last_activity_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    s->bridge_bh = qemu_bh_new(vim_bridge_bh, s);
    if (s->event_driven) {
        s->event_bh = qemu_bh_new(vim_event_refresh, s);
    }
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof(address.sun_path)) {
        vim_fail("socket path is too long");
    }
    pstrcpy(address.sun_path, sizeof(address.sun_path), path);
    s->socket = socket(AF_UNIX, SOCK_STREAM, 0);
    uid_t uid;
    gid_t gid;
    if (s->socket < 0 || connect(s->socket, (struct sockaddr *)&address,
                              sizeof(address)) ||
        getpeereid(s->socket, &uid, &gid) || uid != getuid()) {
        vim_fail("cannot connect to app");
    }
    int one = 1;
    setsockopt(s->socket, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int frame_fd = qemu_shm_alloc(VIM_FRAME_SIZE, &error_fatal);
    s->frame = mmap(NULL, VIM_FRAME_SIZE, PROT_READ | PROT_WRITE,
                    MAP_SHARED, frame_fd, 0);
    if (s->frame == MAP_FAILED) {
        vim_fail("cannot allocate shared frame");
    }
    AppleGFXAppMessage hello = {.magic = APPLE_GFX_APP_MAGIC,
        .operation = APPLE_GFX_APP_HELLO};
    char control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {&hello, sizeof(hello)};
    struct msghdr message = {.msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof(control)};
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &frame_fd, sizeof(frame_fd));
    if (sendmsg(s->socket, &message, 0) != sizeof(hello)) {
        vim_fail("cannot share frame descriptor");
    }
    close(frame_fd);
    fcntl(s->socket, F_SETFL, O_NONBLOCK);
    s->dcl.ops = &vim_ops;

    const char *refresh_ns_env = getenv("VIM_DISPLAY_REFRESH_NS");
    uint64_t interval_ns = 0;
    if (refresh_ns_env && !qemu_strtou64(refresh_ns_env, NULL, 10, &interval_ns) &&
        interval_ns >= 4000000ULL && interval_ns <= 50000000ULL) {
        uint64_t hz = (1000000000ULL + interval_ns / 2) / interval_ns;
        s->host_hz = (uint32_t)MIN(240ULL, MAX(24ULL, hz));
        s->explicit_refresh_ns = interval_ns;
        s->dcl.update_interval_ns = interval_ns;
        s->dcl.update_interval = MAX(1ULL, (interval_ns + SCALE_MS / 2) / SCALE_MS);
        s->cur_refresh_ns = interval_ns;
    } else {
        const char *refresh = getenv("VIM_DISPLAY_REFRESH_MS");
        unsigned interval;
        if (refresh && !qemu_strtoui(refresh, NULL, 10, &interval) &&
            interval >= 5 && interval <= 1000) {
            s->explicit_refresh_ns = (uint64_t)interval * 1000000ULL;
            s->dcl.update_interval = interval;
            s->dcl.update_interval_ns = s->explicit_refresh_ns;
            s->cur_refresh_ns = s->explicit_refresh_ns;
        }
    }

    const char *init_refresh_mhz_env = getenv("VIM_DISPLAY_INITIAL_REFRESH_MHZ");
    unsigned init_refresh_mhz = 0;
    if (init_refresh_mhz_env && !qemu_strtoui(init_refresh_mhz_env, NULL, 10, &init_refresh_mhz) &&
        init_refresh_mhz >= 24000 && init_refresh_mhz <= 240000) {
        s->req_refresh_mhz = init_refresh_mhz;
    }

    s->dcl.con = qemu_console_lookup_default();
    if (!s->dcl.con) {
        vim_fail("no graphical console");
    }

    qatomic_set(&vim_primary_display, s);

    if (display_opengl) {
        bool egl_ready = false;
#ifdef CONFIG_OPENGL
        s->egl_dpy = eglGetDisplay(EGL_DEFAULT_DISPLAY);
        if (s->egl_dpy != EGL_NO_DISPLAY && eglInitialize(s->egl_dpy, NULL, NULL)) {
            eglBindAPI(EGL_OPENGL_ES_API);
            EGLint cfg_attribs[] = {
                EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
                EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
                EGL_RED_SIZE, 8,
                EGL_GREEN_SIZE, 8,
                EGL_BLUE_SIZE, 8,
                EGL_ALPHA_SIZE, 8,
                EGL_NONE,
            };
            EGLint ncfg = 0;
            if (eglChooseConfig(s->egl_dpy, cfg_attribs, &s->egl_cfg, 1, &ncfg) && ncfg > 0) {
                EGLint pb_attribs[] = { EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE };
                s->egl_surf = eglCreatePbufferSurface(s->egl_dpy, s->egl_cfg, pb_attribs);
                EGLint master_attribs[] = {
                    EGL_CONTEXT_MAJOR_VERSION, 3,
                    EGL_CONTEXT_MINOR_VERSION, 0,
                    EGL_NONE,
                };
                s->egl_ctx = eglCreateContext(s->egl_dpy, s->egl_cfg, EGL_NO_CONTEXT, master_attribs);
                if (s->egl_surf != EGL_NO_SURFACE && s->egl_ctx != EGL_NO_CONTEXT) {
                    qemu_egl_display = s->egl_dpy;
                    egl_ready = true;
                }
            }
        }
#endif
        if (egl_ready) {
            s->glctx.ops = &vim_gl_ctx_ops;
            qemu_console_set_display_gl_ctx(s->dcl.con, &s->glctx);
        } else {
#ifdef CONFIG_OPENGL
            if (s->egl_dpy != EGL_NO_DISPLAY) {
                if (s->egl_ctx != EGL_NO_CONTEXT) {
                    eglDestroyContext(s->egl_dpy, s->egl_ctx);
                    s->egl_ctx = EGL_NO_CONTEXT;
                }
                if (s->egl_surf != EGL_NO_SURFACE) {
                    eglDestroySurface(s->egl_dpy, s->egl_surf);
                    s->egl_surf = EGL_NO_SURFACE;
                }
                eglTerminate(s->egl_dpy);
                s->egl_dpy = EGL_NO_DISPLAY;
            }
#endif
            /* Keep glctx registered (returning NULL contexts) instead of clearing
             * display_opengl = 0 after early init, so VirGL realize won't assert. */
            s->glctx.ops = &vim_gl_ctx_ops;
            qemu_console_set_display_gl_ctx(s->dcl.con, &s->glctx);
            error_report("vim-display: EGL initialization failed; GL scanout unavailable");
        }
    }

    const char *surface_service = getenv("VIM_SURFACE_SERVICE");
    if (surface_service && *surface_service) {
        mach_port_t port = MACH_PORT_NULL;
        kern_return_t kr = bootstrap_look_up(bootstrap_port,
                                             (char *)surface_service, &port);
        if (kr == KERN_SUCCESS && port != MACH_PORT_NULL) {
            s->surface_port = port;
            s->zc_frontend_ready = true;
            qemu_metal_zc_set_notify_cb(vim_zc_notify_cb);
            qemu_metal_zc_set_frontend_ready(true);
        } else {
            error_report("Virtual Intel Mac display: bootstrap_look_up('%s') failed (%d); using framebuffer fallback",
                         surface_service, (int)kr);
        }
    }

    qemu_host_vsync_set_source_hz(s->host_hz);
    qemu_host_vsync_register_source(vim_vsync_arm_cb);
    qemu_guest_compute_register_cb(vim_guest_compute_cb, s);
    if (qemu_guest_compute_is_active()) {
        qatomic_set(&s->compute_pending_val, 1u);
        qatomic_set(&s->compute_dirty, true);
        qemu_bh_schedule(s->bridge_bh);
    }

    qemu_set_fd_handler(s->socket, vim_read, NULL, s);
    qemu_console_register_listener(s->dcl.con, &s->dcl, &vim_ops);
}
