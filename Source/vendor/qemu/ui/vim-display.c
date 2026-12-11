/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Software scanout for installers and opt-in PassthroughOpenGL research. PVG does
 * not use this path. One shared frame is owned by the app until its GPU ACK. */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "qemu/main-loop.h"
#include "qemu/cutils.h"
#include "qemu/timer.h"
#include "ui/console.h"
#include "ui/vim-display.h"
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
#if defined(__aarch64__)
#include <arm_neon.h>
#endif

extern bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                        uint32_t x, uint32_t y,
                                        uint32_t w, uint32_t h,
                                        void *dst, uint32_t dst_stride);

#define VIM_FRAME_SIZE (8192u * 8192u * 4u)
#define VIM_IDLE_HOLD_NS         (500ULL * SCALE_MS)
#define VIM_IDLE_EVENT_NS        (1000ULL * SCALE_MS)
#define VIM_IDLE_POLL_NS         (100ULL * SCALE_MS)
#define VIM_OCCLUDED_INTERVAL_NS ((uint64_t)GUI_REFRESH_INTERVAL_IDLE * SCALE_MS)
typedef struct VIMDisplay {
    DisplayChangeListener dcl;
    DisplayGLCtx glctx;
    uint8_t *frame;
    int socket;
    bool dirty, busy;
    bool event_driven, refreshing;
    bool window_occluded, idle_throttle;
    uint64_t active_interval_ns, last_activity_ns;
    QEMUBH *event_bh;
    uint64_t sequence;
    AppleGFXAppMessage input;
    size_t input_used;
    QEMUCursor *cursor;
    bool cursor_owned, cursor_dirty, visibility_dirty, cursor_visible;
    uint8_t *output;
    size_t output_size, output_sent;
    void *metal_handle;
    void (*metal_release)(void *);
    uint32_t metal_x, metal_y, metal_w, metal_h;
    uint32_t req_width, req_height, req_scale, req_refresh_mhz;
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
    uint32_t gl_x, gl_y, gl_w, gl_h;
#endif
    /* Explicit numeric diagnosis only; no pixel capture or normal logging. */
    bool timing;
    uint64_t timing_start, last_refresh, frame_sent;
    uint64_t refreshes, frames, updates, update_bytes, busy_refreshes;
    uint64_t refresh_gaps, refresh_gap_ns, refresh_gap_max, refresh_work_ns, copy_ns;
    uint64_t acks, ack_ns, ack_max;
} VIMDisplay;
static VIMDisplay *g_vim_display;
static void vim_read(void *opaque);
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

static uint64_t vim_target_refresh_ns(const VIMDisplay *s, uint64_t now_ns)
{
    if (s->window_occluded) {
        return VIM_OCCLUDED_INTERVAL_NS;
    }
    uint64_t active = s->active_interval_ns ? s->active_interval_ns :
                      (uint64_t)GUI_REFRESH_INTERVAL_DEFAULT * SCALE_MS;
    if (!s->idle_throttle) {
        return active;
    }
    if (s->dirty || s->busy || s->cursor_dirty || s->visibility_dirty ||
        now_ns < s->last_activity_ns ||
        (now_ns - s->last_activity_ns) < VIM_IDLE_HOLD_NS) {
        return active;
    }
    /* Push-driven Metal/GL scanouts (virtio-gpu-gl/Neptune) deliver every
     * frame via event callbacks, where gfx_update is a no-op; throttle the
     * fallback gui_timer to 1 Hz while idle. Polling-based VGA/software
     * consoles still rely on gfx_update for dirty-VRAM scans, so back off
     * conservatively to 10 Hz when idle. */
    uint64_t idle_ns = (s->event_driven && vim_has_push_scanout(s)) ?
                       VIM_IDLE_EVENT_NS : VIM_IDLE_POLL_NS;
    return MAX(active, idle_ns);
}

static void vim_apply_refresh_interval(VIMDisplay *s, uint64_t target_ns)
{
    if (s->dcl.update_interval_ns == target_ns) {
        return;
    }
    qemu_console_listener_set_refresh_ns(&s->dcl, target_ns);
}

static void vim_note_activity(VIMDisplay *s)
{
    s->last_activity_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (!s->window_occluded) {
        uint64_t active = s->active_interval_ns ? s->active_interval_ns :
                          (uint64_t)GUI_REFRESH_INTERVAL_DEFAULT * SCALE_MS;
        vim_apply_refresh_interval(s, active);
    }
}

static void vim_kick(VIMDisplay *s)
{
    /* Coalesce notifications; an owned shared frame is never overwritten.
     * ACK or completion of a partial metadata write wakes pending work. */
    if (s->window_occluded) {
        return;
    }
    if (s->event_driven && !s->refreshing && !s->output &&
        (s->cursor_dirty || s->visibility_dirty || (s->dirty && !s->busy))) {
        qemu_bh_schedule(s->event_bh);
    }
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
    vim_kick(s);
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
        s->visibility_dirty = false;
        s->cursor_dirty = true;
        vim_note_activity(s);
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
    vim_note_activity(s);
    vim_kick(s);
}
static void vim_mouse_set(DisplayChangeListener *dcl, int x, int y, bool on)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    (void)x;
    (void)y;
    if (!s->cursor_owned) {
        return;
    }
    s->cursor_visible = on;
    s->visibility_dirty = true;
    vim_note_activity(s);
    vim_kick(s);
}

static G_NORETURN void vim_fail(const char *reason)
{
    error_report("Virtual Intel Mac installer display: %s", reason);
    exit(1);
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
        if (m->magic != APPLE_GFX_APP_MAGIC || m->reserved) {
            vim_fail("invalid app message");
        }
        if (m->operation == APPLE_GFX_APP_ACK) {
            if (!s->busy || m->sequence != s->sequence ||
                m->width || m->height || m->stride) {
                vim_fail("invalid frame acknowledgement");
            }
            s->busy = false;
            if (s->timing && s->frame_sent) {
                uint64_t elapsed = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - s->frame_sent;
                s->acks++;
                s->ack_ns += elapsed;
                s->ack_max = MAX(s->ack_max, elapsed);
            }
            vim_kick(s);
        } else if (m->operation == APPLE_GFX_APP_SET_MODE) {
            /* Stock Bochs has no UI-info consumer and retains its boot mode.
             * The opt-in Mavericks device can notify its framebuffer driver. */
            if (m->sequence || m->stride > 2 || m->width > 8192 || m->height > 8192) {
                vim_fail("invalid mode request");
            }
            s->req_width = m->width;
            s->req_height = m->height;
            s->req_scale = m->stride;
            if (qemu_console_ui_info_supported(s->dcl.con)) {
                QemuUIInfo info = {.width = m->width, .height = m->height,
                                   .logical_scale = m->stride,
                                   .refresh_rate = s->req_refresh_mhz};
                qemu_console_set_ui_info(s->dcl.con, &info, false);
            }
        } else if (m->operation == APPLE_GFX_APP_SET_REFRESH) {
            if (m->sequence || m->height || m->stride ||
                m->width < 24000 || m->width > 240000) {
                vim_fail("invalid refresh rate request");
            }
            if (s->req_refresh_mhz != m->width) {
                s->req_refresh_mhz = m->width;
                s->active_interval_ns = 1000000000000ULL / s->req_refresh_mhz;
                vim_apply_refresh_interval(s, vim_target_refresh_ns(s,
                    qemu_clock_get_ns(QEMU_CLOCK_REALTIME)));
                if (qemu_console_ui_info_supported(s->dcl.con)) {
                    uint32_t w = s->req_width;
                    uint32_t h = s->req_height;
                    if (!w || !h) {
                        DisplaySurface *surface = qemu_console_surface(s->dcl.con);
                        if (surface) {
                            w = surface_width(surface);
                            h = surface_height(surface);
                        }
                    }
                    if (w && h) {
                        QemuUIInfo info = {.width = w, .height = h,
                                           .logical_scale = s->req_scale,
                                           .refresh_rate = s->req_refresh_mhz};
                        qemu_console_set_ui_info(s->dcl.con, &info, false);
                    }
                }
            }
        } else if (m->operation == APPLE_GFX_APP_WINDOW_VISIBILITY) {
            if (m->sequence || m->width > 1 || m->height || m->stride) {
                vim_fail("invalid window visibility request");
            }
            bool occluded = (m->width == 0);
            if (s->window_occluded != occluded) {
                s->window_occluded = occluded;
                if (occluded) {
                    vim_apply_refresh_interval(s, VIM_OCCLUDED_INTERVAL_NS);
                } else {
                    s->dirty = true;
                    vim_note_activity(s);
                    vim_kick(s);
                }
            }
        } else if (m->operation == APPLE_GFX_APP_GUEST_POWER ||
                   m->operation == APPLE_GFX_APP_DISPLAY_POWER) {
            /* The app can send display-power notifications on any boot's
             * display connection (e.g. when the guest display sleeps or the
             * power bridge drops). Stock VGA has no power consumer, so ignore
             * them instead of killing the whole VM with "unknown app message". */
        } else {
            vim_fail("unknown app message");
        }
        s->input_used = 0;
    }
}

static void vim_update(DisplayChangeListener *dcl, int x, int y, int w, int h)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    s->dirty = true;
    vim_note_activity(s);
    vim_kick(s);
    if (s->timing && w > 0 && h > 0) {
        s->updates++;
        s->update_bytes += (uint64_t)w * h * 4;
    }
}

static void vim_switch(DisplayChangeListener *dcl, DisplaySurface *surface)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    s->dirty = true;
    vim_note_activity(s);
    vim_kick(s);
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

static void vim_refresh_work_inner(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    if (s->window_occluded) {
        return;
    }
    qemu_console_hw_update(dcl->con);
    /* Latest cursor shape/state coalesce while the app is backpressured.
     * Complete any partial message before another header; never block TCG. */
    if (s->output) {
        return;
    }
    if (s->cursor_dirty) {
        if (s->cursor) {
            QEMUCursor *c = s->cursor;
            if (c->width > 0 && c->width <= 256 && c->height > 0 && c->height <= 256) {
                uint32_t hx = (uint32_t)MIN(MAX(c->hot_x, 0), (int)c->width - 1);
                uint32_t hy = (uint32_t)MIN(MAX(c->hot_y, 0), (int)c->height - 1);
                AppleGFXAppMessage cursor = {.magic = APPLE_GFX_APP_MAGIC,
                    .operation = APPLE_GFX_APP_CURSOR_GLYPH, .width = c->width,
                    .height = c->height, .stride = hx | (hy << 16)};
                vim_send(s, &cursor, c->data, (size_t)c->width * c->height * 4);
            }
        } else {
            AppleGFXAppMessage clear = {.magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_CURSOR_GLYPH};
            vim_send(s, &clear, NULL, 0);
        }
        s->cursor_dirty = false;
        if (s->output) {
            return;
        }
    }
    if (s->visibility_dirty) {
        if (s->cursor_owned) {
            AppleGFXAppMessage state = {.magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_CURSOR_STATE, .width = s->cursor_visible};
            vim_send(s, &state, NULL, 0);
        }
        s->visibility_dirty = false;
        if (s->output) {
            return;
        }
    }
    if (!s->dirty || s->busy) {
        if (s->timing && s->dirty && s->busy) {
            s->busy_refreshes++;
        }
        return;
    }
    if (s->metal_handle) {
        unsigned w = s->metal_w, h = s->metal_h;
        if (w < 320 || h < 200 || w > 8192 || h > 8192) {
            s->dirty = false;
            return;
        }
        unsigned stride = (w * 4 + 255) & ~255u;
        uint64_t started = s->timing ? qemu_clock_get_ns(QEMU_CLOCK_REALTIME) : 0;
        if (!vim_metal_texture_copy_bgra(s->metal_handle, s->metal_x, s->metal_y,
                                         w, h, s->frame, stride)) {
            return;
        }
        if (s->timing) {
            s->copy_ns += qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - started;
        }
        AppleGFXAppMessage message = {.magic = APPLE_GFX_APP_MAGIC,
            .operation = APPLE_GFX_APP_FRAME, .sequence = ++s->sequence,
            .width = w, .height = h, .stride = stride};
        vim_send(s, &message, NULL, 0);
        s->busy = true;
        s->dirty = false;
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
            s->dirty = false;
            return;
        }
        unsigned stride = (w * 4 + 255) & ~255u;
        EGLContext prev_ctx = eglGetCurrentContext();
        EGLSurface prev_draw = eglGetCurrentSurface(EGL_DRAW);
        EGLSurface prev_read = eglGetCurrentSurface(EGL_READ);
        bool switched = (prev_ctx != s->egl_ctx);
        if (switched) {
            eglMakeCurrent(s->egl_dpy, s->egl_surf, s->egl_surf, s->egl_ctx);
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
        static bool logged_gl_readback = false;
        if (!logged_gl_readback) {
            fprintf(stderr, "vim-display: gl readback tex=%u %ux%u fbo_status=0x%x\n",
                    s->gl_tex_id, w, h, (unsigned)fbo_status);
            logged_gl_readback = true;
        }
        if (fbo_status == GL_FRAMEBUFFER_COMPLETE) {
            size_t tight_row = (size_t)w * 4;
            size_t need = tight_row * h;
            if (s->gl_readback_cap < need) {
                s->gl_readback_buf = (uint8_t *)g_realloc(s->gl_readback_buf, need);
                s->gl_readback_cap = need;
            }
            uint8_t *tmp = s->gl_readback_buf;
            glPixelStorei(GL_PACK_ALIGNMENT, 1);
            glReadPixels((GLint)s->gl_x, (GLint)s->gl_y, (GLsizei)w, (GLsizei)h,
                         GL_RGBA, GL_UNSIGNED_BYTE, tmp);
            static int logged_gl_px = 0;
            if (logged_gl_px < 3) {
                unsigned nz = 0;
                for (size_t i = 0; i < need; i += 4) {
                    if (tmp[i] | tmp[i + 1] | tmp[i + 2]) nz++;
                }
                fprintf(stderr, "vim-display: gl frame #%d tex=%u %ux%u nonzero_px=%u\n",
                        logged_gl_px, s->gl_tex_id, w, h, nz);
                logged_gl_px++;
            }
            vim_copy_rgba_to_bgra(s->frame, stride, tmp, tight_row,
                                  w, h, s->gl_y_0_top);
            glBindFramebuffer(GL_FRAMEBUFFER, (GLuint)prev_fbo);
            if (switched) {
                eglMakeCurrent(s->egl_dpy, prev_draw, prev_read, prev_ctx);
            }
            AppleGFXAppMessage message = {.magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_FRAME, .sequence = ++s->sequence,
                .width = w, .height = h, .stride = stride};
            vim_send(s, &message, NULL, 0);
            s->busy = true;
            s->dirty = false;
            return;
        }
        glBindFramebuffer(GL_FRAMEBUFFER, (GLuint)prev_fbo);
        if (switched) {
            eglMakeCurrent(s->egl_dpy, prev_draw, prev_read, prev_ctx);
        }
    }
#endif
    DisplaySurface *surface = qemu_console_surface(dcl->con);
    if (!surface || surface_is_placeholder(surface)) {
        /* QEMU's text placeholder is not guest output. Keep AppKit black until
         * firmware/guest video is initialized; never flash that ASCII message. */
        s->dirty = false;
        return;
    }
    unsigned w = surface_width(surface), h = surface_height(surface);
    if (w < 320 || h < 200 || w > 8192 || h > 8192) {
        s->dirty = false;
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
    AppleGFXAppMessage message = {.magic = APPLE_GFX_APP_MAGIC,
        .operation = APPLE_GFX_APP_FRAME, .sequence = ++s->sequence,
        .width = w, .height = h, .stride = stride};
    /* Tiny metadata-only write. Never block the emulator on presentation. */
    vim_send(s, &message, NULL, 0);
    s->busy = true;
    s->dirty = false;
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
    vim_apply_refresh_interval(s, vim_target_refresh_ns(s,
        qemu_clock_get_ns(QEMU_CLOCK_REALTIME)));
}

static void vim_refresh(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    if (!s->timing) {
        vim_refresh_work(dcl);
        return;
    }
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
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
    s->refresh_work_ns += end - now;
    if (end - s->timing_start >= 2 * NANOSECONDS_PER_SECOND) {
        /* Aggregate at most once per two seconds. Includes actual callback
         * gaps, not an assumed refresh rate. ACK time also includes host
         * scheduling and QEMU servicing delays; it is not GPU time alone. */
        fprintf(stderr, "VIM display timing: seconds=%.3f refreshes=%" PRIu64
                " frames=%" PRIu64 " updates=%" PRIu64 " update-MiB=%.3f"
                " busy=%" PRIu64 " gap-ms=%.3f max-gap-ms=%.3f"
                " work-ms=%.3f copy-ms=%.3f acks=%" PRIu64
                " ack-ms=%.3f max-ack-ms=%.3f\n",
                (end - s->timing_start) / 1e9, s->refreshes, s->frames,
                s->updates, s->update_bytes / 1048576.0, s->busy_refreshes,
                s->refresh_gap_ns / (1e6 * MAX(s->refresh_gaps, 1)),
                s->refresh_gap_max / 1e6,
                s->refresh_work_ns / (1e6 * MAX(s->refreshes, 1)),
                s->copy_ns / (1e6 * MAX(s->frames, 1)), s->acks,
                s->ack_ns / (1e6 * MAX(s->acks, 1)), s->ack_max / 1e6);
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
    VIMDisplay *s = g_vim_display;
    if (!s || !mtl_texture || (con && s->dcl.con != con)) {
        return false;
    }
    vim_release_metal(s);
#ifdef CONFIG_OPENGL
    s->gl_tex_id = 0;
#endif
    s->metal_handle = mtl_texture;
    s->metal_release = release_cb;
    s->metal_x = x;
    s->metal_y = y;
    s->metal_w = w;
    s->metal_h = h;
    s->dirty = true;
    vim_note_activity(s);
    vim_kick(s);
    return true;
}

static void vim_gl_scanout_disable(DisplayChangeListener *dcl)
{
    VIMDisplay *s = container_of(dcl, VIMDisplay, dcl);
    vim_release_metal(s);
#ifdef CONFIG_OPENGL
    s->gl_tex_id = 0;
#endif
    s->dirty = true;
    vim_note_activity(s);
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
#ifdef CONFIG_OPENGL
    static bool logged_scanout = false;
    if (!logged_scanout && backing_id) {
        fprintf(stderr, "vim-display: scanout_texture id=%u %ux%u y0top=%d\n",
                backing_id, w, h, (int)backing_y_0_top);
        logged_scanout = true;
    }
    s->gl_tex_id = backing_id;
    s->gl_y_0_top = backing_y_0_top;
    s->gl_x = x;
    s->gl_y = y;
    s->gl_w = w;
    s->gl_h = h;
#else
    (void)backing_id;
    (void)backing_y_0_top;
    (void)x;
    (void)y;
    (void)w;
    (void)h;
#endif
    s->dirty = true;
    vim_note_activity(s);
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
    s->dirty = true;
    vim_note_activity(s);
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
            fprintf(stderr, "vim-display: eglCreateContext failed: 0x%x\n", eglGetError());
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
    s->timing = g_strcmp0(getenv("VIM_DISPLAY_TIMING"), "1") == 0;
    s->event_driven = g_strcmp0(getenv("VIM_DISPLAY_EVENT_DRIVEN"), "1") == 0;
    s->idle_throttle = g_strcmp0(getenv("VIM_DISPLAY_IDLE_THROTTLE"), "0") != 0;
    s->last_activity_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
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
    /* The opt-in PassthroughOpenGL research display needs a 60-Hz-capable delivery
     * cadence. Keep normal installer behavior unchanged. ACK backpressure
     * still owns the shared frame; a faster poll must never reuse it early. */
    const char *refresh_ns_env = getenv("VIM_DISPLAY_REFRESH_NS");
    uint64_t interval_ns = 0;
    if (refresh_ns_env && !qemu_strtou64(refresh_ns_env, NULL, 10, &interval_ns) &&
        interval_ns >= 4000000ULL && interval_ns <= 50000000ULL) {
        s->active_interval_ns = interval_ns;
        s->dcl.update_interval_ns = interval_ns;
        s->dcl.update_interval = MAX(1ULL, (interval_ns + SCALE_MS / 2) / SCALE_MS);
    } else {
        const char *refresh = getenv("VIM_DISPLAY_REFRESH_MS");
        unsigned interval;
        if (refresh && !qemu_strtoui(refresh, NULL, 10, &interval) &&
            interval >= 5 && interval <= 1000) {
            s->active_interval_ns = (uint64_t)interval * SCALE_MS;
            s->dcl.update_interval = interval;
            s->dcl.update_interval_ns = s->active_interval_ns;
        } else {
            s->active_interval_ns = (uint64_t)GUI_REFRESH_INTERVAL_DEFAULT * SCALE_MS;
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
    g_vim_display = s;
    if (display_opengl) {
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
                qemu_egl_display = s->egl_dpy;
            }
        }
#endif
        s->glctx.ops = &vim_gl_ctx_ops;
        qemu_console_set_display_gl_ctx(s->dcl.con, &s->glctx);
    }
    qemu_set_fd_handler(s->socket, vim_read, NULL, s);
    qemu_console_register_listener(s->dcl.con, &s->dcl, &vim_ops);
}
