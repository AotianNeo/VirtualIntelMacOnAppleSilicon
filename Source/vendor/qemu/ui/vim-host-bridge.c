/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/thread.h"
#include "ui/vim-host-bridge.h"

static QemuSpin vim_bridge_spin;

static QemuScreendumpSyncSurfaceFn qemu_screendump_sync_surface_cb;

void qemu_screendump_set_sync_surface_cb(QemuScreendumpSyncSurfaceFn cb)
{
    qatomic_set(&qemu_screendump_sync_surface_cb, cb);
}

void qemu_screendump_sync_surface(DisplaySurface *surface)
{
    QemuScreendumpSyncSurfaceFn cb =
        qatomic_read(&qemu_screendump_sync_surface_cb);

    if (cb != NULL) {
        cb(surface);
    }
}

static const QemuMetalZcOps *qemu_metal_zc_ops;
static QemuMetalZcNotifyFn qemu_metal_zc_notify_cb;
static bool qemu_metal_zc_frontend_is_ready;

void qemu_metal_zc_register_ops(const QemuMetalZcOps *ops)
{
    QemuMetalZcNotifyFn cb;

    qatomic_set(&qemu_metal_zc_ops, ops);
    cb = qatomic_read(&qemu_metal_zc_notify_cb);
    if (ops && ops->set_notify_cb && cb) {
        ops->set_notify_cb(cb);
    }
}

void qemu_metal_zc_set_frontend_ready(bool ready)
{
    qatomic_set(&qemu_metal_zc_frontend_is_ready, ready);
}

bool qemu_metal_zc_frontend_ready(void)
{
    return qatomic_read(&qemu_metal_zc_frontend_is_ready);
}

bool qemu_metal_zc_is_active(void)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (!ops || !ops->is_active) {
        return false;
    }
    return ops->is_active();
}

bool qemu_metal_zc_has_new_frame(uint64_t last_presented_seq)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (!ops || !ops->has_new_frame) {
        return false;
    }
    return ops->has_new_frame(last_presented_seq);
}

bool qemu_metal_zc_acquire_mtl_texture(int expected_w, int expected_h,
                                       void **out_mtl_tex, uint32_t *out_w,
                                       uint32_t *out_h, uint64_t *out_seq)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (!ops || !ops->acquire_mtl_texture) {
        return false;
    }
    return ops->acquire_mtl_texture(expected_w, expected_h, out_mtl_tex,
                                    out_w, out_h, out_seq);
}

void qemu_metal_zc_release_mtl_texture(void *mtl_tex)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (ops && ops->release_mtl_texture) {
        ops->release_mtl_texture(mtl_tex);
    }
}

bool qemu_metal_zc_acquire_slot(int *out_slot, uint32_t *out_w, uint32_t *out_h,
                                uint32_t *out_gen, uint64_t *out_seq)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (!ops || !ops->acquire_slot) {
        return false;
    }
    return ops->acquire_slot(out_slot, out_w, out_h, out_gen, out_seq);
}

void qemu_metal_zc_release_slot(int slot, uint32_t gen)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (ops && ops->release_slot) {
        ops->release_slot(slot, gen);
    }
}

#ifdef __APPLE__
mach_port_t qemu_metal_zc_export_slot_mach_port(int slot, uint32_t *out_w,
                                                uint32_t *out_h,
                                                uint32_t *out_gen)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (!ops || !ops->export_slot_mach_port) {
        return MACH_PORT_NULL;
    }
    return ops->export_slot_mach_port(slot, out_w, out_h, out_gen);
}
#else
uint32_t qemu_metal_zc_export_slot_mach_port(int slot, uint32_t *out_w,
                                             uint32_t *out_h,
                                             uint32_t *out_gen)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (!ops || !ops->export_slot_mach_port) {
        return 0;
    }
    return ops->export_slot_mach_port(slot, out_w, out_h, out_gen);
}
#endif

void qemu_metal_zc_record_present(uint64_t elapsed_us)
{
    const QemuMetalZcOps *ops = qatomic_read(&qemu_metal_zc_ops);

    if (ops && ops->record_present) {
        ops->record_present(elapsed_us);
    }
}

void qemu_metal_zc_set_notify_cb(QemuMetalZcNotifyFn cb)
{
    const QemuMetalZcOps *ops;

    qatomic_set(&qemu_metal_zc_notify_cb, cb);
    ops = qatomic_read(&qemu_metal_zc_ops);
    if (ops && ops->set_notify_cb) {
        ops->set_notify_cb(cb);
    }
}

static QemuHostVsyncCb qemu_host_vsync_cb;
static void *qemu_host_vsync_opaque;
static QemuHostVsyncArmFn qemu_host_vsync_arm_fn;
static bool qemu_host_vsync_armed;
static uint32_t qemu_host_vsync_source_hz;
static QemuHostVsyncRefreshCb qemu_host_vsync_refresh_cb;
static void *qemu_host_vsync_refresh_opaque;

void qemu_host_vsync_register_consumer(QemuHostVsyncCb cb, void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_host_vsync_cb = cb;
    qemu_host_vsync_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

void qemu_host_vsync_set_armed(bool armed)
{
    QemuHostVsyncArmFn arm_fn;

    qatomic_set(&qemu_host_vsync_armed, armed);
    arm_fn = qatomic_read(&qemu_host_vsync_arm_fn);
    if (arm_fn != NULL) {
        arm_fn(armed);
    }
}

bool qemu_host_vsync_is_armed(void)
{
    return qatomic_read(&qemu_host_vsync_armed);
}

void qemu_host_vsync_register_source(QemuHostVsyncArmFn arm_fn)
{
    qatomic_set(&qemu_host_vsync_arm_fn, arm_fn);
    if (arm_fn != NULL && qatomic_read(&qemu_host_vsync_armed)) {
        arm_fn(true);
    }
}

bool qemu_host_vsync_has_source(void)
{
    return qatomic_read(&qemu_host_vsync_arm_fn) != NULL;
}

void qemu_host_vsync_notify(void)
{
    if (!qatomic_read(&qemu_host_vsync_armed)) {
        return;
    }
    qemu_spin_lock(&vim_bridge_spin);
    if (qemu_host_vsync_cb != NULL) {
        qemu_host_vsync_cb(qemu_host_vsync_opaque);
    }
    qemu_spin_unlock(&vim_bridge_spin);
}

void qemu_host_vsync_set_source_hz(uint32_t hz)
{
    qatomic_set(&qemu_host_vsync_source_hz, hz);
}

uint32_t qemu_host_vsync_get_source_hz(void)
{
    return qatomic_read(&qemu_host_vsync_source_hz);
}

void qemu_host_vsync_register_refresh_consumer(QemuHostVsyncRefreshCb cb,
                                               void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_host_vsync_refresh_cb = cb;
    qemu_host_vsync_refresh_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

void qemu_host_vsync_notify_refresh_change(uint32_t new_hz, uint32_t old_hz,
                                           bool immediate)
{
    QemuHostVsyncRefreshCb cb;
    void *opaque;

    qemu_spin_lock(&vim_bridge_spin);
    cb = qemu_host_vsync_refresh_cb;
    opaque = qemu_host_vsync_refresh_opaque;
    qemu_spin_unlock(&vim_bridge_spin);
    if (cb != NULL) {
        cb(opaque, new_hz, old_hz, immediate);
    }
}

static bool qemu_host_focus_active = true;
static bool qemu_metal_zc_visible = true;
static QemuHostFocusCb qemu_host_focus_cb;
static void *qemu_host_focus_opaque;
static QemuHostVisibilityCb qemu_host_visibility_cb;
static void *qemu_host_visibility_opaque;
static QemuHostVsyncInputCb qemu_host_vsync_input_cb;
static void *qemu_host_vsync_input_opaque;

void qemu_host_focus_set(bool focused)
{
    bool prev = qatomic_xchg(&qemu_host_focus_active, focused);

    if (prev != focused) {
        QemuHostFocusCb focus_cb;
        void *focus_opaque;
        QemuHostVisibilityCb vis_cb;
        void *vis_opaque;
        bool visible = qatomic_read(&qemu_metal_zc_visible);

        qemu_spin_lock(&vim_bridge_spin);
        focus_cb = qemu_host_focus_cb;
        focus_opaque = qemu_host_focus_opaque;
        vis_cb = qemu_host_visibility_cb;
        vis_opaque = qemu_host_visibility_opaque;
        qemu_spin_unlock(&vim_bridge_spin);

        if (focus_cb != NULL) {
            focus_cb(focus_opaque, focused);
        }
        if (vis_cb != NULL) {
            vis_cb(vis_opaque, visible, focused);
        }
    }
}

bool qemu_host_focus_is_active(void)
{
    return qatomic_read(&qemu_host_focus_active);
}

void qemu_host_focus_register_cb(QemuHostFocusCb cb, void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_host_focus_cb = cb;
    qemu_host_focus_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

void qemu_metal_zc_set_visible(bool visible)
{
    bool prev = qatomic_xchg(&qemu_metal_zc_visible, visible);

    if (prev != visible) {
        QemuHostVisibilityCb vis_cb;
        void *vis_opaque;
        bool focused = qatomic_read(&qemu_host_focus_active);

        qemu_spin_lock(&vim_bridge_spin);
        vis_cb = qemu_host_visibility_cb;
        vis_opaque = qemu_host_visibility_opaque;
        qemu_spin_unlock(&vim_bridge_spin);

        if (vis_cb != NULL) {
            vis_cb(vis_opaque, visible, focused);
        }
    }
}

bool qemu_metal_zc_is_visible(void)
{
    return qatomic_read(&qemu_metal_zc_visible);
}

void qemu_host_visibility_register_consumer(QemuHostVisibilityCb cb,
                                            void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_host_visibility_cb = cb;
    qemu_host_visibility_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

void qemu_host_vsync_register_input_consumer(QemuHostVsyncInputCb cb,
                                             void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_host_vsync_input_cb = cb;
    qemu_host_vsync_input_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

void qemu_host_vsync_note_input(void)
{
    QemuHostVsyncInputCb cb;
    void *opaque;

    qemu_spin_lock(&vim_bridge_spin);
    cb = qemu_host_vsync_input_cb;
    opaque = qemu_host_vsync_input_opaque;
    qemu_spin_unlock(&vim_bridge_spin);
    if (cb != NULL) {
        cb(opaque);
    }
}

static bool qemu_guest_compute_active;
static QemuGuestComputeCb qemu_guest_compute_cb;
static void *qemu_guest_compute_opaque;

void qemu_guest_compute_register_cb(QemuGuestComputeCb cb, void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_guest_compute_cb = cb;
    qemu_guest_compute_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

void qemu_guest_compute_set_active(bool active)
{
    bool prev = qatomic_xchg(&qemu_guest_compute_active, active);

    if (prev != active) {
        QemuGuestComputeCb cb;
        void *opaque;

        qemu_spin_lock(&vim_bridge_spin);
        cb = qemu_guest_compute_cb;
        opaque = qemu_guest_compute_opaque;
        qemu_spin_unlock(&vim_bridge_spin);

        if (cb != NULL) {
            cb(active, opaque);
        }
    }
}

bool qemu_guest_compute_is_active(void)
{
    return qatomic_read(&qemu_guest_compute_active);
}

static QemuSvgaCapabilityFn qemu_svga_cap_fn;
static void *qemu_svga_cap_opaque;
static QemuSvgaCapNotifierFn qemu_svga_cap_notifier_fn;
static void *qemu_svga_cap_notifier_opaque;
static QemuSvgaScreenSizeFn qemu_svga_size_fn;
static void *qemu_svga_size_opaque;

void qemu_svga_register_capability_provider(QemuSvgaCapabilityFn fn,
                                            void *opaque)
{
    QemuSvgaCapNotifierFn notifier;
    void *notifier_opaque;

    qemu_spin_lock(&vim_bridge_spin);
    qemu_svga_cap_fn = fn;
    qemu_svga_cap_opaque = opaque;
    notifier = qemu_svga_cap_notifier_fn;
    notifier_opaque = qemu_svga_cap_notifier_opaque;
    qemu_spin_unlock(&vim_bridge_spin);
    if (notifier != NULL) {
        notifier(notifier_opaque, fn != NULL);
    }
}

bool qemu_svga_get_capability(uint32_t type, uint32_t *value)
{
    QemuSvgaCapabilityFn fn;
    void *opaque;

    qemu_spin_lock(&vim_bridge_spin);
    fn = qemu_svga_cap_fn;
    opaque = qemu_svga_cap_opaque;
    qemu_spin_unlock(&vim_bridge_spin);
    if (fn == NULL) {
        return false;
    }
    return fn(opaque, type, value);
}

bool qemu_svga_has_capability_provider(void)
{
    bool has;

    qemu_spin_lock(&vim_bridge_spin);
    has = (qemu_svga_cap_fn != NULL);
    qemu_spin_unlock(&vim_bridge_spin);
    return has;
}

void qemu_svga_register_capability_notifier(QemuSvgaCapNotifierFn cb,
                                            void *opaque)
{
    bool available;

    qemu_spin_lock(&vim_bridge_spin);
    qemu_svga_cap_notifier_fn = cb;
    qemu_svga_cap_notifier_opaque = opaque;
    available = (qemu_svga_cap_fn != NULL);
    qemu_spin_unlock(&vim_bridge_spin);
    if (cb != NULL && available) {
        cb(opaque, true);
    }
}

void qemu_svga_register_screen_size_provider(QemuSvgaScreenSizeFn fn,
                                             void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_svga_size_fn = fn;
    qemu_svga_size_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

bool qemu_svga_get_screen_size(uint32_t *width, uint32_t *height)
{
    QemuSvgaScreenSizeFn fn;
    void *opaque;

    qemu_spin_lock(&vim_bridge_spin);
    fn = qemu_svga_size_fn;
    opaque = qemu_svga_size_opaque;
    qemu_spin_unlock(&vim_bridge_spin);
    if (fn == NULL) {
        return false;
    }
    return fn(opaque, width, height);
}

static QemuVmportSvgaEventFn qemu_vmport_svga_event_fn;
static void *qemu_vmport_svga_event_opaque;
static uint32_t qemu_vmport_host_hz;
static uint32_t qemu_vmport_eff_vsync_hz;
static uint32_t qemu_vmport_nudge_w;
static uint32_t qemu_vmport_nudge_h;

void qemu_vmport_register_svga_event_consumer(QemuVmportSvgaEventFn fn,
                                              void *opaque)
{
    qemu_spin_lock(&vim_bridge_spin);
    qemu_vmport_svga_event_fn = fn;
    qemu_vmport_svga_event_opaque = opaque;
    qemu_spin_unlock(&vim_bridge_spin);
}

static void qemu_vmport_emit_svga_event(QemuVmportSvgaEventKind kind,
                                        uint32_t width, uint32_t height,
                                        uint32_t refresh_hz)
{
    QemuVmportSvgaEventFn fn;
    void *opaque;

    qemu_spin_lock(&vim_bridge_spin);
    fn = qemu_vmport_svga_event_fn;
    opaque = qemu_vmport_svga_event_opaque;
    qemu_spin_unlock(&vim_bridge_spin);
    if (fn != NULL) {
        fn(opaque, kind, width, height, refresh_hz);
    }
}

void qemu_vmport_request_resolution(uint32_t width, uint32_t height)
{
    qemu_vmport_emit_svga_event(QEMU_VMPORT_SVGA_EVENT_REQUEST_RES,
                                width, height, 0);
}

void qemu_vmport_request_hz_sync(uint32_t width, uint32_t height)
{
    qemu_vmport_emit_svga_event(QEMU_VMPORT_SVGA_EVENT_HZ_SYNC,
                                width, height, 0);
}

void qemu_vmport_notify_mode_changed(uint32_t width, uint32_t height,
                                     uint32_t refresh_hz)
{
    qemu_vmport_emit_svga_event(QEMU_VMPORT_SVGA_EVENT_MODE_CHANGED,
                                width, height, refresh_hz);
}

void qemu_vmport_set_host_state(uint32_t host_refresh_hz,
                                uint32_t effective_vsync_hz,
                                uint32_t hz_nudge_w, uint32_t hz_nudge_h)
{
    qatomic_set(&qemu_vmport_host_hz, host_refresh_hz);
    qatomic_set(&qemu_vmport_eff_vsync_hz, effective_vsync_hz);
    qemu_spin_lock(&vim_bridge_spin);
    qemu_vmport_nudge_w = hz_nudge_w;
    qemu_vmport_nudge_h = hz_nudge_h;
    qemu_spin_unlock(&vim_bridge_spin);
}

uint32_t qemu_vmport_get_host_refresh_hz(void)
{
    return qatomic_read(&qemu_vmport_host_hz);
}

uint32_t qemu_vmport_get_effective_vsync_hz(void)
{
    uint32_t eff = qatomic_read(&qemu_vmport_eff_vsync_hz);
    if (eff >= 24 && eff <= 240) {
        return eff;
    }
    return qatomic_read(&qemu_vmport_host_hz);
}

bool qemu_vmport_is_hz_nudge_size(uint32_t width, uint32_t height)
{
    bool match;

    qemu_spin_lock(&vim_bridge_spin);
    match = (qemu_vmport_nudge_w != 0 && qemu_vmport_nudge_h != 0 &&
             qemu_vmport_nudge_w == width && qemu_vmport_nudge_h == height);
    qemu_spin_unlock(&vim_bridge_spin);
    return match;
}
