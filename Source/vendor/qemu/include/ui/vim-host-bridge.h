/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef UI_VIM_HOST_BRIDGE_H
#define UI_VIM_HOST_BRIDGE_H

#include <stdbool.h>
#include <stdint.h>
#ifdef __APPLE__
#include <mach/port.h>
#endif

typedef struct DisplaySurface DisplaySurface;

/* Optional host GPU zero-copy surface sync callback for QMP screendump. */
typedef void (*QemuScreendumpSyncSurfaceFn)(DisplaySurface *surface);
void qemu_screendump_set_sync_surface_cb(QemuScreendumpSyncSurfaceFn cb);
void qemu_screendump_sync_surface(DisplaySurface *surface);

/* Optional host Metal IOSurface zero-copy bridge (vmsvga3d <-> vim-display). */
typedef void (*QemuMetalZcNotifyFn)(void);

typedef struct QemuMetalZcOps {
    bool (*is_active)(void);
    bool (*has_new_frame)(uint64_t last_presented_seq);
    bool (*acquire_mtl_texture)(int expected_w, int expected_h,
                                void **out_mtl_tex, uint32_t *out_w,
                                uint32_t *out_h, uint64_t *out_seq);
    void (*release_mtl_texture)(void *mtl_tex);
    bool (*acquire_slot)(int *out_slot, uint32_t *out_w, uint32_t *out_h,
                         uint32_t *out_gen, uint64_t *out_seq);
    void (*release_slot)(int slot, uint32_t gen);
#ifdef __APPLE__
    mach_port_t (*export_slot_mach_port)(int slot, uint32_t *out_w,
                                         uint32_t *out_h, uint32_t *out_gen);
#else
    uint32_t (*export_slot_mach_port)(int slot, uint32_t *out_w,
                                      uint32_t *out_h, uint32_t *out_gen);
#endif
    void (*record_present)(uint64_t elapsed_us);
    void (*set_notify_cb)(QemuMetalZcNotifyFn cb);
} QemuMetalZcOps;

void qemu_metal_zc_register_ops(const QemuMetalZcOps *ops);
void qemu_metal_zc_set_frontend_ready(bool ready);
bool qemu_metal_zc_frontend_ready(void);
bool qemu_metal_zc_is_active(void);
bool qemu_metal_zc_has_new_frame(uint64_t last_presented_seq);
bool qemu_metal_zc_acquire_mtl_texture(int expected_w, int expected_h,
                                       void **out_mtl_tex, uint32_t *out_w,
                                       uint32_t *out_h, uint64_t *out_seq);
void qemu_metal_zc_release_mtl_texture(void *mtl_tex);
bool qemu_metal_zc_acquire_slot(int *out_slot, uint32_t *out_w, uint32_t *out_h,
                                uint32_t *out_gen, uint64_t *out_seq);
void qemu_metal_zc_release_slot(int slot, uint32_t gen);
#ifdef __APPLE__
mach_port_t qemu_metal_zc_export_slot_mach_port(int slot, uint32_t *out_w,
                                                uint32_t *out_h,
                                                uint32_t *out_gen);
#else
uint32_t qemu_metal_zc_export_slot_mach_port(int slot, uint32_t *out_w,
                                             uint32_t *out_h,
                                             uint32_t *out_gen);
#endif
void qemu_metal_zc_record_present(uint64_t elapsed_us);
void qemu_metal_zc_set_notify_cb(QemuMetalZcNotifyFn cb);

/* Optional host physical display VBlank (CADisplayLink) -> guest VSync IRQ. */
typedef void (*QemuHostVsyncCb)(void *opaque);
typedef void (*QemuHostVsyncArmFn)(bool armed);
typedef void (*QemuHostVsyncRefreshCb)(void *opaque, uint32_t new_hz,
                                       uint32_t old_hz, bool immediate);

void qemu_host_vsync_register_consumer(QemuHostVsyncCb cb, void *opaque);
void qemu_host_vsync_set_armed(bool armed);
bool qemu_host_vsync_is_armed(void);
void qemu_host_vsync_register_source(QemuHostVsyncArmFn arm_fn);
bool qemu_host_vsync_has_source(void);
void qemu_host_vsync_notify(void);
void qemu_host_vsync_set_source_hz(uint32_t hz);
uint32_t qemu_host_vsync_get_source_hz(void);
void qemu_host_vsync_register_refresh_consumer(QemuHostVsyncRefreshCb cb,
                                               void *opaque);
void qemu_host_vsync_notify_refresh_change(uint32_t new_hz, uint32_t old_hz,
                                           bool immediate);

/* Lock-free HVDBT Split-R/X vm3dmp.sys bridge (implemented in vmware_vga.c). */
uint32_t vmsvga_hvdbt_get_live_hz(void);
int vmsvga_hvdbt_host_vsync_irq_enabled(void);

/* Host window focus & Metal zero-copy visibility state (AppKit <-> devices). */
typedef void (*QemuHostFocusCb)(void *opaque, bool focused);
typedef void (*QemuHostVisibilityCb)(void *opaque, bool visible, bool focused);
typedef void (*QemuHostVsyncInputCb)(void *opaque);

void qemu_host_focus_set(bool focused);
bool qemu_host_focus_is_active(void);
void qemu_host_focus_register_cb(QemuHostFocusCb cb, void *opaque);

void qemu_metal_zc_set_visible(bool visible);
bool qemu_metal_zc_is_visible(void);

void qemu_host_visibility_register_consumer(QemuHostVisibilityCb cb,
                                            void *opaque);
void qemu_host_vsync_register_input_consumer(QemuHostVsyncInputCb cb,
                                             void *opaque);
void qemu_host_vsync_note_input(void);

/* Guest compute activity signal (HVDBT vCPU threads <-> AppKit power policy). */
typedef void (*QemuGuestComputeCb)(bool active, void *opaque);
void qemu_guest_compute_register_cb(QemuGuestComputeCb cb, void *opaque);
void qemu_guest_compute_set_active(bool active);
bool qemu_guest_compute_is_active(void);

/* SVGA <-> VMPort decoupling hooks (target-independent bridge). */
typedef bool (*QemuSvgaCapabilityFn)(void *opaque, uint32_t type,
                                     uint32_t *value);
typedef void (*QemuSvgaCapNotifierFn)(void *opaque, bool available);
typedef bool (*QemuSvgaScreenSizeFn)(void *opaque, uint32_t *width,
                                     uint32_t *height);

void qemu_svga_register_capability_provider(QemuSvgaCapabilityFn fn,
                                            void *opaque);
bool qemu_svga_get_capability(uint32_t type, uint32_t *value);
bool qemu_svga_has_capability_provider(void);
void qemu_svga_register_capability_notifier(QemuSvgaCapNotifierFn cb,
                                            void *opaque);

void qemu_svga_register_screen_size_provider(QemuSvgaScreenSizeFn fn,
                                             void *opaque);
bool qemu_svga_get_screen_size(uint32_t *width, uint32_t *height);

typedef enum QemuVmportSvgaEventKind {
    QEMU_VMPORT_SVGA_EVENT_REQUEST_RES = 1,
    QEMU_VMPORT_SVGA_EVENT_HZ_SYNC = 2,
    QEMU_VMPORT_SVGA_EVENT_MODE_CHANGED = 3,
} QemuVmportSvgaEventKind;

typedef void (*QemuVmportSvgaEventFn)(void *opaque,
                                      QemuVmportSvgaEventKind kind,
                                      uint32_t width, uint32_t height,
                                      uint32_t refresh_hz);

void qemu_vmport_register_svga_event_consumer(QemuVmportSvgaEventFn fn,
                                              void *opaque);
void qemu_vmport_request_resolution(uint32_t width, uint32_t height);
void qemu_vmport_request_hz_sync(uint32_t width, uint32_t height);
void qemu_vmport_notify_mode_changed(uint32_t width, uint32_t height,
                                     uint32_t refresh_hz);

void qemu_vmport_set_host_state(uint32_t host_refresh_hz,
                                uint32_t effective_vsync_hz,
                                uint32_t hz_nudge_w, uint32_t hz_nudge_h);
uint32_t qemu_vmport_get_host_refresh_hz(void);
uint32_t qemu_vmport_get_effective_vsync_hz(void);
bool qemu_vmport_is_hz_nudge_size(uint32_t width, uint32_t height);

#endif /* UI_VIM_HOST_BRIDGE_H */
