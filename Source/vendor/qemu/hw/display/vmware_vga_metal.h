#ifndef HW_DISPLAY_VMWARE_VGA_METAL_H
#define HW_DISPLAY_VMWARE_VGA_METAL_H

#include <stdbool.h>
#include <stdint.h>

typedef struct vmsvga_metal_rect_s {
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
} VMSVGAMetalRect;

typedef void (*VMSVGAMetalQueueLockFn)(void *ctx);
typedef void (*VMSVGAMetalNotifyFn)(void);

/* Environment-controlled feature gates (cached on first call). */
bool vmsvga_metal_zc_enabled(void);
bool vmsvga_metal_tilediff_enabled(void);
bool vmsvga_metal_cross_api_sync_enabled(void);

/*
 * Same-MTLDevice GPU-to-GPU texture copy across MoltenVK VkDevices (e.g. DXVK
 * D3D11 <-> DXVK D3D9) using MTLEvent cross-queue synchronization and
 * MTLBlitCommandEncoder, eliminating CPU shadow readback and surface eviction.
 * Callers must flush both source and destination DXVK devices before calling.
 */
bool vmsvga_metal_gpu_copy_vk_images(uint64_t src_vk_image, void *src_vk_queue,
                                     VMSVGAMetalQueueLockFn src_lock_queue,
                                     VMSVGAMetalQueueLockFn src_unlock_queue,
                                     void *src_lock_ctx,
                                     uint64_t dst_vk_image, void *dst_vk_queue,
                                     VMSVGAMetalQueueLockFn dst_lock_queue,
                                     VMSVGAMetalQueueLockFn dst_unlock_queue,
                                     void *dst_lock_ctx,
                                     uint32_t mip_levels,
                                     uint32_t array_layers);

/*
 * True zero-copy IOSurface presentation (no child NSWindow).
 * Submits an async GPU blit from MoltenVK's MTLTexture (for vk_image) onto
 * MoltenVK's own MTLCommandQueue into a triple-buffered IOSurfaceRef pool.
 */
bool vmsvga_metal_zc_submit_vk_image(uint64_t vk_image, void *vk_queue,
                                     uint32_t width, uint32_t height,
                                     VMSVGAMetalQueueLockFn lock_queue,
                                     VMSVGAMetalQueueLockFn unlock_queue,
                                     void *lock_ctx);
void vmsvga_metal_zc_deactivate(void);
bool vmsvga_metal_zc_is_active(void);
bool vmsvga_metal_zc_has_new_frame(uint64_t last_presented_seq);

/*
 * Present the latest completed IOSurfaceRef directly inside QEMU's single
 * SDL2 window renderer (supports both SDL_RENDER_DRIVER=opengl via
 * CGLTexImageIOSurface2D and SDL_RENDER_DRIVER=metal via SDL3
 * CVPixelBufferCreateWithIOSurface).
 * force_filter: 0=auto (nearest on integer scale, linear otherwise),
 *               1=nearest, 2=linear.
 * Returns true if the frame was presented via IOSurface zero-copy.
 */
bool vmsvga_metal_zc_present_sdl(void *sdl_renderer, int surf_w, int surf_h,
                                 int force_filter, uint64_t *presented_seq);

/*
 * Native Metal frontend (ui/cocoa.m CAMetalLayer) zero-copy acquisition API.
 * On success, *out_mtl_tex receives a retained, reader-pinned id<MTLTexture>
 * backed by the latest completed IOSurfaceRef.  Caller must release it via
 * vmsvga_metal_zc_release_mtl_texture() once GPU sampling has completed.
 * expected_w/expected_h <= 0 accepts any dimensions.
 */
bool vmsvga_metal_zc_acquire_mtl_texture(int expected_w, int expected_h,
                                         void **out_mtl_tex, uint32_t *out_w,
                                         uint32_t *out_h, uint64_t *out_seq);
void vmsvga_metal_zc_release_mtl_texture(void *mtl_tex);
void vmsvga_metal_zc_record_present(uint64_t elapsed_us);
void vmsvga_metal_zc_set_notify_cb(VMSVGAMetalNotifyFn cb);

/* Copy the latest completed IOSurfaceRef into a CPU ARGB/BGRA buffer (used
 * lazily by QMP screendump when zero-copy is active). */
bool vmsvga_metal_zc_copy_to_cpu(void *dst_data, uint32_t dst_w,
                                 uint32_t dst_h, uint32_t dst_stride);

/*
 * Metal 32x16 tile-diff async readback (compatibility / headless / VNC /
 * VMVGA_IOSURFACE_ZC=0 fallback path).
 * Submit returns: 1 = submitted, 0 = busy (ring full), -1 = error/unsupported.
 */
int vmsvga_metal_tilediff_submit_vk_image(uint64_t vk_image, void *vk_queue,
                                          uint32_t width, uint32_t height,
                                          bool force_full,
                                          VMSVGAMetalQueueLockFn lock_queue,
                                          VMSVGAMetalQueueLockFn unlock_queue,
                                          void *lock_ctx);

/*
 * Poll completed tile-diff frames in FIFO sequence order, unpack changed
 * 32x16 tiles into dst_base, and emit coalesced dirty rects.
 * Returns: 1 = ready (0 or more dirty rects), 0 = pending, 2 = idle, -1 = error.
 */
int vmsvga_metal_tilediff_poll(bool wait, uint8_t *dst_base,
                               uint32_t dst_stride, uint32_t dst_size,
                               uint32_t dst_w, uint32_t dst_h,
                               VMSVGAMetalRect *out_rects, uint32_t max_rects,
                               uint32_t *out_rect_count);
void vmsvga_metal_tilediff_reset(void);

/* Diagnostic stats (cumulative counters for VMVGA-PROFILE-METAL). */
typedef struct vmsvga_metal_stats_s {
    uint64_t zc_submits;
    uint64_t zc_presents;
    uint64_t zc_submit_us;
    uint64_t zc_present_us;
    uint64_t td_submits;
    uint64_t td_polls_ready;
    uint64_t td_tiles_total;
    uint64_t td_tiles_dirty;
    uint64_t td_submit_us;
    uint64_t td_unpack_us;
    uint64_t cross_api_copies;
    uint64_t cross_api_copy_us;
} VMSVGAMetalStats;

void vmsvga_metal_get_stats(VMSVGAMetalStats *out);

#endif /* HW_DISPLAY_VMWARE_VGA_METAL_H */
