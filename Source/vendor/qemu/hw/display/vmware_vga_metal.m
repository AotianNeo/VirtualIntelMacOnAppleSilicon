/*
 * macOS Metal / IOSurface zero-copy presenter and 32x16 tile-diff async
 * readback for VMware SVGA3D (DXVK + MoltenVK + SDL2).
 *
 * Compiled with Objective-C Manual Retain-Release (MRC) to match QEMU's build.
 */

#define GL_SILENCE_DEPRECATION 1
#include <dlfcn.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#import <Cocoa/Cocoa.h>
#import <CoreVideo/CoreVideo.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#import <OpenGL/OpenGL.h>
#import <OpenGL/gl.h>
#include <SDL.h>

#include "vmware_vga_metal.h"

#define VMSVGA_METAL_RING_SLOTS 4u
#define VMSVGA_METAL_TILE_W 32u
#define VMSVGA_METAL_TILE_H 16u
#define VMSVGA_METAL_TILE_PIXELS (VMSVGA_METAL_TILE_W * VMSVGA_METAL_TILE_H)

typedef void (*PFN_vkGetMTLTextureMVK)(uint64_t vk_image, void **out_mtl_tex);
typedef void (*PFN_vkGetMTLCommandQueueMVK)(void *vk_queue,
                                            void **out_mtl_queue);

static uint64_t vmsvga_metal_now_us(void)
{
    static mach_timebase_info_data_t tb;
    if (tb.denom == 0) {
        mach_timebase_info(&tb);
    }
    return (uint64_t)((__uint128_t)mach_absolute_time() * tb.numer /
                      ((__uint128_t)tb.denom * 1000u));
}

/* ---- MoltenVK symbol resolution ----------------------------------------- */

static pthread_once_t g_mvk_once = PTHREAD_ONCE_INIT;
static PFN_vkGetMTLTextureMVK g_vkGetMTLTextureMVK;
static PFN_vkGetMTLCommandQueueMVK g_vkGetMTLCommandQueueMVK;

static void vmsvga_metal_resolve_mvk_impl(void)
{
    g_vkGetMTLTextureMVK =
        (PFN_vkGetMTLTextureMVK)dlsym(RTLD_DEFAULT, "vkGetMTLTextureMVK");
    g_vkGetMTLCommandQueueMVK =
        (PFN_vkGetMTLCommandQueueMVK)dlsym(RTLD_DEFAULT,
                                           "vkGetMTLCommandQueueMVK");

    if (g_vkGetMTLTextureMVK != NULL && g_vkGetMTLCommandQueueMVK != NULL) {
        return;
    }

    const char *candidates[] = {
        "libMoltenVK.dylib",
        "/opt/homebrew/lib/libMoltenVK.dylib",
        "/usr/local/lib/libMoltenVK.dylib",
    };
    const char *libdir = getenv("VMVGA_LIBDIR");
    const char *rtdir = getenv("AERO_RUNTIME_DIR");
    char buf[1024];

    if (libdir != NULL && libdir[0] != '\0') {
        snprintf(buf, sizeof(buf), "%s/libMoltenVK.dylib", libdir);
        void *h = dlopen(buf, RTLD_NOW | RTLD_NOLOAD);
        if (h != NULL) {
            if (!g_vkGetMTLTextureMVK) {
                g_vkGetMTLTextureMVK =
                    (PFN_vkGetMTLTextureMVK)dlsym(h, "vkGetMTLTextureMVK");
            }
            if (!g_vkGetMTLCommandQueueMVK) {
                g_vkGetMTLCommandQueueMVK =
                    (PFN_vkGetMTLCommandQueueMVK)dlsym(
                        h, "vkGetMTLCommandQueueMVK");
            }
            if (g_vkGetMTLTextureMVK && g_vkGetMTLCommandQueueMVK) {
                return;
            }
        }
    }
    if (rtdir != NULL && rtdir[0] != '\0') {
        snprintf(buf, sizeof(buf), "%s/lib/libMoltenVK.dylib", rtdir);
        void *h = dlopen(buf, RTLD_NOW | RTLD_NOLOAD);
        if (h != NULL) {
            if (!g_vkGetMTLTextureMVK) {
                g_vkGetMTLTextureMVK =
                    (PFN_vkGetMTLTextureMVK)dlsym(h, "vkGetMTLTextureMVK");
            }
            if (!g_vkGetMTLCommandQueueMVK) {
                g_vkGetMTLCommandQueueMVK =
                    (PFN_vkGetMTLCommandQueueMVK)dlsym(
                        h, "vkGetMTLCommandQueueMVK");
            }
            if (g_vkGetMTLTextureMVK && g_vkGetMTLCommandQueueMVK) {
                return;
            }
        }
    }
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        void *h = dlopen(candidates[i], RTLD_NOW | RTLD_NOLOAD);
        if (h != NULL) {
            if (!g_vkGetMTLTextureMVK) {
                g_vkGetMTLTextureMVK =
                    (PFN_vkGetMTLTextureMVK)dlsym(h, "vkGetMTLTextureMVK");
            }
            if (!g_vkGetMTLCommandQueueMVK) {
                g_vkGetMTLCommandQueueMVK =
                    (PFN_vkGetMTLCommandQueueMVK)dlsym(
                        h, "vkGetMTLCommandQueueMVK");
            }
            if (g_vkGetMTLTextureMVK && g_vkGetMTLCommandQueueMVK) {
                return;
            }
        }
    }
}

static bool vmsvga_metal_resolve_mvk(void)
{
    pthread_once(&g_mvk_once, vmsvga_metal_resolve_mvk_impl);
    /* Retry once lazily if MoltenVK was loaded after first check. */
    if (g_vkGetMTLTextureMVK == NULL) {
        vmsvga_metal_resolve_mvk_impl();
    }
    return g_vkGetMTLTextureMVK != NULL;
}

static bool vmsvga_metal_pixel_format_supported(MTLPixelFormat fmt,
                                                bool *needs_rb_swap)
{
    switch (fmt) {
    case MTLPixelFormatBGRA8Unorm:
    case MTLPixelFormatBGRA8Unorm_sRGB:
        *needs_rb_swap = false;
        return true;
    case MTLPixelFormatRGBA8Unorm:
    case MTLPixelFormatRGBA8Unorm_sRGB:
        *needs_rb_swap = true;
        return true;
    default:
        return false;
    }
}

/* ---- Feature gates ------------------------------------------------------ */

bool vmsvga_metal_zc_enabled(void)
{
    static int enabled = -1;
    if (enabled < 0) {
        const char *env = getenv("VMVGA_IOSURFACE_ZC");
        /* Default ON on macOS; set VMVGA_IOSURFACE_ZC=0 to disable. */
        enabled = (env == NULL || strcmp(env, "0") != 0) ? 1 : 0;
        if (enabled) {
            fprintf(stderr, "VMVGA-IOSURFACE-ZC enabled (default-on)\n");
        }
    }
    return enabled != 0;
}

static bool vmsvga_metal_partial_blit_enabled(void)
{
    static int enabled = -1;
    if (enabled < 0) {
        const char *env = getenv("VMVGA_IOSURFACE_PARTIAL");
        enabled = (env == NULL || strcmp(env, "0") != 0) ? 1 : 0;
    }
    return enabled != 0;
}

bool vmsvga_metal_tilediff_enabled(void)
{
    static int enabled = -1;
    if (enabled < 0) {
        const char *env = getenv("VMVGA_METAL_TILE_DIFF");
        /* Default ON on macOS as fallback; VMVGA_METAL_TILE_DIFF=0 disables. */
        enabled = (env == NULL || strcmp(env, "0") != 0) ? 1 : 0;
    }
    return enabled != 0;
}

bool vmsvga_metal_cross_api_sync_enabled(void)
{
    static int enabled = -1;
    if (enabled < 0) {
        const char *env = getenv("VMVGA_CROSS_API_GPU_SYNC");
        /* Default ON on macOS; set VMVGA_CROSS_API_GPU_SYNC=0 to disable. */
        enabled = (env == NULL || strcmp(env, "0") != 0) ? 1 : 0;
        if (enabled) {
            fprintf(stderr, "VMVGA-CROSS-API-GPU-SYNC enabled (default-on)\n");
        }
    }
    return enabled != 0;
}

static bool vmsvga_metal_cross_api_sync_wait(void)
{
    static int enabled = -1;
    if (enabled < 0) {
        const char *env = getenv("VMVGA_CROSS_API_SYNC_WAIT");
        enabled = (env != NULL && strcmp(env, "1") == 0) ? 1 : 0;
    }
    return enabled != 0;
}

static bool vmsvga_metal_is_depth_stencil_format(MTLPixelFormat fmt)
{
    switch (fmt) {
    case MTLPixelFormatDepth16Unorm:
    case MTLPixelFormatDepth32Float:
    case MTLPixelFormatStencil8:
    case MTLPixelFormatDepth24Unorm_Stencil8:
    case MTLPixelFormatDepth32Float_Stencil8:
    case MTLPixelFormatX32_Stencil8:
    case MTLPixelFormatX24_Stencil8:
        return true;
    default:
        return false;
    }
}

static bool vmsvga_metal_formats_blit_compatible(MTLPixelFormat src,
                                                 MTLPixelFormat dst)
{
    if (vmsvga_metal_is_depth_stencil_format(src) ||
        vmsvga_metal_is_depth_stencil_format(dst)) {
        return false;
    }
    if (src == dst) {
        return true;
    }
    if ((src == MTLPixelFormatBGRA8Unorm &&
         dst == MTLPixelFormatBGRA8Unorm_sRGB) ||
        (src == MTLPixelFormatBGRA8Unorm_sRGB &&
         dst == MTLPixelFormatBGRA8Unorm) ||
        (src == MTLPixelFormatRGBA8Unorm &&
         dst == MTLPixelFormatRGBA8Unorm_sRGB) ||
        (src == MTLPixelFormatRGBA8Unorm_sRGB &&
         dst == MTLPixelFormatRGBA8Unorm)) {
        return true;
    }
    return false;
}

/* ---- Metal shaders (RB swizzle + 32x16 tile-diff) ----------------------- */

static const char *const kVmsvgaMetalShaderSrc =
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"\n"
"constant uint kTileW = 32;\n"
"constant uint kTileH = 16;\n"
"\n"
"struct TileParams {\n"
"    uint width;\n"
"    uint height;\n"
"    uint cols;\n"
"    uint flags; /* bit 0: forceFull, bit 1: swapRB */\n"
"};\n"
"\n"
"static inline uint swapRB32(uint px) {\n"
"    return (px & 0xFF00FF00u) | ((px & 0x00FF0000u) >> 16u) |\n"
"           ((px & 0x000000FFu) << 16u);\n"
"}\n"
"\n"
"kernel void swizzleRGBAtoBGRA(\n"
"    texture2d<float, access::read> srcTex [[texture(0)]],\n"
"    texture2d<float, access::write> dstTex [[texture(1)]],\n"
"    uint2 gid [[thread_position_in_grid]])\n"
"{\n"
"    if (gid.x >= dstTex.get_width() || gid.y >= dstTex.get_height()) {\n"
"        return;\n"
"    }\n"
"    float4 c = srcTex.read(gid);\n"
"    /* src is RGBA8, dst is BGRA8: writing c directly converts channels,\n"
"     * because Metal normalizes read/write in logical RGBA order! */\n"
"    dstTex.write(c, gid);\n"
"}\n"
"\n"
"kernel void diffAndPackTiles(\n"
"    device const uint *curBuf [[buffer(0)]],\n"
"    device uint *prevBuf [[buffer(1)]],\n"
"    constant TileParams &p [[buffer(2)]],\n"
"    device atomic_uint *dirtyCount [[buffer(3)]],\n"
"    device uint *dirtyIndices [[buffer(4)]],\n"
"    device uint *dirtyPixels [[buffer(5)]],\n"
"    uint tileIdx [[threadgroup_position_in_grid]],\n"
"    uint tid [[thread_index_in_threadgroup]],\n"
"    uint lane [[thread_index_in_simdgroup]],\n"
"    uint tgSize [[threads_per_threadgroup]])\n"
"{\n"
"    uint tx = (tileIdx % p.cols) * kTileW;\n"
"    uint ty = (tileIdx / p.cols) * kTileH;\n"
"    const uint tilePixels = kTileW * kTileH;\n"
"    bool forceFull = (p.flags & 1u) != 0u;\n"
"    bool swapRB = (p.flags & 2u) != 0u;\n"
"    bool changed = forceFull;\n"
"    if (!changed) {\n"
"        for (uint i = tid; i < tilePixels; i += tgSize) {\n"
"            uint x = tx + (i & 31u);\n"
"            uint y = ty + (i >> 5u);\n"
"            if (x < p.width && y < p.height) {\n"
"                uint idx = y * p.width + x;\n"
"                uint cur = curBuf[idx];\n"
"                if (swapRB) { cur = swapRB32(cur); }\n"
"                if (cur != prevBuf[idx]) {\n"
"                    changed = true;\n"
"                }\n"
"            }\n"
"        }\n"
"    }\n"
"    if (!simd_any(changed)) {\n"
"        return;\n"
"    }\n"
"    uint slot = 0;\n"
"    if (lane == 0) {\n"
"        slot = atomic_fetch_add_explicit(dirtyCount, 1u, memory_order_relaxed);\n"
"        dirtyIndices[slot] = tileIdx;\n"
"    }\n"
"    slot = simd_broadcast_first(slot);\n"
"    uint base = slot * tilePixels;\n"
"    for (uint i = tid; i < tilePixels; i += tgSize) {\n"
"        uint x = tx + (i & 31u);\n"
"        uint y = ty + (i >> 5u);\n"
"        if (x < p.width && y < p.height) {\n"
"            uint idx = y * p.width + x;\n"
"            uint cur = curBuf[idx];\n"
"            if (swapRB) { cur = swapRB32(cur); }\n"
"            prevBuf[idx] = cur;\n"
"            dirtyPixels[base + i] = cur;\n"
"        }\n"
"    }\n"
"}\n";

typedef struct {
    id<MTLDevice> device;
    id<MTLComputePipelineState> swizzle_pso;
    id<MTLComputePipelineState> tilediff_pso;
    id<MTLCommandQueue> fallback_queue;
} VMSVGAMetalPipelines;

static VMSVGAMetalPipelines g_pipes;

static bool vmsvga_metal_ensure_pipelines(id<MTLDevice> dev)
{
    if (dev == nil) {
        return false;
    }
    if (g_pipes.device == dev && g_pipes.swizzle_pso != nil &&
        g_pipes.tilediff_pso != nil) {
        return true;
    }

    [g_pipes.swizzle_pso release];
    [g_pipes.tilediff_pso release];
    [g_pipes.fallback_queue release];
    [g_pipes.device release];
    memset(&g_pipes, 0, sizeof(g_pipes));

    NSError *err = nil;
    NSString *src = [[NSString alloc] initWithUTF8String:kVmsvgaMetalShaderSrc];
    id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
    [src release];
    if (lib == nil) {
        fprintf(stderr, "VMVGA-METAL: shader compile failed: %s\n",
                err ? err.localizedDescription.UTF8String : "unknown");
        return false;
    }
    id<MTLFunction> f_swiz = [lib newFunctionWithName:@"swizzleRGBAtoBGRA"];
    id<MTLFunction> f_diff = [lib newFunctionWithName:@"diffAndPackTiles"];
    [lib release];
    if (f_swiz == nil || f_diff == nil) {
        [f_swiz release];
        [f_diff release];
        return false;
    }
    id<MTLComputePipelineState> p_swiz =
        [dev newComputePipelineStateWithFunction:f_swiz error:&err];
    id<MTLComputePipelineState> p_diff =
        [dev newComputePipelineStateWithFunction:f_diff error:&err];
    [f_swiz release];
    [f_diff release];
    if (p_swiz == nil || p_diff == nil) {
        [p_swiz release];
        [p_diff release];
        return false;
    }

    g_pipes.device = [dev retain];
    g_pipes.swizzle_pso = p_swiz;
    g_pipes.tilediff_pso = p_diff;
    g_pipes.fallback_queue = [dev newCommandQueue];
    return true;
}

/* ---- Stats -------------------------------------------------------------- */

static VMSVGAMetalStats g_stats;

void vmsvga_metal_get_stats(VMSVGAMetalStats *out)
{
    if (out != NULL) {
        *out = g_stats;
    }
}

/* =========================================================================
 * Part 1: True Zero-Copy IOSurface Presenter (Single QEMU SDL2 Window)
 * ========================================================================= */

typedef struct {
    IOSurfaceRef io_surface;
    IOSurfaceID surface_id;
    id<MTLTexture> mtl_tex;
    id<MTLCommandBuffer> pending_cb;
    uint32_t width;
    uint32_t height;
    uint64_t generation;
    uint64_t submit_seq;
    uint32_t reader_refs;
    bool in_flight;
    bool initialized;
    bool dirty_full;
    bool has_dirty;
    uint32_t dirty_x1;
    uint32_t dirty_y1;
    uint32_t dirty_x2;
    uint32_t dirty_y2;
} VMSVGAIoSlot;

static pthread_mutex_t g_zc_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_zc_cond = PTHREAD_COND_INITIALIZER;
static VMSVGAIoSlot g_zc_slots[VMSVGA_METAL_RING_SLOTS];
static uint32_t g_zc_width;
static uint32_t g_zc_height;
static uint32_t g_zc_next_slot;
static int g_zc_ready_slot = -1;
static uint64_t g_zc_generation = 1;
static uint64_t g_zc_submit_seq;
static uint64_t g_zc_ready_submit_seq;
static uint64_t g_zc_ready_seq;
static bool g_zc_active;
static VMSVGAMetalNotifyFn g_zc_notify_cb;

/* Main-thread SDL OpenGL / Metal texture caches for zero-copy IOSurfaces. */
typedef struct {
    IOSurfaceID surface_id;
    uint32_t width;
    uint32_t height;
    GLuint gl_tex;
    CGLContextObj cgl_ctx;
    SDL_Texture *metal_sdl_tex;
    SDL_Renderer *metal_sdl_ren;
} VMSVGASdlIoCacheEntry;

static VMSVGASdlIoCacheEntry g_sdl_io_cache[VMSVGA_METAL_RING_SLOTS];
static uint32_t g_sdl_io_cache_cursor;

static void vmsvga_zc_release_slot_locked(VMSVGAIoSlot *slot)
{
    if (slot->pending_cb != nil) {
        [slot->pending_cb release];
        slot->pending_cb = nil;
    }
    if (slot->mtl_tex != nil) {
        [slot->mtl_tex release];
        slot->mtl_tex = nil;
    }
    if (slot->io_surface != NULL) {
        CFRelease(slot->io_surface);
        slot->io_surface = NULL;
    }
    slot->surface_id = 0;
    slot->width = 0;
    slot->height = 0;
    slot->submit_seq = 0;
    slot->reader_refs = 0;
    slot->in_flight = false;
    slot->initialized = false;
    slot->dirty_full = true;
    slot->has_dirty = false;
    slot->dirty_x1 = 0;
    slot->dirty_y1 = 0;
    slot->dirty_x2 = 0;
    slot->dirty_y2 = 0;
}

static bool vmsvga_zc_ensure_pool_locked(id<MTLDevice> dev, uint32_t width,
                                         uint32_t height)
{
    if (g_zc_width == width && g_zc_height == height &&
        g_zc_slots[0].io_surface != NULL &&
        g_zc_slots[0].mtl_tex != nil &&
        g_zc_slots[0].mtl_tex.device == dev) {
        return true;
    }

    g_zc_generation++;
    g_zc_ready_slot = -1;
    g_zc_ready_submit_seq = 0;
    g_zc_next_slot = 0;
    g_zc_width = 0;
    g_zc_height = 0;

    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        vmsvga_zc_release_slot_locked(&g_zc_slots[i]);
    }

    /* Apple Silicon Metal requires 16-byte aligned bytesPerRow for IOSurface
     * textures; align to 64 bytes so odd widths like 1366x768 work cleanly. */
    uint32_t bpr = (width * 4u + 63u) & ~63u;
    size_t alloc_size = (size_t)bpr * (size_t)height;
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(width),
        (id)kIOSurfaceHeight: @(height),
        (id)kIOSurfaceBytesPerElement: @(4),
        (id)kIOSurfaceBytesPerRow: @(bpr),
        (id)kIOSurfaceAllocSize: @(alloc_size),
        (id)kIOSurfacePixelFormat: @(kCVPixelFormatType_32BGRA),
    };

    MTLTextureDescriptor *desc =
        [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                           width:width
                                                          height:height
                                                       mipmapped:NO];
    desc.usage = MTLTextureUsageShaderRead | MTLTextureUsageShaderWrite |
                 MTLTextureUsageRenderTarget;
    desc.storageMode = MTLStorageModeShared;

    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        if (surf == NULL) {
            goto fail;
        }
        id<MTLTexture> tex = [dev newTextureWithDescriptor:desc
                                                 iosurface:surf
                                                     plane:0];
        if (tex == nil) {
            CFRelease(surf);
            goto fail;
        }
        g_zc_slots[i].io_surface = surf;
        g_zc_slots[i].surface_id = IOSurfaceGetID(surf);
        g_zc_slots[i].mtl_tex = tex;
        g_zc_slots[i].width = width;
        g_zc_slots[i].height = height;
        g_zc_slots[i].generation = g_zc_generation;
        g_zc_slots[i].submit_seq = 0;
        g_zc_slots[i].reader_refs = 0;
        g_zc_slots[i].in_flight = false;
        g_zc_slots[i].initialized = false;
        g_zc_slots[i].dirty_full = true;
        g_zc_slots[i].has_dirty = false;
        g_zc_slots[i].dirty_x1 = 0;
        g_zc_slots[i].dirty_y1 = 0;
        g_zc_slots[i].dirty_x2 = 0;
        g_zc_slots[i].dirty_y2 = 0;
    }

    g_zc_width = width;
    g_zc_height = height;
    pthread_cond_broadcast(&g_zc_cond);
    return true;

fail:
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        vmsvga_zc_release_slot_locked(&g_zc_slots[i]);
    }
    return false;
}

bool vmsvga_metal_zc_submit_vk_image_rects(
    uint64_t vk_image, void *vk_queue, uint32_t width, uint32_t height,
    const VMSVGAMetalRect *dirty_rects, uint32_t dirty_rect_count,
    VMSVGAMetalQueueLockFn lock_queue, VMSVGAMetalQueueLockFn unlock_queue,
    void *lock_ctx);

bool vmsvga_metal_zc_submit_vk_image_rects(
    uint64_t vk_image, void *vk_queue, uint32_t width, uint32_t height,
    const VMSVGAMetalRect *dirty_rects, uint32_t dirty_rect_count,
    VMSVGAMetalQueueLockFn lock_queue, VMSVGAMetalQueueLockFn unlock_queue,
    void *lock_ctx)
{
    if (!vmsvga_metal_zc_enabled() || vk_image == 0 || width == 0 ||
        height == 0 || !vmsvga_metal_resolve_mvk()) {
        return false;
    }

    /* Precompute clamped incoming dirty bounding box (or full-frame fallback). */
    bool in_full = true;
    uint32_t in_x1 = 0, in_y1 = 0, in_x2 = width, in_y2 = height;
    if (vmsvga_metal_partial_blit_enabled() &&
        dirty_rects != NULL && dirty_rect_count > 0) {
        uint32_t min_x = width, min_y = height, max_x = 0, max_y = 0;
        for (uint32_t i = 0; i < dirty_rect_count; i++) {
            uint32_t rx = dirty_rects[i].x;
            uint32_t ry = dirty_rects[i].y;
            uint32_t rw = dirty_rects[i].w;
            uint32_t rh = dirty_rects[i].h;
            if (rw == 0 || rh == 0 || rx >= width || ry >= height) {
                continue;
            }
            uint32_t rx2 = (rw > width - rx) ? width : (rx + rw);
            uint32_t ry2 = (rh > height - ry) ? height : (ry + rh);
            if (rx < min_x) { min_x = rx; }
            if (ry < min_y) { min_y = ry; }
            if (rx2 > max_x) { max_x = rx2; }
            if (ry2 > max_y) { max_y = ry2; }
        }
        if (max_x > min_x && max_y > min_y) {
            uint64_t box_area = (uint64_t)(max_x - min_x) *
                                (uint64_t)(max_y - min_y);
            uint64_t full_area = (uint64_t)width * (uint64_t)height;
            if (box_area * 2ULL < full_area) {
                in_full = false;
                in_x1 = min_x;
                in_y1 = min_y;
                in_x2 = max_x;
                in_y2 = max_y;
            }
        }
    }

    @autoreleasepool {
        uint64_t t0 = vmsvga_metal_now_us();
        void *raw_tex = NULL;
        void *raw_queue = NULL;
        g_vkGetMTLTextureMVK(vk_image, &raw_tex);
        if (raw_tex == NULL) {
            return false;
        }
        id<MTLTexture> src_tex = (__bridge id<MTLTexture>)raw_tex;
        if (src_tex.width < width || src_tex.height < height) {
            return false;
        }
        bool needs_rb_swap = false;
        if (!vmsvga_metal_pixel_format_supported(src_tex.pixelFormat,
                                                 &needs_rb_swap)) {
            return false;
        }
        id<MTLDevice> dev = src_tex.device;
        if (dev == nil || (needs_rb_swap && !vmsvga_metal_ensure_pipelines(dev))) {
            return false;
        }
        if (vk_queue != NULL && g_vkGetMTLCommandQueueMVK != NULL) {
            g_vkGetMTLCommandQueueMVK(vk_queue, &raw_queue);
        }
        id<MTLCommandQueue> queue =
            raw_queue != NULL ? (__bridge id<MTLCommandQueue>)raw_queue : nil;
        if (queue == nil) {
            if (!vmsvga_metal_ensure_pipelines(dev)) {
                return false;
            }
            queue = g_pipes.fallback_queue;
        }
        if (queue == nil) {
            return false;
        }

        pthread_mutex_lock(&g_zc_lock);
        if (!vmsvga_zc_ensure_pool_locked(dev, width, height)) {
            pthread_mutex_unlock(&g_zc_lock);
            return false;
        }

        /* Accumulate this frame's dirty bbox into every ring slot before
         * selecting chosen, so even if a slot waits or this frame is skipped,
         * every slot tracks all regions changed since its own last update. */
        for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
            VMSVGAIoSlot *sl = &g_zc_slots[i];
            if (in_full || needs_rb_swap || !sl->initialized) {
                sl->dirty_full = true;
            } else if (!sl->dirty_full) {
                if (!sl->has_dirty) {
                    sl->dirty_x1 = in_x1;
                    sl->dirty_y1 = in_y1;
                    sl->dirty_x2 = in_x2;
                    sl->dirty_y2 = in_y2;
                    sl->has_dirty = true;
                } else {
                    if (in_x1 < sl->dirty_x1) { sl->dirty_x1 = in_x1; }
                    if (in_y1 < sl->dirty_y1) { sl->dirty_y1 = in_y1; }
                    if (in_x2 > sl->dirty_x2) { sl->dirty_x2 = in_x2; }
                    if (in_y2 > sl->dirty_y2) { sl->dirty_y2 = in_y2; }
                }
            }
        }

        /*
         * Zero-flicker slot selection: NEVER overwrite the currently ready slot,
         * NEVER overwrite an in-flight producer slot, and NEVER overwrite a slot
         * still pinned by a live GPU/CPU reader (reader_refs > 0).
         */
        int chosen_i = -1;
        for (int wait_round = 0; wait_round < 10; wait_round++) {
            for (uint32_t attempt = 0; attempt < VMSVGA_METAL_RING_SLOTS; attempt++) {
                uint32_t cand = (g_zc_next_slot + attempt) % VMSVGA_METAL_RING_SLOTS;
                if ((int)cand != g_zc_ready_slot &&
                    !g_zc_slots[cand].in_flight &&
                    g_zc_slots[cand].reader_refs == 0 &&
                    (wait_round >= 4 ||
                     g_zc_slots[cand].io_surface == NULL ||
                     !IOSurfaceIsInUse(g_zc_slots[cand].io_surface))) {
                    chosen_i = (int)cand;
                    break;
                }
            }
            if (chosen_i >= 0) {
                break;
            }
            id<MTLCommandBuffer> wait_cb = nil;
            for (uint32_t attempt = 0; attempt < VMSVGA_METAL_RING_SLOTS; attempt++) {
                uint32_t cand = (g_zc_next_slot + attempt) % VMSVGA_METAL_RING_SLOTS;
                if ((int)cand != g_zc_ready_slot &&
                    g_zc_slots[cand].reader_refs == 0 &&
                    g_zc_slots[cand].in_flight &&
                    g_zc_slots[cand].pending_cb != nil) {
                    wait_cb = [g_zc_slots[cand].pending_cb retain];
                    break;
                }
            }
            if (wait_cb != nil) {
                pthread_mutex_unlock(&g_zc_lock);
                [wait_cb waitUntilCompleted];
                [wait_cb release];
                pthread_mutex_lock(&g_zc_lock);
                if (!vmsvga_zc_ensure_pool_locked(dev, width, height)) {
                    pthread_mutex_unlock(&g_zc_lock);
                    return false;
                }
                continue;
            }
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 1000000L;
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            pthread_cond_timedwait(&g_zc_cond, &g_zc_lock, &ts);
            if (!vmsvga_zc_ensure_pool_locked(dev, width, height)) {
                pthread_mutex_unlock(&g_zc_lock);
                return false;
            }
        }
        if (chosen_i < 0) {
            /* All non-ready slots remained pinned by active readers for 50ms:
             * keep the intact displayed frame rather than tearing a live slot. */
            pthread_mutex_unlock(&g_zc_lock);
            return true;
        }
        uint32_t chosen = (uint32_t)chosen_i;
        g_zc_next_slot = (chosen + 1u) % VMSVGA_METAL_RING_SLOTS;
        uint64_t gen = g_zc_generation;
        uint64_t my_submit_seq = ++g_zc_submit_seq;
        id<MTLTexture> dst_tex = [g_zc_slots[chosen].mtl_tex retain];

        uint32_t blit_x = 0, blit_y = 0, blit_w = width, blit_h = height;
        bool was_full_blit = true;
        if (!needs_rb_swap &&
            g_zc_slots[chosen].initialized &&
            !g_zc_slots[chosen].dirty_full &&
            g_zc_slots[chosen].has_dirty) {
            uint32_t bx1 = g_zc_slots[chosen].dirty_x1;
            uint32_t by1 = g_zc_slots[chosen].dirty_y1;
            uint32_t bx2 = g_zc_slots[chosen].dirty_x2;
            uint32_t by2 = g_zc_slots[chosen].dirty_y2;
            if (bx1 > width) { bx1 = width; }
            if (by1 > height) { by1 = height; }
            if (bx2 > width) { bx2 = width; }
            if (by2 > height) { by2 = height; }
            if (bx2 > bx1 && by2 > by1) {
                uint32_t bw = bx2 - bx1;
                uint32_t bh = by2 - by1;
                if ((uint64_t)bw * (uint64_t)bh * 2ULL <
                    (uint64_t)width * (uint64_t)height) {
                    blit_x = bx1;
                    blit_y = by1;
                    blit_w = bw;
                    blit_h = bh;
                    was_full_blit = false;
                }
            }
        }
        /* Clear chosen's dirty region synchronously under g_zc_lock so any
         * newer frame submitted while this CB is in flight accumulates into
         * chosen cleanly without being wiped by our completion handler. */
        g_zc_slots[chosen].dirty_full = false;
        g_zc_slots[chosen].has_dirty = false;
        g_zc_slots[chosen].dirty_x1 = 0;
        g_zc_slots[chosen].dirty_y1 = 0;
        g_zc_slots[chosen].dirty_x2 = 0;
        g_zc_slots[chosen].dirty_y2 = 0;
        g_zc_slots[chosen].in_flight = true;
        g_zc_slots[chosen].generation = gen;
        g_zc_slots[chosen].submit_seq = my_submit_seq;
        pthread_mutex_unlock(&g_zc_lock);

        if (lock_queue != NULL) {
            lock_queue(lock_ctx);
        }
        id<MTLCommandBuffer> cb = [queue commandBuffer];
        if (cb == nil) {
            if (unlock_queue != NULL) {
                unlock_queue(lock_ctx);
            }
            [dst_tex release];
            pthread_mutex_lock(&g_zc_lock);
            if (g_zc_slots[chosen].generation == gen &&
                g_zc_slots[chosen].submit_seq == my_submit_seq) {
                g_zc_slots[chosen].dirty_full = true;
                g_zc_slots[chosen].in_flight = false;
                pthread_cond_broadcast(&g_zc_cond);
            }
            pthread_mutex_unlock(&g_zc_lock);
            return false;
        }

        if (!needs_rb_swap) {
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            [blit copyFromTexture:src_tex
                      sourceSlice:0
                      sourceLevel:0
                     sourceOrigin:MTLOriginMake(blit_x, blit_y, 0)
                       sourceSize:MTLSizeMake(blit_w, blit_h, 1)
                        toTexture:dst_tex
                 destinationSlice:0
                 destinationLevel:0
                destinationOrigin:MTLOriginMake(blit_x, blit_y, 0)];
            [blit endEncoding];
        } else {
            id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
            [ce setComputePipelineState:g_pipes.swizzle_pso];
            [ce setTexture:src_tex atIndex:0];
            [ce setTexture:dst_tex atIndex:1];
            MTLSize tg = MTLSizeMake(16, 16, 1);
            MTLSize grid = MTLSizeMake((width + 15u) / 16u,
                                       (height + 15u) / 16u, 1);
            [ce dispatchThreadgroups:grid threadsPerThreadgroup:tg];
            [ce endEncoding];
        }

        [cb retain];
        pthread_mutex_lock(&g_zc_lock);
        if (g_zc_slots[chosen].generation == gen &&
            g_zc_slots[chosen].submit_seq == my_submit_seq) {
            if (g_zc_slots[chosen].pending_cb != nil) {
                [g_zc_slots[chosen].pending_cb release];
            }
            g_zc_slots[chosen].pending_cb = cb;
        } else {
            [cb release];
        }
        pthread_mutex_unlock(&g_zc_lock);

        uint32_t slot_idx = chosen;
        uint64_t my_gen = gen;
        bool completed_full = was_full_blit;
        [cb addCompletedHandler:^(id<MTLCommandBuffer> completed) {
            VMSVGAMetalNotifyFn notify = NULL;
            bool ok_status =
                (completed.status == MTLCommandBufferStatusCompleted);
            pthread_mutex_lock(&g_zc_lock);
            if (g_zc_slots[slot_idx].generation == my_gen &&
                g_zc_slots[slot_idx].submit_seq == my_submit_seq) {
                g_zc_slots[slot_idx].in_flight = false;
                if (ok_status &&
                    my_gen == g_zc_generation &&
                    g_zc_slots[slot_idx].io_surface != NULL) {
                    if (completed_full) {
                        g_zc_slots[slot_idx].initialized = true;
                    }
                    if (my_submit_seq > g_zc_ready_submit_seq) {
                        g_zc_ready_slot = (int)slot_idx;
                        g_zc_ready_submit_seq = my_submit_seq;
                        g_zc_ready_seq++;
                        g_zc_active = true;
                        notify = g_zc_notify_cb;
                    }
                } else if (!ok_status) {
                    g_zc_slots[slot_idx].dirty_full = true;
                }
                pthread_cond_broadcast(&g_zc_cond);
            }
            pthread_mutex_unlock(&g_zc_lock);
            if (notify != NULL) {
                notify();
            }
        }];

        /* Enqueue while queue lock is held to preserve FIFO ordering with MVK,
         * then commit outside lock_queue so MVK/DXVK never stalls on commit. */
        [cb enqueue];
        if (unlock_queue != NULL) {
            unlock_queue(lock_ctx);
        }
        [cb commit];
        [dst_tex release];

        g_stats.zc_submits++;
        g_stats.zc_submit_us += vmsvga_metal_now_us() - t0;
        return true;
    }
}

bool vmsvga_metal_zc_submit_vk_image(uint64_t vk_image, void *vk_queue,
                                     uint32_t width, uint32_t height,
                                     VMSVGAMetalQueueLockFn lock_queue,
                                     VMSVGAMetalQueueLockFn unlock_queue,
                                     void *lock_ctx)
{
    return vmsvga_metal_zc_submit_vk_image_rects(
        vk_image, vk_queue, width, height, NULL, 0u,
        lock_queue, unlock_queue, lock_ctx);
}

void vmsvga_metal_zc_deactivate(void)
{
    VMSVGAMetalNotifyFn notify = NULL;
    pthread_mutex_lock(&g_zc_lock);
    bool was_active = g_zc_active;
    g_zc_generation++;
    g_zc_ready_slot = -1;
    g_zc_ready_submit_seq = 0;
    g_zc_active = false;
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        g_zc_slots[i].initialized = false;
        g_zc_slots[i].dirty_full = true;
        g_zc_slots[i].has_dirty = false;
    }
    pthread_cond_broadcast(&g_zc_cond);
    if (was_active) {
        notify = g_zc_notify_cb;
    }
    pthread_mutex_unlock(&g_zc_lock);
    if (notify != NULL) {
        notify();
    }
}

bool vmsvga_metal_zc_acquire_mtl_texture(int expected_w, int expected_h,
                                         void **out_mtl_tex, uint32_t *out_w,
                                         uint32_t *out_h, uint64_t *out_seq)
{
    if (out_mtl_tex == NULL) {
        return false;
    }
    *out_mtl_tex = NULL;

    bool ok = false;
    pthread_mutex_lock(&g_zc_lock);
    if (g_zc_active && g_zc_ready_slot >= 0) {
        VMSVGAIoSlot *slot = &g_zc_slots[g_zc_ready_slot];
        if (slot->mtl_tex != nil &&
            (expected_w <= 0 || (int)slot->width == expected_w) &&
            (expected_h <= 0 || (int)slot->height == expected_h)) {
            slot->reader_refs++;
            *out_mtl_tex = (__bridge void *)[slot->mtl_tex retain];
            if (out_w != NULL) {
                *out_w = slot->width;
            }
            if (out_h != NULL) {
                *out_h = slot->height;
            }
            if (out_seq != NULL) {
                *out_seq = g_zc_ready_seq;
            }
            ok = true;
        }
    }
    pthread_mutex_unlock(&g_zc_lock);
    return ok;
}

void vmsvga_metal_zc_release_mtl_texture(void *raw_tex)
{
    if (raw_tex == NULL) {
        return;
    }
    id<MTLTexture> tex = (__bridge id<MTLTexture>)raw_tex;
    pthread_mutex_lock(&g_zc_lock);
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        if (g_zc_slots[i].mtl_tex == tex) {
            if (g_zc_slots[i].reader_refs > 0) {
                g_zc_slots[i].reader_refs--;
                pthread_cond_broadcast(&g_zc_cond);
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_zc_lock);
    [tex release];
}

void vmsvga_metal_zc_record_present(uint64_t elapsed_us)
{
    g_stats.zc_presents++;
    g_stats.zc_present_us += elapsed_us;
}

void vmsvga_metal_zc_set_notify_cb(VMSVGAMetalNotifyFn cb)
{
    pthread_mutex_lock(&g_zc_lock);
    g_zc_notify_cb = cb;
    pthread_mutex_unlock(&g_zc_lock);
}

bool vmsvga_metal_zc_is_active(void)
{
    bool active;
    pthread_mutex_lock(&g_zc_lock);
    active = g_zc_active;
    pthread_mutex_unlock(&g_zc_lock);
    return active;
}

bool vmsvga_metal_zc_has_new_frame(uint64_t last_presented_seq)
{
    bool has_new;
    pthread_mutex_lock(&g_zc_lock);
    has_new = g_zc_active && g_zc_ready_slot >= 0 &&
              g_zc_ready_seq != last_presented_seq;
    pthread_mutex_unlock(&g_zc_lock);
    return has_new;
}

static bool vmsvga_metal_zc_want_nearest(SDL_Renderer *ren, int sw, int sh,
                                         int force_filter)
{
    int ow = 0, oh = 0;
    if (force_filter == 1) {
        return true;
    }
    if (force_filter == 2) {
        return false;
    }
    if (sw > 0 && sh > 0 && SDL_GetRendererOutputSize(ren, &ow, &oh) == 0) {
        double kx = (double)ow / (double)sw;
        double ky = (double)oh / (double)sh;
        double k = kx < ky ? kx : ky;
        double r = k >= 1.0 ? k - (double)(int)(k + 0.5) : 1.0;
        if (r > -0.01 && r < 0.01) {
            return true;
        }
    }
    return false;
}

static bool vmsvga_metal_zc_present_opengl(SDL_Renderer *ren,
                                           IOSurfaceRef surf,
                                           IOSurfaceID surf_id,
                                           uint32_t w, uint32_t h,
                                           bool nearest)
{
    SDL_RenderClear(ren);
    SDL_RenderFlush(ren);

    CGLContextObj cgl = CGLGetCurrentContext();
    if (cgl == NULL) {
        return false;
    }

    VMSVGASdlIoCacheEntry *entry = NULL;
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        if (g_sdl_io_cache[i].surface_id == surf_id &&
            g_sdl_io_cache[i].width == w &&
            g_sdl_io_cache[i].height == h &&
            g_sdl_io_cache[i].cgl_ctx == cgl &&
            g_sdl_io_cache[i].gl_tex != 0) {
            entry = &g_sdl_io_cache[i];
            break;
        }
    }
    if (entry == NULL) {
        entry = &g_sdl_io_cache[g_sdl_io_cache_cursor % VMSVGA_METAL_RING_SLOTS];
        g_sdl_io_cache_cursor++;
        if (entry->gl_tex != 0 && entry->cgl_ctx == cgl) {
            glDeleteTextures(1, &entry->gl_tex);
        }
        entry->gl_tex = 0;
        if (entry->metal_sdl_tex != NULL) {
            SDL_DestroyTexture(entry->metal_sdl_tex);
            entry->metal_sdl_tex = NULL;
            entry->metal_sdl_ren = NULL;
        }
        glGenTextures(1, &entry->gl_tex);
        glBindTexture(GL_TEXTURE_RECTANGLE_ARB, entry->gl_tex);
        glTexParameteri(GL_TEXTURE_RECTANGLE_ARB, GL_TEXTURE_WRAP_S,
                        GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_RECTANGLE_ARB, GL_TEXTURE_WRAP_T,
                        GL_CLAMP_TO_EDGE);
        CGLError err = CGLTexImageIOSurface2D(
            cgl, GL_TEXTURE_RECTANGLE_ARB, GL_RGBA, (GLsizei)w, (GLsizei)h,
            GL_BGRA, GL_UNSIGNED_INT_8_8_8_8_REV, surf, 0);
        if (err != kCGLNoError) {
            glDeleteTextures(1, &entry->gl_tex);
            entry->gl_tex = 0;
            entry->surface_id = 0;
            return false;
        }
        entry->surface_id = surf_id;
        entry->width = w;
        entry->height = h;
        entry->cgl_ctx = cgl;
    }

    int out_w = 0, out_h = 0;
    SDL_Rect vp = { 0, 0, 0, 0 };
    float sx = 1.0f, sy = 1.0f;
    if (SDL_GetRendererOutputSize(ren, &out_w, &out_h) != 0 ||
        out_w <= 0 || out_h <= 0) {
        return false;
    }
    SDL_RenderGetViewport(ren, &vp);
    SDL_RenderGetScale(ren, &sx, &sy);
    int vx = (int)(vp.x * sx + 0.5f);
    int vy = (int)(vp.y * sy + 0.5f);
    int vw = (int)(vp.w * sx + 0.5f);
    int vh = (int)(vp.h * sy + 0.5f);
    if (vw <= 0 || vh <= 0) {
        vx = 0;
        vy = 0;
        vw = out_w;
        vh = out_h;
    }

    GLint filt = nearest ? GL_NEAREST : GL_LINEAR;

    glPushAttrib(GL_ENABLE_BIT | GL_TEXTURE_BIT | GL_VIEWPORT_BIT |
                 GL_COLOR_BUFFER_BIT | GL_TRANSFORM_BIT);
    glMatrixMode(GL_PROJECTION);
    glPushMatrix();
    glLoadIdentity();
    glOrtho(0.0, 1.0, 1.0, 0.0, -1.0, 1.0);
    glMatrixMode(GL_MODELVIEW);
    glPushMatrix();
    glLoadIdentity();
    glViewport(vx, out_h - (vy + vh), vw, vh);
    glDisable(GL_BLEND);
    glDisable(GL_SCISSOR_TEST);
    glDisable(GL_TEXTURE_2D);
    glEnable(GL_TEXTURE_RECTANGLE_ARB);
    glBindTexture(GL_TEXTURE_RECTANGLE_ARB, entry->gl_tex);
    glTexParameteri(GL_TEXTURE_RECTANGLE_ARB, GL_TEXTURE_MIN_FILTER, filt);
    glTexParameteri(GL_TEXTURE_RECTANGLE_ARB, GL_TEXTURE_MAG_FILTER, filt);
    glColor4f(1.0f, 1.0f, 1.0f, 1.0f);
    glBegin(GL_QUADS);
    glTexCoord2f(0.0f, 0.0f);         glVertex2f(0.0f, 0.0f);
    glTexCoord2f((float)w, 0.0f);     glVertex2f(1.0f, 0.0f);
    glTexCoord2f((float)w, (float)h); glVertex2f(1.0f, 1.0f);
    glTexCoord2f(0.0f, (float)h);     glVertex2f(0.0f, 1.0f);
    glEnd();
    glBindTexture(GL_TEXTURE_RECTANGLE_ARB, 0);
    glPopMatrix();
    glMatrixMode(GL_PROJECTION);
    glPopMatrix();
    glMatrixMode(GL_MODELVIEW);
    glPopAttrib();

    SDL_RenderPresent(ren);
    return true;
}

static bool vmsvga_metal_zc_present_metal_sdl(SDL_Renderer *ren,
                                              IOSurfaceRef surf,
                                              IOSurfaceID surf_id,
                                              uint32_t w, uint32_t h,
                                              bool nearest)
{
    typedef uint32_t SDL3PropsID;
    static void *sdl3;
    static SDL3PropsID (*pCreateProps)(void);
    static void (*pDestroyProps)(SDL3PropsID);
    static bool (*pSetPtr)(SDL3PropsID, const char *, void *);
    static bool (*pSetNum)(SDL3PropsID, const char *, int64_t);
    static SDL_Texture *(*pCreateTexProps)(SDL_Renderer *, SDL3PropsID);
    static SDL3PropsID (*pGetRenProps)(SDL_Renderer *);
    static bool probed;

    if (!probed) {
        probed = true;
        sdl3 = dlopen("/opt/homebrew/opt/sdl3/lib/libSDL3.dylib",
                      RTLD_NOW | RTLD_NOLOAD);
        if (!sdl3) {
            sdl3 = dlopen("/opt/homebrew/lib/libSDL3.0.dylib",
                          RTLD_NOW | RTLD_NOLOAD);
        }
        if (!sdl3) {
            sdl3 = dlopen("libSDL3.0.dylib", RTLD_NOW | RTLD_NOLOAD);
        }
        if (sdl3) {
            pCreateProps =
                (SDL3PropsID (*)(void))dlsym(sdl3, "SDL_CreateProperties");
            pDestroyProps = (void (*)(SDL3PropsID))dlsym(
                sdl3, "SDL_DestroyProperties");
            pSetPtr = (bool (*)(SDL3PropsID, const char *, void *))dlsym(
                sdl3, "SDL_SetPointerProperty");
            pSetNum = (bool (*)(SDL3PropsID, const char *, int64_t))dlsym(
                sdl3, "SDL_SetNumberProperty");
            pCreateTexProps = (SDL_Texture *(*)(SDL_Renderer *, SDL3PropsID))
                dlsym(sdl3, "SDL_CreateTextureWithProperties");
            pGetRenProps = (SDL3PropsID (*)(SDL_Renderer *))dlsym(
                sdl3, "SDL_GetRendererProperties");
        }
    }

    if (!pCreateProps || !pDestroyProps || !pSetPtr || !pSetNum ||
        !pCreateTexProps || !pGetRenProps || pGetRenProps(ren) == 0) {
        return false;
    }

    VMSVGASdlIoCacheEntry *entry = NULL;
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        if (g_sdl_io_cache[i].surface_id == surf_id &&
            g_sdl_io_cache[i].width == w &&
            g_sdl_io_cache[i].height == h &&
            g_sdl_io_cache[i].metal_sdl_ren == ren &&
            g_sdl_io_cache[i].metal_sdl_tex != NULL) {
            entry = &g_sdl_io_cache[i];
            break;
        }
    }
    if (entry == NULL) {
        CVPixelBufferRef pb = NULL;
        if (CVPixelBufferCreateWithIOSurface(kCFAllocatorDefault, surf, NULL,
                                             &pb) != kCVReturnSuccess ||
            pb == NULL) {
            return false;
        }
        SDL3PropsID props = pCreateProps();
        pSetNum(props, "SDL.texture.create.width", (int64_t)w);
        pSetNum(props, "SDL.texture.create.height", (int64_t)h);
        pSetNum(props, "SDL.texture.create.format", SDL_PIXELFORMAT_ARGB8888);
        pSetPtr(props, "SDL.texture.create.metal.pixelbuffer", pb);
        SDL_Texture *tex = pCreateTexProps(ren, props);
        pDestroyProps(props);
        CVPixelBufferRelease(pb);
        if (tex == NULL) {
            return false;
        }
        entry = &g_sdl_io_cache[g_sdl_io_cache_cursor % VMSVGA_METAL_RING_SLOTS];
        g_sdl_io_cache_cursor++;
        if (entry->metal_sdl_tex != NULL) {
            SDL_DestroyTexture(entry->metal_sdl_tex);
        }
        entry->metal_sdl_tex = tex;
        entry->metal_sdl_ren = ren;
        entry->surface_id = surf_id;
        entry->width = w;
        entry->height = h;
        entry->gl_tex = 0;
        entry->cgl_ctx = NULL;
    }

    SDL_SetTextureScaleMode(entry->metal_sdl_tex,
                            nearest ? SDL_ScaleModeNearest
                                    : SDL_ScaleModeLinear);
    SDL_RenderClear(ren);
    if (SDL_RenderCopy(ren, entry->metal_sdl_tex, NULL, NULL) != 0) {
        return false;
    }
    SDL_RenderPresent(ren);
    return true;
}

bool vmsvga_metal_zc_present_sdl(void *sdl_renderer, int surf_w, int surf_h,
                                 int force_filter, uint64_t *presented_seq)
{
    SDL_Renderer *ren = (SDL_Renderer *)sdl_renderer;
    if (ren == NULL || surf_w <= 0 || surf_h <= 0) {
        return false;
    }

    IOSurfaceRef surf = NULL;
    IOSurfaceID surf_id = 0;
    uint32_t w = 0, h = 0;
    uint64_t seq = 0;

    pthread_mutex_lock(&g_zc_lock);
    if (g_zc_active && g_zc_ready_slot >= 0) {
        VMSVGAIoSlot *slot = &g_zc_slots[g_zc_ready_slot];
        if (slot->io_surface != NULL &&
            (int)slot->width == surf_w && (int)slot->height == surf_h) {
            slot->reader_refs++;
            surf = (IOSurfaceRef)CFRetain(slot->io_surface);
            surf_id = slot->surface_id;
            w = slot->width;
            h = slot->height;
            seq = g_zc_ready_seq;
        }
    }
    pthread_mutex_unlock(&g_zc_lock);

    if (surf == NULL) {
        return false;
    }

    uint64_t t0 = vmsvga_metal_now_us();
    SDL_RendererInfo info;
    memset(&info, 0, sizeof(info));
    bool ok = false;
    if (SDL_GetRendererInfo(ren, &info) == 0 && info.name != NULL) {
        bool nearest =
            vmsvga_metal_zc_want_nearest(ren, surf_w, surf_h, force_filter);
        if (strcmp(info.name, "opengl") == 0) {
            ok = vmsvga_metal_zc_present_opengl(ren, surf, surf_id, w, h,
                                                nearest);
        } else if (strcmp(info.name, "metal") == 0) {
            ok = vmsvga_metal_zc_present_metal_sdl(ren, surf, surf_id, w, h,
                                                   nearest);
        }
    }
    CFRelease(surf);
    pthread_mutex_lock(&g_zc_lock);
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        if (g_zc_slots[i].surface_id == surf_id &&
            g_zc_slots[i].reader_refs > 0) {
            g_zc_slots[i].reader_refs--;
            pthread_cond_broadcast(&g_zc_cond);
            break;
        }
    }
    pthread_mutex_unlock(&g_zc_lock);

    if (ok) {
        if (presented_seq != NULL) {
            *presented_seq = seq;
        }
        g_stats.zc_presents++;
        g_stats.zc_present_us += vmsvga_metal_now_us() - t0;
    }
    return ok;
}

bool vmsvga_metal_zc_copy_to_cpu(void *dst_data, uint32_t dst_w,
                                 uint32_t dst_h, uint32_t dst_stride)
{
    if (dst_data == NULL || dst_w == 0 || dst_h == 0 || dst_stride < dst_w * 4u) {
        return false;
    }

    IOSurfaceRef surf = NULL;
    IOSurfaceID surf_id = 0;
    id<MTLCommandBuffer> wait_cb = nil;
    uint32_t w = 0, h = 0;

    pthread_mutex_lock(&g_zc_lock);
    if (g_zc_width == dst_w && g_zc_height == dst_h &&
        g_zc_submit_seq > g_zc_ready_submit_seq) {
        /* If a newer blit is in flight right as screendump runs (e.g. an
         * occluded reveal flush), wait for it so the dump has the freshest
         * frame. */
        uint64_t best_seq = 0;
        for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
            if (g_zc_slots[i].in_flight && g_zc_slots[i].pending_cb != nil &&
                g_zc_slots[i].generation == g_zc_generation &&
                g_zc_slots[i].submit_seq > best_seq) {
                best_seq = g_zc_slots[i].submit_seq;
                if (wait_cb != nil) {
                    [wait_cb release];
                }
                wait_cb = [g_zc_slots[i].pending_cb retain];
            }
        }
    }
    if (wait_cb == nil && g_zc_active && g_zc_ready_slot >= 0) {
        VMSVGAIoSlot *slot = &g_zc_slots[g_zc_ready_slot];
        if (slot->io_surface != NULL && slot->width == dst_w &&
            slot->height == dst_h) {
            slot->reader_refs++;
            surf = (IOSurfaceRef)CFRetain(slot->io_surface);
            surf_id = slot->surface_id;
            w = slot->width;
            h = slot->height;
        }
    }
    pthread_mutex_unlock(&g_zc_lock);

    if (wait_cb != nil) {
        [wait_cb waitUntilCompleted];
        [wait_cb release];
        pthread_mutex_lock(&g_zc_lock);
        if (g_zc_active && g_zc_ready_slot >= 0) {
            VMSVGAIoSlot *slot = &g_zc_slots[g_zc_ready_slot];
            if (slot->io_surface != NULL && slot->width == dst_w &&
                slot->height == dst_h) {
                slot->reader_refs++;
                surf = (IOSurfaceRef)CFRetain(slot->io_surface);
                surf_id = slot->surface_id;
                w = slot->width;
                h = slot->height;
            }
        }
        pthread_mutex_unlock(&g_zc_lock);
    }

    if (surf == NULL) {
        return false;
    }

    bool ok = false;
    if (IOSurfaceLock(surf, kIOSurfaceLockReadOnly, NULL) == kIOReturnSuccess) {
        const uint8_t *src = (const uint8_t *)IOSurfaceGetBaseAddress(surf);
        size_t src_bpr = IOSurfaceGetBytesPerRow(surf);
        uint8_t *dst = (uint8_t *)dst_data;
        size_t row_bytes = (size_t)w * 4u;
        if (src != NULL) {
            if (src_bpr == dst_stride && dst_stride == row_bytes) {
                memcpy(dst, src, row_bytes * (size_t)h);
            } else {
                for (uint32_t y = 0; y < h; y++) {
                    memcpy(dst + (size_t)y * dst_stride,
                           src + (size_t)y * src_bpr, row_bytes);
                }
            }
            ok = true;
        }
        IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, NULL);
    }
    CFRelease(surf);
    pthread_mutex_lock(&g_zc_lock);
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        if (g_zc_slots[i].surface_id == surf_id &&
            g_zc_slots[i].reader_refs > 0) {
            g_zc_slots[i].reader_refs--;
            pthread_cond_broadcast(&g_zc_cond);
            break;
        }
    }
    pthread_mutex_unlock(&g_zc_lock);
    return ok;
}

/* =========================================================================
 * Part 2: Metal 32x16 Tile-Diff Async Readback (Fallback / Headless / VNC)
 * ========================================================================= */

typedef struct {
    id<MTLBuffer> count_buf;
    id<MTLBuffer> idx_buf;
    id<MTLBuffer> px_buf;
    id<MTLCommandBuffer> cb;
    uint64_t generation;
    uint64_t sequence;
    bool in_flight;
    bool ready;
} VMSVGATileSlot;

static pthread_mutex_t g_td_lock = PTHREAD_MUTEX_INITIALIZER;
static id<MTLDevice> g_td_device;
static id<MTLBuffer> g_td_cur_buf;
static id<MTLBuffer> g_td_prev_buf;
static VMSVGATileSlot g_td_slots[VMSVGA_METAL_RING_SLOTS];
static uint32_t g_td_width;
static uint32_t g_td_height;
static uint32_t g_td_cols;
static uint32_t g_td_rows;
static uint32_t g_td_max_tiles;
static uint64_t g_td_generation = 1;
static uint64_t g_td_next_seq = 1;
static bool g_td_need_rebase = true;

static void vmsvga_td_release_all_locked(void)
{
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        [g_td_slots[i].cb release];
        [g_td_slots[i].count_buf release];
        [g_td_slots[i].idx_buf release];
        [g_td_slots[i].px_buf release];
        memset(&g_td_slots[i], 0, sizeof(g_td_slots[i]));
    }
    [g_td_cur_buf release];
    g_td_cur_buf = nil;
    [g_td_prev_buf release];
    g_td_prev_buf = nil;
    [g_td_device release];
    g_td_device = nil;
    g_td_width = 0;
    g_td_height = 0;
    g_td_cols = 0;
    g_td_rows = 0;
    g_td_max_tiles = 0;
}

static bool vmsvga_td_ensure_locked(id<MTLDevice> dev, uint32_t width,
                                    uint32_t height)
{
    if (g_td_device == dev && g_td_width == width && g_td_height == height &&
        g_td_cur_buf != nil && g_td_prev_buf != nil) {
        return true;
    }

    g_td_generation++;
    g_td_need_rebase = true;
    vmsvga_td_release_all_locked();

    uint32_t cols = (width + VMSVGA_METAL_TILE_W - 1u) / VMSVGA_METAL_TILE_W;
    uint32_t rows = (height + VMSVGA_METAL_TILE_H - 1u) / VMSVGA_METAL_TILE_H;
    uint32_t max_tiles = cols * rows;
    size_t frame_bytes = (size_t)width * (size_t)height * 4u;
    size_t px_bytes = (size_t)max_tiles * VMSVGA_METAL_TILE_PIXELS * 4u;

    g_td_cur_buf = [dev newBufferWithLength:frame_bytes
                                    options:MTLResourceStorageModePrivate];
    g_td_prev_buf = [dev newBufferWithLength:frame_bytes
                                     options:MTLResourceStorageModePrivate];
    if (g_td_cur_buf == nil || g_td_prev_buf == nil) {
        vmsvga_td_release_all_locked();
        return false;
    }

    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        g_td_slots[i].count_buf =
            [dev newBufferWithLength:sizeof(uint32_t)
                             options:MTLResourceStorageModeShared];
        g_td_slots[i].idx_buf =
            [dev newBufferWithLength:(size_t)max_tiles * sizeof(uint32_t)
                             options:MTLResourceStorageModeShared];
        g_td_slots[i].px_buf =
            [dev newBufferWithLength:px_bytes
                             options:MTLResourceStorageModeShared];
        if (g_td_slots[i].count_buf == nil || g_td_slots[i].idx_buf == nil ||
            g_td_slots[i].px_buf == nil) {
            vmsvga_td_release_all_locked();
            return false;
        }
    }

    g_td_device = [dev retain];
    g_td_width = width;
    g_td_height = height;
    g_td_cols = cols;
    g_td_rows = rows;
    g_td_max_tiles = max_tiles;
    return true;
}

int vmsvga_metal_tilediff_submit_vk_image(uint64_t vk_image, void *vk_queue,
                                          uint32_t width, uint32_t height,
                                          bool force_full,
                                          VMSVGAMetalQueueLockFn lock_queue,
                                          VMSVGAMetalQueueLockFn unlock_queue,
                                          void *lock_ctx)
{
    if (!vmsvga_metal_tilediff_enabled() || vk_image == 0 || width == 0 ||
        height == 0 || !vmsvga_metal_resolve_mvk()) {
        return -1;
    }

    @autoreleasepool {
        uint64_t t0 = vmsvga_metal_now_us();
        void *raw_tex = NULL;
        void *raw_queue = NULL;
        g_vkGetMTLTextureMVK(vk_image, &raw_tex);
        if (raw_tex == NULL) {
            return -1;
        }
        id<MTLTexture> src_tex = (__bridge id<MTLTexture>)raw_tex;
        if (src_tex.width < width || src_tex.height < height) {
            return -1;
        }
        bool needs_rb_swap = false;
        if (!vmsvga_metal_pixel_format_supported(src_tex.pixelFormat,
                                                 &needs_rb_swap)) {
            return -1;
        }
        id<MTLDevice> dev = src_tex.device;
        if (dev == nil || !vmsvga_metal_ensure_pipelines(dev)) {
            return -1;
        }
        if (vk_queue != NULL && g_vkGetMTLCommandQueueMVK != NULL) {
            g_vkGetMTLCommandQueueMVK(vk_queue, &raw_queue);
        }
        id<MTLCommandQueue> queue =
            raw_queue != NULL ? (__bridge id<MTLCommandQueue>)raw_queue
                              : g_pipes.fallback_queue;
        if (queue == nil) {
            return -1;
        }

        pthread_mutex_lock(&g_td_lock);
        if (!vmsvga_td_ensure_locked(dev, width, height)) {
            pthread_mutex_unlock(&g_td_lock);
            return -1;
        }

        int free_idx = -1;
        for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
            if (!g_td_slots[i].in_flight && !g_td_slots[i].ready) {
                free_idx = (int)i;
                break;
            }
        }
        if (free_idx < 0) {
            pthread_mutex_unlock(&g_td_lock);
            return 0; /* BUSY */
        }

        bool do_full = force_full || g_td_need_rebase;
        g_td_need_rebase = false;
        uint64_t gen = g_td_generation;
        uint64_t seq = g_td_next_seq++;
        uint32_t cols = g_td_cols;
        uint32_t max_tiles = g_td_max_tiles;

        VMSVGATileSlot *slot = &g_td_slots[free_idx];
        slot->in_flight = true;
        slot->ready = false;
        slot->generation = gen;
        slot->sequence = seq;
        *(uint32_t *)slot->count_buf.contents = 0u;

        id<MTLBuffer> cur_buf = [g_td_cur_buf retain];
        id<MTLBuffer> prev_buf = [g_td_prev_buf retain];
        id<MTLBuffer> count_buf = [slot->count_buf retain];
        id<MTLBuffer> idx_buf = [slot->idx_buf retain];
        id<MTLBuffer> px_buf = [slot->px_buf retain];
        pthread_mutex_unlock(&g_td_lock);

        if (lock_queue != NULL) {
            lock_queue(lock_ctx);
        }
        id<MTLCommandBuffer> cb = [queue commandBuffer];
        if (cb == nil) {
            if (unlock_queue != NULL) {
                unlock_queue(lock_ctx);
            }
            [cur_buf release];
            [prev_buf release];
            [count_buf release];
            [idx_buf release];
            [px_buf release];
            pthread_mutex_lock(&g_td_lock);
            slot->in_flight = false;
            pthread_mutex_unlock(&g_td_lock);
            return -1;
        }

        id<MTLBlitCommandEncoder> bl = [cb blitCommandEncoder];
        [bl copyFromTexture:src_tex
                sourceSlice:0
                sourceLevel:0
               sourceOrigin:MTLOriginMake(0, 0, 0)
                 sourceSize:MTLSizeMake(width, height, 1)
                   toBuffer:cur_buf
          destinationOffset:0
       destinationBytesPerRow:width * 4u
     destinationBytesPerImage:(size_t)width * (size_t)height * 4u];
        [bl endEncoding];

        struct {
            uint32_t width;
            uint32_t height;
            uint32_t cols;
            uint32_t flags;
        } params = {
            .width = width,
            .height = height,
            .cols = cols,
            .flags = (do_full ? 1u : 0u) | (needs_rb_swap ? 2u : 0u),
        };
        id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
        [ce setComputePipelineState:g_pipes.tilediff_pso];
        [ce setBuffer:cur_buf offset:0 atIndex:0];
        [ce setBuffer:prev_buf offset:0 atIndex:1];
        [ce setBytes:&params length:sizeof(params) atIndex:2];
        [ce setBuffer:count_buf offset:0 atIndex:3];
        [ce setBuffer:idx_buf offset:0 atIndex:4];
        [ce setBuffer:px_buf offset:0 atIndex:5];
        [ce dispatchThreadgroups:MTLSizeMake(max_tiles, 1, 1)
           threadsPerThreadgroup:MTLSizeMake(
               g_pipes.tilediff_pso.threadExecutionWidth, 1, 1)];
        [ce endEncoding];

        [cb retain];
        pthread_mutex_lock(&g_td_lock);
        if (slot->cb != nil) {
            [slot->cb release];
        }
        slot->cb = cb;
        pthread_mutex_unlock(&g_td_lock);

        int sidx = free_idx;
        [cb addCompletedHandler:^(id<MTLCommandBuffer> completed) {
            (void)completed;
            pthread_mutex_lock(&g_td_lock);
            g_td_slots[sidx].in_flight = false;
            if (g_td_slots[sidx].generation == g_td_generation) {
                g_td_slots[sidx].ready = true;
            }
            pthread_mutex_unlock(&g_td_lock);
        }];

        [cb commit];
        if (unlock_queue != NULL) {
            unlock_queue(lock_ctx);
        }

        [cur_buf release];
        [prev_buf release];
        [count_buf release];
        [idx_buf release];
        [px_buf release];

        g_stats.td_submits++;
        g_stats.td_submit_us += vmsvga_metal_now_us() - t0;
        return 1;
    }
}

int vmsvga_metal_tilediff_poll(bool wait, uint8_t *dst_base,
                               uint32_t dst_stride, uint32_t dst_size,
                               uint32_t dst_w, uint32_t dst_h,
                               VMSVGAMetalRect *out_rects, uint32_t max_rects,
                               uint32_t *out_rect_count)
{
    if (out_rect_count != NULL) {
        *out_rect_count = 0;
    }
    if (dst_base == NULL || out_rects == NULL || out_rect_count == NULL ||
        max_rects == 0) {
        return -1;
    }

    uint32_t emitted = 0;
    bool applied_any = false;
    bool any_pending = false;
    uint32_t bbox_x0 = UINT32_MAX, bbox_y0 = UINT32_MAX;
    uint32_t bbox_x1 = 0, bbox_y1 = 0;
    bool overflowed = false;

    for (;;) {
        int oldest_ready = -1;
        uint64_t oldest_ready_seq = UINT64_MAX;
        int oldest_inflight = -1;
        uint64_t oldest_inflight_seq = UINT64_MAX;
        id<MTLCommandBuffer> wait_cb = nil;

        pthread_mutex_lock(&g_td_lock);
        for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
            VMSVGATileSlot *s = &g_td_slots[i];
            if (s->generation != g_td_generation) {
                s->ready = false;
                continue;
            }
            if (s->ready && s->sequence < oldest_ready_seq) {
                oldest_ready_seq = s->sequence;
                oldest_ready = (int)i;
            } else if (s->in_flight && s->sequence < oldest_inflight_seq) {
                oldest_inflight_seq = s->sequence;
                oldest_inflight = (int)i;
            }
        }

        /* Must apply in strict FIFO sequence order so CPU shadow stays
         * bit-exact with GPU prevBuf! */
        if (oldest_ready >= 0 &&
            (oldest_inflight < 0 || oldest_ready_seq < oldest_inflight_seq)) {
            if (g_td_width != dst_w || g_td_height != dst_h) {
                /* Stale resolution frame: discard. */
                g_td_slots[oldest_ready].ready = false;
                pthread_mutex_unlock(&g_td_lock);
                continue;
            }
            uint64_t t0 = vmsvga_metal_now_us();
            VMSVGATileSlot *slot = &g_td_slots[oldest_ready];
            uint32_t dirty_count = *(const uint32_t *)slot->count_buf.contents;
            if (dirty_count > g_td_max_tiles) {
                dirty_count = g_td_max_tiles;
            }
            const uint32_t *indices = (const uint32_t *)slot->idx_buf.contents;
            const uint32_t *pixels = (const uint32_t *)slot->px_buf.contents;
            uint32_t cols = g_td_cols;
            uint32_t w = g_td_width;
            uint32_t h = g_td_height;

            for (uint32_t d = 0; d < dirty_count; d++) {
                uint32_t tile = indices[d];
                uint32_t tx = (tile % cols) * VMSVGA_METAL_TILE_W;
                uint32_t ty = (tile / cols) * VMSVGA_METAL_TILE_H;
                uint32_t tw = (tx + VMSVGA_METAL_TILE_W <= w)
                                  ? VMSVGA_METAL_TILE_W
                                  : (w - tx);
                uint32_t th = (ty + VMSVGA_METAL_TILE_H <= h)
                                  ? VMSVGA_METAL_TILE_H
                                  : (h - ty);
                const uint32_t *tile_src =
                    pixels + (size_t)d * VMSVGA_METAL_TILE_PIXELS;

                for (uint32_t row = 0; row < th; row++) {
                    size_t dst_off = (size_t)(ty + row) * dst_stride +
                                     (size_t)tx * 4u;
                    size_t row_bytes = (size_t)tw * 4u;
                    if (dst_off + row_bytes <= dst_size) {
                        memcpy(dst_base + dst_off,
                               tile_src + (size_t)row * VMSVGA_METAL_TILE_W,
                               row_bytes);
                    }
                }

                if (tx < bbox_x0) bbox_x0 = tx;
                if (ty < bbox_y0) bbox_y0 = ty;
                if (tx + tw > bbox_x1) bbox_x1 = tx + tw;
                if (ty + th > bbox_y1) bbox_y1 = ty + th;

                if (!overflowed) {
                    /* Coalesce horizontally adjacent tiles on the same row. */
                    if (emitted > 0 &&
                        out_rects[emitted - 1].y == ty &&
                        out_rects[emitted - 1].h == th &&
                        out_rects[emitted - 1].x + out_rects[emitted - 1].w == tx) {
                        out_rects[emitted - 1].w += tw;
                    } else if (emitted < max_rects) {
                        out_rects[emitted].x = tx;
                        out_rects[emitted].y = ty;
                        out_rects[emitted].w = tw;
                        out_rects[emitted].h = th;
                        emitted++;
                    } else {
                        overflowed = true;
                    }
                }
            }

            g_stats.td_polls_ready++;
            g_stats.td_tiles_total += g_td_max_tiles;
            g_stats.td_tiles_dirty += dirty_count;
            g_stats.td_unpack_us += vmsvga_metal_now_us() - t0;
            slot->ready = false;
            applied_any = true;
            pthread_mutex_unlock(&g_td_lock);
            continue;
        }

        if (oldest_inflight >= 0) {
            any_pending = true;
            if (wait && !applied_any && g_td_slots[oldest_inflight].cb != nil) {
                wait_cb = [g_td_slots[oldest_inflight].cb retain];
            }
        }
        pthread_mutex_unlock(&g_td_lock);

        if (wait_cb != nil) {
            [wait_cb waitUntilCompleted];
            [wait_cb release];
            continue;
        }
        break;
    }

    if (overflowed && bbox_x1 > bbox_x0 && bbox_y1 > bbox_y0) {
        out_rects[0].x = bbox_x0;
        out_rects[0].y = bbox_y0;
        out_rects[0].w = bbox_x1 - bbox_x0;
        out_rects[0].h = bbox_y1 - bbox_y0;
        emitted = 1;
    }

    if (applied_any) {
        *out_rect_count = emitted;
        return 1; /* READY */
    }
    return any_pending ? 0 : 2; /* PENDING or IDLE */
}

void vmsvga_metal_tilediff_reset(void)
{
    pthread_mutex_lock(&g_td_lock);
    g_td_generation++;
    g_td_need_rebase = true;
    for (uint32_t i = 0; i < VMSVGA_METAL_RING_SLOTS; i++) {
        g_td_slots[i].ready = false;
    }
    pthread_mutex_unlock(&g_td_lock);
}

/* =========================================================================
 * Part 3: Same-MTLDevice Cross-API GPU-to-GPU Texture Sync (D3D11 <-> D3D9)
 * ========================================================================= */

static pthread_mutex_t g_cross_api_lock = PTHREAD_MUTEX_INITIALIZER;
static id<MTLDevice> g_cross_api_dev = nil;
static id<MTLEvent> g_cross_api_event = nil;
static uint64_t g_cross_api_event_val = 0;

static void vmsvga_metal_encode_texture_copies(id<MTLCommandBuffer> cb,
                                               id<MTLTexture> src_tex,
                                               id<MTLTexture> dst_tex,
                                               uint32_t mip_levels,
                                               uint32_t array_layers)
{
    id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
    uint32_t base_w = (uint32_t)src_tex.width;
    uint32_t base_h = (uint32_t)src_tex.height;

    for (uint32_t slice = 0; slice < array_layers; slice++) {
        for (uint32_t mip = 0; mip < mip_levels; mip++) {
            uint32_t mw = base_w >> mip;
            uint32_t mh = base_h >> mip;
            if (mw == 0) {
                mw = 1;
            }
            if (mh == 0) {
                mh = 1;
            }
            [blit copyFromTexture:src_tex
                      sourceSlice:slice
                      sourceLevel:mip
                     sourceOrigin:MTLOriginMake(0, 0, 0)
                       sourceSize:MTLSizeMake(mw, mh, 1)
                        toTexture:dst_tex
                 destinationSlice:slice
                 destinationLevel:mip
                destinationOrigin:MTLOriginMake(0, 0, 0)];
        }
    }
    [blit endEncoding];
}

bool vmsvga_metal_gpu_copy_vk_images(uint64_t src_vk_image, void *src_vk_queue,
                                     VMSVGAMetalQueueLockFn src_lock_queue,
                                     VMSVGAMetalQueueLockFn src_unlock_queue,
                                     void *src_lock_ctx,
                                     uint64_t dst_vk_image, void *dst_vk_queue,
                                     VMSVGAMetalQueueLockFn dst_lock_queue,
                                     VMSVGAMetalQueueLockFn dst_unlock_queue,
                                     void *dst_lock_ctx,
                                     uint32_t mip_levels,
                                     uint32_t array_layers)
{
    static unsigned long skip_logs;

    if (!vmsvga_metal_cross_api_sync_enabled() ||
        src_vk_image == 0 || dst_vk_image == 0 ||
        src_vk_queue == NULL || dst_vk_queue == NULL ||
        mip_levels == 0 || array_layers == 0 ||
        !vmsvga_metal_resolve_mvk() || g_vkGetMTLCommandQueueMVK == NULL) {
        return false;
    }

    @autoreleasepool {
        uint64_t t0 = vmsvga_metal_now_us();
        void *raw_src_tex = NULL;
        void *raw_dst_tex = NULL;
        void *raw_src_queue = NULL;
        void *raw_dst_queue = NULL;

        g_vkGetMTLTextureMVK(src_vk_image, &raw_src_tex);
        g_vkGetMTLTextureMVK(dst_vk_image, &raw_dst_tex);
        g_vkGetMTLCommandQueueMVK(src_vk_queue, &raw_src_queue);
        g_vkGetMTLCommandQueueMVK(dst_vk_queue, &raw_dst_queue);

        if (raw_src_tex == NULL || raw_dst_tex == NULL ||
            raw_src_queue == NULL || raw_dst_queue == NULL) {
            return false;
        }

        id<MTLTexture> src_tex = (__bridge id<MTLTexture>)raw_src_tex;
        id<MTLTexture> dst_tex = (__bridge id<MTLTexture>)raw_dst_tex;
        id<MTLCommandQueue> src_queue =
            (__bridge id<MTLCommandQueue>)raw_src_queue;
        id<MTLCommandQueue> dst_queue =
            (__bridge id<MTLCommandQueue>)raw_dst_queue;

        if (src_tex.device == nil || src_tex.device != dst_tex.device ||
            src_tex.textureType != dst_tex.textureType ||
            (src_tex.textureType != MTLTextureType2D &&
             src_tex.textureType != MTLTextureType2DArray) ||
            src_tex.sampleCount != 1 || dst_tex.sampleCount != 1 ||
            src_tex.width == 0 || src_tex.height == 0 ||
            src_tex.width != dst_tex.width ||
            src_tex.height != dst_tex.height ||
            src_tex.depth != 1 || dst_tex.depth != 1 ||
            src_tex.mipmapLevelCount < mip_levels ||
            dst_tex.mipmapLevelCount < mip_levels ||
            src_tex.arrayLength < array_layers ||
            dst_tex.arrayLength < array_layers ||
            !vmsvga_metal_formats_blit_compatible(src_tex.pixelFormat,
                                                  dst_tex.pixelFormat)) {
            if (++skip_logs <= 16) {
                fprintf(stderr,
                        "VMVGA-CROSS-API-SKIP n=%lu src=%lux%lu fmt=%lu "
                        "type=%lu ms=%lu mips=%lu arr=%lu dst=%lux%lu fmt=%lu "
                        "type=%lu ms=%lu mips=%lu arr=%lu req=%u/%u same-dev=%u\n",
                        skip_logs,
                        (unsigned long)src_tex.width,
                        (unsigned long)src_tex.height,
                        (unsigned long)src_tex.pixelFormat,
                        (unsigned long)src_tex.textureType,
                        (unsigned long)src_tex.sampleCount,
                        (unsigned long)src_tex.mipmapLevelCount,
                        (unsigned long)src_tex.arrayLength,
                        (unsigned long)dst_tex.width,
                        (unsigned long)dst_tex.height,
                        (unsigned long)dst_tex.pixelFormat,
                        (unsigned long)dst_tex.textureType,
                        (unsigned long)dst_tex.sampleCount,
                        (unsigned long)dst_tex.mipmapLevelCount,
                        (unsigned long)dst_tex.arrayLength,
                        mip_levels, array_layers,
                        src_tex.device == dst_tex.device ? 1u : 0u);
            }
            return false;
        }

        if (src_queue == dst_queue) {
            if (src_lock_queue != NULL) {
                src_lock_queue(src_lock_ctx);
            }
            id<MTLCommandBuffer> cb = [src_queue commandBuffer];
            if (cb == nil) {
                if (src_unlock_queue != NULL) {
                    src_unlock_queue(src_lock_ctx);
                }
                return false;
            }
            vmsvga_metal_encode_texture_copies(cb, src_tex, dst_tex,
                                               mip_levels, array_layers);
            [cb commit];
            if (src_unlock_queue != NULL) {
                src_unlock_queue(src_lock_ctx);
            }
            if (vmsvga_metal_cross_api_sync_wait()) {
                [cb waitUntilCompleted];
            }
            g_stats.cross_api_copies++;
            g_stats.cross_api_copy_us += vmsvga_metal_now_us() - t0;
            return true;
        }

        id<MTLDevice> dev = src_tex.device;
        id<MTLEvent> ev = nil;
        uint64_t val_dst_ready = 0;
        uint64_t val_blit_done = 0;

        pthread_mutex_lock(&g_cross_api_lock);
        if (g_cross_api_event == nil || g_cross_api_dev != dev) {
            if (g_cross_api_event != nil) {
                [g_cross_api_event release];
                g_cross_api_event = nil;
            }
            if (g_cross_api_dev != nil) {
                [g_cross_api_dev release];
                g_cross_api_dev = nil;
            }
            g_cross_api_event = [dev newEvent];
            if (g_cross_api_event != nil) {
                g_cross_api_dev = [dev retain];
                g_cross_api_event_val = 0;
            }
        }
        if (g_cross_api_event != nil) {
            ev = [g_cross_api_event retain];
            val_dst_ready = ++g_cross_api_event_val;
            val_blit_done = ++g_cross_api_event_val;
        }
        pthread_mutex_unlock(&g_cross_api_lock);

        if (ev == nil) {
            return false;
        }

        /*
         * Acyclic 3-command-buffer cross-queue fence (zero CPU stall):
         *   1. dst_queue signals val_dst_ready after all prior dst reads/writes.
         *   2. src_queue waits on val_dst_ready, copies src_tex -> dst_tex
         *      in-order after prior src writes and before future src writes,
         *      then signals val_blit_done.
         *   3. dst_queue waits on val_blit_done before any subsequent dst use.
         * Never hold both queue locks simultaneously.
         */
        if (dst_lock_queue != NULL) {
            dst_lock_queue(dst_lock_ctx);
        }
        id<MTLCommandBuffer> cb_pre = [dst_queue commandBuffer];
        if (cb_pre == nil) {
            if (dst_unlock_queue != NULL) {
                dst_unlock_queue(dst_lock_ctx);
            }
            [ev release];
            return false;
        }
        [cb_pre encodeSignalEvent:ev value:val_dst_ready];
        [cb_pre commit];
        if (dst_unlock_queue != NULL) {
            dst_unlock_queue(dst_lock_ctx);
        }

        if (src_lock_queue != NULL) {
            src_lock_queue(src_lock_ctx);
        }
        id<MTLCommandBuffer> cb_blit = [src_queue commandBuffer];
        if (cb_blit == nil) {
            if (src_unlock_queue != NULL) {
                src_unlock_queue(src_lock_ctx);
            }
            [ev release];
            return false;
        }
        [cb_blit encodeWaitForEvent:ev value:val_dst_ready];
        vmsvga_metal_encode_texture_copies(cb_blit, src_tex, dst_tex,
                                           mip_levels, array_layers);
        [cb_blit encodeSignalEvent:ev value:val_blit_done];
        [cb_blit commit];
        if (src_unlock_queue != NULL) {
            src_unlock_queue(src_lock_ctx);
        }

        if (dst_lock_queue != NULL) {
            dst_lock_queue(dst_lock_ctx);
        }
        id<MTLCommandBuffer> cb_post = [dst_queue commandBuffer];
        if (cb_post != nil) {
            [cb_post encodeWaitForEvent:ev value:val_blit_done];
            [cb_post commit];
        }
        if (dst_unlock_queue != NULL) {
            dst_unlock_queue(dst_lock_ctx);
        }

        if (cb_post == nil || vmsvga_metal_cross_api_sync_wait()) {
            [cb_blit waitUntilCompleted];
        }

        [ev release];
        g_stats.cross_api_copies++;
        g_stats.cross_api_copy_us += vmsvga_metal_now_us() - t0;
        return true;
    }
}
