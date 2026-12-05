/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Native Metal texture readback helper for vim-display (virgl/Neptune scanout). */
#import <Metal/Metal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#if defined(__aarch64__)
#include <arm_neon.h>
#endif

bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                 uint32_t x, uint32_t y,
                                 uint32_t w, uint32_t h,
                                 void *dst, uint32_t dst_stride);

static id<MTLDevice> g_cached_device;
static id<MTLCommandQueue> g_cached_queue;
static id<MTLTexture> g_cached_staging;
static uint32_t g_cached_w, g_cached_h;
static MTLPixelFormat g_cached_fmt;

static void vim_swizzle_rgba_to_bgra(uint8_t *dst, uint32_t w, uint32_t h, uint32_t dst_stride)
{
#if defined(__aarch64__)
    static const uint8_t kPerm[16] = {
        2, 1, 0, 3,  6, 5, 4, 7,
        10, 9, 8, 11, 14, 13, 12, 15
    };
    uint8x16_t perm = vld1q_u8(kPerm);
#endif
    uint8_t *row = dst;
    for (uint32_t ry = 0; ry < h; ry++) {
        uint8_t *p = row;
        uint32_t rx = 0;
#if defined(__aarch64__)
        for (; rx + 4 <= w; rx += 4, p += 16) {
            uint8x16_t v = vld1q_u8(p);
            vst1q_u8(p, vqtbl1q_u8(v, perm));
        }
#endif
        for (; rx < w; rx++, p += 4) {
            uint8_t r = p[0];
            p[0] = p[2];
            p[2] = r;
        }
        row += dst_stride;
    }
}

bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                 uint32_t x, uint32_t y,
                                 uint32_t w, uint32_t h,
                                 void *dst, uint32_t dst_stride)
{
    if (!mtl_texture || !dst || w == 0 || h == 0) {
        return false;
    }
    @autoreleasepool {
        id<MTLTexture> tex = (__bridge id<MTLTexture>)mtl_texture;
        if (x + w > tex.width || y + h > tex.height) {
            return false;
        }
        MTLRegion region = MTLRegionMake2D(x, y, w, h);
        if (tex.storageMode == MTLStorageModeShared) {
            [tex getBytes:dst bytesPerRow:dst_stride fromRegion:region mipmapLevel:0];
        } else {
            id<MTLDevice> dev = tex.device;
            if (!dev) {
                return false;
            }
            if (g_cached_device != dev) {
                g_cached_device = dev;
                g_cached_queue = [dev newCommandQueue];
                g_cached_staging = nil;
                g_cached_w = g_cached_h = 0;
                g_cached_fmt = MTLPixelFormatInvalid;
            }
            if (!g_cached_queue) {
                return false;
            }
            if (!g_cached_staging || g_cached_w != w || g_cached_h != h ||
                g_cached_fmt != tex.pixelFormat) {
                MTLTextureDescriptor *desc = [MTLTextureDescriptor
                    texture2DDescriptorWithPixelFormat:tex.pixelFormat
                                                 width:w
                                                height:h
                                             mipmapped:NO];
                desc.storageMode = MTLStorageModeShared;
                desc.usage = MTLTextureUsageShaderRead;
                g_cached_staging = [dev newTextureWithDescriptor:desc];
                if (!g_cached_staging) {
                    return false;
                }
                g_cached_w = w;
                g_cached_h = h;
                g_cached_fmt = tex.pixelFormat;
            }
            id<MTLCommandBuffer> cmd = [g_cached_queue commandBuffer];
            id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
            [blit copyFromTexture:tex
                      sourceSlice:0
                      sourceLevel:0
                     sourceOrigin:MTLOriginMake(x, y, 0)
                       sourceSize:MTLSizeMake(w, h, 1)
                        toTexture:g_cached_staging
                 destinationSlice:0
                 destinationLevel:0
                destinationOrigin:MTLOriginMake(0, 0, 0)];
            [blit endEncoding];
            [cmd commit];
            [cmd waitUntilCompleted];
            [g_cached_staging getBytes:dst
                           bytesPerRow:dst_stride
                            fromRegion:MTLRegionMake2D(0, 0, w, h)
                           mipmapLevel:0];
        }
        /* VIMMetalView expects BGRA8; swap R/B if the scanout texture is RGBA8. */
        MTLPixelFormat fmt = tex.pixelFormat;
        if (fmt == MTLPixelFormatRGBA8Unorm || fmt == MTLPixelFormatRGBA8Unorm_sRGB) {
            vim_swizzle_rgba_to_bgra((uint8_t *)dst, w, h, dst_stride);
        }
        return true;
    }
}
