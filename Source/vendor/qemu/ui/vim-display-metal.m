/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Native Metal texture readback helper for vim-display (virgl/Neptune scanout). */
#import <Metal/Metal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                 uint32_t x, uint32_t y,
                                 uint32_t w, uint32_t h,
                                 void *dst, uint32_t dst_stride);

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
            MTLTextureDescriptor *desc = [MTLTextureDescriptor
                texture2DDescriptorWithPixelFormat:tex.pixelFormat
                                             width:w
                                            height:h
                                         mipmapped:NO];
            desc.storageMode = MTLStorageModeShared;
            desc.usage = MTLTextureUsageShaderRead;
            id<MTLTexture> staging = [dev newTextureWithDescriptor:desc];
            if (!staging) {
                return false;
            }
            id<MTLCommandQueue> queue = [dev newCommandQueue];
            id<MTLCommandBuffer> cmd = [queue commandBuffer];
            id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
            [blit copyFromTexture:tex
                      sourceSlice:0
                      sourceLevel:0
                     sourceOrigin:MTLOriginMake(x, y, 0)
                       sourceSize:MTLSizeMake(w, h, 1)
                        toTexture:staging
                 destinationSlice:0
                 destinationLevel:0
                destinationOrigin:MTLOriginMake(0, 0, 0)];
            [blit endEncoding];
            [cmd commit];
            [cmd waitUntilCompleted];
            [staging getBytes:dst
                  bytesPerRow:dst_stride
                   fromRegion:MTLRegionMake2D(0, 0, w, h)
                  mipmapLevel:0];
        }
        /* VIMMetalView expects BGRA8; swap R/B if the scanout texture is RGBA8. */
        MTLPixelFormat fmt = tex.pixelFormat;
        if (fmt == MTLPixelFormatRGBA8Unorm || fmt == MTLPixelFormatRGBA8Unorm_sRGB) {
            uint8_t *row = (uint8_t *)dst;
            for (uint32_t ry = 0; ry < h; ry++) {
                uint8_t *p = row;
                for (uint32_t rx = 0; rx < w; rx++, p += 4) {
                    uint8_t r = p[0];
                    p[0] = p[2];
                    p[2] = r;
                }
                row += dst_stride;
            }
        }
        return true;
    }
}
