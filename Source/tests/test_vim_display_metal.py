"""Regression tests for QEMU's native Metal scanout transport (vim-display-metal.m).

Compiles the real Source/vendor/qemu/ui/vim-display-metal.m under MRC
(-fno-objc-arc -Wall -Wextra -Werror) and executes live Metal GPU + CPU
pixel-format verification under MTL_DEBUG_LAYER=1:
  - RGBA8Unorm -> BGRA8Unorm IOSurface (regression guard against R<->B double-swap)
  - RGBA8Unorm_sRGB -> BGRA8Unorm_sRGB IOSurface view (bit-exact across 0..255, no gamma crush)
  - BGRA8Unorm & BGRA8Unorm_sRGB -> BGRA8 IOSurface blit (0 MTL_DEBUG_LAYER errors)
  - CPU fallback vim_metal_texture_copy_bgra (Shared linear + Private, NEON + scalar tail)
  - Bounds/overflow/unsupported-format/mismatched-destination rejection
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
VIM_DISPLAY_METAL = SOURCE / "vendor/qemu/ui/vim-display-metal.m"

HARNESS_OBJC = r"""
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                        uint32_t x, uint32_t y,
                                        uint32_t w, uint32_t h,
                                        void *dst, uint32_t dst_stride);
extern bool vim_metal_encode_scanout(void *mtl_command_buffer,
                                     void *mtl_src_texture,
                                     uint32_t x, uint32_t y,
                                     uint32_t w, uint32_t h,
                                     void *mtl_dst_bgra_unorm,
                                     void *mtl_dst_bgra_srgb);

static int g_failures = 0;

#define CHECK(cond, fmt, ...)                                                 \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,    \
                    ##__VA_ARGS__);                                           \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

typedef struct TestSurface {
    IOSurfaceRef surf;
    id<MTLTexture> unorm;
    id<MTLTexture> srgb;
    uint32_t bpr;
} TestSurface;

static TestSurface make_bgra_iosurface(id<MTLDevice> dev, uint32_t w, uint32_t h) {
    NSUInteger align = [dev minimumLinearTextureAlignmentForPixelFormat:MTLPixelFormatBGRA8Unorm];
    if (align < 64) align = 64;
    uint32_t bpr = (uint32_t)(((size_t)w * 4u + align - 1u) & ~(align - 1u));
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(w),
        (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfaceBytesPerElement: @(4),
        (id)kIOSurfaceBytesPerRow: @(bpr),
        (id)kIOSurfaceAllocSize: @(bpr * h),
        (id)kIOSurfacePixelFormat: @(0x42475241), /* 'BGRA' */
    };
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    MTLTextureDescriptor *desc = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                     width:w
                                    height:h
                                 mipmapped:NO];
    desc.storageMode = MTLStorageModeShared;
    desc.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget |
                 MTLTextureUsagePixelFormatView;
    id<MTLTexture> unorm = [dev newTextureWithDescriptor:desc iosurface:surf plane:0];
    id<MTLTexture> srgb = [unorm newTextureViewWithPixelFormat:MTLPixelFormatBGRA8Unorm_sRGB];
    TestSurface ts = { surf, unorm, srgb, bpr };
    return ts;
}

static id<MTLTexture> make_linear_shm_texture(id<MTLDevice> dev,
                                              MTLPixelFormat fmt,
                                              uint32_t w, uint32_t h,
                                              const uint8_t *pixels,
                                              uint32_t src_bpr) {
    /* Mirrors virgl_metal_create_texture_from_shm (vrend_metal.m). */
    NSUInteger align = [dev minimumLinearTextureAlignmentForPixelFormat:fmt];
    if (align < 64) align = 64;
    uint32_t bpr = (uint32_t)(((size_t)w * 4u + align - 1u) & ~(align - 1u));
    id<MTLBuffer> buf = [dev newBufferWithLength:(NSUInteger)bpr * h
                                         options:MTLResourceStorageModeShared];
    uint8_t *dst = (uint8_t *)buf.contents;
    memset(dst, 0xCC, (size_t)bpr * h);
    for (uint32_t y = 0; y < h; y++) {
        memcpy(dst + (size_t)y * bpr, pixels + (size_t)y * src_bpr, (size_t)w * 4u);
    }
    MTLTextureDescriptor *desc = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:fmt width:w height:h mipmapped:NO];
    desc.storageMode = MTLStorageModeShared;
    desc.usage = MTLTextureUsageShaderRead;
    return [buf newTextureWithDescriptor:desc offset:0 bytesPerRow:bpr];
}

static id<MTLTexture> make_private_texture(id<MTLDevice> dev,
                                           id<MTLCommandQueue> queue,
                                           MTLPixelFormat fmt,
                                           uint32_t w, uint32_t h,
                                           const uint8_t *pixels,
                                           uint32_t src_bpr) {
    id<MTLTexture> staging = make_linear_shm_texture(dev, fmt, w, h, pixels, src_bpr);
    MTLTextureDescriptor *desc = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:fmt width:w height:h mipmapped:NO];
    desc.storageMode = MTLStorageModePrivate;
    desc.usage = MTLTextureUsageShaderRead;
    id<MTLTexture> priv = [dev newTextureWithDescriptor:desc];
    id<MTLCommandBuffer> cmd = [queue commandBuffer];
    id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
    [blit copyFromTexture:staging sourceSlice:0 sourceLevel:0
             sourceOrigin:MTLOriginMake(0, 0, 0) sourceSize:MTLSizeMake(w, h, 1)
                toTexture:priv destinationSlice:0 destinationLevel:0
        destinationOrigin:MTLOriginMake(0, 0, 0)];
    [blit endEncoding];
    [cmd commit];
    [cmd waitUntilCompleted];
    return priv;
}

static void fill_pattern(uint8_t *buf, uint32_t w, uint32_t h, bool src_is_rgba) {
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            uint8_t r = (uint8_t)((x * 13u + y * 5u + 0xE0u) & 0xFFu);
            uint8_t g = (uint8_t)((x * 3u + y * 17u + 0x40u) & 0xFFu);
            uint8_t b = (uint8_t)((x * 7u + y * 11u + 0x10u) & 0xFFu);
            uint8_t a = (uint8_t)(0x22u + ((x + y) & 0x3Fu));
            /* Place a bright Futuremark-red marker pixel at (7, 5). */
            if (x == 7 && y == 5) {
                r = 0xE8; g = 0x34; b = 0x12; a = 0x40;
            }
            uint8_t *p = buf + ((size_t)y * w + x) * 4u;
            if (src_is_rgba) {
                p[0] = r; p[1] = g; p[2] = b; p[3] = a;
            } else {
                p[0] = b; p[1] = g; p[2] = r; p[3] = a;
            }
        }
    }
}

static void verify_bgra_output(const char *label,
                               const uint8_t *actual, uint32_t actual_bpr,
                               const uint8_t *src_full, uint32_t full_w,
                               uint32_t crop_x, uint32_t crop_y,
                               uint32_t w, uint32_t h,
                               bool src_is_rgba, bool expect_opaque_alpha) {
    int mismatches = 0;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            const uint8_t *sp = src_full + ((size_t)(crop_y + y) * full_w + (crop_x + x)) * 4u;
            uint8_t er = src_is_rgba ? sp[0] : sp[2];
            uint8_t eg = sp[1];
            uint8_t eb = src_is_rgba ? sp[2] : sp[0];
            uint8_t ea = expect_opaque_alpha ? 0xFFu : sp[3];
            const uint8_t *ap = actual + (size_t)y * actual_bpr + (size_t)x * 4u;
            if (ap[0] != eb || ap[1] != eg || ap[2] != er || ap[3] != ea) {
                if (mismatches < 4) {
                    fprintf(stderr,
                            "FAIL [%s] pixel (%u,%u): got BGRA=[%02X %02X %02X %02X] "
                            "expect=[%02X %02X %02X %02X]\n",
                            label, x, y, ap[0], ap[1], ap[2], ap[3], eb, eg, er, ea);
                }
                mismatches++;
            }
        }
    }
    CHECK(mismatches == 0, "%s had %d pixel mismatches", label, mismatches);
}

int main(void) {
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) {
            fprintf(stderr, "NO_METAL_DEVICE\n");
            return 77;
        }
        id<MTLCommandQueue> queue = [dev newCommandQueue];
        CHECK(queue != nil, "failed to create MTLCommandQueue");

        /* 1. Test all 4 scanout formats via vim_metal_encode_scanout with sub-rect crop. */
        const uint32_t full_w = 32, full_h = 24;
        const uint32_t crop_x = 7, crop_y = 5, crop_w = 19, crop_h = 11;
        uint8_t *rgba_pat = calloc((size_t)full_w * full_h, 4);
        uint8_t *bgra_pat = calloc((size_t)full_w * full_h, 4);
        fill_pattern(rgba_pat, full_w, full_h, true);
        fill_pattern(bgra_pat, full_w, full_h, false);

        struct {
            const char *name;
            MTLPixelFormat fmt;
            bool is_rgba;
        } encode_cases[] = {
            { "encode_RGBA8Unorm",      MTLPixelFormatRGBA8Unorm,      true  },
            { "encode_RGBA8Unorm_sRGB", MTLPixelFormatRGBA8Unorm_sRGB, true  },
            { "encode_BGRA8Unorm",      MTLPixelFormatBGRA8Unorm,      false },
            { "encode_BGRA8Unorm_sRGB", MTLPixelFormatBGRA8Unorm_sRGB, false },
        };
        TestSurface ts = make_bgra_iosurface(dev, crop_w, crop_h);
        CHECK(ts.surf != NULL && ts.unorm != nil && ts.srgb != nil,
              "failed to create BGRA IOSurface + sRGB view");

        for (size_t i = 0; i < sizeof(encode_cases) / sizeof(encode_cases[0]); i++) {
            const uint8_t *pat = encode_cases[i].is_rgba ? rgba_pat : bgra_pat;
            id<MTLTexture> src = make_linear_shm_texture(
                dev, encode_cases[i].fmt, full_w, full_h, pat, full_w * 4u);
            id<MTLCommandBuffer> cmd = [queue commandBuffer];
            bool ok = vim_metal_encode_scanout(
                (__bridge void *)cmd, (__bridge void *)src,
                crop_x, crop_y, crop_w, crop_h,
                (__bridge void *)ts.unorm, (__bridge void *)ts.srgb);
            CHECK(ok, "%s returned false", encode_cases[i].name);
            [cmd commit];
            [cmd waitUntilCompleted];
            CHECK(cmd.status == MTLCommandBufferStatusCompleted,
                  "%s command buffer status=%ld", encode_cases[i].name, (long)cmd.status);

            /* Read raw IOSurface bytes directly (exactly what VIMMetalView receives). */
            IOSurfaceLock(ts.surf, kIOSurfaceLockReadOnly, NULL);
            const uint8_t *surf_bytes = (const uint8_t *)IOSurfaceGetBaseAddress(ts.surf);
            uint32_t surf_bpr = (uint32_t)IOSurfaceGetBytesPerRow(ts.surf);
            verify_bgra_output(encode_cases[i].name, surf_bytes, surf_bpr,
                               pat, full_w, crop_x, crop_y, crop_w, crop_h,
                               encode_cases[i].is_rgba, encode_cases[i].is_rgba);
            IOSurfaceUnlock(ts.surf, kIOSurfaceLockReadOnly, NULL);
        }
        CFRelease(ts.surf);

        /* 2. Exhaustive 256-value sRGB round-trip (guards against sRGB gamma crush). */
        {
            const uint32_t sw = 256, sh = 4;
            uint8_t *ramp = calloc((size_t)sw * sh, 4);
            for (uint32_t y = 0; y < sh; y++) {
                for (uint32_t x = 0; x < sw; x++) {
                    uint8_t *p = ramp + ((size_t)y * sw + x) * 4u;
                    p[0] = (uint8_t)x;
                    p[1] = (uint8_t)(255u - x);
                    p[2] = (uint8_t)((x * 7u) & 0xFFu);
                    p[3] = 0x11u;
                }
            }
            id<MTLTexture> src = make_linear_shm_texture(
                dev, MTLPixelFormatRGBA8Unorm_sRGB, sw, sh, ramp, sw * 4u);
            TestSurface srgb_ts = make_bgra_iosurface(dev, sw, sh);
            id<MTLCommandBuffer> cmd = [queue commandBuffer];
            bool ok = vim_metal_encode_scanout(
                (__bridge void *)cmd, (__bridge void *)src,
                0, 0, sw, sh,
                (__bridge void *)srgb_ts.unorm, (__bridge void *)srgb_ts.srgb);
            CHECK(ok, "encode_sRGB_256_ramp returned false");
            [cmd commit];
            [cmd waitUntilCompleted];
            CHECK(cmd.status == MTLCommandBufferStatusCompleted,
                  "encode_sRGB_256_ramp cmd status=%ld", (long)cmd.status);
            IOSurfaceLock(srgb_ts.surf, kIOSurfaceLockReadOnly, NULL);
            verify_bgra_output("encode_sRGB_256_ramp",
                               (const uint8_t *)IOSurfaceGetBaseAddress(srgb_ts.surf),
                               (uint32_t)IOSurfaceGetBytesPerRow(srgb_ts.surf),
                               ramp, sw, 0, 0, sw, sh, true, true);
            IOSurfaceUnlock(srgb_ts.surf, kIOSurfaceLockReadOnly, NULL);
            CFRelease(srgb_ts.surf);
            free(ramp);
        }

        /* 3. Negative checks on vim_metal_encode_scanout (no Metal validation assertions). */
        {
            TestSurface neg_ts = make_bgra_iosurface(dev, 8, 8);
            id<MTLTexture> rgba_srgb = make_linear_shm_texture(
                dev, MTLPixelFormatRGBA8Unorm_sRGB, 8, 8, rgba_pat, 8 * 4u);
            MTLTextureDescriptor *fp_desc = [MTLTextureDescriptor
                texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA16Float
                                             width:8 height:8 mipmapped:NO];
            fp_desc.storageMode = MTLStorageModeShared;
            fp_desc.usage = MTLTextureUsageShaderRead;
            id<MTLTexture> rgba16f = [dev newTextureWithDescriptor:fp_desc];

            id<MTLCommandBuffer> cmd = [queue commandBuffer];
            CHECK(!vim_metal_encode_scanout((__bridge void *)cmd, (__bridge void *)rgba16f,
                                            0, 0, 8, 8,
                                            (__bridge void *)neg_ts.unorm,
                                            (__bridge void *)neg_ts.srgb),
                  "RGBA16Float must be rejected");
            CHECK(!vim_metal_encode_scanout((__bridge void *)cmd, (__bridge void *)rgba_srgb,
                                            0, 0, 8, 8,
                                            (__bridge void *)neg_ts.unorm,
                                            (__bridge void *)neg_ts.unorm),
                  "mismatched non-sRGB destination for sRGB source must be rejected");
            CHECK(!vim_metal_encode_scanout((__bridge void *)cmd, (__bridge void *)rgba_srgb,
                                            UINT32_MAX, 0, 8, 8,
                                            (__bridge void *)neg_ts.unorm,
                                            (__bridge void *)neg_ts.srgb),
                  "uint32 overflow x+w must be rejected");
            CHECK(!vim_metal_encode_scanout((__bridge void *)cmd, (__bridge void *)rgba_srgb,
                                            0, 0, 4, 4,
                                            (__bridge void *)neg_ts.unorm,
                                            (__bridge void *)neg_ts.srgb),
                  "dst dimension mismatch must be rejected");
            CFRelease(neg_ts.surf);
        }

        /* 4. CPU fallback vim_metal_texture_copy_bgra (Shared linear + Private, odd width). */
        {
            const uint32_t cpu_x = 3, cpu_y = 2, cpu_w = 13, cpu_h = 9;
            const uint32_t stride = 256;
            uint8_t *dst = calloc(cpu_h, stride);
            for (size_t i = 0; i < sizeof(encode_cases) / sizeof(encode_cases[0]); i++) {
                const uint8_t *pat = encode_cases[i].is_rgba ? rgba_pat : bgra_pat;
                id<MTLTexture> shared_tex = make_linear_shm_texture(
                    dev, encode_cases[i].fmt, full_w, full_h, pat, full_w * 4u);
                id<MTLTexture> priv_tex = make_private_texture(
                    dev, queue, encode_cases[i].fmt, full_w, full_h, pat, full_w * 4u);

                memset(dst, 0x55, (size_t)cpu_h * stride);
                CHECK(vim_metal_texture_copy_bgra((__bridge void *)shared_tex,
                                                  cpu_x, cpu_y, cpu_w, cpu_h, dst, stride),
                      "cpu shared %s failed", encode_cases[i].name);
                verify_bgra_output("cpu_shared", dst, stride,
                                   pat, full_w, cpu_x, cpu_y, cpu_w, cpu_h,
                                   encode_cases[i].is_rgba, encode_cases[i].is_rgba);

                memset(dst, 0x55, (size_t)cpu_h * stride);
                CHECK(vim_metal_texture_copy_bgra((__bridge void *)priv_tex,
                                                  cpu_x, cpu_y, cpu_w, cpu_h, dst, stride),
                      "cpu private %s failed", encode_cases[i].name);
                verify_bgra_output("cpu_private", dst, stride,
                                   pat, full_w, cpu_x, cpu_y, cpu_w, cpu_h,
                                   encode_cases[i].is_rgba, encode_cases[i].is_rgba);
            }

            /* Negative checks on CPU fallback */
            MTLTextureDescriptor *fp_desc = [MTLTextureDescriptor
                texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA16Float
                                             width:8 height:8 mipmapped:NO];
            fp_desc.storageMode = MTLStorageModeShared;
            id<MTLTexture> rgba16f = [dev newTextureWithDescriptor:fp_desc];
            id<MTLTexture> bgra8 = make_linear_shm_texture(
                dev, MTLPixelFormatBGRA8Unorm, 8, 8, bgra_pat, 8 * 4u);
            CHECK(!vim_metal_texture_copy_bgra((__bridge void *)rgba16f, 0, 0, 8, 8, dst, stride),
                  "cpu fallback must reject RGBA16Float");
            CHECK(!vim_metal_texture_copy_bgra((__bridge void *)bgra8, 0, 0, 8, 8, dst, 16),
                  "cpu fallback must reject dst_stride < w*4");
            CHECK(!vim_metal_texture_copy_bgra((__bridge void *)bgra8, UINT32_MAX, 0, 4, 4, dst, stride),
                  "cpu fallback must reject uint32 overflow");
            free(dst);
        }

        free(rgba_pat);
        free(bgra_pat);

        if (g_failures == 0) {
            printf("PASS: vim-display-metal scanout pixel formats (RGBA8/BGRA8 unorm+sRGB GPU+CPU)\n");
            return 0;
        }
        return 1;
    }
}
"""


@unittest.skipUnless(sys.platform == "darwin", "Uses macOS Metal / IOSurface")
class VimDisplayMetalScanoutTests(unittest.TestCase):
    def test_rgba_shader_does_not_double_swap_rb(self) -> None:
        src = VIM_DISPLAY_METAL.read_text(encoding="utf-8")
        self.assertIn("return float4(c.r, c.g, c.b, 1.0);", src)
        self.assertNotIn("return float4(c.b, c.g, c.r", src)

    def test_metal_scanout_formats_under_debug_layer(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vim-display-metal-test-") as tmp:
            tmp_dir = Path(tmp)
            metal_obj = tmp_dir / "vim-display-metal.o"
            harness_src = tmp_dir / "harness.m"
            harness_obj = tmp_dir / "harness.o"
            probe_bin = tmp_dir / "vim-display-metal-probe"
            harness_src.write_text(HARNESS_OBJC, encoding="utf-8")

            # Compile production vim-display-metal.m strictly under MRC (-fno-objc-arc)
            subprocess.run(
                (
                    "xcrun", "clang", "-mmacosx-version-min=11.0",
                    "-fno-objc-arc", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-c", str(VIM_DISPLAY_METAL), "-o", str(metal_obj),
                ),
                check=True,
            )
            subprocess.run(
                (
                    "xcrun", "clang", "-mmacosx-version-min=11.0",
                    "-fobjc-arc", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-c", str(harness_src), "-o", str(harness_obj),
                ),
                check=True,
            )
            subprocess.run(
                (
                    "xcrun", "clang", "-mmacosx-version-min=11.0",
                    str(metal_obj), str(harness_obj),
                    "-framework", "Foundation",
                    "-framework", "CoreFoundation",
                    "-framework", "IOSurface",
                    "-framework", "Metal",
                    "-o", str(probe_bin),
                ),
                check=True,
            )

            env = os.environ.copy()
            env["MTL_DEBUG_LAYER"] = "1"
            result = subprocess.run(
                (str(probe_bin),), capture_output=True, text=True, env=env, timeout=30
            )
            if result.returncode == 77 and "NO_METAL_DEVICE" in result.stderr:
                self.skipTest("No Metal GPU device available on this host")
            self.assertEqual(
                result.returncode,
                0,
                f"probe exited {result.returncode}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}",
            )
            self.assertIn(
                "PASS: vim-display-metal scanout pixel formats", result.stdout
            )
            self.assertNotIn("failed assertion", result.stderr)
            self.assertNotIn("MTLDebug", result.stderr)


if __name__ == "__main__":
    unittest.main()
