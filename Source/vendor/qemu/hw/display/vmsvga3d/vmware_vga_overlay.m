/*
 * Headless CAMetalLayer backing for VK_EXT_metal_surface (macOS).
 * Zero AppKit / NSWindow / SDL dependencies.
 * Compiled with Objective-C Manual Retain-Release (MRC) to match QEMU's build.
 */

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>

#include "vmware_vga_overlay.h"

void *vmsvga_metal_layer_create(int w, int h)
{
    @autoreleasepool {
        CAMetalLayer *layer = [[CAMetalLayer alloc] init];
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (dev != nil) {
            [layer setDevice:dev];
            [dev release];
        }
        [layer setPixelFormat:MTLPixelFormatBGRA8Unorm];
        [layer setContentsScale:1.0];
        [layer setFrame:CGRectMake(0, 0, w > 0 ? w : 640, h > 0 ? h : 480)];
        [layer setDrawableSize:CGSizeMake(w > 0 ? w : 640, h > 0 ? h : 480)];
        return (void *)layer;
    }
}

void vmsvga_metal_layer_resize(void *layer_ptr, int w, int h)
{
    if (layer_ptr == NULL || w <= 0 || h <= 0) {
        return;
    }
    @autoreleasepool {
        CAMetalLayer *layer = (CAMetalLayer *)layer_ptr;
        [layer setFrame:CGRectMake(0, 0, w, h)];
        [layer setDrawableSize:CGSizeMake(w, h)];
    }
}

void vmsvga_metal_layer_destroy(void *layer_ptr)
{
    if (layer_ptr == NULL) {
        return;
    }
    @autoreleasepool {
        CAMetalLayer *layer = (CAMetalLayer *)layer_ptr;
        [layer release];
    }
}
