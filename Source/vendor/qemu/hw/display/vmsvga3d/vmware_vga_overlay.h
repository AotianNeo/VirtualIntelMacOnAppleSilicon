#ifndef HW_DISPLAY_VMWARE_VGA_OVERLAY_H
#define HW_DISPLAY_VMWARE_VGA_OVERLAY_H

/* Standalone headless CAMetalLayer for VK_EXT_metal_surface (no AppKit/NSWindow
 * or SDL dependency; safe under -display none and any headless backend). */
void *vmsvga_metal_layer_create(int w, int h);
void vmsvga_metal_layer_resize(void *layer, int w, int h);
void vmsvga_metal_layer_destroy(void *layer);

#endif
