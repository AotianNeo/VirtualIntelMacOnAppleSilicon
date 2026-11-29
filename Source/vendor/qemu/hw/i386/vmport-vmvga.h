#ifndef HW_I386_VMPORT_VMVGA_H
#define HW_I386_VMPORT_VMVGA_H

typedef bool VMPortSVGACapabilityFunc(void *opaque, uint32_t type,
                                      uint32_t *value);
typedef bool VMPortScreenSizeFunc(void *opaque, uint32_t *width,
                                  uint32_t *height);

bool vmport_register_svga_capability_provider(
    VMPortSVGACapabilityFunc *func, void *opaque);

bool vmport_register_screen_size_provider(
    VMPortScreenSizeFunc *func, void *opaque);

/* Queue a host -> guest VMware Tools TCLO command, e.g.
 * "Resolution_Set 1280 800".  Resolution requests are coalesced. */
void vmport_tclo_queue(const char *command);

/* Request a guest display resize via the active VMware Tools resolution
 * server (uses DisplayTopology_Set or Resolution_Set based on guest caps). */
void vmport_tclo_request_resolution(uint32_t width, uint32_t height);

void vmport_guestinfo_set(const char *key, const char *value);

#endif
