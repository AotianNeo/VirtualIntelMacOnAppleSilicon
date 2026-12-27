/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Native Metal scanout transport for vim-display (virgl/Neptune):
 * - Primary path: zero-CPU-copy 3-slot IOSurface ring sent over Mach port
 *   matching VIMDisplayConnection / VIMMetalView's direct surface ABI v1.
 * - Fallback path: CPU readback into the single shared memory frame when no
 *   Mach surface endpoint is configured or an unsupported pixel format appears.
 *
 * NOTE: Compiled with manual reference counting (MRC, no -fobjc-arc). */
#import <CoreFoundation/CoreFoundation.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/notify.h>
#include <pthread.h>
#include <servers/bootstrap.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__aarch64__)
#include <arm_neon.h>
#endif

typedef void (*vim_metal_surface_release_cb)(void *opaque, uint64_t ack_ns);

bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                 uint32_t x, uint32_t y,
                                 uint32_t w, uint32_t h,
                                 void *dst, uint32_t dst_stride);
bool vim_metal_encode_scanout(void *mtl_command_buffer,
                              void *mtl_src_texture,
                              uint32_t x, uint32_t y,
                              uint32_t w, uint32_t h,
                              void *mtl_dst_bgra_unorm,
                              void *mtl_dst_bgra_srgb);
bool vim_metal_surface_submit(void *mtl_texture,
                              uint32_t x, uint32_t y,
                              uint32_t w, uint32_t h,
                              vim_metal_surface_release_cb release_cb,
                              void *release_opaque,
                              bool *out_busy);
void vim_metal_surface_bump_generation(void);

/* Matches Source/PassthroughOpenGL/display-surface-message.h ABI v1. */
#define VIM_SURFACE_FRAME_MESSAGE 0x56494d53u
#define VIM_SURFACE_SLOT_COUNT    3u

struct VIMSurfaceFrameMessage {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t surface;
    uint64_t generation, ticket;
    uint32_t slot, width, height, version;
};

struct VIMSurfaceReleaseMessage {
    mach_msg_header_t header;
    uint64_t generation, ticket;
    uint32_t slot, status;
};

typedef struct VIMSurfaceSlot {
    IOSurfaceRef surface;
    id<MTLTexture> texture;
    id<MTLTexture> srgb_texture;
    id<MTLDevice> device;
    uint32_t width;
    uint32_t height;
    mach_port_t reply_port;
    uint64_t generation;
    uint64_t ticket;
    uint64_t submitted_ns;
    bool in_flight;
} VIMSurfaceSlot;

static pthread_mutex_t g_surf_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_surf_disabled;
static int g_surf_connect_attempts;
static mach_port_t g_dest_port = MACH_PORT_NULL;
static mach_port_t g_port_set = MACH_PORT_NULL;
static pthread_t g_reaper_thread;
static bool g_reaper_started;
static uint64_t g_generation;
static uint64_t g_next_ticket;
static VIMSurfaceSlot g_slots[VIM_SURFACE_SLOT_COUNT];
static vim_metal_surface_release_cb g_release_cb;
static void *g_release_opaque;

static id<MTLDevice> g_cached_device;
static id<MTLCommandQueue> g_cached_queue;
static id<MTLRenderPipelineState> g_rgba_to_bgra_pipeline;
static id<MTLRenderPipelineState> g_rgba_to_bgra_srgb_pipeline;
static id<MTLTexture> g_cached_staging;
static uint32_t g_cached_w, g_cached_h;
static MTLPixelFormat g_cached_fmt;

static uint64_t vim_monotonic_ns(void)
{
    static mach_timebase_info_data_t tb;
    if (tb.denom == 0) {
        mach_timebase_info(&tb);
    }
    uint64_t ticks = mach_absolute_time();
    return (uint64_t)(((__uint128_t)ticks * tb.numer) / tb.denom);
}

static kern_return_t vim_surface_frame_send(mach_port_t destination,
                                            mach_port_t reply,
                                            IOSurfaceRef surface,
                                            uint64_t generation,
                                            uint64_t ticket,
                                            uint32_t slot,
                                            uint32_t width,
                                            uint32_t height,
                                            mach_msg_timeout_t timeout)
{
    struct VIMSurfaceFrameMessage m;
    memset(&m, 0, sizeof(m));
    mach_port_t capability = IOSurfaceCreateMachPort(surface);
    if (!capability) {
        return KERN_INVALID_ARGUMENT;
    }
    m.header.msgh_bits = MACH_MSGH_BITS_COMPLEX |
        MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    m.header.msgh_size = sizeof(m);
    m.header.msgh_remote_port = destination;
    m.header.msgh_local_port = reply;
    m.header.msgh_id = VIM_SURFACE_FRAME_MESSAGE;
    m.body.msgh_descriptor_count = 1;
    m.surface.name = capability;
    m.surface.disposition = MACH_MSG_TYPE_COPY_SEND;
    m.surface.type = MACH_MSG_PORT_DESCRIPTOR;
    m.generation = generation;
    m.ticket = ticket;
    m.slot = slot;
    m.width = width;
    m.height = height;
    m.version = 1;
    kern_return_t kr = mach_msg(&m.header,
                                MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                                sizeof(m), 0, MACH_PORT_NULL,
                                timeout, MACH_PORT_NULL);
    if (kr != KERN_SUCCESS) {
        /* On pseudo-receive (MACH_SEND_TIMED_OUT), deallocate any returned
         * MOVE_SEND_ONCE local port right (never touch our RECEIVE right) and
         * destroy descriptor rights (e.g. surface port) to prevent leaks. */
        if (MACH_MSGH_BITS_LOCAL(m.header.msgh_bits) == MACH_MSG_TYPE_MOVE_SEND_ONCE &&
            m.header.msgh_local_port != MACH_PORT_NULL) {
            /* In Mach, SEND_ONCE and RECEIVE share the same port name; drop only
             * the returned SEND_ONCE right so our RECEIVE right stays valid. */
            mach_port_mod_refs(mach_task_self(), m.header.msgh_local_port,
                               MACH_PORT_RIGHT_SEND_ONCE, -1);
            m.header.msgh_local_port = MACH_PORT_NULL;
        }
        mach_msg_destroy(&m.header);
    }
    mach_port_deallocate(mach_task_self(), capability);
    return kr;
}

static mach_port_t vim_lookup_surface_destination(bool *out_permanent_fail)
{
    *out_permanent_fail = false;
    const char *disable = getenv("VIM_DISPLAY_SURFACE");
    if (disable && strcmp(disable, "0") == 0) {
        *out_permanent_fail = true;
        return MACH_PORT_NULL;
    }
    const char *path = getenv("VIM_DISPLAY_SURFACE_ENDPOINT");
    if (!path || !*path) {
        *out_permanent_fail = true;
        return MACH_PORT_NULL;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno != ENOENT) {
            *out_permanent_fail = true;
        }
        return MACH_PORT_NULL;
    }
    struct stat st;
    unsigned char bytes[65536];
    ssize_t used = 0;
    bool good = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                st.st_uid == geteuid() && !(st.st_mode & 0022) &&
                st.st_size > 0 && st.st_size < (off_t)sizeof(bytes);
    while (good && used < st.st_size) {
        ssize_t n = read(fd, bytes + used, (size_t)(st.st_size - used));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            good = false;
            break;
        }
        used += n;
    }
    close(fd);
    if (!good) {
        return MACH_PORT_NULL;
    }
    CFDataRef data = CFDataCreate(NULL, bytes, used);
    CFPropertyListRef plist = data ? CFPropertyListCreateWithData(
        NULL, data, kCFPropertyListImmutable, NULL, NULL) : NULL;
    if (data) {
        CFRelease(data);
    }
    mach_port_t port = MACH_PORT_NULL;
    if (plist && CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
        CFTypeRef version = CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("Version"));
        CFTypeRef pid = CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("RendererPID"));
        CFTypeRef service = CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("Service"));
        int64_t v = 0, p = 0;
        char name[BOOTSTRAP_MAX_NAME_LEN];
        if (version && CFGetTypeID(version) == CFNumberGetTypeID() &&
            pid && CFGetTypeID(pid) == CFNumberGetTypeID() &&
            service && CFGetTypeID(service) == CFStringGetTypeID() &&
            CFNumberGetValue((CFNumberRef)version, kCFNumberSInt64Type, &v) && v == 1 &&
            CFNumberGetValue((CFNumberRef)pid, kCFNumberSInt64Type, &p) && p == (int64_t)getpid() &&
            CFStringGetCString((CFStringRef)service, name, sizeof(name), kCFStringEncodingUTF8)) {
            if (bootstrap_look_up(bootstrap_port, name, &port) != KERN_SUCCESS) {
                port = MACH_PORT_NULL;
            }
        }
    }
    if (plist) {
        CFRelease(plist);
    }
    return port;
}

static void *vim_surface_reaper_main(void *opaque)
{
    (void)opaque;
    for (;;) {
        struct {
            struct VIMSurfaceReleaseMessage m;
            mach_msg_max_trailer_t trailer;
        } packet;
        memset(&packet, 0, sizeof(packet));
        kern_return_t kr = mach_msg(&packet.m.header,
                                    MACH_RCV_MSG | MACH_RCV_LARGE,
                                    0, sizeof(packet), g_port_set, 0, 0);
        if (kr == MACH_RCV_TOO_LARGE) {
            /* Drain and destroy oversized message so it cannot wedge the port set. */
            mach_msg_size_t big_sz = packet.m.header.msgh_size +
                                     (mach_msg_size_t)sizeof(mach_msg_max_trailer_t);
            if (big_sz < packet.m.header.msgh_size || big_sz > (1u << 20)) {
                big_sz = 1u << 20;
            }
            mach_msg_header_t *big = (mach_msg_header_t *)calloc(1, big_sz);
            if (big) {
                if (mach_msg(big, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                             0, big_sz, g_port_set, 0, 0) == KERN_SUCCESS) {
                    mach_port_t local_port = big->msgh_local_port;
                    mach_msg_destroy(big);
                    vim_metal_surface_release_cb cb = NULL;
                    void *cb_opaque = NULL;
                    bool released = false;
                    pthread_mutex_lock(&g_surf_lock);
                    for (uint32_t i = 0; i < VIM_SURFACE_SLOT_COUNT; i++) {
                        VIMSurfaceSlot *slot = &g_slots[i];
                        if (slot->in_flight && slot->reply_port == local_port) {
                            slot->reply_port = MACH_PORT_NULL;
                            slot->in_flight = false;
                            cb = g_release_cb;
                            cb_opaque = g_release_opaque;
                            released = true;
                            mach_port_mod_refs(mach_task_self(), local_port,
                                               MACH_PORT_RIGHT_RECEIVE, -1);
                            break;
                        }
                    }
                    pthread_mutex_unlock(&g_surf_lock);
                    if (released && cb) {
                        cb(cb_opaque, 0);
                    }
                }
                free(big);
            }
            continue;
        }
        if (kr != KERN_SUCCESS) {
            break;
        }
        vim_metal_surface_release_cb cb = NULL;
        void *cb_opaque = NULL;
        uint64_t ack_ns = 0;
        bool released_any = false;
        pthread_mutex_lock(&g_surf_lock);
        for (uint32_t i = 0; i < VIM_SURFACE_SLOT_COUNT; i++) {
            VIMSurfaceSlot *slot = &g_slots[i];
            if (!slot->in_flight || packet.m.header.msgh_local_port != slot->reply_port) {
                continue;
            }
            /* Without MACH_RCV_TRAILER_*, kernel delivers MACH_NOTIFY_SEND_ONCE
             * with msgh_size == sizeof(mach_msg_header_t) (24 bytes), not
             * sizeof(mach_send_once_notification_t) (44 bytes). */
            bool valid_release =
                (packet.m.header.msgh_id == MACH_NOTIFY_SEND_ONCE &&
                 packet.m.header.msgh_size >= sizeof(mach_msg_header_t)) ||
                (packet.m.header.msgh_id == VIM_SURFACE_FRAME_MESSAGE + 1 &&
                 packet.m.header.msgh_size == sizeof(packet.m) &&
                 !(packet.m.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) &&
                 packet.m.generation == slot->generation &&
                 packet.m.ticket == slot->ticket &&
                 packet.m.slot == i &&
                 packet.m.status <= 2u);
            if (valid_release) {
                mach_port_t old_reply = slot->reply_port;
                slot->reply_port = MACH_PORT_NULL;
                slot->in_flight = false;
                uint64_t now = vim_monotonic_ns();
                ack_ns = (now >= slot->submitted_ns) ? (now - slot->submitted_ns) : 0;
                cb = g_release_cb;
                cb_opaque = g_release_opaque;
                released_any = true;
                if (old_reply != MACH_PORT_NULL) {
                    mach_port_mod_refs(mach_task_self(), old_reply,
                                       MACH_PORT_RIGHT_RECEIVE, -1);
                }
                break;
            }
        }
        pthread_mutex_unlock(&g_surf_lock);
        mach_msg_destroy(&packet.m.header);
        if (released_any && cb) {
            cb(cb_opaque, ack_ns);
        }
    }
    return NULL;
}

static bool vim_surface_ensure_connected_locked(void)
{
    if (g_dest_port != MACH_PORT_NULL) {
        return true;
    }
    if (g_surf_disabled) {
        return false;
    }
    bool permanent_fail = false;
    mach_port_t dest = vim_lookup_surface_destination(&permanent_fail);
    if (dest == MACH_PORT_NULL) {
        if (permanent_fail || ++g_surf_connect_attempts >= 64) {
            g_surf_disabled = true;
        }
        return false;
    }
    if (g_port_set == MACH_PORT_NULL) {
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_PORT_SET,
                               &g_port_set) != KERN_SUCCESS) {
            mach_port_deallocate(mach_task_self(), dest);
            g_surf_disabled = true;
            return false;
        }
    }
    if (!g_reaper_started) {
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&g_reaper_thread, &attr, vim_surface_reaper_main, NULL) != 0) {
            pthread_attr_destroy(&attr);
            mach_port_deallocate(mach_task_self(), dest);
            g_surf_disabled = true;
            return false;
        }
        pthread_attr_destroy(&attr);
        g_reaper_started = true;
    }
    g_dest_port = dest;
    g_generation = mach_absolute_time();
    if (g_generation == 0) {
        g_generation = 1;
    }
    g_next_ticket = 0;
    return true;
}

static bool vim_ensure_metal_queue(id<MTLDevice> dev)
{
    if (!dev) {
        return false;
    }
    if (g_cached_device != dev) {
        if (g_cached_queue) {
            [g_cached_queue release];
            g_cached_queue = nil;
        }
        if (g_rgba_to_bgra_pipeline) {
            [g_rgba_to_bgra_pipeline release];
            g_rgba_to_bgra_pipeline = nil;
        }
        if (g_rgba_to_bgra_srgb_pipeline) {
            [g_rgba_to_bgra_srgb_pipeline release];
            g_rgba_to_bgra_srgb_pipeline = nil;
        }
        if (g_cached_staging) {
            [g_cached_staging release];
            g_cached_staging = nil;
        }
        g_cached_queue = [dev newCommandQueue];
        if (!g_cached_queue) {
            g_cached_device = nil;
            return false;
        }
        g_cached_device = dev;
        g_cached_w = g_cached_h = 0;
        g_cached_fmt = MTLPixelFormatInvalid;
    }
    return g_cached_queue != nil;
}

static id<MTLRenderPipelineState> vim_ensure_rgba_to_bgra_pipeline(id<MTLDevice> dev,
                                                                   bool is_srgb)
{
    id<MTLRenderPipelineState> *slot =
        is_srgb ? &g_rgba_to_bgra_srgb_pipeline : &g_rgba_to_bgra_pipeline;
    if (*slot && g_cached_device == dev) {
        return *slot;
    }
    /* Metal decodes MTLPixelFormatRGBA8Unorm(_sRGB) on texture::read() into
     * semantic float4(R, G, B, A) and encodes float4(R, G, B, A) into the
     * MTLPixelFormatBGRA8Unorm(_sRGB) render target's [B, G, R, A] byte order
     * automatically. Do NOT swap .r and .b here (that double-swaps R and B!).
     * This pass performs the RGBA8 -> BGRA8 format conversion, forces opaque
     * alpha = 1.0, and uses a matching _sRGB render target view when the source
     * is RGBA8Unorm_sRGB so sRGB bytes round-trip without double-gamma crush. */
    static NSString *const kConvertSrc =
        @"#include <metal_stdlib>\n"
         "using namespace metal;\n"
         "struct VOut { float4 pos [[position]]; };\n"
         "vertex VOut vim_rgba_to_bgra_vs(uint vid [[vertex_id]]) {\n"
         "    float2 p = float2((vid == 1) ? 3.0 : -1.0, (vid == 2) ? 3.0 : -1.0);\n"
         "    VOut o; o.pos = float4(p, 0.0, 1.0); return o;\n"
         "}\n"
         "fragment float4 vim_rgba_to_bgra_fs(VOut in [[stage_in]],\n"
         "                                    texture2d<float> src [[texture(0)]],\n"
         "                                    constant uint2 &origin [[buffer(0)]]) {\n"
         "    uint2 coord = origin + uint2(in.pos.xy);\n"
         "    float4 c = src.read(coord);\n"
         "    return float4(c.r, c.g, c.b, 1.0);\n"
         "}\n";
    NSError *err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:kConvertSrc options:nil error:&err];
    if (!lib) {
        return nil;
    }
    id<MTLFunction> vs = [lib newFunctionWithName:@"vim_rgba_to_bgra_vs"];
    id<MTLFunction> fs = [lib newFunctionWithName:@"vim_rgba_to_bgra_fs"];
    id<MTLRenderPipelineState> pipe = nil;
    if (vs && fs) {
        MTLRenderPipelineDescriptor *desc = [[MTLRenderPipelineDescriptor alloc] init];
        desc.vertexFunction = vs;
        desc.fragmentFunction = fs;
        desc.colorAttachments[0].pixelFormat =
            is_srgb ? MTLPixelFormatBGRA8Unorm_sRGB : MTLPixelFormatBGRA8Unorm;
        pipe = [dev newRenderPipelineStateWithDescriptor:desc error:&err];
        [desc release];
    }
    [vs release];
    [fs release];
    [lib release];
    if (pipe) {
        if (*slot) {
            [*slot release];
        }
        *slot = pipe;
    }
    return *slot;
}

static bool vim_slot_ensure_surface(VIMSurfaceSlot *slot, id<MTLDevice> dev,
                                    uint32_t w, uint32_t h)
{
    if (slot->surface && slot->texture && slot->srgb_texture &&
        slot->device == dev && slot->width == w && slot->height == h) {
        return true;
    }
    if (slot->srgb_texture) {
        [slot->srgb_texture release];
        slot->srgb_texture = nil;
    }
    if (slot->texture) {
        [slot->texture release];
        slot->texture = nil;
    }
    if (slot->surface) {
        CFRelease(slot->surface);
        slot->surface = NULL;
    }
    slot->device = nil;
    slot->width = slot->height = 0;

    NSUInteger align = [dev minimumLinearTextureAlignmentForPixelFormat:MTLPixelFormatBGRA8Unorm];
    if (align < 64) {
        align = 64;
    }
    uint32_t bpr = (uint32_t)(((size_t)w * 4u + align - 1u) & ~(align - 1u));
    uint64_t alloc_size = (uint64_t)bpr * (uint64_t)h;
    if (alloc_size == 0 || alloc_size > UINT32_MAX) {
        return false;
    }
    int32_t width_i = (int32_t)w;
    int32_t height_i = (int32_t)h;
    int32_t bpe_i = 4;
    int32_t bpr_i = (int32_t)bpr;
    int32_t size_i = (int32_t)alloc_size;
    int32_t fmt_i = 0x42475241; /* 'BGRA' */

    CFTypeRef keys[6] = {
        kIOSurfaceWidth,
        kIOSurfaceHeight,
        kIOSurfaceBytesPerElement,
        kIOSurfaceBytesPerRow,
        kIOSurfaceAllocSize,
        kIOSurfacePixelFormat,
    };
    CFNumberRef vals[6] = {
        CFNumberCreate(NULL, kCFNumberSInt32Type, &width_i),
        CFNumberCreate(NULL, kCFNumberSInt32Type, &height_i),
        CFNumberCreate(NULL, kCFNumberSInt32Type, &bpe_i),
        CFNumberCreate(NULL, kCFNumberSInt32Type, &bpr_i),
        CFNumberCreate(NULL, kCFNumberSInt32Type, &size_i),
        CFNumberCreate(NULL, kCFNumberSInt32Type, &fmt_i),
    };
    CFDictionaryRef props = CFDictionaryCreate(
        NULL, keys, (const void **)vals, 6,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    for (int i = 0; i < 6; i++) {
        if (vals[i]) {
            CFRelease(vals[i]);
        }
    }
    if (!props) {
        return false;
    }
    IOSurfaceRef surf = IOSurfaceCreate(props);
    CFRelease(props);
    if (!surf) {
        return false;
    }

    MTLTextureDescriptor *desc = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                     width:w
                                    height:h
                                 mipmapped:NO];
    desc.storageMode = MTLStorageModeShared;
    desc.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget |
                 MTLTextureUsagePixelFormatView;
    id<MTLTexture> tex = [dev newTextureWithDescriptor:desc iosurface:surf plane:0];
    if (!tex) {
        CFRelease(surf);
        return false;
    }
    id<MTLTexture> srgb_tex = [tex newTextureViewWithPixelFormat:MTLPixelFormatBGRA8Unorm_sRGB];
    if (!srgb_tex) {
        [tex release];
        CFRelease(surf);
        return false;
    }

    slot->surface = surf;
    slot->texture = tex;
    slot->srgb_texture = srgb_tex;
    slot->device = dev;
    slot->width = w;
    slot->height = h;
    return true;
}

bool vim_metal_encode_scanout(void *mtl_command_buffer,
                              void *mtl_src_texture,
                              uint32_t x, uint32_t y,
                              uint32_t w, uint32_t h,
                              void *mtl_dst_bgra_unorm,
                              void *mtl_dst_bgra_srgb)
{
    if (!mtl_command_buffer || !mtl_src_texture || w == 0 || h == 0) {
        return false;
    }
    @autoreleasepool {
        id<MTLCommandBuffer> cmd = (id<MTLCommandBuffer>)mtl_command_buffer;
        id<MTLTexture> src_tex = (id<MTLTexture>)mtl_src_texture;
        if (x > src_tex.width || y > src_tex.height ||
            w > src_tex.width - x || h > src_tex.height - y) {
            return false;
        }
        MTLPixelFormat fmt = src_tex.pixelFormat;
        bool is_bgra = (fmt == MTLPixelFormatBGRA8Unorm || fmt == MTLPixelFormatBGRA8Unorm_sRGB);
        bool is_rgba = (fmt == MTLPixelFormatRGBA8Unorm || fmt == MTLPixelFormatRGBA8Unorm_sRGB);
        if (!is_bgra && !is_rgba) {
            return false;
        }
        bool is_srgb = (fmt == MTLPixelFormatBGRA8Unorm_sRGB ||
                        fmt == MTLPixelFormatRGBA8Unorm_sRGB);
        id<MTLTexture> dst_tex =
            (id<MTLTexture>)(is_srgb ? mtl_dst_bgra_srgb : mtl_dst_bgra_unorm);
        MTLPixelFormat expected_dst_fmt =
            is_srgb ? MTLPixelFormatBGRA8Unorm_sRGB : MTLPixelFormatBGRA8Unorm;
        if (!dst_tex || dst_tex.pixelFormat != expected_dst_fmt ||
            dst_tex.width != w || dst_tex.height != h) {
            return false;
        }
        if (is_bgra) {
            id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
            if (!blit) {
                return false;
            }
            [blit copyFromTexture:src_tex
                      sourceSlice:0
                      sourceLevel:0
                     sourceOrigin:MTLOriginMake(x, y, 0)
                       sourceSize:MTLSizeMake(w, h, 1)
                        toTexture:dst_tex
                 destinationSlice:0
                 destinationLevel:0
                destinationOrigin:MTLOriginMake(0, 0, 0)];
            [blit endEncoding];
            return true;
        }
        id<MTLDevice> dev = src_tex.device;
        if (!vim_ensure_metal_queue(dev)) {
            return false;
        }
        id<MTLRenderPipelineState> pipe = vim_ensure_rgba_to_bgra_pipeline(dev, is_srgb);
        if (!pipe) {
            return false;
        }
        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
        rpd.colorAttachments[0].texture = dst_tex;
        rpd.colorAttachments[0].loadAction = MTLLoadActionDontCare;
        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
        id<MTLRenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rpd];
        if (!enc) {
            return false;
        }
        uint32_t origin[2] = { x, y };
        [enc setRenderPipelineState:pipe];
        [enc setFragmentTexture:src_tex atIndex:0];
        [enc setFragmentBytes:origin length:sizeof(origin) atIndex:0];
        [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [enc endEncoding];
        return true;
    }
}

void vim_metal_surface_bump_generation(void)
{
    pthread_mutex_lock(&g_surf_lock);
    if (g_generation != 0) {
        g_generation++;
        g_next_ticket = 0;
    }
    pthread_mutex_unlock(&g_surf_lock);
}

bool vim_metal_surface_submit(void *mtl_texture,
                              uint32_t x, uint32_t y,
                              uint32_t w, uint32_t h,
                              vim_metal_surface_release_cb release_cb,
                              void *release_opaque,
                              bool *out_busy)
{
    if (out_busy) {
        *out_busy = false;
    }
    if (!mtl_texture || w < 320 || h < 200 || w > 8192 || h > 8192) {
        return false;
    }
    @autoreleasepool {
        id<MTLTexture> src_tex = (id<MTLTexture>)mtl_texture;
        if (x > src_tex.width || y > src_tex.height ||
            w > src_tex.width - x || h > src_tex.height - y) {
            return false;
        }
        MTLPixelFormat fmt = src_tex.pixelFormat;
        bool is_bgra = (fmt == MTLPixelFormatBGRA8Unorm || fmt == MTLPixelFormatBGRA8Unorm_sRGB);
        bool is_rgba = (fmt == MTLPixelFormatRGBA8Unorm || fmt == MTLPixelFormatRGBA8Unorm_sRGB);
        if (!is_bgra && !is_rgba) {
            return false;
        }
        bool is_srgb = (fmt == MTLPixelFormatBGRA8Unorm_sRGB ||
                        fmt == MTLPixelFormatRGBA8Unorm_sRGB);
        id<MTLDevice> dev = src_tex.device;
        if (!vim_ensure_metal_queue(dev)) {
            return false;
        }
        if (is_rgba && !vim_ensure_rgba_to_bgra_pipeline(dev, is_srgb)) {
            return false;
        }

        pthread_mutex_lock(&g_surf_lock);
        if (!vim_surface_ensure_connected_locked()) {
            pthread_mutex_unlock(&g_surf_lock);
            return false;
        }
        g_release_cb = release_cb;
        g_release_opaque = release_opaque;

        /* Prefer an already-sized free slot to avoid IOSurface churn. */
        int chosen = -1;
        for (int i = 0; i < (int)VIM_SURFACE_SLOT_COUNT; i++) {
            if (!g_slots[i].in_flight &&
                g_slots[i].surface && g_slots[i].width == w &&
                g_slots[i].height == h && g_slots[i].device == dev) {
                chosen = i;
                break;
            }
        }
        if (chosen < 0) {
            for (int i = 0; i < (int)VIM_SURFACE_SLOT_COUNT; i++) {
                if (!g_slots[i].in_flight) {
                    chosen = i;
                    break;
                }
            }
        }
        if (chosen < 0) {
            pthread_mutex_unlock(&g_surf_lock);
            if (out_busy) {
                *out_busy = true;
            }
            return false;
        }

        VIMSurfaceSlot *slot = &g_slots[chosen];
        if (!vim_slot_ensure_surface(slot, dev, w, h)) {
            pthread_mutex_unlock(&g_surf_lock);
            return false;
        }

        mach_port_t reply = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply) != KERN_SUCCESS ||
            mach_port_move_member(mach_task_self(), reply, g_port_set) != KERN_SUCCESS) {
            if (reply != MACH_PORT_NULL) {
                mach_port_mod_refs(mach_task_self(), reply,
                                   MACH_PORT_RIGHT_RECEIVE, -1);
            }
            pthread_mutex_unlock(&g_surf_lock);
            return false;
        }

        uint64_t gen = g_generation;
        uint64_t ticket = ++g_next_ticket;
        mach_port_t dest = g_dest_port;
        slot->reply_port = reply;
        slot->generation = gen;
        slot->ticket = ticket;
        slot->submitted_ns = vim_monotonic_ns();
        slot->in_flight = true;

        IOSurfaceRef retained_surf = (IOSurfaceRef)CFRetain(slot->surface);
        id<MTLTexture> target_tex = is_srgb ? slot->srgb_texture : slot->texture;
        void *retained_dst = (void *)[target_tex retain];
        pthread_mutex_unlock(&g_surf_lock);

        id<MTLCommandBuffer> cmd = [g_cached_queue commandBuffer];
        bool encoded = cmd && vim_metal_encode_scanout(
            cmd, src_tex, x, y, w, h,
            is_srgb ? NULL : retained_dst,
            is_srgb ? retained_dst : NULL);

        if (!encoded) {
            CFRelease(retained_surf);
            [(id<MTLTexture>)retained_dst release];
            pthread_mutex_lock(&g_surf_lock);
            if (slot->reply_port == reply) {
                slot->reply_port = MACH_PORT_NULL;
                slot->in_flight = false;
                mach_port_mod_refs(mach_task_self(), reply,
                                   MACH_PORT_RIGHT_RECEIVE, -1);
            }
            pthread_mutex_unlock(&g_surf_lock);
            return false;
        }

        void *retained_src = (void *)[src_tex retain];
        uint32_t slot_idx = (uint32_t)chosen;
        [cmd addCompletedHandler:^(id<MTLCommandBuffer> finished) {
            @autoreleasepool {
                [(id<MTLTexture>)retained_src release];
                [(id<MTLTexture>)retained_dst release];
                bool sent = false;
                bool dest_dead = false;
                if (finished.status == MTLCommandBufferStatusCompleted) {
                    bool still_current = false;
                    pthread_mutex_lock(&g_surf_lock);
                    still_current = (g_generation == gen && g_dest_port == dest &&
                                     dest != MACH_PORT_NULL);
                    pthread_mutex_unlock(&g_surf_lock);
                    if (still_current) {
                        kern_return_t kr = vim_surface_frame_send(
                            dest, reply, retained_surf, gen, ticket,
                            slot_idx, w, h, 50);
                        sent = (kr == KERN_SUCCESS);
                        if (kr == MACH_SEND_INVALID_DEST) {
                            dest_dead = true;
                        }
                    }
                }
                CFRelease(retained_surf);
                if (!sent) {
                    vim_metal_surface_release_cb cb = NULL;
                    void *cb_opaque = NULL;
                    pthread_mutex_lock(&g_surf_lock);
                    if (dest_dead && g_dest_port == dest &&
                        dest != MACH_PORT_NULL) {
                        mach_port_deallocate(mach_task_self(), g_dest_port);
                        g_dest_port = MACH_PORT_NULL;
                        g_surf_disabled = true;
                    }
                    VIMSurfaceSlot *s = &g_slots[slot_idx];
                    if (s->in_flight && s->reply_port == reply) {
                        s->reply_port = MACH_PORT_NULL;
                        s->in_flight = false;
                        cb = g_release_cb;
                        cb_opaque = g_release_opaque;
                        mach_port_mod_refs(mach_task_self(), reply,
                                           MACH_PORT_RIGHT_RECEIVE, -1);
                    }
                    pthread_mutex_unlock(&g_surf_lock);
                    if (cb) {
                        cb(cb_opaque, 0);
                    }
                }
            }
        }];
        [cmd commit];
        return true;
    }
}

static void vim_swizzle_rgba_to_bgra(uint8_t *dst, uint32_t w, uint32_t h, uint32_t dst_stride)
{
#if defined(__aarch64__)
    static const uint8_t kPerm[16] = {
        2, 1, 0, 3,  6, 5, 4, 7,
        10, 9, 8, 11, 14, 13, 12, 15
    };
    static const uint8_t kAlpha[16] = {
        0, 0, 0, 0xFF, 0, 0, 0, 0xFF,
        0, 0, 0, 0xFF, 0, 0, 0, 0xFF
    };
    uint8x16_t perm = vld1q_u8(kPerm);
    uint8x16_t alpha_ff = vld1q_u8(kAlpha);
#endif
    uint8_t *row = dst;
    for (uint32_t ry = 0; ry < h; ry++) {
        uint8_t *p = row;
        uint32_t rx = 0;
#if defined(__aarch64__)
        for (; rx + 4 <= w; rx += 4, p += 16) {
            uint8x16_t v = vld1q_u8(p);
            vst1q_u8(p, vorrq_u8(vqtbl1q_u8(v, perm), alpha_ff));
        }
#endif
        for (; rx < w; rx++, p += 4) {
            uint8_t r = p[0];
            p[0] = p[2];
            p[2] = r;
            p[3] = 0xFF;
        }
        row += dst_stride;
    }
}

bool vim_metal_texture_copy_bgra(void *mtl_texture,
                                 uint32_t x, uint32_t y,
                                 uint32_t w, uint32_t h,
                                 void *dst, uint32_t dst_stride)
{
    if (!mtl_texture || !dst || w == 0 || h == 0 ||
        w > UINT32_MAX / 4u || dst_stride < w * 4u) {
        return false;
    }
    @autoreleasepool {
        id<MTLTexture> tex = (id<MTLTexture>)mtl_texture;
        if (x > tex.width || y > tex.height ||
            w > tex.width - x || h > tex.height - y) {
            return false;
        }
        MTLPixelFormat fmt = tex.pixelFormat;
        bool is_bgra = (fmt == MTLPixelFormatBGRA8Unorm || fmt == MTLPixelFormatBGRA8Unorm_sRGB);
        bool is_rgba = (fmt == MTLPixelFormatRGBA8Unorm || fmt == MTLPixelFormatRGBA8Unorm_sRGB);
        if (!is_bgra && !is_rgba) {
            return false;
        }
        MTLRegion region = MTLRegionMake2D(x, y, w, h);
        if (tex.storageMode == MTLStorageModeShared) {
            [tex getBytes:dst bytesPerRow:dst_stride fromRegion:region mipmapLevel:0];
        } else {
            id<MTLDevice> dev = tex.device;
            if (!vim_ensure_metal_queue(dev)) {
                return false;
            }
            if (!g_cached_staging || g_cached_w != w || g_cached_h != h ||
                g_cached_fmt != fmt) {
                if (g_cached_staging) {
                    [g_cached_staging release];
                    g_cached_staging = nil;
                }
                MTLTextureDescriptor *desc = [MTLTextureDescriptor
                    texture2DDescriptorWithPixelFormat:fmt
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
                g_cached_fmt = fmt;
            }
            id<MTLCommandBuffer> cmd = [g_cached_queue commandBuffer];
            id<MTLBlitCommandEncoder> blit = cmd ? [cmd blitCommandEncoder] : nil;
            if (!blit) {
                return false;
            }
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
            if (cmd.status != MTLCommandBufferStatusCompleted) {
                return false;
            }
            [g_cached_staging getBytes:dst
                           bytesPerRow:dst_stride
                            fromRegion:MTLRegionMake2D(0, 0, w, h)
                           mipmapLevel:0];
        }
        /* Raw getBytes: reads memory bytes verbatim without channel conversion.
         * VIMMetalView expects BGRA8, so byte-swap R/B when the scanout is RGBA8. */
        if (is_rgba) {
            vim_swizzle_rgba_to_bgra((uint8_t *)dst, w, h, dst_stride);
        }
        return true;
    }
}
