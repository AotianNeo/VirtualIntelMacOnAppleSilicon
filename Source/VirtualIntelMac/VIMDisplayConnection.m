#import "VIMLocalization.h"
#import "VIMDisplayConnection.h"
#import "VIMMetalView.h"
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#include <sys/socket.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <servers/bootstrap.h>
#include "../vendor/qemu/hw/display/apple-gfx-app-wire.h"
#include "../PassthroughOpenGL/display-surface-message.h"

typedef AppleGFXAppMessage VIMDisplayMessage;
_Static_assert(sizeof(VIMDisplayMessage) == 32, "Display wire ABI");
static const uint32_t VIMDisplayMagic = APPLE_GFX_APP_MAGIC;
static const NSUInteger VIMSurfaceSlotCount = 4;

@interface VIMCachedSurfaceSlot : NSObject
@property(nonatomic) IOSurfaceRef surface;
@property(nonatomic, strong) id<MTLTexture> texture;
@property(nonatomic) uint64_t generation;
@property(nonatomic) uint32_t width;
@property(nonatomic) uint32_t height;
@end

@implementation VIMCachedSurfaceSlot
- (void)dealloc {
    if (_surface) {
        CFRelease(_surface);
        _surface = NULL;
    }
}
@end
static BOOL VIMTransfer(int fd, void *bytes, size_t length, BOOL writing) {
    uint8_t *cursor = bytes;
    while (length) {
        ssize_t n = writing ? write(fd, cursor, length) : read(fd, cursor, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return NO;
        cursor += n; length -= n;
    }
    return YES;
}
static NSError *VIMDisplayError(NSString *message) {
    return [NSError errorWithDomain:@"VirtualIntelMac.Display" code:3
        userInfo:@{NSLocalizedDescriptionKey:message}];
}
@interface VIMDisplayConnection ()
@property(nonatomic) NSString *socketPath;
@property(nonatomic) NSString *directory;
@property(nonatomic) dispatch_source_t listener;
@property(nonatomic) NSLock *lock;
@property(nonatomic) int peer;
@property(atomic) BOOL stopped;
@property(nonatomic, weak) VIMMetalView *view;
@property(nonatomic, copy) void (^failure)(NSError *);
@property(nonatomic) dispatch_queue_t writer;
@property(nonatomic) NSUInteger requestedWidth;
@property(nonatomic) NSUInteger requestedHeight;
@property(nonatomic) NSUInteger requestedDensity;
@property(nonatomic) NSUInteger requestedRefreshMHz;
@property(nonatomic) BOOL hasRequestedWindowVisible;
@property(nonatomic) BOOL requestedWindowVisible;
@property(nonatomic) BOOL requestedWindowFocused;
@property(nonatomic) uint32_t requestedHostHz;
@property(nonatomic) uint32_t powerEpoch;
@property(nonatomic) dispatch_source_t surfaceListener;
@property(nonatomic) dispatch_source_t surfaceProcessMonitor;
@property(nonatomic) NSString *surfaceServiceName;
@property(nonatomic) mach_port_t surfaceReceivePort;
@property(atomic) pid_t surfaceRendererPID;
@property(atomic) pid_t acceptedPeerPID;
@property(nonatomic) uint64_t surfaceGeneration;
@property(nonatomic) uint64_t surfaceTicket;
@property(nonatomic) NSUInteger surfaceEndpointEpoch;
@property(nonatomic) BOOL surfaceActive;
@property(nonatomic) BOOL zcSlotActive;
@property(nonatomic) NSLock *surfaceCacheLock;
@property(nonatomic) NSMutableArray<id> *surfaceSlotCache;
@property(nonatomic, strong) id<MTLDevice> surfaceMetalDevice;
@end

@implementation VIMDisplayConnection
- (nullable NSString *)createSurfacePortWithError:(NSError **)error {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    if(self.stopped)return nil;
    if(self.surfaceListener)return self.surfaceServiceName;
    mach_port_t port=MACH_PORT_NULL;
    // Own one send reference and the receive right together, even on setup
    // failure. mach_port_destruct drops exactly those two rights.
    mach_port_options_t options = { .flags = MPO_INSERT_SEND_RIGHT };
    kern_return_t kr=mach_port_construct(mach_task_self(),&options,0,&port);
    NSString *name=[@"com.aotianneo.chimeravm.surface." stringByAppendingString:NSUUID.UUID.UUIDString];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if(!kr)kr=bootstrap_register(bootstrap_port,(char *)name.UTF8String,port);
#pragma clang diagnostic pop
    if(kr){
        if(port)mach_port_destruct(mach_task_self(),port,-1,0);
        if(error)*error=VIMDisplayError(VIMLocalized(@"displayconnection.the-gpu-display-connection-could-not-be-created", @"The GPU display connection could not be created."));
        return nil;
    }
    self.surfaceServiceName=name;
    self.surfaceListener=dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV,port,0,dispatch_get_main_queue());
    if(!self.surfaceListener){
        self.surfaceServiceName=nil;
        mach_port_destruct(mach_task_self(),port,-1,0);return nil;
    }
    __weak VIMDisplayConnection *weakSelf=self;
    dispatch_source_set_event_handler(self.surfaceListener,^{[weakSelf receiveSurface:port];});
    dispatch_source_set_cancel_handler(self.surfaceListener,^{mach_port_destruct(mach_task_self(),port,-1,0);});
    [self.surfaceCacheLock lock];
    self.surfaceReceivePort=port;
    [self.surfaceCacheLock unlock];
    dispatch_resume(self.surfaceListener);
    return name;
}
- (nullable NSString *)prepareSurfaceTransportWithError:(NSError **)error {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    return [self createSurfacePortWithError:error];
}
- (void)bindSurfaceRendererPID:(pid_t)pid {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    if(self.stopped || pid<=0)return;
    if(self.surfaceRendererPID==pid && self.surfaceProcessMonitor)return;
    if(self.surfaceProcessMonitor){dispatch_source_cancel(self.surfaceProcessMonitor);self.surfaceProcessMonitor=nil;}
    self.surfaceRendererPID=pid;
    __weak VIMDisplayConnection *weakSelf=self;
    NSUInteger endpointEpoch=self.surfaceEndpointEpoch;
    self.surfaceProcessMonitor=dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC,(uintptr_t)pid,
        DISPATCH_PROC_EXIT,dispatch_get_main_queue());
    if(!self.surfaceProcessMonitor){[self disableSurfaceTransport];return;}
    dispatch_source_set_event_handler(self.surfaceProcessMonitor,^{
        VIMDisplayConnection *connection=weakSelf;
        if(connection && connection.surfaceEndpointEpoch==endpointEpoch)[connection disableSurfaceTransport];
    });
    dispatch_resume(self.surfaceProcessMonitor);
}
- (NSString *)enableSurfaceTransportForRendererPID:(pid_t)pid error:(NSError **)error {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    if(self.stopped || pid<=0 || (self.surfaceListener && self.surfaceRendererPID>0 && pid!=self.surfaceRendererPID))return nil;
    NSString *name=[self createSurfacePortWithError:error];
    if(!name)return nil;
    [self bindSurfaceRendererPID:pid];
    return self.surfaceListener?name:nil;
}
- (nullable id<MTLTexture>)textureForSlot:(uint32_t)slot generation:(uint64_t)generation
    width:(uint32_t)width height:(uint32_t)height {
    if(slot>=VIMSurfaceSlotCount || generation==0)return nil;
    id<MTLTexture> texture=nil;
    [self.surfaceCacheLock lock];
    id item=self.surfaceSlotCache[slot];
    if([item isKindOfClass:VIMCachedSurfaceSlot.class]) {
        VIMCachedSurfaceSlot *cached=item;
        if(cached.generation==generation && cached.width>=width && cached.height>=height &&
           cached.texture.width>=width && cached.texture.height>=height) {
            texture=cached.texture;
        }
    }
    [self.surfaceCacheLock unlock];
    return texture;
}
- (void)cacheSurface:(IOSurfaceRef)surface forSlot:(uint32_t)slot generation:(uint64_t)generation
    width:(uint32_t)width height:(uint32_t)height endpointEpoch:(NSUInteger)endpointEpoch {
    if(!surface || slot>=VIMSurfaceSlotCount || generation==0)return;
    id<MTLDevice> device=self.surfaceMetalDevice;
    if(!device)return;
    NSUInteger surfW=IOSurfaceGetWidth(surface), surfH=IOSurfaceGetHeight(surface);
    if(surfW<width || surfH<height || surfW>8192 || surfH>8192 ||
       IOSurfaceGetPixelFormat(surface)!=0x42475241 || IOSurfaceGetPlaneCount(surface)!=0 ||
       IOSurfaceGetBytesPerElement(surface)!=4 || IOSurfaceGetBytesPerRow(surface)<width*4)return;
    MTLTextureDescriptor *desc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
        width:surfW height:surfH mipmapped:NO];
    desc.usage=MTLTextureUsageShaderRead;
    id<MTLTexture> texture=[device newTextureWithDescriptor:desc iosurface:surface plane:0];
    if(!texture)return;
    CFRetain(surface);
    VIMCachedSurfaceSlot *entry=[VIMCachedSurfaceSlot new];
    entry.surface=surface;entry.texture=texture;
    entry.generation=generation;entry.width=width;entry.height=height;
    [self.surfaceCacheLock lock];
    if(endpointEpoch==self.surfaceEndpointEpoch)self.surfaceSlotCache[slot]=entry;
    [self.surfaceCacheLock unlock];
}
- (void)clearSurfaceSlotCache {
    [self.surfaceCacheLock lock];
    for(NSUInteger i=0;i<VIMSurfaceSlotCount;i++)self.surfaceSlotCache[i]=NSNull.null;
    [self.surfaceCacheLock unlock];
}
- (void)drainMachSurfacePort:(mach_port_t)port {
    if(port==MACH_PORT_NULL || self.stopped)return;
    for(;;) {
        struct { struct VIMSurfaceFrameMessage message; mach_msg_max_trailer_t trailer; } packet;
        memset(&packet,0,sizeof(packet));
        [self.surfaceCacheLock lock];
        BOOL active=!self.stopped && port==self.surfaceReceivePort;
        // Both the main listener and the socket reader can drain this port.
        // Snapshot before dequeue. Retirement can happen even before lookup
        // finishes, and neither a new endpoint nor a wake owns that message.
        NSUInteger endpointEpoch=self.surfaceEndpointEpoch;
        NSUInteger displayEpoch=self.view.displayEpoch;
        pid_t expectedPID=self.surfaceRendererPID?:self.acceptedPeerPID;
        kern_return_t kr=active?mach_msg(&packet.message.header,
            MACH_RCV_MSG|MACH_RCV_TIMEOUT|MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0)|
            MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
            0,sizeof(packet),port,0,MACH_PORT_NULL):MACH_RCV_TIMED_OUT;
        [self.surfaceCacheLock unlock];
        if(kr==MACH_RCV_TIMED_OUT)break;
        if(kr) {
            if(kr==MACH_RCV_TOO_LARGE) {
                dispatch_async(dispatch_get_main_queue(),^{
                    if(endpointEpoch==self.surfaceEndpointEpoch)[self disableSurfaceTransport];
                });
            }
            break;
        }
        struct VIMSurfaceFrameMessage *m=&packet.message;
        mach_msg_audit_trailer_t *t=(void *)((char *)&packet+round_msg(m->header.msgh_size));
        BOOL trailerValid=m->header.msgh_size<=sizeof(*m) &&
            t->msgh_trailer_type==MACH_MSG_TRAILER_FORMAT_0 &&
            t->msgh_trailer_size>=sizeof(*t) &&
            audit_token_to_euid(t->msgh_audit)==geteuid() &&
            expectedPID>0 && audit_token_to_pid(t->msgh_audit)==expectedPID;
        if(trailerValid && m->header.msgh_id==VIM_SURFACE_SLOT_MESSAGE &&
           m->header.msgh_size==sizeof(AppleGFXAppSurfaceSlotMachMessage) &&
           (m->header.msgh_bits&MACH_MSGH_BITS_COMPLEX) && m->body.msgh_descriptor_count==1 &&
           m->surface.type==MACH_MSG_PORT_DESCRIPTOR && m->surface.disposition==MACH_MSG_TYPE_PORT_SEND &&
           MACH_MSGH_BITS_REMOTE(m->header.msgh_bits)==0 &&
           m->version==2 && m->generation>=1 && m->slot<VIMSurfaceSlotCount &&
           m->width>=320 && m->height>=200 && m->width<=8192 && m->height<=8192) {
            IOSurfaceRef surface=IOSurfaceLookupFromMachPort(m->surface.name);
            mach_port_deallocate(mach_task_self(),m->surface.name);
            if(surface) {
                [self cacheSurface:surface forSlot:m->slot generation:m->generation
                             width:m->width height:m->height endpointEpoch:endpointEpoch];
                CFRelease(surface);
            }
            continue;
        }
        if(trailerValid && m->header.msgh_id==VIM_SURFACE_FRAME_MESSAGE &&
           m->header.msgh_size==sizeof(*m) &&
           (m->header.msgh_bits&MACH_MSGH_BITS_COMPLEX) && m->body.msgh_descriptor_count==1 &&
           m->surface.type==MACH_MSG_PORT_DESCRIPTOR && m->surface.disposition==MACH_MSG_TYPE_PORT_SEND &&
           MACH_MSGH_BITS_REMOTE(m->header.msgh_bits)==MACH_MSG_TYPE_PORT_SEND_ONCE &&
           m->version==1 && m->generation && m->ticket && m->slot<3 &&
           m->width>=320 && m->height>=200 && m->width<=8192 && m->height<=8192) {
            IOSurfaceRef surface=IOSurfaceLookupFromMachPort(m->surface.name);
            mach_port_deallocate(mach_task_self(),m->surface.name);
            if(surface) {
                __block struct VIMSurfaceFrameMessage frameCopy=*m;
                dispatch_async(dispatch_get_main_queue(),^{
                    VIMMetalView *view=self.view;
                    if(self.stopped || !view || endpointEpoch!=self.surfaceEndpointEpoch ||
                       displayEpoch!=view.displayEpoch || frameCopy.generation<self.surfaceGeneration ||
                       (frameCopy.generation==self.surfaceGeneration && frameCopy.ticket<=self.surfaceTicket)) {
                        CFRelease(surface);VIMSurfaceFrameRelease(&frameCopy,VIMSurfaceSkipped,0);return;
                    }
                    self.surfaceGeneration=frameCopy.generation;self.surfaceTicket=frameCopy.ticket;
                    [view presentSurface:surface width:frameCopy.width height:frameCopy.height completion:^(BOOL completed){
                        if(completed && !self.stopped && endpointEpoch==self.surfaceEndpointEpoch)self.surfaceActive=YES;
                        VIMSurfaceFrameRelease(&frameCopy,completed?VIMSurfaceGPUCompleted:VIMSurfaceSkipped,0);
                    }];
                    CFRelease(surface);
                });
            } else {
                struct VIMSurfaceFrameMessage frameCopy=*m;
                VIMSurfaceFrameRelease(&frameCopy,VIMSurfaceSkipped,0);
            }
            continue;
        }
        mach_msg_destroy(&m->header);
    }
}
- (void)receiveSurface:(mach_port_t)port {
    if(self.stopped)return;
    [self drainMachSurfacePort:port];
}
- (void)disableSurfaceTransport {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    [self.surfaceCacheLock lock];
    self.surfaceReceivePort=MACH_PORT_NULL;
    self.surfaceEndpointEpoch++;
    [self.surfaceCacheLock unlock];
    if(self.surfaceListener){dispatch_source_cancel(self.surfaceListener);self.surfaceListener=nil;}
    if(self.surfaceProcessMonitor){dispatch_source_cancel(self.surfaceProcessMonitor);self.surfaceProcessMonitor=nil;}
    self.surfaceActive=NO;self.zcSlotActive=NO;
    self.surfaceGeneration=0;self.surfaceTicket=0;self.surfaceRendererPID=0;self.surfaceServiceName=nil;
    [self clearSurfaceSlotCache];
    [self.view invalidatePresentation];
}
- (instancetype)initWithView:(VIMMetalView *)view failure:(void (^)(NSError *))failure error:(NSError **)error {
    NSAssert(NSThread.isMainThread, @"Main-thread lifecycle");
    if (!(self = [super init])) return nil;
    _peer = -1; _lock = [NSLock new]; _view = view; _failure = [failure copy];
    _surfaceMetalDevice = view.device;
    _surfaceCacheLock = [NSLock new];
    _surfaceSlotCache = [NSMutableArray arrayWithCapacity:VIMSurfaceSlotCount];
    for(NSUInteger i=0;i<VIMSurfaceSlotCount;i++)[_surfaceSlotCache addObject:NSNull.null];
    _requestedWindowVisible = YES;
    _requestedWindowFocused = YES;
    _writer = dispatch_queue_create("com.aotianneo.chimeravm.display.requests",
        dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0));
    // Short path avoids sockaddr_un's 104-byte limit even with long home paths.
    char directory[] = "/tmp/vim-display.XXXXXX";
    if (!mkdtemp(directory)) {
        if (error) *error = VIMDisplayError(VIMLocalized(@"displayconnection.could-not-create-a-private-display-connection", @"Could not create a private display connection."));
        return nil;
    }
    _directory = @(directory); _socketPath = [_directory stringByAppendingPathComponent:@"display"];
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un address = {.sun_family=AF_UNIX};
    strlcpy(address.sun_path, _socketPath.fileSystemRepresentation, sizeof(address.sun_path));
    if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof(address)) || listen(fd, 1)) {
        if (fd >= 0) close(fd);
        unlink(_socketPath.fileSystemRepresentation); rmdir(directory);
        if (error) *error = VIMDisplayError(VIMLocalized(@"displayconnection.could-not-listen-for-the-guest-display", @"Could not listen for the guest display."));
        return nil;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    _listener = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, fd, 0,
        dispatch_get_main_queue());
    __weak VIMDisplayConnection *weakSelf = self;
    dispatch_source_set_event_handler(_listener, ^{ [weakSelf acceptFrom:fd]; });
    dispatch_source_set_cancel_handler(_listener, ^{ close(fd); });
    dispatch_resume(_listener);
    return self;
}
- (void)acceptFrom:(int)listener {
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) return;
    uid_t uid; gid_t gid;
    if (getpeereid(fd, &uid, &gid) || uid != getuid()) { close(fd); return; }
    pid_t peerPID = 0; socklen_t peerLen = sizeof(peerPID);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &peerLen) == 0 && peerPID > 0) {
        self.acceptedPeerPID = peerPID;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, 0);
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    struct timeval sendTimeout = {.tv_sec=2};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, sizeof(sendTimeout));
    [self.lock lock];
    if (self.stopped || self.peer >= 0) { [self.lock unlock]; close(fd); return; }
    self.peer = fd; [self.lock unlock];
    dispatch_source_cancel(self.listener); self.listener = nil;
    unlink(self.socketPath.fileSystemRepresentation);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0), ^{
        NSError *failure = [self receiveFrames:fd];
        [self.lock lock];
        self.peer = -1; close(fd); BOOL stopped = self.stopped;
        [self.lock unlock];
        if (!stopped) dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.stopped) { [self stop]; self.failure(failure); }
        });
    });
}
- (NSError *)receiveFrames:(int)fd {
    struct timeval handshakeTimeout = {.tv_sec=30};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &handshakeTimeout, sizeof(handshakeTimeout));
    VIMDisplayMessage hello = {0};
    // Room for multiple descriptors so malformed peers cannot leak received FDs.
    char control[CMSG_SPACE(sizeof(int) * 8)] = {0};
    struct iovec iov = {&hello, sizeof(hello)};
    struct msghdr message = {.msg_iov=&iov, .msg_iovlen=1,
        .msg_control=control, .msg_controllen=sizeof(control)};
    ssize_t n;
    do { n = recvmsg(fd, &message, 0); } while (n < 0 && errno == EINTR);
    int frameFD = -1; unsigned descriptors = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&message); n > 0 && c; c = CMSG_NXTHDR(&message,c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) continue;
        size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        int *fds = (int *)CMSG_DATA(c);
        for (size_t i=0; i<count; i++) {
            if (++descriptors == 1) frameFD = fds[i]; else close(fds[i]);
        }
    }
    BOOL valid = n > 0 && !(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) && descriptors == 1;
    if (valid && (size_t)n < sizeof(hello)) valid = VIMTransfer(fd, (char *)&hello+n, sizeof(hello)-n, NO);
    valid = valid && hello.magic == VIMDisplayMagic && hello.operation == 1 &&
        !hello.sequence && !hello.width && !hello.height && !hello.stride && !hello.reserved;
    if (!valid) {
        if (frameFD >= 0) close(frameFD);
        return VIMDisplayError(VIMLocalized(@"displayconnection.the-guest-display-sent-an-invalid-connection-header", @"The guest display sent an invalid connection header."));
    }
    // A guest may remain idle indefinitely; only the handshake has a deadline.
    struct timeval noTimeout = {0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &noTimeout, sizeof(noTimeout));
    fcntl(frameFD, F_SETFD, FD_CLOEXEC);
    __block NSError *installationError = nil;
    __block BOOL installed = NO;
    dispatch_sync(dispatch_get_main_queue(), ^{
        VIMMetalView *view = self.view;
        if (!self.stopped && view) installed = [view installFrameDescriptor:frameFD
            length:8192ULL*8192*4 error:&installationError];
        else close(frameFD);
    });
    if (!installed) return installationError ?: VIMDisplayError(VIMLocalized(@"displayconnection.the-guest-display-was-closed", @"The guest display was closed."));
    dispatch_async(dispatch_get_main_queue(), ^{
        // Reapply refresh before the mode so the first post-connect modeset
        // already uses the target rate on VirtIO scanout.
        if(self.requestedRefreshMHz>=24000)[self requestRefreshRateMHz:self.requestedRefreshMHz];
        if(self.requestedWidth)[self requestWidth:self.requestedWidth height:self.requestedHeight density:self.requestedDensity];
        if(self.hasRequestedWindowVisible || self.requestedHostHz)
            [self sendWindowVisible:self.requestedWindowVisible focused:self.requestedWindowFocused
                             hostHz:self.requestedHostHz inputPulse:NO];
    });
    uint64_t sequence = 0;
    VIMDisplayMessage frame;
    while (VIMTransfer(fd, &frame, sizeof(frame), NO)) {
        if(frame.magic==VIMDisplayMagic&&frame.operation==APPLE_GFX_APP_DISPLAY_POWER&&frame.sequence&&frame.sequence<=UINT32_MAX&&
           frame.width<=1&&!frame.height&&!frame.stride&&!frame.reserved) {
            VIMDisplayMessage power=frame;
            dispatch_async(dispatch_get_main_queue(),^{
                if(self.stopped||power.sequence<=self.powerEpoch)return;
                self.powerEpoch=(uint32_t)power.sequence;
                self.view.guestDisplaySleeping=power.width!=0;
            });continue;
        }
        if(frame.magic==VIMDisplayMagic && frame.operation==APPLE_GFX_APP_CURSOR_STATE && !frame.sequence &&
            frame.width<=1 && !frame.reserved) {
            NSPoint position=NSMakePoint(frame.height,frame.stride);
            dispatch_async(dispatch_get_main_queue(), ^{
                if(self.stopped)return;
                [self.view setGuestCursorVisible:frame.width!=0];
                [self.view setGuestCursorTrackedPosition:position];
            });
            continue;
        }
        if(frame.magic==VIMDisplayMagic && frame.operation==APPLE_GFX_APP_CURSOR_GLYPH && !frame.sequence && !frame.reserved &&
            !frame.width && !frame.height && !frame.stride) {
            dispatch_async(dispatch_get_main_queue(), ^{ if(!self.stopped)[self.view clearGuestCursor]; });
            continue;
        }
        if(frame.magic==VIMDisplayMagic && frame.operation==APPLE_GFX_APP_CURSOR_GLYPH && !frame.sequence && !frame.reserved &&
            frame.width && frame.width<=256 && frame.height && frame.height<=256 &&
            (frame.stride&0xffff)<frame.width && (frame.stride>>16)<frame.height) {
            NSMutableData *pixels=[NSMutableData dataWithLength:frame.width*frame.height*4];
            if(!VIMTransfer(fd,pixels.mutableBytes,pixels.length,NO))break;
            dispatch_async(dispatch_get_main_queue(), ^{
                if(!self.stopped)[self.view setGuestCursorPixels:pixels width:frame.width height:frame.height
                    hotspot:NSMakePoint(frame.stride&0xffff,frame.stride>>16)];
            });
            continue;
        }
        if(frame.magic==VIMDisplayMagic && frame.operation==APPLE_GFX_APP_VSYNC_ARM && !frame.sequence &&
           frame.width<=1 && (frame.height==0 || (frame.height>=24 && frame.height<=240)) &&
           !frame.stride && !frame.reserved) {
            BOOL armed=(frame.width!=0);
            uint32_t targetHz=frame.height;
            dispatch_async(dispatch_get_main_queue(), ^{
                if(!self.stopped)[self.view setVsyncArmed:armed targetHz:targetHz];
            });
            continue;
        }
        if(frame.magic==VIMDisplayMagic && frame.operation==APPLE_GFX_APP_COMPUTE_STATE && !frame.sequence &&
           frame.width<=1 && !frame.height && !frame.stride && !frame.reserved) {
            BOOL active=(frame.width!=0);
            dispatch_async(dispatch_get_main_queue(), ^{
                if(!self.stopped && self.computeStateHandler)self.computeStateHandler(active);
            });
            continue;
        }
        if(frame.magic==VIMDisplayMagic && frame.operation==APPLE_GFX_APP_IOSURFACE_SLOT) {
            if(frame.width==0 && frame.height==0 && frame.stride==0 && frame.reserved==0) {
                if(frame.sequence>sequence)sequence=frame.sequence;
                dispatch_async(dispatch_get_main_queue(), ^{
                    if(!self.stopped)self.zcSlotActive=NO;
                });
                continue;
            }
            if(frame.sequence<=sequence || frame.width<320 || frame.width>8192 ||
               frame.height<200 || frame.height>8192 || frame.stride>=VIMSurfaceSlotCount || !frame.reserved)
                return VIMDisplayError(VIMLocalized(@"displayconnection.the-guest-display-sent-an-invalid-frame", @"The guest display sent an invalid frame."));
            sequence = frame.sequence;
            uint32_t slot = frame.stride, generation = frame.reserved;
            NSUInteger displayEpoch=self.view.displayEpoch;
            id<MTLTexture> cachedTexture = [self textureForSlot:slot generation:generation width:frame.width height:frame.height];
            if(!cachedTexture) {
                [self.surfaceCacheLock lock];
                mach_port_t port = self.surfaceReceivePort;
                [self.surfaceCacheLock unlock];
                if(port != MACH_PORT_NULL) {
                    [self drainMachSurfacePort:port];
                    cachedTexture = [self textureForSlot:slot generation:generation width:frame.width height:frame.height];
                }
            }
            dispatch_semaphore_t completed = dispatch_semaphore_create(0);
            dispatch_async(dispatch_get_main_queue(), ^{
                VIMMetalView *view = self.view;
                if(self.stopped || !view || !cachedTexture || displayEpoch!=view.displayEpoch) { dispatch_semaphore_signal(completed); return; }
                self.zcSlotActive = YES;
                [view presentTexture:cachedTexture width:frame.width height:frame.height completion:^(BOOL presented) {
                    (void)presented;
                    dispatch_semaphore_signal(completed);
                }];
            });
            dispatch_semaphore_wait(completed, DISPATCH_TIME_FOREVER);
            VIMDisplayMessage ack = {.magic=VIMDisplayMagic, .operation=APPLE_GFX_APP_ACK, .sequence=sequence};
            if (![self sendMessage:ack]) break;
            continue;
        }
        if (frame.magic != VIMDisplayMagic || (frame.operation != APPLE_GFX_APP_FRAME && frame.operation != APPLE_GFX_APP_POWER_FRAME) ||
            frame.sequence <= sequence || (frame.operation==APPLE_GFX_APP_FRAME&&frame.reserved) || frame.width < 320 || frame.width > 8192 ||
            frame.height < 200 || frame.height > 8192 || frame.stride < frame.width*4 ||
            frame.stride % 256 || frame.stride > (8192ULL*8192*4)/frame.height)
            return VIMDisplayError(VIMLocalized(@"displayconnection.the-guest-display-sent-an-invalid-frame", @"The guest display sent an invalid frame."));
        sequence = frame.sequence;
        NSUInteger displayEpoch = self.view.displayEpoch;
        dispatch_semaphore_t completed = dispatch_semaphore_create(0);
        dispatch_async(dispatch_get_main_queue(), ^{
            VIMMetalView *view = self.view;
            BOOL current=frame.operation==APPLE_GFX_APP_FRAME?self.powerEpoch==0:frame.reserved==self.powerEpoch;
            if (self.stopped || !view || !current || displayEpoch != view.displayEpoch) { dispatch_semaphore_signal(completed); return; }
            self.zcSlotActive = NO;
            if (self.surfaceActive) {
                if (!self.surfaceAllowsSoftwareFallback) { dispatch_semaphore_signal(completed); return; }
                self.surfaceActive = NO;
            }
            [view presentWidth:frame.width height:frame.height stride:frame.stride completion:^(__unused BOOL presented) {
                dispatch_semaphore_signal(completed);
            }];
        });
        dispatch_semaphore_wait(completed, DISPATCH_TIME_FOREVER);
        VIMDisplayMessage ack = {.magic=VIMDisplayMagic, .operation=APPLE_GFX_APP_ACK, .sequence=sequence};
        if (![self sendMessage:ack]) break;
    }
    return VIMDisplayError(VIMLocalized(@"displayconnection.the-guest-display-connection-ended", @"The guest display connection ended."));
}
- (BOOL)sendMessage:(VIMDisplayMessage)message {
    // Lock covers short writes and close. No main-thread caller performs I/O.
    [self.lock lock];
    BOOL sent=!self.stopped && self.peer>=0 && VIMTransfer(self.peer,&message,sizeof(message),YES);
    if(!sent && self.peer>=0)shutdown(self.peer,SHUT_RDWR);
    [self.lock unlock];return sent;
}
- (void)requestWidth:(NSUInteger)width height:(NSUInteger)height density:(NSUInteger)density {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    if(width<320||height<200||width>8192||height>8192||self.stopped)return;
    self.requestedWidth=width;self.requestedHeight=height;self.requestedDensity=density;
    dispatch_async(self.writer, ^{
        [self.lock lock];BOOL connected=self.peer>=0;[self.lock unlock];
        if(!connected)return;
        // The SVGA reader uses the otherwise unused mode-request stride for
        // logical density. PVG still receives zero and owns only pixel size.
        VIMDisplayMessage message={.magic=VIMDisplayMagic,.operation=APPLE_GFX_APP_SET_MODE,.width=(uint32_t)width,.height=(uint32_t)height,.stride=(uint32_t)density};
        [self sendMessage:message];
    });
}
- (NSDictionary *)refreshDiagnostics {
    return @{
        @"PreferredRefreshRate": @(self.preferredRefreshRate),
        @"AdaptiveRefresh": @(self.adaptiveRefresh),
        @"RequestedRefreshMHz": @(self.requestedRefreshMHz),
        @"RequestedHostHz": @(self.requestedHostHz),
        @"SurfaceActive": @(self.surfaceActive),
        @"ZeroCopySlotActive": @(self.zcSlotActive),
        @"SurfaceAllowsSoftwareFallback": @(self.surfaceAllowsSoftwareFallback),
    };
}
- (void)requestRefreshRateMHz:(NSUInteger)refreshMHz {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    if(refreshMHz<24000||refreshMHz>240000||self.stopped)return;
    self.requestedRefreshMHz=refreshMHz;
    self.preferredRefreshRate=(NSInteger)((refreshMHz+500)/1000);
    uint32_t hostHz=(uint32_t)((refreshMHz+500)/1000);
    if(self.hasRequestedWindowVisible)
        [self requestWindowVisible:self.requestedWindowVisible focused:self.requestedWindowFocused
                            hostHz:hostHz inputPulse:NO];
    else
        self.requestedHostHz=hostHz;
    // Also notify QEMU backends that listen for APPLE_GFX_APP_SET_REFRESH (op 10),
    // i.e. VirtIO-GPU/Neptune vim-display.c, without sending an unknown opcode to legacy SVGA3D.
    if(self.surfaceAllowsSoftwareFallback) {
        dispatch_async(self.writer,^{
            [self.lock lock];BOOL connected=self.peer>=0;[self.lock unlock];
            if(!connected)return;
            VIMDisplayMessage message={.magic=VIMDisplayMagic,.operation=APPLE_GFX_APP_SET_REFRESH,.width=(uint32_t)refreshMHz};
            [self sendMessage:message];
        });
    }
}
- (void)requestDisplaySleeping:(BOOL)sleeping {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    if(self.stopped)return;
    dispatch_async(self.writer,^{
        VIMDisplayMessage message={.magic=VIMDisplayMagic,.operation=APPLE_GFX_APP_GUEST_POWER,.width=sleeping};
        [self sendMessage:message];
    });
}
- (void)sendWindowVisible:(BOOL)visible focused:(BOOL)focused hostHz:(uint32_t)hostHz inputPulse:(BOOL)inputPulse {
    uint32_t clampedHz=(hostHz>=24&&hostHz<=240)?hostHz:0;
    dispatch_async(self.writer,^{
        [self.lock lock];BOOL connected=self.peer>=0;[self.lock unlock];
        if(!connected)return;
        VIMDisplayMessage message={
            .magic=VIMDisplayMagic,
            .operation=APPLE_GFX_APP_WINDOW_VISIBILITY,
            .width=visible?1u:0u,
            .height=focused?1u:0u,
            .stride=clampedHz,
            .reserved=inputPulse?1u:0u,
        };
        [self sendMessage:message];
    });
}
- (void)requestWindowVisible:(BOOL)visible {
    [self requestWindowVisible:visible focused:visible hostHz:0 inputPulse:NO];
}
- (void)requestWindowVisible:(BOOL)visible focused:(BOOL)focused hostHz:(uint32_t)hostHz inputPulse:(BOOL)inputPulse {
    NSAssert(NSThread.isMainThread,@"Main-thread lifecycle");
    if(self.stopped)return;
    uint32_t normalizedHz=(hostHz>=24&&hostHz<=240)?hostHz:self.requestedHostHz;
    if(!inputPulse && self.hasRequestedWindowVisible &&
       self.requestedWindowVisible==visible &&
       self.requestedWindowFocused==focused &&
       self.requestedHostHz==normalizedHz)return;
    self.hasRequestedWindowVisible=YES;
    self.requestedWindowVisible=visible;
    self.requestedWindowFocused=focused;
    self.requestedHostHz=normalizedHz;
    [self sendWindowVisible:visible focused:focused hostHz:normalizedHz inputPulse:inputPulse];
}
- (void)sendVsyncTickNs:(uint64_t)timestampNs hostHz:(uint32_t)hostHz {
    if(self.stopped)return;
    uint32_t clampedHz=(hostHz>=24&&hostHz<=240)?hostHz:0;
    VIMDisplayMessage message={
        .magic=VIMDisplayMagic,
        .operation=APPLE_GFX_APP_VSYNC_TICK,
        .sequence=timestampNs,
        .width=clampedHz,
    };
    [self sendMessage:message];
}
- (void)stop {
    NSAssert(NSThread.isMainThread, @"Main-thread lifecycle");
    [self.lock lock]; self.stopped = YES;
    // Reader owns close. Shutdown wakes it without an FD-reuse race.
    if (self.peer >= 0) shutdown(self.peer, SHUT_RDWR);
    [self.lock unlock];
    if (self.listener) { dispatch_source_cancel(self.listener); self.listener = nil; }
    if (self.surfaceListener) [self disableSurfaceTransport];
    [self clearSurfaceSlotCache];
    unlink(self.socketPath.fileSystemRepresentation); rmdir(self.directory.fileSystemRepresentation);
}
- (void)dealloc {
    if (_surfaceProcessMonitor) dispatch_source_cancel(_surfaceProcessMonitor);
    if (_surfaceListener) dispatch_source_cancel(_surfaceListener);
    if (_listener) dispatch_source_cancel(_listener);
    if (_socketPath) unlink(_socketPath.fileSystemRepresentation);
    if (_directory) rmdir(_directory.fileSystemRepresentation);
}
@end
