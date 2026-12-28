#import "VIMPrecisionTouchpad.h"
#import <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <math.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#pragma mark - Wire & HID PTP Protocol (matches QEMU hw/usb/dev-ptp.c)

#define VIM_PTP_MAX_CONTACTS            5u
#define VIM_PTP_LOGICAL_MAX_X           15600u
#define VIM_PTP_LOGICAL_MAX_Y           9600u

#define VIM_PTP_REPORT_ID_TOUCH         0x01u
#define VIM_PTP_INPUT_MODE_TOUCHPAD     0x03u
#define VIM_PTP_FUNC_SURFACE_SWITCH     0x01u

#define VIM_PTP_CONTACT_CONFIDENCE      0x01u
#define VIM_PTP_CONTACT_TIP_SWITCH      0x02u

#define VIM_PTP_WIRE_HOST_MAGIC_0       0x50u /* 'P' */
#define VIM_PTP_WIRE_HOST_MAGIC_1       0x54u /* 'T' */
#define VIM_PTP_WIRE_STATUS_MAGIC_0     0x50u /* 'P' */
#define VIM_PTP_WIRE_STATUS_MAGIC_1     0x53u /* 'S' */

#define VIM_PTP_WIRE_CMD_TOUCH_REPORT   0x01u
#define VIM_PTP_WIRE_CMD_LIFT_RESET     0x02u
#define VIM_PTP_WIRE_CMD_PING           0x03u

#define VIM_PTP_WIRE_FLAG_CANCEL        0x01u

static inline uint8_t VIMPTPMakeFlagsId(BOOL conf, BOOL tip, uint8_t cid) {
    return (uint8_t)((conf ? VIM_PTP_CONTACT_CONFIDENCE : 0u) |
                     (tip ? VIM_PTP_CONTACT_TIP_SWITCH : 0u) |
                     ((cid & 0x3Fu) << 2));
}

#pragma pack(push, 1)
typedef struct {
    uint8_t  flagsId;
    uint16_t x;
    uint16_t y;
} VIMPTPContactSlot;

typedef struct {
    uint8_t           reportId;
    VIMPTPContactSlot contacts[VIM_PTP_MAX_CONTACTS];
    uint16_t          scanTime;
    uint8_t           contactCount;
    uint8_t           buttonSwitch;
} VIMPTPTouchReport;

typedef struct {
    uint8_t           magic[2];
    uint8_t           cmd;
    uint8_t           flags;
    VIMPTPTouchReport report;
} VIMPTPWireHostMsg;

typedef struct {
    uint8_t  magic[2];
    uint8_t  inputMode;
    uint8_t  funcSwitches;
    uint32_t deliveredReports;
} VIMPTPWireStatusMsg;
#pragma pack(pop)

_Static_assert(sizeof(VIMPTPContactSlot) == 5, "VIMPTPContactSlot must be 5 bytes");
_Static_assert(sizeof(VIMPTPTouchReport) == 30, "VIMPTPTouchReport must be 30 bytes");
_Static_assert(sizeof(VIMPTPWireHostMsg) == 34, "VIMPTPWireHostMsg must be 34 bytes");
_Static_assert(sizeof(VIMPTPWireStatusMsg) == 8, "VIMPTPWireStatusMsg must be 8 bytes");

#pragma mark - Private MultitouchSupport.framework ABI (loaded via dlopen)

typedef CFTypeRef VIMMTDeviceRef;
typedef struct { float x, y; } VIMMTPoint;
typedef struct { VIMMTPoint position, velocity; } VIMMTVector;
typedef struct {
    int32_t frame;
    double timestamp;
    int32_t path, state, fingerId, handId;
    VIMMTVector normalizedVector;
    float z;
    int32_t field9;
    float angle, majorAxis, minorAxis;
    VIMMTVector absoluteVector;
    int32_t field14, field15;
    float density;
} VIMMTFinger;
_Static_assert(sizeof(VIMMTFinger) == 96 && offsetof(VIMMTFinger, normalizedVector) == 32,
               "MultitouchSupport 64-bit MTFinger layout");

typedef void (*VIMMTCallback)(VIMMTDeviceRef, VIMMTFinger *, size_t, double, size_t);
enum { VIM_MT_MAKE = 3, VIM_MT_TOUCHING = 4, VIM_MT_BREAK = 5 };

typedef struct {
    VIMMTDeviceRef device;
    int32_t path[VIM_PTP_MAX_CONTACTS];
    VIMMTPoint point[VIM_PTP_MAX_CONTACTS];
    uint64_t arrivedMs;
    uint64_t ticks100us;
    unsigned count;
    unsigned generation;
} VIMMTSample;

typedef struct {
    VIMMTDeviceRef device;
    int width, height;
    uint64_t deviceID;
    atomic_uint_fast64_t callbacks;
    atomic_uint_fast64_t lastCallbackMs;
    BOOL running;
} VIMMTTrackpad;

typedef struct {
    int32_t  path;
    uint8_t  cid;
    uint16_t startX;
    uint16_t startY;
    uint16_t x;
    uint16_t y;
} VIMPTPActiveContact;

enum {
    VIM_PTP_STALL_MS            = 95,
    VIM_PTP_RECENT_MT_MS        = 160,
    VIM_PTP_MOMENTUM_MS         = 600,
    VIM_PTP_TWO_FINGER_TAP_MS   = 280,
    VIM_PTP_TAP_RIGHT_WINDOW_MS = 100,
    VIM_PTP_TAP_MAX_MOVE_UNITS  = 250, /* 2.50 mm */
    VIM_PTP_MOVE_MOMENTUM_UNITS = 80,  /* 0.80 mm */
    VIM_PTP_SAMPLE_CAPACITY     = 32,
};

static uint64_t VIMPTPNowMs(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000ULL;
}

static int VIMPTPClamp(int n, int lo, int hi) {
    return n < lo ? lo : (n > hi ? hi : n);
}

static uint16_t VIMPTPAxis(double value, int extent, int maximum) {
    int range = MIN(extent, maximum);
    return (uint16_t)((maximum - range) / 2 +
                      VIMPTPClamp((int)llround(fmin(1.0, fmax(0.0, value)) * range), 0, range));
}

/* User-space mouse utilities (Mac Mouse Fix, Mos, LinearMouse) synthesize
 * continuous/phased scroll events via CGEventPost, which stamps a nonzero
 * source Unix PID (hardware HID trackpad events have PID 0). */
static BOOL VIMPTPIsInjectedScroll(NSEvent *event) {
    if (![event respondsToSelector:@selector(CGEvent)]) return NO;
    CGEventRef cg = event.CGEvent;
    if (!cg) return NO;
    return CGEventGetIntegerValueField(cg, kCGEventSourceUnixProcessID) != 0;
}

#pragma mark - Shared Process-Wide MultitouchSupport Hub

@interface VIMPrecisionTouchpad ()
- (void)consumeMTSamples:(const VIMMTSample *)samples count:(unsigned)count nowMs:(uint64_t)now;
- (void)handleSystemWake;
@end

static struct {
    CFArrayRef (*listDevices)(void);
    OSStatus (*getId)(VIMMTDeviceRef, uint64_t *);
    OSStatus (*dimensions)(VIMMTDeviceRef, int *, int *);
    void (*subscribe)(VIMMTDeviceRef, VIMMTCallback);
    void (*unsubscribe)(VIMMTDeviceRef, VIMMTCallback);
    OSStatus (*start)(VIMMTDeviceRef, int);
    OSStatus (*stop)(VIMMTDeviceRef);
    bool (*builtIn)(VIMMTDeviceRef);
} gMT;

static os_unfair_lock gMTLock = OS_UNFAIR_LOCK_INIT;
static VIMMTTrackpad gMTPads[8];
static unsigned gMTPadCount = 0;
static atomic_uint gMTGeneration = 1;
static struct {
    VIMMTSample samples[VIM_PTP_SAMPLE_CAPACITY];
    unsigned head;
    unsigned count;
    BOOL scheduled;
} gMTRing;
static NSHashTable<VIMPrecisionTouchpad *> *gActiveClients = nil;
static id gWakeObserver = nil;
static unsigned gMTStaleWheels = 0;
static uint64_t gMTLastRecoveryMs = 0;

static BOOL VIMMTLoadFramework(void) {
    static void *handle = NULL;
    if (!gMT.listDevices) {
        if (!handle) {
            handle = dlopen("/System/Library/PrivateFrameworks/MultitouchSupport.framework/MultitouchSupport", RTLD_LAZY);
        }
        if (!handle) return NO;
        gMT.listDevices = dlsym(handle, "MTDeviceCreateList");
        gMT.getId       = dlsym(handle, "MTDeviceGetDeviceID");
        gMT.dimensions  = dlsym(handle, "MTDeviceGetSensorSurfaceDimensions");
        gMT.subscribe   = dlsym(handle, "MTRegisterContactFrameCallback");
        gMT.unsubscribe = dlsym(handle, "MTUnregisterContactFrameCallback");
        gMT.start       = dlsym(handle, "MTDeviceStart");
        gMT.stop        = dlsym(handle, "MTDeviceStop");
        gMT.builtIn     = dlsym(handle, "MTDeviceIsBuiltIn");
    }
    return gMT.listDevices && gMT.getId && gMT.subscribe && gMT.unsubscribe && gMT.start && gMT.stop;
}

static VIMMTTrackpad *VIMMTLookupLocked(VIMMTDeviceRef dev) {
    for (unsigned i = 0; i < gMTPadCount; ++i) {
        if (gMTPads[i].device == dev) return &gMTPads[i];
    }
    return NULL;
}

static BOOL VIMMTGetDimensions(VIMMTDeviceRef dev, int *outW, int *outH) {
    os_unfair_lock_lock(&gMTLock);
    VIMMTTrackpad *pad = VIMMTLookupLocked(dev);
    BOOL ok = (pad != NULL);
    if (ok) {
        *outW = pad->width;
        *outH = pad->height;
    }
    os_unfair_lock_unlock(&gMTLock);
    return ok;
}

static BOOL VIMMTAnyPadRecentlyActive(uint64_t now, uint64_t windowMs) {
    for (unsigned i = 0; i < gMTPadCount; ++i) {
        uint64_t last = atomic_load(&gMTPads[i].lastCallbackMs);
        if (last && now >= last && (now - last) <= windowMs) {
            return YES;
        }
    }
    return NO;
}

static void VIMMTDrainToClientsOnMain(void) {
    VIMMTSample batch[VIM_PTP_SAMPLE_CAPACITY];
    os_unfair_lock_lock(&gMTLock);
    unsigned count = gMTRing.count;
    for (unsigned i = 0; i < count; ++i) {
        batch[i] = gMTRing.samples[(gMTRing.head + i) % VIM_PTP_SAMPLE_CAPACITY];
    }
    gMTRing.head = 0;
    gMTRing.count = 0;
    gMTRing.scheduled = NO;
    os_unfair_lock_unlock(&gMTLock);

    if (!count || !gActiveClients.count) return;
    uint64_t now = VIMPTPNowMs();
    for (VIMPrecisionTouchpad *client in gActiveClients.allObjects) {
        [client consumeMTSamples:batch count:count nowMs:now];
    }
}

static VIMMTSample VIMMTSnapshot(VIMMTDeviceRef dev, const VIMMTFinger *f, size_t n, double timestamp) {
    VIMMTSample s = {0};
    s.device = dev;
    s.arrivedMs = VIMPTPNowMs();
    s.ticks100us = (isfinite(timestamp) && timestamp > 0 && timestamp < 1e12)
        ? (uint64_t)(timestamp * 10000.0)
        : (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 100000ULL);
    if (!f || n > 32) return s;

    for (size_t i = 0; i < n; ++i) {
        if (f[i].state != VIM_MT_MAKE && f[i].state != VIM_MT_TOUCHING) continue;
        VIMMTPoint p = f[i].normalizedVector.position;
        if (!isfinite(p.x) || !isfinite(p.y)) {
            s.count = 0;
            return s;
        }
        /* Reject duplicate path IDs within the same sensor frame */
        BOOL dup = NO;
        for (unsigned k = 0; k < s.count; ++k) {
            if (s.path[k] == f[i].path) {
                dup = YES;
                break;
            }
        }
        if (dup) continue;
        if (s.count < VIM_PTP_MAX_CONTACTS) {
            s.path[s.count] = f[i].path;
            s.point[s.count] = p;
            s.count++;
        }
    }

    /* Sort contacts by full 32-bit path ID so ordering is deterministic */
    for (unsigned i = 1; i < s.count; ++i) {
        int32_t keyPath = s.path[i];
        VIMMTPoint keyPt = s.point[i];
        unsigned j = i;
        while (j > 0 && s.path[j - 1] > keyPath) {
            s.path[j] = s.path[j - 1];
            s.point[j] = s.point[j - 1];
            j--;
        }
        s.path[j] = keyPath;
        s.point[j] = keyPt;
    }
    return s;
}

static void VIMMTContactCallback(VIMMTDeviceRef dev, VIMMTFinger *f, size_t n, double timestamp, size_t frame) {
    (void)frame;
    unsigned gen = atomic_load(&gMTGeneration);
    VIMMTSample s = VIMMTSnapshot(dev, f, n, timestamp);
    s.generation = gen;

    os_unfair_lock_lock(&gMTLock);
    VIMMTTrackpad *pad = VIMMTLookupLocked(dev);
    if (!pad || !pad->running || gen != atomic_load(&gMTGeneration)) {
        os_unfair_lock_unlock(&gMTLock);
        return;
    }
    atomic_fetch_add(&pad->callbacks, 1);
    atomic_store(&pad->lastCallbackMs, s.arrivedMs);
    if (gMTRing.count == VIM_PTP_SAMPLE_CAPACITY) {
        gMTRing.head = (gMTRing.head + 1) % VIM_PTP_SAMPLE_CAPACITY;
        gMTRing.count--;
    }
    gMTRing.samples[(gMTRing.head + gMTRing.count++) % VIM_PTP_SAMPLE_CAPACITY] = s;
    BOOL needSchedule = !gMTRing.scheduled;
    gMTRing.scheduled = YES;
    os_unfair_lock_unlock(&gMTLock);

    if (needSchedule) {
        dispatch_async(dispatch_get_main_queue(), ^{
            VIMMTDrainToClientsOnMain();
        });
    }
}

static void VIMMTStopPad(VIMMTTrackpad *pad) {
    os_unfair_lock_lock(&gMTLock);
    atomic_fetch_add(&gMTGeneration, 1);
    BOOL wasRunning = pad->running;
    pad->running = NO;
    os_unfair_lock_unlock(&gMTLock);
    if (wasRunning) {
        gMT.unsubscribe(pad->device, VIMMTContactCallback);
        gMT.stop(pad->device);
    }
}

static void VIMMTStartPad(VIMMTTrackpad *pad) {
    os_unfair_lock_lock(&gMTLock);
    pad->running = YES;
    atomic_store(&pad->lastCallbackMs, 0);
    os_unfair_lock_unlock(&gMTLock);
    gMT.subscribe(pad->device, VIMMTContactCallback);
    if (gMT.start(pad->device, 0) != 0) {
        VIMMTStopPad(pad);
    }
}

static void VIMMTAttachTrackpads(void) {
    if (!VIMMTLoadFramework()) return;
    CFArrayRef list = gMT.listDevices();
    if (!list) return;
    CFIndex count = CFArrayGetCount(list);
    uint64_t *ids = calloc((size_t)count + 1, sizeof(*ids));
    if (!ids) {
        CFRelease(list);
        return;
    }
    BOOL complete = YES;
    for (CFIndex i = 0; i < count; ++i) {
        VIMMTDeviceRef dev = CFArrayGetValueAtIndex(list, i);
        if (!dev || gMT.getId(dev, &ids[i]) != 0 || !ids[i]) {
            ids[i] = 0;
            complete = NO;
        }
    }

    for (unsigned i = 0; complete && i < gMTPadCount;) {
        CFIndex j = 0;
        while (j < count && gMTPads[i].deviceID != ids[j]) ++j;
        if (j < count) {
            ++i;
            continue;
        }
        VIMMTDeviceRef oldDev = gMTPads[i].device;
        VIMMTStopPad(&gMTPads[i]);
        os_unfair_lock_lock(&gMTLock);
        --gMTPadCount;
        if (i != gMTPadCount) gMTPads[i] = gMTPads[gMTPadCount];
        os_unfair_lock_unlock(&gMTLock);
        CFRelease(oldDev);
    }

    for (CFIndex i = 0; i < count; ++i) {
        if (!ids[i]) continue;
        unsigned j = 0;
        while (j < gMTPadCount && gMTPads[j].deviceID != ids[i]) ++j;
        if (j < gMTPadCount) {
            if (!gMTPads[j].running) VIMMTStartPad(&gMTPads[j]);
            continue;
        }
        if (gMTPadCount >= sizeof(gMTPads) / sizeof(gMTPads[0])) break;
        VIMMTDeviceRef dev = CFArrayGetValueAtIndex(list, i);
        int w = 0, h = 0;
        if (gMT.dimensions) gMT.dimensions(dev, &w, &h);
        if (w < 8000 || h < 4500 || w > 20000 || h > 15000) {
            if (!gMT.builtIn || !gMT.builtIn(dev)) continue;
            w = VIM_PTP_LOGICAL_MAX_X;
            h = VIM_PTP_LOGICAL_MAX_Y;
        }
        VIMMTTrackpad *pad = &gMTPads[gMTPadCount];
        VIMMTDeviceRef retained = CFRetain(dev);
        os_unfair_lock_lock(&gMTLock);
        *pad = (VIMMTTrackpad){ .device = retained, .width = w, .height = h, .deviceID = ids[i] };
        ++gMTPadCount;
        os_unfair_lock_unlock(&gMTLock);
        VIMMTStartPad(pad);
    }

    free(ids);
    CFRelease(list);
}

static void VIMMTCheckCallbackHealth(uint64_t now) {
    if (!gMTPadCount) return;
    if (VIMMTAnyPadRecentlyActive(now, VIM_PTP_STALL_MS)) {
        gMTStaleWheels = 0;
        return;
    }
    if (++gMTStaleWheels < 4) return;
    if (gMTLastRecoveryMs && now - gMTLastRecoveryMs < 5000) return;
    gMTStaleWheels = 0;
    gMTLastRecoveryMs = now;
    for (unsigned i = 0; i < gMTPadCount; ++i) VIMMTStopPad(&gMTPads[i]);
    for (unsigned i = 0; i < gMTPadCount; ++i) VIMMTStartPad(&gMTPads[i]);
}

static void VIMMTRegisterClient(VIMPrecisionTouchpad *client) {
    if (!gActiveClients) {
        gActiveClients = [NSHashTable weakObjectsHashTable];
    }
    [gActiveClients addObject:client];
    if (!gWakeObserver) {
        gWakeObserver = [NSWorkspace.sharedWorkspace.notificationCenter
            addObserverForName:NSWorkspaceDidWakeNotification
                        object:nil
                         queue:nil
                    usingBlock:^(__unused NSNotification *note) {
            dispatch_async(dispatch_get_main_queue(), ^{
                for (VIMPrecisionTouchpad *c in gActiveClients.allObjects) {
                    [c handleSystemWake];
                }
                for (unsigned i = 0; i < gMTPadCount; ++i) VIMMTStopPad(&gMTPads[i]);
                for (unsigned i = 0; i < gMTPadCount; ++i) VIMMTStartPad(&gMTPads[i]);
                gMTStaleWheels = 0;
                gMTLastRecoveryMs = VIMPTPNowMs();
            });
        }];
    }
    VIMMTAttachTrackpads();
}

static void VIMMTUnregisterClient(VIMPrecisionTouchpad *client) {
    [gActiveClients removeObject:client];
    if (gActiveClients.count == 0) {
        for (unsigned i = 0; i < gMTPadCount; ++i) {
            VIMMTDeviceRef dev = gMTPads[i].device;
            VIMMTStopPad(&gMTPads[i]);
            CFRelease(dev);
        }
        os_unfair_lock_lock(&gMTLock);
        gMTPadCount = 0;
        gMTRing.head = 0;
        gMTRing.count = 0;
        os_unfair_lock_unlock(&gMTLock);
    }
}

#pragma mark - VIMPrecisionTouchpad Implementation

@interface VIMPrecisionTouchpad () {
    int _fd;
    dispatch_source_t _readSource;
    NSTimer *_maintenanceTimer;

    uint8_t _rxBuf[sizeof(VIMPTPWireStatusMsg)];
    size_t _rxLen;

    uint8_t _nextContactId;
    uint64_t _lastScanTicks;

    VIMMTDeviceRef _activeDevice;
    VIMPTPActiveContact _activeContacts[VIM_PTP_MAX_CONTACTS];
    unsigned _activeCount;
    unsigned _gesturePeakContacts;
    uint64_t _gestureStartMs;
    int _gestureMaxMove;
    uint64_t _lastSentMs;
    uint64_t _momentumUntilMs;
    uint64_t _lastTwoFingerTapEndMs;
    uint64_t _totalFramesSent;
}
@property(nonatomic, weak) NSView *targetView;
@property(nonatomic) BOOL started;
@property(nonatomic, readwrite) BOOL socketConnected;
@property(nonatomic, readwrite) uint8_t guestInputMode;
@property(nonatomic, readwrite) uint8_t guestFuncSwitches;
@property(nonatomic, readwrite) uint32_t deliveredReports;
@end

@implementation VIMPrecisionTouchpad

- (instancetype)initWithSocketPath:(NSString *)socketPath targetView:(NSView *)targetView {
    self = [super init];
    if (!self) return nil;
    _socketPath = [socketPath copy];
    _targetView = targetView;
    _fd = -1;
    _nextContactId = 1;
    _guestFuncSwitches = 0x03;
    return self;
}

- (void)dealloc {
    [self stop];
}

- (BOOL)guestPTPActive {
    return self.socketConnected &&
           self.guestInputMode == VIM_PTP_INPUT_MODE_TOUCHPAD &&
           ((self.guestFuncSwitches & VIM_PTP_FUNC_SURFACE_SWITCH) != 0);
}

- (void)start {
    if (self.started) return;
    self.started = YES;
    VIMMTRegisterClient(self);
    [self attemptConnect];

    __weak typeof(self) weakSelf = self;
    _maintenanceTimer = [NSTimer timerWithTimeInterval:0.05 repeats:YES block:^(__unused NSTimer *t) {
        VIMPrecisionTouchpad *s = weakSelf;
        if (!s || !s.started) return;
        if (s->_fd < 0) {
            [s attemptConnect];
        }
        uint64_t now = VIMPTPNowMs();
        if (s->_momentumUntilMs && now >= s->_momentumUntilMs) {
            s->_momentumUntilMs = 0;
        }
        if (s->_activeCount > 0 && now >= s->_lastSentMs && (now - s->_lastSentMs) >= VIM_PTP_STALL_MS) {
            [s endTouchSessionAt:now ticks:0 cancel:NO];
        }
    }];
    [NSRunLoop.mainRunLoop addTimer:_maintenanceTimer forMode:NSRunLoopCommonModes];
}

- (void)stop {
    if (!self.started && _fd < 0) return;
    self.started = NO;
    [self cancelActiveGesture];
    [_maintenanceTimer invalidate];
    _maintenanceTimer = nil;
    [self closeSocket];
    VIMMTUnregisterClient(self);
}

- (void)handleSystemWake {
    [self cancelActiveGesture];
}

#pragma mark - Socket Transport

- (void)closeSocket {
    if (_readSource) {
        dispatch_source_cancel(_readSource);
        _readSource = nil;
    }
    if (_fd >= 0) {
        close(_fd);
        _fd = -1;
    }
    _rxLen = 0;
    self.socketConnected = NO;
}

- (void)attemptConnect {
    if (_fd >= 0 || !self.socketPath.length) return;
    const char *path = self.socketPath.fileSystemRepresentation;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(path) >= sizeof(addr.sun_path)) return;
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int nosig = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }

    _fd = fd;
    _rxLen = 0;
    self.socketConnected = YES;

    __weak typeof(self) weakSelf = self;
    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(src, ^{
        VIMPrecisionTouchpad *s = weakSelf;
        if (!s || s->_fd < 0) return;
        uint8_t buf[128];
        ssize_t n = read(s->_fd, buf, sizeof(buf));
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
            [s cancelActiveGesture];
            [s closeSocket];
            return;
        }
        [s consumeStatusBytes:buf length:(size_t)n];
    });
    _readSource = src;
    dispatch_resume(src);

    /* Request immediate guest mode status from QEMU */
    VIMPTPWireHostMsg ping = {0};
    ping.magic[0] = VIM_PTP_WIRE_HOST_MAGIC_0;
    ping.magic[1] = VIM_PTP_WIRE_HOST_MAGIC_1;
    ping.cmd = VIM_PTP_WIRE_CMD_PING;
    [self writeWireMessage:&ping];
}

- (void)consumeStatusBytes:(const uint8_t *)bytes length:(size_t)length {
    for (size_t i = 0; i < length; ++i) {
        uint8_t b = bytes[i];
        if (_rxLen == 0) {
            if (b != VIM_PTP_WIRE_STATUS_MAGIC_0) continue;
            _rxBuf[_rxLen++] = b;
        } else if (_rxLen == 1) {
            if (b == VIM_PTP_WIRE_STATUS_MAGIC_1) {
                _rxBuf[_rxLen++] = b;
            } else if (b == VIM_PTP_WIRE_STATUS_MAGIC_0) {
                _rxBuf[0] = b;
                _rxLen = 1;
            } else {
                _rxLen = 0;
            }
        } else {
            _rxBuf[_rxLen++] = b;
            if (_rxLen == sizeof(VIMPTPWireStatusMsg)) {
                VIMPTPWireStatusMsg msg;
                memcpy(&msg, _rxBuf, sizeof(msg));
                _rxLen = 0;
                uint32_t delivered = OSSwapLittleToHostInt32(msg.deliveredReports);
                BOOL changed = (self.guestInputMode != msg.inputMode ||
                                self.guestFuncSwitches != msg.funcSwitches);
                self.guestInputMode = msg.inputMode;
                self.guestFuncSwitches = msg.funcSwitches;
                self.deliveredReports = delivered;
                if (!self.guestPTPActive && _activeCount > 0) {
                    [self endTouchSessionAt:VIMPTPNowMs() ticks:0 cancel:YES];
                }
                if (changed && self.statusChangedHandler) {
                    self.statusChangedHandler(msg.inputMode, msg.funcSwitches, delivered);
                }
            }
        }
    }
}

- (BOOL)writeWireMessage:(const VIMPTPWireHostMsg *)msg {
    if (_fd < 0) return NO;
    const uint8_t *p = (const uint8_t *)msg;
    size_t remaining = sizeof(*msg);
    while (remaining > 0) {
        ssize_t n = write(_fd, p, remaining);
        if (n > 0) {
            p += n;
            remaining -= (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return NO;
            }
            [self closeSocket];
            return NO;
        }
    }
    return YES;
}

#pragma mark - Target Eligibility & Contact ID Allocation

- (BOOL)isTargetEligibleForEvent:(nullable NSEvent *)event {
    if (self.eligibilityGuard && !self.eligibilityGuard()) return NO;
    NSView *view = self.targetView;
    NSWindow *w = view.window;
    if (!view || !w || !NSApp.isActive || NSApp.modalWindow || NSEvent.pressedMouseButtons) return NO;
    if (!w.isKeyWindow || !w.isVisible || !w.isOnActiveSpace || w.attachedSheet || w.isMiniaturized) return NO;
    if (event && event.window != w) return NO;

    NSPoint screenPt = NSEvent.mouseLocation;
    NSRect viewInScreen = [w convertRectToScreen:[view convertRect:view.bounds toView:nil]];
    if (!NSPointInRect(screenPt, viewInScreen)) return NO;
    if (event) {
        NSPoint localPt = [view convertPoint:event.locationInWindow fromView:nil];
        if (!NSPointInRect(localPt, view.bounds)) return NO;
    }
    if ([NSWindow windowNumberAtPoint:screenPt belowWindowWithWindowNumber:0] != w.windowNumber) return NO;
    return YES;
}

- (uint16_t)nextScanTimeFromTicks:(uint64_t)ticks {
    if (ticks == 0) {
        ticks = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 100000ULL;
    }
    if (ticks <= _lastScanTicks) ticks = _lastScanTicks + 1;
    _lastScanTicks = ticks;
    return (uint16_t)ticks;
}

- (uint8_t)allocateContactIdAvoiding:(const uint8_t *)usedIds usedCount:(unsigned)usedCount {
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        uint8_t cand = _nextContactId & 0x3Fu;
        _nextContactId = (uint8_t)((_nextContactId + 1u) & 0x3Fu);
        BOOL collision = NO;
        for (unsigned i = 0; i < usedCount; ++i) {
            if (usedIds[i] == cand) {
                collision = YES;
                break;
            }
        }
        if (!collision) return cand;
    }
    return _nextContactId & 0x3Fu;
}

- (BOOL)submitTouchReport:(VIMPTPTouchReport)report ticks:(uint64_t)ticks nowMs:(uint64_t)now {
    VIMPTPWireHostMsg msg = {0};
    msg.magic[0] = VIM_PTP_WIRE_HOST_MAGIC_0;
    msg.magic[1] = VIM_PTP_WIRE_HOST_MAGIC_1;
    msg.cmd = VIM_PTP_WIRE_CMD_TOUCH_REPORT;
    report.reportId = VIM_PTP_REPORT_ID_TOUCH;
    report.scanTime = OSSwapHostToLittleInt16([self nextScanTimeFromTicks:ticks]);
    msg.report = report;
    if (![self writeWireMessage:&msg]) return NO;
    _lastSentMs = now;
    _totalFramesSent++;
    return YES;
}

#pragma mark - Pure Native 2..5 Finger Session Lifecycle

- (void)endTouchSessionAt:(uint64_t)now ticks:(uint64_t)ticks cancel:(BOOL)cancel {
    if (_activeCount == 0) return;

    if (cancel) {
        VIMPTPWireHostMsg reset = {0};
        reset.magic[0] = VIM_PTP_WIRE_HOST_MAGIC_0;
        reset.magic[1] = VIM_PTP_WIRE_HOST_MAGIC_1;
        reset.cmd = VIM_PTP_WIRE_CMD_LIFT_RESET;
        reset.flags = VIM_PTP_WIRE_FLAG_CANCEL;
        [self writeWireMessage:&reset];
    } else {
        VIMPTPTouchReport lift = {0};
        lift.reportId = VIM_PTP_REPORT_ID_TOUCH;
        lift.contactCount = (uint8_t)_activeCount;
        for (unsigned i = 0; i < _activeCount; ++i) {
            lift.contacts[i].flagsId = VIMPTPMakeFlagsId(YES, NO, _activeContacts[i].cid);
            lift.contacts[i].x = OSSwapHostToLittleInt16(_activeContacts[i].x);
            lift.contacts[i].y = OSSwapHostToLittleInt16(_activeContacts[i].y);
        }
        if (![self submitTouchReport:lift ticks:ticks nowMs:now]) {
            VIMPTPWireHostMsg reset = {0};
            reset.magic[0] = VIM_PTP_WIRE_HOST_MAGIC_0;
            reset.magic[1] = VIM_PTP_WIRE_HOST_MAGIC_1;
            reset.cmd = VIM_PTP_WIRE_CMD_LIFT_RESET;
            [self writeWireMessage:&reset];
        }
        if (_gestureMaxMove >= VIM_PTP_MOVE_MOMENTUM_UNITS) {
            _momentumUntilMs = now + VIM_PTP_MOMENTUM_MS;
        } else if (_gesturePeakContacts == 2 &&
                   now >= _gestureStartMs &&
                   (now - _gestureStartMs) <= VIM_PTP_TWO_FINGER_TAP_MS &&
                   _gestureMaxMove < VIM_PTP_TAP_MAX_MOVE_UNITS) {
            _lastTwoFingerTapEndMs = now;
        }
    }

    _activeDevice = NULL;
    _activeCount = 0;
    _gesturePeakContacts = 0;
    _gestureStartMs = 0;
    _gestureMaxMove = 0;
}

- (void)cancelActiveGesture {
    atomic_fetch_add(&gMTGeneration, 1);
    gMTStaleWheels = 0;
    [self endTouchSessionAt:VIMPTPNowMs() ticks:0 cancel:YES];
    _momentumUntilMs = 0;
}

- (void)processRawSample:(VIMMTSample)s eligible:(BOOL)eligible nowMs:(uint64_t)now {
    if (now >= s.arrivedMs && (now - s.arrivedMs) >= VIM_PTP_STALL_MS) return;

    int w = 0, h = 0;
    if (!VIMMTGetDimensions(s.device, &w, &h)) return;

    if (!eligible) {
        if (_activeCount > 0) {
            [self endTouchSessionAt:now ticks:s.ticks100us cancel:YES];
            _momentumUntilMs = 0;
        }
        return;
    }

    /* Single-finger stays on usb-tablet; 0 or 1 finger cleanly lifts any active
     * multi-finger PTP session. */
    if (s.count < 2) {
        if (_activeCount > 0 && (!_activeDevice || _activeDevice == s.device)) {
            [self endTouchSessionAt:now ticks:s.ticks100us cancel:NO];
        }
        return;
    }

    /* Switching physical trackpad mid-gesture: lift old pad cleanly first. */
    if (_activeCount > 0 && _activeDevice != s.device) {
        [self endTouchSessionAt:now ticks:s.ticks100us cancel:NO];
    }

    unsigned newCount = MIN(s.count, VIM_PTP_MAX_CONTACTS);
    VIMPTPActiveContact nextActive[VIM_PTP_MAX_CONTACTS];
    VIMPTPActiveContact lifted[VIM_PTP_MAX_CONTACTS];
    unsigned liftedCount = 0;

    uint8_t usedIds[VIM_PTP_MAX_CONTACTS * 2];
    unsigned usedCount = 0;
    for (unsigned i = 0; i < _activeCount; ++i) {
        usedIds[usedCount++] = _activeContacts[i].cid;
    }

    /* Match each incoming finger against existing active contacts by 32-bit path */
    BOOL oldMatched[VIM_PTP_MAX_CONTACTS] = {0};
    for (unsigned i = 0; i < newCount; ++i) {
        uint16_t px = VIMPTPAxis(s.point[i].x, w, VIM_PTP_LOGICAL_MAX_X);
        uint16_t py = VIMPTPAxis(1.0 - s.point[i].y, h, VIM_PTP_LOGICAL_MAX_Y);
        int found = -1;
        for (unsigned j = 0; j < _activeCount; ++j) {
            if (!oldMatched[j] && _activeContacts[j].path == s.path[i]) {
                found = (int)j;
                oldMatched[j] = YES;
                break;
            }
        }
        if (found >= 0) {
            nextActive[i] = _activeContacts[found];
            nextActive[i].x = px;
            nextActive[i].y = py;
            int dx = abs((int)px - (int)nextActive[i].startX);
            int dy = abs((int)py - (int)nextActive[i].startY);
            int dist = MAX(dx, dy);
            if (dist > _gestureMaxMove) _gestureMaxMove = dist;
        } else {
            uint8_t cid = [self allocateContactIdAvoiding:usedIds usedCount:usedCount];
            if (usedCount < sizeof(usedIds)) usedIds[usedCount++] = cid;
            nextActive[i] = (VIMPTPActiveContact){
                .path = s.path[i],
                .cid = cid,
                .startX = px,
                .startY = py,
                .x = px,
                .y = py,
            };
        }
    }

    /* Collect any previously active fingers that lifted in this frame */
    for (unsigned j = 0; j < _activeCount; ++j) {
        if (!oldMatched[j]) {
            lifted[liftedCount++] = _activeContacts[j];
        }
    }

    if (_activeCount == 0) {
        _gestureStartMs = now;
        _gesturePeakContacts = newCount;
        _gestureMaxMove = 0;
        _momentumUntilMs = 0;
    } else if (newCount > _gesturePeakContacts) {
        _gesturePeakContacts = newCount;
    }

    /* If active + lifted exceeds 5 slots, emit lifted fingers first so Windows
     * never misses a TipSwitch=0 transition. */
    if (liftedCount > 0 && newCount + liftedCount > VIM_PTP_MAX_CONTACTS) {
        VIMPTPTouchReport liftRep = {0};
        liftRep.reportId = VIM_PTP_REPORT_ID_TOUCH;
        liftRep.contactCount = (uint8_t)liftedCount;
        for (unsigned i = 0; i < liftedCount; ++i) {
            liftRep.contacts[i].flagsId = VIMPTPMakeFlagsId(YES, NO, lifted[i].cid);
            liftRep.contacts[i].x = OSSwapHostToLittleInt16(lifted[i].x);
            liftRep.contacts[i].y = OSSwapHostToLittleInt16(lifted[i].y);
        }
        [self submitTouchReport:liftRep ticks:s.ticks100us nowMs:now];
        liftedCount = 0;
    }

    VIMPTPTouchReport rep = {0};
    rep.reportId = VIM_PTP_REPORT_ID_TOUCH;
    unsigned slot = 0;
    for (unsigned i = 0; i < newCount; ++i) {
        rep.contacts[slot].flagsId = VIMPTPMakeFlagsId(YES, YES, nextActive[i].cid);
        rep.contacts[slot].x = OSSwapHostToLittleInt16(nextActive[i].x);
        rep.contacts[slot].y = OSSwapHostToLittleInt16(nextActive[i].y);
        slot++;
    }
    for (unsigned i = 0; i < liftedCount; ++i) {
        rep.contacts[slot].flagsId = VIMPTPMakeFlagsId(YES, NO, lifted[i].cid);
        rep.contacts[slot].x = OSSwapHostToLittleInt16(lifted[i].x);
        rep.contacts[slot].y = OSSwapHostToLittleInt16(lifted[i].y);
        slot++;
    }
    rep.contactCount = (uint8_t)slot;

    if ([self submitTouchReport:rep ticks:s.ticks100us nowMs:now]) {
        _activeDevice = s.device;
        _activeCount = newCount;
        memcpy(_activeContacts, nextActive, sizeof(VIMPTPActiveContact) * newCount);
    } else if (!self.guestPTPActive || (now >= _lastSentMs && (now - _lastSentMs) >= VIM_PTP_STALL_MS)) {
        [self endTouchSessionAt:now ticks:s.ticks100us cancel:YES];
    }
}

static BOOL VIMMTSamplesHaveSameContactSet(const VIMMTSample *a, const VIMMTSample *b) {
    if (a->device != b->device || a->generation != b->generation || a->count != b->count) return NO;
    for (unsigned i = 0; i < a->count; ++i) {
        if (a->path[i] != b->path[i]) return NO;
    }
    return YES;
}

- (void)consumeMTSamples:(const VIMMTSample *)samples count:(unsigned)count nowMs:(uint64_t)now {
    if (!self.started || !self.guestPTPActive) return;
    unsigned curGen = atomic_load(&gMTGeneration);
    BOOL checkedEligible = NO;
    BOOL eligible = NO;

    for (unsigned i = 0; i < count; ++i) {
        VIMMTSample s = samples[i];
        if (s.generation != curGen) continue;
        if (now >= s.arrivedMs && (now - s.arrivedMs) >= VIM_PTP_STALL_MS) continue;
        if (s.count < 2 && _activeCount == 0) continue;

        /* Coalesce intermediate move samples only when the active finger set is
         * identical; never drop landings, lifts, or finger-count transitions. */
        if (_activeCount > 0 && s.count >= 2 && i + 1 < count) {
            const VIMMTSample *next = &samples[i + 1];
            if (s.arrivedMs <= next->arrivedMs && VIMMTSamplesHaveSameContactSet(&s, next)) {
                continue;
            }
        }
        if (!checkedEligible) {
            eligible = [self isTargetEligibleForEvent:nil];
            checkedEligible = YES;
        }
        [self processRawSample:s eligible:eligible nowMs:now];
    }
}

#pragma mark - AppKit Event Entrypoints (Zero-Delay Suppression)

- (BOOL)handleScrollWheelEvent:(NSEvent *)event {
    if (!self.started || !self.guestPTPActive) return NO;
    if (!gMTPadCount && !_momentumUntilMs) return NO;
    if (!event.hasPreciseScrollingDeltas) return NO;
    NSEventPhase phase = event.phase;
    NSEventPhase momentum = event.momentumPhase;
    if (!phase && !momentum) return NO;
    if (VIMPTPIsInjectedScroll(event)) return NO;

    VIMMTDrainToClientsOnMain();
    uint64_t now = VIMPTPNowMs();

    if (![self isTargetEligibleForEvent:event]) {
        if (_activeCount > 0) [self cancelActiveGesture];
        return NO;
    }

    NSEventPhase endMask = NSEventPhaseEnded | NSEventPhaseCancelled;
    if (momentum) {
        if (!_momentumUntilMs || now >= _momentumUntilMs) return NO;
        if (momentum & endMask) _momentumUntilMs = 0;
        else _momentumUntilMs = now + VIM_PTP_MOMENTUM_MS;
        return YES;
    }

    if ((phase & (NSEventPhaseBegan | NSEventPhaseChanged)) &&
        (event.scrollingDeltaX != 0 || event.scrollingDeltaY != 0)) {
        VIMMTCheckCallbackHealth(now);
    }

    if (_activeCount > 0 || VIMMTAnyPadRecentlyActive(now, VIM_PTP_RECENT_MT_MS)) {
        if (phase & endMask) {
            _momentumUntilMs = now + VIM_PTP_MOMENTUM_MS;
        }
        return YES;
    }

    return NO;
}

- (BOOL)handleGestureEvent:(NSEvent *)event {
    if (!self.started || !self.guestPTPActive || !gMTPadCount) return NO;
    VIMMTDrainToClientsOnMain();
    uint64_t now = VIMPTPNowMs();
    if (![self isTargetEligibleForEvent:event]) return NO;
    return _activeCount > 0 || VIMMTAnyPadRecentlyActive(now, VIM_PTP_RECENT_MT_MS);
}

- (BOOL)shouldSuppressSynthesizedRightClick:(NSEvent *)event {
    if (!self.started || !self.guestPTPActive || !gMTPadCount) return NO;
    VIMMTDrainToClientsOnMain();
    uint64_t now = VIMPTPNowMs();
    /* Only suppress when fingers are already lifted (macOS tap-to-right-click
     * fires rightMouseDown after lift) and within 100 ms of a native 2-finger
     * PTP tap. Physical clicks arrive while fingers are still down and pass
     * through after cancelling the touch session. */
    if (_activeCount == 0 &&
        _lastTwoFingerTapEndMs > 0 &&
        now >= _lastTwoFingerTapEndMs &&
        (now - _lastTwoFingerTapEndMs) <= VIM_PTP_TAP_RIGHT_WINDOW_MS &&
        (NSEvent.pressedMouseButtons & (1u << 1)) == 0 &&
        event.subtype == NSEventSubtypeMouseEvent) {
        _lastTwoFingerTapEndMs = 0;
        return YES;
    }
    return NO;
}

#pragma mark - Diagnostics & Synthetic Self-Test

- (NSDictionary *)diagnosticSnapshot {
    return @{
        @"Mode": @"native-raw-2to5",
        @"SocketPath": self.socketPath ?: @"",
        @"SocketConnected": @(self.socketConnected),
        @"InputMode": @(self.guestInputMode),
        @"FuncSwitches": @(self.guestFuncSwitches),
        @"Active": @(self.guestPTPActive),
        @"ActiveContacts": @(_activeCount),
        @"FramesSent": @(_totalFramesSent),
        @"DeliveredReports": @(self.deliveredReports),
        @"TrackpadCount": @(gMTPadCount),
    };
}

- (void)sendSyntheticTwoFingerScrollDeltaY:(int)deltaY
                                     steps:(NSUInteger)steps
                                completion:(void (^)(NSDictionary *result))completion {
    if (!self.guestPTPActive) {
        completion(@{@"ok": @NO, @"error": @"ptp_not_active", @"status": [self diagnosticSnapshot]});
        return;
    }
    NSUInteger clampedSteps = MAX((NSUInteger)4, MIN((NSUInteger)60, steps));
    int startY = (deltaY < 0) ? 7200 : 2400;
    int endY = VIMPTPClamp(startY + deltaY, 800, (int)VIM_PTP_LOGICAL_MAX_Y - 800);
    uint8_t cid0 = [self allocateContactIdAvoiding:NULL usedCount:0];
    uint8_t used[1] = { cid0 };
    uint8_t cid1 = [self allocateContactIdAvoiding:used usedCount:1];
    uint32_t beforeDelivered = self.deliveredReports;

    __block NSUInteger stepIdx = 0;
    __weak typeof(self) weakSelf = self;
    void (^sendFrame)(int y, BOOL tip) = ^(int y, BOOL tip) {
        VIMPrecisionTouchpad *s = weakSelf;
        if (!s) return;
        VIMPTPTouchReport r = {0};
        r.reportId = VIM_PTP_REPORT_ID_TOUCH;
        r.contactCount = 2;
        r.contacts[0].flagsId = VIMPTPMakeFlagsId(YES, tip, cid0);
        r.contacts[0].x = OSSwapHostToLittleInt16(6600);
        r.contacts[0].y = OSSwapHostToLittleInt16((uint16_t)y);
        r.contacts[1].flagsId = VIMPTPMakeFlagsId(YES, tip, cid1);
        r.contacts[1].x = OSSwapHostToLittleInt16(9000);
        r.contacts[1].y = OSSwapHostToLittleInt16((uint16_t)y);
        uint64_t ticks = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 100000ULL;
        [s submitTouchReport:r ticks:ticks nowMs:VIMPTPNowMs()];
    };

    NSTimer *timer = [NSTimer timerWithTimeInterval:0.008 repeats:YES block:^(NSTimer *t) {
        VIMPrecisionTouchpad *s = weakSelf;
        if (!s || !s.guestPTPActive) {
            [t invalidate];
            completion(@{@"ok": @NO, @"error": @"ptp_disconnected"});
            return;
        }
        if (stepIdx <= clampedSteps) {
            int y = startY + (int)llround((double)(endY - startY) * (double)stepIdx / (double)clampedSteps);
            sendFrame(y, YES);
            stepIdx++;
        } else {
            [t invalidate];
            sendFrame(endY, NO);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
                VIMPrecisionTouchpad *s2 = weakSelf;
                if (!s2) { completion(@{@"ok": @NO, @"error": @"deallocated"}); return; }
                VIMPTPWireHostMsg ping = {0};
                ping.magic[0] = VIM_PTP_WIRE_HOST_MAGIC_0;
                ping.magic[1] = VIM_PTP_WIRE_HOST_MAGIC_1;
                ping.cmd = VIM_PTP_WIRE_CMD_PING;
                [s2 writeWireMessage:&ping];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 80 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
                    VIMPrecisionTouchpad *s3 = weakSelf;
                    if (!s3) { completion(@{@"ok": @NO, @"error": @"deallocated"}); return; }
                    completion(@{
                        @"ok": @YES,
                        @"sent_frames": @(clampedSteps + 2),
                        @"delivered_before": @(beforeDelivered),
                        @"delivered_after": @(s3.deliveredReports),
                        @"status": [s3 diagnosticSnapshot],
                    });
                });
            });
        }
    }];
    [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
}

@end
