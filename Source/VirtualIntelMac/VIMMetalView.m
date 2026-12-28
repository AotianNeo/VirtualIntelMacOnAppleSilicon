#import "VIMMetalView.h"
#import "VIMDisplayFingerprint.h"
#import "VIMLocalization.h"
#import <Metal/Metal.h>
#if __has_include(<MetalFX/MetalFX.h>)
#import <MetalFX/MetalFX.h>
#define VIM_HAS_METALFX 1
#else
#define VIM_HAS_METALFX 0
#endif
#import <QuartzCore/CAMetalLayer.h>
#import <QuartzCore/CATransaction.h>
#import <QuartzCore/CAMediaTimingFunction.h>
#import <QuartzCore/CADisplayLink.h>
#import <CoreVideo/CVDisplayLink.h>
#import <IOKit/hidsystem/IOLLEvent.h>
#include <mach/mach_time.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <math.h>
#include <dlfcn.h>
#include <os/lock.h>
@import ApplicationServices;
@import GameController;

@class VIMMetalView;

@interface VIMDisplayLinkTarget : NSObject
@property(nonatomic, weak) VIMMetalView *view;
- (void)displayLinkTick:(id)sender;
@end

@interface VIMVsyncRunner : NSObject {
    NSCondition *_readyCondition;
    NSThread *_thread;
    NSMachPort *_keepAlivePort;
    BOOL _stopped;
}
@property(nonatomic, readonly, nullable) NSRunLoop *runLoop;
@property(nonatomic, readonly, nullable) CFRunLoopRef cfRunLoop;
- (void)start;
- (void)performBlock:(void (^)(void))block;
- (void)stop;
@end

@implementation VIMVsyncRunner
- (void)start {
    if (_thread) return;
    _readyCondition = [NSCondition new];
    _thread = [[NSThread alloc] initWithTarget:self selector:@selector(threadMain) object:nil];
    _thread.name = @"com.aotianneo.chimeravm.vsync";
    _thread.qualityOfService = NSQualityOfServiceUserInitiated;
    [_thread start];
    [_readyCondition lock];
    while (!_cfRunLoop && !_stopped) {
        [_readyCondition wait];
    }
    [_readyCondition unlock];
}
- (void)threadMain {
    @autoreleasepool {
        NSRunLoop *rl = [NSRunLoop currentRunLoop];
        NSMachPort *port = (NSMachPort *)[NSMachPort port];
        [rl addPort:port forMode:NSRunLoopCommonModes];
        [_readyCondition lock];
        _runLoop = rl;
        _cfRunLoop = [rl getCFRunLoop];
        _keepAlivePort = port;
        [_readyCondition broadcast];
        [_readyCondition unlock];
        while (!_stopped) {
            @autoreleasepool {
                [rl runMode:NSDefaultRunLoopMode beforeDate:[NSDate distantFuture]];
            }
        }
        [rl removePort:port forMode:NSRunLoopCommonModes];
    }
}
- (void)performBlock:(void (^)(void))block {
    if (!block) return;
    CFRunLoopRef rl = _cfRunLoop;
    if (!rl || _stopped) return;
    if (CFRunLoopGetCurrent() == rl) {
        block();
        return;
    }
    CFRunLoopPerformBlock(rl, kCFRunLoopCommonModes, block);
    CFRunLoopWakeUp(rl);
}
- (void)stop {
    _stopped = YES;
    CFRunLoopRef rl = _cfRunLoop;
    if (rl) {
        CFRunLoopPerformBlock(rl, kCFRunLoopCommonModes, ^{
            CFRunLoopStop(CFRunLoopGetCurrent());
        });
        CFRunLoopWakeUp(rl);
    }
}
@end

static uint64_t VIMMonotonicTimeNs(void) {
    static mach_timebase_info_data_t info;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mach_timebase_info(&info); });
    uint64_t t = mach_absolute_time();
    if (info.numer == info.denom || info.denom == 0) return t;
    return (uint64_t)((__uint128_t)t * info.numer / info.denom);
}

// Both presentation and GPU completion resolve on the main queue. Neither
// callback alone establishes that these particular pixels were displayed.
@interface VIMPresentedFingerprint : NSObject
@property BOOL gpuReady, presentationReady, valid, consumed;
@property uint64_t fingerprint;
@property uint64_t regionFingerprint;
@property CFTimeInterval presentedAt;
@property CFTimeInterval offeredAt, submittedAt, completionObservedAt;
@property BOOL directSurface;
@property NSUInteger epoch, generation, width, height;
@property uint32_t marker;
@end
@implementation VIMPresentedFingerprint
@end

@interface VIMMetalView ()
@property(nonatomic, readwrite, nullable) id<MTLDevice> device;
@property id<MTLCommandQueue> queue;
@property id<MTLBuffer> frameBuffer;
@property CAMetalLayer *presentationLayer;
@property CALayer *previewBackdropLayer;
@property BOOL frameInFlight;
@property BOOL syntheticRedrawInFlight;
@property BOOL pendingCPUFrameValid;
@property NSUInteger pendingCPUWidth,pendingCPUHeight,pendingCPUStride,pendingCPUEpoch;
@property CFTimeInterval pendingCPUOfferedAt;
@property(nonatomic,copy) void (^pendingCPUCompletion)(BOOL);
@property(nonatomic,strong) dispatch_queue_t drawableAcquisitionQueue;
@property NSUInteger coalescedBeforeEncoding;
// One latest immutable GPU source, held through the caller's completion
// capability. Busy consumers may coalesce intermediate versions, never lose
// the final version merely because the preceding blit has not completed.
@property(nonatomic) id<MTLTexture> pendingSurfaceTexture;
@property(nonatomic) NSUInteger pendingSurfaceWidth,pendingSurfaceHeight,pendingSurfaceEpoch;
@property CFTimeInterval pendingSurfaceOfferedAt;
@property(nonatomic,copy) void (^pendingSurfaceCompletion)(BOOL);
@property(atomic, readwrite) NSUInteger displayEpoch;
@property NSUInteger displayPowerUpdates;
@property NSUInteger presentationLayoutUpdates;
@property(nonatomic, readwrite) NSUInteger completedFrames;
@property BOOL customPresentationTransitionActive;
@property NSUInteger presentationTransitionGeneration;
@property id<MTLRenderPipelineState> lumaSamplePipeline;
@property id<MTLTexture> lumaSampleTexture;
@property id<MTLBuffer> lumaSampleBuffer;
@property BOOL lumaSampleInFlight;
@property CFTimeInterval lastFrameCompletedAt;
// Opt-in pacing diagnosis, independent of GPU-completion/ownership ACKs.
@property BOOL measurePresentation;
@property NSUInteger presentedFrames;
@property NSUInteger skippedPresentations;
@property NSUInteger reorderedPresentations;
@property CFTimeInterval firstPresentedAt;
@property CFTimeInterval lastPresentedAt;
@property double nextDrawableSeconds;
@property double nextDrawableMaxSeconds;
@property BOOL measureFingerprint;
@property id<MTLComputePipelineState> fingerprintPipeline;
@property BOOL fingerprintSingleSIMD;
@property id<MTLBuffer> fingerprintBuffer;
@property NSString *fingerprintError;
@property NSUInteger fingerprintFrames, distinctFrames, duplicateFrames, fingerprintFailures, fingerprintReordered;
@property NSUInteger fingerprintGeneration, fingerprintUnpresented;
@property NSMutableArray *fingerprintTrace;
@property NSMutableArray *fingerprintPipelineTrace;
@property NSMutableArray *fingerprintUnpresentedTrace;
@property NSUInteger fingerprintTraceDropped;
@property(nonatomic) NSRect fingerprintMarkerRect;
@property NSUInteger fingerprintEpoch, fingerprintWidth, fingerprintHeight;
@property uint64_t lastFingerprint;
@property CFTimeInterval lastFingerprintAt, lastDistinctAt;
@property id<MTLTexture> lastPresentedTexture;
@property id<MTLTexture> lastGuestTexture;
@property id<MTLRenderPipelineState> nearestPipeline;
@property id<MTLRenderPipelineState> linearPipeline;
@property id<MTLRenderPipelineState> metalFXBlendPipeline;
@property id<MTLRenderPipelineState> fsrEasuPipeline;
@property id<MTLRenderPipelineState> fsrRcasPipeline;
@property(nonatomic, strong) id spatialScaler;
@property NSUInteger spatialInputWidth, spatialInputHeight, spatialOutputWidth, spatialOutputHeight;
@property(nonatomic, strong) id<MTLTexture> spatialInputTexture;
@property(nonatomic, strong) id<MTLTexture> spatialOutputTexture;
@property(nonatomic, strong) id<MTLTexture> fsrEasuTexture;
@property BOOL lastFrameUsedMetalFX;
@property BOOL lastFrameUsedFSR1;
@property BOOL lastFrameWasDirectSurface;
@property NSUInteger lastFrameStride;
@property double rawRelRemainderX;
@property double rawRelRemainderY;
@property CFTimeInterval lastGCMouseDeltaTime;
@property BOOL countedAsRawMouseActive;
@property CGSize guestPixelSize;
@property(nonatomic, copy) NSString *diagnosticsDirectory;
@property NSMutableSet *pressedKeys;
@property NSTrackingArea *mouseTracking;
@property NSCursor *guestCursor;
@property NSCursor *hiddenCursor;
@property(nonatomic) BOOL hostCursorHidden;
@property NSUInteger cursorGlyphUpdates;
@property NSUInteger cursorVisibilityUpdates;
@property NSUInteger cursorReassertCount;
@property(nonatomic, readwrite) NSUInteger cursorSetCount;
@property BOOL hasCachedCursorState;
@property BOOL cachedCursorInsideGuest;
@property BOOL cachedCursorActive;
@property BOOL cachedCursorRelative;
@property BOOL cachedCursorHidden;
@property(weak) NSCursor *cachedAppliedCursor;
@property NSInteger cachedCursorPixelX;
@property NSInteger cachedCursorPixelY;
@property NSData *cursorPixels;
@property NSSize cursorSize;
@property NSPoint cursorHotspot;
@property CGFloat cursorPixelsPerPoint;
@property(nonatomic) BOOL guestCursorVisible;
@property(nonatomic) BOOL inputCaptured;
@property(nonatomic) BOOL ownsResponderFocus;
@property(nonatomic) BOOL dragDropPerformed;
@property id keyMonitor;
@property id focusObserver;
@property id windowCloseObserver;
@property id becomeKeyObserver;
@property id appBecomeActiveObserver;
@property id appResignActiveObserver;
@property id menuBeginTrackingObserver;
@property id menuEndTrackingObserver;
@property id occlusionObserver;
@property id miniaturizeObserver;
@property id deminiaturizeObserver;
@property id screenObserver;
@property id screenParamsObserver;
@property BOOL hasReportedWindowVisibility;
@property BOOL lastReportedVisible;
@property BOOL lastReportedFocused;
@property uint32_t lastReportedHostHz;
@property CFTimeInterval lastInputPulseAt;
@property(nonatomic,strong) CADisplayLink *promotionDisplayLink API_AVAILABLE(macos(14.0));
@property(nonatomic,strong) VIMVsyncRunner *vsyncRunner;
@property(nonatomic,strong) VIMDisplayLinkTarget *vsyncTarget;
@property CGDirectDisplayID vsyncScreenID;
@property BOOL vsyncArmed;
@property uint32_t vsyncTargetHz;
@property BOOL vsyncRunning;
@property NSUInteger vsyncFallbackToken;
@property CFTimeInterval lastFrameSubmittedAt;
@property BOOL pausesSystemShortcuts;
@property BOOL releaseArmed,releaseSpoiled;
@property CGFloat wheelRemainderX;
@property CGFloat wheelRemainderY;
@property(nonatomic, copy, nullable) void (^pendingOccludedCapture)(NSData *_Nullable png);
@property(nonatomic, strong, nullable) id<MTLTexture> offscreenCaptureTexture;
@property NSImage *guestCursorImage;
@property NSPoint guestCursorHotspotPoints;
@property NSImageView *relativeCursorView;
@property NSPoint relativeCursorPoint;
@property BOOL touchReturnPending;
@property CGPoint touchReturnPoint;
@property BOOL cursorDecoupled;
@property BOOL suppressNextRightMouseUp;
@property(nonatomic) BOOL hostCommandDown;
- (NSEventModifierFlags)currentHostModifierFlags;
- (void)recordCompletedFrameAt:(CFTimeInterval)now;
- (nullable NSArray<NSDictionary *> *)pointerPositionEventsForEvent:(NSEvent *)event allowInactive:(BOOL)allowInactive;
@property(nonatomic) BOOL droppingViaFileHandler;
@property(nonatomic) BOOL sideButtonPressed;
@property(nonatomic) BOOL extraButtonPressed;
- (void)routeCapturedKey:(NSEvent *)event;
- (BOOL)releaseKeysTapped:(NSEvent *)event;
- (BOOL)recaptureOnReleaseTap:(NSEvent *)event;
- (void)applyRelativeMouseWarpAndAssociation:(BOOL)relative;
- (void)handleRawRelativeMouseDeltaX:(double)deltaX deltaY:(double)deltaY;
- (void)updateRawMouseActiveRegistration;
- (void)reapplyScalingFilterIfIdle;
- (void)cancelPendingSurface;
- (void)drainPendingSurface;
- (void)handleVsyncDisplayLinkTickFromCADisplayLink:(BOOL)fromCA;
@end

@implementation VIMDisplayLinkTarget
- (void)displayLinkTick:(id)sender {
    (void)sender;
    VIMMetalView *view = self.view;
    if (view) [view handleVsyncDisplayLinkTickFromCADisplayLink:YES];
}
@end

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static CVReturn VIMLegacyDisplayLinkCallback(CVDisplayLinkRef displayLink,
    const CVTimeStamp *inNow, const CVTimeStamp *inOutputTime,
    CVOptionFlags flagsIn, CVOptionFlags *flagsOut, void *displayLinkContext) {
    (void)displayLink; (void)inNow; (void)inOutputTime; (void)flagsIn; (void)flagsOut;
    VIMMetalView *view = (__bridge VIMMetalView *)displayLinkContext;
    if (view) [view handleVsyncDisplayLinkTickFromCADisplayLink:NO];
    return kCVReturnSuccess;
}
#pragma clang diagnostic pop

// Main-thread-owned, fixed-size counters: no image hashing/capture or per-frame
// logging. Bucket N covers [N,N+1) ms; 255 also contains all longer intervals.
typedef struct {
    uint64_t gaps[256];
    uint64_t submissionDelays[256];
    uint64_t gpuQueueDelays[256],gpuDurations[256],gpuCompletionDelays[256];
    uint64_t gpuTimed,gpuUnavailable;
    double gpuQueueSeconds,gpuWorkSeconds;
    uint64_t cpuCompletionDelays[256],cpuCompleted;
    double cpuCompletionSeconds;
} VIMPresentationTiming;

// While the guest has the keyboard, pausing the window server's system
// shortcuts makes Cmd+Space, Cmd+Tab, Shift+Cmd+3 and Opt+Cmd+Esc arrive as
// ordinary key events, with no permission. VM and remote desktop apps use the
// same private call. The pause covers the whole login session, so it is held
// only while input is captured, counted across windows; macOS lifts it if the
// app quits or crashes. Without the call, ordinary typing still works and
// system shortcuts stay with the host.
typedef int32_t (*VIMHotKeyConnection)(void);
typedef int32_t (*VIMSetHotKeyMode)(int32_t connection,int32_t mode);
static VIMSetHotKeyMode VIMHotKeyModeSetter(int32_t *connection) {
    static VIMSetHotKeyMode setter;static int32_t cid;static dispatch_once_t once;
    dispatch_once(&once,^{
        void *skyLight=dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight",RTLD_LAZY);
        VIMHotKeyConnection main=skyLight?(VIMHotKeyConnection)dlsym(skyLight,"SLSMainConnectionID"):NULL;
        VIMSetHotKeyMode set=skyLight?(VIMSetHotKeyMode)dlsym(skyLight,"SLSSetGlobalHotKeyOperatingMode"):NULL;
        if(!main||!set){   // the older CoreGraphics names
            main=(VIMHotKeyConnection)dlsym(RTLD_DEFAULT,"CGSMainConnectionID");
            set=(VIMSetHotKeyMode)dlsym(RTLD_DEFAULT,"CGSSetGlobalHotKeyOperatingMode");
        }
        if(main&&set){cid=main();if(cid)setter=set;}
    });
    if(connection)*connection=cid;
    return setter;
}
static BOOL VIMSetSystemShortcutsPaused(BOOL paused) {
    static NSInteger holders;int32_t connection;VIMSetHotKeyMode set=VIMHotKeyModeSetter(&connection);
    if(!set)return NO;
    if(paused){if(holders++==0&&set(connection,1)!=0){holders=0;return NO;}}   // 1: all system shortcuts off
    else if(holders>0&&--holders==0)set(connection,0);                         // 0: back on
    return YES;
}
typedef struct {
    NSEventModifierFlags aggregateFlag;
    NSString * __unsafe_unretained leftKey;
    NSString * __unsafe_unretained rightKey;
    NSUInteger leftMask;
    NSUInteger rightMask;
} VIMGuestModifierGroup;
enum { VIMRecentCompletionCapacity = 256 };

static NSHashTable<VIMMetalView *> *gVIMRawMouseViews;
static NSMutableSet<GCMouse *> *gVIMAttachedGCMice;
static id gVIMGCMouseConnectObserver;
static id gVIMGCMouseDisconnectObserver;
static dispatch_queue_t gVIMRawMouseQueue;
static NSInteger gVIMRawMouseViewCount = 0;
static _Atomic(int) gVIMRawMouseActiveCount = 0;
static _Atomic(BOOL) gVIMMenuTrackingActive = false;
static os_unfair_lock gVIMRawMouseDeltaLock = OS_UNFAIR_LOCK_INIT;
static double gVIMRawPendingDX = 0.0;
static double gVIMRawPendingDY = 0.0;
static BOOL gVIMRawDrainScheduled = NO;

static void VIMRawMouseClearPendingDeltas(void) {
    os_unfair_lock_lock(&gVIMRawMouseDeltaLock);
    gVIMRawPendingDX = 0.0;
    gVIMRawPendingDY = 0.0;
    os_unfair_lock_unlock(&gVIMRawMouseDeltaLock);
}

static void VIMRawMouseAttach(GCMouse *mouse) {
    if (!mouse || !mouse.mouseInput || [gVIMAttachedGCMice containsObject:mouse]) return;
    [gVIMAttachedGCMice addObject:mouse];
    if (gVIMRawMouseQueue) mouse.handlerQueue = gVIMRawMouseQueue;
    mouse.mouseInput.mouseMovedHandler = ^(GCMouseInput *mouseInput, float deltaX, float deltaY) {
        (void)mouseInput;
        if (atomic_load_explicit(&gVIMRawMouseActiveCount, memory_order_relaxed) <= 0 ||
            atomic_load_explicit(&gVIMMenuTrackingActive, memory_order_relaxed)) return;
        if (!isfinite(deltaX) || !isfinite(deltaY) || (deltaX == 0.0f && deltaY == 0.0f)) return;
        os_unfair_lock_lock(&gVIMRawMouseDeltaLock);
        if (atomic_load_explicit(&gVIMRawMouseActiveCount, memory_order_relaxed) <= 0 ||
            atomic_load_explicit(&gVIMMenuTrackingActive, memory_order_relaxed)) {
            os_unfair_lock_unlock(&gVIMRawMouseDeltaLock);
            return;
        }
        gVIMRawPendingDX += (double)deltaX;
        gVIMRawPendingDY += (double)deltaY;
        BOOL needDispatch = !gVIMRawDrainScheduled;
        gVIMRawDrainScheduled = YES;
        os_unfair_lock_unlock(&gVIMRawMouseDeltaLock);
        if (needDispatch) {
            dispatch_async(dispatch_get_main_queue(), ^{
                os_unfair_lock_lock(&gVIMRawMouseDeltaLock);
                double dx = gVIMRawPendingDX;
                double dy = gVIMRawPendingDY;
                gVIMRawPendingDX = 0.0;
                gVIMRawPendingDY = 0.0;
                gVIMRawDrainScheduled = NO;
                os_unfair_lock_unlock(&gVIMRawMouseDeltaLock);
                if (dx == 0.0 && dy == 0.0) return;
                for (VIMMetalView *view in gVIMRawMouseViews.allObjects) {
                    if (view.relativeMouseMode && view.relativeMouseRawInput &&
                        view.window.isKeyWindow && NSApp.isActive) {
                        [view handleRawRelativeMouseDeltaX:dx deltaY:dy];
                        break;
                    }
                }
            });
        }
    };
}

static void VIMRawMouseDetach(GCMouse *mouse) {
    if (!mouse) return;
    mouse.mouseInput.mouseMovedHandler = nil;
    [gVIMAttachedGCMice removeObject:mouse];
}

static void VIMRawMouseRegisterView(VIMMetalView *view) {
    if (!gVIMRawMouseViews) gVIMRawMouseViews = [NSHashTable weakObjectsHashTable];
    if (!gVIMAttachedGCMice) gVIMAttachedGCMice = [NSMutableSet set];
    if (!gVIMRawMouseQueue) {
        gVIMRawMouseQueue = dispatch_queue_create("com.aotianneo.chimeravm.raw-mouse",
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0));
    }
    [gVIMRawMouseViews addObject:view];
    gVIMRawMouseViewCount++;
    if (!gVIMGCMouseConnectObserver) {
        gVIMGCMouseConnectObserver = [NSNotificationCenter.defaultCenter
            addObserverForName:GCMouseDidConnectNotification object:nil queue:NSOperationQueue.mainQueue
            usingBlock:^(NSNotification *note) {
                if (gVIMRawMouseViewCount > 0 && [note.object isKindOfClass:GCMouse.class]) {
                    VIMRawMouseAttach((GCMouse *)note.object);
                }
            }];
    }
    if (!gVIMGCMouseDisconnectObserver) {
        gVIMGCMouseDisconnectObserver = [NSNotificationCenter.defaultCenter
            addObserverForName:GCMouseDidDisconnectNotification object:nil queue:NSOperationQueue.mainQueue
            usingBlock:^(NSNotification *note) {
                if ([note.object isKindOfClass:GCMouse.class]) {
                    VIMRawMouseDetach((GCMouse *)note.object);
                }
            }];
    }
    for (GCMouse *mouse in GCMouse.mice) {
        VIMRawMouseAttach(mouse);
    }
}

static void VIMRawMouseUnregisterCountOnMain(void) {
    if (gVIMRawMouseViewCount > 0) gVIMRawMouseViewCount--;
    if (gVIMRawMouseViewCount > 0) return;
    if (gVIMGCMouseConnectObserver) {
        [NSNotificationCenter.defaultCenter removeObserver:gVIMGCMouseConnectObserver];
        gVIMGCMouseConnectObserver = nil;
    }
    if (gVIMGCMouseDisconnectObserver) {
        [NSNotificationCenter.defaultCenter removeObserver:gVIMGCMouseDisconnectObserver];
        gVIMGCMouseDisconnectObserver = nil;
    }
    for (GCMouse *mouse in gVIMAttachedGCMice.allObjects) {
        mouse.mouseInput.mouseMovedHandler = nil;
    }
    [gVIMAttachedGCMice removeAllObjects];
    VIMRawMouseClearPendingDeltas();
}

static void VIMRawMouseUnregisterCount(void) {
    if (NSThread.isMainThread) {
        VIMRawMouseUnregisterCountOnMain();
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            VIMRawMouseUnregisterCountOnMain();
        });
    }
}

@implementation VIMMetalView {
    VIMPresentationTiming _presentationTiming;
    uint64_t _distinctGaps[256];
    CFTimeInterval _recentCompletionTimes[VIMRecentCompletionCapacity];
    NSUInteger _recentCompletionHead;
    NSUInteger _recentCompletionCount;
    _Atomic BOOL _vsyncArmedAtomic;
    _Atomic uint32_t _vsyncHostHzAtomic;
    _Atomic uint32_t _vsyncTargetHzAtomic;
    _Atomic BOOL _promotionActiveAtomic;
    _Atomic CFTimeInterval _lastFrameSubmittedAtAtomic;
    _Atomic BOOL _caDisplayLinkTickedAtomic;
    _Atomic BOOL _usingFallbackCVDisplayLinkAtomic;
    _Atomic uint64_t _lastVsyncTickNsAtomic;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CVDisplayLinkRef _legacyDisplayLink;
#pragma clang diagnostic pop
}
@synthesize displaySleeping=_displaySleeping;
@synthesize guestDisplaySleeping=_guestDisplaySleeping;
- (void)handleVsyncDisplayLinkTickFromCADisplayLink:(BOOL)fromCA {
    if (fromCA) {
        atomic_store_explicit(&_caDisplayLinkTickedAtomic, YES, memory_order_release);
        if (atomic_exchange_explicit(&_usingFallbackCVDisplayLinkAtomic, NO, memory_order_acq_rel)) {
            __weak VIMMetalView *weakSelf = self;
            dispatch_async(dispatch_get_main_queue(), ^{
                [weakSelf updateDisplayLinkPauseState];
            });
        }
    } else if (atomic_load_explicit(&_caDisplayLinkTickedAtomic, memory_order_acquire) &&
               !atomic_load_explicit(&_usingFallbackCVDisplayLinkAtomic, memory_order_acquire)) {
        return;
    }
    BOOL armed = atomic_load_explicit(&_vsyncArmedAtomic, memory_order_acquire);
    uint32_t hostHz = atomic_load_explicit(&_vsyncHostHzAtomic, memory_order_relaxed);
    if (armed) {
        uint64_t nowNs = VIMMonotonicTimeNs();
        uint32_t targetHz = atomic_load_explicit(&_vsyncTargetHzAtomic, memory_order_relaxed);
        if (!fromCA && targetHz >= 24 && hostHz > targetHz) {
            uint64_t minIntervalNs = (1000000000ULL / targetHz) * 85ULL / 100ULL;
            uint64_t prevNs = atomic_load_explicit(&_lastVsyncTickNsAtomic, memory_order_relaxed);
            if (prevNs != 0 && nowNs > prevNs && (nowNs - prevNs) < minIntervalNs) {
                return;
            }
            if (!atomic_compare_exchange_weak_explicit(&_lastVsyncTickNsAtomic, &prevNs, nowNs,
                                                       memory_order_acq_rel, memory_order_relaxed)) {
                return;
            }
        } else {
            atomic_store_explicit(&_lastVsyncTickNsAtomic, nowNs, memory_order_relaxed);
        }
        void (^handler)(uint64_t, uint32_t) = self.vsyncTickHandler;
        if (handler) handler(nowNs, hostHz);
        return;
    }
    if (atomic_load_explicit(&_promotionActiveAtomic, memory_order_relaxed)) {
        CFTimeInterval lastSub = atomic_load_explicit(&_lastFrameSubmittedAtAtomic, memory_order_relaxed);
        if (CACurrentMediaTime() - lastSub > 0.5) {
            atomic_store_explicit(&_promotionActiveAtomic, NO, memory_order_relaxed);
            __weak VIMMetalView *weakSelf = self;
            dispatch_async(dispatch_get_main_queue(), ^{
                [weakSelf updateDisplayLinkPauseState];
            });
        }
    }
}
- (void)recordCompletedFrameAt:(CFTimeInterval)now {
    self.completedFrames++;
    self.lastFrameCompletedAt=now;
    _recentCompletionTimes[_recentCompletionHead]=now;
    _recentCompletionHead=(_recentCompletionHead+1)%VIMRecentCompletionCapacity;
    if(_recentCompletionCount<VIMRecentCompletionCapacity)_recentCompletionCount++;
    if(self.framePresentedObserver)self.framePresentedObserver(self.completedFrames);
}
- (NSDictionary *)livePerformanceSnapshot {
    NSAssert(NSThread.isMainThread,@"Performance snapshot is main-thread owned");
    CFTimeInterval now=CACurrentMediaTime();
    NSUInteger count=_recentCompletionCount;
    CFTimeInterval ordered[VIMRecentCompletionCapacity];
    NSUInteger start=(count==VIMRecentCompletionCapacity)?_recentCompletionHead:0;
    for(NSUInteger i=0;i<count;i++)ordered[i]=_recentCompletionTimes[(start+i)%VIMRecentCompletionCapacity];
    NSUInteger framesLastSec=0;
    double gapsMs[VIMRecentCompletionCapacity];NSUInteger gapCount=0;
    for(NSUInteger i=0;i<count;i++) {
        if(now-ordered[i]<=1.0)framesLastSec++;
        if(i>0) {
            double dt=(ordered[i]-ordered[i-1])*1000.0;
            if(dt>0.1&&dt<1000.0)gapsMs[gapCount++]=dt;
        }
    }
    double p50=0,p90=0;
    if(gapCount>0) {
        for(NSUInteger i=1;i<gapCount;i++){double v=gapsMs[i];NSInteger j=(NSInteger)i-1;while(j>=0&&gapsMs[j]>v){gapsMs[j+1]=gapsMs[j];j--;}gapsMs[j+1]=v;}
        p50=gapsMs[gapCount/2];
        p90=gapsMs[(NSUInteger)MIN(gapCount-1,(gapCount*9)/10)];
    }
    BOOL active=(count>0&&(now-ordered[count-1])<1.5);
    double backingScale=self.window.backingScaleFactor>0?self.window.backingScaleFactor:1.0;
    double guestW=self.guestPixelSize.width;
    double logicalW=(!NSIsEmptyRect(self.customPresentationRect)&&self.bounds.size.width>0)
        ?(double)self.bounds.size.width
        :(self.presentationLayer.frame.size.width>0?(double)self.presentationLayer.frame.size.width:(double)self.bounds.size.width);
    double guestScale=(guestW>0.0&&logicalW>0.0)?(round((guestW/logicalW)*100.0)/100.0):backingScale;
    NSString *scalingFilterName=@"linear";
    switch(self.scalingFilter) {
        case VIMMetalScalingFilterMetalFX:
            scalingFilterName=[VIMMetalView supportsMetalFXScaling]?@"metalfx":@"linear";
            break;
        case VIMMetalScalingFilterFSR1:
            scalingFilterName=@"fsr1";
            break;
        case VIMMetalScalingFilterNearest:
            scalingFilterName=@"nearest";
            break;
        case VIMMetalScalingFilterLinear:
        default:
            scalingFilterName=@"linear";
            break;
    }
    NSString *colorSpaceName=self.window.colorSpace.localizedName;
    if(!colorSpaceName.length)colorSpaceName=NSScreen.mainScreen.colorSpace.localizedName;
    if(!colorSpaceName.length)colorSpaceName=@"sRGB";
    return @{@"FPS":@(active?framesLastSec:0),
             @"P50Ms":@(active?p50:0),
             @"P90Ms":@(active?p90:0),
             @"PixelWidth":@(self.guestPixelSize.width),
             @"PixelHeight":@(self.guestPixelSize.height),
             @"BackingScale":@(backingScale),
             @"GuestScale":@(guestScale),
             @"ScalingFilter":scalingFilterName,
             @"TargetRefreshHz":@([self currentHostRefreshHz]),
             @"ColorSpace":colorSpaceName,
             @"EDREnabled":@(self.presentationLayer.wantsExtendedDynamicRangeContent),
             @"CompletedFrames":@(self.completedFrames),
             @"CoalescedFrames":@(self.coalescedBeforeEncoding)};
}
- (NSDictionary *)frameDiagnostics {
    NSAssert(NSThread.isMainThread,@"Frame geometry is main-thread owned");
    NSMutableDictionary *result=[@{@"PixelWidth":@(self.guestPixelSize.width),@"PixelHeight":@(self.guestPixelSize.height),
        @"DrawableWidth":@(self.lastPresentedTexture.width),@"DrawableHeight":@(self.lastPresentedTexture.height),
        @"ViewWidth":@(self.bounds.size.width),@"ViewHeight":@(self.bounds.size.height),
        @"BackingScale":@(self.window.backingScaleFactor),@"Sleeping":@(self.displaySleeping),
        @"GuestDisplaySleeping":@(self.guestDisplaySleeping),@"DisplayPowerUpdates":@(self.displayPowerUpdates),
        @"ApplicationActive":@(NSApp.active),@"WindowKey":@(self.window.keyWindow),
        @"WindowOcclusionVisible":@((self.window.occlusionState&NSWindowOcclusionStateVisible)!=0),
        @"PresentationHidden":@(self.presentationLayer.hidden),@"LayoutUpdates":@(self.presentationLayoutUpdates),
        @"CompletedFrames":@(self.completedFrames),@"LastCompletionTime":@(self.lastFrameCompletedAt),
        @"FrameStorageBytes":@(self.frameBuffer.length),
        @"MaximumDrawableCount":@(self.presentationLayer.maximumDrawableCount),
        @"ScalingFilter":self.presentationLayer.magnificationFilter?:@"",
        @"ScalingMode":(self.scalingFilter==VIMMetalScalingFilterMetalFX?@"metalfx":(self.scalingFilter==VIMMetalScalingFilterFSR1?@"fsr1":(self.scalingFilter==VIMMetalScalingFilterNearest?@"nearest":@"linear"))),
        @"MetalFXSupported":@([VIMMetalView supportsMetalFXScaling]),
        @"MetalFXActive":@(self.lastFrameUsedMetalFX),
        @"MetalFXSharpness":@((NSInteger)llround(self.metalFXSharpness*100.0f)),
        @"AsynchronousDrawableAcquisition":@(self.asynchronousDrawableAcquisition),
        @"CoalescedBeforeEncoding":@(self.coalescedBeforeEncoding),
        @"VsyncRunning":@(self.vsyncRunning),
        @"VsyncArmed":@(self.vsyncArmed),
        @"VsyncTargetHz":@(self.vsyncTargetHz),
        @"AdaptiveRefresh":@(self.adaptiveRefresh),
        @"ScalingFilterMode":@(self.scalingFilter),
        @"FSRSharpness":@(self.fsrSharpness),
        @"FSR1Active":@(self.lastFrameUsedFSR1),
        @"DirectSurfaceActive":@(self.lastFrameWasDirectSurface),
        @"RelativeMouseRawInput":@(self.relativeMouseRawInput)} mutableCopy];
    if(@available(macOS 14.0,*)) {
        result[@"PromotionDisplayLinkCreated"]=@(self.promotionDisplayLink!=nil);
        result[@"PromotionDisplayLinkActive"]=@(self.promotionDisplayLink!=nil&&!self.promotionDisplayLink.paused);
    }
    if(self.measurePresentation) {
        NSMutableArray *gaps=[NSMutableArray arrayWithCapacity:256];
        NSMutableArray *delays=[NSMutableArray arrayWithCapacity:256];
        NSMutableArray *gpuQueue=[NSMutableArray arrayWithCapacity:256];
        NSMutableArray *gpuWork=[NSMutableArray arrayWithCapacity:256];
        NSMutableArray *gpuCompletion=[NSMutableArray arrayWithCapacity:256];
        NSMutableArray *cpuCompletion=[NSMutableArray arrayWithCapacity:256];
        for(NSUInteger i=0;i<256;i++) {
            [gaps addObject:@(_presentationTiming.gaps[i])];
            [delays addObject:@(_presentationTiming.submissionDelays[i])];
            [gpuQueue addObject:@(_presentationTiming.gpuQueueDelays[i])];
            [gpuWork addObject:@(_presentationTiming.gpuDurations[i])];
            [gpuCompletion addObject:@(_presentationTiming.gpuCompletionDelays[i])];
            [cpuCompletion addObject:@(_presentationTiming.cpuCompletionDelays[i])];
        }
        result[@"PresentationTiming"]=@{@"PresentedFrames":@(self.presentedFrames),
            @"Skipped":@(self.skippedPresentations),@"ReorderedCallbacks":@(self.reorderedPresentations),
            @"FirstPresentedAt":@(self.firstPresentedAt),@"LastPresentedAt":@(self.lastPresentedAt),
            @"GapMillisecondsHistogram":gaps,@"SubmissionMillisecondsHistogram":delays,
            @"GPUCommandBuffersTimed":@(_presentationTiming.gpuTimed),
            @"GPUCommandBuffersUnavailable":@(_presentationTiming.gpuUnavailable),
            @"SubmissionToGPUStartMillisecondsHistogram":gpuQueue,
            @"GPUExecutionMillisecondsHistogram":gpuWork,
            @"SubmissionToGPUEndMillisecondsHistogram":gpuCompletion,
            @"SubmissionToGPUStartSeconds":@(_presentationTiming.gpuQueueSeconds),
            @"GPUExecutionSeconds":@(_presentationTiming.gpuWorkSeconds),
            @"CPUCommandBuffersCompleted":@(_presentationTiming.cpuCompleted),
            @"SubmissionToCPUCompletionMillisecondsHistogram":cpuCompletion,
            @"SubmissionToCPUCompletionSeconds":@(_presentationTiming.cpuCompletionSeconds),
            @"NextDrawableSeconds":@(self.nextDrawableSeconds),@"NextDrawableMaxSeconds":@(self.nextDrawableMaxSeconds)};
    }
    if(self.measureFingerprint || self.fingerprintFrames || self.fingerprintError.length) {
        NSMutableArray *gaps=[NSMutableArray arrayWithCapacity:256];
        for(NSUInteger i=0;i<256;i++)[gaps addObject:@(_distinctGaps[i])];
        result[@"DistinctPresentationTiming"]=@{@"Enabled":@(self.measureFingerprint),
            @"Generation":@(self.fingerprintGeneration),@"Unpresented":@(self.fingerprintUnpresented),
            @"PresentedFingerprintFrames":@(self.fingerprintFrames),@"DistinctFrames":@(self.distinctFrames),
            @"DuplicateFrames":@(self.duplicateFrames),@"Failures":@(self.fingerprintFailures),
            @"Reordered":@(self.fingerprintReordered),@"LastDistinctAt":@(self.lastDistinctAt),
            @"GapMillisecondsHistogram":gaps,@"Error":self.fingerprintError?:@"",
            @"Reduction":self.fingerprintSingleSIMD?@"one hardware-sized SIMD group per 16x16 tile":@"256-thread tree",
            @"Method":@"64-bit GPU fingerprint of every RGB pixel in the opaque presented layer; excludes alpha and the independent hardware cursor"};
        if(self.fingerprintTrace){
            NSMutableDictionary *d=[result[@"DistinctPresentationTiming"] mutableCopy];
            d[@"Trace"]=self.fingerprintTrace.copy;d[@"TraceDropped"]=@(self.fingerprintTraceDropped);
            d[@"TraceColumns"]=@[@"PresentedAt",@"RGBFingerprint",@"Changed",@"MarkerX",@"MarkerY",@"RegionRGBFingerprint"];
            d[@"PipelineTrace"]=self.fingerprintPipelineTrace.copy;
            d[@"PipelineTraceColumns"]=@[@"OfferedToViewAt",@"MetalCommitAt",@"CompletionObservedAt",@"PresentedAt",@"DirectIOSurface"];
            d[@"UnpresentedTrace"]=self.fingerprintUnpresentedTrace.copy;
            d[@"UnpresentedTraceColumns"]=@[@"SubmittedAt",@"ResolvedAt",@"RGBFingerprint",@"MarkerX",@"MarkerY",@"RegionRGBFingerprint",@"GPUValid"];
            result[@"DistinctPresentationTiming"]=d;
        }
    }
    return result;
}
- (void)setFingerprintMeasurementEnabled:(BOOL)enabled {
    NSAssert(NSThread.isMainThread,@"Fingerprint measurement is main-thread owned");
    self.fingerprintGeneration++;self.lastFingerprintAt=self.lastDistinctAt=0;
    self.measureFingerprint=NO;
    if(!enabled)return;
    if(!self.fingerprintPipeline) {
        // Diagnostic only, compiled once on first enable. No shader or buffer
        // is allocated in normal launches. Each 16x16 tile emits sixteen bytes
        // (eight hash bytes plus a bounded optional marker reduction);
        // the CPU never reads/copies the full guest image for this measurement.
        // One hardware-sized SIMD group visits every pixel of a tile, with
        // exact unsigned sums/minima and no threadgroup barriers. Query the
        // execution width, never assume Intel/AMD/Apple have the same width.
        // Keep the original tree for older families or compilation failure.
        BOOL preferSIMD=[self.device supportsFamily:MTLGPUFamilyMac2] ||
                        [self.device supportsFamily:MTLGPUFamilyApple7];
        NSError *error=nil;
        for(NSUInteger attempt=0;attempt<(preferSIMD?2:1);attempt++){
            BOOL single=preferSIMD && !attempt;
            id<MTLLibrary> library=[self.device newLibraryWithSource:VIMDisplayFingerprintSource(single?2:0) options:nil error:&error];
            id<MTLFunction> function=[library newFunctionWithName:@"fingerprint"];
            id<MTLComputePipelineState> pipeline=function?[self.device newComputePipelineStateWithFunction:function error:&error]:nil;
            if(pipeline.maxTotalThreadsPerThreadgroup>=256 && (!single ||
                (pipeline.threadExecutionWidth>0 && pipeline.threadExecutionWidth<=256))){
                self.fingerprintPipeline=pipeline;self.fingerprintSingleSIMD=single;break;
            }
        }
        if(!self.fingerprintPipeline || self.fingerprintPipeline.maxTotalThreadsPerThreadgroup<256) {
            self.fingerprintError=error.localizedDescription?:@"GPU fingerprint pipeline is unavailable.";return;
        }
    }
    if(self.fingerprintPipeline.maxTotalThreadsPerThreadgroup<256){
        self.fingerprintError=@"GPU fingerprint threadgroup size is unsupported.";return;
    }
    self.fingerprintError=nil;self.measureFingerprint=YES;
}
- (void)setFingerprintTraceEnabled:(BOOL)enabled {
    NSAssert(NSThread.isMainThread,@"Trace is main-thread owned");
    self.fingerprintTrace=enabled?[NSMutableArray array]:nil;self.fingerprintTraceDropped=0;
    self.fingerprintPipelineTrace=enabled?[NSMutableArray array]:nil;
    self.fingerprintUnpresentedTrace=enabled?[NSMutableArray array]:nil;
}
- (void)setFingerprintMarkerRect:(NSRect)rect {
    NSAssert(NSThread.isMainThread,@"Marker is main-thread owned");
    if(!isfinite(rect.origin.x)||!isfinite(rect.origin.y)||!isfinite(rect.size.width)||!isfinite(rect.size.height)||
       rect.origin.x<0||rect.origin.y<0||rect.size.width<0||rect.size.height<0||NSMaxX(rect)>8192||NSMaxY(rect)>8192)rect=NSZeroRect;
    _fingerprintMarkerRect=rect;
}
- (void)resolveFingerprint:(VIMPresentedFingerprint *)frame {
    NSAssert(NSThread.isMainThread,@"Fingerprint counters are main-thread owned");
    if(frame.consumed || !frame.gpuReady || !frame.presentationReady)return;
    frame.consumed=YES;
    if(frame.epoch!=self.displayEpoch || frame.generation!=self.fingerprintGeneration)return;
    if(frame.presentedAt<=0){
        self.fingerprintUnpresented++;
        // Diagnostic only: a completed GPU image is not necessarily displayed.
        // Keep its already-computed metadata separately so a skipped final
        // update can be distinguished from an intentionally coalesced frame.
        // Never feed these rows into visible-frame/latency counters. No new
        // image readback, shader work or normal-launch trace is introduced.
        if(self.fingerprintUnpresentedTrace){
            if(self.fingerprintUnpresentedTrace.count<4096)
                [self.fingerprintUnpresentedTrace addObject:@[@(frame.submittedAt),@(CACurrentMediaTime()),@(frame.fingerprint),
                    frame.marker==UINT32_MAX?@(-1):@(frame.marker&65535),frame.marker==UINT32_MAX?@(-1):@(frame.marker>>16),
                    @(frame.regionFingerprint),@(frame.valid)]];
            else self.fingerprintTraceDropped++;
        }
        return;
    }
    if(!frame.valid){self.fingerprintFailures++;return;}
    if(self.fingerprintEpoch!=frame.epoch) {
        self.fingerprintEpoch=frame.epoch;self.lastFingerprintAt=self.lastDistinctAt=0;
    }
    if(frame.presentedAt<self.lastFingerprintAt){self.fingerprintReordered++;return;}
    self.fingerprintFrames++;
    BOOL changed=!self.lastFingerprintAt || self.lastFingerprint!=frame.fingerprint ||
        self.fingerprintWidth!=frame.width || self.fingerprintHeight!=frame.height;
    if(changed){
        self.distinctFrames++;
        if(self.lastDistinctAt>0)self->_distinctGaps[(NSUInteger)MIN(255.,(frame.presentedAt-self.lastDistinctAt)*1000.)]++;
        self.lastDistinctAt=frame.presentedAt;
    } else self.duplicateFrames++;
    self.lastFingerprint=frame.fingerprint;self.lastFingerprintAt=frame.presentedAt;
    self.fingerprintWidth=frame.width;self.fingerprintHeight=frame.height;
    if(self.fingerprintTrace){
        if(self.fingerprintTrace.count<4096){
            [self.fingerprintTrace addObject:@[@(frame.presentedAt),@(frame.fingerprint),@(changed),
                frame.marker==UINT32_MAX?@(-1):@(frame.marker&65535),frame.marker==UINT32_MAX?@(-1):@(frame.marker>>16),@(frame.regionFingerprint)]];
            [self.fingerprintPipelineTrace addObject:@[@(frame.offeredAt),@(frame.submittedAt),
                @(frame.completionObservedAt),@(frame.presentedAt),@(frame.directSurface)]];
        }
        else self.fingerprintTraceDropped++;
    }
}
- (BOOL)setPresentationDrawableCount:(NSUInteger)count {
    NSAssert(NSThread.isMainThread,@"Presentation queue is main-thread owned");
    if(count!=2 && count!=3)return NO;
    self.presentationLayer.maximumDrawableCount=count;
    return self.presentationLayer.maximumDrawableCount==count;
}
- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.releaseWithControlOption=YES;
        self.guestHasNaturalScrolling=YES;
        _relativeMouseRawInput=YES;
        _metalFXSharpness = 0.40f;
        _fsrSharpness=0.50f;
        self.diagnosticsDirectory=NSProcessInfo.processInfo.environment[@"VIM_FRAME_DIAGNOSTICS"];
        self.measurePresentation=[NSProcessInfo.processInfo.environment[@"VIM_DISPLAY_TIMING"] isEqualToString:@"1"];
        self.device = MTLCreateSystemDefaultDevice(); self.queue = [self.device newCommandQueue];
        if(self.device) {
            static NSString *const kNearestShader =
                @"#include <metal_stdlib>\n"
                 "using namespace metal;\n"
                 "struct VOut { float4 pos [[position]]; float2 uv; };\n"
                 "vertex VOut vim_nearest_vs(uint vid [[vertex_id]]) {\n"
                 "    float2 p = float2((vid == 1) ? 3.0 : -1.0, (vid == 2) ? 3.0 : -1.0);\n"
                 "    VOut o; o.pos = float4(p, 0.0, 1.0);\n"
                 "    o.uv = float2((p.x + 1.0) * 0.5, (1.0 - p.y) * 0.5);\n"
                 "    return o;\n"
                 "}\n"
                 "fragment float4 vim_nearest_fs(VOut in [[stage_in]], texture2d<float> tex [[texture(0)]]) {\n"
                 "    constexpr sampler s(address::clamp_to_edge, filter::nearest);\n"
                 "    float4 c = tex.sample(s, in.uv);\n"
                 "    return float4(c.rgb, 1.0);\n"
                 "}\n"
                 "fragment float4 vim_linear_fs(VOut in [[stage_in]], texture2d<float> tex [[texture(0)]], constant float4 &sizes [[buffer(0)]]) {\n"
                 "    constexpr sampler s(address::clamp_to_edge, filter::linear);\n"
                 "    float2 texSize = max(sizes.zw, float2(1.0));\n"
                 "    float2 maxUV = max(sizes.xy - 0.5, float2(0.0)) / texSize;\n"
                 "    float2 uv = min(in.uv * (sizes.xy / texSize), maxUV);\n"
                 "    float4 c = tex.sample(s, uv);\n"
                 "    return float4(c.rgb, 1.0);\n"
                 "}\n"
                 "fragment float4 vim_metalfx_blend_fs(VOut in [[stage_in]],\n"
                 "                                     texture2d<float> srcTex [[texture(0)]],\n"
                 "                                     texture2d<float> fxTex [[texture(1)]],\n"
                 "                                     constant float &sharpness [[buffer(0)]]) {\n"
                 "    constexpr sampler sLin(address::clamp_to_edge, filter::linear);\n"
                 "    constexpr sampler sNear(address::clamp_to_edge, filter::nearest);\n"
                 "    float3 base = srcTex.sample(sLin, in.uv).rgb;\n"
                 "    float3 fx = fxTex.sample(sNear, in.uv).rgb;\n"
                 "    float2 srcSize = float2(srcTex.get_width(), srcTex.get_height());\n"
                 "    float2 p = in.uv * srcSize - 0.5;\n"
                 "    float2 p0 = floor(p);\n"
                 "    float2 inv = 1.0 / srcSize;\n"
                 "    float3 c00 = srcTex.sample(sNear, (p0 + float2(0.5, 0.5)) * inv).rgb;\n"
                 "    float3 c10 = srcTex.sample(sNear, (p0 + float2(1.5, 0.5)) * inv).rgb;\n"
                 "    float3 c01 = srcTex.sample(sNear, (p0 + float2(0.5, 1.5)) * inv).rgb;\n"
                 "    float3 c11 = srcTex.sample(sNear, (p0 + float2(1.5, 1.5)) * inv).rgb;\n"
                 "    float3 lo = min(min(c00, c10), min(c01, c11));\n"
                 "    float3 hi = max(max(c00, c10), max(c01, c11));\n"
                 "    const float3 lumaW = float3(0.299, 0.587, 0.114);\n"
                 "    float baseY = dot(base, lumaW);\n"
                 "    float fxY = dot(fx, lumaW);\n"
                 "    float loY = min(min(dot(c00, lumaW), dot(c10, lumaW)), min(dot(c01, lumaW), dot(c11, lumaW)));\n"
                 "    float hiY = max(max(dot(c00, lumaW), dot(c10, lumaW)), max(dot(c01, lumaW), dot(c11, lumaW)));\n"
                 "    float clampedFxY = clamp(fxY, loY, hiY);\n"
                 "    float3 clampedFx = clamp(fx, lo, hi);\n"
                 "    float3 lumaOnly = clamp(base + (clampedFxY - baseY), lo, hi);\n"
                 "    float s = saturate(sharpness);\n"
                 "    float chromaWeight = s * s * 0.35;\n"
                 "    float3 target = mix(lumaOnly, clampedFx, chromaWeight);\n"
                 "    return float4(mix(base, target, s), 1.0);\n"
                 "}\n"
                 "static inline void vim_fsr1_easu_set(thread float2 &dir, thread float &len,\n"
                 "                                     float w, float b, float d, float e, float f, float h) {\n"
                 "    float dc = f - d;\n"
                 "    float lenX = max(abs(f - e), abs(e - d));\n"
                 "    lenX = (lenX > 1e-5) ? (1.0 / lenX) : 0.0;\n"
                 "    dir.x += dc * w;\n"
                 "    lenX = saturate(abs(dc) * lenX);\n"
                 "    len += (lenX * lenX) * w;\n"
                 "    float ec = h - b;\n"
                 "    float lenY = max(abs(h - e), abs(e - b));\n"
                 "    lenY = (lenY > 1e-5) ? (1.0 / lenY) : 0.0;\n"
                 "    dir.y += ec * w;\n"
                 "    lenY = saturate(abs(ec) * lenY);\n"
                 "    len += (lenY * lenY) * w;\n"
                 "}\n"
                 "static inline void vim_fsr1_easu_tap(thread float3 &aC, thread float &aW,\n"
                 "                                     float2 off, float2 dir, float2 len2,\n"
                 "                                     float lob, float clp, float3 c) {\n"
                 "    float2 a = float2(off.x * dir.x + off.y * dir.y,\n"
                 "                      -off.x * dir.y + off.y * dir.x) * len2;\n"
                 "    float d2 = min(dot(a, a), clp);\n"
                 "    float wB = 0.4 * d2 - 1.0;\n"
                 "    float wA = lob * d2 - 1.0;\n"
                 "    wB *= wB;\n"
                 "    wA *= wA;\n"
                 "    wB = (25.0 / 16.0) * wB - (25.0 / 16.0 - 1.0);\n"
                 "    float w = wB * wA;\n"
                 "    aC += c * w;\n"
                 "    aW += w;\n"
                 "}\n"
                 "fragment float4 vim_fsr1_easu_fs(VOut in [[stage_in]],\n"
                 "                                 texture2d<float> srcTex [[texture(0)]],\n"
                 "                                 constant float4 &sizes [[buffer(0)]]) {\n"
                 "    constexpr sampler sNear(address::clamp_to_edge, filter::nearest);\n"
                 "    float2 srcSize = sizes.xy;\n"
                 "    float2 dstSize = sizes.zw;\n"
                 "    float2 texSize = float2(srcTex.get_width(), srcTex.get_height());\n"
                 "    float2 invSrc = 1.0 / texSize;\n"
                 "    float2 pp = in.pos.xy * (srcSize / dstSize) - 0.5;\n"
                 "    float2 fp = floor(pp);\n"
                 "    pp -= fp;\n"
                 "    float2 maxUV = (srcSize - 0.5) * invSrc;\n"
                 "    float3 b = srcTex.sample(sNear, min((fp + float2( 0.5, -0.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 c = srcTex.sample(sNear, min((fp + float2( 1.5, -0.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 e = srcTex.sample(sNear, min((fp + float2(-0.5,  0.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 f = srcTex.sample(sNear, min((fp + float2( 0.5,  0.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 g = srcTex.sample(sNear, min((fp + float2( 1.5,  0.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 h = srcTex.sample(sNear, min((fp + float2( 2.5,  0.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 i = srcTex.sample(sNear, min((fp + float2(-0.5,  1.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 j = srcTex.sample(sNear, min((fp + float2( 0.5,  1.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 k = srcTex.sample(sNear, min((fp + float2( 1.5,  1.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 l = srcTex.sample(sNear, min((fp + float2( 2.5,  1.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 n = srcTex.sample(sNear, min((fp + float2( 0.5,  2.5)) * invSrc, maxUV)).rgb;\n"
                 "    float3 o = srcTex.sample(sNear, min((fp + float2( 1.5,  2.5)) * invSrc, maxUV)).rgb;\n"
                 "    const float3 lumaW = float3(0.299, 0.587, 0.114);\n"
                 "    float bL = dot(b, lumaW), cL = dot(c, lumaW);\n"
                 "    float eL = dot(e, lumaW), fL = dot(f, lumaW), gL = dot(g, lumaW), hL = dot(h, lumaW);\n"
                 "    float iL = dot(i, lumaW), jL = dot(j, lumaW), kL = dot(k, lumaW), lL = dot(l, lumaW);\n"
                 "    float nL = dot(n, lumaW), oL = dot(o, lumaW);\n"
                 "    float2 dir = float2(0.0);\n"
                 "    float len = 0.0;\n"
                 "    vim_fsr1_easu_set(dir, len, (1.0 - pp.x) * (1.0 - pp.y), bL, eL, fL, gL, jL);\n"
                 "    vim_fsr1_easu_set(dir, len, pp.x * (1.0 - pp.y),         cL, fL, gL, hL, kL);\n"
                 "    vim_fsr1_easu_set(dir, len, (1.0 - pp.x) * pp.y,         fL, iL, jL, kL, nL);\n"
                 "    vim_fsr1_easu_set(dir, len, pp.x * pp.y,                 gL, jL, kL, lL, oL);\n"
                 "    float dirR = dot(dir, dir);\n"
                 "    bool zro = (dirR < (1.0 / 32768.0));\n"
                 "    dir = zro ? float2(1.0, 0.0) : (dir * rsqrt(dirR));\n"
                 "    len = len * 0.5;\n"
                 "    len *= len;\n"
                 "    float stretch = dot(dir, dir) / max(abs(dir.x), abs(dir.y));\n"
                 "    float2 len2 = float2(1.0 + (stretch - 1.0) * len, 1.0 - 0.5 * len);\n"
                 "    float lob = 0.5 + ((0.25 - 0.04) - 0.5) * len;\n"
                 "    float clp = 1.0 / lob;\n"
                 "    float3 aC = float3(0.0);\n"
                 "    float aW = 0.0;\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 0.0, -1.0) - pp, dir, len2, lob, clp, b);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 1.0, -1.0) - pp, dir, len2, lob, clp, c);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2(-1.0,  0.0) - pp, dir, len2, lob, clp, e);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 0.0,  0.0) - pp, dir, len2, lob, clp, f);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 1.0,  0.0) - pp, dir, len2, lob, clp, g);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 2.0,  0.0) - pp, dir, len2, lob, clp, h);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2(-1.0,  1.0) - pp, dir, len2, lob, clp, i);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 0.0,  1.0) - pp, dir, len2, lob, clp, j);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 1.0,  1.0) - pp, dir, len2, lob, clp, k);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 2.0,  1.0) - pp, dir, len2, lob, clp, l);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 0.0,  2.0) - pp, dir, len2, lob, clp, n);\n"
                 "    vim_fsr1_easu_tap(aC, aW, float2( 1.0,  2.0) - pp, dir, len2, lob, clp, o);\n"
                 "    float3 min4 = min(min(f, g), min(j, k));\n"
                 "    float3 max4 = max(max(f, g), max(j, k));\n"
                 "    return float4(clamp(aC / max(aW, 1e-5), min4, max4), 1.0);\n"
                 "}\n"
                 "fragment float4 vim_fsr1_rcas_fs(VOut in [[stage_in]],\n"
                 "                                 texture2d<float> inTex [[texture(0)]],\n"
                 "                                 constant float &sharpness [[buffer(0)]]) {\n"
                 "    constexpr sampler sNear(address::clamp_to_edge, filter::nearest);\n"
                 "    float2 texSize = float2(inTex.get_width(), inTex.get_height());\n"
                 "    float2 invSize = 1.0 / texSize;\n"
                 "    float2 p = floor(in.pos.xy) + 0.5;\n"
                 "    float3 b = inTex.sample(sNear, (p + float2( 0.0, -1.0)) * invSize).rgb;\n"
                 "    float3 d = inTex.sample(sNear, (p + float2(-1.0,  0.0)) * invSize).rgb;\n"
                 "    float3 e = inTex.sample(sNear,  p                       * invSize).rgb;\n"
                 "    float3 f = inTex.sample(sNear, (p + float2( 1.0,  0.0)) * invSize).rgb;\n"
                 "    float3 h = inTex.sample(sNear, (p + float2( 0.0,  1.0)) * invSize).rgb;\n"
                 "    float s = saturate(sharpness);\n"
                 "    if (s <= 0.001) return float4(e, 1.0);\n"
                 "    const float3 lumaW = float3(0.299, 0.587, 0.114);\n"
                 "    float bL = dot(b, lumaW), dL = dot(d, lumaW), eL = dot(e, lumaW);\n"
                 "    float fL = dot(f, lumaW), hL = dot(h, lumaW);\n"
                 "    float nz = 0.25 * (bL + dL + fL + hL) - eL;\n"
                 "    float rangeL = max(max(max(bL, dL), max(fL, hL)), eL) -\n"
                 "                   min(min(min(bL, dL), min(fL, hL)), eL);\n"
                 "    nz = (rangeL > 1e-5) ? saturate(abs(nz) / rangeL) : 0.0;\n"
                 "    nz = -0.5 * nz + 1.0;\n"
                 "    float3 mn4 = min(min(b, d), min(f, h));\n"
                 "    float3 mx4 = max(max(b, d), max(f, h));\n"
                 "    float3 mn4R = min(mn4, e);\n"
                 "    float3 mx4R = max(mx4, e);\n"
                 "    float3 hitMin = mn4R / max(4.0 * mx4, float3(1e-5));\n"
                 "    float3 hitMax = (1.0 - mx4R) / min(4.0 * mn4 - 4.0, float3(-1e-5));\n"
                 "    float3 lobeRGB = max(-hitMin, hitMax);\n"
                 "    float3 lobe3 = max(float3(-0.1875), min(lobeRGB, float3(0.0))) * (s * nz);\n"
                 "    float3 rcpL = 1.0 / (4.0 * lobe3 + 1.0);\n"
                 "    float3 outColor = (lobe3 * (b + d + f + h) + e) * rcpL;\n"
                 "    return float4(saturate(outColor), 1.0);\n"
                 "}\n"
                 "fragment float4 vim_luma_sample_fs(VOut in [[stage_in]], texture2d<float> tex [[texture(0)]]) {\n"
                 "    constexpr sampler s(address::clamp_to_edge, filter::linear);\n"
                 "    float4 c = tex.sample(s, in.uv);\n"
                 "    return float4(c.rgb, 1.0);\n"
                 "}\n";
            NSError *shaderErr=nil;
            id<MTLLibrary> lib=[self.device newLibraryWithSource:kNearestShader options:nil error:&shaderErr];
            if(lib) {
                MTLRenderPipelineDescriptor *pdesc=[MTLRenderPipelineDescriptor new];
                pdesc.vertexFunction=[lib newFunctionWithName:@"vim_nearest_vs"];
                pdesc.fragmentFunction=[lib newFunctionWithName:@"vim_nearest_fs"];
                pdesc.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
                self.nearestPipeline=[self.device newRenderPipelineStateWithDescriptor:pdesc error:&shaderErr];
                MTLRenderPipelineDescriptor *ldesc=[MTLRenderPipelineDescriptor new];
                ldesc.vertexFunction=[lib newFunctionWithName:@"vim_nearest_vs"];
                ldesc.fragmentFunction=[lib newFunctionWithName:@"vim_linear_fs"];
                ldesc.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
                self.linearPipeline=[self.device newRenderPipelineStateWithDescriptor:ldesc error:&shaderErr];
                MTLRenderPipelineDescriptor *fxdesc=[MTLRenderPipelineDescriptor new];
                fxdesc.vertexFunction=[lib newFunctionWithName:@"vim_nearest_vs"];
                fxdesc.fragmentFunction=[lib newFunctionWithName:@"vim_metalfx_blend_fs"];
                fxdesc.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
                self.metalFXBlendPipeline=[self.device newRenderPipelineStateWithDescriptor:fxdesc error:&shaderErr];
                MTLRenderPipelineDescriptor *easuDesc=[MTLRenderPipelineDescriptor new];
                easuDesc.vertexFunction=[lib newFunctionWithName:@"vim_nearest_vs"];
                easuDesc.fragmentFunction=[lib newFunctionWithName:@"vim_fsr1_easu_fs"];
                easuDesc.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
                self.fsrEasuPipeline=[self.device newRenderPipelineStateWithDescriptor:easuDesc error:&shaderErr];
                MTLRenderPipelineDescriptor *rcasDesc=[MTLRenderPipelineDescriptor new];
                rcasDesc.vertexFunction=[lib newFunctionWithName:@"vim_nearest_vs"];
                rcasDesc.fragmentFunction=[lib newFunctionWithName:@"vim_fsr1_rcas_fs"];
                rcasDesc.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
                self.fsrRcasPipeline=[self.device newRenderPipelineStateWithDescriptor:rcasDesc error:&shaderErr];
                MTLRenderPipelineDescriptor *lumaDesc=[MTLRenderPipelineDescriptor new];
                lumaDesc.vertexFunction=[lib newFunctionWithName:@"vim_nearest_vs"];
                lumaDesc.fragmentFunction=[lib newFunctionWithName:@"vim_luma_sample_fs"];
                lumaDesc.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
                self.lumaSamplePipeline=[self.device newRenderPipelineStateWithDescriptor:lumaDesc error:&shaderErr];
            }
        }
        self.drawableAcquisitionQueue=dispatch_queue_create("com.aotianneo.chimeravm.drawable-acquisition",
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,QOS_CLASS_USER_INTERACTIVE,0));
        if([NSProcessInfo.processInfo.environment[@"VIM_DISPLAY_DISTINCT"] isEqualToString:@"1"])
            [self setFingerprintMeasurementEnabled:YES];
        self.pressedKeys = [NSMutableSet set];
        self.guestCursorVisible = YES;
        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
        self.wantsLayer = YES;
        self.layerContentsRedrawPolicy = NSViewLayerContentsRedrawNever;
        self.layer.backgroundColor = NSColor.blackColor.CGColor;
        self.previewBackdropLayer = [CALayer layer];
        self.previewBackdropLayer.backgroundColor = NSColor.blackColor.CGColor;
        self.previewBackdropLayer.hidden = YES;
        self.previewBackdropLayer.zPosition=-1;
        self.presentationLayer = [CAMetalLayer layer];
        self.presentationLayer.device = self.device;
        self.presentationLayer.pixelFormat = MTLPixelFormatBGRA8Unorm;
        self.presentationLayer.framebufferOnly = NO;
        self.presentationLayer.opaque = YES;
        self.presentationLayer.presentsWithTransaction = NO;
        self.presentationLayer.allowsNextDrawableTimeout = YES;
        [self.layer addSublayer:self.presentationLayer];
        [self.layer addSublayer:self.previewBackdropLayer];
        __weak VIMMetalView *weakSelf=self;
        self.keyMonitor=[NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskKeyDown|NSEventMaskKeyUp|NSEventMaskFlagsChanged handler:^NSEvent *(NSEvent *event){
            VIMMetalView *view=weakSelf;
            if(!view||view.inputLocked)return event;
            if(view.inputCaptured&&view.window.isKeyWindow&&view.window.firstResponder==view){[view routeCapturedKey:event];return nil;}
            return [view recaptureOnReleaseTap:event]?nil:event;
        }];
        self.appBecomeActiveObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSApplicationDidBecomeActiveNotification object:nil queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf captureInput];[weakSelf updateWindowVisibility];[weakSelf refreshNativeCursor];}];
        self.appResignActiveObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSApplicationDidResignActiveNotification object:NSApp queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf releaseInputCapture];[weakSelf updateWindowVisibility];}];
        self.menuBeginTrackingObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSMenuDidBeginTrackingNotification object:nil queue:nil usingBlock:^(__unused NSNotification *note){atomic_store_explicit(&gVIMMenuTrackingActive,true,memory_order_relaxed);VIMRawMouseClearPendingDeltas();weakSelf.hasCachedCursorState=NO;[weakSelf setHostCursorHidden:NO];}];
        self.menuEndTrackingObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSMenuDidEndTrackingNotification object:nil queue:nil usingBlock:^(__unused NSNotification *note){atomic_store_explicit(&gVIMMenuTrackingActive,false,memory_order_relaxed);[weakSelf refreshNativeCursor];}];
        self.screenParamsObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSApplicationDidChangeScreenParametersNotification object:nil queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf handleScreenChanged];}];
        VIMRawMouseRegisterView(self);
    }
    return self;
}
- (void)viewWillMoveToWindow:(NSWindow *)newWindow {
    if(newWindow!=self.window)[self releaseInputCapture];
    [super viewWillMoveToWindow:newWindow];
}
- (void)viewDidMoveToWindow {
    [super viewDidMoveToWindow];
    if(self.focusObserver){[NSNotificationCenter.defaultCenter removeObserver:self.focusObserver];self.focusObserver=nil;}
    if(self.windowCloseObserver){[NSNotificationCenter.defaultCenter removeObserver:self.windowCloseObserver];self.windowCloseObserver=nil;}
    if(self.becomeKeyObserver){[NSNotificationCenter.defaultCenter removeObserver:self.becomeKeyObserver];self.becomeKeyObserver=nil;}
    if(self.occlusionObserver){[NSNotificationCenter.defaultCenter removeObserver:self.occlusionObserver];self.occlusionObserver=nil;}
    if(self.miniaturizeObserver){[NSNotificationCenter.defaultCenter removeObserver:self.miniaturizeObserver];self.miniaturizeObserver=nil;}
    if(self.deminiaturizeObserver){[NSNotificationCenter.defaultCenter removeObserver:self.deminiaturizeObserver];self.deminiaturizeObserver=nil;}
    if(self.screenObserver){[NSNotificationCenter.defaultCenter removeObserver:self.screenObserver];self.screenObserver=nil;}
    if(!self.window)[self setHostCursorHidden:NO];
    [self updatePromotionDisplayLink];
    if(self.window) {
        __weak VIMMetalView *weakSelf=self;
        self.focusObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidResignKeyNotification object:self.window queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf releaseInputCapture];[weakSelf updateWindowVisibility];}];
        self.windowCloseObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowWillCloseNotification object:self.window queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf releaseInputCapture];}];
        self.becomeKeyObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidBecomeKeyNotification object:self.window queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf captureInput];[weakSelf updateWindowVisibility];[weakSelf refreshNativeCursor];}];
        self.occlusionObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidChangeOcclusionStateNotification object:self.window queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf updateWindowVisibility];}];
        self.miniaturizeObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidMiniaturizeNotification object:self.window queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf updateWindowVisibility];}];
        self.deminiaturizeObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidDeminiaturizeNotification object:self.window queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf updateWindowVisibility];}];
        self.screenObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidChangeScreenNotification object:self.window queue:nil usingBlock:^(__unused NSNotification *note){[weakSelf handleScreenChanged];}];
    }
    [self updateWindowVisibility];
    [self refreshNativeCursor];
}
- (void)handleScreenChanged {
    if(self.autoRefreshRate) {
        _targetRefreshRateHz=[self currentHostRefreshHz];
    }
    [self updatePromotionDisplayLink];
    [self updateWindowVisibility];
}
- (BOOL)isWindowVisiblyPresented {
    NSWindow *window=self.window;
    if(!window || !window.visible || window.miniaturized)return NO;
    if([NSProcessInfo.processInfo.environment[@"VIM_ASSUME_VISIBLE"] isEqual:@"1"])return YES;
    return (window.occlusionState & NSWindowOcclusionStateVisible)!=0;
}
// Occlusion throttling needs a producer that can resend a frame on wake.
// Standalone/offscreen clients without that handshake still need the last
// submitted frame for diagnostics and screenshots.
- (BOOL)shouldPresentFrame {
    if(self.windowVisibilityChanged || self.pendingOccludedCapture)return [self isWindowVisiblyPresented];
    return self.window.visible && !self.window.miniaturized;
}
- (BOOL)windowVisiblyPresented { return [self isWindowVisiblyPresented]; }
- (BOOL)isWindowFocused {
    NSWindow *window=self.window;
    return window!=nil && window.isKeyWindow && NSApp.isActive && !self.hiddenOrHasHiddenAncestor;
}
- (uint32_t)currentHostRefreshHz {
    NSScreen *screen=self.window.screen?:NSScreen.mainScreen;
    NSInteger raw=60;
    if(@available(macOS 12.0,*)) {
        if(screen) {
            raw=screen.maximumFramesPerSecond;
            if((raw<24||raw>240)&&screen.minimumRefreshInterval>0.001&&screen.minimumRefreshInterval<0.1) {
                raw=(NSInteger)llround(1.0/screen.minimumRefreshInterval);
            }
        }
    }
    if(raw<24||raw>240)raw=60;
    if(!self.autoRefreshRate&&_targetRefreshRateHz>=24&&_targetRefreshRateHz<=240)raw=MIN(raw,(NSInteger)_targetRefreshRateHz);
    if(raw<24)raw=24;
    return (uint32_t)raw;
}
- (void)updateWindowVisibility {
    NSAssert(NSThread.isMainThread,@"Window visibility is main-thread owned");
    BOOL visible=[self isWindowVisiblyPresented];
    BOOL focused=[self isWindowFocused];
    uint32_t hostHz=[self currentHostRefreshHz];
    atomic_store_explicit(&_vsyncHostHzAtomic, hostHz, memory_order_relaxed);
    if(!visible&&![self shouldPresentFrame])[self cancelPendingSurface];
    if(!visible) {
        self.hasCachedCursorState=NO;
        [self setHostCursorHidden:NO];
    }
    [self updateDisplayLinkPauseState];
    // The view can join an already-key window before the session installs
    // its handler. The first report must still reach the display socket.
    if(!self.windowVisibilityChanged)return;
    if(self.hasReportedWindowVisibility &&
       self.lastReportedVisible==visible &&
       self.lastReportedFocused==focused &&
       self.lastReportedHostHz==hostHz)return;
    if(self.lastReportedVisible!=visible || self.lastReportedFocused!=focused)self.lastInputPulseAt=0;
    self.hasReportedWindowVisibility=YES;
    self.lastReportedVisible=visible;
    self.lastReportedFocused=focused;
    self.lastReportedHostHz=hostHz;
    if(self.windowVisibilityChanged)self.windowVisibilityChanged(visible,focused,hostHz,NO);
}
- (void)noteGuestInputPulseForced:(BOOL)forced {
    if(!self.windowVisibilityChanged || ![self isWindowVisiblyPresented])return;
    CFTimeInterval now=CACurrentMediaTime();
    BOOL focused=[self isWindowFocused];
    // A mouse event may precede the key-window notification. Only coalesce
    // motion hints within one focus session, never a press or wake-up.
    BOOL transition=!self.lastReportedVisible || self.lastReportedFocused!=focused;
    if(!forced && !transition && self.lastInputPulseAt>0 && now-self.lastInputPulseAt<0.016)return;
    if(transition)[self updateDisplayLinkPauseState];
    self.lastInputPulseAt=now;
    uint32_t hostHz=[self currentHostRefreshHz];
    self.hasReportedWindowVisibility=YES;
    self.lastReportedVisible=YES;
    self.lastReportedFocused=focused;
    self.lastReportedHostHz=hostHz;
    if(self.windowVisibilityChanged)self.windowVisibilityChanged(YES,focused,hostHz,YES);
}
- (void)noteGuestInputPulse {
    [self noteGuestInputPulseForced:NO];
}
- (void)setAutoRefreshRate:(BOOL)autoRefreshRate {
    if(_autoRefreshRate==autoRefreshRate)return;
    _autoRefreshRate=autoRefreshRate;
    if(autoRefreshRate) {
        _targetRefreshRateHz=[self currentHostRefreshHz];
    }
    [self updatePromotionDisplayLink];
    [self updateWindowVisibility];
}
- (void)setTargetRefreshRateHz:(NSUInteger)targetRefreshRateHz {
    if(_targetRefreshRateHz==targetRefreshRateHz)return;
    _targetRefreshRateHz=targetRefreshRateHz;
    [self updatePromotionDisplayLink];
    [self updateWindowVisibility];
}
- (void)setVsyncArmed:(BOOL)armed targetHz:(uint32_t)targetHz {
    NSAssert(NSThread.isMainThread,@"VSync arming is main-thread owned");
    if(_vsyncArmed!=armed)self.lastInputPulseAt=0;
    _vsyncArmed=armed;
    _vsyncTargetHz=armed?(targetHz>=24&&targetHz<=240?targetHz:[self currentHostRefreshHz]):0;
    atomic_store_explicit(&_vsyncTargetHzAtomic, _vsyncTargetHz, memory_order_relaxed);
    [self updateDisplayLinkPauseState];
}
- (void)ensureDisplayLinkCreated {
    NSScreen *screen=self.window.screen;
    CGDirectDisplayID screenID=[screen.deviceDescription[@"NSScreenNumber"] unsignedIntValue];
    if(!self.window || !screen || screenID==0)return;
    if(@available(macOS 14.0,*)) {
        if(!self.vsyncRunner) {
            self.vsyncRunner=[VIMVsyncRunner new];
            [self.vsyncRunner start];
        }
        if(!self.vsyncTarget) {
            self.vsyncTarget=[VIMDisplayLinkTarget new];
            self.vsyncTarget.view=self;
        }
        if(self.promotionDisplayLink && self.vsyncScreenID==screenID)return;
        if(self.promotionDisplayLink) {
            CADisplayLink *oldLink=self.promotionDisplayLink;
            self.promotionDisplayLink=nil;
            [self.vsyncRunner performBlock:^{ [oldLink invalidate]; }];
        }
        CADisplayLink *link=[self displayLinkWithTarget:self.vsyncTarget selector:@selector(displayLinkTick:)];
        link.paused=YES;
        NSRunLoop *rl=self.vsyncRunner.runLoop;
        if(rl)[self.vsyncRunner performBlock:^{ [link addToRunLoop:rl forMode:NSRunLoopCommonModes]; }];
        else [link addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
        self.promotionDisplayLink=link;
        self.vsyncScreenID=screenID;
    } else {
        [self ensureLegacyDisplayLinkForDisplay:screenID];
    }
}
- (void)ensureLegacyDisplayLinkForDisplay:(CGDirectDisplayID)screenID {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if(_legacyDisplayLink && self.vsyncScreenID==screenID)return;
    if(_legacyDisplayLink) {
        CVDisplayLinkStop(_legacyDisplayLink);
        CVDisplayLinkRelease(_legacyDisplayLink);
        _legacyDisplayLink=NULL;
    }
    if(CVDisplayLinkCreateWithCGDisplay(screenID?:CGMainDisplayID(), &_legacyDisplayLink)==kCVReturnSuccess && _legacyDisplayLink) {
        CVDisplayLinkSetOutputCallback(_legacyDisplayLink, VIMLegacyDisplayLinkCallback, (__bridge void *)self);
        self.vsyncScreenID=screenID;
    }
#pragma clang diagnostic pop
}
- (void)updateDisplayLinkPauseState {
    uint32_t hostHz=[self currentHostRefreshHz];
    atomic_store_explicit(&_vsyncHostHzAtomic, hostHz, memory_order_relaxed);
    BOOL foreground=[self isWindowVisiblyPresented] && [self isWindowFocused] && !self.displaySleeping;
    // Keep the guest request across transitions, but gate callbacks locally
    // before the asynchronous pause and QEMU's disarm message arrive.
    BOOL armed=self.vsyncArmed && foreground;
    atomic_store_explicit(&_vsyncArmedAtomic, armed, memory_order_release);
    if(!armed)atomic_store_explicit(&_lastVsyncTickNsAtomic, 0, memory_order_relaxed);
    BOOL promo=!armed && foreground && hostHz>60 && (self.targetRefreshRateHz==0 || self.targetRefreshRateHz>60) &&
        (CACurrentMediaTime()-self.lastFrameSubmittedAt)<=0.5;
    atomic_store_explicit(&_promotionActiveAtomic, promo, memory_order_relaxed);
    BOOL shouldRun=armed || promo;
    if(shouldRun && !self.vsyncRunning) {
        atomic_store_explicit(&_caDisplayLinkTickedAtomic, NO, memory_order_release);
    }
    self.vsyncRunning=shouldRun;
    NSScreen *screen=self.window.screen;
    CGDirectDisplayID screenID=screen?[screen.deviceDescription[@"NSScreenNumber"] unsignedIntValue]:CGMainDisplayID();
    if(@available(macOS 14.0,*)) {
        if(!shouldRun) {
            self.vsyncFallbackToken++;
            CADisplayLink *link=self.promotionDisplayLink;
            if(link) {
                void (^pauseLink)(void)=^{ link.paused=YES; };
                if(self.vsyncRunner)[self.vsyncRunner performBlock:pauseLink];
                else pauseLink();
            }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            if(_legacyDisplayLink && CVDisplayLinkIsRunning(_legacyDisplayLink))CVDisplayLinkStop(_legacyDisplayLink);
#pragma clang diagnostic pop
            return;
        }
        BOOL asleep=(CGDisplayIsAsleep(screenID?:CGMainDisplayID())!=0);
        BOOL caTicked=atomic_load_explicit(&_caDisplayLinkTickedAtomic, memory_order_acquire);
        BOOL useFallback=asleep || atomic_load_explicit(&_usingFallbackCVDisplayLinkAtomic, memory_order_acquire);
        if(useFallback) {
            atomic_store_explicit(&_usingFallbackCVDisplayLinkAtomic, YES, memory_order_release);
            CADisplayLink *link=self.promotionDisplayLink;
            if(link) {
                void (^pauseLink)(void)=^{ link.paused=YES; };
                if(self.vsyncRunner)[self.vsyncRunner performBlock:pauseLink];
                else pauseLink();
            }
            [self ensureLegacyDisplayLinkForDisplay:screenID?:CGMainDisplayID()];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            if(_legacyDisplayLink && !CVDisplayLinkIsRunning(_legacyDisplayLink))CVDisplayLinkStart(_legacyDisplayLink);
#pragma clang diagnostic pop
            return;
        }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        if(_legacyDisplayLink && CVDisplayLinkIsRunning(_legacyDisplayLink))CVDisplayLinkStop(_legacyDisplayLink);
#pragma clang diagnostic pop
        if(!self.promotionDisplayLink)[self ensureDisplayLinkCreated];
        CADisplayLink *link=self.promotionDisplayLink;
        if(!link)return;
        float maxHz=(float)hostHz;
        float prefHz=armed?(float)MIN(hostHz,MAX((uint32_t)24,self.vsyncTargetHz?:hostHz)):maxHz;
        float minHz=self.adaptiveRefresh?MIN(24.0f,maxHz):(armed?prefHz:60.0f);
        CAFrameRateRange range=CAFrameRateRangeMake(minHz, maxHz, prefHz);
        void (^apply)(void)=^{
            link.preferredFrameRateRange=range;
            link.paused=NO;
        };
        if(self.vsyncRunner)[self.vsyncRunner performBlock:apply];
        else apply();
        if(!caTicked) {
            NSUInteger token=++self.vsyncFallbackToken;
            __weak VIMMetalView *weakSelf=self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(100*NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                VIMMetalView *strongSelf=weakSelf;
                if(!strongSelf||!strongSelf.vsyncRunning||strongSelf.vsyncFallbackToken!=token)return;
                if(!atomic_load_explicit(&strongSelf->_caDisplayLinkTickedAtomic, memory_order_acquire)) {
                    atomic_store_explicit(&strongSelf->_usingFallbackCVDisplayLinkAtomic, YES, memory_order_release);
                    [strongSelf updateDisplayLinkPauseState];
                }
            });
        }
    } else {
        if(shouldRun && !_legacyDisplayLink)[self ensureLegacyDisplayLinkForDisplay:screenID?:CGMainDisplayID()];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        if(!_legacyDisplayLink)return;
        if(shouldRun && !CVDisplayLinkIsRunning(_legacyDisplayLink))CVDisplayLinkStart(_legacyDisplayLink);
        else if(!shouldRun && CVDisplayLinkIsRunning(_legacyDisplayLink))CVDisplayLinkStop(_legacyDisplayLink);
#pragma clang diagnostic pop
    }
}
- (void)updatePromotionDisplayLink {
    if(@available(macOS 14.0,*)) {
        NSScreen *screen=self.window.screen;
        CGDirectDisplayID screenID=screen?[screen.deviceDescription[@"NSScreenNumber"] unsignedIntValue]:0;
        if(self.promotionDisplayLink && (!self.window || self.vsyncScreenID!=screenID)) {
            CADisplayLink *oldLink=self.promotionDisplayLink;
            self.promotionDisplayLink=nil;
            self.vsyncScreenID=0;
            if(self.vsyncRunner)[self.vsyncRunner performBlock:^{ [oldLink invalidate]; }];
            else [oldLink invalidate];
        }
        uint32_t hostHz=[self currentHostRefreshHz];
        if(self.window && (self.vsyncArmed || (hostHz>60 && (self.targetRefreshRateHz==0 || self.targetRefreshRateHz>60)))) {
            [self ensureDisplayLinkCreated];
        }
    } else if(self.window && (self.vsyncArmed || [self currentHostRefreshHz]>60)) {
        NSScreen *screen=self.window.screen;
        CGDirectDisplayID screenID=screen?[screen.deviceDescription[@"NSScreenNumber"] unsignedIntValue]:0;
        [self ensureLegacyDisplayLinkForDisplay:screenID];
    }
    [self updateDisplayLinkPauseState];
}
- (void)viewWillStartLiveResize {
    [super viewWillStartLiveResize];
    self.hasCachedCursorState=NO;
    [self setHostCursorHidden:NO];
    self.presentationLayer.displaySyncEnabled=NO;
}
- (void)viewDidEndLiveResize {
    [super viewDidEndLiveResize];
    self.presentationLayer.displaySyncEnabled=YES;
    [self updateGuestCursorScale];
    [self reapplyScalingFilterIfIdle];
    [self refreshNativeCursor];
    [self updateWindowVisibility];
}
- (void)dealloc {
    if(_countedAsRawMouseActive) {
        _countedAsRawMouseActive=NO;
        atomic_fetch_sub_explicit(&gVIMRawMouseActiveCount,1,memory_order_relaxed);
    }
    VIMRawMouseUnregisterCount();
    if(_cursorDecoupled){CGAssociateMouseAndMouseCursorPosition(true);_cursorDecoupled=NO;}
    atomic_store_explicit(&_vsyncArmedAtomic, NO, memory_order_release);
    atomic_store_explicit(&_promotionActiveAtomic, NO, memory_order_release);
    if(self.vsyncTarget)self.vsyncTarget.view=nil;
    [self setHostCursorHidden:NO];
    [self cancelPendingSurface];
    void (^pendingCapture)(NSData *)=_pendingOccludedCapture;
    _pendingOccludedCapture=nil;
    _offscreenCaptureTexture=nil;
    if(pendingCapture)pendingCapture(nil);
    if(@available(macOS 14.0,*)) {
        CADisplayLink *link=_promotionDisplayLink;
        _promotionDisplayLink=nil;
        if(link) {
            if(_vsyncRunner) {
                VIMVsyncRunner *runner=_vsyncRunner;
                [runner performBlock:^{ [link invalidate]; }];
            } else [link invalidate];
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if(_legacyDisplayLink) {
        CVDisplayLinkStop(_legacyDisplayLink);
        CVDisplayLinkRelease(_legacyDisplayLink);
        _legacyDisplayLink=NULL;
    }
#pragma clang diagnostic pop
    if(_vsyncRunner){[_vsyncRunner stop];_vsyncRunner=nil;}
    if(self.keyMonitor)[NSEvent removeMonitor:self.keyMonitor];
    if(self.focusObserver)[NSNotificationCenter.defaultCenter removeObserver:self.focusObserver];
    if(self.windowCloseObserver)[NSNotificationCenter.defaultCenter removeObserver:self.windowCloseObserver];
    if(self.becomeKeyObserver)[NSNotificationCenter.defaultCenter removeObserver:self.becomeKeyObserver];
    if(self.appBecomeActiveObserver)[NSNotificationCenter.defaultCenter removeObserver:self.appBecomeActiveObserver];
    if(self.appResignActiveObserver)[NSNotificationCenter.defaultCenter removeObserver:self.appResignActiveObserver];
    if(self.menuBeginTrackingObserver)[NSNotificationCenter.defaultCenter removeObserver:self.menuBeginTrackingObserver];
    if(self.menuEndTrackingObserver)[NSNotificationCenter.defaultCenter removeObserver:self.menuEndTrackingObserver];
    if(self.occlusionObserver)[NSNotificationCenter.defaultCenter removeObserver:self.occlusionObserver];
    if(self.miniaturizeObserver)[NSNotificationCenter.defaultCenter removeObserver:self.miniaturizeObserver];
    if(self.deminiaturizeObserver)[NSNotificationCenter.defaultCenter removeObserver:self.deminiaturizeObserver];
    if(self.screenObserver)[NSNotificationCenter.defaultCenter removeObserver:self.screenObserver];
    if(self.screenParamsObserver)[NSNotificationCenter.defaultCenter removeObserver:self.screenParamsObserver];
    if(_pausesSystemShortcuts)VIMSetSystemShortcutsPaused(NO);
}
@synthesize inputHandler=_inputHandler;
- (void)setInputHandler:(void (^)(NSArray<NSDictionary *> *))inputHandler {
    if(!inputHandler&&_inputHandler)[self releaseInputCapture];
    _inputHandler=[inputHandler copy];
}
- (void)setInputLocked:(BOOL)inputLocked {
    if(_inputLocked==inputLocked)return;
    if(inputLocked) {
        [self releaseInputCapture];
        self.touchReturnPending=NO;
        self.suppressNextRightMouseUp=NO;
        _inputLocked=YES;
        if(self.window.firstResponder==self)[self.window makeFirstResponder:nil];
        [self setHostCursorHidden:NO];
    } else {
        _inputLocked=NO;
    }
    [self refreshNativeCursor];
}
- (BOOL)canCaptureInput {
    return !self.inputLocked&&self.inputHandler&&NSApp.isActive&&self.window.isKeyWindow&&!self.window.attachedSheet;
}
- (void)captureInput {
    if(![self canCaptureInput]||self.window.firstResponder!=self)return;
    self.inputCaptured=YES;
    if(!self.pausesSystemShortcuts&&VIMSetSystemShortcutsPaused(YES))self.pausesSystemShortcuts=YES;
    [self syncCapsLockIfNeededWithFlags:[self currentHostModifierFlags]];
    [self refreshNativeCursor];
}
- (void)releaseInputCapture {
    self.relativeMouseMode=NO;
    self.inputCaptured=NO;self.releaseArmed=NO;[self releasePressedKeys];
    self.wheelRemainderX=0;self.wheelRemainderY=0;
    if(self.precisionTouchpadCancelHandler)self.precisionTouchpadCancelHandler();
    if(self.pausesSystemShortcuts){VIMSetSystemShortcutsPaused(NO);self.pausesSystemShortcuts=NO;}
    [self refreshNativeCursor];
}
// The release keys act on a tap: pressed together and let go with no other
// key in between. So shortcuts that include them, such as Opt+Cmd+Esc and
// Opt+Cmd+Space, still go to the guest, which sees the modifiers meanwhile.
// Returns YES when `event` completes a tap.
- (BOOL)releaseKeysTapped:(NSEvent *)event {
    NSEventModifierFlags release=NSEventModifierFlagOption|(self.releaseWithControlOption?NSEventModifierFlagControl:NSEventModifierFlagCommand);
    NSEventModifierFlags held=event.modifierFlags&(NSEventModifierFlagCommand|NSEventModifierFlagOption|NSEventModifierFlagControl|NSEventModifierFlagShift);
    if(event.type==NSEventTypeKeyDown&&self.releaseArmed)self.releaseSpoiled=YES;
    if(event.type!=NSEventTypeFlagsChanged)return NO;
    if(held==release){if(!self.releaseArmed){self.releaseArmed=YES;self.releaseSpoiled=NO;}return NO;}
    if(!self.releaseArmed)return NO;
    if(held&~release)self.releaseSpoiled=YES;
    if((held&release)==release)return NO;
    self.releaseArmed=NO;
    return !self.releaseSpoiled;
}
// The release keys toggle: once released, a tap captures again, unless
// something else in the window (a text field) has keyboard focus.
- (BOOL)recaptureOnReleaseTap:(NSEvent *)event {
    NSResponder *focus=self.window.firstResponder;
    if(self.inputCaptured||![self canCaptureInput]||(focus&&focus!=self&&focus!=self.window))return NO;
    if(![self releaseKeysTapped:event])return NO;
    [self.window makeFirstResponder:self];[self captureInput];return self.inputCaptured;
}
- (void)routeCapturedKey:(NSEvent *)event {
    NSEventModifierFlags shortcutModifiers=event.modifierFlags&(NSEventModifierFlagCommand|NSEventModifierFlagShift|NSEventModifierFlagOption|NSEventModifierFlagControl);
    if(self.relativeMouseSupported&&event.type==NSEventTypeKeyDown&&
       shortcutModifiers==(NSEventModifierFlagCommand|NSEventModifierFlagShift)&&
       [event.charactersIgnoringModifiers.lowercaseString isEqualToString:@"m"]) {
        self.relativeMouseMode=!self.relativeMouseMode;
        return;
    }
    if([self releaseKeysTapped:event]) {
        [self releaseInputCapture];
        // Releasing capture alone leaves AppKit's first responder forwarding
        // Command equivalents (and later key-ups) straight back to the guest.
        if(self.window.firstResponder==self)[self.window makeFirstResponder:nil];
        return;
    }
    if(event.type==NSEventTypeKeyDown)[self keyDown:event];
    else if(event.type==NSEventTypeKeyUp)[self keyUp:event];
    else if(event.type==NSEventTypeFlagsChanged)[self flagsChanged:event];
}
- (BOOL)acceptsFirstResponder { return !self.inputLocked; }
- (BOOL)becomeFirstResponder {
    BOOL accepted=[super becomeFirstResponder];
    if(accepted){
        self.ownsResponderFocus=YES;
        if(self.softwareCursor)[self refreshNativeCursor];
    }
    return accepted;
}
- (BOOL)resignFirstResponder {
    BOOL resigned=[super resignFirstResponder];
    if(resigned){
        self.ownsResponderFocus=NO;
        if(self.inputCaptured||self.pressedKeys.count)[self releaseInputCapture];
        else if(self.softwareCursor)[self refreshNativeCursor];
    }
    return resigned;
}
- (void)captureTexture:(id<MTLTexture>)texture completion:(void (^)(NSData *))completion {
    NSUInteger epoch=self.displayEpoch;
    if(!texture||self.displaySleeping){completion(nil);return;}
    NSUInteger stride=(texture.width*4+255)&~255UL,length=stride*texture.height;
    id<MTLBuffer> buffer=[self.device newBufferWithLength:length options:MTLResourceStorageModeShared];
    id<MTLCommandBuffer> command=[self.queue commandBuffer];id<MTLBlitCommandEncoder> blit=[command blitCommandEncoder];
    if(!buffer||!blit){completion(nil);return;}
    [blit copyFromTexture:texture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0) sourceSize:MTLSizeMake(texture.width,texture.height,1) toBuffer:buffer destinationOffset:0 destinationBytesPerRow:stride destinationBytesPerImage:length];[blit endEncoding];
    [command addCompletedHandler:^(id<MTLCommandBuffer> finished){
        NSData *png=nil;
        if(finished.status==MTLCommandBufferStatusCompleted) {
            CGColorSpaceRef color=CGColorSpaceCreateDeviceRGB();CGContextRef context=CGBitmapContextCreate(buffer.contents,texture.width,texture.height,8,stride,color,kCGBitmapByteOrder32Little|(CGBitmapInfo)kCGImageAlphaNoneSkipFirst);CGColorSpaceRelease(color);
            if(context){CGImageRef cg=CGBitmapContextCreateImage(context);NSBitmapImageRep *image=[[NSBitmapImageRep alloc] initWithCGImage:cg];png=[image representationUsingType:NSBitmapImageFileTypePNG properties:@{}];CGImageRelease(cg);CGContextRelease(context);}
        }
        dispatch_async(dispatch_get_main_queue(),^{
            completion(epoch==self.displayEpoch ? png : nil);
        });
    }];[command commit];
}
- (void)capturePNG:(void (^)(NSData *))completion {
    // Only read the unscaled source if it is owned by the view. The producer
    // can recycle a shared framebuffer or IOSurface immediately after ACK.
    id<MTLTexture> tex=self.lastGuestTexture;
    [self captureTexture:tex?:self.lastPresentedTexture completion:completion];
}
- (void)capturePresentedPNG:(void (^)(NSData *))completion {
    [self captureTexture:(self.lastPresentedTexture?:self.lastGuestTexture) completion:completion];
}
- (void)cancelPendingOccludedCapture {
    self.pendingOccludedCapture=nil;
}
- (void)retirePendingOccludedCapture {
    void (^pending)(NSData *)=self.pendingOccludedCapture;
    self.pendingOccludedCapture=nil;
    self.offscreenCaptureTexture=nil;
    if(pending)pending(nil);
}
- (void)captureNextOccludedFramePNG:(void (^)(NSData *_Nullable png))completion {
    NSAssert(NSThread.isMainThread,@"Occluded capture is main-thread owned");
    if(self.displaySleeping){completion(nil);return;}
    if([self isWindowVisiblyPresented]){[self capturePNG:completion];return;}
    void (^prior)(NSData *)=self.pendingOccludedCapture;
    self.pendingOccludedCapture=completion;
    if(prior)prior(nil);
}
- (BOOL)displaySleeping {return _displaySleeping||_guestDisplaySleeping;}
- (void)retireSleepingFrame {
    if(self.displaySleeping) {
        self.lastInputPulseAt=0;
        self.displayEpoch++;
        self.lastPresentedTexture=nil;
        self.lastGuestTexture=nil;
        self.lastFrameStride=0;
        self.lastFrameUsedMetalFX=NO;self.lastFrameUsedFSR1=NO;self.lastFrameWasDirectSurface=NO;
        [self cancelPendingCPUFrame];
        self.presentationLayer.hidden=YES;
        [self cancelPendingSurface];
        [self retirePendingOccludedCapture];
        [self updateDisplayLinkPauseState];
    }
    // A running CPU is not proof that the guest display has resumed. Keep the
    // layer black until a new frame completes; never expose the pre-sleep image.
}
- (void)setDisplaySleeping:(BOOL)value {
    if(_displaySleeping==value)return;
    BOOL wasSleeping=self.displaySleeping;
    _displaySleeping=value;[self retireSleepingFrame];[self refreshNativeCursor];
    if(wasSleeping!=self.displaySleeping)[self updatePromotionDisplayLink];
}
- (void)setGuestDisplaySleeping:(BOOL)value {
    if(_guestDisplaySleeping==value)return;
    BOOL wasSleeping=self.displaySleeping;
    _guestDisplaySleeping=value;self.displayPowerUpdates++;[self retireSleepingFrame];[self refreshNativeCursor];
    if(wasSleeping!=self.displaySleeping)[self updatePromotionDisplayLink];
}
- (void)discardFrameStorage {
    NSAssert(NSThread.isMainThread,@"Presentation is main-thread owned");
    self.displaySleeping=YES;
    self.guestCapsLockState=NO;
    self.displayEpoch++;self.lastPresentedTexture=nil;self.lastGuestTexture=nil;self.lastFrameStride=0;
    [self resetScalingResources];
    self.lumaSampleTexture=nil;self.lumaSampleBuffer=nil;self.lumaSampleInFlight=NO;
    self.presentationLayer.hidden=YES;self.frameBuffer=nil;
    [self cancelPendingCPUFrame];
    [self cancelPendingSurface];
    [self retirePendingOccludedCapture];
    [self setVsyncArmed:NO targetHz:0];
}
- (void)resetScalingResources {
    self.spatialScaler=nil;self.spatialInputTexture=nil;self.spatialOutputTexture=nil;self.fsrEasuTexture=nil;
    self.spatialInputWidth=self.spatialInputHeight=self.spatialOutputWidth=self.spatialOutputHeight=0;
    self.lastFrameUsedMetalFX=NO;self.lastFrameUsedFSR1=NO;self.lastFrameWasDirectSurface=NO;
}
- (void)invalidatePresentation {
    NSAssert(NSThread.isMainThread,@"Presentation is main-thread owned");
    self.displayEpoch++;self.lastPresentedTexture=nil;self.lastGuestTexture=nil;self.lastFrameStride=0;
    [self resetScalingResources];self.presentationLayer.hidden=YES;
    [self cancelPendingCPUFrame];
    [self cancelPendingSurface];
    [self retirePendingOccludedCapture];
}
- (void)setSoftwareCursor:(BOOL)value {
    if(_softwareCursor==value)return;
    _softwareCursor=value;
    [self refreshNativeCursor];
}
- (void)applyRelativeMouseWarpAndAssociation:(BOOL)relative {
    if(relative) {
        if(self.window) {
            NSRect onScreen=[self.window convertRectToScreen:[self convertRect:self.bounds toView:nil]];
            NSScreen *primary=NSScreen.screens.firstObject;
            if(primary) {
                CGFloat top=NSMaxY(primary.frame);
                CGWarpMouseCursorPosition(CGPointMake(NSMidX(onScreen),top-NSMidY(onScreen)));
            }
        }
        CGAssociateMouseAndMouseCursorPosition(false);
        self.cursorDecoupled=YES;
    } else if(self.cursorDecoupled) {
        CGAssociateMouseAndMouseCursorPosition(true);
        self.cursorDecoupled=NO;
    }
}
- (void)updateRawMouseActiveRegistration {
    BOOL wantActive=self.relativeMouseMode&&self.relativeMouseRawInput;
    if(wantActive==self.countedAsRawMouseActive)return;
    self.countedAsRawMouseActive=wantActive;
    if(wantActive) {
        atomic_fetch_add_explicit(&gVIMRawMouseActiveCount,1,memory_order_relaxed);
    } else {
        atomic_fetch_sub_explicit(&gVIMRawMouseActiveCount,1,memory_order_relaxed);
    }
}
- (void)setRelativeMouseRawInput:(BOOL)relativeMouseRawInput {
    if(_relativeMouseRawInput==relativeMouseRawInput)return;
    _relativeMouseRawInput=relativeMouseRawInput;
    self.rawRelRemainderX=0.0;
    self.rawRelRemainderY=0.0;
    self.lastGCMouseDeltaTime=0.0;
    VIMRawMouseClearPendingDeltas();
    [self updateRawMouseActiveRegistration];
}
- (void)handleRawRelativeMouseDeltaX:(double)deltaX deltaY:(double)deltaY {
    if(self.inputLocked||!self.relativeMouseMode||!self.relativeMouseRawInput||
       !self.window.isKeyWindow||!NSApp.isActive||!self.inputHandler)return;
    if(!isfinite(deltaX)||!isfinite(deltaY))return;
    if(!self.hasCachedCursorState||!self.cachedCursorRelative||!self.cachedCursorActive||!self.hostCursorHidden) {
        [self applyCursorAtPoint:[self currentPointerLocationInView] countReassert:YES];
    }
    double dx=deltaX;
    double dy=-deltaY;
    self.lastGCMouseDeltaTime=CACurrentMediaTime();
    self.rawRelRemainderX+=dx;
    self.rawRelRemainderY+=dy;
    int64_t ix=(int64_t)trunc(self.rawRelRemainderX);
    int64_t iy=(int64_t)trunc(self.rawRelRemainderY);
    self.rawRelRemainderX-=(double)ix;
    self.rawRelRemainderY-=(double)iy;
    if(ix||iy) {
        [self noteGuestInputPulse];
        [self emit:@[@{@"type":@"rel",@"data":@{@"axis":@"x",@"value":@(ix)}},
                     @{@"type":@"rel",@"data":@{@"axis":@"y",@"value":@(iy)}}]];
    }
}
- (BOOL)relativeMouseSupported { return self.supportsRelativeMouseMode; }
- (void)setRelativeMouseSupported:(BOOL)value { self.supportsRelativeMouseMode=value; }
- (void)setRelativeMouseMode:(BOOL)value {
    if(value&&(!self.supportsRelativeMouseMode||![self canCaptureInput]))return;
    if(_relativeMouseMode==value)return;
    _relativeMouseMode=value;
    self.rawRelRemainderX=0.0;
    self.rawRelRemainderY=0.0;
    VIMRawMouseClearPendingDeltas();
    if(value) {
        CGRect frame=self.presentationLayer.frame;
        self.relativeCursorPoint=NSMakePoint(NSMidX(frame),NSMidY(frame));
        if(self.window){[self.window makeFirstResponder:self];[self captureInput];}
        if(!self.inputCaptured) {
            _relativeMouseMode=NO;
            self.lastGCMouseDeltaTime=0.0;
            [self updateRawMouseActiveRegistration];
            [self refreshNativeCursor];[self updateRelativeCursorView];
            return;
        }
        [self applyRelativeMouseWarpAndAssociation:YES];
    } else {
        self.lastGCMouseDeltaTime=0.0;
        [self applyRelativeMouseWarpAndAssociation:NO];
    }
    [self updateRawMouseActiveRegistration];
    [self refreshNativeCursor];[self updateRelativeCursorView];
    if(self.relativeMouseModeObserver)self.relativeMouseModeObserver();
}
- (void)updateRelativeCursorView {
    if(!self.relativeMouseMode||!self.guestCursorVisible||!self.guestCursorImage){self.relativeCursorView.hidden=YES;return;}
    if(!self.relativeCursorView) {
        self.relativeCursorView=[[NSImageView alloc] initWithFrame:NSZeroRect];
        self.relativeCursorView.imageScaling=NSImageScaleNone;self.relativeCursorView.editable=NO;
        [self addSubview:self.relativeCursorView];
    }
    self.relativeCursorView.image=self.guestCursorImage;
    NSSize size=self.guestCursorImage.size;
    self.relativeCursorView.frame=NSMakeRect(self.relativeCursorPoint.x-self.guestCursorHotspotPoints.x,
        self.relativeCursorPoint.y-(size.height-self.guestCursorHotspotPoints.y),size.width,size.height);
    self.relativeCursorView.hidden=NO;
}
- (void)setGuestCursorTrackedPosition:(NSPoint)guestPixelPosition {
    CGSize pixels=self.guestPixelSize.width>0&&self.guestPixelSize.height>0?self.guestPixelSize:self.presentationLayer.drawableSize;
    CGRect frame=self.presentationLayer.frame;
    if(pixels.width<=0||pixels.height<=0||frame.size.width<=0||frame.size.height<=0)return;
    CGFloat normalizedX=MAX(0,MIN(1,guestPixelPosition.x/pixels.width)),
            normalizedY=MAX(0,MIN(1,guestPixelPosition.y/pixels.height));
    self.relativeCursorPoint=NSMakePoint(frame.origin.x+normalizedX*frame.size.width,
        frame.origin.y+(1-normalizedY)*frame.size.height);
    if(self.relativeMouseMode)[self updateRelativeCursorView];
}
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return !self.inputLocked; }
- (void)setGuestCursorVisible:(BOOL)visible {
    // QEMU also reports visibility while the mouse moves. Reinstalling the
    // identical cursor invalidates AppKit's cursor rectangles and registers
    // its image with WindowServer on every report, even during window drags.
    if(_guestCursorVisible==visible)return;
    self.cursorVisibilityUpdates++;_guestCursorVisible=visible;[self refreshNativeCursor];[self updateRelativeCursorView];
}
- (void)setGuestCursorPixels:(NSData *)pixels width:(NSUInteger)width height:(NSUInteger)height hotspot:(NSPoint)hotspot {
    if(!width||!height||width>256||height>256||pixels.length!=width*height*4||!isfinite(hotspot.x)||!isfinite(hotspot.y)||hotspot.x<0||hotspot.y<0||hotspot.x>=width||hotspot.y>=height)return;
    if(NSEqualSizes(self.cursorSize,NSMakeSize(width,height)) && NSEqualPoints(self.cursorHotspot,hotspot) &&
       [self.cursorPixels isEqualToData:pixels]){[self updateGuestCursorScale];return;}
    self.cursorGlyphUpdates++;
    self.cursorPixels=pixels;self.cursorSize=NSMakeSize(width,height);self.cursorHotspot=hotspot;
    self.cursorPixelsPerPoint=0;[self updateGuestCursorScale];
}
- (void)clearGuestCursor {
    BOOL hadState=self.guestCursor!=nil||self.cursorPixels!=nil||self.guestCursorImage!=nil||!self.guestCursorVisible;
    self.guestCursor=nil;self.cursorPixels=nil;self.cursorSize=NSZeroSize;
    self.cursorHotspot=NSZeroPoint;self.cursorPixelsPerPoint=0;
    self.guestCursorImage=nil;self.guestCursorHotspotPoints=NSZeroPoint;
    self.guestCursorVisible=YES;
    [self updateRelativeCursorView];
    if(hadState)[self refreshNativeCursor];
}
- (void)updateGuestCursorScale {
    if(!self.cursorPixels)return;
    CGFloat pixelWidth=self.guestPixelSize.width>0?self.guestPixelSize.width:self.presentationLayer.drawableSize.width;
    CGFloat scale=self.presentationLayer.frame.size.width>0&&pixelWidth>0?
        pixelWidth/self.presentationLayer.frame.size.width:1;
    if(fabs(scale-self.cursorPixelsPerPoint)<.001)return;
    self.cursorPixelsPerPoint=scale;
    NSUInteger width=self.cursorSize.width,height=self.cursorSize.height;NSPoint hotspot=self.cursorHotspot;
    NSData *pixels=self.cursorPixels;
    // CGImageCreate with kCGImageAlphaPremultipliedFirst expects premultiplied BGRA.
    // Windows WDDM Color cursors may arrive as straight alpha (RGB > A); premultiply
    // only when needed so translucent cursor shadows never halo bright.
    NSData *renderPixels=pixels;
    const uint8_t *srcBytes=(const uint8_t *)pixels.bytes;
    NSUInteger pixelCount=width*height;
    BOOL needsPremultiply=NO;
    for(NSUInteger i=0;i<pixelCount;i++) {
        const uint8_t *p=srcBytes+i*4;
        uint8_t a=p[3];
        if(p[0]>a||p[1]>a||p[2]>a){needsPremultiply=YES;break;}
    }
    if(needsPremultiply) {
        NSMutableData *premul=[NSMutableData dataWithData:pixels];
        uint8_t *dst=(uint8_t *)premul.mutableBytes;
        for(NSUInteger i=0;i<pixelCount;i++) {
            uint8_t *p=dst+i*4;
            uint32_t a=p[3];
            p[0]=(uint8_t)((p[0]*a+127u)/255u);
            p[1]=(uint8_t)((p[1]*a+127u)/255u);
            p[2]=(uint8_t)((p[2]*a+127u)/255u);
        }
        renderPixels=premul;
    }
    CGDataProviderRef provider=CGDataProviderCreateWithCFData((__bridge CFDataRef)renderPixels);
    CGColorSpaceRef color=CGColorSpaceCreateDeviceRGB();
    CGImageRef cg=CGImageCreate(width,height,8,32,width*4,color,
        kCGBitmapByteOrder32Little|(CGBitmapInfo)kCGImageAlphaPremultipliedFirst,provider,NULL,NO,kCGRenderingIntentDefault);
    if(cg) {
        NSImage *image=[[NSImage alloc] initWithCGImage:cg size:NSMakeSize(width/scale,height/scale)];
        NSPoint hotspotPoints=NSMakePoint(hotspot.x/scale,hotspot.y/scale);
        self.guestCursor=[[NSCursor alloc] initWithImage:image hotSpot:hotspotPoints];
        self.guestCursorImage=image;self.guestCursorHotspotPoints=hotspotPoints;[self updateRelativeCursorView];
        CGImageRelease(cg);[self refreshNativeCursor];
    }
    CGColorSpaceRelease(color);CGDataProviderRelease(provider);
}
- (NSCursor *)ensureHiddenCursor {
    if(!self.hiddenCursor) {
        NSBitmapImageRep *rep=[[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL pixelsWide:1 pixelsHigh:1
            bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO colorSpaceName:NSCalibratedRGBColorSpace
            bitmapFormat:NSBitmapFormatAlphaFirst bytesPerRow:4 bitsPerPixel:32];
        memset(rep.bitmapData,0,4);
        NSImage *image=[[NSImage alloc] initWithSize:NSMakeSize(1,1)];
        [image addRepresentation:rep];
        self.hiddenCursor=[[NSCursor alloc] initWithImage:image hotSpot:NSZeroPoint];
    }
    return self.hiddenCursor;
}
- (BOOL)isPointOccludedBySibling:(NSPoint)pointInWindow {
    NSView *superview=self.superview;
    if(!superview)return NO;
    NSArray<NSView *> *siblings=superview.subviews;
    NSUInteger selfIndex=[siblings indexOfObjectIdenticalTo:self];
    if(selfIndex==NSNotFound||selfIndex+1>=siblings.count)return NO;
    NSPoint ptInSuperview=[superview convertPoint:pointInWindow fromView:nil];
    for(NSUInteger i=selfIndex+1;i<siblings.count;i++) {
        NSView *v=siblings[i];
        if(v.hidden||v.alphaValue<=0.01)continue;
        if([v hitTest:ptInSuperview]!=nil)return YES;
    }
    return NO;
}
- (BOOL)isPointOccludedByOtherWindow:(NSPoint)pointInWindow {
    if(!self.window||!self.window.visible)return YES;
    NSPoint screenPoint=[self.window convertPointToScreen:pointInWindow];
    NSInteger topWindowNumber=[NSWindow windowNumberAtPoint:screenPoint belowWindowWithWindowNumber:0];
    return topWindowNumber!=0&&topWindowNumber!=self.window.windowNumber;
}
- (BOOL)pointInsideGuestContent:(NSPoint)point {
    CGRect frame=self.presentationLayer.frame;
    if(!(frame.size.width>0&&frame.size.height>0&&
         NSPointInRect(point,self.bounds)&&CGRectContainsPoint(frame,point)))return NO;
    if(self.superview&&[self isPointOccludedBySibling:[self convertPoint:point toView:nil]])return NO;
    return YES;
}
- (NSPoint)currentPointerLocationInView {
    if(!self.window)return NSMakePoint(-1,-1);
    return [self convertPoint:self.window.mouseLocationOutsideOfEventStream fromView:nil];
}
- (NSCursor *)effectiveCursor {
    if(self.inputLocked)return NSCursor.arrowCursor;
    NSCursor *cursor=self.guestCursor?:NSCursor.arrowCursor;
    BOOL hideSoftware=self.softwareCursor&&self.window.isKeyWindow&&
        (self.inputCaptured||self.ownsResponderFocus)&&!self.displaySleeping;
    if(self.relativeMouseMode||hideSoftware||(self.inputCaptured&&!self.guestCursorVisible))
        return [self ensureHiddenCursor];
    return cursor;
}
- (NSCursor *)effectiveCursorAtPoint:(NSPoint)point {
    if(self.inputLocked||!self.window.isKeyWindow||!NSApp.isActive||self.hiddenOrHasHiddenAncestor)
        return NSCursor.arrowCursor;
    if(self.relativeMouseMode)return [self ensureHiddenCursor];
    if(![self pointInsideGuestContent:point])
        return NSCursor.arrowCursor;
    if(self.softwareCursor&&!self.displaySleeping)return [self ensureHiddenCursor];
    return [self effectiveCursor];
}
- (BOOL)pointerInside {
    return self.window&&NSMouseInRect([self currentPointerLocationInView],self.bounds,self.isFlipped);
}
- (void)setHostCursorHidden:(BOOL)hidden {
    if(_hostCursorHidden==hidden)return;
    _hostCursorHidden=hidden;
    if(hidden)[NSCursor hide];
    else [NSCursor unhide];
}
- (void)setCursorInstance:(NSCursor *)cursor {
    if(NSCursor.currentCursor!=cursor) {
        [cursor set];
        self.cursorSetCount++;
    }
}
- (void)applyCursorAtPoint:(NSPoint)point countReassert:(BOOL)countReassert {
    if(!self.window||self.hiddenOrHasHiddenAncestor||self.inLiveResize) {
        self.hasCachedCursorState=NO;
        [self setHostCursorHidden:NO];
        return;
    }
    if(self.inputLocked) {
        self.hasCachedCursorState=NO;
        [self setHostCursorHidden:NO];
        if(self.hiddenCursor&&NSCursor.currentCursor==self.hiddenCursor)
            [self setCursorInstance:NSCursor.arrowCursor];
        return;
    }
    BOOL windowVisible=[self isWindowVisiblyPresented];
    BOOL active=self.window.isKeyWindow&&NSApp.isActive&&windowVisible;
    BOOL relative=self.relativeMouseMode;
    BOOL occludedByWindow=active&&!relative&&[self isPointOccludedByOtherWindow:[self convertPoint:point toView:nil]];
    BOOL insideGuest=!relative&&!occludedByWindow&&[self pointInsideGuestContent:point];
    NSInteger px=(NSInteger)llround(point.x);
    NSInteger py=(NSInteger)llround(point.y);
    if(!active||(!relative&&!insideGuest)) {
        if(self.hasCachedCursorState&&!self.cachedCursorActive&&!self.cachedCursorInsideGuest&&!self.cachedCursorRelative&&!self.hostCursorHidden&&px==self.cachedCursorPixelX&&py==self.cachedCursorPixelY) {
            return;
        }
        [self setHostCursorHidden:NO];
        NSCursor *applied=nil;
        if(active&&!occludedByWindow&&NSMouseInRect(point,self.bounds,self.isFlipped)) {
            applied=NSCursor.arrowCursor;
            [self setCursorInstance:applied];
        } else if(self.hiddenCursor&&NSCursor.currentCursor==self.hiddenCursor) {
            applied=NSCursor.arrowCursor;
            [self setCursorInstance:applied];
        }
        self.hasCachedCursorState=YES;
        self.cachedCursorActive=active;
        self.cachedCursorRelative=relative;
        self.cachedCursorInsideGuest=NO;
        self.cachedCursorHidden=NO;
        self.cachedAppliedCursor=applied;
        self.cachedCursorPixelX=px;
        self.cachedCursorPixelY=py;
        return;
    }
    NSCursor *desired=[self effectiveCursorAtPoint:point];
    BOOL shouldHide=(self.hiddenCursor!=nil&&desired==self.hiddenCursor);
    if(self.hasCachedCursorState&&
       self.cachedCursorActive==active&&
       self.cachedCursorRelative==relative&&
       self.cachedCursorInsideGuest==insideGuest&&
       self.cachedCursorHidden==shouldHide&&
       self.cachedAppliedCursor==desired&&
       self.hostCursorHidden==shouldHide) {
        self.cachedCursorPixelX=px;
        self.cachedCursorPixelY=py;
        return;
    }
    if(shouldHide) {
        if(!self.hostCursorHidden&&countReassert)self.cursorReassertCount++;
        [self setHostCursorHidden:YES];
        [self setCursorInstance:desired];
    } else {
        [self setHostCursorHidden:NO];
        if(NSCursor.currentCursor!=desired) {
            [desired set];
            self.cursorSetCount++;
            if(countReassert)self.cursorReassertCount++;
        }
    }
    self.hasCachedCursorState=YES;
    self.cachedCursorActive=active;
    self.cachedCursorRelative=relative;
    self.cachedCursorInsideGuest=insideGuest;
    self.cachedCursorHidden=shouldHide;
    self.cachedAppliedCursor=desired;
    self.cachedCursorPixelX=px;
    self.cachedCursorPixelY=py;
}
- (void)refreshNativeCursor {
    self.hasCachedCursorState=NO;
    [self applyCursorAtPoint:[self currentPointerLocationInView] countReassert:NO];
}
- (void)mouseEntered:(NSEvent *)event {
    self.hasCachedCursorState=NO;
    if(event.window==self.window) {
        BOOL occludedBySibling=[self isPointOccludedBySibling:event.locationInWindow];
        if(occludedBySibling||[self isPointOccludedByOtherWindow:event.locationInWindow]) {
            [self setHostCursorHidden:NO];
            if(occludedBySibling||(self.hiddenCursor&&NSCursor.currentCursor==self.hiddenCursor))
                [self setCursorInstance:NSCursor.arrowCursor];
            return;
        }
    }
    NSPoint p=[self convertPoint:event.locationInWindow fromView:nil];
    [self applyCursorAtPoint:p countReassert:NO];
    if(self.mouseFocusChanged)self.mouseFocusChanged(YES);
}
- (void)mouseExited:(NSEvent *)event {
    self.hasCachedCursorState=NO;
    [self setHostCursorHidden:NO];
    [self setCursorInstance:NSCursor.arrowCursor];
    if(self.mouseFocusChanged)self.mouseFocusChanged(NO);
}
- (void)cursorUpdate:(NSEvent *)event {
    self.hasCachedCursorState=NO;
    NSPoint winPt=event.window==self.window?event.locationInWindow:(self.window?self.window.mouseLocationOutsideOfEventStream:NSZeroPoint);
    if(self.window) {
        BOOL occludedBySibling=[self isPointOccludedBySibling:winPt];
        if(occludedBySibling||[self isPointOccludedByOtherWindow:winPt]) {
            [self setHostCursorHidden:NO];
            if(occludedBySibling||(self.hiddenCursor&&NSCursor.currentCursor==self.hiddenCursor))
                [self setCursorInstance:NSCursor.arrowCursor];
            return;
        }
    }
    NSPoint p=event.window==self.window?[self convertPoint:event.locationInWindow fromView:nil]:[self currentPointerLocationInView];
    [self applyCursorAtPoint:p countReassert:NO];
}
- (NSDictionary *)cursorDiagnostics {
    NSUInteger visible=0;const uint8_t *pixels=self.cursorPixels.bytes;
    for(NSUInteger i=3;i<self.cursorPixels.length;i+=4)if(pixels[i])visible++;
    NSPoint p=[self currentPointerLocationInView];
    NSCursor *effective=[self effectiveCursor];
    BOOL effectiveHidden=(self.hiddenCursor!=nil&&effective==self.hiddenCursor);
    return @{@"GuestVisible":@(self.guestCursorVisible),@"SoftwareCursor":@(self.softwareCursor),@"InputCaptured":@(self.inputCaptured),
        @"WindowKey":@(self.window.isKeyWindow),@"AppActive":@(NSApp.isActive),@"PointerInside":@([self pointerInside]),
        @"PointerInsideGuestContent":@([self pointInsideGuestContent:p]),@"HasGlyph":@(self.guestCursor!=nil),
        @"GlyphUpdates":@(self.cursorGlyphUpdates),@"VisibilityUpdates":@(self.cursorVisibilityUpdates),
        @"NontransparentPixels":@(visible),@"GlyphWidth":@(self.cursorSize.width),@"GlyphHeight":@(self.cursorSize.height),
        @"PixelsPerPoint":@(self.cursorPixelsPerPoint),
        @"EffectiveCursorHidden":@(effectiveHidden),
        @"HostCursorHidden":@(self.hostCursorHidden),
        @"CurrentCursorMatchesEffective":@(effectiveHidden?self.hostCursorHidden:(NSCursor.currentCursor==effective)),
        @"CursorReassertCount":@(self.cursorReassertCount)};
}
- (BOOL)wantsUpdateLayer { return YES; }
- (BOOL)isOpaque { return NSIsEmptyRect(self.customPresentationRect)&&!self.customPresentationTransitionActive; }
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if(!self.mouseTracking) {
        self.mouseTracking=[[NSTrackingArea alloc] initWithRect:NSZeroRect
            options:NSTrackingMouseEnteredAndExited|NSTrackingMouseMoved|NSTrackingCursorUpdate|NSTrackingActiveInKeyWindow|NSTrackingInVisibleRect
            owner:self userInfo:nil];
        [self addTrackingArea:self.mouseTracking];
    }
}
- (void)emit:(NSArray *)events { if(!self.inputLocked&&self.inputHandler)self.inputHandler(events); }
// Most physical keys have a QCode. JIS keypad comma only has a QNUM in
// QEMU's keycodemapdb; retain that numeric identity through key-up/focus loss.
- (NSDictionary *)inputKeyValue:(id)key {
    return @{@"type":[key isKindOfClass:NSNumber.class]?@"number":@"qcode",@"data":key};
}
- (void)sendKey:(id)key down:(BOOL)down {
    if([self.pressedKeys containsObject:key]==down)return;
    [self emit:@[@{@"type":@"key",@"data":@{@"down":@(down),@"key":[self inputKeyValue:key]}}]];
    if(down)[self.pressedKeys addObject:key];else [self.pressedKeys removeObject:key];
}
- (void)setWindowsKeyboardMapping:(VIMWindowsKeyboardMapping)windowsKeyboardMapping {
    if(_windowsKeyboardMapping==windowsKeyboardMapping)return;
    if(self.pressedKeys.count)[self releasePressedKeys];
    _windowsKeyboardMapping=windowsKeyboardMapping;
}
- (NSEventModifierFlags)currentHostModifierFlags {
    return NSEvent.modifierFlags;
}
- (void)syncCapsLockIfNeededWithFlags:(NSEventModifierFlags)flags {
    if(!self.inputCaptured||!self.inputHandler)return;
    BOOL hostCaps=(flags&NSEventModifierFlagCapsLock)!=0;
    if(hostCaps==self.guestCapsLockState)return;
    self.guestCapsLockState=hostCaps;
    [self emit:@[
        @{@"type":@"key",@"data":@{@"down":@YES,@"key":[self inputKeyValue:@"caps_lock"]}},
        @{@"type":@"key",@"data":@{@"down":@NO,@"key":[self inputKeyValue:@"caps_lock"]}}
    ]];
}
- (void)guestModifierGroups:(VIMGuestModifierGroup[4])groups {
    static NSString *const kMetaL=@"meta_l", *const kMetaR=@"meta_r";
    static NSString *const kShiftL=@"shift", *const kShiftR=@"shift_r";
    static NSString *const kCtrlL=@"ctrl", *const kCtrlR=@"ctrl_r";
    static NSString *const kAltL=@"alt", *const kAltR=@"alt_r";
    groups[1]=(VIMGuestModifierGroup){NSEventModifierFlagShift,kShiftL,kShiftR,NX_DEVICELSHIFTKEYMASK,NX_DEVICERSHIFTKEYMASK};
    groups[3]=(VIMGuestModifierGroup){NSEventModifierFlagOption,kAltL,kAltR,NX_DEVICELALTKEYMASK,NX_DEVICERALTKEYMASK};
    switch(self.windowsKeyboardMapping) {
        case VIMWindowsKeyboardMappingSwapCommandControl:
            groups[0]=(VIMGuestModifierGroup){NSEventModifierFlagControl,kMetaL,kMetaR,NX_DEVICELCTLKEYMASK,NX_DEVICERCTLKEYMASK};
            groups[2]=(VIMGuestModifierGroup){NSEventModifierFlagCommand,kCtrlL,kCtrlR,NX_DEVICELCMDKEYMASK,NX_DEVICERCMDKEYMASK};
            break;
        case VIMWindowsKeyboardMappingCommandToControl:
            groups[0]=(VIMGuestModifierGroup){0,kMetaL,kMetaR,0,0};
            groups[2]=(VIMGuestModifierGroup){NSEventModifierFlagCommand|NSEventModifierFlagControl,kCtrlL,kCtrlR,
                NX_DEVICELCMDKEYMASK|NX_DEVICELCTLKEYMASK,NX_DEVICERCMDKEYMASK|NX_DEVICERCTLKEYMASK};
            break;
        case VIMWindowsKeyboardMappingDefault:
        default:
            groups[0]=(VIMGuestModifierGroup){NSEventModifierFlagCommand,kMetaL,kMetaR,NX_DEVICELCMDKEYMASK,NX_DEVICERCMDKEYMASK};
            groups[2]=(VIMGuestModifierGroup){NSEventModifierFlagControl,kCtrlL,kCtrlR,NX_DEVICELCTLKEYMASK,NX_DEVICERCTLKEYMASK};
            break;
    }
}
- (id)keyName:(unsigned short)code {
    // IOHIDKeyboard::deviceType swaps USB usages 0x35/0x64 for ISO keyboards.
    // NSEvent has already normalized the physical board into Carbon positions;
    // reverse that translation for the virtual ISO device, not for ANSI/JIS.
    if(self.appleISOKeyboard) {
        if(code==10)return @"grave_accent";
        if(code==50)return @"less";
    }
    if(self.windowsKeyboardMapping==VIMWindowsKeyboardMappingSwapCommandControl) {
        if(code==55)return @"ctrl";
        if(code==54)return @"ctrl_r";
        if(code==59)return @"meta_l";
        if(code==62)return @"meta_r";
    } else if(self.windowsKeyboardMapping==VIMWindowsKeyboardMappingCommandToControl) {
        if(code==55)return @"ctrl";
        if(code==54)return @"ctrl_r";
    }
    static NSDictionary *keys;static dispatch_once_t once;
    // Carbon virtual-key positions, not event.characters: the guest's keyboard
    // layout and IME own text composition (including dead keys and AltGr).
    dispatch_once(&once, ^{keys=@{@0:@"a",@1:@"s",@2:@"d",@3:@"f",@4:@"h",@5:@"g",@6:@"z",@7:@"x",@8:@"c",@9:@"v",@10:@"less",@11:@"b",
        @12:@"q",@13:@"w",@14:@"e",@15:@"r",@16:@"y",@17:@"t",@18:@"1",@19:@"2",@20:@"3",@21:@"4",@22:@"6",@23:@"5",
        @24:@"equal",@25:@"9",@26:@"7",@27:@"minus",@28:@"8",@29:@"0",@30:@"bracket_right",@31:@"o",@32:@"u",@33:@"bracket_left",
        @34:@"i",@35:@"p",@36:@"ret",@37:@"l",@38:@"j",@39:@"apostrophe",@40:@"k",@41:@"semicolon",@42:@"backslash",@43:@"comma",
        @44:@"slash",@45:@"n",@46:@"m",@47:@"dot",@48:@"tab",@49:@"spc",@50:@"grave_accent",@51:@"backspace",@53:@"esc",
        @54:@"meta_r",@55:@"meta_l",@56:@"shift",@58:@"alt",@59:@"ctrl",@60:@"shift_r",@61:@"alt_r",@62:@"ctrl_r",
        @64:@"f17",@65:@"kp_decimal",@67:@"kp_multiply",@69:@"kp_add",@71:@"num_lock",@72:@"volumeup",@73:@"volumedown",@74:@"audiomute",@75:@"kp_divide",@76:@"kp_enter",@78:@"kp_subtract",@79:@"f18",@80:@"f19",@81:@"kp_equals",@82:@"kp_0",
        @83:@"kp_1",@84:@"kp_2",@85:@"kp_3",@86:@"kp_4",@87:@"kp_5",@88:@"kp_6",@89:@"kp_7",@91:@"kp_8",@92:@"kp_9",
        @90:@"f20",@93:@"yen",@94:@"ro",@95:@0x5c,
        @96:@"f5",@97:@"f6",@98:@"f7",@99:@"f3",@100:@"f8",@101:@"f9",@102:@"lang2",@103:@"f11",@104:@"lang1",@105:@"f13",@106:@"f16",@107:@"f14",@109:@"f10",@111:@"f12",@113:@"f15",@114:@"help",
        @115:@"home",@116:@"pgup",@117:@"delete",@118:@"f4",@119:@"end",@120:@"f2",@121:@"pgdn",@122:@"f1",@123:@"left",@124:@"right",@125:@"down",@126:@"up"};});
    return keys[@(code)];
}
- (void)synchronizeModifiers:(NSEvent *)event {
    // A key equivalent or focus transition can arrive without flagsChanged.
    // Reconcile aggregate state without discarding a known right-hand modifier.
    VIMGuestModifierGroup groups[4];
    [self guestModifierGroups:groups];
    for(NSUInteger i=0;i<4;i++) {
        VIMGuestModifierGroup g=groups[i];
        BOOL down=(event.modifierFlags & g.aggregateFlag)!=0;
        BOOL left=[self.pressedKeys containsObject:g.leftKey],right=[self.pressedKeys containsObject:g.rightKey];
        if(down&&(event.modifierFlags&(g.leftMask|g.rightMask))) {
            [self sendKey:g.leftKey down:(event.modifierFlags&g.leftMask)!=0];
            [self sendKey:g.rightKey down:(event.modifierFlags&g.rightMask)!=0];
            continue;
        }
        if(down&&!left&&!right)[self sendKey:g.leftKey down:YES];
        if(!down) {
            if(left)[self sendKey:g.leftKey down:NO];
            if(right)[self sendKey:g.rightKey down:NO];
        }
    }
}
- (void)keyDown:(NSEvent *)event {
    if(self.inputLocked){[super keyDown:event];return;}
    // Typing into a newly focused guest also counts as entering it. After the
    // release shortcut the view no longer owns first responder, so typing is
    // not silently recaptured until the user clicks back into the guest.
    if(!self.inputCaptured&&self.window.isKeyWindow&&self.window.firstResponder==self)[self captureInput];
    if(!self.inputCaptured){[super keyDown:event];return;}
    [self syncCapsLockIfNeededWithFlags:event.modifierFlags];
    [self noteGuestInputPulseForced:!event.isARepeat];
    if(event.keyCode==9&&!event.isARepeat&&(event.modifierFlags&(NSEventModifierFlagCommand|NSEventModifierFlagControl))&&self.clipboardPasteRequested) {
        self.clipboardPasteRequested();
    }
    [self synchronizeModifiers:event];
    if(event.modifierFlags&NSEventModifierFlagCommand)self.hostCommandDown=YES;
    id key=[self keyName:event.keyCode];if(key&&!event.isARepeat)[self sendKey:key down:YES];
}
- (void)keyUp:(NSEvent *)event { if(self.inputLocked||!self.inputCaptured)return;[self noteGuestInputPulse];[self synchronizeModifiers:event];id key=[self keyName:event.keyCode];if(key)[self sendKey:key down:NO]; }
- (BOOL)performKeyEquivalent:(NSEvent *)event {
    if(self.inputLocked)return [super performKeyEquivalent:event];
    if(self.inputCaptured && self.window.firstResponder==self && (event.modifierFlags & NSEventModifierFlagCommand)) {
        [self noteGuestInputPulseForced:YES];
        if(event.keyCode==9&&!event.isARepeat&&self.clipboardPasteRequested) {
            self.clipboardPasteRequested();
        }
        // AppKit does not reliably deliver keyUp for consumed command equivalents.
        [self syncCapsLockIfNeededWithFlags:event.modifierFlags];
        [self synchronizeModifiers:event];
        self.hostCommandDown=YES;
        id key=[self keyName:event.keyCode];
        if(key){[self sendKey:key down:YES];[self sendKey:key down:NO];}
        return YES;
    }
    return [super performKeyEquivalent:event];
}
- (void)flagsChanged:(NSEvent *)event {
    if(self.inputLocked||!self.inputCaptured)return;
    [self noteGuestInputPulse];
    BOOL hadCommand=self.hostCommandDown;
    if(event.keyCode==57) {
        [self syncCapsLockIfNeededWithFlags:event.modifierFlags];
        return;
    }
    [self syncCapsLockIfNeededWithFlags:event.modifierFlags];
    // Synthetic/focus modifier notifications can have keyCode 0. It is not an
    // A key transition: only real modifier keycodes may be toggled here.
    BOOL isCmdKey=(event.keyCode==55||event.keyCode==54);
    BOOL isShiftKey=(event.keyCode==56||event.keyCode==60);
    BOOL isCtrlKey=(event.keyCode==59||event.keyCode==62);
    BOOL isAltKey=(event.keyCode==58||event.keyCode==61);
    if(isCmdKey||isShiftKey||isCtrlKey||isAltKey) {
        VIMGuestModifierGroup groups[4];
        [self guestModifierGroups:groups];
        NSUInteger idx=0;
        if(isShiftKey)idx=1;
        else if(isAltKey)idx=3;
        else if(isCmdKey)idx=(self.windowsKeyboardMapping==VIMWindowsKeyboardMappingDefault)?0:2;
        else idx=(self.windowsKeyboardMapping==VIMWindowsKeyboardMappingSwapCommandControl)?0:2;
        VIMGuestModifierGroup g=groups[idx];
        // Hardware events carry per-side bits. Synthetic aggregate-only events
        // retain the physical-keycode fallback, but a cleared aggregate is
        // always an UP, never a toggle which can manufacture a held modifier.
        if(!(event.modifierFlags&(g.leftMask|g.rightMask))) {
            id key=[self keyName:event.keyCode];
            BOOL aggDown=(event.modifierFlags&g.aggregateFlag)!=0;
            BOOL nextDown=NO;
            if(aggDown) {
                if(self.windowsKeyboardMapping==VIMWindowsKeyboardMappingCommandToControl&&idx==2) {
                    BOOL cmdSet=(event.modifierFlags&NSEventModifierFlagCommand)!=0;
                    BOOL ctrlSet=(event.modifierFlags&NSEventModifierFlagControl)!=0;
                    if(cmdSet&&ctrlSet)nextDown=YES;
                    else {
                        BOOL ownSet=isCmdKey?cmdSet:ctrlSet;
                        nextDown=ownSet?(![self.pressedKeys containsObject:key]):YES;
                    }
                } else {
                    nextDown=![self.pressedKeys containsObject:key];
                }
            }
            [self sendKey:key down:nextDown];
        }
    }
    [self synchronizeModifiers:event];
    BOOL hasCommand=(event.modifierFlags&NSEventModifierFlagCommand)!=0;
    self.hostCommandDown=hasCommand;
    if(hadCommand&&!hasCommand) {
        // macOS can consume a command shortcut's key-up. Do not leave its
        // ordinary key held when the final Command modifier is released.
        NSSet *modifiers=[NSSet setWithArray:@[@"meta_l",@"meta_r",@"shift",@"shift_r",@"ctrl",@"ctrl_r",@"alt",@"alt_r"]];
        for(id key in self.pressedKeys.allObjects)if(![modifiers containsObject:key])[self sendKey:key down:NO];
    }
}
- (void)releasePressedKeys {
    self.hostCommandDown=NO;
    NSMutableArray *events=[NSMutableArray array];
    for(id key in self.pressedKeys)
        [events addObject:@{@"type":@"key",@"data":@{@"down":@NO,@"key":[self inputKeyValue:key]}}];
    [self.pressedKeys removeAllObjects];
    if(self.sideButtonPressed)[events addObject:@{@"type":@"btn",@"data":@{@"button":@"side",@"down":@NO}}];
    if(self.extraButtonPressed)[events addObject:@{@"type":@"btn",@"data":@{@"button":@"extra",@"down":@NO}}];
    self.sideButtonPressed=NO;self.extraButtonPressed=NO;
    for(NSString *button in @[@"left",@"right",@"middle"])
        [events addObject:@{@"type":@"btn",@"data":@{@"button":button,@"down":@NO}}];
    // One ordered request, rather than a separate round trip for every held
    // key/button when a menu opens or capture/focus is released.
    [self emit:events];
}
- (nullable NSArray<NSDictionary *> *)pointerPositionEventsForEvent:(NSEvent *)event allowInactive:(BOOL)allowInactive {
    if((!allowInactive&&!self.window.isKeyWindow)||event.window!=self.window)return nil;
    NSPoint p=[self convertPoint:event.locationInWindow fromView:nil];CGRect frame=self.presentationLayer.frame;
    if(frame.size.width<=0||frame.size.height<=0)return nil;
    BOOL occludedBySibling=[self isPointOccludedBySibling:event.locationInWindow];
    BOOL occludedByWindow=!allowInactive&&self.window.visible&&[self isPointOccludedByOtherWindow:event.locationInWindow];
    if(occludedBySibling||occludedByWindow) {
        if(!allowInactive) {
            [self applyCursorAtPoint:p countReassert:NO];
            [self setHostCursorHidden:NO];
            if(occludedBySibling||(self.hiddenCursor&&NSCursor.currentCursor==self.hiddenCursor))
                [self setCursorInstance:NSCursor.arrowCursor];
        }
        return nil;
    }
    BOOL dragging=event.type==NSEventTypeLeftMouseDragged||event.type==NSEventTypeRightMouseDragged||event.type==NSEventTypeOtherMouseDragged;
    // AppKit can deliver mouseMoved to the first responder after the pointer
    // leaves its tracking area. Do not clamp those outside hovers into guest
    // edge motion. A captured drag still needs boundary motion and button-up.
    BOOL insideGuest=NSPointInRect(p,self.bounds)&&CGRectContainsPoint(frame,p);
    if(!insideGuest) {
        if(!allowInactive&&!dragging)[self applyCursorAtPoint:p countReassert:NO];
        if(!(dragging&&self.inputCaptured))return nil;
    } else if(!allowInactive) {
        NSInteger px=(NSInteger)llround(p.x),py=(NSInteger)llround(p.y);
        BOOL samePixelOrDragMove=self.hasCachedCursorState&&self.cachedCursorInsideGuest&&!self.cachedCursorRelative&&
            self.cachedCursorActive==(self.window.isKeyWindow&&NSApp.isActive)&&
            (dragging||(px==self.cachedCursorPixelX&&py==self.cachedCursorPixelY));
        if(!samePixelOrDragMove) {
            [self applyCursorAtPoint:p countReassert:YES];
        }
    }
    int x=(int)(MAX(0,MIN(1,(p.x-frame.origin.x)/frame.size.width))*32767);
    int y=(int)(MAX(0,MIN(1,1-(p.y-frame.origin.y)/frame.size.height))*32767);
    return @[@{@"type":@"abs",@"data":@{@"axis":@"x",@"value":@(x)}},
             @{@"type":@"abs",@"data":@{@"axis":@"y",@"value":@(y)}}];
}
// Touchscreen input arrives as synthesized mouse events away from the hardware
// cursor, which never moves. On lift macOS posts a move back to that cursor.
static BOOL VIMSynthesizedPointer(NSEvent *event) {
    CGEventRef cg=event.CGEvent;
    return cg&&CGEventGetIntegerValueField(cg,kCGEventSourceStateID)!=kCGEventSourceStateHIDSystemState;
}
static CGPoint VIMHardwareCursor(void) {
    CGEventRef now=CGEventCreate(NULL);CGPoint p=now?CGEventGetLocation(now):CGPointZero;
    if(now)CFRelease(now);return p;
}
- (void)mouseMoved:(NSEvent *)event {
    if(self.inputLocked)return;
    if(self.touchReturnPending) {
        CGPoint q=CGEventGetLocation(event.CGEvent),r=self.touchReturnPoint;
        if(event.type==NSEventTypeMouseMoved&&VIMSynthesizedPointer(event)&&hypot(q.x-r.x,q.y-r.y)<1)return;
        self.touchReturnPending=NO;
    }
    if(self.relativeMouseMode) {
        if(!self.window.isKeyWindow)return;
        if(!self.hasCachedCursorState||!self.cachedCursorRelative||!self.cachedCursorActive||!self.hostCursorHidden) {
            [self applyCursorAtPoint:[self currentPointerLocationInView] countReassert:YES];
        }
        // When a physical GCMouse is attached and recently delivered raw unaccelerated
        // deltas, suppress NSEvent deltas across pauses (5 s presence timeout) so the
        // first stroke after stopping is not double-reported; trackpads still fall through.
        if(self.relativeMouseRawInput&&gVIMAttachedGCMice.count>0&&self.lastGCMouseDeltaTime>0.0&&
           (CACurrentMediaTime()-self.lastGCMouseDeltaTime)<5.0) {
            return;
        }
        if(!isfinite(event.deltaX)||!isfinite(event.deltaY))return;
        int dx=(int)MAX(-127,MIN(127,llround(event.deltaX))),dy=(int)MAX(-127,MIN(127,llround(event.deltaY)));
        if(dx||dy){
            [self noteGuestInputPulse];
            [self emit:@[@{@"type":@"rel",@"data":@{@"axis":@"x",@"value":@(dx)}},
                         @{@"type":@"rel",@"data":@{@"axis":@"y",@"value":@(dy)}}]];
        }
        return;
    }
    NSArray<NSDictionary *> *pos=[self pointerPositionEventsForEvent:event allowInactive:NO];
    if(pos){[self noteGuestInputPulse];[self emit:pos];}
}
- (void)button:(NSString *)button event:(NSEvent *)event down:(BOOL)down {
    if(self.inputLocked)return;
    if(down && (event.window!=self.window || [self isPointOccludedBySibling:event.locationInWindow] ||
       (self.window.visible&&[self isPointOccludedByOtherWindow:event.locationInWindow]) ||
       (!self.relativeMouseMode&&!CGRectContainsPoint(self.presentationLayer.frame,[self convertPoint:event.locationInWindow fromView:nil]))))return;
    if([button isEqual:@"side"])self.sideButtonPressed=down;
    if([button isEqual:@"extra"])self.extraButtonPressed=down;
    if(self.relativeMouseMode) {
        if(down&&!self.window.isKeyWindow)return;
        // Flush any queued raw mouse delta synchronously before the button transition.
        double pendingDX=0.0,pendingDY=0.0;
        os_unfair_lock_lock(&gVIMRawMouseDeltaLock);
        pendingDX=gVIMRawPendingDX;pendingDY=gVIMRawPendingDY;
        gVIMRawPendingDX=0.0;gVIMRawPendingDY=0.0;
        os_unfair_lock_unlock(&gVIMRawMouseDeltaLock);
        if(self.relativeMouseRawInput&&(pendingDX!=0.0||pendingDY!=0.0))
            [self handleRawRelativeMouseDeltaX:pendingDX deltaY:pendingDY];
        [self.window makeFirstResponder:self];if(down&&!self.inputCaptured)[self captureInput];
        [self noteGuestInputPulseForced:down];
        [self emit:@[@{@"type":@"btn",@"data":@{@"button":button,@"down":@(down)}}]];
        return;
    }
    if(down&&!self.window.isKeyWindow)[self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self];if(down&&!self.inputCaptured)[self captureInput];
    NSMutableArray *batch=[NSMutableArray arrayWithCapacity:3];
    NSArray<NSDictionary *> *pos=[self pointerPositionEventsForEvent:event allowInactive:YES];
    if(pos)[batch addObjectsFromArray:pos];
    [batch addObject:@{@"type":@"btn",@"data":@{@"button":button,@"down":@(down)}}];
    [self noteGuestInputPulseForced:down];
    [self emit:batch];
    if(!down&&VIMSynthesizedPointer(event)) {
        CGPoint q=CGEventGetLocation(event.CGEvent),cursor=VIMHardwareCursor();
        if(hypot(q.x-cursor.x,q.y-cursor.y)>=1){self.touchReturnPending=YES;self.touchReturnPoint=cursor;}
    }
}
- (nullable NSString *)otherMouseButtonName:(NSInteger)buttonNumber {
    switch(buttonNumber) {
        case 2: return @"middle";
        case 3: return @"side";
        case 4: return @"extra";
        default: return nil;
    }
}
- (void)mouseDown:(NSEvent *)e { if(self.inputLocked)return; if(self.precisionTouchpadCancelHandler)self.precisionTouchpadCancelHandler(); [self button:@"left" event:e down:YES]; }
- (void)mouseUp:(NSEvent *)e { [self button:@"left" event:e down:NO]; }
- (void)rightMouseDown:(NSEvent *)e {
    if(self.inputLocked)return;
    if(!self.relativeMouseMode && self.precisionTouchpadSuppressRightClickHandler &&
       self.precisionTouchpadSuppressRightClickHandler(e)) {
        self.suppressNextRightMouseUp=YES;
        [self noteGuestInputPulse];
        return;
    }
    self.suppressNextRightMouseUp=NO;
    if(self.precisionTouchpadCancelHandler)self.precisionTouchpadCancelHandler();
    [self button:@"right" event:e down:YES];
}
- (void)rightMouseUp:(NSEvent *)e {
    if(self.suppressNextRightMouseUp) {
        self.suppressNextRightMouseUp=NO;
        return;
    }
    [self button:@"right" event:e down:NO];
}
- (void)otherMouseDown:(NSEvent *)e {
    if(self.inputLocked)return;
    if(self.precisionTouchpadCancelHandler)self.precisionTouchpadCancelHandler();
    NSString *name=[self otherMouseButtonName:e.buttonNumber];
    if(name)[self button:name event:e down:YES];
}
- (void)otherMouseUp:(NSEvent *)e {
    NSString *name=[self otherMouseButtonName:e.buttonNumber];
    if(name)[self button:name event:e down:NO];
}
- (void)mouseDragged:(NSEvent *)e { [self mouseMoved:e]; }
- (void)rightMouseDragged:(NSEvent *)e { [self mouseMoved:e]; }
- (void)otherMouseDragged:(NSEvent *)e { [self mouseMoved:e]; }
- (void)magnifyWithEvent:(NSEvent *)e {
    if(self.inputLocked)return;
    if(!self.relativeMouseMode && self.precisionTouchpadGestureHandler &&
       self.precisionTouchpadGestureHandler(e)) {
        [self noteGuestInputPulse];
        return;
    }
    [super magnifyWithEvent:e];
}
- (void)rotateWithEvent:(NSEvent *)e {
    if(self.inputLocked)return;
    if(!self.relativeMouseMode && self.precisionTouchpadGestureHandler &&
       self.precisionTouchpadGestureHandler(e)) {
        [self noteGuestInputPulse];
        return;
    }
    [super rotateWithEvent:e];
}
- (void)swipeWithEvent:(NSEvent *)e {
    if(self.inputLocked)return;
    if(!self.relativeMouseMode && self.precisionTouchpadGestureHandler &&
       self.precisionTouchpadGestureHandler(e)) {
        [self noteGuestInputPulse];
        return;
    }
    [super swipeWithEvent:e];
}
- (void)scrollWheel:(NSEvent *)e {
    if(self.inputLocked)return;
    if(!self.relativeMouseMode && self.precisionTouchpadScrollHandler &&
       self.precisionTouchpadScrollHandler(e)) {
        [self noteGuestInputPulse];
        return;
    }
    [self dispatchLegacyScrollWheel:e];
}
- (void)dispatchLegacyScrollWheel:(NSEvent *)e {
    NSEventPhase momentum=(e.type==NSEventTypeScrollWheel||
        [e methodForSelector:@selector(momentumPhase)]!=[NSEvent instanceMethodForSelector:@selector(momentumPhase)])?
        e.momentumPhase:NSEventPhaseNone;
    if(e.phase==NSEventPhaseCancelled||momentum==NSEventPhaseCancelled){self.wheelRemainderX=0;self.wheelRemainderY=0;return;}
    // Precise scrollingDelta values are points, not wheel detents. AppKit's
    // legacy delta representation supplies its device-normalized wheel scale
    // without assuming a fixed points-per-line setting. Conserve fractions:
    // rounding every tiny Magic Mouse event UP amplifies motion and jitter.
    CGFloat x=e.hasPreciseScrollingDeltas?e.deltaX:e.scrollingDeltaX;
    CGFloat y=e.hasPreciseScrollingDeltas?e.deltaY:e.scrollingDeltaY;
    if(!isfinite(x)||!isfinite(y))return;
    if(e.phase==NSEventPhaseBegan){self.wheelRemainderX=0;self.wheelRemainderY=0;}
    // Lion (10.7)+ applies its own Natural Scrolling preference to USB wheel
    // events, so un-invert host Natural Scrolling once for Lion+ guests.
    // Windows and Tiger/Leopard/Snow Leopard have no guest-side Natural
    // Scrolling, so preserve the host's already-directed scroll delta directly.
    CGFloat direction=(self.guestHasNaturalScrolling&&e.isDirectionInvertedFromDevice)?-1:1;
    CGFloat totals[2]={self.wheelRemainderX+x*direction,self.wheelRemainderY+y*direction};
    NSMutableArray *events=[NSMutableArray array];
    for(NSUInteger axis=0;axis<2;axis++) {
        // Bound anomalous/accelerated inputs to one <=64-event request. Don't
        // retain a large backlog that would scroll after the gesture ends.
        CGFloat total=MAX(-16,MIN(16,totals[axis]));
        NSUInteger count=(NSUInteger)floor(fabs(total)+1e-9);
        NSString *button=axis==0?(total>0?@"wheel-left":@"wheel-right"):
            (total>0?@"wheel-up":@"wheel-down");
        for(NSUInteger i=0;i<count;i++) {
            [events addObject:@{@"type":@"btn",@"data":@{@"button":button,@"down":@YES}}];
            [events addObject:@{@"type":@"btn",@"data":@{@"button":button,@"down":@NO}}];
        }
        totals[axis]=total-copysign((CGFloat)count,total);
        if(fabs(totals[axis])<1e-9)totals[axis]=0;
    }
    self.wheelRemainderX=totals[0];self.wheelRemainderY=totals[1];
    if(events.count){[self noteGuestInputPulse];[self emit:events];}
}
- (BOOL)installFrameDescriptor:(int)fd length:(NSUInteger)length error:(NSError **)error {
    NSAssert(NSThread.isMainThread, @"Metal view state is main-thread owned");
    struct stat st;
    BOOL valid = fd >= 0 && !fstat(fd, &st) && st.st_size >= 0 &&
        length == 8192ULL * 8192 * 4 && (uint64_t)st.st_size == length && !self.frameInFlight;
    void *mapping = valid ? mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (fd >= 0) close(fd);
    if (mapping == MAP_FAILED || !self.device || !self.queue) {
        if (mapping != MAP_FAILED) munmap(mapping, length);
        if (error) *error = [NSError errorWithDomain:@"VirtualIntelMac.Display" code:1
            userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"metalview.shared-surface-open-failed", @"The shared graphics surface could not be opened.")}];
        return NO;
    }
    id<MTLBuffer> buffer = [self.device newBufferWithBytesNoCopy:mapping length:length
        options:MTLResourceStorageModeShared deallocator:^(void *pointer, NSUInteger size) {
            munmap(pointer, size);
        }];
    if (!buffer) {
        munmap(mapping, length);
        if (error) *error = [NSError errorWithDomain:@"VirtualIntelMac.Display" code:2
            userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"metalview.shared-memory-import-failed", @"Metal could not import the shared graphics memory.")}];
        return NO;
    }
    self.frameBuffer = buffer; return YES;
}
- (BOOL)usesNativeLinearCustomPresentation {
    return !NSIsEmptyRect(self.customPresentationRect)||self.customPresentationTransitionActive;
}
- (CGRect)presentationFrameForContainerRect:(CGRect)container {
    CGSize pixels = self.guestPixelSize.width > 0 && self.guestPixelSize.height > 0 ?
        self.guestPixelSize : self.presentationLayer.drawableSize;
    CGRect content = container;
    if (pixels.width > 0 && pixels.height > 0 && container.size.width > 0 && container.size.height > 0) {
        CGFloat scale = MIN(container.size.width / pixels.width, container.size.height / pixels.height);
        content.size = CGSizeMake(pixels.width * scale, pixels.height * scale);
        content.origin = CGPointMake(CGRectGetMidX(container) - content.size.width / 2,
                                     CGRectGetMidY(container) - content.size.height / 2);
    }
    return content;
}
- (void)syncPresentationLayerAppearance {
    BOOL custom=[self usesNativeLinearCustomPresentation];
    NSString *filter=(!custom && self.scalingFilter==VIMMetalScalingFilterNearest)?kCAFilterNearest:kCAFilterLinear;
    CGFloat radius=NSIsEmptyRect(self.customPresentationRect)?0.0:MAX(0.0,self.customPresentationCornerRadius);
    [CATransaction begin];[CATransaction setDisableActions:YES];
    self.layer.backgroundColor=custom?NSColor.clearColor.CGColor:NSColor.blackColor.CGColor;
    self.presentationLayer.magnificationFilter=filter;
    self.presentationLayer.minificationFilter=filter;
    self.presentationLayer.cornerRadius=radius;
    self.presentationLayer.masksToBounds=(radius>0.0);
    self.previewBackdropLayer.hidden=NSIsEmptyRect(self.customPresentationRect);
    if(!NSIsEmptyRect(self.customPresentationRect)) {
        self.previewBackdropLayer.frame=self.customPresentationRect;
        self.previewBackdropLayer.cornerRadius=radius;
        self.previewBackdropLayer.masksToBounds=(radius>0.0);
    }
    [CATransaction commit];
}
- (void)setCustomPresentationRect:(NSRect)customPresentationRect {
    if(NSEqualRects(_customPresentationRect,customPresentationRect))return;
    _customPresentationRect=customPresentationRect;
    [self syncPresentationLayerAppearance];
    [self layout];
    if(NSIsEmptyRect(customPresentationRect)&&!self.customPresentationTransitionActive) {
        [self reapplyScalingFilterIfIdle];
    }
}
- (void)setCustomPresentationCornerRadius:(CGFloat)customPresentationCornerRadius {
    CGFloat clamped=MAX(0.0,customPresentationCornerRadius);
    if(fabs(_customPresentationCornerRadius-clamped)<0.01)return;
    _customPresentationCornerRadius=clamped;
    if(!self.customPresentationTransitionActive)[self syncPresentationLayerAppearance];
}
- (void)animateCustomPresentationRect:(NSRect)targetRect
                         cornerRadius:(CGFloat)cornerRadius
                             duration:(NSTimeInterval)duration
                           completion:(nullable void (^)(void))completion {
    NSAssert(NSThread.isMainThread,@"Presentation animation is main-thread owned");
    CGFloat clampedRadius=MAX(0.0,cornerRadius);
    self.presentationTransitionGeneration++;
    NSUInteger gen=self.presentationTransitionGeneration;
    if(duration<=0.001) {
        self.customPresentationTransitionActive=NO;
        _customPresentationRect=targetRect;
        _customPresentationCornerRadius=clampedRadius;
        [self syncPresentationLayerAppearance];
        [self layout];
        if(NSIsEmptyRect(targetRect))[self reapplyScalingFilterIfIdle];
        if(completion)completion();
        return;
    }
    self.customPresentationTransitionActive=YES;
    _customPresentationRect=targetRect;
    _customPresentationCornerRadius=clampedRadius;
    CGRect targetContainer=!NSIsEmptyRect(targetRect)?targetRect:self.bounds;
    CGRect targetFrame=[self presentationFrameForContainerRect:targetContainer];
    [CATransaction begin];[CATransaction setDisableActions:YES];
    self.layer.backgroundColor=NSColor.clearColor.CGColor;
    self.presentationLayer.magnificationFilter=kCAFilterLinear;
    self.presentationLayer.minificationFilter=kCAFilterLinear;
    self.presentationLayer.masksToBounds=(clampedRadius>0.0||self.presentationLayer.cornerRadius>0.0);
    [CATransaction commit];
    __weak VIMMetalView *weakSelf=self;
    [CATransaction begin];
    [CATransaction setAnimationDuration:duration];
    [CATransaction setAnimationTimingFunction:[CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut]];
    [CATransaction setCompletionBlock:^{
        VIMMetalView *strongSelf=weakSelf;
        if(!strongSelf||strongSelf.presentationTransitionGeneration!=gen)return;
        strongSelf.customPresentationTransitionActive=NO;
        [strongSelf syncPresentationLayerAppearance];
        [strongSelf layout];
        if(NSIsEmptyRect(strongSelf.customPresentationRect))[strongSelf reapplyScalingFilterIfIdle];
        if(completion)completion();
    }];
    self.presentationLayer.frame=targetFrame;
    self.presentationLayer.cornerRadius=clampedRadius;
    self.previewBackdropLayer.hidden=NO;
    self.previewBackdropLayer.frame=targetContainer;
    self.previewBackdropLayer.cornerRadius=clampedRadius;
    [CATransaction commit];
}
- (void)sampleVisualHashWithCompletion:(void (^)(uint64_t hash, BOOL valid))completion {
    NSAssert(NSThread.isMainThread,@"Visual hash sampling is main-thread owned");
    if(!completion)return;
    if(self.displaySleeping||![self isWindowVisiblyPresented]) {
        completion(0,NO);
        return;
    }
    static const NSUInteger kW=64,kH=36,kBytesPerRow=256;
    // Use only view-owned textures. Framebuffer and IOSurface producers may
    // already be writing their next frame after the completion ACK. Reading
    // via this view's command queue also orders sampling against new uploads.
    id<MTLTexture> tex=self.lastGuestTexture?:self.lastPresentedTexture;
    if(self.lumaSampleInFlight||!self.device||!self.queue||!self.lumaSamplePipeline||
       tex.width==0||tex.height==0||(tex.usage&MTLTextureUsageShaderRead)==0) {
        completion(0,NO);
        return;
    }
    if(!self.lumaSampleTexture) {
        MTLTextureDescriptor *td=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:kW height:kH mipmapped:NO];
        td.storageMode=MTLStorageModePrivate;
        td.usage=MTLTextureUsageRenderTarget;
        self.lumaSampleTexture=[self.device newTextureWithDescriptor:td];
    }
    if(!self.lumaSampleBuffer) {
        self.lumaSampleBuffer=[self.device newBufferWithLength:kBytesPerRow*kH options:MTLResourceStorageModeShared];
    }
    if(!self.lumaSampleTexture||!self.lumaSampleBuffer) {
        completion(0,NO);
        return;
    }
    id<MTLCommandBuffer> command=[self.queue commandBuffer];
    MTLRenderPassDescriptor *rpd=[MTLRenderPassDescriptor renderPassDescriptor];
    rpd.colorAttachments[0].texture=self.lumaSampleTexture;
    rpd.colorAttachments[0].loadAction=MTLLoadActionDontCare;
    rpd.colorAttachments[0].storeAction=MTLStoreActionStore;
    id<MTLRenderCommandEncoder> enc=[command renderCommandEncoderWithDescriptor:rpd];
    if(!command||!enc) { completion(0,NO); return; }
    [enc setRenderPipelineState:self.lumaSamplePipeline];
    [enc setFragmentTexture:tex atIndex:0];
    [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [enc endEncoding];
    id<MTLBlitCommandEncoder> blit=[command blitCommandEncoder];
    if(!blit) { completion(0,NO); return; }
    [blit copyFromTexture:self.lumaSampleTexture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0)
               sourceSize:MTLSizeMake(kW,kH,1) toBuffer:self.lumaSampleBuffer destinationOffset:0
       destinationBytesPerRow:kBytesPerRow destinationBytesPerImage:kBytesPerRow*kH];
    [blit endEncoding];
    self.lumaSampleInFlight=YES;
    NSUInteger epoch=self.displayEpoch;
    NSUInteger texW=tex.width,texH=tex.height;
    id<MTLBuffer> buf=self.lumaSampleBuffer;
    __weak VIMMetalView *weakSelf=self;
    [command addCompletedHandler:^(id<MTLCommandBuffer> finished) {
        BOOL ok=(finished.status==MTLCommandBufferStatusCompleted);
        uint64_t hash=0;
        if(ok) {
            hash=UINT64_C(1469598103934665603)^((uint64_t)texW)^((uint64_t)texH<<32);
            const uint8_t *base=(const uint8_t *)buf.contents;
            for(NSUInteger y=0;y<kH;y++) {
                const uint8_t *row=base+y*kBytesPerRow;
                for(NSUInteger x=0;x<kW;x++) {
                    uint32_t b=row[x*4+0],g=row[x*4+1],r=row[x*4+2];
                    uint8_t luma6=(uint8_t)((r*77U+g*150U+b*29U)>>10);
                    hash=(hash^luma6)*UINT64_C(1099511628211);
                }
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            VIMMetalView *strongSelf=weakSelf;
            if(strongSelf.lumaSampleBuffer==buf)strongSelf.lumaSampleInFlight=NO;
            BOOL valid=ok&&strongSelf&&epoch==strongSelf.displayEpoch&&!strongSelf.displaySleeping&&[strongSelf isWindowVisiblyPresented];
            completion(valid?hash:0,valid);
        });
    }];
    [command commit];
}
- (void)layout {
    [super layout];
    CGRect container = !NSIsEmptyRect(self.customPresentationRect) ? self.customPresentationRect : self.bounds;
    CGRect content = [self presentationFrameForContainerRect:container];
    if(!NSIsEmptyRect(self.customPresentationRect) && !self.customPresentationTransitionActive) {
        if(!CGRectEqualToRect(self.previewBackdropLayer.frame,self.customPresentationRect) || self.previewBackdropLayer.hidden) {
            [CATransaction begin]; [CATransaction setDisableActions:YES];
            self.previewBackdropLayer.hidden=NO;
            self.previewBackdropLayer.frame=self.customPresentationRect;
            [CATransaction commit];
        }
    }
    if(!CGRectEqualToRect(self.presentationLayer.frame,content)) {
        [CATransaction begin]; [CATransaction setDisableActions:YES];
        self.presentationLayer.frame = content;self.presentationLayoutUpdates++;
        [CATransaction commit];
        if(!self.inLiveResize)[self refreshNativeCursor];
    }
    if(!self.inLiveResize)[self updateGuestCursorScale];
}
+ (BOOL)supportsMetalFXScaling {
#if VIM_HAS_METALFX
    if(@available(macOS 13.0,*)) {
        static BOOL cached=NO;
        static dispatch_once_t once;
        dispatch_once(&once,^{
            id<MTLDevice> dev=MTLCreateSystemDefaultDevice();
            cached=dev!=nil && [MTLFXSpatialScalerDescriptor supportsDevice:dev];
        });
        return cached;
    }
#endif
    return NO;
}
- (id)spatialScalerForInputWidth:(NSUInteger)inW height:(NSUInteger)inH outputWidth:(NSUInteger)outW height:(NSUInteger)outH {
#if VIM_HAS_METALFX
    if(@available(macOS 13.0,*)) {
        if(!self.device||![MTLFXSpatialScalerDescriptor supportsDevice:self.device])return nil;
        if(inW<320||inH<200||outW<inW||outH<inH||(outW==inW&&outH==inH)||outW>8192||outH>8192)return nil;
        if(self.spatialScaler && self.spatialInputWidth==inW && self.spatialInputHeight==inH &&
           self.spatialOutputWidth==outW && self.spatialOutputHeight==outH) {
            return self.spatialScaler;
        }
        MTLFXSpatialScalerDescriptor *desc=[MTLFXSpatialScalerDescriptor new];
        desc.colorTextureFormat=MTLPixelFormatBGRA8Unorm;
        desc.outputTextureFormat=MTLPixelFormatBGRA8Unorm;
        desc.inputWidth=inW;
        desc.inputHeight=inH;
        desc.outputWidth=outW;
        desc.outputHeight=outH;
        desc.colorProcessingMode=MTLFXSpatialScalerColorProcessingModePerceptual;
        id<MTLFXSpatialScaler> scaler=[desc newSpatialScalerWithDevice:self.device];
        if(!scaler)return nil;
        self.spatialScaler=scaler;
        self.spatialInputWidth=inW;self.spatialInputHeight=inH;
        self.spatialOutputWidth=outW;self.spatialOutputHeight=outH;
        self.spatialInputTexture=nil;
        self.spatialOutputTexture=nil;
        return scaler;
    }
#else
    (void)inW;(void)inH;(void)outW;(void)outH;
#endif
    return nil;
}
- (void)setAdaptiveRefresh:(BOOL)adaptiveRefresh {
    if(_adaptiveRefresh==adaptiveRefresh)return;
    _adaptiveRefresh=adaptiveRefresh;
    [self updateDisplayLinkPauseState];
}
- (void)setFsrSharpness:(float)fsrSharpness {
    float clamped=MAX(0.0f,MIN(1.0f,isfinite(fsrSharpness)?fsrSharpness:0.50f));
    if(fabsf(_fsrSharpness-clamped)<0.0005f)return;
    _fsrSharpness=clamped;
    if(_scalingFilter==VIMMetalScalingFilterFSR1)[self reapplyScalingFilterIfIdle];
}
- (void)setScalingFilter:(VIMMetalScalingFilter)scalingFilter {
    BOOL changed=(_scalingFilter!=scalingFilter);
    _scalingFilter=scalingFilter;
    [self syncPresentationLayerAppearance];
    if(scalingFilter!=VIMMetalScalingFilterMetalFX) {
        self.spatialScaler=nil;self.spatialOutputTexture=nil;
        self.spatialInputWidth=self.spatialInputHeight=self.spatialOutputWidth=self.spatialOutputHeight=0;
    }
    if(scalingFilter!=VIMMetalScalingFilterFSR1) {
        self.fsrEasuTexture=nil;
    }
    if(scalingFilter!=VIMMetalScalingFilterMetalFX && scalingFilter!=VIMMetalScalingFilterFSR1) {
        self.spatialInputTexture=nil;
    }
    if(changed&&![self usesNativeLinearCustomPresentation])[self reapplyScalingFilterIfIdle];
}
- (void)setMetalFXSharpness:(float)metalFXSharpness {
    float clamped=MAX(0.0f,MIN(1.0f,isfinite(metalFXSharpness)?metalFXSharpness:0.40f));
    if(fabsf(_metalFXSharpness-clamped)<0.0005f)return;
    _metalFXSharpness=clamped;
    if(self.scalingFilter==VIMMetalScalingFilterMetalFX)[self reapplyScalingFilterIfIdle];
}
- (BOOL)nearestNeighborScaling {
    return self.scalingFilter==VIMMetalScalingFilterNearest;
}
- (void)setNearestNeighborScaling:(BOOL)nearestNeighborScaling {
    self.scalingFilter=nearestNeighborScaling?VIMMetalScalingFilterNearest:VIMMetalScalingFilterLinear;
}
- (void)reapplyScalingFilterIfIdle {
    if(!NSThread.isMainThread||self.frameInFlight||self.pendingSurfaceCompletion||self.displaySleeping||![self isWindowVisiblyPresented]||[self usesNativeLinearCustomPresentation])return;
    if(self.guestPixelSize.width<320||self.guestPixelSize.height<200||self.guestPixelSize.width>8192||self.guestPixelSize.height>8192)return;
    // Only redraw from our own immutable private texture snapshot, never a producer-owned buffer after ACK.
    // When spatialInputTexture is nil (e.g. switching to FSR while idle after linear/nearest), wait for the next frame.
    id<MTLTexture> tex=self.lastGuestTexture;
    if(tex && tex==self.spatialInputTexture &&
       tex.width>=(NSUInteger)self.guestPixelSize.width && tex.height>=(NSUInteger)self.guestPixelSize.height) {
        self.syntheticRedrawInFlight=YES;
        __weak typeof(self) weakSelf=self;
        [self presentWidth:(NSUInteger)self.guestPixelSize.width height:(NSUInteger)self.guestPixelSize.height
                    stride:0 sourceTexture:tex offered:0 completion:^(BOOL presented){
            (void)presented;
            typeof(self) s=weakSelf;
            if(s&&!s.frameInFlight)s.syntheticRedrawInFlight=NO;
        }];
    }
}
- (void)presentWidth:(NSUInteger)width height:(NSUInteger)height stride:(NSUInteger)stride
    completion:(void (^)(BOOL))completion {
    CFTimeInterval offered=self.fingerprintTrace?CACurrentMediaTime():0;
    [self presentWidth:width height:height stride:stride sourceTexture:nil offered:offered completion:completion];
}
- (void)presentSurface:(IOSurfaceRef)surface width:(NSUInteger)width height:(NSUInteger)height
    completion:(void (^)(BOOL))completion {
    NSAssert(NSThread.isMainThread, @"Presentation is main-thread owned");
    CFTimeInterval offered=self.fingerprintTrace?CACurrentMediaTime():0;
    if(!surface || width<320 || height<200 || width>8192 || height>8192 ||
       IOSurfaceGetPixelFormat(surface)!=0x42475241 || IOSurfaceGetPlaneCount(surface)!=0 ||
       IOSurfaceGetBytesPerElement(surface)!=4 || IOSurfaceGetWidth(surface)<width ||
       IOSurfaceGetHeight(surface)<height || IOSurfaceGetBytesPerRow(surface)<width*4) {
        completion(NO);return;
    }
    MTLTextureDescriptor *descriptor=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
        width:IOSurfaceGetWidth(surface) height:IOSurfaceGetHeight(surface) mipmapped:NO];
    descriptor.usage=MTLTextureUsageShaderRead;
    id<MTLTexture> texture=[self.device newTextureWithDescriptor:descriptor iosurface:surface plane:0];
    if(!texture){completion(NO);return;}
    [self presentWidth:width height:height stride:0 sourceTexture:texture offered:offered completion:completion];
}
- (void)presentTexture:(id<MTLTexture>)texture width:(NSUInteger)width height:(NSUInteger)height
    completion:(void (^)(BOOL))completion {
    NSAssert(NSThread.isMainThread, @"Presentation is main-thread owned");
    CFTimeInterval offered=self.fingerprintTrace?CACurrentMediaTime():0;
    if(!texture || width<320 || height<200 || width>8192 || height>8192 ||
       texture.width<width || texture.height<height) {
        completion(NO);return;
    }
    [self presentWidth:width height:height stride:0 sourceTexture:texture offered:offered completion:completion];
}
- (void)cancelPendingCPUFrame {
    void (^completion)(BOOL)=self.pendingCPUCompletion;
    self.pendingCPUCompletion=nil;self.pendingCPUFrameValid=NO;
    self.pendingCPUWidth=self.pendingCPUHeight=self.pendingCPUStride=self.pendingCPUEpoch=0;
    self.pendingCPUOfferedAt=0;
    if(completion)completion(NO);
}
- (void)drainPendingCPUFrame {
    NSAssert(NSThread.isMainThread,@"Presentation queue is main-thread owned");
    if(self.frameInFlight||!self.pendingCPUFrameValid)return;
    NSUInteger width=self.pendingCPUWidth,height=self.pendingCPUHeight,stride=self.pendingCPUStride,epoch=self.pendingCPUEpoch;
    CFTimeInterval offered=self.pendingCPUOfferedAt;
    void (^completion)(BOOL)=self.pendingCPUCompletion;
    self.pendingCPUCompletion=nil;self.pendingCPUFrameValid=NO;
    self.pendingCPUWidth=self.pendingCPUHeight=self.pendingCPUStride=self.pendingCPUEpoch=0;
    self.pendingCPUOfferedAt=0;
    if(epoch!=self.displayEpoch||!completion){if(completion)completion(NO);return;}
    [self presentWidth:width height:height stride:stride sourceTexture:nil offered:offered completion:completion];
}
- (void)finishFailedFrameAndDrain:(void (^)(BOOL))completion {
    self.frameInFlight=NO;
    self.syntheticRedrawInFlight=NO;
    [self drainPendingCPUFrame];
    if(!self.frameInFlight)[self drainPendingSurface];
    completion(NO);
}
- (void)cancelPendingSurface {
    void (^completion)(BOOL)=self.pendingSurfaceCompletion;
    self.pendingSurfaceCompletion=nil;self.pendingSurfaceTexture=nil;
    self.pendingSurfaceWidth=self.pendingSurfaceHeight=self.pendingSurfaceEpoch=0;
    self.pendingSurfaceOfferedAt=0;
    if(completion)completion(NO);
}
- (void)drainPendingSurface {
    NSAssert(NSThread.isMainThread,@"Presentation queue is main-thread owned");
    if(self.frameInFlight || !self.pendingSurfaceCompletion)return;
    id<MTLTexture> texture=self.pendingSurfaceTexture;
    NSUInteger width=self.pendingSurfaceWidth,height=self.pendingSurfaceHeight,epoch=self.pendingSurfaceEpoch;
    CFTimeInterval offered=self.pendingSurfaceOfferedAt;
    void (^completion)(BOOL)=self.pendingSurfaceCompletion;
    self.pendingSurfaceCompletion=nil;self.pendingSurfaceTexture=nil;
    self.pendingSurfaceWidth=self.pendingSurfaceHeight=self.pendingSurfaceEpoch=0;
    self.pendingSurfaceOfferedAt=0;
    if(epoch!=self.displayEpoch){completion(NO);return;}
    [self presentWidth:width height:height stride:0 sourceTexture:texture offered:offered completion:completion];
}
- (void)presentWidth:(NSUInteger)width height:(NSUInteger)height stride:(NSUInteger)stride
    sourceTexture:(id<MTLTexture>)sourceTexture offered:(CFTimeInterval)offered completion:(void (^)(BOOL))completion {
    NSAssert(NSThread.isMainThread, @"Presentation is main-thread owned");
    if (self.displaySleeping || width < 320 || height < 200 ||
        width > 8192 || height > 8192 || (!sourceTexture && (!self.frameBuffer || stride < width * 4 || stride % 256 ||
        stride > self.frameBuffer.length / height))) { completion(NO); return; }
    if (![self shouldPresentFrame]) {
        void (^occludedCapture)(NSData *) = self.pendingOccludedCapture;
        if (!occludedCapture) { completion(NO); return; }
        self.pendingOccludedCapture = nil;
        MTLPixelFormat fmt = sourceTexture ? sourceTexture.pixelFormat : MTLPixelFormatBGRA8Unorm;
        id<MTLTexture> offscreen = self.offscreenCaptureTexture;
        if (!offscreen || offscreen.width != width || offscreen.height != height || offscreen.pixelFormat != fmt) {
            MTLTextureDescriptor *desc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:fmt width:width height:height mipmapped:NO];
            desc.storageMode = MTLStorageModePrivate;
            desc.usage = MTLTextureUsageShaderRead;
            offscreen = [self.device newTextureWithDescriptor:desc];
            self.offscreenCaptureTexture = offscreen;
        }
        id<MTLCommandBuffer> command = offscreen ? [self.queue commandBuffer] : nil;
        id<MTLBlitCommandEncoder> blit = [command blitCommandEncoder];
        if (!command || !blit) {
            completion(NO);
            occludedCapture(nil);
            return;
        }
        if (sourceTexture) {
            [blit copyFromTexture:sourceTexture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
                sourceSize:MTLSizeMake(width, height, 1) toTexture:offscreen destinationSlice:0
                destinationLevel:0 destinationOrigin:MTLOriginMake(0, 0, 0)];
        } else {
            [blit copyFromBuffer:self.frameBuffer sourceOffset:0 sourceBytesPerRow:stride
                sourceBytesPerImage:stride * height sourceSize:MTLSizeMake(width, height, 1)
                toTexture:offscreen destinationSlice:0 destinationLevel:0 destinationOrigin:MTLOriginMake(0, 0, 0)];
        }
        [blit endEncoding];
        NSUInteger epoch = self.displayEpoch;
        __weak VIMMetalView *weakSelf = self;
        [command addCompletedHandler:^(id<MTLCommandBuffer> finished) {
            dispatch_async(dispatch_get_main_queue(), ^{
                VIMMetalView *strongSelf = weakSelf;
                if (!strongSelf) { completion(NO); occludedCapture(nil); return; }
                BOOL ok = (finished.status == MTLCommandBufferStatusCompleted && epoch == strongSelf.displayEpoch && !strongSelf.displaySleeping);
                if (ok) {
                    strongSelf.lastGuestTexture = offscreen;
                    CGSize size=CGSizeMake(width,height);
                    if(!CGSizeEqualToSize(strongSelf.guestPixelSize,size)) {
                        strongSelf.guestPixelSize=size;
                        if(strongSelf.guestPixelSizeChanged)strongSelf.guestPixelSizeChanged((uint32_t)width,(uint32_t)height);
                    }
                }
                completion(ok);
                if (ok) [strongSelf captureTexture:offscreen completion:occludedCapture];
                else occludedCapture(nil);
            });
        }];
        [command commit];
        return;
    }
    if(self.frameInFlight) {
        if(!sourceTexture){
            // If an internal filter redraw (reading only private spatialInputTexture)
            // is in flight, hold the CPU frame without ACKing so the writer keeps
            // frameBuffer untouched until we present it immediately afterward.
            if(self.syntheticRedrawInFlight) {
                void (^superseded)(BOOL)=self.pendingCPUCompletion;
                self.pendingCPUFrameValid=YES;
                self.pendingCPUWidth=width;self.pendingCPUHeight=height;self.pendingCPUStride=stride;
                self.pendingCPUEpoch=self.displayEpoch;self.pendingCPUOfferedAt=offered;
                self.pendingCPUCompletion=completion;
                if(superseded)superseded(NO);
                return;
            }
            completion(NO);return;
        }
        void (^superseded)(BOOL)=self.pendingSurfaceCompletion;
        self.pendingSurfaceTexture=sourceTexture;self.pendingSurfaceWidth=width;self.pendingSurfaceHeight=height;
        self.pendingSurfaceEpoch=self.displayEpoch;self.pendingSurfaceCompletion=completion;
        self.pendingSurfaceOfferedAt=offered;
        if(superseded)superseded(NO);
        return;
    }
    CGSize sourceSize=CGSizeMake(width,height);
    if(!CGSizeEqualToSize(self.guestPixelSize,sourceSize)) {
        self.guestPixelSize=sourceSize;
        if(self.guestPixelSizeChanged)self.guestPixelSizeChanged((uint32_t)width,(uint32_t)height);
    }
    [self layout];
    NSUInteger drawableW=width,drawableH=height;
    BOOL liveResizing=self.inLiveResize||self.window.inLiveResize;
    BOOL forceLinearNative=[self usesNativeLinearCustomPresentation];
    // Never churn CAMetalLayer.drawableSize during live border dragging or
    // Express Install preview/expand animation: reallocating the 3-buffer
    // IOSurface swapchain stalls AppKit and WindowServer. CoreAnimation scales
    // the fixed native swapchain smoothly in hardware.
    if(!liveResizing && !forceLinearNative) {
        CGFloat backingScale=self.window.backingScaleFactor>0?self.window.backingScaleFactor:1.0;
        NSUInteger backingW=(NSUInteger)llround(self.presentationLayer.frame.size.width*backingScale);
        NSUInteger backingH=(NSUInteger)llround(self.presentationLayer.frame.size.height*backingScale);
        if(self.scalingFilter==VIMMetalScalingFilterNearest && self.nearestPipeline) {
            // In fullscreen Direct-to-Display scanout, Apple Silicon's DCP
            // hardware scaler ignores CALayer.magnificationFilter=kCAFilterNearest
            // while frames arrive. Render nearest-neighbor at native backing
            // pixels when stationary so pixels stay 1:1 with the panel.
            if(backingW>=320&&backingH>=200&&backingW<=8192&&backingH<=8192&&(backingW>width||backingH>height)) {
                drawableW=backingW;drawableH=backingH;
            }
        } else if(self.scalingFilter==VIMMetalScalingFilterMetalFX) {
            if(backingW>=width&&backingH>=height&&(backingW>width||backingH>height)&&
               [self spatialScalerForInputWidth:width height:height outputWidth:backingW height:backingH]!=nil) {
                drawableW=backingW;drawableH=backingH;
            }
        } else if(self.scalingFilter==VIMMetalScalingFilterFSR1 && self.fsrEasuPipeline) {
            if(backingW>=320&&backingH>=200&&backingW<=8192&&backingH<=8192&&(backingW>width||backingH>height)) {
                drawableW=backingW;drawableH=backingH;
            }
        }
    }
    CGSize drawableSize=CGSizeMake(drawableW,drawableH);
    if(!CGSizeEqualToSize(self.presentationLayer.drawableSize,drawableSize))self.presentationLayer.drawableSize=drawableSize;
    CFTimeInterval now=CACurrentMediaTime();
    self.lastFrameSubmittedAt=now;
    atomic_store_explicit(&_lastFrameSubmittedAtAtomic, now, memory_order_relaxed);
    if(!self.vsyncArmed && [self currentHostRefreshHz]>60 && (self.targetRefreshRateHz==0 || self.targetRefreshRateHz>60)) {
        [self updateDisplayLinkPauseState];
    }
    CFTimeInterval submitted=self.measurePresentation?now:0;
    NSUInteger epoch=self.displayEpoch;
    self.frameInFlight=YES; // Includes drawable acquisition; one job per view.
    if(self.asynchronousDrawableAcquisition){
        CAMetalLayer *layer=self.presentationLayer;
        BOOL measure=self.measurePresentation;
        dispatch_async(self.drawableAcquisitionQueue,^{
            @autoreleasepool {
            CFTimeInterval began=measure?CACurrentMediaTime():0;
            id<CAMetalDrawable> drawable=[layer nextDrawable];
            CFTimeInterval elapsed=measure?CACurrentMediaTime()-began:0;
            dispatch_async(dispatch_get_main_queue(),^{
                if(measure){self.nextDrawableSeconds+=elapsed;self.nextDrawableMaxSeconds=MAX(self.nextDrawableMaxSeconds,elapsed);}
                [self encodeWidth:width height:height drawableWidth:drawableW drawableHeight:drawableH stride:stride sourceTexture:sourceTexture drawable:drawable
                    acquisitionEpoch:epoch submitted:submitted offered:offered completion:completion];
            });
            }
        });
    }else{
        id<CAMetalDrawable> drawable=[self.presentationLayer nextDrawable];
        if(self.measurePresentation){
            double elapsed=CACurrentMediaTime()-submitted;self.nextDrawableSeconds+=elapsed;
            self.nextDrawableMaxSeconds=MAX(self.nextDrawableMaxSeconds,elapsed);
        }
        [self encodeWidth:width height:height drawableWidth:drawableW drawableHeight:drawableH stride:stride sourceTexture:sourceTexture drawable:drawable
            acquisitionEpoch:epoch submitted:submitted offered:offered completion:completion];
    }
}
- (void)encodeWidth:(NSUInteger)width height:(NSUInteger)height
    drawableWidth:(NSUInteger)drawableW drawableHeight:(NSUInteger)drawableH stride:(NSUInteger)stride
    sourceTexture:(id<MTLTexture>)sourceTexture drawable:(id<CAMetalDrawable>)drawable
    acquisitionEpoch:(NSUInteger)acquisitionEpoch submitted:(CFTimeInterval)submitted offered:(CFTimeInterval)offered
    completion:(void (^)(BOOL))completion {
    NSAssert(NSThread.isMainThread,@"Frame selection and encoding are main-thread owned");
    if(!drawable || acquisitionEpoch!=self.displayEpoch || self.displaySleeping ||
       ![self shouldPresentFrame] ||
       drawable.texture.width!=drawableW || drawable.texture.height!=drawableH ||
       (self.pendingSurfaceCompletion && (self.pendingSurfaceWidth!=width || self.pendingSurfaceHeight!=height ||
                                         self.pendingSurfaceEpoch!=acquisitionEpoch))){
        [self finishFailedFrameAndDrain:completion];return;
    }
    if(self.pendingSurfaceCompletion){
        // Acquisition may wait for scanout. No pixel source was consumed on
        // that worker: choose the held NEWEST version now, never upload an
        // obsolete image simply because it asked for a drawable first.
        void (^superseded)(BOOL)=completion;
        sourceTexture=self.pendingSurfaceTexture;completion=self.pendingSurfaceCompletion;
        self.pendingSurfaceTexture=nil;self.pendingSurfaceCompletion=nil;
        self.pendingSurfaceWidth=self.pendingSurfaceHeight=self.pendingSurfaceEpoch=0;
        offered=self.pendingSurfaceOfferedAt;self.pendingSurfaceOfferedAt=0;
        self.syntheticRedrawInFlight=NO;
        self.coalescedBeforeEncoding++;
        if(self.measurePresentation)submitted=CACurrentMediaTime();
        superseded(NO);
    }
    id<MTLCommandBuffer> command = [self.queue commandBuffer];
    if (!command) { [self finishFailedFrameAndDrain:completion];return; }
    // Obtain/retain the texture before presentation. CAMetalDrawable forbids
    // querying texture after present; the completion handler needs this same
    // resource, not a new drawable or an additional copy.
    id<MTLTexture> presentedTexture=drawable.texture;
    id<MTLTexture> guestTexture=nil;
    BOOL usedMetalFX=NO;
    BOOL usedFSR1=NO;
    VIMMetalScalingFilter effectiveFilter=[self usesNativeLinearCustomPresentation]?VIMMetalScalingFilterLinear:self.scalingFilter;
#if VIM_HAS_METALFX
    if(effectiveFilter==VIMMetalScalingFilterMetalFX && (drawableW!=width || drawableH!=height)) {
        if(@available(macOS 13.0,*)) {
            id<MTLFXSpatialScaler> scaler=[self spatialScalerForInputWidth:width height:height outputWidth:drawableW height:drawableH];
            if(scaler) {
                id<MTLTexture> fxInput=nil;
                MTLTextureUsage requiredInputUsage=scaler.colorTextureUsage|(self.metalFXBlendPipeline?MTLTextureUsageShaderRead:0);
                if(sourceTexture && sourceTexture.width==width && sourceTexture.height==height &&
                   (sourceTexture.usage & requiredInputUsage)==requiredInputUsage) {
                    fxInput=sourceTexture;
                    guestTexture=sourceTexture;
                } else {
                    MTLTextureUsage inputUsage=requiredInputUsage|MTLTextureUsageShaderRead;
                    if(!self.spatialInputTexture || self.spatialInputTexture.width!=width || self.spatialInputTexture.height!=height ||
                       (self.spatialInputTexture.usage & inputUsage)!=inputUsage) {
                        MTLTextureDescriptor *inDesc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:width height:height mipmapped:NO];
                        inDesc.storageMode=MTLStorageModePrivate;
                        inDesc.usage=inputUsage;
                        self.spatialInputTexture=[self.device newTextureWithDescriptor:inDesc];
                    }
                    fxInput=self.spatialInputTexture;
                    guestTexture=fxInput;
                    if(fxInput) {
                        id<MTLBlitCommandEncoder> upload=[command blitCommandEncoder];
                        if(!upload) { [self finishFailedFrameAndDrain:completion];return; }
                        if(sourceTexture) {
                            [upload copyFromTexture:sourceTexture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0)
                                sourceSize:MTLSizeMake(width,height,1) toTexture:fxInput destinationSlice:0
                                destinationLevel:0 destinationOrigin:MTLOriginMake(0,0,0)];
                        } else {
                            [upload copyFromBuffer:self.frameBuffer sourceOffset:0 sourceBytesPerRow:stride
                                sourceBytesPerImage:stride*height sourceSize:MTLSizeMake(width,height,1)
                                toTexture:fxInput destinationSlice:0 destinationLevel:0 destinationOrigin:MTLOriginMake(0,0,0)];
                        }
                        [upload endEncoding];
                    }
                }
                if(!fxInput) { [self finishFailedFrameAndDrain:completion];return; }
                BOOL useBlendPass=(self.metalFXBlendPipeline!=nil && self.metalFXSharpness<0.999f);
                BOOL directOutput=(!useBlendPass && presentedTexture.storageMode==MTLStorageModePrivate &&
                                   (presentedTexture.usage & scaler.outputTextureUsage)==scaler.outputTextureUsage);
                id<MTLTexture> fxOutput=presentedTexture;
                if(!directOutput) {
                    MTLTextureUsage outputUsage=scaler.outputTextureUsage|MTLTextureUsageShaderRead;
                    if(!self.spatialOutputTexture || self.spatialOutputTexture.width!=drawableW || self.spatialOutputTexture.height!=drawableH ||
                       (self.spatialOutputTexture.usage & outputUsage)!=outputUsage) {
                        MTLTextureDescriptor *outDesc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:drawableW height:drawableH mipmapped:NO];
                        outDesc.storageMode=MTLStorageModePrivate;
                        outDesc.usage=outputUsage;
                        self.spatialOutputTexture=[self.device newTextureWithDescriptor:outDesc];
                    }
                    fxOutput=self.spatialOutputTexture;
                    if(!fxOutput) { [self finishFailedFrameAndDrain:completion];return; }
                }
                scaler.colorTexture=fxInput;
                scaler.inputContentWidth=width;
                scaler.inputContentHeight=height;
                scaler.outputTexture=fxOutput;
                [scaler encodeToCommandBuffer:command];
                if(useBlendPass) {
                    MTLRenderPassDescriptor *rpd=[MTLRenderPassDescriptor renderPassDescriptor];
                    rpd.colorAttachments[0].texture=presentedTexture;
                    rpd.colorAttachments[0].loadAction=MTLLoadActionDontCare;
                    rpd.colorAttachments[0].storeAction=MTLStoreActionStore;
                    id<MTLRenderCommandEncoder> enc=[command renderCommandEncoderWithDescriptor:rpd];
                    if(!enc) { [self finishFailedFrameAndDrain:completion];return; }
                    float sharpness=MAX(0.0f,MIN(1.0f,self.metalFXSharpness));
                    [enc setRenderPipelineState:self.metalFXBlendPipeline];
                    [enc setFragmentTexture:fxInput atIndex:0];
                    [enc setFragmentTexture:fxOutput atIndex:1];
                    [enc setFragmentBytes:&sharpness length:sizeof(sharpness) atIndex:0];
                    [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
                    [enc endEncoding];
                } else if(!directOutput) {
                    id<MTLBlitCommandEncoder> copyOut=[command blitCommandEncoder];
                    if(!copyOut) { [self finishFailedFrameAndDrain:completion];return; }
                    [copyOut copyFromTexture:fxOutput sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0)
                        sourceSize:MTLSizeMake(drawableW,drawableH,1) toTexture:presentedTexture destinationSlice:0
                        destinationLevel:0 destinationOrigin:MTLOriginMake(0,0,0)];
                    [copyOut endEncoding];
                }
                usedMetalFX=YES;
            }
        }
    }
#endif
    if(usedMetalFX) {
        // Encoded above via MetalFX Spatial Scaler.
    } else if(effectiveFilter==VIMMetalScalingFilterFSR1 && self.fsrEasuPipeline &&
              ((drawableW!=width || drawableH!=height) || (self.fsrRcasPipeline && self.fsrSharpness>0.001f))) {
        id<MTLTexture> fsrInput=nil;
        if(sourceTexture && (sourceTexture.usage & MTLTextureUsageShaderRead)) {
            fsrInput=sourceTexture;
            guestTexture=sourceTexture;
        } else {
            MTLTextureUsage inputUsage=MTLTextureUsageShaderRead;
            if(!self.spatialInputTexture || self.spatialInputTexture.width!=width || self.spatialInputTexture.height!=height ||
               (self.spatialInputTexture.usage & inputUsage)!=inputUsage) {
                MTLTextureDescriptor *inDesc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:width height:height mipmapped:NO];
                inDesc.storageMode=MTLStorageModePrivate;
                inDesc.usage=inputUsage;
                self.spatialInputTexture=[self.device newTextureWithDescriptor:inDesc];
            }
            fsrInput=self.spatialInputTexture;
            guestTexture=fsrInput;
            if(fsrInput) {
                id<MTLBlitCommandEncoder> upload=[command blitCommandEncoder];
                if(!upload) { [self finishFailedFrameAndDrain:completion];return; }
                if(sourceTexture) {
                    [upload copyFromTexture:sourceTexture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0)
                        sourceSize:MTLSizeMake(width,height,1) toTexture:fsrInput destinationSlice:0
                        destinationLevel:0 destinationOrigin:MTLOriginMake(0,0,0)];
                } else {
                    [upload copyFromBuffer:self.frameBuffer sourceOffset:0 sourceBytesPerRow:stride
                        sourceBytesPerImage:stride*height sourceSize:MTLSizeMake(width,height,1)
                        toTexture:fsrInput destinationSlice:0 destinationLevel:0 destinationOrigin:MTLOriginMake(0,0,0)];
                }
                [upload endEncoding];
            }
        }
        if(!fsrInput) { [self finishFailedFrameAndDrain:completion];return; }
        BOOL upscaling=(drawableW!=width || drawableH!=height);
        float sharpness=MAX(0.0f,MIN(1.0f,self.fsrSharpness));
        BOOL runRcas=(self.fsrRcasPipeline!=nil && sharpness>0.001f);
        id<MTLTexture> rcasSource=fsrInput;
        if(upscaling) {
            id<MTLTexture> easuTarget=presentedTexture;
            if(runRcas) {
                if(!self.fsrEasuTexture || self.fsrEasuTexture.width!=drawableW || self.fsrEasuTexture.height!=drawableH) {
                    MTLTextureDescriptor *easuDesc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:drawableW height:drawableH mipmapped:NO];
                    easuDesc.storageMode=MTLStorageModePrivate;
                    easuDesc.usage=MTLTextureUsageRenderTarget|MTLTextureUsageShaderRead;
                    self.fsrEasuTexture=[self.device newTextureWithDescriptor:easuDesc];
                }
                easuTarget=self.fsrEasuTexture;
                if(!easuTarget) { [self finishFailedFrameAndDrain:completion];return; }
            }
            MTLRenderPassDescriptor *easuRpd=[MTLRenderPassDescriptor renderPassDescriptor];
            easuRpd.colorAttachments[0].texture=easuTarget;
            easuRpd.colorAttachments[0].loadAction=MTLLoadActionDontCare;
            easuRpd.colorAttachments[0].storeAction=MTLStoreActionStore;
            id<MTLRenderCommandEncoder> easuEnc=[command renderCommandEncoderWithDescriptor:easuRpd];
            if(!easuEnc) { [self finishFailedFrameAndDrain:completion];return; }
            float sizes[4]={(float)width,(float)height,(float)drawableW,(float)drawableH};
            [easuEnc setRenderPipelineState:self.fsrEasuPipeline];
            [easuEnc setFragmentTexture:fsrInput atIndex:0];
            [easuEnc setFragmentBytes:sizes length:sizeof(sizes) atIndex:0];
            [easuEnc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
            [easuEnc endEncoding];
            rcasSource=easuTarget;
        }
        if(runRcas) {
            MTLRenderPassDescriptor *rcasRpd=[MTLRenderPassDescriptor renderPassDescriptor];
            rcasRpd.colorAttachments[0].texture=presentedTexture;
            rcasRpd.colorAttachments[0].loadAction=MTLLoadActionDontCare;
            rcasRpd.colorAttachments[0].storeAction=MTLStoreActionStore;
            id<MTLRenderCommandEncoder> rcasEnc=[command renderCommandEncoderWithDescriptor:rcasRpd];
            if(!rcasEnc) { [self finishFailedFrameAndDrain:completion];return; }
            [rcasEnc setRenderPipelineState:self.fsrRcasPipeline];
            [rcasEnc setFragmentTexture:rcasSource atIndex:0];
            [rcasEnc setFragmentBytes:&sharpness length:sizeof(sharpness) atIndex:0];
            [rcasEnc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
            [rcasEnc endEncoding];
        }
        usedFSR1=YES;
    } else if(effectiveFilter==VIMMetalScalingFilterNearest && self.nearestPipeline && (drawableW!=width || drawableH!=height)) {
        if(sourceTexture) {
            guestTexture=sourceTexture;
        } else {
            MTLTextureDescriptor *tdesc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:width height:height mipmapped:NO];
            tdesc.storageMode=MTLStorageModeShared;
            tdesc.usage=MTLTextureUsageShaderRead;
            guestTexture=[self.frameBuffer newTextureWithDescriptor:tdesc offset:0 bytesPerRow:stride];
        }
        if(!guestTexture) { [self finishFailedFrameAndDrain:completion];return; }
        MTLRenderPassDescriptor *rpd=[MTLRenderPassDescriptor renderPassDescriptor];
        rpd.colorAttachments[0].texture=presentedTexture;
        rpd.colorAttachments[0].loadAction=MTLLoadActionDontCare;
        rpd.colorAttachments[0].storeAction=MTLStoreActionStore;
        id<MTLRenderCommandEncoder> enc=[command renderCommandEncoderWithDescriptor:rpd];
        if(!enc) { [self finishFailedFrameAndDrain:completion];return; }
        [enc setRenderPipelineState:self.nearestPipeline];
        [enc setFragmentTexture:guestTexture atIndex:0];
        [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [enc endEncoding];
    } else if((drawableW!=width || drawableH!=height) && self.linearPipeline) {
        if(sourceTexture) {
            guestTexture=sourceTexture;
        } else {
            MTLTextureDescriptor *tdesc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:width height:height mipmapped:NO];
            tdesc.storageMode=MTLStorageModeShared;
            tdesc.usage=MTLTextureUsageShaderRead;
            guestTexture=[self.frameBuffer newTextureWithDescriptor:tdesc offset:0 bytesPerRow:stride];
        }
        if(!guestTexture) { [self finishFailedFrameAndDrain:completion];return; }
        MTLRenderPassDescriptor *rpd=[MTLRenderPassDescriptor renderPassDescriptor];
        rpd.colorAttachments[0].texture=presentedTexture;
        rpd.colorAttachments[0].loadAction=MTLLoadActionDontCare;
        rpd.colorAttachments[0].storeAction=MTLStoreActionStore;
        id<MTLRenderCommandEncoder> enc=[command renderCommandEncoderWithDescriptor:rpd];
        if(!enc) { [self finishFailedFrameAndDrain:completion];return; }
        float sizes[4]={(float)width,(float)height,(float)MAX(1UL,guestTexture.width),(float)MAX(1UL,guestTexture.height)};
        [enc setRenderPipelineState:self.linearPipeline];
        [enc setFragmentTexture:guestTexture atIndex:0];
        [enc setFragmentBytes:sizes length:sizeof(sizes) atIndex:0];
        [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [enc endEncoding];
    } else {
        id<MTLBlitCommandEncoder> blit = [command blitCommandEncoder];
        if (!blit) { [self finishFailedFrameAndDrain:completion];return; }
        // Same GPU copy required by the command-line renderer; no CPU readback,
        // new pixel allocation, network frame encoding or intermediate texture.
        NSUInteger copyW=MIN(width,presentedTexture.width),copyH=MIN(height,presentedTexture.height);
        if(sourceTexture) {
            guestTexture=sourceTexture;
            [blit copyFromTexture:sourceTexture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0)
                sourceSize:MTLSizeMake(copyW,copyH,1) toTexture:presentedTexture destinationSlice:0
                destinationLevel:0 destinationOrigin:MTLOriginMake(0,0,0)];
        } else [blit copyFromBuffer:self.frameBuffer sourceOffset:0 sourceBytesPerRow:stride
            sourceBytesPerImage:stride * height sourceSize:MTLSizeMake(copyW, copyH, 1)
            toTexture:presentedTexture destinationSlice:0 destinationLevel:0 destinationOrigin:MTLOriginMake(0, 0, 0)];
        [blit endEncoding];
    }
    NSUInteger epoch=self.displayEpoch;
    VIMPresentedFingerprint *fingerprint=nil;id<MTLBuffer> fingerprintOutput=nil;NSUInteger fingerprintWords=0;
    if(self.measureFingerprint) {
        NSUInteger gx=(width+15)/16,gy=(height+15)/16;fingerprintWords=gx*gy*4;
        if(self.fingerprintBuffer.length<fingerprintWords*sizeof(uint32_t))
            self.fingerprintBuffer=[self.device newBufferWithLength:fingerprintWords*sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLComputeCommandEncoder> compute=self.fingerprintBuffer?[command computeCommandEncoder]:nil;
        if(compute){
            fingerprint=[VIMPresentedFingerprint new];fingerprint.epoch=epoch;fingerprint.width=width;fingerprint.height=height;
            fingerprint.generation=self.fingerprintGeneration;
            fingerprint.offeredAt=offered;fingerprint.directSurface=sourceTexture!=nil;
            fingerprintOutput=self.fingerprintBuffer;
            [compute setComputePipelineState:self.fingerprintPipeline];[compute setTexture:presentedTexture atIndex:0];
            [compute setBuffer:fingerprintOutput offset:0 atIndex:0];
            NSRect roi=self.fingerprintMarkerRect;uint32_t marker[]={roi.origin.x,roi.origin.y,NSMaxX(roi),NSMaxY(roi)};
            [compute setBytes:marker length:sizeof(marker) atIndex:1];
            MTLSize threads=self.fingerprintSingleSIMD?MTLSizeMake(self.fingerprintPipeline.threadExecutionWidth,1,1):MTLSizeMake(16,16,1);
            [compute dispatchThreadgroups:MTLSizeMake(gx,gy,1) threadsPerThreadgroup:threads];
            [compute endEncoding];
        } else self.fingerprintFailures++;
    }
    if(fingerprint)[drawable addPresentedHandler:^(id<MTLDrawable> shown){
        CFTimeInterval timestamp=shown.presentedTime;
        dispatch_async(dispatch_get_main_queue(),^{fingerprint.presentedAt=timestamp;fingerprint.presentationReady=YES;[self resolveFingerprint:fingerprint];});
    }];
    if(self.measurePresentation) {
        // The SDK explicitly defines 0 as not presented/skipped. Completion of
        // the blit is not evidence that this drawable appeared on the display.
        [drawable addPresentedHandler:^(id<MTLDrawable> shown) {
            CFTimeInterval timestamp=shown.presentedTime;
            dispatch_async(dispatch_get_main_queue(), ^{
                if(epoch!=self.displayEpoch)return;
                if(timestamp<=0) {self.skippedPresentations++;return;}
                self.presentedFrames++;
                if(!self.firstPresentedAt)self.firstPresentedAt=timestamp;
                if(self.lastPresentedAt>0) {
                    if(timestamp<self.lastPresentedAt)self.reorderedPresentations++;
                    else {
                        NSUInteger bucket=(NSUInteger)MIN(255.,(timestamp-self.lastPresentedAt)*1000.);
                        self->_presentationTiming.gaps[bucket]++;
                    }
                }
                self.lastPresentedAt=MAX(self.lastPresentedAt,timestamp);
                if(timestamp>=submitted) {
                    NSUInteger bucket=(NSUInteger)MIN(255.,(timestamp-submitted)*1000.);
                    self->_presentationTiming.submissionDelays[bucket]++;
                }
            });
        }];
    }
    [command presentDrawable:drawable]; self.frameInFlight = YES;
    [command addCompletedHandler:^(id<MTLCommandBuffer> finished) {
        // SDK GPUStartTime/GPUEndTime are host seconds and valid only after
        // real execution completes. Separate queueing from GPU work rather
        // than calling the whole submission-to-present interval "blit time".
        // Diagnostic only: no GPU query/readback, timer, log or ownership change.
        CFTimeInterval gpuStart=self.measurePresentation?finished.GPUStartTime:0;
        CFTimeInterval gpuEnd=self.measurePresentation?finished.GPUEndTime:0;
        CFTimeInterval cpuCompleted=(self.measurePresentation||fingerprint)?CACurrentMediaTime():0;
        uint64_t hash=UINT64_C(1469598103934665603)^width^((uint64_t)height<<32);
        uint64_t regionHash=hash;
        uint32_t marker=UINT32_MAX;
        if(fingerprint && finished.status==MTLCommandBufferStatusCompleted){
            const uint32_t *words=fingerprintOutput.contents;
            for(NSUInteger i=0;i<fingerprintWords;i+=4){
                hash=(hash^words[i])*UINT64_C(1099511628211);hash=(hash^words[i+1])*UINT64_C(1099511628211);
                regionHash=(regionHash^words[i+3])*UINT64_C(1099511628211);
                marker=MIN(marker,words[i+2]);
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if(self.measurePresentation && epoch==self.displayEpoch){
                if(finished.status==MTLCommandBufferStatusCompleted && submitted>0 && cpuCompleted>=submitted){
                    self->_presentationTiming.cpuCompleted++;
                    self->_presentationTiming.cpuCompletionSeconds+=cpuCompleted-submitted;
                    self->_presentationTiming.cpuCompletionDelays[(NSUInteger)MIN(255.,(cpuCompleted-submitted)*1000.)]++;
                }
                // Real Intel control on macOS26 reports end timestamps ~27ms
                // AFTER the CPU has already observed completion. Do not turn
                // that cross-clock failure into a fictitious queue bottleneck.
                if(finished.status==MTLCommandBufferStatusCompleted && submitted>0 &&
                   isfinite(gpuStart) && isfinite(gpuEnd) && gpuStart>=submitted && gpuEnd>=gpuStart && gpuEnd<=cpuCompleted){
                    self->_presentationTiming.gpuTimed++;
                    self->_presentationTiming.gpuQueueSeconds+=gpuStart-submitted;
                    self->_presentationTiming.gpuWorkSeconds+=gpuEnd-gpuStart;
                    self->_presentationTiming.gpuQueueDelays[(NSUInteger)MIN(255.,(gpuStart-submitted)*1000.)]++;
                    self->_presentationTiming.gpuDurations[(NSUInteger)MIN(255.,(gpuEnd-gpuStart)*1000.)]++;
                    self->_presentationTiming.gpuCompletionDelays[(NSUInteger)MIN(255.,(gpuEnd-submitted)*1000.)]++;
                }else self->_presentationTiming.gpuUnavailable++;
            }
            if(fingerprint){fingerprint.fingerprint=hash;fingerprint.regionFingerprint=regionHash;fingerprint.marker=marker;fingerprint.valid=finished.status==MTLCommandBufferStatusCompleted;
                fingerprint.completionObservedAt=cpuCompleted;
                fingerprint.gpuReady=YES;[self resolveFingerprint:fingerprint];}
            self.frameInFlight = NO;
            self.syntheticRedrawInFlight = NO;
            BOOL current=finished.status==MTLCommandBufferStatusCompleted&&epoch==self.displayEpoch&&!self.displaySleeping;
            if(current){
                self.lastPresentedTexture=presentedTexture;
                self.lastGuestTexture=guestTexture==self.spatialInputTexture?guestTexture:nil;
                self.lastFrameUsedMetalFX=usedMetalFX;self.lastFrameUsedFSR1=usedFSR1;
                self.lastFrameWasDirectSurface=(sourceTexture!=nil);
                self.lastFrameStride=stride;
                self.presentationLayer.hidden=NO;
                void (^pendingCapture)(NSData *)=self.pendingOccludedCapture;
                if(pendingCapture){self.pendingOccludedCapture=nil;[self captureTexture:presentedTexture completion:pendingCapture];}
                [self recordCompletedFrameAt:CACurrentMediaTime()];
            }
            // Explicit developer diagnostic only. Snapshot our own shared frame
            // after successful GPU presentation, before returning its ownership.
            // No capture or filesystem work occurs in normal app launches.
            NSString *directory=self.diagnosticsDirectory;
            if(directory.length && current && !sourceTexture) {
                NSString *request=[directory stringByAppendingPathComponent:@"capture.request"];
                if([NSFileManager.defaultManager fileExistsAtPath:request]) {
                    CGColorSpaceRef color=CGColorSpaceCreateDeviceRGB();
                    CGContextRef context=CGBitmapContextCreate(self.frameBuffer.contents,width,height,8,stride,color,
                        kCGBitmapByteOrder32Little|(CGBitmapInfo)kCGImageAlphaPremultipliedFirst);
                    CGColorSpaceRelease(color);
                    if(context) {
                        CGImageRef image=CGBitmapContextCreateImage(context);
                        NSBitmapImageRep *rep=[[NSBitmapImageRep alloc] initWithCGImage:image];
                        NSData *png=[rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
                        NSError *captureError=nil;
                        if([png writeToFile:[directory stringByAppendingPathComponent:@"frame.png"] options:NSDataWritingAtomic error:&captureError]) {
                            [@{@"Width":@(width),@"Height":@(height),@"PresentedAt":NSDate.date,
                               @"MetalCompleted":@YES} writeToFile:[directory stringByAppendingPathComponent:@"frame.plist"] atomically:YES];
                            [NSFileManager.defaultManager removeItemAtPath:request error:NULL];
                        }
                        CGImageRelease(image);CGContextRelease(context);
                    }
                }
            }
            // Start the held newest version before invoking the old owner's
            // callback. Reentrant newer submissions then queue behind that
            // blit instead of allowing an older pending image to run last.
            [self drainPendingCPUFrame];
            if(!self.frameInFlight)[self drainPendingSurface];
            completion(current);
        });
    }];
    if(fingerprint)fingerprint.submittedAt=CACurrentMediaTime();
    [command commit];
}

#pragma mark - AppKit File Drag and Drop (NSDraggingDestination)

- (CGSize)currentGuestPixelSize {
    if (self.guestPixelSize.width > 0 && self.guestPixelSize.height > 0) {
        return self.guestPixelSize;
    }
    if (self.presentationLayer.drawableSize.width > 0 &&
        self.presentationLayer.drawableSize.height > 0) {
        return self.presentationLayer.drawableSize;
    }
    return self.presentationLayer.frame.size;
}

+ (BOOL)convertViewPoint:(NSPoint)viewPoint
            inViewBounds:(CGRect)viewBounds
            contentFrame:(CGRect)contentFrame
          guestPixelSize:(CGSize)guestSize
       toGuestPixelPoint:(CGPoint *)outGuestPoint {
    if (!outGuestPoint ||
        viewBounds.size.width <= 0 || viewBounds.size.height <= 0 ||
        contentFrame.size.width <= 0 || contentFrame.size.height <= 0 ||
        guestSize.width <= 0 || guestSize.height <= 0) {
        return NO;
    }
    if (viewPoint.x < CGRectGetMinX(viewBounds) || viewPoint.x > CGRectGetMaxX(viewBounds) ||
        viewPoint.y < CGRectGetMinY(viewBounds) || viewPoint.y > CGRectGetMaxY(viewBounds)) {
        return NO;
    }
    CGFloat normX = (viewPoint.x - contentFrame.origin.x) / contentFrame.size.width;
    CGFloat normY = 1.0 - ((viewPoint.y - contentFrame.origin.y) / contentFrame.size.height);
    normX = MAX(0.0, MIN(1.0, normX));
    normY = MAX(0.0, MIN(1.0, normY));
    CGFloat gx = MAX(0.0, MIN(guestSize.width - 1.0, floor(normX * guestSize.width)));
    CGFloat gy = MAX(0.0, MIN(guestSize.height - 1.0, floor(normY * guestSize.height)));
    *outGuestPoint = CGPointMake(gx, gy);
    return YES;
}

- (BOOL)convertViewPoint:(NSPoint)viewPoint toGuestPixelPoint:(CGPoint *)outGuestPoint {
    return [self.class convertViewPoint:viewPoint
                           inViewBounds:self.bounds
                           contentFrame:self.presentationLayer.frame
                         guestPixelSize:self.currentGuestPixelSize
                      toGuestPixelPoint:outGuestPoint];
}

- (NSArray<NSURL *> *)droppedLocalFileURLsFromDraggingInfo:(id<NSDraggingInfo>)sender {
    NSPasteboard *pb = sender.draggingPasteboard;
    if (!pb) {
        return @[];
    }
    NSArray<NSURL *> *urls =
        [pb readObjectsForClasses:@[NSURL.class]
                          options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    if (!urls.count) {
        return @[];
    }
    NSMutableArray<NSURL *> *local = [NSMutableArray arrayWithCapacity:urls.count];
    for (id item in urls) {
        if ([item isKindOfClass:NSURL.class] && ((NSURL *)item).isFileURL) {
            [local addObject:item];
        }
    }
    return local;
}

- (CGPoint)normalizedGuestPointForWindowPoint:(NSPoint)winPt {
    NSPoint p=[self convertPoint:winPt fromView:nil];
    CGRect frame=self.presentationLayer.frame;
    if(frame.size.width<=0||frame.size.height<=0)return CGPointMake(0.5,0.5);
    double u=MAX(0.0,MIN(1.0,(p.x-frame.origin.x)/frame.size.width));
    double v=MAX(0.0,MIN(1.0,1.0-(p.y-frame.origin.y)/frame.size.height));
    return CGPointMake(u,v);
}
- (void)emitPointerForNormalizedPoint:(CGPoint)pt {
    int x=(int)(MAX(0.0,MIN(1.0,pt.x))*32767.0);
    int y=(int)(MAX(0.0,MIN(1.0,pt.y))*32767.0);
    [self emit:@[@{@"type":@"abs",@"data":@{@"axis":@"x",@"value":@(x)}},
                 @{@"type":@"abs",@"data":@{@"axis":@"y",@"value":@(y)}}]];
}
- (void)clearFileDropHighlight {
    if(!self.droppingViaFileHandler)return;
    self.layer.borderWidth=0;
    self.layer.borderColor=NULL;
    self.droppingViaFileHandler=NO;
}

- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    self.dragDropPerformed = NO;
    [self clearFileDropHighlight];
    if (self.inputLocked || self.displaySleeping || (!self.dragEnteredHandler && !self.fileDropHandler)) {
        return NSDragOperationNone;
    }
    NSArray<NSURL *> *urls = [self droppedLocalFileURLsFromDraggingInfo:sender];
    if (!urls.count) {
        return NSDragOperationNone;
    }
    NSPoint local = [self convertPoint:sender.draggingLocation fromView:nil];
    CGPoint guestPoint = CGPointZero;
    if (![self convertViewPoint:local toGuestPixelPoint:&guestPoint]) {
        return NSDragOperationNone;
    }
    // Prefer VMware's negotiated drag session. If it declined the drag,
    // the resident agent can still handle a direct file drop.
    NSDragOperation operation=self.dragEnteredHandler?self.dragEnteredHandler(urls,guestPoint):NSDragOperationNone;
    if(operation!=NSDragOperationNone||!self.fileDropHandler)return operation;
    self.droppingViaFileHandler=YES;
    self.layer.borderWidth=3.0;
    self.layer.borderColor=NSColor.controlAccentColor.CGColor;
    [self emitPointerForNormalizedPoint:[self normalizedGuestPointForWindowPoint:sender.draggingLocation]];
    return NSDragOperationCopy;
}

- (NSDragOperation)draggingUpdated:(id<NSDraggingInfo>)sender {
    if (self.displaySleeping || self.inputLocked) {
        return NSDragOperationNone;
    }
    NSArray<NSURL *> *urls = [self droppedLocalFileURLsFromDraggingInfo:sender];
    if (!urls.count) {
        return NSDragOperationNone;
    }
    NSPoint local = [self convertPoint:sender.draggingLocation fromView:nil];
    CGPoint guestPoint = CGPointZero;
    if (![self convertViewPoint:local toGuestPixelPoint:&guestPoint]) {
        return NSDragOperationNone;
    }
    if(self.droppingViaFileHandler) {
        if(!self.fileDropHandler)return NSDragOperationNone;
        [self emitPointerForNormalizedPoint:[self normalizedGuestPointForWindowPoint:sender.draggingLocation]];
        return NSDragOperationCopy;
    }
    if (self.dragUpdatedHandler) {
        return self.dragUpdatedHandler(urls, guestPoint);
    }
    return self.dragEnteredHandler ? NSDragOperationCopy : NSDragOperationNone;
}

- (void)draggingExited:(nullable id<NSDraggingInfo>)sender {
    (void)sender;
    if(self.droppingViaFileHandler) {
        [self clearFileDropHighlight];
        return;
    }
    if (self.dragExitedHandler) {
        self.dragExitedHandler();
    }
}

- (BOOL)prepareForDragOperation:(id<NSDraggingInfo>)sender {
    if (self.displaySleeping || self.inputLocked || (self.droppingViaFileHandler ? !self.fileDropHandler : !self.dragDropHandler)) {
        return NO;
    }
    if (![self droppedLocalFileURLsFromDraggingInfo:sender].count) {
        return NO;
    }
    NSPoint local = [self convertPoint:sender.draggingLocation fromView:nil];
    CGPoint guestPoint = CGPointZero;
    return [self convertViewPoint:local toGuestPixelPoint:&guestPoint];
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    if (self.displaySleeping || self.inputLocked || (self.droppingViaFileHandler ? !self.fileDropHandler : !self.dragDropHandler)) {
        return NO;
    }
    NSArray<NSURL *> *urls = [self droppedLocalFileURLsFromDraggingInfo:sender];
    if (!urls.count) {
        return NO;
    }
    NSPoint local = [self convertPoint:sender.draggingLocation fromView:nil];
    CGPoint guestPoint = CGPointZero;
    if (![self convertViewPoint:local toGuestPixelPoint:&guestPoint]) {
        return NO;
    }
    if(self.droppingViaFileHandler) {
        [self clearFileDropHighlight];
        self.dragDropPerformed=YES;
        self.fileDropHandler(urls,[self normalizedGuestPointForWindowPoint:sender.draggingLocation]);
        return YES;
    }
    BOOL accepted = self.dragDropHandler(urls, guestPoint);
    if (accepted) {
        self.dragDropPerformed = YES;
    }
    return accepted;
}

- (void)draggingEnded:(id<NSDraggingInfo>)sender {
    (void)sender;
    BOOL dropped = self.dragDropPerformed;
    self.dragDropPerformed = NO;
    if(self.droppingViaFileHandler) {
        [self clearFileDropHighlight];
        return;
    }
    if (!dropped && self.dragExitedHandler) {
        self.dragExitedHandler();
    }
}
@end
