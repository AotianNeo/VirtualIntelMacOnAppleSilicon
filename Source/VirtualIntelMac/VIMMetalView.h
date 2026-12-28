#import <Cocoa/Cocoa.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
NS_ASSUME_NONNULL_BEGIN
typedef NS_ENUM(NSInteger, VIMMetalScalingFilter) {
    VIMMetalScalingFilterLinear = 0,
    VIMMetalScalingFilterNearest = 1,
    VIMMetalScalingFilterFSR1 = 2,
};
static inline VIMMetalScalingFilter VIMScalingFilterFromString(NSString * _Nullable name) {
    if ([name isEqual:@"nearest"]) return VIMMetalScalingFilterNearest;
    if ([name isEqual:@"fsr1"]) return VIMMetalScalingFilterFSR1;
    return VIMMetalScalingFilterLinear;
}
/// Shared PVG / IOSurface frame consumer. Caller retains frame ownership until completion.
@interface VIMMetalView : NSView <NSDraggingDestination>
@property(nonatomic, readonly, nullable) id<MTLDevice> device;
@property(nonatomic, copy, nullable) void (^inputHandler)(NSArray<NSDictionary *> *events);
@property(nonatomic, copy, nullable) void (^windowVisibilityChanged)(BOOL visible, BOOL focused, uint32_t hostHz, BOOL inputPulse);
@property(nonatomic, copy, nullable) void (^vsyncTickHandler)(uint64_t timestampNs, uint32_t hostHz);
@property(nonatomic, copy, nullable) void (^mouseFocusChanged)(BOOL entered);
@property(nonatomic, copy, nullable) void (^clipboardPasteRequested)(void);
/// Optional Windows Precision Touchpad hooks (wired by VIMSession for Win10/11).
@property(nonatomic, copy, nullable) BOOL (^precisionTouchpadScrollHandler)(NSEvent *event);
@property(nonatomic, copy, nullable) BOOL (^precisionTouchpadGestureHandler)(NSEvent *event);
@property(nonatomic, copy, nullable) BOOL (^precisionTouchpadSuppressRightClickHandler)(NSEvent *event);
@property(nonatomic, copy, nullable) void (^precisionTouchpadCancelHandler)(void);
@property(nonatomic, copy, nullable) NSDragOperation (^dragEnteredHandler)(NSArray<NSURL *> *fileURLs, CGPoint guestPoint);
@property(nonatomic, copy, nullable) NSDragOperation (^dragUpdatedHandler)(NSArray<NSURL *> *fileURLs, CGPoint guestPoint);
@property(nonatomic, copy, nullable) void (^dragExitedHandler)(void);
@property(nonatomic, copy, nullable) BOOL (^dragDropHandler)(NSArray<NSURL *> *fileURLs, CGPoint guestPoint);
/// Main-thread notification for a change in source dimensions, before host scaling.
@property(nonatomic, copy, nullable) void (^guestPixelSizeChanged)(uint32_t width, uint32_t height);
@property(nonatomic, readonly) CGSize currentGuestPixelSize;
+ (BOOL)convertViewPoint:(NSPoint)viewPoint
            inViewBounds:(CGRect)viewBounds
            contentFrame:(CGRect)contentFrame
          guestPixelSize:(CGSize)guestSize
       toGuestPixelPoint:(CGPoint *)outGuestPoint;
- (BOOL)convertViewPoint:(NSPoint)viewPoint toGuestPixelPoint:(CGPoint *)outGuestPoint;
- (void)updateWindowVisibility;
- (BOOL)isWindowVisiblyPresented;
@property(nonatomic, readonly) BOOL windowVisiblyPresented;
- (void)noteGuestInputPulse;
- (void)setVsyncArmed:(BOOL)armed targetHz:(uint32_t)targetHz;
- (uint32_t)currentHostRefreshHz;
/// Explicit diagnostic only; the session reports the normal QMP input reply.
@property(nonatomic, copy, nullable) void (^diagnosticInputObserver)(CFTimeInterval queued, NSError * _Nullable error);
/// Thread-safe snapshot for receivers. Main-thread retirement advances the
/// epoch so a delayed handoff cannot present or capture an obsolete frame.
@property(atomic, readonly) NSUInteger displayEpoch;
@property(nonatomic) BOOL displaySleeping;
/// PVG display power is independent of the emulator's system run state.
@property(nonatomic) BOOL guestDisplaySleeping;
@property(nonatomic) BOOL softwareCursor;
/// Whether this VM declares a relative USB mouse alongside the absolute tablet
/// (Windows and pre-Metal macOS guests). Prevents Cmd+Shift+M from decoupling
/// the host cursor on guests without a relative mouse device.
@property(nonatomic) BOOL supportsRelativeMouseMode;
@property(nonatomic) BOOL relativeMouseMode;
@property(nonatomic, copy, nullable) void (^relativeMouseModeObserver)(void);
/// Compositor sampling only; no guest mode, pixel copy or extra render pass.
@property(nonatomic) BOOL nearestNeighborScaling;
/// Active presentation scaling filter (Linear, Nearest Neighbor, or AMD FSR 1.0).
@property(nonatomic) VIMMetalScalingFilter scalingFilter;
/// AMD FSR 1.0 RCAS sharpening strength in [0.0, 1.0] (default 0.50).
@property(nonatomic) float fsrSharpness;
/// When YES, allows ProMotion/VRR display link to ramp down to 24 Hz while idle.
@property(nonatomic) BOOL adaptiveRefresh;
/// When YES (default), Relative Mouse mode reads raw unaccelerated mouse deltas via GCMouse.
@property(nonatomic) BOOL relativeMouseRawInput;
@property(nonatomic,readonly) BOOL inputCaptured;
@property(nonatomic) BOOL releaseWithControlOption;
/// The boot's virtual ISO identity uses Apple's USB-to-ADB position swap.
@property(nonatomic) BOOL appleISOKeyboard;
/// Lion (10.7) and newer default to Natural Scrolling inside the guest OS;
/// Tiger/Leopard/Snow Leopard and Windows do not apply Natural Scrolling in the guest.
@property(nonatomic) BOOL guestHasNaturalScrolling;
- (void)captureInput;
- (void)releaseInputCapture;
- (void)refreshNativeCursor;
- (void)capturePNG:(void (^)(NSData *_Nullable png))completion;
/// Explicit diagnostic helper: capture the next incoming guest frame offscreen
/// even while occluded, minimized, or hidden.
- (void)captureNextOccludedFramePNG:(void (^)(NSData *_Nullable png))completion;
- (void)cancelPendingOccludedCapture;
- (void)retirePendingOccludedCapture;
- (void)releasePressedKeys;
/// After disconnecting the producer, retire shared frame storage. Submitted
/// Metal commands retain their resources until GPU completion.
- (void)discardFrameStorage;
/// Hide the old source and reject its in-flight completion, retaining CPU
/// fallback storage and the current guest/system power state.
- (void)invalidatePresentation;
- (void)setGuestCursorVisible:(BOOL)visible;
- (void)setGuestCursorTrackedPosition:(NSPoint)guestPixelPosition;
- (void)setGuestCursorPixels:(NSData *)pixels width:(NSUInteger)width height:(NSUInteger)height hotspot:(NSPoint)hotspot;
- (void)clearGuestCursor;
/// Read-only development snapshot; no guest calls or screen capture.
- (NSDictionary *)cursorDiagnostics;
/// Geometry only; no GPU readback, pixel copies or guest calls.
- (NSDictionary *)frameDiagnostics;
/// Explicit developer experiment. Valid Metal swap-queue depths are 2 or 3;
/// no frame contents, producer ownership, VSync or guest mode are changed.
- (BOOL)setPresentationDrawableCount:(NSUInteger)count;
/// Developer-controlled until qualified: wait for a swap drawable away from
/// the input thread, selecting the newest immutable source before encoding.
@property(nonatomic) BOOL asynchronousDrawableAcquisition;
/// Target refresh rate (0 = automatic host display rate). When >60 on a
/// ProMotion panel, boosts frame rate during active frame bursts.
@property(nonatomic) NSUInteger targetRefreshRateHz;
/// When YES, currentHostRefreshHz tracks the active NSScreen refresh rate
/// without capping to an earlier targetRefreshRateHz.
@property(nonatomic) BOOL autoRefreshRate;
/// Count of actual NSCursor -set calls performed by this view (diagnostic/testing).
@property(nonatomic, readonly) NSUInteger cursorSetCount;
/// Lightweight recent FPS/frame-time snapshot for interactive UI displays.
- (NSDictionary *)livePerformanceSnapshot;
/// Explicit developer-only measurement; GPU fingerprints, not full-image CPU
/// readback. Off in normal launches. No guest or input connection is touched.
- (void)setFingerprintMeasurementEnabled:(BOOL)enabled;
/// Bounded diagnostic trace and optional red-title-button marker search in
/// guest backing pixels. Empty rect disables the marker. Never normal input.
- (void)setFingerprintTraceEnabled:(BOOL)enabled;
- (void)setFingerprintMarkerRect:(NSRect)rect;
/// Takes ownership of fd on every path; never copies the shared frame pixels.
- (BOOL)installFrameDescriptor:(int)fd length:(NSUInteger)length error:(NSError **)error;
/// Main-thread only. Completion fires once, after GPU use or a skipped frame.
- (void)presentWidth:(NSUInteger)width height:(NSUInteger)height stride:(NSUInteger)stride
    completion:(void (^)(BOOL presented))completion;
/// GPU-only source path. Producer must finish writes before calling and must
/// not mutate/recycle the surface until completion. Retains storage through
/// Metal use; completion is a resource-release signal, not scanout evidence.
- (void)presentSurface:(IOSurfaceRef)surface width:(NSUInteger)width height:(NSUInteger)height
    completion:(void (^)(BOOL presented))completion;
/// Zero-copy cached IOSurface-backed texture presenter (slot transport).
- (void)presentTexture:(id<MTLTexture>)texture width:(NSUInteger)width height:(NSUInteger)height
    completion:(void (^)(BOOL presented))completion;
@end
NS_ASSUME_NONNULL_END
