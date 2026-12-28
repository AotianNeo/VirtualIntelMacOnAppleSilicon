#import <Cocoa/Cocoa.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
NS_ASSUME_NONNULL_BEGIN
typedef NS_ENUM(NSInteger, VIMWindowsKeyboardMapping) {
    VIMWindowsKeyboardMappingDefault = 0,
    VIMWindowsKeyboardMappingSwapCommandControl = 1,
    VIMWindowsKeyboardMappingCommandToControl = 2,
};
typedef NS_ENUM(NSInteger, VIMMetalScalingFilter) {
    VIMMetalScalingFilterLinear = 0,
    VIMMetalScalingFilterNearest = 1,
    VIMMetalScalingFilterFSR1 = 2,
    VIMMetalScalingFilterMetalFX = 3,
};
static inline VIMMetalScalingFilter VIMScalingFilterFromString(NSString * _Nullable name) {
    if ([name isEqual:@"nearest"]) return VIMMetalScalingFilterNearest;
    if ([name isEqual:@"metalfx"]) return VIMMetalScalingFilterMetalFX;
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
@property(nonatomic) BOOL relativeMouseSupported;
@property(nonatomic) BOOL relativeMouseMode;
@property(nonatomic, copy, nullable) void (^relativeMouseModeObserver)(void);
/// Compositor / GPU presentation scaling filter (Linear, Nearest Neighbor, MetalFX Spatial, or FSR 1.0).
@property(nonatomic) VIMMetalScalingFilter scalingFilter;
/// MetalFX spatial sharpening strength in [0.0, 1.0] (default 0.40).
/// 0.0 blends to smooth linear; higher values apply anti-ringed MetalFX detail.
@property(nonatomic) float metalFXSharpness;
/// AMD FSR 1.0 RCAS sharpening strength in [0.0, 1.0] (default 0.50).
/// 0.0 runs EASU upsampling only; higher values increase RCAS contrast-adaptive sharpening.
@property(nonatomic) float fsrSharpness;
/// Backward-compatible convenience accessor mirroring scalingFilter == VIMMetalScalingFilterNearest.
@property(nonatomic) BOOL nearestNeighborScaling;
/// YES when the system default Metal device supports MetalFX Spatial Upscaling (macOS 13+ Apple Silicon).
+ (BOOL)supportsMetalFXScaling;
/// When YES, allows ProMotion/VRR display link to ramp down to 24 Hz while idle.
@property(nonatomic) BOOL adaptiveRefresh;
/// When YES (default), Relative Mouse mode reads raw unaccelerated mouse deltas via GCMouse.
@property(nonatomic) BOOL relativeMouseRawInput;
@property(nonatomic,readonly) BOOL inputCaptured;
@property(nonatomic) BOOL releaseWithControlOption;
/// The boot's virtual ISO identity uses Apple's USB-to-ADB position swap.
@property(nonatomic) BOOL appleISOKeyboard;
/// Windows modifier remapping strategy (Default, Swap Command <-> Control, or Command -> Control).
@property(nonatomic) VIMWindowsKeyboardMapping windowsKeyboardMapping;
/// Last known guest Caps Lock latch state used to keep host and guest Caps Lock aligned.
@property(nonatomic) BOOL guestCapsLockState;
/// Reconcile guest Caps Lock latch state with host NSEventModifierFlags when input is captured.
- (void)syncCapsLockIfNeededWithFlags:(NSEventModifierFlags)flags;
/// Lion (10.7) and newer default to Natural Scrolling inside the guest OS;
/// Tiger/Leopard/Snow Leopard and Windows do not apply Natural Scrolling in the guest.
@property(nonatomic) BOOL guestHasNaturalScrolling;
/// Invoked when the user drops host files onto the VM display.
@property(nonatomic, copy, nullable) void (^fileDropHandler)(NSArray<NSURL *> *urls, CGPoint normalizedPoint);
/// Count of GPU-completed frames presented by this view.
@property(nonatomic, readonly) NSUInteger completedFrames;
/// Invoked on the main thread when a new frame completes presentation.
@property(nonatomic, copy, nullable) void (^framePresentedObserver)(NSUInteger completedFrames);
/// When YES, all guest keyboard/mouse/scroll/drag input is blocked and host shortcuts stay active.
@property(nonatomic) BOOL inputLocked;
/// Optional sub-rect (in view bounds coordinates) used to render a live scaled preview while
/// keeping this view full-bleed so auto-resize geometry stays untouched. NSZeroRect = full bounds.
@property(nonatomic) NSRect customPresentationRect;
/// Corner radius applied to the presentation layer when customPresentationRect is non-empty.
@property(nonatomic) CGFloat customPresentationCornerRadius;
/// Smoothly transitions customPresentationRect and corner radius (holding native Linear scaling
/// until completion to avoid scaler swapchain churn).
- (void)animateCustomPresentationRect:(NSRect)targetRect
                         cornerRadius:(CGFloat)cornerRadius
                             duration:(NSTimeInterval)duration
                           completion:(nullable void (^)(void))completion;
/// Computes a lightweight 64x36 downsampled luma hash of the latest visible guest frame for
/// stall detection. Returns valid=NO when occluded, sleeping, or no frame is available.
- (void)sampleVisualHashWithCompletion:(void (^)(uint64_t hash, BOOL valid))completion;
- (void)captureInput;
- (void)releaseInputCapture;
- (void)refreshNativeCursor;
/// Returns YES if a visible sibling view ordered above this view covers pointInWindow.
- (BOOL)isPointOccludedBySibling:(NSPoint)pointInWindow;
- (void)capturePNG:(void (^)(NSData *_Nullable png))completion;
/// Captures the final presented drawable texture (including GPU upscaling such as MetalFX).
- (void)capturePresentedPNG:(void (^)(NSData *_Nullable png))completion;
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
