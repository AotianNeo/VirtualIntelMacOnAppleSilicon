#import <Cocoa/Cocoa.h>

NS_ASSUME_NONNULL_BEGIN

/// Pure-native macOS MultitouchSupport -> QEMU `usb-ptp` Windows Precision Touchpad bridge.
///
/// Streams raw 2-to-5-finger hardware trackpad contacts directly to the virtual
/// USB HID Precision Touchpad with zero confirmation delay and zero vector
/// freezing, letting Windows 10/11 natively handle smooth two-finger scrolling,
/// inertia, pinch-to-zoom, two-finger tap right-click, and 3/4-finger gestures.
/// Single-finger pointer motion/clicks remain on `usb-tablet`, and external mice
/// or non-PTP guests seamlessly use legacy wheel events.
@interface VIMPrecisionTouchpad : NSObject

@property(nonatomic, readonly, copy) NSString *socketPath;
@property(nonatomic, readonly) BOOL socketConnected;
@property(nonatomic, readonly) uint8_t guestInputMode;
@property(nonatomic, readonly) uint8_t guestFuncSwitches;
@property(nonatomic, readonly) uint32_t deliveredReports;
@property(nonatomic, readonly) BOOL guestPTPActive;
@property(nonatomic, copy, nullable) BOOL (^eligibilityGuard)(void);
@property(nonatomic, copy, nullable) void (^statusChangedHandler)(uint8_t inputMode, uint8_t funcSwitches, uint32_t deliveredReports);

- (instancetype)initWithSocketPath:(NSString *)socketPath targetView:(NSView *)targetView NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

- (void)start;
- (void)stop;

/// Called by VIMMetalView `-scrollWheel:`. Returns YES if this event belongs to
/// a hardware trackpad gesture already owned by native PTP (or its suppressed
/// host momentum tail) and should NOT be sent as a legacy wheel pulse.
- (BOOL)handleScrollWheelEvent:(NSEvent *)event;

/// Called by VIMMetalView `-magnifyWithEvent:`, `-rotateWithEvent:`, and
/// `-swipeWithEvent:`. Returns YES when native PTP owns the multi-touch stream.
- (BOOL)handleGestureEvent:(NSEvent *)event;

/// Called by VIMMetalView `-rightMouseDown:`. Returns YES to suppress a
/// duplicate macOS-synthesized two-finger tap-to-right-click immediately after
/// native PTP already delivered the same two-finger tap to Windows.
- (BOOL)shouldSuppressSynthesizedRightClick:(NSEvent *)event;

/// Cancels any active touch session with Confidence=0 so Windows aborts cleanly
/// without firing spurious taps or inertia.
- (void)cancelActiveGesture;

/// Diagnostic snapshot for VIMDebugServer / automated verification.
- (NSDictionary *)diagnosticSnapshot;

/// Diagnostic helper: streams a realistic timed two-finger scroll gesture
/// (125 Hz cadence) over the live `ptp.sock` channel and reports delivery stats.
- (void)sendSyntheticTwoFingerScrollDeltaY:(int)deltaY
                                     steps:(NSUInteger)steps
                                completion:(void (^)(NSDictionary *result))completion;

@end

NS_ASSUME_NONNULL_END
