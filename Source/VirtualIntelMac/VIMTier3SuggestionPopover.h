#import <Cocoa/Cocoa.h>

NS_ASSUME_NONNULL_BEGIN

/// Non-activating macOS speech-bubble popover anchored directly below the VM window's
/// Performance Monitor (`GuestPerformance`) toolbar icon.
///
/// Uses a borderless `NSWindowStyleMaskNonactivatingPanel` attached as a child window so it
/// never steals keyboard focus, mouse capture, or first responder from the running guest VM.
@interface VIMTier3SuggestionPopover : NSObject

@property(nonatomic, readonly, nullable) NSPanel *panel;
@property(nonatomic, readonly, getter=isShown) BOOL shown;
@property(nonatomic, readonly, copy, nullable) NSString *presentedProcessName;
@property(nonatomic, readonly) double presentedCPUPercent;
@property(nonatomic, readonly) NSPoint arrowTipScreenPoint;

/// Auto-dismiss timeout in seconds (default 15.0; pauses while hovered).
@property(nonatomic) NSTimeInterval autoDismissInterval;

/// Action callbacks invoked on the main thread when the user clicks a bubble button.
@property(nonatomic, copy, nullable) void (^onBoostNow)(NSString *exeName);
@property(nonatomic, copy, nullable) void (^onBoostAlways)(NSString *exeName);
@property(nonatomic, copy, nullable) void (^onIgnore)(NSString *exeName);
@property(nonatomic, copy, nullable) void (^onDismiss)(void);

/// Optional dynamic anchor provider queried when the parent VM window resizes or moves.
@property(nonatomic, copy, nullable) NSRect (^anchorRectProvider)(void);

/// Interactive buttons exposed read-only for accessibility and automated UI testing.
@property(nonatomic, readonly, nullable) NSButton *boostNowButton;
@property(nonatomic, readonly, nullable) NSButton *alwaysButton;
@property(nonatomic, readonly, nullable) NSButton *ignoreButton;
@property(nonatomic, readonly, nullable) NSButton *closeButton;

/// Shows the suggestion bubble anchored below `anchorRect` (in screen coordinates)
/// as a non-activating floating child panel of `parentWindow`.
- (void)showRelativeToAnchorRectInScreen:(NSRect)anchorRect
                            parentWindow:(NSWindow *)parentWindow
                             processName:(NSString *)exeName
                              cpuPercent:(double)cpuPercent;

/// Convenience helper anchoring directly below a view inside its window.
- (void)showRelativeToAnchorView:(NSView *)anchorView
                     processName:(NSString *)exeName
                      cpuPercent:(double)cpuPercent;

/// Updates the bubble frame and pointer arrow to match a new anchor rect in screen coordinates.
- (void)repositionToAnchorRectInScreen:(NSRect)anchorRect;

/// Dismisses the bubble (optionally with a smooth fade-out).
- (void)dismissAnimated:(BOOL)animated;

@end

NS_ASSUME_NONNULL_END
