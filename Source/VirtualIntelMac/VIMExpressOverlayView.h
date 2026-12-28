#import <Cocoa/Cocoa.h>
#import "VIMExpressInstallState.h"

NS_ASSUME_NONNULL_BEGIN

@interface VIMExpressOverlayStep : NSObject
@property(nonatomic, copy) NSString *identifier;
@property(nonatomic, copy) NSString *title;
@property(nonatomic, copy, nullable) NSString *milestoneTitle;
/// Stage milestone position along the progress bar in [0.0, 1.0], or < 0 if omitted.
@property(nonatomic) double milestoneProgress;
@property(nonatomic) VIMExpressStepStatus status;
+ (instancetype)stepWithIdentifier:(NSString *)identifier title:(NSString *)title status:(VIMExpressStepStatus)status;
+ (instancetype)stepWithIdentifier:(NSString *)identifier
                             title:(NSString *)title
                    milestoneTitle:(nullable NSString *)milestoneTitle
                 milestoneProgress:(double)milestoneProgress
                            status:(VIMExpressStepStatus)status;
@end

/// Full-bleed transparent overlay positioned above VIMMetalView during Express Install.
/// Computes the live mini-preview slot rect (communicated back via onPreviewSlotRectChanged),
/// draws an opaque Reboot/Starting scrim over the preview slot when display output is dark,
/// shows a concise step timeline + progress + stall/error alert, and provides an instant
/// "Take Over Manually" escape hatch.
@interface VIMExpressOverlayView : NSView

@property(nonatomic, copy) NSString *headingText;
@property(nonatomic, copy) NSString *statusText;
@property(nonatomic, copy) NSArray<VIMExpressOverlayStep *> *steps;
@property(nonatomic) double progress; // 0.0 .. 1.0
@property(nonatomic) NSTimeInterval elapsedSeconds;

/// When YES, covers the preview slot with an opaque scrim (e.g., during QEMU reboot/boot).
@property(nonatomic) BOOL scrimVisible;
@property(nonatomic, copy) NSString *scrimText;

/// Inline attention callout (stall warning or fatal guest error).
@property(nonatomic) BOOL attentionVisible;
@property(nonatomic) BOOL attentionIsError;
@property(nonatomic, copy) NSString *attentionText;
@property(nonatomic) BOOL showLogButtonVisible;

/// The preview slot rectangle in this view's bounds coordinates (1:1 with full-bleed VIMMetalView).
@property(nonatomic, readonly) NSRect previewSlotRect;

/// Invoked whenever previewSlotRect changes on layout.
@property(nonatomic, copy, nullable) void (^onPreviewSlotRectChanged)(NSRect previewSlotRect);
/// Invoked when the user clicks "Take Over Manually" (or clicks the preview during a stall/error).
@property(nonatomic, copy, nullable) void (^onTakeOverManually)(void);
/// Optional callback when the user clicks "Show Log" inside an error callout.
@property(nonatomic, copy, nullable) void (^onShowLog)(void);

@end

NS_ASSUME_NONNULL_END
