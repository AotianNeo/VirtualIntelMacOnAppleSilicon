#import "VIMTier3SuggestionPopover.h"
#import <QuartzCore/QuartzCore.h>
#include <math.h>

static const CGFloat kVIMPopoverWidth = 342.0;
static const CGFloat kVIMPopoverHeight = 136.0;
static const CGFloat kVIMPopoverArrowHeight = 9.0;
static const CGFloat kVIMPopoverArrowHalfWidth = 9.0;
static const CGFloat kVIMPopoverCornerRadius = 12.0;
static const NSTimeInterval kVIMPopoverDefaultAutoDismiss = 15.0;
static const NSTimeInterval kVIMPopoverFeedbackDismiss = 2.5;

static BOOL VIMPopoverIsChineseLocale(void) {
    NSString *lang = NSLocale.preferredLanguages.firstObject ?: @"en";
    return [lang hasPrefix:@"zh"];
}

static NSString *VIMPopoverText(NSString *en, NSString *zh) {
    return VIMPopoverIsChineseLocale() ? zh : en;
}

static NSBezierPath *VIMCreateBubblePath(NSRect bounds, CGFloat arrowCenterX) {
    CGFloat w = NSWidth(bounds);
    CGFloat h = NSHeight(bounds);
    CGFloat bodyH = fmax(24.0, h - kVIMPopoverArrowHeight);
    CGFloat r = fmin(kVIMPopoverCornerRadius, fmin(w * 0.25, bodyH * 0.45));
    CGFloat minArrow = r + kVIMPopoverArrowHalfWidth + 4.0;
    CGFloat maxArrow = fmax(minArrow, w - r - kVIMPopoverArrowHalfWidth - 4.0);
    CGFloat ax = fmax(minArrow, fmin(maxArrow, arrowCenterX));

    NSBezierPath *path = [NSBezierPath bezierPath];
    // Start at bottom-left corner after radius, trace counter-clockwise.
    [path moveToPoint:NSMakePoint(r, 0.0)];
    // Bottom edge -> bottom-right corner
    [path lineToPoint:NSMakePoint(w - r, 0.0)];
    [path appendBezierPathWithArcFromPoint:NSMakePoint(w, 0.0)
                                   toPoint:NSMakePoint(w, r)
                                    radius:r];
    // Right edge -> top-right corner of body
    [path lineToPoint:NSMakePoint(w, bodyH - r)];
    [path appendBezierPathWithArcFromPoint:NSMakePoint(w, bodyH)
                                   toPoint:NSMakePoint(w - r, bodyH)
                                    radius:r];
    // Top edge right of arrow -> upward pointer arrow
    [path lineToPoint:NSMakePoint(ax + kVIMPopoverArrowHalfWidth, bodyH)];
    [path curveToPoint:NSMakePoint(ax, h)
         controlPoint1:NSMakePoint(ax + kVIMPopoverArrowHalfWidth * 0.45, bodyH)
         controlPoint2:NSMakePoint(ax + 2.2, h)];
    [path curveToPoint:NSMakePoint(ax - kVIMPopoverArrowHalfWidth, bodyH)
         controlPoint1:NSMakePoint(ax - 2.2, h)
         controlPoint2:NSMakePoint(ax - kVIMPopoverArrowHalfWidth * 0.45, bodyH)];
    // Top edge left of arrow -> top-left corner of body
    [path lineToPoint:NSMakePoint(r, bodyH)];
    [path appendBezierPathWithArcFromPoint:NSMakePoint(0.0, bodyH)
                                   toPoint:NSMakePoint(0.0, bodyH - r)
                                    radius:r];
    // Left edge -> bottom-left corner
    [path lineToPoint:NSMakePoint(0.0, r)];
    [path appendBezierPathWithArcFromPoint:NSMakePoint(0.0, 0.0)
                                   toPoint:NSMakePoint(r, 0.0)
                                    radius:r];
    [path closePath];
    return path;
}

static NSImage *VIMCreateBubbleMaskImage(NSSize size, CGFloat arrowCenterX) {
    if (size.width <= 1.0 || size.height <= 1.0) return nil;
    return [NSImage imageWithSize:size flipped:NO drawingHandler:^BOOL(NSRect dstRect) {
        NSBezierPath *path = VIMCreateBubblePath(dstRect, arrowCenterX);
        [NSColor.blackColor setFill];
        [path fill];
        return YES;
    }];
}

#pragma mark - Non-Activating Panel Subclass

@interface VIMTier3SuggestionPanel : NSPanel
@end

@implementation VIMTier3SuggestionPanel
- (BOOL)canBecomeKeyWindow { return NO; }
- (BOOL)canBecomeMainWindow { return NO; }
@end

#pragma mark - Bubble Border Overlay View

@interface VIMTier3PopoverBorderOverlay : NSView
@property(nonatomic) CGFloat arrowCenterX;
@end

@implementation VIMTier3PopoverBorderOverlay
- (NSView *)hitTest:(NSPoint)point {
    (void)point;
    return nil;
}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect inset = NSInsetRect(self.bounds, 0.5, 0.5);
    NSBezierPath *path = VIMCreateBubblePath(inset, self.arrowCenterX - 0.5);
    BOOL dark = [self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]] == NSAppearanceNameDarkAqua;
    NSColor *stroke = dark ? [NSColor colorWithWhite:1.0 alpha:0.20] : [NSColor colorWithWhite:0.0 alpha:0.14];
    path.lineWidth = 1.0;
    [stroke setStroke];
    [path stroke];
}
@end

#pragma mark - Bubble Root Container (Hover Tracking)

@interface VIMTier3PopoverRootView : NSView
@property(nonatomic, copy, nullable) void (^onHoverChanged)(BOOL hovering);
@property(nonatomic, strong, nullable) NSTrackingArea *hoverArea;
@end

@implementation VIMTier3PopoverRootView
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (self.hoverArea) {
        [self removeTrackingArea:self.hoverArea];
        self.hoverArea = nil;
    }
    NSTrackingAreaOptions opts = NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect;
    self.hoverArea = [[NSTrackingArea alloc] initWithRect:self.bounds options:opts owner:self userInfo:nil];
    [self addTrackingArea:self.hoverArea];
}
- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    if (self.onHoverChanged) self.onHoverChanged(YES);
}
- (void)mouseExited:(NSEvent *)event {
    (void)event;
    if (self.onHoverChanged) self.onHoverChanged(NO);
}
- (BOOL)acceptsFirstMouse:(NSEvent *)event {
    (void)event;
    return YES;
}
@end

#pragma mark - VIMTier3SuggestionPopover

@interface VIMTier3SuggestionPopover ()
@property(nonatomic, strong, readwrite, nullable) NSPanel *panel;
@property(nonatomic, readwrite, getter=isShown) BOOL shown;
@property(nonatomic, copy, readwrite, nullable) NSString *presentedProcessName;
@property(nonatomic, readwrite) double presentedCPUPercent;
@property(nonatomic, readwrite) NSPoint arrowTipScreenPoint;

@property(nonatomic, weak, nullable) NSWindow *parentWindow;
@property(nonatomic, strong, nullable) NSVisualEffectView *effectView;
@property(nonatomic, strong, nullable) VIMTier3PopoverBorderOverlay *borderOverlay;
@property(nonatomic, strong, nullable) NSTextField *titleLabel;
@property(nonatomic, strong, nullable) NSTextField *subtitleLabel;
@property(nonatomic, strong, nullable) NSView *actionRow;
@property(nonatomic, strong, nullable) NSProgressIndicator *feedbackSpinner;
@property(nonatomic, strong, nullable) NSTextField *feedbackLabel;

@property(nonatomic, strong, readwrite, nullable) NSButton *boostNowButton;
@property(nonatomic, strong, readwrite, nullable) NSButton *alwaysButton;
@property(nonatomic, strong, readwrite, nullable) NSButton *ignoreButton;
@property(nonatomic, strong, readwrite, nullable) NSButton *closeButton;

@property(nonatomic, strong, nullable) NSTimer *dismissTimer;
@property(nonatomic) BOOL inFeedbackState;
@property(nonatomic) BOOL hovering;
@property(nonatomic) CGFloat arrowCenterX;
@property(nonatomic) NSRect lastAnchorRect;
@end

@implementation VIMTier3SuggestionPopover

- (instancetype)init {
    if ((self = [super init])) {
        _autoDismissInterval = kVIMPopoverDefaultAutoDismiss;
        _arrowCenterX = kVIMPopoverWidth * 0.5;
    }
    return self;
}

- (void)dealloc {
    [self removeParentObservers];
    [self.dismissTimer invalidate];
    self.dismissTimer = nil;
    if (self.panel) {
        NSWindow *p = self.panel.parentWindow;
        if (p) [p removeChildWindow:self.panel];
        [self.panel orderOut:nil];
    }
}

- (void)removeParentObservers {
    [NSNotificationCenter.defaultCenter removeObserver:self name:NSWindowDidResizeNotification object:nil];
    [NSNotificationCenter.defaultCenter removeObserver:self name:NSWindowDidMoveNotification object:nil];
    [NSNotificationCenter.defaultCenter removeObserver:self name:NSWindowWillCloseNotification object:nil];
}

- (void)ensurePanelBuilt {
    if (self.panel) return;

    NSRect frame = NSMakeRect(0, 0, kVIMPopoverWidth, kVIMPopoverHeight);
    VIMTier3SuggestionPanel *panel = [[VIMTier3SuggestionPanel alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    panel.floatingPanel = YES;
    panel.becomesKeyOnlyIfNeeded = YES;
    panel.hidesOnDeactivate = NO;
    panel.opaque = NO;
    panel.backgroundColor = NSColor.clearColor;
    panel.hasShadow = YES;
    panel.releasedWhenClosed = NO;
    panel.movableByWindowBackground = NO;
    panel.collectionBehavior = NSWindowCollectionBehaviorMoveToActiveSpace | NSWindowCollectionBehaviorFullScreenAuxiliary;

    VIMTier3PopoverRootView *root = [[VIMTier3PopoverRootView alloc] initWithFrame:frame];
    root.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    __weak typeof(self) weakSelf = self;
    root.onHoverChanged = ^(BOOL hovering) {
        __strong typeof(weakSelf) s = weakSelf;
        if (!s || !s.shown || s.inFeedbackState) return;
        s.hovering = hovering;
        if (hovering) {
            [s.dismissTimer invalidate];
            s.dismissTimer = nil;
        } else {
            [s scheduleAutoDismissAfter:s.autoDismissInterval];
        }
    };

    NSVisualEffectView *effect = [[NSVisualEffectView alloc] initWithFrame:frame];
    effect.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    effect.material = NSVisualEffectMaterialPopover;
    effect.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    effect.state = NSVisualEffectStateActive;
    effect.maskImage = VIMCreateBubbleMaskImage(frame.size, self.arrowCenterX);
    [root addSubview:effect];

    // Inner body container (below the upward pointer arrow)
    NSView *body = [[NSView alloc] initWithFrame:NSZeroRect];
    body.translatesAutoresizingMaskIntoConstraints = NO;
    [effect addSubview:body];

    NSImageView *sparkle = [[NSImageView alloc] initWithFrame:NSZeroRect];
    sparkle.translatesAutoresizingMaskIntoConstraints = NO;
    sparkle.image = [NSImage imageWithSystemSymbolName:@"sparkles" accessibilityDescription:@"Tier-3 LLVM"]
                 ?: [NSImage imageWithSystemSymbolName:@"bolt.fill" accessibilityDescription:@"Tier-3 LLVM"];
    sparkle.contentTintColor = NSColor.systemPurpleColor;
    sparkle.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:14.0 weight:NSFontWeightSemibold];

    NSTextField *title = [NSTextField labelWithString:@""];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold];
    title.textColor = NSColor.labelColor;
    title.lineBreakMode = NSLineBreakByTruncatingMiddle;
    title.maximumNumberOfLines = 1;
    [title setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSButton *closeBtn = [NSButton buttonWithImage:([NSImage imageWithSystemSymbolName:@"xmark" accessibilityDescription:@"Close"]
                                                    ?: [NSImage imageWithSystemSymbolName:@"xmark.circle.fill" accessibilityDescription:@"Close"])
                                            target:self
                                            action:@selector(closeClicked:)];
    closeBtn.translatesAutoresizingMaskIntoConstraints = NO;
    closeBtn.bordered = NO;
    closeBtn.contentTintColor = NSColor.tertiaryLabelColor;
    closeBtn.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:10.5 weight:NSFontWeightSemibold];
    closeBtn.toolTip = VIMPopoverText(@"Dismiss", @"关闭");

    NSTextField *subtitle = [NSTextField wrappingLabelWithString:@""];
    subtitle.translatesAutoresizingMaskIntoConstraints = NO;
    subtitle.font = [NSFont systemFontOfSize:11.0 weight:NSFontWeightRegular];
    subtitle.textColor = NSColor.secondaryLabelColor;
    subtitle.maximumNumberOfLines = 2;
    subtitle.lineBreakMode = NSLineBreakByWordWrapping;
    [subtitle setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

    // Action row
    NSView *actionRow = [[NSView alloc] initWithFrame:NSZeroRect];
    actionRow.translatesAutoresizingMaskIntoConstraints = NO;

    NSButton *ignoreBtn = [NSButton buttonWithTitle:VIMPopoverText(@"Ignore", @"忽略")
                                             target:self
                                             action:@selector(ignoreClicked:)];
    ignoreBtn.translatesAutoresizingMaskIntoConstraints = NO;
    ignoreBtn.bordered = NO;
    ignoreBtn.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    ignoreBtn.contentTintColor = NSColor.secondaryLabelColor;
    ignoreBtn.toolTip = VIMPopoverText(@"Never suggest Tier-3 for this app", @"不再为此应用弹出提示");

    NSButton *alwaysBtn = [NSButton buttonWithTitle:VIMPopoverText(@"Always", @"始终加速")
                                             target:self
                                             action:@selector(alwaysClicked:)];
    alwaysBtn.translatesAutoresizingMaskIntoConstraints = NO;
    alwaysBtn.bezelStyle = NSBezelStyleRounded;
    alwaysBtn.controlSize = NSControlSizeSmall;
    alwaysBtn.toolTip = VIMPopoverText(@"Boost now and save to Priority List", @"立即加速并永久加入加速名单");

    NSButton *boostBtn = [NSButton buttonWithTitle:VIMPopoverText(@"Boost Now", @"立即加速")
                                            target:self
                                            action:@selector(boostNowClicked:)];
    boostBtn.translatesAutoresizingMaskIntoConstraints = NO;
    boostBtn.bezelStyle = NSBezelStyleRounded;
    boostBtn.controlSize = NSControlSizeSmall;
    boostBtn.bezelColor = NSColor.systemPurpleColor;
    boostBtn.toolTip = VIMPopoverText(@"Compile hot loops to Tier-3 LLVM in background without reboot", @"后台无感编译热循环为 Tier-3 LLVM，无需重启");

    [actionRow addSubview:ignoreBtn];
    [actionRow addSubview:alwaysBtn];
    [actionRow addSubview:boostBtn];

    // Feedback row (shown after Boost Now / Always clicked)
    NSProgressIndicator *spinner = [[NSProgressIndicator alloc] initWithFrame:NSZeroRect];
    spinner.translatesAutoresizingMaskIntoConstraints = NO;
    spinner.style = NSProgressIndicatorStyleSpinning;
    spinner.controlSize = NSControlSizeSmall;
    spinner.displayedWhenStopped = NO;
    spinner.hidden = YES;

    NSTextField *feedbackLbl = [NSTextField labelWithString:@""];
    feedbackLbl.translatesAutoresizingMaskIntoConstraints = NO;
    feedbackLbl.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    feedbackLbl.textColor = NSColor.systemPurpleColor;
    feedbackLbl.lineBreakMode = NSLineBreakByTruncatingTail;
    feedbackLbl.hidden = YES;

    [body addSubview:sparkle];
    [body addSubview:title];
    [body addSubview:closeBtn];
    [body addSubview:subtitle];
    [body addSubview:actionRow];
    [body addSubview:spinner];
    [body addSubview:feedbackLbl];

    VIMTier3PopoverBorderOverlay *border = [[VIMTier3PopoverBorderOverlay alloc] initWithFrame:frame];
    border.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    border.arrowCenterX = self.arrowCenterX;
    [root addSubview:border];

    [NSLayoutConstraint activateConstraints:@[
        [body.topAnchor constraintEqualToAnchor:effect.topAnchor constant:kVIMPopoverArrowHeight],
        [body.leadingAnchor constraintEqualToAnchor:effect.leadingAnchor],
        [body.trailingAnchor constraintEqualToAnchor:effect.trailingAnchor],
        [body.bottomAnchor constraintEqualToAnchor:effect.bottomAnchor],

        [sparkle.leadingAnchor constraintEqualToAnchor:body.leadingAnchor constant:13.0],
        [sparkle.topAnchor constraintEqualToAnchor:body.topAnchor constant:12.0],
        [sparkle.widthAnchor constraintEqualToConstant:17.0],
        [sparkle.heightAnchor constraintEqualToConstant:17.0],

        [title.leadingAnchor constraintEqualToAnchor:sparkle.trailingAnchor constant:7.0],
        [title.centerYAnchor constraintEqualToAnchor:sparkle.centerYAnchor],
        [title.trailingAnchor constraintLessThanOrEqualToAnchor:closeBtn.leadingAnchor constant:-6.0],

        [closeBtn.trailingAnchor constraintEqualToAnchor:body.trailingAnchor constant:-10.0],
        [closeBtn.centerYAnchor constraintEqualToAnchor:sparkle.centerYAnchor],
        [closeBtn.widthAnchor constraintEqualToConstant:18.0],
        [closeBtn.heightAnchor constraintEqualToConstant:18.0],

        [subtitle.leadingAnchor constraintEqualToAnchor:title.leadingAnchor],
        [subtitle.trailingAnchor constraintEqualToAnchor:body.trailingAnchor constant:-13.0],
        [subtitle.topAnchor constraintEqualToAnchor:sparkle.bottomAnchor constant:5.0],

        [actionRow.leadingAnchor constraintEqualToAnchor:body.leadingAnchor constant:13.0],
        [actionRow.trailingAnchor constraintEqualToAnchor:body.trailingAnchor constant:-13.0],
        [actionRow.bottomAnchor constraintEqualToAnchor:body.bottomAnchor constant:-11.0],
        [actionRow.heightAnchor constraintEqualToConstant:24.0],

        [ignoreBtn.leadingAnchor constraintEqualToAnchor:actionRow.leadingAnchor],
        [ignoreBtn.centerYAnchor constraintEqualToAnchor:actionRow.centerYAnchor],

        [boostBtn.trailingAnchor constraintEqualToAnchor:actionRow.trailingAnchor],
        [boostBtn.centerYAnchor constraintEqualToAnchor:actionRow.centerYAnchor],

        [alwaysBtn.trailingAnchor constraintEqualToAnchor:boostBtn.leadingAnchor constant:-7.0],
        [alwaysBtn.centerYAnchor constraintEqualToAnchor:actionRow.centerYAnchor],

        [spinner.leadingAnchor constraintEqualToAnchor:title.leadingAnchor],
        [spinner.centerYAnchor constraintEqualToAnchor:actionRow.centerYAnchor],

        [feedbackLbl.leadingAnchor constraintEqualToAnchor:spinner.trailingAnchor constant:7.0],
        [feedbackLbl.trailingAnchor constraintLessThanOrEqualToAnchor:body.trailingAnchor constant:-13.0],
        [feedbackLbl.centerYAnchor constraintEqualToAnchor:actionRow.centerYAnchor],
    ]];

    panel.contentView = root;

    self.panel = panel;
    self.effectView = effect;
    self.borderOverlay = border;
    self.titleLabel = title;
    self.subtitleLabel = subtitle;
    self.actionRow = actionRow;
    self.feedbackSpinner = spinner;
    self.feedbackLabel = feedbackLbl;
    self.boostNowButton = boostBtn;
    self.alwaysButton = alwaysBtn;
    self.ignoreButton = ignoreBtn;
    self.closeButton = closeBtn;
}

- (void)showRelativeToAnchorView:(NSView *)anchorView
                     processName:(NSString *)exeName
                      cpuPercent:(double)cpuPercent {
    NSWindow *parent = anchorView.window;
    if (!parent) return;
    NSRect inWin = [anchorView convertRect:anchorView.bounds toView:nil];
    NSRect inScreen = [parent convertRectToScreen:inWin];
    [self showRelativeToAnchorRectInScreen:inScreen
                              parentWindow:parent
                               processName:exeName
                                cpuPercent:cpuPercent];
}

- (void)showRelativeToAnchorRectInScreen:(NSRect)anchorRect
                            parentWindow:(NSWindow *)parentWindow
                             processName:(NSString *)exeName
                              cpuPercent:(double)cpuPercent {
    if (!parentWindow || !exeName.length) return;
    [self ensurePanelBuilt];

    [self.dismissTimer invalidate];
    self.dismissTimer = nil;
    self.inFeedbackState = NO;
    self.hovering = NO;
    self.presentedProcessName = exeName;
    self.presentedCPUPercent = cpuPercent;

    self.titleLabel.stringValue = [NSString stringWithFormat:
        VIMPopoverText(@"Upgrade “%@” to Tier-3 LLVM?", @"将 “%@” 实时升级为 Tier-3 LLVM？"),
        exeName];
    NSInteger pctRounded = (NSInteger)llround(fmax(0.0, cpuPercent));
    self.subtitleLabel.stringValue = [NSString stringWithFormat:
        VIMPopoverText(@"Sustained high CPU (%ld%%) with active hot loops. Compiles in background without restarting the VM.",
                       @"持续高 CPU（%ld%%）且存在活跃热循环。将在后台无感编译，无需重启虚拟机。"),
        (long)pctRounded];

    self.actionRow.hidden = NO;
    self.boostNowButton.enabled = YES;
    self.alwaysButton.enabled = YES;
    self.ignoreButton.enabled = YES;
    self.feedbackSpinner.hidden = YES;
    [self.feedbackSpinner stopAnimation:nil];
    self.feedbackLabel.hidden = YES;

    // Detach from any previous parent window cleanly.
    NSWindow *prevParent = self.panel.parentWindow;
    if (prevParent && prevParent != parentWindow) {
        [prevParent removeChildWindow:self.panel];
    }
    [self removeParentObservers];
    self.parentWindow = parentWindow;

    [self repositionToAnchorRectInScreen:anchorRect];

    if (self.panel.parentWindow != parentWindow) {
        [parentWindow addChildWindow:self.panel ordered:NSWindowAbove];
    }
    self.panel.alphaValue = 0.0;
    [self.panel orderFront:nil];
    self.shown = YES;

    [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
        ctx.duration = 0.18;
        self.panel.animator.alphaValue = 1.0;
    } completionHandler:nil];

    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(parentWindowGeometryChanged:)
                                               name:NSWindowDidResizeNotification
                                             object:parentWindow];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(parentWindowGeometryChanged:)
                                               name:NSWindowDidMoveNotification
                                             object:parentWindow];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(parentWindowWillClose:)
                                               name:NSWindowWillCloseNotification
                                             object:parentWindow];

    [self scheduleAutoDismissAfter:self.autoDismissInterval];
}

- (void)repositionToAnchorRectInScreen:(NSRect)anchorRect {
    if (!self.panel) return;
    self.lastAnchorRect = anchorRect;

    CGFloat w = kVIMPopoverWidth;
    CGFloat h = kVIMPopoverHeight;
    CGFloat anchorMidX = NSMidX(anchorRect);
    CGFloat anchorMinY = NSMinY(anchorRect);

    CGFloat panelX = floor(anchorMidX - w * 0.5);
    CGFloat panelTop = floor(anchorMinY - 2.0);
    CGFloat panelY = panelTop - h;

    NSScreen *screen = self.parentWindow.screen ?: NSScreen.mainScreen;
    if (screen) {
        NSRect vis = screen.visibleFrame;
        panelX = fmax(vis.origin.x + 8.0, fmin(panelX, NSMaxX(vis) - w - 8.0));
        if (panelY < vis.origin.y + 8.0) {
            panelY = vis.origin.y + 8.0;
        }
    }

    NSRect newFrame = NSMakeRect(panelX, panelY, w, h);
    [self.panel setFrame:newFrame display:YES];

    CGFloat localArrowX = anchorMidX - panelX;
    CGFloat minArrow = kVIMPopoverCornerRadius + kVIMPopoverArrowHalfWidth + 4.0;
    CGFloat maxArrow = w - kVIMPopoverCornerRadius - kVIMPopoverArrowHalfWidth - 4.0;
    self.arrowCenterX = fmax(minArrow, fmin(maxArrow, localArrowX));
    self.arrowTipScreenPoint = NSMakePoint(panelX + self.arrowCenterX, NSMaxY(newFrame));

    self.effectView.maskImage = VIMCreateBubbleMaskImage(newFrame.size, self.arrowCenterX);
    self.borderOverlay.arrowCenterX = self.arrowCenterX;
    [self.borderOverlay setNeedsDisplay:YES];
}

- (void)parentWindowGeometryChanged:(NSNotification *)note {
    (void)note;
    if (!self.shown || !self.anchorRectProvider) return;
    NSRect fresh = self.anchorRectProvider();
    if (!NSIsEmptyRect(fresh)) {
        [self repositionToAnchorRectInScreen:fresh];
    }
}

- (void)parentWindowWillClose:(NSNotification *)note {
    (void)note;
    [self dismissAnimated:NO];
}

- (void)scheduleAutoDismissAfter:(NSTimeInterval)seconds {
    [self.dismissTimer invalidate];
    self.dismissTimer = nil;
    if (seconds <= 0.0) return;
    __weak typeof(self) weakSelf = self;
    self.dismissTimer = [NSTimer scheduledTimerWithTimeInterval:seconds repeats:NO block:^(NSTimer *timer) {
        (void)timer;
        [weakSelf dismissAnimated:YES];
    }];
}

- (void)enterFeedbackStateWithMessage:(NSString *)message {
    self.inFeedbackState = YES;
    self.actionRow.hidden = YES;
    self.feedbackSpinner.hidden = NO;
    [self.feedbackSpinner startAnimation:nil];
    self.feedbackLabel.stringValue = message ?: @"";
    self.feedbackLabel.hidden = NO;
    [self scheduleAutoDismissAfter:kVIMPopoverFeedbackDismiss];
}

- (void)boostNowClicked:(id)sender {
    (void)sender;
    NSString *exe = [self.presentedProcessName copy];
    if (!exe.length) return;
    [self enterFeedbackStateWithMessage:[NSString stringWithFormat:
        VIMPopoverText(@"Boosting %@ in background…", @"正在后台为 %@ 编译 Tier-3…"), exe]];
    if (self.onBoostNow) self.onBoostNow(exe);
}

- (void)alwaysClicked:(id)sender {
    (void)sender;
    NSString *exe = [self.presentedProcessName copy];
    if (!exe.length) return;
    [self enterFeedbackStateWithMessage:[NSString stringWithFormat:
        VIMPopoverText(@"Boosting %@ & saved to Priority List…", @"正在加速 %@ 并已保存至加速名单…"), exe]];
    if (self.onBoostAlways) self.onBoostAlways(exe);
}

- (void)ignoreClicked:(id)sender {
    (void)sender;
    NSString *exe = [self.presentedProcessName copy];
    if (exe.length && self.onIgnore) {
        self.onIgnore(exe);
    }
    [self dismissAnimated:YES];
}

- (void)closeClicked:(id)sender {
    (void)sender;
    [self dismissAnimated:YES];
}

- (void)dismissAnimated:(BOOL)animated {
    [self.dismissTimer invalidate];
    self.dismissTimer = nil;
    [self removeParentObservers];
    if (!self.shown && !self.panel.isVisible) return;
    self.shown = NO;
    self.inFeedbackState = NO;
    self.hovering = NO;

    NSPanel *panel = self.panel;
    void (^finish)(void) = ^{
        [self.feedbackSpinner stopAnimation:nil];
        NSWindow *p = panel.parentWindow;
        if (p) [p removeChildWindow:panel];
        [panel orderOut:nil];
        panel.alphaValue = 1.0;
        if (self.onDismiss) self.onDismiss();
    };

    if (animated && panel.isVisible) {
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
            ctx.duration = 0.16;
            panel.animator.alphaValue = 0.0;
        } completionHandler:finish];
    } else {
        finish();
    }
}

@end
