#import "VIMExpressOverlayView.h"
#import "VIMLocalization.h"
#import <QuartzCore/QuartzCore.h>

@implementation VIMExpressOverlayStep
+ (instancetype)stepWithIdentifier:(NSString *)identifier title:(NSString *)title status:(VIMExpressStepStatus)status {
    return [self stepWithIdentifier:identifier title:title milestoneTitle:nil milestoneProgress:-1.0 status:status];
}

+ (instancetype)stepWithIdentifier:(NSString *)identifier
                             title:(NSString *)title
                    milestoneTitle:(nullable NSString *)milestoneTitle
                 milestoneProgress:(double)milestoneProgress
                            status:(VIMExpressStepStatus)status {
    VIMExpressOverlayStep *s = [self new];
    s.identifier = identifier ?: @"";
    s.title = title ?: @"";
    s.milestoneTitle = milestoneTitle;
    s.milestoneProgress = milestoneProgress;
    s.status = status;
    return s;
}
@end

@interface VIMExpressStepRowView : NSView
@property(nonatomic, strong) NSImageView *iconView;
@property(nonatomic, strong) NSProgressIndicator *spinner;
@property(nonatomic, strong) NSTextField *titleLabel;
- (void)applyStep:(VIMExpressOverlayStep *)step;
@end

@implementation VIMExpressStepRowView
- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.iconView = [NSImageView new];
        self.iconView.imageScaling = NSImageScaleProportionallyDown;
        [self addSubview:self.iconView];

        self.spinner = [NSProgressIndicator new];
        self.spinner.style = NSProgressIndicatorStyleSpinning;
        self.spinner.controlSize = NSControlSizeSmall;
        self.spinner.indeterminate = YES;
        self.spinner.displayedWhenStopped = NO;
        [self addSubview:self.spinner];

        self.titleLabel = [NSTextField labelWithString:@""];
        self.titleLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightRegular];
        self.titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        self.titleLabel.maximumNumberOfLines = 1;
        [self addSubview:self.titleLabel];
    }
    return self;
}

- (void)layout {
    [super layout];
    CGFloat h = self.bounds.size.height;
    CGFloat iconSize = 18.0;
    CGFloat spinSize = 16.0;
    CGFloat textH = 20.0;
    self.iconView.frame = NSMakeRect(0, floor((h - iconSize) * 0.5), iconSize, iconSize);
    self.spinner.frame = NSMakeRect(floor((iconSize - spinSize) * 0.5), floor((h - spinSize) * 0.5), spinSize, spinSize);
    self.titleLabel.frame = NSMakeRect(iconSize + 11.0, floor((h - textH) * 0.5),
                                       MAX(0, self.bounds.size.width - (iconSize + 11.0)), textH);
}

- (NSImage *)symbolNamed:(NSString *)name {
    NSImage *img = [NSImage imageWithSystemSymbolName:name accessibilityDescription:nil];
    if (@available(macOS 12.0, *)) {
        NSImageSymbolConfiguration *cfg = [NSImageSymbolConfiguration configurationWithPointSize:15.5 weight:NSFontWeightMedium];
        img = [img imageWithSymbolConfiguration:cfg] ?: img;
    }
    return img;
}

- (void)applyStep:(VIMExpressOverlayStep *)step {
    self.titleLabel.stringValue = step.title ?: @"";
    switch (step.status) {
        case VIMExpressStepStatusCompleted: {
            [self.spinner stopAnimation:nil];
            self.spinner.hidden = YES;
            self.iconView.hidden = NO;
            self.iconView.image = [self symbolNamed:@"checkmark.circle.fill"];
            self.iconView.contentTintColor = NSColor.systemGreenColor;
            self.titleLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightRegular];
            self.titleLabel.textColor = NSColor.secondaryLabelColor;
            break;
        }
        case VIMExpressStepStatusActive: {
            self.iconView.hidden = YES;
            self.spinner.hidden = NO;
            [self.spinner startAnimation:nil];
            self.titleLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightMedium];
            self.titleLabel.textColor = NSColor.labelColor;
            break;
        }
        case VIMExpressStepStatusFailed: {
            [self.spinner stopAnimation:nil];
            self.spinner.hidden = YES;
            self.iconView.hidden = NO;
            self.iconView.image = [self symbolNamed:@"exclamationmark.triangle.fill"];
            self.iconView.contentTintColor = NSColor.systemRedColor;
            self.titleLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightMedium];
            self.titleLabel.textColor = NSColor.systemRedColor;
            break;
        }
        case VIMExpressStepStatusPending:
        default: {
            [self.spinner stopAnimation:nil];
            self.spinner.hidden = YES;
            self.iconView.hidden = NO;
            self.iconView.image = [self symbolNamed:@"circle"];
            self.iconView.contentTintColor = NSColor.tertiaryLabelColor;
            self.titleLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightRegular];
            self.titleLabel.textColor = NSColor.tertiaryLabelColor;
            break;
        }
    }
}
@end

@interface VIMExpressProgressBarView : NSView
@property(nonatomic) double progress;
@property(nonatomic, copy) NSArray<VIMExpressOverlayStep *> *steps;
@property(nonatomic, readonly) BOOL hasMilestoneLabels;
@property(nonatomic, readonly) CGFloat preferredHeight;
@end

@implementation VIMExpressProgressBarView

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        _steps = @[];
        _progress = 0.0;
    }
    return self;
}

- (BOOL)hasMilestoneLabels {
    for (VIMExpressOverlayStep *step in self.steps) {
        if (step.milestoneTitle.length > 0) return YES;
    }
    return NO;
}

- (CGFloat)preferredHeight {
    return self.hasMilestoneLabels ? 38.0 : 18.0;
}

- (void)setProgress:(double)progress {
    double clamped = MAX(0.0, MIN(1.0, progress));
    if (fabs(_progress - clamped) < 0.0005) return;
    _progress = clamped;
    self.needsDisplay = YES;
}

- (void)setSteps:(NSArray<VIMExpressOverlayStep *> *)steps {
    _steps = [steps copy] ?: @[];
    self.needsDisplay = YES;
}

- (NSAccessibilityRole)accessibilityRole {
    return NSAccessibilityProgressIndicatorRole;
}

- (id)accessibilityValue {
    return @(llround(self.progress * 100.0));
}

- (id)accessibilityMinValue {
    return @0;
}

- (id)accessibilityMaxValue {
    return @100;
}

- (double)resolvedAnchorForStepAtIndex:(NSUInteger)index {
    NSUInteger count = self.steps.count;
    if (index >= count) return 0.0;
    VIMExpressOverlayStep *step = self.steps[index];
    if (step.milestoneProgress >= 0.0) {
        return MAX(0.0, MIN(1.0, step.milestoneProgress));
    }
    return (count > 1) ? ((double)index / (double)(count - 1)) : 0.0;
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect b = self.bounds;
    if (b.size.width <= 16.0 || b.size.height <= 6.0) return;

    const CGFloat nodePad = 8.0;
    const CGFloat trackH = 6.0;
    const CGFloat trackX = nodePad;
    const CGFloat trackW = MAX(1.0, b.size.width - nodePad * 2.0);
    const CGFloat trackMidY = self.hasMilestoneLabels ? (b.size.height - 9.0) : floor(b.size.height * 0.5);
    const NSRect trackRect = NSMakeRect(trackX, trackMidY - trackH * 0.5, trackW, trackH);

    // 1. Background capsule track
    NSBezierPath *trackPath = [NSBezierPath bezierPathWithRoundedRect:trackRect xRadius:trackH * 0.5 yRadius:trackH * 0.5];
    [[NSColor.labelColor colorWithAlphaComponent:0.12] setFill];
    [trackPath fill];

    // 2. Active accent progress capsule fill
    double p = MAX(0.0, MIN(1.0, self.progress));
    if (p > 0.001) {
        CGFloat fillW = MAX(trackH, MIN(trackW, trackW * (CGFloat)p));
        NSRect fillRect = NSMakeRect(trackX, trackRect.origin.y, fillW, trackH);
        NSBezierPath *fillPath = [NSBezierPath bezierPathWithRoundedRect:fillRect xRadius:trackH * 0.5 yRadius:trackH * 0.5];
        [NSColor.controlAccentColor setFill];
        [fillPath fill];

        // Subtle specular top edge inside fill for crisp Apple Silicon Retina depth
        [NSGraphicsContext saveGraphicsState];
        [fillPath addClip];
        NSRect highlightRect = NSMakeRect(fillRect.origin.x, NSMaxY(fillRect) - 1.5, fillRect.size.width, 1.5);
        [[NSColor.whiteColor colorWithAlphaComponent:0.18] setFill];
        NSRectFillUsingOperation(highlightRect, NSCompositingOperationSourceOver);
        [NSGraphicsContext restoreGraphicsState];
    }

    // 3. Stage milestone nodes along the bar
    NSUInteger count = self.steps.count;
    if (count == 0) return;

    for (NSUInteger i = 0; i < count; i++) {
        VIMExpressOverlayStep *step = self.steps[i];
        double anchor = [self resolvedAnchorForStepAtIndex:i];
        CGFloat cx = trackX + trackW * (CGFloat)anchor;
        CGFloat cy = trackMidY;

        switch (step.status) {
            case VIMExpressStepStatusCompleted: {
                CGFloat ringD = 10.0;
                NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - ringD * 0.5, cy - ringD * 0.5, ringD, ringD)];
                [NSColor.controlAccentColor setFill];
                [ring fill];

                CGFloat dotD = 3.5;
                NSBezierPath *dot = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - dotD * 0.5, cy - dotD * 0.5, dotD, dotD)];
                [[NSColor.whiteColor colorWithAlphaComponent:0.85] setFill];
                [dot fill];
                break;
            }
            case VIMExpressStepStatusActive: {
                CGFloat haloD = 16.0;
                NSBezierPath *halo = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - haloD * 0.5, cy - haloD * 0.5, haloD, haloD)];
                [[NSColor.controlAccentColor colorWithAlphaComponent:0.26] setFill];
                [halo fill];

                CGFloat ringD = 11.5;
                NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - ringD * 0.5, cy - ringD * 0.5, ringD, ringD)];
                [NSColor.controlAccentColor setFill];
                [ring fill];

                CGFloat dotD = 4.5;
                NSBezierPath *dot = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - dotD * 0.5, cy - dotD * 0.5, dotD, dotD)];
                [NSColor.whiteColor setFill];
                [dot fill];
                break;
            }
            case VIMExpressStepStatusFailed: {
                CGFloat haloD = 16.0;
                NSBezierPath *halo = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - haloD * 0.5, cy - haloD * 0.5, haloD, haloD)];
                [[NSColor.systemRedColor colorWithAlphaComponent:0.26] setFill];
                [halo fill];

                CGFloat ringD = 11.5;
                NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - ringD * 0.5, cy - ringD * 0.5, ringD, ringD)];
                [NSColor.systemRedColor setFill];
                [ring fill];

                CGFloat dotD = 4.5;
                NSBezierPath *dot = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - dotD * 0.5, cy - dotD * 0.5, dotD, dotD)];
                [NSColor.whiteColor setFill];
                [dot fill];
                break;
            }
            case VIMExpressStepStatusPending:
            default: {
                CGFloat d = 9.0;
                NSBezierPath *circle = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - d * 0.5, cy - d * 0.5, d, d)];
                [[NSColor.controlBackgroundColor colorWithAlphaComponent:0.85] setFill];
                [circle fill];
                [[NSColor.secondaryLabelColor colorWithAlphaComponent:0.55] setStroke];
                circle.lineWidth = 1.5;
                [circle stroke];
                break;
            }
        }
    }

    // 4. Crisp short milestone labels directly below nodes (anti-collision clamped)
    if (!self.hasMilestoneLabels) return;

    NSDictionary<NSAttributedStringKey, id> *(^attrsForStep)(VIMExpressOverlayStep *) = ^NSDictionary *(VIMExpressOverlayStep *st) {
        BOOL active = (st.status == VIMExpressStepStatusActive);
        BOOL failed = (st.status == VIMExpressStepStatusFailed);
        BOOL done = (st.status == VIMExpressStepStatusCompleted);
        NSFont *font = [NSFont systemFontOfSize:10.5 weight:(active || failed) ? NSFontWeightSemibold : NSFontWeightRegular];
        NSColor *color = failed ? NSColor.systemRedColor
                       : active ? NSColor.labelColor
                       : done   ? NSColor.secondaryLabelColor
                                : [NSColor.secondaryLabelColor colorWithAlphaComponent:0.72];
        return @{NSFontAttributeName: font, NSForegroundColorAttributeName: color};
    };

    // Reserve right edge for the final milestone label first so interior labels never collide with it.
    CGFloat lastReservedLeft = b.size.width + 6.0;
    NSString *lastText = self.steps.lastObject.milestoneTitle;
    if (count > 1 && lastText.length > 0) {
        NSDictionary *lastAttrs = attrsForStep(self.steps.lastObject);
        NSSize lastSize = [lastText sizeWithAttributes:lastAttrs];
        CGFloat lastX = MAX(0.0, b.size.width - ceil(lastSize.width));
        [lastText drawAtPoint:NSMakePoint(lastX, 1.0) withAttributes:lastAttrs];
        lastReservedLeft = lastX;
    }

    CGFloat prevRight = -6.0;
    NSUInteger limit = (count > 1 && lastText.length > 0) ? (count - 1) : count;
    for (NSUInteger i = 0; i < limit; i++) {
        VIMExpressOverlayStep *step = self.steps[i];
        NSString *text = step.milestoneTitle;
        if (!text.length) continue;
        NSDictionary *attrs = attrsForStep(step);
        NSSize size = [text sizeWithAttributes:attrs];
        CGFloat w = ceil(size.width);
        double anchor = [self resolvedAnchorForStepAtIndex:i];
        CGFloat cx = trackX + trackW * (CGFloat)anchor;

        CGFloat drawX;
        if (i == 0 && anchor <= 0.05) {
            drawX = 0.0;
        } else {
            drawX = floor(cx - w * 0.5);
        }

        CGFloat minAllowedX = prevRight + 6.0;
        CGFloat maxAllowedX = lastReservedLeft - 6.0 - w;
        if (minAllowedX > maxAllowedX) {
            // Too narrow for this interior label without colliding — skip cleanly.
            continue;
        }
        drawX = MAX(minAllowedX, MIN(maxAllowedX, drawX));
        [text drawAtPoint:NSMakePoint(drawX, 1.0) withAttributes:attrs];
        prevRight = drawX + w;
    }
}

@end

@interface VIMExpressPreviewBezelView : NSView
@property(nonatomic, copy, nullable) void (^onClick)(void);
@property(nonatomic) BOOL clickable;
@end

@implementation VIMExpressPreviewBezelView
- (void)mouseDown:(NSEvent *)event {
    if (self.clickable && self.onClick) {
        self.onClick();
        return;
    }
    // Consume click so it cannot reach displayView underneath.
    (void)event;
}
@end

@interface VIMExpressOverlayView ()
@property(nonatomic, strong) VIMExpressPreviewBezelView *previewBezel;
@property(nonatomic, strong) NSView *rebootScrimView;
@property(nonatomic, strong) NSProgressIndicator *scrimSpinner;
@property(nonatomic, strong) NSTextField *scrimLabel;
@property(nonatomic, strong) NSView *previewPill;
@property(nonatomic, strong) NSImageView *previewPillIcon;
@property(nonatomic, strong) NSTextField *previewPillLabel;

@property(nonatomic, strong) NSView *statusContainer;
@property(nonatomic, strong) NSTextField *headingLabel;
@property(nonatomic, strong) NSTextField *statusLabel;
@property(nonatomic, strong) NSMutableArray<VIMExpressStepRowView *> *stepRows;
@property(nonatomic, strong) VIMExpressProgressBarView *progressBar;
@property(nonatomic, strong) NSTextField *metaLabel;

@property(nonatomic, strong) NSView *attentionCard;
@property(nonatomic, strong) NSImageView *attentionIcon;
@property(nonatomic, strong) NSTextField *attentionLabel;
@property(nonatomic, strong) NSButton *showLogButton;

@property(nonatomic, strong) NSBox *footerSeparator;
@property(nonatomic, strong) NSImageView *footerLockIcon;
@property(nonatomic, strong) NSTextField *footerLockLabel;
@property(nonatomic, strong) NSButton *takeOverButton;

@property(nonatomic, readwrite) NSRect previewSlotRect;
@end

@implementation VIMExpressOverlayView

- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.wantsLayer = YES;
        self.layer.backgroundColor = NSColor.clearColor.CGColor;
        _steps = @[];
        _stepRows = [NSMutableArray array];
        _headingText = VIMLocalized(@"express.overlay.heading.default", @"Setting up Windows");
        _statusText = @"";
        _scrimText = VIMLocalized(@"express.overlay.scrim.starting", @"Starting Windows…");
        _attentionText = @"";

        [self buildSubviews];
        [self updateAppearanceColors];
    }
    return self;
}

- (void)buildSubviews {
    // 1. Live preview bezel (transparent center revealing VIMMetalView below)
    self.previewBezel = [[VIMExpressPreviewBezelView alloc] initWithFrame:NSZeroRect];
    self.previewBezel.wantsLayer = YES;
    self.previewBezel.layer.backgroundColor = NSColor.clearColor.CGColor;
    self.previewBezel.layer.cornerRadius = 10.0;
    self.previewBezel.layer.borderWidth = 1.0;
    self.previewBezel.layer.masksToBounds = YES;
    __weak VIMExpressOverlayView *weakSelf = self;
    self.previewBezel.onClick = ^{
        if (weakSelf.onTakeOverManually) weakSelf.onTakeOverManually();
    };
    [self addSubview:self.previewBezel];

    // Opaque Reboot / Starting Scrim covering previewSlotRect (P1-1)
    self.rebootScrimView = [[NSView alloc] initWithFrame:NSZeroRect];
    self.rebootScrimView.wantsLayer = YES;
    self.rebootScrimView.layer.backgroundColor = [NSColor colorWithWhite:0.08 alpha:1.0].CGColor;
    self.rebootScrimView.hidden = YES;
    [self.previewBezel addSubview:self.rebootScrimView];

    self.scrimSpinner = [NSProgressIndicator new];
    self.scrimSpinner.style = NSProgressIndicatorStyleSpinning;
    self.scrimSpinner.controlSize = NSControlSizeRegular;
    self.scrimSpinner.indeterminate = YES;
    self.scrimSpinner.displayedWhenStopped = NO;
    self.scrimSpinner.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    [self.rebootScrimView addSubview:self.scrimSpinner];

    self.scrimLabel = [NSTextField labelWithString:self.scrimText];
    self.scrimLabel.font = [NSFont systemFontOfSize:14.0 weight:NSFontWeightMedium];
    self.scrimLabel.textColor = [NSColor colorWithWhite:0.92 alpha:1.0];
    self.scrimLabel.alignment = NSTextAlignmentCenter;
    self.scrimLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [self.rebootScrimView addSubview:self.scrimLabel];

    // Compact dark pill in top-left of preview bezel
    self.previewPill = [[NSView alloc] initWithFrame:NSZeroRect];
    self.previewPill.wantsLayer = YES;
    self.previewPill.layer.backgroundColor = [NSColor colorWithWhite:0.0 alpha:0.62].CGColor;
    self.previewPill.layer.cornerRadius = 10.0;
    [self.previewBezel addSubview:self.previewPill];

    self.previewPillIcon = [NSImageView new];
    self.previewPillIcon.image = [NSImage imageWithSystemSymbolName:@"lock.fill" accessibilityDescription:nil];
    self.previewPillIcon.contentTintColor = [NSColor colorWithWhite:0.95 alpha:0.92];
    [self.previewPill addSubview:self.previewPillIcon];

    self.previewPillLabel = [NSTextField labelWithString:VIMLocalized(@"express.overlay.preview-pill", @"Live Preview")];
    self.previewPillLabel.font = [NSFont systemFontOfSize:11.0 weight:NSFontWeightMedium];
    self.previewPillLabel.textColor = [NSColor colorWithWhite:0.96 alpha:0.95];
    [self.previewPill addSubview:self.previewPillLabel];

    // 2. Right/Bottom Status Panel (upgraded visual hierarchy for glanceable readability)
    self.statusContainer = [[NSView alloc] initWithFrame:NSZeroRect];
    [self addSubview:self.statusContainer];

    self.headingLabel = [NSTextField labelWithString:self.headingText];
    self.headingLabel.font = [NSFont systemFontOfSize:24.0 weight:NSFontWeightSemibold];
    self.headingLabel.textColor = NSColor.labelColor;
    self.headingLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    self.headingLabel.maximumNumberOfLines = 1;
    [self.statusContainer addSubview:self.headingLabel];

    self.statusLabel = [NSTextField wrappingLabelWithString:@""];
    self.statusLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightRegular];
    self.statusLabel.textColor = NSColor.secondaryLabelColor;
    self.statusLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    self.statusLabel.maximumNumberOfLines = 2;
    [self.statusContainer addSubview:self.statusLabel];

    self.progressBar = [[VIMExpressProgressBarView alloc] initWithFrame:NSZeroRect];
    [self.statusContainer addSubview:self.progressBar];

    self.metaLabel = [NSTextField labelWithString:@""];
    self.metaLabel.font = [NSFont monospacedDigitSystemFontOfSize:13.0 weight:NSFontWeightRegular];
    self.metaLabel.textColor = NSColor.secondaryLabelColor;
    self.metaLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [self.statusContainer addSubview:self.metaLabel];

    // Inline Stall / Error Card
    self.attentionCard = [[NSView alloc] initWithFrame:NSZeroRect];
    self.attentionCard.wantsLayer = YES;
    self.attentionCard.layer.cornerRadius = 10.0;
    self.attentionCard.layer.borderWidth = 1.0;
    self.attentionCard.hidden = YES;
    [self.statusContainer addSubview:self.attentionCard];

    self.attentionIcon = [NSImageView new];
    NSImage *warnImg = [NSImage imageWithSystemSymbolName:@"exclamationmark.triangle.fill" accessibilityDescription:nil];
    if (@available(macOS 12.0, *)) {
        warnImg = [warnImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:15.0 weight:NSFontWeightMedium]] ?: warnImg;
    }
    self.attentionIcon.image = warnImg;
    [self.attentionCard addSubview:self.attentionIcon];

    self.attentionLabel = [NSTextField wrappingLabelWithString:@""];
    self.attentionLabel.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightRegular];
    self.attentionLabel.textColor = NSColor.labelColor;
    self.attentionLabel.maximumNumberOfLines = 3;
    [self.attentionCard addSubview:self.attentionLabel];

    self.showLogButton = [NSButton buttonWithTitle:VIMLocalized(@"express.overlay.show-log", @"Show Log")
                                            target:self action:@selector(showLogClicked:)];
    self.showLogButton.bezelStyle = NSBezelStylePush;
    self.showLogButton.controlSize = NSControlSizeSmall;
    self.showLogButton.hidden = YES;
    [self.attentionCard addSubview:self.showLogButton];

    // 3. Footer Bar
    self.footerSeparator = [NSBox new];
    self.footerSeparator.boxType = NSBoxSeparator;
    [self addSubview:self.footerSeparator];

    self.footerLockIcon = [NSImageView new];
    NSImage *lockImg = [NSImage imageWithSystemSymbolName:@"lock.fill" accessibilityDescription:nil];
    if (@available(macOS 12.0, *)) {
        lockImg = [lockImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:13.0 weight:NSFontWeightMedium]] ?: lockImg;
    }
    self.footerLockIcon.image = lockImg;
    self.footerLockIcon.contentTintColor = NSColor.secondaryLabelColor;
    [self addSubview:self.footerLockIcon];

    self.footerLockLabel = [NSTextField labelWithString:VIMLocalized(@"express.overlay.footer-locked", @"Input locked during setup")];
    self.footerLockLabel.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightRegular];
    self.footerLockLabel.textColor = NSColor.secondaryLabelColor;
    self.footerLockLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [self addSubview:self.footerLockLabel];

    NSImage *handImg = [NSImage imageWithSystemSymbolName:@"hand.raised" accessibilityDescription:nil];
    if (@available(macOS 12.0, *)) {
        handImg = [handImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:13.5 weight:NSFontWeightMedium]] ?: handImg;
    }
    self.takeOverButton = [NSButton buttonWithTitle:VIMLocalized(@"express.overlay.take-over", @"Take Over Manually")
                                              image:handImg
                                             target:self action:@selector(takeOverClicked:)];
    self.takeOverButton.imagePosition = NSImageLeading;
    self.takeOverButton.imageHugsTitle = YES;
    self.takeOverButton.font = [NSFont systemFontOfSize:14.0 weight:NSFontWeightMedium];
    if (@available(macOS 26.0, *)) {
        self.takeOverButton.bezelStyle = NSBezelStyleGlass;
        self.takeOverButton.borderShape = NSControlBorderShapeCapsule;
        self.takeOverButton.controlSize = NSControlSizeExtraLarge;
        self.takeOverButton.tintProminence = NSTintProminenceAutomatic;
    } else {
        self.takeOverButton.bezelStyle = NSBezelStylePush;
        self.takeOverButton.controlSize = NSControlSizeLarge;
    }
    [self addSubview:self.takeOverButton];

    [self updateMetaLabel];
}

- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    [self updateAppearanceColors];
    self.progressBar.needsDisplay = YES;
}

- (void)updateTakeOverButtonAppearance {
    if (self.attentionVisible) {
        self.takeOverButton.bezelColor = self.attentionIsError ? NSColor.systemRedColor : NSColor.controlAccentColor;
        if (@available(macOS 26.0, *)) {
            self.takeOverButton.tintProminence = NSTintProminencePrimary;
        }
    } else {
        self.takeOverButton.bezelColor = nil;
        if (@available(macOS 26.0, *)) {
            self.takeOverButton.tintProminence = NSTintProminenceAutomatic;
        }
    }
}

- (void)updateAppearanceColors {
    [self.effectiveAppearance performAsCurrentDrawingAppearance:^{
        self.previewBezel.layer.borderColor = [NSColor.separatorColor colorWithAlphaComponent:0.55].CGColor;
        if (self.attentionIsError) {
            self.attentionCard.layer.backgroundColor = [NSColor.systemRedColor colorWithAlphaComponent:0.10].CGColor;
            self.attentionCard.layer.borderColor = [NSColor.systemRedColor colorWithAlphaComponent:0.45].CGColor;
            self.attentionIcon.contentTintColor = NSColor.systemRedColor;
        } else {
            self.attentionCard.layer.backgroundColor = [NSColor.systemOrangeColor colorWithAlphaComponent:0.10].CGColor;
            self.attentionCard.layer.borderColor = [NSColor.systemOrangeColor colorWithAlphaComponent:0.45].CGColor;
            self.attentionIcon.contentTintColor = NSColor.systemOrangeColor;
        }
    }];
    [self updateTakeOverButtonAppearance];
}

- (void)takeOverClicked:(id)sender {
    (void)sender;
    if (self.onTakeOverManually) self.onTakeOverManually();
}

- (void)showLogClicked:(id)sender {
    (void)sender;
    if (self.onShowLog) self.onShowLog();
}

- (void)mouseDown:(NSEvent *)event {
    // Absorb clicks outside controls so they never fall through to VIMMetalView.
    (void)event;
}

- (void)rightMouseDown:(NSEvent *)event { (void)event; }
- (void)otherMouseDown:(NSEvent *)event { (void)event; }
- (void)scrollWheel:(NSEvent *)event { (void)event; }

#pragma mark - Property Setters

- (void)setHeadingText:(NSString *)headingText {
    _headingText = [headingText copy] ?: @"";
    self.headingLabel.stringValue = _headingText;
}

- (void)setStatusText:(NSString *)statusText {
    _statusText = [statusText copy] ?: @"";
    self.statusLabel.stringValue = _statusText;
    self.needsLayout = YES;
}

- (void)setSteps:(NSArray<VIMExpressOverlayStep *> *)steps {
    _steps = [steps copy] ?: @[];
    while (self.stepRows.count < _steps.count) {
        VIMExpressStepRowView *row = [[VIMExpressStepRowView alloc] initWithFrame:NSZeroRect];
        [self.statusContainer addSubview:row];
        [self.stepRows addObject:row];
    }
    while (self.stepRows.count > _steps.count) {
        VIMExpressStepRowView *row = self.stepRows.lastObject;
        [row removeFromSuperview];
        [self.stepRows removeLastObject];
    }
    for (NSUInteger i = 0; i < _steps.count; i++) {
        [self.stepRows[i] applyStep:_steps[i]];
    }
    self.progressBar.steps = _steps;
    self.needsLayout = YES;
}

- (void)setProgress:(double)progress {
    double clamped = MAX(0.0, MIN(1.0, progress));
    if (fabs(_progress - clamped) < 0.0005) return;
    _progress = clamped;
    self.progressBar.progress = clamped;
    [self updateMetaLabel];
}

- (void)setElapsedSeconds:(NSTimeInterval)elapsedSeconds {
    NSTimeInterval clamped = MAX(0.0, elapsedSeconds);
    if ((NSInteger)floor(_elapsedSeconds) == (NSInteger)floor(clamped) && _elapsedSeconds > 0.0) return;
    _elapsedSeconds = clamped;
    [self updateMetaLabel];
}

- (void)updateMetaLabel {
    NSInteger pct = (NSInteger)llround(self.progress * 100.0);
    NSInteger secs = (NSInteger)floor(self.elapsedSeconds);
    NSInteger mins = secs / 60;
    NSInteger rem = secs % 60;
    NSString *elapsed = [NSString stringWithFormat:@"%02ld:%02ld", (long)mins, (long)rem];
    self.metaLabel.stringValue = [NSString stringWithFormat:VIMLocalized(@"express.overlay.progress-meta", @"%ld%% · Elapsed %@"), (long)pct, elapsed];
}

- (void)setScrimVisible:(BOOL)scrimVisible {
    if (_scrimVisible == scrimVisible) return;
    _scrimVisible = scrimVisible;
    self.rebootScrimView.hidden = !scrimVisible;
    self.previewPill.hidden = scrimVisible;
    if (scrimVisible) [self.scrimSpinner startAnimation:nil];
    else [self.scrimSpinner stopAnimation:nil];
}

- (void)setScrimText:(NSString *)scrimText {
    _scrimText = [scrimText copy] ?: @"";
    self.scrimLabel.stringValue = _scrimText;
}

- (void)setAttentionVisible:(BOOL)attentionVisible {
    if (_attentionVisible == attentionVisible) return;
    _attentionVisible = attentionVisible;
    self.attentionCard.hidden = !attentionVisible;
    self.previewBezel.clickable = attentionVisible;
    [self updateTakeOverButtonAppearance];
    self.needsLayout = YES;
}

- (void)setAttentionIsError:(BOOL)attentionIsError {
    if (_attentionIsError == attentionIsError) return;
    _attentionIsError = attentionIsError;
    [self updateAppearanceColors];
}

- (void)setAttentionText:(NSString *)attentionText {
    _attentionText = [attentionText copy] ?: @"";
    self.attentionLabel.stringValue = _attentionText;
    self.needsLayout = YES;
}

- (void)setShowLogButtonVisible:(BOOL)showLogButtonVisible {
    if (_showLogButtonVisible == showLogButtonVisible) return;
    _showLogButtonVisible = showLogButtonVisible;
    self.showLogButton.hidden = !showLogButtonVisible;
    self.needsLayout = YES;
}

#pragma mark - Layout

- (void)layout {
    [super layout];
    NSRect b = self.bounds;
    if (b.size.width <= 0 || b.size.height <= 0) return;

    BOOL wide = (b.size.width >= 820.0);
    CGFloat footerH = 64.0;
    CGFloat pad = wide ? 28.0 : 20.0;

    // Footer bar (bottom)
    self.footerSeparator.frame = NSMakeRect(0, footerH, b.size.width, 1.0);
    NSSize btnFit = self.takeOverButton.fittingSize;
    CGFloat btnW = MAX(176.0, ceil(btnFit.width) + 22.0);
    CGFloat btnH = MAX(40.0, ceil(btnFit.height));
    self.takeOverButton.frame = NSMakeRect(b.size.width - pad - btnW,
                                           floor((footerH - btnH) * 0.5), btnW, btnH);

    CGFloat lockIconSize = 15.0;
    self.footerLockIcon.frame = NSMakeRect(pad, floor((footerH - lockIconSize) * 0.5), lockIconSize, lockIconSize);
    CGFloat lockTextX = pad + lockIconSize + 8.0;
    CGFloat lockTextW = MAX(0, NSMinX(self.takeOverButton.frame) - 18.0 - lockTextX);
    self.footerLockLabel.frame = NSMakeRect(lockTextX, floor((footerH - 18.0) * 0.5), lockTextW, 18.0);

    // Main content area above footer
    NSRect content = NSMakeRect(pad, footerH + pad,
                                MAX(0, b.size.width - pad * 2.0),
                                MAX(0, b.size.height - footerH - pad * 2.0));

    self.headingLabel.font = [NSFont systemFontOfSize:(wide ? 24.0 : 21.0) weight:NSFontWeightSemibold];
    self.statusLabel.font = [NSFont systemFontOfSize:(wide ? 15.0 : 14.0) weight:NSFontWeightRegular];

    CGFloat wideGap = 32.0;
    CGFloat sw = wide ? MIN(430.0, MAX(330.0, floor(content.size.width * 0.40))) : content.size.width;

    CGFloat headingH = wide ? 30.0 : 26.0;
    CGFloat statusH = 0.0;
    if (self.statusText.length > 0) {
        NSSize stMeasured = [self.statusLabel.cell cellSizeForBounds:NSMakeRect(0, 0, MAX(120.0, sw), 64.0)];
        statusH = MIN(44.0, MAX(22.0, ceil(stMeasured.height) + 2.0));
    }
    CGFloat progressH = self.progressBar.preferredHeight;
    CGFloat metaH = 18.0;
    CGFloat attentionH = 0.0;
    if (self.attentionVisible) {
        CGFloat textAvail = MAX(100.0, sw - 48.0);
        NSSize measured = [self.attentionLabel.cell cellSizeForBounds:NSMakeRect(0, 0, textAvail, 120.0)];
        attentionH = MAX(46.0, ceil(measured.height) + 22.0 + (self.showLogButtonVisible ? 30.0 : 0.0));
    }

    CGFloat stepRowH = wide ? 32.0 : 27.0;
    CGFloat gapAfterHeading = 6.0;
    CGFloat gapBeforeSteps = wide ? 18.0 : 12.0;
    CGFloat gapBeforeProgress = wide ? 20.0 : 14.0;
    CGFloat gapBeforeMeta = wide ? 10.0 : 6.0;
    CGFloat gapBeforeAttention = 14.0;

    CGFloat (^computeTotalH)(void) = ^CGFloat {
        return headingH
            + (statusH > 0 ? gapAfterHeading + statusH : 0.0)
            + gapBeforeSteps
            + (CGFloat)self.stepRows.count * stepRowH
            + gapBeforeProgress
            + progressH
            + gapBeforeMeta
            + metaH
            + (attentionH > 0 ? gapBeforeAttention + attentionH : 0.0);
    };

    NSRect previewArea = NSZeroRect;
    NSRect statusArea = NSZeroRect;

    if (wide) {
        CGFloat previewW = MAX(220.0, content.size.width - sw - wideGap);
        previewArea = NSMakeRect(NSMinX(content), NSMinY(content), previewW, content.size.height);
        statusArea = NSMakeRect(NSMaxX(previewArea) + wideGap, NSMinY(content), sw, content.size.height);
    } else {
        CGFloat narrowGap = 16.0;
        CGFloat desiredStatusH = computeTotalH();
        CGFloat maxStatusH = MAX(220.0, content.size.height - 150.0 - narrowGap);
        if (desiredStatusH > maxStatusH) {
            stepRowH = 24.0;
            gapBeforeSteps = 10.0;
            gapBeforeProgress = 10.0;
            gapBeforeMeta = 5.0;
            gapBeforeAttention = 10.0;
            desiredStatusH = computeTotalH();
        }
        CGFloat statusBoxH = MIN(maxStatusH, desiredStatusH);
        CGFloat previewH = MAX(130.0, content.size.height - statusBoxH - narrowGap);
        statusArea = NSMakeRect(NSMinX(content), NSMinY(content), content.size.width, statusBoxH);
        previewArea = NSMakeRect(NSMinX(content), NSMaxY(statusArea) + narrowGap, content.size.width, previewH);
    }

    // Fit a 16:10 preview box nicely inside previewArea (VIMMetalView fits actual guest aspect inside it)
    CGFloat targetAspect = 16.0 / 10.0;
    CGFloat slotW = previewArea.size.width;
    CGFloat slotH = slotW / targetAspect;
    if (slotH > previewArea.size.height) {
        slotH = previewArea.size.height;
        slotW = slotH * targetAspect;
    }
    NSRect slot = NSIntegralRect(NSMakeRect(NSMidX(previewArea) - slotW * 0.5,
                                            NSMidY(previewArea) - slotH * 0.5,
                                            MAX(1.0, slotW), MAX(1.0, slotH)));
    self.previewBezel.frame = slot;

    // Reboot Scrim fills preview bezel 100%
    NSRect bezelBounds = self.previewBezel.bounds;
    self.rebootScrimView.frame = bezelBounds;
    CGFloat spinSize = 24.0;
    self.scrimSpinner.frame = NSMakeRect(floor((bezelBounds.size.width - spinSize) * 0.5),
                                         floor(bezelBounds.size.height * 0.5 + 6.0), spinSize, spinSize);
    self.scrimLabel.frame = NSMakeRect(16.0, floor(bezelBounds.size.height * 0.5 - 26.0),
                                       MAX(0, bezelBounds.size.width - 32.0), 22.0);

    // Preview pill in top-left of bezel so it never overlaps WinPE bottom-left step bar
    [self.previewPillLabel sizeToFit];
    CGFloat pillW = 8.0 + 11.0 + 5.0 + self.previewPillLabel.frame.size.width + 9.0;
    CGFloat pillH = 20.0;
    self.previewPill.frame = NSMakeRect(10.0, MAX(10.0, bezelBounds.size.height - pillH - 10.0), pillW, pillH);
    self.previewPillIcon.frame = NSMakeRect(8.0, 4.5, 11.0, 11.0);
    self.previewPillLabel.frame = NSMakeRect(24.0, 3.0, self.previewPillLabel.frame.size.width + 2.0, 14.0);
    self.previewPill.hidden = self.scrimVisible || (slot.size.width < 220.0 || slot.size.height < 140.0);

    // Compact vertical rhythm smoothly on short wide windows so nothing clips or overlaps
    if (computeTotalH() > statusArea.size.height) {
        stepRowH = 24.0;
        gapBeforeSteps = 10.0;
        gapBeforeProgress = 12.0;
        gapBeforeMeta = 5.0;
        gapBeforeAttention = 10.0;
    }

    CGFloat totalH = computeTotalH();
    CGFloat containerH = MIN(statusArea.size.height, totalH);
    CGFloat containerY = floor(NSMidY(statusArea) - containerH * 0.5);
    self.statusContainer.frame = NSMakeRect(statusArea.origin.x, containerY, sw, containerH);

    // Layout from top of statusContainer downward
    CGFloat y = containerH;
    y -= headingH;
    self.headingLabel.frame = NSMakeRect(0, y, sw, headingH);

    if (statusH > 0) {
        y -= (gapAfterHeading + statusH);
        self.statusLabel.hidden = NO;
        self.statusLabel.frame = NSMakeRect(0, y, sw, statusH);
    } else {
        self.statusLabel.hidden = YES;
    }

    y -= gapBeforeSteps;
    for (VIMExpressStepRowView *row in self.stepRows) {
        y -= stepRowH;
        row.frame = NSMakeRect(0, y, sw, stepRowH);
    }

    y -= (gapBeforeProgress + progressH);
    self.progressBar.frame = NSMakeRect(0, y, sw, progressH);

    y -= (gapBeforeMeta + metaH);
    self.metaLabel.frame = NSMakeRect(0, y, sw, metaH);

    if (self.attentionVisible && attentionH > 0) {
        y -= (gapBeforeAttention + attentionH);
        self.attentionCard.frame = NSMakeRect(0, MAX(0, y), sw, attentionH);
        CGFloat cardH = self.attentionCard.bounds.size.height;
        self.attentionIcon.frame = NSMakeRect(12.0, cardH - 27.0, 17.0, 17.0);
        CGFloat labelX = 36.0;
        CGFloat labelW = MAX(40.0, sw - labelX - 12.0);
        CGFloat labelBottom = self.showLogButtonVisible ? 36.0 : 10.0;
        self.attentionLabel.frame = NSMakeRect(labelX, labelBottom, labelW, MAX(18.0, cardH - labelBottom - 10.0));
        if (self.showLogButtonVisible) {
            [self.showLogButton sizeToFit];
            self.showLogButton.frame = NSMakeRect(labelX, 8.0, MAX(80.0, self.showLogButton.frame.size.width + 10.0), 22.0);
        }
    }

    // Notify VIMSession / VIMMetalView whenever previewSlotRect changes
    if (!NSEqualRects(self.previewSlotRect, slot)) {
        self.previewSlotRect = slot;
        if (self.onPreviewSlotRectChanged) {
            self.onPreviewSlotRectChanged(slot);
        }
    }
}

@end
