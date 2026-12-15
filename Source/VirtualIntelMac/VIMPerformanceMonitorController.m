#import "VIMPerformanceMonitorController.h"
#import "VIMAOTOptimizerController.h"
#import "VIMProcessHeatmapView.h"
#import "VIMGuestDiskScanner.h"
#import "VIMMachine.h"
#import "VIMMachineCollections.h"
#import "VIMSession.h"
#import "VIMLocalization.h"
#import "VIMCPUBackend.h"
#import "VIMGuestFamilies.h"
#import "VIMOSNaming.h"
#import "VIMAlerts.h"

#import <QuartzCore/QuartzCore.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <libproc.h>
#import <mach/mach_time.h>
#import <sys/resource.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>

#define kVIMPerfHistoryCap 60
static const uint64_t kVIMAOTDefaultBudgetBytes = 512ULL * 1024ULL * 1024ULL;

// Exact 72-byte on-disk header layout of HVDBTAOT (matches Source/HybridHypervisor/Sources/CEngine/aot_cache.c).
typedef struct {
    char     magic[8];
    uint32_t format_version;
    uint32_t header_bytes;
    uint64_t abi_hash;
    uint32_t index_buckets;
    uint32_t entry_count;
    uint32_t t2_entry_count;
    uint32_t pinned_entry_count;
    uint64_t index_offset;
    uint64_t payload_offset;
    uint64_t file_bytes;
    uint64_t payload_xxh64;
} VIMAotDiskHeader;

// Exact 16-byte on-disk header layout of HVPRIO01 priority page hash sidecar.
typedef struct {
    char     magic[8];
    uint32_t version;
    uint32_t count;
} VIMHvPrioDiskHeader;

_Static_assert(sizeof(VIMAotDiskHeader) == 72, "VIMAotDiskHeader must match 72-byte AotFileHeader");
_Static_assert(sizeof(VIMHvPrioDiskHeader) == 16, "VIMHvPrioDiskHeader must match 16-byte HVPRIO01 header");

#pragma mark - Helpers

static double VIMMachTicksToNanoseconds(uint64_t ticks) {
    static mach_timebase_info_data_t tb;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mach_timebase_info(&tb); });
    if (tb.denom == 0) return (double)ticks;
    return (double)ticks * ((double)tb.numer / (double)tb.denom);
}

static NSString *VIMFormatBytesCompact(uint64_t bytes) {
    double b = (double)bytes;
    if (b >= 1024.0 * 1024.0 * 1024.0) return [NSString stringWithFormat:@"%.2f GB", b / (1024.0 * 1024.0 * 1024.0)];
    if (b >= 1024.0 * 1024.0) return [NSString stringWithFormat:@"%.1f MB", b / (1024.0 * 1024.0)];
    if (b >= 1024.0) return [NSString stringWithFormat:@"%.0f KB", b / 1024.0];
    return [NSString stringWithFormat:@"%llu B", bytes];
}

static NSString *VIMFormatRateMBs(double bytesPerSec) {
    double mb = bytesPerSec / (1024.0 * 1024.0);
    if (mb >= 100.0) return [NSString stringWithFormat:@"%.0f MB/s", mb];
    if (mb >= 10.0) return [NSString stringWithFormat:@"%.1f MB/s", mb];
    if (mb >= 0.1) return [NSString stringWithFormat:@"%.2f MB/s", mb];
    double kb = bytesPerSec / 1024.0;
    if (kb >= 1.0) return [NSString stringWithFormat:@"%.0f KB/s", kb];
    return @"0.0 MB/s";
}

static NSString *VIMFormatCountWithCommas(uint64_t count) {
    static NSNumberFormatter *fmt = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        fmt = [[NSNumberFormatter alloc] init];
        fmt.numberStyle = NSNumberFormatterDecimalStyle;
        fmt.groupingSeparator = @",";
    });
    return [fmt stringFromNumber:@(count)] ?: [NSString stringWithFormat:@"%llu", count];
}

static NSString *VIMFormatUptime(NSTimeInterval seconds) {
    if (seconds < 0) seconds = 0;
    NSUInteger total = (NSUInteger)seconds;
    NSUInteger h = total / 3600;
    NSUInteger m = (total % 3600) / 60;
    NSUInteger s = total % 60;
    return [NSString stringWithFormat:@"%02lu:%02lu:%02lu", (unsigned long)h, (unsigned long)m, (unsigned long)s];
}

static NSString *VIMGuestFriendlyName(NSString *guest) {
    static NSDictionary<NSString *, NSString *> *map;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        map = @{
            @"winxp": @"Windows XP",
            @"vista": @"Windows Vista",
            @"win7": @"Windows 7",
            @"win8": @"Windows 8",
            @"win10": @"Windows 10",
            @"win11": @"Windows 11",
            @"win2022": @"Windows Server 2022",
        };
    });
    return map[guest ?: @""] ?: VIMOperatingSystemName(guest) ?: (guest ?: @"");
}

static BOOL VIMIsChineseLocale(void) {
    NSString *lang = NSLocale.preferredLanguages.firstObject ?: @"en";
    return [lang hasPrefix:@"zh"];
}

static NSString *VIMPerfText(NSString *en, NSString *zh) {
    return VIMIsChineseLocale() ? zh : en;
}

static NSString *VIMFormatTimeAgo(double epochSeconds) {
    if (epochSeconds <= 0.0) return @"";
    double delta = fmax(0.0, [NSDate date].timeIntervalSince1970 - epochSeconds);
    if (delta < 60.0) return VIMPerfText(@"just now", @"刚刚");
    if (delta < 3600.0) return [NSString stringWithFormat:VIMPerfText(@"%dm ago", @"%d 分钟前"), (int)(delta / 60.0)];
    if (delta < 86400.0) return [NSString stringWithFormat:VIMPerfText(@"%dh ago", @"%d 小时前"), (int)(delta / 3600.0)];
    return [NSString stringWithFormat:VIMPerfText(@"%dd ago", @"%d 天前"), (int)(delta / 86400.0)];
}

static NSTextField *VIMMakeLabel(NSString *text, CGFloat size, NSFontWeight weight, NSColor *color, BOOL monospacedDigits) {
    NSTextField *f = [NSTextField labelWithString:text ?: @""];
    f.translatesAutoresizingMaskIntoConstraints = NO;
    f.font = monospacedDigits ? [NSFont monospacedDigitSystemFontOfSize:size weight:weight]
                              : [NSFont systemFontOfSize:size weight:weight];
    f.textColor = color;
    f.lineBreakMode = NSLineBreakByTruncatingTail;
    f.maximumNumberOfLines = 1;
    [f setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    return f;
}

#pragma mark - Card Container View

@interface VIMPerfCardView : NSView
@property(nonatomic) CGFloat cornerRadius;
@end

@implementation VIMPerfCardView
- (instancetype)initWithFrame:(NSRect)frameRect {
    if ((self = [super initWithFrame:frameRect])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        self.wantsLayer = YES;
        _cornerRadius = 11.0;
    }
    return self;
}
- (BOOL)wantsUpdateLayer { return YES; }
- (void)updateLayer {
    BOOL dark = [self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]] == NSAppearanceNameDarkAqua;
    NSColor *fill = dark ? [NSColor colorWithWhite:1.0 alpha:0.055] : [NSColor colorWithWhite:1.0 alpha:0.78];
    NSColor *border = dark ? [NSColor colorWithWhite:1.0 alpha:0.11] : [NSColor colorWithWhite:0.0 alpha:0.09];
    self.layer.backgroundColor = fill.CGColor;
    self.layer.borderColor = border.CGColor;
    self.layer.borderWidth = 1.0;
    self.layer.cornerRadius = self.cornerRadius;
}
@end

#pragma mark - Capsule Progress Bar

@interface VIMPerfMeterView : NSView
@property(nonatomic) double fraction; // 0..1
@property(nonatomic, strong) NSColor *tintColor;
@end

@implementation VIMPerfMeterView
- (instancetype)initWithFrame:(NSRect)frameRect {
    if ((self = [super initWithFrame:frameRect])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _tintColor = NSColor.systemBlueColor;
    }
    return self;
}
- (void)setFraction:(double)fraction {
    double clamped = fmax(0.0, fmin(1.0, fraction));
    if (fabs(clamped - _fraction) < 0.002) return;
    _fraction = clamped;
    [self setNeedsDisplay:YES];
}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect b = self.bounds;
    if (NSWidth(b) < 4 || NSHeight(b) < 2) return;
    CGFloat r = NSHeight(b) * 0.5;
    NSBezierPath *track = [NSBezierPath bezierPathWithRoundedRect:b xRadius:r yRadius:r];
    [[NSColor.labelColor colorWithAlphaComponent:0.10] setFill];
    [track fill];
    if (_fraction > 0.004) {
        NSRect fillRect = NSMakeRect(b.origin.x, b.origin.y, fmax(NSHeight(b), NSWidth(b) * _fraction), NSHeight(b));
        NSBezierPath *bar = [NSBezierPath bezierPathWithRoundedRect:fillRect xRadius:r yRadius:r];
        [self.tintColor setFill];
        [bar fill];
    }
}
@end

#pragma mark - Rolling Area Sparkline Graph View

@interface VIMSparklineGraphView : NSView {
    double _primary[kVIMPerfHistoryCap];
    double _secondary[kVIMPerfHistoryCap];
    NSUInteger _count;
}
@property(nonatomic, strong) NSColor *primaryColor;
@property(nonatomic, strong, nullable) NSColor *secondaryColor;
@property(nonatomic) double fixedMaxValue; // > 0 locks Y axis; <= 0 auto-scales
@property(nonatomic) double minAutoMaxValue;
@property(nonatomic, copy) NSString *maxLabelFormat;
@end

@implementation VIMSparklineGraphView

- (instancetype)initWithFrame:(NSRect)frameRect {
    if ((self = [super initWithFrame:frameRect])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _primaryColor = NSColor.systemBlueColor;
        _fixedMaxValue = 100.0;
        _minAutoMaxValue = 1.0;
        _maxLabelFormat = @"%.0f%%";
    }
    return self;
}

- (void)pushPrimary:(double)p secondary:(double)s {
    if (_count < kVIMPerfHistoryCap) {
        _primary[_count] = fmax(0.0, p);
        _secondary[_count] = fmax(0.0, s);
        _count++;
    } else {
        memmove(_primary, _primary + 1, sizeof(double) * (kVIMPerfHistoryCap - 1));
        memmove(_secondary, _secondary + 1, sizeof(double) * (kVIMPerfHistoryCap - 1));
        _primary[kVIMPerfHistoryCap - 1] = fmax(0.0, p);
        _secondary[kVIMPerfHistoryCap - 1] = fmax(0.0, s);
    }
    [self setNeedsDisplay:YES];
}

- (void)resetHistory {
    _count = 0;
    memset(_primary, 0, sizeof(_primary));
    memset(_secondary, 0, sizeof(_secondary));
    [self setNeedsDisplay:YES];
}

- (double)resolvedMaxValue {
    if (_fixedMaxValue > 0.0) return _fixedMaxValue;
    double peak = _minAutoMaxValue;
    for (NSUInteger i = 0; i < _count; i++) {
        if (_primary[i] > peak) peak = _primary[i];
        if (self.secondaryColor && _secondary[i] > peak) peak = _secondary[i];
    }
    // Snap to a clean rounded ceiling for steady visual scaling.
    double mag = pow(10.0, floor(log10(fmax(peak, 0.001))));
    double norm = peak / mag;
    double nice = (norm <= 1.2) ? 1.2 : (norm <= 2.0 ? 2.0 : (norm <= 5.0 ? 5.0 : 10.0));
    return fmax(_minAutoMaxValue, nice * mag);
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect bounds = self.bounds;
    if (NSWidth(bounds) < 20 || NSHeight(bounds) < 16) return;

    BOOL dark = [self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]] == NSAppearanceNameDarkAqua;

    // Subtle plot background
    NSBezierPath *bg = [NSBezierPath bezierPathWithRoundedRect:bounds xRadius:6.0 yRadius:6.0];
    [(dark ? [NSColor colorWithWhite:0.0 alpha:0.22] : [NSColor colorWithWhite:0.0 alpha:0.032]) setFill];
    [bg fill];

    NSGraphicsContext *gc = NSGraphicsContext.currentContext;
    [gc saveGraphicsState];
    [bg addClip];

    NSRect plot = NSInsetRect(bounds, 4.0, 5.0);
    CGFloat w = NSWidth(plot);
    CGFloat h = NSHeight(plot);

    // Subtle dashed horizontal reference grid lines (25%, 50%, 75%)
    CGFloat dash[2] = {2.5, 3.5};
    NSColor *gridColor = [NSColor.labelColor colorWithAlphaComponent:dark ? 0.09 : 0.07];
    [gridColor setStroke];
    for (int i = 1; i <= 3; i++) {
        CGFloat y = floor(plot.origin.y + h * (i / 4.0)) + 0.5;
        NSBezierPath *gl = [NSBezierPath bezierPath];
        [gl setLineDash:dash count:2 phase:0];
        gl.lineWidth = 1.0;
        [gl moveToPoint:NSMakePoint(bounds.origin.x, y)];
        [gl lineToPoint:NSMakePoint(NSMaxX(bounds), y)];
        [gl stroke];
    }

    double maxVal = [self resolvedMaxValue];

    if (_count >= 2) {
        CGFloat stepX = w / (CGFloat)(kVIMPerfHistoryCap - 1);
        NSUInteger offset = kVIMPerfHistoryCap - _count;

        // Primary area fill + stroke
        NSBezierPath *line = [NSBezierPath bezierPath];
        line.lineWidth = 1.85;
        line.lineJoinStyle = NSLineJoinStyleRound;
        line.lineCapStyle = NSLineCapStyleRound;

        NSBezierPath *area = [NSBezierPath bezierPath];
        NSPoint firstPt = NSZeroPoint, lastPt = NSZeroPoint;
        for (NSUInteger i = 0; i < _count; i++) {
            CGFloat x = plot.origin.x + (CGFloat)(offset + i) * stepX;
            double frac = fmax(0.0, fmin(1.0, _primary[i] / maxVal));
            CGFloat y = plot.origin.y + (CGFloat)frac * h;
            NSPoint pt = NSMakePoint(x, y);
            if (i == 0) {
                firstPt = pt;
                [line moveToPoint:pt];
                [area moveToPoint:NSMakePoint(x, bounds.origin.y)];
                [area lineToPoint:pt];
            } else {
                [line lineToPoint:pt];
                [area lineToPoint:pt];
            }
            lastPt = pt;
        }
        [area lineToPoint:NSMakePoint(lastPt.x, bounds.origin.y)];
        [area closePath];

        NSGradient *grad = [[NSGradient alloc] initWithStartingColor:[self.primaryColor colorWithAlphaComponent:dark ? 0.30 : 0.22]
                                                         endingColor:[self.primaryColor colorWithAlphaComponent:0.01]];
        [grad drawInBezierPath:area angle:-90.0];

        [self.primaryColor setStroke];
        [line stroke];

        // Optional secondary series (e.g. System CPU or Disk Write)
        if (self.secondaryColor) {
            NSBezierPath *secLine = [NSBezierPath bezierPath];
            secLine.lineWidth = 1.3;
            secLine.lineJoinStyle = NSLineJoinStyleRound;
            secLine.lineCapStyle = NSLineCapStyleRound;
            for (NSUInteger i = 0; i < _count; i++) {
                CGFloat x = plot.origin.x + (CGFloat)(offset + i) * stepX;
                double frac = fmax(0.0, fmin(1.0, _secondary[i] / maxVal));
                CGFloat y = plot.origin.y + (CGFloat)frac * h;
                if (i == 0) [secLine moveToPoint:NSMakePoint(x, y)];
                else [secLine lineToPoint:NSMakePoint(x, y)];
            }
            [[self.secondaryColor colorWithAlphaComponent:0.85] setStroke];
            [secLine stroke];
        }

        // Live endpoint dot
        NSRect halo = NSMakeRect(lastPt.x - 4.5, lastPt.y - 4.5, 9.0, 9.0);
        [[self.primaryColor colorWithAlphaComponent:0.28] setFill];
        [[NSBezierPath bezierPathWithOvalInRect:halo] fill];
        NSRect dot = NSMakeRect(lastPt.x - 2.3, lastPt.y - 2.3, 4.6, 4.6);
        [self.primaryColor setFill];
        [[NSBezierPath bezierPathWithOvalInRect:dot] fill];
        (void)firstPt;
    }

    // Muted scale label in top-right corner
    if (self.maxLabelFormat.length) {
        NSString *scaleText = [NSString stringWithFormat:self.maxLabelFormat, maxVal];
        NSDictionary *attrs = @{
            NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:9.5 weight:NSFontWeightMedium],
            NSForegroundColorAttributeName: [NSColor.secondaryLabelColor colorWithAlphaComponent:0.75]
        };
        NSSize sz = [scaleText sizeWithAttributes:attrs];
        [scaleText drawAtPoint:NSMakePoint(NSMaxX(bounds) - sz.width - 5.0, NSMaxY(bounds) - sz.height - 2.0) withAttributes:attrs];
    }

    [gc restoreGraphicsState];
}

@end

#pragma mark - Status Dot View

@interface VIMStatusDotView : NSView
@property(nonatomic, strong) NSColor *dotColor;
@end

@implementation VIMStatusDotView
- (instancetype)initWithFrame:(NSRect)frameRect {
    if ((self = [super initWithFrame:frameRect])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _dotColor = NSColor.systemGrayColor;
    }
    return self;
}
- (void)setDotColor:(NSColor *)dotColor {
    _dotColor = dotColor;
    [self setNeedsDisplay:YES];
}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect halo = NSInsetRect(self.bounds, 0.5, 0.5);
    [[self.dotColor colorWithAlphaComponent:0.25] setFill];
    [[NSBezierPath bezierPathWithOvalInRect:halo] fill];
    NSRect core = NSInsetRect(self.bounds, 2.5, 2.5);
    [self.dotColor setFill];
    [[NSBezierPath bezierPathWithOvalInRect:core] fill];
}
@end

#pragma mark - Chart Card Widget

@interface VIMPerfChartCard : VIMPerfCardView
@property(nonatomic, strong) NSTextField *titleLabel;
@property(nonatomic, strong) NSTextField *legendLabel;
@property(nonatomic, strong) NSTextField *valueLabel;
@property(nonatomic, strong) NSTextField *detailLabel;
@property(nonatomic, strong) VIMSparklineGraphView *graphView;
- (instancetype)initWithTitle:(NSString *)title
                       symbol:(NSString *)symbolName
                 primaryColor:(NSColor *)primary
               secondaryColor:(nullable NSColor *)secondary
                   legendText:(nullable NSString *)legend;
@end

@implementation VIMPerfChartCard
- (instancetype)initWithTitle:(NSString *)title
                       symbol:(NSString *)symbolName
                 primaryColor:(NSColor *)primary
               secondaryColor:(nullable NSColor *)secondary
                   legendText:(nullable NSString *)legend {
    if ((self = [super initWithFrame:NSZeroRect])) {
        NSImageView *icon = [[NSImageView alloc] initWithFrame:NSZeroRect];
        icon.translatesAutoresizingMaskIntoConstraints = NO;
        NSImage *img = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:title];
        icon.image = img;
        icon.contentTintColor = primary;
        icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:12 weight:NSFontWeightSemibold];

        _titleLabel = VIMMakeLabel(title, 11.5, NSFontWeightSemibold, NSColor.secondaryLabelColor, NO);
        _legendLabel = VIMMakeLabel(legend ?: @"", 10.0, NSFontWeightMedium, NSColor.tertiaryLabelColor, NO);
        _legendLabel.alignment = NSTextAlignmentRight;
        [_legendLabel setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        if (legend.length && secondary) {
            NSMutableAttributedString *attr = [[NSMutableAttributedString alloc] initWithString:legend attributes:@{
                NSFontAttributeName: [NSFont systemFontOfSize:10.0 weight:NSFontWeightMedium],
                NSForegroundColorAttributeName: NSColor.secondaryLabelColor,
            }];
            NSRange r1 = [legend rangeOfString:@"●"];
            if (r1.location != NSNotFound) {
                [attr addAttribute:NSForegroundColorAttributeName value:primary range:r1];
                NSRange tail = NSMakeRange(NSMaxRange(r1), legend.length - NSMaxRange(r1));
                NSRange r2 = [legend rangeOfString:@"●" options:0 range:tail];
                if (r2.location != NSNotFound) {
                    [attr addAttribute:NSForegroundColorAttributeName value:secondary range:r2];
                }
            }
            _legendLabel.attributedStringValue = attr;
        }

        _valueLabel = VIMMakeLabel(@"—", 20.5, NSFontWeightBold, NSColor.labelColor, YES);
        _detailLabel = VIMMakeLabel(@"", 10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);
        [_valueLabel setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationVertical];
        [_detailLabel setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationVertical];

        _graphView = [[VIMSparklineGraphView alloc] initWithFrame:NSZeroRect];
        _graphView.primaryColor = primary;
        _graphView.secondaryColor = secondary;

        [self addSubview:icon];
        [self addSubview:_titleLabel];
        [self addSubview:_legendLabel];
        [self addSubview:_valueLabel];
        [self addSubview:_detailLabel];
        [self addSubview:_graphView];

        [NSLayoutConstraint activateConstraints:@[
            [icon.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [icon.topAnchor constraintEqualToAnchor:self.topAnchor constant:10],
            [icon.widthAnchor constraintEqualToConstant:15],
            [icon.heightAnchor constraintEqualToConstant:15],

            [_titleLabel.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:5],
            [_titleLabel.centerYAnchor constraintEqualToAnchor:icon.centerYAnchor],

            [_legendLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:_titleLabel.trailingAnchor constant:6],
            [_legendLabel.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],
            [_legendLabel.centerYAnchor constraintEqualToAnchor:icon.centerYAnchor],

            [_valueLabel.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [_valueLabel.topAnchor constraintEqualToAnchor:icon.bottomAnchor constant:2],
            [_valueLabel.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],

            [_detailLabel.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [_detailLabel.topAnchor constraintEqualToAnchor:_valueLabel.bottomAnchor constant:1],
            [_detailLabel.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],

            [_graphView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [_graphView.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],
            [_graphView.topAnchor constraintEqualToAnchor:_detailLabel.bottomAnchor constant:5],
            [_graphView.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-10],
            [_graphView.heightAnchor constraintGreaterThanOrEqualToConstant:52],
        ]];
    }
    return self;
}
@end

#pragma mark - Virtual Hard Disk (.exe) Browser Sheet

@interface VIMGuestDiskBrowserSheetController : NSWindowController <NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate>
@property(nonatomic, copy) NSString *diskPath;
@property(nonatomic, copy) NSString *diskFormat;
@property(nonatomic, copy) NSSet<NSString *> *existingLowercaseNames;
@property(nonatomic, copy, nullable) void (^onSelectNames)(NSArray<NSString *> *names);
@property(nonatomic, copy, nullable) void (^onFallbackHostBrowse)(void);

@property(nonatomic, strong) NSTextField *subtitleLabel;
@property(nonatomic, strong) NSSearchField *searchField;
@property(nonatomic, strong) NSSegmentedControl *scopeControl;
@property(nonatomic, strong) NSButton *rescanButton;
@property(nonatomic, strong) NSProgressIndicator *spinner;
@property(nonatomic, strong) NSTextField *overlayLabel;
@property(nonatomic, strong) NSTableView *tableView;
@property(nonatomic, strong) NSButton *addButton;

@property(nonatomic, strong) NSArray<NSDictionary<NSString *, id> *> *allItems;
@property(nonatomic, strong) NSArray<NSDictionary<NSString *, id> *> *filteredItems;
@property(nonatomic) uint32_t ntfsPartitions;
@property(nonatomic) double lastScanMs;
@property(nonatomic, copy) NSString *scanError;
@property(nonatomic) BOOL scanning;

- (instancetype)initWithDiskPath:(NSString *)diskPath
                      diskFormat:(nullable NSString *)diskFormat
          existingLowercaseNames:(NSSet<NSString *> *)existingNames;
- (void)startScanForceReload:(BOOL)forceReload;
@end

static NSMutableDictionary<NSString *, NSDictionary *> *VIMDiskScanCache(void) {
    static NSMutableDictionary<NSString *, NSDictionary *> *cache = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ cache = [NSMutableDictionary dictionary]; });
    return cache;
}

@implementation VIMGuestDiskBrowserSheetController

- (instancetype)initWithDiskPath:(NSString *)diskPath
                      diskFormat:(nullable NSString *)diskFormat
          existingLowercaseNames:(NSSet<NSString *> *)existingNames {
    NSWindow *sheet = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 680, 480)
                                                  styleMask:(NSWindowStyleMaskTitled |
                                                             NSWindowStyleMaskClosable |
                                                             NSWindowStyleMaskResizable)
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
    sheet.minSize = NSMakeSize(560, 380);
    sheet.releasedWhenClosed = NO;
    if ((self = [super initWithWindow:sheet])) {
        _diskPath = [diskPath copy] ?: @"";
        _diskFormat = [diskFormat copy] ?: @"";
        _existingLowercaseNames = [existingNames copy] ?: [NSSet set];
        _allItems = @[];
        _filteredItems = @[];
        [self buildSheetUI];
    }
    return self;
}

- (void)buildSheetUI {
    NSView *root = self.window.contentView;
    root.wantsLayer = YES;

    NSImageView *icon = [[NSImageView alloc] initWithFrame:NSZeroRect];
    icon.translatesAutoresizingMaskIntoConstraints = NO;
    icon.image = [NSImage imageWithSystemSymbolName:@"internaldrive.fill" accessibilityDescription:@"Disk"];
    icon.contentTintColor = NSColor.systemBlueColor;
    icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:18 weight:NSFontWeightSemibold];

    NSTextField *title = VIMMakeLabel(VIMPerfText(@"Browse Virtual Hard Disk (.exe)", @"浏览虚拟机硬盘 (.exe)"),
                                      14.5, NSFontWeightBold, NSColor.labelColor, NO);
    self.subtitleLabel = VIMMakeLabel(self.diskPath.lastPathComponent ?: @"",
                                      11.0, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);

    self.searchField = [[NSSearchField alloc] initWithFrame:NSZeroRect];
    self.searchField.translatesAutoresizingMaskIntoConstraints = NO;
    self.searchField.controlSize = NSControlSizeSmall;
    self.searchField.placeholderString = VIMPerfText(@"Search filename or C:\\ path…", @"搜索程序名或 C:\\ 路径…");
    self.searchField.delegate = self;

    self.scopeControl = [NSSegmentedControl segmentedControlWithLabels:@[
        VIMPerfText(@"Apps & Users", @"应用与用户"),
        VIMPerfText(@"All C:\\", @"全部 C:\\"),
    ]
                                                          trackingMode:NSSegmentSwitchTrackingSelectOne
                                                                target:self
                                                                action:@selector(scopeChanged:)];
    self.scopeControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.scopeControl.controlSize = NSControlSizeSmall;
    self.scopeControl.selectedSegment = 0;

    self.rescanButton = [NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"arrow.clockwise" accessibilityDescription:@"Rescan"]
                                           target:self
                                           action:@selector(rescanDisk:)];
    self.rescanButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.rescanButton.bezelStyle = NSBezelStyleRounded;
    self.rescanButton.controlSize = NSControlSizeSmall;
    self.rescanButton.toolTip = VIMPerfText(@"Rescan virtual disk NTFS $MFT", @"重新扫描虚拟机 NTFS 磁盘索引");

    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSZeroRect];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.hasVerticalScroller = YES;
    scroll.autohidesScrollers = YES;
    scroll.borderType = NSBezelBorder;

    self.tableView = [[NSTableView alloc] initWithFrame:NSZeroRect];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.rowHeight = 24.0;
    self.tableView.usesAlternatingRowBackgroundColors = YES;
    self.tableView.allowsMultipleSelection = YES;
    self.tableView.columnAutoresizingStyle = NSTableViewUniformColumnAutoresizingStyle;
    self.tableView.target = self;
    self.tableView.doubleAction = @selector(doubleClickRow:);
    if (@available(macOS 11.0, *)) {
        self.tableView.style = NSTableViewStylePlain;
    }

    NSTableColumn *colName = [[NSTableColumn alloc] initWithIdentifier:@"name"];
    colName.title = VIMPerfText(@"Executable", @"可执行文件");
    colName.width = 185; colName.minWidth = 120;
    [self.tableView addTableColumn:colName];

    NSTableColumn *colDir = [[NSTableColumn alloc] initWithIdentifier:@"dir"];
    colDir.title = VIMPerfText(@"VM Disk Path", @"虚拟机内路径");
    colDir.width = 300; colDir.minWidth = 160;
    [self.tableView addTableColumn:colDir];

    NSTableColumn *colSize = [[NSTableColumn alloc] initWithIdentifier:@"size"];
    colSize.title = VIMPerfText(@"Size", @"大小");
    colSize.width = 72; colSize.minWidth = 60; colSize.maxWidth = 90;
    [self.tableView addTableColumn:colSize];

    NSTableColumn *colState = [[NSTableColumn alloc] initWithIdentifier:@"state"];
    colState.title = VIMPerfText(@"Status", @"状态");
    colState.width = 78; colState.minWidth = 66; colState.maxWidth = 95;
    [self.tableView addTableColumn:colState];

    scroll.documentView = self.tableView;

    self.spinner = [[NSProgressIndicator alloc] initWithFrame:NSZeroRect];
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    self.spinner.style = NSProgressIndicatorStyleSpinning;
    self.spinner.controlSize = NSControlSizeRegular;
    self.spinner.displayedWhenStopped = NO;

    self.overlayLabel = VIMMakeLabel(@"", 12.0, NSFontWeightRegular, NSColor.secondaryLabelColor, NO);
    self.overlayLabel.alignment = NSTextAlignmentCenter;
    self.overlayLabel.maximumNumberOfLines = 3;

    NSButton *hostFallbackBtn = [NSButton buttonWithTitle:VIMPerfText(@"Browse Mac…", @"从 Mac 选取…")
                                                   target:self
                                                   action:@selector(fallbackHostBrowse:)];
    hostFallbackBtn.translatesAutoresizingMaskIntoConstraints = NO;
    hostFallbackBtn.bezelStyle = NSBezelStyleRounded;
    hostFallbackBtn.controlSize = NSControlSizeSmall;

    NSButton *cancelBtn = [NSButton buttonWithTitle:VIMPerfText(@"Cancel", @"取消")
                                             target:self
                                             action:@selector(cancelSheet:)];
    cancelBtn.translatesAutoresizingMaskIntoConstraints = NO;
    cancelBtn.bezelStyle = NSBezelStyleRounded;
    cancelBtn.keyEquivalent = @"\033";

    self.addButton = [NSButton buttonWithTitle:VIMPerfText(@"Add Selected", @"添加所选")
                                        target:self
                                        action:@selector(confirmSelection:)];
    self.addButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.addButton.bezelStyle = NSBezelStyleRounded;
    self.addButton.keyEquivalent = @"\r";
    self.addButton.enabled = NO;

    [root addSubview:icon];
    [root addSubview:title];
    [root addSubview:self.subtitleLabel];
    [root addSubview:self.searchField];
    [root addSubview:self.scopeControl];
    [root addSubview:self.rescanButton];
    [root addSubview:scroll];
    [root addSubview:self.spinner];
    [root addSubview:self.overlayLabel];
    [root addSubview:hostFallbackBtn];
    [root addSubview:cancelBtn];
    [root addSubview:self.addButton];

    [NSLayoutConstraint activateConstraints:@[
        [icon.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [icon.topAnchor constraintEqualToAnchor:root.topAnchor constant:14],
        [icon.widthAnchor constraintEqualToConstant:24],
        [icon.heightAnchor constraintEqualToConstant:24],

        [title.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:8],
        [title.topAnchor constraintEqualToAnchor:root.topAnchor constant:11],
        [title.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],

        [self.subtitleLabel.leadingAnchor constraintEqualToAnchor:title.leadingAnchor],
        [self.subtitleLabel.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:1],
        [self.subtitleLabel.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],

        [self.searchField.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [self.searchField.topAnchor constraintEqualToAnchor:self.subtitleLabel.bottomAnchor constant:10],
        [self.searchField.trailingAnchor constraintEqualToAnchor:self.scopeControl.leadingAnchor constant:-8],

        [self.scopeControl.trailingAnchor constraintEqualToAnchor:self.rescanButton.leadingAnchor constant:-6],
        [self.scopeControl.centerYAnchor constraintEqualToAnchor:self.searchField.centerYAnchor],

        [self.rescanButton.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],
        [self.rescanButton.centerYAnchor constraintEqualToAnchor:self.searchField.centerYAnchor],

        [scroll.topAnchor constraintEqualToAnchor:self.searchField.bottomAnchor constant:8],
        [scroll.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [scroll.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],
        [scroll.bottomAnchor constraintEqualToAnchor:self.addButton.topAnchor constant:-12],

        [self.spinner.centerXAnchor constraintEqualToAnchor:scroll.centerXAnchor],
        [self.spinner.centerYAnchor constraintEqualToAnchor:scroll.centerYAnchor constant:-14],

        [self.overlayLabel.centerXAnchor constraintEqualToAnchor:scroll.centerXAnchor],
        [self.overlayLabel.centerYAnchor constraintEqualToAnchor:scroll.centerYAnchor constant:16],
        [self.overlayLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:scroll.leadingAnchor constant:24],
        [self.overlayLabel.trailingAnchor constraintLessThanOrEqualToAnchor:scroll.trailingAnchor constant:-24],

        [hostFallbackBtn.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [hostFallbackBtn.centerYAnchor constraintEqualToAnchor:self.addButton.centerYAnchor],

        [self.addButton.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],
        [self.addButton.bottomAnchor constraintEqualToAnchor:root.bottomAnchor constant:-14],

        [cancelBtn.trailingAnchor constraintEqualToAnchor:self.addButton.leadingAnchor constant:-8],
        [cancelBtn.centerYAnchor constraintEqualToAnchor:self.addButton.centerYAnchor],
    ]];
}

- (void)startScanForceReload:(BOOL)forceReload {
    if (!self.diskPath.length) {
        self.allItems = @[];
        self.scanError = VIMPerfText(@"No virtual disk configured for this VM.", @"该虚拟机未配置虚拟硬盘。");
        [self applyFilter];
        return;
    }

    if (!forceReload) {
        NSDictionary *cached = VIMDiskScanCache()[self.diskPath];
        if (cached) {
            self.allItems = cached[@"items"] ?: @[];
            self.ntfsPartitions = [cached[@"partitions"] unsignedIntValue];
            self.lastScanMs = [cached[@"ms"] doubleValue];
            self.scanError = cached[@"error"] ?: @"";
            [self applyFilter];
            return;
        }
    }

    self.scanning = YES;
    self.scanError = @"";
    self.rescanButton.enabled = NO;
    [self.spinner startAnimation:nil];
    self.overlayLabel.stringValue = VIMPerfText(@"Scanning virtual disk NTFS $MFT…", @"正在只读扫描虚拟机硬盘 NTFS 索引…");
    self.overlayLabel.hidden = NO;

    NSString *path = [self.diskPath copy];
    NSString *fmt = [self.diskFormat copy];
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        double t0 = CACurrentMediaTime();
        VIMGuestExeList list;
        memset(&list, 0, sizeof(list));
        bool ok = vim_scan_guest_disk_exes(path.fileSystemRepresentation,
                                           fmt.length ? fmt.UTF8String : NULL,
                                           &list);
        double elapsedMs = (CACurrentMediaTime() - t0) * 1000.0;

        NSMutableArray<NSDictionary<NSString *, id> *> *items = [NSMutableArray arrayWithCapacity:list.count];
        NSString *errStr = @"";
        uint32_t parts = list.ntfs_partitions_scanned;
        if (ok) {
            for (size_t i = 0; i < list.count; i++) {
                VIMGuestExeEntry *e = &list.items[i];
                NSString *name = e->name ? @(e->name) : @"";
                NSString *dir = e->directory ? @(e->directory) : @"C:\\";
                if (!name.length) continue;
                [items addObject:@{
                    @"name": name,
                    @"nameLower": name.lowercaseString,
                    @"dir": dir,
                    @"dirLower": dir.lowercaseString,
                    @"size": @(e->size),
                    @"isSystem": @(e->is_system),
                }];
            }
            [items sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
                BOOL sa = [a[@"isSystem"] boolValue];
                BOOL sb = [b[@"isSystem"] boolValue];
                if (sa != sb) return sa ? NSOrderedDescending : NSOrderedAscending;
                NSComparisonResult r = [a[@"nameLower"] compare:b[@"nameLower"]];
                if (r != NSOrderedSame) return r;
                return [a[@"dirLower"] compare:b[@"dirLower"]];
            }];
            if (parts == 0 && items.count == 0) {
                errStr = VIMPerfText(@"No NTFS partitions found in this virtual disk (Linux/macOS guests can type names directly or use Browse Mac…).",
                                     @"未在该虚拟硬盘中检测到 NTFS 分区（非 Windows 磁盘可直接输入文件名或点击“从 Mac 选取…”）。");
            }
        } else {
            errStr = list.error[0] ? @(list.error) : VIMPerfText(@"Unable to read virtual disk image.", @"无法读取虚拟硬盘镜像。");
        }
        vim_free_guest_exe_list(&list);

        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            s.scanning = NO;
            s.rescanButton.enabled = YES;
            [s.spinner stopAnimation:nil];
            s.allItems = items;
            s.ntfsPartitions = parts;
            s.lastScanMs = elapsedMs;
            s.scanError = errStr;
            if (ok && parts > 0) {
                VIMDiskScanCache()[path] = @{
                    @"items": items,
                    @"partitions": @(parts),
                    @"ms": @(elapsedMs),
                    @"error": errStr,
                };
            }
            [s applyFilter];
        });
    });
}

- (void)applyFilter {
    NSString *q = [[self.searchField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString] ?: @"";
    BOOL appsOnly = (self.scopeControl.selectedSegment == 0);

    NSUInteger nonSysCount = 0;
    NSMutableArray<NSDictionary<NSString *, id> *> *out = [NSMutableArray array];
    for (NSDictionary *item in self.allItems) {
        BOOL isSys = [item[@"isSystem"] boolValue];
        if (!isSys) nonSysCount++;
        if (appsOnly && isSys && q.length == 0) continue;
        if (appsOnly && isSys && q.length > 0) continue;
        if (q.length > 0) {
            if ([item[@"nameLower"] rangeOfString:q].location == NSNotFound &&
                [item[@"dirLower"] rangeOfString:q].location == NSNotFound) {
                continue;
            }
        }
        [out addObject:item];
    }
    self.filteredItems = out;
    [self.tableView reloadData];
    [self updateSelectionButton];

    NSString *diskName = self.diskPath.lastPathComponent ?: @"";
    if (self.allItems.count > 0) {
        self.subtitleLabel.stringValue = [NSString stringWithFormat:
            VIMPerfText(@"%@ · %lu apps / %lu total .exe (%.0f ms, read-only NTFS)",
                        @"%@ · %lu 个应用 / 共 %lu 个 .exe（%.0f ms，只读扫描 NTFS）"),
            diskName, (unsigned long)nonSysCount, (unsigned long)self.allItems.count, self.lastScanMs];
    } else {
        self.subtitleLabel.stringValue = diskName;
    }

    if (self.scanning) {
        self.overlayLabel.hidden = NO;
    } else if (self.scanError.length) {
        self.overlayLabel.stringValue = self.scanError;
        self.overlayLabel.hidden = NO;
    } else if (self.filteredItems.count == 0) {
        self.overlayLabel.stringValue = appsOnly
            ? VIMPerfText(@"No matching apps found — try switching to “All C:\\”.",
                          @"未找到匹配的应用 —— 可切换至“全部 C:\\”查看系统目录。")
            : VIMPerfText(@"No matching .exe files found.", @"未找到匹配的 .exe 文件。");
        self.overlayLabel.hidden = NO;
    } else {
        self.overlayLabel.hidden = YES;
    }
}

- (void)updateSelectionButton {
    NSUInteger cnt = self.tableView.selectedRowIndexes.count;
    self.addButton.enabled = (cnt > 0);
    self.addButton.title = cnt > 0
        ? [NSString stringWithFormat:VIMPerfText(@"Add Selected (%lu)", @"添加所选 (%lu)"), (unsigned long)cnt]
        : VIMPerfText(@"Add Selected", @"添加所选");
}

- (void)scopeChanged:(id)sender {
    (void)sender;
    [self applyFilter];
}

- (void)rescanDisk:(id)sender {
    (void)sender;
    [self startScanForceReload:YES];
}

- (void)controlTextDidChange:(NSNotification *)obj {
    if (obj.object == self.searchField) {
        [self applyFilter];
    }
}

- (void)doubleClickRow:(id)sender {
    (void)sender;
    if (self.tableView.clickedRow >= 0 && (NSUInteger)self.tableView.clickedRow < self.filteredItems.count) {
        NSString *name = self.filteredItems[(NSUInteger)self.tableView.clickedRow][@"name"];
        if (name.length && self.onSelectNames) {
            self.onSelectNames(@[name]);
        }
        [self endSheetWithCode:NSModalResponseOK];
    }
}

- (void)confirmSelection:(id)sender {
    (void)sender;
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    [self.tableView.selectedRowIndexes enumerateIndexesUsingBlock:^(NSUInteger idx, BOOL *stop) {
        (void)stop;
        if (idx < self.filteredItems.count) {
            NSString *n = self.filteredItems[idx][@"name"];
            if (n.length) [names addObject:n];
        }
    }];
    if (names.count && self.onSelectNames) {
        self.onSelectNames(names);
    }
    [self endSheetWithCode:NSModalResponseOK];
}

- (void)cancelSheet:(id)sender {
    (void)sender;
    [self endSheetWithCode:NSModalResponseCancel];
}

- (void)fallbackHostBrowse:(id)sender {
    (void)sender;
    void (^cb)(void) = self.onFallbackHostBrowse;
    [self endSheetWithCode:NSModalResponseAbort];
    if (cb) {
        dispatch_async(dispatch_get_main_queue(), cb);
    }
}

- (void)endSheetWithCode:(NSModalResponse)code {
    NSWindow *parent = self.window.sheetParent;
    if (parent) {
        [parent endSheet:self.window returnCode:code];
    } else {
        [self.window orderOut:nil];
    }
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    (void)tableView;
    return (NSInteger)self.filteredItems.count;
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification {
    (void)notification;
    [self updateSelectionButton];
}

- (nullable NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(nullable NSTableColumn *)tableColumn row:(NSInteger)row {
    (void)tableView;
    if (row < 0 || (NSUInteger)row >= self.filteredItems.count) return nil;
    NSDictionary *item = self.filteredItems[(NSUInteger)row];
    NSString *cid = tableColumn.identifier;
    BOOL alreadyAdded = [self.existingLowercaseNames containsObject:item[@"nameLower"]];

    if ([cid isEqualToString:@"name"]) {
        NSTableCellView *cell = [[NSTableCellView alloc] initWithFrame:NSZeroRect];
        NSImageView *iv = [[NSImageView alloc] initWithFrame:NSZeroRect];
        iv.translatesAutoresizingMaskIntoConstraints = NO;
        iv.image = [NSImage imageWithSystemSymbolName:alreadyAdded ? @"checkmark.circle.fill" : @"app.fill" accessibilityDescription:nil];
        iv.contentTintColor = alreadyAdded ? NSColor.systemGreenColor
            : ([item[@"isSystem"] boolValue] ? NSColor.secondaryLabelColor : NSColor.systemOrangeColor);
        iv.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:11 weight:NSFontWeightMedium];
        NSTextField *lbl = VIMMakeLabel(item[@"name"], 11.5, NSFontWeightMedium, NSColor.labelColor, NO);
        lbl.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightMedium];
        [cell addSubview:iv];
        [cell addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [iv.leadingAnchor constraintEqualToAnchor:cell.leadingAnchor constant:4],
            [iv.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
            [iv.widthAnchor constraintEqualToConstant:14],
            [iv.heightAnchor constraintEqualToConstant:14],
            [lbl.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:5],
            [lbl.trailingAnchor constraintEqualToAnchor:cell.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
        ]];
        return cell;
    }

    if ([cid isEqualToString:@"dir"]) {
        NSTextField *lbl = VIMMakeLabel(item[@"dir"], 10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, NO);
        lbl.font = [NSFont monospacedSystemFontOfSize:10.5 weight:NSFontWeightRegular];
        lbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:4],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"size"]) {
        uint64_t sz = [item[@"size"] unsignedLongLongValue];
        NSTextField *lbl = VIMMakeLabel(sz > 0 ? VIMFormatBytesCompact(sz) : @"—", 10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);
        lbl.alignment = NSTextAlignmentRight;
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:4],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-6],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"state"]) {
        NSTextField *lbl = VIMMakeLabel(alreadyAdded ? VIMPerfText(@"Added ✓", @"已添加 ✓") : @"",
                                        10.5, NSFontWeightSemibold, NSColor.systemGreenColor, NO);
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:4],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }
    return nil;
}

@end

#pragma mark - Performance Monitor Controller

@interface VIMPerformanceMonitorController () <NSWindowDelegate, NSTableViewDataSource, NSTableViewDelegate, NSTextFieldDelegate, NSSearchFieldDelegate>
@property(nonatomic, strong, readwrite) VIMMachine *machine;
@property(nonatomic, strong) NSTimer *sampleTimer;
@property(nonatomic) NSTimeInterval sampleInterval;
@property(nonatomic) BOOL paused;
@property(nonatomic) BOOL floatingOnTop;

// Header views
@property(nonatomic, strong) VIMStatusDotView *statusDot;
@property(nonatomic, strong) NSTextField *vmTitleLabel;
@property(nonatomic, strong) NSTextField *vmMetaLabel;
@property(nonatomic, strong) NSSegmentedControl *rateControl;
@property(nonatomic, strong) NSButton *pauseButton;
@property(nonatomic, strong) NSButton *pinButton;

// 2x2 live chart cards
@property(nonatomic, strong) VIMPerfChartCard *cpuCard;
@property(nonatomic, strong) VIMPerfChartCard *memCard;
@property(nonatomic, strong) VIMPerfChartCard *gpuCard;
@property(nonatomic, strong) VIMPerfChartCard *ioCard;

// Optimization Engine KPI strip
@property(nonatomic, strong) NSTextField *optBadgeLabel;
@property(nonatomic, strong) NSSegmentedControl *liveTierControl;
@property(nonatomic, strong) NSSegmentedControl *liveTierScopeControl;
@property(nonatomic, strong) NSButton *upgradeAllT2ToT3Button;
@property(nonatomic, strong) NSButton *clearAOTButton;
@property(nonatomic, copy) NSDictionary<NSString *, id> *lastLiveHVDBTStatus;
@property(nonatomic) NSInteger lastLiveActiveMaxTier;
@property(nonatomic, copy) NSString *lastLiveTierScope;
@property(nonatomic, strong) NSTextField *kpiEngineValue;
@property(nonatomic, strong) NSTextField *kpiEngineSub;
@property(nonatomic, strong) NSTextField *kpiAOTValue;
@property(nonatomic, strong) NSTextField *kpiAOTSub;
@property(nonatomic, strong) VIMPerfMeterView *kpiAOTMeter;
@property(nonatomic, strong) NSTextField *kpiTier2Value;
@property(nonatomic, strong) NSTextField *kpiTier2Sub;
@property(nonatomic, strong) NSView *kpiTier3Tile;
@property(nonatomic, strong) NSTextField *kpiTier3Value;
@property(nonatomic, strong) NSTextField *kpiTier3Sub;
@property(nonatomic, strong) NSTextField *kpiCacheValue;
@property(nonatomic, strong) NSTextField *kpiCacheSub;
@property(nonatomic, strong) NSTextField *kpiPowerValue;
@property(nonatomic, strong) NSTextField *kpiPowerSub;

// Bottom 2-tab switcher (Tab 0: Live Guest Processes, Tab 1: Priority Executables)
@property(nonatomic, strong) NSImageView *bottomIcon;
@property(nonatomic, strong) NSSegmentedControl *bottomTabControl;
@property(nonatomic, strong) NSTextField *bottomSummaryBadge;
@property(nonatomic) BOOL userSelectedTab;

@property(nonatomic, strong) NSView *liveProcessesContainer;
@property(nonatomic, strong) NSSegmentedControl *procViewModeControl;
@property(nonatomic, strong) NSSegmentedControl *heatmapSizeControl;
@property(nonatomic, strong) NSSearchField *procSearchField;
@property(nonatomic, strong) NSTextField *procSourceLabel;
@property(nonatomic, strong) NSButton *procRefreshButton;
@property(nonatomic, strong) NSView *heatmapContainer;
@property(nonatomic, strong) NSTextField *heatmapLegendLabel;
@property(nonatomic, strong) VIMProcessHeatmapView *heatmapView;
@property(nonatomic, strong) NSTextField *heatmapSelectedLabel;
@property(nonatomic, strong) NSButton *heatmapBoostButton;
@property(nonatomic, copy, nullable) NSString *selectedHeatmapProcessName;
@property(nonatomic, strong) NSScrollView *procScrollView;
@property(nonatomic, strong) NSTableView *procTableView;
@property(nonatomic, strong) NSTextField *emptyProcLabel;
@property(nonatomic, strong) NSArray<NSDictionary<NSString *, id> *> *rawGuestProcesses;
@property(nonatomic, strong) NSArray<NSDictionary<NSString *, id> *> *filteredGuestProcesses;
@property(nonatomic, copy) NSString *lastAppInfoPublishTime;
@property(nonatomic) BOOL lastToolsConnected;
@property(nonatomic) BOOL lastIsHVDBT;
@property(nonatomic) BOOL lastHVDBTTakenOverForTable;

@property(nonatomic, strong) NSView *priorityListContainer;
@property(nonatomic, copy) NSArray<NSDictionary *> *prioritySnapshot;
@property(nonatomic, strong) NSMutableArray<NSDictionary<NSString *, id> *> *priorityEntries;
@property(nonatomic, strong) NSTextField *addExeField;
@property(nonatomic, strong) NSButton *addExeButton;
@property(nonatomic, strong) NSButton *browseExeButton;
@property(nonatomic, strong) NSButton *restoreDefaultsButton;
@property(nonatomic, strong) NSTableView *exeTableView;
@property(nonatomic, strong) NSTextField *emptyTableLabel;
@property(nonatomic, strong) VIMPerfCardView *tier3PanelView;
@property(nonatomic, strong) NSButton *tier3AutoCheckbox;
@property(nonatomic, strong) NSTextField *tier3StatusLabel;
@property(nonatomic, strong) VIMPerfMeterView *tier3ProgressMeter;
@property(nonatomic, strong) NSButton *tier3ActionButton;
@property(nonatomic, copy) NSString *launchedPriorityEnvString;
@property(nonatomic) BOOL lastRunningState;
@property(nonatomic, strong, nullable) VIMGuestDiskBrowserSheetController *diskBrowserSheet;
@property(nonatomic, copy) NSDictionary<NSString *, id> *lastSnapshot;

// Sampling state (delta computation)
@property(nonatomic) pid_t lastPID;
@property(nonatomic) BOOL hasPrevRusage;
@property(nonatomic) double prevWallTime;
@property(nonatomic) uint64_t prevUserTicks;
@property(nonatomic) uint64_t prevSysTicks;
@property(nonatomic) uint64_t prevDiskReadBytes;
@property(nonatomic) uint64_t prevDiskWriteBytes;
@property(nonatomic) uint64_t prevEnergyNj;
@property(nonatomic) uint64_t prevWakeups;
@property(nonatomic) uint64_t prevInsns;
@property(nonatomic) uint64_t prevCycles;

// Async QMP blockstats state
@property(nonatomic) NSUInteger tickCounter;
@property(nonatomic) BOOL blockStatsInFlight;
@property(nonatomic) BOOL hasPrevBlockStats;
@property(nonatomic) double prevBlockStatsTime;
@property(nonatomic) uint64_t prevBlockRdBytes;
@property(nonatomic) uint64_t prevBlockWrBytes;
@property(nonatomic) uint64_t prevBlockRdOps;
@property(nonatomic) uint64_t prevBlockWrOps;
@property(nonatomic) double qmpReadBps;
@property(nonatomic) double qmpWriteBps;
@property(nonatomic) double qmpIOPS;
@property(nonatomic) BOOL qmpBlockStatsFresh;

// Incremental session.log & AOT cache reader state
@property(nonatomic, copy) NSString *trackedLogPath;
@property(nonatomic) unsigned long long trackedLogOffset;
@property(nonatomic) BOOL hvdbtTakenOver;
@property(nonatomic, strong) NSMutableSet<NSNumber *> *hvdbtJoinedCPUs;
@property(nonatomic) uint64_t hvdbtRingEvictions;
@property(nonatomic) uint64_t hvdbtLastSlotCCUsed;
@property(nonatomic) uint64_t hvdbtLastSlotCCCap;
@property(nonatomic) uint64_t hvdbtLastSlotBlkUsed;
@property(nonatomic) uint64_t hvdbtLastSlotBlkCap;
@property(nonatomic) uint64_t hvdbtPrioLoaded;
@property(nonatomic) uint64_t hvdbtPrioMatched;
@property(nonatomic) uint64_t hvdbtPrioPromoted;
@property(nonatomic) uint64_t hvdbtPrioPinned;
@property(nonatomic) uint64_t hvdbtPrioMatchedExes;
@property(nonatomic) uint64_t gpuPipelineCompiles;
@property(nonatomic) uint64_t gpuLastCompileMs;
@property(nonatomic) BOOL gpuSVGA3DReady;
@property(nonatomic) BOOL gpuZeroCopyEnabled;

@property(nonatomic) time_t lastAOTMTime;
@property(nonatomic) off_t lastAOTSize;
@property(nonatomic) BOOL aotValid;
@property(nonatomic) uint32_t aotEntryCount;
@property(nonatomic) uint32_t aotT2EntryCount;
@property(nonatomic) uint32_t aotPinnedEntryCount;
@property(nonatomic) uint32_t aotTier3EntryCount;
@property(nonatomic) uint64_t aotFileBytes;
@property(nonatomic, copy, nullable) NSDictionary<NSString *, id> *lastTier3Status;
@property(nonatomic, copy) NSSet<NSString *> *tier3ModuleNamesLower;

@property(nonatomic) time_t lastPrioSidecarMTime;
@property(nonatomic) off_t lastPrioSidecarSize;
@property(nonatomic) uint32_t prioSidecarPageCount;
@property(nonatomic) uint64_t lastReportedPrioHash;
@end

NSNotificationName const VIMPerformanceMonitorDataSourceDidChangeNotification =
    @"VIMPerformanceMonitorDataSourceDidChange";

static NSMapTable<NSString *, id<VIMPerformanceMonitorDataSource>> *sActiveDataSources;
static NSHashTable<VIMPerformanceMonitorController *> *sLiveMonitors;

@implementation VIMPerformanceMonitorController

#pragma mark - Live DataSource Registry & Class Helpers

+ (NSString *)machineRegistryKeyForMachine:(nullable VIMMachine *)machine {
    if (!machine) return @"";
    id rawIdent = machine.configuration[@"Identifier"];
    if ([rawIdent isKindOfClass:NSString.class] && [(NSString *)rawIdent length] > 0) {
        return (NSString *)rawIdent;
    }
    return machine.URL.URLByResolvingSymlinksInPath.path ?: @"";
}

+ (nullable id<VIMPerformanceMonitorDataSource>)activeDataSourceForMachine:(nullable VIMMachine *)machine {
    NSString *key = [self machineRegistryKeyForMachine:machine];
    if (!key.length) return nil;
    @synchronized(VIMPerformanceMonitorController.class) {
        return [sActiveDataSources objectForKey:key];
    }
}

+ (void)registerActiveDataSource:(nullable id<VIMPerformanceMonitorDataSource>)dataSource
                      forMachine:(VIMMachine *)machine {
    NSString *key = [self machineRegistryKeyForMachine:machine];
    if (!key.length) return;
    NSArray<VIMPerformanceMonitorController *> *monitors = nil;
    @synchronized(VIMPerformanceMonitorController.class) {
        if (!sActiveDataSources) {
            sActiveDataSources = [NSMapTable strongToWeakObjectsMapTable];
        }
        if (!sLiveMonitors) {
            sLiveMonitors = [NSHashTable weakObjectsHashTable];
        }
        if (dataSource) {
            [sActiveDataSources setObject:dataSource forKey:key];
        } else {
            [sActiveDataSources removeObjectForKey:key];
        }
        monitors = sLiveMonitors.allObjects;
    }
    void (^applyOnMain)(void) = ^{
        NSUInteger matched = 0;
        for (VIMPerformanceMonitorController *mon in monitors) {
            NSString *monKey = [self machineRegistryKeyForMachine:mon.machine];
            if ([monKey isEqualToString:key]) {
                matched++;
                [mon attachToMachine:machine dataSource:dataSource];
            }
        }
        if (matched == 0 && dataSource != nil) {
            NSDictionary *incomingSnap = [dataSource performanceMonitorSnapshot] ?: @{};
            if ([incomingSnap[@"running"] boolValue]) {
                NSMutableArray<VIMPerformanceMonitorController *> *idleVisible = [NSMutableArray array];
                for (VIMPerformanceMonitorController *mon in monitors) {
                    if (!mon.window.isVisible || mon.window.attachedSheet != nil) continue;
                    if (mon.lastRunningState) continue;
                    NSDictionary *curSnap = [mon.dataSource performanceMonitorSnapshot] ?: @{};
                    if ([curSnap[@"running"] boolValue]) continue;
                    if ([[VIMAOTOptimizerController sharedController] isOptimizingMachine:mon.machine]) continue;
                    [idleVisible addObject:mon];
                }
                if (idleVisible.count == 1) {
                    [idleVisible.firstObject attachToMachine:machine dataSource:dataSource];
                }
            }
        }
        NSMutableDictionary *info = [@{@"MachineKey": key} mutableCopy];
        if (machine) info[@"Machine"] = machine;
        [NSNotificationCenter.defaultCenter postNotificationName:VIMPerformanceMonitorDataSourceDidChangeNotification
                                                          object:dataSource
                                                        userInfo:info];
    };
    if (NSThread.isMainThread) {
        applyOnMain();
    } else {
        dispatch_async(dispatch_get_main_queue(), applyOnMain);
    }
}

+ (void)unregisterActiveDataSource:(id<VIMPerformanceMonitorDataSource>)dataSource
                        forMachine:(VIMMachine *)machine {
    if (!dataSource) return;
    NSString *key = [self machineRegistryKeyForMachine:machine];
    NSArray<VIMPerformanceMonitorController *> *monitors = nil;
    @synchronized(VIMPerformanceMonitorController.class) {
        if (key.length && [sActiveDataSources objectForKey:key] == dataSource) {
            [sActiveDataSources removeObjectForKey:key];
        }
        monitors = sLiveMonitors.allObjects;
    }
    void (^applyOnMain)(void) = ^{
        for (VIMPerformanceMonitorController *mon in monitors) {
            if (mon.dataSource == dataSource) {
                mon.dataSource = nil;
                [mon noteSessionStateChanged];
            }
        }
    };
    if (NSThread.isMainThread) {
        applyOnMain();
    } else {
        dispatch_async(dispatch_get_main_queue(), applyOnMain);
    }
}

+ (NSString *)sanitizedExecutableName:(NSString *)raw {
    if (![raw isKindOfClass:NSString.class]) return @"";
    NSString *trimmed = [raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!trimmed.length) return @"";
    // Strip path components if user pasted a Windows or POSIX path.
    NSRange slash = [trimmed rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/\\"]
                                             options:NSBackwardsSearch];
    if (slash.location != NSNotFound) {
        trimmed = [trimmed substringFromIndex:slash.location + 1];
    }
    if (!trimmed.length || trimmed.length > 128) return @"";
    // Reject commas/control chars that would corrupt env delimiter.
    NSCharacterSet *bad = [NSCharacterSet characterSetWithCharactersInString:@",;\n\r\t\0"];
    if ([trimmed rangeOfCharacterFromSet:bad].location != NSNotFound) return @"";
    return trimmed;
}

+ (BOOL)validatePriorityExecutables:(id)value {
    if (!value) return YES;
    if (![value isKindOfClass:NSArray.class]) return NO;
    NSArray *arr = (NSArray *)value;
    if (arr.count > 128) return NO;
    for (id item in arr) {
        if (![item isKindOfClass:NSDictionary.class]) return NO;
        NSDictionary *d = (NSDictionary *)item;
        NSString *name = [self sanitizedExecutableName:d[@"Name"]];
        if (!name.length) return NO;
        if (d[@"Enabled"] && ![d[@"Enabled"] isKindOfClass:NSNumber.class]) return NO;
        if (d[@"Level"] && (![d[@"Level"] isKindOfClass:NSString.class] ||
                            ![@[@"max", @"high", @"tier3"] containsObject:d[@"Level"]])) return NO;
    }
    return YES;
}

+ (NSArray<NSDictionary<NSString *, id> *> *)defaultPriorityExecutables {
    return @[
        @{@"Name": @"7z.exe",         @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"7zFM.exe",       @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"geekbench6.exe", @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"geekbench7.exe", @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"y-cruncher.exe", @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"stockfish.exe",  @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"ffmpeg.exe",     @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"blender.exe",    @"Enabled": @YES, @"Level": @"max"},
        @{@"Name": @"chrome.exe",     @"Enabled": @YES, @"Level": @"high"},
        @{@"Name": @"supermium.exe",  @"Enabled": @YES, @"Level": @"high"},
        @{@"Name": @"msedge.exe",     @"Enabled": @YES, @"Level": @"high"},
    ];
}

+ (NSArray<NSDictionary<NSString *, id> *> *)resolvedPriorityExecutablesForConfiguration:(nullable NSDictionary *)configuration {
    id raw = configuration[@"PriorityExecutables"];
    if (!raw) {
        return [self defaultPriorityExecutables];
    }
    return [raw isKindOfClass:NSArray.class] ? (NSArray *)raw : @[];
}

+ (NSString *)environmentStringForPriorityExecutables:(nullable NSArray *)entries {
    if (![entries isKindOfClass:NSArray.class] || !entries.count) return @"";
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (id item in entries) {
        if (![item isKindOfClass:NSDictionary.class]) continue;
        NSDictionary *d = (NSDictionary *)item;
        BOOL enabled = d[@"Enabled"] ? [d[@"Enabled"] boolValue] : YES;
        if (!enabled) continue;
        NSString *name = [self sanitizedExecutableName:d[@"Name"]];
        if (!name.length) continue;
        NSString *key = name.lowercaseString;
        if ([seen containsObject:key]) continue;
        [seen addObject:key];
        NSString *rawLvl = [d[@"Level"] isKindOfClass:NSString.class] ? d[@"Level"] : @"max";
        NSString *level = [rawLvl isEqualToString:@"tier3"] ? @"tier3" : ([rawLvl isEqualToString:@"high"] ? @"high" : @"max");
        [parts addObject:[NSString stringWithFormat:@"%@:%@", name, level]];
    }
    return [parts componentsJoinedByString:@","];
}

#pragma mark - Lifecycle

- (instancetype)initWithMachine:(VIMMachine *)machine
                     dataSource:(nullable id<VIMPerformanceMonitorDataSource>)dataSource {
    NSRect frame = NSMakeRect(0, 0, 860, 860);
    NSPanel *panel = [[NSPanel alloc] initWithContentRect:frame
                                                styleMask:(NSWindowStyleMaskTitled |
                                                           NSWindowStyleMaskClosable |
                                                           NSWindowStyleMaskMiniaturizable |
                                                           NSWindowStyleMaskResizable)
                                                  backing:NSBackingStoreBuffered
                                                    defer:NO];
    panel.title = [NSString stringWithFormat:VIMPerfText(@"%@ — Performance Monitor", @"“%@” 性能监控器"),
                   machine.name ?: @"ChimeraVM"];
    panel.minSize = NSMakeSize(740, 720);
    panel.releasedWhenClosed = NO;
    panel.hidesOnDeactivate = NO;
    panel.collectionBehavior = NSWindowCollectionBehaviorFullScreenAuxiliary | NSWindowCollectionBehaviorMoveToActiveSpace;
    [panel setFrameAutosaveName:[NSString stringWithFormat:@"PerfMonitor-%@",
                                 machine.configuration[@"Identifier"] ?: (machine.name ?: @"VM")]];

    if ((self = [super initWithWindow:panel])) {
        _machine = machine;
        _dataSource = dataSource ?: [self.class activeDataSourceForMachine:machine];
        _sampleInterval = 0.5;
        _hvdbtJoinedCPUs = [NSMutableSet set];
        _priorityEntries = [NSMutableArray array];
        _rawGuestProcesses = @[];
        _filteredGuestProcesses = @[];
        _lastAppInfoPublishTime = @"";
        _launchedPriorityEnvString = @"";
        _lastSnapshot = @{};
        _lastLiveHVDBTStatus = @{};
        _lastLiveActiveMaxTier = 3;
        _lastLiveTierScope = @"priority";
        _tier3ModuleNamesLower = [NSSet set];
        _lastIsHVDBT = ![VIMCPUBackend(machine.configuration) isEqualToString:@"tcg"];
        panel.delegate = self;
        @synchronized(VIMPerformanceMonitorController.class) {
            if (!sLiveMonitors) {
                sLiveMonitors = [NSHashTable weakObjectsHashTable];
            }
            [sLiveMonitors addObject:self];
        }
        [self loadPriorityEntriesFromMachine];
        [self buildUI];
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(handleTier3OptimizerUpdate:)
                                                   name:VIMAOTOptimizerDidUpdateNotification
                                                 object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(handleTier3OptimizerUpdate:)
                                                   name:@"VIMLibraryChanged"
                                                 object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(handleDataSourceRegistryChange:)
                                                   name:VIMPerformanceMonitorDataSourceDidChangeNotification
                                                 object:nil];
    }
    return self;
}

- (void)handleDataSourceRegistryChange:(NSNotification *)note {
    NSString *changedKey = [note.userInfo[@"MachineKey"] isKindOfClass:NSString.class] ? note.userInfo[@"MachineKey"] : @"";
    NSString *myKey = [self.class machineRegistryKeyForMachine:self.machine];
    if (!changedKey.length || ![changedKey isEqualToString:myKey]) return;
    VIMMachine *updatedMachine = [note.userInfo[@"Machine"] isKindOfClass:VIMMachine.class] ? note.userInfo[@"Machine"] : self.machine;
    id<VIMPerformanceMonitorDataSource> activeDS = [self.class activeDataSourceForMachine:updatedMachine];
    [self attachToMachine:updatedMachine dataSource:activeDS];
}

- (void)attachToMachine:(VIMMachine *)machine
             dataSource:(nullable id<VIMPerformanceMonitorDataSource>)dataSource {
    NSString *oldKey = [self.class machineRegistryKeyForMachine:self.machine];
    NSString *newKey = [self.class machineRegistryKeyForMachine:machine];
    BOOL machineIdentityChanged = (machine != nil && newKey.length > 0 && ![oldKey isEqualToString:newKey]);
    id<VIMPerformanceMonitorDataSource> resolvedDS = dataSource ?: [self.class activeDataSourceForMachine:(machine ?: self.machine)];
    BOOL dataSourceChanged = (self.dataSource != resolvedDS);

    if (machine) {
        self.machine = machine;
        self.window.title = [NSString stringWithFormat:VIMPerfText(@"%@ — Performance Monitor", @"“%@” 性能监控器"),
                             machine.name ?: @"ChimeraVM"];
        [self.window setFrameAutosaveName:[NSString stringWithFormat:@"PerfMonitor-%@",
                                           machine.configuration[@"Identifier"] ?: (machine.name ?: @"VM")]];
        self.lastIsHVDBT = ![VIMCPUBackend(machine.configuration) isEqualToString:@"tcg"];
    }
    self.dataSource = resolvedDS;

    if (machineIdentityChanged) {
        if (self.diskBrowserSheet && self.window.attachedSheet == self.diskBrowserSheet.window) {
            [self.window endSheet:self.diskBrowserSheet.window];
        }
        self.diskBrowserSheet = nil;
        self.lastPID = 0;
        self.lastRunningState = NO;
        self.launchedPriorityEnvString = @"";
        self.lastSnapshot = @{};
        self.lastLiveHVDBTStatus = @{};
        self.lastAOTMTime = 0;
        self.lastAOTSize = 0;
        self.aotValid = NO;
        self.lastPrioSidecarMTime = 0;
        self.lastPrioSidecarSize = 0;
        self.prioSidecarPageCount = 0;
        self.trackedLogPath = nil;
        self.trackedLogOffset = 0;
        self.rawGuestProcesses = @[];
        self.filteredGuestProcesses = @[];
        self.lastAppInfoPublishTime = @"";
        self.selectedHeatmapProcessName = nil;
        [self resetProcessTracking];
        [self.cpuCard.graphView resetHistory];
        [self.memCard.graphView resetHistory];
        [self.gpuCard.graphView resetHistory];
        [self.ioCard.graphView resetHistory];
        [self loadPriorityEntriesFromMachine];
        [self refreshPriorityTableUI];
        [self refreshLiveProcessesUI];
    } else if (machine) {
        [self loadPriorityEntriesFromMachine];
        [self refreshPriorityTableUI];
    }

    if (self.window.isVisible) {
        [self startTimerIfNeeded];
        if (machineIdentityChanged || dataSourceChanged) {
            [self sampleNow];
            if (self.lastRunningState && self.rawGuestProcesses.count == 0 &&
                [self.dataSource respondsToSelector:@selector(performanceMonitorRefreshGuestProcesses)]) {
                [self.dataSource performanceMonitorRefreshGuestProcesses];
            }
        }
    }
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
    [self stopMonitoring];
}

- (uint32_t)cachedTier3BlockCount {
    return self.aotTier3EntryCount;
}

- (void)loadPriorityEntriesFromMachine {
    [self.priorityEntries removeAllObjects];
    NSArray *saved = [self.class resolvedPriorityExecutablesForConfiguration:self.machine.editableConfiguration];
    self.prioritySnapshot = saved;
    if ([saved isKindOfClass:NSArray.class]) {
        for (id item in saved) {
            if (![item isKindOfClass:NSDictionary.class]) continue;
            NSString *name = [self.class sanitizedExecutableName:item[@"Name"]];
            if (!name.length) continue;
            BOOL enabled = item[@"Enabled"] ? [item[@"Enabled"] boolValue] : YES;
            NSString *rawLvl = [item[@"Level"] isKindOfClass:NSString.class] ? item[@"Level"] : @"max";
            NSString *level = [rawLvl isEqualToString:@"tier3"] ? @"tier3" : ([rawLvl isEqualToString:@"high"] ? @"high" : @"max");
            // Keep the original row for stale-selection checks. Display defaults
            // and sanitized names must not rewrite other fields on disk.
            [self.priorityEntries addObject:@{@"Name": name, @"Enabled": @(enabled), @"Level": level, @"SavedEntry": item}];
        }
    }
}

#pragma mark - UI Construction

- (void)buildUI {
    NSVisualEffectView *root = [[NSVisualEffectView alloc] initWithFrame:self.window.contentView.bounds];
    root.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    root.material = NSVisualEffectMaterialWindowBackground;
    root.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    root.state = NSVisualEffectStateFollowsWindowActiveState;
    self.window.contentView = root;

    // ---- 1. Top Header Bar ----
    NSView *header = [[NSView alloc] initWithFrame:NSZeroRect];
    header.translatesAutoresizingMaskIntoConstraints = NO;
    [root addSubview:header];

    self.statusDot = [[VIMStatusDotView alloc] initWithFrame:NSZeroRect];
    self.vmTitleLabel = VIMMakeLabel(self.machine.name ?: @"ChimeraVM", 15.0, NSFontWeightBold, NSColor.labelColor, NO);
    self.vmMetaLabel = VIMMakeLabel(@"", 11.0, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);

    self.rateControl = [NSSegmentedControl segmentedControlWithLabels:@[@"0.5s", @"1s", @"2s"]
                                                         trackingMode:NSSegmentSwitchTrackingSelectOne
                                                               target:self
                                                               action:@selector(sampleRateChanged:)];
    self.rateControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.rateControl.controlSize = NSControlSizeSmall;
    self.rateControl.selectedSegment = 0;

    self.pauseButton = [NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"pause.fill" accessibilityDescription:@"Pause"]
                                          target:self
                                          action:@selector(togglePaused:)];
    self.pauseButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.pauseButton.bezelStyle = NSBezelStyleRounded;
    self.pauseButton.controlSize = NSControlSizeSmall;
    self.pauseButton.toolTip = VIMPerfText(@"Pause / Resume Sampling", @"暂停 / 恢复实时采样");

    self.pinButton = [NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"pin" accessibilityDescription:@"Float on Top"]
                                        target:self
                                        action:@selector(toggleFloatOnTop:)];
    self.pinButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.pinButton.bezelStyle = NSBezelStyleRounded;
    self.pinButton.controlSize = NSControlSizeSmall;
    self.pinButton.toolTip = VIMPerfText(@"Keep Window on Top", @"窗口置顶");

    [header addSubview:self.statusDot];
    [header addSubview:self.vmTitleLabel];
    [header addSubview:self.vmMetaLabel];
    [header addSubview:self.rateControl];
    [header addSubview:self.pauseButton];
    [header addSubview:self.pinButton];

    NSBox *headerDivider = [[NSBox alloc] initWithFrame:NSZeroRect];
    headerDivider.translatesAutoresizingMaskIntoConstraints = NO;
    headerDivider.boxType = NSBoxSeparator;
    [root addSubview:headerDivider];

    // ---- 2. 2x2 Real-Time Sparkline Grid ----
    self.cpuCard = [[VIMPerfChartCard alloc] initWithTitle:VIMPerfText(@"CPU & Execution", @"CPU 与执行负载")
                                                    symbol:@"cpu"
                                              primaryColor:NSColor.systemBlueColor
                                            secondaryColor:NSColor.systemPurpleColor
                                                legendText:VIMPerfText(@"● Total  ● Sys", @"● 总计  ● 系统")];
    self.cpuCard.graphView.fixedMaxValue = 100.0;
    self.cpuCard.graphView.maxLabelFormat = @"%.0f%%";

    self.memCard = [[VIMPerfChartCard alloc] initWithTitle:VIMPerfText(@"Memory Footprint", @"物理内存占用")
                                                    symbol:@"memorychip"
                                              primaryColor:NSColor.systemGreenColor
                                            secondaryColor:nil
                                                legendText:VIMPerfText(@"Physical", @"物理占用")];
    double memMaxGB = MAX(1.0, [self.machine.configuration[@"MemoryMiB"] doubleValue] / 1024.0);
    self.memCard.graphView.fixedMaxValue = 0.0;
    self.memCard.graphView.minAutoMaxValue = memMaxGB * 1.25;
    self.memCard.graphView.maxLabelFormat = @"%.1f GB";

    self.gpuCard = [[VIMPerfChartCard alloc] initWithTitle:VIMPerfText(@"Metal GPU & Display", @"Metal 图形与帧率")
                                                    symbol:@"display"
                                              primaryColor:NSColor.systemOrangeColor
                                            secondaryColor:nil
                                                legendText:VIMPerfText(@"FPS", @"帧率")];
    self.gpuCard.graphView.fixedMaxValue = 0.0;
    self.gpuCard.graphView.minAutoMaxValue = 60.0;
    self.gpuCard.graphView.maxLabelFormat = @"%.0f FPS";

    self.ioCard = [[VIMPerfChartCard alloc] initWithTitle:VIMPerfText(@"Storage I/O & Power", @"磁盘吞吐与功耗")
                                                   symbol:@"internaldrive"
                                             primaryColor:NSColor.systemTealColor
                                           secondaryColor:NSColor.systemIndigoColor
                                               legendText:VIMPerfText(@"● Read  ● Write", @"● 读  ● 写")];
    self.ioCard.graphView.fixedMaxValue = 0.0;
    self.ioCard.graphView.minAutoMaxValue = 10.0;
    self.ioCard.graphView.maxLabelFormat = @"%.0f MB/s";

    NSStackView *row1 = [NSStackView stackViewWithViews:@[self.cpuCard, self.memCard]];
    row1.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    row1.distribution = NSStackViewDistributionFillEqually;
    row1.spacing = 10.0;
    row1.translatesAutoresizingMaskIntoConstraints = NO;

    NSStackView *row2 = [NSStackView stackViewWithViews:@[self.gpuCard, self.ioCard]];
    row2.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    row2.distribution = NSStackViewDistributionFillEqually;
    row2.spacing = 10.0;
    row2.translatesAutoresizingMaskIntoConstraints = NO;

    [root addSubview:row1];
    [root addSubview:row2];

    // ---- 3. HVDBT & AOT Optimization Engine Strip ----
    VIMPerfCardView *optCard = [[VIMPerfCardView alloc] initWithFrame:NSZeroRect];
    [root addSubview:optCard];

    NSImageView *optIcon = [[NSImageView alloc] initWithFrame:NSZeroRect];
    optIcon.translatesAutoresizingMaskIntoConstraints = NO;
    optIcon.image = [NSImage imageWithSystemSymbolName:@"bolt.fill" accessibilityDescription:@"Optimizer"];
    optIcon.contentTintColor = NSColor.systemYellowColor;
    optIcon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:12 weight:NSFontWeightSemibold];

    NSTextField *optTitle = VIMMakeLabel(VIMPerfText(@"HVDBT & AOT Optimization Engine", @"HVDBT & AOT 优化引擎遥测"),
                                         12.0, NSFontWeightSemibold, NSColor.labelColor, NO);
    self.optBadgeLabel = VIMMakeLabel(@"", 10.5, NSFontWeightMedium, NSColor.systemBlueColor, NO);
    self.optBadgeLabel.alignment = NSTextAlignmentRight;

    self.liveTierControl = [NSSegmentedControl segmentedControlWithLabels:@[@"Tier-1", @"Tier-2", @"Tier-3"]
                                                             trackingMode:NSSegmentSwitchTrackingSelectOne
                                                                   target:self
                                                                   action:@selector(liveExecutionTierChanged:)];
    self.liveTierControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.liveTierControl.controlSize = NSControlSizeSmall;
    self.liveTierControl.selectedSegment = 2;
    self.liveTierControl.enabled = NO;
    self.liveTierControl.toolTip = VIMPerfText(@"Switch maximum live execution tier immediately without restarting the VM",
                                               @"免重启实时切换最高执行层级（Tier-1 / Tier-2 / Tier-3）");

    self.liveTierScopeControl = [NSSegmentedControl segmentedControlWithLabels:@[
        VIMIsChineseLocale() ? VIMLocalized(@"perf.tier-scope.priority", @"仅加速名单") : VIMLocalized(@"perf.tier-scope.priority", @"Priority"),
        VIMIsChineseLocale() ? VIMLocalized(@"perf.tier-scope.all", @"全部") : VIMLocalized(@"perf.tier-scope.all", @"All"),
    ]
                                                                  trackingMode:NSSegmentSwitchTrackingSelectOne
                                                                        target:self
                                                                        action:@selector(liveTierScopeChanged:)];
    self.liveTierScopeControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.liveTierScopeControl.controlSize = NSControlSizeSmall;
    self.liveTierScopeControl.selectedSegment = 0;
    self.liveTierScopeControl.enabled = NO;
    self.liveTierScopeControl.toolTip = VIMIsChineseLocale()
        ? VIMLocalized(@"perf.tier-scope.tooltip", @"切换实时 Tier-3 优化范围：仅加速名单 或 全部热 Tier-2 循环")
        : VIMLocalized(@"perf.tier-scope.tooltip", @"Switch live Tier-3 scope between Priority list only or All hot Tier-2 loops");
    self.liveTierScopeControl.accessibilityLabel = VIMPerfText(@"Tier-3 Scope", @"Tier-3 优化范围");

    self.upgradeAllT2ToT3Button = [NSButton buttonWithTitle:VIMIsChineseLocale()
                                       ? VIMLocalized(@"perf.upgrade-all-t2-t3", @"全部 T2 → T3")
                                       : VIMLocalized(@"perf.upgrade-all-t2-t3", @"All T2 → T3")
                                                     target:self
                                                     action:@selector(upgradeAllTier2ToTier3Clicked:)];
    self.upgradeAllT2ToT3Button.translatesAutoresizingMaskIntoConstraints = NO;
    self.upgradeAllT2ToT3Button.bezelStyle = NSBezelStyleRounded;
    self.upgradeAllT2ToT3Button.controlSize = NSControlSizeSmall;
    self.upgradeAllT2ToT3Button.contentTintColor = NSColor.systemPurpleColor;
    self.upgradeAllT2ToT3Button.enabled = NO;
    self.upgradeAllT2ToT3Button.toolTip = VIMIsChineseLocale()
        ? VIMLocalized(@"perf.upgrade-all-t2-t3.tooltip", @"立即将所有可优化的实时 Tier-2 循环升级至 Tier-3 LLVM（设置 tier_scope=all, max_tier=3, t3_enable=1）")
        : VIMLocalized(@"perf.upgrade-all-t2-t3.tooltip", @"Upgrade all eligible live Tier-2 loops to Tier-3 LLVM (sets tier_scope=all, max_tier=3, t3_enable=1)");
    self.upgradeAllT2ToT3Button.accessibilityLabel = self.upgradeAllT2ToT3Button.title;

    self.clearAOTButton = [NSButton buttonWithTitle:VIMPerfText(@"Clear AOT Cache", @"清空 AOT 缓存")
                                             target:self
                                             action:@selector(clearAOTCache:)];
    self.clearAOTButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.clearAOTButton.bezelStyle = NSBezelStyleRounded;
    self.clearAOTButton.controlSize = NSControlSizeSmall;

    [optCard addSubview:optIcon];
    [optCard addSubview:optTitle];
    [optCard addSubview:self.optBadgeLabel];
    [optCard addSubview:self.liveTierControl];
    [optCard addSubview:self.liveTierScopeControl];
    [optCard addSubview:self.upgradeAllT2ToT3Button];
    [optCard addSubview:self.clearAOTButton];

    NSView *kpi1 = [self makeKPITileWithTitle:VIMPerfText(@"Engine & vCPUs", @"执行引擎") valueOut:&_kpiEngineValue subOut:&_kpiEngineSub meterOut:NULL tint:NSColor.systemBlueColor];
    NSView *kpi2 = [self makeKPITileWithTitle:VIMPerfText(@"AOT Disk Cache", @"AOT 磁盘缓存") valueOut:&_kpiAOTValue subOut:&_kpiAOTSub meterOut:&_kpiAOTMeter tint:NSColor.systemGreenColor];
    NSView *kpi3 = [self makeKPITileWithTitle:VIMPerfText(@"Tier-2 Hot Loops", @"Tier-2 热循环") valueOut:&_kpiTier2Value subOut:&_kpiTier2Sub meterOut:NULL tint:NSColor.systemOrangeColor];
    NSView *kpiTier3 = [self makeKPITileWithTitle:VIMPerfText(@"Tier-3 LLVM", @"Tier-3 LLVM") valueOut:&_kpiTier3Value subOut:&_kpiTier3Sub meterOut:NULL tint:NSColor.systemPurpleColor];
    self.kpiTier3Tile = kpiTier3;
    NSView *kpi4 = [self makeKPITileWithTitle:VIMPerfText(@"Code Cache Ring", @"Code Cache 槽") valueOut:&_kpiCacheValue subOut:&_kpiCacheSub meterOut:NULL tint:NSColor.systemIndigoColor];
    NSView *kpi5 = [self makeKPITileWithTitle:VIMPerfText(@"Power & Graphics", @"功耗与图形") valueOut:&_kpiPowerValue subOut:&_kpiPowerSub meterOut:NULL tint:NSColor.systemTealColor];

    NSStackView *kpiRow = [NSStackView stackViewWithViews:@[
        kpi1, [self makeVerticalHairline],
        kpi2, [self makeVerticalHairline],
        kpi3, [self makeVerticalHairline],
        kpiTier3, [self makeVerticalHairline],
        kpi4, [self makeVerticalHairline],
        kpi5
    ]];
    kpiRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    kpiRow.alignment = NSLayoutAttributeTop;
    kpiRow.distribution = NSStackViewDistributionFill;
    kpiRow.spacing = 6.0;
    kpiRow.translatesAutoresizingMaskIntoConstraints = NO;
    [optCard addSubview:kpiRow];

    [NSLayoutConstraint activateConstraints:@[
        [kpi1.widthAnchor constraintEqualToAnchor:kpi2.widthAnchor],
        [kpi2.widthAnchor constraintEqualToAnchor:kpi3.widthAnchor],
        [kpi3.widthAnchor constraintEqualToAnchor:kpiTier3.widthAnchor],
        [kpiTier3.widthAnchor constraintEqualToAnchor:kpi4.widthAnchor],
        [kpi4.widthAnchor constraintEqualToAnchor:kpi5.widthAnchor],
    ]];

    // ---- 4. Bottom 2-Tab Card: Live Guest Processes & Priority Executables ----
    VIMPerfCardView *exeCard = [[VIMPerfCardView alloc] initWithFrame:NSZeroRect];
    [root addSubview:exeCard];

    self.bottomIcon = [[NSImageView alloc] initWithFrame:NSZeroRect];
    self.bottomIcon.translatesAutoresizingMaskIntoConstraints = NO;
    self.bottomIcon.image = [NSImage imageWithSystemSymbolName:@"list.bullet.rectangle.portrait.fill" accessibilityDescription:@"Processes"];
    self.bottomIcon.contentTintColor = NSColor.systemBlueColor;
    self.bottomIcon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:12 weight:NSFontWeightSemibold];

    self.bottomTabControl = [NSSegmentedControl segmentedControlWithLabels:@[
        VIMPerfText(@"Live Processes", @"实时进程"),
        VIMPerfText(@"Priority List", @"加速名单"),
    ]
                                                              trackingMode:NSSegmentSwitchTrackingSelectOne
                                                                    target:self
                                                                    action:@selector(bottomTabChanged:)];
    self.bottomTabControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.bottomTabControl.controlSize = NSControlSizeSmall;
    self.bottomTabControl.selectedSegment = 0;

    self.bottomSummaryBadge = VIMMakeLabel(@"", 10.5, NSFontWeightMedium, NSColor.secondaryLabelColor, YES);
    self.bottomSummaryBadge.alignment = NSTextAlignmentRight;

    [exeCard addSubview:self.bottomIcon];
    [exeCard addSubview:self.bottomTabControl];
    [exeCard addSubview:self.bottomSummaryBadge];

    // -- Tab 0: Live Processes Container (Heatmap + Detailed Process List) --
    self.liveProcessesContainer = [[NSView alloc] initWithFrame:NSZeroRect];
    self.liveProcessesContainer.translatesAutoresizingMaskIntoConstraints = NO;
    [exeCard addSubview:self.liveProcessesContainer];

    self.procViewModeControl = [NSSegmentedControl segmentedControlWithLabels:@[
        VIMPerfText(@"Heatmap", @"热力图"),
        VIMPerfText(@"List", @"列表"),
    ]
                                                                 trackingMode:NSSegmentSwitchTrackingSelectOne
                                                                       target:self
                                                                       action:@selector(liveProcessesViewModeChanged:)];
    self.procViewModeControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.procViewModeControl.controlSize = NSControlSizeSmall;
    self.procViewModeControl.selectedSegment = 0;

    self.heatmapSizeControl = [NSSegmentedControl segmentedControlWithLabels:@[
        @"CPU",
        @"AOT",
        VIMPerfText(@"Mem", @"内存"),
    ]
                                                                trackingMode:NSSegmentSwitchTrackingSelectOne
                                                                      target:self
                                                                      action:@selector(heatmapSizeMetricChanged:)];
    self.heatmapSizeControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.heatmapSizeControl.controlSize = NSControlSizeSmall;
    self.heatmapSizeControl.selectedSegment = 0;
    self.heatmapSizeControl.toolTip = VIMPerfText(@"Size heatmap tiles by CPU %, AOT blocks, or Memory",
                                                  @"按 CPU、AOT 块数或内存占用缩放热力图块大小");

    self.procSearchField = [[NSSearchField alloc] initWithFrame:NSZeroRect];
    self.procSearchField.translatesAutoresizingMaskIntoConstraints = NO;
    self.procSearchField.controlSize = NSControlSizeSmall;
    self.procSearchField.placeholderString = VIMPerfText(@"Filter processes…", @"筛选进程…");
    self.procSearchField.delegate = self;

    self.procSourceLabel = VIMMakeLabel(VIMPerfText(@"VMware Tools appInfo", @"VMware Tools 进程监控"),
                                        10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);
    self.procSourceLabel.alignment = NSTextAlignmentRight;

    self.procRefreshButton = [NSButton buttonWithTitle:VIMPerfText(@"Refresh", @"刷新")
                                                target:self
                                                action:@selector(refreshGuestProcessesClicked:)];
    self.procRefreshButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.procRefreshButton.bezelStyle = NSBezelStyleRounded;
    self.procRefreshButton.controlSize = NSControlSizeSmall;

    // Heatmap sub-container
    self.heatmapContainer = [[NSView alloc] initWithFrame:NSZeroRect];
    self.heatmapContainer.translatesAutoresizingMaskIntoConstraints = NO;

    self.heatmapLegendLabel = VIMMakeLabel(@"", 10.0, NSFontWeightMedium, NSColor.secondaryLabelColor, NO);
    [self populateHeatmapLegendLabel];

    self.heatmapView = [[VIMProcessHeatmapView alloc] initWithFrame:NSZeroRect];
    __weak typeof(self) weakSelfForHeatmap = self;
    self.heatmapView.onSelectProcess = ^(NSDictionary<NSString *, id> * _Nullable proc) {
        [weakSelfForHeatmap handleHeatmapSelectionChanged:proc];
    };
    self.heatmapView.onChangeProcessTier = ^(NSString *exeName, NSInteger targetTier) {
        [weakSelfForHeatmap handleHeatmapDragProcess:exeName toTier:targetTier];
    };

    self.heatmapSelectedLabel = VIMMakeLabel(VIMPerfText(@"Click a tile to inspect · Drag between Tier zones to switch live",
                                                         @"点击色块查看详情 · 跨 Tier 分区拖放即可免重启切换优化层级"),
                                             10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);

    self.heatmapBoostButton = [NSButton buttonWithTitle:VIMPerfText(@"Boost to Tier-3 Live", @"实时升级 Tier-3")
                                                 target:self
                                                 action:@selector(boostSelectedHeatmapProcess:)];
    self.heatmapBoostButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.heatmapBoostButton.bezelStyle = NSBezelStyleRounded;
    self.heatmapBoostButton.controlSize = NSControlSizeSmall;
    self.heatmapBoostButton.contentTintColor = NSColor.systemPurpleColor;
    self.heatmapBoostButton.hidden = YES;

    [self.heatmapContainer addSubview:self.heatmapLegendLabel];
    [self.heatmapContainer addSubview:self.heatmapView];
    [self.heatmapContainer addSubview:self.heatmapSelectedLabel];
    [self.heatmapContainer addSubview:self.heatmapBoostButton];

    NSScrollView *procScroll = [[NSScrollView alloc] initWithFrame:NSZeroRect];
    procScroll.translatesAutoresizingMaskIntoConstraints = NO;
    procScroll.hasVerticalScroller = YES;
    procScroll.autohidesScrollers = YES;
    procScroll.drawsBackground = NO;
    procScroll.borderType = NSBezelBorder;
    self.procScrollView = procScroll;

    self.procTableView = [[NSTableView alloc] initWithFrame:NSZeroRect];
    self.procTableView.dataSource = self;
    self.procTableView.delegate = self;
    self.procTableView.rowHeight = 26.0;
    self.procTableView.usesAlternatingRowBackgroundColors = YES;
    self.procTableView.columnAutoresizingStyle = NSTableViewUniformColumnAutoresizingStyle;
    self.procTableView.gridStyleMask = NSTableViewGridNone;
    self.procTableView.selectionHighlightStyle = NSTableViewSelectionHighlightStyleRegular;
    if (@available(macOS 11.0, *)) {
        self.procTableView.style = NSTableViewStylePlain;
    }

    NSMenu *procCtxMenu = [[NSMenu alloc] initWithTitle:@"Process"];
    [procCtxMenu addItemWithTitle:VIMPerfText(@"Boost to Tier-3 LLVM (Session)", @"实时升级至 Tier-3 LLVM（本次会话）")
                           action:@selector(contextBoostProcessTier3Session:)
                    keyEquivalent:@""];
    [procCtxMenu addItemWithTitle:VIMPerfText(@"Always Boost to Tier-3 LLVM (Save)", @"始终升级至 Tier-3 LLVM（保存名单）")
                           action:@selector(contextBoostProcessTier3Always:)
                    keyEquivalent:@""];
    [procCtxMenu addItem:[NSMenuItem separatorItem]];
    [procCtxMenu addItemWithTitle:VIMPerfText(@"Set Tier-2 Hot Loops (Live)", @"切换至 Tier-2 热循环（实时）")
                           action:@selector(contextSetProcessTier2:)
                    keyEquivalent:@""];
    [procCtxMenu addItemWithTitle:VIMPerfText(@"Force Tier-1 Base JIT (Live)", @"强制降级至 Tier-1 基础 JIT（实时）")
                           action:@selector(contextSetProcessTier1:)
                    keyEquivalent:@""];
    [procCtxMenu addItem:[NSMenuItem separatorItem]];
    [procCtxMenu addItemWithTitle:VIMPerfText(@"Ignore Tier-3 Suggestions", @"忽略该应用的 Tier-3 提示")
                           action:@selector(contextIgnoreProcessTier3:)
                    keyEquivalent:@""];
    for (NSMenuItem *mi in procCtxMenu.itemArray) {
        if (!mi.isSeparatorItem) mi.target = self;
    }
    self.procTableView.menu = procCtxMenu;

    NSTableColumn *pColName = [[NSTableColumn alloc] initWithIdentifier:@"proc_name"];
    pColName.title = VIMPerfText(@"Process", @"进程名");
    pColName.width = 165; pColName.minWidth = 115;
    [self.procTableView addTableColumn:pColName];

    NSTableColumn *pColCPU = [[NSTableColumn alloc] initWithIdentifier:@"proc_cpu"];
    pColCPU.title = @"CPU";
    pColCPU.width = 58; pColCPU.minWidth = 48; pColCPU.maxWidth = 74;
    [self.procTableView addTableColumn:pColCPU];

    NSTableColumn *pColMem = [[NSTableColumn alloc] initWithIdentifier:@"proc_mem"];
    pColMem.title = VIMPerfText(@"Memory", @"内存/PID");
    pColMem.width = 76; pColMem.minWidth = 62; pColMem.maxWidth = 96;
    [self.procTableView addTableColumn:pColMem];

    NSTableColumn *pColAOT = [[NSTableColumn alloc] initWithIdentifier:@"proc_aot"];
    pColAOT.title = VIMPerfText(@"AOT Blocks", @"AOT 块数");
    pColAOT.width = 152; pColAOT.minWidth = 110;
    [self.procTableView addTableColumn:pColAOT];

    NSTableColumn *pColOpt = [[NSTableColumn alloc] initWithIdentifier:@"proc_opt"];
    pColOpt.title = VIMPerfText(@"Optimizations", @"当前生效优化");
    pColOpt.width = 185; pColOpt.minWidth = 135;
    [self.procTableView addTableColumn:pColOpt];

    NSTableColumn *pColAct = [[NSTableColumn alloc] initWithIdentifier:@"proc_action"];
    pColAct.title = @"Tier-3";
    pColAct.width = 88; pColAct.minWidth = 78; pColAct.maxWidth = 104;
    [self.procTableView addTableColumn:pColAct];

    procScroll.documentView = self.procTableView;

    self.emptyProcLabel = VIMMakeLabel(@"", 11.5, NSFontWeightRegular, NSColor.tertiaryLabelColor, NO);
    self.emptyProcLabel.alignment = NSTextAlignmentCenter;
    self.emptyProcLabel.maximumNumberOfLines = 2;

    [self.liveProcessesContainer addSubview:self.procViewModeControl];
    [self.liveProcessesContainer addSubview:self.heatmapSizeControl];
    [self.liveProcessesContainer addSubview:self.procSearchField];
    [self.liveProcessesContainer addSubview:self.procSourceLabel];
    [self.liveProcessesContainer addSubview:self.procRefreshButton];
    [self.liveProcessesContainer addSubview:self.heatmapContainer];
    [self.liveProcessesContainer addSubview:procScroll];
    [self.liveProcessesContainer addSubview:self.emptyProcLabel];

    // -- Tab 1: Priority Executables Container --
    self.priorityListContainer = [[NSView alloc] initWithFrame:NSZeroRect];
    self.priorityListContainer.translatesAutoresizingMaskIntoConstraints = NO;
    [exeCard addSubview:self.priorityListContainer];

    NSTextField *exeSub = VIMMakeLabel(VIMPerfText(@"Matched by process name (.exe) — listed apps receive priority Tier-2 promotion and pinned AOT cache.",
                                                   @"按进程名匹配（无需路径）—— 列表中的 .exe 享受 Tier-2 优先晋升与 AOT 缓存锁定。"),
                                       10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, NO);

    self.addExeField = [[NSTextField alloc] initWithFrame:NSZeroRect];
    self.addExeField.translatesAutoresizingMaskIntoConstraints = NO;
    self.addExeField.controlSize = NSControlSizeSmall;
    self.addExeField.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    self.addExeField.placeholderString = VIMPerfText(@"Executable name (e.g. 7z.exe, geekbench7.exe, game.exe)",
                                                     @"输入程序名（如 7z.exe、geekbench7.exe、game.exe）");
    self.addExeField.delegate = self;
    self.addExeField.target = self;
    self.addExeField.action = @selector(addExecutableFromField:);

    self.addExeButton = [NSButton buttonWithTitle:VIMPerfText(@"Add", @"添加")
                                           target:self
                                           action:@selector(addExecutableFromField:)];
    self.addExeButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.addExeButton.bezelStyle = NSBezelStyleRounded;
    self.addExeButton.controlSize = NSControlSizeSmall;

    self.browseExeButton = [NSButton buttonWithTitle:VIMPerfText(@"Browse VM Disk…", @"浏览虚拟机硬盘…")
                                              target:self
                                              action:@selector(chooseExecutableFile:)];
    self.browseExeButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.browseExeButton.bezelStyle = NSBezelStyleRounded;
    self.browseExeButton.controlSize = NSControlSizeSmall;

    self.restoreDefaultsButton = [NSButton buttonWithTitle:VIMPerfText(@"Restore Defaults", @"恢复默认")
                                                    target:self
                                                    action:@selector(restoreDefaultPriorityExecutables:)];
    self.restoreDefaultsButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.restoreDefaultsButton.bezelStyle = NSBezelStyleRounded;
    self.restoreDefaultsButton.controlSize = NSControlSizeSmall;
    self.restoreDefaultsButton.toolTip = VIMPerfText(@"Reset the priority list to the built-in presets", @"重置为内置默认加速程序列表");

    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSZeroRect];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.hasVerticalScroller = YES;
    scroll.autohidesScrollers = YES;
    scroll.drawsBackground = NO;
    scroll.borderType = NSBezelBorder;

    self.exeTableView = [[NSTableView alloc] initWithFrame:NSZeroRect];
    self.exeTableView.dataSource = self;
    self.exeTableView.delegate = self;
    self.exeTableView.rowHeight = 28.0;
    self.exeTableView.usesAlternatingRowBackgroundColors = YES;
    self.exeTableView.columnAutoresizingStyle = NSTableViewUniformColumnAutoresizingStyle;
    self.exeTableView.gridStyleMask = NSTableViewGridNone;
    self.exeTableView.selectionHighlightStyle = NSTableViewSelectionHighlightStyleNone;
    if (@available(macOS 11.0, *)) {
        self.exeTableView.style = NSTableViewStylePlain;
    }

    NSTableColumn *colEnable = [[NSTableColumn alloc] initWithIdentifier:@"enable"];
    colEnable.title = VIMPerfText(@"On", @"启用");
    colEnable.width = 40; colEnable.minWidth = 36; colEnable.maxWidth = 46;
    [self.exeTableView addTableColumn:colEnable];

    NSTableColumn *colName = [[NSTableColumn alloc] initWithIdentifier:@"name"];
    colName.title = VIMPerfText(@"Executable", @"可执行文件");
    colName.width = 240; colName.minWidth = 140;
    [self.exeTableView addTableColumn:colName];

    NSTableColumn *colLevel = [[NSTableColumn alloc] initWithIdentifier:@"level"];
    colLevel.title = VIMPerfText(@"Optimization Tier", @"优化等级");
    colLevel.width = 215; colLevel.minWidth = 160; colLevel.maxWidth = 245;
    [self.exeTableView addTableColumn:colLevel];

    NSTableColumn *colStatus = [[NSTableColumn alloc] initWithIdentifier:@"status"];
    colStatus.title = VIMPerfText(@"Status", @"状态");
    colStatus.width = 110; colStatus.minWidth = 85; colStatus.maxWidth = 140;
    [self.exeTableView addTableColumn:colStatus];

    NSTableColumn *colRemove = [[NSTableColumn alloc] initWithIdentifier:@"remove"];
    colRemove.title = @"";
    colRemove.width = 34; colRemove.minWidth = 32; colRemove.maxWidth = 40;
    [self.exeTableView addTableColumn:colRemove];

    scroll.documentView = self.exeTableView;

    self.emptyTableLabel = VIMMakeLabel(VIMPerfText(@"No priority executables added yet — type a name above or browse the VM disk.",
                                                    @"尚未添加特别优化程序 —— 在上方输入文件名或点击“浏览虚拟机硬盘…”添加。"),
                                        11.5, NSFontWeightRegular, NSColor.tertiaryLabelColor, NO);
    self.emptyTableLabel.alignment = NSTextAlignmentCenter;

    // Tier-3 LLVM Offline Optimization Bar
    self.tier3PanelView = [[VIMPerfCardView alloc] initWithFrame:NSZeroRect];
    self.tier3PanelView.cornerRadius = 8.0;

    NSImageView *t3Icon = [[NSImageView alloc] initWithFrame:NSZeroRect];
    t3Icon.translatesAutoresizingMaskIntoConstraints = NO;
    t3Icon.image = [NSImage imageWithSystemSymbolName:@"sparkles" accessibilityDescription:@"Tier-3 LLVM"]
                ?: [NSImage imageWithSystemSymbolName:@"bolt.fill" accessibilityDescription:@"Tier-3 LLVM"];
    t3Icon.contentTintColor = NSColor.systemPurpleColor;
    t3Icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:13 weight:NSFontWeightSemibold];

    self.tier3AutoCheckbox = [NSButton checkboxWithTitle:VIMPerfText(@"Auto-optimize Tier-3 LLVM when shut down, idle & plugged in",
                                                                     @"关机、空闲且接通电源时自动运行 Tier-3 LLVM 离线优化")
                                                  target:self
                                                  action:@selector(toggleTier3AutoOptimize:)];
    self.tier3AutoCheckbox.translatesAutoresizingMaskIntoConstraints = NO;
    self.tier3AutoCheckbox.controlSize = NSControlSizeSmall;
    self.tier3AutoCheckbox.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    self.tier3AutoCheckbox.state = self.machine.autoTier3AOTOnIdleAC ? NSControlStateValueOn : NSControlStateValueOff;

    self.tier3StatusLabel = VIMMakeLabel(VIMPerfText(@"Auto · AC + Idle ready", @"自动优化就绪 · 关机插电空闲时运行"),
                                         10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);

    self.tier3ProgressMeter = [[VIMPerfMeterView alloc] initWithFrame:NSZeroRect];
    self.tier3ProgressMeter.tintColor = NSColor.systemPurpleColor;
    self.tier3ProgressMeter.hidden = YES;

    self.tier3ActionButton = [NSButton buttonWithTitle:VIMPerfText(@"Optimize Now…", @"立即优化…")
                                                target:self
                                                action:@selector(tier3OptimizeActionClicked:)];
    self.tier3ActionButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.tier3ActionButton.bezelStyle = NSBezelStyleRounded;
    self.tier3ActionButton.controlSize = NSControlSizeSmall;
    self.tier3ActionButton.contentTintColor = NSColor.systemPurpleColor;

    [self.tier3PanelView addSubview:t3Icon];
    [self.tier3PanelView addSubview:self.tier3AutoCheckbox];
    [self.tier3PanelView addSubview:self.tier3StatusLabel];
    [self.tier3PanelView addSubview:self.tier3ProgressMeter];
    [self.tier3PanelView addSubview:self.tier3ActionButton];

    [NSLayoutConstraint activateConstraints:@[
        [t3Icon.leadingAnchor constraintEqualToAnchor:self.tier3PanelView.leadingAnchor constant:10],
        [t3Icon.topAnchor constraintEqualToAnchor:self.tier3PanelView.topAnchor constant:9],
        [t3Icon.widthAnchor constraintEqualToConstant:16],
        [t3Icon.heightAnchor constraintEqualToConstant:16],

        [self.tier3AutoCheckbox.leadingAnchor constraintEqualToAnchor:t3Icon.trailingAnchor constant:6],
        [self.tier3AutoCheckbox.centerYAnchor constraintEqualToAnchor:t3Icon.centerYAnchor],
        [self.tier3AutoCheckbox.trailingAnchor constraintLessThanOrEqualToAnchor:self.tier3ActionButton.leadingAnchor constant:-10],

        [self.tier3StatusLabel.leadingAnchor constraintEqualToAnchor:self.tier3AutoCheckbox.leadingAnchor constant:18],
        [self.tier3StatusLabel.topAnchor constraintEqualToAnchor:self.tier3AutoCheckbox.bottomAnchor constant:3],
        [self.tier3StatusLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.tier3ActionButton.leadingAnchor constant:-10],

        [self.tier3ProgressMeter.leadingAnchor constraintEqualToAnchor:self.tier3StatusLabel.leadingAnchor],
        [self.tier3ProgressMeter.trailingAnchor constraintEqualToAnchor:self.tier3ActionButton.leadingAnchor constant:-12],
        [self.tier3ProgressMeter.topAnchor constraintEqualToAnchor:self.tier3StatusLabel.bottomAnchor constant:4],
        [self.tier3ProgressMeter.heightAnchor constraintEqualToConstant:4.0],

        [self.tier3ActionButton.trailingAnchor constraintEqualToAnchor:self.tier3PanelView.trailingAnchor constant:-10],
        [self.tier3ActionButton.centerYAnchor constraintEqualToAnchor:self.tier3PanelView.centerYAnchor],
    ]];

    [self.priorityListContainer addSubview:exeSub];
    [self.priorityListContainer addSubview:self.addExeField];
    [self.priorityListContainer addSubview:self.addExeButton];
    [self.priorityListContainer addSubview:self.browseExeButton];
    [self.priorityListContainer addSubview:self.restoreDefaultsButton];
    [self.priorityListContainer addSubview:scroll];
    [self.priorityListContainer addSubview:self.emptyTableLabel];
    [self.priorityListContainer addSubview:self.tier3PanelView];

    // ---- Master Auto Layout Constraints ----
    [NSLayoutConstraint activateConstraints:@[
        // Header
        [header.topAnchor constraintEqualToAnchor:root.topAnchor constant:8],
        [header.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [header.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],
        [header.heightAnchor constraintEqualToConstant:40],

        [self.statusDot.leadingAnchor constraintEqualToAnchor:header.leadingAnchor],
        [self.statusDot.centerYAnchor constraintEqualToAnchor:self.vmTitleLabel.centerYAnchor],
        [self.statusDot.widthAnchor constraintEqualToConstant:11],
        [self.statusDot.heightAnchor constraintEqualToConstant:11],

        [self.vmTitleLabel.leadingAnchor constraintEqualToAnchor:self.statusDot.trailingAnchor constant:7],
        [self.vmTitleLabel.topAnchor constraintEqualToAnchor:header.topAnchor constant:1],

        [self.vmMetaLabel.leadingAnchor constraintEqualToAnchor:self.vmTitleLabel.leadingAnchor],
        [self.vmMetaLabel.topAnchor constraintEqualToAnchor:self.vmTitleLabel.bottomAnchor constant:1],
        [self.vmMetaLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.rateControl.leadingAnchor constant:-10],

        [self.pinButton.trailingAnchor constraintEqualToAnchor:header.trailingAnchor],
        [self.pinButton.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [self.pauseButton.trailingAnchor constraintEqualToAnchor:self.pinButton.leadingAnchor constant:-6],
        [self.pauseButton.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [self.rateControl.trailingAnchor constraintEqualToAnchor:self.pauseButton.leadingAnchor constant:-8],
        [self.rateControl.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],

        [headerDivider.topAnchor constraintEqualToAnchor:header.bottomAnchor constant:6],
        [headerDivider.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:14],
        [headerDivider.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-14],

        // 2x2 Charts
        [row1.topAnchor constraintEqualToAnchor:headerDivider.bottomAnchor constant:10],
        [row1.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:14],
        [row1.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-14],
        [row1.heightAnchor constraintEqualToConstant:148],

        [row2.topAnchor constraintEqualToAnchor:row1.bottomAnchor constant:10],
        [row2.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:14],
        [row2.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-14],
        [row2.heightAnchor constraintEqualToConstant:148],

        // Optimization Strip
        [optCard.topAnchor constraintEqualToAnchor:row2.bottomAnchor constant:10],
        [optCard.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:14],
        [optCard.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-14],
        [optCard.heightAnchor constraintEqualToConstant:134],

        [optIcon.leadingAnchor constraintEqualToAnchor:optCard.leadingAnchor constant:12],
        [optIcon.topAnchor constraintEqualToAnchor:optCard.topAnchor constant:9],
        [optIcon.widthAnchor constraintEqualToConstant:15],
        [optIcon.heightAnchor constraintEqualToConstant:15],

        [optTitle.leadingAnchor constraintEqualToAnchor:optIcon.trailingAnchor constant:5],
        [optTitle.centerYAnchor constraintEqualToAnchor:optIcon.centerYAnchor],

        [self.optBadgeLabel.trailingAnchor constraintEqualToAnchor:optCard.trailingAnchor constant:-12],
        [self.optBadgeLabel.centerYAnchor constraintEqualToAnchor:optIcon.centerYAnchor],
        [self.optBadgeLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:optTitle.trailingAnchor constant:10],

        [self.liveTierControl.leadingAnchor constraintEqualToAnchor:optCard.leadingAnchor constant:12],
        [self.liveTierControl.topAnchor constraintEqualToAnchor:optIcon.bottomAnchor constant:7],

        [self.liveTierScopeControl.leadingAnchor constraintEqualToAnchor:self.liveTierControl.trailingAnchor constant:8],
        [self.liveTierScopeControl.centerYAnchor constraintEqualToAnchor:self.liveTierControl.centerYAnchor],

        [self.upgradeAllT2ToT3Button.leadingAnchor constraintEqualToAnchor:self.liveTierScopeControl.trailingAnchor constant:8],
        [self.upgradeAllT2ToT3Button.centerYAnchor constraintEqualToAnchor:self.liveTierControl.centerYAnchor],

        [self.clearAOTButton.trailingAnchor constraintEqualToAnchor:optCard.trailingAnchor constant:-12],
        [self.clearAOTButton.centerYAnchor constraintEqualToAnchor:self.liveTierControl.centerYAnchor],
        [self.clearAOTButton.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.upgradeAllT2ToT3Button.trailingAnchor constant:8],

        [kpiRow.topAnchor constraintEqualToAnchor:self.liveTierControl.bottomAnchor constant:8],
        [kpiRow.leadingAnchor constraintEqualToAnchor:optCard.leadingAnchor constant:12],
        [kpiRow.trailingAnchor constraintEqualToAnchor:optCard.trailingAnchor constant:-12],
        [kpiRow.bottomAnchor constraintEqualToAnchor:optCard.bottomAnchor constant:-10],

        // Bottom 2-Tab Card
        [exeCard.topAnchor constraintEqualToAnchor:optCard.bottomAnchor constant:10],
        [exeCard.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:14],
        [exeCard.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-14],
        [exeCard.bottomAnchor constraintEqualToAnchor:root.bottomAnchor constant:-14],
        [exeCard.heightAnchor constraintGreaterThanOrEqualToConstant:210],

        [self.bottomIcon.leadingAnchor constraintEqualToAnchor:exeCard.leadingAnchor constant:12],
        [self.bottomIcon.centerYAnchor constraintEqualToAnchor:self.bottomTabControl.centerYAnchor],
        [self.bottomIcon.widthAnchor constraintEqualToConstant:15],
        [self.bottomIcon.heightAnchor constraintEqualToConstant:15],

        [self.bottomTabControl.leadingAnchor constraintEqualToAnchor:self.bottomIcon.trailingAnchor constant:7],
        [self.bottomTabControl.topAnchor constraintEqualToAnchor:exeCard.topAnchor constant:9],

        [self.bottomSummaryBadge.trailingAnchor constraintEqualToAnchor:exeCard.trailingAnchor constant:-12],
        [self.bottomSummaryBadge.centerYAnchor constraintEqualToAnchor:self.bottomTabControl.centerYAnchor],
        [self.bottomSummaryBadge.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.bottomTabControl.trailingAnchor constant:10],

        // Tab 0 container
        [self.liveProcessesContainer.topAnchor constraintEqualToAnchor:self.bottomTabControl.bottomAnchor constant:8],
        [self.liveProcessesContainer.leadingAnchor constraintEqualToAnchor:exeCard.leadingAnchor constant:12],
        [self.liveProcessesContainer.trailingAnchor constraintEqualToAnchor:exeCard.trailingAnchor constant:-12],
        [self.liveProcessesContainer.bottomAnchor constraintEqualToAnchor:exeCard.bottomAnchor constant:-10],

        [self.procViewModeControl.leadingAnchor constraintEqualToAnchor:self.liveProcessesContainer.leadingAnchor],
        [self.procViewModeControl.topAnchor constraintEqualToAnchor:self.liveProcessesContainer.topAnchor],

        [self.heatmapSizeControl.leadingAnchor constraintEqualToAnchor:self.procViewModeControl.trailingAnchor constant:6],
        [self.heatmapSizeControl.centerYAnchor constraintEqualToAnchor:self.procViewModeControl.centerYAnchor],

        [self.procSearchField.leadingAnchor constraintEqualToAnchor:self.heatmapSizeControl.trailingAnchor constant:8],
        [self.procSearchField.centerYAnchor constraintEqualToAnchor:self.procViewModeControl.centerYAnchor],
        [self.procSearchField.widthAnchor constraintEqualToConstant:165],

        [self.procRefreshButton.trailingAnchor constraintEqualToAnchor:self.liveProcessesContainer.trailingAnchor],
        [self.procRefreshButton.centerYAnchor constraintEqualToAnchor:self.procViewModeControl.centerYAnchor],

        [self.procSourceLabel.trailingAnchor constraintEqualToAnchor:self.procRefreshButton.leadingAnchor constant:-8],
        [self.procSourceLabel.centerYAnchor constraintEqualToAnchor:self.procViewModeControl.centerYAnchor],
        [self.procSourceLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.procSearchField.trailingAnchor constant:8],

        [self.heatmapContainer.topAnchor constraintEqualToAnchor:self.procViewModeControl.bottomAnchor constant:6],
        [self.heatmapContainer.leadingAnchor constraintEqualToAnchor:self.liveProcessesContainer.leadingAnchor],
        [self.heatmapContainer.trailingAnchor constraintEqualToAnchor:self.liveProcessesContainer.trailingAnchor],
        [self.heatmapContainer.bottomAnchor constraintEqualToAnchor:self.liveProcessesContainer.bottomAnchor],

        [self.heatmapLegendLabel.topAnchor constraintEqualToAnchor:self.heatmapContainer.topAnchor],
        [self.heatmapLegendLabel.leadingAnchor constraintEqualToAnchor:self.heatmapContainer.leadingAnchor],
        [self.heatmapLegendLabel.trailingAnchor constraintEqualToAnchor:self.heatmapContainer.trailingAnchor],

        [self.heatmapView.topAnchor constraintEqualToAnchor:self.heatmapLegendLabel.bottomAnchor constant:4],
        [self.heatmapView.leadingAnchor constraintEqualToAnchor:self.heatmapContainer.leadingAnchor],
        [self.heatmapView.trailingAnchor constraintEqualToAnchor:self.heatmapContainer.trailingAnchor],
        [self.heatmapView.bottomAnchor constraintEqualToAnchor:self.heatmapBoostButton.topAnchor constant:-5],

        [self.heatmapBoostButton.trailingAnchor constraintEqualToAnchor:self.heatmapContainer.trailingAnchor],
        [self.heatmapBoostButton.bottomAnchor constraintEqualToAnchor:self.heatmapContainer.bottomAnchor],
        [self.heatmapBoostButton.heightAnchor constraintEqualToConstant:20],

        [self.heatmapSelectedLabel.leadingAnchor constraintEqualToAnchor:self.heatmapContainer.leadingAnchor],
        [self.heatmapSelectedLabel.centerYAnchor constraintEqualToAnchor:self.heatmapBoostButton.centerYAnchor],
        [self.heatmapSelectedLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.heatmapBoostButton.leadingAnchor constant:-8],

        [procScroll.topAnchor constraintEqualToAnchor:self.procViewModeControl.bottomAnchor constant:6],
        [procScroll.leadingAnchor constraintEqualToAnchor:self.liveProcessesContainer.leadingAnchor],
        [procScroll.trailingAnchor constraintEqualToAnchor:self.liveProcessesContainer.trailingAnchor],
        [procScroll.bottomAnchor constraintEqualToAnchor:self.liveProcessesContainer.bottomAnchor],

        [self.emptyProcLabel.centerXAnchor constraintEqualToAnchor:procScroll.centerXAnchor],
        [self.emptyProcLabel.centerYAnchor constraintEqualToAnchor:procScroll.centerYAnchor constant:10],
        [self.emptyProcLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:procScroll.leadingAnchor constant:20],
        [self.emptyProcLabel.trailingAnchor constraintLessThanOrEqualToAnchor:procScroll.trailingAnchor constant:-20],

        // Tab 1 container
        [self.priorityListContainer.topAnchor constraintEqualToAnchor:self.bottomTabControl.bottomAnchor constant:8],
        [self.priorityListContainer.leadingAnchor constraintEqualToAnchor:exeCard.leadingAnchor constant:12],
        [self.priorityListContainer.trailingAnchor constraintEqualToAnchor:exeCard.trailingAnchor constant:-12],
        [self.priorityListContainer.bottomAnchor constraintEqualToAnchor:exeCard.bottomAnchor constant:-10],

        [exeSub.leadingAnchor constraintEqualToAnchor:self.priorityListContainer.leadingAnchor],
        [exeSub.trailingAnchor constraintEqualToAnchor:self.priorityListContainer.trailingAnchor],
        [exeSub.topAnchor constraintEqualToAnchor:self.priorityListContainer.topAnchor],

        [self.addExeField.leadingAnchor constraintEqualToAnchor:self.priorityListContainer.leadingAnchor],
        [self.addExeField.topAnchor constraintEqualToAnchor:exeSub.bottomAnchor constant:7],
        [self.addExeField.trailingAnchor constraintEqualToAnchor:self.addExeButton.leadingAnchor constant:-6],

        [self.addExeButton.trailingAnchor constraintEqualToAnchor:self.browseExeButton.leadingAnchor constant:-6],
        [self.addExeButton.centerYAnchor constraintEqualToAnchor:self.addExeField.centerYAnchor],

        [self.browseExeButton.trailingAnchor constraintEqualToAnchor:self.restoreDefaultsButton.leadingAnchor constant:-6],
        [self.browseExeButton.centerYAnchor constraintEqualToAnchor:self.addExeField.centerYAnchor],

        [self.restoreDefaultsButton.trailingAnchor constraintEqualToAnchor:self.priorityListContainer.trailingAnchor],
        [self.restoreDefaultsButton.centerYAnchor constraintEqualToAnchor:self.addExeField.centerYAnchor],

        [scroll.topAnchor constraintEqualToAnchor:self.addExeField.bottomAnchor constant:8],
        [scroll.leadingAnchor constraintEqualToAnchor:self.priorityListContainer.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.priorityListContainer.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.tier3PanelView.topAnchor constant:-8],

        [self.tier3PanelView.leadingAnchor constraintEqualToAnchor:self.priorityListContainer.leadingAnchor],
        [self.tier3PanelView.trailingAnchor constraintEqualToAnchor:self.priorityListContainer.trailingAnchor],
        [self.tier3PanelView.bottomAnchor constraintEqualToAnchor:self.priorityListContainer.bottomAnchor],
        [self.tier3PanelView.heightAnchor constraintEqualToConstant:56],

        [self.emptyTableLabel.centerXAnchor constraintEqualToAnchor:scroll.centerXAnchor],
        [self.emptyTableLabel.centerYAnchor constraintEqualToAnchor:scroll.centerYAnchor constant:10],
        [self.emptyTableLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:scroll.leadingAnchor constant:16],
        [self.emptyTableLabel.trailingAnchor constraintLessThanOrEqualToAnchor:scroll.trailingAnchor constant:-16],
    ]];

    [self applyBottomTabSelection:0];
    [self applyLiveProcessesViewMode:0];
    [self refreshPriorityTableUI];
    [self refreshLiveProcessesUI];
    [self refreshTier3OptimizerUI];
}

- (NSView *)makeVerticalHairline {
    NSView *line = [[NSView alloc] initWithFrame:NSZeroRect];
    line.translatesAutoresizingMaskIntoConstraints = NO;
    line.wantsLayer = YES;
    line.layer.backgroundColor = [NSColor.separatorColor colorWithAlphaComponent:0.5].CGColor;
    [NSLayoutConstraint activateConstraints:@[
        [line.widthAnchor constraintEqualToConstant:1.0],
        [line.heightAnchor constraintEqualToConstant:58.0],
    ]];
    return line;
}

- (NSView *)makeKPITileWithTitle:(NSString *)title
                        valueOut:(NSTextField *__strong *)valueOut
                          subOut:(NSTextField *__strong *)subOut
                        meterOut:(VIMPerfMeterView *__strong _Nullable *)meterOut
                            tint:(NSColor *)tint {
    NSView *box = [[NSView alloc] initWithFrame:NSZeroRect];
    box.translatesAutoresizingMaskIntoConstraints = NO;

    NSTextField *t = VIMMakeLabel(title, 10.0, NSFontWeightMedium, NSColor.secondaryLabelColor, NO);
    NSTextField *v = VIMMakeLabel(@"—", 14.0, NSFontWeightBold, NSColor.labelColor, YES);
    NSTextField *s = VIMMakeLabel(@"", 10.0, NSFontWeightRegular, NSColor.tertiaryLabelColor, YES);

    [box addSubview:t];
    [box addSubview:v];
    [box addSubview:s];

    NSMutableArray<NSLayoutConstraint *> *cs = [@[
        [t.topAnchor constraintEqualToAnchor:box.topAnchor],
        [t.leadingAnchor constraintEqualToAnchor:box.leadingAnchor],
        [t.trailingAnchor constraintEqualToAnchor:box.trailingAnchor],

        [v.topAnchor constraintEqualToAnchor:t.bottomAnchor constant:3],
        [v.leadingAnchor constraintEqualToAnchor:box.leadingAnchor],
        [v.trailingAnchor constraintEqualToAnchor:box.trailingAnchor],
    ] mutableCopy];

    if (meterOut) {
        VIMPerfMeterView *m = [[VIMPerfMeterView alloc] initWithFrame:NSZeroRect];
        m.tintColor = tint;
        [box addSubview:m];
        [cs addObjectsFromArray:@[
            [m.topAnchor constraintEqualToAnchor:v.bottomAnchor constant:5],
            [m.leadingAnchor constraintEqualToAnchor:box.leadingAnchor],
            [m.trailingAnchor constraintEqualToAnchor:box.trailingAnchor],
            [m.heightAnchor constraintEqualToConstant:5.0],
            [s.topAnchor constraintEqualToAnchor:m.bottomAnchor constant:4],
            [s.leadingAnchor constraintEqualToAnchor:box.leadingAnchor],
            [s.trailingAnchor constraintEqualToAnchor:box.trailingAnchor],
        ]];
        *meterOut = m;
    } else {
        [cs addObjectsFromArray:@[
            [s.topAnchor constraintEqualToAnchor:v.bottomAnchor constant:4],
            [s.leadingAnchor constraintEqualToAnchor:box.leadingAnchor],
            [s.trailingAnchor constraintEqualToAnchor:box.trailingAnchor],
        ]];
    }
    [NSLayoutConstraint activateConstraints:cs];
    if (valueOut) *valueOut = v;
    if (subOut) *subOut = s;
    return box;
}

#pragma mark - Presentation & Timer Control

- (void)showMonitorRelativeToWindow:(nullable NSWindow *)parentWindow {
    if (!self.window.isVisible && parentWindow) {
        NSRect p = parentWindow.frame;
        NSRect f = self.window.frame;
        NSPoint origin = NSMakePoint(NSMaxX(p) - NSWidth(f) - 24.0,
                                     NSMaxY(p) - NSHeight(f) - 48.0);
        NSScreen *screen = parentWindow.screen ?: NSScreen.mainScreen;
        if (screen) {
            NSRect vis = screen.visibleFrame;
            origin.x = fmax(vis.origin.x + 12.0, fmin(origin.x, NSMaxX(vis) - NSWidth(f) - 12.0));
            origin.y = fmax(vis.origin.y + 12.0, fmin(origin.y, NSMaxY(vis) - NSHeight(f) - 12.0));
        }
        [self.window setFrameOrigin:origin];
    }
    [self showWindow:nil];
    [self.window makeKeyAndOrderFront:nil];
    [self startTimerIfNeeded];
    [self sampleNow];
    if (self.lastRunningState && self.rawGuestProcesses.count == 0 &&
        [self.dataSource respondsToSelector:@selector(performanceMonitorRefreshGuestProcesses)]) {
        [self.dataSource performanceMonitorRefreshGuestProcesses];
    }
}

- (void)selectBottomTab:(NSInteger)tabIndex {
    NSInteger clamped = (tabIndex == 1) ? 1 : 0;
    self.userSelectedTab = YES;
    self.bottomTabControl.selectedSegment = clamped;
    [self applyBottomTabSelection:clamped];
}

- (void)selectLiveProcessesViewMode:(NSInteger)viewMode {
    NSInteger clamped = (viewMode == 1) ? 1 : 0;
    self.procViewModeControl.selectedSegment = clamped;
    [self applyLiveProcessesViewMode:clamped];
}

- (void)liveProcessesViewModeChanged:(NSSegmentedControl *)sender {
    [self applyLiveProcessesViewMode:sender.selectedSegment];
}

- (void)applyLiveProcessesViewMode:(NSInteger)viewMode {
    BOOL showHeatmap = (viewMode == 0);
    self.heatmapContainer.hidden = !showHeatmap;
    self.heatmapSizeControl.hidden = !showHeatmap;
    self.procScrollView.hidden = showHeatmap;
    if (showHeatmap) {
        self.emptyProcLabel.hidden = YES;
        self.heatmapView.processes = self.filteredGuestProcesses;
        [self.heatmapView setNeedsDisplay:YES];
    } else {
        self.emptyProcLabel.hidden = (self.filteredGuestProcesses.count > 0);
    }
}

- (void)populateHeatmapLegendLabel {
    NSArray<NSDictionary *> *items = @[
        @{@"c": NSColor.systemPurpleColor, @"t": @"Tier-3"},
        @{@"c": [NSColor colorWithSRGBRed:0.85 green:0.47 blue:0.02 alpha:1.0], @"t": @"T2 Max"},
        @{@"c": NSColor.systemBlueColor, @"t": @"Tier-2"},
        @{@"c": [NSColor colorWithSRGBRed:0.88 green:0.31 blue:0.20 alpha:1.0], @"t": @"Hot CPU"},
        @{@"c": NSColor.systemTealColor, @"t": @"AOT"},
        @{@"c": NSColor.secondaryLabelColor, @"t": @"Idle"},
    ];
    NSMutableAttributedString *attr = [[NSMutableAttributedString alloc] init];
    NSFont *font = [NSFont systemFontOfSize:10.0 weight:NSFontWeightMedium];
    for (NSUInteger i = 0; i < items.count; i++) {
        if (i > 0) {
            [attr appendAttributedString:[[NSAttributedString alloc] initWithString:@"  " attributes:@{NSFontAttributeName: font}]];
        }
        [attr appendAttributedString:[[NSAttributedString alloc] initWithString:@"● " attributes:@{
            NSFontAttributeName: font,
            NSForegroundColorAttributeName: items[i][@"c"],
        }]];
        [attr appendAttributedString:[[NSAttributedString alloc] initWithString:items[i][@"t"] attributes:@{
            NSFontAttributeName: font,
            NSForegroundColorAttributeName: NSColor.secondaryLabelColor,
        }]];
    }
    self.heatmapLegendLabel.attributedStringValue = attr;
}

- (void)heatmapSizeMetricChanged:(NSSegmentedControl *)sender {
    NSInteger seg = sender.selectedSegment;
    if (seg == 1) self.heatmapView.sizeMetric = VIMHeatmapSizeMetricAOT;
    else if (seg == 2) self.heatmapView.sizeMetric = VIMHeatmapSizeMetricMemory;
    else self.heatmapView.sizeMetric = VIMHeatmapSizeMetricCPU;
}

- (void)handleHeatmapSelectionChanged:(nullable NSDictionary<NSString *, id> *)proc {
    NSString *name = [proc[@"name"] isKindOfClass:NSString.class] ? proc[@"name"] : nil;
    self.selectedHeatmapProcessName = name;
    if (!proc || !name.length) {
        self.heatmapSelectedLabel.stringValue = VIMPerfText(@"Click a tile to inspect · Drag between Tier zones to switch live",
                                                            @"点击色块查看详情 · 跨 Tier 分区拖放即可免重启切换优化层级");
        self.heatmapBoostButton.hidden = YES;
        return;
    }
    double cpu = [proc[@"cpu_percent"] doubleValue];
    uint64_t aotTotal = [proc[@"aot_total"] unsignedLongLongValue];
    uint64_t aotT2 = [proc[@"aot_t2"] unsignedLongLongValue];
    uint64_t aotT3 = [proc[@"aot_t3"] unsignedLongLongValue];
    NSInteger tier = [proc[@"assigned_tier"] integerValue] ?: 2;
    self.heatmapSelectedLabel.stringValue = [NSString stringWithFormat:
        @"%@ · Tier-%ld · CPU %.0f%% · %llu AOT (T2:%llu · T3:%llu)",
        name, (long)tier, isfinite(cpu) ? cpu : 0.0, aotTotal, aotT2, aotT3];

    BOOL canBoost = self.lastRunningState && self.lastIsHVDBT && (tier != 3);
    self.heatmapBoostButton.hidden = !canBoost;
    if (canBoost) {
        self.heatmapBoostButton.title = [NSString stringWithFormat:
            VIMPerfText(@"Boost “%@” to Tier-3 Live", @"将 “%@” 升至 Tier-3"), name];
    }

    // Sync selection with Live Processes table
    for (NSUInteger i = 0; i < self.filteredGuestProcesses.count; i++) {
        NSString *n = [self.filteredGuestProcesses[i][@"name"] isKindOfClass:NSString.class] ? self.filteredGuestProcesses[i][@"name"] : @"";
        if ([n.lowercaseString isEqualToString:name.lowercaseString]) {
            [self.procTableView selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO];
            break;
        }
    }
}

- (void)handleHeatmapDragProcess:(NSString *)exeName toTier:(NSInteger)targetTier {
    if (!exeName.length || targetTier < 1 || targetTier > 3) return;
    if ([self.dataSource respondsToSelector:@selector(performanceMonitorSetLiveTier:forProcess:)]) {
        [self.dataSource performanceMonitorSetLiveTier:targetTier forProcess:exeName];
        [self sampleNow];
    }
}

- (void)boostSelectedHeatmapProcess:(id)sender {
    (void)sender;
    if (!self.selectedHeatmapProcessName.length) return;
    if ([self.dataSource respondsToSelector:@selector(performanceMonitorPromoteProcessToTier3:persistAlways:)]) {
        [self.dataSource performanceMonitorPromoteProcessToTier3:self.selectedHeatmapProcessName persistAlways:NO];
        [self sampleNow];
    }
}

- (void)liveExecutionTierChanged:(NSSegmentedControl *)sender {
    NSInteger tier = sender.selectedSegment + 1;
    if (tier < 1 || tier > 3) return;
    if ([self.dataSource respondsToSelector:@selector(performanceMonitorSetLiveExecutionTier:scope:)]) {
        NSString *scope = self.lastLiveTierScope.length ? self.lastLiveTierScope : @"priority";
        if ([self.dataSource performanceMonitorSetLiveExecutionTier:tier scope:scope]) {
            self.lastLiveActiveMaxTier = tier;
            [self sampleNow];
        }
    }
}

- (void)liveTierScopeChanged:(NSSegmentedControl *)sender {
    NSString *scope = (sender.selectedSegment == 1) ? @"all" : @"priority";
    NSInteger targetTier = [scope isEqualToString:@"all"] ? 3 : MAX((NSInteger)1, MIN((NSInteger)3, self.lastLiveActiveMaxTier));
    if ([self.dataSource respondsToSelector:@selector(performanceMonitorSetLiveExecutionTier:scope:)]) {
        if ([self.dataSource performanceMonitorSetLiveExecutionTier:targetTier scope:scope]) {
            self.lastLiveActiveMaxTier = targetTier;
            self.lastLiveTierScope = scope;
            [self sampleNow];
        }
    }
}

- (void)upgradeAllTier2ToTier3Clicked:(id)sender {
    (void)sender;
    if ([self.dataSource respondsToSelector:@selector(performanceMonitorSetLiveExecutionTier:scope:)]) {
        if ([self.dataSource performanceMonitorSetLiveExecutionTier:3 scope:@"all"]) {
            self.lastLiveActiveMaxTier = 3;
            self.lastLiveTierScope = @"all";
            self.liveTierControl.selectedSegment = 2;
            self.liveTierScopeControl.selectedSegment = 1;
            [self sampleNow];
        }
    }
}

- (void)bottomTabChanged:(NSSegmentedControl *)sender {
    self.userSelectedTab = YES;
    [self applyBottomTabSelection:sender.selectedSegment];
}

- (void)applyBottomTabSelection:(NSInteger)tabIndex {
    BOOL showProcs = (tabIndex == 0);
    self.liveProcessesContainer.hidden = !showProcs;
    self.priorityListContainer.hidden = showProcs;
    if (showProcs) {
        self.bottomIcon.image = [NSImage imageWithSystemSymbolName:@"list.bullet.rectangle.portrait.fill" accessibilityDescription:@"Processes"];
        self.bottomIcon.contentTintColor = NSColor.systemBlueColor;
    } else {
        self.bottomIcon.image = [NSImage imageWithSystemSymbolName:@"flame.fill" accessibilityDescription:@"Priority"];
        self.bottomIcon.contentTintColor = NSColor.systemOrangeColor;
    }
    [self updateBottomSummaryBadge];
}

- (void)updateBottomSummaryBadge {
    if (self.bottomTabControl.selectedSegment == 0) {
        NSUInteger total = self.rawGuestProcesses.count;
        NSUInteger boosted = 0;
        for (NSDictionary *p in self.rawGuestProcesses) {
            NSDictionary *match = [self priorityEntryMatchingName:p[@"name"]];
            if (match && [match[@"Enabled"] boolValue]) boosted++;
        }
        if (total > 0) {
            self.bottomSummaryBadge.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"%lu running · %lu boosted", @"%lu 个进程 · %lu 个已加速"),
                (unsigned long)total, (unsigned long)boosted];
        } else {
            self.bottomSummaryBadge.stringValue = self.lastRunningState
                ? VIMPerfText(@"VMware Tools appInfo", @"VMware Tools 监控")
                : VIMPerfText(@"VM stopped", @"未开机");
        }
    } else {
        NSUInteger enabledCount = 0;
        for (NSDictionary *d in self.priorityEntries) {
            if ([d[@"Enabled"] boolValue]) enabledCount++;
        }
        uint64_t prioPages = MAX(self.hvdbtPrioLoaded, (uint64_t)self.prioSidecarPageCount);
        uint64_t prioPinned = MAX(self.hvdbtPrioPinned, (uint64_t)self.aotPinnedEntryCount);
        if (self.hvdbtPrioPromoted > 0 || prioPinned > 0) {
            self.bottomSummaryBadge.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"%lu/%lu on · %@ pg · %@ T2 · %@ pin", @"启用 %lu/%lu · %@ 页 · %@ 晋升 · %@ 锁定"),
                (unsigned long)enabledCount, (unsigned long)self.priorityEntries.count,
                VIMFormatCountWithCommas(prioPages),
                VIMFormatCountWithCommas(self.hvdbtPrioPromoted),
                VIMFormatCountWithCommas(prioPinned)];
        } else if (prioPages > 0) {
            self.bottomSummaryBadge.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"%lu enabled / %lu total · %@ PE pages", @"已启用 %lu / 共 %lu 项 · %@ PE 代码页"),
                (unsigned long)enabledCount, (unsigned long)self.priorityEntries.count,
                VIMFormatCountWithCommas(prioPages)];
        } else {
            self.bottomSummaryBadge.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"%lu enabled / %lu total", @"已启用 %lu / 共 %lu 项"),
                (unsigned long)enabledCount, (unsigned long)self.priorityEntries.count];
        }
    }
}

- (void)noteSessionStateChanged {
    if (self.window.isVisible) {
        [self sampleNow];
    }
}

- (void)startTimerIfNeeded {
    [self.sampleTimer invalidate];
    self.sampleTimer = nil;
    if (self.paused || !self.window.isVisible) return;
    __weak typeof(self) weakSelf = self;
    self.sampleTimer = [NSTimer scheduledTimerWithTimeInterval:self.sampleInterval repeats:YES block:^(NSTimer *timer) {
        (void)timer;
        [weakSelf sampleNow];
    }];
    self.sampleTimer.tolerance = self.sampleInterval * 0.15;
    [NSRunLoop.mainRunLoop addTimer:self.sampleTimer forMode:NSRunLoopCommonModes];
}

- (void)stopMonitoring {
    [self.sampleTimer invalidate];
    self.sampleTimer = nil;
}

- (void)windowDidDeminiaturize:(NSNotification *)notification {
    (void)notification;
    [self startTimerIfNeeded];
    [self sampleNow];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [self stopMonitoring];
}

- (void)sampleRateChanged:(NSSegmentedControl *)sender {
    const NSTimeInterval rates[3] = {0.5, 1.0, 2.0};
    NSInteger idx = sender.selectedSegment;
    if (idx >= 0 && idx < 3) {
        self.sampleInterval = rates[idx];
        [self startTimerIfNeeded];
    }
}

- (void)togglePaused:(id)sender {
    (void)sender;
    self.paused = !self.paused;
    self.pauseButton.image = [NSImage imageWithSystemSymbolName:self.paused ? @"play.fill" : @"pause.fill"
                                       accessibilityDescription:self.paused ? @"Resume" : @"Pause"];
    if (self.paused) {
        [self.sampleTimer invalidate];
        self.sampleTimer = nil;
    } else {
        [self startTimerIfNeeded];
        [self sampleNow];
    }
}

- (void)toggleFloatOnTop:(id)sender {
    (void)sender;
    self.floatingOnTop = !self.floatingOnTop;
    self.window.level = self.floatingOnTop ? NSFloatingWindowLevel : NSNormalWindowLevel;
    self.pinButton.image = [NSImage imageWithSystemSymbolName:self.floatingOnTop ? @"pin.fill" : @"pin"
                                     accessibilityDescription:@"Float on Top"];
    self.pinButton.contentTintColor = self.floatingOnTop ? NSColor.systemBlueColor : nil;
}

#pragma mark - Live Telemetry Sampling

- (void)resetProcessTracking {
    self.hasPrevRusage = NO;
    self.hasPrevBlockStats = NO;
    self.qmpReadBps = 0;
    self.qmpWriteBps = 0;
    self.qmpIOPS = 0;
    self.qmpBlockStatsFresh = NO;
    self.hvdbtTakenOver = NO;
    [self.hvdbtJoinedCPUs removeAllObjects];
    self.hvdbtRingEvictions = 0;
    self.hvdbtLastSlotCCUsed = 0;
    self.hvdbtLastSlotCCCap = 0;
    self.hvdbtLastSlotBlkUsed = 0;
    self.hvdbtLastSlotBlkCap = 0;
    self.hvdbtPrioLoaded = 0;
    self.hvdbtPrioMatched = 0;
    self.hvdbtPrioPromoted = 0;
    self.hvdbtPrioPinned = 0;
    self.hvdbtPrioMatchedExes = 0;
    self.gpuPipelineCompiles = 0;
    self.gpuLastCompileMs = 0;
    self.gpuSVGA3DReady = NO;
    self.gpuZeroCopyEnabled = NO;
    self.trackedLogOffset = 0;
}

- (void)refreshAOTCacheHeaderAtPath:(NSString *)aotPath {
    if (!aotPath.length) {
        self.aotValid = NO;
        self.aotEntryCount = 0;
        self.aotT2EntryCount = 0;
        self.aotPinnedEntryCount = 0;
        self.aotTier3EntryCount = 0;
        self.aotFileBytes = 0;
        return;
    }
    struct stat st;
    if (stat(aotPath.fileSystemRepresentation, &st) != 0) {
        self.aotValid = NO;
        self.aotEntryCount = 0;
        self.aotT2EntryCount = 0;
        self.aotPinnedEntryCount = 0;
        self.aotTier3EntryCount = 0;
        self.aotFileBytes = 0;
        self.lastAOTMTime = 0;
        self.lastAOTSize = 0;
        return;
    }
    if (st.st_mtime == self.lastAOTMTime && st.st_size == self.lastAOTSize && self.aotValid) {
        return;
    }
    self.lastAOTMTime = st.st_mtime;
    self.lastAOTSize = st.st_size;
    self.aotFileBytes = (uint64_t)st.st_size;
    self.aotValid = NO;
    self.aotEntryCount = 0;
    self.aotT2EntryCount = 0;
    self.aotPinnedEntryCount = 0;
    self.aotTier3EntryCount = 0;

    uint32_t total = 0, t2 = 0, pinned = 0, t3 = 0;
    if ([VIMAOTOptimizerController inspectAOTCacheAtPath:aotPath
                                             totalBlocks:&total
                                             tier2Blocks:&t2
                                            pinnedBlocks:&pinned
                                             tier3Blocks:&t3]) {
        self.aotValid = YES;
        self.aotEntryCount = total;
        self.aotT2EntryCount = t2;
        self.aotPinnedEntryCount = pinned;
        self.aotTier3EntryCount = t3;
        return;
    }

    int fd = open(aotPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return;
    VIMAotDiskHeader hdr;
    ssize_t n = pread(fd, &hdr, sizeof(hdr), 0);
    close(fd);
    if (n == (ssize_t)sizeof(hdr) && memcmp(hdr.magic, "HVDBTAOT", 8) == 0 && hdr.header_bytes == sizeof(hdr)) {
        self.aotValid = YES;
        self.aotEntryCount = hdr.entry_count;
        self.aotT2EntryCount = hdr.t2_entry_count;
        self.aotPinnedEntryCount = hdr.pinned_entry_count;
        if (hdr.file_bytes > 0) self.aotFileBytes = hdr.file_bytes;
    }
}

- (void)refreshTier3StatusCache {
    NSDictionary *status = [[VIMAOTOptimizerController sharedController] lastStatusForMachine:self.machine];
    self.lastTier3Status = status;
    NSMutableSet<NSString *> *mods = [NSMutableSet set];
    if ([status[@"modules"] isKindOfClass:NSArray.class]) {
        for (id item in (NSArray *)status[@"modules"]) {
            if ([item isKindOfClass:NSString.class] && [(NSString *)item length]) {
                [mods addObject:[(NSString *)item lowercaseString]];
            }
        }
    }
    self.tier3ModuleNamesLower = mods;
}

- (void)handleTier3OptimizerUpdate:(NSNotification *)note {
    (void)note;
    VIMMachine *fresh = [VIMMachine loadURL:self.machine.URL error:NULL];
    if ([fresh.configuration[@"Identifier"] isEqual:self.machine.configuration[@"Identifier"]]) self.machine = fresh;
    self.lastAOTMTime = 0;
    self.lastAOTSize = 0;
    NSString *aotPath = [[VIMAOTOptimizerController sharedController] aotCachePathForMachine:self.machine];
    [self refreshAOTCacheHeaderAtPath:aotPath];
    [self refreshTier3OptimizerUI];
    [self refreshLiveProcessesUI];
}

- (void)refreshTier3OptimizerUI {
    [self refreshTier3StatusCache];
    VIMAOTOptimizerController *opt = [VIMAOTOptimizerController sharedController];
    BOOL optimizingThis = [opt isOptimizingMachine:self.machine];
    BOOL vmRunning = self.lastRunningState || [VIMSession isRunningMachine:self.machine];
    BOOL autoEnabled = self.machine.autoTier3AOTOnIdleAC;
    NSDictionary *last = self.lastTier3Status;
    double lastEpoch = [last[@"lastRunEpoch"] isKindOfClass:NSNumber.class] ? [last[@"lastRunEpoch"] doubleValue] : 0.0;
    NSString *relTime = VIMFormatTimeAgo(lastEpoch);
    uint32_t t3Blocks = self.aotTier3EntryCount;

    // 1. Update Tier-3 LLVM KPI tile (combines offline AOT count + live CEngine hvdbt-ctl.status!)
    NSDictionary *liveSt = self.lastLiveHVDBTStatus ?: @{};
    NSString *liveScope = [liveSt[@"tier_scope"] isKindOfClass:NSString.class]
        ? liveSt[@"tier_scope"]
        : (self.lastLiveTierScope.length ? self.lastLiveTierScope : @"priority");
    BOOL isAllScope = [liveScope isEqualToString:@"all"];
    uint64_t liveAnchorsT1 = [liveSt[@"anchors_t1"] unsignedLongLongValue];
    uint64_t liveAnchorsT2 = [liveSt[@"anchors_t2"] unsignedLongLongValue];
    uint64_t liveAnchorsT3 = [liveSt[@"anchors_t3"] unsignedLongLongValue];
    uint64_t liveCompiled = [liveSt[@"t3_compiled_live"] unsignedLongLongValue];
    uint64_t livePatched = [liveSt[@"t3_hotpatched_live"] unsignedLongLongValue];
    uint64_t liveQDepth = [liveSt[@"t3_queue_depth"] unsignedLongLongValue];
    uint64_t liveQueued = [liveSt[@"t3_queued"] isKindOfClass:NSNumber.class]
        ? [liveSt[@"t3_queued"] unsignedLongLongValue]
        : liveQDepth;
    uint64_t liveSkipped = [liveSt[@"t3_skipped"] unsignedLongLongValue];
    uint64_t liveErrors = [liveSt[@"t3_errors"] unsignedLongLongValue];
    uint64_t liveBusy = [liveSt[@"t3_busy"] unsignedLongLongValue];
    uint64_t livePrioT3Pages = [liveSt[@"prio_tier3_pages"] unsignedLongLongValue];
    uint64_t liveAOTHitsT3 = [liveSt[@"aot_hits_t3"] unsignedLongLongValue];
    NSString *rejectSummary = [liveSt[@"t3_reject_summary"] isKindOfClass:NSString.class]
        ? liveSt[@"t3_reject_summary"]
        : ([liveSt[@"t3_skip_reason"] isKindOfClass:NSString.class] ? liveSt[@"t3_skip_reason"] : @"");
    BOOL hasLiveT3Activity = vmRunning && (liveAnchorsT3 > 0 || (isAllScope && liveAnchorsT2 > 0) || liveCompiled > 0 || livePatched > 0 || liveBusy > 0 || liveQueued > 0 || liveSkipped > 0 || liveAOTHitsT3 > 0);

    if (optimizingThis) {
        self.kpiTier3Value.stringValue = [NSString stringWithFormat:@"%.0f%%", opt.progress * 100.0];
        self.kpiTier3Value.textColor = NSColor.systemPurpleColor;
        self.kpiTier3Sub.stringValue = VIMPerfText(@"LLVM -O3 optimizing…", @"LLVM -O3 优化中…");
    } else if (hasLiveT3Activity) {
        if (liveAnchorsT3 > 0 || liveAnchorsT2 > 0) {
            self.kpiTier3Value.stringValue = [NSString stringWithFormat:@"T3 %llu / T2 %llu", liveAnchorsT3, liveAnchorsT2];
        } else {
            self.kpiTier3Value.stringValue = (t3Blocks > 0)
                ? [NSString stringWithFormat:VIMPerfText(@"%@ blocks", @"%@ 块"), VIMFormatCountWithCommas(t3Blocks)]
                : [NSString stringWithFormat:VIMPerfText(@"%llu live", @"%llu 实时"), MAX(livePatched, liveAnchorsT3)];
        }
        self.kpiTier3Value.textColor = NSColor.systemPurpleColor;
        if (liveBusy > 0 || liveQueued > 0) {
            self.kpiTier3Sub.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"Q:%llu · T3:%llu/T2:%llu · skip:%llu", @"队列:%llu · T3:%llu/T2:%llu · 跳过:%llu"),
                liveQueued, liveAnchorsT3, liveAnchorsT2, liveSkipped];
        } else if (liveSkipped > 0 || liveErrors > 0) {
            self.kpiTier3Sub.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"T3:%llu/T2:%llu · skip:%llu · err:%llu", @"T3:%llu/T2:%llu · 跳过:%llu · 错:%llu"),
                liveAnchorsT3, liveAnchorsT2, liveSkipped, liveErrors];
        } else if (liveAOTHitsT3 > 0) {
            self.kpiTier3Sub.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"%@ hits · T3:%llu/T2:%llu", @"命中 %@ · T3:%llu/T2:%llu"),
                VIMFormatCountWithCommas(liveAOTHitsT3), liveAnchorsT3, liveAnchorsT2];
        } else {
            self.kpiTier3Sub.stringValue = [NSString stringWithFormat:
                VIMPerfText(@"Live:%llu · T3:%llu/T2:%llu (%@)", @"实时:%llu · T3:%llu/T2:%llu (%@)"),
                livePatched, liveAnchorsT3, liveAnchorsT2,
                isAllScope ? VIMPerfText(@"All", @"全部") : VIMPerfText(@"Priority", @"名单")];
        }
    } else if (t3Blocks > 0) {
        self.kpiTier3Value.stringValue = [NSString stringWithFormat:VIMPerfText(@"%@ blocks", @"%@ 块"),
                                          VIMFormatCountWithCommas(t3Blocks)];
        self.kpiTier3Value.textColor = NSColor.systemPurpleColor;
        self.kpiTier3Sub.stringValue = relTime.length
            ? [NSString stringWithFormat:VIMPerfText(@"Last run %@", @"上次 %@"), relTime]
            : VIMPerfText(@"LLVM -O3 cached", @"LLVM -O3 已缓存");
    } else {
        self.kpiTier3Value.stringValue = VIMPerfText(@"0 blocks", @"0 块");
        self.kpiTier3Value.textColor = NSColor.secondaryLabelColor;
        if (!opt.llvmAvailable) {
            self.kpiTier3Sub.stringValue = VIMPerfText(@"LLVM missing", @"缺少 LLVM");
        } else if (autoEnabled) {
            self.kpiTier3Sub.stringValue = VIMPerfText(@"Auto · AC+Idle", @"自动·插电空闲");
        } else {
            self.kpiTier3Sub.stringValue = VIMPerfText(@"Manual only", @"仅手动触发");
        }
    }

    // Build rich tooltip for the Tier-3 KPI tile
    NSMutableArray<NSString *> *tipLines = [NSMutableArray array];
    [tipLines addObject:[NSString stringWithFormat:VIMPerfText(@"Tier-3 LLVM AOT blocks: %@", @"Tier-3 LLVM AOT 块数：%@"),
                         VIMFormatCountWithCommas(t3Blocks)]];
    if (vmRunning && liveSt.count > 0) {
        [tipLines addObject:[NSString stringWithFormat:
            @"Live Runtime: scope=%@ · max_tier=%ld · T3/T2=%llu/%llu (T1:%llu) · queued=%llu · compiled=%llu · hotpatched=%llu · skipped=%llu · errors=%llu · T3 prio pages=%llu",
            liveScope, (long)self.lastLiveActiveMaxTier,
            liveAnchorsT3, liveAnchorsT2, liveAnchorsT1,
            liveQueued, liveCompiled, livePatched, liveSkipped, liveErrors, livePrioT3Pages]];
        if (rejectSummary.length > 0) {
            [tipLines addObject:[NSString stringWithFormat:@"Reject/Skip summary: %@", rejectSummary]];
        }
    }
    if (lastEpoch > 0.0) {
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.dateStyle = NSDateFormatterShortStyle;
        df.timeStyle = NSDateFormatterShortStyle;
        NSString *when = [df stringFromDate:[NSDate dateWithTimeIntervalSince1970:lastEpoch]];
        NSString *st = [last[@"status"] isKindOfClass:NSString.class] ? last[@"status"] : @"";
        [tipLines addObject:[NSString stringWithFormat:VIMPerfText(@"Last run: %@ (%@)", @"上次运行：%@（%@）"), when, st]];
        uint64_t lifted = [last[@"liftedLoops"] unsignedLongLongValue];
        uint64_t compiled = [last[@"compiledLoops"] unsignedLongLongValue];
        uint64_t injected = [last[@"injectedLoops"] unsignedLongLongValue];
        if (lifted || compiled || injected) {
            [tipLines addObject:[NSString stringWithFormat:@"Loops: lifted %llu · compiled %llu · injected %llu",
                                 lifted, compiled, injected]];
        }
        NSArray *mods = [last[@"modules"] isKindOfClass:NSArray.class] ? last[@"modules"] : @[];
        if (mods.count > 0) {
            NSArray *head = mods.count > 6 ? [mods subarrayWithRange:NSMakeRange(0, 6)] : mods;
            [tipLines addObject:[NSString stringWithFormat:@"Modules: %@%@",
                                 [head componentsJoinedByString:@", "],
                                 mods.count > 6 ? @"…" : @""]];
        }
    } else {
        [tipLines addObject:VIMPerfText(@"No offline Tier-3 LLVM run recorded yet.", @"尚未执行过 Tier-3 LLVM 离线优化。")];
    }
    if (opt.llvmVersionString.length) {
        [tipLines addObject:opt.llvmVersionString];
    }
    self.kpiTier3Tile.toolTip = [tipLines componentsJoinedByString:@"\n"];

    // 2. Update Tier-3 Offline Optimization Bar in Priority List tab
    self.tier3AutoCheckbox.state = autoEnabled ? NSControlStateValueOn : NSControlStateValueOff;

    if (optimizingThis) {
        self.tier3ActionButton.title = VIMPerfText(@"Cancel", @"取消");
        self.tier3ActionButton.enabled = YES;
        self.tier3ProgressMeter.hidden = NO;
        self.tier3ProgressMeter.fraction = opt.progress;
        self.tier3StatusLabel.stringValue = opt.statusText.length
            ? opt.statusText
            : VIMPerfText(@"Running Tier-3 LLVM optimization…", @"正在执行 Tier-3 LLVM 优化…");
        self.tier3StatusLabel.textColor = NSColor.systemPurpleColor;
    } else {
        self.tier3ActionButton.title = VIMPerfText(@"Optimize Now…", @"立即优化…");
        self.tier3ProgressMeter.hidden = YES;
        self.tier3ProgressMeter.fraction = 0.0;
        BOOL otherRunning = opt.running;
        self.tier3ActionButton.enabled = (!vmRunning && !otherRunning && opt.llvmAvailable && self.machine.windowsGuest && self.lastIsHVDBT);

        NSString *lastErr = [last[@"error"] isKindOfClass:NSString.class] ? last[@"error"] : @"";
        NSString *lastState = [last[@"status"] isKindOfClass:NSString.class] ? last[@"status"] : @"";

        if (!opt.llvmAvailable) {
            self.tier3StatusLabel.stringValue = VIMPerfText(@"Install Homebrew LLVM (brew install llvm)",
                                                            @"请先安装 Homebrew LLVM（brew install llvm）");
            self.tier3StatusLabel.textColor = NSColor.systemOrangeColor;
        } else if (vmRunning) {
            if (t3Blocks > 0) {
                self.tier3StatusLabel.stringValue = [NSString stringWithFormat:
                    VIMPerfText(@"%@ Tier-3 blocks cached · Shut down VM to run Tier-3 optimization",
                                @"已缓存 %@ 个 Tier-3 块 · 关闭虚拟机后可运行 Tier-3 优化"),
                    VIMFormatCountWithCommas(t3Blocks)];
                self.tier3StatusLabel.textColor = NSColor.systemPurpleColor;
            } else {
                self.tier3StatusLabel.stringValue = VIMPerfText(@"Shut down VM to run Tier-3 optimization",
                                                                @"关闭虚拟机后即可运行 Tier-3 离线优化");
                self.tier3StatusLabel.textColor = NSColor.secondaryLabelColor;
            }
        } else if (t3Blocks > 0) {
            self.tier3StatusLabel.stringValue = relTime.length
                ? [NSString stringWithFormat:VIMPerfText(@"%@ Tier-3 blocks cached · Last run %@",
                                                         @"已缓存 %@ 个 Tier-3 块 · 上次运行 %@"),
                   VIMFormatCountWithCommas(t3Blocks), relTime]
                : [NSString stringWithFormat:VIMPerfText(@"%@ Tier-3 blocks cached", @"已缓存 %@ 个 Tier-3 块"),
                   VIMFormatCountWithCommas(t3Blocks)];
            self.tier3StatusLabel.textColor = NSColor.systemPurpleColor;
        } else if ([lastState isEqualToString:@"error"] && lastErr.length) {
            self.tier3StatusLabel.stringValue = [NSString stringWithFormat:VIMPerfText(@"Last run failed: %@", @"上次失败：%@"), lastErr];
            self.tier3StatusLabel.textColor = NSColor.systemOrangeColor;
        } else if (autoEnabled) {
            self.tier3StatusLabel.stringValue = opt.onACPower
                ? VIMPerfText(@"Auto · AC + Idle ready", @"自动优化就绪 · 已接电源，空闲时自动执行")
                : VIMPerfText(@"Auto · Waiting for AC power & idle", @"自动优化等待中 · 接通电源且空闲时执行");
            self.tier3StatusLabel.textColor = NSColor.secondaryLabelColor;
        } else {
            self.tier3StatusLabel.stringValue = VIMPerfText(@"Manual · Click Optimize Now while VM is shut down",
                                                            @"手动模式 · 关机时点击“立即优化…”生成 Tier-3 缓存");
            self.tier3StatusLabel.textColor = NSColor.secondaryLabelColor;
        }
    }
}

- (void)toggleTier3AutoOptimize:(NSButton *)sender {
    BOOL enabled = (sender.state == NSControlStateValueOn);
    NSError *err = nil;
    if (![self.machine saveSettings:@{@"AutoTier3AOTOnIdleAC": @(enabled)} error:&err]) {
        sender.state = self.machine.autoTier3AOTOnIdleAC ? NSControlStateValueOn : NSControlStateValueOff;
        if (err) VIMPresentError(err, self.window);
        return;
    }
    [[VIMAOTOptimizerController sharedController] noteSettingsChangedForMachine:self.machine];
    [self refreshTier3OptimizerUI];
}

- (void)tier3OptimizeActionClicked:(id)sender {
    (void)sender;
    VIMAOTOptimizerController *opt = [VIMAOTOptimizerController sharedController];
    if ([opt isOptimizingMachine:self.machine]) {
        [opt cancelOptimizationForMachine:self.machine reason:@"Cancelled by user"];
        return;
    }
    NSError *err = nil;
    if (![opt startOptimizationForMachine:self.machine manual:YES error:&err] && err) {
        VIMPresentError(err, self.window);
    }
    [self refreshTier3OptimizerUI];
}

- (void)refreshPrioritySidecarAtPath:(NSString *)prioPath {
    if (!prioPath.length) {
        self.prioSidecarPageCount = 0;
        return;
    }
    struct stat st;
    if (stat(prioPath.fileSystemRepresentation, &st) != 0) {
        self.prioSidecarPageCount = 0;
        self.lastPrioSidecarMTime = 0;
        self.lastPrioSidecarSize = 0;
        return;
    }
    if (st.st_mtime == self.lastPrioSidecarMTime && st.st_size == self.lastPrioSidecarSize) {
        return;
    }
    self.lastPrioSidecarMTime = st.st_mtime;
    self.lastPrioSidecarSize = st.st_size;
    self.prioSidecarPageCount = 0;
    int fd = open(prioPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return;
    VIMHvPrioDiskHeader hdr;
    ssize_t n = pread(fd, &hdr, sizeof(hdr), 0);
    close(fd);
    if (n == (ssize_t)sizeof(hdr) && memcmp(hdr.magic, "HVPRIO01", 8) == 0 && hdr.version == 1U) {
        self.prioSidecarPageCount = hdr.count;
    }
}

- (void)pollSessionLogIncrementally:(NSString *)logPath {
    if (!logPath.length) return;
    struct stat st;
    if (stat(logPath.fileSystemRepresentation, &st) != 0) return;
    if (![self.trackedLogPath isEqualToString:logPath] || (unsigned long long)st.st_size < self.trackedLogOffset) {
        self.trackedLogPath = logPath;
        self.trackedLogOffset = 0;
        self.hvdbtTakenOver = NO;
        [self.hvdbtJoinedCPUs removeAllObjects];
        self.hvdbtRingEvictions = 0;
        self.hvdbtPrioLoaded = 0;
        self.hvdbtPrioMatched = 0;
        self.hvdbtPrioPromoted = 0;
        self.hvdbtPrioPinned = 0;
        self.hvdbtPrioMatchedExes = 0;
        self.gpuPipelineCompiles = 0;
        self.gpuSVGA3DReady = NO;
        self.gpuZeroCopyEnabled = NO;
    }
    if ((unsigned long long)st.st_size == self.trackedLogOffset) return;

    int fd = open(logPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return;
    // Cap a single catch-up read to the last 256 KiB of session.log (always covers the current boot).
    unsigned long long fileSize = (unsigned long long)st.st_size;
    unsigned long long startOff = self.trackedLogOffset;
    if (fileSize - startOff > 262144ULL) {
        startOff = fileSize - 262144ULL;
    }
    size_t toRead = (size_t)(fileSize - startOff);
    NSMutableData *buf = [NSMutableData dataWithLength:toRead];
    ssize_t got = pread(fd, buf.mutableBytes, toRead, (off_t)startOff);
    close(fd);
    if (got <= 0) return;
    self.trackedLogOffset = startOff + (unsigned long long)got;

    NSString *chunk = [[NSString alloc] initWithBytes:buf.bytes length:(NSUInteger)got encoding:NSUTF8StringEncoding];
    if (!chunk.length) {
        chunk = [[NSString alloc] initWithBytes:buf.bytes length:(NSUInteger)got encoding:NSISOLatin1StringEncoding];
    }
    if (!chunk.length) return;

    for (NSString *line in [chunk componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        if (!line.length) continue;
        if ([line containsString:@"Bundled runtime:"] ||
            [line containsString:@"Development override runtime:"] ||
            [line containsString:@"[ChimeraVM] Memory ordering:"]) {
            // New boot section inside session.log — reset per-boot live counters cleanly.
            self.hvdbtTakenOver = NO;
            [self.hvdbtJoinedCPUs removeAllObjects];
            self.hvdbtRingEvictions = 0;
            self.hvdbtLastSlotCCUsed = 0;
            self.hvdbtLastSlotCCCap = 0;
            self.hvdbtLastSlotBlkUsed = 0;
            self.hvdbtLastSlotBlkCap = 0;
            self.hvdbtPrioLoaded = 0;
            self.hvdbtPrioMatched = 0;
            self.hvdbtPrioPromoted = 0;
            self.hvdbtPrioPinned = 0;
            self.hvdbtPrioMatchedExes = 0;
            self.gpuPipelineCompiles = 0;
            self.gpuLastCompileMs = 0;
            self.gpuSVGA3DReady = NO;
            self.gpuZeroCopyEnabled = NO;
        } else if ([line containsString:@"hvdbt: the engine takes over"]) {
            self.hvdbtTakenOver = YES;
            [self.hvdbtJoinedCPUs addObject:@0];
        } else if ([line containsString:@"hvdbt: vCPU "]) {
            NSRange r = [line rangeOfString:@"hvdbt: vCPU "];
            if (r.location != NSNotFound) {
                int idx = [[line substringFromIndex:NSMaxRange(r)] intValue];
                self.hvdbtTakenOver = YES;
                [self.hvdbtJoinedCPUs addObject:@(idx)];
            }
        } else if ([line containsString:@"[hvdbt-ring-evict]"]) {
            unsigned long long ev = 0, ccU = 0, ccC = 0, blkU = 0, blkC = 0;
            const char *s = line.UTF8String;
            const char *pEv = strstr(s, "evictions=");
            if (pEv && sscanf(pEv, "evictions=%llu", &ev) == 1) self.hvdbtRingEvictions = ev;
            const char *pCC = strstr(s, "slot_cc=");
            if (pCC && sscanf(pCC, "slot_cc=%llu/%llu", &ccU, &ccC) == 2) {
                self.hvdbtLastSlotCCUsed = ccU;
                self.hvdbtLastSlotCCCap = ccC;
            }
            const char *pBlk = strstr(s, "slot_blk=");
            if (pBlk && sscanf(pBlk, "slot_blk=%llu/%llu", &blkU, &blkC) == 2) {
                self.hvdbtLastSlotBlkUsed = blkU;
                self.hvdbtLastSlotBlkCap = blkC;
            }
        } else if ([line containsString:@"Priority PE pages:"]) {
            const char *s = line.UTF8String;
            unsigned long long mex = 0, hpg = 0;
            const char *pm = strstr(s, "matched_exes=");
            if (pm && sscanf(pm, "matched_exes=%llu", &mex) == 1) self.hvdbtPrioMatchedExes = mex;
            const char *ph = strstr(s, "hashed_pages=");
            if (ph && sscanf(ph, "hashed_pages=%llu", &hpg) == 1 && hpg > self.hvdbtPrioLoaded) self.hvdbtPrioLoaded = hpg;
        } else if ([line containsString:@"[hvdbt-prio]"]) {
            const char *s = line.UTF8String;
            unsigned long long ld = 0;
            const char *pl = strstr(s, "loaded_pages=");
            if (pl && sscanf(pl, "loaded_pages=%llu", &ld) == 1) self.hvdbtPrioLoaded = ld;
        } else if ([line containsString:@"[hvdbt-prio-live]"] || [line containsString:@"[hvdbt-t2-summary]"]) {
            const char *s = line.UTF8String;
            unsigned long long v = 0;
            const char *p = NULL;
            if ((p = strstr(s, "priority_pages_loaded=")) && sscanf(p, "priority_pages_loaded=%llu", &v) == 1)
                self.hvdbtPrioLoaded = v;
            if ((p = strstr(s, "priority_pages_matched=")) && sscanf(p, "priority_pages_matched=%llu", &v) == 1)
                self.hvdbtPrioMatched = v;
            if ((p = strstr(s, "priority_t2_promoted=")) && sscanf(p, "priority_t2_promoted=%llu", &v) == 1)
                self.hvdbtPrioPromoted = v;
            if ((p = strstr(s, "priority_aot_pinned=")) && sscanf(p, "priority_aot_pinned=%llu", &v) == 1)
                self.hvdbtPrioPinned = v;
        } else if ([line containsString:@"VMVGA: SVGA3D initialized"]) {
            self.gpuSVGA3DReady = YES;
        } else if ([line containsString:@"VMVGA-IOSURFACE-ZC enabled"]) {
            self.gpuZeroCopyEnabled = YES;
        } else if ([line containsString:@"AERO-PIPELINE-COMPILE "]) {
            self.gpuPipelineCompiles++;
            NSRange r = [line rangeOfString:@"AERO-PIPELINE-COMPILE "];
            if (r.location != NSNotFound) {
                self.gpuLastCompileMs = (uint64_t)[[line substringFromIndex:NSMaxRange(r)] longLongValue];
            }
        }
    }
}

- (void)sampleNow {
    id<VIMPerformanceMonitorDataSource> registeredDS = [self.class activeDataSourceForMachine:self.machine];
    if (registeredDS && registeredDS != self.dataSource) {
        self.dataSource = registeredDS;
    }
    NSDictionary *snap = [self.dataSource performanceMonitorSnapshot] ?: @{};
    self.lastSnapshot = snap;
    BOOL running = [snap[@"running"] boolValue];
    BOOL vmPaused = running && ([snap[@"vmPaused"] boolValue] || [snap[@"runState"] isEqualToString:@"paused"]);
    pid_t pid = (pid_t)[snap[@"pid"] intValue];
    NSUInteger vcpus = MAX((NSUInteger)1, [snap[@"vcpuCount"] unsignedIntegerValue]);
    uint64_t memMiB = MAX(256ULL, [snap[@"memoryMiB"] unsignedLongLongValue]);
    NSString *guest = snap[@"guest"] ?: self.machine.guest ?: @"";
    NSString *backend = snap[@"cpuBackend"] ?: VIMCPUBackend(self.machine.configuration);
    BOOL isHVDBT = ![backend isEqualToString:@"tcg"];
    NSString *x87Mode = snap[@"x87Mode"] ?: VIMX87Mode(self.machine.configuration);
    NSString *aotPath = snap[@"aotCachePath"] ?: @"";
    NSString *prioPagesPath = snap[@"priorityPagesPath"] ?: @"";
    NSString *logPath = snap[@"sessionLogPath"] ?: @"";
    NSString *launchedPrio = snap[@"launchedPriorityExecutables"] ?: @"";
    BOOL runningStateChanged = (self.lastRunningState != running);
    BOOL launchedChanged = ![self.launchedPriorityEnvString isEqualToString:launchedPrio];
    if (launchedChanged || runningStateChanged) {
        self.launchedPriorityEnvString = launchedPrio;
        self.lastRunningState = running;
        if (!self.userSelectedTab) {
            NSInteger autoTab = running ? 0 : 1;
            self.bottomTabControl.selectedSegment = autoTab;
            [self applyBottomTabSelection:autoTab];
        }
        [self refreshPriorityTableUI];
        if (runningStateChanged && running && self.rawGuestProcesses.count == 0 &&
            [self.dataSource respondsToSelector:@selector(performanceMonitorRefreshGuestProcesses)]) {
            [self.dataSource performanceMonitorRefreshGuestProcesses];
        }
    }

    if (pid != self.lastPID) {
        pid_t prevPID = self.lastPID;
        self.lastPID = pid;
        [self resetProcessTracking];
        if (pid <= 0 || prevPID > 0) {
            [self.cpuCard.graphView resetHistory];
            [self.memCard.graphView resetHistory];
            [self.gpuCard.graphView resetHistory];
            [self.ioCard.graphView resetHistory];
        }
    }

    self.tickCounter++;
    [self refreshAOTCacheHeaderAtPath:aotPath];
    [self refreshPrioritySidecarAtPath:prioPagesPath];
    if (running) {
        [self pollSessionLogIncrementally:logPath];
    }

    // Update header status
    self.vmTitleLabel.stringValue = self.machine.name ?: @"ChimeraVM";
    self.statusDot.dotColor = !running ? NSColor.systemGrayColor : (vmPaused ? NSColor.systemOrangeColor : NSColor.systemGreenColor);

    // Sample QEMU process kernel rusage + task info
    double totalCPUPct = 0.0;
    double normCPUPct = 0.0;
    double sysNormPct = 0.0;
    double sysRawPct = 0.0;
    uint64_t physFootprint = 0, rssBytes = 0, peakFootprint = 0;
    double hostDiskReadBps = 0.0, hostDiskWriteBps = 0.0;
    double powerWatts = 0.0;
    double wakeupsPerSec = 0.0;
    double ipcVal = 0.0;
    int threadCount = 0;
    NSTimeInterval uptimeSec = 0.0;

    if (running && pid > 0) {
        struct rusage_info_v4 ri;
        memset(&ri, 0, sizeof(ri));
        if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&ri) == 0) {
            double now = CACurrentMediaTime();
            physFootprint = ri.ri_phys_footprint;
            rssBytes = ri.ri_resident_size;
            peakFootprint = ri.ri_lifetime_max_phys_footprint;

            uint64_t nowAbs = mach_absolute_time();
            if (ri.ri_proc_start_abstime > 0 && nowAbs > ri.ri_proc_start_abstime) {
                uptimeSec = VIMMachTicksToNanoseconds(nowAbs - ri.ri_proc_start_abstime) / 1e9;
            }

            if (self.hasPrevRusage && now > self.prevWallTime + 0.05) {
                double dt = now - self.prevWallTime;
                uint64_t dUser = (ri.ri_user_time >= self.prevUserTicks) ? (ri.ri_user_time - self.prevUserTicks) : 0;
                uint64_t dSys = (ri.ri_system_time >= self.prevSysTicks) ? (ri.ri_system_time - self.prevSysTicks) : 0;
                double userSec = VIMMachTicksToNanoseconds(dUser) / 1e9;
                double sysSec = VIMMachTicksToNanoseconds(dSys) / 1e9;
                totalCPUPct = ((userSec + sysSec) / dt) * 100.0;
                sysRawPct = (sysSec / dt) * 100.0;
                normCPUPct = fmin(100.0, totalCPUPct / (double)vcpus);
                sysNormPct = fmin(100.0, sysRawPct / (double)vcpus);

                uint64_t dRd = (ri.ri_diskio_bytesread >= self.prevDiskReadBytes) ? (ri.ri_diskio_bytesread - self.prevDiskReadBytes) : 0;
                uint64_t dWr = (ri.ri_diskio_byteswritten >= self.prevDiskWriteBytes) ? (ri.ri_diskio_byteswritten - self.prevDiskWriteBytes) : 0;
                hostDiskReadBps = (double)dRd / dt;
                hostDiskWriteBps = (double)dWr / dt;

                uint64_t dEnergy = (ri.ri_billed_energy >= self.prevEnergyNj) ? (ri.ri_billed_energy - self.prevEnergyNj) : 0;
                powerWatts = ((double)dEnergy / 1e9) / dt;

                uint64_t curWkups = ri.ri_pkg_idle_wkups + ri.ri_interrupt_wkups;
                uint64_t dWkups = (curWkups >= self.prevWakeups) ? (curWkups - self.prevWakeups) : 0;
                wakeupsPerSec = (double)dWkups / dt;

                uint64_t dInsns = (ri.ri_instructions >= self.prevInsns) ? (ri.ri_instructions - self.prevInsns) : 0;
                uint64_t dCycles = (ri.ri_cycles >= self.prevCycles) ? (ri.ri_cycles - self.prevCycles) : 0;
                if (dCycles > 1000 && dInsns > 0) ipcVal = (double)dInsns / (double)dCycles;
            }
            self.prevWallTime = now;
            self.prevUserTicks = ri.ri_user_time;
            self.prevSysTicks = ri.ri_system_time;
            self.prevDiskReadBytes = ri.ri_diskio_bytesread;
            self.prevDiskWriteBytes = ri.ri_diskio_byteswritten;
            self.prevEnergyNj = ri.ri_billed_energy;
            self.prevWakeups = ri.ri_pkg_idle_wkups + ri.ri_interrupt_wkups;
            self.prevInsns = ri.ri_instructions;
            self.prevCycles = ri.ri_cycles;
            self.hasPrevRusage = YES;
        }

        struct proc_taskinfo ti;
        if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, (int)sizeof(ti)) == (int)sizeof(ti)) {
            threadCount = ti.pti_threadnum;
        }

        // Async non-blocking QMP query-blockstats every 2 ticks for guest virtual disk I/O + IOPS
        if (!self.blockStatsInFlight && (self.tickCounter % 2 == 1) &&
            [self.dataSource respondsToSelector:@selector(performanceMonitorQueryBlockStats:)]) {
            self.blockStatsInFlight = YES;
            __weak typeof(self) weakSelf = self;
            [self.dataSource performanceMonitorQueryBlockStats:^(NSArray<NSDictionary *> *stats) {
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (!strongSelf) return;
                strongSelf.blockStatsInFlight = NO;
                if (!stats.count) return;
                uint64_t rdB = 0, wrB = 0, rdOps = 0, wrOps = 0;
                for (NSDictionary *entry in stats) {
                    NSDictionary *s = entry[@"stats"];
                    if (![s isKindOfClass:NSDictionary.class]) continue;
                    rdB += [s[@"rd_bytes"] unsignedLongLongValue];
                    wrB += [s[@"wr_bytes"] unsignedLongLongValue];
                    rdOps += [s[@"rd_operations"] unsignedLongLongValue];
                    wrOps += [s[@"wr_operations"] unsignedLongLongValue];
                }
                double now = CACurrentMediaTime();
                if (strongSelf.hasPrevBlockStats && now > strongSelf.prevBlockStatsTime + 0.1) {
                    double dt = now - strongSelf.prevBlockStatsTime;
                    strongSelf.qmpReadBps = (rdB >= strongSelf.prevBlockRdBytes) ? ((double)(rdB - strongSelf.prevBlockRdBytes) / dt) : 0;
                    strongSelf.qmpWriteBps = (wrB >= strongSelf.prevBlockWrBytes) ? ((double)(wrB - strongSelf.prevBlockWrBytes) / dt) : 0;
                    uint64_t dOps = ((rdOps >= strongSelf.prevBlockRdOps) ? (rdOps - strongSelf.prevBlockRdOps) : 0) +
                                    ((wrOps >= strongSelf.prevBlockWrOps) ? (wrOps - strongSelf.prevBlockWrOps) : 0);
                    strongSelf.qmpIOPS = (double)dOps / dt;
                    strongSelf.qmpBlockStatsFresh = YES;
                }
                strongSelf.prevBlockStatsTime = now;
                strongSelf.prevBlockRdBytes = rdB;
                strongSelf.prevBlockWrBytes = wrB;
                strongSelf.prevBlockRdOps = rdOps;
                strongSelf.prevBlockWrOps = wrOps;
                strongSelf.hasPrevBlockStats = YES;
            }];
        }
    }

    // Header meta strip
    NSString *osTitle = VIMGuestFriendlyName(guest);
    NSString *stateStr = !running
        ? VIMPerfText(@"Stopped", @"已停止")
        : (vmPaused
           ? [NSString stringWithFormat:@"PID %d · %@", (int)pid, VIMPerfText(@"Paused", @"已暂停")]
           : [NSString stringWithFormat:@"PID %d · %@", (int)pid, VIMFormatUptime(uptimeSec)]);
    self.vmMetaLabel.stringValue = [NSString stringWithFormat:@"%@ · %@ · %lu vCPU · %.1f GB · %@",
                                    osTitle, isHVDBT ? @"HVDBT" : @"TCG",
                                    (unsigned long)vcpus, (double)memMiB / 1024.0, stateStr];

    // ---- Update Card 1: CPU ----
    if (vmPaused) {
        self.cpuCard.valueLabel.stringValue = @"0.0%";
        self.cpuCard.detailLabel.stringValue = VIMPerfText(@"VM paused (vCPUs frozen)", @"虚拟机已暂停（vCPU 已冻结）");
        [self.cpuCard.graphView pushPrimary:0.0 secondary:0.0];
    } else if (running) {
        self.cpuCard.valueLabel.stringValue = [NSString stringWithFormat:@"%.1f%%", normCPUPct];
        self.cpuCard.detailLabel.stringValue = [NSString stringWithFormat:VIMPerfText(@"Host %.0f%% / %lu00%% · Sys %.0f%% · %d threads",
                                                                                      @"宿主机 %.0f%% / %lu00%% · 系统 %.0f%% · %d 线程"),
                                                totalCPUPct, (unsigned long)vcpus, sysRawPct, threadCount];
        [self.cpuCard.graphView pushPrimary:normCPUPct secondary:sysNormPct];
    } else {
        self.cpuCard.valueLabel.stringValue = @"0.0%";
        self.cpuCard.detailLabel.stringValue = VIMPerfText(@"VM stopped", @"虚拟机未运行");
    }

    // ---- Update Card 2: Memory ----
    double memLimitGB = MAX(0.5, (double)memMiB / 1024.0);
    self.memCard.graphView.fixedMaxValue = 0.0;
    self.memCard.graphView.minAutoMaxValue = memLimitGB * 1.25;
    if (running && physFootprint > 0) {
        double footGB = (double)physFootprint / (1024.0 * 1024.0 * 1024.0);
        self.memCard.valueLabel.stringValue = VIMFormatBytesCompact(physFootprint);
        self.memCard.detailLabel.stringValue = [NSString stringWithFormat:VIMPerfText(@"Guest %.1f GB · RSS %@ · Peak %@",
                                                                                      @"客户机 %.1f GB · RSS %@ · 峰值 %@"),
                                                memLimitGB, VIMFormatBytesCompact(rssBytes), VIMFormatBytesCompact(peakFootprint)];
        [self.memCard.graphView pushPrimary:footGB secondary:0.0];
    } else {
        self.memCard.valueLabel.stringValue = @"0.0 MB";
        self.memCard.detailLabel.stringValue = [NSString stringWithFormat:VIMPerfText(@"Allocated %.1f GB", @"已分配 %.1f GB"), memLimitGB];
    }

    // ---- Update Card 3: Metal GPU & Display ----
    NSDictionary *disp = snap[@"displayPerf"];
    NSUInteger fps = [disp[@"FPS"] unsignedIntegerValue];
    double p50 = [disp[@"P50Ms"] doubleValue];
    double p90 = [disp[@"P90Ms"] doubleValue];
    NSUInteger pxW = [disp[@"PixelWidth"] unsignedIntegerValue];
    NSUInteger pxH = [disp[@"PixelHeight"] unsignedIntegerValue];
    NSUInteger coalesced = [disp[@"CoalescedFrames"] unsignedIntegerValue];
    uint32_t scalePct = [snap[@"displayScalePercent"] unsignedIntValue];
    if (scalePct == 0) {
        double backing = [disp[@"BackingScale"] doubleValue];
        scalePct = (uint32_t)llround((backing > 0 ? backing : 1.0) * 100.0);
    }
    if (running) {
        self.gpuCard.valueLabel.stringValue = [NSString stringWithFormat:@"%lu FPS", (unsigned long)fps];
        if (pxW > 0 && pxH > 0) {
            self.gpuCard.detailLabel.stringValue = [NSString stringWithFormat:VIMPerfText(@"%lux%lu @ %u%% · P50 %.1fms · P90 %.1fms · Drop %lu",
                                                                                          @"%lux%lu @ %u%% · P50 %.1fms · P90 %.1fms · 合并 %lu"),
                                                    (unsigned long)pxW, (unsigned long)pxH, scalePct, p50, p90, (unsigned long)coalesced];
        } else {
            self.gpuCard.detailLabel.stringValue = VIMPerfText(@"Waiting for guest framebuffer…", @"等待客户机帧缓冲…");
        }
        [self.gpuCard.graphView pushPrimary:(double)fps secondary:0.0];
    } else {
        self.gpuCard.valueLabel.stringValue = @"0 FPS";
        self.gpuCard.detailLabel.stringValue = VIMPerfText(@"Display inactive", @"显示未激活");
    }

    // ---- Update Card 4: Storage I/O & Power ----
    double rdBps = self.qmpBlockStatsFresh ? self.qmpReadBps : hostDiskReadBps;
    double wrBps = self.qmpBlockStatsFresh ? self.qmpWriteBps : hostDiskWriteBps;
    double totalBps = rdBps + wrBps;
    if (running) {
        self.ioCard.valueLabel.stringValue = VIMFormatRateMBs(totalBps);
        NSString *iopsPart = self.qmpBlockStatsFresh
            ? [NSString stringWithFormat:@"%.0f IOPS", self.qmpIOPS]
            : VIMPerfText(@"Host I/O", @"宿主 I/O");
        NSString *pwrPart = (powerWatts > 0.01)
            ? [NSString stringWithFormat:@"%.1f W", powerWatts]
            : @"—";
        self.ioCard.detailLabel.stringValue = [NSString stringWithFormat:VIMPerfText(@"R %@ · W %@ · %@ · %@",
                                                                                     @"读 %@ · 写 %@ · %@ · %@"),
                                               VIMFormatRateMBs(rdBps), VIMFormatRateMBs(wrBps), iopsPart, pwrPart];
        [self.ioCard.graphView pushPrimary:(rdBps / (1024.0 * 1024.0)) secondary:(wrBps / (1024.0 * 1024.0))];
    } else {
        self.ioCard.valueLabel.stringValue = @"0.0 MB/s";
        self.ioCard.detailLabel.stringValue = VIMPerfText(@"No active I/O", @"无活动磁盘 I/O");
    }

    // ---- Update Section 3: HVDBT & AOT Optimization Engine Strip ----
    BOOL vmtoolsOK = [snap[@"vmtoolsConnected"] boolValue];
    NSUInteger joinedCount = self.hvdbtJoinedCPUs.count;

    uint64_t prioLoaded = MAX(self.hvdbtPrioLoaded, (uint64_t)self.prioSidecarPageCount);
    uint64_t prioPinned = MAX(self.hvdbtPrioPinned, (uint64_t)self.aotPinnedEntryCount);

    if (vmPaused) {
        self.optBadgeLabel.stringValue = VIMPerfText(@"VM Paused (vCPUs Frozen)", @"虚拟机已暂停（vCPU 已冻结）");
        self.optBadgeLabel.textColor = NSColor.systemOrangeColor;
        self.kpiEngineValue.stringValue = isHVDBT ? @"HVDBT (Paused)" : @"QEMU TCG (Paused)";
        self.kpiEngineSub.stringValue = isHVDBT
            ? [NSString stringWithFormat:@"x87: %@ · TSO", x87Mode]
            : [NSString stringWithFormat:@"%lu vCPU", (unsigned long)vcpus];
    } else if (isHVDBT) {
        if (running && self.hvdbtTakenOver) {
            if (self.hvdbtPrioPromoted > 0) {
                self.optBadgeLabel.stringValue = [NSString stringWithFormat:
                    VIMPerfText(@"HVDBT Active · Tier-2 · AOT · Prio %@ T2 (%@ pin)",
                                @"HVDBT 运行中 · Tier-2 · AOT · 优先 %@ 晋升 (%@ 锁定)"),
                    VIMFormatCountWithCommas(self.hvdbtPrioPromoted),
                    VIMFormatCountWithCommas(prioPinned)];
            } else if (prioLoaded > 0) {
                self.optBadgeLabel.stringValue = [NSString stringWithFormat:
                    VIMPerfText(@"HVDBT Active · Tier-2 · AOT · %@ Prio pg",
                                @"HVDBT 运行中 · Tier-2 · AOT · %@ 优先页"),
                    VIMFormatCountWithCommas(prioLoaded)];
            } else {
                self.optBadgeLabel.stringValue = VIMPerfText(@"HVDBT Active · Fast-Flags · Tier-2 · AOT",
                                                             @"HVDBT 运行中 · Fast-Flags · Tier-2 · AOT");
            }
            self.optBadgeLabel.textColor = NSColor.systemGreenColor;
        } else if (running) {
            self.optBadgeLabel.stringValue = VIMPerfText(@"Booting (TCG -> HVDBT handoff pending)",
                                                         @"引导阶段（等待移交 HVDBT）");
            self.optBadgeLabel.textColor = NSColor.systemOrangeColor;
        } else {
            self.optBadgeLabel.stringValue = VIMPerfText(@"HVDBT Ready (VM Stopped)", @"HVDBT 就绪（未开机）");
            self.optBadgeLabel.textColor = NSColor.secondaryLabelColor;
        }
        self.kpiEngineValue.stringValue = (running && self.hvdbtTakenOver)
            ? [NSString stringWithFormat:VIMPerfText(@"HVDBT %lu/%lu", @"HVDBT %lu/%lu 核"), (unsigned long)MIN(joinedCount, vcpus), (unsigned long)vcpus]
            : @"HVDBT";
        self.kpiEngineSub.stringValue = [NSString stringWithFormat:@"x87: %@ · TSO", x87Mode];
    } else {
        self.optBadgeLabel.stringValue = VIMPerfText(@"Pure TCG Emulation", @"纯 TCG 模拟模式");
        self.optBadgeLabel.textColor = NSColor.systemOrangeColor;
        self.kpiEngineValue.stringValue = @"QEMU TCG";
        self.kpiEngineSub.stringValue = [NSString stringWithFormat:@"%lu vCPU", (unsigned long)vcpus];
    }

    // Live HVDBT control telemetry (zero-reboot switcher)
    NSDictionary *liveSt = [snap[@"liveHVDBTStatus"] isKindOfClass:NSDictionary.class] ? snap[@"liveHVDBTStatus"] : @{};
    self.lastLiveHVDBTStatus = liveSt;
    NSInteger liveMaxTier = [snap[@"liveActiveMaxTier"] isKindOfClass:NSNumber.class]
        ? [snap[@"liveActiveMaxTier"] integerValue]
        : ([liveSt[@"active_max_tier"] isKindOfClass:NSNumber.class] ? [liveSt[@"active_max_tier"] integerValue] : 3);
    if (liveMaxTier < 1 || liveMaxTier > 3) liveMaxTier = 3;
    self.lastLiveActiveMaxTier = liveMaxTier;
    self.lastLiveTierScope = [snap[@"liveTierScope"] isKindOfClass:NSString.class] ? snap[@"liveTierScope"] : @"priority";
    BOOL ctlEnabled = (running && isHVDBT);
    self.liveTierControl.enabled = ctlEnabled;
    self.liveTierControl.selectedSegment = liveMaxTier - 1;
    self.liveTierScopeControl.enabled = ctlEnabled;
    self.liveTierScopeControl.selectedSegment = [self.lastLiveTierScope isEqualToString:@"all"] ? 1 : 0;
    self.upgradeAllT2ToT3Button.enabled = ctlEnabled;

    // KPI 2: AOT Disk Cache
    if (self.aotValid) {
        double aotFrac = (double)self.aotFileBytes / (double)kVIMAOTDefaultBudgetBytes;
        double aotMB = (double)self.aotFileBytes / (1024.0 * 1024.0);
        double budgetMB = (double)kVIMAOTDefaultBudgetBytes / (1024.0 * 1024.0);
        if (aotMB >= 1.0) {
            self.kpiAOTValue.stringValue = [NSString stringWithFormat:@"%.1f / %.0f MB", aotMB, budgetMB];
        } else {
            self.kpiAOTValue.stringValue = [NSString stringWithFormat:@"%.0f KB / %.0f MB",
                                            (double)self.aotFileBytes / 1024.0, budgetMB];
        }
        uint64_t aotHitsT1 = [liveSt[@"aot_hits_t1"] unsignedLongLongValue];
        uint64_t aotHitsT2 = [liveSt[@"aot_hits_t2"] unsignedLongLongValue];
        uint64_t aotMisses = [liveSt[@"aot_misses"] unsignedLongLongValue];
        uint64_t aotHitsTotal = aotHitsT1 + aotHitsT2;
        uint64_t aotLookups = aotHitsTotal + aotMisses;
        if (running && aotHitsTotal > 0) {
            double hitPct = aotLookups > 0 ? (100.0 * (double)aotHitsTotal / (double)aotLookups) : 100.0;
            self.kpiAOTSub.stringValue = [NSString stringWithFormat:VIMPerfText(@"%@ hits (%.0f%%) · %@ blk", @"命中 %@ (%.0f%%) · %@ 块"),
                                          VIMFormatCountWithCommas(aotHitsTotal), hitPct,
                                          VIMFormatCountWithCommas(self.aotEntryCount)];
        } else if (prioPinned > 0) {
            self.kpiAOTSub.stringValue = [NSString stringWithFormat:VIMPerfText(@"%@ blk · %@ pinned", @"共 %@ 块 · %@ 锁定"),
                                          VIMFormatCountWithCommas(self.aotEntryCount),
                                          VIMFormatCountWithCommas(prioPinned)];
        } else {
            self.kpiAOTSub.stringValue = [NSString stringWithFormat:VIMPerfText(@"%@ blocks (v2)", @"共 %@ 个块"),
                                          VIMFormatCountWithCommas(self.aotEntryCount)];
        }
        self.kpiAOTMeter.fraction = aotFrac;
        self.clearAOTButton.enabled = !running && ![[VIMAOTOptimizerController sharedController] isOptimizingMachine:self.machine];
    } else {
        self.kpiAOTValue.stringValue = VIMPerfText(@"Empty", @"未生成");
        self.kpiAOTSub.stringValue = prioPinned > 0
            ? [NSString stringWithFormat:VIMPerfText(@"%@ pinned (pending save)", @"%@ 锁定（待落盘）"),
               VIMFormatCountWithCommas(prioPinned)]
            : VIMPerfText(@"0 blocks on disk", @"磁盘 0 块（关机落盘）");
        self.kpiAOTMeter.fraction = 0.0;
        self.clearAOTButton.enabled = NO;
    }

    // KPI 3: Tier-2 Hot Loops
    if (self.aotValid) {
        uint64_t t1Count = (self.aotEntryCount >= self.aotT2EntryCount) ? (self.aotEntryCount - self.aotT2EntryCount) : 0;
        double t2Share = self.aotEntryCount > 0 ? ((double)self.aotT2EntryCount * 100.0 / (double)self.aotEntryCount) : 0.0;
        self.kpiTier2Value.stringValue = [NSString stringWithFormat:VIMPerfText(@"%@ loops", @"%@ 热循环"),
                                          VIMFormatCountWithCommas(self.aotT2EntryCount)];
        if (running && (self.hvdbtPrioPromoted > 0 || self.hvdbtPrioMatched > 0)) {
            self.kpiTier2Sub.stringValue = [NSString stringWithFormat:VIMPerfText(@"Prio %@ T2 · %@ match", @"优先 %@ 晋升 · %@ 命中"),
                                            VIMFormatCountWithCommas(self.hvdbtPrioPromoted),
                                            VIMFormatCountWithCommas(self.hvdbtPrioMatched)];
        } else if (prioPinned > 0) {
            self.kpiTier2Sub.stringValue = [NSString stringWithFormat:VIMPerfText(@"T1 %@ · %@ pinned", @"T1 %@ · %@ 锁定"),
                                            VIMFormatCountWithCommas(t1Count),
                                            VIMFormatCountWithCommas(prioPinned)];
        } else {
            self.kpiTier2Sub.stringValue = [NSString stringWithFormat:@"T1 %@ · %.1f%% T2",
                                            VIMFormatCountWithCommas(t1Count), t2Share];
        }
    } else if (running && (self.hvdbtPrioPromoted > 0 || self.hvdbtPrioMatched > 0 || prioLoaded > 0)) {
        self.kpiTier2Value.stringValue = self.hvdbtPrioPromoted > 0
            ? [NSString stringWithFormat:VIMPerfText(@"%@ prio T2", @"%@ 优先循环"),
               VIMFormatCountWithCommas(self.hvdbtPrioPromoted)]
            : [NSString stringWithFormat:VIMPerfText(@"%@ prio pg", @"%@ 优先页"),
               VIMFormatCountWithCommas(prioLoaded)];
        self.kpiTier2Sub.stringValue = [NSString stringWithFormat:VIMPerfText(@"%@ match · %@ pin", @"%@ 命中 · %@ 锁定"),
                                        VIMFormatCountWithCommas(self.hvdbtPrioMatched),
                                        VIMFormatCountWithCommas(prioPinned)];
    } else {
        self.kpiTier2Value.stringValue = @"—";
        self.kpiTier2Sub.stringValue = VIMPerfText(@"Awaiting AOT save", @"等待首次 AOT 落盘");
    }

    uint64_t prioSig = prioLoaded ^ (self.hvdbtPrioMatched << 13) ^ (self.hvdbtPrioPromoted << 26) ^ (prioPinned << 39);
    if (prioSig != self.lastReportedPrioHash) {
        self.lastReportedPrioHash = prioSig;
        [self updateBottomSummaryBadge];
        if (self.bottomTabControl.selectedSegment == 1) {
            [self.exeTableView reloadData];
        }
    }

    // KPI 3b: Tier-3 LLVM Offline AOT status & panel
    [self refreshTier3OptimizerUI];

    // KPI 4: Code Cache Ring & Evictions
    if (running && self.hvdbtRingEvictions > 0 && self.hvdbtLastSlotCCCap > 0) {
        double ccPct = ((double)self.hvdbtLastSlotCCUsed * 100.0) / (double)self.hvdbtLastSlotCCCap;
        self.kpiCacheValue.stringValue = [NSString stringWithFormat:VIMPerfText(@"%llu evicts", @"%llu 次驱逐"),
                                          self.hvdbtRingEvictions];
        self.kpiCacheSub.stringValue = [NSString stringWithFormat:VIMPerfText(@"Slot %.0f%% · %@ blk", @"槽满 %.0f%% · %@ 块"),
                                        ccPct, VIMFormatCountWithCommas(self.hvdbtLastSlotBlkUsed)];
    } else if (running && self.hvdbtTakenOver) {
        self.kpiCacheValue.stringValue = VIMPerfText(@"0 evicts", @"0 次驱逐");
        self.kpiCacheSub.stringValue = VIMPerfText(@"Ring healthy (no thrash)", @"Code Cache 无抖动");
    } else {
        self.kpiCacheValue.stringValue = @"—";
        self.kpiCacheSub.stringValue = VIMPerfText(@"256 MB 4-slot ring", @"4 槽环形代码缓存");
    }

    // KPI 5: Power, Wakeups & GPU Pipeline / Tools
    if (running) {
        NSString *pwrHead;
        if (powerWatts > 0.01) {
            pwrHead = [NSString stringWithFormat:@"%.1f W · %.0f/s", powerWatts, wakeupsPerSec];
        } else if (ipcVal > 0.01) {
            pwrHead = [NSString stringWithFormat:@"%.2f IPC · %.0f/s", ipcVal, wakeupsPerSec];
        } else {
            pwrHead = [NSString stringWithFormat:VIMPerfText(@"%.0f wkup/s", @"%.0f 唤醒/秒"), wakeupsPerSec];
        }
        self.kpiPowerValue.stringValue = pwrHead;
        NSString *gpuPart = self.gpuSVGA3DReady
            ? (self.gpuPipelineCompiles > 0 ? [NSString stringWithFormat:@"SVGA3D(%llu)", self.gpuPipelineCompiles] : @"SVGA3D")
            : (self.machine.windowsGuest ? @"SVGA" : @"Metal");
        NSString *toolsPart = vmtoolsOK
            ? VIMPerfText(@"Tools OK", @"Tools 已连")
            : VIMPerfText(@"Tools off", @"Tools 未连");
        self.kpiPowerSub.stringValue = [NSString stringWithFormat:@"%@ · %@", gpuPart, toolsPart];
    } else {
        self.kpiPowerValue.stringValue = @"0.0 W";
        self.kpiPowerSub.stringValue = self.machine.windowsGuest
            ? (VIMIsXPWindowsGuest(self.machine.guest) ? @"VMware SVGA II (vgpu9)" : @"VMware SVGA3D vgpu11")
            : @"Apple Metal";
    }

    // ---- Update Live Guest Processes (VMware Tools VIX / appInfo) ----
    if (running && vmtoolsOK && self.bottomTabControl.selectedSegment == 0 &&
        [self.dataSource respondsToSelector:@selector(performanceMonitorRefreshGuestProcesses)]) {
        NSUInteger pollStride = (self.sampleInterval <= 0.6) ? 6 : ((self.sampleInterval <= 1.2) ? 3 : 2);
        if (self.rawGuestProcesses.count == 0 || (self.tickCounter % pollStride == 1)) {
            [self.dataSource performanceMonitorRefreshGuestProcesses];
        }
    }
    NSArray<NSDictionary<NSString *, id> *> *guestProcs =
        [snap[@"guestProcesses"] isKindOfClass:NSArray.class] ? snap[@"guestProcesses"] : @[];
    NSString *pubTime = [snap[@"guestAppInfoPublishTime"] isKindOfClass:NSString.class] ? snap[@"guestAppInfoPublishTime"] : @"";
    BOOL procsChanged = ![guestProcs isEqualToArray:self.rawGuestProcesses]
        || ![pubTime isEqualToString:self.lastAppInfoPublishTime]
        || (self.lastToolsConnected != vmtoolsOK)
        || (self.lastIsHVDBT != isHVDBT)
        || (self.lastHVDBTTakenOverForTable != self.hvdbtTakenOver)
        || runningStateChanged
        || launchedChanged;
    if (procsChanged) {
        self.rawGuestProcesses = guestProcs;
        self.lastAppInfoPublishTime = pubTime;
        self.lastToolsConnected = vmtoolsOK;
        self.lastIsHVDBT = isHVDBT;
        self.lastHVDBTTakenOverForTable = self.hvdbtTakenOver;
        [self refreshLiveProcessesUI];
    }
}

#pragma mark - Clear AOT Cache (Safe Trash)

- (void)clearAOTCache:(id)sender {
    (void)sender;
    NSDictionary *snap = [self.dataSource performanceMonitorSnapshot] ?: @{};
    if ([snap[@"running"] boolValue]) return;
    NSString *aotPath = snap[@"aotCachePath"];
    if (!aotPath.length || ![NSFileManager.defaultManager fileExistsAtPath:aotPath]) return;

    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = VIMPerfText(@"Move AOT Cache to Trash?", @"将 AOT 缓存移至废纸篓？");
    alert.informativeText = [NSString stringWithFormat:VIMPerfText(@"This moves %@ (%@) to the Trash. HVDBT will rebuild it automatically on the next boot.",
                                                                   @"将把 %@（%@）移入废纸篓（安全可恢复），下次开机 HVDBT 会自动重新生成缓存。"),
                             aotPath.lastPathComponent, VIMFormatBytesCompact(self.aotFileBytes)];
    [alert addButtonWithTitle:VIMPerfText(@"Move to Trash", @"移至废纸篓")];
    [alert addButtonWithTitle:VIMPerfText(@"Cancel", @"取消")];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse resp) {
        if (resp != NSAlertFirstButtonReturn) return;
        NSError *err = nil;
        NSURL *url = [NSURL fileURLWithPath:aotPath];
        if (![NSFileManager.defaultManager trashItemAtURL:url resultingItemURL:nil error:&err]) {
            if (err) VIMPresentError(err, self.window);
        }
        self.lastAOTMTime = 0;
        self.lastAOTSize = 0;
        [self sampleNow];
    }];
}

#pragma mark - Live Guest Processes & Priority Executables Management

- (nullable NSDictionary<NSString *, id> *)priorityEntryMatchingName:(NSString *)name {
    NSString *low = name.lowercaseString;
    if (!low.length) return nil;
    for (NSDictionary *d in self.priorityEntries) {
        if ([[d[@"Name"] lowercaseString] isEqualToString:low]) {
            return d;
        }
    }
    return nil;
}

- (BOOL)processHasTier3LLVM:(NSString *)name {
    if (!self.lastIsHVDBT || self.aotTier3EntryCount == 0 || !name.length) return NO;
    NSString *low = name.lowercaseString;
    if ([self.tier3ModuleNamesLower containsObject:low]) return YES;
    NSDictionary *match = [self priorityEntryMatchingName:name];
    if (match && [match[@"Enabled"] boolValue]) return YES;
    return NO;
}

- (NSInteger)tierRankForProcess:(NSDictionary<NSString *, id> *)proc {
    if (!self.lastIsHVDBT) return 0;
    NSString *name = [proc[@"name"] isKindOfClass:NSString.class] ? proc[@"name"] : @"";
    NSInteger assigned = [proc[@"assigned_tier"] integerValue];
    if (assigned == 3 || [proc[@"aot_t3"] unsignedLongLongValue] > 0 || [proc[@"live_t3_loops"] unsignedLongLongValue] > 0 || [self processHasTier3LLVM:name]) {
        return 5;
    }
    if (assigned == 1) return 1;
    NSDictionary *match = [self priorityEntryMatchingName:name];
    if (match && [match[@"Enabled"] boolValue]) {
        if ([match[@"Level"] isEqualToString:@"tier3"]) return 5;
        return [match[@"Level"] isEqualToString:@"high"] ? 3 : 4;
    }
    if ([proc[@"aot_total"] unsignedLongLongValue] > 0) return 2;
    return 1;
}

- (void)refreshLiveProcessesUI {
    NSString *q = [[self.procSearchField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString] ?: @"";
    NSMutableArray<NSDictionary<NSString *, id> *> *filtered = [NSMutableArray array];
    for (NSDictionary<NSString *, id> *p in self.rawGuestProcesses) {
        NSString *name = [p[@"name"] isKindOfClass:NSString.class] ? p[@"name"] : @"";
        if (q.length && [name.lowercaseString rangeOfString:q].location == NSNotFound) continue;
        [filtered addObject:p];
    }
    [filtered sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        double ca = [a[@"cpu_percent"] doubleValue];
        double cb = [b[@"cpu_percent"] doubleValue];
        if (fabs(ca - cb) >= 1.0) return (ca > cb) ? NSOrderedAscending : NSOrderedDescending;
        NSInteger ra = [self tierRankForProcess:a];
        NSInteger rb = [self tierRankForProcess:b];
        if (ra != rb) return (ra > rb) ? NSOrderedAscending : NSOrderedDescending;
        uint64_t aa = [a[@"aot_total"] unsignedLongLongValue];
        uint64_t ab = [b[@"aot_total"] unsignedLongLongValue];
        if (aa != ab) return (aa > ab) ? NSOrderedAscending : NSOrderedDescending;
        return [[a[@"name"] lowercaseString] compare:[b[@"name"] lowercaseString]];
    }];
    self.filteredGuestProcesses = filtered;
    self.procRefreshButton.enabled = self.lastRunningState && self.lastToolsConnected;

    NSString *emptyMsg = @"";
    if (!self.lastRunningState) {
        self.procSourceLabel.stringValue = VIMPerfText(@"VM stopped", @"虚拟机未运行");
        emptyMsg = VIMPerfText(@"Start the virtual machine to view live Windows processes and their optimization tiers.",
                               @"启动虚拟机后可实时查看客户机进程列表及每个进程的优化等级。");
    } else if (!self.lastToolsConnected) {
        self.procSourceLabel.stringValue = VIMPerfText(@"VMware Tools disconnected", @"VMware Tools 未连接");
        emptyMsg = VIMPerfText(@"Waiting for VMware Tools (appInfo) to connect…",
                               @"正在等待 VMware Tools (appInfo) 建立连接…");
    } else if (self.rawGuestProcesses.count == 0) {
        self.procSourceLabel.stringValue = VIMPerfText(@"VMware Tools connected · Awaiting appInfo",
                                                       @"VMware Tools 已连接 · 等待 appInfo 上报");
        emptyMsg = VIMPerfText(@"Waiting for VMware Tools appInfo snapshot… Click Refresh (older XP Tools may not include appInfo).",
                               @"正在获取 VMware Tools 进程快照… 可点右上角“刷新”（老版 XP Tools 可能不含 appInfo 插件）。");
    } else {
        NSString *timeShort = @"";
        NSRange tPos = [self.lastAppInfoPublishTime rangeOfString:@"T"];
        if (tPos.location != NSNotFound && self.lastAppInfoPublishTime.length >= tPos.location + 9) {
            timeShort = [self.lastAppInfoPublishTime substringWithRange:NSMakeRange(tPos.location + 1, 8)];
        }
        BOOL isVix = [[self.rawGuestProcesses.firstObject objectForKey:@"source"] isEqualToString:@"vix"];
        NSString *srcName = isVix
            ? VIMPerfText(@"VMware Tools Live", @"VMware Tools 实时")
            : VIMPerfText(@"VMware Tools appInfo", @"VMware Tools appInfo");
        self.procSourceLabel.stringValue = timeShort.length
            ? [NSString stringWithFormat:@"%@ · %@", srcName, timeShort]
            : srcName;
        if (self.filteredGuestProcesses.count == 0) {
            emptyMsg = VIMPerfText(@"No running processes match your filter.", @"没有匹配的运行中进程。");
        }
    }

    self.emptyProcLabel.stringValue = emptyMsg;
    self.heatmapView.emptyMessage = emptyMsg;
    BOOL showHeatmap = (self.procViewModeControl.selectedSegment == 0);
    self.emptyProcLabel.hidden = showHeatmap || (emptyMsg.length == 0);

    self.heatmapView.processes = self.filteredGuestProcesses;
    if (self.selectedHeatmapProcessName.length) {
        NSDictionary *foundSel = nil;
        for (NSDictionary *p in self.filteredGuestProcesses) {
            if ([[p[@"name"] lowercaseString] isEqualToString:self.selectedHeatmapProcessName.lowercaseString]) {
                foundSel = p;
                break;
            }
        }
        [self handleHeatmapSelectionChanged:foundSel];
    }

    [self.procTableView reloadData];
    [self updateBottomSummaryBadge];
}

- (void)refreshGuestProcessesClicked:(id)sender {
    (void)sender;
    if ([self.dataSource respondsToSelector:@selector(performanceMonitorRefreshGuestProcesses)]) {
        [self.dataSource performanceMonitorRefreshGuestProcesses];
    }
}

- (nullable NSString *)clickedOrSelectedProcessName {
    NSInteger row = self.procTableView.clickedRow;
    if (row < 0) row = self.procTableView.selectedRow;
    if (row < 0 || (NSUInteger)row >= self.filteredGuestProcesses.count) return nil;
    NSString *name = self.filteredGuestProcesses[(NSUInteger)row][@"name"];
    return [name isKindOfClass:NSString.class] && name.length ? name : nil;
}

- (void)contextBoostProcessTier3Session:(id)sender {
    (void)sender;
    NSString *name = [self clickedOrSelectedProcessName];
    if (name.length && [self.dataSource respondsToSelector:@selector(performanceMonitorPromoteProcessToTier3:persistAlways:)]) {
        [self.dataSource performanceMonitorPromoteProcessToTier3:name persistAlways:NO];
        [self sampleNow];
    }
}

- (void)contextBoostProcessTier3Always:(id)sender {
    (void)sender;
    NSString *name = [self clickedOrSelectedProcessName];
    if (name.length && [self.dataSource respondsToSelector:@selector(performanceMonitorPromoteProcessToTier3:persistAlways:)]) {
        [self.dataSource performanceMonitorPromoteProcessToTier3:name persistAlways:YES];
        [self loadPriorityEntriesFromMachine];
        [self refreshPriorityTableUI];
        [self sampleNow];
    }
}

- (void)contextSetProcessTier2:(id)sender {
    (void)sender;
    NSString *name = [self clickedOrSelectedProcessName];
    if (name.length && [self.dataSource respondsToSelector:@selector(performanceMonitorSetLiveTier:forProcess:)]) {
        [self.dataSource performanceMonitorSetLiveTier:2 forProcess:name];
        [self sampleNow];
    }
}

- (void)contextSetProcessTier1:(id)sender {
    (void)sender;
    NSString *name = [self clickedOrSelectedProcessName];
    if (name.length && [self.dataSource respondsToSelector:@selector(performanceMonitorSetLiveTier:forProcess:)]) {
        [self.dataSource performanceMonitorSetLiveTier:1 forProcess:name];
        [self sampleNow];
    }
}

- (void)contextIgnoreProcessTier3:(id)sender {
    (void)sender;
    NSString *name = [self clickedOrSelectedProcessName];
    if (name.length && [self.dataSource respondsToSelector:@selector(performanceMonitorIgnoreTier3PromptForProcess:)]) {
        [self.dataSource performanceMonitorIgnoreTier3PromptForProcess:name];
    }
}

- (void)boostProcessTier3FromTable:(NSButton *)sender {
    NSInteger row = [self.procTableView rowForView:sender];
    if (row < 0 || (NSUInteger)row >= self.filteredGuestProcesses.count) return;
    NSDictionary *proc = self.filteredGuestProcesses[(NSUInteger)row];
    NSString *name = [proc[@"name"] isKindOfClass:NSString.class] ? proc[@"name"] : @"";
    if (!name.length) return;
    NSInteger assigned = [proc[@"assigned_tier"] integerValue];
    if (assigned == 3 && [self.dataSource respondsToSelector:@selector(performanceMonitorSetLiveTier:forProcess:)]) {
        [self.dataSource performanceMonitorSetLiveTier:2 forProcess:name];
        [self sampleNow];
    } else if ([self.dataSource respondsToSelector:@selector(performanceMonitorPromoteProcessToTier3:persistAlways:)]) {
        [self.dataSource performanceMonitorPromoteProcessToTier3:name persistAlways:NO];
        [self sampleNow];
    } else {
        [self addExecutableName:name];
    }
}

- (void)controlTextDidChange:(NSNotification *)obj {
    if (obj.object == self.procSearchField) {
        [self refreshLiveProcessesUI];
    }
}

- (void)persistPriorityEdit:(VIMCollectionEdit)edit {
    NSError *err = nil;
    BOOL saved = [self.machine saveCollectionEdit:edit error:&err];
    [self loadPriorityEntriesFromMachine];
    if (!saved && err) {
        VIMPresentError(err, self.window);
    }
    if (saved && self.lastRunningState && [self.dataSource respondsToSelector:@selector(performanceMonitorReloadPriorityExecutablesLive)]) {
        [self.dataSource performanceMonitorReloadPriorityExecutablesLive];
    }
    [self refreshPriorityTableUI];
    [self refreshLiveProcessesUI];
}

- (void)editPriorityEntry:(nullable NSDictionary *)entry patch:(nullable NSDictionary *)patch {
    [self persistPriorityEdit:VIMPriorityEdit([self.class defaultPriorityExecutables], entry[@"SavedEntry"], patch)];
}

- (void)refreshPriorityTableUI {
    self.emptyTableLabel.hidden = (self.priorityEntries.count > 0);
    [self.exeTableView reloadData];
    [self updateBottomSummaryBadge];
}

- (void)addExecutableName:(NSString *)rawName {
    NSString *clean = [self.class sanitizedExecutableName:rawName];
    if (!clean.length) {
        NSBeep();
        return;
    }
    // If user entered a bare name with no extension on a Windows VM, keep as typed if it has a dot,
    // otherwise append .exe for convenience.
    if (self.machine.windowsGuest && [clean rangeOfString:@"."].location == NSNotFound) {
        clean = [clean stringByAppendingString:@".exe"];
    }
    NSDictionary *existing = [self priorityEntryMatchingName:clean];
    [self editPriorityEntry:existing patch:existing ? @{@"Enabled": @YES} :
        @{@"Name": clean, @"Enabled": @YES, @"Level": @"max"}];
}

- (void)addExecutableFromField:(id)sender {
    (void)sender;
    NSString *raw = self.addExeField.stringValue;
    if (!raw.length) return;
    // Support comma-separated quick entry (e.g. "7z.exe, stockfish.exe")
    for (NSString *part in [raw componentsSeparatedByString:@","]) {
        NSString *t = [part stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (t.length) [self addExecutableName:t];
    }
    self.addExeField.stringValue = @"";
}

- (void)chooseExecutableFileFromHostPanel {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = YES;
    panel.prompt = VIMPerfText(@"Add", @"添加");
    panel.message = VIMPerfText(@"Choose one or more executables (.exe / .dll) from macOS to add by filename.",
                                @"从 Mac 本地选择一个或多个可执行文件（按文件名加入加速名单）。");
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        if (result != NSModalResponseOK) return;
        for (NSURL *url in panel.URLs) {
            if (url.lastPathComponent.length) {
                [self addExecutableName:url.lastPathComponent];
            }
        }
    }];
}

- (void)chooseExecutableFile:(id)sender {
    (void)sender;
    NSDictionary *snap = self.lastSnapshot.count ? self.lastSnapshot : ([self.dataSource performanceMonitorSnapshot] ?: @{});
    NSString *diskPath = [snap[@"diskImagePath"] isKindOfClass:NSString.class] ? snap[@"diskImagePath"] : @"";
    NSString *diskFormat = [snap[@"diskImageFormat"] isKindOfClass:NSString.class] ? snap[@"diskImageFormat"] : @"";
    if (!diskPath.length || ![NSFileManager.defaultManager fileExistsAtPath:diskPath]) {
        [self chooseExecutableFileFromHostPanel];
        return;
    }

    NSMutableSet<NSString *> *existing = [NSMutableSet setWithCapacity:self.priorityEntries.count];
    for (NSDictionary *d in self.priorityEntries) {
        NSString *n = [d[@"Name"] lowercaseString];
        if (n.length) [existing addObject:n];
    }

    VIMGuestDiskBrowserSheetController *sheet =
        [[VIMGuestDiskBrowserSheetController alloc] initWithDiskPath:diskPath
                                                          diskFormat:diskFormat
                                              existingLowercaseNames:existing];
    __weak typeof(self) weakSelf = self;
    sheet.onSelectNames = ^(NSArray<NSString *> *names) {
        __strong typeof(weakSelf) s = weakSelf;
        if (!s) return;
        for (NSString *n in names) {
            [s addExecutableName:n];
        }
    };
    sheet.onFallbackHostBrowse = ^{
        __strong typeof(weakSelf) s = weakSelf;
        if (s) [s chooseExecutableFileFromHostPanel];
    };
    self.diskBrowserSheet = sheet;
    [self.window beginSheet:sheet.window completionHandler:^(NSModalResponse returnCode) {
        (void)returnCode;
        __strong typeof(weakSelf) s = weakSelf;
        if (s && s.diskBrowserSheet == sheet) {
            s.diskBrowserSheet = nil;
        }
    }];
    [sheet startScanForceReload:NO];
}

- (void)togglePriorityRowEnabled:(NSButton *)sender {
    NSInteger row = [self.exeTableView rowForView:sender];
    if (row < 0 || (NSUInteger)row >= self.priorityEntries.count) return;
    [self editPriorityEntry:self.priorityEntries[(NSUInteger)row] patch:@{@"Enabled": @(sender.state == NSControlStateValueOn)}];
}

- (void)changePriorityRowLevel:(NSPopUpButton *)sender {
    NSInteger row = [self.exeTableView rowForView:sender];
    if (row < 0 || (NSUInteger)row >= self.priorityEntries.count) return;
    NSInteger sel = sender.indexOfSelectedItem;
    if (sel < 0 || sel > 2) return;
    NSString *level = (sel == 0) ? @"tier3" : ((sel == 2) ? @"high" : @"max");
    [self editPriorityEntry:self.priorityEntries[(NSUInteger)row] patch:@{@"Level": level}];
}

- (void)removePriorityRow:(NSButton *)sender {
    NSInteger row = [self.exeTableView rowForView:sender];
    if (row < 0 || (NSUInteger)row >= self.priorityEntries.count) return;
    [self editPriorityEntry:self.priorityEntries[(NSUInteger)row] patch:nil];
}

- (void)restoreDefaultPriorityExecutables:(id)sender {
    (void)sender;
    [self persistPriorityEdit:VIMRestorePriorityDefaults([self.class defaultPriorityExecutables], self.prioritySnapshot)];
}

#pragma mark - NSTableViewDataSource / Delegate

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    if (tableView == self.procTableView) {
        return (NSInteger)self.filteredGuestProcesses.count;
    }
    return (NSInteger)self.priorityEntries.count;
}

- (BOOL)isEntryActiveInRunningEnv:(NSDictionary *)entry {
    if (!self.lastRunningState || ![entry[@"Enabled"] boolValue]) return NO;
    NSString *name = [entry[@"Name"] lowercaseString] ?: @"";
    NSString *rawLvl = [entry[@"Level"] isKindOfClass:NSString.class] ? entry[@"Level"] : @"max";
    NSString *level = [rawLvl isEqualToString:@"tier3"] ? @"tier3" : ([rawLvl isEqualToString:@"high"] ? @"high" : @"max");
    NSString *needle = [NSString stringWithFormat:@"%@:%@", name, level];
    for (NSString *tok in [self.launchedPriorityEnvString.lowercaseString componentsSeparatedByString:@","]) {
        if ([tok isEqualToString:needle]) return YES;
    }
    return NO;
}

- (NSString *)processDetailTooltip:(NSDictionary<NSString *, id> *)proc {
    NSString *name = [proc[@"name"] isKindOfClass:NSString.class] ? proc[@"name"] : @"";
    NSString *pid = [proc[@"pid"] isKindOfClass:NSString.class] ? proc[@"pid"] : @"";
    NSString *user = [proc[@"user"] isKindOfClass:NSString.class] ? proc[@"user"] : @"";
    uint64_t aotTotal = [proc[@"aot_total"] unsignedLongLongValue];
    uint64_t aotT1 = [proc[@"aot_t1"] unsignedLongLongValue];
    uint64_t aotT2 = [proc[@"aot_t2"] unsignedLongLongValue];
    uint64_t aotPin = [proc[@"aot_pinned"] unsignedLongLongValue];
    uint64_t aotT3 = [proc[@"aot_t3"] unsignedLongLongValue];
    uint64_t sysAot = [proc[@"sys_aot_total"] unsignedLongLongValue];
    uint64_t liveHits = [proc[@"live_aot_hits"] unsignedLongLongValue];
    NSArray *mods = [proc[@"modules"] isKindOfClass:NSArray.class] ? proc[@"modules"] : @[];
    NSArray *opts = [proc[@"optimizations"] isKindOfClass:NSArray.class] ? proc[@"optimizations"] : @[];

    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    if (pid.length && user.length) {
        [lines addObject:[NSString stringWithFormat:@"%@ · PID %@ (%@)", name, pid, user]];
    } else if (pid.length) {
        [lines addObject:[NSString stringWithFormat:@"%@ · PID %@", name, pid]];
    } else {
        [lines addObject:name];
    }
    [lines addObject:[NSString stringWithFormat:@"Own AOT: %llu blk (T1:%llu · T2:%llu · Pin:%llu · T3:%llu)",
                      aotTotal, aotT1, aotT2, aotPin, aotT3]];
    if (sysAot > 0) {
        [lines addObject:[NSString stringWithFormat:@"Shared System DLL AOT: %llu blk (separate)", sysAot]];
    }
    if (liveHits > 0) {
        [lines addObject:[NSString stringWithFormat:@"Live AOT Hits: %@", VIMFormatCountWithCommas(liveHits)]];
    }
    if (mods.count > 0) {
        NSArray *head = mods.count > 6 ? [mods subarrayWithRange:NSMakeRange(0, 6)] : mods;
        [lines addObject:[NSString stringWithFormat:@"Modules: %@%@", [head componentsJoinedByString:@", "], mods.count > 6 ? @"…" : @""]];
    }
    if (opts.count > 0) {
        [lines addObject:[NSString stringWithFormat:@"Active Optimizations: %@", [opts componentsJoinedByString:@", "]]];
    }
    return [lines componentsJoinedByString:@"\n"];
}

- (nullable NSView *)processTableView:(NSTableView *)tableView viewForTableColumn:(nullable NSTableColumn *)tableColumn row:(NSInteger)row {
    (void)tableView;
    if (row < 0 || (NSUInteger)row >= self.filteredGuestProcesses.count) return nil;
    NSDictionary<NSString *, id> *proc = self.filteredGuestProcesses[(NSUInteger)row];
    NSString *name = [proc[@"name"] isKindOfClass:NSString.class] ? proc[@"name"] : @"";
    NSString *cid = tableColumn.identifier;

    NSDictionary *match = [self priorityEntryMatchingName:name];
    BOOL boosted = (match != nil && [match[@"Enabled"] boolValue]);
    BOOL boosting = [proc[@"tier3_boosting"] boolValue];
    NSInteger assignedTier = [proc[@"assigned_tier"] integerValue];
    uint64_t aotTotal = [proc[@"aot_total"] unsignedLongLongValue];
    uint64_t aotT2 = [proc[@"aot_t2"] unsignedLongLongValue];
    uint64_t aotPin = [proc[@"aot_pinned"] unsignedLongLongValue];
    uint64_t aotT3 = [proc[@"aot_t3"] unsignedLongLongValue];
    uint64_t liveT3 = [proc[@"live_t3_loops"] unsignedLongLongValue];
    BOOL hasTier3 = (assignedTier == 3 || aotT3 > 0 || liveT3 > 0 || boosting || [self processHasTier3LLVM:name]);
    BOOL isTier1Cap = (assignedTier == 1);
    BOOL isMax = boosted && ![match[@"Level"] isEqualToString:@"high"];
    NSString *detailTip = [self processDetailTooltip:proc];

    if ([cid isEqualToString:@"proc_name"]) {
        NSTableCellView *cell = [[NSTableCellView alloc] initWithFrame:NSZeroRect];
        NSImageView *icon = [[NSImageView alloc] initWithFrame:NSZeroRect];
        icon.translatesAutoresizingMaskIntoConstraints = NO;
        NSString *sym = hasTier3 ? @"sparkles" : (isTier1Cap ? @"tortoise.fill" : (boosted ? @"flame.fill" : @"gearshape.fill"));
        icon.image = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:nil]
                  ?: [NSImage imageWithSystemSymbolName:@"bolt.fill" accessibilityDescription:nil];
        icon.contentTintColor = hasTier3
            ? NSColor.systemPurpleColor
            : (isTier1Cap ? NSColor.systemTealColor : (boosted ? (isMax ? NSColor.systemOrangeColor : NSColor.systemBlueColor) : NSColor.secondaryLabelColor));
        icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:11 weight:NSFontWeightMedium];

        NSTextField *lbl = VIMMakeLabel(name, 11.5, (hasTier3 || boosted) ? NSFontWeightSemibold : NSFontWeightRegular, NSColor.labelColor, NO);
        lbl.font = [NSFont monospacedSystemFontOfSize:11.5 weight:(hasTier3 || boosted) ? NSFontWeightSemibold : NSFontWeightRegular];
        cell.toolTip = detailTip;
        [cell addSubview:icon];
        [cell addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [icon.leadingAnchor constraintEqualToAnchor:cell.leadingAnchor constant:4],
            [icon.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
            [icon.widthAnchor constraintEqualToConstant:14],
            [icon.heightAnchor constraintEqualToConstant:14],
            [lbl.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:6],
            [lbl.trailingAnchor constraintEqualToAnchor:cell.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
        ]];
        return cell;
    }

    if ([cid isEqualToString:@"proc_cpu"]) {
        double cpu = [proc[@"cpu_percent"] doubleValue];
        NSString *txt = (isfinite(cpu) && cpu >= 0.05)
            ? (cpu >= 100.0 ? [NSString stringWithFormat:@"%.0f%%", cpu] : [NSString stringWithFormat:@"%.1f%%", cpu])
            : @"—";
        NSColor *col = (isfinite(cpu) && cpu >= 35.0)
            ? (hasTier3 ? NSColor.systemPurpleColor : NSColor.systemRedColor)
            : NSColor.secondaryLabelColor;
        NSTextField *lbl = VIMMakeLabel(txt, 10.5, (isfinite(cpu) && cpu >= 35.0) ? NSFontWeightSemibold : NSFontWeightRegular, col, YES);
        lbl.alignment = NSTextAlignmentRight;
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        wrap.toolTip = detailTip;
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:2],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"proc_mem"]) {
        uint64_t memBytes = [proc[@"memory_bytes"] unsignedLongLongValue];
        NSString *pidStr = [proc[@"pid"] isKindOfClass:NSString.class] ? proc[@"pid"] : @"";
        NSString *txt = (memBytes > 0) ? VIMFormatBytesCompact(memBytes)
                      : (pidStr.length ? [NSString stringWithFormat:@"PID %@", pidStr] : @"—");
        NSTextField *lbl = VIMMakeLabel(txt, 10.5, NSFontWeightRegular, NSColor.secondaryLabelColor, YES);
        lbl.alignment = NSTextAlignmentRight;
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        wrap.toolTip = detailTip;
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:2],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"proc_aot"]) {
        NSString *aotText = @"—";
        NSColor *aotColor = NSColor.tertiaryLabelColor;
        if (aotTotal > 0) {
            NSMutableArray<NSString *> *parts = [NSMutableArray array];
            if (aotT2 + aotPin > 0) [parts addObject:[NSString stringWithFormat:@"T2:%llu", aotT2 + aotPin]];
            if (aotT3 > 0) [parts addObject:[NSString stringWithFormat:@"T3:%llu", aotT3]];
            if (parts.count > 0) {
                aotText = [NSString stringWithFormat:@"%llu blk (%@)", aotTotal, [parts componentsJoinedByString:@" · "]];
            } else {
                aotText = [NSString stringWithFormat:@"%llu blk", aotTotal];
            }
            aotColor = (aotT3 > 0) ? NSColor.systemPurpleColor : ((aotT2 + aotPin > 0) ? NSColor.labelColor : NSColor.secondaryLabelColor);
        }
        NSTextField *lbl = VIMMakeLabel(aotText, 10.5, (aotT3 > 0) ? NSFontWeightSemibold : NSFontWeightRegular, aotColor, YES);
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        wrap.toolTip = detailTip;
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:4],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"proc_opt"]) {
        NSArray<NSString *> *opts = [proc[@"optimizations"] isKindOfClass:NSArray.class] ? proc[@"optimizations"] : @[];
        NSString *optText = nil;
        NSColor *optColor = NSColor.secondaryLabelColor;
        NSFontWeight weight = NSFontWeightMedium;
        if (!self.lastIsHVDBT) {
            optText = @"QEMU TCG";
        } else if (boosting) {
            optText = VIMPerfText(@"⚡ Boosting Tier-3…", @"⚡ 正在编译 Tier-3…");
            optColor = NSColor.systemPurpleColor;
            weight = NSFontWeightSemibold;
        } else if (opts.count > 0) {
            NSArray *head = opts.count > 4 ? [opts subarrayWithRange:NSMakeRange(0, 4)] : opts;
            optText = [head componentsJoinedByString:@" · "];
            if (hasTier3) {
                optColor = NSColor.systemPurpleColor;
                weight = NSFontWeightSemibold;
            } else if (isTier1Cap) {
                optColor = NSColor.systemTealColor;
                weight = NSFontWeightSemibold;
            } else if (boosted || aotPin > 0) {
                optColor = NSColor.systemOrangeColor;
                weight = NSFontWeightSemibold;
            } else if (aotT2 > 0) {
                optColor = NSColor.systemBlueColor;
            } else {
                optColor = NSColor.systemGreenColor;
            }
        } else if (hasTier3) {
            optText = @"● Tier-3 LLVM";
            optColor = NSColor.systemPurpleColor;
            weight = NSFontWeightSemibold;
        } else if (isTier1Cap) {
            optText = @"● Tier-1 Cap";
            optColor = NSColor.systemTealColor;
        } else if (self.hvdbtTakenOver) {
            optText = @"HVDBT Tier-1/2";
            optColor = NSColor.systemGreenColor;
        } else {
            optText = @"Booting…";
        }
        NSTextField *lbl = VIMMakeLabel(optText, 10.5, weight, optColor, NO);
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        wrap.toolTip = detailTip;
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:4],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"proc_action"]) {
        NSString *title = boosting
            ? VIMPerfText(@"Boosting…", @"编译中…")
            : (hasTier3 ? VIMPerfText(@"● Tier-3", @"● Tier-3")
                        : VIMPerfText(@"⚡ Tier-3", @"⚡ Tier-3"));
        NSButton *btn = [NSButton buttonWithTitle:title target:self action:@selector(boostProcessTier3FromTable:)];
        btn.translatesAutoresizingMaskIntoConstraints = NO;
        btn.bezelStyle = NSBezelStyleRounded;
        btn.controlSize = NSControlSizeMini;
        btn.enabled = self.lastRunningState && self.lastIsHVDBT && !boosting;
        btn.contentTintColor = hasTier3 ? NSColor.systemPurpleColor : nil;
        btn.toolTip = hasTier3
            ? VIMPerfText(@"Click to revert to Tier-2 (or right-click for more options)", @"点击恢复至 Tier-2（右键更多选项）")
            : VIMPerfText(@"Promote process hot loops to Live Tier-3 LLVM without restarting VM", @"免重启将该进程热循环实时升级为 Tier-3 LLVM");
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        [wrap addSubview:btn];
        [NSLayoutConstraint activateConstraints:@[
            [btn.centerXAnchor constraintEqualToAnchor:wrap.centerXAnchor],
            [btn.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }
    return nil;
}

- (nullable NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(nullable NSTableColumn *)tableColumn row:(NSInteger)row {
    if (tableView == self.procTableView) {
        return [self processTableView:tableView viewForTableColumn:tableColumn row:row];
    }
    if (row < 0 || (NSUInteger)row >= self.priorityEntries.count) return nil;
    NSDictionary *entry = self.priorityEntries[(NSUInteger)row];
    NSString *cid = tableColumn.identifier;
    BOOL enabled = [entry[@"Enabled"] boolValue];

    if ([cid isEqualToString:@"enable"]) {
        NSButton *cb = [NSButton checkboxWithTitle:@"" target:self action:@selector(togglePriorityRowEnabled:)];
        cb.state = enabled ? NSControlStateValueOn : NSControlStateValueOff;
        cb.controlSize = NSControlSizeSmall;
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        cb.translatesAutoresizingMaskIntoConstraints = NO;
        [wrap addSubview:cb];
        [NSLayoutConstraint activateConstraints:@[
            [cb.centerXAnchor constraintEqualToAnchor:wrap.centerXAnchor],
            [cb.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"name"]) {
        NSTableCellView *cell = [[NSTableCellView alloc] initWithFrame:NSZeroRect];
        NSImageView *icon = [[NSImageView alloc] initWithFrame:NSZeroRect];
        icon.translatesAutoresizingMaskIntoConstraints = NO;
        icon.image = [NSImage imageWithSystemSymbolName:@"app.badge.checkmark" accessibilityDescription:nil]
                  ?: [NSImage imageWithSystemSymbolName:@"terminal" accessibilityDescription:nil];
        icon.contentTintColor = enabled ? NSColor.systemOrangeColor : NSColor.tertiaryLabelColor;
        icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:12 weight:NSFontWeightMedium];

        NSTextField *label = VIMMakeLabel(entry[@"Name"] ?: @"", 12.0, NSFontWeightMedium,
                                          enabled ? NSColor.labelColor : NSColor.tertiaryLabelColor, NO);
        label.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightMedium];
        [cell addSubview:icon];
        [cell addSubview:label];
        [NSLayoutConstraint activateConstraints:@[
            [icon.leadingAnchor constraintEqualToAnchor:cell.leadingAnchor constant:4],
            [icon.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
            [icon.widthAnchor constraintEqualToConstant:15],
            [icon.heightAnchor constraintEqualToConstant:15],
            [label.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:6],
            [label.trailingAnchor constraintEqualToAnchor:cell.trailingAnchor constant:-4],
            [label.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
        ]];
        return cell;
    }

    if ([cid isEqualToString:@"level"]) {
        NSPopUpButton *pop = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
        pop.translatesAutoresizingMaskIntoConstraints = NO;
        pop.controlSize = NSControlSizeSmall;
        pop.font = [NSFont systemFontOfSize:11.0 weight:NSFontWeightRegular];
        [pop addItemsWithTitles:@[
            VIMPerfText(@"Tier-3 LLVM (Live + AOT)", @"Tier-3 LLVM (实时 + AOT 锁定)"),
            VIMPerfText(@"Max (Tier-2 + AOT Pin)", @"极限 (Tier-2 优先 + AOT 锁定)"),
            VIMPerfText(@"High (Tier-2 Priority)", @"优先 (Tier-2 快速晋升)"),
        ]];
        NSString *lvl = [entry[@"Level"] isKindOfClass:NSString.class] ? entry[@"Level"] : @"max";
        NSInteger selIdx = [lvl isEqualToString:@"tier3"] ? 0 : ([lvl isEqualToString:@"high"] ? 2 : 1);
        [pop selectItemAtIndex:selIdx];
        pop.enabled = enabled;
        pop.target = self;
        pop.action = @selector(changePriorityRowLevel:);
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        [wrap addSubview:pop];
        [NSLayoutConstraint activateConstraints:@[
            [pop.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:2],
            [pop.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [pop.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"status"]) {
        NSString *text = nil;
        NSColor *color = NSColor.secondaryLabelColor;
        NSString *tip = nil;
        BOOL isTier3Entry = [entry[@"Level"] isEqualToString:@"tier3"];
        if (!enabled) {
            text = VIMPerfText(@"Disabled", @"已停用");
            color = NSColor.tertiaryLabelColor;
        } else if (self.lastRunningState) {
            if ([self isEntryActiveInRunningEnv:entry]) {
                uint64_t prioPages = MAX(self.hvdbtPrioLoaded, (uint64_t)self.prioSidecarPageCount);
                uint64_t prioPinned = MAX(self.hvdbtPrioPinned, (uint64_t)self.aotPinnedEntryCount);
                if (isTier3Entry) {
                    text = VIMPerfText(@"● Tier-3 Live", @"● Tier-3 实时");
                    color = NSColor.systemPurpleColor;
                } else if (self.hvdbtPrioPromoted > 0) {
                    text = VIMPerfText(@"● Boosted", @"● 已加速");
                    color = NSColor.systemGreenColor;
                } else {
                    text = VIMPerfText(@"● Active", @"● 已生效");
                    color = NSColor.systemGreenColor;
                }
                if (prioPages > 0 || self.hvdbtPrioMatched > 0 || self.hvdbtPrioPromoted > 0 || prioPinned > 0) {
                    tip = [NSString stringWithFormat:
                           VIMPerfText(@"PE pages loaded: %@ · Matched: %@ · Tier-2 promoted: %@ · AOT pinned: %@",
                                       @"已加载 PE 页：%@ · 命中：%@ · Tier-2 晋升：%@ · AOT 锁定：%@"),
                           VIMFormatCountWithCommas(prioPages),
                           VIMFormatCountWithCommas(self.hvdbtPrioMatched),
                           VIMFormatCountWithCommas(self.hvdbtPrioPromoted),
                           VIMFormatCountWithCommas(prioPinned)];
                }
            } else {
                text = VIMPerfText(@"● Live Reload", @"● 正在重载");
                color = NSColor.systemOrangeColor;
            }
        } else {
            text = isTier3Entry ? VIMPerfText(@"Tier-3 Ready", @"Tier-3 就绪") : VIMPerfText(@"Ready", @"就绪");
            color = isTier3Entry ? NSColor.systemPurpleColor : NSColor.systemBlueColor;
        }
        NSTextField *lbl = VIMMakeLabel(text, 11.0, NSFontWeightMedium, color, NO);
        if (tip.length) lbl.toolTip = tip;
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        [wrap addSubview:lbl];
        [NSLayoutConstraint activateConstraints:@[
            [lbl.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:4],
            [lbl.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-4],
            [lbl.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
        ]];
        return wrap;
    }

    if ([cid isEqualToString:@"remove"]) {
        NSButton *rm = [NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"xmark.circle.fill" accessibilityDescription:@"Remove"]
                                          target:self
                                          action:@selector(removePriorityRow:)];
        rm.translatesAutoresizingMaskIntoConstraints = NO;
        rm.bordered = NO;
        rm.contentTintColor = NSColor.tertiaryLabelColor;
        rm.toolTip = VIMPerfText(@"Remove", @"移除");
        NSView *wrap = [[NSView alloc] initWithFrame:NSZeroRect];
        [wrap addSubview:rm];
        [NSLayoutConstraint activateConstraints:@[
            [rm.centerXAnchor constraintEqualToAnchor:wrap.centerXAnchor],
            [rm.centerYAnchor constraintEqualToAnchor:wrap.centerYAnchor],
            [rm.widthAnchor constraintEqualToConstant:18],
            [rm.heightAnchor constraintEqualToConstant:18],
        ]];
        return wrap;
    }
    return nil;
}

#pragma mark - Verification Screenshot Capture

- (nullable NSData *)captureWindowPNGData {
    NSView *view = self.window.contentView;
    if (!view) return nil;
    [view layoutSubtreeIfNeeded];
    NSRect b = view.bounds;
    if (NSWidth(b) <= 0 || NSHeight(b) <= 0) return nil;
    NSBitmapImageRep *rep = [view bitmapImageRepForCachingDisplayInRect:b];
    if (!rep) return nil;
    [view cacheDisplayInRect:b toBitmapImageRep:rep];
    return [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
}

@end
