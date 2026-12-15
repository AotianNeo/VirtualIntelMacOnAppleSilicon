#import "VIMProcessHeatmapView.h"
#include <math.h>
#include <stdlib.h>

static const CGFloat kVIMZoneGap = 6.0;
static const CGFloat kVIMZoneHeaderHeight = 20.0;
static const CGFloat kVIMZoneEmptyHeight = 32.0;
static const CGFloat kVIMZoneMinPopulatedHeight = 60.0;
static const CGFloat kVIMZonePadding = 4.0;
static const CGFloat kVIMTileGapHalf = 1.5;
static const CGFloat kVIMTileRadius = 6.0;
static const CGFloat kVIMZoneRadius = 8.0;
static const CGFloat kVIMDragThreshold = 6.0;

static BOOL VIMHeatmapIsChinese(void) {
    NSString *lang = NSLocale.preferredLanguages.firstObject ?: @"en";
    return [lang hasPrefix:@"zh"];
}

static NSString *VIMHeatmapText(NSString *en, NSString *zh) {
    return VIMHeatmapIsChinese() ? zh : en;
}

static NSString *VIMHeatmapFormatBytes(uint64_t bytes) {
    double b = (double)bytes;
    if (b >= 1024.0 * 1024.0 * 1024.0) return [NSString stringWithFormat:@"%.2f GB", b / (1024.0 * 1024.0 * 1024.0)];
    if (b >= 1024.0 * 1024.0) return [NSString stringWithFormat:@"%.1f MB", b / (1024.0 * 1024.0)];
    if (b >= 1024.0) return [NSString stringWithFormat:@"%.0f KB", b / 1024.0];
    return [NSString stringWithFormat:@"%llu B", bytes];
}

typedef struct {
    NSUInteger origIndex;
    double weight;
    double area;
} VIMTreemapItem;

static int VIMCompareTreemapItemsDesc(const void *a, const void *b) {
    const VIMTreemapItem *ia = (const VIMTreemapItem *)a;
    const VIMTreemapItem *ib = (const VIMTreemapItem *)b;
    if (ia->weight > ib->weight) return -1;
    if (ia->weight < ib->weight) return 1;
    if (ia->origIndex < ib->origIndex) return -1;
    if (ia->origIndex > ib->origIndex) return 1;
    return 0;
}

static double VIMWorstAspectRatio(const VIMTreemapItem *items, NSUInteger start, NSUInteger count,
                                  double rowAreaSum, double sideLength) {
    if (count == 0 || rowAreaSum <= 0.0 || sideLength <= 0.0) return INFINITY;
    double s2 = sideLength * sideLength;
    double sum2 = rowAreaSum * rowAreaSum;
    double maxA = items[start].area;
    double minA = items[start + count - 1].area;
    if (minA <= 0.0 || maxA <= 0.0) return INFINITY;
    double r1 = (s2 * maxA) / sum2;
    double r2 = sum2 / (s2 * minA);
    return fmax(r1, r2);
}

@interface VIMHeatmapTile : NSObject
@property(nonatomic, copy) NSDictionary<NSString *, id> *process;
@property(nonatomic, copy) NSString *name;
@property(nonatomic, copy) NSString *nameLower;
@property(nonatomic) NSInteger tierZone; // 1, 2, or 3
@property(nonatomic) NSRect layoutRect;
@property(nonatomic) NSRect drawRect;
@end

@implementation VIMHeatmapTile
@end

@interface VIMProcessHeatmapView ()
@property(nonatomic, strong) NSMutableArray<VIMHeatmapTile *> *tiles;
@property(nonatomic) NSRect zone3Rect;
@property(nonatomic) NSRect zone2Rect;
@property(nonatomic) NSRect zone1Rect;
@property(nonatomic) NSUInteger zone3Count;
@property(nonatomic) NSUInteger zone2Count;
@property(nonatomic) NSUInteger zone1Count;
@property(nonatomic, strong, nullable) NSTrackingArea *trackingArea;
@property(nonatomic, strong, nullable) VIMHeatmapTile *hoveredTile;
@property(nonatomic) NSRect lastLayoutBounds;

// Drag-and-drop state
@property(nonatomic, strong, nullable) VIMHeatmapTile *dragCandidateTile;
@property(nonatomic) NSPoint dragStartPoint;
@property(nonatomic) NSPoint dragCurrentPoint;
@property(nonatomic) BOOL dragging;
@property(nonatomic) NSInteger dragHoverTier;
@end

@implementation VIMProcessHeatmapView

#pragma mark - Pure Squarified Treemap Algorithm

+ (NSArray<NSValue *> *)computeTreemapRectsForWeights:(NSArray<NSNumber *> *)weights
                                             inBounds:(NSRect)bounds {
    NSUInteger n = weights.count;
    if (n == 0 || NSWidth(bounds) <= 0.0 || NSHeight(bounds) <= 0.0) {
        return @[];
    }

    NSMutableArray<NSValue *> *out = [NSMutableArray arrayWithCapacity:n];
    for (NSUInteger i = 0; i < n; i++) {
        [out addObject:[NSValue valueWithRect:NSZeroRect]];
    }

    if (n == 1) {
        out[0] = [NSValue valueWithRect:bounds];
        return out;
    }

    VIMTreemapItem *items = (VIMTreemapItem *)calloc(n, sizeof(VIMTreemapItem));
    if (!items) return out;

    double totalWeight = 0.0;
    NSUInteger positiveCount = 0;
    for (NSUInteger i = 0; i < n; i++) {
        double w = [weights[i] doubleValue];
        if (!isfinite(w) || w < 0.0) w = 0.0;
        items[i].origIndex = i;
        items[i].weight = w;
        if (w > 0.0) {
            totalWeight += w;
            positiveCount++;
        }
    }

    // All-zero / non-positive weights degrade gracefully to uniform equal weights.
    if (positiveCount == 0 || totalWeight <= 0.0) {
        for (NSUInteger i = 0; i < n; i++) {
            items[i].weight = 1.0;
        }
        totalWeight = (double)n;
        positiveCount = n;
    }

    qsort(items, n, sizeof(VIMTreemapItem), VIMCompareTreemapItemsDesc);

    double totalArea = (double)NSWidth(bounds) * (double)NSHeight(bounds);
    for (NSUInteger i = 0; i < positiveCount; i++) {
        items[i].area = (items[i].weight / totalWeight) * totalArea;
    }

    double rx = bounds.origin.x;
    double ry = bounds.origin.y;
    double rw = bounds.size.width;
    double rh = bounds.size.height;

    NSUInteger idx = 0;
    while (idx < positiveCount && rw > 0.0 && rh > 0.0) {
        BOOL horizontalStrip = (rh >= rw); // Place a horizontal row across width `rw` if taller than wide
        double shortSide = horizontalStrip ? rw : rh;
        if (shortSide <= 0.0) break;

        NSUInteger rowCount = 1;
        double rowSum = items[idx].area;
        double curWorst = VIMWorstAspectRatio(items, idx, 1, rowSum, shortSide);

        while (idx + rowCount < positiveCount) {
            double nextSum = rowSum + items[idx + rowCount].area;
            double nextWorst = VIMWorstAspectRatio(items, idx, rowCount + 1, nextSum, shortSide);
            if (nextWorst <= curWorst + 1e-12) {
                rowCount++;
                rowSum = nextSum;
                curWorst = nextWorst;
            } else {
                break;
            }
        }

        BOOL isLastRow = (idx + rowCount >= positiveCount);
        if (horizontalStrip) {
            double rowH = isLastRow ? rh : fmin(rh, rowSum / rw);
            double curX = rx;
            for (NSUInteger k = 0; k < rowCount; k++) {
                double itemW = (k + 1 == rowCount)
                    ? fmax(0.0, (rx + rw) - curX)
                    : fmin(fmax(0.0, (rx + rw) - curX), (rowSum > 0.0 ? (items[idx + k].area / rowSum) * rw : 0.0));
                NSRect r = NSMakeRect(curX, ry, itemW, rowH);
                out[items[idx + k].origIndex] = [NSValue valueWithRect:r];
                curX += itemW;
            }
            ry += rowH;
            rh = fmax(0.0, rh - rowH);
        } else {
            double rowW = isLastRow ? rw : fmin(rw, rowSum / rh);
            double curY = ry;
            for (NSUInteger k = 0; k < rowCount; k++) {
                double itemH = (k + 1 == rowCount)
                    ? fmax(0.0, (ry + rh) - curY)
                    : fmin(fmax(0.0, (ry + rh) - curY), (rowSum > 0.0 ? (items[idx + k].area / rowSum) * rh : 0.0));
                NSRect r = NSMakeRect(rx, curY, rowW, itemH);
                out[items[idx + k].origIndex] = [NSValue valueWithRect:r];
                curY += itemH;
            }
            rx += rowW;
            rw = fmax(0.0, rw - rowW);
        }

        idx += rowCount;
    }

    free(items);
    return out;
}

#pragma mark - Lifecycle & Properties

- (instancetype)initWithFrame:(NSRect)frameRect {
    if ((self = [super initWithFrame:frameRect])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _processes = @[];
        _sizeMetric = VIMHeatmapSizeMetricCPU;
        _tiles = [NSMutableArray array];
    }
    return self;
}

- (BOOL)isFlipped {
    return YES;
}

- (void)setProcesses:(NSArray<NSDictionary<NSString *, id> *> *)processes {
    _processes = [processes copy] ?: @[];
    [self recomputeLayout];
    [self setNeedsDisplay:YES];
}

- (void)setSizeMetric:(VIMHeatmapSizeMetric)sizeMetric {
    if (_sizeMetric == sizeMetric) return;
    _sizeMetric = sizeMetric;
    [self recomputeLayout];
    [self setNeedsDisplay:YES];
}

- (void)setSelectedProcessName:(nullable NSString *)selectedProcessName {
    _selectedProcessName = [selectedProcessName copy];
    [self setNeedsDisplay:YES];
}

- (void)setFrameSize:(NSSize)newSize {
    [super setFrameSize:newSize];
    if (!NSEqualRects(self.bounds, self.lastLayoutBounds)) {
        [self recomputeLayout];
    }
}

- (void)layout {
    [super layout];
    if (!NSEqualRects(self.bounds, self.lastLayoutBounds)) {
        [self recomputeLayout];
    }
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (self.trackingArea) {
        [self removeTrackingArea:self.trackingArea];
        self.trackingArea = nil;
    }
    NSTrackingAreaOptions opts = NSTrackingMouseMoved | NSTrackingMouseEnteredAndExited |
                                 NSTrackingActiveInKeyWindow | NSTrackingInVisibleRect;
    self.trackingArea = [[NSTrackingArea alloc] initWithRect:self.bounds options:opts owner:self userInfo:nil];
    [self addTrackingArea:self.trackingArea];
}

#pragma mark - Tier Classification & Weights

+ (NSInteger)tierZoneForProcess:(NSDictionary<NSString *, id> *)proc {
    id assignedObj = proc[@"assigned_tier"];
    if ([assignedObj isKindOfClass:NSNumber.class]) {
        NSInteger t = [assignedObj integerValue];
        if (t == 1 || t == 2 || t == 3) return t;
    }
    uint64_t aotT3 = [proc[@"aot_t3"] unsignedLongLongValue];
    uint64_t liveT3 = [proc[@"live_t3_loops"] unsignedLongLongValue];
    BOOL boosting = [proc[@"tier3_boosting"] boolValue];
    NSString *prioLevel = [proc[@"priority_level"] isKindOfClass:NSString.class] ? proc[@"priority_level"] : @"";
    if (aotT3 > 0 || liveT3 > 0 || boosting || [prioLevel isEqualToString:@"tier3"]) {
        return 3;
    }
    return 2;
}

- (double)weightForProcess:(NSDictionary<NSString *, id> *)proc anyCPUActive:(BOOL)anyCPUActive {
    double cpu = [proc[@"cpu_percent"] doubleValue];
    uint64_t aotTotal = [proc[@"aot_total"] unsignedLongLongValue];
    uint64_t memBytes = [proc[@"memory_bytes"] unsignedLongLongValue];
    if (!isfinite(cpu) || cpu < 0.0) cpu = 0.0;

    switch (self.sizeMetric) {
        case VIMHeatmapSizeMetricAOT: {
            return (double)aotTotal + 2.0;
        }
        case VIMHeatmapSizeMetricMemory: {
            double mb = (memBytes > 0) ? ((double)memBytes / (1024.0 * 1024.0)) : 16.0;
            return fmax(4.0, mb);
        }
        case VIMHeatmapSizeMetricCPU:
        default: {
            if (anyCPUActive) {
                // Keep AOT-rich idle processes visible via a smart logarithmic/sqrt floor.
                double floorVal = fmax(5.0, sqrt((double)aotTotal) * 2.0);
                return cpu + floorVal;
            }
            // When all CPUs are idle (~0%), weight smoothly by AOT blocks + visibility floor.
            return fmax(4.0, (double)aotTotal + 6.0);
        }
    }
}

#pragma mark - 3-Tier Zone Layout

- (void)recomputeLayout {
    self.lastLayoutBounds = self.bounds;
    [self.tiles removeAllObjects];
    self.zone3Rect = NSZeroRect;
    self.zone2Rect = NSZeroRect;
    self.zone1Rect = NSZeroRect;
    self.zone3Count = 0;
    self.zone2Count = 0;
    self.zone1Count = 0;

    NSRect b = self.bounds;
    if (NSWidth(b) < 20.0 || NSHeight(b) < 40.0) return;

    NSMutableArray<NSDictionary<NSString *, id> *> *z3 = [NSMutableArray array];
    NSMutableArray<NSDictionary<NSString *, id> *> *z2 = [NSMutableArray array];
    NSMutableArray<NSDictionary<NSString *, id> *> *z1 = [NSMutableArray array];
    BOOL anyCPUActive = NO;

    for (NSDictionary<NSString *, id> *p in self.processes) {
        double cpu = [p[@"cpu_percent"] doubleValue];
        if (isfinite(cpu) && cpu >= 1.0) anyCPUActive = YES;
        NSInteger zone = [self.class tierZoneForProcess:p];
        if (zone == 3) [z3 addObject:p];
        else if (zone == 1) [z1 addObject:p];
        else [z2 addObject:p];
    }

    self.zone3Count = z3.count;
    self.zone2Count = z2.count;
    self.zone1Count = z1.count;

    CGFloat totalH = NSHeight(b);
    CGFloat usableH = fmax(30.0, totalH - 2.0 * kVIMZoneGap);

    NSUInteger counts[3] = { z3.count, z2.count, z1.count };
    CGFloat heights[3] = { 0.0, 0.0, 0.0 };

    NSUInteger populatedCount = 0;
    double weightSum = 0.0;
    double zoneWeights[3] = { 0.0, 0.0, 0.0 };
    NSArray<NSArray<NSDictionary<NSString *, id> *> *> *groups = @[z3, z2, z1];

    for (int i = 0; i < 3; i++) {
        if (counts[i] > 0) {
            populatedCount++;
            double zw = 0.0;
            for (NSDictionary *p in groups[i]) {
                zw += [self weightForProcess:p anyCPUActive:anyCPUActive];
            }
            zoneWeights[i] = fmax(1.0, zw);
            weightSum += zoneWeights[i];
        }
    }

    if (populatedCount == 0) {
        CGFloat each = floor(usableH / 3.0);
        heights[0] = each;
        heights[1] = each;
        heights[2] = fmax(0.0, usableH - 2.0 * each);
    } else {
        NSUInteger emptyCount = 3 - populatedCount;
        CGFloat emptyH = fmin(kVIMZoneEmptyHeight, floor(usableH * 0.22));
        CGFloat reservedEmpty = (CGFloat)emptyCount * emptyH;
        CGFloat remaining = fmax(0.0, usableH - reservedEmpty);
        CGFloat minPop = fmin(kVIMZoneMinPopulatedHeight, floor(remaining / (CGFloat)populatedCount));
        CGFloat extra = fmax(0.0, remaining - minPop * (CGFloat)populatedCount);

        CGFloat used = 0.0;
        int lastPop = -1;
        for (int i = 0; i < 3; i++) {
            if (counts[i] == 0) {
                heights[i] = emptyH;
            } else {
                heights[i] = floor(minPop + (weightSum > 0.0 ? (zoneWeights[i] / weightSum) * extra : 0.0));
                lastPop = i;
            }
            used += heights[i];
        }
        if (lastPop >= 0) {
            heights[lastPop] += (usableH - used);
        }
    }

    CGFloat y = b.origin.y;
    self.zone3Rect = NSMakeRect(b.origin.x, y, NSWidth(b), heights[0]);
    y += heights[0] + kVIMZoneGap;
    self.zone2Rect = NSMakeRect(b.origin.x, y, NSWidth(b), heights[1]);
    y += heights[1] + kVIMZoneGap;
    self.zone1Rect = NSMakeRect(b.origin.x, y, NSWidth(b), heights[2]);

    NSRect zoneRects[3] = { self.zone3Rect, self.zone2Rect, self.zone1Rect };
    NSInteger zoneTiers[3] = { 3, 2, 1 };

    for (int zi = 0; zi < 3; zi++) {
        NSArray<NSDictionary<NSString *, id> *> *group = groups[zi];
        if (!group.count) continue;
        NSRect zr = zoneRects[zi];
        NSRect content = NSMakeRect(zr.origin.x + kVIMZonePadding,
                                    zr.origin.y + kVIMZoneHeaderHeight,
                                    fmax(0.0, NSWidth(zr) - 2.0 * kVIMZonePadding),
                                    fmax(0.0, NSHeight(zr) - kVIMZoneHeaderHeight - kVIMZonePadding));
        if (NSWidth(content) <= 2.0 || NSHeight(content) <= 2.0) continue;

        NSMutableArray<NSNumber *> *weights = [NSMutableArray arrayWithCapacity:group.count];
        for (NSDictionary *p in group) {
            [weights addObject:@([self weightForProcess:p anyCPUActive:anyCPUActive])];
        }
        NSArray<NSValue *> *rects = [self.class computeTreemapRectsForWeights:weights inBounds:content];
        for (NSUInteger i = 0; i < group.count && i < rects.count; i++) {
            NSRect lr = rects[i].rectValue;
            if (NSWidth(lr) <= 0.5 || NSHeight(lr) <= 0.5) continue;
            CGFloat insetX = (NSWidth(lr) > 6.0) ? kVIMTileGapHalf : 0.5;
            CGFloat insetY = (NSHeight(lr) > 6.0) ? kVIMTileGapHalf : 0.5;
            NSRect dr = NSInsetRect(lr, insetX, insetY);
            if (NSWidth(dr) <= 0.5 || NSHeight(dr) <= 0.5) dr = lr;

            VIMHeatmapTile *tile = [[VIMHeatmapTile alloc] init];
            tile.process = group[i];
            tile.name = [group[i][@"name"] isKindOfClass:NSString.class] ? group[i][@"name"] : @"";
            tile.nameLower = tile.name.lowercaseString;
            tile.tierZone = zoneTiers[zi];
            tile.layoutRect = lr;
            tile.drawRect = dr;
            [self.tiles addObject:tile];
        }
    }
}

#pragma mark - Hit-Testing

- (NSRect)rectForTierZone:(NSInteger)tier {
    if (tier == 3) return self.zone3Rect;
    if (tier == 2) return self.zone2Rect;
    if (tier == 1) return self.zone1Rect;
    return NSZeroRect;
}

- (NSInteger)targetTierForPoint:(NSPoint)point {
    if (!NSPointInRect(point, self.bounds)) return 0;
    if (NSPointInRect(point, self.zone3Rect)) return 3;
    if (NSPointInRect(point, self.zone2Rect)) return 2;
    if (NSPointInRect(point, self.zone1Rect)) return 1;
    // In the thin gap between zones, snap cleanly to the nearest zone center.
    CGFloat d3 = fabs(point.y - NSMidY(self.zone3Rect));
    CGFloat d2 = fabs(point.y - NSMidY(self.zone2Rect));
    CGFloat d1 = fabs(point.y - NSMidY(self.zone1Rect));
    if (d3 <= d2 && d3 <= d1) return 3;
    if (d2 <= d1) return 2;
    return 1;
}

- (nullable VIMHeatmapTile *)tileAtPoint:(NSPoint)point {
    for (VIMHeatmapTile *tile in self.tiles) {
        if (NSPointInRect(point, tile.layoutRect)) {
            return tile;
        }
    }
    return nil;
}

- (nullable NSDictionary<NSString *, id> *)processAtPoint:(NSPoint)point {
    return [self tileAtPoint:point].process;
}

#pragma mark - Colors & Tooltip

- (NSColor *)zoneAccentColorForTier:(NSInteger)tier {
    if (tier == 3) return NSColor.systemPurpleColor;
    if (tier == 1) return NSColor.systemTealColor;
    return NSColor.systemBlueColor;
}

- (NSString *)zoneTitleForTier:(NSInteger)tier {
    if (tier == 3) return VIMHeatmapText(@"Tier-3 LLVM", @"Tier-3 LLVM");
    if (tier == 1) return VIMHeatmapText(@"Tier-1 Base JIT", @"Tier-1 基础 JIT");
    return VIMHeatmapText(@"Tier-2 Hot Loops", @"Tier-2 热循环");
}

- (NSString *)zoneEmptyHintForTier:(NSInteger)tier {
    if (tier == 3) {
        return VIMHeatmapText(@"Drop a process here to boost to Tier-3 LLVM (Live)",
                              @"将进程拖至此处实时升级为 Tier-3 LLVM");
    }
    if (tier == 1) {
        return VIMHeatmapText(@"Drop a process here to force Tier-1 Base JIT (Live)",
                              @"将进程拖至此处实时降级为 Tier-1 基础 JIT");
    }
    return VIMHeatmapText(@"Drop a process here for Tier-2 Hot Loops (Live)",
                          @"将进程拖至此处以 Tier-2 热循环运行");
}

- (NSColor *)baseColorForTile:(VIMHeatmapTile *)tile dark:(BOOL)dark {
    NSDictionary *p = tile.process;
    uint64_t aotTotal = [p[@"aot_total"] unsignedLongLongValue];
    uint64_t aotT2 = [p[@"aot_t2"] unsignedLongLongValue];
    uint64_t aotPinned = [p[@"aot_pinned"] unsignedLongLongValue];
    uint64_t aotT3 = [p[@"aot_t3"] unsignedLongLongValue];
    uint64_t liveT2 = [p[@"live_t2_loops"] unsignedLongLongValue];
    uint64_t liveT3 = [p[@"live_t3_loops"] unsignedLongLongValue];
    double cpu = [p[@"cpu_percent"] doubleValue];
    BOOL boosting = [p[@"tier3_boosting"] boolValue];
    NSString *prioLevel = [p[@"priority_level"] isKindOfClass:NSString.class] ? p[@"priority_level"] : @"";

    BOOL isTier3 = (tile.tierZone == 3 || aotT3 > 0 || liveT3 > 0 || boosting || [prioLevel isEqualToString:@"tier3"]);
    if (isTier3) {
        return NSColor.systemPurpleColor;
    }
    if (tile.tierZone == 1) {
        return (aotTotal > 0) ? NSColor.systemTealColor
                              : [NSColor colorWithSRGBRed:0.36 green:0.47 blue:0.53 alpha:dark ? 0.72 : 0.78];
    }
    // Warm coral/red-orange flags hot unboosted candidates burning >= 25% CPU without Tier-3!
    if (isfinite(cpu) && cpu >= 25.0) {
        return [NSColor colorWithSRGBRed:0.88 green:0.31 blue:0.20 alpha:1.0];
    }
    // Amber/Gold: Tier-2 Max + AOT Pin
    if (aotPinned > 0 || [prioLevel isEqualToString:@"max"]) {
        return [NSColor colorWithSRGBRed:0.85 green:0.47 blue:0.02 alpha:1.0];
    }
    // Blue: Tier-2 Hot Loops
    if (aotT2 > 0 || liveT2 > 0 || [prioLevel isEqualToString:@"high"]) {
        return NSColor.systemBlueColor;
    }
    // Teal/Green: Tier-1 AOT Cached
    if (aotTotal > 0) {
        return NSColor.systemTealColor;
    }
    // Muted Slate: Idle / standard uncached
    return dark ? [NSColor colorWithSRGBRed:0.32 green:0.35 blue:0.40 alpha:0.82]
                : [NSColor colorWithSRGBRed:0.46 green:0.50 blue:0.56 alpha:0.78];
}

- (NSString *)tooltipForTile:(VIMHeatmapTile *)tile {
    NSDictionary *p = tile.process;
    NSString *name = tile.name.length ? tile.name : @"Process";
    NSString *pid = [p[@"pid"] isKindOfClass:NSString.class] ? p[@"pid"] : @"";
    double cpu = [p[@"cpu_percent"] doubleValue];
    uint64_t memBytes = [p[@"memory_bytes"] unsignedLongLongValue];
    uint64_t aotTotal = [p[@"aot_total"] unsignedLongLongValue];
    uint64_t aotT1 = [p[@"aot_t1"] unsignedLongLongValue];
    uint64_t aotT2 = [p[@"aot_t2"] unsignedLongLongValue];
    uint64_t aotPin = [p[@"aot_pinned"] unsignedLongLongValue];
    uint64_t aotT3 = [p[@"aot_t3"] unsignedLongLongValue];
    uint64_t sysAot = [p[@"sys_aot_total"] unsignedLongLongValue];
    uint64_t liveHits = [p[@"live_aot_hits"] unsignedLongLongValue];
    NSArray *opts = [p[@"optimizations"] isKindOfClass:NSArray.class] ? p[@"optimizations"] : @[];
    NSArray *mods = [p[@"modules"] isKindOfClass:NSArray.class] ? p[@"modules"] : @[];

    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    [lines addObject:pid.length ? [NSString stringWithFormat:@"%@ (PID %@) · %@", name, pid, [self zoneTitleForTier:tile.tierZone]]
                                : [NSString stringWithFormat:@"%@ · %@", name, [self zoneTitleForTier:tile.tierZone]]];

    NSString *cpuStr = (isfinite(cpu) && cpu >= 0.05) ? [NSString stringWithFormat:@"%.1f%%", cpu] : @"—";
    NSString *memStr = (memBytes > 0) ? VIMHeatmapFormatBytes(memBytes) : @"—";
    [lines addObject:[NSString stringWithFormat:@"CPU: %@ · Memory: %@", cpuStr, memStr]];

    if (aotTotal > 0) {
        [lines addObject:[NSString stringWithFormat:@"Own AOT Blocks: %llu (T1: %llu · T2: %llu · Pin: %llu · T3: %llu)",
                          aotTotal, aotT1, aotT2, aotPin, aotT3]];
    } else {
        [lines addObject:@"Own AOT Blocks: 0"];
    }
    if (sysAot > 0) {
        [lines addObject:[NSString stringWithFormat:@"Shared System DLL AOT: %llu blk (counted separately)", sysAot]];
    }
    if (liveHits > 0) {
        [lines addObject:[NSString stringWithFormat:@"Live AOT Hits: %llu", liveHits]];
    }
    if (mods.count > 0) {
        NSArray *head = mods.count > 5 ? [mods subarrayWithRange:NSMakeRange(0, 5)] : mods;
        [lines addObject:[NSString stringWithFormat:@"Modules: %@%@",
                          [head componentsJoinedByString:@", "], mods.count > 5 ? @"…" : @""]];
    }
    if (opts.count > 0) {
        [lines addObject:[NSString stringWithFormat:@"Active Optimizations: %@", [opts componentsJoinedByString:@", "]]];
    }
    [lines addObject:VIMHeatmapText(@"Drag tile into another Tier zone to switch live (zero reboot)",
                                    @"拖放至其他 Tier 分区即可免重启实时切换执行层级")];
    return [lines componentsJoinedByString:@"\n"];
}

#pragma mark - Drawing

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    if (!NSEqualRects(self.bounds, self.lastLayoutBounds)) {
        [self recomputeLayout];
    }

    BOOL dark = [self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]] == NSAppearanceNameDarkAqua;

    if (self.processes.count == 0) {
        NSBezierPath *bg = [NSBezierPath bezierPathWithRoundedRect:self.bounds xRadius:kVIMZoneRadius yRadius:kVIMZoneRadius];
        [(dark ? [NSColor colorWithWhite:1.0 alpha:0.03] : [NSColor colorWithWhite:0.0 alpha:0.025]) setFill];
        [bg fill];
        NSString *msg = self.emptyMessage.length ? self.emptyMessage
            : VIMHeatmapText(@"Start the VM to inspect live processes and drag tiles between Tier-1, Tier-2, and Tier-3.",
                             @"启动虚拟机后可查看实时进程热力图，并拖放切换 Tier-1 / Tier-2 / Tier-3。");
        NSMutableParagraphStyle *ps = [[NSMutableParagraphStyle alloc] init];
        ps.alignment = NSTextAlignmentCenter;
        NSDictionary *attrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular],
            NSForegroundColorAttributeName: NSColor.tertiaryLabelColor,
            NSParagraphStyleAttributeName: ps,
        };
        NSSize sz = [msg boundingRectWithSize:NSMakeSize(fmax(80.0, NSWidth(self.bounds) - 32.0), 80.0)
                                      options:NSStringDrawingUsesLineFragmentOrigin
                                   attributes:attrs].size;
        [msg drawInRect:NSMakeRect(16.0, floor((NSHeight(self.bounds) - sz.height) * 0.5),
                                   fmax(80.0, NSWidth(self.bounds) - 32.0), sz.height + 4.0)
         withAttributes:attrs];
        return;
    }

    // 1. Draw the 3 stacked Tier zones
    NSInteger tiers[3] = { 3, 2, 1 };
    NSRect zRects[3] = { self.zone3Rect, self.zone2Rect, self.zone1Rect };
    NSUInteger zCounts[3] = { self.zone3Count, self.zone2Count, self.zone1Count };

    for (int i = 0; i < 3; i++) {
        NSInteger tier = tiers[i];
        NSRect zr = zRects[i];
        if (NSWidth(zr) < 4.0 || NSHeight(zr) < 4.0) continue;

        NSColor *accent = [self zoneAccentColorForTier:tier];
        BOOL isDropTarget = (self.dragging && self.dragHoverTier == tier &&
                             self.dragCandidateTile && self.dragCandidateTile.tierZone != tier);

        NSBezierPath *zonePath = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(zr, 0.5, 0.5)
                                                                 xRadius:kVIMZoneRadius
                                                                 yRadius:kVIMZoneRadius];
        CGFloat fillAlpha = isDropTarget ? (dark ? 0.20 : 0.14) : (dark ? 0.08 : 0.055);
        [[accent colorWithAlphaComponent:fillAlpha] setFill];
        [zonePath fill];

        if (isDropTarget) {
            CGFloat dash[2] = { 5.0, 3.0 };
            [zonePath setLineDash:dash count:2 phase:0.0];
            zonePath.lineWidth = 1.75;
            [[accent colorWithAlphaComponent:0.92] setStroke];
            [zonePath stroke];
        } else {
            zonePath.lineWidth = 1.0;
            [[accent colorWithAlphaComponent:dark ? 0.24 : 0.18] setStroke];
            [zonePath stroke];
        }

        // Zone Header Strip
        NSRect dotRect = NSMakeRect(zr.origin.x + 8.0, zr.origin.y + 6.5, 7.0, 7.0);
        [accent setFill];
        [[NSBezierPath bezierPathWithOvalInRect:dotRect] fill];

        NSString *titleStr = [NSString stringWithFormat:@"%@ · %lu",
                              [self zoneTitleForTier:tier], (unsigned long)zCounts[i]];
        NSDictionary *hdrAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:10.5 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: dark ? [accent blendedColorWithFraction:0.35 ofColor:NSColor.whiteColor] : accent,
        };
        [titleStr drawAtPoint:NSMakePoint(zr.origin.x + 19.0, zr.origin.y + 3.5) withAttributes:hdrAttrs];

        if (isDropTarget) {
            NSString *dropBanner = [NSString stringWithFormat:
                VIMHeatmapText(@"Switch “%@” → %@ (Live)", @"将 “%@” 实时切换至 %@"),
                self.dragCandidateTile.name, [self zoneTitleForTier:tier]];
            NSDictionary *bannerAttrs = @{
                NSFontAttributeName: [NSFont systemFontOfSize:10.5 weight:NSFontWeightSemibold],
                NSForegroundColorAttributeName: accent,
            };
            NSSize bsz = [dropBanner sizeWithAttributes:bannerAttrs];
            [dropBanner drawAtPoint:NSMakePoint(NSMaxX(zr) - bsz.width - 10.0, zr.origin.y + 3.5)
                     withAttributes:bannerAttrs];
        } else if (zCounts[i] == 0) {
            NSString *hint = [self zoneEmptyHintForTier:tier];
            NSDictionary *hintAttrs = @{
                NSFontAttributeName: [NSFont systemFontOfSize:10.0 weight:NSFontWeightRegular],
                NSForegroundColorAttributeName: NSColor.tertiaryLabelColor,
            };
            NSSize hsz = [hint sizeWithAttributes:hintAttrs];
            CGFloat hintX = fmax(zr.origin.x + 135.0, NSMaxX(zr) - hsz.width - 10.0);
            CGFloat hintY = (NSHeight(zr) <= 36.0) ? (zr.origin.y + 4.0) : (zr.origin.y + NSHeight(zr) * 0.5 - hsz.height * 0.5 + 4.0);
            if (hintX + 20.0 < NSMaxX(zr)) {
                [hint drawInRect:NSMakeRect(hintX, hintY, NSMaxX(zr) - hintX - 8.0, hsz.height + 2.0)
                  withAttributes:hintAttrs];
            }
        }
    }

    // 2. Draw Squarified Treemap Tiles
    NSString *selLower = self.selectedProcessName.lowercaseString;
    for (VIMHeatmapTile *tile in self.tiles) {
        BOOL isSelected = (selLower.length > 0 && [tile.nameLower isEqualToString:selLower]);
        BOOL isHovered = (tile == self.hoveredTile);
        BOOL isDragSource = (self.dragging && tile == self.dragCandidateTile);
        [self drawTile:tile inRect:tile.drawRect dark:dark selected:isSelected hovered:isHovered alpha:(isDragSource ? 0.35 : 1.0)];
    }

    // 3. Draw Floating Drag Preview Card
    if (self.dragging && self.dragCandidateTile) {
        CGFloat pw = fmin(160.0, fmax(108.0, NSWidth(self.dragCandidateTile.drawRect)));
        CGFloat ph = 34.0;
        NSRect preview = NSMakeRect(round(self.dragCurrentPoint.x - pw * 0.5),
                                    round(self.dragCurrentPoint.y - ph * 0.5),
                                    pw, ph);
        NSGraphicsContext *gc = NSGraphicsContext.currentContext;
        [gc saveGraphicsState];
        NSShadow *shadow = [[NSShadow alloc] init];
        shadow.shadowBlurRadius = 10.0;
        shadow.shadowOffset = NSMakeSize(0.0, -3.0);
        shadow.shadowColor = [NSColor colorWithWhite:0.0 alpha:0.35];
        [shadow set];

        NSColor *tint = (self.dragHoverTier >= 1 && self.dragHoverTier <= 3)
            ? [self zoneAccentColorForTier:self.dragHoverTier]
            : [self baseColorForTile:self.dragCandidateTile dark:dark];
        NSBezierPath *p = [NSBezierPath bezierPathWithRoundedRect:preview xRadius:7.0 yRadius:7.0];
        [[tint colorWithAlphaComponent:0.92] setFill];
        [p fill];
        [[NSColor colorWithWhite:1.0 alpha:0.85] setStroke];
        p.lineWidth = 1.25;
        [p stroke];
        [gc restoreGraphicsState];

        NSMutableParagraphStyle *ps = [[NSMutableParagraphStyle alloc] init];
        ps.lineBreakMode = NSLineBreakByTruncatingTail;
        ps.alignment = NSTextAlignmentCenter;
        NSDictionary *tAttrs = @{
            NSFontAttributeName: [NSFont monospacedSystemFontOfSize:11.0 weight:NSFontWeightBold],
            NSForegroundColorAttributeName: NSColor.whiteColor,
            NSParagraphStyleAttributeName: ps,
        };
        [self.dragCandidateTile.name drawInRect:NSMakeRect(preview.origin.x + 8.0, preview.origin.y + 9.0,
                                                           NSWidth(preview) - 16.0, 16.0)
                                 withAttributes:tAttrs];
    }
}

- (void)drawTile:(VIMHeatmapTile *)tile
          inRect:(NSRect)r
            dark:(BOOL)dark
        selected:(BOOL)selected
         hovered:(BOOL)hovered
           alpha:(CGFloat)alpha {
    if (NSWidth(r) < 1.0 || NSHeight(r) < 1.0) return;

    NSColor *base = [self baseColorForTile:tile dark:dark];
    CGFloat radius = fmin(kVIMTileRadius, fmin(NSWidth(r), NSHeight(r)) * 0.35);
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:r xRadius:radius yRadius:radius];

    NSGraphicsContext *gc = NSGraphicsContext.currentContext;
    [gc saveGraphicsState];
    [path addClip];

    NSColor *topColor = [[base blendedColorWithFraction:0.14 ofColor:NSColor.whiteColor] colorWithAlphaComponent:(dark ? 0.86 : 0.90) * alpha];
    NSColor *botColor = [[base blendedColorWithFraction:0.16 ofColor:NSColor.blackColor] colorWithAlphaComponent:(dark ? 0.92 : 0.96) * alpha];
    NSGradient *grad = [[NSGradient alloc] initWithStartingColor:topColor endingColor:botColor];
    [grad drawInBezierPath:path angle:90.0];

    // Adaptive text labels
    CGFloat w = NSWidth(r);
    CGFloat h = NSHeight(r);
    NSDictionary *p = tile.process;
    double cpu = [p[@"cpu_percent"] doubleValue];
    uint64_t aotTotal = [p[@"aot_total"] unsignedLongLongValue];
    uint64_t aotT2 = [p[@"aot_t2"] unsignedLongLongValue];
    uint64_t aotT3 = [p[@"aot_t3"] unsignedLongLongValue];

    NSMutableParagraphStyle *ps = [[NSMutableParagraphStyle alloc] init];
    ps.lineBreakMode = NSLineBreakByTruncatingTail;

    if (w >= 110.0 && h >= 52.0) {
        NSDictionary *titleAttrs = @{
            NSFontAttributeName: [NSFont monospacedSystemFontOfSize:11.0 weight:NSFontWeightBold],
            NSForegroundColorAttributeName: [NSColor.whiteColor colorWithAlphaComponent:0.97 * alpha],
            NSParagraphStyleAttributeName: ps,
        };
        NSDictionary *subAttrs = @{
            NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:9.5 weight:NSFontWeightMedium],
            NSForegroundColorAttributeName: [NSColor.whiteColor colorWithAlphaComponent:0.86 * alpha],
            NSParagraphStyleAttributeName: ps,
        };
        NSDictionary *tagAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:9.0 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: [NSColor.whiteColor colorWithAlphaComponent:0.78 * alpha],
            NSParagraphStyleAttributeName: ps,
        };

        [tile.name drawInRect:NSMakeRect(r.origin.x + 6.0, r.origin.y + 5.0, w - 12.0, 15.0) withAttributes:titleAttrs];

        NSString *line2 = (isfinite(cpu) && cpu >= 0.5)
            ? [NSString stringWithFormat:@"CPU %.0f%% · %llu AOT", cpu, aotTotal]
            : [NSString stringWithFormat:@"%llu AOT blk", aotTotal];
        [line2 drawInRect:NSMakeRect(r.origin.x + 6.0, r.origin.y + 21.0, w - 12.0, 13.0) withAttributes:subAttrs];

        NSString *line3 = nil;
        if (aotT3 > 0) {
            line3 = [NSString stringWithFormat:@"T3:%llu · T2:%llu", aotT3, aotT2];
        } else if (tile.tierZone == 3) {
            line3 = @"Tier-3 LLVM";
        } else if (tile.tierZone == 1) {
            line3 = @"Tier-1 Cap";
        } else if (aotT2 > 0) {
            line3 = [NSString stringWithFormat:@"T2:%llu loops", aotT2];
        } else if (isfinite(cpu) && cpu >= 25.0) {
            line3 = @"Hot CPU · Drag ↑ T3";
        } else {
            line3 = @"HVDBT";
        }
        [line3 drawInRect:NSMakeRect(r.origin.x + 6.0, r.origin.y + 35.0, w - 12.0, 13.0) withAttributes:tagAttrs];
    } else if (w >= 68.0 && h >= 34.0) {
        NSDictionary *titleAttrs = @{
            NSFontAttributeName: [NSFont monospacedSystemFontOfSize:10.5 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: [NSColor.whiteColor colorWithAlphaComponent:0.96 * alpha],
            NSParagraphStyleAttributeName: ps,
        };
        NSDictionary *subAttrs = @{
            NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:9.0 weight:NSFontWeightMedium],
            NSForegroundColorAttributeName: [NSColor.whiteColor colorWithAlphaComponent:0.84 * alpha],
            NSParagraphStyleAttributeName: ps,
        };
        [tile.name drawInRect:NSMakeRect(r.origin.x + 5.0, r.origin.y + 4.0, w - 10.0, 14.0) withAttributes:titleAttrs];
        NSString *val = (self.sizeMetric == VIMHeatmapSizeMetricAOT || !(isfinite(cpu) && cpu >= 0.5))
            ? [NSString stringWithFormat:@"%llu AOT", aotTotal]
            : [NSString stringWithFormat:@"%.0f%%", cpu];
        [val drawInRect:NSMakeRect(r.origin.x + 5.0, r.origin.y + 18.0, w - 10.0, 12.0) withAttributes:subAttrs];
    } else if (w >= 42.0 && h >= 20.0) {
        NSDictionary *titleAttrs = @{
            NSFontAttributeName: [NSFont monospacedSystemFontOfSize:9.5 weight:NSFontWeightMedium],
            NSForegroundColorAttributeName: [NSColor.whiteColor colorWithAlphaComponent:0.95 * alpha],
            NSParagraphStyleAttributeName: ps,
        };
        [tile.name drawInRect:NSMakeRect(r.origin.x + 4.0, r.origin.y + floor((h - 12.0) * 0.5), w - 8.0, 13.0)
               withAttributes:titleAttrs];
    }

    [gc restoreGraphicsState];

    // Border (crisp highlight for selection/hover)
    if (selected || hovered) {
        path.lineWidth = selected ? 2.0 : 1.5;
        [[NSColor.whiteColor colorWithAlphaComponent:selected ? 0.95 : 0.72] setStroke];
        [path stroke];
    } else {
        path.lineWidth = 0.75;
        [[NSColor.whiteColor colorWithAlphaComponent:dark ? 0.16 : 0.25] setStroke];
        [path stroke];
    }
}

#pragma mark - Mouse & Drag-and-Drop Interaction

- (void)mouseMoved:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    VIMHeatmapTile *hit = [self tileAtPoint:pt];
    if (hit != self.hoveredTile) {
        self.hoveredTile = hit;
        self.toolTip = hit ? [self tooltipForTile:hit] : nil;
        [self setNeedsDisplay:YES];
    }
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    if (self.hoveredTile) {
        self.hoveredTile = nil;
        self.toolTip = nil;
        [self setNeedsDisplay:YES];
    }
}

- (void)mouseDown:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    VIMHeatmapTile *hit = [self tileAtPoint:pt];
    self.dragCandidateTile = hit;
    self.dragStartPoint = pt;
    self.dragCurrentPoint = pt;
    self.dragging = NO;
    self.dragHoverTier = 0;

    if (hit) {
        self.selectedProcessName = hit.name;
        if (self.onSelectProcess) self.onSelectProcess(hit.process);
    } else {
        self.selectedProcessName = nil;
        if (self.onSelectProcess) self.onSelectProcess(nil);
    }
    [self setNeedsDisplay:YES];
}

- (void)mouseDragged:(NSEvent *)event {
    if (!self.dragCandidateTile) return;
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    self.dragCurrentPoint = pt;
    if (!self.dragging) {
        CGFloat dx = pt.x - self.dragStartPoint.x;
        CGFloat dy = pt.y - self.dragStartPoint.y;
        if (hypot(dx, dy) >= kVIMDragThreshold) {
            self.dragging = YES;
        }
    }
    if (self.dragging) {
        self.dragHoverTier = [self targetTierForPoint:pt];
        [self setNeedsDisplay:YES];
    }
}

- (void)mouseUp:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    VIMHeatmapTile *tile = self.dragCandidateTile;
    BOOL wasDragging = self.dragging;
    NSInteger targetTier = wasDragging ? [self targetTierForPoint:pt] : 0;

    self.dragCandidateTile = nil;
    self.dragging = NO;
    self.dragHoverTier = 0;

    if (wasDragging && tile && targetTier >= 1 && targetTier <= 3 && targetTier != tile.tierZone) {
        if (self.onChangeProcessTier) {
            self.onChangeProcessTier(tile.name, targetTier);
        }
    }
    [self setNeedsDisplay:YES];
}

@end
