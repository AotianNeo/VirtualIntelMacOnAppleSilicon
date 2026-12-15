#import <Cocoa/Cocoa.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, VIMHeatmapSizeMetric) {
    VIMHeatmapSizeMetricCPU = 0,
    VIMHeatmapSizeMetricAOT = 1,
    VIMHeatmapSizeMetricMemory = 2,
};

/// Native macOS CoreGraphics 3-Tier Drag-and-Drop Squarified Treemap Process Heatmap.
///
/// Displays running guest processes partitioned into 3 live execution-tier drop zones:
///   - Tier 3 (Top, Purple):    Tier-3 LLVM
///   - Tier 2 (Middle, Blue):   Tier-2 Hot Loops
///   - Tier 1 (Bottom, Slate):  Tier-1 Base JIT
///
/// Within each populated zone, tiles are laid out using a true Bruls-Huizing-van Wijk
/// squarified treemap sized by CPU, AOT blocks, or Memory. Dragging any tile across
/// zones invokes `onChangeProcessTier` for zero-reboot per-process tier switching.
@interface VIMProcessHeatmapView : NSView

@property(nonatomic, copy) NSArray<NSDictionary<NSString *, id> *> *processes;
@property(nonatomic) VIMHeatmapSizeMetric sizeMetric;
@property(nonatomic, copy, nullable) NSString *selectedProcessName;
@property(nonatomic, copy, nullable) NSString *emptyMessage;

/// Invoked when the user clicks/selects a process tile (nil when clicking empty area).
@property(nonatomic, copy, nullable) void (^onSelectProcess)(NSDictionary<NSString *, id> * _Nullable process);

/// Invoked when the user drags a process tile into a different Tier drop zone (tier: 1, 2, or 3).
@property(nonatomic, copy, nullable) void (^onChangeProcessTier)(NSString *exeName, NSInteger targetTier);

/// Pure, side-effect-free Bruls-Huizing-van Wijk squarified treemap layout helper.
/// Returns one NSValue(NSRect) per input weight (preserving input index order) inside `bounds`.
/// Guarantees non-overlapping, in-bounds rectangles whose areas sum to `bounds` area.
+ (NSArray<NSValue *> *)computeTreemapRectsForWeights:(NSArray<NSNumber *> *)weights
                                             inBounds:(NSRect)bounds;

/// Recomputes zone & tile layout immediately (normally called automatically on data/bounds changes).
- (void)recomputeLayout;

/// Returns the bounding rect (in view coordinates) of the given Tier drop zone (1, 2, or 3).
- (NSRect)rectForTierZone:(NSInteger)tier;

/// Hit-tests `point` (in view coordinates) and returns the Tier drop zone (1, 2, or 3), or 0 if outside.
- (NSInteger)targetTierForPoint:(NSPoint)point;

/// Returns the process dictionary at `point` (in view coordinates), or nil if none.
- (nullable NSDictionary<NSString *, id> *)processAtPoint:(NSPoint)point;

@end

NS_ASSUME_NONNULL_END
