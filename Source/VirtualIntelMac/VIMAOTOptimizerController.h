#import <Foundation/Foundation.h>

@class VIMMachine;

NS_ASSUME_NONNULL_BEGIN

/// Posted on the main thread whenever Tier-3 AOT optimizer state, progress, or cached counts change.
extern NSNotificationName const VIMAOTOptimizerDidUpdateNotification;

/// Background Tier-3 LLVM AOT optimizer scheduler and HVDBTAOT v2 inspector.
///
/// Auto-runs strictly when all 3 gates pass:
///   1. Target VM has autoTier3AOTOnIdleAC == YES and is powered off.
///   2. Host Mac is plugged into AC power (or battery-less desktop Mac).
///   3. Host Mac has been idle >= idleThresholdSeconds (default 300s) and 1-min loadavg <= max(2.0, cpuCount * 0.65).
///
/// Immediately cancels automatic runs on user input (<10s idle), AC unplug, or VM launch.
/// Manual runs ("Optimize Now…") are permitted whenever the VM is powered off and cancel only on Cancel or VM launch.
@interface VIMAOTOptimizerController : NSObject

+ (instancetype)sharedController;

/// Starts periodic idle/AC evaluation and registers the IOKit power-source run-loop observer.
- (void)startMonitoring;

/// Stops periodic evaluation, removes IOKit observers, and cancels any in-flight optimization.
- (void)stopMonitoring;

/// Starts Tier-3 optimization for the given VM. When manual is YES, bypasses AC/idle/load/cooldown gates.
- (BOOL)startOptimizationForMachine:(VIMMachine *)machine
                             manual:(BOOL)manual
                              error:(NSError *_Nullable *_Nullable)error;

/// Cancels optimization if running for the given machine (or any machine when nil).
- (void)cancelOptimizationForMachine:(nullable VIMMachine *)machine
                              reason:(nullable NSString *)reason;

/// Cancels any active Tier-3 optimization immediately.
- (void)cancelAllOptimizationsWithReason:(nullable NSString *)reason;

/// Hooks called from VIMSession & VM Settings.
- (void)noteMachineWillStart:(VIMMachine *)machine;
- (void)noteMachineDidStop:(VIMMachine *)machine;
- (void)noteSettingsChangedForMachine:(VIMMachine *)machine;

/// Host LLVM & power/idle state.
@property(nonatomic, readonly) BOOL llvmAvailable;
@property(nonatomic, readonly, nullable) NSString *llvmBinPath;
@property(nonatomic, readonly, nullable) NSString *llvmVersionString;
@property(nonatomic, readonly) BOOL onACPower;
@property(nonatomic, readonly) NSTimeInterval hostIdleSeconds;
@property(nonatomic, readonly) NSTimeInterval idleThresholdSeconds;

/// Active job telemetry.
@property(nonatomic, readonly) BOOL running;
@property(nonatomic, readonly) BOOL currentRunIsManual;
@property(nonatomic, readonly, nullable) NSString *activeMachineIdentifier;
@property(nonatomic, readonly, nullable) NSString *activeMachinePath;
@property(nonatomic, readonly) double progress;
@property(nonatomic, readonly, copy) NSString *statusText;

/// Per-machine inspection helpers.
- (BOOL)isOptimizingMachine:(VIMMachine *)machine;
- (NSString *)aotCachePathForMachine:(VIMMachine *)machine;
- (NSString *)tier3StatusPathForMachine:(VIMMachine *)machine;
- (nullable NSDictionary<NSString *, id> *)lastStatusForMachine:(VIMMachine *)machine;
- (NSDictionary<NSString *, id> *)statusDictionaryForMachine:(nullable VIMMachine *)machine;

/// Pure, side-effect-free auto-trigger gate helper (directly unit-testable).
+ (BOOL)shouldAutoOptimizeWithVMRunning:(BOOL)vmRunning
                              onACPower:(BOOL)onAC
                            idleSeconds:(NSTimeInterval)idleSeconds
                          idleThreshold:(NSTimeInterval)threshold
                                loadAvg:(double)loadAvg
                               cpuCount:(NSUInteger)cpuCount;

/// Authoritative fast (<0.1ms) read-only HVDBTAOT v2 inspector.
/// Validates the 72-byte HVDBTAOT v2 header and walks leading records at payload_offset
/// while priority == 4 (AOT_PRIO_TIER3) to return exact Tier-3 block counts.
+ (BOOL)inspectAOTCacheAtPath:(NSString *)path
                  totalBlocks:(nullable uint32_t *)outTotal
                  tier2Blocks:(nullable uint32_t *)outTier2
                 pinnedBlocks:(nullable uint32_t *)outPinned
                  tier3Blocks:(nullable uint32_t *)outTier3;

/// Cached (by path + mtime + size) read-only HVDBTAOT v2 per-page block histogram.
/// Maps @(page_hash) -> @{@"t1": @(u32), @"t2": @(u32), @"pinned": @(u32), @"t3": @(u32)}.
/// priority == 1 -> t1, 2 -> t2, 3 -> pinned, 4 -> t3.
+ (NSDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *)inspectAOTPageHistogramAtPath:(NSString *)aotPath;

/// Resolves the bundled or repo-local hvdbt-tier3-opt script path (nil if unavailable).
+ (nullable NSString *)resolvedTier3OptimizerScriptPath;

/// Resolves the Homebrew/system LLVM bin directory containing opt + llc (nil if unavailable).
+ (nullable NSString *)resolvedLLVMBinPath;

@end

NS_ASSUME_NONNULL_END
