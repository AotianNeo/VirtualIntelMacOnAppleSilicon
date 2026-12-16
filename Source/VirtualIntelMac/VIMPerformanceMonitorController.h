#import <Cocoa/Cocoa.h>

@class VIMMachine;

NS_ASSUME_NONNULL_BEGIN

extern NSNotificationName const VIMPerformanceMonitorDataSourceDidChangeNotification;

@protocol VIMPerformanceMonitorDataSource <NSObject>
- (NSDictionary<NSString *, id> *)performanceMonitorSnapshot;
- (void)performanceMonitorQueryBlockStats:(void (^)(NSArray<NSDictionary *> *_Nullable stats))completion;
@optional
- (void)performanceMonitorRefreshGuestProcesses;
@end

/// Native macOS live Performance Monitor & Optimization Engine panel for a VM session.
/// Displays rolling real-time CPU, Memory, Metal GPU/FPS, Storage I/O & Power charts,
/// HVDBT / Tier-2 / AOT cache telemetry, and a persistent per-VM priority .exe optimizer list.
@interface VIMPerformanceMonitorController : NSWindowController

@property(nonatomic, weak, nullable) id<VIMPerformanceMonitorDataSource> dataSource;
@property(nonatomic, readonly) VIMMachine *machine;

- (instancetype)initWithMachine:(VIMMachine *)machine
                     dataSource:(nullable id<VIMPerformanceMonitorDataSource>)dataSource;

/// Rebinds this monitor to an updated VIMMachine model and live session dataSource.
- (void)attachToMachine:(VIMMachine *)machine
             dataSource:(nullable id<VIMPerformanceMonitorDataSource>)dataSource;

/// Registers or updates the active live dataSource for a machine so any already-open
/// Performance Monitor window (including one opened while 0 VMs were running) attaches automatically.
+ (void)registerActiveDataSource:(nullable id<VIMPerformanceMonitorDataSource>)dataSource
                      forMachine:(VIMMachine *)machine;

/// Unregisters a stopping/deallocating dataSource if it is still the active source for machine.
+ (void)unregisterActiveDataSource:(id<VIMPerformanceMonitorDataSource>)dataSource
                        forMachine:(VIMMachine *)machine;

/// Returns the currently registered live dataSource for machine, if any.
+ (nullable id<VIMPerformanceMonitorDataSource>)activeDataSourceForMachine:(nullable VIMMachine *)machine;

- (void)showMonitorRelativeToWindow:(nullable NSWindow *)parentWindow;
- (void)selectBottomTab:(NSInteger)tabIndex; // 0 = Live Processes, 1 = Priority List
- (void)noteSessionStateChanged;
- (void)stopMonitoring;

/// Renders the current Performance Monitor window to PNG data for verification/diagnostics.
- (nullable NSData *)captureWindowPNGData;

/// Built-in curated default list of CPU-heavy Windows executables (used when VM has never customized the list).
+ (NSArray<NSDictionary<NSString *, id> *> *)defaultPriorityExecutables;

/// Resolves the active list from machine configuration (falls back to defaultPriorityExecutables when unset).
+ (NSArray<NSDictionary<NSString *, id> *> *)resolvedPriorityExecutablesForConfiguration:(nullable NSDictionary *)configuration;

/// Helper for formatting the enabled priority executable list into the LC_HVDBT_PRIORITY_EXES env string.
+ (NSString *)environmentStringForPriorityExecutables:(nullable NSArray *)entries;

/// Validates and normalizes an array of PriorityExecutables dictionaries stored in machine config.
+ (BOOL)validatePriorityExecutables:(id)value;

@end

NS_ASSUME_NONNULL_END
