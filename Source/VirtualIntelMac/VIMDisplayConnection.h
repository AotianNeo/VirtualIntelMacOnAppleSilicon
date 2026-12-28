#import <Foundation/Foundation.h>
@class VIMMetalView;
NS_ASSUME_NONNULL_BEGIN
/// One helper per connection. All public methods are main-thread only unless noted.
@interface VIMDisplayConnection : NSObject
@property(nonatomic, readonly) NSString *socketPath;
@property(nonatomic) NSInteger preferredRefreshRate;
@property(nonatomic) BOOL adaptiveRefresh;
/// When YES, incoming shared-memory software frames remain active if the same
/// producer drops back from Mach IOSurface scanout (e.g. modeset/reboot to VGA).
@property(nonatomic) BOOL surfaceAllowsSoftwareFallback;
- (NSDictionary *)refreshDiagnostics;
@property(nonatomic, copy, nullable) void (^computeStateHandler)(BOOL computeActive);
/// Optional host renderer capability endpoint; absent on the normal CPU path.
- (nullable NSString *)enableSurfaceTransportForRendererPID:(pid_t)pid error:(NSError **)error;
/// Pre-registers a Mach surface-slot endpoint before launching QEMU so VIM_SURFACE_SERVICE
/// is available during QEMU initialization. Bind QEMU's exact PID immediately after launch.
- (nullable NSString *)prepareSurfaceTransportWithError:(NSError **)error;
- (void)bindSurfaceRendererPID:(pid_t)pid;
- (void)disableSurfaceTransport;
/// Creates a private listener before QEMU/helper launch. Error callback is main-thread.
- (nullable instancetype)initWithView:(VIMMetalView *)view
    failure:(void (^)(NSError *error))failure error:(NSError **)error;
- (void)stop;
- (void)requestWidth:(NSUInteger)width height:(NSUInteger)height density:(NSUInteger)density;
/// Set the target rate in millihertz (24000..240000). The explicit refresh
/// message is sent only to VirtIO. SVGA receives the host rate via visibility.
- (void)requestRefreshRateMHz:(NSUInteger)refreshMHz;
- (void)requestDisplaySleeping:(BOOL)sleeping;
- (void)requestWindowVisible:(BOOL)visible;
- (void)requestWindowVisible:(BOOL)visible focused:(BOOL)focused hostHz:(uint32_t)hostHz inputPulse:(BOOL)inputPulse;
/// Thread-safe: invoked directly from the host VSync thread when armed.
- (void)sendVsyncTickNs:(uint64_t)timestampNs hostHz:(uint32_t)hostHz;
@end
NS_ASSUME_NONNULL_END
