#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString *const VIMExpressPhaseBootingInstaller;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseInstallingWindows;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseSpecialize;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseOOBE;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseInstallingUpdates;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseInstallingDrivers;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseEnablingAero;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseRebooting;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseReady;
FOUNDATION_EXPORT NSString *const VIMExpressPhaseError;

/// Canonical step IDs returned by `timelineSteps` (in display order).
FOUNDATION_EXPORT NSString *const VIMExpressStepInstallingWindows;
FOUNDATION_EXPORT NSString *const VIMExpressStepInstallingUpdates;
FOUNDATION_EXPORT NSString *const VIMExpressStepInstallingDrivers;
FOUNDATION_EXPORT NSString *const VIMExpressStepEnablingAero;
FOUNDATION_EXPORT NSString *const VIMExpressStepReady;

/// Well-known stall reasons surfaced by the host stall detector.
FOUNDATION_EXPORT NSString *const VIMExpressStallReasonBootTimeout;
FOUNDATION_EXPORT NSString *const VIMExpressStallReasonWinPEFreeze;
FOUNDATION_EXPORT NSString *const VIMExpressStallReasonAeroTimeout;

typedef NS_ENUM(NSInteger, VIMExpressStepStatus) {
    VIMExpressStepStatusPending = 0,
    VIMExpressStepStatusActive = 1,
    VIMExpressStepStatusCompleted = 2,
    VIMExpressStepStatusFailed = 3,
};

@interface VIMExpressStepItem : NSObject
@property(nonatomic, readonly, copy) NSString *stepID;
@property(nonatomic, readonly) VIMExpressStepStatus status;
@property(nonatomic, readonly, copy, nullable) NSString *detail;
@property(nonatomic, readonly) NSInteger stepIndex;
@property(nonatomic, readonly) NSInteger totalSteps;
/// Normalized milestone anchor position in `[0.0, 1.0]` along the progress bar.
@property(nonatomic, readonly) double progressAnchor;
- (instancetype)initWithStepID:(NSString *)stepID
                        status:(VIMExpressStepStatus)status
                        detail:(nullable NSString *)detail
                     stepIndex:(NSInteger)stepIndex
                    totalSteps:(NSInteger)totalSteps
                progressAnchor:(double)progressAnchor NS_DESIGNATED_INITIALIZER;
- (instancetype)initWithStepID:(NSString *)stepID
                        status:(VIMExpressStepStatus)status
                        detail:(nullable NSString *)detail
                     stepIndex:(NSInteger)stepIndex
                    totalSteps:(NSInteger)totalSteps;
- (instancetype)init NS_UNAVAILABLE;
@end

/// Persistent host-side state machine for WIM-era Windows Express Install.
/// Stored atomically at `<VM>.vintelmac/State/ExpressInstall.plist` (SchemaVersion = 1).
/// Strictly NEVER stores user passwords or product keys (boolean `hasPassword` only).
@interface VIMExpressInstallState : NSObject

@property(nonatomic, readonly) NSURL *fileURL;
@property(nonatomic, readonly) NSInteger schemaVersion;

/// Current canonical phase (`VIMExpressPhase*`).
@property(nonatomic, copy) NSString *phase;
/// Fine-grained detail (e.g. `"KB4474419"`, `"dism"`, `"winsat"`).
@property(nonatomic, copy) NSString *substatus;
/// 1-based sub-step index within current phase (0 if unreported).
@property(nonatomic, assign) NSInteger stepIndex;
/// Total sub-steps within current phase (0 if unreported).
@property(nonatomic, assign) NSInteger totalSteps;
/// Strictly monotonic progress in `[0.0, 1.0]`.
@property(nonatomic, assign) double highWaterProgress;
@property(nonatomic, assign) NSInteger rebootCount;
/// YES across guest reboot teardown/relaunch until the first post-reboot frame renders.
@property(nonatomic, assign) BOOL inRebootTransition;

@property(nonatomic, assign) BOOL expectsUpdates;
@property(nonatomic, assign) NSInteger stagedUpdateCount;
@property(nonatomic, assign) BOOL expectsAero;
@property(nonatomic, assign) BOOL keepAutoLogon;
/// Boolean metadata only — never stores plaintext or encoded credentials.
@property(nonatomic, assign) BOOL hasPassword;
/// Set to YES strictly when local guest `post-install.cmd` emits `staged=true`.
@property(nonatomic, assign) BOOL isoStagedOnGuest;
/// Canonical Slot 0 installer ISO path recorded at VM creation for guarded auto-eject on clean `ready`.
@property(nonatomic, copy, nullable) NSString *originalInstallerISO;

@property(nonatomic, assign) BOOL manualTakeover;
@property(nonatomic, assign) BOOL userDismissedOverlay;
@property(nonatomic, assign) NSTimeInterval accumulatedActiveSeconds;
@property(nonatomic, strong, nullable) NSDate *lastUpdatedUTC;
@property(nonatomic, copy) NSString *lastError;

/// Transient runtime stall indicator (`""` when healthy; e.g. `VIMExpressStallReason*`).
@property(nonatomic, copy) NSString *stallReason;
/// YES when Aero setup timed out or was unavailable on arrival (`ready` fallback banner).
@property(nonatomic, assign) BOOL aeroFallback;

/// YES while Express Install is still actively tracked (not dismissed and not `ready`).
@property(nonatomic, readonly, getter=isActive) BOOL active;
/// YES when the Express Overlay should cover the VM window (`isActive && !manualTakeover`).
@property(nonatomic, readonly) BOOL shouldShowOverlay;
@property(nonatomic, readonly) BOOL isStalled;
@property(nonatomic, readonly) BOOL hasError;
/// YES only during early phases where visual+disk freeze detection is valid
/// (`booting_installer`, `installing_windows`, `specialize`, `oobe` — NOT `installing_updates`).
@property(nonatomic, readonly) BOOL allowsWinPEStallDetection;
/// Dynamic ordered timeline tailored to `expectsUpdates` and `expectsAero`.
@property(nonatomic, readonly, copy) NSArray<VIMExpressStepItem *> *timelineSteps;

/// Normalized `[0.0, 1.0]` milestone start position along the progress bar for a canonical `VIMExpressStep*` ID.
- (double)progressAnchorForStepID:(NSString *)stepID;

/// Canonical path `<machineURL>/State/ExpressInstall.plist`.
+ (NSURL *)stateURLForMachineURL:(NSURL *)machineURL;

/// Loads `State/ExpressInstall.plist` for a Windows WIM VM in `express-installing` state,
/// or synthesizes an initial state from `configuration` for CLI-created VMs lacking the plist.
/// Returns `nil` when the VM is not an active WIM Express Install (including NT 5.x XP/2000).
+ (nullable instancetype)loadForMachineURL:(NSURL *)machineURL
                             configuration:(NSDictionary<NSString *, id> *)configuration;

/// Creates a fresh initial state for a newly created WIM Express VM (not yet written to disk).
+ (instancetype)initialStateForMachineURL:(NSURL *)machineURL
                           expectsUpdates:(BOOL)expectsUpdates
                        stagedUpdateCount:(NSInteger)stagedUpdateCount
                              expectsAero:(BOOL)expectsAero
                            keepAutoLogon:(BOOL)keepAutoLogon
                              hasPassword:(BOOL)hasPassword
                     originalInstallerISO:(nullable NSString *)originalInstallerISO;

/// Atomically writes `State/ExpressInstall.plist` (creating `State/` if needed).
- (BOOL)saveWithError:(NSError * _Nullable * _Nullable)error;

/// Returns a property-list-safe dictionary representation (SchemaVersion = 1, zero secrets).
- (NSDictionary<NSString *, id> *)serializedDictionary;

/// Advances state forward monotonically to `phase`, updating `highWaterProgress` and clearing `stallReason` on progress.
- (void)advanceToPhase:(NSString *)phase
             substatus:(nullable NSString *)substatus
             stepIndex:(NSInteger)stepIndex
            totalSteps:(NSInteger)totalSteps
          errorMessage:(nullable NSString *)errorMessage;

/// Applies an incoming COM2 `{"type":"express-event",...}` payload from `vag-agent --report-express-phase`.
/// Sets `isoStagedOnGuest = YES` strictly when `event[@"staged"]` is true.
- (void)applyGuestExpressEvent:(NSDictionary<NSString *, id> *)event;

/// Reconciles state with resident `vag-agent` `hello`/`status` express telemetry fields.
- (void)applyGuestAgentStatusPhase:(nullable NSString *)phase
                            detail:(nullable NSString *)detail
                              step:(NSInteger)step
                        totalSteps:(NSInteger)totalSteps
                          complete:(BOOL)complete
                             error:(nullable NSString *)error;

/// Transitions `booting_installer` -> `installing_windows` once QMP ArchProbe detects WinPE.
- (void)noteGuestArchitectureDetected;

/// Feeds cumulative QMP `query-blockstats` I/O bytes from the current QEMU session.
/// Advances `booting_installer` -> `installing_windows` once `sysWrBytes >= 16 MiB`
/// or `cdRdBytes >= 128 MiB` (covering VMs where `ArchProbe` does not run), smoothly
/// advances monotonic `highWaterProgress` during WinPE file expansion, and clears
/// `stallReason` when phase or progress advances. Returns YES if state changed.
- (BOOL)noteInstallerIOActivitySystemWriteBytes:(uint64_t)sysWrBytes
                                 cdromReadBytes:(uint64_t)cdRdBytes;

/// Clears any active `stallReason` when real guest activity (disk, CD-ROM, CPU, or
/// visible framebuffer changes) resumes. Returns YES if a stall warning was cleared.
- (BOOL)clearStallReasonIfActive;

/// Records a guest-initiated reboot transition (`rebootCount++`, `inRebootTransition = YES`).
- (void)noteRebootTransitionStarted;

/// Clears `inRebootTransition` once the first post-reboot frame is presented.
- (void)noteFirstPostRebootFrameDisplayed;

/// Adds active QEMU runtime seconds (clamped to `>= 0`).
- (void)accumulateActiveSeconds:(NSTimeInterval)deltaSeconds;

/// Transitions cleanly to `ready` (`highWaterProgress = 1.0`).
- (void)markReadyWithAeroFallback:(BOOL)aeroFallback;

@end

NS_ASSUME_NONNULL_END
