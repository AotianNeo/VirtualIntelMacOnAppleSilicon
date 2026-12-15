#import <Cocoa/Cocoa.h>
#import "VIMMachine.h"
@class VIMPerformanceMonitorController;
@class VIMVMwareToolsController;
NS_ASSUME_NONNULL_BEGIN

/// Refresh the affected controls from storage after a failed action. This is
/// separate from the notification that announces an accepted preference.
FOUNDATION_EXPORT NSNotificationName const VIMSharingStateInvalidated;

/// Pure, side-effect-free helper for the HVDBT live control channel (`LC_HVDBT_LIVE_CTL`)
/// and per-process AOT / `hot_pages` attribution.
@interface VIMLiveHVDBTControl : NSObject

/// Atomically writes `hvdbt-ctl` (`.tmp.<pid>` + `fsync` + `rename`).
+ (BOOL)writeControlFileAtPath:(NSString *)path
                           seq:(uint64_t)seq
                       maxTier:(NSInteger)maxTier
                         scope:(NSString *)scope
                      t3Enable:(BOOL)t3Enable
                prioReloadPath:(nullable NSString *)prioReloadPath
                         error:(NSError *_Nullable *_Nullable)error;

/// Atomically writes `hvdbt-ctl`, optionally appending `force_t3=1` when sweeping all Tier-2 anchors to Tier-3.
+ (BOOL)writeControlFileAtPath:(NSString *)path
                           seq:(uint64_t)seq
                       maxTier:(NSInteger)maxTier
                         scope:(NSString *)scope
                      t3Enable:(BOOL)t3Enable
                       forceT3:(BOOL)forceT3
                prioReloadPath:(nullable NSString *)prioReloadPath
                         error:(NSError *_Nullable *_Nullable)error;

/// Reads and parses `<controlPath>.status` JSON written atomically by CEngine.
+ (nullable NSDictionary<NSString *, id> *)readStatusFileForControlPath:(NSString *)controlPath;

/// Maps Priority List level strings ("high"->1, "max"->2, "tier3"->3) to HVPRIO01 tier bytes.
+ (uint8_t)hvprioTierForPriorityLevel:(nullable NSString *)level;

/// Maps live per-process drag-and-drop overrides (1->4 CAP_T1, 2->5 CAP_T2, 3->3 LIVE_T3).
+ (uint8_t)hvprioTierForLiveOverrideTier:(NSInteger)tier;

/// Intersects a process's own executable page hashes (`ownHashes`) and imported OS DLL hashes
/// (`sysHashes`, counted separately to avoid System32 double-counting) against the AOT disk
/// histogram and live `hvdbt-ctl.status` `hot_pages` array.
+ (NSDictionary<NSString *, id> *)attributeProcessStatsForOwnHashes:(NSSet<NSNumber *> *)ownHashes
                                                          sysHashes:(NSSet<NSNumber *> *)sysHashes
                                                         ownModules:(NSArray<NSString *> *)ownModules
                                                       aotHistogram:(NSDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *)histogram
                                                         liveStatus:(nullable NSDictionary<NSString *, id> *)liveStatus;

@end

/// Pure, stateful detector that identifies sustained high-CPU non-system Windows apps
/// eligible for a non-activating Tier-3 LLVM suggestion bubble (never auto-promotes).
@interface VIMHotProcessDetector : NSObject

@property(nonatomic) double cpuThresholdPercent;          // default 35.0
@property(nonatomic) NSUInteger requiredConsecutiveSamples; // default 3 (~6s at 2s poll)
@property(nonatomic) NSTimeInterval globalCooldownSeconds;  // default 60.0

+ (NSSet<NSString *> *)systemNoiseDenylist;
+ (BOOL)isSystemNoiseProcessName:(NSString *)exeName;

- (nullable NSDictionary<NSString *, id> *)evaluateProcesses:(NSArray<NSDictionary<NSString *, id> *> *)processes
                                                 atTimestamp:(NSTimeInterval)now
                                                boostedExes:(NSSet<NSString *> *)boostedLower
                                                ignoredExes:(NSSet<NSString *> *)ignoredLower
                                             promptsEnabled:(BOOL)promptsEnabled
                                              llvmAvailable:(BOOL)llvmAvailable
                                              bubbleVisible:(BOOL)bubbleVisible;

- (void)reset;

@end

/// Lossless, low-latency pointer-move coalescer and discrete-event serializer
/// for QEMU `input-send-event`. Coalesces consecutive pure `abs` moves to the
/// latest coordinates, accumulates consecutive pure `rel` moves without loss,
/// and flushes any pending pointer state strictly before any discrete event
/// (`btn`, `key`, `wheel`, or mixed batch).
@interface VIMInputCoalescer : NSObject
@property(nonatomic) NSTimeInterval minDispatchInterval;
@property(nonatomic, readonly) NSUInteger inFlightCount;
@property(nonatomic, readonly) BOOL hasPendingPointerMove;
@property(nonatomic, copy, nullable) void (^dispatchHandler)(NSArray<NSDictionary *> *events, void (^done)(void));
@property(nonatomic, copy, nullable) NSTimeInterval (^clockProvider)(void);
- (void)enqueueEvents:(NSArray<NSDictionary *> *)events;
- (void)flushNow;
- (void)reset;
@end

@interface VIMSession : NSWindowController <NSMenuItemValidation>
@property(nonatomic, readonly) NSString *machineIdentifier;
@property(nonatomic, readonly) BOOL retinaEnabled;
@property(nonatomic, readonly) NSString *displayMode;
@property(nonatomic, readonly) BOOL supportsRetinaDisplay;
@property(nonatomic, readonly) BOOL isWindowsGuest;
@property(nonatomic, readonly) BOOL windowsRetinaEnabled;
@property(nonatomic, readonly) BOOL windowsAutoDisplayScalingEnabled;
@property(nonatomic, readonly) BOOL windowsSupportsDisplayScaling;
@property(nonatomic, readonly) BOOL dynamicResolutionEnabled;
@property(nonatomic, readonly) BOOL supportsUEFIFirmwareBoot;
@property(nonatomic, readonly) BOOL supportsSeaBIOSBootMenu;
@property(nonatomic, readonly) BOOL supportsFirmwareBootMenu;
@property(nonatomic, readonly) NSString *displayScalingFilter;
@property(nonatomic, readonly, getter=isPaused) BOOL paused;
+ (void)displayScalingPreferencesChangedForMachine:(VIMMachine *)machine;
+ (void)displayRefreshPreferencesChangedForMachine:(VIMMachine *)machine;
+ (void)windowsDisplayPreferencesChangedForMachine:(VIMMachine *)machine;
/// Persist one preference or folder edit, then apply only its live effect.
+ (BOOL)saveSharingEdit:(VIMSettingsEdit)edit forMachine:(VIMMachine *)machine error:(NSError **)error;
+ (NSControlStateValue)readOnlyStateForFolder:(NSDictionary *)folder liveFolders:(nullable NSArray *)folders;
+ (nullable VIMVMwareToolsController *)runningVMwareToolsForMachine:(VIMMachine *)machine;
+ (void)inputPreferencesChangedForMachine:(VIMMachine *)machine;
/// Opens/focuses the window without starting an emulator or acquiring the disk.
+ (void)showMachineWindow:(VIMMachine *)machine;
/// Opens/focuses the live Performance Monitor panel for machine (even before starting the VM).
+ (VIMPerformanceMonitorController *)showPerformanceMonitorForMachine:(VIMMachine *)machine
                                                     relativeToWindow:(nullable NSWindow *)parentWindow;
/// Read-only toolbar layout inspection, without booting or opening menus.
+ (NSDictionary *)inspectToolbarForMachine:(VIMMachine *)machine;
/// YES accepts the request; Apple silicon first verifies Rosetta asynchronously.
/// Missing Rosetta cancels that start and presents Apple's installation option.
+ (BOOL)openMachine:(VIMMachine *)machine error:(NSError **)error;
+ (BOOL)openMachine:(VIMMachine *)machine bootToFirmware:(BOOL)bootToFirmware error:(NSError **)error;
+ (BOOL)openMachine:(VIMMachine *)machine
     bootToFirmware:(BOOL)bootToFirmware
   extraEnvironment:(nullable NSDictionary<NSString *, NSString *> *)extraEnvironment
              error:(NSError **)error;
+ (NSArray<NSDictionary *> *)debugSessionSnapshots;
+ (void)debugCaptureScreenshotForMachineQuery:(NSString *)query
                                       toPath:(nullable NSString *)outPath
                                   completion:(void (^)(NSDictionary *result))completion;
+ (void)debugShowPerformanceMonitorForMachineQuery:(NSString *)query
                                               tab:(nullable NSString *)tabName
                                            toPath:(nullable NSString *)outPath
                                        completion:(void (^)(NSDictionary *result))completion;
+ (void)debugSendTCLOForMachineQuery:(NSString *)query
                                 app:(NSString *)app
                             payload:(NSData *)payload
                             timeout:(NSTimeInterval)timeout
                          completion:(void (^)(NSDictionary *result))completion;
+ (void)debugSetLiveTierForMachineQuery:(NSString *)query
                                   tier:(NSInteger)tier
                                  scope:(nullable NSString *)scope
                             completion:(void (^)(NSDictionary *result))completion;
+ (void)debugPromoteProcessTier3ForMachineQuery:(NSString *)query
                                        process:(NSString *)processName
                                         always:(BOOL)always
                                     completion:(void (^)(NSDictionary *result))completion;
+ (void)debugSetProcessTierForMachineQuery:(NSString *)query
                                   process:(NSString *)processName
                                      tier:(NSInteger)tier
                                completion:(void (^)(NSDictionary *result))completion;
+ (void)debugTriggerTier3PromptForMachineQuery:(NSString *)query
                                       process:(NSString *)processName
                                    cpuPercent:(double)cpuPercent
                                    completion:(void (^)(NSDictionary *result))completion;
- (NSRect)performanceMonitorToolbarAnchorRectInScreen;
+ (BOOL)machineSupportsUEFIFirmwareBoot:(VIMMachine *)machine;
+ (BOOL)machineSupportsSeaBIOSBootMenu:(VIMMachine *)machine;
+ (BOOL)machineSupportsFirmwareBootMenu:(VIMMachine *)machine;
/// Development/production-path preparation entry point; does not install yet.
+ (BOOL)prepareMachine:(VIMMachine *)machine error:(NSError **)error;
/// Prepare and install using the native transaction; leaves reboot explicit.
+ (BOOL)installMachine:(VIMMachine *)machine error:(NSError **)error;
+ (BOOL)repairMachine:(VIMMachine *)machine error:(NSError **)error;
+ (BOOL)hasRunningMachines;
+ (BOOL)isRunningMachine:(VIMMachine *)machine;
+ (BOOL)isPausedMachine:(VIMMachine *)machine;
+ (void)togglePauseForMachine:(VIMMachine *)machine;
+ (NSDictionary *)networkDetailsForMachine:(VIMMachine *)machine;
+ (void)changeNetworkMode:(NSString *)mode connected:(BOOL)connected machine:(VIMMachine *)machine window:(NSWindow *)window completion:(void (^)(NSError *_Nullable))completion;
+ (void)setNetworkConnected:(BOOL)connected machine:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
+ (void)enableGuestRemoteLogin:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
+ (void)openGuestPreferences:(NSString *)pane machine:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
+ (void)openHostConnection:(NSURL *)URL inMachine:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
+ (NSString *)statusForMachine:(VIMMachine *)machine;
+ (void)stopAll;
+ (NSArray<NSString *> *)runningMachineNames;
+ (NSArray<NSString *> *)windowsUSBArgumentsForGuest:(nullable NSString *)guest;
+ (BOOL)windowsGuestUsesUSB2Storage:(nullable NSString *)guest;
+ (BOOL)windowsGuestUsesUSB2Only:(nullable NSString *)guest;
+ (void)requestShutdownAll;
- (IBAction)configureMachine:(id)sender;
- (IBAction)startAgain:(id)sender;
- (IBAction)shutdown:(id)sender;
- (IBAction)forceStop:(id)sender;
- (IBAction)togglePause:(nullable id)sender;
- (IBAction)pauseMachine:(nullable id)sender;
- (IBAction)resumeMachine:(nullable id)sender;
- (void)syncWindowsRefreshRate;
- (IBAction)showInstallationGuide:(id)sender;
- (IBAction)showSessionDetails:(id)sender;
- (IBAction)showPerformanceMonitor:(nullable id)sender;
- (IBAction)finishGraphicsSetup:(id)sender;
- (IBAction)checkGraphicsSetup:(id)sender;
- (IBAction)showGuestDiagnostics:(id)sender;
- (void)releaseGuestKeys;
- (NSMenu *)deviceMenuForKind:(NSString *)kind;
- (IBAction)sendMenuShortcut:(NSMenuItem *)sender;
- (IBAction)resetMachine:(id)sender;
- (IBAction)bootToUEFIFirmware:(id)sender;
- (IBAction)changeRetinaMode:(NSMenuItem *)sender;
- (IBAction)changeDisplayScalingFilter:(NSMenuItem *)sender;
- (IBAction)takeScreenshot:(id)sender;
- (IBAction)showNetworkSettings:(id)sender;
- (IBAction)showSoundSettings:(id)sender;
- (IBAction)showMicrophoneSettings:(id)sender;
- (IBAction)showSharingSettings:(id)sender;
- (IBAction)showSSHSettings:(id)sender;
- (IBAction)showKeyboardSettings:(id)sender;
- (IBAction)sendForceQuitKey:(id)sender;
- (IBAction)toggleDeviceToolbar:(id)sender;
- (IBAction)downloadApps:(id)sender;
- (IBAction)chooseOpticalMedia:(id)sender;
- (IBAction)ejectOpticalMedia:(id)sender;
- (IBAction)installWindowsVMwareTools:(id)sender;
- (IBAction)insertXPWindowsVMwareToolsISO:(id)sender;
+ (void)chooseOpticalMediaForMachine:(VIMMachine *)machine window:(NSWindow *)window;
+ (void)ejectOpticalMediaForMachine:(VIMMachine *)machine window:(NSWindow *)window;
+ (void)installVMwareToolsForMachine:(VIMMachine *)machine window:(nullable NSWindow *)window;
+ (NSString *)connectedOpticalMediaForMachine:(VIMMachine *)machine;
+ (NSArray<NSDictionary *> *)connectedImagesForMachine:(VIMMachine *)machine;
+ (void)chooseImageForMachine:(VIMMachine *)machine slot:(NSUInteger)slot window:(NSWindow *)window;
+ (void)ejectImageForMachine:(VIMMachine *)machine slot:(NSUInteger)slot window:(NSWindow *)window;
+ (void)insertImage:(NSString *)path slot:(NSUInteger)slot machine:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
/// Same media operation used by the picker/eject UI. Empty path ejects.
+ (void)insertOpticalMedia:(NSString *)path machine:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
@end
NS_ASSUME_NONNULL_END
