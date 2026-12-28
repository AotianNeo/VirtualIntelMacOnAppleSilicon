#import <Cocoa/Cocoa.h>
#import "VIMMachine.h"
@class VIMPerformanceMonitorController;
@class VIMVMwareToolsController;
NS_ASSUME_NONNULL_BEGIN

/// Refresh the affected controls from storage after a failed action. This is
/// separate from the notification that announces an accepted preference.
FOUNDATION_EXPORT NSNotificationName const VIMSharingStateInvalidated;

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
@property(nonatomic, readonly) NSString *effectiveDisplayScalingFilter;
@property(nonatomic, readonly) NSString *automaticDisplayScalingFilter;
@property(nonatomic, readonly) BOOL windowsGuest;
@property(nonatomic, readonly) NSInteger displayFSRSharpness;
@property(nonatomic, readonly) BOOL displayAdaptiveRefresh;
@property(nonatomic, readonly) NSString *displayRefreshRate;
@property(nonatomic, readonly) NSUInteger activeRefreshRateHz;
@property(nonatomic, readonly) NSUInteger detectedHostRefreshRateHz;
@property(nonatomic, readonly) BOOL guestToolsUpdateAvailable;
@property(nonatomic, readonly, getter=isPaused) BOOL paused;
/// Live or cached (from State/GuestToolsStatus.plist) Guest Tools & Modern HTTPS status dictionary.
/// Keys: @"Running" (NSNumber BOOL), @"Connected" (NSNumber BOOL), @"Installed" (NSNumber BOOL),
/// @"UpdateAvailable" (NSNumber BOOL), @"DriverVersion" (NSString), @"AgentVersion" (NSString),
/// @"BundledDriverVersion" (NSString), @"BundledAgentVersion" (NSString),
/// @"BundledRootCertVersion" (NSString), @"GuestOSVersion" (NSString),
/// @"TLS12Enabled" (NSNumber BOOL), @"TLSRebootRequired" (NSNumber BOOL),
/// @"KB3140245Present" (NSNumber BOOL), @"KB4019276Present" (NSNumber BOOL),
/// @"RootCertBundleVersion" (NSString), @"RootCertsOutdated" (NSNumber BOOL),
/// @"InstallerRunning" (NSNumber BOOL).
+ (NSDictionary<NSString *, id> *)guestToolsStatusForMachine:(VIMMachine *)machine;
+ (void)applyModernHTTPSForMachine:(VIMMachine *)machine window:(NSWindow *)window completion:(void (^_Nullable)(BOOL ok, NSString *_Nullable message))completion;
+ (void)restartGuestForMachine:(VIMMachine *)machine;
+ (void)installGuestToolsForMachine:(VIMMachine *)machine window:(NSWindow *)window;
+ (nullable NSString *)guestToolsISOPath;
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
+ (void)debugTestPrecisionTouchpadForMachineQuery:(NSString *)query
                                           deltaY:(int)deltaY
                                            steps:(NSUInteger)steps
                                       completion:(void (^)(NSDictionary *result))completion;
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
+ (void)dynamicResolutionPreferencesChangedForMachine:(VIMMachine *)machine;
+ (void)fullScreenMenuBarPreferenceChanged;
+ (void)startMachineToBootMenu:(VIMMachine *)machine;
+ (void)clipboardPreferencesChangedForMachine:(VIMMachine *)machine;
+ (void)sharedFoldersChangedForMachine:(VIMMachine *)machine;
- (IBAction)configureMachine:(id)sender;
- (IBAction)startAgain:(id)sender;
- (IBAction)shutdown:(id)sender;
- (IBAction)forceStop:(nullable id)sender;
- (IBAction)togglePause:(nullable id)sender;
- (IBAction)pauseMachine:(nullable id)sender;
- (IBAction)resumeMachine:(nullable id)sender;
- (void)syncWindowsRefreshRate;
- (IBAction)showInstallationGuide:(id)sender;
- (IBAction)showSessionDetails:(id)sender;
- (IBAction)showSnapshots:(id)sender;
- (IBAction)togglePerformanceHUD:(nullable id)sender;
- (IBAction)handlePerformanceToolbarAction:(nullable id)sender;
- (IBAction)restartToBIOSBootMenu:(nullable id)sender;
- (IBAction)changeDisplayRefreshRate:(NSMenuItem *)sender;
- (IBAction)toggleDynamicResolution:(id)sender;
- (IBAction)resetToRecommendedWindowSize:(id)sender;
- (IBAction)installGuestTools:(id)sender;
- (IBAction)showPerformanceMonitor:(nullable id)sender;
- (IBAction)finishGraphicsSetup:(id)sender;
- (IBAction)checkGraphicsSetup:(id)sender;
- (IBAction)showGuestDiagnostics:(id)sender;
- (void)releaseGuestKeys;
- (NSMenu *)deviceMenuForKind:(NSString *)kind;
- (IBAction)sendMenuShortcut:(NSMenuItem *)sender;
- (IBAction)resetMachine:(id)sender;
- (IBAction)bootToUEFIFirmware:(id)sender;
- (IBAction)toggleWindowsAutoFit:(id)sender;
- (IBAction)toggleWindowsRetinaMode:(id)sender;
- (IBAction)toggleWindowsAutoDisplayScaling:(id)sender;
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
- (IBAction)installWindowsVirtIOGPUDrivers:(id)sender;
- (IBAction)insertXPWindowsVMwareToolsISO:(id)sender;
+ (void)chooseOpticalMediaForMachine:(VIMMachine *)machine window:(NSWindow *)window;
+ (void)ejectOpticalMediaForMachine:(VIMMachine *)machine window:(NSWindow *)window;
+ (void)installVMwareToolsForMachine:(VIMMachine *)machine window:(nullable NSWindow *)window;
+ (void)installVirtIOGPUDriversForMachine:(VIMMachine *)machine window:(nullable NSWindow *)window;
+ (NSString *)connectedOpticalMediaForMachine:(VIMMachine *)machine;
+ (NSArray<NSDictionary *> *)connectedImagesForMachine:(VIMMachine *)machine;
+ (void)chooseImageForMachine:(VIMMachine *)machine slot:(NSUInteger)slot window:(NSWindow *)window;
+ (void)ejectImageForMachine:(VIMMachine *)machine slot:(NSUInteger)slot window:(NSWindow *)window;
+ (void)insertImage:(NSString *)path slot:(NSUInteger)slot machine:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
/// Same media operation used by the picker/eject UI. Empty path ejects.
+ (void)insertOpticalMedia:(NSString *)path machine:(VIMMachine *)machine completion:(void (^)(NSError *_Nullable))completion;
+ (void)previewMetalFXSharpness:(NSInteger)percent forMachine:(VIMMachine *)machine;
+ (void)previewFSRSharpness:(NSInteger)percent forMachine:(VIMMachine *)machine;
@end
NS_ASSUME_NONNULL_END
