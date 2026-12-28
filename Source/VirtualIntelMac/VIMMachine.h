#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
/// Runs on the creation worker. Only the extract phase reports a known byte total.
typedef void (^VIMWindowsDeploymentProgress)(NSString *phase, uint64_t completed, uint64_t total);

/// Delivered on the main thread after a durable edit and outside both locks.
/// The object is the writer. Match Identifier across models, then use Keys
/// (NSSet) and Changes (NSDictionary) to refresh only the affected controls.
/// PublishedKeys includes older queued edits published in the same batch.
FOUNDATION_EXPORT NSNotificationName const VIMMachineSettingsChanged;

/// Delivered on the main thread when the user asks to start a stopped Windows
/// VM directly into the SeaBIOS boot menu (object: VIMMachine, userInfo may
/// contain @"Window": NSWindow).
FOUNDATION_EXPORT NSNotificationName const VIMMachineStartToBootMenuNotification;

/// Build a single edit under Configuration.lock. Only the base is trusted.
/// Read the relevant pending keys first, preserving the original guest identity.
/// Return an empty dictionary for a no-op. Never call UI or guest code here.
typedef NSDictionary * _Nullable (^VIMSettingsEdit)(NSDictionary *base, NSDictionary *pending, NSError **error);

typedef NS_ENUM(NSUInteger, VIMSettingsState) {
    VIMSettingsRejected,
    VIMSettingsQueued,
    VIMSettingsPublished,
    VIMSettingsUnchanged,
    VIMSettingsSuperseded,
};

/// A publication error can follow durable staging. Check state before retrying.
@interface VIMSettingsResult : NSObject
@property(nonatomic, readonly, copy) NSDictionary *changes;
/// NSNull denotes an absent key, distinct from a stored false or empty value.
@property(nonatomic, readonly, copy) NSDictionary *previousValues;
/// Only populated for single-folder actions. An add has no previous folder,
/// and a removal has no replacement.
@property(nonatomic, readonly, nullable, copy) NSDictionary *previousFolder;
@property(nonatomic, readonly, nullable, copy) NSDictionary *replacementFolder;
@property(nonatomic, readonly) VIMSettingsState state;
@property(nonatomic, readonly, nullable) NSError *error;
@end

@interface VIMMachine : NSObject
@property(nonatomic, readonly) NSURL *URL;
@property(nonatomic, readonly) NSDictionary *configuration;
@property(nonatomic, readonly) NSString *name;
@property(nonatomic, readonly) NSString *guest;
/// A Windows guest, including legacy and Server packages.
@property(nonatomic, readonly) BOOL windowsGuest;
/// Canonical URL of `<VM>.vintelmac/State/ExpressInstall.plist`.
@property(nonatomic, readonly) NSURL *expressInstallStateURL;
/// YES when this Windows VM's `InstallState` is currently `"express-installing"`.
@property(nonatomic, readonly) BOOL isWindowsExpressInstalling;
/// DirectX host backend for Windows guests: @"dxmt" (built-in default) or @"d3dmetal" (optional).
@property(nonatomic, readonly) NSString *neptuneBackend;
/// Windows keyboard mapping policy: @"default", @"swap", or @"command-to-control".
@property(nonatomic, readonly) NSString *windowsKeyboardMapping;
/// Whether full Retina pixel density is enabled for this VM.
@property(nonatomic, readonly) BOOL retinaEnabled;
/// Whether Windows DPI scaling is automatically adjusted for Retina displays.
@property(nonatomic, readonly) BOOL autoDisplayScalingEnabled;
/// Persisted Auto-Fit target logical width in points (0 when unset).
@property(nonatomic, readonly) NSInteger autoFitWidth;
/// Persisted Auto-Fit target logical height in points (0 when unset).
@property(nonatomic, readonly) NSInteger autoFitHeight;
/// Whether modern HTTPS (TLS 1.2 + updated root certificates) is enabled.
@property(nonatomic, readonly) BOOL modernHTTPSEnabled;
/// Canonical `<VM>.vintelmac/State/tpm` directory holding virtual TPM 2.0 state.
@property(nonatomic, readonly) NSURL *tpmDirectoryURL;
/// Canonical `<VM>.vintelmac/State/tpm/tpm2-00.permall` persisted by swtpm.
@property(nonatomic, readonly) NSURL *tpmStateFileURL;
/// YES when virtual TPM 2.0 is active for this VM (`windowsGuest && VIMWindowsTPMEnabled(...)`).
@property(nonatomic, readonly) BOOL tpmEnabled;
/// YES iff `<VM>.vintelmac/State/tpm/tpm2-00.permall` exists as a non-empty regular file.
@property(nonatomic, readonly) BOOL hasInitializedTPMState;
/// Whether Relative Mouse mode uses raw unaccelerated mouse input via GCMouse (default YES).
@property(nonatomic, readonly) BOOL relativeMouseRawInputEnabled;
/// Per-VM dismissed Guest Tools update signature, or nil if none dismissed.
@property(nonatomic, readonly, nullable) NSString *dismissedGuestToolsVersion;
/// Whether the user permanently dismissed the first-run Guest Tools install banner for this VM.
@property(nonatomic, readonly) BOOL guestToolsFirstRunPromptDismissed;
/// PassthroughOpenGL family; independent of developer instrumentation flags.
@property(nonatomic, readonly) BOOL preMetalGuest;
@property(nonatomic, readonly) BOOL passthroughOpenGLEnabled;
/// Explicit CLI-only legacy research session; never enables graphics setup.
@property(nonatomic, readonly) BOOL openGLResearchGuest;
@property(nonatomic, readonly) NSDictionary *editableConfiguration;
/// Includes independent valid groups even if another queued group has an error.
- (NSDictionary *)editableConfigurationWithError:(NSError **)error;
/// Configured capacity, not sparse-file allocation. Zero means unavailable.
/// Imported QCOW2 capacity is read once per loaded model, without qemu-img.
@property(nonatomic, readonly) uint64_t diskCapacityBytes;
@property(nonatomic, readonly, nullable) NSString *pendingName;
/// Applies queued changes / migrates legacy package names only while stopped.
/// A running VM is a successful deferred operation, never moved in use.
- (BOOL)applyPendingChanges:(NSError **)error;
/// Retry publication of the current queue, or just retire the exact queue
/// whose publication succeeded. Never resubmit the original UI action.
- (BOOL)retrySettingsError:(NSError *)failure error:(NSError **)error;
/// Publish the queue and migrate legacy forwarding defaults before a full load.
- (BOOL)prepareConfigurationForLaunch:(NSError **)error;
/// Called after acquiring Session.lock, before starting the guest.
- (BOOL)verifyLaunchConfiguration:(NSError **)error;
@property(nonatomic, readonly, nullable) NSURL *sharedInstallerURL;
@property(nonatomic, readonly) BOOL missingSharedInstaller;
- (BOOL)detachMissingSharedInstaller:(NSError **)error;
/// Media ownership and display selection are independent: a completed native
/// installation boots PVG for verification while its ISO is still retained.
@property(nonatomic, readonly) BOOL requiresInstallerDisplay;
/// Includes the last live observation of an in-place update for a new QEMU launch.
@property(nonatomic, readonly) BOOL requiresInstallerDisplayForBoot;
/// A native update boot or an update awaiting verified graphics recovery.
/// Separate from adapter choice: published drivers can boot PVG before the
/// new-build post-reboot verification completes.
@property(nonatomic, readonly) BOOL hasPendingGuestUpdate;
/// High Sierra's separate update OS needs the standard adapter while selected.
@property(nonatomic, readonly) BOOL requiresStandardVGAForUpdate;
/// Published transaction evidence, independent of ISO ownership/import state.
@property(nonatomic, readonly) BOOL hasPublishedGuestGraphics;
/// Narrow first-boot EFI admission for a host-assembled assistant disk.
@property(nonatomic, readonly) BOOL hasHostStagedAssistantGraphics;
@property(nonatomic, readonly) BOOL hasHostStagedPVGVerifier;
@property(nonatomic, readonly) BOOL hasHostStagedInitialPreferences;
/// Host preparation is published, but its first accelerated desktop is unverified.
@property(nonatomic, readonly) BOOL hasPendingHostAssemblyVerification;
/// Host-built systems have no in-guest installation transaction to reconcile.
- (BOOL)hostAssemblyNeedsGraphicsVerificationWithGuestReport:(NSDictionary *)report;
- (BOOL)recordHostAssemblyGraphicsVerification:(NSDictionary *)evidence guestReport:(NSDictionary *)report error:(NSError **)error;
/// Widest display this guest survives, in pixels (0: no limit). The release's
/// limit, lifted once post-boot verification found private window tiles.
@property(nonatomic, readonly) CGFloat guestDisplayMaxWidth;
/// Big Sur's own driver can accelerate Setup Assistant before GL patching.
/// This evidence never marks installation/graphics verification complete.
- (BOOL)prepareNativeBigSurDisplayWithGuestReport:(NSDictionary *)report error:(NSError **)error;
/// Called under the session lock before launch. Preserve updater software video
/// across its reboots until freshly published support for the new OS is ready.
- (BOOL)prepareUpdaterDisplayForBoot:(NSError **)error;
+ (nullable NSString *)resolvedQemuImgPath;
+ (nullable NSURL *)resolvedQemuImgURL;
+ (nullable instancetype)loadURL:(NSURL *)URL error:(NSError **)error;
+ (nullable instancetype)importDisk:(NSURL *)disk guest:(NSString *)guest name:(NSString *)name
    library:(NSURL *)library firmware:(NSURL *)firmware nvram:(NSURL *)nvram
    bootMedia:(NSURL *)bootMedia qemuImage:(NSURL *)qemuImage error:(NSError **)error;
/// Creates a Windows virtual machine package (sparse qcow2 disk + VMware SVGA3D/Tools defaults) from a local ISO.
+ (nullable instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB installerISO:(nullable NSURL *)installerISO
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage error:(NSError **)error;
+ (nullable instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(nullable NSString *)diskBus
    installerISO:(nullable NSURL *)installerISO library:(NSURL *)library qemuImage:(NSURL *)qemuImage
    error:(NSError **)error;
/// Creates a Windows VM package with optional profile overrides (GuestArch, GuestVersion,
/// GuestBuild, FirmwareSource, StorageBus, etc.) and optional staged Express Install media
/// (`ExpressSetupISOFile` / `ExpressFloppyFile`).
+ (nullable instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB installerISO:(nullable NSURL *)installerISO
    options:(nullable NSDictionary<NSString *, id> *)options
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage error:(NSError **)error;
/// Index zero keeps the traditional optical installation path.
+ (nullable instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(nullable NSString *)diskBus
    installerISO:(nullable NSURL *)installerISO firmwareMode:(NSString *)mode imageIndex:(NSUInteger)imageIndex
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage error:(NSError **)error;
+ (nullable instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(nullable NSString *)diskBus
    installerISO:(nullable NSURL *)installerISO firmwareMode:(NSString *)mode imageIndex:(NSUInteger)imageIndex
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage progress:(nullable VIMWindowsDeploymentProgress)progress
    error:(NSError **)error;
/// Full profile options can also accompany direct WIM/ESD deployment.
+ (nullable instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(nullable NSString *)diskBus
    installerISO:(nullable NSURL *)installerISO firmwareMode:(nullable NSString *)mode imageIndex:(NSUInteger)imageIndex
    options:(nullable NSDictionary<NSString *, id> *)options
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage progress:(nullable VIMWindowsDeploymentProgress)progress
    error:(NSError **)error;
+ (NSData *)alignedXPMBRForDiskGiB:(NSUInteger)diskGiB;
/// Creates an independent formatted disk and references shared installer media.
+ (nullable instancetype)createGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    library:(NSURL *)library firmware:(NSURL *)firmware nvram:(NSURL *)nvram
    bootMedia:(NSURL *)bootMedia installer:(NSURL *)installer qemuImage:(NSURL *)qemuImage error:(NSError **)error;
/// Recover/publish only, under the worker ownership lock. Nil without an error
/// means no completed disk yet; no installer, credential or scratch budget needed.
+ (nullable instancetype)recoverHostInstallJob:(NSURL *)job library:(NSURL *)library guest:(NSString *)guest
    name:(NSString *)name cores:(NSUInteger)cores memoryMiB:(NSUInteger)memory error:(NSError **)error;
/// Publish the worker's Prepared.vintelmac inside Machines/.host-install-UUID.
/// The worker must have closed the disk and detached its mounts. A retry after
/// publication returns the original Mac, even if its name has since changed.
+ (nullable instancetype)publishHostInstallJob:(NSURL *)job library:(NSURL *)library guest:(NSString *)guest
    name:(NSString *)name cores:(NSUInteger)cores memoryMiB:(NSUInteger)memory error:(NSError **)error;
- (BOOL)rename:(NSString *)name error:(NSError **)error;
/// Moves a stopped VM package into destinationDirectory (atomic rename on the
/// same volume; copy, verify, publish, and remove across volumes). Updates URL
/// and library catalogs on success and returns the new package URL.
- (nullable NSURL *)movePackageToDirectory:(NSURL *)destinationDirectory error:(NSError **)error;
/// Enlarges a stopped VM's primary QCOW2 disk to newSizeGiB (shrinking is
/// refused, and disks with snapshots are refused). Updates DiskGiB in
/// Machine.plist and posts VIMMachineSettingsChanged on success.
- (BOOL)resizePrimaryDiskToGiB:(NSUInteger)newSizeGiB qemuImgPath:(nullable NSString *)qemuImgPath error:(NSError **)error;
/// Permanently clears `<VM>.vintelmac/State/tpm/tpm2-00.permall` and stale `State/tpm/.lock`
/// while the VM is stopped (acquires `State/Session.lock` non-blocking). Succeeds if already absent.
- (BOOL)resetTPMState:(NSError **)error;
- (VIMSettingsResult *)saveSettingsWithResult:(NSDictionary *)settings;
- (VIMSettingsResult *)saveEditWithResult:(VIMSettingsEdit)edit;
/// Session edits defer the success notification until the targeted host
/// operation has finished. The result also guards retries and compensation.
- (VIMSettingsResult *)saveSharingEditWithResult:(VIMSettingsEdit)edit;
- (void)notifySettingsResult:(VIMSettingsResult *)result;
- (BOOL)sharedFolderEditIsCurrent:(VIMSettingsResult *)result error:(NSError **)error;
- (BOOL)restoreSharedFolderEdit:(VIMSettingsResult *)result error:(NSError **)error;
- (BOOL)saveSettings:(NSDictionary *)settings error:(NSError **)error;
/// Pre-first-boot, non-secret policy only; credentials stay private on the host.
- (BOOL)saveAutomaticSetup:(NSDictionary *)profile error:(NSError **)error;
/// Atomically claims the initial automatic patch attempt for an app-created VM.
/// Returns NO without error when ineligible/already attempted; never retries.
- (BOOL)claimAutomaticInstallationWithGuestReport:(NSDictionary *)report error:(NSError **)error;
/// Claims one automatic graphics repair after a minor guest OS build change.
/// Requires verified prior support on the same volume and a live new desktop;
/// preserves the old journal and never retries an ambiguous claimed attempt.
- (BOOL)claimAutomaticUpdateRepairWithGuestReport:(NSDictionary *)report error:(NSError **)error;
/// Same evidence guards without creating/repeating a claim. Used only when the
/// user explicitly requests repair after a known preflight failure.
- (BOOL)canRepairUpdatedSystemWithGuestReport:(NSDictionary *)report error:(NSError **)error;
/// Only while stopped, after persisted postboot verification and matching live
/// guest status. Retires boot routing before deleting owned, unreferenced media.
- (BOOL)finishInstallationWithGuestReport:(NSDictionary *)report error:(NSError **)error;
/// Retries only a previously authorized cleanup, with all ownership and lock
/// checks repeated. No pending cleanup is a successful no-op.
- (BOOL)retryInstallerCleanup:(NSError **)error;
/// Classic setup uses its own volume/GL proof, not a fabricated Metal receipt.
/// Retire installer routing before the orderly first-login restart. Cleanup is
/// deferred until the old QEMU has closed the media and the desktop is verified.
- (BOOL)prepareOpenGLRestartWithReport:(NSDictionary *)report error:(NSError **)error;
- (BOOL)recordOpenGLRestartAcknowledged:(NSError **)error;
- (BOOL)finishOpenGLSetupWithReport:(NSDictionary *)report error:(NSError **)error;
/// Purges temporary Express Setup media (`State/express-setup.iso`, `State/express-floppy.img`)
/// and removes `ExpressSetupISO`/`ExpressFloppy` from `Machine.plist` while preserving
/// `InstallState = "express-installing"` (used after guest `staged=true`).
- (BOOL)retireWindowsExpressMedia:(NSError * _Nullable * _Nullable)error;
/// Transitions a Windows Express VM to `InstallState = "installed"` and purges temporary
/// Express Setup media without touching Slot 0 `OpticalMedia`.
- (BOOL)completeWindowsExpressInstall:(NSError * _Nullable * _Nullable)error;
/// Atomically completes a Windows Express VM (`InstallState = "installed"`), purges temporary
/// Express Setup media, and ejects Slot 0 `OpticalMedia` ONLY if `InstallState` was
/// `"express-installing"` and Slot 0 still resolves to `canonicalInstallerPath`.
- (BOOL)completeWindowsExpressInstallAndEjectInstallerISOMatchingPath:(nullable NSString *)canonicalInstallerPath
                                                 didEjectInstallerISO:(nullable BOOL *)outDidEject
                                                                error:(NSError * _Nullable * _Nullable)error;
/// Permanently exits Express Install mode (`InstallState = "installed"`, marks
/// `UserDismissedOverlay = YES` in `State/ExpressInstall.plist`, optionally purges temporary
/// Express media) without touching Slot 0 `OpticalMedia`.
- (BOOL)abandonWindowsExpressInstallPurgeMedia:(BOOL)purgeMedia
                                         error:(NSError * _Nullable * _Nullable)error;
- (BOOL)abandonWindowsExpressInstall:(NSError * _Nullable * _Nullable)error;
@end
NS_ASSUME_NONNULL_END
