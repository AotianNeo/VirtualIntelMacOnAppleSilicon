#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN

/// Main-thread owned controller for the Windows Guest Agent over QEMU isa-serial COM2.
@interface VIMWindowsGuestAgent : NSObject
@property(nonatomic, readonly, getter=isConnected) BOOL connected;
@property(nonatomic, readonly, copy) NSArray<NSString *> *guestIPAddresses;
@property(nonatomic, readonly, copy, nullable) NSString *mountedDrive;
@property(nonatomic, readonly, copy, nullable) NSString *guestOS;
@property(nonatomic, readonly, copy, nullable) NSString *guestUser;
@property(nonatomic, readonly, copy, nullable) NSString *guestHostname;
@property(nonatomic, readonly, copy, nullable) NSString *agentVersion;
@property(nonatomic, readonly, copy, nullable) NSString *driverVersion;
/// Reported Windows registry DPI (LogPixels: 96 = 100%, 120 = 125%, 144 = 150%, 192 = 200%; 0 if unreported).
@property(nonatomic, readonly) NSInteger guestDPI;
/// Live Windows desktop session DPI (GetDeviceCaps LOGPIXELSX; 0 if unreported by older agents).
@property(nonatomic, readonly) NSInteger guestActiveDPI;
/// Windows NT version string reported via RtlGetVersion (e.g. @"6.1" or @"6.0"), or nil if unreported.
@property(nonatomic, readonly, copy, nullable) NSString *guestOSVersion;
/// Windows NT build number reported via RtlGetVersion (e.g. 7601), or 0 if unreported.
@property(nonatomic, readonly) NSInteger guestOSBuild;
/// Whether Schannel TLS 1.2 + WinHTTP DefaultSecureProtocols are enabled in the guest.
@property(nonatomic, readonly) BOOL guestTLS12Enabled;
/// Whether Schannel TLS 1.2 + WinHTTP registry keys are configured in the guest.
@property(nonatomic, readonly) BOOL guestTLS12RegistryEnabled;
/// Whether Windows 7 KB3140245 (or equivalent WinHTTP update) is present.
@property(nonatomic, readonly) BOOL guestKB3140245Present;
/// Whether Windows Vista KB4019276 (or equivalent WinHTTP update) is present.
@property(nonatomic, readonly) BOOL guestKB4019276Present;
/// Whether Windows 7 SP1 KB4474419 (SHA-2 kernel code signing) is installed and active (CurrentState=0x70 + ci.dll).
@property(nonatomic, readonly) BOOL guestKB4474419Present;
/// Whether Windows 7 SP1 KB4490628 (Servicing Stack Update) is installed and active.
@property(nonatomic, readonly) BOOL guestKB4490628Present;
/// YES while an Express or Path-B Windows update install/reboot phase is still pending.
@property(nonatomic, readonly) BOOL guestUpdatesPending;
/// 5-state VirtIO-FS lifecycle reported by guest agent: "active", "idle", "starting", "unavailable", "disabled", or nil if unreported.
@property(nonatomic, readonly, copy, nullable) NSString *virtioFsState;
/// Diagnostic reason when virtioFsState is "unavailable" (e.g. "missing-kb4474419", "winfsp-not-installed", "drive-letter-conflict").
@property(nonatomic, readonly, copy, nullable) NSString *virtioFsReason;
/// Authoritative share count last observed by VirtioFsSvc (-1 if unreported).
@property(nonatomic, readonly) NSInteger virtioFsShareCount;
/// Active shared folder transport reported by guest ("virtiofs", "webdav", "none", or nil).
@property(nonatomic, readonly, copy, nullable) NSString *sharedFolderTransport;
/// Whether Windows requires a reboot before newly applied TLS 1.2 settings take effect.
@property(nonatomic, readonly) BOOL guestTLSRebootRequired;
/// Installed Root CA bundle version digest reported by the guest, or nil if absent.
@property(nonatomic, readonly, copy, nullable) NSString *guestRootCertBundleVersion;
/// YES while Setup.exe is actively installing/upgrading Guest Tools inside Windows.
@property(nonatomic, readonly) BOOL guestInstallerRunning;
/// Whether the connected guest agent reports Dev Harness RPCs enabled
/// (`devRpcEnabled` in `hello` / `status` JSON).
@property(nonatomic, readonly) BOOL guestDevRpcEnabled;
/// YES when the connected guest agent supports structured Express Install telemetry (`expressTelemetry`).
@property(nonatomic, readonly) BOOL guestExpressTelemetry;
/// Latest Express Install phase reported in resident `hello`/`status` (`expressPhase`), or nil.
@property(nonatomic, readonly, copy, nullable) NSString *guestExpressPhase;
/// Latest Express Install substatus detail reported in resident `hello`/`status` (`expressDetail`), or nil.
@property(nonatomic, readonly, copy, nullable) NSString *guestExpressDetail;
/// 1-based current step within the active Express phase (`expressStep`, 0 if unreported).
@property(nonatomic, readonly) NSInteger guestExpressStep;
/// Total steps within the active Express phase (`expressTotalSteps`, 0 if unreported).
@property(nonatomic, readonly) NSInteger guestExpressTotalSteps;
/// YES once guest `C:\vag\express-complete.txt` exists (`expressComplete`).
@property(nonatomic, readonly) BOOL guestExpressComplete;
/// Non-empty Express error string reported by guest (`expressError`), or nil.
@property(nonatomic, readonly, copy, nullable) NSString *guestExpressError;
/// Whether the guest Windows edition/build supports Aero Glass (`aeroSupported`).
@property(nonatomic, readonly) BOOL guestAeroSupported;
/// Whether DWM Aero Glass composition is currently enabled (`aeroEnabled`).
@property(nonatomic, readonly) BOOL guestAeroEnabled;
/// Aero setup status string (`"enabled"`, `"unavailable"`, `"skipped"`, `"pending"`), or nil.
@property(nonatomic, readonly, copy, nullable) NSString *guestAeroStatus;
/// Whether the interactive Windows desktop (`explorer.exe`) is ready (`desktopReady`).
@property(nonatomic, readonly) BOOL guestDesktopReady;

/// Host-side security gate for Dev Harness RPCs (`executeDevCommand:`,
/// `stageHTTPURL:`, `queryEventLog:`, `installDriverINF:`). Defaults to NO and
/// MUST only be enabled by sessions launched with explicit `--guest-diagnostics`
/// or `--guest-diagnostics-root` flags.
@property(nonatomic, assign) BOOL devRpcAllowed;
/// Extra host-side wait margin (seconds) added on top of the guest RPC timeout so
/// the guest's JobObject timeout fires first and returns partial output. Default 15.0 s.
@property(nonatomic, assign) NSTimeInterval devRPCTimeoutGraceInterval;

@property(nonatomic, copy, nullable) BOOL (^exchangeAllowed)(void);
/// Optional dedicated gate for receiving guest->host clipboard updates (e.g., 300 ms focus-loss grace window).
/// When nil, falls back to exchangeAllowed + clipboardReceiveGraceInterval.
@property(nonatomic, copy, nullable) BOOL (^receiveAllowed)(void);
/// Automatic grace window (seconds) after focus loss during which arriving guest clipboard updates are still accepted. Default 0.30 s.
@property(nonatomic, assign) NSTimeInterval clipboardReceiveGraceInterval;
@property(nonatomic, copy, nullable) void (^statusDidChange)(void);
/// Called on the main thread as the guest reports byte progress for an active WebDAV or inline file drop.
@property(nonatomic, copy, nullable) void (^onDropProgress)(NSString *dropID, uint64_t bytesTransferred, uint64_t totalBytes, NSString *_Nullable currentName);
/// Called on the main thread when the guest finishes a sync-clock request.
@property(nonatomic, copy, nullable) void (^onClockSynced)(BOOL ok, int64_t driftMs, NSString *_Nullable errorMessage);
/// Called on the main thread when the guest updates LogPixels DPI.
@property(nonatomic, copy, nullable) void (^onDPIUpdated)(NSInteger dpi, BOOL signOutRequired);
/// Called on the main thread when a one-shot or resident `{"type":"express-event",...}` arrives over COM2.
/// Receiving an `express-event` does NOT set `connected = YES`.
@property(nonatomic, copy, nullable) void (^onExpressEvent)(NSDictionary<NSString *, id> *event);

- (BOOL)startWithSocketPath:(NSString *)path error:(NSError **)error;
- (void)stop;

/// Records focus loss so the built-in clipboard receive grace window starts from the exact resign-key/resign-active timestamp.
- (void)noteFocusLost;

- (void)requestShutdownWithCompletion:(void (^)(NSError *_Nullable error))completion;
/// Requests an orderly Windows restart via the guest agent (10s timeout).
- (void)requestRestartWithCompletion:(void (^_Nullable)(BOOL ok, NSString *_Nullable errorMessage))completion;
- (void)syncSharedFoldersURL:(nullable NSString *)url enabled:(BOOL)enabled completion:(void (^_Nullable)(BOOL ok, NSString *_Nullable errorMessage))completion;
/// Notifies the guest agent after QMP `virtiofs-update-shares` so VirtioFsSvc synchronizes 0 <-> N mounts.
- (void)notifyVirtioFSSharesUpdatedWithGeneration:(uint64_t)generation
                                            count:(NSUInteger)count
                                       completion:(void (^_Nullable)(BOOL ok,
                                                                     NSString *_Nullable state,
                                                                     NSString *_Nullable reason,
                                                                     NSInteger shareCount,
                                                                     NSString *_Nullable errorMessage))completion;
/// Requests elevated offline installation of updates from a mounted pure-MSU `VAG_UPDATES` CD (Path B repair).
- (void)requestInstallUpdatesWithCompletion:(void (^_Nullable)(BOOL ok,
                                                               BOOL rebootRequired,
                                                               NSString *_Nullable errorMessage))completion;
- (void)sendDroppedFiles:(NSArray<NSDictionary *> *)files
                 baseURL:(NSString *)baseURL
                  dropID:(NSString *)dropID
              completion:(void (^)(BOOL ok, NSArray<NSString *> *_Nullable saved, NSString *_Nullable errorMessage))completion;
- (void)sendDroppedFileInline:(NSData *)data
                 relativePath:(NSString *)relativePath
                       dropID:(NSString *)dropID
                   completion:(void (^)(BOOL ok, NSArray<NSString *> *_Nullable saved, NSString *_Nullable errorMessage))completion;
/// Requests cancellation and rollback of an active WebDAV or inline drop on the guest.
- (BOOL)sendCancelDropWithID:(NSString *)dropID;

/// Sends a UTC timestamp to the guest agent so Windows can resynchronize its clock if drift exceeds 2 s.
- (BOOL)sendSyncClockWithUnixSeconds:(double)unixSeconds;
- (void)syncClockWithUnixSeconds:(double)unixSeconds
                      completion:(void (^_Nullable)(BOOL ok, int64_t driftMs, NSString *_Nullable errorMessage))completion;

/// Writes Windows HKCU\Control Panel\Desktop\LogPixels (96, 120, 144, or 192). Sign-out is required for Windows 7 to apply.
- (BOOL)sendSetDPI:(NSInteger)dpi;
- (void)setGuestDPI:(NSInteger)dpi
         completion:(void (^_Nullable)(BOOL ok, NSInteger appliedDPI, BOOL signOutRequired, NSString *_Nullable errorMessage))completion;
/// Requests interactive Windows user sign-out (ExitWindowsEx EWX_LOGOFF) so updated DPI scaling takes effect immediately.
- (void)logOffGuestWithCompletion:(void (^_Nullable)(BOOL ok, NSString *_Nullable errorMessage))completion;

/// Applies Schannel TLS 1.1/1.2 + WinHTTP DefaultSecureProtocols + bundled Root CAs in the guest.
- (BOOL)sendApplyTLSFix;
- (void)applyTLSFixWithCompletion:(void (^_Nullable)(BOOL ok, BOOL tls12Enabled, BOOL rebootRequired, NSString *_Nullable errorMessage))completion;

/// Controls Windows "Enhance pointer precision" (`SPI_SETMOUSE`) over COM2.
- (BOOL)sendSetMouseAccel:(BOOL)enabled;
/// Requests a guest display mode switch (`ChangeDisplaySettingsExW`) over COM2 (e.g. XP `vagvbe.sys`).
- (BOOL)sendSetDisplayModeWidth:(NSInteger)width height:(NSInteger)height bpp:(NSInteger)bpp;

/// Dev Harness RPC (`dev-exec`): executes a command inside the Windows guest over COM2.
/// Refused unless `devRpcAllowed` is YES and the guest agent is connected.
- (void)executeDevCommand:(NSString *)command
                      cwd:(nullable NSString *)cwd
                    shell:(BOOL)shell
                 elevated:(BOOL)elevated
                timeoutMs:(NSInteger)timeoutMs
               completion:(void (^)(NSDictionary<NSString *, id> *result))completion;

/// Dev Harness RPC (`stage_http`): downloads an HTTP/HTTPS URL inside the Windows guest
/// to `destination` with optional SHA-256 verification.
- (void)stageHTTPURL:(NSString *)url
         destination:(NSString *)destination
              sha256:(nullable NSString *)sha256
           timeoutMs:(NSInteger)timeoutMs
          completion:(void (^)(NSDictionary<NSString *, id> *result))completion;

/// Dev Harness RPC (`query_events`): reads recent Windows Event Log entries.
- (void)queryEventLog:(NSString *)logName
             maxCount:(NSInteger)maxCount
            timeoutMs:(NSInteger)timeoutMs
           completion:(void (^)(NSDictionary<NSString *, id> *result))completion;

/// Dev Harness RPC (`install_driver`): installs a driver INF (and optional certificate)
/// inside the Windows guest.
- (void)installDriverINF:(NSString *)infPath
                certPath:(nullable NSString *)certPath
                elevated:(BOOL)elevated
               timeoutMs:(NSInteger)timeoutMs
              completion:(void (^)(NSDictionary<NSString *, id> *result))completion;

/// Diagnostic/testing helper: pushes explicit text or PNG to guest clipboard.
- (BOOL)sendClipboardText:(nullable NSString *)text orPNGData:(nullable NSData *)pngData;
- (NSDictionary<NSString *, id> *)diagnosticState;
@end

NS_ASSUME_NONNULL_END
