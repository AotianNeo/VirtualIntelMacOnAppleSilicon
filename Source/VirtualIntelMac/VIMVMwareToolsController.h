#import <AppKit/AppKit.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, VIMFileTransferPhase) {
    VIMFileTransferPhaseIdle = 0,
    VIMFileTransferPhaseActive = 1,
    VIMFileTransferPhaseCanceling = 2,
    VIMFileTransferPhaseCompleted = 3,
    VIMFileTransferPhaseFailed = 4,
    VIMFileTransferPhaseCanceled = 5,
};

/** Immutable snapshot of an in-progress or completed host->guest file transfer (DnD or CopyPaste). */
@interface VIMFileTransferProgress : NSObject <NSCopying>
@property(nonatomic, readonly) VIMFileTransferPhase phase;
@property(nonatomic, readonly) BOOL isDragAndDrop;
@property(nonatomic, readonly, copy) NSString *currentItemName;
@property(nonatomic, readonly) NSUInteger completedFiles;
@property(nonatomic, readonly) NSUInteger totalFiles;
@property(nonatomic, readonly) uint64_t bytesTransferred;
@property(nonatomic, readonly) uint64_t totalBytes;
@property(nonatomic, readonly) double bytesPerSecond;
@end

/**
 * Native macOS AppKit host controller for VMware Tools over Contract B
 * (VIM_VMPORT_SOCKET).
 *
 * Owns the Unix domain socket listener, serial GCD protocol engine, HGFS
 * shared folders server (\\vmware-host\Shared Folders), zero-polling
 * event-driven CopyPaste V4 NSPasteboard bridge, Auto-Fit resolution
 * requests, live ProMotion Hz sync, and GuestInfo state.
 */
@interface VIMVMwareToolsController : NSObject

/** Absolute path to the private AF_UNIX socket (pass as VIM_VMPORT_SOCKET). */
@property(nonatomic, readonly) NSString *socketPath;

/** YES while QEMU vmport_ext is connected to the controller socket. */
@property(nonatomic, readonly, getter=isConnected) BOOL connected;

/** Snapshot of active HGFS shares: @{@"Name": NSString, @"Path": NSString, @"ReadOnly": @(BOOL)}. */
@property(nonatomic, readonly) NSArray<NSDictionary<NSString *, id> *> *sharedFolders;

/** Enable or disable HGFS shared folders at runtime (default YES). */
@property(nonatomic) BOOL sharedFoldersEnabled;

/** Enable or disable bidirectional CopyPaste V4 clipboard sync (default YES). */
@property(nonatomic) BOOL clipboardSyncEnabled;

/** Enable or disable host<->guest drag-and-drop (DnD V4). Defaults to YES (or NO when VMPORT_DND=0). */
@property(nonatomic) BOOL dragAndDropEnabled;

/** YES when guest toolbox-dnd has completed DnD V4 capability negotiation. */
@property(nonatomic, readonly) BOOL dragAndDropReady;

/** YES when a host-to-guest DnD V4 drag/drop session is currently active. */
@property(nonatomic, readonly) BOOL guestDragAndDropActive;

/** Enable or disable automatic guest resize on window changes (default YES). */
@property(nonatomic) BOOL autoFitEnabled;

/**
 * Enable or disable outgoing TCLO resolution and Hz-nudge commands
 * (DisplayTopology_Set / Resolution_Set). Default YES. Set NO on VirtIO GPU
 * when QEMU dpy_set_ui_info -> viogpuap is the authoritative resize channel so
 * HGFS, clipboard, DnD, GuestInfo, and DPI scaling stay active without racing.
 */
@property(nonatomic) BOOL resolutionRequestsEnabled;

/** YES when connected and guest advertised resolution_server, display_topology_set, or resolution_set. */
@property(nonatomic, readonly) BOOL guestResolutionCapable;

/** Enable or disable automatic Windows guest UI DPI scaling via desktopEvents.dll. */
@property(nonatomic) BOOL autoDisplayScalingEnabled;

/** YES when the guest OS supports live per-monitor DPI without user sign-out (Win10 1607+/11/Server 2016+). */
@property(nonatomic) BOOL guestSupportsLiveDisplayScaling;

/** Last guest DPI scaling percentage (100..300) acknowledged by desktopEvents.dll, or 0 if unset. */
@property(nonatomic, readonly) uint32_t lastAppliedDisplayScalePercent;

/** Host display nominal refresh rate in Hz (24..240, or 0 if unset). */
@property(nonatomic) uint32_t hostRefreshHz;

/** Effective VSync refresh rate in Hz reported to WDDM/SVGA guestinfo. */
@property(nonatomic, readonly) uint32_t effectiveVsyncHz;

/** Last guest display dimensions reported by SVGA, or zero for a new peer. */
@property(nonatomic, readonly) CGSize guestScreenSize;

/** Snapshot of guestinfo.* key/value pairs reported by VMware Tools. */
@property(nonatomic, readonly, copy) NSDictionary<NSString *, NSString *> *guestInfo;

/** Preferred non-loopback IPv4 addresses reported via SetGuestInfo (type 2). */
@property(nonatomic, readonly) NSArray<NSString *> *guestIPAddresses;

/** Invoked on the main queue when shares, toggles, connection, or guest state changes. */
@property(nonatomic, copy, nullable) void (^onStateChanged)(void);

/** Invoked on the main queue when SetGuestInfo / info-set updates guest metadata. */
@property(nonatomic, copy, nullable) void (^onGuestInfoChanged)(NSDictionary<NSString *, NSString *> *guestInfo);

/** A new connection or VM reset needs the current window size on the main queue. */
@property(nonatomic, copy, nullable) void (^onDisplayReset)(void);

/** Invoked on the main queue if an active peer disconnects unexpectedly. */
@property(nonatomic, copy, nullable) void (^onConnectionLost)(NSError * _Nullable error);

/** Invoked on the main queue with throttled progress updates for host->guest file transfers. */
@property(nonatomic, copy, nullable) void (^onFileTransferProgress)(VIMFileTransferProgress *progress);

/** Create a controller listening on a private /tmp/vim-vmport.XXXXXX/vmport socket. */
- (nullable instancetype)init;

/** Create a controller listening on a private /tmp/vim-vmport.XXXXXX/vmport socket. */
- (nullable instancetype)initWithError:(NSError **)error;

/**
 * Create a controller listening on "<directory>/vmport", or a private temp
 * directory when directory is nil.
 */
- (nullable instancetype)initWithSocketDirectory:(nullable NSString *)directory
                                           error:(NSError **)error NS_DESIGNATED_INITIALIZER;

/** Stop listening, close any active peer connection, and remove the socket path. */
- (void)stop;

#pragma mark - Shared Folders (HGFS)

- (BOOL)addSharedFolderNamed:(NSString *)name
                        path:(NSString *)path
                    readOnly:(BOOL)readOnly
                       error:(NSError **)error;

/** Register a share and optionally enable HGFS on success, refreshing the guest mapping once. */
- (BOOL)addSharedFolderNamed:(NSString *)name
                        path:(NSString *)path
                    readOnly:(BOOL)readOnly
               enableSharing:(BOOL)enableSharing
                       error:(NSError **)error;

- (BOOL)removeSharedFolderNamed:(NSString *)name;

- (BOOL)setReadOnly:(BOOL)readOnly forSharedFolderNamed:(NSString *)name;

/** Load SharedFolders / SharedFoldersEnabled / ClipboardEnabled / AutoFitEnabled from Machine.plist. */
- (void)loadConfiguration:(NSDictionary *)config;

/** Snapshot live state only. Unavailable configured folders are absent. */
- (NSDictionary<NSString *, id> *)configurationDictionary;

#pragma mark - Event-Driven Clipboard (Zero Polling)

/**
 * Check NSPasteboard.generalPasteboard and push changed text/PNG to the guest.
 * Call only on window focus, mouse enter, or Cmd+V (zero background timers).
 */
- (void)syncHostClipboardIfNeeded;

/**
 * Queue a one-shot CopyPaste V4 pull from the guest (e.g. on focus loss / mouse exit)
 * so text or images copied inside the guest become available on macOS immediately.
 */
- (void)requestGuestClipboard;

/** Convenience focus hook: syncs host->guest on YES, pulls guest->host on NO. */
- (void)setWindowFocused:(BOOL)focused;

#pragma mark - Drag and Drop (DnD V4)

/** Return YES if DnD is enabled/ready and at least one safe local file or directory URL is present. */
- (BOOL)canAcceptHostDragWithFileURLs:(NSArray<NSURL *> *)fileURLs;

/**
 * Validate dragged local file or folder URLs and initiate a host-to-guest DnD V4
 * session at guest pixel coordinates. Returns YES when DnD is enabled/ready and
 * at least one safe local file or directory URL is present.
 */
- (BOOL)beginHostDragWithFileURLs:(NSArray<NSURL *> *)fileURLs
                     atGuestPoint:(CGPoint)guestPoint;

/** Update the active host-to-guest drag cursor position in guest pixel coordinates. */
- (void)updateHostDragAtGuestPoint:(CGPoint)guestPoint;

/** Cancel an in-progress host-to-guest drag session (e.g. cursor exited VM view). */
- (void)cancelHostDrag;

/**
 * Drop local file or folder URLs onto the guest at guest pixel coordinates.
 * Transfers the validated tree safely into the guest DnD staging directory.
 */
- (BOOL)performHostDropWithFileURLs:(NSArray<NSURL *> *)fileURLs
                       atGuestPoint:(CGPoint)guestPoint;

/** Cancel any active host->guest file staging transfer (DnD or file CopyPaste) and roll back guest files. */
- (void)cancelActiveFileTransfer;

#pragma mark - Auto-Fit Resolution & ProMotion Refresh Rate Sync

/** Observe actual guest pixels from the current display transport. */
- (void)noteGuestDisplayWidth:(uint32_t)width height:(uint32_t)height;

/** Queue a guest resolution change (DisplayTopology_Set or Resolution_Set) if Auto-Fit is enabled. */
- (void)requestGuestResolution:(CGSize)pixels;

/**
 * Queue an RFC 4506 XDR ghi.guest.setDisplayScaling command on toolbox-dnd
 * (VMware Tools desktopEvents.dll). Sequenced after any in-flight SVGA mode
 * change so Windows commits GraphicsDrivers\Configuration\NOEDID* first.
 */
- (void)requestGuestDisplayScalingPercent:(uint32_t)percent
                            forScreenSize:(CGSize)pixels
                                liveReset:(BOOL)liveReset;

/**
 * Send XDR ghi.guest.setDisplayScaling reset (systemDPI=0, monitorCount=0)
 * on toolbox-dnd to restore Windows' backed-up PerMonitorSettings\DpiValue.
 */
- (void)resetGuestDisplayScaling;

/** Update host nominal refresh rate (24..240 Hz) and sync state to QEMU. */
- (void)setHostRefreshHz:(uint32_t)hz;

/**
 * Trigger a brief +/-8 px ProMotion Hz-sync nudge+restore at the given pixel size
 * so Windows CCD/WDDM re-evaluates target refresh rate at the current host Hz.
 */
- (void)requestHzSyncForSize:(CGSize)pixels;

#pragma mark - GuestInfo & Raw TCLO

- (nullable NSString *)guestInfoForKey:(NSString *)key;
- (void)setGuestInfoValue:(NSString *)value forKey:(NSString *)key;

/** Snapshot of identified TCLO guest app channels (e.g. "toolbox", "toolbox-dnd"). */
@property(nonatomic, readonly, copy) NSArray<NSString *> *identifiedTCLOApps;

/** Parsed list of running guest applications reported by VMware Tools appInfo plugin (guestinfo.appInfo). */
@property(nonatomic, readonly, copy) NSArray<NSDictionary<NSString *, NSString *> *> *runningGuestApplications;

/** ISO-8601 publishTime from the latest guestinfo.appInfo payload, if available. */
@property(nonatomic, readonly, copy, nullable) NSString *guestAppInfoPublishTime;

/** Ask VMware Tools appInfo plugin on toolbox to publish a fresh running-process snapshot. */
- (void)refreshGuestAppInfo;

/**
 * Send a raw TCLO command payload to a guest channel ("toolbox" or "toolbox-dnd")
 * and return the guest's lossless raw TCLO reply bytes on the main queue.
 * Enables native VIX (Vix_1_Relayed_Command / vmrun) and arbitrary TCLO control.
 */
- (void)sendTCLOCommand:(NSData *)payload
                  toApp:(NSString *)app
                timeout:(NSTimeInterval)timeoutSeconds
             completion:(void (^)(NSData * _Nullable reply, NSError * _Nullable error))completion;

@end

/** Extract guest interactive username from a VIX GetToolsProperties reply payload. */
FOUNDATION_EXPORT NSString * _Nullable VIMExtractUserFromVixPropertiesReply(NSData *reply);

NS_ASSUME_NONNULL_END
