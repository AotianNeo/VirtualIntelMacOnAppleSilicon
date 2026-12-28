#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

extern NSString *const VIMWindowsUpdateCatalogErrorDomain;
extern NSString *const VIMWindowsUpdateCompletedCountKey;
extern NSString *const VIMWindowsUpdateTotalCountKey;
extern NSString *const VIMWindowsUpdateFailedKBKey;
extern NSString *const VIMWindowsUpdateSummaryReasonKey;

/// Immutable catalog entry for an official Microsoft Windows update (.msu).
@interface VIMWindowsUpdateEntry : NSObject
@property(nonatomic, readonly) BOOL enabled;
@property(nonatomic, readonly, copy) NSString *guest;
@property(nonatomic, readonly, copy) NSString *arch;
@property(nonatomic, readonly) NSUInteger minBuild;
@property(nonatomic, readonly) NSUInteger maxBuild;
@property(nonatomic, readonly) NSUInteger order;
@property(nonatomic, readonly, copy) NSString *kb;
@property(nonatomic, readonly, copy) NSString *title;
@property(nonatomic, readonly, copy) NSString *updateID;
@property(nonatomic, readonly, copy) NSString *filename;
@property(nonatomic, readonly, copy) NSString *isoFilename;
@property(nonatomic, readonly) int64_t bytes;
@property(nonatomic, readonly, copy) NSString *sha256;
@property(nonatomic, readonly, copy) NSString *url;
@property(nonatomic, readonly) BOOL requiredForVirtioFS;
@property(nonatomic, readonly) BOOL requiredForModernHTTPS;
@property(nonatomic, readonly) BOOL requiredForPlatformUpdate;
@end

/// Snapshot of local UpdatesCache readiness for a guest/arch/build tuple.
@interface VIMWindowsUpdateCacheStatus : NSObject
@property(nonatomic, readonly, copy) NSArray<VIMWindowsUpdateEntry *> *entries;
@property(nonatomic, readonly) NSUInteger cachedCount;
@property(nonatomic, readonly) NSUInteger totalCount;
@property(nonatomic, readonly) int64_t cachedBytes;
@property(nonatomic, readonly) int64_t totalBytes;
@property(nonatomic, readonly) BOOL allCached;
@property(nonatomic, readonly, copy) NSDictionary<NSString *, NSString *> *localPathsByKB;
@end

/// Cancellable handle for an asynchronous Microsoft Update Catalog download.
@interface VIMWindowsUpdateDownloadHandle : NSObject
@property(nonatomic, readonly, getter=isCancelled) BOOL cancelled;
- (void)cancel;
@end

/// Structured progress update emitted on the main queue during update downloads and retries.
@interface VIMWindowsUpdateProgress : NSObject
@property(nonatomic, readonly) int64_t completedBytes;
@property(nonatomic, readonly) int64_t totalBytes;
@property(nonatomic, readonly) double bytesPerSecond;
@property(nonatomic, readonly) NSUInteger currentIndex;
@property(nonatomic, readonly) NSUInteger totalCount;
@property(nonatomic, readonly, copy) NSString *currentKB;
@property(nonatomic, readonly) NSUInteger attempt;
@property(nonatomic, readonly) NSUInteger maxAttempts;
@property(nonatomic, readonly) BOOL retrying;
@property(nonatomic, readonly) BOOL usingFallbackCatalog;
@property(nonatomic, readonly, copy) NSString *statusMessage;
@end

/// Manages the Microsoft Update Catalog manifest, persistent local cache
/// (`~/Library/Application Support/ChimeraVM/UpdatesCache/`),
/// strict HTTPS/SHA-256 downloads, explicit seed imports, and pure-MSU
/// transient `VAGWindowsUpdates.iso` assembly.
///
/// Compliance boundary:
/// - Never bundles or redistributes proprietary Microsoft `.msu`/`.cab` binaries.
/// - Never silently scans `~/Downloads` (avoids macOS TCC prompts).
/// - Transient `VAGWindowsUpdates.iso` NEVER contains WinFsp or Guest Tools.
@interface VIMWindowsUpdateCatalog : NSObject

+ (nullable NSURL *)defaultCatalogURL;
+ (nullable NSArray<VIMWindowsUpdateEntry *> *)loadEntriesFromURL:(nullable NSURL *)catalogURL
                                                            error:(NSError * _Nullable * _Nullable)error;
+ (NSArray<VIMWindowsUpdateEntry *> *)entriesForGuest:(NSString *)guest
                                                 arch:(NSString *)arch
                                                build:(NSUInteger)build
                                           catalogURL:(nullable NSURL *)catalogURL
                                                error:(NSError * _Nullable * _Nullable)error;

/// Persistent cache directory:
/// 1. `NSUserDefaults` `VIMWindowsUpdatesCachePath`
/// 2. `VAG_WINDOWS_UPDATES_DIR` environment variable
/// 3. `~/Library/Application Support/ChimeraVM/UpdatesCache`
/// Marked with `NSURLIsExcludedFromBackupKey = @YES`.
+ (NSURL *)cacheDirectoryURL;
+ (NSURL *)cachedFileURLForEntry:(VIMWindowsUpdateEntry *)entry
                  cacheDirectory:(nullable NSURL *)cacheDir;

/// Validates that `url` is `https://` on `*.download.windowsupdate.com` or `*.update.microsoft.com`.
+ (BOOL)isAllowedDownloadURL:(NSURL *)url;

/// Streaming SHA-256 hex digest (lowercase 64 chars). When `expectedBytes > 0`, fails fast on size mismatch.
+ (nullable NSString *)sha256HexOfFileAtPath:(NSString *)path
                               expectedBytes:(int64_t)expectedBytes
                                       error:(NSError * _Nullable * _Nullable)error;

+ (BOOL)verifyCachedEntry:(VIMWindowsUpdateEntry *)entry
           cacheDirectory:(nullable NSURL *)cacheDir
             verifiedPath:(NSString * _Nullable * _Nullable)outPath;

+ (VIMWindowsUpdateCacheStatus *)cacheStatusForGuest:(NSString *)guest
                                                arch:(NSString *)arch
                                               build:(NSUInteger)build
                                      cacheDirectory:(nullable NSURL *)cacheDir;

/// Imports matching `.msu` files (strict `bytes` + `sha256` match) from a user-selected
/// or `VAG_WIN7_UPDATES_DIR` read-only seed directory into `UpdatesCache/`.
+ (NSUInteger)importUpdatesFromDirectory:(NSURL *)sourceDir
                                 entries:(NSArray<VIMWindowsUpdateEntry *> *)entries
                          cacheDirectory:(nullable NSURL *)cacheDir
                                   error:(NSError * _Nullable * _Nullable)error;

+ (NSUInteger)importFromSeedEnvironmentForEntries:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                   cacheDirectory:(nullable NSURL *)cacheDir;

/// Ensures all `entries` are present and SHA-256-verified in `cacheDir`, checking local
/// cache and `VAG_WIN7_UPDATES_DIR` first, then downloading missing entries over HTTPS
/// with bounded automatic retries, `DownloadDialog.aspx` fallback on 404/410 or exhausted
/// primary retries, and atomic `.part` + `rename()` preserving partial progress.
/// Progress and completion callbacks always run on the main queue.
+ (VIMWindowsUpdateDownloadHandle *)ensureEntriesCached:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                         cacheDirectory:(nullable NSURL *)cacheDir
                                         statusProgress:(void (^_Nullable)(VIMWindowsUpdateProgress *status))statusProgress
                                             completion:(void (^)(BOOL ok,
                                                                  NSArray<NSDictionary<NSString *, id> *> * _Nullable stagedUpdates,
                                                                  NSError * _Nullable error))completion;

+ (VIMWindowsUpdateDownloadHandle *)ensureEntriesCached:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                         cacheDirectory:(nullable NSURL *)cacheDir
                                               progress:(void (^_Nullable)(int64_t completedBytes,
                                                                           int64_t totalBytes,
                                                                           NSString *currentKB))progress
                                             completion:(void (^)(BOOL ok,
                                                                  NSArray<NSDictionary<NSString *, id> *> * _Nullable stagedUpdates,
                                                                  NSError * _Nullable error))completion;

/// Formats a concise, plain-language explanation for a Windows update download error.
+ (NSString *)userFriendlyReasonForError:(nullable NSError *)error;

/// Converts verified cache entries into the `stagedUpdates` array consumed by
/// `VIMWindowsCreateExpressISO` and `createTransientUpdatesISOForStagedUpdates:...`.
+ (nullable NSArray<NSDictionary<NSString *, id> *> *)stagedUpdatesForEntries:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                                               cacheDirectory:(nullable NSURL *)cacheDir
                                                                        error:(NSError * _Nullable * _Nullable)error;

/// Assembles a pure-MSU transient ISO (`VAG_UPDATES`, containing ONLY `VAG_UPDATES.TAG`,
/// `updates/manifest.json`, Joliet-safe `updates/01_KB*.msu`..`03_KB*.msu`, and fallback
/// `InstallUpdates.cmd`). Strictly never includes WinFsp or Guest Tools.
+ (BOOL)createTransientUpdatesISOForStagedUpdates:(NSArray<NSDictionary<NSString *, id> *> *)stagedUpdates
                                            guest:(NSString *)guest
                                             arch:(NSString *)arch
                                            build:(NSUInteger)build
                                        outputURL:(NSURL *)outputISOURL
                                            error:(NSError * _Nullable * _Nullable)error;

/// Extracts a whitelisted HTTPS `.msu` URL from Microsoft Update Catalog `DownloadDialog.aspx` HTML.
+ (nullable NSURL *)extractDownloadURLFromCatalogDialogHTML:(NSString *)html;
+ (nullable NSURL *)extractDownloadURLFromCatalogDialogHTML:(NSString *)html
                                          preferredFilename:(nullable NSString *)preferredFilename;

+ (uint64_t)totalCacheSizeBytesAtDirectory:(nullable NSURL *)cacheDir
                                 fileCount:(NSUInteger * _Nullable)outFileCount;
+ (BOOL)clearCacheAtDirectory:(nullable NSURL *)cacheDir
                        error:(NSError * _Nullable * _Nullable)error;

#ifdef VAG_TESTING_UPDATE_CATALOG
/// Test-only hook compiled strictly into unit-test probe binaries (never in production builds).
+ (void)setTestingAllowedLoopbackPort:(NSInteger)port
                            dialogURL:(nullable NSURL *)dialogURL
                          retryDelays:(nullable NSArray<NSNumber *> *)delays;
#endif

@end

NS_ASSUME_NONNULL_END
