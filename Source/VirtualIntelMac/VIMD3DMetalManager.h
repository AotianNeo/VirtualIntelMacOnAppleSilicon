#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

extern NSString *const VIMD3DMetalConfigurationChangedNotification;
extern NSString *const VIMD3DMetalFrameworkPathDefaultsKey;
extern NSErrorDomain const VIMD3DMetalErrorDomain;
/// Minimum LC_SOURCE_VERSION decimal value for Apple D3DMetal 4.0 beta 4 (44.5).
extern const uint64_t VIMD3DMetalMinimumSourceVersionDecimal;

@interface VIMD3DMetalBinaryCheck : NSObject
@property(nonatomic, copy, readonly) NSString *relativePath;
@property(nonatomic, readonly) BOOL exists;
@property(nonatomic, readonly) BOOL hasARM64;
@property(nonatomic, readonly) BOOL arm64HeaderParsed;
@property(nonatomic, readonly) BOOL hasX86_64;
@property(nonatomic, readonly) uint64_t arm64SliceOffset;
@property(nonatomic, readonly) uint64_t arm64SliceSize;
@property(nonatomic, readonly) uint64_t sourceVersionDecimal;
@property(nonatomic, copy, readonly, nullable) NSString *sourceVersionDisplay;
@property(nonatomic, readonly) BOOL hasMinOS;
@property(nonatomic, readonly) NSOperatingSystemVersion minOSVersion;
@property(nonatomic, copy, readonly, nullable) NSString *minOSString;
@property(nonatomic, copy, readonly, nullable) NSString *errorDetail;
@end

@interface VIMD3DMetalValidationResult : NSObject
@property(nonatomic, readonly) BOOL valid;
@property(nonatomic, copy, readonly) NSString *frameworkPath;
@property(nonatomic, copy, readonly, nullable) NSString *bundleVersion;
@property(nonatomic, copy, readonly, nullable) NSString *shortVersion;
@property(nonatomic, copy, readonly, nullable) NSString *bundleIdentifier;
@property(nonatomic, readonly) uint64_t sourceVersionDecimal;
@property(nonatomic, copy, readonly, nullable) NSString *sourceVersionDisplay;
@property(nonatomic, readonly) NSUInteger arm64SliceCount;
@property(nonatomic, readonly) NSUInteger expectedBinaryCount;
@property(nonatomic, readonly) BOOL allARM64Present;
@property(nonatomic, readonly) BOOL x86_64Only;
@property(nonatomic, readonly) BOOL versionSupported;
@property(nonatomic, readonly) BOOL sourceVersionSupported;
@property(nonatomic, readonly) BOOL hasMinOS;
@property(nonatomic, readonly) NSOperatingSystemVersion requiredMinOS;
@property(nonatomic, copy, readonly, nullable) NSString *requiredMinOSString;
@property(nonatomic, readonly) NSOperatingSystemVersion hostOSVersion;
@property(nonatomic, copy, readonly) NSString *hostOSString;
@property(nonatomic, readonly) BOOL hostOSCompatible;
@property(nonatomic, readonly) BOOL isManagedCopy;
@property(nonatomic, copy, readonly) NSArray<VIMD3DMetalBinaryCheck *> *binaryChecks;
@property(nonatomic, copy, readonly, nullable) NSString *failureReason;
/// Display version string (prefers CFBundleShortVersionString, then CFBundleVersion).
@property(nonatomic, copy, readonly) NSString *displayVersion;
@end

@interface VIMD3DMetalDetectedCandidate : NSObject
@property(nonatomic, copy, readonly) NSString *sourceLabel;
@property(nonatomic, copy, readonly) NSString *frameworkPath;
@property(nonatomic, strong, readonly) VIMD3DMetalValidationResult *validation;
@end

@interface VIMD3DMetalSelfTestResult : NSObject
@property(nonatomic, readonly) BOOL passed;
@property(nonatomic, readonly) uint32_t abiVersion;
@property(nonatomic, copy, readonly, nullable) NSString *gpuName;
@property(nonatomic, copy, readonly, nullable) NSString *featureLevel;
@property(nonatomic, copy, readonly, nullable) NSString *frameworkVersion;
@property(nonatomic, copy, readonly, nullable) NSString *frameworkPath;
@property(nonatomic, copy, readonly, nullable) NSString *libraryPath;
@property(nonatomic, copy, readonly, nullable) NSString *errorMessage;
@end

@interface VIMD3DMetalManager : NSObject

/// Managed user-local runtime folder: ~/Library/Application Support/Virtual Intel Mac/Runtime
+ (NSURL *)managedRuntimeDirectoryURL;
/// Managed user-imported framework path: ~/Library/Application Support/Virtual Intel Mac/Runtime/D3DMetal.framework
+ (NSURL *)managedFrameworkURL;
/// Legacy Virtual Aero Glass runtime framework path for auto-detection.
+ (NSURL *)legacyVirtualAeroGlassFrameworkURL;

/// Persisted custom path (or managed copy path if present). Nil if unconfigured.
+ (nullable NSString *)configuredFrameworkPath;
/// Resolves VAG_D3DMETAL_FRAMEWORK_PATH -> D3DMETAL_FRAMEWORK_PATH -> configuredFrameworkPath.
+ (nullable NSString *)resolvedFrameworkPathForEnvironment:(nullable NSDictionary<NSString *, NSString *> *)environment;
/// YES if path resolves to the managed user-imported copy under Application Support.
+ (BOOL)isManagedFrameworkPath:(nullable NSString *)path;
/// Locates the built-in libd3dmetal-native.dylib (Runtime/lib or dev build).
+ (nullable NSString *)bundledD3DMetalNativeLibraryPath;

/// Persists a validated framework path (or clears it when nil). Rejects invalid frameworks.
+ (BOOL)setConfiguredFrameworkPath:(nullable NSString *)path error:(NSError **)error;

/// Version gate helper: accepts >= 4.0b4, 4.0 GM, 4.0.x, > 4.0; rejects < 4.0 and 4.0b1/b2/b3.
+ (BOOL)isSupportedVersionString:(nullable NSString *)versionString;
/// Evaluates CFBundleShortVersionString and CFBundleVersion from an Info.plist dictionary.
+ (BOOL)isSupportedInfoPlistDictionary:(nullable NSDictionary *)info
                          shortVersion:(NSString *_Nullable *_Nullable)outShortVersion
                         bundleVersion:(NSString *_Nullable *_Nullable)outBundleVersion;
+ (NSString *)formatOSVersion:(NSOperatingSystemVersion)version;
+ (NSComparisonResult)compareOSVersion:(NSOperatingSystemVersion)lhs toVersion:(NSOperatingSystemVersion)rhs;

/// Direct Mach-O fat/thin header parser for arm64 slice, LC_SOURCE_VERSION, and LC_BUILD_VERSION minos.
+ (VIMD3DMetalBinaryCheck *)inspectMachOBinaryAtPath:(NSString *)path relativePath:(NSString *)relativePath;
/// In-memory Mach-O fat/thin header parser (supports full binaries or 64 KiB prefix buffers for pre-flight probes).
+ (VIMD3DMetalBinaryCheck *)inspectMachOHeaderData:(NSData *)data relativePath:(NSString *)relativePath;

/// Full multi-layer validation (5/5 arm64 slices + version >= 4.0b4 + LC_SOURCE_VERSION + dynamic minos + symlink containment).
+ (VIMD3DMetalValidationResult *)validateFrameworkAtPath:(nullable NSString *)path;
+ (VIMD3DMetalValidationResult *)validateFrameworkAtPath:(nullable NSString *)path
                                          hostOSVersion:(NSOperatingSystemVersion)hostVersion;
+ (VIMD3DMetalValidationResult *)validateConfiguredFramework;
/// Verifies every symlink and file inside frameworkPath resolves strictly within realpath(frameworkPath) (no escape, loop, or dangling symlink).
+ (BOOL)validateFrameworkSymlinkContainmentAtPath:(NSString *)frameworkPath
                                    failureReason:(NSString *_Nullable *_Nullable)outFailureReason;

/// Scans standard local paths, returning both valid ARM64 >= 4.0b4 and flagged incompatible copies.
+ (NSArray<VIMD3DMetalDetectedCandidate *> *)detectLocalInstallations;

/// Validates sourceURL before atomically copying D3DMetal.framework into destinationDirectory.
+ (nullable VIMD3DMetalValidationResult *)copyFrameworkAtURL:(NSURL *)sourceURL
                                              toDirectoryURL:(NSURL *)destinationDirectory
                                                       error:(NSError **)error;

/// Validates a staged framework directory and atomically moves/replaces it into destinationDirectory/D3DMetal.framework.
+ (nullable VIMD3DMetalValidationResult *)installStagedFrameworkAtURL:(NSURL *)stagedFrameworkURL
                                                       toDirectoryURL:(NSURL *)destinationDirectory
                                                      persistDefaults:(BOOL)persistDefaults
                                                                error:(NSError **)error;

/// Mounts dmgURL read-only (supporting nested DMGs such as Game_Porting_Toolkit_*.dmg containing
/// Evaluation_environment_for_Windows_games_*.dmg), validates D3DMetal.framework BEFORE copying,
/// atomically copies into destinationDirectory, and always detaches cleanly even on failure.
+ (nullable VIMD3DMetalValidationResult *)importFrameworkFromDMGAtURL:(NSURL *)dmgURL
                                                      toDirectoryURL:(NSURL *)destinationDirectory
                                                               error:(NSError **)error;

/// Asynchronous DMG import into Application Support, persisting the managed path on success.
+ (void)importFromDMGAtURL:(NSURL *)dmgURL
                completion:(void (^)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error))completion;

/// Asynchronous framework registration (copy to Application Support or reference in place).
+ (void)installFrameworkAtURL:(NSURL *)frameworkURL
     copyToApplicationSupport:(BOOL)shouldCopy
                   completion:(void (^)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error))completion;

/// Removes the user-imported copy under Application Support (never external copies) and clears defaults.
+ (BOOL)removeManagedCopyAndResetWithError:(NSError **)error;
+ (BOOL)removeManagedCopyInDirectory:(NSURL *)runtimeDirectory
                       clearDefaults:(BOOL)clearDefaults
                               error:(NSError **)error;

/// Executes the live dlopen + ABI + D3D11CreateDevice check in the current process (used by child helper).
+ (VIMD3DMetalSelfTestResult *)runInProcessSelfTestForFrameworkAtPath:(NSString *)frameworkPath
                                                          libraryPath:(nullable NSString *)libraryPath;

/// Runs the live self-test in an isolated child process so an incompatible framework cannot crash the app.
+ (VIMD3DMetalSelfTestResult *)runIsolatedSelfTestForFrameworkAtPath:(NSString *)frameworkPath
                                                         libraryPath:(nullable NSString *)libraryPath
                                                helperExecutablePath:(nullable NSString *)helperExecutablePath;

/// Asynchronous isolated out-of-process self-test; completion runs on the main queue.
+ (void)runSelfTestForFrameworkAtPath:(NSString *)frameworkPath
                           completion:(void (^)(VIMD3DMetalSelfTestResult *result))completion;

/// Records or clears the persisted self-test failure verdict for the given framework path.
+ (void)recordSelfTestResult:(VIMD3DMetalSelfTestResult *)result forFrameworkAtPath:(nullable NSString *)path;
+ (nullable NSString *)lastSelfTestFailureForFrameworkAtPath:(nullable NSString *)path;
+ (void)clearRecordedSelfTestFailure;

/// Serializes/deserializes self-test results for subprocess IPC.
+ (NSDictionary<NSString *, id> *)dictionaryForSelfTestResult:(VIMD3DMetalSelfTestResult *)result;
+ (VIMD3DMetalSelfTestResult *)selfTestResultFromDictionary:(NSDictionary<NSString *, id> *)dictionary;

@end

NS_ASSUME_NONNULL_END
