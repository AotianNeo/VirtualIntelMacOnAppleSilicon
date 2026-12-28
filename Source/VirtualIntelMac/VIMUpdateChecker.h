#import <Cocoa/Cocoa.h>

NS_ASSUME_NONNULL_BEGIN

@interface VIMUpdateChecker : NSObject
@property(nonatomic, readonly, getter=isChecking) BOOL checking;
@property(nonatomic, readonly, getter=isDownloading) BOOL downloading;

@property(nonatomic, copy, nullable) BOOL (^hasRunningMachines)(void);
@property(nonatomic, copy, nullable) NSArray<NSString *> *(^runningMachineNames)(void);
@property(nonatomic, copy, nullable) void (^requestShutdownAll)(void);
@property(nonatomic, copy, nullable) BOOL (^hasActiveMaintenance)(void);

- (void)checkManually:(BOOL)manual;
- (void)refreshStatusForChannelChange;

+ (NSString *)currentInstalledVersion;
+ (NSString *)currentBuildNumber;
+ (BOOL)isPrereleaseVersion:(nullable NSString *)version;
+ (BOOL)effectiveIncludePrerelease;
+ (BOOL)automaticDownloadEnabled;
+ (BOOL)hostMeetsMinimumMacOS:(nullable NSString *)minMacOS;
+ (nullable NSString *)stableVersion:(id)value;
+ (nullable NSString *)releaseVersion:(id)value allowPrerelease:(BOOL)allowPrerelease;
+ (NSComparisonResult)compareVersion:(NSString *)left toVersion:(NSString *)right;
+ (nullable NSDictionary *)selectBestReleaseFromPayload:(id)object allowPrerelease:(BOOL)allowPrerelease;

+ (nullable NSString *)parseSHA256ForAsset:(NSString *)assetName fromSumsText:(NSString *)text;
+ (nullable NSDictionary<NSString *, id> *)parseReleaseManifestData:(NSData *)data expectedTag:(nullable NSString *)tag;
+ (nullable NSString *)sha256HexForFileAtURL:(NSURL *)fileURL error:(NSError **)error;
+ (BOOL)verifyECDSAP256SignatureBase64:(NSString *)sigB64 forMessage:(NSData *)message publicKeyBase64:(NSString *)pubKeyB64;
+ (nullable NSString *)codeSigningTeamIDForBundleAtPath:(NSString *)path;
+ (BOOL)validateExtractedAppAtURL:(NSURL *)appURL
                 expectedBundleID:(NSString *)bundleID
                  expectedVersion:(NSString *)expectedVersion
                   currentVersion:(NSString *)currentVersion
                    currentTeamID:(nullable NSString *)currentTeamID
                            error:(NSError **)error;
+ (NSString *)atomicReplaceShellScriptForTargetPath:(NSString *)targetPath
                                      stagedAppPath:(NSString *)stagedAppPath
                                          parentPID:(pid_t)parentPID
                                           relaunch:(BOOL)relaunch;
+ (NSString *)atomicReplaceShellScriptForTargetPath:(NSString *)targetPath
                                      stagedAppPath:(NSString *)stagedAppPath
                                     cleanupDirPath:(nullable NSString *)cleanupDirPath
                                          parentPID:(pid_t)parentPID
                                           relaunch:(BOOL)relaunch;
+ (NSString *)atomicReplaceShellScriptForTargetPath:(NSString *)targetPath
                                      stagedAppPath:(NSString *)stagedAppPath
                                     cleanupDirPath:(nullable NSString *)cleanupDirPath
                                     selfScriptPath:(nullable NSString *)selfScriptPath
                                          parentPID:(pid_t)parentPID
                                      maxWaitTenths:(NSInteger)maxWaitTenths
                                           relaunch:(BOOL)relaunch
                                           ownerUID:(uid_t)ownerUID
                                           ownerGID:(gid_t)ownerGID
                                   useLaunchctlUser:(BOOL)useLaunchctlUser;
@end

NS_ASSUME_NONNULL_END
