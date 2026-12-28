#import "VIMLocalization.h"
#import "VIMUpdateChecker.h"
#import "VIMAlerts.h"
#import <CommonCrypto/CommonDigest.h>
#import <Security/Security.h>
#include <fcntl.h>
#include <mach-o/loader.h>
#include <spawn.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

static NSString * const VIMDefaultUpdateRepository = @"AotianNeo/VirtualIntelMacOnAppleSilicon";
static NSString * const VIMGitHubAPIVersion = @"2022-11-28";
static NSString * const VIMUpdateDefaultsETagKey = @"VIMUpdateLatestETag";
static NSString * const VIMUpdateDefaultsCachedBodyKey = @"VIMUpdateLatestCachedJSON";
static NSString * const VIMUpdateDefaultsCachedURLKey = @"VIMUpdateLatestCachedURL";
static NSString * const VIMUpdateDefaultsSkippedKey = @"VIMSkippedReleaseVersion";
static NSString * const VIMUpdateDefaultsPrereleaseKey = @"VIMIncludePrereleaseUpdates";
static NSString * const VIMUpdateDefaultsAutoDownloadKey = @"VIMAutomaticUpdateDownloads";

static NSError *VIMUpdateError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"ChimeraVM.Updater" code:code userInfo:@{NSLocalizedDescriptionKey: message ?: VIMLocalized(@"updatechecker.update-failed", @"Update failed.")}];
}

static NSString *VIMShellSingleQuote(NSString *path) {
    NSString *escaped = [path stringByReplacingOccurrencesOfString:@"'" withString:@"'\"'\"'"];
    return [NSString stringWithFormat:@"'%@'", escaped];
}

static NSString *VIMUpdateRepository(void) {
    NSString *configured = [NSBundle.mainBundle objectForInfoDictionaryKey:@"VIMUpdateRepository"];
    return [configured isKindOfClass:NSString.class] && [configured length] ? configured : VIMDefaultUpdateRepository;
}

static NSURL *VIMUpdateReleasePageURL(void) {
    return [NSURL URLWithString:[NSString stringWithFormat:@"https://github.com/%@/releases", VIMUpdateRepository()]];
}

static NSURL *VIMUpdateAPIURL(void) {
    return [NSURL URLWithString:[NSString stringWithFormat:@"https://api.github.com/repos/%@/releases?per_page=20", VIMUpdateRepository()]];
}

@interface VIMUpdateChecker () <NSURLSessionDownloadDelegate, NSWindowDelegate>
@property(nonatomic, readwrite, getter=isChecking) BOOL checking;
@property(nonatomic, readwrite, getter=isDownloading) BOOL downloading;
@property(nonatomic) BOOL manualRequested;
@property(nonatomic) BOOL backgroundDownload;
@property(nonatomic) BOOL channelRefreshRequested;

@property(nullable, strong) NSWindow *updateWindow;
@property(nullable, strong) NSTextField *windowHeadline;
@property(nullable, strong) NSTextField *windowSubhead;
@property(nullable, strong) NSTextField *windowStatusLabel;
@property(nullable, strong) NSTextView *releaseNotesView;
@property(nullable, strong) NSProgressIndicator *progressBar;
@property(nullable, strong) NSButton *installButton;
@property(nullable, strong) NSButton *laterButton;
@property(nullable, strong) NSButton *skipButton;
@property(nullable, strong) NSButton *viewWebButton;

@property(nullable, copy) NSDictionary *activeRelease;
@property(nullable, copy) NSString *activeVersion;
@property(nullable, copy) NSString *activeCurrentVersion;
@property(nullable, copy) NSURL *activeReleaseHTMLURL;
@property(nullable, copy) NSURL *activeZipDownloadURL;
@property(nullable, copy) NSURL *activeManifestURL;
@property(nullable, copy) NSURL *activeSumsURL;
@property(nullable, copy) NSString *activeZipAssetName;
@property(nonatomic) long long activeZipExpectedSize;
@property(nullable, copy) NSString *activeExpectedSHA;
@property(nullable, copy) NSString *activeExpectedSig;
@property(nonatomic) long long activeExpectedManifestSize;

@property(nullable, copy) NSString *readyUpdateVersion;
@property(nullable, strong) NSURL *readyUpdateAppURL;
@property(nullable, strong) NSURL *readyUpdateCacheDir;

@property(nullable, strong) NSURLSession *downloadSession;
@property(nullable, strong) NSURLSessionDownloadTask *downloadTask;
@property(nullable, strong) NSTimer *vmShutdownTimer;
@end

@implementation VIMUpdateChecker

+ (NSString *)currentInstalledVersion {
    NSString *explicitSemver = [NSBundle.mainBundle objectForInfoDictionaryKey:@"VIMReleaseVersion"];
    NSString *parsed = [self releaseVersion:explicitSemver allowPrerelease:YES];
    if (parsed.length) return parsed;
    NSString *shortVer = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    parsed = [self releaseVersion:shortVer allowPrerelease:YES];
    return parsed ?: @"";
}

+ (NSString *)currentBuildNumber {
    id val = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleVersion"];
    return [val isKindOfClass:NSString.class] ? val : @"";
}

+ (BOOL)isPrereleaseVersion:(nullable NSString *)version {
    NSString *parsed = [self releaseVersion:version allowPrerelease:YES];
    return parsed.length > 0 && [parsed rangeOfString:@"-"].location != NSNotFound;
}

+ (BOOL)effectiveIncludePrerelease {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id explicit = [defaults objectForKey:VIMUpdateDefaultsPrereleaseKey];
    if (explicit != nil) {
        return [defaults boolForKey:VIMUpdateDefaultsPrereleaseKey];
    }
    return [self isPrereleaseVersion:[self currentInstalledVersion]];
}

+ (BOOL)automaticDownloadEnabled {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id explicit = [defaults objectForKey:VIMUpdateDefaultsAutoDownloadKey];
    if (explicit != nil) {
        return [defaults boolForKey:VIMUpdateDefaultsAutoDownloadKey];
    }
    return YES;
}

+ (BOOL)hostMeetsMinimumMacOS:(nullable NSString *)minMacOS {
    if (![minMacOS isKindOfClass:NSString.class]) return YES;
    NSString *trimmed = [minMacOS stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!trimmed.length) return YES;
    NSArray<NSString *> *parts = [trimmed componentsSeparatedByString:@"."];
    NSInteger reqMajor = parts.count > 0 ? parts[0].integerValue : 0;
    NSInteger reqMinor = parts.count > 1 ? parts[1].integerValue : 0;
    NSInteger reqPatch = parts.count > 2 ? parts[2].integerValue : 0;
    if (reqMajor <= 0) return YES;
    NSOperatingSystemVersion os = NSProcessInfo.processInfo.operatingSystemVersion;
    if (os.majorVersion != reqMajor) return os.majorVersion > reqMajor;
    if (os.minorVersion != reqMinor) return os.minorVersion > reqMinor;
    return os.patchVersion >= reqPatch;
}

+ (nullable NSString *)stableVersion:(id)value {
    return [self releaseVersion:value allowPrerelease:NO];
}

+ (nullable NSString *)releaseVersion:(id)value allowPrerelease:(BOOL)allowPrerelease {
    if (![value isKindOfClass:NSString.class] || [value length] == 0 || [value length] > 64) return nil;
    NSString *pattern = allowPrerelease
        ? @"^v?([0-9]{1,9})(\\.[0-9]{1,9}){0,3}(-[0-9A-Za-z.-]+)?$"
        : @"^v?([0-9]{1,9})(\\.[0-9]{1,9}){0,3}$";
    NSRegularExpression *regex = [NSRegularExpression regularExpressionWithPattern:pattern options:0 error:nil];
    NSRange range = NSMakeRange(0, [value length]);
    NSTextCheckingResult *match = [regex firstMatchInString:value options:0 range:range];
    if (!match || !NSEqualRanges(match.range, range)) return nil;
    NSString *trimmed = [value hasPrefix:@"v"] ? [value substringFromIndex:1] : value;
    if (allowPrerelease) {
        NSRange dash = [trimmed rangeOfString:@"-"];
        if (dash.location != NSNotFound) {
            NSString *pre = [trimmed substringFromIndex:dash.location + 1];
            if (!pre.length) return nil;
            for (NSString *ident in [pre componentsSeparatedByString:@"."]) {
                if (!ident.length) return nil;
            }
        }
    }
    return trimmed;
}

+ (NSComparisonResult)comparePrerelease:(nullable NSString *)leftPre toPrerelease:(nullable NSString *)rightPre {
    if (!leftPre.length && !rightPre.length) return NSOrderedSame;
    if (!leftPre.length) return NSOrderedDescending; // 1.0.0 > 1.0.0-alpha
    if (!rightPre.length) return NSOrderedAscending;

    NSArray<NSString *> *la = [leftPre componentsSeparatedByString:@"."];
    NSArray<NSString *> *rb = [rightPre componentsSeparatedByString:@"."];
    NSCharacterSet *digits = NSCharacterSet.decimalDigitCharacterSet;
    NSUInteger count = MAX(la.count, rb.count);
    for (NSUInteger i = 0; i < count; i++) {
        if (i >= la.count) return NSOrderedAscending;
        if (i >= rb.count) return NSOrderedDescending;
        NSString *a = la[i], *b = rb[i];
        BOOL aNum = a.length && [a rangeOfCharacterFromSet:digits.invertedSet].location == NSNotFound;
        BOOL bNum = b.length && [b rangeOfCharacterFromSet:digits.invertedSet].location == NSNotFound;
        if (aNum && bNum) {
            long long av = a.longLongValue, bv = b.longLongValue;
            if (av != bv) return av > bv ? NSOrderedDescending : NSOrderedAscending;
        } else if (aNum != bNum) {
            return aNum ? NSOrderedAscending : NSOrderedDescending;
        } else {
            NSComparisonResult cr = [a compare:b];
            if (cr != NSOrderedSame) return cr;
        }
    }
    return NSOrderedSame;
}

+ (NSComparisonResult)compareVersion:(NSString *)left toVersion:(NSString *)right {
    NSRange ld = [left rangeOfString:@"-"];
    NSRange rd = [right rangeOfString:@"-"];
    NSString *lCore = ld.location == NSNotFound ? left : [left substringToIndex:ld.location];
    NSString *rCore = rd.location == NSNotFound ? right : [right substringToIndex:rd.location];
    NSArray *a = [lCore componentsSeparatedByString:@"."];
    NSArray *b = [rCore componentsSeparatedByString:@"."];
    for (NSUInteger i = 0; i < MAX(a.count, b.count); i++) {
        long long x = i < a.count ? [a[i] longLongValue] : 0;
        long long y = i < b.count ? [b[i] longLongValue] : 0;
        if (x != y) return x > y ? NSOrderedDescending : NSOrderedAscending;
    }
    NSString *lPre = ld.location == NSNotFound ? nil : [left substringFromIndex:ld.location + 1];
    NSString *rPre = rd.location == NSNotFound ? nil : [right substringFromIndex:rd.location + 1];
    return [self comparePrerelease:lPre toPrerelease:rPre];
}

+ (nullable NSString *)parseSHA256ForAsset:(NSString *)assetName fromSumsText:(NSString *)text {
    if (!assetName.length || !text.length) return nil;
    NSRegularExpression *hexRegex = [NSRegularExpression regularExpressionWithPattern:@"^[0-9a-fA-F]{64}$" options:0 error:nil];
    for (NSString *rawLine in [text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (!line.length || line.length < 66) continue;
        NSString *hash = [line substringToIndex:64];
        if ([hexRegex numberOfMatchesInString:hash options:0 range:NSMakeRange(0, 64)] != 1) continue;
        NSString *rest = [[line substringFromIndex:64] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if ([rest hasPrefix:@"*"]) rest = [rest substringFromIndex:1];
        if ([rest isEqualToString:assetName] || [rest.lastPathComponent isEqualToString:assetName]) {
            return hash.lowercaseString;
        }
    }
    return nil;
}

+ (nullable NSDictionary<NSString *, id> *)parseReleaseManifestData:(NSData *)data expectedTag:(nullable NSString *)tag {
    if (!data.length || data.length > 512 * 1024) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![obj isKindOfClass:NSDictionary.class]) return nil;
    NSDictionary *manifest = obj;
    if (![manifest[@"schema"] isEqual:@1]) return nil;
    NSString *ver = [self releaseVersion:manifest[@"version"] allowPrerelease:YES];
    if (!ver.length) return nil;
    if (tag.length && [manifest[@"tag"] isKindOfClass:NSString.class] && [manifest[@"tag"] length]) {
        if (![manifest[@"tag"] isEqualToString:tag]) return nil;
    }
    NSDictionary *asset = [manifest[@"asset"] isKindOfClass:NSDictionary.class] ? manifest[@"asset"] : nil;
    NSString *sha = [asset[@"sha256"] isKindOfClass:NSString.class] ? [asset[@"sha256"] lowercaseString] : nil;
    NSRegularExpression *hexRegex = [NSRegularExpression regularExpressionWithPattern:@"^[0-9a-f]{64}$" options:0 error:nil];
    if (!asset || !sha || [hexRegex numberOfMatchesInString:sha options:0 range:NSMakeRange(0, sha.length)] != 1) return nil;
    return manifest;
}

+ (nullable NSString *)sha256HexForFileAtURL:(NSURL *)fileURL error:(NSError **)error {
    NSInputStream *stream = [NSInputStream inputStreamWithURL:fileURL];
    if (!stream) {
        if (error) *error = VIMUpdateError(1, VIMLocalized(@"updatechecker.open-archive-failed", @"Failed to open downloaded archive for checksum verification."));
        return nil;
    }
    [stream open];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[65536];
    while (YES) {
        NSInteger readLen = [stream read:buf maxLength:sizeof(buf)];
        if (readLen < 0) {
            NSError *se = stream.streamError;
            [stream close];
            if (error) *error = se ?: VIMUpdateError(2, VIMLocalized(@"updatechecker.hash-archive-failed", @"Failed while hashing downloaded archive."));
            return nil;
        }
        if (readLen == 0) break;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)readLen);
    }
    [stream close];
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

+ (BOOL)verifyECDSAP256SignatureBase64:(NSString *)sigB64 forMessage:(NSData *)message publicKeyBase64:(NSString *)pubKeyB64 {
    if (!sigB64.length || !message.length || !pubKeyB64.length) return NO;
    NSData *sigData = [[NSData alloc] initWithBase64EncodedString:sigB64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
    NSData *rawPub = [[NSData alloc] initWithBase64EncodedString:pubKeyB64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!sigData.length || !rawPub.length) return NO;

    static const uint8_t kP256SPKIPrefix[26] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00
    };
    NSData *ecPoint = rawPub;
    if (rawPub.length == 91 && memcmp(rawPub.bytes, kP256SPKIPrefix, sizeof(kP256SPKIPrefix)) == 0) {
        ecPoint = [rawPub subdataWithRange:NSMakeRange(26, 65)];
    }
    if (ecPoint.length != 65 || ((const uint8_t *)ecPoint.bytes)[0] != 0x04) return NO;

    NSDictionary *attrs = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
        (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPublic,
        (__bridge id)kSecAttrKeySizeInBits: @256,
    };
    CFErrorRef err = NULL;
    SecKeyRef pubKey = SecKeyCreateWithData((__bridge CFDataRef)ecPoint, (__bridge CFDictionaryRef)attrs, &err);
    if (err) {
        CFRelease(err);
        if (pubKey) CFRelease(pubKey);
        return NO;
    }
    if (!pubKey) return NO;
    BOOL valid = SecKeyVerifySignature(pubKey,
                                       kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                                       (__bridge CFDataRef)message,
                                       (__bridge CFDataRef)sigData,
                                       &err);
    if (err) CFRelease(err);
    CFRelease(pubKey);
    return valid;
}

+ (nullable NSString *)codeSigningTeamIDForBundleAtPath:(NSString *)path {
    if (!path.length) return nil;
    SecStaticCodeRef code = NULL;
    NSURL *url = [NSURL fileURLWithPath:path];
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &code) != errSecSuccess || !code) {
        return nil;
    }
    CFDictionaryRef info = NULL;
    OSStatus status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    if (status != errSecSuccess || !info) return nil;
    NSDictionary *dict = CFBridgingRelease(info);
    NSString *teamID = [dict[(__bridge NSString *)kSecCodeInfoTeamIdentifier] isKindOfClass:NSString.class]
        ? dict[(__bridge NSString *)kSecCodeInfoTeamIdentifier]
        : nil;
    return teamID.length ? teamID : nil;
}

+ (BOOL)validateExtractedAppAtURL:(NSURL *)appURL
                 expectedBundleID:(NSString *)bundleID
                  expectedVersion:(NSString *)expectedVersion
                   currentVersion:(NSString *)currentVersion
                    currentTeamID:(nullable NSString *)currentTeamID
                            error:(NSError **)error {
    NSBundle *cand = [NSBundle bundleWithURL:appURL];
    if (!cand) {
        if (error) *error = VIMUpdateError(10, VIMLocalized(@"updatechecker.invalid-downloaded-app", @"The downloaded update does not contain a valid application bundle."));
        return NO;
    }
    NSString *candID = cand.bundleIdentifier ?: @"";
    if (bundleID.length && ![candID isEqualToString:bundleID]) {
        if (error) *error = VIMUpdateError(11, [NSString stringWithFormat:
            VIMLocalized(@"updatechecker.bundle-id-mismatch", @"Update rejected: bundle identifier mismatch (%@)."), candID]);
        return NO;
    }
    NSString *candVer = [self releaseVersion:([cand objectForInfoDictionaryKey:@"VIMReleaseVersion"] ?: [cand objectForInfoDictionaryKey:@"CFBundleShortVersionString"])
                             allowPrerelease:YES];
    if (!candVer.length || (expectedVersion.length && ![candVer isEqualToString:expectedVersion])) {
        if (error) *error = VIMUpdateError(12, VIMLocalized(@"updatechecker.version-mismatch", @"Update rejected: downloaded application version does not match the release."));
        return NO;
    }
    if (currentVersion.length && [self compareVersion:candVer toVersion:currentVersion] != NSOrderedDescending) {
        if (error) *error = VIMUpdateError(13, VIMLocalized(@"updatechecker.not-newer", @"Update rejected: downloaded application is not newer than the current version."));
        return NO;
    }
    NSURL *execURL = cand.executableURL;
    NSFileHandle *fh = execURL ? [NSFileHandle fileHandleForReadingFromURL:execURL error:nil] : nil;
    NSData *head = fh ? [fh readDataOfLength:sizeof(struct mach_header_64)] : nil;
    [fh closeFile];
    if (head.length < sizeof(struct mach_header_64)) {
        if (error) *error = VIMUpdateError(14, VIMLocalized(@"updatechecker.missing-executable", @"Update rejected: application executable is missing or unreadable."));
        return NO;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)head.bytes;
    if (mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_ARM64) {
        if (error) *error = VIMUpdateError(15, VIMLocalized(@"updatechecker.unsupported-arch", @"Update rejected: downloaded application is not an Apple Silicon (arm64) binary."));
        return NO;
    }

    SecStaticCodeRef code = NULL;
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)appURL, kSecCSDefaultFlags, &code) != errSecSuccess || !code) {
        if (error) *error = VIMUpdateError(16, VIMLocalized(@"updatechecker.codesign-invalid", @"Update rejected: failed to open downloaded application signature."));
        return NO;
    }
    CFErrorRef verifyErr = NULL;
    OSStatus csStatus = SecStaticCodeCheckValidityWithErrors(code, kSecCSCheckAllArchitectures | kSecCSCheckNestedCode, NULL, &verifyErr);
    CFRelease(code);
    if (csStatus != errSecSuccess) {
        NSError *errObj = CFBridgingRelease(verifyErr);
        if (error) *error = VIMUpdateError(17, errObj.localizedDescription ?: VIMLocalized(@"updatechecker.codesign-failed", @"Update rejected: downloaded application code signature failed verification."));
        return NO;
    }
    if (currentTeamID.length) {
        NSString *candTeam = [self codeSigningTeamIDForBundleAtPath:appURL.path];
        if (![candTeam isEqualToString:currentTeamID]) {
            if (error) *error = VIMUpdateError(18, VIMLocalized(@"updatechecker.team-id-mismatch", @"Update rejected: code signing Team ID does not match the installed application."));
            return NO;
        }
    }
    return YES;
}

+ (NSString *)atomicReplaceShellScriptForTargetPath:(NSString *)targetPath
                                      stagedAppPath:(NSString *)stagedAppPath
                                          parentPID:(pid_t)parentPID
                                           relaunch:(BOOL)relaunch {
    return [self atomicReplaceShellScriptForTargetPath:targetPath
                                         stagedAppPath:stagedAppPath
                                        cleanupDirPath:nil
                                        selfScriptPath:nil
                                             parentPID:parentPID
                                         maxWaitTenths:300
                                              relaunch:relaunch
                                              ownerUID:(uid_t)-1
                                              ownerGID:(gid_t)-1
                                      useLaunchctlUser:NO];
}

+ (NSString *)atomicReplaceShellScriptForTargetPath:(NSString *)targetPath
                                      stagedAppPath:(NSString *)stagedAppPath
                                     cleanupDirPath:(nullable NSString *)cleanupDirPath
                                          parentPID:(pid_t)parentPID
                                           relaunch:(BOOL)relaunch {
    return [self atomicReplaceShellScriptForTargetPath:targetPath
                                         stagedAppPath:stagedAppPath
                                        cleanupDirPath:cleanupDirPath
                                        selfScriptPath:nil
                                             parentPID:parentPID
                                         maxWaitTenths:300
                                              relaunch:relaunch
                                              ownerUID:(uid_t)-1
                                              ownerGID:(gid_t)-1
                                      useLaunchctlUser:NO];
}

+ (NSString *)atomicReplaceShellScriptForTargetPath:(NSString *)targetPath
                                      stagedAppPath:(NSString *)stagedAppPath
                                     cleanupDirPath:(nullable NSString *)cleanupDirPath
                                     selfScriptPath:(nullable NSString *)selfScriptPath
                                          parentPID:(pid_t)parentPID
                                      maxWaitTenths:(NSInteger)maxWaitTenths
                                           relaunch:(BOOL)relaunch
                                           ownerUID:(uid_t)ownerUID
                                           ownerGID:(gid_t)ownerGID
                                   useLaunchctlUser:(BOOL)useLaunchctlUser {
    NSInteger waitLimit = maxWaitTenths > 0 ? maxWaitTenths : 300;
    NSString *backupPath = [targetPath stringByAppendingFormat:@".chimeravm-backup.%d", (int)parentPID];
    NSString *qtTarget = VIMShellSingleQuote(targetPath);
    NSString *qtStaged = VIMShellSingleQuote(stagedAppPath);
    NSString *qtBackup = VIMShellSingleQuote(backupPath);
    NSString *qtCleanup = cleanupDirPath.length ? VIMShellSingleQuote(cleanupDirPath) : @"''";
    NSString *qtSelfScript = selfScriptPath.length ? VIMShellSingleQuote(selfScriptPath) : @"''";

    NSString *chownLine = (useLaunchctlUser && ownerUID != (uid_t)-1)
        ? [NSString stringWithFormat:@"/usr/sbin/chown -R %u:%u \"$TARGET\" >/dev/null 2>&1 || true\n",
            (unsigned int)ownerUID, (unsigned int)ownerGID]
        : @"";

    NSString *relaunchLine = @"";
    if (relaunch) {
        if (useLaunchctlUser && ownerUID != (uid_t)-1) {
            relaunchLine = [NSString stringWithFormat:
                @"sleep 0.2\n"
                 "/bin/launchctl asuser %u /usr/bin/open \"$TARGET\" >/dev/null 2>&1 || "
                 "/bin/launchctl asuser %u /usr/bin/open -n \"$TARGET\" >/dev/null 2>&1 || true\n",
                (unsigned int)ownerUID, (unsigned int)ownerUID];
        } else {
            relaunchLine =
                @"sleep 0.2\n"
                 "/usr/bin/open \"$TARGET\" >/dev/null 2>&1 || "
                 "/usr/bin/open -n \"$TARGET\" >/dev/null 2>&1 || true\n";
        }
    }

    return [NSString stringWithFormat:
        @"#!/bin/sh\n"
         "set -eu\n"
         "PARENT_PID=%d\n"
         "MAX_WAIT=%ld\n"
         "TARGET=%@\n"
         "STAGED=%@\n"
         "BACKUP=%@\n"
         "CLEANUP=%@\n"
         "SELF_SCRIPT=%@\n"
         "i=0\n"
         "while [ \"$i\" -lt \"$MAX_WAIT\" ] && kill -0 \"$PARENT_PID\" 2>/dev/null; do\n"
         "  sleep 0.1\n"
         "  i=$((i + 1))\n"
         "done\n"
         "if kill -0 \"$PARENT_PID\" 2>/dev/null; then\n"
         "  echo \"Timed out waiting for parent PID $PARENT_PID to exit; cleaning up staged update.\" >&2\n"
         "  rm -rf \"$STAGED\" || true\n"
         "  if [ -n \"$CLEANUP\" ]; then rm -rf \"$CLEANUP\" || true; fi\n"
         "  if [ -n \"$SELF_SCRIPT\" ]; then rm -f \"$SELF_SCRIPT\" || true; fi\n"
         "  exit 1\n"
         "fi\n"
         "/usr/bin/xattr -dr com.apple.quarantine \"$STAGED\" >/dev/null 2>&1 || true\n"
         "rm -rf \"$BACKUP\"\n"
         "if [ -e \"$TARGET\" ]; then\n"
         "  mv -f \"$TARGET\" \"$BACKUP\"\n"
         "fi\n"
         "if ! mv -f \"$STAGED\" \"$TARGET\"; then\n"
         "  if ! /usr/bin/ditto \"$STAGED\" \"$TARGET\"; then\n"
         "    rm -rf \"$TARGET\" || true\n"
         "    if [ -e \"$BACKUP\" ] && [ ! -e \"$TARGET\" ]; then\n"
         "      mv -f \"$BACKUP\" \"$TARGET\" || true\n"
         "    fi\n"
         "    if [ -n \"$SELF_SCRIPT\" ]; then rm -f \"$SELF_SCRIPT\" || true; fi\n"
         "    exit 1\n"
         "  fi\n"
         "  rm -rf \"$STAGED\" || true\n"
         "fi\n"
         "rm -rf \"$BACKUP\" || true\n"
         "if [ -n \"$CLEANUP\" ]; then rm -rf \"$CLEANUP\" || true; fi\n"
         "if [ -n \"$SELF_SCRIPT\" ]; then rm -f \"$SELF_SCRIPT\" || true; fi\n"
         "%@"
         "/usr/bin/touch \"$TARGET\" >/dev/null 2>&1 || true\n"
         "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f \"$TARGET\" >/dev/null 2>&1 || true\n"
         "%@",
        (int)parentPID, (long)waitLimit, qtTarget, qtStaged, qtBackup, qtCleanup, qtSelfScript, chownLine, relaunchLine];
}

- (void)showTitle:(NSString *)title detail:(NSString *)detail release:(BOOL)release {
    NSAlert *alert = [NSAlert new];
    alert.messageText = title;
    alert.informativeText = detail;
    if (release) [alert addButtonWithTitle:VIMLocalized(@"updatechecker.view-release", @"View Releases")];
    [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
    VIMPresentAlert(alert, nil, ^(NSModalResponse response) {
        if (response == NSAlertFirstButtonReturn && release) {
            [NSWorkspace.sharedWorkspace openURL:self.activeReleaseHTMLURL ?: VIMUpdateReleasePageURL()];
        }
    });
}

- (BOOL)hasCustomShowTitleOverride {
    return [self methodForSelector:@selector(showTitle:detail:release:)] !=
           [VIMUpdateChecker instanceMethodForSelector:@selector(showTitle:detail:release:)];
}

+ (BOOL)releaseHasZipAsset:(NSDictionary *)release {
    id assets = release[@"assets"];
    if (![assets isKindOfClass:NSArray.class]) return YES;
    for (id item in (NSArray *)assets) {
        if (![item isKindOfClass:NSDictionary.class]) continue;
        NSString *name = [item[@"name"] isKindOfClass:NSString.class] ? item[@"name"] : @"";
        NSString *url = [item[@"browser_download_url"] isKindOfClass:NSString.class] ? item[@"browser_download_url"] : @"";
        if ([name.lowercaseString hasSuffix:@".zip"] && url.length) return YES;
    }
    return NO;
}

+ (nullable NSDictionary *)selectBestReleaseFromPayload:(id)object
                                        allowPrerelease:(BOOL)allowPrerelease
                                      sawPrereleaseOnly:(nullable BOOL *)outSawPrereleaseOnly {
    if (outSawPrereleaseOnly) *outSawPrereleaseOnly = NO;
    if ([object isKindOfClass:NSDictionary.class]) {
        NSDictionary *rel = object;
        if ([rel[@"draft"] boolValue]) return nil;
        if (![self releaseHasZipAsset:rel]) return nil;
        NSString *ver = [self releaseVersion:rel[@"tag_name"] allowPrerelease:YES];
        if (!ver.length) return nil;
        BOOL pre = [rel[@"prerelease"] boolValue];
        if (pre && !allowPrerelease) {
            if (outSawPrereleaseOnly) *outSawPrereleaseOnly = YES;
            return nil;
        }
        return rel;
    }
    if ([object isKindOfClass:NSArray.class]) {
        NSDictionary *bestAny = nil;
        NSString *bestAnyVer = nil;
        NSDictionary *bestStable = nil;
        NSString *bestStableVer = nil;
        NSDictionary *bestPromoted = nil;
        NSString *bestPromotedVer = nil;
        BOOL sawEligiblePrerelease = NO;

        for (id item in (NSArray *)object) {
            if (![item isKindOfClass:NSDictionary.class]) continue;
            NSDictionary *rel = item;
            if ([rel[@"draft"] boolValue]) continue;
            if (![self releaseHasZipAsset:rel]) continue;
            NSString *ver = [self releaseVersion:rel[@"tag_name"] allowPrerelease:YES];
            if (!ver.length) continue;

            BOOL ghPre = [rel[@"prerelease"] boolValue];
            BOOL tagPre = [self isPrereleaseVersion:ver];
            if (allowPrerelease) {
                if (!bestAnyVer || [self compareVersion:ver toVersion:bestAnyVer] == NSOrderedDescending) {
                    bestAny = rel;
                    bestAnyVer = ver;
                }
            } else {
                if (ghPre) {
                    sawEligiblePrerelease = YES;
                    continue;
                }
                if (!tagPre) {
                    if (!bestStableVer || [self compareVersion:ver toVersion:bestStableVer] == NSOrderedDescending) {
                        bestStable = rel;
                        bestStableVer = ver;
                    }
                } else {
                    if (!bestPromotedVer || [self compareVersion:ver toVersion:bestPromotedVer] == NSOrderedDescending) {
                        bestPromoted = rel;
                        bestPromotedVer = ver;
                    }
                }
            }
        }

        if (allowPrerelease) return bestAny;
        if (bestStable) return bestStable;
        if (bestPromoted) return bestPromoted;
        if (sawEligiblePrerelease && outSawPrereleaseOnly) *outSawPrereleaseOnly = YES;
        return nil;
    }
    return nil;
}

+ (nullable NSDictionary *)selectBestReleaseFromPayload:(id)object allowPrerelease:(BOOL)allowPrerelease {
    return [self selectBestReleaseFromPayload:object allowPrerelease:allowPrerelease sawPrereleaseOnly:NULL];
}

- (BOOL)hasVerifiedReadyUpdateForVersion:(nullable NSString *)version {
    if (!version.length || ![self.readyUpdateVersion isEqualToString:version]) return NO;
    if (!self.readyUpdateAppURL.path.length) return NO;
    return [NSFileManager.defaultManager fileExistsAtPath:self.readyUpdateAppURL.path];
}

- (void)clearReadyUpdateStateAndRemoveFiles:(BOOL)removeFiles {
    if (removeFiles && self.readyUpdateCacheDir) {
        [NSFileManager.defaultManager removeItemAtURL:self.readyUpdateCacheDir error:nil];
    }
    self.readyUpdateVersion = nil;
    self.readyUpdateAppURL = nil;
    self.readyUpdateCacheDir = nil;
}

- (void)refreshStatusForChannelChange {
    NSAssert(NSThread.isMainThread, @"Update state belongs to the main thread");
    self.channelRefreshRequested = YES;
    [self checkManually:NO];
}

- (void)checkManually:(BOOL)manual {
    NSAssert(NSThread.isMainThread, @"Update state belongs to the main thread");
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    BOOL channelRefresh = self.channelRefreshRequested;
    self.channelRefreshRequested = NO;

    if (self.downloading) {
        if (manual) {
            if (self.backgroundDownload && self.activeRelease && self.activeVersion.length) {
                self.backgroundDownload = NO;
                [self presentActiveDownloadInWindow];
            } else if (self.updateWindow) {
                [self.updateWindow makeKeyAndOrderFront:nil];
                [NSApp activateIgnoringOtherApps:YES];
            }
        }
        return;
    }

    if (self.checking) {
        self.manualRequested |= manual;
        return;
    }
    if (!manual && !channelRefresh) {
        if (![defaults boolForKey:@"VIMAutomaticUpdateChecks"]) return;
        NSDate *last = [defaults objectForKey:@"VIMLastUpdateAttempt"];
        if ([last isKindOfClass:NSDate.class] && -last.timeIntervalSinceNow < 86400) return;
    }

    BOOL allowPrerelease = [VIMUpdateChecker effectiveIncludePrerelease];
    NSURL *apiURL = VIMUpdateAPIURL();

    self.checking = YES;
    self.manualRequested = manual;
    [self publishResult:VIMLocalized(@"updatechecker.checking-for-updates", @"Checking for updates…")];
    if (!channelRefresh) {
        [defaults setObject:NSDate.date forKey:@"VIMLastUpdateAttempt"];
    }

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:apiURL
        cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:20];
    [request setValue:@"application/vnd.github+json" forHTTPHeaderField:@"Accept"];
    [request setValue:VIMGitHubAPIVersion forHTTPHeaderField:@"X-GitHub-Api-Version"];
    [request setValue:@"ChimeraVM-UpdateChecker" forHTTPHeaderField:@"User-Agent"];

    NSString *cachedURL = [defaults stringForKey:VIMUpdateDefaultsCachedURLKey];
    NSString *etag = [defaults stringForKey:VIMUpdateDefaultsETagKey];
    NSData *cachedBody = [defaults dataForKey:VIMUpdateDefaultsCachedBodyKey];
    if ([cachedURL isEqualToString:apiURL.absoluteString] && etag.length && cachedBody.length) {
        [request setValue:etag forHTTPHeaderField:@"If-None-Match"];
    }

    [[[NSURLSession sharedSession] dataTaskWithRequest:request completionHandler:
        ^(NSData *data, NSURLResponse *response, NSError *error) {
        NSHTTPURLResponse *http = [response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)response : nil;
        NSInteger status = http ? http.statusCode : 0;

        NSData *payloadData = data;
        if (status == 304 && cachedBody.length) {
            payloadData = cachedBody;
            status = 200;
        } else if (status == 200 && data.length && data.length <= 2 * 1024 * 1024) {
            NSString *newETag = http.allHeaderFields[@"ETag"] ?: http.allHeaderFields[@"Etag"];
            if (newETag.length) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [defaults setObject:apiURL.absoluteString forKey:VIMUpdateDefaultsCachedURLKey];
                    [defaults setObject:newETag forKey:VIMUpdateDefaultsETagKey];
                    [defaults setObject:data forKey:VIMUpdateDefaultsCachedBodyKey];
                });
            }
        }

        id object = payloadData.length && payloadData.length <= 2 * 1024 * 1024
            ? [NSJSONSerialization JSONObjectWithData:payloadData options:0 error:nil]
            : nil;
        BOOL sawPrereleaseOnly = NO;
        NSDictionary *release = [VIMUpdateChecker selectBestReleaseFromPayload:object
                                                               allowPrerelease:allowPrerelease
                                                             sawPrereleaseOnly:&sawPrereleaseOnly];
        NSString *version = release ? [VIMUpdateChecker releaseVersion:release[@"tag_name"] allowPrerelease:YES] : nil;

        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL interactive = self.manualRequested;
            self.checking = NO;
            self.manualRequested = NO;

            NSString *failure = nil;
            NSString *failureTitle = VIMLocalized(@"updatechecker.unable-to-check-for-updates", @"Unable to Check for Updates");
            if (error) {
                failure = error.localizedDescription;
            } else if (status == 404) {
                failure = VIMLocalized(@"updatechecker.github-has-no-accessible-published-release-for-this-project-yet", @"GitHub has no accessible published release for this project yet.");
            } else if (status == 403 || status == 429) {
                failure = VIMLocalized(@"updatechecker.github-temporarily-limited-update-checks-please-try-again-later", @"GitHub temporarily limited update checks. Please try again later.");
            } else if (status != 200) {
                failure = [NSString stringWithFormat:VIMLocalized(@"updatechecker.github-returned-http-ld-please-try-again-later", @"GitHub returned HTTP %ld. Please try again later."), (long)status];
            } else if ((!version || !release) && sawPrereleaseOnly && !allowPrerelease) {
                failureTitle = VIMLocalized(@"updatechecker.no-stable-release-title", @"No Stable Release Available");
                failure = VIMLocalized(@"updatechecker.no-stable-release-yet", @"No stable release is available yet. Enable pre-release updates in Settings to receive Beta/Alpha builds.");
            } else if (!version || !release) {
                failure = VIMLocalized(@"updatechecker.the-latest-release-has-an-unsupported-version-format-you-can", @"The latest release has an unsupported version format. You can check the project’s Releases page.");
            }

            NSString *current = [VIMUpdateChecker currentInstalledVersion];
            if (!failure && !current.length) {
                failure = VIMLocalized(@"updatechecker.this-development-build-has-no-comparable-release-version", @"This development build has no comparable release version.");
            }
            if (failure) {
                [self publishResult:failure];
                if (interactive) {
                    [self showTitle:failureTitle detail:failure release:YES];
                }
                return;
            }

            if ([VIMUpdateChecker compareVersion:version toVersion:current] == NSOrderedDescending) {
                BOOL alreadyReady = [self hasVerifiedReadyUpdateForVersion:version];
                if (alreadyReady) {
                    [self publishResult:[NSString stringWithFormat:VIMLocalized(@"updatechecker.ready-to-install-status", @"Version %@ is downloaded and ready to install."), version]];
                } else {
                    [self publishResult:[NSString stringWithFormat:VIMLocalized(@"updatechecker.version-is-available-choose-check-now-to-view-the-release", @"Version %@ is available. Choose Check Now to view the release."), version]];
                }

                if (!interactive) {
                    NSString *skipped = [defaults stringForKey:VIMUpdateDefaultsSkippedKey];
                    if ([skipped isEqualToString:version]) return;
                    if ([[defaults stringForKey:@"VIMAnnouncedRelease"] isEqualToString:version]) return;

                    if (!alreadyReady &&
                        [VIMUpdateChecker automaticDownloadEnabled] &&
                        ![self hasCustomShowTitleOverride] &&
                        !self.downloading &&
                        [self canReplaceCurrentBundleInPlace:NULL outNeedsAdmin:NULL]) {
                        self.activeRelease = release;
                        self.activeVersion = version;
                        self.activeCurrentVersion = current;
                        [self parseAssetsFromRelease:release];
                        if (self.activeZipDownloadURL && (self.activeManifestURL || self.activeSumsURL)) {
                            self.backgroundDownload = YES;
                            [self startMetadataFetchForDownload];
                            return;
                        }
                    }
                }

                [defaults setObject:version forKey:@"VIMAnnouncedRelease"];

                if ([self hasCustomShowTitleOverride]) {
                    NSString *detail = [NSString stringWithFormat:
                        VIMLocalized(@"updatechecker.virtual-intel-mac-is-available-you-re-using", @"ChimeraVM %@ is available. You’re using %@."),
                        version, current];
                    [self showTitle:VIMLocalized(@"updatechecker.a-new-version-is-available", @"A New Version Is Available")
                             detail:detail
                            release:YES];
                } else {
                    [self presentUpdateWindowForRelease:release version:version currentVersion:current];
                }
            } else {
                self.activeReleaseHTMLURL = [release[@"html_url"] isKindOfClass:NSString.class]
                    ? [NSURL URLWithString:release[@"html_url"]]
                    : VIMUpdateReleasePageURL();
                [self publishResult:[NSString stringWithFormat:VIMLocalized(@"updatechecker.you-re-up-to-date", @"You’re up to date (%@)."), current]];
                if (interactive) {
                    [self showTitle:VIMLocalized(@"updatechecker.you-re-up-to-date-2", @"You’re Up to Date")
                             detail:[NSString stringWithFormat:
                                 VIMLocalized(@"updatechecker.you-re-using-virtual-intel-mac-no-newer-stable-release", @"You’re using ChimeraVM %@."),
                                 current]
                            release:YES];
                }
            }
        });
    }] resume];
}

- (void)publishResult:(NSString *)result {
    [NSUserDefaults.standardUserDefaults setObject:result forKey:@"VIMLastUpdateResult"];
    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMUpdateResultChanged" object:self];
}

#pragma mark - Release Metadata & Dedicated Update Window

- (void)parseAssetsFromRelease:(NSDictionary *)release {
    self.activeZipDownloadURL = nil;
    self.activeManifestURL = nil;
    self.activeSumsURL = nil;
    self.activeZipAssetName = @"ChimeraVM.zip";
    self.activeZipExpectedSize = 0;

    NSString *htmlStr = [release[@"html_url"] isKindOfClass:NSString.class] ? release[@"html_url"] : nil;
    self.activeReleaseHTMLURL = htmlStr.length ? [NSURL URLWithString:htmlStr] : VIMUpdateReleasePageURL();

    NSArray *assets = [release[@"assets"] isKindOfClass:NSArray.class] ? release[@"assets"] : @[];
    for (id item in assets) {
        if (![item isKindOfClass:NSDictionary.class]) continue;
        NSString *name = [item[@"name"] isKindOfClass:NSString.class] ? item[@"name"] : @"";
        NSString *urlStr = [item[@"browser_download_url"] isKindOfClass:NSString.class] ? item[@"browser_download_url"] : nil;
        NSURL *url = urlStr.length ? [NSURL URLWithString:urlStr] : nil;
        if (!url) continue;
        if ([name isEqualToString:@"ChimeraVM.zip"] || (!self.activeZipDownloadURL && [name.lowercaseString hasSuffix:@".zip"])) {
            self.activeZipDownloadURL = url;
            self.activeZipAssetName = name;
            self.activeZipExpectedSize = [item[@"size"] longLongValue];
        } else if ([name isEqualToString:@"release-manifest.json"]) {
            self.activeManifestURL = url;
        } else if ([name isEqualToString:@"SHA256SUMS"]) {
            self.activeSumsURL = url;
        }
    }
}

- (void)buildUpdateWindowIfNeeded {
    if (self.updateWindow) return;

    NSWindow *w = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 520, 400)
                                              styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    w.title = VIMLocalized(@"updatechecker.software-update", @"Software Update");
    w.releasedWhenClosed = NO;
    w.delegate = self;

    NSView *root = w.contentView;
    NSImageView *icon = [NSImageView imageViewWithImage:NSApp.applicationIconImage ?: [NSImage imageWithSystemSymbolName:@"arrow.down.circle" accessibilityDescription:nil]];
    icon.translatesAutoresizingMaskIntoConstraints = NO;
    [icon.widthAnchor constraintEqualToConstant:56].active = YES;
    [icon.heightAnchor constraintEqualToConstant:56].active = YES;

    self.windowHeadline = [NSTextField labelWithString:@""];
    self.windowHeadline.font = [NSFont boldSystemFontOfSize:14];
    self.windowSubhead = [NSTextField wrappingLabelWithString:@""];
    self.windowSubhead.textColor = NSColor.secondaryLabelColor;

    NSStackView *headerText = [NSStackView stackViewWithViews:@[self.windowHeadline, self.windowSubhead]];
    headerText.orientation = NSUserInterfaceLayoutOrientationVertical;
    headerText.alignment = NSLayoutAttributeLeading;
    headerText.spacing = 4;

    NSStackView *header = [NSStackView stackViewWithViews:@[icon, headerText]];
    header.alignment = NSLayoutAttributeCenterY;
    header.spacing = 14;
    header.translatesAutoresizingMaskIntoConstraints = NO;

    NSScrollView *scroll = [NSScrollView new];
    scroll.borderType = NSBezelBorder;
    scroll.hasVerticalScroller = YES;
    scroll.autohidesScrollers = YES;
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll.heightAnchor constraintGreaterThanOrEqualToConstant:170].active = YES;

    NSTextView *tv = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, 460, 170)];
    tv.editable = NO;
    tv.selectable = YES;
    tv.font = [NSFont systemFontOfSize:12];
    tv.textContainerInset = NSMakeSize(8, 8);
    tv.autoresizingMask = NSViewWidthSizable;
    scroll.documentView = tv;
    self.releaseNotesView = tv;

    self.progressBar = [NSProgressIndicator new];
    self.progressBar.indeterminate = NO;
    self.progressBar.minValue = 0;
    self.progressBar.maxValue = 1;
    self.progressBar.doubleValue = 0;
    self.progressBar.hidden = YES;

    self.windowStatusLabel = [NSTextField wrappingLabelWithString:@""];
    self.windowStatusLabel.font = [NSFont systemFontOfSize:11];
    self.windowStatusLabel.textColor = NSColor.secondaryLabelColor;
    self.windowStatusLabel.hidden = YES;

    self.skipButton = [NSButton buttonWithTitle:VIMLocalized(@"updatechecker.skip-this-version", @"Skip This Version") target:self action:@selector(skipActiveRelease:)];
    self.viewWebButton = [NSButton buttonWithTitle:VIMLocalized(@"updatechecker.view-on-github", @"View on GitHub") target:self action:@selector(openActiveReleaseInBrowser:)];
    self.laterButton = [NSButton buttonWithTitle:VIMLocalized(@"updatechecker.remind-me-later", @"Remind Me Later") target:self action:@selector(dismissUpdateWindow:)];
    self.installButton = [NSButton buttonWithTitle:VIMLocalized(@"updatechecker.download-and-install", @"Download and Install") target:self action:@selector(beginDownloadOrCancel:)];
    self.installButton.keyEquivalent = @"\r";

    NSView *spacer = [NSView new];
    [spacer setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSStackView *buttons = [NSStackView stackViewWithViews:@[self.skipButton, self.viewWebButton, spacer, self.laterButton, self.installButton]];
    buttons.spacing = 8;

    NSStackView *col = [NSStackView stackViewWithViews:@[header, scroll, self.progressBar, self.windowStatusLabel, buttons]];
    col.orientation = NSUserInterfaceLayoutOrientationVertical;
    col.alignment = NSLayoutAttributeLeading;
    col.spacing = 12;
    col.translatesAutoresizingMaskIntoConstraints = NO;
    [root addSubview:col];

    [NSLayoutConstraint activateConstraints:@[
        [col.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:20],
        [col.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-20],
        [col.topAnchor constraintEqualToAnchor:root.topAnchor constant:20],
        [col.bottomAnchor constraintEqualToAnchor:root.bottomAnchor constant:-18],
        [header.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [scroll.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [self.progressBar.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [self.windowStatusLabel.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [buttons.widthAnchor constraintEqualToAnchor:col.widthAnchor],
    ]];

    self.updateWindow = w;
}

- (void)populateUpdateWindowContentForRelease:(NSDictionary *)release version:(NSString *)version currentVersion:(NSString *)current {
    [self buildUpdateWindowIfNeeded];
    self.windowHeadline.stringValue = [NSString stringWithFormat:
        VIMLocalized(@"updatechecker.new-version-heading", @"A new version of ChimeraVM (%@) is available!"), version];
    NSString *sizeStr = self.activeZipExpectedSize > 0
        ? [NSByteCountFormatter stringFromByteCount:self.activeZipExpectedSize countStyle:NSByteCountFormatterCountStyleFile]
        : VIMLocalized(@"updatechecker.unknown-size", @"Unknown size");
    self.windowSubhead.stringValue = [NSString stringWithFormat:
        VIMLocalized(@"updatechecker.version-comparison-subhead", @"You currently have %@ installed. Download size: %@."),
        current, sizeStr];

    NSString *notes = [release[@"body"] isKindOfClass:NSString.class] && [release[@"body"] length]
        ? release[@"body"]
        : VIMLocalized(@"updatechecker.no-release-notes", @"No release notes were provided for this version.");
    self.releaseNotesView.string = notes;
}

- (void)presentActiveDownloadInWindow {
    if (!self.activeRelease || !self.activeVersion.length) return;
    [self populateUpdateWindowContentForRelease:self.activeRelease
                                        version:self.activeVersion
                                 currentVersion:self.activeCurrentVersion ?: [VIMUpdateChecker currentInstalledVersion]];
    self.installButton.enabled = NO;
    self.skipButton.enabled = NO;
    self.laterButton.enabled = YES;
    self.laterButton.title = VIMLocalized(@"common.cancel", @"Cancel");
    self.progressBar.hidden = NO;
    self.windowStatusLabel.hidden = NO;
    if (!self.windowStatusLabel.stringValue.length) {
        self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.downloading", @"Downloading update…");
    }
    [self.updateWindow center];
    [self.updateWindow makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)presentUpdateWindowForRelease:(NSDictionary *)release version:(NSString *)version currentVersion:(NSString *)current {
    self.activeRelease = release;
    self.activeVersion = version;
    self.activeCurrentVersion = current;
    [self parseAssetsFromRelease:release];
    [self populateUpdateWindowContentForRelease:release version:version currentVersion:current];

    BOOL ready = [self hasVerifiedReadyUpdateForVersion:version];
    BOOL canDirectInstall = ready || ((self.activeZipDownloadURL != nil) && (self.activeManifestURL != nil || self.activeSumsURL != nil));
    if (ready) {
        self.installButton.title = VIMLocalized(@"updatechecker.restart-and-install", @"Restart and Install");
        self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.ready-to-install-window", @"Downloaded and verified. Ready to install.");
        self.windowStatusLabel.hidden = NO;
    } else {
        self.installButton.title = canDirectInstall
            ? VIMLocalized(@"updatechecker.download-and-install", @"Download and Install")
            : VIMLocalized(@"updatechecker.view-release", @"View Releases");
        self.windowStatusLabel.hidden = YES;
        self.windowStatusLabel.stringValue = @"";
    }
    self.installButton.enabled = YES;
    self.skipButton.enabled = YES;
    self.laterButton.enabled = YES;
    self.laterButton.title = VIMLocalized(@"updatechecker.remind-me-later", @"Remind Me Later");
    self.progressBar.hidden = YES;
    self.progressBar.doubleValue = 0;

    [self.updateWindow center];
    [self.updateWindow makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)skipActiveRelease:(id)sender {
    if (self.activeVersion.length) {
        [NSUserDefaults.standardUserDefaults setObject:self.activeVersion forKey:VIMUpdateDefaultsSkippedKey];
    }
    [self.updateWindow close];
}

- (void)openActiveReleaseInBrowser:(id)sender {
    [NSWorkspace.sharedWorkspace openURL:self.activeReleaseHTMLURL ?: VIMUpdateReleasePageURL()];
}

- (void)dismissUpdateWindow:(id)sender {
    if (self.downloading) {
        [self cancelActiveDownload];
        return;
    }
    [self.updateWindow close];
}

- (void)cancelActiveDownload {
    [self.downloadTask cancel];
    self.downloadTask = nil;
    self.downloading = NO;
    self.backgroundDownload = NO;
    [self.vmShutdownTimer invalidate];
    self.vmShutdownTimer = nil;
    self.progressBar.hidden = YES;
    self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.download-cancelled", @"Update cancelled.");
    self.windowStatusLabel.hidden = NO;
    self.installButton.title = [self hasVerifiedReadyUpdateForVersion:self.activeVersion]
        ? VIMLocalized(@"updatechecker.restart-and-install", @"Restart and Install")
        : VIMLocalized(@"updatechecker.download-and-install", @"Download and Install");
    self.installButton.enabled = YES;
    self.skipButton.enabled = YES;
    self.laterButton.title = VIMLocalized(@"updatechecker.remind-me-later", @"Remind Me Later");
}

- (void)beginDownloadOrCancel:(id)sender {
    if (self.downloading) return;

    if ([self hasVerifiedReadyUpdateForVersion:self.activeVersion]) {
        self.backgroundDownload = NO;
        self.installButton.enabled = NO;
        self.skipButton.enabled = NO;
        [self prepareAtomicInstallForVerifiedApp:self.readyUpdateAppURL cacheDir:self.readyUpdateCacheDir];
        return;
    }

    if (!self.activeZipDownloadURL || (!self.activeManifestURL && !self.activeSumsURL)) {
        [self openActiveReleaseInBrowser:nil];
        [self.updateWindow close];
        return;
    }

    self.backgroundDownload = NO;
    [self startMetadataFetchForDownload];
}

- (void)startMetadataFetchForDownload {
    self.downloading = YES;
    if (!self.backgroundDownload) {
        self.installButton.enabled = NO;
        self.skipButton.enabled = NO;
        self.laterButton.title = VIMLocalized(@"common.cancel", @"Cancel");
        self.progressBar.indeterminate = YES;
        [self.progressBar startAnimation:nil];
        self.progressBar.hidden = NO;
        self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.preparing-download", @"Fetching release manifest & checksums…");
        self.windowStatusLabel.hidden = NO;
    }

    NSURL *metaURL = self.activeManifestURL ?: self.activeSumsURL;
    BOOL usingManifest = (self.activeManifestURL != nil);
    NSURL *sumsFallbackURL = self.activeSumsURL;

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:metaURL cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:20];
    [req setValue:@"ChimeraVM-UpdateChecker" forHTTPHeaderField:@"User-Agent"];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.downloading) return;
            NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
            if (err || code != 200 || !data.length) {
                if (usingManifest && sumsFallbackURL) {
                    self.activeManifestURL = nil;
                    self.downloading = NO;
                    [self startMetadataFetchForDownload];
                    return;
                }
                [self failDownloadWithMessage:err.localizedDescription ?: VIMLocalized(@"updatechecker.metadata-download-failed", @"Could not download release verification metadata.")];
                return;
            }

            NSString *expectedSHA = nil;
            NSString *expectedSig = nil;
            long long manifestSize = self.activeZipExpectedSize;

            if (usingManifest) {
                NSDictionary *manifest = [VIMUpdateChecker parseReleaseManifestData:data expectedTag:self.activeRelease[@"tag_name"]];
                if (!manifest) {
                    [self failDownloadWithMessage:VIMLocalized(@"updatechecker.invalid-manifest", @"Release manifest failed validation.")];
                    return;
                }
                NSString *minMacOS = [manifest[@"min_macos"] isKindOfClass:NSString.class] ? manifest[@"min_macos"] : nil;
                if (![VIMUpdateChecker hostMeetsMinimumMacOS:minMacOS]) {
                    [self failDownloadWithMessage:[NSString stringWithFormat:
                        VIMLocalized(@"updatechecker.requires-newer-macos", @"ChimeraVM %@ requires macOS %@ or later."),
                        self.activeVersion ?: @"", minMacOS ?: @""]];
                    return;
                }
                NSDictionary *asset = manifest[@"asset"];
                expectedSHA = [asset[@"sha256"] lowercaseString];
                expectedSig = [asset[@"sig_ecdsa_p256"] isKindOfClass:NSString.class] ? asset[@"sig_ecdsa_p256"] : nil;
                if ([asset[@"size"] isKindOfClass:NSNumber.class]) manifestSize = [asset[@"size"] longLongValue];
            } else {
                NSString *sumsText = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
                expectedSHA = [VIMUpdateChecker parseSHA256ForAsset:self.activeZipAssetName fromSumsText:sumsText];
                if (!expectedSHA.length) {
                    [self failDownloadWithMessage:VIMLocalized(@"updatechecker.missing-checksum", @"SHA256SUMS did not contain a checksum for the update archive.")];
                    return;
                }
            }

            [self startArchiveDownloadWithExpectedSHA:expectedSHA expectedSize:manifestSize expectedSig:expectedSig];
        });
    }] resume];
}

- (void)startArchiveDownloadWithExpectedSHA:(NSString *)expectedSHA expectedSize:(long long)expectedSize expectedSig:(nullable NSString *)expectedSig {
    if (!self.downloadSession) {
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration defaultSessionConfiguration];
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        self.downloadSession = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:NSOperationQueue.mainQueue];
    }

    if (!self.backgroundDownload) {
        self.progressBar.indeterminate = NO;
        [self.progressBar stopAnimation:nil];
        self.progressBar.doubleValue = 0;
        self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.downloading", @"Downloading update…");
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:self.activeZipDownloadURL cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:300];
    [req setValue:@"ChimeraVM-UpdateChecker" forHTTPHeaderField:@"User-Agent"];

    self.activeExpectedSHA = expectedSHA;
    self.activeExpectedManifestSize = expectedSize;
    self.activeExpectedSig = expectedSig;

    self.downloadTask = [self.downloadSession downloadTaskWithRequest:req];
    [self.downloadTask resume];
}

- (void)failDownloadWithMessage:(NSString *)message {
    BOOL wasBackground = self.backgroundDownload;
    self.downloading = NO;
    self.backgroundDownload = NO;
    self.downloadTask = nil;
    if (wasBackground) return;

    self.progressBar.indeterminate = NO;
    [self.progressBar stopAnimation:nil];
    self.progressBar.hidden = YES;
    self.windowStatusLabel.stringValue = message ?: @"";
    self.windowStatusLabel.hidden = NO;
    self.installButton.title = [self hasVerifiedReadyUpdateForVersion:self.activeVersion]
        ? VIMLocalized(@"updatechecker.restart-and-install", @"Restart and Install")
        : VIMLocalized(@"updatechecker.download-and-install", @"Download and Install");
    self.installButton.enabled = YES;
    self.skipButton.enabled = YES;
    self.laterButton.title = VIMLocalized(@"updatechecker.remind-me-later", @"Remind Me Later");

    NSAlert *alert = [NSAlert new];
    alert.messageText = VIMLocalized(@"updatechecker.unable-to-install-update", @"Unable to Install Update");
    alert.informativeText = message ?: @"";
    [alert addButtonWithTitle:VIMLocalized(@"updatechecker.view-release", @"View Releases")];
    [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
    VIMPresentAlert(alert, self.updateWindow, ^(NSModalResponse response) {
        if (response == NSAlertFirstButtonReturn) [self openActiveReleaseInBrowser:nil];
    });
}

#pragma mark - NSURLSessionDownloadDelegate

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    int64_t expected = totalBytesExpectedToWrite > 0 ? totalBytesExpectedToWrite : self.activeZipExpectedSize;
    if (expected > 0) {
        self.progressBar.indeterminate = NO;
        self.progressBar.doubleValue = MIN(1.0, (double)totalBytesWritten / (double)expected);
        NSString *doneStr = [NSByteCountFormatter stringFromByteCount:totalBytesWritten countStyle:NSByteCountFormatterCountStyleFile];
        NSString *totStr = [NSByteCountFormatter stringFromByteCount:expected countStyle:NSByteCountFormatterCountStyleFile];
        self.windowStatusLabel.stringValue = [NSString stringWithFormat:@"%@ (%@ / %@)",
            VIMLocalized(@"updatechecker.downloading", @"Downloading update…"), doneStr, totStr];
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    if (error && self.downloading) {
        if (error.code == NSURLErrorCancelled) return;
        [self failDownloadWithMessage:error.localizedDescription];
    }
}

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didFinishDownloadingToURL:(NSURL *)location {
    NSString *expectedSHA = self.activeExpectedSHA ?: @"";
    long long expectedSize = self.activeExpectedManifestSize;
    NSString *expectedSig = self.activeExpectedSig.length ? self.activeExpectedSig : nil;

    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *caches = [fm URLsForDirectory:NSCachesDirectory inDomains:NSUserDomainMask].firstObject;
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier ?: @"com.aotianneo.chimeravm";
    NSURL *cacheDir = [[caches URLByAppendingPathComponent:bundleID isDirectory:YES] URLByAppendingPathComponent:[@"Updates/" stringByAppendingString:self.activeVersion ?: @"latest"] isDirectory:YES];
    [fm removeItemAtURL:cacheDir error:nil];
    NSError *dirErr = nil;
    if (![fm createDirectoryAtURL:cacheDir withIntermediateDirectories:YES attributes:nil error:&dirErr]) {
        [self failDownloadWithMessage:dirErr.localizedDescription];
        return;
    }

    NSURL *zipFile = [cacheDir URLByAppendingPathComponent:self.activeZipAssetName ?: @"ChimeraVM.zip"];
    NSError *moveErr = nil;
    if (![fm moveItemAtURL:location toURL:zipFile error:&moveErr]) {
        [self failDownloadWithMessage:moveErr.localizedDescription];
        return;
    }

    if (!self.backgroundDownload) {
        self.progressBar.indeterminate = YES;
        [self.progressBar startAnimation:nil];
        self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.verifying", @"Verifying archive integrity & signature…");
    }

    NSString *versionCopy = self.activeVersion;
    NSString *currentCopy = self.activeCurrentVersion;
    NSDictionary *releaseCopy = self.activeRelease;
    NSString *currentTeamID = [VIMUpdateChecker codeSigningTeamIDForBundleAtPath:NSBundle.mainBundle.bundlePath];
    NSString *pubKeySPKI = [NSBundle.mainBundle objectForInfoDictionaryKey:@"VIMUpdatePublicKeySPKI"];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *verifyErr = nil;
        NSString *actualSHA = [VIMUpdateChecker sha256HexForFileAtURL:zipFile error:&verifyErr];
        if (!actualSHA || ![actualSHA isEqualToString:expectedSHA]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [fm removeItemAtURL:cacheDir error:nil];
                [self failDownloadWithMessage:verifyErr.localizedDescription ?: VIMLocalized(@"updatechecker.checksum-mismatch", @"Downloaded archive failed SHA-256 checksum verification.")];
            });
            return;
        }

        if ([pubKeySPKI isKindOfClass:NSString.class] && [pubKeySPKI length]) {
            if (!expectedSig.length) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [fm removeItemAtURL:cacheDir error:nil];
                    [self failDownloadWithMessage:VIMLocalized(@"updatechecker.signature-missing", @"Release manifest is missing required cryptographic signature.")];
                });
                return;
            }
            NSDictionary *zipAttrs = [fm attributesOfItemAtPath:zipFile.path error:nil];
            unsigned long long actualSize = [zipAttrs[NSFileSize] unsignedLongLongValue];
            if (expectedSize > 0 && (long long)actualSize != expectedSize) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [fm removeItemAtURL:cacheDir error:nil];
                    [self failDownloadWithMessage:VIMLocalized(@"updatechecker.size-mismatch", @"Downloaded archive size does not match manifest.")];
                });
                return;
            }
            // This prefix is part of the signed v1 manifest, independent of
            // the app's display name. Bundle ID and team are checked separately.
            NSString *canonical = [NSString stringWithFormat:@"VirtualAeroGlass-Update-v1\n%@\n%@\n%llu", versionCopy, actualSHA, actualSize];
            BOOL sigOK = [VIMUpdateChecker verifyECDSAP256SignatureBase64:expectedSig
                                                              forMessage:[canonical dataUsingEncoding:NSUTF8StringEncoding]
                                                         publicKeyBase64:pubKeySPKI];
            if (!sigOK) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [fm removeItemAtURL:cacheDir error:nil];
                    [self failDownloadWithMessage:VIMLocalized(@"updatechecker.signature-invalid", @"Update rejected: cryptographic signature verification failed.")];
                });
                return;
            }
        }

        NSURL *extractDir = [cacheDir URLByAppendingPathComponent:@"Extracted" isDirectory:YES];
        [fm createDirectoryAtURL:extractDir withIntermediateDirectories:YES attributes:nil error:nil];
        NSTask *ditto = [NSTask new];
        ditto.executableURL = [NSURL fileURLWithPath:@"/usr/bin/ditto"];
        ditto.arguments = @[@"-x", @"-k", zipFile.path, extractDir.path];
        if (![ditto launchAndReturnError:&verifyErr]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [fm removeItemAtURL:cacheDir error:nil];
                [self failDownloadWithMessage:verifyErr.localizedDescription ?: VIMLocalized(@"updatechecker.extract-failed", @"Could not extract the downloaded update.")];
            });
            return;
        }
        [ditto waitUntilExit];
        if (ditto.terminationStatus != 0) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [fm removeItemAtURL:cacheDir error:nil];
                [self failDownloadWithMessage:VIMLocalized(@"updatechecker.extract-failed", @"Could not extract the downloaded update.")];
            });
            return;
        }

        NSURL *foundApp = nil;
        NSDirectoryEnumerator *en = [fm enumeratorAtURL:extractDir
                               includingPropertiesForKeys:@[NSURLIsDirectoryKey]
                                                  options:NSDirectoryEnumerationSkipsPackageDescendants
                                             errorHandler:nil];
        for (NSURL *item in en) {
            if ([item.pathExtension isEqualToString:@"app"]) {
                foundApp = item;
                break;
            }
        }
        if (!foundApp || ![VIMUpdateChecker validateExtractedAppAtURL:foundApp
                                                     expectedBundleID:bundleID
                                                      expectedVersion:versionCopy
                                                       currentVersion:currentCopy
                                                        currentTeamID:currentTeamID
                                                                error:&verifyErr]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [fm removeItemAtURL:cacheDir error:nil];
                [self failDownloadWithMessage:verifyErr.localizedDescription ?: VIMLocalized(@"updatechecker.invalid-downloaded-app", @"The downloaded update does not contain a valid application bundle.")];
            });
            return;
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            self.readyUpdateVersion = versionCopy;
            self.readyUpdateAppURL = foundApp;
            self.readyUpdateCacheDir = cacheDir;

            if (self.backgroundDownload) {
                self.downloading = NO;
                self.backgroundDownload = NO;
                self.downloadTask = nil;
                [self publishResult:[NSString stringWithFormat:VIMLocalized(@"updatechecker.ready-to-install-status", @"Version %@ is downloaded and ready to install."), versionCopy]];
                [NSUserDefaults.standardUserDefaults setObject:versionCopy forKey:@"VIMAnnouncedRelease"];
                if (releaseCopy) {
                    [self presentUpdateWindowForRelease:releaseCopy
                                                version:versionCopy
                                         currentVersion:currentCopy ?: [VIMUpdateChecker currentInstalledVersion]];
                }
                return;
            }

            [self prepareAtomicInstallForVerifiedApp:foundApp cacheDir:cacheDir];
        });
    });
}

#pragma mark - Safe Atomic Replacement

- (void)prepareAtomicInstallForVerifiedApp:(NSURL *)verifiedApp cacheDir:(NSURL *)cacheDir {
    self.downloading = NO;
    self.backgroundDownload = NO;
    self.downloadTask = nil;
    self.progressBar.indeterminate = NO;
    [self.progressBar stopAnimation:nil];

    if (self.hasActiveMaintenance && self.hasActiveMaintenance()) {
        [self failDownloadWithMessage:VIMLocalized(@"updatechecker.maintenance-active", @"Wait for disk maintenance, snapshot, or VM creation operations to finish before installing.")];
        return;
    }

    if (self.hasRunningMachines && self.hasRunningMachines()) {
        NSArray<NSString *> *names = self.runningMachineNames ? self.runningMachineNames() : @[];
        NSAlert *alert = [NSAlert new];
        alert.messageText = VIMLocalized(@"updatechecker.running-vms-title", @"Shut Down Running Virtual Machines?");
        alert.informativeText = [NSString stringWithFormat:
            VIMLocalized(@"updatechecker.running-vms-detail", @"Shut down these virtual machines before installing the update:\n\n%@"),
            [names componentsJoinedByString:@", "]];
        [alert addButtonWithTitle:VIMLocalized(@"updatechecker.shutdown-and-install", @"Shut Down VMs and Install")];
        [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
        VIMPresentAlert(alert, self.updateWindow, ^(NSModalResponse response) {
            if (response != NSAlertFirstButtonReturn) {
                self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.ready-to-install-window", @"Downloaded and verified. Ready to install.");
                self.windowStatusLabel.hidden = NO;
                self.installButton.title = VIMLocalized(@"updatechecker.restart-and-install", @"Restart and Install");
                self.installButton.enabled = YES;
                self.skipButton.enabled = YES;
                self.laterButton.title = VIMLocalized(@"updatechecker.remind-me-later", @"Remind Me Later");
                return;
            }
            self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.waiting-for-vms", @"Shutting down running virtual machines…");
            self.windowStatusLabel.hidden = NO;
            if (self.requestShutdownAll) self.requestShutdownAll();
            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:60];
            __weak typeof(self) weakSelf = self;
            self.vmShutdownTimer = [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *timer) {
                typeof(self) s = weakSelf;
                if (!s) { [timer invalidate]; return; }
                if (!s.hasRunningMachines || !s.hasRunningMachines()) {
                    [timer invalidate];
                    s.vmShutdownTimer = nil;
                    [s executeAtomicReplacementWithVerifiedApp:verifiedApp cacheDir:cacheDir];
                    return;
                }
                if (deadline.timeIntervalSinceNow <= 0) {
                    [timer invalidate];
                    s.vmShutdownTimer = nil;
                    [s failDownloadWithMessage:VIMLocalized(@"updatechecker.vm-shutdown-timeout", @"Timed out waiting for virtual machines to shut down. Shut them down manually and try again.")];
                }
            }];
            [NSRunLoop.mainRunLoop addTimer:self.vmShutdownTimer forMode:NSRunLoopCommonModes];
        });
        return;
    }

    [self executeAtomicReplacementWithVerifiedApp:verifiedApp cacheDir:cacheDir];
}

- (BOOL)canReplaceCurrentBundleInPlace:(NSString **)outReason outNeedsAdmin:(nullable BOOL *)outNeedsAdmin {
    if (outNeedsAdmin) *outNeedsAdmin = NO;
    NSString *target = NSBundle.mainBundle.bundlePath;
    if ([target containsString:@"/AppTranslocation/"]) {
        if (outReason) *outReason = VIMLocalized(@"updatechecker.translocated", @"Move ChimeraVM to Applications before installing updates in-place.");
        return NO;
    }
    struct statfs fs;
    if (statfs(target.fileSystemRepresentation, &fs) == 0 && (fs.f_flags & MNT_RDONLY)) {
        if (outReason) *outReason = VIMLocalized(@"updatechecker.read-only-volume", @"ChimeraVM is running from a read-only disk image. Move it to Applications to update.");
        return NO;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *parent = target.stringByDeletingLastPathComponent;
    if (![fm isWritableFileAtPath:parent] || ![fm isWritableFileAtPath:target]) {
        if (outReason) *outReason = VIMLocalized(@"updatechecker.not-writable", @"ChimeraVM does not have permission to replace the app at its current location.");
        if (outNeedsAdmin) *outNeedsAdmin = YES;
        return NO;
    }
    return YES;
}

- (BOOL)canReplaceCurrentBundleInPlace:(NSString **)outReason {
    return [self canReplaceCurrentBundleInPlace:outReason outNeedsAdmin:NULL];
}

- (BOOL)stageVerifiedApp:(NSURL *)verifiedApp
             forTargetPath:(NSString *)targetPath
                  cacheDir:(NSURL *)cacheDir
             outStagedPath:(NSString **)outStagedPath
            outCleanupPath:(NSString **)outCleanupPath
                     error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *parentDir = targetPath.stringByDeletingLastPathComponent;
    struct stat stSrc, stDst;
    BOOL sameVolume = (stat(verifiedApp.path.fileSystemRepresentation, &stSrc) == 0 &&
                       stat(parentDir.fileSystemRepresentation, &stDst) == 0 &&
                       stSrc.st_dev == stDst.st_dev);
    if (sameVolume) {
        NSURL *stageDir = [cacheDir URLByAppendingPathComponent:@"Stage" isDirectory:YES];
        [fm removeItemAtURL:stageDir error:nil];
        if (![fm createDirectoryAtURL:stageDir withIntermediateDirectories:YES attributes:nil error:error]) {
            return NO;
        }
        NSURL *stagedApp = [stageDir URLByAppendingPathComponent:targetPath.lastPathComponent];
        if (![fm moveItemAtURL:verifiedApp toURL:stagedApp error:error]) {
            if (![fm copyItemAtURL:verifiedApp toURL:stagedApp error:error]) {
                return NO;
            }
        }
        if (outStagedPath) *outStagedPath = stagedApp.path;
        if (outCleanupPath) *outCleanupPath = cacheDir.path;
        return YES;
    }

    NSURL *replacementDir = [fm URLForDirectory:NSItemReplacementDirectory
                                       inDomain:NSUserDomainMask
                              appropriateForURL:[NSURL fileURLWithPath:targetPath]
                                         create:YES
                                          error:error];
    if (!replacementDir) return NO;
    NSURL *stagedApp = [replacementDir URLByAppendingPathComponent:targetPath.lastPathComponent];
    [fm removeItemAtURL:stagedApp error:nil];
    if (![fm copyItemAtURL:verifiedApp toURL:stagedApp error:error]) {
        [fm removeItemAtURL:replacementDir error:nil];
        return NO;
    }
    [fm removeItemAtURL:cacheDir error:nil];
    if (outStagedPath) *outStagedPath = stagedApp.path;
    if (outCleanupPath) *outCleanupPath = replacementDir.path;
    return YES;
}

+ (BOOL)spawnDetachedShellScriptAtPath:(NSString *)scriptPath logPath:(NSString *)logPath error:(NSError **)error {
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) != 0) {
        if (error) *error = VIMUpdateError(20, VIMLocalized(@"updatechecker.launch-helper-failed", @"Failed to launch update helper."));
        return NO;
    }
#ifdef POSIX_SPAWN_SETSID
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
#endif

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    const char *logCStr = logPath.length ? logPath.fileSystemRepresentation : "/dev/null";
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, logCStr, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO);

    const char *argv[] = {"/bin/sh", scriptPath.fileSystemRepresentation, NULL};
    pid_t childPID = 0;
    int rc = posix_spawn(&childPID, "/bin/sh", &actions, &attr, (char * const *)argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if (rc != 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:rc userInfo:@{
            NSLocalizedDescriptionKey: [NSString stringWithFormat:@"posix_spawn failed (%d)", rc]
        }];
        return NO;
    }
    return YES;
}

- (void)installWithAdministratorPrivilegesForVerifiedApp:(NSURL *)verifiedApp cacheDir:(NSURL *)cacheDir {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *targetPath = NSBundle.mainBundle.bundlePath;
    NSURL *updatesRoot = cacheDir.URLByDeletingLastPathComponent ?: cacheDir;
    NSString *scriptPath = [updatesRoot.path stringByAppendingPathComponent:[NSString stringWithFormat:@"apply-update-admin-%d.sh", (int)getpid()]];
    NSString *logPath = [updatesRoot.path stringByAppendingPathComponent:@"install.log"];

    NSString *script = [VIMUpdateChecker atomicReplaceShellScriptForTargetPath:targetPath
                                                                 stagedAppPath:verifiedApp.path
                                                                cleanupDirPath:cacheDir.path
                                                                selfScriptPath:scriptPath
                                                                     parentPID:getpid()
                                                                 maxWaitTenths:300
                                                                      relaunch:YES
                                                                      ownerUID:getuid()
                                                                      ownerGID:getgid()
                                                              useLaunchctlUser:YES];
    NSError *writeErr = nil;
    if (![script writeToFile:scriptPath atomically:YES encoding:NSUTF8StringEncoding error:&writeErr]) {
        [self failDownloadWithMessage:writeErr.localizedDescription ?: VIMLocalized(@"updatechecker.launch-helper-failed", @"Failed to launch update helper.")];
        return;
    }
    chmod(scriptPath.fileSystemRepresentation, 0700);

    NSString *launchCmd = [NSString stringWithFormat:@"/usr/bin/nohup /bin/sh %@ >%@ 2>&1 </dev/null &",
        VIMShellSingleQuote(scriptPath), VIMShellSingleQuote(logPath)];

    self.installButton.enabled = NO;
    self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.awaiting-admin-auth", @"Waiting for administrator authorization…");
    self.windowStatusLabel.hidden = NO;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSTask *osa = [NSTask new];
        osa.executableURL = [NSURL fileURLWithPath:@"/usr/bin/osascript"];
        osa.arguments = @[
            @"-e", @"on run argv",
            @"-e", @"do shell script (item 1 of argv) with administrator privileges",
            @"-e", @"end run",
            @"--", launchCmd
        ];
        NSError *osaErr = nil;
        BOOL launched = [osa launchAndReturnError:&osaErr];
        if (launched) [osa waitUntilExit];

        dispatch_async(dispatch_get_main_queue(), ^{
            if (!launched || osa.terminationStatus != 0) {
                [fm removeItemAtPath:scriptPath error:nil];
                self.windowStatusLabel.stringValue = VIMLocalized(@"updatechecker.admin-auth-cancelled", @"Administrator authorization was cancelled.");
                self.installButton.title = VIMLocalized(@"updatechecker.restart-and-install", @"Restart and Install");
                self.installButton.enabled = YES;
                self.skipButton.enabled = YES;
                self.laterButton.title = VIMLocalized(@"updatechecker.remind-me-later", @"Remind Me Later");
                return;
            }
            [self clearReadyUpdateStateAndRemoveFiles:NO];
            [NSApp terminate:nil];
        });
    });
}

- (void)executeAtomicReplacementWithVerifiedApp:(NSURL *)verifiedApp cacheDir:(NSURL *)cacheDir {
    NSString *reason = nil;
    BOOL needsAdmin = NO;
    if (![self canReplaceCurrentBundleInPlace:&reason outNeedsAdmin:&needsAdmin]) {
        NSAlert *alert = [NSAlert new];
        alert.messageText = VIMLocalized(@"updatechecker.manual-install-needed", @"Verified Update Ready");
        if (needsAdmin) {
            alert.informativeText = [NSString stringWithFormat:@"%@\n\n%@",
                reason ?: @"",
                VIMLocalized(@"updatechecker.admin-install-hint", @"Authenticate as an administrator to install automatically, or show the new app in Finder to replace it manually.")];
            [alert addButtonWithTitle:VIMLocalized(@"updatechecker.install-with-admin", @"Install with Administrator Password…")];
            [alert addButtonWithTitle:VIMLocalized(@"app.show-in-finder", @"Show in Finder")];
            [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
            VIMPresentAlert(alert, self.updateWindow, ^(NSModalResponse response) {
                if (response == NSAlertFirstButtonReturn) {
                    [self installWithAdministratorPrivilegesForVerifiedApp:verifiedApp cacheDir:cacheDir];
                } else if (response == NSAlertSecondButtonReturn) {
                    [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[verifiedApp]];
                    self.installButton.enabled = YES;
                    self.skipButton.enabled = YES;
                } else {
                    self.installButton.enabled = YES;
                    self.skipButton.enabled = YES;
                }
            });
        } else {
            alert.informativeText = [NSString stringWithFormat:@"%@\n\n%@",
                reason ?: @"",
                VIMLocalized(@"updatechecker.reveal-verified-hint", @"Reveal the verified new ChimeraVM.app in Finder to replace your existing copy manually.")];
            [alert addButtonWithTitle:VIMLocalized(@"app.show-in-finder", @"Show in Finder")];
            [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(alert, self.updateWindow, ^(NSModalResponse response) {
                if (response == NSAlertFirstButtonReturn) {
                    [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[verifiedApp]];
                }
                self.installButton.enabled = YES;
                self.skipButton.enabled = YES;
            });
        }
        return;
    }

    NSString *targetPath = NSBundle.mainBundle.bundlePath;
    NSString *stagedPath = nil;
    NSString *cleanupPath = nil;
    NSError *stageErr = nil;
    if (![self stageVerifiedApp:verifiedApp
                  forTargetPath:targetPath
                       cacheDir:cacheDir
                  outStagedPath:&stagedPath
                 outCleanupPath:&cleanupPath
                          error:&stageErr]) {
        [self failDownloadWithMessage:stageErr.localizedDescription ?: VIMLocalized(@"updatechecker.stage-failed", @"Failed to stage update on destination volume.")];
        return;
    }

    NSURL *updatesRoot = cacheDir.URLByDeletingLastPathComponent ?: cacheDir;
    NSString *scriptPath = [updatesRoot.path stringByAppendingPathComponent:[NSString stringWithFormat:@"apply-update-%d.sh", (int)getpid()]];
    NSString *logPath = [updatesRoot.path stringByAppendingPathComponent:@"install.log"];
    NSString *script = [VIMUpdateChecker atomicReplaceShellScriptForTargetPath:targetPath
                                                                 stagedAppPath:stagedPath
                                                                cleanupDirPath:cleanupPath
                                                                selfScriptPath:scriptPath
                                                                     parentPID:getpid()
                                                                 maxWaitTenths:300
                                                                      relaunch:YES
                                                                      ownerUID:(uid_t)-1
                                                                      ownerGID:(gid_t)-1
                                                              useLaunchctlUser:NO];
    NSError *writeErr = nil;
    if (![script writeToFile:scriptPath atomically:YES encoding:NSUTF8StringEncoding error:&writeErr]) {
        [self failDownloadWithMessage:writeErr.localizedDescription ?: VIMLocalized(@"updatechecker.launch-helper-failed", @"Failed to launch update helper.")];
        return;
    }
    chmod(scriptPath.fileSystemRepresentation, 0700);

    NSError *launchErr = nil;
    if (![VIMUpdateChecker spawnDetachedShellScriptAtPath:scriptPath logPath:logPath error:&launchErr]) {
        [NSFileManager.defaultManager removeItemAtPath:scriptPath error:nil];
        [self failDownloadWithMessage:launchErr.localizedDescription ?: VIMLocalized(@"updatechecker.launch-helper-failed", @"Failed to launch update helper.")];
        return;
    }

    [self clearReadyUpdateStateAndRemoveFiles:NO];
    [NSApp terminate:nil];
}

@end
