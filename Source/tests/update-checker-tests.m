#import <Cocoa/Cocoa.h>
#import "VIMUpdateChecker.h"

static NSInteger status = 200;
static NSData *body;
static NSDictionary<NSString *, NSString *> *respHeaders;
static NSString *lastAPIVersion;
static NSString *lastIfNoneMatch;
static NSString *lastRequestedPath;
static NSUInteger requests;

@interface MockGitHub : NSURLProtocol @end
@implementation MockGitHub
+ (BOOL)canInitWithRequest:(NSURLRequest *)request { return [request.URL.host isEqual:@"api.github.com"]; }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading {
    requests++;
    lastAPIVersion = [self.request valueForHTTPHeaderField:@"X-GitHub-Api-Version"];
    lastIfNoneMatch = [self.request valueForHTTPHeaderField:@"If-None-Match"];
    lastRequestedPath = [self.request.URL.path stringByAppendingString:(self.request.URL.query.length ? [@"?" stringByAppendingString:self.request.URL.query] : @"")];
    NSMutableDictionary *hdrs = [@{@"Content-Type": @"application/json"} mutableCopy];
    if (respHeaders) [hdrs addEntriesFromDictionary:respHeaders];
    NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL
        statusCode:status HTTPVersion:@"HTTP/1.1" headerFields:hdrs];
    [self.client URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    if (body.length) [self.client URLProtocol:self didLoadData:body];
    [self.client URLProtocolDidFinishLoading:self];
}
- (void)stopLoading {}
@end

@interface TestChecker : VIMUpdateChecker
@property NSString *title;
@property NSString *detail;
@property BOOL offersReleases;
@end
@implementation TestChecker
- (void)showTitle:(NSString *)title detail:(NSString *)detail release:(BOOL)release {
    self.title = title;
    self.detail = detail;
    self.offersReleases = release;
}
@end

static void require(BOOL condition, NSString *description) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", description.UTF8String);
        exit(1);
    }
}

static NSString *runShell(NSString *script) {
    NSTask *t = [NSTask new];
    t.executableURL = [NSURL fileURLWithPath:@"/bin/sh"];
    t.arguments = @[@"-c", script];
    NSPipe *p = [NSPipe pipe];
    t.standardOutput = p;
    NSError *err = nil;
    [t launchAndReturnError:&err];
    require(!err, @"launch /bin/sh");
    [t waitUntilExit];
    require(t.terminationStatus == 0, [NSString stringWithFormat:@"shell exit %d", t.terminationStatus]);
    NSData *d = [p.fileHandleForReading readDataToEndOfFile];
    return [[[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

int main(void) { @autoreleasepool {
    // 1. Version parsing & SemVer prerelease ordering
    for (id bad in @[@"", @"1.2-beta", @"1.2\n", @"1..2", @"-1", @"1.2.3.4.5", @"9999999999", @12, NSNull.null]) {
        require([VIMUpdateChecker stableVersion:bad] == nil, [NSString stringWithFormat:@"reject stable %@", bad]);
    }
    require([[VIMUpdateChecker stableVersion:@"v1.2.3"] isEqual:@"1.2.3"], @"v prefix");
    require([[VIMUpdateChecker releaseVersion:@"v2.4.0-beta.2" allowPrerelease:YES] isEqual:@"2.4.0-beta.2"], @"prerelease allow");
    require([VIMUpdateChecker releaseVersion:@"v2.4.0-beta.2" allowPrerelease:NO] == nil, @"prerelease reject when stable-only");
    require([VIMUpdateChecker releaseVersion:@"v2.4.0-" allowPrerelease:YES] == nil, @"reject empty prerelease");
    require([VIMUpdateChecker releaseVersion:@"v2.4.0-beta..1" allowPrerelease:YES] == nil, @"reject empty pre segment");

    require([VIMUpdateChecker compareVersion:@"1.10" toVersion:@"1.9"] == NSOrderedDescending, @"numeric comparison");
    require([VIMUpdateChecker compareVersion:@"1.0.0" toVersion:@"1"] == NSOrderedSame, @"padding");
    require([VIMUpdateChecker compareVersion:@"0.9" toVersion:@"1"] == NSOrderedAscending, @"older");
    require([VIMUpdateChecker compareVersion:@"2.4.0" toVersion:@"2.4.0-rc.1"] == NSOrderedDescending, @"stable > rc");
    require([VIMUpdateChecker compareVersion:@"2.4.0-rc.1" toVersion:@"2.4.0-beta.10"] == NSOrderedDescending, @"rc > beta");
    require([VIMUpdateChecker compareVersion:@"2.4.0-beta.10" toVersion:@"2.4.0-beta.2"] == NSOrderedDescending, @"numeric beta.10 > beta.2");
    require([VIMUpdateChecker isPrereleaseVersion:@"2.3-alpha.3"], @"2.3-alpha.3 is prerelease");
    require(![VIMUpdateChecker isPrereleaseVersion:@"2.3.0"], @"2.3.0 is stable");
    require([VIMUpdateChecker hostMeetsMinimumMacOS:nil], @"nil min_macos passes");
    require([VIMUpdateChecker hostMeetsMinimumMacOS:@"14.0"], @"macOS 14.0 passes");
    require(![VIMUpdateChecker hostMeetsMinimumMacOS:@"99.0"], @"macOS 99.0 rejected");

    // 2. SHA256SUMS + manifest parsing + streaming file SHA-256
    NSString *fakeHex = @"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    NSString *sums = [NSString stringWithFormat:@"%@  ChimeraVM.zip\n%s  SHA256SUMS\n", fakeHex, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"];
    require([[VIMUpdateChecker parseSHA256ForAsset:@"ChimeraVM.zip" fromSumsText:sums] isEqualToString:fakeHex], @"parse SHA256SUMS");
    require([VIMUpdateChecker parseSHA256ForAsset:@"Missing.zip" fromSumsText:sums] == nil, @"missing asset nil");

    NSString *manifestJSON = [NSString stringWithFormat:@"{\"schema\":1,\"tag\":\"v2.4.0\",\"version\":\"2.4.0\",\"asset\":{\"name\":\"ChimeraVM.zip\",\"size\":123,\"sha256\":\"%@\"}}", fakeHex];
    NSDictionary *parsedMan = [VIMUpdateChecker parseReleaseManifestData:[manifestJSON dataUsingEncoding:NSUTF8StringEncoding] expectedTag:@"v2.4.0"];
    require(parsedMan != nil, @"valid manifest");
    require([VIMUpdateChecker parseReleaseManifestData:[manifestJSON dataUsingEncoding:NSUTF8StringEncoding] expectedTag:@"v9.9.9"] == nil, @"manifest tag mismatch");

    // 3. Real ECDSA P-256 signature verification via Security.framework against OpenSSL signature
    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"vag-upd-test-%d", (int)getpid()]];
    [NSFileManager.defaultManager createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *privPem = [tmpRoot stringByAppendingPathComponent:@"priv.pem"];
    NSString *pubDer = [tmpRoot stringByAppendingPathComponent:@"pub.der"];
    NSString *msgPath = [tmpRoot stringByAppendingPathComponent:@"msg.txt"];
    [@"ChimeraVM-Update-v1\n2.4.0\n0123\n456" writeToFile:msgPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSString *sigB64 = runShell([NSString stringWithFormat:
        @"openssl ecparam -name prime256v1 -genkey -noout -out '%@' && "
         "openssl ec -in '%@' -pubout -outform DER -out '%@' 2>/dev/null && "
         "openssl dgst -sha256 -sign '%@' '%@' | base64 | tr -d '\\n'",
        privPem, privPem, pubDer, privPem, msgPath]);
    NSString *pubB64 = [[NSData dataWithContentsOfFile:pubDer] base64EncodedStringWithOptions:0];
    NSData *msgData = [NSData dataWithContentsOfFile:msgPath];
    require([VIMUpdateChecker verifyECDSAP256SignatureBase64:sigB64 forMessage:msgData publicKeyBase64:pubB64], @"valid ECDSA P-256 signature");
    require(![VIMUpdateChecker verifyECDSAP256SignatureBase64:sigB64 forMessage:[@"tampered" dataUsingEncoding:NSUTF8StringEncoding] publicKeyBase64:pubB64], @"tampered message rejected");

    // 4. Streaming file SHA-256
    NSError *shaErr = nil;
    NSString *msgSHA = [VIMUpdateChecker sha256HexForFileAtURL:[NSURL fileURLWithPath:msgPath] error:&shaErr];
    NSString *expectedMsgSHA = runShell([NSString stringWithFormat:@"shasum -a 256 '%@' | awk '{print $1}'", msgPath]);
    require([msgSHA isEqualToString:expectedMsgSHA], @"streaming SHA-256 matches shasum");

    // 5. Atomic replace script execution (success swap + cleanup + relaunch=NO)
    NSString *targetApp = [tmpRoot stringByAppendingPathComponent:@"Target.app"];
    NSString *cacheDir = [tmpRoot stringByAppendingPathComponent:@"UpdateCache"];
    NSString *stagedApp = [cacheDir stringByAppendingPathComponent:@"Stage/Target.app"];
    NSString *selfScript = [tmpRoot stringByAppendingPathComponent:@"apply-swap.sh"];
    [NSFileManager.defaultManager createDirectoryAtPath:targetApp withIntermediateDirectories:YES attributes:nil error:nil];
    [NSFileManager.defaultManager createDirectoryAtPath:stagedApp withIntermediateDirectories:YES attributes:nil error:nil];
    [@"old" writeToFile:[targetApp stringByAppendingPathComponent:@"marker.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@"new" writeToFile:[stagedApp stringByAppendingPathComponent:@"marker.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSString *swapScript = [VIMUpdateChecker atomicReplaceShellScriptForTargetPath:targetApp
                                                                     stagedAppPath:stagedApp
                                                                    cleanupDirPath:cacheDir
                                                                    selfScriptPath:selfScript
                                                                         parentPID:999999
                                                                     maxWaitTenths:10
                                                                          relaunch:NO
                                                                          ownerUID:(uid_t)-1
                                                                          ownerGID:(gid_t)-1
                                                                  useLaunchctlUser:NO];
    [swapScript writeToFile:selfScript atomically:YES encoding:NSUTF8StringEncoding error:nil];
    runShell([NSString stringWithFormat:@"/bin/sh '%@'", selfScript]);
    NSString *marker = [NSString stringWithContentsOfFile:[targetApp stringByAppendingPathComponent:@"marker.txt"] encoding:NSUTF8StringEncoding error:nil];
    require([marker isEqualToString:@"new"], @"atomic replace updated target");
    require(![NSFileManager.defaultManager fileExistsAtPath:stagedApp], @"staged moved cleanly");
    require(![NSFileManager.defaultManager fileExistsAtPath:cacheDir], @"cache dir cleaned up");
    require(![NSFileManager.defaultManager fileExistsAtPath:selfScript], @"self script cleaned up");

    // 5b. Atomic replace timeout cleans up staged files without modifying target
    NSString *timeoutCache = [tmpRoot stringByAppendingPathComponent:@"TimeoutCache"];
    NSString *timeoutStaged = [timeoutCache stringByAppendingPathComponent:@"Stage/Target.app"];
    NSString *timeoutScriptPath = [tmpRoot stringByAppendingPathComponent:@"apply-timeout.sh"];
    [NSFileManager.defaultManager createDirectoryAtPath:timeoutStaged withIntermediateDirectories:YES attributes:nil error:nil];
    [@"should-not-install" writeToFile:[timeoutStaged stringByAppendingPathComponent:@"marker.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSString *timeoutScript = [VIMUpdateChecker atomicReplaceShellScriptForTargetPath:targetApp
                                                                        stagedAppPath:timeoutStaged
                                                                       cleanupDirPath:timeoutCache
                                                                       selfScriptPath:timeoutScriptPath
                                                                            parentPID:getpid()
                                                                        maxWaitTenths:2
                                                                             relaunch:NO
                                                                             ownerUID:(uid_t)-1
                                                                             ownerGID:(gid_t)-1
                                                                     useLaunchctlUser:NO];
    [timeoutScript writeToFile:timeoutScriptPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSTask *toTask = [NSTask new];
    toTask.executableURL = [NSURL fileURLWithPath:@"/bin/sh"];
    toTask.arguments = @[timeoutScriptPath];
    toTask.standardError = [NSPipe pipe];
    [toTask launchAndReturnError:nil];
    [toTask waitUntilExit];
    require(toTask.terminationStatus != 0, @"timeout script exits non-zero when parent stays alive");
    marker = [NSString stringWithContentsOfFile:[targetApp stringByAppendingPathComponent:@"marker.txt"] encoding:NSUTF8StringEncoding error:nil];
    require([marker isEqualToString:@"new"], @"target preserved on timeout");
    require(![NSFileManager.defaultManager fileExistsAtPath:timeoutCache], @"timeout cleans up staged cache dir");
    require(![NSFileManager.defaultManager fileExistsAtPath:timeoutScriptPath], @"timeout cleans up self script");

    // 5c. Release selection: mixed alpha/latest + incomplete assets skipping
    NSArray *mixedReleases = @[
        @{@"tag_name": @"v2.3-alpha.4", @"draft": @NO, @"prerelease": @YES, @"assets": @[]},
        @{@"tag_name": @"v2.3-alpha.3", @"draft": @NO, @"prerelease": @YES, @"assets": @[@{@"name": @"ChimeraVM.zip", @"browser_download_url": @"https://example.invalid/a3.zip"}]},
        @{@"tag_name": @"v2.3-alpha.2", @"draft": @NO, @"prerelease": @NO,  @"assets": @[@{@"name": @"ChimeraVM.zip", @"browser_download_url": @"https://example.invalid/a2.zip"}]},
        @{@"tag_name": @"v2.3-alpha.1", @"draft": @NO, @"prerelease": @YES, @"assets": @[@{@"name": @"ChimeraVM.zip", @"browser_download_url": @"https://example.invalid/a1.zip"}]}
    ];
    NSDictionary *pickPre = [VIMUpdateChecker selectBestReleaseFromPayload:mixedReleases allowPrerelease:YES];
    require([pickPre[@"tag_name"] isEqualToString:@"v2.3-alpha.3"], @"prerelease skips asset-less alpha.4 and picks alpha.3");
    NSDictionary *pickStable = [VIMUpdateChecker selectBestReleaseFromPayload:mixedReleases allowPrerelease:NO];
    require([pickStable[@"tag_name"] isEqualToString:@"v2.3-alpha.2"], @"stable channel accepts maintainer-promoted non-prerelease alpha.2 without error");

    NSArray *withPureStable = [mixedReleases arrayByAddingObject:@{@"tag_name": @"v2.3.0", @"draft": @NO, @"prerelease": @NO, @"assets": @[@{@"name": @"ChimeraVM.zip", @"browser_download_url": @"https://example.invalid/230.zip"}]}];
    NSDictionary *pickPureStable = [VIMUpdateChecker selectBestReleaseFromPayload:withPureStable allowPrerelease:NO];
    require([pickPureStable[@"tag_name"] isEqualToString:@"v2.3.0"], @"stable channel prefers pure stable 2.3.0 over promoted alpha.2");

    [NSFileManager.defaultManager removeItemAtPath:tmpRoot error:nil];

    // 6. Mocked GitHub API + API version + ETag 304 + Pre-release channel + Skip suppression
    [NSURLProtocol registerClass:MockGitHub.class];
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    for (NSString *k in @[@"VIMLastUpdateAttempt", @"VIMAnnouncedRelease", @"VIMUpdateLatestETag", @"VIMUpdateLatestCachedJSON", @"VIMUpdateLatestCachedURL", @"VIMSkippedReleaseVersion"]) {
        [defaults removeObjectForKey:k];
    }
    [defaults setBool:YES forKey:@"VIMAutomaticUpdateChecks"];
    [defaults setBool:NO forKey:@"VIMIncludePrereleaseUpdates"];

    NSArray *cases = @[
        @[@200, @"{\"tag_name\":\"v2.0\",\"draft\":false,\"prerelease\":false}", @"A New Version Is Available"],
        @[@200, @"{\"tag_name\":\"v1.0\",\"draft\":false,\"prerelease\":false}", @"You’re Up to Date"],
        @[@200, @"{\"tag_name\":\"v0.9\",\"draft\":false,\"prerelease\":false}", @"You’re Up to Date"],
        @[@200, @"{\"tag_name\":\"v2.0\",\"draft\":false,\"prerelease\":true}", @"No Stable Release Available"],
        @[@200, @"[{\"tag_name\":\"v2.3-alpha.3\",\"draft\":false,\"prerelease\":true,\"assets\":[{\"name\":\"ChimeraVM.zip\",\"browser_download_url\":\"https://example.invalid/a3.zip\"}]}]", @"No Stable Release Available"],
        @[@200, @"[{\"tag_name\":\"v2.3-alpha.3\",\"draft\":false,\"prerelease\":true,\"assets\":[{\"name\":\"ChimeraVM.zip\",\"browser_download_url\":\"https://example.invalid/a3.zip\"}]},{\"tag_name\":\"v2.3-alpha.2\",\"draft\":false,\"prerelease\":false,\"assets\":[{\"name\":\"ChimeraVM.zip\",\"browser_download_url\":\"https://example.invalid/a2.zip\"}]}]", @"A New Version Is Available"],
        @[@200, @"[]", @"Unable to Check for Updates"],
        @[@200, @"{\"tag_name\":null}", @"Unable to Check for Updates"],
        @[@404, @"{}", @"Unable to Check for Updates"],
        @[@429, @"{}", @"Unable to Check for Updates"]];
    for (NSArray *item in cases) {
        respHeaders = @{@"ETag": @"W/\"test-etag-1\""};
        status = [item[0] integerValue];
        body = [item[1] dataUsingEncoding:NSUTF8StringEncoding];
        TestChecker *checker = [TestChecker new];
        [checker checkManually:YES];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5];
        while (checker.checking && deadline.timeIntervalSinceNow > 0)
            [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        require(!checker.checking && [checker.title isEqual:item[2]], [NSString stringWithFormat:@"HTTP/JSON %@", item]);
        require([lastAPIVersion isEqualToString:@"2022-11-28"], @"GitHub API version 2022-11-28");
        if ([checker.title isEqual:@"You’re Up to Date"]) {
            require(checker.offersReleases, @"up-to-date checks must still offer release browsing");
            require([checker.detail isEqual:@"You’re using ChimeraVM 1.0."], @"up-to-date copy updated");
        }
    }

    // ETag / 304 Not Modified reuses cached response
    respHeaders = @{@"ETag": @"\"etag-v20\""};
    status = 200;
    body = [@"{\"tag_name\":\"v2.0\",\"draft\":false,\"prerelease\":false}" dataUsingEncoding:NSUTF8StringEncoding];
    TestChecker *c1 = [TestChecker new]; [c1 checkManually:YES];
    NSDate *dl = [NSDate dateWithTimeIntervalSinceNow:5];
    while (c1.checking && dl.timeIntervalSinceNow > 0) [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    status = 304;
    body = NSData.data;
    TestChecker *c2 = [TestChecker new]; [c2 checkManually:YES];
    dl = [NSDate dateWithTimeIntervalSinceNow:5];
    while (c2.checking && dl.timeIntervalSinceNow > 0) [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    require([lastIfNoneMatch isEqualToString:@"\"etag-v20\""], @"If-None-Match header sent");
    require([c2.title isEqualToString:@"A New Version Is Available"], @"304 reuses cached release");

    // Prerelease channel query (/releases?per_page=20)
    [defaults setBool:YES forKey:@"VIMIncludePrereleaseUpdates"];
    respHeaders = @{};
    status = 200;
    body = [@"[{\"tag_name\":\"v2.0.0-beta.1\",\"draft\":false,\"prerelease\":true}]" dataUsingEncoding:NSUTF8StringEncoding];
    TestChecker *cPre = [TestChecker new]; [cPre checkManually:YES];
    dl = [NSDate dateWithTimeIntervalSinceNow:5];
    while (cPre.checking && dl.timeIntervalSinceNow > 0) [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    require([lastRequestedPath containsString:@"/releases?per_page=20"], @"prerelease queries /releases?per_page=20");
    require([cPre.title isEqualToString:@"A New Version Is Available"], @"prerelease update detected");
    [defaults setBool:NO forKey:@"VIMIncludePrereleaseUpdates"];

    // Daily automatic throttle + skip suppression
    NSUInteger previous = requests;
    TestChecker *checker = [TestChecker new]; [checker checkManually:NO];
    require(!checker.checking && requests == previous, @"daily automatic throttle");
    status = 200; body = [@"{\"tag_name\":\"v2.0\",\"draft\":false,\"prerelease\":false}" dataUsingEncoding:NSUTF8StringEncoding];
    [defaults removeObjectForKey:@"VIMLastUpdateAttempt"];
    [defaults removeObjectForKey:@"VIMAnnouncedRelease"];
    [defaults setObject:@"2.0" forKey:@"VIMSkippedReleaseVersion"];
    checker = [TestChecker new]; [checker checkManually:NO];
    dl = [NSDate dateWithTimeIntervalSinceNow:5];
    while (checker.checking && dl.timeIntervalSinceNow > 0) [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    require(!checker.checking && !checker.title, @"skipped release stays quiet on auto check");

    [defaults removeObjectForKey:@"VIMLastUpdateAttempt"];
    [defaults removeObjectForKey:@"VIMSkippedReleaseVersion"];
    checker = [TestChecker new]; [checker checkManually:NO];
    dl = [NSDate dateWithTimeIntervalSinceNow:5];
    while (checker.checking && dl.timeIntervalSinceNow > 0) [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    require(!checker.checking && [checker.title isEqual:@"A New Version Is Available"], @"automatic new-release alert");

    [defaults removeObjectForKey:@"VIMLastUpdateAttempt"];
    checker = [TestChecker new]; [checker checkManually:NO];
    dl = [NSDate dateWithTimeIntervalSinceNow:5];
    while (checker.checking && dl.timeIntervalSinceNow > 0) [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    require(!checker.checking && !checker.title, @"already announced release stays quiet");

    puts("PASS: version parsing, SemVer prereleases, ECDSA P-256, SHA256SUMS, atomic replace, ETag/304, mocked GitHub API, and skip/throttle checks");
    return 0;
} }
