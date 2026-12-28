#import "VIMWindowsUpdateCatalog.h"
#import "VIMLocalization.h"
#import <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

NSString *const VIMWindowsUpdateCatalogErrorDomain = @"ChimeraVM.WindowsUpdates";
NSString *const VIMWindowsUpdateCompletedCountKey = @"VIMWindowsUpdateCompletedCount";
NSString *const VIMWindowsUpdateTotalCountKey = @"VIMWindowsUpdateTotalCount";
NSString *const VIMWindowsUpdateFailedKBKey = @"VIMWindowsUpdateFailedKB";
NSString *const VIMWindowsUpdateSummaryReasonKey = @"VIMWindowsUpdateSummaryReason";

static const NSUInteger VIMWindowsUpdateMaxAttempts = 3;
static const NSUInteger VIMWindowsUpdateMaxTotalAttempts = 8;
static const int64_t VIMWindowsUpdateProgressThresholdBytes = 64 * 1024;
static const NSTimeInterval VIMWindowsUpdateRequestTimeoutSeconds = 45.0;
static const NSTimeInterval VIMWindowsUpdateResourceTimeoutSeconds = 3600.0;

#ifdef VAG_TESTING_UPDATE_CATALOG
static NSInteger sTestAllowedLoopbackPort = 0;
static NSURL *sTestDialogURL = nil;
static NSArray<NSNumber *> *sTestRetryDelays = nil;
#endif

static NSArray<NSNumber *> *VIMUpdateRetryDelays(void) {
#ifdef VAG_TESTING_UPDATE_CATALOG
    if (sTestRetryDelays.count > 0) return sTestRetryDelays;
#endif
    return @[@1.0, @3.0];
}

static NSURL *VIMUpdateDialogEndpointURL(void) {
#ifdef VAG_TESTING_UPDATE_CATALOG
    if (sTestDialogURL) return sTestDialogURL;
#endif
    return [NSURL URLWithString:@"https://www.catalog.update.microsoft.com/DownloadDialog.aspx"];
}

static NSError *VIMUpdatesError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:VIMWindowsUpdateCatalogErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"Windows update error."}];
}

static NSError *VIMUpdatesCancelledError(void) {
    return [NSError errorWithDomain:NSCocoaErrorDomain
                               code:NSUserCancelledError
                           userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"winupdates.download-cancelled", @"Download cancelled.")}];
}

static BOOL VIMIsUserCancelledError(NSError * _Nullable error) {
    if (!error) return NO;
    if ([error.domain isEqualToString:NSCocoaErrorDomain] && error.code == NSUserCancelledError) return YES;
    if ([error.domain isEqualToString:NSURLErrorDomain] && error.code == NSURLErrorCancelled) return YES;
    return NO;
}

static BOOL VIMIsSecurityOrLocalDiskError(NSError * _Nullable error) {
    if (!error || ![error.domain isEqualToString:VIMWindowsUpdateCatalogErrorDomain]) return NO;
    switch (error.code) {
        case 1: case 2: case 3: case 4: case 5: case 6: case 7: // manifest errors
        case 10: case 32: // blocked redirect / disallowed non-Microsoft URL
        case 12: case 14: case 24: case 25: case 27: case 33: // local disk/filesystem errors
            return YES;
        default:
            return NO;
    }
}

static BOOL VIMIsNonRetryableHTTPStatus(NSInteger status) {
    if (status < 400 || status >= 500) return NO;
    // 404/410 trigger DownloadDialog fallback; 408/416/429 are transient/recoverable and retryable.
    return (status != 404 && status != 408 && status != 410 && status != 416 && status != 429);
}

static NSString *VIMUpdateGuestDisplayName(NSString * _Nullable guest) {
    NSString *g = guest.lowercaseString ?: @"";
    if ([g isEqualToString:@"vista"]) return @"Windows Vista";
    if ([g isEqualToString:@"win7"]) return @"Windows 7";
    return @"Windows";
}

static NSString * _Nullable VIMFormatUpdateSpeed(double bytesPerSecond) {
    if (bytesPerSecond < 1024.0) return nil;
    if (bytesPerSecond >= 1000000.0) {
        return [NSString stringWithFormat:@"%.1f MB/s", bytesPerSecond / 1000000.0];
    }
    return [NSString stringWithFormat:@"%.0f KB/s", bytesPerSecond / 1000.0];
}

static BOOL VIMParseContentRangeHeader(NSString * _Nullable header,
                                       int64_t *outStart,
                                       int64_t *outEnd,
                                       int64_t *outTotal) {
    if (![header isKindOfClass:NSString.class] || !header.length) return NO;
    NSString *trimmed = [header stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"^bytes\\s+([0-9]+)-([0-9]+)/([0-9]+)$"
                                                                        options:NSRegularExpressionCaseInsensitive
                                                                          error:nil];
    NSTextCheckingResult *m = [re firstMatchInString:trimmed options:0 range:NSMakeRange(0, trimmed.length)];
    if (!m || m.numberOfRanges != 4) return NO;
    long long s = [[trimmed substringWithRange:[m rangeAtIndex:1]] longLongValue];
    long long e = [[trimmed substringWithRange:[m rangeAtIndex:2]] longLongValue];
    long long t = [[trimmed substringWithRange:[m rangeAtIndex:3]] longLongValue];
    if (s < 0 || e < s || t <= e) return NO;
    if (outStart) *outStart = s;
    if (outEnd) *outEnd = e;
    if (outTotal) *outTotal = t;
    return YES;
}

static NSString *VIMFormatUpdateSizeShort(int64_t bytes) {
    double mb = (double)MAX((int64_t)0, bytes) / 1000000.0;
    if (mb >= 1.0) {
        return [NSString stringWithFormat:@"%.1f MB", mb];
    }
    return [NSByteCountFormatter stringFromByteCount:MAX((int64_t)0, bytes)
                                          countStyle:NSByteCountFormatterCountStyleFile];
}

static NSString *VIMFormatUpdateProgressPair(int64_t completed, int64_t total) {
    double totMB = (double)MAX((int64_t)0, total) / 1000000.0;
    if (totMB >= 1.0) {
        double gotMB = (double)MIN(MAX((int64_t)0, completed), MAX((int64_t)0, total)) / 1000000.0;
        return [NSString stringWithFormat:@"%.1f / %.1f MB", gotMB, totMB];
    }
    return [NSString stringWithFormat:@"%@ / %@",
            VIMFormatUpdateSizeShort(completed), VIMFormatUpdateSizeShort(total)];
}

static BOOL VIMIsValidSHA256Hex(NSString *value) {
    if (![value isKindOfClass:NSString.class] || value.length != 64) return NO;
    for (NSUInteger i = 0; i < 64; i++) {
        unichar c = [value characterAtIndex:i];
        BOOL ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return NO;
    }
    return YES;
}

static BOOL VIMIsSafePathToken(NSString *value, NSUInteger maxLen) {
    if (![value isKindOfClass:NSString.class] || !value.length || value.length > maxLen) return NO;
    if ([value isEqualToString:@"."] || [value isEqualToString:@".."]) return NO;
    if ([value containsString:@"/"] || [value containsString:@"\\"] || [value containsString:@".."]) return NO;
    return YES;
}

@implementation VIMWindowsUpdateEntry

- (instancetype)initWithDictionary:(NSDictionary *)dict error:(NSError **)error {
    self = [super init];
    if (!self) return nil;
    _enabled = [dict[@"enabled"] boolValue];
    _guest = [dict[@"guest"] isKindOfClass:NSString.class] ? [(NSString *)dict[@"guest"] lowercaseString] : @"";
    _arch = [dict[@"arch"] isKindOfClass:NSString.class] ? [(NSString *)dict[@"arch"] lowercaseString] : @"";
    _minBuild = [dict[@"minBuild"] isKindOfClass:NSNumber.class] ? [dict[@"minBuild"] unsignedIntegerValue] : 0;
    _maxBuild = [dict[@"maxBuild"] isKindOfClass:NSNumber.class] ? [dict[@"maxBuild"] unsignedIntegerValue] : 0;
    _order = [dict[@"order"] isKindOfClass:NSNumber.class] ? [dict[@"order"] unsignedIntegerValue] : 0;
    _kb = [dict[@"kb"] isKindOfClass:NSString.class] ? [dict[@"kb"] copy] : @"";
    _title = [dict[@"title"] isKindOfClass:NSString.class] ? [dict[@"title"] copy] : @"";
    _updateID = [dict[@"updateId"] isKindOfClass:NSString.class] ? [dict[@"updateId"] copy] : @"";
    _filename = [dict[@"filename"] isKindOfClass:NSString.class] ? [dict[@"filename"] copy] : @"";
    _isoFilename = [dict[@"isoFilename"] isKindOfClass:NSString.class] ? [dict[@"isoFilename"] copy] : @"";
    _bytes = [dict[@"bytes"] isKindOfClass:NSNumber.class] ? [dict[@"bytes"] longLongValue] : 0;
    _sha256 = [dict[@"sha256"] isKindOfClass:NSString.class] ? [(NSString *)dict[@"sha256"] lowercaseString] : @"";
    _url = [dict[@"url"] isKindOfClass:NSString.class] ? [dict[@"url"] copy] : @"";
    _requiredForVirtioFS = [dict[@"requiredForVirtioFS"] boolValue];
    _requiredForModernHTTPS = [dict[@"requiredForModernHTTPS"] boolValue];
    _requiredForPlatformUpdate = [dict[@"requiredForPlatformUpdate"] boolValue];

    if (_enabled) {
        if (!VIMIsSafePathToken(_kb, 32) ||
            !([_arch isEqualToString:@"x64"] || [_arch isEqualToString:@"x86"]) ||
            !VIMIsSafePathToken(_filename, 200) ||
            !VIMIsSafePathToken(_isoFilename, 60) ||
            _minBuild == 0 || _maxBuild < _minBuild || _order == 0 ||
            _bytes <= 0 || !VIMIsValidSHA256Hex(_sha256)) {
            if (error) {
                *error = VIMUpdatesError(1, [NSString stringWithFormat:@"Invalid enabled catalog entry for %@ (%@).",
                                             _kb.length ? _kb : @"unknown", _arch]);
            }
            return nil;
        }
        NSURL *parsedURL = [NSURL URLWithString:_url];
        if (!parsedURL || ![VIMWindowsUpdateCatalog isAllowedDownloadURL:parsedURL]) {
            if (error) {
                *error = VIMUpdatesError(2, [NSString stringWithFormat:@"Catalog URL for %@ is not an allowed Microsoft HTTPS host.", _kb]);
            }
            return nil;
        }
    }
    return self;
}

@end

@interface VIMWindowsUpdateCacheStatus ()
@property(nonatomic, readwrite, copy) NSArray<VIMWindowsUpdateEntry *> *entries;
@property(nonatomic, readwrite) NSUInteger cachedCount;
@property(nonatomic, readwrite) NSUInteger totalCount;
@property(nonatomic, readwrite) int64_t cachedBytes;
@property(nonatomic, readwrite) int64_t totalBytes;
@property(nonatomic, readwrite) BOOL allCached;
@property(nonatomic, readwrite, copy) NSDictionary<NSString *, NSString *> *localPathsByKB;
@end

@implementation VIMWindowsUpdateCacheStatus
@end

@interface VIMWindowsUpdateDownloadHandle ()
@property(nonatomic, readwrite, getter=isCancelled) BOOL cancelled;
@property(nonatomic, strong, nullable) NSURLSessionTask *activeTask;
@property(nonatomic, strong) NSLock *stateLock;
@property(nonatomic, strong) dispatch_semaphore_t cancelSem;
@property(nonatomic, assign) BOOL cancelSignaled;
@end

@implementation VIMWindowsUpdateDownloadHandle

- (instancetype)init {
    self = [super init];
    if (self) {
        _stateLock = [NSLock new];
        _cancelSem = dispatch_semaphore_create(0);
    }
    return self;
}

- (BOOL)isCancelled {
    [self.stateLock lock];
    BOOL c = _cancelled;
    [self.stateLock unlock];
    return c;
}

- (void)cancel {
    [self.stateLock lock];
    _cancelled = YES;
    NSURLSessionTask *task = self.activeTask;
    BOOL shouldSignal = !self.cancelSignaled;
    self.cancelSignaled = YES;
    [self.stateLock unlock];
    if (shouldSignal) {
        dispatch_semaphore_signal(self.cancelSem);
    }
    [task cancel];
}

- (void)setCurrentTask:(nullable NSURLSessionTask *)task {
    [self.stateLock lock];
    self.activeTask = task;
    BOOL wasCancelled = _cancelled;
    [self.stateLock unlock];
    if (wasCancelled) {
        [task cancel];
    }
}

- (BOOL)waitForRetryDelaySeconds:(NSTimeInterval)seconds {
    if (self.isCancelled) return NO;
    if (seconds <= 0.0) return !self.isCancelled;
    int64_t deltaNs = (int64_t)(seconds * (double)NSEC_PER_SEC);
    dispatch_semaphore_wait(self.cancelSem, dispatch_time(DISPATCH_TIME_NOW, deltaNs));
    return !self.isCancelled;
}

@end

@interface VIMWindowsUpdateProgress ()
@property(nonatomic, readwrite) int64_t completedBytes;
@property(nonatomic, readwrite) int64_t totalBytes;
@property(nonatomic, readwrite) double bytesPerSecond;
@property(nonatomic, readwrite) NSUInteger currentIndex;
@property(nonatomic, readwrite) NSUInteger totalCount;
@property(nonatomic, readwrite, copy) NSString *currentKB;
@property(nonatomic, readwrite) NSUInteger attempt;
@property(nonatomic, readwrite) NSUInteger maxAttempts;
@property(nonatomic, readwrite) BOOL retrying;
@property(nonatomic, readwrite) BOOL usingFallbackCatalog;
@property(nonatomic, readwrite, copy) NSString *statusMessage;
@end

@implementation VIMWindowsUpdateProgress
@end

/// Streaming NSURLSession delegate that enforces Microsoft HTTPS redirect whitelist,
/// supports byte-level HTTP Range (206) resume on a `.partial` file, tracks live
/// transfer speed, and verifies exact size + SHA-256 before completion.
@interface VIMUpdateStreamDownloader : NSObject <NSURLSessionDataDelegate>
@property(nonatomic, strong) NSURL *partURL;
@property(nonatomic, assign) int64_t expectedBytes;
@property(nonatomic, copy) NSString *expectedSHA256;
@property(nonatomic, assign) int64_t resumeOffset;
@property(nonatomic, assign) BOOL resumed;
@property(nonatomic, assign) BOOL shouldDiscardPartial;
@property(nonatomic, assign) int fd;
@property(nonatomic, assign) CC_SHA256_CTX shaCtx;
@property(nonatomic, assign) int64_t receivedBytes;
@property(nonatomic, assign) int64_t bytesWrittenThisAttempt;
@property(nonatomic, assign) NSTimeInterval speedWindowStart;
@property(nonatomic, assign) int64_t speedWindowBytes;
@property(nonatomic, assign) double currentBytesPerSecond;
@property(nonatomic, assign) NSInteger httpStatusCode;
@property(nonatomic, strong, nullable) NSError *failureError;
@property(nonatomic, copy, nullable) void (^onProgress)(int64_t receivedBytes, double bytesPerSecond);
@property(nonatomic, strong) dispatch_semaphore_t doneSem;
@end

@implementation VIMUpdateStreamDownloader

- (instancetype)initWithPartURL:(NSURL *)partURL
                  expectedBytes:(int64_t)expectedBytes
                 expectedSHA256:(NSString *)expectedSHA256
                   resumeOffset:(int64_t)resumeOffset {
    self = [super init];
    if (self) {
        _partURL = partURL;
        _expectedBytes = expectedBytes;
        _expectedSHA256 = [expectedSHA256 lowercaseString];
        _resumeOffset = MAX((int64_t)0, resumeOffset);
        _receivedBytes = _resumeOffset;
        _fd = -1;
        CC_SHA256_Init(&_shaCtx);
        _doneSem = dispatch_semaphore_create(0);
    }
    return self;
}

- (void)dealloc {
    if (_fd >= 0) {
        close(_fd);
        _fd = -1;
    }
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler {
    (void)session;
    (void)response;
    if (!request.URL || ![VIMWindowsUpdateCatalog isAllowedDownloadURL:request.URL]) {
        self.failureError = VIMUpdatesError(10, @"Blocked redirect to disallowed host while downloading Windows update.");
        self.shouldDiscardPartial = (self.resumeOffset == 0);
        [task cancel];
        completionHandler(nil);
        return;
    }
    completionHandler(request);
}

- (void)URLSession:(NSURLSession *)session
          dataTask:(NSURLSessionDataTask *)dataTask
didReceiveResponse:(NSURLResponse *)response
 completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    (void)session;
    BOOL useRangeResume = NO;
    if ([response isKindOfClass:NSHTTPURLResponse.class]) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
        self.httpStatusCode = http.statusCode;
        if (http.statusCode == 206 && self.resumeOffset > 0) {
            int64_t crStart = 0, crEnd = 0, crTotal = 0;
            NSString *crHeader = [http valueForHTTPHeaderField:@"Content-Range"];
            if (!VIMParseContentRangeHeader(crHeader, &crStart, &crEnd, &crTotal) ||
                crStart != self.resumeOffset ||
                (self.expectedBytes > 0 && (crTotal != self.expectedBytes || crEnd != self.expectedBytes - 1))) {
                self.shouldDiscardPartial = YES;
                self.failureError = VIMUpdatesError(11, @"Server returned an unexpected byte range while resuming update download.");
                completionHandler(NSURLSessionResponseCancel);
                return;
            }
            if (http.expectedContentLength > 0 && self.expectedBytes > 0 &&
                http.expectedContentLength != (self.expectedBytes - self.resumeOffset)) {
                self.shouldDiscardPartial = YES;
                self.failureError = VIMUpdatesError(11,
                    [NSString stringWithFormat:@"Unexpected partial update size (%lld bytes, expected %lld).",
                     http.expectedContentLength, self.expectedBytes - self.resumeOffset]);
                completionHandler(NSURLSessionResponseCancel);
                return;
            }
            useRangeResume = YES;
        } else if (http.statusCode == 200) {
            if (http.expectedContentLength > 0 && self.expectedBytes > 0 &&
                http.expectedContentLength != self.expectedBytes) {
                self.shouldDiscardPartial = YES;
                self.failureError = VIMUpdatesError(11,
                    [NSString stringWithFormat:@"Unexpected update size (%lld bytes, expected %lld).",
                     http.expectedContentLength, self.expectedBytes]);
                completionHandler(NSURLSessionResponseCancel);
                return;
            }
            useRangeResume = NO;
        } else {
            if (http.statusCode == 416) {
                self.shouldDiscardPartial = YES;
            }
            self.failureError = VIMUpdatesError(http.statusCode,
                [NSString stringWithFormat:@"Microsoft Update Catalog returned HTTP %ld.", (long)http.statusCode]);
            completionHandler(NSURLSessionResponseCancel);
            return;
        }
    }

    if (useRangeResume) {
        self.fd = open(self.partURL.fileSystemRepresentation, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0644);
        struct stat st;
        if (self.fd < 0 || fstat(self.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            (int64_t)st.st_size < self.resumeOffset ||
            ftruncate(self.fd, (off_t)self.resumeOffset) != 0 ||
            lseek(self.fd, (off_t)self.resumeOffset, SEEK_SET) != (off_t)self.resumeOffset) {
            if (self.fd >= 0) {
                close(self.fd);
                self.fd = -1;
            }
            self.shouldDiscardPartial = YES;
            self.failureError = VIMUpdatesError(12, @"Could not reopen partial update file for resume.");
            completionHandler(NSURLSessionResponseCancel);
            return;
        }
        self.resumed = YES;
        self.receivedBytes = self.resumeOffset;
    } else {
        // Fresh transfer (or server ignored Range and returned 200 OK): truncate and restart cleanly from 0.
        self.resumed = NO;
        self.receivedBytes = 0;
        CC_SHA256_Init(&_shaCtx);
        self.fd = open(self.partURL.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (self.fd < 0) {
            self.failureError = VIMUpdatesError(12, [NSString stringWithFormat:@"Could not create cache staging file: %s", strerror(errno)]);
            completionHandler(NSURLSessionResponseCancel);
            return;
        }
    }

    self.speedWindowStart = NSProcessInfo.processInfo.systemUptime;
    self.speedWindowBytes = 0;
    self.currentBytesPerSecond = 0.0;
    (void)dataTask;
    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
    (void)session;
    if (self.failureError || self.fd < 0 || !data.length) return;
    if (self.expectedBytes > 0 && self.receivedBytes + (int64_t)data.length > self.expectedBytes) {
        self.shouldDiscardPartial = YES;
        self.failureError = VIMUpdatesError(13, @"Downloaded update exceeded expected locked byte size.");
        [dataTask cancel];
        return;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t remaining = data.length;
    while (remaining > 0) {
        ssize_t w = write(self.fd, bytes, remaining);
        if (w < 0) {
            if (errno == EINTR) continue;
            self.failureError = VIMUpdatesError(14, [NSString stringWithFormat:@"Failed writing Windows update cache file: %s", strerror(errno)]);
            [dataTask cancel];
            return;
        }
        bytes += w;
        remaining -= (size_t)w;
    }
    if (!self.resumed) {
        CC_SHA256_Update(&_shaCtx, data.bytes, (CC_LONG)data.length);
    }
    self.receivedBytes += (int64_t)data.length;
    self.bytesWrittenThisAttempt += (int64_t)data.length;

    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    self.speedWindowBytes += (int64_t)data.length;
    NSTimeInterval dt = now - self.speedWindowStart;
    if (dt >= 0.35) {
        double instBps = (double)self.speedWindowBytes / dt;
        self.currentBytesPerSecond = (self.currentBytesPerSecond > 0.0)
            ? (0.65 * instBps + 0.35 * self.currentBytesPerSecond)
            : instBps;
        if (dt >= 1.5) {
            self.speedWindowStart = now;
            self.speedWindowBytes = 0;
        }
    }
    if (self.onProgress) {
        self.onProgress(self.receivedBytes, self.currentBytesPerSecond);
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(nullable NSError *)error {
    (void)session;
    (void)task;
    if (self.fd >= 0) {
        fsync(self.fd);
        close(self.fd);
        self.fd = -1;
    }
    if (!self.failureError && error) {
        self.failureError = error;
    }
    if (!self.failureError) {
        if (self.expectedBytes > 0 && self.receivedBytes != self.expectedBytes) {
            self.failureError = VIMUpdatesError(15,
                [NSString stringWithFormat:@"Truncated update download (%lld of %lld bytes).",
                 self.receivedBytes, self.expectedBytes]);
        } else {
            NSString *hex = nil;
            if (self.resumed) {
                NSError *hashErr = nil;
                hex = [VIMWindowsUpdateCatalog sha256HexOfFileAtPath:self.partURL.path
                                                       expectedBytes:self.expectedBytes
                                                               error:&hashErr];
                if (!hex) {
                    self.shouldDiscardPartial = YES;
                    self.failureError = hashErr ?: VIMUpdatesError(16, @"SHA-256 verification failed on resumed file.");
                }
            } else {
                uint8_t digest[CC_SHA256_DIGEST_LENGTH];
                CC_SHA256_Final(digest, &_shaCtx);
                NSMutableString *buf = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
                for (NSUInteger i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
                    [buf appendFormat:@"%02x", digest[i]];
                }
                hex = buf;
            }
            if (!self.failureError && ![hex isEqualToString:self.expectedSHA256]) {
                self.shouldDiscardPartial = YES;
                self.failureError = VIMUpdatesError(16,
                    [NSString stringWithFormat:@"SHA-256 verification failed (got %@, expected %@).", hex, self.expectedSHA256]);
            }
        }
    }
    dispatch_semaphore_signal(self.doneSem);
}

@end

@interface VIMStrictMicrosoftRedirectDelegate : NSObject <NSURLSessionTaskDelegate>
@property(nonatomic, strong, nullable) NSError *blockedError;
@end

@implementation VIMStrictMicrosoftRedirectDelegate
- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler {
    (void)session;
    (void)response;
    if (!request.URL || ![VIMWindowsUpdateCatalog isAllowedDownloadURL:request.URL]) {
        self.blockedError = VIMUpdatesError(10, @"Blocked redirect to disallowed host while querying Microsoft Update Catalog.");
        [task cancel];
        completionHandler(nil);
        return;
    }
    completionHandler(request);
}
@end

@implementation VIMWindowsUpdateCatalog

+ (nullable NSURL *)defaultCatalogURL {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *envPath = NSProcessInfo.processInfo.environment[@"VAG_WINDOWS_UPDATES_CATALOG_PATH"];
    if (envPath.length && [fm isReadableFileAtPath:envPath]) {
        return [NSURL fileURLWithPath:envPath];
    }
    NSURL *bundledSupport = [NSBundle.mainBundle URLForResource:@"windows-updates-catalog"
                                                  withExtension:@"json"
                                                   subdirectory:@"Support"];
    if (bundledSupport && [fm isReadableFileAtPath:bundledSupport.path]) {
        return bundledSupport;
    }
    NSURL *bundledRoot = [NSBundle.mainBundle URLForResource:@"windows-updates-catalog"
                                               withExtension:@"json"];
    if (bundledRoot && [fm isReadableFileAtPath:bundledRoot.path]) {
        return bundledRoot;
    }
    NSString *cwd = fm.currentDirectoryPath;
    if (cwd.length) {
        for (NSString *relative in @[@"Source/VirtualIntelMac/Support/windows-updates-catalog.json", @"Source/support/windows-updates-catalog.json"]) {
            NSString *devPath = [cwd stringByAppendingPathComponent:relative];
            if ([fm isReadableFileAtPath:devPath]) return [NSURL fileURLWithPath:devPath];
        }
    }
    return nil;
}

+ (BOOL)isAllowedDownloadURL:(NSURL *)url {
    if (!url) return NO;
    if (url.user.length || url.password.length) return NO;
    NSString *scheme = [url.scheme lowercaseString];
    NSString *host = [[url.host lowercaseString] copy];
    if (!host.length) return NO;
#ifdef VAG_TESTING_UPDATE_CATALOG
    if (sTestAllowedLoopbackPort > 0 &&
        ([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) &&
        [host isEqualToString:@"127.0.0.1"] &&
        url.port && url.port.integerValue == sTestAllowedLoopbackPort) {
        return YES;
    }
#endif
    if (![scheme isEqualToString:@"https"]) return NO;
    // Strip optional trailing FQDN dot.
    if ([host hasSuffix:@"."]) {
        host = [host substringToIndex:host.length - 1];
    }
    NSArray<NSString *> *allowedSuffixes = @[@"download.windowsupdate.com", @"update.microsoft.com"];
    for (NSString *suffix in allowedSuffixes) {
        if ([host isEqualToString:suffix] || [host hasSuffix:[@"." stringByAppendingString:suffix]]) {
            return YES;
        }
    }
    return NO;
}

+ (nullable NSArray<VIMWindowsUpdateEntry *> *)loadEntriesFromURL:(nullable NSURL *)catalogURL
                                                            error:(NSError **)error {
    NSURL *url = catalogURL ?: [self defaultCatalogURL];
    if (!url) {
        if (error) *error = VIMUpdatesError(3, @"Windows update catalog manifest (windows-updates-catalog.json) was not found.");
        return nil;
    }
    NSData *data = [NSData dataWithContentsOfURL:url options:0 error:error];
    if (!data.length) {
        if (error && !*error) *error = VIMUpdatesError(4, @"Windows update catalog manifest could not be read.");
        return nil;
    }
    id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:error];
    if (![json isKindOfClass:NSDictionary.class]) {
        if (error && !*error) *error = VIMUpdatesError(5, @"Invalid Windows update catalog JSON structure.");
        return nil;
    }
    NSArray *rawEntries = json[@"entries"];
    if (![rawEntries isKindOfClass:NSArray.class]) {
        if (error) *error = VIMUpdatesError(6, @"Windows update catalog is missing the entries array.");
        return nil;
    }
    NSMutableArray<VIMWindowsUpdateEntry *> *result = [NSMutableArray arrayWithCapacity:rawEntries.count];
    for (id item in rawEntries) {
        if (![item isKindOfClass:NSDictionary.class]) {
            if (error) *error = VIMUpdatesError(7, @"Malformed entry in Windows update catalog.");
            return nil;
        }
        VIMWindowsUpdateEntry *entry = [[VIMWindowsUpdateEntry alloc] initWithDictionary:item error:error];
        if (!entry) return nil;
        [result addObject:entry];
    }
    return [result copy];
}

+ (NSArray<VIMWindowsUpdateEntry *> *)entriesForGuest:(NSString *)guest
                                                 arch:(NSString *)arch
                                                build:(NSUInteger)build
                                           catalogURL:(nullable NSURL *)catalogURL
                                                error:(NSError **)error {
    NSArray<VIMWindowsUpdateEntry *> *all = [self loadEntriesFromURL:catalogURL error:error];
    if (!all) return @[];
    NSString *normGuest = [guest.lowercaseString copy] ?: @"";
    NSString *normArch = [arch.lowercaseString copy] ?: @"";
    NSMutableArray<VIMWindowsUpdateEntry *> *matched = [NSMutableArray array];
    for (VIMWindowsUpdateEntry *entry in all) {
        if (!entry.enabled) continue;
        if (normGuest.length && ![entry.guest isEqualToString:normGuest]) continue;
        if (normArch.length && ![entry.arch isEqualToString:normArch]) continue;
        if (build < entry.minBuild || build > entry.maxBuild) continue;
        [matched addObject:entry];
    }
    [matched sortUsingComparator:^NSComparisonResult(VIMWindowsUpdateEntry *a, VIMWindowsUpdateEntry *b) {
        if (a.order != b.order) return a.order < b.order ? NSOrderedAscending : NSOrderedDescending;
        return [a.kb compare:b.kb];
    }];
    return [matched copy];
}

+ (NSURL *)cacheDirectoryURL {
    NSString *pref = [NSUserDefaults.standardUserDefaults stringForKey:@"VIMWindowsUpdatesCachePath"];
    NSURL *dir = nil;
    if (pref.length && pref.isAbsolutePath) {
        dir = [NSURL fileURLWithPath:pref isDirectory:YES];
    } else {
        NSString *envDir = NSProcessInfo.processInfo.environment[@"VAG_WINDOWS_UPDATES_DIR"];
        if (envDir.length && envDir.isAbsolutePath) {
            dir = [NSURL fileURLWithPath:envDir isDirectory:YES];
        } else {
            NSURL *appSupport = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                                     inDomains:NSUserDomainMask].firstObject;
            if (!appSupport) {
                appSupport = [NSURL fileURLWithPath:[NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support"] isDirectory:YES];
            }
            dir = [[appSupport URLByAppendingPathComponent:@"ChimeraVM" isDirectory:YES]
                   URLByAppendingPathComponent:@"UpdatesCache" isDirectory:YES];
        }
    }
    [NSFileManager.defaultManager createDirectoryAtURL:dir withIntermediateDirectories:YES attributes:nil error:nil];
    [dir setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
    return dir;
}

+ (NSURL *)cachedFileURLForEntry:(VIMWindowsUpdateEntry *)entry cacheDirectory:(nullable NSURL *)cacheDir {
    NSURL *base = cacheDir ?: [self cacheDirectoryURL];
    return [[[base URLByAppendingPathComponent:entry.kb isDirectory:YES]
             URLByAppendingPathComponent:entry.arch isDirectory:YES]
            URLByAppendingPathComponent:entry.filename isDirectory:NO];
}

+ (nullable NSString *)sha256HexOfFileAtPath:(NSString *)path
                               expectedBytes:(int64_t)expectedBytes
                                       error:(NSError **)error {
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (error) *error = VIMUpdatesError(20, @"Update file does not exist or is not a regular file.");
        return nil;
    }
    if (expectedBytes > 0 && (int64_t)st.st_size != expectedBytes) {
        if (error) {
            *error = VIMUpdatesError(21, [NSString stringWithFormat:@"Size mismatch (%lld bytes, expected %lld).",
                                          (long long)st.st_size, expectedBytes]);
        }
        return nil;
    }
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (error) *error = VIMUpdatesError(22, [NSString stringWithFormat:@"Could not open update file: %s", strerror(errno)]);
        return nil;
    }
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[262144];
    ssize_t n;
    BOOL readFailed = NO;
    int savedErr = 0;
    while ((n = read(fd, buf, sizeof(buf))) != 0) {
        if (n < 0) {
            if (errno == EINTR) continue;
            readFailed = YES;
            savedErr = errno;
            break;
        }
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    close(fd);
    if (readFailed) {
        if (error) *error = VIMUpdatesError(23, [NSString stringWithFormat:@"Failed reading update file: %s", strerror(savedErr)]);
        return nil;
    }
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (NSUInteger i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

+ (BOOL)verifyCachedEntry:(VIMWindowsUpdateEntry *)entry
           cacheDirectory:(nullable NSURL *)cacheDir
             verifiedPath:(NSString * _Nullable * _Nullable)outPath {
    NSURL *dst = [self cachedFileURLForEntry:entry cacheDirectory:cacheDir];
    NSString *sha = [self sha256HexOfFileAtPath:dst.path expectedBytes:entry.bytes error:nil];
    if (sha && [sha isEqualToString:entry.sha256]) {
        if (outPath) *outPath = dst.path;
        return YES;
    }
    return NO;
}

+ (VIMWindowsUpdateCacheStatus *)cacheStatusForGuest:(NSString *)guest
                                                arch:(NSString *)arch
                                               build:(NSUInteger)build
                                      cacheDirectory:(nullable NSURL *)cacheDir {
    NSArray<VIMWindowsUpdateEntry *> *entries = [self entriesForGuest:guest arch:arch build:build catalogURL:nil error:nil];
    NSURL *base = cacheDir ?: [self cacheDirectoryURL];
    NSUInteger cachedCount = 0;
    int64_t cachedBytes = 0;
    int64_t totalBytes = 0;
    NSMutableDictionary<NSString *, NSString *> *paths = [NSMutableDictionary dictionary];
    for (VIMWindowsUpdateEntry *e in entries) {
        totalBytes += e.bytes;
        NSString *verified = nil;
        if ([self verifyCachedEntry:e cacheDirectory:base verifiedPath:&verified]) {
            cachedCount++;
            cachedBytes += e.bytes;
            if (verified.length) paths[e.kb] = verified;
        }
    }
    VIMWindowsUpdateCacheStatus *status = [VIMWindowsUpdateCacheStatus new];
    status.entries = entries;
    status.cachedCount = cachedCount;
    status.totalCount = entries.count;
    status.cachedBytes = cachedBytes;
    status.totalBytes = totalBytes;
    status.allCached = (entries.count > 0 && cachedCount == entries.count);
    status.localPathsByKB = paths;
    return status;
}

+ (int)acquireCacheLockAtDirectory:(NSURL *)cacheDir {
    [NSFileManager.defaultManager createDirectoryAtURL:cacheDir withIntermediateDirectories:YES attributes:nil error:nil];
    [cacheDir setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
    NSURL *lockURL = [cacheDir URLByAppendingPathComponent:@".cache.lock"];
    int fd = open(lockURL.fileSystemRepresentation, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) {
        while (flock(fd, LOCK_EX) != 0 && errno == EINTR) {}
    }
    return fd;
}

+ (void)releaseCacheLock:(int)fd {
    if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
    }
}

+ (BOOL)atomicStoreVerifiedSource:(NSString *)srcPath
                         forEntry:(VIMWindowsUpdateEntry *)entry
                   cacheDirectory:(NSURL *)cacheDir
                            error:(NSError **)error {
    NSURL *dst = [self cachedFileURLForEntry:entry cacheDirectory:cacheDir];
    NSURL *parent = dst.URLByDeletingLastPathComponent;
    if (![NSFileManager.defaultManager createDirectoryAtURL:parent withIntermediateDirectories:YES attributes:nil error:error]) {
        return NO;
    }
    NSString *partName = [NSString stringWithFormat:@"%@.%d.%@.part", entry.filename, (int)getpid(), NSUUID.UUID.UUIDString];
    NSURL *partURL = [parent URLByAppendingPathComponent:partName];
    int inFD = open(srcPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (inFD < 0) {
        if (error) *error = VIMUpdatesError(24, [NSString stringWithFormat:@"Could not open seed update file: %s", strerror(errno)]);
        return NO;
    }
    int outFD = open(partURL.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (outFD < 0) {
        int e = errno;
        close(inFD);
        if (error) *error = VIMUpdatesError(25, [NSString stringWithFormat:@"Could not stage cache file: %s", strerror(e)]);
        return NO;
    }
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[262144];
    int64_t copied = 0;
    BOOL failed = NO;
    ssize_t n;
    while ((n = read(inFD, buf, sizeof(buf))) != 0) {
        if (n < 0) {
            if (errno == EINTR) continue;
            failed = YES;
            break;
        }
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
        const uint8_t *p = buf;
        size_t rem = (size_t)n;
        while (rem > 0) {
            ssize_t w = write(outFD, p, rem);
            if (w < 0) {
                if (errno == EINTR) continue;
                failed = YES;
                break;
            }
            p += w;
            rem -= (size_t)w;
        }
        if (failed) break;
        copied += n;
    }
    if (!failed) fsync(outFD);
    close(inFD);
    close(outFD);

    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (NSUInteger i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    if (failed || copied != entry.bytes || ![hex isEqualToString:entry.sha256]) {
        unlink(partURL.fileSystemRepresentation);
        if (error) *error = VIMUpdatesError(26, @"Imported update failed SHA-256 verification.");
        return NO;
    }
    if (rename(partURL.fileSystemRepresentation, dst.fileSystemRepresentation) != 0) {
        int e = errno;
        unlink(partURL.fileSystemRepresentation);
        if (error) *error = VIMUpdatesError(27, [NSString stringWithFormat:@"Could not commit cached update: %s", strerror(e)]);
        return NO;
    }
    return YES;
}

+ (NSUInteger)importUpdatesFromDirectory:(NSURL *)sourceDir
                                 entries:(NSArray<VIMWindowsUpdateEntry *> *)entries
                          cacheDirectory:(nullable NSURL *)cacheDir
                                   error:(NSError **)error {
    if (!sourceDir.isFileURL || !entries.count) return 0;
    NSFileManager *fm = NSFileManager.defaultManager;
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:sourceDir.path isDirectory:&isDir] || !isDir) {
        if (error) *error = VIMUpdatesError(28, @"Selected import path is not a directory.");
        return 0;
    }
    NSURL *base = cacheDir ?: [self cacheDirectoryURL];
    NSMutableArray<VIMWindowsUpdateEntry *> *needed = [NSMutableArray array];
    for (VIMWindowsUpdateEntry *e in entries) {
        if (![self verifyCachedEntry:e cacheDirectory:base verifiedPath:nil]) {
            [needed addObject:e];
        }
    }
    if (!needed.count) return 0;

    // Collect regular .msu files up to depth 3 inside the explicitly chosen directory.
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    NSDirectoryEnumerator<NSURL *> *en = [fm enumeratorAtURL:sourceDir
                                  includingPropertiesForKeys:@[NSURLIsRegularFileKey, NSURLFileSizeKey]
                                                     options:NSDirectoryEnumerationSkipsHiddenFiles | NSDirectoryEnumerationSkipsPackageDescendants
                                                errorHandler:nil];
    for (NSURL *fileURL in en) {
        if (en.level > 3) {
            [en skipDescendants];
            continue;
        }
        if (![[fileURL.pathExtension lowercaseString] isEqualToString:@"msu"]) continue;
        NSNumber *isReg = nil;
        if ([fileURL getResourceValue:&isReg forKey:NSURLIsRegularFileKey error:nil] && isReg.boolValue) {
            [candidates addObject:fileURL.path];
        }
    }
    if (!candidates.count) return 0;

    NSUInteger imported = 0;
    int lockFD = [self acquireCacheLockAtDirectory:base];
    @try {
        for (VIMWindowsUpdateEntry *e in needed) {
            if ([self verifyCachedEntry:e cacheDirectory:base verifiedPath:nil]) continue;
            for (NSString *cand in candidates) {
                struct stat st;
                if (stat(cand.fileSystemRepresentation, &st) != 0 || (int64_t)st.st_size != e.bytes) {
                    continue;
                }
                NSString *sha = [self sha256HexOfFileAtPath:cand expectedBytes:e.bytes error:nil];
                if (sha && [sha isEqualToString:e.sha256]) {
                    if ([self atomicStoreVerifiedSource:cand forEntry:e cacheDirectory:base error:nil]) {
                        imported++;
                    }
                    break;
                }
            }
        }
    } @finally {
        [self releaseCacheLock:lockFD];
    }
    return imported;
}

+ (NSUInteger)importFromSeedEnvironmentForEntries:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                   cacheDirectory:(nullable NSURL *)cacheDir {
    NSString *seedPath = NSProcessInfo.processInfo.environment[@"VAG_WIN7_UPDATES_DIR"];
    if (!seedPath.length || !seedPath.isAbsolutePath) return 0;
    return [self importUpdatesFromDirectory:[NSURL fileURLWithPath:seedPath isDirectory:YES]
                                    entries:entries
                             cacheDirectory:cacheDir
                                      error:nil];
}

+ (nullable NSURL *)extractDownloadURLFromCatalogDialogHTML:(NSString *)html {
    return [self extractDownloadURLFromCatalogDialogHTML:html preferredFilename:nil];
}

+ (nullable NSURL *)extractDownloadURLFromCatalogDialogHTML:(NSString *)html
                                          preferredFilename:(nullable NSString *)preferredFilename {
    if (!html.length) return nil;
    NSString *normalized = [html stringByReplacingOccurrencesOfString:@"\\/" withString:@"/"];
    NSError *reErr = nil;
    NSString *pattern = @"https://[A-Za-z0-9._-]+/[^\"'\\s<>\\\\]+\\.msu";
#ifdef VAG_TESTING_UPDATE_CATALOG
    if (sTestAllowedLoopbackPort > 0) {
        pattern = @"https?://[A-Za-z0-9._:-]+/[^\"'\\s<>\\\\]+\\.msu";
    }
#endif
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:pattern
                                                                        options:NSRegularExpressionCaseInsensitive
                                                                          error:&reErr];
    if (!re) return nil;
    NSArray<NSTextCheckingResult *> *matches = [re matchesInString:normalized options:0 range:NSMakeRange(0, normalized.length)];
    NSURL *firstAllowed = nil;
    NSString *wantLower = preferredFilename.length ? preferredFilename.lowercaseString : nil;
    for (NSTextCheckingResult *m in matches) {
        NSString *candidate = [normalized substringWithRange:m.range];
        NSURL *u = [NSURL URLWithString:candidate];
        if (u && [self isAllowedDownloadURL:u]) {
            if (!firstAllowed) firstAllowed = u;
            if (wantLower.length && [u.lastPathComponent.lowercaseString isEqualToString:wantLower]) {
                return u;
            }
        }
    }
    return firstAllowed;
}

+ (nullable NSURL *)resolveFallbackDownloadURLForUpdateID:(NSString *)updateID
                                        preferredFilename:(nullable NSString *)preferredFilename
                                                   handle:(VIMWindowsUpdateDownloadHandle *)handle
                                                    error:(NSError **)error {
    if (!updateID.length) return nil;
    NSURL *dialogURL = VIMUpdateDialogEndpointURL();
    if (!dialogURL || ![self isAllowedDownloadURL:dialogURL]) return nil;
    NSString *jsonPayload = [NSString stringWithFormat:@"[{\"size\":0,\"languages\":\"\",\"uidInfo\":\"%@\",\"updateID\":\"%@\"}]",
                             updateID, updateID];
    NSMutableCharacterSet *allowed = [NSCharacterSet URLQueryAllowedCharacterSet].mutableCopy;
    [allowed removeCharactersInString:@"&+=?#[]{}:\","];
    NSString *encoded = [jsonPayload stringByAddingPercentEncodingWithAllowedCharacters:allowed] ?: @"";
    NSString *body = [@"updateIDs=" stringByAppendingString:encoded];

    NSArray<NSNumber *> *delays = VIMUpdateRetryDelays();
    NSError *lastErr = nil;
    for (NSUInteger attempt = 1; attempt <= 2; attempt++) {
        if (handle.isCancelled) {
            if (error) *error = VIMUpdatesCancelledError();
            return nil;
        }
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:dialogURL
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:30.0];
        req.HTTPMethod = @"POST";
        [req setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
        req.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];

        __block NSData *respData = nil;
        __block NSError *respErr = nil;
        __block NSInteger httpStatus = 0;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        VIMStrictMicrosoftRedirectDelegate *redirectGuard = [VIMStrictMicrosoftRedirectDelegate new];
        NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:redirectGuard delegateQueue:nil];
        NSURLSessionDataTask *task = [session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *err) {
            if ([response isKindOfClass:NSHTTPURLResponse.class]) {
                httpStatus = ((NSHTTPURLResponse *)response).statusCode;
            }
            respData = data;
            respErr = err;
            dispatch_semaphore_signal(sem);
        }];
        [handle setCurrentTask:task];
        [task resume];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        [handle setCurrentTask:nil];
        [session invalidateAndCancel];

        if (redirectGuard.blockedError) {
            if (error) *error = redirectGuard.blockedError;
            return nil;
        }
        if (handle.isCancelled) {
            if (error) *error = VIMUpdatesCancelledError();
            return nil;
        }
        if (!respErr && (httpStatus == 0 || httpStatus == 200) && respData.length > 0) {
            NSString *html = [[NSString alloc] initWithData:respData encoding:NSUTF8StringEncoding] ?: @"";
            NSURL *resolved = [self extractDownloadURLFromCatalogDialogHTML:html preferredFilename:preferredFilename];
            if (resolved) return resolved;
            lastErr = VIMUpdatesError(31, @"Microsoft Update Catalog did not return an allowed HTTPS download link.");
            break;
        }
        if (httpStatus > 0 && httpStatus != 200) {
            lastErr = VIMUpdatesError(httpStatus, [NSString stringWithFormat:@"Microsoft Update Catalog returned HTTP %ld.", (long)httpStatus]);
            if (VIMIsNonRetryableHTTPStatus(httpStatus)) break;
        } else {
            lastErr = respErr ?: VIMUpdatesError(30, @"Could not query Microsoft Update Catalog DownloadDialog.");
        }
        if (attempt < 2) {
            NSTimeInterval delay = delays.count > 0 ? delays[0].doubleValue : 1.0;
            if (![handle waitForRetryDelaySeconds:delay]) {
                if (error) *error = VIMUpdatesCancelledError();
                return nil;
            }
        }
    }
    if (error) *error = lastErr;
    return nil;
}

+ (NSURL *)partialFileURLForEntry:(VIMWindowsUpdateEntry *)entry cacheDirectory:(NSURL *)cacheDir {
    NSURL *dst = [self cachedFileURLForEntry:entry cacheDirectory:cacheDir];
    return [dst.URLByDeletingLastPathComponent URLByAppendingPathComponent:[entry.filename stringByAppendingString:@".partial"]];
}

+ (int)acquireEntryDownloadLockForEntry:(VIMWindowsUpdateEntry *)entry cacheDirectory:(NSURL *)cacheDir {
    [NSFileManager.defaultManager createDirectoryAtURL:cacheDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *lockName = [NSString stringWithFormat:@".dl-%@-%@.lock", entry.kb, entry.arch];
    NSURL *lockURL = [cacheDir URLByAppendingPathComponent:lockName];
    int fd = open(lockURL.fileSystemRepresentation, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) {
        while (flock(fd, LOCK_EX) != 0 && errno == EINTR) {}
    }
    return fd;
}

+ (BOOL)downloadSingleEntry:(VIMWindowsUpdateEntry *)entry
                    fromURL:(NSURL *)sourceURL
             cacheDirectory:(NSURL *)cacheDir
                     handle:(VIMWindowsUpdateDownloadHandle *)handle
                 onProgress:(void (^_Nullable)(int64_t receivedBytes, double bytesPerSecond))onProgress
              outHTTPStatus:(NSInteger *)outStatus
                outNewBytes:(int64_t *)outNewBytes
           outPartialOffset:(int64_t *)outPartialOffset
                      error:(NSError **)error {
    if (outNewBytes) *outNewBytes = 0;
    if (outPartialOffset) *outPartialOffset = 0;
    if (![self isAllowedDownloadURL:sourceURL]) {
        if (error) *error = VIMUpdatesError(32, @"Refused to download Windows update from non-Microsoft URL.");
        return NO;
    }
    NSURL *dst = [self cachedFileURLForEntry:entry cacheDirectory:cacheDir];
    NSURL *parent = dst.URLByDeletingLastPathComponent;
    if (![NSFileManager.defaultManager createDirectoryAtURL:parent withIntermediateDirectories:YES attributes:nil error:error]) {
        return NO;
    }
    NSURL *partURL = [self partialFileURLForEntry:entry cacheDirectory:cacheDir];

    // Hold a per-entry advisory lock around .partial inspection/resume/commit so
    // two concurrent downloaders never corrupt the same .partial file while keeping
    // global .cache.lock free during slow network I/O.
    int entryLockFD = [self acquireEntryDownloadLockForEntry:entry cacheDirectory:cacheDir];
    @try {
        if ([self verifyCachedEntry:entry cacheDirectory:cacheDir verifiedPath:nil]) {
            if (outStatus) *outStatus = 200;
            if (onProgress) onProgress(entry.bytes, 0.0);
            return YES;
        }

        int64_t resumeOffset = 0;
        struct stat pst;
        if (lstat(partURL.fileSystemRepresentation, &pst) == 0) {
            if (!S_ISREG(pst.st_mode) || pst.st_size <= 0 ||
                (entry.bytes > 0 && (int64_t)pst.st_size > entry.bytes)) {
                unlink(partURL.fileSystemRepresentation);
            } else if (entry.bytes > 0 && (int64_t)pst.st_size == entry.bytes) {
                NSString *existingSHA = [self sha256HexOfFileAtPath:partURL.path expectedBytes:entry.bytes error:nil];
                if (existingSHA && [existingSHA isEqualToString:entry.sha256]) {
                    int lockFD = [self acquireCacheLockAtDirectory:cacheDir];
                    BOOL committed = NO;
                    @try {
                        [NSFileManager.defaultManager createDirectoryAtURL:parent withIntermediateDirectories:YES attributes:nil error:nil];
                        committed = (rename(partURL.fileSystemRepresentation, dst.fileSystemRepresentation) == 0);
                    } @finally {
                        [self releaseCacheLock:lockFD];
                    }
                    if (committed) {
                        if (outStatus) *outStatus = 200;
                        if (onProgress) onProgress(entry.bytes, 0.0);
                        return YES;
                    }
                }
                unlink(partURL.fileSystemRepresentation);
            } else {
                resumeOffset = (int64_t)pst.st_size;
            }
        }

        if (onProgress) {
            onProgress(resumeOffset, 0.0);
        }

        VIMUpdateStreamDownloader *delegate = [[VIMUpdateStreamDownloader alloc] initWithPartURL:partURL
                                                                                   expectedBytes:entry.bytes
                                                                                  expectedSHA256:entry.sha256
                                                                                    resumeOffset:resumeOffset];
        delegate.onProgress = onProgress;

        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = VIMWindowsUpdateRequestTimeoutSeconds;
        cfg.timeoutIntervalForResource = VIMWindowsUpdateResourceTimeoutSeconds;
        NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:sourceURL
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:VIMWindowsUpdateRequestTimeoutSeconds];
        [req setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
        if (resumeOffset > 0) {
            [req setValue:[NSString stringWithFormat:@"bytes=%lld-", resumeOffset] forHTTPHeaderField:@"Range"];
        }
        NSURLSessionDataTask *task = [session dataTaskWithRequest:req];
        [handle setCurrentTask:task];
        [task resume];
        dispatch_semaphore_wait(delegate.doneSem, DISPATCH_TIME_FOREVER);
        [handle setCurrentTask:nil];
        [session finishTasksAndInvalidate];

        if (outStatus) *outStatus = delegate.httpStatusCode;
        if (outNewBytes) *outNewBytes = delegate.bytesWrittenThisAttempt;

        if (handle.isCancelled) {
            if (delegate.shouldDiscardPartial || delegate.receivedBytes <= 0) {
                unlink(partURL.fileSystemRepresentation);
            } else if (outPartialOffset) {
                *outPartialOffset = delegate.receivedBytes;
            }
            if (error) *error = VIMUpdatesCancelledError();
            return NO;
        }
        if (delegate.failureError) {
            if (delegate.shouldDiscardPartial || delegate.receivedBytes <= 0) {
                unlink(partURL.fileSystemRepresentation);
            } else if (outPartialOffset) {
                *outPartialOffset = delegate.receivedBytes;
            }
            if (error) *error = delegate.failureError;
            return NO;
        }
        // Acquire .cache.lock ONLY during atomic commit so slow network transfers
        // never block concurrent cache reads, imports, or clearCache operations.
        int lockFD = [self acquireCacheLockAtDirectory:cacheDir];
        BOOL committed = NO;
        int savedErr = 0;
        @try {
            [NSFileManager.defaultManager createDirectoryAtURL:parent withIntermediateDirectories:YES attributes:nil error:nil];
            if (rename(partURL.fileSystemRepresentation, dst.fileSystemRepresentation) == 0) {
                committed = YES;
            } else {
                savedErr = errno;
            }
        } @finally {
            [self releaseCacheLock:lockFD];
        }
        if (!committed) {
            unlink(partURL.fileSystemRepresentation);
            if (error) *error = VIMUpdatesError(33, [NSString stringWithFormat:@"Could not commit downloaded update: %s", strerror(savedErr)]);
            return NO;
        }
        return YES;
    } @finally {
        [self releaseCacheLock:entryLockFD];
    }
}

+ (nullable NSArray<NSDictionary<NSString *, id> *> *)stagedUpdatesForEntries:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                                               cacheDirectory:(nullable NSURL *)cacheDir
                                                                        error:(NSError **)error {
    NSURL *base = cacheDir ?: [self cacheDirectoryURL];
    NSMutableArray<NSDictionary<NSString *, id> *> *staged = [NSMutableArray arrayWithCapacity:entries.count];
    for (VIMWindowsUpdateEntry *e in entries) {
        NSString *verified = nil;
        if (![self verifyCachedEntry:e cacheDirectory:base verifiedPath:&verified]) {
            if (error) {
                *error = VIMUpdatesError(34, [NSString stringWithFormat:@"Required update %@ (%@) is missing or failed SHA-256 verification.", e.kb, e.arch]);
            }
            return nil;
        }
        [staged addObject:@{
            @"order": @(e.order),
            @"kb": e.kb,
            @"isoFilename": e.isoFilename,
            @"filename": e.filename,
            @"localPath": verified,
            @"sha256": e.sha256,
            @"bytes": @(e.bytes),
        }];
    }
    return staged;
}

+ (NSString *)userFriendlyReasonForError:(nullable NSError *)error {
    if (!error) return VIMLocalized(@"winupdates.error.generic", @"Your Mac couldn’t finish downloading the updates from Microsoft.");
    NSString *preset = error.userInfo[VIMWindowsUpdateSummaryReasonKey];
    if ([preset isKindOfClass:NSString.class] && preset.length > 0) {
        return preset;
    }
    if ([error.domain isEqualToString:VIMWindowsUpdateCatalogErrorDomain]) {
        switch (error.code) {
            case 10:
            case 32:
                return VIMLocalized(@"winupdates.error.disallowed-redirect", @"The download was stopped because a redirect pointed outside Microsoft’s update servers.");
            case 11:
            case 13:
            case 15:
                return VIMLocalized(@"winupdates.error.interrupted", @"The download was interrupted before all files finished transferring.");
            case 16:
            case 26:
            case 34:
            case 42:
                return VIMLocalized(@"winupdates.error.verification-failed", @"A downloaded file didn’t pass Microsoft’s verification check.");
            case 12:
            case 14:
            case 24:
            case 25:
            case 27:
            case 33:
                return VIMLocalized(@"winupdates.error.local-disk", @"Your Mac couldn’t save the update file to the local cache. Check available disk space and permissions.");
            case 30:
            case 31:
                return VIMLocalized(@"winupdates.error.catalog-no-link", @"Microsoft’s update catalog didn’t provide a valid download link right now.");
            case 404:
            case 410:
                return VIMLocalized(@"winupdates.error.not-found", @"Microsoft’s update file wasn’t found at the expected address.");
            case 429:
                return VIMLocalized(@"winupdates.error.rate-limited", @"Microsoft’s update server is temporarily busy. Please try again in a moment.");
            default:
                if (error.code >= 500 && error.code < 600) {
                    return [NSString stringWithFormat:VIMLocalized(@"winupdates.error.server-5xx", @"Microsoft’s update server returned a temporary error (HTTP %ld)."), (long)error.code];
                }
                if (error.code >= 400 && error.code < 500) {
                    return [NSString stringWithFormat:VIMLocalized(@"winupdates.error.client-4xx", @"Microsoft’s update server refused the request (HTTP %ld)."), (long)error.code];
                }
                break;
        }
    }
    if ([error.domain isEqualToString:NSURLErrorDomain]) {
        switch (error.code) {
            case NSURLErrorNotConnectedToInternet:
            case NSURLErrorNetworkConnectionLost:
            case NSURLErrorCannotFindHost:
            case NSURLErrorCannotConnectToHost:
            case NSURLErrorDNSLookupFailed:
                return VIMLocalized(@"winupdates.error.unreachable", @"Your Mac couldn’t reach Microsoft’s update server. Check your internet connection.");
            case NSURLErrorTimedOut:
                return VIMLocalized(@"winupdates.error.timeout", @"The connection to Microsoft’s update server timed out.");
            case NSURLErrorSecureConnectionFailed:
            case NSURLErrorServerCertificateHasBadDate:
            case NSURLErrorServerCertificateUntrusted:
                return VIMLocalized(@"winupdates.error.tls", @"A secure connection to Microsoft’s update server couldn’t be established.");
            default:
                return VIMLocalized(@"winupdates.error.connection-interrupted", @"The connection to Microsoft’s update server was interrupted.");
        }
    }
    return VIMLocalized(@"winupdates.error.generic", @"Your Mac couldn’t finish downloading the updates from Microsoft.");
}

+ (BOOL)downloadEntryWithRetries:(VIMWindowsUpdateEntry *)entry
                         fromURL:(NSURL *)sourceURL
                      entryIndex:(NSUInteger)entryIndex
                      totalCount:(NSUInteger)totalCount
                      baseOffset:(int64_t)baseOffset
                      totalBytes:(int64_t)totalBytes
                  isFallbackPass:(BOOL)isFallbackPass
                  cacheDirectory:(NSURL *)cacheDir
                          handle:(VIMWindowsUpdateDownloadHandle *)handle
                      emitStatus:(void (^)(VIMWindowsUpdateProgress *status))emitStatus
                   outHTTPStatus:(NSInteger *)outStatus
                           error:(NSError **)error {
    NSArray<NSNumber *> *delays = VIMUpdateRetryDelays();
    NSInteger lastStatus = 0;
    NSError *lastErr = nil;
    NSUInteger consecutiveFailures = 0;
    NSUInteger totalAttempts = 0;

    while (totalAttempts < VIMWindowsUpdateMaxTotalAttempts) {
        totalAttempts++;
        if (handle.isCancelled) {
            lastErr = VIMUpdatesCancelledError();
            break;
        }
        NSUInteger curAttempt = totalAttempts;
        void (^onBytes)(int64_t, double) = ^(int64_t recvd, double bps) {
            int64_t agg = baseOffset + recvd;
            VIMWindowsUpdateProgress *st = [VIMWindowsUpdateProgress new];
            st.completedBytes = agg;
            st.totalBytes = totalBytes;
            st.bytesPerSecond = bps;
            st.currentIndex = entryIndex;
            st.totalCount = totalCount;
            st.currentKB = entry.kb;
            st.attempt = curAttempt;
            st.maxAttempts = VIMWindowsUpdateMaxAttempts;
            st.retrying = (curAttempt > 1);
            st.usingFallbackCatalog = isFallbackPass;
            NSString *guestLabel = VIMUpdateGuestDisplayName(entry.guest);
            NSString *speedStr = VIMFormatUpdateSpeed(bps);
            if (speedStr.length) {
                st.statusMessage = [NSString stringWithFormat:VIMLocalized(@"winupdates.progress.downloading-speed", @"Downloading %@ updates (%lu/%lu · %@ · %@)…"),
                                    guestLabel,
                                    (unsigned long)entryIndex, (unsigned long)totalCount,
                                    VIMFormatUpdateProgressPair(agg, totalBytes), speedStr];
            } else {
                st.statusMessage = [NSString stringWithFormat:VIMLocalized(@"winupdates.progress.downloading", @"Downloading %@ updates (%lu/%lu · %@)…"),
                                    guestLabel,
                                    (unsigned long)entryIndex, (unsigned long)totalCount,
                                    VIMFormatUpdateProgressPair(agg, totalBytes)];
            }
            emitStatus(st);
        };

        NSInteger status = 0;
        int64_t newBytes = 0;
        int64_t partialOffset = 0;
        NSError *attemptErr = nil;
        BOOL ok = [self downloadSingleEntry:entry
                                    fromURL:sourceURL
                             cacheDirectory:cacheDir
                                     handle:handle
                                 onProgress:onBytes
                              outHTTPStatus:&status
                                outNewBytes:&newBytes
                           outPartialOffset:&partialOffset
                                      error:&attemptErr];
        lastStatus = status;
        if (ok) {
            if (outStatus) *outStatus = status;
            return YES;
        }
        lastErr = attemptErr ?: VIMUpdatesError(35, [NSString stringWithFormat:@"Failed to download %@.", entry.kb]);

        if (handle.isCancelled || VIMIsUserCancelledError(lastErr)) break;
        if (VIMIsSecurityOrLocalDiskError(lastErr)) break;
        if (VIMIsNonRetryableHTTPStatus(status)) break;
        // 404/410 on primary CDN URL: break immediately to query DownloadDialog.aspx.
        if (!isFallbackPass && (status == 404 || status == 410)) break;

        if (newBytes >= VIMWindowsUpdateProgressThresholdBytes && partialOffset > 0) {
            // Made real forward byte progress before mid-stream drop: allow bounded resume.
            consecutiveFailures = 0;
        } else {
            consecutiveFailures++;
        }

        if (consecutiveFailures < VIMWindowsUpdateMaxAttempts && totalAttempts < VIMWindowsUpdateMaxTotalAttempts) {
            VIMWindowsUpdateProgress *retrySt = [VIMWindowsUpdateProgress new];
            retrySt.completedBytes = baseOffset + partialOffset;
            retrySt.totalBytes = totalBytes;
            retrySt.bytesPerSecond = 0.0;
            retrySt.currentIndex = entryIndex;
            retrySt.totalCount = totalCount;
            retrySt.currentKB = entry.kb;
            retrySt.attempt = curAttempt + 1;
            retrySt.maxAttempts = VIMWindowsUpdateMaxAttempts;
            retrySt.retrying = YES;
            retrySt.usingFallbackCatalog = isFallbackPass;
            if (partialOffset > 0) {
                retrySt.statusMessage = [NSString stringWithFormat:VIMLocalized(@"winupdates.progress.resuming", @"Connection interrupted — resuming update %lu of %lu…"),
                                         (unsigned long)entryIndex, (unsigned long)totalCount];
            } else {
                retrySt.statusMessage = [NSString stringWithFormat:VIMLocalized(@"winupdates.progress.retrying", @"Connection interrupted — retrying update %lu of %lu…"),
                                         (unsigned long)entryIndex, (unsigned long)totalCount];
            }
            emitStatus(retrySt);

            NSUInteger backoffStep = consecutiveFailures > 0 ? (consecutiveFailures - 1) : 0;
            NSUInteger delayIdx = MIN(backoffStep, delays.count > 0 ? delays.count - 1 : 0);
            NSTimeInterval delay = delays.count > 0 ? delays[delayIdx].doubleValue : (backoffStep == 0 ? 1.0 : 3.0);
            if (![handle waitForRetryDelaySeconds:delay]) {
                lastErr = VIMUpdatesCancelledError();
                break;
            }
        } else {
            break;
        }
    }

    if (outStatus) *outStatus = lastStatus;
    if (error) *error = lastErr;
    return NO;
}

+ (VIMWindowsUpdateDownloadHandle *)ensureEntriesCached:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                         cacheDirectory:(nullable NSURL *)cacheDir
                                         statusProgress:(void (^_Nullable)(VIMWindowsUpdateProgress *))statusProgress
                                             completion:(void (^)(BOOL, NSArray<NSDictionary<NSString *, id> *> * _Nullable, NSError * _Nullable))completion {
    VIMWindowsUpdateDownloadHandle *handle = [VIMWindowsUpdateDownloadHandle new];
    NSURL *base = cacheDir ?: [self cacheDirectoryURL];
    NSArray<VIMWindowsUpdateEntry *> *list = [entries copy] ?: @[];

    void (^emitStatus)(VIMWindowsUpdateProgress *) = ^(VIMWindowsUpdateProgress *st) {
        if (!statusProgress) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            statusProgress(st);
        });
    };

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if (!list.count) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completion) completion(YES, @[], nil);
            });
            return;
        }

        // Check optional explicit read-only seed env var before hitting the network.
        [self importFromSeedEnvironmentForEntries:list cacheDirectory:base];

        int64_t totalBytes = 0;
        for (VIMWindowsUpdateEntry *e in list) totalBytes += e.bytes;

        int64_t completedBeforeCurrent = 0;
        NSUInteger completedCount = 0;
        NSError *failure = nil;
        NSString *failedKB = nil;

        for (NSUInteger idx = 0; idx < list.count; idx++) {
            VIMWindowsUpdateEntry *e = list[idx];
            NSUInteger oneBased = idx + 1;
            if (handle.isCancelled) {
                failure = VIMUpdatesCancelledError();
                break;
            }
            if ([self verifyCachedEntry:e cacheDirectory:base verifiedPath:nil]) {
                completedBeforeCurrent += e.bytes;
                completedCount++;
                VIMWindowsUpdateProgress *st = [VIMWindowsUpdateProgress new];
                st.completedBytes = completedBeforeCurrent;
                st.totalBytes = totalBytes;
                st.currentIndex = oneBased;
                st.totalCount = list.count;
                st.currentKB = e.kb;
                st.attempt = 1;
                st.maxAttempts = VIMWindowsUpdateMaxAttempts;
                st.statusMessage = [NSString stringWithFormat:VIMLocalized(@"winupdates.progress.downloading", @"Downloading %@ updates (%lu/%lu · %@)…"),
                                    VIMUpdateGuestDisplayName(e.guest),
                                    (unsigned long)oneBased, (unsigned long)list.count,
                                    VIMFormatUpdateProgressPair(completedBeforeCurrent, totalBytes)];
                emitStatus(st);
                continue;
            }

            // Download to a pid+UUID-unique .part file WITHOUT holding .cache.lock
            // across slow network I/O; downloadSingleEntry acquires .cache.lock
            // narrowly during atomic rename() commit so every completed file stays
            // safely preserved if a later file fails.
            NSURL *primaryURL = [NSURL URLWithString:e.url];
            NSInteger primaryStatus = 0;
            NSError *entryErr = nil;
            BOOL ok = [self downloadEntryWithRetries:e
                                             fromURL:primaryURL
                                          entryIndex:oneBased
                                          totalCount:list.count
                                          baseOffset:completedBeforeCurrent
                                          totalBytes:totalBytes
                                      isFallbackPass:NO
                                      cacheDirectory:base
                                              handle:handle
                                          emitStatus:emitStatus
                                       outHTTPStatus:&primaryStatus
                                               error:&entryErr];

            // On HTTP 404/410 OR exhausted primary retries (non-security, non-disk,
            // non-cancel), query Microsoft DownloadDialog.aspx for a fresh CDN URL.
            if (!ok &&
                !handle.isCancelled &&
                !VIMIsUserCancelledError(entryErr) &&
                !VIMIsSecurityOrLocalDiskError(entryErr) &&
                !VIMIsNonRetryableHTTPStatus(primaryStatus) &&
                e.updateID.length > 0) {
                VIMWindowsUpdateProgress *fbSt = [VIMWindowsUpdateProgress new];
                fbSt.completedBytes = completedBeforeCurrent;
                fbSt.totalBytes = totalBytes;
                fbSt.currentIndex = oneBased;
                fbSt.totalCount = list.count;
                fbSt.currentKB = e.kb;
                fbSt.attempt = 1;
                fbSt.maxAttempts = VIMWindowsUpdateMaxAttempts;
                fbSt.retrying = YES;
                fbSt.usingFallbackCatalog = YES;
                fbSt.statusMessage = [NSString stringWithFormat:VIMLocalized(@"winupdates.progress.lookup-alternate", @"Looking up alternate Microsoft link (update %lu of %lu)…"),
                                      (unsigned long)oneBased, (unsigned long)list.count];
                emitStatus(fbSt);

                NSError *dialogErr = nil;
                NSURL *fallbackURL = [self resolveFallbackDownloadURLForUpdateID:e.updateID
                                                               preferredFilename:e.filename
                                                                          handle:handle
                                                                           error:&dialogErr];
                if (fallbackURL && ![fallbackURL.absoluteString isEqualToString:primaryURL.absoluteString]) {
                    NSError *fbErr = nil;
                    NSInteger fbStatus = 0;
                    ok = [self downloadEntryWithRetries:e
                                                fromURL:fallbackURL
                                             entryIndex:oneBased
                                             totalCount:list.count
                                             baseOffset:completedBeforeCurrent
                                             totalBytes:totalBytes
                                         isFallbackPass:YES
                                         cacheDirectory:base
                                                 handle:handle
                                             emitStatus:emitStatus
                                          outHTTPStatus:&fbStatus
                                                  error:&fbErr];
                    if (!ok && fbErr) {
                        entryErr = fbErr;
                    }
                } else if (dialogErr && (VIMIsSecurityOrLocalDiskError(dialogErr) || VIMIsUserCancelledError(dialogErr))) {
                    entryErr = dialogErr;
                }
            }

            if (!ok) {
                failedKB = e.kb;
                failure = entryErr ?: VIMUpdatesError(35, [NSString stringWithFormat:@"Failed to download %@.", e.kb]);
                break;
            }
            completedBeforeCurrent += e.bytes;
            completedCount++;
            VIMWindowsUpdateProgress *doneSt = [VIMWindowsUpdateProgress new];
            doneSt.completedBytes = completedBeforeCurrent;
            doneSt.totalBytes = totalBytes;
            doneSt.currentIndex = oneBased;
            doneSt.totalCount = list.count;
            doneSt.currentKB = e.kb;
            doneSt.attempt = 1;
            doneSt.maxAttempts = VIMWindowsUpdateMaxAttempts;
            doneSt.statusMessage = [NSString stringWithFormat:VIMLocalized(@"winupdates.progress.downloading", @"Downloading %@ updates (%lu/%lu · %@)…"),
                                    VIMUpdateGuestDisplayName(e.guest),
                                    (unsigned long)oneBased, (unsigned long)list.count,
                                    VIMFormatUpdateProgressPair(completedBeforeCurrent, totalBytes)];
            emitStatus(doneSt);
        }

        NSArray<NSDictionary<NSString *, id> *> *staged = nil;
        if (!failure) {
            staged = [self stagedUpdatesForEntries:list cacheDirectory:base error:&failure];
        }
        if (failure && !VIMIsUserCancelledError(failure)) {
            NSMutableDictionary *info = [failure.userInfo mutableCopy] ?: [NSMutableDictionary dictionary];
            info[VIMWindowsUpdateCompletedCountKey] = @(completedCount);
            info[VIMWindowsUpdateTotalCountKey] = @(list.count);
            if (failedKB.length) info[VIMWindowsUpdateFailedKBKey] = failedKB;
            info[VIMWindowsUpdateSummaryReasonKey] = [self userFriendlyReasonForError:failure];
            failure = [NSError errorWithDomain:failure.domain code:failure.code userInfo:info];
        }
        BOOL ok = (failure == nil && staged != nil);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(ok, staged, failure);
        });
    });

    return handle;
}

+ (VIMWindowsUpdateDownloadHandle *)ensureEntriesCached:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                         cacheDirectory:(nullable NSURL *)cacheDir
                                               progress:(void (^_Nullable)(int64_t, int64_t, NSString *))progress
                                             completion:(void (^)(BOOL, NSArray<NSDictionary<NSString *, id> *> * _Nullable, NSError * _Nullable))completion {
    return [self ensureEntriesCached:entries
                      cacheDirectory:cacheDir
                      statusProgress:progress ? ^(VIMWindowsUpdateProgress *st) {
                          progress(st.completedBytes, st.totalBytes, st.currentKB);
                      } : nil
                          completion:completion];
}

+ (BOOL)createTransientUpdatesISOForStagedUpdates:(NSArray<NSDictionary<NSString *, id> *> *)stagedUpdates
                                            guest:(NSString *)guest
                                             arch:(NSString *)arch
                                            build:(NSUInteger)build
                                        outputURL:(NSURL *)outputISOURL
                                            error:(NSError **)error {
    if (!stagedUpdates.count) {
        if (error) *error = VIMUpdatesError(40, @"No staged updates provided for VAGWindowsUpdates.iso.");
        return NO;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *tmpDir = [NSTemporaryDirectory() stringByAppendingPathComponent:[@"vag-updates-iso-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    if (![fm createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    BOOL ok = NO;
    @try {
        NSString *updatesDir = [tmpDir stringByAppendingPathComponent:@"updates"];
        if (![fm createDirectoryAtPath:updatesDir withIntermediateDirectories:YES attributes:nil error:error]) return NO;

        NSString *tag = [NSString stringWithFormat:
            @"Product=VirtualAeroGlassWindowsUpdates\r\nGuest=%@\r\nArch=%@\r\nBuild=%lu\r\n",
            guest ?: @"win7", arch ?: @"x64", (unsigned long)build];
        if (![tag writeToFile:[tmpDir stringByAppendingPathComponent:@"VAG_UPDATES.TAG"]
                   atomically:YES encoding:NSASCIIStringEncoding error:error]) return NO;

        NSMutableArray<NSDictionary<NSString *, id> *> *manifestEntries = [NSMutableArray arrayWithCapacity:stagedUpdates.count];
        for (NSDictionary<NSString *, id> *u in stagedUpdates) {
            NSString *srcPath = [u[@"localPath"] isKindOfClass:NSString.class] ? u[@"localPath"] : @"";
            NSString *isoName = [u[@"isoFilename"] isKindOfClass:NSString.class] ? u[@"isoFilename"] : @"";
            NSString *kb = [u[@"kb"] isKindOfClass:NSString.class] ? u[@"kb"] : @"";
            NSString *sha = [u[@"sha256"] isKindOfClass:NSString.class] ? [(NSString *)u[@"sha256"] lowercaseString] : @"";
            NSNumber *orderNum = [u[@"order"] isKindOfClass:NSNumber.class] ? u[@"order"] : @(manifestEntries.count + 1);
            NSNumber *bytesNum = [u[@"bytes"] isKindOfClass:NSNumber.class] ? u[@"bytes"] : @0;
            if (!srcPath.length || !VIMIsSafePathToken(isoName, 60) || ![[isoName.pathExtension lowercaseString] isEqualToString:@"msu"]) {
                if (error) *error = VIMUpdatesError(41, @"Invalid update filename for transient VAGWindowsUpdates.iso.");
                return NO;
            }
            // Re-verify SHA-256 before staging into transient ISO.
            NSString *actualSHA = [self sha256HexOfFileAtPath:srcPath expectedBytes:bytesNum.longLongValue error:error];
            if (!actualSHA || ![actualSHA isEqualToString:sha]) {
                if (error && !*error) *error = VIMUpdatesError(42, [NSString stringWithFormat:@"Update %@ failed SHA-256 check before ISO assembly.", kb]);
                return NO;
            }
            NSString *dstFile = [updatesDir stringByAppendingPathComponent:isoName];
            if (![fm copyItemAtPath:srcPath toPath:dstFile error:error]) return NO;
            [manifestEntries addObject:@{
                @"order": orderNum,
                @"kb": kb,
                @"isoFilename": isoName,
                @"sha256": sha,
                @"bytes": bytesNum,
            }];
        }

        NSDictionary *manifest = @{
            @"schemaVersion": @1,
            @"guest": guest ?: @"win7",
            @"arch": arch ?: @"x64",
            @"build": @(build),
            @"updates": manifestEntries,
        };
        NSData *manifestData = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingPrettyPrinted error:error];
        if (!manifestData) return NO;
        if (![manifestData writeToFile:[updatesDir stringByAppendingPathComponent:@"manifest.json"] options:NSDataWritingAtomic error:error]) return NO;

        // Manual Administrator fallback script using expand.exe + dism.exe (Win7+) or pkgmgr.exe (Vista).
        // Uses flat subroutines (:install_one / :install_cab) with guarded rd /s /q and no parenthesized set+%VAR% expansion.
        NSString *cmdScript =
            @"@echo off\r\n"
             "setlocal EnableExtensions\r\n"
             "set \"SYSDIR=%SystemRoot%\\System32\"\r\n"
             "if exist \"%SystemRoot%\\Sysnative\\expand.exe\" set \"SYSDIR=%SystemRoot%\\Sysnative\"\r\n"
             "set \"ROOT=%~dp0\"\r\n"
             "set \"BASE_TMP=%TEMP%\"\r\n"
             "if not defined BASE_TMP set \"BASE_TMP=%SystemRoot%\\Temp\"\r\n"
             "if not defined BASE_TMP set \"BASE_TMP=%SystemDrive%\\Temp\"\r\n"
             "if not defined BASE_TMP exit /b 1\r\n"
             "set \"WORK=%BASE_TMP%\\vag-msu-work\"\r\n"
             "if not exist \"%WORK%\" mkdir \"%WORK%\" >nul 2>&1\r\n"
             "for /f \"delims=\" %%F in ('dir /b /on \"%ROOT%updates\\*.msu\"') do call :install_one \"%%F\"\r\n"
             "echo Done. Please restart Windows to finish applying updates.\r\n"
             "endlocal\r\n"
             "exit /b 0\r\n"
             "\r\n"
             ":install_one\r\n"
             "if \"%~1\"==\"\" exit /b 0\r\n"
             "if \"%~n1\"==\"\" exit /b 0\r\n"
             "echo Installing %~1 ...\r\n"
             "set \"SUB=%WORK%\\%~n1\"\r\n"
             "if defined SUB if exist \"%SUB%\" rd /s /q \"%SUB%\" >nul 2>&1\r\n"
             "mkdir \"%SUB%\" >nul 2>&1\r\n"
             "\"%SYSDIR%\\expand.exe\" -F:Windows*.cab \"%ROOT%updates\\%~1\" \"%SUB%\" >nul\r\n"
             "for /f \"delims=\" %%C in ('dir /b \"%SUB%\\Windows*.cab\" 2^>nul') do call :install_cab \"%SUB%\\%%C\"\r\n"
             "if defined SUB if exist \"%SUB%\" rd /s /q \"%SUB%\" >nul 2>&1\r\n"
             "exit /b 0\r\n"
             "\r\n"
             ":install_cab\r\n"
             "if \"%~1\"==\"\" exit /b 0\r\n"
             "if exist \"%SYSDIR%\\dism.exe\" (\r\n"
             "    \"%SYSDIR%\\dism.exe\" /Online /Add-Package /PackagePath:\"%~1\" /Quiet /NoRestart\r\n"
             "    exit /b 0\r\n"
             ")\r\n"
             "start \"\" /wait \"%SYSDIR%\\pkgmgr.exe\" /ip /m:\"%~1\" /quiet /norestart\r\n"
             "exit /b 0\r\n";
        if (![cmdScript writeToFile:[tmpDir stringByAppendingPathComponent:@"InstallUpdates.cmd"]
                         atomically:YES encoding:NSASCIIStringEncoding error:error]) return NO;

        [fm removeItemAtURL:outputISOURL error:nil];
        NSTask *task = [NSTask new];
        task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
        task.arguments = @[@"makehybrid", @"-iso", @"-joliet", @"-default-volume-name", @"VAG_UPDATES",
                           @"-o", outputISOURL.path, tmpDir];
        task.standardOutput = [NSPipe pipe];
        task.standardError = [NSPipe pipe];
        if (![task launchAndReturnError:error]) return NO;
        [task waitUntilExit];
        ok = (task.terminationStatus == 0) && [fm isReadableFileAtPath:outputISOURL.path];
        if (!ok && error && !*error) {
            *error = VIMUpdatesError(43, @"Could not package transient VAGWindowsUpdates.iso.");
        }
    } @finally {
        [fm removeItemAtPath:tmpDir error:nil];
    }
    return ok;
}

+ (uint64_t)totalCacheSizeBytesAtDirectory:(nullable NSURL *)cacheDir fileCount:(NSUInteger *)outFileCount {
    NSURL *base = cacheDir ?: [self cacheDirectoryURL];
    NSFileManager *fm = NSFileManager.defaultManager;
    uint64_t total = 0;
    NSUInteger count = 0;
    NSDirectoryEnumerator<NSURL *> *en = [fm enumeratorAtURL:base
                                  includingPropertiesForKeys:@[NSURLIsRegularFileKey, NSURLFileSizeKey]
                                                     options:NSDirectoryEnumerationSkipsHiddenFiles
                                                errorHandler:nil];
    for (NSURL *u in en) {
        NSString *name = u.lastPathComponent;
        if ([name hasSuffix:@".partial"] || [name hasSuffix:@".part"] || [name hasSuffix:@".lock"]) continue;
        NSNumber *isReg = nil;
        NSNumber *sz = nil;
        if ([u getResourceValue:&isReg forKey:NSURLIsRegularFileKey error:nil] && isReg.boolValue) {
            if ([u getResourceValue:&sz forKey:NSURLFileSizeKey error:nil]) {
                total += sz.unsignedLongLongValue;
            }
            count++;
        }
    }
    if (outFileCount) *outFileCount = count;
    return total;
}

+ (BOOL)clearCacheAtDirectory:(nullable NSURL *)cacheDir error:(NSError **)error {
    NSURL *base = cacheDir ?: [self cacheDirectoryURL];
    NSFileManager *fm = NSFileManager.defaultManager;
    int lockFD = [self acquireCacheLockAtDirectory:base];
    BOOL ok = YES;
    @try {
        NSArray<NSURL *> *children = [fm contentsOfDirectoryAtURL:base
                                       includingPropertiesForKeys:nil
                                                          options:0
                                                            error:error];
        if (!children) {
            ok = ![fm fileExistsAtPath:base.path];
        } else {
            for (NSURL *child in children) {
                NSString *name = child.lastPathComponent;
                if ([name isEqualToString:@".cache.lock"] || [name hasSuffix:@".lock"]) continue;
                if (![fm removeItemAtURL:child error:error]) {
                    ok = NO;
                    break;
                }
            }
        }
    } @finally {
        [self releaseCacheLock:lockFD];
    }
    return ok;
}

#ifdef VAG_TESTING_UPDATE_CATALOG
+ (void)setTestingAllowedLoopbackPort:(NSInteger)port
                            dialogURL:(nullable NSURL *)dialogURL
                          retryDelays:(nullable NSArray<NSNumber *> *)delays {
    sTestAllowedLoopbackPort = port;
    sTestDialogURL = dialogURL;
    sTestRetryDelays = [delays copy];
}
#endif

@end
