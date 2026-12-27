#import "VIMD3DMetalPartialZipDownloader.h"
#import "VIMLocalization.h"
#include <errno.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

NSErrorDomain const VIMD3DMetalPartialZipErrorDomain = @"VirtualIntelMac.D3DMetal.PartialZip";
NSString *const VIMD3DMetalCrossOverAppcastURLString = @"https://www.codeweavers.com/xml/versions/cxmac.xml";

static const uint32_t kZipSigLFH = 0x04034b50u;
static const uint32_t kZipSigCDFH = 0x02014b50u;
static const uint32_t kZipSigEOCD = 0x06054b50u;
static const uint32_t kZipSigZIP64EOCD = 0x06064b50u;
static const uint32_t kZipSigZIP64Locator = 0x07064b50u;

static const uint16_t kZipMethodStored = 0u;
static const uint16_t kZipMethodDeflate = 8u;

static const uint64_t kZipMaxTailSearchBytes = 65536ULL + 22ULL;
static const uint64_t kZipMaxCentralDirectoryBytes = 128ULL * 1024ULL * 1024ULL;
static const uint64_t kZipPreflightMachOBytes = 65536ULL;
static const uint64_t kZipCoalesceGapBytes = 65536ULL;
static const uint64_t kZipCoalesceMaxChunkBytes = 8ULL * 1024ULL * 1024ULL;
static const uint64_t kZipStreamChunkBytes = 16ULL * 1024ULL * 1024ULL;
static const uint64_t kZipMaxSingleRangeBytes = 64ULL * 1024ULL * 1024ULL;
static const uint64_t kZipLFHExtraSafetyMargin = 512ULL;
static const NSUInteger kZipMaxFrameworkEntryCount = 512u;
static const uint64_t kZipMaxSingleEntryUncompressedBytes = 256ULL * 1024ULL * 1024ULL;
static const uint64_t kZipMaxTotalFrameworkUncompressedBytes = 1024ULL * 1024ULL * 1024ULL;
static const uint64_t kZipMaxAppcastBytes = 2ULL * 1024ULL * 1024ULL;

static NSError *VIMPartialZipError(VIMD3DMetalPartialZipErrorCode code, NSString *message) {
    return [NSError errorWithDomain:VIMD3DMetalPartialZipErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"Partial ZIP download error."}];
}

static inline BOOL VIMCheckedAddU64(uint64_t a, uint64_t b, uint64_t *out) {
    return !__builtin_add_overflow(a, b, out);
}

static inline uint16_t VIMReadLE16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t VIMReadLE32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t VIMReadLE64(const uint8_t *p) {
    return (uint64_t)VIMReadLE32(p) | ((uint64_t)VIMReadLE32(p + 4) << 32);
}

static BOOL VIMParseStrictUInt64(NSString *_Nullable str, uint64_t *outVal) {
    if (!str.length) return NO;
    NSString *trimmed = [str stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!trimmed.length) return NO;
    const char *cstr = trimmed.UTF8String;
    if (!cstr || cstr[0] < '0' || cstr[0] > '9') return NO;
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(cstr, &end, 10);
    if (errno == ERANGE || !end || end == cstr || *end != '\0') return NO;
    if (outVal) *outVal = (uint64_t)val;
    return YES;
}

static BOOL VIMIsStrongETag(NSString *_Nullable etag) {
    if (!etag.length) return NO;
    NSString *t = [etag stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (t.length < 2) return NO;
    if ([t hasPrefix:@"W/"] || [t hasPrefix:@"w/"]) return NO;
    return [t hasPrefix:@"\""] && [t hasSuffix:@"\""];
}

static BOOL VIMIsSafeHTTPRedirect(NSURL *_Nullable fromURL, NSURL *_Nullable toURL) {
    if (!toURL) return NO;
    NSString *toScheme = toURL.scheme.lowercaseString ?: @"";
    if (![toScheme isEqualToString:@"https"] && ![toScheme isEqualToString:@"http"]) {
        return NO;
    }
    NSString *fromScheme = fromURL.scheme.lowercaseString ?: @"";
    if ([fromScheme isEqualToString:@"https"] && [toScheme isEqualToString:@"http"]) {
        return NO; // Block HTTPS -> HTTP protocol downgrade.
    }
    return YES;
}

static BOOL VIMURLsShareOrigin(NSURL *_Nullable a, NSURL *_Nullable b) {
    if (!a || !b) return NO;
    NSString *sa = a.scheme.lowercaseString ?: @"";
    NSString *sb = b.scheme.lowercaseString ?: @"";
    if (![sa isEqualToString:sb]) return NO;
    NSString *ha = a.host.lowercaseString ?: @"";
    NSString *hb = b.host.lowercaseString ?: @"";
    if (![ha isEqualToString:hb]) return NO;
    NSInteger pa = a.port ? a.port.integerValue : ([sa isEqualToString:@"https"] ? 443 : 80);
    NSInteger pb = b.port ? b.port.integerValue : ([sb isEqualToString:@"https"] ? 443 : 80);
    return pa == pb;
}

static NSComparisonResult VIMCompareSemanticVersionStrings(NSString *_Nullable a, NSString *_Nullable b) {
    NSArray<NSString *> *pa = [(a ?: @"") componentsSeparatedByCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@".-_ "]];
    NSArray<NSString *> *pb = [(b ?: @"") componentsSeparatedByCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@".-_ "]];
    NSUInteger count = MAX(pa.count, pb.count);
    for (NSUInteger i = 0; i < count; i++) {
        NSString *sa = i < pa.count ? pa[i] : @"0";
        NSString *sb = i < pb.count ? pb[i] : @"0";
        uint64_t na = 0, nb = 0;
        BOOL isNumA = VIMParseStrictUInt64(sa, &na);
        BOOL isNumB = VIMParseStrictUInt64(sb, &nb);
        if (isNumA && isNumB) {
            if (na != nb) return na < nb ? NSOrderedAscending : NSOrderedDescending;
        } else {
            NSComparisonResult cmp = [sa localizedStandardCompare:sb];
            if (cmp != NSOrderedSame) return cmp;
        }
    }
    return NSOrderedSame;
}

#pragma mark - Model Readwrite Extensions

@interface VIMD3DMetalAppcastEntry ()
@property(nonatomic, copy, readwrite) NSString *title;
@property(nonatomic, copy, readwrite, nullable) NSString *version;
@property(nonatomic, copy, readwrite, nullable) NSString *shortVersion;
@property(nonatomic, strong, readwrite) NSURL *enclosureURL;
@property(nonatomic, readwrite) uint64_t expectedLength;
@end
@implementation VIMD3DMetalAppcastEntry
@end

@interface VIMD3DMetalPartialZipCandidate ()
@property(nonatomic, copy, readwrite) NSString *frameworkPrefix;
@property(nonatomic, copy, readwrite, nullable) NSString *shortVersion;
@property(nonatomic, copy, readwrite, nullable) NSString *bundleVersion;
@property(nonatomic, readwrite) BOOL hasARM64;
@property(nonatomic, readwrite) BOOL hasX86_64;
@property(nonatomic, readwrite) uint64_t sourceVersionDecimal;
@property(nonatomic, copy, readwrite, nullable) NSString *sourceVersionDisplay;
@property(nonatomic, readwrite) BOOL hasMinOS;
@property(nonatomic, copy, readwrite, nullable) NSString *requiredMinOSString;
@property(nonatomic, readwrite) BOOL compatible;
@property(nonatomic, copy, readwrite, nullable) NSString *rejectionReason;
@property(nonatomic, readwrite) NSUInteger entryCount;
@property(nonatomic, readwrite) uint64_t compressedBytes;
@property(nonatomic, readwrite) uint64_t uncompressedBytes;
@end
@implementation VIMD3DMetalPartialZipCandidate
- (NSString *)displayVersion {
    if (self.shortVersion.length) return self.shortVersion;
    if (self.bundleVersion.length) return self.bundleVersion;
    return @"unknown";
}
@end

@interface VIMD3DMetalPartialZipProbeResult ()
@property(nonatomic, strong, readwrite) NSURL *sourceURL;
@property(nonatomic, readwrite) uint64_t archiveSize;
@property(nonatomic, readwrite) uint64_t bytesTransferred;
@property(nonatomic, readwrite) NSUInteger httpRequestCount;
@property(nonatomic, copy, readwrite) NSArray<VIMD3DMetalPartialZipCandidate *> *candidates;
@property(nonatomic, strong, readwrite, nullable) VIMD3DMetalPartialZipCandidate *selectedCandidate;
@property(nonatomic, readwrite) BOOL compatible;
@property(nonatomic, copy, readwrite) NSString *summaryMessage;
@end
@implementation VIMD3DMetalPartialZipProbeResult
@end

@interface VIMD3DMetalPartialZipResult ()
@property(nonatomic, strong, readwrite) VIMD3DMetalValidationResult *validation;
@property(nonatomic, strong, readwrite) VIMD3DMetalPartialZipProbeResult *probe;
@property(nonatomic, copy, readwrite) NSString *frameworkPath;
@property(nonatomic, readwrite) uint64_t bytesTransferred;
@property(nonatomic, readwrite) uint64_t archiveSize;
@property(nonatomic, readwrite) NSUInteger httpRequestCount;
@property(nonatomic, readwrite) NSUInteger extractedEntryCount;
@end
@implementation VIMD3DMetalPartialZipResult
@end

#pragma mark - Internal ZIP Structures

@interface VIMZipCDEntry : NSObject
@property(nonatomic, copy) NSString *name;
@property(nonatomic, copy) NSData *rawNameData;
@property(nonatomic, copy) NSString *relativePath; // path relative to frameworkPrefix
@property(nonatomic) uint16_t versionMadeBy;
@property(nonatomic) uint16_t flags;
@property(nonatomic) uint16_t method;
@property(nonatomic) uint32_t crc32Value;
@property(nonatomic) uint64_t compressedSize;
@property(nonatomic) uint64_t uncompressedSize;
@property(nonatomic) uint16_t fileNameLength;
@property(nonatomic) uint16_t cdExtraLength;
@property(nonatomic) uint32_t externalAttr;
@property(nonatomic) uint64_t localHeaderOffset;
@property(nonatomic, readonly) BOOL isDirectory;
@property(nonatomic, readonly) BOOL isSymlink;
@property(nonatomic, readonly) mode_t unixMode;
@end

@implementation VIMZipCDEntry
- (BOOL)isDirectory {
    if ([self.name hasSuffix:@"/"]) return YES;
    mode_t m = self.unixMode;
    return ((m & S_IFMT) == S_IFDIR);
}
- (BOOL)isSymlink {
    mode_t m = self.unixMode;
    return ((m & S_IFMT) == S_IFLNK);
}
- (mode_t)unixMode {
    uint8_t hostOS = (uint8_t)(self.versionMadeBy >> 8);
    if (hostOS == 3 /* UNIX */ || hostOS == 19 /* macOS/OSX */) {
        return (mode_t)((self.externalAttr >> 16) & 0xFFFFu);
    }
    mode_t hi = (mode_t)((self.externalAttr >> 16) & 0xFFFFu);
    if ((hi & S_IFMT) == S_IFLNK || (hi & S_IFMT) == S_IFREG || (hi & S_IFMT) == S_IFDIR) {
        return hi;
    }
    return 0;
}
@end

@interface VIMByteSpan : NSObject
@property(nonatomic) uint64_t start;
@property(nonatomic) uint64_t end; // inclusive
@property(nonatomic, strong) NSMutableArray<VIMZipCDEntry *> *entries;
@end
@implementation VIMByteSpan
- (instancetype)init {
    if ((self = [super init])) _entries = [NSMutableArray new];
    return self;
}
@end

#pragma mark - Sparkle XML Appcast Parser & Fetch Delegate

@interface VIMSparkleAppcastParser : NSObject <NSXMLParserDelegate>
@property(nonatomic) BOOL inItem;
@property(nonatomic) BOOL inTitle;
@property(nonatomic, strong) NSMutableString *currentTitle;
@property(nonatomic, strong) NSMutableArray<VIMD3DMetalAppcastEntry *> *zipEntries;
@end

@implementation VIMSparkleAppcastParser

- (instancetype)init {
    if ((self = [super init])) {
        _zipEntries = [NSMutableArray new];
    }
    return self;
}

- (void)parser:(NSXMLParser *)parser didStartElement:(NSString *)elementName
  namespaceURI:(nullable NSString *)namespaceURI
 qualifiedName:(nullable NSString *)qName
    attributes:(NSDictionary<NSString *, NSString *> *)attributeDict {
    (void)parser; (void)namespaceURI; (void)qName;
    if ([elementName isEqualToString:@"item"]) {
        self.inItem = YES;
        self.currentTitle = [NSMutableString new];
    } else if (self.inItem && [elementName isEqualToString:@"title"]) {
        self.inTitle = YES;
        [self.currentTitle setString:@""];
    } else if (self.inItem && [elementName isEqualToString:@"enclosure"]) {
        NSString *urlStr = attributeDict[@"url"];
        NSURL *url = urlStr.length ? [NSURL URLWithString:urlStr] : nil;
        if (!url || ![url.scheme.lowercaseString isEqualToString:@"https"]) return;
        if (![url.pathExtension.lowercaseString isEqualToString:@"zip"]) return;

        VIMD3DMetalAppcastEntry *entry = [VIMD3DMetalAppcastEntry new];
        entry.title = [self.currentTitle stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
        entry.version = attributeDict[@"sparkle:version"] ?: attributeDict[@"version"];
        entry.shortVersion = attributeDict[@"sparkle:shortVersionString"] ?: attributeDict[@"shortVersionString"];
        entry.enclosureURL = url;
        uint64_t parsedLen = 0;
        if (VIMParseStrictUInt64(attributeDict[@"length"], &parsedLen)) {
            entry.expectedLength = parsedLen;
        }
        [self.zipEntries addObject:entry];
    }
}

- (void)parser:(NSXMLParser *)parser foundCharacters:(NSString *)string {
    (void)parser;
    if (self.inItem && self.inTitle) {
        [self.currentTitle appendString:string];
    }
}

- (void)parser:(NSXMLParser *)parser didEndElement:(NSString *)elementName
  namespaceURI:(nullable NSString *)namespaceURI
 qualifiedName:(nullable NSString *)qName {
    (void)parser; (void)namespaceURI; (void)qName;
    if ([elementName isEqualToString:@"title"]) {
        self.inTitle = NO;
    } else if ([elementName isEqualToString:@"item"]) {
        self.inItem = NO;
        self.inTitle = NO;
    }
}

@end

@interface VIMAppcastFetchDelegate : NSObject <NSURLSessionDataDelegate, NSURLSessionTaskDelegate>
@property(nonatomic, strong) NSMutableData *buffer;
@property(nonatomic, strong, nullable) NSHTTPURLResponse *httpResponse;
@property(nonatomic, strong, nullable) NSError *validationError;
@property(nonatomic, copy) void (^completion)(VIMD3DMetalAppcastEntry *_Nullable entry, NSError *_Nullable error);
@end

@implementation VIMAppcastFetchDelegate

- (instancetype)initWithCompletion:(void (^)(VIMD3DMetalAppcastEntry *_Nullable, NSError *_Nullable))completion {
    if ((self = [super init])) {
        _buffer = [NSMutableData new];
        _completion = [completion copy];
    }
    return self;
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest *_Nullable))completionHandler {
    (void)session;
    NSURL *fromURL = response.URL ?: task.originalRequest.URL;
    if (!VIMIsSafeHTTPRedirect(fromURL, request.URL)) {
        self.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorSecurityViolation,
            VIMLocalized(@"d3dmetal.pzip.redirect-blocked", @"Blocked unsafe HTTP redirect (protocol downgrade or non-HTTP scheme)."));
        completionHandler(nil);
        return;
    }
    NSMutableURLRequest *mut = [request mutableCopy];
    if (!VIMURLsShareOrigin(fromURL, request.URL)) {
        [mut setValue:nil forHTTPHeaderField:@"Authorization"];
        [mut setValue:nil forHTTPHeaderField:@"Cookie"];
        [mut setValue:nil forHTTPHeaderField:@"Proxy-Authorization"];
    }
    completionHandler(mut);
}

- (void)URLSession:(NSURLSession *)session
          dataTask:(NSURLSessionDataTask *)dataTask
didReceiveResponse:(NSURLResponse *)response
 completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    (void)session;
    if (![response isKindOfClass:NSHTTPURLResponse.class]) {
        self.validationError = VIMPartialZipError(VIMD3DMetalPartialZipErrorHTTPStatus, @"Non-HTTP response received.");
        completionHandler(NSURLSessionResponseCancel);
        return;
    }
    NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
    self.httpResponse = http;
    if (http.statusCode < 200 || http.statusCode >= 300) {
        self.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorHTTPStatus,
            [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.appcast-http-error", @"Appcast server returned HTTP %ld."), (long)http.statusCode]);
        completionHandler(NSURLSessionResponseCancel);
        return;
    }
    if (http.expectedContentLength > (long long)kZipMaxAppcastBytes) {
        self.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorAppcastParseFailed,
            VIMLocalized(@"d3dmetal.pzip.appcast-too-large", @"Appcast XML feed exceeded maximum allowed size."));
        completionHandler(NSURLSessionResponseCancel);
        return;
    }
    (void)dataTask;
    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session
          dataTask:(NSURLSessionDataTask *)dataTask
    didReceiveData:(NSData *)data {
    (void)session;
    if (self.validationError) return;
    if ((uint64_t)self.buffer.length + (uint64_t)data.length > kZipMaxAppcastBytes) {
        self.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorAppcastParseFailed,
            VIMLocalized(@"d3dmetal.pzip.appcast-too-large", @"Appcast XML feed exceeded maximum allowed size."));
        [dataTask cancel];
        return;
    }
    [self.buffer appendData:data];
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
didCompleteWithError:(nullable NSError *)error {
    (void)task;
    [session finishTasksAndInvalidate];
    void (^cb)(VIMD3DMetalAppcastEntry *_Nullable, NSError *_Nullable) = self.completion;
    self.completion = nil;

    NSError *finalErr = self.validationError ?: error;
    VIMD3DMetalAppcastEntry *entry = nil;
    if (!finalErr) {
        entry = [VIMD3DMetalPartialZipDownloader parseSparkleAppcastData:self.buffer error:&finalErr];
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        if (cb) cb(entry, finalErr);
    });
}

@end

#pragma mark - Strict HTTP Range Client

static BOOL VIMParseContentRangeHeader(NSString *_Nullable header,
                                       uint64_t *outStart,
                                       uint64_t *outEnd,
                                       uint64_t *outTotal) {
    if (!header.length) return NO;
    NSString *trimmed = [header stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSRegularExpression *rx = [NSRegularExpression regularExpressionWithPattern:@"^bytes\\s+([0-9]+)-([0-9]+)/([0-9]+)$"
                                                                        options:NSRegularExpressionCaseInsensitive
                                                                          error:nil];
    NSTextCheckingResult *m = [rx firstMatchInString:trimmed options:0 range:NSMakeRange(0, trimmed.length)];
    if (!m || m.numberOfRanges < 4) return NO;
    uint64_t s = 0, e = 0, t = 0;
    if (!VIMParseStrictUInt64([trimmed substringWithRange:[m rangeAtIndex:1]], &s)) return NO;
    if (!VIMParseStrictUInt64([trimmed substringWithRange:[m rangeAtIndex:2]], &e)) return NO;
    if (!VIMParseStrictUInt64([trimmed substringWithRange:[m rangeAtIndex:3]], &t)) return NO;
    if (e < s || e >= t) return NO;
    if (outStart) *outStart = s;
    if (outEnd) *outEnd = e;
    if (outTotal) *outTotal = t;
    return YES;
}

static NSString *_Nullable VIMHTTPHeaderCaseInsensitive(NSHTTPURLResponse *resp, NSString *name) {
    for (NSString *k in resp.allHeaderFields) {
        if ([k.lowercaseString isEqualToString:name.lowercaseString]) {
            id v = resp.allHeaderFields[k];
            if ([v isKindOfClass:NSString.class]) return (NSString *)v;
            if ([v respondsToSelector:@selector(stringValue)]) return [v stringValue];
        }
    }
    return nil;
}

@interface VIMRangeRequestState : NSObject
@property(nonatomic) BOOL isHead;
@property(nonatomic) BOOL isProbeZero;
@property(nonatomic) uint64_t requestedStart;
@property(nonatomic) uint64_t requestedEnd;
@property(nonatomic) uint64_t expectedTotalSize;
@property(nonatomic, copy, nullable) NSString *expectedStrongETag;
@property(nonatomic, copy, nullable) NSString *expectedLastModified;
@property(nonatomic, strong) NSMutableData *buffer;
@property(nonatomic, strong, nullable) NSHTTPURLResponse *httpResponse;
@property(nonatomic, strong, nullable) NSError *validationError;
@property(nonatomic, strong) dispatch_semaphore_t sem;
@property(nonatomic, copy, nullable) void (^onBytesReceived)(uint64_t chunkBytes);
@end

@implementation VIMRangeRequestState
- (instancetype)init {
    if ((self = [super init])) {
        _buffer = [NSMutableData new];
        _sem = dispatch_semaphore_create(0);
    }
    return self;
}
@end

@interface VIMHTTPRangeClient : NSObject <NSURLSessionDataDelegate, NSURLSessionTaskDelegate>
@property(nonatomic, strong) NSURLSession *session;
@property(nonatomic, strong) NSMutableDictionary<NSNumber *, VIMRangeRequestState *> *states;
@property(nonatomic, strong) NSMutableDictionary<NSNumber *, NSURLSessionTask *> *activeTasks;
@property(nonatomic, strong) NSLock *stateLock;
@property(nonatomic, strong) NSURL *resolvedURL;
@property(nonatomic) uint64_t totalSize;
@property(nonatomic, copy, nullable) NSString *strongETag;
@property(nonatomic, copy, nullable) NSString *lastModified;
@property(nonatomic) _Atomic uint64_t bytesTransferredAtomic;
@property(nonatomic) _Atomic NSUInteger requestCountAtomic;
@property(nonatomic) _Atomic BOOL cancelledAtomic;
@end

@implementation VIMHTTPRangeClient

- (instancetype)initWithURL:(NSURL *)url {
    if ((self = [super init])) {
        _resolvedURL = url;
        _states = [NSMutableDictionary new];
        _activeTasks = [NSMutableDictionary new];
        _stateLock = [NSLock new];
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.URLCache = nil;
        cfg.HTTPCookieStorage = nil;
        cfg.HTTPShouldSetCookies = NO;
        cfg.URLCredentialStorage = nil;
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        cfg.timeoutIntervalForRequest = 30.0;
        cfg.timeoutIntervalForResource = 600.0;
        cfg.HTTPAdditionalHeaders = @{@"User-Agent": @"ChimeraVM-PartialZip/1.0"};
        NSOperationQueue *delegateQueue = [NSOperationQueue new];
        delegateQueue.maxConcurrentOperationCount = 1;
        _session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:delegateQueue];
    }
    return self;
}

- (void)invalidate {
    [self cancel];
    [self.session invalidateAndCancel];
}

- (uint64_t)bytesTransferred {
    return atomic_load(&_bytesTransferredAtomic);
}

- (NSUInteger)httpRequestCount {
    return atomic_load(&_requestCountAtomic);
}

- (BOOL)isCancelled {
    return atomic_load(&_cancelledAtomic);
}

- (void)cancel {
    [self.stateLock lock];
    atomic_store(&_cancelledAtomic, YES);
    NSArray<NSURLSessionTask *> *tasksToCancel = self.activeTasks.allValues.copy;
    [self.stateLock unlock];
    for (NSURLSessionTask *t in tasksToCancel) {
        [t cancel];
    }
}

- (BOOL)enqueueAndStartTask:(NSURLSessionDataTask *)task state:(VIMRangeRequestState *)st {
    [self.stateLock lock];
    if (atomic_load(&_cancelledAtomic)) {
        [self.stateLock unlock];
        return NO;
    }
    NSNumber *key = @(task.taskIdentifier);
    self.states[key] = st;
    self.activeTasks[key] = task;
    [self.stateLock unlock];
    atomic_fetch_add(&_requestCountAtomic, 1);
    [task resume];
    return YES;
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest *_Nullable))completionHandler {
    (void)session;
    [self.stateLock lock];
    VIMRangeRequestState *st = self.states[@(task.taskIdentifier)];
    [self.stateLock unlock];

    NSURL *fromURL = response.URL ?: task.originalRequest.URL;
    if (!VIMIsSafeHTTPRedirect(fromURL, request.URL)) {
        if (st && !st.validationError) {
            st.validationError = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorSecurityViolation,
                VIMLocalized(@"d3dmetal.pzip.redirect-blocked", @"Blocked unsafe HTTP redirect (protocol downgrade or non-HTTP scheme)."));
        }
        completionHandler(nil);
        return;
    }

    NSMutableURLRequest *mut = [request mutableCopy];
    if (!VIMURLsShareOrigin(fromURL, request.URL)) {
        [mut setValue:nil forHTTPHeaderField:@"Authorization"];
        [mut setValue:nil forHTTPHeaderField:@"Cookie"];
        [mut setValue:nil forHTTPHeaderField:@"Proxy-Authorization"];
    }
    NSString *origRange = [task.originalRequest valueForHTTPHeaderField:@"Range"];
    if (origRange.length && ![mut valueForHTTPHeaderField:@"Range"].length) {
        [mut setValue:origRange forHTTPHeaderField:@"Range"];
    }
    NSString *origIfRange = [task.originalRequest valueForHTTPHeaderField:@"If-Range"];
    if (origIfRange.length && ![mut valueForHTTPHeaderField:@"If-Range"].length) {
        [mut setValue:origIfRange forHTTPHeaderField:@"If-Range"];
    }
    completionHandler(mut);
}

- (void)URLSession:(NSURLSession *)session
          dataTask:(NSURLSessionDataTask *)dataTask
didReceiveResponse:(NSURLResponse *)response
 completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    (void)session;
    [self.stateLock lock];
    VIMRangeRequestState *st = self.states[@(dataTask.taskIdentifier)];
    [self.stateLock unlock];

    if (!st || self.isCancelled) {
        completionHandler(NSURLSessionResponseCancel);
        return;
    }

    if (![response isKindOfClass:NSHTTPURLResponse.class]) {
        st.validationError = VIMPartialZipError(VIMD3DMetalPartialZipErrorHTTPStatus, @"Non-HTTP response received.");
        completionHandler(NSURLSessionResponseCancel);
        return;
    }

    NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
    st.httpResponse = http;

    if (st.isHead) {
        completionHandler(NSURLSessionResponseAllow);
        return;
    }

    NSInteger code = http.statusCode;
    NSString *respETag = VIMHTTPHeaderCaseInsensitive(http, @"ETag");
    NSString *respLastMod = VIMHTTPHeaderCaseInsensitive(http, @"Last-Modified");

    if (code == 200) {
        BOOL etagChanged = st.expectedStrongETag.length && (!respETag.length || ![respETag isEqualToString:st.expectedStrongETag]);
        BOOL lastModChanged = !st.expectedStrongETag.length && st.expectedLastModified.length && (!respLastMod.length || ![respLastMod isEqualToString:st.expectedLastModified]);
        if (etagChanged || lastModChanged) {
            st.validationError = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorETagMismatch,
                VIMLocalized(@"d3dmetal.pzip.etag-mismatch", @"Remote archive changed during download (ETag mismatch). Please retry."));
        } else {
            st.validationError = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorRangeNotSupported,
                VIMLocalized(@"d3dmetal.pzip.range-unsupported", @"Server returned HTTP 200 instead of 206 Partial Content; HTTP Range requests are required for Partial ZIP."));
        }
        completionHandler(NSURLSessionResponseCancel);
        return;
    }

    if (code != 206) {
        st.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorHTTPStatus,
            [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.http-error", @"Server returned HTTP %ld while fetching archive range."), (long)code]);
        completionHandler(NSURLSessionResponseCancel);
        return;
    }

    // Strict validator check on 206: if we captured a strong ETag (or Last-Modified fallback),
    // require the server to still return the exact same validator on subsequent 206 responses.
    if (st.expectedStrongETag.length) {
        if (!respETag.length || ![respETag isEqualToString:st.expectedStrongETag]) {
            st.validationError = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorETagMismatch,
                VIMLocalized(@"d3dmetal.pzip.etag-mismatch", @"Remote archive changed during download (ETag mismatch). Please retry."));
            completionHandler(NSURLSessionResponseCancel);
            return;
        }
    } else if (st.expectedLastModified.length) {
        if (!respLastMod.length || ![respLastMod isEqualToString:st.expectedLastModified]) {
            st.validationError = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorETagMismatch,
                VIMLocalized(@"d3dmetal.pzip.etag-mismatch", @"Remote archive changed during download (ETag mismatch). Please retry."));
            completionHandler(NSURLSessionResponseCancel);
            return;
        }
    }

    NSString *contentRange = VIMHTTPHeaderCaseInsensitive(http, @"Content-Range");
    uint64_t rStart = 0, rEnd = 0, rTotal = 0;
    if (!VIMParseContentRangeHeader(contentRange, &rStart, &rEnd, &rTotal)) {
        st.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorInvalidContentRange,
            [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.invalid-content-range", @"Server returned an invalid Content-Range header (%@)."), contentRange ?: @"missing"]);
        completionHandler(NSURLSessionResponseCancel);
        return;
    }

    if (st.isProbeZero) {
        if (rStart != 0 || rEnd != 0 || rTotal <= 22) {
            st.validationError = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorInvalidContentRange,
                VIMLocalized(@"d3dmetal.pzip.invalid-probe-range", @"Server returned an unexpected Content-Range for the initial 1-byte probe."));
            completionHandler(NSURLSessionResponseCancel);
            return;
        }
        st.expectedTotalSize = rTotal;
    } else {
        if (rStart != st.requestedStart || rEnd != st.requestedEnd || rTotal != st.expectedTotalSize) {
            st.validationError = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorInvalidContentRange,
                [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.range-mismatch", @"Server returned Content-Range %llu-%llu/%llu instead of expected %llu-%llu/%llu."),
                 rStart, rEnd, rTotal, st.requestedStart, st.requestedEnd, st.expectedTotalSize]);
            completionHandler(NSURLSessionResponseCancel);
            return;
        }
    }

    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session
          dataTask:(NSURLSessionDataTask *)dataTask
    didReceiveData:(NSData *)data {
    (void)session;
    [self.stateLock lock];
    VIMRangeRequestState *st = self.states[@(dataTask.taskIdentifier)];
    [self.stateLock unlock];
    if (!st || st.validationError || self.isCancelled) return;

    uint64_t expectedLen = st.isHead ? 0 : (st.requestedEnd - st.requestedStart + 1ULL);
    if (!st.isHead && ((uint64_t)data.length > expectedLen || (uint64_t)st.buffer.length > expectedLen - (uint64_t)data.length)) {
        st.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorInvalidContentRange,
            VIMLocalized(@"d3dmetal.pzip.oversized-body", @"Server sent more bytes than requested for the HTTP range."));
        [dataTask cancel];
        return;
    }

    if (!st.isHead) {
        [st.buffer appendData:data];
    }
    atomic_fetch_add(&_bytesTransferredAtomic, (uint64_t)data.length);
    if (st.onBytesReceived) st.onBytesReceived((uint64_t)data.length);
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
didCompleteWithError:(nullable NSError *)error {
    (void)session;
    NSNumber *key = @(task.taskIdentifier);
    [self.stateLock lock];
    VIMRangeRequestState *st = self.states[key];
    [self.states removeObjectForKey:key];
    [self.activeTasks removeObjectForKey:key];
    [self.stateLock unlock];

    if (!st) return;
    if (!st.validationError && error) {
        if (self.isCancelled || ([error.domain isEqualToString:NSURLErrorDomain] && error.code == NSURLErrorCancelled)) {
            st.validationError = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        } else {
            st.validationError = error;
        }
    }
    dispatch_semaphore_signal(st.sem);
}

- (void)captureValidatorsFromResponse:(NSHTTPURLResponse *)resp {
    NSString *rawETag = VIMHTTPHeaderCaseInsensitive(resp, @"ETag");
    self.strongETag = VIMIsStrongETag(rawETag) ? [rawETag stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] : nil;
    NSString *lm = VIMHTTPHeaderCaseInsensitive(resp, @"Last-Modified");
    self.lastModified = lm.length ? [lm stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] : nil;
}

- (BOOL)probeServerCapabilitiesWithError:(NSError **)error {
    if (self.isCancelled) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        return NO;
    }

    // Step 1: Try HEAD first.
    NSMutableURLRequest *headReq = [NSMutableURLRequest requestWithURL:self.resolvedURL];
    headReq.HTTPMethod = @"HEAD";
    headReq.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;

    VIMRangeRequestState *headState = [VIMRangeRequestState new];
    headState.isHead = YES;
    NSURLSessionDataTask *headTask = [self.session dataTaskWithRequest:headReq];
    if (![self enqueueAndStartTask:headTask state:headState]) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        return NO;
    }
    dispatch_semaphore_wait(headState.sem, DISPATCH_TIME_FOREVER);

    if (self.isCancelled) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        return NO;
    }
    if (headState.validationError && headState.validationError.domain == VIMD3DMetalPartialZipErrorDomain &&
        headState.validationError.code == VIMD3DMetalPartialZipErrorSecurityViolation) {
        if (error) *error = headState.validationError;
        return NO;
    }

    if (!headState.validationError && headState.httpResponse.statusCode == 200) {
        NSString *acceptRanges = VIMHTTPHeaderCaseInsensitive(headState.httpResponse, @"Accept-Ranges").lowercaseString ?: @"";
        NSString *contentLengthStr = VIMHTTPHeaderCaseInsensitive(headState.httpResponse, @"Content-Length");
        uint64_t len = 0;
        if ([acceptRanges containsString:@"bytes"] && VIMParseStrictUInt64(contentLengthStr, &len) && len > 22) {
            self.totalSize = len;
            [self captureValidatorsFromResponse:headState.httpResponse];
            if (headState.httpResponse.URL) self.resolvedURL = headState.httpResponse.URL;
            return YES;
        }
    }

    // Step 2: Fallback to GET Range: bytes=0-0 (also verifies 206 when HEAD omitted Accept-Ranges or returned 405).
    NSMutableURLRequest *probeReq = [NSMutableURLRequest requestWithURL:self.resolvedURL];
    probeReq.HTTPMethod = @"GET";
    probeReq.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [probeReq setValue:@"bytes=0-0" forHTTPHeaderField:@"Range"];

    VIMRangeRequestState *probeState = [VIMRangeRequestState new];
    probeState.isProbeZero = YES;
    probeState.requestedStart = 0;
    probeState.requestedEnd = 0;
    NSURLSessionDataTask *probeTask = [self.session dataTaskWithRequest:probeReq];
    if (![self enqueueAndStartTask:probeTask state:probeState]) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        return NO;
    }
    dispatch_semaphore_wait(probeState.sem, DISPATCH_TIME_FOREVER);

    if (probeState.validationError) {
        if (error) *error = probeState.validationError;
        return NO;
    }
    if (probeState.expectedTotalSize <= 22) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.too-small", @"Remote file is too small to be a valid ZIP archive."));
        return NO;
    }

    self.totalSize = probeState.expectedTotalSize;
    [self captureValidatorsFromResponse:probeState.httpResponse];
    if (probeState.httpResponse.URL) self.resolvedURL = probeState.httpResponse.URL;
    return YES;
}

- (nullable NSData *)fetchRangeStart:(uint64_t)start
                                 end:(uint64_t)end
                     onBytesReceived:(nullable void (^)(uint64_t chunkBytes))onBytes
                               error:(NSError **)error {
    if (self.isCancelled) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        return nil;
    }
    if (end < start || end >= self.totalSize) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.oob-range", @"Requested ZIP byte range exceeds archive bounds."));
        return nil;
    }
    uint64_t reqLen = (end - start) + 1ULL;
    if (reqLen > kZipMaxSingleRangeBytes) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation, VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
        return nil;
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:self.resolvedURL];
    req.HTTPMethod = @"GET";
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [req setValue:[NSString stringWithFormat:@"bytes=%llu-%llu", start, end] forHTTPHeaderField:@"Range"];
    if (self.strongETag.length) {
        [req setValue:self.strongETag forHTTPHeaderField:@"If-Range"];
    } else if (self.lastModified.length) {
        [req setValue:self.lastModified forHTTPHeaderField:@"If-Range"];
    }

    VIMRangeRequestState *st = [VIMRangeRequestState new];
    st.requestedStart = start;
    st.requestedEnd = end;
    st.expectedTotalSize = self.totalSize;
    st.expectedStrongETag = self.strongETag;
    st.expectedLastModified = self.lastModified;
    st.onBytesReceived = onBytes;

    NSURLSessionDataTask *task = [self.session dataTaskWithRequest:req];
    if (![self enqueueAndStartTask:task state:st]) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        return nil;
    }
    dispatch_semaphore_wait(st.sem, DISPATCH_TIME_FOREVER);

    if (st.validationError) {
        if (error) *error = st.validationError;
        return nil;
    }
    if ((uint64_t)st.buffer.length != reqLen) {
        if (error) *error = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorInvalidContentRange,
            [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.short-read", @"Truncated HTTP range read (%lu of %llu bytes)."),
             (unsigned long)st.buffer.length, reqLen]);
        return nil;
    }
    return st.buffer;
}

- (nullable NSData *)fetchRangeChunkedStart:(uint64_t)start
                                        end:(uint64_t)end
                                   maxBytes:(uint64_t)maxBytes
                            onBytesReceived:(nullable void (^)(uint64_t chunkBytes))onBytes
                                      error:(NSError **)error {
    if (end < start || end >= self.totalSize) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.oob-range", @"Requested ZIP byte range exceeds archive bounds."));
        return nil;
    }
    uint64_t totalLen = (end - start) + 1ULL;
    if (totalLen > maxBytes) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation, VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
        return nil;
    }
    if (totalLen <= kZipStreamChunkBytes) {
        return [self fetchRangeStart:start end:end onBytesReceived:onBytes error:error];
    }

    NSMutableData *combined = [NSMutableData dataWithCapacity:(NSUInteger)totalLen];
    uint64_t cursor = start;
    while (cursor <= end) {
        uint64_t remaining = (end - cursor) + 1ULL;
        uint64_t step = MIN(remaining, kZipStreamChunkBytes);
        NSData *part = [self fetchRangeStart:cursor end:(cursor + step - 1ULL) onBytesReceived:onBytes error:error];
        if (!part) return nil;
        [combined appendData:part];
        cursor += step;
    }
    return combined;
}

@end

#pragma mark - ZIP Security & Decompression Helpers

static BOOL VIMIsSafeRelativeEntryPath(NSString *relPath) {
    if (!relPath.length) return NO;
    if ([relPath hasPrefix:@"/"] || [relPath hasSuffix:@"/"] || [relPath containsString:@"\\"]) return NO;
    if ([relPath rangeOfString:@"\0"].location != NSNotFound) return NO;
    NSArray<NSString *> *parts = [relPath componentsSeparatedByString:@"/"];
    for (NSString *part in parts) {
        if (!part.length || [part isEqualToString:@".."] || [part isEqualToString:@"."]) return NO;
    }
    return YES;
}

static BOOL VIMIsSafeSymlinkTarget(NSString *target, NSString *symlinkRelPath) {
    if (!target.length) return NO;
    if ([target hasPrefix:@"/"] || [target containsString:@"\\"]) return NO;
    if ([target rangeOfString:@"\0"].location != NSNotFound) return NO;

    NSMutableArray<NSString *> *stack = [NSMutableArray new];
    NSString *parentRel = [symlinkRelPath stringByDeletingLastPathComponent];
    if (parentRel.length && ![parentRel isEqualToString:@"."]) {
        for (NSString *comp in [parentRel componentsSeparatedByString:@"/"]) {
            if (comp.length && ![comp isEqualToString:@"."]) [stack addObject:comp];
        }
    }
    for (NSString *comp in [target componentsSeparatedByString:@"/"]) {
        if (!comp.length || [comp isEqualToString:@"."]) continue;
        if ([comp isEqualToString:@".."]) {
            if (stack.count == 0) return NO;
            [stack removeLastObject];
        } else {
            [stack addObject:comp];
        }
    }
    return YES;
}

static BOOL VIMEnsureSafeSubdirectoryPath(NSString *rootPath, NSString *relDir, NSError **error) {
    if (!relDir.length) return YES;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *cur = rootPath;
    for (NSString *comp in [relDir componentsSeparatedByString:@"/"]) {
        if (!comp.length || [comp isEqualToString:@"."] || [comp isEqualToString:@".."]) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                   [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), relDir]);
            return NO;
        }
        cur = [cur stringByAppendingPathComponent:comp];
        struct stat st;
        if (lstat(cur.fileSystemRepresentation, &st) == 0) {
            if (!S_ISDIR(st.st_mode)) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                       [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.duplicate-entry", @"Rejected ZIP archive with duplicate or colliding entry path “%@”."), relDir]);
                return NO;
            }
        } else {
            if (![fm createDirectoryAtPath:cur withIntermediateDirectories:NO attributes:nil error:error]) {
                return NO;
            }
        }
    }
    return YES;
}

static NSData *_Nullable VIMInflateRawDeflate(const uint8_t *src,
                                            size_t srcLen,
                                            uint64_t expectedOutLen,
                                            BOOL allowPartialPrefix,
                                            NSError **error) {
    if (expectedOutLen > kZipMaxSingleEntryUncompressedBytes) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                               VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
        return nil;
    }

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (inflateInit2(&strm, -MAX_WBITS) != Z_OK) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorDecompressionFailed, @"zlib inflateInit2 failed.");
        return nil;
    }

    NSMutableData *out = [NSMutableData dataWithCapacity:(NSUInteger)MIN(expectedOutLen, (uint64_t)(4 * 1024 * 1024))];
    uint8_t chunk[32768];

    strm.next_in = (Bytef *)src;
    strm.avail_in = (uInt)MIN(srcLen, (size_t)UINT_MAX);
    size_t consumedTotal = strm.avail_in;

    int ret = Z_OK;
    while (ret == Z_OK) {
        if (strm.avail_in == 0 && consumedTotal < srcLen) {
            size_t rem = srcLen - consumedTotal;
            uInt feed = (uInt)MIN(rem, (size_t)UINT_MAX);
            strm.next_in = (Bytef *)(src + consumedTotal);
            strm.avail_in = feed;
            consumedTotal += feed;
        }
        strm.next_out = chunk;
        strm.avail_out = sizeof(chunk);
        ret = inflate(&strm, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
            inflateEnd(&strm);
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorDecompressionFailed, [NSString stringWithFormat:@"zlib inflate failed (%d).", ret]);
            return nil;
        }
        size_t produced = sizeof(chunk) - strm.avail_out;
        if (produced > 0) {
            if ((uint64_t)produced > expectedOutLen || (uint64_t)out.length > expectedOutLen - (uint64_t)produced) {
                if (allowPartialPrefix) {
                    size_t take = (size_t)(expectedOutLen - (uint64_t)out.length);
                    if (take > 0) [out appendBytes:chunk length:take];
                    break;
                }
                inflateEnd(&strm);
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorDecompressionFailed, @"Decompressed entry exceeded declared uncompressed size.");
                return nil;
            }
            [out appendBytes:chunk length:produced];
            if (allowPartialPrefix && (uint64_t)out.length >= expectedOutLen) {
                break;
            }
        }
        if (ret == Z_BUF_ERROR) {
            if (allowPartialPrefix && out.length > 0) break;
            if (strm.avail_in == 0 && consumedTotal >= srcLen) break;
        }
    }

    inflateEnd(&strm);

    if (!allowPartialPrefix && (ret != Z_STREAM_END || (uint64_t)out.length != expectedOutLen)) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorDecompressionFailed, @"Decompressed entry was truncated or incomplete.");
        return nil;
    }
    return out;
}

static BOOL VIMValidateLFHAgainstEntry(const uint8_t *bytes,
                                       size_t len,
                                       VIMZipCDEntry *entry,
                                       uint64_t *outHeaderSize,
                                       NSError **error) {
    if (len < 30) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Truncated ZIP Local File Header.");
        return NO;
    }
    if (VIMReadLE32(bytes) != kZipSigLFH) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Invalid ZIP Local File Header signature.");
        return NO;
    }

    uint16_t lfhFlags = VIMReadLE16(bytes + 6);
    uint16_t lfhMethod = VIMReadLE16(bytes + 8);
    uint32_t lfhCRC = VIMReadLE32(bytes + 14);
    uint32_t lfhComp = VIMReadLE32(bytes + 18);
    uint32_t lfhUncomp = VIMReadLE32(bytes + 22);
    uint16_t nameLen = VIMReadLE16(bytes + 26);
    uint16_t extraLen = VIMReadLE16(bytes + 28);

    if (lfhFlags & 0x1u) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Encrypted ZIP entries are not supported.");
        return NO;
    }
    if (lfhMethod != entry.method || nameLen != entry.fileNameLength) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                               VIMLocalized(@"d3dmetal.pzip.lfh-mismatch", @"ZIP Local File Header does not match Central Directory metadata."));
        return NO;
    }
    if ((lfhFlags & 0x8u) == 0) {
        if (lfhCRC != 0 && lfhCRC != entry.crc32Value) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                                   VIMLocalized(@"d3dmetal.pzip.lfh-mismatch", @"ZIP Local File Header does not match Central Directory metadata."));
            return NO;
        }
        if (lfhComp != 0xFFFFFFFFu && (uint64_t)lfhComp != entry.compressedSize) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                                   VIMLocalized(@"d3dmetal.pzip.lfh-mismatch", @"ZIP Local File Header does not match Central Directory metadata."));
            return NO;
        }
        if (lfhUncomp != 0xFFFFFFFFu && (uint64_t)lfhUncomp != entry.uncompressedSize) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                                   VIMLocalized(@"d3dmetal.pzip.lfh-mismatch", @"ZIP Local File Header does not match Central Directory metadata."));
            return NO;
        }
    }
    if (entry.rawNameData.length == nameLen && len >= (size_t)30 + (size_t)nameLen) {
        if (memcmp(bytes + 30, entry.rawNameData.bytes, nameLen) != 0) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                                   VIMLocalized(@"d3dmetal.pzip.lfh-mismatch", @"ZIP Local File Header does not match Central Directory metadata."));
            return NO;
        }
    }

    uint64_t hdrSize = 30ULL + (uint64_t)nameLen + (uint64_t)extraLen;
    if (outHeaderSize) *outHeaderSize = hdrSize;
    return YES;
}

static BOOL VIMIsFatalPreflightError(NSError *_Nullable err) {
    if (!err) return NO;
    if (![err.domain isEqualToString:VIMD3DMetalPartialZipErrorDomain]) {
        // NSURLErrorDomain / POSIX / transport errors must propagate.
        return YES;
    }
    switch ((VIMD3DMetalPartialZipErrorCode)err.code) {
        case VIMD3DMetalPartialZipErrorCancelled:
        case VIMD3DMetalPartialZipErrorETagMismatch:
        case VIMD3DMetalPartialZipErrorRangeNotSupported:
        case VIMD3DMetalPartialZipErrorHTTPStatus:
        case VIMD3DMetalPartialZipErrorInvalidContentRange:
        case VIMD3DMetalPartialZipErrorSecurityViolation:
            return YES;
        default:
            return NO;
    }
}

#pragma mark - VIMD3DMetalPartialZipDownloader

@interface VIMD3DMetalPartialZipDownloader ()
@property(nonatomic, strong, nullable) VIMHTTPRangeClient *activeClient;
@property(nonatomic, strong) NSLock *clientLock;
@property(nonatomic) _Atomic BOOL cancelledAtomic;
@end

@implementation VIMD3DMetalPartialZipDownloader

- (instancetype)init {
    if ((self = [super init])) {
        _clientLock = [NSLock new];
    }
    return self;
}

- (void)cancel {
    atomic_store(&_cancelledAtomic, YES);
    [self.clientLock lock];
    VIMHTTPRangeClient *c = self.activeClient;
    [self.clientLock unlock];
    [c cancel];
}

#pragma mark - Appcast Support

+ (nullable VIMD3DMetalAppcastEntry *)parseSparkleAppcastData:(NSData *)xmlData error:(NSError **)error {
    if (!xmlData.length) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorAppcastParseFailed, VIMLocalized(@"d3dmetal.pzip.appcast-empty", @"CrossOver appcast feed was empty."));
        return nil;
    }
    if (xmlData.length > kZipMaxAppcastBytes) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorAppcastParseFailed, VIMLocalized(@"d3dmetal.pzip.appcast-too-large", @"Appcast XML feed exceeded maximum allowed size."));
        return nil;
    }

    VIMSparkleAppcastParser *delegate = [VIMSparkleAppcastParser new];
    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:xmlData];
    parser.shouldResolveExternalEntities = NO;
    parser.externalEntityResolvingPolicy = NSXMLParserResolveExternalEntitiesNever;
    parser.delegate = delegate;
    if (![parser parse]) {
        if (error) *error = parser.parserError ?: VIMPartialZipError(VIMD3DMetalPartialZipErrorAppcastParseFailed, VIMLocalized(@"d3dmetal.pzip.appcast-parse-failed", @"Could not parse CrossOver appcast XML feed."));
        return nil;
    }

    if (!delegate.zipEntries.count) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorAppcastParseFailed, VIMLocalized(@"d3dmetal.pzip.appcast-no-enclosure", @"No downloadable archive enclosure was found in the appcast feed."));
        return nil;
    }

    // Select the highest-version HTTPS .zip enclosure (ties preserve feed order).
    VIMD3DMetalAppcastEntry *best = delegate.zipEntries.firstObject;
    for (NSUInteger i = 1; i < delegate.zipEntries.count; i++) {
        VIMD3DMetalAppcastEntry *cand = delegate.zipEntries[i];
        NSString *bestVer = best.shortVersion.length ? best.shortVersion : best.version;
        NSString *candVer = cand.shortVersion.length ? cand.shortVersion : cand.version;
        if (VIMCompareSemanticVersionStrings(candVer, bestVer) == NSOrderedDescending) {
            best = cand;
        }
    }
    return best;
}

+ (NSURLSessionDataTask *)fetchCrossOverAppcastCompletion:(void (^)(VIMD3DMetalAppcastEntry *_Nullable latest, NSError *_Nullable error))completion {
    NSURL *url = [NSURL URLWithString:VIMD3DMetalCrossOverAppcastURLString];
    return [self fetchAppcastAtURL:url completion:completion];
}

+ (NSURLSessionDataTask *)fetchAppcastAtURL:(NSURL *)appcastURL
                                 completion:(void (^)(VIMD3DMetalAppcastEntry *_Nullable latest, NSError *_Nullable error))completion {
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.URLCache = nil;
    cfg.HTTPCookieStorage = nil;
    cfg.HTTPShouldSetCookies = NO;
    cfg.URLCredentialStorage = nil;
    cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    cfg.timeoutIntervalForRequest = 20.0;
    cfg.timeoutIntervalForResource = 30.0;
    cfg.HTTPAdditionalHeaders = @{@"User-Agent": @"ChimeraVM-PartialZip/1.0"};

    VIMAppcastFetchDelegate *delegate = [[VIMAppcastFetchDelegate alloc] initWithCompletion:completion];
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:appcastURL];
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    req.timeoutInterval = 20.0;

    NSURLSessionDataTask *task = [session dataTaskWithRequest:req];
    [task resume];
    return task;
}

#pragma mark - ZIP EOCD / ZIP64 / Central Directory Parsing

- (nullable NSData *)fetchCentralDirectoryWithClient:(VIMHTTPRangeClient *)client
                                         outCDEntries:(NSMutableDictionary<NSString *, NSMutableArray<VIMZipCDEntry *> *> *)entriesByRoot
                                                error:(NSError **)error {
    uint64_t totalSize = client.totalSize;
    uint64_t tailLen = MIN(totalSize, 4096ULL);
    uint64_t tailStart = totalSize - tailLen;

    NSData *tailData = [client fetchRangeStart:tailStart end:(totalSize - 1ULL) onBytesReceived:nil error:error];
    if (!tailData) return nil;

    const uint8_t *tb = (const uint8_t *)tailData.bytes;
    size_t tlen = tailData.length;
    if (tlen < 22) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-eocd", @"ZIP End of Central Directory was not found."));
        return nil;
    }

    // Locate EOCD scanning backwards from end (fast 4 KiB tail first; expand to 64 KiB + 22 for long comments).
    NSInteger eocdPos = -1;
    for (NSInteger pos = (NSInteger)tlen - 22; pos >= 0; pos--) {
        if (VIMReadLE32(tb + pos) == kZipSigEOCD) {
            uint16_t commentLen = VIMReadLE16(tb + pos + 20);
            if ((size_t)pos + 22u + (size_t)commentLen == tlen) {
                eocdPos = pos;
                break;
            }
        }
    }
    if (eocdPos < 0 && totalSize > tailLen) {
        tailLen = MIN(totalSize, kZipMaxTailSearchBytes);
        tailStart = totalSize - tailLen;
        tailData = [client fetchRangeStart:tailStart end:(totalSize - 1ULL) onBytesReceived:nil error:error];
        if (!tailData) return nil;
        tb = (const uint8_t *)tailData.bytes;
        tlen = tailData.length;
        for (NSInteger pos = (NSInteger)tlen - 22; pos >= 0; pos--) {
            if (VIMReadLE32(tb + pos) == kZipSigEOCD) {
                uint16_t commentLen = VIMReadLE16(tb + pos + 20);
                if ((size_t)pos + 22u + (size_t)commentLen == tlen) {
                    eocdPos = pos;
                    break;
                }
            }
        }
    }
    if (eocdPos < 0) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-eocd", @"ZIP End of Central Directory was not found."));
        return nil;
    }

    uint16_t diskNumber = VIMReadLE16(tb + eocdPos + 4);
    uint16_t cdStartDisk = VIMReadLE16(tb + eocdPos + 6);
    uint16_t diskEntries = VIMReadLE16(tb + eocdPos + 8);
    uint64_t entryCount = VIMReadLE16(tb + eocdPos + 10);
    uint64_t cdSize = VIMReadLE32(tb + eocdPos + 12);
    uint64_t cdOffset = VIMReadLE32(tb + eocdPos + 16);

    BOOL isMultiDisk32 = ((diskNumber != 0 && diskNumber != 0xFFFFu) ||
                          (cdStartDisk != 0 && cdStartDisk != 0xFFFFu) ||
                          (diskEntries != entryCount && diskEntries != 0xFFFFu && entryCount != 0xFFFFu));
    if (isMultiDisk32) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                               VIMLocalized(@"d3dmetal.pzip.multidisk-unsupported", @"Multi-disk ZIP archives are not supported."));
        return nil;
    }

    // Check for ZIP64 EOCD Locator immediately preceding EOCD (even if EOCD landed near tailStart).
    const uint8_t *locatorPtr = NULL;
    NSData *locatorFetched = nil;
    uint64_t eocdAbsOffset = tailStart + (uint64_t)eocdPos;
    if (eocdPos >= 20) {
        if (VIMReadLE32(tb + eocdPos - 20) == kZipSigZIP64Locator) {
            locatorPtr = tb + eocdPos - 20;
        }
    } else if (eocdAbsOffset >= 20ULL) {
        locatorFetched = [client fetchRangeStart:(eocdAbsOffset - 20ULL) end:(eocdAbsOffset - 1ULL) onBytesReceived:nil error:error];
        if (!locatorFetched) return nil;
        if (locatorFetched.length == 20 && VIMReadLE32((const uint8_t *)locatorFetched.bytes) == kZipSigZIP64Locator) {
            locatorPtr = (const uint8_t *)locatorFetched.bytes;
        }
    }

    // Distinguish exact 65,535-entry ZIP32 (valid 32-bit cdSize/cdOffset and no locator) from mandatory ZIP64.
    BOOL mustHaveZip64 = (cdSize == 0xFFFFFFFFu || cdOffset == 0xFFFFFFFFu || diskNumber == 0xFFFFu || cdStartDisk == 0xFFFFu);
    if (mustHaveZip64 && !locatorPtr) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-zip64-locator", @"ZIP64 archive is missing its ZIP64 EOCD Locator."));
        return nil;
    }
    if (locatorPtr) {
        uint32_t locDisk = VIMReadLE32(locatorPtr + 4);
        uint32_t locTotalDisks = VIMReadLE32(locatorPtr + 16);
        if (locDisk != 0 || (locTotalDisks != 0 && locTotalDisks != 1)) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                                   VIMLocalized(@"d3dmetal.pzip.multidisk-unsupported", @"Multi-disk ZIP archives are not supported."));
            return nil;
        }
        uint64_t zip64EOCDOffset = VIMReadLE64(locatorPtr + 8);
        uint64_t zip64EOCDEnd = 0;
        if (!VIMCheckedAddU64(zip64EOCDOffset, 56ULL, &zip64EOCDEnd) || zip64EOCDEnd > totalSize) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-zip64-offset", @"ZIP64 EOCD offset is out of bounds."));
            return nil;
        }

        const uint8_t *z64 = NULL;
        NSData *z64Fetched = nil;
        if (zip64EOCDOffset >= tailStart && (zip64EOCDOffset - tailStart) <= (uint64_t)tlen &&
            ((uint64_t)tlen - (zip64EOCDOffset - tailStart)) >= 56ULL) {
            z64 = tb + (zip64EOCDOffset - tailStart);
        } else {
            z64Fetched = [client fetchRangeStart:zip64EOCDOffset end:(zip64EOCDOffset + 55ULL) onBytesReceived:nil error:error];
            if (!z64Fetched) return nil;
            z64 = (const uint8_t *)z64Fetched.bytes;
        }

        if (VIMReadLE32(z64) != kZipSigZIP64EOCD) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-zip64-sig", @"Invalid ZIP64 End of Central Directory signature."));
            return nil;
        }
        uint32_t z64Disk = VIMReadLE32(z64 + 16);
        uint32_t z64CDStartDisk = VIMReadLE32(z64 + 20);
        uint64_t z64DiskEntries = VIMReadLE64(z64 + 24);
        entryCount = VIMReadLE64(z64 + 32);
        cdSize = VIMReadLE64(z64 + 40);
        cdOffset = VIMReadLE64(z64 + 48);
        if (z64Disk != 0 || z64CDStartDisk != 0 || z64DiskEntries != entryCount) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                                   VIMLocalized(@"d3dmetal.pzip.multidisk-unsupported", @"Multi-disk ZIP archives are not supported."));
            return nil;
        }
    }

    uint64_t cdEnd = 0;
    if (cdSize == 0 || cdSize > kZipMaxCentralDirectoryBytes || !VIMCheckedAddU64(cdOffset, cdSize, &cdEnd) || cdEnd > totalSize) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-cd", @"ZIP Central Directory bounds are invalid."));
        return nil;
    }

    NSData *cdData = [client fetchRangeChunkedStart:cdOffset end:(cdEnd - 1ULL) maxBytes:kZipMaxCentralDirectoryBytes onBytesReceived:nil error:error];
    if (!cdData) return nil;

    const uint8_t *cd = (const uint8_t *)cdData.bytes;
    size_t cdLen = cdData.length;
    size_t pos = 0;
    uint64_t parsedEntryCount = 0;

    while (pos <= cdLen && (cdLen - pos) >= 46u) {
        if (VIMReadLE32(cd + pos) != kZipSigCDFH) break;
        parsedEntryCount++;

        uint16_t verMadeBy = VIMReadLE16(cd + pos + 4);
        uint16_t flags = VIMReadLE16(cd + pos + 8);
        uint16_t method = VIMReadLE16(cd + pos + 10);
        uint32_t crc = VIMReadLE32(cd + pos + 16);
        uint64_t compSize = VIMReadLE32(cd + pos + 20);
        uint64_t uncompSize = VIMReadLE32(cd + pos + 24);
        uint16_t nameLen = VIMReadLE16(cd + pos + 28);
        uint16_t extraLen = VIMReadLE16(cd + pos + 30);
        uint16_t commentLen = VIMReadLE16(cd + pos + 32);
        uint32_t diskNumberStart = VIMReadLE16(cd + pos + 34);
        uint32_t extAttr = VIMReadLE32(cd + pos + 38);
        uint64_t lfhOffset = VIMReadLE32(cd + pos + 42);

        uint64_t entrySpan = 46ULL + (uint64_t)nameLen + (uint64_t)extraLen + (uint64_t)commentLen;
        if (entrySpan > (uint64_t)(cdLen - pos)) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-cd", @"ZIP Central Directory bounds are invalid."));
            return nil;
        }
        size_t nextPos = pos + (size_t)entrySpan;

        // Parse ZIP64 Extended Information Extra Field (0x0001) and require all sentinels to resolve.
        BOOL needUncomp64 = (uncompSize == 0xFFFFFFFFu);
        BOOL needComp64 = (compSize == 0xFFFFFFFFu);
        BOOL needOffset64 = (lfhOffset == 0xFFFFFFFFu);
        BOOL needDisk64 = (diskNumberStart == 0xFFFFu);
        if (needUncomp64 || needComp64 || needOffset64 || needDisk64) {
            size_t ep = pos + 46u + (size_t)nameLen;
            size_t epEnd = ep + (size_t)extraLen;
            while (ep <= epEnd && (epEnd - ep) >= 4u) {
                uint16_t hdrID = VIMReadLE16(cd + ep);
                uint16_t dataSz = VIMReadLE16(cd + ep + 2);
                ep += 4u;
                if (dataSz > epEnd - ep) break;
                if (hdrID == 0x0001u) {
                    size_t zp = ep;
                    size_t zEnd = ep + (size_t)dataSz;
                    if (needUncomp64 && (zEnd - zp) >= 8u) { uncompSize = VIMReadLE64(cd + zp); zp += 8u; needUncomp64 = NO; }
                    if (needComp64 && (zEnd - zp) >= 8u) { compSize = VIMReadLE64(cd + zp); zp += 8u; needComp64 = NO; }
                    if (needOffset64 && (zEnd - zp) >= 8u) { lfhOffset = VIMReadLE64(cd + zp); zp += 8u; needOffset64 = NO; }
                    if (needDisk64 && (zEnd - zp) >= 4u) { diskNumberStart = VIMReadLE32(cd + zp); zp += 4u; needDisk64 = NO; }
                    break;
                }
                ep += dataSz;
            }
            if (needUncomp64 || needComp64 || needOffset64 || needDisk64) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-cd", @"ZIP Central Directory bounds are invalid."));
                return nil;
            }
        }

        if (diskNumberStart != 0) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip,
                                                   VIMLocalized(@"d3dmetal.pzip.multidisk-unsupported", @"Multi-disk ZIP archives are not supported."));
            return nil;
        }

        const uint8_t *nameBytes = cd + pos + 46u;
        BOOL hasNul = (memchr(nameBytes, 0, nameLen) != NULL);
        NSString *name = hasNul ? nil : [[NSString alloc] initWithBytes:nameBytes length:nameLen encoding:NSUTF8StringEncoding];
        if (!name && !hasNul) {
            name = [[NSString alloc] initWithBytes:nameBytes length:nameLen encoding:NSISOLatin1StringEncoding];
        }

        if (name.length) {
            NSRange marker = [name rangeOfString:@"D3DMetal.framework/"];
            if (marker.location != NSNotFound &&
                (marker.location == 0 || [name characterAtIndex:marker.location - 1] == '/')) {
                NSString *rootPrefix = [name substringToIndex:NSMaxRange(marker)];
                NSString *relPath = [name substringFromIndex:NSMaxRange(marker)];

                if ([rootPrefix hasPrefix:@"/"] || [rootPrefix containsString:@"\\"] || [rootPrefix containsString:@"/../"] || [rootPrefix hasPrefix:@"../"]) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                           [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), name]);
                    return nil;
                }
                if (relPath.length > 0 && ![relPath isEqualToString:@"/"]) {
                    NSString *checkRel = [relPath hasSuffix:@"/"] ? [relPath substringToIndex:relPath.length - 1] : relPath;
                    if (!checkRel.length || !VIMIsSafeRelativeEntryPath(checkRel)) {
                        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                               [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), name]);
                        return nil;
                    }
                }

                // Overflow-safe bounds verification on each D3DMetal entry against totalSize.
                uint64_t minEntryEnd = 0;
                if (lfhOffset >= totalSize ||
                    !VIMCheckedAddU64(lfhOffset, 30ULL + (uint64_t)nameLen, &minEntryEnd) ||
                    !VIMCheckedAddU64(minEntryEnd, compSize, &minEntryEnd) ||
                    minEntryEnd > totalSize) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.oob-range", @"Requested ZIP byte range exceeds archive bounds."));
                    return nil;
                }

                VIMZipCDEntry *entry = [VIMZipCDEntry new];
                entry.name = name;
                entry.rawNameData = [NSData dataWithBytes:nameBytes length:nameLen];
                entry.relativePath = relPath;
                entry.versionMadeBy = verMadeBy;
                entry.flags = flags;
                entry.method = method;
                entry.crc32Value = crc;
                entry.compressedSize = compSize;
                entry.uncompressedSize = uncompSize;
                entry.fileNameLength = nameLen;
                entry.cdExtraLength = extraLen;
                entry.externalAttr = extAttr;
                entry.localHeaderOffset = lfhOffset;

                NSMutableArray<VIMZipCDEntry *> *bucket = entriesByRoot[rootPrefix];
                if (!bucket) {
                    bucket = [NSMutableArray new];
                    entriesByRoot[rootPrefix] = bucket;
                }
                if (bucket.count >= kZipMaxFrameworkEntryCount) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                           VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
                    return nil;
                }
                [bucket addObject:entry];
            }
        }

        pos = nextPos;
    }

    BOOL checkEntryCount = (locatorPtr != NULL || entryCount != 0xFFFFu);
    if (pos != cdLen || (checkEntryCount && parsedEntryCount != entryCount)) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-cd", @"ZIP Central Directory bounds are invalid."));
        return nil;
    }
    return cdData;
}

#pragma mark - Single-Entry Range Fetch Helper (Pre-Flight)

- (nullable NSData *)fetchEntryDataWithClient:(VIMHTTPRangeClient *)client
                                        entry:(VIMZipCDEntry *)entry
                                  maxOutBytes:(uint64_t)maxOutBytes
                              allowPartialOut:(BOOL)allowPartial
                                outDataOffset:(uint64_t *_Nullable)outDataOffset
                                        error:(NSError **)error {
    if (entry.flags & 0x1u) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Encrypted ZIP entries are not supported.");
        return nil;
    }
    if (entry.method != kZipMethodStored && entry.method != kZipMethodDeflate) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorDecompressionFailed,
                                               [NSString stringWithFormat:@"Unsupported ZIP compression method %u.", entry.method]);
        return nil;
    }
    if (!allowPartial) {
        if (entry.uncompressedSize > maxOutBytes || entry.compressedSize > maxOutBytes) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                   VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
            return nil;
        }
    }

    uint64_t wantedCompBytes = allowPartial ? MIN(entry.compressedSize, maxOutBytes) : entry.compressedSize;
    uint64_t margin = MAX((uint64_t)entry.cdExtraLength, kZipLFHExtraSafetyMargin);
    uint64_t hdrPlusMargin = 0;
    uint64_t fetchEnd = 0;
    if (!VIMCheckedAddU64(30ULL + (uint64_t)entry.fileNameLength, margin, &hdrPlusMargin) ||
        !VIMCheckedAddU64(hdrPlusMargin, wantedCompBytes, &hdrPlusMargin) ||
        !VIMCheckedAddU64(entry.localHeaderOffset, hdrPlusMargin, &fetchEnd)) {
        fetchEnd = client.totalSize - 1ULL;
    }
    if (fetchEnd >= client.totalSize) fetchEnd = client.totalSize - 1ULL;
    if (fetchEnd < entry.localHeaderOffset) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.oob-range", @"Requested ZIP byte range exceeds archive bounds."));
        return nil;
    }

    NSData *raw = [client fetchRangeStart:entry.localHeaderOffset end:fetchEnd onBytesReceived:nil error:error];
    if (!raw) return nil;

    uint64_t lfhSize = 0;
    if (!VIMValidateLFHAgainstEntry((const uint8_t *)raw.bytes, raw.length, entry, &lfhSize, error)) return nil;

    uint64_t absDataStart = 0;
    if (!VIMCheckedAddU64(entry.localHeaderOffset, lfhSize, &absDataStart) || absDataStart > client.totalSize) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.oob-range", @"Requested ZIP byte range exceeds archive bounds."));
        return nil;
    }
    if (outDataOffset) *outDataOffset = absDataStart;

    uint64_t neededComp = wantedCompBytes;
    if (neededComp > 0) {
        uint64_t exactEnd = 0;
        if (!VIMCheckedAddU64(absDataStart, neededComp - 1ULL, &exactEnd) || exactEnd >= client.totalSize) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.oob-range", @"Requested ZIP byte range exceeds archive bounds."));
            return nil;
        }
        if ((uint64_t)raw.length < lfhSize || neededComp > (uint64_t)raw.length - lfhSize) {
            raw = [client fetchRangeStart:absDataStart end:exactEnd onBytesReceived:nil error:error];
            if (!raw) return nil;
            lfhSize = 0;
        }
    } else if ((uint64_t)raw.length < lfhSize) {
        lfhSize = (uint64_t)raw.length;
    }

    const uint8_t *compPtr = (const uint8_t *)raw.bytes + lfhSize;
    size_t compAvail = (size_t)MIN(neededComp, (uint64_t)raw.length - lfhSize);

    if (entry.method == kZipMethodStored) {
        size_t take = (size_t)MIN((uint64_t)compAvail, maxOutBytes);
        NSData *out = take == 0 ? [NSData data] : [NSData dataWithBytes:compPtr length:take];
        if (!allowPartial) {
            if ((uint64_t)out.length != entry.uncompressedSize) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Stored entry size mismatch.");
                return nil;
            }
            uLong crc = crc32(0L, Z_NULL, 0);
            crc = crc32(crc, (const Bytef *)out.bytes, (uInt)out.length);
            if ((uint32_t)crc != entry.crc32Value) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCRCMismatch, @"CRC-32 mismatch.");
                return nil;
            }
        }
        return out;
    }

    uint64_t targetOut = allowPartial ? MIN(entry.uncompressedSize, maxOutBytes) : entry.uncompressedSize;
    NSData *inflated = VIMInflateRawDeflate(compPtr, compAvail, targetOut, allowPartial, error);
    if (!inflated) return nil;
    if (!allowPartial) {
        uLong crc = crc32(0L, Z_NULL, 0);
        crc = crc32(crc, (const Bytef *)inflated.bytes, (uInt)inflated.length);
        if ((uint32_t)crc != entry.crc32Value) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCRCMismatch, @"CRC-32 mismatch.");
            return nil;
        }
    }
    return inflated;
}

#pragma mark - Pre-Flight Probing

- (nullable VIMD3DMetalPartialZipProbeResult *)runProbeWithClient:(VIMHTTPRangeClient *)client
                                                      entriesOut:(NSMutableDictionary<NSString *, NSMutableArray<VIMZipCDEntry *> *> *)entriesByRoot
                                                        progress:(nullable VIMD3DMetalPartialZipProgressBlock)progress
                                                           error:(NSError **)error {
    if (progress) {
        progress(VIMLocalized(@"d3dmetal.pzip.stage.probe-server", @"Probing remote archive capabilities…"), 0.05, client.bytesTransferred);
    }
    if (![client probeServerCapabilitiesWithError:error]) return nil;

    if (progress) {
        progress(VIMLocalized(@"d3dmetal.pzip.stage.read-cd", @"Reading ZIP Central Directory…"), 0.12, client.bytesTransferred);
    }
    if (![self fetchCentralDirectoryWithClient:client outCDEntries:entriesByRoot error:error]) return nil;

    if (!entriesByRoot.count) {
        if (error) *error = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorNoFrameworkFound,
            VIMLocalized(@"d3dmetal.pzip.no-framework", @"No D3DMetal.framework was found inside this ZIP archive."));
        return nil;
    }

    if (progress) {
        progress(VIMLocalized(@"d3dmetal.pzip.stage.preflight", @"Pre-flight checking D3DMetal version & ARM64 slices…"), 0.20, client.bytesTransferred);
    }

    NSOperatingSystemVersion hostOS = NSProcessInfo.processInfo.operatingSystemVersion;
    NSArray<NSString *> *sortedRoots = [entriesByRoot.allKeys sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray<VIMD3DMetalPartialZipCandidate *> *candidates = [NSMutableArray arrayWithCapacity:sortedRoots.count];
    VIMD3DMetalPartialZipCandidate *selected = nil;

    for (NSString *root in sortedRoots) {
        if (client.isCancelled) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
            return nil;
        }

        NSArray<VIMZipCDEntry *> *entries = entriesByRoot[root];
        VIMD3DMetalPartialZipCandidate *cand = [VIMD3DMetalPartialZipCandidate new];
        cand.frameworkPrefix = root;
        cand.entryCount = entries.count;

        VIMZipCDEntry *infoEntry = nil;
        VIMZipCDEntry *mainBinEntry = nil;
        uint64_t compSum = 0;
        uint64_t uncompSum = 0;

        for (VIMZipCDEntry *e in entries) {
            uint64_t nextComp = 0, nextUncomp = 0;
            compSum = VIMCheckedAddU64(compSum, e.compressedSize, &nextComp) ? nextComp : UINT64_MAX;
            uncompSum = VIMCheckedAddU64(uncompSum, e.uncompressedSize, &nextUncomp) ? nextUncomp : UINT64_MAX;
            if (!e.isDirectory && !e.isSymlink) {
                if ([e.relativePath isEqualToString:@"Versions/A/Resources/Info.plist"]) {
                    infoEntry = e;
                } else if (!infoEntry && [e.relativePath isEqualToString:@"Resources/Info.plist"]) {
                    infoEntry = e;
                }
                if ([e.relativePath isEqualToString:@"Versions/A/D3DMetal"]) {
                    mainBinEntry = e;
                } else if (!mainBinEntry && [e.relativePath isEqualToString:@"D3DMetal"]) {
                    mainBinEntry = e;
                }
            }
        }
        cand.compressedBytes = compSum;
        cand.uncompressedBytes = uncompSum;

        // 1. Pre-flight Info.plist (strict 2 MiB ceiling).
        BOOL versionOK = NO;
        if (infoEntry) {
            NSError *plistFetchErr = nil;
            NSData *plistData = [self fetchEntryDataWithClient:client entry:infoEntry maxOutBytes:(2ULL * 1024ULL * 1024ULL) allowPartialOut:NO outDataOffset:NULL error:&plistFetchErr];
            if (!plistData) {
                if (VIMIsFatalPreflightError(plistFetchErr)) {
                    if (error) *error = plistFetchErr;
                    return nil;
                }
            } else {
                id obj = [NSPropertyListSerialization propertyListWithData:plistData options:NSPropertyListImmutable format:NULL error:NULL];
                if ([obj isKindOfClass:NSDictionary.class]) {
                    NSString *sv = nil;
                    NSString *bv = nil;
                    versionOK = [VIMD3DMetalManager isSupportedInfoPlistDictionary:(NSDictionary *)obj shortVersion:&sv bundleVersion:&bv];
                    cand.shortVersion = sv;
                    cand.bundleVersion = bv;
                }
            }
        }

        // 2. Pre-flight first 64 KiB of Versions/A/D3DMetal
        VIMD3DMetalBinaryCheck *machoCheck = nil;
        if (mainBinEntry) {
            NSError *binFetchErr = nil;
            uint64_t binDataOffset = 0;
            NSData *machoPrefix = [self fetchEntryDataWithClient:client
                                                           entry:mainBinEntry
                                                     maxOutBytes:kZipPreflightMachOBytes
                                                 allowPartialOut:YES
                                                   outDataOffset:&binDataOffset
                                                           error:&binFetchErr];
            if (!machoPrefix) {
                if (VIMIsFatalPreflightError(binFetchErr)) {
                    if (error) *error = binFetchErr;
                    return nil;
                }
            } else {
                machoCheck = [VIMD3DMetalManager inspectMachOHeaderData:machoPrefix relativePath:@"Versions/A/D3DMetal"];
                // If fat binary has an arm64 slice starting beyond 64 KiB and entry is STORED,
                // read 64 KiB directly at the arm64 slice offset to inspect LC_SOURCE_VERSION and minos.
                if (machoCheck.hasARM64 &&
                    !machoCheck.arm64HeaderParsed &&
                    machoCheck.arm64SliceOffset >= machoPrefix.length &&
                    mainBinEntry.method == kZipMethodStored &&
                    binDataOffset > 0 &&
                    machoCheck.arm64SliceOffset < mainBinEntry.uncompressedSize) {
                    uint64_t sliceAbsStart = 0;
                    uint64_t sliceReadLen = MIN(kZipPreflightMachOBytes, mainBinEntry.uncompressedSize - machoCheck.arm64SliceOffset);
                    uint64_t sliceAbsEnd = 0;
                    if (sliceReadLen > 0 &&
                        VIMCheckedAddU64(binDataOffset, machoCheck.arm64SliceOffset, &sliceAbsStart) &&
                        VIMCheckedAddU64(sliceAbsStart, sliceReadLen - 1ULL, &sliceAbsEnd) &&
                        sliceAbsEnd < client.totalSize) {
                        NSError *sliceErr = nil;
                        NSData *sliceHdr = [client fetchRangeStart:sliceAbsStart end:sliceAbsEnd onBytesReceived:nil error:&sliceErr];
                        if (!sliceHdr && VIMIsFatalPreflightError(sliceErr)) {
                            if (error) *error = sliceErr;
                            return nil;
                        }
                        if (sliceHdr.length) {
                            VIMD3DMetalBinaryCheck *sliceCheck = [VIMD3DMetalManager inspectMachOHeaderData:sliceHdr relativePath:@"Versions/A/D3DMetal"];
                            if (sliceCheck.hasARM64) machoCheck = sliceCheck;
                        }
                    }
                }
            }
        }

        cand.hasARM64 = machoCheck.hasARM64;
        cand.hasX86_64 = machoCheck.hasX86_64;
        cand.sourceVersionDecimal = machoCheck.sourceVersionDecimal;
        cand.sourceVersionDisplay = machoCheck.sourceVersionDisplay;
        cand.hasMinOS = machoCheck.hasMinOS;
        cand.requiredMinOSString = machoCheck.minOSString;

        BOOL sourceVersionOK = (cand.sourceVersionDecimal == 0 || cand.sourceVersionDecimal >= VIMD3DMetalMinimumSourceVersionDecimal);
        BOOL hostOSOK = (!cand.hasMinOS || [VIMD3DMetalManager compareOSVersion:hostOS toVersion:machoCheck.minOSVersion] != NSOrderedAscending);

        if (!mainBinEntry || !machoCheck.exists) {
            cand.rejectionReason = VIMLocalized(@"d3dmetal.error.missing-main-binary", @"D3DMetal.framework/Versions/A/D3DMetal is missing. Select a complete Apple D3DMetal 4.0 beta 4 or newer framework bundle.");
        } else if (!cand.hasARM64 && cand.hasX86_64) {
            cand.rejectionReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.x86-only", @"Detected D3DMetal %@ (x86_64-only). Native ARM64 D3DMetal 4.0 beta 4 or newer is required."), cand.displayVersion];
        } else if (!cand.hasARM64) {
            cand.rejectionReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.no-arm64", @"Detected D3DMetal %@ without an arm64 slice."), cand.displayVersion];
        } else if (!versionOK) {
            cand.rejectionReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.version-too-old", @"Detected D3DMetal %@. Native ARM64 D3DMetal 4.0 beta 4 or newer is required."), cand.displayVersion];
        } else if (!sourceVersionOK) {
            cand.rejectionReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.source-version-too-old", @"Detected D3DMetal %@ (source version %@). Native ARM64 D3DMetal 4.0 beta 4 or newer is required."), cand.displayVersion, cand.sourceVersionDisplay ?: @"0"];
        } else if (!hostOSOK) {
            cand.rejectionReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.macos-too-old", @"D3DMetal %@ requires macOS %@ or newer (this Mac is running macOS %@)."), cand.displayVersion, cand.requiredMinOSString ?: @"27.0", [VIMD3DMetalManager formatOSVersion:hostOS]];
        } else {
            cand.compatible = YES;
            if (!selected) selected = cand;
        }

        [candidates addObject:cand];
    }

    VIMD3DMetalPartialZipProbeResult *probe = [VIMD3DMetalPartialZipProbeResult new];
    probe.sourceURL = client.resolvedURL;
    probe.archiveSize = client.totalSize;
    probe.bytesTransferred = client.bytesTransferred;
    probe.httpRequestCount = client.httpRequestCount;
    probe.candidates = candidates;
    probe.selectedCandidate = selected;
    probe.compatible = (selected != nil);

    if (selected) {
        probe.summaryMessage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.probe-compatible", @"Found compatible ARM64 D3DMetal %@ at %@."),
                                selected.displayVersion, selected.frameworkPrefix];
    } else {
        NSMutableArray<NSString *> *parts = [NSMutableArray new];
        for (VIMD3DMetalPartialZipCandidate *c in candidates) {
            NSString *arch = c.hasARM64 ? (c.hasX86_64 ? @"universal" : @"arm64") : (c.hasX86_64 ? @"x86_64-only" : @"unknown arch");
            NSString *srcInfo = c.sourceVersionDisplay.length ? [NSString stringWithFormat:@", source %@", c.sourceVersionDisplay] : @"";
            [parts addObject:[NSString stringWithFormat:@"%@ (%@%@) at %@", c.displayVersion, arch, srcInfo, c.frameworkPrefix]];
        }
        probe.summaryMessage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.probe-incompatible", @"No compatible ARM64 D3DMetal 4.0 beta 4+ found in archive. Detected: %@."),
                                [parts componentsJoinedByString:@"; "]];
    }

    return probe;
}

#pragma mark - Coalesced Extraction

- (NSArray<VIMByteSpan *> *)buildCoalescedSpansForEntries:(NSArray<VIMZipCDEntry *> *)fileEntries
                                                totalSize:(uint64_t)totalSize {
    NSArray<VIMZipCDEntry *> *sorted = [fileEntries sortedArrayUsingComparator:^NSComparisonResult(VIMZipCDEntry *a, VIMZipCDEntry *b) {
        if (a.localHeaderOffset < b.localHeaderOffset) return NSOrderedAscending;
        if (a.localHeaderOffset > b.localHeaderOffset) return NSOrderedDescending;
        return NSOrderedSame;
    }];

    NSMutableArray<VIMByteSpan *> *spans = [NSMutableArray new];
    for (VIMZipCDEntry *e in sorted) {
        uint64_t margin = MAX((uint64_t)e.cdExtraLength, kZipLFHExtraSafetyMargin);
        uint64_t start = e.localHeaderOffset;
        uint64_t spanDelta = 0;
        uint64_t end = 0;
        if (!VIMCheckedAddU64(30ULL + (uint64_t)e.fileNameLength, margin, &spanDelta) ||
            !VIMCheckedAddU64(spanDelta, e.compressedSize, &spanDelta) ||
            !VIMCheckedAddU64(start, spanDelta, &end)) {
            end = totalSize - 1ULL;
        }
        if (end >= totalSize) end = totalSize - 1ULL;
        if (end < start) end = start;

        VIMByteSpan *prev = spans.lastObject;
        uint64_t prevPlusGap = 0;
        uint64_t mergedEnd = prev ? MAX(prev.end, end) : end;
        if (prev &&
            VIMCheckedAddU64(prev.end, kZipCoalesceGapBytes, &prevPlusGap) &&
            start <= prevPlusGap &&
            (mergedEnd - prev.start) < kZipCoalesceMaxChunkBytes) {
            prev.end = mergedEnd;
            [prev.entries addObject:e];
        } else {
            VIMByteSpan *span = [VIMByteSpan new];
            span.start = start;
            span.end = end;
            [span.entries addObject:e];
            [spans addObject:span];
        }
    }
    return spans;
}

- (BOOL)extractCandidate:(VIMD3DMetalPartialZipCandidate *)candidate
                 entries:(NSArray<VIMZipCDEntry *> *)entries
              withClient:(VIMHTTPRangeClient *)client
       toStagedFramework:(NSURL *)stagedFrameworkURL
                progress:(nullable VIMD3DMetalPartialZipProgressBlock)progress
         outEntryCount:(NSUInteger *)outEntryCount
                   error:(NSError **)error {
    if (entries.count > kZipMaxFrameworkEntryCount) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                               VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
        return NO;
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtURL:stagedFrameworkURL withIntermediateDirectories:YES attributes:nil error:error]) {
        return NO;
    }

    // Pre-pass: validate all paths, reject duplicates / case collisions / symlink-ancestor shadowing / size bombs.
    NSMutableSet<NSString *> *seenLowerPaths = [NSMutableSet new];
    NSMutableSet<NSString *> *symlinkLowerPaths = [NSMutableSet new];
    NSMutableArray<NSString *> *dirRelPaths = [NSMutableArray new];
    NSMutableArray<VIMZipCDEntry *> *fileEntries = [NSMutableArray new];
    uint64_t totalDeclaredUncompressed = 0;

    for (VIMZipCDEntry *e in entries) {
        if (!e.relativePath.length || [e.relativePath isEqualToString:@"/"]) continue;
        NSString *normRel = [e.relativePath hasSuffix:@"/"]
            ? [e.relativePath substringToIndex:e.relativePath.length - 1]
            : e.relativePath;
        if (!VIMIsSafeRelativeEntryPath(normRel)) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                   [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), e.name]);
            return NO;
        }
        NSString *lowerRel = normRel.lowercaseString;
        if ([seenLowerPaths containsObject:lowerRel]) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                   [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.duplicate-entry", @"Rejected ZIP archive with duplicate or colliding entry path “%@”."), normRel]);
            return NO;
        }
        [seenLowerPaths addObject:lowerRel];

        if (e.isDirectory) {
            [dirRelPaths addObject:normRel];
            continue;
        }

        if (e.flags & 0x1u) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Encrypted ZIP entries are not supported.");
            return NO;
        }
        if (e.uncompressedSize > kZipMaxSingleEntryUncompressedBytes || e.compressedSize > kZipMaxSingleEntryUncompressedBytes) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                   VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
            return NO;
        }
        uint64_t nextTotal = 0;
        if (!VIMCheckedAddU64(totalDeclaredUncompressed, e.uncompressedSize, &nextTotal) ||
            nextTotal > kZipMaxTotalFrameworkUncompressedBytes) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                   VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
            return NO;
        }
        totalDeclaredUncompressed = nextTotal;

        if (e.isSymlink) {
            if (e.uncompressedSize > PATH_MAX) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                       [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.unsafe-symlink", @"Rejected unsafe symlink “%@” -> “%@” escaping framework root."), normRel, @""]);
                return NO;
            }
            [symlinkLowerPaths addObject:lowerRel];
        }
        [fileEntries addObject:e];
    }

    // Reject any entry whose ancestor prefix collides with a symlink entry (prevents symlink directory shadowing).
    if (symlinkLowerPaths.count > 0) {
        for (NSString *lowerPath in seenLowerPaths) {
            NSString *ancestor = [lowerPath stringByDeletingLastPathComponent];
            while (ancestor.length > 0 && ![ancestor isEqualToString:@"."]) {
                if ([symlinkLowerPaths containsObject:ancestor]) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                           [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), lowerPath]);
                    return NO;
                }
                NSString *parent = [ancestor stringByDeletingLastPathComponent];
                if ([parent isEqualToString:ancestor]) break;
                ancestor = parent;
            }
        }
    }

    // Phase 0: Create directory entries safely without following symlinks.
    for (NSString *relDir in dirRelPaths) {
        if (!VIMEnsureSafeSubdirectoryPath(stagedFrameworkURL.path, relDir, error)) {
            return NO;
        }
    }

    NSArray<VIMByteSpan *> *spans = [self buildCoalescedSpansForEntries:fileEntries totalSize:client.totalSize];
    uint64_t totalSpanBytes = 0;
    for (VIMByteSpan *s in spans) totalSpanBytes += (s.end - s.start + 1ULL);
    __block uint64_t fetchedSpanBytes = 0;

    NSUInteger extractedCount = 0;
    uint64_t cumulativeInflatedBytes = 0;
    NSString *extractStage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.stage.extracting", @"Downloading & extracting D3DMetal %@…"), candidate.displayVersion];
    NSMutableArray<NSArray<NSString *> *> *pendingSymlinks = [NSMutableArray new];

    // Phase 1: Download spans, extract regular files, and buffer symlink entries until all files exist.
    for (VIMByteSpan *span in spans) {
        if (client.isCancelled) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
            return NO;
        }

        uint64_t spanMax = kZipMaxSingleEntryUncompressedBytes + kZipLFHExtraSafetyMargin + 65536ULL;
        NSData *chunkData = [client fetchRangeChunkedStart:span.start
                                                       end:span.end
                                                  maxBytes:spanMax
                                           onBytesReceived:^(uint64_t delta) {
            fetchedSpanBytes += delta;
            if (progress && totalSpanBytes > 0) {
                double subFrac = MIN(1.0, (double)fetchedSpanBytes / (double)totalSpanBytes);
                progress(extractStage, 0.25 + subFrac * 0.65, client.bytesTransferred);
            }
        } error:error];
        if (!chunkData) return NO;

        const uint8_t *chunkBytes = (const uint8_t *)chunkData.bytes;
        size_t chunkLen = chunkData.length;

        for (VIMZipCDEntry *e in span.entries) {
            if (client.isCancelled) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
                return NO;
            }
            if (e.localHeaderOffset < span.start || e.localHeaderOffset - span.start >= (uint64_t)chunkLen) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Entry offset outside coalesced span.");
                return NO;
            }
            size_t relOff = (size_t)(e.localHeaderOffset - span.start);
            uint64_t lfhSize = 0;
            if (!VIMValidateLFHAgainstEntry(chunkBytes + relOff, chunkLen - relOff, e, &lfhSize, error)) return NO;

            const uint8_t *compPtr = NULL;
            NSData *overflowData = nil;
            uint64_t relDataEnd = 0;
            if (VIMCheckedAddU64((uint64_t)relOff, lfhSize, &relDataEnd) &&
                VIMCheckedAddU64(relDataEnd, e.compressedSize, &relDataEnd) &&
                relDataEnd <= (uint64_t)chunkLen) {
                compPtr = chunkBytes + relOff + (size_t)lfhSize;
            } else if (e.compressedSize > 0) {
                uint64_t absDataStart = 0;
                uint64_t absDataEnd = 0;
                if (!VIMCheckedAddU64(e.localHeaderOffset, lfhSize, &absDataStart) ||
                    !VIMCheckedAddU64(absDataStart, e.compressedSize - 1ULL, &absDataEnd) ||
                    absDataEnd >= client.totalSize) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.oob-range", @"Requested ZIP byte range exceeds archive bounds."));
                    return NO;
                }
                overflowData = [client fetchRangeChunkedStart:absDataStart
                                                          end:absDataEnd
                                                     maxBytes:kZipMaxSingleEntryUncompressedBytes
                                              onBytesReceived:nil
                                                        error:error];
                if (!overflowData) return NO;
                compPtr = (const uint8_t *)overflowData.bytes;
            }

            NSData *payload = nil;
            if (e.method == kZipMethodStored) {
                if (e.compressedSize != e.uncompressedSize) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Stored ZIP entry size mismatch.");
                    return NO;
                }
                payload = e.uncompressedSize == 0 ? [NSData data] : [NSData dataWithBytes:compPtr length:(size_t)e.uncompressedSize];
            } else if (e.method == kZipMethodDeflate) {
                payload = VIMInflateRawDeflate(compPtr, (size_t)e.compressedSize, e.uncompressedSize, NO, error);
                if (!payload) return NO;
            } else {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorDecompressionFailed,
                                                       [NSString stringWithFormat:@"Unsupported ZIP compression method %u.", e.method]);
                return NO;
            }

            if ((uint64_t)payload.length != e.uncompressedSize) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Extracted file size mismatch.");
                return NO;
            }
            uint64_t nextInflated = 0;
            if (!VIMCheckedAddU64(cumulativeInflatedBytes, (uint64_t)payload.length, &nextInflated) ||
                nextInflated > kZipMaxTotalFrameworkUncompressedBytes) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                       VIMLocalized(@"d3dmetal.pzip.zip-limit-exceeded", @"ZIP archive entry count or uncompressed size exceeded safety limits."));
                return NO;
            }
            cumulativeInflatedBytes = nextInflated;

            uLong computedCRC = crc32(0L, Z_NULL, 0);
            size_t offset = 0;
            while (offset < payload.length) {
                uInt step = (uInt)MIN(payload.length - offset, (size_t)UINT_MAX);
                computedCRC = crc32(computedCRC, (const Bytef *)payload.bytes + offset, step);
                offset += step;
            }
            if ((uint32_t)computedCRC != e.crc32Value) {
                if (error) *error = VIMPartialZipError(
                    VIMD3DMetalPartialZipErrorCRCMismatch,
                    [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.crc-mismatch", @"CRC-32 verification failed for “%@”."), e.relativePath]);
                return NO;
            }

            if (e.isSymlink) {
                NSString *target = [[NSString alloc] initWithData:payload encoding:NSUTF8StringEncoding];
                if (!target.length || !VIMIsSafeSymlinkTarget(target, e.relativePath)) {
                    if (error) *error = VIMPartialZipError(
                        VIMD3DMetalPartialZipErrorSecurityViolation,
                        [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.unsafe-symlink", @"Rejected unsafe symlink “%@” -> “%@” escaping framework root."),
                         e.relativePath, target ?: @""]);
                    return NO;
                }
                [pendingSymlinks addObject:@[e.relativePath, target]];
            } else {
                NSString *parentRel = [e.relativePath stringByDeletingLastPathComponent];
                if (parentRel.length && ![parentRel isEqualToString:@"."]) {
                    if (!VIMEnsureSafeSubdirectoryPath(stagedFrameworkURL.path, parentRel, error)) {
                        return NO;
                    }
                }
                NSURL *destURL = [stagedFrameworkURL URLByAppendingPathComponent:e.relativePath];
                struct stat existingSt;
                if (lstat(destURL.path.fileSystemRepresentation, &existingSt) == 0) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                           [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.duplicate-entry", @"Rejected ZIP archive with duplicate or colliding entry path “%@”."), e.relativePath]);
                    return NO;
                }
                if (![payload writeToURL:destURL options:NSDataWritingAtomic error:error]) {
                    return NO;
                }
                mode_t m = e.unixMode;
                mode_t perm = ((m & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0) ? 0755 : 0644;
                chmod(destURL.path.fileSystemRepresentation, perm);
                extractedCount++;
            }
        }
    }

    // Phase 2: Create symlinks after all regular files and directories are written.
    for (NSArray<NSString *> *pair in pendingSymlinks) {
        if (client.isCancelled) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
            return NO;
        }
        NSString *relPath = pair[0];
        NSString *target = pair[1];
        NSString *parentRel = [relPath stringByDeletingLastPathComponent];
        if (parentRel.length && ![parentRel isEqualToString:@"."]) {
            if (!VIMEnsureSafeSubdirectoryPath(stagedFrameworkURL.path, parentRel, error)) {
                return NO;
            }
        }
        NSURL *destURL = [stagedFrameworkURL URLByAppendingPathComponent:relPath];
        struct stat existingSt;
        if (lstat(destURL.path.fileSystemRepresentation, &existingSt) == 0) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                   [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.duplicate-entry", @"Rejected ZIP archive with duplicate or colliding entry path “%@”."), relPath]);
            return NO;
        }
        if (symlink(target.fileSystemRepresentation, destURL.path.fileSystemRepresentation) != 0) {
            if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:@{
                NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Failed to create symlink %@ -> %@", relPath, target]
            }];
            return NO;
        }
        extractedCount++;
    }

    // Phase 3: Full post-extraction symlink containment check (catches multi-hop / chained / dangling / looping links).
    NSString *symlinkErr = nil;
    if (![VIMD3DMetalManager validateFrameworkSymlinkContainmentAtPath:stagedFrameworkURL.path failureReason:&symlinkErr]) {
        if (error) *error = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorSecurityViolation,
            symlinkErr ?: [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.unsafe-symlink", @"Rejected unsafe symlink “%@” -> “%@” escaping framework root."), @"D3DMetal.framework", @""]);
        return NO;
    }

    if (outEntryCount) *outEntryCount = extractedCount;
    return YES;
}

#pragma mark - Public Async Entry Points

- (void)dispatchProgress:(nullable VIMD3DMetalPartialZipProgressBlock)progress
                   stage:(NSString *)stage
                fraction:(double)fraction
        bytesTransferred:(uint64_t)bytes {
    if (!progress) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        progress(stage, fraction, bytes);
    });
}

- (void)probeArchiveAtURL:(NSURL *)zipURL
                 progress:(nullable VIMD3DMetalPartialZipProgressBlock)progress
               completion:(void (^)(VIMD3DMetalPartialZipProbeResult *_Nullable probe, NSError *_Nullable error))completion {
    if (!zipURL || (![zipURL.scheme.lowercaseString isEqualToString:@"https"] && ![zipURL.scheme.lowercaseString isEqualToString:@"http"])) {
        NSError *err = VIMPartialZipError(VIMD3DMetalPartialZipErrorInvalidURL, VIMLocalized(@"d3dmetal.pzip.invalid-url", @"Please enter a valid HTTP or HTTPS URL to a .zip archive."));
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(nil, err);
        });
        return;
    }

    atomic_store(&_cancelledAtomic, NO);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        VIMHTTPRangeClient *client = [[VIMHTTPRangeClient alloc] initWithURL:zipURL];
        [self.clientLock lock];
        self.activeClient = client;
        [self.clientLock unlock];
        if (atomic_load(&self->_cancelledAtomic)) [client cancel];

        NSMutableDictionary<NSString *, NSMutableArray<VIMZipCDEntry *> *> *entriesByRoot = [NSMutableDictionary new];
        NSError *err = nil;
        VIMD3DMetalPartialZipProbeResult *probe = [self runProbeWithClient:client
                                                                entriesOut:entriesByRoot
                                                                  progress:^(NSString *stage, double frac, uint64_t bytes) {
            [self dispatchProgress:progress stage:stage fraction:frac bytesTransferred:bytes];
        } error:&err];

        [client invalidate];
        [self.clientLock lock];
        if (self.activeClient == client) self.activeClient = nil;
        [self.clientLock unlock];

        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(probe, err);
        });
    });
}

- (void)downloadAndInstallFromURL:(NSURL *)zipURL
             destinationDirectory:(nullable NSURL *)destinationDirectory
                  persistDefaults:(BOOL)persistDefaults
                         progress:(nullable VIMD3DMetalPartialZipProgressBlock)progress
                       completion:(void (^)(VIMD3DMetalPartialZipResult *_Nullable result, NSError *_Nullable error))completion {
    if (!zipURL || (![zipURL.scheme.lowercaseString isEqualToString:@"https"] && ![zipURL.scheme.lowercaseString isEqualToString:@"http"])) {
        NSError *err = VIMPartialZipError(VIMD3DMetalPartialZipErrorInvalidURL, VIMLocalized(@"d3dmetal.pzip.invalid-url", @"Please enter a valid HTTP or HTTPS URL to a .zip archive."));
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(nil, err);
        });
        return;
    }

    NSURL *destDir = destinationDirectory ?: [VIMD3DMetalManager managedRuntimeDirectoryURL];
    atomic_store(&_cancelledAtomic, NO);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        VIMHTTPRangeClient *client = [[VIMHTTPRangeClient alloc] initWithURL:zipURL];
        [self.clientLock lock];
        self.activeClient = client;
        [self.clientLock unlock];
        if (atomic_load(&self->_cancelledAtomic)) [client cancel];

        NSFileManager *fm = NSFileManager.defaultManager;
        NSURL *stageParent = nil;
        VIMD3DMetalPartialZipResult *finalResult = nil;
        NSError *err = nil;

        @try {
            NSMutableDictionary<NSString *, NSMutableArray<VIMZipCDEntry *> *> *entriesByRoot = [NSMutableDictionary new];
            VIMD3DMetalPartialZipProbeResult *probe = [self runProbeWithClient:client
                                                                    entriesOut:entriesByRoot
                                                                      progress:^(NSString *stage, double frac, uint64_t bytes) {
                [self dispatchProgress:progress stage:stage fraction:frac bytesTransferred:bytes];
            } error:&err];

            if (!probe) {
                // err already populated
            } else if (!probe.compatible || !probe.selectedCandidate) {
                err = VIMPartialZipError(VIMD3DMetalPartialZipErrorIncompatibleFramework, probe.summaryMessage);
            } else {
                if (![fm createDirectoryAtURL:destDir withIntermediateDirectories:YES attributes:nil error:&err]) {
                    // err populated
                } else {
                    NSString *stageDirName = [NSString stringWithFormat:@".D3DMetal.pzip.%@", NSUUID.UUID.UUIDString];
                    stageParent = [destDir URLByAppendingPathComponent:stageDirName isDirectory:YES];
                    NSURL *stagedFW = [stageParent URLByAppendingPathComponent:@"D3DMetal.framework" isDirectory:YES];

                    NSUInteger extractedCount = 0;
                    BOOL ok = [self extractCandidate:probe.selectedCandidate
                                             entries:entriesByRoot[probe.selectedCandidate.frameworkPrefix]
                                          withClient:client
                                   toStagedFramework:stagedFW
                                            progress:^(NSString *stage, double frac, uint64_t bytes) {
                        [self dispatchProgress:progress stage:stage fraction:frac bytesTransferred:bytes];
                    } outEntryCount:&extractedCount error:&err];

                    if (ok && client.isCancelled) {
                        ok = NO;
                        err = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
                    }

                    if (ok) {
                        [self dispatchProgress:progress
                                         stage:VIMLocalized(@"d3dmetal.pzip.stage.validating", @"Validating extracted D3DMetal.framework (5/5 ARM64)…")
                                      fraction:0.93
                              bytesTransferred:client.bytesTransferred];
                        NSError *installErr = nil;
                        VIMD3DMetalValidationResult *validation = [VIMD3DMetalManager installStagedFrameworkAtURL:stagedFW
                                                                                                   toDirectoryURL:destDir
                                                                                                  persistDefaults:persistDefaults
                                                                                                            error:&installErr];
                        if (!validation.valid) {
                            err = VIMPartialZipError(VIMD3DMetalPartialZipErrorValidationFailed,
                                                     installErr.localizedDescription ?: validation.failureReason ?: VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible."));
                        } else {
                            [self dispatchProgress:progress
                                             stage:VIMLocalized(@"d3dmetal.pzip.stage.complete", @"D3DMetal.framework installed.")
                                          fraction:1.0
                                  bytesTransferred:client.bytesTransferred];
                            VIMD3DMetalPartialZipResult *res = [VIMD3DMetalPartialZipResult new];
                            res.validation = validation;
                            res.probe = probe;
                            res.frameworkPath = validation.frameworkPath;
                            res.bytesTransferred = client.bytesTransferred;
                            res.archiveSize = client.totalSize;
                            res.httpRequestCount = client.httpRequestCount;
                            res.extractedEntryCount = extractedCount;
                            finalResult = res;
                        }
                    }
                }
            }
        } @finally {
            if (stageParent) [fm removeItemAtURL:stageParent error:nil];
            [client invalidate];
            [self.clientLock lock];
            if (self.activeClient == client) self.activeClient = nil;
            [self.clientLock unlock];
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(finalResult, err);
        });
    });
}

@end
