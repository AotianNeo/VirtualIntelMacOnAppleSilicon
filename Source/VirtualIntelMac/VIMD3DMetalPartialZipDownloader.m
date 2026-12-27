#import "VIMD3DMetalPartialZipDownloader.h"
#import "VIMLocalization.h"
#include <stdatomic.h>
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
static const uint64_t kZipLFHExtraSafetyMargin = 512ULL;
static const uint64_t kZipMaxSingleEntryUncompressedBytes = 512ULL * 1024ULL * 1024ULL;

static NSError *VIMPartialZipError(VIMD3DMetalPartialZipErrorCode code, NSString *message) {
    return [NSError errorWithDomain:VIMD3DMetalPartialZipErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"Partial ZIP download error."}];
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
    // Some ZIP writers leave hostOS=0 while still encoding POSIX mode bits in upper 16 bits.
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

#pragma mark - Sparkle XML Appcast Parser

@interface VIMSparkleAppcastParser : NSObject <NSXMLParserDelegate>
@property(nonatomic) BOOL inItem;
@property(nonatomic) BOOL inTitle;
@property(nonatomic, strong) NSMutableString *currentTitle;
@property(nonatomic, strong, nullable) VIMD3DMetalAppcastEntry *firstZipEntry;
@property(nonatomic, strong, nullable) VIMD3DMetalAppcastEntry *fallbackEntry;
@end

@implementation VIMSparkleAppcastParser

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
        if (!url) return;
        VIMD3DMetalAppcastEntry *entry = [VIMD3DMetalAppcastEntry new];
        entry.title = [self.currentTitle stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
        entry.version = attributeDict[@"sparkle:version"] ?: attributeDict[@"version"];
        entry.shortVersion = attributeDict[@"sparkle:shortVersionString"] ?: attributeDict[@"shortVersionString"];
        entry.enclosureURL = url;
        NSString *lenStr = attributeDict[@"length"];
        if (lenStr.length) entry.expectedLength = (uint64_t)strtoull(lenStr.UTF8String, NULL, 10);

        if (!self.fallbackEntry) self.fallbackEntry = entry;
        if (!self.firstZipEntry && [url.pathExtension.lowercaseString isEqualToString:@"zip"]) {
            self.firstZipEntry = entry;
        }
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
    uint64_t s = strtoull([trimmed substringWithRange:[m rangeAtIndex:1]].UTF8String, NULL, 10);
    uint64_t e = strtoull([trimmed substringWithRange:[m rangeAtIndex:2]].UTF8String, NULL, 10);
    uint64_t t = strtoull([trimmed substringWithRange:[m rangeAtIndex:3]].UTF8String, NULL, 10);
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
@property(nonatomic, copy, nullable) NSString *expectedETag;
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
@property(nonatomic, strong) NSLock *stateLock;
@property(nonatomic, strong) NSURL *resolvedURL;
@property(nonatomic) uint64_t totalSize;
@property(nonatomic, copy, nullable) NSString *etag;
@property(nonatomic) _Atomic uint64_t bytesTransferredAtomic;
@property(nonatomic) _Atomic NSUInteger requestCountAtomic;
@property(nonatomic) _Atomic BOOL cancelledAtomic;
@end

@implementation VIMHTTPRangeClient

- (instancetype)initWithURL:(NSURL *)url {
    if ((self = [super init])) {
        _resolvedURL = url;
        _states = [NSMutableDictionary new];
        _stateLock = [NSLock new];
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.URLCache = nil;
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
    atomic_store(&_cancelledAtomic, YES);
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
    atomic_store(&_cancelledAtomic, YES);
    [self.session getAllTasksWithCompletionHandler:^(NSArray<__kindof NSURLSessionTask *> *tasks) {
        for (NSURLSessionTask *t in tasks) [t cancel];
    }];
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest *_Nullable))completionHandler {
    (void)session; (void)response;
    NSMutableURLRequest *mut = [request mutableCopy];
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

    if (code == 200) {
        if (st.expectedETag.length && (!respETag.length || ![respETag isEqualToString:st.expectedETag])) {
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

    if (st.expectedETag.length && respETag.length && ![respETag isEqualToString:st.expectedETag]) {
        st.validationError = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorETagMismatch,
            VIMLocalized(@"d3dmetal.pzip.etag-mismatch", @"Remote archive changed during download (ETag mismatch). Please retry."));
        completionHandler(NSURLSessionResponseCancel);
        return;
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
    if (!st.isHead && (uint64_t)st.buffer.length + (uint64_t)data.length > expectedLen) {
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
    [self.stateLock lock];
    VIMRangeRequestState *st = self.states[@(task.taskIdentifier)];
    [self.states removeObjectForKey:@(task.taskIdentifier)];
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
    [self.stateLock lock];
    self.states[@(headTask.taskIdentifier)] = headState;
    [self.stateLock unlock];
    atomic_fetch_add(&_requestCountAtomic, 1);
    [headTask resume];
    dispatch_semaphore_wait(headState.sem, DISPATCH_TIME_FOREVER);

    if (self.isCancelled) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
        return NO;
    }

    if (!headState.validationError && headState.httpResponse.statusCode == 200) {
        NSString *acceptRanges = VIMHTTPHeaderCaseInsensitive(headState.httpResponse, @"Accept-Ranges").lowercaseString ?: @"";
        NSString *contentLengthStr = VIMHTTPHeaderCaseInsensitive(headState.httpResponse, @"Content-Length");
        uint64_t len = contentLengthStr.length ? strtoull(contentLengthStr.UTF8String, NULL, 10) : 0;
        if ([acceptRanges containsString:@"bytes"] && len > 22) {
            self.totalSize = len;
            self.etag = VIMHTTPHeaderCaseInsensitive(headState.httpResponse, @"ETag");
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
    [self.stateLock lock];
    self.states[@(probeTask.taskIdentifier)] = probeState;
    [self.stateLock unlock];
    atomic_fetch_add(&_requestCountAtomic, 1);
    [probeTask resume];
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
    self.etag = VIMHTTPHeaderCaseInsensitive(probeState.httpResponse, @"ETag");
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

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:self.resolvedURL];
    req.HTTPMethod = @"GET";
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [req setValue:[NSString stringWithFormat:@"bytes=%llu-%llu", start, end] forHTTPHeaderField:@"Range"];
    if (self.etag.length) {
        [req setValue:self.etag forHTTPHeaderField:@"If-Range"];
    }

    VIMRangeRequestState *st = [VIMRangeRequestState new];
    st.requestedStart = start;
    st.requestedEnd = end;
    st.expectedTotalSize = self.totalSize;
    st.expectedETag = self.etag;
    st.onBytesReceived = onBytes;

    NSURLSessionDataTask *task = [self.session dataTaskWithRequest:req];
    [self.stateLock lock];
    self.states[@(task.taskIdentifier)] = st;
    [self.stateLock unlock];
    atomic_fetch_add(&_requestCountAtomic, 1);
    [task resume];
    dispatch_semaphore_wait(st.sem, DISPATCH_TIME_FOREVER);

    if (st.validationError) {
        if (error) *error = st.validationError;
        return nil;
    }
    uint64_t expectedLen = end - start + 1ULL;
    if ((uint64_t)st.buffer.length != expectedLen) {
        if (error) *error = VIMPartialZipError(
            VIMD3DMetalPartialZipErrorInvalidContentRange,
            [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.short-read", @"Truncated HTTP range read (%lu of %llu bytes)."),
             (unsigned long)st.buffer.length, expectedLen]);
        return nil;
    }
    return st.buffer;
}

@end

#pragma mark - ZIP Security & Decompression Helpers

static BOOL VIMIsSafeRelativeEntryPath(NSString *relPath) {
    if (!relPath.length) return NO;
    if ([relPath hasPrefix:@"/"] || [relPath containsString:@"\\"]) return NO;
    if ([relPath rangeOfString:@"\0"].location != NSNotFound) return NO;
    NSArray<NSString *> *parts = [relPath componentsSeparatedByString:@"/"];
    for (NSString *part in parts) {
        if ([part isEqualToString:@".."] || [part isEqualToString:@"."]) return NO;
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
            if (stack.count == 0) return NO; // Escapes framework root!
            [stack removeLastObject];
        } else {
            [stack addObject:comp];
        }
    }
    return YES;
}

static NSData *_Nullable VIMInflateRawDeflate(const uint8_t *src,
                                            size_t srcLen,
                                            uint64_t expectedOutLen,
                                            BOOL allowPartialPrefix,
                                            NSError **error) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (inflateInit2(&strm, -MAX_WBITS) != Z_OK) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorDecompressionFailed, @"zlib inflateInit2 failed.");
        return nil;
    }

    size_t cap = (size_t)MIN(expectedOutLen, (uint64_t)kZipMaxSingleEntryUncompressedBytes);
    NSMutableData *out = [NSMutableData dataWithCapacity:MIN(cap, (size_t)(4 * 1024 * 1024))];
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
            if ((uint64_t)out.length + (uint64_t)produced > expectedOutLen) {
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

static BOOL VIMParseLFHDataOffset(const uint8_t *bytes, size_t len, uint64_t *outHeaderSize, NSError **error) {
    if (len < 30) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Truncated ZIP Local File Header.");
        return NO;
    }
    if (VIMReadLE32(bytes) != kZipSigLFH) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Invalid ZIP Local File Header signature.");
        return NO;
    }
    uint16_t nameLen = VIMReadLE16(bytes + 26);
    uint16_t extraLen = VIMReadLE16(bytes + 28);
    uint64_t hdrSize = 30ULL + (uint64_t)nameLen + (uint64_t)extraLen;
    if (outHeaderSize) *outHeaderSize = hdrSize;
    return YES;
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
    VIMSparkleAppcastParser *delegate = [VIMSparkleAppcastParser new];
    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:xmlData];
    parser.delegate = delegate;
    if (![parser parse]) {
        if (error) *error = parser.parserError ?: VIMPartialZipError(VIMD3DMetalPartialZipErrorAppcastParseFailed, VIMLocalized(@"d3dmetal.pzip.appcast-parse-failed", @"Could not parse CrossOver appcast XML feed."));
        return nil;
    }
    VIMD3DMetalAppcastEntry *best = delegate.firstZipEntry ?: delegate.fallbackEntry;
    if (!best) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorAppcastParseFailed, VIMLocalized(@"d3dmetal.pzip.appcast-no-enclosure", @"No downloadable archive enclosure was found in the appcast feed."));
        return nil;
    }
    return best;
}

+ (NSURLSessionDataTask *)fetchCrossOverAppcastCompletion:(void (^)(VIMD3DMetalAppcastEntry *_Nullable latest, NSError *_Nullable error))completion {
    NSURL *url = [NSURL URLWithString:VIMD3DMetalCrossOverAppcastURLString];
    return [self fetchAppcastAtURL:url completion:completion];
}

+ (NSURLSessionDataTask *)fetchAppcastAtURL:(NSURL *)appcastURL
                                 completion:(void (^)(VIMD3DMetalAppcastEntry *_Nullable latest, NSError *_Nullable error))completion {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:appcastURL];
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    req.timeoutInterval = 20.0;
    NSURLSessionDataTask *task = [NSURLSession.sharedSession dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completion) completion(nil, error);
            });
            return;
        }
        NSHTTPURLResponse *http = [response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)response : nil;
        if (http && (http.statusCode < 200 || http.statusCode >= 300)) {
            NSError *httpErr = VIMPartialZipError(
                VIMD3DMetalPartialZipErrorHTTPStatus,
                [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.appcast-http-error", @"Appcast server returned HTTP %ld."), (long)http.statusCode]);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completion) completion(nil, httpErr);
            });
            return;
        }
        NSError *parseErr = nil;
        VIMD3DMetalAppcastEntry *entry = [self parseSparkleAppcastData:data error:&parseErr];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(entry, parseErr);
        });
    }];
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

    uint64_t entryCount = VIMReadLE16(tb + eocdPos + 10);
    uint64_t cdSize = VIMReadLE32(tb + eocdPos + 12);
    uint64_t cdOffset = VIMReadLE32(tb + eocdPos + 16);

    // Check for ZIP64 EOCD Locator immediately preceding EOCD.
    BOOL needZip64 = (entryCount == 0xFFFFu || cdSize == 0xFFFFFFFFu || cdOffset == 0xFFFFFFFFu);
    BOOL hasLocator = (eocdPos >= 20 && VIMReadLE32(tb + eocdPos - 20) == kZipSigZIP64Locator);
    if (needZip64 || hasLocator) {
        if (!hasLocator) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-zip64-locator", @"ZIP64 archive is missing its ZIP64 EOCD Locator."));
            return nil;
        }
        uint64_t zip64EOCDOffset = VIMReadLE64(tb + eocdPos - 20 + 8);
        if (zip64EOCDOffset + 56ULL > totalSize) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-zip64-offset", @"ZIP64 EOCD offset is out of bounds."));
            return nil;
        }

        const uint8_t *z64 = NULL;
        NSData *z64Fetched = nil;
        if (zip64EOCDOffset >= tailStart && (zip64EOCDOffset - tailStart) + 56ULL <= (uint64_t)tlen) {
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
        entryCount = VIMReadLE64(z64 + 32);
        cdSize = VIMReadLE64(z64 + 40);
        cdOffset = VIMReadLE64(z64 + 48);
    }

    if (cdSize == 0 || cdSize > kZipMaxCentralDirectoryBytes || cdOffset + cdSize > totalSize) {
        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, VIMLocalized(@"d3dmetal.pzip.corrupt-cd", @"ZIP Central Directory bounds are invalid."));
        return nil;
    }

    NSData *cdData = [client fetchRangeStart:cdOffset end:(cdOffset + cdSize - 1ULL) onBytesReceived:nil error:error];
    if (!cdData) return nil;

    const uint8_t *cd = (const uint8_t *)cdData.bytes;
    size_t cdLen = cdData.length;
    size_t pos = 0;

    while (pos + 46 <= cdLen) {
        if (VIMReadLE32(cd + pos) != kZipSigCDFH) break;

        uint16_t verMadeBy = VIMReadLE16(cd + pos + 4);
        uint16_t flags = VIMReadLE16(cd + pos + 8);
        uint16_t method = VIMReadLE16(cd + pos + 10);
        uint32_t crc = VIMReadLE32(cd + pos + 16);
        uint64_t compSize = VIMReadLE32(cd + pos + 20);
        uint64_t uncompSize = VIMReadLE32(cd + pos + 24);
        uint16_t nameLen = VIMReadLE16(cd + pos + 28);
        uint16_t extraLen = VIMReadLE16(cd + pos + 30);
        uint16_t commentLen = VIMReadLE16(cd + pos + 32);
        uint32_t extAttr = VIMReadLE32(cd + pos + 38);
        uint64_t lfhOffset = VIMReadLE32(cd + pos + 42);

        size_t nextPos = pos + 46u + (size_t)nameLen + (size_t)extraLen + (size_t)commentLen;
        if (nextPos > cdLen) break;

        // Parse ZIP64 Extended Information Extra Field (0x0001) when any sentinel is 0xFFFFFFFF.
        if (uncompSize == 0xFFFFFFFFu || compSize == 0xFFFFFFFFu || lfhOffset == 0xFFFFFFFFu) {
            size_t ep = pos + 46u + (size_t)nameLen;
            size_t epEnd = ep + (size_t)extraLen;
            while (ep + 4 <= epEnd) {
                uint16_t hdrID = VIMReadLE16(cd + ep);
                uint16_t dataSz = VIMReadLE16(cd + ep + 2);
                ep += 4;
                if (ep + dataSz > epEnd) break;
                if (hdrID == 0x0001u) {
                    size_t zp = ep;
                    if (uncompSize == 0xFFFFFFFFu && zp + 8 <= ep + dataSz) { uncompSize = VIMReadLE64(cd + zp); zp += 8; }
                    if (compSize == 0xFFFFFFFFu && zp + 8 <= ep + dataSz) { compSize = VIMReadLE64(cd + zp); zp += 8; }
                    if (lfhOffset == 0xFFFFFFFFu && zp + 8 <= ep + dataSz) { lfhOffset = VIMReadLE64(cd + zp); zp += 8; }
                    break;
                }
                ep += dataSz;
            }
        }

        // Reject raw NUL bytes in filename.
        const uint8_t *nameBytes = cd + pos + 46u;
        BOOL hasNul = (memchr(nameBytes, 0, nameLen) != NULL);
        NSString *name = hasNul ? nil : [[NSString alloc] initWithBytes:nameBytes length:nameLen encoding:NSUTF8StringEncoding];
        if (!name && !hasNul) {
            name = [[NSString alloc] initWithBytes:nameBytes length:nameLen encoding:NSISOLatin1StringEncoding];
        }

        if (name.length) {
            // Check whether this entry belongs to a D3DMetal.framework/ bundle.
            NSRange marker = [name rangeOfString:@"D3DMetal.framework/"];
            if (marker.location != NSNotFound &&
                (marker.location == 0 || [name characterAtIndex:marker.location - 1] == '/')) {
                NSString *rootPrefix = [name substringToIndex:NSMaxRange(marker)];
                NSString *relPath = [name substringFromIndex:NSMaxRange(marker)];

                // Security check: reject absolute paths, backslashes, or ".." traversal components.
                if ([rootPrefix hasPrefix:@"/"] || [rootPrefix containsString:@"\\"] || [rootPrefix containsString:@"/../"] || [rootPrefix hasPrefix:@"../"]) {
                    if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                           [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), name]);
                    return nil;
                }
                if (relPath.length > 0 && ![relPath isEqualToString:@"/"]) {
                    NSString *checkRel = [relPath hasSuffix:@"/"] ? [relPath substringToIndex:relPath.length - 1] : relPath;
                    if (checkRel.length > 0 && !VIMIsSafeRelativeEntryPath(checkRel)) {
                        if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                               [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), name]);
                        return nil;
                    }
                }

                VIMZipCDEntry *entry = [VIMZipCDEntry new];
                entry.name = name;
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
                [bucket addObject:entry];
            }
        }

        pos = nextPos;
    }

    (void)entryCount;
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

    uint64_t wantedCompBytes = allowPartial ? MIN(entry.compressedSize, maxOutBytes) : entry.compressedSize;
    uint64_t margin = MAX((uint64_t)entry.cdExtraLength, kZipLFHExtraSafetyMargin);
    uint64_t fetchEnd = entry.localHeaderOffset + 30ULL + (uint64_t)entry.fileNameLength + margin + wantedCompBytes;
    if (fetchEnd >= client.totalSize) fetchEnd = client.totalSize - 1ULL;

    NSData *raw = [client fetchRangeStart:entry.localHeaderOffset end:fetchEnd onBytesReceived:nil error:error];
    if (!raw) return nil;

    uint64_t lfhSize = 0;
    if (!VIMParseLFHDataOffset((const uint8_t *)raw.bytes, raw.length, &lfhSize, error)) return nil;

    uint64_t absDataStart = entry.localHeaderOffset + lfhSize;
    if (outDataOffset) *outDataOffset = absDataStart;

    uint64_t neededComp = wantedCompBytes;
    if (lfhSize + neededComp > (uint64_t)raw.length) {
        uint64_t exactEnd = absDataStart + neededComp - 1ULL;
        if (exactEnd >= client.totalSize) exactEnd = client.totalSize - 1ULL;
        raw = [client fetchRangeStart:absDataStart end:exactEnd onBytesReceived:nil error:error];
        if (!raw) return nil;
        lfhSize = 0;
    }

    const uint8_t *compPtr = (const uint8_t *)raw.bytes + lfhSize;
    size_t compAvail = (size_t)MIN(neededComp, (uint64_t)raw.length - lfhSize);

    if (entry.method == kZipMethodStored) {
        size_t take = (size_t)MIN((uint64_t)compAvail, maxOutBytes);
        NSData *out = [NSData dataWithBytes:compPtr length:take];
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
            compSum += e.compressedSize;
            uncompSum += e.uncompressedSize;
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

        // 1. Pre-flight Info.plist
        BOOL versionOK = NO;
        if (infoEntry) {
            NSError *plistFetchErr = nil;
            NSData *plistData = [self fetchEntryDataWithClient:client entry:infoEntry maxOutBytes:(2 * 1024 * 1024) allowPartialOut:NO outDataOffset:NULL error:&plistFetchErr];
            if (!plistData) {
                if (plistFetchErr.code == VIMD3DMetalPartialZipErrorCancelled ||
                    plistFetchErr.code == VIMD3DMetalPartialZipErrorETagMismatch ||
                    plistFetchErr.code == VIMD3DMetalPartialZipErrorRangeNotSupported) {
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
                if (binFetchErr.code == VIMD3DMetalPartialZipErrorCancelled ||
                    binFetchErr.code == VIMD3DMetalPartialZipErrorETagMismatch ||
                    binFetchErr.code == VIMD3DMetalPartialZipErrorRangeNotSupported) {
                    if (error) *error = binFetchErr;
                    return nil;
                }
            } else {
                machoCheck = [VIMD3DMetalManager inspectMachOHeaderData:machoPrefix relativePath:@"Versions/A/D3DMetal"];
                // If fat binary has an arm64 slice starting beyond 64 KiB and entry is STORED,
                // read 64 KiB directly at the arm64 slice offset to inspect LC_SOURCE_VERSION and minos.
                if (machoCheck.hasARM64 &&
                    machoCheck.sourceVersionDecimal == 0 &&
                    machoCheck.arm64SliceOffset >= machoPrefix.length &&
                    mainBinEntry.method == kZipMethodStored &&
                    binDataOffset > 0 &&
                    machoCheck.arm64SliceOffset < mainBinEntry.uncompressedSize) {
                    uint64_t sliceAbsStart = binDataOffset + machoCheck.arm64SliceOffset;
                    uint64_t sliceReadLen = MIN(kZipPreflightMachOBytes, mainBinEntry.uncompressedSize - machoCheck.arm64SliceOffset);
                    uint64_t sliceAbsEnd = sliceAbsStart + sliceReadLen - 1ULL;
                    if (sliceAbsEnd < client.totalSize) {
                        NSData *sliceHdr = [client fetchRangeStart:sliceAbsStart end:sliceAbsEnd onBytesReceived:nil error:nil];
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
        uint64_t end = start + 30ULL + (uint64_t)e.fileNameLength + margin + e.compressedSize;
        if (end >= totalSize) end = totalSize - 1ULL;
        if (end < start) end = start;

        VIMByteSpan *prev = spans.lastObject;
        if (prev &&
            start <= prev.end + kZipCoalesceGapBytes &&
            (MAX(prev.end, end) - prev.start + 1ULL) <= kZipCoalesceMaxChunkBytes) {
            prev.end = MAX(prev.end, end);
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
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtURL:stagedFrameworkURL withIntermediateDirectories:YES attributes:nil error:error]) {
        return NO;
    }

    NSMutableArray<VIMZipCDEntry *> *fileEntries = [NSMutableArray new];
    for (VIMZipCDEntry *e in entries) {
        if (!e.relativePath.length || [e.relativePath isEqualToString:@"/"]) continue;
        if (e.isDirectory) {
            NSString *relDir = [e.relativePath hasSuffix:@"/"]
                ? [e.relativePath substringToIndex:e.relativePath.length - 1]
                : e.relativePath;
            if (!VIMIsSafeRelativeEntryPath(relDir)) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                       [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), e.name]);
                return NO;
            }
            NSURL *dirURL = [stagedFrameworkURL URLByAppendingPathComponent:relDir isDirectory:YES];
            if (![fm createDirectoryAtURL:dirURL withIntermediateDirectories:YES attributes:nil error:error]) {
                return NO;
            }
        } else {
            if (!VIMIsSafeRelativeEntryPath(e.relativePath)) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation,
                                                       [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.path-traversal", @"Rejected unsafe ZIP path “%@” (path traversal)."), e.name]);
                return NO;
            }
            if (e.flags & 0x1u) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Encrypted ZIP entries are not supported.");
                return NO;
            }
            if (e.uncompressedSize > kZipMaxSingleEntryUncompressedBytes) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorSecurityViolation, @"ZIP entry exceeds safety size limit.");
                return NO;
            }
            [fileEntries addObject:e];
        }
    }

    NSArray<VIMByteSpan *> *spans = [self buildCoalescedSpansForEntries:fileEntries totalSize:client.totalSize];
    uint64_t totalSpanBytes = 0;
    for (VIMByteSpan *s in spans) totalSpanBytes += (s.end - s.start + 1ULL);
    __block uint64_t fetchedSpanBytes = 0;

    NSUInteger extractedCount = 0;
    NSString *extractStage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.stage.extracting", @"Downloading & extracting D3DMetal %@…"), candidate.displayVersion];

    for (VIMByteSpan *span in spans) {
        if (client.isCancelled) {
            if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCancelled, VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled."));
            return NO;
        }

        NSData *chunkData = [client fetchRangeStart:span.start end:span.end onBytesReceived:^(uint64_t delta) {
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
            if (e.localHeaderOffset < span.start || e.localHeaderOffset - span.start >= (uint64_t)chunkLen) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Entry offset outside coalesced span.");
                return NO;
            }
            size_t relOff = (size_t)(e.localHeaderOffset - span.start);
            uint64_t lfhSize = 0;
            if (!VIMParseLFHDataOffset(chunkBytes + relOff, chunkLen - relOff, &lfhSize, error)) return NO;

            const uint8_t *compPtr = NULL;
            NSData *overflowData = nil;
            if ((uint64_t)relOff + lfhSize + e.compressedSize <= (uint64_t)chunkLen) {
                compPtr = chunkBytes + relOff + (size_t)lfhSize;
            } else {
                // Rare case: actual LFH extra field exceeded safety margin; fetch exact payload range.
                uint64_t absDataStart = e.localHeaderOffset + lfhSize;
                if (e.compressedSize > 0) {
                    overflowData = [client fetchRangeStart:absDataStart
                                                       end:(absDataStart + e.compressedSize - 1ULL)
                                           onBytesReceived:nil
                                                     error:error];
                    if (!overflowData) return NO;
                    compPtr = (const uint8_t *)overflowData.bytes;
                }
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

            // Verify CRC-32 and uncompressed size against Central Directory metadata.
            if ((uint64_t)payload.length != e.uncompressedSize) {
                if (error) *error = VIMPartialZipError(VIMD3DMetalPartialZipErrorCorruptZip, @"Extracted file size mismatch.");
                return NO;
            }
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

            NSURL *destURL = [stagedFrameworkURL URLByAppendingPathComponent:e.relativePath];
            NSURL *parentDir = destURL.URLByDeletingLastPathComponent;
            if (![fm createDirectoryAtURL:parentDir withIntermediateDirectories:YES attributes:nil error:error]) {
                return NO;
            }
            [fm removeItemAtURL:destURL error:nil];

            if (e.isSymlink) {
                NSString *target = [[NSString alloc] initWithData:payload encoding:NSUTF8StringEncoding];
                if (!VIMIsSafeSymlinkTarget(target ?: @"", e.relativePath)) {
                    if (error) *error = VIMPartialZipError(
                        VIMD3DMetalPartialZipErrorSecurityViolation,
                        [NSString stringWithFormat:VIMLocalized(@"d3dmetal.pzip.unsafe-symlink", @"Rejected unsafe symlink “%@” -> “%@” escaping framework root."),
                         e.relativePath, target ?: @""]);
                    return NO;
                }
                if (symlink(target.fileSystemRepresentation, destURL.path.fileSystemRepresentation) != 0) {
                    if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:@{
                        NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Failed to create symlink %@ -> %@", e.relativePath, target]
                    }];
                    return NO;
                }
            } else {
                if (![payload writeToURL:destURL options:NSDataWritingAtomic error:error]) {
                    return NO;
                }
                mode_t m = e.unixMode;
                mode_t perm = ((m & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0) ? 0755 : 0644;
                chmod(destURL.path.fileSystemRepresentation, perm);
            }
            extractedCount++;
        }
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
