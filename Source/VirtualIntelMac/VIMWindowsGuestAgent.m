#import "VIMWindowsGuestAgent.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const NSUInteger VAGMaxWireBytes = 12 * 1024 * 1024;
static const NSUInteger VAGMaxClipTextBytes = 1024 * 1024;
static const NSUInteger VAGMaxClipImageBytes = 4 * 1024 * 1024;

@interface VIMWindowsGuestAgent () <NSStreamDelegate>
@property(nonatomic, readwrite, getter=isConnected) BOOL connected;
@property(nonatomic, readwrite, copy) NSArray<NSString *> *guestIPAddresses;
@property(nonatomic, readwrite, copy, nullable) NSString *mountedDrive;
@property(nonatomic, readwrite, copy, nullable) NSString *guestOS;
@property(nonatomic, readwrite, copy, nullable) NSString *guestUser;
@property(nonatomic, readwrite, copy, nullable) NSString *guestHostname;

@property(copy) NSString *socketPath;
@property NSInputStream *input;
@property NSOutputStream *output;
@property NSMutableData *incoming;
@property NSMutableData *outgoing;
@property NSTimer *timer;
@property NSInteger pasteboardChangeCount;
@property NSTimeInterval lastPingSent;
@property NSTimeInterval lastPongReceived;
@property int64_t pingSeq;
@property BOOL awaitingPong;
@property NSUInteger clipSentCount;
@property NSUInteger clipRecvCount;

@property(copy, nullable) void (^pendingShutdownCompletion)(NSError *_Nullable);
@property(copy, nullable) void (^pendingMountCompletion)(BOOL, NSString *_Nullable);
@property NSMutableDictionary<NSString *, void (^)(BOOL, NSArray<NSString *> *_Nullable, NSString *_Nullable)> *pendingDrops;
@end

@implementation VIMWindowsGuestAgent

- (instancetype)init {
    if ((self = [super init])) {
        _guestIPAddresses = @[];
        _pendingDrops = [NSMutableDictionary new];
    }
    return self;
}

- (NSDictionary<NSString *, id> *)diagnosticState {
    return @{
        @"Connected": @(self.connected),
        @"GuestIPs": self.guestIPAddresses ?: @[],
        @"MountedDrive": self.mountedDrive ?: @"",
        @"GuestOS": self.guestOS ?: @"",
        @"GuestUser": self.guestUser ?: @"",
        @"GuestHostname": self.guestHostname ?: @"",
        @"ClipboardSent": @(self.clipSentCount),
        @"ClipboardReceived": @(self.clipRecvCount),
    };
}

- (BOOL)startWithSocketPath:(NSString *)path error:(NSError **)error {
    NSAssert(NSThread.isMainThread, @"Windows guest agent is main-thread owned");
    if (self.input) return YES;
    self.socketPath = path;
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (!path.isAbsolutePath || [path lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(address.sun_path)) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil];
        return NO;
    }
    strlcpy(address.sun_path, path.fileSystemRepresentation, sizeof(address.sun_path));
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        connect(fd, (struct sockaddr *)&address, sizeof(address))) {
        int saved = errno;
        if (fd >= 0) close(fd);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:saved userInfo:nil];
        return NO;
    }
    CFReadStreamRef readStream = NULL;
    CFWriteStreamRef writeStream = NULL;
    CFStreamCreatePairWithSocket(NULL, fd, &readStream, &writeStream);
    if (!readStream || !writeStream) {
        if (readStream) CFRelease(readStream);
        if (writeStream) CFRelease(writeStream);
        close(fd);
        return NO;
    }
    CFReadStreamSetProperty(readStream, kCFStreamPropertyShouldCloseNativeSocket, kCFBooleanTrue);
    CFWriteStreamSetProperty(writeStream, kCFStreamPropertyShouldCloseNativeSocket, kCFBooleanTrue);
    self.input = CFBridgingRelease(readStream);
    self.output = CFBridgingRelease(writeStream);
    self.incoming = [NSMutableData data];
    self.outgoing = [NSMutableData data];
    self.pasteboardChangeCount = NSPasteboard.generalPasteboard.changeCount;

    for (NSStream *stream in @[self.input, self.output]) {
        stream.delegate = self;
        [stream scheduleInRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
        [stream open];
    }

    [self.timer invalidate];
    __weak VIMWindowsGuestAgent *weakSelf = self;
    self.timer = [NSTimer timerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *timer) {
        [weakSelf tick];
    }];
    [NSRunLoop.mainRunLoop addTimer:self.timer forMode:NSRunLoopCommonModes];
    [self sendMessage:@{@"type": @"query-status"}];
    return YES;
}

- (void)closeStreams {
    for (NSStream *stream in @[self.input ?: NSNull.null, self.output ?: NSNull.null]) {
        if ([stream isKindOfClass:NSStream.class]) {
            stream.delegate = nil;
            [stream close];
            [stream removeFromRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
        }
    }
    self.input = nil;
    self.output = nil;
    self.incoming = nil;
    self.outgoing = nil;
    self.connected = NO;
    self.awaitingPong = NO;
}

- (void)stop {
    [self.timer invalidate];
    self.timer = nil;
    [self closeStreams];
    if (self.pendingShutdownCompletion) {
        void (^cb)(NSError *) = self.pendingShutdownCompletion;
        self.pendingShutdownCompletion = nil;
        cb([NSError errorWithDomain:@"VirtualAeroGlass.WinAgent" code:1 userInfo:@{NSLocalizedDescriptionKey: @"Agent stopped"}]);
    }
    if (self.pendingMountCompletion) {
        void (^cb)(BOOL, NSString *) = self.pendingMountCompletion;
        self.pendingMountCompletion = nil;
        cb(NO, @"Agent stopped");
    }
    NSArray *drops = self.pendingDrops.allValues;
    [self.pendingDrops removeAllObjects];
    for (void (^cb)(BOOL, NSArray<NSString *> *, NSString *) in drops) {
        cb(NO, nil, @"Agent stopped");
    }
}

- (void)dealloc {
    [self.timer invalidate];
    [self.input close];
    [self.output close];
}

- (void)flush {
    while (self.output.hasSpaceAvailable && self.outgoing.length) {
        NSInteger n = [self.output write:self.outgoing.bytes maxLength:self.outgoing.length];
        if (n < 0) {
            [self handleTransportError];
            return;
        }
        if (n == 0) return;
        [self.outgoing replaceBytesInRange:NSMakeRange(0, (NSUInteger)n) withBytes:NULL length:0];
    }
}

- (void)handleTransportError {
    [self closeStreams];
    if (self.statusDidChange) self.statusDidChange();
}

- (BOOL)sendMessage:(NSDictionary *)message {
    if (!self.output) return NO;
    NSData *json = [NSJSONSerialization dataWithJSONObject:message options:0 error:NULL];
    if (!json || json.length + self.outgoing.length + 1 > VAGMaxWireBytes) return NO;
    [self.outgoing appendData:json];
    [self.outgoing appendBytes:"\n" length:1];
    [self flush];
    return YES;
}

- (BOOL)allowed {
    return self.exchangeAllowed && self.exchangeAllowed();
}

- (void)requestShutdownWithCompletion:(void (^)(NSError *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion([NSError errorWithDomain:@"VirtualAeroGlass.WinAgent" code:2 userInfo:@{NSLocalizedDescriptionKey: @"Windows Guest Agent is not connected"}]);
        return;
    }
    self.pendingShutdownCompletion = completion;
    [self sendMessage:@{@"type": @"shutdown"}];
    __weak VIMWindowsGuestAgent *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        VIMWindowsGuestAgent *s = weakSelf;
        if (s && s.pendingShutdownCompletion) {
            void (^cb)(NSError *) = s.pendingShutdownCompletion;
            s.pendingShutdownCompletion = nil;
            cb([NSError errorWithDomain:@"VirtualAeroGlass.WinAgent" code:3 userInfo:@{NSLocalizedDescriptionKey: @"Windows Guest Agent shutdown timed out"}]);
        }
    });
}

- (void)syncSharedFoldersURL:(nullable NSString *)url enabled:(BOOL)enabled completion:(void (^_Nullable)(BOOL, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, @"Windows Guest Agent is not connected");
        return;
    }
    if (completion) self.pendingMountCompletion = completion;
    [self sendMessage:@{@"type": @"mount-shares", @"url": url ?: @"", @"enabled": @(enabled)}];
}

- (void)sendDroppedFiles:(NSArray<NSDictionary *> *)files
                 baseURL:(NSString *)baseURL
                  dropID:(NSString *)dropID
              completion:(void (^)(BOOL, NSArray<NSString *> *_Nullable, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, nil, @"Windows Guest Agent is not connected");
        return;
    }
    if (completion) self.pendingDrops[dropID] = [completion copy];
    [self sendMessage:@{@"type": @"drop-files", @"id": dropID, @"baseUrl": baseURL, @"files": files}];
}

- (void)sendDroppedFileInline:(NSData *)data
                 relativePath:(NSString *)relativePath
                       dropID:(NSString *)dropID
                   completion:(void (^)(BOOL, NSArray<NSString *> *_Nullable, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, nil, @"Windows Guest Agent is not connected");
        return;
    }
    if (completion) self.pendingDrops[dropID] = [completion copy];
    [self sendMessage:@{@"type": @"drop-inline-begin", @"id": dropID, @"rel": relativePath, @"size": @(data.length)}];
    static const NSUInteger kChunk = 32768;
    for (NSUInteger offset = 0; offset < data.length; offset += kChunk) {
        NSUInteger len = MIN(kChunk, data.length - offset);
        NSData *slice = [data subdataWithRange:NSMakeRange(offset, len)];
        NSString *b64 = [slice base64EncodedStringWithOptions:0];
        [self sendMessage:@{@"type": @"drop-inline-chunk", @"id": dropID, @"data": b64 ?: @""}];
    }
    [self sendMessage:@{@"type": @"drop-inline-end", @"id": dropID}];
}

- (BOOL)sendClipboardText:(nullable NSString *)text orPNGData:(nullable NSData *)pngData {
    if (!self.connected) return NO;
    if (text.length && [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding] <= VAGMaxClipTextBytes) {
        self.clipSentCount++;
        return [self sendMessage:@{@"type": @"clipboard-text", @"text": text}];
    }
    if (pngData.length > 8 && pngData.length <= VAGMaxClipImageBytes) {
        self.clipSentCount++;
        NSString *b64 = [pngData base64EncodedStringWithOptions:0];
        return [self sendMessage:@{@"type": @"clipboard-image", @"mime": @"image/png", @"data": b64 ?: @""}];
    }
    return NO;
}

- (void)tick {
    if (!self.input) {
        if (self.socketPath.length) {
            [self startWithSocketPath:self.socketPath error:nil];
        }
        return;
    }
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    if (self.connected) {
        if (self.awaitingPong && (now - self.lastPingSent) >= 15.0) {
            self.connected = NO;
            self.awaitingPong = NO;
            if (self.statusDidChange) self.statusDidChange();
        } else if (!self.awaitingPong && (now - self.lastPongReceived) >= 10.0) {
            self.awaitingPong = YES;
            self.lastPingSent = now;
            [self sendMessage:@{@"type": @"ping", @"seq": @(++self.pingSeq)}];
        }
    }

    if (!self.connected || ![self allowed]) return;
    NSPasteboard *pasteboard = NSPasteboard.generalPasteboard;
    NSInteger change = pasteboard.changeCount;
    if (change == self.pasteboardChangeCount) return;
    self.pasteboardChangeCount = change;

    NSString *text = [pasteboard stringForType:NSPasteboardTypeString];
    if (text.length) {
        [self sendClipboardText:text orPNGData:nil];
        return;
    }
    NSData *png = [pasteboard dataForType:NSPasteboardTypePNG];
    if (!png.length) {
        NSData *tiff = [pasteboard dataForType:NSPasteboardTypeTIFF];
        if (tiff.length) {
            NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:tiff];
            png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        }
    }
    if (png.length) {
        [self sendClipboardText:nil orPNGData:png];
    }
}

- (void)receiveMessage:(NSDictionary *)msg {
    NSString *type = [msg[@"type"] isKindOfClass:NSString.class] ? msg[@"type"] : nil;
    if (!type.length) return;

    if ([type isEqualToString:@"hello"]) {
        self.connected = YES;
        self.awaitingPong = NO;
        self.lastPongReceived = NSProcessInfo.processInfo.systemUptime;
        self.pasteboardChangeCount = NSPasteboard.generalPasteboard.changeCount;
        self.guestOS = [msg[@"os"] isKindOfClass:NSString.class] ? msg[@"os"] : nil;
        self.guestUser = [msg[@"user"] isKindOfClass:NSString.class] ? msg[@"user"] : nil;
        self.guestHostname = [msg[@"hostname"] isKindOfClass:NSString.class] ? msg[@"hostname"] : nil;
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"pong"]) {
        self.awaitingPong = NO;
        self.lastPongReceived = NSProcessInfo.processInfo.systemUptime;
        return;
    }

    if ([type isEqualToString:@"status"]) {
        if (!self.connected) {
            self.connected = YES;
            self.lastPongReceived = NSProcessInfo.processInfo.systemUptime;
        }
        NSMutableArray<NSString *> *ips = [NSMutableArray new];
        if ([msg[@"ips"] isKindOfClass:NSArray.class]) {
            for (id item in msg[@"ips"]) {
                if ([item isKindOfClass:NSString.class] && [item length]) [ips addObject:item];
            }
        }
        self.guestIPAddresses = ips;
        self.mountedDrive = [msg[@"mountedDrive"] isKindOfClass:NSString.class] && [msg[@"mountedDrive"] length] ? msg[@"mountedDrive"] : nil;
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"shutdown-ack"]) {
        if (self.pendingShutdownCompletion) {
            void (^cb)(NSError *) = self.pendingShutdownCompletion;
            self.pendingShutdownCompletion = nil;
            cb(nil);
        }
        return;
    }

    if ([type isEqualToString:@"mount-result"]) {
        BOOL ok = [msg[@"ok"] boolValue];
        NSString *drive = [msg[@"drive"] isKindOfClass:NSString.class] ? msg[@"drive"] : nil;
        self.mountedDrive = ok && drive.length ? drive : nil;
        NSString *err = [msg[@"error"] isKindOfClass:NSString.class] ? msg[@"error"] : nil;
        if (self.pendingMountCompletion) {
            void (^cb)(BOOL, NSString *) = self.pendingMountCompletion;
            self.pendingMountCompletion = nil;
            cb(ok, err);
        }
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"drop-result"]) {
        NSString *dropID = [msg[@"id"] isKindOfClass:NSString.class] ? msg[@"id"] : @"";
        void (^cb)(BOOL, NSArray<NSString *> *, NSString *) = self.pendingDrops[dropID];
        [self.pendingDrops removeObjectForKey:dropID];
        if (cb) {
            BOOL ok = [msg[@"ok"] boolValue];
            NSArray *saved = [msg[@"saved"] isKindOfClass:NSArray.class] ? msg[@"saved"] : @[];
            NSString *err = [msg[@"error"] isKindOfClass:NSString.class] ? msg[@"error"] : nil;
            cb(ok, saved, err);
        }
        return;
    }

    if ([type isEqualToString:@"clipboard-text"]) {
        NSString *text = [msg[@"text"] isKindOfClass:NSString.class] ? msg[@"text"] : nil;
        if (!text || [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > VAGMaxClipTextBytes) return;
        self.clipRecvCount++;
        if (![self allowed]) return;
        NSPasteboard *pasteboard = NSPasteboard.generalPasteboard;
        [pasteboard clearContents];
        [pasteboard setString:text forType:NSPasteboardTypeString];
        self.pasteboardChangeCount = pasteboard.changeCount;
        return;
    }

    if ([type isEqualToString:@"clipboard-image"]) {
        NSString *b64 = [msg[@"data"] isKindOfClass:NSString.class] ? msg[@"data"] : nil;
        if (!b64.length) return;
        NSData *raw = [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
        static const uint8_t kPngSig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
        if (raw.length <= 8 || raw.length > VAGMaxClipImageBytes || memcmp(raw.bytes, kPngSig, 8) != 0) return;
        self.clipRecvCount++;
        if (![self allowed]) return;
        NSPasteboard *pasteboard = NSPasteboard.generalPasteboard;
        [pasteboard clearContents];
        [pasteboard setData:raw forType:NSPasteboardTypePNG];
        self.pasteboardChangeCount = pasteboard.changeCount;
        return;
    }
}

- (void)stream:(NSStream *)stream handleEvent:(NSStreamEvent)event {
    if (event & (NSStreamEventErrorOccurred | NSStreamEventEndEncountered)) {
        [self handleTransportError];
        return;
    }
    if (event == NSStreamEventHasSpaceAvailable) {
        [self flush];
        return;
    }
    if (event != NSStreamEventHasBytesAvailable) return;
    uint8_t buffer[16384];
    NSInteger n = [self.input read:buffer maxLength:sizeof(buffer)];
    if (n <= 0) {
        [self handleTransportError];
        return;
    }
    [self.incoming appendBytes:buffer length:(NSUInteger)n];
    if (self.incoming.length > VAGMaxWireBytes) {
        [self handleTransportError];
        return;
    }
    while (self.incoming.length) {
        const uint8_t *start = self.incoming.bytes;
        const uint8_t *end = memchr(start, '\n', self.incoming.length);
        if (!end) break;
        NSUInteger length = (NSUInteger)(end - start);
        NSData *line = [self.incoming subdataWithRange:NSMakeRange(0, length)];
        [self.incoming replaceBytesInRange:NSMakeRange(0, length + 1) withBytes:NULL length:0];
        id message = [NSJSONSerialization JSONObjectWithData:line options:0 error:NULL];
        if ([message isKindOfClass:NSDictionary.class]) {
            [self receiveMessage:message];
        }
    }
}

@end
