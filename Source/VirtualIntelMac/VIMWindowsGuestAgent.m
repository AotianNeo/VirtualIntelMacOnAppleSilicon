#import "VIMWindowsGuestAgent.h"
#import "VIMLocalization.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const NSUInteger VAGMaxWireBytes = 12 * 1024 * 1024;
static const NSUInteger VAGInlineChunkBytes = 32 * 1024;
static const NSUInteger VAGInlineLowWatermark = 512 * 1024;
static const NSUInteger VAGInlineHighWatermark = 2 * 1024 * 1024;
static const NSTimeInterval VAGDropInactivityTimeout = 60.0;
static const NSTimeInterval VAGDropCancelTimeout = 4.0;
static const NSUInteger VAGMaxClipTextBytes = 1024 * 1024;
static const NSUInteger VAGMaxClipImageBytes = 4 * 1024 * 1024;
static const NSUInteger VAGMaxDevExecCommandBytes = 32 * 1024;
static const NSUInteger VAGMaxDevRPCPathLength = 4096;
static const NSInteger VAGMinDevRPCTimeoutMs = 1000;
static const NSInteger VAGMaxDevRPCTimeoutMs = 600000;
static const NSInteger VAGDefaultDevExecTimeoutMs = 60000;
static const NSInteger VAGDefaultStageHTTPTimeoutMs = 120000;
static const NSInteger VAGDefaultQueryEventsTimeoutMs = 30000;
static const NSInteger VAGDefaultInstallDriverTimeoutMs = 180000;
static const NSTimeInterval VAGDevRPCHostTimeoutGraceSeconds = 15.0;

static NSInteger VIMClampDevRPCTimeoutMs(NSInteger requestedMs, NSInteger defaultMs) {
    if (requestedMs <= 0) return defaultMs;
    if (requestedMs < VAGMinDevRPCTimeoutMs) return VAGMinDevRPCTimeoutMs;
    if (requestedMs > VAGMaxDevRPCTimeoutMs) return VAGMaxDevRPCTimeoutMs;
    return requestedMs;
}

typedef NS_ENUM(NSInteger, VIMDevRPCKind) {
    VIMDevRPCKindExec = 0,
    VIMDevRPCKindStageHTTP,
    VIMDevRPCKindQueryEvents,
    VIMDevRPCKindInstallDriver,
};

@interface VIMPendingDevRPC : NSObject
@property(nonatomic, copy) NSString *rpcID;
@property(nonatomic, assign) VIMDevRPCKind kind;
@property(nonatomic, copy) NSString *expectedReplyType;
@property(nonatomic, assign) NSTimeInterval deadlineUptime;
@property(nonatomic, copy, nullable) void (^completion)(NSDictionary<NSString *, id> *result);
@end

@implementation VIMPendingDevRPC
@end

@interface VIMPendingDrop : NSObject
@property(nonatomic, copy) NSString *dropID;
@property(nonatomic, assign) BOOL isInline;
@property(nonatomic, strong, nullable) NSData *inlineData;
@property(nonatomic, copy, nullable) NSString *relativePath;
@property(nonatomic, assign) NSUInteger inlineOffset;
@property(nonatomic, assign) BOOL beginSent;
@property(nonatomic, assign) BOOL endSent;
@property(nonatomic, assign) uint64_t totalBytes;
@property(nonatomic, assign) NSTimeInterval lastActivityUptime;
@property(nonatomic, assign) BOOL cancelled;
@property(nonatomic, assign) NSTimeInterval cancelledUptime;
@property(nonatomic, copy, nullable) void (^completion)(BOOL ok, NSArray<NSString *> *_Nullable saved, NSString *_Nullable errorMessage);
@end

@implementation VIMPendingDrop
@end

@interface VIMWindowsGuestAgent () <NSStreamDelegate>
@property(nonatomic, readwrite, getter=isConnected) BOOL connected;
@property(nonatomic, readwrite, copy) NSArray<NSString *> *guestIPAddresses;
@property(nonatomic, readwrite, copy, nullable) NSString *mountedDrive;
@property(nonatomic, readwrite, copy, nullable) NSString *guestOS;
@property(nonatomic, readwrite, copy, nullable) NSString *guestUser;
@property(nonatomic, readwrite, copy, nullable) NSString *guestHostname;
@property(nonatomic, readwrite, copy, nullable) NSString *agentVersion;
@property(nonatomic, readwrite, copy, nullable) NSString *driverVersion;
@property(nonatomic, readwrite) NSInteger guestDPI;
@property(nonatomic, readwrite) NSInteger guestActiveDPI;
@property(nonatomic, readwrite, copy, nullable) NSString *guestOSVersion;
@property(nonatomic, readwrite) NSInteger guestOSBuild;
@property(nonatomic, readwrite) BOOL guestTLS12Enabled;
@property(nonatomic, readwrite) BOOL guestTLS12RegistryEnabled;
@property(nonatomic, readwrite) BOOL guestKB3140245Present;
@property(nonatomic, readwrite) BOOL guestKB4019276Present;
@property(nonatomic, readwrite) BOOL guestKB4474419Present;
@property(nonatomic, readwrite) BOOL guestKB4490628Present;
@property(nonatomic, readwrite) BOOL guestUpdatesPending;
@property(nonatomic, readwrite, copy, nullable) NSString *virtioFsState;
@property(nonatomic, readwrite, copy, nullable) NSString *virtioFsReason;
@property(nonatomic, readwrite) NSInteger virtioFsShareCount;
@property(nonatomic, readwrite, copy, nullable) NSString *sharedFolderTransport;
@property(nonatomic, readwrite) BOOL guestTLSRebootRequired;
@property(nonatomic, readwrite, copy, nullable) NSString *guestRootCertBundleVersion;
@property(nonatomic, readwrite) BOOL guestInstallerRunning;
@property(nonatomic, readwrite) BOOL guestDevRpcEnabled;
@property(nonatomic, readwrite) BOOL guestExpressTelemetry;
@property(nonatomic, readwrite, copy, nullable) NSString *guestExpressPhase;
@property(nonatomic, readwrite, copy, nullable) NSString *guestExpressDetail;
@property(nonatomic, readwrite) NSInteger guestExpressStep;
@property(nonatomic, readwrite) NSInteger guestExpressTotalSteps;
@property(nonatomic, readwrite) BOOL guestExpressComplete;
@property(nonatomic, readwrite, copy, nullable) NSString *guestExpressError;
@property(nonatomic, readwrite) BOOL guestAeroSupported;
@property(nonatomic, readwrite) BOOL guestAeroEnabled;
@property(nonatomic, readwrite, copy, nullable) NSString *guestAeroStatus;
@property(nonatomic, readwrite) BOOL guestDesktopReady;

@property(copy) NSString *socketPath;
@property NSInputStream *input;
@property NSOutputStream *output;
@property NSMutableData *incoming;
@property NSMutableData *outgoing;
@property BOOL flushing;
@property BOOL pumpingInlineDrops;
@property NSTimer *timer;
@property NSInteger pasteboardChangeCount;
@property NSTimeInterval lastExchangeAllowedUptime;
@property NSTimeInterval lastFocusLostUptime;
@property BOOL lastExchangeAllowedState;
@property NSTimeInterval lastPingSent;
@property NSTimeInterval lastPongReceived;
@property NSTimeInterval lastReconnectAttemptUptime;
@property NSTimeInterval lastStatusProbeUptime;
@property int64_t pingSeq;
@property BOOL awaitingPong;
@property BOOL hasSeenResidentAgent;
@property NSUInteger clipSentCount;
@property NSUInteger clipRecvCount;
@property BOOL lastClockSyncOK;
@property int64_t lastClockDriftMs;

@property(copy, nullable) void (^pendingShutdownCompletion)(NSError *_Nullable);
@property(copy, nullable) void (^pendingRestartCompletion)(BOOL, NSString *_Nullable);
@property uint64_t restartSeq;
@property(copy, nullable) void (^pendingMountCompletion)(BOOL, NSString *_Nullable);
@property(copy, nullable) void (^pendingVirtioFSSyncCompletion)(BOOL, NSString *_Nullable, NSString *_Nullable, NSInteger, NSString *_Nullable);
@property uint64_t virtioFSSyncSeq;
@property uint64_t pendingVirtioFSGeneration;
@property NSUInteger pendingVirtioFSExpectedCount;
@property(copy, nullable) void (^pendingInstallUpdatesCompletion)(BOOL, BOOL, NSString *_Nullable);
@property(copy, nullable) NSString *pendingInstallUpdatesID;
@property uint64_t installUpdatesSeq;
@property(copy, nullable) void (^pendingClockSyncCompletion)(BOOL, int64_t, NSString *_Nullable);
@property uint64_t clockSyncSeq;
@property(copy, nullable) void (^pendingDPICompletion)(BOOL, NSInteger, BOOL, NSString *_Nullable);
@property uint64_t dpiSeq;
@property(copy, nullable) void (^pendingLogoffCompletion)(BOOL, NSString *_Nullable);
@property uint64_t logoffSeq;
@property(copy, nullable) void (^pendingTLSFixCompletion)(BOOL, BOOL, BOOL, NSString *_Nullable);
@property uint64_t tlsFixSeq;
@property NSMutableDictionary<NSString *, VIMPendingDrop *> *pendingDrops;
@property NSMutableArray<VIMPendingDrop *> *inlineDropQueue;
@property NSMutableDictionary<NSString *, VIMPendingDevRPC *> *pendingDevRPCs;
@end

@implementation VIMWindowsGuestAgent

- (instancetype)init {
    if ((self = [super init])) {
        _guestIPAddresses = @[];
        _virtioFsShareCount = -1;
        _clipboardReceiveGraceInterval = 0.30;
        _devRPCTimeoutGraceInterval = VAGDevRPCHostTimeoutGraceSeconds;
        _pendingDrops = [NSMutableDictionary new];
        _inlineDropQueue = [NSMutableArray new];
        _pendingDevRPCs = [NSMutableDictionary new];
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
        @"AgentVersion": self.agentVersion ?: @"",
        @"DriverVersion": self.driverVersion ?: @"",
        @"GuestDPI": @(self.guestDPI),
        @"GuestActiveDPI": @(self.guestActiveDPI),
        @"GuestOSVersion": self.guestOSVersion ?: @"",
        @"GuestOSBuild": @(self.guestOSBuild),
        @"GuestTLS12Enabled": @(self.guestTLS12Enabled),
        @"GuestTLS12RegistryEnabled": @(self.guestTLS12RegistryEnabled),
        @"GuestKB3140245Present": @(self.guestKB3140245Present),
        @"GuestKB4019276Present": @(self.guestKB4019276Present),
        @"GuestKB4474419Present": @(self.guestKB4474419Present),
        @"GuestKB4490628Present": @(self.guestKB4490628Present),
        @"GuestUpdatesPending": @(self.guestUpdatesPending),
        @"VirtioFSState": self.virtioFsState ?: @"",
        @"VirtioFSReason": self.virtioFsReason ?: @"",
        @"VirtioFSShareCount": @(self.virtioFsShareCount),
        @"SharedFolderTransport": self.sharedFolderTransport ?: @"",
        @"GuestTLSRebootRequired": @(self.guestTLSRebootRequired),
        @"GuestRootCertBundleVersion": self.guestRootCertBundleVersion ?: @"",
        @"GuestInstallerRunning": @(self.guestInstallerRunning),
        @"DevRpcEnabled": @(self.guestDevRpcEnabled),
        @"ExpressTelemetry": @(self.guestExpressTelemetry),
        @"ExpressPhase": self.guestExpressPhase ?: @"",
        @"ExpressDetail": self.guestExpressDetail ?: @"",
        @"ExpressStep": @(self.guestExpressStep),
        @"ExpressTotalSteps": @(self.guestExpressTotalSteps),
        @"ExpressComplete": @(self.guestExpressComplete),
        @"ExpressError": self.guestExpressError ?: @"",
        @"AeroSupported": @(self.guestAeroSupported),
        @"AeroEnabled": @(self.guestAeroEnabled),
        @"AeroStatus": self.guestAeroStatus ?: @"",
        @"DesktopReady": @(self.guestDesktopReady),
        @"DevRpcAllowed": @(self.devRpcAllowed),
        @"ActiveDevRPCs": @(self.pendingDevRPCs.count),
        @"ClipboardSent": @(self.clipSentCount),
        @"ClipboardReceived": @(self.clipRecvCount),
        @"ActiveDrops": @(self.pendingDrops.count),
        @"QueuedInlineDrops": @(self.inlineDropQueue.count),
        @"OutgoingBytes": @(self.outgoing.length),
        @"LastClockSyncOK": @(self.lastClockSyncOK),
        @"LastClockDriftMs": @(self.lastClockDriftMs),
    };
}

- (void)noteFocusLost {
    if (self.lastExchangeAllowedState || [self allowed]) {
        self.lastFocusLostUptime = NSProcessInfo.processInfo.systemUptime;
        self.lastExchangeAllowedUptime = self.lastFocusLostUptime;
    }
}

- (BOOL)connectSocketWithError:(NSError **)error {
    if (self.input) return YES;
    NSString *path = self.socketPath;
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (!path.isAbsolutePath || [path lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(address.sun_path)) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil];
        return NO;
    }
    strlcpy(address.sun_path, path.fileSystemRepresentation, sizeof(address.sun_path));
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int saved = errno;
        if (fd >= 0) close(fd);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:saved userInfo:nil];
        return NO;
    }
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0 && errno != EINPROGRESS) {
        int saved = errno;
        close(fd);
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
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:ENOMEM userInfo:nil];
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
    self.lastStatusProbeUptime = NSProcessInfo.processInfo.systemUptime;
    // Never write unsolicited bytes to COM2 before a resident guest agent has
    // announced itself: OVMF TerminalDxe / serial consoles (UEFI Boot Manager,
    // UEFI Shell, GRUB, WinPE) attach ISA COM2 to ConIn and turn host probes
    // into phantom keystrokes. Resident vag-agent pushes hello+status on open.
    if (self.hasSeenResidentAgent) {
        [self sendMessage:@{@"type": @"query-status"}];
    }
    return YES;
}

- (BOOL)startWithSocketPath:(NSString *)path error:(NSError **)error {
    NSAssert(NSThread.isMainThread, @"Windows guest agent is main-thread owned");
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (!path.isAbsolutePath || [path lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(address.sun_path)) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil];
        return NO;
    }
    self.socketPath = path;
    if (!self.timer) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        self.timer = [NSTimer timerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *timer) {
            (void)timer;
            [weakSelf tick];
        }];
        [NSRunLoop.mainRunLoop addTimer:self.timer forMode:NSRunLoopCommonModes];
    }
    if (self.input) return YES;
    self.lastReconnectAttemptUptime = NSProcessInfo.processInfo.systemUptime;
    // Initial connect() may legitimately see ENOENT/ECONNREFUSED while QEMU is
    // still creating the COM2 UNIX socket; keep the timer running so tick()
    // retries automatically every 2s.
    [self connectSocketWithError:nil];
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
    self.flushing = NO;
    self.pumpingInlineDrops = NO;
    self.connected = NO;
    self.awaitingPong = NO;
    self.agentVersion = nil;
    self.driverVersion = nil;
    self.guestDevRpcEnabled = NO;
    self.virtioFsState = nil;
    self.virtioFsReason = nil;
    self.virtioFsShareCount = -1;
    self.sharedFolderTransport = nil;
    self.guestUpdatesPending = NO;
    self.guestExpressTelemetry = NO;
    self.guestExpressPhase = nil;
    self.guestExpressDetail = nil;
    self.guestExpressStep = 0;
    self.guestExpressTotalSteps = 0;
    self.guestExpressComplete = NO;
    self.guestExpressError = nil;
    self.guestAeroSupported = NO;
    self.guestAeroEnabled = NO;
    self.guestAeroStatus = nil;
    self.guestDesktopReady = NO;
}

- (void)failAllPendingOperationsWithReason:(NSString *)reason {
    if (self.pendingShutdownCompletion) {
        void (^cb)(NSError *) = self.pendingShutdownCompletion;
        self.pendingShutdownCompletion = nil;
        cb([NSError errorWithDomain:@"VirtualAeroGlass.WinAgent" code:1 userInfo:@{NSLocalizedDescriptionKey: reason}]);
    }
    if (self.pendingRestartCompletion) {
        void (^cb)(BOOL, NSString *) = self.pendingRestartCompletion;
        self.pendingRestartCompletion = nil;
        cb(NO, reason);
    }
    if (self.pendingMountCompletion) {
        void (^cb)(BOOL, NSString *) = self.pendingMountCompletion;
        self.pendingMountCompletion = nil;
        cb(NO, reason);
    }
    if (self.pendingVirtioFSSyncCompletion) {
        void (^cb)(BOOL, NSString *, NSString *, NSInteger, NSString *) = self.pendingVirtioFSSyncCompletion;
        self.pendingVirtioFSSyncCompletion = nil;
        cb(NO, self.virtioFsState, self.virtioFsReason, self.virtioFsShareCount, reason);
    }
    if (self.pendingInstallUpdatesCompletion) {
        void (^cb)(BOOL, BOOL, NSString *) = self.pendingInstallUpdatesCompletion;
        self.pendingInstallUpdatesCompletion = nil;
        self.pendingInstallUpdatesID = nil;
        cb(NO, NO, reason);
    }
    if (self.pendingClockSyncCompletion) {
        void (^cb)(BOOL, int64_t, NSString *) = self.pendingClockSyncCompletion;
        self.pendingClockSyncCompletion = nil;
        cb(NO, 0, reason);
    }
    if (self.pendingDPICompletion) {
        void (^cb)(BOOL, NSInteger, BOOL, NSString *) = self.pendingDPICompletion;
        self.pendingDPICompletion = nil;
        cb(NO, self.guestDPI, NO, reason);
    }
    if (self.pendingLogoffCompletion) {
        void (^cb)(BOOL, NSString *) = self.pendingLogoffCompletion;
        self.pendingLogoffCompletion = nil;
        cb(NO, reason);
    }
    if (self.pendingTLSFixCompletion) {
        void (^cb)(BOOL, BOOL, BOOL, NSString *) = self.pendingTLSFixCompletion;
        self.pendingTLSFixCompletion = nil;
        cb(NO, self.guestTLS12Enabled, NO, reason);
    }
    NSArray<VIMPendingDrop *> *drops = self.pendingDrops.allValues;
    [self.pendingDrops removeAllObjects];
    [self.inlineDropQueue removeAllObjects];
    for (VIMPendingDrop *drop in drops) {
        if (drop.completion) {
            drop.completion(NO, nil, reason);
        }
    }
    NSArray<VIMPendingDevRPC *> *rpcs = self.pendingDevRPCs.allValues;
    [self.pendingDevRPCs removeAllObjects];
    for (VIMPendingDevRPC *rpc in rpcs) {
        void (^cb)(NSDictionary<NSString *, id> *) = rpc.completion;
        rpc.completion = nil;
        if (cb) {
            cb([VIMWindowsGuestAgent devRPCFailureResultForKind:rpc.kind error:reason timedOut:NO]);
        }
    }
}

- (void)stop {
    [self.timer invalidate];
    self.timer = nil;
    self.hasSeenResidentAgent = NO;
    [self closeStreams];
    [self failAllPendingOperationsWithReason:VIMLocalized(@"winagent.stopped", @"Agent stopped")];
}

- (void)dealloc {
    [self.timer invalidate];
    [self.input close];
    [self.output close];
}

- (BOOL)enqueueMessage:(NSDictionary *)message {
    if (!self.output) return NO;
    NSData *json = [NSJSONSerialization dataWithJSONObject:message options:0 error:NULL];
    if (!json || json.length + self.outgoing.length + 1 > VAGMaxWireBytes) return NO;
    [self.outgoing appendData:json];
    [self.outgoing appendBytes:"\n" length:1];
    return YES;
}

- (void)abortInlineDrop:(VIMPendingDrop *)drop errorMessage:(NSString *)errMsg {
    [self.inlineDropQueue removeObject:drop];
    if (drop.dropID.length) {
        [self.pendingDrops removeObjectForKey:drop.dropID];
    }
    void (^cb)(BOOL, NSArray<NSString *> *, NSString *) = drop.completion;
    drop.completion = nil;
    if (cb) cb(NO, nil, errMsg);
}

- (void)pumpInlineDrops {
    if (self.pumpingInlineDrops || !self.output || !self.connected) return;
    self.pumpingInlineDrops = YES;
    while (self.inlineDropQueue.count && self.outgoing.length < VAGInlineHighWatermark) {
        VIMPendingDrop *drop = self.inlineDropQueue.firstObject;
        if (drop.cancelled) {
            [self.inlineDropQueue removeObjectAtIndex:0];
            continue;
        }
        if (!drop.beginSent) {
            NSDictionary *beginMsg = @{
                @"type": @"drop-inline-begin",
                @"id": drop.dropID ?: @"",
                @"rel": drop.relativePath ?: @"",
                @"size": @(drop.inlineData.length),
            };
            if (![self enqueueMessage:beginMsg]) {
                self.pumpingInlineDrops = NO;
                [self abortInlineDrop:drop errorMessage:VIMLocalized(@"winagent.drop-send-failed", @"Failed to queue file data for transfer")];
                return;
            }
            drop.beginSent = YES;
            drop.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
        }
        while (drop.inlineOffset < drop.inlineData.length && self.outgoing.length < VAGInlineHighWatermark) {
            NSUInteger len = MIN(VAGInlineChunkBytes, drop.inlineData.length - drop.inlineOffset);
            @autoreleasepool {
                NSData *slice = [drop.inlineData subdataWithRange:NSMakeRange(drop.inlineOffset, len)];
                NSString *b64 = [slice base64EncodedStringWithOptions:0];
                if (![self enqueueMessage:@{@"type": @"drop-inline-chunk", @"id": drop.dropID ?: @"", @"data": b64 ?: @""}]) {
                    self.pumpingInlineDrops = NO;
                    [self abortInlineDrop:drop errorMessage:VIMLocalized(@"winagent.drop-send-failed", @"Failed to queue file data for transfer")];
                    return;
                }
            }
            drop.inlineOffset += len;
            drop.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
        }
        if (drop.inlineOffset >= drop.inlineData.length && !drop.endSent) {
            if (self.outgoing.length >= VAGInlineHighWatermark) break;
            if (![self enqueueMessage:@{@"type": @"drop-inline-end", @"id": drop.dropID ?: @""}]) {
                self.pumpingInlineDrops = NO;
                [self abortInlineDrop:drop errorMessage:VIMLocalized(@"winagent.drop-send-failed", @"Failed to queue file data for transfer")];
                return;
            }
            drop.endSent = YES;
            drop.inlineData = nil;
            drop.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
            [self.inlineDropQueue removeObjectAtIndex:0];
        } else {
            break;
        }
    }
    self.pumpingInlineDrops = NO;
}

- (void)flush {
    if (self.flushing) return;
    self.flushing = YES;
    while (self.output) {
        if (self.inlineDropQueue.count && self.outgoing.length < VAGInlineLowWatermark) {
            [self pumpInlineDrops];
        }
        if (!self.output || !self.output.hasSpaceAvailable || !self.outgoing.length) break;
        NSInteger n = [self.output write:self.outgoing.bytes maxLength:self.outgoing.length];
        if (n < 0) {
            self.flushing = NO;
            [self handleTransportError];
            return;
        }
        if (n == 0) break;
        [self.outgoing replaceBytesInRange:NSMakeRange(0, (NSUInteger)n) withBytes:NULL length:0];
        if (self.inlineDropQueue.count) {
            self.inlineDropQueue.firstObject.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
        }
    }
    self.flushing = NO;
}

- (void)handleTransportError {
    [self closeStreams];
    [self failAllPendingOperationsWithReason:VIMLocalized(@"winagent.disconnected", @"Windows Guest Agent disconnected")];
    if (self.statusDidChange) self.statusDidChange();
}

- (BOOL)sendMessage:(NSDictionary *)message {
    if (![self enqueueMessage:message]) return NO;
    [self flush];
    return YES;
}

- (BOOL)allowed {
    BOOL ok = self.exchangeAllowed && self.exchangeAllowed();
    if (ok) {
        self.lastExchangeAllowedUptime = NSProcessInfo.processInfo.systemUptime;
    } else if (self.lastExchangeAllowedState) {
        self.lastFocusLostUptime = NSProcessInfo.processInfo.systemUptime;
    }
    self.lastExchangeAllowedState = ok;
    return ok;
}

- (BOOL)canReceiveClipboard {
    if (self.receiveAllowed) return self.receiveAllowed();
    if ([self allowed]) return YES;
    NSTimeInterval grace = self.clipboardReceiveGraceInterval;
    if (grace <= 0.0) return NO;
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    NSTimeInterval ref = MAX(self.lastFocusLostUptime, self.lastExchangeAllowedUptime);
    return ref > 0.0 && (now - ref) <= grace;
}

- (void)requestShutdownWithCompletion:(void (^)(NSError *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion([NSError errorWithDomain:@"VirtualAeroGlass.WinAgent" code:2 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected")}]);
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
            cb([NSError errorWithDomain:@"VirtualAeroGlass.WinAgent" code:3 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"winagent.shutdown-timeout", @"Windows Guest Agent shutdown timed out")}]);
        }
    });
}

- (void)requestRestartWithCompletion:(void (^_Nullable)(BOOL, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    uint64_t seq = ++self.restartSeq;
    self.pendingRestartCompletion = completion;
    if (![self sendMessage:@{@"type": @"restart"}]) {
        self.pendingRestartCompletion = nil;
        if (completion) completion(NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            VIMWindowsGuestAgent *s = weakSelf;
            if (s && s.restartSeq == seq && s.pendingRestartCompletion) {
                void (^cb)(BOOL, NSString *) = s.pendingRestartCompletion;
                s.pendingRestartCompletion = nil;
                cb(NO, VIMLocalized(@"winagent.restart-timeout", @"Windows Guest Agent restart timed out"));
            }
        });
    }
}

- (void)syncSharedFoldersURL:(nullable NSString *)url enabled:(BOOL)enabled completion:(void (^_Nullable)(BOOL, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) self.pendingMountCompletion = completion;
    [self sendMessage:@{@"type": @"mount-shares", @"url": url ?: @"", @"enabled": @(enabled)}];
}

- (void)notifyVirtioFSSharesUpdatedWithGeneration:(uint64_t)generation
                                            count:(NSUInteger)count
                                       completion:(void (^_Nullable)(BOOL, NSString *_Nullable, NSString *_Nullable, NSInteger, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, self.virtioFsState, self.virtioFsReason, self.virtioFsShareCount,
                                   VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    uint64_t seq = ++self.virtioFSSyncSeq;
    self.pendingVirtioFSGeneration = generation;
    self.pendingVirtioFSExpectedCount = count;
    self.pendingVirtioFSSyncCompletion = completion;
    if (![self sendMessage:@{@"type": @"virtiofs-shares-updated", @"generation": @(generation), @"count": @(count)}]) {
        self.pendingVirtioFSSyncCompletion = nil;
        if (completion) completion(NO, self.virtioFsState, self.virtioFsReason, self.virtioFsShareCount,
                                   VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            VIMWindowsGuestAgent *s = weakSelf;
            if (s && s.virtioFSSyncSeq == seq && s.pendingVirtioFSSyncCompletion) {
                void (^cb)(BOOL, NSString *, NSString *, NSInteger, NSString *) = s.pendingVirtioFSSyncCompletion;
                s.pendingVirtioFSSyncCompletion = nil;
                cb(NO, s.virtioFsState, s.virtioFsReason, s.virtioFsShareCount,
                   VIMLocalized(@"winagent.virtiofs-sync-timeout", @"Timed out waiting for VirtIO-FS share sync"));
            }
        });
    }
}

- (void)requestInstallUpdatesWithCompletion:(void (^_Nullable)(BOOL, BOOL, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    uint64_t seq = ++self.installUpdatesSeq;
    NSString *reqID = NSUUID.UUID.UUIDString;
    self.pendingInstallUpdatesID = reqID;
    self.pendingInstallUpdatesCompletion = completion;
    if (![self sendMessage:@{@"type": @"install-updates", @"id": reqID}]) {
        self.pendingInstallUpdatesCompletion = nil;
        self.pendingInstallUpdatesID = nil;
        if (completion) completion(NO, NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 600 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            VIMWindowsGuestAgent *s = weakSelf;
            if (s && s.installUpdatesSeq == seq && s.pendingInstallUpdatesCompletion) {
                void (^cb)(BOOL, BOOL, NSString *) = s.pendingInstallUpdatesCompletion;
                s.pendingInstallUpdatesCompletion = nil;
                s.pendingInstallUpdatesID = nil;
                cb(NO, NO, VIMLocalized(@"winagent.install-updates-timeout", @"Timed out waiting for Windows updates to finish installing."));
            }
        });
    }
}

- (void)sendDroppedFiles:(NSArray<NSDictionary *> *)files
                 baseURL:(NSString *)baseURL
                  dropID:(NSString *)dropID
              completion:(void (^)(BOOL, NSArray<NSString *> *_Nullable, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, nil, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    uint64_t totalBytes = 0;
    for (NSDictionary *entry in files) {
        if ([entry[@"size"] isKindOfClass:NSNumber.class]) {
            totalBytes += [entry[@"size"] unsignedLongLongValue];
        }
    }
    VIMPendingDrop *drop = [VIMPendingDrop new];
    drop.dropID = dropID;
    drop.isInline = NO;
    drop.totalBytes = totalBytes;
    drop.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
    drop.completion = completion;
    self.pendingDrops[dropID] = drop;
    if (![self sendMessage:@{@"type": @"drop-files", @"id": dropID, @"baseUrl": baseURL, @"files": files}]) {
        [self.pendingDrops removeObjectForKey:dropID];
        if (completion) completion(NO, nil, VIMLocalized(@"winagent.drop-send-failed", @"Failed to queue file data for transfer"));
    }
}

- (void)sendDroppedFileInline:(NSData *)data
                 relativePath:(NSString *)relativePath
                       dropID:(NSString *)dropID
                   completion:(void (^)(BOOL, NSArray<NSString *> *_Nullable, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, nil, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    VIMPendingDrop *drop = [VIMPendingDrop new];
    drop.dropID = dropID;
    drop.isInline = YES;
    drop.inlineData = data ?: NSData.data;
    drop.relativePath = relativePath ?: @"";
    drop.totalBytes = (uint64_t)drop.inlineData.length;
    drop.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
    drop.completion = completion;
    self.pendingDrops[dropID] = drop;
    [self.inlineDropQueue addObject:drop];
    [self flush];
}

- (BOOL)sendCancelDropWithID:(NSString *)dropID {
    if (!dropID.length) return NO;
    VIMPendingDrop *drop = self.pendingDrops[dropID];
    if (drop) {
        drop.cancelled = YES;
        drop.cancelledUptime = NSProcessInfo.processInfo.systemUptime;
        drop.inlineData = nil;
        [self.inlineDropQueue removeObject:drop];
    }
    if (!self.connected) {
        if (drop) {
            [self.pendingDrops removeObjectForKey:dropID];
            if (drop.completion) drop.completion(NO, nil, VIMLocalized(@"winagent.drop-cancelled", @"File transfer cancelled"));
        }
        return NO;
    }
    return [self sendMessage:@{@"type": @"drop-cancel", @"id": dropID}];
}

- (BOOL)sendSyncClockWithUnixSeconds:(double)unixSeconds {
    if (!self.connected || !isfinite(unixSeconds) || unixSeconds <= 0.0) return NO;
    int64_t utcMs = (int64_t)llround(unixSeconds * 1000.0);
    return [self sendMessage:@{@"type": @"sync-clock", @"utcMs": @(utcMs)}];
}

- (void)syncClockWithUnixSeconds:(double)unixSeconds
                      completion:(void (^_Nullable)(BOOL, int64_t, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, 0, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    uint64_t seq = ++self.clockSyncSeq;
    self.pendingClockSyncCompletion = completion;
    if (![self sendSyncClockWithUnixSeconds:unixSeconds]) {
        self.pendingClockSyncCompletion = nil;
        if (completion) completion(NO, 0, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            VIMWindowsGuestAgent *s = weakSelf;
            if (s && s.clockSyncSeq == seq && s.pendingClockSyncCompletion) {
                void (^cb)(BOOL, int64_t, NSString *) = s.pendingClockSyncCompletion;
                s.pendingClockSyncCompletion = nil;
                cb(NO, 0, VIMLocalized(@"winagent.clock-sync-timeout", @"Guest clock sync timed out"));
            }
        });
    }
}

- (BOOL)sendSetDPI:(NSInteger)dpi {
    if (!self.connected) return NO;
    if (dpi != 96 && dpi != 120 && dpi != 144 && dpi != 192) return NO;
    return [self sendMessage:@{@"type": @"set-dpi", @"dpi": @(dpi)}];
}

- (void)setGuestDPI:(NSInteger)dpi
         completion:(void (^_Nullable)(BOOL, NSInteger, BOOL, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, self.guestDPI, NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (dpi != 96 && dpi != 120 && dpi != 144 && dpi != 192) {
        if (completion) completion(NO, self.guestDPI, NO, VIMLocalized(@"winagent.dpi-invalid", @"Unsupported DPI value (expected 96, 120, or 144)"));
        return;
    }
    uint64_t seq = ++self.dpiSeq;
    self.pendingDPICompletion = completion;
    if (![self sendSetDPI:dpi]) {
        self.pendingDPICompletion = nil;
        if (completion) completion(NO, self.guestDPI, NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            VIMWindowsGuestAgent *s = weakSelf;
            if (s && s.dpiSeq == seq && s.pendingDPICompletion) {
                void (^cb)(BOOL, NSInteger, BOOL, NSString *) = s.pendingDPICompletion;
                s.pendingDPICompletion = nil;
                cb(NO, s.guestDPI, NO, VIMLocalized(@"winagent.dpi-update-timeout", @"Guest DPI update timed out"));
            }
        });
    }
}

- (void)logOffGuestWithCompletion:(void (^_Nullable)(BOOL, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    uint64_t seq = ++self.logoffSeq;
    self.pendingLogoffCompletion = completion;
    if (![self sendMessage:@{@"type": @"logoff"}]) {
        self.pendingLogoffCompletion = nil;
        if (completion) completion(NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            VIMWindowsGuestAgent *s = weakSelf;
            if (s && s.logoffSeq == seq && s.pendingLogoffCompletion) {
                void (^cb)(BOOL, NSString *) = s.pendingLogoffCompletion;
                s.pendingLogoffCompletion = nil;
                cb(YES, nil);
            }
        });
    }
}

- (BOOL)sendApplyTLSFix {
    if (!self.connected) return NO;
    return [self sendMessage:@{@"type": @"apply-tls-fix"}];
}

- (BOOL)sendSetMouseAccel:(BOOL)enabled {
    if (!self.connected) return NO;
    return [self sendMessage:@{@"type": @"set-mouse-accel", @"enabled": @(enabled)}];
}

- (BOOL)sendSetDisplayModeWidth:(NSInteger)width height:(NSInteger)height bpp:(NSInteger)bpp {
    if (!self.connected || width < 640 || width > 8192 || height < 480 || height > 8192) return NO;
    NSInteger resolvedBpp = (bpp == 16 || bpp == 24 || bpp == 32) ? bpp : 32;
    return [self sendMessage:@{
        @"type": @"set-display-mode",
        @"id": NSUUID.UUID.UUIDString,
        @"width": @(width),
        @"height": @(height),
        @"bpp": @(resolvedBpp),
    }];
}

- (void)applyTLSFixWithCompletion:(void (^_Nullable)(BOOL, BOOL, BOOL, NSString *_Nullable))completion {
    if (!self.connected) {
        if (completion) completion(NO, self.guestTLS12Enabled, NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    uint64_t seq = ++self.tlsFixSeq;
    self.pendingTLSFixCompletion = completion;
    if (![self sendApplyTLSFix]) {
        self.pendingTLSFixCompletion = nil;
        if (completion) completion(NO, self.guestTLS12Enabled, NO, VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected"));
        return;
    }
    if (completion) {
        __weak VIMWindowsGuestAgent *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            VIMWindowsGuestAgent *s = weakSelf;
            if (s && s.tlsFixSeq == seq && s.pendingTLSFixCompletion) {
                void (^cb)(BOOL, BOOL, BOOL, NSString *) = s.pendingTLSFixCompletion;
                s.pendingTLSFixCompletion = nil;
                cb(NO, s.guestTLS12Enabled, NO, VIMLocalized(@"winagent.tls-fix-timeout", @"Modern HTTPS configuration timed out"));
            }
        });
    }
}

+ (NSDictionary<NSString *, id> *)devRPCFailureResultForKind:(VIMDevRPCKind)kind
                                                      error:(NSString *)error
                                                   timedOut:(BOOL)timedOut {
    NSString *err = error.length ? error : @"Dev Harness RPC failed";
    switch (kind) {
        case VIMDevRPCKindExec:
            return @{
                @"OK": @NO,
                @"ExitCode": @(-1),
                @"TimedOut": @(timedOut),
                @"Stdout": @"",
                @"Stderr": @"",
                @"StdoutEncoding": @"",
                @"StderrEncoding": @"",
                @"Error": err,
            };
        case VIMDevRPCKindStageHTTP:
            return @{
                @"OK": @NO,
                @"Bytes": @0,
                @"Sha256": @"",
                @"Dest": @"",
                @"Error": err,
            };
        case VIMDevRPCKindQueryEvents:
            return @{
                @"OK": @NO,
                @"Log": @"",
                @"Count": @0,
                @"Events": @[],
                @"Error": err,
            };
        case VIMDevRPCKindInstallDriver:
            return @{
                @"OK": @NO,
                @"ExitCode": @(-1),
                @"TimedOut": @(timedOut),
                @"NeedsReboot": @NO,
                @"Output": @"",
                @"Error": err,
            };
    }
}

+ (NSDictionary<NSString *, id> *)devRPCResultForKind:(VIMDevRPCKind)kind
                                              message:(NSDictionary *)msg {
    switch (kind) {
        case VIMDevRPCKindExec: {
            BOOL ok = [msg[@"ok"] isKindOfClass:NSNumber.class] ? [msg[@"ok"] boolValue] : NO;
            BOOL timedOut = [msg[@"timedOut"] isKindOfClass:NSNumber.class] ? [msg[@"timedOut"] boolValue] : NO;
            NSInteger exitCode = [msg[@"exitCode"] isKindOfClass:NSNumber.class] ? [msg[@"exitCode"] integerValue] : -1;
            NSString *stdoutStr = [msg[@"stdout"] isKindOfClass:NSString.class] ? msg[@"stdout"] : @"";
            NSString *stderrStr = [msg[@"stderr"] isKindOfClass:NSString.class] ? msg[@"stderr"] : @"";
            NSString *stdoutEnc = [msg[@"stdoutEncoding"] isKindOfClass:NSString.class] ? msg[@"stdoutEncoding"] : @"";
            NSString *stderrEnc = [msg[@"stderrEncoding"] isKindOfClass:NSString.class] ? msg[@"stderrEncoding"] : @"";
            NSString *err = [msg[@"error"] isKindOfClass:NSString.class] ? msg[@"error"] : @"";
            if (timedOut) {
                ok = NO;
                if (!err.length) err = @"Guest command timed out";
            } else if (!ok && !err.length) {
                err = @"Guest command failed";
            }
            return @{
                @"OK": @(ok),
                @"ExitCode": @(exitCode),
                @"TimedOut": @(timedOut),
                @"Stdout": stdoutStr,
                @"Stderr": stderrStr,
                @"StdoutEncoding": stdoutEnc,
                @"StderrEncoding": stderrEnc,
                @"Error": err,
            };
        }
        case VIMDevRPCKindStageHTTP: {
            BOOL ok = [msg[@"ok"] isKindOfClass:NSNumber.class] ? [msg[@"ok"] boolValue] : NO;
            uint64_t bytes = [msg[@"bytes"] isKindOfClass:NSNumber.class] ? [msg[@"bytes"] unsignedLongLongValue] : 0;
            NSString *sha = [msg[@"sha256"] isKindOfClass:NSString.class] ? msg[@"sha256"] : @"";
            NSString *dest = [msg[@"dest"] isKindOfClass:NSString.class] ? msg[@"dest"] : @"";
            NSString *err = [msg[@"error"] isKindOfClass:NSString.class] ? msg[@"error"] : @"";
            if (!ok && !err.length) err = @"Guest HTTP staging failed";
            return @{
                @"OK": @(ok),
                @"Bytes": @(bytes),
                @"Sha256": sha,
                @"Dest": dest,
                @"Error": err,
            };
        }
        case VIMDevRPCKindQueryEvents: {
            BOOL ok = [msg[@"ok"] isKindOfClass:NSNumber.class] ? [msg[@"ok"] boolValue] : NO;
            NSString *logName = [msg[@"log"] isKindOfClass:NSString.class] ? msg[@"log"] : @"";
            NSMutableArray *events = [NSMutableArray new];
            if ([msg[@"events"] isKindOfClass:NSArray.class]) {
                for (id item in msg[@"events"]) {
                    if ([item isKindOfClass:NSDictionary.class]) [events addObject:item];
                }
            }
            NSInteger count = [msg[@"count"] isKindOfClass:NSNumber.class]
                ? [msg[@"count"] integerValue] : (NSInteger)events.count;
            NSString *err = [msg[@"error"] isKindOfClass:NSString.class] ? msg[@"error"] : @"";
            if (!ok && !err.length) err = @"Guest event log query failed";
            return @{
                @"OK": @(ok),
                @"Log": logName,
                @"Count": @(count),
                @"Events": events,
                @"Error": err,
            };
        }
        case VIMDevRPCKindInstallDriver: {
            BOOL ok = [msg[@"ok"] isKindOfClass:NSNumber.class] ? [msg[@"ok"] boolValue] : NO;
            NSInteger exitCode = [msg[@"exitCode"] isKindOfClass:NSNumber.class] ? [msg[@"exitCode"] integerValue] : -1;
            BOOL timedOut = [msg[@"timedOut"] isKindOfClass:NSNumber.class] ? [msg[@"timedOut"] boolValue] : NO;
            BOOL needsReboot = [msg[@"needsReboot"] isKindOfClass:NSNumber.class] ? [msg[@"needsReboot"] boolValue] : NO;
            NSString *output = [msg[@"output"] isKindOfClass:NSString.class] ? msg[@"output"] : @"";
            NSString *err = [msg[@"error"] isKindOfClass:NSString.class] ? msg[@"error"] : @"";
            if (timedOut) {
                ok = NO;
                if (!err.length) err = @"Guest driver installation timed out";
            } else if (!ok && !err.length) {
                err = exitCode >= 0
                    ? [NSString stringWithFormat:@"Driver installation failed (exit code %ld)", (long)exitCode]
                    : @"Driver installation failed";
            }
            return @{
                @"OK": @(ok),
                @"ExitCode": @(exitCode),
                @"TimedOut": @(timedOut),
                @"NeedsReboot": @(needsReboot),
                @"Output": output,
                @"Error": err,
            };
        }
    }
}

- (void)sendDevRPCWithKind:(VIMDevRPCKind)kind
                   payload:(NSMutableDictionary<NSString *, id> *)payload
         expectedReplyType:(NSString *)expectedReplyType
                 timeoutMs:(NSInteger)clampedTimeoutMs
                completion:(void (^)(NSDictionary<NSString *, id> *result))completion {
    NSAssert(NSThread.isMainThread, @"Windows guest agent is main-thread owned");
    if (!self.devRpcAllowed) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:kind
                                                              error:@"Dev Harness RPC requires --guest-diagnostics mode"
                                                           timedOut:NO]);
        return;
    }
    if (!self.connected) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:kind
                                                              error:VIMLocalized(@"winagent.not-connected", @"Windows Guest Agent is not connected")
                                                           timedOut:NO]);
        return;
    }
    NSString *rpcID = NSUUID.UUID.UUIDString;
    payload[@"id"] = rpcID;
    VIMPendingDevRPC *rpc = [VIMPendingDevRPC new];
    rpc.rpcID = rpcID;
    rpc.kind = kind;
    rpc.expectedReplyType = expectedReplyType;
    NSTimeInterval grace = MAX(0.0, self.devRPCTimeoutGraceInterval);
    rpc.deadlineUptime = NSProcessInfo.processInfo.systemUptime + ((NSTimeInterval)clampedTimeoutMs / 1000.0) + grace;
    rpc.completion = completion;
    self.pendingDevRPCs[rpcID] = rpc;
    if (![self sendMessage:payload]) {
        VIMPendingDevRPC *stillPending = self.pendingDevRPCs[rpcID];
        if (stillPending) {
            [self.pendingDevRPCs removeObjectForKey:rpcID];
            stillPending.completion = nil;
            completion([VIMWindowsGuestAgent devRPCFailureResultForKind:kind
                                                                  error:@"Failed to send Dev Harness RPC to Windows Guest Agent"
                                                               timedOut:NO]);
        }
    }
}

- (void)executeDevCommand:(NSString *)command
                      cwd:(nullable NSString *)cwd
                    shell:(BOOL)shell
                 elevated:(BOOL)elevated
                timeoutMs:(NSInteger)timeoutMs
               completion:(void (^)(NSDictionary<NSString *, id> *result))completion {
    if (!self.devRpcAllowed) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindExec
                                                              error:@"Dev Harness RPC requires --guest-diagnostics mode"
                                                           timedOut:NO]);
        return;
    }
    if (!command.length || [command lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > VAGMaxDevExecCommandBytes) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindExec
                                                              error:@"Invalid or oversized command"
                                                           timedOut:NO]);
        return;
    }
    if (cwd.length > VAGMaxDevRPCPathLength) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindExec
                                                              error:@"Working directory path is too long"
                                                           timedOut:NO]);
        return;
    }
    NSInteger clampedTimeout = VIMClampDevRPCTimeoutMs(timeoutMs, VAGDefaultDevExecTimeoutMs);
    NSMutableDictionary<NSString *, id> *payload = [NSMutableDictionary dictionaryWithDictionary:@{
        @"type": @"dev-exec",
        @"command": command,
        @"shell": @(shell),
        @"elevated": @(elevated),
        @"timeoutMs": @(clampedTimeout),
    }];
    if (cwd.length) payload[@"cwd"] = cwd;
    [self sendDevRPCWithKind:VIMDevRPCKindExec
                     payload:payload
           expectedReplyType:@"exec-result"
                   timeoutMs:clampedTimeout
                  completion:completion];
}

- (void)stageHTTPURL:(NSString *)url
         destination:(NSString *)destination
              sha256:(nullable NSString *)sha256
           timeoutMs:(NSInteger)timeoutMs
          completion:(void (^)(NSDictionary<NSString *, id> *result))completion {
    if (!self.devRpcAllowed) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindStageHTTP
                                                              error:@"Dev Harness RPC requires --guest-diagnostics mode"
                                                           timedOut:NO]);
        return;
    }
    NSString *lowerURL = url.lowercaseString;
    BOOL validScheme = [lowerURL hasPrefix:@"http://"] || [lowerURL hasPrefix:@"https://"];
    if (!validScheme || url.length > VAGMaxDevRPCPathLength || !destination.length || destination.length > VAGMaxDevRPCPathLength) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindStageHTTP
                                                              error:@"Invalid http/https URL or destination path"
                                                           timedOut:NO]);
        return;
    }
    if (sha256.length > 128) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindStageHTTP
                                                              error:@"Invalid SHA-256 digest"
                                                           timedOut:NO]);
        return;
    }
    NSInteger clampedTimeout = VIMClampDevRPCTimeoutMs(timeoutMs, VAGDefaultStageHTTPTimeoutMs);
    NSMutableDictionary<NSString *, id> *payload = [NSMutableDictionary dictionaryWithDictionary:@{
        @"type": @"stage_http",
        @"url": url,
        @"dest": destination,
    }];
    if (sha256.length) payload[@"sha256"] = sha256;
    [self sendDevRPCWithKind:VIMDevRPCKindStageHTTP
                     payload:payload
           expectedReplyType:@"stage-result"
                   timeoutMs:clampedTimeout
                  completion:completion];
}

- (void)queryEventLog:(NSString *)logName
             maxCount:(NSInteger)maxCount
            timeoutMs:(NSInteger)timeoutMs
           completion:(void (^)(NSDictionary<NSString *, id> *result))completion {
    if (!self.devRpcAllowed) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindQueryEvents
                                                              error:@"Dev Harness RPC requires --guest-diagnostics mode"
                                                           timedOut:NO]);
        return;
    }
    NSString *resolvedLog = logName.length ? logName : @"System";
    if (resolvedLog.length > 256) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindQueryEvents
                                                              error:@"Event log name is too long"
                                                           timedOut:NO]);
        return;
    }
    NSInteger clampedMax = maxCount <= 0 ? 20 : MIN(maxCount, 100);
    NSInteger clampedTimeout = VIMClampDevRPCTimeoutMs(timeoutMs, VAGDefaultQueryEventsTimeoutMs);
    NSMutableDictionary<NSString *, id> *payload = [NSMutableDictionary dictionaryWithDictionary:@{
        @"type": @"query_events",
        @"log": resolvedLog,
        @"maxCount": @(clampedMax),
    }];
    [self sendDevRPCWithKind:VIMDevRPCKindQueryEvents
                     payload:payload
           expectedReplyType:@"events-result"
                   timeoutMs:clampedTimeout
                  completion:completion];
}

- (void)installDriverINF:(NSString *)infPath
                certPath:(nullable NSString *)certPath
                elevated:(BOOL)elevated
               timeoutMs:(NSInteger)timeoutMs
              completion:(void (^)(NSDictionary<NSString *, id> *result))completion {
    if (!self.devRpcAllowed) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindInstallDriver
                                                              error:@"Dev Harness RPC requires --guest-diagnostics mode"
                                                           timedOut:NO]);
        return;
    }
    if (!infPath.length || infPath.length > VAGMaxDevRPCPathLength || certPath.length > VAGMaxDevRPCPathLength) {
        completion([VIMWindowsGuestAgent devRPCFailureResultForKind:VIMDevRPCKindInstallDriver
                                                              error:@"Invalid driver INF or certificate path"
                                                           timedOut:NO]);
        return;
    }
    NSInteger clampedTimeout = VIMClampDevRPCTimeoutMs(timeoutMs, VAGDefaultInstallDriverTimeoutMs);
    NSMutableDictionary<NSString *, id> *payload = [NSMutableDictionary dictionaryWithDictionary:@{
        @"type": @"install_driver",
        @"inf": infPath,
        @"elevated": @(elevated),
    }];
    if (certPath.length) payload[@"cert"] = certPath;
    [self sendDevRPCWithKind:VIMDevRPCKindInstallDriver
                     payload:payload
           expectedReplyType:@"install-driver-result"
                   timeoutMs:clampedTimeout
                  completion:completion];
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

- (nullable NSData *)pngDataFromPasteboard:(NSPasteboard *)pasteboard {
    NSData *png = [pasteboard dataForType:NSPasteboardTypePNG];
    if (png.length > 8) return png;
    NSData *tiff = [pasteboard dataForType:NSPasteboardTypeTIFF];
    if (tiff.length) {
        NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:tiff];
        png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        if (png.length > 8) return png;
    }
    return nil;
}

- (BOOL)shouldPreferImageOnPasteboard:(NSPasteboard *)pasteboard withText:(nullable NSString *)text {
    NSArray<NSPasteboardType> *types = pasteboard.types ?: @[];
    BOOL hasImage = [types containsObject:NSPasteboardTypePNG] || [types containsObject:NSPasteboardTypeTIFF];
    if (!hasImage) return NO;
    if (!text.length) return YES;

    BOOL hasFileURL = [types containsObject:NSPasteboardTypeFileURL];
    BOOL hasURL = [types containsObject:NSPasteboardTypeURL];
    BOOL hasRichText = [types containsObject:NSPasteboardTypeRTF] || [types containsObject:NSPasteboardTypeRTFD];
    NSString *trimmed = [text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    BOOL isSingleLine = ([trimmed rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet].location == NSNotFound);
    BOOL looksLikeURL = ([trimmed hasPrefix:@"http://"] || [trimmed hasPrefix:@"https://"] || [trimmed hasPrefix:@"file://"]);
    BOOL looksLikeImageFilename = NO;
    if (isSingleLine && trimmed.length > 0 && trimmed.length <= 260) {
        NSString *ext = trimmed.pathExtension.lowercaseString;
        if (ext.length >= 2 && ext.length <= 5) {
            static NSSet<NSString *> *imageExts;
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                imageExts = [NSSet setWithArray:@[@"png", @"jpg", @"jpeg", @"gif", @"bmp", @"tif", @"tiff", @"webp", @"heic", @"heif", @"svg", @"ico", @"icns"]];
            });
            looksLikeImageFilename = [imageExts containsObject:ext];
        }
    }
    return hasFileURL || hasURL || looksLikeURL || looksLikeImageFilename || (!hasRichText && isSingleLine);
}

- (void)checkPendingDropTimeoutsAtUptime:(NSTimeInterval)now {
    if (!self.pendingDrops.count) return;
    NSMutableArray<VIMPendingDrop *> *expired = nil;
    for (VIMPendingDrop *drop in self.pendingDrops.allValues) {
        BOOL timedOut = NO;
        if (drop.cancelled) {
            timedOut = (now - drop.cancelledUptime) >= VAGDropCancelTimeout;
        } else {
            timedOut = (now - drop.lastActivityUptime) >= VAGDropInactivityTimeout;
        }
        if (timedOut) {
            if (!expired) expired = [NSMutableArray new];
            [expired addObject:drop];
        }
    }
    for (VIMPendingDrop *drop in expired) {
        BOOL wasCancelled = drop.cancelled;
        [self.inlineDropQueue removeObject:drop];
        [self.pendingDrops removeObjectForKey:drop.dropID];
        if (!wasCancelled && self.connected) {
            [self sendMessage:@{@"type": @"drop-cancel", @"id": drop.dropID ?: @""}];
        }
        if (drop.completion) {
            NSString *msg = wasCancelled
                ? VIMLocalized(@"winagent.drop-cancelled", @"File transfer cancelled")
                : VIMLocalized(@"winagent.drop-timeout", @"File transfer timed out");
            drop.completion(NO, nil, msg);
        }
    }
}

- (void)checkPendingDevRPCTimeoutsAtUptime:(NSTimeInterval)now {
    if (!self.pendingDevRPCs.count) return;
    NSMutableArray<VIMPendingDevRPC *> *expired = nil;
    for (VIMPendingDevRPC *rpc in self.pendingDevRPCs.allValues) {
        if (now >= rpc.deadlineUptime) {
            if (!expired) expired = [NSMutableArray new];
            [expired addObject:rpc];
        }
    }
    for (VIMPendingDevRPC *rpc in expired) {
        [self.pendingDevRPCs removeObjectForKey:rpc.rpcID];
        void (^cb)(NSDictionary<NSString *, id> *) = rpc.completion;
        rpc.completion = nil;
        if (cb) {
            cb([VIMWindowsGuestAgent devRPCFailureResultForKind:rpc.kind
                                                          error:@"Dev Harness RPC timed out waiting for guest reply"
                                                       timedOut:YES]);
        }
    }
}

- (void)tick {
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    if (!self.input) {
        if (self.socketPath.length && (now - self.lastReconnectAttemptUptime) >= 2.0) {
            self.lastReconnectAttemptUptime = now;
            [self connectSocketWithError:nil];
        }
        return;
    }
    if (!self.connected) {
        if (self.outgoing.length) {
            [self flush];
        }
        // Only probe COM2 after a resident guest agent has been observed in
        // this VM session (e.g. to recover after pause/sleep ping timeout or
        // socket reconnect). Keeping COM2 silent prior to hello/status prevents
        // OVMF and WinPE serial consoles from typing {"type":"query-status"}.
        if (self.hasSeenResidentAgent && (now - self.lastStatusProbeUptime) >= 2.0) {
            self.lastStatusProbeUptime = now;
            if (self.outgoing.length == 0) {
                [self sendMessage:@{@"type": @"query-status"}];
            }
        }
        return;
    }
    if (self.outgoing.length || self.inlineDropQueue.count) {
        [self flush];
    }
    [self checkPendingDropTimeoutsAtUptime:now];
    [self checkPendingDevRPCTimeoutsAtUptime:now];
    if (self.awaitingPong && (now - self.lastPingSent) >= 15.0) {
        self.connected = NO;
        self.awaitingPong = NO;
        self.guestExpressComplete = NO;
        self.guestDesktopReady = NO;
        self.guestAeroEnabled = NO;
        self.lastStatusProbeUptime = now;
        [self failAllPendingOperationsWithReason:VIMLocalized(@"winagent.disconnected", @"Windows Guest Agent disconnected")];
        if (self.statusDidChange) self.statusDidChange();
        return;
    } else if (!self.awaitingPong && (now - self.lastPongReceived) >= 10.0) {
        self.awaitingPong = YES;
        self.lastPingSent = now;
        [self sendMessage:@{@"type": @"ping", @"seq": @(++self.pingSeq)}];
    }

    if (!self.connected || ![self allowed]) return;
    NSPasteboard *pasteboard = NSPasteboard.generalPasteboard;
    NSInteger change = pasteboard.changeCount;
    if (change == self.pasteboardChangeCount) return;
    self.pasteboardChangeCount = change;

    NSString *text = [pasteboard stringForType:NSPasteboardTypeString];
    if ([self shouldPreferImageOnPasteboard:pasteboard withText:text]) {
        NSData *png = [self pngDataFromPasteboard:pasteboard];
        if (png.length > 8 && png.length <= VAGMaxClipImageBytes) {
            [self sendClipboardText:nil orPNGData:png];
            return;
        }
    }
    if (text.length) {
        [self sendClipboardText:text orPNGData:nil];
        return;
    }
    NSData *png = [self pngDataFromPasteboard:pasteboard];
    if (png.length) {
        [self sendClipboardText:nil orPNGData:png];
    }
}

- (void)applyCommonTelemetryFromMessage:(NSDictionary *)msg {
    if ([msg[@"os"] isKindOfClass:NSString.class] && [msg[@"os"] length]) {
        self.guestOS = msg[@"os"];
    }
    if ([msg[@"user"] isKindOfClass:NSString.class] && [msg[@"user"] length]) {
        self.guestUser = msg[@"user"];
    }
    if ([msg[@"hostname"] isKindOfClass:NSString.class] && [msg[@"hostname"] length]) {
        self.guestHostname = msg[@"hostname"];
    }
    NSString *agentVer = [msg[@"agentVersion"] isKindOfClass:NSString.class] ? msg[@"agentVersion"] :
        ([msg[@"version"] isKindOfClass:NSString.class] ? msg[@"version"] : nil);
    if (agentVer.length) {
        self.agentVersion = agentVer;
    }
    if ([msg[@"driverVersion"] isKindOfClass:NSString.class]) {
        NSString *drvVer = msg[@"driverVersion"];
        self.driverVersion = drvVer.length ? drvVer : nil;
    }
    if ([msg[@"osVersion"] isKindOfClass:NSString.class]) {
        NSString *osVer = msg[@"osVersion"];
        self.guestOSVersion = osVer.length ? osVer : nil;
    }
    if ([msg[@"osBuild"] isKindOfClass:NSNumber.class]) {
        self.guestOSBuild = [msg[@"osBuild"] integerValue];
    }
    if ([msg[@"dpi"] isKindOfClass:NSNumber.class]) {
        NSInteger dpi = [msg[@"dpi"] integerValue];
        if (dpi > 0) self.guestDPI = dpi;
    }
    if ([msg[@"activeDpi"] isKindOfClass:NSNumber.class]) {
        NSInteger activeDpi = [msg[@"activeDpi"] integerValue];
        if (activeDpi > 0) self.guestActiveDPI = activeDpi;
    }
    if ([msg[@"tls12Enabled"] isKindOfClass:NSNumber.class]) {
        self.guestTLS12Enabled = [msg[@"tls12Enabled"] boolValue];
    }
    if ([msg[@"tls12RegistryEnabled"] isKindOfClass:NSNumber.class]) {
        self.guestTLS12RegistryEnabled = [msg[@"tls12RegistryEnabled"] boolValue];
    } else if ([msg[@"tls12Enabled"] isKindOfClass:NSNumber.class]) {
        self.guestTLS12RegistryEnabled = [msg[@"tls12Enabled"] boolValue];
    }
    if ([msg[@"kb3140245Present"] isKindOfClass:NSNumber.class]) {
        self.guestKB3140245Present = [msg[@"kb3140245Present"] boolValue];
    }
    if ([msg[@"kb4019276Present"] isKindOfClass:NSNumber.class]) {
        self.guestKB4019276Present = [msg[@"kb4019276Present"] boolValue];
    }
    if ([msg[@"kb4474419Present"] isKindOfClass:NSNumber.class]) {
        self.guestKB4474419Present = [msg[@"kb4474419Present"] boolValue];
    }
    if ([msg[@"kb4490628Present"] isKindOfClass:NSNumber.class]) {
        self.guestKB4490628Present = [msg[@"kb4490628Present"] boolValue];
    }
    if ([msg[@"guestUpdatesPending"] isKindOfClass:NSNumber.class]) {
        self.guestUpdatesPending = [msg[@"guestUpdatesPending"] boolValue];
    } else if ([msg[@"updatesPending"] isKindOfClass:NSNumber.class]) {
        self.guestUpdatesPending = [msg[@"updatesPending"] boolValue];
    }
    if ([msg[@"virtioFsState"] isKindOfClass:NSString.class]) {
        NSString *st = [(NSString *)msg[@"virtioFsState"] lowercaseString];
        self.virtioFsState = st.length ? st : nil;
    }
    if ([msg[@"virtioFsReason"] isKindOfClass:NSString.class]) {
        NSString *rsn = msg[@"virtioFsReason"];
        self.virtioFsReason = rsn.length ? rsn : nil;
    }
    if ([msg[@"virtioFsShareCount"] isKindOfClass:NSNumber.class]) {
        self.virtioFsShareCount = [msg[@"virtioFsShareCount"] integerValue];
    }
    if ([msg[@"sharedFolderTransport"] isKindOfClass:NSString.class]) {
        NSString *tr = [(NSString *)msg[@"sharedFolderTransport"] lowercaseString];
        self.sharedFolderTransport = tr.length ? tr : nil;
    }
    if ([msg[@"tlsRebootRequired"] isKindOfClass:NSNumber.class]) {
        self.guestTLSRebootRequired = [msg[@"tlsRebootRequired"] boolValue];
    }
    if ([msg[@"rootCertBundleVersion"] isKindOfClass:NSString.class]) {
        NSString *certVer = msg[@"rootCertBundleVersion"];
        self.guestRootCertBundleVersion = certVer.length ? certVer : nil;
    }
    if ([msg[@"installerRunning"] isKindOfClass:NSNumber.class]) {
        self.guestInstallerRunning = [msg[@"installerRunning"] boolValue];
    }
    if ([msg[@"devRpcEnabled"] isKindOfClass:NSNumber.class]) {
        self.guestDevRpcEnabled = [msg[@"devRpcEnabled"] boolValue];
    }
    if ([msg[@"expressTelemetry"] isKindOfClass:NSNumber.class]) {
        self.guestExpressTelemetry = [msg[@"expressTelemetry"] boolValue];
    }
    if ([msg[@"expressPhase"] isKindOfClass:NSString.class]) {
        NSString *p = msg[@"expressPhase"];
        self.guestExpressPhase = p.length ? p : nil;
    }
    if ([msg[@"expressDetail"] isKindOfClass:NSString.class]) {
        NSString *det = msg[@"expressDetail"];
        self.guestExpressDetail = det.length ? det : nil;
    }
    if ([msg[@"expressStep"] isKindOfClass:NSNumber.class]) {
        self.guestExpressStep = [msg[@"expressStep"] integerValue];
    }
    if ([msg[@"expressTotalSteps"] isKindOfClass:NSNumber.class]) {
        self.guestExpressTotalSteps = [msg[@"expressTotalSteps"] integerValue];
    }
    if ([msg[@"expressComplete"] isKindOfClass:NSNumber.class]) {
        self.guestExpressComplete = [msg[@"expressComplete"] boolValue];
    }
    if ([msg[@"expressError"] isKindOfClass:NSString.class]) {
        NSString *err = msg[@"expressError"];
        self.guestExpressError = err.length ? err : nil;
    }
    if ([msg[@"aeroSupported"] isKindOfClass:NSNumber.class]) {
        self.guestAeroSupported = [msg[@"aeroSupported"] boolValue];
    }
    if ([msg[@"aeroEnabled"] isKindOfClass:NSNumber.class]) {
        self.guestAeroEnabled = [msg[@"aeroEnabled"] boolValue];
    }
    if ([msg[@"aeroStatus"] isKindOfClass:NSString.class]) {
        NSString *ast = [(NSString *)msg[@"aeroStatus"] lowercaseString];
        self.guestAeroStatus = ast.length ? ast : nil;
    }
    if ([msg[@"desktopReady"] isKindOfClass:NSNumber.class]) {
        self.guestDesktopReady = [msg[@"desktopReady"] boolValue];
    }
}

- (void)receiveMessage:(NSDictionary *)msg {
    NSString *type = [msg[@"type"] isKindOfClass:NSString.class] ? msg[@"type"] : nil;
    if (!type.length) return;

    if ([type isEqualToString:@"express-event"]) {
        // One-shot or resident Express Install progress event over COM2.
        // MUST NOT set self.connected = YES (one-shot --report-express-phase runs
        // in specialize/OOBE/post-install before the resident agent is online).
        if (self.onExpressEvent) {
            self.onExpressEvent(msg);
        }
        return;
    }

    if ([type isEqualToString:@"hello"]) {
        self.hasSeenResidentAgent = YES;
        self.connected = YES;
        self.awaitingPong = NO;
        self.lastPongReceived = NSProcessInfo.processInfo.systemUptime;
        self.pasteboardChangeCount = NSPasteboard.generalPasteboard.changeCount;
        self.guestOS = [msg[@"os"] isKindOfClass:NSString.class] ? msg[@"os"] : nil;
        self.guestUser = [msg[@"user"] isKindOfClass:NSString.class] ? msg[@"user"] : nil;
        self.guestHostname = [msg[@"hostname"] isKindOfClass:NSString.class] ? msg[@"hostname"] : nil;
        self.guestDevRpcEnabled = NO;
        self.guestExpressTelemetry = NO;
        [self applyCommonTelemetryFromMessage:msg];
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"pong"]) {
        self.awaitingPong = NO;
        self.lastPongReceived = NSProcessInfo.processInfo.systemUptime;
        if (self.hasSeenResidentAgent && !self.connected && self.outgoing.length == 0) {
            self.lastStatusProbeUptime = self.lastPongReceived;
            [self sendMessage:@{@"type": @"query-status"}];
        }
        return;
    }

    if ([type isEqualToString:@"status"]) {
        self.hasSeenResidentAgent = YES;
        if (!self.connected) {
            self.connected = YES;
            self.awaitingPong = NO;
            self.lastPongReceived = NSProcessInfo.processInfo.systemUptime;
            self.pasteboardChangeCount = NSPasteboard.generalPasteboard.changeCount;
        }
        NSMutableArray<NSString *> *ips = [NSMutableArray new];
        if ([msg[@"ips"] isKindOfClass:NSArray.class]) {
            for (id item in msg[@"ips"]) {
                if ([item isKindOfClass:NSString.class] && [item length]) [ips addObject:item];
            }
        }
        self.guestIPAddresses = ips;
        self.mountedDrive = [msg[@"mountedDrive"] isKindOfClass:NSString.class] && [msg[@"mountedDrive"] length] ? msg[@"mountedDrive"] : nil;
        [self applyCommonTelemetryFromMessage:msg];
        if (self.pendingVirtioFSSyncCompletion &&
            [msg[@"generation"] isKindOfClass:NSNumber.class] &&
            [msg[@"generation"] unsignedLongLongValue] == self.pendingVirtioFSGeneration) {
            void (^cb)(BOOL, NSString *, NSString *, NSInteger, NSString *) = self.pendingVirtioFSSyncCompletion;
            self.pendingVirtioFSSyncCompletion = nil;
            BOOL ok = [self.virtioFsState isEqualToString:@"active"] || [self.virtioFsState isEqualToString:@"idle"];
            cb(ok, self.virtioFsState, self.virtioFsReason, self.virtioFsShareCount, ok ? nil : self.virtioFsReason);
        }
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

    if ([type isEqualToString:@"restart-result"]) {
        BOOL ok = [msg[@"ok"] boolValue];
        NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length] ? msg[@"error"] : nil;
        if (self.pendingRestartCompletion) {
            void (^cb)(BOOL, NSString *) = self.pendingRestartCompletion;
            self.pendingRestartCompletion = nil;
            cb(ok, ok ? nil : (err ?: VIMLocalized(@"winagent.restart-failed", @"Windows could not restart automatically.")));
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

    if ([type isEqualToString:@"virtiofs-shares-updated-result"] ||
        [type isEqualToString:@"virtiofs-shares-updated-ack"] ||
        [type isEqualToString:@"virtiofs-sync-result"]) {
        BOOL hasGen = [msg[@"generation"] isKindOfClass:NSNumber.class];
        uint64_t replyGen = hasGen ? [msg[@"generation"] unsignedLongLongValue] : 0;
        if (hasGen && self.pendingVirtioFSGeneration > 0 && replyGen < self.pendingVirtioFSGeneration) {
            return;
        }
        BOOL ok = [msg[@"ok"] isKindOfClass:NSNumber.class] ? [msg[@"ok"] boolValue] : YES;
        [self applyCommonTelemetryFromMessage:msg];
        if ([msg[@"state"] isKindOfClass:NSString.class] && [msg[@"state"] length]) {
            self.virtioFsState = [(NSString *)msg[@"state"] lowercaseString];
        }
        if ([msg[@"reason"] isKindOfClass:NSString.class]) {
            NSString *r = msg[@"reason"];
            self.virtioFsReason = r.length ? r : nil;
        }
        if ([msg[@"shareCount"] isKindOfClass:NSNumber.class]) {
            self.virtioFsShareCount = [msg[@"shareCount"] integerValue];
        }
        if ([self.virtioFsState isEqualToString:@"active"]) {
            NSString *drive = [msg[@"drive"] isKindOfClass:NSString.class] && [msg[@"drive"] length] ? msg[@"drive"] : @"Z:";
            self.mountedDrive = drive;
        } else if ([self.virtioFsState isEqualToString:@"idle"]) {
            self.mountedDrive = nil;
        }
        NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length] ? msg[@"error"] : nil;
        if (self.pendingVirtioFSSyncCompletion && (!hasGen || replyGen == self.pendingVirtioFSGeneration)) {
            void (^cb)(BOOL, NSString *, NSString *, NSInteger, NSString *) = self.pendingVirtioFSSyncCompletion;
            self.pendingVirtioFSSyncCompletion = nil;
            cb(ok, self.virtioFsState, self.virtioFsReason, self.virtioFsShareCount, err);
        }
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"install-updates-result"]) {
        NSString *replyID = [msg[@"id"] isKindOfClass:NSString.class] ? msg[@"id"] : nil;
        if (replyID.length && self.pendingInstallUpdatesID.length && ![replyID isEqualToString:self.pendingInstallUpdatesID]) {
            return;
        }
        BOOL ok = [msg[@"ok"] boolValue];
        BOOL rebootReq = [msg[@"rebootRequired"] isKindOfClass:NSNumber.class] ? [msg[@"rebootRequired"] boolValue] : ok;
        NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length] ? msg[@"error"] : nil;
        [self applyCommonTelemetryFromMessage:msg];
        if (self.pendingInstallUpdatesCompletion) {
            void (^cb)(BOOL, BOOL, NSString *) = self.pendingInstallUpdatesCompletion;
            self.pendingInstallUpdatesCompletion = nil;
            self.pendingInstallUpdatesID = nil;
            cb(ok, rebootReq, err);
        }
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"clock-synced"]) {
        BOOL ok = [msg[@"ok"] boolValue];
        int64_t driftMs = [msg[@"driftMs"] isKindOfClass:NSNumber.class] ? [msg[@"driftMs"] longLongValue] : 0;
        NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length] ? msg[@"error"] : nil;
        self.lastClockSyncOK = ok;
        self.lastClockDriftMs = driftMs;
        if (self.pendingClockSyncCompletion) {
            void (^cb)(BOOL, int64_t, NSString *) = self.pendingClockSyncCompletion;
            self.pendingClockSyncCompletion = nil;
            cb(ok, driftMs, err);
        }
        if (self.onClockSynced) {
            self.onClockSynced(ok, driftMs, err);
        }
        return;
    }

    if ([type isEqualToString:@"logoff-ack"]) {
        BOOL ok = [msg[@"ok"] isKindOfClass:NSNumber.class] ? [msg[@"ok"] boolValue] : YES;
        if (self.pendingLogoffCompletion) {
            void (^cb)(BOOL, NSString *) = self.pendingLogoffCompletion;
            self.pendingLogoffCompletion = nil;
            cb(ok, ok ? nil : VIMLocalized(@"winagent.logoff-failed", @"Windows could not sign out automatically."));
        }
        return;
    }

    if ([type isEqualToString:@"dpi-updated"]) {
        BOOL ok = [msg[@"ok"] isKindOfClass:NSNumber.class] ? [msg[@"ok"] boolValue] : YES;
        NSInteger dpi = [msg[@"dpi"] isKindOfClass:NSNumber.class] ? [msg[@"dpi"] integerValue] : self.guestDPI;
        if ([msg[@"activeDpi"] isKindOfClass:NSNumber.class]) {
            NSInteger activeDpi = [msg[@"activeDpi"] integerValue];
            if (activeDpi > 0) self.guestActiveDPI = activeDpi;
        }
        BOOL signOutRequired = [msg[@"signOutRequired"] isKindOfClass:NSNumber.class] ? [msg[@"signOutRequired"] boolValue] : ok;
        NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length] ? msg[@"error"] : nil;
        if (ok && dpi > 0) {
            self.guestDPI = dpi;
        }
        if (self.pendingDPICompletion) {
            void (^cb)(BOOL, NSInteger, BOOL, NSString *) = self.pendingDPICompletion;
            self.pendingDPICompletion = nil;
            cb(ok, dpi, signOutRequired, err);
        }
        if (ok && self.onDPIUpdated) {
            self.onDPIUpdated(dpi, signOutRequired);
        }
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"tls-fix-result"]) {
        BOOL ok = [msg[@"ok"] boolValue];
        BOOL enabled = [msg[@"tls12Enabled"] isKindOfClass:NSNumber.class] ? [msg[@"tls12Enabled"] boolValue] : ok;
        BOOL regEnabled = [msg[@"tls12RegistryEnabled"] isKindOfClass:NSNumber.class] ? [msg[@"tls12RegistryEnabled"] boolValue] : enabled;
        BOOL rebootRequired = [msg[@"rebootRequired"] isKindOfClass:NSNumber.class] ? [msg[@"rebootRequired"] boolValue] :
            ([msg[@"tlsRebootRequired"] isKindOfClass:NSNumber.class] ? [msg[@"tlsRebootRequired"] boolValue] : ok);
        NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length] ? msg[@"error"] : nil;
        self.guestTLS12Enabled = enabled;
        self.guestTLS12RegistryEnabled = regEnabled;
        self.guestTLSRebootRequired = rebootRequired;
        if ([msg[@"kb3140245Present"] isKindOfClass:NSNumber.class]) {
            self.guestKB3140245Present = [msg[@"kb3140245Present"] boolValue];
        }
        if ([msg[@"kb4019276Present"] isKindOfClass:NSNumber.class]) {
            self.guestKB4019276Present = [msg[@"kb4019276Present"] boolValue];
        }
        if ([msg[@"rootCertBundleVersion"] isKindOfClass:NSString.class]) {
            NSString *certVer = msg[@"rootCertBundleVersion"];
            self.guestRootCertBundleVersion = certVer.length ? certVer : nil;
        }
        if (self.pendingTLSFixCompletion) {
            void (^cb)(BOOL, BOOL, BOOL, NSString *) = self.pendingTLSFixCompletion;
            self.pendingTLSFixCompletion = nil;
            cb(ok, enabled, rebootRequired, err);
        }
        if (self.statusDidChange) self.statusDidChange();
        return;
    }

    if ([type isEqualToString:@"drop-progress"]) {
        NSString *dropID = [msg[@"id"] isKindOfClass:NSString.class] ? msg[@"id"] : @"";
        uint64_t bytes = [msg[@"bytes"] isKindOfClass:NSNumber.class] ? [msg[@"bytes"] unsignedLongLongValue] : 0;
        uint64_t total = [msg[@"total"] isKindOfClass:NSNumber.class] ? [msg[@"total"] unsignedLongLongValue] : 0;
        NSString *name = [msg[@"name"] isKindOfClass:NSString.class] && [msg[@"name"] length] ? msg[@"name"] : nil;
        VIMPendingDrop *drop = self.pendingDrops[dropID];
        if (drop) {
            drop.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
            if (total == 0) total = drop.totalBytes;
        }
        if (self.onDropProgress && dropID.length) {
            self.onDropProgress(dropID, bytes, total, name);
        }
        return;
    }

    if ([type isEqualToString:@"drop-result"]) {
        NSString *dropID = [msg[@"id"] isKindOfClass:NSString.class] ? msg[@"id"] : @"";
        VIMPendingDrop *drop = self.pendingDrops[dropID];
        if (drop) {
            [self.inlineDropQueue removeObject:drop];
            [self.pendingDrops removeObjectForKey:dropID];
            if (drop.completion) {
                BOOL ok = [msg[@"ok"] boolValue];
                NSArray *saved = [msg[@"saved"] isKindOfClass:NSArray.class] ? msg[@"saved"] : @[];
                NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length] ? msg[@"error"] : nil;
                drop.completion(ok, saved, err);
            }
        }
        return;
    }

    if ([type isEqualToString:@"exec-result"] ||
        [type isEqualToString:@"stage-result"] ||
        [type isEqualToString:@"events-result"] ||
        [type isEqualToString:@"install-driver-result"] ||
        [type isEqualToString:@"rpc-result"]) {
        NSString *rpcID = [msg[@"id"] isKindOfClass:NSString.class] ? msg[@"id"] : @"";
        if (!rpcID.length) return;
        VIMPendingDevRPC *rpc = self.pendingDevRPCs[rpcID];
        if (!rpc) return;
        if (![type isEqualToString:@"rpc-result"] && ![type isEqualToString:rpc.expectedReplyType]) {
            return;
        }
        [self.pendingDevRPCs removeObjectForKey:rpcID];
        void (^cb)(NSDictionary<NSString *, id> *) = rpc.completion;
        rpc.completion = nil;
        if (!cb) return;
        if ([type isEqualToString:@"rpc-result"]) {
            NSString *err = [msg[@"error"] isKindOfClass:NSString.class] && [msg[@"error"] length]
                ? msg[@"error"] : @"Dev Harness RPC rejected by guest";
            cb([VIMWindowsGuestAgent devRPCFailureResultForKind:rpc.kind error:err timedOut:NO]);
            return;
        }
        cb([VIMWindowsGuestAgent devRPCResultForKind:rpc.kind message:msg]);
        return;
    }

    if ([type isEqualToString:@"clipboard-text"]) {
        NSString *text = [msg[@"text"] isKindOfClass:NSString.class] ? msg[@"text"] : nil;
        if (!text || [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > VAGMaxClipTextBytes) return;
        self.clipRecvCount++;
        if (![self canReceiveClipboard]) return;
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
        if (![self canReceiveClipboard]) return;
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
