#import "VIMVMwareToolsController.h"
#import "VIMHGFSServer.h"
#import "../Shared/vim-vmport-wire.h"

#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <os/lock.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* CopyPaste V4 protocol constants (open-vm-tools dndCPMsgV4.h / dnd.h). */
static const char kVMPortCPCmdPrefix[] = "copypaste.transport ";
static const size_t kVMPortCPCmdPrefixLen = 20u;
static const uint32_t kVMPortCPV4HdrSize = 56u;
static const uint32_t kVMPortCPV4MaxPacket = ((1u << 16) - 100u);
static const uint32_t kVMPortCPV4MaxPayload = (kVMPortCPV4MaxPacket - kVMPortCPV4HdrSize);
static const uint32_t kVMPortCPV4MaxBinary = (1u << 22); /* 4 MiB */
static const int64_t kVMPortCPPollTimeoutUs = 5000000LL;
static const NSUInteger kVMPortTCLOMaxPending = 64u;

/* DnDCPMsgV4 command IDs. */
enum {
    kDnDCPCmdInvalid        = 0u,
    kDnDCPCmdPing           = 1u,
    kDnDCPCmdPingReply      = 2u,
    kDnDCPCmdRequestNext    = 3u,
    kDnDCPCmdReply          = 4u,

    kCPCmdRequestClipboard  = 2000u,
    kCPCmdRequestFiles      = 2001u,
    kCPCmdRecvClipboard     = 2002u,
    kCPCmdSendClipboard     = 2003u,
};

enum {
    kDnDCPMsgTypeCP         = 2u,
    kDnDCPMsgSrcController  = 2u,
    kDnDCPMsgStatusSuccess  = 0u,
};

enum {
    kDnDCPCapValid          = (1u << 0),
    kDnDCPCapCP             = (1u << 2),
    kDnDCPCapPlainTextCP    = (1u << 4),
    kDnDCPCapImageCP        = (1u << 8),
    kDnDCPCapBigBuffer      = (1u << 15),
};

enum {
    kCPFormatText           = 1u,
    kCPFormatImgPNG         = 6u,
    kCPFormatSerializeMax   = 7u,
};

/* GuestNicInfoV1 constants (open-vm-tools guestInfo.h). */
enum {
    kVMPortGuestInfoV1MaxNICs   = 16u,
    kVMPortGuestInfoV1MaxIPs    = 8u,
    kVMPortGuestInfoV1MacSize   = 19u,
    kVMPortGuestInfoV1IPSize    = 16u,
    kVMPortGuestInfoV1EntrySize = 152u,
};

static const void *const kVIMVMwareToolsQueueKey = &kVIMVMwareToolsQueueKey;

static inline uint32_t VIMReadLE32(const void *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void VIMWriteLE32(void *p, uint32_t v)
{
    memcpy(p, &v, sizeof(v));
}

static uint64_t VIMFNV1a64(const uint8_t *data, size_t len)
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int64_t VIMMonotonicUs(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)(ts.tv_nsec / 1000L);
}

static char *VIMNormalizeUTF8ToNFC(const char *utf8, void *opaque)
{
    (void)opaque;
    if (!utf8) {
        return NULL;
    }
    CFStringRef str = CFStringCreateWithCString(kCFAllocatorDefault, utf8,
                                              kCFStringEncodingUTF8);
    if (!str) {
        return NULL;
    }
    CFMutableStringRef mut = CFStringCreateMutableCopy(kCFAllocatorDefault, 0, str);
    CFRelease(str);
    if (!mut) {
        return NULL;
    }
    CFStringNormalize(mut, kCFStringNormalizationFormC);
    CFIndex maxBytes = CFStringGetMaximumSizeForEncoding(CFStringGetLength(mut),
                                                        kCFStringEncodingUTF8) + 1;
    char *out = malloc((size_t)maxBytes);
    if (out && !CFStringGetCString(mut, out, maxBytes, kCFStringEncodingUTF8)) {
        free(out);
        out = NULL;
    }
    CFRelease(mut);
    return out;
}

static NSData *VIMNormalizeCRLFToLF(const uint8_t *src, size_t len)
{
    NSMutableData *dst = [NSMutableData dataWithCapacity:len];
    for (size_t i = 0; i < len; i++) {
        if (src[i] == '\r' && i + 1 < len && src[i + 1] == '\n') {
            continue;
        }
        [dst appendBytes:&src[i] length:1];
    }
    return dst;
}

static BOOL VIMIsPreferredGuestIP(NSString *ip)
{
    if (!ip.length || [ip isEqualToString:@"0.0.0.0"] ||
        [ip isEqualToString:@"unknown"]) {
        return NO;
    }
    if ([ip hasPrefix:@"127."] || [ip hasPrefix:@"169.254."]) {
        return NO;
    }
    return YES;
}

static NSError *VIMVMwareToolsError(int posixErr, NSString *message)
{
    return [NSError errorWithDomain:@"VirtualIntelMac.VMwareTools"
                               code:posixErr
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

@interface VIMTCLOChannel : NSObject
@property(nonatomic) uint32_t channelID;
@property(nonatomic) BOOL resetSent;
@property(nonatomic) BOOL identified;
@property(nonatomic) int64_t identifiedAtUs;
@property(nonatomic, copy) NSString *app;
@property(nonatomic) BOOL lastWasTopo;
@property(nonatomic) BOOL lastWasRes;
@property(nonatomic) BOOL lastWasCpPoll;
@property(nonatomic) NSMutableArray<NSData *> *queue;
@end

@implementation VIMTCLOChannel
- (instancetype)initWithChannelID:(uint32_t)channelID
{
    if (!(self = [super init])) {
        return nil;
    }
    _channelID = channelID;
    _app = @"";
    _queue = [NSMutableArray array];
    return self;
}
@end

@interface VIMVMwareToolsController () {
    os_unfair_lock _propLock;
    VIMHGFSServer *_hgfs;

    dispatch_queue_t _queue;
    dispatch_source_t _listenSource;
    dispatch_source_t _peerReadSource;
    dispatch_source_t _peerWriteSource;
    BOOL _writeSourceResumed;

    int _listenFD;
    int _peerFD;
    BOOL _ownsTempDir;
    BOOL _stopped;
    BOOL _debugEnabled;

    NSMutableData *_rxBuffer;
    NSMutableData *_txBuffer;

    /* Snapshot properties guarded by _propLock */
    BOOL _connected;
    BOOL _clipboardSyncEnabled;
    BOOL _autoFitEnabled;
    uint32_t _hostRefreshHz;
    CGSize _guestScreenSize;
    NSMutableDictionary<NSString *, NSString *> *_guestInfoDict;
    NSArray<NSString *> *_guestIPAddresses;

    /* TCLO & resolution state (accessed exclusively on _queue) */
    NSMutableDictionary<NSNumber *, VIMTCLOChannel *> *_tcloChannels;
    NSMutableArray<NSData *> *_globalTcloPending;
    NSString *_resServerApp;
    BOOL _guestCanDisplayTopology;
    BOOL _guestCanResolutionSet;
    BOOL _pendingResActive;
    BOOL _pendingResFallback;
    BOOL _pendingResRestore;
    uint32_t _pendingResW;
    uint32_t _pendingResH;
    uint32_t _pendingResRestoreW;
    uint32_t _pendingResRestoreH;
    uint32_t _pendingResNudgeW;
    uint32_t _pendingResNudgeH;
    uint32_t _hzRestoreTargetW;
    uint32_t _hzRestoreTargetH;
    int64_t _pendingResNudgeUntilUs;
    uint32_t _lastSentResW;
    uint32_t _lastSentResH;
    uint32_t _pendingResRetryW;
    uint32_t _pendingResRetryH;
    uint8_t _pendingResRetryLeft;
    uint32_t _resolutionSeq;

    /* CopyPaste V4 state (accessed on _queue except _lastSyncedChangeCount) */
    BOOL _cpV4Ready;
    uint32_t _cpV4Caps;
    uint32_t _cpSessionID;
    BOOL _cpPollInflight;
    int64_t _cpPollSentUs;
    BOOL _syncRequestedBeforeReady;
    NSInteger _lastSyncedChangeCount;

    NSMutableData *_cpTxBuf;
    uint32_t _cpTxTotal;
    uint32_t _cpTxOffset;
    uint32_t _cpTxSession;
    uint32_t _cpTxCmd;

    NSMutableData *_cpRxBuf;
    uint32_t _cpRxTotal;
    uint32_t _cpRxOffset;
    uint32_t _cpRxSession;
    uint32_t _cpRxCmd;

    uint64_t _lastH2GTextHash;
    uint32_t _lastH2GTextLen;
    uint64_t _lastH2GPngHash;
    uint32_t _lastH2GPngLen;
}

@property(nonatomic, copy) NSString *socketDirectory;
@property(nonatomic, copy) NSString *socketPath;
@end

@implementation VIMVMwareToolsController

- (nullable instancetype)init
{
    return [self initWithSocketDirectory:nil error:NULL];
}

- (nullable instancetype)initWithError:(NSError **)error
{
    return [self initWithSocketDirectory:nil error:error];
}

- (nullable instancetype)initWithSocketDirectory:(nullable NSString *)directory
                                           error:(NSError **)error
{
    if (!(self = [super init])) {
        return nil;
    }

    _propLock = OS_UNFAIR_LOCK_INIT;
    _listenFD = -1;
    _peerFD = -1;
    _clipboardSyncEnabled = YES;
    _autoFitEnabled = YES;
    _lastSyncedChangeCount = -1;

    const char *dbgEnv = getenv("VMPORT_DEBUG");
    _debugEnabled = (dbgEnv && strcmp(dbgEnv, "1") == 0);
    const char *cpEnv = getenv("VMPORT_COPYPASTE");
    if (cpEnv && strcmp(cpEnv, "0") == 0) {
        _clipboardSyncEnabled = NO;
    }

    _hgfs = vim_hgfs_create();
    if (!_hgfs) {
        if (error) {
            *error = VIMVMwareToolsError(ENOMEM, @"Could not initialize HGFS server.");
        }
        return nil;
    }
    vim_hgfs_set_utf8_normalizer(_hgfs, VIMNormalizeUTF8ToNFC, NULL);

    _guestInfoDict = [NSMutableDictionary dictionary];
    _guestIPAddresses = @[];
    _tcloChannels = [NSMutableDictionary dictionary];
    _globalTcloPending = [NSMutableArray array];
    _resServerApp = @"";
    _rxBuffer = [NSMutableData data];
    _txBuffer = [NSMutableData data];

    _queue = dispatch_queue_create("com.mac.virtualintelmac.vmtools",
                                   DISPATCH_QUEUE_SERIAL);
    dispatch_queue_set_specific(_queue, kVIMVMwareToolsQueueKey,
                                (void *)kVIMVMwareToolsQueueKey, NULL);

    if (directory.length) {
        if (!directory.isAbsolutePath) {
            if (error) {
                *error = VIMVMwareToolsError(EINVAL, @"Socket directory must be an absolute path.");
            }
            vim_hgfs_destroy(_hgfs);
            _hgfs = NULL;
            return nil;
        }
        if (mkdir(directory.fileSystemRepresentation, 0700) != 0 && errno != EEXIST) {
            int saved = errno;
            if (error) {
                *error = VIMVMwareToolsError(saved, @"Could not create VMware Tools socket directory.");
            }
            vim_hgfs_destroy(_hgfs);
            _hgfs = NULL;
            return nil;
        }
        _socketDirectory = [directory copy];
        _ownsTempDir = NO;
    } else {
        char tmpl[] = "/tmp/vim-vmport.XXXXXX";
        if (!mkdtemp(tmpl)) {
            int saved = errno;
            if (error) {
                *error = VIMVMwareToolsError(saved, @"Could not create private VMware Tools socket directory.");
            }
            vim_hgfs_destroy(_hgfs);
            _hgfs = NULL;
            return nil;
        }
        _socketDirectory = @(tmpl);
        _ownsTempDir = YES;
    }

    _socketPath = [_socketDirectory stringByAppendingPathComponent:@"vmport"];
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    const char *sockCStr = _socketPath.fileSystemRepresentation;
    if (!sockCStr || strlen(sockCStr) >= sizeof(addr.sun_path)) {
        if (_ownsTempDir) {
            rmdir(_socketDirectory.fileSystemRepresentation);
        }
        if (error) {
            *error = VIMVMwareToolsError(ENAMETOOLONG, @"VMware Tools socket path exceeds sun_path limit.");
        }
        vim_hgfs_destroy(_hgfs);
        _hgfs = NULL;
        return nil;
    }
    strlcpy(addr.sun_path, sockCStr, sizeof(addr.sun_path));
    unlink(addr.sun_path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 ||
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 4) != 0) {
        int saved = errno;
        if (fd >= 0) {
            close(fd);
        }
        unlink(addr.sun_path);
        if (_ownsTempDir) {
            rmdir(_socketDirectory.fileSystemRepresentation);
        }
        if (error) {
            *error = VIMVMwareToolsError(saved, @"Could not listen on VMware Tools socket.");
        }
        vim_hgfs_destroy(_hgfs);
        _hgfs = NULL;
        return nil;
    }
    chmod(addr.sun_path, 0600);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    _listenFD = fd;

    _listenSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,
                                           (uintptr_t)fd, 0, _queue);
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_source_set_event_handler(_listenSource, ^{
        [weakSelf acceptPendingConnectionsOnQueue];
    });
    dispatch_source_set_cancel_handler(_listenSource, ^{
        if (fd >= 0) {
            close(fd);
        }
    });
    dispatch_resume(_listenSource);

    return self;
}

- (void)performOnQueueSync:(dispatch_block_t)block
{
    if (dispatch_get_specific(kVIMVMwareToolsQueueKey) == kVIMVMwareToolsQueueKey) {
        block();
    } else {
        dispatch_sync(_queue, block);
    }
}

- (void)stop
{
    os_unfair_lock_lock(&_propLock);
    if (_stopped) {
        os_unfair_lock_unlock(&_propLock);
        return;
    }
    _stopped = YES;
    _connected = NO;
    os_unfair_lock_unlock(&_propLock);

    [self performOnQueueSync:^{
        [self closePeerOnQueueNotify:NO error:nil];
        if (self->_listenSource) {
            dispatch_source_cancel(self->_listenSource);
            self->_listenSource = nil;
        }
        self->_listenFD = -1;
        if (self->_socketPath.length) {
            unlink(self->_socketPath.fileSystemRepresentation);
        }
        if (self->_ownsTempDir && self->_socketDirectory.length) {
            rmdir(self->_socketDirectory.fileSystemRepresentation);
        }
    }];
}

- (void)dealloc
{
    if (_peerWriteSource) {
        if (!_writeSourceResumed) {
            dispatch_resume(_peerWriteSource);
            _writeSourceResumed = YES;
        }
        dispatch_source_cancel(_peerWriteSource);
        _peerWriteSource = nil;
    }
    if (_peerReadSource) {
        dispatch_source_cancel(_peerReadSource);
        _peerReadSource = nil;
    }
    if (_listenSource) {
        dispatch_source_cancel(_listenSource);
        _listenSource = nil;
    }
    if (_socketPath.length) {
        unlink(_socketPath.fileSystemRepresentation);
    }
    if (_ownsTempDir && _socketDirectory.length) {
        rmdir(_socketDirectory.fileSystemRepresentation);
    }
    if (_hgfs) {
        vim_hgfs_destroy(_hgfs);
        _hgfs = NULL;
    }
}

#pragma mark - Main-Queue Notifications

- (void)notifyStateChanged
{
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        os_unfair_lock_lock(&strongSelf->_propLock);
        BOOL stopped = strongSelf->_stopped;
        void (^cb)(void) = strongSelf.onStateChanged;
        os_unfair_lock_unlock(&strongSelf->_propLock);
        if (!stopped && cb) {
            cb();
        }
    });
}

- (void)notifyGuestInfoChanged:(NSDictionary<NSString *, NSString *> *)snapshot
{
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        os_unfair_lock_lock(&strongSelf->_propLock);
        BOOL stopped = strongSelf->_stopped;
        void (^cb)(NSDictionary<NSString *, NSString *> *) = strongSelf.onGuestInfoChanged;
        os_unfair_lock_unlock(&strongSelf->_propLock);
        if (!stopped && cb) {
            cb(snapshot);
        }
    });
}

#pragma mark - Socket Transport & Framing

- (void)acceptPendingConnectionsOnQueue
{
    if (_listenFD < 0) {
        return;
    }
    for (;;) {
        int fd = accept(_listenFD, NULL, NULL);
        if (fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                break;
            }
            break;
        }

        uid_t uid = 0;
        gid_t gid = 0;
        if (getpeereid(fd, &uid, &gid) != 0 || uid != getuid()) {
            close(fd);
            continue;
        }

        fcntl(fd, F_SETFD, FD_CLOEXEC);
        fcntl(fd, F_SETFL, O_NONBLOCK);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        int bufSz = 1024 * 1024;
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSz, sizeof(bufSz));
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSz, sizeof(bufSz));

        os_unfair_lock_lock(&_propLock);
        BOOL stopped = _stopped;
        os_unfair_lock_unlock(&_propLock);
        if (stopped) {
            close(fd);
            return;
        }

        /* Replace any prior stale peer connection cleanly. */
        [self closePeerOnQueueNotify:NO error:nil];

        _peerFD = fd;
        [_rxBuffer setLength:0];
        [_txBuffer setLength:0];
        [self resetRuntimeStateOnQueue];

        __weak VIMVMwareToolsController *weakSelf = self;
        _peerReadSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,
                                                 (uintptr_t)fd, 0, _queue);
        dispatch_source_set_event_handler(_peerReadSource, ^{
            [weakSelf readFromPeerOnQueue];
        });
        dispatch_source_set_cancel_handler(_peerReadSource, ^{
            if (fd >= 0) {
                close(fd);
            }
        });

        _peerWriteSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_WRITE,
                                                  (uintptr_t)fd, 0, _queue);
        _writeSourceResumed = NO;
        dispatch_source_set_event_handler(_peerWriteSource, ^{
            [weakSelf flushWritesOnQueue];
        });

        dispatch_resume(_peerReadSource);

        os_unfair_lock_lock(&_propLock);
        _connected = YES;
        os_unfair_lock_unlock(&_propLock);

        [self sendStateSyncOnQueue];
        [self notifyStateChanged];
    }
}

- (void)closePeerOnQueueNotify:(BOOL)notify error:(nullable NSError *)err
{
    BOOL hadPeer = (_peerFD >= 0 || _peerReadSource != nil);

    if (_peerWriteSource) {
        if (!_writeSourceResumed) {
            dispatch_resume(_peerWriteSource);
            _writeSourceResumed = YES;
        }
        dispatch_source_cancel(_peerWriteSource);
        _peerWriteSource = nil;
        _writeSourceResumed = NO;
    }
    if (_peerReadSource) {
        dispatch_source_cancel(_peerReadSource);
        _peerReadSource = nil;
    } else if (_peerFD >= 0) {
        close(_peerFD);
    }
    _peerFD = -1;
    [_rxBuffer setLength:0];
    [_txBuffer setLength:0];

    [self resetRuntimeStateOnQueue];

    os_unfair_lock_lock(&_propLock);
    _connected = NO;
    BOOL stopped = _stopped;
    void (^lostCb)(NSError *) = self.onConnectionLost;
    os_unfair_lock_unlock(&_propLock);

    if (hadPeer) {
        [self notifyStateChanged];
        if (notify && !stopped && lostCb) {
            dispatch_async(dispatch_get_main_queue(), ^{
                lostCb(err);
            });
        }
    }
}

- (void)readFromPeerOnQueue
{
    if (_peerFD < 0) {
        return;
    }

    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(_peerFD, buf, sizeof(buf));
        if (n > 0) {
            [_rxBuffer appendBytes:buf length:(NSUInteger)n];
        } else if (n == 0) {
            [self closePeerOnQueueNotify:YES error:nil];
            return;
        } else {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            [self closePeerOnQueueNotify:YES
                                   error:VIMVMwareToolsError(errno, @"VMware Tools socket read failed.")];
            return;
        }
    }

    while (_rxBuffer.length >= sizeof(VimVmportMsgHeader)) {
        VimVmportMsgHeader hdr;
        memcpy(&hdr, _rxBuffer.bytes, sizeof(hdr));
        if (hdr.magic != VIM_VMPORT_MAGIC ||
            hdr.payload_len > VIM_VMPORT_MAX_PAYLOAD) {
            [self closePeerOnQueueNotify:YES
                                   error:VIMVMwareToolsError(EPROTO, @"Invalid VMware Tools wire header.")];
            return;
        }
        NSUInteger totalLen = sizeof(VimVmportMsgHeader) + (NSUInteger)hdr.payload_len;
        if (_rxBuffer.length < totalLen) {
            break;
        }
        const uint8_t *payload = (const uint8_t *)_rxBuffer.bytes + sizeof(VimVmportMsgHeader);
        NSData *payloadData = hdr.payload_len
            ? [NSData dataWithBytes:payload length:(NSUInteger)hdr.payload_len]
            : [NSData data];
        [_rxBuffer replaceBytesInRange:NSMakeRange(0, totalLen)
                             withBytes:NULL
                                length:0];

        [self handleWireMessageOnQueue:hdr payload:payloadData];
    }
}

- (void)flushWritesOnQueue
{
    if (_peerFD < 0) {
        [_txBuffer setLength:0];
        if (_peerWriteSource && _writeSourceResumed) {
            dispatch_suspend(_peerWriteSource);
            _writeSourceResumed = NO;
        }
        return;
    }

    while (_txBuffer.length > 0) {
        ssize_t n = write(_peerFD, _txBuffer.bytes, _txBuffer.length);
        if (n > 0) {
            [_txBuffer replaceBytesInRange:NSMakeRange(0, (NSUInteger)n)
                                 withBytes:NULL
                                    length:0];
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (_peerWriteSource && !_writeSourceResumed) {
                dispatch_resume(_peerWriteSource);
                _writeSourceResumed = YES;
            }
            return;
        } else {
            [self closePeerOnQueueNotify:YES
                                   error:VIMVMwareToolsError(errno, @"VMware Tools socket write failed.")];
            return;
        }
    }

    if (_peerWriteSource && _writeSourceResumed) {
        dispatch_suspend(_peerWriteSource);
        _writeSourceResumed = NO;
    }
}

- (void)sendWireOpOnQueue:(uint32_t)op
                      seq:(uint32_t)seq
                    bytes:(nullable const void *)bytes
                   length:(NSUInteger)length
{
    if (_peerFD < 0 || length > VIM_VMPORT_MAX_PAYLOAD) {
        return;
    }
    VimVmportMsgHeader hdr = {
        .magic = VIM_VMPORT_MAGIC,
        .op = op,
        .seq = seq,
        .payload_len = (uint32_t)length,
    };
    [_txBuffer appendBytes:&hdr length:sizeof(hdr)];
    if (length > 0 && bytes != NULL) {
        [_txBuffer appendBytes:bytes length:length];
    }
    [self flushWritesOnQueue];
}

- (void)sendStateSyncOnQueue
{
    if (_peerFD < 0) {
        return;
    }
    uint32_t nudgeW = 0;
    uint32_t nudgeH = 0;
    if (_pendingResNudgeW > 0 && _pendingResNudgeH > 0) {
        if (VIMMonotonicUs() <= _pendingResNudgeUntilUs) {
            nudgeW = _pendingResNudgeW;
            nudgeH = _pendingResNudgeH;
        } else {
            _pendingResNudgeW = 0;
            _pendingResNudgeH = 0;
            _pendingResNudgeUntilUs = 0;
        }
    }

    os_unfair_lock_lock(&_propLock);
    uint32_t hz = _hostRefreshHz;
    os_unfair_lock_unlock(&_propLock);

    VimVmportHostState state = {
        .host_refresh_hz = hz,
        .effective_vsync_hz = hz,
        .hz_nudge_w = nudgeW,
        .hz_nudge_h = nudgeH,
    };
    [self sendWireOpOnQueue:VIM_VMPORT_STATE_SYNC
                        seq:0
                      bytes:&state
                     length:sizeof(state)];
}

#pragma mark - Reset & State Lifecycle

- (void)cpV4ResetOnQueue
{
    _cpV4Ready = NO;
    _cpV4Caps = 0;
    _cpPollInflight = NO;
    _cpPollSentUs = 0;
    _cpTxBuf = nil;
    _cpTxTotal = 0;
    _cpTxOffset = 0;
    _cpTxSession = 0;
    _cpTxCmd = 0;
    _cpRxBuf = nil;
    _cpRxTotal = 0;
    _cpRxOffset = 0;
    _cpRxSession = 0;
    _cpRxCmd = 0;
}

- (void)resetRuntimeStateOnQueue
{
    [_tcloChannels removeAllObjects];
    [_globalTcloPending removeAllObjects];

    _resServerApp = @"";
    _guestCanDisplayTopology = NO;
    _guestCanResolutionSet = NO;
    _pendingResActive = NO;
    _pendingResFallback = NO;
    _pendingResRestore = NO;
    _pendingResW = 0;
    _pendingResH = 0;
    _pendingResRestoreW = 0;
    _pendingResRestoreH = 0;
    _pendingResNudgeW = 0;
    _pendingResNudgeH = 0;
    _hzRestoreTargetW = 0;
    _hzRestoreTargetH = 0;
    _pendingResNudgeUntilUs = 0;
    _lastSentResW = 0;
    _lastSentResH = 0;
    _pendingResRetryW = 0;
    _pendingResRetryH = 0;
    _pendingResRetryLeft = 0;

    _lastH2GTextHash = 0;
    _lastH2GTextLen = 0;
    _lastH2GPngHash = 0;
    _lastH2GPngLen = 0;
    [self cpV4ResetOnQueue];
}

#pragma mark - Wire Message Dispatch

- (void)handleWireMessageOnQueue:(VimVmportMsgHeader)hdr payload:(NSData *)payload
{
    switch (hdr.op) {
    case VIM_VMPORT_RPCI_REQ: {
        NSData *reply = [self handleRPCIRequestOnQueue:payload];
        [self sendWireOpOnQueue:VIM_VMPORT_RPCI_REP
                            seq:hdr.seq
                          bytes:reply.bytes
                         length:reply.length];
        break;
    }

    case VIM_VMPORT_TCLO_POLL:
        [self handleTCLOPollOnQueue:hdr.seq payload:payload];
        break;

    case VIM_VMPORT_TCLO_CLOSE:
        if (payload.length >= sizeof(VimVmportTcloClose)) {
            VimVmportTcloClose closeMsg;
            memcpy(&closeMsg, payload.bytes, sizeof(closeMsg));
            [self handleTCLOCloseOnQueue:closeMsg.channel_id];
        }
        break;

    case VIM_VMPORT_RESET:
        vim_hgfs_reset(_hgfs);
        [self resetRuntimeStateOnQueue];
        os_unfair_lock_lock(&_propLock);
        _guestScreenSize = CGSizeZero;
        [_guestInfoDict removeAllObjects];
        _guestIPAddresses = @[];
        os_unfair_lock_unlock(&_propLock);
        [self sendStateSyncOnQueue];
        [self notifyStateChanged];
        break;

    case VIM_VMPORT_SVGA_EVENT:
        if (payload.length >= sizeof(VimVmportSvgaEvent)) {
            VimVmportSvgaEvent ev;
            memcpy(&ev, payload.bytes, sizeof(ev));
            [self handleSVGAEventOnQueue:ev];
        }
        break;

    default:
        break;
    }
}

- (void)handleSVGAEventOnQueue:(VimVmportSvgaEvent)ev
{
    if (ev.refresh_hz >= 24 && ev.refresh_hz <= 240) {
        os_unfair_lock_lock(&_propLock);
        if (_hostRefreshHz == 0) {
            _hostRefreshHz = ev.refresh_hz;
        }
        os_unfair_lock_unlock(&_propLock);
    }

    switch (ev.kind) {
    case VIM_VMPORT_SVGA_EVENT_REQUEST_RES:
        if (self.autoFitEnabled && ev.width >= 320 && ev.height >= 200) {
            [self queueResolutionOnQueue:ev.width height:ev.height];
        }
        break;

    case VIM_VMPORT_SVGA_EVENT_HZ_SYNC:
        if (ev.width >= 640 && ev.height >= 480) {
            [self triggerHzSyncOnQueue:ev.width height:ev.height];
        }
        break;

    case VIM_VMPORT_SVGA_EVENT_MODE_CHANGED:
        if (ev.width > 0 && ev.height > 0) {
            os_unfair_lock_lock(&_propLock);
            _guestScreenSize = CGSizeMake(ev.width, ev.height);
            os_unfair_lock_unlock(&_propLock);
            if (_pendingResNudgeW > 0 &&
                ((!_pendingResRestore &&
                  ev.width == _hzRestoreTargetW &&
                  ev.height == _hzRestoreTargetH) ||
                 VIMMonotonicUs() > _pendingResNudgeUntilUs)) {
                _pendingResNudgeW = 0;
                _pendingResNudgeH = 0;
                _hzRestoreTargetW = 0;
                _hzRestoreTargetH = 0;
                _pendingResNudgeUntilUs = 0;
                [self sendStateSyncOnQueue];
            }
            [self notifyStateChanged];
        }
        break;

    default:
        break;
    }
}

#pragma mark - RPCI Dispatcher

- (NSData *)rpciStringReply:(NSString *)str
{
    return [str dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
}

- (nullable const char *)guestInfoOverrideForKey:(const char *)key
{
    static char hostHzBuf[16];
    static char maxHzBuf[16];

    if (strcmp(key, "guestinfo.svga.wddm.buildType") == 0) {
        return "release";
    }
    if (strcmp(key, "guestinfo.svga.wddm.vsyncDefaultHz") == 0) {
        const char *v = getenv("VMVGA_VSYNC_HZ");
        if (v && v[0] != '\0') {
            return v;
        }
        uint32_t hz = self.effectiveVsyncHz;
        if (hz >= 24 && hz <= 240) {
            snprintf(hostHzBuf, sizeof(hostHzBuf), "%u", hz);
            return hostHzBuf;
        }
    }
    if (strcmp(key, "guestinfo.svga.wddm.vsyncMaxHz") == 0) {
        const char *v = getenv("VMVGA_VSYNC_MAX_HZ");
        if (v && v[0] != '\0') {
            return v;
        }
        uint32_t effHz = self.effectiveVsyncHz;
        const char *envHz = getenv("VMVGA_VSYNC_HZ");
        if (envHz && envHz[0] != '\0') {
            unsigned long parsed = strtoul(envHz, NULL, 10);
            if (parsed >= 24 && parsed <= 240) {
                effHz = (uint32_t)parsed;
            }
        }
        if (effHz > 120 && effHz <= 240) {
            snprintf(maxHzBuf, sizeof(maxHzBuf), "%u", effHz);
            return maxHzBuf;
        }
    }
    if (strcmp(key, "guestinfo.svga.wddm.vsyncThread") == 0) {
        const char *v = getenv("VMVGA_VSYNC_THREAD");
        return (v && v[0] != '\0') ? v : "FALSE";
    }
    if (strcmp(key, "guestinfo.svga.wddm.vsyncToleranceFactor") == 0) {
        const char *v = getenv("VMVGA_VSYNC_TOLERANCE");
        return (v && v[0] != '\0') ? v : "128";
    }
    if (strcmp(key, "guestinfo.svga.wddm.hostVsyncIrq") == 0) {
        const char *v = getenv("VMVGA_HOST_VSYNC_IRQ");
        return (v && v[0] != '\0') ? v : "1";
    }
    return NULL;
}

- (void)setGuestInfoLocalKey:(NSString *)key value:(NSString *)value
{
    if (!key.length || !value) {
        return;
    }
    NSDictionary<NSString *, NSString *> *snapshot = nil;
    os_unfair_lock_lock(&_propLock);
    _guestInfoDict[key] = value;
    snapshot = [_guestInfoDict copy];
    os_unfair_lock_unlock(&_propLock);
    [self notifyGuestInfoChanged:snapshot];
}

- (NSData *)handleSetGuestInfoOnQueue:(const uint8_t *)buf length:(size_t)len
{
    size_t pos = strlen("SetGuestInfo");
    unsigned int infoType = 0;
    BOOL haveDigits = NO;

    while (pos < len && buf[pos] == ' ') {
        pos++;
    }
    while (pos < len && buf[pos] >= '0' && buf[pos] <= '9') {
        infoType = infoType * 10u + (unsigned int)(buf[pos] - '0');
        haveDigits = YES;
        pos++;
    }
    if (!haveDigits || pos >= len || buf[pos] != ' ') {
        return [self rpciStringReply:@"1 "];
    }
    pos++; /* skip single delimiter space */
    const uint8_t *payload = buf + pos;
    size_t payloadLen = len - pos;

    /* Reject XDR V2/V3 NIC payloads so open-vm-tools falls back to GuestNicInfoV1 (type 2). */
    if (infoType == 9 || infoType == 10) {
        return [self rpciStringReply:@"0 Unknown command"];
    }

    if (infoType == 2) {
        if (payloadLen >= 4 + kVMPortGuestInfoV1EntrySize) {
            uint32_t numNics = VIMReadLE32(payload);
            uint32_t maxNics = (uint32_t)((payloadLen - 4) /
                                          kVMPortGuestInfoV1EntrySize);
            if (numNics > maxNics) {
                numNics = maxNics;
            }
            if (numNics > kVMPortGuestInfoV1MaxNICs) {
                numNics = kVMPortGuestInfoV1MaxNICs;
            }

            NSString *primaryIP = nil;
            NSString *fallbackIP = nil;
            NSMutableArray<NSString *> *preferredIPs = [NSMutableArray array];
            NSMutableString *nicsStr = [NSMutableString string];

            for (uint32_t n = 0; n < numNics; n++) {
                const uint8_t *ent = payload + 4 +
                                     (size_t)n * kVMPortGuestInfoV1EntrySize;
                uint32_t numIPs = VIMReadLE32(ent);
                if (numIPs > kVMPortGuestInfoV1MaxIPs) {
                    numIPs = kVMPortGuestInfoV1MaxIPs;
                }
                char macBuf[kVMPortGuestInfoV1MacSize + 1];
                memcpy(macBuf, ent + 4, kVMPortGuestInfoV1MacSize);
                macBuf[kVMPortGuestInfoV1MacSize] = '\0';
                if (nicsStr.length > 0) {
                    [nicsStr appendString:@";"];
                }
                [nicsStr appendFormat:@"%s=", macBuf];

                BOOL firstIP = YES;
                for (uint32_t j = 0; j < numIPs; j++) {
                    const char *ipPtr = (const char *)(ent + 4 +
                                                       kVMPortGuestInfoV1MacSize +
                                                       (size_t)j * kVMPortGuestInfoV1IPSize);
                    size_t ipLen = strnlen(ipPtr, kVMPortGuestInfoV1IPSize);
                    if (ipLen == 0) {
                        continue;
                    }
                    NSString *ipStr = [[NSString alloc] initWithBytes:ipPtr
                                                               length:ipLen
                                                             encoding:NSUTF8StringEncoding];
                    if (!ipStr.length) {
                        continue;
                    }
                    if (!firstIP) {
                        [nicsStr appendString:@","];
                    }
                    firstIP = NO;
                    [nicsStr appendString:ipStr];
                    if (!fallbackIP && ![ipStr isEqualToString:@"0.0.0.0"]) {
                        fallbackIP = ipStr;
                    }
                    if (VIMIsPreferredGuestIP(ipStr)) {
                        if (!primaryIP) {
                            primaryIP = ipStr;
                        }
                        if (![preferredIPs containsObject:ipStr]) {
                            [preferredIPs addObject:ipStr];
                        }
                    }
                }
            }

            if (!preferredIPs.count && fallbackIP.length) {
                [preferredIPs addObject:fallbackIP];
            }

            NSDictionary<NSString *, NSString *> *snapshot = nil;
            os_unfair_lock_lock(&_propLock);
            if (primaryIP.length) {
                _guestInfoDict[@"guestinfo.ip"] = primaryIP;
            } else if (fallbackIP.length) {
                _guestInfoDict[@"guestinfo.ip"] = fallbackIP;
            }
            if (nicsStr.length) {
                _guestInfoDict[@"guestinfo.nics"] = [nicsStr copy];
            }
            _guestIPAddresses = [preferredIPs copy];
            snapshot = [_guestInfoDict copy];
            os_unfair_lock_unlock(&_propLock);
            [self notifyGuestInfoChanged:snapshot];
            [self notifyStateChanged];
        } else if (payloadLen > 0) {
            size_t slen = strnlen((const char *)payload, payloadLen);
            if (slen > 0 && slen < 64) {
                NSString *ip = [[NSString alloc] initWithBytes:payload
                                                        length:slen
                                                      encoding:NSUTF8StringEncoding];
                if (ip.length && ![ip isEqualToString:@"unknown"]) {
                    os_unfair_lock_lock(&_propLock);
                    _guestIPAddresses = VIMIsPreferredGuestIP(ip) ? @[ip] : @[];
                    os_unfair_lock_unlock(&_propLock);
                    [self setGuestInfoLocalKey:@"guestinfo.ip" value:ip];
                    [self notifyStateChanged];
                }
            }
        }
        return [self rpciStringReply:@"1 "];
    }

    NSString *keyName = nil;
    switch (infoType) {
    case 1: keyName = @"guestinfo.dns_name"; break;
    case 4: keyName = @"guestinfo.build_number"; break;
    case 5: keyName = @"guestinfo.os_name_full"; break;
    case 6: keyName = @"guestinfo.os_name"; break;
    case 7: keyName = @"guestinfo.uptime"; break;
    default: break;
    }
    if (keyName && payloadLen > 0) {
        size_t slen = strnlen((const char *)payload, payloadLen);
        NSString *val = [[NSString alloc] initWithBytes:payload
                                                 length:slen
                                               encoding:NSUTF8StringEncoding];
        if (val) {
            [self setGuestInfoLocalKey:keyName value:val];
        }
    }
    return [self rpciStringReply:@"1 "];
}

- (NSData *)handleRPCIRequestOnQueue:(NSData *)reqData
{
    const uint8_t *buf = reqData.bytes;
    size_t len = reqData.length;

    /* Binary HGFS ("f" or "f <packet>"): handle before C-string conversion. */
    if (_hgfs &&
        ((len == 1 && buf[0] == 'f') ||
         (len >= 2 && buf[0] == 'f' && buf[1] == ' '))) {
        size_t reqOff = (len >= 2) ? 2 : 1;
        size_t replyLen = 0;
        uint8_t *hgfsReply = vim_hgfs_handle_request(_hgfs, buf + reqOff,
                                                     len - reqOff, &replyLen);
        if (hgfsReply && replyLen > 0) {
            return [NSData dataWithBytesNoCopy:hgfsReply
                                        length:replyLen
                                  freeWhenDone:YES];
        }
        free(hgfsReply);
        return [self rpciStringReply:@"0 HGFS error"];
    }

    /* Binary CopyPaste V4 RPCI transport. */
    if (len > kVMPortCPCmdPrefixLen &&
        memcmp(buf, kVMPortCPCmdPrefix, kVMPortCPCmdPrefixLen) == 0) {
        [self handleCopyPasteV4RxOnQueue:buf + kVMPortCPCmdPrefixLen
                                  length:len - kVMPortCPCmdPrefixLen];
        return [self rpciStringReply:@"1 "];
    }
    if (len >= 14 && memcmp(buf, "dnd.transport ", 14) == 0) {
        return [self rpciStringReply:@"1 "];
    }
    if (len >= 13 && memcmp(buf, "SetGuestInfo ", 13) == 0) {
        return [self handleSetGuestInfoOnQueue:buf length:len];
    }
    if (len >= 4 && memcmp(buf, "log ", 4) == 0) {
        if (_debugEnabled) {
            fprintf(stderr, "vim-vmport-log: %.*s\n",
                    (int)(len - 4 > 200 ? 200 : len - 4),
                    (const char *)(buf + 4));
        }
        return [self rpciStringReply:@"1 "];
    }

    /* C-string / text RPCI dispatch. */
    char *reqCStr = malloc(len + 1);
    if (!reqCStr) {
        return [self rpciStringReply:@"0 Internal error"];
    }
    if (len > 0) {
        memcpy(reqCStr, buf, len);
    }
    reqCStr[len] = '\0';

    NSData *reply = nil;
    if (strncmp(reqCStr, "info-get ", 9) == 0) {
        const char *key = reqCStr + 9;
        if (strncmp(key, "guestinfo.", 10) == 0) {
            const char *ovr = [self guestInfoOverrideForKey:key];
            if (ovr) {
                reply = [self rpciStringReply:[NSString stringWithFormat:@"1 %s", ovr]];
            } else {
                NSString *keyStr = @(key);
                NSString *val = [self guestInfoForKey:keyStr];
                if (val) {
                    reply = [self rpciStringReply:[@"1 " stringByAppendingString:val]];
                } else {
                    reply = [self rpciStringReply:@"0 No value found"];
                }
            }
        } else {
            reply = [self rpciStringReply:@"0 Unknown command"];
        }
    } else if (strncmp(reqCStr, "info-set ", 9) == 0) {
        const char *key = reqCStr + 9;
        const char *sep = strchr(key, ' ');
        if (sep && sep != key && strncmp(key, "guestinfo.", 10) == 0) {
            NSString *k = [[NSString alloc] initWithBytes:key
                                                   length:(NSUInteger)(sep - key)
                                                 encoding:NSUTF8StringEncoding];
            NSString *v = @(sep + 1);
            if (k && v) {
                [self setGuestInfoLocalKey:k value:v];
            }
            reply = [self rpciStringReply:@"1 "];
        } else {
            reply = [self rpciStringReply:@"0 Unknown command"];
        }
    } else if (strncmp(reqCStr, "vmx.capability.copypaste_version", 32) == 0) {
        reply = [self rpciStringReply:self.clipboardSyncEnabled ? @"1 4" : @"1 1"];
    } else if (strncmp(reqCStr, "vmx.capability.dnd_version", 26) == 0) {
        reply = [self rpciStringReply:@"1 4"];
    } else if (strncmp(reqCStr, "vmx.capability.tools_is_upgradable", 34) == 0) {
        reply = [self rpciStringReply:@"1 0"];
    } else if (strncmp(reqCStr, "vmx.capability.unified_loop", 27) == 0) {
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "dnd.is.active", 13) == 0) {
        reply = [self rpciStringReply:@"1 0"];
    } else if (strncmp(reqCStr, "tools.capability.resolution_server ", 35) == 0) {
        char srv[32] = { 0 };
        unsigned int val = 0;
        if (sscanf(reqCStr + 35, "%31s %u", srv, &val) == 2) {
            NSString *srvStr = @(srv);
            if (val != 0) {
                _resServerApp = srvStr;
            } else if ([_resServerApp isEqualToString:srvStr]) {
                _resServerApp = @"";
            }
        }
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "tools.capability.display_topology_set ", 38) == 0) {
        unsigned int val = 0;
        if (sscanf(reqCStr + 38, "%u", &val) == 1) {
            _guestCanDisplayTopology = (val >= 2);
        }
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "tools.capability.resolution_set ", 32) == 0) {
        unsigned int val = 0;
        if (sscanf(reqCStr + 32, "%u", &val) == 1) {
            _guestCanResolutionSet = (val != 0);
        }
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "tools.set.version ", 18) == 0) {
        [self setGuestInfoLocalKey:@"guestinfo.tools.version"
                             value:@(reqCStr + 18)];
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "Run_Program_Done ", 17) == 0) {
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "tools.", 6) == 0 ||
               strncmp(reqCStr, "SetGuestInfo", 12) == 0 ||
               strncmp(reqCStr, "SetGuestDiskInfo", 16) == 0 ||
               strncmp(reqCStr, "update.tools.health", 19) == 0 ||
               strncmp(reqCStr, "vmx.capability.", 15) == 0) {
        reply = [self rpciStringReply:@"1 "];
    } else {
        reply = [self rpciStringReply:@"0 Unknown command"];
    }

    free(reqCStr);
    return reply;
}

#pragma mark - TCLO Engine & Resolution / Hz Sync

- (nullable VIMTCLOChannel *)findTCLOChannelForAppOnQueue:(NSString *)app
{
    VIMTCLOChannel *best = nil;
    for (VIMTCLOChannel *ch in _tcloChannels.allValues) {
        if (ch.identified && [ch.app isEqualToString:app]) {
            if (!best || ch.identifiedAtUs >= best.identifiedAtUs) {
                best = ch;
            }
        }
    }
    return best;
}

- (void)enqueueTCLOCommandData:(NSData *)data onChannel:(VIMTCLOChannel *)ch
{
    if (!ch || !data.length || data.length > VIM_VMPORT_MAX_PAYLOAD) {
        return;
    }
    if (ch.queue.count >= kVMPortTCLOMaxPending) {
        return;
    }
    [ch.queue addObject:data];
}

- (void)enqueueTCLOString:(NSString *)cmd onChannel:(VIMTCLOChannel *)ch
{
    if (!cmd.length) {
        return;
    }
    NSData *d = [cmd dataUsingEncoding:NSUTF8StringEncoding];
    if (d) {
        [self enqueueTCLOCommandData:d onChannel:ch];
    }
}

- (BOOL)channelOwnsResolutionOnQueue:(VIMTCLOChannel *)ch
{
    if (_resServerApp.length) {
        return ch.identified && [ch.app isEqualToString:_resServerApp];
    }
    if (ch.identified) {
        return [ch.app isEqualToString:@"toolbox"];
    }
    return YES;
}

- (void)onGuestIdentifiedOnQueue:(VIMTCLOChannel *)ch app:(NSString *)app
{
    ch.app = app;
    ch.identified = YES;
    ch.identifiedAtUs = VIMMonotonicUs();

    if ([app isEqualToString:@"toolbox-dnd"]) {
        [self cpV4ResetOnQueue];
        if (!_pendingResActive && _pendingResRetryLeft > 0 &&
            _pendingResRetryW > 0 && _pendingResRetryH > 0) {
            CGSize cur = self.guestScreenSize;
            if ((uint32_t)cur.width != _pendingResRetryW ||
                (uint32_t)cur.height != _pendingResRetryH) {
                _pendingResW = _pendingResRetryW;
                _pendingResH = _pendingResRetryH;
                _pendingResActive = YES;
                _pendingResFallback = NO;
                _pendingResRetryLeft--;
            } else {
                _pendingResRetryLeft = 0;
            }
        }
    }

    [self enqueueTCLOString:@"Capabilities_Register" onChannel:ch];

    if ([app isEqualToString:@"toolbox"]) {
        [self enqueueTCLOString:@"Set_Option time.synchronize.tools.startup.backward 1"
                      onChannel:ch];
        [self enqueueTCLOString:@"Set_Option time.synchronize.tools.startup 1"
                      onChannel:ch];
        [self enqueueTCLOString:@"Set_Option time.synchronize.tools.slewCorrection 1"
                      onChannel:ch];
        [self enqueueTCLOString:@"Set_Option synctime 1" onChannel:ch];
        [self enqueueTCLOString:@"Set_Option broadcastIP 1" onChannel:ch];
    } else if ([app isEqualToString:@"toolbox-dnd"]) {
        [self enqueueTCLOString:(self.clipboardSyncEnabled
                                     ? @"Set_Option copypaste 1"
                                     : @"Set_Option copypaste 0")
                      onChannel:ch];
        [self enqueueTCLOString:@"Set_Option enableDnD 0" onChannel:ch];
    }
}

- (void)handleTCLOCloseOnQueue:(uint32_t)channelID
{
    NSNumber *key = @(channelID);
    VIMTCLOChannel *ch = _tcloChannels[key];
    if (!ch) {
        return;
    }
    BOOL wasDnD = ch.identified && [ch.app isEqualToString:@"toolbox-dnd"];
    [_tcloChannels removeObjectForKey:key];
    if (wasDnD && ![self findTCLOChannelForAppOnQueue:@"toolbox-dnd"]) {
        [self cpV4ResetOnQueue];
    }
}

- (void)handleTCLOPollOnQueue:(uint32_t)seq payload:(NSData *)payload
{
    if (payload.length < sizeof(VimVmportTcloPollHeader)) {
        [self sendWireOpOnQueue:VIM_VMPORT_TCLO_CMD seq:seq bytes:NULL length:0];
        return;
    }

    VimVmportTcloPollHeader pollHdr;
    memcpy(&pollHdr, payload.bytes, sizeof(pollHdr));
    NSNumber *chKey = @(pollHdr.channel_id);
    VIMTCLOChannel *ch = _tcloChannels[chKey];

    if (!ch) {
        ch = [[VIMTCLOChannel alloc] initWithChannelID:pollHdr.channel_id];
        ch.resetSent = !(pollHdr.flags & VIM_VMPORT_TCLO_FLAG_OPEN);
        _tcloChannels[chKey] = ch;
    } else if (pollHdr.flags & VIM_VMPORT_TCLO_FLAG_OPEN) {
        BOOL wasDnD = ch.identified && [ch.app isEqualToString:@"toolbox-dnd"];
        ch.resetSent = NO;
        ch.identified = NO;
        ch.app = @"";
        ch.lastWasTopo = NO;
        ch.lastWasRes = NO;
        ch.lastWasCpPoll = NO;
        [ch.queue removeAllObjects];
        if (wasDnD && ![self findTCLOChannelForAppOnQueue:@"toolbox-dnd"]) {
            [self cpV4ResetOnQueue];
        }
    }

    NSUInteger replyLen = payload.length - sizeof(VimVmportTcloPollHeader);
    if (replyLen > 0) {
        const char *replyPtr = (const char *)payload.bytes + sizeof(VimVmportTcloPollHeader);
        size_t cleanLen = strnlen(replyPtr, replyLen);
        NSString *replyStr = [[NSString alloc] initWithBytes:replyPtr
                                                      length:cleanLen
                                                    encoding:NSUTF8StringEncoding] ?: @"";
        ch.lastWasCpPoll = NO;

        if ([replyStr hasPrefix:@"OK ATR "]) {
            NSString *rest = [replyStr substringFromIndex:7];
            NSCharacterSet *ws = [NSCharacterSet characterSetWithCharactersInString:@" \r\n\t"];
            NSRange sep = [rest rangeOfCharacterFromSet:ws];
            NSString *app = (sep.location == NSNotFound) ? rest : [rest substringToIndex:sep.location];
            if (app.length > 31) {
                app = [app substringToIndex:31];
            }
            if (app.length > 0) {
                [self onGuestIdentifiedOnQueue:ch app:app];
            }
        } else if (ch.lastWasTopo && ![replyStr hasPrefix:@"OK"]) {
            /* DisplayTopology_Set rejected by guest; retry Resolution_Set. */
            if (!_pendingResActive && _lastSentResW > 0 && _lastSentResH > 0) {
                _pendingResW = _lastSentResW;
                _pendingResH = _lastSentResH;
                _pendingResActive = YES;
                _pendingResFallback = YES;
            }
        } else if (ch.lastWasRes && [replyStr hasPrefix:@"OK"]) {
            _pendingResRetryLeft = 0;
            if (_pendingResRestore && !_pendingResActive &&
                _pendingResRestoreW > 0 && _pendingResRestoreH > 0) {
                _pendingResW = _pendingResRestoreW;
                _pendingResH = _pendingResRestoreH;
                _pendingResActive = YES;
                _pendingResFallback = NO;
                _pendingResRestore = NO;
            } else if (_pendingResNudgeW > 0 &&
                       _lastSentResW == _hzRestoreTargetW &&
                       _lastSentResH == _hzRestoreTargetH) {
                _pendingResNudgeW = 0;
                _pendingResNudgeH = 0;
                _hzRestoreTargetW = 0;
                _hzRestoreTargetH = 0;
                _pendingResNudgeUntilUs = 0;
                [self sendStateSyncOnQueue];
            }
        } else if (ch.lastWasRes && ![replyStr hasPrefix:@"OK"]) {
            if (!_resServerApp.length &&
                [ch.app isEqualToString:@"toolbox"] &&
                _lastSentResW > 0 && _lastSentResH > 0 &&
                [self findTCLOChannelForAppOnQueue:@"toolbox-dnd"]) {
                /* Legacy Windows XP VMware Tools runs resolutionSet inside
                 * vmusr (toolbox-dnd) and may not advertise resolution_server. */
                _resServerApp = @"toolbox-dnd";
                _pendingResW = _lastSentResW;
                _pendingResH = _lastSentResH;
                _pendingResActive = YES;
                _pendingResFallback = YES;
            } else {
                CGSize cur = self.guestScreenSize;
                if (_pendingResRestore && !_pendingResActive &&
                    _pendingResRestoreW > 0 && _pendingResRestoreH > 0 &&
                    ((uint32_t)cur.width != _pendingResRestoreW ||
                     (uint32_t)cur.height != _pendingResRestoreH)) {
                    _pendingResW = _pendingResRestoreW;
                    _pendingResH = _pendingResRestoreH;
                    _pendingResActive = YES;
                    _pendingResFallback = NO;
                }
                _pendingResRestore = NO;
            }
        }
        ch.lastWasTopo = NO;
        ch.lastWasRes = NO;
    }

    /* Select next TCLO command for this channel. */
    NSData *nextCmd = nil;
    if (!ch.resetSent) {
        ch.resetSent = YES;
        nextCmd = [@"reset" dataUsingEncoding:NSUTF8StringEncoding];
    } else if (ch.queue.count > 0) {
        nextCmd = ch.queue.firstObject;
        [ch.queue removeObjectAtIndex:0];
        const uint8_t *nb = nextCmd.bytes;
        ch.lastWasCpPoll = (nextCmd.length == kVMPortCPCmdPrefixLen + kVMPortCPV4HdrSize &&
                            memcmp(nb, kVMPortCPCmdPrefix, kVMPortCPCmdPrefixLen) == 0 &&
                            VIMReadLE32(nb + kVMPortCPCmdPrefixLen) == kCPCmdRequestClipboard);
    } else if (_globalTcloPending.count > 0 &&
               (!ch.identified || [ch.app isEqualToString:@"toolbox"])) {
        nextCmd = _globalTcloPending.firstObject;
        [_globalTcloPending removeObjectAtIndex:0];
    } else if (_pendingResActive && [self channelOwnsResolutionOnQueue:ch]) {
        CGSize cur = self.guestScreenSize;
        if (!_pendingResFallback && !_pendingResRestore &&
            cur.width > 0 && cur.height > 0 &&
            (uint32_t)cur.width == _pendingResW &&
            (uint32_t)cur.height == _pendingResH) {
            _pendingResActive = NO;
            _pendingResRetryLeft = 0;
        } else {
            const char *envCmd = getenv("VMPORT_RES_CMD");
            BOOL useTopo = _guestCanDisplayTopology &&
                           !_pendingResFallback &&
                           !(envCmd && strcmp(envCmd, "Resolution_Set") == 0);
            NSString *resStr = useTopo
                ? [NSString stringWithFormat:@"DisplayTopology_Set 1 , 0 0 %u %u",
                                             _pendingResW, _pendingResH]
                : [NSString stringWithFormat:@"Resolution_Set %u %u",
                                             _pendingResW, _pendingResH];
            _lastSentResW = _pendingResW;
            _lastSentResH = _pendingResH;
            _pendingResActive = NO;
            _pendingResFallback = NO;
            ch.lastWasTopo = useTopo;
            ch.lastWasRes = YES;
            nextCmd = [resStr dataUsingEncoding:NSUTF8StringEncoding];
        }
    }

    [self sendWireOpOnQueue:VIM_VMPORT_TCLO_CMD
                        seq:seq
                      bytes:nextCmd.bytes
                     length:nextCmd.length];
}

- (void)queueResolutionOnQueue:(uint32_t)width height:(uint32_t)height
{
    if (width == 0 || height == 0) {
        return;
    }
    _pendingResW = width;
    _pendingResH = height;
    _pendingResActive = YES;
    _pendingResFallback = NO;
    _pendingResRestore = NO;
    _pendingResNudgeW = 0;
    _pendingResNudgeH = 0;
    _hzRestoreTargetW = 0;
    _hzRestoreTargetH = 0;
    _pendingResNudgeUntilUs = 0;
    _pendingResRetryW = width;
    _pendingResRetryH = height;
    _pendingResRetryLeft = 2;

    _resolutionSeq++;
    NSString *gi = [NSString stringWithFormat:@"%u %u %u",
                                              width, height, _resolutionSeq];
    [self setGuestInfoLocalKey:@"guestinfo.qemu.resolution" value:gi];
    [self sendStateSyncOnQueue];
}

- (void)triggerHzSyncOnQueue:(uint32_t)width height:(uint32_t)height
{
    if (_pendingResRestore &&
        _pendingResRestoreW >= 640 && _pendingResRestoreH >= 480) {
        width = _pendingResRestoreW;
        height = _pendingResRestoreH;
    }
    if (width < 640 || height < 480) {
        return;
    }
    uint32_t nudgeW = (width > 648) ? (width - 8u) : (width + 8u);
    nudgeW &= ~7u;
    if (nudgeW == width) {
        nudgeW = width + 8u;
    }
    _pendingResW = nudgeW;
    _pendingResH = height;
    _pendingResActive = YES;
    _pendingResFallback = NO;
    _pendingResRestore = YES;
    _pendingResRestoreW = width;
    _pendingResRestoreH = height;
    _pendingResNudgeW = nudgeW;
    _pendingResNudgeH = height;
    _hzRestoreTargetW = width;
    _hzRestoreTargetH = height;
    _pendingResNudgeUntilUs = VIMMonotonicUs() + 2000000LL;
    _pendingResRetryW = width;
    _pendingResRetryH = height;
    _pendingResRetryLeft = 2;

    [self sendStateSyncOnQueue];
}

#pragma mark - CopyPaste V4 Engine

- (BOOL)enqueueCopyPastePacketOnQueue:(uint32_t)cmd
                            sessionID:(uint32_t)sessionID
                               status:(uint32_t)status
                                   p1:(uint32_t)p1
                                   p2:(uint32_t)p2
                                   p3:(uint32_t)p3
                                   p4:(uint32_t)p4
                           binarySize:(uint32_t)binarySize
                        payloadOffset:(uint32_t)payloadOffset
                              payload:(nullable const uint8_t *)payload
                          payloadSize:(uint32_t)payloadSize
{
    VIMTCLOChannel *dnd = [self findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
    if (!dnd || payloadSize > kVMPortCPV4MaxPayload) {
        return NO;
    }
    size_t totalLen = kVMPortCPCmdPrefixLen + kVMPortCPV4HdrSize + payloadSize;
    if (totalLen > VIM_VMPORT_MAX_PAYLOAD) {
        return NO;
    }

    NSMutableData *pkt = [NSMutableData dataWithLength:totalLen];
    uint8_t *dst = pkt.mutableBytes;
    memcpy(dst, kVMPortCPCmdPrefix, kVMPortCPCmdPrefixLen);
    uint8_t *hdr = dst + kVMPortCPCmdPrefixLen;
    VIMWriteLE32(hdr + 0, cmd);
    VIMWriteLE32(hdr + 4, kDnDCPMsgTypeCP);
    VIMWriteLE32(hdr + 8, kDnDCPMsgSrcController);
    VIMWriteLE32(hdr + 12, sessionID);
    VIMWriteLE32(hdr + 16, status);
    VIMWriteLE32(hdr + 20, p1);
    VIMWriteLE32(hdr + 24, p2);
    VIMWriteLE32(hdr + 28, p3);
    VIMWriteLE32(hdr + 32, p4);
    VIMWriteLE32(hdr + 36, 0);
    VIMWriteLE32(hdr + 40, 0);
    VIMWriteLE32(hdr + 44, binarySize);
    VIMWriteLE32(hdr + 48, payloadOffset);
    VIMWriteLE32(hdr + 52, payloadSize);
    if (payloadSize > 0 && payload != NULL) {
        memcpy(hdr + kVMPortCPV4HdrSize, payload, payloadSize);
    }

    [self enqueueTCLOCommandData:pkt onChannel:dnd];
    return YES;
}

- (void)sendNextCopyPasteChunkOnQueue
{
    if (!_cpTxBuf || _cpTxOffset >= _cpTxTotal) {
        _cpTxBuf = nil;
        _cpTxTotal = 0;
        _cpTxOffset = 0;
        return;
    }
    uint32_t remain = _cpTxTotal - _cpTxOffset;
    uint32_t chunk = (remain < kVMPortCPV4MaxPayload) ? remain : kVMPortCPV4MaxPayload;
    const uint8_t *bytes = (const uint8_t *)_cpTxBuf.bytes + _cpTxOffset;
    BOOL ok = [self enqueueCopyPastePacketOnQueue:_cpTxCmd
                                        sessionID:_cpTxSession
                                           status:kDnDCPMsgStatusSuccess
                                               p1:4 p2:0 p3:0 p4:0
                                       binarySize:_cpTxTotal
                                    payloadOffset:_cpTxOffset
                                          payload:bytes
                                      payloadSize:chunk];
    if (!ok) {
        _cpTxBuf = nil;
        _cpTxTotal = 0;
        _cpTxOffset = 0;
        return;
    }
    _cpTxOffset += chunk;
    if (_cpTxOffset >= _cpTxTotal) {
        _cpTxBuf = nil;
        _cpTxTotal = 0;
        _cpTxOffset = 0;
    }
}

- (NSData *)serializeClipboardText:(nullable NSData *)textUTF8
                               png:(nullable NSData *)pngData
{
    NSMutableData *arr = [NSMutableData data];
    uint8_t tmp4[4];
    uint8_t flag;

    VIMWriteLE32(tmp4, kCPFormatSerializeMax);
    [arr appendBytes:tmp4 length:4];

    for (uint32_t fmt = 1; fmt < kCPFormatSerializeMax; fmt++) {
        if (fmt == kCPFormatText && textUTF8.length > 0) {
            const uint8_t *tb = textUTF8.bytes;
            BOOL hasNul = (tb[textUTF8.length - 1] == '\0');
            uint32_t wireLen = hasNul
                ? (uint32_t)textUTF8.length
                : (uint32_t)(textUTF8.length + 1u);
            flag = 1;
            [arr appendBytes:&flag length:1];
            VIMWriteLE32(tmp4, wireLen);
            [arr appendBytes:tmp4 length:4];
            [arr appendData:textUTF8];
            if (!hasNul) {
                uint8_t nul = 0;
                [arr appendBytes:&nul length:1];
            }
        } else if (fmt == kCPFormatImgPNG && pngData.length > 0) {
            flag = 1;
            [arr appendBytes:&flag length:1];
            VIMWriteLE32(tmp4, (uint32_t)pngData.length);
            [arr appendBytes:tmp4 length:4];
            [arr appendData:pngData];
        } else {
            flag = 0;
            [arr appendBytes:&flag length:1];
            VIMWriteLE32(tmp4, 0);
            [arr appendBytes:tmp4 length:4];
        }
    }

    flag = 1; /* changed = TRUE */
    [arr appendBytes:&flag length:1];
    return arr;
}

- (void)publishGuestClipboardOnQueueText:(nullable const uint8_t *)textRaw
                                 textLen:(uint32_t)textRawLen
                                     png:(nullable const uint8_t *)pngRaw
                                  pngLen:(uint32_t)pngLen
{
    if (!self.clipboardSyncEnabled) {
        return;
    }

    NSString *publishString = nil;
    NSData *publishPNG = nil;

    if (textRaw != NULL && textRawLen > 0) {
        size_t cleanLen = textRawLen;
        while (cleanLen > 0 && textRaw[cleanLen - 1] == '\0') {
            cleanLen--;
        }
        if (cleanLen > 0) {
            NSData *norm = VIMNormalizeCRLFToLF(textRaw, cleanLen);
            uint64_t h = VIMFNV1a64(norm.bytes, norm.length);
            if (!(norm.length == _lastH2GTextLen && h == _lastH2GTextHash)) {
                publishString = [[NSString alloc] initWithData:norm
                                                      encoding:NSUTF8StringEncoding];
                if (!publishString && (norm.length >= 2 && (norm.length % 2) == 0)) {
                    const uint8_t *nb = norm.bytes;
                    if (nb[0] == 0xFF && nb[1] == 0xFE) {
                        publishString = [[NSString alloc] initWithData:norm
                                                              encoding:NSUTF16LittleEndianStringEncoding];
                    }
                }
                if (!publishString) {
                    publishString = [[NSString alloc] initWithData:norm
                                                          encoding:NSISOLatin1StringEncoding];
                }
                if (publishString) {
                    _lastH2GTextHash = h;
                    _lastH2GTextLen = (uint32_t)norm.length;
                }
            }
        }
    }

    if (pngRaw != NULL && pngLen >= 8 &&
        memcmp(pngRaw, "\x89PNG\r\n\x1a\n", 8) == 0) {
        uint64_t h = VIMFNV1a64(pngRaw, pngLen);
        if (!(pngLen == _lastH2GPngLen && h == _lastH2GPngHash)) {
            publishPNG = [NSData dataWithBytes:pngRaw length:pngLen];
            _lastH2GPngHash = h;
            _lastH2GPngLen = pngLen;
        }
    }

    if (!publishString && !publishPNG) {
        return;
    }

    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf || !strongSelf.clipboardSyncEnabled) {
            return;
        }
        os_unfair_lock_lock(&strongSelf->_propLock);
        BOOL stopped = strongSelf->_stopped;
        os_unfair_lock_unlock(&strongSelf->_propLock);
        if (stopped) {
            return;
        }

        NSPasteboard *pb = NSPasteboard.generalPasteboard;
        [pb clearContents];
        NSPasteboardItem *item = [NSPasteboardItem new];
        if (publishString) {
            [item setString:publishString forType:NSPasteboardTypeString];
        }
        if (publishPNG) {
            [item setData:publishPNG forType:NSPasteboardTypePNG];
        }
        [pb writeObjects:@[item]];
        NSInteger cc = pb.changeCount;
        os_unfair_lock_lock(&strongSelf->_propLock);
        strongSelf->_lastSyncedChangeCount = cc;
        os_unfair_lock_unlock(&strongSelf->_propLock);
    });
}

- (void)unserializeAndPublishGuestClipboardOnQueue:(const uint8_t *)buf
                                            length:(uint32_t)len
{
    if (!buf || len < 4) {
        return;
    }
    uint32_t maxFmt = VIMReadLE32(buf);
    size_t pos = 4;
    if (maxFmt < 2 || maxFmt > 64) {
        return;
    }

    const uint8_t *textPtr = NULL;
    uint32_t textLen = 0;
    const uint8_t *pngPtr = NULL;
    uint32_t pngLen = 0;
    BOOL changed = YES;

    for (uint32_t fmt = 1; fmt < maxFmt; fmt++) {
        if (pos + 5 > len) {
            return;
        }
        uint8_t exists = buf[pos];
        uint32_t sz = VIMReadLE32(buf + pos + 1);
        pos += 5;
        if (exists && sz > 0) {
            if (sz > len - pos) {
                return;
            }
            if (fmt == kCPFormatText) {
                textPtr = buf + pos;
                textLen = sz;
            } else if (fmt == kCPFormatImgPNG) {
                pngPtr = buf + pos;
                pngLen = sz;
            }
            pos += sz;
        }
    }

    if (pos + 1 == len) {
        changed = (buf[pos] != 0);
    }
    if (!changed) {
        return;
    }

    if (textPtr != NULL || pngPtr != NULL) {
        [self publishGuestClipboardOnQueueText:textPtr
                                       textLen:textLen
                                           png:pngPtr
                                        pngLen:pngLen];
    }
}

- (void)dispatchCopyPasteV4OnQueue:(uint32_t)cmd
                          sessionID:(uint32_t)sessionID
                                 p3:(uint32_t)p3
                             binary:(nullable const uint8_t *)binary
                         binarySize:(uint32_t)binarySize
{
    (void)sessionID;
    switch (cmd) {
    case kDnDCPCmdPing: {
        uint32_t hostCaps = kDnDCPCapValid | kDnDCPCapCP |
                            kDnDCPCapPlainTextCP | kDnDCPCapImageCP |
                            kDnDCPCapBigBuffer;
        uint32_t resolved = (p3 & hostCaps) | kDnDCPCapValid;
        _cpV4Ready = YES;
        _cpV4Caps = resolved;
        _cpPollInflight = NO;

        [self enqueueCopyPastePacketOnQueue:kDnDCPCmdPingReply
                                  sessionID:0
                                     status:kDnDCPMsgStatusSuccess
                                         p1:4 p2:0 p3:resolved p4:0
                                 binarySize:0 payloadOffset:0
                                    payload:NULL payloadSize:0];
        if (_syncRequestedBeforeReady) {
            _syncRequestedBeforeReady = NO;
            __weak VIMVMwareToolsController *weakSelf = self;
            dispatch_async(dispatch_get_main_queue(), ^{
                [weakSelf syncHostClipboardIfNeeded];
            });
        }
        break;
    }

    case kDnDCPCmdRequestNext:
        [self sendNextCopyPasteChunkOnQueue];
        break;

    case kCPCmdSendClipboard:
        _cpPollInflight = NO;
        if (binary != NULL && binarySize > 0) {
            [self unserializeAndPublishGuestClipboardOnQueue:binary
                                                      length:binarySize];
        }
        break;

    default:
        break;
    }
}

- (void)handleCopyPasteV4RxOnQueue:(const uint8_t *)packet length:(size_t)packetSize
{
    if (!self.clipboardSyncEnabled ||
        packetSize < kVMPortCPV4HdrSize ||
        packetSize > kVMPortCPV4MaxPacket) {
        return;
    }

    uint32_t cmd = VIMReadLE32(packet + 0);
    uint32_t sessionID = VIMReadLE32(packet + 12);
    uint32_t p3 = VIMReadLE32(packet + 28);
    uint32_t binarySize = VIMReadLE32(packet + 44);
    uint32_t payloadOffset = VIMReadLE32(packet + 48);
    uint32_t payloadSize = VIMReadLE32(packet + 52);

    if (payloadSize > kVMPortCPV4MaxPayload ||
        kVMPortCPV4HdrSize + payloadSize != packetSize ||
        binarySize > kVMPortCPV4MaxBinary ||
        payloadOffset > binarySize ||
        payloadSize > binarySize - payloadOffset) {
        return;
    }

    if (binarySize <= kVMPortCPV4MaxPayload) {
        if (payloadOffset != 0 || payloadSize != binarySize) {
            return;
        }
        [self dispatchCopyPasteV4OnQueue:cmd
                               sessionID:sessionID
                                      p3:p3
                                  binary:binarySize ? (packet + kVMPortCPV4HdrSize) : NULL
                              binarySize:binarySize];
        return;
    }

    /* Multi-packet reassembly. */
    if (payloadOffset == 0) {
        _cpRxBuf = [NSMutableData dataWithCapacity:binarySize];
        _cpRxTotal = binarySize;
        _cpRxOffset = 0;
        _cpRxSession = sessionID;
        _cpRxCmd = cmd;
    } else if (!_cpRxBuf ||
               _cpRxSession != sessionID ||
               _cpRxTotal != binarySize ||
               _cpRxOffset != payloadOffset) {
        _cpRxBuf = nil;
        _cpRxTotal = 0;
        _cpRxOffset = 0;
        return;
    }

    [_cpRxBuf appendBytes:packet + kVMPortCPV4HdrSize length:payloadSize];
    _cpRxOffset += payloadSize;

    if (_cpRxOffset < _cpRxTotal) {
        [self enqueueCopyPastePacketOnQueue:kDnDCPCmdRequestNext
                                  sessionID:_cpRxSession
                                     status:kDnDCPMsgStatusSuccess
                                         p1:_cpRxCmd p2:_cpRxTotal
                                         p3:_cpRxOffset p4:0
                                 binarySize:0 payloadOffset:0
                                    payload:NULL payloadSize:0];
        return;
    }

    NSData *complete = _cpRxBuf;
    uint32_t rxCmd = _cpRxCmd;
    uint32_t rxSession = _cpRxSession;
    _cpRxBuf = nil;
    _cpRxTotal = 0;
    _cpRxOffset = 0;
    [self dispatchCopyPasteV4OnQueue:rxCmd
                           sessionID:rxSession
                                  p3:0
                              binary:complete.bytes
                          binarySize:(uint32_t)complete.length];
}

- (void)sendHostClipboardOnQueueText:(nullable NSData *)textUTF8
                                 png:(nullable NSData *)pngData
                         changeCount:(NSInteger)changeCount
{
    if (!self.clipboardSyncEnabled) {
        return;
    }
    if (!_cpV4Ready) {
        _syncRequestedBeforeReady = YES;
        return;
    }

    if (textUTF8.length > 0) {
        NSData *norm = VIMNormalizeCRLFToLF(textUTF8.bytes, textUTF8.length);
        _lastH2GTextHash = VIMFNV1a64(norm.bytes, norm.length);
        _lastH2GTextLen = (uint32_t)norm.length;
    }
    if (pngData.length > 0) {
        _lastH2GPngHash = VIMFNV1a64(pngData.bytes, pngData.length);
        _lastH2GPngLen = (uint32_t)pngData.length;
    }

    NSData *serialized = [self serializeClipboardText:textUTF8 png:pngData];
    if (!serialized.length || serialized.length > kVMPortCPV4MaxBinary) {
        return;
    }

    os_unfair_lock_lock(&_propLock);
    _lastSyncedChangeCount = changeCount;
    os_unfair_lock_unlock(&_propLock);

    _cpSessionID++;
    if (_cpSessionID == 0) {
        _cpSessionID = 1;
    }

    if (serialized.length <= kVMPortCPV4MaxPayload) {
        [self enqueueCopyPastePacketOnQueue:kCPCmdRecvClipboard
                                  sessionID:_cpSessionID
                                     status:kDnDCPMsgStatusSuccess
                                         p1:4 p2:0 p3:0 p4:0
                                 binarySize:(uint32_t)serialized.length
                              payloadOffset:0
                                    payload:serialized.bytes
                                payloadSize:(uint32_t)serialized.length];
    } else {
        _cpTxBuf = [serialized mutableCopy];
        _cpTxTotal = (uint32_t)serialized.length;
        _cpTxOffset = 0;
        _cpTxSession = _cpSessionID;
        _cpTxCmd = kCPCmdRecvClipboard;
        [self sendNextCopyPasteChunkOnQueue];
    }
}

#pragma mark - Public Event-Driven Clipboard API

- (void)syncHostClipboardIfNeeded
{
    if (!self.clipboardSyncEnabled) {
        return;
    }

    NSPasteboard *pb = NSPasteboard.generalPasteboard;
    NSInteger changeCount = pb.changeCount;

    os_unfair_lock_lock(&_propLock);
    BOOL stopped = _stopped;
    NSInteger lastCount = _lastSyncedChangeCount;
    os_unfair_lock_unlock(&_propLock);
    if (stopped || changeCount == lastCount) {
        return;
    }

    uint32_t maxPayload = kVMPortCPV4MaxBinary - 256u;
    NSData *textUTF8 = nil;
    NSString *str = [pb stringForType:NSPasteboardTypeString];
    if (str.length > 0) {
        NSData *raw = [str dataUsingEncoding:NSUTF8StringEncoding];
        if (raw.length > 0) {
            textUTF8 = (raw.length > maxPayload)
                ? [raw subdataWithRange:NSMakeRange(0, maxPayload)]
                : raw;
        }
    }

    NSData *pngData = nil;
    if (!textUTF8.length) {
        NSData *rawPNG = [pb dataForType:NSPasteboardTypePNG];
        if (!rawPNG.length) {
            NSData *tiff = [pb dataForType:NSPasteboardTypeTIFF];
            if (tiff.length > 0) {
                NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:tiff];
                rawPNG = [rep representationUsingType:NSBitmapImageFileTypePNG
                                           properties:@{}];
            }
        }
        if (rawPNG.length > 0 && rawPNG.length <= maxPayload) {
            pngData = rawPNG;
        }
    }

    if (!textUTF8.length && !pngData.length) {
        os_unfair_lock_lock(&_propLock);
        _lastSyncedChangeCount = changeCount;
        os_unfair_lock_unlock(&_propLock);
        return;
    }

    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        [weakSelf sendHostClipboardOnQueueText:textUTF8
                                           png:pngData
                                   changeCount:changeCount];
    });
}

- (void)requestGuestClipboard
{
    if (!self.clipboardSyncEnabled) {
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf || !strongSelf.clipboardSyncEnabled || !strongSelf->_cpV4Ready) {
            return;
        }
        VIMTCLOChannel *dnd = [strongSelf findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
        if (!dnd) {
            [strongSelf cpV4ResetOnQueue];
            return;
        }
        int64_t now = VIMMonotonicUs();
        if (strongSelf->_cpPollInflight &&
            now - strongSelf->_cpPollSentUs >= kVMPortCPPollTimeoutUs) {
            strongSelf->_cpPollInflight = NO;
        }
        if (!strongSelf->_cpPollInflight &&
            !strongSelf->_cpTxBuf &&
            !strongSelf->_cpRxBuf &&
            dnd.queue.count == 0) {
            strongSelf->_cpSessionID++;
            if (strongSelf->_cpSessionID == 0) {
                strongSelf->_cpSessionID = 1;
            }
            if ([strongSelf enqueueCopyPastePacketOnQueue:kCPCmdRequestClipboard
                                                sessionID:strongSelf->_cpSessionID
                                                   status:kDnDCPMsgStatusSuccess
                                                       p1:4 p2:0 p3:0 p4:0
                                               binarySize:0 payloadOffset:0
                                                  payload:NULL payloadSize:0]) {
                strongSelf->_cpPollInflight = YES;
                strongSelf->_cpPollSentUs = now;
            }
        }
    });
}

- (void)setWindowFocused:(BOOL)focused
{
    if (focused) {
        [self syncHostClipboardIfNeeded];
    } else {
        [self requestGuestClipboard];
    }
}

#pragma mark - Auto-Fit Resolution & ProMotion Refresh Rate Sync

- (void)requestGuestResolution:(CGSize)pixels
{
    if (!self.autoFitEnabled) {
        return;
    }
    long w = llround(pixels.width);
    long h = llround(pixels.height);
    if (w < 320 || h < 200 || w > 16384 || h > 16384) {
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        [weakSelf queueResolutionOnQueue:(uint32_t)w height:(uint32_t)h];
    });
}

- (void)setHostRefreshHz:(uint32_t)hz
{
    if (hz != 0 && (hz < 24 || hz > 240)) {
        return;
    }
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_hostRefreshHz != hz);
    _hostRefreshHz = hz;
    os_unfair_lock_unlock(&_propLock);

    if (changed) {
        __weak VIMVMwareToolsController *weakSelf = self;
        dispatch_async(_queue, ^{
            [weakSelf sendStateSyncOnQueue];
        });
        [self notifyStateChanged];
    }
}

- (uint32_t)hostRefreshHz
{
    os_unfair_lock_lock(&_propLock);
    uint32_t hz = _hostRefreshHz;
    os_unfair_lock_unlock(&_propLock);
    return hz;
}

- (uint32_t)effectiveVsyncHz
{
    return self.hostRefreshHz;
}

- (void)requestHzSyncForSize:(CGSize)pixels
{
    long w = llround(pixels.width);
    long h = llround(pixels.height);
    if (w < 640 || h < 480 || w > 16384 || h > 16384) {
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        [weakSelf triggerHzSyncOnQueue:(uint32_t)w height:(uint32_t)h];
    });
}

#pragma mark - Shared Folders & Settings API

- (BOOL)isConnected
{
    os_unfair_lock_lock(&_propLock);
    BOOL c = _connected;
    os_unfair_lock_unlock(&_propLock);
    return c;
}

- (CGSize)guestScreenSize
{
    os_unfair_lock_lock(&_propLock);
    CGSize sz = _guestScreenSize;
    os_unfair_lock_unlock(&_propLock);
    return sz;
}

- (BOOL)sharedFoldersEnabled
{
    return _hgfs ? vim_hgfs_is_enabled(_hgfs) : NO;
}

- (void)setSharedFoldersEnabled:(BOOL)enabled
{
    if (!_hgfs) {
        return;
    }
    BOOL was = vim_hgfs_is_enabled(_hgfs);
    vim_hgfs_set_enabled(_hgfs, enabled);
    if (was != enabled) {
        [self notifyStateChanged];
    }
}

- (BOOL)clipboardSyncEnabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL e = _clipboardSyncEnabled;
    os_unfair_lock_unlock(&_propLock);
    return e;
}

- (void)setClipboardSyncEnabled:(BOOL)enabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_clipboardSyncEnabled != enabled);
    _clipboardSyncEnabled = enabled;
    os_unfair_lock_unlock(&_propLock);

    if (changed) {
        __weak VIMVMwareToolsController *weakSelf = self;
        dispatch_async(_queue, ^{
            VIMVMwareToolsController *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            if (!enabled) {
                strongSelf->_cpPollInflight = NO;
            }
            VIMTCLOChannel *dnd = [strongSelf findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
            if (dnd) {
                [strongSelf enqueueTCLOString:(enabled
                                                  ? @"Set_Option copypaste 1"
                                                  : @"Set_Option copypaste 0")
                                    onChannel:dnd];
            }
        });
        [self notifyStateChanged];
    }
}

- (BOOL)autoFitEnabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL e = _autoFitEnabled;
    os_unfair_lock_unlock(&_propLock);
    return e;
}

- (void)setAutoFitEnabled:(BOOL)enabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_autoFitEnabled != enabled);
    _autoFitEnabled = enabled;
    os_unfair_lock_unlock(&_propLock);

    if (changed) {
        [self notifyStateChanged];
    }
}

- (NSArray<NSDictionary<NSString *, id> *> *)sharedFolders
{
    if (!_hgfs) {
        return @[];
    }
    VIMHGFSShareInfo *shares = NULL;
    size_t count = vim_hgfs_list_shares(_hgfs, &shares);
    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray arrayWithCapacity:count];
    for (size_t i = 0; i < count; i++) {
        if (shares[i].name && shares[i].host_path) {
            [out addObject:@{
                @"Name": @(shares[i].name),
                @"Path": @(shares[i].host_path),
                @"ReadOnly": @(shares[i].read_only),
            }];
        }
    }
    vim_hgfs_free_share_list(shares, count);
    return out;
}

- (BOOL)addSharedFolderNamed:(NSString *)name
                        path:(NSString *)path
                    readOnly:(BOOL)readOnly
                       error:(NSError **)error
{
    if (!_hgfs) {
        if (error) {
            *error = VIMVMwareToolsError(EINVAL, @"HGFS server is unavailable.");
        }
        return NO;
    }
    char errbuf[256] = { 0 };
    BOOL ok = vim_hgfs_add_share(_hgfs, name.UTF8String,
                                 path.fileSystemRepresentation,
                                 readOnly, errbuf, sizeof(errbuf));
    if (!ok) {
        if (error) {
            *error = VIMVMwareToolsError(EINVAL, errbuf[0]
                                         ? @(errbuf)
                                         : @"Could not add shared folder.");
        }
        return NO;
    }
    [self notifyStateChanged];
    return YES;
}

- (BOOL)removeSharedFolderNamed:(NSString *)name
{
    if (!_hgfs || !name.length) {
        return NO;
    }
    BOOL ok = vim_hgfs_remove_share(_hgfs, name.UTF8String);
    if (ok) {
        [self notifyStateChanged];
    }
    return ok;
}

- (BOOL)setReadOnly:(BOOL)readOnly forSharedFolderNamed:(NSString *)name
{
    if (!_hgfs || !name.length) {
        return NO;
    }
    BOOL ok = vim_hgfs_set_share_readonly(_hgfs, name.UTF8String, readOnly);
    if (ok) {
        [self notifyStateChanged];
    }
    return ok;
}

- (void)loadConfiguration:(NSDictionary *)config
{
    if (_hgfs) {
        vim_hgfs_clear_shares(_hgfs);
    }

    NSNumber *sfEnabled = config[@"SharedFoldersEnabled"];
    if ([sfEnabled isKindOfClass:NSNumber.class]) {
        vim_hgfs_set_enabled(_hgfs, sfEnabled.boolValue);
    } else if (_hgfs) {
        vim_hgfs_set_enabled(_hgfs, YES);
    }

    NSNumber *cpEnabled = config[@"ClipboardSyncEnabled"] ?: config[@"ClipboardEnabled"];
    self.clipboardSyncEnabled = [cpEnabled isKindOfClass:NSNumber.class]
        ? cpEnabled.boolValue
        : YES;

    NSNumber *afEnabled = config[@"AutoFitEnabled"];
    self.autoFitEnabled = [afEnabled isKindOfClass:NSNumber.class]
        ? afEnabled.boolValue
        : YES;

    NSArray *folders = config[@"SharedFolders"];
    if ([folders isKindOfClass:NSArray.class]) {
        for (id entry in folders) {
            if (![entry isKindOfClass:NSDictionary.class]) {
                continue;
            }
            NSDictionary *dict = entry;
            NSString *name = dict[@"Name"] ?: dict[@"name"];
            NSString *path = dict[@"Path"] ?: dict[@"path"];
            NSNumber *ro = dict[@"ReadOnly"] ?: dict[@"readOnly"] ?: dict[@"readonly"];
            if ([name isKindOfClass:NSString.class] && name.length &&
                [path isKindOfClass:NSString.class] && path.length) {
                char errbuf[256] = { 0 };
                if (!vim_hgfs_add_share(_hgfs, name.UTF8String,
                                        path.fileSystemRepresentation,
                                        [ro isKindOfClass:NSNumber.class] ? ro.boolValue : NO,
                                        errbuf, sizeof(errbuf)) &&
                    _debugEnabled) {
                    fprintf(stderr, "vim-vmtools: skipping share '%s': %s\n",
                            name.UTF8String, errbuf);
                }
            }
        }
    }

    [self notifyStateChanged];
}

- (NSDictionary<NSString *, id> *)configurationDictionary
{
    return @{
        @"SharedFolders": self.sharedFolders,
        @"SharedFoldersEnabled": @(self.sharedFoldersEnabled),
        @"ClipboardEnabled": @(self.clipboardSyncEnabled),
        @"ClipboardSyncEnabled": @(self.clipboardSyncEnabled),
        @"AutoFitEnabled": @(self.autoFitEnabled),
    };
}

#pragma mark - GuestInfo Public API

- (NSDictionary<NSString *, NSString *> *)guestInfo
{
    os_unfair_lock_lock(&_propLock);
    NSDictionary<NSString *, NSString *> *copy = [_guestInfoDict copy];
    os_unfair_lock_unlock(&_propLock);
    return copy;
}

- (NSArray<NSString *> *)guestIPAddresses
{
    os_unfair_lock_lock(&_propLock);
    NSArray<NSString *> *ips = [_guestIPAddresses copy];
    os_unfair_lock_unlock(&_propLock);
    return ips;
}

- (nullable NSString *)guestInfoForKey:(NSString *)key
{
    if (!key.length) {
        return nil;
    }
    os_unfair_lock_lock(&_propLock);
    NSString *val = _guestInfoDict[key];
    os_unfair_lock_unlock(&_propLock);
    return val;
}

- (void)setGuestInfoValue:(NSString *)value forKey:(NSString *)key
{
    [self setGuestInfoLocalKey:key value:value];
}

@end
