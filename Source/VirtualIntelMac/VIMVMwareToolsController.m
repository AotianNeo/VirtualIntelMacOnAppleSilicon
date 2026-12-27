#import "VIMVMwareToolsController.h"
#import "VIMHGFSServer.h"
#import "VIMWindowsPreferences.h"
#import "../Shared/vim-vmport-wire.h"

#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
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

/* CopyPaste V4 & DnD V4 protocol constants (open-vm-tools dndCPMsgV4.h / dnd.h). */
static const char kVMPortCPCmdPrefix[] = "copypaste.transport ";
static const size_t kVMPortCPCmdPrefixLen = 20u;
static const char kVMPortDnDCmdPrefix[] = "dnd.transport ";
static const size_t kVMPortDnDCmdPrefixLen = 14u;
static const char kVMPortDisplayScalingPrefix[] = "ghi.guest.setDisplayScaling ";
static const size_t kVMPortDisplayScalingPrefixLen = 28u;

static inline void VIMWriteBE32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

/*
 * Build an RFC 4506 XDR payload for VMware Tools desktopEvents.dll
 * ("ghi.guest.setDisplayScaling ") on toolbox-dnd (vmusr).
 * Binary XDR triggers live per-monitor DPI (PerMonitorSettings\DpiValue +
 * ChangeDisplaySettingsExW(CDS_RESET_EX)) on Win10 1607+/11/Server 2016+
 * with zero logoff prompt; plain ASCII percentages fall back to OldOS logoff.
 */
static NSData *VIMBuildDisplayScalingXDRCommand(uint32_t systemDPI,
                                                BOOL liveReset,
                                                BOOL includeMonitor,
                                                uint32_t width,
                                                uint32_t height,
                                                uint32_t monitorDPI)
{
    const size_t xdrWords = includeMonitor ? 11u : 6u;
    const size_t totalLen = kVMPortDisplayScalingPrefixLen + xdrWords * 4u;
    NSMutableData *buf = [NSMutableData dataWithLength:totalLen];
    uint8_t *p = buf.mutableBytes;
    memcpy(p, kVMPortDisplayScalingPrefix, kVMPortDisplayScalingPrefixLen);
    uint8_t *xdr = p + kVMPortDisplayScalingPrefixLen;
    uint32_t monCount = includeMonitor ? 1u : 0u;
    VIMWriteBE32(xdr + 0, 1u);                        /* version = 1 */
    VIMWriteBE32(xdr + 4, 1u);                        /* hasV1 = 1 */
    VIMWriteBE32(xdr + 8, systemDPI);                 /* systemDPI (pct or 0=reset) */
    VIMWriteBE32(xdr + 12, liveReset ? 1u : 0u);      /* reset = 1 -> ActiveChanges() */
    VIMWriteBE32(xdr + 16, monCount);                 /* monitorCount */
    VIMWriteBE32(xdr + 20, monCount);                 /* xdr_array len */
    if (includeMonitor) {
        VIMWriteBE32(xdr + 24, 0u);                   /* x = 0 */
        VIMWriteBE32(xdr + 28, 0u);                   /* y = 0 */
        VIMWriteBE32(xdr + 32, width);                /* width */
        VIMWriteBE32(xdr + 36, height);               /* height */
        VIMWriteBE32(xdr + 40, monitorDPI);           /* dpi percent */
    }
    return buf;
}

static uint32_t VIMClampDisplayScalePercent(uint32_t percent)
{
    if (percent <= 100u) {
        return 100u;
    }
    uint32_t q = ((percent + 12u) / 25u) * 25u;
    if (q < 100u) {
        q = 100u;
    }
    if (q > 300u) {
        q = 300u;
    }
    return q;
}
static const uint32_t kVMPortCPV4HdrSize = 56u;
static const uint32_t kVMPortCPV4MaxPacket = ((1u << 16) - 100u);
static const uint32_t kVMPortCPV4MaxPayload = (kVMPortCPV4MaxPacket - kVMPortCPV4HdrSize);
static const uint32_t kVMPortCPV4MaxBinary = (1u << 22); /* 4 MiB */
static const int64_t kVMPortCPPollTimeoutUs = 5000000LL;
static const NSUInteger kVMPortTCLOMaxPending = 64u;
static const int64_t kResolutionTimeoutUs = 5000000LL;

// The XP user-session service may not be running when the system service replies.
static const int64_t kVmusrStartupTimeoutUs = 30000000LL;
enum { kVIMStageWriteChunkSize = 262144u }; /* 256 KiB (safely within HGFS_LARGE_IO_MAX = 508 KiB) */
static const int64_t kVIMStageStallTimeoutUs = 15000000LL; /* 15s watchdog so guest Explorer never deadlocks */
static const NSUInteger kVIMMaxStageFiles = 4096u;
static const NSUInteger kVIMMaxStageDepth = 32u;
static const uint64_t kVIMMaxStageTotalBytes = (512ULL * 1024ULL * 1024ULL); /* 512 MiB */
static const size_t kVIMMaxGuestCPNameBytes = 6144u; /* DND_MAX_PATH */

/* DnDCPMsgV4 command IDs. */
enum {
    kDnDCPCmdInvalid        = 0u,
    kDnDCPCmdPing           = 1u,
    kDnDCPCmdPingReply      = 2u,
    kDnDCPCmdRequestNext    = 3u,
    kDnDCPCmdReply          = 4u,

    kDnDCmdDestDragEnter      = 1000u,
    kDnDCmdDestDragEnterReply = 1001u,
    kDnDCmdDestSendClipboard  = 1002u,
    kDnDCmdDestDragLeave      = 1003u,
    kDnDCmdDestDrop           = 1004u,
    kDnDCmdSrcDragBegin       = 1005u,
    kDnDCmdSrcDragBeginDone   = 1006u,
    kDnDCmdSrcDrop            = 1007u,
    kDnDCmdSrcDropDone        = 1008u,
    kDnDCmdSrcCancel          = 1009u,
    kDnDCmdMoveMouse          = 1013u,
    kDnDCmdUpdateFeedback     = 1014u,
    kDnDCmdRequestFiles       = 1015u,
    kDnDCmdGetFilesDone       = 1016u,
    kDnDCmdSendFilesDone      = 1017u,
    kDnDCmdDestCancel         = 1020u,

    kCPCmdRequestClipboard  = 2000u,
    kCPCmdRequestFiles      = 2001u,
    kCPCmdRecvClipboard     = 2002u,
    kCPCmdSendClipboard     = 2003u,
    kCPCmdGetFilesDone      = 2004u,
    kCPCmdSendFilesDone     = 2005u,

    kFTCmdHgfsRequest       = 3000u,
    kFTCmdHgfsReply         = 3001u,
};

enum {
    kDnDCPMsgTypeDND        = 1u,
    kDnDCPMsgTypeCP         = 2u,
    kDnDCPMsgTypeFT         = 3u,
    kDnDCPMsgSrcController  = 2u,
    kDnDCPMsgStatusSuccess  = 0u,
    kDnDCPMsgStatusError    = 1u,
    kDnDCPMsgStatusCancel   = 2u,
};

enum {
    kDnDCPCapValid          = (1u << 0),
    kDnDCPCapDnD            = (1u << 1),
    kDnDCPCapCP             = (1u << 2),
    kDnDCPCapPlainTextDnD   = (1u << 3),
    kDnDCPCapPlainTextCP    = (1u << 4),
    kDnDCPCapImageDnD       = (1u << 7),
    kDnDCPCapImageCP        = (1u << 8),
    kDnDCPCapFileDnD        = (1u << 9),
    kDnDCPCapFileCP         = (1u << 10),
    kDnDCPCapBigBuffer      = (1u << 15),
};

enum {
    kDnDDropEffectNone      = 0u,
    kDnDDropEffectCopy      = (1u << 0),
};

enum {
    kCPFormatText           = 1u,
    kCPFormatFileList       = 2u,
    kCPFormatImgPNG         = 6u,
    kCPFormatSerializeMax   = 7u,
};

/* Guest-side HGFS V3 wire opcodes & flags (matching open-vm-tools hgfsProto.h). */
enum {
    kVIMHgfsOpOpenV3        = 24u,
    kVIMHgfsOpWriteV3       = 26u,
    kVIMHgfsOpCloseV3       = 27u,
    kVIMHgfsOpCreateDirV3   = 33u,
    kVIMHgfsOpDeleteFileV3  = 34u,
    kVIMHgfsOpDeleteDirV3   = 35u,

    kVIMHgfsStatusSuccess    = 0u,
    kVIMHgfsStatusFileExists = 4u,

    kVIMHgfsOpenModeWriteOnly    = 1u,
    kVIMHgfsOpenCreateEmpty      = 4u,
    kVIMHgfsOpenValidMode        = (1ULL << 0),
    kVIMHgfsOpenValidFlags       = (1ULL << 1),
    kVIMHgfsOpenValidOwnerPerms  = (1ULL << 3),
    kVIMHgfsOpenValidFileName    = (1ULL << 11),

    kVIMHgfsCreateDirValidOwnerPerms = (1ULL << 1),
    kVIMHgfsCreateDirValidGroupPerms = (1ULL << 2),
    kVIMHgfsCreateDirValidOtherPerms = (1ULL << 3),
    kVIMHgfsCreateDirValidFileName   = (1ULL << 4),

    kVIMHgfsCaseDefault          = 0u,
    kVIMHgfsCaseInsensitive      = 2u,
    kVIMHgfsInvalidHandle        = 0xffffffffu,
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

static inline void VIMAppendLE32(NSMutableData *dst, uint32_t v)
{
    [dst appendBytes:&v length:sizeof(v)];
}

static inline void VIMAppendLE64(NSMutableData *dst, uint64_t v)
{
    [dst appendBytes:&v length:sizeof(v)];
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

static NSData *VIMNormalizeLFToCRLF(const uint8_t *src, size_t len, size_t maxBytes)
{
    NSMutableData *dst = [NSMutableData dataWithCapacity:len + 16u];
    for (size_t i = 0; i < len && dst.length < maxBytes; i++) {
        uint8_t c = src[i];
        if (c == '\r') {
            if (i + 1 < len && src[i + 1] == '\n') {
                if (dst.length + 2u > maxBytes) {
                    break;
                }
                [dst appendBytes:"\r\n" length:2u];
                i++;
            } else {
                if (dst.length + 2u > maxBytes) {
                    break;
                }
                [dst appendBytes:"\r\n" length:2u];
            }
        } else if (c == '\n') {
            if (dst.length + 2u > maxBytes) {
                break;
            }
            [dst appendBytes:"\r\n" length:2u];
        } else {
            [dst appendBytes:&c length:1u];
        }
    }
    return dst;
}

static BOOL VIMIsSafeFileNameComponent(NSString *comp)
{
    NSUInteger len = comp.length;
    if (len == 0 || len > 255u ||
        [comp isEqualToString:@"."] || [comp isEqualToString:@".."]) {
        return NO;
    }
    for (NSUInteger i = 0; i < len; i++) {
        unichar ch = [comp characterAtIndex:i];
        if (ch < 0x20u || ch == '/' || ch == '\\' || ch == ':' ||
            ch == '<' || ch == '>' || ch == '"' || ch == '|' ||
            ch == '?' || ch == '*') {
            return NO;
        }
    }
    return YES;
}

static NSArray<NSString *> * _Nullable VIMParseGuestCPNameBuffer(const uint8_t *buf, size_t len)
{
    if (!buf || len == 0 || len > kVIMMaxGuestCPNameBytes) {
        return nil;
    }
    while (len > 0 && buf[len - 1] == '\0') {
        len--;
    }
    if (len == 0) {
        return nil;
    }

    NSMutableArray<NSString *> *components = [NSMutableArray array];
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\0') {
            pos++;
        }
        size_t clen = pos - start;
        if (clen == 0) {
            return nil; /* Reject empty interior components ("//"). */
        }
        NSString *comp = [[NSString alloc] initWithBytes:buf + start
                                                  length:clen
                                                encoding:NSUTF8StringEncoding];
        if (!comp.length || [comp isEqualToString:@"."] ||
            [comp isEqualToString:@".."] ||
            [comp containsString:@"/"] ||
            [comp containsString:@"\\"]) {
            return nil;
        }
        [components addObject:comp];
        if (pos < len && buf[pos] == '\0') {
            pos++;
            if (pos == len) {
                return nil;
            }
        }
    }

    if (components.count < 2 || ![components[0] isEqualToString:@"root"]) {
        return nil;
    }
    if ([components[1] isEqualToString:@"drive"]) {
        if (components.count < 4 || components[2].length != 1) {
            return nil;
        }
        unichar drv = [components[2] characterAtIndex:0];
        if (!((drv >= 'A' && drv <= 'Z') || (drv >= 'a' && drv <= 'z'))) {
            return nil;
        }
    }
    return components;
}

static NSData *VIMEncodeCPNameFromComponents(NSArray<NSString *> *components, BOOL withTrailingNul)
{
    NSMutableData *out = [NSMutableData data];
    for (NSUInteger i = 0; i < components.count; i++) {
        NSString *nfc = [components[i] precomposedStringWithCanonicalMapping];
        NSData *utf8 = [nfc dataUsingEncoding:NSUTF8StringEncoding];
        if (!utf8.length) {
            return [NSData data];
        }
        if (i > 0) {
            uint8_t nul = 0;
            [out appendBytes:&nul length:1u];
        }
        [out appendData:utf8];
    }
    if (withTrailingNul) {
        uint8_t nul = 0;
        [out appendBytes:&nul length:1u];
    }
    return out;
}

static NSData *VIMBuildHgfsFileRequest(uint32_t reqID, uint32_t op, NSData *payload)
{
    NSMutableData *pkt = [NSMutableData dataWithCapacity:8u + payload.length];
    VIMAppendLE32(pkt, reqID);
    VIMAppendLE32(pkt, op);
    if (payload.length > 0) {
        [pkt appendData:payload];
    }
    return pkt;
}

static void VIMAppendHgfsFileNameV3(NSMutableData *dst,
                                    NSArray<NSString *> *cpComponents,
                                    uint32_t caseType)
{
    NSData *cpBytes = VIMEncodeCPNameFromComponents(cpComponents, NO);
    VIMAppendLE32(dst, (uint32_t)cpBytes.length);
    VIMAppendLE32(dst, 0u);        /* flags */
    VIMAppendLE32(dst, caseType);
    VIMAppendLE32(dst, 0u);        /* fid */
    [dst appendData:cpBytes];
    uint8_t nul = 0;
    [dst appendBytes:&nul length:1u];
}

static NSData *VIMBuildHgfsCreateDirV3(uint32_t reqID,
                                       NSArray<NSString *> *cpComponents,
                                       uint32_t caseType)
{
    NSMutableData *body = [NSMutableData dataWithCapacity:64u];
    uint64_t mask = kVIMHgfsCreateDirValidOwnerPerms |
                    kVIMHgfsCreateDirValidGroupPerms |
                    kVIMHgfsCreateDirValidOtherPerms |
                    kVIMHgfsCreateDirValidFileName;
    VIMAppendLE64(body, mask);
    uint8_t perms[4] = { 0u, 7u, 5u, 5u };
    [body appendBytes:perms length:sizeof(perms)];
    VIMAppendLE64(body, 0ULL); /* file_attr */
    VIMAppendHgfsFileNameV3(body, cpComponents, caseType);
    return VIMBuildHgfsFileRequest(reqID, kVIMHgfsOpCreateDirV3, body);
}

static NSData *VIMBuildHgfsOpenWriteV3(uint32_t reqID,
                                       NSArray<NSString *> *cpComponents,
                                       uint32_t caseType,
                                       uint64_t fileSize)
{
    NSMutableData *body = [NSMutableData dataWithCapacity:96u];
    uint64_t mask = kVIMHgfsOpenValidMode | kVIMHgfsOpenValidFlags |
                    kVIMHgfsOpenValidOwnerPerms | kVIMHgfsOpenValidFileName;
    VIMAppendLE64(body, mask);
    VIMAppendLE32(body, kVIMHgfsOpenModeWriteOnly);
    VIMAppendLE32(body, kVIMHgfsOpenCreateEmpty);
    uint8_t perms[4] = { 0u, 6u, 4u, 4u };
    [body appendBytes:perms length:sizeof(perms)];
    VIMAppendLE64(body, 0ULL); /* attr */
    VIMAppendLE64(body, fileSize);
    VIMAppendLE32(body, 0u);   /* desired_access */
    VIMAppendLE32(body, 0u);   /* share_access */
    VIMAppendLE32(body, 0u);   /* desired_lock */
    VIMAppendLE64(body, 0ULL); /* reserved1 */
    VIMAppendLE64(body, 0ULL); /* reserved2 */
    VIMAppendHgfsFileNameV3(body, cpComponents, caseType);
    return VIMBuildHgfsFileRequest(reqID, kVIMHgfsOpOpenV3, body);
}

static NSData *VIMBuildHgfsWriteV3(uint32_t reqID,
                                   uint32_t fileHandle,
                                   uint64_t offset,
                                   const uint8_t *bytes,
                                   uint32_t length)
{
    NSMutableData *body = [NSMutableData dataWithCapacity:25u + length];
    VIMAppendLE32(body, fileHandle);
    uint8_t flags = 0u;
    [body appendBytes:&flags length:1u];
    VIMAppendLE64(body, offset);
    VIMAppendLE32(body, length);
    VIMAppendLE64(body, 0ULL); /* reserved */
    if (length > 0 && bytes != NULL) {
        [body appendBytes:bytes length:length];
    }
    return VIMBuildHgfsFileRequest(reqID, kVIMHgfsOpWriteV3, body);
}

static NSData *VIMBuildHgfsCloseV3(uint32_t reqID, uint32_t fileHandle)
{
    NSMutableData *body = [NSMutableData dataWithCapacity:12u];
    VIMAppendLE32(body, fileHandle);
    VIMAppendLE64(body, 0ULL);
    return VIMBuildHgfsFileRequest(reqID, kVIMHgfsOpCloseV3, body);
}

static NSData *VIMBuildHgfsDeleteV3(uint32_t reqID,
                                    BOOL isDir,
                                    NSArray<NSString *> *cpComponents,
                                    uint32_t caseType)
{
    NSMutableData *body = [NSMutableData dataWithCapacity:48u];
    VIMAppendLE64(body, 0ULL); /* hints */
    VIMAppendLE64(body, 0ULL); /* reserved */
    VIMAppendHgfsFileNameV3(body, cpComponents, caseType);
    return VIMBuildHgfsFileRequest(reqID,
                                   isDir ? kVIMHgfsOpDeleteDirV3 : kVIMHgfsOpDeleteFileV3,
                                   body);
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

@interface VIMTCLORawRequest : NSObject
@property(nonatomic, copy) NSData *payload;
@property(nonatomic, copy) void (^completion)(NSData * _Nullable reply, NSError * _Nullable error);
@property(nonatomic, nullable) dispatch_source_t timeoutTimer;
@end

@implementation VIMTCLORawRequest
@end

@interface VIMTCLOChannel : NSObject
@property(nonatomic) uint32_t channelID;
@property(nonatomic) BOOL resetSent;
@property(nonatomic) BOOL identified;
@property(nonatomic) int64_t identifiedAtUs;
@property(nonatomic, copy) NSString *app;
@property(nonatomic) BOOL lastWasTopo;
@property(nonatomic) uint64_t resolutionGeneration;
@property(nonatomic) int64_t resolutionReplyDeadlineUs;
@property(nonatomic) BOOL awaitingResolutionReset;
@property(nonatomic) BOOL lastWasCpPoll;
@property(nonatomic) BOOL lastWasHGFS;
@property(nonatomic) uint32_t lastHGFSReqSeq;
@property(nonatomic) BOOL lastWasDisplayScaling;
@property(nonatomic) uint32_t lastDisplayScalingPercent;
@property(nonatomic) NSMutableArray<NSData *> *queue;
@property(nonatomic, nullable) VIMTCLORawRequest *inflightRaw;
@property(nonatomic) NSMutableArray<VIMTCLORawRequest *> *rawQueue;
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
    _rawQueue = [NSMutableArray array];
    return self;
}
@end

@interface VIMV4TransportState : NSObject
@property(nonatomic, copy) NSString *prefix;
@property(nonatomic) uint32_t msgType;
@property(nonatomic) BOOL ready;
@property(nonatomic) uint32_t caps;
@property(nonatomic) uint32_t sessionID;
@property(nonatomic, nullable) NSMutableData *txBuf;
@property(nonatomic) uint32_t txTotal;
@property(nonatomic) uint32_t txOffset;
@property(nonatomic) uint32_t txSession;
@property(nonatomic) uint32_t txCmd;
@property(nonatomic) uint32_t txP1;
@property(nonatomic) uint32_t txP2;
@property(nonatomic) uint32_t txP3;
@property(nonatomic) uint32_t txP4;
@property(nonatomic, nullable) NSMutableData *rxBuf;
@property(nonatomic) uint32_t rxTotal;
@property(nonatomic) uint32_t rxOffset;
@property(nonatomic) uint32_t rxSession;
@property(nonatomic) uint32_t rxCmd;
@end

@implementation VIMV4TransportState
- (instancetype)initWithPrefix:(NSString *)prefix msgType:(uint32_t)msgType
{
    if (!(self = [super init])) {
        return nil;
    }
    _prefix = [prefix copy];
    _msgType = msgType;
    return self;
}

- (void)reset
{
    _ready = NO;
    _caps = 0;
    _txBuf = nil;
    _txTotal = 0;
    _txOffset = 0;
    _txSession = 0;
    _txCmd = 0;
    _txP1 = 0;
    _txP2 = 0;
    _txP3 = 0;
    _txP4 = 0;
    _rxBuf = nil;
    _rxTotal = 0;
    _rxOffset = 0;
    _rxSession = 0;
    _rxCmd = 0;
}
@end

@interface VIMStageEntry : NSObject
@property(nonatomic) BOOL isDirectory;
@property(nonatomic, copy) NSArray<NSString *> *relComponents;
@property(nonatomic, copy) NSString *hostPath;
@property(nonatomic) uint64_t fileSize;
@end

@implementation VIMStageEntry
@end

@interface VIMStageManifest : NSObject
@property(nonatomic, copy) NSArray<NSString *> *topRelNames;
@property(nonatomic, copy) NSArray<NSString *> *topHostPaths;
@property(nonatomic, copy) NSArray<VIMStageEntry *> *entries;
@property(nonatomic) uint64_t totalBytes;
@end

@implementation VIMStageManifest
@end

@interface VIMFileTransferProgress ()
@property(nonatomic, readwrite) VIMFileTransferPhase phase;
@property(nonatomic, readwrite) BOOL isDragAndDrop;
@property(nonatomic, readwrite, copy) NSString *currentItemName;
@property(nonatomic, readwrite) NSUInteger completedFiles;
@property(nonatomic, readwrite) NSUInteger totalFiles;
@property(nonatomic, readwrite) uint64_t bytesTransferred;
@property(nonatomic, readwrite) uint64_t totalBytes;
@property(nonatomic, readwrite) double bytesPerSecond;
@end

@implementation VIMFileTransferProgress
- (id)copyWithZone:(NSZone *)zone
{
    VIMFileTransferProgress *copy = [[VIMFileTransferProgress allocWithZone:zone] init];
    copy.phase = self.phase;
    copy.isDragAndDrop = self.isDragAndDrop;
    copy.currentItemName = self.currentItemName;
    copy.completedFiles = self.completedFiles;
    copy.totalFiles = self.totalFiles;
    copy.bytesTransferred = self.bytesTransferred;
    copy.totalBytes = self.totalBytes;
    copy.bytesPerSecond = self.bytesPerSecond;
    return copy;
}
@end

@interface VIMHGFSStageTransfer : NSObject
@property(nonatomic) BOOL isDnD;
@property(nonatomic) uint32_t sessionID;
@property(nonatomic) uint32_t hgfsChannelID;
@property(nonatomic) uint64_t dndInstanceID;
@property(nonatomic, copy) NSArray<NSString *> *stagingComponents;
@property(nonatomic, copy) NSData *stagingDirCPData;
@property(nonatomic) uint32_t caseType;
@property(nonatomic) VIMStageManifest *manifest;
@property(nonatomic) NSUInteger entryIndex;
@property(nonatomic) NSUInteger totalFiles;
@property(nonatomic) NSUInteger completedFiles;
@property(nonatomic, copy) NSString *currentItemName;
@property(nonatomic) uint32_t reqSeq;
@property(nonatomic) uint32_t minReqSeq;
@property(nonatomic) uint32_t pendingOp;
@property(nonatomic) uint32_t currentHandle;
@property(nonatomic) int currentFD;
@property(nonatomic) uint64_t fileOffset;
@property(nonatomic) uint64_t lastChunkLen;
@property(nonatomic) uint64_t bytesCommitted;
@property(nonatomic) int64_t startTimeUs;
@property(nonatomic) int64_t lastProgressEmitUs;
@property(nonatomic) BOOL inFlight;
@property(nonatomic) BOOL suppressCompletionReply;
@property(nonatomic) BOOL aborting;
@property(nonatomic) BOOL canceledByUser;
@property(nonatomic) BOOL failed;
@property(nonatomic) int64_t lastActivityUs;
@property(nonatomic) NSMutableArray<VIMStageEntry *> *createdStack;
@property(nonatomic) NSUInteger cleanupIndex;
@end

@implementation VIMHGFSStageTransfer
- (instancetype)init
{
    if (!(self = [super init])) {
        return nil;
    }
    _currentHandle = kVIMHgfsInvalidHandle;
    _currentFD = -1;
    _createdStack = [NSMutableArray array];
    return self;
}

- (void)closeHostFD
{
    if (_currentFD >= 0) {
        close(_currentFD);
        _currentFD = -1;
    }
}

- (void)dealloc
{
    [self closeHostFD];
}
@end

static NSArray<NSURL *> *VIMFilterSafeTopLevelFileURLs(NSArray<NSURL *> *urls)
{
    if (!urls.count) {
        return @[];
    }
    NSMutableArray<NSURL *> *valid = [NSMutableArray arrayWithCapacity:urls.count];
    for (id obj in urls) {
        if (![obj isKindOfClass:NSURL.class]) {
            continue;
        }
        NSURL *url = obj;
        if (!url.isFileURL) {
            continue;
        }
        const char *cpath = url.fileSystemRepresentation;
        if (!cpath || cpath[0] == '\0') {
            continue;
        }
        struct stat st;
        if (lstat(cpath, &st) != 0) {
            continue;
        }
        if (S_ISLNK(st.st_mode) || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))) {
            continue;
        }
        NSString *name = [url.lastPathComponent precomposedStringWithCanonicalMapping];
        if (!VIMIsSafeFileNameComponent(name)) {
            continue;
        }
        [valid addObject:url];
    }
    return valid;
}

static NSString *VIMUniqueTopName(NSString *baseName, NSMutableSet<NSString *> *usedLower)
{
    if (![usedLower containsObject:baseName.lowercaseString]) {
        [usedLower addObject:baseName.lowercaseString];
        return baseName;
    }
    NSString *stem = baseName.stringByDeletingPathExtension;
    NSString *ext = baseName.pathExtension;
    for (NSUInteger idx = 2; idx < 10000; idx++) {
        NSString *candidate = ext.length
            ? [NSString stringWithFormat:@"%@ (%lu).%@", stem, (unsigned long)idx, ext]
            : [NSString stringWithFormat:@"%@ (%lu)", baseName, (unsigned long)idx];
        if (![usedLower containsObject:candidate.lowercaseString] &&
            VIMIsSafeFileNameComponent(candidate)) {
            [usedLower addObject:candidate.lowercaseString];
            return candidate;
        }
    }
    return baseName;
}

static BOOL VIMWalkSafeDirectory(int dirFD,
                                 NSString *dirPath,
                                 NSArray<NSString *> *relPrefix,
                                 NSUInteger depth,
                                 NSMutableSet<NSString *> *visitedInodes,
                                 NSMutableArray<VIMStageEntry *> *entries,
                                 uint64_t *totalBytes)
{
    if (depth > kVIMMaxStageDepth || entries.count >= kVIMMaxStageFiles) {
        close(dirFD);
        return NO;
    }

    DIR *dir = fdopendir(dirFD);
    if (!dir) {
        close(dirFD);
        return NO;
    }

    struct dirent *de = NULL;
    NSMutableArray<NSString *> *childNames = [NSMutableArray array];
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        NSString *rawName = @(de->d_name);
        if (!rawName.length) {
            continue;
        }
        [childNames addObject:rawName];
    }
    [childNames sortUsingSelector:@selector(localizedStandardCompare:)];

    for (NSString *rawName in childNames) {
        if (entries.count >= kVIMMaxStageFiles) {
            closedir(dir);
            return NO;
        }
        NSString *nfcName = [rawName precomposedStringWithCanonicalMapping];
        if (!VIMIsSafeFileNameComponent(nfcName)) {
            continue;
        }
        const char *cName = rawName.fileSystemRepresentation;
        struct stat st;
        if (fstatat(dirFD, cName, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            continue; /* Never follow symlinks inside dragged/copied directories. */
        }

        NSString *inoKey = [NSString stringWithFormat:@"%llu:%llu",
                                                      (unsigned long long)st.st_dev,
                                                      (unsigned long long)st.st_ino];
        NSString *childPath = [dirPath stringByAppendingPathComponent:rawName];
        NSArray<NSString *> *childRel = [relPrefix arrayByAddingObject:nfcName];

        if (S_ISREG(st.st_mode)) {
            uint64_t sz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
            if (*totalBytes + sz > kVIMMaxStageTotalBytes) {
                closedir(dir);
                return NO;
            }
            *totalBytes += sz;
            VIMStageEntry *e = [VIMStageEntry new];
            e.isDirectory = NO;
            e.relComponents = childRel;
            e.hostPath = childPath;
            e.fileSize = sz;
            [entries addObject:e];
        } else if (S_ISDIR(st.st_mode)) {
            if ([visitedInodes containsObject:inoKey]) {
                continue;
            }
            [visitedInodes addObject:inoKey];
            int subFD = openat(dirFD, cName, O_RDONLY | O_NOFOLLOW | O_DIRECTORY);
            if (subFD < 0) {
                continue;
            }
            VIMStageEntry *dirEntry = [VIMStageEntry new];
            dirEntry.isDirectory = YES;
            dirEntry.relComponents = childRel;
            dirEntry.hostPath = childPath;
            [entries addObject:dirEntry];
            if (!VIMWalkSafeDirectory(subFD, childPath, childRel, depth + 1u,
                                      visitedInodes, entries, totalBytes)) {
                closedir(dir);
                return NO;
            }
        }
    }

    closedir(dir);
    return YES;
}

static VIMStageManifest * _Nullable VIMBuildStageManifestFromURLs(NSArray<NSURL *> *urls)
{
    NSArray<NSURL *> *roots = VIMFilterSafeTopLevelFileURLs(urls);
    if (!roots.count) {
        return nil;
    }

    NSMutableArray<NSString *> *topRelNames = [NSMutableArray array];
    NSMutableArray<NSString *> *topHostPaths = [NSMutableArray array];
    NSMutableArray<VIMStageEntry *> *entries = [NSMutableArray array];
    NSMutableSet<NSString *> *usedLower = [NSMutableSet set];
    NSMutableSet<NSString *> *visitedInodes = [NSMutableSet set];
    uint64_t totalBytes = 0;

    for (NSURL *url in roots) {
        if (entries.count >= kVIMMaxStageFiles) {
            return nil;
        }
        const char *cpath = url.fileSystemRepresentation;
        struct stat st;
        if (!cpath || lstat(cpath, &st) != 0 || S_ISLNK(st.st_mode)) {
            continue;
        }
        NSString *hostPath = @(cpath);
        NSString *topName = VIMUniqueTopName([url.lastPathComponent precomposedStringWithCanonicalMapping],
                                             usedLower);
        if (!VIMIsSafeFileNameComponent(topName)) {
            continue;
        }
        if (S_ISREG(st.st_mode)) {
            uint64_t sz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
            if (totalBytes + sz > kVIMMaxStageTotalBytes) {
                return nil;
            }
            totalBytes += sz;
            [topRelNames addObject:topName];
            [topHostPaths addObject:hostPath];
            VIMStageEntry *e = [VIMStageEntry new];
            e.isDirectory = NO;
            e.relComponents = @[topName];
            e.hostPath = hostPath;
            e.fileSize = sz;
            [entries addObject:e];
        } else if (S_ISDIR(st.st_mode)) {
            NSString *inoKey = [NSString stringWithFormat:@"%llu:%llu",
                                                          (unsigned long long)st.st_dev,
                                                          (unsigned long long)st.st_ino];
            if ([visitedInodes containsObject:inoKey]) {
                continue;
            }
            [visitedInodes addObject:inoKey];
            int rootFD = open(cpath, O_RDONLY | O_NOFOLLOW | O_DIRECTORY);
            if (rootFD < 0) {
                continue;
            }
            [topRelNames addObject:topName];
            [topHostPaths addObject:hostPath];
            VIMStageEntry *dirEntry = [VIMStageEntry new];
            dirEntry.isDirectory = YES;
            dirEntry.relComponents = @[topName];
            dirEntry.hostPath = hostPath;
            [entries addObject:dirEntry];
            if (!VIMWalkSafeDirectory(rootFD, hostPath, @[topName], 1u,
                                      visitedInodes, entries, &totalBytes)) {
                return nil;
            }
        }
    }

    if (!entries.count) {
        return nil;
    }
    VIMStageManifest *manifest = [VIMStageManifest new];
    manifest.topRelNames = topRelNames;
    manifest.topHostPaths = topHostPaths;
    manifest.entries = entries;
    manifest.totalBytes = totalBytes;
    return manifest;
}

typedef NS_ENUM(uint8_t, VIMResolutionKind) {
    VIMResolutionIdle, VIMResolutionAutoFit, VIMResolutionHzNudge, VIMResolutionHzRestore
};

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
    BOOL _dragAndDropEnabled;
    BOOL _dndReadySnapshot;
    BOOL _dndActiveSnapshot;
    BOOL _autoFitEnabled;
    BOOL _resolutionRequestsEnabled;
    BOOL _guestResolutionCapableSnapshot;
    BOOL _autoDisplayScalingEnabled;
    BOOL _guestSupportsLiveDisplayScaling;
    uint32_t _lastAppliedDisplayScalePercent;
    uint32_t _hostRefreshHz;
    CGSize _guestScreenSize;
    NSMutableDictionary<NSString *, NSString *> *_guestInfoDict;
    NSArray<NSString *> *_guestIPAddresses;
    NSArray<NSString *> *_identifiedTCLOApps;
    NSArray<NSDictionary<NSString *, NSString *> *> *_vixGuestProcesses;
    NSString *_vixGuestProcessesTimestamp;
    NSString *_vixInteractiveUser;
    BOOL _vixQueryInFlight;

    /* TCLO & resolution state (accessed exclusively on _queue) */
    NSMutableDictionary<NSNumber *, VIMTCLOChannel *> *_tcloChannels;
    NSMutableArray<NSData *> *_globalTcloPending;
    NSString *_resServerApp;
    BOOL _guestCanDisplayTopology;
    BOOL _guestCanResolutionSet;
    // The final target survives dispatch and TCLO success until SVGA confirms it.
    VIMResolutionKind _resolutionKind;
    uint64_t _resolutionGeneration;
    int64_t _resolutionDeadlineUs;
    uint32_t _targetWidth;
    uint32_t _targetHeight;
    BOOL _pendingResActive;
    BOOL _pendingResFallback;
    BOOL _waitingForVmusr;
    uint32_t _pendingResNudgeW;
    int64_t _pendingResNudgeUntilUs;
    uint8_t _pendingResRetryLeft;
    uint32_t _resolutionSeq;

    /* CopyPaste V4 + DnD V4 + File Staging + Legacy V1 Clipboard state (on _queue) */
    VIMV4TransportState *_cpTransport;
    VIMV4TransportState *_dndTransport;
    BOOL _cpPollInflight;
    int64_t _cpPollSentUs;
    BOOL _syncRequestedBeforeReady;
    NSInteger _lastSyncedChangeCount;

    uint64_t _lastH2GTextHash;
    uint32_t _lastH2GTextLen;
    uint64_t _lastH2GPngHash;
    uint32_t _lastH2GPngLen;

    NSInteger _lastV1SyncedChangeCount;
    NSData *_pendingV1H2GData;

    uint32_t _cpLastFileSessionID;
    VIMStageManifest *_cpLastFileManifest;

    BOOL _dndDragActive;
    BOOL _dndDragBeginAcked;
    BOOL _dndDropPending;
    BOOL _dndWaitingGetFilesDone;
    CGPoint _dndLastPoint;
    CGPoint _dndPendingDropPoint;
    uint32_t _dndFeedback;
    VIMStageManifest *_dndManifest;
    uint64_t _dndActiveInstanceID;
    uint64_t _dndDragInstanceCounter;

    BOOL _hgfsDndCapable;
    BOOL _hgfsToolboxCapable;
    VIMHGFSStageTransfer *_activeTransfer;
    uint32_t _hgfsNextReqSeq;

    uint32_t _desiredScalePercent;
    uint32_t _desiredScaleForW;
    uint32_t _desiredScaleForH;
    BOOL _desiredScaleLiveReset;
    BOOL _waitingForModeBeforeScale;
    BOOL _guestDisplayScalingUnsupported;
    uint64_t _scaleSyncGen;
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
    _dragAndDropEnabled = YES;
    _autoFitEnabled = YES;
    _resolutionRequestsEnabled = YES;
    _lastSyncedChangeCount = -1;
    _lastV1SyncedChangeCount = -1;

    const char *dbgEnv = getenv("VMPORT_DEBUG");
    _debugEnabled = (dbgEnv && strcmp(dbgEnv, "1") == 0);
    const char *cpEnv = getenv("VMPORT_COPYPASTE");
    if (cpEnv && strcmp(cpEnv, "0") == 0) {
        _clipboardSyncEnabled = NO;
    }
    const char *dndEnv = getenv("VMPORT_DND");
    if (dndEnv && strcmp(dndEnv, "0") == 0) {
        _dragAndDropEnabled = NO;
    }
    _cpTransport = [[VIMV4TransportState alloc] initWithPrefix:@(kVMPortCPCmdPrefix)
                                                       msgType:kDnDCPMsgTypeCP];
    _dndTransport = [[VIMV4TransportState alloc] initWithPrefix:@(kVMPortDnDCmdPrefix)
                                                        msgType:kDnDCPMsgTypeDND];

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
    _identifiedTCLOApps = @[];
    _vixGuestProcesses = @[];
    _vixGuestProcessesTimestamp = @"";
    _vixInteractiveUser = @"";
    _tcloChannels = [NSMutableDictionary dictionary];
    _globalTcloPending = [NSMutableArray array];
    _resServerApp = @"";
    _rxBuffer = [NSMutableData data];
    _txBuffer = [NSMutableData data];

    _queue = dispatch_queue_create("com.aotianneo.chimeravm.vmtools",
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

- (void)notifyDisplayReset
{
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        VIMVMwareToolsController *tools = weakSelf;
        void (^callback)(void) = tools.onDisplayReset;
        if (tools.connected && callback) callback();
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
        [self notifyDisplayReset];
        if (self.clipboardSyncEnabled && _pendingV1H2GData.length > 0) {
            [self sendWireOpOnQueue:VIM_VMPORT_CLIP_V1_H2G
                                seq:0
                              bytes:_pendingV1H2GData.bytes
                             length:_pendingV1H2GData.length];
            _pendingV1H2GData = nil;
        }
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
    if (_pendingResNudgeW && [self resolutionTimeUs] <= _pendingResNudgeUntilUs) {
        nudgeW = _pendingResNudgeW;
        nudgeH = _targetHeight;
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

- (void)resetActiveDnDStateOnQueue
{
    _dndDragActive = NO;
    _dndDragBeginAcked = NO;
    _dndDropPending = NO;
    _dndWaitingGetFilesDone = NO;
    _dndManifest = nil;
    os_unfair_lock_lock(&_propLock);
    _dndActiveSnapshot = NO;
    os_unfair_lock_unlock(&_propLock);
}

- (void)cancelActiveTransferOnQueue:(BOOL)onlyDnD
{
    VIMHGFSStageTransfer *tx = _activeTransfer;
    if (!tx) {
        return;
    }
    if (onlyDnD && !tx.isDnD) {
        return;
    }
    if (!onlyDnD && tx.isDnD) {
        return;
    }
    if (_tcloChannels[@(tx.hgfsChannelID)] != nil) {
        VIMV4TransportState *t = tx.isDnD ? _dndTransport : _cpTransport;
        if (!t.ready) {
            tx.suppressCompletionReply = YES;
        }
        [self failActiveTransferOnQueue:@"Transfer canceled."];
    } else {
        [self finishActiveTransferOnQueueSuccess:NO];
    }
}

- (void)cpV4ResetOnQueue
{
    [_cpTransport reset];
    _cpPollInflight = NO;
    _cpPollSentUs = 0;
    _cpLastFileSessionID = 0;
    _cpLastFileManifest = nil;
    [self cancelActiveTransferOnQueue:NO];
}

- (void)dndV4ResetOnQueue
{
    [_dndTransport reset];
    _dndLastPoint = CGPointZero;
    _dndPendingDropPoint = CGPointZero;
    _dndFeedback = kDnDDropEffectNone;
    [self resetActiveDnDStateOnQueue];
    [self cancelActiveTransferOnQueue:YES];
}

- (void)resetRuntimeStateOnQueue
{
    for (VIMTCLOChannel *ch in _tcloChannels.allValues) {
        [self failRawRequestsOnChannelOnQueue:ch reason:@"VMware Tools peer disconnected."];
    }
    [_tcloChannels removeAllObjects];
    [_globalTcloPending removeAllObjects];
    [self refreshIdentifiedTCLOAppsSnapshotOnQueue];

    _resServerApp = @"";
    _guestCanDisplayTopology = NO;
    _guestCanResolutionSet = NO;
    [self refreshGuestResolutionCapableOnQueue];
    _hgfsDndCapable = NO;
    _hgfsToolboxCapable = NO;
    [self finishResolutionOnQueue];
    _waitingForModeBeforeScale = NO;
    _guestDisplayScalingUnsupported = NO;
    _scaleSyncGen++;
    os_unfair_lock_lock(&_propLock);
    _guestScreenSize = CGSizeZero;
    [_guestInfoDict removeObjectForKey:@"guestinfo.qemu.resolution"];
    _lastAppliedDisplayScalePercent = 0;
    os_unfair_lock_unlock(&_propLock);

    _lastH2GTextHash = 0;
    _lastH2GTextLen = 0;
    _lastH2GPngHash = 0;
    _lastH2GPngLen = 0;
    os_unfair_lock_lock(&_propLock);
    _dndReadySnapshot = NO;
    os_unfair_lock_unlock(&_propLock);
    [self cpV4ResetOnQueue];
    [self dndV4ResetOnQueue];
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
        [_guestInfoDict removeAllObjects];
        _guestIPAddresses = @[];
        os_unfair_lock_unlock(&_propLock);
        [self sendStateSyncOnQueue];
        [self notifyDisplayReset];
        if (self.clipboardSyncEnabled && _pendingV1H2GData.length > 0) {
            [self sendWireOpOnQueue:VIM_VMPORT_CLIP_V1_H2G
                                seq:0
                              bytes:_pendingV1H2GData.bytes
                             length:_pendingV1H2GData.length];
            _pendingV1H2GData = nil;
        }
        [self notifyStateChanged];
        break;

    case VIM_VMPORT_SVGA_EVENT:
        if (payload.length >= sizeof(VimVmportSvgaEvent)) {
            VimVmportSvgaEvent ev;
            memcpy(&ev, payload.bytes, sizeof(ev));
            [self handleSVGAEventOnQueue:ev];
        }
        break;

    case VIM_VMPORT_CLIP_V1_G2H:
        if (self.clipboardSyncEnabled && payload.length > 0) {
            uint32_t capped = (uint32_t)MIN(payload.length, (NSUInteger)VIM_VMPORT_CLIP_V1_MAX_LEN);
            [self publishGuestClipboardOnQueueText:payload.bytes
                                           textLen:capped
                                               png:NULL
                                            pngLen:0];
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
            // An older frame can match a new, unsent target when the user
            // drags back to the original size. Only confirm dispatched work.
            if (!_pendingResActive && _resolutionKind != VIMResolutionIdle &&
                _resolutionKind != VIMResolutionHzNudge &&
                ev.width == _targetWidth && ev.height == _targetHeight) {
                BOOL clearNudge = _pendingResNudgeW != 0;
                [self finishResolutionOnQueue];
                if (clearNudge) [self sendStateSyncOnQueue];
            }
            if (_desiredScalePercent >= 100 && !_guestDisplayScalingUnsupported &&
                _resolutionKind == VIMResolutionIdle &&
                (_waitingForModeBeforeScale ||
                 (ev.width == _desiredScaleForW &&
                  ev.height == _desiredScaleForH &&
                  self.lastAppliedDisplayScalePercent != _desiredScalePercent))) {
                _waitingForModeBeforeScale = NO;
                [self scheduleDisplayScalingSettleOnQueueMs:200];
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

    /* Binary CopyPaste V4 / DnD V4 RPCI transport. */
    if (len > kVMPortCPCmdPrefixLen &&
        memcmp(buf, kVMPortCPCmdPrefix, kVMPortCPCmdPrefixLen) == 0) {
        [self handleCopyPasteV4RxOnQueue:buf + kVMPortCPCmdPrefixLen
                                  length:len - kVMPortCPCmdPrefixLen];
        return [self rpciStringReply:@"1 "];
    }
    if (len > kVMPortDnDCmdPrefixLen &&
        memcmp(buf, kVMPortDnDCmdPrefix, kVMPortDnDCmdPrefixLen) == 0) {
        [self handleDnDV4RxOnQueue:buf + kVMPortDnDCmdPrefixLen
                            length:len - kVMPortDnDCmdPrefixLen];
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
        BOOL active = (_dndDragActive || (_activeTransfer && _activeTransfer.isDnD));
        reply = [self rpciStringReply:active ? @"1 1" : @"1 0"];
    } else if (strncmp(reqCStr, "tools.capability.hgfs_server ", 29) == 0) {
        char srv[32] = { 0 };
        unsigned int val = 0;
        if (sscanf(reqCStr + 29, "%31s %u", srv, &val) == 2) {
            if (strcmp(srv, "toolbox-dnd") == 0) {
                _hgfsDndCapable = (val != 0);
            } else if (strcmp(srv, "toolbox") == 0) {
                _hgfsToolboxCapable = (val != 0);
            }
        }
        reply = [self rpciStringReply:@"1 "];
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
            [self refreshGuestResolutionCapableOnQueue];
        }
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "tools.capability.display_topology_set ", 38) == 0) {
        unsigned int val = 0;
        if (sscanf(reqCStr + 38, "%u", &val) == 1) {
            _guestCanDisplayTopology = (val >= 2);
            [self refreshGuestResolutionCapableOnQueue];
        }
        reply = [self rpciStringReply:@"1 "];
    } else if (strncmp(reqCStr, "tools.capability.resolution_set ", 32) == 0) {
        unsigned int val = 0;
        if (sscanf(reqCStr + 32, "%u", &val) == 1) {
            _guestCanResolutionSet = (val != 0);
            [self refreshGuestResolutionCapableOnQueue];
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

- (void)refreshGuestResolutionCapableOnQueue
{
    BOOL capable = (_guestCanDisplayTopology || _guestCanResolutionSet || _resServerApp.length > 0);
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_guestResolutionCapableSnapshot != capable);
    _guestResolutionCapableSnapshot = capable;
    os_unfair_lock_unlock(&_propLock);
    if (changed) {
        [self notifyStateChanged];
    }
}

- (void)refreshIdentifiedTCLOAppsSnapshotOnQueue
{
    NSMutableOrderedSet<NSString *> *apps = [NSMutableOrderedSet orderedSet];
    for (VIMTCLOChannel *ch in _tcloChannels.allValues) {
        if (ch.identified && ch.app.length > 0) {
            [apps addObject:ch.app];
        }
    }
    NSArray<NSString *> *snapshot = apps.array;
    BOOL changed = NO;
    os_unfair_lock_lock(&_propLock);
    if (![_identifiedTCLOApps isEqualToArray:snapshot]) {
        _identifiedTCLOApps = [snapshot copy];
        changed = YES;
    }
    os_unfair_lock_unlock(&_propLock);
    if (changed) {
        [self notifyStateChanged];
    }
}

- (void)completeRawRequestOnQueue:(VIMTCLORawRequest *)req
                            reply:(nullable NSData *)reply
                            error:(nullable NSError *)error
{
    if (!req) {
        return;
    }
    if (req.timeoutTimer) {
        dispatch_source_cancel(req.timeoutTimer);
        req.timeoutTimer = nil;
    }
    void (^cb)(NSData *, NSError *) = req.completion;
    req.completion = nil;
    if (cb) {
        dispatch_async(dispatch_get_main_queue(), ^{
            cb(reply, error);
        });
    }
}

- (void)failRawRequestsOnChannelOnQueue:(VIMTCLOChannel *)ch reason:(NSString *)reason
{
    if (!ch) {
        return;
    }
    NSError *err = VIMVMwareToolsError(ECONNRESET, reason ?: @"TCLO channel closed.");
    if (ch.inflightRaw) {
        VIMTCLORawRequest *req = ch.inflightRaw;
        ch.inflightRaw = nil;
        [self completeRawRequestOnQueue:req reply:nil error:err];
    }
    if (ch.rawQueue.count > 0) {
        NSArray<VIMTCLORawRequest *> *pending = [ch.rawQueue copy];
        [ch.rawQueue removeAllObjects];
        for (VIMTCLORawRequest *req in pending) {
            [self completeRawRequestOnQueue:req reply:nil error:err];
        }
    }
}

- (NSArray<NSString *> *)identifiedTCLOApps
{
    os_unfair_lock_lock(&_propLock);
    NSArray<NSString *> *copy = [_identifiedTCLOApps copy];
    os_unfair_lock_unlock(&_propLock);
    return copy ?: @[];
}

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint16_t messageVersion;
    uint32_t totalMessageLength;
    uint32_t headerLength;
    uint32_t bodyLength;
    uint32_t credentialLength;
    uint8_t  commonFlags;
} VIMVixMsgHeader;

typedef struct {
    VIMVixMsgHeader commonHeader;
    uint32_t opCode;
    uint32_t requestFlags;
    uint32_t timeOut;
    uint64_t cookie;
    uint32_t clientHandleId;
    uint32_t userCredentialType;
} VIMVixCommandRequestHeader;

typedef struct {
    uint32_t nameLength;
    uint32_t passwordLength;
} VIMVixCommandNamePassword;
#pragma pack(pop)

static NSString *VIMUnescapeVixXML(NSString *s)
{
    if (!s.length || [s rangeOfString:@"&"].location == NSNotFound) {
        return s ?: @"";
    }
    NSMutableString *m = [s mutableCopy];
    [m replaceOccurrencesOfString:@"&quot;" withString:@"\"" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"&apos;" withString:@"'"  options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"&lt;"   withString:@"<"  options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"&gt;"   withString:@">"  options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"&amp;"  withString:@"&"  options:0 range:NSMakeRange(0, m.length)];
    return m;
}

static NSString *VIMExtractXMLTag(NSString *xml, NSString *tag)
{
    NSString *open = [NSString stringWithFormat:@"<%@>", tag];
    NSString *close = [NSString stringWithFormat:@"</%@>", tag];
    NSRange r1 = [xml rangeOfString:open];
    if (r1.location == NSNotFound) return @"";
    NSUInteger start = NSMaxRange(r1);
    NSRange r2 = [xml rangeOfString:close options:0 range:NSMakeRange(start, xml.length - start)];
    if (r2.location == NSNotFound) return @"";
    return VIMUnescapeVixXML([xml substringWithRange:NSMakeRange(start, r2.location - start)]);
}

NSString *VIMExtractUserFromVixPropertiesReply(NSData *reply)
{
    if (!reply.length) return nil;
    NSString *text = [[NSString alloc] initWithData:reply encoding:NSUTF8StringEncoding];
    if (!text.length) {
        text = [[NSString alloc] initWithData:reply encoding:NSISOLatin1StringEncoding];
    }
    if (![text hasPrefix:@"OK "]) return nil;
    NSString *b64 = nil;
    NSRange nl = [text rangeOfString:@"\n"];
    if (nl.location != NSNotFound) {
        b64 = [text substringFromIndex:NSMaxRange(nl)];
    } else {
        // VMware Tools returns "OK <err> <addErr> <base64>" (space-separated).
        NSArray<NSString *> *parts = [text componentsSeparatedByString:@" "];
        if (parts.count >= 4) {
            b64 = parts[3];
        } else if (parts.count >= 2) {
            b64 = parts.lastObject;
        }
    }
    b64 = [b64 stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!b64.length) return nil;
    NSData *decoded = [[NSData alloc] initWithBase64EncodedString:b64
                                                          options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!decoded.length) return nil;

    // Scan printable ASCII/UTF-8 runs inside the serialized VixPropertyList for tempDir ("vmware-<User>" or "\Users\<User>\").
    const uint8_t *bytes = (const uint8_t *)decoded.bytes;
    size_t n = decoded.length;
    NSMutableData *clean = [NSMutableData dataWithLength:n];
    uint8_t *dst = (uint8_t *)clean.mutableBytes;
    for (size_t i = 0; i < n; i++) {
        dst[i] = (bytes[i] >= 0x20 && bytes[i] != 0x7f) ? bytes[i] : '\n';
    }
    NSString *flat = [[NSString alloc] initWithData:clean encoding:NSUTF8StringEncoding];
    if (!flat.length) {
        flat = [[NSString alloc] initWithData:clean encoding:NSISOLatin1StringEncoding];
    }
    if (!flat.length) return nil;

    // 1. Prefer "vmware-<username>" tempDir suffix (works on Windows XP..11 and Linux).
    NSRange vmw = [flat rangeOfString:@"vmware-" options:NSCaseInsensitiveSearch];
    while (vmw.location != NSNotFound) {
        NSUInteger s = NSMaxRange(vmw);
        NSRange end = [flat rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"\n\r\\/:\0"]
                                            options:0
                                              range:NSMakeRange(s, flat.length - s)];
        NSUInteger e = (end.location == NSNotFound) ? flat.length : end.location;
        if (e > s) {
            NSString *cand = [flat substringWithRange:NSMakeRange(s, e - s)];
            NSString *low = cand.lowercaseString;
            if (cand.length > 0 && cand.length <= 128 &&
                ![low isEqualToString:@"tools"] &&
                ![low isEqualToString:@"system"] &&
                ![low isEqualToString:@"host"]) {
                return cand;
            }
        }
        if (e >= flat.length) break;
        vmw = [flat rangeOfString:@"vmware-" options:NSCaseInsensitiveSearch range:NSMakeRange(e, flat.length - e)];
    }

    // 2. Fallback: "\Users\<username>\" or "\Documents and Settings\<username>\"
    for (NSString *prefix in @[@"\\Users\\", @"\\Documents and Settings\\"]) {
        NSRange pr = [flat rangeOfString:prefix options:NSCaseInsensitiveSearch];
        if (pr.location != NSNotFound) {
            NSUInteger s = NSMaxRange(pr);
            NSRange end = [flat rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"\n\r\\/\0"]
                                                options:0
                                                  range:NSMakeRange(s, flat.length - s)];
            NSUInteger e = (end.location == NSNotFound) ? flat.length : end.location;
            if (e > s) {
                NSString *cand = [flat substringWithRange:NSMakeRange(s, e - s)];
                NSString *low = cand.lowercaseString;
                if (cand.length > 0 && ![low isEqualToString:@"public"] &&
                    ![low isEqualToString:@"default"] && ![low isEqualToString:@"all users"]) {
                    return cand;
                }
            }
        }
    }
    return nil;
}

static NSData *VIMBuildVixListProcessesPayload(NSString *username)
{
    NSData *userUtf8 = [username dataUsingEncoding:NSUTF8StringEncoding];
    if (!userUtf8.length) return nil;
    // VixMsg_ObfuscateNamePassword(username, "") = Base64("<username>\0\0")
    NSMutableData *packedCred = [NSMutableData dataWithCapacity:userUtf8.length + 2];
    [packedCred appendData:userUtf8];
    const uint8_t twoNuls[2] = {0, 0};
    [packedCred appendBytes:twoNuls length:2];
    NSString *b64 = [packedCred base64EncodedStringWithOptions:0];
    NSData *b64Data = [b64 dataUsingEncoding:NSASCIIStringEncoding];
    if (!b64Data.length) return nil;

    uint32_t credLen = (uint32_t)(sizeof(VIMVixCommandNamePassword) + b64Data.length + 1);
    VIMVixCommandRequestHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.commonHeader.magic = 0xd00d0001u;
    hdr.commonHeader.messageVersion = 5u;
    hdr.commonHeader.headerLength = (uint32_t)sizeof(VIMVixCommandRequestHeader);
    hdr.commonHeader.bodyLength = 0u;
    hdr.commonHeader.credentialLength = credLen;
    hdr.commonHeader.totalMessageLength = hdr.commonHeader.headerLength + credLen;
    hdr.commonHeader.commonFlags = 0x01u; // VIX_COMMAND_REQUEST
    hdr.opCode = 75u;                     // VIX_COMMAND_LIST_PROCESSES
    hdr.requestFlags = 0x40u;             // VIX_REQUESTMSG_ESCAPE_XML_DATA
    hdr.timeOut = 10u;
    hdr.cookie = 1u;
    hdr.clientHandleId = 0u;
    hdr.userCredentialType = 8u;          // VIX_USER_CREDENTIAL_NAMED_INTERACTIVE_USER

    VIMVixCommandNamePassword np;
    np.nameLength = (uint32_t)b64Data.length;
    np.passwordLength = 0u;

    const char prefix[] = "Vix_1_Relayed_Command \"1\"";
    NSMutableData *out = [NSMutableData dataWithCapacity:sizeof(prefix) + hdr.commonHeader.totalMessageLength];
    [out appendBytes:prefix length:sizeof(prefix)]; // includes terminating '\0'
    [out appendBytes:&hdr length:sizeof(hdr)];
    [out appendBytes:&np length:sizeof(np)];
    [out appendData:b64Data];
    uint8_t nul = 0;
    [out appendBytes:&nul length:1];
    return out;
}

static NSArray<NSDictionary<NSString *, NSString *> *> *VIMParseVixProcessesReply(NSData *reply)
{
    if (!reply.length) return nil;
    NSString *text = [[NSString alloc] initWithData:reply encoding:NSUTF8StringEncoding];
    if (!text.length) {
        text = [[NSString alloc] initWithData:reply encoding:NSISOLatin1StringEncoding];
    }
    if (![text hasPrefix:@"OK 0 0"]) return nil;

    NSMutableArray<NSDictionary<NSString *, NSString *> *> *list = [NSMutableArray array];
    NSUInteger pos = 0;
    NSUInteger len = text.length;
    while (pos < len) {
        NSRange start = [text rangeOfString:@"<proc>" options:0 range:NSMakeRange(pos, len - pos)];
        if (start.location == NSNotFound) break;
        NSRange end = [text rangeOfString:@"</proc>" options:0 range:NSMakeRange(NSMaxRange(start), len - NSMaxRange(start))];
        if (end.location == NSNotFound) break;
        NSString *block = [text substringWithRange:NSMakeRange(NSMaxRange(start), end.location - NSMaxRange(start))];
        pos = NSMaxRange(end);

        NSString *cmd = [VIMExtractXMLTag(block, @"cmd") stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSString *cmdline = [VIMExtractXMLTag(block, @"name") stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSString *pidStr = [VIMExtractXMLTag(block, @"pid") stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSString *user = [VIMExtractXMLTag(block, @"user") stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];

        NSString *procName = cmd;
        if (!procName.length && cmdline.length) {
            NSString *firstTok = cmdline;
            if ([firstTok hasPrefix:@"\""]) {
                NSRange q2 = [firstTok rangeOfString:@"\"" options:0 range:NSMakeRange(1, firstTok.length - 1)];
                if (q2.location != NSNotFound) firstTok = [firstTok substringWithRange:NSMakeRange(1, q2.location - 1)];
            } else {
                NSRange sp = [firstTok rangeOfString:@" "];
                if (sp.location != NSNotFound) firstTok = [firstTok substringToIndex:sp.location];
            }
            NSRange slash = [firstTok rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"\\/"]
                                                      options:NSBackwardsSearch];
            procName = (slash.location != NSNotFound) ? [firstTok substringFromIndex:slash.location + 1] : firstTok;
        }
        if (!procName.length) continue;

        NSRange bk = [user rangeOfString:@"\\" options:NSBackwardsSearch];
        NSString *shortUser = (bk.location != NSNotFound && bk.location + 1 < user.length)
            ? [user substringFromIndex:bk.location + 1] : user;

        [list addObject:@{
            @"name": procName,
            @"pid": pidStr ?: @"",
            @"user": shortUser ?: @"",
            @"version": pidStr.length ? [NSString stringWithFormat:@"PID %@", pidStr] : @"",
            @"cmdline": cmdline ?: @"",
            @"source": @"vix",
        }];
    }
    return list;
}

- (NSDictionary *)parsedGuestAppInfoDictionary
{
    NSString *raw = [self guestInfoForKey:@"guestinfo.appInfo"];
    if (!raw.length) {
        return nil;
    }
    NSData *data = [raw dataUsingEncoding:NSUTF8StringEncoding];
    if (!data.length) {
        return nil;
    }
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class] ? (NSDictionary *)obj : nil;
}

- (NSArray<NSDictionary<NSString *, NSString *> *> *)runningGuestApplications
{
    os_unfair_lock_lock(&_propLock);
    NSArray<NSDictionary<NSString *, NSString *> *> *vixCopy = [_vixGuestProcesses copy];
    os_unfair_lock_unlock(&_propLock);
    if (vixCopy.count > 0) {
        return vixCopy;
    }

    NSDictionary *parsed = [self parsedGuestAppInfoDictionary];
    NSArray *apps = [parsed[@"applications"] isKindOfClass:NSArray.class] ? parsed[@"applications"] : nil;
    if (!apps.count) {
        return @[];
    }
    NSMutableArray<NSDictionary<NSString *, NSString *> *> *out = [NSMutableArray arrayWithCapacity:apps.count];
    NSMutableSet<NSString *> *seen = [NSMutableSet setWithCapacity:apps.count];
    for (id item in apps) {
        if (![item isKindOfClass:NSDictionary.class]) continue;
        NSString *name = [item[@"a"] isKindOfClass:NSString.class] ? item[@"a"] : @"";
        name = [name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!name.length) continue;
        NSString *key = name.lowercaseString;
        if ([seen containsObject:key]) continue;
        [seen addObject:key];
        NSString *ver = [item[@"v"] isKindOfClass:NSString.class] ? item[@"v"] : @"";
        [out addObject:@{@"name": name, @"version": ver, @"source": @"appInfo"}];
    }
    return out;
}

- (nullable NSString *)guestAppInfoPublishTime
{
    os_unfair_lock_lock(&_propLock);
    NSString *vixTs = [_vixGuestProcessesTimestamp copy];
    NSUInteger vixCnt = _vixGuestProcesses.count;
    os_unfair_lock_unlock(&_propLock);
    if (vixCnt > 0 && vixTs.length) {
        return vixTs;
    }
    NSDictionary *parsed = [self parsedGuestAppInfoDictionary];
    return [parsed[@"publishTime"] isKindOfClass:NSString.class] ? parsed[@"publishTime"] : nil;
}

- (void)queryVixProcessesWithUser:(NSString *)user
{
    NSData *payload = VIMBuildVixListProcessesPayload(user);
    if (!payload.length) {
        os_unfair_lock_lock(&_propLock);
        _vixQueryInFlight = NO;
        os_unfair_lock_unlock(&_propLock);
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    [self sendTCLOCommand:payload toApp:@"toolbox-dnd" timeout:4.0 completion:^(NSData *reply, NSError *err) {
        VIMVMwareToolsController *s = weakSelf;
        if (!s) return;
        NSArray<NSDictionary<NSString *, NSString *> *> *procs = (!err && reply.length)
            ? VIMParseVixProcessesReply(reply) : nil;
        NSString *ts = nil;
        if (procs.count > 0) {
            static NSDateFormatter *fmt = nil;
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                fmt = [[NSDateFormatter alloc] init];
                fmt.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss";
            });
            ts = [fmt stringFromDate:NSDate.date];
        }
        os_unfair_lock_lock(&s->_propLock);
        s->_vixQueryInFlight = NO;
        if (procs.count > 0) {
            s->_vixGuestProcesses = procs;
            s->_vixGuestProcessesTimestamp = ts ?: @"";
        } else if (!err && reply.length) {
            // If cached username no longer matches (e.g. user switched accounts), clear cache for next poll.
            s->_vixInteractiveUser = @"";
        }
        os_unfair_lock_unlock(&s->_propLock);
        if (procs.count > 0) {
            [s notifyStateChanged];
        }
    }];
}

- (void)refreshGuestAppInfo
{
    os_unfair_lock_lock(&_propLock);
    if (_vixQueryInFlight) {
        os_unfair_lock_unlock(&_propLock);
        return;
    }
    NSString *cachedUser = [_vixInteractiveUser copy];
    BOOL hasDnd = [_identifiedTCLOApps containsObject:@"toolbox-dnd"];
    if (!hasDnd) {
        os_unfair_lock_unlock(&_propLock);
        return;
    }
    _vixQueryInFlight = YES;
    os_unfair_lock_unlock(&_propLock);

    if (cachedUser.length > 0) {
        [self queryVixProcessesWithUser:cachedUser];
        return;
    }

    NSData *propsCmd = [@"Vix_1_Get_ToolsProperties " dataUsingEncoding:NSASCIIStringEncoding];
    __weak VIMVMwareToolsController *weakSelf = self;
    [self sendTCLOCommand:propsCmd toApp:@"toolbox-dnd" timeout:4.0 completion:^(NSData *reply, NSError *err) {
        VIMVMwareToolsController *s = weakSelf;
        if (!s) return;
        NSString *user = (!err && reply.length) ? VIMExtractUserFromVixPropertiesReply(reply) : nil;
        if (user.length > 0) {
            os_unfair_lock_lock(&s->_propLock);
            s->_vixInteractiveUser = [user copy];
            os_unfair_lock_unlock(&s->_propLock);
            [s queryVixProcessesWithUser:user];
        } else {
            os_unfair_lock_lock(&s->_propLock);
            s->_vixQueryInFlight = NO;
            os_unfair_lock_unlock(&s->_propLock);
        }
    }];
}

- (void)sendTCLOCommand:(NSData *)payload
                  toApp:(NSString *)app
                timeout:(NSTimeInterval)timeoutSeconds
             completion:(void (^)(NSData * _Nullable reply, NSError * _Nullable error))completion
{
    if (!completion) {
        return;
    }
    if (!payload.length || payload.length > VIM_VMPORT_MAX_PAYLOAD) {
        NSError *err = VIMVMwareToolsError(EINVAL, @"TCLO payload is empty or exceeds max size.");
        dispatch_async(dispatch_get_main_queue(), ^{ completion(nil, err); });
        return;
    }
    NSString *targetApp = app.length ? [app copy] : @"toolbox";
    NSTimeInterval clampedTimeout = (timeoutSeconds > 0.0) ? MIN(MAX(timeoutSeconds, 0.5), 120.0) : 15.0;
    NSData *payloadCopy = [payload copy];
    __weak typeof(self) weakSelf = self;
    dispatch_async(_queue, ^{
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        if (strongSelf->_stopped || strongSelf->_peerFD < 0) {
            NSError *err = VIMVMwareToolsError(ENOTCONN, @"VMware Tools is not connected.");
            dispatch_async(dispatch_get_main_queue(), ^{ completion(nil, err); });
            return;
        }
        VIMTCLOChannel *ch = [strongSelf findTCLOChannelForAppOnQueue:targetApp];
        if (!ch) {
            NSString *msg = [NSString stringWithFormat:@"TCLO channel '%@' is not connected.", targetApp];
            NSError *err = VIMVMwareToolsError(ENOENT, msg);
            dispatch_async(dispatch_get_main_queue(), ^{ completion(nil, err); });
            return;
        }
        if (ch.rawQueue.count >= kVMPortTCLOMaxPending) {
            NSError *err = VIMVMwareToolsError(EAGAIN, @"TCLO raw command queue is full.");
            dispatch_async(dispatch_get_main_queue(), ^{ completion(nil, err); });
            return;
        }
        VIMTCLORawRequest *req = [[VIMTCLORawRequest alloc] init];
        req.payload = payloadCopy;
        req.completion = completion;

        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, strongSelf->_queue);
        dispatch_source_set_timer(timer,
                                  dispatch_time(DISPATCH_TIME_NOW, (int64_t)(clampedTimeout * (double)NSEC_PER_SEC)),
                                  DISPATCH_TIME_FOREVER,
                                  50 * NSEC_PER_MSEC);
        __weak VIMTCLORawRequest *weakReq = req;
        __weak VIMTCLOChannel *weakCh = ch;
        dispatch_source_set_event_handler(timer, ^{
            __strong typeof(self) s = weakSelf;
            VIMTCLORawRequest *r = weakReq;
            VIMTCLOChannel *c = weakCh;
            if (!s || !r) {
                return;
            }
            if (c) {
                if (c.inflightRaw == r) {
                    c.inflightRaw = nil;
                } else {
                    [c.rawQueue removeObjectIdenticalTo:r];
                }
            }
            NSError *err = VIMVMwareToolsError(ETIMEDOUT, @"Timed out waiting for TCLO guest reply.");
            [s completeRawRequestOnQueue:r reply:nil error:err];
        });
        req.timeoutTimer = timer;
        dispatch_resume(timer);
        [ch.rawQueue addObject:req];
    });
}

- (void)onGuestIdentifiedOnQueue:(VIMTCLOChannel *)ch app:(NSString *)app
{
    ch.app = app;
    ch.identified = YES;
    ch.identifiedAtUs = VIMMonotonicUs();
    [self refreshIdentifiedTCLOAppsSnapshotOnQueue];

    if ([app isEqualToString:@"toolbox-dnd"]) {
        [self cpV4ResetOnQueue];
        [self dndV4ResetOnQueue];
        if (_waitingForVmusr && !_pendingResActive && _pendingResRetryLeft > 0) {
            // A newly identified vmusr can take over the current request on XP.
            _resolutionDeadlineUs = 0;
            if (!_resServerApp.length) _resServerApp = app;
            _resolutionGeneration++;
            _pendingResActive = YES;
            _pendingResFallback = YES;
            _waitingForVmusr = NO;
            _pendingResRetryLeft--;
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
        [self enqueueTCLOString:(self.dragAndDropEnabled
                                     ? @"Set_Option enableDnD 1"
                                     : @"Set_Option enableDnD 0")
                      onChannel:ch];
        [self syncGuestSharedFolderMappingOnQueue:ch];
        _guestDisplayScalingUnsupported = NO;
        os_unfair_lock_lock(&_propLock);
        _lastAppliedDisplayScalePercent = 0;
        os_unfair_lock_unlock(&_propLock);
        if (_desiredScalePercent >= 100 &&
            self.autoDisplayScalingEnabled &&
            self.guestSupportsLiveDisplayScaling) {
            [self scheduleDisplayScalingSettleOnQueueMs:350];
        }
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
    [self failRawRequestsOnChannelOnQueue:ch reason:@"TCLO channel closed."];
    [_tcloChannels removeObjectForKey:key];
    [self refreshIdentifiedTCLOAppsSnapshotOnQueue];
    if (wasDnD && ![self findTCLOChannelForAppOnQueue:@"toolbox-dnd"]) {
        os_unfair_lock_lock(&_propLock);
        _dndReadySnapshot = NO;
        os_unfair_lock_unlock(&_propLock);
        [self cpV4ResetOnQueue];
        [self dndV4ResetOnQueue];
    }
    if (_activeTransfer && _activeTransfer.hgfsChannelID == channelID) {
        [self finishActiveTransferOnQueueSuccess:NO];
    }
}

- (void)waitForResolutionReplyOnQueue:(VIMTCLOChannel *)ch seq:(uint32_t)seq
{
    // TCLO has no command IDs. A lost reply requires a new reset/ATR handshake
    // before the channel can safely carry another command. Its deadline must
    // survive cancellation, mode confirmation and superseding targets.
    int64_t now = [self resolutionTimeUs];
    BOOL reset = now >= ch.resolutionReplyDeadlineUs;
    if (reset) {
        ch.awaitingResolutionReset = YES;
        ch.resolutionReplyDeadlineUs = now + kResolutionTimeoutUs;
    }
    [self sendWireOpOnQueue:VIM_VMPORT_TCLO_CMD seq:seq
                      bytes:reset ? "reset" : NULL length:reset ? 5 : 0];
}

- (void)handleTCLOPollOnQueue:(uint32_t)seq payload:(NSData *)payload
{
    if (payload.length < sizeof(VimVmportTcloPollHeader)) {
        [self sendWireOpOnQueue:VIM_VMPORT_TCLO_CMD seq:seq bytes:NULL length:0];
        return;
    }

    [self expireResolutionOnQueue];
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
        [self failRawRequestsOnChannelOnQueue:ch reason:@"TCLO channel reopened."];
        ch.resetSent = NO;
        ch.identified = NO;
        ch.app = @"";
        ch.lastWasTopo = NO;
        ch.resolutionGeneration = 0;
        ch.awaitingResolutionReset = NO;
        ch.lastWasCpPoll = NO;
        ch.lastWasHGFS = NO;
        ch.lastHGFSReqSeq = 0;
        [ch.queue removeAllObjects];
        [self refreshIdentifiedTCLOAppsSnapshotOnQueue];
        if (wasDnD && ![self findTCLOChannelForAppOnQueue:@"toolbox-dnd"]) {
            os_unfair_lock_lock(&_propLock);
            _dndReadySnapshot = NO;
            os_unfair_lock_unlock(&_propLock);
            [self cpV4ResetOnQueue];
            [self dndV4ResetOnQueue];
        }
        if (_activeTransfer && _activeTransfer.hgfsChannelID == ch.channelID) {
            [self finishActiveTransferOnQueueSuccess:NO];
        }
    }

    NSUInteger replyLen = payload.length - sizeof(VimVmportTcloPollHeader);
    if (ch.resolutionGeneration && replyLen == 0) {
        [self waitForResolutionReplyOnQueue:ch seq:seq];
        return;
    }
    if (replyLen > 0) {
        const char *replyPtr = (const char *)payload.bytes + sizeof(VimVmportTcloPollHeader);
        ch.lastWasCpPoll = NO;
        if (ch.inflightRaw) {
            VIMTCLORawRequest *rawReq = ch.inflightRaw;
            ch.inflightRaw = nil;
            NSData *rawReply = [NSData dataWithBytes:replyPtr length:replyLen];
            [self completeRawRequestOnQueue:rawReq reply:rawReply error:nil];
        } else if (ch.lastWasHGFS) {
            uint32_t expectedSeq = ch.lastHGFSReqSeq;
            ch.lastWasHGFS = NO;
            ch.lastHGFSReqSeq = 0;
            ch.lastWasTopo = NO;
            ch.resolutionGeneration = 0;
            if (replyLen >= 3 && memcmp(replyPtr, "OK ", 3) == 0) {
                [self handleGuestHGFSReplyOnQueue:(const uint8_t *)(replyPtr + 3)
                                           length:(size_t)(replyLen - 3)
                                        onChannel:ch];
            } else if (_activeTransfer &&
                       _activeTransfer.hgfsChannelID == ch.channelID &&
                       expectedSeq == _activeTransfer.reqSeq) {
                _activeTransfer.inFlight = NO;
                if (_activeTransfer.aborting &&
                    _activeTransfer.pendingOp == kVIMHgfsOpCloseV3) {
                    _activeTransfer.currentHandle = kVIMHgfsInvalidHandle;
                }
                [self failActiveTransferOnQueue:@"Guest HGFS command rejected."];
            }
        } else {
            size_t cleanLen = strnlen(replyPtr, replyLen);
            NSString *replyStr = [[NSString alloc] initWithBytes:replyPtr
                                                          length:cleanLen
                                                        encoding:NSUTF8StringEncoding] ?: @"";

            NSString *app = nil;
            if ([replyStr hasPrefix:@"OK ATR "]) {
                NSString *rest = [replyStr substringFromIndex:7];
                NSCharacterSet *ws = [NSCharacterSet characterSetWithCharactersInString:@" \r\n\t"];
                NSRange sep = [rest rangeOfCharacterFromSet:ws];
                app = (sep.location == NSNotFound) ? rest : [rest substringToIndex:sep.location];
                if (app.length > 31) {
                    app = [app substringToIndex:31];
                }
            }
            if (app.length > 0) {
                ch.awaitingResolutionReset = NO;
                [self onGuestIdentifiedOnQueue:ch app:app];
            } else if (ch.awaitingResolutionReset) {
                // A generic OK or ERROR may be the original command's late reply.
                [self waitForResolutionReplyOnQueue:ch seq:seq];
                return;
            } else if (ch.lastWasDisplayScaling) {
                uint32_t sentPct = ch.lastDisplayScalingPercent;
                ch.lastWasDisplayScaling = NO;
                ch.lastDisplayScalingPercent = 0;
                if ([replyStr hasPrefix:@"OK"]) {
                    os_unfair_lock_lock(&_propLock);
                    _lastAppliedDisplayScalePercent = sentPct;
                    os_unfair_lock_unlock(&_propLock);
                    [self notifyStateChanged];
                } else if ([replyStr hasPrefix:@"ERROR Unknown"]) {
                    _guestDisplayScalingUnsupported = YES;
                }
            } else if (ch.resolutionGeneration && ch.resolutionGeneration == _resolutionGeneration) {
                [self handleResolutionReplyOnQueue:ch success:[replyStr hasPrefix:@"OK"]];
            }
            ch.lastWasTopo = NO;
            ch.resolutionGeneration = 0;
            ch.lastWasDisplayScaling = NO;
            ch.lastDisplayScalingPercent = 0;
        }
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
        ch.lastWasHGFS = (nextCmd.length >= 6 && nb[0] == 'f' && nb[1] == ' ');
        ch.lastHGFSReqSeq = ch.lastWasHGFS ? VIMReadLE32(nb + 2) : 0;
        ch.lastWasDisplayScaling = (nextCmd.length >= kVMPortDisplayScalingPrefixLen + 24u &&
                                    memcmp(nb, kVMPortDisplayScalingPrefix,
                                           kVMPortDisplayScalingPrefixLen) == 0);
        if (ch.lastWasDisplayScaling) {
            const uint8_t *xdr = nb + kVMPortDisplayScalingPrefixLen;
            ch.lastDisplayScalingPercent = ((uint32_t)xdr[8] << 24) |
                                           ((uint32_t)xdr[9] << 16) |
                                           ((uint32_t)xdr[10] << 8) |
                                           (uint32_t)xdr[11];
        } else {
            ch.lastDisplayScalingPercent = 0;
        }
    } else if (!ch.inflightRaw && ch.rawQueue.count > 0) {
        VIMTCLORawRequest *rawReq = ch.rawQueue.firstObject;
        [ch.rawQueue removeObjectAtIndex:0];
        ch.inflightRaw = rawReq;
        ch.lastWasTopo = NO;
        ch.resolutionGeneration = 0;
        ch.lastWasCpPoll = NO;
        ch.lastWasHGFS = NO;
        ch.lastHGFSReqSeq = 0;
        ch.lastWasDisplayScaling = NO;
        ch.lastDisplayScalingPercent = 0;
        nextCmd = rawReq.payload;
    } else if (_globalTcloPending.count > 0 &&
               (!ch.identified || [ch.app isEqualToString:@"toolbox"])) {
        nextCmd = _globalTcloPending.firstObject;
        [_globalTcloPending removeObjectAtIndex:0];
    } else if (_pendingResActive && self.resolutionRequestsEnabled &&
               (_resolutionKind != VIMResolutionAutoFit || self.autoFitEnabled) &&
               [self channelOwnsResolutionOnQueue:ch]) {
        const char *envCmd = getenv("VMPORT_RES_CMD");
        BOOL useTopo = _guestCanDisplayTopology && !_pendingResFallback &&
                       !(envCmd && strcmp(envCmd, "Resolution_Set") == 0);
        uint32_t width = _resolutionKind == VIMResolutionHzNudge ? _pendingResNudgeW : _targetWidth;
        NSString *resStr = useTopo
            ? [NSString stringWithFormat:@"DisplayTopology_Set 1 , 0 0 %u %u", width, _targetHeight]
            : [NSString stringWithFormat:@"Resolution_Set %u %u", width, _targetHeight];
        _pendingResActive = NO;
        _pendingResFallback = NO;
        ch.lastWasTopo = useTopo;
        ch.resolutionGeneration = ++_resolutionGeneration;
        _resolutionDeadlineUs = [self resolutionTimeUs] + kResolutionTimeoutUs;
        ch.resolutionReplyDeadlineUs = _resolutionDeadlineUs;
        nextCmd = [resStr dataUsingEncoding:NSUTF8StringEncoding];
    }

    [self sendWireOpOnQueue:VIM_VMPORT_TCLO_CMD
                        seq:seq
                      bytes:nextCmd.bytes
                     length:nextCmd.length];
}

- (int64_t)resolutionTimeUs
{
    return VIMMonotonicUs();
}

- (void)finishResolutionOnQueue
{
    // Invalidate replies even if another TCLO channel has already polled.
    _resolutionGeneration++;
    _resolutionKind = VIMResolutionIdle;
    _resolutionDeadlineUs = 0;
    _pendingResActive = NO;
    _pendingResFallback = NO;
    _pendingResRetryLeft = 0;
    _waitingForVmusr = NO;
    _pendingResNudgeW = 0;
    _pendingResNudgeUntilUs = 0;
}

- (void)queueHzRestoreOnQueue
{
    // The last mode report may still show the original width. Once the nudge
    // has gone out we must send the restore even in that case.
    _resolutionGeneration++;
    _resolutionKind = VIMResolutionHzRestore;
    _resolutionDeadlineUs = 0;
    _pendingResActive = YES;
    _pendingResFallback = NO;
}

- (void)expireResolutionOnQueue
{
    // Some peers never report a mode. Bound suppression from dispatch, not
    // from the initial request, since Tools can take time to start at boot.
    if (!_resolutionDeadlineUs || [self resolutionTimeUs] < _resolutionDeadlineUs) return;
    if (_resolutionKind == VIMResolutionHzNudge) {
        [self queueHzRestoreOnQueue];
    } else if (_resolutionKind == VIMResolutionAutoFit && self.autoFitEnabled &&
               self.resolutionRequestsEnabled && !_waitingForVmusr && _pendingResRetryLeft > 0) {
        // Keep the latest target across the channel's reset/ATR handshake.
        // The channel still owns its old deadline and rejects stale replies.
        _resolutionGeneration++;
        _resolutionDeadlineUs = 0;
        _pendingResActive = YES;
        _pendingResRetryLeft--;
    } else {
        [self finishResolutionOnQueue];
    }
}

- (void)handleResolutionReplyOnQueue:(VIMTCLOChannel *)ch success:(BOOL)success
{
    if (!success && ch.lastWasTopo) {
        _pendingResActive = YES;
        _pendingResFallback = YES;
        return;
    }
    if (!success && !_resServerApp.length && [ch.app isEqualToString:@"toolbox"]) {
        // Legacy Windows XP Tools may not advertise resolution_server. Keep
        // the remaining retry budget if vmusr has not identified itself yet.
        if ([self findTCLOChannelForAppOnQueue:@"toolbox-dnd"]) {
            _resServerApp = @"toolbox-dnd";
            _pendingResActive = YES;
            _pendingResFallback = YES;
            return;
        }
        if (_resolutionKind == VIMResolutionAutoFit && _pendingResRetryLeft) {
            _waitingForVmusr = YES;
            _resolutionDeadlineUs = [self resolutionTimeUs] + kVmusrStartupTimeoutUs;
            return;
        }
    }
    if (success) _pendingResRetryLeft = 0;
    if (_resolutionKind == VIMResolutionHzNudge) {
        [self queueHzRestoreOnQueue];
    } else if (!success) {
        [self finishResolutionOnQueue];
    } else if (_resolutionKind == VIMResolutionHzRestore && _pendingResNudgeW) {
        _pendingResNudgeW = 0;
        [self sendStateSyncOnQueue];
    }
}

- (void)queueResolutionOnQueue:(uint32_t)width height:(uint32_t)height
{
    if (!self.autoFitEnabled || !self.resolutionRequestsEnabled || _peerFD < 0 || width == 0 || height == 0) return;
    [self expireResolutionOnQueue];
    if (_resolutionKind != VIMResolutionIdle) {
        // Deduplicate the host's request and QEMU's matching REQUEST_RES echo.
        if (!_waitingForVmusr && width == _targetWidth && height == _targetHeight) return;
    } else if (CGSizeEqualToSize(self.guestScreenSize, CGSizeMake(width, height))) {
        return;
    }

    [self finishResolutionOnQueue];
    _resolutionKind = VIMResolutionAutoFit;
    _targetWidth = width;
    _targetHeight = height;
    _pendingResActive = YES;
    _pendingResRetryLeft = 2;

    _resolutionSeq++;
    NSString *gi = [NSString stringWithFormat:@"%u %u %u",
                                              width, height, _resolutionSeq];
    [self setGuestInfoLocalKey:@"guestinfo.qemu.resolution" value:gi];
    [self sendStateSyncOnQueue];
}

- (void)triggerHzSyncOnQueue:(uint32_t)width height:(uint32_t)height
{
    if (!self.resolutionRequestsEnabled || _peerFD < 0 || width < 640 || height < 480) return;
    [self expireResolutionOnQueue];
    // An active resize already prompts refresh negotiation. Repeated refresh
    // requests during a nudge must also retain its original restore target.
    if (_resolutionKind != VIMResolutionIdle) {
        [self sendStateSyncOnQueue];
        return;
    }
    uint32_t nudgeW = (width > 648) ? (width - 8u) : (width + 8u);
    nudgeW &= ~7u;
    if (nudgeW == width) nudgeW = width + 8u;

    _resolutionGeneration++;
    _resolutionKind = VIMResolutionHzNudge;
    _targetWidth = width;
    _targetHeight = height;
    _pendingResActive = YES;
    _pendingResNudgeW = nudgeW;
    _pendingResNudgeUntilUs = [self resolutionTimeUs] + 2000000LL;
    [self sendStateSyncOnQueue];
}

#pragma mark - Unified CopyPaste / DnD V4 Transport & File Transfer Engine

- (BOOL)enqueueV4PacketOnQueue:(uint32_t)cmd
                     transport:(VIMV4TransportState *)transport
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
    NSData *prefixData = [transport.prefix dataUsingEncoding:NSUTF8StringEncoding];
    size_t prefixLen = prefixData.length;
    size_t totalLen = prefixLen + kVMPortCPV4HdrSize + payloadSize;
    if (!prefixLen || totalLen > VIM_VMPORT_MAX_PAYLOAD) {
        return NO;
    }

    NSMutableData *pkt = [NSMutableData dataWithLength:totalLen];
    uint8_t *dst = pkt.mutableBytes;
    memcpy(dst, prefixData.bytes, prefixLen);
    uint8_t *hdr = dst + prefixLen;
    VIMWriteLE32(hdr + 0, cmd);
    VIMWriteLE32(hdr + 4, transport.msgType);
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

    /* Coalesce queued DnD MoveMouse updates so trackpad motion cannot fill TCLO. */
    if (transport.msgType == kDnDCPMsgTypeDND &&
        cmd == kDnDCmdMoveMouse &&
        dnd.queue.count > 0) {
        for (NSInteger idx = (NSInteger)dnd.queue.count - 1; idx >= 0; idx--) {
            NSData *queued = dnd.queue[(NSUInteger)idx];
            if (queued.length == prefixLen + kVMPortCPV4HdrSize &&
                memcmp(queued.bytes, prefixData.bytes, prefixLen) == 0) {
                const uint8_t *qhdr = (const uint8_t *)queued.bytes + prefixLen;
                if (VIMReadLE32(qhdr + 0) == kDnDCmdMoveMouse &&
                    VIMReadLE32(qhdr + 12) == sessionID) {
                    dnd.queue[(NSUInteger)idx] = pkt;
                    return YES;
                }
            }
        }
    }

    [self enqueueTCLOCommandData:pkt onChannel:dnd];
    return YES;
}

- (void)sendNextV4ChunkOnQueueForTransport:(VIMV4TransportState *)transport
{
    if (!transport.txBuf || transport.txOffset >= transport.txTotal) {
        transport.txBuf = nil;
        transport.txTotal = 0;
        transport.txOffset = 0;
        return;
    }
    uint32_t remain = transport.txTotal - transport.txOffset;
    uint32_t chunk = (remain < kVMPortCPV4MaxPayload) ? remain : kVMPortCPV4MaxPayload;
    const uint8_t *bytes = (const uint8_t *)transport.txBuf.bytes + transport.txOffset;
    BOOL ok = [self enqueueV4PacketOnQueue:transport.txCmd
                                 transport:transport
                                 sessionID:transport.txSession
                                    status:kDnDCPMsgStatusSuccess
                                        p1:transport.txP1
                                        p2:transport.txP2
                                        p3:transport.txP3
                                        p4:transport.txP4
                                binarySize:transport.txTotal
                             payloadOffset:transport.txOffset
                                   payload:bytes
                               payloadSize:chunk];
    if (!ok) {
        transport.txBuf = nil;
        transport.txTotal = 0;
        transport.txOffset = 0;
        return;
    }
    transport.txOffset += chunk;
    if (transport.txOffset >= transport.txTotal) {
        transport.txBuf = nil;
        transport.txTotal = 0;
        transport.txOffset = 0;
    }
}

- (BOOL)sendV4MessageOnQueueCmd:(uint32_t)cmd
                      transport:(VIMV4TransportState *)transport
                      sessionID:(uint32_t)sessionID
                         status:(uint32_t)status
                             p1:(uint32_t)p1
                             p2:(uint32_t)p2
                             p3:(uint32_t)p3
                             p4:(uint32_t)p4
                         binary:(nullable NSData *)binary
{
    uint32_t totalLen = (uint32_t)binary.length;
    if (totalLen > kVMPortCPV4MaxBinary) {
        return NO;
    }
    if (totalLen <= kVMPortCPV4MaxPayload) {
        return [self enqueueV4PacketOnQueue:cmd
                                  transport:transport
                                  sessionID:sessionID
                                     status:status
                                         p1:p1 p2:p2 p3:p3 p4:p4
                                 binarySize:totalLen
                              payloadOffset:0
                                    payload:totalLen ? binary.bytes : NULL
                                payloadSize:totalLen];
    }

    transport.txBuf = [binary mutableCopy];
    transport.txTotal = totalLen;
    transport.txOffset = 0;
    transport.txSession = sessionID;
    transport.txCmd = cmd;
    transport.txP1 = p1;
    transport.txP2 = p2;
    transport.txP3 = p3;
    transport.txP4 = p4;
    [self sendNextV4ChunkOnQueueForTransport:transport];
    return YES;
}

- (void)handleV4RxOnQueue:(const uint8_t *)packet
                   length:(size_t)packetSize
                transport:(VIMV4TransportState *)transport
                 dispatch:(void (^)(uint32_t cmd,
                                    uint32_t sessionID,
                                    uint32_t status,
                                    uint32_t p1,
                                    uint32_t p2,
                                    uint32_t p3,
                                    const uint8_t * _Nullable binary,
                                    uint32_t binarySize))handler
{
    if (packetSize < kVMPortCPV4HdrSize || packetSize > kVMPortCPV4MaxPacket) {
        return;
    }

    uint32_t cmd = VIMReadLE32(packet + 0);
    uint32_t sessionID = VIMReadLE32(packet + 12);
    uint32_t status = VIMReadLE32(packet + 16);
    uint32_t p1 = VIMReadLE32(packet + 20);
    uint32_t p2 = VIMReadLE32(packet + 24);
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
        handler(cmd, sessionID, status, p1, p2, p3,
                binarySize ? (packet + kVMPortCPV4HdrSize) : NULL,
                binarySize);
        return;
    }

    if (payloadOffset == 0) {
        transport.rxBuf = [NSMutableData dataWithCapacity:binarySize];
        transport.rxTotal = binarySize;
        transport.rxOffset = 0;
        transport.rxSession = sessionID;
        transport.rxCmd = cmd;
    } else if (!transport.rxBuf ||
               transport.rxSession != sessionID ||
               transport.rxTotal != binarySize ||
               transport.rxOffset != payloadOffset) {
        transport.rxBuf = nil;
        transport.rxTotal = 0;
        transport.rxOffset = 0;
        return;
    }

    [transport.rxBuf appendBytes:packet + kVMPortCPV4HdrSize length:payloadSize];
    transport.rxOffset += payloadSize;

    if (transport.rxOffset < transport.rxTotal) {
        [self enqueueV4PacketOnQueue:kDnDCPCmdRequestNext
                           transport:transport
                           sessionID:transport.rxSession
                              status:kDnDCPMsgStatusSuccess
                                  p1:transport.rxCmd
                                  p2:transport.rxTotal
                                  p3:transport.rxOffset
                                  p4:0
                          binarySize:0
                       payloadOffset:0
                             payload:NULL
                         payloadSize:0];
        return;
    }

    NSData *complete = transport.rxBuf;
    uint32_t rxCmd = transport.rxCmd;
    uint32_t rxSession = transport.rxSession;
    transport.rxBuf = nil;
    transport.rxTotal = 0;
    transport.rxOffset = 0;
    handler(rxCmd, rxSession, status, p1, p2, p3,
            complete.bytes, (uint32_t)complete.length);
}

#pragma mark - Serialization (CPClipboard & CPFileList)

- (nullable NSData *)serializeCPFileListForManifest:(VIMStageManifest *)manifest
{
    if (!manifest.topRelNames.count) {
        return nil;
    }

    NSMutableData *relPaths = [NSMutableData data];
    for (NSString *rel in manifest.topRelNames) {
        NSString *nfc = [rel precomposedStringWithCanonicalMapping];
        NSData *utf8 = [nfc dataUsingEncoding:NSUTF8StringEncoding];
        if (!utf8.length) {
            return nil;
        }
        [relPaths appendData:utf8];
        uint8_t nul = 0;
        [relPaths appendBytes:&nul length:1u];
    }

    NSMutableData *fulPaths = [NSMutableData data];
    for (NSString *hostPath in manifest.topHostPaths) {
        NSMutableArray<NSString *> *comps = [NSMutableArray arrayWithObject:@"root"];
        for (NSString *c in hostPath.pathComponents) {
            if (!c.length || [c isEqualToString:@"/"]) {
                continue;
            }
            [comps addObject:c];
        }
        NSData *cpData = VIMEncodeCPNameFromComponents(comps, YES);
        if (!cpData.length || cpData.length > kVIMMaxGuestCPNameBytes) {
            continue;
        }
        VIMAppendLE32(fulPaths, (uint32_t)cpData.length);
        [fulPaths appendData:cpData];
    }

    if (16u + relPaths.length + fulPaths.length > kVMPortCPV4MaxBinary) {
        return nil;
    }

    NSMutableData *out = [NSMutableData dataWithCapacity:16u + relPaths.length + fulPaths.length];
    VIMAppendLE64(out, manifest.totalBytes);
    VIMAppendLE32(out, (uint32_t)relPaths.length);
    VIMAppendLE32(out, (uint32_t)fulPaths.length);
    [out appendData:relPaths];
    [out appendData:fulPaths];
    return out;
}

- (NSData *)serializeClipboardText:(nullable NSData *)textUTF8
                               png:(nullable NSData *)pngData
                          fileList:(nullable NSData *)fileListData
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
        } else if (fmt == kCPFormatFileList && fileListData.length > 0) {
            flag = 1;
            [arr appendBytes:&flag length:1];
            VIMWriteLE32(tmp4, (uint32_t)fileListData.length);
            [arr appendBytes:tmp4 length:4];
            [arr appendData:fileListData];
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
        strongSelf->_lastV1SyncedChangeCount = cc;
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

#pragma mark - Guest HGFS Staging File Transfer (TCLO "f ")

- (nullable VIMTCLOChannel *)guestHGFSChannelOnQueue
{
    if (_hgfsDndCapable) {
        VIMTCLOChannel *ch = [self findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
        if (ch) {
            return ch;
        }
    }
    if (_hgfsToolboxCapable) {
        VIMTCLOChannel *ch = [self findTCLOChannelForAppOnQueue:@"toolbox"];
        if (ch) {
            return ch;
        }
    }
    VIMTCLOChannel *fallback = [self findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
    return fallback ?: [self findTCLOChannelForAppOnQueue:@"toolbox"];
}

- (void)enqueueGuestHGFSPacketOnQueue:(NSData *)hgfsPkt
                                   op:(uint32_t)op
                            onChannel:(VIMTCLOChannel *)ch
{
    NSMutableData *cmd = [NSMutableData dataWithCapacity:2u + hgfsPkt.length];
    [cmd appendBytes:"f " length:2u];
    [cmd appendData:hgfsPkt];
    _activeTransfer.pendingOp = op;
    _activeTransfer.inFlight = YES;
    _activeTransfer.lastActivityUs = VIMMonotonicUs();
    [self enqueueTCLOCommandData:cmd onChannel:ch];
    uint32_t watchSeq = _activeTransfer.reqSeq;
    VIMHGFSStageTransfer *watchTx = _activeTransfer;
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kVIMStageStallTimeoutUs * 1000LL)),
                   _queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf || strongSelf->_activeTransfer != watchTx ||
            !watchTx.inFlight || watchTx.reqSeq != watchSeq) {
            return;
        }
        watchTx.inFlight = NO;
        [strongSelf finishActiveTransferOnQueueSuccess:NO];
    });
}

- (void)emitTransferProgressOnQueueForTransfer:(VIMHGFSStageTransfer *)tx
                                         phase:(VIMFileTransferPhase)phase
                                         force:(BOOL)force
{
    if (!tx) {
        return;
    }
    int64_t nowUs = VIMMonotonicUs();
    if (!force && phase == VIMFileTransferPhaseActive &&
        (nowUs - tx.lastProgressEmitUs) < 30000LL) {
        return;
    }
    tx.lastProgressEmitUs = nowUs;

    void (^cb)(VIMFileTransferProgress *) = self.onFileTransferProgress;
    if (!cb) {
        return;
    }
    VIMFileTransferProgress *snap = [VIMFileTransferProgress new];
    snap.phase = phase;
    snap.isDragAndDrop = tx.isDnD;
    snap.currentItemName = tx.currentItemName.length
        ? tx.currentItemName
        : (tx.manifest.topRelNames.firstObject ?: @"");
    snap.completedFiles = tx.completedFiles;
    snap.totalFiles = tx.totalFiles;
    snap.bytesTransferred = (phase == VIMFileTransferPhaseCompleted)
        ? MAX(tx.bytesCommitted, tx.manifest.totalBytes)
        : tx.bytesCommitted;
    snap.totalBytes = tx.manifest.totalBytes;
    double elapsedSec = (double)(nowUs - tx.startTimeUs) / 1000000.0;
    snap.bytesPerSecond = (elapsedSec > 0.001 && snap.bytesTransferred > 0)
        ? ((double)snap.bytesTransferred / elapsedSec)
        : 0.0;
    dispatch_async(dispatch_get_main_queue(), ^{
        cb(snap);
    });
}

- (void)finishActiveTransferOnQueueSuccess:(BOOL)success
{
    VIMHGFSStageTransfer *tx = _activeTransfer;
    if (!tx) {
        return;
    }
    [tx closeHostFD];
    _activeTransfer = nil;
    tx.inFlight = NO;

    VIMFileTransferPhase finalPhase = success
        ? VIMFileTransferPhaseCompleted
        : (tx.canceledByUser ? VIMFileTransferPhaseCanceled : VIMFileTransferPhaseFailed);
    [self emitTransferProgressOnQueueForTransfer:tx phase:finalPhase force:YES];

    VIMTCLOChannel *ch = _tcloChannels[@(tx.hgfsChannelID)];
    if (ch && ch.queue.count > 0) {
        NSIndexSet *hgfsIdxs =
            [ch.queue indexesOfObjectsPassingTest:^BOOL(NSData *d, NSUInteger idx, BOOL *stop) {
                (void)idx; (void)stop;
                const uint8_t *b = d.bytes;
                return (d.length >= 2 && b[0] == 'f' && b[1] == ' ');
            }];
        if (hgfsIdxs.count > 0) {
            [ch.queue removeObjectsAtIndexes:hgfsIdxs];
        }
    }

    uint32_t doneCmd = tx.isDnD ? kDnDCmdGetFilesDone : kCPCmdGetFilesDone;
    VIMV4TransportState *t = tx.isDnD ? _dndTransport : _cpTransport;
    uint32_t status = success ? kDnDCPMsgStatusSuccess : kDnDCPMsgStatusError;
    if (t.ready && !tx.suppressCompletionReply) {
        [self sendV4MessageOnQueueCmd:doneCmd
                            transport:t
                            sessionID:tx.sessionID
                               status:status
                                   p1:0 p2:0 p3:0 p4:0
                               binary:tx.stagingDirCPData];
    }

    if (tx.isDnD && tx.dndInstanceID == _dndActiveInstanceID) {
        [self resetActiveDnDStateOnQueue];
    }
}

- (void)failActiveTransferOnQueue:(NSString *)reason
{
    (void)reason;
    VIMHGFSStageTransfer *tx = _activeTransfer;
    if (!tx) {
        return;
    }
    [tx closeHostFD];
    tx.failed = YES;
    if (!tx.aborting) {
        tx.aborting = YES;
        tx.cleanupIndex = tx.createdStack.count;
    }
    if (tx.inFlight) {
        return;
    }
    if (tx.currentHandle == kVIMHgfsInvalidHandle && tx.cleanupIndex == 0) {
        [self finishActiveTransferOnQueueSuccess:NO];
        return;
    }
    [self stepActiveTransferOnQueue];
}

- (void)stepActiveTransferOnQueue
{
    VIMHGFSStageTransfer *tx = _activeTransfer;
    if (!tx || tx.inFlight) {
        return;
    }

    VIMTCLOChannel *ch = _tcloChannels[@(tx.hgfsChannelID)];
    if (!ch) {
        [self finishActiveTransferOnQueueSuccess:NO];
        return;
    }

    if (tx.aborting) {
        if (tx.currentHandle != kVIMHgfsInvalidHandle) {
            tx.reqSeq = ++_hgfsNextReqSeq;
            NSData *pkt = VIMBuildHgfsCloseV3(tx.reqSeq, tx.currentHandle);
            [self enqueueGuestHGFSPacketOnQueue:pkt op:kVIMHgfsOpCloseV3 onChannel:ch];
            return;
        }
        if (tx.cleanupIndex > 0) {
            tx.cleanupIndex--;
            VIMStageEntry *entry = tx.createdStack[tx.cleanupIndex];
            NSArray<NSString *> *fullComps =
                [tx.stagingComponents arrayByAddingObjectsFromArray:entry.relComponents];
            tx.reqSeq = ++_hgfsNextReqSeq;
            uint32_t delOp = entry.isDirectory ? kVIMHgfsOpDeleteDirV3 : kVIMHgfsOpDeleteFileV3;
            NSData *pkt = VIMBuildHgfsDeleteV3(tx.reqSeq, entry.isDirectory, fullComps, tx.caseType);
            [self enqueueGuestHGFSPacketOnQueue:pkt op:delOp onChannel:ch];
            return;
        }
        [self finishActiveTransferOnQueueSuccess:NO];
        return;
    }

    if (tx.currentHandle != kVIMHgfsInvalidHandle) {
        NSMutableData *bufData = [NSMutableData dataWithLength:kVIMStageWriteChunkSize];
        uint8_t *buf = bufData.mutableBytes;
        ssize_t n = -1;
        do {
            n = read(tx.currentFD, buf, kVIMStageWriteChunkSize);
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            [self failActiveTransferOnQueue:@"Host file read failed."];
            return;
        }
        if (n > 0) {
            uint64_t chunkLen = (uint64_t)n;
            if (tx.bytesCommitted > kVIMMaxStageTotalBytes ||
                chunkLen > (kVIMMaxStageTotalBytes - tx.bytesCommitted)) {
                [self failActiveTransferOnQueue:@"Transfer exceeded maximum staged byte limit."];
                return;
            }
            tx.reqSeq = ++_hgfsNextReqSeq;
            tx.lastChunkLen = chunkLen;
            NSData *pkt = VIMBuildHgfsWriteV3(tx.reqSeq, tx.currentHandle, tx.fileOffset,
                                              buf, (uint32_t)n);
            [self enqueueGuestHGFSPacketOnQueue:pkt op:kVIMHgfsOpWriteV3 onChannel:ch];
            return;
        }
        [tx closeHostFD];
        tx.reqSeq = ++_hgfsNextReqSeq;
        NSData *pkt = VIMBuildHgfsCloseV3(tx.reqSeq, tx.currentHandle);
        [self enqueueGuestHGFSPacketOnQueue:pkt op:kVIMHgfsOpCloseV3 onChannel:ch];
        return;
    }

    if (tx.entryIndex >= tx.manifest.entries.count) {
        [self finishActiveTransferOnQueueSuccess:!tx.failed];
        return;
    }

    VIMStageEntry *entry = tx.manifest.entries[tx.entryIndex];
    NSArray<NSString *> *fullComps =
        [tx.stagingComponents arrayByAddingObjectsFromArray:entry.relComponents];
    if (entry.isDirectory) {
        tx.reqSeq = ++_hgfsNextReqSeq;
        NSData *pkt = VIMBuildHgfsCreateDirV3(tx.reqSeq, fullComps, tx.caseType);
        [self enqueueGuestHGFSPacketOnQueue:pkt op:kVIMHgfsOpCreateDirV3 onChannel:ch];
        return;
    }

    const char *hostPath = entry.hostPath.fileSystemRepresentation;
    int fd = hostPath ? open(hostPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) : -1;
    if (fd < 0) {
        [self failActiveTransferOnQueue:@"Host file open failed."];
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        [self failActiveTransferOnQueue:@"Host source is not a regular file."];
        return;
    }
    if (tx.bytesCommitted > kVIMMaxStageTotalBytes) {
        close(fd);
        [self failActiveTransferOnQueue:@"Transfer exceeded maximum staged byte limit."];
        return;
    }
    tx.currentFD = fd;
    tx.fileOffset = 0;
    tx.lastChunkLen = 0;
    tx.currentItemName = entry.relComponents.lastObject ?: (tx.manifest.topRelNames.firstObject ?: @"");
    [self emitTransferProgressOnQueueForTransfer:tx phase:VIMFileTransferPhaseActive force:YES];
    tx.reqSeq = ++_hgfsNextReqSeq;
    NSData *pkt = VIMBuildHgfsOpenWriteV3(tx.reqSeq, fullComps, tx.caseType, entry.fileSize);
    [self enqueueGuestHGFSPacketOnQueue:pkt op:kVIMHgfsOpOpenV3 onChannel:ch];
}

- (void)handleGuestHGFSReplyOnQueue:(const uint8_t *)bytes
                             length:(size_t)length
                          onChannel:(VIMTCLOChannel *)ch
{
    VIMHGFSStageTransfer *tx = _activeTransfer;
    if (!tx || !ch || ch.channelID != tx.hgfsChannelID) {
        return;
    }
    if (bytes == NULL || length < 8u) {
        tx.inFlight = NO;
        if (tx.aborting && tx.pendingOp == kVIMHgfsOpCloseV3) {
            tx.currentHandle = kVIMHgfsInvalidHandle;
        }
        [self failActiveTransferOnQueue:@"Short HGFS reply."];
        return;
    }

    uint32_t reqID = VIMReadLE32(bytes + 0);
    uint32_t status = VIMReadLE32(bytes + 4);
    if (reqID != tx.reqSeq) {
        if (reqID < tx.minReqSeq) {
            /* Ignore stale reply left in flight from a superseded transfer. */
            return;
        }
        tx.inFlight = NO;
        if (tx.aborting && tx.pendingOp == kVIMHgfsOpCloseV3) {
            tx.currentHandle = kVIMHgfsInvalidHandle;
        }
        [self failActiveTransferOnQueue:@"Mismatched HGFS reply ID."];
        return;
    }
    tx.inFlight = NO;

    if (tx.aborting) {
        if (tx.pendingOp == kVIMHgfsOpCreateDirV3) {
            if (status == kVIMHgfsStatusSuccess &&
                tx.entryIndex < tx.manifest.entries.count) {
                [tx.createdStack addObject:tx.manifest.entries[tx.entryIndex]];
                tx.cleanupIndex = tx.createdStack.count;
            }
        } else if (tx.pendingOp == kVIMHgfsOpOpenV3) {
            if (status == kVIMHgfsStatusSuccess && length >= 12u) {
                uint32_t openedHandle = VIMReadLE32(bytes + 8);
                if (openedHandle != kVIMHgfsInvalidHandle) {
                    tx.currentHandle = openedHandle;
                    if (tx.entryIndex < tx.manifest.entries.count) {
                        [tx.createdStack addObject:tx.manifest.entries[tx.entryIndex]];
                        tx.cleanupIndex = tx.createdStack.count;
                    }
                }
            }
        } else if (tx.pendingOp == kVIMHgfsOpCloseV3) {
            tx.currentHandle = kVIMHgfsInvalidHandle;
        }
        [self stepActiveTransferOnQueue];
        return;
    }

    switch (tx.pendingOp) {
    case kVIMHgfsOpCreateDirV3:
        if (status != kVIMHgfsStatusSuccess && status != kVIMHgfsStatusFileExists) {
            [self failActiveTransferOnQueue:@"CreateDir failed."];
            return;
        }
        if (status == kVIMHgfsStatusSuccess && tx.entryIndex < tx.manifest.entries.count) {
            [tx.createdStack addObject:tx.manifest.entries[tx.entryIndex]];
        }
        tx.entryIndex++;
        [self stepActiveTransferOnQueue];
        break;

    case kVIMHgfsOpOpenV3:
        if (status != kVIMHgfsStatusSuccess || length < 12u) {
            [self failActiveTransferOnQueue:@"OpenV3 failed."];
            return;
        }
        tx.currentHandle = VIMReadLE32(bytes + 8);
        if (tx.currentHandle == kVIMHgfsInvalidHandle) {
            [self failActiveTransferOnQueue:@"Invalid HGFS file handle."];
            return;
        }
        if (tx.entryIndex < tx.manifest.entries.count) {
            [tx.createdStack addObject:tx.manifest.entries[tx.entryIndex]];
        }
        [self stepActiveTransferOnQueue];
        break;

    case kVIMHgfsOpWriteV3: {
        if (status != kVIMHgfsStatusSuccess || length < 12u) {
            [self failActiveTransferOnQueue:@"WriteV3 failed."];
            return;
        }
        uint32_t written = VIMReadLE32(bytes + 8);
        if (written == 0 || (uint64_t)written > tx.lastChunkLen) {
            [self failActiveTransferOnQueue:@"Invalid HGFS write byte count."];
            return;
        }
        tx.fileOffset += written;
        tx.bytesCommitted += written;
        [self emitTransferProgressOnQueueForTransfer:tx
                                               phase:VIMFileTransferPhaseActive
                                               force:(tx.bytesCommitted >= tx.manifest.totalBytes)];
        if ((uint64_t)written < tx.lastChunkLen) {
            if (tx.fileOffset > (uint64_t)INT64_MAX ||
                lseek(tx.currentFD, (off_t)tx.fileOffset, SEEK_SET) < 0) {
                [self failActiveTransferOnQueue:@"Seek after partial HGFS write failed."];
                return;
            }
        }
        [self stepActiveTransferOnQueue];
        break;
    }

    case kVIMHgfsOpCloseV3:
        tx.currentHandle = kVIMHgfsInvalidHandle;
        if (status != kVIMHgfsStatusSuccess) {
            [self failActiveTransferOnQueue:@"CloseV3 failed."];
            return;
        }
        tx.completedFiles++;
        tx.entryIndex++;
        [self stepActiveTransferOnQueue];
        break;

    default:
        [self failActiveTransferOnQueue:@"Unexpected HGFS op."];
        break;
    }
}

- (void)startStagingTransferOnQueue:(nullable VIMStageManifest *)manifest
                   stagingDirCPData:(nullable NSData *)stagingDirCPData
                              isDnD:(BOOL)isDnD
                          sessionID:(uint32_t)sessionID
{
    VIMV4TransportState *t = isDnD ? _dndTransport : _cpTransport;
    uint32_t doneCmd = isDnD ? kDnDCmdGetFilesDone : kCPCmdGetFilesDone;
    NSArray<NSString *> *stagingComponents =
        stagingDirCPData.length ? VIMParseGuestCPNameBuffer(stagingDirCPData.bytes, stagingDirCPData.length) : nil;
    VIMTCLOChannel *hgfsCh = [self guestHGFSChannelOnQueue];

    if (_activeTransfer) {
        [self finishActiveTransferOnQueueSuccess:NO];
    }

    if (!manifest.entries.count || !stagingComponents.count || !hgfsCh) {
        if (t.ready) {
            [self sendV4MessageOnQueueCmd:doneCmd
                                transport:t
                                sessionID:sessionID
                                   status:kDnDCPMsgStatusError
                                       p1:0 p2:0 p3:0 p4:0
                                   binary:stagingDirCPData];
        }
        if (isDnD && sessionID == _dndTransport.sessionID) {
            [self resetActiveDnDStateOnQueue];
        }
        return;
    }

    VIMHGFSStageTransfer *tx = [VIMHGFSStageTransfer new];
    tx.isDnD = isDnD;
    tx.sessionID = sessionID;
    tx.hgfsChannelID = hgfsCh.channelID;
    tx.dndInstanceID = isDnD ? _dndActiveInstanceID : 0u;
    tx.minReqSeq = _hgfsNextReqSeq + 1u;
    tx.stagingComponents = stagingComponents;
    tx.stagingDirCPData = stagingDirCPData;
    tx.manifest = manifest;
    NSUInteger fileCount = 0;
    for (VIMStageEntry *e in manifest.entries) {
        if (!e.isDirectory) {
            fileCount++;
        }
    }
    tx.totalFiles = fileCount > 0 ? fileCount : manifest.entries.count;
    tx.completedFiles = 0;
    tx.currentItemName = manifest.topRelNames.firstObject ?: @"";
    tx.startTimeUs = VIMMonotonicUs();
    tx.lastProgressEmitUs = 0;
    if (stagingComponents.count >= 2 &&
        ([stagingComponents[1] isEqualToString:@"drive"] ||
         [stagingComponents[1] isEqualToString:@"unc"])) {
        tx.caseType = kVIMHgfsCaseInsensitive;
    } else {
        tx.caseType = kVIMHgfsCaseDefault;
    }

    _activeTransfer = tx;
    [self emitTransferProgressOnQueueForTransfer:tx phase:VIMFileTransferPhaseActive force:YES];
    [self stepActiveTransferOnQueue];
}

#pragma mark - CopyPaste V4 & DnD V4 Dispatchers

- (void)dispatchCopyPasteV4OnQueue:(uint32_t)cmd
                          sessionID:(uint32_t)sessionID
                                 p3:(uint32_t)p3
                             binary:(nullable const uint8_t *)binary
                         binarySize:(uint32_t)binarySize
{
    switch (cmd) {
    case kDnDCPCmdPing: {
        uint32_t hostCaps = kDnDCPCapValid | kDnDCPCapCP |
                            kDnDCPCapPlainTextCP | kDnDCPCapImageCP |
                            kDnDCPCapFileCP | kDnDCPCapBigBuffer;
        uint32_t resolved = (p3 & hostCaps) | kDnDCPCapValid;
        _cpTransport.ready = YES;
        _cpTransport.caps = resolved;
        _cpPollInflight = NO;

        [self enqueueV4PacketOnQueue:kDnDCPCmdPingReply
                           transport:_cpTransport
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
        [self sendNextV4ChunkOnQueueForTransport:_cpTransport];
        break;

    case kCPCmdSendClipboard:
        _cpPollInflight = NO;
        _cpLastFileSessionID = 0;
        _cpLastFileManifest = nil;
        if (binary != NULL && binarySize > 0) {
            [self unserializeAndPublishGuestClipboardOnQueue:binary
                                                      length:binarySize];
        }
        break;

    case kCPCmdRequestFiles: {
        NSData *cpData = (binary != NULL && binarySize > 0)
            ? [NSData dataWithBytes:binary length:binarySize]
            : nil;
        if (!_cpLastFileManifest ||
            (sessionID != 0 && sessionID != _cpLastFileSessionID)) {
            if (_cpTransport.ready) {
                [self sendV4MessageOnQueueCmd:kCPCmdGetFilesDone
                                    transport:_cpTransport
                                    sessionID:sessionID
                                       status:kDnDCPMsgStatusError
                                           p1:0 p2:0 p3:0 p4:0
                                       binary:cpData];
            }
            break;
        }
        [self startStagingTransferOnQueue:_cpLastFileManifest
                         stagingDirCPData:cpData
                                    isDnD:NO
                                sessionID:sessionID];
        break;
    }

    default:
        break;
    }
}

- (void)handleCopyPasteV4RxOnQueue:(const uint8_t *)packet length:(size_t)packetSize
{
    if (!self.clipboardSyncEnabled) {
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    [self handleV4RxOnQueue:packet
                     length:packetSize
                  transport:_cpTransport
                   dispatch:^(uint32_t cmd, uint32_t sessionID, uint32_t status,
                              uint32_t p1, uint32_t p2, uint32_t p3,
                              const uint8_t * _Nullable binary, uint32_t binarySize) {
        (void)status; (void)p1; (void)p2;
        [weakSelf dispatchCopyPasteV4OnQueue:cmd
                                   sessionID:sessionID
                                          p3:p3
                                      binary:binary
                                  binarySize:binarySize];
    }];
}

- (void)dispatchDnDV4OnQueue:(uint32_t)cmd
                    sessionID:(uint32_t)sessionID
                           p1:(uint32_t)p1
                           p3:(uint32_t)p3
                       binary:(nullable const uint8_t *)binary
                   binarySize:(uint32_t)binarySize
{
    switch (cmd) {
    case kDnDCPCmdPing: {
        uint32_t hostCaps = kDnDCPCapValid | kDnDCPCapDnD |
                            kDnDCPCapPlainTextDnD | kDnDCPCapImageDnD |
                            kDnDCPCapFileDnD | kDnDCPCapBigBuffer;
        uint32_t resolved = (p3 & hostCaps) | kDnDCPCapValid;
        _dndTransport.ready = YES;
        _dndTransport.caps = resolved;

        os_unfair_lock_lock(&_propLock);
        _dndReadySnapshot = ((resolved & kDnDCPCapFileDnD) != 0);
        os_unfair_lock_unlock(&_propLock);

        [self enqueueV4PacketOnQueue:kDnDCPCmdPingReply
                           transport:_dndTransport
                           sessionID:0
                              status:kDnDCPMsgStatusSuccess
                                  p1:4 p2:0 p3:resolved p4:0
                          binarySize:0 payloadOffset:0
                             payload:NULL payloadSize:0];
        [self notifyStateChanged];
        break;
    }

    case kDnDCPCmdRequestNext:
        [self sendNextV4ChunkOnQueueForTransport:_dndTransport];
        break;

    case kDnDCmdSrcDragBeginDone:
        if (_dndDragActive && sessionID == _dndTransport.sessionID) {
            _dndDragBeginAcked = YES;
            [self enqueueV4PacketOnQueue:kDnDCmdMoveMouse
                               transport:_dndTransport
                               sessionID:sessionID
                                  status:kDnDCPMsgStatusSuccess
                                      p1:(uint32_t)(int32_t)llround(_dndLastPoint.x)
                                      p2:(uint32_t)(int32_t)llround(_dndLastPoint.y)
                                      p3:0 p4:0
                              binarySize:0 payloadOffset:0
                                 payload:NULL payloadSize:0];
            if (_dndDropPending) {
                _dndDropPending = NO;
                [self enqueueV4PacketOnQueue:kDnDCmdSrcDrop
                                   transport:_dndTransport
                                   sessionID:sessionID
                                      status:kDnDCPMsgStatusSuccess
                                          p1:(uint32_t)(int32_t)llround(_dndPendingDropPoint.x)
                                          p2:(uint32_t)(int32_t)llround(_dndPendingDropPoint.y)
                                          p3:0 p4:0
                                  binarySize:0 payloadOffset:0
                                     payload:NULL payloadSize:0];
            }
        }
        break;

    case kDnDCmdUpdateFeedback:
        if (_dndDragActive && sessionID == _dndTransport.sessionID) {
            _dndFeedback = p1;
        }
        break;

    case kDnDCmdSrcDropDone: {
        NSData *cpData = (binary != NULL && binarySize > 0)
            ? [NSData dataWithBytes:binary length:binarySize]
            : nil;
        if (!_dndDragActive || sessionID != _dndTransport.sessionID || !_dndManifest) {
            if (_dndTransport.ready) {
                [self sendV4MessageOnQueueCmd:kDnDCmdGetFilesDone
                                    transport:_dndTransport
                                    sessionID:sessionID
                                       status:kDnDCPMsgStatusError
                                           p1:0 p2:0 p3:0 p4:0
                                       binary:cpData];
            }
            break;
        }
        _dndWaitingGetFilesDone = YES;
        [self startStagingTransferOnQueue:_dndManifest
                         stagingDirCPData:cpData
                                    isDnD:YES
                                sessionID:sessionID];
        break;
    }

    case kDnDCmdSrcCancel:
    case kDnDCmdDestCancel:
        if (_dndDragActive && (sessionID == 0 || sessionID == _dndTransport.sessionID)) {
            if (_activeTransfer && _activeTransfer.isDnD) {
                [self failActiveTransferOnQueue:@"DnD canceled by guest."];
            } else {
                [self resetActiveDnDStateOnQueue];
            }
        }
        break;

    default:
        break;
    }
}

- (void)handleDnDV4RxOnQueue:(const uint8_t *)packet length:(size_t)packetSize
{
    if (!self.dragAndDropEnabled) {
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    [self handleV4RxOnQueue:packet
                     length:packetSize
                  transport:_dndTransport
                   dispatch:^(uint32_t cmd, uint32_t sessionID, uint32_t status,
                              uint32_t p1, uint32_t p2, uint32_t p3,
                              const uint8_t * _Nullable binary, uint32_t binarySize) {
        (void)status; (void)p2;
        [weakSelf dispatchDnDV4OnQueue:cmd
                             sessionID:sessionID
                                    p1:p1
                                    p3:p3
                                binary:binary
                            binarySize:binarySize];
    }];
}

- (void)sendHostClipboardOnQueueText:(nullable NSData *)textUTF8
                                 png:(nullable NSData *)pngData
                            fileURLs:(nullable NSArray<NSURL *> *)fileURLs
                         changeCount:(NSInteger)changeCount
{
    if (!self.clipboardSyncEnabled) {
        return;
    }

    /* Always mirror plain text into legacy V1 XP clipboard over VIM_VMPORT_SOCKET,
     * even when toolbox-dnd V4 is absent (e.g. older Windows XP VMware Tools). */
    os_unfair_lock_lock(&_propLock);
    BOOL v1Same = (changeCount == _lastV1SyncedChangeCount);
    os_unfair_lock_unlock(&_propLock);
    if (textUTF8.length > 0 && !v1Same) {
        NSData *crlf = VIMNormalizeLFToCRLF(textUTF8.bytes, textUTF8.length,
                                            VIM_VMPORT_CLIP_V1_MAX_LEN);
        if (crlf.length > 0) {
            os_unfair_lock_lock(&_propLock);
            _lastV1SyncedChangeCount = changeCount;
            os_unfair_lock_unlock(&_propLock);

            NSData *normV1 = VIMNormalizeCRLFToLF(crlf.bytes, crlf.length);
            _lastH2GTextHash = VIMFNV1a64(normV1.bytes, normV1.length);
            _lastH2GTextLen = (uint32_t)normV1.length;

            if (_peerFD >= 0) {
                [self sendWireOpOnQueue:VIM_VMPORT_CLIP_V1_H2G
                                    seq:0
                                  bytes:crlf.bytes
                                 length:crlf.length];
                _pendingV1H2GData = nil;
            } else {
                _pendingV1H2GData = crlf;
            }
        }
    }

    if (!_cpTransport.ready) {
        _syncRequestedBeforeReady = YES;
        return;
    }

    VIMStageManifest *manifest = nil;
    NSData *fileListData = nil;
    if (fileURLs.count > 0 && (_cpTransport.caps & kDnDCPCapFileCP)) {
        manifest = VIMBuildStageManifestFromURLs(fileURLs);
        if (manifest) {
            fileListData = [self serializeCPFileListForManifest:manifest];
        }
    }

    NSData *effectiveText = fileListData ? nil : textUTF8;
    NSData *effectivePNG = fileListData ? nil : pngData;

    if (effectiveText.length > 0) {
        NSData *norm = VIMNormalizeCRLFToLF(effectiveText.bytes, effectiveText.length);
        _lastH2GTextHash = VIMFNV1a64(norm.bytes, norm.length);
        _lastH2GTextLen = (uint32_t)norm.length;
    }
    if (effectivePNG.length > 0) {
        _lastH2GPngHash = VIMFNV1a64(effectivePNG.bytes, effectivePNG.length);
        _lastH2GPngLen = (uint32_t)effectivePNG.length;
    }

    if (!effectiveText.length && !effectivePNG.length && !fileListData.length) {
        return;
    }

    NSData *serialized = [self serializeClipboardText:effectiveText
                                                  png:effectivePNG
                                             fileList:fileListData];
    if (!serialized.length || serialized.length > kVMPortCPV4MaxBinary) {
        return;
    }

    os_unfair_lock_lock(&_propLock);
    _lastSyncedChangeCount = changeCount;
    os_unfair_lock_unlock(&_propLock);

    uint32_t nextSess = _cpTransport.sessionID + 1u;
    if (nextSess == 0) {
        nextSess = 1u;
    }
    _cpTransport.sessionID = nextSess;

    if (fileListData.length > 0) {
        _cpLastFileSessionID = nextSess;
        _cpLastFileManifest = manifest;
    } else {
        _cpLastFileSessionID = 0;
        _cpLastFileManifest = nil;
    }

    [self sendV4MessageOnQueueCmd:kCPCmdRecvClipboard
                        transport:_cpTransport
                        sessionID:nextSess
                           status:kDnDCPMsgStatusSuccess
                               p1:4 p2:0 p3:0 p4:0
                           binary:serialized];
}

#pragma mark - Public Event-Driven Clipboard & Drag-and-Drop API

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

    NSArray<NSURL *> *rawFileURLs =
        [pb readObjectsForClasses:@[NSURL.class]
                          options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    NSArray<NSURL *> *safeFileURLs = VIMFilterSafeTopLevelFileURLs(rawFileURLs);

    uint32_t maxPayload = kVMPortCPV4MaxBinary - 256u;
    NSData *textUTF8 = nil;
    NSString *str = safeFileURLs.count ? nil : [pb stringForType:NSPasteboardTypeString];
    if (str.length > 0) {
        NSData *raw = [str dataUsingEncoding:NSUTF8StringEncoding];
        if (raw.length > 0) {
            textUTF8 = (raw.length > maxPayload)
                ? [raw subdataWithRange:NSMakeRange(0, maxPayload)]
                : raw;
        }
    }

    NSData *pngData = nil;
    if (!safeFileURLs.count && !textUTF8.length) {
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

    if (!safeFileURLs.count && !textUTF8.length && !pngData.length) {
        os_unfair_lock_lock(&_propLock);
        _lastSyncedChangeCount = changeCount;
        os_unfair_lock_unlock(&_propLock);
        return;
    }

    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        [weakSelf sendHostClipboardOnQueueText:textUTF8
                                           png:pngData
                                      fileURLs:safeFileURLs.count ? safeFileURLs : nil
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
        if (!strongSelf || !strongSelf.clipboardSyncEnabled || !strongSelf->_cpTransport.ready) {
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
            !strongSelf->_cpTransport.txBuf &&
            !strongSelf->_cpTransport.rxBuf &&
            dnd.queue.count == 0) {
            uint32_t nextSess = strongSelf->_cpTransport.sessionID + 1u;
            if (nextSess == 0) {
                nextSess = 1u;
            }
            strongSelf->_cpTransport.sessionID = nextSess;
            if ([strongSelf enqueueV4PacketOnQueue:kCPCmdRequestClipboard
                                         transport:strongSelf->_cpTransport
                                         sessionID:nextSess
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

- (void)beginHostDragOnQueueWithFileURLs:(NSArray<NSURL *> *)fileURLs
                             atGuestPoint:(CGPoint)guestPoint
{
    if (!self.dragAndDropEnabled || !_dndTransport.ready ||
        !(_dndTransport.caps & kDnDCPCapFileDnD)) {
        return;
    }

    VIMStageManifest *manifest = VIMBuildStageManifestFromURLs(fileURLs);
    NSData *fileListData = manifest ? [self serializeCPFileListForManifest:manifest] : nil;
    if (!manifest || !fileListData) {
        return;
    }
    NSData *serialized = [self serializeClipboardText:nil png:nil fileList:fileListData];
    if (!serialized.length || serialized.length > kVMPortCPV4MaxBinary) {
        return;
    }

    uint32_t nextSess = _dndTransport.sessionID + 1u;
    if (nextSess == 0) {
        nextSess = 1u;
    }
    _dndTransport.sessionID = nextSess;
    _dndActiveInstanceID = ++_dndDragInstanceCounter;
    if (_activeTransfer && _activeTransfer.isDnD) {
        [self failActiveTransferOnQueue:@"Superseded by new drag."];
    }

    _dndManifest = manifest;
    _dndDragActive = YES;
    _dndDragBeginAcked = NO;
    _dndDropPending = NO;
    _dndWaitingGetFilesDone = NO;
    _dndLastPoint = guestPoint;
    _dndFeedback = kDnDDropEffectCopy;

    os_unfair_lock_lock(&_propLock);
    _dndActiveSnapshot = YES;
    os_unfair_lock_unlock(&_propLock);

    [self sendV4MessageOnQueueCmd:kDnDCmdSrcDragBegin
                        transport:_dndTransport
                        sessionID:nextSess
                           status:kDnDCPMsgStatusSuccess
                               p1:4 p2:0 p3:0 p4:0
                           binary:serialized];
}

- (BOOL)canAcceptHostDragWithFileURLs:(NSArray<NSURL *> *)fileURLs
{
    if (!self.dragAndDropReady) {
        return NO;
    }
    return VIMFilterSafeTopLevelFileURLs(fileURLs).count > 0;
}

- (BOOL)beginHostDragWithFileURLs:(NSArray<NSURL *> *)fileURLs
                     atGuestPoint:(CGPoint)guestPoint
{
    if (!self.dragAndDropReady) {
        return NO;
    }
    NSArray<NSURL *> *safeURLs = VIMFilterSafeTopLevelFileURLs(fileURLs);
    if (!safeURLs.count) {
        return NO;
    }

    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        [weakSelf beginHostDragOnQueueWithFileURLs:safeURLs atGuestPoint:guestPoint];
    });
    return YES;
}

- (void)updateHostDragAtGuestPoint:(CGPoint)guestPoint
{
    if (!self.dragAndDropEnabled) {
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf || !strongSelf.dragAndDropEnabled ||
            !strongSelf->_dndDragActive || strongSelf->_dndDropPending ||
            strongSelf->_dndWaitingGetFilesDone) {
            return;
        }
        strongSelf->_dndLastPoint = guestPoint;
        if (strongSelf->_dndDragBeginAcked) {
            [strongSelf enqueueV4PacketOnQueue:kDnDCmdMoveMouse
                                     transport:strongSelf->_dndTransport
                                     sessionID:strongSelf->_dndTransport.sessionID
                                        status:kDnDCPMsgStatusSuccess
                                            p1:(uint32_t)(int32_t)llround(guestPoint.x)
                                            p2:(uint32_t)(int32_t)llround(guestPoint.y)
                                            p3:0 p4:0
                                    binarySize:0 payloadOffset:0
                                       payload:NULL payloadSize:0];
        }
    });
}

- (void)cancelHostDrag
{
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf || !strongSelf->_dndDragActive) {
            return;
        }
        uint32_t sess = strongSelf->_dndTransport.sessionID;
        if (strongSelf->_activeTransfer && strongSelf->_activeTransfer.isDnD) {
            strongSelf->_activeTransfer.canceledByUser = YES;
            [strongSelf emitTransferProgressOnQueueForTransfer:strongSelf->_activeTransfer
                                                         phase:VIMFileTransferPhaseCanceling
                                                         force:YES];
            [strongSelf failActiveTransferOnQueue:@"Host canceled drop transfer."];
            return;
        }
        if (strongSelf->_dndTransport.ready && !strongSelf->_dndWaitingGetFilesDone) {
            [strongSelf enqueueV4PacketOnQueue:kDnDCmdSrcCancel
                                     transport:strongSelf->_dndTransport
                                     sessionID:sess
                                        status:kDnDCPMsgStatusCancel
                                            p1:0 p2:0 p3:0 p4:0
                                    binarySize:0 payloadOffset:0
                                       payload:NULL payloadSize:0];
        } else if (strongSelf->_dndWaitingGetFilesDone && strongSelf->_dndTransport.ready) {
            [strongSelf enqueueV4PacketOnQueue:kDnDCmdGetFilesDone
                                     transport:strongSelf->_dndTransport
                                     sessionID:sess
                                        status:kDnDCPMsgStatusError
                                            p1:0 p2:0 p3:0 p4:0
                                    binarySize:0 payloadOffset:0
                                       payload:NULL payloadSize:0];
        }
        [strongSelf resetActiveDnDStateOnQueue];
    });
}

- (void)cancelActiveFileTransfer
{
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        VIMHGFSStageTransfer *tx = strongSelf->_activeTransfer;
        if (!tx) {
            return;
        }
        tx.canceledByUser = YES;
        [strongSelf emitTransferProgressOnQueueForTransfer:tx
                                                     phase:VIMFileTransferPhaseCanceling
                                                     force:YES];
        if (strongSelf->_tcloChannels[@(tx.hgfsChannelID)] != nil) {
            [strongSelf failActiveTransferOnQueue:@"User canceled transfer."];
        } else {
            [strongSelf finishActiveTransferOnQueueSuccess:NO];
        }
    });
}

- (BOOL)performHostDropWithFileURLs:(NSArray<NSURL *> *)fileURLs
                       atGuestPoint:(CGPoint)guestPoint
{
    if (!self.dragAndDropEnabled || !self.dragAndDropReady) {
        return NO;
    }
    NSArray<NSURL *> *safeURLs = VIMFilterSafeTopLevelFileURLs(fileURLs);
    if (!safeURLs.count) {
        return NO;
    }

    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf || !strongSelf.dragAndDropEnabled ||
            !strongSelf->_dndTransport.ready) {
            return;
        }
        if (!strongSelf->_dndDragActive) {
            [strongSelf beginHostDragOnQueueWithFileURLs:safeURLs
                                            atGuestPoint:guestPoint];
        }
        if (!strongSelf->_dndDragActive) {
            return;
        }
        strongSelf->_dndLastPoint = guestPoint;
        strongSelf->_dndPendingDropPoint = guestPoint;
        if (strongSelf->_dndDragBeginAcked) {
            strongSelf->_dndDropPending = NO;
            [strongSelf enqueueV4PacketOnQueue:kDnDCmdMoveMouse
                                     transport:strongSelf->_dndTransport
                                     sessionID:strongSelf->_dndTransport.sessionID
                                        status:kDnDCPMsgStatusSuccess
                                            p1:(uint32_t)(int32_t)llround(guestPoint.x)
                                            p2:(uint32_t)(int32_t)llround(guestPoint.y)
                                            p3:0 p4:0
                                    binarySize:0 payloadOffset:0
                                       payload:NULL payloadSize:0];
            [strongSelf enqueueV4PacketOnQueue:kDnDCmdSrcDrop
                                     transport:strongSelf->_dndTransport
                                     sessionID:strongSelf->_dndTransport.sessionID
                                        status:kDnDCPMsgStatusSuccess
                                            p1:(uint32_t)(int32_t)llround(guestPoint.x)
                                            p2:(uint32_t)(int32_t)llround(guestPoint.y)
                                            p3:0 p4:0
                                    binarySize:0 payloadOffset:0
                                       payload:NULL payloadSize:0];
        } else {
            strongSelf->_dndDropPending = YES;
        }
    });
    return YES;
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

- (void)noteGuestDisplayWidth:(uint32_t)width height:(uint32_t)height
{
    if (!width || !height) return;
    dispatch_async(_queue, ^{
        if (self->_peerFD < 0) return;
        VimVmportSvgaEvent event = { .kind = VIM_VMPORT_SVGA_EVENT_MODE_CHANGED,
                                     .width = width, .height = height };
        [self handleSVGAEventOnQueue:event];
    });
}

- (void)requestGuestResolution:(CGSize)pixels
{
    if (!self.autoFitEnabled || !self.resolutionRequestsEnabled) {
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
            VIMVMwareToolsController *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            CGSize sz = strongSelf.guestScreenSize;
            if (hz > 0 && sz.width >= 640 && sz.height >= 480) {
                [strongSelf triggerHzSyncOnQueue:(uint32_t)llround(sz.width)
                                          height:(uint32_t)llround(sz.height)];
            } else {
                [strongSelf sendStateSyncOnQueue];
            }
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
    if (!self.resolutionRequestsEnabled) {
        return;
    }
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

- (void)dispatchPendingDisplayScalingOnQueue:(uint64_t)expectedGen
{
    if (expectedGen != _scaleSyncGen || _guestDisplayScalingUnsupported || _desiredScalePercent < 100) {
        return;
    }
    VIMTCLOChannel *dnd = [self findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
    if (!dnd) {
        return;
    }
    CGSize cur = self.guestScreenSize;
    uint32_t w = (cur.width >= 320 && cur.height >= 200) ? (uint32_t)llround(cur.width) : _desiredScaleForW;
    uint32_t h = (cur.width >= 320 && cur.height >= 200) ? (uint32_t)llround(cur.height) : _desiredScaleForH;
    if (w == 0 || h == 0) {
        w = 1920u;
        h = 1080u;
    }
    NSData *cmd = VIMBuildDisplayScalingXDRCommand(_desiredScalePercent,
                                                   _desiredScaleLiveReset,
                                                   YES,
                                                   w,
                                                   h,
                                                   _desiredScalePercent);
    [self enqueueTCLOCommandData:cmd onChannel:dnd];
    if (_debugEnabled) {
        fprintf(stderr, "vim-vmport: enqueue ghi.guest.setDisplayScaling %u%% (%ux%u, live=%d)\n",
                _desiredScalePercent, w, h, _desiredScaleLiveReset ? 1 : 0);
    }
}

- (void)scheduleDisplayScalingSettleOnQueueMs:(uint64_t)delayMs
{
    uint64_t gen = ++_scaleSyncGen;
    if (delayMs == 0) {
        [self dispatchPendingDisplayScalingOnQueue:gen];
        return;
    }
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delayMs * NSEC_PER_MSEC)),
                   _queue, ^{
        [weakSelf dispatchPendingDisplayScalingOnQueue:gen];
    });
}

- (void)requestGuestDisplayScalingPercent:(uint32_t)percent
                            forScreenSize:(CGSize)pixels
                                liveReset:(BOOL)liveReset
{
    uint32_t clamped = VIMClampDisplayScalePercent(percent);
    uint32_t w = (pixels.width >= 320 && pixels.width <= 16384) ? (uint32_t)llround(pixels.width) : 0u;
    uint32_t h = (pixels.height >= 200 && pixels.height <= 16384) ? (uint32_t)llround(pixels.height) : 0u;

    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        strongSelf->_desiredScalePercent = clamped;
        if (w > 0 && h > 0) {
            strongSelf->_desiredScaleForW = w;
            strongSelf->_desiredScaleForH = h;
        }
        strongSelf->_desiredScaleLiveReset = liveReset;
        if (strongSelf->_guestDisplayScalingUnsupported) {
            return;
        }
        CGSize cur = strongSelf.guestScreenSize;
        BOOL modePending = strongSelf->_pendingResActive ||
            (w > 0 && h > 0 &&
             ((uint32_t)llround(cur.width) != w || (uint32_t)llround(cur.height) != h));
        if (modePending) {
            strongSelf->_waitingForModeBeforeScale = YES;
            /* Fallback settle in case SVGA mode was already equal or event lagged. */
            [strongSelf scheduleDisplayScalingSettleOnQueueMs:750];
        } else {
            strongSelf->_waitingForModeBeforeScale = NO;
            [strongSelf scheduleDisplayScalingSettleOnQueueMs:50];
        }
    });
}

- (void)resetGuestDisplayScaling
{
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        VIMVMwareToolsController *strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        strongSelf->_desiredScalePercent = 0;
        strongSelf->_waitingForModeBeforeScale = NO;
        strongSelf->_scaleSyncGen++;
        if (strongSelf->_guestDisplayScalingUnsupported) {
            return;
        }
        VIMTCLOChannel *dnd = [strongSelf findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
        if (dnd && strongSelf.lastAppliedDisplayScalePercent != 0) {
            NSData *cmd = VIMBuildDisplayScalingXDRCommand(0u, YES, NO, 0u, 0u, 0u);
            [strongSelf enqueueTCLOCommandData:cmd onChannel:dnd];
        }
    });
}

- (BOOL)autoDisplayScalingEnabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL e = _autoDisplayScalingEnabled;
    os_unfair_lock_unlock(&_propLock);
    return e;
}

- (void)setAutoDisplayScalingEnabled:(BOOL)enabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_autoDisplayScalingEnabled != enabled);
    _autoDisplayScalingEnabled = enabled;
    os_unfair_lock_unlock(&_propLock);
    if (changed) {
        [self notifyStateChanged];
    }
}

- (BOOL)guestSupportsLiveDisplayScaling
{
    os_unfair_lock_lock(&_propLock);
    BOOL s = _guestSupportsLiveDisplayScaling;
    os_unfair_lock_unlock(&_propLock);
    return s;
}

- (void)setGuestSupportsLiveDisplayScaling:(BOOL)supported
{
    os_unfair_lock_lock(&_propLock);
    _guestSupportsLiveDisplayScaling = supported;
    os_unfair_lock_unlock(&_propLock);
}

- (uint32_t)lastAppliedDisplayScalePercent
{
    os_unfair_lock_lock(&_propLock);
    uint32_t pct = _lastAppliedDisplayScalePercent;
    os_unfair_lock_unlock(&_propLock);
    return pct;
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

- (BOOL)shouldMapRootSharedFolder
{
    return (_hgfs && vim_hgfs_is_enabled(_hgfs) && vim_hgfs_share_count(_hgfs) > 0);
}

- (void)syncGuestSharedFolderMappingOnQueue:(nullable VIMTCLOChannel *)targetChannel
{
    VIMTCLOChannel *dnd = targetChannel ?: [self findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
    if (!dnd) {
        return;
    }
    BOOL map = [self shouldMapRootSharedFolder];
    [self enqueueTCLOString:(map
                                 ? @"Set_Option mapRootHgfsShare 1"
                                 : @"Set_Option mapRootHgfsShare 0")
                  onChannel:dnd];
}

- (void)scheduleGuestSharedFolderMappingSync
{
    __weak VIMVMwareToolsController *weakSelf = self;
    dispatch_async(_queue, ^{
        [weakSelf syncGuestSharedFolderMappingOnQueue:nil];
    });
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
    if (vim_hgfs_is_enabled(_hgfs) != enabled) {
        vim_hgfs_set_enabled(_hgfs, enabled);
        [self scheduleGuestSharedFolderMappingSync];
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
                strongSelf->_cpLastFileSessionID = 0;
                strongSelf->_cpLastFileManifest = nil;
                strongSelf->_pendingV1H2GData = nil;
                [strongSelf cancelActiveTransferOnQueue:NO];
                if (strongSelf->_peerFD >= 0) {
                    [strongSelf sendWireOpOnQueue:VIM_VMPORT_CLIP_V1_H2G
                                              seq:0 bytes:NULL length:0];
                }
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

- (BOOL)dragAndDropEnabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL e = _dragAndDropEnabled;
    os_unfair_lock_unlock(&_propLock);
    return e;
}

- (void)setDragAndDropEnabled:(BOOL)enabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_dragAndDropEnabled != enabled);
    _dragAndDropEnabled = enabled;
    os_unfair_lock_unlock(&_propLock);

    if (changed) {
        __weak VIMVMwareToolsController *weakSelf = self;
        dispatch_async(_queue, ^{
            VIMVMwareToolsController *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            if (!enabled && strongSelf->_dndDragActive) {
                if (strongSelf->_activeTransfer && strongSelf->_activeTransfer.isDnD) {
                    [strongSelf failActiveTransferOnQueue:@"DnD disabled."];
                } else {
                    [strongSelf resetActiveDnDStateOnQueue];
                }
            }
            VIMTCLOChannel *dnd = [strongSelf findTCLOChannelForAppOnQueue:@"toolbox-dnd"];
            if (dnd) {
                [strongSelf enqueueTCLOString:(enabled
                                                  ? @"Set_Option enableDnD 1"
                                                  : @"Set_Option enableDnD 0")
                                    onChannel:dnd];
            }
        });
        [self notifyStateChanged];
    }
}

- (BOOL)dragAndDropReady
{
    os_unfair_lock_lock(&_propLock);
    BOOL r = (_dragAndDropEnabled && _dndReadySnapshot);
    os_unfair_lock_unlock(&_propLock);
    return r;
}

- (BOOL)guestDragAndDropActive
{
    os_unfair_lock_lock(&_propLock);
    BOOL a = _dndActiveSnapshot;
    os_unfair_lock_unlock(&_propLock);
    return a;
}

- (BOOL)autoFitEnabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL e = _autoFitEnabled;
    os_unfair_lock_unlock(&_propLock);
    return e;
}

- (BOOL)resolutionRequestsEnabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL e = _resolutionRequestsEnabled;
    os_unfair_lock_unlock(&_propLock);
    return e;
}

- (void)setResolutionRequestsEnabled:(BOOL)enabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_resolutionRequestsEnabled != enabled);
    _resolutionRequestsEnabled = enabled;
    os_unfair_lock_unlock(&_propLock);

    if (changed && !enabled) {
        dispatch_async(_queue, ^{
            [self finishResolutionOnQueue];
        });
    }
}

- (BOOL)guestResolutionCapable
{
    os_unfair_lock_lock(&_propLock);
    BOOL capable = (_connected && _guestResolutionCapableSnapshot);
    os_unfair_lock_unlock(&_propLock);
    return capable;
}

- (void)setAutoFitEnabled:(BOOL)enabled
{
    os_unfair_lock_lock(&_propLock);
    BOOL changed = (_autoFitEnabled != enabled);
    _autoFitEnabled = enabled;
    os_unfair_lock_unlock(&_propLock);

    if (changed) {
        if (!enabled) {
            // Drop unsent work, reconnect retries and fallback on a late reply.
            // A refresh-rate nudge has its own restore and must still finish.
            dispatch_async(_queue, ^{
                if (self->_resolutionKind == VIMResolutionAutoFit) {
                    [self finishResolutionOnQueue];
                }
                os_unfair_lock_lock(&self->_propLock);
                [self->_guestInfoDict removeObjectForKey:@"guestinfo.qemu.resolution"];
                os_unfair_lock_unlock(&self->_propLock);
            });
        }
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
    return [self addSharedFolderNamed:name path:path readOnly:readOnly enableSharing:NO error:error];
}

- (BOOL)addSharedFolderNamed:(NSString *)name
                        path:(NSString *)path
                    readOnly:(BOOL)readOnly
               enableSharing:(BOOL)enableSharing
                       error:(NSError **)error
{
    if (!_hgfs) {
        if (error) {
            *error = VIMVMwareToolsError(EINVAL, @"HGFS server is unavailable.");
        }
        return NO;
    }
    char errbuf[256] = { 0 };
    BOOL ok = vim_hgfs_register_share(_hgfs, name.UTF8String,
                                      path.fileSystemRepresentation,
                                      readOnly, enableSharing, errbuf, sizeof(errbuf));
    if (!ok) {
        if (error) {
            *error = VIMVMwareToolsError(EINVAL, errbuf[0]
                                         ? @(errbuf)
                                         : @"Could not add shared folder.");
        }
        return NO;
    }
    [self scheduleGuestSharedFolderMappingSync];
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
        [self scheduleGuestSharedFolderMappingSync];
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

    vim_hgfs_set_enabled(_hgfs, VIMWindowsPreferenceEnabled(config, @"SharedFoldersEnabled"));
    self.clipboardSyncEnabled = VIMWindowsPreferenceEnabled(config, @"ClipboardSyncEnabled");

    NSNumber *dndEnabled = config[@"DragAndDropEnabled"];
    self.dragAndDropEnabled = [dndEnabled isKindOfClass:NSNumber.class]
        ? dndEnabled.boolValue
        : YES;

    self.autoFitEnabled = VIMWindowsPreferenceEnabled(config, @"AutoFitEnabled");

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

    [self scheduleGuestSharedFolderMappingSync];
    [self notifyStateChanged];
}

- (NSDictionary<NSString *, id> *)configurationDictionary
{
    return @{
        @"SharedFolders": self.sharedFolders,
        @"SharedFoldersEnabled": @(self.sharedFoldersEnabled),
        @"ClipboardEnabled": @(self.clipboardSyncEnabled),
        @"ClipboardSyncEnabled": @(self.clipboardSyncEnabled),
        @"DragAndDropEnabled": @(self.dragAndDropEnabled),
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
