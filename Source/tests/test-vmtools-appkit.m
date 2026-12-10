#import <AppKit/AppKit.h>
#import "../VirtualIntelMac/VIMHGFSServer.h"
#import "../VirtualIntelMac/VIMVMwareToolsController.h"
#import "../Shared/vim-vmport-wire.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static inline uint32_t rd32(const void *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t rd64(const void *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void wr32(void *p, uint32_t v)
{
    memcpy(p, &v, sizeof(v));
}

static inline void wr64(void *p, uint64_t v)
{
    memcpy(p, &v, sizeof(v));
}

static void pumpMainLoopUntilAt(BOOL (^pred)(void), NSTimeInterval timeoutSec,
                                const char *file, int line)
{
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutSec];
    BOOL ok = pred();
    while (!ok && [deadline timeIntervalSinceNow] > 0) {
        [NSRunLoop.mainRunLoop runMode:NSDefaultRunLoopMode
                            beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.005]];
        ok = pred();
    }
    if (!ok) {
        fprintf(stderr, "FAIL timeout at %s:%d\n", file, line);
        exit(1);
    }
}
#define pumpMainLoopUntil(pred, t) pumpMainLoopUntilAt((pred), (t), __FILE__, __LINE__)

static BOOL writeFull(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return NO;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static BOOL readFull(int fd, void *buf, size_t len)
{
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return NO;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static int connectUnixSocket(NSString *path)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strlcpy(addr.sun_path, path.fileSystemRepresentation, sizeof(addr.sun_path));
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    return fd;
}

static uint32_t g_seq = 1;
static uint32_t g_last_host_hz = 0;
static uint32_t g_last_nudge_w = 0;
static uint32_t g_last_nudge_h = 0;
static int g_state_sync_count = 0;

static void sendFrame(int fd, uint32_t op, uint32_t seq, const void *payload, uint32_t len)
{
    VimVmportMsgHeader hdr = {
        .magic = VIM_VMPORT_MAGIC,
        .op = op,
        .seq = seq,
        .payload_len = len,
    };
    CHECK(writeFull(fd, &hdr, sizeof(hdr)));
    if (len > 0 && payload != NULL) {
        CHECK(writeFull(fd, payload, len));
    }
}

static NSData *recvReplyFrame(int fd, uint32_t expectedOp, uint32_t expectedSeq)
{
    for (;;) {
        VimVmportMsgHeader hdr = { 0 };
        CHECK(readFull(fd, &hdr, sizeof(hdr)));
        CHECK(hdr.magic == VIM_VMPORT_MAGIC);
        CHECK(hdr.payload_len <= VIM_VMPORT_MAX_PAYLOAD);

        NSMutableData *payload = [NSMutableData dataWithLength:hdr.payload_len];
        if (hdr.payload_len > 0) {
            CHECK(readFull(fd, payload.mutableBytes, hdr.payload_len));
        }

        if (hdr.op == VIM_VMPORT_STATE_SYNC) {
            CHECK(hdr.payload_len == sizeof(VimVmportHostState));
            VimVmportHostState st;
            memcpy(&st, payload.bytes, sizeof(st));
            g_last_host_hz = st.host_refresh_hz;
            g_last_nudge_w = st.hz_nudge_w;
            g_last_nudge_h = st.hz_nudge_h;
            g_state_sync_count++;
            if (expectedOp == VIM_VMPORT_STATE_SYNC) {
                return payload;
            }
            continue;
        }

        CHECK(hdr.op == expectedOp);
        CHECK(hdr.seq == expectedSeq);
        return payload;
    }
}

static NSData *rpcCallBytes(int fd, const void *req, uint32_t len)
{
    uint32_t seq = g_seq++;
    sendFrame(fd, VIM_VMPORT_RPCI_REQ, seq, req, len);
    return recvReplyFrame(fd, VIM_VMPORT_RPCI_REP, seq);
}

static NSString *rpcCallStr(int fd, NSString *cmd)
{
    NSData *d = [cmd dataUsingEncoding:NSUTF8StringEncoding];
    NSData *rep = rpcCallBytes(fd, d.bytes, (uint32_t)d.length);
    return [[NSString alloc] initWithData:rep encoding:NSUTF8StringEncoding];
}

static NSData *tcloPoll(int fd, uint32_t channelID, uint32_t flags, NSData *prevReply)
{
    uint32_t seq = g_seq++;
    NSMutableData *buf = [NSMutableData dataWithLength:sizeof(VimVmportTcloPollHeader)];
    VimVmportTcloPollHeader ph = {
        .channel_id = channelID,
        .flags = flags,
    };
    memcpy(buf.mutableBytes, &ph, sizeof(ph));
    if (prevReply.length > 0) {
        [buf appendData:prevReply];
    }
    sendFrame(fd, VIM_VMPORT_TCLO_POLL, seq, buf.bytes, (uint32_t)buf.length);
    return recvReplyFrame(fd, VIM_VMPORT_TCLO_CMD, seq);
}

static NSString *tcloPollStr(int fd, uint32_t channelID, uint32_t flags, NSString *prevReply)
{
    NSData *d = prevReply.length ? [prevReply dataUsingEncoding:NSUTF8StringEncoding] : nil;
    NSData *rep = tcloPoll(fd, channelID, flags, d);
    if (!rep.length) {
        return @"";
    }
    return [[NSString alloc] initWithData:rep encoding:NSUTF8StringEncoding];
}

/* HGFS wire helpers matching VIMHGFSServer.c */
enum {
    T_HGFS_OPEN_V3 = 24,
    T_HGFS_READ_V3 = 25,
    T_HGFS_WRITE_V3 = 26,
    T_HGFS_CLOSE_V3 = 27,
    T_HGFS_SEARCH_OPEN_V3 = 28,
    T_HGFS_SEARCH_READ_V3 = 29,
    T_HGFS_SEARCH_CLOSE_V3 = 30,
    T_HGFS_GETATTR_V3 = 31,
    T_HGFS_SETATTR_V3 = 32,
    T_HGFS_CREATE_DIR_V3 = 33,
    T_HGFS_DELETE_FILE_V3 = 34,
    T_HGFS_DELETE_DIR_V3 = 35,
    T_HGFS_RENAME_V3 = 36,
    T_HGFS_QUERY_VOLUME_V3 = 37,
    T_HGFS_SERVER_LOCK_CHANGE_V3 = 39,
    T_HGFS_CREATE_SESSION_V4 = 41,
    T_HGFS_DESTROY_SESSION_V4 = 42,
    T_HGFS_OPEN_V1 = 0,
    T_HGFS_READ_V1 = 1,
    T_HGFS_WRITE_V1 = 2,
    T_HGFS_CLOSE_V1 = 3,
    T_HGFS_DELETE_FILE_V1 = 10,
};

static NSData *hgfsV4Call(int fd, uint64_t sessionID, uint32_t op, NSData *payload,
                          uint32_t *outStatus, uint64_t *outSessID)
{
    size_t hdrSz = 52;
    size_t pktSz = hdrSz + payload.length;
    NSMutableData *rpc = [NSMutableData dataWithLength:2 + pktSz];
    uint8_t *p = rpc.mutableBytes;
    p[0] = 'f';
    p[1] = ' ';
    uint8_t *h = p + 2;
    h[0] = 1; /* version */
    wr32(h + 4, 0xffu); /* dummy = HGFS_OP_NEW_HEADER */
    wr32(h + 8, (uint32_t)pktSz);
    wr32(h + 12, (uint32_t)hdrSz);
    wr32(h + 16, 100);
    wr32(h + 20, op);
    wr32(h + 24, 0);
    wr32(h + 28, 1u); /* HGFS_PACKET_FLAG_REQUEST */
    wr32(h + 32, 0);
    wr64(h + 36, sessionID);
    if (payload.length > 0) {
        memcpy(h + hdrSz, payload.bytes, payload.length);
    }

    NSData *rep = rpcCallBytes(fd, rpc.bytes, (uint32_t)rpc.length);
    const uint8_t *rb = rep.bytes;
    CHECK(rep.length >= 2 + 52);
    CHECK(rb[0] == '1' && rb[1] == ' ');
    const uint8_t *rh = rb + 2;
    if (outStatus) {
        *outStatus = rd32(rh + 24);
    }
    if (outSessID) {
        *outSessID = rd64(rh + 36);
    }
    return [NSData dataWithBytes:rh + 52 length:rep.length - (2 + 52)];
}

static NSData *hgfsV1Call(int fd, uint32_t op, NSData *body, uint32_t *outStatus)
{
    NSMutableData *rpc = [NSMutableData dataWithLength:2 + 8 + body.length];
    uint8_t *p = rpc.mutableBytes;
    p[0] = 'f';
    p[1] = ' ';
    wr32(p + 2, 77);
    wr32(p + 6, op);
    if (body.length > 0) {
        memcpy(p + 10, body.bytes, body.length);
    }
    NSData *rep = rpcCallBytes(fd, rpc.bytes, (uint32_t)rpc.length);
    const uint8_t *rb = rep.bytes;
    CHECK(rep.length >= 2 + 8);
    CHECK(rb[0] == '1' && rb[1] == ' ');
    if (outStatus) {
        *outStatus = rd32(rb + 6);
    }
    return [NSData dataWithBytes:rb + 10 length:rep.length - 10];
}

static void appendNameV3(NSMutableData *buf, const char *cpName, size_t cpLen,
                         uint32_t flags, uint32_t fid)
{
    uint8_t hdr[16] = { 0 };
    wr32(hdr + 0, (uint32_t)cpLen);
    wr32(hdr + 4, flags);
    wr32(hdr + 8, 2); /* HGFS_FILE_NAME_CASE_INSENSITIVE */
    wr32(hdr + 12, fid);
    [buf appendBytes:hdr length:16];
    if (cpLen > 0) {
        [buf appendBytes:cpName length:cpLen];
    }
    uint8_t nul = 0;
    [buf appendBytes:&nul length:1];
}

static void appendNameV1(NSMutableData *buf, const char *cpName, size_t cpLen)
{
    uint8_t hdr[4];
    wr32(hdr, (uint32_t)cpLen);
    [buf appendBytes:hdr length:4];
    if (cpLen > 0) {
        [buf appendBytes:cpName length:cpLen];
    }
    uint8_t nul = 0;
    [buf appendBytes:&nul length:1];
}

static NSData *cpMakePacket(uint32_t cmd, uint32_t sessionID, uint32_t p1,
                            uint32_t p2, uint32_t p3, const uint8_t *bin,
                            uint32_t binLen)
{
    NSMutableData *pkt = [NSMutableData dataWithLength:20 + 56 + binLen];
    uint8_t *p = pkt.mutableBytes;
    memcpy(p, "copypaste.transport ", 20);
    uint8_t *h = p + 20;
    wr32(h + 0, cmd);
    wr32(h + 4, 2); /* CP */
    wr32(h + 8, 3); /* GUEST */
    wr32(h + 12, sessionID);
    wr32(h + 16, 0);
    wr32(h + 20, p1);
    wr32(h + 24, p2);
    wr32(h + 28, p3);
    wr32(h + 44, binLen);
    wr32(h + 48, 0);
    wr32(h + 52, binLen);
    if (binLen > 0 && bin != NULL) {
        memcpy(h + 56, bin, binLen);
    }
    return pkt;
}

int main(int argc, const char *argv[])
{
    (void)argc;
    (void)argv;
    @autoreleasepool {
        [NSApplication sharedApplication];
        NSString *savedPasteboardText = [NSPasteboard.generalPasteboard stringForType:NSPasteboardTypeString];

        char tmpBase[] = "/tmp/vim-vmtools-test.XXXXXX";
        CHECK(mkdtemp(tmpBase) != NULL);
        NSString *baseDir = @(tmpBase);
        NSString *rwDir = [baseDir stringByAppendingPathComponent:@"rw"];
        NSString *roDir = [baseDir stringByAppendingPathComponent:@"ro"];
        NSString *outsideFile = [baseDir stringByAppendingPathComponent:@"outside_secret.txt"];
        NSFileManager *fm = NSFileManager.defaultManager;
        CHECK([fm createDirectoryAtPath:rwDir withIntermediateDirectories:YES attributes:nil error:nil]);
        CHECK([fm createDirectoryAtPath:roDir withIntermediateDirectories:YES attributes:nil error:nil]);
        CHECK([@"TOP_SECRET" writeToFile:outsideFile atomically:YES encoding:NSUTF8StringEncoding error:nil]);
        CHECK([@"RO_CONTENT" writeToFile:[roDir stringByAppendingPathComponent:@"ro.txt"]
                              atomically:YES encoding:NSUTF8StringEncoding error:nil]);
        /* Symlink inside rwDir escaping to outside_secret.txt */
        CHECK(symlink(outsideFile.fileSystemRepresentation,
                      [rwDir stringByAppendingPathComponent:@"escape_link"].fileSystemRepresentation) == 0);

        NSError *err = nil;
        VIMVMwareToolsController *ctrl = [[VIMVMwareToolsController alloc] initWithError:&err];
        CHECK(ctrl != nil && err == nil);
        CHECK(ctrl.socketPath.length > 0 && [fm fileExistsAtPath:ctrl.socketPath]);
        CHECK(!ctrl.isConnected);

        __block int stateChanges = 0;
        ctrl.onStateChanged = ^{
            stateChanges++;
        };

        [ctrl loadConfiguration:@{
            @"SharedFoldersEnabled": @YES,
            @"ClipboardEnabled": @YES,
            @"AutoFitEnabled": @YES,
            @"SharedFolders": @[
                @{@"Name": @"SharedRW", @"Path": rwDir, @"ReadOnly": @NO},
                @{@"Name": @"SharedRO", @"Path": roDir, @"ReadOnly": @YES},
            ],
        }];
        CHECK(ctrl.sharedFolders.count == 2);
        CHECK(ctrl.sharedFoldersEnabled);
        CHECK(ctrl.clipboardSyncEnabled);
        CHECK(ctrl.autoFitEnabled);

        [ctrl setHostRefreshHz:120];
        CHECK(ctrl.hostRefreshHz == 120);

        int fd = connectUnixSocket(ctrl.socketPath);
        pumpMainLoopUntil(^BOOL { return ctrl.isConnected; }, 2.0);
        recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
        CHECK(g_last_host_hz == 120);

        /* 1. Empty "f " probe */
        {
            NSData *probe = rpcCallBytes(fd, "f ", 2);
            const uint8_t *pb = probe.bytes;
            CHECK(probe.length >= 10 && pb[0] == '1' && pb[1] == ' ');
            CHECK(rd32(pb + 6) == 7); /* HGFS_STATUS_PROTOCOL_ERROR */
        }

        /* 2. HGFS V4 Session + V3 CRUD + ReadOnly + Traversal + Symlink Tests */
        uint64_t sessID = 0;
        {
            uint8_t req[16] = { 0 };
            wr32(req + 0, 0);
            wr32(req + 4, 262144);
            wr32(req + 8, 1); /* HGFS_SESSION_MAXPACKETSIZE_VALID */
            uint32_t st = 999;
            NSData *rep = hgfsV4Call(fd, 0, T_HGFS_CREATE_SESSION_V4,
                                     [NSData dataWithBytes:req length:sizeof(req)],
                                     &st, &sessID);
            CHECK(st == 0 && sessID != 0 && rep.length >= 28);
            CHECK(rd64(rep.bytes) == sessID);
        }

        /* Create NFD filename in rwDir to verify NFC normalization in SEARCH_READ_V3 */
        {
            NSString *nfdPath = [rwDir stringByAppendingPathComponent:@"cafe\u0301.txt"];
            CHECK([@"NFC" writeToFile:nfdPath atomically:YES encoding:NSUTF8StringEncoding error:nil]);
        }

        /* Search virtual root -> ".", "..", "SharedRW", "SharedRO" */
        {
            NSMutableData *sreq = [NSMutableData dataWithLength:8];
            appendNameV3(sreq, "", 0, 0, 0);
            uint32_t st = 999;
            NSData *srep = hgfsV4Call(fd, sessID, T_HGFS_SEARCH_OPEN_V3, sreq, &st, NULL);
            CHECK(st == 0 && srep.length == 12);
            uint32_t sh = rd32(srep.bytes);

            NSMutableArray<NSString *> *names = [NSMutableArray array];
            for (uint32_t off = 0; off < 10; off++) {
                uint8_t rreq[20] = { 0 };
                wr32(rreq + 0, sh);
                wr32(rreq + 4, off);
                NSData *rrep = hgfsV4Call(fd, sessID, T_HGFS_SEARCH_READ_V3,
                                          [NSData dataWithBytes:rreq length:sizeof(rreq)],
                                          &st, NULL);
                CHECK(st == 0 && rrep.length >= 16 + 128);
                const uint8_t *de = (const uint8_t *)rrep.bytes + 16;
                uint32_t nlen = rd32(de + 108);
                if (nlen == 0) {
                    break;
                }
                NSString *ename = [[NSString alloc] initWithBytes:de + 124
                                                           length:nlen
                                                         encoding:NSUTF8StringEncoding];
                [names addObject:ename];
            }
            CHECK(([names isEqualToArray:@[@".", @"..", @"SharedRW", @"SharedRO"]]));

            uint8_t creq[12] = { 0 };
            wr32(creq, sh);
            hgfsV4Call(fd, sessID, T_HGFS_SEARCH_CLOSE_V3,
                       [NSData dataWithBytes:creq length:sizeof(creq)], &st, NULL);
            CHECK(st == 0);
        }

        /* Search SharedRW -> verify escaping symlink is hidden */
        {
            NSMutableData *sreq = [NSMutableData dataWithLength:8];
            const char p[] = "SharedRW";
            appendNameV3(sreq, p, sizeof(p) - 1, 0, 0);
            uint32_t st = 999;
            NSData *srep = hgfsV4Call(fd, sessID, T_HGFS_SEARCH_OPEN_V3, sreq, &st, NULL);
            CHECK(st == 0);
            uint32_t sh = rd32(srep.bytes);
            NSMutableArray<NSString *> *names = [NSMutableArray array];
            for (uint32_t off = 0; off < 10; off++) {
                uint8_t rreq[20] = { 0 };
                wr32(rreq + 0, sh);
                wr32(rreq + 4, off);
                NSData *rrep = hgfsV4Call(fd, sessID, T_HGFS_SEARCH_READ_V3,
                                          [NSData dataWithBytes:rreq length:sizeof(rreq)],
                                          &st, NULL);
                CHECK(st == 0);
                const uint8_t *de = (const uint8_t *)rrep.bytes + 16;
                uint32_t nlen = rd32(de + 108);
                if (nlen == 0) break;
                [names addObject:[[NSString alloc] initWithBytes:de + 124 length:nlen encoding:NSUTF8StringEncoding]];
            }
            CHECK(![names containsObject:@"escape_link"]);
            CHECK([names containsObject:@"caf\u00e9.txt"]); /* NFC normalized */
            uint8_t creq[12] = { 0 };
            wr32(creq, sh);
            hgfsV4Call(fd, sessID, T_HGFS_SEARCH_CLOSE_V3,
                       [NSData dataWithBytes:creq length:sizeof(creq)], &st, NULL);
            CHECK(st == 0);
            [fm removeItemAtPath:[rwDir stringByAppendingPathComponent:@"cafe\u0301.txt"] error:nil];
        }

        /* Large 128 KB HGFS V3 write + read + SERVER_LOCK_CHANGE_V3 */
        {
            const char bigCP[] = "SharedRW\0big128k.bin";
            NSMutableData *oreq = [NSMutableData dataWithLength:64];
            uint8_t *ob = oreq.mutableBytes;
            wr64(ob + 0, (1ULL << 0) | (1ULL << 1) | (1ULL << 11));
            wr32(ob + 8, 2); /* READ_WRITE */
            wr32(ob + 12, 4); /* CREATE_EMPTY */
            appendNameV3(oreq, bigCP, sizeof(bigCP) - 1, 0, 0);
            uint32_t st = 999;
            NSData *orep = hgfsV4Call(fd, sessID, T_HGFS_OPEN_V3, oreq, &st, NULL);
            CHECK(st == 0);
            uint32_t fh = rd32(orep.bytes);

            const size_t kBigLen = 128 * 1024;
            NSMutableData *pattern = [NSMutableData dataWithLength:kBigLen];
            uint8_t *pb = pattern.mutableBytes;
            for (size_t i = 0; i < kBigLen; i++) {
                pb[i] = (uint8_t)((i * 131u + 7u) & 0xffu);
            }
            NSMutableData *wreq = [NSMutableData dataWithLength:25 + kBigLen];
            uint8_t *wb = wreq.mutableBytes;
            wr32(wb + 0, fh);
            wr64(wb + 5, 0);
            wr32(wb + 13, (uint32_t)kBigLen);
            memcpy(wb + 25, pb, kBigLen);
            NSData *wrep = hgfsV4Call(fd, sessID, T_HGFS_WRITE_V3, wreq, &st, NULL);
            CHECK(st == 0 && rd32(wrep.bytes) == kBigLen);

            uint8_t rreq[24] = { 0 };
            wr32(rreq + 0, fh);
            wr64(rreq + 4, 0);
            wr32(rreq + 12, (uint32_t)kBigLen);
            NSData *rrep = hgfsV4Call(fd, sessID, T_HGFS_READ_V3,
                                      [NSData dataWithBytes:rreq length:sizeof(rreq)],
                                      &st, NULL);
            CHECK(st == 0 && rd32(rrep.bytes) == kBigLen);
            CHECK(memcmp((const uint8_t *)rrep.bytes + 12, pb, kBigLen) == 0);

            uint8_t lreq[16] = { 0 };
            wr32(lreq + 0, fh);
            NSData *lrep = hgfsV4Call(fd, sessID, T_HGFS_SERVER_LOCK_CHANGE_V3,
                                      [NSData dataWithBytes:lreq length:sizeof(lreq)],
                                      &st, NULL);
            CHECK(st == 0 && rd32(lrep.bytes) == 0);

            uint8_t creq[12] = { 0 };
            wr32(creq, fh);
            hgfsV4Call(fd, sessID, T_HGFS_CLOSE_V3,
                       [NSData dataWithBytes:creq length:sizeof(creq)], &st, NULL);
            CHECK(st == 0);

            NSMutableData *delF = [NSMutableData dataWithLength:16];
            appendNameV3(delF, bigCP, sizeof(bigCP) - 1, 0, 0);
            hgfsV4Call(fd, sessID, T_HGFS_DELETE_FILE_V3, delF, &st, NULL);
            CHECK(st == 0);
        }

        /* Create directory SharedRW\sub */
        {
            const char dirCP[] = "SharedRW\0sub";
            NSMutableData *dreq = [NSMutableData dataWithLength:20];
            uint8_t *b = dreq.mutableBytes;
            wr64(b + 0, (1ULL << 1) | (1ULL << 4)); /* OWNER_PERMS | FILE_NAME */
            b[9] = 7;
            appendNameV3(dreq, dirCP, sizeof(dirCP) - 1, 0, 0);
            uint32_t st = 999;
            hgfsV4Call(fd, sessID, T_HGFS_CREATE_DIR_V3, dreq, &st, NULL);
            CHECK(st == 0);
        }

        /* Open/Write/Read/SetAttr/Close SharedRW\sub\hello.txt */
        {
            const char fileCP[] = "SharedRW\0sub\0hello.txt";
            NSMutableData *oreq = [NSMutableData dataWithLength:64];
            uint8_t *b = oreq.mutableBytes;
            wr64(b + 0, (1ULL << 0) | (1ULL << 1) | (1ULL << 3) | (1ULL << 11));
            wr32(b + 8, 2); /* READ_WRITE */
            wr32(b + 12, 4); /* HGFS_OPEN_CREATE_EMPTY */
            b[17] = 6; /* rw- */
            appendNameV3(oreq, fileCP, sizeof(fileCP) - 1, 0, 0);
            uint32_t st = 999;
            NSData *orep = hgfsV4Call(fd, sessID, T_HGFS_OPEN_V3, oreq, &st, NULL);
            CHECK(st == 0 && orep.length == 16);
            uint32_t fh = rd32(orep.bytes);

            const char msg[] = "Hello HGFS AppKit!";
            NSMutableData *wreq = [NSMutableData dataWithLength:25 + sizeof(msg) - 1];
            uint8_t *wb = wreq.mutableBytes;
            wr32(wb + 0, fh);
            wb[4] = 0;
            wr64(wb + 5, 0);
            wr32(wb + 13, (uint32_t)(sizeof(msg) - 1));
            memcpy(wb + 25, msg, sizeof(msg) - 1);
            NSData *wrep = hgfsV4Call(fd, sessID, T_HGFS_WRITE_V3, wreq, &st, NULL);
            CHECK(st == 0 && rd32(wrep.bytes) == sizeof(msg) - 1);

            uint8_t rreq[24] = { 0 };
            wr32(rreq + 0, fh);
            wr64(rreq + 4, 0);
            wr32(rreq + 12, 64);
            NSData *rrep = hgfsV4Call(fd, sessID, T_HGFS_READ_V3,
                                      [NSData dataWithBytes:rreq length:sizeof(rreq)],
                                      &st, NULL);
            CHECK(st == 0 && rd32(rrep.bytes) == sizeof(msg) - 1);
            CHECK(memcmp((const uint8_t *)rrep.bytes + 12, msg, sizeof(msg) - 1) == 0);

            /* Truncate to 5 bytes via SETATTR_V3 by handle */
            NSMutableData *sreq = [NSMutableData dataWithLength:120];
            uint8_t *sb = sreq.mutableBytes;
            wr64(sb + 0, (1ULL << 2)); /* HGFS_ATTR_HINT_USE_FILE_DESC */
            wr64(sb + 8, (1ULL << 1)); /* HGFS_ATTR_VALID_SIZE */
            wr64(sb + 20, 5); /* size */
            appendNameV3(sreq, "", 0, (1u << 0), fh);
            hgfsV4Call(fd, sessID, T_HGFS_SETATTR_V3, sreq, &st, NULL);
            CHECK(st == 0);

            /* Verify GETATTR_V3 reports size == 5 */
            NSMutableData *greq = [NSMutableData dataWithLength:16];
            appendNameV3(greq, fileCP, sizeof(fileCP) - 1, 0, 0);
            NSData *grep = hgfsV4Call(fd, sessID, T_HGFS_GETATTR_V3, greq, &st, NULL);
            CHECK(st == 0 && grep.length >= 104);
            CHECK(rd64((const uint8_t *)grep.bytes + 12) == 5);

            uint8_t creq[12] = { 0 };
            wr32(creq, fh);
            hgfsV4Call(fd, sessID, T_HGFS_CLOSE_V3,
                       [NSData dataWithBytes:creq length:sizeof(creq)], &st, NULL);
            CHECK(st == 0);

            NSString *diskContent = [NSString stringWithContentsOfFile:[rwDir stringByAppendingPathComponent:@"sub/hello.txt"]
                                                              encoding:NSUTF8StringEncoding error:nil];
            CHECK([diskContent isEqualToString:@"Hello"]);
        }

        /* Rename + QueryVolume + Delete */
        {
            const char oldCP[] = "SharedRW\0sub\0hello.txt";
            const char newCP[] = "SharedRW\0sub\0renamed.txt";
            NSMutableData *rn = [NSMutableData dataWithLength:16];
            wr64(rn.mutableBytes, (1ULL << 2)); /* NO_REPLACE_EXISTING */
            appendNameV3(rn, oldCP, sizeof(oldCP) - 1, 0, 0);
            appendNameV3(rn, newCP, sizeof(newCP) - 1, 0, 0);
            uint32_t st = 999;
            hgfsV4Call(fd, sessID, T_HGFS_RENAME_V3, rn, &st, NULL);
            CHECK(st == 0);
            CHECK([fm fileExistsAtPath:[rwDir stringByAppendingPathComponent:@"sub/renamed.txt"]]);

            NSMutableData *qv = [NSMutableData dataWithLength:8];
            const char rootCP[] = "SharedRW";
            appendNameV3(qv, rootCP, sizeof(rootCP) - 1, 0, 0);
            NSData *qrep = hgfsV4Call(fd, sessID, T_HGFS_QUERY_VOLUME_V3, qv, &st, NULL);
            CHECK(st == 0 && qrep.length == 24);
            CHECK(rd64(qrep.bytes) > 0 && rd64((const uint8_t *)qrep.bytes + 8) > 0);

            NSMutableData *delF = [NSMutableData dataWithLength:16];
            appendNameV3(delF, newCP, sizeof(newCP) - 1, 0, 0);
            hgfsV4Call(fd, sessID, T_HGFS_DELETE_FILE_V3, delF, &st, NULL);
            CHECK(st == 0);

            const char dirCP[] = "SharedRW\0sub";
            NSMutableData *delD = [NSMutableData dataWithLength:16];
            appendNameV3(delD, dirCP, sizeof(dirCP) - 1, 0, 0);
            hgfsV4Call(fd, sessID, T_HGFS_DELETE_DIR_V3, delD, &st, NULL);
            CHECK(st == 0);
        }

        /* Read-Only Share Enforcement */
        {
            const char roFile[] = "SharedRO\0ro.txt";
            const char roNew[] = "SharedRO\0nope.txt";

            /* Write open on RO share -> ACCESS_DENIED (8) */
            NSMutableData *oreq = [NSMutableData dataWithLength:64];
            wr64(oreq.mutableBytes, (1ULL << 0) | (1ULL << 1) | (1ULL << 11));
            wr32((uint8_t *)oreq.mutableBytes + 8, 2); /* READ_WRITE */
            wr32((uint8_t *)oreq.mutableBytes + 12, 2); /* CREATE */
            appendNameV3(oreq, roNew, sizeof(roNew) - 1, 0, 0);
            uint32_t st = 0;
            hgfsV4Call(fd, sessID, T_HGFS_OPEN_V3, oreq, &st, NULL);
            CHECK(st == 8); /* HGFS_STATUS_ACCESS_DENIED */

            /* Read-only open on RO share -> SUCCESS (0) */
            NSMutableData *rreq = [NSMutableData dataWithLength:64];
            wr64(rreq.mutableBytes, (1ULL << 0) | (1ULL << 1) | (1ULL << 11));
            wr32((uint8_t *)rreq.mutableBytes + 8, 0); /* READ_ONLY */
            wr32((uint8_t *)rreq.mutableBytes + 12, 0); /* HGFS_OPEN */
            appendNameV3(rreq, roFile, sizeof(roFile) - 1, 0, 0);
            NSData *orep = hgfsV4Call(fd, sessID, T_HGFS_OPEN_V3, rreq, &st, NULL);
            CHECK(st == 0);
            uint8_t creq[12] = { 0 };
            wr32(creq, rd32(orep.bytes));
            hgfsV4Call(fd, sessID, T_HGFS_CLOSE_V3,
                       [NSData dataWithBytes:creq length:sizeof(creq)], &st, NULL);
            CHECK(st == 0);
        }

        /* Path Traversal & Symlink Escape Rejection */
        {
            const char trav1[] = "SharedRW\0..\0outside_secret.txt";
            const char trav2[] = "SharedRW\0a/../../secret";
            const char trav3[] = "SharedRW\0escape_link";
            const uint8_t badUTF8[] = { 'S','h','a','r','e','d','R','W','\0',0xFF,0xFE };
            const struct { const void *p; size_t l; } badPaths[] = {
                { trav1, sizeof(trav1) - 1 },
                { trav2, sizeof(trav2) - 1 },
                { trav3, sizeof(trav3) - 1 },
                { badUTF8, sizeof(badUTF8) },
            };
            for (size_t i = 0; i < sizeof(badPaths) / sizeof(badPaths[0]); i++) {
                NSMutableData *greq = [NSMutableData dataWithLength:16];
                appendNameV3(greq, badPaths[i].p, badPaths[i].l, 0, 0);
                uint32_t st = 0;
                hgfsV4Call(fd, sessID, T_HGFS_GETATTR_V3, greq, &st, NULL);
                CHECK(st == 8); /* HGFS_STATUS_ACCESS_DENIED */
            }
        }

        /* Legacy HGFS V1 Open/Write/Read/Close/Delete sanity check */
        {
            const char v1CP[] = "SharedRW\0legacy_v1.txt";
            NSMutableData *ob = [NSMutableData dataWithLength:9];
            uint8_t *p = ob.mutableBytes;
            wr32(p + 0, 2); /* READ_WRITE */
            wr32(p + 4, 4); /* CREATE_EMPTY */
            p[8] = 6;
            appendNameV1(ob, v1CP, sizeof(v1CP) - 1);
            uint32_t st = 999;
            NSData *orep = hgfsV1Call(fd, T_HGFS_OPEN_V1, ob, &st);
            CHECK(st == 0 && orep.length == 4);
            uint32_t fh = rd32(orep.bytes);

            NSMutableData *wb = [NSMutableData dataWithLength:17 + 3];
            wr32((uint8_t *)wb.mutableBytes + 0, fh);
            wr32((uint8_t *)wb.mutableBytes + 13, 3);
            memcpy((uint8_t *)wb.mutableBytes + 17, "V1!", 3);
            hgfsV1Call(fd, T_HGFS_WRITE_V1, wb, &st);
            CHECK(st == 0);

            uint8_t cb[4];
            wr32(cb, fh);
            hgfsV1Call(fd, T_HGFS_CLOSE_V1, [NSData dataWithBytes:cb length:4], &st);
            CHECK(st == 0);

            NSMutableData *db = [NSMutableData data];
            appendNameV1(db, v1CP, sizeof(v1CP) - 1);
            hgfsV1Call(fd, T_HGFS_DELETE_FILE_V1, db, &st);
            CHECK(st == 0);
        }

        /* Destroy V4 session -> stale check */
        {
            uint32_t st = 999;
            hgfsV4Call(fd, sessID, T_HGFS_DESTROY_SESSION_V4, [NSData data], &st, NULL);
            CHECK(st == 0);
            NSMutableData *greq = [NSMutableData dataWithLength:16];
            appendNameV3(greq, "", 0, 0, 0);
            hgfsV4Call(fd, sessID, T_HGFS_GETATTR_V3, greq, &st, NULL);
            CHECK(st == 17); /* HGFS_STATUS_STALE_SESSION */
        }

        /* 3. RPCI Capabilities + GuestInfo + SetGuestInfo */
        CHECK([rpcCallStr(fd, @"vmx.capability.copypaste_version") isEqualToString:@"1 4"]);
        CHECK([rpcCallStr(fd, @"vmx.capability.dnd_version") isEqualToString:@"1 4"]);
        CHECK([rpcCallStr(fd, @"tools.capability.resolution_server toolbox 1") isEqualToString:@"1 "]);
        CHECK([rpcCallStr(fd, @"tools.capability.display_topology_set 2") isEqualToString:@"1 "]);
        CHECK([rpcCallStr(fd, @"tools.capability.resolution_set 1") isEqualToString:@"1 "]);
        CHECK([rpcCallStr(fd, @"info-set guestinfo.custom.key val123") isEqualToString:@"1 "]);
        CHECK([rpcCallStr(fd, @"info-get guestinfo.custom.key") isEqualToString:@"1 val123"]);
        CHECK([rpcCallStr(fd, @"info-get guestinfo.svga.wddm.vsyncDefaultHz") isEqualToString:@"1 120"]);
        CHECK([rpcCallStr(fd, @"SetGuestInfo 9 binary") isEqualToString:@"0 Unknown command"]);

        {
            NSMutableData *nic = [NSMutableData dataWithLength:13 + 4 + 152];
            uint8_t *nb = nic.mutableBytes;
            memcpy(nb, "SetGuestInfo ", 13);
            nb[13] = '2';
            nb[14] = ' ';
            /* Rebuild exact offset */
            [nic setLength:15 + 4 + 152];
            nb = nic.mutableBytes;
            memcpy(nb, "SetGuestInfo 2 ", 15);
            uint8_t *pay = nb + 15;
            wr32(pay + 0, 1); /* num_nics */
            wr32(pay + 4, 1); /* num_ips */
            strlcpy((char *)(pay + 8), "52:54:00:12:34:56", 19);
            strlcpy((char *)(pay + 27), "10.0.2.15", 16);
            NSData *rep = rpcCallBytes(fd, nic.bytes, (uint32_t)nic.length);
            CHECK([[[NSString alloc] initWithData:rep encoding:NSUTF8StringEncoding] isEqualToString:@"1 "]);
            pumpMainLoopUntil(^BOOL { return [ctrl.guestIPAddresses containsObject:@"10.0.2.15"]; }, 2.0);
        }

        /* 4. TCLO Startup + Resolution + ProMotion Hz Nudge Round-Trip */
        CHECK([tcloPollStr(fd, 1, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);
        CHECK([tcloPollStr(fd, 1, 0, @"OK ATR toolbox") isEqualToString:@"Capabilities_Register"]);
        for (int i = 0; i < 5; i++) {
            NSString *opt = tcloPollStr(fd, 1, 0, @"OK ");
            CHECK([opt hasPrefix:@"Set_Option "]);
        }
        CHECK(tcloPollStr(fd, 1, 0, @"OK ").length == 0);

        [ctrl requestGuestResolution:CGSizeMake(1920, 1080)];
        pumpMainLoopUntil(^BOOL {
            return [[ctrl guestInfoForKey:@"guestinfo.qemu.resolution"] hasPrefix:@"1920 1080 "];
        }, 2.0);
        CHECK([tcloPollStr(fd, 1, 0, nil) isEqualToString:@"DisplayTopology_Set 1 , 0 0 1920 1080"]);
        /* Reject DisplayTopology_Set -> fallback to Resolution_Set */
        CHECK([tcloPollStr(fd, 1, 0, @"ERROR Unknown") isEqualToString:@"Resolution_Set 1920 1080"]);
        CHECK(tcloPollStr(fd, 1, 0, @"OK ").length == 0);

        /* Hz Sync Nudge + Restore */
        int priorSyncs = g_state_sync_count;
        [ctrl requestHzSyncForSize:CGSizeMake(1920, 1080)];
        recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
        CHECK(g_state_sync_count > priorSyncs && g_last_nudge_w == 1912 && g_last_nudge_h == 1080);
        CHECK([tcloPollStr(fd, 1, 0, nil) isEqualToString:@"DisplayTopology_Set 1 , 0 0 1912 1080"]);
        CHECK([tcloPollStr(fd, 1, 0, @"OK ") isEqualToString:@"DisplayTopology_Set 1 , 0 0 1920 1080"]);
        CHECK(tcloPollStr(fd, 1, 0, @"OK ").length == 0);
        CHECK(g_last_nudge_w == 0 && g_last_nudge_h == 0);

        /* 5. CopyPaste V4 Bidirectional Text Round-Trip */
        CHECK([tcloPollStr(fd, 2, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ATR toolbox-dnd") isEqualToString:@"Capabilities_Register"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option copypaste 1"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option enableDnD 0"]);
        CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

        {
            NSData *ping = cpMakePacket(1, 0, 4, 0, 0x8115u, NULL, 0);
            NSData *rep = rpcCallBytes(fd, ping.bytes, (uint32_t)ping.length);
            CHECK(rep.length == 2);
            NSData *cmd = tcloPoll(fd, 2, 0, nil);
            CHECK(cmd.length == 20 + 56 && rd32((const uint8_t *)cmd.bytes + 20) == 2); /* PING_REPLY */
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
        }

        /* Host -> Guest */
        {
            NSPasteboard *pb = NSPasteboard.generalPasteboard;
            [pb clearContents];
            [pb setString:@"Mac->Win CopyPaste 🌍" forType:NSPasteboardTypeString];
            [ctrl syncHostClipboardIfNeeded];

            __block NSData *cmd = nil;
            pumpMainLoopUntil(^BOOL {
                cmd = tcloPoll(fd, 2, 0, nil);
                return cmd.length > 0;
            }, 2.0);
            const uint8_t *cb = cmd.bytes;
            CHECK(cmd.length > 20 + 56 && memcmp(cb, "copypaste.transport ", 20) == 0);
            CHECK(rd32(cb + 20) == 2002); /* CP_CMD_RECV_CLIPBOARD */
            const uint8_t *ser = cb + 20 + 56;
            CHECK(rd32(ser) == 7);
            CHECK(ser[4] == 1); /* CPFORMAT_TEXT exists */
            uint32_t tlen = rd32(ser + 5);
            NSString *got = [[NSString alloc] initWithBytes:ser + 9
                                                     length:tlen - 1
                                                   encoding:NSUTF8StringEncoding];
            CHECK([got isEqualToString:@"Mac->Win CopyPaste 🌍"]);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
        }

        /* Guest -> Host + Echo Suppression */
        {
            const char winTxt[] = "Win->Mac\r\nLine2";
            NSMutableData *ser = [NSMutableData data];
            uint8_t tmp[4];
            wr32(tmp, 7);
            [ser appendBytes:tmp length:4];
            for (uint32_t f = 1; f < 7; f++) {
                if (f == 1) {
                    uint8_t ex = 1;
                    wr32(tmp, sizeof(winTxt));
                    [ser appendBytes:&ex length:1];
                    [ser appendBytes:tmp length:4];
                    [ser appendBytes:winTxt length:sizeof(winTxt)];
                } else {
                    uint8_t z[5] = { 0 };
                    [ser appendBytes:z length:5];
                }
            }
            uint8_t changed = 1;
            [ser appendBytes:&changed length:1];

            NSData *cpPkt = cpMakePacket(2003, 99, 4, 0, 0, ser.bytes, (uint32_t)ser.length);
            NSData *rep = rpcCallBytes(fd, cpPkt.bytes, (uint32_t)cpPkt.length);
            CHECK(rep.length == 2);

            pumpMainLoopUntil(^BOOL {
                return [[NSPasteboard.generalPasteboard stringForType:NSPasteboardTypeString]
                    isEqualToString:@"Win->Mac\nLine2"];
            }, 2.0);

            /* Echo suppression: syncHostClipboardIfNeeded must NOT bounce back */
            [ctrl syncHostClipboardIfNeeded];
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            CHECK(tcloPoll(fd, 2, 0, nil).length == 0);
        }

        /* 6. CopyPaste V4 PNG Image Round-Trip + requestGuestClipboard */
        {
            static const uint8_t kTinyPNG[] = {
                0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
                0x00,0x00,0x00,0x0d,'I','H','D','R',
                0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,
                0x08,0x06,0x00,0x00,0x00,0x1f,0x15,0xc4,0x89,
                0x00,0x00,0x00,0x0a,'I','D','A','T',
                0x78,0x9c,0x63,0x00,0x01,0x00,0x00,0x05,0x00,0x01,
                0x0d,0x0a,0x2d,0xb4,
                0x00,0x00,0x00,0x00,'I','E','N','D',0xae,0x42,0x60,0x82
            };
            NSPasteboard *pb = NSPasteboard.generalPasteboard;
            [pb clearContents];
            [pb setData:[NSData dataWithBytes:kTinyPNG length:sizeof(kTinyPNG)]
                forType:NSPasteboardTypePNG];
            [ctrl syncHostClipboardIfNeeded];

            __block NSData *cmd = nil;
            pumpMainLoopUntil(^BOOL {
                cmd = tcloPoll(fd, 2, 0, nil);
                return cmd.length > 0;
            }, 2.0);
            const uint8_t *cb = cmd.bytes;
            CHECK(cmd.length > 20 + 56 && rd32(cb + 20) == 2002);
            const uint8_t *ser = cb + 20 + 56;
            /* Format 6 offset: 4 + 5*(1+4) = 29 bytes before fmt 6 flag+len */
            CHECK(ser[29] == 1 && rd32(ser + 30) == sizeof(kTinyPNG));
            CHECK(memcmp(ser + 34, kTinyPNG, sizeof(kTinyPNG)) == 0);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            /* One-shot guest clipboard pull (focus lost) */
            [ctrl setWindowFocused:NO];
            pumpMainLoopUntil(^BOOL {
                cmd = tcloPoll(fd, 2, 0, nil);
                return cmd.length > 0;
            }, 2.0);
            CHECK(cmd.length == 20 + 56 && rd32((const uint8_t *)cmd.bytes + 20) == 2000);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
        }

        /* 7. Multi-Chunk CopyPaste V4 (>65 KB) + SVGA Events + TCLO_CLOSE + Reset */
        {
            NSMutableString *bigStr = [NSMutableString stringWithCapacity:72000];
            for (int i = 0; i < 7200; i++) {
                [bigStr appendString:@"0123456789"];
            }
            NSPasteboard *pb = NSPasteboard.generalPasteboard;
            [pb clearContents];
            [pb setString:bigStr forType:NSPasteboardTypeString];
            [ctrl syncHostClipboardIfNeeded];

            __block NSData *chunk0 = nil;
            pumpMainLoopUntil(^BOOL {
                chunk0 = tcloPoll(fd, 2, 0, nil);
                return chunk0.length > 0;
            }, 2.0);
            const uint8_t *c0 = chunk0.bytes;
            CHECK(chunk0.length == 20 + 56 + 65380);
            CHECK(rd32(c0 + 20) == 2002);
            uint32_t cpSess = rd32(c0 + 20 + 12);
            uint32_t binTotal = rd32(c0 + 20 + 44);
            CHECK(binTotal > 65380);

            NSMutableData *reasm = [NSMutableData dataWithBytes:c0 + 20 + 56 length:65380];
            NSData *reqNext = cpMakePacket(3, cpSess, 4, 0, 0, NULL, 0); /* REQUEST_NEXT */
            CHECK([[[NSString alloc] initWithData:rpcCallBytes(fd, reqNext.bytes, (uint32_t)reqNext.length)
                                         encoding:NSUTF8StringEncoding] isEqualToString:@"1 "]);
            __block NSData *chunk1 = nil;
            pumpMainLoopUntil(^BOOL {
                chunk1 = tcloPoll(fd, 2, 0, nil);
                return chunk1.length > 0;
            }, 2.0);
            const uint8_t *c1 = chunk1.bytes;
            uint32_t p1Len = rd32(c1 + 20 + 52);
            CHECK(chunk1.length == 20 + 56 + p1Len);
            [reasm appendBytes:c1 + 20 + 56 length:p1Len];
            CHECK(reasm.length == binTotal);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
        }

        /* SVGA events: MODE_CHANGED, REQUEST_RES, HZ_SYNC, autoFit=NO gating, TCLO_CLOSE */
        {
            VimVmportSvgaEvent ev = {
                .kind = VIM_VMPORT_SVGA_EVENT_MODE_CHANGED,
                .width = 2560,
                .height = 1440,
                .refresh_hz = 120,
            };
            sendFrame(fd, VIM_VMPORT_SVGA_EVENT, 0, &ev, sizeof(ev));
            pumpMainLoopUntil(^BOOL {
                return NSEqualSizes(ctrl.guestScreenSize, CGSizeMake(2560, 1440));
            }, 2.0);

            ctrl.autoFitEnabled = NO;
            [ctrl requestGuestResolution:CGSizeMake(800, 600)];
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
            CHECK(tcloPollStr(fd, 1, 0, nil).length == 0);
            ctrl.autoFitEnabled = YES;

            ev.kind = VIM_VMPORT_SVGA_EVENT_REQUEST_RES;
            ev.width = 1600;
            ev.height = 900;
            sendFrame(fd, VIM_VMPORT_SVGA_EVENT, 0, &ev, sizeof(ev));
            pumpMainLoopUntil(^BOOL {
                return [[ctrl guestInfoForKey:@"guestinfo.qemu.resolution"] hasPrefix:@"1600 900 "];
            }, 2.0);
            CHECK([tcloPollStr(fd, 1, 0, nil) isEqualToString:@"DisplayTopology_Set 1 , 0 0 1600 900"]);
            CHECK(tcloPollStr(fd, 1, 0, @"OK ").length == 0);

            CHECK([rpcCallStr(fd, @"tools.set.version 13.0.0") isEqualToString:@"1 "]);
            CHECK([rpcCallStr(fd, @"Run_Program_Done req1 0 0 0 42") isEqualToString:@"1 "]);
            CHECK([rpcCallStr(fd, @"log hello guest") isEqualToString:@"1 "]);
            CHECK([rpcCallStr(fd, @"totally.unknown.cmd") isEqualToString:@"0 Unknown command"]);
            pumpMainLoopUntil(^BOOL {
                return [[ctrl guestInfoForKey:@"guestinfo.tools.version"] isEqualToString:@"13.0.0"];
            }, 2.0);

            VimVmportTcloClose closeCh = { .channel_id = 2, .reserved = 0 };
            sendFrame(fd, VIM_VMPORT_TCLO_CLOSE, 0, &closeCh, sizeof(closeCh));
        }

        /* VM Reset preserves shares while resetting TCLO/CP/HGFS state */
        sendFrame(fd, VIM_VMPORT_RESET, 0, NULL, 0);
        recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
        CHECK(ctrl.sharedFolders.count == 2);
        CHECK([tcloPollStr(fd, 1, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);

        /* Dynamic share addition / read-only toggle / removal */
        NSString *dynDir = [baseDir stringByAppendingPathComponent:@"dyn"];
        CHECK([fm createDirectoryAtPath:dynDir withIntermediateDirectories:YES attributes:nil error:nil]);
        CHECK([ctrl addSharedFolderNamed:@"DynamicShare" path:dynDir readOnly:NO error:&err]);
        CHECK(ctrl.sharedFolders.count == 3);
        CHECK([ctrl setReadOnly:YES forSharedFolderNamed:@"SharedRW"]);
        CHECK([ctrl removeSharedFolderNamed:@"SharedRO"]);
        CHECK(ctrl.sharedFolders.count == 2);
        CHECK(stateChanges > 0);

        close(fd);
        [ctrl stop];
        if (savedPasteboardText) {
            [NSPasteboard.generalPasteboard clearContents];
            [NSPasteboard.generalPasteboard setString:savedPasteboardText
                                              forType:NSPasteboardTypeString];
        } else {
            [NSPasteboard.generalPasteboard clearContents];
        }
        [fm removeItemAtPath:baseDir error:nil];

        printf("ALL PASS: VIMHGFSServer + VIMVMwareToolsController Unix-socket integration verified!\n");
        return 0;
    }
}
