// Shared guest peer for the VMware Tools and AppKit settings probes.
// Uses the production Unix socket, wire framing and HGFS handle operations.
#import <Foundation/Foundation.h>
#import "../Shared/vim-vmport-wire.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
static NSData *g_last_v1_h2g = nil;
static int g_v1_h2g_count = 0;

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
        if (hdr.op == VIM_VMPORT_CLIP_V1_H2G) {
            g_last_v1_h2g = payload;
            g_v1_h2g_count++;
            if (expectedOp == VIM_VMPORT_CLIP_V1_H2G) {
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

static inline NSString *rpcCallStr(int fd, NSString *cmd)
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

static uint32_t openWritableFile(int fd, const char *name, size_t length)
{
    NSMutableData *body = [NSMutableData dataWithLength:9];
    uint8_t *p = body.mutableBytes;
    wr32(p, 2);         /* READ_WRITE */
    wr32(p + 4, 4);     /* CREATE_EMPTY */
    p[8] = 6;
    appendNameV1(body, name, length);
    uint32_t status;
    NSData *reply = hgfsV1Call(fd, T_HGFS_OPEN_V1, body, &status);
    CHECK(status == 0 && reply.length == 4);
    return rd32(reply.bytes);
}

static uint32_t writeByte(int fd, uint32_t handle)
{
    uint8_t body[18] = { 0 };
    wr32(body, handle);
    wr32(body + 13, 1);
    body[17] = 'x';
    uint32_t status;
    hgfsV1Call(fd, T_HGFS_WRITE_V1, [NSData dataWithBytes:body length:sizeof(body)], &status);
    return status;
}
