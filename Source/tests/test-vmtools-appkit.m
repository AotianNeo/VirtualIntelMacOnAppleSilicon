#import <AppKit/AppKit.h>
#import <objc/runtime.h>
#import "../VirtualIntelMac/VIMHGFSServer.h"
#import "../VirtualIntelMac/VIMVMwareToolsController.h"
#import "vmtools-test-peer.h"
#import "../Shared/vim-vmport-clip-v1.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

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

// Synchronize one-way SVGA events with a subsequent request on the same socket.
static void sendDisplayEvent(int fd, uint32_t kind, uint32_t width, uint32_t height)
{
    VimVmportSvgaEvent event = { .kind = kind, .width = width, .height = height };
    sendFrame(fd, VIM_VMPORT_SVGA_EVENT, 0, &event, sizeof(event));
    CHECK([rpcCallStr(fd, @"tools.capability.resolution_set 1") isEqualToString:@"1 "]);
}

static void reportMode(VIMVMwareToolsController *ctrl, int fd, uint32_t w, uint32_t h)
{
    sendDisplayEvent(fd, VIM_VMPORT_SVGA_EVENT_MODE_CHANGED, w, h);
    CHECK(CGSizeEqualToSize(ctrl.guestScreenSize, CGSizeMake(w, h)));
}

static NSString *pollDisplay(int fd, uint32_t channel, NSString *reply)
{
    NSString *cmd = tcloPollStr(fd, channel, 0, reply);
    printf("T14 ch%u reply=%s cmd=%s Hz=%u nudge=%ux%u\n", channel,
           reply.UTF8String ?: "-", cmd.length ? cmd.UTF8String : "-",
           g_last_host_hz, g_last_nudge_w, g_last_nudge_h);
    return cmd;
}

static NSString *identifyDisplayChannel(int fd, uint32_t channel)
{
    CHECK([tcloPollStr(fd, channel, 0, @"OK ATR toolbox") isEqualToString:@"Capabilities_Register"]);
    for (int i = 0; i < 5; i++) {
        CHECK([tcloPollStr(fd, channel, 0, @"OK ") hasPrefix:@"Set_Option "]);
    }
    return pollDisplay(fd, channel, @"OK ");
}

static void openDisplayChannel(int fd, uint32_t channel)
{
    CHECK([tcloPollStr(fd, channel, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);
    CHECK(!identifyDisplayChannel(fd, channel).length);
}

static int connectDisplay(VIMVMwareToolsController *ctrl)
{
    ctrl.hostRefreshHz = 60;
    int fd = connectUnixSocket(ctrl.socketPath);
    recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
    CHECK(g_last_host_hz == 60 && g_last_nudge_w == 0);
    CHECK([rpcCallStr(fd, @"tools.capability.resolution_server toolbox 1") isEqualToString:@"1 "]);
    CHECK([rpcCallStr(fd, @"tools.capability.display_topology_set 2") isEqualToString:@"1 "]);
    openDisplayChannel(fd, 1);
    reportMode(ctrl, fd, 1920, 1080);
    return fd;
}

static NSString *const resizeCommand = @"DisplayTopology_Set 1 , 0 0 1280 720";
static NSString *const nudgeCommand = @"DisplayTopology_Set 1 , 0 0 1912 1080";
static NSString *const restoreCommand = @"DisplayTopology_Set 1 , 0 0 1920 1080";

static BOOL testRefreshDuringAutoFit(int ordering, BOOL guest)
{
    VIMVMwareToolsController *ctrl = [VIMVMwareToolsController new];
    int fd = connectDisplay(ctrl);
    printf("T14 %s %s: 1920x1080@60 request 1280x720\n", guest ? "SVGA HZ_SYNC" : "host 120Hz",
           ordering == 0 ? "before poll" : ordering == 1 ? "before reply" : "after OK before mode");
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
    NSString *cmd = nil;
    if (ordering > 0) {
        cmd = pollDisplay(fd, 1, nil);
        CHECK([cmd isEqual:resizeCommand]);
        if (ordering == 2) CHECK(!pollDisplay(fd, 1, @"OK ").length);
    }
    int syncs = g_state_sync_count;
    if (guest) sendDisplayEvent(fd, VIM_VMPORT_SVGA_EVENT_HZ_SYNC, 1920, 1080);
    else ctrl.hostRefreshHz = 120;
    if (ordering == 0) cmd = pollDisplay(fd, 1, nil);
    BOOL ok = [cmd isEqual:resizeCommand];
    // Report the actual requested modes (including a faulty nudge and restore)
    // so the regression trace shows the final observed size on both versions.
    for (int count = 0; count < 4 && cmd.length; count++) {
        unsigned w = 0, h = 0;
        CHECK(sscanf(cmd.UTF8String, "DisplayTopology_Set 1 , 0 0 %u %u", &w, &h) == 2);
        reportMode(ctrl, fd, w, h);
        cmd = pollDisplay(fd, 1, ordering == 2 && count == 0 ? nil : @"OK ");
        ok &= !cmd.length;
    }
    CGSize observed = ctrl.guestScreenSize;
    printf("T14 final mode %.0fx%.0f@%u\n", observed.width, observed.height, g_last_host_hz);
    ok &= g_state_sync_count > syncs && !cmd.length && !g_last_nudge_w && !g_last_nudge_h &&
          g_last_host_hz == (guest ? 60 : 120) && CGSizeEqualToSize(observed, CGSizeMake(1280, 720));
    close(fd);
    [ctrl stop];
    return ok;
}

// Drive expiry explicitly. The production clock is monotonic and queue-local.
@interface DisplayProbe : VIMVMwareToolsController
@property(atomic) int64_t clockUs;
@end
@implementation DisplayProbe
- (int64_t)resolutionTimeUs { return self.clockUs; }
@end

static void testDisplayOrdering(void)
{
    BOOL latestSizeWins = YES;
    for (int i = 0; i < 3; i++) {
        latestSizeWins &= testRefreshDuringAutoFit(i, NO);
        latestSizeWins &= testRefreshDuringAutoFit(i, YES);
    }
    CHECK(latestSizeWins);

    DisplayProbe *ctrl = [DisplayProbe new];
    int fd = connectDisplay(ctrl);
    openDisplayChannel(fd, 3);
    printf("T14 refresh first, then resize A and B, late replies on other channel\n");
    ctrl.hostRefreshHz = 120;
    CHECK([pollDisplay(fd, 1, nil) isEqual:nudgeCommand]);
    [ctrl requestGuestResolution:CGSizeMake(1440, 900)];
    CHECK([pollDisplay(fd, 3, nil) isEqual:@"DisplayTopology_Set 1 , 0 0 1440 900"]);
    CHECK(!pollDisplay(fd, 1, @"OK ").length);
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    CHECK(!pollDisplay(fd, 3, @"ERROR Unknown").length);
    reportMode(ctrl, fd, 1440, 900);
    [ctrl requestHzSyncForSize:CGSizeMake(1440, 900)];
    CHECK([pollDisplay(fd, 1, @"ERROR Unknown") isEqual:@"Resolution_Set 1280 720"]);
    ctrl.hostRefreshHz = 60;
    CHECK(!pollDisplay(fd, 1, @"OK ").length && !g_last_nudge_w);
    reportMode(ctrl, fd, 1280, 720);
    CHECK(!pollDisplay(fd, 1, nil).length);

    printf("T14 idle poll before late reply on the same channel\n");
    [ctrl requestGuestResolution:CGSizeMake(1440, 900)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:@"DisplayTopology_Set 1 , 0 0 1440 900"]);
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK(!pollDisplay(fd, 1, nil).length);
    CHECK([pollDisplay(fd, 1, @"ERROR Unknown") isEqual:resizeCommand]);
    CHECK(!pollDisplay(fd, 1, @"OK ").length);
    reportMode(ctrl, fd, 1280, 720);

    printf("T14 missing reply, independent channel deadline, slow reset and stale replies\n");
    [ctrl requestGuestResolution:CGSizeMake(1440, 900)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:@"DisplayTopology_Set 1 , 0 0 1440 900"]);
    // A new target has its own lifecycle. It must not erase the older channel timeout.
    [ctrl requestGuestResolution:CGSizeMake(1920, 1080)];
    CHECK(!pollDisplay(fd, 1, nil).length);
    ctrl.clockUs += 5000000;
    CHECK([pollDisplay(fd, 1, nil) isEqual:@"reset"]);
    CHECK(!pollDisplay(fd, 1, @"ERROR Unknown").length);
    CHECK(!pollDisplay(fd, 1, @"OK ").length);
    CHECK(!pollDisplay(fd, 1, nil).length);
    ctrl.clockUs += 5000000;
    CHECK([pollDisplay(fd, 1, nil) isEqual:@"reset"]);
    CHECK(!pollDisplay(fd, 1, nil).length);
    CHECK([identifyDisplayChannel(fd, 1) isEqual:restoreCommand]);
    reportMode(ctrl, fd, 1920, 1080);
    CHECK(!pollDisplay(fd, 1, @"OK ").length);

    // Even a confirmed or cancelled target can leave an unanswered TCLO slot.
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    ctrl.autoFitEnabled = NO;
    CHECK(!pollDisplay(fd, 1, nil).length);
    ctrl.clockUs += 5000000;
    CHECK([pollDisplay(fd, 1, nil) isEqual:@"reset"]);
    CHECK(!identifyDisplayChannel(fd, 1).length);
    ctrl.autoFitEnabled = YES;

    printf("T14 same size, standalone refresh, repeated refresh, Auto-Fit off\n");
    reportMode(ctrl, fd, 1920, 1080);
    [ctrl requestGuestResolution:CGSizeMake(1920, 1080)];
    ctrl.hostRefreshHz = 120;
    CHECK([pollDisplay(fd, 1, nil) isEqual:nudgeCommand]);
    ctrl.autoFitEnabled = NO;
    // A delayed mode report must not cause the restore to be elided.
    CHECK([pollDisplay(fd, 1, @"OK ") isEqual:restoreCommand]);
    reportMode(ctrl, fd, 1912, 1080);
    ctrl.hostRefreshHz = 75;
    CHECK(!pollDisplay(fd, 1, @"OK ").length && g_last_host_hz == 75);
    ctrl.hostRefreshHz = 90;
    CHECK(!pollDisplay(fd, 1, nil).length && g_last_host_hz == 90);
    reportMode(ctrl, fd, 1920, 1080);
    ctrl.hostRefreshHz = 60;
    CHECK([pollDisplay(fd, 1, nil) isEqual:nudgeCommand]);
    reportMode(ctrl, fd, 1912, 1080);
    CHECK([pollDisplay(fd, 1, @"OK ") isEqual:restoreCommand]);
    reportMode(ctrl, fd, 1920, 1080);
    CHECK(!pollDisplay(fd, 1, @"OK ").length && !g_last_nudge_w);
    ctrl.autoFitEnabled = YES;

    printf("T14 retry after rejection or missing mode, cancellation during fallback\n");
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    CHECK([pollDisplay(fd, 1, @"ERROR Unknown") isEqual:@"Resolution_Set 1280 720"]);
    CHECK(!pollDisplay(fd, 1, @"ERROR Unknown").length);
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    CHECK(!pollDisplay(fd, 1, @"OK ").length);
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK(!pollDisplay(fd, 1, nil).length);
    ctrl.clockUs += 10000000;
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    CHECK([pollDisplay(fd, 1, @"ERROR Unknown") isEqual:@"Resolution_Set 1280 720"]);
    ctrl.autoFitEnabled = NO;
    ctrl.autoFitEnabled = YES;
    CHECK(!pollDisplay(fd, 1, @"ERROR Unknown").length);

    printf("T14 disconnect during fallback, reconnect with Auto-Fit disabled\n");
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    CHECK([pollDisplay(fd, 1, @"ERROR Unknown") isEqual:@"Resolution_Set 1280 720"]);
    close(fd);
    pumpMainLoopUntil(^BOOL { return !ctrl.connected; }, 2);
    CHECK(CGSizeEqualToSize(ctrl.guestScreenSize, CGSizeZero));
    ctrl.autoFitEnabled = NO;
    fd = connectDisplay(ctrl);
    sendDisplayEvent(fd, VIM_VMPORT_SVGA_EVENT_REQUEST_RES, 1280, 720);
    CHECK(!pollDisplay(fd, 1, nil).length && !ctrl.autoFitEnabled);
    ctrl.autoFitEnabled = YES;
    CHECK(!pollDisplay(fd, 1, nil).length);
    sendDisplayEvent(fd, VIM_VMPORT_SVGA_EVENT_REQUEST_RES, 1280, 720);
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    reportMode(ctrl, fd, 1280, 720);
    CHECK(!pollDisplay(fd, 1, @"ERROR Unknown").length);

    printf("T14 unanswered final target, bounded handshake retries and source confirmation\n");
    NSString *full = @"DisplayTopology_Set 1 , 0 0 3352 2092";
    [ctrl requestGuestResolution:CGSizeMake(3352, 2092)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:full]);
    for (int i = 0; i < 3; ++i) {
        ctrl.clockUs += 5000001;
        CHECK([pollDisplay(fd, 1, nil) isEqual:@"reset"]);
        NSString *retry = identifyDisplayChannel(fd, 1);
        CHECK(i < 2 ? [retry isEqual:full] : !retry.length);
    }
    [ctrl requestGuestResolution:CGSizeMake(3352, 2092)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:full]);
    [ctrl noteGuestDisplayWidth:3352 height:2092];
    CHECK(!pollDisplay(fd, 1, @"OK ").length);
    CHECK(CGSizeEqualToSize(ctrl.guestScreenSize, CGSizeMake(3352, 2092)));
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:resizeCommand]);
    [ctrl requestGuestResolution:CGSizeMake(3352, 2092)];
    reportMode(ctrl, fd, 3352, 2092);
    CHECK([pollDisplay(fd, 1, @"OK ") isEqual:full]);
    reportMode(ctrl, fd, 1280, 720);
    CHECK(!pollDisplay(fd, 1, @"OK ").length);
    reportMode(ctrl, fd, 3352, 2092);

    printf("T14 late legacy resolution server after rejected fallback\n");
    CHECK([rpcCallStr(fd, @"tools.capability.resolution_server toolbox 0") isEqualToString:@"1 "]);
    [ctrl requestGuestResolution:CGSizeMake(1920, 1080)];
    CHECK([pollDisplay(fd, 1, nil) isEqual:restoreCommand]);
    CHECK([pollDisplay(fd, 1, @"ERROR Unknown") isEqual:@"Resolution_Set 1920 1080"]);
    CHECK(!pollDisplay(fd, 1, @"ERROR Unknown").length);
    ctrl.hostRefreshHz = 120;
    ctrl.clockUs += 5000001; // XP vmusr starts after the original command deadline.
    CHECK([tcloPollStr(fd, 2, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqual:@"reset"]);
    CHECK([tcloPollStr(fd, 2, 0, @"OK ATR toolbox-dnd") isEqual:@"Capabilities_Register"]);
    for (int i = 0; i < 3; i++) CHECK([tcloPollStr(fd, 2, 0, @"OK ") hasPrefix:@"Set_Option "]);
    CHECK([pollDisplay(fd, 2, @"OK ") isEqual:@"Resolution_Set 1920 1080"]);
    reportMode(ctrl, fd, 1920, 1080);
    CHECK(!pollDisplay(fd, 2, @"OK ").length);
    close(fd);
    [ctrl stop];
    printf("PASS: T14 refresh, resize, fallback, retry and reconnect\n");
}

static void testLivePreferences(VIMVMwareToolsController *ctrl, int fd, NSString *baseDir)
{
    NSString *directory = [baseDir stringByAppendingPathComponent:@"second"];
    CHECK([NSFileManager.defaultManager createDirectoryAtPath:directory
                                withIntermediateDirectories:NO attributes:nil error:nil]);
    ctrl.sharedFoldersEnabled = NO;
    CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option mapRootHgfsShare 0"]);

    // Collision with an existing live name must neither replace it nor enable sharing.
    NSArray *original = ctrl.sharedFolders;
    NSError *error = nil;
    CHECK(![ctrl addSharedFolderNamed:@"sHAREDrw" path:directory readOnly:YES
                        enableSharing:YES error:&error]);
    CHECK(error && !ctrl.sharedFoldersEnabled && [ctrl.sharedFolders isEqual:original]);
    CHECK(tcloPoll(fd, 2, 0, nil).length == 0);
    CHECK([ctrl addSharedFolderNamed:@"Second" path:directory readOnly:NO
                       enableSharing:YES error:nil]);
    CHECK(ctrl.sharedFoldersEnabled);
    CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option mapRootHgfsShare 1"]);
    CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

    const char fileA[] = "SharedRW\0first.txt", fileB[] = "Second\0other.txt";
    uint32_t a = openWritableFile(fd, fileA, sizeof(fileA) - 1);
    uint32_t b = openWritableFile(fd, fileB, sizeof(fileB) - 1);
    CHECK(writeByte(fd, a) == 0 && writeByte(fd, b) == 0);
    ctrl.clipboardSyncEnabled = NO;
    CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option copypaste 0"]);
    ctrl.clipboardSyncEnabled = YES;
    CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option copypaste 1"]);
    CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
    CHECK(writeByte(fd, a) == 0);

    // Disable before the next poll and after an in-flight topology request.
    // Neither a queued size nor a rejected command may provoke a late resize.
    [ctrl requestGuestResolution:CGSizeMake(1280, 720)];
    recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
    ctrl.autoFitEnabled = NO;
    ctrl.autoFitEnabled = YES;
    CHECK(tcloPoll(fd, 1, 0, nil).length == 0);
    [ctrl requestGuestResolution:CGSizeMake(1440, 900)];
    CHECK([tcloPollStr(fd, 1, 0, nil) isEqualToString:@"DisplayTopology_Set 1 , 0 0 1440 900"]);
    ctrl.autoFitEnabled = NO;
    CHECK(tcloPollStr(fd, 1, 0, @"ERROR Unknown").length == 0);
    ctrl.autoFitEnabled = YES;
    CHECK(tcloPoll(fd, 1, 0, nil).length == 0);
    CHECK(tcloPoll(fd, 2, 0, nil).length == 0);
    CHECK(writeByte(fd, a) == 0 && writeByte(fd, b) == 0);

    CHECK([ctrl setReadOnly:YES forSharedFolderNamed:@"Second"]);
    CHECK(tcloPoll(fd, 2, 0, nil).length == 0);
    CHECK(writeByte(fd, b) == 2); /* HGFS_STATUS_INVALID_HANDLE */
    CHECK(writeByte(fd, a) == 0);
    CHECK([ctrl removeSharedFolderNamed:@"Second"]);
    CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option mapRootHgfsShare 1"]);
    CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
    CHECK(writeByte(fd, a) == 0);
    ctrl.sharedFoldersEnabled = NO;
    CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option mapRootHgfsShare 0"]);
    ctrl.sharedFoldersEnabled = YES;
    CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option mapRootHgfsShare 1"]);
    CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
    CHECK(writeByte(fd, a) == 2); /* Global disable retires all file handles. */
    printf("PASS: live preferences, guest options, resize cancellation and HGFS handle lifetime\n");
}

static NSData *transportMakePacket(const char *prefix, size_t prefixLen,
                                   uint32_t msgType, uint32_t cmd, uint32_t sessionID,
                                   uint32_t p1, uint32_t p2, uint32_t p3,
                                   const uint8_t *bin, uint32_t binLen)
{
    NSMutableData *pkt = [NSMutableData dataWithLength:prefixLen + 56 + binLen];
    uint8_t *p = pkt.mutableBytes;
    memcpy(p, prefix, prefixLen);
    uint8_t *h = p + prefixLen;
    wr32(h + 0, cmd);
    wr32(h + 4, msgType);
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

static NSData *cpMakePacket(uint32_t cmd, uint32_t sessionID, uint32_t p1,
                            uint32_t p2, uint32_t p3, const uint8_t *bin,
                            uint32_t binLen)
{
    return transportMakePacket("copypaste.transport ", 20u, 2u, cmd, sessionID,
                               p1, p2, p3, bin, binLen);
}

static NSData *dndMakePacket(uint32_t cmd, uint32_t sessionID, uint32_t p1,
                             uint32_t p2, uint32_t p3, const uint8_t *bin,
                             uint32_t binLen)
{
    return transportMakePacket("dnd.transport ", 14u, 1u, cmd, sessionID,
                               p1, p2, p3, bin, binLen);
}

static NSData *pollUntilNonEmpty(int fd, uint32_t channelID, NSData *prevReply)
{
    __block NSData *out = nil;
    __block NSData *pending = prevReply;
    pumpMainLoopUntil(^BOOL {
        out = tcloPoll(fd, channelID, 0, pending);
        pending = [@"OK " dataUsingEncoding:NSUTF8StringEncoding];
        return out.length > 0;
    }, 2.0);
    return out;
}

static uint32_t pumpGuestHGFSStagingTransfer(int fd,
                                             uint32_t channelID,
                                             VIMHGFSServer *guestHgfs,
                                             const char *transportPrefix,
                                             size_t prefixLen,
                                             uint32_t expectedDoneCmd,
                                             int failOnOp,
                                             int *outHgfsOps)
{
    NSData *pendingReply = [@"OK " dataUsingEncoding:NSUTF8StringEncoding];
    int hgfsOps = 0;

    for (int step = 0; step < 512; step++) {
        NSData *cmd = nil;
        for (int tries = 0; tries < 40; tries++) {
            cmd = tcloPoll(fd, channelID, 0, pendingReply);
            pendingReply = [@"OK " dataUsingEncoding:NSUTF8StringEncoding];
            if (cmd.length > 0) {
                break;
            }
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        CHECK(cmd.length > 0);
        const uint8_t *cb = cmd.bytes;
        if (cmd.length >= 2 && cb[0] == 'f' && cb[1] == ' ') {
            hgfsOps++;
            const uint8_t *hgfsReq = cb + 2;
            size_t hgfsReqLen = cmd.length - 2;
            CHECK(hgfsReqLen >= 8);
            uint32_t reqID = rd32(hgfsReq + 0);
            uint32_t op = rd32(hgfsReq + 4);
            NSMutableData *tcloRep = [NSMutableData dataWithBytes:"OK " length:3];
            if (failOnOp >= 0 && (int)op == failOnOp) {
                uint8_t errRep[8];
                wr32(errRep + 0, reqID);
                wr32(errRep + 4, 8u); /* HGFS_STATUS_ACCESS_DENIED */
                [tcloRep appendBytes:errRep length:sizeof(errRep)];
            } else {
                size_t repLen = 0;
                uint8_t *rep = vim_hgfs_handle_request(guestHgfs, hgfsReq, hgfsReqLen, &repLen);
                CHECK(rep != NULL && repLen >= 2 && rep[0] == '1' && rep[1] == ' ');
                [tcloRep appendBytes:rep + 2 length:repLen - 2];
                free(rep);
            }
            pendingReply = tcloRep;
            continue;
        }
        if (cmd.length >= prefixLen + 56 &&
            memcmp(cb, transportPrefix, prefixLen) == 0 &&
            rd32(cb + prefixLen) == expectedDoneCmd) {
            uint32_t status = rd32(cb + prefixLen + 16);
            CHECK(tcloPollStr(fd, channelID, 0, @"OK ").length == 0);
            if (outHgfsOps) {
                *outHgfsOps = hgfsOps;
            }
            return status;
        }
        fprintf(stderr, "Unexpected TCLO command len=%zu\n", cmd.length);
        CHECK(0);
    }
    CHECK(0);
    return 1u;
}

int main(int argc, const char *argv[])
{
    (void)argc;
    (void)argv;
    @autoreleasepool {
        [NSApplication sharedApplication];
        // Redirect the controller as well as the test, even on early CHECK failures.
        NSPasteboard *clipboard = [NSPasteboard pasteboardWithUniqueName];
        CHECK(clipboard != nil);
        Method method = class_getClassMethod(NSPasteboard.class, @selector(generalPasteboard));
        IMP replacement = imp_implementationWithBlock(^NSPasteboard *(id receiver) { return clipboard; });
        IMP original = method_setImplementation(method, replacement);
        atexit_b(^{
            method_setImplementation(method, original);
            imp_removeBlock(replacement);
            [clipboard releaseGlobally];
        });
        CHECK(NSPasteboard.generalPasteboard == clipboard);
        testDisplayOrdering();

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

        [ctrl loadConfiguration:@{@"DynamicResolutionEnabled": @NO, @"ClipboardEnabled": @NO}];
        CHECK(!ctrl.autoFitEnabled && !ctrl.clipboardSyncEnabled && ctrl.sharedFoldersEnabled);
        [ctrl loadConfiguration:@{
            @"SharedFoldersEnabled": @YES,
            @"ClipboardSyncEnabled": @YES,
            @"ClipboardEnabled": @NO,
            @"AutoFitEnabled": @YES,
            @"DynamicResolutionEnabled": @NO,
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
            uint32_t fh = openWritableFile(fd, v1CP, sizeof(v1CP) - 1);
            uint32_t st = 999;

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

        reportMode(ctrl, fd, 1920, 1080);

        /* Hz Sync Nudge + Restore */
        int priorSyncs = g_state_sync_count;
        [ctrl requestHzSyncForSize:CGSizeMake(1920, 1080)];
        recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
        CHECK(g_state_sync_count > priorSyncs && g_last_nudge_w == 1912 && g_last_nudge_h == 1080);
        CHECK([tcloPollStr(fd, 1, 0, nil) isEqualToString:@"DisplayTopology_Set 1 , 0 0 1912 1080"]);
        ctrl.autoFitEnabled = NO; /* The independent Hz restore must still complete. */
        CHECK([tcloPollStr(fd, 1, 0, @"OK ") isEqualToString:@"DisplayTopology_Set 1 , 0 0 1920 1080"]);
        CHECK(tcloPollStr(fd, 1, 0, @"OK ").length == 0);
        CHECK(g_last_nudge_w == 0 && g_last_nudge_h == 0);
        ctrl.autoFitEnabled = YES;

        /* 5. CopyPaste V4 Bidirectional Text Round-Trip */
        CHECK([tcloPollStr(fd, 2, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ATR toolbox-dnd") isEqualToString:@"Capabilities_Register"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option copypaste 1"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option enableDnD 1"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option mapRootHgfsShare 1"]);
        CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

        ctrl.dragAndDropEnabled = NO;
        pumpMainLoopUntil(^BOOL {
            return !ctrl.dragAndDropEnabled;
        }, 1.0);
        CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option enableDnD 0"]);
        ctrl.dragAndDropEnabled = YES;
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option enableDnD 1"]);
        CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

        testLivePreferences(ctrl, fd, baseDir);
        {
            NSDictionary *savedCfg = ctrl.configurationDictionary;
            [ctrl loadConfiguration:@{ @"SharedFoldersEnabled": @YES, @"SharedFolders": @[] }];
            CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option mapRootHgfsShare 0"]);
            [ctrl loadConfiguration:savedCfg];
            CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option mapRootHgfsShare 1"]);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
        }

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
        }

        /* 7. DnD V4 Protocol, Path-Safety & Guest HGFS Staging Transfer */
        {
            CHECK([[rpcCallStr(fd, @"tools.capability.hgfs_server toolbox-dnd 1") isEqualToString:@"1 "] ? @YES : @NO boolValue]);
            NSData *dndPing = dndMakePacket(1u, 0u, 4u, 0u, 0x83ffu, NULL, 0u);
            NSData *pingRep = rpcCallBytes(fd, dndPing.bytes, (uint32_t)dndPing.length);
            CHECK(pingRep.length == 2);
            NSData *pingReply = tcloPoll(fd, 2, 0, nil);
            CHECK(pingReply.length == 14 + 56);
            const uint8_t *pr = pingReply.bytes;
            CHECK(memcmp(pr, "dnd.transport ", 14) == 0);
            CHECK(rd32(pr + 14) == 2u); /* DNDCP_CMD_PING_REPLY */
            uint32_t dndCaps = rd32(pr + 14 + 28);
            CHECK((dndCaps & ((1u << 0) | (1u << 1) | (1u << 9) | (1u << 15))) ==
                  ((1u << 0) | (1u << 1) | (1u << 9) | (1u << 15))); /* Valid | DnD | FileDnD | BigBuffer */
            CHECK(ctrl.dragAndDropReady);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            /* Build Finder drag source tree with NFC/NFD, nested >32KiB binary, 0B file, and symlinks */
            NSString *dragSrcDir = [baseDir stringByAppendingPathComponent:@"drag_src"];
            NSString *subDir = [[dragSrcDir stringByAppendingPathComponent:@"ProjectDir"]
                                stringByAppendingPathComponent:@"sub"];
            CHECK([fm createDirectoryAtPath:subDir withIntermediateDirectories:YES attributes:nil error:nil]);
            NSString *helloFile = [dragSrcDir stringByAppendingPathComponent:@"hello 👋.txt"];
            CHECK([@"Hello DnD\nLine2" writeToFile:helloFile atomically:YES encoding:NSUTF8StringEncoding error:nil]);
            NSString *nfdFile = [dragSrcDir stringByAppendingPathComponent:@"cafe\u0301.txt"];
            CHECK([@"accent" writeToFile:nfdFile atomically:YES encoding:NSUTF8StringEncoding error:nil]);
            NSString *emptyFile = [dragSrcDir stringByAppendingPathComponent:@"empty.txt"];
            CHECK([[NSData data] writeToFile:emptyFile atomically:YES]);
            NSMutableData *nestedBytes = [NSMutableData dataWithLength:100 * 1024];
            uint8_t *nb = nestedBytes.mutableBytes;
            for (NSUInteger i = 0; i < nestedBytes.length; i++) {
                nb[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
            }
            NSString *nestedFile = [subDir stringByAppendingPathComponent:@"nested.bin"];
            CHECK([nestedBytes writeToFile:nestedFile atomically:YES]);

            /* Symlink inside dragged folder + top-level symlink must be skipped safely */
            CHECK(symlink("/etc/passwd", [[dragSrcDir stringByAppendingPathComponent:@"ProjectDir/evil_link"] fileSystemRepresentation]) == 0);
            NSString *rootSymlink = [baseDir stringByAppendingPathComponent:@"root_link"];
            CHECK(symlink("/etc/passwd", rootSymlink.fileSystemRepresentation) == 0);

            NSArray<NSURL *> *dragURLs = @[
                [NSURL fileURLWithPath:helloFile],
                [NSURL fileURLWithPath:nfdFile],
                [NSURL fileURLWithPath:emptyFile],
                [NSURL fileURLWithPath:[dragSrcDir stringByAppendingPathComponent:@"ProjectDir"]],
                [NSURL fileURLWithPath:rootSymlink],
            ];

            /* 7a. Begin Drag -> Cancel */
            CHECK([ctrl beginHostDragWithFileURLs:@[[NSURL fileURLWithPath:rootSymlink]] atGuestPoint:CGPointMake(10, 10)] == NO);
            CHECK([ctrl beginHostDragWithFileURLs:dragURLs atGuestPoint:CGPointMake(120, 240)]);
            __block NSData *beginCmd = nil;
            pumpMainLoopUntil(^BOOL {
                beginCmd = tcloPoll(fd, 2, 0, nil);
                return beginCmd.length > 0;
            }, 2.0);
            const uint8_t *bc = beginCmd.bytes;
            CHECK(beginCmd.length > 14 + 56 && memcmp(bc, "dnd.transport ", 14) == 0);
            CHECK(rd32(bc + 14) == 1005u); /* DND_CMD_SRC_DRAG_BEGIN */
            uint32_t dndSess = rd32(bc + 14 + 12);
            CHECK(dndSess != 0);
            CHECK(ctrl.guestDragAndDropActive);
            CHECK([rpcCallStr(fd, @"dnd.is.active") isEqualToString:@"1 1"]);

            /* Validate CPFileList inside CPClipboard (text empty, fileList populated without root_link) */
            const uint8_t *dser = bc + 14 + 56;
            uint32_t dserLen = rd32(bc + 14 + 52);
            CHECK(dserLen > 21 && rd32(dser) == 7);
            CHECK(dser[4] == 0); /* CPFORMAT_TEXT = 0 */
            CHECK(dser[9] == 1); /* CPFORMAT_FILELIST = 1 */
            uint32_t flistLen = rd32(dser + 10);
            const uint8_t *flist = dser + 14;
            CHECK(flistLen >= 16);
            uint64_t totalSz = rd64(flist + 0);
            uint32_t relLen = rd32(flist + 8);
            uint32_t fulLen = rd32(flist + 12);
            CHECK(totalSz == nestedBytes.length + 15u + 6u);
            CHECK(16u + relLen + fulLen == flistLen);
            NSData *relBlob = [NSData dataWithBytes:flist + 16 length:relLen];
            NSString *relDbg = [[NSString alloc] initWithData:relBlob encoding:NSUTF8StringEncoding];
            (void)relDbg;
            CHECK(memmem(relBlob.bytes, relBlob.length, "hello 👋.txt", strlen("hello 👋.txt")) != NULL);
            CHECK(memmem(relBlob.bytes, relBlob.length, "caf\xc3\xa9.txt", strlen("caf\xc3\xa9.txt")) != NULL); /* NFC */
            CHECK(memmem(relBlob.bytes, relBlob.length, "root_link", 9) == NULL);

            /* Acknowledge DragBeginDone -> check MoveMouse coalescing & Cancel */
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            NSData *beginDone = dndMakePacket(1006u, dndSess, 4u, 0u, 0u, NULL, 0u);
            CHECK([rpcCallBytes(fd, beginDone.bytes, (uint32_t)beginDone.length) length] == 2);
            NSData *mm0 = tcloPoll(fd, 2, 0, nil);
            CHECK(mm0.length == 14 + 56 && rd32((const uint8_t *)mm0.bytes + 14) == 1013u); /* MOVE_MOUSE */
            CHECK(rd32((const uint8_t *)mm0.bytes + 14 + 20) == 120u);
            CHECK(rd32((const uint8_t *)mm0.bytes + 14 + 24) == 240u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            [ctrl updateHostDragAtGuestPoint:CGPointMake(200, 300)];
            [ctrl updateHostDragAtGuestPoint:CGPointMake(640, 480)];
            __block NSData *mmCoalesced = nil;
            pumpMainLoopUntil(^BOOL {
                mmCoalesced = tcloPoll(fd, 2, 0, nil);
                return mmCoalesced.length > 0;
            }, 2.0);
            CHECK(rd32((const uint8_t *)mmCoalesced.bytes + 14) == 1013u);
            CHECK(rd32((const uint8_t *)mmCoalesced.bytes + 14 + 20) == 640u);
            CHECK(rd32((const uint8_t *)mmCoalesced.bytes + 14 + 24) == 480u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            [ctrl cancelHostDrag];
            __block NSData *cancelCmd = nil;
            pumpMainLoopUntil(^BOOL {
                cancelCmd = tcloPoll(fd, 2, 0, nil);
                return cancelCmd.length > 0;
            }, 2.0);
            CHECK(rd32((const uint8_t *)cancelCmd.bytes + 14) == 1009u); /* DND_CMD_SRC_CANCEL */
            CHECK(!ctrl.guestDragAndDropActive);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            /* 7b. Path-traversal stagingDirCP rejection in DND_CMD_SRC_DROP_DONE */
            CHECK([ctrl beginHostDragWithFileURLs:dragURLs atGuestPoint:CGPointMake(300, 300)]);
            beginCmd = nil;
            pumpMainLoopUntil(^BOOL {
                beginCmd = tcloPoll(fd, 2, 0, nil);
                return beginCmd.length > 0;
            }, 2.0);
            dndSess = rd32((const uint8_t *)beginCmd.bytes + 14 + 12);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            const char unsafeStage[] = "root\0drive\0C\0..\0Windows";
            NSData *badDropDone = dndMakePacket(1008u, dndSess, 0u, 0u, 0u,
                                                (const uint8_t *)unsafeStage, sizeof(unsafeStage) - 1);
            CHECK([rpcCallBytes(fd, badDropDone.bytes, (uint32_t)badDropDone.length) length] == 2);
            __block NSData *badDoneRep = nil;
            pumpMainLoopUntil(^BOOL {
                badDoneRep = tcloPoll(fd, 2, 0, nil);
                return badDoneRep.length > 0;
            }, 2.0);
            CHECK(badDoneRep.length >= 14 + 56 &&
                  rd32((const uint8_t *)badDoneRep.bytes + 14) == 1016u && /* DND_CMD_GET_FILES_DONE */
                  rd32((const uint8_t *)badDoneRep.bytes + 14 + 16) == 1u); /* DND_CP_MSG_STATUS_ERROR */
            CHECK(!ctrl.guestDragAndDropActive);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            /* 7c. Full single-step performHostDrop + Guest HGFS staging verification */
            NSString *stageRoot = [baseDir stringByAppendingPathComponent:@"guest_stage_root"];
            NSString *stageTmp = [stageRoot stringByAppendingPathComponent:@"tmp"];
            NSString *stageSub = [stageTmp stringByAppendingPathComponent:@"stage_dnd"];
            CHECK([fm createDirectoryAtPath:stageSub withIntermediateDirectories:YES attributes:nil error:nil]);
            VIMHGFSServer *guestHgfs = vim_hgfs_create();
            CHECK(guestHgfs != NULL);
            CHECK(vim_hgfs_add_share(guestHgfs, "root", stageRoot.fileSystemRepresentation, NO, NULL, 0));

            CHECK([ctrl performHostDropWithFileURLs:dragURLs atGuestPoint:CGPointMake(512, 384)]);
            NSData *dropBegin = nil;
            pumpMainLoopUntil(^BOOL {
                beginCmd = tcloPoll(fd, 2, 0, nil);
                return beginCmd.length > 0;
            }, 2.0);
            dropBegin = beginCmd;
            dndSess = rd32((const uint8_t *)dropBegin.bytes + 14 + 12);
            CHECK(rd32((const uint8_t *)dropBegin.bytes + 14) == 1005u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            /* Sending DRAG_BEGIN_DONE immediately flushes pending MOVE_MOUSE + SRC_DROP! */
            beginDone = dndMakePacket(1006u, dndSess, 4u, 0u, 0u, NULL, 0u);
            CHECK([rpcCallBytes(fd, beginDone.bytes, (uint32_t)beginDone.length) length] == 2);
            NSData *okData = [@"OK " dataUsingEncoding:NSUTF8StringEncoding];
            NSData *dropMM = tcloPoll(fd, 2, 0, nil);
            CHECK(rd32((const uint8_t *)dropMM.bytes + 14) == 1013u);
            NSData *dropCmd = tcloPoll(fd, 2, 0, okData);
            CHECK(rd32((const uint8_t *)dropCmd.bytes + 14) == 1007u); /* DND_CMD_SRC_DROP */
            CHECK(rd32((const uint8_t *)dropCmd.bytes + 14 + 20) == 512u);
            CHECK(rd32((const uint8_t *)dropCmd.bytes + 14 + 24) == 384u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            const char validStage[] = "root\0tmp\0stage_dnd";
            NSData *dropDone = dndMakePacket(1008u, dndSess, 0u, 0u, 0u,
                                             (const uint8_t *)validStage, sizeof(validStage) - 1);
            CHECK([rpcCallBytes(fd, dropDone.bytes, (uint32_t)dropDone.length) length] == 2);

            int hgfsOps = 0;
            uint32_t doneStatus = pumpGuestHGFSStagingTransfer(fd, 2, guestHgfs,
                                                               "dnd.transport ", 14u,
                                                               1016u, -1, &hgfsOps);
            CHECK(doneStatus == 0u); /* SUCCESS */
            CHECK(hgfsOps >= 8);
            CHECK(!ctrl.guestDragAndDropActive);

            /* Verify exact guest staged files & symlink exclusions */
            CHECK([[NSString stringWithContentsOfFile:[stageSub stringByAppendingPathComponent:@"hello 👋.txt"]
                                             encoding:NSUTF8StringEncoding error:nil]
                   isEqualToString:@"Hello DnD\nLine2"]);
            CHECK([[NSString stringWithContentsOfFile:[stageSub stringByAppendingPathComponent:@"café.txt"]
                                             encoding:NSUTF8StringEncoding error:nil]
                   isEqualToString:@"accent"]);
            NSData *stagedEmpty = [NSData dataWithContentsOfFile:[stageSub stringByAppendingPathComponent:@"empty.txt"]];
            CHECK(stagedEmpty != nil && stagedEmpty.length == 0);
            NSData *stagedNested = [NSData dataWithContentsOfFile:[stageSub stringByAppendingPathComponent:@"ProjectDir/sub/nested.bin"]];
            CHECK([stagedNested isEqualToData:nestedBytes]);
            CHECK(![fm fileExistsAtPath:[stageSub stringByAppendingPathComponent:@"ProjectDir/evil_link"]]);
            CHECK(![fm fileExistsAtPath:[stageSub stringByAppendingPathComponent:@"root_link"]]);

            /* 7d. Failure cleanup deletes partially created files/dirs on guest */
            NSString *stageFail = [stageTmp stringByAppendingPathComponent:@"stage_fail"];
            CHECK([fm createDirectoryAtPath:stageFail withIntermediateDirectories:YES attributes:nil error:nil]);
            CHECK([ctrl performHostDropWithFileURLs:dragURLs atGuestPoint:CGPointMake(100, 100)]);
            pumpMainLoopUntil(^BOOL {
                beginCmd = tcloPoll(fd, 2, 0, nil);
                return beginCmd.length > 0;
            }, 2.0);
            dndSess = rd32((const uint8_t *)beginCmd.bytes + 14 + 12);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            beginDone = dndMakePacket(1006u, dndSess, 4u, 0u, 0u, NULL, 0u);
            CHECK([rpcCallBytes(fd, beginDone.bytes, (uint32_t)beginDone.length) length] == 2);
            CHECK(rd32((const uint8_t *)tcloPoll(fd, 2, 0, nil).bytes + 14) == 1013u);
            NSData *okData2 = [@"OK " dataUsingEncoding:NSUTF8StringEncoding];
            CHECK(rd32((const uint8_t *)tcloPoll(fd, 2, 0, okData2).bytes + 14) == 1007u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            const char failStage[] = "root\0tmp\0stage_fail";
            NSData *dropDoneFail = dndMakePacket(1008u, dndSess, 0u, 0u, 0u,
                                                 (const uint8_t *)failStage, sizeof(failStage) - 1);
            CHECK([rpcCallBytes(fd, dropDoneFail.bytes, (uint32_t)dropDoneFail.length) length] == 2);
            uint32_t failStatus = pumpGuestHGFSStagingTransfer(fd, 2, guestHgfs,
                                                               "dnd.transport ", 14u,
                                                               1016u, 26 /* HGFS_OP_WRITE_V3 */, NULL);
            CHECK(failStatus == 1u); /* DND_CP_MSG_STATUS_ERROR */
            CHECK([[fm contentsOfDirectoryAtPath:stageFail error:nil] count] == 0);

            /* 8. CopyPaste V4 File Clipboard (CPFORMAT_FILELIST + CP_CMD_REQUEST_FILES) */
            {
                NSData *cpFilePing = cpMakePacket(1u, 0u, 4u, 0u, 0x8515u, NULL, 0u);
                CHECK([rpcCallBytes(fd, cpFilePing.bytes, (uint32_t)cpFilePing.length) length] == 2);
                NSData *cpFilePingRep = tcloPoll(fd, 2, 0, nil);
                CHECK(cpFilePingRep.length == 20 + 56 &&
                      rd32((const uint8_t *)cpFilePingRep.bytes + 20) == 2u);
                CHECK((rd32((const uint8_t *)cpFilePingRep.bytes + 20 + 28) & (1u << 10)) != 0); /* kDnDCPCapFileCP */
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            }
            NSString *stageCP = [stageTmp stringByAppendingPathComponent:@"stage_cp"];
            CHECK([fm createDirectoryAtPath:stageCP withIntermediateDirectories:YES attributes:nil error:nil]);
            NSPasteboard *pb = NSPasteboard.generalPasteboard;
            [pb clearContents];
            NSPasteboardItem *finderItem = [NSPasteboardItem new];
            [finderItem setString:[NSURL fileURLWithPath:helloFile].absoluteString
                          forType:NSPasteboardTypeFileURL];
            /* Finder also puts the filename on NSPasteboardTypeString alongside FileURL: */
            [finderItem setString:@"hello 👋.txt" forType:NSPasteboardTypeString];
            [pb writeObjects:@[finderItem,
                                 [NSURL fileURLWithPath:[dragSrcDir stringByAppendingPathComponent:@"ProjectDir"]]]];
            [ctrl syncHostClipboardIfNeeded];

            __block NSData *cpFileCmd = nil;
            pumpMainLoopUntil(^BOOL {
                cpFileCmd = tcloPoll(fd, 2, 0, nil);
                return cpFileCmd.length > 0;
            }, 2.0);
            const uint8_t *cfc = cpFileCmd.bytes;
            CHECK(cpFileCmd.length > 20 + 56 && memcmp(cfc, "copypaste.transport ", 20) == 0);
            CHECK(rd32(cfc + 20) == 2002u);
            uint32_t cpFileSess = rd32(cfc + 20 + 12);
            const uint8_t *cpser = cfc + 20 + 56;
            CHECK(cpser[4] == 0); /* Text suppressed when Finder FileURL is copied */
            CHECK(cpser[9] == 1); /* CPFORMAT_FILELIST = 1 */
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            /* Unsafe CP_CMD_REQUEST_FILES rejected cleanly */
            NSData *badCpReq = cpMakePacket(2001u, cpFileSess, 0u, 0u, 0u,
                                            (const uint8_t *)unsafeStage, sizeof(unsafeStage) - 1);
            CHECK([rpcCallBytes(fd, badCpReq.bytes, (uint32_t)badCpReq.length) length] == 2);
            __block NSData *badCpDone = nil;
            pumpMainLoopUntil(^BOOL {
                badCpDone = tcloPoll(fd, 2, 0, nil);
                return badCpDone.length > 0;
            }, 2.0);
            CHECK(rd32((const uint8_t *)badCpDone.bytes + 20) == 2004u &&
                  rd32((const uint8_t *)badCpDone.bytes + 20 + 16) == 1u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            /* Valid CP_CMD_REQUEST_FILES transfers into guest HGFS staging dir */
            const char validCpStage[] = "root\0tmp\0stage_cp";
            NSData *goodCpReq = cpMakePacket(2001u, cpFileSess, 0u, 0u, 0u,
                                             (const uint8_t *)validCpStage, sizeof(validCpStage) - 1);
            CHECK([rpcCallBytes(fd, goodCpReq.bytes, (uint32_t)goodCpReq.length) length] == 2);
            uint32_t cpDoneStatus = pumpGuestHGFSStagingTransfer(fd, 2, guestHgfs,
                                                                 "copypaste.transport ", 20u,
                                                                 2004u, -1, NULL);
            CHECK(cpDoneStatus == 0u);
            CHECK([[NSString stringWithContentsOfFile:[stageCP stringByAppendingPathComponent:@"hello 👋.txt"]
                                             encoding:NSUTF8StringEncoding error:nil]
                   isEqualToString:@"Hello DnD\nLine2"]);
            CHECK([[NSData dataWithContentsOfFile:[stageCP stringByAppendingPathComponent:@"ProjectDir/sub/nested.bin"]]
                   isEqualToData:nestedBytes]);

            /* 7e. Multi-packet dnd.transport chunking (DNDCP_CMD_REQUEST_NEXT) */
            {
                NSString *bigDir = [baseDir stringByAppendingPathComponent:@"big_drag"];
                CHECK([fm createDirectoryAtPath:bigDir withIntermediateDirectories:YES attributes:nil error:nil]);
                NSMutableArray<NSURL *> *bigURLs = [NSMutableArray array];
                NSString *padName = @"vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv";
                for (int idx = 0; idx < 600; idx++) {
                    NSString *fn = [NSString stringWithFormat:@"%04d_%@.txt", idx, padName];
                    NSString *p = [bigDir stringByAppendingPathComponent:fn];
                    CHECK([@"x" writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil]);
                    [bigURLs addObject:[NSURL fileURLWithPath:p]];
                }
                CHECK([ctrl beginHostDragWithFileURLs:bigURLs atGuestPoint:CGPointMake(50, 50)]);
                __block NSData *dChunk0 = nil;
                pumpMainLoopUntil(^BOOL {
                    dChunk0 = tcloPoll(fd, 2, 0, nil);
                    return dChunk0.length > 0;
                }, 2.0);
                const uint8_t *dc0 = dChunk0.bytes;
                CHECK(dChunk0.length == 14 + 56 + 65380);
                CHECK(memcmp(dc0, "dnd.transport ", 14) == 0);
                CHECK(rd32(dc0 + 14) == 1005u); /* DND_CMD_SRC_DRAG_BEGIN */
                uint32_t bigSess = rd32(dc0 + 14 + 12);
                uint32_t totalSz = rd32(dc0 + 14 + 44);
                CHECK(totalSz > 65380u);

                NSData *reqNext = dndMakePacket(3u, bigSess, 4u, 0u, 0u, NULL, 0u);
                CHECK([rpcCallBytes(fd, reqNext.bytes, (uint32_t)reqNext.length) length] == 2);
                __block NSData *dChunk1 = nil;
                pumpMainLoopUntil(^BOOL {
                    dChunk1 = tcloPoll(fd, 2, 0, nil);
                    return dChunk1.length > 0;
                }, 2.0);
                CHECK(dChunk1.length == 14 + 56 + rd32((const uint8_t *)dChunk1.bytes + 14 + 52));
                CHECK(65380u + rd32((const uint8_t *)dChunk1.bytes + 14 + 52) == totalSz);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

                [ctrl cancelHostDrag];
                __block NSData *bigCancel = nil;
                pumpMainLoopUntil(^BOOL {
                    bigCancel = tcloPoll(fd, 2, 0, nil);
                    return bigCancel.length > 0;
                }, 2.0);
                CHECK(rd32((const uint8_t *)bigCancel.bytes + 14) == 1009u);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            }

            vim_hgfs_destroy(guestHgfs);
        }

        /* 9. Legacy Windows XP V1 Clipboard (GETSELLENGTH/GETNEXTPIECE/SETSELLENGTH/SETNEXTPIECE + Wire Bridge) */
        {
            /* 9a. Direct C11 V1 state machine unit checks */
            VimVmportClipV1State v1 = { 0 };
            CHECK(vim_vmport_clip_v1_get_sel_length(&v1, true) == VIM_VMPORT_CLIP_V1_NOT_READY);
            const uint8_t h2gMsg[] = "Abc12\r\n"; /* 7 bytes */
            vim_vmport_clip_v1_set_h2g(&v1, h2gMsg, 7);
            CHECK(vim_vmport_clip_v1_get_sel_length(&v1, false) == VIM_VMPORT_CLIP_V1_NOT_READY);
            CHECK(vim_vmport_clip_v1_get_sel_length(&v1, true) == 7);
            CHECK(vim_vmport_clip_v1_get_sel_length(&v1, true) == VIM_VMPORT_CLIP_V1_NOT_READY);
            CHECK(vim_vmport_clip_v1_get_next_piece(&v1, true) == 0x31636241u); /* "Abc1" LE */
            CHECK(vim_vmport_clip_v1_get_next_piece(&v1, true) == 0x000a0d32u); /* "2\r\n" LE */
            CHECK(vim_vmport_clip_v1_get_next_piece(&v1, true) == 0u);

            uint8_t *gOut = NULL;
            uint32_t gOutLen = 0;
            vim_vmport_clip_v1_set_sel_length(&v1, VIM_VMPORT_CLIP_V1_MAX_LEN + 1u, true);
            CHECK(!vim_vmport_clip_v1_set_next_piece(&v1, 0x41424344u, true, &gOut, &gOutLen));
            vim_vmport_clip_v1_set_sel_length(&v1, 7, true);
            CHECK(!vim_vmport_clip_v1_set_next_piece(&v1, 0x50583149u, true, &gOut, &gOutLen)); /* "I1XP" */
            CHECK(vim_vmport_clip_v1_set_next_piece(&v1, 0x000a0d32u, true, &gOut, &gOutLen));  /* "2\r\n" */
            CHECK(gOut != NULL && gOutLen == 7 && memcmp(gOut, "I1XP2\r\n", 7) == 0);
            free(gOut);
            vim_vmport_clip_v1_reset(&v1);

            /* 9b. Live VIM_VMPORT_SOCKET V1 H2G (LF->CRLF) & G2H (CRLF->LF) + Echo Suppression */
            NSPasteboard *pb = NSPasteboard.generalPasteboard;
            [pb clearContents];
            [pb setString:@"Mac\nToXP\r\nText" forType:NSPasteboardTypeString];
            int prevV1Count = g_v1_h2g_count;
            [ctrl syncHostClipboardIfNeeded];
            /* Drain CopyPaste V4 recv clipboard + V1 H2G frame */
            CHECK(tcloPoll(fd, 2, 0, nil).length > 0);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            pumpMainLoopUntil(^BOOL {
                return g_v1_h2g_count > prevV1Count;
            }, 2.0);
            CHECK(g_last_v1_h2g.length == 15);
            NSString *v1Str = [[NSString alloc] initWithData:g_last_v1_h2g encoding:NSUTF8StringEncoding];
            CHECK([v1Str isEqualToString:@"Mac\r\nToXP\r\nText"]);

            /* Feed into V1 state machine, extract pieces as XP, send back as G2H -> macOS NSPasteboard */
            vim_vmport_clip_v1_set_h2g(&v1, g_last_v1_h2g.bytes, (uint32_t)g_last_v1_h2g.length);
            uint32_t xpLen = vim_vmport_clip_v1_get_sel_length(&v1, true);
            CHECK(xpLen == (uint32_t)g_last_v1_h2g.length);
            NSMutableData *rebuilt = [NSMutableData data];
            for (uint32_t off = 0; off < xpLen; off += 4) {
                uint32_t w = vim_vmport_clip_v1_get_next_piece(&v1, true);
                uint32_t take = (xpLen - off < 4) ? (xpLen - off) : 4;
                [rebuilt appendBytes:&w length:take];
            }
            CHECK([rebuilt isEqualToData:g_last_v1_h2g]);

            const char xpReply[] = "FromWinXP\r\nLineTwo";
            sendFrame(fd, VIM_VMPORT_CLIP_V1_G2H, 0, xpReply, (uint32_t)strlen(xpReply));
            pumpMainLoopUntil(^BOOL {
                return [[pb stringForType:NSPasteboardTypeString] isEqualToString:@"FromWinXP\nLineTwo"];
            }, 2.0);

            int beforeEchoSync = g_v1_h2g_count;
            [ctrl syncHostClipboardIfNeeded];
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            CHECK(g_v1_h2g_count == beforeEchoSync);

            /* Disabling clipboard clears H2G V1 buffer cleanly */
            ctrl.clipboardSyncEnabled = NO;
            NSData *clearedV1 = recvReplyFrame(fd, VIM_VMPORT_CLIP_V1_H2G, 0);
            CHECK(clearedV1.length == 0);
            CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option copypaste 0"]);
            ctrl.clipboardSyncEnabled = YES;
            CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option copypaste 1"]);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            vim_vmport_clip_v1_reset(&v1);
        }

        /* TCLO_CLOSE resets DnD/CP readiness, VM Reset preserves shares */
        {
            VimVmportTcloClose closeCh = { .channel_id = 2, .reserved = 0 };
            sendFrame(fd, VIM_VMPORT_TCLO_CLOSE, 0, &closeCh, sizeof(closeCh));
            pumpMainLoopUntil(^BOOL { return !ctrl.dragAndDropReady; }, 2.0);
        }

        /* 10. Regression Tests (#943): Pre-Ping Deferred V4 Sync + V1 Echo Suppression,
         * Partial WRITE_V3, Mid-WRITE Cancel/CLOSE Error Loop Guard, Session Isolation,
         * Channel Pinning/Close Abort, FIFO Guard & dragAndDropReady/canAcceptHostDrag */
        {
            /* 10a. While !_cpTransport.ready: V1 H2G sets echo suppression & deferred V4 sync fires post-Ping */
            NSPasteboard *pb = NSPasteboard.generalPasteboard;
            [pb clearContents];
            [pb setString:@"EarlyBoot\nText" forType:NSPasteboardTypeString];
            NSInteger preEchoCC = pb.changeCount;
            [ctrl syncHostClipboardIfNeeded];
            NSData *v1Early = recvReplyFrame(fd, VIM_VMPORT_CLIP_V1_H2G, 0);
            CHECK([v1Early isEqualToData:[@"EarlyBoot\r\nText" dataUsingEncoding:NSUTF8StringEncoding]]);

            /* Guest V1 echo back must be suppressed before CP V4 is ready */
            const char v1Echo[] = "EarlyBoot\r\nText";
            sendFrame(fd, VIM_VMPORT_CLIP_V1_G2H, 0, v1Echo, (uint32_t)strlen(v1Echo));
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.06]];
            CHECK(pb.changeCount == preEchoCC);

            /* Reopen ch 2 (toolbox-dnd) -> Ping -> deferred CP V4 sync fires without V1 dupe */
            CHECK([tcloPollStr(fd, 2, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);
            CHECK([tcloPollStr(fd, 2, 0, @"OK ATR toolbox-dnd") isEqualToString:@"Capabilities_Register"]);
            CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option copypaste 1"]);
            CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option enableDnD 1"]);
            CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option mapRootHgfsShare 1"]);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);

            int v1AtPing = g_v1_h2g_count;
            NSData *cpPing2 = cpMakePacket(1u, 0u, 4u, 0u, 0x8515u, NULL, 0u);
            CHECK([rpcCallBytes(fd, cpPing2.bytes, (uint32_t)cpPing2.length) length] == 2);
            NSData *cpPing2Rep = tcloPoll(fd, 2, 0, nil);
            CHECK(cpPing2Rep.length == 20 + 56 && rd32((const uint8_t *)cpPing2Rep.bytes + 20) == 2u);
            NSData *deferredCP = pollUntilNonEmpty(fd, 2, [@"OK " dataUsingEncoding:NSUTF8StringEncoding]);
            CHECK(deferredCP.length > 20 + 56 &&
                  memcmp(deferredCP.bytes, "copypaste.transport ", 20) == 0 &&
                  rd32((const uint8_t *)deferredCP.bytes + 20) == 2002u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            CHECK(g_v1_h2g_count == v1AtPing);

            /* 10b. dragAndDropReady respects dragAndDropEnabled & rejects symlinks/FIFOs */
            NSData *dndPing2 = dndMakePacket(1u, 0u, 4u, 0u, 0x83ffu, NULL, 0u);
            CHECK([rpcCallBytes(fd, dndPing2.bytes, (uint32_t)dndPing2.length) length] == 2);
            NSData *dndPing2Rep = tcloPoll(fd, 2, 0, nil);
            CHECK(dndPing2Rep.length == 14 + 56 && rd32((const uint8_t *)dndPing2Rep.bytes + 14) == 2u);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            CHECK(ctrl.dragAndDropReady);

            NSString *regDir = [baseDir stringByAppendingPathComponent:@"reg_dnd"];
            CHECK([fm createDirectoryAtPath:regDir withIntermediateDirectories:YES attributes:nil error:nil]);
            NSString *shortFile = [regDir stringByAppendingPathComponent:@"short.txt"];
            CHECK([@"0123456789ABCDEFGHIJ" writeToFile:shortFile atomically:YES encoding:NSUTF8StringEncoding error:nil]);
            NSString *bigBinFile = [regDir stringByAppendingPathComponent:@"big.bin"];
            NSMutableData *bigData = [NSMutableData dataWithLength:300 * 1024];
            memset(bigData.mutableBytes, 0x5A, bigData.length);
            CHECK([bigData writeToFile:bigBinFile atomically:YES]);
            NSString *badSymPath = [regDir stringByAppendingPathComponent:@"sym_out"];
            CHECK(symlink("/etc/passwd", badSymPath.fileSystemRepresentation) == 0);
            NSString *fifoPath = [regDir stringByAppendingPathComponent:@"pipe_node"];
            CHECK(mkfifo(fifoPath.fileSystemRepresentation, 0600) == 0);

            NSURL *shortURL = [NSURL fileURLWithPath:shortFile];
            NSURL *bigURL = [NSURL fileURLWithPath:bigBinFile];
            NSURL *symURL = [NSURL fileURLWithPath:badSymPath];
            NSURL *fifoURL = [NSURL fileURLWithPath:fifoPath];

            ctrl.dragAndDropEnabled = NO;
            pumpMainLoopUntil(^BOOL { return !ctrl.dragAndDropReady; }, 1.0);
            CHECK(![ctrl canAcceptHostDragWithFileURLs:@[shortURL]]);
            CHECK([tcloPollStr(fd, 2, 0, nil) isEqualToString:@"Set_Option enableDnD 0"]);
            ctrl.dragAndDropEnabled = YES;
            CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option enableDnD 1"]);
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            CHECK(ctrl.dragAndDropReady);
            CHECK(![ctrl canAcceptHostDragWithFileURLs:@[symURL]]);
            CHECK(![ctrl canAcceptHostDragWithFileURLs:@[fifoURL]]);
            CHECK(![ctrl beginHostDragWithFileURLs:@[fifoURL] atGuestPoint:CGPointMake(1, 1)]);
            CHECK([ctrl canAcceptHostDragWithFileURLs:@[shortURL]]);

            /* Guest HGFS backing directory shared as "root" for subtests 10c-10e */
            NSString *regStageRoot = [regDir stringByAppendingPathComponent:@"stage_root"];
            CHECK([fm createDirectoryAtPath:regStageRoot withIntermediateDirectories:YES attributes:nil error:nil]);
            VIMHGFSServer *regHgfs = vim_hgfs_create();
            CHECK(regHgfs != NULL);
            CHECK(vim_hgfs_add_share(regHgfs, "root", regStageRoot.fileSystemRepresentation, false, NULL, 0));

            /* Use ch 2 (toolbox-dnd) as HGFS initially */
            CHECK([rpcCallStr(fd, @"tools.capability.hgfs_server toolbox-dnd 1") isEqualToString:@"1 "]);

            /* Helper block to complete Drop -> SrcDropDone and return active sessionID */
            uint32_t (^startDrop)(NSArray<NSURL *> *, const char *, size_t) =
                ^uint32_t(NSArray<NSURL *> *urls, const char *stageCP, size_t stageLen) {
                CHECK([ctrl performHostDropWithFileURLs:urls atGuestPoint:CGPointMake(40, 50)]);
                NSData *bCmd = pollUntilNonEmpty(fd, 2, nil);
                CHECK(bCmd.length > 14 + 56 && rd32((const uint8_t *)bCmd.bytes + 14) == 1005u);
                uint32_t s = rd32((const uint8_t *)bCmd.bytes + 14 + 12);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
                NSData *bDone = dndMakePacket(1006u, s, 4u, 0u, 0u, NULL, 0u);
                CHECK([rpcCallBytes(fd, bDone.bytes, (uint32_t)bDone.length) length] == 2);
                CHECK(rd32((const uint8_t *)tcloPoll(fd, 2, 0, nil).bytes + 14) == 1013u);
                CHECK(rd32((const uint8_t *)tcloPoll(fd, 2, 0, [@"OK " dataUsingEncoding:NSUTF8StringEncoding]).bytes + 14) == 1007u);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
                NSData *dDone = dndMakePacket(1008u, s, 0u, 0u, 0u, (const uint8_t *)stageCP, (uint32_t)stageLen);
                CHECK([rpcCallBytes(fd, dDone.bytes, (uint32_t)dDone.length) length] == 2);
                return s;
            };

            /* 10c. Partial WRITE_V3 short write (7 of 20 bytes) recovers remainder cleanly */
            {
                NSString *subShort = [regStageRoot stringByAppendingPathComponent:@"short"];
                CHECK([fm createDirectoryAtPath:subShort withIntermediateDirectories:YES attributes:nil error:nil]);
                const char cpShort[] = "root\0short";
                uint32_t sShort = startDrop(@[shortURL], cpShort, sizeof(cpShort) - 1);
                (void)sShort;

                /* OPEN_V3 */
                NSData *openCmd = pollUntilNonEmpty(fd, 2, nil);
                CHECK(openCmd.length > 10 && openCmd.bytes != NULL &&
                      rd32((const uint8_t *)openCmd.bytes + 6) == T_HGFS_OPEN_V3);
                size_t repLen = 0;
                uint8_t *rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)openCmd.bytes + 2,
                                                       openCmd.length - 2, &repLen);
                CHECK(rep != NULL && repLen > 2);
                NSMutableData *okOpen = [NSMutableData dataWithBytes:"OK " length:3];
                [okOpen appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                /* 1st WRITE_V3 (20 bytes) -> simulate short 7-byte write */
                NSData *w1Cmd = pollUntilNonEmpty(fd, 2, okOpen);
                CHECK(w1Cmd.length == 2 + 33 + 20 && rd32((const uint8_t *)w1Cmd.bytes + 6) == T_HGFS_WRITE_V3);
                CHECK(rd32((const uint8_t *)w1Cmd.bytes + 2 + 21) == 20u);
                NSMutableData *truncW1 = [NSMutableData dataWithBytes:(const uint8_t *)w1Cmd.bytes + 2
                                                             length:33 + 7];
                wr32((uint8_t *)truncW1.mutableBytes + 21, 7u);
                rep = vim_hgfs_handle_request(regHgfs, truncW1.bytes, truncW1.length, &repLen);
                CHECK(rep != NULL && repLen >= 2 + 12 &&
                      rd32(rep + 2 + 4) == 0u && rd32(rep + 2 + 8) == 7u);
                NSMutableData *okW1 = [NSMutableData dataWithBytes:"OK " length:3];
                [okW1 appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                /* 2nd WRITE_V3 must carry remaining 13 bytes at offset 7 */
                NSData *w2Cmd = pollUntilNonEmpty(fd, 2, okW1);
                CHECK(w2Cmd.length == 2 + 33 + 13 &&
                      rd32((const uint8_t *)w2Cmd.bytes + 6) == T_HGFS_WRITE_V3 &&
                      rd64((const uint8_t *)w2Cmd.bytes + 2 + 13) == 7u &&
                      rd32((const uint8_t *)w2Cmd.bytes + 2 + 21) == 13u);
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)w2Cmd.bytes + 2,
                                              w2Cmd.length - 2, &repLen);
                CHECK(rep != NULL && repLen >= 2 + 12 &&
                      rd32(rep + 2 + 4) == 0u && rd32(rep + 2 + 8) == 13u);
                NSMutableData *okW2 = [NSMutableData dataWithBytes:"OK " length:3];
                [okW2 appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                /* CLOSE_V3 -> GET_FILES_DONE(SUCCESS) */
                NSData *clCmd = pollUntilNonEmpty(fd, 2, okW2);
                CHECK(clCmd.length > 10 && rd32((const uint8_t *)clCmd.bytes + 6) == T_HGFS_CLOSE_V3);
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)clCmd.bytes + 2,
                                              clCmd.length - 2, &repLen);
                CHECK(rep != NULL && repLen >= 10);
                NSMutableData *okCl = [NSMutableData dataWithBytes:"OK " length:3];
                [okCl appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *doneShort = pollUntilNonEmpty(fd, 2, okCl);
                CHECK(doneShort.length >= 14 + 56 &&
                      rd32((const uint8_t *)doneShort.bytes + 14) == 1016u &&
                      rd32((const uint8_t *)doneShort.bytes + 14 + 16) == 0u);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
                CHECK([[NSString stringWithContentsOfFile:[subShort stringByAppendingPathComponent:@"short.txt"]
                                                 encoding:NSUTF8StringEncoding error:nil]
                       isEqualToString:@"0123456789ABCDEFGHIJ"]);
            }

            /* 10d. Mid-WRITE_V3 cancel waits for in-flight reply, emits single CLOSE_V3, survives CLOSE TCLO error */
            {
                NSString *subCancel = [regStageRoot stringByAppendingPathComponent:@"cancel"];
                CHECK([fm createDirectoryAtPath:subCancel withIntermediateDirectories:YES attributes:nil error:nil]);
                const char cpCancel[] = "root\0cancel";
                startDrop(@[bigURL], cpCancel, sizeof(cpCancel) - 1);

                NSData *openCmd = pollUntilNonEmpty(fd, 2, nil);
                CHECK(rd32((const uint8_t *)openCmd.bytes + 6) == T_HGFS_OPEN_V3);
                size_t repLen = 0;
                uint8_t *rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)openCmd.bytes + 2,
                                                       openCmd.length - 2, &repLen);
                NSMutableData *okOpen = [NSMutableData dataWithBytes:"OK " length:3];
                [okOpen appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                /* Receive 1st WRITE_V3 (leave in-flight), cancel mid-flight -> NO duplicate CLOSE_V3 queued */
                NSData *w1Cmd = pollUntilNonEmpty(fd, 2, okOpen);
                CHECK(rd32((const uint8_t *)w1Cmd.bytes + 6) == T_HGFS_WRITE_V3);
                [ctrl cancelHostDrag];
                [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
                CHECK(tcloPoll(fd, 2, 0, nil).length == 0);

                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)w1Cmd.bytes + 2,
                                              w1Cmd.length - 2, &repLen);
                NSMutableData *okW1 = [NSMutableData dataWithBytes:"OK " length:3];
                [okW1 appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                /* Controller sends CLOSE_V3 once; inject TCLO non-"OK " error -> must STILL proceed to DELETE */
                NSData *clCmd = pollUntilNonEmpty(fd, 2, okW1);
                CHECK(rd32((const uint8_t *)clCmd.bytes + 6) == T_HGFS_CLOSE_V3);
                /* Close guest server handle locally so file delete unlinks cleanly too */
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)clCmd.bytes + 2,
                                              clCmd.length - 2, &repLen);
                free(rep);
                NSData *delCmd = pollUntilNonEmpty(fd, 2, [@"ERROR busy" dataUsingEncoding:NSUTF8StringEncoding]);
                CHECK(rd32((const uint8_t *)delCmd.bytes + 6) == T_HGFS_DELETE_FILE_V3);
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)delCmd.bytes + 2,
                                              delCmd.length - 2, &repLen);
                NSMutableData *okDel = [NSMutableData dataWithBytes:"OK " length:3];
                [okDel appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *doneCancel = pollUntilNonEmpty(fd, 2, okDel);
                CHECK(rd32((const uint8_t *)doneCancel.bytes + 14) == 1016u &&
                      rd32((const uint8_t *)doneCancel.bytes + 14 + 16) == 1u);
                CHECK(!ctrl.guestDragAndDropActive);
                CHECK([[fm contentsOfDirectoryAtPath:subCancel error:nil] count] == 0);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            }

            /* 10e. Superseding drag mid-WRITE_V3 does NOT clobber new drag session */
            {
                NSString *subSuper = [regStageRoot stringByAppendingPathComponent:@"super"];
                CHECK([fm createDirectoryAtPath:subSuper withIntermediateDirectories:YES attributes:nil error:nil]);
                const char cpSuper[] = "root\0super";
                uint32_t sOld = startDrop(@[bigURL], cpSuper, sizeof(cpSuper) - 1);

                NSData *openCmd = pollUntilNonEmpty(fd, 2, nil);
                size_t repLen = 0;
                uint8_t *rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)openCmd.bytes + 2,
                                                       openCmd.length - 2, &repLen);
                NSMutableData *okOpen = [NSMutableData dataWithBytes:"OK " length:3];
                [okOpen appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *w1Cmd = pollUntilNonEmpty(fd, 2, okOpen);
                CHECK(rd32((const uint8_t *)w1Cmd.bytes + 6) == T_HGFS_WRITE_V3);

                /* Start superseding drag while old WRITE_V3 is still in-flight */
                CHECK([ctrl beginHostDragWithFileURLs:@[shortURL] atGuestPoint:CGPointMake(77, 88)]);
                [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];

                /* Guest completes in-flight WRITE_V3; controller queues DND_CMD_SRC_DRAG_BEGIN(sNew),
                 * then CLOSE_V3 -> DELETE_FILE_V3 -> GET_FILES_DONE(ERROR, sOld). */
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)w1Cmd.bytes + 2,
                                              w1Cmd.length - 2, &repLen);
                NSMutableData *okW1 = [NSMutableData dataWithBytes:"OK " length:3];
                [okW1 appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *newBegin = pollUntilNonEmpty(fd, 2, okW1);
                CHECK(newBegin.length > 14 + 56 &&
                      rd32((const uint8_t *)newBegin.bytes + 14) == 1005u);
                uint32_t sNew = rd32((const uint8_t *)newBegin.bytes + 14 + 12);
                CHECK(sNew != sOld);

                NSData *clCmd = pollUntilNonEmpty(fd, 2, [@"OK " dataUsingEncoding:NSUTF8StringEncoding]);
                CHECK(rd32((const uint8_t *)clCmd.bytes + 6) == T_HGFS_CLOSE_V3);
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)clCmd.bytes + 2,
                                              clCmd.length - 2, &repLen);
                NSMutableData *okCl = [NSMutableData dataWithBytes:"OK " length:3];
                [okCl appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *delCmd = pollUntilNonEmpty(fd, 2, okCl);
                CHECK(rd32((const uint8_t *)delCmd.bytes + 6) == T_HGFS_DELETE_FILE_V3);
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)delCmd.bytes + 2,
                                              delCmd.length - 2, &repLen);
                NSMutableData *okDel = [NSMutableData dataWithBytes:"OK " length:3];
                [okDel appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *oldDone = pollUntilNonEmpty(fd, 2, okDel);
                CHECK(rd32((const uint8_t *)oldDone.bytes + 14) == 1016u &&
                      rd32((const uint8_t *)oldDone.bytes + 14 + 12) == sOld &&
                      rd32((const uint8_t *)oldDone.bytes + 14 + 16) == 1u);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
                /* Superseding drag session must remain active! */
                CHECK(ctrl.guestDragAndDropActive);

                [ctrl cancelHostDrag];
                NSData *newCancel = pollUntilNonEmpty(fd, 2, nil);
                CHECK(rd32((const uint8_t *)newCancel.bytes + 14) == 1009u &&
                      rd32((const uint8_t *)newCancel.bytes + 14 + 12) == sNew);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            }

            /* 10f. Pin HGFS TCLO channel across late hgfs_server switch + abort on pinned channel close */
            {
                CHECK([rpcCallStr(fd, @"tools.capability.hgfs_server toolbox-dnd 0") isEqualToString:@"1 "]);
                CHECK([rpcCallStr(fd, @"tools.capability.hgfs_server toolbox 1") isEqualToString:@"1 "]);

                NSString *subPin = [regStageRoot stringByAppendingPathComponent:@"pinned"];
                CHECK([fm createDirectoryAtPath:subPin withIntermediateDirectories:YES attributes:nil error:nil]);
                const char cpPin[] = "root\0pinned";
                startDrop(@[bigURL], cpPin, sizeof(cpPin) - 1);

                /* Transfer starts pinned to ch 1 (toolbox) */
                NSData *openCh1 = pollUntilNonEmpty(fd, 1, nil);
                CHECK(openCh1.length > 10 && rd32((const uint8_t *)openCh1.bytes + 6) == T_HGFS_OPEN_V3);
                CHECK(tcloPoll(fd, 2, 0, nil).length == 0);
                size_t repLen = 0;
                uint8_t *rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)openCh1.bytes + 2,
                                                       openCh1.length - 2, &repLen);
                NSMutableData *okOpen1 = [NSMutableData dataWithBytes:"OK " length:3];
                [okOpen1 appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *w1Ch1 = pollUntilNonEmpty(fd, 1, okOpen1);
                CHECK(rd32((const uint8_t *)w1Ch1.bytes + 6) == T_HGFS_WRITE_V3);

                /* toolbox-dnd advertises hgfs_server mid-transfer: MUST NOT switch away from ch 1 */
                CHECK([rpcCallStr(fd, @"tools.capability.hgfs_server toolbox-dnd 1") isEqualToString:@"1 "]);
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)w1Ch1.bytes + 2,
                                              w1Ch1.length - 2, &repLen);
                NSMutableData *okW1Ch1 = [NSMutableData dataWithBytes:"OK " length:3];
                [okW1Ch1 appendBytes:rep + 2 length:repLen - 2];
                free(rep);

                NSData *w2Ch1 = pollUntilNonEmpty(fd, 1, okW1Ch1);
                CHECK(rd32((const uint8_t *)w2Ch1.bytes + 6) == T_HGFS_WRITE_V3);
                CHECK(tcloPoll(fd, 2, 0, nil).length == 0);

                /* Closing pinned HGFS channel (ch 1) mid-flight aborts transfer with GET_FILES_DONE(ERROR) on ch 2 */
                VimVmportTcloClose closeCh1 = { .channel_id = 1, .reserved = 0 };
                sendFrame(fd, VIM_VMPORT_TCLO_CLOSE, 0, &closeCh1, sizeof(closeCh1));
                NSData *abortDone = pollUntilNonEmpty(fd, 2, nil);
                CHECK(abortDone.length >= 14 + 56 &&
                      rd32((const uint8_t *)abortDone.bytes + 14) == 1016u &&
                      rd32((const uint8_t *)abortDone.bytes + 14 + 16) == 1u);
                CHECK(!ctrl.guestDragAndDropActive);
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            }

            /* 10g. onFileTransferProgress emits Active -> Completed and cancelActiveFileTransfer emits Canceling -> Canceled */
            {
                NSMutableArray<VIMFileTransferProgress *> *events = [NSMutableArray array];
                ctrl.onFileTransferProgress = ^(VIMFileTransferProgress *p) {
                    [events addObject:p];
                };

                NSString *subProg = [regStageRoot stringByAppendingPathComponent:@"prog_stage"];
                CHECK([fm createDirectoryAtPath:subProg withIntermediateDirectories:YES attributes:nil error:nil]);
                const char cpProg[] = "root\0prog_stage";
                startDrop(@[bigURL], cpProg, sizeof(cpProg) - 1);
                NSData *req = pollUntilNonEmpty(fd, 2, nil);
                for (int step = 0; step < 32; step++) {
                    if (req.length >= 14 + 56 && memcmp(req.bytes, "dnd.transport ", 14) == 0 &&
                        rd32((const uint8_t *)req.bytes + 14) == 1016u) {
                        CHECK(rd32((const uint8_t *)req.bytes + 14 + 16) == 0u);
                        break;
                    }
                    CHECK(req.length > 2 && ((const uint8_t *)req.bytes)[0] == 'f' && ((const uint8_t *)req.bytes)[1] == ' ');
                    size_t repLen = 0;
                    uint8_t *rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)req.bytes + 2,
                                                           req.length - 2, &repLen);
                    NSMutableData *ok = [NSMutableData dataWithBytes:"OK " length:3];
                    [ok appendBytes:rep + 2 length:repLen - 2];
                    free(rep);
                    req = pollUntilNonEmpty(fd, 2, ok);
                }
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
                pumpMainLoopUntil(^BOOL {
                    return events.count > 0 && events.lastObject.phase == VIMFileTransferPhaseCompleted;
                }, 1.0);
                CHECK(events.count >= 2);
                CHECK(events.firstObject.phase == VIMFileTransferPhaseActive);
                CHECK(events.firstObject.totalBytes == 300 * 1024);
                CHECK([events.lastObject.currentItemName isEqualToString:@"big.bin"]);
                CHECK(events.lastObject.phase == VIMFileTransferPhaseCompleted);
                CHECK(events.lastObject.bytesTransferred == 300 * 1024);

                /* Now test user cancel mid-transfer via cancelActiveFileTransfer */
                [events removeAllObjects];
                NSString *subCanc = [regStageRoot stringByAppendingPathComponent:@"cancel_stage"];
                CHECK([fm createDirectoryAtPath:subCanc withIntermediateDirectories:YES attributes:nil error:nil]);
                const char cpCanc[] = "root\0cancel_stage";
                startDrop(@[bigURL], cpCanc, sizeof(cpCanc) - 1);
                NSData *openC = pollUntilNonEmpty(fd, 2, nil);
                CHECK(rd32((const uint8_t *)openC.bytes + 6) == T_HGFS_OPEN_V3);
                size_t repLen = 0;
                uint8_t *rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)openC.bytes + 2,
                                                       openC.length - 2, &repLen);
                NSMutableData *okOpen = [NSMutableData dataWithBytes:"OK " length:3];
                [okOpen appendBytes:rep + 2 length:repLen - 2];
                free(rep);
                NSData *w1C = pollUntilNonEmpty(fd, 2, okOpen);
                CHECK(rd32((const uint8_t *)w1C.bytes + 6) == T_HGFS_WRITE_V3);

                [ctrl cancelActiveFileTransfer];
                rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)w1C.bytes + 2,
                                              w1C.length - 2, &repLen);
                NSMutableData *okW1 = [NSMutableData dataWithBytes:"OK " length:3];
                [okW1 appendBytes:rep + 2 length:repLen - 2];
                free(rep);
                NSData *nextC = pollUntilNonEmpty(fd, 2, okW1);
                for (int step = 0; step < 16; step++) {
                    if (nextC.length >= 14 + 56 && memcmp(nextC.bytes, "dnd.transport ", 14) == 0 &&
                        rd32((const uint8_t *)nextC.bytes + 14) == 1016u) {
                        CHECK(rd32((const uint8_t *)nextC.bytes + 14 + 16) == 1u);
                        break;
                    }
                    rep = vim_hgfs_handle_request(regHgfs, (const uint8_t *)nextC.bytes + 2,
                                                  nextC.length - 2, &repLen);
                    NSMutableData *ok = [NSMutableData dataWithBytes:"OK " length:3];
                    [ok appendBytes:rep + 2 length:repLen - 2];
                    free(rep);
                    nextC = pollUntilNonEmpty(fd, 2, ok);
                }
                CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
                pumpMainLoopUntil(^BOOL {
                    return events.count > 0 && events.lastObject.phase == VIMFileTransferPhaseCanceled;
                }, 1.0);
                BOOL sawCanceling = NO;
                for (VIMFileTransferProgress *p in events) {
                    if (p.phase == VIMFileTransferPhaseCanceling) sawCanceling = YES;
                }
                CHECK(sawCanceling);
                CHECK(events.lastObject.phase == VIMFileTransferPhaseCanceled);
                ctrl.onFileTransferProgress = nil;
            }

            vim_hgfs_destroy(regHgfs);
        }

        /* 11. Adaptive HiDPI XDR ghi.guest.setDisplayScaling wire protocol & mode-change sequencing */
        {
            static const char kScalePrefix[] = "ghi.guest.setDisplayScaling ";
            auto uint32_t (^rdBE32)(const uint8_t *) = ^uint32_t(const uint8_t *p) {
                return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
            };
            /* Reopen ch 1 (toolbox) which section 10d closed at line 1902 */
            CHECK([tcloPollStr(fd, 1, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);
            CHECK([tcloPollStr(fd, 1, 0, @"OK ATR toolbox") isEqualToString:@"Capabilities_Register"]);
            for (int i = 0; i < 5; i++) {
                CHECK([tcloPollStr(fd, 1, 0, @"OK ") hasPrefix:@"Set_Option "]);
            }
            CHECK(tcloPollStr(fd, 1, 0, @"OK ").length == 0);

            ctrl.autoDisplayScalingEnabled = YES;
            ctrl.guestSupportsLiveDisplayScaling = YES;

            /* Request 2880x1800 @ 200%: must sequence AFTER SVGA mode change */
            [ctrl requestGuestResolution:CGSizeMake(2880, 1800)];
            [ctrl requestGuestDisplayScalingPercent:200
                                      forScreenSize:CGSizeMake(2880, 1800)
                                          liveReset:YES];

            /* Drain resolution command on ch 1 (toolbox) */
            NSString *resCmd = nil;
            for (int i = 0; i < 40 && !resCmd.length; i++) {
                resCmd = tcloPollStr(fd, 1, 0, nil);
                if (!resCmd.length) {
                    [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
                }
            }
            CHECK([resCmd isEqualToString:@"DisplayTopology_Set 1 , 0 0 2880 1800"] ||
                  [resCmd isEqualToString:@"Resolution_Set 2880 1800"]);
            CHECK(tcloPollStr(fd, 1, 0, @"OK ").length == 0);

            /* Emit SVGA_EVENT_MODE_CHANGED(2880, 1800) -> settle -> XDR scaling on ch 2 (toolbox-dnd) */
            VimVmportSvgaEvent modeEv = { 0 };
            modeEv.kind = VIM_VMPORT_SVGA_EVENT_MODE_CHANGED;
            modeEv.width = 2880u;
            modeEv.height = 1800u;
            sendFrame(fd, VIM_VMPORT_SVGA_EVENT, 0, &modeEv, sizeof(modeEv));

            NSData *scaleCmd = pollUntilNonEmpty(fd, 2, nil);
            CHECK(scaleCmd.length == 28u + 44u);
            const uint8_t *sb = scaleCmd.bytes;
            CHECK(memcmp(sb, kScalePrefix, 28u) == 0);
            const uint8_t *xdr = sb + 28u;
            CHECK(rdBE32(xdr + 0) == 1u);       /* version = 1 */
            CHECK(rdBE32(xdr + 4) == 1u);       /* hasV1 = 1 */
            CHECK(rdBE32(xdr + 8) == 200u);     /* systemDPI = 200% */
            CHECK(rdBE32(xdr + 12) == 1u);      /* reset = 1 (live ActiveChanges) */
            CHECK(rdBE32(xdr + 16) == 1u);      /* monitorCount = 1 */
            CHECK(rdBE32(xdr + 20) == 1u);      /* arrayLen = 1 */
            CHECK(rdBE32(xdr + 24) == 0u);      /* x = 0 */
            CHECK(rdBE32(xdr + 28) == 0u);      /* y = 0 */
            CHECK(rdBE32(xdr + 32) == 2880u);   /* width = 2880 */
            CHECK(rdBE32(xdr + 36) == 1800u);   /* height = 1800 */
            CHECK(rdBE32(xdr + 40) == 200u);    /* monitor dpi = 200% */

            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            pumpMainLoopUntil(^BOOL { return ctrl.lastAppliedDisplayScalePercent == 200u; }, 1.0);

            /* Reset scaling -> exact 52-byte XDR reset (systemDPI=0, monitorCount=0) */
            [ctrl resetGuestDisplayScaling];
            NSData *resetCmd = pollUntilNonEmpty(fd, 2, nil);
            CHECK(resetCmd.length == 28u + 24u);
            const uint8_t *rb = resetCmd.bytes;
            CHECK(memcmp(rb, kScalePrefix, 28u) == 0);
            const uint8_t *rx = rb + 28u;
            CHECK(rdBE32(rx + 0) == 1u);
            CHECK(rdBE32(rx + 4) == 1u);
            CHECK(rdBE32(rx + 8) == 0u);        /* systemDPI = 0 (restore backup) */
            CHECK(rdBE32(rx + 12) == 1u);       /* reset = 1 */
            CHECK(rdBE32(rx + 16) == 0u);       /* monitorCount = 0 */
            CHECK(rdBE32(rx + 20) == 0u);       /* arrayLen = 0 */
            CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
            pumpMainLoopUntil(^BOOL { return ctrl.lastAppliedDisplayScalePercent == 0u; }, 1.0);

            /* Legacy XP/Vista returning ERROR Unknown command must suppress further sends */
            [ctrl requestGuestDisplayScalingPercent:150
                                      forScreenSize:CGSizeMake(2880, 1800)
                                          liveReset:YES];
            NSData *probeCmd = pollUntilNonEmpty(fd, 2, nil);
            CHECK(probeCmd.length == 28u + 44u);
            CHECK(tcloPollStr(fd, 2, 0, @"ERROR Unknown command").length == 0);
            [ctrl requestGuestDisplayScalingPercent:200
                                      forScreenSize:CGSizeMake(2880, 1800)
                                          liveReset:YES];
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.12]];
            CHECK(tcloPollStr(fd, 2, 0, nil).length == 0);
        }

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

        // A fresh peer gets the current options, including edits with no peer.
        close(fd);
        pumpMainLoopUntil(^BOOL { return !ctrl.isConnected; }, 2.0);
        ctrl.clipboardSyncEnabled = NO;
        ctrl.sharedFoldersEnabled = NO;
        ctrl.autoFitEnabled = NO;
        fd = connectUnixSocket(ctrl.socketPath);
        recvReplyFrame(fd, VIM_VMPORT_STATE_SYNC, 0);
        CHECK(!ctrl.autoFitEnabled && !ctrl.sharedFoldersEnabled && !ctrl.clipboardSyncEnabled);
        CHECK([tcloPollStr(fd, 2, VIM_VMPORT_TCLO_FLAG_OPEN, nil) isEqualToString:@"reset"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ATR toolbox-dnd") isEqualToString:@"Capabilities_Register"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option copypaste 0"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option enableDnD 1"]);
        CHECK([tcloPollStr(fd, 2, 0, @"OK ") isEqualToString:@"Set_Option mapRootHgfsShare 0"]);
        CHECK(tcloPollStr(fd, 2, 0, @"OK ").length == 0);
        printf("PASS: disconnected preference retention and reconnect handshake\n");

        close(fd);
        [ctrl stop];
        [fm removeItemAtPath:baseDir error:nil];

        printf("ALL PASS: VIMHGFSServer + VIMVMwareToolsController Unix-socket integration verified!\n");
        return 0;
    }
}
