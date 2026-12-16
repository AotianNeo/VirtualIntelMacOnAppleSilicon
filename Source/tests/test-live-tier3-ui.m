#import <Cocoa/Cocoa.h>
#import <objc/message.h>
#import "VIMMachine.h"
#import "VIMMachineCollections.h"
#include <fcntl.h>
#include <sys/file.h>
#import "VIMMachineSettings.h"
#import "VIMAOTOptimizerController.h"
#import "VIMPerformanceMonitorController.h"
#import "VIMProcessHeatmapView.h"
#import "VIMTier3SuggestionPopover.h"
#import "VIMSession.h"
#import "VIMGuestDiskScanner.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int gFailures = 0;

static void Expect(BOOL cond, int line, NSString *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL (line %d): %s\n", line, msg.UTF8String);
        gFailures++;
    }
}
#define CHECK(cond, fmt, ...) Expect((cond), __LINE__, [NSString stringWithFormat:@fmt, ##__VA_ARGS__])

#pragma mark - Synthetic HVDBTAOT v2 Builder

typedef struct {
    char     magic[8];
    uint32_t format_version;
    uint32_t header_bytes;
    uint64_t abi_hash;
    uint32_t index_buckets;
    uint32_t entry_count;
    uint32_t t2_entry_count;
    uint32_t pinned_entry_count;
    uint64_t index_offset;
    uint64_t payload_offset;
    uint64_t file_bytes;
    uint64_t payload_xxh64;
} TestAotFileHdr;

typedef struct {
    uint64_t key_hash;
    uint64_t rec_off;
} TestAotIdxSlot;

typedef struct {
    uint64_t page_hash;
    uint64_t abi_hash;
    uint32_t mode_bits;
    uint16_t page_offset;
    uint16_t flags;
    uint64_t orig_rip;
    uint32_t code_words;
    uint16_t pcm_count;
    uint16_t reloc_count;
    uint16_t read_off;
    uint16_t read_bytes;
    uint16_t t2_patch_word_off;
    uint16_t t2_head_off;
    uint16_t t2_min_off;
    uint16_t t2_span_bytes;
    uint32_t priority;
    uint32_t rec_xxh32;
    uint8_t  has_t2_meta;
    uint8_t  pad[3];
} TestAotRecHdr;

typedef struct {
    uint64_t page_hash;
    uint32_t priority;
    uint32_t code_words;
    uint8_t  has_t2_meta;
} SyntheticRecSpec;

static size_t Align8(size_t n) { return (n + 7U) & ~(size_t)7U; }

static BOOL WriteSyntheticAOT(NSString *path, const SyntheticRecSpec *specs, size_t count) {
    const uint32_t buckets = 64U;
    size_t idxBytes = (size_t)buckets * sizeof(TestAotIdxSlot);
    size_t payloadBytes = 0;
    uint32_t t2Count = 0, pinnedCount = 0;
    for (size_t i = 0; i < count; i++) {
        size_t sz = Align8(sizeof(TestAotRecHdr) + (size_t)specs[i].code_words * 4U + 4U);
        if (specs[i].has_t2_meta) sz += 64U;
        sz = Align8(sz);
        payloadBytes += sz;
        if (specs[i].priority >= 2U) t2Count++;
        if (specs[i].priority >= 3U) pinnedCount++;
    }
    size_t totalBytes = sizeof(TestAotFileHdr) + idxBytes + payloadBytes;
    NSMutableData *buf = [NSMutableData dataWithLength:totalBytes];
    uint8_t *base = (uint8_t *)buf.mutableBytes;

    TestAotFileHdr *fh = (TestAotFileHdr *)base;
    memcpy(fh->magic, "HVDBTAOT", 8);
    fh->format_version = 2U;
    fh->header_bytes = (uint32_t)sizeof(TestAotFileHdr);
    fh->abi_hash = 0x1122334455667788ULL;
    fh->index_buckets = buckets;
    fh->entry_count = (uint32_t)count;
    fh->t2_entry_count = t2Count;
    fh->pinned_entry_count = pinnedCount;
    fh->index_offset = sizeof(TestAotFileHdr);
    fh->payload_offset = sizeof(TestAotFileHdr) + idxBytes;
    fh->file_bytes = (uint64_t)totalBytes;
    fh->payload_xxh64 = 0xCAFEBABEDEADBEEFULL;

    TestAotIdxSlot *idx = (TestAotIdxSlot *)(base + fh->index_offset);
    size_t curOff = (size_t)fh->payload_offset;
    for (size_t i = 0; i < count; i++) {
        TestAotRecHdr *rh = (TestAotRecHdr *)(base + curOff);
        rh->page_hash = specs[i].page_hash;
        rh->abi_hash = fh->abi_hash;
        rh->mode_bits = (specs[i].priority >= 2U) ? (1U << 3) : 0U;
        rh->page_offset = (uint16_t)(i * 16U);
        rh->orig_rip = 0x140001000ULL + i * 16ULL;
        rh->code_words = specs[i].code_words;
        rh->pcm_count = 1;
        rh->reloc_count = 0;
        rh->priority = specs[i].priority;
        rh->has_t2_meta = specs[i].has_t2_meta;
        if (i < buckets) {
            idx[i].key_hash = 0x100ULL + i;
            idx[i].rec_off = (uint64_t)curOff;
        }
        size_t sz = Align8(sizeof(TestAotRecHdr) + (size_t)specs[i].code_words * 4U + 4U);
        if (specs[i].has_t2_meta) sz += 64U;
        sz = Align8(sz);
        curOff += sz;
    }
    return [buf writeToFile:path atomically:YES];
}

#pragma mark - Minimal Synthetic MBR+NTFS Disk Fixture (7zFM.exe + 7z.dll + System32\ntdll.dll)

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, (uint16_t)v); wr16(p + 2, (uint16_t)(v >> 16)); }
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

static NSData *BuildSyntheticPE64(uint8_t codeSeed, const char * _Nullable importDllName, BOOL isDll) {
    // 0x400 header + 0x1000 .text (VA 0x1000) + 0x1000 .rdata with import dir (VA 0x2000)
    const size_t total = 0x400 + 0x1000 + 0x1000;
    NSMutableData *data = [NSMutableData dataWithLength:total];
    uint8_t *buf = (uint8_t *)data.mutableBytes;

    buf[0] = 'M'; buf[1] = 'Z';
    wr32(buf + 60, 0x80);
    uint8_t *pe = buf + 0x80;
    memcpy(pe, "PE\0\0", 4);
    wr16(pe + 4, 0x8664); // AMD64
    wr16(pe + 6, 2);      // 2 sections
    wr16(pe + 20, 0xF0);  // SizeOfOptionalHeader
    wr16(pe + 22, isDll ? 0x2022 : 0x0022); // IMAGE_FILE_DLL if isDll

    uint8_t *opt = pe + 24;
    wr16(opt + 0, 0x020B);    // PE32+
    wr32(opt + 32, 0x1000);   // SectionAlignment
    wr32(opt + 36, 0x0200);   // FileAlignment
    wr32(opt + 56, 0x3000);   // SizeOfImage
    wr32(opt + 60, 0x0400);   // SizeOfHeaders
    wr32(opt + 108, 16);      // NumberOfRvaAndSizes
    if (importDllName && importDllName[0]) {
        // DataDirectory[1] = Import Table at RVA 0x2000, size 40
        wr32(opt + 112 + 8, 0x2000);
        wr32(opt + 112 + 12, 40);
    }

    // Section 0: .text (executable)
    uint8_t *s0 = opt + 0xF0;
    memcpy(s0, ".text\0\0\0", 8);
    wr32(s0 + 8, 0x1000);
    wr32(s0 + 12, 0x1000);
    wr32(s0 + 16, 0x1000);
    wr32(s0 + 20, 0x0400);
    wr32(s0 + 36, 0x60000020U);

    // Section 1: .rdata (non-executable, holds import descriptor)
    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata\0\0", 8);
    wr32(s1 + 8, 0x1000);
    wr32(s1 + 12, 0x2000);
    wr32(s1 + 16, 0x1000);
    wr32(s1 + 20, 0x1400);
    wr32(s1 + 36, 0x40000040U);

    uint8_t *text = buf + 0x400;
    for (size_t i = 0; i < 4096; i++) {
        text[i] = (uint8_t)(codeSeed ^ (uint8_t)((i * 37U + 13U) & 0xFFU));
    }

    if (importDllName && importDllName[0]) {
        uint8_t *rdata = buf + 0x1400;
        // IMAGE_IMPORT_DESCRIPTOR at RVA 0x2000: Name RVA at offset +12 -> 0x2100
        wr32(rdata + 12, 0x2100);
        strlcpy((char *)(rdata + 0x100), importDllName, 64);
    }
    return data;
}

static void FinalizeMftRecord(uint8_t *rec, uint32_t recSize, uint16_t usn) {
    uint16_t usaOff = 48;
    uint16_t usaCnt = (uint16_t)(1 + recSize / 512);
    wr16(rec + 4, usaOff);
    wr16(rec + 6, usaCnt);
    wr16(rec + usaOff, usn);
    for (uint16_t i = 1; i < usaCnt; i++) {
        uint32_t end = (uint32_t)i * 512;
        rec[usaOff + i * 2] = rec[end - 2];
        rec[usaOff + i * 2 + 1] = rec[end - 1];
        wr16(rec + end - 2, usn);
    }
}

static void WriteMftRecord(uint8_t *mftBase, uint32_t recId, uint64_t parentId,
                           const char *name, BOOL isDir,
                           uint64_t dataStartLcn, uint64_t dataClusters, uint64_t dataSize) {
    const uint32_t recSize = 1024;
    uint8_t *rec = mftBase + (size_t)recId * recSize;
    memset(rec, 0, recSize);
    memcpy(rec, "FILE", 4);
    wr16(rec + 20, 56); // first attr offset
    wr16(rec + 22, isDir ? 0x03 : 0x01); // in-use (+ dir flag)
    wr32(rec + 28, recSize);
    wr32(rec + 44, recId);

    uint32_t off = 56;
    // $FILE_NAME (0x30) resident attribute
    size_t nlen = strlen(name);
    uint32_t fnBodyLen = (uint32_t)(66 + nlen * 2);
    uint32_t fnAttrLen = (uint32_t)((24 + fnBodyLen + 7U) & ~7U);
    wr32(rec + off + 0, 0x30);
    wr32(rec + off + 4, fnAttrLen);
    rec[off + 8] = 0; // resident
    wr32(rec + off + 16, fnBodyLen);
    wr16(rec + off + 20, 24);
    uint8_t *fn = rec + off + 24;
    wr64(fn + 0, parentId);
    wr64(fn + 48, dataSize);
    fn[64] = (uint8_t)nlen;
    fn[65] = 3; // WIN32+DOS namespace
    for (size_t i = 0; i < nlen; i++) {
        wr16(fn + 66 + i * 2, (uint16_t)(unsigned char)name[i]);
    }
    off += fnAttrLen;

    // Non-resident $DATA (0x80) attribute for files (and $MFT record 0)
    if (!isDir && dataClusters > 0) {
        uint8_t runs[16];
        size_t rpos = 0;
        runs[rpos++] = 0x22; // 2-byte len, 2-byte offset
        wr16(runs + rpos, (uint16_t)dataClusters); rpos += 2;
        wr16(runs + rpos, (uint16_t)dataStartLcn); rpos += 2;
        runs[rpos++] = 0x00;

        uint32_t attrLen = (uint32_t)((64 + rpos + 7U) & ~7U);
        wr32(rec + off + 0, 0x80);
        wr32(rec + off + 4, attrLen);
        rec[off + 8] = 1; // non-resident
        wr64(rec + off + 16, 0); // start VCN
        wr64(rec + off + 24, dataClusters - 1); // last VCN
        wr16(rec + off + 32, 64); // runlist offset
        wr64(rec + off + 40, dataClusters * 4096ULL); // alloc size
        wr64(rec + off + 48, dataSize); // real size
        wr64(rec + off + 56, dataSize); // init size
        memcpy(rec + off + 64, runs, rpos);
        off += attrLen;
    }

    wr32(rec + off, 0xFFFFFFFFU);
    wr32(rec + 24, off + 8);
    FinalizeMftRecord(rec, recSize, 0x0001);
}

static BOOL WriteSyntheticNTFSDisk(NSString *diskPath) {
    // 256 clusters * 4096 = 1 MiB NTFS partition starting at LBA 2048 (offset 1 MiB) -> total 2 MiB raw disk
    const uint64_t partLba = 2048;
    const uint64_t partOff = partLba * 512ULL;
    const uint32_t clusterBytes = 4096;
    const uint64_t totalSize = partOff + 256ULL * clusterBytes;
    NSMutableData *img = [NSMutableData dataWithLength:(NSUInteger)totalSize];
    uint8_t *base = (uint8_t *)img.mutableBytes;

    // MBR partition 0 -> NTFS (0x07)
    uint8_t *pe = base + 446;
    pe[4] = 0x07;
    wr32(pe + 8, (uint32_t)partLba);
    wr32(pe + 12, (uint32_t)(256U * (clusterBytes / 512U)));
    base[510] = 0x55;
    base[511] = 0xAA;

    // NTFS boot sector
    uint8_t *bs = base + partOff;
    memcpy(bs + 3, "NTFS    ", 8);
    wr16(bs + 11, 512);      // bytes per sector
    bs[13] = 8;              // sectors per cluster (4096B)
    wr64(bs + 40, 256ULL * 8ULL);
    wr64(bs + 48, 4);        // MFT starts at LCN 4 (4 clusters = 16 records)
    bs[64] = (uint8_t)(int8_t)-10; // 1024B MFT record
    bs[510] = 0x55;
    bs[511] = 0xAA;

    uint8_t *mft = base + partOff + 4ULL * clusterBytes;
    // Record 0: $MFT (4 clusters = 16KB at LCN 4)
    WriteMftRecord(mft, 0, 5, "$MFT", NO, 4, 4, 16 * 1024);
    // Record 5: root dir
    WriteMftRecord(mft, 5, 5, ".", YES, 0, 0, 0);
    // Record 10: C:\Apps
    WriteMftRecord(mft, 10, 5, "Apps", YES, 0, 0, 0);
    // Record 11: C:\Windows
    WriteMftRecord(mft, 11, 5, "Windows", YES, 0, 0, 0);
    // Record 12: C:\Windows\System32
    WriteMftRecord(mft, 12, 11, "System32", YES, 0, 0, 0);

    NSData *pe7zFM = BuildSyntheticPE64(0x11, "ntdll.dll", NO);
    NSData *pe7zDll = BuildSyntheticPE64(0x22, NULL, YES);
    NSData *peNtdll = BuildSyntheticPE64(0x33, NULL, YES);

    uint64_t lcn = 16;
    uint64_t c1 = (pe7zFM.length + clusterBytes - 1) / clusterBytes;
    memcpy(base + partOff + lcn * clusterBytes, pe7zFM.bytes, pe7zFM.length);
    WriteMftRecord(mft, 13, 10, "7zFM.exe", NO, lcn, c1, pe7zFM.length);
    lcn += c1;

    uint64_t c2 = (pe7zDll.length + clusterBytes - 1) / clusterBytes;
    memcpy(base + partOff + lcn * clusterBytes, pe7zDll.bytes, pe7zDll.length);
    WriteMftRecord(mft, 14, 10, "7z.dll", NO, lcn, c2, pe7zDll.length);
    lcn += c2;

    uint64_t c3 = (peNtdll.length + clusterBytes - 1) / clusterBytes;
    memcpy(base + partOff + lcn * clusterBytes, peNtdll.bytes, peNtdll.length);
    WriteMftRecord(mft, 15, 12, "ntdll.dll", NO, lcn, c3, peNtdll.length);

    return [img writeToFile:diskPath atomically:YES];
}

typedef struct {
    char     magic[8];
    uint32_t version;
    uint32_t count;
} TestHvPrioHdr;

typedef struct {
    uint64_t page_hash;
    uint8_t  tier;
    uint8_t  pad[7];
} TestHvPrioEntry;

#pragma mark - Mock Performance Monitor DataSource

// Mock the running guest snapshot, but send scope changes through VIMSession.
@interface VIMSession (LiveTierControlTest) <VIMPerformanceMonitorDataSource>
@property(nonatomic, readonly) NSInteger liveActiveMaxTier;
@property(nonatomic, readonly) NSString *liveTierScope;
@property(nonatomic, readonly) BOOL liveTier3Enabled;
@end

@interface MockLivePerfDataSource : VIMSession
@property(nonatomic, copy) NSDictionary<NSString *, id> *snapshot;
@property(nonatomic) NSInteger lastSetTier;
@property(nonatomic, copy) NSString *lastSetScope;
@property(nonatomic, copy) NSString *lastPromotedExe;
@property(nonatomic) BOOL lastPromotedAlways;
@property(nonatomic, copy) NSString *lastProcessTierExe;
@property(nonatomic) NSInteger lastProcessTier;
@property(nonatomic) NSUInteger liveReloadCount;
@end

@implementation MockLivePerfDataSource
- (NSDictionary<NSString *, id> *)performanceMonitorSnapshot { return self.snapshot ?: @{}; }
- (void)performanceMonitorQueryBlockStats:(void (^)(NSArray<NSDictionary *> *_Nullable))completion {
    if (completion) completion(nil);
}
- (BOOL)performanceMonitorSetLiveExecutionTier:(NSInteger)tier scope:(NSString *)scope {
    if (![super performanceMonitorSetLiveExecutionTier:tier scope:scope]) return NO;
    self.lastSetTier = self.liveActiveMaxTier;
    self.lastSetScope = self.liveTierScope;
    NSMutableDictionary *mut = [self.snapshot mutableCopy] ?: [NSMutableDictionary dictionary];
    mut[@"liveActiveMaxTier"] = @(self.liveActiveMaxTier);
    mut[@"liveTierScope"] = self.liveTierScope;
    mut[@"liveTier3Enabled"] = @(self.liveTier3Enabled);
    self.snapshot = mut;
    return YES;
}
- (void)performanceMonitorPromoteProcessToTier3:(NSString *)exeName persistAlways:(BOOL)persistAlways {
    self.lastPromotedExe = exeName;
    self.lastPromotedAlways = persistAlways;
}
- (void)performanceMonitorSetLiveTier:(NSInteger)tier forProcess:(NSString *)exeName {
    self.lastProcessTierExe = exeName;
    self.lastProcessTier = tier;
}
- (void)performanceMonitorReloadPriorityExecutablesLive {
    self.liveReloadCount++;
}
@end

static void CheckLiveControl(NSString *path, unsigned seq, int tier, BOOL all) {
    NSString *body = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    NSString *expected = [NSString stringWithFormat:@"seq=%u\nmax_tier=%d\ntier_scope=%@\nt3_enable=%d\n%@",
                          seq, tier, all ? @"all" : @"priority", tier == 3,
                          all && tier == 3 ? @"force_t3=1\n" : @""];
    CHECK([body isEqualToString:expected], "Session control mismatch. Got %@ expected %@", body, expected);
    NSString *trace = [body stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
    printf("T16 Performance Monitor -> VIMSession -> %s\n",
           [trace stringByReplacingOccurrencesOfString:@"\n" withString:@" "].UTF8String ?: "(missing)");
}

static NSURL *CreateWindowsVMFixture(NSURL *root, NSString *name) {
    NSString *ident = NSUUID.UUID.UUIDString;
    NSURL *pkg = [root URLByAppendingPathComponent:[name stringByAppendingString:@".vintelmac"]];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *sub in @[@"Disks", @"State", @"Logs"]) {
        [fm createDirectoryAtURL:[pkg URLByAppendingPathComponent:sub] withIntermediateDirectories:YES attributes:nil error:nil];
    }
    [@"raw-stub" writeToURL:[pkg URLByAppendingPathComponent:@"Disks/System.img"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil];
    // Omit Tier3HotProcessPromptsEnabled to verify default YES!
    NSDictionary *cfg = @{
        @"FormatVersion": @1,
        @"Identifier": ident,
        @"Guest": @"win10",
        @"CPUCount": @4,
        @"MemoryMiB": @4096,
        @"Disk": @"Disks/System.img",
        @"DiskFormat": @"raw",
        @"DiskBus": @"ahci",
        @"FirmwareSource": @"ovmf",
        @"InstallState": @"installed",
    };
    [cfg writeToURL:[pkg URLByAppendingPathComponent:@"Machine.plist"] atomically:YES];
    return pkg;
}

@interface VIMSession (PriorityProbe)
- (void)promoteRunningProcessToTier3:(NSString *)name persistAlways:(BOOL)always
                         completion:(void (^)(BOOL, NSDictionary *))completion;
@end

static void CheckPriorityEdits(NSURL *root, BOOL running) {
    NSURL *url = CreateWindowsVMFixture(root, running ? @"Priority-Running" : @"Priority-Stopped");
    NSURL *plist = [url URLByAppendingPathComponent:@"Machine.plist"];
    NSMutableDictionary *legacy = [NSMutableDictionary dictionaryWithContentsOfURL:plist];
    legacy[@"autoTier3AOTOnIdleAC"] = @NO;
    CHECK([legacy writeToURL:plist atomically:YES], "Cannot prepare legacy settings");
    VIMMachine *a = [VIMMachine loadURL:url error:nil];
    CHECK([a.editableConfiguration[@"AutoTier3AOTOnIdleAC"] isEqual:@NO], "Legacy checkbox state lost");
    VIMMachine *b = [VIMMachine loadURL:url error:nil];
    NSError *error = nil;
    int fd = -1;
    if (running) {
        NSURL *lock = [url URLByAppendingPathComponent:@"State/Session.lock"];
        fd = open(lock.fileSystemRepresentation, O_RDWR | O_CREAT, 0600);
        CHECK(fd >= 0 && !flock(fd, LOCK_EX | LOCK_NB), "Cannot lock fixture");
    }
    NSArray *defaults = @[@{@"Name":@"first.exe", @"Metadata":@"keep"}, @{@"Name":@"second.exe"}];
    VIMCollectionEdit promote = VIMPriorityEdit(defaults, defaults[0], @{@"Level":@"tier3"});
    CHECK([a saveCollectionEdit:VIMPriorityEdit(defaults, defaults[1], @{@"Enabled":@YES}) error:&error] &&
          [b saveCollectionEdit:promote error:&error], "Concurrent priority edits failed: %@", error);
    NSArray *priority = b.editableConfiguration[@"PriorityExecutables"];
    CHECK([priority[0][@"Level"] isEqual:@"tier3"] && [priority[0][@"Metadata"] isEqual:@"keep"] &&
          !priority[0][@"Enabled"] && [priority[1][@"Enabled"] isEqual:@YES], "Lost implicit values or metadata");
    CHECK(![a saveCollectionEdit:VIMRestorePriorityDefaults(defaults, defaults) error:&error] &&
          ![a saveCollectionEdit:VIMPriorityEdit(defaults, defaults[0], nil) error:&error] &&
          ![a saveCollectionEdit:VIMPriorityEdit(defaults, nil, @{@"Name":@"FIRST.EXE"}) error:&error] &&
          [error.userInfo[@"Reason"] isEqual:@"Conflict"], "Stale or duplicate priority edit accepted");
    VIMSession *session = [[VIMSession alloc] initWithWindow:nil];
    [session setValue:b forKey:@"machine"];
    __block BOOL rejected = NO;
    [session promoteRunningProcessToTier3:@"bad,name.exe" persistAlways:YES completion:^(BOOL ok, NSDictionary *details) {
        rejected = !ok && details[@"error"] != nil;
    }];
    CHECK(rejected && ![[session valueForKey:@"sessionTier3BoostedExes"] containsObject:@"bad,name.exe"],
          "Failed save must not promote a live process");
    CHECK([a saveCollectionEdit:VIMPriorityEdit(defaults, priority[1], nil) error:&error] &&
          [b saveCollectionEdit:VIMPriorityEdit(defaults, nil, @{@"Name":@"new.exe"}) error:&error],
          "Failed to remove or add a priority row");
    if (running) {
        CHECK(![VIMMachine loadURL:url error:nil].configuration[@"PriorityExecutables"], "Changed launch snapshot");
        close(fd);
        CHECK([b applyPendingChanges:&error], "Cannot publish priority edits: %@", error);
    }
    NSArray *final = [VIMMachine loadURL:url error:nil].configuration[@"PriorityExecutables"];
    CHECK(final.count == 2 && [final[0] isEqual:priority[0]] && [final[1][@"Name"] isEqual:@"new.exe"],
          "Independent updates did not survive publication");
    CHECK([b saveCollectionEdit:VIMRestorePriorityDefaults(defaults, final) error:&error] &&
          [b.editableConfiguration[@"PriorityExecutables"] isEqual:defaults], "Restore priority defaults failed");
}

int main(void) { @autoreleasepool {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];

    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"vim-live-t3-test-%@", NSUUID.UUID.UUIDString]];
    NSURL *rootURL = [NSURL fileURLWithPath:tmpRoot isDirectory:YES];
    [NSFileManager.defaultManager createDirectoryAtURL:rootURL withIntermediateDirectories:YES attributes:nil error:nil];

    @try {
        // ====================================================================
        // 1. Tier3HotProcessPromptsEnabled default YES & Machine.plist round-trip
        // ====================================================================
        NSURL *vmURL = CreateWindowsVMFixture(rootURL, @"Win10-LiveT3");
        NSError *err = nil;
        VIMMachine *machine = [VIMMachine loadURL:vmURL error:&err];
        CHECK(machine != nil && err == nil, "Load VM fixture failed: %@", err);
        CHECK(machine.tier3HotProcessPromptsEnabled == YES,
              "Missing Tier3HotProcessPromptsEnabled must default to YES");

        CHECK([machine saveSettings:@{@"Tier3HotProcessPromptsEnabled": @NO} error:&err] && err == nil,
              "Save Tier3HotProcessPromptsEnabled=NO failed: %@", err);
        CHECK(machine.tier3HotProcessPromptsEnabled == NO, "In-memory prompt setting must be NO");
        VIMMachine *reloaded = [VIMMachine loadURL:vmURL error:&err];
        CHECK(reloaded != nil && reloaded.tier3HotProcessPromptsEnabled == NO &&
              [reloaded.configuration[@"Tier3HotProcessPromptsEnabled"] isEqual:@NO],
              "Reloaded Machine.plist must persist Tier3HotProcessPromptsEnabled=@NO");

        CHECK([reloaded saveSettings:@{@"tier3HotProcessPromptsEnabled": @YES} error:&err] && err == nil,
              "camelCase alias tier3HotProcessPromptsEnabled must save: %@", err);
        reloaded = [VIMMachine loadURL:vmURL error:&err];
        CHECK(reloaded != nil && reloaded.tier3HotProcessPromptsEnabled == YES &&
              [reloaded.configuration[@"Tier3HotProcessPromptsEnabled"] isEqual:@YES] &&
              reloaded.configuration[@"tier3HotProcessPromptsEnabled"] == nil,
              "camelCase alias must canonicalize to Tier3HotProcessPromptsEnabled");

        CHECK(![reloaded saveSettings:@{@"Tier3HotProcessPromptsEnabled": @2} error:&err],
              "Non-boolean Tier3HotProcessPromptsEnabled must be rejected");

        CheckPriorityEdits(rootURL, NO);
        CheckPriorityEdits(rootURL, YES);
        NSDictionary *aliases = @{@"autoTier3AOTOnIdleAC":@"AutoTier3AOTOnIdleAC",
                                  @"tier3HotProcessPromptsEnabled":@"Tier3HotProcessPromptsEnabled"};
        for (NSString *alias in aliases) {
            NSString *canonical = aliases[alias];
            NSDictionary *both = @{alias:@YES, canonical:@NO};
            CHECK([reloaded saveSettings:both error:nil] && [reloaded.configuration[canonical] isEqual:@NO] &&
                  !reloaded.configuration[alias], "Canonical Tier-3 value must win for %@", alias);
            CHECK([reloaded saveSettings:@{alias:@YES} error:nil] &&
                  [reloaded.configuration[canonical] isEqual:@YES], "Tier-3 alias failed for %@", alias);
        }
        err = nil;

        // PriorityExecutables "tier3" level validation & persistence
        NSArray *prioTier3 = @[
            @{@"Name": @"7zFM.exe", @"Enabled": @YES, @"Level": @"tier3"},
            @{@"Name": @"ffmpeg.exe", @"Enabled": @YES, @"Level": @"max"},
            @{@"Name": @"chrome.exe", @"Enabled": @YES, @"Level": @"high"},
        ];
        CHECK([VIMPerformanceMonitorController validatePriorityExecutables:prioTier3],
              "validatePriorityExecutables must accept 'tier3' level");
        NSString *envStr = [VIMPerformanceMonitorController environmentStringForPriorityExecutables:prioTier3];
        CHECK([envStr isEqualToString:@"7zFM.exe:tier3,ffmpeg.exe:max,chrome.exe:high"],
              "environmentStringForPriorityExecutables must preserve tier3/max/high (got %@)", envStr);
        err = nil;
        CHECK([reloaded saveSettings:@{@"PriorityExecutables": prioTier3} error:&err] && err == nil,
              "Machine.plist must accept PriorityExecutables with Level='tier3': %@", err);
        reloaded = [VIMMachine loadURL:vmURL error:&err];
        CHECK([reloaded.configuration[@"PriorityExecutables"][0][@"Level"] isEqualToString:@"tier3"],
              "Reloaded PriorityExecutables must preserve Level='tier3'");

        // ====================================================================
        // 2. Hot-Process Detector State Machine
        // ====================================================================
        VIMHotProcessDetector *det = [[VIMHotProcessDetector alloc] init];
        NSSet *emptySet = [NSSet set];

        // 2a. System noise denylist rejected even at 180% CPU for 5 samples
        NSArray *sysNoise = @[
            @{@"name": @"svchost.exe", @"cpu_percent": @180.0},
            @{@"name": @"MsMpEng.exe", @"cpu_percent": @120.0},
            @{@"name": @"dwm.exe", @"cpu_percent": @90.0},
            @{@"name": @"explorer.exe", @"cpu_percent": @85.0},
            @{@"name": @"System", @"cpu_percent": @99.0},
            @{@"name": @"vmtoolsd.exe", @"cpu_percent": @70.0},
            @{@"name": @"Taskmgr.exe", @"cpu_percent": @60.0},
        ];
        for (int i = 0; i < 5; i++) {
            NSDictionary *cand = [det evaluateProcesses:sysNoise atTimestamp:100.0 + i * 2.0
                                            boostedExes:emptySet ignoredExes:emptySet
                                         promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO];
            CHECK(cand == nil, "System noise process must NEVER trigger Tier-3 suggestion (sample %d)", i);
        }

        // 2b. < 35% CPU rejected even for 5 samples
        NSArray *belowThresh = @[@{@"name": @"7zFM.exe", @"cpu_percent": @34.9}];
        for (int i = 0; i < 5; i++) {
            NSDictionary *cand = [det evaluateProcesses:belowThresh atTimestamp:200.0 + i * 2.0
                                            boostedExes:emptySet ignoredExes:emptySet
                                         promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO];
            CHECK(cand == nil, "CPU < 35%% must NOT trigger (sample %d)", i);
        }

        // 2c. < 3 consecutive samples rejected; dip resets streak; 3rd consecutive triggers ONCE
        NSArray *hot7z = @[@{@"name": @"7zFM.exe", @"cpu_percent": @142.0}];
        NSArray *cool7z = @[@{@"name": @"7zFM.exe", @"cpu_percent": @10.0}];
        CHECK([det evaluateProcesses:hot7z atTimestamp:300.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil, "Sample 1 must not trigger");
        CHECK([det evaluateProcesses:hot7z atTimestamp:302.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil, "Sample 2 must not trigger");
        CHECK([det evaluateProcesses:cool7z atTimestamp:304.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil, "Cool sample resets streak");
        CHECK([det evaluateProcesses:hot7z atTimestamp:306.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil, "Post-reset sample 1 must not trigger");
        CHECK([det evaluateProcesses:hot7z atTimestamp:308.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil, "Post-reset sample 2 must not trigger");
        NSDictionary *fired = [det evaluateProcesses:hot7z atTimestamp:310.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO];
        CHECK(fired != nil && [fired[@"name"] isEqualToString:@"7zFM.exe"] && fabs([fired[@"cpu_percent"] doubleValue] - 142.0) < 0.01,
              "3rd consecutive >=35%% sample must trigger 7zFM.exe (got %@)", fired);

        // Must NOT trigger the same process a second time even after cooldown
        for (int i = 0; i < 4; i++) {
            CHECK([det evaluateProcesses:hot7z atTimestamp:500.0 + i * 2.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil,
                  "Already-prompted process must never re-trigger in same session");
        }

        // 2d. Global 60s cooldown enforced for another hot app, then fires after 60s
        NSArray *hotBlender = @[@{@"name": @"blender.exe", @"cpu_percent": @210.0}];
        for (int i = 0; i < 4; i++) {
            CHECK([det evaluateProcesses:hotBlender atTimestamp:330.0 + i * 2.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil,
                  "Global 60s cooldown must suppress second app at t+20..26s");
        }
        NSDictionary *fired2 = [det evaluateProcesses:hotBlender atTimestamp:372.0 boostedExes:emptySet ignoredExes:emptySet promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO];
        CHECK(fired2 != nil && [fired2[@"name"] isEqualToString:@"blender.exe"],
              "Second hot app must trigger once 60s global cooldown expires (got %@)", fired2);

        // 2e. Already boosted / ignored / prompts disabled / LLVM unavailable / bubble visible rejected
        [det reset];
        NSArray *hotSF = @[@{@"name": @"stockfish.exe", @"cpu_percent": @400.0}];
        for (int i = 0; i < 4; i++) {
            CHECK([det evaluateProcesses:hotSF atTimestamp:600.0 + i * 2.0
                             boostedExes:[NSSet setWithObject:@"stockfish.exe"] ignoredExes:emptySet
                          promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil,
                  "Already boosted exe must never trigger");
            CHECK([det evaluateProcesses:hotSF atTimestamp:620.0 + i * 2.0
                             boostedExes:emptySet ignoredExes:[NSSet setWithObject:@"stockfish.exe"]
                          promptsEnabled:YES llvmAvailable:YES bubbleVisible:NO] == nil,
                  "Ignored exe must never trigger");
            CHECK([det evaluateProcesses:hotSF atTimestamp:640.0 + i * 2.0
                             boostedExes:emptySet ignoredExes:emptySet
                          promptsEnabled:NO llvmAvailable:YES bubbleVisible:NO] == nil,
                  "Disabled prompts must never trigger");
            CHECK([det evaluateProcesses:hotSF atTimestamp:660.0 + i * 2.0
                             boostedExes:emptySet ignoredExes:emptySet
                          promptsEnabled:YES llvmAvailable:NO bubbleVisible:NO] == nil,
                  "Unavailable LLVM must never trigger");
            CHECK([det evaluateProcesses:hotSF atTimestamp:680.0 + i * 2.0
                             boostedExes:emptySet ignoredExes:emptySet
                          promptsEnabled:YES llvmAvailable:YES bubbleVisible:YES] == nil,
                  "Visible bubble must prevent concurrent trigger");
        }

        // ====================================================================
        // 3. VIMTier3SuggestionPopover Non-Activating Anchor & Callbacks
        // ====================================================================
        NSWindow *hostWin = [[NSWindow alloc] initWithContentRect:NSMakeRect(200, 200, 720, 480)
                                                        styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                                          backing:NSBackingStoreBuffered
                                                            defer:NO];
        hostWin.releasedWhenClosed = NO;
        NSButton *mockGauge = [NSButton buttonWithTitle:@"Perf" target:nil action:nil];
        mockGauge.frame = NSMakeRect(500, 444, 32, 24);
        NSTextField *guestInput = [[NSTextField alloc] initWithFrame:NSMakeRect(20, 20, 200, 24)];
        [hostWin.contentView addSubview:mockGauge];
        [hostWin.contentView addSubview:guestInput];
        [hostWin orderFront:nil];
        [hostWin makeFirstResponder:guestInput];

        VIMTier3SuggestionPopover *popover = [[VIMTier3SuggestionPopover alloc] init];
        popover.autoDismissInterval = 30.0;
        __block NSString *boostedExe = nil;
        __block NSString *alwaysExe = nil;
        __block NSString *ignoredExe = nil;
        popover.onBoostNow = ^(NSString *exe) { boostedExe = exe; };
        popover.onBoostAlways = ^(NSString *exe) { alwaysExe = exe; };
        popover.onIgnore = ^(NSString *exe) { ignoredExe = exe; };

        NSResponder *responderBefore = hostWin.firstResponder;
        [popover showRelativeToAnchorView:mockGauge processName:@"7zFM.exe" cpuPercent:142.0];
        CHECK(popover.isShown == YES, "Popover must report isShown=YES");
        CHECK(popover.panel != nil, "Popover panel must exist");
        CHECK((popover.panel.styleMask & NSWindowStyleMaskNonactivatingPanel) != 0,
              "Popover panel MUST have NSWindowStyleMaskNonactivatingPanel");
        CHECK(popover.panel.becomesKeyOnlyIfNeeded == YES,
              "Popover panel MUST have becomesKeyOnlyIfNeeded=YES");
        CHECK(popover.panel.canBecomeKeyWindow == NO,
              "Popover panel MUST NOT be able to become key window");
        CHECK(popover.panel.isKeyWindow == NO,
              "Popover panel MUST NOT steal key window status");
        CHECK(popover.panel.parentWindow == hostWin,
              "Popover panel must be attached as child window of parent VM window");
        CHECK(hostWin.firstResponder == responderBefore,
              "Popover presentation must NOT disturb parent window firstResponder");

        NSRect anchorScreen = [hostWin convertRectToScreen:[mockGauge convertRect:mockGauge.bounds toView:nil]];
        CHECK(NSMaxY(popover.panel.frame) <= NSMinY(anchorScreen) + 0.5,
              "Popover must anchor directly below the toolbar icon");
        CHECK(fabs(popover.arrowTipScreenPoint.x - NSMidX(anchorScreen)) <= 1.5,
              "Popover upward pointer tip must align to center of toolbar icon (tip=%.1f mid=%.1f)",
              popover.arrowTipScreenPoint.x, NSMidX(anchorScreen));

        [popover.boostNowButton performClick:nil];
        CHECK([boostedExe isEqualToString:@"7zFM.exe"] && popover.panel.isKeyWindow == NO,
              "Boost Now button must fire callback without stealing key window");
        [popover showRelativeToAnchorView:mockGauge processName:@"7zFM.exe" cpuPercent:142.0];
        [popover.alwaysButton performClick:nil];
        CHECK([alwaysExe isEqualToString:@"7zFM.exe"] && popover.panel.isKeyWindow == NO,
              "Always button must fire callback without stealing key window");
        [popover showRelativeToAnchorView:mockGauge processName:@"7zFM.exe" cpuPercent:142.0];
        [popover.ignoreButton performClick:nil];
        CHECK([ignoredExe isEqualToString:@"7zFM.exe"] && popover.isShown == NO,
              "Ignore button must fire callback and dismiss popover");
        [popover dismissAnimated:NO];
        [hostWin close];

        // ====================================================================
        // 4. hvdbt-ctl Atomic Writer + .status JSON Parser Round-Trip
        // ====================================================================
        NSString *ctlPath = [tmpRoot stringByAppendingPathComponent:@"hvdbt-ctl"];
        err = nil;
        CHECK([VIMLiveHVDBTControl writeControlFileAtPath:ctlPath
                                                      seq:7
                                                  maxTier:2
                                                    scope:@"priority"
                                                 t3Enable:NO
                                           prioReloadPath:@"/tmp/test-prio.bin"
                                                    error:&err] && err == nil,
              "Atomic hvdbt-ctl write failed: %@", err);
        NSString *ctlBody = [NSString stringWithContentsOfFile:ctlPath encoding:NSUTF8StringEncoding error:nil];
        NSString *expectedCtl = @"seq=7\nmax_tier=2\ntier_scope=priority\nt3_enable=0\nprio_reload=/tmp/test-prio.bin\n";
        CHECK([ctlBody isEqualToString:expectedCtl],
              "hvdbt-ctl wire format mismatch:\nGot:\n%@\nExpected:\n%@", ctlBody, expectedCtl);

        NSDictionary *mockStatus = @{
            @"seq": @7,
            @"active_max_tier": @3,
            @"tier_scope": @"priority",
            @"t3_enable": @1,
            @"anchors_total": @42,
            @"anchors_t1": @0,
            @"anchors_t2": @39,
            @"anchors_t3": @3,
            @"t3_queue_depth": @0,
            @"t3_compiled_live": @3,
            @"t3_hotpatched_live": @3,
            @"t3_errors": @0,
            @"t3_busy": @0,
            @"t2_promotions_total": @128,
            @"t2_hot_recent": @14,
            @"prio_pages_loaded": @59413,
            @"prio_tier3_pages": @1240,
            @"hot_pages": @[
                @{@"ph": @"0x000000000000aaaa", @"t1": @1, @"t2": @2, @"t3": @1, @"pinned": @1, @"active_tier": @3, @"aot_hits": @4200, @"opts": @[@"Tier-3 LLVM", @"Inline-PIC", @"YMM-Cache"]},
                @{@"ph": @"bbbb", @"t1": @0, @"t2": @1, @"t3": @0, @"pinned": @0, @"active_tier": @2, @"aot_hits": @620, @"opts": @[@"T2-Loop", @"x87-Res"]},
                @{@"ph": @"0x000000000000cccc", @"t1": @5, @"t2": @5, @"t3": @0, @"pinned": @0, @"active_tier": @2, @"aot_hits": @99999, @"opts": @[@"OS-Shared"]},
            ],
        };
        NSData *stData = [NSJSONSerialization dataWithJSONObject:mockStatus options:0 error:nil];
        CHECK([stData writeToFile:[ctlPath stringByAppendingString:@".status"] atomically:YES],
              "Write mock hvdbt-ctl.status");
        NSDictionary *parsedStatus = [VIMLiveHVDBTControl readStatusFileForControlPath:ctlPath];
        CHECK(parsedStatus != nil &&
              [parsedStatus[@"seq"] unsignedLongLongValue] == 7 &&
              [parsedStatus[@"anchors_t3"] unsignedLongLongValue] == 3 &&
              [parsedStatus[@"t3_hotpatched_live"] unsignedLongLongValue] == 3 &&
              [(NSArray *)parsedStatus[@"hot_pages"] count] == 3,
              "readStatusFileForControlPath round-trip failed: %@", parsedStatus);

        // ====================================================================
        // 5. inspectAOTPageHistogramAtPath & Zero-System32-Double-Count Attribution
        // ====================================================================
        NSString *aotPath = [vmURL.path stringByAppendingPathComponent:@"State/win10-hvdbt.aot"];
        const uint64_t ownHashA = 0xAAAAULL;
        const uint64_t ownHashB = 0xBBBBULL;
        const uint64_t sysHashShared = 0xCCCCULL;
        const SyntheticRecSpec histSpecs[] = {
            // ownHashA: 2 T3, 1 Pinned, 2 T2, 3 T1 = 8 blocks
            { .page_hash = ownHashA, .priority = 4, .code_words = 10, .has_t2_meta = 0 },
            { .page_hash = ownHashA, .priority = 4, .code_words = 12, .has_t2_meta = 1 },
            { .page_hash = ownHashA, .priority = 3, .code_words = 9,  .has_t2_meta = 0 },
            { .page_hash = ownHashA, .priority = 2, .code_words = 8,  .has_t2_meta = 1 },
            { .page_hash = ownHashA, .priority = 2, .code_words = 8,  .has_t2_meta = 0 },
            { .page_hash = ownHashA, .priority = 1, .code_words = 6,  .has_t2_meta = 0 },
            { .page_hash = ownHashA, .priority = 1, .code_words = 6,  .has_t2_meta = 0 },
            { .page_hash = ownHashA, .priority = 1, .code_words = 6,  .has_t2_meta = 0 },
            // ownHashB: 1 T3, 1 T2 = 2 blocks
            { .page_hash = ownHashB, .priority = 4, .code_words = 11, .has_t2_meta = 0 },
            { .page_hash = ownHashB, .priority = 2, .code_words = 7,  .has_t2_meta = 0 },
            // sysHashShared (ntdll.dll): 2 T2, 3 T1 = 5 shared blocks (MUST NOT pollute own total!)
            { .page_hash = sysHashShared, .priority = 2, .code_words = 8, .has_t2_meta = 0 },
            { .page_hash = sysHashShared, .priority = 2, .code_words = 8, .has_t2_meta = 0 },
            { .page_hash = sysHashShared, .priority = 1, .code_words = 6, .has_t2_meta = 0 },
            { .page_hash = sysHashShared, .priority = 1, .code_words = 6, .has_t2_meta = 0 },
            { .page_hash = sysHashShared, .priority = 1, .code_words = 6, .has_t2_meta = 0 },
        };
        CHECK(WriteSyntheticAOT(aotPath, histSpecs, sizeof(histSpecs) / sizeof(histSpecs[0])),
              "Write synthetic HVDBTAOT v2 histogram fixture");

        NSDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *hist =
            [VIMAOTOptimizerController inspectAOTPageHistogramAtPath:aotPath];
        CHECK(hist.count == 3, "Histogram must contain 3 distinct page hashes (got %lu)", (unsigned long)hist.count);
        CHECK([hist[@(ownHashA)][@"t1"] unsignedIntValue] == 3 &&
              [hist[@(ownHashA)][@"t2"] unsignedIntValue] == 2 &&
              [hist[@(ownHashA)][@"pinned"] unsignedIntValue] == 1 &&
              [hist[@(ownHashA)][@"t3"] unsignedIntValue] == 2,
              "ownHashA histogram mismatch: %@", hist[@(ownHashA)]);

        NSDictionary *attr = [VIMLiveHVDBTControl attributeProcessStatsForOwnHashes:[NSSet setWithObjects:@(ownHashA), @(ownHashB), nil]
                                                                          sysHashes:[NSSet setWithObject:@(sysHashShared)]
                                                                         ownModules:@[@"7zFM.exe", @"7z.dll"]
                                                                       aotHistogram:hist
                                                                         liveStatus:parsedStatus];
        CHECK([attr[@"aot_total"] unsignedLongLongValue] == 10 &&
              [attr[@"aot_t1"] unsignedLongLongValue] == 3 &&
              [attr[@"aot_t2"] unsignedLongLongValue] == 3 &&
              [attr[@"aot_pinned"] unsignedLongLongValue] == 1 &&
              [attr[@"aot_t3"] unsignedLongLongValue] == 3,
              "Own AOT breakdown must be exact with ZERO System32 double-counting: %@", attr);
        CHECK([attr[@"sys_aot_total"] unsignedLongLongValue] == 5,
              "Shared System DLL AOT must be tracked separately as 5 (got %@)", attr[@"sys_aot_total"]);
        CHECK([attr[@"live_aot_hits"] unsignedLongLongValue] == 4820,
              "live_aot_hits must intersect strictly ownHashes (4200+620=4820, got %@)", attr[@"live_aot_hits"]);
        NSArray *opts = attr[@"optimizations"];
        CHECK([opts containsObject:@"Tier-3 LLVM"] &&
              [opts containsObject:@"Inline-PIC"] &&
              [opts containsObject:@"YMM-Cache"] &&
              [opts containsObject:@"x87-Res"] &&
              [opts containsObject:@"AOT-Pin"] &&
              ![opts containsObject:@"OS-Shared"],
              "Optimizations must include own hot_pages opts and exclude System32-only opts: %@", opts);

        // ====================================================================
        // 6. VIMGuestDiskExtractProcessPageHashes + CAP_T1(4)/CAP_T2(5)/LIVE_T3(3)
        // ====================================================================
        NSString *ntfsDisk = [tmpRoot stringByAppendingPathComponent:@"synthetic-ntfs.raw"];
        CHECK(WriteSyntheticNTFSDisk(ntfsDisk), "Write synthetic NTFS disk image");

        uint64_t *ownH = NULL, *sysH = NULL;
        size_t ownN = 0, sysN = 0, modN = 0;
        char **mods = NULL;
        int prc = VIMGuestDiskExtractProcessPageHashes(ntfsDisk.fileSystemRepresentation,
                                                       "7zFM.exe",
                                                       &ownH, &ownN,
                                                       &sysH, &sysN,
                                                       &mods, &modN);
        CHECK(prc == 0 && ownN == 2 && sysN == 1 && modN == 2,
              "Process page hash split must find 2 own pages (7zFM.exe+7z.dll) and 1 disjoint sys page (ntdll.dll), got rc=%d own=%zu sys=%zu mods=%zu",
              prc, ownN, sysN, modN);
        if (ownN == 2 && sysN == 1) {
            CHECK(sysH[0] != ownH[0] && sysH[0] != ownH[1],
                  "sysHashes must be strictly disjoint from ownHashes");
        }

        // Verify CAP_T1 (4) applies ONLY to ownHashes (7zFM.exe + 7z.dll) and NEVER propagates to ntdll.dll!
        NSString *capT1Bin = [tmpRoot stringByAppendingPathComponent:@"cap-t1.bin"];
        const char *t1Names[1] = { "7zFM.exe" };
        const uint8_t t1Tiers[1] = { [VIMLiveHVDBTControl hvprioTierForLiveOverrideTier:1] };
        CHECK(t1Tiers[0] == 4, "Live override tier 1 must map to HVPRIO CAP_T1 (4)");
        size_t m1 = 0, p1 = 0;
        CHECK(VIMGuestDiskExtractPriorityPageHashes(ntfsDisk.fileSystemRepresentation, t1Names, t1Tiers, 1,
                                                    capT1Bin.fileSystemRepresentation, &m1, &p1) == 0 && p1 == 2,
              "CAP_T1 (4) must emit ONLY 2 own pages (excluding ntdll.dll), got matched=%zu pages=%zu", m1, p1);
        NSData *capT1Data = [NSData dataWithContentsOfFile:capT1Bin];
        if (capT1Data.length >= sizeof(TestHvPrioHdr) + 2 * sizeof(TestHvPrioEntry)) {
            const TestHvPrioEntry *ents = (const TestHvPrioEntry *)((const uint8_t *)capT1Data.bytes + sizeof(TestHvPrioHdr));
            CHECK(ents[0].tier == 4 && ents[1].tier == 4,
                  "CAP_T1 HVPRIO01 entries must carry tier == 4 (got %u, %u)", ents[0].tier, ents[1].tier);
        }

        // Verify CAP_T2 (5) applies ONLY to ownHashes (excluding ntdll.dll)
        NSString *capT2Bin = [tmpRoot stringByAppendingPathComponent:@"cap-t2.bin"];
        const uint8_t t2Tiers[1] = { [VIMLiveHVDBTControl hvprioTierForLiveOverrideTier:2] };
        CHECK(t2Tiers[0] == 5, "Live override tier 2 must map to HVPRIO CAP_T2 (5)");
        size_t m2 = 0, p2 = 0;
        CHECK(VIMGuestDiskExtractPriorityPageHashes(ntfsDisk.fileSystemRepresentation, t1Names, t2Tiers, 1,
                                                    capT2Bin.fileSystemRepresentation, &m2, &p2) == 0 && p2 == 2,
              "CAP_T2 (5) must emit ONLY 2 own pages (excluding ntdll.dll), got matched=%zu pages=%zu", m2, p2);
        NSData *capT2Data = [NSData dataWithContentsOfFile:capT2Bin];
        if (capT2Data.length >= sizeof(TestHvPrioHdr) + 2 * sizeof(TestHvPrioEntry)) {
            const TestHvPrioEntry *ents = (const TestHvPrioEntry *)((const uint8_t *)capT2Data.bytes + sizeof(TestHvPrioHdr));
            CHECK(ents[0].tier == 5 && ents[1].tier == 5,
                  "CAP_T2 HVPRIO01 entries must carry tier == 5 (got %u, %u)", ents[0].tier, ents[1].tier);
        }

        // Verify LIVE_T3 (3) marks 7zFM.exe + 7z.dll with tier == 3 and does NOT poison ntdll.dll into HVPRIO01
        NSString *liveT3Bin = [tmpRoot stringByAppendingPathComponent:@"live-t3.bin"];
        const uint8_t t3Tiers[1] = { [VIMLiveHVDBTControl hvprioTierForLiveOverrideTier:3] };
        CHECK(t3Tiers[0] == 3, "Live override tier 3 must map to HVPRIO LIVE_T3 (3)");
        size_t m3 = 0, p3 = 0;
        CHECK(VIMGuestDiskExtractPriorityPageHashes(ntfsDisk.fileSystemRepresentation, t1Names, t3Tiers, 1,
                                                    liveT3Bin.fileSystemRepresentation, &m3, &p3) == 0 && p3 == 2,
              "LIVE_T3 (3) must emit ONLY 2 own pages (excluding System32/ntdll.dll), got matched=%zu pages=%zu", m3, p3);
        NSData *liveT3Data = [NSData dataWithContentsOfFile:liveT3Bin];
        if (liveT3Data.length >= sizeof(TestHvPrioHdr) + 2 * sizeof(TestHvPrioEntry)) {
            const TestHvPrioEntry *ents = (const TestHvPrioEntry *)((const uint8_t *)liveT3Data.bytes + sizeof(TestHvPrioHdr));
            int cntT3 = 0, cntT2 = 0;
            for (int i = 0; i < 2; i++) {
                if (ents[i].tier == 3) cntT3++;
                else if (ents[i].tier == 2) cntT2++;
            }
            CHECK(cntT3 == 2 && cntT2 == 0,
                  "LIVE_T3 HVPRIO01 must have 2 tier-3 app pages + 0 tier-2 sys pages (got t3=%d t2=%d)", cntT3, cntT2);
        }
        VIMGuestFreeProcessPageHashes(ownH, sysH, mods, modN);

        // ====================================================================
        // 7. VIMProcessHeatmapView Squarified Treemap & 3-Tier Drop-Zone Layout
        // ====================================================================
        NSRect tb = NSMakeRect(10.0, 20.0, 600.0, 300.0);
        // Empty
        CHECK([VIMProcessHeatmapView computeTreemapRectsForWeights:@[] inBounds:tb].count == 0,
              "Empty weights must return empty rects");
        // Single item
        NSArray<NSValue *> *single = [VIMProcessHeatmapView computeTreemapRectsForWeights:@[@42.0] inBounds:tb];
        CHECK(single.count == 1 && NSEqualRects(single[0].rectValue, tb),
              "Single weight must fill entire bounds");
        // 20 varied weights (descending)
        NSMutableArray<NSNumber *> *w20 = [NSMutableArray array];
        for (int i = 0; i < 20; i++) [w20 addObject:@(200.0 - i * 8.5)];
        NSArray<NSValue *> *r20 = [VIMProcessHeatmapView computeTreemapRectsForWeights:w20 inBounds:tb];
        CHECK(r20.count == 20, "20 weights must produce 20 rects");
        double areaSum = 0.0;
        double prevArea = INFINITY;
        BOOL allInBounds = YES, noOverlap = YES, descOrder = YES;
        for (NSUInteger i = 0; i < r20.count; i++) {
            NSRect ri = r20[i].rectValue;
            double ai = NSWidth(ri) * NSHeight(ri);
            areaSum += ai;
            if (ai > prevArea + 1e-2) descOrder = NO;
            prevArea = ai;
            if (NSMinX(ri) < NSMinX(tb) - 1e-3 || NSMinY(ri) < NSMinY(tb) - 1e-3 ||
                NSMaxX(ri) > NSMaxX(tb) + 1e-3 || NSMaxY(ri) > NSMaxY(tb) + 1e-3) {
                allInBounds = NO;
            }
            for (NSUInteger j = i + 1; j < r20.count; j++) {
                NSRect inter = NSIntersectionRect(ri, r20[j].rectValue);
                if (NSWidth(inter) > 1e-3 && NSHeight(inter) > 1e-3) noOverlap = NO;
            }
        }
        double targetArea = NSWidth(tb) * NSHeight(tb);
        CHECK(fabs(areaSum - targetArea) < 1.0, "20-item treemap total area must equal bounds area (got %.2f vs %.2f)", areaSum, targetArea);
        CHECK(allInBounds, "All 20 treemap tiles must stay strictly inside bounds");
        CHECK(noOverlap, "20 treemap tiles must have zero overlaps");
        CHECK(descOrder, "20 treemap tile areas must match descending weight order");

        // All-zero weights fallback
        NSArray<NSValue *> *rZero = [VIMProcessHeatmapView computeTreemapRectsForWeights:@[@0, @0, @0, @0] inBounds:tb];
        double zeroAreaSum = 0.0;
        for (NSValue *v in rZero) zeroAreaSum += NSWidth(v.rectValue) * NSHeight(v.rectValue);
        CHECK(rZero.count == 4 && fabs(zeroAreaSum - targetArea) < 1.0,
              "All-zero weights must degrade gracefully to equal tiles filling bounds");

        // 3-zone board layout + targetTierForPoint: hit-testing
        VIMProcessHeatmapView *heatmap = [[VIMProcessHeatmapView alloc] initWithFrame:NSMakeRect(0, 0, 760, 260)];
        heatmap.processes = @[
            @{@"name": @"7zFM.exe", @"assigned_tier": @3, @"cpu_percent": @142.0, @"aot_total": @148, @"aot_t2": @19, @"aot_t3": @6},
            @{@"name": @"stockfish.exe", @"assigned_tier": @2, @"cpu_percent": @95.0, @"aot_total": @64, @"aot_t2": @12, @"aot_t3": @0},
            @{@"name": @"chrome.exe", @"assigned_tier": @2, @"cpu_percent": @8.0, @"aot_total": @220, @"aot_t2": @24, @"aot_t3": @0},
            @{@"name": @"ffmpeg.exe", @"assigned_tier": @1, @"cpu_percent": @12.0, @"aot_total": @31, @"aot_t2": @0, @"aot_t3": @0},
        ];
        [heatmap recomputeLayout];
        NSRect z3 = [heatmap rectForTierZone:3];
        NSRect z2 = [heatmap rectForTierZone:2];
        NSRect z1 = [heatmap rectForTierZone:1];
        CHECK(NSHeight(z3) > 20.0 && NSHeight(z2) > 20.0 && NSHeight(z1) > 20.0,
              "All 3 Tier drop zones must have positive height (z3=%.1f z2=%.1f z1=%.1f)",
              NSHeight(z3), NSHeight(z2), NSHeight(z1));
        CHECK(NSMaxY(z3) <= NSMinY(z2) + 0.1 && NSMaxY(z2) <= NSMinY(z1) + 0.1,
              "Tier zones must stack cleanly top-to-bottom (Tier-3 -> Tier-2 -> Tier-1)");
        CHECK([heatmap targetTierForPoint:NSMakePoint(NSMidX(z3), NSMidY(z3))] == 3, "Hit-test inside Zone 3 must return 3");
        CHECK([heatmap targetTierForPoint:NSMakePoint(NSMidX(z2), NSMidY(z2))] == 2, "Hit-test inside Zone 2 must return 2");
        CHECK([heatmap targetTierForPoint:NSMakePoint(NSMidX(z1), NSMidY(z1))] == 1, "Hit-test inside Zone 1 must return 1");
        CHECK([heatmap targetTierForPoint:NSMakePoint(-10, -10)] == 0, "Hit-test outside bounds must return 0");
        NSDictionary *hitT3 = [heatmap processAtPoint:NSMakePoint(NSMidX(z3), NSMidY(z3) + 10.0)];
        CHECK([hitT3[@"name"] isEqualToString:@"7zFM.exe"],
              "Process tile inside Tier-3 zone must hit 7zFM.exe (got %@)", hitT3[@"name"]);

        // ====================================================================
        // 8. Performance Monitor (Heatmap + List) & VIMMachineSettings Pane Cycling
        // ====================================================================
        MockLivePerfDataSource *ds = [[MockLivePerfDataSource alloc] initWithWindow:nil];
        NSString *sessionCtlPath = [tmpRoot stringByAppendingPathComponent:@"session-ctl"];
        [ds setValue:sessionCtlPath forKey:@"liveControlPath"];
        [ds setValue:reloaded forKey:@"machine"];
        ds.snapshot = @{
            @"running": @YES,
            @"pid": @(getpid()),
            @"vcpuCount": @4,
            @"memoryMiB": @4096,
            @"guest": @"win10",
            @"machineName": @"Win10-LiveT3",
            @"windowsGuest": @YES,
            @"cpuBackend": @"hybrid",
            @"x87Mode": @"balanced",
            @"aotCachePath": aotPath,
            @"priorityPagesPath": @"",
            @"sessionLogPath": @"",
            @"diskImagePath": ntfsDisk,
            @"diskImageFormat": @"raw",
            @"vmtoolsConnected": @YES,
            @"liveHVDBTStatus": parsedStatus,
            @"liveActiveMaxTier": @3,
            @"liveTierScope": @"priority",
            @"liveTier3Enabled": @YES,
            @"guestProcesses": @[
                @{@"name": @"7zFM.exe", @"pid": @"1234", @"user": @"Admin", @"assigned_tier": @3, @"cpu_percent": @142.0, @"memory_bytes": @(240ULL << 20), @"aot_total": @10, @"aot_t1": @3, @"aot_t2": @3, @"aot_pinned": @1, @"aot_t3": @3, @"sys_aot_total": @5, @"live_aot_hits": @4820, @"optimizations": @[@"Tier-3 LLVM", @"Inline-PIC", @"AOT-Pin"], @"modules": @[@"7zFM.exe", @"7z.dll"]},
                @{@"name": @"stockfish.exe", @"pid": @"2345", @"user": @"Admin", @"assigned_tier": @2, @"cpu_percent": @88.0, @"memory_bytes": @(180ULL << 20), @"aot_total": @42, @"aot_t1": @30, @"aot_t2": @12, @"aot_pinned": @0, @"aot_t3": @0, @"sys_aot_total": @12, @"live_aot_hits": @900, @"optimizations": @[@"T2-Loop"], @"modules": @[@"stockfish.exe"]},
                @{@"name": @"ffmpeg.exe", @"pid": @"3456", @"user": @"Admin", @"assigned_tier": @1, @"cpu_percent": @14.0, @"memory_bytes": @(96ULL << 20), @"aot_total": @18, @"aot_t1": @18, @"aot_t2": @0, @"aot_pinned": @0, @"aot_t3": @0, @"sys_aot_total": @8, @"live_aot_hits": @100, @"optimizations": @[@"Tier-1 Cap"], @"modules": @[@"ffmpeg.exe"]},
            ],
        };
        VIMPerformanceMonitorController *perf = [[VIMPerformanceMonitorController alloc] initWithMachine:reloaded dataSource:ds];
        [perf showMonitorRelativeToWindow:nil];
        [perf selectBottomTab:0];
        [perf selectLiveProcessesViewMode:0]; // Heatmap
        NSData *pngHeat = [perf captureWindowPNGData];
        CHECK(pngHeat.length > 2048, "Performance Monitor Heatmap PNG capture must succeed (got %lu bytes)", (unsigned long)pngHeat.length);
        [perf selectLiveProcessesViewMode:1]; // List
        NSData *pngList = [perf captureWindowPNGData];
        CHECK(pngList.length > 2048, "Performance Monitor List PNG capture must succeed (got %lu bytes)", (unsigned long)pngList.length);

        // ====================================================================
        // 8. "All T2 -> T3" Scope Toggle, force_t3 Wire Output, & Status Telemetry
        // ====================================================================
        NSString *allCtlPath = [tmpRoot stringByAppendingPathComponent:@"hvdbt-ctl-all"];
        err = nil;
        CHECK([VIMLiveHVDBTControl writeControlFileAtPath:allCtlPath
                                                      seq:8
                                                  maxTier:3
                                                    scope:@"all"
                                                 t3Enable:YES
                                                  forceT3:YES
                                           prioReloadPath:nil
                                                    error:&err] && err == nil,
              "Atomic hvdbt-ctl write with tier_scope=all + force_t3=1 failed: %@", err);
        NSString *allCtlBody = [NSString stringWithContentsOfFile:allCtlPath encoding:NSUTF8StringEncoding error:nil];
        NSString *expectedAllCtl = @"seq=8\nmax_tier=3\ntier_scope=all\nt3_enable=1\nforce_t3=1\n";
        CHECK([allCtlBody isEqualToString:expectedAllCtl],
              "All T2 -> T3 hvdbt-ctl wire format mismatch:\nGot:\n%@\nExpected:\n%@", allCtlBody, expectedAllCtl);

        NSSegmentedControl *tierCtl = [perf valueForKey:@"liveTierControl"];
        NSSegmentedControl *scopeCtl = [perf valueForKey:@"liveTierScopeControl"];
        NSButton *allT2Btn = [perf valueForKey:@"upgradeAllT2ToT3Button"];
        CHECK(tierCtl != nil && scopeCtl != nil && allT2Btn != nil,
              "Performance Monitor must expose liveTierControl, liveTierScopeControl, and upgradeAllT2ToT3Button");
        CHECK(scopeCtl.segmentCount == 2 && scopeCtl.selectedSegment == 0 && scopeCtl.enabled,
              "liveTierScopeControl must have 2 segments and default to Priority (0) when running");
        CHECK(allT2Btn.enabled && [allT2Btn.title containsString:@"T2"] && [allT2Btn.title containsString:@"T3"],
              "upgradeAllT2ToT3Button must be enabled with clear T2 -> T3 label, got: %@", allT2Btn.title);

        // Submit Priority, All, Priority through the production writer.
        [scopeCtl sendAction:scopeCtl.action to:scopeCtl.target];
        CheckLiveControl(sessionCtlPath, 1, 3, NO);

        scopeCtl.selectedSegment = 1;
        [scopeCtl sendAction:scopeCtl.action to:scopeCtl.target];
        CHECK(ds.lastSetTier == 3 && [ds.lastSetScope isEqualToString:@"all"],
              "Selecting All on scope toggle must set maxTier=3 scope=all (got tier=%ld scope=%@)",
              (long)ds.lastSetTier, ds.lastSetScope);
        CheckLiveControl(sessionCtlPath, 2, 3, YES);

        // Toggle back to Priority (segment 0), switch to Tier-2, then click "All T2 -> T3" button
        scopeCtl.selectedSegment = 0;
        [scopeCtl sendAction:scopeCtl.action to:scopeCtl.target];
        CHECK([ds.lastSetScope isEqualToString:@"priority"],
              "Selecting Priority on scope toggle must set scope=priority, got %@", ds.lastSetScope);
        CheckLiveControl(sessionCtlPath, 3, 3, NO);

        tierCtl.selectedSegment = 1; // Tier-2
        [tierCtl sendAction:tierCtl.action to:tierCtl.target];
        CHECK(ds.lastSetTier == 2, "Selecting Tier-2 segment must set lastSetTier=2");
        CheckLiveControl(sessionCtlPath, 4, 2, NO);

        [allT2Btn performClick:nil];
        CheckLiveControl(sessionCtlPath, 5, 3, YES);
        CHECK(ds.lastSetTier == 3 && [ds.lastSetScope isEqualToString:@"all"] &&
              tierCtl.selectedSegment == 2 && scopeCtl.selectedSegment == 1,
              "Clicking 'All T2 -> T3' must immediately switch to Tier-3 + All (tier=%ld scope=%@ seg=%ld/%ld)",
              (long)ds.lastSetTier, ds.lastSetScope, (long)tierCtl.selectedSegment, (long)scopeCtl.selectedSegment);

        // Verify transparent hvdbt-ctl.status rendering (anchors_t3 / anchors_t2, t3_queued, t3_skipped, t3_reject_summary)
        NSMutableDictionary *allSnap = [ds.snapshot mutableCopy];
        allSnap[@"liveTierScope"] = @"all";
        allSnap[@"liveHVDBTStatus"] = @{
            @"seq": @9,
            @"active_max_tier": @3,
            @"tier_scope": @"all",
            @"t3_enable": @YES,
            @"anchors_total": @65,
            @"anchors_t1": @5,
            @"anchors_t2": @42,
            @"anchors_t3": @18,
            @"t3_queued": @5,
            @"t3_skipped": @3,
            @"t3_errors": @0,
            @"t3_busy": @YES,
            @"t3_compiled_live": @18,
            @"t3_hotpatched_live": @18,
            @"t3_reject_summary": @"3 reloc",
        };
        ds.snapshot = allSnap;
        ((void (*)(id, SEL))objc_msgSend)(perf, sel_registerName("sampleNow"));
        NSTextField *kpiTier3Val = [perf valueForKey:@"kpiTier3Value"];
        NSTextField *kpiTier3Sub = [perf valueForKey:@"kpiTier3Sub"];
        NSView *kpiTier3Tile = [perf valueForKey:@"kpiTier3Tile"];
        CHECK([kpiTier3Val.stringValue containsString:@"18"] && [kpiTier3Val.stringValue containsString:@"42"],
              "kpiTier3Value must display live T3/T2 counts (18 / 42), got: %@", kpiTier3Val.stringValue);
        CHECK([kpiTier3Sub.stringValue containsString:@"Q:5"] &&
              [kpiTier3Sub.stringValue containsString:@"18"] &&
              [kpiTier3Sub.stringValue containsString:@"42"] &&
              [kpiTier3Sub.stringValue containsString:@"skip:3"],
              "kpiTier3Sub must surface queue/T3/T2/skip telemetry (Q:5 · T3:18/T2:42 · skip:3), got: %@",
              kpiTier3Sub.stringValue);
        CHECK([kpiTier3Tile.toolTip containsString:@"scope=all"] &&
              [kpiTier3Tile.toolTip containsString:@"T3/T2=18/42"] &&
              [kpiTier3Tile.toolTip containsString:@"skipped=3"] &&
              [kpiTier3Tile.toolTip containsString:@"3 reloc"],
              "kpiTier3Tile tooltip must include scope, T3/T2, skipped, and reject summary, got: %@",
              kpiTier3Tile.toolTip);

        scopeCtl.selectedSegment = 0;
        [scopeCtl sendAction:scopeCtl.action to:scopeCtl.target];
        CheckLiveControl(sessionCtlPath, 6, 3, NO);
        CHECK(scopeCtl.selectedSegment == 0 && tierCtl.selectedSegment == 2,
              "Priority after Upgrade All must keep Tier-3 selected");
        CHECK([[[VIMMachine loadURL:vmURL error:nil] configuration][@"PriorityExecutables"] isEqual:prioTier3],
              "Live scope actions must preserve the saved priority list");

        [perf stopMonitoring];
        [perf.window close];

        // VIMMachineSettings pane cycling at exact 660px width with new Tier-3 Hot-Process Prompts checkbox!
        __block BOOL cycleDone = NO;
        __block BOOL cyclePassed = NO;
        [VIMMachineSettings checkPaneCyclingForMachine:reloaded completion:^(BOOL passed) {
            cyclePassed = passed;
            cycleDone = YES;
        }];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5.0];
        while (!cycleDone && deadline.timeIntervalSinceNow > 0) {
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
        }
        CHECK(cycleDone && cyclePassed,
              "VIMMachineSettings checkPaneCyclingForMachine (with Tier3HotProcessPromptsEnabled checkbox) must PASS");
    } @finally {
        [NSFileManager.defaultManager removeItemAtURL:rootURL error:nil];
    }

    if (gFailures == 0) {
        printf("PASS: test-live-tier3-ui (all live Tier-3 UI, detector, popover, hvdbt-ctl, histogram, CAP_T1/T2/T3, 3-tier treemap & settings checks passed!)\n");
        return 0;
    }
    fprintf(stderr, "FAILED: test-live-tier3-ui (%d failure(s))\n", gFailures);
    return 1;
}}
