#import <Cocoa/Cocoa.h>
#import "VIMMachine.h"
#import "VIMMachineSettings.h"
#import "VIMAOTOptimizerController.h"
#import "VIMPerformanceMonitorController.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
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

// Mirror of HVDBTAOT v2 structures for synthetic test fixture creation.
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

_Static_assert(sizeof(TestAotFileHdr) == 72, "TestAotFileHdr must be 72B");
_Static_assert(sizeof(TestAotIdxSlot) == 16, "TestAotIdxSlot must be 16B");
_Static_assert(sizeof(TestAotRecHdr) == 64, "TestAotRecHdr must be 64B");

typedef struct {
    uint32_t priority;
    uint32_t code_words;
    uint16_t pcm_count;
    uint16_t reloc_count;
    uint8_t  has_t2_meta;
} SyntheticRecSpec;

static size_t Align8(size_t n) { return (n + 7U) & ~(size_t)7U; }

static BOOL WriteSyntheticAOT(NSString *path, const SyntheticRecSpec *specs, size_t count) {
    const uint32_t buckets = 64U;
    size_t idxBytes = (size_t)buckets * sizeof(TestAotIdxSlot);
    size_t payloadBytes = 0;
    uint32_t t2Count = 0, pinnedCount = 0;
    for (size_t i = 0; i < count; i++) {
        size_t sz = sizeof(TestAotRecHdr)
                  + (size_t)specs[i].code_words * 4U
                  + (size_t)specs[i].pcm_count * 4U
                  + (size_t)specs[i].reloc_count * 8U;
        sz = Align8(sz);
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
        rh->page_hash = 0xA000ULL + i;
        rh->abi_hash = fh->abi_hash;
        rh->mode_bits = (specs[i].priority >= 2U) ? (1U << 3) : 0U;
        rh->page_offset = (uint16_t)(i * 16U);
        rh->orig_rip = 0x140001000ULL + i * 16ULL;
        rh->code_words = specs[i].code_words;
        rh->pcm_count = specs[i].pcm_count;
        rh->reloc_count = specs[i].reloc_count;
        rh->priority = specs[i].priority;
        rh->has_t2_meta = specs[i].has_t2_meta;

        idx[i].key_hash = 0x100ULL + i;
        idx[i].rec_off = (uint64_t)curOff;

        size_t sz = sizeof(TestAotRecHdr)
                  + (size_t)specs[i].code_words * 4U
                  + (size_t)specs[i].pcm_count * 4U
                  + (size_t)specs[i].reloc_count * 8U;
        sz = Align8(sz);
        if (specs[i].has_t2_meta) sz += 64U;
        sz = Align8(sz);
        curOff += sz;
    }

    return [buf writeToFile:path atomically:YES];
}

@interface MockPerfDataSource : NSObject <VIMPerformanceMonitorDataSource>
@property(nonatomic, copy) NSDictionary<NSString *, id> *snapshot;
@end
@implementation MockPerfDataSource
- (NSDictionary<NSString *, id> *)performanceMonitorSnapshot { return self.snapshot ?: @{}; }
- (void)performanceMonitorQueryBlockStats:(void (^)(NSArray<NSDictionary *> *_Nullable))completion {
    if (completion) completion(nil);
}
@end

static NSURL *CreateWindowsVMFixture(NSURL *root, NSString *name) {
    NSString *ident = NSUUID.UUID.UUIDString;
    NSURL *pkg = [root URLByAppendingPathComponent:[name stringByAppendingString:@".vintelmac"]];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *sub in @[@"Disks", @"State", @"Logs"]) {
        [fm createDirectoryAtURL:[pkg URLByAppendingPathComponent:sub] withIntermediateDirectories:YES attributes:nil error:nil];
    }
    [@"qcow2-stub" writeToURL:[pkg URLByAppendingPathComponent:@"Disks/System.qcow2"]
                   atomically:YES encoding:NSUTF8StringEncoding error:nil];
    // Intentionally OMIT AutoTier3AOTOnIdleAC to verify existing-VM default == YES!
    NSDictionary *cfg = @{
        @"FormatVersion": @1,
        @"Identifier": ident,
        @"Guest": @"win10",
        @"CPUCount": @4,
        @"MemoryMiB": @4096,
        @"Disk": @"Disks/System.qcow2",
        @"DiskFormat": @"qcow2",
        @"DiskBus": @"ahci",
        @"FirmwareSource": @"ovmf",
        @"InstallState": @"installed",
    };
    [cfg writeToURL:[pkg URLByAppendingPathComponent:@"Machine.plist"] atomically:YES];
    return pkg;
}

int main(void) { @autoreleasepool {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];

    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"vim-aot-test-%@", NSUUID.UUID.UUIDString]];
    NSURL *rootURL = [NSURL fileURLWithPath:tmpRoot isDirectory:YES];
    [NSFileManager.defaultManager createDirectoryAtURL:rootURL withIntermediateDirectories:YES attributes:nil error:nil];

    @try {
        // ---- 1. VM Configuration: autoTier3AOTOnIdleAC default YES & persistence ----
        NSURL *vmURL = CreateWindowsVMFixture(rootURL, @"Win10-Tier3");
        NSError *err = nil;
        VIMMachine *machine = [VIMMachine loadURL:vmURL error:&err];
        CHECK(machine != nil && err == nil, "Failed to load fixture VM: %@", err);
        CHECK(machine.autoTier3AOTOnIdleAC == YES, "Missing AutoTier3AOTOnIdleAC key must default to YES");

        // Save NO -> reload -> verify NO
        err = nil;
        CHECK([machine saveSettings:@{@"AutoTier3AOTOnIdleAC": @NO} error:&err] && err == nil,
              "saveSettings AutoTier3AOTOnIdleAC=NO failed: %@", err);
        CHECK(machine.autoTier3AOTOnIdleAC == NO, "In-memory autoTier3AOTOnIdleAC must be NO after save");
        VIMMachine *reloaded = [VIMMachine loadURL:vmURL error:&err];
        CHECK(reloaded != nil && reloaded.autoTier3AOTOnIdleAC == NO,
              "Reloaded VM must persist AutoTier3AOTOnIdleAC=NO");
        CHECK([reloaded.configuration[@"AutoTier3AOTOnIdleAC"] isEqual:@NO],
              "Machine.plist must store AutoTier3AOTOnIdleAC=@NO");

        // Save YES -> reload -> verify YES
        err = nil;
        CHECK([reloaded saveSettings:@{@"AutoTier3AOTOnIdleAC": @YES} error:&err] && err == nil,
              "saveSettings AutoTier3AOTOnIdleAC=YES failed: %@", err);
        reloaded = [VIMMachine loadURL:vmURL error:&err];
        CHECK(reloaded != nil && reloaded.autoTier3AOTOnIdleAC == YES,
              "Reloaded VM must persist AutoTier3AOTOnIdleAC=YES");

        // Save camelCase alias autoTier3AOTOnIdleAC=NO -> normalized & persisted
        err = nil;
        CHECK([reloaded saveSettings:@{@"autoTier3AOTOnIdleAC": @NO} error:&err] && err == nil,
              "saveSettings camelCase alias failed: %@", err);
        reloaded = [VIMMachine loadURL:vmURL error:&err];
        CHECK(reloaded != nil && reloaded.autoTier3AOTOnIdleAC == NO &&
              [reloaded.configuration[@"AutoTier3AOTOnIdleAC"] isEqual:@NO] &&
              reloaded.configuration[@"autoTier3AOTOnIdleAC"] == nil,
              "camelCase alias must canonicalize cleanly to AutoTier3AOTOnIdleAC");

        // Invalid non-boolean value must fail validation
        err = nil;
        CHECK(![reloaded saveSettings:@{@"AutoTier3AOTOnIdleAC": @2} error:&err],
              "Non-boolean AutoTier3AOTOnIdleAC value must be rejected");

        // Restore YES for UI checks
        CHECK([reloaded saveSettings:@{@"AutoTier3AOTOnIdleAC": @YES} error:nil], "Restore AutoTier3AOTOnIdleAC=YES");

        // ---- 2. Default Priority Executables includes 7zFM.exe & supermium.exe ----
        NSArray<NSDictionary *> *defaults = [VIMPerformanceMonitorController defaultPriorityExecutables];
        BOOL found7zFM = NO, foundSupermium = NO, found7z = NO;
        for (NSDictionary *entry in defaults) {
            NSString *n = [entry[@"Name"] lowercaseString];
            if ([n isEqualToString:@"7zfm.exe"] && [entry[@"Enabled"] boolValue]) found7zFM = YES;
            if ([n isEqualToString:@"supermium.exe"] && [entry[@"Enabled"] boolValue]) foundSupermium = YES;
            if ([n isEqualToString:@"7z.exe"] && [entry[@"Enabled"] boolValue]) found7z = YES;
        }
        CHECK(found7z && found7zFM && foundSupermium,
              "defaultPriorityExecutables must include 7z.exe, 7zFM.exe, and supermium.exe (7z=%d 7zFM=%d supermium=%d)",
              found7z, found7zFM, foundSupermium);

        // ---- 3. Strict 3-Condition Auto-Trigger Gate ----
        // VM running -> NO
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:YES onACPower:YES idleSeconds:600.0 idleThreshold:300.0 loadAvg:0.5 cpuCount:8],
              "Must reject when VM is running");
        // Battery -> NO
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:NO idleSeconds:600.0 idleThreshold:300.0 loadAvg:0.5 cpuCount:8],
              "Must reject when on battery");
        // Idle < 300s -> NO
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:299.9 idleThreshold:300.0 loadAvg:0.5 cpuCount:8],
              "Must reject when idle < threshold (299.9 < 300)");
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:0.0 idleThreshold:300.0 loadAvg:0.5 cpuCount:8],
              "Must reject when idle == 0");
        // Overloaded (cpuCount=8 -> maxLoad = max(2.0, 5.2) = 5.2) -> NO
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:600.0 idleThreshold:300.0 loadAvg:5.21 cpuCount:8],
              "Must reject when loadAvg > cpuCount * 0.65");
        // Overloaded small CPU count (cpuCount=2 -> maxLoad = max(2.0, 1.3) = 2.0) -> NO
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:600.0 idleThreshold:300.0 loadAvg:2.01 cpuCount:2],
              "Must reject when loadAvg > 2.0 floor on 2-core host");
        // Negative / NaN -> NO
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:600.0 idleThreshold:300.0 loadAvg:-1.0 cpuCount:8],
              "Must reject negative loadAvg");
        CHECK(![VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:NAN idleThreshold:300.0 loadAvg:0.5 cpuCount:8],
              "Must reject NaN idleSeconds");
        // Exact boundary passes -> YES
        CHECK([VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:300.0 idleThreshold:300.0 loadAvg:5.2 cpuCount:8],
              "Must pass at exact boundary (idle=300, load=5.2 on 8 cores)");
        CHECK([VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:300.0 idleThreshold:300.0 loadAvg:2.0 cpuCount:2],
              "Must pass at 2.0 load floor on 2-core host");
        // Typical shut down + AC + idle -> YES
        CHECK([VIMAOTOptimizerController shouldAutoOptimizeWithVMRunning:NO onACPower:YES idleSeconds:900.0 idleThreshold:300.0 loadAvg:1.1 cpuCount:10],
              "Must pass when shut down + AC + idle >= 300s + low load");

        // ---- 4. Authoritative HVDBTAOT v2 Tier-3 Block Inspector ----
        NSString *aotPath = [vmURL.path stringByAppendingPathComponent:@"State/win10-hvdbt.aot"];
        const SyntheticRecSpec mixedSpecs[] = {
            // 3 leading Tier-3 (priority = 4) with varied odd code_words, pcm_count, reloc_count, and has_t2_meta
            { .priority = 4, .code_words = 13, .pcm_count = 3, .reloc_count = 2, .has_t2_meta = 0 },
            { .priority = 4, .code_words = 20, .pcm_count = 5, .reloc_count = 1, .has_t2_meta = 1 },
            { .priority = 4, .code_words = 7,  .pcm_count = 1, .reloc_count = 0, .has_t2_meta = 0 },
            // Followed by Pinned (3), Tier-2 (2), Tier-1 (1)
            { .priority = 3, .code_words = 10, .pcm_count = 2, .reloc_count = 1, .has_t2_meta = 0 },
            { .priority = 2, .code_words = 12, .pcm_count = 2, .reloc_count = 0, .has_t2_meta = 1 },
            { .priority = 1, .code_words = 8,  .pcm_count = 1, .reloc_count = 0, .has_t2_meta = 0 },
        };
        CHECK(WriteSyntheticAOT(aotPath, mixedSpecs, 6), "Write synthetic HVDBTAOT v2 file");

        uint32_t total = 99, t2 = 99, pinned = 99, t3 = 99;
        BOOL ok = [VIMAOTOptimizerController inspectAOTCacheAtPath:aotPath
                                                       totalBlocks:&total
                                                       tier2Blocks:&t2
                                                      pinnedBlocks:&pinned
                                                       tier3Blocks:&t3];
        CHECK(ok == YES, "inspectAOTCacheAtPath must succeed on valid synthetic HVDBTAOT v2");
        CHECK(total == 6 && t2 == 5 && pinned == 4 && t3 == 3,
              "Expected total=6 t2=5 pinned=4 tier3=3, got total=%u t2=%u pinned=%u tier3=%u",
              total, t2, pinned, t3);

        // Zero Tier-3 records file (starts with priority=3)
        NSString *aotNoT3 = [tmpRoot stringByAppendingPathComponent:@"no-t3.aot"];
        const SyntheticRecSpec noT3Specs[] = {
            { .priority = 3, .code_words = 10, .pcm_count = 1, .reloc_count = 0, .has_t2_meta = 0 },
            { .priority = 2, .code_words = 10, .pcm_count = 1, .reloc_count = 0, .has_t2_meta = 0 },
        };
        CHECK(WriteSyntheticAOT(aotNoT3, noT3Specs, 2), "Write non-T3 HVDBTAOT v2 file");
        ok = [VIMAOTOptimizerController inspectAOTCacheAtPath:aotNoT3
                                                  totalBlocks:&total
                                                  tier2Blocks:&t2
                                                 pinnedBlocks:&pinned
                                                  tier3Blocks:&t3];
        CHECK(ok == YES && total == 2 && t2 == 2 && pinned == 1 && t3 == 0,
              "Non-T3 file must report tier3=0 (got ok=%d total=%u t2=%u pinned=%u t3=%u)",
              ok, total, t2, pinned, t3);

        // Bad magic / corrupt file must fail cleanly
        NSString *badAOT = [tmpRoot stringByAppendingPathComponent:@"corrupt.aot"];
        [@"NOTHVDBT" writeToFile:badAOT atomically:YES encoding:NSUTF8StringEncoding error:nil];
        ok = [VIMAOTOptimizerController inspectAOTCacheAtPath:badAOT
                                                  totalBlocks:&total
                                                  tier2Blocks:&t2
                                                 pinnedBlocks:&pinned
                                                  tier3Blocks:&t3];
        CHECK(ok == NO && total == 0 && t3 == 0, "Corrupt AOT file must return NO and zeroed counts");

        // ---- 5. Performance Monitor & VM Settings GUI Smoke Checks ----
        NSString *statusPath = [vmURL.path stringByAppendingPathComponent:@"State/win10-tier3-status.json"];
        NSDictionary *mockT3Status = @{
            @"lastRunEpoch": @([NSDate date].timeIntervalSince1970 - 300.0),
            @"status": @"ok",
            @"tier3Blocks": @3,
            @"scannedFiles": @2,
            @"liftedLoops": @5,
            @"compiledLoops": @4,
            @"injectedLoops": @3,
            @"modules": @[@"7z.exe", @"7z.dll"],
            @"diskMtime": @12345,
            @"prioHash": @"deadbeef",
            @"llvmVersion": @"Homebrew LLVM 23.1.4",
            @"error": @"",
        };
        NSData *stJSON = [NSJSONSerialization dataWithJSONObject:mockT3Status options:0 error:nil];
        [stJSON writeToFile:statusPath atomically:YES];

        MockPerfDataSource *ds = [[MockPerfDataSource alloc] init];
        ds.snapshot = @{
            @"running": @NO,
            @"pid": @0,
            @"vcpuCount": @4,
            @"memoryMiB": @4096,
            @"guest": @"win10",
            @"machineName": @"Win10-Tier3",
            @"windowsGuest": @YES,
            @"cpuBackend": @"hybrid",
            @"x87Mode": @"balanced",
            @"aotCachePath": aotPath,
            @"priorityPagesPath": @"",
            @"sessionLogPath": @"",
            @"diskImagePath": [vmURL.path stringByAppendingPathComponent:@"Disks/System.qcow2"],
            @"diskImageFormat": @"qcow2",
            @"guestProcesses": @[
                @{@"name": @"7z.exe", @"pid": @"1234", @"user": @"Admin"},
                @{@"name": @"notepad.exe", @"pid": @"5678", @"user": @"Admin"},
            ],
            @"vmtoolsConnected": @YES,
        };
        VIMPerformanceMonitorController *perf = [[VIMPerformanceMonitorController alloc] initWithMachine:reloaded dataSource:ds];
        [perf selectBottomTab:1];
        [perf noteSessionStateChanged];
        // Trigger a direct sample pass by calling captureWindowPNGData after showing/sampling
        [perf showMonitorRelativeToWindow:nil];
        CHECK(perf.cachedTier3BlockCount == 3,
              "Performance Monitor must inspect synthetic AOT cache and report cachedTier3BlockCount == 3 (got %u)",
              perf.cachedTier3BlockCount);
        NSData *png = [perf captureWindowPNGData];
        CHECK(png.length > 1024, "Performance Monitor PNG capture must succeed (got %lu bytes)", (unsigned long)png.length);
        [perf stopMonitoring];
        [perf.window close];

        // Verify VIMMachineSettings CPU & Memory pane layout & 21-transition cycling still passes at exact 660px width!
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
        CHECK(cycleDone && cyclePassed, "VIMMachineSettings pane cycling (including Tier-3 checkbox in CPU & Memory) must PASS");
    } @finally {
        [NSFileManager.defaultManager removeItemAtURL:rootURL error:nil];
    }

    if (gFailures > 0) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", gFailures);
        return 1;
    }
    puts("PASS: Tier-3 AOT config persistence, default exes, auto-trigger gate, HVDBTAOT v2 inspector, PerfMonitor & VM Settings UI");
    return 0;
}}
