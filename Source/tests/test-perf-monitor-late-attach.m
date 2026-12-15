#import <Cocoa/Cocoa.h>
#import <objc/message.h>
#include <sys/stat.h>
#include <unistd.h>
#import "VIMMachine.h"
#import "VIMPerformanceMonitorController.h"
#import "VIMSession.h"

static int gFailures = 0;

static void Expect(BOOL cond, int line, NSString *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL (line %d): %s\n", line, msg.UTF8String);
        gFailures++;
    }
}
#define CHECK(cond, fmt, ...) Expect((cond), __LINE__, [NSString stringWithFormat:@fmt, ##__VA_ARGS__])

@interface MockLatePerfDataSource : NSObject <VIMPerformanceMonitorDataSource>
@property(nonatomic, copy) NSDictionary<NSString *, id> *snapshot;
@property(nonatomic) NSUInteger refreshCalls;
@end

@implementation MockLatePerfDataSource
- (NSDictionary<NSString *, id> *)performanceMonitorSnapshot {
    return self.snapshot ?: @{};
}
- (void)performanceMonitorQueryBlockStats:(void (^)(NSArray<NSDictionary *> *_Nullable))completion {
    if (completion) completion(@[]);
}
- (void)performanceMonitorRefreshGuestProcesses {
    self.refreshCalls++;
}
@end

static void PumpRunLoop(NSTimeInterval seconds) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:seconds];
    while (deadline.timeIntervalSinceNow > 0) {
        @autoreleasepool {
            [NSRunLoop.mainRunLoop runMode:NSDefaultRunLoopMode
                                beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
        }
    }
}

static BOOL WaitUntil(NSTimeInterval timeout, BOOL (^predicate)(void)) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (deadline.timeIntervalSinceNow > 0) {
        @autoreleasepool {
            if (predicate()) return YES;
            [NSRunLoop.mainRunLoop runMode:NSDefaultRunLoopMode
                                beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.04]];
        }
    }
    return predicate();
}

static NSURL *CreateWindows7Fixture(NSURL *root, NSString *name) {
    NSString *ident = NSUUID.UUID.UUIDString;
    NSURL *pkg = [root URLByAppendingPathComponent:[name stringByAppendingString:@".vintelmac"]];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *sub in @[@"Disks", @"State", @"Logs"]) {
        [fm createDirectoryAtURL:[pkg URLByAppendingPathComponent:sub]
     withIntermediateDirectories:YES attributes:nil error:nil];
    }
    [@"raw-stub" writeToURL:[pkg URLByAppendingPathComponent:@"Disks/System.img"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSDictionary *cfg = @{
        @"FormatVersion": @1,
        @"Identifier": ident,
        @"Guest": @"win7",
        @"CPUCount": @4,
        @"MemoryMiB": @4096,
        @"Disk": @"Disks/System.img",
        @"DiskFormat": @"raw",
        @"DiskBus": @"ahci",
        @"FirmwareSource": @"seabios",
        @"InstallState": @"installed",
    };
    [cfg writeToURL:[pkg URLByAppendingPathComponent:@"Machine.plist"] atomically:YES];
    return pkg;
}

static void SetupMockDevelopmentRuntime(NSURL *rootURL, NSString *bootTagFile) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *qemuDir = [rootURL URLByAppendingPathComponent:@"Build/qemu-win-appkit"];
    NSURL *biosDir = [rootURL URLByAppendingPathComponent:@"vendor/qemu/pc-bios"];
    [fm createDirectoryAtURL:qemuDir withIntermediateDirectories:YES attributes:nil error:nil];
    [fm createDirectoryAtURL:biosDir withIntermediateDirectories:YES attributes:nil error:nil];
    [@"ovmf-code" writeToURL:[biosDir URLByAppendingPathComponent:@"OVMF_CODE.fd"]
                  atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@"ovmf-vars" writeToURL:[biosDir URLByAppendingPathComponent:@"OVMF_VARS.fd"]
                  atomically:YES encoding:NSUTF8StringEncoding error:nil];

    NSString *qemuPath = [qemuDir URLByAppendingPathComponent:@"qemu-system-x86_64"].path;
    NSString *script = [NSString stringWithFormat:
        @"#!/bin/sh\n"
        @"trap 'exit 0' TERM INT HUP\n"
        @"HITS=$(cat \"%@\" 2>/dev/null || echo 4200)\n"
        @"echo \"hvdbt: the engine takes over\"\n"
        @"echo \"hvdbt: vCPU 0 joined\"\n"
        @"CTL_PATH=\"${LC_HVDBT_LIVE_CTL:-$LC_HVDBT_CONTROL_PATH}\"\n"
        @"if [ -n \"$CTL_PATH\" ]; then\n"
        @"  printf '{\"seq\":1,\"active_max_tier\":3,\"tier_scope\":\"priority\",\"t3_enable\":true,\"anchors_t1\":120,\"anchors_t2\":48,\"anchors_t3\":19,\"aot_hits_t1\":800,\"aot_hits_t2\":1400,\"aot_hits_t3\":%%s,\"aot_misses\":50}\\n' \"$HITS\" > \"${CTL_PATH}.status\"\n"
        @"fi\n"
        @"exec /bin/sleep 60\n",
        bootTagFile];
    [script writeToFile:qemuPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    chmod(qemuPath.fileSystemRepresentation, 0755);
}

static void StopAllFast(void) {
    for (NSWindow *win in NSApp.windows) {
        if ([win.windowController isKindOfClass:VIMSession.class]) {
            id ctrl = [(VIMSession *)win.windowController valueForKey:@"control"];
            if ([ctrl respondsToSelector:@selector(close)]) {
                [ctrl performSelector:@selector(close)];
            }
        }
    }
    [VIMSession stopAll];
}

static VIMSession *_Nullable FindWindowSessionForMachine(VIMMachine *machine) {
    for (NSWindow *win in NSApp.windows) {
        if ([win.windowController isKindOfClass:VIMSession.class]) {
            VIMSession *s = (VIMSession *)win.windowController;
            VIMMachine *m = [s valueForKey:@"machine"];
            if ([m.configuration[@"Identifier"] isEqual:machine.configuration[@"Identifier"]]) {
                return s;
            }
        }
    }
    return nil;
}

int main(void) { @autoreleasepool {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    NSImage *stubWallpaper = [[NSImage alloc] initWithSize:NSMakeSize(16, 16)];
    [stubWallpaper setName:@"tigerWallpaper"];

    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    BOOL oldDebug = [defaults boolForKey:@"VIMDebugMode"];
    NSString *oldRoot = [defaults stringForKey:@"VIMDevelopmentSourceRoot"];
    BOOL oldSkip = [defaults boolForKey:@"VIMSkipPowerConfirmation"];

    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"vim-perf-late-attach-%@", NSUUID.UUID.UUIDString]];
    NSURL *rootURL = [NSURL fileURLWithPath:tmpRoot isDirectory:YES];
    [NSFileManager.defaultManager createDirectoryAtURL:rootURL withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *bootTagFile = [tmpRoot stringByAppendingPathComponent:@"boot_hits.txt"];
    [@"4200" writeToFile:bootTagFile atomically:YES encoding:NSUTF8StringEncoding error:nil];

    @try {
        SetupMockDevelopmentRuntime(rootURL, bootTagFile);
        [defaults setBool:YES forKey:@"VIMDebugMode"];
        [defaults setObject:tmpRoot forKey:@"VIMDevelopmentSourceRoot"];
        [defaults setBool:YES forKey:@"VIMSkipPowerConfirmation"];

        NSURL *vmAURL = CreateWindows7Fixture(rootURL, @"Win7-LateAttachA");
        NSURL *vmBURL = CreateWindows7Fixture(rootURL, @"Win7-LateAttachB");
        NSURL *vmCURL = CreateWindows7Fixture(rootURL, @"Win7-LateAttachC");
        NSError *err = nil;
        VIMMachine *vmA = [VIMMachine loadURL:vmAURL error:&err];
        VIMMachine *vmB = [VIMMachine loadURL:vmBURL error:&err];
        VIMMachine *vmC = [VIMMachine loadURL:vmCURL error:&err];
        CHECK(vmA != nil && vmB != nil && vmC != nil && err == nil, "Load VM fixtures failed: %@", err);

        // ====================================================================
        // 1. User opens Performance Monitor BEFORE starting VM (0 VMs running),
        //    then starts VM -> monitor must stay alive, bind to new VIMSession,
        //    stream live telemetry, survive stop, and re-bind on restart!
        // ====================================================================
        CHECK(![VIMSession hasRunningMachines], "Precondition: 0 VMs running");

        __weak VIMPerformanceMonitorController *weakMon = nil;
        NSWindow *monitorPanel = nil;
        @autoreleasepool {
            [VIMSession showMachineWindow:vmA];
            VIMSession *stoppedSession = FindWindowSessionForMachine(vmA);
            CHECK(stoppedSession != nil, "Stopped VIMSession window must open");
            [stoppedSession showPerformanceMonitor:nil];
            VIMPerformanceMonitorController *mon = [stoppedSession valueForKey:@"performanceMonitor"];
            CHECK(mon != nil, "showPerformanceMonitor: must create VIMPerformanceMonitorController");
            weakMon = mon;
            monitorPanel = mon.window;
            CHECK(monitorPanel.isVisible, "Performance Monitor panel must be visible while 0 VMs run");
            CHECK([[mon valueForKey:@"lastRunningState"] boolValue] == NO,
                  "Monitor opened before VM boot must report running == NO initially");
        }

        // Start VM A AFTER Performance Monitor is already open!
        @autoreleasepool {
            NSError *startErr = nil;
            BOOL started = [VIMSession openMachine:vmA error:&startErr];
            CHECK(started && startErr == nil, "openMachine(vmA) boot #1 failed: %@", startErr);
        }
        PumpRunLoop(0.15);

        CHECK(weakMon != nil,
              "BUG REPRODUCED: VIMPerformanceMonitorController was deallocated when VM started after monitor opened (leaving orphaned frozen NSPanel on screen)!");
        CHECK(monitorPanel.windowController == weakMon && weakMon != nil,
              "Monitor NSPanel must remain owned by VIMPerformanceMonitorController after VM start");

        if (weakMon) {
            VIMPerformanceMonitorController *mon = weakMon;
            BOOL attachedBoot1 = WaitUntil(2.5, ^BOOL {
                BOOL running = [[mon valueForKey:@"lastRunningState"] boolValue];
                pid_t pid = [[mon valueForKey:@"lastPID"] intValue];
                NSDictionary *st = [mon valueForKey:@"lastLiveHVDBTStatus"];
                return running && pid > 0 && [st[@"aot_hits_t3"] unsignedLongLongValue] == 4200ULL;
            });
            VIMSession *runningSession1 = FindWindowSessionForMachine(vmA);
            CHECK(mon.dataSource == (id<VIMPerformanceMonitorDataSource>)runningSession1,
                  "Already-open monitor must auto-bind dataSource to newly started VIMSession (got %@ vs %@)",
                  mon.dataSource, runningSession1);
            CHECK(attachedBoot1,
                  "Already-open monitor must receive live running state, PID, and hvdbt-ctl.status telemetry (running=%@ pid=%@ status=%@)",
                  [mon valueForKey:@"lastRunningState"],
                  [mon valueForKey:@"lastPID"],
                  [mon valueForKey:@"lastLiveHVDBTStatus"]);
            NSSegmentedControl *tierCtrl = [mon valueForKey:@"liveTierControl"];
            NSTextField *metaLbl = [mon valueForKey:@"vmMetaLabel"];
            CHECK(tierCtrl.isEnabled, "liveTierControl must enable automatically once VM starts");
            CHECK([metaLbl.stringValue containsString:@"PID "],
                  "Header meta label must switch from Stopped to live PID (got '%@')", metaLbl.stringValue);
            pid_t boot1PID = [[mon valueForKey:@"lastPID"] intValue];

            // Stop VM A while keeping Performance Monitor open -> must cleanly transition to Stopped without killing sampleTimer!
            StopAllFast();
            BOOL disconnected = WaitUntil(5.0, ^BOOL {
                VIMSession *cur = FindWindowSessionForMachine(vmA);
                int lockFd = cur ? [[cur valueForKey:@"machineLock"] intValue] : -1;
                return ![VIMSession isRunningMachine:vmA] &&
                       lockFd < 0 &&
                       [[mon valueForKey:@"lastRunningState"] boolValue] == NO &&
                       [[mon valueForKey:@"lastPID"] intValue] == 0;
            });
            CHECK(disconnected,
                  "Monitor must cleanly transition back to Stopped when VM exits (running=%@ pid=%@)",
                  [mon valueForKey:@"lastRunningState"], [mon valueForKey:@"lastPID"]);
            CHECK([mon valueForKey:@"sampleTimer"] != nil,
                  "Monitor sampleTimer must remain active while monitor window stays open after VM shutdown");

            // Restart VM A (Boot #2 with new PID & new telemetry) while monitor stays open!
            [@"9900" writeToFile:bootTagFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
            @autoreleasepool {
                NSError *restartErr = nil;
                BOOL restarted = [VIMSession openMachine:vmA error:&restartErr];
                CHECK(restarted && restartErr == nil, "openMachine(vmA) boot #2 failed: %@", restartErr);
            }
            BOOL attachedBoot2 = WaitUntil(2.5, ^BOOL {
                BOOL running = [[mon valueForKey:@"lastRunningState"] boolValue];
                pid_t pid = [[mon valueForKey:@"lastPID"] intValue];
                NSDictionary *st = [mon valueForKey:@"lastLiveHVDBTStatus"];
                return running && pid > 0 && pid != boot1PID &&
                       [st[@"aot_hits_t3"] unsignedLongLongValue] == 9900ULL;
            });
            CHECK(weakMon != nil && attachedBoot2,
                  "Already-open monitor must auto-reattach on VM restart with new PID & fresh telemetry (running=%@ pid=%@ prevPID=%d status=%@)",
                  [mon valueForKey:@"lastRunningState"],
                  [mon valueForKey:@"lastPID"],
                  (int)boot1PID,
                  [mon valueForKey:@"lastLiveHVDBTStatus"]);

            // Stop VM A again -> now monitor is open & idle (0 VMs running).
            // Start VM B -> single idle open monitor should adopt newly started VM B!
            StopAllFast();
            WaitUntil(5.0, ^BOOL {
                VIMSession *cur = FindWindowSessionForMachine(vmA);
                int lockFd = cur ? [[cur valueForKey:@"machineLock"] intValue] : -1;
                return ![VIMSession hasRunningMachines] &&
                       lockFd < 0 &&
                       [[mon valueForKey:@"lastRunningState"] boolValue] == NO;
            });
            [@"7777" writeToFile:bootTagFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
            @autoreleasepool {
                NSError *startBErr = nil;
                BOOL startedB = [VIMSession openMachine:vmB error:&startBErr];
                CHECK(startedB && startBErr == nil, "openMachine(vmB) failed: %@", startBErr);
            }
            BOOL adoptedB = WaitUntil(2.5, ^BOOL {
                return [[mon valueForKey:@"lastRunningState"] boolValue] == YES &&
                       [mon.machine.name isEqualToString:@"Win7-LateAttachB"] &&
                       [[mon valueForKey:@"lastLiveHVDBTStatus"][@"aot_hits_t3"] unsignedLongLongValue] == 7777ULL;
            });
            CHECK(adoptedB,
                  "Single idle open Performance Monitor should auto-attach to newly started VM B (machine=%@ running=%@ status=%@)",
                  mon.machine.name,
                  [mon valueForKey:@"lastRunningState"],
                  [mon valueForKey:@"lastLiveHVDBTStatus"]);
        }

        StopAllFast();
        WaitUntil(5.0, ^BOOL {
            VIMSession *curB = FindWindowSessionForMachine(vmB);
            int lockB = curB ? [[curB valueForKey:@"machineLock"] intValue] : -1;
            return ![VIMSession hasRunningMachines] && lockB < 0;
        });
        if (monitorPanel) [monitorPanel close];

        // ====================================================================
        // 1b. Library-first: open monitor BEFORE any VIMSession window exists
        //     at all (+showPerformanceMonitorForMachine:relativeToWindow:),
        //     then start that VM -> must attach automatically!
        // ====================================================================
        NSURL *vmDURL = CreateWindows7Fixture(rootURL, @"Win7-LibraryFirst");
        VIMMachine *vmD = [VIMMachine loadURL:vmDURL error:&err];
        CHECK(vmD != nil && err == nil, "Load vmD fixture failed: %@", err);
        [@"5566" writeToFile:bootTagFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
        VIMPerformanceMonitorController *libMon =
            [VIMSession showPerformanceMonitorForMachine:vmD relativeToWindow:nil];
        CHECK(libMon != nil && libMon.dataSource == nil &&
              [[libMon valueForKey:@"lastRunningState"] boolValue] == NO,
              "Library-first monitor must open with nil dataSource while 0 sessions exist");
        {
            NSError *startDErr = nil;
            BOOL startedD = [VIMSession openMachine:vmD error:&startDErr];
            CHECK(startedD && startDErr == nil, "openMachine(vmD) failed: %@", startDErr);
        }
        BOOL attachedD = WaitUntil(2.5, ^BOOL {
            return libMon.dataSource != nil &&
                   [[libMon valueForKey:@"lastRunningState"] boolValue] == YES &&
                   [[libMon valueForKey:@"lastLiveHVDBTStatus"][@"aot_hits_t3"] unsignedLongLongValue] == 5566ULL;
        });
        CHECK(attachedD, "Library-first monitor must auto-bind when VM starts afterward");
        StopAllFast();
        WaitUntil(5.0, ^BOOL {
            VIMSession *curD = FindWindowSessionForMachine(vmD);
            int lockD = curD ? [[curD valueForKey:@"machineLock"] intValue] : -1;
            return ![VIMSession hasRunningMachines] && lockD < 0;
        });
        [libMon.window close];

        // ====================================================================
        // 2. Standalone VIMPerformanceMonitorController created with dataSource=nil
        //    while 0 VMs run, then dataSource registers afterward!
        // ====================================================================
        SEL regSel = NSSelectorFromString(@"registerActiveDataSource:forMachine:");
        SEL unregSel = NSSelectorFromString(@"unregisterActiveDataSource:forMachine:");
        CHECK([VIMPerformanceMonitorController respondsToSelector:regSel] &&
              [VIMPerformanceMonitorController respondsToSelector:unregSel],
              "VIMPerformanceMonitorController must expose +registerActiveDataSource:forMachine: and +unregisterActiveDataSource:forMachine:");
        if ([VIMPerformanceMonitorController respondsToSelector:regSel]) {
            id<VIMPerformanceMonitorDataSource> nilDS = nil;
            VIMPerformanceMonitorController *standalone =
                [[VIMPerformanceMonitorController alloc] initWithMachine:vmC dataSource:nilDS];
            [standalone showMonitorRelativeToWindow:nil];
            CHECK(standalone.dataSource == nil && [[standalone valueForKey:@"lastRunningState"] boolValue] == NO,
                  "Standalone monitor opened with nil dataSource must start Stopped");

            MockLatePerfDataSource *mockDS = [[MockLatePerfDataSource alloc] init];
            mockDS.snapshot = @{
                @"running": @YES,
                @"pid": @(getpid()),
                @"vcpuCount": @8,
                @"memoryMiB": @8192,
                @"guest": @"win7",
                @"machineName": vmC.name,
                @"windowsGuest": @YES,
                @"cpuBackend": @"hybrid",
                @"x87Mode": @"fast",
                @"vmtoolsConnected": @YES,
                @"liveHVDBTStatus": @{@"active_max_tier": @3, @"aot_hits_t3": @12345},
            };
            ((void (*)(id, SEL, id, id))objc_msgSend)(VIMPerformanceMonitorController.class, regSel, mockDS, vmC);
            CHECK(standalone.dataSource == mockDS &&
                  [[standalone valueForKey:@"lastRunningState"] boolValue] == YES &&
                  [[standalone valueForKey:@"lastLiveHVDBTStatus"][@"aot_hits_t3"] unsignedLongLongValue] == 12345ULL,
                  "Standalone monitor must auto-bind immediately when dataSource registers for machine");
            CHECK(mockDS.refreshCalls >= 1,
                  "Auto-attached monitor must trigger initial guest process refresh when vmtoolsConnected == YES");

            ((void (*)(id, SEL, id, id))objc_msgSend)(VIMPerformanceMonitorController.class, unregSel, mockDS, vmC);
            CHECK(standalone.dataSource == nil && [[standalone valueForKey:@"lastRunningState"] boolValue] == NO,
                  "Unregistering active dataSource must transition standalone monitor back to Stopped");
            [standalone stopMonitoring];
            [standalone.window close];
        }
    } @finally {
        StopAllFast();
        WaitUntil(3.0, ^BOOL { return ![VIMSession hasRunningMachines]; });
        [defaults setBool:oldDebug forKey:@"VIMDebugMode"];
        if (oldRoot) [defaults setObject:oldRoot forKey:@"VIMDevelopmentSourceRoot"];
        else [defaults removeObjectForKey:@"VIMDevelopmentSourceRoot"];
        [defaults setBool:oldSkip forKey:@"VIMSkipPowerConfirmation"];
        [NSFileManager.defaultManager removeItemAtURL:rootURL error:nil];
    }

    if (gFailures == 0) {
        printf("PASS: test-perf-monitor-late-attach (late attach, restart re-attach, cross-VM idle adoption & standalone registration all passed!)\n");
        return 0;
    }
    fprintf(stderr, "FAILED: test-perf-monitor-late-attach (%d failure(s))\n", gFailures);
    return 1;
}}
