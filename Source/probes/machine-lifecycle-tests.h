#import "windows-sharing-fixture.h"
#import "VIMMachineCollections.h"
#include <sys/stat.h>

// Exercise persistence through the same entry points used by the editor and
// the session. Each Windows fixture owns a private package and lock files.
static void CheckSettingsWriters(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                              legacyOnly:YES locked:YES];
    @try {
        VIMMachine *first = fixture.machine, *second = [VIMMachine loadURL:first.URL error:nil];
        NSDictionary *launch = first.configuration;
        NSURL *pending = [first.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
        NSMutableDictionary *seed = [fixture.snapshot[@"Pending"] mutableCopy];
        seed[@"Metadata"] = @{@"Revision":@7};
        NSCAssert(second && [seed writeToURL:pending atomically:YES] && [first rename:@"Queued" error:nil],
                  @"Seed two writers, a queued description, metadata and a rename");
        VIMSettingsResult *result = [second saveSettingsWithResult:@{@"DynamicResolutionEnabled":@YES}];
        NSCAssert((result.state == VIMSettingsQueued && !result.error &&
                   [result.changes isEqual:@{@"AutoFitEnabled":@YES, @"DynamicResolutionEnabled":@YES}] &&
                   [result.previousValues isEqual:@{@"AutoFitEnabled":NSNull.null, @"DynamicResolutionEnabled":@NO}]),
                  @"A live edit records both keys and distinguishes absent from false");
        result = [first saveSettingsWithResult:@{@"Description":@"Revised", @"SSHEnabled":@YES, @"SSHPort":@1445}];
        NSCAssert(result.state == VIMSettingsQueued && !result.error &&
                  [result.previousValues[@"Description"] isEqual:@"Existing edit"],
                  @"Previous values include another writer's pending work");
        NSDictionary *staged = fixture.snapshot;
        NSCAssert([staged[@"Pending"][@"Metadata"] isEqual:seed[@"Metadata"]] &&
                  [staged[@"Pending"][@"RequestedBundleName"] isEqual:@"Queued"] &&
                  [staged[@"Machine"] isEqual:launch] && [first.configuration isEqual:launch] &&
                  [second.configuration isEqual:launch], @"Staging preserves metadata and launch snapshots");
        NSData *bytes = [NSData dataWithContentsOfURL:pending];
        result = [second saveSettingsWithResult:@{@"FileSharingEnabled":@YES, @"CPUCount":@8}];
        NSCAssert(result.state == VIMSettingsRejected && [result.error.userInfo[@"Setting"] isEqual:@"Forwarding"] &&
                  [[NSData dataWithContentsOfURL:pending] isEqual:bytes],
                  @"Queued SSH port blocks a conflicting enable and the entire accompanying CPU edit");

        [fixture unlock];
        NSURL *lock = [first.URL URLByAppendingPathComponent:@"State/Configuration.lock"];
        int fd = open(lock.fileSystemRepresentation, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        NSCAssert(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0, @"Hold configuration lock");
        @try {
            result = [first saveSettingsWithResult:@{@"CPUCount":@8}];
            NSCAssert(result.state == VIMSettingsRejected && [result.error.userInfo[@"Reason"] isEqual:@"ConfigurationLock"] &&
                      [result.error.userInfo[@"Setting"] isEqual:@"CPUCount"] && result.error.userInfo[NSUnderlyingErrorKey] &&
                      ![second applyPendingChanges:nil] &&
                      [[NSData dataWithContentsOfURL:pending] isEqual:bytes] && [fixture.snapshot isEqual:staged],
                      @"Busy configuration lock prevents staging and publication");
            result = [first saveEditWithResult:VIMSharingPreferenceEdit(@"ClipboardSyncEnabled", nil)];
            NSCAssert(result.state == VIMSettingsRejected && [result.error.userInfo[@"Setting"] isEqual:@"ClipboardSyncEnabled"] &&
                      [result.error.localizedDescription containsString:@"ClipboardSyncEnabled"] &&
                      [fixture.snapshot isEqual:staged], @"Even a lock failure before the builder runs names the setting");
        } @finally { close(fd); }
        NSMutableDictionary *expected = [launch mutableCopy];
        [expected addEntriesFromDictionary:@{@"Description":@"Revised", @"AutoFitEnabled":@YES,
            @"DynamicResolutionEnabled":@YES, @"SSHEnabled":@YES, @"SSHPort":@1445}];
        NSCAssert([first applyPendingChanges:nil] && [first.name isEqual:@"Queued"] &&
                  [first.configuration isEqual:expected] && ![fixture.snapshot[@"Pending"] count],
                  @"Retry publishes the complete batch after shutdown");
        VIMMachine *stale = [VIMMachine loadURL:first.URL error:nil];
        NSCAssert([stale.configuration isEqual:expected] && [first saveSettings:@{@"CPUCount":@6} error:nil],
                  @"A second stopped writer starts from the published package");
        result = [stale saveSettingsWithResult:@{@"ClipboardEnabled":@NO}];
        [expected addEntriesFromDictionary:@{@"CPUCount":@6, @"ClipboardEnabled":@NO, @"ClipboardSyncEnabled":@NO}];
        NSCAssert(result.state == VIMSettingsPublished && !result.error &&
                  [[VIMMachine loadURL:first.URL error:nil].configuration isEqual:expected],
                  @"An older model preserves a newer writer's published edit");
    } @finally { [fixture tearDown]; }
    puts("PASS: queued and published results, two writers, lock contention, rename and retry");
}

static void CheckPendingGroups(NSURL *root) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                              legacyOnly:NO locked:NO];
    @try {
        VIMMachine *machine = fixture.machine;
        NSURL *pending = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
        NSDictionary *base = machine.configuration;
        NSMutableDictionary *expected = [base mutableCopy];
        expected[@"Description"] = @"Independent";
        for (NSDictionary *bad in @[
            @{@"DragAndDropEnabled":@YES}, @{@"CPUCount":@0}, @{@"PassthroughOpenGLEnabled":@NO},
            @{@"ClipboardEnabled":@NO, @"ClipboardSyncEnabled":@YES},
            @{@"AutoFitEnabled":@YES, @"DynamicResolutionEnabled":@"yes"},
            @{@"SSHEnabled":@YES, @"FileSharingEnabled":@YES, @"SSHPort":@1445},
            @{@"SharedFoldersEnabled":@NO, @"SharedFolders":@[@{}]}
        ]) {
            NSMutableDictionary *values = [bad mutableCopy];
            values[@"Description"] = expected[@"Description"];
            NSDictionary *queue = @{@"Settings":values, @"RequestedBundleName":@"Waiting"};
            NSCAssert([queue writeToURL:pending atomically:YES], @"Write legacy queue");
            NSData *bytes = [NSData dataWithContentsOfURL:pending];
            NSError *readError = nil, *publishError = nil;
            NSCAssert([[machine editableConfigurationWithError:&readError] isEqual:expected] &&
                      readError.userInfo[@"Setting"] && [machine.configuration isEqual:base],
                      @"Editor isolates the invalid group %@ and reports it", bad.allKeys);
            NSCAssert(![machine applyPendingChanges:&publishError] &&
                      [publishError.userInfo[@"Reason"] isEqual:@"Queued"] && publishError.userInfo[@"RetryMachine"] == machine &&
                      [publishError.userInfo[@"Setting"] isEqual:readError.userInfo[@"Setting"]] &&
                      [[NSData dataWithContentsOfURL:pending] isEqual:bytes] && [fixture.snapshot[@"Machine"] isEqual:base],
                      @"No partial publication or relocation when %@ is invalid", bad.allKeys);
        }
        NSDictionary *legacy = @{@"Settings":@{@"DynamicResolutionEnabled":@YES, @"ClipboardEnabled":@"bad"},
                                 @"RequestedBundleName":@"Repaired", @"Metadata":@"keep"};
        NSCAssert([legacy writeToURL:pending atomically:YES], @"Write single-name legacy preferences");
        VIMSettingsResult *result = [machine saveSettingsWithResult:@{@"Description":@"Independent"}];
        [expected addEntriesFromDictionary:@{@"AutoFitEnabled":@YES, @"DynamicResolutionEnabled":@YES}];
        NSDictionary *blocked = fixture.snapshot;
        NSCAssert(result.state == VIMSettingsQueued && [result.error.userInfo[@"Reason"] isEqual:@"Queued"] &&
                  [SettingGroup(result.error.userInfo[@"Setting"], machine.guest) isEqual:@"ClipboardSyncEnabled"] &&
                  [machine.editableConfiguration isEqual:expected] && [blocked[@"Machine"] isEqual:base] &&
                  [blocked[@"Pending"][@"Metadata"] isEqual:@"keep"] &&
                  [blocked[@"Pending"][@"Settings"][@"ClipboardEnabled"] isEqual:@"bad"] &&
                  !blocked[@"Pending"][@"Settings"][@"AutoFitEnabled"],
                  @"Valid work is durable while a legacy value blocks publication. Raw unrelated keys survive");
        NSError *error = nil;
        NSCAssert(![machine saveSettings:@{@"AudioEnabled":@YES} error:&error] && error.userInfo[@"Setting"] &&
                  [machine.editableConfiguration[@"AudioEnabled"] isEqual:@YES],
                  @"The compatibility wrapper reports the publication error and leaves accepted work queued");
        result = [machine saveSettingsWithResult:@{@"ClipboardSyncEnabled":@NO}];
        [expected addEntriesFromDictionary:@{@"ClipboardSyncEnabled":@NO, @"ClipboardEnabled":@NO, @"AudioEnabled":@YES}];
        NSCAssert(result.state == VIMSettingsPublished && !result.error && [machine.name isEqual:@"Repaired"] &&
                  ![fixture.snapshot[@"Pending"] count] && [[VIMMachine loadURL:machine.URL error:nil].configuration isEqual:expected],
                  @"Replacing a bad alias publishes the entire corrected queue");
    } @finally { [fixture tearDown]; }

    NSURL *mac = Fixture(root, @"Battery Replay");
    VIMMachine *machine = [VIMMachine loadURL:mac error:nil];
    NSDictionary *queue = @{@"Settings":@{@"PassPowerStatus":@YES, @"ClipboardEnabled":@NO}};
    NSURL *pending = [mac URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
    NSError *error = nil;
    NSCAssert([queue writeToURL:pending atomically:YES] && ![machine applyPendingChanges:&error] &&
              [error.userInfo[@"Setting"] isEqual:@"PassPowerStatus"] && !machine.editableConfiguration[@"PassPowerStatus"] &&
              !machine.editableConfiguration[@"ClipboardSyncEnabled"] && [machine.editableConfiguration[@"ClipboardEnabled"] isEqual:@NO],
              @"Replay enforces the macOS battery restriction independently of the macOS clipboard");
    puts("PASS: independent pending groups, guest restrictions, blocked publication and corrective edits");
}

static void CheckConfigurationRecovery(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                              legacyOnly:NO locked:NO];
    @try {
        VIMMachine *machine = fixture.machine;
        NSURL *base = [machine.URL URLByAppendingPathComponent:@"Machine.plist"];
        NSURL *pending = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
        NSFileManager *fm = NSFileManager.defaultManager;
        NSError *pendingError = nil;
        for (id malformed in @[[@"<plist>" dataUsingEncoding:NSUTF8StringEncoding], @[], @{@"Settings":@[]},
                               @{@"RequestedBundleName":@"../escape"}]) {
            NSCAssert([malformed writeToURL:pending atomically:YES], @"Seed malformed pending file");
            NSData *bytes = [NSData dataWithContentsOfURL:pending];
            NSError *error = nil;
            NSCAssert([[machine editableConfigurationWithError:&error] isEqual:machine.configuration] && error &&
                      ![machine saveSettings:@{@"CPUCount":@8} error:nil] && ![machine rename:@"Lost" error:nil] &&
                      ![machine applyPendingChanges:&error] && [error.userInfo[@"Reason"] isEqual:@"PendingInvalid"] &&
                      !error.userInfo[@"RetryMachine"] && [[NSData dataWithContentsOfURL:pending] isEqual:bytes],
                      @"Malformed pending files must survive reads, edits, renames and publication intact");
            if (!pendingError) pendingError = error;
        }
        NSCAssert([fm removeItemAtURL:pending error:nil] &&
                  [fm createDirectoryAtURL:pending withIntermediateDirectories:NO attributes:nil error:nil],
                  @"Put an unreadable entry at the queue path");
        VIMSettingsResult *result = [machine saveSettingsWithResult:@{@"CPUCount":@8}];
        BOOL directory = NO;
        NSCAssert(result.state == VIMSettingsRejected && result.error && ![machine applyPendingChanges:nil] &&
                  [fm fileExistsAtPath:pending.path isDirectory:&directory] && directory,
                  @"An unreadable entry must never be treated as a missing queue");
        NSCAssert([fm removeItemAtURL:pending error:nil], @"Restore the fixture");
        NSDictionary *queue = @{@"Settings":@{@"Description":@"Preserve"}};
        NSCAssert([queue writeToURL:pending atomically:YES], @"Seed pending work before replacing the base");
        NSData *bytes = [NSData dataWithContentsOfURL:pending];
        for (NSDictionary *mutation in @[@{@"DiskFormat":@"unknown"}, @{@"Identifier":NSUUID.UUID.UUIDString}]) {
            NSMutableDictionary *replacement = [machine.configuration mutableCopy];
            [replacement addEntriesFromDictionary:mutation];
            NSCAssert([replacement writeToURL:base atomically:YES], @"Replace the disk baseline");
            result = [machine saveSettingsWithResult:@{@"CPUCount":@8}];
            NSCAssert(result.state == VIMSettingsRejected && result.error &&
                      ![result.error.localizedDescription isEqual:pendingError.localizedDescription] &&
                      ![machine rename:@"Lost" error:nil] && ![machine applyPendingChanges:nil] &&
                      [[NSData dataWithContentsOfURL:pending] isEqual:bytes] && [fixture.snapshot[@"Machine"] isEqual:replacement],
                      @"Reject a corrupt or different machine without touching either plist");
        }
        NSMutableDictionary *external = [machine.configuration mutableCopy];
        external[@"SSHPort"] = @1445;
        queue = @{@"Settings":@{@"SSHEnabled":@YES, @"FileSharingEnabled":@YES}};
        NSCAssert([queue writeToURL:pending atomically:YES] && [external writeToURL:base atomically:YES],
                  @"A newer valid baseline introduces a conflict only when combined with pending work");
        NSError *error = nil;
        NSCAssert(![machine applyPendingChanges:&error] && [error.userInfo[@"Setting"] isEqual:@"Forwarding"] &&
                  [fixture.snapshot[@"Machine"] isEqual:external] && [fixture.snapshot[@"Pending"] isEqual:queue],
                  @"Publication rechecks queued dependencies against the latest trusted base");
        result = [machine saveSettingsWithResult:@{@"FileSharingPort":@2222}];
        [external addEntriesFromDictionary:queue[@"Settings"]];
        external[@"FileSharingPort"] = @2222;
        NSCAssert(result.state == VIMSettingsPublished && !result.error && [machine.configuration isEqual:external],
                  @"A corrective port edit combines both queued flags with the latest assignment");
    } @finally { [fixture tearDown]; }
    puts("PASS: malformed and unreadable queues, changed package validation and identity checks");
}

// The probe build of VIMMachine.m calls the same trace as the pure rule tests.
void VIMRecordSettingRule(NSString *key) {
    [machineValidationTrace addObject:key];
}

@interface VIMMachine (PublicationProbe)
- (BOOL)publishPendingForLaunch:(BOOL)launch result:(VIMSettingsResult *)result error:(NSError **)error;
- (BOOL)retirePublishedQueue:(NSDictionary *)queue key:(NSString *)key error:(NSError **)error;
@end

@interface InterleavedMachine : VIMMachine
@property(copy) void (^beforePublication)(void);
@property BOOL failCleanup;
@end

@implementation InterleavedMachine
- (BOOL)publishPendingForLaunch:(BOOL)launch result:(VIMSettingsResult *)result error:(NSError **)error {
    if (self.beforePublication) self.beforePublication();
    return [super publishPendingForLaunch:launch result:result error:error];
}
- (BOOL)retirePublishedQueue:(NSDictionary *)queue key:(NSString *)key error:(NSError **)error {
    if (!self.failCleanup) return [super retirePublishedQueue:queue key:key error:error];
    NSURL *state = [self.URL URLByAppendingPathComponent:@"State"];
    NSCAssert(chmod(state.fileSystemRepresentation, 0500) == 0, @"Protect only the disposable queue directory");
    @try { return [super retirePublishedQueue:queue key:key error:error]; }
    @finally { NSCAssert(chmod(state.fileSystemRepresentation, 0700) == 0, @"Restore fixture access"); }
}
@end

static void CheckSettingsFailures(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:InterleavedMachine.class
                                                                          legacyOnly:NO locked:NO];
    InterleavedMachine *machine = (InterleavedMachine *)fixture.machine;
    __block NSUInteger notices = 0;
    id token = [NSNotificationCenter.defaultCenter addObserverForName:VIMMachineSettingsChanged object:machine
        queue:nil usingBlock:^(NSNotification *note) { notices++; }];
    @try {
        NSDictionary *before = fixture.snapshot;
        for (NSArray *sample in @[
            @[@{@"CPUCount":@8, @"DragAndDropEnabled":@NO}, @"Unsupported", @"DragAndDropEnabled"],
            @[@{@"CPUCount":@8, @"MemoryMiB":@1}, @"InvalidValue", @"MemoryMiB"],
            @[@{@"SSHEnabled":@YES, @"FileSharingEnabled":@YES, @"SSHPort":@1445}, @"Conflict", @"Forwarding"]
        ]) {
            VIMSettingsResult *result = [machine saveSettingsWithResult:sample[0]];
            NSCAssert(result.state == VIMSettingsRejected && [result.error.userInfo[@"Reason"] isEqual:sample[1]] &&
                      [result.error.userInfo[@"Setting"] isEqual:sample[2]] && [fixture.snapshot isEqual:before] && !notices,
                      @"Structured rejection of the whole edit for %@", sample[2]);
        }
        VIMSettingsResult *result = [machine saveSettingsWithResult:@{fixture.root.path:@YES}];
        NSCAssert(![result.error.localizedDescription containsString:fixture.root.path], @"Never display a path-like key");

        NSURL *state = [machine.URL URLByAppendingPathComponent:@"State"];
        NSCAssert(chmod(state.fileSystemRepresentation, 0500) == 0, @"Deny atomic queue replacement");
        @try { result = [machine saveEditWithResult:VIMAddSharedFolder(fixture.addURL)]; }
        @finally { NSCAssert(chmod(state.fileSystemRepresentation, 0700) == 0, @"Restore queue access"); }
        NSCAssert(result.state == VIMSettingsRejected && [result.error.userInfo[@"Reason"] isEqual:@"PendingWrite"] &&
                  [result.error.userInfo[@"Setting"] isEqual:@"SharedFolders"] && result.error.userInfo[NSUnderlyingErrorKey] &&
                  ![result.error.localizedDescription containsString:fixture.root.path] && !notices && [fixture.snapshot isEqual:before],
                  @"A file error before staging changes neither plist and posts no notification");

        NSCAssert(chmod(machine.URL.fileSystemRepresentation, 0500) == 0, @"Deny just the base replacement");
        @try { result = [machine saveEditWithResult:VIMSharingPreferenceEdit(@"AutoFitEnabled", nil)]; }
        @finally { NSCAssert(chmod(machine.URL.fileSystemRepresentation, 0700) == 0, @"Restore package access"); }
        NSError *cause = result.error.userInfo[NSUnderlyingErrorKey];
        NSCAssert(result.state == VIMSettingsQueued && [result.error.userInfo[@"Reason"] isEqual:@"Queued"] &&
                  [result.error.userInfo[@"Setting"] isEqual:@"AutoFitEnabled"] && result.error.userInfo[@"RetryMachine"] == machine &&
                  [cause.userInfo[@"Reason"] isEqual:@"BaseWrite"] && cause.userInfo[NSUnderlyingErrorKey] &&
                  ![result.error.localizedDescription containsString:fixture.root.path] && notices == 1 &&
                  [before[@"Machine"] isEqual:fixture.snapshot[@"Machine"]] &&
                  [fixture.snapshot[@"Pending"][@"Settings"] isEqual:result.changes] && [machine.editableConfiguration[@"AutoFitEnabled"] boolValue],
                  @"A failed base write leaves a durable accepted edit with an actionable publication diagnostic");
        NSCAssert([machine retrySettingsError:result.error error:nil] && notices == 1 && ![fixture.snapshot[@"Pending"] count] &&
                  [fixture.snapshot[@"Machine"][@"AutoFitEnabled"] boolValue], @"Publish without repeating the toggle");
        NSCAssert([machine saveSettings:@{@"AutoFitEnabled":@NO} error:nil] &&
                  [machine retrySettingsError:result.error error:nil] && notices == 2 &&
                  ![fixture.snapshot[@"Machine"][@"AutoFitEnabled"] boolValue], @"A delayed retry cannot overwrite a newer edit");
    } @finally { [NSNotificationCenter.defaultCenter removeObserver:token]; [fixture tearDown]; }
    puts("PASS: structured errors, redaction, failed queue and base writes, publication retry without replay");
}

static void CheckCleanupRetry(void) {
    for (NSString *mode in @[@"retry", @"newer", @"scan"]) {
        WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:InterleavedMachine.class
                                                                              legacyOnly:NO locked:YES];
        @try {
            InterleavedMachine *machine = (InterleavedMachine *)fixture.machine;
            NSURL *occupied = [fixture.root URLByAppendingPathComponent:@"Work.vintelmac"];
            NSCAssert([NSFileManager.defaultManager createDirectoryAtURL:occupied withIntermediateDirectories:NO attributes:nil error:nil] &&
                      [machine rename:@"Work" error:nil], @"Queue a rename with a collision");
            [fixture unlock];
            machine.failCleanup = YES;
            VIMSettingsResult *result = [machine saveEditWithResult:VIMAddSharedFolder(fixture.addURL)];
            machine.failCleanup = NO;
            NSDictionary *saved = fixture.snapshot[@"Machine"];
            NSCAssert(result.state == VIMSettingsPublished && [result.error.userInfo[@"Reason"] isEqual:@"Cleanup"] &&
                      result.error.userInfo[@"RetryMachine"] == machine && result.error.userInfo[NSUnderlyingErrorKey] &&
                      ![result.error.localizedDescription containsString:fixture.root.path] && [machine.name isEqual:@"Work 2"] &&
                      [saved isEqual:machine.configuration] && [saved[@"SharedFolders"] count] == 3 &&
                      [fixture.snapshot[@"Pending"][@"Settings"][@"SharedFolders"] isEqual:saved[@"SharedFolders"]],
                      @"Cleanup failure keeps both the durable publication and its residual queue");
            if ([mode isEqual:@"newer"]) {
                NSURL *file = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
                NSMutableDictionary *newer = [fixture.snapshot[@"Pending"] mutableCopy];
                newer[@"Settings"] = @{@"CPUCount":@7};
                newer[@"RequestedBundleName"] = @"Newer";
                newer[@"Metadata"] = @"Preserve";
                NSError *error = nil;
                NSCAssert([newer writeToURL:file atomically:YES] && ![machine retrySettingsError:result.error error:&error] &&
                          [error.userInfo[@"Reason"] isEqual:@"Superseded"] && [fixture.snapshot[@"Pending"] isEqual:newer] &&
                          [fixture.snapshot[@"Machine"] isEqual:saved] && [machine.name isEqual:@"Work 2"],
                          @"A cleanup retry cannot publish or delete newer work");
                continue;
            }
            if ([mode isEqual:@"scan"]) {
                VIMMachine *fresh = [VIMMachine loadURL:machine.URL error:nil];
                NSCAssert([fresh applyPendingChanges:nil] && [fresh.URL.path isEqual:machine.URL.path], @"Fresh scan never renames twice");
            } else {
                NSCAssert([machine retrySettingsError:result.error error:nil] && [machine retrySettingsError:result.error error:nil],
                          @"The same cleanup receipt can safely be retried");
            }
            NSCAssert([fixture.snapshot[@"Machine"] isEqual:saved] && ![fixture.snapshot[@"Pending"] count] &&
                      [machine.name isEqual:@"Work 2"], @"No duplicate folders or repeated renames");
        } @finally { [fixture tearDown]; }
    }
    puts("PASS: saved base with cleanup failure, conditional retry, newer queue and collision-safe rename replay");
}

static void CheckDelayedPublication(void) {
    for (NSString *mode in @[@"busy", @"blocked", @"cleanup"]) {
        BOOL busy = [mode isEqual:@"busy"], cleanup = [mode isEqual:@"cleanup"];
        WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:InterleavedMachine.class
                                                                              legacyOnly:YES locked:busy];
        InterleavedMachine *machine = (InterleavedMachine *)fixture.machine;
        __block NSUInteger notices = 0;
        id observer = [NSNotificationCenter.defaultCenter addObserverForName:VIMMachineSettingsChanged object:machine
            queue:nil usingBlock:^(NSNotification *note) { notices++; }];
        @try {
            NSURL *pending = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
            NSDictionary *newer = @{@"Settings":@{@"ClipboardEnabled":@YES, @"CPUCount":@(busy || cleanup ? 6 : 0)}};
            machine.beforePublication = ^{
                NSCAssert([newer writeToURL:pending atomically:YES], @"A legacy writer overtakes the clipboard edit");
            };
            machine.failCleanup = cleanup;
            VIMSettingsResult *edit = [machine saveEditWithResult:VIMSharingPreferenceEdit(@"ClipboardSyncEnabled", @NO)];
            machine.beforePublication = nil;
            machine.failCleanup = NO;
            NSCAssert(edit.state == VIMSettingsSuperseded && [edit.error.userInfo[@"Reason"] isEqual:@"Superseded"] &&
                      !notices && [fixture.snapshot[@"Pending"] isEqual:newer] &&
                      [machine.editableConfiguration[@"ClipboardSyncEnabled"] isEqual:@YES],
                      @"No stale preference notification when publication is %@", mode);
            if (cleanup) {
                NSError *cause = edit.error.userInfo[NSUnderlyingErrorKey];
                NSCAssert([cause.userInfo[@"Reason"] isEqual:@"Cleanup"] && [machine.configuration[@"CPUCount"] isEqual:@6] &&
                          [machine retrySettingsError:edit.error error:nil] && ![fixture.snapshot[@"Pending"] count],
                          @"A combined warning permits only cleanup of the newer publication");
            }
            if (busy) {
                VIMMachine *other = [VIMMachine loadURL:machine.URL error:nil];
                NSArray *folders = other.editableConfiguration[@"SharedFolders"];
                machine.beforePublication = ^{
                    NSCAssert([other saveCollectionEdit:VIMChangeSharedFolder(folders[1], @NO) error:nil],
                              @"A separate edit affects only the offline folder");
                };
                edit = [machine saveEditWithResult:VIMChangeSharedFolder(folders[0], @YES)];
                NSArray *current = machine.editableConfiguration[@"SharedFolders"];
                NSCAssert(edit.state == VIMSettingsQueued && !edit.error && notices == 1 &&
                          [current[0][@"ReadOnly"] boolValue] && ![current[1][@"ReadOnly"] boolValue],
                          @"An unrelated row cannot supersede the selected share");
            }
        } @finally { [NSNotificationCenter.defaultCenter removeObserver:observer]; [fixture tearDown]; }
    }
    puts("PASS: newer edits during busy, blocked and cleanup paths, independent folder changes");
}

static void CheckStopRetry(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                          legacyOnly:YES locked:YES];
    VIMMachine *machine = fixture.machine;
    __block NSDictionary *last = nil;
    id observer = [NSNotificationCenter.defaultCenter addObserverForName:VIMMachineSettingsChanged object:machine
        queue:nil usingBlock:^(NSNotification *note) { last = note.userInfo; }];
    @try {
        NSCAssert([machine saveSettings:@{@"CPUCount":@6} error:nil] && ![last[@"PublishedKeys"] count],
                  @"Library hardware remains unchanged during live staging");
        [fixture unlock];
        last = nil;
        NSError *failure = nil;
        NSCAssert(chmod(machine.URL.fileSystemRepresentation, 0500) == 0, @"Block stopped publication");
        @try {
            NSCAssert(![machine applyPendingChanges:&failure] && [failure.userInfo[@"Reason"] isEqual:@"Queued"] &&
                      failure.userInfo[@"RetryMachine"] == machine && !last, @"A verified queue is retryable on stop");
        } @finally { NSCAssert(chmod(machine.URL.fileSystemRepresentation, 0700) == 0, @"Restore package access"); }
        NSCAssert([machine retrySettingsError:failure error:nil] && [last[@"PublishedKeys"] containsObject:@"CPUCount"] &&
                  [last[@"Changes"] isEqual:@{@"CPUCount":@6}] && [machine.configuration[@"CPUCount"] isEqual:@6],
                  @"Explicit retry refreshes published hardware without replaying ordinary preferences");
    } @finally { [NSNotificationCenter.defaultCenter removeObserver:observer]; [fixture tearDown]; }
    puts("PASS: publication retry after shutdown refreshes newly published hardware");
}

static void CheckPublicationScope(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:InterleavedMachine.class
                                                                              legacyOnly:NO locked:NO];
    @try {
        InterleavedMachine *machine = (InterleavedMachine *)fixture.machine;
        NSURL *file = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
        VIMSettingsResult *result = [machine saveSettingsWithResult:@{}];
        NSCAssert(result.state == VIMSettingsUnchanged && !result.error && ![fixture.snapshot[@"Pending"] count],
                  @"An empty edit succeeds without writing a queue");

        machineValidationTrace = [NSMutableArray array];
        result = [machine saveSettingsWithResult:@{@"AutoFitEnabled":@YES}];
        NSArray *rules = [machineValidationTrace sortedArrayUsingSelector:@selector(compare:)];
        machineValidationTrace = nil;
        NSCAssert((result.state == VIMSettingsPublished && !result.error &&
                   [rules isEqual:@[@"AutoFitEnabled", @"AutoFitEnabled", @"DynamicResolutionEnabled", @"DynamicResolutionEnabled"]]),
                  @"Staging and stopped publication each check only the two values, got %@", rules);

        NSDictionary *legacy = @{@"Settings":@{@"DynamicResolutionEnabled":@NO}};
        NSCAssert([legacy writeToURL:file atomically:YES], @"Queue a legacy-only value");
        machineValidationTrace = [NSMutableArray array];
        result = [machine saveSettingsWithResult:@{@"AutoFitEnabled":@YES}];
        NSCAssert((machineValidationTrace.count == 4 && !result.error &&
                  [result.previousValues isEqual:@{@"AutoFitEnabled":@NO, @"DynamicResolutionEnabled":@NO}]),
                  @"Reuse the published baseline and record the prior logical Windows edit");
        machineValidationTrace = nil;

        VIMMachine *other = [VIMMachine loadURL:machine.URL error:nil];
        machine.beforePublication = ^{
            NSCAssert([other saveSettings:@{@"CPUCount":@8} error:nil],
                      @"A second writer can acquire both locks between staging and publication");
        };
        result = [machine saveSettingsWithResult:@{@"CPUCount":@6}];
        NSCAssert(result.state == VIMSettingsSuperseded && [result.error.userInfo[@"Setting"] isEqual:@"CPUCount"] &&
                  [machine.configuration[@"CPUCount"] isEqual:@8] && ![fixture.snapshot[@"Pending"] count],
                  @"A superseded edit cannot be reported as the published value");
    } @finally { machineValidationTrace = nil; [fixture tearDown]; }
    puts("PASS: stopped save trace, previous aliases and a newer edit between locks");
}

static void CheckLaunchConfiguration(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                              legacyOnly:NO locked:NO];
    @try {
        VIMMachine *machine = fixture.machine;
        NSError *error = nil;
        NSCAssert([machine prepareConfigurationForLaunch:&error], @"Prepare a valid launch");
        VIMMachine *prepared = [VIMMachine loadURL:machine.URL error:nil];
        int fd = open([machine.URL URLByAppendingPathComponent:@"State/Session.lock"].fileSystemRepresentation, O_RDWR);
        NSCAssert(fd >= 0 && !flock(fd, LOCK_EX | LOCK_NB), @"Hold the real session lock");
        @try {
            NSCAssert([prepared verifyLaunchConfiguration:&error] && ![machine prepareConfigurationForLaunch:&error],
                      @"An unchanged snapshot can start only under its own session lock");
            NSCAssert([machine saveSettings:@{@"CPUCount":@4} error:nil] && ![prepared verifyLaunchConfiguration:&error],
                      @"A late queue must not silently start an older snapshot");
            NSURL *pending = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
            NSDictionary *invalid = @{@"Settings":@{@"CPUCount":@0}};
            NSCAssert([invalid writeToURL:pending atomically:YES] && ![prepared verifyLaunchConfiguration:&error] &&
                      [error.userInfo[@"Setting"] isEqual:@"CPUCount"], @"Name the late invalid setting");
        } @finally { close(fd); }
        NSCAssert(![machine prepareConfigurationForLaunch:&error] && [error.userInfo[@"Setting"] isEqual:@"CPUCount"] &&
                  [machine saveSettings:@{@"CPUCount":@4} error:nil] &&
                  [machine prepareConfigurationForLaunch:&error], @"Restart succeeds after correction");
        fd = open([machine.URL URLByAppendingPathComponent:@"State/Session.lock"].fileSystemRepresentation, O_RDWR);
        NSCAssert(fd >= 0 && !flock(fd, LOCK_EX | LOCK_NB), @"Hold the new session lock");
        @try {
            NSCAssert(![prepared verifyLaunchConfiguration:&error] && [machine verifyLaunchConfiguration:nil],
                      @"Detect a newer base even after a second writer retired the late queue");
        } @finally { close(fd); }
    } @finally { [fixture tearDown]; }
    puts("PASS: launch lock, late queues and changed launch snapshots");
}

static void TestMachineLifecycle(NSURL *root) {
    CheckSettingsFailures();
    CheckCleanupRetry();
    CheckDelayedPublication();
    CheckStopRetry();
    CheckPublicationScope();
    CheckLaunchConfiguration();
    CheckSettingsWriters();
    CheckPendingGroups(root);
    CheckConfigurationRecovery();
}
