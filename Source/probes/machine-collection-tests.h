#import "VIMMachineCollections.h"
#import "windows-sharing-fixture.h"

static void CheckSharingPreferenceEdits(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
        legacyOnly:NO locked:YES];
    VIMMachine *machine = fixture.machine;
    NSURL *pending = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
    __block NSDictionary *last;
    id observer = [NSNotificationCenter.defaultCenter addObserverForName:VIMMachineSettingsChanged
        object:machine queue:nil usingBlock:^(NSNotification *note) { last = note.userInfo; }];
    @try {
        NSDictionary *legacy = @{@"Settings":@{@"ClipboardEnabled":@NO, @"Guest":@"mojave"}};
        NSCAssert([legacy writeToURL:pending atomically:YES], @"Seed an invalid guest override and a legacy clipboard edit");
        VIMSettingsResult *edit = [machine saveEditWithResult:VIMSharingPreferenceEdit(@"ClipboardEnabled",nil)];
        NSCAssert((edit.state == VIMSettingsQueued && [edit.changes isEqual:@{@"ClipboardEnabled":@YES,
                   @"ClipboardSyncEnabled":@YES}] && [fixture.snapshot[@"Pending"][@"Settings"][@"Guest"] isEqual:@"mojave"] &&
                   ![last[@"PublishedKeys"] count]), @"Toggle the queued name while retaining the trusted guest");
        last = nil;
        edit = [machine saveEditWithResult:VIMSharingPreferenceEdit(@"ClipboardSyncEnabled",@YES)];
        NSCAssert(edit.state == VIMSettingsUnchanged && !last, @"An unchanged pair does not notify");

        [fixture unlock];
        NSDictionary *malformed = @{@"Settings":@{@"CPUCount":@7, @"ClipboardSyncEnabled":@YES, @"ClipboardEnabled":@[]}};
        NSCAssert([malformed writeToURL:pending atomically:YES], @"Seed an invalid pair blocking publication");
        edit = [machine saveEditWithResult:VIMSharingPreferenceEdit(@"ClipboardEnabled",@YES)];
        NSCAssert(edit.state == VIMSettingsPublished && !edit.error && [machine.configuration[@"CPUCount"] isEqual:@7] &&
                  [last[@"Keys"] count] == 2 && ![last[@"Keys"] containsObject:@"CPUCount"] &&
                  [last[@"PublishedKeys"] containsObject:@"CPUCount"],
                  @"Correct invalid pairs even if the displayed fallback matches. Distinguish publication from the action");
    } @finally {
        [NSNotificationCenter.defaultCenter removeObserver:observer];
        [fixture tearDown];
    }
    puts("PASS: effective Windows edits, trusted identity, corrective pairing and publication notifications");
}

static void CheckSharedFolderRecovery(void) {
    for (NSNumber *running in @[@YES, @NO]) {
        WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:InterleavedMachine.class
            legacyOnly:NO locked:running.boolValue configure:^(NSMutableDictionary *config) {
                [config removeObjectForKey:@"SharedFolders"];
                config[@"SharedFoldersEnabled"] = @NO;
            }];
        InterleavedMachine *machine = (InterleavedMachine *)fixture.machine;
        NSURL *pending = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        __block NSUInteger notifications = 0;
        id observer = [center addObserverForName:VIMMachineSettingsChanged object:machine queue:nil
                                     usingBlock:^(NSNotification *note) { notifications++; }];
        @try {
            if (running.boolValue)
                NSCAssert([NSFileManager.defaultManager removeItemAtURL:pending error:nil], @"Begin without a queue");
            NSDictionary *original = fixture.snapshot;
            VIMSettingsResult *added = [machine saveSharingEditWithResult:VIMAddSharedFolder(fixture.addURL)];
            NSCAssert(added.state == (running.boolValue ? VIMSettingsQueued : VIMSettingsPublished) &&
                      added.previousValues[@"SharedFolders"] == NSNull.null &&
                      [added.previousValues[@"SharedFoldersEnabled"] isEqual:@NO] &&
                      [machine sharedFolderEditIsCurrent:added error:nil], @"Record an add with implicit enable");
            NSDictionary *committed = fixture.snapshot;
            NSURL *lock = [machine.URL URLByAppendingPathComponent:running.boolValue
                               ? @"State/Configuration.lock" : @"State/Session.lock"];
            int fd = open(lock.fileSystemRepresentation, O_RDWR | O_CLOEXEC);
            NSCAssert(fd >= 0 && !flock(fd, LOCK_EX | LOCK_NB), @"Prevent reversal");
            @try {
                NSError *failure = nil;
                NSCAssert(![machine restoreSharedFolderEdit:added error:&failure] &&
                          [failure.userInfo[@"Setting"] isEqual:@"SharedFolders"] &&
                          [failure.userInfo[@"Reason"] isEqual:@"FolderRecovery"] &&
                          failure.userInfo[NSUnderlyingErrorKey] && [fixture.snapshot isEqual:committed],
                          @"Contention leaves the exact committed live or published values intact");
            } @finally { close(fd); }
            NSCAssert([machine restoreSharedFolderEdit:added error:nil] && [fixture.snapshot isEqual:original] &&
                      ![NSFileManager.defaultManager fileExistsAtPath:pending.path] &&
                      ![machine restoreSharedFolderEdit:added error:nil] && !notifications,
                      @"Restore absence, including an absent queue, without announcing a successful edit");

            if (!running.boolValue) {
                machine.failCleanup = YES;
                added = [machine saveSharingEditWithResult:VIMAddSharedFolder(fixture.addURL)];
                committed = fixture.snapshot;
                NSCAssert(added.state == VIMSettingsPublished && [added.error.userInfo[@"Reason"] isEqual:@"Cleanup"] &&
                          ![machine restoreSharedFolderEdit:added error:nil] && [fixture.snapshot isEqual:committed],
                          @"Failed retirement must not leave a stale journal that replays a reverted add");
                machine.failCleanup = NO;
                NSCAssert([machine restoreSharedFolderEdit:added error:nil] && [fixture.snapshot isEqual:original] &&
                          ![NSFileManager.defaultManager fileExistsAtPath:pending.path] && !notifications,
                          @"Retire the exact matching journal before restoring absence in the published base");
            }

            VIMMachine *other = [VIMMachine loadURL:machine.URL error:nil];
            added = [machine saveSharingEditWithResult:VIMAddSharedFolder(fixture.addURL)];
            NSCAssert([other saveSettings:@{@"SharedFoldersEnabled":@NO} error:nil], @"Newer enable edit");
            NSDictionary *newer = fixture.snapshot;
            NSError *failure = nil;
            NSCAssert(![machine sharedFolderEditIsCurrent:added error:nil] &&
                      ![machine restoreSharedFolderEdit:added error:&failure] &&
                      [failure.userInfo[@"Reason"] isEqual:@"Superseded"] && [fixture.snapshot isEqual:newer],
                      @"Never reverse half an add and enable when either part has changed");
        } @finally {
            [center removeObserver:observer];
            [fixture tearDown];
        }
    }

    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
        legacyOnly:NO locked:YES];
    @try {
        VIMMachine *machine = fixture.machine, *other = [VIMMachine loadURL:machine.URL error:nil];
        NSDictionary *online = machine.configuration[@"SharedFolders"][0];
        NSDictionary *offline = @{@"Name":@"Backup", @"Path":@"/absent/../backup", @"Tag":@2};
        NSDictionary *last = @{@"Name":@"Last", @"Path":@"/absent/more"};
        NSArray *prior = @[online, offline, last];
        NSCAssert([other saveSettings:@{@"SharedFolders":prior} error:nil], @"Seed existing queued shares");
        VIMSettingsResult *removed = [machine saveSharingEditWithResult:VIMChangeSharedFolder(offline, nil)];
        NSCAssert([other saveCollectionEdit:VIMChangeSharedFolder(online, nil) error:nil] &&
                  [machine sharedFolderEditIsCurrent:removed error:nil] &&
                  [machine restoreSharedFolderEdit:removed error:nil], @"Restore across removal of a preceding row");
        NSCAssert(([fixture.snapshot[@"Pending"][@"Settings"][@"SharedFolders"] isEqual:@[offline, last]]),
                  @"Restore only the target with its original order, absent permission and offline path");
        VIMSettingsResult *permission = [machine saveSharingEditWithResult:VIMChangeSharedFolder(offline, @YES)];
        [fixture unlock];
        NSCAssert([other saveSettings:@{@"CPUCount":@8} error:nil] &&
                  [machine restoreSharedFolderEdit:permission error:nil] &&
                  [machine.configuration[@"CPUCount"] isEqual:@8] &&
                  [machine.configuration[@"SharedFolders"][0] isEqual:offline] &&
                  [machine.configuration isEqual:[VIMMachine loadURL:machine.URL error:nil].configuration],
                  @"A queue published during the live action is restored under both locks against the latest base");
    } @finally { [fixture tearDown]; }
    puts("PASS: guarded folder recovery across locks, prior absence, concurrent edits, publication and cleanup");
}

static void TestMachineCollections(NSURL *root) {
    for (NSNumber *length in @[@254, @255]) {
        NSString *name = [@"a" stringByPaddingToLength:length.unsignedIntegerValue withString:@"a" startingAtIndex:0];
        NSMutableSet *used = [NSMutableSet setWithObject:VIMShareNameKey(name)];
        for (NSUInteger i = 2; i <= 11; i++) {
            NSString *candidate = VIMUniqueShareName(name, used);
            NSString *suffix = [NSString stringWithFormat:@"-%lu", (unsigned long)i];
            NSCAssert(candidate.length == 255 && [candidate hasSuffix:suffix], @"Reserve complete suffix");
            [used addObject:VIMShareNameKey(candidate)];
        }
    }
    NSString *stem = [@"" stringByPaddingToLength:252 withString:@"b" startingAtIndex:0];
    NSString *joined = [stem stringByAppendingString:@"e\u0301X"];
    NSString *result = VIMUniqueShareName(joined, [NSSet setWithObject:VIMShareNameKey(joined)]);
    NSCAssert([result isEqual:[stem stringByAppendingString:@"-2"]], @"Truncate at a complete character");

    CheckSharingPreferenceEdits();
    CheckSharedFolderRecovery();
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
        legacyOnly:NO locked:YES];
    @try {
        NSError *error = nil;
        VIMMachine *a = fixture.machine;
        VIMMachine *b = [VIMMachine loadURL:a.URL error:&error];
        NSCAssert(b, @"Second writer loads: %@", error);
        NSDictionary *launch = a.configuration;
        NSDictionary *online = launch[@"SharedFolders"][0];
        NSDictionary *offline = @{@"Name":@"aDDeD", @"Path":@"/missing/folder/../backup",
                                  @"ReadOnly":@YES, @"Metadata":@{@"keep":@42}};
        NSDictionary *seed = @{@"SharedFolders":@[online, offline], @"SharedFoldersEnabled":@NO};
        VIMCollectionEdit add = VIMAddSharedFolder(fixture.addURL);
        NSCAssert([b saveSettings:seed error:&error] && [a saveCollectionEdit:add error:&error],
                  @"Add uses the latest list and enable state: %@", error);
        NSArray *entries = b.editableConfiguration[@"SharedFolders"];
        NSCAssert(entries.count == 3 && [entries[1] isEqual:offline] && [entries[2][@"Name"] isEqual:@"Added-2"] &&
                  [entries[2][@"Path"] isEqual:fixture.addURL.path] && [b.editableConfiguration[@"SharedFoldersEnabled"] isEqual:@YES],
                  @"Resolve ASCII name collisions against unavailable shares without changing their paths");

        VIMCollectionEdit change = VIMChangeSharedFolder(offline, @NO);
        NSCAssert([b saveCollectionEdit:VIMChangeSharedFolder(online, nil) error:&error] &&
                  [a saveCollectionEdit:change error:&error], @"Removing a different row must not invalidate a selection: %@", error);
        NSMutableDictionary *edited = [offline mutableCopy];
        edited[@"ReadOnly"] = @NO;
        NSArray *after = @[edited, entries[2]];
        NSCAssert([b.editableConfiguration[@"SharedFolders"] isEqual:after], @"Keep unrelated edits, order, paths and metadata");
        NSDictionary *before = fixture.snapshot;
        NSURL *missing = [root URLByAppendingPathComponent:NSUUID.UUID.UUIDString];
        NSCAssert(![b saveCollectionEdit:VIMChangeSharedFolder(offline, nil) error:&error] &&
                  [error.userInfo[@"Setting"] isEqual:@"SharedFolders"] &&
                  ![a saveCollectionEdit:VIMChangeSharedFolder(online, @YES) error:&error] &&
                  ![b saveCollectionEdit:VIMChangeSharedFolder(edited, @2) error:&error] &&
                  ![a saveCollectionEdit:VIMAddSharedFolder(missing) error:&error] && [before isEqual:fixture.snapshot],
                  @"Changed or missing selections and invalid edits leave older queued work intact");
        NSDictionary *replacement = @{@"Name":edited[@"Name"], @"Path":@"/different", @"ReadOnly":@NO};
        NSDictionary *duplicate = @{@"Name":@"ADDED", @"Path":@"/ambiguous"};
        for (NSArray *list in @[@[replacement], @[edited, duplicate]]) {
            NSCAssert([b saveSettings:@{@"SharedFolders":list} error:&error], @"Seed a conflicting target: %@", error);
            before = fixture.snapshot;
            NSCAssert(![a saveCollectionEdit:VIMChangeSharedFolder(edited, nil) error:&error] &&
                      ![a saveCollectionEdit:VIMChangeSharedFolder(edited, @YES) error:&error] &&
                      [before isEqual:fixture.snapshot], @"Reject replaced or ambiguous targets");
        }
        NSCAssert([a saveSettings:@{@"SharedFolders":after} error:&error], @"Restore unique list");

        NSArray *defaults = @[@{@"Name":@"first.exe", @"Metadata":@"keep"}, @{@"Name":@"other.exe", @"Enabled":@NO}];
        VIMCollectionEdit promote = VIMPriorityEdit(defaults, defaults[0], @{@"Level":@"max"});
        NSCAssert([a saveCollectionEdit:VIMPriorityEdit(defaults, defaults[1], @{@"Enabled":@YES}) error:&error] &&
                  [b saveCollectionEdit:promote error:&error], @"Merge priority edits using implicit defaults: %@", error);
        NSArray *priority = a.editableConfiguration[@"PriorityExecutables"];
        NSCAssert([priority[0][@"Level"] isEqual:@"max"] && [priority[0][@"Metadata"] isEqual:@"keep"] &&
                  !priority[0][@"Enabled"] && [priority[1][@"Enabled"] isEqual:@YES], @"Preserve implicit values and metadata");
        before = fixture.snapshot;
        NSCAssert(![a saveCollectionEdit:VIMRestorePriorityDefaults(defaults, defaults) error:&error] &&
                  ![a saveCollectionEdit:VIMPriorityEdit(defaults, defaults[0], nil) error:&error] &&
                  ![a saveCollectionEdit:VIMPriorityEdit(defaults, nil, @{@"Name":@"FIRST.EXE"}) error:&error] &&
                  [before isEqual:fixture.snapshot], @"Reject stale priority resets, removals and duplicate names");
        NSCAssert([a saveCollectionEdit:VIMPriorityEdit(defaults, priority[1], nil) error:&error] &&
                  [b saveCollectionEdit:VIMPriorityEdit(defaults, nil, @{@"Name":@"new.exe"}) error:&error] &&
                  [a.editableConfiguration[@"PriorityExecutables"][1][@"Name"] isEqual:@"new.exe"], @"Remove and add one executable");

        VIMCollectionEdit insert = VIMImageSlotEdit(3, @"", @"/images/third.iso");
        NSCAssert([b saveCollectionEdit:VIMImageSlotEdit(1, @"", @"/images/first.iso") error:&error] &&
                  [a saveCollectionEdit:insert error:&error], @"Independent slots merge across writers: %@", error);
        NSArray *images = @[@"/images/first.iso", @"", @"/images/third.iso"];
        NSCAssert([b.editableConfiguration[@"AdditionalMedia"] isEqual:images], @"Retain the earlier slot");
        before = fixture.snapshot;
        NSCAssert(![b saveCollectionEdit:insert error:&error] && [before isEqual:fixture.snapshot],
                  @"Reject changes when the displayed slot has been replaced");
        NSDictionary *removed = @{@1:@"/images/previous.iso", @3:@"/images/third.iso"};
        NSCAssert([b saveCollectionEdit:VIMForgetImages(removed) error:&error] &&
                  [a.editableConfiguration[@"AdditionalMedia"] isEqual:@[@"/images/first.iso"]],
                  @"Background cleanup skips newer selections and trims cleared slots");

        NSDictionary *queued = a.editableConfiguration;
        NSCAssert([launch isEqual:a.configuration] && [launch isEqual:b.configuration], @"Launch snapshots stay frozen");
        [fixture unlock];
        NSCAssert([b applyPendingChanges:&error] && [[[VIMMachine loadURL:a.URL error:&error] configuration] isEqual:queued],
                  @"Publish and reopen all independent collection changes: %@", error);
    } @finally {
        [fixture tearDown];
    }
    puts("PASS: two-writer folder, priority and image edits preserve independent changes and reject stale selections");
}
