// Include the same private functions as VIMMachine, with a test-only rule trace.
static NSMutableArray<NSString *> *machineValidationTrace;
#define VIM_TRACE_RULE(key) [machineValidationTrace addObject:(key)]
#import "VIMMachineValidation.h"
#undef VIM_TRACE_RULE

static void CheckSettingValue(NSDictionary *base, NSString *key, id value, BOOL expected) {
    NSMutableDictionary *candidate = [base mutableCopy];
    candidate[key] = value;
    NSError *error = nil;
    NSDictionary *changes = ValidatedSettings(@{key:value}, base, nil, &error);
    NSCAssert(SettingsValid(candidate) == expected && (changes != nil) == expected &&
              (expected ? !error : error.userInfo[@"Setting"] != nil),
              @"Full and incremental validation disagree with expected %d for %@ = %@ (%@)", expected, key, value, error);
}

static void CheckSettingRules(NSDictionary *windows, NSDictionary *mac) {
    // Independent list of writable fields. Adding a rule or losing an editable
    // setting requires updating its accepted and rejected test data.
    NSDictionary *samples = @{
        @"CPUCount":@64, @"MemoryMiB":@1048576, @"CPUBackend":@"hybrid", @"X87Mode":@"accurate",
        @"MouseRegionAccommodation":@"automatic", @"InputReleaseShortcut":@"command-option",
        @"NetworkMode":@"bridged", @"BridgeInterface":@"en0", @"NetworkAdapter":@"e1000",
        @"NetworkConnected":@1, @"MACAddress":@"52:54:00:12:34:56",
        @"SSHEnabled":@NO, @"SSHPort":@1024, @"FileSharingEnabled":@0, @"FileSharingPort":@65535,
        @"Description":@"", @"OpticalMedia":@"", @"AdditionalMedia":@[@"", @"/a", @"/b"],
        @"SharedFoldersEnabled":@YES, @"SharedFolders":@[@{@"Name":@"Offline", @"Path":@"/offline", @"ReadOnly":@1}],
        @"PriorityExecutables":@[@{@"Name":@"App.exe", @"Enabled":@0, @"Level":@"high"}],
        @"DisplayMode":@"space", @"DisplayScalingFilter":@"fsr1", @"DisplayFSRSharpness":@50,
        @"DisplayRefreshRate":@"60", @"DisplayAdaptiveRefresh":@YES,
        @"DiskBus":@"nvme", @"WindowsGPU":@"virtio-gpu", @"VirtIOGPUBackend":@"dxmt",
        @"TPMEnabled":@YES, @"SecureBootEnabled":@NO, @"DriverSignatureCompat":@"whitelist",
        @"RelativeMouseRawInput":@YES, @"AudioOutputDevice":@"", @"AudioInputDevice":@"",
        @"AudioEnabled":@1.0, @"RetinaEnabled":@YES, @"AutoDisplayScalingEnabled":@NO,
        @"ClipboardSyncEnabled":@0, @"ClipboardEnabled":@1, @"AutoFitEnabled":@1, @"DynamicResolutionEnabled":@0,
        @"PassthroughOpenGLEnabled":@NO, @"Win11AutoUnattend":@NO, @"XPAutoUnattend":@NO, @"PassPowerStatus":@YES,
        @"WindowsFirmware":@"uefi32",
    };
    NSCAssert([EditableSettingKeys() isEqualToSet:[NSSet setWithArray:samples.allKeys]],
              @"Every editable setting requires a tested value rule");
    for (NSString *key in samples) {
        NSDictionary *base = [key isEqual:@"PassthroughOpenGLEnabled"] ? mac : windows;
        CheckSettingValue(base, key, samples[key], YES);
        CheckSettingValue(base, key, NSNull.null, NO);
    }
    NSDictionary *package = @{@"DiskFormat":@"raw", @"DiskExternal":@0, @"FirmwareSource":@"seabios", @"UEFIFirmware":@""};
    for (NSString *key in package) {
        NSMutableDictionary *candidate = [windows mutableCopy];
        candidate[key] = package[key];
        NSCAssert(SettingsValid(candidate) && !ValidatedSettings(@{key:package[key]}, windows, nil, NULL),
                  @"Only packages may specify %@", key);
        candidate[key] = @2;
        NSCAssert(!SettingsValid(candidate), @"Invalid package-only value for %@", key);
    }
    NSCAssert((!SettingsValid(@{@"CPUCount":@1}) && !SettingsValid(@{@"MemoryMiB":@1024})),
              @"Both CPU count and memory are required");
    NSError *error = nil;
    NSDictionary *rejected = ValidatedSettings(@{@"CPUCount":@4, @"DragAndDropEnabled":@NO}, windows, nil, &error);
    NSCAssert(!rejected && [error.userInfo[@"Setting"] isEqual:@"DragAndDropEnabled"],
              @"An unsupported setting rejects the whole request");
    printf("PASS: %lu editable rules and %lu protected package rules\n",
           (unsigned long)samples.count, (unsigned long)package.count);
}

static void CheckSettingBounds(NSDictionary *windows, NSDictionary *mac) {
    CheckSettingValue(windows, @"CPUCount", @1, YES);
    CheckSettingValue(windows, @"MemoryMiB", @1024, YES);
    CheckSettingValue(windows, @"MACAddress", @"", YES);
    CheckSettingValue(windows, @"PassPowerStatus", @0.0, YES);
    CheckSettingValue(mac, @"PassPowerStatus", @NO, YES);
    NSDictionary *xp = @{@"Guest":@"winxp", @"MemoryMiB":@512, @"CPUCount":@1};
    CheckSettingValue(xp, @"MemoryMiB", @512, YES);
    CheckSettingValue(xp, @"MemoryMiB", @511, NO);
    CheckSettingValue(windows, @"DiskBus", @"ide", YES);
    CheckSettingValue(windows, @"DiskBus", @"nvme", YES);
    CheckSettingValue(windows, @"WindowsGPU", @"vmware-svga", YES);
    CheckSettingValue(windows, @"WindowsGPU", @"virtio-gpu", YES);
    CheckSettingValue(windows, @"VirtIOGPUBackend", @"auto", YES);
    CheckSettingValue(windows, @"VirtIOGPUBackend", @"d3dmetal", YES);
    CheckSettingValue(windows, @"DisplayScalingFilter", @"linear", YES);
    CheckSettingValue(windows, @"DisplayScalingFilter", @"nearest", YES);
    CheckSettingValue(windows, @"DisplayScalingFilter", @"fsr1", YES);
    CheckSettingValue(windows, @"DisplayFSRSharpness", @0, YES);
    CheckSettingValue(windows, @"DisplayFSRSharpness", @100, YES);
    CheckSettingValue(windows, @"DriverSignatureCompat", @"off", YES);
    CheckSettingValue(windows, @"DriverSignatureCompat", @"whitelist", YES);
    CheckSettingValue(windows, @"DriverSignatureCompat", @"permissive", YES);
    NSDictionary *invalid = @{
        @"CPUCount":@[@0, @65, @1.5, @"2"], @"MemoryMiB":@[@1023, @1048577, @4096.5],
        @"SSHPort":@[@1023, @65536, @2222.5], @"FileSharingPort":@[@0, @"1445"],
        @"ClipboardEnabled":@[@2, @"1", @0.5], @"PassPowerStatus":@[@-1, @"true"],
        @"DiskBus":@[@"scsi"], @"WindowsGPU":@[@"bochs"], @"VirtIOGPUBackend":@[@"vkd3d"],
        @"DriverSignatureCompat":@[@"bypass"], @"DisplayFSRSharpness":@[@-1, @101, @50.5, @"50"],
        @"DisplayRefreshRate":@[@60, @"100"], @"DisplayScalingFilter":@[@"bicubic", @1],
        @"MACAddress":@[@"01:00:00:00:00:00", @"00:00:00:00:00:00"],
        @"OpticalMedia":@[@"relative.iso"], @"AdditionalMedia":@[@[@"", @"", @"", @""], @[@"relative"]],
        @"SharedFolders":@[@[@{@"Name":@"..", @"Path":@"/a"}], @[@{@"Name":@"A", @"Path":@"a"}],
                           @[@{@"Name":@"A/B", @"Path":@"/b"}], @[@{@"Name":@"A", @"Path":@"/a", @"ReadOnly":@2}]],
        @"PriorityExecutables":@[@[@{@"Name":@"a,b"}], @[@{@"Name":@"app", @"Level":@"low"}],
                                 @[@{@"Name":@"app", @"Enabled":@"1"}]],
    };
    for (NSString *key in invalid)
        for (id value in invalid[key]) CheckSettingValue(windows, key, value, NO);
    NSDictionary *lengths = @{@"Description":@4096, @"BridgeInterface":@64, @"AudioInputDevice":@1024, @"AudioOutputDevice":@1024};
    for (NSString *key in lengths) {
        NSString *limit = [@"" stringByPaddingToLength:[lengths[key] unsignedIntegerValue] withString:@"x" startingAtIndex:0];
        CheckSettingValue(windows, key, limit, YES);
        CheckSettingValue(windows, key, [limit stringByAppendingString:@"x"], NO);
    }

    NSMutableDictionary *legacy = [mac mutableCopy];
    legacy[@"PassPowerStatus"] = @YES;
    NSCAssert(SettingsValid(legacy) && !ValidatedSettings(@{@"PassPowerStatus":@YES}, mac, nil, NULL),
              @"Legacy package reads retain battery values. Enabling requires a Windows guest");
    legacy = [windows mutableCopy];
    legacy[@"PassthroughOpenGLEnabled"] = @NO;
    NSCAssert(SettingsValid(legacy) && !ValidatedSettings(@{@"PassthroughOpenGLEnabled":@NO}, windows, nil, NULL),
              @"Legacy package reads retain renderer values. Writes require Mojave");
    legacy = [windows mutableCopy];
    legacy[@"WindowsGPU"] = @"qxl";
    NSCAssert(SettingsValid(legacy) && !ValidatedSettings(@{@"WindowsGPU":@"qxl"}, windows, nil, NULL),
              @"Legacy package reads retain qxl for fallback. New writes cannot select qxl");
    puts("PASS: numeric, enum, media, folder, executable and guest limits");
}

static void CheckSettingAliases(NSDictionary *windows, NSDictionary *mac) {
    NSCAssert(!ValidatedSettings(@{@"AutoTier3AOTOnIdleAC":@YES}, windows, nil, NULL), @"Unsupported optimizer control");
    NSDictionary *pairs = @{@"AutoFitEnabled":@"DynamicResolutionEnabled", @"ClipboardSyncEnabled":@"ClipboardEnabled"};
    for (NSString *primary in pairs) {
        NSString *legacy = pairs[primary];
        NSDictionary *expected = @{primary:@1, legacy:@1};
        for (NSString *key in @[primary, legacy]) {
            NSDictionary *single = @{key:@1};
            NSCAssert([ValidatedSettings(single, windows, nil, NULL) isEqual:expected], @"%@ submits its pair", key);
            NSCAssert([ValidatedSettings(single, mac, nil, NULL) isEqual:single], @"%@ remains independent on macOS", key);
            NSCAssert([SettingGroup(key, @"win7") isEqual:primary], @"Read both Windows names together");
        }
        NSMutableDictionary *historical = [windows mutableCopy];
        NSDictionary *conflict = @{primary:@1, legacy:@0};
        [historical addEntriesFromDictionary:conflict];
        NSCAssert(SettingsValid(historical) && !ValidatedSettings(conflict, windows, nil, NULL) &&
                  [ValidatedSettings(@{@"CPUCount":@8}, historical, nil, NULL) isEqual:@{@"CPUCount":@8}],
                  @"Conflicting legacy package values survive unrelated edits. New pairs must agree");
    }
    machineValidationTrace = [NSMutableArray array];
    NSDictionary *changes = ValidatedSettings(@{@"AutoFitEnabled":@YES}, windows, @{@"SSHEnabled":@[]}, NULL);
    NSArray *trace = [machineValidationTrace sortedArrayUsingSelector:@selector(compare:)];
    machineValidationTrace = nil;
    NSCAssert((changes.count == 2 && [trace isEqual:@[@"AutoFitEnabled", @"DynamicResolutionEnabled"]]),
              @"Auto-Fit must run only two field validators, got %@", trace);
    printf("PASS: alias normalization and Auto-Fit rule trace [%s]\n", [trace componentsJoinedByString:@", "].UTF8String);
}

static void CheckForwardingRules(NSDictionary *windows) {
    CheckSettingValue(windows, @"SSHEnabled", @YES, NO);
    CheckSettingValue(windows, @"FileSharingEnabled", @YES, NO);
    NSDictionary *forwarding = @{@"SSHEnabled":@YES, @"SSHPort":@2222, @"FileSharingEnabled":@YES, @"FileSharingPort":@1445};
    NSMutableDictionary *base = [windows mutableCopy];
    [base addEntriesFromDictionary:forwarding];
    NSDictionary *swap = @{@"SSHPort":@1445, @"FileSharingPort":@2222};
    NSMutableArray *requests = [NSMutableArray arrayWithObjects:swap, forwarding, nil];
    for (NSString *key in forwarding) [requests addObject:@{key:forwarding[key]}];
    for (NSDictionary *request in requests) {
        machineValidationTrace = [NSMutableArray array];
        NSDictionary *changes = ValidatedSettings(request, base, nil, NULL);
        NSArray *trace = machineValidationTrace;
        machineValidationTrace = nil;
        NSCAssert([changes isEqual:request] && trace.count == request.count + 1 && [trace.lastObject isEqual:@"Forwarding"],
                  @"Each forwarding trigger runs the combined dependency once, got %@", trace);
    }
    CheckSettingValue(base, @"SSHPort", @1445, NO);
    CheckSettingValue(base, @"FileSharingPort", @2222, NO);
    for (NSString *flag in @[@"SSHEnabled", @"FileSharingEnabled"]) {
        NSDictionary *pending = @{flag:@NO, @"SSHPort":@1445};
        NSCAssert(!ValidatedSettings(@{flag:@YES}, base, pending, NULL), @"Enabling detects queued conflicts");
        NSCAssert(ValidatedSettings(@{flag:@NO}, base, pending, NULL), @"Disabled service may share an assigned port");
    }
    NSDictionary *bad = @{@"SSHEnabled":@[]};
    NSCAssert(!ValidatedSettings(@{@"FileSharingPort":@8888}, base, bad, NULL) &&
              ValidatedSettings(@{@"SSHEnabled":@NO}, base, bad, NULL), @"Bad pending context can be corrected safely");
    puts("PASS: all four forwarding triggers, atomic swap and pending value precedence");
}

static void TestMachineValidation(void) {
    NSDictionary *windows = @{@"Guest":@"win7", @"CPUCount":@2, @"MemoryMiB":@4096};
    NSDictionary *mac = @{@"Guest":@"mojave", @"CPUCount":@2, @"MemoryMiB":@4096};
    CheckSettingRules(windows, mac);
    CheckSettingBounds(windows, mac);
    CheckSettingAliases(windows, mac);
    CheckForwardingRules(windows);
}
