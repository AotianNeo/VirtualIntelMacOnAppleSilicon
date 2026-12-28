// Private to VIMMachine and the machine configuration probe. No file or guest access.
#pragma once
#import "VIMImageSlots.h"
#import "VIMLocalization.h"
#import "VIMNetworkDefaults.h"
#import "VIMWindowsPreferences.h"

static BOOL ValidSettingBoolean(id value) {
    return [value isKindOfClass:NSNumber.class] && ([value doubleValue] == 0 || [value doubleValue] == 1);
}

static BOOL ValidSettingInteger(id value, NSInteger minimum, NSInteger maximum) {
    return [value isKindOfClass:NSNumber.class] && [value doubleValue] == [value integerValue] &&
           [value integerValue] >= minimum && [value integerValue] <= maximum;
}

static BOOL ValidMediaPath(id path) {
    return [path isKindOfClass:NSString.class] && (![path length] || [path isAbsolutePath]);
}

static BOOL ValidPackageOrAbsoluteMediaPath(id path) {
    if (![path isKindOfClass:NSString.class]) return NO;
    NSString *value = (NSString *)path;
    if (!value.length) return YES;
    return value.length <= 4096 && ![[value pathComponents] containsObject:@".."];
}

static BOOL ValidSharedFolder(id item) {
    if (![item isKindOfClass:NSDictionary.class]) return NO;
    NSString *name = item[@"Name"], *path = item[@"Path"];
    return [name isKindOfClass:NSString.class] && name.length && name.length <= 255 &&
           ![name isEqual:@"."] && ![name isEqual:@".."] &&
           [name rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/\\:\0"]].location == NSNotFound &&
           [path isKindOfClass:NSString.class] && path.isAbsolutePath && path.length <= 4096 &&
           (!item[@"ReadOnly"] || ValidSettingBoolean(item[@"ReadOnly"]));
}

static BOOL ValidPriorityExecutable(id item) {
    if (![item isKindOfClass:NSDictionary.class]) return NO;
    NSString *name = item[@"Name"];
    return [name isKindOfClass:NSString.class] && name.length && name.length <= 128 &&
           [name rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/\\,;\n\r\t\0"]].location == NSNotFound &&
           (!item[@"Enabled"] || ValidSettingBoolean(item[@"Enabled"])) &&
           (!item[@"Level"] || [@[@"max", @"high", @"tier3"] containsObject:item[@"Level"]]);
}

typedef BOOL (^VIMSettingRule)(id value, NSString *guest);

static VIMSettingRule SettingChoice(NSArray<NSString *> *choices) {
    return ^BOOL(id value, NSString *guest) { return [choices containsObject:value]; };
}

static VIMSettingRule SettingText(NSUInteger limit) {
    return ^BOOL(id value, NSString *guest) {
        return [value isKindOfClass:NSString.class] && [value length] <= limit;
    };
}

// Registration here grants write access. Package-only rules are added separately.
static NSDictionary<NSString *, VIMSettingRule> *EditableSettingRules(void) {
    static NSDictionary *rules;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        VIMSettingRule flag = ^BOOL(id value, NSString *guest) { return ValidSettingBoolean(value); };
        VIMSettingRule port = ^BOOL(id value, NSString *guest) { return ValidSettingInteger(value, 1024, 65535); };
        rules = @{
            @"CPUCount": ^BOOL(id value, NSString *guest) { return ValidSettingInteger(value, 1, 64); },
            @"MemoryMiB": ^BOOL(id value, NSString *guest) {
                return ValidSettingInteger(value, VIMIsXPWindowsGuest(guest) ? 512 : 1024, 1048576);
            },
            @"CPUBackend": SettingChoice(@[@"hybrid", @"tcg"]),
            @"X87Mode": SettingChoice(@[@"accurate", @"balanced", @"fast"]),
            @"MouseRegionAccommodation": SettingChoice(@[@"automatic", @"on", @"off"]),
            @"InputReleaseShortcut": SettingChoice(@[@"command-option", @"control-option"]),
            @"NetworkMode": SettingChoice(@[@"shared", @"host", @"bridged"]),
            @"BridgeInterface": SettingText(64),
            @"NetworkAdapter": SettingChoice(@[@"e1000", @"e1000e", @"virtio-net-pci", @"rtl8139", @"e1000-82545em"]),
            @"NetworkConnected": flag,
            @"MACAddress": ^BOOL(id value, NSString *guest) {
                return [value isKindOfClass:NSString.class] && (![value length] || VIMNetworkMACAddressIsValid(value));
            },
            @"SSHEnabled": flag, @"SSHPort": port,
            @"FileSharingEnabled": flag, @"FileSharingPort": port,
            @"Description": SettingText(4096),
            @"OpticalMedia": ^BOOL(id value, NSString *guest) { return ValidMediaPath(value); },
            @"AdditionalMedia": ^BOOL(id value, NSString *guest) {
                if (![value isKindOfClass:NSArray.class] || [value count] >= VIMImageSlotCount) return NO;
                for (id path in value) if (!ValidMediaPath(path)) return NO;
                return YES;
            },
            @"SharedFoldersEnabled": flag,
            @"SharedFolders": ^BOOL(id value, NSString *guest) {
                if (![value isKindOfClass:NSArray.class]) return NO;
                for (id item in value) if (!ValidSharedFolder(item)) return NO;
                return YES;
            },
            @"PriorityExecutables": ^BOOL(id value, NSString *guest) {
                if (![value isKindOfClass:NSArray.class] || [value count] > 128) return NO;
                for (id item in value) if (!ValidPriorityExecutable(item)) return NO;
                return YES;
            },
            @"WindowsKeyboardMapping": SettingChoice(@[@"default", @"swap", @"command-to-control"]),
            @"ModernHTTPSEnabled": flag,
            @"SharedFolderBackend": SettingChoice(@[@"auto", @"virtiofs", @"webdav"]),
            @"DisplayMetalFXSharpness": ^BOOL(id value, NSString *guest) { return ValidSettingInteger(value, 0, 100); },
            @"AutoFitWidth": ^BOOL(id value, NSString *guest) { return ValidSettingInteger(value, 0, 8192); },
            @"AutoFitHeight": ^BOOL(id value, NSString *guest) { return ValidSettingInteger(value, 0, 8192); },
            @"NeptuneBackend": SettingChoice(@[@"dxmt", @"d3dmetal"]),
            @"DismissedGuestToolsVersion": SettingText(256),
            @"GuestToolsFirstRunPromptDismissed": flag,
            @"DisplayMode": SettingChoice(@[@"retina", @"scaled", @"space"]),
            @"DisplayScalingFilter": SettingChoice(@[@"auto", @"linear", @"nearest", @"metalfx", @"fsr1"]),
            @"DisplayFSRSharpness": ^BOOL(id value, NSString *guest) { return ValidSettingInteger(value, 0, 100); },
            @"DisplayRefreshRate": SettingChoice(@[@"auto", @"60", @"75", @"90", @"120", @"144"]),
            @"DisplayAdaptiveRefresh": flag,
            @"DiskBus": SettingChoice(@[@"virtio", @"virtio-blk", @"virtio-scsi", @"ahci", @"ide", @"nvme"]),
            @"WindowsGPU": SettingChoice(@[@"vmware-svga", @"virtio-gpu", @"svga", @"vga"]),
            @"VirtIOGPUBackend": SettingChoice(@[@"auto", @"dxmt", @"d3dmetal"]),
            @"WindowsVRAMMiB": ^BOOL(id value, NSString *guest) {
                (void)guest;
                if (!ValidSettingInteger(value, 2048, 8192)) return NO;
                NSUInteger v = [value unsignedIntegerValue];
                return v == 2048 || v == 4096 || v == 8192;
            },
            @"TPMEnabled": flag,
            @"SecureBootEnabled": flag,
            @"DriverSignatureCompat": SettingChoice(@[@"off", @"whitelist", @"permissive"]),
            @"RelativeMouseRawInput": flag,
            @"AudioOutputDevice": SettingText(1024), @"AudioInputDevice": SettingText(1024),
            @"AudioEnabled": flag, @"RetinaEnabled": flag, @"AutoDisplayScalingEnabled": flag,
            @"ClipboardSyncEnabled": flag, @"ClipboardEnabled": flag,
            @"AutoFitEnabled": flag, @"DynamicResolutionEnabled": flag,
            @"PassthroughOpenGLEnabled": flag, @"Win11AutoUnattend": flag, @"XPAutoUnattend": flag, @"PassPowerStatus": flag,
            @"WindowsFirmware": ^BOOL(id value, NSString *guest) {
                return VIMIsWindowsGuest(guest) && [VIMWindowsFirmwareModes() containsObject:value];
            },
        };
    });
    return rules;
}

static NSSet<NSString *> *EditableSettingKeys(void) {
    static NSSet *keys;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ keys = [NSSet setWithArray:EditableSettingRules().allKeys]; });
    return keys;
}

static NSDictionary<NSString *, VIMSettingRule> *PackageSettingRules(void) {
    static NSDictionary *rules;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSMutableDictionary *all = [EditableSettingRules() mutableCopy];
        all[@"DiskFormat"] = SettingChoice(@[@"raw", @"qcow2"]);
        all[@"DiskExternal"] = ^BOOL(id value, NSString *guest) { return ValidSettingBoolean(value); };
        all[@"FirmwareSource"] = SettingChoice(@[@"application", @"package", @"seabios", @"ovmf", @"uefi", @"ovmf-x64", @"ovmf-ia32"]);
        all[@"UEFIFirmware"] = SettingText(1024);
        // Legacy read alias: allow existing VM plists with "qxl" to validate so VIMEffectiveWindowsGPU() falls back to vmware-svga.
        all[@"WindowsGPU"] = SettingChoice(@[@"vmware-svga", @"virtio-gpu", @"svga", @"qxl", @"vga", @"neptune", @"virtio-vga-gl"]);
        all[@"GuestArch"] = SettingChoice(@[@"x86", @"x64"]);
        all[@"GuestVersion"] = ^BOOL(id value, NSString *guest) {
            if (![value isKindOfClass:NSString.class]) return NO;
            NSString *str = (NSString *)value;
            if (!str.length) return YES;
            return str.length <= 64 && VIMWindowsParseNTVersionString(str, guest, nil, NULL, NULL);
        };
        all[@"GuestBuild"] = ^BOOL(id value, NSString *guest) {
            if ([value isKindOfClass:NSString.class]) {
                NSString *str = (NSString *)value;
                if (!str.length) return YES;
                return str.length <= 64 && VIMWindowsParseNTVersionString(str, guest, nil, NULL, NULL);
            }
            return VIMWindowsExtractIntegerNumber(value, 1, 999999, NULL);
        };
        all[@"MachineChipset"] = SettingChoice(@[@"pc", @"q35"]);
        all[@"StorageBus"] = all[@"DiskBus"];
        all[@"AudioDevice"] = SettingChoice(@[@"ac97", @"es1370", @"usb-audio", @"intel-hda", @"ich9-intel-hda"]);
        all[@"ExpressSetupISO"] = ^BOOL(id value, NSString *guest) {
            (void)guest;
            return ValidPackageOrAbsoluteMediaPath(value);
        };
        all[@"ExpressFloppy"] = ^BOOL(id value, NSString *guest) {
            (void)guest;
            return ValidPackageOrAbsoluteMediaPath(value);
        };
        rules = [all copy];
    });
    return rules;
}


static NSArray *ForwardingKeys(void) {
    return @[@"SSHEnabled", @"SSHPort", @"FileSharingEnabled", @"FileSharingPort"];
}

// The flat queue has no transaction boundaries. Read related values as one unit.
static inline NSString *SettingGroup(NSString *key, NSString *guest) {
    if ([ForwardingKeys() containsObject:key]) return @"Forwarding";
    if ([key isEqual:@"SharedFoldersEnabled"]) return @"SharedFolders";
    if (VIMIsWindowsGuest(guest)) key = VIMWindowsPreferenceKey(key);
    return key;
}

// Reasons and setting identifiers are stable across locales. Keep the original
// file error for diagnostics without presenting its paths in a sheet.
static NSError *MachineSettingsError(NSString *reason, NSString *key, NSString *message, NSError *underlying) {
    NSMutableDictionary *info = [@{@"Reason":reason, @"Setting":key, NSLocalizedDescriptionKey:message} mutableCopy];
    if (underlying) info[NSUnderlyingErrorKey] = underlying;
    return [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1 userInfo:info];
}

static BOOL SettingError(NSError **error, NSString *reason, NSString *key, NSString *message) {
    if (error) *error = MachineSettingsError(reason, key, message, nil);
    return NO;
}

// An unsupported key can come from a hand-written queue. Display only a
// plausible identifier, never arbitrary text or a private path.
static NSString *DisplaySetting(NSString *key) {
    if (![key isKindOfClass:NSString.class] || !key.length || key.length > 64 ||
        [key rangeOfCharacterFromSet:NSCharacterSet.alphanumericCharacterSet.invertedSet].location != NSNotFound)
        return @"Settings";
    return key;
}

static void UnsupportedSetting(NSError **error, id key) {
    SettingError(error, @"Unsupported", [key isKindOfClass:NSString.class] ? key : @"Settings",
                 [NSString stringWithFormat:VIMLocalized(@"vimmachine.unsupported-key", @"The setting “%@” is not supported."), DisplaySetting(key)]);
}

static BOOL SettingValueValid(NSString *key, id value, NSString *guest, NSError **error) {
#ifdef VIM_TRACE_RULE
    VIM_TRACE_RULE(key);
#endif
    VIMSettingRule rule = PackageSettingRules()[key];
    if (rule && rule(value, guest)) return YES;
    return SettingError(error, @"InvalidValue", key, [NSString stringWithFormat:VIMLocalized(@"vimmachine.invalid-setting", @"Invalid value for %@."), key]);
}

// Only these four fields can change the forwarding outcome. Overlay the entire
// submitted group before comparing ports, including when swapping their values.
static BOOL ForwardingValid(NSDictionary *base, NSDictionary *pending, NSDictionary *changes, NSError **error) {
#ifdef VIM_TRACE_RULE
    VIM_TRACE_RULE(@"Forwarding");
#endif
    NSMutableDictionary *final = [NSMutableDictionary dictionary];
    for (NSString *key in ForwardingKeys()) {
        // The base and submitted values have already passed their field rules.
        // An untouched legacy queue member can still be malformed.
        if (!changes[key] && pending[key] && !SettingValueValid(key, pending[key], base[@"Guest"], error)) return NO;
        final[key] = changes[key] ?: pending[key] ?: base[key];
    }
    BOOL ssh = [final[@"SSHEnabled"] boolValue], sharing = [final[@"FileSharingEnabled"] boolValue];
    if (ssh && !final[@"SSHPort"])
        return SettingError(error, @"MissingPort", @"SSHPort", VIMLocalized(@"vimmachine.ssh-port-required", @"Remote Login requires an SSH port."));
    if (sharing && !final[@"FileSharingPort"])
        return SettingError(error, @"MissingPort", @"FileSharingPort", VIMLocalized(@"vimmachine.sharing-port-required", @"File Sharing requires a port."));
    if (ssh && sharing && [final[@"SSHPort"] isEqual:final[@"FileSharingPort"]])
        return SettingError(error, @"Conflict", @"Forwarding", VIMLocalized(@"vimmachine.conflicting-ports", @"Remote Login and File Sharing must use different ports."));
    return YES;
}

// Full package reads preserve historical keys and do not impose write policy.
static BOOL SettingsValid(NSDictionary *c) {
    if (!c[@"CPUCount"] || !c[@"MemoryMiB"]) return NO;
    for (NSString *key in PackageSettingRules())
        if (c[key] && !SettingValueValid(key, c[key], c[@"Guest"], NULL)) return NO;
    return ForwardingValid(c, nil, nil, NULL);
}

// 'pending' is the raw Settings dictionary. Never normalize unrelated legacy
// values or materialize defaults in the returned write set.
static NSDictionary *ValidatedSettings(NSDictionary *request, NSDictionary *base, NSDictionary *pending, NSError **error) {
    if (![request isKindOfClass:NSDictionary.class]) {
        UnsupportedSetting(error, @"Settings");
        return nil;
    }
    NSSet *allowed = EditableSettingKeys();
    for (id key in request) {
        if (![allowed containsObject:key]) {
            UnsupportedSetting(error, key);
            return nil;
        }
    }
    NSString *guest = base[@"Guest"];
    NSMutableDictionary *changes = [request mutableCopy];
    if (VIMIsWindowsGuest(guest)) {
        NSDictionary *pairs = WindowsSettingPairs();
        for (NSString *primary in pairs) {
            NSString *legacy = pairs[primary];
            id value = changes[primary] ?: changes[legacy];
            if (!value) continue;
            if (changes[legacy] && ![value isEqual:changes[legacy]]) {
                SettingError(error, @"Conflict", primary, [NSString stringWithFormat:VIMLocalized(@"vimmachine.conflicting-aliases", @"%@ and %@ must have the same value."), primary, legacy]);
                return nil;
            }
            changes[primary] = changes[legacy] = value;
        }
    }
    if (changes[@"PassthroughOpenGLEnabled"] && ![guest isEqual:@"mojave"]) {
        SettingError(error, @"GuestRestriction", @"PassthroughOpenGLEnabled", VIMLocalized(@"vimmachine.the-opengl-renderer-selection-is-available-for-mojave-only", @"The OpenGL renderer selection is available for Mojave only."));
        return nil;
    }
    BOOL checkForwarding = NO;
    for (NSString *key in changes) {
        if (!SettingValueValid(key, changes[key], guest, error)) return nil;
        if ([ForwardingKeys() containsObject:key]) checkForwarding = YES;
    }
    if ([changes[@"WindowsGPU"] isEqual:@"qxl"]) {
        SettingError(error, @"InvalidValue", @"WindowsGPU", [NSString stringWithFormat:VIMLocalized(@"vimmachine.invalid-setting", @"Invalid value for %@."), @"WindowsGPU"]);
        return nil;
    }
    if ([changes[@"PassPowerStatus"] boolValue] && !VIMGuestSupportsBatteryPassthrough(guest)) {
        SettingError(error, @"GuestRestriction", @"PassPowerStatus", VIMLocalized(@"vimmachine.battery-passthrough-is-not-supported-for-this-guest", @"Battery status passthrough is only available for Windows virtual machines."));
        return nil;
    }
    if (checkForwarding && !ForwardingValid(base, pending, changes, error)) return nil;
    return [changes copy];
}
