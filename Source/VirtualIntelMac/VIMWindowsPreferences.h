#pragma once
#import <Foundation/Foundation.h>

// The primary spelling wins on legacy reads. Only an explicit edit should
// materialize both names in a package.
static inline NSDictionary<NSString *, NSString *> *WindowsSettingPairs(void) {
    static NSDictionary *pairs;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        pairs = @{@"ClipboardSyncEnabled": @"ClipboardEnabled", @"AutoFitEnabled": @"DynamicResolutionEnabled"};
    });
    return pairs;
}

static inline NSString *VIMWindowsPreferenceKey(NSString *key) {
    NSDictionary *pairs = WindowsSettingPairs();
    for (NSString *primary in pairs) if ([key isEqual:pairs[primary]]) return primary;
    return key;
}

static inline BOOL VIMIsSharingPreference(NSString *key, BOOL windows) {
    if (!windows) return [key isEqual:@"ClipboardEnabled"];
    return [key isEqual:@"SharedFoldersEnabled"] || WindowsSettingPairs()[VIMWindowsPreferenceKey(key)] != nil;
}

static inline BOOL VIMWindowsPreferenceEnabled(NSDictionary *configuration, NSString *key) {
    NSString *primary = VIMWindowsPreferenceKey(key);
    NSString *legacy = WindowsSettingPairs()[primary];
    NSNumber *value = configuration[primary] ?: (legacy ? configuration[legacy] : nil);
    return [value isKindOfClass:NSNumber.class] ? value.boolValue : YES;
}

static inline NSString *VIMEffectiveWindowsGPU(NSDictionary *configuration, NSDictionary<NSString *, NSString *> *environment) {
    NSString *override = environment[@"VIM_WINDOWS_GPU"];
    NSString *raw = override.length ? override : configuration[@"WindowsGPU"];
    if ([raw isEqual:@"virtio-gpu"] || [raw isEqual:@"virtio-vga"] || [raw isEqual:@"virtio-gpu-gl"] || [raw isEqual:@"neptune"])
        return @"virtio-gpu";
    if ([raw isEqual:@"vga"] || [raw isEqual:@"std"]) return @"vga";
    return @"vmware-svga";
}

static inline NSString *VIMEffectiveVirtIOGPUBackend(NSDictionary *configuration, NSDictionary<NSString *, NSString *> *environment) {
    NSString *override = environment[@"VIM_VIRTIO_DX_BACKEND"] ?: environment[@"VAG_DIRECTX_BACKEND"];
    id saved = configuration[@"VirtIOGPUBackend"];
    NSString *raw = (override.length ? override : ([saved isKindOfClass:NSString.class] ? (NSString *)saved : nil)).lowercaseString;
    if ([raw isEqual:@"dxmt"] || [raw isEqual:@"d3dmetal"]) return raw;
    return @"auto";
}

static inline NSString *VIMEffectiveDriverSignatureCompat(NSDictionary *configuration, NSDictionary<NSString *, NSString *> *environment) {
    NSString *override = environment[@"LC_HVDBT_DSE_COMPAT"].lowercaseString;
    if ([override isEqual:@"0"] || [override isEqual:@"off"] || [override isEqual:@"false"]) return @"off";
    if ([override isEqual:@"1"] || [override isEqual:@"whitelist"]) return @"whitelist";
    if ([override isEqual:@"2"] || [override isEqual:@"permissive"]) return @"permissive";
    NSString *saved = configuration[@"DriverSignatureCompat"];
    if ([saved isKindOfClass:NSString.class] && [@[@"off", @"whitelist", @"permissive"] containsObject:saved])
        return saved;
    // Default whitelist supports VirtIO-GPU 3D / test-signed drivers safely;
    // untrusted drivers fall through unmodified to CI.dll.
    return @"whitelist";
}

static inline NSString *VIMDriverSignatureCompatEnvValue(NSString *mode) {
    if ([mode isEqual:@"off"]) return @"0";
    if ([mode isEqual:@"permissive"]) return @"2";
    return @"1";
}

// Host-memory-derived Windows VirtIO-GPU (Neptune) VRAM bounds, decoupled from guest RAM.
// - 32-bit x86 guests lock to 2048 MiB (32-bit viogpu3d.sys cannot address >= 4 GiB BAR4).
// - Windows Vista / XP lock to 2048 MiB (Vista WDDM 1.0 WinSAT wraps on 4096 MiB and disables Aero Glass).
// - 64-bit Win7+ on <= 8 GiB Macs default to 2048 MiB and cap at 4096 MiB.
// - 64-bit Win7+ on > 8 GiB Macs default to 4096 MiB and cap at 8192 MiB.
static inline NSUInteger VIMWindowsHostPhysicalMemoryMiB(void) {
    return (NSUInteger)(NSProcessInfo.processInfo.physicalMemory / (1024ULL * 1024ULL));
}

static inline BOOL VIMWindowsIs32BitGuest(NSString *guest, NSDictionary *configuration) {
    if ([guest isEqual:@"winxp"]) return YES;
    id arch = configuration[@"WindowsImageArchitecture"];
    if ([arch isKindOfClass:NSString.class] && [arch isEqual:@"x86"]) return YES;
    id fw = configuration[@"WindowsFirmware"];
    if ([fw isKindOfClass:NSString.class] && [fw isEqual:@"uefi32"]) return YES;
    return NO;
}

static inline BOOL VIMWindowsSupportsHighVRAM(NSString *guest, NSDictionary *configuration) {
    if (VIMWindowsIs32BitGuest(guest, configuration)) return NO;
    return ![@[@"winxp", @"vista"] containsObject:guest ?: @""];
}

static inline NSUInteger VIMWindowsMaxVRAMMiBForHostMemory(NSString *guest,
                                                           NSDictionary *configuration,
                                                           NSUInteger hostMemoryMiB) {
    if (!VIMWindowsSupportsHighVRAM(guest, configuration)) return 2048;
    return (hostMemoryMiB <= 8192) ? 4096 : 8192;
}

static inline NSUInteger VIMWindowsDefaultVRAMMiBForHostMemory(NSString *guest,
                                                               NSDictionary *configuration,
                                                               NSUInteger hostMemoryMiB) {
    if (!VIMWindowsSupportsHighVRAM(guest, configuration)) return 2048;
    // Manual legacy BIOS Win7/8/10 VMs without WindowsImageArchitecture may be 32-bit,
    // where viogpu3d.sys cannot address >= 4 GiB BAR4; default safely to 2048 MiB.
    id arch = configuration[@"WindowsImageArchitecture"];
    id fw = configuration[@"WindowsFirmware"];
    BOOL known64 = [guest isEqual:@"win11"] ||
        ([arch isKindOfClass:NSString.class] &&
         [@[@"x64", @"amd64", @"x86_64"] containsObject:[(NSString *)arch lowercaseString]]);
    BOOL biosOrUnknown = ![fw isKindOfClass:NSString.class] || [(NSString *)fw isEqual:@"bios"];
    if (!known64 && biosOrUnknown) return 2048;
    return (hostMemoryMiB <= 8192) ? 2048 : 4096;
}

static inline NSUInteger VIMWindowsEffectiveVRAMMiBForHostMemory(NSString *guest,
                                                                 NSDictionary *configuration,
                                                                 NSUInteger hostMemoryMiB,
                                                                 NSDictionary<NSString *, NSString *> *environment) {
    if (VIMWindowsIs32BitGuest(guest, configuration)) return 2048;
    NSUInteger maxVRAM = VIMWindowsMaxVRAMMiBForHostMemory(guest, configuration, hostMemoryMiB);
    NSString *envPref = environment[@"VIM_WINDOWS_VRAM_MIB"];
    if ([envPref isKindOfClass:NSString.class] && envPref.length) {
        NSUInteger parsed = (NSUInteger)envPref.integerValue;
        if (parsed == 2048 || parsed == 4096 || parsed == 8192) return MIN(parsed, maxVRAM);
    }
    id raw = configuration[@"WindowsVRAMMiB"];
    if ([raw isKindOfClass:NSNumber.class]) {
        double d = [raw doubleValue];
        if (d == 2048.0 || d == 4096.0 || d == 8192.0) return MIN((NSUInteger)d, maxVRAM);
    }
    return MIN(VIMWindowsDefaultVRAMMiBForHostMemory(guest, configuration, hostMemoryMiB), maxVRAM);
}

static inline NSUInteger VIMWindowsEffectiveVRAMMiB(NSString *guest, NSDictionary *configuration) {
    return VIMWindowsEffectiveVRAMMiBForHostMemory(guest, configuration,
                                                   VIMWindowsHostPhysicalMemoryMiB(),
                                                   NSProcessInfo.processInfo.environment);
}

static inline NSString *VIMWindowsHostMemArgument(NSUInteger vramMiB) {
    NSUInteger gib = (vramMiB == 8192) ? 8 : ((vramMiB == 4096) ? 4 : 2);
    return [NSString stringWithFormat:@"%luG", (unsigned long)gib];
}
