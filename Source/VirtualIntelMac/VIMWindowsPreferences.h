#pragma once
#import "VIMWindowsProfiles.h"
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
    if ([raw isEqual:@"virtio-gpu"] || [raw isEqual:@"virtio-vga-gl"] || [raw isEqual:@"virtio-vga"] || [raw isEqual:@"virtio-gpu-gl"] || [raw isEqual:@"neptune"])
        return @"virtio-gpu";
    if ([raw isEqual:@"vga"] || [raw isEqual:@"std"]) return @"vga";
    return @"vmware-svga";
}

static inline NSString *VIMEffectiveVirtIOGPUBackend(NSDictionary *configuration, NSDictionary<NSString *, NSString *> *environment) {
    NSString *override = environment[@"VIM_VIRTIO_DX_BACKEND"] ?: environment[@"VAG_DIRECTX_BACKEND"];
    id saved = configuration[@"VirtIOGPUBackend"] ?: configuration[@"NeptuneBackend"];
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

// The profile also accepts legacy WindowsImageArchitecture and WindowsFirmware.
static inline BOOL VIMWindowsIs32BitGuest(NSString *guest, NSDictionary *configuration) {
    return [VIMWindowsCanonicalArch(guest, configuration) isEqual:@"x86"];
}

static inline BOOL VIMWindowsSupportsHighVRAM(NSString *guest, NSDictionary *configuration) {
    return VIMWindowsMaxVRAMMiBForHostMemory(guest, configuration, VIMWindowsHostPhysicalMemoryMiB()) > 2048;
}
