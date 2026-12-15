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
