#pragma once
#import <Foundation/Foundation.h>

// Runtime gates for 2.3 features. Snapshots, Performance HUD, and Multiple
// Libraries default to YES unless explicitly set to NO in NSUserDefaults.
// Suspend & Instant Resume defaults to NO (not used with Windows Neptune GPU).

#define VIM_FEATURE_FLAG_DEFAULT_OFF(name, key) \
    static inline BOOL name(void) { return [NSUserDefaults.standardUserDefaults boolForKey:key]; }

#define VIM_FEATURE_FLAG_DEFAULT_ON(name, key) \
    static inline BOOL name(void) { \
        id value = [NSUserDefaults.standardUserDefaults objectForKey:key]; \
        return value ? [value boolValue] : YES; \
    }

VIM_FEATURE_FLAG_DEFAULT_OFF(VIMSuspendResumeEnabled, @"VIMEnableSuspendResume")
VIM_FEATURE_FLAG_DEFAULT_ON(VIMSnapshotsEnabled, @"VIMEnableSnapshots")
VIM_FEATURE_FLAG_DEFAULT_OFF(VIMSharedFoldersEnabled, @"VIMEnableSharedFolders")
VIM_FEATURE_FLAG_DEFAULT_OFF(VIMDragAndDropEnabled, @"VIMEnableDragAndDrop")
VIM_FEATURE_FLAG_DEFAULT_ON(VIMPerformanceHUDEnabled, @"VIMEnablePerformanceHUD")
VIM_FEATURE_FLAG_DEFAULT_OFF(VIMMultipleDisplaysEnabled, @"VIMEnableMultipleDisplays")
VIM_FEATURE_FLAG_DEFAULT_ON(VIMMultipleLibrariesEnabled, @"VIMEnableMultipleLibraries")

#undef VIM_FEATURE_FLAG_DEFAULT_OFF
#undef VIM_FEATURE_FLAG_DEFAULT_ON
