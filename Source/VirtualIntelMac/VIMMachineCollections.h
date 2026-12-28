#pragma once
#import "VIMMachine.h"
#import "VIMImageSlots.h"
#import "VIMLocalization.h"
#import "VIMWindowsPreferences.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

NS_ASSUME_NONNULL_BEGIN

// These builders run synchronously under Configuration.lock. Capture the
// selection shown to the user, never a list to write back from the UI.
typedef VIMSettingsEdit VIMCollectionEdit;
@interface VIMMachine (CollectionUpdates)
- (BOOL)saveCollectionEdit:(VIMCollectionEdit)edit error:(NSError **)error;
@end

// Keep an identifier for failures that occur before the builder can run.
FOUNDATION_EXPORT VIMSettingsEdit VIMSettingEditForKey(NSString *key, VIMSettingsEdit edit);
FOUNDATION_EXPORT NSString * _Nullable VIMSettingKeyForEdit(VIMSettingsEdit edit);

// Menus invert the current preference. Checkboxes and diagnostics request
// an explicit value. Never coerce a malformed diagnostic input to a Boolean.
FOUNDATION_EXPORT VIMSettingsEdit VIMSharingPreferenceEdit(NSString *key, NSNumber * _Nullable requested);

static inline NSDictionary * _Nullable VIMCollectionConflict(NSString *key, NSError **error) {
    if (error) *error = [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1 userInfo:@{
        @"Reason":@"Conflict", @"Setting":key, NSLocalizedDescriptionKey:[NSString stringWithFormat:
            VIMLocalized(@"vimmachine.collection-changed", @"The selected item in %@ has changed or is ambiguous. Refresh the list and try again."), key]}];
    return nil;
}

// Match the HGFS comparison of UTF-8 names, which folds ASCII A–Z only.
static inline NSData *VIMShareNameKey(NSString *name) {
    NSMutableData *data = [[name dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:YES] mutableCopy];
    unsigned char *bytes = data.mutableBytes;
    for (NSUInteger i = 0; i < data.length; i++)
        if (bytes[i] >= 'A' && bytes[i] <= 'Z') bytes[i] += 'a' - 'A';
    return data;
}

// HGFS records realpath(3) while the package must retain the selected path.
// Resolve only a matching live target, after releasing the package lock.
static inline BOOL VIMSharedFolderMatchesPath(NSDictionary *folder, NSString *livePath) {
    NSString *path = folder[@"Path"];
    if ([path isEqual:livePath]) return YES;
    char resolved[PATH_MAX];
    return realpath(path.fileSystemRepresentation, resolved) && !strcmp(resolved, livePath.fileSystemRepresentation);
}

static inline id VIMEntryIdentity(NSString *key, NSString *name) {
    if ([key isEqual:@"SharedFolders"]) return VIMShareNameKey(name);
    return [name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
}

// A missing expected entry means add, a missing patch means remove. The
// entry must still match even when another writer has moved it to a new row.
static inline VIMCollectionEdit VIMNamedItemEdit(NSString *key, NSArray *defaults,
                                                NSDictionary * _Nullable expected,
                                                NSDictionary * _Nullable patch) {
    return VIMSettingEditForKey(key, ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        NSArray *entries = pending[key] ?: base[key] ?: defaults;
        if ((expected && ![expected isKindOfClass:NSDictionary.class]) ||
            (patch && ![patch isKindOfClass:NSDictionary.class])) return VIMCollectionConflict(key, error);
        NSString *name = (expected ?: patch)[@"Name"];
        if (![entries isKindOfClass:NSArray.class] || ![name isKindOfClass:NSString.class])
            return VIMCollectionConflict(key, error);
        id target = VIMEntryIdentity(key, name);
        NSUInteger match = NSNotFound;
        for (NSUInteger index = 0; index < entries.count; index++) {
            NSDictionary *entry = entries[index];
            if (![entry isKindOfClass:NSDictionary.class] || ![entry[@"Name"] isKindOfClass:NSString.class])
                return VIMCollectionConflict(key, error);
            if (![VIMEntryIdentity(key, entry[@"Name"]) isEqual:target]) continue;
            if (match != NSNotFound || ![entry isEqual:expected]) return VIMCollectionConflict(key, error);
            match = index;
        }
        NSMutableArray *updated = [entries mutableCopy];
        if (!expected) [updated addObject:patch];
        else if (match == NSNotFound) return VIMCollectionConflict(key, error);
        else if (!patch) [updated removeObjectAtIndex:match];
        else {
            if ([key isEqual:@"SharedFolders"] &&
                [patch[@"ReadOnly"] isEqual:entries[match][@"ReadOnly"] ?: @NO]) return @{};
            NSMutableDictionary *entry = [entries[match] mutableCopy];
            [entry addEntriesFromDictionary:patch];
            updated[match] = entry;
        }
        return @{key:updated};
    });
}

// Keep the collision suffix within the configuration's UTF-16 length limit.
// A truncation boundary must never split a composed character.
static inline NSString *VIMUniqueShareName(NSString *name, NSSet<NSData *> *used) {
    for (NSUInteger index = 1; ; index++) {
        NSString *suffix = index == 1 ? @"" : [NSString stringWithFormat:@"-%lu", (unsigned long)index];
        NSUInteger limit = 255 - suffix.length;
        NSString *stem = name;
        if (name.length > limit) {
            NSUInteger end = [name rangeOfComposedCharacterSequenceAtIndex:limit].location;
            stem = end ? [name substringToIndex:end] : @"SharedFolder";
        }
        NSString *candidate = [stem stringByAppendingString:suffix];
        if (![used containsObject:VIMShareNameKey(candidate)]) return candidate;
    }
}

static inline VIMCollectionEdit VIMAddSharedFolder(NSURL *directory) {
    // Check accessibility before locking. Configured folders may be offline.
    BOOL isDirectory = NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    if (!directory.isFileURL || ![fm fileExistsAtPath:directory.path isDirectory:&isDirectory] ||
        !isDirectory || ![fm isReadableFileAtPath:directory.path]) {
        return VIMSettingEditForKey(@"SharedFolders", ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
            if (error) *error = [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1 userInfo:@{
                @"Reason":@"Unavailable", @"Setting":@"SharedFolders", NSLocalizedDescriptionKey:
                    VIMLocalized(@"vimmachine.folder-unavailable", @"The selected folder is unavailable. Choose an accessible folder.")}];
            return nil;
        });
    }
    NSString *name = [[directory.lastPathComponent componentsSeparatedByCharactersInSet:
        [NSCharacterSet characterSetWithCharactersInString:@"/\\:\0"]] componentsJoinedByString:@"-"];
    if (!name.length || [name isEqual:@"."] || [name isEqual:@".."]) name = @"SharedFolder";
    return VIMSettingEditForKey(@"SharedFolders", ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        NSArray *entries = pending[@"SharedFolders"] ?: base[@"SharedFolders"] ?: @[];
        if (![entries isKindOfClass:NSArray.class]) return VIMCollectionConflict(@"SharedFolders", error);
        NSMutableSet *used = [NSMutableSet set];
        for (NSDictionary *entry in entries) {
            if (![entry isKindOfClass:NSDictionary.class] || ![entry[@"Name"] isKindOfClass:NSString.class])
                return VIMCollectionConflict(@"SharedFolders", error);
            if ([entry[@"Path"] isEqual:directory.path]) return @{};
            [used addObject:VIMShareNameKey(entry[@"Name"])];
        }
        NSString *unique = VIMUniqueShareName(name, used);
        NSDictionary *entry = @{@"Name":unique, @"Path":directory.path, @"ReadOnly":@NO};
        NSArray *updated = [entries arrayByAddingObject:entry];
        if (![pending[@"SharedFoldersEnabled"] ?: base[@"SharedFoldersEnabled"] ?: @YES isEqual:@YES])
            return @{@"SharedFolders":updated, @"SharedFoldersEnabled":@YES};
        return @{@"SharedFolders":updated};
    });
}

static inline VIMCollectionEdit VIMChangeSharedFolder(NSDictionary *expected, NSNumber * _Nullable readOnly) {
    return VIMNamedItemEdit(@"SharedFolders", @[], expected, readOnly ? @{@"ReadOnly":readOnly} : nil);
}

static inline VIMCollectionEdit VIMPriorityEdit(NSArray *defaults, NSDictionary * _Nullable expected,
                                               NSDictionary * _Nullable patch) {
    return VIMNamedItemEdit(@"PriorityExecutables", defaults, expected, patch);
}

static inline VIMCollectionEdit VIMRestorePriorityDefaults(NSArray *defaults, NSArray *expected) {
    return VIMSettingEditForKey(@"PriorityExecutables", ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        NSArray *entries = pending[@"PriorityExecutables"] ?: base[@"PriorityExecutables"] ?: defaults;
        if (![entries isEqual:expected]) return VIMCollectionConflict(@"PriorityExecutables", error);
        return @{@"PriorityExecutables":defaults};
    });
}

// Pending values can be malformed. Avoid subscripting or trimming a broken
// array in the slot helpers. The resulting changes still pass field validation.
static inline NSDictionary *VIMCurrentImages(NSDictionary *base, NSDictionary *pending) {
    return @{@"OpticalMedia":pending[@"OpticalMedia"] ?: base[@"OpticalMedia"] ?: @"",
             @"AdditionalMedia":pending[@"AdditionalMedia"] ?: base[@"AdditionalMedia"] ?: @[]};
}

static inline BOOL VIMImageSlotReadable(NSDictionary *current, NSUInteger slot) {
    if (!slot) return !current[@"OpticalMedia"] || [current[@"OpticalMedia"] isKindOfClass:NSString.class];
    NSArray *more = current[@"AdditionalMedia"] ?: @[];
    if (slot >= VIMImageSlotCount || ![more isKindOfClass:NSArray.class] || more.count >= VIMImageSlotCount) return NO;
    for (id path in more) if (![path isKindOfClass:NSString.class]) return NO;
    return YES;
}

static inline VIMCollectionEdit VIMImageSlotEdit(NSUInteger slot, NSString *expected, NSString *path) {
    return VIMSettingEditForKey(slot ? @"AdditionalMedia" : @"OpticalMedia", ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        NSDictionary *current = VIMCurrentImages(base, pending);
        if (!VIMImageSlotReadable(current, slot) || ![VIMImageSlotPath(current, slot) isEqual:expected])
            return VIMCollectionConflict(slot ? @"AdditionalMedia" : @"OpticalMedia", error);
        return VIMImageSlotSettings(current, slot, path);
    });
}

static inline VIMCollectionEdit VIMForgetImages(NSDictionary<NSNumber *, NSString *> *removed) {
    return VIMSettingEditForKey(@"OpticalMedia", ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        NSDictionary *current = VIMCurrentImages(base, pending);
        for (NSNumber *index in removed)
            if (!VIMImageSlotReadable(current, index.unsignedIntegerValue))
                return VIMCollectionConflict(index.unsignedIntegerValue ? @"AdditionalMedia" : @"OpticalMedia", error);
        return VIMImageClearedSelections(current, removed);
    });
}

NS_ASSUME_NONNULL_END
