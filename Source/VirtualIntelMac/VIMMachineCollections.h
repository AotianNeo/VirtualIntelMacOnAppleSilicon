#pragma once
#import "VIMMachine.h"
#import "VIMLocalization.h"

NS_ASSUME_NONNULL_BEGIN

// Executed under Configuration.lock with the latest saved and pending settings.
typedef NSDictionary * _Nullable (^VIMCollectionEdit)(NSDictionary *base, NSDictionary *pending, NSError **error);
@interface VIMMachine (CollectionUpdates)
- (BOOL)saveCollectionEdit:(VIMCollectionEdit)edit error:(NSError **)error;
@end

static inline NSDictionary * _Nullable VIMCollectionConflict(NSString *key, NSError **error) {
    if (error) *error = [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1 userInfo:@{
        @"Reason":@"Conflict", @"Setting":key, NSLocalizedDescriptionKey:[NSString stringWithFormat:
            VIMLocalized(@"vimmachine.collection-changed", @"The selected item in %@ has changed or is ambiguous. Refresh the list and try again."), key]}];
    return nil;
}

static inline NSString *VIMPriorityIdentity(NSString *name) {
    return [name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
}

// A missing expected entry means add, a missing patch means remove. The
// entry must still match even when another writer has moved it to a new row.
static inline VIMCollectionEdit VIMPriorityEdit(NSArray *defaults, NSDictionary * _Nullable expected,
                                               NSDictionary * _Nullable patch) {
    return ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        NSString *key = @"PriorityExecutables";
        NSArray *entries = pending[key] ?: base[key] ?: defaults;
        if ((expected && ![expected isKindOfClass:NSDictionary.class]) ||
            (patch && ![patch isKindOfClass:NSDictionary.class])) return VIMCollectionConflict(key, error);
        NSString *name = (expected ?: patch)[@"Name"];
        if (![entries isKindOfClass:NSArray.class] || ![name isKindOfClass:NSString.class])
            return VIMCollectionConflict(key, error);
        id target = VIMPriorityIdentity(name);
        NSUInteger match = NSNotFound;
        for (NSUInteger index = 0; index < entries.count; index++) {
            NSDictionary *entry = entries[index];
            if (![entry isKindOfClass:NSDictionary.class] || ![entry[@"Name"] isKindOfClass:NSString.class])
                return VIMCollectionConflict(key, error);
            if (![VIMPriorityIdentity(entry[@"Name"]) isEqual:target]) continue;
            if (match != NSNotFound || ![entry isEqual:expected]) return VIMCollectionConflict(key, error);
            match = index;
        }
        NSMutableArray *updated = [entries mutableCopy];
        if (!expected) [updated addObject:patch];
        else if (match == NSNotFound) return VIMCollectionConflict(key, error);
        else if (!patch) [updated removeObjectAtIndex:match];
        else {
            NSMutableDictionary *entry = [entries[match] mutableCopy];
            [entry addEntriesFromDictionary:patch];
            updated[match] = entry;
        }
        return @{key:updated};
    };
}

static inline VIMCollectionEdit VIMRestorePriorityDefaults(NSArray *defaults, NSArray *expected) {
    return ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        NSArray *entries = pending[@"PriorityExecutables"] ?: base[@"PriorityExecutables"] ?: defaults;
        if (![entries isEqual:expected]) return VIMCollectionConflict(@"PriorityExecutables", error);
        return @{@"PriorityExecutables":defaults};
    };
}

NS_ASSUME_NONNULL_END
