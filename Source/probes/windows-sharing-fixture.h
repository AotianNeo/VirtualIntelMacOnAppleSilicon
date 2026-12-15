#import <Foundation/Foundation.h>
#import "VIMMachine.h"
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

// Shared by standalone machine and AppKit test executables. No guest process,
// real VM library, mounted external volume or real disk image is required.
@interface WindowsSharingFixture : NSObject
@property(nonatomic, readonly) NSURL *root;
@property(nonatomic, readonly) NSURL *addURL;
@property(nonatomic, readonly) VIMMachine *machine;
@property(nonatomic, readonly) NSDictionary *snapshot;
- (instancetype)initWithMachineClass:(Class)machineClass legacyOnly:(BOOL)legacy locked:(BOOL)locked;
- (instancetype)initWithMachineClass:(Class)machineClass legacyOnly:(BOOL)legacy locked:(BOOL)locked
                           configure:(void (^)(NSMutableDictionary *))configure;
- (void)unlock;
- (void)tearDown;
@end

@implementation WindowsSharingFixture {
    int _sessionFD;
}
- (instancetype)initWithMachineClass:(Class)machineClass legacyOnly:(BOOL)legacy locked:(BOOL)locked {
    return [self initWithMachineClass:machineClass legacyOnly:legacy locked:locked configure:nil];
}
- (instancetype)initWithMachineClass:(Class)machineClass legacyOnly:(BOOL)legacy locked:(BOOL)locked
                           configure:(void (^)(NSMutableDictionary *))configure {
    if (!(self = [super init])) return nil;
    _sessionFD = -1;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *dir = [fm.temporaryDirectory URLByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSError *error = nil;
    NSCAssert([fm createDirectoryAtURL:dir withIntermediateDirectories:NO attributes:nil error:&error],
              @"Create temporary sharing fixture: %@", error);
    _root = dir.URLByResolvingSymlinksInPath;
    NSURL *package = [_root URLByAppendingPathComponent:@"Windows 7.vintelmac"];
    NSURL *online = [_root URLByAppendingPathComponent:@"Online"];
    NSURL *offline = [_root URLByAppendingPathComponent:@"Offline"];
    _addURL = [_root URLByAppendingPathComponent:@"Added"];
    for (NSURL *url in @[online, _addURL, [package URLByAppendingPathComponent:@"State"]]) {
        NSCAssert([fm createDirectoryAtURL:url withIntermediateDirectories:YES attributes:nil error:&error],
                  @"Create sharing fixture directory: %@", error);
    }
    NSCAssert([@"fixture" writeToURL:[package URLByAppendingPathComponent:@"System.qcow2"]
                         atomically:YES encoding:NSUTF8StringEncoding error:&error], @"Create disk stub: %@", error);
    NSMutableDictionary *config = [@{
        @"FormatVersion":@1, @"Identifier":NSUUID.UUID.UUIDString, @"Guest":@"win7",
        @"CPUCount":@2, @"MemoryMiB":@4096, @"Disk":@"System.qcow2",
        @"SSHEnabled":@NO, @"FileSharingEnabled":@NO, @"SSHPort":@2222, @"FileSharingPort":@1445,
        @"DynamicResolutionEnabled":@NO, @"ClipboardEnabled":@YES, @"SharedFoldersEnabled":@YES,
        @"SharedFolders":@[
            @{@"Name":@"Online", @"Path":online.path, @"ReadOnly":@NO},
            @{@"Name":@"Offline", @"Path":offline.path, @"ReadOnly":@YES}
        ]
    } mutableCopy];
    if (!legacy) {
        config[@"AutoFitEnabled"] = config[@"DynamicResolutionEnabled"];
        config[@"ClipboardSyncEnabled"] = config[@"ClipboardEnabled"];
    }
    if (configure) configure(config);
    NSCAssert([config writeToURL:[package URLByAppendingPathComponent:@"Machine.plist"] atomically:YES],
              @"Write Windows 7 configuration");
    _machine = [machineClass loadURL:package error:&error];
    NSCAssert(_machine.windowsGuest, @"Load Windows 7 fixture: %@", error);
    if (locked) {
        NSURL *lock = [package URLByAppendingPathComponent:@"State/Session.lock"];
        _sessionFD = open(lock.fileSystemRepresentation, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        NSCAssert(_sessionFD >= 0 && flock(_sessionFD, LOCK_EX | LOCK_NB) == 0, @"Simulate a live session");
        NSDictionary *pending = @{@"Settings":@{@"Description":@"Existing edit"}};
        NSCAssert([pending writeToURL:[package URLByAppendingPathComponent:@"State/PendingConfiguration.plist"]
                           atomically:YES], @"Seed unrelated pending edit");
    }
    return self;
}
- (NSDictionary *)snapshot {
    NSURL *base = [_machine.URL URLByAppendingPathComponent:@"Machine.plist"];
    NSURL *pending = [_machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
    BOOL queued = [NSFileManager.defaultManager fileExistsAtPath:pending.path];
    return @{@"Launch":_machine.configuration, @"Machine":[NSDictionary dictionaryWithContentsOfURL:base],
             @"Pending":queued ? [NSDictionary dictionaryWithContentsOfURL:pending] : @{}};
}
- (void)unlock {
    if (_sessionFD < 0) return;
    close(_sessionFD);
    _sessionFD = -1;
}
- (void)tearDown {
    [self unlock];
    NSError *error = nil;
    NSCAssert([NSFileManager.defaultManager removeItemAtURL:_root error:&error],
              @"Remove temporary sharing fixture: %@", error);
}
@end
