#import "VIMLocalization.h"
#import "VIMGuestFamilies.h"
#import "VIMCPUBackend.h"
#import "VIMMachine.h"
#import "VIMMachineCollections.h"
#import "VIMToolPropertyList.h"
#import "VIMImageSlots.h"
#import "VIMNetworkDefaults.h"
#import "VIMLibraryLocation.h"
#import "VIMFirmwareBoot.h"
#import "VIMGuestTransactionEvidence.h"
#import "VIMInstallerAssembly.h"
#import "VIMAutomaticSetup.h"
#import "VIMOSNaming.h"
#import "VIMPackagePublication.h"
#import "VIMNTFSFormatter.h"
#import <objc/runtime.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <errno.h>

NSNotificationName const VIMMachineSettingsChanged = @"VIMMachineSettingsChanged";

NSNotificationName const VIMMachineStartToBootMenuNotification = @"VIMMachineStartToBootMenuNotification";

static NSString *VIMMachineDevelopmentSourceRoot(void) {
    NSString *runtime = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime"];
    if ([NSFileManager.defaultManager fileExistsAtPath:runtime]) return nil;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    return [defaults boolForKey:@"VIMDebugMode"] ? [defaults stringForKey:@"VIMDevelopmentSourceRoot"] : nil;
}

static uint64_t VIMReadQCOW2VirtualSize(NSURL *diskURL, BOOL *validQCOW2) {
    if (validQCOW2) *validQCOW2 = NO;
    int fd = open(diskURL.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat info;
    unsigned char header[32];
    uint64_t capacity = 0;
    if (!fstat(fd, &info) && S_ISREG(info.st_mode) && pread(fd, header, sizeof(header), 0) == sizeof(header) &&
        !memcmp(header, "QFI\xfb", 4) && header[4] == 0 && header[5] == 0 && header[6] == 0 && (header[7] == 2 || header[7] == 3)) {
        uint64_t size = 0;
        memcpy(&size, header + 24, sizeof(size));
        capacity = CFSwapInt64BigToHost(size);
        if (validQCOW2) *validQCOW2 = YES;
    }
    close(fd);
    return capacity;
}

static uint64_t VIMAvailableCapacityAtDirectory(NSURL *directory, BOOL *ok) {
    if (ok) *ok = NO;
    NSURL *resolved = directory.URLByResolvingSymlinksInPath;
    NSDictionary *attrs = [NSFileManager.defaultManager attributesOfFileSystemForPath:resolved.path error:NULL];
    if (!attrs) return 0;
    uint64_t freeBytes = [attrs[NSFileSystemFreeSize] unsignedLongLongValue];
    NSNumber *important = nil;
    if ([resolved getResourceValue:&important forKey:NSURLVolumeAvailableCapacityForImportantUsageKey error:NULL] && important) {
        if (important.unsignedLongLongValue > freeBytes) freeBytes = important.unsignedLongLongValue;
    }
    if (ok) *ok = YES;
    return freeBytes;
}

static BOOL VIMRunToolCapturingOutput(NSURL *executable, NSArray<NSString *> *arguments,
                                      NSData **stdoutOut, NSData **stderrOut, int *statusOut, NSError **error) {
    NSTask *task = [NSTask new];
    task.executableURL = executable;
    task.arguments = arguments;
    NSPipe *outPipe = [NSPipe pipe];
    NSPipe *errPipe = [NSPipe pipe];
    task.standardOutput = outPipe;
    task.standardError = errPipe;
    task.standardInput = [NSFileHandle fileHandleWithNullDevice];
    if (![task launchAndReturnError:error]) return NO;
    // Drain both pipes concurrently to avoid pipe-buffer deadlock on large output.
    __block NSData *outData = nil;
    __block NSData *errData = nil;
    dispatch_group_t group = dispatch_group_create();
    dispatch_group_async(group, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        outData = [outPipe.fileHandleForReading readDataToEndOfFile];
    });
    dispatch_group_async(group, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        errData = [errPipe.fileHandleForReading readDataToEndOfFile];
    });
    [task waitUntilExit];
    dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
    if (stdoutOut) *stdoutOut = outData ?: [NSData data];
    if (stderrOut) *stderrOut = errData ?: [NSData data];
    if (statusOut) *statusOut = task.terminationStatus;
    return YES;
}

static BOOL EFIDisk(NSURL *URL) {
    int fd=open(URL.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW);
    if(fd<0)return NO;
    char signature[8];ssize_t count=pread(fd,signature,sizeof(signature),512);close(fd);
    return count==sizeof(signature)&&memcmp(signature,"EFI PART",8)==0;
}

static BOOL Fail(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1
        userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
}
static NSData *WritePlist(NSDictionary *value, NSURL *URL, NSError **error) {
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:value
        format:NSPropertyListXMLFormat_v1_0 options:0 error:error];
    return data && [data writeToURL:URL options:NSDataWritingAtomic error:error] ? data : nil;
}
static BOOL Save(NSDictionary *value, NSURL *URL, NSError **error) {
    return WritePlist(value, URL, error) != nil;
}
static BOOL PublishPreparedPackage(NSURL *stage, NSURL *destination, NSError **error) {
    if(!VIMPublishPreparedPackage(stage.fileSystemRepresentation,destination.fileSystemRepresentation))return YES;
    int failure=errno;
    if(failure==EEXIST||failure==ENOTEMPTY)
        return Fail(error,VIMLocalized(@"vimmachine.another-item-already-uses-this-mac-s-name-try", @"Another item already uses this Mac’s name. Try again with a different name."));
    if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:failure userInfo:@{
        NSLocalizedDescriptionKey:VIMLocalized(@"vimmachine.the-prepared-mac-could-not-be-saved-in-the", @"The prepared Mac could not be saved in the library."),NSURLErrorKey:destination}];
    return NO;
}
static BOOL OpenGLResearchEnabled(void) {
    NSArray *arguments=NSProcessInfo.processInfo.arguments;
    NSUInteger index=[arguments indexOfObject:@"--opengl-guest-research"];
    return index!=NSNotFound&&index+1<arguments.count&&[arguments[index+1] isEqual:@"1"];
}
static BOOL Supported(NSString *guest) {
    return [VIMSupportedGuests() containsObject:guest?:@""];
}
static BOOL NameValid(NSString *name) {
    return [name isKindOfClass:NSString.class] && name.length && name.length <= 128 && [name stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet].length;
}
static BOOL RegularDirectory(NSURL *url) {
    struct stat info;
    if (lstat(url.fileSystemRepresentation, &info)) return NO;
    if (S_ISDIR(info.st_mode)) return YES;
    errno = ENOTDIR;
    return NO;
}
static BOOL StandaloneHostDisk(NSURL *url, uint64_t bytes) {
    // The worker already ran qemu-img check. Inspect the published header
    // too so a staged result cannot acquire an external backing or data file.
    unsigned char header[80];struct stat info;
    int fd=open(url.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)return NO;
    BOOL valid=!fstat(fd,&info)&&S_ISREG(info.st_mode)&&pread(fd,header,sizeof(header),0)==sizeof(header);
    close(fd);
    if(!valid||memcmp(header,"QFI\xfb",4)||header[4]||header[5]||header[6]||(header[7]!=2&&header[7]!=3))return NO;
    for(unsigned i=8;i<20;i++)if(header[i])return NO; // backing offset and length
    uint64_t capacity,features;memcpy(&capacity,header+24,8);memcpy(&features,header+72,8);
    return bytes&&CFSwapInt64BigToHost(capacity)==bytes&&
        (header[7]==2||!(CFSwapInt64BigToHost(features)&(1ULL<<2)));
}
static NSURL *NewPackageURL(NSURL *library, NSString *name) {
    NSArray *parts=[name componentsSeparatedByCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"/:\n\r"]];
    NSString *base=[[parts componentsJoinedByString:@"-"] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(!base.length||[base hasPrefix:@"."])base=[@"Mac " stringByAppendingString:base];
    for(NSUInteger i=1;;i++) {
        NSString *candidate=i==1?base:[NSString stringWithFormat:@"%@ %lu",base,(unsigned long)i];
        NSURL *url=[library URLByAppendingPathComponent:[candidate stringByAppendingString:@".vintelmac"]];
        if(![NSFileManager.defaultManager fileExistsAtPath:url.path])return url;
    }
}
#ifdef VIM_MACHINE_CONFIGURATION_PROBE
extern void VIMRecordSettingRule(NSString *key);
#define VIM_TRACE_RULE(key) VIMRecordSettingRule(key)
#endif
#import "VIMMachineValidation.h"

static char editKey;
VIMSettingsEdit VIMSettingEditForKey(NSString *key, VIMSettingsEdit edit) {
    // A noncapturing block may be a shared singleton. Associate metadata
    // with a unique copy of the wrapper, never with the caller's block.
    VIMSettingsEdit tagged = [^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        return edit(base, pending, error);
    } copy];
    objc_setAssociatedObject(tagged, &editKey, key, OBJC_ASSOCIATION_COPY_NONATOMIC);
    return tagged;
}

NSString *VIMSettingKeyForEdit(VIMSettingsEdit edit) {
    return objc_getAssociatedObject(edit, &editKey);
}

static NSError *POSIXFailure(int issue) {
    return [NSError errorWithDomain:NSPOSIXErrorDomain code:issue userInfo:nil];
}

static int AcquireSettingsLock(NSURL *lock, int *issue) {
    int fd = open(lock.fileSystemRepresentation, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat info;
    if (fd < 0 || fstat(fd, &info)) *issue = errno;
    else if (!S_ISREG(info.st_mode) || info.st_nlink != 1) *issue = EINVAL;
    else if (flock(fd, LOCK_EX | LOCK_NB)) *issue = errno;
    else return fd;
    if (fd >= 0) close(fd);
    return -1;
}

static int AcquireSessionLock(NSURL *package, BOOL *busy, NSError **error) {
    int issue = 0;
    int fd = AcquireSettingsLock([package URLByAppendingPathComponent:@"State/Session.lock"], &issue);
    *busy = issue == EWOULDBLOCK;
    if (fd >= 0) return fd;
    NSString *message = *busy
        ? VIMLocalized(@"session.this-mac-is-already-in-use-or-its-session-lock", @"This Mac is already in use, or its session lock could not be opened. Close its other session before starting it here.")
        : VIMLocalized(@"ui.this-mac-s-configuration-lock-is-unavailable", @"This Mac’s configuration lock is unavailable.");
    if (error) *error = MachineSettingsError(*busy ? @"SessionBusy" : @"SessionLock", @"Settings", message, POSIXFailure(issue));
    return -1;
}

static int ConfigurationLock(NSURL *package, NSError **error) {
    if (!RegularDirectory(package) || !RegularDirectory([package URLByAppendingPathComponent:@"State"])) {
        int issue = errno;
        if (error) *error = MachineSettingsError(@"StateDirectory", @"Settings",
            VIMLocalized(@"ui.this-mac-s-state-folder-is-missing-or-is-not-a-regular", @"This Mac’s State folder is missing or is not a regular folder."), POSIXFailure(issue));
        return -1;
    }
    int issue = 0;
    int fd = AcquireSettingsLock([package URLByAppendingPathComponent:@"State/Configuration.lock"], &issue);
    if (fd >= 0) return fd;
    NSString *message = issue == EWOULDBLOCK
        ? VIMLocalized(@"ui.this-mac-s-settings-are-being-saved-please-try-again", @"This Mac’s settings are being saved. Please try again.")
        : VIMLocalized(@"ui.this-mac-s-configuration-lock-could-not-be-opened", @"This Mac’s configuration lock could not be opened.");
    if (error) *error = MachineSettingsError(@"ConfigurationLock", @"Settings", message, POSIXFailure(issue));
    return -1;
}
static void RelocatedPackage(NSURL *old,NSURL *newURL,NSString *identifier) {
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    NSString *oldPath=old.URLByResolvingSymlinksInPath.path;
    NSString *newPath=newURL.URLByResolvingSymlinksInPath.path;
    NSDictionary *savedRecord=nil;
    for(NSString *key in defaults.dictionaryRepresentation.allKeys) {
        if([key hasPrefix:@"VIMLibraryOrder-"]) {
            NSArray *paths=[defaults arrayForKey:key];if(![paths containsObject:oldPath])continue;
            NSMutableArray *updated=[paths mutableCopy];for(NSUInteger i=0;i<updated.count;i++)if([updated[i] isEqual:oldPath])updated[i]=newPath;
            [defaults setObject:updated forKey:key];
        } else if([key hasPrefix:@"VIMLibraryKnown-"]) {
            NSMutableDictionary *known=[[defaults dictionaryForKey:key] mutableCopy];if(!known[oldPath])continue;
            if(!savedRecord&&[known[oldPath] isKindOfClass:NSDictionary.class])savedRecord=known[oldPath];
            [known removeObjectForKey:oldPath];[defaults setObject:known forKey:key];
        }
    }
    NSURL *ownerLibrary=nil;
    BOOL wasInAnyLibrary=NO;
    for(NSURL *root in VIMLibraryLocation.allURLs) {
        NSString *machinesPrefix=[[VIMLibraryLocation machinesURLForLibrary:root].URLByResolvingSymlinksInPath.path stringByAppendingString:@"/"];
        if([oldPath hasPrefix:machinesPrefix])wasInAnyLibrary=YES;
        if(!ownerLibrary&&[newPath hasPrefix:machinesPrefix])ownerLibrary=[VIMLibraryLocation rootURLForLibrary:root];
    }
    if(ownerLibrary&&savedRecord) {
        NSString *destKey=[@"VIMLibraryKnown-" stringByAppendingString:ownerLibrary.path];
        NSMutableDictionary *known=[[defaults dictionaryForKey:destKey] mutableCopy]?:[NSMutableDictionary dictionary];
        known[newPath]=savedRecord;
        [defaults setObject:known forKey:destKey];
    }
    NSMutableArray *registered=[[defaults arrayForKey:@"VIMRegisteredPackages"] mutableCopy]?:[NSMutableArray array];
    BOOL hadRegistered=[registered containsObject:oldPath];
    [registered removeObject:oldPath];
    BOOL addRegistered=!ownerLibrary&&(hadRegistered||wasInAnyLibrary||savedRecord!=nil);
    if(addRegistered&&![registered containsObject:newPath])[registered addObject:newPath];
    if(hadRegistered||addRegistered)[defaults setObject:registered forKey:@"VIMRegisteredPackages"];
    NSMutableDictionary *job=[[defaults dictionaryForKey:@"VIMCreationJob"] mutableCopy];
    if([job[@"Machine"] isEqual:oldPath]){job[@"Machine"]=newPath;[defaults setObject:job forKey:@"VIMCreationJob"];}
    NSString *oldKey=[@"VIMGuestUsername-" stringByAppendingString:oldPath],*newKey=[@"VIMGuestUsername-" stringByAppendingString:newPath];
    if([defaults objectForKey:oldKey]){[defaults setObject:[defaults objectForKey:oldKey] forKey:newKey];[defaults removeObjectForKey:oldKey];}
    dispatch_async(dispatch_get_main_queue(),^{[NSNotificationCenter.defaultCenter postNotificationName:@"VIMMachineRelocated" object:nil userInfo:@{@"OldURL":old,@"URL":newURL,@"Identifier":identifier?:@""}];});
}
// Drain progress before waiting for the process. stderr remains a regular log
// file, so errors and file names cannot be mistaken for progress records.
static void ReadDeploymentProgress(NSFileHandle *handle,VIMWindowsDeploymentProgress progress,
                                   NSString **architecture,BOOL *mountISO) {
    char chunk[1024], line[512];
    size_t used=0;
    for (;;) {
        ssize_t n=read(handle.fileDescriptor,chunk,sizeof(chunk));
        if(n<0&&errno==EINTR)continue;
        if(n<=0)break;
        for(ssize_t i=0;i<n;i++) {
            if(chunk[i]!='\n') {
                if(used<sizeof(line)-1)line[used++]=chunk[i];
                continue;
            }
            if(used<sizeof(line)) {
                char phase[24],extra;
                unsigned long long done,total;
                line[used]=0;
                if(!strcmp(line,"VIMARCH x86"))*architecture=@"x86";
                else if(!strcmp(line,"VIMARCH x64"))*architecture=@"x64";
                else if(mountISO&&!strcmp(line,"VIMMOUNTISO 1"))*mountISO=YES;
                else if(progress&&!strncmp(line,"VIMDETAIL ",10)&&line[10]) {
                    NSString *detail=[NSString stringWithUTF8String:line+10];
                    if(detail.length)progress([@"detail:" stringByAppendingString:detail],0,0);
                } else if(progress&&sscanf(line,"VIMDEPLOY %23[a-z] %llu %llu%c",phase,&done,&total,&extra)==3 &&
                   done<=total && total<=INT64_MAX)
                    progress([NSString stringWithUTF8String:phase],done,total);
            }
            used=0;
        }
    }
}
static BOOL RunWithProgress(NSURL *executable,NSArray *arguments,NSURL *log,
                            VIMWindowsDeploymentProgress progress,NSString **architecture,
                            BOOL *mountISO,NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createFileAtPath:log.path contents:nil attributes:nil]) return Fail(error, VIMLocalized(@"ui.cannot-create-import-log", @"Cannot create import log."));
    NSFileHandle *output = [NSFileHandle fileHandleForWritingToURL:log error:error];
    if (!output) return NO;
    NSTask *task = [NSTask new]; task.executableURL = executable; task.arguments = arguments;
    NSPipe *events=architecture?[NSPipe pipe]:nil;
    task.standardOutput=events?(id)events:output;
    task.standardError=output;
    BOOL launched = [task launchAndReturnError:error];
    if (launched) {
        if(events)ReadDeploymentProgress(events.fileHandleForReading,progress,architecture,mountISO);
        [task waitUntilExit];
    }
    [output closeFile];
    if (!launched) return NO;
    return task.terminationStatus == 0 || Fail(error, [NSString stringWithFormat:
        VIMLocalized(@"ui.the-disk-tool-could-not-complete-the-operation-see-source-disks-were", @"The disk tool could not complete the operation. See %@. Source disks were not modified."), log.path]);
}
static BOOL Run(NSURL *executable, NSArray *arguments, NSURL *log, NSError **error) {
    return RunWithProgress(executable,arguments,log,nil,nil,nil,error);
}
// Only called inside a freshly created, unpublished package. Never format an
// existing guest disk. Sparse staging keeps large logical disks cheap on exFAT.
static BOOL CreateFormattedDisk(NSURL *stage, NSURL *qemuImage, NSUInteger diskGiB, BOOL recordTarget, BOOL apfs, NSError **error) {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSURL *seed=[stage URLByAppendingPathComponent:@"Disks/Formatting.sparsebundle"];
    NSURL *disk=[stage URLByAppendingPathComponent:@"Disks/System.qcow2"];
    NSURL *hdiutil=[NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
    NSURL *(^log)(NSString *)=^NSURL *(NSString *name){return [stage URLByAppendingPathComponent:[@"Logs/" stringByAppendingString:name]];};
    if(!Run(hdiutil,@[@"create",@"-size",[NSString stringWithFormat:@"%lug",diskGiB],
        @"-type",@"SPARSEBUNDLE",@"-layout",@"GPTSPUD",@"-fs",apfs?@"APFS":@"Journaled HFS+",
        @"-volname",@"Macintosh HD",seed.path],log(@"FormatDisk.log"),error))return NO;
    NSURL *attachLog=log(@"AttachFormattingDisk.log");
    if(!Run(hdiutil,@[@"attach",@"-nomount",@"-readonly",@"-plist",seed.path],attachLog,error))return NO;
    // The merged log can also hold host deprecation warnings or tweak output.
    NSDictionary *attached=VIMToolDictionary(attachLog);
    NSString *device=nil;
    for(NSDictionary *entity in attached[@"system-entities"])
        if([entity[@"content-hint"] isEqual:@"GUID_partition_scheme"])device=entity[@"dev-entry"];
    NSRegularExpression *pattern=[NSRegularExpression regularExpressionWithPattern:@"^/dev/disk[0-9]+$" options:0 error:nil];
    if(![device isKindOfClass:NSString.class] || ![pattern numberOfMatchesInString:device options:0 range:NSMakeRange(0,device.length)]) {
        // Detach by our exact image path if the plist was not understood.
        Run(hdiutil,@[@"detach",seed.path],log(@"DetachFormattingDisk.log"),nil);
        return Fail(error,VIMLocalized(@"ui.cannot-identify-the-newly-formatted-virtual-disk-see-attachformattingdisk-log", @"Cannot identify the newly formatted virtual disk. See AttachFormattingDisk.log."));
    }
    NSString *raw=[device stringByReplacingOccurrencesOfString:@"/dev/disk" withString:@"/dev/rdisk"];
    if(recordTarget) {
        NSString *slice=nil;
        // An APFS volume is a slice of the container's synthesized disk, not of
        // the image's GPT disk; exactly one such volume must exist.
        for(NSDictionary *entity in attached[@"system-entities"])
            if(apfs?[entity[@"volume-kind"] isEqual:@"apfs"]:[entity[@"content-hint"] isEqual:@"Apple_HFS"]){if(slice){slice=nil;break;}slice=entity[@"dev-entry"];}
        NSRegularExpression *validSlice=[NSRegularExpression regularExpressionWithPattern:@"^/dev/disk[0-9]+s[0-9]+$" options:0 error:NULL];
        BOOL found=[slice isKindOfClass:NSString.class]&&(apfs||[slice hasPrefix:[device stringByAppendingString:@"s"]])&&[validSlice numberOfMatchesInString:slice options:0 range:NSMakeRange(0,slice.length)]==1;
        NSURL *metadata=log(@"FormattedVolume.plist");
        if(found)found=Run([NSURL fileURLWithPath:@"/usr/sbin/diskutil"],@[@"info",@"-plist",slice],metadata,error);
        NSDictionary *volume=found?VIMToolDictionary(metadata):nil;
        NSString *UUID=volume[@"VolumeUUID"];
        if(![UUID isKindOfClass:NSString.class]||![[NSUUID alloc] initWithUUIDString:UUID]||
           !Save(@{@"FormatVersion":@1,@"VolumeUUID":UUID,@"Filesystem":apfs?@"APFS":@"HFS+"},[stage URLByAppendingPathComponent:@"State/InstallationTarget.plist"],error)) {
            Run(hdiutil,@[@"detach",device],log(@"DetachFormattingDisk.log"),nil);
            return Fail(error,VIMLocalized(@"ui.the-new-macintosh-hd-could-not-be-identified-safely-for-automatic-installation", @"The new Macintosh HD could not be identified safely for automatic installation."));
        }
    }
    BOOL converted=Run(qemuImage,@[@"convert",@"-f",@"raw",@"-O",@"qcow2",raw,disk.path],log(@"CreateDisk.log"),error);
    NSError *detachError=nil;
    BOOL detached=Run(hdiutil,@[@"detach",device],log(@"DetachFormattingDisk.log"),&detachError);
    if(!converted)return NO;
    if(!detached){if(error)*error=detachError;return NO;}
    // Discard only our generated seed after conversion and successful detach.
    return [fm removeItemAtURL:seed error:error];
}
static BOOL ValidRequestedName(NSString *name) {
    return NameValid(name) && ![name hasPrefix:@"."] &&
        [name rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/:\n\r"]].location == NSNotFound;
}

static NSURL *PendingURL(NSURL *package) {
    return [package URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
}

static BOOL SavePending(NSDictionary *queue, NSURL *package, NSString *key, NSError **error) {
    NSError *failure = nil;
    if (Save(queue, PendingURL(package), &failure)) return YES;
    if (error) *error = MachineSettingsError(@"PendingWrite", key, [NSString stringWithFormat:
        VIMLocalized(@"vimmachine.stage-write", @"Could not save %@ to the settings queue. Check disk space and write access, then try again."), DisplaySetting(key)], failure);
    return NO;
}

static NSData *WriteBase(NSDictionary *config, NSURL *package, NSError **error) {
    NSError *failure = nil;
    NSData *data = WritePlist(config, [package URLByAppendingPathComponent:@"Machine.plist"], &failure);
    if (!data && error) *error = MachineSettingsError(@"BaseWrite", @"Settings",
        VIMLocalized(@"vimmachine.base-write", @"Could not update Machine.plist. Check disk space and write access."), failure);
    return data;
}

static NSError *PendingFileError(BOOL damaged, NSError *underlying) {
    NSString *message = damaged
        ? VIMLocalized(@"vimmachine.pending-invalid", @"The queued settings file is damaged. Restore PendingConfiguration.plist from a backup. The file was left unchanged.")
        : VIMLocalized(@"vimmachine.pending-unreadable", @"The queued settings could not be read. Check access to PendingConfiguration.plist or restore it from a backup. The file was left unchanged.");
    return MachineSettingsError(damaged ? @"PendingInvalid" : @"PendingRead", @"Settings", message, underlying);
}

// Call under Configuration.lock. An absent journal is an empty queue. A bad
// journal is never treated as empty, even by name-only writes.
static NSDictionary *ReadPending(NSURL *package, BOOL *exists, NSError **error) {
    int fd = open(PendingURL(package).fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int issue = errno;
        if (issue == ENOENT) {
            if (exists) *exists = NO;
            return @{};
        }
        if (error) *error = PendingFileError(NO, [NSError errorWithDomain:NSPOSIXErrorDomain code:issue userInfo:nil]);
        return nil;
    }
    if (exists) *exists = YES;
    struct stat info;
    int issue = fstat(fd, &info) ? errno : (!S_ISREG(info.st_mode) || info.st_nlink != 1 ? EINVAL : 0);
    if (issue) {
        close(fd);
        if (error) *error = PendingFileError(NO, [NSError errorWithDomain:NSPOSIXErrorDomain code:issue userInfo:nil]);
        return nil;
    }
    NSFileHandle *file = [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
    NSError *failure = nil;
    NSData *data = [file readDataToEndOfFileAndReturnError:&failure];
    [file closeFile];
    if (failure) {
        if (error) *error = PendingFileError(NO, failure);
        return nil;
    }
    id queue = data.length ? [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:&failure] : nil;
    if (![queue isKindOfClass:NSDictionary.class] ||
        (queue[@"Settings"] && ![queue[@"Settings"] isKindOfClass:NSDictionary.class]) ||
        (queue[@"RequestedBundleName"] && !ValidRequestedName(queue[@"RequestedBundleName"]))) {
        if (error) *error = PendingFileError(YES, failure);
        return nil;
    }
    return queue;
}

static NSError *BlockedSettingsError(NSError *cause) {
    NSString *key = cause.userInfo[@"Setting"] ?: @"Settings";
    NSString *message = [NSString stringWithFormat:
        VIMLocalized(@"vimmachine.pending-blocked", @"The queued settings cannot be applied because of %@. %@"),
        DisplaySetting(key), cause.localizedDescription];
    return MachineSettingsError(@"Blocked", key, message, cause);
}

static NSString *AffectedSetting(NSDictionary *changes, NSString *guest) {
    if (![changes isKindOfClass:NSDictionary.class]) return @"Settings";
    NSString *group = nil;
    for (NSString *key in changes) {
        if (![key isKindOfClass:NSString.class]) return @"Settings";
        if (changes.count == 1) return DisplaySetting(key);
        NSString *current = SettingGroup(key, guest);
        if (group && ![group isEqual:current]) return @"Settings";
        group = current;
    }
    return DisplaySetting(group);
}

static NSError *RejectedEdit(NSString *key, NSError *cause) {
    // Validation already identifies the specific field. File and lock errors
    // precede the builder and need the identity of the submitted edit.
    NSString *field = cause.userInfo[@"Setting"];
    if (field && ![field isEqual:@"Settings"]) return cause;
    NSString *message = [NSString stringWithFormat:VIMLocalized(@"vimmachine.edit-rejected", @"Could not save %@. %@"),
        DisplaySetting(key), cause.localizedDescription ?: VIMLocalized(@"ui.unsupported-setting", @"Unsupported setting.")];
    return MachineSettingsError(cause.userInfo[@"Reason"] ?: @"Rejected", key, message,
                                cause.userInfo[NSUnderlyingErrorKey] ?: cause);
}

// A cleanup retry is authorized for this exact publication only. Keep the
// snapshots opaque so a diagnostic description cannot print the user's paths.
@interface VIMCleanupReceipt : NSObject
@property(nonatomic, copy) NSDictionary *base;
@property(nonatomic, copy) NSDictionary *queue;
@end
@implementation VIMCleanupReceipt
@end

static NSError *PublicationWarning(VIMMachine *machine, NSString *key, NSError *cause, VIMCleanupReceipt *receipt) {
    NSString *field = cause.userInfo[@"Setting"];
    if (field && ![field isEqual:@"Settings"]) key = field;
    NSString *message = receipt
        ? VIMLocalized(@"vimmachine.cleanup-failed", @"The settings were saved, but the queue could not be cleared. Check write access and retry cleanup. You do not need to repeat the edit.")
        : [NSString stringWithFormat:VIMLocalized(@"vimmachine.edit-queued", @"Your change is queued. %@ Retry to apply the queued settings."), cause.localizedDescription];
    NSMutableDictionary *info = [@{@"Reason":receipt ? @"Cleanup" : @"Queued", @"Setting":key,
        @"RetryMachine":machine, NSLocalizedDescriptionKey:message, NSUnderlyingErrorKey:cause} mutableCopy];
    if (receipt) info[@"Receipt"] = receipt;
    return [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1 userInfo:info];
}

// A flat legacy journal cannot tell us which edits were submitted together.
// Expose independent valid groups, but never use this projection for a write.
static NSDictionary *EditableValues(NSDictionary *base, NSDictionary *values, NSError **error) {
    if (!values.count) return base;
    NSMutableDictionary<NSString *, NSMutableDictionary *> *groups = [NSMutableDictionary dictionary];
    NSSet *allowed = EditableSettingKeys();
    for (NSString *key in values) {
        NSString *group = [allowed containsObject:key] ? SettingGroup(key, base[@"Guest"]) : @"";
        if (!groups[group]) groups[group] = [NSMutableDictionary dictionary];
        groups[group][key] = values[key];
    }
    NSMutableDictionary *result = [base mutableCopy];
    NSError *firstError = nil;
    for (NSString *group in [groups.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        NSError *failure = nil;
        NSDictionary *valid = ValidatedSettings(groups[group], base, nil, &failure);
        if (valid) [result addEntriesFromDictionary:valid];
        else if (!firstError) firstError = BlockedSettingsError(failure);
    }
    if (error) *error = firstError;
    return [result copy];
}

@interface VIMSettingsResult ()
@property(nonatomic, copy) NSDictionary *changes;
@property(nonatomic, copy) NSDictionary *previousValues;
@property(nonatomic, copy) NSDictionary *previousFolder;
@property(nonatomic, copy) NSDictionary *replacementFolder;
@property(nonatomic, copy) NSString *folderMachineIdentifier;
@property(nonatomic, copy) NSSet<NSString *> *priorPendingKeys;
@property(nonatomic) BOOL hadPendingFile;
@property(nonatomic, copy) NSSet<NSString *> *publishedKeys;
@property(nonatomic) VIMSettingsState state;
@property(nonatomic) NSError *error;
@end

@implementation VIMSettingsResult
- (instancetype)init {
    if ((self = [super init])) {
        _changes = @{};
        _previousValues = @{};
        _state = VIMSettingsRejected;
    }
    return self;
}
@end

static NSData *ReadMachineData(NSURL *URL, NSError **error) {
    NSError *readError=nil;
    NSData *data = [NSData dataWithContentsOfURL:[URL URLByAppendingPathComponent:@"Machine.plist"] options:0 error:&readError];
    if (!data) {
        if (error) *error = MachineSettingsError(@"BaseRead", @"Settings",
            VIMLocalized(@"ui.this-mac-isn-t-available-reconnect-its-drive-or-locate-its-current", @"This Mac isn’t available. Reconnect its drive or locate its current folder."), readError);
        return nil;
    }
    return data;
}

static NSDictionary *ValidatedPackage(NSURL *URL, NSData *data, NSError **error) {
    NSError *failure = nil;
    id c = [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:&failure];
    if (![c isKindOfClass:NSDictionary.class] || ![c[@"FormatVersion"] isEqual:@1] ||
        !NameValid(URL.lastPathComponent.stringByDeletingPathExtension) ||
        (c[@"Name"]&&!NameValid(c[@"Name"])) ||
        !Supported(c[@"Guest"]) ||
        ![c[@"Identifier"] isKindOfClass:NSString.class] ||
        ![[NSUUID alloc] initWithUUIDString:c[@"Identifier"]]) {
        if (error) *error = MachineSettingsError(@"BaseInvalid", @"Settings",
            VIMLocalized(@"ui.this-mac-s-configuration-is-invalid-or-not-supported-by-this-version", @"This Mac’s configuration is invalid or not supported by this version."), failure);
        return nil;
    }
    NSMutableArray *fileKeys=[NSMutableArray arrayWithArray:@[@"Disk",@"Firmware",@"NVRAM",@"BootMedia"]];
    if(VIMIsWindowsGuest(c[@"Guest"])||[@[@"seabios",@"ovmf"] containsObject:c[@"FirmwareSource"]?:@""]) {
        fileKeys=[NSMutableArray arrayWithArray:@[@"Disk"]];
    } else if([c[@"FirmwareSource"] isEqual:@"application"]) {
        [fileKeys removeObjectsInArray:@[@"Firmware",@"BootMedia"]];
    }
    if(c[@"BootMediaKind"]&&![@[@"legacy-opencore-iso",@"efi-disk"] containsObject:c[@"BootMediaKind"]]) {
        Fail(error,VIMLocalized(@"ui.this-mac-uses-an-unsupported-boot-media-format", @"This Mac uses an unsupported boot media format."));return nil;
    }
    if(c[@"InstallerMedia"]) {
        if(c[@"InstallerMediaKind"]&&![@[@"optical",@"disk"] containsObject:c[@"InstallerMediaKind"]]) {
            Fail(error,VIMLocalized(@"ui.unsupported-installer-media-device-type", @"Unsupported installer media device type."));return nil;
        }
        if(![@[@"installing",@"patching"] containsObject:c[@"InstallState"]] ||
           (![c[@"InstallerMedia"] isEqual:@"Installation/Installer.iso"]&&
            !([c[@"InstallerMediaShared"] isEqual:@YES]&&[c[@"InstallerMedia"] isKindOfClass:NSString.class]&&[c[@"InstallerMedia"] isAbsolutePath]))) {
            Fail(error,VIMLocalized(@"ui.installer-media-is-attached-in-an-invalid-installation-state", @"Installer media is attached in an invalid installation state."));return nil;
        }
        [fileKeys addObject:@"InstallerMedia"];
    }
    for (NSString *key in fileKeys) {
        id path = c[key];
        if([key isEqual:@"Disk"]&&[c[@"DiskExternal"] isEqual:@YES]) {
            if(![path isKindOfClass:NSString.class]||![path isAbsolutePath]) {
                Fail(error,VIMLocalized(@"ui.the-package-contains-an-invalid-file-path", @"The package contains an invalid file path."));return nil;
            }
            NSNumber *regular=nil;
            if(![[NSURL fileURLWithPath:path] getResourceValue:&regular forKey:NSURLIsRegularFileKey error:&failure]||!regular.boolValue) {
                if (error) *error = MachineSettingsError(@"BaseInvalid", key, [NSString stringWithFormat:VIMLocalized(@"ui.the-file-is-missing-or-outside-this-package", @"The %@ file is missing or outside this package."),key], failure);
                return nil;
            }
            continue;
        }
        if([key isEqual:@"InstallerMedia"]&&[c[@"InstallerMediaShared"] isEqual:@YES]) {
            if(![path isKindOfClass:NSString.class]||![path isAbsolutePath]) {
                Fail(error,VIMLocalized(@"ui.shared-installer-path-must-be-absolute", @"Shared installer path must be absolute."));return nil;
            }
            // Shared media is checked when starting the VM, not when listing it.
            continue;
        }
        if (![path isKindOfClass:NSString.class] || ![path length] || [path isAbsolutePath]) {
            Fail(error, VIMLocalized(@"ui.the-package-contains-an-invalid-file-path", @"The package contains an invalid file path.")); return nil;
        }
        NSURL *file = [[URL URLByAppendingPathComponent:path] URLByResolvingSymlinksInPath];
        NSNumber *regular = nil;
        if (![file.path hasPrefix:[URL.path stringByAppendingString:@"/"]] ||
            ![file getResourceValue:&regular forKey:NSURLIsRegularFileKey error:&failure] || !regular.boolValue) {
            if (error) *error = MachineSettingsError(@"BaseInvalid", key, [NSString stringWithFormat:VIMLocalized(@"ui.the-file-is-missing-or-outside-this-package", @"The %@ file is missing or outside this package."), key], failure);
            return nil;
        }
    }
    if(!SettingsValid(c)) { Fail(error,VIMLocalized(@"ui.this-mac-has-invalid-memory-processor-or-network-settings", @"This Mac has invalid memory, processor or network settings."));return nil; }
    NSDictionary *state=[NSFileManager.defaultManager attributesOfItemAtPath:[URL URLByAppendingPathComponent:@"State"].path error:&failure];
    if (![state[NSFileType] isEqual:NSFileTypeDirectory]) {
        if (error) *error = MachineSettingsError(@"StateDirectory", @"Settings", VIMLocalized(@"ui.this-mac-s-state-folder-is-missing-or-is-not-a-regular", @"This Mac’s State folder is missing or is not a regular folder."), failure);
        return nil;
    }
    return c;
}

@interface VIMMachine ()
@property(nonatomic) NSData *validatedData;
@property(nonatomic) NSDictionary *validatedBase;
@property NSNumber *cachedDiskCapacity;
- (BOOL)authorizeUpdateRepair:(NSDictionary *)report claim:(BOOL)claim error:(NSError **)error;
- (NSDictionary *)updateDisplayBaseline;
- (BOOL)hasPendingInPlaceUpdateWithBaseline:(NSDictionary *)baseline;
@end
/// Media the app prepared lives in its own Downloads/Preparation/<UUID>
/// attempt and is never reused for another Mac. Once the owner is installed,
/// delete that attempt unless another Mac in the library still references it.
static BOOL RemovePreparedMedia(NSString *path,NSURL *owner) {
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMKeepInstallers"])return NO;
    if(![path isKindOfClass:NSString.class]||!path.isAbsolutePath)return NO;
    NSURL *media=[NSURL fileURLWithPath:path].URLByResolvingSymlinksInPath;
    NSURL *attempt=media.URLByDeletingLastPathComponent.URLByDeletingLastPathComponent;
    NSURL *container=attempt.URLByDeletingLastPathComponent;
    BOOL legacy=[container.lastPathComponent isEqual:@"Preparation"]&&[container.URLByDeletingLastPathComponent.lastPathComponent isEqual:@"Downloads"];
    BOOL organized=[container.lastPathComponent isEqual:@"Installers"]&&[owner.URLByDeletingLastPathComponent.lastPathComponent isEqual:@"Machines"]&&
        [container.URLByDeletingLastPathComponent.path isEqual:owner.URLByDeletingLastPathComponent.URLByDeletingLastPathComponent.path];
    if(![media.URLByDeletingLastPathComponent.lastPathComponent isEqual:@"Media"]||
       (!legacy&&!organized)||![[NSUUID alloc] initWithUUIDString:attempt.lastPathComponent])return NO;
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *prefix=[attempt.path stringByAppendingString:@"/"];
    NSDictionary *creation=[NSUserDefaults.standardUserDefaults dictionaryForKey:@"VIMCreationJob"];
    NSString *creatingMedia=creation[@"Media"];
    if([creatingMedia isKindOfClass:NSString.class]&&[creatingMedia.stringByResolvingSymlinksInPath hasPrefix:prefix])return NO;
    for(NSURL *sibling in [fm contentsOfDirectoryAtURL:owner.URLByDeletingLastPathComponent includingPropertiesForKeys:nil options:0 error:nil]?:@[]) {
        if(![sibling.pathExtension isEqual:@"vintelmac"]||[sibling.URLByResolvingSymlinksInPath.path isEqual:owner.URLByResolvingSymlinksInPath.path])continue;
        NSDictionary *config=[NSDictionary dictionaryWithContentsOfURL:[sibling URLByAppendingPathComponent:@"Machine.plist"]];
        if(!config)return NO;
        NSString *other=config[@"InstallerMedia"];
        if([other isKindOfClass:NSString.class]&&[other.stringByResolvingSymlinksInPath hasPrefix:prefix])return NO;
    }
    return [fm removeItemAtURL:attempt error:nil];
}
@implementation VIMMachine
- (NSString *)name {
    NSString *stem=self.URL.lastPathComponent.stringByDeletingPathExtension;
    // Legacy UUID packages retain their display name until safely migrated.
    return [[NSUUID alloc] initWithUUIDString:stem]&&self.configuration[@"Name"]?self.configuration[@"Name"]:stem;
}
- (NSString *)guest { return self.configuration[@"Guest"]; }
- (BOOL)windowsGuest { return VIMIsWindowsGuest(self.guest); }
- (NSURL *)expressInstallStateURL {
    return [[self.URL URLByAppendingPathComponent:@"State" isDirectory:YES]
            URLByAppendingPathComponent:@"ExpressInstall.plist"];
}
- (BOOL)isWindowsExpressInstalling {
    return self.windowsGuest && [self.configuration[@"InstallState"] isEqual:@"express-installing"];
}
- (NSString *)neptuneBackend {
    id value=VIMEffectiveVirtIOGPUBackend(self.configuration,@{});
    return [value isKindOfClass:NSString.class]&&[value isEqual:@"d3dmetal"]?@"d3dmetal":@"dxmt";
}
- (NSString *)windowsKeyboardMapping {
    id value=self.configuration[@"WindowsKeyboardMapping"];
    if([value isKindOfClass:NSString.class]&&[@[@"default",@"swap",@"command-to-control"] containsObject:value])return value;
    return @"default";
}
- (BOOL)retinaEnabled {
    id value=self.configuration[@"RetinaEnabled"];
    if([value isKindOfClass:NSNumber.class])return [value boolValue];
    id mode=self.configuration[@"DisplayMode"];
    if([mode isKindOfClass:NSString.class])return ![mode isEqual:@"scaled"];
    if(self.windowsGuest)return VIMWindowsDefaultRetinaEnabled(self.guest,self.configuration);
    return YES;
}
- (BOOL)autoDisplayScalingEnabled {
    id value=self.configuration[@"AutoDisplayScalingEnabled"];
    if([value isKindOfClass:NSNumber.class])return [value boolValue];
    if(self.windowsGuest)return VIMWindowsDefaultAutoDisplayScalingEnabled(self.guest,self.configuration);
    return NO;
}
- (NSInteger)autoFitWidth {
    id value=self.configuration[@"AutoFitWidth"];
    if(![value isKindOfClass:NSNumber.class])return 0;
    NSInteger width=[value integerValue];
    return (width>0&&width<=8192)?width:0;
}
- (NSInteger)autoFitHeight {
    id value=self.configuration[@"AutoFitHeight"];
    if(![value isKindOfClass:NSNumber.class])return 0;
    NSInteger height=[value integerValue];
    return (height>0&&height<=8192)?height:0;
}
- (BOOL)modernHTTPSEnabled {
    id value=self.configuration[@"ModernHTTPSEnabled"];
    if([value isKindOfClass:NSNumber.class])return [value boolValue];
    return self.windowsGuest&&VIMWindowsCapabilitiesForConfiguration(self.guest,self.configuration).requiresLegacyModernHTTPS;
}
- (NSURL *)tpmDirectoryURL {
    return [[self.URL URLByAppendingPathComponent:@"State" isDirectory:YES]
            URLByAppendingPathComponent:@"tpm" isDirectory:YES];
}
- (NSURL *)tpmStateFileURL {
    return [self.tpmDirectoryURL URLByAppendingPathComponent:@"tpm2-00.permall"];
}
- (BOOL)tpmEnabled {
    return self.windowsGuest&&VIMWindowsTPMEnabled(self.guest,self.configuration);
}
- (BOOL)hasInitializedTPMState {
    struct stat st;
    if(lstat(self.tpmStateFileURL.fileSystemRepresentation,&st)!=0)return NO;
    return S_ISREG(st.st_mode)&&st.st_size>0;
}
- (BOOL)relativeMouseRawInputEnabled {
    id value=self.editableConfiguration[@"RelativeMouseRawInput"];
    return [value isKindOfClass:NSNumber.class]?[value boolValue]:YES;
}
- (NSString *)dismissedGuestToolsVersion {
    id value=self.configuration[@"DismissedGuestToolsVersion"];
    return ([value isKindOfClass:NSString.class]&&[value length]>0)?value:nil;
}
- (BOOL)guestToolsFirstRunPromptDismissed {
    id value=self.editableConfiguration[@"GuestToolsFirstRunPromptDismissed"];
    return [value isKindOfClass:NSNumber.class]?[value boolValue]:NO;
}
+ (NSString *)resolvedQemuImgPath {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *bundled=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/bin/qemu-img"].path;
    if(bundled.length&&[fm isExecutableFileAtPath:bundled])return bundled;
    NSString *root=VIMMachineDevelopmentSourceRoot();
    if(root.length) {
        NSString *runtimeDir=[NSDictionary dictionaryWithContentsOfFile:[root stringByAppendingPathComponent:@"Build/RuntimeLocation.plist"]][@"Directory"];
        NSMutableArray<NSString *> *candidates=[NSMutableArray array];
        if([runtimeDir isKindOfClass:NSString.class]&&runtimeDir.length)
            [candidates addObject:[runtimeDir stringByAppendingPathComponent:@"qemu-img"]];
        [candidates addObject:[root stringByAppendingPathComponent:@"Build/QEMU-arm64/qemu-img"]];
        [candidates addObject:[root stringByAppendingPathComponent:@"Build/qemu/build-arm64-pvg/qemu-img"]];
        for(NSString *candidate in candidates)
            if([fm isExecutableFileAtPath:candidate])return candidate;
    }
    return nil;
}
+ (NSURL *)resolvedQemuImgURL {
    NSString *path=[self resolvedQemuImgPath];
    return path.length?[NSURL fileURLWithPath:path]:nil;
}
- (BOOL)preMetalGuest {return VIMGuestUsesOpenGLDesktop(self.guest);}
- (BOOL)passthroughOpenGLEnabled {
    id choice=self.configuration[@"PassthroughOpenGLEnabled"]?:self.configuration[@"LegacyDirectGLBridge"];
    return choice?[choice boolValue]:[self.guest isEqual:@"mojave"];
}
- (BOOL)openGLResearchGuest { return self.preMetalGuest&&OpenGLResearchEnabled(); }
- (uint64_t)diskCapacityBytes {
    if(self.cachedDiskCapacity)return self.cachedDiskCapacity.unsignedLongLongValue;
    uint64_t capacity=0;
    NSNumber *recorded=self.configuration[@"DiskGiB"];
    if([recorded isKindOfClass:NSNumber.class]&&recorded.doubleValue>0&&recorded.doubleValue<=1048576)
        capacity=(uint64_t)(recorded.doubleValue*(1ULL<<30));
    NSString *path=self.configuration[@"Disk"];
    if(!capacity&&[path isKindOfClass:NSString.class]&&path.length) {
        NSURL *diskURL=([self.configuration[@"DiskExternal"] isEqual:@YES]&&path.isAbsolutePath)?
            [NSURL fileURLWithPath:path]:[self.URL URLByAppendingPathComponent:path];
        int fd=open(diskURL.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        struct stat info;unsigned char header[32];
        if(fd>=0) {
            // QCOW2 v2/v3: big-endian virtual size at bytes 24–31, otherwise raw file size.
            if(!fstat(fd,&info)&&S_ISREG(info.st_mode)&&pread(fd,header,sizeof(header),0)==sizeof(header)&&
               !memcmp(header,"QFI\xfb",4)&&header[4]==0&&header[5]==0&&header[6]==0&&(header[7]==2||header[7]==3)) {
                uint64_t size;memcpy(&size,header+24,sizeof(size));capacity=CFSwapInt64BigToHost(size);
            } else if(S_ISREG(info.st_mode)&&info.st_size>0) {
                capacity=(uint64_t)info.st_size;
            }
            close(fd);
        }
    }
    self.cachedDiskCapacity=@(capacity);return capacity;
}
// This cache is separate from the launch snapshot. Compare actual plist bytes
// so an atomic replacement with the same size and timestamp is still detected.
- (NSDictionary *)latestBase:(NSError **)error {
    NSData *data = ReadMachineData(self.URL, error);
    if (!data) return nil;
    if ([data isEqualToData:_validatedData]) return _validatedBase;
    NSError *failure = nil;
    NSDictionary *base = ValidatedPackage(self.URL, data, &failure);
    if (!base) {
        if (error) *error = failure.userInfo[@"Reason"] ? failure :
            MachineSettingsError(@"BaseInvalid", @"Settings", failure.localizedDescription, failure);
        return nil;
    }
    if (![base[@"Identifier"] isEqual:self.configuration[@"Identifier"]]) {
        SettingError(error, @"Replaced", @"Identifier", VIMLocalized(@"vimmachine.package-replaced", @"A different virtual machine is now at this location. Reopen the correct machine and try again."));
        return nil;
    }
    _validatedBase = base;
    _validatedData = data;
    return base;
}

- (NSDictionary *)editableConfiguration {
    return [self editableConfigurationWithError:nil];
}

- (NSDictionary *)editableConfigurationWithError:(NSError **)error {
    int fd = ConfigurationLock(self.URL, error);
    if (fd < 0) return self.configuration;
    @try {
        NSDictionary *base = [self latestBase:error];
        if (!base) return self.configuration;
        NSDictionary *queue = ReadPending(self.URL, NULL, error);
        return queue ? EditableValues(base, queue[@"Settings"], error) : base;
    } @finally { close(fd); }
}

- (NSString *)pendingName {
    int fd = ConfigurationLock(self.URL, nil);
    if (fd < 0) return nil;
    @try {
        return [self latestBase:nil] ? ReadPending(self.URL, NULL, nil)[@"RequestedBundleName"] : nil;
    } @finally { close(fd); }
}

+ (instancetype)loadURL:(NSURL *)URL error:(NSError **)error {
    if (!URL.isFileURL || ![URL.pathExtension isEqual:@"vintelmac"]) {
        Fail(error, VIMLocalized(@"ui.choose-a-vintelmac-package", @"Choose a .vintelmac package.")); return nil;
    }
    URL = URL.URLByResolvingSymlinksInPath;
    NSData *data = ReadMachineData(URL, error);
    NSDictionary *base = data ? ValidatedPackage(URL, data, error) : nil;
    if (!base) return nil;
    VIMMachine *machine = [self new];
    machine->_URL = URL;
    machine->_configuration = machine->_validatedBase = base;
    machine->_validatedData = data;
    (void)machine.diskCapacityBytes; // Warm on the library's background scan.
    return machine;
}
static BOOL InstallerIsMissing(NSURL *URL) {
    struct stat media;
    return URL&&lstat(URL.fileSystemRepresentation,&media)&&errno==ENOENT;
}
- (NSURL *)sharedInstallerURL {
    NSString *installer=self.configuration[@"InstallerMedia"];
    if(!installer.length||![self.configuration[@"InstallerMediaShared"] boolValue])return nil;
    NSURL *original=[NSURL fileURLWithPath:installer];
    if(!InstallerIsMissing(original))return original;
    NSURL *mediaDirectory=original.URLByDeletingLastPathComponent;
    NSURL *attempt=mediaDirectory.URLByDeletingLastPathComponent;
    NSURL *machines=self.URL.URLByDeletingLastPathComponent;
    if(![machines.lastPathComponent isEqual:@"Machines"]||
       ![attempt.URLByDeletingLastPathComponent.lastPathComponent isEqual:@"Installers"]||
       ![mediaDirectory.lastPathComponent isEqual:@"Media"]||![[NSUUID alloc] initWithUUIDString:attempt.lastPathComponent]||
       ![@[@"Installer.iso",@"Installer.img"] containsObject:original.lastPathComponent])return original;

    NSDictionary *owner=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"Installation/Ownership.plist"]];
    NSURL *root=[VIMLibraryLocation installersURLForMachines:machines];
    NSURL *candidate=[root URLByAppendingPathComponent:[NSString pathWithComponents:@[attempt.lastPathComponent,@"Media",original.lastPathComponent]]];
    struct stat media;
    if([owner[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]&&[owner[@"Media"] isEqual:installer]&&
       [candidate.path isEqual:candidate.URLByResolvingSymlinksInPath.path]&&
       !lstat(candidate.fileSystemRepresentation,&media)&&S_ISREG(media.st_mode)&&
       [owner[@"Size"] isKindOfClass:NSNumber.class]&&media.st_size==[owner[@"Size"] longLongValue])return candidate;
    return original;
}
- (BOOL)missingSharedInstaller {
    return InstallerIsMissing(self.sharedInstallerURL);
}
- (BOOL)detachMissingSharedInstaller:(NSError **)error {
    NSURL *lock=[self.URL URLByAppendingPathComponent:@"State/Session.lock"];
    int fd=open(lock.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat info;
    if(fd<0||fstat(fd,&info)||!S_ISREG(info.st_mode)||info.st_nlink!=1||flock(fd,LOCK_EX|LOCK_NB)) {
        if(fd>=0)close(fd);
        return Fail(error,VIMLocalized(@"vimmachine.stop-before-detaching-installer", @"Shut down this virtual machine before detaching its installer."));
    }
    int edit=ConfigurationLock(self.URL,error);if(edit<0){close(fd);return NO;}
    @try {
        VIMMachine *fresh=[VIMMachine loadURL:self.URL error:error];if(!fresh)return NO;
        if(![fresh.configuration[@"Identifier"] isEqual:self.configuration[@"Identifier"]]||
           ![fresh.configuration[@"InstallerMedia"] isEqual:self.configuration[@"InstallerMedia"]]||!fresh.missingSharedInstaller)
            return Fail(error,VIMLocalized(@"vimmachine.installer-reference-changed", @"The installer is available or its reference changed. Refresh the library and try again."));
        NSMutableDictionary *config=[fresh.configuration mutableCopy];
        [config removeObjectsForKeys:@[@"InstallerMedia",@"InstallerMediaKind",@"InstallerMediaShared"]];
        NSData *data=WritePlist(config,[self.URL URLByAppendingPathComponent:@"Machine.plist"],error);
        if(!data)return NO;
        _validatedData=data;
        _validatedBase=_configuration=[config copy];
        return YES;
    } @finally {close(edit);close(fd);}
}
- (BOOL)firmwareSelectsInstaller {
    if(self.windowsGuest)return NO;
    NSString *nvram=self.configuration[@"NVRAM"];
    if(![nvram isKindOfClass:NSString.class]||!nvram.length)return NO;
    return VIMFirmwareBootTargetAtURL([self.URL URLByAppendingPathComponent:nvram])==VIMFirmwareBootInstaller;
}
- (BOOL)requiresStandardVGAForUpdate {
    // The native 10.13 update BaseSystem has none of the installed system's
    // OpenGL support. Its updater progresses on standard VGA, but stalled on
    // the installed VMware adapter. Use Apple's actual boot selection so the
    // normal installed system gets its original adapter back automatically.
    return !self.windowsGuest&&[self.guest isEqual:@"highsierra"]&&[self firmwareSelectsInstaller];
}
- (NSDictionary *)updaterDisplayRecord {
    NSDictionary *updater=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/UpdateDisplay.plist"]];
    if([updater[@"FormatVersion"] isEqual:@1]&&[updater[@"Guest"] isEqual:self.guest]&&
       [updater[@"PreviousTransactionID"] isKindOfClass:NSString.class]&&[[NSUUID alloc] initWithUUIDString:updater[@"PreviousTransactionID"]]&&
       [updater[@"PreviousBuild"] isKindOfClass:NSString.class]&&[updater[@"PreviousBuild"] length]>0&&
       [updater[@"VolumeUUID"] isKindOfClass:NSString.class]&&[updater[@"VolumeUUID"] length]>0)return updater;
    return nil;
}
- (BOOL)hasPendingGuestUpdate {
    if(self.windowsGuest||self.configuration[@"InstallerMedia"])return NO;
    if([self firmwareSelectsInstaller])return YES;
    NSDictionary *updater=[self updaterDisplayRecord],*current=[self updateDisplayBaseline];
    if(updater) {
        // Keep the host awake beyond file publication and the graphics
        // restart. The existing baseline only admits verified live graphics.
        return !current||[current[@"PreviousTransactionID"] isEqual:updater[@"PreviousTransactionID"]]||
            [current[@"PreviousBuild"] isEqual:updater[@"PreviousBuild"]]||
            ![current[@"VolumeUUID"] isEqual:updater[@"VolumeUUID"]];
    }
    return [self hasPendingInPlaceUpdateWithBaseline:current];
}
- (BOOL)requiresInstallerDisplay {
    if(self.windowsGuest)return NO;
    if(self.preMetalGuest)return YES;
    // Security updates boot a temporary OS without the installed system's PVG
    // patches. Preserve its verified receipt, but use software video whenever
    // Apple's live firmware variable explicitly selects that installer.
    if([self firmwareSelectsInstaller])return YES;
    NSDictionary *updater=[self updaterDisplayRecord];
    if(updater) {
        NSDictionary *state=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"]];
        NSDictionary *result=state[@"GuestResult"];
        // The updater may clear its firmware selection before the first normal
        // boot, although it has replaced PVG. A preparation/unknown write is
        // not enough: only a completed *new-build*, same-volume publish can
        // release the software-display hold for postboot Metal verification.
        BOOL repaired=self.hasPublishedGuestGraphics&&
            ![state[@"TransactionID"] isEqual:updater[@"PreviousTransactionID"]]&&
            [result[@"ProductBuildVersion"] isKindOfClass:NSString.class]&&
            ![result[@"ProductBuildVersion"] isEqual:updater[@"PreviousBuild"]]&&
            [result[@"VolumeUUID"] isEqual:updater[@"VolumeUUID"]];
        if(!repaired)return YES;
    }
    if(!self.configuration[@"InstallerMedia"] &&
       ![self.configuration[@"InstallState"] isEqual:@"host-populated"])return NO;
    NSDictionary *native=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/NativeBigSurDisplay.plist"]];
    BOOL nativeBigSur=VIMIsAssistantGuest(self.guest)&&[native[@"FormatVersion"] isEqual:@1]&&
        [native[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]&&
        [native[@"Guest"] isEqual:self.guest]&&[native[@"NativePVGAvailable"] isEqual:@YES]&&
        [native[@"VolumeUUID"] isKindOfClass:NSString.class]&&[[NSUUID alloc] initWithUUIDString:native[@"VolumeUUID"]];
    return !self.hasPublishedGuestGraphics&&!nativeBigSur;
}
- (BOOL)requiresInstallerDisplayForBoot {
    return self.requiresInstallerDisplay||[self hasPendingInPlaceUpdateWithBaseline:[self updateDisplayBaseline]];
}
- (BOOL)prepareNativeBigSurDisplayWithGuestReport:(NSDictionary *)report error:(NSError **)error {
    if(!VIMIsAssistantGuest(self.guest)||!self.requiresInstallerDisplay||self.hasPublishedGuestGraphics||
       ![self.configuration[@"InstallState"] isEqual:@"installing"]||!self.configuration[@"InstallerMedia"]||
       ![report[@"Guest"] isEqual:self.guest]||![report[@"LiveRoot"] isEqual:@YES]||
       ![report[@"KernelMatchesSystem"] isEqual:@YES]||![report[@"InstalledRootPresent"] isEqual:@YES]||
       ![report[@"RecoveryToolsPresent"] isEqual:@NO]||![report[@"InstallerMarkers"] isEqual:@[]]||
       ![report[@"SetupComplete"] isEqual:@NO]||![report[@"NativePVGAvailable"] isEqual:@YES])return NO;
    if([self firmwareSelectsInstaller])return NO;
    NSDictionary *previous=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/NativeBigSurDisplay.plist"]];
    if([previous[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]&&
       [previous[@"VolumeUUID"] isEqual:report[@"VolumeUUID"]]&&[previous[@"NativePVGAvailable"] isEqual:@YES])return NO;
    for(NSString *key in @[@"VolumeUUID",@"BootSessionUUID"])
        if(![report[key] isKindOfClass:NSString.class]||![[NSUUID alloc] initWithUUIDString:report[key]])return NO;
    NSString *build=report[@"ProductBuildVersion"];
    if(![build isKindOfClass:NSString.class]||!build.length||build.length>40||
       [build rangeOfCharacterFromSet:NSCharacterSet.alphanumericCharacterSet.invertedSet].location!=NSNotFound)return NO;
    // The agent belongs to this running VM. This selects its shipped driver,
    // not a donated kext, account change, install completion or ISO cleanup.
    NSDictionary *record=@{@"FormatVersion":@1,@"Guest":self.guest,@"NativePVGAvailable":@YES,
        @"MachineIdentifier":self.configuration[@"Identifier"],@"VolumeUUID":report[@"VolumeUUID"],
        @"BootSessionUUID":report[@"BootSessionUUID"],@"ProductBuildVersion":build};
    return Save(record,[self.URL URLByAppendingPathComponent:@"State/NativeBigSurDisplay.plist"],error);
}
- (NSDictionary *)updateDisplayBaseline {
    NSURL *journal=[self.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
    NSDictionary *state=[NSDictionary dictionaryWithContentsOfURL:journal];
    if(!state&&![NSFileManager.defaultManager fileExistsAtPath:journal.path]) {
        NSDictionary *assembly=[self verifiedHostAssemblyGraphics];
        if(!assembly)return nil;
        return @{@"FormatVersion":@1,@"Guest":self.guest,
            @"PreviousTransactionID":assembly[@"MachineIdentifier"],@"PreviousBuild":assembly[@"ProductBuildVersion"],
            @"VolumeUUID":assembly[@"VolumeUUID"],@"StartedAt":NSDate.date};
    }
    if(!self.hasPublishedGuestGraphics)return nil;
    NSDictionary *verified=state[@"PostBootVerification"]?:state[@"PreviousPostBootVerification"],*result=state[@"GuestResult"];
    if(![verified isKindOfClass:NSDictionary.class]||![verified[@"TransactionID"] isEqual:state[@"TransactionID"]]||
       ![verified[@"ProductBuildVersion"] isKindOfClass:NSString.class]||![verified[@"ProductBuildVersion"] length]||
       ![verified[@"VolumeUUID"] isKindOfClass:NSString.class]||![verified[@"VolumeUUID"] length]||
       ![verified[@"VerifiedAfterReboot"] isEqual:@YES]||![verified[@"MetalCommandVerified"] isEqual:@YES]||
       ![verified[@"ProductBuildVersion"] isEqual:result[@"ProductBuildVersion"]]||
       ![verified[@"VolumeUUID"] isEqual:result[@"VolumeUUID"]])
        return nil; // Firmware can still select software video without a verified baseline.
    return @{@"FormatVersion":@1,@"Guest":self.guest,@"PreviousTransactionID":state[@"TransactionID"],
        @"PreviousBuild":verified[@"ProductBuildVersion"],@"VolumeUUID":verified[@"VolumeUUID"],@"StartedAt":NSDate.date};
}
- (BOOL)hasPendingInPlaceUpdateWithBaseline:(NSDictionary *)baseline {
    if(!baseline||self.preMetalGuest||![self.configuration[@"InstallState"] isEqual:@"installed"]||
       self.configuration[@"InstallerMedia"])return NO;
    NSDictionary *observed=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/GuestStatus.plist"]];
    return VIMPendingInPlaceUpdate(observed,self.guest,baseline);
}
- (BOOL)prepareUpdaterDisplayForBoot:(NSError **)error {
    if(self.windowsGuest)return YES;
    NSDictionary *record=[self updateDisplayBaseline];
    if(!record)return YES;
    BOOL firmwareSelectsUpdate=[self firmwareSelectsInstaller];
    if(!firmwareSelectsUpdate&&![self hasPendingInPlaceUpdateWithBaseline:record])return YES;
    return Save(record,[self.URL URLByAppendingPathComponent:@"State/UpdateDisplay.plist"],error);
}
- (NSDictionary *)hostAssembly {
    if(self.preMetalGuest||self.configuration[@"InstallerMedia"]||![self.configuration[@"InstallState"] isEqual:@"installed"])return nil;
    NSDictionary *assembly=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/HostAssembly.plist"]];
    NSDictionary *target=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/InstallationTarget.plist"]];
    NSString *volume=assembly[@"VolumeUUID"],*build=assembly[@"ProductBuildVersion"];
    if(![assembly[@"FormatVersion"] isEqual:@1]||![assembly[@"Guest"] isEqual:self.guest]||
       ![target[@"FormatVersion"] isEqual:@1]||![target[@"Filesystem"] isEqual:@"APFS"]||
       ![volume isKindOfClass:NSString.class]||![[NSUUID alloc] initWithUUIDString:volume]||![volume isEqual:target[@"VolumeUUID"]]||
       ![build isKindOfClass:NSString.class]||!build.length)return nil;
    return assembly;
}
- (NSDictionary *)verifiedHostAssemblyGraphics {
    NSDictionary *assembly=[self hostAssembly],*evidence=assembly[@"GraphicsVerification"];
    if(![assembly[@"Phase"] isEqual:@"graphics-verified"]||![evidence isKindOfClass:NSDictionary.class]||
       ![evidence[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]||
       ![evidence[@"MetalCommandVerified"] isEqual:@YES]||![evidence[@"ProductBuildVersion"] isEqual:assembly[@"ProductBuildVersion"]]||
       ![evidence[@"VolumeUUID"] isEqual:assembly[@"VolumeUUID"]]||![evidence[@"BootSessionUUID"] isKindOfClass:NSString.class]||
       ![[NSUUID alloc] initWithUUIDString:evidence[@"BootSessionUUID"]])return nil;
    return evidence;
}
- (BOOL)hasPendingHostAssemblyVerification {
    if(self.configuration[@"InstallerMedia"])return NO;
    NSDictionary *assembly=self.preMetalGuest?[NSDictionary dictionaryWithContentsOfURL:
        [self.URL URLByAppendingPathComponent:@"State/HostAssembly.plist"]]:[self hostAssembly];
    if(![assembly[@"FormatVersion"] isEqual:@1]||![assembly[@"Guest"] isEqual:self.guest]||
       ![assembly[@"Phase"] isEqual:@"awaiting-first-boot"])return NO;
    if(!self.preMetalGuest)return YES;
    NSDictionary *completed=[NSDictionary dictionaryWithContentsOfURL:
        [self.URL URLByAppendingPathComponent:@"State/LegacyGuestInstallation.plist"]];
    return !([completed[@"Phase"] isEqual:@"graphics-verified"]&&
        [completed[@"Guest"] isEqual:self.guest]&&
        [completed[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]);
}
- (BOOL)hostAssemblyNeedsGraphicsVerificationWithGuestReport:(NSDictionary *)report {
    NSDictionary *assembly=[self hostAssembly];NSString *boot=report[@"BootSessionUUID"];
    return [assembly[@"Phase"] isEqual:@"awaiting-first-boot"]&&[report[@"Guest"] isEqual:self.guest]&&
        [report[@"InstalledSystemCandidate"] isEqual:@YES]&&[report[@"LiveRoot"] isEqual:@YES]&&
        [report[@"KernelMatchesSystem"] isEqual:@YES]&&[report[@"DesktopRunning"] isEqual:@YES]&&
        [report[@"ProductBuildVersion"] isEqual:assembly[@"ProductBuildVersion"]]&&
        [report[@"VolumeUUID"] isEqual:assembly[@"VolumeUUID"]]&&
        [boot isKindOfClass:NSString.class]&&[[NSUUID alloc] initWithUUIDString:boot];
}
- (BOOL)recordHostAssemblyGraphicsVerification:(NSDictionary *)evidence guestReport:(NSDictionary *)report error:(NSError **)error {
    int lock=ConfigurationLock(self.URL,error);if(lock<0)return NO;
    @try {
        if(![self hostAssemblyNeedsGraphicsVerificationWithGuestReport:report]||![evidence[@"MetalCommandVerified"] isEqual:@YES]||
           ![evidence[@"ProductBuildVersion"] isEqual:report[@"ProductBuildVersion"]]||
           ![evidence[@"VolumeUUID"] isEqual:report[@"VolumeUUID"]]||![evidence[@"BootSessionUUID"] isEqual:report[@"BootSessionUUID"]])return NO;
        NSMutableDictionary *assembly=[[self hostAssembly] mutableCopy],*verified=[evidence mutableCopy];
        verified[@"MachineIdentifier"]=self.configuration[@"Identifier"];
        assembly[@"GraphicsVerification"]=verified;assembly[@"Phase"]=@"graphics-verified";
        if(!Save(assembly,[self.URL URLByAppendingPathComponent:@"State/HostAssembly.plist"],error))return NO;
        [self retireVerifiedHostInstallDownload];
        return YES;
    } @finally {close(lock);}
}
- (CGFloat)guestDisplayMaxWidth {
    CGFloat limit=VIMGuestDisplayMaxWidth(self.guest);
    if(!limit)return 0;
    NSDictionary *state=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"]];
    // Each boot re-verifies; meanwhile the last result is kept as "Previous".
    NSDictionary *verified=state[@"PostBootVerification"]?:state[@"PreviousPostBootVerification"];
    BOOL privateTiles=[verified isKindOfClass:NSDictionary.class]&&
        [verified[@"TransactionID"] isEqual:state[@"TransactionID"]]&&[verified[@"PrivateWindowTiles"] isEqual:@YES];
    return (privateTiles||[[self verifiedHostAssemblyGraphics][@"PrivateWindowTiles"] isEqual:@YES])?0:limit;
}
- (BOOL)hasPublishedGuestGraphics {
    NSURL *journal=[self.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
    NSDictionary *state=[NSDictionary dictionaryWithContentsOfURL:journal];
    if(!state&&![NSFileManager.defaultManager fileExistsAtPath:journal.path])return [self verifiedHostAssemblyGraphics]!=nil;
    NSString *identity=state[@"TransactionID"];
    NSDictionary *result=state[@"GuestResult"],*prepared=state[@"Preparation"];
    if(![state[@"FormatVersion"] isEqual:@1]||![identity isKindOfClass:NSString.class]||
       ![[NSUUID alloc] initWithUUIDString:identity]||
       ![result isKindOfClass:NSDictionary.class]||![prepared isKindOfClass:NSDictionary.class])return NO;
    // A preparation receipt alone, interrupted publication, or rollback must
    // never switch a fresh installation to a driver it cannot yet load.
    return ([@[@"awaiting-reboot",@"graphics-verified"] containsObject:state[@"Phase"]]&&
        [result[@"Phase"] isEqual:@"awaiting-reboot"]&&
        [result[@"TransactionID"] isEqual:identity]&&[prepared[@"TransactionID"] isEqual:identity]&&
        [prepared[@"GuestReport"] isKindOfClass:NSDictionary.class]&&
        [prepared[@"GuestReport"][@"Guest"] isEqual:self.guest]&&
        [prepared[@"GuestReport"][@"ProductBuildVersion"] isEqual:result[@"ProductBuildVersion"]]&&
        [prepared[@"GuestReport"][@"VolumeUUID"] isEqual:result[@"VolumeUUID"]]&&
        [result[@"FilesPublished"] isEqual:@YES]&&[result[@"RebootRequired"] isEqual:@YES]);
}
static BOOL AssistantHostGraphicsStaged(NSDictionary *assembly,NSString *guest) {
    NSString *key=[guest isEqual:@"bigsur"]?@"BigSurGraphicsStaged":@"AssistantGraphicsStaged";
    id snapshot=assembly[@"BootSnapshotUUID"];
    return [assembly[key] isEqual:@YES]&&[snapshot isKindOfClass:NSString.class]&&
        [[NSUUID alloc] initWithUUIDString:snapshot]!=nil;
}
- (BOOL)hasHostStagedAssistantGraphics {
    if(!VIMIsAssistantGuest(self.guest)||![self.configuration[@"InstallState"] isEqual:@"installed"])return NO;
    NSDictionary *assembly=[self hostAssembly];
    return [assembly[@"Phase"] isEqual:@"awaiting-first-boot"]&&
        [assembly[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]&&
        AssistantHostGraphicsStaged(assembly,self.guest);
}
- (BOOL)hasHostStagedPVGVerifier {
    return [[self hostAssembly][@"PVGVerifierStaged"] isEqual:@YES];
}
- (BOOL)hasHostStagedInitialPreferences {
    return [[self hostAssembly][@"InitialUserPreferencesStaged"] isEqual:@YES];
}
- (BOOL)rename:(NSString *)name error:(NSError **)error {
    if (!ValidRequestedName(name))
        return SettingError(error, @"InvalidValue", @"Name", VIMLocalized(@"ui.enter-a-name-of-1-128-characters-without-slashes-colons-or-a", @"Enter a name of 1–128 characters without slashes, colons, or a leading dot."));
    NSError *failure = nil;
    int fd = ConfigurationLock(self.URL, &failure);
    @try {
        NSDictionary *base = fd >= 0 ? [self latestBase:&failure] : nil;
        NSMutableDictionary *pending = base ? [ReadPending(self.URL, NULL, &failure) mutableCopy] : nil;
        if (!pending) {
            if (error) *error = RejectedEdit(@"Name", failure);
            return NO;
        }
        pending[@"RequestedBundleName"] = name;
        if (!SavePending(pending, self.URL, @"Name", error)) return NO;
    } @finally { if (fd >= 0) close(fd); }
    if ([self applyPendingChanges:&failure]) return YES;
    if (error) *error = failure.userInfo[@"RetryMachine"] ? failure : PublicationWarning(self, @"Name", failure, nil);
    return NO;
}
- (NSURL *)movePackageToDirectory:(NSURL *)destinationDirectory error:(NSError **)error {
    NSNumber *isDir=nil;
    if(!destinationDirectory.isFileURL||![destinationDirectory getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:error]||!isDir.boolValue) {
        Fail(error,VIMLocalized(@"vimmachine.move-invalid-destination", @"The selected destination is not a valid folder."));
        return nil;
    }
    NSFileManager *fm=NSFileManager.defaultManager;
    destinationDirectory=destinationDirectory.URLByResolvingSymlinksInPath;
    NSURL *oldURL=self.URL.URLByResolvingSymlinksInPath;
    if([destinationDirectory.path isEqual:oldURL.path]||[destinationDirectory.path hasPrefix:[oldURL.path stringByAppendingString:@"/"]]) {
        Fail(error,VIMLocalized(@"vimmachine.move-inside-self", @"A virtual machine can’t be moved inside itself."));
        return nil;
    }
    if([destinationDirectory.path isEqual:oldURL.URLByDeletingLastPathComponent.URLByResolvingSymlinksInPath.path])return oldURL;
    NSURL *destinationURL=[destinationDirectory URLByAppendingPathComponent:oldURL.lastPathComponent];
    if([fm fileExistsAtPath:destinationURL.path]) {
        Fail(error,[NSString stringWithFormat:VIMLocalized(@"vimmachine.move-destination-exists", @"An item named “%@” already exists in the destination folder."),oldURL.lastPathComponent]);
        return nil;
    }
    NSURL *lockURL=[oldURL URLByAppendingPathComponent:@"State/Session.lock"];
    int sessionFD=open(lockURL.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat lockInfo;
    if(sessionFD<0||fstat(sessionFD,&lockInfo)||!S_ISREG(lockInfo.st_mode)||lockInfo.st_nlink!=1||flock(sessionFD,LOCK_EX|LOCK_NB)) {
        if(sessionFD>=0)close(sessionFD);
        Fail(error,VIMLocalized(@"vimmachine.stop-before-moving", @"Shut down this virtual machine before moving it."));
        return nil;
    }
    int configFD=ConfigurationLock(oldURL,error);
    if(configFD<0){close(sessionFD);return nil;}
    __block BOOL locksOpen=YES;
    void (^releaseLocks)(void)=^{
        if(!locksOpen)return;
        locksOpen=NO;
        close(configFD);
        close(sessionFD);
    };
    @try {
        NSDictionary *base=[self latestBase:error];
        if(!base)return nil;
        struct stat srcStat,dstStat;
        if(stat(oldURL.fileSystemRepresentation,&srcStat)!=0||stat(destinationDirectory.fileSystemRepresentation,&dstStat)!=0) {
            Fail(error,VIMLocalized(@"vimmachine.move-invalid-destination", @"The selected destination is not a valid folder."));
            return nil;
        }
        BOOL sameVolume=(srcStat.st_dev==dstStat.st_dev);
        if(sameVolume) {
            if(![fm moveItemAtURL:oldURL toURL:destinationURL error:error])return nil;
            releaseLocks();
        } else {
            uint64_t totalSize=0;
            NSDirectoryEnumerator *enumerator=[fm enumeratorAtURL:oldURL
                includingPropertiesForKeys:@[NSURLIsRegularFileKey,NSURLTotalFileAllocatedSizeKey,NSURLFileSizeKey]
                options:0 errorHandler:nil];
            for(NSURL *file in enumerator) {
                NSNumber *reg=nil;[file getResourceValue:&reg forKey:NSURLIsRegularFileKey error:nil];
                if(!reg.boolValue)continue;
                NSNumber *sz=nil;[file getResourceValue:&sz forKey:NSURLTotalFileAllocatedSizeKey error:nil];
                if(!sz)[file getResourceValue:&sz forKey:NSURLFileSizeKey error:nil];
                totalSize+=sz.unsignedLongLongValue;
            }
            BOOL spaceOK=NO;
            uint64_t freeBytes=VIMAvailableCapacityAtDirectory(destinationDirectory,&spaceOK);
            uint64_t required=totalSize+(256ULL<<20);
            if(spaceOK&&freeBytes<required) {
                Fail(error,[NSString stringWithFormat:VIMLocalized(@"vimmachine.move-insufficient-space", @"The destination drive needs at least %@ of available space to move this virtual machine."),
                    [NSByteCountFormatter stringFromByteCount:(long long)required countStyle:NSByteCountFormatterCountStyleFile]]);
                return nil;
            }
            NSData *originalPlist=[NSData dataWithContentsOfURL:[oldURL URLByAppendingPathComponent:@"Machine.plist"] options:0 error:error];
            if(!originalPlist)return nil;
            NSString *diskRel=base[@"Disk"];
            struct stat originalDiskStat;
            BOOL hasOriginalDisk=[diskRel isKindOfClass:NSString.class]&&diskRel.length&&
                stat([oldURL URLByAppendingPathComponent:diskRel].fileSystemRepresentation,&originalDiskStat)==0&&S_ISREG(originalDiskStat.st_mode);
            NSURL *stagingURL=[destinationDirectory URLByAppendingPathComponent:[NSString stringWithFormat:@".%@.moving",NSUUID.UUID.UUIDString]];
            if(![fm copyItemAtURL:oldURL toURL:stagingURL error:error]) {
                [fm removeItemAtURL:stagingURL error:nil];
                return nil;
            }
            // Verify copied package metadata and primary disk size before publishing.
            NSData *copiedPlist=[NSData dataWithContentsOfURL:[stagingURL URLByAppendingPathComponent:@"Machine.plist"] options:0 error:nil];
            BOOL verified=[copiedPlist isEqualToData:originalPlist]&&RegularDirectory([stagingURL URLByAppendingPathComponent:@"State"]);
            if(verified&&hasOriginalDisk) {
                NSURL *copiedDisk=[[stagingURL URLByAppendingPathComponent:diskRel] URLByResolvingSymlinksInPath];
                struct stat copiedDiskStat;
                verified=[copiedDisk.path hasPrefix:[stagingURL.URLByResolvingSymlinksInPath.path stringByAppendingString:@"/"]]&&
                    stat(copiedDisk.fileSystemRepresentation,&copiedDiskStat)==0&&S_ISREG(copiedDiskStat.st_mode)&&
                    copiedDiskStat.st_size==originalDiskStat.st_size;
            }
            if(!verified) {
                [fm removeItemAtURL:stagingURL error:nil];
                Fail(error,VIMLocalized(@"vimmachine.move-verification-failed", @"The copied virtual machine could not be verified. The original package was left unchanged."));
                return nil;
            }
            if([fm fileExistsAtPath:destinationURL.path]||![fm moveItemAtURL:stagingURL toURL:destinationURL error:error]) {
                [fm removeItemAtURL:stagingURL error:nil];
                if(error&&!*error)Fail(error,[NSString stringWithFormat:VIMLocalized(@"vimmachine.move-destination-exists", @"An item named “%@” already exists in the destination folder."),oldURL.lastPathComponent]);
                return nil;
            }
            // Rename the still-locked source out of the library before removing
            // it. Partial cleanup must never delete the verified destination.
            NSURL *retiredURL=[oldURL.URLByDeletingLastPathComponent URLByAppendingPathComponent:
                [NSString stringWithFormat:@".%@.moved",NSUUID.UUID.UUIDString]];
            if(![fm moveItemAtURL:oldURL toURL:retiredURL error:error]) return nil;
            releaseLocks();
            NSError *removeError=nil;
            if(![fm removeItemAtURL:retiredURL error:&removeError])
                NSLog(@"Could not finish removing moved VM at %@: %@",retiredURL.path,removeError);
        }
        NSURL *finalURL=destinationURL.URLByResolvingSymlinksInPath;
        _URL=finalURL;
        RelocatedPackage(oldURL,finalURL,self.configuration[@"Identifier"]);
        return finalURL;
    } @finally {
        releaseLocks();
    }
}
- (BOOL)resizePrimaryDiskToGiB:(NSUInteger)newSizeGiB qemuImgPath:(NSString *)qemuImgPath error:(NSError **)error {
    if(newSizeGiB==0||newSizeGiB>2048) {
        return Fail(error,VIMLocalized(@"vimmachine.resize-invalid-size", @"Choose a disk size up to 2048 GB."));
    }
    NSString *toolPath=qemuImgPath.length?qemuImgPath:[VIMMachine resolvedQemuImgPath];
    if(!toolPath.length||![NSFileManager.defaultManager isExecutableFileAtPath:toolPath]) {
        return Fail(error,VIMLocalized(@"creation.missing-qemu-img-runtime", @"The qemu-img disk tool is missing from the application runtime."));
    }
    NSURL *lockURL=[self.URL URLByAppendingPathComponent:@"State/Session.lock"];
    int sessionFD=open(lockURL.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat lockInfo;
    if(sessionFD<0||fstat(sessionFD,&lockInfo)||!S_ISREG(lockInfo.st_mode)||lockInfo.st_nlink!=1||flock(sessionFD,LOCK_EX|LOCK_NB)) {
        if(sessionFD>=0)close(sessionFD);
        return Fail(error,VIMLocalized(@"vimmachine.stop-before-resizing", @"Shut down this virtual machine before resizing its disk."));
    }
    int configFD=ConfigurationLock(self.URL,error);
    if(configFD<0){close(sessionFD);return NO;}
    NSString *identifier=nil;
    BOOL resized=NO;
    @try {
        NSDictionary *base=[self latestBase:error];
        if(!base)return NO;
        identifier=base[@"Identifier"];
        NSString *diskRel=base[@"Disk"];
        if(![diskRel isKindOfClass:NSString.class]||!diskRel.length||diskRel.isAbsolutePath) {
            return Fail(error,VIMLocalized(@"vimmachine.resize-disk-missing", @"This virtual machine’s disk image is missing or not a valid QCOW2 disk."));
        }
        NSURL *diskURL=[[self.URL URLByAppendingPathComponent:diskRel] URLByResolvingSymlinksInPath];
        if(![diskURL.path hasPrefix:[self.URL.URLByResolvingSymlinksInPath.path stringByAppendingString:@"/"]]) {
            return Fail(error,VIMLocalized(@"vimmachine.resize-disk-missing", @"This virtual machine’s disk image is missing or not a valid QCOW2 disk."));
        }
        BOOL validQCOW2=NO;
        uint64_t actualBytes=VIMReadQCOW2VirtualSize(diskURL,&validQCOW2);
        if(!validQCOW2||actualBytes==0) {
            return Fail(error,VIMLocalized(@"vimmachine.resize-disk-missing", @"This virtual machine’s disk image is missing or not a valid QCOW2 disk."));
        }
        uint64_t recordedBytes=0;
        NSNumber *recorded=base[@"DiskGiB"];
        if([recorded isKindOfClass:NSNumber.class]&&recorded.doubleValue>0&&recorded.doubleValue<=1048576)
            recordedBytes=(uint64_t)(recorded.doubleValue*(1ULL<<30));
        uint64_t currentBytes=MAX(actualBytes,recordedBytes);
        uint64_t targetBytes=(uint64_t)newSizeGiB<<30;
        if(targetBytes<=currentBytes) {
            return Fail(error,VIMLocalized(@"vimmachine.resize-must-be-larger", @"Virtual disks can only be enlarged. Choose a size larger than the current disk capacity."));
        }
        NSDictionary *snapPlist=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/Snapshots.plist"]];
        NSArray *recordedSnaps=[snapPlist[@"Snapshots"] isKindOfClass:NSArray.class]?snapPlist[@"Snapshots"]:nil;
        if(recordedSnaps.count>0) {
            return Fail(error,VIMLocalized(@"vimmachine.resize-has-snapshots", @"Delete all snapshots before resizing this virtual disk."));
        }
        NSURL *toolURL=[NSURL fileURLWithPath:toolPath];
        NSData *outData=nil,*errData=nil;
        int status=0;
        if(!VIMRunToolCapturingOutput(toolURL,@[@"snapshot",@"-l",diskURL.path],&outData,&errData,&status,error))return NO;
        if(status!=0) {
            NSString *detail=[[[NSString alloc] initWithData:errData encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            return Fail(error,detail.length?detail:VIMLocalized(@"vimmachine.resize-failed", @"The virtual disk could not be resized."));
        }
        NSString *snapOutput=[[[NSString alloc] initWithData:outData encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if(snapOutput.length>0) {
            return Fail(error,VIMLocalized(@"vimmachine.resize-has-snapshots", @"Delete all snapshots before resizing this virtual disk."));
        }
        outData=nil;errData=nil;status=0;
        if(!VIMRunToolCapturingOutput(toolURL,@[@"resize",@"-f",@"qcow2",diskURL.path,[NSString stringWithFormat:@"%luG",(unsigned long)newSizeGiB]],&outData,&errData,&status,error))return NO;
        if(status!=0) {
            NSString *detail=[[[NSString alloc] initWithData:errData encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if(!detail.length)detail=[[[NSString alloc] initWithData:outData encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            return Fail(error,detail.length?detail:VIMLocalized(@"vimmachine.resize-failed", @"The virtual disk could not be resized."));
        }
        uint64_t updatedBytes=VIMReadQCOW2VirtualSize(diskURL,&validQCOW2);
        if(!validQCOW2||updatedBytes!=targetBytes) {
            return Fail(error,VIMLocalized(@"vimmachine.resize-failed", @"The virtual disk could not be resized."));
        }
        NSMutableDictionary *config=[base mutableCopy];
        config[@"DiskGiB"]=@(newSizeGiB);
        NSData *data=WritePlist(config,[self.URL URLByAppendingPathComponent:@"Machine.plist"],error);
        if(!data)return NO;
        _validatedData=data;
        _validatedBase=_configuration=[config copy];
        _cachedDiskCapacity=@(targetBytes);
        resized=YES;
    } @finally {
        close(configFD);
        close(sessionFD);
    }
    if(resized&&identifier.length) {
        NSDictionary *info=@{@"Identifier":identifier,@"Keys":[NSSet setWithObject:@"DiskGiB"],
                             @"Changes":@{@"DiskGiB":@(newSizeGiB)},@"Published":@YES};
        void (^notify)(void)=^{
            [NSNotificationCenter.defaultCenter postNotificationName:VIMMachineSettingsChanged object:self userInfo:info];
        };
        if(NSThread.isMainThread)notify();
        else dispatch_async(dispatch_get_main_queue(),notify);
    }
    return resized;
}
- (BOOL)resetTPMState:(NSError **)error {
    if(error)*error=nil;
    if(!RegularDirectory(self.URL)||!RegularDirectory([self.URL URLByAppendingPathComponent:@"State"])) {
        return Fail(error,VIMLocalized(@"ui.this-mac-s-state-folder-is-missing-or-is-not-a-regular", @"This virtual machine’s State folder is missing or is not a regular folder."));
    }
    NSURL *lockURL=[self.URL URLByAppendingPathComponent:@"State/Session.lock"];
    int sessionFD=open(lockURL.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat lockInfo;
    if(sessionFD<0||fstat(sessionFD,&lockInfo)||!S_ISREG(lockInfo.st_mode)||lockInfo.st_nlink!=1||flock(sessionFD,LOCK_EX|LOCK_NB)) {
        if(sessionFD>=0)close(sessionFD);
        return Fail(error,VIMLocalized(@"library.shut-down-the-virtual-mac-and-close-any-other-virtual", @"Shut down the virtual machine and close any other ChimeraVM session using it, then try again."));
    }
    int configFD=ConfigurationLock(self.URL,error);
    if(configFD<0){close(sessionFD);return NO;}
    @try {
        if (![self latestBase:error]) return NO;
        NSURL *tpmDir=self.tpmDirectoryURL;
        struct stat dirStat;
        if(lstat(tpmDir.fileSystemRepresentation,&dirStat)!=0) {
            if(errno==ENOENT)return YES;
            if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
            return NO;
        }
        if(!S_ISDIR(dirStat.st_mode)) {
            if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:ENOTDIR userInfo:nil];
            return NO;
        }
        NSArray<NSURL *> *targets=@[
            self.tpmStateFileURL,
            [tpmDir URLByAppendingPathComponent:@".lock"],
        ];
        for(NSURL *target in targets) {
            if(unlink(target.fileSystemRepresentation)!=0&&errno!=ENOENT) {
                if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
                return NO;
            }
        }
        return YES;
    } @finally {
        close(configFD);
        close(sessionFD);
    }
}
- (BOOL)saveAutomaticSetup:(NSDictionary *)profile error:(NSError **)error {
    if(![VIMAutomaticSetup supportsGuest:self.guest]||![self.configuration[@"InstallState"] isEqual:@"installing"]||
       ![profile isKindOfClass:NSDictionary.class]||![profile[@"FormatVersion"] isEqual:@1]||![profile[@"Enabled"] isEqual:@YES])
        return Fail(error,VIMLocalized(@"ui.automatic-setup-is-only-available-for-a-new-virtual-mac-installation", @"Automatic setup is only available for a new virtual Mac installation."));
    NSMutableSet *allowed=[NSMutableSet setWithArray:@[@"FormatVersion",@"Enabled",@"Username",@"FileSharing",@"RemoteLogin",@"CredentialIdentifier"]];
    // Old saved transactions retain their one-time-login behavior. New UI
    // and CLI transactions explicitly request persistent automatic login.
    if(profile[@"AutomaticLogin"]) [allowed addObject:@"AutomaticLogin"];
    // Development test installs only.
    if(profile[@"ScreenSaverDisabled"]){
        if(![profile[@"ScreenSaverDisabled"] isEqual:@YES])return Fail(error,@"Automatic setup contains an unsupported option.");
        [allowed addObject:@"ScreenSaverDisabled"];
    }
    if(![allowed isEqual:[NSSet setWithArray:profile.allKeys]])return Fail(error,@"Automatic setup contains an unsupported option.");
    if(![VIMAutomaticSetup validateUsername:profile[@"Username"] error:error]||
       ![profile[@"CredentialIdentifier"] isKindOfClass:NSString.class]||![[NSUUID alloc] initWithUUIDString:profile[@"CredentialIdentifier"]])
        return Fail(error,VIMLocalized(@"ui.check-the-virtual-mac-s-account-and-setup-credential", @"Check the virtual Mac’s account and setup credential."));
    for(NSString *key in (profile[@"AutomaticLogin"]?@[@"FileSharing",@"RemoteLogin",@"AutomaticLogin"]:@[@"FileSharing",@"RemoteLogin"]))
        if(![profile[key] isKindOfClass:NSNumber.class]||([profile[key] doubleValue]!=0&&[profile[key] doubleValue]!=1))return Fail(error,VIMLocalized(@"ui.check-the-automatic-sharing-options", @"Check the automatic sharing options."));
    NSDictionary *target=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/InstallationTarget.plist"]];
    NSDictionary *installer=[VIMAutomaticSetup installerConfigurationForVolumeUUID:target[@"VolumeUUID"] error:error];
    if(!installer)return NO;
    NSURL *lock=[self.URL URLByAppendingPathComponent:@"State/Session.lock"];
    int fd=open(lock.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat lockInfo;
    if(fd<0||fstat(fd,&lockInfo)||!S_ISREG(lockInfo.st_mode)||lockInfo.st_nlink!=1||flock(fd,LOCK_EX|LOCK_NB)){if(fd>=0)close(fd);return Fail(error,VIMLocalized(@"ui.stop-this-virtual-mac-before-changing-its-initial-setup", @"Stop this virtual Mac before changing its initial setup."));}
    @try {
        NSURL *journal=[self.URL URLByAppendingPathComponent:@"State/AutomaticSetup.plist"];
        if([NSFileManager.defaultManager fileExistsAtPath:journal.path]) {
            NSDictionary *existing=[NSDictionary dictionaryWithContentsOfURL:journal];
            if(!existing)return Fail(error,VIMLocalized(@"ui.the-saved-automatic-setup-state-could-not-be-read-it-was-not", @"The saved automatic setup state could not be read. It was not replaced."));
            for(NSString *key in allowed)if(![existing[key] isEqual:profile[key]])
                return Fail(error,VIMLocalized(@"ui.this-mac-s-initial-account-setup-has-already-been-saved-resume-that", @"This Mac’s initial account setup has already been saved. Resume that setup before changing it."));
            return YES; // Never reset an in-progress/completed journal to pending.
        }
        NSMutableDictionary *state=[profile mutableCopy];state[@"Guest"]=self.guest;
        state[@"MachineIdentifier"]=self.configuration[@"Identifier"];state[@"VolumeUUID"]=target[@"VolumeUUID"];state[@"Phase"]=@"pending";
        return Save(state,journal,error);
    } @finally {close(fd);}
}
VIMSettingsEdit VIMSharingPreferenceEdit(NSString *key, NSNumber *requested) {
    return VIMSettingEditForKey(key, ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **error) {
        BOOL windows = VIMIsWindowsGuest(base[@"Guest"]);
        if (!VIMIsSharingPreference(key, windows)) {
            UnsupportedSetting(error, key);
            return nil;
        }
        NSString *primary = windows ? VIMWindowsPreferenceKey(key) : key;
        NSString *legacy = windows ? WindowsSettingPairs()[primary] : nil;
        id first = pending[primary], second = legacy ? pending[legacy] : nil;
        // A queued legacy name overrides even a primary name in the package.
        // A broken pair is hidden in the editor, so invert the same base
        // value the user saw and allow explicit corrections to replace it.
        BOOL malformed = (first && !ValidSettingBoolean(first)) || (second && !ValidSettingBoolean(second)) ||
                         (first && second && ![first isEqual:second]);
        NSDictionary *source = !malformed && (first || second) ? pending : base;
        BOOL enabled = windows ? VIMWindowsPreferenceEnabled(source, primary) : [source[key] ?: @YES boolValue];
        if (!malformed && [@(enabled) isEqual:requested]) return @{};
        NSNumber *value = requested ?: @(!enabled);
        return legacy ? @{primary:value, legacy:value} : @{primary:value};
    });
}

// The folder builders retain each untouched dictionary and preserve its order.
// Verify that contract before relying on the validated base or identifying a
// live operation. Direct array writes and replay always use the full rule.
static NSDictionary *ValidatedFolderEdit(NSDictionary *settings, NSDictionary *base, NSDictionary *pending,
                                         VIMSettingsResult *result, NSError **error) {
    NSArray *before = pending[@"SharedFolders"] ?: base[@"SharedFolders"] ?: @[];
    NSArray *after = settings[@"SharedFolders"];
    if (![before isKindOfClass:NSArray.class] || ![after isKindOfClass:NSArray.class])
        return VIMCollectionConflict(@"SharedFolders", error);
    NSUInteger i = 0;
    while (i < before.count && i < after.count && before[i] == after[i]) i++;
    if (i == before.count && i == after.count) return VIMCollectionConflict(@"SharedFolders", error);
    BOOL add = after.count == before.count + 1, remove = before.count == after.count + 1;
    if ((!add && !remove && before.count != after.count) || (add && i != before.count))
        return VIMCollectionConflict(@"SharedFolders", error);
    for (NSUInteger j = i + 1; j < before.count; j++)
        if (before[j] != after[j - (remove ? 1 : 0)]) return VIMCollectionConflict(@"SharedFolders", error);

    // A previous writer's raw queue is untrusted. Only skip entries from
    // the already validated package. Never probe availability of old paths.
    NSMutableDictionary *checks = [settings mutableCopy];
    if (!pending[@"SharedFolders"]) checks[@"SharedFolders"] = remove ? @[] : @[after[i]];
    NSDictionary *verified = ValidatedSettings(checks, base, pending, error);
    if (!verified) return nil;
    result.previousFolder = add ? nil : before[i];
    result.replacementFolder = remove ? nil : after[i];
    NSMutableDictionary *changes = [verified mutableCopy];
    changes[@"SharedFolders"] = [after copy];
    return [changes copy];
}

- (BOOL)stageSettings:(NSDictionary *)settings collection:(VIMCollectionEdit)edit
               result:(VIMSettingsResult *)result error:(NSError **)error {
    int fd = ConfigurationLock(self.URL, error);
    if (fd < 0) return NO;
    @try {
        NSDictionary *base = [self latestBase:error];
        if (!base) return NO;
        BOOL exists = NO;
        NSMutableDictionary *queue = [ReadPending(self.URL, &exists, error) mutableCopy];
        if (!queue) return NO;
        NSMutableDictionary *values = [queue[@"Settings"] mutableCopy] ?: [NSMutableDictionary dictionary];
        if (edit) {
            // Builders only compare and amend the selected collection. No UI,
            // guest calls or callbacks run inside this critical section.
            settings = edit(base, [values copy], error);
            if (!settings) return NO;
        }
        NSDictionary *changes = edit && settings[@"SharedFolders"]
            ? ValidatedFolderEdit(settings, base, values, result, error)
            : ValidatedSettings(settings, base, values, error);
        if (!changes) return NO;
        if (!changes.count) {
            result.state = VIMSettingsUnchanged;
            return YES;
        }

        NSMutableDictionary *previous = [NSMutableDictionary dictionary];
        for (NSString *key in changes) previous[key] = values[key] ?: base[key] ?: NSNull.null;
        if (result.previousFolder || result.replacementFolder) {
            result.folderMachineIdentifier = base[@"Identifier"];
            result.hadPendingFile = exists;
            if (queue[@"Settings"]) result.priorPendingKeys = [NSSet setWithArray:values.allKeys];
        }
        // An older writer may have queued only one spelling. The editor
        // projects that value onto both names, preserving absent base keys
        // when there was no such edit.
        if (VIMIsWindowsGuest(base[@"Guest"])) {
            NSDictionary *pairs = WindowsSettingPairs();
            for (NSString *primary in pairs) {
                NSString *legacy = pairs[primary];
                if (!changes[primary] || (values[primary] && values[legacy])) continue;
                id old = values[primary] ?: values[legacy];
                if (ValidSettingBoolean(old)) previous[primary] = previous[legacy] = old;
            }
        }
        [values addEntriesFromDictionary:changes];
        queue[@"Settings"] = values;
        if (!SavePending(queue, self.URL, AffectedSetting(changes, base[@"Guest"]), error)) return NO;
        result.changes = changes;
        result.previousValues = previous;
        result.state = VIMSettingsQueued;
        return YES;
    } @finally { close(fd); }
}

- (VIMSettingsResult *)saveSettings:(NSDictionary *)settings collection:(VIMCollectionEdit)edit {
    VIMSettingsResult *result = [VIMSettingsResult new];
    NSError *failure = nil;
    if (![self stageSettings:settings collection:edit result:result error:&failure]) {
        NSString *key = edit ? VIMSettingKeyForEdit(edit) : AffectedSetting(settings, self.guest);
        failure = RejectedEdit(key ?: @"Settings", failure);
    } else if (result.changes.count && ![self publishPendingForLaunch:NO result:result error:&failure]
               && result.state == VIMSettingsQueued && !failure.userInfo[@"RetryMachine"]) {
        failure = PublicationWarning(self, AffectedSetting(result.changes, self.guest), failure, nil);
    }
    result.error = failure;
    return result;
}

- (void)notifySettingsResult:(VIMSettingsResult *)result {
    if (result.state != VIMSettingsPublished && result.state != VIMSettingsQueued) return;
    BOOL delayed = !NSThread.isMainThread;
    void (^notify)(void) = ^{
        NSDictionary *changes = result.changes;
        if (delayed) {
            // A main-thread edit can overtake a background writer's delivery.
            // Never put the old value back into a checkbox.
            NSDictionary *current = self.editableConfiguration;
            NSMutableDictionary *remaining = [changes mutableCopy];
            for (NSString *key in changes)
                if (![current[key] isEqual:changes[key]]) [remaining removeObjectForKey:key];
            if (!remaining.count) return;
            changes = [remaining copy];
        }
        NSDictionary *info = @{@"Identifier":self.configuration[@"Identifier"],
                               @"Keys":[NSSet setWithArray:changes.allKeys],
                               @"Changes":changes, @"PublishedKeys":result.publishedKeys ?: [NSSet set]};
        [NSNotificationCenter.defaultCenter postNotificationName:VIMMachineSettingsChanged object:self userInfo:info];
    };
    if (delayed) dispatch_async(dispatch_get_main_queue(), notify);
    else notify();
}

- (VIMSettingsResult *)saveSettingsWithResult:(NSDictionary *)settings {
    VIMSettingsResult *result = [self saveSettings:settings collection:nil];
    [self notifySettingsResult:result];
    return result;
}

- (VIMSettingsResult *)saveEditWithResult:(VIMSettingsEdit)edit {
    VIMSettingsResult *result = [self saveSettings:nil collection:edit];
    [self notifySettingsResult:result];
    return result;
}

- (VIMSettingsResult *)saveSharingEditWithResult:(VIMSettingsEdit)edit {
    return [self saveSettings:nil collection:edit];
}

- (BOOL)saveSettings:(NSDictionary *)settings error:(NSError **)error {
    VIMSettingsResult *result = [self saveSettingsWithResult:settings];
    if (error) *error = result.error;
    return !result.error;
}

- (BOOL)saveCollectionEdit:(VIMCollectionEdit)edit error:(NSError **)error {
    VIMSettingsResult *result = [self saveEditWithResult:edit];
    if (error) *error = result.error;
    return !result.error;
}

- (BOOL)applyPendingChanges:(NSError **)error {
    return [self publishPendingForLaunch:NO result:nil error:error];
}

// Caller owns Configuration.lock. Keep this separate from publication so a
// cleanup retry never reapplies a settings dictionary or moves the package.
- (BOOL)retirePublishedQueue:(NSDictionary *)queue key:(NSString *)key error:(NSError **)error {
    NSError *failure = nil;
    if ([NSFileManager.defaultManager removeItemAtURL:PendingURL(self.URL) error:&failure]) return YES;
    if (error) {
        VIMCleanupReceipt *receipt = [VIMCleanupReceipt new];
        receipt.queue = queue;
        receipt.base = self.configuration;
        *error = PublicationWarning(self, key, failure, receipt);
    }
    return NO;
}

- (BOOL)retrySettingsError:(NSError *)failure error:(NSError **)error {
    NSString *key = failure.userInfo[@"Setting"];
    NSString *reason = failure.userInfo[@"Reason"];
    if (failure.userInfo[@"RetryMachine"] == self && [reason isEqual:@"Queued"]) {
        VIMSettingsResult *publication = [VIMSettingsResult new];
        BOOL ok = [self publishPendingForLaunch:NO result:publication error:error];
        // The library row shows published hardware only. Ordinary preferences
        // were already delivered on acceptance and must not be sent twice.
        NSMutableDictionary *hardware = [NSMutableDictionary dictionary];
        for (NSString *field in @[@"CPUCount", @"MemoryMiB"])
            if ([publication.publishedKeys containsObject:field]) hardware[field] = self.configuration[field];
        if (hardware.count) {
            publication.changes = hardware;
            [self notifySettingsResult:publication];
        }
        return ok;
    }
    VIMCleanupReceipt *receipt = failure.userInfo[@"Receipt"];
    if (failure.userInfo[@"RetryMachine"] != self || ![receipt isKindOfClass:VIMCleanupReceipt.class]) {
        if (error) *error = failure;
        return NO;
    }
    int fd = ConfigurationLock(self.URL, error);
    if (fd < 0) return NO;
    @try {
        NSDictionary *base = [self latestBase:error];
        if (!base) return NO;
        BOOL exists = NO;
        NSDictionary *queue = ReadPending(self.URL, &exists, error);
        if (!queue) return NO;
        if (!exists) return YES;
        if (![receipt.queue isEqual:queue] || ![receipt.base isEqual:base])
            return SettingError(error, @"Superseded", key, VIMLocalized(@"vimmachine.cleanup-changed", @"Settings changed after the save. The current queue was left intact. Review the latest settings."));
        return [self retirePublishedQueue:queue key:key error:error];
    } @finally { close(fd); }
}

- (BOOL)prepareConfigurationForLaunch:(NSError **)error {
    return [self publishPendingForLaunch:YES result:nil error:error];
}

// A second writer can reorder the list, change another share, or publish
// while the controller is working. Compare the exact affected entry (including
// its metadata) and only the enable flag changed by this same action.
static BOOL FolderEditMatches(VIMSettingsResult *result, NSArray *entries, id enabled, NSUInteger *match) {
    if (![entries isKindOfClass:NSArray.class]) return NO;
    id expected = result.changes[@"SharedFoldersEnabled"];
    if (expected && ![expected isEqual:enabled]) return NO;
    NSData *name = VIMShareNameKey((result.replacementFolder ?: result.previousFolder)[@"Name"]);
    *match = NSNotFound;
    for (NSUInteger i = 0; i < entries.count; i++) {
        NSDictionary *entry = entries[i];
        if (![entry isKindOfClass:NSDictionary.class] || ![entry[@"Name"] isKindOfClass:NSString.class]) return NO;
        if (![VIMShareNameKey(entry[@"Name"]) isEqual:name]) continue;
        if (*match != NSNotFound || ![entry isEqual:result.replacementFolder]) return NO;
        *match = i;
    }
    return result.replacementFolder ? *match != NSNotFound : *match == NSNotFound;
}

static id RestoredFolders(VIMSettingsResult *result, NSArray *entries, NSUInteger match) {
    id previous = result.previousValues[@"SharedFolders"];
    if ([entries isEqual:result.changes[@"SharedFolders"]]) return previous;
    NSMutableArray *updated = [entries mutableCopy];
    if (!result.previousFolder) [updated removeObjectAtIndex:match];
    else if (result.replacementFolder) updated[match] = result.previousFolder;
    else {
        // Restore a removal after the surviving predecessors. An old row
        // number would reorder shares if a different row was removed too.
        NSMutableSet *earlier = [NSMutableSet set];
        for (NSDictionary *entry in previous) {
            if ([entry isEqual:result.previousFolder]) break;
            [earlier addObject:VIMShareNameKey(entry[@"Name"])];
        }
        NSUInteger insertion = 0;
        for (NSUInteger i = 0; i < entries.count; i++)
            if ([earlier containsObject:VIMShareNameKey(entries[i][@"Name"])]) insertion = i + 1;
        [updated insertObject:result.previousFolder atIndex:insertion];
    }
    return [updated copy];
}

static BOOL FolderRecoveryFailure(NSError **error, NSError *cause) {
    if (!cause) return SettingError(error, @"Superseded", @"SharedFolders", [NSString stringWithFormat:
        VIMLocalized(@"vimmachine.setting-superseded", @"A newer edit changed %@. Review the current value."),
        VIMLocalized(@"settings.shared-folders", @"Shared Folders")]);
    if (error) *error = MachineSettingsError(@"FolderRecovery", @"SharedFolders",
        VIMLocalized(@"vimmachine.folder-recovery", @"Could not verify or restore the shared folder settings. Check access to the virtual machine and try again."), cause);
    return NO;
}

- (BOOL)checkSharedFolderEdit:(VIMSettingsResult *)result restore:(BOOL)restore error:(NSError **)error {
    if ((result.state != VIMSettingsQueued && result.state != VIMSettingsPublished) ||
        ![result.folderMachineIdentifier isEqual:self.configuration[@"Identifier"]])
        return FolderRecoveryFailure(error, nil);

    // Publication takes the session lock first. A busy session still permits
    // an inverse edit to the queue, but never a change to its launch snapshot.
    BOOL busy = NO;
    NSError *sessionError = nil, *failure = nil;
    int session = restore ? AcquireSessionLock(self.URL, &busy, &sessionError) : -1;
    int fd = ConfigurationLock(self.URL, &failure);
    @try {
        NSDictionary *base = fd >= 0 ? [self latestBase:&failure] : nil;
        NSDictionary *queue = base ? ReadPending(self.URL, NULL, &failure) : nil;
        if (!queue) return FolderRecoveryFailure(error, failure);
        NSDictionary *pending = queue[@"Settings"];
        NSArray *entries = pending[@"SharedFolders"] ?: base[@"SharedFolders"];
        id enabled = pending[@"SharedFoldersEnabled"] ?: base[@"SharedFoldersEnabled"];
        // A concurrent replacement of this pending group must still be
        // readable by the editor. The original submitted list was checked
        // during staging, and an unchanged base was checked on load.
        if ((pending[@"SharedFolders"] && ![entries isEqual:result.changes[@"SharedFolders"]] &&
             !SettingValueValid(@"SharedFolders", entries, base[@"Guest"], &failure)) ||
            (pending[@"SharedFoldersEnabled"] && !ValidSettingBoolean(enabled)))
            return FolderRecoveryFailure(error, failure);
        NSUInteger match;
        if (!FolderEditMatches(result, entries, enabled, &match)) return FolderRecoveryFailure(error, nil);
        if (!restore) return YES;

        // The same edit can exist in both files if publication succeeded
        // without retiring the queue. Retire only that exact copy before
        // restoring the base, which may need to lose a previously absent key.
        VIMCleanupReceipt *receipt = result.error.userInfo[@"Receipt"];
        if ([receipt.queue isEqual:queue] && [receipt.base isEqual:base]) {
            if (session < 0) return FolderRecoveryFailure(error, sessionError);
            if (![self retirePublishedQueue:queue key:@"SharedFolders" error:&failure])
                return FolderRecoveryFailure(error, failure);
            pending = nil;
        }
        BOOL queued = pending[@"SharedFolders"] || (result.changes[@"SharedFoldersEnabled"] && pending[@"SharedFoldersEnabled"]);
        if (!queued && session < 0) return FolderRecoveryFailure(error, sessionError);
        NSMutableDictionary *settings = [(queued ? pending : base) mutableCopy];
        for (NSString *key in @[@"SharedFolders", @"SharedFoldersEnabled"]) {
            if (!result.changes[key]) continue;
            id value = [key isEqual:@"SharedFolders"] ? RestoredFolders(result, entries, match) : result.previousValues[key];
            if (value != NSNull.null && !SettingValueValid(key, value, base[@"Guest"], &failure))
                return FolderRecoveryFailure(error, failure);
            // The journal cannot express deletion of a key in a newer base.
            if (queued && value == NSNull.null && base[key]) return FolderRecoveryFailure(error, nil);
            if (queued && ![result.priorPendingKeys containsObject:key] && [value isEqual:base[key]]) value = nil;
            settings[key] = value == NSNull.null ? nil : value;
        }
        if (queued) {
            NSMutableDictionary *updated = [queue mutableCopy];
            updated[@"Settings"] = settings.count || result.priorPendingKeys ? settings : nil;
            BOOL saved = !updated.count && !result.hadPendingFile
                ? [NSFileManager.defaultManager removeItemAtURL:PendingURL(self.URL) error:&failure]
                : SavePending(updated, self.URL, @"SharedFolders", &failure);
            return saved || FolderRecoveryFailure(error, failure);
        }
        NSData *data = WriteBase(settings, self.URL, &failure);
        if (!data) return FolderRecoveryFailure(error, failure);
        _validatedData = data;
        _configuration = _validatedBase = [settings copy];
        return YES;
    } @finally {
        if (fd >= 0) close(fd);
        if (session >= 0) close(session);
    }
}

- (BOOL)sharedFolderEditIsCurrent:(VIMSettingsResult *)result error:(NSError **)error {
    return [self checkSharedFolderEdit:result restore:NO error:error];
}

- (BOOL)restoreSharedFolderEdit:(VIMSettingsResult *)result error:(NSError **)error {
    return [self checkSharedFolderEdit:result restore:YES error:error];
}

// Launch can span asynchronous network startup. Check the prepared snapshot
// again once the session owns Session.lock, before using it for a guest.
- (BOOL)verifyLaunchConfiguration:(NSError **)error {
    int fd = ConfigurationLock(self.URL, error);
    if (fd < 0) return NO;
    @try {
        NSDictionary *base = [self latestBase:error];
        if (!base) return NO;
        BOOL exists = NO;
        NSDictionary *queue = ReadPending(self.URL, &exists, error);
        if (!queue) return NO;
        if (!exists && [base isEqual:self.configuration]) return YES;
        NSError *failure = nil;
        if (!ValidatedSettings(queue[@"Settings"] ?: @{}, base, nil, &failure)) {
            if (error) *error = BlockedSettingsError(failure);
            return NO;
        }
        return Fail(error, VIMLocalized(@"vimmachine.launch-changed", @"Settings changed while this virtual machine was starting. Try starting it again."));
    } @finally { close(fd); }
}

// A writer can overtake the staged edit while the locks change hands. Check
// only its keys, including when publication is deferred or a different group
// blocks it. An unrelated folder edit does not supersede the selected row.
static NSString *SupersededSetting(VIMSettingsResult *result, NSDictionary *base, NSDictionary *pending) {
    for (NSString *key in result.changes) {
        id current = pending[key];
        if ([key isEqual:@"SharedFolders"] && (result.previousFolder || result.replacementFolder)) {
            NSUInteger match;
            if (!FolderEditMatches(result, current ?: base[key],
                                   pending[@"SharedFoldersEnabled"] ?: base[@"SharedFoldersEnabled"], &match)) return key;
            continue;
        }
        if (!current && VIMIsWindowsGuest(base[@"Guest"])) {
            NSString *primary = VIMWindowsPreferenceKey(key), *legacy = WindowsSettingPairs()[primary];
            if (legacy) current = pending[primary] ?: pending[legacy];
        }
        if (![current ?: base[key] isEqual:result.changes[key]]) return key;
    }
    return nil;
}

static NSError *SupersededError(NSString *key, NSError *issue) {
    NSString *message = [NSString stringWithFormat:
        VIMLocalized(@"vimmachine.setting-superseded", @"A newer edit changed %@. Review the current value."), key];
    if (!issue) return MachineSettingsError(@"Superseded", key, message, nil);
    // If the newer value was saved but cleanup failed, keep its receipt and
    // allow only cleanup. Never present the older edit as successful.
    NSMutableDictionary *info = [issue.userInfo mutableCopy];
    info[@"Reason"] = @"Superseded";
    info[@"Setting"] = key;
    info[NSLocalizedDescriptionKey] = [NSString stringWithFormat:@"%@ %@", message, issue.localizedDescription];
    info[NSUnderlyingErrorKey] = issue;
    return [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1 userInfo:info];
}

// Staging has released Configuration.lock. Always take the session lock first,
// in the same order as library relocation. A busy session defers publication.
- (BOOL)publishPendingForLaunch:(BOOL)launch result:(VIMSettingsResult *)result error:(NSError **)error {
    NSURL *old = self.URL;
    BOOL busy = NO;
    NSError *failure = nil;
    int fd = AcquireSessionLock(old, &busy, &failure);
    if (fd < 0 && (!busy || launch)) {
        if (error) *error = failure;
        return NO;
    }
    if (busy && !result.changes.count) return YES;
    int edit = ConfigurationLock(old, error);
    if (edit < 0) { if (fd >= 0) close(fd); return NO; }
    @try {
        NSDictionary *base = [self latestBase:error];
        if (!base) return NO;
        BOOL exists = NO;
        NSDictionary *queue = ReadPending(old, &exists, error);
        if (!queue) return NO;
        NSString *superseded = SupersededSetting(result, base, queue[@"Settings"]);
        failure = nil;
        BOOL ok = busy || [self publishLockedForLaunch:launch base:base queue:exists ? queue : nil
                                               result:result error:&failure];
        if (superseded) {
            result.state = VIMSettingsSuperseded;
            if (error) *error = SupersededError(superseded, failure);
            return NO;
        }
        if (!ok && error) {
            NSDictionary *changes = result.changes.count ? result.changes : queue[@"Settings"];
            NSString *key = changes.count ? AffectedSetting(changes, base[@"Guest"]) : @"Name";
            *error = exists && !launch && !failure.userInfo[@"RetryMachine"]
                ? PublicationWarning(self, key, failure, nil) : failure;
        }
        return ok;
    } @finally {
        NSURL *destination = self.URL;
        close(edit);
        if (fd >= 0) close(fd);
        if (![destination isEqual:old]) RelocatedPackage(old, destination, self.configuration[@"Identifier"]);
    }
}

- (BOOL)publishLockedForLaunch:(BOOL)launch base:(NSDictionary *)base queue:(NSDictionary *)queue
                        result:(VIMSettingsResult *)result error:(NSError **)error {
    NSURL *old = self.URL;

    // The whole queue must pass, including settings from older app versions.
    NSError *failure = nil;
    NSDictionary *changes = ValidatedSettings(queue[@"Settings"] ?: @{}, base, nil, &failure);
    if (!changes) {
        if (error) *error = BlockedSettingsError(failure);
        return NO;
    }
    NSMutableDictionary *config = [base mutableCopy];
    [config addEntriesFromDictionary:changes];
    if (changes[@"WindowsFirmware"] || changes[@"DiskBus"]) {
        BOOL profile = config[@"GuestBuild"] || config[@"GuestVersion"] || config[@"MachineChipset"];
        BOOL uefi = VIMWindowsUsesUEFI(config[@"Guest"], config);
        if (changes[@"WindowsFirmware"]) {
            // Keep legacy readers' generic OVMF alias while distinguishing
            // IA32 and x64 in new profile packages.
            config[@"FirmwareSource"] = profile ? VIMWindowsFirmwareSource(config[@"Guest"], config)
                                                : (uefi ? @"ovmf" : @"seabios");
        }
        if (profile) {
            NSString *bus = config[@"DiskBus"] ?: config[@"StorageBus"];
            if ((uefi && [bus isEqual:@"ide"]) || (!uefi && [bus isEqual:@"nvme"])) {
                config[@"DiskBus"] = @"ahci";
            }
            if (changes[@"WindowsFirmware"] || [changes[@"DiskBus"] isEqual:@"ide"]) {
                [config removeObjectForKey:@"MachineChipset"];
                config[@"MachineChipset"] = VIMWindowsChipset(config[@"Guest"], config);
            }
            if (config[@"DiskBus"]) config[@"StorageBus"] = config[@"DiskBus"];
        }
    }
    if (changes[@"NeptuneBackend"]) config[@"VirtIOGPUBackend"] = changes[@"NeptuneBackend"];
    if (changes[@"VirtIOGPUBackend"]) {
        if ([changes[@"VirtIOGPUBackend"] isEqual:@"auto"]) [config removeObjectForKey:@"NeptuneBackend"];
        else config[@"NeptuneBackend"] = changes[@"VirtIOGPUBackend"];
    }
    if (launch) {
        NSMutableArray *missing = [NSMutableArray array];
        for (NSString *key in ForwardingKeys()) if (!config[key]) [missing addObject:key];
        if (missing.count) {
            NSDictionary *defaults = VIMNetworkConfigurationWithDefaults(config, old.URLByDeletingLastPathComponent, old);
            if (!defaults) return Fail(error, VIMLocalized(@"ui.no-local-connection-ports-are-available-close-unused-virtual-macs-or-network", @"No local connection ports are available. Close unused virtual Macs or network services, then try again."));
            NSMutableDictionary *generated = [NSMutableDictionary dictionary];
            for (NSString *key in missing) generated[key] = defaults[key];
            if (!ValidatedSettings(generated, config, nil, error)) return NO;
            [config addEntriesFromDictionary:generated];
        }
    }

    NSString *requested = queue[@"RequestedBundleName"];
    NSString *stem = old.lastPathComponent.stringByDeletingPathExtension;
    if (!requested && [[NSUUID alloc] initWithUUIDString:stem]) requested = config[@"Name"];
    [config removeObjectForKey:@"Name"];
    NSURL *destination = old;
    if (requested && ![requested isEqual:stem]) destination = NewPackageURL(old.URLByDeletingLastPathComponent, requested);
    BOOL moved = ![destination isEqual:old];
    NSFileManager *fm = NSFileManager.defaultManager;
    // Persist a resolved collision suffix before moving. Otherwise a leftover
    // queue for “Work” could rename “Work 2” to “Work 3” on the next scan.
    NSString *resolved = destination.lastPathComponent.stringByDeletingPathExtension;
    if (moved && queue[@"RequestedBundleName"] && ![resolved isEqual:requested]) {
        if (!ValidRequestedName(resolved))
            return SettingError(error, @"InvalidValue", @"Name", VIMLocalized(@"ui.enter-a-name-of-1-128-characters-without-slashes-colons-or-a", @"Enter a name of 1–128 characters without slashes, colons, or a leading dot."));
        NSMutableDictionary *updated = [queue mutableCopy];
        updated[@"RequestedBundleName"] = resolved;
        if (!SavePending(updated, old, @"Name", error)) return NO;
        queue = updated;
    }
    if (moved && ![fm moveItemAtURL:old toURL:destination error:&failure]) {
        if (error) *error = MachineSettingsError(@"Rename", @"Name",
            VIMLocalized(@"vimmachine.rename-failed", @"Could not rename the virtual machine. Check write access to its parent folder."), failure);
        return NO;
    }
    if (![config isEqualToDictionary:base]) {
        NSData *data = WriteBase(config, destination, error);
        if (!data) {
            if (moved && ![fm moveItemAtURL:destination toURL:old error:nil]) _URL = destination;
            return NO;
        }
        _validatedData = data;
        _validatedBase = [config copy];
    }
    _URL = destination;
    _configuration = _validatedBase;
    result.state = VIMSettingsPublished;
    // A corrective edit can publish older queued hardware along with its own
    // keys. Keep the complete publication separate from the live action.
    if (result) result.publishedKeys = [NSSet setWithArray:changes.allKeys];
    if (queue) {
        NSString *key = changes.count ? AffectedSetting(result.changes.count ? result.changes : changes, self.guest) : @"Name";
        if (![self retirePublishedQueue:queue key:key error:error]) return NO;
    }
    return YES;
}
- (BOOL)claimAutomaticInstallationWithGuestReport:(NSDictionary *)report error:(NSError **)error {
    if(!VIMIsModernGuest(self.guest)||
       ![self.configuration[@"InstallState"] isEqual:@"installing"]||
       !self.configuration[@"InstallerMedia"]||
       ![report[@"Guest"] isEqual:self.guest]||![report[@"InstalledSystemCandidate"] isEqual:@YES]||
       ![report[@"DesktopRunning"] isEqual:@YES]||
       ![report[@"LiveRoot"] isEqual:@YES]||![report[@"KernelMatchesSystem"] isEqual:@YES])return NO;
    for(NSString *key in @[@"VolumeUUID",@"BootSessionUUID",@"ProductBuildVersion"])
        if(![report[key] isKindOfClass:NSString.class]||![report[key] length])return NO;
    NSFileManager *fm=NSFileManager.defaultManager;
    for(NSString *name in @[@"GuestPreparation.plist",@"GuestInstallation.plist",@"AutomaticInstallation.plist"])
        if([fm fileExistsAtPath:[self.URL URLByAppendingPathComponent:[@"State" stringByAppendingPathComponent:name]].path])return NO;
    NSDictionary *owner=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"Installation/Ownership.plist"]];
    if(![owner[@"FormatVersion"] isEqual:@1]||![owner[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]||
       ![owner[@"Media"] isEqual:self.configuration[@"InstallerMedia"]])return NO;
    NSDictionary *claim=@{@"FormatVersion":@1,@"MachineIdentifier":self.configuration[@"Identifier"],
        @"Phase":@"claimed",@"GuestReport":report,@"StartedAt":NSDate.date};
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:claim format:NSPropertyListBinaryFormat_v1_0 options:0 error:error];
    return data&&[data writeToURL:[self.URL URLByAppendingPathComponent:@"State/AutomaticInstallation.plist"]
        options:NSDataWritingWithoutOverwriting error:error];
}
- (BOOL)claimAutomaticUpdateRepairWithGuestReport:(NSDictionary *)report error:(NSError **)error {
    return [self authorizeUpdateRepair:report claim:YES error:error];
}
- (BOOL)canRepairUpdatedSystemWithGuestReport:(NSDictionary *)report error:(NSError **)error {
    return [self authorizeUpdateRepair:report claim:NO error:error];
}
- (BOOL)authorizeUpdateRepair:(NSDictionary *)report claim:(BOOL)claim error:(NSError **)error {
    if(!Supported(self.guest)||![report[@"Guest"] isEqual:self.guest]||
       ![report[@"InstalledSystemCandidate"] isEqual:@YES]||
       ![report[@"LiveRoot"] isEqual:@YES]||![report[@"KernelMatchesSystem"] isEqual:@YES])return NO;
    for(NSString *key in @[@"VolumeUUID",@"BootSessionUUID",@"ProductBuildVersion"])
        if(![report[key] isKindOfClass:NSString.class]||![report[key] length])return NO;
    // Unlike initial installation, repair must not require Finder: an update
    // may replace the very driver/framework that permits WindowServer to run.
    // The prior verified transaction, same-volume/new-build checks and exclusive
    // once-per-build claim below remain mandatory before authorizing any write.
    NSString *build=report[@"ProductBuildVersion"];
    // Build identifiers are used only as receipt filenames, never as commands.
    // Refuse paths or malformed evidence rather than normalizing two builds to
    // the same claim. The guest status tool separately recognizes OS families.
    NSCharacterSet *buildCharacters=[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_"];
    if(build.length>128||[build hasPrefix:@"."]||[build rangeOfCharacterFromSet:buildCharacters.invertedSet].location!=NSNotFound)return NO;
    int lock=ConfigurationLock(self.URL,error);if(lock<0)return NO;
    @try {
        NSURL *journal=[self.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
        NSDictionary *state=[NSDictionary dictionaryWithContentsOfURL:journal];
        NSString *identity=state[@"TransactionID"];
        NSDictionary *verified=state[@"PostBootVerification"]?:state[@"PreviousPostBootVerification"];
        // A read-only reconciliation after an update can already have reported
        // an old-build verification failure. Retain the last proven success;
        // never treat an unverified/interrupted new write as permission to
        // retry. A failed read of a completed *old-build* transaction is
        // different: the retained Metal proof, ID, disk and build must agree.
        if(!VIMVerifiedInstallationSuperseded(state,report)) {
            if(state||[NSFileManager.defaultManager fileExistsAtPath:journal.path])return NO;
            verified=[self verifiedHostAssemblyGraphics];identity=verified[@"MachineIdentifier"];
            if(!verified||[build isEqual:verified[@"ProductBuildVersion"]]||
               ![report[@"VolumeUUID"] isEqual:verified[@"VolumeUUID"]]||
               [report[@"BootSessionUUID"] isEqual:verified[@"BootSessionUUID"]])return NO;
        }
        NSString *previous=verified[@"ProductBuildVersion"];
        if(!claim)return YES;
        NSURL *directory=[self.URL URLByAppendingPathComponent:@"State/UpdateRepairs" isDirectory:YES];
        if(mkdir(directory.fileSystemRepresentation,0700)&&errno!=EEXIST)
            return Fail(error,VIMLocalized(@"ui.the-macos-update-s-graphics-setup-record-could-not-be-saved-make", @"The macOS update’s graphics setup record could not be saved. Make sure the library drive is connected and writable, then restart the virtual Mac."));
        struct stat info;
        if(lstat(directory.fileSystemRepresentation,&info)||!S_ISDIR(info.st_mode))
            return Fail(error,VIMLocalized(@"ui.the-macos-update-repair-records-folder-is-not-a-regular-folder-no", @"The macOS update repair records folder is not a regular folder. No automatic repair was started."));
        NSURL *claim=[directory URLByAppendingPathComponent:[build stringByAppendingPathExtension:@"plist"]];
        NSDictionary *record=@{@"FormatVersion":@1,@"MachineIdentifier":self.configuration[@"Identifier"],
            @"Phase":@"claimed",@"PreviousTransactionID":identity,@"PreviousBuild":previous,
            @"GuestReport":report,@"StartedAt":NSDate.date};
        NSData *data=[NSPropertyListSerialization dataWithPropertyList:record format:NSPropertyListBinaryFormat_v1_0 options:0 error:error];
        NSError *writeError=nil;
        if(data&&[data writeToURL:claim options:NSDataWritingWithoutOverwriting error:&writeError])return YES;
        // Recover only a pre-dispatch failure. For a host-assembled Mac the
        // verified original has no installation journal; preparation must
        // also not have started. A dispatched apply creates its own journal
        // before sending a guest command and must be reconciled, not replayed.
        if(writeError.code==NSFileWriteFileExistsError&&[writeError.domain isEqual:NSCocoaErrorDomain]) {
            NSDictionary *saved=[NSDictionary dictionaryWithContentsOfURL:claim];
            NSURL *preparation=[journal.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"GuestPreparation.plist"];
            struct stat evidence;
            BOOL noPreparationOrApply=!state&&lstat(journal.fileSystemRepresentation,&evidence)&&errno==ENOENT&&
                lstat(preparation.fileSystemRepresentation,&evidence)&&errno==ENOENT;
            BOOL failedPriorRead=[state[@"Phase"] isEqual:@"outcome-unknown"]&&
                [state[@"ReconciliationError"] isKindOfClass:NSString.class]&&[state[@"ReconciliationError"] length]>0;
            BOOL recover=(noPreparationOrApply||failedPriorRead)&&
                [saved[@"FormatVersion"] isEqual:@1]&&[saved[@"Phase"] isEqual:@"claimed"]&&
                [saved[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]&&
                [saved[@"PreviousTransactionID"] isEqual:identity]&&[saved[@"PreviousBuild"] isEqual:previous]&&
                [saved[@"GuestReport"][@"VolumeUUID"] isEqual:report[@"VolumeUUID"]]&&
                [saved[@"GuestReport"][@"ProductBuildVersion"] isEqual:build];
            if(!recover)return NO;
            NSMutableDictionary *recovery=[saved mutableCopy];
            recovery[@"Phase"]=@"preflight-recovered";recovery[@"RecoveredAt"]=NSDate.date;
            recovery[@"RecoveryGuestReport"]=report;
            // A separate durable transition bounds this migration to once,
            // even if preparation subsequently fails or the app restarts.
            return Save(recovery,claim,error);
        }
        if(error&&writeError)*error=writeError;return NO;
    } @finally {close(lock);}
}
- (BOOL)retryInstallerCleanup:(NSError **)error {
    if(self.preMetalGuest)return [self retryOpenGLInstallerCleanup:error];
    NSDictionary *pending=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/Install.plist"]];
    if(![pending[@"Phase"] isEqual:@"cleanup-pending"]) {
        // Verification is durable, but the session's completionGuestReport is
        // not. Recover it after an app restart/close instead of indefinitely
        // retaining the installer when the original session no longer exists.
        NSDictionary *installation=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"]];
        if(!self.configuration[@"InstallerMedia"]||![installation[@"Phase"] isEqual:@"graphics-verified"])return YES;
        NSDictionary *observed=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/GuestStatus.plist"]];
        NSDictionary *report=observed[@"Report"];
        if(![report isKindOfClass:NSDictionary.class])return Fail(error,VIMLocalized(@"ui.saved-guest-status-is-unavailable-installer-media-was-retained", @"Saved guest status is unavailable. Installer media was retained."));
        // finishInstallation rechecks the transaction, boot, volume, guest,
        // ownership and stopped-session lock before changing any media.
        return [self finishInstallationWithGuestReport:report error:error];
    }
    if(![pending[@"Identifier"] isEqual:self.configuration[@"Identifier"]]||
       ![pending[@"GuestReport"] isKindOfClass:NSDictionary.class])
        return Fail(error,VIMLocalized(@"ui.saved-installer-cleanup-does-not-match-this-mac-media-was-retained", @"Saved installer cleanup does not match this Mac. Media was retained."));
    return [self finishInstallationWithGuestReport:pending[@"GuestReport"] error:error];
}
- (BOOL)validateOpenGLSetupReport:(NSDictionary *)report requirePixels:(BOOL)pixels error:(NSError **)error {
    NSDictionary *target=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/InstallationTarget.plist"]];
    NSDictionary *graphics=report[@"Graphics"];
    BOOL tiger=[self.guest isEqual:@"tiger"];
    if(!self.preMetalGuest||![report[@"OwnershipVerified"] isEqual:@YES]||
       ![report[@"KernelMatchesSystem"] isEqual:@YES]||(pixels&&![report[@"PixelChecksPassed"] isEqual:@YES])||
       ![report[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]]||
       ![report[@"VolumeUUID"] isEqual:target[@"VolumeUUID"]]||
       ![[NSUUID alloc] initWithUUIDString:report[@"BootSessionUUID"]?:@""]||
       ![graphics[@"ProductBuildVersion"] isEqual:report[@"ProductBuildVersion"]]||
       ![graphics[@"Phase"] isEqual:@"installed"]||
       (tiger&&![report[@"GraphicsFilesVerified"] isEqual:@YES]))
        return Fail(error,VIMLocalized(@"ui.matching-installed-system-and-accelerated-graphics-evidence-is-required-the-installer-was", @"Matching installed-system and accelerated graphics evidence is required. The installer was retained."));
    return YES;
}
- (BOOL)prepareOpenGLRestartWithReport:(NSDictionary *)report error:(NSError **)error {
    // New graphics/GA files may not be loaded by this boot's WindowServer.
    // Restart is authorized by verified installed files/identity, not a fake
    // pixel result. Actual accelerated pixels are mandatory for completion.
    if(![self validateOpenGLSetupReport:report requirePixels:NO error:error])return NO;
    int lock=ConfigurationLock(self.URL,error);if(lock<0)return NO;
    @try {
        NSDictionary *current=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"Machine.plist"]];
        if(![current[@"Identifier"] isEqual:self.configuration[@"Identifier"]])return Fail(error,VIMLocalized(@"ui.this-mac-s-configuration-changed-setup-was-not-restarted", @"This Mac’s configuration changed. Setup was not restarted."));
        NSDictionary *owner=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"Installation/Ownership.plist"]];
        if(current[@"InstallerMedia"]&&(![owner[@"MachineIdentifier"] isEqual:current[@"Identifier"]]||
            ![owner[@"Media"] isEqual:current[@"InstallerMedia"]]))return Fail(error,VIMLocalized(@"ui.installer-ownership-could-not-be-confirmed-it-was-not-detached", @"Installer ownership could not be confirmed. It was not detached."));
        NSURL *restart=[self.URL URLByAppendingPathComponent:@"State/LegacySetupRestart.plist"];
        if(!Save(@{@"FormatVersion":@1,@"MachineIdentifier":current[@"Identifier"],@"FromBootSessionUUID":report[@"BootSessionUUID"],
            @"GuestReport":report,@"RequestState":@"prepared"},restart,error))return NO;
        NSMutableDictionary *config=[current mutableCopy];
        [config removeObjectsForKeys:@[@"InstallerMedia",@"InstallerMediaKind",@"InstallerMediaShared"]];
        config[@"InstallState"]=@"patching";
        if(!Save(config,[self.URL URLByAppendingPathComponent:@"Machine.plist"],error))return NO;
        _configuration=[config copy];return YES;
    } @finally {close(lock);}
}
- (BOOL)recordOpenGLRestartAcknowledged:(NSError **)error {
    int lock=ConfigurationLock(self.URL,error);if(lock<0)return NO;
    @try {
        NSURL *path=[self.URL URLByAppendingPathComponent:@"State/LegacySetupRestart.plist"];
        NSMutableDictionary *state=[[NSDictionary dictionaryWithContentsOfURL:path] mutableCopy];
        if(![state[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]])return Fail(error,VIMLocalized(@"ui.the-restart-record-no-longer-matches-this-mac", @"The restart record no longer matches this Mac."));
        state[@"RequestState"]=@"acknowledged";return Save(state,path,error);
    } @finally {close(lock);}
}
- (BOOL)finishOpenGLSetupWithReport:(NSDictionary *)report error:(NSError **)error {
    if(![self validateOpenGLSetupReport:report requirePixels:YES error:error]||![report[@"DesktopRunning"] isEqual:@YES])return NO;
    NSDictionary *profile=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/AutomaticSetup.plist"]];
    if([profile[@"Enabled"] boolValue]&&![report[@"Account"][@"Phase"] isEqual:@"complete"])
        return Fail(error,VIMLocalized(@"ui.the-first-login-handoff-has-not-completed-its-recovery-records-were-retained", @"The first-login handoff has not completed. Its recovery records were retained."));
    int lock=ConfigurationLock(self.URL,error);if(lock<0)return NO;
    @try {
        NSDictionary *current=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"Machine.plist"]];
        if(![current[@"Identifier"] isEqual:self.configuration[@"Identifier"]]||current[@"InstallerMedia"])
            return Fail(error,VIMLocalized(@"ui.restart-this-mac-without-its-installer-before-completing-setup", @"Restart this Mac without its installer before completing setup."));
        NSDictionary *receipt=@{@"FormatVersion":@1,@"Phase":@"graphics-verified",@"Guest":self.guest,
            @"MachineIdentifier":current[@"Identifier"],@"GuestReport":report,@"VerifiedAt":NSDate.date};
        if(!Save(receipt,[self.URL URLByAppendingPathComponent:@"State/LegacyGuestInstallation.plist"],error))return NO;
        NSMutableDictionary *config=[current mutableCopy];config[@"InstallState"]=@"installed";
        if(!Save(config,[self.URL URLByAppendingPathComponent:@"Machine.plist"],error))return NO;
        _configuration=[config copy];
        // Completion no longer needs a host-side cleartext setup credential.
        // Retire it now, not only after the VM is eventually shut down.
        if(profile[@"CredentialIdentifier"]&&![VIMAutomaticSetup removePasswordForIdentifier:profile[@"CredentialIdentifier"] error:error])return NO;
        [self retireVerifiedHostInstallDownload];
        return YES;
    } @finally {close(lock);}
}
- (void)retireVerifiedHostInstallDownload {
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMKeepInstallers"])return;
    NSDictionary *assembly=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/HostAssembly.plist"]];
    if(![assembly[@"MachineIdentifier"] isEqual:self.configuration[@"Identifier"]])return;
    NSArray *keys=[assembly[@"InstallerDownloadKeys"] isKindOfClass:NSArray.class]?assembly[@"InstallerDownloadKeys"]:
        (assembly[@"InstallerDownloadKey"]?@[assembly[@"InstallerDownloadKey"]]:@[]);
    if(!keys.count)return;
    NSURL *library=[VIMLibraryLocation rootURLForLibrary:self.URL.URLByDeletingLastPathComponent];
    NSURL *downloads=[library URLByAppendingPathComponent:@"Downloads" isDirectory:YES];
    struct stat st;
    if(lstat(downloads.fileSystemRepresentation,&st)||!S_ISDIR(st.st_mode))return;
    // The download manager's existing lock and completion-record checks
    // ensure that the app only removes its own fully cached media.
    NSMutableDictionary *files=[NSMutableDictionary dictionary];
    for(NSString *key in keys)if([key isKindOfClass:NSString.class]&&
        [key rangeOfString:@"^[0-9a-f]{64}$" options:NSRegularExpressionSearch].location!=NSNotFound)
        files[key]=[[downloads URLByAppendingPathComponent:key isDirectory:YES] URLByAppendingPathComponent:@"Payload.pkg"];
    [VIMInstallerAssembly retireCompletedDownloads:files];
}
- (BOOL)retryOpenGLInstallerCleanup:(NSError **)error {
    NSDictionary *finished=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/Install.plist"]];
    if([finished[@"Phase"] isEqual:@"complete"]&&[finished[@"Identifier"] isEqual:self.configuration[@"Identifier"]])return YES;
    NSDictionary *receipt=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/LegacyGuestInstallation.plist"]];
    if(![receipt[@"Phase"] isEqual:@"graphics-verified"])return YES;
    // Called before session acquisition or after QEMU exit, never on a live
    // optical backend. Use the same lifetime lock as modern cleanup.
    int fd=open([[self.URL URLByAppendingPathComponent:@"State/Session.lock"] fileSystemRepresentation],O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0||flock(fd,LOCK_EX|LOCK_NB)){if(fd>=0)close(fd);return Fail(error,VIMLocalized(@"ui.shut-down-this-mac-before-retiring-its-installer-files", @"Shut down this Mac before retiring its installer files."));}
    @try {
        VIMMachine *fresh=[VIMMachine loadURL:self.URL error:error];if(!fresh)return NO;
        if(fresh.configuration[@"InstallerMedia"]||![fresh.configuration[@"InstallState"] isEqual:@"installed"]||
           ![receipt[@"MachineIdentifier"] isEqual:fresh.configuration[@"Identifier"]])return Fail(error,VIMLocalized(@"ui.installer-cleanup-is-not-yet-authorized-for-this-mac", @"Installer cleanup is not yet authorized for this Mac."));
        NSDictionary *owner=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"Installation/Ownership.plist"]];
        if(!owner){[fresh retireVerifiedHostInstallDownload];return YES;}
        if(![owner[@"MachineIdentifier"] isEqual:fresh.configuration[@"Identifier"]])return Fail(error,@"Installer ownership changed. Its files were retained.");
        BOOL removed=RemovePreparedMedia(owner[@"Media"],self.URL);
        NSDictionary *profile=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/AutomaticSetup.plist"]];
        if(profile[@"CredentialIdentifier"]&&![VIMAutomaticSetup removePasswordForIdentifier:profile[@"CredentialIdentifier"] error:error])return NO;
        return Save(@{@"Phase":@"complete",@"Identifier":fresh.configuration[@"Identifier"],@"InstallerDetached":@YES,
            @"SharedMediaRetained":@(!removed),@"CompletedAt":NSDate.date},[self.URL URLByAppendingPathComponent:@"State/Install.plist"],error);
    } @finally {close(fd);}
}
- (BOOL)finishInstallationWithGuestReport:(NSDictionary *)report error:(NSError **)error {
    NSURL *lock=[self.URL URLByAppendingPathComponent:@"State/Session.lock"];
    int fd=open(lock.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat info;
    if(fd<0||fstat(fd,&info)||!S_ISREG(info.st_mode)||info.st_nlink!=1||flock(fd,LOCK_EX|LOCK_NB)) {
        if(fd>=0)close(fd);return Fail(error,VIMLocalized(@"ui.shut-down-this-mac-before-finishing-installer-cleanup", @"Shut down this Mac before finishing installer cleanup."));
    }
    @try {
        VIMMachine *fresh=[VIMMachine loadURL:self.URL error:error];if(!fresh)return NO;
        NSDictionary *state=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"]];
        NSDictionary *verified=state[@"PostBootVerification"];
        if(![state[@"Phase"] isEqual:@"graphics-verified"]||
           ![verified[@"TransactionID"] isEqual:state[@"TransactionID"]]||
           ![verified[@"VerifiedAfterReboot"] isEqual:@YES]||![verified[@"MetalCommandVerified"] isEqual:@YES]||
           ![report[@"InstalledSystemCandidate"] isEqual:@YES]||![report[@"LiveRoot"] isEqual:@YES]||
           ![report[@"KernelMatchesSystem"] isEqual:@YES]||![report[@"Guest"] isEqual:fresh.guest]||
           ![report[@"VolumeUUID"] isEqual:verified[@"VolumeUUID"]]||
           ![report[@"BootSessionUUID"] isKindOfClass:NSString.class]||![report[@"BootSessionUUID"] length]||
           // A verified installation survives ordinary later reboots. The
           // transaction/volume/build and actual Metal proof must still match;
           // requiring the original verification boot stranded installer media.
           ![verified[@"BootSessionUUID"] isKindOfClass:NSString.class]||![verified[@"BootSessionUUID"] length]||
           ![report[@"ProductBuildVersion"] isEqual:verified[@"ProductBuildVersion"]])
            return Fail(error,VIMLocalized(@"ui.matching-completed-guest-installation-and-graphics-verification-are-required-media-was-retained", @"Matching completed guest installation and graphics verification are required. Media was retained."));
        NSURL *media=[self.URL URLByAppendingPathComponent:@"Installation/Installer.iso"];
        NSDictionary *owner=[NSDictionary dictionaryWithContentsOfURL:[self.URL URLByAppendingPathComponent:@"Installation/Ownership.plist"]];
        // Shared library media belongs to the download cache, not this VM. Detach
        // it after verification, but never delete another VM's or user's ISO.
        if([fresh.configuration[@"InstallerMediaShared"] isEqual:@YES]) {
            if(![owner[@"MachineIdentifier"] isEqual:fresh.configuration[@"Identifier"]]||
               ![owner[@"Media"] isEqual:fresh.configuration[@"InstallerMedia"]])return Fail(error,VIMLocalized(@"ui.installer-reference-does-not-match-its-record", @"Installer reference does not match its record."));
            NSMutableDictionary *config=[fresh.configuration mutableCopy];
            [config removeObjectsForKeys:@[@"InstallerMedia",@"InstallerMediaKind",@"InstallerMediaShared"]];
            config[@"InstallState"]=@"installed";
            if(!Save(config,[self.URL URLByAppendingPathComponent:@"Machine.plist"],error))return NO;
            _configuration=[config copy];
            BOOL removed=RemovePreparedMedia(fresh.configuration[@"InstallerMedia"],self.URL);
            return Save(@{@"Phase":@"complete",@"Identifier":config[@"Identifier"],@"InstallerDetached":@YES,
                @"SharedMediaRetained":@(!removed),@"CompletedAt":NSDate.date},[self.URL URLByAppendingPathComponent:@"State/Install.plist"],error);
        }
        if(![owner[@"FormatVersion"] isEqual:@1]||![owner[@"MachineIdentifier"] isEqual:fresh.configuration[@"Identifier"]]||
           ![owner[@"Media"] isEqual:@"Installation/Installer.iso"]||
           (fresh.configuration[@"InstallerMedia"]&&![fresh.configuration[@"InstallerMedia"] isEqual:owner[@"Media"]]))
            return Fail(error,VIMLocalized(@"ui.installer-ownership-could-not-be-established-media-was-retained", @"Installer ownership could not be established. Media was retained."));
        // Never follow a relocated Installation directory or delete a linked file.
        if(![media.URLByResolvingSymlinksInPath.path isEqual:media.path])
            return Fail(error,VIMLocalized(@"ui.installer-media-has-been-relocated-automatic-cleanup-is-unavailable", @"Installer media has been relocated. Automatic cleanup is unavailable."));
        BOOL exists=lstat(media.fileSystemRepresentation,&info)==0;
        if(!exists&&errno!=ENOENT)return Fail(error,VIMLocalized(@"ui.cannot-inspect-installer-media", @"Cannot inspect installer media."));
        if(exists&&(!S_ISREG(info.st_mode)||info.st_nlink!=1||info.st_size<=0||
                    (uint64_t)info.st_size!=[owner[@"Size"] unsignedLongLongValue]))
            return Fail(error,VIMLocalized(@"ui.installer-media-no-longer-matches-its-ownership-record", @"Installer media no longer matches its ownership record."));
        NSFileManager *fm=NSFileManager.defaultManager;
        for(NSString *key in @[@"BootMedia",@"Disk",@"Firmware",@"NVRAM"])
            if([[[self.URL URLByAppendingPathComponent:fresh.configuration[key]] URLByResolvingSymlinksInPath].path isEqual:media.path])
                return Fail(error,VIMLocalized(@"ui.installer-media-is-still-used-by-another-device-in-this-mac", @"Installer media is still used by another device in this Mac."));
        NSArray *siblings=[fm contentsOfDirectoryAtURL:self.URL.URLByDeletingLastPathComponent includingPropertiesForKeys:nil options:0 error:error];
        if(!siblings)return NO;
        for(NSURL *sibling in siblings) {
            if(![sibling.pathExtension isEqual:@"vintelmac"]||[sibling.URLByResolvingSymlinksInPath.path isEqual:self.URL.path])continue;
            NSDictionary *config=[NSDictionary dictionaryWithContentsOfURL:[sibling URLByAppendingPathComponent:@"Machine.plist"]];
            if(!config)return Fail(error,VIMLocalized(@"ui.another-mac-s-configuration-could-not-be-checked-media-was-retained", @"Another Mac's configuration could not be checked. Media was retained."));
            for(NSString *key in @[@"InstallerMedia",@"BootMedia",@"Disk",@"Firmware",@"NVRAM"]) {
                NSString *relative=config[key];if(![relative isKindOfClass:NSString.class])continue;
                NSURL *reference=[sibling URLByAppendingPathComponent:relative].URLByResolvingSymlinksInPath;
                if([reference.path isEqual:media.path])return Fail(error,VIMLocalized(@"ui.another-mac-still-references-this-installer", @"Another Mac still references this installer."));
            }
        }
        NSMutableDictionary *config=[fresh.configuration mutableCopy];
        [config removeObjectForKey:@"InstallerMedia"];[config removeObjectForKey:@"InstallerMediaKind"];config[@"InstallState"]=@"installed";
        // Persist the validated evidence before retiring routing. A deletion or
        // final journal failure can then be retried after app/process restart.
        if(!Save(@{@"Phase":@"cleanup-pending",@"Identifier":config[@"Identifier"],
            @"TransactionID":verified[@"TransactionID"],@"GuestReport":report,@"UpdatedAt":NSDate.date},
            [self.URL URLByAppendingPathComponent:@"State/Install.plist"],error))return NO;
        // Config first: a crash can leave surplus media, never a dangling boot
        // reference. A subsequent call can finish the same cleanup idempotently.
        if(!Save(config,[self.URL URLByAppendingPathComponent:@"Machine.plist"],error))return NO;
        _configuration=[config copy];
        BOOL keep=[NSUserDefaults.standardUserDefaults boolForKey:@"VIMKeepInstallers"];
        if(exists&&!keep&&![fm removeItemAtURL:media error:error])return NO;
        return Save(@{@"Phase":@"complete",@"Identifier":config[@"Identifier"],
            @"TransactionID":verified[@"TransactionID"],@"InstallerMediaRemoved":@(!keep),@"CompletedAt":NSDate.date},
            [self.URL URLByAppendingPathComponent:@"State/Install.plist"],error);
    } @finally {flock(fd,LOCK_UN);close(fd);}
}
static void VIMRemoveWindowsExpressStateMedia(NSURL *machineURL) {
    // Delete only the two regular files we create, never a directory or a
    // resolved symlink target provided through a package's media references.
    for (NSString *name in @[@"State/express-setup.iso", @"State/express-floppy.img"]) {
        NSURL *file = [machineURL URLByAppendingPathComponent:name];
        struct stat info;
        if (!lstat(file.fileSystemRepresentation, &info) && S_ISREG(info.st_mode)) unlink(file.fileSystemRepresentation);
    }
}
- (BOOL)retireWindowsExpressMedia:(NSError **)error {
    if (!self.windowsGuest || !self.URL.isFileURL) return YES;
    int fd = ConfigurationLock(self.URL, error);
    if (fd < 0) return NO;
    @try {
        NSDictionary *latest = [self latestBase:error];
        if (!latest) return NO;
        id oldISO = latest[@"ExpressSetupISO"];
        id oldFloppy = latest[@"ExpressFloppy"];
        if (oldISO || oldFloppy) {
            NSMutableDictionary *updated = [latest mutableCopy];
            [updated removeObjectForKey:@"ExpressSetupISO"];
            [updated removeObjectForKey:@"ExpressFloppy"];
            if (!Save(updated, [self.URL URLByAppendingPathComponent:@"Machine.plist"], error)) return NO;
            _configuration = [updated copy];
        }
        VIMRemoveWindowsExpressStateMedia(self.URL);
        return YES;
    } @finally {
        flock(fd, LOCK_UN);
        close(fd);
    }
}
- (BOOL)completeWindowsExpressInstallAndEjectInstallerISOMatchingPath:(nullable NSString *)canonicalInstallerPath
                                                 didEjectInstallerISO:(nullable BOOL *)outDidEject
                                                                error:(NSError **)error {
    if (outDidEject) *outDidEject = NO;
    if (!self.windowsGuest || !self.URL.isFileURL) return YES;
    BOOL ejected = NO;
    NSString *identifier = nil;
    int fd = ConfigurationLock(self.URL, error);
    if (fd < 0) return NO;
    @try {
        NSDictionary *latest = [self latestBase:error];
        if (!latest) return NO;
        BOOL isExpress = [latest[@"InstallState"] isEqual:@"express-installing"];
        id oldISO = latest[@"ExpressSetupISO"];
        id oldFloppy = latest[@"ExpressFloppy"];
        id curOptical = latest[@"OpticalMedia"];
        BOOL shouldEjectOptical = NO;
        if (isExpress && canonicalInstallerPath.length > 0 &&
            [curOptical isKindOfClass:NSString.class] && [(NSString *)curOptical length] > 0) {
            NSString *curCanon = [[NSURL fileURLWithPath:(NSString *)curOptical] URLByResolvingSymlinksInPath].path;
            NSString *targetCanon = [[NSURL fileURLWithPath:canonicalInstallerPath] URLByResolvingSymlinksInPath].path;
            if (curCanon.length > 0 && [curCanon isEqualToString:targetCanon]) {
                shouldEjectOptical = YES;
            }
        }
        if (!isExpress && !oldISO && !oldFloppy && !shouldEjectOptical) return YES;
        NSMutableDictionary *updated = [latest mutableCopy];
        if (isExpress) updated[@"InstallState"] = @"installed";
        [updated removeObjectForKey:@"ExpressSetupISO"];
        [updated removeObjectForKey:@"ExpressFloppy"];
        if (shouldEjectOptical) {
            [updated removeObjectForKey:@"OpticalMedia"];
            ejected = YES;
        }
        if (!Save(updated, [self.URL URLByAppendingPathComponent:@"Machine.plist"], error)) return NO;
        _configuration = [updated copy];
        identifier = [updated[@"Identifier"] isKindOfClass:NSString.class] ? updated[@"Identifier"] : nil;
        VIMRemoveWindowsExpressStateMedia(self.URL);
    } @finally {
        flock(fd, LOCK_UN);
        close(fd);
    }
    if (outDidEject) *outDidEject = ejected;
    if (ejected && identifier.length) {
        NSDictionary *info = @{
            @"Identifier": identifier,
            @"Keys": [NSSet setWithObject:@"OpticalMedia"],
            @"Changes": @{@"OpticalMedia": NSNull.null},
            @"Published": @YES,
        };
        void (^notify)(void) = ^{
            [NSNotificationCenter.defaultCenter postNotificationName:VIMMachineSettingsChanged object:self userInfo:info];
        };
        if (NSThread.isMainThread) notify();
        else dispatch_async(dispatch_get_main_queue(), notify);
    }
    return YES;
}
- (BOOL)completeWindowsExpressInstall:(NSError **)error {
    return [self completeWindowsExpressInstallAndEjectInstallerISOMatchingPath:nil
                                                          didEjectInstallerISO:NULL
                                                                         error:error];
}
- (BOOL)abandonWindowsExpressInstallPurgeMedia:(BOOL)purgeMedia error:(NSError **)error {
    if (!self.windowsGuest || !self.URL.isFileURL) return YES;
    int fd = ConfigurationLock(self.URL, error);
    if (fd < 0) return NO;
    @try {
        NSDictionary *latest = [self latestBase:error];
        if (!latest) return NO;
        BOOL isExpress = [latest[@"InstallState"] isEqual:@"express-installing"];
        id oldISO = latest[@"ExpressSetupISO"];
        id oldFloppy = latest[@"ExpressFloppy"];
        NSMutableDictionary *updated = [latest mutableCopy];
        BOOL changed = NO;
        if (isExpress) {
            updated[@"InstallState"] = @"installed";
            changed = YES;
        }
        if (purgeMedia && (oldISO || oldFloppy)) {
            [updated removeObjectForKey:@"ExpressSetupISO"];
            [updated removeObjectForKey:@"ExpressFloppy"];
            changed = YES;
        }
        // P1-6: Abandoning Express mode NEVER auto-ejects Slot 0 OpticalMedia.
        if (changed) {
            if (!Save(updated, [self.URL URLByAppendingPathComponent:@"Machine.plist"], error)) return NO;
            _configuration = [updated copy];
        }
        if (purgeMedia) {
            VIMRemoveWindowsExpressStateMedia(self.URL);
        }
        NSURL *stateURL = self.expressInstallStateURL;
        NSData *stateData = [NSData dataWithContentsOfURL:stateURL];
        if (stateData.length > 0) {
            id parsed = [NSPropertyListSerialization propertyListWithData:stateData options:NSPropertyListMutableContainersAndLeaves format:NULL error:NULL];
            if ([parsed isKindOfClass:NSMutableDictionary.class]) {
                NSMutableDictionary *st = (NSMutableDictionary *)parsed;
                st[@"UserDismissedOverlay"] = @YES;
                st[@"ManualTakeover"] = @YES;
                NSISO8601DateFormatter *fmt = [NSISO8601DateFormatter new];
                st[@"LastUpdatedUTC"] = [fmt stringFromDate:NSDate.date] ?: @"";
                (void)Save(st, stateURL, nil);
            }
        }
        return YES;
    } @finally {
        flock(fd, LOCK_UN);
        close(fd);
    }
}
- (BOOL)abandonWindowsExpressInstall:(NSError **)error {
    return [self abandonWindowsExpressInstallPurgeMedia:YES error:error];
}
+ (instancetype)importDisk:(NSURL *)disk guest:(NSString *)guest name:(NSString *)name
    library:(NSURL *)library firmware:(NSURL *)firmware nvram:(NSURL *)nvram
    bootMedia:(NSURL *)bootMedia qemuImage:(NSURL *)qemuImage error:(NSError **)error {
    if (!Supported(guest) || !NameValid(name)) { Fail(error, VIMLocalized(@"ui.unsupported-guest-or-invalid-name", @"Unsupported guest or invalid name.")); return nil; }
    NSFileManager *fm = NSFileManager.defaultManager;
    library=[VIMLibraryLocation machinesURLForLibrary:library];
    if(![fm createDirectoryAtURL:library withIntermediateDirectories:YES attributes:nil error:error])return nil;
    for (NSURL *input in @[disk, firmware, nvram, bootMedia, qemuImage]) {
        NSNumber *regular = nil;
        if (!input.isFileURL || ![input getResourceValue:&regular forKey:NSURLIsRegularFileKey error:error] || !regular.boolValue) return nil;
    }
    NSString *identifier = NSUUID.UUID.UUIDString;
    NSURL *stage = [library URLByAppendingPathComponent:[NSString stringWithFormat:@".%@.importing", identifier]];
    NSURL *destination = NewPackageURL(library,name);
    name=destination.lastPathComponent.stringByDeletingPathExtension;
    if (![fm createDirectoryAtURL:stage withIntermediateDirectories:NO attributes:nil error:error]) return nil;
    // Import is a snapshot copy: qemu-img reads/locks the entire source chain.
    // Never use -U (force-share), rebase originals, or copy a live writable disk.
    NSURL *info = [stage URLByAppendingPathComponent:@"SourceDisk.json"];
    if (!Run(qemuImage, @[@"info", @"--output=json", disk.path], info, error)) return nil;
    NSData *infoData = [NSData dataWithContentsOfURL:info];
    NSDictionary *metadata = infoData ? [NSJSONSerialization JSONObjectWithData:infoData options:0 error:error] : nil;
    if (![metadata isKindOfClass:NSDictionary.class] || ![metadata[@"format"] isEqual:@"qcow2"] ||
        ![metadata[@"virtual-size"] isKindOfClass:NSNumber.class]) { Fail(error, VIMLocalized(@"ui.import-requires-a-valid-qcow2-disk", @"Import requires a valid QCOW2 disk.")); return nil; }
    NSDictionary *space = [fm attributesOfFileSystemForPath:library.path error:error];
    // Conservative worst-case admission; sparse output usually uses much less.
    unsigned long long required = [metadata[@"virtual-size"] unsignedLongLongValue];
    unsigned long long free = [space[NSFileSystemFreeSize] unsignedLongLongValue];
    if (!required || free < required || free - required < (2ULL << 30)) { Fail(error, VIMLocalized(@"ui.the-selected-library-needs-more-free-space-for-a-safe-import", @"The selected library needs more free space for a safe import.")); return nil; }
    for (NSString *directory in @[@"Disks", @"Firmware", @"Logs", @"State"])
        if (![fm createDirectoryAtURL:[stage URLByAppendingPathComponent:directory] withIntermediateDirectories:NO attributes:nil error:error]) return nil;
    NSDictionary *journal = @{@"Phase":@"importing", @"Source":disk.path, @"Identifier":identifier};
    if (!Save(journal, [stage URLByAppendingPathComponent:@"State/Import.plist"], error)) return nil;
    NSURL *target = [stage URLByAppendingPathComponent:@"Disks/System.qcow2"];
    if (!Run(qemuImage, @[@"convert", @"-p", @"-f", @"qcow2", @"-O", @"qcow2", disk.path, target.path],
        [stage URLByAppendingPathComponent:@"Logs/Import.log"], error)) return nil;
    if (!Run(qemuImage, @[@"info", @"--output=json", target.path], [stage URLByAppendingPathComponent:@"Disk.json"], error)) return nil;
    NSDictionary *result = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfURL:[stage URLByAppendingPathComponent:@"Disk.json"]]
        options:0 error:error];
    if (![result isKindOfClass:NSDictionary.class] || result[@"backing-filename"] ||
        ![result[@"virtual-size"] isEqual:metadata[@"virtual-size"]]) { Fail(error, VIMLocalized(@"ui.the-imported-disk-did-not-pass-the-independence-check", @"The imported disk did not pass the independence check.")); return nil; }
    NSArray *sources = @[firmware, nvram, bootMedia];
    BOOL efiDisk=EFIDisk(bootMedia);
    NSArray *paths = @[@"Firmware/CODE.fd", @"Firmware/NVRAM.fd", efiDisk?@"Firmware/EFI.img":@"Firmware/OpenCore.iso"];
    for (NSUInteger i = 1; i < 2; i++)
        if (![fm copyItemAtURL:[sources[i] URLByResolvingSymlinksInPath] toURL:[stage URLByAppendingPathComponent:paths[i]] error:error]) return nil;
    NSDictionary *c = VIMNetworkConfigurationWithDefaults(@{@"FormatVersion":@1, @"Identifier":identifier, @"Guest":guest,
        @"Disk":@"Disks/System.qcow2", @"Firmware":paths[0], @"NVRAM":paths[1], @"BootMedia":paths[2],
        @"BootMediaKind":efiDisk?@"efi-disk":@"legacy-opencore-iso", @"CPUCount":@4, @"MemoryMiB":@4096,
        @"FirmwareSource":@"application", @"InstallState":@"imported-prepared", @"ImportedFrom":disk.path},library,destination);
    if(!c){Fail(error,VIMLocalized(@"ui.no-local-connection-ports-are-available-close-unused-virtual-macs-or-network", @"No local connection ports are available. Close unused virtual Macs or network services, then try again."));return nil;}
    if (!Save(c, [stage URLByAppendingPathComponent:@"Machine.plist"], error) ||
        !Save(@{@"Phase":@"complete", @"Source":disk.path}, [stage URLByAppendingPathComponent:@"State/Import.plist"], error) ||
        !PublishPreparedPackage(stage,destination,error)) return nil;
    return [self loadURL:destination error:error];
}
static BOOL CreateAlignedXPDisk(NSURL *stage, NSURL *qemuImage, NSUInteger diskGiB, NSURL *diskURL, NSError **error) {
    NSData *mbr = [VIMMachine alignedXPMBRForDiskGiB:diskGiB];
    NSURL *seed = [stage URLByAppendingPathComponent:@"Disks/AlignedSeed.raw"];
    int fd = open(seed.fileSystemRepresentation, O_CREAT | O_RDWR | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return Fail(error, @"Could not create staging disk image.");
    uint64_t virtualBytes = (uint64_t)diskGiB << 30;
    ssize_t wrote = pwrite(fd, mbr.bytes, mbr.length, 0);
    int truncErr = (wrote == (ssize_t)mbr.length && ftruncate(fd, (off_t)virtualBytes) == 0) ? 0 : errno;
    char fmtErr[256] = {0};
    BOOL formatted = NO;
    if (wrote == (ssize_t)mbr.length && truncErr == 0) {
        uint32_t startLE = 0, lenLE = 0;
        memcpy(&startLE, (const uint8_t *)mbr.bytes + 454, 4);
        memcpy(&lenLE, (const uint8_t *)mbr.bytes + 458, 4);
        formatted = VIMNTFSFormatPartitionInFD(fd,
                                               (uint64_t)OSSwapLittleToHostInt32(startLE),
                                               (uint64_t)OSSwapLittleToHostInt32(lenLE),
                                               "Windows XP",
                                               fmtErr,
                                               sizeof(fmtErr)) ? YES : NO;
    }
    close(fd);
    if (wrote != (ssize_t)mbr.length || truncErr != 0) {
        unlink(seed.fileSystemRepresentation);
        return Fail(error, @"Could not initialize aligned Windows XP partition table.");
    }
    if (!formatted) {
        unlink(seed.fileSystemRepresentation);
        NSString *detail = fmtErr[0]
            ? [NSString stringWithFormat:@"Could not pre-format Windows XP NTFS volume: %s", fmtErr]
            : @"Could not pre-format Windows XP NTFS volume.";
        return Fail(error, detail);
    }
    BOOL ok = Run(qemuImage, @[@"convert", @"-f", @"raw", @"-O", @"qcow2", seed.path, diskURL.path],
                  [stage URLByAppendingPathComponent:@"Logs/CreateDisk.log"], error);
    unlink(seed.fileSystemRepresentation);
    return ok;
}
+ (NSData *)alignedXPMBRForDiskGiB:(NSUInteger)diskGiB {
    // 16-bit x86 EDD LBA MBR chainloader (relocates 0x7C00->0x0600, boots active 0x80 partition via INT 13h AH=42h).
    static const uint8_t kMBRBoot[98] = {
        0xfa, 0x31, 0xc0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, 0xbc, 0x00, 0x7c, 0xfb, 0xbe, 0x00, 0x7c,
        0xbf, 0x00, 0x06, 0xb9, 0x00, 0x01, 0xfc, 0xf3, 0xa5, 0xea, 0x1e, 0x06, 0x00, 0x00, 0xbe, 0xbe,
        0x07, 0xb9, 0x04, 0x00, 0x80, 0x3c, 0x80, 0x74, 0x0a, 0x83, 0xc6, 0x10, 0xe2, 0xf6, 0xcd, 0x18,
        0xf4, 0xeb, 0xfd, 0x6a, 0x00, 0x6a, 0x00, 0xff, 0x74, 0x0a, 0xff, 0x74, 0x08, 0x6a, 0x00, 0x68,
        0x00, 0x7c, 0x6a, 0x01, 0x6a, 0x10, 0xb4, 0x42, 0x89, 0xf3, 0x89, 0xe6, 0xcd, 0x13, 0x72, 0xde,
        0x83, 0xc4, 0x10, 0x89, 0xde, 0x81, 0x3e, 0xfe, 0x7d, 0x55, 0xaa, 0x75, 0xd1, 0xea, 0x00, 0x7c,
        0x00, 0x00
    };
    uint8_t mbr[512] = {0};
    memcpy(mbr, kMBRBoot, sizeof(kMBRBoot));
    uint32_t diskSig = arc4random();
    if (!diskSig) diskSig = 0x56494D01u;
    uint32_t sigLE = OSSwapHostToLittleInt32(diskSig);
    memcpy(mbr + 440, &sigLE, 4);
    uint64_t totalSectors = ((uint64_t)diskGiB << 30) / 512ULL;
    const uint32_t startLBA = 2048u;
    uint64_t partSectors64 = totalSectors > startLBA ? (totalSectors - startLBA) : 0;
    uint32_t partSectors = (uint32_t)MIN(partSectors64, (uint64_t)UINT32_MAX);
    uint64_t endLBA = (uint64_t)startLBA + partSectors - 1ULL;
    // Leave the empty pre-aligned partition inactive (0x00) so:
    //  1. SeaBIOS falls through via INT 18h directly to the XP installer CD on first boot.
    //  2. XP's I386\BOOTFIX.BIN finds no active 0x80 partition and skips "Press any key to boot from CD...".
    //  3. XP Stage 1 Setup automatically marks this partition active (0x80) after writing NTLDR,
    //     so Boot 2+ boots straight from disk and BOOTFIX.BIN protects the installed OS.
    mbr[446] = 0x00;
    mbr[447] = 32;
    mbr[448] = 33;
    mbr[449] = 0;
    mbr[450] = 0x07;
    if (endLBA >= 1024ULL * 255ULL * 63ULL) {
        mbr[451] = 0xFE; mbr[452] = 0xFF; mbr[453] = 0xFF;
    } else {
        uint32_t cyl = (uint32_t)(endLBA / (255u * 63u));
        uint32_t rem = (uint32_t)(endLBA % (255u * 63u));
        mbr[451] = (uint8_t)(rem / 63u);
        mbr[452] = (uint8_t)(((rem % 63u) + 1u) | ((cyl >> 2) & 0xC0u));
        mbr[453] = (uint8_t)(cyl & 0xFFu);
    }
    uint32_t startLE = OSSwapHostToLittleInt32(startLBA);
    uint32_t lenLE = OSSwapHostToLittleInt32(partSectors);
    memcpy(mbr + 454, &startLE, 4);
    memcpy(mbr + 458, &lenLE, 4);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    return [NSData dataWithBytes:mbr length:sizeof(mbr)];
}
+ (instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB installerISO:(NSURL *)installerISO
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage error:(NSError **)error {
    return [self createWindowsGuest:guest name:name diskGiB:diskGiB cores:cores memoryMiB:memoryMiB
        diskBus:nil installerISO:installerISO library:library qemuImage:qemuImage error:error];
}
+ (instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(NSString *)diskBus
    installerISO:(NSURL *)installerISO library:(NSURL *)library qemuImage:(NSURL *)qemuImage
    error:(NSError **)error {
    return [self createWindowsGuest:guest name:name diskGiB:diskGiB cores:cores memoryMiB:memoryMiB
        diskBus:diskBus installerISO:installerISO firmwareMode:VIMWindowsFirmwareMode(@{},guest)
        imageIndex:0 library:library qemuImage:qemuImage error:error];
}
+ (instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(NSString *)diskBus
    installerISO:(NSURL *)installerISO firmwareMode:(NSString *)mode imageIndex:(NSUInteger)imageIndex
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage error:(NSError **)error {
    return [self createWindowsGuest:guest name:name diskGiB:diskGiB cores:cores memoryMiB:memoryMiB
        diskBus:diskBus installerISO:installerISO firmwareMode:mode imageIndex:imageIndex
        library:library qemuImage:qemuImage progress:nil error:error];
}
+ (instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(NSString *)diskBus
    installerISO:(NSURL *)installerISO firmwareMode:(NSString *)mode imageIndex:(NSUInteger)imageIndex
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage progress:(VIMWindowsDeploymentProgress)progress
    error:(NSError **)error {
    return [self createWindowsGuest:guest name:name diskGiB:diskGiB cores:cores memoryMiB:memoryMiB
        diskBus:diskBus installerISO:installerISO firmwareMode:mode imageIndex:imageIndex options:nil
        library:library qemuImage:qemuImage progress:progress error:error];
}
+ (instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB installerISO:(NSURL *)installerISO
    options:(NSDictionary<NSString *, id> *)options
    library:(NSURL *)library qemuImage:(NSURL *)qemuImage error:(NSError **)error {
    NSString *mode=options[@"WindowsFirmware"]?:VIMWindowsFirmwareMode(options,guest);
    NSString *bus=options[@"DiskBus"]?:options[@"StorageBus"];
    return [self createWindowsGuest:guest name:name diskGiB:diskGiB cores:cores memoryMiB:memoryMiB
        diskBus:bus installerISO:installerISO firmwareMode:mode imageIndex:0 options:options?:@{}
        library:library qemuImage:qemuImage progress:nil error:error];
}
+ (instancetype)createWindowsGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    cores:(NSUInteger)cores memoryMiB:(NSUInteger)memoryMiB diskBus:(NSString *)diskBus
    installerISO:(NSURL *)installerISO firmwareMode:(NSString *)mode imageIndex:(NSUInteger)imageIndex
    options:(NSDictionary<NSString *,id> *)options library:(NSURL *)library qemuImage:(NSURL *)qemuImage
    progress:(VIMWindowsDeploymentProgress)progress error:(NSError **)error {
    if(!mode)mode=VIMWindowsFirmwareMode(options,guest);
    if(!diskBus)diskBus=options[@"DiskBus"]?:options[@"StorageBus"];
    if(![VIMWindowsFirmwareModes() containsObject:mode] ||
       (imageIndex && (!installerISO || (VIMIsXPWindowsGuest(guest) && ![mode isEqual:@"bios"])))) {
        Fail(error,@"Select compatible Windows media and firmware.");return nil;
    }
    if(!VIMIsWindowsGuest(guest)||!NameValid(name)||diskGiB<8||diskGiB>2048||!library.isFileURL) {
        Fail(error,VIMLocalized(@"creation.windows-invalid-parameters", @"Choose a supported Windows version, a valid name, and a disk size from 8 to 2048 GB."));return nil;
    }
    if(diskBus&&![@[@"ide",@"ahci",@"virtio",@"virtio-blk",@"virtio-scsi",@"nvme"] containsObject:diskBus]) {
        Fail(error,@"Unsupported Windows disk controller.");return nil;
    }
    if([mode isEqual:@"bios"]&&[diskBus isEqual:@"nvme"]) {
        Fail(error,@"NVMe boot requires UEFI firmware.");return nil;
    }
    NSFileManager *fm=NSFileManager.defaultManager;
    library=[VIMLibraryLocation machinesURLForLibrary:library];
    if(![fm createDirectoryAtURL:library withIntermediateDirectories:YES attributes:nil error:error])return nil;
    NSNumber *regular=nil;
    if(!qemuImage.isFileURL||![qemuImage.URLByResolvingSymlinksInPath getResourceValue:&regular forKey:NSURLIsRegularFileKey error:error]||!regular.boolValue) {
        Fail(error,VIMLocalized(@"creation.missing-qemu-img-runtime", @"The qemu-img disk tool is missing from the application runtime."));return nil;
    }
    if(installerISO) {
        NSNumber *isoRegular=nil;
        if(!installerISO.isFileURL||![installerISO.URLByResolvingSymlinksInPath getResourceValue:&isoRegular forKey:NSURLIsRegularFileKey error:error]||!isoRegular.boolValue) {
            Fail(error,VIMLocalized(@"creation.windows-iso-not-found", @"The selected Windows ISO image could not be found."));return nil;
        }
    }
    NSString *identifier=NSUUID.UUID.UUIDString;
    NSURL *stage=[library URLByAppendingPathComponent:[NSString stringWithFormat:@".%@.creating",identifier]];
    NSURL *destination=NewPackageURL(library,name);
    if(![fm createDirectoryAtURL:stage withIntermediateDirectories:NO attributes:nil error:error])return nil;
    BOOL ok=YES;
    for(NSString *folder in @[@"Disks",@"State",@"Logs"])
        if(!(ok=[fm createDirectoryAtURL:[stage URLByAppendingPathComponent:folder] withIntermediateDirectories:NO attributes:nil error:error]))break;
    NSURL *disk=[stage URLByAppendingPathComponent:@"Disks/System.qcow2"];
    NSMutableDictionary *seed=[NSMutableDictionary new];
    for(NSString *k in @[@"GuestArch",@"GuestVersion",@"GuestBuild",@"MachineChipset",@"StorageBus",
                         @"NetworkAdapter",@"AudioDevice",@"WindowsGPU",@"FirmwareSource",
                         @"WindowsVRAMMiB",@"SharedFolderBackend",@"TPMEnabled"]) {
        if(options[k])seed[k]=options[k];
    }
    seed[@"WindowsFirmware"]=mode;
    if(diskBus)seed[@"DiskBus"]=diskBus;
    if(options)seed[@"GuestArch"]=VIMWindowsCanonicalArch(guest,seed);
    VIMWindowsCapabilities defaultCaps=VIMWindowsCapabilitiesForConfiguration(guest,seed);
    BOOL isXP=VIMIsXPWindowsGuest(guest);
#if defined(__arm64__)
    BOOL appleSilicon=YES;
#else
    BOOL appleSilicon=NO;
#endif
    BOOL uefi=![mode isEqual:@"bios"];
    NSUInteger defaultCores=options?VIMWindowsDefaultCPUCount(guest,seed):(isXP?2:4);
    NSUInteger clampedCores=MAX((NSUInteger)1,MIN(cores?:defaultCores,VIMMaximumProcessorCount(nil,appleSilicon)));
    NSString *architecture=nil;
    BOOL mountISO=NO;
    if(ok) {
        if(imageIndex) {
            NSURL *helper=[qemuImage.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"vim-deploy"];
            if(![fm isExecutableFileAtPath:helper.path]) {
                NSString *sourceRoot=VIMMachineDevelopmentSourceRoot();
                if(sourceRoot.length)helper=[NSURL fileURLWithPath:[sourceRoot stringByAppendingPathComponent:@"Build/ntdeploy/vim-deploy"]];
            }
            NSURL *log=[stage URLByAppendingPathComponent:@"Logs/Deploy.log"];
            ok=RunWithProgress(helper,@[installerISO.path,@(imageIndex).stringValue,mode,
                @(diskGiB).stringValue,disk.path,@"--cpus",@(clampedCores).stringValue],
                log,progress,&architecture,&mountISO,error);
            if(ok&&progress)progress(@"save",0,0);
            if(!ok) {
                NSString *details=[NSString stringWithContentsOfURL:log encoding:NSUTF8StringEncoding error:nil];
                if(details.length)Fail(error,[details substringFromIndex:details.length>1600?details.length-1600:0]);
            }
        } else if(isXP&&!options[@"ExpressFloppyFile"]&&!options[@"ExpressSetupISOFile"]) {
            ok=CreateAlignedXPDisk(stage,qemuImage,diskGiB,disk,error);
        } else if(VIMWindowsRequiresPrealignedMBR(guest,seed)) {
            NSURL *seedFile=[stage URLByAppendingPathComponent:@"Disks/.mbr.raw"];
            ok=VIMWindowsWriteAlignedFAT32SeedImage(diskGiB,seedFile,error);
            if(ok) {
                ok=Run(qemuImage,@[@"convert",@"-f",@"raw",@"-O",@"qcow2",seedFile.path,disk.path],
                       [stage URLByAppendingPathComponent:@"Logs/CreateDisk.log"],error);
            }
            [fm removeItemAtURL:seedFile error:nil];
            if(ok) {
                ok=Run(qemuImage,@[@"resize",@"-f",@"qcow2",disk.path,[NSString stringWithFormat:@"%luG",(unsigned long)diskGiB]],
                       [stage URLByAppendingPathComponent:@"Logs/ResizeDisk.log"],error);
            }
        } else {
            ok=Run(qemuImage,@[@"create",@"-f",@"qcow2",disk.path,[NSString stringWithFormat:@"%luG",(unsigned long)diskGiB]],
                   [stage URLByAppendingPathComponent:@"Logs/CreateDisk.log"],error);
        }
    }
    if(!ok){[fm removeItemAtURL:stage error:nil];return nil;}
    if (architecture) {
        seed[@"GuestArch"]=architecture;
        defaultCaps=VIMWindowsCapabilitiesForConfiguration(guest,seed);
    }
    NSString *resolvedBus=diskBus.length?diskBus:(options?VIMWindowsStorageBus(guest,seed):(isXP?@"ide":@"ahci"));
    if(!options&&!diskBus.length&&uefi&&![mode isEqual:@"uefi32"]&&([guest isEqual:@"win10"]||[guest isEqual:@"win11"])&&![architecture isEqual:@"x86"]) {
        resolvedBus=@"nvme";
    }
    NSUInteger maxWinMem=VIMMaximumMemoryMiB(@{@"Guest":guest},appleSilicon);
    NSUInteger clampedMemory=MAX((NSUInteger)(isXP?512:1024),MIN(memoryMiB?:(isXP?3072:4096),maxWinMem));
    if(options)clampedMemory=VIMWindowsEffectiveMemoryMiB(guest,seed,memoryMiB,maxWinMem);
    seed[@"MemoryMiB"]=@(clampedMemory);
    NSMutableArray<NSDictionary *> *defaultShares=[NSMutableArray array];
    NSString *downloadsPath=[NSHomeDirectory() stringByAppendingPathComponent:@"Downloads"];
    BOOL downloadsIsDir=NO;
    if([fm fileExistsAtPath:downloadsPath isDirectory:&downloadsIsDir]&&downloadsIsDir) {
        [defaultShares addObject:@{@"Name":@"Downloads",@"Path":downloadsPath,@"ReadOnly":@YES}];
    }
    BOOL liveHiDPI=options?VIMWindowsDefaultRetinaEnabled(guest,seed):VIMWindowsGuestSupportsLiveHiDPI(guest);
    NSMutableDictionary *base=[@{
        @"FormatVersion":@1,
        @"Identifier":identifier,
        @"Guest":guest,
        @"CPUCount":@(clampedCores),
        @"MemoryMiB":@(clampedMemory),
        @"Disk":@"Disks/System.qcow2",
        @"DiskFormat":@"qcow2",
        @"DiskBus":resolvedBus,
        @"DiskGiB":@(diskGiB),
        @"FirmwareSource":uefi?@"ovmf":@"seabios", @"WindowsFirmware":mode,
        @"NetworkAdapter":isXP?@"rtl8139":(uefi?@"e1000e":@"e1000"),
        @"WindowsGPU":@"vmware-svga",
        @"VirtIOGPUBackend":@"auto",
        @"DriverSignatureCompat":@"whitelist",
        @"TPMEnabled":@(uefi&&[guest isEqual:@"win11"]),
        @"InstallState":@"installed",
        @"DisplayMode":liveHiDPI?(options?@"space":@"retina"):@"scaled",
        @"DisplayScalingFilter":@"auto",
        @"WindowsKeyboardMapping":@"default",
        @"RelativeMouseRawInput":@YES,
        @"ModernHTTPSEnabled":@(defaultCaps.requiresLegacyModernHTTPS),
        @"ClipboardEnabled":@YES,
        @"RetinaEnabled":@(liveHiDPI),
        @"AutoDisplayScalingEnabled":@(liveHiDPI),
        @"DynamicResolutionEnabled":@YES,
        @"DisplayRefreshRate":@"auto",
        @"DisplayAdaptiveRefresh":@NO,
        @"AudioEnabled":@YES,
        @"NetworkConnected":@YES,
        @"SharedFoldersEnabled":@YES,
        @"ClipboardSyncEnabled":@YES,
        @"AutoFitEnabled":@YES,
        @"SharedFolders":defaultShares,
    } mutableCopy];
    if(options) {
        base[@"GuestArch"]=seed[@"GuestArch"];
        base[@"WindowsImageArchitecture"]=seed[@"GuestArch"];
        base[@"GuestVersion"]=VIMWindowsVersionString(defaultCaps.version);
        base[@"GuestBuild"]=@(defaultCaps.version.build).stringValue;
        base[@"FirmwareSource"]=VIMWindowsFirmwareSource(guest,seed);
        base[@"MachineChipset"]=VIMWindowsChipset(guest,seed);
        base[@"StorageBus"]=resolvedBus;
        base[@"NetworkAdapter"]=VIMWindowsNetworkAdapter(guest,seed);
        base[@"AudioDevice"]=VIMWindowsAudioDevice(guest,seed);
        base[@"WindowsGPU"]=VIMEffectiveWindowsGPU(seed,@{});
        base[@"WindowsVRAMMiB"]=@(VIMWindowsEffectiveVRAMMiB(guest,seed));
        base[@"SharedFolderBackend"]=VIMWindowsSharedFolderBackend(guest,seed);
        base[@"PassPowerStatus"]=@YES;
        base[@"TPMEnabled"]=@(VIMWindowsTPMEnabled(guest,seed));
        base[@"DisplayRefreshRate"]=VIMWindowsDefaultDisplayRefreshRate(guest,seed);
    }
    if(architecture)base[@"WindowsImageArchitecture"]=architecture;
    if((!imageIndex||mountISO)&&installerISO.path.length)base[@"OpticalMedia"]=installerISO.URLByResolvingSymlinksInPath.path;
    BOOL hasExpressMedia=NO;
    id expressISOSrc=options[@"ExpressSetupISOFile"];
    NSString *expressISOPath=[expressISOSrc isKindOfClass:NSURL.class]?[(NSURL *)expressISOSrc path]:([expressISOSrc isKindOfClass:NSString.class]?(NSString *)expressISOSrc:nil);
    if(expressISOPath.length) {
        NSURL *dst=[stage URLByAppendingPathComponent:@"State/express-setup.iso"];
        NSData *isoBytes=[NSData dataWithContentsOfFile:expressISOPath options:NSDataReadingMappedIfSafe error:error];
        if(!isoBytes||!VIMWindowsWriteProtectedFile(isoBytes,dst,error)) {
            [fm removeItemAtURL:stage error:nil];return nil;
        }
        base[@"ExpressSetupISO"]=@"State/express-setup.iso";
        hasExpressMedia=YES;
    }
    id expressFloppySrc=options[@"ExpressFloppyFile"];
    NSString *expressFloppyPath=[expressFloppySrc isKindOfClass:NSURL.class]?[(NSURL *)expressFloppySrc path]:([expressFloppySrc isKindOfClass:NSString.class]?(NSString *)expressFloppySrc:nil);
    if(expressFloppyPath.length) {
        NSURL *dst=[stage URLByAppendingPathComponent:@"State/express-floppy.img"];
        NSData *floppyBytes=[NSData dataWithContentsOfFile:expressFloppyPath options:NSDataReadingMappedIfSafe error:error];
        if(!floppyBytes||!VIMWindowsWriteProtectedFile(floppyBytes,dst,error)) {
            [fm removeItemAtURL:stage error:nil];return nil;
        }
        base[@"ExpressFloppy"]=@"State/express-floppy.img";
        hasExpressMedia=YES;
    }
    if(hasExpressMedia)base[@"InstallState"]=@"express-installing";
    id expressStateDict=options[@"ExpressInstallState"];
    if([expressStateDict isKindOfClass:NSDictionary.class]) {
        if(!Save((NSDictionary *)expressStateDict,[stage URLByAppendingPathComponent:@"State/ExpressInstall.plist"],error)) {
            [fm removeItemAtURL:stage error:nil];return nil;
        }
    }
    NSMutableDictionary *configuration=[VIMNetworkConfigurationWithDefaults(base,library,destination) mutableCopy];
    if(!configuration) {
        [fm removeItemAtURL:stage error:nil];
        Fail(error,@"No local connection ports are available. Close unused virtual machines or network services, then try again.");
        return nil;
    }
    if(!Save(configuration,[stage URLByAppendingPathComponent:@"Machine.plist"],error)) {
        [fm removeItemAtURL:stage error:nil];return nil;
    }
    if(!PublishPreparedPackage(stage,destination,error)) {
        [fm removeItemAtURL:stage error:nil];return nil;
    }
    return [self loadURL:destination error:error];
}
+ (instancetype)createGuest:(NSString *)guest name:(NSString *)name diskGiB:(NSUInteger)diskGiB
    library:(NSURL *)library firmware:(NSURL *)firmware nvram:(NSURL *)nvram
    bootMedia:(NSURL *)bootMedia installer:(NSURL *)installer qemuImage:(NSURL *)qemuImage error:(NSError **)error {
    if(!Supported(guest)||!NameValid(name)||diskGiB<40||diskGiB>2048||!library.isFileURL) {
        Fail(error,VIMLocalized(@"ui.choose-a-supported-macos-version-a-name-and-a-disk-size-from", @"Choose a supported macOS version, a name, and a disk size from 40 to 2048 GB."));return nil;
    }
    NSFileManager *fm=NSFileManager.defaultManager;
    library=[VIMLibraryLocation machinesURLForLibrary:library];
    if(![fm createDirectoryAtURL:library withIntermediateDirectories:YES attributes:nil error:error])return nil;
    for(NSURL *input in @[firmware,nvram,bootMedia,installer,qemuImage]) {
        NSNumber *regular=nil;
        // Bundled per-OS firmware paths intentionally alias the shared image.
        // Validate the actual file, just as copying and runtime lookup do;
        // NSURLIsRegularFileKey on the alias itself reports a symbolic link.
        if(!input.isFileURL||![input.URLByResolvingSymlinksInPath getResourceValue:&regular forKey:NSURLIsRegularFileKey error:error]||!regular.boolValue) {
            Fail(error,VIMLocalized(@"ui.a-required-firmware-installer-or-disk-tool-file-is-missing", @"A required firmware, installer, or disk tool file is missing."));return nil;
        }
    }
    NSDictionary *attributes=[fm attributesOfItemAtPath:installer.path error:error];
    NSDictionary *space=[fm attributesOfFileSystemForPath:library.path error:error];
    if(!attributes||!space)return nil;
    uint64_t imageSize=[attributes[NSFileSize] unsignedLongLongValue];
    uint64_t free=[space[NSFileSystemFreeSize] unsignedLongLongValue];
    // Installer media is shared in place, not copied into every VM. The disk
    // is sparse: require room for an installed system, not its full capacity.
    uint64_t diskSize=MIN((uint64_t)diskGiB,24ULL)<<30;
    if(!imageSize||free<diskSize+(2ULL<<30)) {
        Fail(error,VIMLocalized(@"ui.the-library-needs-enough-free-space-for-the-requested-disk", @"The library needs enough free space for the requested disk."));return nil;
    }
    NSString *identifier=NSUUID.UUID.UUIDString;
    NSURL *stage=[library URLByAppendingPathComponent:[NSString stringWithFormat:@".%@.creating",identifier]];
    NSURL *destination=NewPackageURL(library,name);
    name=destination.lastPathComponent.stringByDeletingPathExtension;
    if(![fm createDirectoryAtURL:stage withIntermediateDirectories:NO attributes:nil error:error])return nil;
    for(NSString *folder in @[@"Disks",@"Firmware",@"State",@"Logs",@"Installation"])
        if(![fm createDirectoryAtURL:[stage URLByAppendingPathComponent:folder] withIntermediateDirectories:NO attributes:nil error:error])return nil;
    if(!Save(@{@"Phase":@"creating",@"Identifier":identifier},[stage URLByAppendingPathComponent:@"State/Install.plist"],error))return nil;
    BOOL tigerResearch=[guest isEqual:@"tiger"]&&OpenGLResearchEnabled();
    // The new-disk identity is needed by native unattended installation too,
    // independent of which graphics stack this release uses.
    if(!CreateFormattedDisk(stage,qemuImage,diskGiB,YES,VIMRequiresAPFSTarget(guest),error))return nil;
    NSArray *sources=@[firmware,nvram,bootMedia,installer];
    BOOL efiDisk=EFIDisk(bootMedia);
    NSArray *paths=@[@"Firmware/CODE.fd",@"Firmware/NVRAM.fd",efiDisk?@"Firmware/EFI.img":@"Firmware/OpenCore.iso",installer.URLByResolvingSymlinksInPath.path];
    for(NSUInteger i=tigerResearch?0:1;i<(tigerResearch?3:2);i++)
        if(![fm copyItemAtURL:[sources[i] URLByResolvingSymlinksInPath] toURL:[stage URLByAppendingPathComponent:paths[i]] error:error])return nil;
    // Ownership identity is distinct from BootMedia. Later cleanup must verify
    // it and authoritative guest completion; a desktop frame is not completion.
    if(!Save(@{@"FormatVersion":@1,@"MachineIdentifier":identifier,@"Media":paths[3],@"Size":@(imageSize)},
        [stage URLByAppendingPathComponent:@"Installation/Ownership.plist"],error))return nil;
    NSMutableDictionary *configuration=[VIMNetworkConfigurationWithDefaults(@{@"FormatVersion":@1,@"Identifier":identifier,@"Guest":guest,
        @"CPUCount":@4,@"MemoryMiB":@4096,@"Disk":@"Disks/System.qcow2",@"DiskGiB":@(diskGiB),
        @"Firmware":paths[0],@"NVRAM":paths[1],@"BootMedia":paths[2],@"BootMediaKind":efiDisk?@"efi-disk":@"legacy-opencore-iso",
        @"FirmwareSource":@"application",@"InstallerMediaShared":@YES,
        @"InstallerMedia":paths[3],@"InstallerMediaKind":EFIDisk(installer)?@"disk":@"optical",@"InstallState":@"installing"},library,destination) mutableCopy];
    if(!configuration){Fail(error,VIMLocalized(@"ui.no-local-connection-ports-are-available-close-unused-virtual-macs-or-network", @"No local connection ports are available. Close unused virtual Macs or network services, then try again."));return nil;}
    if(tigerResearch) {
        configuration[@"FirmwareSource"]=@"package";
    }
    if([guest isEqual:@"tiger"]) {
        configuration[@"LegacyDisplayAdapter"]=@"vmware";
        configuration[@"DisplayMode"]=@"scaled";
        configuration[@"PassthroughOpenGLEnabled"]=@NO;
    }
    if(VIMGuestUsesOpenGLDesktop(guest)) {
        configuration[@"LegacyDisplayAdapter"]=@"vmware";
        configuration[@"PassthroughOpenGLEnabled"]=@YES;
    }
    if(!Save(configuration,[stage URLByAppendingPathComponent:@"Machine.plist"],error)||
       !Save(@{@"Phase":@"awaiting-os-install",@"Identifier":identifier},[stage URLByAppendingPathComponent:@"State/Install.plist"],error)||
       !PublishPreparedPackage(stage,destination,error))return nil;
    return [self loadURL:destination error:error];
}
+ (instancetype)recoverHostInstallJob:(NSURL *)job library:(NSURL *)library guest:(NSString *)guest
    name:(NSString *)name cores:(NSUInteger)cores memoryMiB:(NSUInteger)memory error:(NSError **)error {
    if(error)*error=nil;
    NSURL *machines=[VIMLibraryLocation machinesURLForLibrary:library].URLByResolvingSymlinksInPath;
    NSString *prefix=@".host-install-",*folder=job.lastPathComponent;
    NSUUID *identifier=[folder hasPrefix:prefix]?[[NSUUID alloc] initWithUUIDString:[folder substringFromIndex:prefix.length]]:nil;
    if(!job.isFileURL||!library.isFileURL||!identifier||
       ![job.URLByDeletingLastPathComponent.URLByResolvingSymlinksInPath.path isEqual:machines.path]||
       !Supported(guest)||!NameValid(name)||cores<1||cores>64||memory<1024||memory>1048576) {
        Fail(error,VIMLocalized(@"vimmachine.the-saved-installation-job-or-hardware-settings-are-invalid", @"The saved installation job or hardware settings are invalid."));return nil;
    }
    struct stat info;
    if(lstat(job.fileSystemRepresentation,&info)) {
        if(errno!=ENOENT)Fail(error,VIMLocalized(@"vimmachine.the-previous-installation-could-not-be-checked-its-files", @"The previous installation could not be checked. Its files were kept."));
        return nil;
    }
    if(!S_ISDIR(info.st_mode)){Fail(error,VIMLocalized(@"vimmachine.the-saved-installation-folder-is-unavailable", @"The saved installation folder is unavailable."));return nil;}
    int owner=open([job URLByAppendingPathComponent:@".Worker.lock"].fileSystemRepresentation,
        O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    if(owner<0||fstat(owner,&info)||!S_ISREG(info.st_mode)||info.st_nlink!=1||flock(owner,LOCK_EX|LOCK_NB)) {
        if(owner>=0)close(owner);
        Fail(error,VIMLocalized(@"viminstallerassembly.installation-is-still-finishing-in-the-background-try-again", @"Installation is still finishing in the background. Try again when it has finished."));return nil;
    }
    @try {
        if(![VIMInstallerAssembly recoverHostInstallInDirectory:job error:error])return nil;
        NSError *failure=nil;
        VIMMachine *machine=[self publishHostInstallJob:job library:library guest:guest name:name
            cores:cores memoryMiB:memory error:&failure];
        // Only absence is a normal fresh/retry route. A corrupt candidate,
        // busy publication or live worker must never become a second install.
        if(error&&!(failure.code==ENOENT&&[failure.domain isEqual:@"VirtualIntelMac.Machine"]))
            *error=failure;
        return machine;
    } @finally {close(owner);}
}
+ (instancetype)publishHostInstallJob:(NSURL *)job library:(NSURL *)library guest:(NSString *)guest
    name:(NSString *)name cores:(NSUInteger)cores memoryMiB:(NSUInteger)memory error:(NSError **)error {
    if(!Supported(guest)||!NameValid(name)||cores<1||cores>64||memory<1024||memory>1048576||!job.isFileURL||!library.isFileURL) {
        Fail(error,VIMLocalized(@"vimmachine.the-prepared-mac-s-name-guest-version-or-hardware", @"The prepared Mac’s name, guest version, or hardware settings are invalid."));return nil;
    }
    library=[VIMLibraryLocation machinesURLForLibrary:library].URLByResolvingSymlinksInPath;
    NSURL *parent=job.URLByDeletingLastPathComponent.URLByResolvingSymlinksInPath;
    NSString *prefix=@".host-install-",*folder=job.lastPathComponent;
    NSUUID *uuid=[folder hasPrefix:prefix]?[[NSUUID alloc] initWithUUIDString:[folder substringFromIndex:prefix.length]]:nil;
    if(!uuid||![parent.path isEqual:library.path]||!RegularDirectory(job)) {
        Fail(error,VIMLocalized(@"vimmachine.the-prepared-mac-isn-t-in-this-library-s", @"The prepared Mac isn’t in this library’s private installation folder."));return nil;
    }
    job=[library URLByAppendingPathComponent:folder isDirectory:YES];
    int fd=open([job URLByAppendingPathComponent:@".Publish.lock"].fileSystemRepresentation,O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat lock;
    if(fd<0||fstat(fd,&lock)||!S_ISREG(lock.st_mode)||lock.st_nlink!=1||flock(fd,LOCK_EX|LOCK_NB)) {
        if(fd>=0)close(fd);Fail(error,VIMLocalized(@"vimmachine.this-mac-is-already-being-saved-wait-for-it", @"This Mac is already being saved. Wait for it to finish."));return nil;
    }
    @try {
        NSFileManager *fm=NSFileManager.defaultManager;
        NSURL *stage=[job URLByAppendingPathComponent:@"Prepared.vintelmac" isDirectory:YES];
        if(!RegularDirectory(stage)) {
            // Publication may have finished just before the UI could save
            // the result. The receipt follows the Mac even after a rename.
            for(NSURL *url in [fm contentsOfDirectoryAtURL:library includingPropertiesForKeys:nil
                options:NSDirectoryEnumerationSkipsHiddenFiles error:nil]) {
                if(![url.pathExtension isEqual:@"vintelmac"]||!RegularDirectory(url))continue;
                NSDictionary *receipt=[NSDictionary dictionaryWithContentsOfURL:[url URLByAppendingPathComponent:@"State/HostAssembly.plist"]];
                if(![receipt[@"CreationJobIdentifier"] isEqual:uuid.UUIDString])continue;
                VIMMachine *published=[self loadURL:url error:error];
                if(published&&[published.guest isEqual:guest]&&[published.configuration[@"Identifier"] isEqual:receipt[@"MachineIdentifier"]])return published;
                break;
            }
            if(error)*error=[NSError errorWithDomain:@"VirtualIntelMac.Machine" code:ENOENT
                userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"vimmachine.no-complete-prepared-mac-was-found-try-preparing-it", @"No complete prepared Mac was found. Try preparing it again.")}];
            return nil;
        }
        VIMMachine *candidate=[self loadURL:stage error:error];if(!candidate)return nil;
        NSDictionary *config=candidate.configuration;
        NSURL *state=[stage URLByAppendingPathComponent:@"State" isDirectory:YES];
        NSURL *receiptURL=[state URLByAppendingPathComponent:@"HostAssembly.plist"];
        NSDictionary *receipt=[NSDictionary dictionaryWithContentsOfURL:receiptURL];
        NSDictionary *target=[NSDictionary dictionaryWithContentsOfURL:[state URLByAppendingPathComponent:@"InstallationTarget.plist"]];
        NSString *volume=receipt[@"VolumeUUID"],*build=receipt[@"ProductBuildVersion"];
        BOOL assistant=VIMIsAssistantGuest(guest);
        NSString *filesystem=(assistant||[@[@"highsierra",@"mojave",@"catalina"] containsObject:guest])?@"APFS":@"HFS+";
        BOOL assistantReady=!assistant||AssistantHostGraphicsStaged(receipt,guest);
        if(![candidate.guest isEqual:guest]||![config[@"InstallState"] isEqual:@"installed"]||config[@"InstallerMedia"]||
           config[@"OpticalMedia"]||[config[@"AdditionalMedia"] count]||!assistantReady||
           ![receipt[@"FormatVersion"] isEqual:@1]||![receipt[@"Phase"] isEqual:@"awaiting-first-boot"]||
           ![receipt[@"MachineIdentifier"] isEqual:config[@"Identifier"]]||![receipt[@"Guest"] isEqual:guest]||
           ![build isKindOfClass:NSString.class]||!build.length||![volume isKindOfClass:NSString.class]||
           ![[NSUUID alloc] initWithUUIDString:volume]||![target[@"VolumeUUID"] isEqual:volume]||
           ![target[@"FormatVersion"] isEqual:@1]||![target[@"Filesystem"] isEqual:filesystem]||
           [fm fileExistsAtPath:[state URLByAppendingPathComponent:@"session.log"].path]||
           ![config[@"Disk"] isEqual:@"Disks/System.qcow2"]||
           !StandaloneHostDisk([stage URLByAppendingPathComponent:config[@"Disk"]],candidate.diskCapacityBytes)) {
            Fail(error,VIMLocalized(@"vimmachine.the-prepared-disk-installed-system-or-first-boot-state", @"The prepared disk, installed system, or first-boot state could not be verified."));return nil;
        }
        if(receipt[@"CreationJobIdentifier"]&&![receipt[@"CreationJobIdentifier"] isEqual:uuid.UUIDString]) {
            Fail(error,VIMLocalized(@"vimmachine.the-prepared-mac-belongs-to-a-different-installation-job", @"The prepared Mac belongs to a different installation job."));return nil;
        }
        NSURL *destination=NewPackageURL(library,name);
        NSMutableDictionary *settings=[config mutableCopy];
        [settings removeObjectsForKeys:@[@"Name",@"SSHPort",@"FileSharingPort"]];
        settings[@"CPUCount"]=@(cores);settings[@"MemoryMiB"]=@(memory);
        NSDictionary *final=VIMNetworkConfigurationWithDefaults(settings,library,destination);
        if(!final||!SettingsValid(final)){Fail(error,VIMLocalized(@"vimmachine.local-connection-ports-could-not-be-reserved-for-this", @"Local connection ports could not be reserved for this Mac."));return nil;}
        NSMutableDictionary *publishedReceipt=[receipt mutableCopy];publishedReceipt[@"CreationJobIdentifier"]=uuid.UUIDString;
        if(!Save(final,[stage URLByAppendingPathComponent:@"Machine.plist"],error)||
           !Save(publishedReceipt,receiptURL,error)||!PublishPreparedPackage(stage,destination,error))return nil;
        return [self loadURL:destination error:error];
    } @finally {close(fd);}
}
@end
