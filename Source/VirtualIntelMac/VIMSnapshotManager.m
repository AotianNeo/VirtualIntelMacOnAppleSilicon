#import "VIMSnapshotManager.h"
#import "VIMLocalization.h"
#import "VIMHostSupport.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

@implementation VIMSnapshot
- (instancetype)init {
    if((self=[super init])) {
        self.identifier=@"";self.parentIdentifier=@"";self.name=@"";self.notes=@"";
        self.createdAt=[NSDate date];self.tag=@"";self.nvramFile=@"";self.tpmFile=@"";
        self.children=[NSMutableArray array];
    }
    return self;
}
@end

static NSMutableSet<NSString *> *VIMActiveSnapshotPackages(void) {
    static NSMutableSet<NSString *> *set;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ set=[NSMutableSet set]; });
    return set;
}

static NSError *VIMSnapshotError(NSString *message) {
    return [NSError errorWithDomain:@"VirtualIntelMac.Snapshots" code:1 userInfo:@{NSLocalizedDescriptionKey:message}];
}

static NSError *VIMSnapshotPOSIXError(int err) {
    return [NSError errorWithDomain:NSPOSIXErrorDomain code:err userInfo:nil];
}

static NSURL * _Nullable VIMResolveSnapshotArtifactURL(NSURL *package, NSString *relPath) {
    if(!relPath.length||relPath.isAbsolutePath||[[relPath pathComponents] containsObject:@".."])return nil;
    NSURL *base=package.URLByStandardizingPath;
    NSURL *resolved=[[base URLByAppendingPathComponent:relPath] URLByStandardizingPath];
    NSString *prefix=[base.path stringByAppendingString:@"/"];
    return [resolved.path hasPrefix:prefix]?resolved:nil;
}

static BOOL VIMEnsureDirectoryWithMode(NSURL *dirURL, mode_t mode, NSError **error) {
    NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm createDirectoryAtURL:dirURL withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@(mode)} error:error]) {
        return NO;
    }
    struct stat st;
    if(lstat(dirURL.fileSystemRepresentation,&st)!=0) {
        if(error)*error=VIMSnapshotPOSIXError(errno);
        return NO;
    }
    if(!S_ISDIR(st.st_mode)) {
        if(error)*error=VIMSnapshotPOSIXError(ENOTDIR);
        return NO;
    }
    if(chmod(dirURL.fileSystemRepresentation,mode)!=0) {
        if(error)*error=VIMSnapshotPOSIXError(errno);
        return NO;
    }
    return YES;
}

static BOOL VIMAtomicCopyRegularFile(NSURL *srcURL, NSURL *dstURL, mode_t fileMode, NSError **error) {
    int srcFD=open(srcURL.fileSystemRepresentation, O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(srcFD<0) {
        if(error)*error=VIMSnapshotPOSIXError(errno);
        return NO;
    }
    struct stat srcStat;
    if(fstat(srcFD,&srcStat)!=0) {
        int saved=errno;
        close(srcFD);
        if(error)*error=VIMSnapshotPOSIXError(saved);
        return NO;
    }
    if(!S_ISREG(srcStat.st_mode)) {
        close(srcFD);
        if(error)*error=VIMSnapshotPOSIXError(EINVAL);
        return NO;
    }
    NSURL *parentDir=dstURL.URLByDeletingLastPathComponent;
    NSString *tmpName=[NSString stringWithFormat:@".%@.%@.tmp",dstURL.lastPathComponent,NSUUID.UUID.UUIDString];
    NSURL *tmpURL=[parentDir URLByAppendingPathComponent:tmpName];
    int dstFD=open(tmpURL.fileSystemRepresentation, O_CREAT|O_WRONLY|O_EXCL|O_NOFOLLOW|O_CLOEXEC, fileMode);
    if(dstFD<0) {
        int saved=errno;
        close(srcFD);
        if(error)*error=VIMSnapshotPOSIXError(saved);
        return NO;
    }
    if(fchmod(dstFD,fileMode)!=0) {
        int saved=errno;
        close(dstFD);close(srcFD);
        unlink(tmpURL.fileSystemRepresentation);
        if(error)*error=VIMSnapshotPOSIXError(saved);
        return NO;
    }
    uint8_t buf[65536];
    for(;;) {
        ssize_t nread=read(srcFD,buf,sizeof(buf));
        if(nread<0) {
            if(errno==EINTR)continue;
            int saved=errno;
            close(dstFD);close(srcFD);
            unlink(tmpURL.fileSystemRepresentation);
            if(error)*error=VIMSnapshotPOSIXError(saved);
            return NO;
        }
        if(nread==0)break;
        ssize_t off=0;
        while(off<nread) {
            ssize_t nw=write(dstFD,buf+off,(size_t)(nread-off));
            if(nw<0) {
                if(errno==EINTR)continue;
                int saved=errno;
                close(dstFD);close(srcFD);
                unlink(tmpURL.fileSystemRepresentation);
                if(error)*error=VIMSnapshotPOSIXError(saved);
                return NO;
            }
            off+=nw;
        }
    }
    if(fsync(dstFD)!=0) {
        int saved=errno;
        close(dstFD);close(srcFD);
        unlink(tmpURL.fileSystemRepresentation);
        if(error)*error=VIMSnapshotPOSIXError(saved);
        return NO;
    }
    close(srcFD);
    if(close(dstFD)!=0) {
        int saved=errno;
        unlink(tmpURL.fileSystemRepresentation);
        if(error)*error=VIMSnapshotPOSIXError(saved);
        return NO;
    }
    if(rename(tmpURL.fileSystemRepresentation,dstURL.fileSystemRepresentation)!=0) {
        int saved=errno;
        unlink(tmpURL.fileSystemRepresentation);
        if(error)*error=VIMSnapshotPOSIXError(saved);
        return NO;
    }
    return YES;
}

static BOOL VIMUnlinkIfPresent(NSURL *url, NSError **error) {
    if(unlink(url.fileSystemRepresentation)!=0 && errno!=ENOENT && errno!=ENOTDIR) {
        if(error)*error=VIMSnapshotPOSIXError(errno);
        return NO;
    }
    return YES;
}

static NSURL *VIMSnapshotsPlistURL(NSURL *package) {
    return [package URLByAppendingPathComponent:@"State/Snapshots.plist"];
}

static NSURL *VIMSnapshotsDirectoryURL(NSURL *package) {
    return [package URLByAppendingPathComponent:@"State/Snapshots" isDirectory:YES];
}

static BOOL VIMWriteSnapshotPlist(NSDictionary *dict, NSURL *url, NSError **error) {
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:dict format:NSPropertyListXMLFormat_v1_0 options:0 error:error];
    return data && [data writeToURL:url options:NSDataWritingAtomic error:error];
}

static int VIMAcquireFileLock(NSURL *url) {
    int fd=open(url.fileSystemRepresentation, O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0600);
    struct stat info;
    if(fd<0 || fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_nlink!=1 || flock(fd, LOCK_EX|LOCK_NB)) {
        if(fd>=0)close(fd);
        return -1;
    }
    return fd;
}

static BOOL VIMRunQemuImg(NSURL *qemuImage, NSArray<NSString *> *arguments, NSError **error) {
    NSTask *task=[NSTask new];
    task.executableURL=qemuImage;
    task.arguments=arguments;
    NSPipe *errPipe=[NSPipe pipe];
    task.standardError=errPipe;
    task.standardOutput=[NSFileHandle fileHandleWithNullDevice];
    task.standardInput=[NSFileHandle fileHandleWithNullDevice];
    NSError *launchError=nil;
    if(![task launchAndReturnError:&launchError]) {
        if(error)*error=launchError?:VIMSnapshotError(VIMLocalized(@"snapshots.could-not-start-disk-tool", @"Could not start the disk snapshot tool."));
        return NO;
    }
    NSData *errData=[errPipe.fileHandleForReading readDataToEndOfFile];
    [task waitUntilExit];
    if(task.terminationStatus!=0) {
        NSString *detail=[[[NSString alloc] initWithData:errData encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if(error)*error=VIMSnapshotError(detail.length?detail:VIMLocalized(@"snapshots.disk-snapshot-command-failed", @"The disk snapshot operation failed."));
        return NO;
    }
    return YES;
}

@implementation VIMSnapshotManager

+ (NSURL *)defaultQemuImageURL {
    NSURL *image=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/bin/qemu-img"];
    if([NSFileManager.defaultManager isExecutableFileAtPath:image.path])return image;
    NSString *root=VIMDevelopmentSourceRoot();
    if(root.length) {
        NSString *runtime=[NSDictionary dictionaryWithContentsOfFile:[root stringByAppendingPathComponent:@"Build/RuntimeLocation.plist"]][@"Directory"];
        if(runtime.length)image=[[NSURL fileURLWithPath:runtime] URLByAppendingPathComponent:@"qemu-img"];
        else image=[[NSURL fileURLWithPath:root] URLByAppendingPathComponent:@"Build/QEMU-arm64/qemu-img"];
    }
    return [NSFileManager.defaultManager isExecutableFileAtPath:image.path]?image:nil;
}

+ (BOOL)hasActiveOperation {
    @synchronized(VIMActiveSnapshotPackages()) {
        return VIMActiveSnapshotPackages().count>0;
    }
}

+ (BOOL)isBusyForPackage:(NSURL *)package {
    NSString *path=package.URLByResolvingSymlinksInPath.path;
    @synchronized(VIMActiveSnapshotPackages()) {
        return [VIMActiveSnapshotPackages() containsObject:path];
    }
}

+ (NSArray<VIMSnapshot *> *)snapshotsForMachineURL:(NSURL *)package currentIdentifier:(NSString **)currentIdentifier {
    NSDictionary *doc=[NSDictionary dictionaryWithContentsOfURL:VIMSnapshotsPlistURL(package)];
    NSString *current=[doc[@"CurrentSnapshotIdentifier"] isKindOfClass:NSString.class]?doc[@"CurrentSnapshotIdentifier"]:@"";
    if(currentIdentifier)*currentIdentifier=current;
    NSArray *entries=[doc[@"Snapshots"] isKindOfClass:NSArray.class]?doc[@"Snapshots"]:@[];
    NSMutableArray<VIMSnapshot *> *list=[NSMutableArray arrayWithCapacity:entries.count];
    for(id raw in entries) {
        if(![raw isKindOfClass:NSDictionary.class])continue;
        NSDictionary *entry=(NSDictionary *)raw;
        NSString *ident=entry[@"Identifier"],*tag=entry[@"Tag"],*name=entry[@"Name"];
        if(![ident isKindOfClass:NSString.class]||!ident.length||![tag isKindOfClass:NSString.class]||!tag.length)continue;
        VIMSnapshot *snap=[VIMSnapshot new];
        snap.identifier=ident;
        snap.parentIdentifier=[entry[@"ParentIdentifier"] isKindOfClass:NSString.class]?entry[@"ParentIdentifier"]:@"";
        snap.name=[name isKindOfClass:NSString.class]&&name.length?name:tag;
        snap.notes=[entry[@"Notes"] isKindOfClass:NSString.class]?entry[@"Notes"]:@"";
        snap.createdAt=[entry[@"CreatedAt"] isKindOfClass:NSDate.class]?entry[@"CreatedAt"]:[NSDate dateWithTimeIntervalSince1970:0];
        snap.tag=tag;
        snap.nvramFile=[entry[@"NVRAMFile"] isKindOfClass:NSString.class]?entry[@"NVRAMFile"]:@"";
        snap.tpmFile=[entry[@"TPMFile"] isKindOfClass:NSString.class]?entry[@"TPMFile"]:@"";
        snap.isCurrent=current.length&&[ident isEqual:current];
        [list addObject:snap];
    }
    return list;
}

+ (NSArray<VIMSnapshot *> *)treeForMachineURL:(NSURL *)package currentIdentifier:(NSString **)currentIdentifier {
    NSArray<VIMSnapshot *> *flat=[self snapshotsForMachineURL:package currentIdentifier:currentIdentifier];
    NSMutableDictionary<NSString *,VIMSnapshot *> *byID=[NSMutableDictionary dictionaryWithCapacity:flat.count];
    for(VIMSnapshot *snap in flat)byID[snap.identifier]=snap;
    NSMutableArray<VIMSnapshot *> *roots=[NSMutableArray array];
    for(VIMSnapshot *snap in flat) {
        VIMSnapshot *parent=snap.parentIdentifier.length?byID[snap.parentIdentifier]:nil;
        if(parent && parent!=snap)[parent.children addObject:snap];
        else [roots addObject:snap];
    }
    return roots;
}

+ (void)runLockedOperationForMachine:(VIMMachine *)machine block:(void (^)(NSURL *package, NSURL *diskURL, NSURL *nvramURL, void (^finish)(id _Nullable result, NSError * _Nullable error)))work completion:(void (^)(id _Nullable result, NSError * _Nullable error))completion {
    NSURL *package=machine.URL.URLByResolvingSymlinksInPath;
    NSString *key=package.path;
    @synchronized(VIMActiveSnapshotPackages()) {
        if([VIMActiveSnapshotPackages() containsObject:key]) {
            dispatch_async(dispatch_get_main_queue(),^{completion(nil,VIMSnapshotError(VIMLocalized(@"snapshots.operation-in-progress", @"A snapshot operation is already in progress for this virtual machine.")));});
            return;
        }
        [VIMActiveSnapshotPackages() addObject:key];
    }
    NSString *diskRel=machine.configuration[@"Disk"]?:@"Disks/System.qcow2";
    NSString *nvramRel=machine.configuration[@"NVRAM"];
    if(![nvramRel isKindOfClass:NSString.class]||!nvramRel.length) {
        nvramRel=machine.windowsGuest?@"State/OVMF_VARS.fd":@"Firmware/NVRAM.fd";
    }
    NSURL *diskURL=[package URLByAppendingPathComponent:diskRel];
    NSURL *nvramURL=[package URLByAppendingPathComponent:nvramRel];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        int sessionLock=VIMAcquireFileLock([package URLByAppendingPathComponent:@"State/Session.lock"]);
        if(sessionLock<0) {
            @synchronized(VIMActiveSnapshotPackages()){[VIMActiveSnapshotPackages() removeObject:key];}
            dispatch_async(dispatch_get_main_queue(),^{completion(nil,VIMSnapshotError(VIMLocalized(@"snapshots.shut-down-before-snapshots", @"Shut down this virtual machine before taking, restoring, or deleting snapshots.")));});
            return;
        }
        int configLock=VIMAcquireFileLock([package URLByAppendingPathComponent:@"State/Configuration.lock"]);
        if(configLock<0) {
            close(sessionLock);
            @synchronized(VIMActiveSnapshotPackages()){[VIMActiveSnapshotPackages() removeObject:key];}
            dispatch_async(dispatch_get_main_queue(),^{completion(nil,VIMSnapshotError(VIMLocalized(@"ui.this-mac-s-settings-are-being-saved-please-try-again", @"This virtual machine’s settings are being saved. Please try again.")));});
            return;
        }
        void (^finish)(id, NSError *)=^(id result, NSError *error){
            close(configLock);close(sessionLock);
            @synchronized(VIMActiveSnapshotPackages()){[VIMActiveSnapshotPackages() removeObject:key];}
            dispatch_async(dispatch_get_main_queue(),^{
                [NSNotificationCenter.defaultCenter postNotificationName:@"VIMSnapshotsChanged" object:package];
                completion(result,error);
            });
        };
        work(package,diskURL,nvramURL,finish);
    });
}

+ (void)createSnapshotForMachine:(VIMMachine *)machine name:(NSString *)name notes:(NSString *)notes qemuImage:(NSURL *)qemuImage completion:(void (^)(VIMSnapshot *, NSError *))completion {
    NSString *trimmedName=[name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *trimmedNotes=[notes?:@"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(!trimmedName.length){completion(nil,VIMSnapshotError(VIMLocalized(@"snapshots.enter-a-name", @"Enter a name for the snapshot.")));return;}
    if(!qemuImage){completion(nil,VIMSnapshotError(VIMLocalized(@"snapshots.disk-tool-missing", @"The disk snapshot tool is missing from this build.")));return;}
    [self runLockedOperationForMachine:machine block:^(NSURL *package, NSURL *diskURL, NSURL *nvramURL, void (^finish)(id, NSError *)) {
        NSFileManager *fm=NSFileManager.defaultManager;
        if(![fm fileExistsAtPath:diskURL.path]){finish(nil,VIMSnapshotError(VIMLocalized(@"snapshots.disk-missing", @"This virtual machine’s disk image is missing.")));return;}
        NSString *identifier=NSUUID.UUID.UUIDString;
        NSString *cleanHex=[[identifier stringByReplacingOccurrencesOfString:@"-" withString:@""] lowercaseString];
        NSString *tag=[@"vim-" stringByAppendingString:[cleanHex substringToIndex:MIN(12,cleanHex.length)]];
        NSError *error=nil;
        if(!VIMRunQemuImg(qemuImage, @[@"snapshot",@"-c",tag,diskURL.path], &error)){finish(nil,error);return;}
        __block NSString *nvramRel=@"";
        __block NSString *tpmRel=@"";
        void (^rollback)(void)=^{
            VIMRunQemuImg(qemuImage, @[@"snapshot",@"-d",tag,diskURL.path], NULL);
            if(nvramRel.length)unlink([package URLByAppendingPathComponent:nvramRel].fileSystemRepresentation);
            if(tpmRel.length)unlink([package URLByAppendingPathComponent:tpmRel].fileSystemRepresentation);
        };
        struct stat nvStat;
        BOOL hasNVRAM=NO;
        if(lstat(nvramURL.fileSystemRepresentation,&nvStat)==0) {
            if(!S_ISREG(nvStat.st_mode)){rollback();finish(nil,VIMSnapshotPOSIXError(EINVAL));return;}
            hasNVRAM=YES;
        } else if(errno!=ENOENT && errno!=ENOTDIR) {
            int saved=errno;rollback();finish(nil,VIMSnapshotPOSIXError(saved));return;
        }
        NSURL *tpmURL=[package URLByAppendingPathComponent:@"State/tpm/tpm2-00.permall"];
        struct stat tpmStat;
        BOOL hasTPM=NO;
        if(lstat(tpmURL.fileSystemRepresentation,&tpmStat)==0) {
            if(!S_ISREG(tpmStat.st_mode)){rollback();finish(nil,VIMSnapshotPOSIXError(EINVAL));return;}
            hasTPM=(tpmStat.st_size>0);
        } else if(errno!=ENOENT && errno!=ENOTDIR) {
            int saved=errno;rollback();finish(nil,VIMSnapshotPOSIXError(saved));return;
        }
        if(hasNVRAM || hasTPM) {
            NSURL *snapDir=VIMSnapshotsDirectoryURL(package);
            if(!VIMEnsureDirectoryWithMode(snapDir, 0700, &error)){rollback();finish(nil,error);return;}
        }
        if(hasNVRAM) {
            nvramRel=[NSString stringWithFormat:@"State/Snapshots/%@-NVRAM.fd",identifier];
            NSURL *nvramCopy=[package URLByAppendingPathComponent:nvramRel];
            if(!VIMAtomicCopyRegularFile(nvramURL, nvramCopy, 0600, &error)) {
                nvramRel=@"";
                rollback();finish(nil,error);return;
            }
        }
        if(hasTPM) {
            tpmRel=[NSString stringWithFormat:@"State/Snapshots/%@-tpm2-00.permall",identifier];
            NSURL *tpmCopy=[package URLByAppendingPathComponent:tpmRel];
            if(!VIMAtomicCopyRegularFile(tpmURL, tpmCopy, 0600, &error)) {
                tpmRel=@"";
                rollback();finish(nil,error);return;
            }
        }
        NSDictionary *existing=[NSDictionary dictionaryWithContentsOfURL:VIMSnapshotsPlistURL(package)];
        NSString *parent=[existing[@"CurrentSnapshotIdentifier"] isKindOfClass:NSString.class]?existing[@"CurrentSnapshotIdentifier"]:@"";
        NSMutableArray *entries=[existing[@"Snapshots"] isKindOfClass:NSArray.class]?[existing[@"Snapshots"] mutableCopy]:[NSMutableArray array];
        NSDate *now=[NSDate date];
        NSDictionary *record=@{
            @"Identifier":identifier,
            @"ParentIdentifier":parent,
            @"Name":trimmedName,
            @"Notes":trimmedNotes,
            @"CreatedAt":now,
            @"Tag":tag,
            @"NVRAMFile":nvramRel,
            @"TPMFile":tpmRel
        };
        [entries addObject:record];
        NSDictionary *updated=@{@"FormatVersion":@1,@"CurrentSnapshotIdentifier":identifier,@"Snapshots":entries};
        if(!VIMWriteSnapshotPlist(updated, VIMSnapshotsPlistURL(package), &error)) {
            rollback();
            finish(nil,error);return;
        }
        VIMSnapshot *snap=[VIMSnapshot new];
        snap.identifier=identifier;snap.parentIdentifier=parent;snap.name=trimmedName;snap.notes=trimmedNotes;
        snap.createdAt=now;snap.tag=tag;snap.nvramFile=nvramRel;snap.tpmFile=tpmRel;snap.isCurrent=YES;
        finish(snap,nil);
    } completion:^(id result, NSError *error) {
        completion((VIMSnapshot *)result, error);
    }];
}

+ (void)restoreSnapshot:(VIMSnapshot *)snapshot forMachine:(VIMMachine *)machine qemuImage:(NSURL *)qemuImage completion:(void (^)(NSError *))completion {
    if(!snapshot.tag.length){completion(VIMSnapshotError(VIMLocalized(@"snapshots.invalid-snapshot", @"This snapshot record is invalid.")));return;}
    if(!qemuImage){completion(VIMSnapshotError(VIMLocalized(@"snapshots.disk-tool-missing", @"The disk snapshot tool is missing from this build.")));return;}
    [self runLockedOperationForMachine:machine block:^(NSURL *package, NSURL *diskURL, NSURL *nvramURL, void (^finish)(id, NSError *)) {
        NSFileManager *fm=NSFileManager.defaultManager;
        NSError *error=nil;
        NSURL *savedNVRAM=nil;
        if(snapshot.nvramFile.length) {
            savedNVRAM=VIMResolveSnapshotArtifactURL(package, snapshot.nvramFile);
            if(!savedNVRAM){finish(nil,VIMSnapshotError(VIMLocalized(@"snapshots.invalid-snapshot", @"This snapshot record is invalid.")));return;}
            struct stat st;
            if(lstat(savedNVRAM.fileSystemRepresentation,&st)!=0){finish(nil,VIMSnapshotPOSIXError(errno));return;}
            if(!S_ISREG(st.st_mode)){finish(nil,VIMSnapshotPOSIXError(EINVAL));return;}
        }
        NSURL *savedTPM=nil;
        if(snapshot.tpmFile.length) {
            savedTPM=VIMResolveSnapshotArtifactURL(package, snapshot.tpmFile);
            if(!savedTPM){finish(nil,VIMSnapshotError(VIMLocalized(@"snapshots.invalid-snapshot", @"This snapshot record is invalid.")));return;}
            struct stat st;
            if(lstat(savedTPM.fileSystemRepresentation,&st)!=0){finish(nil,VIMSnapshotPOSIXError(errno));return;}
            if(!S_ISREG(st.st_mode)||st.st_size<=0){finish(nil,VIMSnapshotPOSIXError(EINVAL));return;}
        }
        if(!VIMRunQemuImg(qemuImage, @[@"snapshot",@"-a",snapshot.tag,diskURL.path], &error)){finish(nil,error);return;}
        if(savedNVRAM) {
            if(![fm createDirectoryAtURL:nvramURL.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:&error]){finish(nil,error);return;}
            if(!VIMAtomicCopyRegularFile(savedNVRAM, nvramURL, 0600, &error)){finish(nil,error);return;}
        }
        NSURL *tpmDir=[package URLByAppendingPathComponent:@"State/tpm" isDirectory:YES];
        NSURL *tpmURL=[tpmDir URLByAppendingPathComponent:@"tpm2-00.permall"];
        NSURL *tpmLockURL=[tpmDir URLByAppendingPathComponent:@".lock"];
        struct stat tpmDirStat;
        BOOL hasTPMDir=NO;
        if(lstat(tpmDir.fileSystemRepresentation,&tpmDirStat)==0) {
            if(!S_ISDIR(tpmDirStat.st_mode)){finish(nil,VIMSnapshotPOSIXError(ENOTDIR));return;}
            hasTPMDir=YES;
        } else if(errno!=ENOENT) {
            finish(nil,VIMSnapshotPOSIXError(errno));return;
        }
        if(hasTPMDir && !VIMUnlinkIfPresent(tpmLockURL, &error)){finish(nil,error);return;}
        if(savedTPM) {
            if(!VIMEnsureDirectoryWithMode(tpmDir, 0700, &error)){finish(nil,error);return;}
            if(!VIMAtomicCopyRegularFile(savedTPM, tpmURL, 0600, &error)){finish(nil,error);return;}
        } else if(hasTPMDir) {
            // Rolling back to a pre-TPM snapshot removes post-snapshot TPM state so disk & TPM never desync.
            if(!VIMUnlinkIfPresent(tpmURL, &error)){finish(nil,error);return;}
        }
        NSMutableDictionary *doc=[[NSDictionary dictionaryWithContentsOfURL:VIMSnapshotsPlistURL(package)] mutableCopy]?:[NSMutableDictionary dictionary];
        doc[@"FormatVersion"]=@1;
        doc[@"CurrentSnapshotIdentifier"]=snapshot.identifier;
        if(!VIMWriteSnapshotPlist(doc, VIMSnapshotsPlistURL(package), &error)){finish(nil,error);return;}
        finish(@YES,nil);
    } completion:^(id result, NSError *error) {
        completion(error);
    }];
}

+ (void)deleteSnapshot:(VIMSnapshot *)snapshot forMachine:(VIMMachine *)machine qemuImage:(NSURL *)qemuImage completion:(void (^)(NSError *))completion {
    if(!snapshot.tag.length){completion(VIMSnapshotError(VIMLocalized(@"snapshots.invalid-snapshot", @"This snapshot record is invalid.")));return;}
    if(!qemuImage){completion(VIMSnapshotError(VIMLocalized(@"snapshots.disk-tool-missing", @"The disk snapshot tool is missing from this build.")));return;}
    [self runLockedOperationForMachine:machine block:^(NSURL *package, NSURL *diskURL, NSURL *nvramURL, void (^finish)(id, NSError *)) {
        (void)nvramURL;
        NSFileManager *fm=NSFileManager.defaultManager;
        NSError *error=nil;
        if([fm fileExistsAtPath:diskURL.path]) {
            if(!VIMRunQemuImg(qemuImage, @[@"snapshot",@"-d",snapshot.tag,diskURL.path], &error)) {
                // If the tag is already gone from the qcow2 header, still clean up metadata.
                if(![error.localizedDescription localizedCaseInsensitiveContainsString:@"does not exist"] &&
                   ![error.localizedDescription localizedCaseInsensitiveContainsString:@"not found"]) {
                    finish(nil,error);return;
                }
            }
        }
        if(snapshot.nvramFile.length) {
            NSURL *nvramArtifact=VIMResolveSnapshotArtifactURL(package, snapshot.nvramFile);
            if(nvramArtifact)VIMUnlinkIfPresent(nvramArtifact, NULL);
        }
        if(snapshot.tpmFile.length) {
            NSURL *tpmArtifact=VIMResolveSnapshotArtifactURL(package, snapshot.tpmFile);
            if(tpmArtifact)VIMUnlinkIfPresent(tpmArtifact, NULL);
        }
        NSDictionary *existing=[NSDictionary dictionaryWithContentsOfURL:VIMSnapshotsPlistURL(package)];
        NSArray *entries=[existing[@"Snapshots"] isKindOfClass:NSArray.class]?existing[@"Snapshots"]:@[];
        NSString *parentOfDeleted=@"";
        for(NSDictionary *entry in entries) {
            if([entry[@"Identifier"] isEqual:snapshot.identifier]) {
                parentOfDeleted=[entry[@"ParentIdentifier"] isKindOfClass:NSString.class]?entry[@"ParentIdentifier"]:@"";
                break;
            }
        }
        NSMutableArray *updatedEntries=[NSMutableArray array];
        for(NSDictionary *entry in entries) {
            if([entry[@"Identifier"] isEqual:snapshot.identifier])continue;
            if([entry[@"ParentIdentifier"] isEqual:snapshot.identifier]) {
                NSMutableDictionary *reparented=[entry mutableCopy];
                reparented[@"ParentIdentifier"]=parentOfDeleted;
                [updatedEntries addObject:reparented];
            } else [updatedEntries addObject:entry];
        }
        NSString *current=[existing[@"CurrentSnapshotIdentifier"] isKindOfClass:NSString.class]?existing[@"CurrentSnapshotIdentifier"]:@"";
        if([current isEqual:snapshot.identifier])current=parentOfDeleted;
        NSDictionary *updated=@{@"FormatVersion":@1,@"CurrentSnapshotIdentifier":current,@"Snapshots":updatedEntries};
        if(!VIMWriteSnapshotPlist(updated, VIMSnapshotsPlistURL(package), &error)){finish(nil,error);return;}
        finish(@YES,nil);
    } completion:^(id result, NSError *error) {
        completion(error);
    }];
}

+ (BOOL)updateSnapshotIdentifier:(NSString *)identifier name:(NSString *)name notes:(NSString *)notes forMachine:(VIMMachine *)machine error:(NSError **)error {
    NSString *trimmedName=[name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *trimmedNotes=[notes?:@"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(!trimmedName.length){if(error)*error=VIMSnapshotError(VIMLocalized(@"snapshots.enter-a-name", @"Enter a name for the snapshot."));return NO;}
    NSURL *package=machine.URL.URLByResolvingSymlinksInPath;
    int lock=VIMAcquireFileLock([package URLByAppendingPathComponent:@"State/Configuration.lock"]);
    if(lock<0){if(error)*error=VIMSnapshotError(VIMLocalized(@"ui.this-mac-s-settings-are-being-saved-please-try-again", @"This virtual machine’s settings are being saved. Please try again."));return NO;}
    NSDictionary *existing=[NSDictionary dictionaryWithContentsOfURL:VIMSnapshotsPlistURL(package)];
    NSArray *entries=[existing[@"Snapshots"] isKindOfClass:NSArray.class]?existing[@"Snapshots"]:@[];
    NSMutableArray *updatedEntries=[NSMutableArray arrayWithCapacity:entries.count];
    BOOL found=NO;
    for(NSDictionary *entry in entries) {
        if([entry[@"Identifier"] isEqual:identifier]) {
            NSMutableDictionary *copy=[entry mutableCopy];
            copy[@"Name"]=trimmedName;copy[@"Notes"]=trimmedNotes;
            [updatedEntries addObject:copy];found=YES;
        } else [updatedEntries addObject:entry];
    }
    BOOL ok=NO;
    if(found) {
        NSMutableDictionary *doc=[existing mutableCopy];doc[@"Snapshots"]=updatedEntries;
        ok=VIMWriteSnapshotPlist(doc, VIMSnapshotsPlistURL(package), error);
    } else if(error)*error=VIMSnapshotError(VIMLocalized(@"snapshots.invalid-snapshot", @"This snapshot record is invalid."));
    close(lock);
    if(ok)[NSNotificationCenter.defaultCenter postNotificationName:@"VIMSnapshotsChanged" object:package];
    return ok;
}

@end
