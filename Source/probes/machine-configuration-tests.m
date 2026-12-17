#import <Foundation/Foundation.h>
#import "VIMMachine.h"
#import "VIMCPUBackend.h"
#import "VIMGuestFamilies.h"
#import "VIMWindowsTools.h"
#import "VIMInstallerAssembly.h"
#import "VIMNetworkDefaults.h"
#import "VIMAutomaticSetup.h"
#import "windows-sharing-fixture.h"
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>

static NSURL *Fixture(NSURL *root,NSString *name) {
    NSString *identifier=NSUUID.UUID.UUIDString;
    NSURL *URL=[root URLByAppendingPathComponent:[identifier stringByAppendingString:@".vintelmac"]];
    NSFileManager *fm=NSFileManager.defaultManager;
    for(NSString *dir in @[@"Disks",@"Firmware",@"State"])[fm createDirectoryAtURL:[URL URLByAppendingPathComponent:dir] withIntermediateDirectories:YES attributes:nil error:nil];
    for(NSString *file in @[@"Disks/System.qcow2",@"Firmware/NVRAM.fd"])[@"fixture" writeToURL:[URL URLByAppendingPathComponent:file] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@{@"FormatVersion":@1,@"Identifier":identifier,@"Name":name,@"Guest":@"mojave",@"CPUCount":@4,@"MemoryMiB":@4096,
      @"Disk":@"Disks/System.qcow2",@"NVRAM":@"Firmware/NVRAM.fd",@"Firmware":@"Firmware/CODE.fd",@"BootMedia":@"Firmware/EFI.img",@"FirmwareSource":@"application"}
        writeToURL:[URL URLByAppendingPathComponent:@"Machine.plist"] atomically:YES];return URL;
}
#import "machine-validation-tests.h"
#import "machine-lifecycle-tests.h"
#import "machine-collection-tests.h"

static void CheckModernSetupProfiles(NSURL *root) {
    for(NSString *guest in @[@"mojave",@"catalina",@"bigsur"]){
        NSCAssert([VIMAutomaticSetup supportsGuest:guest],@"Modern creation controls are supported");
        NSURL *URL=Fixture(root,@"Automatic Setup");
        NSMutableDictionary *config=[[NSDictionary dictionaryWithContentsOfURL:[URL URLByAppendingPathComponent:@"Machine.plist"]] mutableCopy];
        config[@"Guest"]=guest;config[@"InstallState"]=@"installing";config[@"InstallerMedia"]=@"Installation/Installer.iso";
        [NSFileManager.defaultManager createDirectoryAtURL:[URL URLByAppendingPathComponent:@"Installation"] withIntermediateDirectories:YES attributes:nil error:nil];
        [@"fixture" writeToURL:[URL URLByAppendingPathComponent:@"Installation/Installer.iso"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [config writeToURL:[URL URLByAppendingPathComponent:@"Machine.plist"] atomically:YES];
        NSString *volume=NSUUID.UUID.UUIDString;
        [@{@"FormatVersion":@1,@"VolumeUUID":volume,@"Filesystem":@"HFS+"} writeToURL:[URL URLByAppendingPathComponent:@"State/InstallationTarget.plist"] atomically:YES];
        NSError *error=nil;VIMMachine *machine=[VIMMachine loadURL:URL error:&error];NSCAssert(machine,@"Modern target loads: %@",error);
        NSDictionary *profile=@{@"FormatVersion":@1,@"Enabled":@YES,@"Username":@"newuser",@"FileSharing":@YES,@"RemoteLogin":@YES,@"AutomaticLogin":@YES,@"CredentialIdentifier":NSUUID.UUID.UUIDString};
        NSCAssert([machine saveAutomaticSetup:profile error:&error],@"Native setup policy saves for %@: %@",guest,error);
        NSDictionary *saved=[NSDictionary dictionaryWithContentsOfURL:[URL URLByAppendingPathComponent:@"State/AutomaticSetup.plist"]];
        NSCAssert([saved[@"Guest"] isEqual:guest]&&[saved[@"VolumeUUID"] isEqual:volume]&&!saved[@"Password"],@"New-disk identity, no password on setup media");
    }
    puts("PASS: Mojave Catalina Big Sur native automatic-setup profiles, owned new-disk identity, no password in VM policy");
}
static void CheckUpdateRepairs(NSURL *root) {
    NSFileManager *fm=NSFileManager.defaultManager;
    for(NSString *guest in @[@"mojave",@"catalina",@"bigsur"]) {
        NSURL *URL=Fixture(root,@"Update");
        NSURL *configuration=[URL URLByAppendingPathComponent:@"Machine.plist"];
        NSMutableDictionary *config=[[NSDictionary dictionaryWithContentsOfURL:configuration] mutableCopy];
        config[@"Guest"]=guest;config[@"InstallState"]=@"installed";[config writeToURL:configuration atomically:YES];
        VIMMachine *machine=[VIMMachine loadURL:URL error:nil];NSCAssert(machine,@"Update fixture loads");
        NSString *identity=NSUUID.UUID.UUIDString;
        NSDictionary *prior=@{@"FormatVersion":@1,@"TransactionID":identity,@"Phase":@"graphics-verified",
            @"Preparation":@{@"TransactionID":identity,@"GuestReport":@{@"Guest":guest,@"ProductBuildVersion":@"old-build",@"VolumeUUID":@"same-volume"}},
            @"GuestResult":@{@"TransactionID":identity,@"Phase":@"awaiting-reboot",@"FilesPublished":@YES,@"RebootRequired":@YES,
                @"ProductBuildVersion":@"old-build",@"VolumeUUID":@"same-volume"},
            @"PostBootVerification":@{@"TransactionID":identity,@"VerifiedAfterReboot":@YES,@"MetalCommandVerified":@YES,
                @"ProductBuildVersion":@"old-build",@"VolumeUUID":@"same-volume",@"BootSessionUUID":@"old-boot"}};
        NSDictionary *live=@{@"Guest":guest,@"InstalledSystemCandidate":@YES,@"DesktopRunning":@YES,
            @"LiveRoot":@YES,@"KernelMatchesSystem":@YES,@"ProductBuildVersion":@"new-build",
            @"VolumeUUID":@"same-volume",@"BootSessionUUID":@"new-boot"};
        NSURL *journal=[URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
        NSURL *claims=[URL URLByAppendingPathComponent:@"State/UpdateRepairs"];
        for(NSUInteger test=0;test<16;test++) {
            NSMutableDictionary *state=[prior mutableCopy],*report=[live mutableCopy];
            switch(test) {
                case 0:report[@"ProductBuildVersion"]=@"old-build";break;
                case 1:report[@"VolumeUUID"]=@"different-volume";break;
                case 2:report[@"InstalledSystemCandidate"]=@NO;break;
                case 3:report[@"KernelMatchesSystem"]=@NO;break;
                case 4:report[@"LiveRoot"]=@NO;break;
                case 5:report[@"BootSessionUUID"]=@"old-boot";break;
                case 6:report[@"Guest"]=@"unsupported";break;
                case 7:report[@"ProductBuildVersion"]=@"../../outside";break;
                case 8:[state removeObjectForKey:@"PostBootVerification"];break;
                case 9:state[@"Phase"]=@"publishing";break;
                case 10:state[@"Phase"]=@"outcome-unknown";break;
                case 11:state[@"Phase"]=@"rolled-back";break;
                case 12:{NSMutableDictionary *v=[state[@"PostBootVerification"] mutableCopy];v[@"MetalCommandVerified"]=@NO;state[@"PostBootVerification"]=v;break;}
                case 13:state[@"TransactionID"]=@"not-a-uuid";break;
                case 14:state[@"Preparation"]=@"invalid";break;
                case 15:state[@"GuestResult"]=@{};break;
            }
            [state writeToURL:journal atomically:YES];NSError *error=nil;
            NSCAssert(![machine claimAutomaticUpdateRepairWithGuestReport:report error:&error]&&!error,@"Ineligible update case %lu rejected without a write: %@",test,error);
            NSCAssert(![fm fileExistsAtPath:claims.path],@"No claim for ineligible evidence");
        }
        [prior writeToURL:journal atomically:YES];NSError *error=nil;
        NSCAssert([machine claimAutomaticUpdateRepairWithGuestReport:live error:&error],@"New build on verified same-volume desktop claims repair: %@",error);
        NSDictionary *record=[NSDictionary dictionaryWithContentsOfURL:[claims URLByAppendingPathComponent:@"new-build.plist"]];
        NSCAssert([record[@"GuestReport"] isEqual:live]&&[record[@"PreviousTransactionID"] isEqual:identity]&&[record[@"MachineIdentifier"] isEqual:config[@"Identifier"]],@"Claim retains both sides of the update");
        NSCAssert([[NSDictionary dictionaryWithContentsOfURL:journal] isEqual:prior],@"Claim never archives or rewrites the old transaction");
        VIMMachine *reopened=[VIMMachine loadURL:URL error:nil];error=nil;
        NSCAssert(![reopened claimAutomaticUpdateRepairWithGuestReport:live error:&error]&&!error,@"Relaunch never repeats a claimed attempt: %@",error);
        NSMutableDictionary *missing=[prior mutableCopy];
        missing[@"PreviousPostBootVerification"]=missing[@"PostBootVerification"];
        [missing removeObjectForKey:@"PostBootVerification"];
        missing[@"Phase"]=@"outcome-unknown";missing[@"ReconciliationError"]=@"Old verifier removed by update";
        [missing writeToURL:journal atomically:YES];
        NSCAssert([reopened claimAutomaticUpdateRepairWithGuestReport:live error:&error],@"Recover pre-dispatch read failure of a verified old transaction");
        NSCAssert(![reopened claimAutomaticUpdateRepairWithGuestReport:live error:&error],@"Missing-verifier recovery is durable and runs at most once");
        NSMutableDictionary *newAttempt=[missing mutableCopy];newAttempt[@"TransactionID"]=NSUUID.UUID.UUIDString;
        [newAttempt writeToURL:journal atomically:YES];
        NSCAssert(![reopened claimAutomaticUpdateRepairWithGuestReport:live error:&error],@"An uncertain new write cannot reuse old verification or claim");
        // A failed read-only old-build verification must not erase the proven
        // earlier success needed to repair the newly installed guest build.
        NSMutableDictionary *reconciled=[prior mutableCopy];
        reconciled[@"PreviousPostBootVerification"]=reconciled[@"PostBootVerification"];
        [reconciled removeObjectForKey:@"PostBootVerification"];reconciled[@"Phase"]=@"awaiting-reboot";
        [reconciled writeToURL:journal atomically:YES];
        NSMutableDictionary *next=[live mutableCopy];next[@"ProductBuildVersion"]=@"another-build";next[@"BootSessionUUID"]=@"another-boot";
        NSCAssert([reopened claimAutomaticUpdateRepairWithGuestReport:next error:&error],@"Earlier read-only failure retains valid update evidence: %@",error);
        next[@"ProductBuildVersion"]=@"headless-build";next[@"DesktopRunning"]=@NO;
        NSCAssert([reopened claimAutomaticUpdateRepairWithGuestReport:next error:&error],@"A verified update can repair before WindowServer/Finder becomes usable: %@",error);
        NSCAssert([fm contentsOfDirectoryAtPath:claims.path error:nil].count==3,@"One claim per target build");
        NSURL *display=[URL URLByAppendingPathComponent:@"State/UpdateDisplay.plist"];
        [@{@"FormatVersion":@1,@"Guest":guest,@"PreviousTransactionID":identity,
           @"PreviousBuild":@"old-build",@"VolumeUUID":@"same-volume"} writeToURL:display atomically:YES];
        NSCAssert(machine.requiresInstallerDisplay,@"Software display persists even after updater clears NVRAM");
        NSCAssert(machine.hasPendingGuestUpdate,@"Update keeps the installation activity after updater clears NVRAM");
        NSString *fresh=NSUUID.UUID.UUIDString;
        NSMutableDictionary *repaired=[prior mutableCopy];repaired[@"Phase"]=@"awaiting-reboot";repaired[@"TransactionID"]=fresh;
        repaired[@"Preparation"]=@{@"TransactionID":fresh,@"GuestReport":live};
        repaired[@"GuestResult"]=@{@"TransactionID":fresh,@"Phase":@"awaiting-reboot",@"FilesPublished":@YES,@"RebootRequired":@YES,
            @"ProductBuildVersion":@"new-build",@"VolumeUUID":@"same-volume"};
        [repaired removeObjectForKey:@"PostBootVerification"];[repaired writeToURL:journal atomically:YES];
        NSCAssert(!machine.requiresInstallerDisplay,@"Fresh completed repair returns to PVG for postboot verification");
        NSCAssert(machine.hasPendingGuestUpdate,@"Published graphics still await new-boot verification");
        repaired[@"Phase"]=@"graphics-verified";
        repaired[@"PostBootVerification"]=@{@"TransactionID":fresh,@"VerifiedAfterReboot":@YES,@"MetalCommandVerified":@YES,
            @"ProductBuildVersion":@"new-build",@"VolumeUUID":@"same-volume",@"BootSessionUUID":@"new-boot"};
        [repaired writeToURL:journal atomically:YES];
        NSCAssert(!machine.hasPendingGuestUpdate,@"Verified new-build recovery releases the update activity");
        repaired[@"Phase"]=@"publishing";[repaired writeToURL:journal atomically:YES];
        NSCAssert(machine.requiresInstallerDisplay,@"Interrupted publication never enables PVG");
        NSCAssert(machine.hasPendingGuestUpdate,@"Interrupted publication does not release update activity");
    }
    puts("PASS: minor-update repair claims for Mojave/Catalina/Big Sur, evidence guards, old-journal preservation, relaunch deduplication");
}
static void CheckNativeBigSurDisplay(NSURL *root) {
    NSURL *URL=Fixture(root,@"Native Big Sur");
    NSURL *configuration=[URL URLByAppendingPathComponent:@"Machine.plist"];
    NSMutableDictionary *config=[[NSDictionary dictionaryWithContentsOfURL:configuration] mutableCopy];
    config[@"Guest"]=@"bigsur";config[@"InstallState"]=@"installing";config[@"InstallerMedia"]=@"Installation/Installer.iso";
    [NSFileManager.defaultManager createDirectoryAtURL:[URL URLByAppendingPathComponent:@"Installation"] withIntermediateDirectories:YES attributes:nil error:nil];
    [@"fixture" writeToURL:[URL URLByAppendingPathComponent:@"Installation/Installer.iso"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [config writeToURL:configuration atomically:YES];
    VIMMachine *machine=[VIMMachine loadURL:URL error:nil];NSCAssert(machine,@"Native display fixture loads");
    NSDictionary *report=@{@"Guest":@"bigsur",@"LiveRoot":@YES,@"KernelMatchesSystem":@YES,
        @"InstalledRootPresent":@YES,@"NativePVGAvailable":@YES,@"SetupComplete":@NO,
        @"RecoveryToolsPresent":@NO,@"InstallerMarkers":@[],@"VolumeUUID":NSUUID.UUID.UUIDString,
        @"BootSessionUUID":NSUUID.UUID.UUIDString,@"ProductBuildVersion":@"20G1426"};
    for(NSString *key in @[@"Guest",@"LiveRoot",@"KernelMatchesSystem",@"InstalledRootPresent",@"NativePVGAvailable",@"SetupComplete",@"RecoveryToolsPresent",@"InstallerMarkers",@"VolumeUUID",@"BootSessionUUID"]){
        NSMutableDictionary *wrong=[report mutableCopy];[wrong removeObjectForKey:key];
        NSCAssert(![machine prepareNativeBigSurDisplayWithGuestReport:wrong error:nil],@"Incomplete %@ evidence refused",key);
    }
    NSCAssert(machine.requiresInstallerDisplay,@"New Big Sur starts with installer VGA");
    NSCAssert([machine prepareNativeBigSurDisplayWithGuestReport:report error:nil],@"Installed native PVG admitted before Setup Assistant completes");
    NSCAssert(!machine.requiresInstallerDisplay&&!machine.hasPublishedGuestGraphics,@"Native display does not fabricate graphics setup completion");
    NSCAssert([machine.configuration[@"InstallState"] isEqual:@"installing"]&&machine.configuration[@"InstallerMedia"],@"Native handoff retains installation and media");
    puts("PASS: native Big Sur display handoff before account setup, no fabricated graphics completion or installer cleanup");
}
static void CheckHostAssemblyGraphics(NSURL *root) {
    NSURL *URL=Fixture(root,@"Host Assembly"),*configuration=[URL URLByAppendingPathComponent:@"Machine.plist"];
    NSMutableDictionary *settings=[[NSDictionary dictionaryWithContentsOfURL:configuration] mutableCopy];
    settings[@"InstallState"]=@"installed";[settings writeToURL:configuration atomically:YES];
    NSString *volume=NSUUID.UUID.UUIDString,*boot=NSUUID.UUID.UUIDString,*build=@"18G103";
    [@{@"FormatVersion":@1,@"VolumeUUID":volume,@"Filesystem":@"APFS"}
        writeToURL:[URL URLByAppendingPathComponent:@"State/InstallationTarget.plist"] atomically:YES];
    [@{@"FormatVersion":@1,@"Guest":@"mojave",@"VolumeUUID":volume,@"ProductBuildVersion":build,@"Phase":@"awaiting-first-boot"}
        writeToURL:[URL URLByAppendingPathComponent:@"State/HostAssembly.plist"] atomically:YES];
    VIMMachine *machine=[VIMMachine loadURL:URL error:nil];NSCAssert(machine,@"Host fixture loads");
    NSDictionary *live=@{@"Guest":@"mojave",@"InstalledSystemCandidate":@YES,@"LiveRoot":@YES,@"KernelMatchesSystem":@YES,
        @"DesktopRunning":@YES,@"ProductBuildVersion":build,@"VolumeUUID":volume,@"BootSessionUUID":boot};
    NSDictionary *proof=@{@"MetalCommandVerified":@YES,@"ProductBuildVersion":build,@"VolumeUUID":volume,@"BootSessionUUID":boot};
    NSMutableDictionary *next=[live mutableCopy];next[@"ProductBuildVersion"]=@"18G9323";next[@"BootSessionUUID"]=NSUUID.UUID.UUIDString;next[@"DesktopRunning"]=@NO;
    NSCAssert([machine hostAssemblyNeedsGraphicsVerificationWithGuestReport:live]&&!machine.hasPublishedGuestGraphics,@"Unverified build is eligible to check, not yet evidence");
    NSCAssert(machine.hasPendingHostAssemblyVerification,@"Host assembly keeps its first-boot installation activity");
    NSCAssert(![machine canRepairUpdatedSystemWithGuestReport:next error:nil],@"An assembly receipt alone cannot authorize update repair");
    for(NSString *key in @[@"MetalCommandVerified",@"ProductBuildVersion",@"VolumeUUID",@"BootSessionUUID"]){
        NSMutableDictionary *wrong=[proof mutableCopy];wrong[key]=@"wrong";
        NSCAssert(![machine recordHostAssemblyGraphicsVerification:wrong guestReport:live error:nil],@"Unmatched %@ proof rejected",key);
    }
    NSCAssert([machine recordHostAssemblyGraphicsVerification:proof guestReport:live error:nil]&&machine.hasPublishedGuestGraphics,@"Live Metal proof accepted");
    NSCAssert(![machine hostAssemblyNeedsGraphicsVerificationWithGuestReport:live],@"Recorded proof does not poll again");
    NSCAssert(!machine.hasPendingHostAssemblyVerification,@"Verified host assembly releases first-boot activity");
    NSURL *journal=[URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
    NSCAssert(![NSFileManager.defaultManager fileExistsAtPath:journal.path],@"No fabricated guest installation transaction");
    NSCAssert(![machine canRepairUpdatedSystemWithGuestReport:live error:nil],@"Same build is not an update");
    NSCAssert([machine claimAutomaticUpdateRepairWithGuestReport:next error:nil],@"Verified same-volume new build can repair before login");
    NSCAssert([machine claimAutomaticUpdateRepairWithGuestReport:next error:nil],@"An untouched preflight claim can recover once without guest journals");
    NSCAssert(![machine claimAutomaticUpdateRepairWithGuestReport:next error:nil],@"A recovered preflight claim is not repeated again");
    [@{@"Phase":@"dispatching"} writeToURL:journal atomically:YES];
    NSCAssert(![machine canRepairUpdatedSystemWithGuestReport:next error:nil],@"An uncertain guest transaction cannot fall back to older host evidence");
    puts("PASS: host-assembled PVG evidence, boot/build/volume matching, and once-per-build update repair");
}
static void CheckOpenGLHostAssemblyActivity(NSURL *root) {
    for(NSString *guest in @[@"tiger",@"leopard",@"snowleopard",@"lion",@"mountainlion",@"mavericks",
                            @"yosemite",@"elcapitan",@"sierra",@"highsierra"]) {
        NSURL *URL=Fixture(root,@"First Desktop"),*configuration=[URL URLByAppendingPathComponent:@"Machine.plist"];
        NSMutableDictionary *config=[[NSDictionary dictionaryWithContentsOfURL:configuration] mutableCopy];
        config[@"Guest"]=guest;config[@"InstallState"]=@"installed";[config writeToURL:configuration atomically:YES];
        VIMMachine *machine=[VIMMachine loadURL:URL error:nil];NSCAssert(machine,@"OpenGL fixture loads");
        NSCAssert(!machine.hasPendingHostAssemblyVerification&&!machine.hasPendingGuestUpdate,@"Ordinary %@ session needs no installation activity",guest);
        [@{@"FormatVersion":@1,@"Guest":guest,@"Phase":@"awaiting-first-boot"}
            writeToURL:[URL URLByAppendingPathComponent:@"State/HostAssembly.plist"] atomically:YES];
        NSCAssert(machine.hasPendingHostAssemblyVerification,@"%@ first desktop is pending",guest);
        [@{@"Phase":@"graphics-verified",@"Guest":guest,@"MachineIdentifier":config[@"Identifier"]}
            writeToURL:[URL URLByAppendingPathComponent:@"State/LegacyGuestInstallation.plist"] atomically:YES];
        NSCAssert(!machine.hasPendingHostAssemblyVerification,@"%@ pixel-verification completion releases activity",guest);
    }
    puts("PASS: Tiger through High Sierra host-assembly activity ends with OpenGL graphics verification");
}
static void CheckHostStagedBigSurGraphics(NSURL *root) {
    NSURL *URL=Fixture(root,@"Host Big Sur First Boot");
    NSURL *configURL=[URL URLByAppendingPathComponent:@"Machine.plist"];
    NSMutableDictionary *config=[[NSDictionary dictionaryWithContentsOfURL:configURL] mutableCopy];
    config[@"Guest"]=@"bigsur";config[@"InstallState"]=@"installed";
    [config writeToURL:configURL atomically:YES];
    NSString *volume=NSUUID.UUID.UUIDString;
    [@{@"FormatVersion":@1,@"VolumeUUID":volume,@"Filesystem":@"APFS"}
        writeToURL:[URL URLByAppendingPathComponent:@"State/InstallationTarget.plist"] atomically:YES];
    NSURL *assemblyURL=[URL URLByAppendingPathComponent:@"State/HostAssembly.plist"];
    NSDictionary *valid=@{@"FormatVersion":@1,@"Guest":@"bigsur",@"VolumeUUID":volume,
        @"ProductBuildVersion":@"20G1443",@"Phase":@"awaiting-first-boot",
        @"MachineIdentifier":config[@"Identifier"],@"BootSnapshotUUID":NSUUID.UUID.UUIDString,
        @"BigSurGraphicsStaged":@YES};
    VIMMachine *machine=[VIMMachine loadURL:URL error:nil];NSCAssert(machine,@"Host Big Sur fixture loads");
    [valid writeToURL:assemblyURL atomically:YES];
    NSCAssert(machine.hasHostStagedAssistantGraphics&&!machine.hasPublishedGuestGraphics,
        @"First boot enables registration without inventing Metal readback");
    for(NSString *key in @[@"Guest",@"VolumeUUID",@"Phase",@"MachineIdentifier",@"BootSnapshotUUID",@"BigSurGraphicsStaged"]) {
        NSMutableDictionary *incorrect=[valid mutableCopy];incorrect[key]=@"not verified";
        [incorrect writeToURL:assemblyURL atomically:YES];
        NSCAssert(!machine.hasHostStagedAssistantGraphics,@"Incorrect %@ cannot enable first-boot EFI admission",key);
    }
    puts("PASS: host-built Big Sur EFI admission is separate from live graphics verification");
}
static void CheckBatteryPassthrough(NSURL *root) {
    for(NSString *guest in @[@"winxp",@"vista",@"win7",@"win8",@"win10",@"win11",@"win2022"])
        NSCAssert(VIMGuestSupportsBatteryPassthrough(guest),@"%@ should support battery passthrough",guest);
    for(NSString *guest in @[@"tiger",@"mojave",@"catalina",@"bigsur",@"monterey",@"ventura",@"sonoma",@"sequoia",@"tahoe"])
        NSCAssert(!VIMGuestSupportsBatteryPassthrough(guest),@"macOS %@ must not support battery passthrough",guest);

    for(NSString *guest in @[@"win11",@"win7",@"winxp"]) {
        NSURL *URL=Fixture(root,[@"Battery-" stringByAppendingString:guest]);
        NSURL *configURL=[URL URLByAppendingPathComponent:@"Machine.plist"];
        NSMutableDictionary *config=[[NSDictionary dictionaryWithContentsOfURL:configURL] mutableCopy];
        config[@"Guest"]=guest;
        if([guest isEqual:@"winxp"])config[@"MemoryMiB"]=@3072;
        [config writeToURL:configURL atomically:YES];
        NSError *error=nil;
        VIMMachine *machine=[VIMMachine loadURL:URL error:&error];
        NSCAssert(machine&&!error,@"%@ fixture loads: %@",guest,error);
        NSCAssert(![machine.configuration[@"PassPowerStatus"] boolValue],@"%@ defaults PassPowerStatus OFF",guest);
        NSCAssert([machine saveSettings:@{@"PassPowerStatus":@YES} error:&error],@"%@ saves PassPowerStatus=@YES: %@",guest,error);
        NSCAssert([machine.configuration[@"PassPowerStatus"] isEqual:@YES],@"%@ persists PassPowerStatus=@YES",guest);
        VIMMachine *reloaded=[VIMMachine loadURL:machine.URL error:&error];
        NSCAssert(reloaded&&[reloaded.configuration[@"PassPowerStatus"] isEqual:@YES],@"%@ reloads PassPowerStatus=@YES: %@",guest,error);
        NSCAssert([reloaded saveSettings:@{@"PassPowerStatus":@NO} error:&error],@"%@ saves PassPowerStatus=@NO: %@",guest,error);
        NSCAssert([reloaded.configuration[@"PassPowerStatus"] isEqual:@NO],@"%@ persists PassPowerStatus=@NO",guest);

        int lockFd=open([reloaded.URL URLByAppendingPathComponent:@"State/Session.lock"].fileSystemRepresentation,O_CREAT|O_RDWR,0600);
        NSCAssert(lockFd>=0&&flock(lockFd,LOCK_EX|LOCK_NB)==0,@"Own live lock for %@",guest);
        NSCAssert([reloaded saveSettings:@{@"PassPowerStatus":@YES} error:&error],@"%@ queues live PassPowerStatus=@YES: %@",guest,error);
        NSCAssert([reloaded.configuration[@"PassPowerStatus"] isEqual:@NO]&&[reloaded.editableConfiguration[@"PassPowerStatus"] isEqual:@YES],
            @"%@ live edit stages without mutating active launch snapshot",guest);
        flock(lockFd,LOCK_UN);close(lockFd);
        NSCAssert([reloaded applyPendingChanges:&error]&&[reloaded.configuration[@"PassPowerStatus"] isEqual:@YES],
            @"%@ applies pending PassPowerStatus=@YES after stop: %@",guest,error);

        for(id invalid in @[@"yes",@2,@(-1),@[],@{}]) {
            error=nil;
            NSCAssert(![reloaded saveSettings:@{@"PassPowerStatus":invalid} error:&error],
                @"%@ rejects non-boolean PassPowerStatus %@",guest,invalid);
        }
    }

    NSURL *macURL=Fixture(root,@"Battery-Mojave");
    NSError *macErr=nil;
    VIMMachine *mojave=[VIMMachine loadURL:macURL error:&macErr];
    NSCAssert(mojave&&!macErr,@"Mojave fixture loads: %@",macErr);
    macErr=nil;
    NSCAssert(![mojave saveSettings:@{@"PassPowerStatus":@YES} error:&macErr]&&macErr!=nil,
        @"Mojave rejects PassPowerStatus=@YES");
    NSCAssert(![mojave.configuration[@"PassPowerStatus"] boolValue],@"Mojave configuration stays without PassPowerStatus");
    puts("PASS: PassPowerStatus persistence, live staging, and macOS rejection");
}
static void CheckWindowsTools(void) {
    NSString *x86=VIMWindowsKernelMode(@"EIP=0123 SMM=0\r\nCR0=80010033 CR4=000406e8\r\nEFER=0000000000000800\r\n");
    NSString *wow=VIMWindowsKernelMode(@"CPL=3 SMM=0\nCS =0023 CS32\nCR0=80050033 CR4=000006f8\nEFER=0000000000000d01");
    NSCAssert([x86 isEqual:@"x86"]&&[wow isEqual:@"x64"],@"PAE x86 and WOW64 kernel bitness");
    NSCAssert(!VIMWindowsKernelMode(@"SMM=0\nCR0=00000011\nEFER=0"),@"Firmware has no paging");
    NSCAssert(!VIMWindowsKernelMode(@"SMM=1\nCR0=80010033\nEFER=0800"),@"Ignore SMM");
    NSString *page32=@"00000000ffdf0264: 0x00000001 0x00000001 0x0000000a 0x00000000";
    NSString *page64=@"fffff78000000264: 0x00000001 0x00090001 0x0000000a 0x00000000";
    NSCAssert([VIMWindowsSharedArchitecture(x86,page32) isEqual:x86],@"Windows 10 x86 kernel");
    NSCAssert([VIMWindowsSharedArchitecture(wow,page64) isEqual:wow],@"Windows 10 x64 kernel");
    NSCAssert(!VIMWindowsSharedArchitecture(x86,@"7ffe0264: 1 90001 a 0"),@"Reject conflicting native architecture");
    NSCAssert(!VIMWindowsSharedArchitecture(x86,@"Cannot access memory"),@"Unmapped page");
    NSCAssert([VIMWindowsSharedArchitecture(wow,@"7ffe0264: 1 1 6 1") isEqual:wow],@"Win7 shared user alias");
    NSCAssert(!VIMKnownWindowsArchitecture(@"win7",@{@"WindowsFirmware":@"bios"}),@"BIOS alone is ambiguous");
    for(NSString *g in @[@"win7",@"win8",@"win10"]) {
        NSDictionary *x=VIMVMwareToolsSpecForGuest(g,@"x86"),*y=VIMVMwareToolsSpecForGuest(g,@"x64");
        NSCAssert([x[@"url"] hasSuffix:@"-i386.exe"]&&[x[@"installerSHA256"] length]==64,@"Pinned x86 package");
        NSCAssert(!x[@"indexURL"]&&!x[@"prefix"]&&![x[@"filename"] hasPrefix:y[@"prefix"]],@"Separate cache keys");
    }
    NSCAssert([VIMVMwareToolsSpecForGuest(@"winxp",x86)[@"filename"] containsString:@"PreVista"],@"XP keeps its ISO");
    puts("PASS Windows native architecture, WOW64, unavailable registers, BIOS, VMware Tools media");
}

static void CheckWindowsFirmware(NSURL *root) {
    NSString *standard=VIMEmulatedCPUModel(@"win10",YES);
    for (NSString *feature in @[@"+xsave",@"+avx",@"+avx2"])
        NSCAssert([[standard componentsSeparatedByString:@","] containsObject:feature],@"Windows CPU missing %@",feature);
    NSCAssert([VIMWindowsFirmwareMode(@{},@"win7") isEqual:@"bios"],@"Legacy Win7 firmware");
    NSCAssert([VIMWindowsFirmwareMode(@{},@"win10") isEqual:@"uefi64"],@"Legacy Win10 firmware");
    NSURL *pkg=Fixture(root,@"Firmware");
    NSURL *plist=[pkg URLByAppendingPathComponent:@"Machine.plist"];
    NSURL *disk=[pkg URLByAppendingPathComponent:@"Disks/System.qcow2"];
    NSData *original=[NSData dataWithContentsOfURL:disk];
    NSMutableDictionary *cfg=[[NSDictionary dictionaryWithContentsOfURL:plist] mutableCopy];
    cfg[@"Guest"]=@"win10"; cfg[@"FirmwareSource"]=@"ovmf";
    NSCAssert([cfg writeToURL:plist atomically:YES],@"Create firmware fixture");
    NSError *error=nil;
    VIMMachine *vm=[VIMMachine loadURL:pkg error:&error];
    for(NSString *mode in VIMWindowsFirmwareModes()) {
        NSCAssert([vm saveSettings:@{@"WindowsFirmware":mode} error:&error],@"Save firmware: %@",error);
        vm=[VIMMachine loadURL:vm.URL error:&error];
        NSCAssert(vm!=nil,@"Reload firmware fixture: %@",error);
        disk=[vm.URL URLByAppendingPathComponent:@"Disks/System.qcow2"];
        NSCAssert([VIMWindowsFirmwareMode(vm.configuration,vm.guest) isEqual:mode],@"Persist %@",mode);
        NSCAssert([vm.configuration[@"FirmwareSource"] isEqual:[mode isEqual:@"bios"]?@"seabios":@"ovmf"],@"Legacy source");
        NSCAssert([original isEqual:[NSData dataWithContentsOfURL:disk]],@"Firmware edit must not touch the disk");
    }
    NSCAssert(![vm saveSettings:@{@"WindowsFirmware":@"invalid"} error:&error],@"Unknown firmware must fail");
    VIMMachine *mac=[VIMMachine loadURL:Fixture(root,@"Mac-Firmware") error:nil];
    NSCAssert(mac&&![mac saveSettings:@{@"WindowsFirmware":@"bios"} error:nil],@"Windows firmware on Mac");
    puts("PASS: BIOS, UEFI IA32 and UEFI X64 settings, defaults, validation and unchanged disk");
}
// Positive control for the folder toolbar regression. The two-key edit used by
// View > Resolution must work with either preference layout, running or stopped.
static void CheckWindowsSharingPersistence(void) {
    NSDictionary *changes = @{@"AutoFitEnabled":@YES, @"DynamicResolutionEnabled":@YES};
    for (NSNumber *legacy in @[@NO, @YES]) for (NSNumber *live in @[@NO, @YES]) {
        WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                                 legacyOnly:legacy.boolValue
                                                                                     locked:live.boolValue];
        @try {
            VIMMachine *machine = fixture.machine;
            NSDictionary *before = fixture.snapshot;
            NSMutableDictionary *expected = [before[@"Machine"] mutableCopy];
            NSCAssert([expected isEqual:before[@"Launch"]] && ![expected[@"DynamicResolutionEnabled"] boolValue],
                      @"Initial Windows 7 launch snapshot");
            NSCAssert((expected[@"AutoFitEnabled"] == nil) == legacy.boolValue &&
                      (expected[@"ClipboardSyncEnabled"] == nil) == legacy.boolValue, @"Preference layout");
            NSError *error = nil;
            NSCAssert([machine saveSettings:changes error:&error], @"Windows 7 accepts paired Auto-Fit edit: %@", error);
            if (live.boolValue) {
                NSDictionary *staged = fixture.snapshot;
                NSCAssert([before[@"Machine"] isEqual:staged[@"Machine"]] && [before[@"Launch"] isEqual:staged[@"Launch"]],
                          @"Live Auto-Fit edit leaves disk and launch settings untouched");
                NSMutableDictionary *pending = [changes mutableCopy];
                pending[@"Description"] = @"Existing edit";
                NSCAssert([staged[@"Pending"] isEqual:@{@"Settings":pending}], @"Only the pair joins the existing edit");
                [expected addEntriesFromDictionary:pending];
                NSCAssert([machine.editableConfiguration isEqual:expected], @"Queued Auto-Fit visible before shutdown");
                [fixture unlock];
                NSCAssert([machine applyPendingChanges:&error], @"Publish after simulated shutdown: %@", error);
            } else {
                [expected addEntriesFromDictionary:changes];
            }
            NSDictionary *after = fixture.snapshot;
            NSCAssert([after[@"Machine"] isEqual:expected] && [after[@"Launch"] isEqual:expected] &&
                      ![after[@"Pending"] count], @"Published edit preserves both shares and unrelated settings");
            VIMMachine *reloaded = [VIMMachine loadURL:machine.URL error:&error];
            NSCAssert([reloaded.configuration isEqual:expected], @"Windows 7 reload retains both Auto-Fit keys: %@", error);
        } @finally {
            [fixture tearDown];
        }
    }
    puts("PASS: Windows 7 paired Auto-Fit control, legacy and paired preferences, live and stopped");
}
int main(int argc,const char **argv) {@autoreleasepool {
    id previousKeep=[NSUserDefaults.standardUserDefaults objectForKey:@"VIMKeepInstallers"];
    [NSUserDefaults.standardUserDefaults setBool:NO forKey:@"VIMKeepInstallers"];
    NSFileManager *fm=NSFileManager.defaultManager;NSURL *root=[[fm.temporaryDirectory URLByAppendingPathComponent:[@"vim-model-" stringByAppendingString:NSUUID.UUID.UUIDString]] URLByResolvingSymlinksInPath];
    [fm createDirectoryAtURL:root withIntermediateDirectories:NO attributes:nil error:nil];
    CheckHostAssemblyGraphics(root);
    CheckOpenGLHostAssemblyActivity(root);
    CheckHostStagedBigSurGraphics(root);
    if(argc==2&&!strcmp(argv[1],"--host-assembly-only")){
        [fm removeItemAtURL:root error:nil];
        if(previousKeep)[NSUserDefaults.standardUserDefaults setObject:previousKeep forKey:@"VIMKeepInstallers"];
        else [NSUserDefaults.standardUserDefaults removeObjectForKey:@"VIMKeepInstallers"];
        return 0;
    }
    TestMachineValidation();
    TestMachineLifecycle(root);
    TestMachineCollections(root);
    CheckUpdateRepairs(root);
    CheckModernSetupProfiles(root);
    CheckNativeBigSurDisplay(root);
    CheckBatteryPassthrough(root);
    CheckWindowsTools();
    CheckWindowsFirmware(root);
    CheckWindowsSharingPersistence();
    NSURL *original=Fixture(root,@"Mojave");NSError *error=nil;VIMMachine *machine=[VIMMachine loadURL:original error:&error];NSCAssert(machine,@"Fixture loads: %@",error);
    NSString *defaultMAC=VIMNetworkMACAddress(machine.configuration);
    NSCAssert(VIMNetworkMACAddressIsValid(defaultMAC),@"UUID default MAC is valid");
    for(id invalid in @[@"01:00:5E:00:00:01",@"00:00:00:00:00:00",@"52:54:00:12:34:GG",@"52:54:0:12:34:56",@"52:54:00:12:34:56,netdev=x",@1])
        NSCAssert(!VIMNetworkMACAddressIsValid(invalid),@"Reject malformed, multicast or injectable MAC");
    int fd=open([original URLByAppendingPathComponent:@"State/Session.lock"].fileSystemRepresentation,O_CREAT|O_RDWR,0600);NSCAssert(fd>=0&&flock(fd,LOCK_EX|LOCK_NB)==0,@"Own simulated live session");
    NSCAssert(([machine saveSettings:@{@"MACAddress":@"02:34:56:78:9A:BC",@"DisplayMode":@"space",@"NetworkConnected":@NO,@"AudioOutputDevice":@"default",@"AudioInputDevice":@"disabled"} error:&error]),@"New device settings queue: %@",error);
    NSCAssert([VIMNetworkMACAddress(machine.editableConfiguration) isEqual:@"02:34:56:78:9A:BC"],@"Custom MAC takes precedence");
    NSCAssert(![machine saveSettings:@{@"MACAddress":@1} error:nil]&&![machine saveSettings:@{@"DisplayMode":@"bogus"} error:nil],@"Reject invalid device settings");
    NSCAssert(([machine saveSettings:@{@"CPUCount":@8,@"Description":@"Personal Mac"} error:&error]),@"Live edits queue: %@",error);
    NSCAssert([machine.configuration[@"CPUCount"] isEqual:@4]&&[machine.editableConfiguration[@"CPUCount"] isEqual:@8],@"Launch snapshot remains unchanged");
    NSCAssert(!machine.configuration[@"SSHEnabled"]&&!machine.configuration[@"FileSharingEnabled"],@"Do not migrate ports in a live launch snapshot");
    NSCAssert([machine rename:@"Work Mac" error:&error]&&[machine.URL isEqual:original.URLByResolvingSymlinksInPath]&&[machine.pendingName isEqual:@"Work Mac"],@"Live package is not moved");
    NSCAssert(![machine saveSettings:@{@"CPUCount":@128} error:&error],@"Invalid pending values rejected");
    NSCAssert([fm fileExistsAtPath:[original URLByAppendingPathComponent:@"Disks/System.qcow2"].path],@"Live disk stays put");
    flock(fd,LOCK_UN);close(fd);
    NSCAssert([machine applyPendingChanges:&error],@"Stopped changes publish: %@",error);
    NSCAssert([machine.name isEqual:@"Work Mac"]&&[machine.URL.lastPathComponent isEqual:@"Work Mac.vintelmac"],@"Name is the package filename");
    NSCAssert(!machine.configuration[@"Name"]&&[machine.configuration[@"CPUCount"] isEqual:@8]&&!machine.pendingName,@"No duplicated name; changes persisted");
    NSCAssert(!machine.configuration[@"SSHPort"] && !machine.configuration[@"FileSharingPort"] &&
              !machine.configuration[@"SSHEnabled"] && !machine.configuration[@"FileSharingEnabled"],
              @"Ordinary publication leaves legacy network defaults absent");
    NSCAssert([machine prepareConfigurationForLaunch:&error], @"Explicit prelaunch migration: %@", error);
    NSCAssert([machine.configuration[@"SSHEnabled"] boolValue]&&[machine.configuration[@"FileSharingEnabled"] boolValue]&&
        machine.configuration[@"SSHPort"]&&machine.configuration[@"FileSharingPort"],@"Stopped legacy packages gain persistent local forwarding before launch");
    NSDictionary *networkSnapshot=machine.configuration;
    NSCAssert([machine prepareConfigurationForLaunch:&error]&&[machine.configuration isEqual:networkSnapshot],@"Assigned ports remain stable on later starts");
    NSCAssert(([machine saveSettings:@{@"SSHEnabled":@NO,@"FileSharingEnabled":@NO} error:&error]),@"Users may opt out");
    NSCAssert([machine prepareConfigurationForLaunch:&error]&&![machine.configuration[@"SSHEnabled"] boolValue]&&![machine.configuration[@"FileSharingEnabled"] boolValue],@"Later boots preserve explicit opt-outs");
    NSCAssert([machine.configuration[@"Description"] isEqual:@"Personal Mac"]&&[VIMMachine loadURL:machine.URL error:nil],@"Fresh reader accepts nameless configuration");
    NSCAssert([[NSString stringWithContentsOfURL:[machine.URL URLByAppendingPathComponent:@"Disks/System.qcow2"] encoding:NSUTF8StringEncoding error:nil] isEqual:@"fixture"],@"Disk contents untouched");
    VIMMachine *legacy=[VIMMachine loadURL:Fixture(root,@"Mojave") error:nil];NSCAssert([legacy applyPendingChanges:&error]&&[legacy.URL.lastPathComponent isEqual:@"Mojave.vintelmac"]&&!legacy.configuration[@"Name"],@"Legacy migration");
    VIMMachine *duplicate=[VIMMachine loadURL:Fixture(root,@"Mojave") error:nil];NSCAssert([duplicate applyPendingChanges:&error]&&[duplicate.name isEqual:@"Mojave 2"],@"Collision-safe migration");
    NSURL *app=[root URLByAppendingPathComponent:@"Install macOS Mojave.app"];
    [fm createDirectoryAtURL:[app URLByAppendingPathComponent:@"Contents/Resources"] withIntermediateDirectories:YES attributes:nil error:nil];
    [fm createDirectoryAtURL:[app URLByAppendingPathComponent:@"Contents/SharedSupport"] withIntermediateDirectories:YES attributes:nil error:nil];
    [@{@"CFBundleIdentifier":@"com.apple.InstallAssistant.Mojave"} writeToURL:[app URLByAppendingPathComponent:@"Contents/Info.plist"] atomically:YES];
    [@{@"System Image Info":@{@"version":@"10.14.6"}} writeToURL:[app URLByAppendingPathComponent:@"Contents/SharedSupport/InstallInfo.plist"] atomically:YES];
    for(NSString *file in @[@"Resources/createinstallmedia",@"SharedSupport/BaseSystem.dmg",@"SharedSupport/InstallESD.dmg"])[@"fixture" writeToURL:[app URLByAppendingPathComponent:[@"Contents/" stringByAppendingString:file]] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSCAssert([VIMInstallerAssembly validateInstallerApplication:app guest:@"mojave" error:nil],@"Complete matching app accepted");
    NSCAssert([[VIMInstallerAssembly guestForInstallerApplication:app error:nil] isEqual:@"mojave"],@"Installer detection is independent of UI selection");
    NSCAssert(![VIMInstallerAssembly validateInstallerApplication:app guest:@"catalina" error:nil],@"Different OS rejected");
    [fm removeItemAtURL:[app URLByAppendingPathComponent:@"Contents/SharedSupport/InstallESD.dmg"] error:nil];
    NSCAssert(![VIMInstallerAssembly validateInstallerApplication:app guest:@"mojave" error:nil],@"Incomplete app rejected");
    NSCAssert(![VIMInstallerAssembly guestForInstallerApplication:app error:nil],@"Auto detection still refuses incomplete installers");
    // Simulate a verified guest whose app session disappeared before shutdown.
    NSURL *cleanup=Fixture(root,@"Cleanup");
    NSURL *media=[cleanup URLByAppendingPathComponent:@"Installation/Installer.iso"];
    [fm createDirectoryAtURL:media.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    [@"fixture" writeToURL:media atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSMutableDictionary *config=[[NSDictionary dictionaryWithContentsOfURL:[cleanup URLByAppendingPathComponent:@"Machine.plist"]] mutableCopy];
    config[@"InstallerMedia"]=@"Installation/Installer.iso";config[@"InstallState"]=@"installing";
    [config writeToURL:[cleanup URLByAppendingPathComponent:@"Machine.plist"] atomically:YES];
    [@{@"FormatVersion":@1,@"MachineIdentifier":config[@"Identifier"],@"Media":@"Installation/Installer.iso",@"Size":@7}
        writeToURL:[cleanup URLByAppendingPathComponent:@"Installation/Ownership.plist"] atomically:YES];
    NSDictionary *report=@{@"InstalledSystemCandidate":@YES,@"LiveRoot":@YES,@"KernelMatchesSystem":@YES,@"Guest":@"mojave",
        @"VolumeUUID":@"volume",@"BootSessionUUID":@"boot",@"ProductBuildVersion":@"18G103"};
    NSMutableDictionary *verified=[report mutableCopy];verified[@"TransactionID"]=@"transaction";
    verified[@"VerifiedAfterReboot"]=@YES;verified[@"MetalCommandVerified"]=@YES;
    [@{@"Phase":@"graphics-verified",@"TransactionID":@"transaction",@"PostBootVerification":verified}
        writeToURL:[cleanup URLByAppendingPathComponent:@"State/GuestInstallation.plist"] atomically:YES];
    [@{@"Report":report} writeToURL:[cleanup URLByAppendingPathComponent:@"State/GuestStatus.plist"] atomically:YES];
    VIMMachine *recover=[VIMMachine loadURL:cleanup error:&error];NSCAssert(recover,@"Cleanup fixture loads: %@",error);
    fd=open([cleanup URLByAppendingPathComponent:@"State/Session.lock"].fileSystemRepresentation,O_CREAT|O_RDWR,0600);
    NSCAssert(fd>=0&&flock(fd,LOCK_EX|LOCK_NB)==0,@"Own live cleanup session");
    NSCAssert(![recover retryInstallerCleanup:&error]&&[fm fileExistsAtPath:media.path],@"Never delete live installer media");
    flock(fd,LOCK_UN);close(fd);
    NSMutableDictionary *wrong=[report mutableCopy];wrong[@"VolumeUUID"]=@"other-volume";
    [@{@"Report":wrong} writeToURL:[cleanup URLByAppendingPathComponent:@"State/GuestStatus.plist"] atomically:YES];
    NSCAssert(![recover retryInstallerCleanup:&error]&&[fm fileExistsAtPath:media.path],@"Reject mismatching persisted evidence");
    NSMutableDictionary *laterBoot=[report mutableCopy];laterBoot[@"BootSessionUUID"]=@"later-ordinary-boot";
    [@{@"Report":laterBoot} writeToURL:[cleanup URLByAppendingPathComponent:@"State/GuestStatus.plist"] atomically:YES];
    NSCAssert([recover retryInstallerCleanup:&error],@"Recover cleanup after another ordinary boot without in-memory session: %@",error);
    NSCAssert(![fm fileExistsAtPath:media.path]&&!recover.configuration[@"InstallerMedia"],@"Owned installer removed and detached");
    NSCAssert([recover retryInstallerCleanup:&error],@"Cleanup recovery is idempotent");
    [NSUserDefaults.standardUserDefaults setBool:YES forKey:@"VIMKeepInstallers"];
    [@"fixture" writeToURL:media atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [config writeToURL:[cleanup URLByAppendingPathComponent:@"Machine.plist"] atomically:YES];
    VIMMachine *retaining=[VIMMachine loadURL:cleanup error:&error];
    NSCAssert([retaining finishInstallationWithGuestReport:report error:&error]&&[fm fileExistsAtPath:media.path]&&!retaining.configuration[@"InstallerMedia"],@"Retention still detaches the verified installer without deleting it");
    // Cache lookup is opt-in, OS-specific and requires an exact completed size.
    NSURL *attempt=[root URLByAppendingPathComponent:[@"Installers/" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSURL *cachedMedia=[attempt URLByAppendingPathComponent:@"Media/Installer.iso"];
    [fm createDirectoryAtURL:cachedMedia.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    [@"fixture" writeToURL:cachedMedia atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSMutableDictionary *cacheReceipt=[@{@"FormatVersion":@1,@"Guest":@"mojave",@"Stage":@"media-created",
        @"Media":@"Installer.iso",@"Size":@7,@"SerialRecoveryVersion":@2} mutableCopy];
    NSURL *cacheRecord=[cachedMedia.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"Media.plist"];
    [cacheReceipt writeToURL:cacheRecord atomically:YES];
    NSDictionary *retainedMedia=[VIMInstallerAssembly retainedInstallerForGuest:@"mojave" library:root];
    NSCAssert([[[retainedMedia[@"Media"] URLByResolvingSymlinksInPath] path] isEqual:cachedMedia.URLByResolvingSymlinksInPath.path],@"Reuse retained finished media: %@ expected %@",retainedMedia,cachedMedia);
    NSCAssert(![VIMInstallerAssembly retainedInstallerForGuest:@"catalina" library:root][@"Media"],@"Never reuse another OS");
    cacheReceipt[@"Size"]=@8;[cacheReceipt writeToURL:cacheRecord atomically:YES];
    NSCAssert(![VIMInstallerAssembly retainedInstallerForGuest:@"mojave" library:root][@"Media"],@"Reject truncated media");
    [NSUserDefaults.standardUserDefaults setBool:NO forKey:@"VIMKeepInstallers"];
    cacheReceipt[@"Size"]=@7;[cacheReceipt writeToURL:cacheRecord atomically:YES];
    NSCAssert(![VIMInstallerAssembly retainedInstallerForGuest:@"mojave" library:root][@"Media"],@"Retention/reuse is opt-in");
    NSURL *download=[root URLByAppendingPathComponent:@"Downloads/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Payload.pkg"];
    [fm createDirectoryAtURL:download.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    [@"fixture" writeToURL:download atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@{@"FormatVersion":@1,@"SourceURL":@"https://swcdn.apple.com/content/downloads/fixture.pkg",@"Complete":@YES,@"Length":@7} writeToURL:[download.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"Download.plist"] atomically:YES];
    int downloadLock=open([download.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"Download.lock"].fileSystemRepresentation,O_CREAT|O_RDWR,0600);
    flock(downloadLock,LOCK_EX|LOCK_NB);
    [VIMInstallerAssembly retireCompletedDownloads:@{@"assistant":download}];
    NSCAssert([fm fileExistsAtPath:download.path],@"Active transfer cannot be retired");
    close(downloadLock);[VIMInstallerAssembly retireCompletedDownloads:@{@"assistant":download,@"user":cachedMedia}];
    NSCAssert(![fm fileExistsAtPath:download.path]&&[fm fileExistsAtPath:cachedMedia.path],@"Retire completed payload only, never caller-owned media");
    [fm removeItemAtURL:[download.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"Download.lock"] error:nil];
    if(previousKeep)[NSUserDefaults.standardUserDefaults setObject:previousKeep forKey:@"VIMKeepInstallers"];else [NSUserDefaults.standardUserDefaults removeObjectForKey:@"VIMKeepInstallers"];
    // Verify 1 MiB / LBA 2048 aligned MBR layout for newly created Windows XP disks.
    NSData *xpMBR=[VIMMachine alignedXPMBRForDiskGiB:32];
    NSCAssert(xpMBR.length==512,@"XP MBR is 512 bytes");
    const uint8_t *mb=xpMBR.bytes;
    uint32_t xpStartLBA=0,xpSectors=0,xpSig=0;
    memcpy(&xpSig,mb+440,4);
    memcpy(&xpStartLBA,mb+454,4);
    memcpy(&xpSectors,mb+458,4);
    NSCAssert(mb[510]==0x55&&mb[511]==0xAA&&OSSwapLittleToHostInt32(xpSig)!=0,@"XP MBR signature present");
    NSCAssert(mb[446]==0x00&&mb[450]==0x07&&mb[447]==32&&mb[448]==33&&mb[449]==0,@"Inactive 0x07 NTFS partition at LBA 2048 so BOOTFIX.BIN skips CD prompt");
    NSCAssert(OSSwapLittleToHostInt32(xpStartLBA)==2048u&&OSSwapLittleToHostInt32(xpSectors)==32u*2097152u-2048u,@"XP MBR exact LBA 2048 start and sector count");
    NSCAssert(((uint64_t)OSSwapLittleToHostInt32(xpStartLBA)*512ULL)%4096ULL==0&&((uint64_t)OSSwapLittleToHostInt32(xpStartLBA)*512ULL)%65536ULL==0,@"4K and 64K aligned");
    NSURL *qemuImg=[NSURL fileURLWithPath:@"/Applications/Virtual Intel Mac.app/Contents/Resources/Runtime/bin/qemu-img"];
    if([fm isExecutableFileAtPath:qemuImg.path]) {
        NSError *xpErr=nil;
        VIMMachine *xpVM=[VIMMachine createWindowsGuest:@"winxp" name:@"XP-Aligned-Test" diskGiB:32 cores:6 memoryMiB:0 diskBus:nil installerISO:nil library:root qemuImage:qemuImg error:&xpErr];
        NSCAssert(xpVM&&!xpErr,@"Aligned XP VM created: %@",xpErr);
        NSCAssert([xpVM.configuration[@"CPUCount"] isEqual:@6]&&[xpVM.configuration[@"MemoryMiB"] isEqual:@3072]&&[xpVM.configuration[@"DiskBus"] isEqual:@"ide"],@"XP defaults 6 cores + 3072 MiB + ide");
        NSUInteger hostMiB=(NSUInteger)(NSProcessInfo.processInfo.physicalMemory/(1024ULL*1024ULL));
        NSUInteger expectedMax=MIN((NSUInteger)(30*1024),hostMiB);
        NSCAssert(VIMMaximumMemoryMiB(@{@"Guest":@"winxp"},YES)==expectedMax,@"XP memory is limited by host RAM and the 30 GiB cap");
        NSCAssert([xpVM saveSettings:@{@"MemoryMiB":@(expectedMax)} error:&xpErr]&&[xpVM.configuration[@"MemoryMiB"] isEqual:@(expectedMax)],@"XP accepts its maximum memory: %@",xpErr);
        NSString *xpCPU=VIMEmulatedCPUModel(@"winxp",YES);
        NSCAssert([xpCPU containsString:@"Westmere"]&&[xpCPU containsString:@"level=0xd"]&&[xpCPU containsString:@"12th Gen Intel(R) Core(TM) i9-12900K"]&&[xpCPU containsString:@"+avx-vnni"]&&[xpCPU containsString:@"-x2apic"]&&[xpCPU containsString:@"hv_relaxed"]&&[xpCPU containsString:@"hv_tlbflush"]&&![xpCPU containsString:@"hv_synic"],@"XP CPU matches dual-boot i9-12900K allowlist: %@",xpCPU);
        NSCAssert([VIMEmulatedCPUModel(@"win7",YES) containsString:@"+avx-vnni"]&&[VIMEmulatedCPUModel(@"win11",YES) containsString:@"+avx-vnni"],@"Win7/Win11 include +avx-vnni");
        NSURL *diskQcow=[xpVM.URL URLByAppendingPathComponent:@"Disks/System.qcow2"];
        NSURL *rawCheck=[root URLByAppendingPathComponent:@"xp-check.raw"];
        NSTask *conv=[NSTask new];conv.executableURL=qemuImg;conv.arguments=@[@"dd",@"-f",@"qcow2",@"-O",@"raw",@"bs=512",@"count=1",[NSString stringWithFormat:@"if=%@",diskQcow.path],[NSString stringWithFormat:@"of=%@",rawCheck.path]];
        [conv launchAndReturnError:nil];[conv waitUntilExit];
        NSCAssert(conv.terminationStatus==0,@"qemu-img dd aligned XP disk");
        NSFileHandle *rfh=[NSFileHandle fileHandleForReadingFromURL:rawCheck error:nil];
        NSData *lba0=[rfh readDataOfLength:512];[rfh closeFile];
        const uint8_t *rb=lba0.bytes;
        uint32_t rStart=0,rLen=0;memcpy(&rStart,rb+454,4);memcpy(&rLen,rb+458,4);
        NSCAssert(lba0.length==512&&rb[446]==0x00&&rb[450]==0x07&&rb[510]==0x55&&rb[511]==0xAA&&OSSwapLittleToHostInt32(rStart)==2048u&&OSSwapLittleToHostInt32(rLen)==32u*2097152u-2048u,@"qcow2 virtual LBA 0 holds aligned inactive MBR");
        NSURL *missingISO=[root URLByAppendingPathComponent:@"missing-xp.iso"];
        NSError *uefiErr=nil,*biosErr=nil;
        NSCAssert(![VIMMachine createWindowsGuest:@"winxp" name:@"XP-UEFI-Reject" diskGiB:32 cores:4 memoryMiB:2048 diskBus:@"ide" installerISO:missingISO firmwareMode:@"uefi64" imageIndex:1 library:root qemuImage:qemuImg error:&uefiErr]&&[uefiErr.localizedDescription containsString:@"firmware"],@"XP direct deploy rejects UEFI: %@",uefiErr);
        NSCAssert(![VIMMachine createWindowsGuest:@"winxp" name:@"XP-BIOS-Allow" diskGiB:32 cores:4 memoryMiB:2048 diskBus:@"ide" installerISO:missingISO firmwareMode:@"bios" imageIndex:1 library:root qemuImage:qemuImg error:&biosErr]&&[biosErr.localizedDescription containsString:@"ISO"],@"XP direct deploy accepts BIOS firmware gate: %@",biosErr);
    }
    // Verify VIMMOUNTISO 1 preserves OpticalMedia on direct deploy (NT5 mounted-ISO mode)
    // while standard WIM direct deploy (without VIMMOUNTISO 1) leaves OpticalMedia unset.
    {
        NSURL *mockBin=[root URLByAppendingPathComponent:@"mock-bin"];
        [fm createDirectoryAtURL:mockBin withIntermediateDirectories:YES attributes:nil error:nil];
        NSURL *mockQemu=[mockBin URLByAppendingPathComponent:@"qemu-img"];
        NSURL *mockDeploy=[mockBin URLByAppendingPathComponent:@"vim-deploy"];
        NSURL *mockISO=[root URLByAppendingPathComponent:@"mock-xp.iso"];
        [@"iso" writeToURL:mockISO atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"#!/bin/sh\nexit 0\n" writeToURL:mockQemu atomically:YES encoding:NSUTF8StringEncoding error:nil];
        chmod(mockQemu.fileSystemRepresentation,0755);
        NSString *nt5Stub=@"#!/bin/sh\necho 'VIMARCH x86'\necho 'VIMMOUNTISO 1'\necho 'VIMDETAIL Mounted ISO mode'\ntouch \"$5\"\n";
        [nt5Stub writeToURL:mockDeploy atomically:YES encoding:NSUTF8StringEncoding error:nil];
        chmod(mockDeploy.fileSystemRepresentation,0755);
        NSError *mErr=nil;
        VIMMachine *xpMounted=[VIMMachine createWindowsGuest:@"winxp" name:@"XP-MountISO-Test" diskGiB:32 cores:4 memoryMiB:2048 diskBus:@"ide" installerISO:mockISO firmwareMode:@"bios" imageIndex:1 library:root qemuImage:mockQemu error:&mErr];
        NSCAssert(xpMounted&&!mErr,@"NT5 mounted-ISO direct deploy succeeds: %@",mErr);
        NSCAssert([xpMounted.configuration[@"OpticalMedia"] isEqual:mockISO.URLByResolvingSymlinksInPath.path],@"NT5 mounted-ISO direct deploy retains OpticalMedia: %@",xpMounted.configuration[@"OpticalMedia"]);
        NSCAssert([xpMounted.configuration[@"WindowsImageArchitecture"] isEqual:@"x86"],@"NT5 direct deploy records x86 arch");
        NSString *nt10Stub=@"#!/bin/sh\necho 'VIMARCH x64'\ntouch \"$5\"\n";
        [nt10Stub writeToURL:mockDeploy atomically:YES encoding:NSUTF8StringEncoding error:nil];
        chmod(mockDeploy.fileSystemRepresentation,0755);
        VIMMachine *w10VM=[VIMMachine createWindowsGuest:@"win10" name:@"Win10-NoMount-Test" diskGiB:64 cores:4 memoryMiB:4096 diskBus:nil installerISO:mockISO firmwareMode:@"uefi64" imageIndex:1 library:root qemuImage:mockQemu error:&mErr];
        NSCAssert(w10VM&&!mErr,@"NT10 direct deploy succeeds: %@",mErr);
        NSCAssert(w10VM.configuration[@"OpticalMedia"]==nil,@"NT10 direct deploy leaves OpticalMedia unset: %@",w10VM.configuration[@"OpticalMedia"]);
    }
    [fm removeItemAtURL:root error:nil];puts("PASS: live staging, safe deferred rename, filename-only identity, legacy/collision migration, installer matching, XP LBA 2048 aligned MBR");
}return 0;}
