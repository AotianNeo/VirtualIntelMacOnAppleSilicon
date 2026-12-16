#pragma once
#import <Foundation/Foundation.h>
#import "VIMGuestFamilies.h"
#import "VIMQMPConnection.h"
#include <stdio.h>

// Guest kernel mode, independent of the current process (including WOW64).
// Never infer bitness from a CPU model, CR4.PAE, CS or the VM display name.
NS_INLINE NSString *VIMWindowsKernelMode(NSString *registers) {
    if(![registers isKindOfClass:NSString.class]||![registers containsString:@"SMM=0"])return nil;
    unsigned long long cr0=0,efer=0;
    BOOL sawCR0=NO,sawEFER=NO;
    for(NSString *line in [registers componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        if([line hasPrefix:@"CR0="])sawCR0=sscanf(line.UTF8String,"CR0=%llx",&cr0)==1;
        if([line hasPrefix:@"EFER="])sawEFER=sscanf(line.UTF8String,"EFER=%llx",&efer)==1;
    }
    if(!sawCR0||!sawEFER||(cr0&0x80000001)!=0x80000001)return nil;
    return (efer&(1ULL<<10))?@"x64":@"x86";
}

// KUSER_SHARED_DATA + 0x264: NtProductType, ProductTypeIsValid,
// NativeProcessorArchitecture (+0x26a), NtMajorVersion and NtMinorVersion.
// Old kernels reserved the architecture field. Check the paging mode and
// OS version in that case. Reject firmware, unmapped pages and mixed samples.
NS_INLINE NSString *VIMWindowsSharedArchitecture(NSString *mode,NSString *reply) {
    if(!mode||![reply isKindOfClass:NSString.class])return nil;
    unsigned long long address;
    unsigned product,flags,major,minor;
    if(sscanf(reply.UTF8String," %llx: %x %x %x %x",&address,&product,&flags,&major,&minor)!=5)return nil;
    BOOL x64=[mode isEqual:@"x64"];
    if(address!=0x7ffe0264ULL&&address!=(x64?0xfffff78000000264ULL:0xffdf0264ULL))return nil;
    if(product<1||product>3||(flags&255)!=1)return nil;
    if(!((major==5&&minor<=2)||(major==6&&minor<=3)||(major==10&&!minor)))return nil;
    if(major==10&&(flags>>16)!=(x64?9:0))return nil;
    return mode;
}

NS_INLINE NSString *VIMKnownWindowsArchitecture(NSString *guest,NSDictionary *config) {
    NSString *arch=config[@"WindowsImageArchitecture"];
    if([arch isEqual:@"x86"]||[arch isEqual:@"x64"])return arch;
    NSString *fw=VIMWindowsFirmwareMode(config,guest);
    if([fw isEqual:@"uefi32"])return @"x86";
    if([fw isEqual:@"uefi64"])return @"x64";
    return nil;
}

// Issue only on user request. No RAM dump, guest tools or background polling.
NS_INLINE void VIMProbeWindowsArchitecture(VIMQMPConnection *qmp,void (^completion)(NSString *)) {
    if(!qmp){completion(nil);return;}
    void (^query)(NSString *,void (^)(NSString *))=^(NSString *command,void (^next)(NSString *)) {
        [qmp execute:@"human-monitor-command" arguments:@{@"command-line":command,@"cpu-index":@0}
            completion:^(id result,NSError *error){next(!error&&[result isKindOfClass:NSString.class]?result:nil);}];
    };
    query(@"info registers",^(NSString *registers) {
        NSString *mode=VIMWindowsKernelMode(registers);
        if(!mode){completion(nil);return;}
        // An idle thread may lack the user mapping. KPTI can hide the kernel
        // mapping while a user thread runs, so also try the shared user alias.
        query([mode isEqual:@"x64"]?@"x /4wx 0xfffff78000000264":@"x /4wx 0xffdf0264",^(NSString *reply) {
            NSString *arch=VIMWindowsSharedArchitecture(mode,reply);
            if(arch){completion(arch);return;}
            query(@"x /4wx 0x7ffe0264",^(NSString *userReply){
                completion(VIMWindowsSharedArchitecture(mode,userReply));
            });
        });
    });
}

NS_INLINE NSDictionary<NSString *,NSString *> *VIMVMwareToolsSpecForGuest(NSString *guest,NSString *arch) {
    if(VIMIsXPWindowsGuest(guest)) {
        return @{
            @"filename":@"VMware-Tools-XP-winPreVista.iso",
            @"url":@"https://packages-prod.broadcom.com/tools/frozen/windows/winPreVista.iso",
            @"prefix":@"VMware-Tools-XP-winPreVista"
        };
    }
    if([guest isEqual:@"vista"]) {
        return @{
            @"filename":@"VMware-tools-windows-11.0.6-15940789.iso",
            @"url":@"https://packages-prod.broadcom.com/tools/releases/11.0.6/windows/VMware-tools-windows-11.0.6-15940789.iso",
            @"prefix":@"VMware-tools-windows-11."
        };
    }
    // Broadcom supplies 12.4.9 as an i386 executable, not a Windows ISO.
    // Keep its cache and download key separate from all x64 release streams.
    if([arch isEqual:@"x86"]) {
        return @{
            @"filename":@"VMware-tools-windows-x86-12.4.9-24964244.iso",
            @"url":@"https://packages-prod.broadcom.com/tools/releases/12.4.9/windows/x86/VMware-tools-12.4.9-24964244-i386.exe",
            @"installerSHA256":@"4d1cb295623d0cb0faca36a7efc49a865971395ed5a2a5f99631f74055b2ddb1"
        };
    }
    if([guest isEqual:@"win7"]||[guest isEqual:@"win8"]) {
        return @{
            @"filename":@"VMware-tools-windows-12.5.4-24964629.iso",
            @"url":@"https://packages-prod.broadcom.com/tools/releases/12.5.4/windows/VMware-tools-windows-12.5.4-24964629.iso",
            @"prefix":@"VMware-tools-windows-12.5."
        };
    }
    return @{
        @"filename":@"VMware-tools-windows-13.1.10-25901045.iso",
        @"url":@"https://packages-prod.broadcom.com/tools/releases/13.1.10/windows/VMware-tools-windows-13.1.10-25901045.iso",
        @"indexURL":@"https://packages-prod.broadcom.com/tools/releases/latest/windows/",
        @"prefix":@"VMware-tools-windows-13."
    };
}
