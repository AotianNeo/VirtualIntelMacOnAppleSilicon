#pragma once
#import <Foundation/Foundation.h>
#import "VIMGuestFamilies.h"
#import "VIMWindowsArchProbe.h"

NS_INLINE NSString *VIMKnownWindowsArchitecture(NSString *guest,NSDictionary *config) {
    NSString *arch=config[@"WindowsImageArchitecture"];
    if([arch isEqual:@"x86"]||[arch isEqual:@"x64"])return arch;
    NSString *fw=VIMWindowsFirmwareMode(config,guest);
    if([fw isEqual:@"uefi32"])return @"x86";
    if([fw isEqual:@"uefi64"])return @"x64";
    return nil;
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
