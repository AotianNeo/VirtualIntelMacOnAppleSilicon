#pragma once
#import <Foundation/Foundation.h>

/// Windows XP/Vista/7 (SeaBIOS) and Windows 10/11/Server 2022 (UEFI) guests.
NS_INLINE BOOL VIMIsWindowsGuest(NSString *guest) {
    return [@[@"winxp",@"vista",@"win7",@"win10",@"win11",@"win2022"] containsObject:guest?:@""];
}

/// Legacy 32-bit Windows XP guest (SeaBIOS + PIIX3 IDE + UHCI + RTL8139 + AC97).
NS_INLINE BOOL VIMIsXPWindowsGuest(NSString *guest) {
    return [guest isEqual:@"winxp"];
}

/// Modern Windows guests booted with OVMF UEFI + Q35 by default.
NS_INLINE BOOL VIMIsUEFIWindowsGuest(NSString *guest) {
    return [@[@"win10",@"win11",@"win2022"] containsObject:guest?:@""];
}

/// Linux guests (generic or distro-specific identifiers).
NS_INLINE BOOL VIMIsLinuxGuest(NSString *guest) {
    return [@[@"linux",@"ubuntu",@"debian",@"fedora",@"arch"] containsObject:guest?:@""] ||
        [guest hasPrefix:@"linux-"];
}

/// Whether the guest family supports nested hardware virtualization (AMD-V / SVM).
///
/// macOS guests are intentionally excluded: stock Apple Intel XNU hardcodes a
/// `GenuineIntel` vendor check during early boot (`cpuid_set_info`) and panics
/// with "Unsupported CPU" on `AuthenticAMD` unless patched (e.g., AMD Vanilla
/// OpenCore patches). Furthermore, macOS 11+ VirtualBox uses Apple's
/// `Hypervisor.framework` (Intel VT-x only), and only pre-11 macOS (<= 10.15)
/// with a patched AMD XNU kernel + `VBoxDrv.kext` (`HMR0Svm.cpp`) could ever
/// invoke SVM.
///
/// Windows XP IS included: Windows XP (both 32-bit and x64) natively supports
/// AMD CPUs (Athlon 64 / Opteron) and legacy hypervisors (VirtualBox 4/5,
/// VMware Workstation, Virtual PC 2007 SP1) that utilize AMD-V. Default
/// remains OFF.
NS_INLINE BOOL VIMGuestSupportsNestedVirtualization(NSString *guest) {
    return VIMIsWindowsGuest(guest) || VIMIsLinuxGuest(guest);
}

/// Every guest the app can create, oldest first. One source of truth for the
/// creation grid, the installer catalog and per-family policy below.
NS_INLINE NSArray<NSString *> *VIMSupportedGuests(void) {
    return @[@"winxp",@"win7",@"win10",@"win11",@"win2022",@"vista",
             @"tiger",@"leopard",@"snowleopard",@"lion",@"mountainlion",@"mavericks",@"yosemite",
             @"elcapitan",@"sierra",@"highsierra",@"mojave",@"catalina",@"bigsur",
             @"monterey",@"ventura",@"sonoma",@"sequoia",@"tahoe"];
}

/// Mojave and later: Recovery/startosinstall installation, native account
/// setup and a Metal desktop (rather than the 10.4–10.13 OpenGL backport).
NS_INLINE BOOL VIMIsModernGuest(NSString *guest) {
    return [@[@"mojave",@"catalina",@"bigsur",@"monterey",@"ventura",@"sonoma",@"sequoia",@"tahoe"] containsObject:guest?:@""];
}

/// Big Sur and later ship as one signed InstallAssistant package, resolved
/// live from Apple's software update catalog.
NS_INLINE BOOL VIMIsAssistantGuest(NSString *guest) {
    return [@[@"bigsur",@"monterey",@"ventura",@"sonoma",@"sequoia",@"tahoe"] containsObject:guest?:@""];
}

/// Monterey and later: added in 2.1.1, following the Big Sur recipe.
NS_INLINE BOOL VIMIsPostBigSurGuest(NSString *guest) {
    return [@[@"monterey",@"ventura",@"sonoma",@"sequoia",@"tahoe"] containsObject:guest?:@""];
}

// Creation wizard defaults to Windows Mode (local ISO setup).
// Set VIMEnableMacOSCreationMode=YES in defaults to expose macOS creation choices.
NS_INLINE NSArray<NSString *> *VIMCreationGuestChoices(BOOL experimental) {
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMEnableMacOSCreationMode"]) {
        NSMutableArray<NSString *> *guests=[NSMutableArray array];
        for(NSString *guest in VIMSupportedGuests()) {
            if(VIMIsWindowsGuest(guest))continue;
            if(experimental||!VIMIsPostBigSurGuest(guest))[guests addObject:guest];
        }
        return guests;
    }
    return @[@"winxp",@"vista",@"win7",@"win10",@"win11"];
}

// Budget populated System/Data bytes, their sparse QCOW2 export and working
// headroom, not the virtual disk's capacity. Downloads are counted separately.
// Includes room for the original System extraction before compression/sealing.
NS_INLINE uint64_t VIMAssistantHostScratchGiB(NSString *guest) {
    NSNumber *budget=@{@"bigsur":@64,@"monterey":@72,@"ventura":@72,
        @"sonoma":@80,@"sequoia":@88,@"tahoe":@96}[guest?:@""];
    return budget?budget.unsignedLongLongValue:96;
}

/// macOS 13 and later: no Intel 8254x Ethernet driver; VirtIO networking.
NS_INLINE BOOL VIMUsesVirtIONetwork(NSString *guest) {
    return VIMIsPostBigSurGuest(guest)&&![guest isEqual:@"monterey"];
}

/// Preserve the installed hardware profile across OS updates. Original
/// Leopard media can select its stock Realtek driver instead of the early
/// 8254X driver's incompatible PHY-status interpretation. Existing Macs keep
/// their current adapter unless the profile explicitly selects this device.
NS_INLINE NSString *VIMNetworkDeviceModel(NSString *guest,NSDictionary *configuration) {
    if(VIMIsWindowsGuest(guest)) {
        NSString *adapter=configuration[@"NetworkAdapter"];
        if([@[@"e1000",@"e1000e",@"virtio-net-pci",@"rtl8139"] containsObject:adapter])return adapter;
        if([guest isEqual:@"winxp"])return @"rtl8139";
        if(VIMIsUEFIWindowsGuest(guest))return @"e1000e";
        return @"e1000";
    }
    if([guest isEqual:@"leopard"]&&[configuration[@"NetworkAdapter"] isEqual:@"rtl8139"])return @"rtl8139";
    return VIMUsesVirtIONetwork(guest)?@"virtio-net-pci":@"e1000-82545em";
}

/// Ventura and later ship only the Haswell-subtype Intel Cryptex cache.
/// Penryn selects x86_64 instead of x86_64h, leaving even launchd without
/// libSystem. Present a real emulated Haswell feature set, not just a label
/// or a forced dyld subtype. Older guests retain their qualified CPU model.
/// QEMU's noTSX alias defaults to stepping 1, which XNU rejects as pre-C0.
NS_INLINE NSString *VIMEmulatedCPUModel(NSString *guest,BOOL appleSilicon) {
    if(VIMIsUEFIWindowsGuest(guest)) {
        if(!appleSilicon)return @"host";
        return @"Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+avx-vnni,+x2apic,+invtsc,model=151,stepping=2,model-id=12th Gen Intel(R) Core(TM) i9-12900K,hv_relaxed,hv_runtime,hv_time,hv_frequencies,hv_synic,hv_stimer,hv_stimer_direct,hv_vapic,hv_spinlocks=0x7f,hv_tlbflush";
    }
    if([guest isEqual:@"win7"]) {
        if(!appleSilicon)return @"host";
        if([NSProcessInfo.processInfo.environment[@"VIM_WIN_NO_AVX"] isEqual:@"1"])
            return @"max,-avx,-xsave";
        return @"Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+avx-vnni,+x2apic,+invtsc,model=151,stepping=2,model-id=12th Gen Intel(R) Core(TM) i9-12900K,hv_relaxed,hv_runtime,hv_time,hv_frequencies,hv_vapic,hv_spinlocks=0x7f,hv_tlbflush";
    }
    if([guest isEqual:@"winxp"]) {
        if(!appleSilicon)return @"host";
        return @"Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+avx-vnni,-x2apic,-pcid,-tsc-deadline,model=151,stepping=2,model-id=12th Gen Intel(R) Core(TM) i9-12900K,hv_relaxed,hv_runtime,hv_time,hv_frequencies,hv_vapic,hv_spinlocks=0x7f,hv_tlbflush";
    }
    if(VIMIsWindowsGuest(guest))return appleSilicon?@"max,-avx,-xsave":@"host";
    BOOL cryptex=[@[@"ventura",@"sonoma",@"sequoia",@"tahoe"] containsObject:guest?:@""];
    NSString *model=cryptex?
        @"Haswell-noTSX,stepping=4,vendor=GenuineIntel,+pcid,-tsc-deadline,-invpcid":
        @"Penryn,vendor=GenuineIntel,+sse4.2,+popcnt,+aes,+pclmulqdq,+pcid";
    // ARM TCG has an explicit virtual timestamp rate. Preserve older guests'
    // clock-discovery path only there; Intel HVF must retain its existing
    // frequency leaves and hardware counter.
    if(appleSilicon)model=[model stringByAppendingString:cryptex?
        @",tsc-frequency=1200000000":@",tsc-frequency=1200000000,vmware-cpuid-freq=off"];
    return model;
}

/// Emulated CPU model with optional nested hardware virtualization (AMD-V / SVM).
/// When enabled on Apple Silicon for a supported guest, exposes an AMD Ryzen 9
/// 5950X (Zen 3 Vermeer, AVX2 boundary) identity with SVM extensions and omits
/// L0 `hv_*` enlightenments so Windows `hvloader.dll`/`hvax64.exe` does not
/// mistake the VM for an unprivileged Hyper-V child partition or issue
/// unhandled L0 `VMMCALL`s, letting Hyper-V, WSL2, VirtualBox, and Linux
/// `kvm_amd` treat the vCPU as a clean bare-metal AMD-V processor.
NS_INLINE NSString *VIMEmulatedCPUModelWithNestedVirtualization(NSString *guest,BOOL appleSilicon,BOOL nestedVirtualization) {
    if(!nestedVirtualization||!appleSilicon||!VIMGuestSupportsNestedVirtualization(guest))
        return VIMEmulatedCPUModel(guest,appleSilicon);
    NSString *amdvSuffix=@",vendor=AuthenticAMD,family=25,model=33,stepping=0,model-id=AMD Ryzen 9 5950X 16-Core Processor,+svm,+npt,+nrip-save,+vmcb-clean,+flushbyasid,+decodeassists,+vgif,+svme-addr-chk";
    if(VIMIsUEFIWindowsGuest(guest)||VIMIsLinuxGuest(guest)) {
        return [@"Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+avx-vnni,+x2apic,+invtsc,+fsgsbase,+umip" stringByAppendingString:amdvSuffix];
    }
    if([guest isEqual:@"win7"]) {
        if([NSProcessInfo.processInfo.environment[@"VIM_WIN_NO_AVX"] isEqual:@"1"])
            return [@"max,-avx,-xsave" stringByAppendingString:amdvSuffix];
        return [@"Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+avx-vnni,+x2apic,+invtsc" stringByAppendingString:amdvSuffix];
    }
    if([guest isEqual:@"winxp"]) {
        return [@"Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+avx-vnni,-x2apic,-pcid,-tsc-deadline" stringByAppendingString:amdvSuffix];
    }
    return [@"max,-avx,-xsave" stringByAppendingString:amdvSuffix];
}

/// Widest guest display, in pixels, that the guest's WindowServer survives on
/// Apple's host framework (0: no limit). x86-64 Sonoma and later SkyLight tiles
/// wide windows 1024 pixels at a time and its PVG plugin refuses every bottom-row
/// tile after the first, so 3+ tiles across crashes WindowServer (measured on
/// 14.8.9 and 15.8.2; reims-vgpu's x86 guest report measured it on 26.6). The
/// prepared Metal plugin's helper avoids it (PVGTiledBackingCompat.h); a
/// machine lifts this once verified (-[VIMMachine guestDisplayMaxWidth]).
NS_INLINE CGFloat VIMGuestDisplayMaxWidth(NSString *guest) {
    return [@[@"sonoma",@"sequoia",@"tahoe"] containsObject:guest?:@""]?2048:0;
}

/// The macOS major version an assistant guest installs (11–15, then 26).
NS_INLINE NSString *VIMMajorVersionForGuest(NSString *guest) {
    return @{@"bigsur":@"11",@"monterey":@"12",@"ventura":@"13",@"sonoma":@"14",@"sequoia":@"15",@"tahoe":@"26"}[guest?:@""];
}

/// macOS 26 and later install only onto APFS ("This volume is not formatted as
/// APFS"); earlier releases convert the qualified HFS+ target themselves.
NS_INLINE BOOL VIMRequiresAPFSTarget(NSString *guest) {
    NSInteger major=VIMMajorVersionForGuest(guest).integerValue;
    return major>=26;
}

/// Release name without the "macOS" prefix, e.g. "Monterey".
NS_INLINE NSString *VIMReleaseNameForGuest(NSString *guest) {
    return @{@"win2022":@"Server 2022",@"win11":@"11",@"win10":@"10",@"win7":@"7",@"vista":@"Vista",@"winxp":@"XP",
             @"tiger":@"Tiger",@"leopard":@"Leopard",@"snowleopard":@"Snow Leopard",@"lion":@"Lion",
             @"mountainlion":@"Mountain Lion",@"mavericks":@"Mavericks",@"yosemite":@"Yosemite",
             @"elcapitan":@"El Capitan",@"sierra":@"Sierra",@"highsierra":@"High Sierra",@"mojave":@"Mojave",
             @"catalina":@"Catalina",@"bigsur":@"Big Sur",@"monterey":@"Monterey",@"ventura":@"Ventura",
             @"sonoma":@"Sonoma",@"sequoia":@"Sequoia",@"tahoe":@"Tahoe"}[guest?:@""];
}

/// Full marketing title, e.g. "macOS Monterey 12".
NS_INLINE NSString *VIMSystemTitleForGuest(NSString *guest) {
    return @{@"win2022":@"Windows Server 2022",@"win11":@"Windows 11",@"win10":@"Windows 10",@"win7":@"Windows 7",@"vista":@"Windows Vista",@"winxp":@"Windows XP",
             @"tiger":@"Mac OS X Tiger 10.4",@"leopard":@"Mac OS X Leopard 10.5",@"snowleopard":@"Mac OS X Snow Leopard 10.6",
             @"lion":@"Mac OS X Lion 10.7",@"mountainlion":@"OS X Mountain Lion 10.8",@"mavericks":@"OS X Mavericks 10.9",
             @"yosemite":@"OS X Yosemite 10.10",@"elcapitan":@"OS X El Capitan 10.11",@"sierra":@"macOS Sierra 10.12",
             @"highsierra":@"macOS High Sierra 10.13",@"mojave":@"macOS Mojave 10.14",@"catalina":@"macOS Catalina 10.15",
             @"bigsur":@"macOS Big Sur 11",@"monterey":@"macOS Monterey 12",@"ventura":@"macOS Ventura 13",
             @"sonoma":@"macOS Sonoma 14",@"sequoia":@"macOS Sequoia 15",@"tahoe":@"macOS Tahoe 26"}[guest?:@""];
}

/// Apple's installer application bundle identifier for an assistant guest.
NS_INLINE NSString *VIMInstallAssistantBundleIdentifier(NSString *guest) {
    return @{@"bigsur":@"com.apple.InstallAssistant.macOSBigSur",@"monterey":@"com.apple.InstallAssistant.macOSMonterey",
             @"ventura":@"com.apple.InstallAssistant.macOSVentura",@"sonoma":@"com.apple.InstallAssistant.macOSSonoma",
             @"sequoia":@"com.apple.InstallAssistant.macOSSequoia",@"tahoe":@"com.apple.InstallAssistant.macOSTahoe"}[guest?:@""];
}

/// Apple's installer application name, e.g. "Install macOS Monterey.app".
NS_INLINE NSString *VIMInstallAssistantAppName(NSString *guest) {
    NSString *release=VIMReleaseNameForGuest(guest);
    return release&&(VIMIsAssistantGuest(guest)||[@[@"highsierra",@"mojave",@"catalina"] containsObject:guest])?
        [NSString stringWithFormat:@"Install macOS %@.app",release]:nil;
}
