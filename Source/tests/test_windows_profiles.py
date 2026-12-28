"""Host Windows hardware profile, continuous NT version model, validation, and QEMU dry-run tests."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_DIR = REPO_ROOT / "Source"
VIM_DIR = SOURCE_DIR / "VirtualIntelMac"
QEMU_BIN = SOURCE_DIR / "Build" / "QEMU-arm64" / "qemu-system-x86_64"
BIOS_DIR = SOURCE_DIR / "Build" / "QEMU-arm64" / "pc-bios"
PREBUILT_FW_DIR = SOURCE_DIR / "prebuilt" / "firmware"


OBJC_PROBE = r'''
#import <Cocoa/Cocoa.h>
#import "VIMGuestFamilies.h"
#import "VIMHostAudio.h"
#import "VIMImageSlots.h"
#import "VIMMachineValidation.h"
#import "VIMOSNaming.h"
#import "VIMWindowGeometry.h"
#import "VIMWindowsProfiles.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

// The ChimeraVM default is VMware SVGA. Exercise the explicit VGA/Neptune
// choices for the same guest builds as well, including migrated packages.
static NSString *profile_gpu_with_override(NSDictionary *profile, NSString *gpu) {
    NSDictionary *config = @{@"GuestBuild": profile[@"GuestBuild"],
                             @"GuestArch": profile[@"GuestArch"],
                             @"WindowsGPU": gpu};
    return VIMWindowsResolvedProfile(profile[@"Guest"], config, YES, NO)[@"WindowsGPU"];
}

static int check_parse(NSString *raw, NSString *guest, NSString *arch,
                       NSUInteger expMaj, NSUInteger expMin, NSUInteger expBuild, NSUInteger expRev,
                       BOOL expHasBuild, const char *label) {
    VIMWindowsNTVersion v = {0, 0, 0, 0};
    BOOL hasBuild = NO;
    BOOL ok = VIMWindowsParseNTVersionString(raw, guest, arch, &v, &hasBuild);
    if (!ok || v.major != expMaj || v.minor != expMin || v.build != expBuild ||
        v.revision != expRev || hasBuild != expHasBuild) {
        fprintf(stderr, "FAIL parse %s (%s): ok=%d got=%lu.%lu.%lu.%lu hasBuild=%d exp=%lu.%lu.%lu.%lu hasBuild=%d\n",
                label, raw.UTF8String, ok,
                (unsigned long)v.major, (unsigned long)v.minor, (unsigned long)v.build, (unsigned long)v.revision, hasBuild,
                (unsigned long)expMaj, (unsigned long)expMin, (unsigned long)expBuild, (unsigned long)expRev, expHasBuild);
        return 1;
    }
    return 0;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        // 1. All 11 canonical Windows guest identifiers unified across VIMGuestFamilies.
        NSArray<NSString *> *winGuests = @[@"win2k", @"winxp", @"longhorn", @"vista", @"win7",
                                           @"win8", @"win81", @"win10", @"win11", @"win2022", @"windows"];
        NSArray<NSString *> *supported = VIMSupportedGuests();
        for (NSString *g in winGuests) {
            EXPECT(VIMIsWindowsGuest(g), "VIMIsWindowsGuest covers every canonical Windows family");
            EXPECT([supported containsObject:g], "VIMSupportedGuests covers every canonical Windows family");
            EXPECT(VIMReleaseNameForGuest(g).length > 0, "VIMReleaseNameForGuest non-empty");
            EXPECT(VIMSystemTitleForGuest(g).length > 0, "VIMSystemTitleForGuest non-empty");
        }
        EXPECT(!VIMIsWindowsGuest(@"tahoe"), "macOS is not Windows");

        // 2. Strict NT version string parser (zero [integerValue] misparsing bugs!).
        if (check_parse(@"5.0.2195", @"win2k", nil, 5, 0, 2195, 0, YES, "win2k")) return 1;
        if (check_parse(@"5.1.2250", @"winxp", nil, 5, 1, 2250, 0, YES, "whistler")) return 1;
        if (check_parse(@"5.1.2600.5512", @"winxp", nil, 5, 1, 2600, 5512, YES, "xp-sp3-ubr")) return 1;
        if (check_parse(@"5.2.3790", @"winxp", @"x64", 5, 2, 3790, 0, YES, "xp-x64")) return 1;
        if (check_parse(@"6.0.3683", @"longhorn", nil, 6, 0, 3683, 0, YES, "lh-3683")) return 1;
        if (check_parse(@"6.0.4074", @"longhorn", nil, 6, 0, 4074, 0, YES, "lh-4074-not-6")) return 1;
        if (check_parse(@"6.0.5270", @"longhorn", nil, 6, 0, 5270, 0, YES, "lh-5270")) return 1;
        if (check_parse(@"6.4.9841", @"win10", nil, 6, 4, 9841, 0, YES, "tp-6.4.9841")) return 1;
        if (check_parse(@"NT 6.4.9879", @"win10", nil, 6, 4, 9879, 0, YES, "nt-prefix-6.4")) return 1;
        if (check_parse(@"10.0.9926", @"win10", nil, 10, 0, 9926, 0, YES, "tp-10.0.9926")) return 1;
        if (check_parse(@"10.0.22621.3007", @"win11", nil, 10, 0, 22621, 3007, YES, "win11-ubr-not-10")) return 1;
        if (check_parse(@"10.0.28000", @"win11", nil, 10, 0, 28000, 0, YES, "win11-26h1")) return 1;
        if (check_parse(@"10.0.30000", @"windows", nil, 10, 0, 30000, 0, YES, "future-30000")) return 1;
        if (check_parse(@"11.0.32000", @"windows", nil, 11, 0, 32000, 0, YES, "future-nt11")) return 1;

        // 2-part NT versions report hasBuild=NO so GuestVersion+GuestBuild merge works.
        if (check_parse(@"6.4", @"win10", nil, 6, 4, 0, 0, NO, "two-part-6.4")) return 1;
        if (check_parse(@"10.0", @"win11", nil, 10, 0, 0, 0, NO, "two-part-10.0")) return 1;
        if (check_parse(@"8.0", @"win8", nil, 6, 2, 9200, 0, YES, "alias-8.0")) return 1;
        if (check_parse(@"8.1", @"win81", nil, 6, 3, 9600, 0, YES, "alias-8.1")) return 1;

        // Pure numeric builds infer (major, minor) accurately across all eras.
        if (check_parse(@"2195", @"windows", nil, 5, 0, 2195, 0, YES, "num-2195")) return 1;
        if (check_parse(@"2250", @"windows", nil, 5, 1, 2250, 0, YES, "num-2250")) return 1;
        if (check_parse(@"3790", @"winxp", @"x64", 5, 2, 3790, 0, YES, "num-3790")) return 1;
        if (check_parse(@"3683", @"longhorn", nil, 6, 0, 3683, 0, YES, "num-3683-lh")) return 1;
        if (check_parse(@"4074", @"windows", nil, 6, 0, 4074, 0, YES, "num-4074")) return 1;
        if (check_parse(@"8102", @"windows", nil, 6, 2, 8102, 0, YES, "num-8102")) return 1;
        if (check_parse(@"9431", @"windows", nil, 6, 3, 9431, 0, YES, "num-9431")) return 1;
        if (check_parse(@"9841", @"windows", nil, 6, 4, 9841, 0, YES, "num-9841")) return 1;
        if (check_parse(@"9926", @"windows", nil, 10, 0, 9926, 0, YES, "num-9926")) return 1;
        if (check_parse(@"22631", @"windows", nil, 10, 0, 22631, 0, YES, "num-22631")) return 1;
        if (check_parse(@"30000", @"windows", nil, 10, 0, 30000, 0, YES, "num-30000")) return 1;

        // Marketing aliases & Win10/Win11 disambiguation.
        if (check_parse(@"1507", @"win10", nil, 10, 0, 10240, 0, YES, "alias-1507")) return 1;
        if (check_parse(@"1809", @"win10", nil, 10, 0, 17763, 0, YES, "alias-1809")) return 1;
        if (check_parse(@"21h2", @"win10", nil, 10, 0, 19044, 0, YES, "alias-win10-21h2")) return 1;
        if (check_parse(@"22h2", @"win10", nil, 10, 0, 19045, 0, YES, "alias-win10-22h2")) return 1;
        if (check_parse(@"21h2", @"win11", nil, 10, 0, 22000, 0, YES, "alias-win11-21h2")) return 1;
        if (check_parse(@"22h2", @"win11", nil, 10, 0, 22621, 0, YES, "alias-win11-22h2")) return 1;
        if (check_parse(@"23h2", @"win11", nil, 10, 0, 22631, 0, YES, "alias-win11-23h2")) return 1;
        if (check_parse(@"24h2", @"win11", nil, 10, 0, 26100, 0, YES, "alias-win11-24h2")) return 1;
        if (check_parse(@"25h2", @"win11", nil, 10, 0, 26200, 0, YES, "alias-win11-25h2")) return 1;
        if (check_parse(@"26h1", @"win11", nil, 10, 0, 28000, 0, YES, "alias-win11-26h1")) return 1;
        if (check_parse(@"1803", @"win2k", nil, 5, 0, 1803, 0, YES, "win2k-numeric-1803")) return 1;

        // Invalid / garbage version strings MUST fail cleanly.
        for (NSString *bad in @[@"", @"   ", @"not a version", @"10..22621", @"6.0.4074.",
                                @".2600", @"6.0.4074.abc", @"-1", @"0", @"10.0.0",
                                @"1.2.3.4.5", @"2.0.1000", @"10.0.9999999"]) {
            EXPECT(!VIMWindowsParseNTVersionString(bad, @"win10", nil, NULL, NULL), "reject garbage version string");
        }
        // Booleans and invalid NSNumbers MUST fail cleanly.
        EXPECT(!VIMWindowsExtractIntegerNumber(@YES, 1, 999999, NULL), "reject @YES boolean");
        EXPECT(!VIMWindowsExtractIntegerNumber(@NO, 1, 999999, NULL), "reject @NO boolean");
        EXPECT(!VIMWindowsExtractIntegerNumber(@0, 1, 999999, NULL), "reject 0");
        EXPECT(!VIMWindowsExtractIntegerNumber(@(-5), 1, 999999, NULL), "reject negative");
        EXPECT(!VIMWindowsExtractIntegerNumber(@3.14, 1, 999999, NULL), "reject float");
        EXPECT(VIMWindowsExtractIntegerNumber(@26100, 1, 999999, NULL), "accept integer build");

        // 2-part GuestVersion merges with GuestBuild.
        VIMWindowsNTVersion merged = VIMWindowsResolveNTVersion(@"win10", @{@"GuestVersion": @"6.4", @"GuestBuild": @"9879"});
        EXPECT(merged.major == 6 && merged.minor == 4 && merged.build == 9879, "merge 2-part GuestVersion with GuestBuild");

        // 3. Full historical-to-future era hardware matrix.

        // 3a. Windows 2000 (5.0.2195)
        NSDictionary *w2k = VIMWindowsResolvedProfile(@"win2k", @{}, YES, NO);
        EXPECT([w2k[@"GuestArch"] isEqual:@"x86"], "Win2k x86");
        EXPECT([w2k[@"GuestVersion"] isEqual:@"5.0.2195"], "Win2k 5.0.2195");
        EXPECT([w2k[@"MachineArgument"] isEqual:@"pc,hpet=off"], "Win2k pc,hpet=off");
        EXPECT([w2k[@"StorageBus"] isEqual:@"ide"], "Win2k IDE");
        EXPECT([w2k[@"NetworkAdapter"] isEqual:@"rtl8139"], "Win2k rtl8139");
        EXPECT([w2k[@"AudioDevice"] isEqual:@"ac97"], "Win2k ac97");
        EXPECT([w2k[@"WindowsGPU"] isEqual:@"vmware-svga"], "Win2k default VMware SVGA");
        EXPECT([profile_gpu_with_override(w2k, @"vga") isEqual:@"vga"], "Win2k vga");
        EXPECT([w2k[@"CPUModel"] isEqual:@"coreduo,vendor=GenuineIntel,+sse2,-nx,-monitor"], "Win2k CPU without NX");
        EXPECT([w2k[@"HyperVFlags"] isEqual:@""], "Win2k no HV");
        EXPECT(![w2k[@"UsesUSB3"] boolValue], "Win2k no USB3");
        EXPECT([w2k[@"DefaultMemoryMiB"] unsignedIntegerValue] == 2048, "Win2k 2048 MiB");
        EXPECT([w2k[@"DefaultCPUCount"] unsignedIntegerValue] == 2, "Win2k 2 vCPU");

        // 3b. XP Whistler Preview (5.1.2250) & XP SP3 x86 (5.1.2600)
        NSDictionary *whistler = VIMWindowsResolvedProfile(@"winxp", @{@"GuestVersion": @"5.1.2250"}, YES, NO);
        EXPECT([whistler[@"CPUModel"] isEqual:@"coreduo,vendor=GenuineIntel,+sse2,-nx,-monitor"], "Whistler < 2600 no NX");
        NSDictionary *xp = VIMWindowsResolvedProfile(@"winxp", @{@"GuestArch": @"x86", @"GuestBuild": @"2600"}, YES, NO);
        EXPECT([xp[@"GuestArch"] isEqual:@"x86"], "XP x86");
        EXPECT([xp[@"MachineArgument"] isEqual:@"pc,hpet=off,max-ram-below-4g=3G"], "XP preserves the 3 GiB low RAM limit");
        EXPECT([xp[@"StorageBus"] isEqual:@"ide"], "XP IDE");
        EXPECT([xp[@"NetworkAdapter"] isEqual:@"rtl8139"], "XP rtl8139");
        EXPECT([xp[@"AudioDevice"] isEqual:@"ac97"], "XP ac97");
        EXPECT([xp[@"WindowsGPU"] isEqual:@"vmware-svga"], "XP default VMware SVGA");
        EXPECT([profile_gpu_with_override(xp, @"vga") isEqual:@"vga"], "XP vga");
        EXPECT([xp[@"CPUModel"] isEqual:@"coreduo,vendor=GenuineIntel,+sse2,+nx,-monitor"], "XP x86 coreduo+nx");
        EXPECT([xp[@"HyperVFlags"] isEqual:@""], "XP no HV");
        EXPECT(![xp[@"UsesUSB3"] boolValue], "XP no USB3");
        EXPECT([VIMWindowsChipset(@"winxp", @{@"MachineChipset": @"q35"}) isEqual:@"pc"], "XP forces pc against Q35");

        // 3c. XP Professional x64 / Server 2003 x64 (5.2.3790) — MUST NOT be locked to x86 or 32-bit coreduo!
        NSDictionary *xp64 = VIMWindowsResolvedProfile(@"winxp", @{@"GuestArch": @"x64"}, YES, NO);
        EXPECT([xp64[@"GuestArch"] isEqual:@"x64"], "XP x64 honors GuestArch=x64");
        EXPECT([xp64[@"GuestVersion"] isEqual:@"5.2.3790"], "XP x64 defaults to 5.2.3790");
        EXPECT([xp64[@"CPUModel"] hasPrefix:@"Penryn,"], "XP x64 uses 64-bit Penryn, NOT 32-bit coreduo");
        EXPECT([xp64[@"MachineArgument"] isEqual:@"pc,hpet=off,max-ram-below-4g=3G"], "XP x64 preserves the 3 GiB low RAM limit");
        EXPECT([xp64[@"StorageBus"] isEqual:@"ide"], "XP x64 IDE");
        EXPECT([xp64[@"NetworkAdapter"] isEqual:@"rtl8139"], "XP x64 rtl8139");
        EXPECT([xp64[@"AudioDevice"] isEqual:@"ac97"], "XP x64 ac97");
        EXPECT([xp64[@"WindowsGPU"] isEqual:@"vmware-svga"], "XP x64 default VMware SVGA");
        EXPECT([profile_gpu_with_override(xp64, @"vga") isEqual:@"vga"], "XP x64 vga");
        EXPECT([xp64[@"HyperVFlags"] isEqual:@""], "XP x64 no HV");
        EXPECT([xp64[@"DefaultMemoryMiB"] unsignedIntegerValue] == 3072, "XP x64 defaults to 3072 MiB");
        EXPECT([xp64[@"DefaultCPUCount"] unsignedIntegerValue] == 2, "XP x64 defaults to 2 vCPU");
        EXPECT(VIMWindowsEffectiveMemoryMiB(@"winxp", @{@"GuestArch": @"x64"}, 4096, 65536) == 4096,
               "XP x64 accepts an explicit 4096 MiB despite the 3 GiB low-memory split");
        EXPECT([xp64[@"DefaultDiskGiB"] unsignedIntegerValue] == 64, "XP x64 64 GiB");

        // 3d. Longhorn Pre-Reset (6.0.4074) vs Post-Reset (6.0.5270)
        NSDictionary *lhPre = VIMWindowsResolvedProfile(@"longhorn", @{@"GuestBuild": @"6.0.4074"}, YES, NO);
        EXPECT([lhPre[@"GuestVersion"] isEqual:@"6.0.4074"], "Longhorn 4074 dotted parsed accurately");
        EXPECT([lhPre[@"GuestBuild"] unsignedIntegerValue] == 4074, "Longhorn 4074 build == 4074 (not 6!)");
        EXPECT([lhPre[@"MachineArgument"] isEqual:@"pc,hpet=off"], "Longhorn 4074 pc,hpet=off");
        EXPECT([lhPre[@"StorageBus"] isEqual:@"ide"], "Longhorn 4074 IDE");
        EXPECT([lhPre[@"NetworkAdapter"] isEqual:@"rtl8139"], "Longhorn 4074 rtl8139");
        EXPECT([lhPre[@"AudioDevice"] isEqual:@"ac97"], "Longhorn 4074 ac97");
        EXPECT([lhPre[@"WindowsGPU"] isEqual:@"vmware-svga"], "Longhorn 4074 default VMware SVGA");
        EXPECT([profile_gpu_with_override(lhPre, @"vga") isEqual:@"vga"], "Longhorn 4074 vga");
        EXPECT([lhPre[@"HyperVFlags"] isEqual:@""], "Longhorn 4074 no HV");
        EXPECT(![lhPre[@"RequiresLegacyModernHTTPS"] boolValue], "Longhorn 4074 not legacy Vista HTTPS");
        EXPECT([VIMWindowsChipset(@"longhorn", @{@"GuestBuild": @"4074", @"MachineChipset": @"q35"}) isEqual:@"pc"], "Longhorn 4074 locked to pc");

        NSDictionary *lhPost = VIMWindowsResolvedProfile(@"longhorn", @{@"GuestVersion": @"6.0.5270"}, YES, NO);
        EXPECT([lhPost[@"GuestBuild"] unsignedIntegerValue] == 5270, "Longhorn 5270 build");
        EXPECT([lhPost[@"MachineArgument"] isEqual:@"pc,hpet=on"], "Longhorn 5270 hpet=on");
        EXPECT([lhPost[@"StorageBus"] isEqual:@"ahci"], "Longhorn 5270 inbox AHCI (>=5219)");
        EXPECT([lhPost[@"NetworkAdapter"] isEqual:@"e1000"], "Longhorn 5270 inbox e1000 (>=5219)");
        EXPECT([lhPost[@"AudioDevice"] isEqual:@"usb-audio"], "Longhorn 5270 usb-audio (5219..6499)");
        EXPECT([lhPost[@"WindowsGPU"] isEqual:@"vmware-svga"], "Longhorn 5270 default VMware SVGA");
        EXPECT([profile_gpu_with_override(lhPost, @"vga") isEqual:@"vga"], "Longhorn 5270 pre-Vista vga (<6000)");
        EXPECT([lhPost[@"CPUModel"] hasPrefix:@"Penryn,"], "Longhorn 5270 Penryn");
        EXPECT([lhPost[@"HyperVFlags"] isEqual:@""], "Longhorn 5270 no HV (<6000)");
        EXPECT(![lhPost[@"UsesUSB3"] boolValue], "Longhorn 5270 no USB3");

        // 3e. Vista RTM (6000) & SP2 (6002, legacy empty config)
        NSDictionary *vistaLegacy = VIMWindowsResolvedProfile(@"vista", @{}, YES, NO);
        EXPECT([vistaLegacy[@"GuestArch"] isEqual:@"x64"], "Legacy Vista defaults x64");
        EXPECT([vistaLegacy[@"GuestBuild"] unsignedIntegerValue] == 6002, "Legacy Vista build 6002");
        EXPECT([vistaLegacy[@"MachineArgument"] isEqual:@"pc,hpet=on"], "Vista pc,hpet=on");
        EXPECT([vistaLegacy[@"StorageBus"] isEqual:@"ahci"], "Vista AHCI");
        EXPECT([vistaLegacy[@"NetworkAdapter"] isEqual:@"e1000"], "Vista e1000");
        EXPECT([vistaLegacy[@"AudioDevice"] isEqual:@"usb-audio"], "Vista usb-audio");
        EXPECT([vistaLegacy[@"WindowsGPU"] isEqual:@"vmware-svga"], "Vista default VMware SVGA");
        EXPECT([profile_gpu_with_override(vistaLegacy, @"neptune") isEqual:@"neptune"], "Vista neptune");
        EXPECT([vistaLegacy[@"CPUModel"] hasPrefix:@"Penryn,"], "Vista Penryn");
        EXPECT([vistaLegacy[@"HyperVFlags"] isEqual:@",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex"], "Vista safe 5 HV flags");
        EXPECT([vistaLegacy[@"RequiresLegacyModernHTTPS"] boolValue], "Vista legacy HTTPS");

        // 3f. Win7 Beta (6519), Win7 RTM (7600 no AVX!), Win7 SP1 (7601 baseline)
        NSDictionary *win7Beta = VIMWindowsResolvedProfile(@"win7", @{@"GuestVersion": @"6.1.6519"}, YES, NO);
        EXPECT([win7Beta[@"AudioDevice"] isEqual:@"intel-hda"], "Win7 Beta >=6500 intel-hda");
        EXPECT([win7Beta[@"CPUModel"] hasPrefix:@"Penryn,"], "Win7 Beta Penryn");
        EXPECT([win7Beta[@"HyperVFlags"] isEqual:@",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex"], "Win7 Beta <7600 safe 5 HV");

        NSDictionary *win7RTM = VIMWindowsResolvedProfile(@"win7", @{@"GuestVersion": @"6.1.7600"}, YES, NO);
        EXPECT([win7RTM[@"CPUModel"] hasPrefix:@"Penryn,"], "Win7 RTM 7600 has no AVX/XSAVE -> Penryn");
        EXPECT([win7RTM[@"HyperVFlags"] isEqual:@",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_tlbflush,hv_frequencies"], "Win7 RTM 6 HV flags");

        NSString *expectedUserlandFeatures =
            @"+adx,+rdseed,+sha-ni,+clflushopt,+clwb,+vaes,+vpclmulqdq,"
             "+rdpid,+serialize,+wbnoinvd,+fzrm,+xgetbv1,+avx-vnni,+gfni";
        NSString *expectedKernelFeatures =
            @"+umip,+arch-capabilities,+spec-ctrl,"
             "+rdctl-no,+ibrs-all,+mds-no,+ssb-no,+skip-l1dfl-vmentry,"
             "+pschange-mc-no,+taa-no,+sbdr-ssdp-no,+fbsdp-no,+psdp-no,"
             "+bhi-no,+pbrsb-no,+gds-no,+rfds-no";
        NSString *expectedModernFeatures =
            [NSString stringWithFormat:@"%@,%@", expectedUserlandFeatures, expectedKernelFeatures];
        NSString *expectedWin7SP1CPU =
            [@"Haswell-noTSX,stepping=4,vendor=GenuineIntel,+pcid,-tsc-deadline,-invpcid,"
             stringByAppendingString:expectedUserlandFeatures];
        NSString *expectedWin8CPU =
            [@"Haswell-noTSX,stepping=4,vendor=GenuineIntel,+3dnowprefetch,+pcid,-tsc-deadline,-invpcid,"
             stringByAppendingString:expectedUserlandFeatures];
        NSString *expectedWin10CPU =
            [@"Haswell-noTSX,stepping=4,vendor=GenuineIntel,+3dnowprefetch,+pcid,-tsc-deadline,-invpcid,"
             stringByAppendingString:expectedModernFeatures];

        NSDictionary *win7Legacy = VIMWindowsResolvedProfile(@"win7", @{}, YES, NO);
        EXPECT([win7Legacy[@"GuestArch"] isEqual:@"x64"], "Legacy Win7 x64");
        EXPECT([win7Legacy[@"CPUModel"] isEqual:expectedWin7SP1CPU], "Win7 SP1 gets userland-only modern non-AVX-512 ISA");
        EXPECT(![win7Legacy[@"CPUModel"] containsString:@"+umip"] &&
               ![win7Legacy[@"CPUModel"] containsString:@"+arch-capabilities"] &&
               ![win7Legacy[@"CPUModel"] containsString:@"+spec-ctrl"],
               "Win7 SP1 omits UMIP and kernel mitigation flags");
        EXPECT([win7Legacy[@"HyperVFlags"] isEqual:@",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_tlbflush,hv_frequencies"], "Win7 SP1 6 HV flags");
        EXPECT([win7Legacy[@"StorageBus"] isEqual:@"ahci"], "Win7 SP1 AHCI");
        EXPECT([win7Legacy[@"NetworkAdapter"] isEqual:@"e1000"], "Win7 SP1 e1000");
        EXPECT([win7Legacy[@"AudioDevice"] isEqual:@"intel-hda"], "Win7 SP1 intel-hda");
        EXPECT(![win7Legacy[@"UsesUSB3"] boolValue], "Win7 SP1 no USB3");

        // 3g. Win8 early M3 (7955 < 8102) vs Win8 DP (8102) / CP (8250) / RTM (9200)
        NSDictionary *win8Early = VIMWindowsResolvedProfile(@"win8", @{@"GuestVersion": @"6.2.7955", @"GuestArch": @"x64"}, YES, NO);
        EXPECT(![win8Early[@"UsesUSB3"] boolValue], "Win8 7955 pre-xHCI");
        EXPECT([win8Early[@"MachineChipset"] isEqual:@"pc"], "Win8 7955 pc");
        EXPECT([win8Early[@"NetworkAdapter"] isEqual:@"e1000"], "Win8 7955 e1000");
        EXPECT([win8Early[@"CPUModel"] isEqual:expectedWin7SP1CPU], "Win8 7955 gets userland-only modern ISA");
        EXPECT([VIMImageUSBBusForConfiguration(@"win8", @{@"GuestVersion": @"6.2.7955"}) isEqual:@"usb.0"], "Win8 7955 image bus usb.0");

        for (NSString *b in @[@"6.2.8102", @"6.2.8250", @"6.2.8400", @"6.2.9200"]) {
            NSDictionary *p = VIMWindowsResolvedProfile(@"win8", @{@"GuestVersion": b, @"GuestArch": @"x64"}, YES, NO);
            EXPECT([p[@"UsesUSB3"] boolValue], "Win8 DP+ USB3");
            EXPECT([p[@"MachineChipset"] isEqual:@"q35"], "Win8 DP+ x64 Q35");
            EXPECT([p[@"NetworkAdapter"] isEqual:@"e1000e"], "Win8 DP+ e1000e");
            EXPECT([p[@"AudioDevice"] isEqual:@"ich9-intel-hda"], "Win8 DP+ x64 ich9-intel-hda");
            EXPECT([p[@"CPUModel"] isEqual:expectedWin8CPU], "Win8 DP+ gets userland-only modern ISA");
            EXPECT([p[@"HyperVFlags"] containsString:@"hv_stimer"], "Win8 DP+ synic/stimer");
            EXPECT(![p[@"HyperVFlags"] containsString:@"hv_stimer_direct"], "Win8 DP+ no stimer_direct");
            EXPECT(![p[@"HasInboxNVMe"] boolValue], "Win8 no inbox NVMe (<9431)");
            EXPECT([p[@"SupportsOVMF64"] boolValue], "Win8 DP+ x64 supports OVMF64");
        }

        // 3h. Win8.1 Preview (9431) & Update (9600)
        NSDictionary *win81Prev = VIMWindowsResolvedProfile(@"win81", @{@"GuestVersion": @"6.3.9431", @"GuestArch": @"x64"}, YES, NO);
        EXPECT([win81Prev[@"HasInboxNVMe"] boolValue], "Win8.1 Preview 9431 inbox NVMe");
        EXPECT([win81Prev[@"MachineChipset"] isEqual:@"q35"], "Win8.1 Preview Q35");
        EXPECT([win81Prev[@"StorageBus"] isEqual:@"ahci"], "Win8.1 stays on AHCI by default");
        EXPECT([win81Prev[@"CPUModel"] isEqual:expectedWin8CPU], "Win8.1 gets userland-only modern ISA");

        // 3i. 2014 Windows Technical Preview (6.4.9841) & 2015 Win10 TP (10.0.9926)
        NSDictionary *tp64 = VIMWindowsResolvedProfile(@"win10", @{@"GuestVersion": @"6.4.9841", @"GuestArch": @"x64"}, YES, NO);
        EXPECT([tp64[@"Major"] unsignedIntegerValue] == 6 && [tp64[@"Minor"] unsignedIntegerValue] == 4, "6.4.9841 major.minor");
        EXPECT([tp64[@"GuestBuild"] unsignedIntegerValue] == 9841, "6.4.9841 build");
        EXPECT([VIMWindowsDefaultOSVersionStringForConfiguration(@"win10", @{@"GuestVersion": @"6.4.9841"}) isEqual:@"6.4"], "6.4 default OS version");
        EXPECT([tp64[@"MachineChipset"] isEqual:@"q35"], "6.4.9841 Q35");
        EXPECT([tp64[@"StorageBus"] isEqual:@"ahci"], "6.4.9841 pre-10240 stays on AHCI");
        EXPECT([tp64[@"UsesUSB3"] boolValue], "6.4.9841 USB3");
        EXPECT([tp64[@"HasInboxNVMe"] boolValue], "6.4.9841 NVMe");
        EXPECT([tp64[@"NetworkAdapter"] isEqual:@"e1000e"], "6.4.9841 e1000e");
        EXPECT([tp64[@"CPUModel"] isEqual:expectedWin8CPU], "6.4.9841 gets userland-only modern ISA");
        EXPECT([tp64[@"HyperVFlags"] containsString:@"hv_stimer"] && ![tp64[@"HyperVFlags"] containsString:@"hv_stimer_direct"], "6.4.9841 HV tier");

        NSDictionary *tp10 = VIMWindowsResolvedProfile(@"win10", @{@"GuestVersion": @"10.0.9926", @"GuestArch": @"x64"}, YES, NO);
        EXPECT([tp10[@"Major"] unsignedIntegerValue] == 10 && [tp10[@"GuestBuild"] unsignedIntegerValue] == 9926, "10.0.9926 TP");
        EXPECT([tp10[@"MachineChipset"] isEqual:@"q35"] && [tp10[@"UsesUSB3"] boolValue], "10.0.9926 Q35+USB3");
        EXPECT([tp10[@"StorageBus"] isEqual:@"ahci"], "10.0.9926 pre-10240 stays on AHCI");
        EXPECT([tp10[@"CPUModel"] isEqual:expectedWin8CPU], "10.0.9926 TP (< 10240) gets userland-only modern ISA");

        // 3j. Win10 1507 (x86) vs 1809/22H2 (x64)
        NSDictionary *w10_1507_x86 = VIMWindowsResolvedProfile(@"win10", @{@"GuestArch": @"x86", @"GuestBuild": @"1507"}, YES, NO);
        EXPECT([w10_1507_x86[@"GuestBuild"] unsignedIntegerValue] == 10240, "1507 -> 10240");
        EXPECT([w10_1507_x86[@"MachineChipset"] isEqual:@"pc"], "Win10 x86 pc");
        EXPECT([w10_1507_x86[@"StorageBus"] isEqual:@"ahci"], "Win10 x86 on pc stays on AHCI");
        EXPECT([w10_1507_x86[@"AudioDevice"] isEqual:@"intel-hda"], "Win10 x86 pc intel-hda");
        EXPECT([w10_1507_x86[@"UsesUSB3"] boolValue], "Win10 x86 USB3");
        EXPECT([w10_1507_x86[@"CPUModel"] isEqual:expectedWin10CPU], "Win10 1507 x86 gets modern Intel non-AVX-512 ISA");
        EXPECT(![w10_1507_x86[@"HyperVFlags"] containsString:@"hv_stimer_direct"], "1507 no stimer_direct");

        NSDictionary *w10_22h2 = VIMWindowsResolvedProfile(@"win10", @{@"GuestArch": @"x64", @"GuestBuild": @"22h2"}, YES, NO);
        EXPECT([w10_22h2[@"GuestBuild"] unsignedIntegerValue] == 19045, "Win10 22h2 -> 19045");
        EXPECT([w10_22h2[@"StorageBus"] isEqual:@"nvme"], "Win10 x64 Q35 defaults to NVMe");
        EXPECT([w10_22h2[@"CPUModel"] isEqual:expectedWin10CPU], "Win10 22H2 x64 gets modern Intel non-AVX-512 ISA");
        EXPECT([w10_22h2[@"HyperVFlags"] containsString:@"hv_stimer_direct"] &&
               [w10_22h2[@"HyperVFlags"] containsString:@"hv_tlbflush_ext"], "Win10 1809+ HV tier");
        EXPECT([VIMWindowsStorageBus(@"win10", @{@"GuestArch": @"x64", @"GuestBuild": @"19045", @"StorageBus": @"ahci"}) isEqual:@"ahci"],
               "Existing Win10 x64 VM with explicit StorageBus=ahci stays on AHCI");
        EXPECT([VIMWindowsStorageBus(@"win10", @{@"GuestArch": @"x64", @"GuestBuild": @"19045", @"MachineChipset": @"pc"}) isEqual:@"ahci"],
               "Win10 x64 forced to pc chipset stays on AHCI");
        EXPECT([VIMWindowsStorageBus(@"win11", @{@"GuestArch": @"x64", @"GuestBuild": @"26100"}) isEqual:@"nvme"],
               "Win11 x64 Q35 defaults to NVMe");
        EXPECT([VIMWindowsStorageBus(@"win11", @{@"GuestArch": @"x64", @"GuestBuild": @"26100", @"StorageBus": @"ahci"}) isEqual:@"ahci"],
               "Existing Win11 x64 VM with explicit StorageBus=ahci stays on AHCI");

        // 3l. OVMF default policy, explicit SeaBIOS override, boot-order priority, and canonical single-device NVMe topology
        EXPECT(VIMWindowsDefaultUEFIForProfile(@"win8", @"x64", 9200, YES), "Win8 x64 + UEFI boot defaults UEFI ON");
        EXPECT(VIMWindowsDefaultUEFIForProfile(@"win81", @"x64", 9600, YES), "Win8.1 x64 + UEFI boot defaults UEFI ON");
        EXPECT(VIMWindowsDefaultUEFIForProfile(@"win10", @"x64", 19045, YES), "Win10 x64 + UEFI boot defaults UEFI ON");
        EXPECT(VIMWindowsDefaultUEFIForProfile(@"win11", @"x64", 26100, YES), "Win11 x64 + UEFI boot defaults UEFI ON");
        EXPECT(!VIMWindowsDefaultUEFIForProfile(@"win10", @"x64", 19045, NO), "Win10 x64 without UEFI boot defaults UEFI OFF");
        EXPECT(!VIMWindowsDefaultUEFIForProfile(@"win10", @"x86", 19045, YES), "Win10 x86 defaults UEFI OFF");
        EXPECT(!VIMWindowsDefaultUEFIForProfile(@"win81", @"x86", 9600, YES), "Win8.1 x86 defaults UEFI OFF");
        EXPECT(!VIMWindowsDefaultUEFIForProfile(@"win7", @"x64", 7601, YES), "Win7 x64 defaults UEFI OFF");
        EXPECT(!VIMWindowsDefaultUEFIForProfile(@"vista", @"x64", 6002, YES), "Vista x64 defaults UEFI OFF");
        EXPECT(!VIMWindowsDefaultUEFIForProfile(@"winxp", @"x86", 2600, YES), "XP x86 defaults UEFI OFF");
        EXPECT([VIMWindowsFirmwareSource(@"win10", @{@"GuestArch": @"x64", @"GuestBuild": @"19045"}) isEqual:@"ovmf-x64"],
               "Win10 x64 defaults FirmwareSource to ovmf-x64 when omitted");
        EXPECT([VIMWindowsFirmwareSource(@"win81", @{@"GuestArch": @"x64", @"GuestBuild": @"9600"}) isEqual:@"ovmf-x64"],
               "Win8.1 x64 defaults FirmwareSource to ovmf-x64 when omitted");
        EXPECT([VIMWindowsFirmwareSource(@"win8", @{@"GuestArch": @"x64", @"GuestBuild": @"9200"}) isEqual:@"ovmf-x64"],
               "Win8 x64 defaults FirmwareSource to ovmf-x64 when omitted");
        EXPECT([VIMWindowsFirmwareSource(@"win10", @{@"GuestArch": @"x64", @"GuestBuild": @"19045", @"FirmwareSource": @"seabios"}) isEqual:@"seabios"],
               "Win10 x64 honors explicit seabios override");
        EXPECT([VIMWindowsFirmwareSource(@"win10", @{@"GuestArch": @"x86", @"GuestBuild": @"19045", @"FirmwareSource": @"ovmf-x64"}) isEqual:@"seabios"],
               "Win10 x86 clamps FirmwareSource to seabios");
        EXPECT([VIMWindowsFirmwareSource(@"win7", @{@"GuestArch": @"x64", @"GuestBuild": @"7601", @"FirmwareSource": @"ovmf-x64"}) isEqual:@"seabios"],
               "Win7 x64 clamps FirmwareSource to seabios");
        EXPECT([VIMWindowsFirmwareSource(@"vista", @{@"GuestArch": @"x64", @"GuestBuild": @"6002"}) isEqual:@"seabios"],
               "Vista x64 defaults FirmwareSource to seabios");
        EXPECT([VIMWindowsFirmwareSource(@"win8", @{@"GuestArch": @"x64", @"GuestVersion": @"6.2.7955"}) isEqual:@"seabios"],
               "Win8 pre-8102 stays on seabios");
        EXPECT(VIMWindowsSystemDiskBootIndex(@"seabios") == 2 && VIMWindowsCDROMBootIndex(@"seabios") == 1,
               "SeaBIOS keeps CD-ROM bootindex=1, system-disk bootindex=2");
        EXPECT(VIMWindowsSystemDiskBootIndex(@"ovmf-x64") == 1 && VIMWindowsCDROMBootIndex(@"ovmf-x64") == 2,
               "OVMF x64 puts system-disk bootindex=1 ahead of CD-ROM bootindex=2");
        NSArray<NSString *> *ovmfNvme = VIMWindowsSystemDiskDeviceArgumentsWithBootIndex(
            @"q35", @"nvme", @"system", VIMWindowsSystemDiskBootIndex(@"ovmf-x64"));
        EXPECT(ovmfNvme.count == 2 &&
               [ovmfNvme[1] isEqual:@"nvme,id=system-disk,drive=system,serial=VAG00001,bootindex=1"],
               "OVMF NVMe uses single PCI nvme device with bootindex=1 for QemuBootOrderLib");
        NSArray<NSString *> *ovmfAhci = VIMWindowsSystemDiskDeviceArgumentsWithBootIndex(
            @"q35", @"ahci", @"system", VIMWindowsSystemDiskBootIndex(@"ovmf-x64"));
        EXPECT(ovmfAhci.count == 2 && [ovmfAhci[1] containsString:@"bootindex=1"],
               "OVMF AHCI uses bootindex=1");
        NSArray<NSString *> *biosNvme = VIMWindowsSystemDiskDeviceArguments(@"q35", @"nvme", @"system");
        EXPECT(biosNvme.count == 2 &&
               [biosNvme[1] isEqual:@"nvme,id=system-disk,drive=system,serial=VAG00001,bootindex=2"],
               "SeaBIOS NVMe defaults to bootindex=2 on single PCI nvme device");

        // 3k. Windows 11 (21996, 21H2, 22H2 UBR, 24H2, 26H2, 26H1, bare Guest="win11") & Future 10.0.30000 / 11.0.32000
        NSString *expectedWin11CPU = [@"Haswell-noTSX,model=183,stepping=1,model-id=Intel Core Processor (Raptor Lake),vendor=GenuineIntel,+3dnowprefetch,+pcid,-tsc-deadline,-invpcid,"
                                      stringByAppendingString:expectedModernFeatures];
        for (NSDictionary *tc in @[
            @{@"guest": @"win11", @"cfg": @{}, @"expBuild": @26100},
            @{@"guest": @"win11", @"cfg": @{@"GuestVersion": @"10.0.21996"}, @"expBuild": @21996},
            @{@"guest": @"win11", @"cfg": @{@"GuestBuild": @"21h2"}, @"expBuild": @22000},
            @{@"guest": @"win11", @"cfg": @{@"GuestBuild": @"10.0.22621.3007"}, @"expBuild": @22621},
            @{@"guest": @"win11", @"cfg": @{@"GuestBuild": @"24h2"}, @"expBuild": @26100},
            @{@"guest": @"win11", @"cfg": @{@"GuestBuild": @"26h2"}, @"expBuild": @26300},
            @{@"guest": @"win11", @"cfg": @{@"GuestBuild": @"26h1"}, @"expBuild": @28000},
            @{@"guest": @"windows", @"cfg": @{@"GuestVersion": @"10.0.30000", @"GuestArch": @"x64"}, @"expBuild": @30000},
            @{@"guest": @"windows", @"cfg": @{@"GuestVersion": @"11.0.32000", @"GuestArch": @"x64"}, @"expBuild": @32000},
        ]) {
            NSDictionary *p = VIMWindowsResolvedProfile(tc[@"guest"], tc[@"cfg"], YES, NO);
            EXPECT([p[@"GuestBuild"] isEqual:tc[@"expBuild"]], "Win11/future build match");
            EXPECT([p[@"GuestArch"] isEqual:@"x64"], "Win11/future x64");
            EXPECT([p[@"MachineChipset"] isEqual:@"q35"], "Win11/future Q35");
            EXPECT([p[@"UsesUSB3"] boolValue], "Win11/future USB3");
            EXPECT([p[@"HasInboxNVMe"] boolValue], "Win11/future NVMe");
            EXPECT([p[@"NetworkAdapter"] isEqual:@"e1000e"], "Win11/future e1000e");
            EXPECT([p[@"AudioDevice"] isEqual:@"ich9-intel-hda"], "Win11/future ich9-intel-hda");
            EXPECT([p[@"WindowsGPU"] isEqual:@"vmware-svga"], "Win11/future default VMware SVGA");
            EXPECT([profile_gpu_with_override(p, @"neptune") isEqual:@"neptune"], "Win11/future neptune");
            EXPECT([p[@"SupportsOVMF64"] boolValue], "Win11/future OVMF64");
            EXPECT([p[@"UsesUEFI"] boolValue], "Win11/future UsesUEFI");
            EXPECT([p[@"RequiresTPM2"] boolValue], "Win11/future RequiresTPM2");
            EXPECT([p[@"SupportsTPM2"] boolValue], "Win11/future SupportsTPM2");
            EXPECT([p[@"TPMEnabled"] boolValue], "Win11/future TPMEnabled default YES");
            EXPECT([p[@"CPUModel"] isEqual:expectedWin11CPU], "Win11/future Raptor Lake CPUID and modern ISA");
            EXPECT([p[@"HyperVFlags"] containsString:@"hv_stimer_direct"] &&
                   [p[@"HyperVFlags"] containsString:@"hv_tlbflush_ext"], "Win11/future 12 HV flags");
            EXPECT([VIMWindowsFirmwareSource(tc[@"guest"], @{@"FirmwareSource": @"ovmf-x64", @"GuestVersion": p[@"GuestVersion"], @"GuestArch": @"x64"}) isEqual:@"ovmf-x64"], "Win11/future honors ovmf-x64");
        }

        // 3m. Virtual TPM 2.0 capability & enablement matrix (VIMWindowsUsesUEFI / VIMWindowsTPMEnabled)
        EXPECT(VIMWindowsUsesUEFI(@"win11", @{}), "Win11 uses UEFI by default");
        EXPECT(VIMWindowsTPMEnabled(@"win11", @{}), "Win11 enables TPM 2.0 by default");
        EXPECT(!VIMWindowsTPMEnabled(@"win11", @{@"TPMEnabled": @NO}), "Win11 honors explicit TPMEnabled=NO");
        EXPECT(!VIMWindowsTPMEnabled(@"win11", @{@"FirmwareSource": @"seabios"}), "Win11 SeaBIOS forces TPMEnabled=NO");
        EXPECT(!VIMWindowsTPMEnabled(@"win11", @{@"FirmwareSource": @"seabios", @"TPMEnabled": @YES}), "Win11 SeaBIOS ignores TPMEnabled=YES");
        EXPECT(!VIMWindowsTPMEnabled(@"win10", @{@"GuestArch": @"x64"}), "Win10 x64 UEFI defaults TPMEnabled=NO");
        EXPECT(VIMWindowsTPMEnabled(@"win10", @{@"GuestArch": @"x64", @"TPMEnabled": @YES}), "Win10 x64 UEFI honors TPMEnabled=YES");
        EXPECT(!VIMWindowsTPMEnabled(@"win10", @{@"GuestArch": @"x64", @"FirmwareSource": @"seabios", @"TPMEnabled": @YES}), "Win10 SeaBIOS forces TPMEnabled=NO");
        EXPECT(!VIMWindowsTPMEnabled(@"win10", @{@"GuestArch": @"x86", @"TPMEnabled": @YES}), "Win10 x86 forces TPMEnabled=NO");
        EXPECT(VIMWindowsTPMEnabled(@"win81", @{@"GuestArch": @"x64", @"TPMEnabled": @YES}), "Win8.1 x64 UEFI supports opt-in TPM 2.0");
        EXPECT(VIMWindowsTPMEnabled(@"win8", @{@"GuestArch": @"x64", @"TPMEnabled": @YES}), "Win8 x64 UEFI supports opt-in TPM 2.0");
        EXPECT(!VIMWindowsTPMEnabled(@"win7", @{@"GuestArch": @"x64", @"TPMEnabled": @YES}), "Win7 forces TPMEnabled=NO");
        EXPECT(!VIMWindowsTPMEnabled(@"vista", @{@"GuestArch": @"x64", @"TPMEnabled": @YES}), "Vista forces TPMEnabled=NO");
        EXPECT(!VIMWindowsTPMEnabled(@"winxp", @{@"GuestArch": @"x86", @"TPMEnabled": @YES}), "XP forces TPMEnabled=NO");
        EXPECT(![VIMWindowsCPUModel(@"win10", @{@"GuestArch": @"x64"}, YES) containsString:@"Raptor Lake"], "Win10 keeps Haswell-noTSX CPUID");

        // Generic Guest="windows" with XP version infers x86 + XP capabilities cleanly.
        NSDictionary *genericXP = VIMWindowsResolvedProfile(@"windows", @{@"GuestVersion": @"5.1.2600"}, YES, NO);
        EXPECT([genericXP[@"GuestArch"] isEqual:@"x86"] && [genericXP[@"StorageBus"] isEqual:@"ide"] &&
               ![genericXP[@"UsesUSB3"] boolValue], "generic windows 5.1.2600 -> XP profile");

        // 4. Config-aware VIMImageSlots USB bus & port allocation (zero marketing-name drift).
        EXPECT([VIMImageUSBBusForConfiguration(@"windows", @{@"GuestVersion": @"10.0.26100"}) isEqual:@"xhci.0"], "generic win11 bus xhci.0");
        EXPECT(VIMImageUSBPortForConfiguration(@"windows", @{@"GuestVersion": @"10.0.26100"}, 0) == 7, "generic win11 slot0 port 7");
        EXPECT(VIMImageUSBPortForConfiguration(@"windows", @{@"GuestVersion": @"10.0.26100"}, 1) == 4, "generic win11 slot1 port 4");
        EXPECT(VIMImageUSBPortForConfiguration(@"windows", @{@"GuestVersion": @"10.0.26100"}, 3) == 6, "generic win11 slot3 port 6");
        EXPECT([VIMImageUSBBusForConfiguration(@"windows", @{@"GuestVersion": @"6.1.7601"}) isEqual:@"usb.0"], "generic win7 bus usb.0");
        EXPECT(VIMImageUSBPortForConfiguration(@"windows", @{@"GuestVersion": @"6.1.7601"}, 1) == 4, "generic win7 slot1 port 4");

        // 5. Q35 + StorageBus="ide" normalizes truthfully to AHCI (Q35 has only ICH9 AHCI).
        EXPECT([VIMWindowsStorageBus(@"win11", @{@"MachineChipset": @"q35", @"StorageBus": @"ide"}) isEqual:@"ahci"], "Q35+ide -> ahci");
        NSArray *q35IdeFallback = VIMWindowsSystemDiskDeviceArguments(@"q35", @"ide", @"system");
        EXPECT(q35IdeFallback.count == 2 && [q35IdeFallback[1] containsString:@"bus=ide.0,unit=0"] &&
               [q35IdeFallback[1] containsString:@"rotation_rate=1"], "Q35 disk args use ICH9 AHCI");

        // 6. Pure TCG / Intel HVF / 32-bit PC RAM ceiling guard.
        EXPECT([VIMWindowsHyperVFlags(@"win11", @{}, YES, YES) isEqual:@""], "Pure TCG disables HV");
        EXPECT([VIMWindowsCPUModel(@"win11", @{}, NO) isEqual:@"host"], "Intel HVF uses host");
        EXPECT(VIMWindowsEffectiveMemoryMiB(@"win7", @{@"GuestArch": @"x86"}, 4096, 65536) == 3520, "32-bit pc RAM clamped <3584");
        EXPECT(VIMWindowsEffectiveMemoryMiB(@"win7", @{@"GuestArch": @"x86"}, 3072, 65536) == 3072, "32-bit pc 3072 unchanged");
        EXPECT(VIMWindowsEffectiveMemoryMiB(@"win11", @{@"GuestArch": @"x64"}, 8192, 65536) == 8192, "64-bit Q35 RAM unclamped");

        // 7. Express media path traversal guard & chipset-aware device args.
        EXPECT(VIMWindowsResolveAuxMediaPath(@"/tmp/vm", @"../escape.iso") == nil, "Reject .. traversal");
        EXPECT([VIMWindowsResolveAuxMediaPath(@"/tmp/vm", @"State/express.iso") isEqual:@"/tmp/vm/State/express.iso"], "Resolve relative State/ path");
        EXPECT([VIMWindowsExpressISODeviceArgument(@"pc", @"express-setup") containsString:@"bus=ide.1,unit=1"], "PC express ISO ide.1,unit=1");
        EXPECT([VIMWindowsExpressISODeviceArgument(@"q35", @"express-setup") containsString:@"bus=ide.2,unit=0"], "Q35 express ISO ide.2,unit=0");
        EXPECT(VIMWindowsExpressFloppyDeviceArguments(@"pc", @"express-floppy").count == 2, "PC reuses built-in isa-fdc");
        EXPECT(VIMWindowsExpressFloppyDeviceArguments(@"q35", @"express-floppy").count == 4, "Q35 adds isa-fdc");

        // 8. PackageSettingRules strict validation for GuestVersion & GuestBuild.
        NSDictionary *validWin11 = @{
            @"Guest": @"win11", @"GuestArch": @"x64",
            @"GuestVersion": @"10.0.26100.1742", @"GuestBuild": @"26100",
            @"MachineChipset": @"q35", @"StorageBus": @"nvme",
            @"NetworkAdapter": @"e1000e", @"AudioDevice": @"ich9-intel-hda",
            @"WindowsGPU": @"neptune", @"FirmwareSource": @"ovmf-x64",
            @"ExpressSetupISO": @"State/express.iso", @"ExpressFloppy": @"",
            @"CPUCount": @4, @"MemoryMiB": @4096,
        };
        EXPECT(SettingsValid(validWin11), "Valid Win11 package settings pass");
        NSMutableDictionary *badBuildStr = [validWin11 mutableCopy];
        badBuildStr[@"GuestBuild"] = @"not a build";
        EXPECT(!SettingsValid(badBuildStr), "Garbage GuestBuild string rejected");
        NSMutableDictionary *badBuildBool = [validWin11 mutableCopy];
        badBuildBool[@"GuestBuild"] = @YES;
        EXPECT(!SettingsValid(badBuildBool), "Boolean GuestBuild rejected");
        NSMutableDictionary *badVerStr = [validWin11 mutableCopy];
        badVerStr[@"GuestVersion"] = @"10..26100";
        EXPECT(!SettingsValid(badVerStr), "Malformed GuestVersion rejected");
        NSMutableDictionary *badVerNum = [validWin11 mutableCopy];
        badVerNum[@"GuestVersion"] = @26100;
        EXPECT(!SettingsValid(badVerNum), "Non-string GuestVersion rejected");
        NSMutableDictionary *badTraversal = [validWin11 mutableCopy];
        badTraversal[@"ExpressSetupISO"] = @"../secret.iso";
        EXPECT(!SettingsValid(badTraversal), "ExpressSetupISO traversal rejected");
        NSError *valErr = nil;
        EXPECT(ValidatedSettings(@{@"PassPowerStatus": @YES}, validWin11, nil, &valErr) != nil, "PassPowerStatus allowed for win11");
        EXPECT(ValidatedSettings(@{@"GuestVersion": @"10.0.28000"}, validWin11, nil, &valErr) == nil, "Package-only GuestVersion rejected by EditableSettingRules");

        // 8b. Display -global arguments (VGA.vgamem_mb=32 for -vga std, pci-hole64-size=4G for pc+neptune).
        NSArray *expHole64 = @[@"-global", @"i440FX-pcihost.pci-hole64-size=4G"];
        NSArray *expVga32 = @[@"-global", @"VGA.vgamem_mb=32"];
        EXPECT([VIMWindowsDisplayGlobalArguments(@"pc", @"neptune", YES) isEqual:expHole64],
               "pc + active neptune expands i440FX pci-hole64-size to 4G");
        EXPECT([VIMWindowsDisplayGlobalArguments(@"q35", @"neptune", YES) isEqual:@[]],
               "q35 + active neptune needs no extra pci-hole64 override");
        EXPECT([VIMWindowsDisplayGlobalArguments(@"pc", @"vga", NO) isEqual:expVga32],
               "pc + std VGA bumps VGA.vgamem_mb to 32");
        EXPECT([VIMWindowsDisplayGlobalArguments(@"pc", @"neptune", NO) isEqual:expVga32],
               "neptune fallback to std VGA still bumps VGA.vgamem_mb to 32");
        EXPECT([VIMWindowsDisplayGlobalArguments(@"pc", @"vmware-svga", NO) isEqual:@[]],
               "vmware-svga does not emit VGA.vgamem_mb");

        // 8c. Microsoft CommandLineToArgvW quoting for Windows legacy Executable+Arguments.
        NSArray *joinArgs = @[@"/c", @"echo hi", @""];
        EXPECT([VIMWindowsQuoteCommandLineArgument(@"C:\\Windows\\System32\\cmd.exe") isEqual:@"C:\\Windows\\System32\\cmd.exe"],
               "simple path stays unquoted");
        EXPECT([VIMWindowsQuoteCommandLineArgument(@"") isEqual:@"\"\""],
               "empty argument quotes cleanly");
        EXPECT([VIMWindowsQuoteCommandLineArgument(@"C:\\Program Files\\App\\") isEqual:@"\"C:\\Program Files\\App\\\\\""],
               "trailing backslash before closing quote doubles");
        EXPECT([VIMWindowsQuoteCommandLineArgument(@"say \"hi\"") isEqual:@"\"say \\\"hi\\\"\""],
               "embedded quotes escaped");
        EXPECT([VIMWindowsQuoteCommandLineArgument(@"a\\\"b") isEqual:@"\"a\\\\\\\"b\""],
               "backslash before embedded quote escapes per CRT rules");
        EXPECT([VIMWindowsJoinCommandLine(@"C:\\Program Files\\tool.exe", joinArgs)
                isEqual:@"\"C:\\Program Files\\tool.exe\" /c \"echo hi\" \"\""],
               "join command line quotes each argument properly");

        // 8d. Canonical Windows UX Defaults Matrix, Retina/Auto-Filter, and Multi-OS Naming/Geometry Cleanup.
        for (NSString *g in winGuests) {
            EXPECT([VIMOperatingSystemName(g) isEqual:@"Windows"], "VIMOperatingSystemName returns Windows for every Windows guest");
            EXPECT(!VIMGuestSupportsRetinaDisplay(@{@"Guest": g}), "VIMGuestSupportsRetinaDisplay returns NO (non-macOS 3-mode) for every Windows guest");
        }
        NSArray<NSString *> *expectedChoices = @[@"winxp", @"vista", @"win7", @"win8", @"win81", @"win10", @"win11", @"win2022"];
        EXPECT([VIMCreationGuestChoices(NO) isEqual:expectedChoices], "VIMCreationGuestChoices exposes XP..Win11 and Server 2022");
        for (NSString *g in expectedChoices) {
            EXPECT(VIMCreationGuestIsEnabled(g), "XP..Win11 and Server 2022 enabled in New Machine wizard");
        }
        EXPECT(!VIMCreationGuestIsEnabled(@"unknown-guest"), "Unknown guest disabled in New Machine wizard");

        // Era 1: Pre-WDDM (< 6000: Win2k / XP x86 / XP x64 / Longhorn 4074)
        EXPECT(VIMWindowsDefaultDiskGiB(@"winxp", @{@"GuestArch": @"x86"}) == 32, "XP x86 32G");
        EXPECT(!VIMWindowsDefaultRetinaEnabled(@"winxp", @{}), "XP Retina OFF");
        EXPECT(!VIMWindowsDefaultAutoDisplayScalingEnabled(@"winxp", @{}), "XP AutoScale OFF");
        EXPECT([VIMWindowsDefaultDisplayRefreshRate(@"winxp", @{}) isEqual:@"60"], "XP 60Hz");
        EXPECT(VIMWindowsMaxRetinaScaleForConfiguration(@"winxp", @{}) == 1.0, "XP max 1.0x");
        EXPECT(VIMWindowsDesiredDPIForConfiguration(@"winxp", @{}, YES, 2.0) == 96u, "XP DPI always 96");
        // ChimeraVM prefers MetalFX. Check its fallback for each guest era separately.
        for (NSNumber *retina in @[@NO, @YES]) {
            NSDictionary *cfg = @{@"Guest": @"winxp", @"RetinaEnabled": retina};
            EXPECT([VIMWindowsAutomaticScalingFilter(@"winxp", cfg, retina.boolValue, NO) isEqual:@"nearest"], "XP nearest");
            EXPECT([VIMAutomaticDisplayScalingFilter(cfg, NO) isEqual:@"nearest"], "XP fallback nearest");
            EXPECT([VIMAutomaticDisplayScalingFilter(cfg, YES) isEqual:@"metalfx"], "XP host MetalFX");
        }

        // Era 2: WDDM 1.0-1.2 (6000..9599: Vista / Win7 / Win8.0)
        for (NSDictionary *tc in @[
            @{@"g": @"vista", @"cfg": @{}, @"hz": @"60", @"https": @YES},
            @{@"g": @"win7",  @"cfg": @{}, @"hz": @"60", @"https": @YES},
            @{@"g": @"win8",  @"cfg": @{@"GuestVersion": @"6.2.9200"}, @"hz": @"auto", @"https": @NO},
        ]) {
            NSString *g = tc[@"g"];
            NSDictionary *cfg = tc[@"cfg"];
            EXPECT(!VIMWindowsDefaultRetinaEnabled(g, cfg), "WDDM 1.0-1.2 Retina default OFF");
            EXPECT(!VIMWindowsDefaultAutoDisplayScalingEnabled(g, cfg), "WDDM 1.0-1.2 AutoScale default OFF");
            EXPECT([VIMWindowsDefaultDisplayRefreshRate(g, cfg) isEqual:tc[@"hz"]], "WDDM 1.0-1.2 refresh rate");
            EXPECT(VIMWindowsCapabilitiesForConfiguration(g, cfg).requiresLegacyModernHTTPS == [tc[@"https"] boolValue], "ModernHTTPS cutoff <= 7601");
            EXPECT(VIMWindowsMaxRetinaScaleForConfiguration(g, cfg) == 1.5, "WDDM 1.0-1.2 max 1.5x");
            EXPECT(VIMWindowsDesiredDPIForConfiguration(g, cfg, YES, 2.0) == 144u, "WDDM 1.0-1.2 Retina DPI 144");
            EXPECT(VIMWindowsDesiredDPIForConfiguration(g, cfg, NO, 2.0) == 96u, "WDDM 1.0-1.2 non-Retina DPI 96");
            NSMutableDictionary *cOff = [cfg mutableCopy]; cOff[@"Guest"] = g; cOff[@"RetinaEnabled"] = @NO;
            NSMutableDictionary *cOn = [cfg mutableCopy]; cOn[@"Guest"] = g; cOn[@"RetinaEnabled"] = @YES;
            EXPECT([VIMWindowsAutomaticScalingFilter(g, cOff, NO, NO) isEqual:@"nearest"], "WDDM 1.0-1.2 Retina OFF -> nearest");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOff, NO) isEqual:@"nearest"], "WDDM 1.0-1.2 fallback nearest");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOff, YES) isEqual:@"metalfx"], "WDDM 1.0-1.2 host MetalFX");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOn, YES) isEqual:@"metalfx"], "WDDM 1.0-1.2 Retina ON + MetalFX -> metalfx");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOn, NO) isEqual:@"linear"], "WDDM 1.0-1.2 Retina ON no MetalFX -> linear");
            EXPECT([VIMDefaultDisplayRefreshRate(cOff) isEqual:tc[@"hz"]], "VIMDefaultDisplayRefreshRate delegates Windows");
        }

        // Era 3: WDDM 1.3+ HiDPI (>= 9600: Win8.1 / 6.4 TP / Win10 1507 & 22H2 / Win11)
        for (NSDictionary *tc in @[
            @{@"g": @"win81", @"cfg": @{@"GuestArch": @"x64"}, @"cpu": @4, @"mem": @4096, @"disk": @64},
            @{@"g": @"win81", @"cfg": @{@"GuestArch": @"x86"}, @"cpu": @4, @"mem": @3072, @"disk": @64},
            @{@"g": @"win10", @"cfg": @{@"GuestArch": @"x64", @"GuestBuild": @"1507"}, @"cpu": @4, @"mem": @4096, @"disk": @64},
            @{@"g": @"win10", @"cfg": @{@"GuestArch": @"x64", @"GuestBuild": @"22h2"}, @"cpu": @6, @"mem": @8192, @"disk": @80},
            @{@"g": @"win10", @"cfg": @{@"GuestArch": @"x86", @"GuestBuild": @"22h2"}, @"cpu": @4, @"mem": @3072, @"disk": @64},
            @{@"g": @"win11", @"cfg": @{@"GuestArch": @"x64"}, @"cpu": @6, @"mem": @8192, @"disk": @80},
        ]) {
            NSString *g = tc[@"g"];
            NSDictionary *cfg = tc[@"cfg"];
            EXPECT(VIMWindowsDefaultCPUCount(g, cfg) == [tc[@"cpu"] unsignedIntegerValue], "WDDM 1.3+ default CPU");
            EXPECT(VIMWindowsDefaultMemoryMiB(g, cfg) == [tc[@"mem"] unsignedIntegerValue], "WDDM 1.3+ default RAM");
            EXPECT(VIMWindowsDefaultDiskGiB(g, cfg) == [tc[@"disk"] unsignedIntegerValue], "WDDM 1.3+ default Disk");
            EXPECT(VIMWindowsDefaultRetinaEnabled(g, cfg), "WDDM 1.3+ Retina default ON");
            EXPECT(VIMWindowsDefaultAutoDisplayScalingEnabled(g, cfg), "WDDM 1.3+ AutoScale default ON");
            EXPECT([VIMWindowsDefaultDisplayRefreshRate(g, cfg) isEqual:@"auto"], "WDDM 1.3+ refresh auto");
            EXPECT(!VIMWindowsCapabilitiesForConfiguration(g, cfg).requiresLegacyModernHTTPS, "WDDM 1.3+ ModernHTTPS OFF");
            EXPECT(VIMWindowsMaxRetinaScaleForConfiguration(g, cfg) == 2.0, "WDDM 1.3+ max 2.0x");
            EXPECT(VIMWindowsDesiredDPIForConfiguration(g, cfg, YES, 2.0) == 192u, "WDDM 1.3+ Retina DPI 192");
            NSMutableDictionary *cOmit = [cfg mutableCopy]; cOmit[@"Guest"] = g;
            EXPECT(VIMWindowsRetinaEnabled(cOmit), "VIMWindowsRetinaEnabled defaults YES on Win8.1+");
            EXPECT(VIMWindowsAutoDisplayScalingEnabled(cOmit), "VIMWindowsAutoDisplayScalingEnabled defaults YES on Win8.1+");
            EXPECT([VIMWindowsDisplayMode(cOmit) isEqual:@"space"], "VIMWindowsDisplayMode defaults space on Win8.1+");
            EXPECT([VIMWindowsAutomaticScalingFilter(g, cOmit, YES, NO) isEqual:@"linear"], "WDDM 1.3+ Retina ON -> linear");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOmit, NO) isEqual:@"linear"], "WDDM 1.3+ fallback linear");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOmit, YES) isEqual:@"metalfx"], "WDDM 1.3+ host MetalFX");
            NSMutableDictionary *cOff = [cOmit mutableCopy]; cOff[@"RetinaEnabled"] = @NO;
            EXPECT([VIMWindowsAutomaticScalingFilter(g, cOff, NO, NO) isEqual:@"nearest"], "WDDM 1.3+ Retina OFF -> nearest");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOff, NO) isEqual:@"nearest"], "WDDM 1.3+ fallback nearest");
            EXPECT([VIMAutomaticDisplayScalingFilter(cOff, YES) isEqual:@"metalfx"], "WDDM 1.3+ Retina OFF host MetalFX");
            EXPECT([VIMDefaultDisplayRefreshRate(cOmit) isEqual:@"auto"], "VIMDefaultDisplayRefreshRate auto on Win8.1+");
        }

        // 8c. VirtIO-FS capability gate (build >= 7601) + 4/8 GB VRAM & i440FX pci-hole64-size scaling.
        EXPECT(!VIMWindowsCapabilitiesForConfiguration(@"winxp", @{}).hasVirtioFS, "WinXP lacks VirtIO-FS");
        EXPECT(!VIMWindowsCapabilitiesForConfiguration(@"vista", @{}).hasVirtioFS, "Vista lacks VirtIO-FS");
        EXPECT(!VIMWindowsCapabilitiesForConfiguration(@"win7", @{@"GuestBuild": @"7600"}).hasVirtioFS, "Win7 RTM 7600 lacks VirtIO-FS");
        EXPECT(VIMWindowsCapabilitiesForConfiguration(@"win7", @{@"GuestBuild": @"7601"}).hasVirtioFS, "Win7 SP1 7601 supports VirtIO-FS");
        EXPECT(VIMWindowsCapabilitiesForConfiguration(@"win8", @{}).hasVirtioFS, "Win8 supports VirtIO-FS");
        EXPECT(VIMWindowsCapabilitiesForConfiguration(@"win81", @{}).hasVirtioFS, "Win8.1 supports VirtIO-FS");
        EXPECT(VIMWindowsCapabilitiesForConfiguration(@"win10", @{}).hasVirtioFS, "Win10 supports VirtIO-FS");
        EXPECT(VIMWindowsCapabilitiesForConfiguration(@"win11", @{}).hasVirtioFS, "Win11 supports VirtIO-FS");

        EXPECT(VIMWindowsShouldAttachVirtioFS(@"win7", @{@"GuestBuild": @"7601"}), "Win7 SP1 auto attaches VirtIO-FS");
        EXPECT(VIMWindowsShouldAttachVirtioFS(@"win7", @{@"GuestBuild": @"7601", @"SharedFolderBackend": @"virtiofs"}), "Win7 SP1 virtiofs attaches");
        EXPECT(!VIMWindowsShouldAttachVirtioFS(@"win7", @{@"GuestBuild": @"7601", @"SharedFolderBackend": @"webdav"}), "Win7 SP1 webdav disables VirtIO-FS");
        EXPECT(!VIMWindowsShouldAttachVirtioFS(@"win7", @{@"GuestBuild": @"7600", @"SharedFolderBackend": @"virtiofs"}), "Win7 RTM 7600 never attaches VirtIO-FS");
        EXPECT(!VIMWindowsShouldAttachVirtioFS(@"vista", @{@"SharedFolderBackend": @"virtiofs"}), "Vista never attaches VirtIO-FS");

        // Host-physical-memory VRAM defaults & caps + strict 32-bit x86 2048 MiB ceiling.
        NSUInteger liveHostMiB = VIMWindowsHostPhysicalMemoryMiB();
        EXPECT(liveHostMiB >= 1024, "VIMWindowsHostPhysicalMemoryMiB reports host physical RAM in MiB");

        // Deterministic matrix: 8192 (<= 8 GB Mac) vs 16384 vs 65536 on both x64 and x86.
        const NSUInteger hostMemCases[] = { 7168, 8192, 8193, 16384, 65536 };
        for (size_t i = 0; i < sizeof(hostMemCases) / sizeof(hostMemCases[0]); i++) {
            NSUInteger hm = hostMemCases[i];
            NSUInteger expMax64 = (hm <= 8192) ? 4096 : 8192;
            NSUInteger expDef64 = (hm <= 8192) ? 2048 : 4096;

            // 32-bit x86 strictly locked to 2048 MiB regardless of host RAM or configured VRAM.
            EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x86"}, hm) == 2048, "x86 max VRAM locked at 2048");
            EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x86"}, hm) == 2048, "x86 default VRAM locked at 2048");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x86", @"MemoryMiB": @3072, @"WindowsVRAMMiB": @8192}, hm, @{}) == 2048, "x86 effective VRAM locked at 2048");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x86", @"WindowsVRAMMiB": @4096}, hm, @{}) == 2048, "Win10 x86 effective VRAM locked at 2048");

            // Windows Vista and earlier (build < 7000) cap at 2048 MiB even on 64-bit / 64 GB host
            // because Vista WDDM 1.0 WinSAT wraps at 4096 MiB (0x1_0000_0000) and disables Aero Glass.
            EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64"}, hm) == 2048, "Vista x64 max VRAM capped at 2048");
            EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64"}, hm) == 2048, "Vista x64 default VRAM capped at 2048");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @4096}, hm, @{}) == 2048, "Vista x64 explicit 4096 VRAM clamped to 2048");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @8192}, hm, @{}) == 2048, "Vista x64 explicit 8192 VRAM clamped to 2048");
            EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"winxp", @{@"GuestArch": @"x64", @"GuestBuild": @"3790"}, hm) == 2048, "XP x64 max VRAM capped at 2048");
            EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"GuestBuild": @"7000"}, hm) == expMax64, "Win7 Beta 7000 x64 unlocks high VRAM");

            // 64-bit Win7+ max & default depend ONLY on host physical RAM (NOT guest MemoryMiB!).
            EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, hm) == expMax64, "x64 max VRAM matches host RAM tier");
            EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x64"}, hm) == expMax64, "Win10 x64 max VRAM matches host RAM tier");
            EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"MemoryMiB": @4096}, hm) == expDef64, "x64 4G guest RAM default VRAM follows host RAM");
            EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"MemoryMiB": @8192}, hm) == expDef64, "x64 8G guest RAM default VRAM follows host RAM");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"MemoryMiB": @2048}, hm, @{}) == expDef64, "x64 unset VRAM independent of 2G guest RAM");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"MemoryMiB": @4096}, hm, @{}) == expDef64, "x64 unset VRAM independent of 4G guest RAM");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x64", @"MemoryMiB": @8192}, hm, @{}) == expDef64, "Win10 x64 unset VRAM independent of 8G guest RAM");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x64", @"MemoryMiB": @16384}, hm, @{}) == expDef64, "Win10 x64 unset VRAM independent of 16G guest RAM");

            // Explicit WindowsVRAMMiB honored up to host max, clamped above max (8192 -> 4096 on <= 8 GB Mac).
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @2048}, hm, @{}) == 2048, "x64 explicit 2048 VRAM honored");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @4096}, hm, @{}) == 4096, "x64 explicit 4096 VRAM honored");
            EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"MemoryMiB": @4096, @"WindowsVRAMMiB": @8192}, hm, @{}) == expMax64, "x64 explicit 8192 VRAM clamped to host max");
        }

        // ChimeraVM applies guest and host limits to developer overrides too.
        NSDictionary *override = @{@"VIM_WINDOWS_VRAM_MIB": @"8192"};
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, 8192, override) == 4096, "x64 override honors the 8G host cap");
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @2048}, 16384, override) == 8192, "x64 override takes precedence over saved VRAM");
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x86"}, 65536, override) == 2048, "x86 override locked to 2048");
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64"}, 65536, override) == 2048, "Vista override locked to 2048");

        // Live-host wrappers match deterministic ForHostMemory(liveHostMiB).
        EXPECT(VIMWindowsEffectiveVRAMMiB(@"win7", @{@"GuestArch": @"x86", @"WindowsVRAMMiB": @8192}) == 2048, "live x86 VRAM locked at 2048");
        EXPECT(VIMWindowsEffectiveVRAMMiB(@"win7", @{@"GuestArch": @"x64", @"MemoryMiB": @4096}) == VIMWindowsDefaultVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, liveHostMiB), "live x64 default VRAM matches host memory");
        EXPECT(VIMWindowsEffectiveVRAMMiB(@"win7", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @8192}) == VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, liveHostMiB), "live x64 8192 VRAM matches host max");
        NSDictionary *rpVRAM = VIMWindowsResolvedProfile(@"win7", @{@"GuestArch": @"x64"}, YES, NO);
        EXPECT([rpVRAM[@"DefaultVRAMMiB"] unsignedIntegerValue] == VIMWindowsDefaultVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, liveHostMiB), "ResolvedProfile DefaultVRAMMiB matches host memory");
        EXPECT([rpVRAM[@"MaxVRAMMiB"] unsignedIntegerValue] == VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, liveHostMiB), "ResolvedProfile MaxVRAMMiB matches host memory");
        EXPECT([rpVRAM[@"EffectiveVRAMMiB"] unsignedIntegerValue] == VIMWindowsEffectiveVRAMMiB(@"win7", @{@"GuestArch": @"x64"}), "ResolvedProfile EffectiveVRAMMiB matches live effective VRAM");
        EXPECT([VIMWindowsHostMemArgument(2048) isEqual:@"2G"], "hostmem 2G");
        EXPECT([VIMWindowsHostMemArgument(4096) isEqual:@"4G"], "hostmem 4G");
        EXPECT([VIMWindowsHostMemArgument(8192) isEqual:@"8G"], "hostmem 8G");
        NSArray *g2 = @[@"-global", @"i440FX-pcihost.pci-hole64-size=4G"];
        NSArray *g4 = @[@"-global", @"i440FX-pcihost.pci-hole64-size=8G"];
        NSArray *g8 = @[@"-global", @"i440FX-pcihost.pci-hole64-size=16G"];
        EXPECT([VIMWindowsDisplayGlobalArgumentsForVRAM(@"pc", @"neptune", YES, 2048) isEqual:g2], "pc 2G -> hole64=4G");
        EXPECT([VIMWindowsDisplayGlobalArgumentsForVRAM(@"pc", @"neptune", YES, 4096) isEqual:g4], "pc 4G -> hole64=8G");
        EXPECT([VIMWindowsDisplayGlobalArgumentsForVRAM(@"pc", @"neptune", YES, 8192) isEqual:g8], "pc 8G -> hole64=16G");
        EXPECT([VIMWindowsDisplayGlobalArgumentsForVRAM(@"q35", @"neptune", YES, 8192) isEqual:@[]], "q35 needs no hole64 override");

        // Unified GUI Express ISO generator (stage-express.cmd + post-install.cmd hooks).
        NSString *hookXML = VIMWindowsRenderAutounattendXMLWithOptions(
            @"win7", @"x64", 7601, 4, @"Ultimate", @"en-US", @"User", @"", NO, NO, YES);
        EXPECT([hookXML containsString:@"stage-express.cmd"], "Express hook XML stages stage-express.cmd in specialize");
        EXPECT([hookXML containsString:@"post-install.cmd"], "Express hook XML runs post-install.cmd on first logon");

        // 9. Dump QEMU dry-run fixture arguments when requested.
        if (argc >= 2 && strcmp(argv[1], "--dump-qemu") == 0) {
            NSDictionary *win81Cfg = @{@"GuestArch": @"x64", @"GuestVersion": @"6.3.9600"};
            NSDictionary *win10Cfg = @{@"GuestArch": @"x64", @"GuestVersion": @"10.0.19045"};
            NSDictionary *win11Cfg = @{@"GuestArch": @"x64", @"GuestVersion": @"10.0.26100"};
            NSDictionary *win11NvmeCfg = @{@"GuestArch": @"x64", @"GuestVersion": @"10.0.28000", @"StorageBus": @"nvme"};
            NSDictionary *xp64Cfg = @{@"GuestArch": @"x64", @"GuestVersion": @"5.2.3790"};
            NSDictionary *tp64Cfg = @{@"GuestArch": @"x64", @"GuestVersion": @"6.4.9841"};
            NSDictionary *dump = @{
                @"win2k": @{
                    @"machine": VIMWindowsMachineArgument(@"win2k", @{}),
                    @"cpu": VIMWindowsCPUArgument(@"win2k", @{}, YES, NO),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"win2k", @{}, 2048, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"win2k", @{}),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"pc", @"ide", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"win2k", @{}),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"win2k", @{}, @"ac97", NO),
                },
                @"xp": @{
                    @"machine": VIMWindowsMachineArgument(@"winxp", @{@"GuestArch": @"x86", @"GuestBuild": @"2600"}),
                    @"cpu": VIMWindowsCPUArgument(@"winxp", @{@"GuestArch": @"x86", @"GuestBuild": @"2600"}, YES, NO),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"winxp", @{@"GuestArch": @"x86"}, 2048, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"winxp", @{@"GuestArch": @"x86"}),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"pc", @"ide", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"winxp", @{}),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"winxp", @{}, @"ac97", NO),
                    @"express_iso": VIMWindowsExpressISODeviceArgument(@"pc", @"express-setup"),
                    @"express_floppy": VIMWindowsExpressFloppyDeviceArguments(@"pc", @"express-floppy"),
                    @"extra_bus": VIMImageUSBBusForConfiguration(@"winxp", @{}),
                    @"slot0_port": @(VIMImageUSBPortForConfiguration(@"winxp", @{}, 0)),
                },
                @"xp64": @{
                    @"machine": VIMWindowsMachineArgument(@"winxp", xp64Cfg),
                    @"cpu": VIMWindowsCPUArgument(@"winxp", xp64Cfg, YES, NO),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"winxp", xp64Cfg, 4096, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"winxp", xp64Cfg),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"pc", @"ide", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"winxp", xp64Cfg),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"winxp", xp64Cfg, @"ac97", NO),
                },
                @"vista": @{
                    @"machine": VIMWindowsMachineArgument(@"vista", @{}),
                    @"cpu": VIMWindowsCPUArgument(@"vista", @{}, YES, NO),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"vista", @{}, 4096, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"vista", @{}),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"pc", @"ahci", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"vista", @{}),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"vista", @{}, @"usb-audio", NO),
                },
                @"win7": @{
                    @"machine": VIMWindowsMachineArgument(@"win7", @{}),
                    @"cpu": VIMWindowsCPUArgument(@"win7", @{}, YES, NO),
                    @"cpu_tcg": VIMWindowsCPUArgument(@"win7", @{}, YES, YES),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"win7", @{}, 4096, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"win7", @{}),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"pc", @"ahci", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"win7", @{}),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"win7", @{}, @"intel-hda", NO),
                },
                @"win81": @{
                    @"machine": VIMWindowsMachineArgument(@"win81", win81Cfg),
                    @"cpu": VIMWindowsCPUArgument(@"win81", win81Cfg, YES, NO),
                    @"cpu_tcg": VIMWindowsCPUArgument(@"win81", win81Cfg, YES, YES),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"win81", win81Cfg, 4096, 65536)),
                },
                @"tp64": @{
                    @"machine": VIMWindowsMachineArgument(@"win10", tp64Cfg),
                    @"cpu": VIMWindowsCPUArgument(@"win10", tp64Cfg, YES, NO),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"win10", tp64Cfg, 4096, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"win10", tp64Cfg),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"q35", @"ahci", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"win10", tp64Cfg),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"win10", tp64Cfg, @"ich9-intel-hda", NO),
                    @"express_iso": VIMWindowsExpressISODeviceArgument(@"q35", @"express-setup"),
                    @"extra_ports": @[@(VIMImageUSBPortForConfiguration(@"win10", tp64Cfg, 1)),
                                      @(VIMImageUSBPortForConfiguration(@"win10", tp64Cfg, 2)),
                                      @(VIMImageUSBPortForConfiguration(@"win10", tp64Cfg, 3))],
                    @"extra_bus": VIMImageUSBBusForConfiguration(@"win10", tp64Cfg),
                },
                @"win10": @{
                    @"machine": VIMWindowsMachineArgument(@"win10", win10Cfg),
                    @"cpu": VIMWindowsCPUArgument(@"win10", win10Cfg, YES, NO),
                    @"cpu_tcg": VIMWindowsCPUArgument(@"win10", win10Cfg, YES, YES),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"win10", win10Cfg, 4096, 65536)),
                },
                @"win11_ahci": @{
                    @"machine": VIMWindowsMachineArgument(@"win11", win11Cfg),
                    @"cpu": VIMWindowsCPUArgument(@"win11", win11Cfg, YES, NO),
                    @"cpu_tcg": VIMWindowsCPUArgument(@"win11", win11Cfg, YES, YES),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"win11", win11Cfg, 4096, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"win11", win11Cfg),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"q35", @"ahci", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"win11", win11Cfg),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"win11", win11Cfg, @"ich9-intel-hda", NO),
                    @"express_iso": VIMWindowsExpressISODeviceArgument(@"q35", @"express-setup"),
                    @"extra_ports": @[@(VIMImageUSBPortForConfiguration(@"win11", win11Cfg, 1)),
                                      @(VIMImageUSBPortForConfiguration(@"win11", win11Cfg, 2)),
                                      @(VIMImageUSBPortForConfiguration(@"win11", win11Cfg, 3))],
                    @"extra_bus": VIMImageUSBBusForConfiguration(@"win11", win11Cfg),
                    @"slot0_port": @(VIMImageUSBPortForConfiguration(@"win11", win11Cfg, 0)),
                },
                @"win11_nvme": @{
                    @"machine": VIMWindowsMachineArgument(@"win11", win11NvmeCfg),
                    @"cpu": VIMWindowsCPUArgument(@"win11", win11NvmeCfg, YES, NO),
                    @"mem": @(VIMWindowsEffectiveMemoryMiB(@"win11", win11NvmeCfg, 4096, 65536)),
                    @"usb": VIMWindowsUSBTopologyArgumentsForConfiguration(@"win11", win11NvmeCfg),
                    @"disk": VIMWindowsSystemDiskDeviceArguments(@"q35", @"nvme", @"system"),
                    @"nic": VIMWindowsNetworkAdapter(@"win11", win11NvmeCfg),
                    @"audio": VIMWindowsAudioDeviceArgumentsForConfiguration(@"win11", win11NvmeCfg, @"ich9-intel-hda", NO),
                    @"express_iso": VIMWindowsExpressISODeviceArgument(@"q35", @"express-setup"),
                },
            };
            NSData *jsonData = [NSJSONSerialization dataWithJSONObject:dump options:0 error:nil];
            fwrite(jsonData.bytes, 1, jsonData.length, stdout);
        }
        return 0;
    }
}
'''


def _qmp_recv(sock: socket.socket, buf: bytearray) -> dict:
    while b"\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise RuntimeError("QMP socket closed unexpectedly")
        buf.extend(chunk)
    line, _, rest = buf.partition(b"\n")
    buf[:] = rest
    return json.loads(line.decode("utf-8"))


def _qmp_cmd(sock: socket.socket, buf: bytearray, execute: str, arguments: dict | None = None) -> dict:
    payload: dict = {"execute": execute}
    if arguments is not None:
        payload["arguments"] = arguments
    sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
    while True:
        msg = _qmp_recv(sock, buf)
        if "event" in msg:
            continue
        return msg


class WindowsProfilesTests(unittest.TestCase):
    _probe_tmpdir: tempfile.TemporaryDirectory[str] | None = None
    _probe_bin: Path | None = None

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._probe_tmpdir = tempfile.TemporaryDirectory(prefix="vag-test-hypervisor-compat-prof-", dir="/tmp")
        cls._probe_bin = cls._compile_probe(Path(cls._probe_tmpdir.name))

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._probe_tmpdir is not None:
            cls._probe_tmpdir.cleanup()
            cls._probe_tmpdir = None
            cls._probe_bin = None
        super().tearDownClass()

    @classmethod
    def _compile_probe(cls, root: Path) -> Path:
        # 1. Strict standalone header compilation on BOTH arm64 and x86_64.
        strict_src = root / "strict_headers.m"
        strict_src.write_text(
            '#import "VIMWindowsProfiles.h"\n'
            '#import "VIMGuestFamilies.h"\n'
            '#import "VIMImageSlots.h"\n'
            '#import "VIMOSNaming.h"\n'
            '#import "VIMWindowGeometry.h"\n'
            '#import "VIMHostAudio.h"\n'
            'int main(void){return 0;}\n'
        )
        subprocess.run(
            (
                "xcrun", "clang", "-fobjc-arc", "-fmodules",
                "-Wall", "-Wextra", "-Werror", "-Wno-misleading-indentation",
                "-arch", "arm64", "-arch", "x86_64", "-mmacosx-version-min=11.0",
                "-I", str(VIM_DIR), str(strict_src),
                "-framework", "Cocoa", "-framework", "CoreAudio", "-framework", "CoreVideo",
                "-o", str(root / "strict_headers"),
            ),
            check=True,
        )
        # 2. Full profile + validation probe linked with real VIMNetworkDefaults.m.
        src = root / "probe.m"
        bin_path = root / "probe"
        src.write_text(OBJC_PROBE)
        subprocess.run(
            (
                "xcrun", "clang", "-fobjc-arc", "-fmodules",
                "-Wall", "-Wextra", "-Werror", "-Wno-misleading-indentation", "-Wno-unused-parameter",
                "-I", str(VIM_DIR),
                str(src),
                str(VIM_DIR / "VIMNetworkDefaults.m"),
                "-framework", "Cocoa", "-framework", "CoreAudio", "-framework", "CoreVideo",
                "-o", str(bin_path),
            ),
            check=True,
        )
        return bin_path

    def test_continuous_nt_version_model_and_validation(self):
        assert self._probe_bin is not None
        res = subprocess.run((str(self._probe_bin),), capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_monitor_domain_keepers_expanded_to_64(self):
        monitor_c = (SOURCE_DIR / "HybridHypervisor" / "Monitor" / "monitor.c").read_text()
        self.assertRegex(monitor_c, r"#define\s+MAX_DOMAIN_KEEPERS\s+(?:64|128)u")
        self.assertIn("domain_keepers[MAX_DOMAIN_KEEPERS]", monitor_c)
        self.assertIn("domain_keeper_count == MAX_DOMAIN_KEEPERS", monitor_c)

    def test_hvdbt_tr_flags_uses_tcg_available_tss_type_9(self):
        hvdbt_c = (SOURCE_DIR / "vendor" / "qemu" / "target" / "i386" / "tcg" / "system" / "hvdbt.c").read_text()
        self.assertNotIn("env->tr.flags = DESC_P_MASK | (11 << DESC_TYPE_SHIFT);", hvdbt_c)
        self.assertIn("env->tr.flags = (s.tr & 0xfffc) ? (DESC_P_MASK | (9 << DESC_TYPE_SHIFT)) : 0;", hvdbt_c)

    def test_background_mode_guards_foreground_activation(self):
        session_m = (VIM_DIR / "VIMSession.m").read_text()
        metal_view_m = (VIM_DIR / "VIMMetalView.m").read_text()
        app_delegate_m = (VIM_DIR / "AppDelegate.m").read_text()
        packager_py = (SOURCE_DIR / "scripts" / "package-vag-runtime.py").read_text()
        info_plist = (SOURCE_DIR / "support" / "App-Info.plist").read_text()
        # Every activateIgnoringOtherApps / orderFront / makeKeyAndOrderFront in VIMSession.m
        # must respect --background without ever pushing a user-triggered HUD window to back.
        self.assertIn("if([command[@\"Focus\"] boolValue]&&!VIMLaunchedInBackground())", session_m)
        self.assertIn("if(sender==nil&&VIMLaunchedInBackground()) {\n        if(!self.window.visible)[self.window orderBack:nil];\n    } else {\n        [self.window orderFront:nil];\n    }", session_m)
        self.assertNotIn("if(VIMLaunchedInBackground())[self.window orderBack:nil];\n    else [self.window orderFront:nil];", session_m)
        self.assertIn("Fullscreen transition is disabled in --background mode.", session_m)
        self.assertIn("if(![arguments containsObject:@\"--background\"])", app_delegate_m)
        # VIMMetalView must never hide the host cursor when the window is occluded or covered by another window (e.g., popover/other app).
        self.assertIn("isPointOccludedByOtherWindow:", metal_view_m)
        self.assertIn("windowNumberAtPoint:screenPoint belowWindowWithWindowNumber:0", metal_view_m)
        self.assertIn("BOOL windowVisible=[self isWindowVisiblyPresented];", metal_view_m)
        # Windows guests must not attach unused SSH (:22) or guest-SMB (:445) TCP listen hostfwds.
        self.assertIn("if(!windowsGuest&&[config[@\"SSHEnabled\"] boolValue])", session_m)
        self.assertIn("if(!windowsGuest&&[config[@\"FileSharingEnabled\"] boolValue])", session_m)
        # Runtime helpers must carry stable codesign identifiers and app plist declares Local Network usage.
        self.assertIn("'--identifier', 'com.aotianneo.chimeravm.qemu'", packager_py)
        self.assertIn("'--identifier', 'com.aotianneo.chimeravm.qemu-img'", packager_py)
        self.assertIn("'--identifier', 'com.aotianneo.chimeravm.virgl-render-server'", packager_py)
        self.assertIn("NSLocalNetworkUsageDescription", info_plist)
        # selectPointerDeviceWithCompletion must always invoke completion on stale/stopped paths.
        self.assertIn(
            "if(!session||!session.task.running||generation!=session.inputGeneration){if(completion)completion();return;}",
            session_m,
        )
        # Empty Slot-0 removable-image must never attach to Windows guests at boot (prevents XP C:\ drive steal).
        self.assertIn("BOOL windowsSlot0ImageAttached=diskImage;", session_m)
        self.assertIn(
            "BOOL dynamicSlot0DMG=(!slot&&self.machine.windowsGuest&&[format isEqual:@\"dmg\"]&&![self.imageDevices containsObject:@0]);",
            session_m,
        )

    @unittest.skipUnless(QEMU_BIN.exists(), "Prebuilt QEMU binary not present")
    def test_qemu_qmp_dry_runs_across_eras_and_dynamic_slot0_dmg(self):
        with tempfile.TemporaryDirectory(prefix="vag-test-hypervisor-compat-qemu-", dir="/tmp") as td:
            root = Path(td)
            assert self._probe_bin is not None
            out = subprocess.check_output((str(self._probe_bin), "--dump-qemu"), text=True)
            fixtures = json.loads(out)

            disk = root / "system.img"
            disk.write_bytes(b"\x00" * (1024 * 1024))
            iso = root / "express.iso"
            iso.write_bytes(b"\x00" * (256 * 1024))
            flp = root / "express.img"
            flp.write_bytes(b"\x00" * (1440 * 1024))

            def run_qemu(name: str, spec: dict, vga: str = "std", extra_media: bool = False,
                         test_hotplug_slot0_dmg: bool = False):
                qmp_sock = root / f"{name}.qmp"
                args = [
                    str(QEMU_BIN),
                    "-L", str(BIOS_DIR),
                    "-machine", spec["machine"],
                    "-accel", "tcg,thread=multi",
                    "-cpu", spec["cpu"],
                    "-smp", "2,sockets=1,cores=2,threads=1",
                    "-m", str(spec["mem"]),
                    "-nodefaults",
                    "-vga", vga,
                    "-display", "none",
                    "-S",
                    "-qmp", f"unix:{qmp_sock},server=on,wait=off",
                    "-audiodev", "none,id=audio0",
                    "-netdev", "user,id=net0,ipv6=off",
                    "-device", f"{spec['nic']},id=ethernet,netdev=net0",
                    "-drive", f"id=system,if=none,format=raw,file={disk}",
                    "-drive", "id=cdrom,if=none,media=cdrom,readonly=on",
                    "-device", "ide-cd,id=cdrom-device,bus=ide.1,unit=0,drive=cdrom,bootindex=1",
                ]
                args.extend(spec["usb"])
                args.extend(spec["disk"])
                args.extend(spec["audio"])
                if "express_iso" in spec:
                    args.extend([
                        "-drive", f"id=express-setup,if=none,media=cdrom,format=raw,readonly=on,file={iso}",
                        "-device", spec["express_iso"],
                    ])
                if "express_floppy" in spec:
                    args.extend([
                        "-drive", f"id=express-floppy,if=none,format=raw,readonly=on,file={flp}",
                    ])
                    args.extend(spec["express_floppy"])
                if extra_media:
                    for idx, port in enumerate(spec["extra_ports"], start=1):
                        args.extend([
                            "-drive", f"id=image-backend-{idx},if=none,media=cdrom,format=raw,readonly=on,file={iso}",
                            "-device", f"usb-bot,id=image-usb-{idx},bus={spec['extra_bus']},port={port}",
                            "-device", f"scsi-cd,id=image-disk-{idx},bus=image-usb-{idx}.0,drive=image-backend-{idx}",
                        ])

                env = os.environ.copy()
                env.pop("VIM_NO_HYPERV", None)
                proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                try:
                    deadline = time.time() + 10.0
                    while not qmp_sock.exists():
                        if proc.poll() is not None:
                            err = proc.stderr.read().decode("utf-8", "replace")
                            self.fail(f"QEMU exited early for {name} (rc={proc.returncode}): {err}")
                        if time.time() > deadline:
                            self.fail(f"Timed out waiting for QMP socket for {name}")
                        time.sleep(0.05)

                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.settimeout(5.0)
                        s.connect(str(qmp_sock))
                        buf = bytearray()
                        greeting = _qmp_recv(s, buf)
                        self.assertIn("QMP", greeting)
                        self.assertIn("return", _qmp_cmd(s, buf, "qmp_capabilities"))
                        status = _qmp_cmd(s, buf, "query-status")
                        self.assertEqual(status["return"]["status"], "prelaunch")
                        pci = _qmp_cmd(s, buf, "query-pci")["return"]
                        blocks = _qmp_cmd(s, buf, "query-block")["return"]
                        qtree = _qmp_cmd(
                            s, buf, "human-monitor-command", {"command-line": "info qtree"}
                        )["return"]
                        if test_hotplug_slot0_dmg:
                            hmp = _qmp_cmd(
                                s, buf, "human-monitor-command",
                                {"command-line": "drive_add 0 id=removable-image,if=none,media=disk,readonly=on"},
                            )["return"]
                            self.assertEqual(hmp.strip(), "OK", msg=f"drive_add failed: {hmp}")
                            r1 = _qmp_cmd(s, buf, "device_add", {
                                "driver": "usb-bot", "id": "image-usb",
                                "bus": spec["extra_bus"], "port": str(spec["slot0_port"]),
                            })
                            self.assertIn("return", r1, msg=f"slot0 usb-bot failed: {r1}")
                            r2 = _qmp_cmd(s, buf, "device_add", {
                                "driver": "scsi-hd", "id": "image-device",
                                "bus": "image-usb.0", "drive": "removable-image",
                                "removable": True, "logical_block_size": 512, "physical_block_size": 512,
                            })
                            self.assertIn("return", r2, msg=f"slot0 scsi-hd failed: {r2}")
                            r3 = _qmp_cmd(s, buf, "qom-set", {
                                "path": "/machine/peripheral/image-usb",
                                "property": "attached", "value": True,
                            })
                            self.assertIn("return", r3, msg=f"slot0 attach failed: {r3}")
                        _qmp_cmd(s, buf, "quit")
                    proc.wait(timeout=5.0)
                    return pci, blocks, qtree
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5.0)
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()

            # 1. Win2k (5.0.2195): coreduo,-nx,-monitor, IDE, rtl8139, AC97, no xHCI
            _, _, qtree_w2k = run_qemu("win2k", fixtures["win2k"])
            self.assertNotIn("qemu-xhci", qtree_w2k)
            self.assertIn("dev: AC97", qtree_w2k)
            self.assertIn("dev: rtl8139", qtree_w2k)

            # 2. XP SP3 x86 + Express ISO + Express Floppy (no empty Slot-0 usb-bot at boot,
            #    and dynamic Slot-0 DMG hot-attach on usb.0 port 3 succeeds on demand!)
            _, _, qtree_xp = run_qemu("xp", fixtures["xp"], test_hotplug_slot0_dmg=True)
            self.assertNotIn("qemu-xhci", qtree_xp)
            self.assertNotIn('id "image-usb"', qtree_xp)
            self.assertIn('id "express-setup-device"', qtree_xp)
            self.assertIn('id "express-floppy-device"', qtree_xp)
            self.assertEqual(qtree_xp.count("dev: isa-fdc"), 1)

            # 3. XP x64 (5.2.3790): 64-bit Penryn + IDE + rtl8139 + AC97, no xHCI
            _, _, qtree_xp64 = run_qemu("xp64", fixtures["xp64"])
            self.assertNotIn("qemu-xhci", qtree_xp64)
            self.assertIn("dev: rtl8139", qtree_xp64)
            self.assertIn("dev: AC97", qtree_xp64)

            # 4a. Vista SP2 baseline: pc + ahci0 + e1000 + usb-audio, no xHCI
            _, _, qtree_vista = run_qemu("vista", fixtures["vista"])
            self.assertNotIn("qemu-xhci", qtree_vista)
            self.assertIn('dev: ich9-ahci, id "ahci0"', qtree_vista)
            self.assertIn("dev: e1000", qtree_vista)
            self.assertIn("dev: usb-audio", qtree_vista)

            # 4b. Win7 SP1 baseline: pc + ahci0 + e1000 + intel-hda, no xHCI
            _, _, qtree_w7 = run_qemu("win7", fixtures["win7"])
            self.assertNotIn("qemu-xhci", qtree_w7)
            self.assertIn('dev: ich9-ahci, id "ahci0"', qtree_w7)
            self.assertIn("dev: intel-hda", qtree_w7)

            # 5. 2014 Technical Preview (6.4.9841): Q35 + AHCI + xHCI + e1000e + ich9-intel-hda + 3x AdditionalMedia
            _, _, qtree_tp64 = run_qemu("tp64", fixtures["tp64"], extra_media=True)
            self.assertIn('dev: qemu-xhci, id "xhci"', qtree_tp64)
            self.assertIn("dev: e1000e", qtree_tp64)
            self.assertIn("dev: ich9-intel-hda", qtree_tp64)
            self.assertNotIn('id "ahci0"', qtree_tp64)
            self.assertIn('id "express-setup-device"', qtree_tp64)

            # 6. Win11 24H2 (10.0.26100): Q35 + AHCI + 3x AdditionalMedia + dynamic slot-0 DMG hot-attach on port 7!
            _, _, qtree_w11 = run_qemu("win11_ahci", fixtures["win11_ahci"], extra_media=True, test_hotplug_slot0_dmg=True)
            self.assertIn('dev: qemu-xhci, id "xhci"', qtree_w11)
            self.assertIn('id "image-usb-3"', qtree_w11)

            # 7. Win11 26H1 (10.0.28000): Q35 + NVMe
            pci_nvme, blocks_nvme, qtree_nvme = run_qemu("win11_nvme", fixtures["win11_nvme"])
            self.assertIn('dev: nvme, id "system-disk"', qtree_nvme)
            self.assertTrue(
                any(b.get("device") == "system" and b.get("qdev") == "system-disk" for b in blocks_nvme),
                msg=f"system NVMe block missing: {blocks_nvme}",
            )
            pci_classes = [d.get("class_info", {}).get("class") for bus in pci_nvme for d in bus.get("devices", [])]
            self.assertIn(0x0108, pci_classes, "NVMe PCI controller (class 0x0108) missing")

            # 8. Comma + space in VM bundle path: -serial file:<raw> (NO QemuOpts ,, doubling!)
            #    while QemuOpts -name / -drive double commas. Regression for E2E-4(b) VIMSession.m:2551.
            comma_state = root / "Win11, Portable Test.vintelmac" / "State"
            comma_state.mkdir(parents=True, exist_ok=True)
            comma_com1 = comma_state / "com1.log"
            comma_disk = comma_state / "disk.img"
            comma_disk.write_bytes(b"\x00" * (1024 * 1024))
            comma_qmp = root / "qmp_comma.sock"
            comma_spec = fixtures["win11_ahci"]
            comma_args = [
                str(QEMU_BIN),
                "-name", "Win11,, Portable Test",
                "-L", str(BIOS_DIR),
                "-machine", comma_spec["machine"],
                "-accel", "tcg,thread=multi",
                "-cpu", comma_spec["cpu"],
                "-smp", "2,sockets=1,cores=2,threads=1",
                "-m", str(comma_spec["mem"]),
                "-nodefaults",
                "-vga", "std",
                "-display", "none",
                "-S",
                "-qmp", f"unix:{comma_qmp},server=on,wait=off",
                "-serial", f"file:{comma_com1}",
                "-drive", f"id=system,if=none,format=raw,file={str(comma_disk).replace(',', ',,')}",
                *comma_spec["disk"],
            ]
            cproc = subprocess.Popen(comma_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.time() + 10.0
                while not comma_qmp.exists():
                    if cproc.poll() is not None:
                        self.fail(f"QEMU failed on comma+space path (rc={cproc.returncode}): {cproc.stderr.read().decode('utf-8', 'replace')}")
                    if time.time() > deadline:
                        self.fail("Timed out waiting for QMP socket on comma+space path")
                    time.sleep(0.05)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(5.0)
                    s.connect(str(comma_qmp))
                    buf = bytearray()
                    self.assertIn("QMP", _qmp_recv(s, buf))
                    self.assertIn("return", _qmp_cmd(s, buf, "qmp_capabilities"))
                    _qmp_cmd(s, buf, "quit")
                cproc.wait(timeout=5.0)
            finally:
                if cproc.poll() is None:
                    cproc.kill()
                    cproc.wait(timeout=5.0)
                if cproc.stdout is not None:
                    cproc.stdout.close()
                if cproc.stderr is not None:
                    cproc.stderr.close()
            self.assertTrue(comma_com1.is_file(), "QEMU must open State/com1.log at raw comma+space path")

    @unittest.skipUnless(QEMU_BIN.exists(), "Prebuilt QEMU binary not present")
    def test_qemu_qmp_win10_win11_modern_isa_zero_warnings(self):
        assert self._probe_bin is not None
        fixtures = json.loads(subprocess.check_output((str(self._probe_bin), "--dump-qemu"), text=True))

        userland_on = (
            "adx", "rdseed", "sha-ni", "clflushopt", "clwb", "vaes", "vpclmulqdq",
            "rdpid", "serialize", "wbnoinvd", "fzrm", "xgetbv1", "avx-vnni", "gfni",
        )
        kernel_on = (
            "umip", "arch-capabilities", "spec-ctrl",
            "rdctl-no", "ibrs-all", "mds-no", "ssb-no", "skip-l1dfl-vmentry",
            "pschange-mc-no", "taa-no", "sbdr-ssdp-no", "fbsdp-no", "psdp-no",
            "bhi-no", "pbrsb-no", "gds-no", "rfds-no",
        )
        expected_on = userland_on + kernel_on
        expected_off = ("smap", "pku", "la57", "invpcid", "rsba")
        win7_win8_off = ("umip", "arch-capabilities", "spec-ctrl") + expected_off

        cases = (
            ("win10-tcg", fixtures["win10"]["cpu_tcg"], "0", 60, 4, None, expected_on, expected_off, 1),
            ("win10-hvdbt", fixtures["win10"]["cpu"], "1", 60, 4, None, expected_on, expected_off, 1),
            ("win11-tcg", fixtures["win11_ahci"]["cpu_tcg"], "0", 183, 1, "Intel Core Processor (Raptor Lake)", expected_on, expected_off, 1),
            ("win11-hvdbt", fixtures["win11_ahci"]["cpu"], "1", 183, 1, "Intel Core Processor (Raptor Lake)", expected_on, expected_off, 1),
            ("win7-userland", fixtures["win7"]["cpu_tcg"], "0", 60, 4, None, userland_on, win7_win8_off, 1),
            ("win81-userland", fixtures["win81"]["cpu_tcg"], "0", 60, 4, None, userland_on, win7_win8_off, 1),
        )

        with tempfile.TemporaryDirectory(prefix="vag-test-modern-isa-qmp-", dir="/tmp") as td:
            root = Path(td)
            for label, cpu_arg, hvdbt_val, exp_model, exp_stepping, exp_model_id, on_props, off_props, min_lvl7 in cases:
                qmp_sock = root / f"{label}.qmp"
                env = os.environ.copy()
                env["LC_HVDBT"] = hvdbt_val
                proc = subprocess.Popen(
                    [
                        str(QEMU_BIN), "-L", str(BIOS_DIR),
                        "-machine", "q35,hpet=on",
                        "-accel", "tcg,thread=multi",
                        "-cpu", cpu_arg,
                        "-m", "512", "-nodefaults", "-vga", "none", "-display", "none", "-S",
                        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                )
                try:
                    deadline = time.time() + 10.0
                    while not qmp_sock.exists():
                        if proc.poll() is not None:
                            err = proc.stderr.read().decode("utf-8", "replace")
                            self.fail(f"QEMU exited early for {label} (rc={proc.returncode}): {err}")
                        if time.time() > deadline:
                            self.fail(f"Timed out waiting for QMP socket for {label}")
                        time.sleep(0.05)

                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.settimeout(5.0)
                        s.connect(str(qmp_sock))
                        buf = bytearray()
                        _qmp_recv(s, buf)
                        _qmp_cmd(s, buf, "qmp_capabilities")
                        cpu_path = "/machine/unattached/device[0]"
                        for prop in on_props:
                            val = _qmp_cmd(s, buf, "qom-get", {"path": cpu_path, "property": prop})
                            self.assertIs(val.get("return"), True, msg=f"{label}: expected {prop}=True, got {val}")
                        for prop in off_props:
                            val = _qmp_cmd(s, buf, "qom-get", {"path": cpu_path, "property": prop})
                            self.assertIs(val.get("return"), False, msg=f"{label}: expected {prop}=False, got {val}")
                        lvl7 = _qmp_cmd(s, buf, "qom-get", {"path": cpu_path, "property": "level-func7"}).get("return")
                        self.assertGreaterEqual(int(lvl7), min_lvl7, msg=f"{label}: level-func7 must be >= {min_lvl7}")
                        model = _qmp_cmd(s, buf, "qom-get", {"path": cpu_path, "property": "model"}).get("return")
                        stepping = _qmp_cmd(s, buf, "qom-get", {"path": cpu_path, "property": "stepping"}).get("return")
                        self.assertEqual(int(model), exp_model, msg=f"{label}: model mismatch")
                        self.assertEqual(int(stepping), exp_stepping, msg=f"{label}: stepping mismatch")
                        if exp_model_id is not None:
                            model_id = _qmp_cmd(s, buf, "qom-get", {"path": cpu_path, "property": "model-id"}).get("return")
                            self.assertEqual(model_id, exp_model_id, msg=f"{label}: model-id mismatch")
                        _qmp_cmd(s, buf, "quit")
                    _, stderr_bytes = proc.communicate(timeout=5.0)
                    stderr_text = stderr_bytes.decode("utf-8", "replace").strip()
                    self.assertEqual(proc.returncode, 0, msg=f"{label} exited with rc={proc.returncode}: {stderr_text}")
                    self.assertEqual(stderr_text, "", msg=f"{label} emitted unexpected QEMU/TCG warnings: {stderr_text}")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5.0)
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.stderr is not None:
                        proc.stderr.close()

    def test_session_dev_rpc_channel_a_wiring(self):
        session_m = (VIM_DIR / "VIMSession.m").read_text()
        self.assertIn('if([gpu isEqual:@"neptune"])return @"virtio-gpu";', session_m)
        self.assertIn('BOOL useVirtioGPU=[gpuPref isEqual:@"virtio-gpu"];', session_m)
        self.assertIn("VIMWindowsDisplayGlobalArgumentsForVRAM(winChipset,gpuPref,useVirtioGPU,winVRAMMiB)", session_m)
        self.assertIn("VIMWindowsSystemDiskBootIndex(winFirmware)", session_m)
        self.assertIn("VIMWindowsCDROMBootIndex(winFirmware)", session_m)
        self.assertIn('VIMWindowsSystemDiskDeviceArgumentsWithBootIndex(winChipset,winStorageBus,@"system",VIMWindowsSystemDiskBootIndex(winFirmware))', session_m)
        self.assertIn("if(session.windowsAgent)session.windowsAgent.devRpcAllowed=(session.diagnosticDirectory.length>0);", session_m)
        self.assertIn("agent.devRpcAllowed=(self.diagnosticDirectory.length>0);", session_m)
        self.assertIn("self.windowsAgent.devRpcAllowed=NO;", session_m)
        # QEMU -serial file:<path> takes raw path (qemu_chr_parse_compat), NEVER QemuOpts VIMOptionPath comma-doubling.
        self.assertNotIn('@"-serial",[NSString stringWithFormat:@"file:%@",VIMOptionPath(', session_m)
        self.assertIn('@"-serial",[NSString stringWithFormat:@"file:%@",[self.machine.URL.path stringByAppendingPathComponent:@"State/serial.log"]],', session_m)
        self.assertIn('Apple Silicon hardware TSO (HVDBT)', session_m)
        self.assertNotIn('[Virtual Intel Mac] Memory ordering: normal runtime barriers\\n', session_m)
        for action in (
            "windows-agent-state",
            "windows-exec",
            "guest-exec",
            "windows-stage-http",
            "windows-query-events",
            "windows-install-driver",
            "virtiofs-stats",
        ):
            self.assertIn(f'@"{action}"', session_m)
        for token in (
            "VIMVMwareToolsController",
            "populateSharedFoldersMenu:",
            "virtiofs-update-shares",
            "query-virtiofs-stats",
            "hostmem=%@",
            "VirtioFSState",
            "SharedFolderTransport",
            "WindowsVRAMMiB",
            "PendingGuestToolsVirtioFsInstall",
        ):
            self.assertIn(token, session_m)
        self.assertNotIn("virtio-fs-pci,id=vag_virtiofs0", session_m)
        self.assertIn("PrivateInput is not supported for Windows Dev Harness exec.", session_m)

    def test_com2_virtiofs_and_install_updates_protocol(self):
        probe_src = r'''
#import <Cocoa/Cocoa.h>
#import "VIMWindowsGuestAgent.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static BOOL spinUntil(NSTimeInterval timeoutSec, BOOL (^pred)(void)) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutSec];
    while (!pred() && [deadline timeIntervalSinceNow] > 0) {
        [NSRunLoop.mainRunLoop runMode:NSDefaultRunLoopMode
                            beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
    }
    return pred();
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) return 2;
        NSString *sockPath = [NSString stringWithUTF8String:argv[1]];
        VIMWindowsGuestAgent *agent = [VIMWindowsGuestAgent new];
        NSError *err = nil;
        EXPECT([agent startWithSocketPath:sockPath error:&err], "startWithSocketPath succeeds");
        EXPECT(spinUntil(5.0, ^BOOL { return agent.isConnected; }), "agent connects and receives hello");

        EXPECT([agent.virtioFsState isEqualToString:@"idle"], "hello virtioFsState=idle parsed");
        EXPECT([agent.agentVersion isEqualToString:@"1.2.3"], "hello agentVersion parsed");
        EXPECT([agent.driverVersion isEqualToString:@"100.100.104.58210"], "hello driverVersion parsed");
        EXPECT(agent.virtioFsShareCount == 0, "hello virtioFsShareCount=0 parsed");
        EXPECT(agent.guestKB4490628Present, "hello kb4490628Present=true parsed");
        EXPECT(!agent.guestKB4474419Present, "hello kb4474419Present=false parsed");
        EXPECT(agent.guestKB3140245Present, "hello kb3140245Present=true parsed");
        EXPECT(agent.guestUpdatesPending, "hello guestUpdatesPending=true parsed");

        // 1. virtiofs-shares-updated resolved via dedicated result message.
        __block BOOL sync1Done = NO, sync1OK = NO;
        __block NSString *sync1State = nil;
        __block NSInteger sync1Count = -1;
        [agent notifyVirtioFSSharesUpdatedWithGeneration:1 count:2 completion:^(BOOL ok, NSString *st, NSString *rsn, NSInteger cnt, NSString *e) {
            (void)rsn; (void)e;
            sync1OK = ok; sync1State = st; sync1Count = cnt; sync1Done = YES;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return sync1Done; }), "virtiofs sync #1 completes");
        EXPECT(sync1OK && [sync1State isEqualToString:@"active"] && sync1Count == 2, "sync #1 -> active count=2");
        EXPECT([agent.mountedDrive isEqualToString:@"Z:"], "active sync sets mountedDrive=Z:");

        // 2. virtiofs-shares-updated resolved via pushed refreshed status JSON (0 shares -> idle).
        __block BOOL sync2Done = NO, sync2OK = NO;
        __block NSString *sync2State = nil;
        __block NSInteger sync2Count = -1;
        [agent notifyVirtioFSSharesUpdatedWithGeneration:2 count:0 completion:^(BOOL ok, NSString *st, NSString *rsn, NSInteger cnt, NSString *e) {
            (void)rsn; (void)e;
            sync2OK = ok; sync2State = st; sync2Count = cnt; sync2Done = YES;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return sync2Done; }), "virtiofs sync #2 via status push completes");
        EXPECT(sync2OK && [sync2State isEqualToString:@"idle"] && sync2Count == 0, "sync #2 -> idle count=0");

        // 3. Path B install-updates with request id correlation (stale id ignored, matching id resolves).
        __block BOOL updDone = NO, updOK = NO, updReboot = NO;
        [agent requestInstallUpdatesWithCompletion:^(BOOL ok, BOOL rebootRequired, NSString *e) {
            (void)e;
            updOK = ok; updReboot = rebootRequired; updDone = YES;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return updDone; }), "install-updates completes");
        EXPECT(updOK && updReboot, "install-updates returns ok=YES rebootRequired=YES");
        EXPECT(!agent.guestUpdatesPending, "guestUpdatesPending cleared after install-updates-result");

        [agent stop];
        EXPECT(agent.agentVersion == nil && agent.driverVersion == nil, "stop clears cached agentVersion and driverVersion");
        return 0;
    }
}
'''
        with tempfile.TemporaryDirectory(prefix="vag-test-com2-virtiofs-", dir="/tmp") as td:
            root = Path(td)
            src = root / "vfs_com2_probe.m"
            bin_path = root / "vfs_com2_probe"
            sock_path = root / "com2.sock"
            src.write_text(probe_src)
            subprocess.run(
                (
                    "xcrun", "clang", "-fobjc-arc",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-I", str(VIM_DIR),
                    str(src),
                    str(VIM_DIR / "VIMWindowsGuestAgent.m"),
                    "-framework", "Cocoa",
                    "-o", str(bin_path),
                ),
                check=True,
            )

            seen_msgs: list[dict] = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(1)
            srv.settimeout(10.0)

            def serve():
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(10.0)
                    conn.sendall((json.dumps({
                        "type": "hello",
                        "os": "Windows 7 SP1",
                        "osBuild": 7601,
                        "agentVersion": "1.2.3",
                        "driverVersion": "100.100.104.58210",
                        "virtioFsState": "idle",
                        "virtioFsReason": "",
                        "virtioFsShareCount": 0,
                        "kb4490628Present": True,
                        "kb4474419Present": False,
                        "kb3140245Present": True,
                        "guestUpdatesPending": True,
                    }) + "\n").encode("utf-8"))
                    buf = bytearray()
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        while b"\n" in buf:
                            line, _, rest = buf.partition(b"\n")
                            buf[:] = rest
                            if not line:
                                continue
                            msg = json.loads(line.decode("utf-8"))
                            seen_msgs.append(msg)
                            mtype = msg.get("type")
                            if mtype == "virtiofs-shares-updated":
                                gen = msg.get("generation")
                                cnt = msg.get("count")
                                if gen == 1:
                                    # Unsolicited status without generation MUST NOT prematurely resolve pending sync!
                                    conn.sendall((json.dumps({
                                        "type": "status",
                                        "virtioFsState": "unavailable",
                                        "virtioFsReason": "transient-noise",
                                        "virtioFsShareCount": 0,
                                    }) + "\n").encode("utf-8"))
                                    # Stale older-generation ack MUST be ignored!
                                    conn.sendall((json.dumps({
                                        "type": "virtiofs-shares-updated-result",
                                        "generation": 0,
                                        "ok": False,
                                        "state": "unavailable",
                                        "shareCount": 0,
                                        "error": "stale-gen",
                                    }) + "\n").encode("utf-8"))
                                    conn.sendall((json.dumps({
                                        "type": "virtiofs-shares-updated-result",
                                        "generation": gen,
                                        "ok": True,
                                        "state": "active",
                                        "shareCount": cnt,
                                        "drive": "Z:",
                                    }) + "\n").encode("utf-8"))
                                else:
                                    # Unsolicited status without generation MUST be ignored; matching generation resolves.
                                    conn.sendall((json.dumps({
                                        "type": "status",
                                        "virtioFsState": "active",
                                        "virtioFsShareCount": 2,
                                    }) + "\n").encode("utf-8"))
                                    conn.sendall((json.dumps({
                                        "type": "status",
                                        "generation": gen,
                                        "virtioFsState": "idle",
                                        "virtioFsReason": "",
                                        "virtioFsShareCount": 0,
                                        "mountedDrive": "",
                                    }) + "\n").encode("utf-8"))
                            elif mtype == "install-updates":
                                req_id = msg.get("id", "")
                                # First send a stale mismatched id that MUST be ignored.
                                conn.sendall((json.dumps({
                                    "type": "install-updates-result",
                                    "id": "stale-wrong-id",
                                    "ok": False,
                                    "rebootRequired": False,
                                    "error": "wrong-id",
                                }) + "\n").encode("utf-8"))
                                conn.sendall((json.dumps({
                                    "type": "install-updates-result",
                                    "id": req_id,
                                    "ok": True,
                                    "installed": ["KB4490628", "KB4474419", "KB3140245"],
                                    "rebootRequired": True,
                                    "guestUpdatesPending": False,
                                    "error": "",
                                }) + "\n").encode("utf-8"))

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            try:
                res = subprocess.run([str(bin_path), str(sock_path)], capture_output=True, text=True, timeout=15)
                self.assertEqual(res.returncode, 0, msg=f"COM2 VirtIO-FS probe failed:\n{res.stderr}")
            finally:
                t.join(timeout=5.0)
                srv.close()

            upd_msgs = [m for m in seen_msgs if m.get("type") == "install-updates"]
            self.assertEqual(len(upd_msgs), 1)
            self.assertTrue(bool(upd_msgs[0].get("id")), "install-updates wire message must include non-empty id")

    def test_com2_dev_harness_rpc_bridge_and_security_gate(self):
        probe_src = r'''
#import <Cocoa/Cocoa.h>
#import "VIMWindowsGuestAgent.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static BOOL spinUntil(NSTimeInterval timeoutSec, BOOL (^pred)(void)) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutSec];
    while (!pred() && [deadline timeIntervalSinceNow] > 0) {
        [NSRunLoop.mainRunLoop runMode:NSDefaultRunLoopMode
                            beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
    }
    return pred();
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) { fprintf(stderr, "missing socket path\n"); return 2; }
        NSString *sockPath = [NSString stringWithUTF8String:argv[1]];
        VIMWindowsGuestAgent *agent = [VIMWindowsGuestAgent new];
        EXPECT(!agent.devRpcAllowed, "devRpcAllowed defaults to NO");
        EXPECT(!agent.guestDevRpcEnabled, "guestDevRpcEnabled defaults to NO");
        NSError *err = nil;
        EXPECT([agent startWithSocketPath:sockPath error:&err], "startWithSocketPath succeeds");
        EXPECT(spinUntil(5.0, ^BOOL { return agent.isConnected; }), "agent connects and receives hello");
        EXPECT(agent.guestDevRpcEnabled, "hello devRpcEnabled=true parsed");
        NSDictionary *st0 = agent.diagnosticState;
        EXPECT([st0[@"DevRpcEnabled"] boolValue], "diagnosticState exports DevRpcEnabled=YES");
        EXPECT(![st0[@"DevRpcAllowed"] boolValue], "diagnosticState exports DevRpcAllowed=NO before opt-in");

        // 1. Security gate: devRpcAllowed=NO MUST refuse all 4 Dev RPCs without sending on wire.
        __block NSDictionary *gatedRes = nil;
        [agent executeDevCommand:@"echo blocked" cwd:nil shell:YES elevated:NO timeoutMs:5000 completion:^(NSDictionary *r) {
            gatedRes = r;
        }];
        EXPECT(gatedRes != nil, "gated exec returns synchronously");
        EXPECT(![gatedRes[@"OK"] boolValue] && [gatedRes[@"ExitCode"] integerValue] == -1, "gated exec fails with ExitCode=-1");
        EXPECT([gatedRes[@"Error"] containsString:@"--guest-diagnostics"], "gated exec error explains --guest-diagnostics gate");

        __block NSDictionary *gatedStage = nil;
        [agent stageHTTPURL:@"http://127.0.0.1:8080/a" destination:@"C:\\a" sha256:nil timeoutMs:5000 completion:^(NSDictionary *r) {
            gatedStage = r;
        }];
        EXPECT(gatedStage != nil && ![gatedStage[@"OK"] boolValue], "gated stage_http refused");

        __block NSDictionary *gatedEvents = nil;
        [agent queryEventLog:@"System" maxCount:5 timeoutMs:5000 completion:^(NSDictionary *r) {
            gatedEvents = r;
        }];
        EXPECT(gatedEvents != nil && ![gatedEvents[@"OK"] boolValue], "gated query_events refused");

        __block NSDictionary *gatedInstall = nil;
        [agent installDriverINF:@"C:\\drv.inf" certPath:nil elevated:YES timeoutMs:5000 completion:^(NSDictionary *r) {
            gatedInstall = r;
        }];
        EXPECT(gatedInstall != nil && ![gatedInstall[@"OK"] boolValue], "gated install_driver refused");

        // Enable diagnostic gate.
        agent.devRpcAllowed = YES;
        EXPECT([agent.diagnosticState[@"DevRpcAllowed"] boolValue], "diagnosticState reflects DevRpcAllowed=YES");

        // 2. Normal dev-exec (exit 0, elevated=YES, cwd set).
        __block NSDictionary *r1 = nil;
        [agent executeDevCommand:@"echo ok" cwd:@"C:\\Windows" shell:YES elevated:YES timeoutMs:5000 completion:^(NSDictionary *r) {
            r1 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r1 != nil; }), "exec rc=0 completes");
        EXPECT([r1[@"OK"] boolValue], "exec rc=0 OK=YES");
        EXPECT([r1[@"ExitCode"] integerValue] == 0, "exec rc=0 ExitCode=0");
        EXPECT(![r1[@"TimedOut"] boolValue], "exec rc=0 TimedOut=NO");
        EXPECT([r1[@"Stdout"] isEqual:@"hello\r\n"], "exec rc=0 Stdout matches");
        EXPECT([r1[@"Error"] isEqual:@""], "exec rc=0 Error empty");

        // 3. Non-zero exit code preserves ExitCode=7 with empty Error so vag-ctl preserves rc.
        __block NSDictionary *r2 = nil;
        [agent executeDevCommand:@"exit 7" cwd:nil shell:YES elevated:NO timeoutMs:5000 completion:^(NSDictionary *r) {
            r2 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r2 != nil; }), "exec rc=7 completes");
        EXPECT([r2[@"OK"] boolValue], "exec rc=7 OK=YES");
        EXPECT([r2[@"ExitCode"] integerValue] == 7, "exec rc=7 ExitCode=7");
        EXPECT([r2[@"Error"] isEqual:@""], "exec rc=7 Error empty");

        // 4. Guest-reported timeout without error field synthesizes non-empty Error and keeps partial Stdout.
        __block NSDictionary *r3 = nil;
        [agent executeDevCommand:@"guest-timeout" cwd:nil shell:YES elevated:NO timeoutMs:5000 completion:^(NSDictionary *r) {
            r3 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r3 != nil; }), "exec guest timeout completes");
        EXPECT(![r3[@"OK"] boolValue], "exec guest timeout OK=NO");
        EXPECT([r3[@"TimedOut"] boolValue], "exec guest timeout TimedOut=YES");
        EXPECT([r3[@"Stdout"] isEqual:@"partial"], "exec guest timeout preserves partial stdout");
        EXPECT([r3[@"Error"] length] > 0, "exec guest timeout synthesizes Error string");

        // 5. Guest rpc-result dev-rpc-disabled rejection.
        __block NSDictionary *r4 = nil;
        [agent executeDevCommand:@"guest-disabled" cwd:nil shell:YES elevated:NO timeoutMs:5000 completion:^(NSDictionary *r) {
            r4 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r4 != nil; }), "exec guest disabled completes");
        EXPECT(![r4[@"OK"] boolValue] && [r4[@"ExitCode"] integerValue] == -1, "exec guest disabled fails");
        EXPECT([r4[@"Error"] isEqual:@"dev-rpc-disabled"], "exec guest disabled preserves exact error");

        // 6. stage_http validation + round-trip.
        __block NSDictionary *badStage = nil;
        [agent stageHTTPURL:@"file:///etc/passwd" destination:@"C:\\x" sha256:nil timeoutMs:5000 completion:^(NSDictionary *r) {
            badStage = r;
        }];
        EXPECT(badStage != nil && ![badStage[@"OK"] boolValue], "non-http URL rejected client-side");

        __block NSDictionary *r5 = nil;
        [agent stageHTTPURL:@"http://10.0.2.2:18080/pkg.bin" destination:@"C:\\Temp\\pkg.bin" sha256:@"deadbeef" timeoutMs:5000 completion:^(NSDictionary *r) {
            r5 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r5 != nil; }), "stage_http completes");
        EXPECT([r5[@"OK"] boolValue] && [r5[@"Bytes"] unsignedLongLongValue] == 4096, "stage_http Bytes=4096");
        EXPECT([r5[@"Sha256"] isEqual:@"deadbeef"] && [r5[@"Dest"] isEqual:@"C:\\Temp\\pkg.bin"], "stage_http Sha256 & Dest match");

        // 7. query_events round-trip.
        __block NSDictionary *r6 = nil;
        [agent queryEventLog:@"System" maxCount:10 timeoutMs:5000 completion:^(NSDictionary *r) {
            r6 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r6 != nil; }), "query_events completes");
        EXPECT([r6[@"OK"] boolValue] && [r6[@"Log"] isEqual:@"System"] && [r6[@"Count"] integerValue] == 1, "query_events summary matches");
        EXPECT([r6[@"Events"] isKindOfClass:NSArray.class] && [r6[@"Events"] count] == 1, "query_events array has 1 entry");

        // 8. install_driver round-trip (elevated + NeedsReboot).
        __block NSDictionary *r7 = nil;
        [agent installDriverINF:@"C:\\Temp\\viogpu3d.inf" certPath:@"C:\\Temp\\test.cer" elevated:YES timeoutMs:5000 completion:^(NSDictionary *r) {
            r7 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r7 != nil; }), "install_driver completes");
        EXPECT([r7[@"OK"] boolValue] && [r7[@"ExitCode"] integerValue] == 3010 && [r7[@"NeedsReboot"] boolValue],
               "install_driver returns ExitCode=3010 NeedsReboot=YES");

        // 8b. Tier 2 live mouse accel + display mode switch over COM2.
        EXPECT([agent sendSetMouseAccel:NO], "sendSetMouseAccel:NO succeeds while connected");
        EXPECT([agent sendSetMouseAccel:YES], "sendSetMouseAccel:YES succeeds while connected");
        EXPECT(![agent sendSetDisplayModeWidth:100 height:100 bpp:32], "sendSetDisplayMode rejects invalid dimensions");
        EXPECT([agent sendSetDisplayModeWidth:1280 height:720 bpp:32], "sendSetDisplayMode 1280x720x32 succeeds");

        // 9. Host-side timeout via tick() when guest stays silent (grace=0, timeoutMs=1000).
        agent.devRPCTimeoutGraceInterval = 0.0;
        __block NSDictionary *r8 = nil;
        [agent executeDevCommand:@"silent-hang" cwd:nil shell:YES elevated:NO timeoutMs:1000 completion:^(NSDictionary *r) {
            r8 = r;
        }];
        EXPECT(spinUntil(3.0, ^BOOL { return r8 != nil; }), "host timeout fires within 3s");
        EXPECT(![r8[@"OK"] boolValue] && [r8[@"TimedOut"] boolValue], "host timeout marks TimedOut=YES");

        // 10. Mid-flight transport disconnect fails pending RPC cleanly and resets guestDevRpcEnabled.
        agent.devRPCTimeoutGraceInterval = 15.0;
        __block NSDictionary *r9 = nil;
        [agent executeDevCommand:@"drop-connection" cwd:nil shell:YES elevated:NO timeoutMs:5000 completion:^(NSDictionary *r) {
            r9 = r;
        }];
        EXPECT(spinUntil(5.0, ^BOOL { return r9 != nil; }), "disconnect fails pending RPC");
        EXPECT(![r9[@"OK"] boolValue] && [r9[@"Error"] length] > 0, "disconnect returns non-empty error");
        EXPECT(!agent.isConnected && !agent.guestDevRpcEnabled, "disconnect clears connected and guestDevRpcEnabled");

        [agent stop];
        EXPECT(agent.agentVersion == nil && agent.driverVersion == nil, "stop clears cached agentVersion and driverVersion");
        return 0;
    }
}
'''
        with tempfile.TemporaryDirectory(prefix="vag-test-hypervisor-compat-rpc-", dir="/tmp") as td:
            root = Path(td)
            src = root / "rpc_probe.m"
            bin_path = root / "rpc_probe"
            sock_path = root / "com2.sock"
            src.write_text(probe_src)
            subprocess.run(
                (
                    "xcrun", "clang", "-fobjc-arc",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-I", str(VIM_DIR),
                    str(src),
                    str(VIM_DIR / "VIMWindowsGuestAgent.m"),
                    "-framework", "Cocoa",
                    "-o", str(bin_path),
                ),
                check=True,
            )

            seen_wire_msgs: list[dict] = []
            server_err: list[str] = []

            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(1)
            srv.settimeout(10.0)

            def serve():
                try:
                    conn, _ = srv.accept()
                    with conn:
                        conn.settimeout(10.0)
                        hello = {
                            "type": "hello",
                            "os": "Windows 10",
                            "user": "TestUser",
                            "hostname": "WIN10-TEST",
                            "agentVersion": "2.0.0",
                            "devRpcEnabled": True,
                        }
                        conn.sendall((json.dumps(hello) + "\n").encode("utf-8"))
                        buf = bytearray()
                        while True:
                            chunk = conn.recv(65536)
                            if not chunk:
                                break
                            buf.extend(chunk)
                            while b"\n" in buf:
                                line, _, rest = buf.partition(b"\n")
                                buf[:] = rest
                                if not line:
                                    continue
                                msg = json.loads(line.decode("utf-8"))
                                seen_wire_msgs.append(msg)
                                mtype = msg.get("type")
                                mid = msg.get("id", "")
                                if mtype == "query-status":
                                    continue
                                if mtype == "dev-exec":
                                    cmd = msg.get("command", "")
                                    if cmd == "echo ok":
                                        if not msg.get("elevated") or msg.get("cwd") != "C:\\Windows":
                                            server_err.append(f"unexpected echo ok wire payload: {msg}")
                                        reply = {
                                            "type": "exec-result", "id": mid, "ok": True,
                                            "exitCode": 0, "timedOut": False,
                                            "stdoutEncoding": "utf-8", "stderrEncoding": "utf-8",
                                            "stdout": "hello\r\n", "stderr": "",
                                        }
                                        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                                    elif cmd == "exit 7":
                                        reply = {
                                            "type": "exec-result", "id": mid, "ok": True,
                                            "exitCode": 7, "timedOut": False,
                                            "stdoutEncoding": "utf-8", "stderrEncoding": "utf-8",
                                            "stdout": "", "stderr": "fail",
                                        }
                                        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                                    elif cmd == "guest-timeout":
                                        reply = {
                                            "type": "exec-result", "id": mid, "ok": False,
                                            "exitCode": 1, "timedOut": True,
                                            "stdoutEncoding": "utf-8", "stderrEncoding": "utf-8",
                                            "stdout": "partial", "stderr": "",
                                        }
                                        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                                    elif cmd == "guest-disabled":
                                        reply = {
                                            "type": "rpc-result", "id": mid, "cmd": "dev-exec",
                                            "ok": False, "error": "dev-rpc-disabled",
                                        }
                                        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                                    elif cmd == "silent-hang":
                                        pass  # Intentionally omit reply to exercise host tick() timeout
                                    elif cmd == "drop-connection":
                                        return  # Close socket mid-flight
                                elif mtype == "stage_http":
                                    reply = {
                                        "type": "stage-result", "id": mid, "ok": True,
                                        "bytes": 4096, "sha256": msg.get("sha256", ""),
                                        "dest": msg.get("dest", ""), "error": "",
                                    }
                                    conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                                elif mtype == "query_events":
                                    reply = {
                                        "type": "events-result", "id": mid, "ok": True,
                                        "log": msg.get("log", "System"), "count": 1,
                                        "events": [{"record": 1, "eventId": 7036, "type": 4, "time": 1234, "source": "Service Control Manager"}],
                                    }
                                    conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                                elif mtype == "install_driver":
                                    if not msg.get("elevated"):
                                        server_err.append(f"install_driver missing elevated=true: {msg}")
                                    reply = {
                                        "type": "install-driver-result", "id": mid, "ok": True,
                                        "exitCode": 3010, "timedOut": False, "needsReboot": True,
                                        "output": "Installed",
                                    }
                                    conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                except Exception as exc:
                    server_err.append(str(exc))
                finally:
                    srv.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            res = subprocess.run((str(bin_path), str(sock_path)), capture_output=True, text=True, timeout=20.0)
            t.join(timeout=5.0)
            self.assertEqual(server_err, [], msg=f"Mock COM2 server errors: {server_err}")
            self.assertEqual(res.returncode, 0, msg=f"rpc_probe failed: {res.stderr}")
            # Confirm the gated "echo blocked" command NEVER crossed the COM2 wire!
            wire_cmds = [m.get("command") for m in seen_wire_msgs if m.get("type") == "dev-exec"]
            self.assertNotIn("echo blocked", wire_cmds)
            # Confirm Tier 2 mouse accel & display mode messages crossed COM2 cleanly.
            accel_msgs = [m for m in seen_wire_msgs if m.get("type") == "set-mouse-accel"]
            self.assertEqual([m.get("enabled") for m in accel_msgs], [False, True])
            mode_msgs = [m for m in seen_wire_msgs if m.get("type") == "set-display-mode"]
            self.assertEqual(len(mode_msgs), 1)
            self.assertEqual((mode_msgs[0].get("width"), mode_msgs[0].get("height"), mode_msgs[0].get("bpp")), (1280, 720, 32))
            self.assertTrue(mode_msgs[0].get("id"))

    def test_com2_silent_before_resident_agent_and_probes_on_reconnect(self):
        probe_src = r'''
#import <Foundation/Foundation.h>
#import "VIMWindowsGuestAgent.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", (msg)); return 1; } \
} while (0)

static BOOL spinUntil(NSTimeInterval timeoutSec, BOOL (^pred)(void)) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutSec];
    while (!pred() && [deadline timeIntervalSinceNow] > 0) {
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
    }
    return pred();
}

static void spinFor(NSTimeInterval durationSec) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:durationSec];
    while ([deadline timeIntervalSinceNow] > 0) {
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) return 2;
        NSString *sockPath = [NSString stringWithUTF8String:argv[1]];
        VIMWindowsGuestAgent *agent = [VIMWindowsGuestAgent new];
        __block int expressCount = 0;
        agent.onExpressEvent = ^(NSDictionary<NSString *, id> *ev) {
            (void)ev;
            expressCount++;
        };
        NSError *err = nil;
        EXPECT([agent startWithSocketPath:sockPath error:&err], "startWithSocketPath succeeds");

        // 1. Cold boot silence (>2.0s probe interval) + one-shot express-event silence.
        EXPECT(spinUntil(6.0, ^BOOL { return expressCount == 1; }), "express-event delivered");
        EXPECT(!agent.isConnected, "express-event must not mark agent connected");

        // 2. Resident hello brings agent online.
        EXPECT(spinUntil(6.0, ^BOOL { return agent.isConnected; }), "resident hello connects agent");

        // 3. Server drops socket to trigger reconnect -> host must probe query-status and recover via status.
        EXPECT(spinUntil(5.0, ^BOOL { return !agent.isConnected; }), "socket drop marks agent disconnected");
        EXPECT(spinUntil(6.0, ^BOOL { return agent.isConnected; }), "reconnect probe recovers connected state");

        // 4. stop resets hasSeenResidentAgent; restarting on a fresh socket must stay silent again.
        [agent stop];
        EXPECT([agent startWithSocketPath:sockPath error:&err], "restart after stop succeeds");
        spinFor(2.6);
        EXPECT(!agent.isConnected, "fresh session after stop stays disconnected without hello");
        [agent stop];
        return 0;
    }
}
'''
        with tempfile.TemporaryDirectory(prefix="vag-test-com2-silence-", dir="/tmp") as td:
            root = Path(td)
            src = root / "com2_silence_probe.m"
            bin_path = root / "com2_silence_probe"
            sock_path = root / "com2.sock"
            src.write_text(probe_src)
            subprocess.run(
                (
                    "xcrun", "clang", "-fobjc-arc",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-I", str(VIM_DIR),
                    str(src),
                    str(VIM_DIR / "VIMWindowsGuestAgent.m"),
                    "-framework", "Cocoa",
                    "-o", str(bin_path),
                ),
                check=True,
            )

            server_err: list[str] = []
            reconnect_probes: list[dict] = []
            conn3_completed = False
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(4)
            srv.settimeout(10.0)

            def assert_no_host_bytes(conn: socket.socket, duration: float, label: str) -> None:
                deadline = time.monotonic() + duration
                while time.monotonic() < deadline:
                    rem = max(0.05, deadline - time.monotonic())
                    conn.settimeout(rem)
                    try:
                        data = conn.recv(4096)
                    except socket.timeout:
                        continue
                    if data:
                        raise AssertionError(f"Unexpected unsolicited COM2 bytes during {label}: {data!r}")
                    raise AssertionError(f"Host unexpectedly closed COM2 during {label}")

            def serve():
                nonlocal conn3_completed
                try:
                    # Connection 1: cold boot -> express-event -> resident hello -> drop.
                    conn1, _ = srv.accept()
                    with conn1:
                        assert_no_host_bytes(conn1, 2.3, "cold boot pre-hello")
                        ev = {"type": "express-event", "phase": "specialize", "step": 1, "total": 2}
                        conn1.sendall((json.dumps(ev) + "\n").encode("utf-8"))
                        assert_no_host_bytes(conn1, 2.3, "post-express-event pre-hello")
                        hello = {"type": "hello", "os": "Windows 11", "agentVersion": "3.0.0"}
                        conn1.sendall((json.dumps(hello) + "\n").encode("utf-8"))
                        time.sleep(0.15)
                    # Connection 2: after drop, host has seen resident agent and MUST probe query-status.
                    conn2, _ = srv.accept()
                    with conn2:
                        conn2.settimeout(5.0)
                        buf = bytearray()
                        while b"\n" not in buf:
                            chunk = conn2.recv(4096)
                            if not chunk:
                                raise AssertionError("Host closed reconnect socket before sending query-status")
                            buf.extend(chunk)
                        line, _, _ = buf.partition(b"\n")
                        msg = json.loads(line.decode("utf-8"))
                        reconnect_probes.append(msg)
                        if msg.get("type") != "query-status":
                            raise AssertionError(f"Expected query-status probe on reconnect, got {msg}")
                        conn2.sendall((json.dumps({"type": "status", "ips": ["10.0.2.15"]}) + "\n").encode("utf-8"))
                        # Wait for host [agent stop] to close connection 2.
                        conn2.settimeout(5.0)
                        while conn2.recv(4096):
                            pass
                    # Connection 3: after [agent stop], host must return to silent cold-boot behavior until EOF.
                    conn3, _ = srv.accept()
                    with conn3:
                        start = time.monotonic()
                        conn3.settimeout(6.0)
                        while True:
                            data = conn3.recv(4096)
                            if not data:
                                break
                            raise AssertionError(f"Unexpected unsolicited COM2 bytes during post-stop restart: {data!r}")
                        elapsed = time.monotonic() - start
                        if elapsed < 2.0:
                            raise AssertionError(f"Post-stop restart connection closed too early ({elapsed:.2f}s < 2.0s)")
                        conn3_completed = True
                except Exception as exc:
                    server_err.append(str(exc))
                finally:
                    srv.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            res = subprocess.run((str(bin_path), str(sock_path)), capture_output=True, text=True, timeout=25.0)
            t.join(timeout=12.0)
            self.assertFalse(t.is_alive(), msg="COM2 silence server thread did not terminate")
            self.assertEqual(server_err, [], msg=f"COM2 silence server errors: {server_err}")
            self.assertEqual(res.returncode, 0, msg=f"com2_silence_probe failed: {res.stderr}")
            self.assertTrue(conn3_completed, msg="COM2 silence test did not complete post-stop restart connection")
            self.assertEqual([m.get("type") for m in reconnect_probes], ["query-status"])

    def test_com2_late_connect_recovers_via_hello_beacon_and_enables_reconnect_probe(self):
        probe_src = r'''
#import <Foundation/Foundation.h>
#import "VIMWindowsGuestAgent.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", (msg)); return 1; } \
} while (0)

static BOOL spinUntil(NSTimeInterval timeoutSec, BOOL (^pred)(void)) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutSec];
    while (!pred() && [deadline timeIntervalSinceNow] > 0) {
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
    }
    return pred();
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) return 2;
        NSString *sockPath = [NSString stringWithUTF8String:argv[1]];
        VIMWindowsGuestAgent *agent = [VIMWindowsGuestAgent new];
        __block int statusChanges = 0;
        agent.statusDidChange = ^{
            statusChanges++;
        };
        NSError *err = nil;
        EXPECT([agent startWithSocketPath:sockPath error:&err], "startWithSocketPath succeeds");
        EXPECT(!agent.isConnected, "late connect starts disconnected before hello beacon");

        // 1. After missing the initial hello, a subsequent guest hello beacon connects the agent.
        EXPECT(spinUntil(6.0, ^BOOL { return agent.isConnected; }), "subsequent hello beacon connects agent");
        EXPECT([agent.guestOS isEqualToString:@"Windows 11"], "hello beacon populates guestOS");
        EXPECT([agent.agentVersion isEqualToString:@"3.0.0"], "hello beacon populates agentVersion");
        EXPECT(statusChanges >= 1, "hello beacon fires statusDidChange");

        // 2. Once connected via hello beacon, socket drop enables normal reconnect query-status probing.
        EXPECT(spinUntil(5.0, ^BOOL { return !agent.isConnected; }), "socket drop marks agent disconnected");
        EXPECT(spinUntil(6.0, ^BOOL { return agent.isConnected && agent.guestIPAddresses.count == 1; }),
               "reconnect query-status probe recovers connected state and guest IPs");
        EXPECT([agent.guestIPAddresses.firstObject isEqualToString:@"10.0.2.15"], "reconnect status updates guestIPAddresses");
        [agent stop];
        return 0;
    }
}
'''
        with tempfile.TemporaryDirectory(prefix="vag-test-com2-beacon-", dir="/tmp") as td:
            root = Path(td)
            src = root / "com2_beacon_probe.m"
            bin_path = root / "com2_beacon_probe"
            sock_path = root / "com2.sock"
            src.write_text(probe_src)
            subprocess.run(
                (
                    "xcrun", "clang", "-fobjc-arc",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-I", str(VIM_DIR),
                    str(src),
                    str(VIM_DIR / "VIMWindowsGuestAgent.m"),
                    "-framework", "Cocoa",
                    "-o", str(bin_path),
                ),
                check=True,
            )

            server_err: list[str] = []
            reconnect_probes: list[dict] = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(4)
            srv.settimeout(10.0)

            def assert_no_host_bytes(conn: socket.socket, duration: float, label: str) -> None:
                deadline = time.monotonic() + duration
                while time.monotonic() < deadline:
                    rem = max(0.05, deadline - time.monotonic())
                    conn.settimeout(rem)
                    try:
                        data = conn.recv(4096)
                    except socket.timeout:
                        continue
                    if data:
                        raise AssertionError(f"Unexpected unsolicited COM2 bytes during {label}: {data!r}")
                    raise AssertionError(f"Host unexpectedly closed COM2 during {label}")

            def serve():
                try:
                    # Connection 1: host connects late after missing the guest's initial hello.
                    # Host must stay silent until a subsequent periodic hello beacon arrives,
                    # after which we drop the socket to verify normal reconnect probing.
                    conn1, _ = srv.accept()
                    with conn1:
                        assert_no_host_bytes(conn1, 2.3, "late-connect pre-beacon silence")
                        beacon = {"type": "hello", "os": "Windows 11", "agentVersion": "3.0.0"}
                        conn1.sendall((json.dumps(beacon) + "\n").encode("utf-8"))
                        time.sleep(0.15)
                    # Connection 2: after hello beacon set hasSeenResidentAgent, reconnect MUST probe query-status.
                    conn2, _ = srv.accept()
                    with conn2:
                        conn2.settimeout(5.0)
                        buf = bytearray()
                        while b"\n" not in buf:
                            chunk = conn2.recv(4096)
                            if not chunk:
                                raise AssertionError("Host closed reconnect socket before sending query-status")
                            buf.extend(chunk)
                        line, _, _ = buf.partition(b"\n")
                        msg = json.loads(line.decode("utf-8"))
                        reconnect_probes.append(msg)
                        if msg.get("type") != "query-status":
                            raise AssertionError(f"Expected query-status probe on reconnect, got {msg}")
                        conn2.sendall((json.dumps({"type": "status", "ips": ["10.0.2.15"]}) + "\n").encode("utf-8"))
                        conn2.settimeout(5.0)
                        while conn2.recv(4096):
                            pass
                except Exception as exc:
                    server_err.append(str(exc))
                finally:
                    srv.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            res = subprocess.run((str(bin_path), str(sock_path)), capture_output=True, text=True, timeout=20.0)
            t.join(timeout=10.0)
            self.assertFalse(t.is_alive(), msg="COM2 beacon server thread did not terminate")
            self.assertEqual(server_err, [], msg=f"COM2 beacon server errors: {server_err}")
            self.assertEqual(res.returncode, 0, msg=f"com2_beacon_probe failed: {res.stderr}")
            self.assertEqual([m.get("type") for m in reconnect_probes], ["query-status"])

    @unittest.skipUnless(QEMU_BIN.exists(), "Prebuilt QEMU binary not present")
    def test_qemu_qmp_display_globals_vgamem32_and_pci_hole64(self):
        with tempfile.TemporaryDirectory(prefix="vag-test-hypervisor-compat-disp-", dir="/tmp") as td:
            root = Path(td)
            # 1. XP -vga std + -global VGA.vgamem_mb=32 exposes 32 MiB BAR0 + 4 KiB BAR2 after SeaBIOS POST.
            qmp1 = root / "xp_vga.qmp"
            proc1 = subprocess.Popen(
                [
                    str(QEMU_BIN), "-L", str(BIOS_DIR),
                    "-machine", "pc,hpet=off", "-accel", "tcg,thread=multi",
                    "-cpu", "coreduo,vendor=GenuineIntel,+sse2,+nx,-monitor",
                    "-m", "2048", "-nodefaults",
                    "-vga", "std", "-global", "VGA.vgamem_mb=32",
                    "-display", "none",
                    "-qmp", f"unix:{qmp1},server=on,wait=off",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.time() + 10.0
                while not qmp1.exists():
                    if proc1.poll() is not None:
                        self.fail(f"QEMU exited early: {proc1.stderr.read().decode('utf-8', 'replace')}")
                    if time.time() > deadline:
                        self.fail("Timed out waiting for XP VGA QMP socket")
                    time.sleep(0.05)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(5.0)
                    s.connect(str(qmp1))
                    buf = bytearray()
                    _qmp_recv(s, buf)
                    _qmp_cmd(s, buf, "qmp_capabilities")
                    # Wait briefly for SeaBIOS PCI BAR assignment.
                    vga_regions = None
                    for _ in range(30):
                        pci = _qmp_cmd(s, buf, "query-pci")["return"]
                        for bus in pci:
                            for dev in bus.get("devices", []):
                                if dev["id"]["vendor"] == 0x1234 and dev["id"]["device"] == 0x1111:
                                    bars = {r["bar"]: r for r in dev.get("regions", [])}
                                    if bars.get(0, {}).get("address", -1) != -1:
                                        vga_regions = bars
                                        break
                        if vga_regions:
                            break
                        time.sleep(0.1)
                    _qmp_cmd(s, buf, "quit")
                proc1.wait(timeout=5.0)
                self.assertIsNotNone(vga_regions, "SeaBIOS did not assign BAR0 for std VGA")
                self.assertEqual(vga_regions[0]["size"], 32 * 1024 * 1024)
                self.assertEqual(vga_regions[2]["size"], 4096)
            finally:
                if proc1.poll() is None:
                    proc1.kill()
                    proc1.wait(timeout=5.0)
                if proc1.stdout:
                    proc1.stdout.close()
                if proc1.stderr:
                    proc1.stderr.close()

            # 2. i440FX pci-hole64-size=4G expands 64-bit PCI window to 4 GiB; Q35 defaults >= 32 GiB.
            for label, extra_args, qom_path, expected_min in (
                ("pc_hole64", ["-machine", "pc,hpet=on", "-m", "3072", "-global", "i440FX-pcihost.pci-hole64-size=4G"],
                 "/machine/i440fx", 4 * 1024 * 1024 * 1024),
                ("q35_hole64", ["-machine", "q35,hpet=on", "-m", "4096"],
                 "/machine/q35", 32 * 1024 * 1024 * 1024),
            ):
                qmp2 = root / f"{label}.qmp"
                proc2 = subprocess.Popen(
                    [
                        str(QEMU_BIN), "-L", str(BIOS_DIR),
                        "-accel", "tcg,thread=multi", "-cpu", "Haswell-noTSX",
                        "-nodefaults", "-vga", "none", "-display", "none", "-S",
                        "-qmp", f"unix:{qmp2},server=on,wait=off",
                        *extra_args,
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                try:
                    deadline = time.time() + 10.0
                    while not qmp2.exists():
                        if proc2.poll() is not None:
                            self.fail(f"QEMU exited early ({label}): {proc2.stderr.read().decode('utf-8', 'replace')}")
                        if time.time() > deadline:
                            self.fail(f"Timed out waiting for QMP socket ({label})")
                        time.sleep(0.05)
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.settimeout(5.0)
                        s.connect(str(qmp2))
                        buf = bytearray()
                        _qmp_recv(s, buf)
                        _qmp_cmd(s, buf, "qmp_capabilities")
                        val = _qmp_cmd(s, buf, "qom-get", {"path": qom_path, "property": "pci-hole64-size"})
                        _qmp_cmd(s, buf, "quit")
                    proc2.wait(timeout=5.0)
                    self.assertIn("return", val, msg=f"qom-get failed for {label}: {val}")
                    self.assertGreaterEqual(int(val["return"]), expected_min)
                finally:
                    if proc2.poll() is None:
                        proc2.kill()
                        proc2.wait(timeout=5.0)
                    if proc2.stdout:
                        proc2.stdout.close()
                    if proc2.stderr:
                        proc2.stderr.close()


    def test_usb3_passthrough_and_session_tier2_wiring(self):
        usb_h = (VIM_DIR / "VIMUSBClient.h").read_text()
        usb_m = (VIM_DIR / "VIMUSBClient.m").read_text()
        session_m = (VIM_DIR / "VIMSession.m").read_text()
        self.assertIn("@property BOOL useXHCIOnly;", usb_h)
        self.assertIn('NSString *bus=self.useXHCIOnly?@"xhci.0":(highSpeed?@"usb.0":@"xhci.0");', usb_m)
        self.assertIn("self.usbClient.useXHCIOnly=winUSB3;", session_m)
        self.assertIn('type=11,value=VAG_MOUSE_ACCEL=%d', session_m)
        self.assertIn("[s.windowsAgent sendSetMouseAccel:!s.machine.relativeMouseRawInputEnabled];", session_m)
        self.assertIn("[session.windowsAgent sendSetMouseAccel:!machine.relativeMouseRawInputEnabled];", session_m)
        self.assertIn("sendSetDisplayModeWidth:(NSInteger)pixels.width height:(NSInteger)pixels.height bpp:32", session_m)
        self.assertIn("VIMWindowsAutoDisplayScalingEnabled(config)", session_m)
        self.assertIn("VIMWindowsAutoDisplayScalingEnabled(editable)", session_m)

    def test_native_iso_inspection_and_express_install_generators(self):
        probe_src = r'''
#import <Foundation/Foundation.h>
#import "VIMWindowsProfiles.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static void writeLE64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
}

static BOOL writeSyntheticWIM(NSString *path, NSString *xmlStr) {
    NSData *utf16 = [xmlStr dataUsingEncoding:NSUTF16LittleEndianStringEncoding];
    NSMutableData *xmlBlob = [NSMutableData dataWithCapacity:utf16.length + 2];
    const uint8_t bom[2] = {0xFF, 0xFE};
    [xmlBlob appendBytes:bom length:2];
    [xmlBlob appendData:utf16];
    NSMutableData *wim = [NSMutableData dataWithLength:208];
    uint8_t *h = (uint8_t *)wim.mutableBytes;
    memcpy(h, "MSWIM\0\0\0", 8);
    writeLE64(h + 72, (uint64_t)xmlBlob.length);
    writeLE64(h + 80, 208ULL);
    [wim appendData:xmlBlob];
    return [wim writeToFile:path atomically:YES];
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) return 2;
        NSString *root = [NSString stringWithUTF8String:argv[1]];
        NSFileManager *fm = NSFileManager.defaultManager;

        // 1. Multi-edition Win10 22H2 x64 zh-CN MSWIM inspection (selects Pro index=2 over Home index=1).
        NSString *w10Dir = [root stringByAppendingPathComponent:@"win10_iso"];
        NSString *w10Sources = [w10Dir stringByAppendingPathComponent:@"sources"];
        EXPECT([fm createDirectoryAtPath:w10Sources withIntermediateDirectories:YES attributes:nil error:nil], "mkdir w10");
        NSString *w10Xml =
            @"<WIM>"
             "<IMAGE INDEX=\"1\"><DISPLAYNAME>Windows 10 Home</DISPLAYNAME><WINDOWS><ARCH>9</ARCH><EDITIONID>Core</EDITIONID><INSTALLATIONTYPE>Client</INSTALLATIONTYPE><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19045</BUILD><SPBUILD>3803</SPBUILD></VERSION><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></WINDOWS></IMAGE>"
             "<IMAGE INDEX=\"2\"><DISPLAYNAME>Windows 10 Pro</DISPLAYNAME><WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID><INSTALLATIONTYPE>Client</INSTALLATIONTYPE><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19045</BUILD><SPBUILD>3803</SPBUILD></VERSION><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></WINDOWS></IMAGE>"
             "</WIM>";
        EXPECT(writeSyntheticWIM([w10Sources stringByAppendingPathComponent:@"install.wim"], w10Xml), "write w10 wim");
        NSDictionary *w10Info = VIMWindowsInspectMountedDirectory(w10Dir);
        EXPECT([w10Info[@"Supported"] boolValue], "w10 supported");
        EXPECT([w10Info[@"InstallerKind"] isEqual:@"wim"], "w10 kind wim");
        EXPECT([w10Info[@"Guest"] isEqual:@"win10"], "w10 guest");
        EXPECT([w10Info[@"GuestArch"] isEqual:@"x64"], "w10 x64");
        EXPECT([w10Info[@"GuestBuild"] unsignedIntegerValue] == 19045, "w10 build 19045");
        EXPECT([w10Info[@"Language"] isEqual:@"zh-CN"], "w10 zh-CN");
        EXPECT([w10Info[@"DefaultEditionIndex"] unsignedIntegerValue] == 1, "Pro (idx 1) preferred over Home (idx 0)");
        EXPECT(![w10Info[@"HasUEFIBoot"] boolValue], "w10 without efi/boot/bootx64.efi reports HasUEFIBoot=NO");
        NSString *w10EfiDir = [w10Dir stringByAppendingPathComponent:@"EFI/BOOT"];
        EXPECT([fm createDirectoryAtPath:w10EfiDir withIntermediateDirectories:YES attributes:nil error:nil], "mkdir EFI/BOOT");
        EXPECT([@"MZ" writeToFile:[w10EfiDir stringByAppendingPathComponent:@"BOOTX64.EFI"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write bootx64.efi");
        NSDictionary *w10EfiInfo = VIMWindowsInspectMountedDirectory(w10Dir);
        EXPECT([w10EfiInfo[@"HasUEFIBoot"] boolValue], "w10 with EFI/BOOT/BOOTX64.EFI reports HasUEFIBoot=YES");
        EXPECT([@"[EditionID]\r\nCore\r\n[Channel]\r\nVolume\r\n[VL]\r\n1\r\n" writeToFile:[w10Sources stringByAppendingPathComponent:@"ei.cfg"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write ei.cfg");
        NSDictionary *w10EiInfo = VIMWindowsInspectMountedDirectory(w10Dir);
        EXPECT([w10EiInfo[@"Channel"] isEqual:@"Volume"] && [w10EiInfo[@"VL"] boolValue] &&
               [w10EiInfo[@"EiCfgEditionID"] isEqual:@"Core"] &&
               [w10EiInfo[@"DefaultEditionIndex"] unsignedIntegerValue] == 0,
               "VIMWindowsInspectMountedDirectory parses sources/ei.cfg Channel/VL/EditionID");

        // 1b. Multi-edition Vista SP2 x64 WIM lacking <EDITIONID> falls back to <FLAGS> and picks ULTIMATE (idx 3) over BUSINESS (idx 0).
        NSString *vistaDir = [root stringByAppendingPathComponent:@"vista_iso"];
        NSString *vistaSources = [vistaDir stringByAppendingPathComponent:@"sources"];
        EXPECT([fm createDirectoryAtPath:vistaSources withIntermediateDirectories:YES attributes:nil error:nil], "mkdir vista");
        NSString *vistaWimXml =
            @"<WIM>"
             "<IMAGE INDEX=\"1\"><NAME>Windows Vista BUSINESS</NAME><FLAGS>BUSINESS</FLAGS><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6002</BUILD><SPBUILD>18005</SPBUILD><SPLEVEL>2</SPLEVEL></VERSION><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></WINDOWS></IMAGE>"
             "<IMAGE INDEX=\"2\"><NAME>Windows Vista HOMEBASIC</NAME><FLAGS>HOMEBASIC</FLAGS><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6002</BUILD><SPBUILD>18005</SPBUILD><SPLEVEL>2</SPLEVEL></VERSION><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></WINDOWS></IMAGE>"
             "<IMAGE INDEX=\"3\"><NAME>Windows Vista HOMEPREMIUM</NAME><FLAGS>HOMEPREMIUM</FLAGS><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6002</BUILD><SPBUILD>18005</SPBUILD><SPLEVEL>2</SPLEVEL></VERSION><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></WINDOWS></IMAGE>"
             "<IMAGE INDEX=\"4\"><NAME>Windows Vista ULTIMATE</NAME><FLAGS>ULTIMATE</FLAGS><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6002</BUILD><SPBUILD>18005</SPBUILD><SPLEVEL>2</SPLEVEL></VERSION><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></WINDOWS></IMAGE>"
             "</WIM>";
        EXPECT(writeSyntheticWIM([vistaSources stringByAppendingPathComponent:@"install.wim"], vistaWimXml), "write vista wim");
        NSDictionary *vistaInfo = VIMWindowsInspectMountedDirectory(vistaDir);
        EXPECT([vistaInfo[@"Supported"] boolValue] && [vistaInfo[@"Guest"] isEqual:@"vista"] && [vistaInfo[@"GuestArch"] isEqual:@"x64"], "vista sp2 supported x64");
        EXPECT([vistaInfo[@"GuestBuild"] unsignedIntegerValue] == 6002 && [vistaInfo[@"Language"] isEqual:@"zh-CN"], "vista sp2 build 6002 zh-CN");
        EXPECT([vistaInfo[@"DefaultEditionIndex"] unsignedIntegerValue] == 3, "Vista <FLAGS> fallback prefers ULTIMATE (idx 3) over BUSINESS (idx 0)");
        NSArray *vistaEds = vistaInfo[@"Editions"];
        EXPECT(vistaEds.count == 4 && [vistaEds[3][@"EditionID"] isEqual:@"ULTIMATE"], "Vista edition 4 carries FLAGS fallback EditionID=ULTIMATE");

        // 2. ARM64-only WIM MUST be rejected cleanly.
        NSString *armDir = [root stringByAppendingPathComponent:@"arm64_iso"];
        NSString *armSources = [armDir stringByAppendingPathComponent:@"SOURCES"];
        EXPECT([fm createDirectoryAtPath:armSources withIntermediateDirectories:YES attributes:nil error:nil], "mkdir arm64");
        NSString *armXml =
            @"<WIM><IMAGE INDEX=\"1\"><DISPLAYNAME>Windows 11 ARM64</DISPLAYNAME><WINDOWS><ARCH>12</ARCH><EDITIONID>Professional</EDITIONID><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26100</BUILD><SPBUILD>1</SPBUILD></VERSION><LANGUAGES><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE></WIM>";
        EXPECT(writeSyntheticWIM([armSources stringByAppendingPathComponent:@"INSTALL.ESD"], armXml), "write arm64 esd");
        NSDictionary *armInfo = VIMWindowsInspectMountedDirectory(armDir);
        EXPECT(![armInfo[@"Supported"] boolValue], "ARM64 rejected");
        EXPECT([armInfo[@"Error"] containsString:@"Unsupported Windows architecture (arm64)"], "ARM64 error message clear");

        // 3. NT 5.x XP SP3 zh-CN, XP x64, and Win2k TXTSETUP.SIF inspection.
        NSString *xpDir = [root stringByAppendingPathComponent:@"xp_sp3"];
        EXPECT([fm createDirectoryAtPath:[xpDir stringByAppendingPathComponent:@"I386"] withIntermediateDirectories:YES attributes:nil error:nil], "mkdir xp");
        EXPECT([@"[nls]\r\nAnsiCodepage = c_936.nls,936\r\nDefaultLayout = 00000804\r\n" writeToFile:[xpDir stringByAppendingPathComponent:@"I386/TXTSETUP.SIF"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write xp sif");
        EXPECT([@"Windows" writeToFile:[xpDir stringByAppendingPathComponent:@"WIN51IP.SP3"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write sp3 tag");
        NSDictionary *xpInfo = VIMWindowsInspectMountedDirectory(xpDir);
        EXPECT([xpInfo[@"Supported"] boolValue] && [xpInfo[@"InstallerKind"] isEqual:@"nt5"], "XP supported nt5");
        EXPECT([xpInfo[@"Guest"] isEqual:@"winxp"] && [xpInfo[@"GuestArch"] isEqual:@"x86"] && [xpInfo[@"Language"] isEqual:@"zh-CN"], "XP x86 zh-CN");
        EXPECT([xpInfo[@"GuestBuild"] unsignedIntegerValue] == 2600, "XP build 2600");

        NSString *xp64Dir = [root stringByAppendingPathComponent:@"xp_x64"];
        EXPECT([fm createDirectoryAtPath:[xp64Dir stringByAppendingPathComponent:@"AMD64"] withIntermediateDirectories:YES attributes:nil error:nil], "mkdir xp64");
        EXPECT([@"[nls]\r\nDefaultLayout = 00000409\r\n" writeToFile:[xp64Dir stringByAppendingPathComponent:@"AMD64/TXTSETUP.SIF"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write xp64 sif");
        EXPECT([@"Windows" writeToFile:[xp64Dir stringByAppendingPathComponent:@"WIN51IA"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write xp64 tag");
        NSDictionary *xp64Info = VIMWindowsInspectMountedDirectory(xp64Dir);
        EXPECT([xp64Info[@"Supported"] boolValue] && [xp64Info[@"Guest"] isEqual:@"winxp"] && [xp64Info[@"GuestArch"] isEqual:@"x64"] && [xp64Info[@"GuestBuild"] unsignedIntegerValue] == 3790, "XP x64 detected");

        NSString *w2kDir = [root stringByAppendingPathComponent:@"win2k"];
        EXPECT([fm createDirectoryAtPath:[w2kDir stringByAppendingPathComponent:@"I386"] withIntermediateDirectories:YES attributes:nil error:nil], "mkdir w2k");
        EXPECT([@"[nls]\r\nDefaultLayout = 00000409\r\n" writeToFile:[w2kDir stringByAppendingPathComponent:@"I386/TXTSETUP.SIF"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write w2k sif");
        EXPECT([@"NT5" writeToFile:[w2kDir stringByAppendingPathComponent:@"CDROM_NT.5"] atomically:YES encoding:NSUTF8StringEncoding error:nil], "write w2k tag");
        NSDictionary *w2kInfo = VIMWindowsInspectMountedDirectory(w2kDir);
        EXPECT([w2kInfo[@"Supported"] boolValue] && [w2kInfo[@"Guest"] isEqual:@"win2k"] && [w2kInfo[@"GuestBuild"] unsignedIntegerValue] == 2195, "Win2k detected");

        // 4. Autounattend XML rendering (Vista/Win7/Win8/Win10/Win11 OOBE build-gating, MBR vs GPT, Server/preview key guards) + strict NSXMLDocument validation.
        NSError *xmlErr = nil;

        NSString *vistaXml = VIMWindowsRenderAutounattendXMLWithOptions(@"vista", @"x64", 6002, 4, @"ULTIMATE", @"en-US", @"Tester", @"", NO, NO, YES);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:vistaXml options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil, "Vista XML parses strictly");
        EXPECT(![vistaXml containsString:@"RequiresUserInput"], "Vista (<7600) MUST omit Win7-only RequiresUserInput");
        EXPECT([vistaXml containsString:@"<HideEULAPage>true</HideEULAPage>"], "Vista includes HideEULAPage");
        EXPECT([vistaXml containsString:@"<NetworkLocation>Work</NetworkLocation>"], "Vista includes NetworkLocation");
        EXPECT([vistaXml containsString:@"<ProtectYourPC>3</ProtectYourPC>"], "Vista includes ProtectYourPC");
        EXPECT([vistaXml containsString:@"<SkipMachineOOBE>true</SkipMachineOOBE>"] && [vistaXml containsString:@"<SkipUserOOBE>true</SkipUserOOBE>"], "Vista (<8102) includes SkipMachineOOBE + SkipUserOOBE");
        EXPECT(![vistaXml containsString:@"HideWirelessSetupInOOBE"], "Vista (<7600) MUST omit HideWirelessSetupInOOBE");
        EXPECT(![vistaXml containsString:@"HideOEMRegistrationScreen"], "Vista (<8102) MUST omit HideOEMRegistrationScreen");
        EXPECT(![vistaXml containsString:@"HideOnlineAccountScreens"], "Vista (<8102) MUST omit HideOnlineAccountScreens");
        EXPECT(![vistaXml containsString:@"HideLocalAccountScreen"], "Vista (<8102) MUST omit HideLocalAccountScreen");
        EXPECT(![vistaXml containsString:@"BypassNRO"] && ![vistaXml containsString:@"BypassTPMCheck"], "Vista omits Win10/11 keys");

        NSString *w7Xml = VIMWindowsRenderAutounattendXML(@"win7", @"x64", 7601, 4, @"Ultimate", @"en-US", @"Tester", @"", NO, NO);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w7Xml options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil, "Win7 XML parses strictly");
        EXPECT([w7Xml containsString:@"<HideEULAPage>true</HideEULAPage>"], "Win7 includes HideEULAPage");
        EXPECT([w7Xml containsString:@"<HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>"], "Win7 (>=7600) includes HideWirelessSetupInOOBE");
        EXPECT([w7Xml containsString:@"<NetworkLocation>Work</NetworkLocation>"], "Win7 includes NetworkLocation");
        EXPECT([w7Xml containsString:@"<ProtectYourPC>3</ProtectYourPC>"], "Win7 includes ProtectYourPC");
        EXPECT(![w7Xml containsString:@"HideOEMRegistrationScreen"], "Win7 (<8102) MUST omit HideOEMRegistrationScreen (oobeldr 0x80220001)");
        EXPECT(![w7Xml containsString:@"HideOnlineAccountScreens"], "Win7 omits Win8+ HideOnlineAccountScreens");
        EXPECT(![w7Xml containsString:@"HideLocalAccountScreen"], "Win7 omits Win8+ HideLocalAccountScreen");
        EXPECT([w7Xml containsString:@"<SkipMachineOOBE>true</SkipMachineOOBE>"] && [w7Xml containsString:@"<SkipUserOOBE>true</SkipUserOOBE>"], "Win7 (<8102) includes SkipMachineOOBE + SkipUserOOBE for blank retail product-key OOBE skip");
        EXPECT([w7Xml containsString:@"<PartitionID>1</PartitionID>"], "MBR installs to PartitionID 1");

        // build=0 fallback resolves guest default build instead of mis-gating Win7/Win10.
        NSString *w7ZeroBuildXml = VIMWindowsRenderAutounattendXML(@"win7", @"x64", 0, 1, @"Ultimate", @"en-US", @"Tester", @"", NO, NO);
        EXPECT([w7ZeroBuildXml containsString:@"HideWirelessSetupInOOBE"] && ![w7ZeroBuildXml containsString:@"HideOEMRegistrationScreen"],
               "Win7 build=0 fallback resolves 7601 OOBE tags accurately");
        NSString *w10ZeroBuildXml = VIMWindowsRenderAutounattendXML(@"win10", @"x64", 0, 1, @"Professional", @"en-US", @"Tester", @"", YES, NO);
        EXPECT([w10ZeroBuildXml containsString:@"HideOEMRegistrationScreen"] && ![w10ZeroBuildXml containsString:@"NetworkLocation"],
               "Win10 build=0 fallback resolves 19045 OOBE tags accurately");

        NSString *w8Xml = VIMWindowsRenderAutounattendXML(@"win8", @"x64", 9200, 1, @"Professional", @"en-US", @"Tester", @"", YES, NO);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w8Xml options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil, "Win8 XML parses strictly");
        EXPECT([w8Xml containsString:@"<HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>"], "Win8 (>=8102) includes HideOEMRegistrationScreen");
        EXPECT([w8Xml containsString:@"<HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>"], "Win8 includes HideWirelessSetupInOOBE");
        EXPECT([w8Xml containsString:@"<NetworkLocation>Work</NetworkLocation>"], "Win8 (<10240) includes NetworkLocation");
        EXPECT([w8Xml containsString:@"HideOnlineAccountScreens"] && [w8Xml containsString:@"HideLocalAccountScreen"], "Win8 hides online/local account screens");
        EXPECT(![w8Xml containsString:@"SkipMachineOOBE"] && ![w8Xml containsString:@"SkipUserOOBE"], "Win8 (>=8102) omits SkipMachineOOBE/SkipUserOOBE");
        EXPECT(![w8Xml containsString:@"BypassNRO"] && ![w8Xml containsString:@"BypassTPMCheck"], "Win8 omits Win10/11 keys");

        NSString *w10UnattendXml = VIMWindowsRenderAutounattendXML(@"win10", @"x64", 10240, 1, @"Professional", @"en-US", @"Tester", @"", YES, NO);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w10UnattendXml options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil, "Win10 1507 XML parses strictly");
        EXPECT([w10UnattendXml containsString:@"HideOEMRegistrationScreen"] && [w10UnattendXml containsString:@"HideWirelessSetupInOOBE"], "Win10 includes Win8+ OOBE flags");
        EXPECT(![w10UnattendXml containsString:@"NetworkLocation"], "Win10 (>=10240) omits deprecated NetworkLocation");
        EXPECT(![w10UnattendXml containsString:@"SkipMachineOOBE"] && ![w10UnattendXml containsString:@"SkipUserOOBE"], "Win10 omits deprecated SkipMachineOOBE/SkipUserOOBE");
        EXPECT([w10UnattendXml containsString:@"BypassNRO"] && ![w10UnattendXml containsString:@"BypassTPMCheck"], "Win10 includes BypassNRO but omits Win11 LabConfig");

        NSString *w11Xml = VIMWindowsRenderAutounattendXML(@"win11", @"x64", 26100, 1, @"Professional", @"zh-CN", @"User&1", @"p<w>", YES, NO);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w11Xml options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil, "Win11 GPT XML parses strictly");
        EXPECT([w11Xml containsString:@"<Type>EFI</Type><Size>260</Size>"], "GPT creates 260 MB EFI partition");
        EXPECT([w11Xml containsString:@"<PartitionID>3</PartitionID>"], "GPT installs to PartitionID 3");
        EXPECT([w11Xml containsString:@"HideOEMRegistrationScreen"], "Win11 includes HideOEMRegistrationScreen");
        EXPECT([w11Xml containsString:@"HideWirelessSetupInOOBE"], "Win11 includes HideWirelessSetupInOOBE");
        EXPECT([w11Xml containsString:@"HideOnlineAccountScreens"], "Win11 hides online account screens");
        EXPECT(![w11Xml containsString:@"NetworkLocation"], "Win11 omits deprecated NetworkLocation");
        EXPECT(![w11Xml containsString:@"SkipMachineOOBE"] && ![w11Xml containsString:@"SkipUserOOBE"], "Win11 omits deprecated SkipMachineOOBE/SkipUserOOBE");
        EXPECT([w11Xml containsString:@"BypassNRO"], "Win11 includes BypassNRO");
        EXPECT(![w11Xml containsString:@"LabConfig"] &&
               ![w11Xml containsString:@"BypassTPMCheck"] &&
               ![w11Xml containsString:@"BypassSecureBootCheck"] &&
               ![w11Xml containsString:@"BypassCPUCheck"] &&
               ![w11Xml containsString:@"BypassRAMCheck"] &&
               ![w11Xml containsString:@"BypassStorageCheck"],
               "Standard UEFI+TPM Win11 emits ZERO LabConfig bypasses");

        NSString *w11NoTpmXml = VIMWindowsRenderAutounattendXMLWithHardware(
            @"win11", @"x64", 26100, 1, @"Professional", nil, @"en-US", @"User", @"", YES, nil, YES, NO, 8192, 80, NO, NO);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w11NoTpmXml options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil, "Win11 no-TPM XML parses strictly");
        EXPECT([w11NoTpmXml containsString:@"BypassTPMCheck"] &&
               ![w11NoTpmXml containsString:@"BypassSecureBootCheck"] &&
               ![w11NoTpmXml containsString:@"BypassCPUCheck"] &&
               ![w11NoTpmXml containsString:@"BypassRAMCheck"] &&
               ![w11NoTpmXml containsString:@"BypassStorageCheck"],
               "Win11 UEFI with TPM disabled emits ONLY BypassTPMCheck");

        NSString *w11LowHwXml = VIMWindowsRenderAutounattendXMLWithHardware(
            @"win11", @"x64", 26300, 1, @"Professional", nil, @"en-US", @"User", @"", YES, nil, YES, YES, 3072, 32, NO, NO);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w11LowHwXml options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil, "Win11 low-HW XML parses strictly");
        EXPECT(![w11LowHwXml containsString:@"BypassTPMCheck"] &&
               ![w11LowHwXml containsString:@"BypassSecureBootCheck"] &&
               ![w11LowHwXml containsString:@"BypassCPUCheck"] &&
               [w11LowHwXml containsString:@"BypassRAMCheck"] &&
               [w11LowHwXml containsString:@"BypassStorageCheck"],
               "Win11 UEFI+TPM below RAM/Storage minimums emits ONLY BypassRAMCheck + BypassStorageCheck");

        NSString *w11BiosXml = VIMWindowsRenderAutounattendXMLWithHardware(
            @"win11", @"x64", 26100, 1, @"Professional", nil, @"en-US", @"User", @"", YES, nil, NO, NO, 8192, 80, NO, NO);
        EXPECT([w11BiosXml containsString:@"BypassTPMCheck"] &&
               [w11BiosXml containsString:@"BypassSecureBootCheck"] &&
               ![w11BiosXml containsString:@"BypassCPUCheck"] &&
               ![w11BiosXml containsString:@"BypassRAMCheck"] &&
               ![w11BiosXml containsString:@"BypassStorageCheck"],
               "Win11 SeaBIOS emits BypassTPMCheck + BypassSecureBootCheck and never BypassCPUCheck");
        NSString *expectedEncodedPw = VIMWindowsEncodeAutounattendPassword(@"p<w>", NULL);
        EXPECT([w11Xml containsString:@"User&amp;1"], "XML escapes special chars in username");
        EXPECT([w11Xml containsString:@"<PlainText>false</PlainText>"] &&
               [w11Xml containsString:expectedEncodedPw] &&
               ![w11Xml containsString:@"p&lt;w&gt;"] &&
               ![w11Xml containsString:@"p<w>"],
               "Non-empty password uses UTF-16LE Base64 PlainText=false encoding");

        // 4b. Product-key guards: Vista client RTM-SP2 + Win8-11 get non-activatable setup keys;
        // exclude Server SKUs, Longhorn, Win7, and pre-Win8 RTM previews (< 9200), matching vag-vm-create.py.
        EXPECT([VIMWindowsGenericInstallKey(@"vista", @"ULTIMATE", 6002, NO) isEqual:@"VMCB9-FDRV6-6CDQM-RV23K-RP8F7"], "Vista SP2 Ultimate gets non-activatable default setup key");
        EXPECT([VIMWindowsGenericInstallKey(@"vista", @"BUSINESS", 6002, NO) isEqual:@"4D2XH-PRBMM-8Q22B-K8BM3-MRW4W"], "Vista SP2 Business gets non-activatable default setup key");
        EXPECT([VIMWindowsGenericInstallKey(@"vista", @"ENTERPRISE", 6002, NO) isEqual:@"VKK3X-68KWM-X2YGT-QR4M6-4BWMV"], "Vista SP2 Enterprise gets KMS setup key");
        EXPECT(VIMWindowsGenericInstallKey(@"vista", @"ServerStandard", 6002, YES) == nil, "Server 2008 gets no Vista client key");
        EXPECT(VIMWindowsGenericInstallKey(@"vista", @"ServerEnterprise", 6002, NO) == nil, "Server 2008 EditionID gets no Vista client key even if isServer=NO");
        EXPECT(VIMWindowsGenericInstallKey(@"longhorn", @"Ultimate", 5270, NO) == nil, "Longhorn 5270 gets no Vista key");
        EXPECT(VIMWindowsGenericInstallKey(@"win7", @"Ultimate", 7601, NO) == nil, "Win7 SP1 gets no generic key (empty key works cleanly)");
        EXPECT([vistaXml containsString:@"<Key>VMCB9-FDRV6-6CDQM-RV23K-RP8F7</Key>"], "Vista XML includes non-activatable default setup key");
        EXPECT([w7Xml containsString:@"<ProductKey><Key></Key><WillShowUI>OnError</WillShowUI></ProductKey>"], "Win7 XML keeps empty key");
        EXPECT(VIMWindowsGenericInstallKey(@"win8", @"Professional", 9200, NO) != nil, "Win8 RTM Pro gets generic key");
        EXPECT(VIMWindowsGenericInstallKey(@"win8", @"Professional", 8400, NO) == nil, "Pre-9200 preview gets no generic key");
        EXPECT(VIMWindowsGenericInstallKey(@"win8", @"ServerStandard", 9200, YES) == nil, "Server 2012 gets no client key");
        EXPECT(VIMWindowsGenericInstallKey(@"win10", @"ServerDatacenter", 17763, NO) == nil, "Server EditionID gets no client key even if isServer=NO");
        NSString *srvXml = VIMWindowsRenderAutounattendXML(@"win81", @"x64", 9600, 1, @"ServerStandard", @"en-US", @"Admin", @"", NO, YES);
        EXPECT([srvXml containsString:@"<ProductKey><Key></Key><WillShowUI>OnError</WillShowUI></ProductKey>"], "Server XML uses empty key");

        // 4c. XXE guard in VIMWindowsParseWIMXMLData: external entity must not expand local file contents.
        NSString *secretFile = [root stringByAppendingPathComponent:@"xxe_secret.txt"];
        EXPECT([@"XXE_SECRET_LEAK" writeToFile:secretFile atomically:YES encoding:NSUTF8StringEncoding error:nil], "write xxe canary");
        NSString *xxeXml = [NSString stringWithFormat:
            @"<!DOCTYPE WIM [<!ENTITY leak SYSTEM \"file://%@\">]>"
             "<WIM><IMAGE INDEX=\"1\"><DISPLAYNAME>&leak;</DISPLAYNAME><WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID>"
             "<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19045</BUILD><SPBUILD>1</SPBUILD></VERSION></WINDOWS></IMAGE></WIM>",
            secretFile];
        NSArray *xxeEditions = VIMWindowsParseWIMXMLData([xxeXml dataUsingEncoding:NSUTF8StringEncoding]);
        for (NSDictionary *ed in xxeEditions) {
            EXPECT(![[ed[@"Name"] description] containsString:@"XXE_SECRET_LEAK"], "WIM XML parser blocks external entity expansion");
        }

        // 4d. hdiutil attach without mount-point must detach its dev-entry cleanly (no leaked /dev/diskN).
        NSString *rawImg = [root stringByAppendingPathComponent:@"unformatted.dmg"];
        NSTask *mkRaw = [NSTask new];
        mkRaw.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
        mkRaw.arguments = @[@"create", @"-size", @"1m", @"-layout", @"NONE", @"-ov", rawImg];
        mkRaw.standardOutput = [NSPipe pipe];
        mkRaw.standardError = [NSPipe pipe];
        EXPECT([mkRaw launchAndReturnError:nil], "create unformatted dmg");
        [mkRaw waitUntilExit];
        if (mkRaw.terminationStatus == 0) {
            NSDictionary *rawInfo = VIMWindowsInspectISOAtURL([NSURL fileURLWithPath:rawImg]);
            EXPECT(![rawInfo[@"Supported"] boolValue], "unformatted dmg rejected");
            NSTask *infoTask = [NSTask new];
            infoTask.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
            infoTask.arguments = @[@"info"];
            NSPipe *infoPipe = [NSPipe pipe];
            infoTask.standardOutput = infoPipe;
            infoTask.standardError = [NSPipe pipe];
            EXPECT([infoTask launchAndReturnError:nil], "run hdiutil info");
            NSData *infoData = [infoPipe.fileHandleForReading readDataToEndOfFile];
            [infoTask waitUntilExit];
            NSString *infoText = [[NSString alloc] initWithData:infoData encoding:NSUTF8StringEncoding] ?: @"";
            EXPECT(![infoText containsString:rawImg], "unformatted dmg dev-entry detached without leak");
        }

        // 5. hdiutil makehybrid Express ISO creation.
        NSURL *expressISO = [NSURL fileURLWithPath:[root stringByAppendingPathComponent:@"express-setup.iso"]];
        NSError *isoErr = nil;
        EXPECT(VIMWindowsCreateExpressISOFromXML(w11Xml, expressISO, &isoErr), "hdiutil makehybrid creates Express ISO");
        NSData *isoData = [NSData dataWithContentsOfURL:expressISO];
        EXPECT(isoData.length >= 32768, "Express ISO non-trivial size");

        // 6. XP WINNT.SIF + 1.44 MiB FAT12 floppy image + 4 KiB LBA 2048 MBR pre-alignment.
        NSString *sif = VIMWindowsRenderXPWinntSIF(@"Tester", @"", @"zh-CN");
        EXPECT([sif containsString:@"UnattendMode=DefaultHide"] && [sif containsString:@"SystemLocale=00000804"], "WINNT.SIF zh-CN uses DefaultHide without product key");
        EXPECT([sif containsString:@"DriverSigningPolicy=Ignore"] && [sif containsString:@"Xresolution=1280"], "WINNT.SIF sets signing policy and 1280x800 display");
        EXPECT([sif containsString:@"AutoPartition=1\r\n"] && [sif containsString:@"Repartition=No\r\n"] && [sif containsString:@"FileSystem=ConvertNTFS\r\n"] && ![sif containsString:@"Repartition=Yes"], "WINNT.SIF preserves pre-aligned MBR with Repartition=No");
        NSString *sifNonASCII = VIMWindowsRenderXPWinntSIF(@"测试用户", @"", @"zh-CN");
        EXPECT([sifNonASCII containsString:@"FullName=\"User\""], "WINNT.SIF sanitizes non-ASCII FullName to ASCII fallback");
        NSData *flp = VIMWindowsBuildFAT12FloppyWithWinntSIF(sif);
        EXPECT(flp.length == 2880 * 512, "FAT12 floppy is exact 1,474,560 bytes");
        const uint8_t *fb = (const uint8_t *)flp.bytes;
        EXPECT(fb[510] == 0x55 && fb[511] == 0xAA, "FAT12 boot signature 0x55AA");
        EXPECT(fb[512] == 0xF0 && fb[513] == 0xFF && fb[514] == 0xFF, "FAT1 media descriptor");
        EXPECT(memcmp(fb + 512, fb + 10 * 512, 9 * 512) == 0, "FAT1 == FAT2");
        EXPECT(memcmp(fb + 19 * 512, "WINNT   SIF", 11) == 0, "Root dir contains WINNT.SIF");
        NSData *sifBytes = [sif dataUsingEncoding:NSUTF8StringEncoding];
        EXPECT(memcmp(fb + 33 * 512, sifBytes.bytes, sifBytes.length) == 0, "Cluster 2 contains exact WINNT.SIF");

        EXPECT(VIMWindowsRequiresPrealignedMBR(@"win2k", nil), "Win2k requires pre-aligned MBR");
        EXPECT(VIMWindowsRequiresPrealignedMBR(@"winxp", nil), "WinXP x86 requires pre-aligned MBR");
        EXPECT(VIMWindowsRequiresPrealignedMBR(@"winxp", @{@"GuestArch": @"x64", @"GuestBuild": @"3790"}), "WinXP x64 / Server 2003 x64 requires pre-aligned MBR");
        EXPECT(VIMWindowsRequiresPrealignedMBR(@"winxp", @{@"GuestArch": @"x86", @"GuestBuild": @"3790"}), "Server 2003 x86 requires pre-aligned MBR");
        EXPECT(VIMWindowsRequiresPrealignedMBR(@"longhorn", @{@"GuestBuild": @"4074"}), "Pre-reset Longhorn requires pre-aligned MBR");
        EXPECT(!VIMWindowsRequiresPrealignedMBR(@"longhorn", @{@"GuestBuild": @"5219"}), "Post-reset Longhorn 5219+ does not require pre-aligned MBR");
        EXPECT(!VIMWindowsRequiresPrealignedMBR(@"vista", nil), "Vista SP2 does not require pre-aligned MBR");
        EXPECT(!VIMWindowsRequiresPrealignedMBR(@"win7", nil), "Win7 does not require pre-aligned MBR");
        EXPECT(!VIMWindowsRequiresPrealignedMBR(@"win10", nil), "Win10 does not require pre-aligned MBR");
        EXPECT(!VIMWindowsRequiresPrealignedMBR(@"win11", nil), "Win11 does not require pre-aligned MBR");

        EXPECT(VIMWindowsBuildAlignedMBRData(0) == nil, "0 GiB MBR returns nil");
        VIMWindowsAlignedFAT32Layout lay32;
        EXPECT(VIMWindowsComputeAlignedFAT32Layout(32, &lay32), "32 GiB FAT32 layout valid");
        EXPECT(lay32.startLBA == 2048U && lay32.sectorCount == 67101456U && (lay32.sectorCount % 8U) == 0, "32 GiB cylinder-clamped 4K sector count");
        EXPECT(lay32.sectorsPerCluster == 32U && lay32.reservedSectors == 32U && ((lay32.reservedSectors + 2U * lay32.fatSectors) % 8U) == 0, "32 GiB FAT32 data area 4K-aligned for KB314878 ConvertNTFS");
        NSData *mbr32 = VIMWindowsBuildAlignedMBRData(32);
        EXPECT(mbr32.length == 512, "32 GiB aligned MBR is exact 512 bytes");
        const uint8_t *m32 = (const uint8_t *)mbr32.bytes;
        BOOL bootAreaZero = YES;
        for (int i = 0; i < 446; i++) { if (m32[i] != 0) bootAreaZero = NO; }
        BOOL tailEntriesZero = YES;
        for (int i = 462; i < 510; i++) { if (m32[i] != 0) tailEntriesZero = NO; }
        EXPECT(bootAreaZero && tailEntriesZero, "MBR boot area and entries 2..4 are zeroed");
        EXPECT(m32[446] == 0x00, "MBR partition 1 status is inactive 0x00");
        EXPECT(m32[447] == 32 && m32[448] == 33 && m32[449] == 0, "MBR start CHS matches LBA 2048 (32, 33, 0)");
        EXPECT(m32[450] == 0x0C, "MBR partition 1 type is 0x0C (FAT32 LBA)");
        EXPECT(m32[451] == 0xFE && m32[452] == 0xFF && m32[453] == 0xFF, "MBR 32 GiB end CHS saturated to 0xFE 0xFF 0xFF");
        uint32_t lba32 = 0, cnt32 = 0;
        memcpy(&lba32, m32 + 454, 4);
        memcpy(&cnt32, m32 + 458, 4);
        EXPECT(lba32 == 2048U && cnt32 == 67101456U, "MBR 32 GiB start LBA 2048 and cylinder-clamped sector count");
        EXPECT(m32[510] == 0x55 && m32[511] == 0xAA, "MBR signature 0x55AA");

        NSURL *seed32 = [NSURL fileURLWithPath:[root stringByAppendingPathComponent:@"xp_seed_32g.raw"]];
        NSError *seedErr = nil;
        EXPECT(VIMWindowsWriteAlignedFAT32SeedImage(32, seed32, &seedErr) && seedErr == nil, "write 32 GiB sparse FAT32 seed image");
        NSData *seedBytes = [NSData dataWithContentsOfURL:seed32];
        EXPECT(seedBytes.length == ((NSUInteger)lay32.fat2LBA + 1U) * 512U, "seed image length matches fat2LBA + 1 sectors");
        const uint8_t *sb = (const uint8_t *)seedBytes.bytes;
        EXPECT(memcmp(sb, m32, 512) == 0, "seed sector 0 matches MBR");
        EXPECT(memcmp(sb + 2048U * 512U + 82, "FAT32   ", 8) == 0 && sb[2048U * 512U + 510] == 0x55 && sb[2048U * 512U + 511] == 0xAA, "seed LBA 2048 holds FAT32 VBR");
        EXPECT(memcmp(sb + 2048U * 512U, sb + 2054U * 512U, 512) == 0, "backup VBR at LBA 2054 mirrors primary VBR");
        EXPECT(memcmp(sb + 2049U * 512U, "RRaA", 4) == 0 && memcmp(sb + 2049U * 512U + 484, "rrAa", 4) == 0, "FSInfo at LBA 2049 valid");
        EXPECT(memcmp(sb + 2049U * 512U, sb + 2055U * 512U, 512) == 0, "backup FSInfo at LBA 2055 mirrors primary FSInfo");
        const uint8_t expectedFatHead[12] = {0xF8, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0x0F};
        EXPECT(memcmp(sb + (NSUInteger)lay32.fat1LBA * 512U, expectedFatHead, 12) == 0, "FAT1[0] valid");
        EXPECT(memcmp(sb + (NSUInteger)lay32.fat2LBA * 512U, expectedFatHead, 12) == 0, "FAT2[0] valid");

        NSData *mbr1 = VIMWindowsBuildAlignedMBRData(1);
        const uint8_t *m1 = (const uint8_t *)mbr1.bytes;
        EXPECT(mbr1.length == 512 && m1[451] == 254 && m1[452] == 61 && m1[453] == 129, "MBR 1 GiB cylinder-clamped end CHS exact (254, 61, 129)");

        NSData *mbr2t = VIMWindowsBuildAlignedMBRData(2048);
        const uint8_t *m2t = (const uint8_t *)mbr2t.bytes;
        uint32_t lba2t = 0, cnt2t = 0;
        memcpy(&lba2t, m2t + 454, 4);
        memcpy(&cnt2t, m2t + 458, 4);
        EXPECT(mbr2t.length == 512 && lba2t == 2048U && cnt2t == 4294959632U && (cnt2t % 8U) == 0 && ((uint64_t)lba2t + cnt2t) <= UINT32_MAX,
               "MBR 2048 GiB clamps safely inside whole cylinders under UINT32_MAX with 4 KiB alignment");
        return 0;
    }
}
'''
        with tempfile.TemporaryDirectory(prefix="vag-test-hypervisor-compat-iso-", dir="/tmp") as td:
            root = Path(td)
            src = root / "iso_probe.m"
            bin_path = root / "iso_probe"
            src.write_text(probe_src)
            subprocess.run(
                (
                    "xcrun", "clang", "-fobjc-arc",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-I", str(VIM_DIR),
                    str(src),
                    "-framework", "Foundation",
                    "-o", str(bin_path),
                ),
                check=True,
            )
            res = subprocess.run((str(bin_path), str(root)), capture_output=True, text=True, timeout=30.0)
            self.assertEqual(res.returncode, 0, msg=f"iso_probe failed: {res.stderr}")

        new_win_src = (VIM_DIR / "VIMNewMachineWindow.m").read_text(encoding="utf-8")
        self.assertIn("if(!self.creating)self.createButton.enabled=!(windows&&self.inspectingISO);", new_win_src)
        self.assertIn("if(self.inspectingISO)return;", new_win_src)
        self.assertIn("creation.express-floppy-failed", new_win_src)
        self.assertIn("VIMCreationGuestIsEnabled", new_win_src)
        self.assertNotIn("creation.win11-unavailable.title", new_win_src)
        self.assertIn("VIMCardInfoButton", new_win_src)
        self.assertIn("creation.windows-storage-note", new_win_src)
        self.assertIn("HasUEFIBoot", new_win_src)

    @unittest.skipUnless(QEMU_BIN.exists(), "Prebuilt QEMU binary not present")
    def test_ovmf_x64_firmware_bundle_and_qemu_qmp_post(self):
        code_fd = PREBUILT_FW_DIR / "OVMF_CODE.fd"
        vars_fd = PREBUILT_FW_DIR / "OVMF_VARS.fd"
        receipt_plist = PREBUILT_FW_DIR / "BuildReceipt.plist"
        self.assertTrue(code_fd.is_file(), f"Missing {code_fd}")
        self.assertTrue(vars_fd.is_file(), f"Missing {vars_fd}")
        self.assertEqual(code_fd.stat().st_size + vars_fd.stat().st_size, 4 * 1024 * 1024,
                         "OVMF_CODE.fd + OVMF_VARS.fd must sum to exact 4 MiB flash")
        receipt = plistlib.loads(receipt_plist.read_bytes())
        hashes = receipt.get("Hashes", {})
        self.assertEqual(hashlib.sha256(code_fd.read_bytes()).hexdigest(), hashes.get("OVMF_CODE.fd"))
        self.assertEqual(hashlib.sha256(vars_fd.read_bytes()).hexdigest(), hashes.get("OVMF_VARS.fd"))

        packager = (SOURCE_DIR / "scripts" / "package-vag-runtime.py").read_text()
        self.assertIn("OVMF_CODE.fd", packager)
        self.assertIn("OVMF_VARS.fd", packager)

        with tempfile.TemporaryDirectory(prefix="vag-test-hypervisor-compat-ovmf-", dir="/tmp") as td:
            root = Path(td)
            vars_copy = root / "OVMF_VARS.fd"
            shutil.copy2(vars_fd, vars_copy)
            disk = root / "system.img"
            disk.write_bytes(b"\x00" * (1024 * 1024))
            cd_img = root / "empty.iso"
            cd_img.write_bytes(b"\x00" * (64 * 1024))
            qmp_sock = root / "ovmf.qmp"
            proc = subprocess.Popen(
                [
                    str(QEMU_BIN), "-L", str(BIOS_DIR),
                    "-machine", "q35,hpet=on", "-accel", "tcg,thread=multi",
                    "-cpu", "Haswell-noTSX,vendor=GenuineIntel,+3dnowprefetch",
                    "-smp", "2,sockets=1,cores=2,threads=1",
                    "-m", "2048", "-nodefaults",
                    "-drive", f"if=pflash,format=raw,readonly=on,file={code_fd}",
                    "-drive", f"if=pflash,format=raw,file={vars_copy}",
                    "-vga", "std", "-global", "VGA.vgamem_mb=32",
                    "-drive", f"id=system,if=none,format=raw,file={disk}",
                    "-device", "nvme,id=system-disk,drive=system,serial=VAG00001,bootindex=1",
                    "-drive", f"id=cdrom,if=none,media=cdrom,format=raw,readonly=on,file={cd_img}",
                    "-device", "ide-cd,id=cdrom-device,bus=ide.1,unit=0,drive=cdrom,bootindex=2",
                    "-display", "none",
                    "-qmp", f"unix:{qmp_sock},server=on,wait=off",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            def parse_ovmf_boot_order(path: Path):
                data = path.read_bytes()
                pos = 0
                entries = {}
                order = None
                while True:
                    idx = data.find(b"\xaa\x55", pos)
                    if idx < 0 or idx + 64 > len(data):
                        break
                    state = data[idx + 2]
                    nsz, dsz = struct.unpack_from("<II", data, idx + 0x24)
                    if state == 0x3F and 2 <= nsz <= 256 and dsz <= 4096 and idx + 60 + nsz + dsz <= len(data):
                        nr = data[idx + 60 : idx + 60 + nsz]
                        if nsz % 2 == 0 and nr.endswith(b"\x00\x00"):
                            nm = nr[:-2].decode("utf-16le", errors="ignore")
                            val = data[idx + 60 + nsz : idx + 60 + nsz + dsz]
                            if nm == "BootOrder" and len(val) >= 2:
                                order = list(struct.unpack(f"<{len(val) // 2}H", val))
                            elif re.fullmatch(r"Boot[0-9A-F]{4}", nm) and len(val) >= 8:
                                end = 6
                                while end + 1 < len(val) and val[end : end + 2] != b"\x00\x00":
                                    end += 2
                                entries[int(nm[4:], 16)] = val[6:end].decode("utf-16le", errors="ignore")
                    pos = idx + 2
                return order, entries

            try:
                deadline = time.time() + 10.0
                while not qmp_sock.exists():
                    if proc.poll() is not None:
                        self.fail(f"QEMU OVMF exited early: {proc.stderr.read().decode('utf-8', 'replace')}")
                    if time.time() > deadline:
                        self.fail("Timed out waiting for OVMF QMP socket")
                    time.sleep(0.05)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(5.0)
                    s.connect(str(qmp_sock))
                    buf = bytearray()
                    _qmp_recv(s, buf)
                    _qmp_cmd(s, buf, "qmp_capabilities")
                    vga_bar0 = None
                    nvme_bar0 = None
                    boot_order_descs = None
                    for _ in range(100):
                        pci = _qmp_cmd(s, buf, "query-pci")["return"]
                        for bus in pci:
                            for dev in bus.get("devices", []):
                                vid = dev["id"]["vendor"]
                                did = dev["id"]["device"]
                                bars = {r["bar"]: r for r in dev.get("regions", [])}
                                if vid == 0x1234 and did == 0x1111 and bars.get(0, {}).get("address", -1) != -1:
                                    vga_bar0 = bars[0]
                                if dev.get("class_info", {}).get("class") == 0x0108 and bars.get(0, {}).get("address", -1) != -1:
                                    nvme_bar0 = bars[0]
                        order, entries = parse_ovmf_boot_order(vars_copy)
                        if order and len(order) >= 2:
                            descs = [entries.get(b, "") for b in order]
                            if "NVMe" in descs[0] and "DVD-ROM" in descs[1]:
                                boot_order_descs = descs
                                if vga_bar0 and nvme_bar0:
                                    break
                        time.sleep(0.1)
                    _qmp_cmd(s, buf, "quit")
                proc.wait(timeout=5.0)
                self.assertIsNotNone(vga_bar0, "OVMF x64 did not complete PCI enumeration for VGA BAR0")
                self.assertIsNotNone(nvme_bar0, "OVMF x64 did not complete PCI enumeration for NVMe BAR0")
                self.assertEqual(vga_bar0["size"], 32 * 1024 * 1024)
                self.assertIsNotNone(
                    boot_order_descs,
                    f"OVMF QemuBootOrderLib did not rank NVMe (bootindex=1) ahead of DVD-ROM (bootindex=2): {parse_ovmf_boot_order(vars_copy)}",
                )
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_ci_packaging_scripts_parity_and_fail_closed_guards(self):
        scripts_dir = SOURCE_DIR / "scripts"
        build_host_path = scripts_dir / "build-host-runtime.py"
        pkg_runtime_path = scripts_dir / "package-vag-runtime.py"
        build_app_path = scripts_dir / "build-app"

        def load_mod(name: str, path: Path):
            spec = importlib.util.spec_from_file_location(name, path)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        build_host = load_mod("vag_build_host_runtime_test", build_host_path)
        pkg_runtime = load_mod("vag_package_runtime_test", pkg_runtime_path)

        with tempfile.TemporaryDirectory(prefix="vag-test-ci-parity-", dir="/tmp") as td:
            root = Path(td)

            # 1. gpu_outputs_ready() rejects incomplete caches (missing EGL/egl.h or virglrenderer.pc).
            gpu_dir = root / "gpu"
            angle_inc = root / "angle_include"
            for rel in (
                "ANGLE.xcarchive/Products/usr/local/lib/libEGL.dylib",
                "ANGLE.xcarchive/Products/usr/local/lib/libGLESv2.dylib",
                "lib/libepoxy.0.dylib",
                "lib/libdxmt-native.dylib",
                "lib/libd3dmetal-native.dylib",
                "lib/libvirglrenderer.1.dylib",
                "lib/pkgconfig/epoxy.pc",
                "libexec/virgl_render_server",
            ):
                p = gpu_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"stub")
            angle_inc.mkdir(parents=True, exist_ok=True)
            self.assertFalse(build_host.gpu_outputs_ready(gpu_dir, angle_inc),
                             "Missing EGL/egl.h and virglrenderer.pc must fail gpu_outputs_ready")
            (angle_inc / "EGL").mkdir(parents=True, exist_ok=True)
            (angle_inc / "EGL/egl.h").write_text("/* egl */\n", encoding="utf-8")
            self.assertFalse(build_host.gpu_outputs_ready(gpu_dir, angle_inc),
                             "Missing virglrenderer.pc must fail gpu_outputs_ready")
            (gpu_dir / "lib/pkgconfig/virglrenderer.pc").write_text("Name: virglrenderer\n", encoding="utf-8")
            self.assertTrue(build_host.gpu_outputs_ready(gpu_dir, angle_inc))

            # 2. copy_pc_bios() fails closed on missing or corrupted OVMF firmware and succeeds with real prebuilt.
            fake_qemu_build = root / "qemu-build"
            fake_qemu_src = root / "qemu-src"
            (fake_qemu_src / "pc-bios").mkdir(parents=True, exist_ok=True)
            fake_qemu_build.mkdir(parents=True, exist_ok=True)

            missing_fw = root / "fw-missing"
            missing_fw.mkdir()
            with self.assertRaises(FileNotFoundError):
                pkg_runtime.copy_pc_bios(fake_qemu_build, fake_qemu_src, missing_fw, root / "dst-missing")

            corrupt_fw = root / "fw-corrupt"
            corrupt_fw.mkdir()
            shutil.copy2(PREBUILT_FW_DIR / "BuildReceipt.plist", corrupt_fw / "BuildReceipt.plist")
            (corrupt_fw / "OVMF_CODE.fd").write_bytes(b"\x00" * 3653632)
            (corrupt_fw / "OVMF_VARS.fd").write_bytes(b"\x00" * 540672)
            with self.assertRaises(RuntimeError):
                pkg_runtime.copy_pc_bios(fake_qemu_build, fake_qemu_src, corrupt_fw, root / "dst-corrupt")

            good_dst = root / "dst-good"
            pkg_runtime.copy_pc_bios(fake_qemu_build, fake_qemu_src, PREBUILT_FW_DIR, good_dst)
            self.assertEqual((good_dst / "OVMF_CODE.fd").stat().st_size, 3653632)
            self.assertEqual((good_dst / "OVMF_VARS.fd").stat().st_size, 540672)

            # 3. extract_guest_tools_metadata_from_iso() preserves PR #23 cert metadata & fails closed without VERSION.txt.
            iso_src = root / "tools-src"
            iso_src.mkdir()
            (iso_src / "VERSION.txt").write_text(
                "Product=Virtual Aero Glass Guest Tools\r\n"
                "DriverPackage=pkg58201\r\n"
                "DriverVer=12/18/2026,8.17.1.58201\r\n"
                "DriverCertMode=self-signed\r\n"
                "DriverCertThumbprint=0123456789ABCDEF0123456789ABCDEF01234567\r\n"
                "AgentVersion=2.0\r\n"
                "RootCertCount=123\r\n"
                "RootCertBundleVersion=deadbeefcafebabe\r\n",
                encoding="utf-8",
            )
            good_iso = root / "good-tools.iso"
            subprocess.run(
                ["/usr/bin/hdiutil", "makehybrid", "-iso", "-joliet", "-default-volume-name", "VAG_TOOLS",
                 "-o", str(good_iso), str(iso_src)],
                check=True, capture_output=True,
            )
            out_json = root / "GuestToolsVersion.json"
            pkg_runtime.extract_guest_tools_metadata_from_iso(good_iso, out_json)
            meta = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(meta["driver_package"], "pkg58201")
            self.assertEqual(meta["driver_version"], "8.17.1.58201")
            self.assertEqual(meta["driver_cert_mode"], "self-signed")
            self.assertEqual(meta["driver_cert_thumbprint"], "0123456789ABCDEF0123456789ABCDEF01234567")
            self.assertEqual(meta["root_cert_count"], 123)
            self.assertEqual(meta["root_cert_bundle_version"], "deadbeefcafebabe")

            bad_iso_src = root / "bad-tools-src"
            bad_iso_src.mkdir()
            (bad_iso_src / "README.txt").write_text("no version\n", encoding="utf-8")
            bad_iso = root / "bad-tools.iso"
            subprocess.run(
                ["/usr/bin/hdiutil", "makehybrid", "-iso", "-joliet", "-default-volume-name", "VAG_BAD",
                 "-o", str(bad_iso), str(bad_iso_src)],
                check=True, capture_output=True,
            )
            with self.assertRaises(RuntimeError):
                pkg_runtime.extract_guest_tools_metadata_from_iso(bad_iso, root / "bad.json")
            info_out = subprocess.check_output(["/usr/bin/hdiutil", "info"], text=True)
            self.assertNotIn(str(good_iso), info_out)
            self.assertNotIn(str(bad_iso), info_out)

        # 4. CLI parity: --build-manifest supported across build-app & package-vag-runtime.py; zero local-only paths.
        pkg_help = subprocess.check_output([sys.executable, str(pkg_runtime_path), "--help"], text=True)
        app_help = subprocess.check_output([sys.executable, str(build_app_path), "--help"], text=True)
        self.assertIn("--build-manifest", pkg_help)
        self.assertIn("--build-manifest", app_help)
        self.assertIn("--win7-setup", app_help)
        for p in (build_host_path, pkg_runtime_path, build_app_path):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\r\n", txt, f"CRLF found in {p}")
            for line in txt.splitlines():
                if "forbidden =" in line:
                    continue
                self.assertNotIn("/Users/", line, f"Hardcoded /Users/ path in {p}: {line}")

    def test_ci_workflows_yaml_cache_key_parity_and_ast_isolation(self) -> None:
        """Verify pr-build, build-release, and warm-ci-caches YAML parity, split cache isolation, and parallel tests."""
        import importlib.util

        def load_yaml(path: Path) -> dict:
            try:
                import yaml  # type: ignore
                return yaml.safe_load(path.read_text(encoding="utf-8"))
            except ImportError:
                out = subprocess.check_output(
                    [
                        "/usr/bin/ruby", "-ryaml", "-rjson", "-e",
                        "puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))",
                        str(path),
                    ],
                    text=True,
                    stderr=subprocess.DEVNULL,
                )
                return json.loads(out)

        wf_dir = REPO_ROOT / ".github/workflows"
        if not (wf_dir / "pr-build.yml").is_file():
            rel_single = load_yaml(wf_dir / "release.yml")
            self.assertIn("jobs", rel_single)
            self.skipTest("ChimeraVM uses single release.yml workflow layout instead of 3-file pr/release/warm workflows")
        pr_doc = load_yaml(wf_dir / "pr-build.yml")
        rel_doc = load_yaml(wf_dir / "build-release.yml")
        warm_doc = load_yaml(wf_dir / "warm-ci-caches.yml")

        # 1. xcode-27 preserved as default macOS runner across all three workflows.
        self.assertEqual(pr_doc["jobs"]["macos-host-runtime-tests"]["runs-on"], "xcode-27")
        self.assertEqual(pr_doc["jobs"]["macos-pr-test-build"]["runs-on"], "xcode-27")
        rel_on = rel_doc.get("on") or rel_doc.get(True) or rel_doc.get("true")
        self.assertEqual(rel_on["workflow_dispatch"]["inputs"]["macos_runner"]["default"], "xcode-27")
        warm_on = warm_doc.get("on") or warm_doc.get(True) or warm_doc.get("true")
        self.assertEqual(warm_on["workflow_dispatch"]["inputs"]["macos_runner"]["default"], "xcode-27")
        self.assertEqual(warm_on["push"]["branches"], ["main"])
        self.assertTrue(warm_on["push"]["paths"], "warm-ci-caches push trigger must scope to cache-key input paths")

        # 2. Split GPU, vTPM, and USB cache paths & keys are identical across all 3 workflows and strictly disjoint.
        def step_by_id(steps: list[dict], sid: str) -> tuple[int, dict]:
            for idx, st in enumerate(steps):
                if st.get("id") == sid:
                    return idx, st
            self.fail(f"Step id={sid!r} not found")

        def step_by_name_prefix(steps: list[dict], prefix: str) -> tuple[int, dict]:
            for idx, st in enumerate(steps):
                if str(st.get("name", "")).startswith(prefix):
                    return idx, st
            self.fail(f"Step starting with {prefix!r} not found")

        gpu_paths_set = []
        vtpm_paths_set = []
        usb_paths_set = []
        for wf_name, steps in (
            ("pr-build.yml", pr_doc["jobs"]["macos-host-runtime-tests"]["steps"]),
            ("build-release.yml", rel_doc["jobs"]["macos-host-runtime-tests"]["steps"]),
            ("warm-ci-caches.yml", warm_doc["jobs"]["warm-macos-caches"]["steps"]),
        ):
            key_idx, key_step = step_by_id(steps, "cache-keys")
            self.assertIn("Source/scripts/ci-cache-keys.py", key_step["run"])
            gpu_idx, gpu_step = step_by_id(steps, "gpu-cache")
            vtpm_idx, vtpm_step = step_by_id(steps, "vtpm-cache")
            usb_idx, usb_step = step_by_id(steps, "usb-cache")
            self.assertLess(key_idx, gpu_idx)
            self.assertLess(key_idx, vtpm_idx)
            self.assertLess(key_idx, usb_idx)
            self.assertEqual(gpu_step["with"]["key"], "${{ steps.cache-keys.outputs.gpu_key }}")
            self.assertEqual(vtpm_step["with"]["key"], "${{ steps.cache-keys.outputs.vtpm_key }}")
            self.assertEqual(usb_step["with"]["key"], "${{ steps.cache-keys.outputs.usb_key }}")
            g_paths = [ln.strip() for ln in str(gpu_step["with"]["path"]).splitlines() if ln.strip()]
            v_paths = [ln.strip() for ln in str(vtpm_step["with"]["path"]).splitlines() if ln.strip()]
            u_paths = [ln.strip() for ln in str(usb_step["with"]["path"]).splitlines() if ln.strip()]
            self.assertFalse(set(g_paths) & set(v_paths), f"Overlapping GPU/vTPM cache paths in {wf_name}")
            self.assertFalse(set(g_paths) & set(u_paths), f"Overlapping GPU/USB cache paths in {wf_name}")
            self.assertFalse(set(v_paths) & set(u_paths), f"Overlapping vTPM/USB cache paths in {wf_name}")
            self.assertNotIn("Source/Build/GPU-arm64", g_paths, "GPU cache must not overlap whole GPU-arm64 dir with swtpm")
            self.assertIn("Source/Build/GPU-arm64/libexec/virgl_render_server", g_paths)
            self.assertEqual(v_paths, ["Source/Build/GPU-arm64/libexec/swtpm"])
            self.assertEqual(
                u_paths,
                ["Source/Build/USBDeps-arm64/arm64", "Source/Build/USBDeps-arm64/.usb-inputs-sha256"],
            )
            gpu_paths_set.append(g_paths)
            vtpm_paths_set.append(v_paths)
            usb_paths_set.append(u_paths)

            # Cache restore strictly precedes Homebrew install.
            brew_idx, brew_step = step_by_name_prefix(steps, "Install Homebrew dependencies")
            self.assertGreater(brew_idx, gpu_idx, f"brew install must follow gpu-cache in {wf_name}")
            self.assertGreater(brew_idx, vtpm_idx, f"brew install must follow vtpm-cache in {wf_name}")
            self.assertGreater(brew_idx, usb_idx, f"brew install must follow usb-cache in {wf_name}")
            self.assertIn("llvm@15", brew_step["run"])
            self.assertIn("steps.gpu-cache.outputs.cache-hit", brew_step["run"])
            self.assertIn("steps.vtpm-cache.outputs.cache-hit", brew_step["run"])
            self.assertIn("steps.usb-cache.outputs.cache-hit", brew_step["run"])
            if wf_name != "warm-ci-caches.yml":
                # Runtime deps of swtpm must stay unconditional when packaging macos-runtime.tar.gz.
                self.assertIn("openssl@3 json-glib", brew_step["run"])
                # Static libusb is built from vendored sources; Homebrew libusb must not be installed.
                self.assertNotIn("libusb", brew_step["run"])
                _, test_step = step_by_name_prefix(steps, "Run host unit")
                self.assertIn("Source/scripts/run-host-unit-tests.py", test_step["run"])
                _, stage_step = step_by_name_prefix(steps, "Package hermetic macOS host runtime archive")
                self.assertIn("Missing static USB dependencies directory", stage_step["run"])
                self.assertIn("Missing static USB dependencies stamp", stage_step["run"])

        self.assertEqual(gpu_paths_set[0], gpu_paths_set[1])
        self.assertEqual(gpu_paths_set[0], gpu_paths_set[2])
        self.assertEqual(vtpm_paths_set[0], vtpm_paths_set[1])
        self.assertEqual(vtpm_paths_set[0], vtpm_paths_set[2])
        self.assertEqual(usb_paths_set[0], usb_paths_set[1])
        self.assertEqual(usb_paths_set[0], usb_paths_set[2])

        # 3. Windows cache keys shared across all 3 workflows via ci-cache-keys.py.
        for wf_name, win_job in (
            ("pr-build.yml", pr_doc["jobs"]["win7-drivers"]),
            ("build-release.yml", rel_doc["jobs"]["win7-drivers"]),
            ("warm-ci-caches.yml", warm_doc["jobs"]["warm-windows-caches"]),
        ):
            steps = win_job["steps"]
            _, ck = step_by_id(steps, "cache-keys")
            self.assertIn("Source/scripts/ci-cache-keys.py", ck["run"])
            cache_keys_used = [
                st["with"]["key"]
                for st in steps
                if str(st.get("uses", "")).startswith("actions/cache@")
            ]
            self.assertEqual(
                cache_keys_used,
                [
                    "${{ steps.cache-keys.outputs.win_wdk_key }}",
                    "${{ steps.cache-keys.outputs.win_winfsp_key }}",
                    "${{ steps.cache-keys.outputs.win_yy_thunks_key }}",
                ],
                f"Windows cache key mismatch in {wf_name}",
            )

        # 4. warm-ci-caches fast-exit guards: every heavy step is conditioned on cache-hit != 'true'.
        for st in warm_doc["jobs"]["warm-windows-caches"]["steps"]:
            if str(st.get("name", "")).startswith("Populate "):
                self.assertIn("cache-hit != 'true'", str(st.get("if", "")))
        for st in warm_doc["jobs"]["warm-macos-caches"]["steps"]:
            name = str(st.get("name", ""))
            if name.startswith(("Select compatible Xcode", "Install Homebrew", "Build host ")):
                self.assertIn("cache-hit != 'true'", str(st.get("if", "")))

        # 5. The parallel runner includes all ported host suites and every file exists.
        runner_path = REPO_ROOT / "Source/scripts/run-host-unit-tests.py"
        spec_r = importlib.util.spec_from_file_location("run_host_unit_tests", runner_path)
        assert spec_r and spec_r.loader
        runner_mod = importlib.util.module_from_spec(spec_r)
        spec_r.loader.exec_module(runner_mod)
        expected_suites = {
            "Source/tests/test_chimeravm_release.py",
            "Source/tests/test_d3dmetal_manager.py",
            "Source/tests/test_graphics_settings_ui.py",
            "Source/tests/test_win_guest_tools_installer.py",
            "Source/tests/test_win7_driver_signing.py",
            "Source/tests/test_win7_pe_imports.py",
            "Source/tests/test_win7_kernel_stack_audit.py",
            "Source/tests/test_check_wddm_kernel_safety.py",
            "Source/tests/test_windows_profiles.py",
            "Source/tests/test_windows_updates_catalog.py",
            "Source/tests/test_vag_vm_create.py",
            "Source/tests/test_vag_ctl.py",
            "Source/tests/test_session_sampling.py",
            "Source/tests/test_vim_display_metal.py",
            "Source/tests/test_express_install_ux.py",
            "Source/tests/test_usb_archive_identity.py",
            "Source/tests/test_usb_passthrough_packaging.py",
            "Source/tests/test_usb_passthrough_runtime.py",
        }
        self.assertEqual(set(runner_mod.DEFAULT_SUITES), expected_suites)
        for rel in runner_mod.DEFAULT_SUITES:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing test suite {rel}")

        # 6. ci-cache-keys.py AST split-key isolation + fail-closed fallback.
        ck_path = REPO_ROOT / "Source/scripts/ci-cache-keys.py"
        spec_c = importlib.util.spec_from_file_location("ci_cache_keys", ck_path)
        assert spec_c and spec_c.loader
        ck_mod = importlib.util.module_from_spec(spec_c)
        spec_c.loader.exec_module(ck_mod)

        with tempfile.TemporaryDirectory(prefix="vag-ci-keys-", dir="/tmp") as td:
            root = Path(td)
            (root / "Source/vendor/patches").mkdir(parents=True)
            (root / "Source/scripts").mkdir(parents=True)
            shutil.copy2(REPO_ROOT / "Source/vendor/upstream-sources.json", root / "Source/vendor/upstream-sources.json")
            shutil.copy2(REPO_ROOT / "Source/vendor/qemu-dependency-sources.sha256", root / "Source/vendor/qemu-dependency-sources.sha256")
            shutil.copytree(REPO_ROOT / "Source/vendor/usbredir", root / "Source/vendor/usbredir")
            shutil.copy2(REPO_ROOT / "Source/scripts/build-host-runtime.py", root / "Source/scripts/build-host-runtime.py")
            shutil.copy2(REPO_ROOT / "Source/scripts/prepare-zydis.py", root / "Source/scripts/prepare-zydis.py")
            for usb_script in (
                "build-universal-dependencies.py",
                "deployment_target.py",
                "usb_dependency_state.py",
                "build_usb_deps.py",
            ):
                shutil.copy2(REPO_ROOT / "Source/scripts" / usb_script, root / "Source/scripts" / usb_script)
            for patch in (REPO_ROOT / "Source/vendor/patches").glob("*.patch"):
                shutil.copy2(patch, root / "Source/vendor/patches" / patch.name)

            rt = root / "Source/scripts/build-host-runtime.py"
            orig_rt = rt.read_text(encoding="utf-8")
            base_keys = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertTrue(base_keys["gpu_key"].startswith("xcode-27-gpu-v2-"))
            self.assertTrue(base_keys["vtpm_key"].startswith("xcode-27-vtpm-v2-"))
            self.assertTrue(base_keys["usb_key"].startswith("xcode-27-usb-v1-"))
            self.assertEqual(base_keys["win_wdk_key"], "windows-2022-wdk-22621-km-x86-kmdf19-v2")
            self.assertEqual(base_keys["win_winfsp_key"], "windows-2022-winfsp-2.2.26323")
            self.assertEqual(base_keys["win_yy_thunks_key"], "windows-2022-yy-thunks-v1.2.3")

            # Editing build_qemu() must NOT bust GPU, vTPM, or USB cache keys.
            self.assertIn("'--enable-hmp',", orig_rt)
            rt.write_text(orig_rt.replace("'--enable-hmp',", "'--enable-hmp',\n        '--enable-debug-info',", 1), encoding="utf-8")
            qemu_keys = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertEqual(qemu_keys["gpu_key"], base_keys["gpu_key"])
            self.assertEqual(qemu_keys["vtpm_key"], base_keys["vtpm_key"])
            self.assertEqual(qemu_keys["usb_key"], base_keys["usb_key"])

            # Editing build_vtpm() must bust ONLY vtpm_key, leaving gpu_key and usb_key warm.
            self.assertIn("'--without-selinux',", orig_rt)
            rt.write_text(orig_rt.replace("'--without-selinux',", "'--without-selinux',\n                '--disable-docs',", 1), encoding="utf-8")
            vtpm_keys = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertEqual(vtpm_keys["gpu_key"], base_keys["gpu_key"])
            self.assertNotEqual(vtpm_keys["vtpm_key"], base_keys["vtpm_key"])
            self.assertEqual(vtpm_keys["usb_key"], base_keys["usb_key"])

            # Editing build_angle() must bust ONLY gpu_key, leaving vtpm_key and usb_key warm.
            self.assertIn("'ARCHS=arm64',", orig_rt)
            rt.write_text(orig_rt.replace("'ARCHS=arm64',", "'ARCHS=arm64',\n        'DEBUG_INFORMATION_FORMAT=dwarf',", 1), encoding="utf-8")
            gpu_keys = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertNotEqual(gpu_keys["gpu_key"], base_keys["gpu_key"])
            self.assertEqual(gpu_keys["vtpm_key"], base_keys["vtpm_key"])
            self.assertEqual(gpu_keys["usb_key"], base_keys["usb_key"])

            # Editing build_usb_deps.py or usbredir sources must bust ONLY usb_key, leaving gpu_key and vtpm_key warm.
            rt.write_text(orig_rt, encoding="utf-8")
            usb_script_path = root / "Source/scripts/build_usb_deps.py"
            orig_usb_script = usb_script_path.read_text(encoding="utf-8")
            usb_script_path.write_text(orig_usb_script + "\n# cache-key-isolation-test\n", encoding="utf-8")
            usb_script_keys = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertEqual(usb_script_keys["gpu_key"], base_keys["gpu_key"])
            self.assertEqual(usb_script_keys["vtpm_key"], base_keys["vtpm_key"])
            self.assertNotEqual(usb_script_keys["usb_key"], base_keys["usb_key"])
            usb_script_path.write_text(orig_usb_script, encoding="utf-8")

            usbredir_file = root / "Source/vendor/usbredir/meson.build"
            orig_usbredir = usbredir_file.read_text(encoding="utf-8")
            usbredir_file.write_text(orig_usbredir + "\n# cache-key-isolation-test\n", encoding="utf-8")
            usbredir_keys = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertEqual(usbredir_keys["gpu_key"], base_keys["gpu_key"])
            self.assertEqual(usbredir_keys["vtpm_key"], base_keys["vtpm_key"])
            self.assertNotEqual(usbredir_keys["usb_key"], base_keys["usb_key"])
            usbredir_file.write_text(orig_usbredir, encoding="utf-8")

            # Renaming a tracked function must fail closed to full-file hash (busting gpu_key).
            rt.write_text(orig_rt.replace("def build_angle(", "def build_angle_v2(", 1), encoding="utf-8")
            fallback_slice = ck_mod._extract_runtime_slice(rt, ck_mod.GPU_RUNTIME_FUNCS, ck_mod.GPU_MAIN_IF_VARS)
            self.assertTrue(fallback_slice.startswith(b"FULL\0"))
            fallback_keys = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertNotEqual(fallback_keys["gpu_key"], base_keys["gpu_key"])

            # Manifest-declared patch content edits (even outside fixed filename globs) must bust the matching key.
            rt.write_text(orig_rt, encoding="utf-8")
            m_path = root / "Source/vendor/upstream-sources.json"
            m_data = json.loads(m_path.read_text(encoding="utf-8"))
            custom_patch = root / "Source/vendor/patches/custom-zydis-fix.patch"
            custom_patch.write_text("--- a/foo\n+++ b/foo\n+v1\n", encoding="utf-8")
            m_data["zydis"]["patch"] = "Source/vendor/patches/custom-zydis-fix.patch"
            m_path.write_text(json.dumps(m_data, indent=2), encoding="utf-8")
            patch_v1 = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertEqual(patch_v1["vtpm_key"], base_keys["vtpm_key"])
            custom_patch.write_text("--- a/foo\n+++ b/foo\n+v2\n", encoding="utf-8")
            patch_v2 = ck_mod.compute_cache_keys(root, "xcode-27")
            self.assertNotEqual(patch_v2["gpu_key"], patch_v1["gpu_key"])
            self.assertEqual(patch_v2["vtpm_key"], base_keys["vtpm_key"])


if __name__ == "__main__":
    unittest.main()
