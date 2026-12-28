#pragma once
#import <Foundation/Foundation.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#import "VIMMachine.h"
#import "VIMCPUBackend.h"

#ifndef VIMLocalized
#define VIMLocalized(key, fallback) NSLocalizedStringWithDefaultValue(key, nil, NSBundle.mainBundle, fallback, nil)
#endif

NS_ASSUME_NONNULL_BEGIN

// Continuous Windows NT version & kernel/inbox-driver capability model covering
// Windows 2000 (5.0.2195), Whistler/XP (5.1.2250..2600), XP x64 / Server 2003
// (5.2.3790), Longhorn pre/post-reset (6.0.3683..5840), Vista (6.0.6000..6003),
// Windows 7 (6.1.6519..7601), Windows 8 (6.2.7850..9200), Windows 8.1
// (6.3.9364..9600), 2014 Technical Preview (6.4.9841..9888), Windows 10
// (10.0.9926..19045), Windows 11 (10.0.21996..28000+), and future NT builds.
//
// All hardware decisions derive from parsed (major, minor, build) + architecture
// milestones rather than discrete marketing-name whitelists. Legacy Vista/Win7
// packages that omit newer optional Machine.plist keys resolve to their proven
// baseline settings.

static const NSUInteger VIMWindowsLegacy32DefaultMemoryMiB = 2048;
static const NSUInteger VIMWindowsModern32DefaultMemoryMiB = 3072;
static const NSUInteger VIMWindows64BitDefaultMemoryMiB = 4096;
static const NSUInteger VIMWindowsModernHeavy64DefaultMemoryMiB = 8192;

// pc_piix.c sets max_ram_below_4g = 0xe0000000 (exact 3584 MiB) and triggers
// gigabyte_align on `ram_size >= max_ram_below_4g`, dropping lowmem to 3072 MiB.
// Keep 32-bit Windows on `-machine pc` strictly below 3584 MiB (64 MiB aligned
// ceiling = 3520 MiB) so zero RAM is wasted above 4 GiB.
static const NSUInteger VIMWindows32BitPCRAMThresholdMiB = 3584;
static const NSUInteger VIMWindows32BitPCRAMAlignedCapMiB = 3520;

// Continuous Windows NT build milestones (real kernel / inbox driver cutoffs).
static const NSUInteger VIMWindowsBuildXPRTM = 2600;
static const NSUInteger VIMWindowsBuildLonghornPostResetAHCI = 5219; // msahci.sys, e1g60, HPET, Q35-safe acpi.sys
static const NSUInteger VIMWindowsBuildVistaRTM = 6000;              // WDDM 1.0+, safe Hyper-V enlightenments
static const NSUInteger VIMWindowsBuildWin7HDA = 6500;               // Reliable inbox HDA + MSI
static const NSUInteger VIMWindowsBuildWin7HighVRAM = 7000;          // 64-bit WinSAT supports >= 4 GiB VRAM (Vista < 7000 wraps at 4 GiB)
static const NSUInteger VIMWindowsBuildWin7RTM = 7600;               // Win7 Hyper-V baseline (no AVX/XSAVE)
static const NSUInteger VIMWindowsBuildWin7SP1 = 7601;               // Kernel XSAVE/AVX support
static const NSUInteger VIMWindowsBuildWin8HV = 8100;                // Hyper-V synic/stimer/runtime
static const NSUInteger VIMWindowsBuildWin8DP = 8102;                // usbxhci.sys, e1i63 (e1000e), Q35/OVMF x64, PREFETCHW
static const NSUInteger VIMWindowsBuildWin81PreviewNVMe = 9431;      // Inbox stornvme.sys
static const NSUInteger VIMWindowsBuildWin81HiDPI = 9600;            // Native 200% (192 DPI) & Per-Monitor DPI
static const NSUInteger VIMWindowsBuildWin10RTM = 10240;             // Windows 10 RTM (modern Intel non-AVX-512 ISA baseline)
static const NSUInteger VIMWindowsBuildWin10RS5HV = 17763;           // hv_stimer_direct, hv_tlbflush_ext, 8G/6c tier
static const NSUInteger VIMWindowsBuildWin11 = 21996;                // Windows 11 (TPM 2.0 + UEFI + Raptor Lake CPUID)

typedef struct VIMWindowsNTVersion {
    NSUInteger major;
    NSUInteger minor;
    NSUInteger build;
    NSUInteger revision; // Optional 4th dotted component (UBR/QFE), 0 when absent.
} VIMWindowsNTVersion;

typedef struct VIMWindowsCapabilities {
    VIMWindowsNTVersion version;
    BOOL is64Bit;
    BOOL hasInboxAHCI;              // build >= 5219 (Longhorn post-reset msahci / storahci)
    BOOL hasInboxE1000;             // build >= 5219 (Vista+ e1g60)
    BOOL hasInboxE1000e;            // build >= 8102 (Win8 DP+ e1i63)
    BOOL hasInboxXHCI;              // build >= 8102 (Win8 DP+ usbxhci.sys)
    BOOL hasInboxNVMe;              // build >= 9431 (Win8.1 Preview+ stornvme.sys)
    BOOL hasWDDM;                   // build >= 6000 (Vista+ WDDM 1.0/1.1/2.x/3.x)
    BOOL allowsQ35;                 // build >= 5219 (< 5219 acpi.sys BSODs 0xA5 on Q35)
    BOOL supportsQ35;               // build >= 8102 && is64Bit (default Q35)
    BOOL supportsOVMF64;            // build >= 8102 && is64Bit (UEFI GOP + OVMF x64)
    BOOL supportsHPET;              // build >= 5219 (< 5219 uses ACPI PM + LAPIC)
    BOOL supportsAVX;               // build >= 7601 (Win7 SP1+ XSAVE/AVX)
    BOOL requiresPrefetchW;         // build >= 8102 (Win8+ x64 PREFETCHW / CMPXCHG16B / LAHF)
    BOOL requiresLegacyModernHTTPS; // 6000 <= build <= 7601 (Vista/Win7 lack default TLS 1.2)
    BOOL supports200PercentHiDPI;   // build >= 9600 (Win8.1/10/11 native 200% / 192 DPI)
    BOOL hasVirtioFS;               // build >= 7601 (Win7 SP1+ KMDF 1.9 viofs.sys + WinFsp v2.2)
    BOOL requiresTPM2;              // build >= 21996 && is64Bit (Windows 11 virtual TPM 2.0 default)
    BOOL supportsTPM2;              // build >= 8102 && is64Bit (UEFI OVMF x64 Tcg2 + swtpm)
} VIMWindowsCapabilities;

/// Canonical Windows guest family identifiers, oldest first plus generic fallback.
/// Single source of truth consumed by VIMGuestFamilies.h and package validation.
static inline NSArray<NSString *> *VIMWindowsGuestIdentifiers(void) {
    return @[@"win2k", @"winxp", @"longhorn", @"vista", @"win7",
             @"win8", @"win81", @"win10", @"win11", @"win2022", @"windows"];
}

/// Strictly parses an unsigned ASCII decimal integer without accepting prefixes,
/// signs, trailing garbage (e.g. `"6.0.4074"`), or overflow.
static inline BOOL VIMWindowsParseUnsignedDecimal(NSString *text, NSUInteger maxValue, NSUInteger * _Nullable outValue) {
    if (!text.length || text.length > 9) return NO;
    NSUInteger acc = 0;
    for (NSUInteger i = 0; i < text.length; i++) {
        unichar ch = [text characterAtIndex:i];
        if (ch < '0' || ch > '9') return NO;
        acc = acc * 10 + (NSUInteger)(ch - '0');
        if (acc > maxValue) return NO;
    }
    if (outValue) *outValue = acc;
    return YES;
}

/// Returns YES if `value` is a genuine non-boolean NSNumber carrying an integer
/// in `[minValue, maxValue]`. Rejects `@YES`/`@NO` (`CFBoolean`).
static inline BOOL VIMWindowsExtractIntegerNumber(id _Nullable value,
                                              NSUInteger minValue,
                                              NSUInteger maxValue,
                                              NSUInteger * _Nullable outValue) {
    if (![value isKindOfClass:NSNumber.class]) return NO;
    if (CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID()) return NO;
    NSNumber *num = (NSNumber *)value;
    double d = num.doubleValue;
    long long ll = num.longLongValue;
    if (d != (double)ll || ll < (long long)minValue || (unsigned long long)ll > (unsigned long long)maxValue) {
        return NO;
    }
    if (outValue) *outValue = (NSUInteger)ll;
    return YES;
}

/// True if `version` is at or beyond the continuous NT build milestone `minBuild`.
/// Future major NT releases (`major >= 11`) satisfy all NT 5/6/10 milestones even
/// in the hypothetical event of a build-number reset.
static inline BOOL VIMWindowsVersionAtLeastBuild(VIMWindowsNTVersion version, NSUInteger minBuild) {
    return (version.major >= 11) || (version.build >= minBuild);
}

/// Infers `(major, minor)` from a standalone numeric Windows NT build number.
/// Preserves exact historical NT ranges (including 6.0 Longhorn, 6.4 Technical
/// Preview `9841..9888`, 10.0 TP `9926..10239`, Win11 `21996+`, and future builds).
static inline VIMWindowsNTVersion VIMWindowsNTVersionFromBuild(NSUInteger build, NSString * _Nullable guest) {
    VIMWindowsNTVersion v = {0, 0, build, 0};
    if (build < 1500) {
        v.major = 4; v.minor = 0;
    } else if (build < 2200) {
        v.major = 5; v.minor = 0;
    } else if (build <= 2600) {
        v.major = 5; v.minor = 1;
    } else if (build <= 3790) {
        if ([guest isEqual:@"longhorn"] && build >= 3683) {
            v.major = 6; v.minor = 0;
        } else {
            v.major = 5; v.minor = 2;
        }
    } else if (build <= 6003) {
        v.major = 6; v.minor = 0;
    } else if (build < 7850) {
        v.major = 6; v.minor = 1;
    } else if (build <= 9200) {
        v.major = 6; v.minor = 2;
    } else if (build <= 9600) {
        v.major = 6; v.minor = 3;
    } else if (build < 9900) {
        // 2014 Windows Technical Preview (6.4.9841..9888).
        v.major = 6; v.minor = 4;
    } else {
        // 2015 Win10 TP (10.0.9926+), Win10 (10240..19045), Win11 (21996+), and future builds.
        v.major = 10; v.minor = 0;
    }
    return v;
}

/// Extracts an explicitly configured canonical architecture (`@"x86"` or `@"x64"`),
/// or `nil` when `GuestArch` is omitted/unrecognized. Never overrides explicit x64.
static inline NSString * _Nullable VIMWindowsExplicitArch(NSDictionary * _Nullable config) {
    if ([config[@"WindowsFirmware"] isEqual:@"uefi32"] ||
        (!config[@"WindowsFirmware"] && [config[@"FirmwareSource"] isEqual:@"ovmf-ia32"])) return @"x86";
    id configured = config[@"GuestArch"] ?: config[@"WindowsImageArchitecture"];
    if (![configured isKindOfClass:NSString.class]) return nil;
    NSString *lower = [[(NSString *)configured stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString];
    if ([lower isEqual:@"x86"] || [lower isEqual:@"i386"] || [lower isEqual:@"i686"] || [lower isEqual:@"32"]) {
        return @"x86";
    }
    if ([lower isEqual:@"x64"] || [lower isEqual:@"amd64"] || [lower isEqual:@"x86_64"] || [lower isEqual:@"64"]) {
        return @"x64";
    }
    return nil;
}

/// Default NT version when neither `GuestVersion` nor `GuestBuild` is specified.
static inline VIMWindowsNTVersion VIMWindowsDefaultNTVersionForGuest(NSString * _Nullable guest,
                                                                 NSString * _Nullable explicitArch) {
    if ([guest isEqual:@"win2k"]) return (VIMWindowsNTVersion){5, 0, 2195, 0};
    if ([guest isEqual:@"winxp"]) {
        if ([explicitArch isEqual:@"x64"]) return (VIMWindowsNTVersion){5, 2, 3790, 0};
        return (VIMWindowsNTVersion){5, 1, 2600, 0};
    }
    if ([guest isEqual:@"longhorn"]) return (VIMWindowsNTVersion){6, 0, 4074, 0};
    if ([guest isEqual:@"vista"]) return (VIMWindowsNTVersion){6, 0, 6002, 0};
    if ([guest isEqual:@"win7"]) return (VIMWindowsNTVersion){6, 1, 7601, 0};
    if ([guest isEqual:@"win8"]) return (VIMWindowsNTVersion){6, 2, 9200, 0};
    if ([guest isEqual:@"win81"]) return (VIMWindowsNTVersion){6, 3, 9600, 0};
    if ([guest isEqual:@"win10"]) return (VIMWindowsNTVersion){10, 0, 19045, 0};
    if ([guest isEqual:@"win2022"]) return (VIMWindowsNTVersion){10, 0, 20348, 0};
    if ([guest isEqual:@"win11"]) return (VIMWindowsNTVersion){10, 0, 26100, 0};
    // Generic `@"windows"` fallback preserves proven Win7 baseline when unversioned.
    return (VIMWindowsNTVersion){6, 1, 7601, 0};
}

/// Completes a 2-part `(major, minor)` version whose `build == 0` with a sane default build.
static inline VIMWindowsNTVersion VIMWindowsCompleteMajorMinorVersion(NSUInteger major,
                                                                  NSUInteger minor,
                                                                  NSString * _Nullable guest) {
    if (major == 5 && minor == 0) return (VIMWindowsNTVersion){5, 0, 2195, 0};
    if (major == 5 && minor == 1) return (VIMWindowsNTVersion){5, 1, 2600, 0};
    if (major == 5 && minor == 2) return (VIMWindowsNTVersion){5, 2, 3790, 0};
    if (major == 6 && minor == 0) {
        return (VIMWindowsNTVersion){6, 0, [guest isEqual:@"longhorn"] ? 4074 : 6002, 0};
    }
    if (major == 6 && minor == 1) return (VIMWindowsNTVersion){6, 1, 7601, 0};
    if (major == 6 && minor == 2) return (VIMWindowsNTVersion){6, 2, 9200, 0};
    if (major == 6 && minor == 3) return (VIMWindowsNTVersion){6, 3, 9600, 0};
    if (major == 6 && minor == 4) return (VIMWindowsNTVersion){6, 4, 9841, 0};
    if (major == 10 && minor == 0) {
        return (VIMWindowsNTVersion){10, 0, [guest isEqual:@"win11"] ? 26100 : 19045, 0};
    }
    if (major >= 11) {
        return (VIMWindowsNTVersion){major, minor, 30000, 0};
    }
    return (VIMWindowsNTVersion){major, minor, 0, 0};
}

/// Strictly parses a Windows version string, numeric build, or common release alias.
/// Accepts:
///   - Dotted 3-part / 4-part NT versions: `"5.1.2600.5512"`, `"6.0.4074"`,
///     `"6.4.9841"`, `"10.0.9926"`, `"10.0.22621.3007"`, `"10.0.28000"`, `"11.0.32000"`
///   - Dotted 2-part NT versions (`"5.0"`, `"6.4"`, `"10.0"`) or marketing `"8.0"`/`"8.1"`
///   - Pure numeric builds (`"2195"`, `"4074"`, `"8102"`, `"9841"`, `"22631"`, `"30000"`)
///   - Common release aliases (`"1507"`..`"22h2"`, `"21h2"`..`"26h1"`, `"th1"`, `"rs5"`, etc.)
/// Sets `*outHasBuild = NO` only for 2-part NT versions (`"6.4"`, `"10.0"`) so callers
/// can combine `GuestVersion` + `GuestBuild`. Rejects garbage strings instead of
/// misparsing `"6.0.4074"` as `6`.
static inline BOOL VIMWindowsParseNTVersionString(NSString * _Nullable raw,
                                              NSString * _Nullable guest,
                                              NSString * _Nullable explicitArch,
                                              VIMWindowsNTVersion * _Nullable outVersion,
                                              BOOL * _Nullable outHasBuild) {
    if (![raw isKindOfClass:NSString.class]) return NO;
    NSString *trimmed = [[raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString];
    if (!trimmed.length || trimmed.length > 64) return NO;

    // Strip optional "nt" / "nt " prefix when immediately followed by a digit.
    NSString *numericCandidate = trimmed;
    if ([numericCandidate hasPrefix:@"nt"]) {
        NSString *rest = [[numericCandidate substringFromIndex:2] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (rest.length && [rest characterAtIndex:0] >= '0' && [rest characterAtIndex:0] <= '9') {
            numericCandidate = rest;
        }
    }

    // 1. Dotted version string (2, 3, or 4 decimal components).
    if ([numericCandidate rangeOfString:@"."].location != NSNotFound) {
        NSArray<NSString *> *parts = [numericCandidate componentsSeparatedByString:@"."];
        if (parts.count < 2 || parts.count > 4) return NO;
        NSUInteger nums[4] = {0, 0, 0, 0};
        NSUInteger limits[4] = {99, 99, 999999, 999999};
        for (NSUInteger i = 0; i < parts.count; i++) {
            if (!VIMWindowsParseUnsignedDecimal(parts[i], limits[i], &nums[i])) return NO;
        }
        if (parts.count == 2) {
            // Marketing 2-part aliases "8.0" / "8.1" (NT never had major 8).
            if (nums[0] == 8 && nums[1] == 0) {
                if (outVersion) *outVersion = (VIMWindowsNTVersion){6, 2, 9200, 0};
                if (outHasBuild) *outHasBuild = YES;
                return YES;
            }
            if (nums[0] == 8 && nums[1] == 1) {
                if (outVersion) *outVersion = (VIMWindowsNTVersion){6, 3, 9600, 0};
                if (outHasBuild) *outHasBuild = YES;
                return YES;
            }
            if (nums[0] < 3) return NO;
            VIMWindowsNTVersion completed = VIMWindowsCompleteMajorMinorVersion(nums[0], nums[1], guest);
            if (!completed.build) return NO;
            if (outVersion) *outVersion = (VIMWindowsNTVersion){nums[0], nums[1], 0, 0};
            if (outHasBuild) *outHasBuild = NO;
            return YES;
        }
        // 3-part M.m.B or 4-part M.m.B.R
        if (nums[0] < 3 || nums[2] == 0) return NO;
        if (outVersion) *outVersion = (VIMWindowsNTVersion){nums[0], nums[1], nums[2], parts.count == 4 ? nums[3] : 0};
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }

    // 2. Context-sensitive marketing aliases (e.g. Win10 vs Win11 21H2/22H2, SP levels).
    BOOL isWin11 = [guest isEqual:@"win11"];
    BOOL isWinXP = [guest isEqual:@"winxp"];
    BOOL isWin2k = [guest isEqual:@"win2k"];
    BOOL isXP64 = isWinXP && [explicitArch isEqual:@"x64"];
    if ([trimmed isEqual:@"21h2"]) {
        if (outVersion) *outVersion = (VIMWindowsNTVersion){10, 0, isWin11 ? 22000 : 19044, 0};
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }
    if ([trimmed isEqual:@"22h2"]) {
        if (outVersion) *outVersion = (VIMWindowsNTVersion){10, 0, isWin11 ? 22621 : 19045, 0};
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }
    if ([trimmed isEqual:@"rtm"]) {
        VIMWindowsNTVersion rtm = VIMWindowsDefaultNTVersionForGuest(guest, explicitArch);
        if ([guest isEqual:@"vista"]) rtm = (VIMWindowsNTVersion){6, 0, 6000, 0};
        else if ([guest isEqual:@"win7"]) rtm = (VIMWindowsNTVersion){6, 1, 7600, 0};
        else if ([guest isEqual:@"win10"]) rtm = (VIMWindowsNTVersion){10, 0, 10240, 0};
        else if ([guest isEqual:@"win11"]) rtm = (VIMWindowsNTVersion){10, 0, 22000, 0};
        if (outVersion) *outVersion = rtm;
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }
    if ([trimmed isEqual:@"sp1"]) {
        VIMWindowsNTVersion v = {6, 1, 7601, 0};
        if (isWinXP) v = isXP64 ? (VIMWindowsNTVersion){5, 2, 3790, 0} : (VIMWindowsNTVersion){5, 1, 2600, 0};
        else if ([guest isEqual:@"vista"]) v = (VIMWindowsNTVersion){6, 0, 6001, 0};
        if (outVersion) *outVersion = v;
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }
    if ([trimmed isEqual:@"sp2"]) {
        VIMWindowsNTVersion v = {6, 0, 6002, 0};
        if (isWinXP) v = isXP64 ? (VIMWindowsNTVersion){5, 2, 3790, 0} : (VIMWindowsNTVersion){5, 1, 2600, 0};
        if (outVersion) *outVersion = v;
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }

    // 3. Unambiguous release aliases (skip Win10 YYMM numeric aliases on win2k so
    //    literal NT 5.0 beta build numbers like 1803/1903/2004 parse numerically).
    NSDictionary<NSString *, NSNumber *> *aliases = @{
        @"win2k": @2195, @"2000": @2195,
        @"xp": @2600, @"winxp": @2600, @"sp3": @2600,
        @"xp64": @3790, @"xpx64": @3790, @"2003": @3790, @"srv2003": @3790,
        @"longhorn": @4074,
        @"vista": @6002,
        @"win7": @7601,
        @"win8": @9200,
        @"win81": @9600,
        @"th1": @10240,
        @"th2": @10586,
        @"rs1": @14393,
        @"rs2": @15063,
        @"rs3": @16299,
        @"rs4": @17134,
        @"rs5": @17763,
        @"19h1": @18362,
        @"19h2": @18363,
        @"20h1": @19041, @"vb": @19041,
        @"20h2": @19042,
        @"21h1": @19043,
        @"win10": @19045,
        @"co": @22000,
        @"ni": @22621,
        @"23h2": @22631,
        @"24h2": @26100, @"ge": @26100, @"win11": @26100,
        @"25h2": @26200,
        @"26h2": @26300,
        @"26h1": @28000,
    };
    NSNumber *aliasBuild = aliases[trimmed];
    if (!aliasBuild && !isWin2k) {
        NSDictionary<NSString *, NSNumber *> *win10YYMM = @{
            @"1507": @10240, @"1511": @10586, @"1607": @14393,
            @"1703": @15063, @"1709": @16299, @"1803": @17134,
            @"1809": @17763, @"1903": @18362, @"1909": @18363,
            @"2004": @19041,
        };
        aliasBuild = win10YYMM[trimmed];
    }
    if (aliasBuild) {
        NSUInteger b = aliasBuild.unsignedIntegerValue;
        NSString *aliasGuest = [trimmed isEqual:@"longhorn"] ? @"longhorn" : guest;
        VIMWindowsNTVersion v = VIMWindowsNTVersionFromBuild(b, aliasGuest);
        if (outVersion) *outVersion = v;
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }

    // 4. Standalone pure numeric build (e.g. "2195", "4074", "8102", "9841", "22631", "30000").
    NSUInteger parsedBuild = 0;
    if (VIMWindowsParseUnsignedDecimal(numericCandidate, 999999, &parsedBuild) && parsedBuild >= 1) {
        if (outVersion) *outVersion = VIMWindowsNTVersionFromBuild(parsedBuild, guest);
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }
    return NO;
}

/// Parses `raw` (either an `NSNumber` build or `NSString` version/build/alias).
static inline BOOL VIMWindowsParseNTVersionValue(id _Nullable raw,
                                             NSString * _Nullable guest,
                                             NSString * _Nullable explicitArch,
                                             VIMWindowsNTVersion * _Nullable outVersion,
                                             BOOL * _Nullable outHasBuild) {
    NSUInteger numBuild = 0;
    if (VIMWindowsExtractIntegerNumber(raw, 1, 999999, &numBuild)) {
        if (outVersion) *outVersion = VIMWindowsNTVersionFromBuild(numBuild, guest);
        if (outHasBuild) *outHasBuild = YES;
        return YES;
    }
    if ([raw isKindOfClass:NSString.class]) {
        return VIMWindowsParseNTVersionString((NSString *)raw, guest, explicitArch, outVersion, outHasBuild);
    }
    return NO;
}

/// Resolves the canonical `VIMWindowsNTVersion` from `GuestVersion`, `GuestBuild`,
/// and `guest` fallback. `GuestVersion` with an explicit build takes precedence;
/// a 2-part `GuestVersion` (`"6.4"`) merges with `GuestBuild` (`"9841"`).
static inline VIMWindowsNTVersion VIMWindowsResolveNTVersion(NSString * _Nullable guest,
                                                         NSDictionary * _Nullable config) {
    NSString *explicitArch = VIMWindowsExplicitArch(config);
    VIMWindowsNTVersion verFromVersion = {0, 0, 0, 0};
    BOOL hasVer = NO, verHasBuild = NO;
    if (config[@"GuestVersion"]) {
        hasVer = VIMWindowsParseNTVersionValue(config[@"GuestVersion"], guest, explicitArch, &verFromVersion, &verHasBuild);
        if (hasVer && verHasBuild && verFromVersion.build > 0) {
            return verFromVersion;
        }
    }

    VIMWindowsNTVersion verFromBuild = {0, 0, 0, 0};
    BOOL hasBuildVal = NO, buildHasBuild = NO;
    if (config[@"GuestBuild"]) {
        hasBuildVal = VIMWindowsParseNTVersionValue(config[@"GuestBuild"], guest, explicitArch, &verFromBuild, &buildHasBuild);
    }

    if (hasVer && !verHasBuild) {
        if (hasBuildVal && buildHasBuild && verFromBuild.build > 0) {
            verFromVersion.build = verFromBuild.build;
            verFromVersion.revision = verFromBuild.revision;
            return verFromVersion;
        }
        return VIMWindowsCompleteMajorMinorVersion(verFromVersion.major, verFromVersion.minor, guest);
    }
    if (hasBuildVal) {
        if (buildHasBuild && verFromBuild.build > 0) return verFromBuild;
        return VIMWindowsCompleteMajorMinorVersion(verFromBuild.major, verFromBuild.minor, guest);
    }
    return VIMWindowsDefaultNTVersionForGuest(guest, explicitArch);
}

/// Formats a `VIMWindowsNTVersion` as `"major.minor.build"` or `"major.minor.build.revision"`.
static inline NSString *VIMWindowsVersionString(VIMWindowsNTVersion version) {
    if (version.revision > 0) {
        return [NSString stringWithFormat:@"%lu.%lu.%lu.%lu",
            (unsigned long)version.major, (unsigned long)version.minor,
            (unsigned long)version.build, (unsigned long)version.revision];
    }
    return [NSString stringWithFormat:@"%lu.%lu.%lu",
        (unsigned long)version.major, (unsigned long)version.minor, (unsigned long)version.build];
}

/// Canonical Windows guest architecture (`@"x86"` or `@"x64"`).
/// Strictly honors explicit `GuestArch` (including `winxp` + `x64` for XP x64 /
/// Server 2003 `5.2.3790`). When omitted, defaults 32-bit-only families (`win2k`,
/// `winxp`, `longhorn`, and NT `5.0`/`5.1` builds) to `@"x86"` and Vista+ to `@"x64"`.
static inline NSString *VIMWindowsCanonicalArch(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    NSString *explicitArch = VIMWindowsExplicitArch(config);
    if (explicitArch) return explicitArch;
    if ([guest isEqual:@"win2k"] || [guest isEqual:@"winxp"] || [guest isEqual:@"longhorn"]) {
        return @"x86";
    }
    if (config[@"GuestVersion"] || config[@"GuestBuild"]) {
        VIMWindowsNTVersion v = VIMWindowsResolveNTVersion(guest, config);
        if (v.major < 5 || (v.major == 5 && v.minor <= 1)) {
            return @"x86";
        }
    }
    return @"x64";
}

/// Resolves the numeric Windows NT build number from `GuestVersion`, `GuestBuild`,
/// or `guest` fallback.
static inline NSUInteger VIMWindowsBuildNumber(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return VIMWindowsResolveNTVersion(guest, config).build;
}

/// Default canonical `GuestBuild` string for newly created packages.
static inline NSString *VIMWindowsDefaultBuildString(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return [NSString stringWithFormat:@"%lu", (unsigned long)VIMWindowsBuildNumber(guest, config)];
}

/// Default fallback OS `"major.minor"` string when the Guest Agent has not reported yet.
static inline NSString *VIMWindowsDefaultOSVersionStringForConfiguration(NSString * _Nullable guest,
                                                                     NSDictionary * _Nullable config) {
    if (!guest.length && !config.count) return @"";
    VIMWindowsNTVersion v = VIMWindowsResolveNTVersion(guest, config);
    return [NSString stringWithFormat:@"%lu.%lu", (unsigned long)v.major, (unsigned long)v.minor];
}

/// Backwards-compatible 1-arg wrapper for `VIMWindowsDefaultOSVersionStringForConfiguration`.
static inline NSString *VIMWindowsDefaultOSVersionString(NSString * _Nullable guest) {
    if (!guest.length) return @"";
    return VIMWindowsDefaultOSVersionStringForConfiguration(guest, nil);
}

/// Derives all Windows kernel / inbox-driver capabilities from continuous NT
/// `(major, minor, build)` + architecture thresholds.
static inline VIMWindowsCapabilities VIMWindowsCapabilitiesForVersion(VIMWindowsNTVersion version, BOOL is64Bit) {
    VIMWindowsCapabilities caps;
    caps.version = version;
    caps.is64Bit = is64Bit;
    caps.hasInboxAHCI = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildLonghornPostResetAHCI);
    caps.hasInboxE1000 = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildLonghornPostResetAHCI);
    caps.hasInboxE1000e = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin8DP);
    caps.hasInboxXHCI = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin8DP);
    caps.hasInboxNVMe = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin81PreviewNVMe);
    caps.hasWDDM = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildVistaRTM);
    caps.allowsQ35 = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildLonghornPostResetAHCI);
    caps.supportsQ35 = caps.hasInboxXHCI && is64Bit;
    caps.supportsOVMF64 = caps.hasInboxXHCI && is64Bit;
    caps.supportsHPET = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildLonghornPostResetAHCI);
    caps.supportsAVX = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin7SP1);
    caps.requiresPrefetchW = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin8DP);
    caps.requiresLegacyModernHTTPS = (version.major == 6 &&
                                      version.build >= VIMWindowsBuildVistaRTM &&
                                      version.build <= VIMWindowsBuildWin7SP1);
    caps.supports200PercentHiDPI = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin81HiDPI);
    caps.hasVirtioFS = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin7SP1);
    caps.requiresTPM2 = VIMWindowsVersionAtLeastBuild(version, VIMWindowsBuildWin11) && is64Bit;
    caps.supportsTPM2 = caps.supportsOVMF64;
    return caps;
}

/// Resolves continuous Windows capabilities from `(guest, config)`.
static inline VIMWindowsCapabilities VIMWindowsCapabilitiesForConfiguration(NSString * _Nullable guest,
                                                                        NSDictionary * _Nullable config) {
    VIMWindowsNTVersion version = VIMWindowsResolveNTVersion(guest, config);
    BOOL is64Bit = [VIMWindowsCanonicalArch(guest, config) isEqual:@"x64"];
    return VIMWindowsCapabilitiesForVersion(version, is64Bit);
}

/// Whether this Windows configuration ships inbox `usbxhci.sys` (`build >= 8102`)
/// and uses single-xHCI USB3.
static inline BOOL VIMWindowsUsesUSB3ForConfiguration(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return VIMWindowsCapabilitiesForConfiguration(guest, config).hasInboxXHCI;
}

/// Backwards-compatible 1-arg wrapper for `VIMWindowsUsesUSB3ForConfiguration`.
static inline BOOL VIMWindowsUsesUSB3(NSString * _Nullable guest) {
    return VIMWindowsUsesUSB3ForConfiguration(guest, nil);
}

/// ChimeraVM's explicit boot mode takes precedence over older package aliases.
/// Only choose OVMF automatically for guests with a supported x64 profile.
static inline NSString *VIMWindowsFirmwareSource(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    id mode = config[@"WindowsFirmware"];
    if ([mode isEqual:@"bios"]) return @"seabios";
    if ([mode isEqual:@"uefi32"]) return @"ovmf-ia32";
    if ([mode isEqual:@"uefi64"]) return @"ovmf-x64";
    id source = config[@"FirmwareSource"];
    if ([source isEqual:@"seabios"]) return @"seabios";
    if ([source isEqual:@"ovmf-ia32"]) return @"ovmf-ia32";
    if ([source isEqual:@"ovmf"] || [source isEqual:@"uefi"]) return @"ovmf-x64";
    return VIMWindowsCapabilitiesForConfiguration(guest, config).supportsOVMF64 ? @"ovmf-x64" : @"seabios";
}

static inline BOOL VIMWindowsUsesUEFI(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return ![VIMWindowsFirmwareSource(guest, config) isEqual:@"seabios"];
}

/// Chipset model (`@"pc"` or `@"q35"`).
/// Pre-5219 NT kernels (Win2k, XP x86/x64, Server 2003, Longhorn pre-reset) are
/// locked to `pc` because their `acpi.sys` BSODs with 0x000000A5 on Q35.
/// Builds `>= 8102` x64 default to `q35`; `>= 5219` honor explicit overrides.
static inline NSString *VIMWindowsChipset(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.allowsQ35 || [config[@"DiskBus"] isEqual:@"ide"]) {
        return @"pc";
    }
    id configured = config[@"MachineChipset"];
    if ([configured isKindOfClass:NSString.class] &&
        [@[@"pc", @"q35"] containsObject:configured]) {
        return (NSString *)configured;
    }
    return (caps.supportsQ35 || VIMWindowsUsesUEFI(guest, config)) ? @"q35" : @"pc";
}

/// Whether HPET should be enabled in `-machine <chipset>,hpet=<on|off>`.
/// Pre-5219 NT kernels run cleanest on ACPI PM Timer + LAPIC Timer (`hpet=off`).
static inline BOOL VIMWindowsHPETEnabled(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return VIMWindowsCapabilitiesForConfiguration(guest, config).supportsHPET;
}

/// Full `-machine` argument string for QEMU (e.g. `pc,hpet=off`, `q35,hpet=on`).
static inline NSString *VIMWindowsMachineArgument(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    if ([guest isEqual:@"winxp"]) return @"pc,hpet=off,max-ram-below-4g=3G";
    NSString *chipset = VIMWindowsChipset(guest, config);
    BOOL hpet = VIMWindowsHPETEnabled(guest, config);
    return [NSString stringWithFormat:@"%@,hpet=%@", chipset, hpet ? @"on" : @"off"];
}

/// Returns YES when UEFI (OVMF x64) should be enabled by default for the given
/// Windows profile & ISO capability (`build >= 8102 && x64 && hasUEFIBoot`).
/// Pass `hasUEFIBoot = YES` when no ISO has been inspected yet.
static inline BOOL VIMWindowsDefaultUEFIForProfile(NSString * _Nullable guest,
                                                   NSString * _Nullable arch,
                                                   NSUInteger build,
                                                   BOOL hasUEFIBoot) {
    if (!hasUEFIBoot) return NO;
    NSMutableDictionary *cfg = [NSMutableDictionary dictionary];
    if (arch.length) cfg[@"GuestArch"] = arch;
    if (build > 0) cfg[@"GuestBuild"] = [NSString stringWithFormat:@"%lu", (unsigned long)build];
    return VIMWindowsCapabilitiesForConfiguration(guest, cfg).supportsOVMF64;
}

/// Returns YES when virtual TPM 2.0 (`swtpm` + QEMU `tpm-crb`) should be attached.
/// Requires UEFI (OVMF x64 with `TPM2_ENABLE=TRUE`) and `supportsTPM2` (`build >= 8102 && x64`).
/// Honors an explicit boolean `TPMEnabled` setting when present; otherwise defaults to `caps.requiresTPM2`
/// (`YES` for Windows 11, `NO` for Windows 8/8.1/10 unless explicitly enabled).
static inline BOOL VIMWindowsTPMEnabled(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    if (![VIMWindowsFirmwareSource(guest, config) isEqual:@"ovmf-x64"]) {
        return NO;
    }
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.supportsTPM2) {
        return NO;
    }
    id configured = config[@"TPMEnabled"];
    if ([configured isKindOfClass:NSNumber.class]) {
        double v = [(NSNumber *)configured doubleValue];
        if (v == 0.0 || v == 1.0) {
            return v != 0.0;
        }
    }
    return caps.requiresTPM2;
}

/// Base `-cpu` model string (without Hyper-V enlightenments), derived continuously
/// from `(version, is64Bit)`.
/// - `!appleSilicon` (Intel HVF): `"host"`
/// - `build < 2600 && !is64Bit` (Win2k / early Whistler): `coreduo,+sse2,-nx,-monitor`
/// - `2600 <= build < 5219 && !is64Bit` (XP x86 / Longhorn pre-reset x86): `coreduo,+sse2,+nx,-monitor`
/// - `build < 7601` (XP x64 / Server 2003 / Longhorn post-reset / Vista / Win7 RTM 7600 without AVX): `Penryn,+sse4.2,+popcnt,+aes,+pclmulqdq`
/// - `7601 <= build < 8102` (Win7 SP1 / early Win8 M1-M3): `Haswell-noTSX` plus userland modern non-AVX-512 ISA flags
/// - `8102 <= build < 10240` (Win8 DP+ / Win8.1 / 6.4-10.0 TP): appends `+3dnowprefetch` plus userland modern non-AVX-512 ISA flags
/// - `10240 <= build < 21996` (Win10 RTM+): adds UMIP and architectural mitigation flags
/// - `build >= 21996` (Win11 / future): Raptor Lake CPUID identity (`model=183,stepping=1`) plus full modern non-AVX-512 ISA & mitigation flags
static inline NSString *VIMWindowsCPUModel(NSString * _Nullable guest,
                                       NSDictionary * _Nullable config,
                                       BOOL appleSilicon) {
    if (!appleSilicon) return @"host";
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.allowsQ35 && !caps.is64Bit) {
        if (!VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildXPRTM)) {
            return @"coreduo,vendor=GenuineIntel,+sse2,-nx,-monitor";
        }
        return @"coreduo,vendor=GenuineIntel,+sse2,+nx,-monitor";
    }
    if (!caps.supportsAVX) {
        return @"Penryn,vendor=GenuineIntel,+sse4.2,+popcnt,+aes,+pclmulqdq";
    }
    BOOL noAVX = [NSProcessInfo.processInfo.environment[@"VIM_WIN_NO_AVX"] isEqual:@"1"];
    // Userland-only modern non-AVX-512 ISA extensions supported by both HVDBT
    // and QEMU TCG across Windows 7 SP1 through Windows 11.
    NSString *const modernUserlandFeatures =
        @"+adx,+rdseed,+sha-ni,+clflushopt,+clwb,+vaes,+vpclmulqdq,"
         "+rdpid,+serialize,+wbnoinvd,+fzrm,+xgetbv1,+avx-vnni,+gfni";
    if (!caps.requiresPrefetchW) {
        if (noAVX) return @"max,-avx,-xsave";
        return [@"Haswell-noTSX,stepping=4,vendor=GenuineIntel,+pcid,-tsc-deadline,-invpcid,"
                stringByAppendingString:modernUserlandFeatures];
    }
    // Windows 8 DP+ / 8.1 / 6.4 TP / 10 / 11 x64 require PREFETCHW (+3dnowprefetch)
    // in CPUID 0x80000001:ECX[8]; QEMU's Haswell-noTSX omits it (BSOD 0x0000005D).
    if (noAVX) return @"max,-avx,-xsave,+3dnowprefetch";
    if (VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin10RTM)) {
        // Windows 10/11 additionally expose UMIP and architectural speculation
        // mitigation flags.
        NSString *const modernKernelFeatures =
            @"+umip,+arch-capabilities,+spec-ctrl,"
             "+rdctl-no,+ibrs-all,+mds-no,+ssb-no,+skip-l1dfl-vmentry,"
             "+pschange-mc-no,+taa-no,+sbdr-ssdp-no,+fbsdp-no,+psdp-no,"
             "+bhi-no,+pbrsb-no,+gds-no,+rfds-no";
        NSString *const modernFeatures =
            [NSString stringWithFormat:@"%@,%@", modernUserlandFeatures, modernKernelFeatures];
        if (VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin11)) {
            return [@"Haswell-noTSX,model=183,stepping=1,model-id=Intel Core Processor (Raptor Lake),vendor=GenuineIntel,+3dnowprefetch,+pcid,-tsc-deadline,-invpcid,"
                    stringByAppendingString:modernFeatures];
        }
        return [@"Haswell-noTSX,stepping=4,vendor=GenuineIntel,+3dnowprefetch,+pcid,-tsc-deadline,-invpcid,"
                stringByAppendingString:modernFeatures];
    }
    return [@"Haswell-noTSX,stepping=4,vendor=GenuineIntel,+3dnowprefetch,+pcid,-tsc-deadline,-invpcid,"
            stringByAppendingString:modernUserlandFeatures];
}

/// Comma-prefixed Hyper-V enlightenment flags to append to `-cpu`, or `@""`.
/// Continuous build ladder:
/// - `< 6000` (Win2k / XP / Server 2003 / Longhorn Beta): `@""`
/// - `6000..7599` (Vista / Win7 pre-RTM): safe 5 flags
/// - `7600..8099` (Win7 RTM/SP1 / early Win8 M1-M3): proven Win7 6 flags
/// - `8100..17762` (Win8 DP -> Win10 1803, incl. 6.4.9841 & 10.0.9926): + runtime/synic/stimer
/// - `>= 17763` (Win10 1809+ / Win11 / future): + stimer_direct/tlbflush_ext
static inline NSString *VIMWindowsHyperVFlags(NSString * _Nullable guest,
                                          NSDictionary * _Nullable config,
                                          BOOL appleSilicon,
                                          BOOL emulation) {
    if (!appleSilicon || emulation) return @"";
    if ([NSProcessInfo.processInfo.environment[@"VIM_NO_HYPERV"] isEqual:@"1"]) return @"";
    VIMWindowsNTVersion v = VIMWindowsResolveNTVersion(guest, config);
    if (!VIMWindowsVersionAtLeastBuild(v, VIMWindowsBuildVistaRTM)) {
        return @"";
    }
    if (!VIMWindowsVersionAtLeastBuild(v, VIMWindowsBuildWin7RTM)) {
        return @",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex";
    }
    if (!VIMWindowsVersionAtLeastBuild(v, VIMWindowsBuildWin8HV)) {
        return @",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_tlbflush,hv_frequencies";
    }
    if (!VIMWindowsVersionAtLeastBuild(v, VIMWindowsBuildWin10RS5HV)) {
        return @",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_tlbflush,hv_frequencies";
    }
    return @",hv_relaxed,hv_time,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_stimer_direct,hv_tlbflush,hv_tlbflush_ext,hv_frequencies";
}

/// Full `-cpu` argument string (base model + build-tiered Hyper-V flags).
static inline NSString *VIMWindowsCPUArgument(NSString * _Nullable guest,
                                          NSDictionary * _Nullable config,
                                          BOOL appleSilicon,
                                          BOOL emulation) {
    NSString *base = VIMWindowsCPUModel(guest, config, appleSilicon);
    NSString *hv = VIMWindowsHyperVFlags(guest, config, appleSilicon, emulation);
    return hv.length ? [base stringByAppendingString:hv] : base;
}

/// System disk storage bus. Keep VirtIO Block and VirtIO SCSI distinct.
/// Defaults: `ide` for `build < 5219` (no inbox AHCI); `nvme` for Windows 10/11+
/// x64 on Q35 (`build >= 10240`, native PCIe + inbox `stornvme.sys`); `ahci`
/// otherwise (Vista/Win7/8/8.1, pre-10240 previews, and 32-bit `pc` guests).
/// Existing VMs persist `StorageBus` in `Machine.plist` and keep their configured
/// controller. Because Q35 has only ICH9 AHCI (no PIIX3 IDE controller), an
/// explicit `"ide"` selection paired with `q35` normalizes truthfully to `"ahci"`.
static inline NSString *VIMWindowsStorageBus(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    NSString *chipset = VIMWindowsChipset(guest, config);
    id configured = config[@"DiskBus"] ?: config[@"StorageBus"];
    if ([configured isEqual:@"virtio"] || [configured isEqual:@"virtio-blk"]) return @"virtio-blk";
    if ([configured isKindOfClass:NSString.class] &&
        [@[@"ide", @"ahci", @"nvme", @"virtio-scsi"] containsObject:configured]) {
        NSString *bus = (NSString *)configured;
        if ([chipset isEqual:@"q35"] && [bus isEqual:@"ide"]) {
            return @"ahci";
        }
        return bus;
    }
    if ([chipset isEqual:@"q35"] && [VIMWindowsFirmwareSource(guest, config) isEqual:@"ovmf-x64"] &&
        VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin10RTM)) {
        return @"nvme";
    }
    return caps.hasInboxAHCI ? @"ahci" : @"ide";
}

/// Network adapter device model (honors valid `Machine.plist` `NetworkAdapter`
/// override; otherwise derives continuously: `< 5219` -> `rtl8139`,
/// `5219..8101` -> `e1000`, `>= 8102` -> `e1000e`).
static inline NSString *VIMWindowsNetworkAdapter(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    id configured = config[@"NetworkAdapter"];
    if ([configured isKindOfClass:NSString.class] &&
        [@[@"rtl8139", @"e1000", @"e1000e", @"e1000-82545em", @"virtio-net-pci"] containsObject:configured]) {
        return (NSString *)configured;
    }
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (caps.hasInboxE1000e) return @"e1000e";
    if (caps.hasInboxE1000) return @"e1000";
    return @"rtl8139";
}

/// Audio controller device (`@"ac97"`, `@"es1370"`, `@"usb-audio"`,
/// `@"intel-hda"`, or `@"ich9-intel-hda"`).
/// Continuous defaults: `< 5219` -> `ac97`; `5219..6499` -> `usb-audio`;
/// `>= 6500` -> `q35 ? ich9-intel-hda : intel-hda`.
static inline NSString *VIMWindowsAudioDevice(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    id configured = config[@"AudioDevice"];
    if ([configured isKindOfClass:NSString.class] &&
        [@[@"ac97", @"es1370", @"usb-audio", @"intel-hda", @"ich9-intel-hda"] containsObject:configured]) {
        return (NSString *)configured;
    }
    VIMWindowsNTVersion v = VIMWindowsResolveNTVersion(guest, config);
    if (!VIMWindowsVersionAtLeastBuild(v, VIMWindowsBuildLonghornPostResetAHCI)) {
        return @"ac97";
    }
    if (!VIMWindowsVersionAtLeastBuild(v, VIMWindowsBuildWin7HDA)) {
        return @"usb-audio";
    }
    return [VIMWindowsChipset(guest, config) isEqual:@"q35"] ? @"ich9-intel-hda" : @"intel-hda";
}

/// Requested Windows GPU mode (`@"neptune"`, `@"vga"`, or `@"vmware-svga"`).
/// Normalizes `"virtio-vga-gl"` to `"neptune"`. Honors `VIM_WINDOWS_GPU` env override.
/// Preserve VMware SVGA for existing ChimeraVM machines without an explicit selection.
static inline NSString *VIMWindowsGPUModel(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    (void)guest;
    NSString *envPref = NSProcessInfo.processInfo.environment[@"VIM_WINDOWS_GPU"];
    id raw = envPref.length ? envPref : config[@"WindowsGPU"];
    if ([raw isKindOfClass:NSString.class]) {
        NSString *pref = (NSString *)raw;
        if ([pref isEqual:@"vga"]) return @"vga";
        if ([pref isEqual:@"vmware-svga"] || [pref isEqual:@"svga"] || [pref isEqual:@"qxl"]) return @"vmware-svga";
        if ([@[@"neptune", @"virtio-vga-gl", @"virtio-gpu", @"virtio-gpu-gl", @"virtio-vga"] containsObject:pref]) return @"neptune";
    }
    return @"vmware-svga";
}

/// Requested Windows shared folder backend (`@"auto"`, `@"virtiofs"`, or `@"webdav"`).
static inline NSString *VIMWindowsSharedFolderBackend(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    (void)guest;
    id raw = config[@"SharedFolderBackend"];
    if ([raw isKindOfClass:NSString.class]) {
        NSString *val = (NSString *)raw;
        if ([val isEqual:@"auto"] || [val isEqual:@"virtiofs"] || [val isEqual:@"webdav"]) {
            return val;
        }
    }
    return @"auto";
}

/// Whether QEMU should attach the always-on in-process `virtio-fs-pci` device.
/// Tightened to `build >= 7601` (Win7 SP1+) because Win7 RTM (7600) cannot
/// install KB4474419 (SHA-2) required by WinFsp.
static inline BOOL VIMWindowsShouldAttachVirtioFS(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    if ([NSProcessInfo.processInfo.environment[@"VIM_DISABLE_VIRTIOFS"] isEqual:@"1"]) {
        return NO;
    }
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.hasVirtioFS) {
        return NO;
    }
    return ![VIMWindowsSharedFolderBackend(guest, config) isEqual:@"webdav"];
}

/// Returns the host Mac's physical memory in MiB (`physicalMemory / 1 MiB`).
static inline NSUInteger VIMWindowsHostPhysicalMemoryMiB(void) {
    unsigned long long bytes = NSProcessInfo.processInfo.physicalMemory;
    return (NSUInteger)(bytes / (1024ULL * 1024ULL));
}

/// Maximum selectable/effective Windows Neptune VRAM (MiB) for the given guest
/// configuration and host physical memory:
/// - All 32-bit x86 guests are strictly locked to 2048 MiB (`hostmem=2G`) because
///   32-bit `viogpu3d.sys` cannot address >= 4 GiB BAR4 (`0xFFFFFFFF` unaligned trap).
/// - Windows Vista and earlier (`build < 7000`) are capped at 2048 MiB because
///   Vista WDDM 1.0 `WinSAT.exe` fails/wraps on `4096 MiB` (`0x1_0000_0000`),
///   permanently disabling Aero Glass.
/// - 64-bit Windows 7+ guests on <= 8 GiB Macs (`hostMemoryMiB <= 8192`) cap at 4096 MiB
///   (never offer or allocate 8 GiB VRAM on an 8 GiB Mac).
/// - 64-bit Windows 7+ guests on > 8 GiB Macs (`hostMemoryMiB > 8192`) cap at 8192 MiB.
static inline NSUInteger VIMWindowsMaxVRAMMiBForHostMemory(NSString * _Nullable guest,
                                                           NSDictionary * _Nullable config,
                                                           NSUInteger hostMemoryMiB) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.is64Bit || !VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin7HighVRAM)) {
        return 2048;
    }
    return (hostMemoryMiB <= 8192) ? 4096 : 8192;
}

/// Default Windows Neptune VRAM (MiB) derived from guest architecture, build,
/// and host physical memory (independent of guest RAM):
/// - All 32-bit x86 guests and Windows Vista / earlier (`build < 7000`) default to 2048 MiB.
/// - 64-bit Windows 7+ guests on <= 8 GiB Macs (`hostMemoryMiB <= 8192`) default to 2048 MiB.
/// - 64-bit Windows 7+ guests on > 8 GiB Macs (`hostMemoryMiB > 8192`) default to 4096 MiB.
static inline NSUInteger VIMWindowsDefaultVRAMMiBForHostMemory(NSString * _Nullable guest,
                                                               NSDictionary * _Nullable config,
                                                               NSUInteger hostMemoryMiB) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.is64Bit || !VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin7HighVRAM)) {
        return 2048;
    }
    // An older BIOS package without a known architecture can have a 32-bit driver.
    if (config && !VIMWindowsExplicitArch(config) && ![guest isEqual:@"win11"] &&
        (!config[@"WindowsFirmware"] || [config[@"WindowsFirmware"] isEqual:@"bios"])) return 2048;
    return (hostMemoryMiB <= 8192) ? 2048 : 4096;
}

/// Effective Windows Neptune VRAM (MiB) for a given host physical memory: `2048`,
/// `4096`, or `8192`.
/// - Always enforces 2048 MiB ceiling on 32-bit x86 guests regardless of config/env.
/// - Explicit `VIM_WINDOWS_VRAM_MIB` developer env override (`2048`/`4096`/`8192`)
///   is honored on 64-bit guests up to the host and guest VRAM limit.
/// - Configured `WindowsVRAMMiB` is clamped to `VIMWindowsMaxVRAMMiBForHostMemory`.
/// - When `WindowsVRAMMiB` is unset/invalid, defaults to
///   `VIMWindowsDefaultVRAMMiBForHostMemory` (independent of guest `MemoryMiB`).
static inline __attribute__((overloadable)) NSUInteger VIMWindowsEffectiveVRAMMiBForHostMemory(
    NSString * _Nullable guest, NSDictionary * _Nullable config, NSUInteger hostMemoryMiB,
    NSDictionary<NSString *,NSString *> * _Nullable environment) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.is64Bit) {
        return 2048;
    }
    NSUInteger maxVRAM = VIMWindowsMaxVRAMMiBForHostMemory(guest, config, hostMemoryMiB);
    NSString *envPref = environment[@"VIM_WINDOWS_VRAM_MIB"];
    if (envPref.length) {
        NSUInteger parsed = 0;
        if (VIMWindowsParseUnsignedDecimal(envPref, 8192, &parsed) &&
            (parsed == 2048 || parsed == 4096 || parsed == 8192)) {
            return MIN(parsed, maxVRAM);
        }
    }
    NSUInteger configured = 0;
    if (VIMWindowsExtractIntegerNumber(config[@"WindowsVRAMMiB"], 2048, 8192, &configured) &&
        (configured == 2048 || configured == 4096 || configured == 8192)) {
        return MIN(configured, maxVRAM);
    }
    return MIN(VIMWindowsDefaultVRAMMiBForHostMemory(guest, config, hostMemoryMiB), maxVRAM);
}

/// Profile callers use the process environment. Session launch and Settings
/// supply an explicit environment to resolve overrides consistently.
static inline __attribute__((overloadable)) NSUInteger VIMWindowsEffectiveVRAMMiBForHostMemory(
    NSString * _Nullable guest, NSDictionary * _Nullable config, NSUInteger hostMemoryMiB) {
    return VIMWindowsEffectiveVRAMMiBForHostMemory(guest, config, hostMemoryMiB, NSProcessInfo.processInfo.environment);
}

/// Effective Windows Neptune VRAM (MiB) on the current host Mac.
static inline NSUInteger VIMWindowsEffectiveVRAMMiB(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return VIMWindowsEffectiveVRAMMiBForHostMemory(guest, config, VIMWindowsHostPhysicalMemoryMiB());
}

/// Returns QEMU `hostmem=` token (`@"2G"`, `@"4G"`, or `@"8G"`).
static inline NSString *VIMWindowsHostMemArgument(NSUInteger vramMiB) {
    NSUInteger gib = (vramMiB == 8192) ? 8 : ((vramMiB == 4096) ? 4 : 2);
    return [NSString stringWithFormat:@"%luG", (unsigned long)gib];
}

/// Computes the i440FX (`pc`) 64-bit PCI hole size in GiB (`next_pow2(hostmem) * 2`,
/// minimum `4G`): `2G -> 4G`, `4G -> 8G`, `8G -> 16G`.
static inline NSUInteger VIMWindowsPCIPciHole64GiBForVRAMMiB(NSUInteger vramMiB) {
    NSUInteger gib = (vramMiB + 1023) / 1024;
    if (gib < 2) gib = 2;
    NSUInteger p = 1;
    while (p < gib) p <<= 1;
    NSUInteger hole = p << 1;
    return MAX((NSUInteger)4, hole);
}

/// Additional QEMU `-global` arguments paired with the active Windows chipset,
/// display device, and Neptune VRAM size:
/// - `pc` (i440FX) + active Neptune: dynamically sizes `i440FX-pcihost.pci-hole64-size`
///   to `4G` (2G VRAM), `8G` (4G VRAM), or `16G` (8G VRAM) so BAR4 + BAR2/virtio-fs
///   have clean 64-bit ACPI `_CRS` headroom (Q35 defaults to 32 GiB).
/// - Standard VGA (`-vga std`, non-Neptune and non-`vmware-svga`): sets
///   `VGA.vgamem_mb=32` so Bochs VBE XDDM (`vagvbe.sys`) has 32 MiB VRAM headroom.
static inline NSArray<NSString *> *VIMWindowsDisplayGlobalArgumentsForVRAM(NSString *chipset,
                                                                       NSString *requestedGPU,
                                                                       BOOL neptuneActive,
                                                                       NSUInteger vramMiB) {
    if (neptuneActive) {
        if ([chipset isEqual:@"pc"]) {
            NSUInteger holeGiB = VIMWindowsPCIPciHole64GiBForVRAMMiB(vramMiB);
            return @[@"-global", [NSString stringWithFormat:@"i440FX-pcihost.pci-hole64-size=%luG", (unsigned long)holeGiB]];
        }
        return @[];
    }
    if (![requestedGPU isEqual:@"vmware-svga"]) {
        return @[@"-global", @"VGA.vgamem_mb=32"];
    }
    return @[];
}

static inline NSArray<NSString *> *VIMWindowsDisplayGlobalArguments(NSString *chipset,
                                                                NSString *requestedGPU,
                                                                BOOL neptuneActive) {
    return VIMWindowsDisplayGlobalArgumentsForVRAM(chipset, requestedGPU, neptuneActive, 2048);
}

/// Quotes a single Windows command-line argument according to Microsoft
/// `CommandLineToArgvW` / CRT argv parsing rules.
static inline NSString *VIMWindowsQuoteCommandLineArgument(NSString *argument) {
    if (!argument.length) {
        return @"\"\"";
    }
    static NSCharacterSet *needsQuoteSet = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        needsQuoteSet = [NSCharacterSet characterSetWithCharactersInString:@" \t\n\v\""];
    });
    if ([argument rangeOfCharacterFromSet:needsQuoteSet].location == NSNotFound) {
        return argument;
    }
    NSMutableString *out = [NSMutableString stringWithCapacity:argument.length + 4];
    [out appendString:@"\""];
    NSUInteger backslashes = 0;
    for (NSUInteger i = 0; i < argument.length; i++) {
        unichar ch = [argument characterAtIndex:i];
        if (ch == '\\') {
            backslashes++;
        } else if (ch == '"') {
            for (NSUInteger b = 0; b < backslashes * 2 + 1; b++) [out appendString:@"\\"];
            [out appendString:@"\""];
            backslashes = 0;
        } else {
            for (NSUInteger b = 0; b < backslashes; b++) [out appendString:@"\\"];
            backslashes = 0;
            [out appendFormat:@"%C", ch];
        }
    }
    for (NSUInteger b = 0; b < backslashes * 2; b++) [out appendString:@"\\"];
    [out appendString:@"\""];
    return out;
}

/// Joins an executable path and argument array into a Windows `CreateProcessW`
/// command line string using `VIMWindowsQuoteCommandLineArgument`.
static inline NSString *VIMWindowsJoinCommandLine(NSString *executable, NSArray<NSString *> * _Nullable arguments) {
    NSMutableArray<NSString *> *parts = [NSMutableArray arrayWithCapacity:1 + arguments.count];
    [parts addObject:VIMWindowsQuoteCommandLineArgument(executable ?: @"")];
    for (NSString *arg in arguments) {
        [parts addObject:VIMWindowsQuoteCommandLineArgument(arg)];
    }
    return [parts componentsJoinedByString:@" "];
}

/// Default recommended RAM (MiB) derived from `(build, is64Bit)` (isomorphic to vag-vm-create.py):
/// - ChimeraVM XP: 3072 MiB, other `build < 5219 && !is64Bit`: 2048 MiB
/// - `!is64Bit` (Longhorn post-reset / Vista–Win10 x86): 3072 MiB
/// - `is64Bit && build >= 17763` (Win10 1809+ / 22H2 / Win11 x64): 8192 MiB
/// - `is64Bit` (XP x64 / Vista–Win10 1803 x64): 4096 MiB
static inline NSUInteger VIMWindowsDefaultMemoryMiB(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    if ([guest isEqual:@"winxp"]) return 3072;
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.is64Bit) {
        return caps.allowsQ35 ? VIMWindowsModern32DefaultMemoryMiB : VIMWindowsLegacy32DefaultMemoryMiB;
    }
    if (VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin10RS5HV)) {
        return VIMWindowsModernHeavy64DefaultMemoryMiB;
    }
    return VIMWindows64BitDefaultMemoryMiB;
}

/// Default recommended vCPU count derived from `(build, is64Bit)` (isomorphic to vag-vm-create.py):
/// - `build < 5219 && !is64Bit`: 2 cores (installs MP HAL `halmacpi.dll` cleanly)
/// - `is64Bit && build >= 17763`: 6 cores (Win10 1809+ / 22H2 / Win11)
/// - otherwise: 4 cores
static inline NSUInteger VIMWindowsDefaultCPUCount(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    if ([guest isEqual:@"winxp"]) return 2;
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.is64Bit && !caps.allowsQ35) return 2;
    if (caps.is64Bit && VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin10RS5HV)) return 6;
    return 4;
}

/// Default recommended virtual disk size (GiB) derived from `(build, is64Bit)`:
/// - `build < 5219 && !is64Bit`: 32 GiB
/// - `is64Bit && build >= 17763`: 80 GiB
/// - otherwise: 64 GiB
static inline NSUInteger VIMWindowsDefaultDiskGiB(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.is64Bit && !caps.allowsQ35) return 32;
    if (caps.is64Bit && VIMWindowsVersionAtLeastBuild(caps.version, VIMWindowsBuildWin10RS5HV)) return 80;
    return 64;
}

/// Maximum Retina pixel/DPI scale cleanly supported by a Windows configuration:
/// - Pre-WDDM (`build < 6000`: Win2k / XP / Longhorn pre-reset): 1.0x (96 DPI)
/// - WDDM 1.0–1.2 (`6000..9599`: Vista / Win7 / Win8.0): 1.5x (144 DPI / 150%)
/// - WDDM 1.3+ HiDPI (`build >= 9600`: Win8.1 / Win10 / Win11+): 2.0x (192 DPI / 200%)
static inline double VIMWindowsMaxRetinaScaleForConfiguration(NSString * _Nullable guest,
                                                          NSDictionary * _Nullable config) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.hasWDDM) return 1.0;
    if (!caps.supports200PercentHiDPI) return 1.5;
    return 2.0;
}

/// Out-of-the-box default `RetinaEnabled` for new Windows VMs (and absent keys):
/// - `build >= 9600` (Win8.1 / Win10 / Win11+): YES (200% native Retina)
/// - `< 9600` (XP / Vista / Win7 / Win8.0): NO (1x scaled + crisp nearest)
static inline BOOL VIMWindowsDefaultRetinaEnabled(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return VIMWindowsCapabilitiesForConfiguration(guest, config).supports200PercentHiDPI;
}

/// Out-of-the-box default `AutoDisplayScalingEnabled` for new Windows VMs:
/// matches `VIMWindowsDefaultRetinaEnabled` (`YES` on Win8.1+, `NO` on older eras).
static inline BOOL VIMWindowsDefaultAutoDisplayScalingEnabled(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return VIMWindowsDefaultRetinaEnabled(guest, config);
}

/// Out-of-the-box default `DisplayRefreshRate` for Windows guests:
/// - `< 8102` (XP / Vista / Win7): `"60"` (matches VBE 60 Hz & Win7 DWM pacing)
/// - `>= 8102` (Win8.0 / Win8.1 / Win10 / Win11+): `"auto"` (tracks host ProMotion)
static inline NSString *VIMWindowsDefaultDisplayRefreshRate(NSString * _Nullable guest, NSDictionary * _Nullable config) {
    return VIMWindowsCapabilitiesForConfiguration(guest, config).hasInboxXHCI ? @"auto" : @"60";
}

/// Prefer MetalFX, falling back to nearest for integer scaling and linear
/// for high-density desktops with fractional scale factors.
static inline NSString *VIMWindowsAutomaticScalingFilter(NSString * _Nullable guest,
                                                     NSDictionary * _Nullable config,
                                                     BOOL retinaEnabled,
                                                     BOOL supportsMetalFX) {
    if (supportsMetalFX) return @"metalfx";
    if (!retinaEnabled) return @"nearest";
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    if (!caps.hasWDDM) return @"nearest";
    return @"linear";
}

/// Effective RAM (MiB) for a Windows boot, enforcing minimum 1024 MiB, backend
/// ceiling, and the 32-bit `-machine pc` `< 3584 MiB` guard (clamping `>= 3584`
/// down to `3520 MiB` to avoid `pc_piix.c:163` gigabyte_align dropping lowmem
/// to 3072 MiB).
static inline NSUInteger VIMWindowsEffectiveMemoryMiB(NSString * _Nullable guest,
                                                  NSDictionary * _Nullable config,
                                                  NSUInteger requestedMiB,
                                                  NSUInteger maxMiB) {
    NSUInteger fallback = VIMWindowsDefaultMemoryMiB(guest, config);
    // XP uses its own low-memory split and can run with as little as 512 MiB.
    if ([guest isEqual:@"winxp"]) {
        return MIN(MIN(maxMiB, VIMXPMaximumMemoryMiB), MAX((NSUInteger)512, requestedMiB ?: fallback));
    }
    NSUInteger floorMiB = MIN((NSUInteger)1024, maxMiB);
    NSUInteger effective = MAX(floorMiB, MIN(requestedMiB ?: fallback, maxMiB));
    NSString *arch = VIMWindowsCanonicalArch(guest, config);
    NSString *chipset = VIMWindowsChipset(guest, config);
    if ([arch isEqual:@"x86"] && [chipset isEqual:@"pc"] && effective >= VIMWindows32BitPCRAMThresholdMiB) {
        effective = MIN(VIMWindows32BitPCRAMAlignedCapMiB, maxMiB);
    }
    return effective;
}

/// Boot-priority pair `(systemDiskBootIndex, cdromBootIndex)` for Windows guests.
/// - SeaBIOS (`seabios`): CD-ROM first (`1`), system disk second (`2`). Windows'
///   legacy El Torito bootloader (`etfsboot.com`) skips the prompt on a blank
///   disk and times out into the MBR once Windows is installed.
/// - OVMF UEFI (x64 and IA32): System disk first (`1`), CD-ROM second (`2`).
///   EDK2's `QemuBootOrderLib` rewrites `BootOrder` from QEMU's `fw_cfg`
///   `bootorder` on every boot; placing `cdrom-device` at `bootindex=1` puts
///   the optical drive ahead of `Windows Boot Manager` in `OVMF_VARS.fd` and
///   causes an infinite WinPE reinstall loop after Express Install Phase 1.
///   With `system-disk` at `bootindex=1`, OVMF skips an empty disk immediately
///   on first boot and falls through to `cdrom-device` (`bootindex=2`), then
///   boots GPT `Windows Boot Manager` directly after Phase 1 writes the ESP.
static inline NSUInteger VIMWindowsSystemDiskBootIndex(NSString * _Nullable firmwareSource) {
    return [@[@"ovmf-x64", @"ovmf-ia32", @"ovmf", @"uefi"] containsObject:firmwareSource ?: @""] ? 1 : 2;
}

static inline NSUInteger VIMWindowsCDROMBootIndex(NSString * _Nullable firmwareSource) {
    return VIMWindowsSystemDiskBootIndex(firmwareSource) == 1 ? 2 : 1;
}

/// QEMU controller + disk `-device` arguments for the primary Windows system drive.
/// On Q35, uses the built-in ICH9 AHCI controller (`ide.0,unit=0`) and NEVER adds
/// a duplicate `-device ahci,id=ahci0`. Q35 has no PIIX3 IDE controller, so an
/// `"ide"` request on Q35 routes identically through ICH9 AHCI.
/// For NVMe, attaches `drive=` and `bootindex=` directly on the single `nvme`
/// PCI device (matching macOS Big Sur NVMe) rather than a standalone `nvme-ns`:
/// QEMU emits a full PCI OpenFirmware boot path (`/pci@i0cf8/pci.../namespace@1,0`)
/// only on the PCI `nvme` device, allowing OVMF `QemuBootOrderLib` and SeaBIOS
/// to honor `bootindex`.
static inline NSArray<NSString *> *VIMWindowsSystemDiskDeviceArgumentsWithBootIndex(NSString *chipset,
                                                                                NSString *storageBus,
                                                                                NSString *driveID,
                                                                                NSUInteger bootIndex) {
    NSUInteger effectiveBootIndex = bootIndex ?: 2;
    BOOL isQ35 = [chipset isEqual:@"q35"];
    if ([storageBus isEqual:@"ide"] && !isQ35) {
        return @[
            @"-device",
            [NSString stringWithFormat:@"ide-hd,id=system-disk,bus=ide.0,unit=0,drive=%@,bootindex=%lu",
             driveID, (unsigned long)effectiveBootIndex],
        ];
    }
    if ([storageBus isEqual:@"nvme"]) {
        return @[
            @"-device",
            [NSString stringWithFormat:@"nvme,id=system-disk,drive=%@,serial=VAG00001,bootindex=%lu",
             driveID, (unsigned long)effectiveBootIndex],
        ];
    }
    if ([storageBus isEqual:@"virtio-blk"] || [storageBus isEqual:@"virtio"]) {
        return @[
            @"-device",
            [NSString stringWithFormat:@"virtio-blk-pci,id=system-disk,drive=%@,bootindex=%lu",
             driveID, (unsigned long)effectiveBootIndex],
        ];
    }
    if ([storageBus isEqual:@"virtio-scsi"]) {
        return @[
            @"-device", @"virtio-scsi-pci,id=scsi0",
            @"-device",
            [NSString stringWithFormat:@"scsi-hd,id=system-disk,bus=scsi0.0,drive=%@,bootindex=%lu,rotation_rate=1",
             driveID, (unsigned long)effectiveBootIndex],
        ];
    }
    // AHCI (and Q35 fallback when storageBus == "ide", since Q35 only has ICH9 AHCI).
    if (isQ35) {
        return @[
            @"-device",
            [NSString stringWithFormat:@"ide-hd,id=system-disk,bus=ide.0,unit=0,drive=%@,bootindex=%lu,rotation_rate=1",
             driveID, (unsigned long)effectiveBootIndex],
        ];
    }
    return @[
        @"-device", @"ahci,id=ahci0",
        @"-device",
        [NSString stringWithFormat:@"ide-hd,id=system-disk,bus=ahci0.0,drive=%@,bootindex=%lu,rotation_rate=1",
         driveID, (unsigned long)effectiveBootIndex],
    ];
}

static inline NSArray<NSString *> *VIMWindowsSystemDiskDeviceArguments(NSString *chipset,
                                                                   NSString *storageBus,
                                                                   NSString *driveID) {
    return VIMWindowsSystemDiskDeviceArgumentsWithBootIndex(chipset, storageBus, driveID, 2);
}

/// QEMU USB controller + HID (`usb-kbd`, `usb-tablet`, `usb-mouse`) arguments.
/// - `build >= 8102` (Win8 DP+ / 6.4 TP / Win10 / Win11): single `qemu-xhci,id=xhci,p2=8,p3=8`
///   with HID on ports 1-3, AdditionalMedia slots 1-3 on ports 4-6 (`3+slot`), and
///   port 7 for a slot-0 DMG and port 8 for the precision touchpad.
///   USB audio adds its own USB 2.0 port without changing the other assignments.
/// - `build < 8102` (Win2k / XP / Longhorn / Vista / Win7 / early Win8 M1-M3):
///   `piix3-usb-uhci` + `ich9-usb-ehci1/uhci1..3` with NO xHCI.
static inline NSArray<NSString *> *VIMWindowsUSBTopologyArgumentsForConfiguration(NSString * _Nullable guest,
                                                                              NSDictionary * _Nullable config) {
    BOOL usbAudio = [VIMWindowsAudioDevice(guest, config) isEqual:@"usb-audio"];
    if (VIMWindowsUsesUSB3ForConfiguration(guest, config)) {
        return @[
            @"-device", usbAudio ? @"qemu-xhci,id=xhci,p2=9,p3=8" : @"qemu-xhci,id=xhci,p2=8,p3=8",
            @"-device", @"usb-kbd,id=keyboard,bus=xhci.0,port=1",
            @"-device", @"usb-tablet,id=tablet,bus=xhci.0,port=2",
            @"-device", @"usb-mouse,id=relative-mouse,bus=xhci.0,port=3",
        ];
    }
    NSMutableArray<NSString *> *devices = [NSMutableArray array];
    // XP keeps its PS/2 keyboard. Only add the extra controller if the guest
    // needs the second EHCI port for USB audio. Media slots occupy ports 3–6.
    BOOL xpHID = [guest isEqual:@"winxp"] && !usbAudio;
    if (!xpHID) {
        [devices addObjectsFromArray:@[
            @"-device", @"piix3-usb-uhci,id=uhci",
            @"-device", @"usb-kbd,id=keyboard,bus=uhci.0,port=1",
            @"-device", @"usb-tablet,id=tablet,bus=uhci.0,port=2",
        ]];
    }
    [devices addObjectsFromArray:@[
        @"-device", @"ich9-usb-ehci1,id=usb,addr=0x1d.7,multifunction=on",
        @"-device", @"ich9-usb-uhci1,masterbus=usb.0,firstport=0,addr=0x1d.0,multifunction=on",
        @"-device", @"ich9-usb-uhci2,masterbus=usb.0,firstport=2,addr=0x1d.1,multifunction=on",
        @"-device", @"ich9-usb-uhci3,masterbus=usb.0,firstport=4,addr=0x1d.2,multifunction=on",
    ]];
    if (xpHID) {
        [devices addObjectsFromArray:@[
            @"-device", @"usb-tablet,id=tablet,bus=usb.0,port=1",
            @"-device", @"usb-mouse,id=relative-mouse,bus=usb.0,port=2",
        ]];
    } else {
        [devices addObjectsFromArray:@[@"-device", @"usb-mouse,id=relative-mouse,bus=usb.0,port=1"]];
    }
    return devices;
}

/// Backwards-compatible 1-arg wrapper for `VIMWindowsUSBTopologyArgumentsForConfiguration`.
static inline NSArray<NSString *> *VIMWindowsUSBTopologyArguments(NSString * _Nullable guest) {
    return VIMWindowsUSBTopologyArgumentsForConfiguration(guest, nil);
}

/// QEMU audio controller `-device` arguments for a Windows guest.
static inline NSArray<NSString *> *VIMWindowsAudioDeviceArgumentsForConfiguration(NSString * _Nullable guest,
                                                                              NSDictionary * _Nullable config,
                                                                              NSString *audioDevice,
                                                                              BOOL inputDisabled) {
    if ([audioDevice isEqual:@"ac97"]) {
        return @[@"-device", @"AC97,audiodev=audio0"];
    }
    if ([audioDevice isEqual:@"es1370"]) {
        return @[@"-device", @"ES1370,audiodev=audio0"];
    }
    if ([audioDevice isEqual:@"usb-audio"]) {
        if (VIMWindowsUsesUSB3ForConfiguration(guest, config)) {
            return @[@"-device", @"usb-audio,bus=xhci.0,port=9,audiodev=audio0,multi=off"];
        }
        return @[@"-device", @"usb-audio,bus=usb.0,port=2,audiodev=audio0,multi=off"];
    }
    NSString *controller = [audioDevice isEqual:@"ich9-intel-hda"] ? @"ich9-intel-hda,id=hda" : @"intel-hda,id=hda";
    NSString *codec = inputDisabled ? @"hda-output,bus=hda.0,audiodev=audio0" : @"hda-duplex,bus=hda.0,audiodev=audio0";
    return @[@"-device", controller, @"-device", codec];
}

/// Backwards-compatible 3-arg wrapper for `VIMWindowsAudioDeviceArgumentsForConfiguration`.
static inline NSArray<NSString *> *VIMWindowsAudioDeviceArguments(NSString * _Nullable guest,
                                                              NSString *audioDevice,
                                                              BOOL inputDisabled) {
    return VIMWindowsAudioDeviceArgumentsForConfiguration(guest, nil, audioDevice, inputDisabled);
}

/// Chipset-aware `-device` argument for the secondary Express Setup ISO.
/// - `pc`: PIIX3 secondary IDE channel slave (`ide.1,unit=1`).
/// - `q35`: ICH9 SATA port 2 (`ide.2,unit=0`; Q35 SATA buses allow only unit=0).
static inline NSString *VIMWindowsExpressISODeviceArgument(NSString *chipset, NSString *driveID) {
    if ([chipset isEqual:@"q35"]) {
        return [NSString stringWithFormat:@"ide-cd,id=express-setup-device,bus=ide.2,unit=0,drive=%@", driveID];
    }
    return [NSString stringWithFormat:@"ide-cd,id=express-setup-device,bus=ide.1,unit=1,drive=%@", driveID];
}

/// Chipset-aware `-device` arguments for the Express Setup floppy (XP `WINNT.SIF`).
/// - `pc`: attaches to the machine's built-in primary `isa-fdc` (avoids 0x3F0 collision).
/// - `q35`: instantiates `isa-fdc,id=fdc0` first since Q35 has no default floppy bus.
static inline NSArray<NSString *> *VIMWindowsExpressFloppyDeviceArguments(NSString *chipset, NSString *driveID) {
    if ([chipset isEqual:@"q35"]) {
        return @[
            @"-device", @"isa-fdc,id=fdc0",
            @"-device", [NSString stringWithFormat:@"floppy,id=express-floppy-device,bus=fdc0.0,unit=0,drive=%@", driveID],
        ];
    }
    return @[
        @"-device", [NSString stringWithFormat:@"floppy,id=express-floppy-device,unit=0,drive=%@", driveID],
    ];
}

/// Resolves an optional `ExpressSetupISO` or `ExpressFloppy` path from `Machine.plist`.
/// Accepts either an absolute path or a package-relative path (rejecting `..` traversal).
static inline NSString * _Nullable VIMWindowsResolveAuxMediaPath(NSString *packagePath, id _Nullable configured) {
    if (![configured isKindOfClass:NSString.class]) return nil;
    NSString *value = (NSString *)configured;
    if (!value.length || value.length > 4096) return nil;
    if ([[value pathComponents] containsObject:@".."]) return nil;
    if ([value isAbsolutePath]) return value;
    if (!packagePath.length) return nil;
    return [packagePath stringByAppendingPathComponent:value];
}

/// Resolves the complete profile & capability snapshot as a dictionary (for logging and tests).
static inline NSDictionary<NSString *, id> *VIMWindowsResolvedProfile(NSString * _Nullable guest,
                                                                  NSDictionary * _Nullable config,
                                                                  BOOL appleSilicon,
                                                                  BOOL emulation) {
    VIMWindowsCapabilities caps = VIMWindowsCapabilitiesForConfiguration(guest, config);
    NSString *arch = caps.is64Bit ? @"x64" : @"x86";
    NSString *chipset = VIMWindowsChipset(guest, config);
    BOOL hpet = VIMWindowsHPETEnabled(guest, config);
    NSString *firmware = VIMWindowsFirmwareSource(guest, config);
    NSString *cpuModel = VIMWindowsCPUModel(guest, config, appleSilicon);
    NSString *hvFlags = VIMWindowsHyperVFlags(guest, config, appleSilicon, emulation);
    NSString *storageBus = VIMWindowsStorageBus(guest, config);
    NSString *nic = VIMWindowsNetworkAdapter(guest, config);
    NSString *audio = VIMWindowsAudioDevice(guest, config);
    NSString *gpu = VIMWindowsGPUModel(guest, config);
    NSUInteger defaultMem = VIMWindowsDefaultMemoryMiB(guest, config);
    NSUInteger defaultCPU = VIMWindowsDefaultCPUCount(guest, config);
    NSUInteger defaultDisk = VIMWindowsDefaultDiskGiB(guest, config);
    NSUInteger hostMemMiB = VIMWindowsHostPhysicalMemoryMiB();
    NSUInteger defaultVRAM = VIMWindowsDefaultVRAMMiBForHostMemory(guest, config, hostMemMiB);
    NSUInteger maxVRAM = VIMWindowsMaxVRAMMiBForHostMemory(guest, config, hostMemMiB);
    NSUInteger effectiveVRAM = VIMWindowsEffectiveVRAMMiBForHostMemory(guest, config, hostMemMiB, NSProcessInfo.processInfo.environment);
    BOOL defaultRetina = VIMWindowsDefaultRetinaEnabled(guest, config);
    BOOL defaultAutoScale = VIMWindowsDefaultAutoDisplayScalingEnabled(guest, config);
    NSString *defaultRefresh = VIMWindowsDefaultDisplayRefreshRate(guest, config);
    double maxRetinaScale = VIMWindowsMaxRetinaScaleForConfiguration(guest, config);
    return @{
        @"Guest": guest ?: @"",
        @"GuestArch": arch,
        @"GuestVersion": VIMWindowsVersionString(caps.version),
        @"Major": @(caps.version.major),
        @"Minor": @(caps.version.minor),
        @"GuestBuild": @(caps.version.build),
        @"Revision": @(caps.version.revision),
        @"MachineChipset": chipset,
        @"HPET": @(hpet),
        @"MachineArgument": VIMWindowsMachineArgument(guest, config),
        @"FirmwareSource": firmware,
        @"UsesUEFI": @(VIMWindowsUsesUEFI(guest, config)),
        @"RequiresTPM2": @(caps.requiresTPM2),
        @"SupportsTPM2": @(caps.supportsTPM2),
        @"TPMEnabled": @(VIMWindowsTPMEnabled(guest, config)),
        @"CPUModel": cpuModel,
        @"HyperVFlags": hvFlags,
        @"CPUArgument": VIMWindowsCPUArgument(guest, config, appleSilicon, emulation),
        @"StorageBus": storageBus,
        @"NetworkAdapter": nic,
        @"AudioDevice": audio,
        @"WindowsGPU": gpu,
        @"UsesUSB3": @(caps.hasInboxXHCI),
        @"HasInboxAHCI": @(caps.hasInboxAHCI),
        @"HasInboxE1000": @(caps.hasInboxE1000),
        @"HasInboxE1000e": @(caps.hasInboxE1000e),
        @"HasInboxXHCI": @(caps.hasInboxXHCI),
        @"HasInboxNVMe": @(caps.hasInboxNVMe),
        @"HasWDDM": @(caps.hasWDDM),
        @"HasVirtioFS": @(caps.hasVirtioFS),
        @"SharedFolderBackend": VIMWindowsSharedFolderBackend(guest, config),
        @"SupportsQ35": @(caps.supportsQ35),
        @"SupportsOVMF64": @(caps.supportsOVMF64),
        @"SupportsAVX": @(caps.supportsAVX),
        @"RequiresPrefetchW": @(caps.requiresPrefetchW),
        @"RequiresLegacyModernHTTPS": @(caps.requiresLegacyModernHTTPS),
        @"Supports200PercentHiDPI": @(caps.supports200PercentHiDPI),
        @"DefaultMemoryMiB": @(defaultMem),
        @"DefaultCPUCount": @(defaultCPU),
        @"DefaultDiskGiB": @(defaultDisk),
        @"DefaultVRAMMiB": @(defaultVRAM),
        @"MaxVRAMMiB": @(maxVRAM),
        @"EffectiveVRAMMiB": @(effectiveVRAM),
        @"DefaultRetinaEnabled": @(defaultRetina),
        @"DefaultAutoDisplayScalingEnabled": @(defaultAutoScale),
        @"DefaultDisplayRefreshRate": defaultRefresh,
        @"MaxRetinaScale": @(maxRetinaScale),
    };
}

// MARK: - Native Windows ISO Fingerprinting & Express Install Media

/// Maps a continuous NT `(major, minor, build)` tuple to a canonical Windows
/// guest family identifier (isomorphic to `vag_iso_inspect.classify_windows_version`).
static inline NSString *VIMWindowsGuestForNTVersion(VIMWindowsNTVersion v) {
    if (v.major == 5 && v.minor == 0) return @"win2k";
    if (v.major == 5) return @"winxp";
    if (v.major == 6 && v.minor == 0) return (v.build < VIMWindowsBuildVistaRTM) ? @"longhorn" : @"vista";
    if (v.major == 6 && v.minor == 1) return @"win7";
    if (v.major == 6 && v.minor == 2) return @"win8";
    if (v.major == 6 && v.minor == 3) return @"win81";
    if (v.major == 6 && v.minor == 4) return @"win10";
    if (v.major >= 11 || (v.major == 10 && v.build >= VIMWindowsBuildWin11)) return @"win11";
    if (v.major == 10) return @"win10";
    return @"windows";
}

/// Reads a little-endian uint64 from an unaligned byte pointer.
static inline uint64_t VIMWindowsReadLE64(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/// Extracts the uncompressed UTF-16LE `<WIM>` XML manifest from an MSWIM `.wim`/`.esd` file.
static inline NSData * _Nullable VIMWindowsReadWIMXMLDataFromFile(NSString *wimPath, NSError * _Nullable * _Nullable error) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:wimPath];
    if (!fh) {
        if (error) *error = [NSError errorWithDomain:@"ChimeraVM.ISO" code:1 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.iso.wim-open-failed", @"Could not open WIM/ESD image.")}];
        return nil;
    }
    NSData *xmlData = nil;
    @try {
        NSDictionary *attrs = [NSFileManager.defaultManager attributesOfItemAtPath:wimPath error:error];
        uint64_t fileSize = [attrs[NSFileSize] unsignedLongLongValue];
        if (fileSize < 208) {
            if (error) *error = [NSError errorWithDomain:@"ChimeraVM.ISO" code:2 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.iso.wim-header-truncated", @"WIM/ESD image header is truncated.")}];
            return nil;
        }
        NSData *hdr = [fh readDataOfLength:208];
        if (hdr.length < 208 || memcmp(hdr.bytes, "MSWIM\0\0\0", 8) != 0) {
            if (error) *error = [NSError errorWithDomain:@"ChimeraVM.ISO" code:3 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.iso.wim-invalid-archive", @"Not a valid MSWIM/ESD archive.")}];
            return nil;
        }
        const uint8_t *b = (const uint8_t *)hdr.bytes;
        uint64_t xmlSize = VIMWindowsReadLE64(b + 72) & 0x00FFFFFFFFFFFFFFULL;
        uint64_t xmlOffset = VIMWindowsReadLE64(b + 80);
        if (xmlSize < 8 || xmlSize > (32ULL * 1024ULL * 1024ULL) ||
            xmlOffset > fileSize || xmlSize > (fileSize - xmlOffset)) {
            if (error) *error = [NSError errorWithDomain:@"ChimeraVM.ISO" code:4 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.iso.wim-invalid-xml", @"WIM/ESD XML resource offset or size is invalid.")}];
            return nil;
        }
        [fh seekToFileOffset:xmlOffset];
        xmlData = [fh readDataOfLength:(NSUInteger)xmlSize];
    } @finally {
        [fh closeFile];
    }
    return xmlData;
}

/// Parses an MSWIM/ESD `<WIM>` XML blob (UTF-16LE or UTF-8) into an array of edition dictionaries.
static inline NSArray<NSDictionary<NSString *, id> *> *VIMWindowsParseWIMXMLData(NSData *xmlData) {
    if (!xmlData.length) return @[];
    NSString *xmlText = nil;
    const uint8_t *bytes = (const uint8_t *)xmlData.bytes;
    BOOL looksUTF16LE = (xmlData.length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) ||
                        (xmlData.length >= 4 && bytes[0] == '<' && bytes[1] == 0x00);
    if (looksUTF16LE) {
        NSUInteger skip = (xmlData.length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) ? 2 : 0;
        xmlText = [[NSString alloc] initWithBytes:bytes + skip
                                           length:xmlData.length - skip
                                         encoding:NSUTF16LittleEndianStringEncoding];
    }
    if (!xmlText.length) {
        xmlText = [[NSString alloc] initWithData:xmlData encoding:NSUTF8StringEncoding];
    }
    if (!xmlText.length) return @[];

    NSError *xmlErr = nil;
    NSXMLDocument *doc = [[NSXMLDocument alloc] initWithXMLString:xmlText options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr];
    if (!doc) return @[];
    NSXMLElement *root = doc.rootElement;
    if (!root) return @[];

    NSMutableArray<NSDictionary<NSString *, id> *> *editions = [NSMutableArray new];
    for (NSXMLElement *img in [root elementsForName:@"IMAGE"]) {
        NSInteger imgIndex = [[img attributeForName:@"INDEX"].stringValue integerValue];
        if (imgIndex < 1) continue;
        NSString *displayName = [[img elementsForName:@"DISPLAYNAME"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSString *name = [[img elementsForName:@"NAME"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSXMLElement *winEl = [img elementsForName:@"WINDOWS"].firstObject;
        if (!winEl) continue;

        NSString *archRaw = [[winEl elementsForName:@"ARCH"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSInteger archCode = archRaw.length ? archRaw.integerValue : -1;
        NSString *arch = @"unknown";
        if (archCode == 0) arch = @"x86";
        else if (archCode == 9) arch = @"x64";
        else if (archCode == 12) arch = @"arm64";
        else if (archCode == 5) arch = @"arm";
        else if (archCode == 6) arch = @"ia64";

        NSString *editionID = [[winEl elementsForName:@"EDITIONID"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
        if (!editionID.length) {
            editionID = [[img elementsForName:@"FLAGS"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
        }
        NSString *instType = [[winEl elementsForName:@"INSTALLATIONTYPE"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
        BOOL isServer = ([instType.lowercaseString rangeOfString:@"server"].location != NSNotFound);

        NSXMLElement *verEl = [winEl elementsForName:@"VERSION"].firstObject;
        NSUInteger maj = (NSUInteger)MAX(0, [[verEl elementsForName:@"MAJOR"].firstObject.stringValue integerValue]);
        NSUInteger min = (NSUInteger)MAX(0, [[verEl elementsForName:@"MINOR"].firstObject.stringValue integerValue]);
        NSUInteger bld = (NSUInteger)MAX(0, [[verEl elementsForName:@"BUILD"].firstObject.stringValue integerValue]);
        NSUInteger spb = (NSUInteger)MAX(0, [[verEl elementsForName:@"SPBUILD"].firstObject.stringValue integerValue]);
        if (maj == 0 || bld == 0) continue;

        VIMWindowsNTVersion ntVer = {maj, min, bld, spb};
        NSString *guest = VIMWindowsGuestForNTVersion(ntVer);

        NSString *lang = @"en-US";
        NSXMLElement *langsEl = [winEl elementsForName:@"LANGUAGES"].firstObject;
        NSString *defLang = [[langsEl elementsForName:@"DEFAULT"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!defLang.length) {
            defLang = [[langsEl elementsForName:@"LANGUAGE"].firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        }
        if (defLang.length) lang = defLang;

        NSString *title = displayName.length ? displayName : (name.length ? name : (editionID.length ? editionID : @"Windows"));
        [editions addObject:@{
            @"Index": @(imgIndex),
            @"Name": title,
            @"EditionID": editionID,
            @"Arch": arch,
            @"Guest": guest,
            @"Major": @(maj),
            @"Minor": @(min),
            @"Build": @(bld),
            @"Revision": @(spb),
            @"GuestVersion": VIMWindowsVersionString((VIMWindowsNTVersion){maj, min, bld, 0}),
            @"Language": lang,
            @"IsServer": @(isServer),
        }];
    }
    return editions;
}

/// Case-insensitively resolves a relative path inside a mounted ISO directory.
static inline NSString * _Nullable VIMWindowsResolveMountedRelativePath(NSString *root, NSArray<NSString *> *components) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *current = root;
    for (NSString *part in components) {
        NSString *direct = [current stringByAppendingPathComponent:part];
        if ([fm fileExistsAtPath:direct]) {
            current = direct;
            continue;
        }
        NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:current error:nil];
        NSString *matched = nil;
        for (NSString *entry in entries) {
            if ([entry caseInsensitiveCompare:part] == NSOrderedSame) {
                matched = [current stringByAppendingPathComponent:entry];
                break;
            }
        }
        if (!matched) return nil;
        current = matched;
    }
    return current;
}

/// Picks the preferred default edition index from a list of WIM/ESD editions
/// (preferring x64 desktop SKUs: Ultimate > Pro > Enterprise > HomePremium > Core).
static inline NSUInteger VIMWindowsPreferredEditionArrayIndex(NSArray<NSDictionary<NSString *, id> *> *editions) {
    NSArray<NSString *> *skuOrder = @[
        @"ultimate", @"professional", @"enterprise", @"homepremium", @"core",
        @"business", @"education", @"homebasic", @"starter",
        @"serverstandard", @"serverdatacenter", @"serverenterprise",
    ];
    NSUInteger bestIdx = 0;
    NSInteger bestScore = NSIntegerMax;
    for (NSUInteger i = 0; i < editions.count; i++) {
        NSDictionary *ed = editions[i];
        NSString *arch = ed[@"Arch"] ?: @"";
        if (![arch isEqual:@"x64"] && ![arch isEqual:@"x86"]) continue;
        NSString *sku = [(ed[@"EditionID"] ?: @"") lowercaseString];
        NSUInteger skuRank = [skuOrder indexOfObject:sku];
        if (skuRank == NSNotFound) skuRank = 50;
        NSInteger archPenalty = [arch isEqual:@"x64"] ? 0 : 100;
        NSInteger serverPenalty = [ed[@"IsServer"] boolValue] ? 200 : 0;
        NSInteger score = archPenalty + serverPenalty + (NSInteger)skuRank;
        if (score < bestScore) {
            bestScore = score;
            bestIdx = i;
        }
    }
    return bestIdx;
}

/// Parses Microsoft `sources/ei.cfg` (`EditionID`, `Channel`, `VL`) identically to
/// `vag_iso_inspect.parse_ei_cfg_text`.
static inline NSDictionary<NSString *, id> *VIMWindowsParseEiCfgText(NSString * _Nullable text) {
    NSString *editionID = @"";
    NSString *channel = @"";
    NSInteger vl = -1;
    NSString *section = @"";
    for (NSString *rawLine in [(text ?: @"") componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!line.length || [line hasPrefix:@";"] || [line hasPrefix:@"#"]) continue;
        if ([line hasPrefix:@"["] && [line hasSuffix:@"]"] && line.length >= 2) {
            section = [[[line substringWithRange:NSMakeRange(1, line.length - 2)]
                        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet] lowercaseString];
            continue;
        }
        NSRange eq = [line rangeOfString:@"="];
        if (eq.location != NSNotFound) {
            NSString *k = [[[line substringToIndex:eq.location]
                            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet] lowercaseString];
            NSString *v = [[line substringFromIndex:eq.location + 1]
                           stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if ([k isEqual:@"editionid"]) editionID = v;
            else if ([k isEqual:@"channel"]) channel = v;
            else if ([k isEqual:@"vl"]) {
                NSScanner *sc = [NSScanner scannerWithString:v];
                NSInteger parsed = 0;
                if ([sc scanInteger:&parsed] && sc.isAtEnd) vl = parsed;
            }
            continue;
        }
        if ([section isEqual:@"editionid"] && !editionID.length) {
            editionID = line;
        } else if ([section isEqual:@"channel"] && !channel.length) {
            channel = line;
        } else if ([section isEqual:@"vl"] && vl < 0) {
            NSScanner *sc = [NSScanner scannerWithString:line];
            NSInteger parsed = 0;
            if ([sc scanInteger:&parsed] && sc.isAtEnd) vl = parsed;
        }
    }
    NSString *effectiveChannel = channel;
    if (vl == 1 && !effectiveChannel.length) effectiveChannel = @"Volume";
    return @{
        @"EditionID": editionID,
        @"Channel": effectiveChannel,
        @"VL": @(vl == 1),
    };
}

/// Inspects an already-mounted Windows ISO directory (WIM/ESD or NT 5.x TXTSETUP.SIF).
static inline NSDictionary<NSString *, id> *VIMWindowsInspectMountedDirectory(NSString *mountPoint) {
    NSMutableArray<NSDictionary<NSString *, id> *> *allEditions = [NSMutableArray new];
    NSArray<NSArray<NSString *> *> *wimCandidates = @[
        @[@"sources", @"install.wim"],
        @[@"sources", @"install.esd"],
        @[@"x64", @"sources", @"install.wim"],
        @[@"x64", @"sources", @"install.esd"],
        @[@"x86", @"sources", @"install.wim"],
        @[@"x86", @"sources", @"install.esd"],
    ];
    for (NSArray<NSString *> *rel in wimCandidates) {
        NSString *found = VIMWindowsResolveMountedRelativePath(mountPoint, rel);
        if (!found) continue;
        NSData *xmlData = VIMWindowsReadWIMXMLDataFromFile(found, NULL);
        if (!xmlData.length) continue;
        NSArray<NSDictionary<NSString *, id> *> *parsed = VIMWindowsParseWIMXMLData(xmlData);
        if (parsed.count) [allEditions addObjectsFromArray:parsed];
        if (rel.count == 2 && allEditions.count) break; // Standard single-arch ISO
    }
    if (allEditions.count) {
        NSMutableArray<NSDictionary<NSString *, id> *> *supported = [NSMutableArray new];
        for (NSDictionary *ed in allEditions) {
            NSString *arch = ed[@"Arch"] ?: @"";
            if ([arch isEqual:@"x64"] || [arch isEqual:@"x86"]) [supported addObject:ed];
        }
        if (!supported.count) {
            NSString *badArch = allEditions.firstObject[@"Arch"] ?: @"unknown";
            return @{
                @"Supported": @NO,
                @"Error": [NSString stringWithFormat:@"Unsupported Windows architecture (%@). Only x86 and x64 Windows ISOs are supported.", badArch],
            };
        }
        // Parse optional sources/ei.cfg for Retail vs Volume channel and locked EditionID.
        NSDictionary<NSString *, id> *eiCfg = @{@"EditionID": @"", @"Channel": @"", @"VL": @NO};
        for (NSArray<NSString *> *eiRel in @[@[@"sources", @"ei.cfg"], @[@"x64", @"sources", @"ei.cfg"], @[@"x86", @"sources", @"ei.cfg"]]) {
            NSString *eiPath = VIMWindowsResolveMountedRelativePath(mountPoint, eiRel);
            if (!eiPath) continue;
            NSData *eiData = [NSData dataWithContentsOfFile:eiPath];
            if (eiData.length) {
                NSString *eiText = [[NSString alloc] initWithData:eiData encoding:NSUTF8StringEncoding]
                    ?: [[NSString alloc] initWithData:eiData encoding:NSUTF16StringEncoding]
                    ?: [[NSString alloc] initWithData:eiData encoding:NSISOLatin1StringEncoding];
                if (eiText.length) {
                    eiCfg = VIMWindowsParseEiCfgText(eiText);
                    break;
                }
            }
        }
        NSString *eiEdition = eiCfg[@"EditionID"] ?: @"";
        NSString *eiChannel = eiCfg[@"Channel"] ?: @"";
        BOOL eiVL = [eiCfg[@"VL"] boolValue];
        NSUInteger defIdx = VIMWindowsPreferredEditionArrayIndex(supported);
        if (eiEdition.length) {
            for (NSUInteger i = 0; i < supported.count; i++) {
                NSString *edId = supported[i][@"EditionID"] ?: @"";
                if ([edId caseInsensitiveCompare:eiEdition] == NSOrderedSame) {
                    defIdx = i;
                    break;
                }
            }
        }
        NSDictionary *chosen = supported[defIdx];
        BOOL hasUEFIBoot = (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"efi", @"boot", @"bootx64.efi"]) != nil);
        NSString *summary = [NSString stringWithFormat:@"%@ · NT %@ · %@ · %@",
            chosen[@"Name"], chosen[@"GuestVersion"], chosen[@"Arch"], chosen[@"Language"]];
        return @{
            @"Supported": @YES,
            @"InstallerKind": @"wim",
            @"Guest": chosen[@"Guest"],
            @"GuestArch": chosen[@"Arch"],
            @"GuestVersion": chosen[@"GuestVersion"],
            @"GuestBuild": chosen[@"Build"],
            @"Language": chosen[@"Language"],
            @"Channel": eiChannel,
            @"VL": @(eiVL),
            @"EiCfgEditionID": eiEdition,
            @"HasUEFIBoot": @(hasUEFIBoot),
            @"Editions": supported,
            @"DefaultEditionIndex": @(defIdx),
            @"Summary": summary,
        };
    }

    // NT 5.x (Windows 2000 / XP x86 / XP x64 / Server 2003): TXTSETUP.SIF
    NSString *amd64Sif = VIMWindowsResolveMountedRelativePath(mountPoint, @[@"AMD64", @"TXTSETUP.SIF"]);
    NSString *i386Sif = VIMWindowsResolveMountedRelativePath(mountPoint, @[@"I386", @"TXTSETUP.SIF"]);
    NSString *sifPath = amd64Sif ?: i386Sif;
    if (sifPath) {
        BOOL is64 = (amd64Sif != nil);
        NSData *raw = [NSData dataWithContentsOfFile:sifPath];
        NSString *text = raw ? ([[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding]
                                ?: [[NSString alloc] initWithData:raw encoding:NSWindowsCP1252StringEncoding]
                                ?: [[NSString alloc] initWithData:raw encoding:NSISOLatin1StringEncoding]) : @"";
        NSString *lang = @"en-US";
        NSDictionary<NSString *, NSString *> *lcidMap = @{
            @"0804": @"zh-CN", @"0404": @"zh-TW", @"0c04": @"zh-HK",
            @"0409": @"en-US", @"0809": @"en-GB", @"0411": @"ja-JP",
            @"0407": @"de-DE", @"040c": @"fr-FR", @"0412": @"ko-KR",
            @"0c0a": @"es-ES", @"0410": @"it-IT", @"0419": @"ru-RU", @"0416": @"pt-BR",
        };
        BOOL inNls = NO;
        for (NSString *line in [text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
            NSString *trimmed = [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if ([trimmed hasPrefix:@"["]) {
                inNls = ([trimmed.lowercaseString isEqual:@"[nls]"]);
                continue;
            }
            if (inNls) {
                NSString *low = trimmed.lowercaseString;
                if ([low hasPrefix:@"defaultlayout"] || [low hasPrefix:@"ansicodepage"]) {
                    NSRange eq = [trimmed rangeOfString:@"="];
                    if (eq.location != NSNotFound) {
                        NSString *rhs = [[trimmed substringFromIndex:eq.location + 1] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
                        if ([low hasPrefix:@"defaultlayout"] && rhs.length >= 4) {
                            NSString *tail4 = [rhs substringFromIndex:rhs.length - 4].lowercaseString;
                            if (lcidMap[tail4]) lang = lcidMap[tail4];
                        } else if ([rhs containsString:@"936"]) {
                            lang = @"zh-CN";
                        } else if ([rhs containsString:@"950"]) {
                            lang = @"zh-TW";
                        } else if ([rhs containsString:@"932"]) {
                            lang = @"ja-JP";
                        } else if ([rhs containsString:@"949"]) {
                            lang = @"ko-KR";
                        }
                    }
                }
            }
        }
        BOOL hasWin51 = (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"WIN51"]) != nil) ||
                        (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"WIN51IP"]) != nil) ||
                        (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"WIN51IC"]) != nil) ||
                        (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"WIN51IA"]) != nil) ||
                        (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"WIN51AP"]) != nil);
        BOOL hasWin2k = !hasWin51 && (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"CDROM_NT.5"]) != nil);
        BOOL hasSP3 = (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"WIN51IP.SP3"]) != nil) ||
                      (VIMWindowsResolveMountedRelativePath(mountPoint, @[@"WIN51IC.SP3"]) != nil);
        NSString *guest = hasWin2k ? @"win2k" : @"winxp";
        NSString *arch = is64 ? @"x64" : @"x86";
        NSUInteger build = hasWin2k ? 2195 : (is64 ? 3790 : 2600);
        NSString *verStr = hasWin2k ? @"5.0.2195" : (is64 ? @"5.2.3790" : @"5.1.2600");
        NSString *name = hasWin2k ? @"Windows 2000" : (is64 ? @"Windows XP x64" : (hasSP3 ? @"Windows XP SP3" : @"Windows XP"));
        NSString *summary = [NSString stringWithFormat:@"%@ · NT %@ · %@ · %@", name, verStr, arch, lang];
        return @{
            @"Supported": @YES,
            @"InstallerKind": @"nt5",
            @"Guest": guest,
            @"GuestArch": arch,
            @"GuestVersion": verStr,
            @"GuestBuild": @(build),
            @"Language": lang,
            @"HasUEFIBoot": @NO,
            @"Editions": @[@{
                @"Index": @1,
                @"Name": name,
                @"EditionID": hasWin2k ? @"Win2k" : @"XP",
                @"Arch": arch,
                @"Guest": guest,
                @"Major": @5,
                @"Minor": @(hasWin2k ? 0 : (is64 ? 2 : 1)),
                @"Build": @(build),
                @"Revision": @0,
                @"GuestVersion": verStr,
                @"Language": lang,
                @"IsServer": @NO,
            }],
            @"DefaultEditionIndex": @0,
            @"Summary": summary,
        };
    }

    return @{
        @"Supported": @NO,
        @"Error": @"Unrecognized ISO image: no Windows install.wim/install.esd or I386/AMD64 TXTSETUP.SIF found.",
    };
}

/// Mounts a Windows ISO read-only via `/usr/bin/hdiutil`, fingerprints its exact
/// NT version/architecture/editions/language, and always detaches cleanly.
static inline NSDictionary<NSString *, id> *VIMWindowsInspectISOAtURL(NSURL *isoURL) {
    if (!isoURL.isFileURL || ![NSFileManager.defaultManager isReadableFileAtPath:isoURL.path]) {
        return @{@"Supported": @NO, @"Error": @"Selected ISO file could not be read."};
    }
    NSTask *attach = [NSTask new];
    attach.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
    attach.arguments = @[@"attach", @"-nobrowse", @"-readonly", @"-noverify", @"-plist", isoURL.path];
    NSPipe *outPipe = [NSPipe pipe];
    attach.standardOutput = outPipe;
    attach.standardError = [NSPipe pipe];
    NSError *launchErr = nil;
    if (![attach launchAndReturnError:&launchErr]) {
        return @{@"Supported": @NO, @"Error": launchErr.localizedDescription ?: @"Could not run hdiutil."};
    }
    NSData *plistData = [outPipe.fileHandleForReading readDataToEndOfFile];
    [attach waitUntilExit];
    if (attach.terminationStatus != 0 || !plistData.length) {
        return @{@"Supported": @NO, @"Error": @"Could not mount the selected ISO image."};
    }
    id plist = [NSPropertyListSerialization propertyListWithData:plistData options:0 format:NULL error:NULL];
    NSString *mountPoint = nil;
    NSString *devEntry = nil;
    if ([plist isKindOfClass:NSDictionary.class] && [plist[@"system-entities"] isKindOfClass:NSArray.class]) {
        for (id ent in plist[@"system-entities"]) {
            if (![ent isKindOfClass:NSDictionary.class]) continue;
            if (!devEntry.length && [ent[@"dev-entry"] isKindOfClass:NSString.class] && [ent[@"dev-entry"] length]) {
                devEntry = ent[@"dev-entry"];
            }
            if (!mountPoint.length && [ent[@"mount-point"] isKindOfClass:NSString.class] && [ent[@"mount-point"] length]) {
                mountPoint = ent[@"mount-point"];
            }
        }
    }
    NSString *detachTarget = devEntry.length ? devEntry : mountPoint;
    NSDictionary<NSString *, id> *result = nil;
    @try {
        if (mountPoint.length) {
            result = VIMWindowsInspectMountedDirectory(mountPoint);
        } else {
            result = @{@"Supported": @NO, @"Error": @"ISO mounted without a readable filesystem volume."};
        }
    } @finally {
        if (detachTarget.length) {
            NSTask *detach = [NSTask new];
            detach.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
            detach.arguments = @[@"detach", @"-force", @"-quiet", detachTarget];
            detach.standardOutput = [NSPipe pipe];
            detach.standardError = [NSPipe pipe];
            if ([detach launchAndReturnError:NULL]) [detach waitUntilExit];
        }
    }
    return result ?: @{@"Supported": @NO, @"Error": @"Could not inspect ISO contents."};
}

/// Escapes special characters for safe XML element/attribute values.
static inline NSString *VIMWindowsEscapeXML(NSString *text) {
    if (!text.length) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:text.length + 8];
    for (NSUInteger i = 0; i < text.length; i++) {
        unichar c = [text characterAtIndex:i];
        switch (c) {
            case '&': [out appendString:@"&amp;"]; break;
            case '<': [out appendString:@"&lt;"]; break;
            case '>': [out appendString:@"&gt;"]; break;
            case '"': [out appendString:@"&quot;"]; break;
            case '\'': [out appendString:@"&apos;"]; break;
            default: [out appendFormat:@"%C", c]; break;
        }
    }
    return out;
}

static inline BOOL VIMWindowsFailExpressValidation(NSError * _Nullable * _Nullable error, NSInteger code, NSString *msg) {
    if (error) {
        *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:code
                                 userInfo:@{NSLocalizedDescriptionKey: msg}];
    }
    return NO;
}

/// Validates a Windows local account username against SAM (LM20_UNLEN = 20),
/// `C:\Users\` profile-directory collisions, DOS device names, and `cmd.exe` batch metacharacters.
/// Allowed set: printable ASCII `[A-Za-z0-9._-]` plus interior spaces (1–20 chars, cannot end in `.`).
static inline BOOL VIMWindowsValidateUsername(NSString * _Nullable raw, NSError * _Nullable * _Nullable error) {
    NSString *s = raw ?: @"";
    // Reject control chars (including tabs/newlines) before trimming ASCII spaces.
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar ch = [s characterAtIndex:i];
        if (ch < 0x20 || ch >= 0x7F) {
            return VIMWindowsFailExpressValidation(error, 101, VIMLocalized(@"windows.express.username-invalid-chars", @"Use English letters, numbers, spaces, dots, hyphens, or underscores (max 20 characters)."));
        }
    }
    NSCharacterSet *asciiSpace = [NSCharacterSet characterSetWithCharactersInString:@" "];
    NSString *trimmed = [s stringByTrimmingCharactersInSet:asciiSpace];
    if (!trimmed.length) {
        return VIMWindowsFailExpressValidation(error, 100, VIMLocalized(@"windows.express.username-empty", @"Username cannot be empty."));
    }
    if (trimmed.length > 20) {
        return VIMWindowsFailExpressValidation(error, 102, VIMLocalized(@"windows.express.username-too-long", @"Username must be 20 characters or fewer."));
    }
    if ([trimmed hasSuffix:@"."]) {
        return VIMWindowsFailExpressValidation(error, 103, VIMLocalized(@"windows.express.username-trailing-period", @"Username cannot end with a period."));
    }
    BOOL allDotsOrSpaces = YES;
    for (NSUInteger i = 0; i < trimmed.length; i++) {
        unichar ch = [trimmed characterAtIndex:i];
        BOOL okChar = ((ch >= 'A' && ch <= 'Z') ||
                       (ch >= 'a' && ch <= 'z') ||
                       (ch >= '0' && ch <= '9') ||
                       ch == '.' || ch == '_' || ch == '-' || ch == ' ');
        if (!okChar) {
            return VIMWindowsFailExpressValidation(error, 104, VIMLocalized(@"windows.express.username-invalid-chars", @"Use English letters, numbers, spaces, dots, hyphens, or underscores (max 20 characters)."));
        }
        if (ch != '.' && ch != ' ') allDotsOrSpaces = NO;
    }
    if (allDotsOrSpaces) {
        return VIMWindowsFailExpressValidation(error, 105, VIMLocalized(@"windows.express.username-dots-or-spaces-only", @"Username cannot consist only of dots or spaces."));
    }
    NSString *lower = [trimmed lowercaseString];
    NSSet<NSString *> *reserved = [NSSet setWithArray:@[
        @"administrator", @"guest", @"defaultaccount", @"wdagutilityaccount",
        @"homegroupuser$", @"system", @"local service", @"network service",
        @"anonymous logon", @"everyone", @"creator owner", @"users",
        @"administrators", @"none",
        // Profile directory collisions under C:\Users\ (P1-5)
        @"default", @"default user", @"public", @"all users",
    ]];
    if ([reserved containsObject:lower]) {
        return VIMWindowsFailExpressValidation(error, 106, VIMLocalized(@"windows.express.username-reserved", @"That name is reserved by Windows. Choose a different username."));
    }
    NSString *stem = lower;
    NSRange firstDot = [lower rangeOfString:@"."];
    if (firstDot.location != NSNotFound) {
        stem = [lower substringToIndex:firstDot.location];
    }
    NSSet<NSString *> *dosDevices = [NSSet setWithArray:@[
        @"con", @"prn", @"aux", @"nul",
        @"com1", @"com2", @"com3", @"com4", @"com5", @"com6", @"com7", @"com8", @"com9",
        @"lpt1", @"lpt2", @"lpt3", @"lpt4", @"lpt5", @"lpt6", @"lpt7", @"lpt8", @"lpt9",
    ]];
    if ([dosDevices containsObject:lower] || [dosDevices containsObject:stem]) {
        return VIMWindowsFailExpressValidation(error, 107, VIMLocalized(@"windows.express.username-reserved-device", @"That name is a reserved Windows device name. Choose a different username."));
    }
    return YES;
}

/// Returns the trimmed valid Windows username, or nil if invalid.
static inline NSString * _Nullable VIMWindowsSanitizedUsername(NSString * _Nullable raw) {
    if (!VIMWindowsValidateUsername(raw, NULL)) return nil;
    NSCharacterSet *asciiSpace = [NSCharacterSet characterSetWithCharactersInString:@" "];
    return [(raw ?: @"") stringByTrimmingCharactersInSet:asciiSpace];
}

/// Derives a safe default Windows username from macOS `NSUserName()`, falling back to `"User"`.
static inline NSString *VIMWindowsDefaultUsername(void) {
    NSString *raw = NSUserName() ?: @"";
    NSMutableString *clean = [NSMutableString stringWithCapacity:MIN(raw.length, (NSUInteger)20)];
    for (NSUInteger i = 0; i < raw.length && clean.length < 20; i++) {
        unichar ch = [raw characterAtIndex:i];
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-') {
            [clean appendFormat:@"%C", ch];
        }
    }
    while (clean.length && [clean hasSuffix:@"."]) {
        [clean deleteCharactersInRange:NSMakeRange(clean.length - 1, 1)];
    }
    NSString *valid = VIMWindowsSanitizedUsername(clean);
    return valid.length ? valid : @"User";
}

/// Validates an optional Windows account password (`LM20_PWLEN = 127` UTF-16 code units,
/// no NUL/CR/LF; printable ASCII without `"` for NT 5.x `WINNT.SIF`). Empty is valid.
static inline BOOL VIMWindowsValidatePassword(NSString * _Nullable password, BOOL isNT5, NSError * _Nullable * _Nullable error) {
    NSString *s = password ?: @"";
    if (!s.length) return YES;
    if (s.length > 127) {
        if (error) {
            *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:110
                                     userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.password-too-long", @"Password must be 127 characters or fewer.")}];
        }
        return NO;
    }
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar ch = [s characterAtIndex:i];
        if (ch == 0 || ch == '\r' || ch == '\n') {
            if (error) {
                *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:111
                                         userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.password-invalid-chars", @"Password cannot contain line breaks or NUL characters.")}];
            }
            return NO;
        }
        if (isNT5 && (ch < 0x20 || ch > 0x7E || ch == '"')) {
            if (error) {
                *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:112
                                         userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.password-xp-ascii", @"Windows XP passwords must use printable ASCII characters without quotes.")}];
            }
            return NO;
        }
    }
    return YES;
}

/// Returns YES when a Windows Server edition should display a non-blocking complexity hint.
static inline BOOL VIMWindowsPasswordNeedsServerComplexityHint(NSString * _Nullable password, BOOL isServer) {
    return isServer && ((password ?: @"").length < 8);
}

/// Normalizes an optional 25-character Windows product key (`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`).
/// Returns `@""` (valid) when input is empty/whitespace; returns `nil` with `error` when malformed.
static inline NSString * _Nullable VIMWindowsNormalizeProductKey(NSString * _Nullable raw, NSError * _Nullable * _Nullable error) {
    NSString *trimmed = [(raw ?: @"") stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!trimmed.length) return @"";
    NSMutableString *alnum = [NSMutableString stringWithCapacity:25];
    for (NSUInteger i = 0; i < trimmed.length; i++) {
        unichar ch = [trimmed characterAtIndex:i];
        if (ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
        if (ch >= 'a' && ch <= 'z') ch = (unichar)(ch - 'a' + 'A');
        if ((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
            [alnum appendFormat:@"%C", ch];
        } else {
            if (error) {
                *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:120
                                         userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.product-key-invalid", @"Product key must be 25 letters and numbers (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX).")}];
            }
            return nil;
        }
    }
    if (alnum.length != 25) {
        if (error) {
            *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:121
                                     userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.product-key-invalid", @"Product key must be 25 letters and numbers (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX).")}];
        }
        return nil;
    }
    return [NSString stringWithFormat:@"%@-%@-%@-%@-%@",
            [alnum substringWithRange:NSMakeRange(0, 5)],
            [alnum substringWithRange:NSMakeRange(5, 5)],
            [alnum substringWithRange:NSMakeRange(10, 5)],
            [alnum substringWithRange:NSMakeRange(15, 5)],
            [alnum substringWithRange:NSMakeRange(20, 5)]];
}

/// Returns YES when Express Install should run WinSAT and enable Aero Glass automatically
/// (Vista/Win7 client editions excluding Starter, HomeBasic, and Server SKUs).
static inline BOOL VIMWindowsShouldEnableAeroForEdition(NSString * _Nullable guest,
                                                        NSUInteger build,
                                                        NSString * _Nullable editionID,
                                                        BOOL isServer) {
    if (isServer) return NO;
    NSString *sku = [(editionID ?: @"") lowercaseString];
    if ([sku rangeOfString:@"server"].location != NSNotFound) return NO;
    BOOL vistaOrWin7 = (build >= 6000 && build <= 7601) ||
                       (build == 0 && ([guest isEqual:@"vista"] || [guest isEqual:@"win7"]));
    if (!vistaOrWin7) return NO;
    if ([sku hasPrefix:@"starter"] || [sku hasPrefix:@"homebasic"]) return NO;
    return YES;
}

/// Encodes a `<LocalAccount><Password>` / `<AutoLogon><Password>` value per Microsoft
/// Windows Unattended Setup spec: empty passwords MUST use `<PlainText>true</PlainText>`;
/// non-empty passwords use `<PlainText>false</PlainText>` with UTF-16LE Base64 of `password + "Password"`.
static inline NSString *VIMWindowsEncodeAutounattendPassword(NSString * _Nullable password,
                                                             BOOL * _Nullable outPlainText) {
    NSString *pw = password ?: @"";
    if (!pw.length) {
        if (outPlainText) *outPlainText = YES;
        return @"";
    }
    if (outPlainText) *outPlainText = NO;
    NSString *suffixed = [pw stringByAppendingString:@"Password"];
    NSData *utf16le = [suffixed dataUsingEncoding:NSUTF16LittleEndianStringEncoding];
    return [utf16le base64EncodedStringWithOptions:0] ?: @"";
}

/// Zero-TOCTOU helper: writes `data` to a new `0600` temp file in the destination directory,
/// atomically renames to `outputURL`, and excludes it from Time Machine backups.
static inline BOOL VIMWindowsWriteProtectedFile(NSData *data, NSURL *outputURL, NSError * _Nullable * _Nullable error) {
    if (!outputURL.isFileURL || !outputURL.path.length) return NO;
    NSURL *parent = outputURL.URLByDeletingLastPathComponent;
    if (![NSFileManager.defaultManager createDirectoryAtURL:parent withIntermediateDirectories:YES attributes:nil error:error]) {
        return NO;
    }
    NSString *tmpPath = [parent.path stringByAppendingPathComponent:
                         [@".vag-secret-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    int fd = open(tmpPath.fileSystemRepresentation, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }
    BOOL ok = YES;
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t remaining = data.length;
    while (remaining > 0) {
        ssize_t written = write(fd, bytes, remaining);
        if (written < 0) {
            if (errno == EINTR) continue;
            ok = NO;
            if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
            break;
        }
        bytes += (size_t)written;
        remaining -= (size_t)written;
    }
    if (ok && fchmod(fd, 0600) != 0) {
        ok = NO;
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
    }
    close(fd);
    if (!ok) {
        unlink(tmpPath.fileSystemRepresentation);
        return NO;
    }
    if (rename(tmpPath.fileSystemRepresentation, outputURL.path.fileSystemRepresentation) != 0) {
        int errCode = errno;
        unlink(tmpPath.fileSystemRepresentation);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errCode userInfo:nil];
        return NO;
    }
    (void)chmod(outputURL.path.fileSystemRepresentation, 0600);
    [outputURL setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
    return YES;
}

/// Microsoft public Generic Install Key / KMS GVLK (selects edition in WinPE without activating).
/// Honors `channel` (`"Volume"` vs `"Retail"`, parsed from `sources/ei.cfg`) identically to
/// `vag-vm-create.py:GENERIC_INSTALL_KEYS`. Covers Vista client RTM–SP2 (6000..6003) and
/// Win8–11 RTM+ (>= 9200). Excludes Server SKUs, Longhorn, Win7, and Win8 pre-RTM previews.
static inline NSString * _Nullable VIMWindowsGenericInstallKeyForChannel(NSString *guest,
                                                                         NSString * _Nullable editionID,
                                                                         NSUInteger build,
                                                                         BOOL isServer,
                                                                         NSString * _Nullable channel) {
    NSString *sku = [(editionID ?: @"") lowercaseString];
    if (isServer || [sku rangeOfString:@"server"].location != NSNotFound) return nil;
    BOOL isVistaRelease = (build >= 6000 && build <= 6003) || (build == 0 && [guest isEqual:@"vista"]);
    if (!isVistaRelease && build > 0 && build < 9200) return nil;
    NSString *keyFamily = guest;
    if (build >= 22000) keyFamily = @"win11";
    else if (build >= 10240) keyFamily = @"win10";
    else if (build >= 9600) keyFamily = @"win81";
    else if (build >= 9200) keyFamily = @"win8";
    else if (isVistaRelease) keyFamily = @"vista";
    BOOL wantVolume = ([[(channel ?: @"") lowercaseString] isEqual:@"volume"]);
    NSDictionary<NSString *, NSString *> *retail = nil;
    NSDictionary<NSString *, NSString *> *volume = nil;
    NSString *defaultRetailSKU = @"professional";
    NSString *defaultVolumeSKU = @"professional";
    if ([keyFamily isEqual:@"vista"]) {
        retail = @{
            @"ultimate": @"VMCB9-FDRV6-6CDQM-RV23K-RP8F7",
            @"business": @"4D2XH-PRBMM-8Q22B-K8BM3-MRW4W",
            @"homepremium": @"X9HTF-MKJQQ-XK376-TJ7T4-76PKF",
            @"homebasic": @"RCG7P-TX42D-HM8FM-TCFCW-3V4VD",
            @"starter": @"X9PYV-YBQRV-9BXWV-TQDMK-QDWK4",
        };
        volume = @{
            @"business": @"YFKBB-PQJJV-G996G-VWGXY-2V3X8",
            @"enterprise": @"VKK3X-68KWM-X2YGT-QR4M6-4BWMV",
        };
        defaultRetailSKU = @"ultimate";
        defaultVolumeSKU = @"business";
    } else if ([keyFamily isEqual:@"win8"]) {
        retail = @{
            @"professional": @"XKY4K-2NRWR-8F6P2-448RF-CRYQH",
            @"core": @"FB4WR-32NVD-4RW79-XQFWH-CYQG3",
            @"professionalwmc": @"RR3BN-3YY9P-9D7FC-7J4YF-QGJXW",
        };
        volume = @{
            @"professional": @"NG4HW-VH26C-733KW-K6F98-J8CK4",
            @"enterprise": @"32JNW-9KQ84-P47T8-D8GGY-CWCK7",
            @"core": @"BN3D2-R7TKB-3YPBD-8DRP2-27GG4",
        };
    } else if ([keyFamily isEqual:@"win81"]) {
        retail = @{
            @"professional": @"XHQ8N-C3MCJ-RQXB6-WCHYG-C9WKB",
            @"core": @"334NH-RXG76-64THK-C7CKG-D3VPT",
            @"professionalwmc": @"GBFNG-2X3TC-8R27F-RMKYB-JK7QT",
        };
        volume = @{
            @"professional": @"GCRJD-8NW9H-F2CDX-CCM8D-9D6T9",
            @"enterprise": @"MHF9N-XY6XB-WVXMC-BTDCT-MKKG7",
            @"core": @"M9Q9P-WNJJT-6PXPY-DWX8H-6XWKK",
        };
    } else if ([keyFamily isEqual:@"win10"] || [keyFamily isEqual:@"win11"]) {
        retail = @{
            @"professional": @"VK7JG-NPHTM-C97JM-9MPGT-3V66T",
            @"core": @"YTMG3-N6DKC-DKB77-7M9GH-8HVX7",
            @"corecountryspecific": @"N2434-X9D7W-8PF6X-8DV9T-8TYMD",
            @"coresinglelanguage": @"BT79Q-G7N6G-PGBYW-4YWX6-6F4BT",
            @"education": @"YNMGQ-8RYV3-4PGQ3-C8XTP-7CFBY",
            @"professionaleducation": @"8PTT6-RNW4C-6V7J2-C2D3X-MHBPB",
            @"professionalworkstation": @"DXG7C-N36C4-C4HTG-X4T3X-2YV77",
            @"enterprise": @"XGVPP-NMH47-7TTHJ-W3FW7-8HV2C",
        };
        volume = @{
            @"professional": @"W269N-WFGWX-YVC9B-4J6C9-T83GX",
            @"enterprise": @"NPPR9-FWDCX-D2C8J-H872K-2YT43",
            @"education": @"NW6C2-QMPVW-D7KKK-3GKT6-VCFB2",
            @"professionaleducation": @"6TP4R-GNPTD-KYYHQ-7B7DP-J447Y",
            @"professionalworkstation": @"NRG8B-VKK3Q-CXVCJ-9G2XF-6Q84J",
            @"core": @"TX9XD-98N7V-6WMQ6-BX7FG-H8Q99",
        };
    } else {
        return nil;
    }
    if (wantVolume) {
        return volume[sku] ?: retail[sku] ?: volume[defaultVolumeSKU] ?: retail[defaultRetailSKU];
    }
    return retail[sku] ?: volume[sku] ?: retail[defaultRetailSKU];
}

static inline NSString * _Nullable VIMWindowsGenericInstallKey(NSString *guest, NSString * _Nullable editionID, NSUInteger build, BOOL isServer) {
    return VIMWindowsGenericInstallKeyForChannel(guest, editionID, build, isServer, nil);
}

/// Maps BCP-47 language tag (e.g. `zh-CN`) to Windows InputLocale `LCID:KLID`.
static inline NSString *VIMWindowsInputLocaleForBCP47(NSString * _Nullable bcp47) {
    NSDictionary<NSString *, NSString *> *map = @{
        @"en-us": @"0409:00000409", @"en-gb": @"0809:00000809",
        @"zh-cn": @"0804:00000804", @"zh-tw": @"0404:00000404", @"zh-hk": @"0c04:00000409",
        @"ja-jp": @"0411:00000411", @"de-de": @"0407:00000407", @"fr-fr": @"040c:0000040c",
        @"ko-kr": @"0412:00000412", @"es-es": @"0c0a:0000040a", @"it-it": @"0410:00000410",
        @"ru-ru": @"0419:00000419", @"pt-br": @"0416:00000416",
    };
    NSString *key = [(bcp47 ?: @"en-US") lowercaseString];
    return map[key] ?: @"0409:00000409";
}

/// Maps a macOS IANA timezone name to a Windows TimeZone ID and NT5 numeric index.
static inline NSString *VIMWindowsTimeZoneForIANA(NSString * _Nullable iana, NSString * _Nullable * _Nullable outNT5Index) {
    NSDictionary<NSString *, NSArray<NSString *> *> *map = @{
        @"Asia/Shanghai": @[@"China Standard Time", @"210"],
        @"Asia/Chongqing": @[@"China Standard Time", @"210"],
        @"Asia/Hong_Kong": @[@"China Standard Time", @"210"],
        @"Asia/Taipei": @[@"Taipei Standard Time", @"220"],
        @"Asia/Singapore": @[@"Singapore Standard Time", @"215"],
        @"Asia/Tokyo": @[@"Tokyo Standard Time", @"235"],
        @"Asia/Seoul": @[@"Korea Standard Time", @"230"],
        @"Asia/Kolkata": @[@"India Standard Time", @"190"],
        @"Europe/London": @[@"GMT Standard Time", @"085"],
        @"Europe/Paris": @[@"Romance Standard Time", @"105"],
        @"Europe/Berlin": @[@"W. Europe Standard Time", @"110"],
        @"America/Los_Angeles": @[@"Pacific Standard Time", @"004"],
        @"America/Denver": @[@"Mountain Standard Time", @"010"],
        @"America/Chicago": @[@"Central Standard Time", @"020"],
        @"America/New_York": @[@"Eastern Standard Time", @"035"],
        @"Australia/Sydney": @[@"AUS Eastern Standard Time", @"255"],
    };
    NSArray<NSString *> *entry = iana.length ? map[iana] : nil;
    if (outNT5Index) *outNT5Index = entry ? entry[1] : @"085";
    return entry ? entry[0] : @"UTC";
}

/// Renders a Windows Vista..11 `autounattend.xml` answer file with full Express Install options:
/// - `channel`: optional `sources/ei.cfg` channel (`"Retail"` / `"Volume"`) for generic key matching.
/// - `autoLogon`: when `NO` and `password` is non-empty, emits a temporary `LogonCount=8` bridge
///   (torn down by `vag-agent --finalize-express` once Express Install finishes).
/// - `userProductKey`: optional normalized user key overriding generic install keys.
/// - Non-empty passwords use `<PlainText>false</PlainText>` UTF-16LE Base64 (`password + "Password"`);
///   empty passwords always use `<Value></Value><PlainText>true</PlainText>`.
/// - `specialize` copies `stage-express.cmd` to `%SystemDrive%\vag\express\` BEFORE executing it
///   locally so early post-OOBE ISO ejection can never truncate an in-flight batch read (P0-1).
/// - `tpmEnabled`: whether virtual TPM 2.0 is attached (when `YES` alongside `uefiGPT == YES`,
///   standard Windows 11 installs emit ZERO `LabConfig` bypass keys).
/// - `memoryMiB` / `diskGiB`: configured VM RAM (MiB) and disk (GiB), or `0` when meeting
///   default hardware requirements. Conditional `BypassRAMCheck` (< 4096 MiB) / `BypassStorageCheck`
///   (< 64 GiB) are emitted only on Windows 11 when explicitly below Microsoft's minimums.
static inline NSString *VIMWindowsRenderAutounattendXMLWithHardware(NSString *guest,
                                                                    NSString *arch,
                                                                    NSUInteger build,
                                                                    NSInteger imageIndex,
                                                                    NSString * _Nullable editionID,
                                                                    NSString * _Nullable channel,
                                                                    NSString * _Nullable language,
                                                                    NSString *username,
                                                                    NSString * _Nullable password,
                                                                    BOOL autoLogon,
                                                                    NSString * _Nullable userProductKey,
                                                                    BOOL uefiGPT,
                                                                    BOOL tpmEnabled,
                                                                    NSUInteger memoryMiB,
                                                                    NSUInteger diskGiB,
                                                                    BOOL isServer,
                                                                    BOOL includeExpressHook) {
    NSUInteger effectiveBuild = build ?: VIMWindowsResolveNTVersion(guest, nil).build;
    NSString *xmlArch = [arch isEqual:@"x64"] ? @"amd64" : @"x86";
    NSString *lang = language.length ? language : @"en-US";
    NSString *inputLocale = VIMWindowsInputLocaleForBCP47(lang);
    NSString *tz = VIMWindowsTimeZoneForIANA(NSTimeZone.localTimeZone.name, NULL);
    NSString *safeUser = VIMWindowsSanitizedUsername(username) ?: (username.length ? username : @"User");
    NSString *safePass = password ?: @"";
    NSString *normalizedUserKey = VIMWindowsNormalizeProductKey(userProductKey, NULL);
    NSString *productKey = (normalizedUserKey.length > 0)
        ? normalizedUserKey
        : (VIMWindowsGenericInstallKeyForChannel(guest, editionID, effectiveBuild, isServer, channel) ?: @"");
    NSString *keyBlock = [NSString stringWithFormat:@"<ProductKey><Key>%@</Key><WillShowUI>OnError</WillShowUI></ProductKey>", VIMWindowsEscapeXML(productKey)];

    NSString *diskBlock = uefiGPT
        ? @"<CreatePartitions>"
           "<CreatePartition wcm:action=\"add\"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>"
           "<CreatePartition wcm:action=\"add\"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>"
           "<CreatePartition wcm:action=\"add\"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>"
           "</CreatePartitions>"
           "<ModifyPartitions>"
           "<ModifyPartition wcm:action=\"add\"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>"
           "<ModifyPartition wcm:action=\"add\"><Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>"
           "</ModifyPartitions>"
        : @"<CreatePartitions>"
           "<CreatePartition wcm:action=\"add\"><Order>1</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>"
           "</CreatePartitions>"
           "<ModifyPartitions>"
           "<ModifyPartition wcm:action=\"add\"><Order>1</Order><PartitionID>1</PartitionID><Active>true</Active><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>"
           "</ModifyPartitions>";
    NSInteger installPartID = uefiGPT ? 3 : 1;

    // Strictly scope <OOBE> elements by continuous NT build milestones (isomorphic to vag-vm-create.py):
    // - < 7600 (Longhorn/Vista) MUST NOT emit HideWirelessSetupInOOBE
    // - < 8102 (Longhorn/Vista/Win7) MUST NOT emit HideOEMRegistrationScreen /
    //   HideOnlineAccountScreens / HideLocalAccountScreen (oobeldr.exe 0x80220001),
    //   and uses standard Vista/Win7 SkipMachineOOBE + SkipUserOOBE so retail media
    //   with no product key completes OOBE cleanly without pausing on the key prompt.
    // - >= 10240 (Win10/Win11+) omits deprecated NetworkLocation
    NSMutableString *oobeBody = [NSMutableString stringWithString:@"<HideEULAPage>true</HideEULAPage>"];
    if (effectiveBuild >= VIMWindowsBuildWin8DP) {
        [oobeBody appendString:@"<HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>"];
    }
    if (effectiveBuild >= VIMWindowsBuildWin7RTM) {
        [oobeBody appendString:@"<HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>"];
    }
    if (effectiveBuild < 10240) {
        [oobeBody appendString:@"<NetworkLocation>Work</NetworkLocation>"];
    }
    [oobeBody appendString:@"<ProtectYourPC>3</ProtectYourPC>"];
    if (effectiveBuild < VIMWindowsBuildWin8DP) {
        [oobeBody appendString:@"<SkipMachineOOBE>true</SkipMachineOOBE>"
                               "<SkipUserOOBE>true</SkipUserOOBE>"];
    } else {
        [oobeBody appendString:@"<HideOnlineAccountScreens>true</HideOnlineAccountScreens>"
                               "<HideLocalAccountScreen>true</HideLocalAccountScreen>"];
    }

    // Windows 11 (21996+): Raptor Lake CPU passes hwreqchk.dll natively (NEVER emit BypassCPUCheck).
    // Blank OVMF_VARS.fd + OVMF TPM2_ENABLE=TRUE passes Secure Boot capability & TPM 2.0 natively —
    // emit LabConfig bypasses ONLY when explicitly configured below Win11 requirements.
    NSMutableArray<NSString *> *labConfigCmds = [NSMutableArray array];
    if (effectiveBuild >= VIMWindowsBuildWin11) {
        NSInteger labOrder = 1;
        if (!uefiGPT || !tpmEnabled) {
            [labConfigCmds addObject:[NSString stringWithFormat:
                @"<RunSynchronousCommand wcm:action=\"add\"><Order>%ld</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>",
                (long)labOrder++]];
        }
        if (!uefiGPT) {
            [labConfigCmds addObject:[NSString stringWithFormat:
                @"<RunSynchronousCommand wcm:action=\"add\"><Order>%ld</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>",
                (long)labOrder++]];
        }
        if (memoryMiB > 0 && memoryMiB < 4096) {
            [labConfigCmds addObject:[NSString stringWithFormat:
                @"<RunSynchronousCommand wcm:action=\"add\"><Order>%ld</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>",
                (long)labOrder++]];
        }
        if (diskGiB > 0 && diskGiB < 64) {
            [labConfigCmds addObject:[NSString stringWithFormat:
                @"<RunSynchronousCommand wcm:action=\"add\"><Order>%ld</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassStorageCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>",
                (long)labOrder++]];
        }
    }
    NSString *bypassBlock = labConfigCmds.count
        ? [NSString stringWithFormat:@"<RunSynchronous>%@</RunSynchronous>", [labConfigCmds componentsJoinedByString:@""]]
        : @"";

    NSMutableArray<NSString *> *specializeCmds = [NSMutableArray array];
    NSInteger specOrder = 1;
    if (effectiveBuild >= 10240) {
        [specializeCmds addObject:[NSString stringWithFormat:
            @"<RunSynchronousCommand wcm:action=\"add\"><Order>%ld</Order><Description>Offline Local Account OOBE</Description><Path>reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>",
            (long)specOrder++]];
    }
    if (includeExpressHook) {
        // P0-1: Copy stage-express.cmd to local disk FIRST before invoking it so the
        // running batch file never depends on optical media remaining mounted.
        // Split into 2 ordered commands so each <Path> stays well below Microsoft's
        // 259-character (MAX_PATH - 1) RunSynchronousCommand/Path XSD schema limit.
        NSString *copyStagePath = @"cmd /c \"for %d in (D E F G H I J) do @if exist %d:\\VAG_EXPRESS.TAG (md %SystemDrive%\\vag\\express 2>nul & copy /y %d:\\express\\stage-express.cmd %SystemDrive%\\vag\\express\\stage-express.cmd >nul)\"";
        NSString *runStagePath = @"cmd /c \"for %d in (D E F G H I J) do @if exist %d:\\VAG_EXPRESS.TAG call %SystemDrive%\\vag\\express\\stage-express.cmd %d:\"";
        [specializeCmds addObject:[NSString stringWithFormat:
            @"<RunSynchronousCommand wcm:action=\"add\"><Order>%ld</Order><Description>Copy ChimeraVM Express Staging Script</Description><Path>%@</Path></RunSynchronousCommand>",
            (long)specOrder++, VIMWindowsEscapeXML(copyStagePath)]];
        [specializeCmds addObject:[NSString stringWithFormat:
            @"<RunSynchronousCommand wcm:action=\"add\"><Order>%ld</Order><Description>Stage ChimeraVM Express Post-Install</Description><Path>%@</Path></RunSynchronousCommand>",
            (long)specOrder++, VIMWindowsEscapeXML(runStagePath)]];
    }
    NSString *specializeExtra = specializeCmds.count
        ? [NSString stringWithFormat:
           @"\r\n    <component name=\"Microsoft-Windows-Deployment\" processorArchitecture=\"%@\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
            "      <RunSynchronous>%@</RunSynchronous>\r\n"
            "    </component>", xmlArch, [specializeCmds componentsJoinedByString:@""]]
        : @"";

    NSString *firstLogonBlock = @"";
    if (includeExpressHook) {
        // Split into 2 ordered SynchronousCommand entries so every <CommandLine> stays well
        // below Microsoft's 259-character (MAX_PATH - 1) FirstLogonCommands/CommandLine XSD limit.
        NSString *fallbackStageCmd = @"cmd /c \"if not exist %SystemDrive%\\vag\\express\\post-install.cmd for %d in (D E F G H I J) do @if exist %d:\\VAG_EXPRESS.TAG call %d:\\express\\stage-express.cmd %d:\"";
        NSString *runPostInstallCmd = @"cmd /c \"if exist %SystemDrive%\\vag\\express\\post-install.cmd call %SystemDrive%\\vag\\express\\post-install.cmd %SystemDrive%\\vag\"";
        firstLogonBlock = [NSString stringWithFormat:
            @"\r\n      <FirstLogonCommands>"
             "<SynchronousCommand wcm:action=\"add\"><Order>1</Order><Description>Fallback Stage ChimeraVM Express</Description><CommandLine>%@</CommandLine></SynchronousCommand>"
             "<SynchronousCommand wcm:action=\"add\"><Order>2</Order><Description>ChimeraVM Express Post-Install</Description><CommandLine>%@</CommandLine></SynchronousCommand>"
             "</FirstLogonCommands>",
            VIMWindowsEscapeXML(fallbackStageCmd), VIMWindowsEscapeXML(runPostInstallCmd)];
    }

    BOOL passPlainText = YES;
    NSString *encodedPass = VIMWindowsEncodeAutounattendPassword(safePass, &passPlainText);
    NSString *plainTextTag = passPlainText ? @"true" : @"false";
    // P1-4: Non-empty password with AutoLogon OFF uses a temporary LogonCount=8 bridge so
    // post-install updates, drivers, and WinSAT can finish before --finalize-express disables AutoLogon.
    NSInteger logonCount = (!safePass.length || autoLogon) ? 9999999 : 8;

    NSString *escUser = VIMWindowsEscapeXML(safeUser);
    NSString *escPass = VIMWindowsEscapeXML(encodedPass);
    NSString *escLang = VIMWindowsEscapeXML(lang);
    NSString *escIn = VIMWindowsEscapeXML(inputLocale);
    NSString *escTZ = VIMWindowsEscapeXML(tz);

    return [NSString stringWithFormat:
        @"<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
         "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\r\n"
         "  <settings pass=\"windowsPE\">\r\n"
         "    <component name=\"Microsoft-Windows-International-Core-WinPE\" processorArchitecture=\"%@\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <SetupUILanguage><UILanguage>%@</UILanguage></SetupUILanguage>\r\n"
         "      <InputLocale>%@</InputLocale><SystemLocale>%@</SystemLocale><UILanguage>%@</UILanguage><UserLocale>%@</UserLocale>\r\n"
         "    </component>\r\n"
         "    <component name=\"Microsoft-Windows-Setup\" processorArchitecture=\"%@\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <DiskConfiguration><Disk wcm:action=\"add\"><DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>%@</Disk><WillShowUI>OnError</WillShowUI></DiskConfiguration>\r\n"
         "      <ImageInstall><OSImage><InstallFrom><MetaData wcm:action=\"add\"><Key>/IMAGE/INDEX</Key><Value>%ld</Value></MetaData></InstallFrom>"
         "<InstallTo><DiskID>0</DiskID><PartitionID>%ld</PartitionID></InstallTo><WillShowUI>OnError</WillShowUI></OSImage></ImageInstall>\r\n"
         "      <UserData><AcceptEula>true</AcceptEula><FullName>%@</FullName><Organization>ChimeraVM</Organization>%@</UserData>\r\n"
         "      %@\r\n"
         "    </component>\r\n"
         "  </settings>\r\n"
         "  <settings pass=\"specialize\">\r\n"
         "    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"%@\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <ComputerName>*</ComputerName>\r\n"
         "      <TimeZone>%@</TimeZone>\r\n"
         "    </component>%@\r\n"
         "  </settings>\r\n"
         "  <settings pass=\"oobeSystem\">\r\n"
         "    <component name=\"Microsoft-Windows-International-Core\" processorArchitecture=\"%@\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <InputLocale>%@</InputLocale><SystemLocale>%@</SystemLocale><UILanguage>%@</UILanguage><UserLocale>%@</UserLocale>\r\n"
         "    </component>\r\n"
         "    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"%@\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <OOBE>%@</OOBE>\r\n"
         "      <UserAccounts><LocalAccounts><LocalAccount wcm:action=\"add\"><Name>%@</Name><DisplayName>%@</DisplayName><Group>Administrators</Group><Password><Value>%@</Value><PlainText>%@</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts>\r\n"
         "      <AutoLogon><Enabled>true</Enabled><LogonCount>%ld</LogonCount><Username>%@</Username><Password><Value>%@</Value><PlainText>%@</PlainText></Password></AutoLogon>%@\r\n"
         "    </component>\r\n"
         "  </settings>\r\n"
         "</unattend>\r\n",
        xmlArch, escLang, escIn, escLang, escLang, escLang,
        xmlArch, diskBlock, (long)MAX((NSInteger)1, imageIndex), (long)installPartID, escUser, keyBlock, bypassBlock,
        xmlArch, escTZ, specializeExtra,
        xmlArch, escIn, escLang, escLang, escLang,
        xmlArch, oobeBody, escUser, escUser, escPass, plainTextTag, (long)logonCount, escUser, escPass, plainTextTag, firstLogonBlock];
}

static inline NSString *VIMWindowsRenderAutounattendXMLFull(NSString *guest,
                                                            NSString *arch,
                                                            NSUInteger build,
                                                            NSInteger imageIndex,
                                                            NSString * _Nullable editionID,
                                                            NSString * _Nullable channel,
                                                            NSString * _Nullable language,
                                                            NSString *username,
                                                            NSString * _Nullable password,
                                                            BOOL autoLogon,
                                                            NSString * _Nullable userProductKey,
                                                            BOOL uefiGPT,
                                                            BOOL isServer,
                                                            BOOL includeExpressHook) {
    return VIMWindowsRenderAutounattendXMLWithHardware(guest, arch, build, imageIndex, editionID, channel,
                                                       language, username, password, autoLogon, userProductKey,
                                                       uefiGPT, uefiGPT, 0, 0, isServer, includeExpressHook);
}

static inline NSString *VIMWindowsRenderAutounattendXMLWithOptions(NSString *guest,
                                                               NSString *arch,
                                                               NSUInteger build,
                                                               NSInteger imageIndex,
                                                               NSString * _Nullable editionID,
                                                               NSString * _Nullable language,
                                                               NSString *username,
                                                               NSString * _Nullable password,
                                                               BOOL uefiGPT,
                                                               BOOL isServer,
                                                               BOOL includeExpressHook) {
    return VIMWindowsRenderAutounattendXMLFull(guest, arch, build, imageIndex, editionID, nil,
                                               language, username, password, YES, nil,
                                               uefiGPT, isServer, includeExpressHook);
}

static inline NSString *VIMWindowsRenderAutounattendXML(NSString *guest,
                                                    NSString *arch,
                                                    NSUInteger build,
                                                    NSInteger imageIndex,
                                                    NSString * _Nullable editionID,
                                                    NSString * _Nullable language,
                                                    NSString *username,
                                                    NSString * _Nullable password,
                                                    BOOL uefiGPT,
                                                    BOOL isServer) {
    return VIMWindowsRenderAutounattendXMLWithOptions(guest, arch, build, imageIndex, editionID,
                                                      language, username, password, uefiGPT, isServer, NO);
}

/// Resolves the directory containing ExpressInstall batch templates (`stage-express.cmd`,
/// `post-install.cmd`, `xp-post-install.cmd`) from the app bundle or dev checkout.
static inline NSString * _Nullable VIMWindowsExpressTemplatesDirectory(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    NSString *resPath = NSBundle.mainBundle.resourcePath;
    if (resPath.length) {
        [candidates addObject:[resPath stringByAppendingPathComponent:@"Support/ExpressInstall"]];
        [candidates addObject:[resPath stringByAppendingPathComponent:@"ExpressInstall"]];
        [candidates addObject:resPath];
    }
    NSString *envDir = NSProcessInfo.processInfo.environment[@"VAG_EXPRESS_TEMPLATES_DIR"];
    if (envDir.length) {
        [candidates addObject:envDir];
    }
    NSString *cwd = fm.currentDirectoryPath;
    if (cwd.length) {
        [candidates addObject:[cwd stringByAppendingPathComponent:@"Source/VirtualIntelMac/Support/ExpressInstall"]];
        [candidates addObject:[cwd stringByAppendingPathComponent:@"Source/tools/ExpressInstall"]];
    }
    for (NSString *dir in candidates) {
        if ([fm isReadableFileAtPath:[dir stringByAppendingPathComponent:@"stage-express.cmd"]] &&
            [fm isReadableFileAtPath:[dir stringByAppendingPathComponent:@"post-install.cmd"]]) {
            return dir;
        }
    }
    return nil;
}

/// Returns YES when offline Windows updates are injected natively into WinPE
/// `<servicing>` ("Installing updates" during Windows Setup) rather than run
/// post-boot via `post-install.cmd` Phase 1. Empirically proven 3/3 PASS on
/// Windows 7 SP1 (`7601`); strictly NO on Vista SP2 (`6002`), which stays on
/// online `pkgmgr.exe`.
static inline BOOL VIMWindowsUsesWinPEServicing(NSString * _Nullable guest, NSUInteger build) {
    NSString *g = [(guest ?: @"") lowercaseString];
    return [g isEqualToString:@"win7"] && build == VIMWindowsBuildWin7SP1;
}

static inline BOOL VIMWindowsIsSafeServicingCabFilename(NSString * _Nullable name) {
    if (!name.length || name.length > 60) return NO;
    if ([name isEqualToString:@"."] || [name isEqualToString:@".."] || [name containsString:@".."]) return NO;
    NSString *lower = name.lowercaseString;
    if (![lower hasSuffix:@".cab"] || [lower containsString:@"wsusscan"]) return NO;
    for (NSUInteger i = 0; i < name.length; i++) {
        unichar ch = [name characterAtIndex:i];
        BOOL ok = ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                   (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-');
        if (!ok) return NO;
    }
    return YES;
}

static inline BOOL VIMWindowsIsSafeServicingAttrValue(NSString * _Nullable val) {
    if (!val.length || val.length > 160) return NO;
    for (NSUInteger i = 0; i < val.length; i++) {
        unichar ch = [val characterAtIndex:i];
        if (ch < 0x21 || ch > 0x7E || ch == '<' || ch == '>' || ch == '"' || ch == '\'' || ch == '&') {
            return NO;
        }
    }
    return YES;
}

/// Extracts the inner Windows update `.cab` and Microsoft's embedded `<assemblyIdentity>`
/// metadata from an `.msu` package using macOS inbox `/usr/bin/bsdtar` (zero Homebrew deps).
/// Returns NO (without breaking Express ISO creation) if the input is not a valid MSU.
static inline BOOL VIMWindowsExtractServicingPackageFromMSU(NSString *msuPath,
                                                            NSString *destServicingDir,
                                                            NSString * _Nullable * _Nullable outCabFilename,
                                                            NSDictionary<NSString *, NSString *> * _Nullable * _Nullable outIdentity,
                                                            unsigned long long * _Nullable outCabBytes) {
    if (!msuPath.length || !destServicingDir.length) return NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm isReadableFileAtPath:msuPath] || ![fm isExecutableFileAtPath:@"/usr/bin/bsdtar"]) return NO;

    NSString *extractDir = [NSTemporaryDirectory() stringByAppendingPathComponent:[@"vag-msu-ex-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    if (![fm createDirectoryAtPath:extractDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil]) {
        return NO;
    }
    (void)chmod(extractDir.fileSystemRepresentation, 0700);
    BOOL ok = NO;
    @try {
        NSTask *tar = [NSTask new];
        tar.executableURL = [NSURL fileURLWithPath:@"/usr/bin/bsdtar"];
        tar.arguments = @[@"-xf", msuPath, @"-C", extractDir];
        tar.standardOutput = [NSFileHandle fileHandleWithNullDevice];
        tar.standardError = [NSFileHandle fileHandleWithNullDevice];
        if (![tar launchAndReturnError:nil]) return NO;
        [tar waitUntilExit];
        if (tar.terminationStatus != 0) return NO;

        NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:extractDir error:nil];
        if (!items.count) return NO;

        NSMutableArray<NSString *> *cabs = [NSMutableArray array];
        NSMutableArray<NSString *> *xmls = [NSMutableArray array];
        for (NSString *entry in items) {
            NSString *full = [extractDir stringByAppendingPathComponent:entry];
            NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
            if (![attrs[NSFileType] isEqualToString:NSFileTypeRegular]) continue;
            NSString *lower = entry.lowercaseString;
            if ([lower hasSuffix:@".cab"] && ![lower containsString:@"wsusscan"]) {
                [cabs addObject:entry];
            } else if ([lower hasSuffix:@".xml"]) {
                [xmls addObject:entry];
            }
        }
        if (cabs.count != 1 || xmls.count != 1) return NO;

        NSString *cabName = cabs[0];
        if (!VIMWindowsIsSafeServicingCabFilename(cabName)) return NO;

        NSData *xmlData = [NSData dataWithContentsOfFile:[extractDir stringByAppendingPathComponent:xmls[0]]];
        if (!xmlData.length) return NO;
        NSXMLDocument *doc = [[NSXMLDocument alloc] initWithData:xmlData options:NSXMLNodeLoadExternalEntitiesNever error:nil];
        if (!doc) return NO;
        NSArray<NSXMLNode *> *identNodes = [doc nodesForXPath:@"//*[local-name()='assemblyIdentity']" error:nil];
        if (!identNodes.count || ![identNodes[0] isKindOfClass:NSXMLElement.class]) return NO;
        NSXMLElement *identEl = (NSXMLElement *)identNodes[0];

        NSArray<NSString *> *reqKeys = @[@"name", @"version", @"language", @"processorArchitecture", @"publicKeyToken"];
        NSMutableDictionary<NSString *, NSString *> *ident = [NSMutableDictionary dictionaryWithCapacity:6];
        for (NSString *k in reqKeys) {
            NSString *v = [identEl attributeForName:k].stringValue;
            if (!VIMWindowsIsSafeServicingAttrValue(v)) return NO;
            ident[k] = v;
        }
        NSString *buildType = [identEl attributeForName:@"buildType"].stringValue;
        if (buildType.length) {
            if (!VIMWindowsIsSafeServicingAttrValue(buildType)) return NO;
            ident[@"buildType"] = buildType;
        }

        NSString *srcCab = [extractDir stringByAppendingPathComponent:cabName];
        NSString *dstCab = [destServicingDir stringByAppendingPathComponent:cabName];
        if ([fm fileExistsAtPath:dstCab]) return NO;
        if (![fm copyItemAtPath:srcCab toPath:dstCab error:nil]) return NO;
        (void)chmod(dstCab.fileSystemRepresentation, 0644);

        NSDictionary *cabAttrs = [fm attributesOfItemAtPath:dstCab error:nil];
        unsigned long long cabBytes = [cabAttrs[NSFileSize] unsignedLongLongValue];
        if (cabBytes == 0) return NO;

        if (outCabFilename) *outCabFilename = cabName;
        if (outIdentity) *outIdentity = [ident copy];
        if (outCabBytes) *outCabBytes = cabBytes;
        ok = YES;
    } @finally {
        [fm removeItemAtPath:extractDir error:nil];
    }
    return ok;
}

/// Injects top-level `<servicing>` packages and `<UseConfigurationSet>true</UseConfigurationSet>`
/// into a rendered `Autounattend.xml` string so Windows Setup applies updates natively during
/// WinPE's "Installing updates" step. Returns nil if the input XML lacks expected anchors.
static inline NSString * _Nullable VIMWindowsInjectServicingIntoAutounattendXML(NSString *xml,
                                                                                NSArray<NSDictionary<NSString *, id> *> *servicingPackages) {
    if (!xml.length || !servicingPackages.count) return xml;
    if ([xml containsString:@"<servicing>"] || [xml containsString:@"<UseConfigurationSet>"]) {
        return xml;
    }
    NSRange winpeRange = [xml rangeOfString:@"<settings pass=\"windowsPE\">"];
    NSRange userDataRange = [xml rangeOfString:@"<UserData>"];
    if (winpeRange.location == NSNotFound || userDataRange.location == NSNotFound) {
        return nil;
    }

    NSMutableString *servicingBlock = [NSMutableString stringWithString:@"  <servicing>\r\n"];
    NSArray<NSString *> *attrOrder = @[@"name", @"version", @"language", @"processorArchitecture", @"publicKeyToken", @"buildType"];
    for (NSDictionary<NSString *, id> *pkg in servicingPackages) {
        NSString *cabName = [pkg[@"cabFilename"] isKindOfClass:NSString.class] ? pkg[@"cabFilename"] : nil;
        NSDictionary *ident = [pkg[@"identity"] isKindOfClass:NSDictionary.class] ? pkg[@"identity"] : nil;
        if (!VIMWindowsIsSafeServicingCabFilename(cabName) || !ident.count) return nil;
        NSMutableArray<NSString *> *attrPairs = [NSMutableArray arrayWithCapacity:6];
        for (NSString *k in attrOrder) {
            NSString *v = [ident[k] isKindOfClass:NSString.class] ? ident[k] : nil;
            if (!v.length) continue;
            [attrPairs addObject:[NSString stringWithFormat:@"%@=\"%@\"", k, VIMWindowsEscapeXML(v)]];
        }
        if (attrPairs.count < 5) return nil;
        NSString *loc = [NSString stringWithFormat:@"%%configsetroot%%\\servicing\\%@", cabName];
        if (loc.length > 259) return nil;
        [servicingBlock appendFormat:
            @"    <package action=\"install\">\r\n"
             "      <assemblyIdentity %@ />\r\n"
             "      <source location=\"%@\" />\r\n"
             "    </package>\r\n",
            [attrPairs componentsJoinedByString:@" "], VIMWindowsEscapeXML(loc)];
    }
    [servicingBlock appendString:@"  </servicing>\r\n"];

    // Apply edits from back to front so earlier ranges stay valid.
    NSMutableString *result = [xml mutableCopy];
    [result insertString:@"<UseConfigurationSet>true</UseConfigurationSet>" atIndex:userDataRange.location];
    NSRange lineStart = [result rangeOfString:@"\n" options:NSBackwardsSearch range:NSMakeRange(0, winpeRange.location)];
    NSUInteger insertIdx = (lineStart.location != NSNotFound) ? (lineStart.location + 1) : winpeRange.location;
    [result insertString:servicingBlock atIndex:insertIdx];
    return [result copy];
}

/// Unified Express Setup ISO generator (GUI + CLI parity) with P1-5 zero-TOCTOU
/// `0700` staging directory, `0600` file permissions BEFORE move into `outputISOURL`,
/// `NSURLIsExcludedFromBackupKey = @YES`, `VAG_KEEP_AUTOLOGON` / `VAG_ENABLE_AERO`,
/// and automatic Win7 SP1 WinPE `<servicing>` injection (with seamless online fallback).
static inline BOOL VIMWindowsCreateExpressISOWithServicingOptions(NSString *xml,
                                                                  NSString *guest,
                                                                  NSString *arch,
                                                                  NSUInteger build,
                                                                  NSString * _Nullable username,
                                                                  BOOL keepAutoLogon,
                                                                  BOOL enableAero,
                                                                  NSString * _Nullable guestToolsISOPath,
                                                                  NSArray<NSDictionary<NSString *, id> *> * _Nullable stagedUpdates,
                                                                  NSString * _Nullable templatesDirOverride,
                                                                  NSURL *outputISOURL,
                                                                  BOOL * _Nullable outUsedWinPEServicing,
                                                                  NSError * _Nullable * _Nullable error) {
    if (outUsedWinPEServicing) *outUsedWinPEServicing = NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:[@"vag-express-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSString *tmpDir = [tmpRoot stringByAppendingPathComponent:@"content"];
    NSString *stagedISOPath = [tmpRoot stringByAppendingPathComponent:@"express-setup.iso"];
    NSDictionary *privateDirAttrs = @{NSFilePosixPermissions: @0700};
    if (![fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:privateDirAttrs error:error]) return NO;
    (void)chmod(tmpRoot.fileSystemRepresentation, 0700);
    if (![fm createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:privateDirAttrs error:error]) {
        [fm removeItemAtPath:tmpRoot error:nil];
        return NO;
    }
    BOOL ok = NO;
    BOOL usedWinPEServicing = NO;
    NSString *mountedToolsDir = nil;
    @try {
        NSString *effectiveXML = xml;

        if (stagedUpdates.count > 0) {
            // Validate every staged update entry first (fail-closed on bad metadata / Joliet 60-char rule).
            NSMutableArray<NSDictionary<NSString *, id> *> *validatedUpdates = [NSMutableArray arrayWithCapacity:stagedUpdates.count];
            NSUInteger fallbackIdx = 0;
            for (NSDictionary<NSString *, id> *u in stagedUpdates) {
                fallbackIdx++;
                NSString *srcPath = [u[@"localPath"] isKindOfClass:NSString.class] ? u[@"localPath"] : @"";
                NSString *isoName = [u[@"isoFilename"] isKindOfClass:NSString.class] ? u[@"isoFilename"] : @"";
                NSString *kb = [u[@"kb"] isKindOfClass:NSString.class] ? u[@"kb"] : @"";
                NSString *sha = [u[@"sha256"] isKindOfClass:NSString.class] ? u[@"sha256"] : @"";
                NSNumber *orderNum = [u[@"order"] isKindOfClass:NSNumber.class] ? u[@"order"] : @(fallbackIdx);
                NSNumber *bytesNum = [u[@"bytes"] isKindOfClass:NSNumber.class] ? u[@"bytes"] : @0;
                BOOL badIsoName = (!isoName.length || isoName.length > 60 ||
                                   [isoName isEqualToString:@"."] || [isoName isEqualToString:@".."] ||
                                   [isoName containsString:@"/"] || [isoName containsString:@"\\"] ||
                                   [isoName containsString:@".."]);
                if (!srcPath.length || badIsoName) {
                    if (error) {
                        *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:2
                                                 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.invalid-staged-update", @"Invalid update file or unsupported filename.")}];
                    }
                    return NO;
                }
                [validatedUpdates addObject:@{
                    @"localPath": srcPath,
                    @"isoFilename": isoName,
                    @"kb": kb,
                    @"sha256": sha.lowercaseString,
                    @"order": orderNum,
                    @"bytes": bytesNum,
                }];
            }
            [validatedUpdates sortUsingComparator:^NSComparisonResult(NSDictionary<NSString *, id> *a, NSDictionary<NSString *, id> *b) {
                NSInteger oa = [a[@"order"] integerValue];
                NSInteger ob = [b[@"order"] integerValue];
                if (oa != ob) return oa < ob ? NSOrderedAscending : NSOrderedDescending;
                return [(NSString *)a[@"kb"] compare:(NSString *)b[@"kb"]];
            }];

            NSString *updatesDir = [tmpDir stringByAppendingPathComponent:@"updates"];
            if (![fm createDirectoryAtPath:updatesDir withIntermediateDirectories:YES attributes:privateDirAttrs error:error]) return NO;

            NSMutableArray<NSDictionary<NSString *, id> *> *servicingPackages = [NSMutableArray array];
            if (VIMWindowsUsesWinPEServicing(guest, build) && xml.length > 0) {
                NSString *servicingDir = [tmpDir stringByAppendingPathComponent:@"servicing"];
                if ([fm createDirectoryAtPath:servicingDir withIntermediateDirectories:YES attributes:privateDirAttrs error:nil]) {
                    BOOL allExtracted = YES;
                    for (NSDictionary<NSString *, id> *u in validatedUpdates) {
                        NSString *cabName = nil;
                        NSDictionary<NSString *, NSString *> *ident = nil;
                        unsigned long long cabBytes = 0;
                        if (!VIMWindowsExtractServicingPackageFromMSU(u[@"localPath"], servicingDir, &cabName, &ident, &cabBytes)) {
                            allExtracted = NO;
                            break;
                        }
                        [servicingPackages addObject:@{
                            @"order": u[@"order"],
                            @"kb": u[@"kb"],
                            @"isoFilename": u[@"isoFilename"],
                            @"cabFilename": cabName,
                            @"servicingPath": [@"servicing/" stringByAppendingString:cabName],
                            @"packageName": ident[@"name"] ?: @"",
                            @"identity": ident,
                            @"sha256": u[@"sha256"],
                            @"bytes": @(cabBytes),
                        }];
                    }
                    if (allExtracted && servicingPackages.count == validatedUpdates.count) {
                        NSString *injected = VIMWindowsInjectServicingIntoAutounattendXML(xml, servicingPackages);
                        if (injected.length > 0) {
                            effectiveXML = injected;
                            usedWinPEServicing = YES;
                        }
                    }
                    if (!usedWinPEServicing) {
                        [fm removeItemAtPath:servicingDir error:nil];
                        [servicingPackages removeAllObjects];
                    }
                }
            }

            NSMutableArray<NSDictionary<NSString *, id> *> *manifestEntries = [NSMutableArray arrayWithCapacity:validatedUpdates.count];
            if (usedWinPEServicing) {
                NSMutableString *orderText = [NSMutableString string];
                for (NSDictionary<NSString *, id> *sp in servicingPackages) {
                    [manifestEntries addObject:@{
                        @"order": sp[@"order"],
                        @"kb": sp[@"kb"],
                        @"isoFilename": sp[@"isoFilename"],
                        @"cabFilename": sp[@"cabFilename"],
                        @"servicingPath": sp[@"servicingPath"],
                        @"packageName": sp[@"packageName"],
                        @"sha256": sp[@"sha256"],
                        @"bytes": sp[@"bytes"],
                    }];
                    [orderText appendFormat:@"%02ld|%@|%@|%@\r\n",
                        (long)[sp[@"order"] integerValue], sp[@"kb"], sp[@"packageName"], sp[@"cabFilename"]];
                }
                if (![orderText writeToFile:[updatesDir stringByAppendingPathComponent:@"servicing-order.txt"]
                                 atomically:YES encoding:NSASCIIStringEncoding error:error]) return NO;
            } else {
                for (NSDictionary<NSString *, id> *u in validatedUpdates) {
                    NSString *dstFile = [updatesDir stringByAppendingPathComponent:u[@"isoFilename"]];
                    if (![fm copyItemAtPath:u[@"localPath"] toPath:dstFile error:error]) return NO;
                    [manifestEntries addObject:@{
                        @"order": u[@"order"],
                        @"kb": u[@"kb"],
                        @"isoFilename": u[@"isoFilename"],
                        @"sha256": u[@"sha256"],
                        @"bytes": u[@"bytes"],
                    }];
                }
            }
            NSDictionary *manifest = @{
                @"schemaVersion": @1,
                @"guest": guest ?: @"win7",
                @"arch": arch ?: @"x64",
                @"build": @(build),
                @"servicingMode": usedWinPEServicing ? @"winpe" : @"online",
                @"updates": manifestEntries,
            };
            NSData *manifestData = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingPrettyPrinted error:error];
            if (!manifestData) return NO;
            if (![manifestData writeToFile:[updatesDir stringByAppendingPathComponent:@"manifest.json"] options:NSDataWritingAtomic error:error]) return NO;
        }

        NSString *xmlPath = [tmpDir stringByAppendingPathComponent:@"Autounattend.xml"];
        if (![effectiveXML writeToFile:xmlPath atomically:YES encoding:NSUTF8StringEncoding error:error]) return NO;

        NSString *templatesDir = templatesDirOverride.length ? templatesDirOverride : VIMWindowsExpressTemplatesDirectory();
        if (templatesDir.length) {
            NSString *expressDir = [tmpDir stringByAppendingPathComponent:@"express"];
            if (![fm createDirectoryAtPath:expressDir withIntermediateDirectories:YES attributes:privateDirAttrs error:error]) return NO;
            NSString *tagText = [NSString stringWithFormat:
                @"Product=VirtualAeroGlassExpress\r\nGuest=%@\r\nArch=%@\r\nBuild=%lu\r\n",
                guest ?: @"win7", arch ?: @"x64", (unsigned long)build];
            if (![tagText writeToFile:[tmpDir stringByAppendingPathComponent:@"VAG_EXPRESS.TAG"]
                           atomically:YES encoding:NSASCIIStringEncoding error:error]) return NO;
            for (NSString *tpl in @[@"stage-express.cmd", @"post-install.cmd"]) {
                NSString *src = [templatesDir stringByAppendingPathComponent:tpl];
                if (![fm isReadableFileAtPath:src]) continue;
                NSString *content = [NSString stringWithContentsOfFile:src encoding:NSUTF8StringEncoding error:error];
                if (!content) return NO;
                content = [content stringByReplacingOccurrencesOfString:@"\r\n" withString:@"\n"];
                content = [content stringByReplacingOccurrencesOfString:@"\n" withString:@"\r\n"];
                if (![content writeToFile:[expressDir stringByAppendingPathComponent:tpl]
                               atomically:YES encoding:NSUTF8StringEncoding error:error]) return NO;
            }
            NSMutableString *cleanUser = [NSMutableString stringWithCapacity:username.length];
            for (NSUInteger i = 0; i < username.length; i++) {
                unichar ch = [username characterAtIndex:i];
                if (ch >= 0x20 && ch < 0x7F && ch != '"' && ch != '\r' && ch != '\n' &&
                    ch != '&' && ch != '|' && ch != '<' && ch != '>' && ch != '^' && ch != '%' && ch != '!') {
                    [cleanUser appendFormat:@"%C", ch];
                }
            }
            NSString *trimmedUser = [cleanUser stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            NSString *safeUser = trimmedUser.length ? trimmedUser : @"User";
            BOOL hasUpdates = stagedUpdates.count > 0;
            NSString *cfg = [NSString stringWithFormat:
                @"# ChimeraVM Express Post-Install Configuration\r\n"
                 "VAG_GUEST=%@\r\n"
                 "VAG_ARCH=%@\r\n"
                 "VAG_BUILD=%lu\r\n"
                 "VAG_GUEST_TOOLS=%@\r\n"
                 "VAG_WITH_HARNESS=0\r\n"
                 "VAG_DEV_PROFILE=0\r\n"
                 "VAG_COMPACT_OS=off\r\n"
                 "VAG_CLEANUP_DISM=0\r\n"
                 "VAG_AUTO_REBOOT=1\r\n"
                 "VAG_HAS_UPDATES=%d\r\n"
                 "VAG_WINPE_SERVICING=%d\r\n"
                 "VAG_KEEP_AUTOLOGON=%d\r\n"
                 "VAG_ENABLE_AERO=%d\r\n"
                 "VAG_USERNAME=%@\r\n",
                guest ?: @"win7", arch ?: @"x64", (unsigned long)build,
                guestToolsISOPath.length ? @"auto" : @"skip",
                hasUpdates ? 1 : 0,
                usedWinPEServicing ? 1 : 0,
                keepAutoLogon ? 1 : 0,
                enableAero ? 1 : 0,
                safeUser];
            if (![cfg writeToFile:[expressDir stringByAppendingPathComponent:@"express.cfg"]
                       atomically:YES encoding:NSUTF8StringEncoding error:error]) return NO;
        }

        if (guestToolsISOPath.length && [fm isReadableFileAtPath:guestToolsISOPath]) {
            NSString *toolsDest = [tmpDir stringByAppendingPathComponent:@"tools"];
            BOOL isDir = NO;
            if ([fm fileExistsAtPath:guestToolsISOPath isDirectory:&isDir] && isDir) {
                if (![fm copyItemAtPath:guestToolsISOPath toPath:toolsDest error:error]) return NO;
            } else {
                mountedToolsDir = [NSTemporaryDirectory() stringByAppendingPathComponent:[@"vag-gt-mnt-" stringByAppendingString:NSUUID.UUID.UUIDString]];
                if (![fm createDirectoryAtPath:mountedToolsDir withIntermediateDirectories:YES attributes:privateDirAttrs error:error]) return NO;
                NSTask *attach = [NSTask new];
                attach.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
                attach.arguments = @[@"attach", @"-readonly", @"-nobrowse", @"-noidme", @"-mountpoint", mountedToolsDir, guestToolsISOPath];
                attach.standardOutput = [NSPipe pipe];
                attach.standardError = [NSPipe pipe];
                if (![attach launchAndReturnError:error]) return NO;
                [attach waitUntilExit];
                if (attach.terminationStatus != 0) {
                    if (error && !*error) {
                        *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:3
                                                 userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.tools-iso-mount-failed", @"Could not mount the Guest Tools disc image while building Express Setup media.")}];
                    }
                    return NO;
                }
                if (![fm copyItemAtPath:mountedToolsDir toPath:toolsDest error:error]) return NO;
            }
            if ([fm fileExistsAtPath:toolsDest]) {
                [fm setAttributes:@{NSFilePosixPermissions: @0755} ofItemAtPath:toolsDest error:nil];
                NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:toolsDest];
                for (NSString *rel in en) {
                    NSString *full = [toolsDest stringByAppendingPathComponent:rel];
                    BOOL subDir = NO;
                    if ([fm fileExistsAtPath:full isDirectory:&subDir]) {
                        [fm setAttributes:@{NSFilePosixPermissions: subDir ? @0755 : @0644} ofItemAtPath:full error:nil];
                    }
                }
            }
        }

        // P1-5 zero-TOCTOU: build ISO inside our 0700 tmpRoot, chmod 0600 BEFORE moving out.
        NSTask *task = [NSTask new];
        task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
        task.arguments = @[@"makehybrid", @"-iso", @"-joliet", @"-default-volume-name", @"VAG_EXPRESS",
                           @"-o", stagedISOPath, tmpDir];
        task.standardOutput = [NSPipe pipe];
        task.standardError = [NSPipe pipe];
        if (![task launchAndReturnError:error]) return NO;
        [task waitUntilExit];
        if (task.terminationStatus != 0 || ![fm isReadableFileAtPath:stagedISOPath]) {
            if (error && !*error) {
                *error = [NSError errorWithDomain:@"ChimeraVM.Express" code:1
                                         userInfo:@{NSLocalizedDescriptionKey: VIMLocalized(@"windows.express.iso-package-failed", @"Could not package Express Setup ISO image.")}];
            }
            return NO;
        }
        if (chmod(stagedISOPath.fileSystemRepresentation, 0600) != 0) {
            if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
            return NO;
        }
        NSURL *outParent = outputISOURL.URLByDeletingLastPathComponent;
        if (![fm createDirectoryAtURL:outParent withIntermediateDirectories:YES attributes:nil error:error]) return NO;
        if (rename(stagedISOPath.fileSystemRepresentation, outputISOURL.path.fileSystemRepresentation) != 0) {
            // Cross-volume fallback: stream into a 0600 temp file in outParent, then atomic rename.
            NSData *isoBytes = [NSData dataWithContentsOfFile:stagedISOPath options:NSDataReadingMappedIfSafe error:error];
            if (!isoBytes || !VIMWindowsWriteProtectedFile(isoBytes, outputISOURL, error)) {
                return NO;
            }
        } else {
            (void)chmod(outputISOURL.path.fileSystemRepresentation, 0600);
            [outputISOURL setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
        }
        ok = [fm isReadableFileAtPath:outputISOURL.path];
        if (ok && outUsedWinPEServicing) *outUsedWinPEServicing = usedWinPEServicing;
    } @finally {
        if (mountedToolsDir.length) {
            NSTask *detach = [NSTask new];
            detach.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
            detach.arguments = @[@"detach", @"-force", mountedToolsDir];
            detach.standardOutput = [NSPipe pipe];
            detach.standardError = [NSPipe pipe];
            if ([detach launchAndReturnError:nil]) [detach waitUntilExit];
            [fm removeItemAtPath:mountedToolsDir error:nil];
        }
        [fm removeItemAtPath:tmpRoot error:nil];
    }
    return ok;
}

static inline BOOL VIMWindowsCreateExpressISOWithOptions(NSString *xml,
                                                         NSString *guest,
                                                         NSString *arch,
                                                         NSUInteger build,
                                                         NSString * _Nullable username,
                                                         BOOL keepAutoLogon,
                                                         BOOL enableAero,
                                                         NSString * _Nullable guestToolsISOPath,
                                                         NSArray<NSDictionary<NSString *, id> *> * _Nullable stagedUpdates,
                                                         NSString * _Nullable templatesDirOverride,
                                                         NSURL *outputISOURL,
                                                         NSError * _Nullable * _Nullable error) {
    return VIMWindowsCreateExpressISOWithServicingOptions(xml, guest, arch, build, username,
                                                          keepAutoLogon, enableAero,
                                                          guestToolsISOPath, stagedUpdates,
                                                          templatesDirOverride, outputISOURL,
                                                          NULL, error);
}

static inline BOOL VIMWindowsCreateExpressISO(NSString *xml,
                                          NSString *guest,
                                          NSString *arch,
                                          NSUInteger build,
                                          NSString * _Nullable username,
                                          NSString * _Nullable guestToolsISOPath,
                                          NSArray<NSDictionary<NSString *, id> *> * _Nullable stagedUpdates,
                                          NSString * _Nullable templatesDirOverride,
                                          NSURL *outputISOURL,
                                          NSError * _Nullable * _Nullable error) {
    BOOL enableAero = VIMWindowsShouldEnableAeroForEdition(guest, build, nil, NO);
    return VIMWindowsCreateExpressISOWithOptions(xml, guest, arch, build, username,
                                                 YES, enableAero,
                                                 guestToolsISOPath, stagedUpdates,
                                                 templatesDirOverride, outputISOURL, error);
}

/// Packages `autounattend.xml` into an ISO-9660/Joliet image using `/usr/bin/hdiutil makehybrid`.
static inline BOOL VIMWindowsCreateExpressISOFromXML(NSString *xml, NSURL *outputISOURL, NSError * _Nullable * _Nullable error) {
    return VIMWindowsCreateExpressISO(xml, @"windows", @"x64", 0, nil, nil, nil, @"", outputISOURL, error);
}

/// Renders a Windows XP/2000 `WINNT.SIF` answer file with optional product key injection.
/// Uses `UnattendMode=DefaultHide` so Retail/VLK XP ISOs without a matching key still prompt
/// cleanly instead of failing under `FullUnattended`, and keeps `FullName` pure printable ASCII.
static inline NSString *VIMWindowsRenderXPWinntSIFWithProductKey(NSString *username,
                                                                 NSString * _Nullable password,
                                                                 NSString * _Nullable language,
                                                                 NSString * _Nullable userProductKey) {
    NSString *(^cleanASCII)(NSString *, NSString *) = ^NSString *(NSString *s, NSString *fallback) {
        NSMutableString *out = [NSMutableString stringWithCapacity:s.length];
        for (NSUInteger i = 0; i < s.length; i++) {
            unichar ch = [s characterAtIndex:i];
            if (ch >= 0x20 && ch <= 0x7E && ch != '"') {
                [out appendFormat:@"%C", ch];
            }
        }
        NSString *trimmed = [out stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        return trimmed.length ? trimmed : fallback;
    };
    NSString *user = cleanASCII(username ?: @"", @"User");
    NSString *pass = cleanASCII(password ?: @"", @"");
    NSString *normKey = VIMWindowsNormalizeProductKey(userProductKey, NULL);
    NSString *keyLine = normKey.length ? [NSString stringWithFormat:@"ProductKey=%@\r\n", normKey] : @"";
    NSString *nt5TZ = @"085";
    (void)VIMWindowsTimeZoneForIANA(NSTimeZone.localTimeZone.name, &nt5TZ);
    NSString *lowLang = [(language ?: @"en-US") lowercaseString];
    NSString *langGroup = [lowLang hasPrefix:@"zh-cn"] ? @"1,10" :
        ([lowLang hasPrefix:@"zh-"] ? @"1,9" : ([lowLang hasPrefix:@"ja-"] ? @"1,7" : ([lowLang hasPrefix:@"ko-"] ? @"1,8" : @"1")));
    NSString *locHex = [lowLang hasPrefix:@"zh-cn"] ? @"00000804" :
        ([lowLang hasPrefix:@"zh-tw"] ? @"00000404" : ([lowLang hasPrefix:@"ja-"] ? @"00000411" : @"00000409"));
    return [NSString stringWithFormat:
        @"[Data]\r\n"
         "AutoPartition=1\r\n"
         "MsDosInitiated=\"0\"\r\n"
         "UnattendedInstall=\"Yes\"\r\n"
         "AutomaticUpdates=no\r\n\r\n"
         "[Unattended]\r\n"
         "UnattendMode=DefaultHide\r\n"
         "UnattendSwitch=\"yes\"\r\n"
         "OemSkipEula=Yes\r\n"
         "OemPreinstall=No\r\n"
         "TargetPath=\\WINDOWS\r\n"
         "FileSystem=ConvertNTFS\r\n"
         "Repartition=No\r\n"
         "WaitForReboot=\"No\"\r\n"
         "DriverSigningPolicy=Ignore\r\n"
         "NonDriverSigningPolicy=Ignore\r\n\r\n"
         "[GuiUnattended]\r\n"
         "AdminPassword=%@\r\n"
         "EncryptedAdminPassword=NO\r\n"
         "OEMSkipRegional=1\r\n"
         "TimeZone=%@\r\n"
         "OEMSkipWelcome=1\r\n"
         "AutoLogon=Yes\r\n"
         "AutoLogonCount=99\r\n\r\n"
         "[UserData]\r\n"
         "%@"
         "FullName=\"%@\"\r\n"
         "OrgName=\"ChimeraVM\"\r\n"
         "ComputerName=*\r\n\r\n"
         "[Display]\r\n"
         "BitsPerPel=32\r\n"
         "Xresolution=1280\r\n"
         "YResolution=800\r\n"
         "Vrefresh=60\r\n\r\n"
         "[RegionalSettings]\r\n"
         "LanguageGroup=%@\r\n"
         "SystemLocale=%@\r\n"
         "UserLocale=%@\r\n"
         "InputLocale=%@:%@\r\n\r\n"
         "[Identification]\r\n"
         "JoinWorkgroup=WORKGROUP\r\n\r\n"
         "[Networking]\r\n"
         "InstallDefaultComponents=Yes\r\n",
        pass.length ? [NSString stringWithFormat:@"\"%@\"", pass] : @"*",
        nt5TZ, keyLine, user, langGroup, locHex, locHex, [locHex substringFromIndex:4], locHex];
}

static inline NSString *VIMWindowsRenderXPWinntSIF(NSString *username, NSString * _Nullable password, NSString * _Nullable language) {
    return VIMWindowsRenderXPWinntSIFWithProductKey(username, password, language, nil);
}

/// Returns YES when a newly created Windows virtual disk should be pre-initialized
/// with a 4 KiB-aligned (LBA 2048 / 1 MiB) MBR partition table.
/// NT 5.x and pre-reset Longhorn (`build < 5219`, `!hasInboxAHCI`) text-mode Setup
/// aligns new partitions at legacy LBA 63 (31.5 KiB), splitting every 4 KiB NTFS
/// cluster across host APFS and QCOW2 block boundaries. Vista+ (`build >= 5219`)
/// aligns partitions to 1 MiB natively and uses GPT under UEFI.
static inline BOOL VIMWindowsRequiresPrealignedMBR(NSString * _Nullable guest,
                                                   NSDictionary * _Nullable config) {
    return !VIMWindowsCapabilitiesForConfiguration(guest, config).hasInboxAHCI;
}

/// Layout metadata for a 4 KiB-aligned FAT32 (`0x0C`) partition starting at LBA 2048.
typedef struct {
    uint32_t startLBA;
    uint32_t sectorCount;
    uint8_t sectorsPerCluster;
    uint16_t reservedSectors;
    uint32_t fatSectors;
    uint32_t clusterCount;
    uint32_t fat1LBA;
    uint32_t fat2LBA;
} VIMWindowsAlignedFAT32Layout;

/// Computes cylinder-safe, 4 KiB-aligned FAT32 geometry for an NT 5.x virtual disk.
/// Clamps the partition end within whole `255x63` cylinders so Windows XP text-mode
/// Setup (`USETUP.EXE`) never reports Partition 1 larger than Disk 0, and aligns
/// `reservedSectors + 2 * fatSectors` to 8 sectors (4 KiB) with `sectorsPerCluster >= 8`
/// so `FileSystem=ConvertNTFS` (`AUTOCONV.EXE`) preserves 4 KiB NTFS clusters.
static inline BOOL VIMWindowsComputeAlignedFAT32Layout(NSUInteger diskGiB,
                                                       VIMWindowsAlignedFAT32Layout *outLayout) {
    if (diskGiB == 0 || !outLayout) return NO;
    const uint32_t kStartLBA = 2048U;
    const uint64_t kSectorsPerGiB = 2097152ULL; // 1 GiB / 512 B
    const uint64_t kSectorsPerCyl = 255ULL * 63ULL; // 16065
    uint64_t totalSectors = (diskGiB >= 2048UL)
        ? (uint64_t)UINT32_MAX
        : ((uint64_t)diskGiB * kSectorsPerGiB);
    uint64_t cylAlignedEnd = (totalSectors / kSectorsPerCyl) * kSectorsPerCyl;
    if (cylAlignedEnd <= kStartLBA) return NO;
    uint32_t sectorCount = (uint32_t)((cylAlignedEnd - kStartLBA) & ~7ULL);
    if (sectorCount == 0) return NO;

    uint8_t spc = (diskGiB <= 8UL) ? 8U : ((diskGiB <= 16UL) ? 16U : ((diskGiB <= 32UL) ? 32U : 64U));
    const uint16_t rsvd = 32U;
    const uint64_t numFATs = 2ULL;
    if ((uint64_t)sectorCount <= (uint64_t)rsvd + 16ULL) return NO;

    uint64_t tmp1 = (uint64_t)sectorCount - (uint64_t)rsvd;
    uint64_t tmp2 = 128ULL * (uint64_t)spc + 1ULL;
    uint64_t rawFat = (tmp1 + tmp2 - 1ULL) / tmp2;
    uint64_t fatSz = (rawFat + 7ULL) & ~7ULL;
    uint64_t clusters = 0;
    for (;;) {
        if ((uint64_t)rsvd + numFATs * fatSz >= (uint64_t)sectorCount) return NO;
        uint64_t dataSectors = (uint64_t)sectorCount - (uint64_t)rsvd - numFATs * fatSz;
        clusters = dataSectors / (uint64_t)spc;
        if (clusters + 2ULL <= fatSz * 128ULL) break;
        fatSz += 8ULL;
    }
    if (clusters < 65525ULL || clusters > 0x0FFFFFF4ULL || fatSz > UINT32_MAX) return NO;

    outLayout->startLBA = kStartLBA;
    outLayout->sectorCount = sectorCount;
    outLayout->sectorsPerCluster = spc;
    outLayout->reservedSectors = rsvd;
    outLayout->fatSectors = (uint32_t)fatSz;
    outLayout->clusterCount = (uint32_t)clusters;
    outLayout->fat1LBA = kStartLBA + (uint32_t)rsvd;
    outLayout->fat2LBA = outLayout->fat1LBA + (uint32_t)fatSz;
    return YES;
}

/// Builds a 512-byte MBR containing a single inactive (`0x00`) FAT32 LBA (`0x0C`)
/// primary partition starting at LBA 2048 (1 MiB) sized via `VIMWindowsComputeAlignedFAT32Layout`.
/// Keeping the entry inactive lets Windows XP `BOOTFIX.BIN` boot directly from the
/// installer ISO on first boot; text-mode Setup marks it active (`0x80`) before rebooting.
static inline NSData * _Nullable VIMWindowsBuildAlignedMBRData(NSUInteger diskGiB) {
    VIMWindowsAlignedFAT32Layout layout;
    if (!VIMWindowsComputeAlignedFAT32Layout(diskGiB, &layout)) return nil;
    uint64_t endLBA = (uint64_t)layout.startLBA + (uint64_t)layout.sectorCount - 1ULL;

    NSMutableData *mbr = [NSMutableData dataWithLength:512];
    uint8_t *b = (uint8_t *)mbr.mutableBytes;

    void (^encodeCHS)(uint64_t, uint8_t *) = ^(uint64_t lba, uint8_t *out) {
        const uint64_t kSectorsPerCyl = 255ULL * 63ULL;
        uint64_t cyl = lba / kSectorsPerCyl;
        if (cyl >= 1024ULL) {
            out[0] = 0xFE;
            out[1] = 0xFF;
            out[2] = 0xFF;
            return;
        }
        uint64_t rem = lba % kSectorsPerCyl;
        uint64_t head = rem / 63ULL;
        uint64_t sector = (rem % 63ULL) + 1ULL;
        out[0] = (uint8_t)head;
        out[1] = (uint8_t)((sector & 0x3FU) | ((cyl >> 2) & 0xC0U));
        out[2] = (uint8_t)(cyl & 0xFFU);
    };

    uint8_t *entry = b + 446;
    entry[0] = 0x00; // Inactive so BOOTFIX.BIN boots the installer ISO without prompting
    encodeCHS(layout.startLBA, entry + 1);
    entry[4] = 0x0C; // FAT32 (LBA) for unattended XP selection + FileSystem=ConvertNTFS
    encodeCHS(endLBA, entry + 5);
    entry[8]  = (uint8_t)(layout.startLBA & 0xFFU);
    entry[9]  = (uint8_t)((layout.startLBA >> 8) & 0xFFU);
    entry[10] = (uint8_t)((layout.startLBA >> 16) & 0xFFU);
    entry[11] = (uint8_t)((layout.startLBA >> 24) & 0xFFU);
    entry[12] = (uint8_t)(layout.sectorCount & 0xFFU);
    entry[13] = (uint8_t)((layout.sectorCount >> 8) & 0xFFU);
    entry[14] = (uint8_t)((layout.sectorCount >> 16) & 0xFFU);
    entry[15] = (uint8_t)((layout.sectorCount >> 24) & 0xFFU);

    b[510] = 0x55;
    b[511] = 0xAA;
    return [mbr copy];
}

/// Writes a sparse raw seed image containing the pre-aligned MBR (sector 0) plus a valid
/// empty FAT32 volume at LBA 2048 (VBR, FSInfo, backup VBR/FSInfo, and FAT1/FAT2 head
/// sectors). Convert with `qemu-img convert -f raw -O qcow2` followed by `qemu-img resize`
/// to materialize the full sparse virtual disk cleanly on APFS, HFS+, and exFAT.
static inline BOOL VIMWindowsWriteAlignedFAT32SeedImage(NSUInteger diskGiB,
                                                        NSURL *rawFileURL,
                                                        NSError * _Nullable * _Nullable error) {
    VIMWindowsAlignedFAT32Layout layout;
    NSData *mbrData = VIMWindowsBuildAlignedMBRData(diskGiB);
    if (!mbrData || !VIMWindowsComputeAlignedFAT32Layout(diskGiB, &layout) || !rawFileURL.isFileURL) {
        if (error) {
            *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:@{
                NSLocalizedDescriptionKey: VIMLocalized(@"windows.disk.invalid-seed-parameters", @"Invalid virtual disk size or location.")
            }];
        }
        return NO;
    }

    void (^putLE16)(uint8_t *, uint16_t) = ^(uint8_t *p, uint16_t v) {
        p[0] = (uint8_t)(v & 0xFFU);
        p[1] = (uint8_t)((v >> 8) & 0xFFU);
    };
    void (^putLE32)(uint8_t *, uint32_t) = ^(uint8_t *p, uint32_t v) {
        p[0] = (uint8_t)(v & 0xFFU);
        p[1] = (uint8_t)((v >> 8) & 0xFFU);
        p[2] = (uint8_t)((v >> 16) & 0xFFU);
        p[3] = (uint8_t)((v >> 24) & 0xFFU);
    };

    // FAT32 Volume Boot Record (VBR) at LBA 2048 and backup at LBA 2054.
    uint8_t vbr[512];
    memset(vbr, 0, sizeof(vbr));
    vbr[0] = 0xEB; vbr[1] = 0x58; vbr[2] = 0x90;
    memcpy(vbr + 3, "MSWIN4.1", 8);
    putLE16(vbr + 11, 512U);                    // BPB_BytsPerSec
    vbr[13] = layout.sectorsPerCluster;         // BPB_SecPerClus
    putLE16(vbr + 14, layout.reservedSectors);  // BPB_RsvdSecCnt (32)
    vbr[16] = 2U;                               // BPB_NumFATs
    vbr[21] = 0xF8;                             // BPB_Media (fixed disk)
    putLE16(vbr + 24, 63U);                     // BPB_SecPerTrk
    putLE16(vbr + 26, 255U);                    // BPB_NumHeads
    putLE32(vbr + 28, layout.startLBA);         // BPB_HiddSec (2048)
    putLE32(vbr + 32, layout.sectorCount);      // BPB_TotSec32
    putLE32(vbr + 36, layout.fatSectors);       // BPB_FATSz32
    putLE32(vbr + 44, 2U);                      // BPB_RootClus
    putLE16(vbr + 48, 1U);                      // BPB_FSInfo
    putLE16(vbr + 50, 6U);                      // BPB_BkBootSec
    vbr[64] = 0x80;                             // BS_DrvNum
    vbr[66] = 0x29;                             // BS_BootSig
    putLE32(vbr + 67, 0x20485850U);             // BS_VolID
    memcpy(vbr + 71, "NO NAME    ", 11);        // BS_VolLab
    memcpy(vbr + 82, "FAT32   ", 8);            // BS_FilSysType
    vbr[510] = 0x55; vbr[511] = 0xAA;

    // FAT32 FSInfo at LBA 2049 and backup at LBA 2055.
    uint8_t fsi[512];
    memset(fsi, 0, sizeof(fsi));
    putLE32(fsi + 0, 0x41615252U);              // FSI_LeadSig ("RRaA")
    putLE32(fsi + 484, 0x61417272U);            // FSI_StrucSig ("rrAa")
    putLE32(fsi + 488, layout.clusterCount - 1U); // FSI_Free_Count (cluster 2 allocated)
    putLE32(fsi + 492, 3U);                     // FSI_Nxt_Free
    putLE32(fsi + 508, 0xAA550000U);            // FSI_TrailSig

    // FAT1[0] and FAT2[0]: media descriptor + clean EOC + root dir cluster 2 EOC.
    uint8_t fat0[512];
    memset(fat0, 0, sizeof(fat0));
    putLE32(fat0 + 0, 0x0FFFFFF8U);
    putLE32(fat0 + 4, 0x0FFFFFFFU);
    putLE32(fat0 + 8, 0x0FFFFFFFU);

    const char *fsPath = rawFileURL.fileSystemRepresentation;
    int fd = open(fsPath, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }

    const struct {
        uint64_t lba;
        const uint8_t *bytes;
    } writes[] = {
        { 0ULL, (const uint8_t *)mbrData.bytes },
        { (uint64_t)layout.startLBA, vbr },
        { (uint64_t)layout.startLBA + 1ULL, fsi },
        { (uint64_t)layout.startLBA + 6ULL, vbr },
        { (uint64_t)layout.startLBA + 7ULL, fsi },
        { (uint64_t)layout.fat1LBA, fat0 },
        { (uint64_t)layout.fat2LBA, fat0 },
    };

    for (size_t i = 0; i < sizeof(writes) / sizeof(writes[0]); i++) {
        off_t baseOff = (off_t)(writes[i].lba * 512ULL);
        size_t done = 0;
        while (done < 512U) {
            ssize_t n = pwrite(fd, writes[i].bytes + done, 512U - done, baseOff + (off_t)done);
            if (n < 0) {
                if (errno == EINTR) continue;
                int saved = errno;
                close(fd);
                unlink(fsPath);
                if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:saved userInfo:nil];
                return NO;
            }
            done += (size_t)n;
        }
    }

    if (close(fd) != 0) {
        int saved = errno;
        unlink(fsPath);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:saved userInfo:nil];
        return NO;
    }
    return YES;
}

/// Builds a 1.44 MiB (2880 x 512) FAT12 floppy image containing `WINNT.SIF` in its root directory.
static inline NSData * _Nullable VIMWindowsBuildFAT12FloppyWithWinntSIF(NSString *sifContent) {
    NSData *payload = [sifContent dataUsingEncoding:NSUTF8StringEncoding];
    if (!payload.length || payload.length > 64 * 1024) return nil;
    const NSUInteger totalBytes = 2880 * 512;
    NSMutableData *img = [NSMutableData dataWithLength:totalBytes];
    uint8_t *b = (uint8_t *)img.mutableBytes;

    // Boot sector (standard 1.44 MiB FAT12 BPB)
    b[0] = 0xEB; b[1] = 0x3C; b[2] = 0x90;
    memcpy(b + 3, "VAGFAT12", 8);
    b[11] = 0x00; b[12] = 0x02; // 512 bytes/sector
    b[13] = 1;                  // 1 sector/cluster
    b[14] = 1; b[15] = 0;       // 1 reserved sector
    b[16] = 2;                  // 2 FATs
    b[17] = 224; b[18] = 0;     // 224 root entries (14 sectors)
    b[19] = (uint8_t)(2880 & 0xFF); b[20] = (uint8_t)(2880 >> 8);
    b[21] = 0xF0;               // 1.44 MiB media descriptor
    b[22] = 9; b[23] = 0;       // 9 sectors/FAT
    b[24] = 18; b[25] = 0;      // 18 sectors/track
    b[26] = 2; b[27] = 0;       // 2 heads
    b[38] = 0x29;
    memcpy(b + 43, "VAG_EXPRESS", 11);
    memcpy(b + 54, "FAT12   ", 8);
    b[510] = 0x55; b[511] = 0xAA;

    // FAT1 (sector 1) and FAT2 (sector 10)
    uint8_t *fat1 = b + 512;
    uint8_t *fat2 = b + 10 * 512;
    fat1[0] = 0xF0; fat1[1] = 0xFF; fat1[2] = 0xFF;
    NSUInteger clusters = (payload.length + 511) / 512;
    for (NSUInteger i = 0; i < clusters; i++) {
        uint16_t cl = (uint16_t)(2 + i);
        uint16_t val = (i + 1 < clusters) ? (uint16_t)(cl + 1) : 0x0FFF;
        NSUInteger off = (cl * 3) / 2;
        if (cl & 1) {
            fat1[off] = (uint8_t)((fat1[off] & 0x0F) | ((val & 0x0F) << 4));
            fat1[off + 1] = (uint8_t)((val >> 4) & 0xFF);
        } else {
            fat1[off] = (uint8_t)(val & 0xFF);
            fat1[off + 1] = (uint8_t)((fat1[off + 1] & 0xF0) | ((val >> 8) & 0x0F));
        }
    }
    memcpy(fat2, fat1, 9 * 512);

    // Root directory (sector 19): single 8.3 entry "WINNT   SIF"
    uint8_t *root = b + 19 * 512;
    memcpy(root, "WINNT   SIF", 11);
    root[11] = 0x20; // Archive attribute
    root[26] = 2; root[27] = 0; // First cluster = 2
    uint32_t sz = (uint32_t)payload.length;
    root[28] = (uint8_t)(sz & 0xFF);
    root[29] = (uint8_t)((sz >> 8) & 0xFF);
    root[30] = (uint8_t)((sz >> 16) & 0xFF);
    root[31] = (uint8_t)((sz >> 24) & 0xFF);

    // Data region starts at sector 33 (cluster 2)
    memcpy(b + 33 * 512, payload.bytes, payload.length);
    return img;
}

NS_ASSUME_NONNULL_END
