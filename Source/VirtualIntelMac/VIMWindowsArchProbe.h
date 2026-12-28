#pragma once
#import <Foundation/Foundation.h>
#import "VIMQMPConnection.h"
#include <stdio.h>

NS_ASSUME_NONNULL_BEGIN

/// Inspects QEMU `info registers` output to determine the active Windows kernel
/// paging mode (`@"x64"` or `@"x86"`), independent of the current process
/// (including WOW64). Returns nil during SMM, real mode, or unpaged firmware.
NS_INLINE NSString * _Nullable VIMWindowsKernelMode(NSString * _Nullable registers) {
    if (![registers isKindOfClass:NSString.class] || ![registers containsString:@"SMM=0"]) return nil;
    unsigned long long cr0 = 0, efer = 0;
    BOOL sawCR0 = NO, sawEFER = NO;
    for (NSString *rawLine in [registers componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (!sawCR0) {
            NSRange r = [line rangeOfString:@"CR0="];
            if (r.location != NSNotFound && (r.location == 0 || [line characterAtIndex:r.location - 1] == ' ')) {
                sawCR0 = sscanf([line substringFromIndex:r.location].UTF8String, "CR0=%llx", &cr0) == 1;
            }
        }
        if (!sawEFER) {
            NSRange r = [line rangeOfString:@"EFER="];
            if (r.location != NSNotFound && (r.location == 0 || [line characterAtIndex:r.location - 1] == ' ')) {
                sawEFER = sscanf([line substringFromIndex:r.location].UTF8String, "EFER=%llx", &efer) == 1;
            }
        }
    }
    // Require both Protected Mode (CR0.PE = bit 0) and Paging (CR0.PG = bit 31).
    if (!sawCR0 || !sawEFER || (cr0 & 0x80000001ULL) != 0x80000001ULL) return nil;
    // EFER.LMA (bit 10) distinguishes IA-32e 64-bit kernels from legacy 32-bit kernels.
    return (efer & (1ULL << 10)) ? @"x64" : @"x86";
}

/// Validates a QEMU HMP `x /4wx` reply at `KUSER_SHARED_DATA + 0x264`:
///   +0x264: NtProductType (1=WinNt, 2=LanManNt, 3=Server)
///   +0x268: ProductTypeIsValid (low byte == 1) | NativeProcessorArchitecture (+0x26a)
///   +0x26c: NtMajorVersion
///   +0x270: NtMinorVersion
/// Returns `mode` (`@"x64"` or `@"x86"`) when a live Windows kernel is confirmed,
/// or nil for firmware, unmapped pages, or mismatched samples.
NS_INLINE NSString * _Nullable VIMWindowsSharedArchitecture(NSString * _Nullable mode, NSString * _Nullable reply) {
    if (!([mode isEqual:@"x64"] || [mode isEqual:@"x86"]) || ![reply isKindOfClass:NSString.class]) return nil;
    unsigned long long address = 0;
    unsigned product = 0, flags = 0, major = 0, minor = 0;
    if (sscanf(reply.UTF8String, " %llx: %x %x %x %x", &address, &product, &flags, &major, &minor) != 5) return nil;
    BOOL x64 = [mode isEqual:@"x64"];
    if (address != 0x7ffe0264ULL && address != (x64 ? 0xfffff78000000264ULL : 0xffdf0264ULL)) return nil;
    if (product < 1 || product > 3 || (flags & 0xffu) != 1u) return nil;
    if (!((major == 5 && minor <= 2) || (major == 6 && minor <= 3) || (major == 10 && minor == 0))) return nil;
    if (major == 10 && (flags >> 16) != (x64 ? 9u : 0u)) return nil;
    return mode;
}

/// On-demand QMP probe detecting a running Windows guest's kernel architecture
/// (`@"x64"` or `@"x86"`) without requiring a Guest Agent. Calls `completion` on
/// the main thread with `nil` if the guest is still in firmware or unreadable.
NS_INLINE void VIMProbeWindowsArchitecture(VIMQMPConnection * _Nullable qmp,
                                           void (^completion)(NSString * _Nullable arch)) {
    if (!completion) return;
    if (!qmp) { completion(nil); return; }
    void (^query)(NSString *, void (^)(NSString * _Nullable)) = ^(NSString *command, void (^next)(NSString * _Nullable)) {
        [qmp execute:@"human-monitor-command"
           arguments:@{@"command-line": command, @"cpu-index": @0}
          completion:^(id _Nullable result, NSError * _Nullable error) {
              next(!error && [result isKindOfClass:NSString.class] ? (NSString *)result : nil);
          }];
    };
    query(@"info registers", ^(NSString * _Nullable registers) {
        NSString *mode = VIMWindowsKernelMode(registers);
        if (!mode) { completion(nil); return; }
        // Try the kernel KUSER_SHARED_DATA mapping first, then fall back to the
        // user-space alias (0x7FFE0264) in case KPTI hides the kernel page table.
        NSString *kernelCmd = [mode isEqual:@"x64"] ? @"x /4wx 0xfffff78000000264" : @"x /4wx 0xffdf0264";
        query(kernelCmd, ^(NSString * _Nullable reply) {
            NSString *arch = VIMWindowsSharedArchitecture(mode, reply);
            if (arch) { completion(arch); return; }
            query(@"x /4wx 0x7ffe0264", ^(NSString * _Nullable userReply) {
                completion(VIMWindowsSharedArchitecture(mode, userReply));
            });
        });
    });
}

NS_ASSUME_NONNULL_END
