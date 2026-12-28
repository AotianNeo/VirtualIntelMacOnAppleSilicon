#pragma once
#import <Foundation/Foundation.h>

static inline NSString *VIMCPUBackend(NSDictionary *configuration) {
    return configuration[@"CPUBackend"]?:@"hybrid";
}
static inline BOOL VIMCPUUsesEmulation(NSDictionary *configuration,BOOL appleSilicon) {
    if(!appleSilicon)return NO; // Intel hosts use native HVF, even for an ARM-created Mac.
    return [VIMCPUBackend(configuration) isEqual:@"tcg"];
}
static inline NSString *VIMX87Mode(NSDictionary *configuration) {
    NSString *mode=configuration[@"X87Mode"];
    if([mode isEqual:@"accurate"]||[mode isEqual:@"balanced"]||[mode isEqual:@"fast"])return mode;
    return @"balanced";
}
// Set VIM_HYBRID_LARGE_GPA when packaging the 2.3 engine with 64 slots
// and the large IPA layout. Earlier engines stop at a 32 GiB RAM top.
#if defined(VIM_HYBRID_LARGE_GPA) && VIM_HYBRID_LARGE_GPA
static const NSUInteger VIMHybridMaximumVCPUs=64;
static const NSUInteger VIMHybridMaximumMemoryMiB=512*1024;
#else
// 2.2.1 Hybrid Hypervisor enforces MAX_VCPUS = 16 and GPA ramTop <= 32 GiB
// (with Q35 placing 2 GiB below 4 GiB, ramBytes <= 30 GiB = 30720 MiB).
static const NSUInteger VIMHybridMaximumVCPUs=16;
static const NSUInteger VIMHybridMaximumMemoryMiB=30*1024;
#endif
static const NSUInteger VIMXPMaximumMemoryMiB=30*1024;
static inline NSUInteger VIMMaximumProcessorCount(NSDictionary *configuration,BOOL appleSilicon) {
    NSUInteger host=MAX((NSUInteger)1,NSProcessInfo.processInfo.processorCount);
    NSUInteger cap=(appleSilicon&&!VIMCPUUsesEmulation(configuration,appleSilicon))?VIMHybridMaximumVCPUs:64;
    return MIN(cap,host);
}
static inline NSUInteger VIMMaximumMemoryMiB(NSDictionary *configuration,BOOL appleSilicon) {
    NSUInteger hostMiB=(NSUInteger)MAX(1024ULL,NSProcessInfo.processInfo.physicalMemory/(1024ULL*1024ULL));
    NSUInteger cap=(appleSilicon&&!VIMCPUUsesEmulation(configuration,appleSilicon))?
        MIN(VIMHybridMaximumMemoryMiB,hostMiB):MIN((NSUInteger)(1024ULL*1024ULL),hostMiB);
    if([configuration[@"Guest"] isEqual:@"winxp"])return MIN(VIMXPMaximumMemoryMiB,cap);
    return cap;
}

// Runtime-only regression comparisons stay in the normally signed app, with
// its existing privacy identity and document handling. Scope the override to
// one explicit bundle: opening another VM in that app must use its own runtime.
static inline BOOL VIMDevelopmentQEMUForMachine(NSArray<NSString *> *arguments,
    NSURL *machine,NSString **executable,NSString **error) {
    if(executable)*executable=nil;
    if(error)*error=nil;
    NSUInteger option=[arguments indexOfObject:@"--development-qemu-for-vm"];
    if(option==NSNotFound)return YES;
    if(option+2>=arguments.count||![arguments[option+1] isAbsolutePath]||
       ![arguments[option+2] isAbsolutePath]) {
        if(error)*error=@"--development-qemu-for-vm requires an absolute VM bundle path and QEMU executable path.";
        return NO;
    }
    NSString *target=[arguments[option+1] stringByResolvingSymlinksInPath];
    if(![target isEqual:machine.path.stringByResolvingSymlinksInPath])return YES;
    NSString *path=arguments[option+2];
    if(![NSFileManager.defaultManager isExecutableFileAtPath:path]) {
        if(error)*error=@"The development QEMU executable could not be opened.";
        return NO;
    }
    if(executable)*executable=path;
    return YES;
}

// Explicit same-disk diagnostic, never a persisted backend or shipping fallback.
// Keep display/device settings unchanged while isolating optional TCG paths.
static inline BOOL VIMApplyTCGReferenceEnvironment(NSMutableDictionary *environment,
    BOOL appleSilicon,BOOL emulation,NSArray<NSString *> *arguments) {
    if(!appleSilicon||!emulation||![arguments containsObject:@"--development-reference-tcg"])return NO;
    for(NSString *key in environment.allKeys)
        if([key hasPrefix:@"PVG_TCG_"])[environment removeObjectForKey:key];
    return YES;
}

// Keep qualified engine optimizations enabled while keeping diagnostic/profiling
// modes and opt-in experiments disabled in ordinary launches.
static inline NSDictionary<NSString *,NSString *> *VIMHybridBaselineEnvironment(void) {
    return @{@"LC_HVDBT_FAST_FLAGS":@"1",
        @"LC_HVDBT_KEEP_KPTI":@"0",@"LC_HVDBT_INLINE_SHR8":@"1",
        @"LC_HVDBT_PTE_SAME64":@"1",@"LC_HVDBT_RETAIN_SHARED_DEAD":@"1",
        @"LC_HVDBT_KEEPER_INACTIVE_GUARD":@"1",
        @"LC_HVDBT_PAGE_REP":@"0",@"LC_HVDBT_PROFILE_SHIFT_HELPERS":@"0",
        @"LC_HVDBT_PROFILE_INVALIDATION":@"0",@"LC_HVDBT_PROFILE_COMPILE_INPUTS":@"0",
        @"LC_HVDBT_MMU_OBSERVATIONS":@"0",@"ENGINE_TRACE":@"0"};
}

static inline NSDictionary<NSString *,NSString *> *VIMWindowsHybridEnvironment(void) {
    return @{@"LC_HVDBT_FAST_FLAGS":@"1",@"LC_HVDBT_FEX":@"0",@"ENGINE_TRACE":@"0"};
}
