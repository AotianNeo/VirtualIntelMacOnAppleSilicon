#import "VIMD3DMetalManager.h"
#import "VIMLocalization.h"
#import <Metal/Metal.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

NSString *const VIMD3DMetalConfigurationChangedNotification = @"VIMD3DMetalConfigurationChanged";
NSString *const VIMD3DMetalFrameworkPathDefaultsKey = @"VIMD3DMetalFrameworkPath";
NSErrorDomain const VIMD3DMetalErrorDomain = @"VirtualIntelMac.D3DMetal";
const uint64_t VIMD3DMetalMinimumSourceVersionDecimal = 44005000000000ULL;

static NSString *const kVIMSelfTestFailedPathDefaultsKey = @"VIMD3DMetalSelfTestFailedPath";
static NSString *const kVIMSelfTestFailureMessageDefaultsKey = @"VIMD3DMetalSelfTestFailureMessage";

static const uint32_t kVIMExpectedDXNABIVersion = 1u;
static const NSUInteger kVIMMaxLoadCommandBytes = 4u * 1024u * 1024u;
static const NSUInteger kVIMMaxNestedDMGDepth = 2u;
static const NSUInteger kVIMMaxSymlinkDepth = 16u;

@interface VIMD3DMetalBinaryCheck ()
@property(nonatomic, copy, readwrite) NSString *relativePath;
@property(nonatomic, readwrite) BOOL exists;
@property(nonatomic, readwrite) BOOL hasARM64;
@property(nonatomic, readwrite) BOOL hasX86_64;
@property(nonatomic, readwrite) BOOL arm64HeaderParsed;
@property(nonatomic, readwrite) uint64_t arm64SliceOffset;
@property(nonatomic, readwrite) uint64_t arm64SliceSize;
@property(nonatomic, readwrite) uint64_t sourceVersionDecimal;
@property(nonatomic, copy, readwrite, nullable) NSString *sourceVersionDisplay;
@property(nonatomic, readwrite) BOOL hasMinOS;
@property(nonatomic, readwrite) NSOperatingSystemVersion minOSVersion;
@property(nonatomic, copy, readwrite, nullable) NSString *minOSString;
@property(nonatomic, copy, readwrite, nullable) NSString *errorDetail;
@end

@implementation VIMD3DMetalBinaryCheck
@end

@interface VIMD3DMetalValidationResult ()
@property(nonatomic, readwrite) BOOL valid;
@property(nonatomic, copy, readwrite) NSString *frameworkPath;
@property(nonatomic, copy, readwrite, nullable) NSString *bundleVersion;
@property(nonatomic, copy, readwrite, nullable) NSString *shortVersion;
@property(nonatomic, copy, readwrite, nullable) NSString *bundleIdentifier;
@property(nonatomic, readwrite) uint64_t sourceVersionDecimal;
@property(nonatomic, copy, readwrite, nullable) NSString *sourceVersionDisplay;
@property(nonatomic, readwrite) NSUInteger arm64SliceCount;
@property(nonatomic, readwrite) NSUInteger expectedBinaryCount;
@property(nonatomic, readwrite) BOOL allARM64Present;
@property(nonatomic, readwrite) BOOL x86_64Only;
@property(nonatomic, readwrite) BOOL versionSupported;
@property(nonatomic, readwrite) BOOL sourceVersionSupported;
@property(nonatomic, readwrite) BOOL hasMinOS;
@property(nonatomic, readwrite) NSOperatingSystemVersion requiredMinOS;
@property(nonatomic, copy, readwrite, nullable) NSString *requiredMinOSString;
@property(nonatomic, readwrite) NSOperatingSystemVersion hostOSVersion;
@property(nonatomic, copy, readwrite) NSString *hostOSString;
@property(nonatomic, readwrite) BOOL hostOSCompatible;
@property(nonatomic, readwrite) BOOL isManagedCopy;
@property(nonatomic, copy, readwrite) NSArray<VIMD3DMetalBinaryCheck *> *binaryChecks;
@property(nonatomic, copy, readwrite, nullable) NSString *failureReason;
@end

@implementation VIMD3DMetalValidationResult
- (NSString *)displayVersion {
    if (self.shortVersion.length) return self.shortVersion;
    if (self.bundleVersion.length) return self.bundleVersion;
    return @"unknown";
}
@end

@interface VIMD3DMetalDetectedCandidate ()
@property(nonatomic, copy, readwrite) NSString *sourceLabel;
@property(nonatomic, copy, readwrite) NSString *frameworkPath;
@property(nonatomic, strong, readwrite) VIMD3DMetalValidationResult *validation;
@end

@implementation VIMD3DMetalDetectedCandidate
@end

@interface VIMD3DMetalSelfTestResult ()
@property(nonatomic, readwrite) BOOL passed;
@property(nonatomic, readwrite) uint32_t abiVersion;
@property(nonatomic, copy, readwrite, nullable) NSString *gpuName;
@property(nonatomic, copy, readwrite, nullable) NSString *featureLevel;
@property(nonatomic, copy, readwrite, nullable) NSString *frameworkVersion;
@property(nonatomic, copy, readwrite, nullable) NSString *frameworkPath;
@property(nonatomic, copy, readwrite, nullable) NSString *libraryPath;
@property(nonatomic, copy, readwrite, nullable) NSString *errorMessage;
@end

@implementation VIMD3DMetalSelfTestResult
@end

#pragma mark - Helpers

static NSError *VIMD3DMetalMakeError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:VIMD3DMetalErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"D3DMetal error."}];
}

static NSString *VIMD3DMetalNormalizeFrameworkPath(NSString *_Nullable rawPath) {
    if (!rawPath.length) return @"";
    NSString *trimmed = [rawPath stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!trimmed.length) return @"";
    NSString *expanded = trimmed.stringByExpandingTildeInPath;
    while (expanded.length > 1 && [expanded hasSuffix:@"/"]) {
        expanded = [expanded substringToIndex:expanded.length - 1];
    }
    NSArray<NSString *> *components = expanded.pathComponents;
    for (NSInteger i = (NSInteger)components.count - 1; i >= 0; i--) {
        if ([[components[(NSUInteger)i] lowercaseString] hasSuffix:@".framework"]) {
            NSArray<NSString *> *prefix = [components subarrayWithRange:NSMakeRange(0, (NSUInteger)i + 1)];
            return [NSString pathWithComponents:prefix];
        }
    }
    return expanded;
}

static NSString *VIMD3DMetalFormatSourceVersion(uint64_t rawPacked, uint64_t *outDecimal) {
    uint64_t a = (rawPacked >> 40) & 0xFFFFFFULL;
    uint64_t b = (rawPacked >> 30) & 0x3FFULL;
    uint64_t c = (rawPacked >> 20) & 0x3FFULL;
    uint64_t d = (rawPacked >> 10) & 0x3FFULL;
    uint64_t e = rawPacked & 0x3FFULL;
    if (outDecimal) {
        *outDecimal = a * 1000000000000ULL + b * 1000000000ULL + c * 1000000ULL + d * 1000ULL + e;
    }
    if (e != 0) return [NSString stringWithFormat:@"%llu.%llu.%llu.%llu.%llu", a, b, c, d, e];
    if (d != 0) return [NSString stringWithFormat:@"%llu.%llu.%llu.%llu", a, b, c, d];
    if (c != 0) return [NSString stringWithFormat:@"%llu.%llu.%llu", a, b, c];
    return [NSString stringWithFormat:@"%llu.%llu", a, b];
}

static NSOperatingSystemVersion VIMD3DMetalDecodePackedOSVersion(uint32_t packed) {
    NSOperatingSystemVersion version = {0, 0, 0};
    version.majorVersion = (NSInteger)((packed >> 16) & 0xFFFFu);
    version.minorVersion = (NSInteger)((packed >> 8) & 0xFFu);
    version.patchVersion = (NSInteger)(packed & 0xFFu);
    return version;
}

static BOOL VIMD3DMetalPreadExact(int fd, void *buffer, size_t length, off_t offset) {
    uint8_t *dst = (uint8_t *)buffer;
    size_t remaining = length;
    off_t cursor = offset;
    while (remaining > 0) {
        ssize_t n = pread(fd, dst, remaining, cursor);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        dst += (size_t)n;
        remaining -= (size_t)n;
        cursor += n;
    }
    return YES;
}

typedef struct {
    BOOL validMachO;
    BOOL isARM64;
    BOOL isX86_64;
    BOOL hasSourceVersion;
    uint64_t sourceVersionRaw;
    BOOL hasMinOS;
    NSOperatingSystemVersion minOS;
} VIMMachOSliceInfo;

static void VIMD3DMetalParseLoadCommands(const uint8_t *cmdBuf, uint32_t ncmds, uint32_t sizeofcmds, BOOL swap, VIMMachOSliceInfo *info) {
    uint32_t pos = 0;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (sizeof(struct load_command) > sizeofcmds - pos) break;
        struct load_command lc;
        memcpy(&lc, cmdBuf + pos, sizeof(lc));
        uint32_t cmd = swap ? OSSwapInt32(lc.cmd) : lc.cmd;
        uint32_t cmdsize = swap ? OSSwapInt32(lc.cmdsize) : lc.cmdsize;
        if (cmdsize < sizeof(struct load_command) || cmdsize > sizeofcmds - pos) break;

        if (cmd == LC_SOURCE_VERSION && cmdsize >= sizeof(struct source_version_command)) {
            struct source_version_command svc;
            memcpy(&svc, cmdBuf + pos, sizeof(svc));
            info->sourceVersionRaw = swap ? OSSwapInt64(svc.version) : svc.version;
            info->hasSourceVersion = YES;
        } else if (cmd == LC_BUILD_VERSION && cmdsize >= sizeof(struct build_version_command)) {
            struct build_version_command bvc;
            memcpy(&bvc, cmdBuf + pos, sizeof(bvc));
            uint32_t platform = swap ? OSSwapInt32(bvc.platform) : bvc.platform;
            uint32_t minos = swap ? OSSwapInt32(bvc.minos) : bvc.minos;
            if (platform == PLATFORM_MACOS) {
                info->minOS = VIMD3DMetalDecodePackedOSVersion(minos);
                info->hasMinOS = YES;
            }
        } else if (cmd == LC_VERSION_MIN_MACOSX && cmdsize >= sizeof(struct version_min_command) && !info->hasMinOS) {
            struct version_min_command vmc;
            memcpy(&vmc, cmdBuf + pos, sizeof(vmc));
            uint32_t ver = swap ? OSSwapInt32(vmc.version) : vmc.version;
            info->minOS = VIMD3DMetalDecodePackedOSVersion(ver);
            info->hasMinOS = YES;
        }
        pos += cmdsize;
    }
}

static VIMMachOSliceInfo VIMD3DMetalParseMachOSliceFromFD(int fd, uint64_t sliceOffset, uint64_t sliceSize, uint64_t fileSize) {
    VIMMachOSliceInfo info;
    memset(&info, 0, sizeof(info));
    if (sliceOffset >= fileSize) return info;
    uint64_t avail = fileSize - sliceOffset;
    if (sliceSize > 0 && sliceSize < avail) avail = sliceSize;
    if (avail < sizeof(struct mach_header)) return info;

    uint32_t magic = 0;
    if (!VIMD3DMetalPreadExact(fd, &magic, sizeof(magic), (off_t)sliceOffset)) return info;

    BOOL is64 = NO;
    BOOL swap = NO;
    if (magic == MH_MAGIC_64) { is64 = YES; swap = NO; }
    else if (magic == MH_CIGAM_64) { is64 = YES; swap = YES; }
    else if (magic == MH_MAGIC) { is64 = NO; swap = NO; }
    else if (magic == MH_CIGAM) { is64 = NO; swap = YES; }
    else return info;

    uint32_t headerSize = is64 ? (uint32_t)sizeof(struct mach_header_64) : (uint32_t)sizeof(struct mach_header);
    if (avail < headerSize) return info;

    uint32_t cputype = 0;
    uint32_t cpusubtype = 0;
    uint32_t ncmds = 0;
    uint32_t sizeofcmds = 0;
    if (is64) {
        struct mach_header_64 hdr;
        if (!VIMD3DMetalPreadExact(fd, &hdr, sizeof(hdr), (off_t)sliceOffset)) return info;
        cputype = swap ? OSSwapInt32((uint32_t)hdr.cputype) : (uint32_t)hdr.cputype;
        cpusubtype = swap ? OSSwapInt32((uint32_t)hdr.cpusubtype) : (uint32_t)hdr.cpusubtype;
        ncmds = swap ? OSSwapInt32(hdr.ncmds) : hdr.ncmds;
        sizeofcmds = swap ? OSSwapInt32(hdr.sizeofcmds) : hdr.sizeofcmds;
    } else {
        struct mach_header hdr;
        if (!VIMD3DMetalPreadExact(fd, &hdr, sizeof(hdr), (off_t)sliceOffset)) return info;
        cputype = swap ? OSSwapInt32((uint32_t)hdr.cputype) : (uint32_t)hdr.cputype;
        cpusubtype = swap ? OSSwapInt32((uint32_t)hdr.cpusubtype) : (uint32_t)hdr.cpusubtype;
        ncmds = swap ? OSSwapInt32(hdr.ncmds) : hdr.ncmds;
        sizeofcmds = swap ? OSSwapInt32(hdr.sizeofcmds) : hdr.sizeofcmds;
    }

    info.validMachO = YES;
    uint32_t subtypeNoMask = cpusubtype & ~(uint32_t)CPU_SUBTYPE_MASK;
    if ((cpu_type_t)cputype == CPU_TYPE_ARM64 && subtypeNoMask != (uint32_t)CPU_SUBTYPE_ARM64E) {
        info.isARM64 = YES;
    } else if ((cpu_type_t)cputype == CPU_TYPE_X86_64) {
        info.isX86_64 = YES;
    }

    if (sizeofcmds == 0 || sizeofcmds > kVIMMaxLoadCommandBytes || (uint64_t)headerSize + (uint64_t)sizeofcmds > avail) {
        return info;
    }

    uint8_t *cmdBuf = (uint8_t *)malloc(sizeofcmds);
    if (!cmdBuf) return info;
    if (!VIMD3DMetalPreadExact(fd, cmdBuf, sizeofcmds, (off_t)(sliceOffset + headerSize))) {
        free(cmdBuf);
        return info;
    }

    VIMD3DMetalParseLoadCommands(cmdBuf, ncmds, sizeofcmds, swap, &info);
    free(cmdBuf);
    return info;
}

static VIMMachOSliceInfo VIMD3DMetalParseMachOSliceFromMemory(const uint8_t *bytes, size_t dataLen, uint64_t sliceOffset, uint64_t sliceSize) {
    VIMMachOSliceInfo info;
    memset(&info, 0, sizeof(info));
    if (sliceOffset >= dataLen) return info;
    uint64_t avail = (uint64_t)dataLen - sliceOffset;
    if (sliceSize > 0 && sliceSize < avail) avail = sliceSize;
    if (avail < sizeof(struct mach_header)) return info;

    uint32_t magic = 0;
    memcpy(&magic, bytes + sliceOffset, sizeof(magic));

    BOOL is64 = NO;
    BOOL swap = NO;
    if (magic == MH_MAGIC_64) { is64 = YES; swap = NO; }
    else if (magic == MH_CIGAM_64) { is64 = YES; swap = YES; }
    else if (magic == MH_MAGIC) { is64 = NO; swap = NO; }
    else if (magic == MH_CIGAM) { is64 = NO; swap = YES; }
    else return info;

    uint32_t headerSize = is64 ? (uint32_t)sizeof(struct mach_header_64) : (uint32_t)sizeof(struct mach_header);
    if (avail < headerSize) return info;

    uint32_t cputype = 0;
    uint32_t cpusubtype = 0;
    uint32_t ncmds = 0;
    uint32_t sizeofcmds = 0;
    if (is64) {
        struct mach_header_64 hdr;
        memcpy(&hdr, bytes + sliceOffset, sizeof(hdr));
        cputype = swap ? OSSwapInt32((uint32_t)hdr.cputype) : (uint32_t)hdr.cputype;
        cpusubtype = swap ? OSSwapInt32((uint32_t)hdr.cpusubtype) : (uint32_t)hdr.cpusubtype;
        ncmds = swap ? OSSwapInt32(hdr.ncmds) : hdr.ncmds;
        sizeofcmds = swap ? OSSwapInt32(hdr.sizeofcmds) : hdr.sizeofcmds;
    } else {
        struct mach_header hdr;
        memcpy(&hdr, bytes + sliceOffset, sizeof(hdr));
        cputype = swap ? OSSwapInt32((uint32_t)hdr.cputype) : (uint32_t)hdr.cputype;
        cpusubtype = swap ? OSSwapInt32((uint32_t)hdr.cpusubtype) : (uint32_t)hdr.cpusubtype;
        ncmds = swap ? OSSwapInt32(hdr.ncmds) : hdr.ncmds;
        sizeofcmds = swap ? OSSwapInt32(hdr.sizeofcmds) : hdr.sizeofcmds;
    }

    info.validMachO = YES;
    uint32_t subtypeNoMask = cpusubtype & ~(uint32_t)CPU_SUBTYPE_MASK;
    if ((cpu_type_t)cputype == CPU_TYPE_ARM64 && subtypeNoMask != (uint32_t)CPU_SUBTYPE_ARM64E) {
        info.isARM64 = YES;
    } else if ((cpu_type_t)cputype == CPU_TYPE_X86_64) {
        info.isX86_64 = YES;
    }

    if (sizeofcmds == 0 || sizeofcmds > kVIMMaxLoadCommandBytes) return info;
    uint64_t cmdAvail = avail - headerSize;
    uint32_t parseLen = (uint32_t)MIN((uint64_t)sizeofcmds, cmdAvail);
    if (parseLen >= sizeof(struct load_command)) {
        VIMD3DMetalParseLoadCommands(bytes + sliceOffset + headerSize, ncmds, parseLen, swap, &info);
    }
    return info;
}

@interface VIMSubprocessOutput : NSObject
@property(nonatomic) int exitCode;
@property(nonatomic) NSTaskTerminationReason terminationReason;
@property(nonatomic) BOOL timedOut;
@property(nonatomic, strong, nullable) NSData *stdoutData;
@property(nonatomic, strong, nullable) NSData *stderrData;
@property(nonatomic, strong, nullable) NSError *launchError;
@end

@implementation VIMSubprocessOutput
@end

static VIMSubprocessOutput *VIMD3DMetalRunSubprocess(NSString *executablePath,
                                                     NSArray<NSString *> *arguments,
                                                     NSData *_Nullable stdinData,
                                                     NSDictionary<NSString *, NSString *> *_Nullable envOverrides,
                                                     NSTimeInterval timeoutSeconds) {
    VIMSubprocessOutput *out = [VIMSubprocessOutput new];
    out.exitCode = -1;

    NSTask *task = [NSTask new];
    task.executableURL = [NSURL fileURLWithPath:executablePath];
    task.arguments = arguments;
    if (envOverrides.count) {
        NSMutableDictionary<NSString *, NSString *> *env = [NSProcessInfo.processInfo.environment mutableCopy];
        [env addEntriesFromDictionary:envOverrides];
        task.environment = env;
    }

    NSPipe *stdoutPipe = [NSPipe pipe];
    NSPipe *stderrPipe = [NSPipe pipe];
    NSPipe *stdinPipe = stdinData ? [NSPipe pipe] : nil;
    task.standardOutput = stdoutPipe;
    task.standardError = stderrPipe;
    if (stdinPipe) {
        task.standardInput = stdinPipe;
    } else {
        task.standardInput = [NSFileHandle fileHandleWithNullDevice];
    }

    NSError *launchError = nil;
    if (![task launchAndReturnError:&launchError]) {
        out.launchError = launchError;
        return out;
    }

    dispatch_group_t ioGroup = dispatch_group_create();
    dispatch_queue_t ioQueue = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
    __block NSData *capturedOut = nil;
    __block NSData *capturedErr = nil;

    dispatch_group_async(ioGroup, ioQueue, ^{
        capturedOut = [stdoutPipe.fileHandleForReading readDataToEndOfFile];
    });
    dispatch_group_async(ioGroup, ioQueue, ^{
        capturedErr = [stderrPipe.fileHandleForReading readDataToEndOfFile];
    });

    if (stdinPipe && stdinData) {
        dispatch_async(ioQueue, ^{
            int wfd = stdinPipe.fileHandleForWriting.fileDescriptor;
            if (wfd >= 0) {
                (void)fcntl(wfd, F_SETNOSIGPIPE, 1);
            }
            @try {
                [stdinPipe.fileHandleForWriting writeData:stdinData];
            } @catch (NSException *exception) {
                (void)exception;
            }
            @try {
                [stdinPipe.fileHandleForWriting closeFile];
            } @catch (NSException *exception) {
                (void)exception;
            }
        });
    }

    dispatch_semaphore_t exitSem = dispatch_semaphore_create(0);
    dispatch_async(ioQueue, ^{
        [task waitUntilExit];
        dispatch_semaphore_signal(exitSem);
    });

    dispatch_time_t deadline = timeoutSeconds > 0
        ? dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * (double)NSEC_PER_SEC))
        : DISPATCH_TIME_FOREVER;
    if (dispatch_semaphore_wait(exitSem, deadline) != 0) {
        out.timedOut = YES;
        [task terminate];
        if (dispatch_semaphore_wait(exitSem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) != 0) {
            pid_t pid = task.processIdentifier;
            if (pid > 0) kill(pid, SIGKILL);
            dispatch_semaphore_wait(exitSem, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
        }
    }

    dispatch_group_wait(ioGroup, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
    out.stdoutData = capturedOut ?: [NSData data];
    out.stderrData = capturedErr ?: [NSData data];
    if (!task.isRunning) {
        out.exitCode = task.terminationStatus;
        out.terminationReason = task.terminationReason;
    } else {
        out.exitCode = -1;
        out.terminationReason = NSTaskTerminationReasonUncaughtSignal;
    }
    return out;
}

static NSString *_Nullable VIMD3DMetalRealpath(NSString *path) {
    if (!path.length) return nil;
    char resolved[PATH_MAX];
    if (!realpath(path.fileSystemRepresentation, resolved)) return nil;
    return [NSFileManager.defaultManager stringWithFileSystemRepresentation:resolved length:strlen(resolved)];
}

static BOOL VIMD3DMetalPathIsWithinCanonicalRoot(NSString *candidateCanonicalPath, NSString *canonicalRoot) {
    if (!candidateCanonicalPath.length || !canonicalRoot.length) return NO;
    if ([candidateCanonicalPath isEqualToString:canonicalRoot]) return YES;
    NSString *prefix = [canonicalRoot hasSuffix:@"/"] ? canonicalRoot : [canonicalRoot stringByAppendingString:@"/"];
    return [candidateCanonicalPath hasPrefix:prefix];
}

static BOOL VIMD3DMetalHasNoSymlinkComponentsFromRoot(NSString *canonicalRoot, NSString *relativeSubpath) {
    NSString *cur = canonicalRoot;
    for (NSString *comp in [relativeSubpath componentsSeparatedByString:@"/"]) {
        if (!comp.length || [comp isEqualToString:@"."]) continue;
        if ([comp isEqualToString:@".."]) return NO;
        cur = [cur stringByAppendingPathComponent:comp];
        struct stat st;
        if (lstat(cur.fileSystemRepresentation, &st) != 0) return NO;
        if (S_ISLNK(st.st_mode)) return NO;
    }
    return YES;
}

static NSString *VIMD3DMetalNormalizeWholeDiskDevice(NSString *dev) {
    NSRegularExpression *wholeDisk = [NSRegularExpression regularExpressionWithPattern:@"^(/dev/disk[0-9]+)" options:0 error:nil];
    NSTextCheckingResult *match = [wholeDisk firstMatchInString:dev options:0 range:NSMakeRange(0, dev.length)];
    if (match && match.numberOfRanges > 1) {
        return [dev substringWithRange:[match rangeAtIndex:1]];
    }
    return dev;
}

static NSDictionary *_Nullable VIMD3DMetalExtractPlistDictionary(NSData *data);

static NSSet<NSString *> *_Nullable VIMD3DMetalAttachedWholeDiskDevices(void) {
    VIMSubprocessOutput *infoOut = VIMD3DMetalRunSubprocess(@"/usr/bin/hdiutil", @[@"info", @"-plist"], nil, @{@"LC_ALL": @"C"}, 15.0);
    if (infoOut.launchError || infoOut.timedOut || infoOut.exitCode != 0) {
        return nil;
    }
    NSDictionary *plist = VIMD3DMetalExtractPlistDictionary(infoOut.stdoutData);
    if (![plist isKindOfClass:NSDictionary.class]) {
        return nil;
    }
    id imagesObj = plist[@"images"];
    if (imagesObj != nil && ![imagesObj isKindOfClass:NSArray.class]) {
        return nil;
    }
    NSMutableSet<NSString *> *devices = [NSMutableSet new];
    for (id imgObj in (NSArray *)imagesObj) {
        if (![imgObj isKindOfClass:NSDictionary.class]) continue;
        NSArray *entities = [((NSDictionary *)imgObj)[@"system-entities"] isKindOfClass:NSArray.class] ? ((NSDictionary *)imgObj)[@"system-entities"] : nil;
        for (id entObj in entities) {
            if (![entObj isKindOfClass:NSDictionary.class]) continue;
            NSString *dev = [((NSDictionary *)entObj)[@"dev-entry"] isKindOfClass:NSString.class] ? ((NSDictionary *)entObj)[@"dev-entry"] : nil;
            if (dev.length) {
                [devices addObject:VIMD3DMetalNormalizeWholeDiskDevice(dev)];
            }
        }
    }
    return devices;
}

static NSDictionary *_Nullable VIMD3DMetalExtractPlistDictionary(NSData *data) {
    if (!data.length) return nil;
    id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL];
    if ([plist isKindOfClass:NSDictionary.class]) return plist;
    NSData *xmlStart = [@"<?xml" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *plistEnd = [@"</plist>" dataUsingEncoding:NSUTF8StringEncoding];
    NSRange start = [data rangeOfData:xmlStart options:0 range:NSMakeRange(0, data.length)];
    NSRange end = [data rangeOfData:plistEnd options:NSDataSearchBackwards range:NSMakeRange(0, data.length)];
    if (start.location == NSNotFound || end.location == NSNotFound || NSMaxRange(end) <= start.location) return nil;
    NSData *slice = [data subdataWithRange:NSMakeRange(start.location, NSMaxRange(end) - start.location)];
    plist = [NSPropertyListSerialization propertyListWithData:slice options:NSPropertyListImmutable format:NULL error:NULL];
    return [plist isKindOfClass:NSDictionary.class] ? plist : nil;
}

static NSString *_Nullable VIMD3DMetalDevSourceRoot(void) {
    NSString *runtime = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime"];
    if ([NSFileManager.defaultManager fileExistsAtPath:runtime]) return nil;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    return [defaults boolForKey:@"VIMDebugMode"] ? [defaults stringForKey:@"VIMDevelopmentSourceRoot"] : nil;
}

static void VIMD3DMetalPostConfigurationChanged(void) {
    if (NSThread.isMainThread) {
        [NSNotificationCenter.defaultCenter postNotificationName:VIMD3DMetalConfigurationChangedNotification object:nil];
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            [NSNotificationCenter.defaultCenter postNotificationName:VIMD3DMetalConfigurationChangedNotification object:nil];
        });
    }
}

static NSURL *VIMD3DMetalApplicationSupportURL(void) {
    NSURL *appSupport = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                             inDomains:NSUserDomainMask].firstObject;
    if (!appSupport) {
        appSupport = [NSURL fileURLWithPath:[NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support"]
                                isDirectory:YES];
    }
    return appSupport;
}

#pragma mark - VIMD3DMetalManager

@implementation VIMD3DMetalManager

+ (NSURL *)managedRuntimeDirectoryURL {
    return [[VIMD3DMetalApplicationSupportURL() URLByAppendingPathComponent:@"Virtual Intel Mac" isDirectory:YES]
            URLByAppendingPathComponent:@"Runtime" isDirectory:YES];
}

+ (NSURL *)managedFrameworkURL {
    return [[self managedRuntimeDirectoryURL] URLByAppendingPathComponent:@"D3DMetal.framework" isDirectory:YES];
}

+ (NSURL *)legacyVirtualAeroGlassFrameworkURL {
    return [[[VIMD3DMetalApplicationSupportURL() URLByAppendingPathComponent:@"Virtual Aero Glass" isDirectory:YES]
             URLByAppendingPathComponent:@"Runtime" isDirectory:YES]
            URLByAppendingPathComponent:@"D3DMetal.framework" isDirectory:YES];
}

+ (BOOL)isManagedFrameworkPath:(nullable NSString *)path {
    if (!path.length) return NO;
    NSString *norm = VIMD3DMetalNormalizeFrameworkPath(path).stringByStandardizingPath;
    NSString *managed = [self managedFrameworkURL].path.stringByStandardizingPath;
    if ([norm isEqualToString:managed]) return YES;
    NSString *resolvedNorm = norm.stringByResolvingSymlinksInPath;
    NSString *resolvedManaged = managed.stringByResolvingSymlinksInPath;
    return [resolvedNorm isEqualToString:resolvedManaged];
}

+ (nullable NSString *)configuredFrameworkPath {
    NSString *saved = [NSUserDefaults.standardUserDefaults stringForKey:VIMD3DMetalFrameworkPathDefaultsKey];
    if (saved.length) {
        return VIMD3DMetalNormalizeFrameworkPath(saved);
    }
    NSURL *managed = [self managedFrameworkURL];
    if ([NSFileManager.defaultManager fileExistsAtPath:managed.path]) {
        return managed.path;
    }
    return nil;
}

+ (nullable NSString *)resolvedFrameworkPathForEnvironment:(nullable NSDictionary<NSString *, NSString *> *)environment {
    NSDictionary<NSString *, NSString *> *env = environment ?: NSProcessInfo.processInfo.environment;
    NSString *vagEnv = env[@"VAG_D3DMETAL_FRAMEWORK_PATH"];
    if (vagEnv.length) return VIMD3DMetalNormalizeFrameworkPath(vagEnv);
    NSString *d3dmEnv = env[@"D3DMETAL_FRAMEWORK_PATH"];
    if (d3dmEnv.length) return VIMD3DMetalNormalizeFrameworkPath(d3dmEnv);
    return [self configuredFrameworkPath];
}

+ (nullable NSString *)bundledD3DMetalNativeLibraryPath {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *bundleLib = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/lib/libd3dmetal-native.dylib"];
    if (bundleLib.length && [fm isReadableFileAtPath:bundleLib]) return bundleLib;

    NSString *devRoot = VIMD3DMetalDevSourceRoot();
    if (devRoot.length) {
        NSArray<NSString *> *devCandidates = @[
            [devRoot stringByAppendingPathComponent:@"Build/GPU-arm64/lib/libd3dmetal-native.dylib"],
            [[devRoot stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"build-out/gpu-arm64/lib/libd3dmetal-native.dylib"],
        ];
        for (NSString *devLib in devCandidates) {
            if ([fm isReadableFileAtPath:devLib]) return devLib;
        }
    }

    NSDictionary<NSString *, NSString *> *env = NSProcessInfo.processInfo.environment;
    for (NSString *envKey in @[@"VIM_D3DMETAL_NATIVE_LIB_PATH", @"VAG_D3DMETAL_NATIVE_LIB_PATH"]) {
        NSString *envLib = env[envKey];
        if (envLib.length && [fm isReadableFileAtPath:envLib]) return envLib;
    }

    return nil;
}

+ (BOOL)setConfiguredFrameworkPath:(nullable NSString *)path error:(NSError **)error {
    if (!path.length) {
        [NSUserDefaults.standardUserDefaults removeObjectForKey:VIMD3DMetalFrameworkPathDefaultsKey];
        [self clearRecordedSelfTestFailure];
        VIMD3DMetalPostConfigurationChanged();
        return YES;
    }
    NSString *normalized = VIMD3DMetalNormalizeFrameworkPath(path);
    VIMD3DMetalValidationResult *result = [self validateFrameworkAtPath:normalized];
    if (!result.valid) {
        if (error) *error = VIMD3DMetalMakeError(2, result.failureReason ?: VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible."));
        return NO;
    }
    [NSUserDefaults.standardUserDefaults setObject:normalized forKey:VIMD3DMetalFrameworkPathDefaultsKey];
    [self clearRecordedSelfTestFailure];
    VIMD3DMetalPostConfigurationChanged();
    return YES;
}

+ (void)recordSelfTestResult:(VIMD3DMetalSelfTestResult *)result forFrameworkAtPath:(nullable NSString *)path {
    NSString *norm = VIMD3DMetalNormalizeFrameworkPath(path.length ? path : result.frameworkPath);
    if (!norm.length) return;
    NSString *canonical = VIMD3DMetalRealpath(norm) ?: norm;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if (result.passed) {
        [self clearRecordedSelfTestFailure];
    } else {
        [defaults setObject:canonical forKey:kVIMSelfTestFailedPathDefaultsKey];
        [defaults setObject:(result.errorMessage ?: VIMLocalized(@"d3dmetal.setup.status.selftest-fail", @"Self-test failed."))
                     forKey:kVIMSelfTestFailureMessageDefaultsKey];
    }
}

+ (nullable NSString *)lastSelfTestFailureForFrameworkAtPath:(nullable NSString *)path {
    if (!path.length) return nil;
    NSString *norm = VIMD3DMetalNormalizeFrameworkPath(path);
    if (!norm.length) return nil;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSString *failedPath = [defaults stringForKey:kVIMSelfTestFailedPathDefaultsKey];
    if (!failedPath.length) return nil;
    NSString *canonical = VIMD3DMetalRealpath(norm) ?: norm;
    if (![failedPath isEqualToString:canonical] && ![failedPath isEqualToString:norm]) {
        return nil;
    }
    return [defaults stringForKey:kVIMSelfTestFailureMessageDefaultsKey];
}

+ (void)clearRecordedSelfTestFailure {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    [defaults removeObjectForKey:kVIMSelfTestFailedPathDefaultsKey];
    [defaults removeObjectForKey:kVIMSelfTestFailureMessageDefaultsKey];
}

#pragma mark - Version & OS Comparison

+ (NSString *)formatOSVersion:(NSOperatingSystemVersion)version {
    if (version.patchVersion > 0) {
        return [NSString stringWithFormat:@"%ld.%ld.%ld",
                (long)version.majorVersion, (long)version.minorVersion, (long)version.patchVersion];
    }
    return [NSString stringWithFormat:@"%ld.%ld", (long)version.majorVersion, (long)version.minorVersion];
}

+ (NSComparisonResult)compareOSVersion:(NSOperatingSystemVersion)lhs toVersion:(NSOperatingSystemVersion)rhs {
    if (lhs.majorVersion != rhs.majorVersion) return lhs.majorVersion < rhs.majorVersion ? NSOrderedAscending : NSOrderedDescending;
    if (lhs.minorVersion != rhs.minorVersion) return lhs.minorVersion < rhs.minorVersion ? NSOrderedAscending : NSOrderedDescending;
    if (lhs.patchVersion != rhs.patchVersion) return lhs.patchVersion < rhs.patchVersion ? NSOrderedAscending : NSOrderedDescending;
    return NSOrderedSame;
}

+ (BOOL)isSupportedVersionString:(nullable NSString *)versionString {
    if (!versionString.length) return NO;
    NSString *s = [versionString stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!s.length) return NO;

    NSScanner *scanner = [NSScanner scannerWithString:s];
    scanner.charactersToBeSkipped = nil;

    NSInteger major = -1;
    NSInteger minor = 0;
    NSInteger patch = 0;
    if (![scanner scanInteger:&major] || major < 0) return NO;

    if ([scanner scanString:@"." intoString:nil]) {
        if (![scanner scanInteger:&minor] || minor < 0) return NO;
        if ([scanner scanString:@"." intoString:nil]) {
            if (![scanner scanInteger:&patch] || patch < 0) return NO;
        }
    }

    if (major > 4) return YES;
    if (major < 4) return NO;

    if (minor > 0 || patch > 0) return YES;

    NSString *rest = [[s substringFromIndex:scanner.scanLocation]
                      stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
    while (rest.length && ([rest hasPrefix:@"-"] || [rest hasPrefix:@"_"] || [rest hasPrefix:@"."])) {
        rest = [[rest substringFromIndex:1] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    }
    if (!rest.length) return YES; // 4.0 or 4.0.0 (GM)
    if ([rest hasPrefix:@"gm"] || [rest hasPrefix:@"rc"] || [rest hasPrefix:@"release"]) return YES;
    if ([rest hasPrefix:@"alpha"] || [rest hasPrefix:@"a"] || [rest hasPrefix:@"dp"] || [rest hasPrefix:@"dev"]) return NO;

    NSString *afterBeta = nil;
    if ([rest hasPrefix:@"beta"]) {
        afterBeta = [rest substringFromIndex:4];
    } else if ([rest hasPrefix:@"b"]) {
        afterBeta = [rest substringFromIndex:1];
    } else {
        return NO;
    }

    afterBeta = [afterBeta stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    while (afterBeta.length && ([afterBeta hasPrefix:@"-"] || [afterBeta hasPrefix:@"_"] || [afterBeta hasPrefix:@"."])) {
        afterBeta = [[afterBeta substringFromIndex:1] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    }
    NSScanner *betaScanner = [NSScanner scannerWithString:afterBeta];
    betaScanner.charactersToBeSkipped = nil;
    NSInteger betaNumber = -1;
    if (![betaScanner scanInteger:&betaNumber] || betaNumber < 0) return NO;
    return betaNumber >= 4;
}

+ (BOOL)isSupportedInfoPlistDictionary:(nullable NSDictionary *)info
                          shortVersion:(NSString *_Nullable *_Nullable)outShortVersion
                         bundleVersion:(NSString *_Nullable *_Nullable)outBundleVersion {
    NSString *shortVer = [info[@"CFBundleShortVersionString"] isKindOfClass:NSString.class] ? info[@"CFBundleShortVersionString"] : nil;
    NSString *bundleVer = [info[@"CFBundleVersion"] isKindOfClass:NSString.class] ? info[@"CFBundleVersion"] : nil;
    if (outShortVersion) *outShortVersion = shortVer;
    if (outBundleVersion) *outBundleVersion = bundleVer;

    BOOL hasShort = shortVer.length > 0;
    BOOL hasBundle = bundleVer.length > 0;
    if (hasShort && [shortVer rangeOfString:@"."].location != NSNotFound) {
        BOOL ok = [self isSupportedVersionString:shortVer];
        if (ok && hasBundle && [bundleVer rangeOfString:@"."].location != NSNotFound) {
            ok = [self isSupportedVersionString:bundleVer];
        }
        return ok;
    }
    if (hasBundle) return [self isSupportedVersionString:bundleVer];
    if (hasShort) return [self isSupportedVersionString:shortVer];
    return NO;
}

#pragma mark - Mach-O Inspection

+ (void)finalizeBinaryCheck:(VIMD3DMetalBinaryCheck *)check
                  arm64Info:(VIMMachOSliceInfo)arm64Info
               fallbackInfo:(VIMMachOSliceInfo)fallbackInfo {
    check.arm64HeaderParsed = arm64Info.validMachO;
    VIMMachOSliceInfo chosen;
    memset(&chosen, 0, sizeof(chosen));
    if (arm64Info.validMachO) {
        chosen = arm64Info;
    } else if (!check.hasARM64) {
        chosen = fallbackInfo;
    }
    if (chosen.hasSourceVersion) {
        uint64_t dec = 0;
        check.sourceVersionDisplay = VIMD3DMetalFormatSourceVersion(chosen.sourceVersionRaw, &dec);
        check.sourceVersionDecimal = dec;
    }
    if (chosen.hasMinOS) {
        check.hasMinOS = YES;
        check.minOSVersion = chosen.minOS;
        check.minOSString = [self formatOSVersion:chosen.minOS];
    }
    if (!check.hasARM64 && !check.errorDetail.length) {
        check.errorDetail = check.hasX86_64 ? @"x86_64 only (no arm64 slice)" : @"No arm64 slice";
    }
}

+ (VIMD3DMetalBinaryCheck *)inspectMachOHeaderData:(NSData *)data relativePath:(NSString *)relativePath {
    VIMD3DMetalBinaryCheck *check = [VIMD3DMetalBinaryCheck new];
    check.relativePath = relativePath;
    if (!data.length) {
        check.exists = NO;
        check.errorDetail = @"Empty Mach-O data";
        return check;
    }
    check.exists = YES;
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t len = data.length;
    if (len < sizeof(uint32_t)) {
        check.errorDetail = @"Truncated Mach-O header";
        return check;
    }

    uint32_t magic = 0;
    memcpy(&magic, bytes, sizeof(magic));

    VIMMachOSliceInfo arm64Info;
    VIMMachOSliceInfo fallbackInfo;
    memset(&arm64Info, 0, sizeof(arm64Info));
    memset(&fallbackInfo, 0, sizeof(fallbackInfo));

    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        if (len >= sizeof(struct fat_header)) {
            struct fat_header fh;
            memcpy(&fh, bytes, sizeof(fh));
            uint32_t nfat = OSSwapBigToHostInt32(fh.nfat_arch);
            if (nfat > 64) nfat = 64;
            for (uint32_t i = 0; i < nfat; i++) {
                size_t entryOff = sizeof(struct fat_header) + (size_t)i * sizeof(struct fat_arch);
                if (entryOff + sizeof(struct fat_arch) > len) break;
                struct fat_arch fa;
                memcpy(&fa, bytes + entryOff, sizeof(fa));
                uint32_t cputype = OSSwapBigToHostInt32((uint32_t)fa.cputype);
                uint32_t cpusubtype = OSSwapBigToHostInt32((uint32_t)fa.cpusubtype);
                uint32_t off = OSSwapBigToHostInt32(fa.offset);
                uint32_t sz = OSSwapBigToHostInt32(fa.size);

                uint32_t subtypeNoMask = cpusubtype & ~(uint32_t)CPU_SUBTYPE_MASK;
                if ((cpu_type_t)cputype == CPU_TYPE_ARM64 && subtypeNoMask != (uint32_t)CPU_SUBTYPE_ARM64E) {
                    check.hasARM64 = YES;
                    check.arm64SliceOffset = off;
                    check.arm64SliceSize = sz;
                } else if ((cpu_type_t)cputype == CPU_TYPE_X86_64) {
                    check.hasX86_64 = YES;
                }

                VIMMachOSliceInfo slice = VIMD3DMetalParseMachOSliceFromMemory(bytes, len, off, sz);
                if (!slice.validMachO) continue;
                if (slice.isARM64) {
                    check.hasARM64 = YES;
                    arm64Info = slice;
                } else if (slice.isX86_64) {
                    check.hasX86_64 = YES;
                    if (!fallbackInfo.validMachO) fallbackInfo = slice;
                } else if (!fallbackInfo.validMachO) {
                    fallbackInfo = slice;
                }
            }
        }
    } else if (magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        if (len >= sizeof(struct fat_header)) {
            struct fat_header fh;
            memcpy(&fh, bytes, sizeof(fh));
            uint32_t nfat = OSSwapBigToHostInt32(fh.nfat_arch);
            if (nfat > 64) nfat = 64;
            for (uint32_t i = 0; i < nfat; i++) {
                size_t entryOff = sizeof(struct fat_header) + (size_t)i * sizeof(struct fat_arch_64);
                if (entryOff + sizeof(struct fat_arch_64) > len) break;
                struct fat_arch_64 fa;
                memcpy(&fa, bytes + entryOff, sizeof(fa));
                uint32_t cputype = OSSwapBigToHostInt32((uint32_t)fa.cputype);
                uint32_t cpusubtype = OSSwapBigToHostInt32((uint32_t)fa.cpusubtype);
                uint64_t off = OSSwapBigToHostInt64(fa.offset);
                uint64_t sz = OSSwapBigToHostInt64(fa.size);

                uint32_t subtypeNoMask = cpusubtype & ~(uint32_t)CPU_SUBTYPE_MASK;
                if ((cpu_type_t)cputype == CPU_TYPE_ARM64 && subtypeNoMask != (uint32_t)CPU_SUBTYPE_ARM64E) {
                    check.hasARM64 = YES;
                    check.arm64SliceOffset = off;
                    check.arm64SliceSize = sz;
                } else if ((cpu_type_t)cputype == CPU_TYPE_X86_64) {
                    check.hasX86_64 = YES;
                }

                VIMMachOSliceInfo slice = VIMD3DMetalParseMachOSliceFromMemory(bytes, len, off, sz);
                if (!slice.validMachO) continue;
                if (slice.isARM64) {
                    check.hasARM64 = YES;
                    arm64Info = slice;
                } else if (slice.isX86_64) {
                    check.hasX86_64 = YES;
                    if (!fallbackInfo.validMachO) fallbackInfo = slice;
                } else if (!fallbackInfo.validMachO) {
                    fallbackInfo = slice;
                }
            }
        }
    } else {
        VIMMachOSliceInfo slice = VIMD3DMetalParseMachOSliceFromMemory(bytes, len, 0, len);
        if (slice.validMachO) {
            if (slice.isARM64) {
                check.hasARM64 = YES;
                check.arm64SliceOffset = 0;
                check.arm64SliceSize = len;
                arm64Info = slice;
            } else if (slice.isX86_64) {
                check.hasX86_64 = YES;
                fallbackInfo = slice;
            } else {
                fallbackInfo = slice;
            }
        } else {
            check.errorDetail = @"Not a valid Mach-O binary";
        }
    }

    [self finalizeBinaryCheck:check arm64Info:arm64Info fallbackInfo:fallbackInfo];
    return check;
}

+ (VIMD3DMetalBinaryCheck *)inspectMachOBinaryAtPath:(NSString *)path relativePath:(NSString *)relativePath {
    VIMD3DMetalBinaryCheck *check = [VIMD3DMetalBinaryCheck new];
    check.relativePath = relativePath;

    struct stat st;
    if (stat(path.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        check.exists = NO;
        check.errorDetail = @"Missing binary";
        return check;
    }
    check.exists = YES;
    uint64_t fileSize = (uint64_t)st.st_size;

    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        check.errorDetail = [NSString stringWithFormat:@"Unreadable binary (%s)", strerror(errno)];
        return check;
    }

    uint32_t magic = 0;
    if (!VIMD3DMetalPreadExact(fd, &magic, sizeof(magic), 0)) {
        close(fd);
        check.errorDetail = @"Truncated Mach-O header";
        return check;
    }

    VIMMachOSliceInfo arm64Info;
    VIMMachOSliceInfo fallbackInfo;
    memset(&arm64Info, 0, sizeof(arm64Info));
    memset(&fallbackInfo, 0, sizeof(fallbackInfo));

    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        struct fat_header fh;
        if (VIMD3DMetalPreadExact(fd, &fh, sizeof(fh), 0)) {
            uint32_t nfat = OSSwapBigToHostInt32(fh.nfat_arch);
            if (nfat > 64) nfat = 64;
            for (uint32_t i = 0; i < nfat; i++) {
                struct fat_arch fa;
                off_t entryOff = (off_t)(sizeof(struct fat_header) + (size_t)i * sizeof(struct fat_arch));
                if (!VIMD3DMetalPreadExact(fd, &fa, sizeof(fa), entryOff)) break;
                uint32_t off = OSSwapBigToHostInt32(fa.offset);
                uint32_t sz = OSSwapBigToHostInt32(fa.size);
                VIMMachOSliceInfo slice = VIMD3DMetalParseMachOSliceFromFD(fd, off, sz, fileSize);
                if (!slice.validMachO) continue;
                if (slice.isARM64) {
                    check.hasARM64 = YES;
                    check.arm64SliceOffset = off;
                    check.arm64SliceSize = sz;
                    arm64Info = slice;
                } else if (slice.isX86_64) {
                    check.hasX86_64 = YES;
                    if (!fallbackInfo.validMachO) fallbackInfo = slice;
                } else if (!fallbackInfo.validMachO) {
                    fallbackInfo = slice;
                }
            }
        }
    } else if (magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        struct fat_header fh;
        if (VIMD3DMetalPreadExact(fd, &fh, sizeof(fh), 0)) {
            uint32_t nfat = OSSwapBigToHostInt32(fh.nfat_arch);
            if (nfat > 64) nfat = 64;
            for (uint32_t i = 0; i < nfat; i++) {
                struct fat_arch_64 fa;
                off_t entryOff = (off_t)(sizeof(struct fat_header) + (size_t)i * sizeof(struct fat_arch_64));
                if (!VIMD3DMetalPreadExact(fd, &fa, sizeof(fa), entryOff)) break;
                uint64_t off = OSSwapBigToHostInt64(fa.offset);
                uint64_t sz = OSSwapBigToHostInt64(fa.size);
                VIMMachOSliceInfo slice = VIMD3DMetalParseMachOSliceFromFD(fd, off, sz, fileSize);
                if (!slice.validMachO) continue;
                if (slice.isARM64) {
                    check.hasARM64 = YES;
                    check.arm64SliceOffset = off;
                    check.arm64SliceSize = sz;
                    arm64Info = slice;
                } else if (slice.isX86_64) {
                    check.hasX86_64 = YES;
                    if (!fallbackInfo.validMachO) fallbackInfo = slice;
                } else if (!fallbackInfo.validMachO) {
                    fallbackInfo = slice;
                }
            }
        }
    } else {
        VIMMachOSliceInfo slice = VIMD3DMetalParseMachOSliceFromFD(fd, 0, fileSize, fileSize);
        if (slice.validMachO) {
            if (slice.isARM64) {
                check.hasARM64 = YES;
                check.arm64SliceOffset = 0;
                check.arm64SliceSize = fileSize;
                arm64Info = slice;
            } else if (slice.isX86_64) {
                check.hasX86_64 = YES;
                fallbackInfo = slice;
            } else {
                fallbackInfo = slice;
            }
        } else {
            check.errorDetail = @"Not a valid Mach-O binary";
        }
    }

    close(fd);
    [self finalizeBinaryCheck:check arm64Info:arm64Info fallbackInfo:fallbackInfo];
    return check;
}

#pragma mark - Symlink Containment & Full Validation Gate

+ (BOOL)validateFrameworkSymlinkContainmentAtPath:(NSString *)frameworkPath
                                    failureReason:(NSString *_Nullable *_Nullable)outFailureReason {
    NSString *canonicalRoot = VIMD3DMetalRealpath(frameworkPath);
    if (!canonicalRoot.length) {
        if (outFailureReason) {
            *outFailureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.not-found-at-path", @"No D3DMetal.framework bundle was found at “%@”."), frameworkPath ?: @""];
        }
        return NO;
    }

    struct stat rootSt;
    if (stat(canonicalRoot.fileSystemRepresentation, &rootSt) != 0 || !S_ISDIR(rootSt.st_mode)) {
        if (outFailureReason) {
            *outFailureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.not-found-at-path", @"No D3DMetal.framework bundle was found at “%@”."), frameworkPath ?: @""];
        }
        return NO;
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *dirRelStack = [NSMutableArray arrayWithObject:@""];
    NSUInteger visitedEntries = 0;
    const NSUInteger kMaxEntries = 4096;

    while (dirRelStack.count > 0) {
        NSString *relDir = dirRelStack.lastObject;
        [dirRelStack removeLastObject];
        NSString *absDir = relDir.length ? [canonicalRoot stringByAppendingPathComponent:relDir] : canonicalRoot;

        NSError *dirErr = nil;
        NSArray<NSString *> *children = [fm contentsOfDirectoryAtPath:absDir error:&dirErr];
        if (!children) {
            if (outFailureReason) {
                *outFailureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.unsafe-symlink", @"Rejected unsafe symlink inside D3DMetal.framework (%@)."), relDir.length ? relDir : canonicalRoot.lastPathComponent];
            }
            return NO;
        }
        for (NSString *child in children) {
            visitedEntries++;
            if (visitedEntries > kMaxEntries) {
                if (outFailureReason) {
                    *outFailureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.unsafe-symlink", @"Rejected unsafe symlink inside D3DMetal.framework (%@)."), relDir.length ? relDir : child];
                }
                return NO;
            }
            NSString *childRel = relDir.length ? [relDir stringByAppendingPathComponent:child] : child;
            NSString *childAbs = [canonicalRoot stringByAppendingPathComponent:childRel];

            struct stat st;
            if (lstat(childAbs.fileSystemRepresentation, &st) != 0) {
                if (outFailureReason) {
                    *outFailureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.unsafe-symlink", @"Rejected unsafe symlink inside D3DMetal.framework (%@)."), childRel];
                }
                return NO;
            }

            if (S_ISDIR(st.st_mode)) {
                [dirRelStack addObject:childRel];
                continue;
            }

            if (S_ISLNK(st.st_mode)) {
                // First require the OS kernel's true POSIX realpath(childAbs) to resolve within canonicalRoot.
                // This catches intermediate symlink/.. escapes (e.g. hop1 -> ../.., hop2 -> hop1/../..),
                // dangling symlinks, and symlink loops directly via OS path resolution.
                NSString *osReal = VIMD3DMetalRealpath(childAbs);
                if (!osReal.length || !VIMD3DMetalPathIsWithinCanonicalRoot(osReal, canonicalRoot)) {
                    if (outFailureReason) {
                        *outFailureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.unsafe-symlink", @"Rejected unsafe symlink inside D3DMetal.framework (%@)."), childRel];
                    }
                    return NO;
                }

                // Also verify each symlink's raw target is non-absolute and relative hops never escape.
                NSString *curRel = childRel;
                NSString *curAbs = childAbs;
                NSMutableSet<NSString *> *seenLinks = [NSMutableSet new];
                BOOL resolved = NO;

                for (NSUInteger hop = 0; hop < kVIMMaxSymlinkDepth; hop++) {
                    if ([seenLinks containsObject:curRel]) break;
                    [seenLinks addObject:curRel];

                    char linkBuf[PATH_MAX + 1];
                    ssize_t linkLen = readlink(curAbs.fileSystemRepresentation, linkBuf, PATH_MAX);
                    if (linkLen <= 0 || linkLen >= PATH_MAX) break;
                    linkBuf[linkLen] = '\0';
                    if (memchr(linkBuf, 0, (size_t)linkLen) != NULL) break;
                    if (linkBuf[0] == '/') break; // Reject absolute symlink target.

                    NSString *target = [fm stringWithFileSystemRepresentation:linkBuf length:(size_t)linkLen];
                    if (!target.length || [target containsString:@"\\"]) break;

                    // Resolve relative target component-by-component within canonicalRoot.
                    NSMutableArray<NSString *> *stack = [NSMutableArray new];
                    NSString *parentRel = [curRel stringByDeletingLastPathComponent];
                    if (parentRel.length && ![parentRel isEqualToString:@"."]) {
                        for (NSString *c in [parentRel componentsSeparatedByString:@"/"]) {
                            if (c.length && ![c isEqualToString:@"."]) [stack addObject:c];
                        }
                    }

                    BOOL escaped = NO;
                    for (NSString *comp in [target componentsSeparatedByString:@"/"]) {
                        if (!comp.length || [comp isEqualToString:@"."]) continue;
                        if ([comp isEqualToString:@".."]) {
                            if (stack.count == 0) {
                                escaped = YES;
                                break;
                            }
                            [stack removeLastObject];
                        } else {
                            [stack addObject:comp];
                        }
                    }
                    if (escaped) break;

                    NSString *nextRel = stack.count ? [stack componentsJoinedByString:@"/"] : @"";
                    NSString *nextAbs = nextRel.length ? [canonicalRoot stringByAppendingPathComponent:nextRel] : canonicalRoot;
                    struct stat nextSt;
                    if (lstat(nextAbs.fileSystemRepresentation, &nextSt) != 0) {
                        // Dangling symlink.
                        break;
                    }
                    if (!S_ISLNK(nextSt.st_mode)) {
                        NSString *finalReal = VIMD3DMetalRealpath(nextAbs);
                        if (finalReal.length && VIMD3DMetalPathIsWithinCanonicalRoot(finalReal, canonicalRoot)) {
                            resolved = YES;
                        }
                        break;
                    }
                    curRel = nextRel;
                    curAbs = nextAbs;
                }

                if (!resolved) {
                    if (outFailureReason) {
                        *outFailureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.unsafe-symlink", @"Rejected unsafe symlink inside D3DMetal.framework (%@)."), childRel];
                    }
                    return NO;
                }
            }
        }
    }
    return YES;
}

+ (VIMD3DMetalValidationResult *)validateFrameworkAtPath:(nullable NSString *)path {
    return [self validateFrameworkAtPath:path hostOSVersion:NSProcessInfo.processInfo.operatingSystemVersion];
}

+ (VIMD3DMetalValidationResult *)validateFrameworkAtPath:(nullable NSString *)path
                                          hostOSVersion:(NSOperatingSystemVersion)hostVersion {
    VIMD3DMetalValidationResult *result = [VIMD3DMetalValidationResult new];
    NSString *normalized = VIMD3DMetalNormalizeFrameworkPath(path);
    result.frameworkPath = normalized;
    result.expectedBinaryCount = 5;
    result.hostOSVersion = hostVersion;
    result.hostOSString = [self formatOSVersion:hostVersion];
    result.hostOSCompatible = YES;
    result.isManagedCopy = [self isManagedFrameworkPath:normalized];

    if (!normalized.length) {
        result.binaryChecks = @[];
        result.failureReason = VIMLocalized(@"d3dmetal.error.not-configured", @"No D3DMetal.framework is configured. Import Apple’s Evaluation environment for Windows games 4.0 beta 4 or newer, or continue using built-in DXMT.");
        return result;
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:normalized isDirectory:&isDir] || !isDir) {
        result.binaryChecks = @[];
        result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.not-found-at-path", @"No D3DMetal.framework bundle was found at “%@”."), normalized];
        return result;
    }

    NSString *canonicalRoot = VIMD3DMetalRealpath(normalized);
    NSString *symlinkError = nil;
    if (!canonicalRoot.length || ![self validateFrameworkSymlinkContainmentAtPath:normalized failureReason:&symlinkError]) {
        result.binaryChecks = @[];
        result.failureReason = symlinkError ?: [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.unsafe-symlink", @"Rejected unsafe symlink inside D3DMetal.framework (%@)."), normalized.lastPathComponent];
        return result;
    }

    // 1. Parse Info.plist (Versions/A/Resources/Info.plist, fallback Resources/Info.plist).
    NSString *infoPlistPath = [normalized stringByAppendingPathComponent:@"Versions/A/Resources/Info.plist"];
    if (![fm isReadableFileAtPath:infoPlistPath]) {
        infoPlistPath = [normalized stringByAppendingPathComponent:@"Resources/Info.plist"];
    }
    if ([fm fileExistsAtPath:infoPlistPath]) {
        NSString *realInfo = VIMD3DMetalRealpath(infoPlistPath);
        if (!realInfo.length || !VIMD3DMetalPathIsWithinCanonicalRoot(realInfo, canonicalRoot)) {
            result.binaryChecks = @[];
            result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.path-escape", @"D3DMetal.framework contains a file path escaping its bundle root (%@)."), @"Info.plist"];
            return result;
        }
    }
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
    NSString *shortVer = nil;
    NSString *bundleVer = nil;
    BOOL versionOK = [self isSupportedInfoPlistDictionary:info shortVersion:&shortVer bundleVersion:&bundleVer];
    result.shortVersion = shortVer;
    result.bundleVersion = bundleVer;
    if ([info isKindOfClass:NSDictionary.class] && [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class]) {
        result.bundleIdentifier = info[@"CFBundleIdentifier"];
    }

    // 2. Inspect all 5 required Mach-O binaries: Versions/A/D3DMetal + 4 Resources/*.dylib.
    NSArray<NSString *> *requiredRelativePaths = @[
        @"Versions/A/D3DMetal",
        @"Versions/A/Resources/libmetalirconverter.dylib",
        @"Versions/A/Resources/libdxcompiler.dylib",
        @"Versions/A/Resources/libdxilconv.dylib",
        @"Versions/A/Resources/libdxccontainer.dylib",
    ];

    NSMutableArray<VIMD3DMetalBinaryCheck *> *checks = [NSMutableArray arrayWithCapacity:requiredRelativePaths.count];
    NSUInteger arm64Count = 0;
    BOOL anyX86 = NO;
    BOOL anyMissing = NO;
    NSMutableArray<NSString *> *missingNames = [NSMutableArray new];

    BOOL foundMinOS = NO;
    NSOperatingSystemVersion maxMinOS = {0, 0, 0};

    for (NSString *rel in requiredRelativePaths) {
        NSString *fullPath = [normalized stringByAppendingPathComponent:rel];
        if (![fm fileExistsAtPath:fullPath] && [rel hasPrefix:@"Versions/A/Resources/"]) {
            NSString *altRel = [@"Resources/" stringByAppendingString:rel.lastPathComponent];
            NSString *altPath = [normalized stringByAppendingPathComponent:altRel];
            if ([fm fileExistsAtPath:altPath]) {
                fullPath = altPath;
            }
        }
        if ([fm fileExistsAtPath:fullPath]) {
            NSString *realBin = VIMD3DMetalRealpath(fullPath);
            if (!realBin.length || !VIMD3DMetalPathIsWithinCanonicalRoot(realBin, canonicalRoot)) {
                result.binaryChecks = checks;
                result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.path-escape", @"D3DMetal.framework contains a file path escaping its bundle root (%@)."), rel];
                return result;
            }
        }
        VIMD3DMetalBinaryCheck *check = [self inspectMachOBinaryAtPath:fullPath relativePath:rel];
        [checks addObject:check];
        if (!check.exists) {
            anyMissing = YES;
            [missingNames addObject:rel.lastPathComponent];
        }
        if (check.hasARM64) arm64Count++;
        if (check.hasX86_64) anyX86 = YES;
        if (check.hasMinOS) {
            if (!foundMinOS || [self compareOSVersion:check.minOSVersion toVersion:maxMinOS] == NSOrderedDescending) {
                maxMinOS = check.minOSVersion;
                foundMinOS = YES;
            }
        }
    }

    result.binaryChecks = checks;
    result.arm64SliceCount = arm64Count;
    result.allARM64Present = (arm64Count == requiredRelativePaths.count);
    result.x86_64Only = (arm64Count == 0 && anyX86);

    VIMD3DMetalBinaryCheck *mainBinary = checks.firstObject;
    result.sourceVersionDecimal = mainBinary.sourceVersionDecimal;
    result.sourceVersionDisplay = mainBinary.sourceVersionDisplay;

    if (foundMinOS) {
        result.hasMinOS = YES;
        result.requiredMinOS = maxMinOS;
        result.requiredMinOSString = [self formatOSVersion:maxMinOS];
        result.hostOSCompatible = ([self compareOSVersion:hostVersion toVersion:maxMinOS] != NSOrderedAscending);
    }

    result.versionSupported = versionOK;

    // 4. LC_SOURCE_VERSION gate (>= 44005000000000 when present).
    BOOL sourceVersionOK = (result.sourceVersionDecimal == 0 || result.sourceVersionDecimal >= VIMD3DMetalMinimumSourceVersionDecimal);
    result.sourceVersionSupported = sourceVersionOK;

    // 5. Determine overall verdict and exact user-facing failure diagnostic.
    NSString *verLabel = result.displayVersion;
    if (!mainBinary.exists) {
        result.failureReason = VIMLocalized(@"d3dmetal.error.missing-main-binary", @"D3DMetal.framework/Versions/A/D3DMetal is missing. Select a complete Apple D3DMetal 4.0 beta 4 or newer framework bundle.");
        return result;
    }

    if (result.x86_64Only) {
        result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.x86-only", @"Detected D3DMetal %@ (x86_64-only). Native ARM64 D3DMetal 4.0 beta 4 or newer is required."), verLabel];
        return result;
    }

    if (!versionOK) {
        if (!shortVer.length && !bundleVer.length) {
            result.failureReason = VIMLocalized(@"d3dmetal.error.missing-version", @"Could not read version information from D3DMetal.framework/Resources/Info.plist. Native ARM64 D3DMetal 4.0 beta 4 or newer is required.");
        } else {
            result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.version-too-old", @"Detected D3DMetal %@. Native ARM64 D3DMetal 4.0 beta 4 or newer is required."), verLabel];
        }
        return result;
    }

    if (!sourceVersionOK) {
        result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.source-version-too-old", @"Detected D3DMetal %@ (source version %@). Native ARM64 D3DMetal 4.0 beta 4 or newer is required."), verLabel, result.sourceVersionDisplay ?: @"0"];
        return result;
    }

    if (anyMissing) {
        result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.missing-support-dylibs", @"D3DMetal %@ is incomplete (missing: %@). Select a complete Apple D3DMetal 4.0 beta 4 or newer framework."), verLabel, [missingNames componentsJoinedByString:@", "]];
        return result;
    }

    if (!result.allARM64Present) {
        result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.partial-arm64", @"D3DMetal %@ is missing native ARM64 slices (%lu of %lu required binaries have arm64). Apple D3DMetal 4.0 beta 4 or newer is required."), verLabel, (unsigned long)result.arm64SliceCount, (unsigned long)result.expectedBinaryCount];
        return result;
    }

    if (!result.hostOSCompatible) {
        result.failureReason = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.macos-too-old", @"D3DMetal %@ requires macOS %@ or newer (this Mac is running macOS %@)."), verLabel, result.requiredMinOSString ?: @"27.0", result.hostOSString];
        return result;
    }

    result.valid = YES;
    return result;
}

+ (VIMD3DMetalValidationResult *)validateConfiguredFramework {
    return [self validateFrameworkAtPath:[self configuredFrameworkPath]];
}

#pragma mark - Auto-Detect

+ (NSArray<VIMD3DMetalDetectedCandidate *> *)detectLocalInstallations {
    NSMutableArray<NSArray<NSString *> *> *probes = [NSMutableArray new];
    [probes addObject:@[VIMLocalized(@"d3dmetal.source.managed", @"ChimeraVM Runtime"), [self managedFrameworkURL].path]];
    [probes addObject:@[VIMLocalized(@"d3dmetal.source.legacy-vag", @"Virtual Aero Glass Runtime"), [self legacyVirtualAeroGlassFrameworkURL].path]];

    [probes addObjectsFromArray:@[
        @[VIMLocalized(@"d3dmetal.source.library-frameworks", @"/Library/Frameworks"), @"/Library/Frameworks/D3DMetal.framework"],
        @[VIMLocalized(@"d3dmetal.source.crossover-preview-4", @"CrossOver Preview (GPTk 4)"), @"/Applications/CrossOver Preview.app/Contents/SharedSupport/CrossOver/lib/apple_gptk/external/D3DMetal.framework"],
        @[VIMLocalized(@"d3dmetal.source.crossover-4", @"CrossOver (GPTk 4)"), @"/Applications/CrossOver.app/Contents/SharedSupport/CrossOver/lib/apple_gptk/external/D3DMetal.framework"],
        @[VIMLocalized(@"d3dmetal.source.crossover-preview-3", @"CrossOver Preview (GPTk 3)"), @"/Applications/CrossOver Preview.app/Contents/SharedSupport/CrossOver/lib/apple_gptk3/external/D3DMetal.framework"],
        @[VIMLocalized(@"d3dmetal.source.crossover-3", @"CrossOver (GPTk 3)"), @"/Applications/CrossOver.app/Contents/SharedSupport/CrossOver/lib/apple_gptk3/external/D3DMetal.framework"],
        @[VIMLocalized(@"d3dmetal.source.utm", @"UTM"), @"/Applications/UTM.app/Contents/Frameworks/D3DMetal.framework"],
        @[VIMLocalized(@"d3dmetal.source.whisky", @"Whisky"), @"/Applications/Whisky.app/Contents/Resources/Libraries/Wine/lib/external/D3DMetal.framework"],
    ]];

    NSString *configured = [self configuredFrameworkPath];
    if (configured.length) {
        [probes addObject:@[VIMLocalized(@"d3dmetal.source.configured", @"Configured Framework"), configured]];
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableSet<NSString *> *seenResolved = [NSMutableSet new];
    NSMutableArray<VIMD3DMetalDetectedCandidate *> *results = [NSMutableArray new];

    for (NSArray<NSString *> *entry in probes) {
        NSString *label = entry[0];
        NSString *path = entry[1];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:path isDirectory:&isDir] || !isDir) continue;
        NSString *resolved = [NSURL fileURLWithPath:path].URLByResolvingSymlinksInPath.path;
        if ([seenResolved containsObject:resolved]) continue;
        [seenResolved addObject:resolved];

        VIMD3DMetalDetectedCandidate *candidate = [VIMD3DMetalDetectedCandidate new];
        candidate.sourceLabel = label;
        candidate.frameworkPath = path;
        candidate.validation = [self validateFrameworkAtPath:path];
        [results addObject:candidate];
    }

    [results sortUsingComparator:^NSComparisonResult(VIMD3DMetalDetectedCandidate *a, VIMD3DMetalDetectedCandidate *b) {
        if (a.validation.valid != b.validation.valid) return a.validation.valid ? NSOrderedAscending : NSOrderedDescending;
        return NSOrderedSame;
    }];
    return results;
}

#pragma mark - Copy, Atomic Install, Nested DMG Import, Remove

+ (nullable VIMD3DMetalValidationResult *)installStagedFrameworkAtURL:(NSURL *)stagedFrameworkURL
                                                       toDirectoryURL:(NSURL *)destinationDirectory
                                                      persistDefaults:(BOOL)persistDefaults
                                                                error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    VIMD3DMetalValidationResult *postCheck = [self validateFrameworkAtPath:stagedFrameworkURL.path];
    if (!postCheck.valid) {
        if (error) *error = VIMD3DMetalMakeError(12, postCheck.failureReason ?: VIMLocalized(@"d3dmetal.error.copied-invalid", @"Copied D3DMetal.framework failed post-copy verification."));
        return nil;
    }

    if (![fm createDirectoryAtURL:destinationDirectory withIntermediateDirectories:YES attributes:nil error:error]) {
        return nil;
    }

    NSURL *finalURL = [destinationDirectory URLByAppendingPathComponent:@"D3DMetal.framework" isDirectory:YES];
    NSError *replaceError = nil;
    NSURL *resultingURL = nil;
    NSURL *backupURL = nil;

    struct stat dstSt;
    BOOL dstExists = (lstat(finalURL.path.fileSystemRepresentation, &dstSt) == 0);
    if (dstExists && S_ISLNK(dstSt.st_mode)) {
        // Remove broken or valid symlink at destination before moving staged directory in place.
        if (![fm removeItemAtURL:finalURL error:&replaceError]) {
            if (error) *error = replaceError ?: VIMD3DMetalMakeError(13, VIMLocalized(@"d3dmetal.error.replace-failed", @"Failed to replace existing D3DMetal.framework."));
            return nil;
        }
        dstExists = NO;
    }

    if (dstExists) {
        NSString *backupName = [NSString stringWithFormat:@".D3DMetal.framework.backup.%@", NSUUID.UUID.UUIDString];
        backupURL = [destinationDirectory URLByAppendingPathComponent:backupName isDirectory:YES];
        if (![fm replaceItemAtURL:finalURL
                    withItemAtURL:stagedFrameworkURL
                   backupItemName:backupName
                          options:NSFileManagerItemReplacementWithoutDeletingBackupItem
                 resultingItemURL:&resultingURL
                            error:&replaceError]) {
            if (error) *error = replaceError ?: VIMD3DMetalMakeError(13, VIMLocalized(@"d3dmetal.error.replace-failed", @"Failed to replace existing D3DMetal.framework."));
            return nil;
        }
    } else {
        if (![fm moveItemAtURL:stagedFrameworkURL toURL:finalURL error:&replaceError]) {
            if (error) *error = replaceError ?: VIMD3DMetalMakeError(13, VIMLocalized(@"d3dmetal.error.replace-failed", @"Failed to replace existing D3DMetal.framework."));
            return nil;
        }
    }

    VIMD3DMetalValidationResult *finalResult = [self validateFrameworkAtPath:finalURL.path];
    if (!finalResult.valid) {
        // Roll back to previous backup if post-replace validation fails.
        [fm removeItemAtURL:finalURL error:nil];
        if (backupURL && [fm fileExistsAtPath:backupURL.path]) {
            [fm moveItemAtURL:backupURL toURL:finalURL error:nil];
        }
        if (error) *error = VIMD3DMetalMakeError(12, finalResult.failureReason ?: VIMLocalized(@"d3dmetal.error.copied-invalid", @"Copied D3DMetal.framework failed post-copy verification."));
        return nil;
    }

    if (backupURL) {
        [fm removeItemAtURL:backupURL error:nil];
    }
    NSString *configuredNow = [self configuredFrameworkPath];
    BOOL matchesConfigured = configuredNow.length &&
        ([configuredNow isEqualToString:finalResult.frameworkPath] ||
         [VIMD3DMetalRealpath(configuredNow) isEqualToString:VIMD3DMetalRealpath(finalResult.frameworkPath)]);
    if (persistDefaults || matchesConfigured) {
        [self clearRecordedSelfTestFailure];
    }
    if (persistDefaults) {
        [NSUserDefaults.standardUserDefaults setObject:finalResult.frameworkPath forKey:VIMD3DMetalFrameworkPathDefaultsKey];
        VIMD3DMetalPostConfigurationChanged();
    }
    return finalResult;
}

+ (nullable VIMD3DMetalValidationResult *)copyFrameworkAtURL:(NSURL *)sourceURL
                                              toDirectoryURL:(NSURL *)destinationDirectory
                                                       error:(NSError **)error {
    NSString *sourcePath = VIMD3DMetalNormalizeFrameworkPath(sourceURL.path);
    VIMD3DMetalValidationResult *preCheck = [self validateFrameworkAtPath:sourcePath];
    if (!preCheck.valid) {
        if (error) *error = VIMD3DMetalMakeError(10, preCheck.failureReason ?: VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible."));
        return nil;
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtURL:destinationDirectory withIntermediateDirectories:YES attributes:nil error:error]) {
        return nil;
    }

    NSURL *finalURL = [destinationDirectory URLByAppendingPathComponent:@"D3DMetal.framework" isDirectory:YES];
    NSString *resolvedSrc = [NSURL fileURLWithPath:sourcePath].URLByResolvingSymlinksInPath.path;
    NSString *resolvedDst = finalURL.URLByResolvingSymlinksInPath.path;
    if ([resolvedSrc isEqualToString:resolvedDst]) {
        return preCheck;
    }

    NSString *stageName = [NSString stringWithFormat:@".D3DMetal.framework.staging.%@", NSUUID.UUID.UUIDString];
    NSURL *stageURL = [destinationDirectory URLByAppendingPathComponent:stageName isDirectory:YES];
    [fm removeItemAtURL:stageURL error:nil];

    VIMSubprocessOutput *copyOut = VIMD3DMetalRunSubprocess(@"/usr/bin/ditto", @[sourcePath, stageURL.path], nil, nil, 180.0);
    if (copyOut.launchError || copyOut.timedOut || copyOut.exitCode != 0) {
        [fm removeItemAtURL:stageURL error:nil];
        NSString *errText = [[NSString alloc] initWithData:copyOut.stderrData encoding:NSUTF8StringEncoding];
        NSString *msg = copyOut.launchError.localizedDescription
            ?: (errText.length ? errText : VIMLocalized(@"d3dmetal.error.copy-failed", @"Failed to copy D3DMetal.framework into Application Support."));
        if (error) *error = VIMD3DMetalMakeError(11, msg);
        return nil;
    }

    VIMD3DMetalValidationResult *installed = [self installStagedFrameworkAtURL:stageURL
                                                                toDirectoryURL:destinationDirectory
                                                               persistDefaults:NO
                                                                         error:error];
    if (!installed) {
        [fm removeItemAtURL:stageURL error:nil];
    }
    return installed;
}

+ (nullable NSURL *)findD3DMetalFrameworkInsideMountPoint:(NSString *)mountPoint {
    NSString *canonicalMount = VIMD3DMetalRealpath(mountPoint);
    if (!canonicalMount.length) return nil;

    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *commonSubpaths = @[
        @"redist/lib/external/D3DMetal.framework",
        @"lib/external/D3DMetal.framework",
        @"D3DMetal.framework",
    ];
    for (NSString *sub in commonSubpaths) {
        if (!VIMD3DMetalHasNoSymlinkComponentsFromRoot(canonicalMount, sub)) continue;
        NSString *candidate = [canonicalMount stringByAppendingPathComponent:sub];
        struct stat st;
        if (lstat(candidate.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode)) {
            NSString *realCand = VIMD3DMetalRealpath(candidate);
            if (realCand.length && VIMD3DMetalPathIsWithinCanonicalRoot(realCand, canonicalMount)) {
                return [NSURL fileURLWithPath:realCand isDirectory:YES];
            }
        }
    }

    NSURL *rootURL = [NSURL fileURLWithPath:canonicalMount isDirectory:YES];
    NSDirectoryEnumerator<NSURL *> *enumerator = [fm enumeratorAtURL:rootURL
                                          includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLIsSymbolicLinkKey]
                                                             options:NSDirectoryEnumerationSkipsHiddenFiles
                                                        errorHandler:^BOOL(NSURL *url, NSError *err) { (void)url; (void)err; return YES; }];
    for (NSURL *item in enumerator) {
        NSNumber *isSymlink = nil;
        [item getResourceValue:&isSymlink forKey:NSURLIsSymbolicLinkKey error:nil];
        if (isSymlink.boolValue) {
            [enumerator skipDescendants];
            continue;
        }
        if ([item.lastPathComponent isEqualToString:@"D3DMetal.framework"]) {
            struct stat st;
            if (lstat(item.path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode)) {
                NSString *realItem = VIMD3DMetalRealpath(item.path);
                if (realItem.length && VIMD3DMetalPathIsWithinCanonicalRoot(realItem, canonicalMount)) {
                    return [NSURL fileURLWithPath:realItem isDirectory:YES];
                }
            }
        }
        if ([item.pathExtension.lowercaseString isEqualToString:@"framework"] || enumerator.level >= 6) {
            [enumerator skipDescendants];
        }
    }
    return nil;
}

+ (NSArray<NSURL *> *)findNestedDMGsInsideMountPoint:(NSString *)mountPoint {
    NSString *canonicalMount = VIMD3DMetalRealpath(mountPoint);
    if (!canonicalMount.length) return @[];

    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *rootURL = [NSURL fileURLWithPath:canonicalMount isDirectory:YES];
    NSDirectoryEnumerator<NSURL *> *enumerator = [fm enumeratorAtURL:rootURL
                                          includingPropertiesForKeys:@[NSURLIsRegularFileKey, NSURLIsDirectoryKey, NSURLIsSymbolicLinkKey]
                                                             options:NSDirectoryEnumerationSkipsHiddenFiles
                                                        errorHandler:^BOOL(NSURL *url, NSError *err) { (void)url; (void)err; return YES; }];
    NSMutableArray<NSURL *> *dmgs = [NSMutableArray new];
    for (NSURL *item in enumerator) {
        NSNumber *isSymlink = nil;
        [item getResourceValue:&isSymlink forKey:NSURLIsSymbolicLinkKey error:nil];
        if (isSymlink.boolValue) {
            [enumerator skipDescendants];
            continue;
        }
        NSNumber *isDir = nil;
        [item getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        if (isDir.boolValue) {
            if ([item.pathExtension.lowercaseString isEqualToString:@"framework"] ||
                [item.pathExtension.lowercaseString isEqualToString:@"pkg"] ||
                enumerator.level >= 4) {
                [enumerator skipDescendants];
            }
            continue;
        }
        if ([item.pathExtension.lowercaseString isEqualToString:@"dmg"]) {
            struct stat st;
            if (lstat(item.path.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode)) {
                NSString *realDMG = VIMD3DMetalRealpath(item.path);
                if (realDMG.length && VIMD3DMetalPathIsWithinCanonicalRoot(realDMG, canonicalMount)) {
                    [dmgs addObject:[NSURL fileURLWithPath:realDMG]];
                }
            }
        }
    }

    [dmgs sortUsingComparator:^NSComparisonResult(NSURL *a, NSURL *b) {
        NSString *la = a.lastPathComponent.lowercaseString;
        NSString *lb = b.lastPathComponent.lowercaseString;
        NSInteger pa = ([la containsString:@"evaluation"] && [la containsString:@"windows"]) ? 0
            : (([la containsString:@"d3dmetal"] || [la containsString:@"gptk"]) ? 1
               : ([la containsString:@"game"] && [la containsString:@"porting"] ? 2 : 3));
        NSInteger pb = ([lb containsString:@"evaluation"] && [lb containsString:@"windows"]) ? 0
            : (([lb containsString:@"d3dmetal"] || [lb containsString:@"gptk"]) ? 1
               : ([lb containsString:@"game"] && [lb containsString:@"porting"] ? 2 : 3));
        if (pa != pb) return pa < pb ? NSOrderedAscending : NSOrderedDescending;
        return [la compare:lb];
    }];
    return dmgs;
}

+ (void)detachDiskTargets:(NSArray<NSString *> *)targets {
    for (NSString *target in targets) {
        if (!target.length) continue;
        VIMSubprocessOutput *detach = VIMD3DMetalRunSubprocess(@"/usr/bin/hdiutil", @[@"detach", @"-quiet", target], nil, @{@"LC_ALL": @"C"}, 30.0);
        if (detach.exitCode != 0 || detach.timedOut) {
            VIMSubprocessOutput *forceDetach = VIMD3DMetalRunSubprocess(@"/usr/bin/hdiutil", @[@"detach", @"-force", @"-quiet", target], nil, @{@"LC_ALL": @"C"}, 30.0);
            if (forceDetach.exitCode != 0 || forceDetach.timedOut) {
                VIMD3DMetalRunSubprocess(@"/usr/sbin/diskutil", @[@"eject", @"force", target], nil, @{@"LC_ALL": @"C"}, 30.0);
            }
        }
    }
}

+ (nullable VIMD3DMetalValidationResult *)importFrameworkFromDMGAtURL:(NSURL *)dmgURL
                                                      toDirectoryURL:(NSURL *)destinationDirectory
                                                               depth:(NSUInteger)depth
                                                               error:(NSError **)error {
    if (!dmgURL.isFileURL || ![NSFileManager.defaultManager isReadableFileAtPath:dmgURL.path]) {
        if (error) *error = VIMD3DMetalMakeError(20, VIMLocalized(@"d3dmetal.error.dmg-unreadable", @"The selected disk image (.dmg) could not be read."));
        return nil;
    }

    NSSet<NSString *> *preAttachedDevices = VIMD3DMetalAttachedWholeDiskDevices();
    if (!preAttachedDevices) {
        if (error) *error = VIMD3DMetalMakeError(21, [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.dmg-mount-failed", @"Could not mount the selected disk image: %@"), @"hdiutil info failed"]);
        return nil;
    }

    NSData *acceptSLA = [@"Y\n" dataUsingEncoding:NSUTF8StringEncoding];
    VIMSubprocessOutput *attach = VIMD3DMetalRunSubprocess(
        @"/usr/bin/hdiutil",
        @[@"attach", @"-readonly", @"-nobrowse", @"-noverify", @"-noautoopen", @"-plist", dmgURL.path],
        acceptSLA,
        @{@"LC_ALL": @"C"},
        90.0);

    if (attach.launchError || attach.timedOut || attach.exitCode != 0) {
        NSString *errText = [[NSString alloc] initWithData:attach.stderrData encoding:NSUTF8StringEncoding];
        NSString *msg = attach.launchError.localizedDescription
            ?: (attach.timedOut
                ? VIMLocalized(@"d3dmetal.error.dmg-timeout", @"Timed out while mounting the disk image.")
                : [NSString stringWithFormat:VIMLocalized(@"d3dmetal.error.dmg-mount-failed", @"Could not mount the selected disk image: %@"),
                   [errText stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"hdiutil failed"]);
        if (error) *error = VIMD3DMetalMakeError(21, msg);
        return nil;
    }

    NSDictionary *plist = VIMD3DMetalExtractPlistDictionary(attach.stdoutData);
    NSArray *entities = [plist[@"system-entities"] isKindOfClass:NSArray.class] ? plist[@"system-entities"] : nil;
    NSMutableArray<NSString *> *mountPoints = [NSMutableArray new];
    NSMutableOrderedSet<NSString *> *detachDevices = [NSMutableOrderedSet new];

    for (id obj in entities) {
        if (![obj isKindOfClass:NSDictionary.class]) continue;
        NSDictionary *entity = (NSDictionary *)obj;
        NSString *mp = [entity[@"mount-point"] isKindOfClass:NSString.class] ? entity[@"mount-point"] : nil;
        NSString *dev = [entity[@"dev-entry"] isKindOfClass:NSString.class] ? entity[@"dev-entry"] : nil;
        if (mp.length) [mountPoints addObject:mp];
        if (dev.length) {
            NSString *whole = VIMD3DMetalNormalizeWholeDiskDevice(dev);
            if (![preAttachedDevices containsObject:whole]) {
                [detachDevices addObject:whole];
            }
        }
    }

    VIMD3DMetalValidationResult *importedResult = nil;
    NSError *importError = nil;

    @try {
        if (!mountPoints.count) {
            importError = VIMD3DMetalMakeError(22, VIMLocalized(@"d3dmetal.error.dmg-no-volume", @"The mounted disk image did not expose a readable volume."));
        } else {
            NSURL *foundFramework = nil;
            for (NSString *mp in mountPoints) {
                foundFramework = [self findD3DMetalFrameworkInsideMountPoint:mp];
                if (foundFramework) break;
            }
            if (foundFramework) {
                importedResult = [self copyFrameworkAtURL:foundFramework toDirectoryURL:destinationDirectory error:&importError];
            } else if (depth < kVIMMaxNestedDMGDepth) {
                // Apple's outer Game_Porting_Toolkit_4.0*.dmg contains a nested
                // "Evaluation environment for Windows games 4.0*.dmg". Attach & validate inner DMG,
                // ensuring inner detach finishes before outer @finally detaches the outer image.
                NSMutableArray<NSURL *> *nestedDMGs = [NSMutableArray new];
                for (NSString *mp in mountPoints) {
                    [nestedDMGs addObjectsFromArray:[self findNestedDMGsInsideMountPoint:mp]];
                }
                NSError *lastNestedError = nil;
                for (NSURL *nestedDMG in nestedDMGs) {
                    NSError *nestedErr = nil;
                    VIMD3DMetalValidationResult *nestedResult = [self importFrameworkFromDMGAtURL:nestedDMG
                                                                                   toDirectoryURL:destinationDirectory
                                                                                            depth:(depth + 1)
                                                                                            error:&nestedErr];
                    if (nestedResult) {
                        importedResult = nestedResult;
                        break;
                    }
                    if (nestedErr) lastNestedError = nestedErr;
                }
                if (!importedResult) {
                    importError = lastNestedError ?: VIMD3DMetalMakeError(23, VIMLocalized(@"d3dmetal.error.dmg-no-framework", @"D3DMetal.framework was not found inside this disk image. Select Apple’s Evaluation environment for Windows games 4.0 beta 4 or newer DMG."));
                }
            } else {
                importError = VIMD3DMetalMakeError(23, VIMLocalized(@"d3dmetal.error.dmg-no-framework", @"D3DMetal.framework was not found inside this disk image. Select Apple’s Evaluation environment for Windows games 4.0 beta 4 or newer DMG."));
            }
        }
    } @finally {
        [self detachDiskTargets:[detachDevices.array.reverseObjectEnumerator allObjects]];
    }

    if (!importedResult && error) {
        *error = importError ?: VIMD3DMetalMakeError(24, VIMLocalized(@"d3dmetal.error.dmg-import-failed", @"Failed to import D3DMetal.framework from the disk image."));
    }
    return importedResult;
}

+ (nullable VIMD3DMetalValidationResult *)importFrameworkFromDMGAtURL:(NSURL *)dmgURL
                                                      toDirectoryURL:(NSURL *)destinationDirectory
                                                               error:(NSError **)error {
    return [self importFrameworkFromDMGAtURL:dmgURL toDirectoryURL:destinationDirectory depth:0 error:error];
}

+ (void)importFromDMGAtURL:(NSURL *)dmgURL
                completion:(void (^)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error))completion {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        VIMD3DMetalValidationResult *result = [self importFrameworkFromDMGAtURL:dmgURL
                                                                 toDirectoryURL:[self managedRuntimeDirectoryURL]
                                                                          error:&error];
        if (result.valid) {
            [NSUserDefaults.standardUserDefaults setObject:result.frameworkPath forKey:VIMD3DMetalFrameworkPathDefaultsKey];
            [self clearRecordedSelfTestFailure];
            VIMD3DMetalPostConfigurationChanged();
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(result, error);
        });
    });
}

+ (void)installFrameworkAtURL:(NSURL *)frameworkURL
     copyToApplicationSupport:(BOOL)shouldCopy
                   completion:(void (^)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error))completion {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        VIMD3DMetalValidationResult *result = nil;
        if (shouldCopy) {
            result = [self copyFrameworkAtURL:frameworkURL
                               toDirectoryURL:[self managedRuntimeDirectoryURL]
                                        error:&error];
        } else {
            VIMD3DMetalValidationResult *check = [self validateFrameworkAtPath:frameworkURL.path];
            if (check.valid) {
                result = check;
            } else {
                error = VIMD3DMetalMakeError(10, check.failureReason ?: VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible."));
            }
        }
        if (result.valid) {
            [NSUserDefaults.standardUserDefaults setObject:result.frameworkPath forKey:VIMD3DMetalFrameworkPathDefaultsKey];
            [self clearRecordedSelfTestFailure];
            VIMD3DMetalPostConfigurationChanged();
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(result, error);
        });
    });
}

+ (BOOL)removeManagedCopyInDirectory:(NSURL *)runtimeDirectory
                       clearDefaults:(BOOL)clearDefaults
                               error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *managed = [runtimeDirectory URLByAppendingPathComponent:@"D3DMetal.framework" isDirectory:YES];
    if ([fm fileExistsAtPath:managed.path]) {
        if (![fm removeItemAtURL:managed error:error]) {
            return NO;
        }
    }
    if (clearDefaults) {
        [NSUserDefaults.standardUserDefaults removeObjectForKey:VIMD3DMetalFrameworkPathDefaultsKey];
        [self clearRecordedSelfTestFailure];
        VIMD3DMetalPostConfigurationChanged();
    }
    return YES;
}

+ (BOOL)removeManagedCopyAndResetWithError:(NSError **)error {
    return [self removeManagedCopyInDirectory:[self managedRuntimeDirectoryURL] clearDefaults:YES error:error];
}

#pragma mark - Live Self-Test (In-Process Worker & Isolated Out-of-Process Runner)

typedef struct {
    size_t struct_size;
    const char *framework_path;
    void (*log_callback)(int level, const char *message, void *ctx);
    void *log_ctx;
} VIMDMNOptions;

typedef uint32_t (*VIM_PFN_dmn_native_abi_version)(void);
typedef int (*VIM_PFN_dmn_init)(const VIMDMNOptions *options);
typedef int32_t (*VIM_PFN_D3D11CreateDevice)(void *pAdapter, uint32_t DriverType, void *Software, uint32_t Flags,
                                             const uint32_t *pFeatureLevels, uint32_t FeatureLevels, uint32_t SDKVersion,
                                             void **ppDevice, uint32_t *pFeatureLevel, void **ppImmediateContext);
typedef int32_t (*VIM_PFN_CreateDXGIFactory1)(const uint8_t riid[16], void **ppFactory);

typedef struct {
    void **vtable;
} VIMCOMObject;

typedef uint32_t (*VIM_PFN_COMRelease)(void *self);
typedef int32_t (*VIM_PFN_DXGIEnumAdapters)(void *self, uint32_t adapter, void **ppAdapter);
typedef int32_t (*VIM_PFN_DXGIAdapterGetDesc)(void *self, void *pDesc);

static NSString *VIMD3DMetalFormatFeatureLevel(uint32_t fl) {
    switch (fl) {
        case 0xc100u: return @"12.1";
        case 0xc000u: return @"12.0";
        case 0xb100u: return @"11.1";
        case 0xb000u: return @"11.0";
        case 0xa100u: return @"10.1";
        case 0xa000u: return @"10.0";
        case 0x9300u: return @"9.3";
        case 0x9200u: return @"9.2";
        case 0x9100u: return @"9.1";
        default: return [NSString stringWithFormat:@"0x%04x", fl];
    }
}

+ (VIMD3DMetalSelfTestResult *)runInProcessSelfTestForFrameworkAtPath:(NSString *)frameworkPath
                                                          libraryPath:(nullable NSString *)libraryPath {
    VIMD3DMetalSelfTestResult *res = [VIMD3DMetalSelfTestResult new];
    VIMD3DMetalValidationResult *validation = [self validateFrameworkAtPath:frameworkPath];
    res.frameworkPath = validation.frameworkPath;
    res.frameworkVersion = validation.displayVersion;

    if (!validation.valid) {
        res.errorMessage = validation.failureReason ?: VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible.");
        return res;
    }

    NSString *libPath = libraryPath.length ? libraryPath : [self bundledD3DMetalNativeLibraryPath];
    res.libraryPath = libPath;
    if (!libPath.length || ![NSFileManager.defaultManager isReadableFileAtPath:libPath]) {
        res.errorMessage = VIMLocalized(@"d3dmetal.selftest.missing-bridge", @"Built-in libd3dmetal-native.dylib bridge library was not found in this app build.");
        return res;
    }

    setenv("D3DMETAL_FRAMEWORK_PATH", validation.frameworkPath.fileSystemRepresentation, 1);

    void *handle = dlopen(libPath.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char *err = dlerror();
        res.errorMessage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.selftest.dlopen-failed", @"Failed to load libd3dmetal-native.dylib: %@"),
                            err ? @(err) : @"unknown dlopen error"];
        return res;
    }

    VIM_PFN_dmn_native_abi_version pfnABI = (VIM_PFN_dmn_native_abi_version)dlsym(handle, "dmn_native_abi_version");
    if (!pfnABI) {
        res.errorMessage = VIMLocalized(@"d3dmetal.selftest.missing-abi", @"libd3dmetal-native.dylib does not export dmn_native_abi_version.");
        return res;
    }

    uint32_t abi = pfnABI();
    res.abiVersion = abi;
    if (abi != kVIMExpectedDXNABIVersion) {
        res.errorMessage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.selftest.abi-mismatch", @"Unexpected d3dmetal-native ABI version %u (expected %u)."), abi, kVIMExpectedDXNABIVersion];
        return res;
    }

    VIM_PFN_dmn_init pfnInit = (VIM_PFN_dmn_init)dlsym(handle, "dmn_init");
    if (pfnInit) {
        VIMDMNOptions opts;
        memset(&opts, 0, sizeof(opts));
        opts.struct_size = sizeof(opts);
        opts.framework_path = validation.frameworkPath.fileSystemRepresentation;
        int initRes = pfnInit(&opts);
        if (initRes != 0) {
            res.errorMessage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.selftest.init-failed", @"dmn_init failed with status %d while loading D3DMetal.framework."), initRes];
            return res;
        }
    }

    VIM_PFN_D3D11CreateDevice pfnCreateDevice = (VIM_PFN_D3D11CreateDevice)dlsym(handle, "D3D11CreateDevice");
    if (!pfnCreateDevice) {
        res.errorMessage = VIMLocalized(@"d3dmetal.selftest.missing-d3d11", @"libd3dmetal-native.dylib does not export D3D11CreateDevice.");
        return res;
    }

    const uint32_t requestedLevels[4] = {0xb100u, 0xb000u, 0xa100u, 0xa000u};
    void *device = NULL;
    void *context = NULL;
    uint32_t actualLevel = 0;
    int32_t hr = pfnCreateDevice(NULL, 1u, NULL, 0u,
                                 requestedLevels, 4u, 7u,
                                 &device, &actualLevel, &context);
    if (hr < 0 || !device) {
        res.errorMessage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.selftest.create-device-failed", @"D3D11CreateDevice failed (HRESULT 0x%08x)."), (unsigned int)hr];
        return res;
    }

    res.featureLevel = VIMD3DMetalFormatFeatureLevel(actualLevel);

    NSString *dxgiAdapterName = nil;
    VIM_PFN_CreateDXGIFactory1 pfnFactory = (VIM_PFN_CreateDXGIFactory1)dlsym(handle, "CreateDXGIFactory1");
    if (pfnFactory) {
        static const uint8_t kIID_IDXGIFactory1[16] = {
            0x78, 0xae, 0x0a, 0x77, 0x6f, 0xf2, 0xba, 0x4d,
            0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87
        };
        void *factory = NULL;
        if (pfnFactory(kIID_IDXGIFactory1, &factory) >= 0 && factory) {
            VIMCOMObject *fObj = (VIMCOMObject *)factory;
            VIM_PFN_DXGIEnumAdapters pfnEnum = (VIM_PFN_DXGIEnumAdapters)fObj->vtable[7];
            void *adapter = NULL;
            if (pfnEnum && pfnEnum(factory, 0u, &adapter) >= 0 && adapter) {
                VIMCOMObject *aObj = (VIMCOMObject *)adapter;
                VIM_PFN_DXGIAdapterGetDesc pfnGetDesc = (VIM_PFN_DXGIAdapterGetDesc)aObj->vtable[8];
                uint16_t descBuf[256];
                memset(descBuf, 0, sizeof(descBuf));
                if (pfnGetDesc && pfnGetDesc(adapter, descBuf) >= 0) {
                    NSUInteger len = 0;
                    while (len < 128 && descBuf[len] != 0) len++;
                    if (len > 0) {
                        dxgiAdapterName = [[NSString alloc] initWithBytes:descBuf length:len * sizeof(uint16_t) encoding:NSUTF16LittleEndianStringEncoding];
                    }
                }
                VIM_PFN_COMRelease relAdapter = (VIM_PFN_COMRelease)aObj->vtable[2];
                if (relAdapter) relAdapter(adapter);
            }
            VIM_PFN_COMRelease relFactory = (VIM_PFN_COMRelease)fObj->vtable[2];
            if (relFactory) relFactory(factory);
        }
    }

    id<MTLDevice> mtlDevice = MTLCreateSystemDefaultDevice();
    NSString *gpuName = mtlDevice.name.length ? mtlDevice.name : (dxgiAdapterName.length ? dxgiAdapterName : @"Apple Silicon GPU");
    res.gpuName = gpuName;

    if (context) {
        VIMCOMObject *cObj = (VIMCOMObject *)context;
        VIM_PFN_COMRelease relCtx = (VIM_PFN_COMRelease)cObj->vtable[2];
        if (relCtx) relCtx(context);
    }
    if (device) {
        VIMCOMObject *dObj = (VIMCOMObject *)device;
        VIM_PFN_COMRelease relDev = (VIM_PFN_COMRelease)dObj->vtable[2];
        if (relDev) relDev(device);
    }

    res.passed = YES;
    return res;
}

+ (NSDictionary<NSString *, id> *)dictionaryForSelfTestResult:(VIMD3DMetalSelfTestResult *)result {
    NSMutableDictionary<NSString *, id> *dict = [NSMutableDictionary new];
    dict[@"passed"] = @(result.passed);
    dict[@"abiVersion"] = @(result.abiVersion);
    if (result.gpuName) dict[@"gpuName"] = result.gpuName;
    if (result.featureLevel) dict[@"featureLevel"] = result.featureLevel;
    if (result.frameworkVersion) dict[@"frameworkVersion"] = result.frameworkVersion;
    if (result.frameworkPath) dict[@"frameworkPath"] = result.frameworkPath;
    if (result.libraryPath) dict[@"libraryPath"] = result.libraryPath;
    if (result.errorMessage) dict[@"errorMessage"] = result.errorMessage;
    return dict;
}

+ (VIMD3DMetalSelfTestResult *)selfTestResultFromDictionary:(NSDictionary<NSString *, id> *)dictionary {
    VIMD3DMetalSelfTestResult *res = [VIMD3DMetalSelfTestResult new];
    res.passed = [dictionary[@"passed"] boolValue];
    res.abiVersion = [dictionary[@"abiVersion"] unsignedIntValue];
    if ([dictionary[@"gpuName"] isKindOfClass:NSString.class]) res.gpuName = dictionary[@"gpuName"];
    if ([dictionary[@"featureLevel"] isKindOfClass:NSString.class]) res.featureLevel = dictionary[@"featureLevel"];
    if ([dictionary[@"frameworkVersion"] isKindOfClass:NSString.class]) res.frameworkVersion = dictionary[@"frameworkVersion"];
    if ([dictionary[@"frameworkPath"] isKindOfClass:NSString.class]) res.frameworkPath = dictionary[@"frameworkPath"];
    if ([dictionary[@"libraryPath"] isKindOfClass:NSString.class]) res.libraryPath = dictionary[@"libraryPath"];
    if ([dictionary[@"errorMessage"] isKindOfClass:NSString.class]) res.errorMessage = dictionary[@"errorMessage"];
    return res;
}

+ (VIMD3DMetalSelfTestResult *)runIsolatedSelfTestForFrameworkAtPath:(NSString *)frameworkPath
                                                         libraryPath:(nullable NSString *)libraryPath
                                                helperExecutablePath:(nullable NSString *)helperExecutablePath {
    VIMD3DMetalValidationResult *validation = [self validateFrameworkAtPath:frameworkPath];
    if (!validation.valid) {
        VIMD3DMetalSelfTestResult *failed = [VIMD3DMetalSelfTestResult new];
        failed.frameworkPath = validation.frameworkPath;
        failed.frameworkVersion = validation.displayVersion;
        failed.errorMessage = validation.failureReason;
        return failed;
    }

    NSString *resolvedLib = libraryPath.length ? libraryPath : [self bundledD3DMetalNativeLibraryPath];
    if (!resolvedLib.length || ![NSFileManager.defaultManager isReadableFileAtPath:resolvedLib]) {
        VIMD3DMetalSelfTestResult *failed = [VIMD3DMetalSelfTestResult new];
        failed.frameworkPath = validation.frameworkPath;
        failed.frameworkVersion = validation.displayVersion;
        failed.errorMessage = VIMLocalized(@"d3dmetal.selftest.missing-bridge", @"Built-in libd3dmetal-native.dylib bridge library was not found in this app build.");
        return failed;
    }

    NSString *helper = helperExecutablePath.length ? helperExecutablePath : NSBundle.mainBundle.executablePath;
    if (!helper.length || ![NSFileManager.defaultManager isExecutableFileAtPath:helper]) {
        VIMD3DMetalSelfTestResult *failed = [VIMD3DMetalSelfTestResult new];
        failed.frameworkPath = validation.frameworkPath;
        failed.frameworkVersion = validation.displayVersion;
        failed.errorMessage = VIMLocalized(@"d3dmetal.selftest.missing-helper", @"Self-test helper executable could not be located.");
        return failed;
    }

    NSMutableArray<NSString *> *args = [NSMutableArray arrayWithObjects:@"--d3dmetal-selftest", validation.frameworkPath, resolvedLib, nil];
    VIMSubprocessOutput *out = VIMD3DMetalRunSubprocess(helper, args, nil, nil, 15.0);

    if (out.launchError) {
        VIMD3DMetalSelfTestResult *failed = [VIMD3DMetalSelfTestResult new];
        failed.frameworkPath = validation.frameworkPath;
        failed.frameworkVersion = validation.displayVersion;
        failed.errorMessage = out.launchError.localizedDescription;
        return failed;
    }
    if (out.timedOut) {
        VIMD3DMetalSelfTestResult *failed = [VIMD3DMetalSelfTestResult new];
        failed.frameworkPath = validation.frameworkPath;
        failed.frameworkVersion = validation.displayVersion;
        failed.errorMessage = VIMLocalized(@"d3dmetal.selftest.timeout", @"D3DMetal self-test timed out while initializing Metal/D3D11.");
        return failed;
    }
    if (out.terminationReason == NSTaskTerminationReasonUncaughtSignal) {
        VIMD3DMetalSelfTestResult *failed = [VIMD3DMetalSelfTestResult new];
        failed.frameworkPath = validation.frameworkPath;
        failed.frameworkVersion = validation.displayVersion;
        failed.errorMessage = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.selftest.crashed", @"D3DMetal self-test crashed (signal %d). This framework may be incompatible with this macOS version."), out.exitCode];
        return failed;
    }

    NSString *stdoutText = [[NSString alloc] initWithData:out.stdoutData encoding:NSUTF8StringEncoding] ?: @"";
    NSRange marker = [stdoutText rangeOfString:@"VIM_D3DMETAL_SELFTEST_JSON:" options:NSBackwardsSearch];
    NSString *jsonText = marker.location != NSNotFound
        ? [stdoutText substringFromIndex:NSMaxRange(marker)]
        : stdoutText;
    NSRange newline = [jsonText rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet];
    if (newline.location != NSNotFound) {
        jsonText = [jsonText substringToIndex:newline.location];
    }
    jsonText = [jsonText stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSData *jsonData = [jsonText dataUsingEncoding:NSUTF8StringEncoding];
    id parsed = jsonData.length ? [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil] : nil;
    if ([parsed isKindOfClass:NSDictionary.class]) {
        return [self selfTestResultFromDictionary:(NSDictionary *)parsed];
    }

    VIMD3DMetalSelfTestResult *failed = [VIMD3DMetalSelfTestResult new];
    failed.frameworkPath = validation.frameworkPath;
    failed.frameworkVersion = validation.displayVersion;
    NSString *stderrText = [[[NSString alloc] initWithData:out.stderrData encoding:NSUTF8StringEncoding] ?: @""
                            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    failed.errorMessage = stderrText.length
        ? stderrText
        : [NSString stringWithFormat:VIMLocalized(@"d3dmetal.selftest.unexpected-exit", @"D3DMetal self-test failed (exit code %d)."), out.exitCode];
    return failed;
}

+ (void)runSelfTestForFrameworkAtPath:(NSString *)frameworkPath
                           completion:(void (^)(VIMD3DMetalSelfTestResult *result))completion {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        VIMD3DMetalSelfTestResult *result = [self runIsolatedSelfTestForFrameworkAtPath:frameworkPath
                                                                            libraryPath:nil
                                                                   helperExecutablePath:nil];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(result);
        });
    });
}

@end
