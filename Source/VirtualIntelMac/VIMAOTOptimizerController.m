#import "VIMAOTOptimizerController.h"
#import "VIMMachine.h"
#import "VIMSession.h"
#import "VIMLibraryLocation.h"
#import "VIMPerformanceMonitorController.h"
#import "VIMGuestDiskScanner.h"
#import "VIMGuestFamilies.h"
#import "VIMCPUBackend.h"

#import <CoreGraphics/CoreGraphics.h>
#import <IOKit/ps/IOPowerSources.h>
#import <IOKit/ps/IOPSKeys.h>
#import <libproc.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef VIM_GUEST_DISK_PE_EXTRACT_DECLARED
typedef struct {
    char *guest_path;
    char *local_path;
    uint8_t tier;
    bool is_dll;
    bool is_pe64;
    uint64_t size;
} VIMGuestExtractedPE;

typedef struct {
    VIMGuestExtractedPE *items;
    size_t count;
    size_t capacity;
    uint64_t total_bytes;
    char error[256];
} VIMGuestExtractedPEList;

__attribute__((weak))
int VIMGuestDiskExtractPriorityPEFiles(const char *diskPath,
                                       const char *const *exeNames,
                                       const uint8_t *tiers,
                                       size_t exeCount,
                                       const char *outDir,
                                       uint64_t maxTotalBytes,
                                       uint64_t maxSingleFileBytes,
                                       VIMGuestExtractedPEList *outList) {
    (void)diskPath; (void)exeNames; (void)tiers; (void)exeCount;
    (void)outDir; (void)maxTotalBytes; (void)maxSingleFileBytes;
    if (outList) {
        memset(outList, 0, sizeof(*outList));
        strlcpy(outList->error, "PE disk extractor unavailable in this build", sizeof(outList->error));
    }
    return -1;
}

__attribute__((weak))
void VIMGuestFreeExtractedPEList(VIMGuestExtractedPEList *list) {
    (void)list;
}
#endif

NSNotificationName const VIMAOTOptimizerDidUpdateNotification = @"VIMAOTOptimizerDidUpdateNotification";

// Exact on-disk HVDBTAOT v2 structures (verified against Source/HybridHypervisor/Sources/CEngine/aot_cache.c & engine_abi.h).
#define VIM_AOT_FORMAT_VERSION_V2 2U
#define VIM_AOT_PRIO_TIER3        4U
#define VIM_AOT_PCMAP_BYTES       4ULL   // sizeof(PcMap) == 4 ({ uint16_t arm_word; uint16_t rip_off; })
#define VIM_AOT_RELOC_BYTES       8ULL   // sizeof(AotReloc) == 8
#define VIM_AOT_T2_TRAP_META_BYTES 64ULL // sizeof(T2TrapMeta) == 64

typedef struct {
    char     magic[8];           // "HVDBTAOT"
    uint32_t format_version;     // 2
    uint32_t header_bytes;       // 72
    uint64_t abi_hash;
    uint32_t index_buckets;
    uint32_t entry_count;
    uint32_t t2_entry_count;
    uint32_t pinned_entry_count;
    uint64_t index_offset;
    uint64_t payload_offset;
    uint64_t file_bytes;
    uint64_t payload_xxh64;
} VIMAotFileHeaderV2;

typedef struct {
    uint64_t page_hash;
    uint64_t abi_hash;
    uint32_t mode_bits;
    uint16_t page_offset;
    uint16_t flags;
} VIMAotKeyV2;

typedef struct {
    VIMAotKeyV2 key;             // 24B
    uint64_t orig_rip;           // 8B
    uint32_t code_words;         // 4B
    uint16_t pcm_count;          // 2B
    uint16_t reloc_count;        // 2B
    uint16_t read_off;           // 2B
    uint16_t read_bytes;         // 2B
    uint16_t t2_patch_word_off;  // 2B
    uint16_t t2_head_off;        // 2B
    uint16_t t2_min_off;         // 2B
    uint16_t t2_span_bytes;      // 2B
    uint32_t priority;           // 4B
    uint32_t rec_xxh32;          // 4B
    uint8_t  has_t2_meta;        // 1B
    uint8_t  pad[3];             // 3B
} VIMAotDiskRecordHeaderV2;

_Static_assert(sizeof(VIMAotFileHeaderV2) == 72, "VIMAotFileHeaderV2 must be 72 bytes");
_Static_assert(sizeof(VIMAotKeyV2) == 24, "VIMAotKeyV2 must be 24 bytes");
_Static_assert(sizeof(VIMAotDiskRecordHeaderV2) == 64, "VIMAotDiskRecordHeaderV2 must be 64 bytes");

static inline uint64_t VIMAotAlign8(uint64_t n) {
    return (n + 7ULL) & ~7ULL;
}

static BOOL VIMHostIsOnACPower(void) {
    CFTypeRef blob = IOPSCopyPowerSourcesInfo();
    if (!blob) return YES; // Battery-less desktop Mac (Mac mini / Mac Studio / Mac Pro)
    CFArrayRef list = IOPSCopyPowerSourcesList(blob);
    BOOL onAC = YES;
    if (list) {
        CFIndex count = CFArrayGetCount(list);
        if (count > 0) {
            CFStringRef type = IOPSGetProvidingPowerSourceType(blob);
            if (type) {
                onAC = (CFStringCompare(type, CFSTR(kIOPSACPowerValue), 0) == kCFCompareEqualTo);
            } else {
                onAC = NO;
                for (CFIndex i = 0; i < count; i++) {
                    CFDictionaryRef desc = IOPSGetPowerSourceDescription(blob, CFArrayGetValueAtIndex(list, i));
                    if (!desc) continue;
                    CFStringRef state = CFDictionaryGetValue(desc, CFSTR(kIOPSPowerSourceStateKey));
                    if (state && CFStringCompare(state, CFSTR(kIOPSACPowerValue), 0) == kCFCompareEqualTo) {
                        onAC = YES;
                        break;
                    }
                }
            }
        }
        CFRelease(list);
    }
    CFRelease(blob);
    return onAC;
}

static NSTimeInterval VIMHostIdleSeconds(void) {
    CFTimeInterval secs = CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateCombinedSessionState,
                                                                 kCGAnyInputEventType);
    if (!isfinite(secs) || secs < 0.0) return 0.0;
    return (NSTimeInterval)secs;
}

static double VIMHostLoadAvg1Min(void) {
    double avg[3] = {0.0, 0.0, 0.0};
    if (getloadavg(avg, 1) >= 1 && isfinite(avg[0]) && avg[0] >= 0.0) {
        return avg[0];
    }
    return 999.0; // Fail-closed if loadavg cannot be queried
}

static NSString *VIMFNV1aHex64(NSString *input) {
    NSData *data = [input ?: @"" dataUsingEncoding:NSUTF8StringEncoding];
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    uint64_t hash = 14695981039346656037ULL;
    for (NSUInteger i = 0; i < data.length; i++) {
        hash ^= (uint64_t)bytes[i];
        hash *= 1099511628211ULL;
    }
    return [NSString stringWithFormat:@"%016llx", (unsigned long long)hash];
}

static void VIMCollectDescendantPIDs(pid_t rootPID, NSMutableArray<NSNumber *> *outPIDs, int depth) {
    if (rootPID <= 0 || depth > 8) return;
    int bufBytes = proc_listchildpids(rootPID, NULL, 0);
    if (bufBytes <= 0) return;
    int count = bufBytes / (int)sizeof(pid_t);
    if (count <= 0) return;
    if (count > 256) count = 256;
    pid_t *children = (pid_t *)calloc((size_t)count, sizeof(pid_t));
    if (!children) return;
    int actualBytes = proc_listchildpids(rootPID, children, count * (int)sizeof(pid_t));
    int actualCount = actualBytes > 0 ? (actualBytes / (int)sizeof(pid_t)) : 0;
    for (int i = 0; i < actualCount; i++) {
        pid_t child = children[i];
        if (child > 0 && child != rootPID) {
            VIMCollectDescendantPIDs(child, outPIDs, depth + 1);
            [outPIDs addObject:@(child)];
        }
    }
    free(children);
}

static void VIMTerminateProcessTree(pid_t rootPID) {
    if (rootPID <= 0) return;
    NSMutableArray<NSNumber *> *targets = [NSMutableArray array];
    VIMCollectDescendantPIDs(rootPID, targets, 0);
    [targets addObject:@(rootPID)];
    for (NSNumber *n in targets) {
        pid_t p = (pid_t)n.intValue;
        if (p > 0) kill(p, SIGTERM);
    }
    NSArray<NSNumber *> *killList = [targets copy];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (NSNumber *n in killList) {
            pid_t p = (pid_t)n.intValue;
            if (p > 0 && kill(p, 0) == 0) {
                kill(p, SIGKILL);
            }
        }
    });
}

static NSError *VIMOptimizerError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"com.aotianneo.chimeravm.tier3-optimizer"
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"Tier-3 optimization error"}];
}

static NSString * _Nullable VIMDiskPathForMachine(VIMMachine *machine) {
    NSDictionary *cfg = machine.configuration ?: @{};
    NSString *diskCfg = [cfg[@"Disk"] isKindOfClass:NSString.class] ? cfg[@"Disk"] : @"";
    if (!diskCfg.length) return nil;
    if ([cfg[@"DiskExternal"] isEqual:@YES] && diskCfg.isAbsolutePath) {
        return diskCfg;
    }
    return [machine.URL.path stringByAppendingPathComponent:diskCfg];
}

static int64_t VIMFileMTimeEpoch(NSString * _Nullable path) {
    if (!path.length) return 0;
    struct stat st;
    if (stat(path.fileSystemRepresentation, &st) != 0) return 0;
    return (int64_t)st.st_mtime;
}

static BOOL VIMIsExecutableFile(NSString *path) {
    return path.length > 0 && access(path.fileSystemRepresentation, X_OK) == 0;
}

static NSString * _Nullable VIMResolvePython3Path(void) {
    NSArray<NSString *> *candidates = @[
        @"/opt/homebrew/bin/python3",
        @"/usr/local/bin/python3",
        @"/usr/bin/python3",
    ];
    for (NSString *cand in candidates) {
        if (VIMIsExecutableFile(cand)) return cand;
    }
    NSString *pathEnv = NSProcessInfo.processInfo.environment[@"PATH"] ?: @"";
    for (NSString *dir in [pathEnv componentsSeparatedByString:@":"]) {
        if (!dir.length) continue;
        NSString *cand = [dir stringByAppendingPathComponent:@"python3"];
        if (VIMIsExecutableFile(cand)) return cand;
    }
    return nil;
}

static NSString * _Nullable VIMResolveLLVMBinPath(void) {
    NSMutableArray<NSString *> *dirs = [NSMutableArray arrayWithObjects:
                                        @"/opt/homebrew/opt/llvm/bin",
                                        @"/usr/local/opt/llvm/bin",
                                        nil];
    NSString *pathEnv = NSProcessInfo.processInfo.environment[@"PATH"] ?: @"";
    for (NSString *dir in [pathEnv componentsSeparatedByString:@":"]) {
        if (dir.length && ![dirs containsObject:dir]) {
            [dirs addObject:dir];
        }
    }
    for (NSString *dir in dirs) {
        NSString *opt = [dir stringByAppendingPathComponent:@"opt"];
        NSString *llc = [dir stringByAppendingPathComponent:@"llc"];
        if (VIMIsExecutableFile(opt) && VIMIsExecutableFile(llc)) {
            return dir;
        }
    }
    return nil;
}

static NSString * _Nullable VIMProbeLLVMVersion(NSString * _Nullable llvmBin) {
    if (!llvmBin.length) return nil;
    NSString *optPath = [llvmBin stringByAppendingPathComponent:@"opt"];
    if (!VIMIsExecutableFile(optPath)) return nil;
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:optPath];
    task.arguments = @[@"--version"];
    NSPipe *pipe = [NSPipe pipe];
    task.standardOutput = pipe;
    task.standardError = pipe;
    if (![task launchAndReturnError:NULL]) return nil;
    NSData *data = [pipe.fileHandleForReading readDataToEndOfFile];
    [task waitUntilExit];
    if (!data.length) return nil;
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    for (NSString *rawLine in [text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!line.length) continue;
        if ([line rangeOfString:@"version" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            return line;
        }
    }
    return nil;
}

static NSString * _Nullable VIMResolveTier3ScriptPath(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    // 1. Explicit CHIMERA_TIER3_DIR override
    NSString *envDir = NSProcessInfo.processInfo.environment[@"CHIMERA_TIER3_DIR"];
    if (envDir.length) {
        NSString *cand = [envDir stringByAppendingPathComponent:@"hvdbt-tier3-opt"];
        if ([fm isReadableFileAtPath:cand]) return cand;
    }
    // 2. Bundled app Runtime/tier3/hvdbt-tier3-opt
    NSString *resPath = NSBundle.mainBundle.resourcePath;
    if (resPath.length) {
        NSString *bundled = [resPath stringByAppendingPathComponent:@"Runtime/tier3/hvdbt-tier3-opt"];
        if ([fm isReadableFileAtPath:bundled]) return bundled;
    }
    // 3. Repo dev fallback walking up from cwd, bundle path, and executable path
    NSMutableArray<NSString *> *roots = [NSMutableArray array];
    NSString *cwd = fm.currentDirectoryPath;
    if (cwd.length) [roots addObject:cwd];
    NSString *bundlePath = NSBundle.mainBundle.bundlePath;
    if (bundlePath.length) [roots addObject:bundlePath];
    NSString *exePath = NSProcessInfo.processInfo.arguments.firstObject;
    if (exePath.length) [roots addObject:exePath.stringByDeletingLastPathComponent];

    for (NSString *start in roots) {
        NSString *cur = start;
        for (int depth = 0; depth < 8; depth++) {
            NSString *cand = [cur stringByAppendingPathComponent:@"Source/HybridHypervisor/Tier3LLVM/hvdbt-tier3-opt"];
            if ([fm isReadableFileAtPath:cand]) return cand;
            NSString *cand2 = [cur stringByAppendingPathComponent:@"HybridHypervisor/Tier3LLVM/hvdbt-tier3-opt"];
            if ([fm isReadableFileAtPath:cand2]) return cand2;
            NSString *parent = cur.stringByDeletingLastPathComponent;
            if (!parent.length || [parent isEqualToString:cur]) break;
            cur = parent;
        }
    }
    return nil;
}

@interface VIMAOTOptimizerController () {
    NSLock *_stateLock;
    dispatch_queue_t _workerQueue;
    CFRunLoopSourceRef _powerSourceRunLoopSource;
    NSTimer *_schedulerTimer;
    NSTimer *_watchdogTimer;
    BOOL _monitoring;

    BOOL _running;
    BOOL _currentRunIsManual;
    BOOL _cancelRequested;
    NSString *_cancelReason;
    VIMMachine *_activeMachine;
    NSString *_activeMachineIdentifier;
    NSString *_activeMachinePath;
    NSTask *_activeTask;
    pid_t _activeChildPID;
    NSString *_activeStageDir;
    NSString *_activeAOTTmpPath;
    double _progress;
    NSString *_statusText;

    BOOL _llvmProbed;
    NSString *_cachedLLVMBinPath;
    NSString *_cachedLLVMVersion;
}
- (void)handlePowerSourceChanged;
@end

static void VIMPowerSourceChangedCallback(void *context) {
    VIMAOTOptimizerController *ctrl = (__bridge VIMAOTOptimizerController *)context;
    [ctrl handlePowerSourceChanged];
}

@implementation VIMAOTOptimizerController

+ (instancetype)sharedController {
    static VIMAOTOptimizerController *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[self alloc] init];
    });
    return shared;
}

- (instancetype)init {
    if ((self = [super init])) {
        _stateLock = [[NSLock alloc] init];
        dispatch_queue_attr_t attr = dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_BACKGROUND, 0);
        _workerQueue = dispatch_queue_create("com.aotianneo.chimeravm.tier3-optimizer", attr);
        _statusText = @"Idle";
    }
    return self;
}

- (void)dealloc {
    [self stopMonitoring];
}

- (void)handlePowerSourceChanged {
    BOOL onAC = VIMHostIsOnACPower();
    if (!onAC) {
        BOOL cancelAuto = NO;
        [_stateLock lock];
        cancelAuto = (_running && !_currentRunIsManual);
        [_stateLock unlock];
        if (cancelAuto) {
            [self cancelAllOptimizationsWithReason:@"Power unplugged"];
            return;
        }
    }
    [self postUpdateOnMain];
}

#pragma mark - Pure Testable Helpers

+ (BOOL)shouldAutoOptimizeWithVMRunning:(BOOL)vmRunning
                              onACPower:(BOOL)onAC
                            idleSeconds:(NSTimeInterval)idleSeconds
                          idleThreshold:(NSTimeInterval)threshold
                                loadAvg:(double)loadAvg
                               cpuCount:(NSUInteger)cpuCount {
    if (vmRunning) return NO;
    if (!onAC) return NO;
    double effectiveThreshold = (threshold >= 0.0) ? threshold : 0.0;
    if (!isfinite(idleSeconds) || idleSeconds < effectiveThreshold) return NO;
    NSUInteger cpus = (cpuCount > 0) ? cpuCount : 1;
    double maxLoad = fmax(2.0, (double)cpus * 0.65);
    if (!isfinite(loadAvg) || loadAvg < 0.0 || loadAvg > maxLoad) return NO;
    return YES;
}

+ (BOOL)inspectAOTCacheAtPath:(NSString *)path
                  totalBlocks:(nullable uint32_t *)outTotal
                  tier2Blocks:(nullable uint32_t *)outTier2
                 pinnedBlocks:(nullable uint32_t *)outPinned
                  tier3Blocks:(nullable uint32_t *)outTier3 {
    if (outTotal) *outTotal = 0;
    if (outTier2) *outTier2 = 0;
    if (outPinned) *outPinned = 0;
    if (outTier3) *outTier3 = 0;

    if (!path.length) return NO;
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return NO;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(VIMAotFileHeaderV2)) {
        close(fd);
        return NO;
    }

    VIMAotFileHeaderV2 hdr;
    ssize_t n = pread(fd, &hdr, sizeof(hdr), 0);
    if (n != (ssize_t)sizeof(hdr)) {
        close(fd);
        return NO;
    }

    uint64_t fileLen = (uint64_t)st.st_size;
    if (memcmp(hdr.magic, "HVDBTAOT", 8) != 0 ||
        hdr.format_version != VIM_AOT_FORMAT_VERSION_V2 ||
        hdr.header_bytes != (uint32_t)sizeof(VIMAotFileHeaderV2) ||
        hdr.file_bytes != fileLen ||
        hdr.index_buckets == 0 ||
        (hdr.index_buckets & (hdr.index_buckets - 1U)) != 0 ||
        hdr.index_offset != (uint64_t)sizeof(VIMAotFileHeaderV2)) {
        close(fd);
        return NO;
    }

    uint64_t indexBytes = (uint64_t)hdr.index_buckets * 16ULL;
    if (hdr.payload_offset != hdr.index_offset + indexBytes ||
        hdr.payload_offset > fileLen ||
        (hdr.payload_offset & 7ULL) != 0ULL) {
        close(fd);
        return NO;
    }

    uint32_t t3Count = 0;
    uint64_t off = hdr.payload_offset;
    uint32_t walked = 0;
    while (walked < hdr.entry_count &&
           off <= fileLen &&
           fileLen - off >= sizeof(VIMAotDiskRecordHeaderV2)) {
        VIMAotDiskRecordHeaderV2 rec;
        ssize_t rn = pread(fd, &rec, sizeof(rec), (off_t)off);
        if (rn != (ssize_t)sizeof(rec)) break;
        if (rec.priority != VIM_AOT_PRIO_TIER3) {
            // Tier-3 records are placed first in payload order (priority 4 > 3 > 2 > 1).
            break;
        }
        if (rec.code_words == 0) break;

        uint64_t recSize = (uint64_t)sizeof(VIMAotDiskRecordHeaderV2)
                         + (uint64_t)rec.code_words * 4ULL
                         + (uint64_t)rec.pcm_count * VIM_AOT_PCMAP_BYTES
                         + (uint64_t)rec.reloc_count * VIM_AOT_RELOC_BYTES;
        recSize = VIMAotAlign8(recSize);
        if (rec.has_t2_meta) {
            recSize += VIM_AOT_T2_TRAP_META_BYTES;
        }
        recSize = VIMAotAlign8(recSize);
        if (recSize < sizeof(VIMAotDiskRecordHeaderV2) || recSize > fileLen - off) {
            break;
        }
        t3Count++;
        walked++;
        off += recSize;
    }

    close(fd);

    if (outTotal) *outTotal = hdr.entry_count;
    if (outTier2) *outTier2 = hdr.t2_entry_count;
    if (outPinned) *outPinned = hdr.pinned_entry_count;
    if (outTier3) *outTier3 = t3Count;
    return YES;
}

typedef struct {
    uint32_t t1;
    uint32_t t2;
    uint32_t pinned;
    uint32_t t3;
} VIMAotPageCounts;

typedef struct {
    uint64_t page_hash;
    VIMAotPageCounts counts;
    uint8_t used;
} VIMAotHistSlot;

static BOOL VIMAotHistAdd(VIMAotHistSlot **slotsPtr, size_t *capPtr, size_t *cntPtr,
                          uint64_t pageHash, uint32_t priority) {
    if (*capPtr == 0 || ((*cntPtr + 1U) * 10U >= (*capPtr) * 6U)) {
        size_t ncap = (*capPtr > 0) ? (*capPtr * 2U) : 1024U;
        VIMAotHistSlot *ns = (VIMAotHistSlot *)calloc(ncap, sizeof(VIMAotHistSlot));
        if (!ns) return NO;
        size_t nmask = ncap - 1U;
        for (size_t i = 0; i < *capPtr; i++) {
            if (!(*slotsPtr)[i].used) continue;
            size_t idx = (size_t)(((*slotsPtr)[i].page_hash * 11400714819323198485ULL) >> 32) & nmask;
            while (ns[idx].used) idx = (idx + 1U) & nmask;
            ns[idx] = (*slotsPtr)[i];
        }
        free(*slotsPtr);
        *slotsPtr = ns;
        *capPtr = ncap;
    }
    VIMAotHistSlot *slots = *slotsPtr;
    size_t mask = *capPtr - 1U;
    size_t idx = (size_t)((pageHash * 11400714819323198485ULL) >> 32) & mask;
    while (slots[idx].used && slots[idx].page_hash != pageHash) {
        idx = (idx + 1U) & mask;
    }
    if (!slots[idx].used) {
        slots[idx].used = 1;
        slots[idx].page_hash = pageHash;
        (*cntPtr)++;
    }
    if (priority >= VIM_AOT_PRIO_TIER3) {
        slots[idx].counts.t3++;
    } else if (priority == 3U) {
        slots[idx].counts.pinned++;
    } else if (priority == 2U) {
        slots[idx].counts.t2++;
    } else {
        slots[idx].counts.t1++;
    }
    return YES;
}

+ (NSDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *)inspectAOTPageHistogramAtPath:(NSString *)aotPath {
    if (!aotPath.length) return @{};

    static NSLock *cacheLock = nil;
    static NSMutableDictionary<NSString *, NSDictionary *> *cache = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        cacheLock = [[NSLock alloc] init];
        cache = [NSMutableDictionary dictionary];
    });

    struct stat st;
    if (stat(aotPath.fileSystemRepresentation, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_size < (off_t)sizeof(VIMAotFileHeaderV2)) {
        return @{};
    }

    int64_t mtimeSec = (int64_t)st.st_mtimespec.tv_sec;
    int64_t mtimeNsec = (int64_t)st.st_mtimespec.tv_nsec;
    uint64_t fileLen = (uint64_t)st.st_size;

    [cacheLock lock];
    NSDictionary *cached = cache[aotPath];
    if (cached &&
        [cached[@"mtimeSec"] longLongValue] == mtimeSec &&
        [cached[@"mtimeNsec"] longLongValue] == mtimeNsec &&
        [cached[@"size"] unsignedLongLongValue] == fileLen) {
        NSDictionary *hist = cached[@"hist"];
        [cacheLock unlock];
        return hist ?: @{};
    }
    [cacheLock unlock];

    int fd = open(aotPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return @{};

    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || (uint64_t)fst.st_size < sizeof(VIMAotFileHeaderV2)) {
        close(fd);
        return @{};
    }
    fileLen = (uint64_t)fst.st_size;
    mtimeSec = (int64_t)fst.st_mtimespec.tv_sec;
    mtimeNsec = (int64_t)fst.st_mtimespec.tv_nsec;

    void *mapped = mmap(NULL, (size_t)fileLen, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) return @{};

    const uint8_t *base = (const uint8_t *)mapped;
    VIMAotFileHeaderV2 hdr;
    memcpy(&hdr, base, sizeof(hdr));

    BOOL headerValid = (memcmp(hdr.magic, "HVDBTAOT", 8) == 0 &&
                        hdr.format_version == VIM_AOT_FORMAT_VERSION_V2 &&
                        hdr.header_bytes == (uint32_t)sizeof(VIMAotFileHeaderV2) &&
                        hdr.file_bytes == fileLen &&
                        hdr.index_buckets > 0 &&
                        (hdr.index_buckets & (hdr.index_buckets - 1U)) == 0 &&
                        hdr.index_offset == (uint64_t)sizeof(VIMAotFileHeaderV2));
    uint64_t indexBytes = (uint64_t)hdr.index_buckets * 16ULL;
    if (!headerValid ||
        hdr.payload_offset != hdr.index_offset + indexBytes ||
        hdr.payload_offset > fileLen ||
        (hdr.payload_offset & 7ULL) != 0ULL) {
        munmap(mapped, (size_t)fileLen);
        return @{};
    }

    VIMAotHistSlot *slots = NULL;
    size_t cap = 0;
    size_t cnt = 0;

    uint64_t off = hdr.payload_offset;
    uint32_t walked = 0;
    while (walked < hdr.entry_count &&
           off <= fileLen &&
           fileLen - off >= sizeof(VIMAotDiskRecordHeaderV2)) {
        VIMAotDiskRecordHeaderV2 rec;
        memcpy(&rec, base + off, sizeof(rec));
        if (rec.code_words == 0) break;

        uint64_t recSize = (uint64_t)sizeof(VIMAotDiskRecordHeaderV2)
                         + (uint64_t)rec.code_words * 4ULL
                         + (uint64_t)rec.pcm_count * VIM_AOT_PCMAP_BYTES
                         + (uint64_t)rec.reloc_count * VIM_AOT_RELOC_BYTES;
        recSize = VIMAotAlign8(recSize);
        if (rec.has_t2_meta) {
            recSize += VIM_AOT_T2_TRAP_META_BYTES;
        }
        recSize = VIMAotAlign8(recSize);
        if (recSize < sizeof(VIMAotDiskRecordHeaderV2) || recSize > fileLen - off) {
            break;
        }

        if (!VIMAotHistAdd(&slots, &cap, &cnt, rec.key.page_hash, rec.priority)) {
            break;
        }
        walked++;
        off += recSize;
    }

    munmap(mapped, (size_t)fileLen);

    NSMutableDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *result =
        [NSMutableDictionary dictionaryWithCapacity:cnt];
    for (size_t i = 0; i < cap; i++) {
        if (!slots[i].used) continue;
        VIMAotPageCounts c = slots[i].counts;
        result[@(slots[i].page_hash)] = @{
            @"t1": @(c.t1),
            @"t2": @(c.t2),
            @"pinned": @(c.pinned),
            @"t3": @(c.t3),
        };
    }
    free(slots);

    NSDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *immutable = [result copy];
    [cacheLock lock];
    if (cache.count >= 8) [cache removeAllObjects];
    cache[aotPath] = @{
        @"mtimeSec": @(mtimeSec),
        @"mtimeNsec": @(mtimeNsec),
        @"size": @(fileLen),
        @"hist": immutable,
    };
    [cacheLock unlock];
    return immutable;
}

+ (nullable NSString *)resolvedTier3OptimizerScriptPath {
    return VIMResolveTier3ScriptPath();
}

+ (nullable NSString *)resolvedLLVMBinPath {
    return VIMResolveLLVMBinPath();
}

#pragma mark - Host Properties & LLVM Discovery

- (void)ensureLLVMProbed {
    [_stateLock lock];
    BOOL already = _llvmProbed;
    [_stateLock unlock];
    if (already) return;

    NSString *bin = VIMResolveLLVMBinPath();
    NSString *ver = bin ? VIMProbeLLVMVersion(bin) : nil;

    [_stateLock lock];
    if (!_llvmProbed) {
        _cachedLLVMBinPath = [bin copy];
        _cachedLLVMVersion = [ver copy];
        _llvmProbed = YES;
    }
    [_stateLock unlock];
}

- (BOOL)llvmAvailable {
    [self ensureLLVMProbed];
    [_stateLock lock];
    BOOL ok = (_cachedLLVMBinPath.length > 0);
    [_stateLock unlock];
    return ok;
}

- (nullable NSString *)llvmBinPath {
    [self ensureLLVMProbed];
    [_stateLock lock];
    NSString *path = [_cachedLLVMBinPath copy];
    [_stateLock unlock];
    return path;
}

- (nullable NSString *)llvmVersionString {
    [self ensureLLVMProbed];
    [_stateLock lock];
    NSString *ver = [_cachedLLVMVersion copy];
    [_stateLock unlock];
    return ver;
}

- (BOOL)onACPower {
    return VIMHostIsOnACPower();
}

- (NSTimeInterval)hostIdleSeconds {
    return VIMHostIdleSeconds();
}

- (NSTimeInterval)idleThresholdSeconds {
    id val = [NSUserDefaults.standardUserDefaults objectForKey:@"VIMTier3IdleThresholdSeconds"];
    if ([val isKindOfClass:NSNumber.class]) {
        double d = [val doubleValue];
        if (isfinite(d) && d >= 0.0) return d;
    }
    return 300.0;
}

- (BOOL)running {
    [_stateLock lock];
    BOOL r = _running;
    [_stateLock unlock];
    return r;
}

- (BOOL)currentRunIsManual {
    [_stateLock lock];
    BOOL m = _currentRunIsManual;
    [_stateLock unlock];
    return m;
}

- (nullable NSString *)activeMachineIdentifier {
    [_stateLock lock];
    NSString *s = [_activeMachineIdentifier copy];
    [_stateLock unlock];
    return s;
}

- (nullable NSString *)activeMachinePath {
    [_stateLock lock];
    NSString *s = [_activeMachinePath copy];
    [_stateLock unlock];
    return s;
}

- (double)progress {
    [_stateLock lock];
    double p = _progress;
    [_stateLock unlock];
    return p;
}

- (NSString *)statusText {
    [_stateLock lock];
    NSString *s = [_statusText copy] ?: @"";
    [_stateLock unlock];
    return s;
}

- (BOOL)isOptimizingMachine:(VIMMachine *)machine {
    if (!machine) return NO;
    NSString *ident = machine.configuration[@"Identifier"];
    NSString *path = machine.URL.URLByStandardizingPath.path;
    [_stateLock lock];
    BOOL match = _running && ((ident.length && [_activeMachineIdentifier isEqualToString:ident]) ||
                              (path.length && [_activeMachinePath isEqualToString:path]));
    [_stateLock unlock];
    return match;
}

#pragma mark - Paths, Status JSON & Cooldown

- (NSString *)aotCachePathForMachine:(VIMMachine *)machine {
    NSString *guest = machine.guest.length ? machine.guest : @"vm";
    return [machine.URL.path stringByAppendingPathComponent:
            [NSString stringWithFormat:@"State/%@-hvdbt.aot", guest]];
}

- (NSString *)tier3StatusPathForMachine:(VIMMachine *)machine {
    NSString *guest = machine.guest.length ? machine.guest : @"vm";
    return [machine.URL.path stringByAppendingPathComponent:
            [NSString stringWithFormat:@"State/%@-tier3-status.json", guest]];
}

- (nullable NSDictionary<NSString *, id> *)lastStatusForMachine:(VIMMachine *)machine {
    if (!machine) return nil;
    NSString *path = [self tier3StatusPathForMachine:machine];
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data.length) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class] ? (NSDictionary<NSString *, id> *)obj : nil;
}

- (NSString *)priorityHashForMachine:(VIMMachine *)machine {
    NSArray *prio = [VIMPerformanceMonitorController resolvedPriorityExecutablesForConfiguration:machine.configuration];
    NSString *spec = [VIMPerformanceMonitorController environmentStringForPriorityExecutables:prio];
    NSString *basis = [NSString stringWithFormat:@"%@|%@", machine.guest ?: @"", spec ?: @""];
    return VIMFNV1aHex64(basis);
}

- (BOOL)machineSatisfiesCooldownForAutoRun:(VIMMachine *)machine {
    NSDictionary *last = [self lastStatusForMachine:machine];
    if (!last) return NO;
    NSString *diskPath = VIMDiskPathForMachine(machine);
    int64_t diskMtime = VIMFileMTimeEpoch(diskPath);
    NSString *prioHash = [self priorityHashForMachine:machine];

    int64_t lastDiskMtime = [last[@"diskMtime"] isKindOfClass:NSNumber.class] ? [last[@"diskMtime"] longLongValue] : -1;
    NSString *lastPrioHash = [last[@"prioHash"] isKindOfClass:NSString.class] ? last[@"prioHash"] : @"";
    NSString *status = [last[@"status"] isKindOfClass:NSString.class] ? last[@"status"] : @"";

    if (lastDiskMtime != diskMtime || ![lastPrioHash isEqualToString:prioHash]) {
        return NO;
    }
    if ([status isEqualToString:@"ok"]) {
        NSString *aotPath = [self aotCachePathForMachine:machine];
        return [NSFileManager.defaultManager fileExistsAtPath:aotPath];
    }
    // Avoid spinning continuously on repeated errors or empty disks for the exact same state.
    if ([status isEqualToString:@"no_targets"] || [status isEqualToString:@"error"]) {
        double lastEpoch = [last[@"lastRunEpoch"] isKindOfClass:NSNumber.class] ? [last[@"lastRunEpoch"] doubleValue] : 0.0;
        double now = [NSDate date].timeIntervalSince1970;
        if (lastEpoch > 0.0 && (now - lastEpoch) < 3600.0) {
            return YES;
        }
    }
    return NO;
}

- (void)writeStatus:(NSDictionary<NSString *, id> *)payload forMachine:(VIMMachine *)machine {
    NSString *statusPath = [self tier3StatusPathForMachine:machine];
    NSString *stateDir = statusPath.stringByDeletingLastPathComponent;
    [NSFileManager.defaultManager createDirectoryAtPath:stateDir withIntermediateDirectories:YES attributes:nil error:NULL];
    NSData *json = [NSJSONSerialization dataWithJSONObject:payload
                                                   options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                     error:NULL];
    if (json) {
        [json writeToFile:statusPath options:NSDataWritingAtomic error:NULL];
    }
}

- (NSDictionary<NSString *, id> *)statusDictionaryForMachine:(nullable VIMMachine *)machine {
    uint32_t total = 0, t2 = 0, pinned = 0, t3 = 0;
    BOOL autoEnabled = YES;
    NSDictionary *lastStatus = nil;
    BOOL isTargetRunning = NO;

    if (machine) {
        NSString *aotPath = [self aotCachePathForMachine:machine];
        [self.class inspectAOTCacheAtPath:aotPath
                              totalBlocks:&total
                              tier2Blocks:&t2
                             pinnedBlocks:&pinned
                              tier3Blocks:&t3];
        autoEnabled = machine.autoTier3AOTOnIdleAC;
        lastStatus = [self lastStatusForMachine:machine];
        isTargetRunning = [self isOptimizingMachine:machine];
    } else {
        isTargetRunning = self.running;
    }

    return @{
        @"tier3_blocks": @(t3),
        @"total_blocks": @(total),
        @"tier2_blocks": @(t2),
        @"pinned_blocks": @(pinned),
        @"auto_tier3_idle_ac": @(autoEnabled),
        @"on_ac_power": @(self.onACPower),
        @"idle_seconds": @(self.hostIdleSeconds),
        @"idle_threshold_seconds": @(self.idleThresholdSeconds),
        @"llvm_available": @(self.llvmAvailable),
        @"llvm_version": self.llvmVersionString ?: @"",
        @"running": @(isTargetRunning),
        @"manual": @(isTargetRunning ? self.currentRunIsManual : NO),
        @"progress": @(isTargetRunning ? self.progress : 0.0),
        @"status_text": isTargetRunning ? self.statusText : @"",
        @"last_status": lastStatus ?: @{},
    };
}

#pragma mark - Monitoring & Auto-Scheduler

- (void)startMonitoring {
    dispatch_block_t setup = ^{
        if (self->_monitoring) return;
        self->_monitoring = YES;

        // Register IOKit power-source change callback on the main run loop so AC unplug cancels immediately.
        if (!self->_powerSourceRunLoopSource) {
            CFRunLoopSourceRef src = IOPSNotificationCreateRunLoopSource(VIMPowerSourceChangedCallback,
                                                                         (__bridge void *)self);
            if (src) {
                self->_powerSourceRunLoopSource = src;
                CFRunLoopAddSource(CFRunLoopGetMain(), src, kCFRunLoopCommonModes);
            }
        }

        // Pre-probe LLVM asynchronously so UI and auto-scheduler have instant availability info.
        dispatch_async(self->_workerQueue, ^{
            [self ensureLLVMProbed];
            dispatch_async(dispatch_get_main_queue(), ^{
                [NSNotificationCenter.defaultCenter postNotificationName:VIMAOTOptimizerDidUpdateNotification object:self];
            });
        });

        __weak typeof(self) weakSelf = self;
        self->_schedulerTimer = [NSTimer scheduledTimerWithTimeInterval:15.0 repeats:YES block:^(NSTimer *timer) {
            (void)timer;
            [weakSelf evaluateAutoOptimizationTick];
        }];
        self->_schedulerTimer.tolerance = 2.0;
        [NSRunLoop.mainRunLoop addTimer:self->_schedulerTimer forMode:NSRunLoopCommonModes];
    };

    if (NSThread.isMainThread) {
        setup();
    } else {
        dispatch_async(dispatch_get_main_queue(), setup);
    }
}

- (void)stopMonitoring {
    [self cancelAllOptimizationsWithReason:@"Application terminating"];
    dispatch_block_t teardown = ^{
        self->_monitoring = NO;
        [self->_schedulerTimer invalidate];
        self->_schedulerTimer = nil;
        [self->_watchdogTimer invalidate];
        self->_watchdogTimer = nil;
        if (self->_powerSourceRunLoopSource) {
            CFRunLoopRemoveSource(CFRunLoopGetMain(), self->_powerSourceRunLoopSource, kCFRunLoopCommonModes);
            CFRelease(self->_powerSourceRunLoopSource);
            self->_powerSourceRunLoopSource = NULL;
        }
    };
    if (NSThread.isMainThread) {
        teardown();
    } else {
        dispatch_sync(dispatch_get_main_queue(), teardown);
    }
}

- (void)startAutoWatchdogOnMain {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self->_watchdogTimer invalidate];
        self->_watchdogTimer = nil;
        if (!self.running || self.currentRunIsManual) return;
        __weak typeof(self) weakSelf = self;
        self->_watchdogTimer = [NSTimer scheduledTimerWithTimeInterval:2.0 repeats:YES block:^(NSTimer *timer) {
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) {
                [timer invalidate];
                return;
            }
            [strongSelf checkAutoWatchdogTick];
        }];
        self->_watchdogTimer.tolerance = 0.25;
        [NSRunLoop.mainRunLoop addTimer:self->_watchdogTimer forMode:NSRunLoopCommonModes];
    });
}

- (void)stopAutoWatchdogOnMain {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self->_watchdogTimer invalidate];
        self->_watchdogTimer = nil;
    });
}

- (void)checkAutoWatchdogTick {
    VIMMachine *active = nil;
    BOOL isAutoRunning = NO;
    [_stateLock lock];
    isAutoRunning = (_running && !_currentRunIsManual);
    active = _activeMachine;
    [_stateLock unlock];

    if (!isAutoRunning || !active) {
        [_watchdogTimer invalidate];
        _watchdogTimer = nil;
        return;
    }

    if ([VIMSession isRunningMachine:active]) {
        [self cancelOptimizationForMachine:active reason:@"VM launched"];
        return;
    }
    if (!VIMHostIsOnACPower()) {
        [self cancelOptimizationForMachine:active reason:@"Power unplugged"];
        return;
    }
    if (VIMHostIdleSeconds() < 10.0) {
        [self cancelOptimizationForMachine:active reason:@"User activity detected"];
        return;
    }
    VIMMachine *fresh = [VIMMachine loadURL:active.URL error:NULL];
    if (fresh && !fresh.autoTier3AOTOnIdleAC) {
        [self cancelOptimizationForMachine:active reason:@"Auto-optimization disabled"];
        return;
    }
}

- (NSArray<VIMMachine *> *)allLibraryMachines {
    NSMutableArray<VIMMachine *> *list = [NSMutableArray array];
    NSURL *dir = VIMLibraryLocation.machinesURL;
    NSArray<NSURL *> *urls = [NSFileManager.defaultManager contentsOfDirectoryAtURL:dir
                                                         includingPropertiesForKeys:nil
                                                                            options:NSDirectoryEnumerationSkipsHiddenFiles
                                                                              error:NULL];
    for (NSURL *url in urls) {
        if (![url.pathExtension.lowercaseString isEqualToString:@"vintelmac"]) continue;
        VIMMachine *m = [VIMMachine loadURL:url error:NULL];
        if (m) [list addObject:m];
    }
    return list;
}

- (BOOL)isSessionLockBusyForMachine:(VIMMachine *)machine {
    NSString *lockPath = [machine.URL.path stringByAppendingPathComponent:@"State/Session.lock"];
    int fd = open(lockPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return NO;
    BOOL busy = (flock(fd, LOCK_EX | LOCK_NB) != 0);
    if (!busy) flock(fd, LOCK_UN);
    close(fd);
    return busy;
}

- (void)evaluateAutoOptimizationTick {
    if (self.running) return;
    if (!self.llvmAvailable) return;

    BOOL onAC = VIMHostIsOnACPower();
    NSTimeInterval idle = VIMHostIdleSeconds();
    NSTimeInterval threshold = self.idleThresholdSeconds;
    double loadAvg = VIMHostLoadAvg1Min();
    NSUInteger cpuCount = NSProcessInfo.processInfo.processorCount;

    if (![self.class shouldAutoOptimizeWithVMRunning:NO
                                           onACPower:onAC
                                         idleSeconds:idle
                                       idleThreshold:threshold
                                             loadAvg:loadAvg
                                            cpuCount:cpuCount]) {
        return;
    }

    for (VIMMachine *machine in [self allLibraryMachines]) {
        if (!machine.windowsGuest) continue;
        if (!machine.autoTier3AOTOnIdleAC) continue;
#if defined(__arm64__)
        if (VIMCPUUsesEmulation(machine.configuration, YES)) continue;
#else
        continue;
#endif
        BOOL vmRunning = [VIMSession isRunningMachine:machine] || [self isSessionLockBusyForMachine:machine];
        if (![self.class shouldAutoOptimizeWithVMRunning:vmRunning
                                               onACPower:onAC
                                             idleSeconds:idle
                                           idleThreshold:threshold
                                                 loadAvg:loadAvg
                                                cpuCount:cpuCount]) {
            continue;
        }
        if ([self machineSatisfiesCooldownForAutoRun:machine]) continue;

        NSError *err = nil;
        if ([self startOptimizationForMachine:machine manual:NO error:&err]) {
            break;
        }
    }
}

#pragma mark - Session & Settings Hooks

- (void)noteMachineWillStart:(VIMMachine *)machine {
    if (!machine) return;
    [self cancelOptimizationForMachine:machine reason:@"VM launched"];
}

- (void)noteMachineDidStop:(VIMMachine *)machine {
    (void)machine;
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSNotificationCenter.defaultCenter postNotificationName:VIMAOTOptimizerDidUpdateNotification object:self];
    });
}

- (void)noteSettingsChangedForMachine:(VIMMachine *)machine {
    if (!machine) return;
    if (!machine.autoTier3AOTOnIdleAC) {
        BOOL cancelAuto = NO;
        [_stateLock lock];
        BOOL same = _running && !_currentRunIsManual &&
            (([machine.configuration[@"Identifier"] isEqualToString:_activeMachineIdentifier]) ||
             ([machine.URL.URLByStandardizingPath.path isEqualToString:_activeMachinePath]));
        cancelAuto = same;
        [_stateLock unlock];
        if (cancelAuto) {
            [self cancelOptimizationForMachine:machine reason:@"Auto-optimization disabled"];
            return;
        }
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSNotificationCenter.defaultCenter postNotificationName:VIMAOTOptimizerDidUpdateNotification object:self];
    });
}

#pragma mark - Start & Cancel Optimization

- (void)postUpdateOnMain {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSNotificationCenter.defaultCenter postNotificationName:VIMAOTOptimizerDidUpdateNotification object:self];
    });
}

- (void)updateProgress:(double)progress statusText:(NSString *)statusText {
    [_stateLock lock];
    _progress = fmax(0.0, fmin(1.0, progress));
    if (statusText.length) _statusText = [statusText copy];
    [_stateLock unlock];
    [self postUpdateOnMain];
}

- (BOOL)startOptimizationForMachine:(VIMMachine *)machine
                             manual:(BOOL)manual
                              error:(NSError *_Nullable *_Nullable)error {
    if (!machine) {
        if (error) *error = VIMOptimizerError(1, @"No virtual machine selected.");
        return NO;
    }
    if (!machine.windowsGuest) {
        if (error) *error = VIMOptimizerError(2, @"Tier-3 LLVM PE optimization is supported for Windows VMs.");
        return NO;
    }
    if ([VIMSession isRunningMachine:machine] || [self isSessionLockBusyForMachine:machine]) {
        if (error) *error = VIMOptimizerError(3, @"Shut down the VM before running Tier-3 AOT optimization.");
        return NO;
    }

    NSString *llvmBin = self.llvmBinPath;
    if (!llvmBin.length) {
        if (error) *error = VIMOptimizerError(4, @"Homebrew LLVM not found. Install it with: brew install llvm");
        return NO;
    }
    NSString *scriptPath = VIMResolveTier3ScriptPath();
    if (!scriptPath.length) {
        if (error) *error = VIMOptimizerError(5, @"hvdbt-tier3-opt runtime script not found.");
        return NO;
    }
    NSString *python3Path = VIMResolvePython3Path();
    if (!python3Path.length) {
        if (error) *error = VIMOptimizerError(6, @"python3 interpreter not found.");
        return NO;
    }
    NSString *diskPath = VIMDiskPathForMachine(machine);
    if (!diskPath.length || ![NSFileManager.defaultManager fileExistsAtPath:diskPath]) {
        if (error) *error = VIMOptimizerError(7, @"Virtual disk image not found.");
        return NO;
    }

    if (!manual) {
        if (!machine.autoTier3AOTOnIdleAC) {
            if (error) *error = VIMOptimizerError(8, @"Automatic Tier-3 optimization is disabled for this VM.");
            return NO;
        }
        if (![self.class shouldAutoOptimizeWithVMRunning:NO
                                               onACPower:VIMHostIsOnACPower()
                                             idleSeconds:VIMHostIdleSeconds()
                                           idleThreshold:self.idleThresholdSeconds
                                                 loadAvg:VIMHostLoadAvg1Min()
                                                cpuCount:NSProcessInfo.processInfo.processorCount]) {
            if (error) *error = VIMOptimizerError(9, @"Host AC/idle/load conditions are not met.");
            return NO;
        }
    }

    NSString *ident = machine.configuration[@"Identifier"] ?: @"";
    NSString *bundlePath = machine.URL.URLByStandardizingPath.path ?: @"";

    [_stateLock lock];
    if (_running) {
        BOOL same = (ident.length && [_activeMachineIdentifier isEqualToString:ident]) ||
                    (bundlePath.length && [_activeMachinePath isEqualToString:bundlePath]);
        [_stateLock unlock];
        if (same) return YES;
        if (error) *error = VIMOptimizerError(10, @"Another Tier-3 AOT optimization is already running.");
        return NO;
    }
    _running = YES;
    _currentRunIsManual = manual;
    _cancelRequested = NO;
    _cancelReason = nil;
    _activeMachine = machine;
    _activeMachineIdentifier = [ident copy];
    _activeMachinePath = [bundlePath copy];
    _activeTask = nil;
    _activeChildPID = 0;
    _activeStageDir = nil;
    _activeAOTTmpPath = nil;
    _progress = 0.02;
    _statusText = @"Preparing Tier-3 optimization…";
    [_stateLock unlock];

    if (!manual) {
        [self startAutoWatchdogOnMain];
    }
    [self postUpdateOnMain];

    dispatch_async(_workerQueue, ^{
        [self runOptimizationJobForMachine:machine
                                    manual:manual
                                  diskPath:diskPath
                                   llvmBin:llvmBin
                                scriptPath:scriptPath
                               python3Path:python3Path];
    });
    return YES;
}

- (void)cancelOptimizationForMachine:(nullable VIMMachine *)machine
                              reason:(nullable NSString *)reason {
    pid_t pidToKill = 0;
    NSTask *taskToKill = nil;
    BOOL shouldNotify = NO;

    [_stateLock lock];
    if (_running) {
        BOOL matches = (machine == nil);
        if (!matches) {
            NSString *ident = machine.configuration[@"Identifier"] ?: @"";
            NSString *path = machine.URL.URLByStandardizingPath.path ?: @"";
            matches = (ident.length && [_activeMachineIdentifier isEqualToString:ident]) ||
                      (path.length && [_activeMachinePath isEqualToString:path]);
        }
        if (matches) {
            _cancelRequested = YES;
            _cancelReason = [reason ?: @"Cancelled" copy];
            _statusText = [NSString stringWithFormat:@"Cancelling (%@)…", _cancelReason];
            taskToKill = _activeTask;
            pidToKill = _activeChildPID;
            shouldNotify = YES;
        }
    }
    [_stateLock unlock];

    if (taskToKill && taskToKill.running) {
        if (pidToKill <= 0) pidToKill = taskToKill.processIdentifier;
    }
    if (pidToKill > 0) {
        VIMTerminateProcessTree(pidToKill);
    }
    if (shouldNotify) {
        [self postUpdateOnMain];
    }
}

- (void)cancelAllOptimizationsWithReason:(nullable NSString *)reason {
    [self cancelOptimizationForMachine:nil reason:reason];
}

#pragma mark - Background Worker Pipeline

- (BOOL)isCancelRequested {
    [_stateLock lock];
    BOOL c = _cancelRequested;
    [_stateLock unlock];
    return c;
}

- (NSString *)currentCancelReason {
    [_stateLock lock];
    NSString *r = [_cancelReason copy] ?: @"Cancelled";
    [_stateLock unlock];
    return r;
}

- (void)runOptimizationJobForMachine:(VIMMachine *)machine
                              manual:(BOOL)manual
                            diskPath:(NSString *)diskPath
                             llvmBin:(NSString *)llvmBin
                          scriptPath:(NSString *)scriptPath
                         python3Path:(NSString *)python3Path {
    (void)manual;
    // Throttle disk I/O priority on this background thread so host responsiveness is untouched.
    setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_THROTTLE);

    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSString *stageDir = [NSTemporaryDirectory() stringByAppendingPathComponent:
                          [NSString stringWithFormat:@"com.aotianneo.chimeravm.tier3.%@", uuid]];
    NSString *aotPath = [self aotCachePathForMachine:machine];
    NSString *stateDir = aotPath.stringByDeletingLastPathComponent;
    [fm createDirectoryAtPath:stateDir withIntermediateDirectories:YES attributes:nil error:NULL];
    NSString *aotTmpPath = [aotPath stringByAppendingFormat:@".t3tmp.%@", uuid];

    [_stateLock lock];
    _activeStageDir = [stageDir copy];
    _activeAOTTmpPath = [aotTmpPath copy];
    [_stateLock unlock];

    int64_t diskMtime = VIMFileMTimeEpoch(diskPath);
    NSString *prioHash = [self priorityHashForMachine:machine];
    NSString *llvmVer = self.llvmVersionString ?: @"";

    uint64_t scannedFiles = 0;
    uint64_t liftedLoops = 0;
    uint64_t compiledLoops = 0;
    uint64_t injectedLoops = 0;
    NSMutableArray<NSString *> *modules = [NSMutableArray array];
    NSString *finalStatus = @"error";
    NSString *finalError = @"";

    @try {
        if ([self isCancelRequested]) {
            finalStatus = @"cancelled";
            finalError = [self currentCancelReason];
            return;
        }

        // Phase 1: Extract priority .exe + companion/imported .dll files from guest disk read-only.
        [self updateProgress:0.05 statusText:@"Extracting priority PE executables & DLLs…"];

        NSError *dirErr = nil;
        if (![fm createDirectoryAtPath:stageDir withIntermediateDirectories:YES attributes:nil error:&dirErr]) {
            finalStatus = @"error";
            finalError = dirErr.localizedDescription ?: @"Could not create staging directory";
            return;
        }

        NSArray *resolvedPrio = [VIMPerformanceMonitorController resolvedPriorityExecutablesForConfiguration:machine.configuration];
        NSMutableArray<NSString *> *names = [NSMutableArray array];
        uint8_t tiers[128];
        size_t exeCnt = 0;
        NSMutableSet<NSString *> *seen = [NSMutableSet set];
        for (id item in resolvedPrio) {
            if (exeCnt >= 128 || ![item isKindOfClass:NSDictionary.class]) continue;
            NSDictionary *d = (NSDictionary *)item;
            BOOL enabled = d[@"Enabled"] ? [d[@"Enabled"] boolValue] : YES;
            if (!enabled) continue;
            NSString *nm = [d[@"Name"] isKindOfClass:NSString.class] ? d[@"Name"] : @"";
            if (!nm.length) continue;
            NSString *low = nm.lowercaseString;
            if ([seen containsObject:low]) continue;
            [seen addObject:low];
            [names addObject:nm];
            BOOL isHigh = [d[@"Level"] isKindOfClass:NSString.class] && [d[@"Level"] isEqualToString:@"high"];
            tiers[exeCnt++] = isHigh ? 1 : 2;
        }

        if (exeCnt == 0) {
            finalStatus = @"no_targets";
            finalError = @"No enabled priority executables configured";
            return;
        }

        const char *cNames[128];
        for (size_t i = 0; i < exeCnt; i++) cNames[i] = names[i].UTF8String;

        VIMGuestExtractedPEList extracted;
        memset(&extracted, 0, sizeof(extracted));
        int extRC = VIMGuestDiskExtractPriorityPEFiles(diskPath.fileSystemRepresentation,
                                                       cNames,
                                                       tiers,
                                                       exeCnt,
                                                       stageDir.fileSystemRepresentation,
                                                       1024ULL * 1024ULL * 1024ULL,
                                                       512ULL * 1024ULL * 1024ULL,
                                                       &extracted);
        if (extRC == 0) {
            scannedFiles = (uint64_t)extracted.count;
            NSMutableSet<NSString *> *modSet = [NSMutableSet set];
            for (size_t i = 0; i < extracted.count; i++) {
                const char *gp = extracted.items[i].guest_path ?: extracted.items[i].local_path;
                if (!gp || !gp[0]) continue;
                NSString *s = @(gp);
                NSString *base = [s componentsSeparatedByCharactersInSet:
                                  [NSCharacterSet characterSetWithCharactersInString:@"/\\"]].lastObject;
                if (base.length && ![modSet containsObject:base.lowercaseString]) {
                    [modSet addObject:base.lowercaseString];
                    [modules addObject:base];
                }
            }
        } else {
            finalError = extracted.error[0] ? @(extracted.error) : @"Failed to scan virtual disk";
        }
        VIMGuestFreeExtractedPEList(&extracted);

        if ([self isCancelRequested]) {
            finalStatus = @"cancelled";
            finalError = [self currentCancelReason];
            return;
        }
        if (extRC != 0) {
            finalStatus = @"error";
            return;
        }
        if (scannedFiles == 0) {
            finalStatus = @"no_targets";
            finalError = @"No matching priority executables found on disk";
            return;
        }

        // Phase 2: Invoke nice -n 19 python3 <hvdbt-tier3-opt> ... --progress-json
        [self updateProgress:0.15
                  statusText:[NSString stringWithFormat:@"Optimizing %llu extracted PE files…", scannedFiles]];

        NSString *guestMode = VIMIsXPWindowsGuest(machine.guest) ? @"legacy32" : @"auto";
        NSMutableArray<NSString *> *args = [NSMutableArray arrayWithObjects:
                                            @"-n", @"19",
                                            python3Path,
                                            scriptPath,
                                            @"--pe-dir", stageDir,
                                            @"--out", aotTmpPath,
                                            nil];
        if ([fm fileExistsAtPath:aotPath]) {
            [args addObjectsFromArray:@[@"--seed", aotPath]];
        }
        [args addObjectsFromArray:@[
            @"--guest-mode", guestMode,
            @"--hybrid",
            @"--replace-tier3",
            @"--max-loops", @"64",
            @"--jobs", @"2",
            @"--llvm-bin", llvmBin,
            @"--progress-json",
        ]];
        NSInteger cpuCount = [machine.configuration[@"CPUCount"] integerValue];
        if (cpuCount > 1) {
            [args addObject:@"--smp"];
        }

        NSTask *task = [[NSTask alloc] init];
        task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/nice"];
        task.arguments = args;
        NSMutableDictionary<NSString *, NSString *> *env = [NSProcessInfo.processInfo.environment mutableCopy] ?: [NSMutableDictionary dictionary];
        NSString *curPath = env[@"PATH"] ?: @"/usr/bin:/bin:/usr/sbin:/sbin";
        if (![curPath containsString:llvmBin]) {
            env[@"PATH"] = [NSString stringWithFormat:@"%@:%@", llvmBin, curPath];
        }
        env[@"PYTHONUNBUFFERED"] = @"1";
        task.environment = env;

        NSPipe *outPipe = [NSPipe pipe];
        NSPipe *errPipe = [NSPipe pipe];
        task.standardOutput = outPipe;
        task.standardError = errPipe;

        NSError *launchErr = nil;
        if (![task launchAndReturnError:&launchErr]) {
            finalStatus = @"error";
            finalError = launchErr.localizedDescription ?: @"Failed to launch hvdbt-tier3-opt";
            return;
        }

        pid_t childPID = task.processIdentifier;
        BOOL cancelImmediately = NO;
        [_stateLock lock];
        _activeTask = task;
        _activeChildPID = childPID;
        cancelImmediately = _cancelRequested;
        [_stateLock unlock];

        if (cancelImmediately && childPID > 0) {
            VIMTerminateProcessTree(childPID);
        }

        // Drain stderr asynchronously so the child never blocks on a full stderr pipe.
        NSMutableData *stderrBuf = [NSMutableData data];
        NSLock *stderrLock = [[NSLock alloc] init];
        errPipe.fileHandleForReading.readabilityHandler = ^(NSFileHandle *handle) {
            NSData *chunk = handle.availableData;
            if (!chunk.length) {
                handle.readabilityHandler = nil;
                return;
            }
            [stderrLock lock];
            if (stderrBuf.length < 4096) {
                NSUInteger remain = 4096 - stderrBuf.length;
                [stderrBuf appendBytes:chunk.bytes length:MIN(chunk.length, remain)];
            }
            [stderrLock unlock];
        };

        // Stream stdout line-by-line for live JSON progress updates.
        int outFD = outPipe.fileHandleForReading.fileDescriptor;
        NSMutableData *lineBuf = [NSMutableData data];
        uint8_t readBuf[2048];
        for (;;) {
            ssize_t r = read(outFD, readBuf, sizeof(readBuf));
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r == 0) break;
            [lineBuf appendBytes:readBuf length:(size_t)r];

            for (;;) {
                const uint8_t *bytes = (const uint8_t *)lineBuf.bytes;
                const uint8_t *nl = lineBuf.length ? memchr(bytes, '\n', lineBuf.length) : NULL;
                if (!nl) break;
                NSUInteger len = (NSUInteger)(nl - bytes);
                NSData *lineData = [lineBuf subdataWithRange:NSMakeRange(0, len)];
                [lineBuf replaceBytesInRange:NSMakeRange(0, len + 1) withBytes:NULL length:0];
                [self handleProgressJSONLine:lineData
                                scannedTotal:scannedFiles
                                 liftedLoops:&liftedLoops
                               compiledLoops:&compiledLoops
                               injectedLoops:&injectedLoops
                                     modules:modules];
            }
        }
        if (lineBuf.length > 0) {
            [self handleProgressJSONLine:lineBuf
                            scannedTotal:scannedFiles
                             liftedLoops:&liftedLoops
                           compiledLoops:&compiledLoops
                           injectedLoops:&injectedLoops
                                 modules:modules];
        }

        [task waitUntilExit];
        errPipe.fileHandleForReading.readabilityHandler = nil;

        [_stateLock lock];
        _activeTask = nil;
        _activeChildPID = 0;
        [_stateLock unlock];

        if ([self isCancelRequested]) {
            finalStatus = @"cancelled";
            finalError = [self currentCancelReason];
            return;
        }

        int status = task.terminationStatus;
        if (status != 0) {
            [stderrLock lock];
            NSString *errText = [[NSString alloc] initWithData:stderrBuf encoding:NSUTF8StringEncoding];
            [stderrLock unlock];
            errText = [errText stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            finalStatus = @"error";
            finalError = errText.length
                ? errText
                : [NSString stringWithFormat:@"hvdbt-tier3-opt exited with status %d", status];
            return;
        }

        // Phase 3: Validate output .aot and atomically swap into State/<guest>-hvdbt.aot under Session.lock!
        uint32_t tmpTotal = 0, tmpT2 = 0, tmpPinned = 0, tmpT3 = 0;
        BOOL validTmp = [self.class inspectAOTCacheAtPath:aotTmpPath
                                              totalBlocks:&tmpTotal
                                              tier2Blocks:&tmpT2
                                             pinnedBlocks:&tmpPinned
                                              tier3Blocks:&tmpT3];
        if (!validTmp) {
            if (injectedLoops == 0) {
                finalStatus = @"ok";
                finalError = @"";
                return;
            }
            finalStatus = @"error";
            finalError = @"Generated AOT cache failed HVDBTAOT v2 validation";
            return;
        }

        NSString *lockPath = [stateDir stringByAppendingPathComponent:@"Session.lock"];
        int lockFD = open(lockPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (lockFD < 0 || flock(lockFD, LOCK_EX | LOCK_NB) != 0) {
            if (lockFD >= 0) close(lockFD);
            finalStatus = @"cancelled";
            finalError = @"VM started before AOT cache could be published";
            return;
        }

        BOOL aborted = [self isCancelRequested];
        if (!aborted) {
            if (rename(aotTmpPath.fileSystemRepresentation, aotPath.fileSystemRepresentation) == 0) {
                finalStatus = @"ok";
                finalError = @"";
            } else {
                finalStatus = @"error";
                finalError = [NSString stringWithFormat:@"Atomic rename failed (errno=%d)", errno];
            }
        } else {
            finalStatus = @"cancelled";
            finalError = [self currentCancelReason];
        }
        flock(lockFD, LOCK_UN);
        close(lockFD);
    } @finally {
        // Always clean up temp staging & unpublished temp .aot file.
        [fm removeItemAtPath:stageDir error:NULL];
        if ([fm fileExistsAtPath:aotTmpPath]) {
            unlink(aotTmpPath.fileSystemRepresentation);
        }

        uint32_t finalT3 = 0;
        [self.class inspectAOTCacheAtPath:aotPath
                              totalBlocks:NULL
                              tier2Blocks:NULL
                             pinnedBlocks:NULL
                              tier3Blocks:&finalT3];

        NSDictionary *statusPayload = @{
            @"lastRunEpoch": @([NSDate date].timeIntervalSince1970),
            @"status": finalStatus ?: @"error",
            @"tier3Blocks": @(finalT3),
            @"scannedFiles": @(scannedFiles),
            @"liftedLoops": @(liftedLoops),
            @"compiledLoops": @(compiledLoops),
            @"injectedLoops": @(injectedLoops),
            @"modules": modules ?: @[],
            @"diskMtime": @(diskMtime),
            @"prioHash": prioHash ?: @"",
            @"llvmVersion": llvmVer ?: @"",
            @"error": finalError ?: @"",
        };
        [self writeStatus:statusPayload forMachine:machine];

        [_stateLock lock];
        _running = NO;
        _currentRunIsManual = NO;
        _cancelRequested = NO;
        _cancelReason = nil;
        _activeMachine = nil;
        _activeMachineIdentifier = nil;
        _activeMachinePath = nil;
        _activeTask = nil;
        _activeChildPID = 0;
        _activeStageDir = nil;
        _activeAOTTmpPath = nil;
        _progress = [finalStatus isEqualToString:@"ok"] ? 1.0 : 0.0;
        if ([finalStatus isEqualToString:@"ok"]) {
            _statusText = [NSString stringWithFormat:@"%u Tier-3 blocks cached", finalT3];
        } else if ([finalStatus isEqualToString:@"cancelled"]) {
            _statusText = finalError.length ? [NSString stringWithFormat:@"Stopped: %@", finalError] : @"Cancelled";
        } else {
            _statusText = finalError.length ? finalError : @"Tier-3 optimization failed";
        }
        [_stateLock unlock];

        [self stopAutoWatchdogOnMain];
        [self postUpdateOnMain];
    }
}

- (void)handleProgressJSONLine:(NSData *)lineData
                  scannedTotal:(uint64_t)scannedTotal
                   liftedLoops:(uint64_t *)liftedLoops
                 compiledLoops:(uint64_t *)compiledLoops
                 injectedLoops:(uint64_t *)injectedLoops
                       modules:(NSMutableArray<NSString *> *)modules {
    if (!lineData.length) return;
    id obj = [NSJSONSerialization JSONObjectWithData:lineData options:0 error:NULL];
    if (![obj isKindOfClass:NSDictionary.class]) return;
    NSDictionary *d = (NSDictionary *)obj;

    if ([d[@"lifted"] isKindOfClass:NSNumber.class]) *liftedLoops = [d[@"lifted"] unsignedLongLongValue];
    if ([d[@"compiled"] isKindOfClass:NSNumber.class]) *compiledLoops = [d[@"compiled"] unsignedLongLongValue];
    if ([d[@"injected"] isKindOfClass:NSNumber.class]) *injectedLoops = [d[@"injected"] unsignedLongLongValue];

    if ([d[@"modules"] isKindOfClass:NSArray.class]) {
        for (id m in (NSArray *)d[@"modules"]) {
            if ([m isKindOfClass:NSString.class] && [(NSString *)m length]) {
                BOOL exists = NO;
                for (NSString *cur in modules) {
                    if ([cur caseInsensitiveCompare:(NSString *)m] == NSOrderedSame) {
                        exists = YES;
                        break;
                    }
                }
                if (!exists) [modules addObject:(NSString *)m];
            }
        }
    }

    NSString *stage = [d[@"stage"] isKindOfClass:NSString.class] ? d[@"stage"] : @"";
    NSString *file = [d[@"file"] isKindOfClass:NSString.class] ? d[@"file"] : @"";
    NSNumber *doneNum = [d[@"completed"] isKindOfClass:NSNumber.class] ? d[@"completed"]
                      : ([d[@"done"] isKindOfClass:NSNumber.class] ? d[@"done"]
                      : ([d[@"scanned_files"] isKindOfClass:NSNumber.class] ? d[@"scanned_files"] : nil));
    NSUInteger done = doneNum ? doneNum.unsignedIntegerValue : 0;
    NSUInteger total = [d[@"total"] isKindOfClass:NSNumber.class] ? [d[@"total"] unsignedIntegerValue] : 0;

    double frac = self.progress;
    if ([stage isEqualToString:@"scan"]) {
        NSUInteger denom = total > 0 ? total : (NSUInteger)scannedTotal;
        if (denom > 0) {
            frac = 0.15 + 0.30 * fmin(1.0, (double)done / (double)denom);
        }
    } else if ([stage isEqualToString:@"compile"] && total > 0) {
        frac = 0.45 + 0.50 * fmin(1.0, (double)done / (double)total);
    } else if (total > 0) {
        frac = 0.15 + 0.80 * fmin(1.0, (double)done / (double)total);
    } else if ([stage isEqualToString:@"inject"] || [stage isEqualToString:@"done"]) {
        frac = 0.96;
    }

    NSString *msg = nil;
    if ([stage isEqualToString:@"scan"] && file.length) {
        NSUInteger denom = total > 0 ? total : (NSUInteger)scannedTotal;
        if (denom > 0) {
            msg = [NSString stringWithFormat:@"Scanning: %@ (%lu/%lu)…",
                   file.lastPathComponent, (unsigned long)MIN(done, denom), (unsigned long)denom];
        } else {
            msg = [NSString stringWithFormat:@"Scanning: %@…", file.lastPathComponent];
        }
    } else if ([stage isEqualToString:@"compile"] && total > 0) {
        msg = [NSString stringWithFormat:@"Compiling Tier-3 LLVM (%lu/%lu loops)…",
               (unsigned long)MIN(done, total), (unsigned long)total];
    } else if (file.length && total > 0) {
        msg = [NSString stringWithFormat:@"Running: %@ (%lu/%lu)…",
               file.lastPathComponent, (unsigned long)MIN(done + 1, total), (unsigned long)total];
    } else if (file.length) {
        msg = [NSString stringWithFormat:@"Running: %@…", file.lastPathComponent];
    } else if ([stage isEqualToString:@"inject"]) {
        msg = [NSString stringWithFormat:@"Injecting %llu Tier-3 loops into AOT cache…", *compiledLoops];
    } else if (stage.length) {
        msg = [NSString stringWithFormat:@"Tier-3 %@…", stage];
    }

    if (msg.length) {
        [self updateProgress:frac statusText:msg];
    }
}

@end
