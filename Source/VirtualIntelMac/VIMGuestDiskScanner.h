#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *name;       // e.g. "7z.exe"
    char *directory;  // e.g. "C:\\Program Files\\7-Zip"
    uint64_t size;    // file data size in bytes (from $FILE_NAME or $DATA)
    bool is_system;   // true if under \Windows\ or \$Recycle.Bin\ etc.
} VIMGuestExeEntry;

typedef struct {
    VIMGuestExeEntry *items;
    size_t count;
    size_t capacity;
    uint32_t ntfs_partitions_scanned;
    uint64_t mft_records_scanned;
    char error[256];
} VIMGuestExeList;

/// Scans a raw or qcow2 virtual disk image strictly read-only (O_RDONLY, no mount, no lock)
/// across MBR and GPT NTFS partitions, enumerating .exe files from $MFT.
/// Returns true on success (even if 0 .exe files were found); false on open/format error (see out->error).
bool vim_scan_guest_disk_exes(const char *disk_path,
                              const char *format_hint, /* "raw", "qcow2", or NULL for auto */
                              VIMGuestExeList *out);

void vim_free_guest_exe_list(VIMGuestExeList *list);

#define VIM_HVPRIO_MAGIC   "HVPRIO01"
#define VIM_HVPRIO_VERSION 1U

/// Strictly read-only PE executable code-page XXH64 hash extractor (RAW + QCOW2, MBR + GPT NTFS).
/// Live priority matches explicit .exe and .dll targets by case-insensitive basename or path suffix.
/// Selected targets (even under Windows) keep their requested tier. Non-system executables also
/// include eligible local companions in their directory and one level below. Automatic discovery
/// excludes Windows core DLL names and never promotes System32/SysWOW64 dependencies by import.
/// Reconstructs executable 4096-byte virtual pages, hashes them with aot_hash_page() XXH64,
/// deduplicates at the highest tier and atomically writes HVPRIO01 to outBinPath.
/// outMatchedExes counts selected modules and included companions.
/// Returns 0 on success, -1 on open/format/IO error.
int VIMGuestDiskExtractPriorityPageHashes(const char *diskPath,
                                          const char *const *exeNames,
                                          const uint8_t *tiers,
                                          size_t exeCount,
                                          const char *outBinPath,
                                          size_t *outMatchedExes,
                                          size_t *outHashedPages);

#define VIM_GUEST_DISK_PE_EXTRACT_DECLARED 1

typedef struct {
    char *guest_path;     // e.g. "C:\\Program Files\\7-Zip\\7z.dll"
    char *local_path;     // extracted host path inside outDir
    uint8_t tier;         // 1 = High, 2 = Max
    bool is_dll;          // true for DLL, false for EXE
    bool is_pe64;         // true for PE32+ (x86-64), false for PE32 (x86-32 / WOW64)
    uint64_t size;        // extracted file size in bytes
} VIMGuestExtractedPE;

typedef struct {
    VIMGuestExtractedPE *items;
    size_t count;
    size_t capacity;
    uint64_t total_bytes;
    char error[256];
} VIMGuestExtractedPEList;

/// Strictly read-only (O_RDONLY) extractor of matched priority .exe/.dll binaries and their companion/imported
/// .dll closure from RAW/QCOW2 NTFS disk images into a host staging directory (e.g. for offline Tier-3 LLVM
/// optimization). Offline extraction keeps selected targets and local companions first, then
/// resolves one hop of imports and delay imports (including API sets) for the matching architecture.
/// A Windows DLL reached only through imports is capped at High, even for a Max target.
/// Explicitly selected system DLLs keep their requested tier.
/// Limits are maxTotalBytes (default 512 MiB when 0) and maxSingleFileBytes (default 256 MiB when 0).
/// Returns 0 on success, -1 on invalid args or open/format/IO error (details in outList->error).
int VIMGuestDiskExtractPriorityPEFiles(const char *diskPath,
                                       const char *const *exeNames,
                                       const uint8_t *tiers,
                                       size_t exeCount,
                                       const char *outDir,
                                       uint64_t maxTotalBytes,
                                       uint64_t maxSingleFileBytes,
                                       VIMGuestExtractedPEList *outList);

void VIMGuestFreeExtractedPEList(VIMGuestExtractedPEList *list);

#define VIM_HVPRIO_TIER_HIGH   1U  /* Tier-2 fast promotion */
#define VIM_HVPRIO_TIER_MAX    2U  /* Tier-2 + AOT Pin */
#define VIM_HVPRIO_TIER_LIVE3  3U  /* Live Tier-3 LLVM + AOT Pin */
#define VIM_HVPRIO_TIER_CAP_T1 4U  /* Force own process pages to Tier-1 Base JIT (no System32 propagation) */
#define VIM_HVPRIO_TIER_CAP_T2 5U  /* Cap own process pages at Tier-2 Hot Loops (no System32 propagation) */

/// Strictly read-only (O_RDONLY) per-process executable 4KB page XXH64 hash extractor.
/// Splits hashes cleanly into:
///   - outOwnHashes: sorted unique executable page hashes of exeName + non-system companion DLLs
///   - outSysHashes: sorted unique executable page hashes of imported System32/SysWOW64 DLLs (disjoint from own)
///   - outOwnModules: deduplicated basenames of matched own modules (e.g. "7zFM.exe", "7z.dll")
/// Any output pointer may be NULL when not needed.
/// Returns 0 on success (including when 0 modules matched), -1 on invalid args or open/format/IO error.
int VIMGuestDiskExtractProcessPageHashes(const char *diskPath,
                                         const char *exeName,
                                         uint64_t **outOwnHashes,
                                         size_t *outOwnCount,
                                         uint64_t **outSysHashes,
                                         size_t *outSysCount,
                                         char ***outOwnModules,
                                         size_t *outOwnModuleCount);

void VIMGuestFreeProcessPageHashes(uint64_t *ownHashes,
                                   uint64_t *sysHashes,
                                   char **ownModules,
                                   size_t ownModuleCount);

#ifdef __cplusplus
}
#endif
