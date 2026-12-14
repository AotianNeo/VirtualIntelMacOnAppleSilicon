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
/// Matches each target in exeNames[0..exeCount-1] (case-insensitive basename, or path suffix if '/' or '\' present),
/// reconstructs every 4096-byte virtual page of executable PE32/PE32+ sections as Windows maps them,
/// computes the exact HVDBT aot_hash_page() XXH64, deduplicates (keeping max tier), and atomically writes
/// an HVPRIO01 sidecar file to outBinPath.
/// Returns 0 on success, -1 on open/format/IO error.
int VIMGuestDiskExtractPriorityPageHashes(const char *diskPath,
                                          const char *const *exeNames,
                                          const uint8_t *tiers,
                                          size_t exeCount,
                                          const char *outBinPath,
                                          size_t *outMatchedExes,
                                          size_t *outHashedPages);

#ifdef __cplusplus
}
#endif
