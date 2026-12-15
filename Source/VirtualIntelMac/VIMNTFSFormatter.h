#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Formats an MBR partition starting at partStartLBA with length partSectors (512B sectors)
/// inside an open writable raw disk file descriptor as a clean, empty, 4 KiB-cluster NTFS 3.1 volume
/// (matching Windows XP `format /fs:ntfs /q /a:4096` and passing both macOS ntfs.kext & Windows XP chkdsk).
/// Writes ONLY metadata clusters + backup boot sector so the backing sparse RAW / QCOW2 remains tiny (~2-4 MiB).
bool VIMNTFSFormatPartitionInFD(int fd,
                                uint64_t partStartLBA,
                                uint64_t partSectors,
                                const char *volumeLabel, /* e.g. "Windows XP" or NULL */
                                char *errBuf,
                                size_t errBufCap);

#ifdef __cplusplus
}
#endif
