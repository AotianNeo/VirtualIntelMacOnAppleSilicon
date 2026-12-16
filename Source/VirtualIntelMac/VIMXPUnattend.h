#import <Foundation/Foundation.h>
#import "VIMWin11Unattend.h"
#include <ctype.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static inline uint32_t VIMISOReadLE32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline BOOL VIMISOIdentMatches(const uint8_t *ident, uint8_t identLen, const char *target) {
    if (!ident || !target || !identLen) return NO;
    size_t len = identLen;
    // Strip ISO 9660 version suffix ";1"
    for (size_t i = 0; i < len; i++) {
        if (ident[i] == ';') {
            len = i;
            break;
        }
    }
    // Strip trailing dot on extensionless ISO names
    if (len > 0 && ident[len - 1] == '.') len--;
    size_t tlen = strlen(target);
    if (len != tlen) return NO;
    for (size_t i = 0; i < len; i++) {
        if (toupper((unsigned char)ident[i]) != toupper((unsigned char)target[i])) return NO;
    }
    return YES;
}

static inline BOOL VIMISOFindDirEntry(int fd, uint32_t dirLBA, uint32_t dirLen, const char *target,
                                      BOOL wantDir, uint32_t *outLBA, uint32_t *outLen) {
    if (dirLen == 0 || dirLen > 4U * 1024U * 1024U) return NO;
    uint32_t readLen = (dirLen + 2047U) & ~2047U;
    uint8_t *buf = (uint8_t *)malloc(readLen);
    if (!buf) return NO;
    BOOL found = NO;
    off_t off = (off_t)dirLBA * 2048LL;
    if (pread(fd, buf, readLen, off) == (ssize_t)readLen) {
        uint32_t pos = 0;
        while (pos < dirLen) {
            uint8_t recLen = buf[pos];
            if (recLen == 0) {
                // Pad to next 2048-byte sector boundary
                pos = (pos + 2048U) & ~2047U;
                continue;
            }
            if (recLen < 34 || pos + recLen > dirLen) break;
            uint8_t flags = buf[pos + 25];
            uint8_t idLen = buf[pos + 32];
            if (33U + idLen <= recLen) {
                BOOL isDir = (flags & 0x02U) != 0;
                if (isDir == wantDir && VIMISOIdentMatches(buf + pos + 33, idLen, target)) {
                    if (outLBA) *outLBA = VIMISOReadLE32(buf + pos + 2);
                    if (outLen) *outLen = VIMISOReadLE32(buf + pos + 10);
                    found = YES;
                    break;
                }
            }
            pos += recLen;
        }
    }
    free(buf);
    return found;
}

/// Extracts a file from `/<dirName>/<fileName>` inside an ISO 9660 image without mounting.
/// Returns nil if the path is not found or exceeds `maxBytes`.
NS_INLINE NSData *VIMISOExtractFileData(NSString *isoPath, const char *dirName, const char *fileName, uint32_t maxBytes) {
    if (!isoPath.length || !dirName || !fileName) return nil;
    int fd = open(isoPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nil;
    NSData *result = nil;
    uint8_t sec[2048];
    uint32_t rootLBA = 0, rootLen = 0;
    for (off_t idx = 16; idx < 32; idx++) {
        if (pread(fd, sec, sizeof(sec), idx * 2048LL) != (ssize_t)sizeof(sec)) break;
        if (memcmp(sec + 1, "CD001", 5) != 0) break;
        if (sec[0] == 0x01) { // Primary Volume Descriptor
            rootLBA = VIMISOReadLE32(sec + 156 + 2);
            rootLen = VIMISOReadLE32(sec + 156 + 10);
            break;
        }
        if (sec[0] == 0xFF) break;
    }
    if (rootLBA && rootLen) {
        uint32_t subLBA = 0, subLen = 0;
        if (VIMISOFindDirEntry(fd, rootLBA, rootLen, dirName, YES, &subLBA, &subLen)) {
            uint32_t fLBA = 0, fLen = 0;
            if (VIMISOFindDirEntry(fd, subLBA, subLen, fileName, NO, &fLBA, &fLen)) {
                if (fLen <= maxBytes) {
                    NSMutableData *buf = [NSMutableData dataWithLength:fLen];
                    if (fLen == 0 || pread(fd, buf.mutableBytes, fLen, (off_t)fLBA * 2048LL) == (ssize_t)fLen) {
                        result = buf;
                    }
                }
            }
        }
    }
    close(fd);
    return result;
}

/// Returns YES if `isoPath` contains an NT 5.x (2000/XP/2003) setup tree (`AMD64/TXTSETUP.SIF` or `I386/TXTSETUP.SIF`).
NS_INLINE BOOL VIMISOIsNT5Installer(NSString *isoPath) {
    if (!isoPath.length) return NO;
    int fd = open(isoPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NO;
    BOOL matched = NO;
    uint8_t sec[2048];
    uint32_t rootLBA = 0, rootLen = 0;
    for (off_t idx = 16; idx < 32; idx++) {
        if (pread(fd, sec, sizeof(sec), idx * 2048LL) != (ssize_t)sizeof(sec)) break;
        if (memcmp(sec + 1, "CD001", 5) != 0) break;
        if (sec[0] == 0x01) {
            rootLBA = VIMISOReadLE32(sec + 156 + 2);
            rootLen = VIMISOReadLE32(sec + 156 + 10);
            break;
        }
        if (sec[0] == 0xFF) break;
    }
    if (rootLBA && rootLen) {
        static const char *const kArchDirs[] = { "AMD64", "I386" };
        for (size_t i = 0; i < 2; i++) {
            uint32_t subLBA = 0, subLen = 0;
            if (VIMISOFindDirEntry(fd, rootLBA, rootLen, kArchDirs[i], YES, &subLBA, &subLen)) {
                if (VIMISOFindDirEntry(fd, subLBA, subLen, "TXTSETUP.SIF", NO, NULL, NULL)) {
                    matched = YES;
                    break;
                }
            }
        }
    }
    close(fd);
    return matched;
}

/// Decides whether to automatically stage and attach a virtual FAT12 floppy
/// containing `WINNT.SIF` for a Windows XP / Server 2003 installer ISO.
NS_INLINE BOOL VIMShouldAttachXPUnattendFloppy(NSString *guest, NSDictionary *config,
                                               NSString *opticalPath,
                                               NSDictionary<NSString *, NSString *> *environment) {
    if (![guest isEqual:@"winxp"]) return NO;
    if (!opticalPath.length) return NO;
    if ([environment[@"VIM_XP_UNATTEND"] isEqual:@"0"]) return NO;
    if (config[@"XPAutoUnattend"] && ![config[@"XPAutoUnattend"] boolValue]) return NO;
    if (!VIMISOContainsElToritoBootRecord(opticalPath)) return NO;
    return VIMISOIsNT5Installer(opticalPath);
}

/// Maps the macOS host UTC offset to a Windows XP `TimeZone` index string.
NS_INLINE NSString *VIMXPHostTimeZoneIndex(void) {
    NSInteger hours = (NSTimeZone.localTimeZone.secondsFromGMT) / 3600;
    switch (hours) {
        case -10: return @"002"; // Hawaiian
        case  -9: return @"003"; // Alaskan
        case  -8: return @"004"; // Pacific
        case  -7: return @"010"; // Mountain
        case  -6: return @"020"; // Central
        case  -5: return @"035"; // Eastern
        case  -4: return @"050"; // Atlantic
        case  -3: return @"065"; // E. South America
        case   0: return @"085"; // GMT
        case   1: return @"110"; // W. Europe
        case   2: return @"130"; // GTB / E. Europe
        case   3: return @"145"; // Russian
        case   4: return @"165"; // Arabian
        case   5: return @"185"; // West Asia
        case   7: return @"205"; // SE Asia
        case   8: return @"210"; // China Standard Time
        case   9: return @"235"; // Tokyo
        case  10: return @"255"; // AUS Eastern
        case  12: return @"290"; // New Zealand
        default:  return @"085"; // GMT fallback
    }
}

/// Builds a merged CRLF ASCII `WINNT.SIF` payload for `isoPath`.
/// If the ISO already contains `AMD64/WINNT.SIF` or `I386/WINNT.SIF` (e.g. Integral Edition
/// with a pre-populated ProductKey and RegionalSettings), all existing sections/keys are
/// preserved while injecting unattended defaults that skip EULA/partition/wizard prompts
/// and preserve the pre-formatted 1 MiB-aligned NTFS partition (`FileSystem=LeaveAlone`).
NS_INLINE NSData *VIMXPBuildWinntSifDataForISO(NSString *isoPath, BOOL *outMergedFromISO) {
    NSData *existing = VIMISOExtractFileData(isoPath, "AMD64", "WINNT.SIF", 128U * 1024U);
    if (!existing) existing = VIMISOExtractFileData(isoPath, "I386", "WINNT.SIF", 128U * 1024U);
    if (outMergedFromISO) *outMergedFromISO = (existing != nil);

    // Ordered section table: @[ sectionName, NSMutableArray<@[key, val]> ]
    NSMutableArray<NSString *> *secOrder = [NSMutableArray array];
    NSMutableDictionary<NSString *, NSString *> *secCanonical = [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSMutableArray<NSMutableArray<NSString *> *> *> *secEntries = [NSMutableDictionary dictionary];

    void (^setKey)(NSString *, NSString *, NSString *, BOOL) = ^(NSString *sec, NSString *key, NSString *val, BOOL overwrite) {
        NSString *secLow = sec.lowercaseString;
        NSString *canon = secCanonical[secLow];
        if (!canon) {
            canon = sec;
            secCanonical[secLow] = canon;
            [secOrder addObject:canon];
            secEntries[secLow] = [NSMutableArray array];
        }
        NSMutableArray<NSMutableArray<NSString *> *> *rows = secEntries[secLow];
        for (NSMutableArray<NSString *> *row in rows) {
            if ([row[0] caseInsensitiveCompare:key] == NSOrderedSame) {
                if (overwrite) row[1] = val;
                return;
            }
        }
        [rows addObject:[NSMutableArray arrayWithObjects:key, val, nil]];
    };

    if (existing.length) {
        NSString *raw = [[NSString alloc] initWithData:existing encoding:NSWindowsCP1252StringEncoding];
        if (!raw) raw = [[NSString alloc] initWithData:existing encoding:NSISOLatin1StringEncoding];
        NSString *curSec = nil;
        for (NSString *line in [raw componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
            NSString *tr = [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if (!tr.length || [tr hasPrefix:@";"]) continue;
            if ([tr hasPrefix:@"["] && [tr hasSuffix:@"]"] && tr.length > 2) {
                curSec = [[tr substringWithRange:NSMakeRange(1, tr.length - 2)]
                          stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
                if (curSec.length) {
                    NSString *low = curSec.lowercaseString;
                    if (!secCanonical[low]) {
                        secCanonical[low] = curSec;
                        [secOrder addObject:curSec];
                        secEntries[low] = [NSMutableArray array];
                    }
                }
                continue;
            }
            if (!curSec.length) continue;
            NSRange eq = [tr rangeOfString:@"="];
            if (eq.location == NSNotFound || eq.location == 0) continue;
            NSString *k = [[tr substringToIndex:eq.location] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            NSString *v = [[tr substringFromIndex:eq.location + 1] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if (k.length) setKey(curSec, k, v, YES);
        }
    }

    // Core unattended settings (overwrite=YES only where needed for seamless BIOS CD + 1 MiB NTFS alignment)
    setKey(@"Data", @"AutoPartition", @"1", YES);
    setKey(@"Data", @"MsDosInitiated", @"\"0\"", YES);
    setKey(@"Data", @"UnattendedInstall", @"\"Yes\"", YES);

    setKey(@"Unattended", @"UnattendMode", @"DefaultHide", NO);
    setKey(@"Unattended", @"OemSkipEula", @"Yes", YES);
    setKey(@"Unattended", @"OemPreinstall", @"No", NO);
    setKey(@"Unattended", @"TargetPath", @"\\WINDOWS", NO);
    setKey(@"Unattended", @"FileSystem", @"LeaveAlone", YES);
    setKey(@"Unattended", @"Repartition", @"No", YES);
    setKey(@"Unattended", @"UnattendSwitch", @"\"Yes\"", YES);
    setKey(@"Unattended", @"WaitForReboot", @"\"No\"", YES);
    setKey(@"Unattended", @"DriverSigningPolicy", @"Ignore", NO);

    setKey(@"GuiUnattended", @"AdminPassword", @"*", NO);
    setKey(@"GuiUnattended", @"EncryptedAdminPassword", @"NO", NO);
    setKey(@"GuiUnattended", @"OEMSkipRegional", @"1", YES);
    setKey(@"GuiUnattended", @"OEMSkipWelcome", @"1", YES);
    setKey(@"GuiUnattended", @"TimeZone", VIMXPHostTimeZoneIndex(), NO);

    setKey(@"UserData", @"FullName", @"\"User\"", NO);
    setKey(@"UserData", @"OrgName", @"\"ChimeraVM\"", NO);
    setKey(@"UserData", @"ComputerName", @"*", NO);

    setKey(@"Networking", @"InstallDefaultComponents", @"Yes", NO);
    setKey(@"Identification", @"JoinWorkgroup", @"WORKGROUP", NO);

    NSMutableString *out = [NSMutableString stringWithString:@"; ChimeraVM automatic WINNT.SIF answer file\r\n"];
    for (NSString *sec in secOrder) {
        NSArray<NSMutableArray<NSString *> *> *rows = secEntries[sec.lowercaseString];
        if (!rows.count) continue;
        [out appendFormat:@"\r\n[%@]\r\n", sec];
        for (NSArray<NSString *> *row in rows) {
            [out appendFormat:@"    %@=%@\r\n", row[0], row[1]];
        }
    }
    NSData *data = [out dataUsingEncoding:NSWindowsCP1252StringEncoding allowLossyConversion:YES];
    return data ?: [out dataUsingEncoding:NSASCIIStringEncoding allowLossyConversion:YES];
}

static inline void VIMFAT12SetEntry(uint8_t *fat, uint16_t cluster, uint16_t value) {
    size_t off = ((size_t)cluster * 3U) / 2U;
    if (cluster & 1U) {
        fat[off]     = (uint8_t)((fat[off] & 0x0FU) | ((value & 0x0FU) << 4));
        fat[off + 1] = (uint8_t)((value >> 4) & 0xFFU);
    } else {
        fat[off]     = (uint8_t)(value & 0xFFU);
        fat[off + 1] = (uint8_t)((fat[off + 1] & 0xF0U) | ((value >> 8) & 0x0FU));
    }
}

/// Builds a 1.44 MiB (2880 x 512 bytes) FAT12 virtual floppy image containing `/WINNT.SIF`.
/// Includes an `INT 18h` fallback stub in the boot sector so BIOS never hangs if floppy boot is attempted.
NS_INLINE NSData *VIMBuildSingleFileFAT12FloppyData(NSData *fileData) {
    const uint32_t kSector = 512U;
    const uint32_t kTotalSectors = 2880U;
    const uint32_t kFatSectors = 9U;
    const uint32_t kRootSector = 1U + 2U * kFatSectors; // 19
    const uint32_t kDataSector = kRootSector + 14U;     // 33
    const uint32_t kMaxPayload = (kTotalSectors - kDataSector) * kSector;

    uint32_t payloadLen = (uint32_t)MIN((NSUInteger)fileData.length, (NSUInteger)kMaxPayload);
    NSMutableData *floppy = [NSMutableData dataWithLength:(NSUInteger)kTotalSectors * kSector];
    uint8_t *base = (uint8_t *)floppy.mutableBytes;

    // 1. FAT12 BPB (Sector 0)
    base[0] = 0xEB; base[1] = 0x3C; base[2] = 0x90; // jmp short 0x3E; nop
    memcpy(base + 3, "MSDOS5.0", 8);
    VIMISOStoreLE16(base + 11, (uint16_t)kSector);
    base[13] = 1;                                    // sectors per cluster
    VIMISOStoreLE16(base + 14, 1);                   // reserved sectors
    base[16] = 2;                                    // FAT count
    VIMISOStoreLE16(base + 17, 224);                 // root dir entries
    VIMISOStoreLE16(base + 19, (uint16_t)kTotalSectors);
    base[21] = 0xF0;                                 // 1.44 MB floppy media descriptor
    VIMISOStoreLE16(base + 22, (uint16_t)kFatSectors);
    VIMISOStoreLE16(base + 24, 18);                  // sectors per track
    VIMISOStoreLE16(base + 26, 2);                   // heads
    VIMISOStoreLE32(base + 28, 0);                   // hidden sectors
    VIMISOStoreLE32(base + 32, 0);                   // large total sectors
    base[36] = 0x00;                                 // drive number
    base[37] = 0x00;
    base[38] = 0x29;                                 // extended boot signature
    VIMISOStoreLE32(base + 39, 0x20261217U);         // volume serial
    memcpy(base + 43, "XPUNATTEND ", 11);
    memcpy(base + 54, "FAT12   ", 8);
    // Safe BIOS fallback stub at 0x3E: int 18h; hlt; jmp -3
    base[0x3E] = 0xCD; base[0x3F] = 0x18; base[0x40] = 0xF4; base[0x41] = 0xEB; base[0x42] = 0xFD;
    base[510] = 0x55;
    base[511] = 0xAA;

    // 2. FAT1 & FAT2 (Sectors 1..18)
    uint8_t *fat1 = base + 1U * kSector;
    fat1[0] = 0xF0; fat1[1] = 0xFF; fat1[2] = 0xFF;
    uint32_t nClusters = payloadLen ? ((payloadLen + kSector - 1U) / kSector) : 0U;
    for (uint32_t i = 0; i < nClusters; i++) {
        uint16_t cur = (uint16_t)(2U + i);
        uint16_t nxt = (i + 1U < nClusters) ? (uint16_t)(cur + 1U) : 0x0FFFU;
        VIMFAT12SetEntry(fat1, cur, nxt);
    }
    memcpy(base + (1U + kFatSectors) * kSector, fat1, kFatSectors * kSector);

    // 3. Root Directory (Sectors 19..32)
    uint8_t *root = base + kRootSector * kSector;
    memcpy(root, "XPUNATTEND ", 11);
    root[11] = 0x08; // Volume Label attribute

    uint8_t *ent = root + 32;
    memcpy(ent, "WINNT   SIF", 11);
    ent[11] = 0x20;  // Archive attribute
    // Stamp 2026-01-01 00:00:00 (FAT date: year-1980=46 << 9 | 1 << 5 | 1 = 0x5C21)
    VIMISOStoreLE16(ent + 16, 0x5C21);
    VIMISOStoreLE16(ent + 18, 0x5C21);
    VIMISOStoreLE16(ent + 24, 0x5C21);
    VIMISOStoreLE16(ent + 26, nClusters ? 2 : 0);
    VIMISOStoreLE32(ent + 28, payloadLen);

    // 4. Payload (Sector 33+)
    if (payloadLen) memcpy(base + kDataSector * kSector, fileData.bytes, payloadLen);
    return floppy;
}

/// Writes the Windows XP `WINNT.SIF` virtual floppy atomically to `path`.
NS_INLINE BOOL VIMWriteXPUnattendFloppy(NSString *path, NSString *opticalPath, BOOL *outMergedFromISO, NSError **error) {
    NSData *sifData = VIMXPBuildWinntSifDataForISO(opticalPath, outMergedFromISO);
    NSData *floppyData = VIMBuildSingleFileFAT12FloppyData(sifData);
    return [floppyData writeToFile:path options:NSDataWritingAtomic error:error];
}
