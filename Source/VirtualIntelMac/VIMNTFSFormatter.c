#if !defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "VIMNTFSFormatter.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NTFS_SECTOR_SIZE            512U
#define NTFS_SECTORS_PER_CLUSTER    8U
#define NTFS_CLUSTER_SIZE           (NTFS_SECTOR_SIZE * NTFS_SECTORS_PER_CLUSTER) /* 4096 */
#define NTFS_MFT_RECORD_SIZE        1024U
#define NTFS_INDEX_BLOCK_SIZE       4096U
#define NTFS_MFT_INITIAL_RECORDS    64U
#define NTFS_MFT_INITIAL_CLUSTERS   ((NTFS_MFT_INITIAL_RECORDS * NTFS_MFT_RECORD_SIZE) / NTFS_CLUSTER_SIZE) /* 16 */
#define NTFS_LOGFILE_CLUSTERS       512U /* 2 MiB */
#define NTFS_SDS_MIRROR_OFFSET      0x40000U /* 256 KiB */
#define NTFS_SDS_CLUSTERS           ((NTFS_SDS_MIRROR_OFFSET / NTFS_CLUSTER_SIZE) + 1U) /* 65 */
#define NTFS_UPCASE_BYTES           (65536U * 2U)
#define NTFS_UPCASE_CLUSTERS        (NTFS_UPCASE_BYTES / NTFS_CLUSTER_SIZE) /* 32 */
#define NTFS_BOOT_CLUSTERS          2U /* 8192 bytes = 16 sectors */
#define NTFS_ATTRDEF_ENTRY_SIZE     160U
#define NTFS_ATTRDEF_ENTRIES        16U /* 15 active + 1 zero terminator */
#define NTFS_ATTRDEF_BYTES          (NTFS_ATTRDEF_ENTRY_SIZE * NTFS_ATTRDEF_ENTRIES) /* 2560 */
#define NTFS_MIN_PART_SECTORS       32768ULL /* 16 MiB minimum NTFS volume */
#define NTFS_MAX_LABEL_UTF16        32U
#define NTFS_IO_CHUNK_BYTES         65536U

/* Attribute type codes */
#define AT_STANDARD_INFORMATION     0x00000010U
#define AT_ATTRIBUTE_LIST           0x00000020U
#define AT_FILE_NAME                0x00000030U
#define AT_OBJECT_ID                0x00000040U
#define AT_SECURITY_DESCRIPTOR      0x00000050U
#define AT_VOLUME_NAME              0x00000060U
#define AT_VOLUME_INFORMATION       0x00000070U
#define AT_DATA                     0x00000080U
#define AT_INDEX_ROOT               0x00000090U
#define AT_INDEX_ALLOCATION         0x000000A0U
#define AT_BITMAP                   0x000000B0U
#define AT_REPARSE_POINT            0x000000C0U
#define AT_EA_INFORMATION           0x000000D0U
#define AT_EA                       0x000000E0U
#define AT_LOGGED_UTILITY_STREAM    0x00000100U
#define AT_END                      0xFFFFFFFFU

/* MFT record flags */
#define MFT_REC_IN_USE              0x0001U
#define MFT_REC_IS_DIRECTORY        0x0002U
#define MFT_REC_IS_4                0x0004U
#define MFT_REC_IS_VIEW_INDEX       0x0008U

/* File attribute flags */
#define FILE_ATTR_HIDDEN            0x00000002U
#define FILE_ATTR_SYSTEM            0x00000004U
#define FILE_ATTR_ARCHIVE           0x00000020U
#define FILE_ATTR_DUP_FN_INDEX      0x10000000U
#define FILE_ATTR_DUP_VIEW_INDEX    0x20000000U

/* Collation rules */
#define COLLATION_BINARY            0x00000000U
#define COLLATION_FILE_NAME         0x00000001U
#define COLLATION_NTOFS_ULONG       0x00000010U
#define COLLATION_NTOFS_SID         0x00000011U
#define COLLATION_NTOFS_SEC_HASH    0x00000012U
#define COLLATION_NTOFS_ULONGS      0x00000013U

/* Index header / entry flags */
#define INDEX_HEADER_SMALL          0x00U
#define INDEX_HEADER_LARGE          0x01U
#define INDEX_ENTRY_NODE            0x00000001U
#define INDEX_ENTRY_END             0x00000002U

/* File name namespace */
#define FILE_NAME_WIN32_AND_DOS     3U

/* Security IDs in $Secure */
#define SEC_ID_SYS_RO               0x00000100U
#define SEC_ID_SYS_RW               0x00000101U
#define SEC_ID_ROOT_DIR             0x00000102U

/* Quota constants */
#define QUOTA_DEFAULTS_ID           0x00000001U
#define QUOTA_FIRST_USER_ID         0x00000100U
#define QUOTA_FLAG_DEFAULT_LIMITS   0x00000001U
#define QUOTA_FLAG_OUT_OF_DATE      0x00000200U

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 3, 4)))
#endif
static void set_err(char *errBuf, size_t errBufCap, const char *fmt, ...) {
    if (!errBuf || errBufCap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(errBuf, errBufCap, fmt, ap);
    va_end(ap);
}

static inline void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint32_t align8_u32(uint32_t v) {
    return (v + 7U) & ~7U;
}

static inline uint64_t align8_u64(uint64_t v) {
    return (v + 7ULL) & ~7ULL;
}

static inline uint64_t make_mft_ref(uint32_t rec_num, uint16_t seq) {
    return ((uint64_t)seq << 48) | (uint64_t)rec_num;
}

static bool pwrite_full(int fd, const void *buf, size_t len, uint64_t off, char *errBuf, size_t errBufCap) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, src + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            set_err(errBuf, errBufCap, "pwrite failed at offset %llu: %s",
                    (unsigned long long)(off + done), strerror(errno));
            return false;
        }
        if (n == 0) {
            set_err(errBuf, errBufCap, "pwrite returned 0 at offset %llu",
                    (unsigned long long)(off + done));
            return false;
        }
        done += (size_t)n;
    }
    return true;
}

static bool pread_full_zero(int fd, uint8_t *buf, size_t len, uint64_t off, char *errBuf, size_t errBufCap) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, buf + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            set_err(errBuf, errBufCap, "pread failed at offset %llu: %s",
                    (unsigned long long)(off + done), strerror(errno));
            return false;
        }
        if (n == 0) {
            memset(buf + done, 0, len - done);
            return true;
        }
        done += (size_t)n;
    }
    return true;
}

static bool is_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return false;
    }
    return true;
}

/* Zeroes [off, off + len) only where existing bytes are non-zero, preserving sparse holes. */
static bool zero_range_if_needed(int fd, uint64_t off, uint64_t len,
                                 uint8_t *scratch, size_t scratchCap,
                                 char *errBuf, size_t errBufCap) {
    uint64_t pos = 0;
    while (pos < len) {
        size_t chunk = (len - pos > scratchCap) ? scratchCap : (size_t)(len - pos);
        if (!pread_full_zero(fd, scratch, chunk, off + pos, errBuf, errBufCap)) return false;
        if (!is_all_zero(scratch, chunk)) {
            memset(scratch, 0, chunk);
            if (!pwrite_full(fd, scratch, chunk, off + pos, errBuf, errBufCap)) return false;
        }
        pos += chunk;
    }
    return true;
}

static uint64_t current_ntfs_filetime(void) {
    time_t now = time(NULL);
    if (now < 0) now = 1767225600; /* 2026-01-01T00:00:00Z fallback */
    return ((uint64_t)now + 11644473600ULL) * 10000000ULL;
}

static uint64_t generate_volume_serial(void) {
    uint64_t serial = 0;
    int rfd = open("/dev/urandom", O_RDONLY);
    if (rfd >= 0) {
        size_t got = 0;
        uint8_t *dst = (uint8_t *)&serial;
        while (got < sizeof(serial)) {
            ssize_t n = read(rfd, dst + got, sizeof(serial) - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            got += (size_t)n;
        }
        close(rfd);
    }
    if (serial == 0) {
        uint64_t mix = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^ 0x56494D4E54465331ULL;
        mix ^= mix >> 33;
        mix *= 0xFF51AFD7ED558CCDULL;
        mix ^= mix >> 33;
        mix *= 0xC4CEB9FE1A85EC53ULL;
        mix ^= mix >> 33;
        serial = mix ? mix : 0x56494D014E544653ULL;
    }
    return serial;
}

static size_t ascii_to_utf16le(const char *s, uint8_t *dst, size_t max_units) {
    size_t n = 0;
    while (s && s[n] != '\0' && n < max_units) {
        wr_le16(dst + n * 2, (uint16_t)(unsigned char)s[n]);
        n++;
    }
    return n;
}

static size_t utf8_to_utf16le(const char *s, uint8_t *dst, size_t max_units) {
    if (!s || max_units == 0) return 0;
    const uint8_t *p = (const uint8_t *)s;
    size_t out = 0;
    while (*p && out < max_units) {
        uint32_t cp = 0;
        uint8_t c = *p++;
        if (c < 0x80U) {
            cp = c;
        } else if ((c & 0xE0U) == 0xC0U && (p[0] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(c & 0x1FU) << 6) | (uint32_t)(p[0] & 0x3FU);
            p += 1;
            if (cp < 0x80U) cp = '?';
        } else if ((c & 0xF0U) == 0xE0U && (p[0] & 0xC0U) == 0x80U && (p[1] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(c & 0x0FU) << 12) | ((uint32_t)(p[0] & 0x3FU) << 6) | (uint32_t)(p[1] & 0x3FU);
            p += 2;
            if (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU)) cp = '?';
        } else if ((c & 0xF8U) == 0xF0U && (p[0] & 0xC0U) == 0x80U &&
                   (p[1] & 0xC0U) == 0x80U && (p[2] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(c & 0x07U) << 18) | ((uint32_t)(p[0] & 0x3FU) << 12) |
                 ((uint32_t)(p[1] & 0x3FU) << 6) | (uint32_t)(p[2] & 0x3FU);
            p += 3;
            if (cp < 0x10000U || cp > 0x10FFFFU) cp = '?';
        } else {
            cp = '?';
        }
        if (cp <= 0xFFFFU) {
            wr_le16(dst + out * 2, (uint16_t)cp);
            out += 1;
        } else if (out + 2 <= max_units) {
            cp -= 0x10000U;
            wr_le16(dst + out * 2, (uint16_t)(0xD800U + (cp >> 10)));
            wr_le16(dst + (out + 1) * 2, (uint16_t)(0xDC00U + (cp & 0x3FFU)));
            out += 2;
        } else {
            break;
        }
    }
    return out;
}

/* Encodes a single NTFS mapping pair runlist (plus 0x00 terminator).
 * Both length and LCN delta are decoded as signed integers by Windows ntfs.sys, so
 * positive lengths whose MSB byte has bit 7 set get a trailing 0x00 sign byte, and
 * non-sparse LCN == 0 always uses off_bytes == 1 (never 0, which denotes a sparse run). */
static size_t encode_single_run(uint8_t *dst, size_t cap,
                                uint64_t len_clusters,
                                bool is_sparse,
                                int64_t lcn_delta) {
    if (len_clusters == 0 || cap < 3) return 0;

    uint8_t len_bytes = 0;
    uint8_t lbuf[9];
    uint64_t tmp = len_clusters;
    while (tmp > 0 && len_bytes < 8) {
        lbuf[len_bytes++] = (uint8_t)(tmp & 0xFFU);
        tmp >>= 8;
    }
    if (len_bytes == 0 || (lbuf[len_bytes - 1] & 0x80U) != 0) {
        if (len_bytes >= 8) return 0;
        lbuf[len_bytes++] = 0x00U;
    }

    uint8_t off_bytes = 0;
    uint8_t obuf[8];
    if (!is_sparse) {
        uint64_t uval = (uint64_t)lcn_delta;
        for (uint8_t n = 1; n <= 8; n++) {
            obuf[n - 1] = (uint8_t)((uval >> ((n - 1U) * 8U)) & 0xFFU);
            int64_t sext = 0;
            if (n == 8) {
                sext = lcn_delta;
            } else {
                uint64_t mask = (1ULL << (n * 8U)) - 1ULL;
                uint64_t low = uval & mask;
                if (low & (1ULL << (n * 8U - 1U))) {
                    low |= ~mask;
                }
                sext = (int64_t)low;
            }
            if (sext == lcn_delta) {
                off_bytes = n;
                break;
            }
        }
    }

    size_t needed = 1U + (size_t)len_bytes + (size_t)off_bytes + 1U;
    if (needed > cap) return 0;

    size_t pos = 0;
    dst[pos++] = (uint8_t)((off_bytes << 4) | len_bytes);
    memcpy(dst + pos, lbuf, len_bytes);
    pos += len_bytes;
    if (off_bytes > 0) {
        memcpy(dst + pos, obuf, off_bytes);
        pos += off_bytes;
    }
    dst[pos++] = 0x00U;
    return pos;
}

/* Applies NTFS Update Sequence Array (USA) fixups to a FILE record or INDX block. */
static void apply_usa_fixup(uint8_t *buf, uint32_t buf_size, uint16_t usa_ofs, uint16_t usa_count, uint16_t usn) {
    wr_le16(buf + usa_ofs, usn);
    for (uint16_t i = 1; i < usa_count; i++) {
        uint32_t end_off = (uint32_t)i * NTFS_SECTOR_SIZE;
        if (end_off > buf_size) break;
        buf[usa_ofs + i * 2U] = buf[end_off - 2U];
        buf[usa_ofs + i * 2U + 1U] = buf[end_off - 1U];
        wr_le16(buf + end_off - 2U, usn);
    }
}

/* NTFS Security Descriptor hash: rotate-left-3 + LE32 word accumulation. */
static uint32_t ntfs_sd_hash(const uint8_t *sd, size_t len) {
    uint32_t h = 0;
    for (size_t i = 0; i + 4 <= len; i += 4) {
        h = ((h << 3) | (h >> 29)) + rd_le32(sd + i);
    }
    return h;
}

/* Exact Windows XP NTFS 3.1 $AttrDef table (2560 bytes, 15 active + 1 empty terminator). */
typedef struct {
    const char *name;
    uint32_t type;
    uint32_t display_rule;
    uint32_t collation_rule;
    uint32_t flags;
    uint64_t min_size;
    uint64_t max_size;
} AttrDefSpec;

static void build_attrdef(uint8_t out[NTFS_CLUSTER_SIZE]) {
    static const AttrDefSpec kSpecs[15] = {
        {"$STANDARD_INFORMATION",  AT_STANDARD_INFORMATION,  0U, COLLATION_BINARY, 0x40U, 48ULL,  0x48ULL},
        {"$ATTRIBUTE_LIST",        AT_ATTRIBUTE_LIST,        0U, COLLATION_BINARY, 0x80U,  0ULL,  UINT64_MAX},
        {"$FILE_NAME",             AT_FILE_NAME,             0U, COLLATION_BINARY, 0x42U, 68ULL,  0x242ULL},
        {"$OBJECT_ID",             AT_OBJECT_ID,             0U, COLLATION_BINARY, 0x40U,  0ULL,  0x100ULL},
        {"$SECURITY_DESCRIPTOR",   AT_SECURITY_DESCRIPTOR,   0U, COLLATION_BINARY, 0x80U,  0ULL,  UINT64_MAX},
        {"$VOLUME_NAME",           AT_VOLUME_NAME,           0U, COLLATION_BINARY, 0x40U,  2ULL,  0x100ULL},
        {"$VOLUME_INFORMATION",    AT_VOLUME_INFORMATION,    0U, COLLATION_BINARY, 0x40U, 12ULL,  0x0CULL},
        {"$DATA",                  AT_DATA,                  0U, COLLATION_BINARY, 0x00U,  0ULL,  UINT64_MAX},
        {"$INDEX_ROOT",            AT_INDEX_ROOT,            0U, COLLATION_BINARY, 0x40U,  0ULL,  UINT64_MAX},
        {"$INDEX_ALLOCATION",      AT_INDEX_ALLOCATION,      0U, COLLATION_BINARY, 0x80U,  0ULL,  UINT64_MAX},
        {"$BITMAP",                AT_BITMAP,                0U, COLLATION_BINARY, 0x80U,  0ULL,  UINT64_MAX},
        {"$REPARSE_POINT",         AT_REPARSE_POINT,         0U, COLLATION_BINARY, 0x80U,  0ULL,  0x4000ULL},
        {"$EA_INFORMATION",        AT_EA_INFORMATION,        0U, COLLATION_BINARY, 0x40U,  8ULL,  0x08ULL},
        {"$EA",                    AT_EA,                    0U, COLLATION_BINARY, 0x00U,  0ULL,  0x10000ULL},
        {"$LOGGED_UTILITY_STREAM", AT_LOGGED_UTILITY_STREAM, 0U, COLLATION_BINARY, 0x80U,  0ULL,  0x10000ULL},
    };
    memset(out, 0, NTFS_CLUSTER_SIZE);
    for (size_t i = 0; i < 15; i++) {
        uint8_t *e = out + i * NTFS_ATTRDEF_ENTRY_SIZE;
        ascii_to_utf16le(kSpecs[i].name, e, 64);
        wr_le32(e + 128, kSpecs[i].type);
        wr_le32(e + 132, kSpecs[i].display_rule);
        wr_le32(e + 136, kSpecs[i].collation_rule);
        wr_le32(e + 140, kSpecs[i].flags);
        wr_le64(e + 144, kSpecs[i].min_size);
        wr_le64(e + 152, kSpecs[i].max_size);
    }
    /* Entry 15 remains all-zero terminator. */
}

/* Compact run table reproducing Windows XP's exact 128 KiB NTFS 3.1 $UpCase table
 * (SHA-256: 19442bdd7623101de9e217a943b103283406ff96d332f6e7ca4e1fe06e111a53). */
typedef struct {
    uint16_t start;
    uint8_t count;
    uint8_t step;
    int16_t delta;
} UpCaseRun;

static void build_upcase(uint8_t *out) {
    static const UpCaseRun kRuns[88] = {
        {0x0061U,  26U, 1U,    -32},
        {0x00E0U,  23U, 1U,    -32},
        {0x00F8U,   7U, 1U,    -32},
        {0x00FFU,   1U, 1U,    121},
        {0x0101U,  24U, 2U,     -1},
        {0x0133U,   3U, 2U,     -1},
        {0x013AU,   8U, 2U,     -1},
        {0x014BU,  23U, 2U,     -1},
        {0x017AU,   3U, 2U,     -1},
        {0x0183U,   2U, 2U,     -1},
        {0x0188U,   1U, 1U,     -1},
        {0x018CU,   1U, 1U,     -1},
        {0x0192U,   1U, 1U,     -1},
        {0x0199U,   1U, 1U,     -1},
        {0x01A1U,   3U, 2U,     -1},
        {0x01A8U,   1U, 1U,     -1},
        {0x01ADU,   1U, 1U,     -1},
        {0x01B0U,   1U, 1U,     -1},
        {0x01B4U,   2U, 2U,     -1},
        {0x01B9U,   1U, 1U,     -1},
        {0x01BDU,   1U, 1U,     -1},
        {0x01C6U,   1U, 1U,     -2},
        {0x01C9U,   1U, 1U,     -2},
        {0x01CCU,   1U, 1U,     -2},
        {0x01CEU,   8U, 2U,     -1},
        {0x01DDU,   1U, 1U,    -79},
        {0x01DFU,   9U, 2U,     -1},
        {0x01F3U,   1U, 1U,     -2},
        {0x01F5U,   1U, 1U,     -1},
        {0x01FBU,  15U, 2U,     -1},
        {0x0253U,   1U, 1U,   -210},
        {0x0254U,   1U, 1U,   -206},
        {0x0256U,   2U, 1U,   -205},
        {0x0259U,   1U, 1U,   -202},
        {0x025BU,   1U, 1U,   -203},
        {0x0260U,   1U, 1U,   -205},
        {0x0263U,   1U, 1U,   -207},
        {0x0268U,   1U, 1U,   -209},
        {0x0269U,   1U, 1U,   -211},
        {0x026FU,   1U, 1U,   -211},
        {0x0272U,   1U, 1U,   -213},
        {0x0275U,   1U, 1U,   -214},
        {0x0283U,   1U, 1U,   -218},
        {0x0288U,   1U, 1U,   -218},
        {0x028AU,   2U, 1U,   -217},
        {0x0292U,   1U, 1U,   -219},
        {0x03ACU,   1U, 1U,    -38},
        {0x03ADU,   3U, 1U,    -37},
        {0x03B1U,  17U, 1U,    -32},
        {0x03C2U,   1U, 1U,    -31},
        {0x03C3U,   9U, 1U,    -32},
        {0x03CCU,   1U, 1U,    -64},
        {0x03CDU,   2U, 1U,    -63},
        {0x03E3U,   7U, 2U,     -1},
        {0x0430U,  32U, 1U,    -32},
        {0x0451U,  12U, 1U,    -80},
        {0x045EU,   2U, 1U,    -80},
        {0x0461U,  17U, 2U,     -1},
        {0x0491U,  24U, 2U,     -1},
        {0x04C2U,   2U, 2U,     -1},
        {0x04C8U,   1U, 1U,     -1},
        {0x04CCU,   1U, 1U,     -1},
        {0x04D1U,  14U, 2U,     -1},
        {0x04EFU,   4U, 2U,     -1},
        {0x04F9U,   1U, 1U,     -1},
        {0x0561U,  38U, 1U,    -48},
        {0x1E01U,  75U, 2U,     -1},
        {0x1EA1U,  45U, 2U,     -1},
        {0x1F00U,   8U, 1U,      8},
        {0x1F10U,   6U, 1U,      8},
        {0x1F20U,   8U, 1U,      8},
        {0x1F30U,   8U, 1U,      8},
        {0x1F40U,   6U, 1U,      8},
        {0x1F51U,   4U, 2U,      8},
        {0x1F60U,   8U, 1U,      8},
        {0x1F70U,   2U, 1U,     74},
        {0x1F72U,   4U, 1U,     86},
        {0x1F76U,   2U, 1U,    100},
        {0x1F78U,   2U, 1U,    128},
        {0x1F7AU,   2U, 1U,    112},
        {0x1F7CU,   2U, 1U,    126},
        {0x1FB0U,   2U, 1U,      8},
        {0x1FD0U,   2U, 1U,      8},
        {0x1FE0U,   2U, 1U,      8},
        {0x1FE5U,   1U, 1U,      7},
        {0x2170U,  16U, 1U,    -16},
        {0x24D0U,  26U, 1U,    -26},
        {0xFF41U,  26U, 1U,    -32},
    };
    for (uint32_t cp = 0; cp < 65536U; cp++) {
        wr_le16(out + cp * 2U, (uint16_t)cp);
    }
    for (size_t i = 0; i < sizeof(kRuns) / sizeof(kRuns[0]); i++) {
        uint32_t cp = kRuns[i].start;
        for (uint8_t n = 0; n < kRuns[i].count; n++) {
            uint16_t mapped = (uint16_t)((int32_t)cp + (int32_t)kRuns[i].delta);
            wr_le16(out + cp * 2U, mapped);
            cp += kRuns[i].step;
        }
    }
}

/* Builtin Windows SIDs */
static const uint8_t kSidAdministrators[16] = {
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
    0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00
}; /* S-1-5-32-544 */

/* Self-relative Security Descriptors for $Secure:$SDS:
 * - 0x100: System metadata read-only (SYSTEM + Admins: 0x00120089), 104 bytes
 * - 0x101: System metadata read/write (SYSTEM + Admins: 0x0012019F), 104 bytes
 * - 0x102: Root directory (Admins + SYSTEM + Everyone: Full Control OI|CI), 124 bytes */
static const uint8_t kSecDescSysRO[104] = {
    0x01, 0x00, 0x04, 0x80, 0x48, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x34, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x14, 0x00, 0x89, 0x00, 0x12, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x18, 0x00, 0x89, 0x00, 0x12, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00
};

static const uint8_t kSecDescSysRW[104] = {
    0x01, 0x00, 0x04, 0x80, 0x48, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x34, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x14, 0x00, 0x9F, 0x01, 0x12, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x18, 0x00, 0x9F, 0x01, 0x12, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00
};

static const uint8_t kSecDescRootDir[124] = {
    /* Header: Rev=1, Control=SE_SELF_RELATIVE|SE_DACL_PRESENT, Owner=0x5C, Group=0x6C, Sacl=0, Dacl=0x14 */
    0x01, 0x00, 0x04, 0x80, 0x5C, 0x00, 0x00, 0x00, 0x6C, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
    /* DACL: Rev=2, Size=0x48 (72), AceCount=3 */
    0x02, 0x00, 0x48, 0x00, 0x03, 0x00, 0x00, 0x00,
    /* ACE 0: BUILTIN\Administrators FILE_ALL_ACCESS (0x001F01FF), OI|CI (0x03) */
    0x00, 0x03, 0x18, 0x00, 0xFF, 0x01, 0x1F, 0x00,
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    /* ACE 1: NT AUTHORITY\SYSTEM FILE_ALL_ACCESS (0x001F01FF), OI|CI (0x03) */
    0x00, 0x03, 0x14, 0x00, 0xFF, 0x01, 0x1F, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
    /* ACE 2: Everyone (S-1-1-0) FILE_ALL_ACCESS (0x001F01FF), OI|CI (0x03) */
    0x00, 0x03, 0x14, 0x00, 0xFF, 0x01, 0x1F, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    /* Owner SID: BUILTIN\Administrators */
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    /* Group SID: BUILTIN\Administrators */
    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00
};

typedef struct {
    uint32_t hash;
    uint32_t security_id;
    uint64_t sds_offset;
    uint32_t sds_length; /* 20 + sd_len */
} SdsIndexInfo;

typedef struct {
    uint8_t *buf; /* points to 1024-byte MFT record slot */
    uint32_t pos;
    uint16_t next_id;
    bool overflow;
} MftBuilder;

static void mft_init(MftBuilder *b, uint8_t *slot, uint32_t rec_num, uint16_t seq, uint16_t links, uint16_t flags) {
    memset(slot, 0, NTFS_MFT_RECORD_SIZE);
    b->buf = slot;
    b->pos = 0x38U;
    b->next_id = 0U;
    b->overflow = false;

    memcpy(slot, "FILE", 4);
    wr_le16(slot + 0x04, 0x0030U); /* usa_ofs */
    wr_le16(slot + 0x06, 0x0003U); /* usa_count = 1 + 2 sectors */
    wr_le64(slot + 0x08, 0ULL);    /* lsn */
    wr_le16(slot + 0x10, seq);
    wr_le16(slot + 0x12, links);
    wr_le16(slot + 0x14, 0x0038U); /* attrs_offset */
    wr_le16(slot + 0x16, flags);
    wr_le32(slot + 0x1C, NTFS_MFT_RECORD_SIZE); /* bytes_allocated */
    wr_le64(slot + 0x20, 0ULL);    /* base_mft_record */
    wr_le32(slot + 0x2C, rec_num); /* NTFS 3.1 mft_record_number */
}

static void mft_add_res_attr(MftBuilder *b, uint32_t type, const char *name_ascii,
                             uint8_t res_flags, const void *val, uint32_t val_len) {
    if (b->overflow) return;
    uint8_t name_len = name_ascii ? (uint8_t)strlen(name_ascii) : 0U;
    uint16_t name_off = 24U;
    uint16_t val_off = (uint16_t)align8_u32(24U + (uint32_t)name_len * 2U);
    uint32_t attr_len = align8_u32((uint32_t)val_off + val_len);
    if (b->pos + attr_len + 8U > NTFS_MFT_RECORD_SIZE) {
        b->overflow = true;
        return;
    }
    uint8_t *a = b->buf + b->pos;
    memset(a, 0, attr_len);
    wr_le32(a + 0x00, type);
    wr_le32(a + 0x04, attr_len);
    a[0x08] = 0U; /* resident */
    a[0x09] = name_len;
    wr_le16(a + 0x0A, name_off);
    wr_le16(a + 0x0C, 0U); /* attr flags */
    wr_le16(a + 0x0E, b->next_id++);
    wr_le32(a + 0x10, val_len);
    wr_le16(a + 0x14, val_off);
    a[0x16] = res_flags;
    a[0x17] = 0U;
    if (name_len > 0) {
        ascii_to_utf16le(name_ascii, a + name_off, name_len);
    }
    if (val_len > 0 && val) {
        memcpy(a + val_off, val, val_len);
    }
    b->pos += attr_len;
}

static void mft_add_nonres_attr(MftBuilder *b, uint32_t type, const char *name_ascii,
                                uint64_t svcn, uint64_t evcn,
                                uint64_t alloc_sz, uint64_t real_sz, uint64_t init_sz,
                                const uint8_t *runlist, uint32_t runlist_len) {
    if (b->overflow || runlist_len == 0) {
        b->overflow = true;
        return;
    }
    uint8_t name_len = name_ascii ? (uint8_t)strlen(name_ascii) : 0U;
    uint16_t name_off = 64U;
    uint16_t mp_off = (uint16_t)align8_u32(64U + (uint32_t)name_len * 2U);
    uint32_t attr_len = align8_u32((uint32_t)mp_off + runlist_len);
    if (b->pos + attr_len + 8U > NTFS_MFT_RECORD_SIZE) {
        b->overflow = true;
        return;
    }
    uint8_t *a = b->buf + b->pos;
    memset(a, 0, attr_len);
    wr_le32(a + 0x00, type);
    wr_le32(a + 0x04, attr_len);
    a[0x08] = 1U; /* non-resident */
    a[0x09] = name_len;
    wr_le16(a + 0x0A, name_off);
    wr_le16(a + 0x0C, 0U); /* flags */
    wr_le16(a + 0x0E, b->next_id++);
    wr_le64(a + 0x10, svcn);
    wr_le64(a + 0x18, evcn);
    wr_le16(a + 0x20, mp_off);
    wr_le16(a + 0x22, 0U); /* compression_unit */
    wr_le64(a + 0x28, alloc_sz);
    wr_le64(a + 0x30, real_sz);
    wr_le64(a + 0x38, init_sz);
    if (name_len > 0) {
        ascii_to_utf16le(name_ascii, a + name_off, name_len);
    }
    memcpy(a + mp_off, runlist, runlist_len);
    b->pos += attr_len;
}

static bool mft_finish(MftBuilder *b) {
    if (b->overflow || b->pos + 8U > NTFS_MFT_RECORD_SIZE) return false;
    wr_le32(b->buf + b->pos, AT_END);
    wr_le32(b->buf + b->pos + 4U, 0U);
    wr_le32(b->buf + 0x18, b->pos + 8U); /* bytes_in_use */
    wr_le16(b->buf + 0x28, b->next_id);  /* next_attr_instance */
    apply_usa_fixup(b->buf, NTFS_MFT_RECORD_SIZE, 0x0030U, 0x0003U, 0x0001U);
    return true;
}

static void add_std_info(MftBuilder *b, uint64_t ts, uint32_t file_attrs, uint32_t sec_id) {
    uint8_t si[72];
    memset(si, 0, sizeof(si));
    wr_le64(si + 0x00, ts); /* creation_time */
    wr_le64(si + 0x08, ts); /* last_data_change_time */
    wr_le64(si + 0x10, ts); /* last_mft_change_time */
    wr_le64(si + 0x18, ts); /* last_access_time */
    wr_le32(si + 0x20, file_attrs);
    wr_le32(si + 0x34, sec_id);
    mft_add_res_attr(b, AT_STANDARD_INFORMATION, NULL, 0U, si, sizeof(si));
}

typedef struct {
    uint8_t bytes[128];
    uint32_t len;
    uint64_t mft_ref;
} FileNameBlob;

static void build_file_name_blob(FileNameBlob *out,
                                 uint64_t mft_ref,
                                 uint64_t parent_ref,
                                 uint64_t ts,
                                 uint64_t alloc_sz,
                                 uint64_t real_sz,
                                 uint32_t file_attrs,
                                 const char *name_ascii) {
    size_t nchars = strlen(name_ascii);
    memset(out, 0, sizeof(*out));
    out->mft_ref = mft_ref;
    out->len = (uint32_t)(66U + nchars * 2U);
    wr_le64(out->bytes + 0x00, parent_ref);
    wr_le64(out->bytes + 0x08, ts);
    wr_le64(out->bytes + 0x10, ts);
    wr_le64(out->bytes + 0x18, ts);
    wr_le64(out->bytes + 0x20, ts);
    wr_le64(out->bytes + 0x28, alloc_sz);
    wr_le64(out->bytes + 0x30, real_sz);
    wr_le32(out->bytes + 0x38, file_attrs);
    wr_le32(out->bytes + 0x3C, 0U);
    out->bytes[0x40] = (uint8_t)nchars;
    out->bytes[0x41] = FILE_NAME_WIN32_AND_DOS;
    ascii_to_utf16le(name_ascii, out->bytes + 0x42, nchars);
}

static void add_file_name_attr(MftBuilder *b, const FileNameBlob *fn) {
    mft_add_res_attr(b, AT_FILE_NAME, NULL, 1U /* RESIDENT_ATTR_IS_INDEXED */, fn->bytes, fn->len);
}

static uint32_t append_fn_index_entry(uint8_t *dst, const FileNameBlob *fn) {
    uint32_t elen = align8_u32(16U + fn->len);
    memset(dst, 0, elen);
    wr_le64(dst + 0x00, fn->mft_ref);
    wr_le16(dst + 0x08, (uint16_t)elen);
    wr_le16(dst + 0x0A, (uint16_t)fn->len);
    wr_le32(dst + 0x0C, 0U);
    memcpy(dst + 0x10, fn->bytes, fn->len);
    return elen;
}

static uint32_t append_view_index_entry(uint8_t *dst,
                                        const void *key, uint16_t key_len,
                                        const void *data, uint16_t data_len) {
    uint16_t data_off = (uint16_t)(16U + key_len);
    uint32_t elen = align8_u32((uint32_t)data_off + (uint32_t)data_len);
    memset(dst, 0, elen);
    wr_le16(dst + 0x00, data_off);
    wr_le16(dst + 0x02, data_len);
    wr_le32(dst + 0x04, 0U);
    wr_le16(dst + 0x08, (uint16_t)elen);
    wr_le16(dst + 0x0A, key_len);
    wr_le32(dst + 0x0C, 0U);
    if (key_len > 0) memcpy(dst + 0x10, key, key_len);
    if (data_len > 0) memcpy(dst + data_off, data, data_len);
    return elen;
}

static uint32_t append_index_end_entry(uint8_t *dst, bool has_subnode, uint64_t subnode_vcn) {
    uint32_t elen = has_subnode ? 24U : 16U;
    memset(dst, 0, elen);
    wr_le16(dst + 0x08, (uint16_t)elen);
    wr_le16(dst + 0x0A, 0U);
    wr_le32(dst + 0x0C, has_subnode ? (INDEX_ENTRY_NODE | INDEX_ENTRY_END) : INDEX_ENTRY_END);
    if (has_subnode) {
        wr_le64(dst + 0x10, subnode_vcn);
    }
    return elen;
}

static void write_index_root_headers(uint8_t *dst,
                                     uint32_t indexed_attr_type,
                                     uint32_t collation_rule,
                                     uint32_t entries_bytes,
                                     uint8_t ih_flags) {
    memset(dst, 0, 32);
    /* INDEX_ROOT (16 bytes) */
    wr_le32(dst + 0x00, indexed_attr_type);
    wr_le32(dst + 0x04, collation_rule);
    wr_le32(dst + 0x08, NTFS_INDEX_BLOCK_SIZE);
    dst[0x0C] = 1U; /* clusters_per_index_block */
    /* INDEX_HEADER (16 bytes) */
    wr_le32(dst + 0x10, 16U); /* entries_offset relative to INDEX_HEADER */
    wr_le32(dst + 0x14, 16U + entries_bytes); /* index_length */
    wr_le32(dst + 0x18, 16U + entries_bytes); /* allocated_size */
    dst[0x1C] = ih_flags;
}

static int cmp_sdh_order(const SdsIndexInfo *a, const SdsIndexInfo *b) {
    if (a->hash != b->hash) return (a->hash < b->hash) ? -1 : 1;
    if (a->security_id != b->security_id) return (a->security_id < b->security_id) ? -1 : 1;
    return 0;
}

static void set_bitmap_bit_range(uint8_t *chunk,
                                 uint64_t chunk_byte_start,
                                 size_t chunk_len,
                                 uint64_t bit_start,
                                 uint64_t bit_end) {
    if (bit_start >= bit_end) return;
    uint64_t chunk_bit_start = chunk_byte_start * 8ULL;
    uint64_t chunk_bit_end = (chunk_byte_start + (uint64_t)chunk_len) * 8ULL;
    if (bit_end <= chunk_bit_start || bit_start >= chunk_bit_end) return;

    uint64_t s = (bit_start > chunk_bit_start) ? bit_start : chunk_bit_start;
    uint64_t e = (bit_end < chunk_bit_end) ? bit_end : chunk_bit_end;
    uint64_t rel_s = s - chunk_bit_start;
    uint64_t rel_e = e - chunk_bit_start;

    uint64_t byte_s = rel_s / 8ULL;
    uint64_t bit_s_mod = rel_s % 8ULL;
    uint64_t byte_e = rel_e / 8ULL;
    uint64_t bit_e_mod = rel_e % 8ULL;

    if (byte_s == byte_e) {
        uint8_t mask = (uint8_t)(((1U << (bit_e_mod - bit_s_mod)) - 1U) << bit_s_mod);
        chunk[byte_s] |= mask;
        return;
    }
    if (bit_s_mod != 0) {
        chunk[byte_s] |= (uint8_t)(0xFFU << bit_s_mod);
        byte_s++;
    }
    if (byte_e > byte_s) {
        memset(chunk + byte_s, 0xFF, (size_t)(byte_e - byte_s));
    }
    if (bit_e_mod != 0) {
        chunk[byte_e] |= (uint8_t)((1U << bit_e_mod) - 1U);
    }
}

bool VIMNTFSFormatPartitionInFD(int fd,
                                uint64_t partStartLBA,
                                uint64_t partSectors,
                                const char *volumeLabel,
                                char *errBuf,
                                size_t errBufCap) {
    if (errBuf && errBufCap > 0) errBuf[0] = '\0';

    if (fd < 0) {
        set_err(errBuf, errBufCap, "Invalid disk file descriptor");
        return false;
    }
    if (partStartLBA > (uint64_t)UINT32_MAX) {
        set_err(errBuf, errBufCap, "Partition start LBA %llu exceeds 32-bit NTFS hidden_sectors",
                (unsigned long long)partStartLBA);
        return false;
    }
    if (partSectors < NTFS_MIN_PART_SECTORS) {
        set_err(errBuf, errBufCap, "Partition too small for NTFS 3.1 (%llu sectors < %llu minimum)",
                (unsigned long long)partSectors, (unsigned long long)NTFS_MIN_PART_SECTORS);
        return false;
    }
    if (partStartLBA > (UINT64_MAX / NTFS_SECTOR_SIZE) - partSectors) {
        set_err(errBuf, errBufCap, "Partition byte offset overflows 64-bit address space");
        return false;
    }

    const uint64_t part_off = partStartLBA * (uint64_t)NTFS_SECTOR_SIZE;
    const uint64_t total_sectors = partSectors - 1ULL; /* Excludes backup boot sector */
    const uint64_t total_clusters = total_sectors / (uint64_t)NTFS_SECTORS_PER_CLUSTER;
    const uint64_t bitmap_bytes = align8_u64((total_clusters + 7ULL) / 8ULL);
    const uint64_t bitmap_clusters = (bitmap_bytes + NTFS_CLUSTER_SIZE - 1ULL) / NTFS_CLUSTER_SIZE;
    const uint64_t bitmap_alloc = bitmap_clusters * (uint64_t)NTFS_CLUSTER_SIZE;
    const uint64_t logfile_clusters = NTFS_LOGFILE_CLUSTERS;
    const uint64_t logfile_bytes = logfile_clusters * (uint64_t)NTFS_CLUSTER_SIZE;

    /* Contiguous low metadata layout (leaves huge contiguous free MFT zone after $MFT):
     *   [0..1]               : $Boot (2 clusters = 8 KiB)
     *   [2]                  : $AttrDef (1 cluster = 4 KiB)
     *   [3..34]              : $UpCase (32 clusters = 128 KiB)
     *   [35..99]             : $Secure:$SDS (65 clusters = 260 KiB, mirror at +0x40000)
     *   [100]                : . ($I30 $INDEX_ALLOCATION, 1 cluster = 4 KiB)
     *   [101..+bitmap)       : $Bitmap
     *   [+logfile)           : $LogFile (512 clusters = 2 MiB, filled with 0xFF)
     *   [+1)                 : $MFT:$BITMAP (1 cluster = 4 KiB)
     *   [+16)                : $MFT (16 clusters = 64 records = 64 KiB)
     *   [total_clusters / 2] : $MFTMirr (1 cluster = 4 KiB, copy of MFT #0..#3) */
    const uint64_t attrdef_lcn    = NTFS_BOOT_CLUSTERS;
    const uint64_t upcase_lcn     = attrdef_lcn + 1ULL;
    const uint64_t sds_lcn        = upcase_lcn + NTFS_UPCASE_CLUSTERS;
    const uint64_t root_indx_lcn  = sds_lcn + NTFS_SDS_CLUSTERS;
    const uint64_t bitmap_lcn     = root_indx_lcn + 1ULL;
    const uint64_t logfile_lcn    = bitmap_lcn + bitmap_clusters;
    const uint64_t mft_bitmap_lcn = logfile_lcn + logfile_clusters;
    const uint64_t mft_lcn        = mft_bitmap_lcn + 1ULL;
    const uint64_t low_end_lcn    = mft_lcn + NTFS_MFT_INITIAL_CLUSTERS;
    const uint64_t mftmirr_lcn    = total_clusters / 2ULL;

    if (low_end_lcn + 16ULL >= mftmirr_lcn || mftmirr_lcn + 1ULL >= total_clusters) {
        set_err(errBuf, errBufCap, "Partition geometry too small for NTFS metadata layout");
        return false;
    }

    const uint64_t ts = current_ntfs_filetime();
    const uint64_t volume_serial = generate_volume_serial();

    uint8_t *io_buf = (uint8_t *)malloc(NTFS_IO_CHUNK_BYTES);
    uint8_t *upcase_buf = (uint8_t *)malloc(NTFS_UPCASE_BYTES);
    uint8_t *mft_buf = (uint8_t *)calloc(NTFS_MFT_INITIAL_RECORDS, NTFS_MFT_RECORD_SIZE);
    if (!io_buf || !upcase_buf || !mft_buf) {
        free(io_buf);
        free(upcase_buf);
        free(mft_buf);
        set_err(errBuf, errBufCap, "Out of memory allocating NTFS formatting buffers");
        return false;
    }

    bool ok = false;

    /* 1. Build & write Boot Sector (LCN 0) + remaining 15 zeroed sectors of $Boot + Backup Boot Sector. */
    uint8_t boot_cluster[NTFS_BOOT_CLUSTERS * NTFS_CLUSTER_SIZE];
    memset(boot_cluster, 0, sizeof(boot_cluster));
    {
        uint8_t *bs = boot_cluster;
        bs[0x00] = 0xEB; bs[0x01] = 0x52; bs[0x02] = 0x90; /* jmp short 0x54; nop */
        memcpy(bs + 0x03, "NTFS    ", 8);
        wr_le16(bs + 0x0B, NTFS_SECTOR_SIZE);
        bs[0x0D] = NTFS_SECTORS_PER_CLUSTER;
        wr_le16(bs + 0x0E, 0U);      /* reserved_sectors */
        bs[0x15] = 0xF8U;            /* fixed disk media descriptor */
        wr_le16(bs + 0x18, 63U);     /* sectors_per_track */
        wr_le16(bs + 0x1A, 255U);    /* number_of_heads */
        wr_le32(bs + 0x1C, (uint32_t)partStartLBA);
        bs[0x24] = 0x80U;            /* physical drive */
        bs[0x25] = 0x00U;
        bs[0x26] = 0x80U;            /* extended boot signature */
        bs[0x27] = 0x00U;
        wr_le64(bs + 0x28, total_sectors);
        wr_le64(bs + 0x30, mft_lcn);
        wr_le64(bs + 0x38, mftmirr_lcn);
        bs[0x40] = (uint8_t)(int8_t)(-10); /* 2^10 = 1024-byte MFT records */
        bs[0x44] = 0x01U;                  /* 1 cluster = 4096-byte index blocks */
        wr_le64(bs + 0x48, volume_serial);
        wr_le32(bs + 0x50, 0U);            /* checksum (unused) */
        /* Minimal BIOS fallback stub (int 18h; hlt; jmp -3) if booted before XP Setup writes NTLDR VBR */
        bs[0x54] = 0xCD; bs[0x55] = 0x18; bs[0x56] = 0xF4; bs[0x57] = 0xEB; bs[0x58] = 0xFD;
        bs[0x1FE] = 0x55U;
        bs[0x1FF] = 0xAAU;
    }
    if (!pwrite_full(fd, boot_cluster, sizeof(boot_cluster), part_off, errBuf, errBufCap)) goto cleanup;
    if (!pwrite_full(fd, boot_cluster, NTFS_SECTOR_SIZE,
                     part_off + (partSectors - 1ULL) * NTFS_SECTOR_SIZE,
                     errBuf, errBufCap)) goto cleanup;

    /* 2. Build & write $AttrDef (1 cluster at attrdef_lcn). */
    uint8_t attrdef_cluster[NTFS_CLUSTER_SIZE];
    build_attrdef(attrdef_cluster);
    if (!pwrite_full(fd, attrdef_cluster, sizeof(attrdef_cluster),
                     part_off + attrdef_lcn * NTFS_CLUSTER_SIZE, errBuf, errBufCap)) goto cleanup;

    /* 3. Build & write $UpCase (32 clusters = 128 KiB at upcase_lcn). */
    build_upcase(upcase_buf);
    if (!pwrite_full(fd, upcase_buf, NTFS_UPCASE_BYTES,
                     part_off + upcase_lcn * NTFS_CLUSTER_SIZE, errBuf, errBufCap)) goto cleanup;

    /* 4. Build & write $Secure:$SDS (65 clusters at sds_lcn, primary at +0 and mirror at +0x40000). */
    SdsIndexInfo sds_info[3];
    uint8_t sds_cluster[NTFS_CLUSTER_SIZE];
    uint32_t sds_used = 0;
    {
        const struct {
            uint32_t id;
            const uint8_t *sd;
            uint32_t sd_len;
        } kSdsDefs[3] = {
            {SEC_ID_SYS_RO,   kSecDescSysRO,   (uint32_t)sizeof(kSecDescSysRO)},
            {SEC_ID_SYS_RW,   kSecDescSysRW,   (uint32_t)sizeof(kSecDescSysRW)},
            {SEC_ID_ROOT_DIR, kSecDescRootDir, (uint32_t)sizeof(kSecDescRootDir)},
        };
        memset(sds_cluster, 0, sizeof(sds_cluster));
        uint32_t off = 0;
        for (size_t i = 0; i < 3; i++) {
            uint32_t h = ntfs_sd_hash(kSdsDefs[i].sd, kSdsDefs[i].sd_len);
            uint32_t slen = 20U + kSdsDefs[i].sd_len;
            wr_le32(sds_cluster + off + 0x00, h);
            wr_le32(sds_cluster + off + 0x04, kSdsDefs[i].id);
            wr_le64(sds_cluster + off + 0x08, (uint64_t)off);
            wr_le32(sds_cluster + off + 0x10, slen);
            memcpy(sds_cluster + off + 0x14, kSdsDefs[i].sd, kSdsDefs[i].sd_len);

            sds_info[i].hash = h;
            sds_info[i].security_id = kSdsDefs[i].id;
            sds_info[i].sds_offset = (uint64_t)off;
            sds_info[i].sds_length = slen;

            off = (off + slen + 15U) & ~15U;
        }
        sds_used = off;
    }
    if (!pwrite_full(fd, sds_cluster, sizeof(sds_cluster),
                     part_off + sds_lcn * NTFS_CLUSTER_SIZE, errBuf, errBufCap)) goto cleanup;
    if (!zero_range_if_needed(fd,
                              part_off + (sds_lcn + 1ULL) * NTFS_CLUSTER_SIZE,
                              (uint64_t)(NTFS_SDS_CLUSTERS - 2U) * NTFS_CLUSTER_SIZE,
                              io_buf, NTFS_IO_CHUNK_BYTES, errBuf, errBufCap)) goto cleanup;
    if (!pwrite_full(fd, sds_cluster, sizeof(sds_cluster),
                     part_off + (sds_lcn + NTFS_SDS_CLUSTERS - 1ULL) * NTFS_CLUSTER_SIZE,
                     errBuf, errBufCap)) goto cleanup;

    /* 5. Write $Bitmap (streaming in 64 KiB chunks to remain O(1) RAM and maximally sparse). */
    {
        const uint64_t bitmap_disk_off = part_off + bitmap_lcn * NTFS_CLUSTER_SIZE;
        uint64_t pos = 0;
        while (pos < bitmap_alloc) {
            size_t chunk = (bitmap_alloc - pos > NTFS_IO_CHUNK_BYTES)
                           ? NTFS_IO_CHUNK_BYTES : (size_t)(bitmap_alloc - pos);
            memset(io_buf, 0, chunk);
            set_bitmap_bit_range(io_buf, pos, chunk, 0ULL, low_end_lcn);
            set_bitmap_bit_range(io_buf, pos, chunk, mftmirr_lcn, mftmirr_lcn + 1ULL);
            set_bitmap_bit_range(io_buf, pos, chunk, total_clusters, bitmap_bytes * 8ULL);

            if (is_all_zero(io_buf, chunk)) {
                if (!zero_range_if_needed(fd, bitmap_disk_off + pos, chunk,
                                          io_buf, NTFS_IO_CHUNK_BYTES, errBuf, errBufCap)) goto cleanup;
            } else {
                if (!pwrite_full(fd, io_buf, chunk, bitmap_disk_off + pos, errBuf, errBufCap)) goto cleanup;
            }
            pos += chunk;
        }
    }

    /* 6. Write $LogFile (2 MiB filled with 0xFF — standard clean uninitialized NTFS $LogFile). */
    {
        memset(io_buf, 0xFF, NTFS_IO_CHUNK_BYTES);
        const uint64_t logfile_disk_off = part_off + logfile_lcn * NTFS_CLUSTER_SIZE;
        uint64_t pos = 0;
        while (pos < logfile_bytes) {
            size_t chunk = (logfile_bytes - pos > NTFS_IO_CHUNK_BYTES)
                           ? NTFS_IO_CHUNK_BYTES : (size_t)(logfile_bytes - pos);
            if (!pwrite_full(fd, io_buf, chunk, logfile_disk_off + pos, errBuf, errBufCap)) goto cleanup;
            pos += chunk;
        }
    }

    /* 7. Write $MFT:$BITMAP (1 cluster at mft_bitmap_lcn; bits 0..15 and 24..26 set). */
    {
        uint8_t mft_bm[NTFS_CLUSTER_SIZE];
        memset(mft_bm, 0, sizeof(mft_bm));
        mft_bm[0] = 0xFFU; /* records 0..7 */
        mft_bm[1] = 0xFFU; /* records 8..15 */
        mft_bm[2] = 0x00U; /* records 16..23 free */
        mft_bm[3] = 0x07U; /* records 24..26 ($Quota, $ObjId, $Reparse) */
        if (!pwrite_full(fd, mft_bm, sizeof(mft_bm),
                         part_off + mft_bitmap_lcn * NTFS_CLUSTER_SIZE, errBuf, errBufCap)) goto cleanup;
    }

    /* 8. Prepare canonical $FILE_NAME blobs so MFT records and $I30 indexes match byte-for-byte. */
    const uint64_t ref_root   = make_mft_ref(5U, 5U);
    const uint64_t ref_extend = make_mft_ref(11U, 11U);
    const uint64_t mft_bytes  = (uint64_t)NTFS_MFT_INITIAL_RECORDS * NTFS_MFT_RECORD_SIZE;
    const uint32_t kSysFileFlags = FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM;
    const uint32_t kSysDirFnFlags = FILE_ATTR_DUP_FN_INDEX | kSysFileFlags;
    const uint32_t kSysViewFlags = FILE_ATTR_DUP_VIEW_INDEX | kSysFileFlags;
    const uint32_t kExtendChildFlags = FILE_ATTR_DUP_VIEW_INDEX | FILE_ATTR_ARCHIVE | kSysFileFlags;

    FileNameBlob fn_mft, fn_mftmirr, fn_logfile, fn_volume, fn_attrdef, fn_root;
    FileNameBlob fn_bitmap, fn_boot, fn_badclus, fn_secure, fn_upcase, fn_extend;
    FileNameBlob fn_quota, fn_objid, fn_reparse;

    build_file_name_blob(&fn_mft,     make_mft_ref(0U, 1U),   ref_root, ts, mft_bytes, mft_bytes, kSysFileFlags, "$MFT");
    build_file_name_blob(&fn_mftmirr, make_mft_ref(1U, 1U),   ref_root, ts, NTFS_CLUSTER_SIZE, NTFS_CLUSTER_SIZE, kSysFileFlags, "$MFTMirr");
    build_file_name_blob(&fn_logfile, make_mft_ref(2U, 2U),   ref_root, ts, logfile_bytes, logfile_bytes, kSysFileFlags, "$LogFile");
    build_file_name_blob(&fn_volume,  make_mft_ref(3U, 3U),   ref_root, ts, 0ULL, 0ULL, kSysFileFlags, "$Volume");
    build_file_name_blob(&fn_attrdef, make_mft_ref(4U, 4U),   ref_root, ts, NTFS_CLUSTER_SIZE, NTFS_ATTRDEF_BYTES, kSysFileFlags, "$AttrDef");
    build_file_name_blob(&fn_root,    ref_root,               ref_root, ts, 0ULL, 0ULL, kSysDirFnFlags, ".");
    build_file_name_blob(&fn_bitmap,  make_mft_ref(6U, 6U),   ref_root, ts, bitmap_alloc, bitmap_bytes, kSysFileFlags, "$Bitmap");
    build_file_name_blob(&fn_boot,    make_mft_ref(7U, 7U),   ref_root, ts, NTFS_BOOT_CLUSTERS * NTFS_CLUSTER_SIZE, NTFS_BOOT_CLUSTERS * NTFS_CLUSTER_SIZE, kSysFileFlags, "$Boot");
    build_file_name_blob(&fn_badclus, make_mft_ref(8U, 8U),   ref_root, ts, 0ULL, 0ULL, kSysFileFlags, "$BadClus");
    build_file_name_blob(&fn_secure,  make_mft_ref(9U, 9U),   ref_root, ts, 0ULL, 0ULL, kSysViewFlags, "$Secure");
    build_file_name_blob(&fn_upcase,  make_mft_ref(10U, 10U), ref_root, ts, NTFS_UPCASE_BYTES, NTFS_UPCASE_BYTES, kSysFileFlags, "$UpCase");
    build_file_name_blob(&fn_extend,  ref_extend,             ref_root, ts, 0ULL, 0ULL, kSysDirFnFlags, "$Extend");
    build_file_name_blob(&fn_quota,   make_mft_ref(24U, 1U),  ref_extend, ts, 0ULL, 0ULL, kExtendChildFlags, "$Quota");
    build_file_name_blob(&fn_objid,   make_mft_ref(25U, 1U),  ref_extend, ts, 0ULL, 0ULL, kExtendChildFlags, "$ObjId");
    build_file_name_blob(&fn_reparse, make_mft_ref(26U, 1U),  ref_extend, ts, 0ULL, 0ULL, kExtendChildFlags, "$Reparse");

    /* 9. Build & write root directory "." $I30 $INDEX_ALLOCATION block (1 cluster at root_indx_lcn). */
    {
        uint8_t root_indx[NTFS_INDEX_BLOCK_SIZE];
        memset(root_indx, 0, sizeof(root_indx));
        memcpy(root_indx, "INDX", 4);
        wr_le16(root_indx + 0x04, 0x0028U); /* usa_ofs */
        wr_le16(root_indx + 0x06, 0x0009U); /* usa_count = 1 + 8 sectors */
        wr_le64(root_indx + 0x08, 0ULL);    /* lsn */
        wr_le64(root_indx + 0x10, 0ULL);    /* index_block_vcn = 0 */

        /* Exact $UpCase lexicographic order for the 12 root entries */
        const FileNameBlob *root_entries[12] = {
            &fn_attrdef, &fn_badclus, &fn_bitmap, &fn_boot,
            &fn_extend,  &fn_logfile, &fn_mft,    &fn_mftmirr,
            &fn_secure,  &fn_upcase,  &fn_volume, &fn_root
        };
        const uint32_t entries_off = 0x28U; /* relative to INDEX_HEADER at +0x18 -> starts at +0x40 */
        uint32_t cur = 0x18U + entries_off;
        for (size_t i = 0; i < 12; i++) {
            cur += append_fn_index_entry(root_indx + cur, root_entries[i]);
        }
        cur += append_index_end_entry(root_indx + cur, false, 0ULL);

        wr_le32(root_indx + 0x18, entries_off);
        wr_le32(root_indx + 0x1C, cur - 0x18U); /* index_length */
        wr_le32(root_indx + 0x20, NTFS_INDEX_BLOCK_SIZE - 0x18U); /* allocated_size = 4072 */
        root_indx[0x24] = INDEX_HEADER_SMALL;

        apply_usa_fixup(root_indx, NTFS_INDEX_BLOCK_SIZE, 0x0028U, 0x0009U, 0x0001U);
        if (!pwrite_full(fd, root_indx, sizeof(root_indx),
                         part_off + root_indx_lcn * NTFS_CLUSTER_SIZE, errBuf, errBufCap)) goto cleanup;
    }

    /* 10. Build all system MFT records (#0..#15 and #24..#26). */
    uint8_t run[32];
    size_t rlen = 0;
    MftBuilder b;

    /* MFT #0: $MFT */
    mft_init(&b, mft_buf + 0U * NTFS_MFT_RECORD_SIZE, 0U, 1U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_mft);
    rlen = encode_single_run(run, sizeof(run), NTFS_MFT_INITIAL_CLUSTERS, false, (int64_t)mft_lcn);
    mft_add_nonres_attr(&b, AT_DATA, NULL, 0ULL, NTFS_MFT_INITIAL_CLUSTERS - 1ULL,
                        mft_bytes, mft_bytes, mft_bytes, run, (uint32_t)rlen);
    rlen = encode_single_run(run, sizeof(run), 1ULL, false, (int64_t)mft_bitmap_lcn);
    mft_add_nonres_attr(&b, AT_BITMAP, NULL, 0ULL, 0ULL,
                        NTFS_CLUSTER_SIZE, NTFS_MFT_INITIAL_RECORDS / 8ULL,
                        NTFS_MFT_INITIAL_RECORDS / 8ULL, run, (uint32_t)rlen);
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #0 overflow"); goto cleanup; }

    /* MFT #1: $MFTMirr */
    mft_init(&b, mft_buf + 1U * NTFS_MFT_RECORD_SIZE, 1U, 1U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_mftmirr);
    rlen = encode_single_run(run, sizeof(run), 1ULL, false, (int64_t)mftmirr_lcn);
    mft_add_nonres_attr(&b, AT_DATA, NULL, 0ULL, 0ULL,
                        NTFS_CLUSTER_SIZE, NTFS_CLUSTER_SIZE, NTFS_CLUSTER_SIZE, run, (uint32_t)rlen);
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #1 overflow"); goto cleanup; }

    /* MFT #2: $LogFile */
    mft_init(&b, mft_buf + 2U * NTFS_MFT_RECORD_SIZE, 2U, 2U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_logfile);
    rlen = encode_single_run(run, sizeof(run), logfile_clusters, false, (int64_t)logfile_lcn);
    mft_add_nonres_attr(&b, AT_DATA, NULL, 0ULL, logfile_clusters - 1ULL,
                        logfile_bytes, logfile_bytes, logfile_bytes, run, (uint32_t)rlen);
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #2 overflow"); goto cleanup; }

    /* MFT #3: $Volume */
    mft_init(&b, mft_buf + 3U * NTFS_MFT_RECORD_SIZE, 3U, 3U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RW);
    add_file_name_attr(&b, &fn_volume);
    {
        uint8_t label_u16[NTFS_MAX_LABEL_UTF16 * 2U];
        size_t label_units = utf8_to_utf16le(volumeLabel, label_u16, NTFS_MAX_LABEL_UTF16);
        mft_add_res_attr(&b, AT_VOLUME_NAME, NULL, 0U, label_u16, (uint32_t)(label_units * 2U));

        uint8_t vol_info[12];
        memset(vol_info, 0, sizeof(vol_info));
        vol_info[8] = 3U; /* NTFS major version 3 */
        vol_info[9] = 1U; /* NTFS minor version 1 (Windows XP / 3.1) */
        wr_le16(vol_info + 10, 0x0000U); /* clean volume flags */
        mft_add_res_attr(&b, AT_VOLUME_INFORMATION, NULL, 0U, vol_info, sizeof(vol_info));
        mft_add_res_attr(&b, AT_DATA, NULL, 0U, NULL, 0U);
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #3 overflow"); goto cleanup; }

    /* MFT #4: $AttrDef */
    mft_init(&b, mft_buf + 4U * NTFS_MFT_RECORD_SIZE, 4U, 4U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_attrdef);
    rlen = encode_single_run(run, sizeof(run), 1ULL, false, (int64_t)attrdef_lcn);
    mft_add_nonres_attr(&b, AT_DATA, NULL, 0ULL, 0ULL,
                        NTFS_CLUSTER_SIZE, NTFS_ATTRDEF_BYTES, NTFS_ATTRDEF_BYTES, run, (uint32_t)rlen);
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #4 overflow"); goto cleanup; }

    /* MFT #5: . (Root Directory) */
    mft_init(&b, mft_buf + 5U * NTFS_MFT_RECORD_SIZE, 5U, 5U, 1U, MFT_REC_IN_USE | MFT_REC_IS_DIRECTORY);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_ROOT_DIR);
    add_file_name_attr(&b, &fn_root);
    {
        uint8_t ir[56];
        uint32_t eb = append_index_end_entry(ir + 32, true, 0ULL);
        write_index_root_headers(ir, AT_FILE_NAME, COLLATION_FILE_NAME, eb, INDEX_HEADER_LARGE);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$I30", 0U, ir, 32U + eb);

        rlen = encode_single_run(run, sizeof(run), 1ULL, false, (int64_t)root_indx_lcn);
        mft_add_nonres_attr(&b, AT_INDEX_ALLOCATION, "$I30", 0ULL, 0ULL,
                            NTFS_INDEX_BLOCK_SIZE, NTFS_INDEX_BLOCK_SIZE, NTFS_INDEX_BLOCK_SIZE,
                            run, (uint32_t)rlen);

        uint8_t dir_bm[8] = {0x01U, 0, 0, 0, 0, 0, 0, 0};
        mft_add_res_attr(&b, AT_BITMAP, "$I30", 0U, dir_bm, sizeof(dir_bm));
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #5 overflow"); goto cleanup; }

    /* MFT #6: $Bitmap */
    mft_init(&b, mft_buf + 6U * NTFS_MFT_RECORD_SIZE, 6U, 6U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_bitmap);
    rlen = encode_single_run(run, sizeof(run), bitmap_clusters, false, (int64_t)bitmap_lcn);
    mft_add_nonres_attr(&b, AT_DATA, NULL, 0ULL, bitmap_clusters - 1ULL,
                        bitmap_alloc, bitmap_bytes, bitmap_bytes, run, (uint32_t)rlen);
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #6 overflow"); goto cleanup; }

    /* MFT #7: $Boot */
    mft_init(&b, mft_buf + 7U * NTFS_MFT_RECORD_SIZE, 7U, 7U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_boot);
    rlen = encode_single_run(run, sizeof(run), NTFS_BOOT_CLUSTERS, false, 0LL);
    mft_add_nonres_attr(&b, AT_DATA, NULL, 0ULL, NTFS_BOOT_CLUSTERS - 1ULL,
                        NTFS_BOOT_CLUSTERS * NTFS_CLUSTER_SIZE,
                        NTFS_BOOT_CLUSTERS * NTFS_CLUSTER_SIZE,
                        NTFS_BOOT_CLUSTERS * NTFS_CLUSTER_SIZE,
                        run, (uint32_t)rlen);
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #7 overflow"); goto cleanup; }

    /* MFT #8: $BadClus */
    mft_init(&b, mft_buf + 8U * NTFS_MFT_RECORD_SIZE, 8U, 8U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_badclus);
    mft_add_res_attr(&b, AT_DATA, NULL, 0U, NULL, 0U);
    {
        uint64_t vol_data_bytes = total_clusters * (uint64_t)NTFS_CLUSTER_SIZE;
        rlen = encode_single_run(run, sizeof(run), total_clusters, true, 0LL);
        mft_add_nonres_attr(&b, AT_DATA, "$Bad", 0ULL, total_clusters - 1ULL,
                            vol_data_bytes, vol_data_bytes, 0ULL, run, (uint32_t)rlen);
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #8 overflow"); goto cleanup; }

    /* MFT #9: $Secure */
    mft_init(&b, mft_buf + 9U * NTFS_MFT_RECORD_SIZE, 9U, 9U, 1U, MFT_REC_IN_USE | MFT_REC_IS_VIEW_INDEX);
    add_std_info(&b, ts, kSysViewFlags, SEC_ID_SYS_RW);
    add_file_name_attr(&b, &fn_secure);
    {
        uint64_t sds_alloc = (uint64_t)NTFS_SDS_CLUSTERS * NTFS_CLUSTER_SIZE;
        uint64_t sds_real = (uint64_t)NTFS_SDS_MIRROR_OFFSET + (uint64_t)sds_used;
        rlen = encode_single_run(run, sizeof(run), NTFS_SDS_CLUSTERS, false, (int64_t)sds_lcn);
        mft_add_nonres_attr(&b, AT_DATA, "$SDS", 0ULL, NTFS_SDS_CLUSTERS - 1ULL,
                            sds_alloc, sds_real, sds_real, run, (uint32_t)rlen);

        /* $SDH index (sorted by (hash, security_id)) */
        SdsIndexInfo sdh_sorted[3] = {sds_info[0], sds_info[1], sds_info[2]};
        for (size_t i = 0; i < 3; i++) {
            for (size_t j = i + 1; j < 3; j++) {
                if (cmp_sdh_order(&sdh_sorted[j], &sdh_sorted[i]) < 0) {
                    SdsIndexInfo tmp = sdh_sorted[i];
                    sdh_sorted[i] = sdh_sorted[j];
                    sdh_sorted[j] = tmp;
                }
            }
        }
        uint8_t sdh_ir[256];
        uint32_t eb = 0;
        for (size_t i = 0; i < 3; i++) {
            uint8_t key[8];
            uint8_t data[20];
            wr_le32(key + 0x00, sdh_sorted[i].hash);
            wr_le32(key + 0x04, sdh_sorted[i].security_id);
            wr_le32(data + 0x00, sdh_sorted[i].hash);
            wr_le32(data + 0x04, sdh_sorted[i].security_id);
            wr_le64(data + 0x08, sdh_sorted[i].sds_offset);
            wr_le32(data + 0x10, sdh_sorted[i].sds_length);
            eb += append_view_index_entry(sdh_ir + 32U + eb, key, sizeof(key), data, sizeof(data));
        }
        eb += append_index_end_entry(sdh_ir + 32U + eb, false, 0ULL);
        write_index_root_headers(sdh_ir, 0U, COLLATION_NTOFS_SEC_HASH, eb, INDEX_HEADER_SMALL);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$SDH", 0U, sdh_ir, 32U + eb);

        /* $SII index (sorted by security_id: 0x100, 0x101, 0x102) */
        uint8_t sii_ir[256];
        eb = 0;
        for (size_t i = 0; i < 3; i++) {
            uint8_t key[4];
            uint8_t data[20];
            wr_le32(key, sds_info[i].security_id);
            wr_le32(data + 0x00, sds_info[i].hash);
            wr_le32(data + 0x04, sds_info[i].security_id);
            wr_le64(data + 0x08, sds_info[i].sds_offset);
            wr_le32(data + 0x10, sds_info[i].sds_length);
            eb += append_view_index_entry(sii_ir + 32U + eb, key, sizeof(key), data, sizeof(data));
        }
        eb += append_index_end_entry(sii_ir + 32U + eb, false, 0ULL);
        write_index_root_headers(sii_ir, 0U, COLLATION_NTOFS_ULONG, eb, INDEX_HEADER_SMALL);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$SII", 0U, sii_ir, 32U + eb);
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #9 overflow"); goto cleanup; }

    /* MFT #10: $UpCase */
    mft_init(&b, mft_buf + 10U * NTFS_MFT_RECORD_SIZE, 10U, 10U, 1U, MFT_REC_IN_USE);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RO);
    add_file_name_attr(&b, &fn_upcase);
    rlen = encode_single_run(run, sizeof(run), NTFS_UPCASE_CLUSTERS, false, (int64_t)upcase_lcn);
    mft_add_nonres_attr(&b, AT_DATA, NULL, 0ULL, NTFS_UPCASE_CLUSTERS - 1ULL,
                        NTFS_UPCASE_BYTES, NTFS_UPCASE_BYTES, NTFS_UPCASE_BYTES, run, (uint32_t)rlen);
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #10 overflow"); goto cleanup; }

    /* MFT #11: $Extend */
    mft_init(&b, mft_buf + 11U * NTFS_MFT_RECORD_SIZE, 11U, 11U, 1U, MFT_REC_IN_USE | MFT_REC_IS_DIRECTORY);
    add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RW);
    add_file_name_attr(&b, &fn_extend);
    {
        uint8_t ext_ir[512];
        uint32_t eb = 0;
        /* Sorted in $UpCase order: $ObjId, $Quota, $Reparse */
        eb += append_fn_index_entry(ext_ir + 32U + eb, &fn_objid);
        eb += append_fn_index_entry(ext_ir + 32U + eb, &fn_quota);
        eb += append_fn_index_entry(ext_ir + 32U + eb, &fn_reparse);
        eb += append_index_end_entry(ext_ir + 32U + eb, false, 0ULL);
        write_index_root_headers(ext_ir, AT_FILE_NAME, COLLATION_FILE_NAME, eb, INDEX_HEADER_SMALL);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$I30", 0U, ext_ir, 32U + eb);
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #11 overflow"); goto cleanup; }

    /* MFT #12..#15: Reserved empty system records (matching Windows XP NTFS 3.1). */
    for (uint32_t i = 12U; i <= 15U; i++) {
        mft_init(&b, mft_buf + i * NTFS_MFT_RECORD_SIZE, i, (uint16_t)i, 0U, MFT_REC_IN_USE);
        add_std_info(&b, ts, kSysFileFlags, SEC_ID_SYS_RW);
        mft_add_res_attr(&b, AT_DATA, NULL, 0U, NULL, 0U);
        if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #%u overflow", i); goto cleanup; }
    }

    /* MFT #24: $Quota */
    mft_init(&b, mft_buf + 24U * NTFS_MFT_RECORD_SIZE, 24U, 1U, 1U,
             MFT_REC_IN_USE | MFT_REC_IS_4 | MFT_REC_IS_VIEW_INDEX);
    add_std_info(&b, ts, kExtendChildFlags, SEC_ID_SYS_RW);
    add_file_name_attr(&b, &fn_quota);
    {
        /* $O index: SID S-1-5-32-544 -> owner_id 0x100 */
        uint8_t qo_ir[128];
        uint8_t owner_id_le[4];
        wr_le32(owner_id_le, QUOTA_FIRST_USER_ID);
        uint32_t eb = 0;
        eb += append_view_index_entry(qo_ir + 32U + eb, kSidAdministrators, sizeof(kSidAdministrators),
                                      owner_id_le, sizeof(owner_id_le));
        eb += append_index_end_entry(qo_ir + 32U + eb, false, 0ULL);
        write_index_root_headers(qo_ir, 0U, COLLATION_NTOFS_SID, eb, INDEX_HEADER_SMALL);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$O", 0U, qo_ir, 32U + eb);

        /* $Q index: QUOTA_DEFAULTS_ID (1) + QUOTA_FIRST_USER_ID (0x100) */
        uint8_t qq_ir[256];
        eb = 0;
        uint8_t k_def[4], d_def[48];
        wr_le32(k_def, QUOTA_DEFAULTS_ID);
        memset(d_def, 0, sizeof(d_def));
        wr_le32(d_def + 0x00, 2U); /* version = 2 */
        wr_le32(d_def + 0x04, QUOTA_FLAG_DEFAULT_LIMITS | QUOTA_FLAG_OUT_OF_DATE);
        wr_le64(d_def + 0x08, 0ULL);
        wr_le64(d_def + 0x10, ts);
        wr_le64(d_def + 0x18, UINT64_MAX); /* warning_limit = unlimited */
        wr_le64(d_def + 0x20, UINT64_MAX); /* hard_limit = unlimited */
        wr_le64(d_def + 0x28, 0ULL);
        eb += append_view_index_entry(qq_ir + 32U + eb, k_def, sizeof(k_def), d_def, sizeof(d_def));

        uint8_t k_usr[4], d_usr[64];
        wr_le32(k_usr, QUOTA_FIRST_USER_ID);
        memset(d_usr, 0, sizeof(d_usr));
        wr_le32(d_usr + 0x00, 2U);
        wr_le32(d_usr + 0x04, QUOTA_FLAG_DEFAULT_LIMITS);
        wr_le64(d_usr + 0x08, 0ULL);
        wr_le64(d_usr + 0x10, ts);
        wr_le64(d_usr + 0x18, UINT64_MAX);
        wr_le64(d_usr + 0x20, UINT64_MAX);
        wr_le64(d_usr + 0x28, 0ULL);
        memcpy(d_usr + 0x30, kSidAdministrators, sizeof(kSidAdministrators));
        eb += append_view_index_entry(qq_ir + 32U + eb, k_usr, sizeof(k_usr), d_usr, sizeof(d_usr));

        eb += append_index_end_entry(qq_ir + 32U + eb, false, 0ULL);
        write_index_root_headers(qq_ir, 0U, COLLATION_NTOFS_ULONG, eb, INDEX_HEADER_SMALL);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$Q", 0U, qq_ir, 32U + eb);
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #24 overflow"); goto cleanup; }

    /* MFT #25: $ObjId */
    mft_init(&b, mft_buf + 25U * NTFS_MFT_RECORD_SIZE, 25U, 1U, 1U,
             MFT_REC_IN_USE | MFT_REC_IS_4 | MFT_REC_IS_VIEW_INDEX);
    add_std_info(&b, ts, kExtendChildFlags, SEC_ID_SYS_RW);
    add_file_name_attr(&b, &fn_objid);
    {
        uint8_t oi_ir[48];
        uint32_t eb = append_index_end_entry(oi_ir + 32U, false, 0ULL);
        write_index_root_headers(oi_ir, 0U, COLLATION_NTOFS_ULONGS, eb, INDEX_HEADER_SMALL);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$O", 0U, oi_ir, 32U + eb);
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #25 overflow"); goto cleanup; }

    /* MFT #26: $Reparse */
    mft_init(&b, mft_buf + 26U * NTFS_MFT_RECORD_SIZE, 26U, 1U, 1U,
             MFT_REC_IN_USE | MFT_REC_IS_4 | MFT_REC_IS_VIEW_INDEX);
    add_std_info(&b, ts, kExtendChildFlags, SEC_ID_SYS_RW);
    add_file_name_attr(&b, &fn_reparse);
    {
        uint8_t rp_ir[48];
        uint32_t eb = append_index_end_entry(rp_ir + 32U, false, 0ULL);
        write_index_root_headers(rp_ir, 0U, COLLATION_NTOFS_ULONGS, eb, INDEX_HEADER_SMALL);
        mft_add_res_attr(&b, AT_INDEX_ROOT, "$R", 0U, rp_ir, 32U + eb);
    }
    if (!mft_finish(&b)) { set_err(errBuf, errBufCap, "MFT #26 overflow"); goto cleanup; }

    /* 11. Write $MFT (64 records = 64 KiB at mft_lcn) and $MFTMirr (copy of records #0..#3 at mftmirr_lcn). */
    if (!pwrite_full(fd, mft_buf, (size_t)mft_bytes,
                     part_off + mft_lcn * NTFS_CLUSTER_SIZE, errBuf, errBufCap)) goto cleanup;
    if (!pwrite_full(fd, mft_buf, NTFS_CLUSTER_SIZE,
                     part_off + mftmirr_lcn * NTFS_CLUSTER_SIZE, errBuf, errBufCap)) goto cleanup;

    ok = true;

cleanup:
    free(io_buf);
    free(upcase_buf);
    free(mft_buf);
    return ok;
}
