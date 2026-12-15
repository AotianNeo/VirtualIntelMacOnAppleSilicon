// Unit & integration test for VIMNTFSFormatPartitionInFD (NTFS 3.1 pre-formatter for Windows XP disks).
// Build & run example:
//   clang -O2 -Wall -Wextra -Werror -std=c11 -fsanitize=address,undefined \
//     -I Source/VirtualIntelMac Source/tests/test-xp-ntfs-format.c \
//     Source/VirtualIntelMac/VIMNTFSFormatter.c Source/VirtualIntelMac/VIMGuestDiskScanner.c \
//     -lz -o /tmp/test-xp-ntfs-format && /tmp/test-xp-ntfs-format

#if !defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "VIMNTFSFormatter.h"
#include "VIMGuestDiskScanner.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void pread_exact(int fd, void *buf, size_t len, uint64_t off) {
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, len - done, (off_t)(off + done));
        if (n < 0 && errno == EINTR) continue;
        CHECK(n > 0);
        done += (size_t)n;
    }
}

static void pwrite_exact(int fd, const void *buf, size_t len, uint64_t off) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, src + done, len - done, (off_t)(off + done));
        if (n < 0 && errno == EINTR) continue;
        CHECK(n > 0);
        done += (size_t)n;
    }
}

/* Minimal self-contained SHA-256 to prove bit-exact match against real Windows XP $AttrDef and $UpCase. */
static void sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    static const uint32_t k[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t h[8] = {
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    size_t padded = ((len + 9U + 63U) / 64U) * 64U;
    uint8_t *buf = (uint8_t *)calloc(1, padded);
    CHECK(buf != NULL);
    memcpy(buf, data, len);
    buf[len] = 0x80U;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        buf[padded - 1U - (size_t)i] = (uint8_t)((bitlen >> (i * 8)) & 0xFFU);
    }
    for (size_t off = 0; off < padded; off += 64U) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            const uint8_t *p = buf + off + (size_t)i * 4U;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ((w[i-15] >> 7) | (w[i-15] << 25)) ^ ((w[i-15] >> 18) | (w[i-15] << 14)) ^ (w[i-15] >> 3);
            uint32_t s1 = ((w[i-2] >> 17) | (w[i-2] << 15)) ^ ((w[i-2] >> 19) | (w[i-2] << 13)) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10));
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    free(buf);
    for (int i = 0; i < 8; i++) {
        snprintf(out_hex + i * 8, 9, "%08x", h[i]);
    }
    out_hex[64] = '\0';
}

static uint32_t calc_sd_hash(const uint8_t *sd, size_t len) {
    uint32_t h = 0;
    for (size_t i = 0; i + 4 <= len; i += 4) {
        h = ((h << 3) | (h >> 29)) + rd_le32(sd + i);
    }
    return h;
}

static bool restore_usa(uint8_t *buf, uint32_t size, const char magic[4], uint16_t exp_usa_ofs, uint16_t exp_usa_cnt) {
    if (memcmp(buf, magic, 4) != 0) return false;
    uint16_t uo = rd_le16(buf + 4);
    uint16_t uc = rd_le16(buf + 6);
    if (uo != exp_usa_ofs || uc != exp_usa_cnt) return false;
    uint16_t usn = rd_le16(buf + uo);
    if (usn == 0 || usn == 0xFFFFU) return false;
    for (uint16_t i = 1; i < uc; i++) {
        uint32_t pos = (uint32_t)i * 512U - 2U;
        if (pos + 2U > size) return false;
        if (rd_le16(buf + pos) != usn) return false;
        buf[pos] = buf[uo + i * 2U];
        buf[pos + 1U] = buf[uo + i * 2U + 1U];
    }
    return true;
}

typedef struct {
    bool is_sparse;
    int64_t lcn;
    int64_t len;
} DecodedRun;

/* Strict signed NTFS runlist decoder matching Windows ntfs.sys semantics. */
static size_t decode_runlist_strict(const uint8_t *p, size_t max_len, DecodedRun *out, size_t max_runs) {
    size_t pos = 0, cnt = 0;
    int64_t cur_lcn = 0;
    while (pos < max_len) {
        uint8_t hdr = p[pos++];
        if (hdr == 0) break;
        uint8_t lb = hdr & 0x0FU;
        uint8_t ob = (hdr >> 4) & 0x0FU;
        CHECK(lb >= 1 && lb <= 8 && ob <= 8);
        CHECK(pos + lb + ob <= max_len);
        /* Signed decode for length: MUST be > 0! */
        uint64_t ulen = 0;
        for (uint8_t i = 0; i < lb; i++) ulen |= ((uint64_t)p[pos++]) << (i * 8U);
        if (lb < 8 && (ulen & (1ULL << (lb * 8U - 1U)))) ulen |= (~0ULL) << (lb * 8U);
        int64_t slen = (int64_t)ulen;
        CHECK(slen > 0);
        bool sparse = (ob == 0);
        int64_t lcn = -1;
        if (!sparse) {
            uint64_t uoff = 0;
            for (uint8_t i = 0; i < ob; i++) uoff |= ((uint64_t)p[pos++]) << (i * 8U);
            if (ob < 8 && (uoff & (1ULL << (ob * 8U - 1U)))) uoff |= (~0ULL) << (ob * 8U);
            cur_lcn += (int64_t)uoff;
            CHECK(cur_lcn >= 0);
            lcn = cur_lcn;
        }
        CHECK(cnt < max_runs);
        out[cnt++] = (DecodedRun){.is_sparse = sparse, .lcn = lcn, .len = slen};
    }
    return cnt;
}

static int cmp_utf16_upcase(const uint8_t *upcase,
                            const uint8_t *a_u16, uint8_t a_len,
                            const uint8_t *b_u16, uint8_t b_len) {
    uint8_t n = a_len < b_len ? a_len : b_len;
    for (uint8_t i = 0; i < n; i++) {
        uint16_t ca = rd_le16(upcase + (size_t)rd_le16(a_u16 + i * 2U) * 2U);
        uint16_t cb = rd_le16(upcase + (size_t)rd_le16(b_u16 + i * 2U) * 2U);
        if (ca != cb) return (ca < cb) ? -1 : 1;
    }
    if (a_len != b_len) return (a_len < b_len) ? -1 : 1;
    return 0;
}

static void write_aligned_mbr(int fd, uint64_t disk_bytes, uint32_t start_lba, uint32_t *out_part_sectors) {
    uint8_t mbr[512];
    memset(mbr, 0, sizeof(mbr));
    uint64_t total_sectors = disk_bytes / 512ULL;
    CHECK(total_sectors > start_lba);
    uint64_t ps64 = total_sectors - start_lba;
    uint32_t ps = (ps64 > UINT32_MAX) ? UINT32_MAX : (uint32_t)ps64;
    wr_le32(mbr + 440, 0x56494D42U);
    mbr[446] = 0x80U;
    mbr[447] = 32U; mbr[448] = 33U; mbr[449] = 0U;
    mbr[450] = 0x07U;
    mbr[451] = 0xFEU; mbr[452] = 0xFFU; mbr[453] = 0xFFU;
    wr_le32(mbr + 454, start_lba);
    wr_le32(mbr + 458, ps);
    mbr[510] = 0x55U; mbr[511] = 0xAAU;
    pwrite_exact(fd, mbr, sizeof(mbr), 0);
    CHECK(ftruncate(fd, (off_t)disk_bytes) == 0);
    *out_part_sectors = ps;
}

typedef struct {
    uint64_t lcn;
    uint64_t len;
} AllocExtent;

static void verify_disk_size(uint64_t disk_bytes, const char *label, const char *tag, bool test_qcow2_convert) {
    char raw_path[256];
    snprintf(raw_path, sizeof(raw_path), "/tmp/vim-ntfs-test-%s-%d.raw", tag, (int)getpid());
    unlink(raw_path);

    int fd = open(raw_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0);

    const uint32_t part_start_lba = 2048U;
    uint32_t part_sectors = 0;
    write_aligned_mbr(fd, disk_bytes, part_start_lba, &part_sectors);

    char err[256] = {0};
    bool ok = VIMNTFSFormatPartitionInFD(fd, part_start_lba, part_sectors, label, err, sizeof(err));
    if (!ok) {
        fprintf(stderr, "Format failed for %s: %s\n", tag, err);
    }
    CHECK(ok);

    const uint64_t part_off = (uint64_t)part_start_lba * 512ULL;
    const uint64_t exp_total_sectors = (uint64_t)part_sectors - 1ULL;
    const uint64_t total_clusters = exp_total_sectors / 8ULL;

    /* 1. Verify Boot Sector & Backup Boot Sector */
    uint8_t bs[512], bbs[512], boot_rest[8192 - 512];
    pread_exact(fd, bs, 512, part_off);
    pread_exact(fd, bbs, 512, part_off + ((uint64_t)part_sectors - 1ULL) * 512ULL);
    pread_exact(fd, boot_rest, sizeof(boot_rest), part_off + 512ULL);
    CHECK(memcmp(bs, bbs, 512) == 0);
    for (size_t i = 0; i < sizeof(boot_rest); i++) CHECK(boot_rest[i] == 0);

    CHECK(bs[0] == 0xEB && bs[1] == 0x52 && bs[2] == 0x90);
    CHECK(memcmp(bs + 3, "NTFS    ", 8) == 0);
    CHECK(rd_le16(bs + 11) == 512U);
    CHECK(bs[13] == 8U);
    CHECK(bs[21] == 0xF8U);
    CHECK(rd_le16(bs + 24) == 63U);
    CHECK(rd_le16(bs + 26) == 255U);
    CHECK(rd_le32(bs + 28) == part_start_lba);
    CHECK(bs[36] == 0x80U && bs[38] == 0x80U);
    CHECK(rd_le64(bs + 40) == exp_total_sectors);
    uint64_t mft_lcn = rd_le64(bs + 48);
    uint64_t mftmirr_lcn = rd_le64(bs + 56);
    CHECK((int8_t)bs[64] == -10);
    CHECK(bs[68] == 1U);
    CHECK(rd_le64(bs + 72) != 0ULL);
    CHECK(bs[510] == 0x55U && bs[511] == 0xAAU);

    /* 2. Verify $MFTMirr exact match to raw MFT #0..#3 (with fixups applied) */
    uint8_t mft_raw[64 * 1024];
    uint8_t mftmirr_raw[4096];
    pread_exact(fd, mft_raw, sizeof(mft_raw), part_off + mft_lcn * 4096ULL);
    pread_exact(fd, mftmirr_raw, sizeof(mftmirr_raw), part_off + mftmirr_lcn * 4096ULL);
    CHECK(memcmp(mft_raw, mftmirr_raw, 4096) == 0);

    /* 3. Verify all 64 MFT records + collect all allocated cluster extents + $FILE_NAMEs */
    AllocExtent extents[32];
    size_t extent_cnt = 0;

    uint8_t mft_restored[64][1024];
    uint8_t fn_copy[64][128];
    uint32_t fn_len[64];
    memset(fn_len, 0, sizeof(fn_len));

    uint64_t attrdef_lcn = 0, upcase_lcn = 0, sds_lcn = 0, root_indx_lcn = 0;
    uint64_t bitmap_lcn = 0, bitmap_clusters = 0, bitmap_real = 0, bitmap_alloc = 0;
    uint64_t logfile_lcn = 0, logfile_clusters = 0;
    uint64_t mft_bm_lcn = 0;

    for (uint32_t i = 0; i < 64U; i++) {
        bool should_alloc = (i <= 15U) || (i >= 24U && i <= 26U);
        memcpy(mft_restored[i], mft_raw + i * 1024U, 1024U);
        if (!should_alloc) {
            for (size_t k = 0; k < 1024U; k++) CHECK(mft_restored[i][k] == 0);
            continue;
        }
        CHECK(restore_usa(mft_restored[i], 1024U, "FILE", 0x30U, 3U));
        CHECK(rd_le32(mft_restored[i] + 0x2C) == i);
        uint16_t flags = rd_le16(mft_restored[i] + 0x16);
        CHECK((flags & 1U) != 0);
        uint32_t used = rd_le32(mft_restored[i] + 0x18);
        CHECK(used <= 1024U && (used & 7U) == 0);

        uint32_t ao = rd_le16(mft_restored[i] + 0x14);
        uint32_t prev_type = 0;
        bool saw_end = false;
        while (ao + 8U <= 1024U) {
            uint32_t at = rd_le32(mft_restored[i] + ao);
            if (at == 0xFFFFFFFFU) {
                CHECK(ao + 8U == used);
                saw_end = true;
                break;
            }
            CHECK(at >= prev_type);
            prev_type = at;
            uint32_t al = rd_le32(mft_restored[i] + ao + 4U);
            CHECK(al >= 24U && (al & 7U) == 0 && ao + al <= 1024U);
            uint8_t nr = mft_restored[i][ao + 8U];
            uint8_t nlen = mft_restored[i][ao + 9U];
            uint16_t noff = rd_le16(mft_restored[i] + ao + 10U);
            char aname[32] = {0};
            for (uint8_t c = 0; c < nlen && c < 31U; c++) {
                aname[c] = (char)rd_le16(mft_restored[i] + ao + noff + c * 2U);
            }
            if (nr == 0) {
                uint32_t vl = rd_le32(mft_restored[i] + ao + 16U);
                uint16_t vo = rd_le16(mft_restored[i] + ao + 20U);
                CHECK(vo + vl <= al);
                if (at == 0x10U) {
                    CHECK(vl == 72U);
                    uint32_t sid = rd_le32(mft_restored[i] + ao + vo + 52U);
                    CHECK(sid == 0x100U || sid == 0x101U || sid == 0x102U);
                } else if (at == 0x30U) {
                    CHECK(mft_restored[i][ao + 22U] == 1U); /* indexed */
                    CHECK(vl <= sizeof(fn_copy[i]));
                    memcpy(fn_copy[i], mft_restored[i] + ao + vo, vl);
                    fn_len[i] = vl;
                } else if (i == 3U && at == 0x60U) {
                    size_t exp_chars = label ? strlen(label) : 0U;
                    CHECK(vl == exp_chars * 2U);
                    for (size_t c = 0; c < exp_chars; c++) {
                        CHECK(rd_le16(mft_restored[i] + ao + vo + c * 2U) == (uint16_t)(unsigned char)label[c]);
                    }
                } else if (i == 3U && at == 0x70U) {
                    CHECK(vl == 12U);
                    CHECK(mft_restored[i][ao + vo + 8U] == 3U);
                    CHECK(mft_restored[i][ao + vo + 9U] == 1U);
                    CHECK(rd_le16(mft_restored[i] + ao + vo + 10U) == 0U);
                }
            } else {
                uint16_t mp_off = rd_le16(mft_restored[i] + ao + 32U);
                uint64_t evcn = rd_le64(mft_restored[i] + ao + 24U);
                uint64_t asz = rd_le64(mft_restored[i] + ao + 40U);
                uint64_t rsz = rd_le64(mft_restored[i] + ao + 48U);
                uint64_t isz = rd_le64(mft_restored[i] + ao + 56U);
                DecodedRun runs[4];
                size_t rc = decode_runlist_strict(mft_restored[i] + ao + mp_off, al - mp_off, runs, 4);
                CHECK(rc == 1U);
                CHECK((uint64_t)runs[0].len == evcn + 1ULL);
                if (!runs[0].is_sparse) {
                    CHECK(extent_cnt < 32U);
                    extents[extent_cnt++] = (AllocExtent){(uint64_t)runs[0].lcn, (uint64_t)runs[0].len};
                }
                if (i == 0U && at == 0xB0U) mft_bm_lcn = (uint64_t)runs[0].lcn;
                if (i == 2U && at == 0x80U) { logfile_lcn = (uint64_t)runs[0].lcn; logfile_clusters = (uint64_t)runs[0].len; }
                if (i == 4U && at == 0x80U) { attrdef_lcn = (uint64_t)runs[0].lcn; CHECK(rsz == 2560ULL); }
                if (i == 5U && at == 0xA0U) root_indx_lcn = (uint64_t)runs[0].lcn;
                if (i == 6U && at == 0x80U) {
                    bitmap_lcn = (uint64_t)runs[0].lcn;
                    bitmap_clusters = (uint64_t)runs[0].len;
                    bitmap_real = rsz;
                    bitmap_alloc = asz;
                }
                if (i == 7U && at == 0x80U) { CHECK(!runs[0].is_sparse && runs[0].lcn == 0 && runs[0].len == 2); }
                if (i == 8U && at == 0x80U && strcmp(aname, "$Bad") == 0) {
                    CHECK(runs[0].is_sparse);
                    CHECK((uint64_t)runs[0].len == total_clusters);
                    CHECK(asz == total_clusters * 4096ULL && rsz == total_clusters * 4096ULL && isz == 0ULL);
                }
                if (i == 9U && at == 0x80U && strcmp(aname, "$SDS") == 0) {
                    sds_lcn = (uint64_t)runs[0].lcn;
                    CHECK(runs[0].len == 65);
                    CHECK(rsz > 0x40000ULL && rsz < 0x41000ULL && isz == rsz);
                }
                if (i == 10U && at == 0x80U) { upcase_lcn = (uint64_t)runs[0].lcn; CHECK(runs[0].len == 32); }
            }
            ao += al;
        }
        CHECK(saw_end);
    }

    /* 4. Verify $MFT:$BITMAP exact bits */
    uint8_t mft_bm[4096];
    pread_exact(fd, mft_bm, sizeof(mft_bm), part_off + mft_bm_lcn * 4096ULL);
    CHECK(mft_bm[0] == 0xFFU && mft_bm[1] == 0xFFU && mft_bm[2] == 0x00U && mft_bm[3] == 0x07U);
    for (size_t i = 4; i < 4096U; i++) CHECK(mft_bm[i] == 0);

    /* 5. Verify $AttrDef and $UpCase SHA-256 byte-for-byte against Windows XP! */
    uint8_t attrdef[4096];
    pread_exact(fd, attrdef, sizeof(attrdef), part_off + attrdef_lcn * 4096ULL);
    char attrdef_sha[65];
    sha256_hex(attrdef, 2560, attrdef_sha);
    CHECK(strcmp(attrdef_sha, "d7de5b1b2f79f45f235ceb1adbc46908ed64eae174eb90ed66aefe5f25165da3") == 0);
    for (size_t i = 2560; i < 4096; i++) CHECK(attrdef[i] == 0);

    uint8_t *upcase = (uint8_t *)malloc(131072);
    CHECK(upcase != NULL);
    pread_exact(fd, upcase, 131072, part_off + upcase_lcn * 4096ULL);
    char upcase_sha[65];
    sha256_hex(upcase, 131072, upcase_sha);
    CHECK(strcmp(upcase_sha, "19442bdd7623101de9e217a943b103283406ff96d332f6e7ca4e1fe06e111a53") == 0);

    /* 6. Verify $LogFile filled with 0xFF */
    uint8_t lf_check[4096];
    for (uint64_t c = 0; c < logfile_clusters; c++) {
        pread_exact(fd, lf_check, sizeof(lf_check), part_off + (logfile_lcn + c) * 4096ULL);
        for (size_t k = 0; k < sizeof(lf_check); k++) CHECK(lf_check[k] == 0xFFU);
    }

    /* 7. Verify $Secure:$SDS mirror + hashes + $SDH/$SII sort order */
    uint8_t sds_p[4096], sds_m[4096];
    pread_exact(fd, sds_p, 4096, part_off + sds_lcn * 4096ULL);
    pread_exact(fd, sds_m, 4096, part_off + (sds_lcn + 64ULL) * 4096ULL);
    CHECK(memcmp(sds_p, sds_m, 4096) == 0);
    uint32_t sds_off = 0;
    for (int k = 0; k < 3; k++) {
        uint32_t h = rd_le32(sds_p + sds_off);
        uint32_t sid = rd_le32(sds_p + sds_off + 4U);
        uint64_t soff = rd_le64(sds_p + sds_off + 8U);
        uint32_t slen = rd_le32(sds_p + sds_off + 16U);
        CHECK(sid == (uint32_t)(0x100 + k));
        CHECK(soff == sds_off);
        CHECK(slen > 20U && sds_off + slen <= 4096U);
        CHECK(calc_sd_hash(sds_p + sds_off + 20U, slen - 20U) == h);
        sds_off = (sds_off + slen + 15U) & ~15U;
    }

    /* 8. Verify Root "." $I30 INDX block USA fixups, $UpCase sort order, and exact $FILE_NAME match */
    uint8_t root_indx[4096];
    pread_exact(fd, root_indx, 4096, part_off + root_indx_lcn * 4096ULL);
    CHECK(restore_usa(root_indx, 4096, "INDX", 0x28U, 9U));
    uint32_t eoff = rd_le32(root_indx + 0x18);
    uint32_t elen_tot = rd_le32(root_indx + 0x1C);
    uint32_t pos = 0x18U + eoff;
    uint32_t end_pos = 0x18U + elen_tot;
    const uint8_t *prev_u16 = NULL;
    uint8_t prev_ulen = 0;
    uint32_t seen_mask = 0;
    int root_count = 0;
    while (pos < end_pos) {
        uint64_t mref = rd_le64(root_indx + pos);
        uint16_t elen = rd_le16(root_indx + pos + 8U);
        uint16_t klen = rd_le16(root_indx + pos + 10U);
        uint32_t eflags = rd_le32(root_indx + pos + 12U);
        if (eflags & 2U) {
            CHECK(pos + elen == end_pos);
            break;
        }
        uint32_t mft_id = (uint32_t)(mref & 0xFFFFFFFFFFFFULL);
        CHECK(mft_id < 12U);
        seen_mask |= (1U << mft_id);
        CHECK(klen == fn_len[mft_id]);
        CHECK(memcmp(root_indx + pos + 16U, fn_copy[mft_id], klen) == 0);
        const uint8_t *cur_u16 = root_indx + pos + 16U + 66U;
        uint8_t cur_ulen = root_indx[pos + 16U + 64U];
        if (prev_u16) {
            CHECK(cmp_utf16_upcase(upcase, prev_u16, prev_ulen, cur_u16, cur_ulen) < 0);
        }
        prev_u16 = cur_u16;
        prev_ulen = cur_ulen;
        root_count++;
        pos += elen;
    }
    CHECK(root_count == 12 && seen_mask == 0xFFFU);

    /* 9. Verify $Extend ($11) $I30 entries ($ObjId, $Quota, $Reparse) in $UpCase order */
    {
        uint32_t ao = rd_le16(mft_restored[11] + 0x14);
        bool checked_extend_ir = false;
        while (ao + 8U <= 1024U) {
            uint32_t at = rd_le32(mft_restored[11] + ao);
            if (at == 0xFFFFFFFFU) break;
            uint32_t al = rd_le32(mft_restored[11] + ao + 4U);
            if (at == 0x90U) {
                uint32_t vl = rd_le32(mft_restored[11] + ao + 16U);
                uint16_t vo = rd_le16(mft_restored[11] + ao + 20U);
                const uint8_t *ir = mft_restored[11] + ao + vo;
                uint32_t ie_off = 16U + rd_le32(ir + 16U);
                uint32_t ie_end = 16U + rd_le32(ir + 20U);
                CHECK(ie_end == vl);
                uint32_t p = ie_off;
                const uint8_t *eprev = NULL;
                uint8_t eprev_len = 0;
                uint32_t expected_ids[3] = {25U, 24U, 26U};
                int ecnt = 0;
                while (p < ie_end) {
                    uint64_t mref = rd_le64(ir + p);
                    uint16_t elen = rd_le16(ir + p + 8U);
                    uint16_t klen = rd_le16(ir + p + 10U);
                    uint32_t eflags = rd_le32(ir + p + 12U);
                    if (eflags & 2U) { CHECK(p + elen == ie_end); break; }
                    CHECK(ecnt < 3);
                    uint32_t id = (uint32_t)(mref & 0xFFFFFFFFFFFFULL);
                    CHECK(id == expected_ids[ecnt]);
                    CHECK(klen == fn_len[id] && memcmp(ir + p + 16U, fn_copy[id], klen) == 0);
                    const uint8_t *cu = ir + p + 16U + 66U;
                    uint8_t cl = ir[p + 16U + 64U];
                    if (eprev) CHECK(cmp_utf16_upcase(upcase, eprev, eprev_len, cu, cl) < 0);
                    eprev = cu; eprev_len = cl;
                    ecnt++;
                    p += elen;
                }
                CHECK(ecnt == 3);
                checked_extend_ir = true;
            }
            ao += al;
        }
        CHECK(checked_extend_ir);
    }

    /* 10. Verify $Secure (#9) $SDH (sorted by hash, id) and $SII (sorted by id) */
    {
        uint32_t ao = rd_le16(mft_restored[9] + 0x14);
        bool checked_sdh = false, checked_sii = false;
        while (ao + 8U <= 1024U) {
            uint32_t at = rd_le32(mft_restored[9] + ao);
            if (at == 0xFFFFFFFFU) break;
            uint32_t al = rd_le32(mft_restored[9] + ao + 4U);
            if (at == 0x90U) {
                uint8_t nlen = mft_restored[9][ao + 9U];
                uint16_t noff = rd_le16(mft_restored[9] + ao + 10U);
                char nm[8] = {0};
                for (uint8_t c = 0; c < nlen && c < 7U; c++) nm[c] = (char)rd_le16(mft_restored[9] + ao + noff + c * 2U);
                uint32_t vl = rd_le32(mft_restored[9] + ao + 16U);
                uint16_t vo = rd_le16(mft_restored[9] + ao + 20U);
                const uint8_t *ir = mft_restored[9] + ao + vo;
                uint32_t p = 16U + rd_le32(ir + 16U);
                uint32_t endp = 16U + rd_le32(ir + 20U);
                CHECK(endp == vl);
                int cnt = 0;
                uint32_t prev_h = 0, prev_id = 0;
                while (p < endp) {
                    uint16_t elen = rd_le16(ir + p + 8U);
                    uint32_t eflags = rd_le32(ir + p + 12U);
                    if (eflags & 2U) { CHECK(p + elen == endp); break; }
                    if (strcmp(nm, "$SDH") == 0) {
                        uint32_t kh = rd_le32(ir + p + 16U);
                        uint32_t kid = rd_le32(ir + p + 20U);
                        if (cnt > 0) CHECK(kh > prev_h || (kh == prev_h && kid > prev_id));
                        prev_h = kh; prev_id = kid;
                        checked_sdh = true;
                    } else if (strcmp(nm, "$SII") == 0) {
                        uint32_t kid = rd_le32(ir + p + 16U);
                        if (cnt > 0) CHECK(kid > prev_id);
                        prev_id = kid;
                        checked_sii = true;
                    }
                    cnt++;
                    p += elen;
                }
                CHECK(cnt == 3);
            }
            ao += al;
        }
        CHECK(checked_sdh && checked_sii);
    }

    /* 11. Verify NO overlapping cluster extents & EXACT $Bitmap accounting across ENTIRE volume! */
    CHECK(bitmap_clusters > 0 && bitmap_clusters * 4096ULL == bitmap_alloc && bitmap_real <= bitmap_alloc);
    for (size_t a = 0; a < extent_cnt; a++) {
        CHECK(extents[a].lcn + extents[a].len <= total_clusters);
        for (size_t b = a + 1; b < extent_cnt; b++) {
            bool disjoint = (extents[a].lcn + extents[a].len <= extents[b].lcn) ||
                            (extents[b].lcn + extents[b].len <= extents[a].lcn);
            CHECK(disjoint);
        }
    }
    uint8_t *bm = (uint8_t *)malloc((size_t)bitmap_alloc);
    CHECK(bm != NULL);
    pread_exact(fd, bm, (size_t)bitmap_alloc, part_off + bitmap_lcn * 4096ULL);
    uint8_t *exp_bm = (uint8_t *)calloc(1, (size_t)bitmap_alloc);
    CHECK(exp_bm != NULL);
    for (size_t a = 0; a < extent_cnt; a++) {
        for (uint64_t c = extents[a].lcn; c < extents[a].lcn + extents[a].len; c++) {
            exp_bm[c / 8ULL] |= (uint8_t)(1U << (c % 8ULL));
        }
    }
    for (uint64_t c = total_clusters; c < bitmap_real * 8ULL; c++) {
        exp_bm[c / 8ULL] |= (uint8_t)(1U << (c % 8ULL));
    }
    CHECK(memcmp(bm, exp_bm, (size_t)bitmap_alloc) == 0);
    free(bm);
    free(exp_bm);
    free(upcase);
    close(fd);

    /* 10. Verify VIMGuestDiskScanner scans RAW cleanly */
    VIMGuestExeList list;
    CHECK(vim_scan_guest_disk_exes(raw_path, "raw", &list));
    CHECK(list.ntfs_partitions_scanned == 1U);
    CHECK(list.mft_records_scanned >= 15ULL);
    CHECK(list.count == 0U);
    CHECK(list.error[0] == '\0');
    vim_free_guest_exe_list(&list);

    /* 11. Optional QCOW2 sparse conversion check (for 64 GiB) */
    if (test_qcow2_convert) {
        const char *qimg_paths[] = {
            "/Applications/ChimeraVM.app/Contents/Resources/Runtime/bin/qemu-img",
            "/opt/homebrew/bin/qemu-img",
            "/usr/local/bin/qemu-img",
            "/opt/homebrew/share/android-commandlinetools/emulator/qemu-img",
        };
        const char *qimg = NULL;
        for (size_t i = 0; i < sizeof(qimg_paths) / sizeof(qimg_paths[0]); i++) {
            if (access(qimg_paths[i], X_OK) == 0) { qimg = qimg_paths[i]; break; }
        }
        CHECK(qimg != NULL);

        char qcow_path[256];
        snprintf(qcow_path, sizeof(qcow_path), "/tmp/vim-ntfs-test-%s-%d.qcow2", tag, (int)getpid());
        unlink(qcow_path);

        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            execl(qimg, qimg, "convert", "-f", "raw", "-O", "qcow2", raw_path, qcow_path, (char *)NULL);
            _exit(127);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

        struct stat st;
        CHECK(stat(qcow_path, &st) == 0);
        printf("  [%s] 64 GiB sparse QCOW2 size: %lld bytes (%.2f MiB)\n",
               tag, (long long)st.st_size, (double)st.st_size / (1024.0 * 1024.0));
        CHECK(st.st_size > 0 && st.st_size < (8LL << 20));

        CHECK(vim_scan_guest_disk_exes(qcow_path, "qcow2", &list));
        CHECK(list.ntfs_partitions_scanned == 1U);
        CHECK(list.mft_records_scanned >= 15ULL);
        CHECK(list.count == 0U);
        vim_free_guest_exe_list(&list);

        unlink(qcow_path);
    }

    unlink(raw_path);
    printf("PASS [%s]: %llu MiB NTFS 3.1 verified (mft_lcn=%llu mftmirr_lcn=%llu extents=%zu)\n",
           tag, (unsigned long long)(disk_bytes >> 20),
           (unsigned long long)mft_lcn, (unsigned long long)mftmirr_lcn, extent_cnt);
}

static void test_error_handling_and_dirty_scrub(void) {
    char err[256] = {0};
    CHECK(!VIMNTFSFormatPartitionInFD(-1, 2048, 65536, "Windows XP", err, sizeof(err)));
    CHECK(err[0] != '\0');

    char path[256];
    snprintf(path, sizeof(path), "/tmp/vim-ntfs-dirty-%d.raw", (int)getpid());
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0);

    CHECK(!VIMNTFSFormatPartitionInFD(fd, 2048, 1024, "Windows XP", err, sizeof(err)));
    CHECK(!VIMNTFSFormatPartitionInFD(fd, (uint64_t)UINT32_MAX + 1ULL, 65536, "Windows XP", err, sizeof(err)));

    /* Dirty pre-filled disk (64 MiB): fill first 4 MiB of partition with 0xA5 to ensure zero-scrubbing works */
    uint64_t disk_bytes = 64ULL << 20;
    uint32_t part_sectors = 0;
    write_aligned_mbr(fd, disk_bytes, 2048U, &part_sectors);
    uint8_t dirty[65536];
    memset(dirty, 0xA5, sizeof(dirty));
    for (uint64_t off = 0; off < (4ULL << 20); off += sizeof(dirty)) {
        pwrite_exact(fd, dirty, sizeof(dirty), 2048ULL * 512ULL + off);
    }
    CHECK(VIMNTFSFormatPartitionInFD(fd, 2048U, part_sectors, NULL, err, sizeof(err)));

    /* Verify middle clusters of $Secure:$SDS (offset 0x1000..0x3FFFF inside $SDS at LCN 35) are all 0x00! */
    uint8_t check_zero[4096];
    pread_exact(fd, check_zero, sizeof(check_zero), 2048ULL * 512ULL + 36ULL * 4096ULL);
    for (size_t i = 0; i < sizeof(check_zero); i++) CHECK(check_zero[i] == 0);
    close(fd);
    unlink(path);
    printf("PASS [error-and-dirty-scrub]: negative validation & dirty disk zeroing verified\n");
}

int main(void) {
    test_error_handling_and_dirty_scrub();
    verify_disk_size(128ULL << 20, "Windows XP", "128MiB", false);
    verify_disk_size(4ULL << 30,   "Windows XP", "4GiB",   false);
    verify_disk_size(64ULL << 30,  "Windows XP", "64GiB",  true);
    printf("ALL XP NTFS 3.1 FORMATTER TESTS PASSED!\n");
    return 0;
}
