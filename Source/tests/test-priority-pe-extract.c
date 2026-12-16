// Unit test for VIMGuestDiskExtractPriorityPageHashes + HVDBT aot_hash_page / aot_priority_load_file integration.
// Builds synthetic RAW and QCOW2 MBR+NTFS disk images containing real PE32+ (fragmented non-resident + resident)
// and PE32 executables, extracts HVPRIO01 sidecars, and proves bit-exact XXH64 match against CEngine aot_hash_page().
#include "VIMGuestDiskScanner.h"
#include "aot_cache.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void wr_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr_le64(uint8_t *p, uint64_t v) { wr_le32(p, (uint32_t)v); wr_le32(p + 4, (uint32_t)(v >> 32)); }
static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void wr_be64(uint8_t *p, uint64_t v) { wr_be32(p, (uint32_t)(v >> 32)); wr_be32(p + 4, (uint32_t)v); }

static void fill_pattern_code(uint8_t *dst, size_t len, uint8_t seed) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (uint8_t)((seed * 31U + (uint32_t)i * 17U) ^ 0x90U);
        if (dst[i] == 0) dst[i] = 0x90;
    }
}

// Build a PE32+ executable with:
//   - .text at RVA 0x1000, VirtualSize=0x3200, SizeOfRawData=0x3400, PointerToRawData=0x400:
//       page 0 (0x0000..0x0FFF): patterned code
//       page 1 (0x1000..0x1FFF): ALL ZEROS (must be skipped!)
//       page 2 (0x2000..0x2FFF): patterned code
//       page 3 (0x3000..0x31FF): 0x200 bytes code + 0x200 sentinel past VirtualSize (must be zero-padded at 0x200..0xFFF!)
//   - .rdata at RVA 0x5000, non-executable (must be skipped!)
static uint8_t *build_pe64(size_t *out_len,
                           uint8_t exp_page0[4096],
                           uint8_t exp_page2[4096],
                           uint8_t exp_page3[4096]) {
    const size_t total = 0x400 + 0x3400 + 0x1000;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    CHECK(buf != NULL);

    // DOS header
    buf[0] = 'M'; buf[1] = 'Z';
    wr_le32(buf + 60, 0x80); // e_lfanew

    // PE + COFF header at 0x80
    uint8_t *pe = buf + 0x80;
    memcpy(pe, "PE\0\0", 4);
    wr_le16(pe + 4, 0x8664); // AMD64
    wr_le16(pe + 6, 2);      // NumberOfSections
    wr_le16(pe + 20, 0xF0);  // SizeOfOptionalHeader (PE32+ standard = 240)

    // OptionalHeader at 0x98
    uint8_t *opt = pe + 24;
    wr_le16(opt + 0, 0x020B);   // PE32+
    wr_le32(opt + 32, 0x1000);  // SectionAlignment
    wr_le32(opt + 36, 0x0200);  // FileAlignment
    wr_le32(opt + 56, 0x6000);  // SizeOfImage
    wr_le32(opt + 60, 0x0400);  // SizeOfHeaders

    // Section 0: .text
    uint8_t *s0 = opt + 0xF0;
    memcpy(s0, ".text\0\0\0", 8);
    wr_le32(s0 + 8, 0x3200);       // VirtualSize
    wr_le32(s0 + 12, 0x1000);      // VirtualAddress
    wr_le32(s0 + 16, 0x3400);      // SizeOfRawData
    wr_le32(s0 + 20, 0x0400);      // PointerToRawData
    wr_le32(s0 + 36, 0x60000020U); // CODE | EXECUTE | READ

    // Section 1: .rdata (non-executable)
    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata\0\0", 8);
    wr_le32(s1 + 8, 0x1000);
    wr_le32(s1 + 12, 0x5000);
    wr_le32(s1 + 16, 0x1000);
    wr_le32(s1 + 20, 0x3800);
    wr_le32(s1 + 36, 0x40000040U); // INITIALIZED_DATA | READ

    uint8_t *text = buf + 0x400;
    fill_pattern_code(text + 0x0000, 4096, 0x11);
    memset(text + 0x1000, 0, 4096); // all-zero page!
    fill_pattern_code(text + 0x2000, 4096, 0x33);
    fill_pattern_code(text + 0x3000, 0x200, 0x55);
    // Sentinel past VirtualSize (0x3200..0x33FF) in raw file; Windows zero-pads past VirtualSize
    memset(text + 0x3200, 0xCC, 0x200);

    // Non-executable .rdata bytes
    fill_pattern_code(buf + 0x3800, 4096, 0x99);

    memcpy(exp_page0, text + 0x0000, 4096);
    memcpy(exp_page2, text + 0x2000, 4096);
    memset(exp_page3, 0, 4096);
    memcpy(exp_page3, text + 0x3000, 0x200);

    *out_len = total;
    return buf;
}

// Build a PE32 (32-bit x86) executable with 1 executable page.
static uint8_t *build_pe32(size_t *out_len, uint8_t exp_page[4096], uint8_t seed) {
    const size_t total = 0x400 + 0x1000;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    CHECK(buf != NULL);
    buf[0] = 'M'; buf[1] = 'Z';
    wr_le32(buf + 60, 0x80);
    uint8_t *pe = buf + 0x80;
    memcpy(pe, "PE\0\0", 4);
    wr_le16(pe + 4, 0x014C); // i386
    wr_le16(pe + 6, 1);
    wr_le16(pe + 20, 0xE0);  // PE32 optional header = 224
    uint8_t *opt = pe + 24;
    wr_le16(opt + 0, 0x010B); // PE32
    wr_le32(opt + 32, 0x1000);
    wr_le32(opt + 36, 0x0200);
    wr_le32(opt + 56, 0x2000);
    wr_le32(opt + 60, 0x0400);
    uint8_t *s0 = opt + 0xE0;
    memcpy(s0, ".text\0\0\0", 8);
    wr_le32(s0 + 8, 0x0800);
    wr_le32(s0 + 12, 0x1000);
    wr_le32(s0 + 16, 0x0800);
    wr_le32(s0 + 20, 0x0400);
    wr_le32(s0 + 36, 0x20000000U); // IMAGE_SCN_MEM_EXECUTE only

    fill_pattern_code(buf + 0x400, 0x0800, seed);
    memset(exp_page, 0, 4096);
    memcpy(exp_page, buf + 0x400, 0x0800);
    *out_len = total;
    return buf;
}

// Build a tiny resident PE32+ executable (<= 480 bytes, SectionAlignment=0x200 low-alignment raw map).
static uint8_t *build_tiny_resident_pe64(size_t *out_len, uint8_t exp_page[4096]) {
    const size_t total = 448;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    CHECK(buf != NULL);
    buf[0] = 'M'; buf[1] = 'Z';
    wr_le32(buf + 60, 0x40);
    uint8_t *pe = buf + 0x40;
    memcpy(pe, "PE\0\0", 4);
    wr_le16(pe + 4, 0x8664);
    wr_le16(pe + 6, 1);
    wr_le16(pe + 20, 112); // compact OptionalHeader >= 68
    uint8_t *opt = pe + 24;
    wr_le16(opt + 0, 0x020B);
    wr_le32(opt + 32, 0x0200); // low alignment (< 4096 -> raw 1:1 map)
    wr_le32(opt + 36, 0x0200);
    wr_le32(opt + 56, 0x0200);
    wr_le32(opt + 60, 0x0100);
    uint8_t *s0 = opt + 112; // offset 0x40 + 24 + 112 = 0xC8 (200)
    memcpy(s0, ".text\0\0\0", 8);
    wr_le32(s0 + 8, 128);
    wr_le32(s0 + 12, 0x100);
    wr_le32(s0 + 16, 128);
    wr_le32(s0 + 20, 0x100);
    wr_le32(s0 + 36, 0x60000020U);
    fill_pattern_code(buf + 0x100, 128, 0x77);

    memset(exp_page, 0, 4096);
    memcpy(exp_page, buf, total);
    *out_len = total;
    return buf;
}

static void finalize_mft_fixup(uint8_t *rec, uint32_t rec_size, uint16_t usn) {
    uint16_t usa_off = 48;
    uint16_t usa_cnt = (uint16_t)(1 + rec_size / 512);
    wr_le16(rec + 4, usa_off);
    wr_le16(rec + 6, usa_cnt);
    wr_le16(rec + usa_off, usn);
    for (uint16_t i = 1; i < usa_cnt; i++) {
        uint32_t end = (uint32_t)i * 512;
        rec[usa_off + i * 2] = rec[end - 2];
        rec[usa_off + i * 2 + 1] = rec[end - 1];
        wr_le16(rec + end - 2, usn);
    }
}

static size_t append_fn_attr(uint8_t *rec, size_t off, uint64_t parent_id, const char *name, uint64_t fsize) {
    size_t nlen = strlen(name);
    uint32_t vlen = (uint32_t)(66 + nlen * 2);
    uint32_t alen = (24 + vlen + 7U) & ~7U;
    uint8_t *a = rec + off;
    wr_le32(a + 0, 0x30); // $FILE_NAME
    wr_le32(a + 4, alen);
    a[8] = 0;  // resident
    a[9] = 0;  // no attr name
    wr_le32(a + 16, vlen);
    wr_le16(a + 20, 24);
    uint8_t *fn = a + 24;
    wr_le64(fn + 0, parent_id);
    wr_le64(fn + 48, fsize);
    fn[64] = (uint8_t)nlen;
    fn[65] = 3; // Win32+DOS
    for (size_t i = 0; i < nlen; i++) wr_le16(fn + 66 + i * 2, (uint8_t)name[i]);
    return off + alen;
}

static size_t append_res_data_attr(uint8_t *rec, size_t off, const uint8_t *data, size_t len) {
    uint32_t alen = (uint32_t)((24 + len + 7U) & ~7U);
    uint8_t *a = rec + off;
    wr_le32(a + 0, 0x80);
    wr_le32(a + 4, alen);
    a[8] = 0;
    a[9] = 0;
    wr_le32(a + 16, (uint32_t)len);
    wr_le16(a + 20, 24);
    memcpy(a + 24, data, len);
    return off + alen;
}

// Encodes 1 or 2 data runs (lcn0, len0), optionally (lcn1, len1)
static size_t append_nonres_data_attr(uint8_t *rec, size_t off, uint64_t real_size,
                                      uint64_t lcn0, uint64_t len0,
                                      uint64_t lcn1, uint64_t len1) {
    uint8_t runs[32];
    size_t rpos = 0;
    // Run 0: 1-byte len, 2-byte signed offset
    runs[rpos++] = 0x21;
    runs[rpos++] = (uint8_t)len0;
    wr_le16(runs + rpos, (uint16_t)lcn0); rpos += 2;
    uint64_t total_c = len0;
    if (len1 > 0) {
        int16_t delta = (int16_t)((int64_t)lcn1 - (int64_t)lcn0);
        runs[rpos++] = 0x21;
        runs[rpos++] = (uint8_t)len1;
        wr_le16(runs + rpos, (uint16_t)delta); rpos += 2;
        total_c += len1;
    }
    runs[rpos++] = 0x00;

    uint32_t alen = (uint32_t)((64 + rpos + 7U) & ~7U);
    uint8_t *a = rec + off;
    wr_le32(a + 0, 0x80);
    wr_le32(a + 4, alen);
    a[8] = 1; // non-resident
    a[9] = 0;
    wr_le64(a + 16, 0);                 // lowest_vcn
    wr_le64(a + 24, total_c - 1);       // highest_vcn
    wr_le16(a + 32, 64);                // runlist offset
    wr_le64(a + 40, total_c * 4096ULL); // alloc size
    wr_le64(a + 48, real_size);
    wr_le64(a + 56, real_size);
    memcpy(a + 64, runs, rpos);
    return off + alen;
}

static void init_mft_rec(uint8_t *rec, uint16_t flags, size_t *out_attr_off) {
    memset(rec, 0, 1024);
    memcpy(rec, "FILE", 4);
    wr_le16(rec + 20, 56); // first attr offset (after USA at 48..54)
    wr_le16(rec + 22, flags);
    *out_attr_off = 56;
}

// Wrap a raw disk image in a minimal valid QCOW2 v3 file (cluster_size = 64 KiB)
static void write_qcow2_from_raw(const char *qcow2_path, const uint8_t *raw, size_t raw_size) {
    const uint32_t cbits = 16;
    const uint32_t csize = 1U << cbits; // 65536
    size_t nclusters = (raw_size + csize - 1) / csize;
    CHECK(nclusters <= 128);

    // Layout: cluster 0 = header, cluster 1 = L1 table, cluster 2 = L2 table, clusters 3.. = data
    size_t file_sz = (3 + nclusters) * csize;
    uint8_t *img = (uint8_t *)calloc(1, file_sz);
    CHECK(img != NULL);

    // QCOW2 v3 header
    img[0] = 'Q'; img[1] = 'F'; img[2] = 'I'; img[3] = 0xfb;
    wr_be32(img + 4, 3);           // version 3
    wr_be32(img + 20, cbits);      // cluster_bits
    wr_be64(img + 24, raw_size);   // virtual_size
    wr_be32(img + 32, 0);          // crypt_method = none
    wr_be32(img + 36, 1);          // l1_size = 1
    wr_be64(img + 40, csize);      // l1_table_offset = cluster 1
    wr_be32(img + 96, 4);          // refcount_order
    wr_be32(img + 100, 104);       // header_length

    // L1[0] -> cluster 2 (L2)
    wr_be64(img + csize, (1ULL << 63) | (2ULL * csize));

    // L2[i] -> cluster (3 + i)
    for (size_t i = 0; i < nclusters; i++) {
        uint64_t off = (uint64_t)(3 + i) * csize;
        wr_be64(img + 2 * csize + i * 8, (1ULL << 63) | off);
        size_t chunk = raw_size - i * csize;
        if (chunk > csize) chunk = csize;
        memcpy(img + off, raw + i * csize, chunk);
    }

    int fd = open(qcow2_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, img, file_sz) == (ssize_t)file_sz);
    close(fd);
    free(img);
}

// Build a PE32 or PE32+ executable or DLL with customizable Import Directory (data_dir[1])
// and Delay-Load Import Directory (data_dir[13]), plus optional padding for cap tests.
static uint8_t *build_pe_with_imports(bool is_pe64,
                                      bool is_dll,
                                      uint8_t code_seed,
                                      const char *const *imports,
                                      size_t imp_cnt,
                                      const char *const *delay_imports,
                                      size_t delay_cnt,
                                      bool delay_legacy_va,
                                      size_t extra_pad_bytes,
                                      size_t *out_len,
                                      uint8_t exp_code_page[4096]) {
    const size_t base_total = 0x1C00; // 0x400 headers + 0x800 .text + 0x1000 .rdata
    const size_t total = base_total + extra_pad_bytes;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    CHECK(buf != NULL);

    buf[0] = 'M'; buf[1] = 'Z';
    wr_le32(buf + 60, 0x80);

    uint8_t *pe = buf + 0x80;
    memcpy(pe, "PE\0\0", 4);
    wr_le16(pe + 4, is_pe64 ? 0x8664U : 0x014CU);
    wr_le16(pe + 6, 2); // .text + .rdata
    uint16_t opt_sz = is_pe64 ? 0xF0U : 0xE0U;
    wr_le16(pe + 20, opt_sz);
    wr_le16(pe + 22, is_dll ? 0x2002U : 0x0002U);

    uint8_t *opt = pe + 24;
    const uint64_t img_base = is_pe64 ? 0x0000000140000000ULL : 0x10000000ULL;
    wr_le16(opt + 0, is_pe64 ? 0x020BU : 0x010BU);
    if (is_pe64) wr_le64(opt + 24, img_base);
    else         wr_le32(opt + 28, (uint32_t)img_base);
    wr_le32(opt + 32, 0x1000); // SectionAlignment
    wr_le32(opt + 36, 0x0200); // FileAlignment
    wr_le32(opt + 56, 0x3000); // SizeOfImage
    wr_le32(opt + 60, 0x0400); // SizeOfHeaders

    size_t dd_cnt_off = is_pe64 ? 108U : 92U;
    size_t dd_base_off = is_pe64 ? 112U : 96U;
    wr_le32(opt + dd_cnt_off, 16);

    if (imp_cnt > 0) {
        wr_le32(opt + dd_base_off + 1 * 8 + 0, 0x2000U); // Import RVA
        wr_le32(opt + dd_base_off + 1 * 8 + 4, (uint32_t)((imp_cnt + 1) * 20));
    }
    if (delay_cnt > 0) {
        wr_le32(opt + dd_base_off + 13 * 8 + 0, 0x2400U); // Delay-Import RVA
        wr_le32(opt + dd_base_off + 13 * 8 + 4, (uint32_t)((delay_cnt + 1) * 32));
    }

    // Section 0: .text at RVA 0x1000, raw 0x400
    uint8_t *s0 = opt + opt_sz;
    memcpy(s0, ".text\0\0\0", 8);
    wr_le32(s0 + 8, 0x0800);
    wr_le32(s0 + 12, 0x1000);
    wr_le32(s0 + 16, 0x0800);
    wr_le32(s0 + 20, 0x0400);
    wr_le32(s0 + 36, 0x60000020U);

    // Section 1: .rdata at RVA 0x2000, raw 0xC00
    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata\0\0", 8);
    wr_le32(s1 + 8, 0x1000);
    wr_le32(s1 + 12, 0x2000);
    wr_le32(s1 + 16, 0x1000);
    wr_le32(s1 + 20, 0x0C00);
    wr_le32(s1 + 36, 0x40000040U);

    // Code bytes
    fill_pattern_code(buf + 0x400, 0x0800, code_seed);
    memset(exp_code_page, 0, 4096);
    memcpy(exp_code_page, buf + 0x400, 0x0800);

    // Populate Import & Delay-Import descriptors + ASCII strings inside .rdata (0xC00..0x1BFF)
    uint8_t *rdata = buf + 0x0C00;
    size_t str_pos = 0x0800; // RVA 0x2800
    for (size_t i = 0; i < imp_cnt; i++) {
        size_t slen = strlen(imports[i]) + 1;
        CHECK(str_pos + slen <= 0x1000);
        memcpy(rdata + str_pos, imports[i], slen);
        uint32_t str_rva = (uint32_t)(0x2000U + str_pos);
        uint8_t *desc = rdata + i * 20;
        wr_le32(desc + 12, str_rva); // Name RVA
        wr_le32(desc + 16, 0x2F00U); // FirstThunk (non-zero)
        str_pos += slen;
    }
    for (size_t i = 0; i < delay_cnt; i++) {
        size_t slen = strlen(delay_imports[i]) + 1;
        CHECK(str_pos + slen <= 0x1000);
        memcpy(rdata + str_pos, delay_imports[i], slen);
        uint32_t str_rva = (uint32_t)(0x2000U + str_pos);
        uint8_t *dd = rdata + 0x0400 + i * 32;
        if (!delay_legacy_va) {
            wr_le32(dd + 0, 1U); // dlattrRva
            wr_le32(dd + 4, str_rva);
            wr_le32(dd + 12, 0x2F80U);
        } else {
            wr_le32(dd + 0, 0U); // legacy VA mode (VC6 / XP)
            wr_le32(dd + 4, (uint32_t)img_base + str_rva);
            wr_le32(dd + 12, (uint32_t)img_base + 0x2F80U);
        }
        str_pos += slen;
    }

    if (extra_pad_bytes > 0) {
        fill_pattern_code(buf + base_total, extra_pad_bytes, (uint8_t)(code_seed ^ 0x5AU));
    }

    *out_len = total;
    return buf;
}

typedef struct {
    uint8_t *disk;
    size_t disk_size;
    uint8_t *ntfs;
    uint8_t *mft;
    uint64_t next_rec;
    uint64_t max_recs;
    uint64_t next_lcn;
    uint64_t max_lcn;
} SynthNtfsDisk;

static void synth_disk_init(SynthNtfsDisk *sd, size_t disk_size, uint64_t mft_clusters) {
    memset(sd, 0, sizeof(*sd));
    const size_t part_lba = 64;
    const size_t part_off = part_lba * 512;
    const size_t cluster = 4096;
    sd->disk = (uint8_t *)calloc(1, disk_size);
    CHECK(sd->disk != NULL);
    sd->disk_size = disk_size;

    sd->disk[510] = 0x55; sd->disk[511] = 0xAA;
    uint8_t *pe_ent = sd->disk + 446;
    pe_ent[4] = 0x07;
    wr_le32(pe_ent + 8, (uint32_t)part_lba);
    wr_le32(pe_ent + 12, (uint32_t)((disk_size - part_off) / 512));

    sd->ntfs = sd->disk + part_off;
    memcpy(sd->ntfs + 3, "NTFS    ", 8);
    wr_le16(sd->ntfs + 11, 512);
    sd->ntfs[13] = 8; // 4096-byte clusters
    wr_le64(sd->ntfs + 48, 4); // $MFT at LCN 4
    sd->ntfs[64] = (uint8_t)(int8_t)-10; // 1024-byte MFT records

    sd->mft = sd->ntfs + 4 * cluster;
    sd->max_recs = mft_clusters * 4;
    sd->next_rec = 6;
    sd->next_lcn = 4 + mft_clusters + 2;
    sd->max_lcn = (disk_size - part_off) / cluster;

    size_t ao = 0;
    init_mft_rec(sd->mft + 0 * 1024, 0x0001, &ao);
    ao = append_nonres_data_attr(sd->mft + 0 * 1024, ao, mft_clusters * cluster, 4, mft_clusters, 0, 0);
    wr_le32(sd->mft + 0 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(sd->mft + 0 * 1024, 1024, 0x0200);

    init_mft_rec(sd->mft + 5 * 1024, 0x0003, &ao);
    ao = append_fn_attr(sd->mft + 5 * 1024, ao, 5, ".", 0);
    wr_le32(sd->mft + 5 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(sd->mft + 5 * 1024, 1024, 0x0205);
}

static uint64_t synth_disk_add_dir(SynthNtfsDisk *sd, uint64_t parent_id, const char *name) {
    CHECK(sd->next_rec < sd->max_recs);
    uint64_t id = sd->next_rec++;
    uint8_t *rec = sd->mft + id * 1024;
    size_t ao = 0;
    init_mft_rec(rec, 0x0003, &ao);
    ao = append_fn_attr(rec, ao, parent_id, name, 0);
    wr_le32(rec + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(rec, 1024, (uint16_t)(0x0300 + id));
    return id;
}

// Adds a file with 1 or 2 hardlinked $FILE_NAME attributes (e.g. WinSxS first + System32 second).
static uint64_t synth_disk_add_file_hl(SynthNtfsDisk *sd,
                                       uint64_t parent1, const char *name1,
                                       uint64_t parent2, const char *name2,
                                       const uint8_t *data, size_t len) {
    CHECK(sd->next_rec < sd->max_recs);
    uint64_t clusters = (len + 4095U) / 4096U;
    CHECK(clusters > 0 && sd->next_lcn + clusters <= sd->max_lcn);
    uint64_t lcn = sd->next_lcn;
    sd->next_lcn += clusters;
    memcpy(sd->ntfs + lcn * 4096U, data, len);

    uint64_t id = sd->next_rec++;
    uint8_t *rec = sd->mft + id * 1024;
    size_t ao = 0;
    init_mft_rec(rec, 0x0001, &ao);
    ao = append_fn_attr(rec, ao, parent1, name1, len);
    if (parent2 != 0 && name2 != NULL) {
        ao = append_fn_attr(rec, ao, parent2, name2, len);
    }
    ao = append_nonres_data_attr(rec, ao, len, lcn, clusters, 0, 0);
    wr_le32(rec + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(rec, 1024, (uint16_t)(0x0400 + id));
    return id;
}

static uint64_t synth_disk_add_file(SynthNtfsDisk *sd, uint64_t parent_id, const char *name,
                                    const uint8_t *data, size_t len) {
    return synth_disk_add_file_hl(sd, parent_id, name, 0, NULL, data, len);
}

static void verify_extracted_bytes_exact(const char *local_path, const uint8_t *expected, size_t exp_len) {
    struct stat st;
    CHECK(stat(local_path, &st) == 0);
    CHECK((size_t)st.st_size == exp_len);
    uint8_t *actual = (uint8_t *)malloc(exp_len);
    CHECK(actual != NULL);
    int fd = open(local_path, O_RDONLY);
    CHECK(fd >= 0);
    size_t done = 0;
    while (done < exp_len) {
        ssize_t n = read(fd, actual + done, exp_len - done);
        CHECK(n > 0);
        done += (size_t)n;
    }
    close(fd);
    CHECK(memcmp(actual, expected, exp_len) == 0);
    free(actual);
}

static const VIMGuestExtractedPE *find_extracted_by_path(const VIMGuestExtractedPEList *list,
                                                         const char *guest_path,
                                                         size_t *out_idx) {
    for (size_t i = 0; i < list->count; i++) {
        if (strcasecmp(list->items[i].guest_path, guest_path) == 0) {
            if (out_idx) *out_idx = i;
            return &list->items[i];
        }
    }
    return NULL;
}

static void test_dll_closure_and_pe_extract(void) {
    // ------------------------------------------------------------------------
    // Part A: 64-bit Windows disk (System32 + SysWOW64 + WinSxS hardlinks + Apps)
    // ------------------------------------------------------------------------
    SynthNtfsDisk sd;
    synth_disk_init(&sd, 1024 * 1024, 16); // 1 MiB, 64 MFT records

    uint64_t d_win     = synth_disk_add_dir(&sd, 5, "Windows");
    uint64_t d_sys32   = synth_disk_add_dir(&sd, d_win, "System32");
    uint64_t d_wow64   = synth_disk_add_dir(&sd, d_win, "SysWOW64");
    uint64_t d_winsxs  = synth_disk_add_dir(&sd, d_win, "WinSxS");
    uint64_t d_sxs_np  = synth_disk_add_dir(&sd, d_winsxs, "amd64_microsoft-windows-notepad_1");
    uint64_t d_sxs_k32 = synth_disk_add_dir(&sd, d_winsxs, "amd64_microsoft-windows-kernel32_1");
    uint64_t d_sxs_crt = synth_disk_add_dir(&sd, d_winsxs, "amd64_microsoft-windows-ucrt_1");

    uint64_t d_pf      = synth_disk_add_dir(&sd, 5, "Program Files");
    uint64_t d_7z      = synth_disk_add_dir(&sd, d_pf, "7-Zip");
    uint64_t d_chrome  = synth_disk_add_dir(&sd, d_pf, "Chrome");
    uint64_t d_ch_ver  = synth_disk_add_dir(&sd, d_chrome, "124.0");
    uint64_t d_ch_deep = synth_disk_add_dir(&sd, d_ch_ver, "deep");
    uint64_t d_app32   = synth_disk_add_dir(&sd, d_pf, "App32");
    uint64_t d_stand   = synth_disk_add_dir(&sd, d_pf, "Standalone");

    typedef struct {
        uint8_t *buf;
        size_t len;
        uint8_t page[4096];
        uint64_t hash;
    } PeFixture;

    PeFixture fx_7zfm, fx_7zdll, fx_chrome, fx_chdll, fx_chdeep;
    PeFixture fx_tool32, fx_expl, fx_expl_sib, fx_notepad;
    PeFixture fx_k32_64, fx_ucrt_64, fx_kbase_64, fx_ntdll_64, fx_comdlg_64, fx_delay_64, fx_sys64only, fx_unrel_sys;
    PeFixture fx_k32_32, fx_ucrt_32, fx_wowdep_32, fx_unrel_wow;

    const char *imp_k32[] = { "KERNEL32.dll" };
    const char *imp_7zdll[] = { "api-ms-win-crt-heap-l1-1-0.dll" };
    const char *del_7zdll[] = { "delay64.dll" };
    const char *imp_chdll[] = { "api-ms-win-core-processthreads-l1-1-0.dll" };
    const char *imp_tool32[] = { "kernel32.dll", "wow32_dep.dll", "api-ms-win-crt-stdio-l1-1-0.dll", "sys64_only.dll" };
    const char *imp_notepad[] = { "kernel32.dll", "api-ms-win-crt-runtime-l1-1-0.dll" };
    const char *del_notepad[] = { "comdlg32.dll" };

    fx_7zfm.buf     = build_pe_with_imports(true,  false, 0x11, imp_k32, 1, NULL, 0, false, 0, &fx_7zfm.len, fx_7zfm.page);
    fx_7zdll.buf    = build_pe_with_imports(true,  true,  0x12, imp_7zdll, 1, del_7zdll, 1, false, 0, &fx_7zdll.len, fx_7zdll.page);
    fx_chrome.buf   = build_pe_with_imports(true,  false, 0x13, imp_k32, 1, NULL, 0, false, 0, &fx_chrome.len, fx_chrome.page);
    // Pad chrome.dll by 12 KiB (total ~19 KiB) so maxSingleFileBytes cap test skips it specifically.
    fx_chdll.buf    = build_pe_with_imports(true,  true,  0x14, imp_chdll, 1, NULL, 0, false, 12288, &fx_chdll.len, fx_chdll.page);
    fx_chdeep.buf   = build_pe_with_imports(true,  true,  0x15, NULL, 0, NULL, 0, false, 0, &fx_chdeep.len, fx_chdeep.page);
    fx_tool32.buf   = build_pe_with_imports(false, false, 0x16, imp_tool32, 4, NULL, 0, false, 0, &fx_tool32.len, fx_tool32.page);
    fx_expl.buf     = build_pe_with_imports(true,  true,  0x17, NULL, 0, NULL, 0, false, 0, &fx_expl.len, fx_expl.page);
    fx_expl_sib.buf = build_pe_with_imports(true,  true,  0x18, NULL, 0, NULL, 0, false, 0, &fx_expl_sib.len, fx_expl_sib.page);
    fx_notepad.buf  = build_pe_with_imports(true,  false, 0x19, imp_notepad, 2, del_notepad, 1, false, 0, &fx_notepad.len, fx_notepad.page);

    fx_k32_64.buf    = build_pe_with_imports(true,  true, 0x21, NULL, 0, NULL, 0, false, 0, &fx_k32_64.len, fx_k32_64.page);
    fx_ucrt_64.buf   = build_pe_with_imports(true,  true, 0x22, NULL, 0, NULL, 0, false, 0, &fx_ucrt_64.len, fx_ucrt_64.page);
    fx_kbase_64.buf  = build_pe_with_imports(true,  true, 0x23, NULL, 0, NULL, 0, false, 0, &fx_kbase_64.len, fx_kbase_64.page);
    fx_ntdll_64.buf  = build_pe_with_imports(true,  true, 0x24, NULL, 0, NULL, 0, false, 0, &fx_ntdll_64.len, fx_ntdll_64.page);
    fx_comdlg_64.buf = build_pe_with_imports(true,  true, 0x25, NULL, 0, NULL, 0, false, 0, &fx_comdlg_64.len, fx_comdlg_64.page);
    fx_delay_64.buf  = build_pe_with_imports(true,  true, 0x26, NULL, 0, NULL, 0, false, 0, &fx_delay_64.len, fx_delay_64.page);
    fx_sys64only.buf = build_pe_with_imports(true,  true, 0x27, NULL, 0, NULL, 0, false, 0, &fx_sys64only.len, fx_sys64only.page);
    fx_unrel_sys.buf = build_pe_with_imports(true,  true, 0x28, NULL, 0, NULL, 0, false, 0, &fx_unrel_sys.len, fx_unrel_sys.page);

    fx_k32_32.buf    = build_pe_with_imports(false, true, 0x31, NULL, 0, NULL, 0, false, 0, &fx_k32_32.len, fx_k32_32.page);
    fx_ucrt_32.buf   = build_pe_with_imports(false, true, 0x32, NULL, 0, NULL, 0, false, 0, &fx_ucrt_32.len, fx_ucrt_32.page);
    fx_wowdep_32.buf = build_pe_with_imports(false, true, 0x33, NULL, 0, NULL, 0, false, 0, &fx_wowdep_32.len, fx_wowdep_32.page);
    fx_unrel_wow.buf = build_pe_with_imports(false, true, 0x34, NULL, 0, NULL, 0, false, 0, &fx_unrel_wow.len, fx_unrel_wow.page);

    PeFixture *all_fx[] = {
        &fx_7zfm, &fx_7zdll, &fx_chrome, &fx_chdll, &fx_chdeep,
        &fx_tool32, &fx_expl, &fx_expl_sib, &fx_notepad,
        &fx_k32_64, &fx_ucrt_64, &fx_kbase_64, &fx_ntdll_64, &fx_comdlg_64, &fx_delay_64, &fx_sys64only, &fx_unrel_sys,
        &fx_k32_32, &fx_ucrt_32, &fx_wowdep_32, &fx_unrel_wow
    };
    for (size_t i = 0; i < sizeof(all_fx) / sizeof(all_fx[0]); i++) {
        all_fx[i]->hash = aot_hash_page(all_fx[i]->page);
    }

    // Place files on NTFS disk — deliberately place WinSxS link FIRST on notepad/kernel32/ucrtbase
    // to prove multi-$FILE_NAME hardlink recovery and System32 path preference!
    synth_disk_add_file_hl(&sd, d_sxs_np,  "notepad.exe",  d_sys32, "notepad.exe",  fx_notepad.buf,  fx_notepad.len);
    synth_disk_add_file_hl(&sd, d_sxs_k32, "kernel32.dll", d_sys32, "kernel32.dll", fx_k32_64.buf,   fx_k32_64.len);
    synth_disk_add_file_hl(&sd, d_sxs_crt, "ucrtbase.dll", d_sys32, "ucrtbase.dll", fx_ucrt_64.buf,  fx_ucrt_64.len);
    synth_disk_add_file(&sd, d_sys32, "kernelbase.dll",    fx_kbase_64.buf,  fx_kbase_64.len);
    synth_disk_add_file(&sd, d_sys32, "ntdll.dll",         fx_ntdll_64.buf,  fx_ntdll_64.len);
    synth_disk_add_file(&sd, d_sys32, "comdlg32.dll",      fx_comdlg_64.buf, fx_comdlg_64.len);
    synth_disk_add_file(&sd, d_sys32, "delay64.dll",       fx_delay_64.buf,  fx_delay_64.len);
    synth_disk_add_file(&sd, d_sys32, "sys64_only.dll",    fx_sys64only.buf, fx_sys64only.len);
    synth_disk_add_file(&sd, d_sys32, "unrelated_sys.dll", fx_unrel_sys.buf, fx_unrel_sys.len);

    synth_disk_add_file(&sd, d_wow64, "kernel32.dll",      fx_k32_32.buf,    fx_k32_32.len);
    synth_disk_add_file(&sd, d_wow64, "ucrtbase.dll",      fx_ucrt_32.buf,   fx_ucrt_32.len);
    synth_disk_add_file(&sd, d_wow64, "wow32_dep.dll",     fx_wowdep_32.buf, fx_wowdep_32.len);
    synth_disk_add_file(&sd, d_wow64, "unrelated_wow.dll", fx_unrel_wow.buf, fx_unrel_wow.len);

    synth_disk_add_file(&sd, d_7z,      "7zFM.exe",              fx_7zfm.buf,     fx_7zfm.len);
    synth_disk_add_file(&sd, d_7z,      "7z.dll",                fx_7zdll.buf,    fx_7zdll.len);
    synth_disk_add_file(&sd, d_chrome,  "chrome.exe",            fx_chrome.buf,   fx_chrome.len);
    synth_disk_add_file(&sd, d_ch_ver,  "chrome.dll",            fx_chdll.buf,    fx_chdll.len);
    synth_disk_add_file(&sd, d_ch_deep, "unreferenced_deep.dll", fx_chdeep.buf,   fx_chdeep.len);
    synth_disk_add_file(&sd, d_app32,   "tool32.exe",            fx_tool32.buf,   fx_tool32.len);
    synth_disk_add_file(&sd, d_stand,   "explicit_mod.dll",      fx_expl.buf,     fx_expl.len);
    synth_disk_add_file(&sd, d_stand,   "unrelated_sibling.dll", fx_expl_sib.buf, fx_expl_sib.len);

    char dir_tmpl[] = "/tmp/vim-closure-test-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != NULL);

    char raw_path[512], qcow2_path[512];
    snprintf(raw_path, sizeof(raw_path), "%s/closure.raw", dir);
    snprintf(qcow2_path, sizeof(qcow2_path), "%s/closure.qcow2", dir);
    int fd = open(raw_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, sd.disk, sd.disk_size) == (ssize_t)sd.disk_size);
    close(fd);
    write_qcow2_from_raw(qcow2_path, sd.disk, sd.disk_size);

    const char *disks[2] = { raw_path, qcow2_path };
    const char *labels[2] = { "RAW", "QCOW2" };

    const char *app_targets[] = { "7zFM.exe", "chrome.exe", "tool32.exe", "explicit_mod.dll" };
    const uint8_t app_tiers[] = { 2, 1, 2, 1 };

    for (int k = 0; k < 2; k++) {
        char prio_path[512], pe_dir[512], cap1_dir[512], cap2_dir[512], np_prio[512], np_dir[512];
        snprintf(prio_path, sizeof(prio_path), "%s/app-%d.hvprio", dir, k);
        snprintf(pe_dir,    sizeof(pe_dir),    "%s/pe-out-%d", dir, k);
        snprintf(cap1_dir,  sizeof(cap1_dir),  "%s/cap1-%d", dir, k);
        snprintf(cap2_dir,  sizeof(cap2_dir),  "%s/cap2-%d", dir, k);
        snprintf(np_prio,   sizeof(np_prio),   "%s/np-%d.hvprio", dir, k);
        snprintf(np_dir,    sizeof(np_dir),    "%s/np-out-%d", dir, k);

        // 1. Live priority covers only selected targets and eligible local companions.
        size_t matched = 0, hashed = 0;
        CHECK(VIMGuestDiskExtractPriorityPageHashes(disks[k], app_targets, app_tiers, 4,
                                                    prio_path, &matched, &hashed) == 0);
        CHECK(matched == 6);
        CHECK(hashed == 6);

        aot_priority_reset();
        CHECK(aot_priority_load_file(prio_path));
        CHECK(aot_priority_lookup(fx_7zfm.hash)     == 2);
        CHECK(aot_priority_lookup(fx_7zdll.hash)    == 2); // same-dir companion
        CHECK(aot_priority_lookup(fx_chrome.hash)   == 1);
        CHECK(aot_priority_lookup(fx_chdll.hash)    == 1); // 1-level child companion
        CHECK(aot_priority_lookup(fx_tool32.hash)   == 2);
        CHECK(aot_priority_lookup(fx_expl.hash)     == 1); // explicit .dll
        // Shared Windows DLLs remain unlisted even for direct, API-set and delay imports.
        CHECK(aot_priority_lookup(fx_k32_64.hash)   == 0);
        CHECK(aot_priority_lookup(fx_ucrt_64.hash)  == 0); // API-Set api-ms-win-crt-* from 7z.dll
        CHECK(aot_priority_lookup(fx_delay_64.hash) == 0); // Delay-Load from 7z.dll
        CHECK(aot_priority_lookup(fx_kbase_64.hash) == 0); // API-Set api-ms-win-core-* from chrome.dll
        CHECK(aot_priority_lookup(fx_ntdll_64.hash) == 0); // API-Set api-ms-win-core-* from chrome.dll
        CHECK(aot_priority_lookup(fx_k32_32.hash)   == 0); // SysWOW64 PE32 import
        CHECK(aot_priority_lookup(fx_wowdep_32.hash)== 0); // SysWOW64 PE32 import
        CHECK(aot_priority_lookup(fx_ucrt_32.hash)  == 0); // SysWOW64 API-Set PE32 import
        // Negative anti-bloat & isolation checks
        CHECK(aot_priority_lookup(fx_chdeep.hash)    == 0); // 2-level child NOT collected
        CHECK(aot_priority_lookup(fx_expl_sib.hash)  == 0); // sibling of explicit .dll NOT collected
        CHECK(aot_priority_lookup(fx_sys64only.hash) == 0); // 64-bit System32 NOT pulled by 32-bit tool32.exe
        CHECK(aot_priority_lookup(fx_unrel_sys.hash) == 0); // unrelated System32 DLL NOT collected
        CHECK(aot_priority_lookup(fx_unrel_wow.hash) == 0); // unrelated SysWOW64 DLL NOT collected
        CHECK(aot_priority_lookup(fx_comdlg_64.hash) == 0); // only imported by notepad.exe
        CHECK(aot_priority_lookup(fx_notepad.hash)   == 0);
        unlink(prio_path);

        // 2. VIMGuestDiskExtractPriorityPEFiles full extraction + byte-exact + priority order verification
        VIMGuestExtractedPEList list;
        CHECK(VIMGuestDiskExtractPriorityPEFiles(disks[k], app_targets, app_tiers, 4,
                                                 pe_dir, 0, 0, &list) == 0);
        CHECK(list.count == 14);

        size_t idx_7zfm = 0, idx_chrome = 0, idx_7zdll = 0, idx_chdll = 0, idx_tool32 = 0, idx_expl = 0;
        size_t idx_k32_64 = 0, idx_ucrt_64 = 0, idx_delay_64 = 0, idx_kbase_64 = 0, idx_ntdll_64 = 0;
        size_t idx_k32_32 = 0, idx_wowdep = 0, idx_ucrt_32 = 0;

        const VIMGuestExtractedPE *e_7zfm   = find_extracted_by_path(&list, "C:\\Program Files\\7-Zip\\7zFM.exe", &idx_7zfm);
        const VIMGuestExtractedPE *e_7zdll  = find_extracted_by_path(&list, "C:\\Program Files\\7-Zip\\7z.dll", &idx_7zdll);
        const VIMGuestExtractedPE *e_chrome = find_extracted_by_path(&list, "C:\\Program Files\\Chrome\\chrome.exe", &idx_chrome);
        const VIMGuestExtractedPE *e_chdll  = find_extracted_by_path(&list, "C:\\Program Files\\Chrome\\124.0\\chrome.dll", &idx_chdll);
        const VIMGuestExtractedPE *e_tool32 = find_extracted_by_path(&list, "C:\\Program Files\\App32\\tool32.exe", &idx_tool32);
        const VIMGuestExtractedPE *e_expl   = find_extracted_by_path(&list, "C:\\Program Files\\Standalone\\explicit_mod.dll", &idx_expl);
        const VIMGuestExtractedPE *e_k32_64 = find_extracted_by_path(&list, "C:\\Windows\\System32\\kernel32.dll", &idx_k32_64);
        const VIMGuestExtractedPE *e_ucrt64 = find_extracted_by_path(&list, "C:\\Windows\\System32\\ucrtbase.dll", &idx_ucrt_64);
        const VIMGuestExtractedPE *e_del64  = find_extracted_by_path(&list, "C:\\Windows\\System32\\delay64.dll", &idx_delay_64);
        const VIMGuestExtractedPE *e_kb64   = find_extracted_by_path(&list, "C:\\Windows\\System32\\kernelbase.dll", &idx_kbase_64);
        const VIMGuestExtractedPE *e_nt64   = find_extracted_by_path(&list, "C:\\Windows\\System32\\ntdll.dll", &idx_ntdll_64);
        const VIMGuestExtractedPE *e_k32_32 = find_extracted_by_path(&list, "C:\\Windows\\SysWOW64\\kernel32.dll", &idx_k32_32);
        const VIMGuestExtractedPE *e_wowdep = find_extracted_by_path(&list, "C:\\Windows\\SysWOW64\\wow32_dep.dll", &idx_wowdep);
        const VIMGuestExtractedPE *e_ucrt32 = find_extracted_by_path(&list, "C:\\Windows\\SysWOW64\\ucrtbase.dll", &idx_ucrt_32);

        CHECK(e_7zfm && !e_7zfm->is_dll && e_7zfm->is_pe64 && e_7zfm->tier == 2 && e_7zfm->size == fx_7zfm.len);
        CHECK(e_7zdll && e_7zdll->is_dll && e_7zdll->is_pe64 && e_7zdll->tier == 2 && e_7zdll->size == fx_7zdll.len);
        CHECK(e_chrome && !e_chrome->is_dll && e_chrome->is_pe64 && e_chrome->tier == 1 && e_chrome->size == fx_chrome.len);
        CHECK(e_chdll && e_chdll->is_dll && e_chdll->is_pe64 && e_chdll->tier == 1 && e_chdll->size == fx_chdll.len);
        CHECK(e_tool32 && !e_tool32->is_dll && !e_tool32->is_pe64 && e_tool32->tier == 2 && e_tool32->size == fx_tool32.len);
        CHECK(e_expl && e_expl->is_dll && e_expl->is_pe64 && e_expl->tier == 1 && e_expl->size == fx_expl.len);
        CHECK(e_k32_64 && e_k32_64->is_dll && e_k32_64->is_pe64 && e_k32_64->tier == VIM_HVPRIO_TIER_HIGH);
        CHECK(e_ucrt64 && e_ucrt64->is_dll && e_ucrt64->is_pe64 && e_ucrt64->tier == VIM_HVPRIO_TIER_HIGH);
        CHECK(e_del64 && e_del64->is_dll && e_del64->is_pe64 && e_del64->tier == VIM_HVPRIO_TIER_HIGH);
        CHECK(e_kb64 && e_kb64->is_dll && e_kb64->is_pe64 && e_kb64->tier == VIM_HVPRIO_TIER_HIGH);
        CHECK(e_nt64 && e_nt64->is_dll && e_nt64->is_pe64 && e_nt64->tier == VIM_HVPRIO_TIER_HIGH);
        CHECK(e_k32_32 && e_k32_32->is_dll && !e_k32_32->is_pe64 && e_k32_32->tier == VIM_HVPRIO_TIER_HIGH);
        CHECK(e_wowdep && e_wowdep->is_dll && !e_wowdep->is_pe64 && e_wowdep->tier == VIM_HVPRIO_TIER_HIGH);
        CHECK(e_ucrt32 && e_ucrt32->is_dll && !e_ucrt32->is_pe64 && e_ucrt32->tier == VIM_HVPRIO_TIER_HIGH);

        // Ordering check: direct targets (0..3) < app companions (4..5) < imported system DLLs (6..13)
        CHECK(idx_7zfm < 4 && idx_chrome < 4 && idx_tool32 < 4 && idx_expl < 4);
        CHECK(idx_7zdll >= 4 && idx_7zdll < 6);
        CHECK(idx_chdll >= 4 && idx_chdll < 6);
        CHECK(idx_k32_64 >= 6 && idx_ucrt_64 >= 6 && idx_delay_64 >= 6 && idx_kbase_64 >= 6 && idx_ntdll_64 >= 6);
        CHECK(idx_k32_32 >= 6 && idx_wowdep >= 6 && idx_ucrt_32 >= 6);

        // Byte-exact extracted file contents verification (PE32+ & PE32)
        verify_extracted_bytes_exact(e_7zfm->local_path,   fx_7zfm.buf,    fx_7zfm.len);
        verify_extracted_bytes_exact(e_7zdll->local_path,  fx_7zdll.buf,   fx_7zdll.len);
        verify_extracted_bytes_exact(e_chrome->local_path, fx_chrome.buf, fx_chrome.len);
        verify_extracted_bytes_exact(e_expl->local_path,   fx_expl.buf,   fx_expl.len);
        verify_extracted_bytes_exact(e_chdll->local_path,  fx_chdll.buf,   fx_chdll.len);
        verify_extracted_bytes_exact(e_tool32->local_path, fx_tool32.buf,  fx_tool32.len);
        verify_extracted_bytes_exact(e_k32_64->local_path, fx_k32_64.buf,  fx_k32_64.len);
        verify_extracted_bytes_exact(e_ucrt64->local_path, fx_ucrt_64.buf, fx_ucrt_64.len);
        verify_extracted_bytes_exact(e_del64->local_path,  fx_delay_64.buf, fx_delay_64.len);
        verify_extracted_bytes_exact(e_kb64->local_path,   fx_kbase_64.buf, fx_kbase_64.len);
        verify_extracted_bytes_exact(e_nt64->local_path,   fx_ntdll_64.buf, fx_ntdll_64.len);
        verify_extracted_bytes_exact(e_wowdep->local_path, fx_wowdep_32.buf, fx_wowdep_32.len);
        verify_extracted_bytes_exact(e_k32_32->local_path, fx_k32_32.buf,  fx_k32_32.len);
        verify_extracted_bytes_exact(e_ucrt32->local_path, fx_ucrt_32.buf, fx_ucrt_32.len);

        uint64_t sum_bytes = 0;
        for (size_t i = 0; i < list.count; i++) {
            sum_bytes += list.items[i].size;
            unlink(list.items[i].local_path);
        }
        CHECK(list.total_bytes == sum_bytes);
        rmdir(pe_dir);
        VIMGuestFreeExtractedPEList(&list);

        // 3. Cap enforcement: maxSingleFileBytes = 12000 skips padded chrome.dll (19456 B)
        VIMGuestExtractedPEList cap1;
        CHECK(VIMGuestDiskExtractPriorityPEFiles(disks[k], app_targets, app_tiers, 4,
                                                 cap1_dir, 0, 12000, &cap1) == 0);
        CHECK(cap1.count == 13);
        CHECK(find_extracted_by_path(&cap1, "C:\\Program Files\\Chrome\\124.0\\chrome.dll", NULL) == NULL);
        for (size_t i = 0; i < cap1.count; i++) {
            CHECK(cap1.items[i].size <= 12000);
            unlink(cap1.items[i].local_path);
        }
        rmdir(cap1_dir);
        VIMGuestFreeExtractedPEList(&cap1);

        // 4. Cap enforcement: maxTotalBytes = 25000 stops cleanly & prioritizes direct targets first
        VIMGuestExtractedPEList cap2;
        CHECK(VIMGuestDiskExtractPriorityPEFiles(disks[k], app_targets, app_tiers, 4,
                                                 cap2_dir, 25000, 0, &cap2) == 0);
        CHECK(cap2.count == 3); // 3 * 7168 = 21504 <= 25000 (4th would be 28672 > 25000)
        CHECK(cap2.total_bytes <= 25000);
        for (size_t i = 0; i < cap2.count; i++) {
            CHECK(strstr(cap2.items[i].guest_path, "\\Windows\\") == NULL); // direct app targets first!
            unlink(cap2.items[i].local_path);
        }
        rmdir(cap2_dir);
        VIMGuestFreeExtractedPEList(&cap2);

        // 5. System dir anti-bloat check: notepad.exe inside \Windows\System32
        const char *np_targets[] = { "notepad.exe" };
        const uint8_t np_tiers[] = { 2 };
        size_t np_matched = 0, np_hashed = 0;
        CHECK(VIMGuestDiskExtractPriorityPageHashes(disks[k], np_targets, np_tiers, 1,
                                                    np_prio, &np_matched, &np_hashed) == 0);
        CHECK(np_matched == 1); // The explicitly selected executable alone gets live priority.
        CHECK(np_hashed == 1);
        aot_priority_reset();
        CHECK(aot_priority_load_file(np_prio));
        CHECK(aot_priority_lookup(fx_notepad.hash)   == 2);
        CHECK(aot_priority_lookup(fx_k32_64.hash)    == 0);
        CHECK(aot_priority_lookup(fx_comdlg_64.hash) == 0);
        CHECK(aot_priority_lookup(fx_ucrt_64.hash)   == 0);
        CHECK(aot_priority_lookup(fx_unrel_sys.hash) == 0); // MUST NOT pull unrelated_sys.dll!
        CHECK(aot_priority_lookup(fx_delay_64.hash)  == 0);
        CHECK(aot_priority_lookup(fx_k32_32.hash)    == 0);
        unlink(np_prio);

        VIMGuestExtractedPEList np_list;
        CHECK(VIMGuestDiskExtractPriorityPEFiles(disks[k], np_targets, np_tiers, 1,
                                                 np_dir, 0, 0, &np_list) == 0);
        CHECK(np_list.count == 4);
        // Verify WinSxS-first hardlink preferred C:\Windows\System32\notepad.exe!
        CHECK(find_extracted_by_path(&np_list, "C:\\Windows\\System32\\notepad.exe", NULL) != NULL);
        CHECK(find_extracted_by_path(&np_list, "C:\\Windows\\System32\\kernel32.dll", NULL) != NULL);
        CHECK(find_extracted_by_path(&np_list, "C:\\Windows\\System32\\comdlg32.dll", NULL) != NULL);
        CHECK(find_extracted_by_path(&np_list, "C:\\Windows\\System32\\ucrtbase.dll", NULL) != NULL);
        CHECK(find_extracted_by_path(&np_list, "C:\\Windows\\System32\\unrelated_sys.dll", NULL) == NULL);
        CHECK(!np_list.items[0].is_dll && np_list.items[0].tier == VIM_HVPRIO_TIER_MAX);
        for (size_t i = 0; i < np_list.count; i++) {
            const VIMGuestExtractedPE *item = &np_list.items[i];
            CHECK(item->is_pe64);
            if (i) CHECK(item->is_dll && item->tier == VIM_HVPRIO_TIER_HIGH);
            unlink(item->local_path);
        }
        rmdir(np_dir);
        VIMGuestFreeExtractedPEList(&np_list);

        printf("PASS [CLOSURE+%s]: apps live 6/6, offline 14; Notepad live 1/1, offline 4; WinSxS hardlinks, exact bytes & caps verified!\n",
               labels[k]);
    }

    unlink(raw_path);
    unlink(qcow2_path);
    free(sd.disk);
    for (size_t i = 0; i < sizeof(all_fx) / sizeof(all_fx[0]); i++) free(all_fx[i]->buf);

    // ------------------------------------------------------------------------
    // Part B: 32-bit Windows XP fallback disk (NO SysWOW64, legacy VA delay-import)
    // ------------------------------------------------------------------------
    SynthNtfsDisk xp;
    synth_disk_init(&xp, 512 * 1024, 8);
    uint64_t xp_win   = synth_disk_add_dir(&xp, 5, "WINDOWS");
    uint64_t xp_sys32 = synth_disk_add_dir(&xp, xp_win, "system32");
    uint64_t xp_pf    = synth_disk_add_dir(&xp, 5, "Program Files");
    uint64_t xp_app   = synth_disk_add_dir(&xp, xp_pf, "LegacyApp");

    const char *xp_imps[] = { "kernel32.dll" };
    const char *xp_dels[] = { "xp_delay.dll" };
    PeFixture xp_exe, xp_k32, xp_del, xp_unrel;
    xp_exe.buf   = build_pe_with_imports(false, false, 0x41, xp_imps, 1, xp_dels, 1, true /* legacy VA */, 0, &xp_exe.len, xp_exe.page);
    xp_k32.buf   = build_pe_with_imports(false, true,  0x42, NULL, 0, NULL, 0, false, 0, &xp_k32.len, xp_k32.page);
    xp_del.buf   = build_pe_with_imports(false, true,  0x43, NULL, 0, NULL, 0, false, 0, &xp_del.len, xp_del.page);
    xp_unrel.buf = build_pe_with_imports(false, true,  0x44, NULL, 0, NULL, 0, false, 0, &xp_unrel.len, xp_unrel.page);
    xp_exe.hash   = aot_hash_page(xp_exe.page);
    xp_k32.hash   = aot_hash_page(xp_k32.page);
    xp_del.hash   = aot_hash_page(xp_del.page);
    xp_unrel.hash = aot_hash_page(xp_unrel.page);

    synth_disk_add_file(&xp, xp_app,   "legacy32.exe",     xp_exe.buf,   xp_exe.len);
    synth_disk_add_file(&xp, xp_sys32, "kernel32.dll",     xp_k32.buf,   xp_k32.len);
    synth_disk_add_file(&xp, xp_sys32, "xp_delay.dll",     xp_del.buf,   xp_del.len);
    synth_disk_add_file(&xp, xp_sys32, "unrelated_xp.dll", xp_unrel.buf, xp_unrel.len);

    char xp_raw[512], xp_prio[512], xp_out[512];
    snprintf(xp_raw,  sizeof(xp_raw),  "%s/xp32.raw", dir);
    snprintf(xp_prio, sizeof(xp_prio), "%s/xp32.hvprio", dir);
    snprintf(xp_out,  sizeof(xp_out),  "%s/xp32-out", dir);
    int xfd = open(xp_raw, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(xfd >= 0);
    CHECK(write(xfd, xp.disk, xp.disk_size) == (ssize_t)xp.disk_size);
    close(xfd);

    const char *xp_targets[] = { "legacy32.exe" };
    const uint8_t xp_tiers[] = { 2 };
    size_t xm = 0, xh = 0;
    CHECK(VIMGuestDiskExtractPriorityPageHashes(xp_raw, xp_targets, xp_tiers, 1, xp_prio, &xm, &xh) == 0);
    CHECK(xm == 1 && xh == 1);
    aot_priority_reset();
    CHECK(aot_priority_load_file(xp_prio));
    CHECK(aot_priority_lookup(xp_exe.hash)   == 2);
    CHECK(aot_priority_lookup(xp_k32.hash)   == 0);
    CHECK(aot_priority_lookup(xp_del.hash)   == 0);
    CHECK(aot_priority_lookup(xp_unrel.hash) == 0);
    unlink(xp_prio);

    VIMGuestExtractedPEList xlist;
    CHECK(VIMGuestDiskExtractPriorityPEFiles(xp_raw, xp_targets, xp_tiers, 1, xp_out, 0, 0, &xlist) == 0);
    CHECK(xlist.count == 3);
    const VIMGuestExtractedPE *xe = find_extracted_by_path(&xlist, "C:\\Program Files\\LegacyApp\\legacy32.exe", NULL);
    const VIMGuestExtractedPE *xk = find_extracted_by_path(&xlist, "C:\\WINDOWS\\system32\\kernel32.dll", NULL);
    const VIMGuestExtractedPE *xd = find_extracted_by_path(&xlist, "C:\\WINDOWS\\system32\\xp_delay.dll", NULL);
    CHECK(xe && !xe->is_dll && !xe->is_pe64 && xe->tier == VIM_HVPRIO_TIER_MAX);
    CHECK(xk && xk->is_dll && !xk->is_pe64 && xk->tier == VIM_HVPRIO_TIER_HIGH);
    CHECK(xd && xd->is_dll && !xd->is_pe64 && xd->tier == VIM_HVPRIO_TIER_HIGH);
    verify_extracted_bytes_exact(xe->local_path, xp_exe.buf, xp_exe.len);
    verify_extracted_bytes_exact(xk->local_path, xp_k32.buf, xp_k32.len);
    verify_extracted_bytes_exact(xd->local_path, xp_del.buf, xp_del.len);
    for (size_t i = 0; i < xlist.count; i++) unlink(xlist.items[i].local_path);
    rmdir(xp_out);
    VIMGuestFreeExtractedPEList(&xlist);
    printf("PASS [XP32_FALLBACK]: live 1/1, offline 3; PE32 System32 fallback (no SysWOW64) + legacy VA delay-import + anti-bloat verified!\n");

    unlink(xp_raw);
    rmdir(dir);
    free(xp.disk);
    free(xp_exe.buf);
    free(xp_k32.buf);
    free(xp_del.buf);
    free(xp_unrel.buf);
}

int main(void) {
    // 1. Build synthetic PE binaries and their exact expected 4KB pages
    uint8_t exp_pe64_p0[4096], exp_pe64_p2[4096], exp_pe64_p3[4096];
    uint8_t exp_pe32_p0[4096], exp_res_p0[4096], exp_ign_p0[4096];
    size_t pe64_len = 0, pe32_len = 0, res_len = 0, ign_len = 0;

    uint8_t *pe64 = build_pe64(&pe64_len, exp_pe64_p0, exp_pe64_p2, exp_pe64_p3);
    uint8_t *pe32 = build_pe32(&pe32_len, exp_pe32_p0, 0x42);
    uint8_t *respe = build_tiny_resident_pe64(&res_len, exp_res_p0);
    uint8_t *ignpe = build_pe32(&ign_len, exp_ign_p0, 0xE7);

    // 2. Build a 512 KiB MBR + NTFS RAW disk image (partition starts at LBA 64 = offset 32768)
    const size_t part_lba = 64;
    const size_t part_off = part_lba * 512;
    const size_t cluster = 4096;
    const size_t disk_size = 512 * 1024;
    uint8_t *disk = (uint8_t *)calloc(1, disk_size);
    CHECK(disk != NULL);

    // MBR partition 0: NTFS at LBA 64
    disk[510] = 0x55; disk[511] = 0xAA;
    uint8_t *pe_ent = disk + 446;
    pe_ent[4] = 0x07; // NTFS
    wr_le32(pe_ent + 8, (uint32_t)part_lba);
    wr_le32(pe_ent + 12, (uint32_t)((disk_size - part_off) / 512));

    // NTFS boot sector at part_off
    uint8_t *ntfs = disk + part_off;
    memcpy(ntfs + 3, "NTFS    ", 8);
    wr_le16(ntfs + 11, 512);  // bytes/sector
    ntfs[13] = 8;             // 8 sectors/cluster = 4096 bytes
    wr_le64(ntfs + 48, 4);    // $MFT starts at LCN 4
    ntfs[64] = (uint8_t)(int8_t)-10; // MFT record size = 2^10 = 1024 bytes

    // $MFT occupies LCN 4..7 (4 clusters = 16 records of 1024 bytes)
    uint8_t *mft = ntfs + 4 * cluster;
    size_t ao = 0;

    // Record 0: $MFT
    init_mft_rec(mft + 0 * 1024, 0x0001, &ao);
    ao = append_nonres_data_attr(mft + 0 * 1024, ao, 16 * 1024, 4, 4, 0, 0);
    wr_le32(mft + 0 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 0 * 1024, 1024, 0x0101);

    // Record 5: root directory "."
    init_mft_rec(mft + 5 * 1024, 0x0003, &ao);
    ao = append_fn_attr(mft + 5 * 1024, ao, 5, ".", 0);
    wr_le32(mft + 5 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 5 * 1024, 1024, 0x0105);

    // Record 6: dir "Apps" (parent 5)
    init_mft_rec(mft + 6 * 1024, 0x0003, &ao);
    ao = append_fn_attr(mft + 6 * 1024, ao, 5, "Apps", 0);
    wr_le32(mft + 6 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 6 * 1024, 1024, 0x0106);

    // Record 7: dir "Tools" (parent 5)
    init_mft_rec(mft + 7 * 1024, 0x0003, &ao);
    ao = append_fn_attr(mft + 7 * 1024, ao, 5, "Tools", 0);
    wr_le32(mft + 7 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 7 * 1024, 1024, 0x0107);

    // Write pe64 fragmented across TWO non-contiguous NTFS runs:
    //   Run 0: LCN 10..11 (2 clusters = 8192 bytes)
    //   Run 1: LCN 20..22 (3 clusters = 12288 bytes)  -> total 20480 >= pe64_len (18432)
    memcpy(ntfs + 10 * cluster, pe64, 2 * cluster);
    memcpy(ntfs + 20 * cluster, pe64 + 2 * cluster, pe64_len - 2 * cluster);

    // Record 8: C:\Apps\FastCalc.exe (non-resident fragmented PE32+)
    init_mft_rec(mft + 8 * 1024, 0x0001, &ao);
    ao = append_fn_attr(mft + 8 * 1024, ao, 6, "FastCalc.exe", pe64_len);
    ao = append_nonres_data_attr(mft + 8 * 1024, ao, pe64_len, 10, 2, 20, 3);
    wr_le32(mft + 8 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 8 * 1024, 1024, 0x0108);

    // Write pe32 at LCN 30..31 (2 clusters)
    memcpy(ntfs + 30 * cluster, pe32, pe32_len);

    // Record 9: C:\Tools\Helper32.exe (non-resident PE32)
    init_mft_rec(mft + 9 * 1024, 0x0001, &ao);
    ao = append_fn_attr(mft + 9 * 1024, ao, 7, "Helper32.exe", pe32_len);
    ao = append_nonres_data_attr(mft + 9 * 1024, ao, pe32_len, 30, 2, 0, 0);
    wr_le32(mft + 9 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 9 * 1024, 1024, 0x0109);

    // Record 10: C:\Apps\TinyRes.exe (resident PE32+)
    init_mft_rec(mft + 10 * 1024, 0x0001, &ao);
    ao = append_fn_attr(mft + 10 * 1024, ao, 6, "TinyRes.exe", res_len);
    ao = append_res_data_attr(mft + 10 * 1024, ao, respe, res_len);
    wr_le32(mft + 10 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 10 * 1024, 1024, 0x010A);

    // Record 11: C:\Apps\Ignored.exe (not requested)
    memcpy(ntfs + 35 * cluster, ignpe, ign_len);
    init_mft_rec(mft + 11 * 1024, 0x0001, &ao);
    ao = append_fn_attr(mft + 11 * 1024, ao, 6, "Ignored.exe", ign_len);
    ao = append_nonres_data_attr(mft + 11 * 1024, ao, ign_len, 35, 2, 0, 0);
    wr_le32(mft + 11 * 1024 + ao, 0xFFFFFFFFU);
    finalize_mft_fixup(mft + 11 * 1024, 1024, 0x010B);

    // Write RAW & QCOW2 temp files
    char dir_tmpl[] = "/tmp/vim-prio-pe-test-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != NULL);

    char raw_path[512], qcow2_path[512], out_raw[512], out_qcow2[512];
    snprintf(raw_path, sizeof(raw_path), "%s/disk.raw", dir);
    snprintf(qcow2_path, sizeof(qcow2_path), "%s/disk.qcow2", dir);
    snprintf(out_raw, sizeof(out_raw), "%s/prio-raw.bin", dir);
    snprintf(out_qcow2, sizeof(out_qcow2), "%s/prio-qcow2.bin", dir);

    int fd = open(raw_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, disk, disk_size) == (ssize_t)disk_size);
    close(fd);
    write_qcow2_from_raw(qcow2_path, disk, disk_size);

    // Expected bit-exact XXH64 hashes computed by HVDBT CEngine's real aot_hash_page()!
    uint64_t h_p0 = aot_hash_page(exp_pe64_p0);
    uint64_t h_p2 = aot_hash_page(exp_pe64_p2);
    uint64_t h_p3 = aot_hash_page(exp_pe64_p3);
    uint64_t h_32 = aot_hash_page(exp_pe32_p0);
    uint64_t h_res = aot_hash_page(exp_res_p0);
    uint64_t h_ign = aot_hash_page(exp_ign_p0);
    uint8_t zero_pg[4096] = {0};
    uint64_t h_zero = aot_hash_page(zero_pg);

    // Targets: case-insensitive basename, path suffix with '/', resident exe, + duplicate lower tier
    const char *targets[] = {
        "fastcalc.EXE",          // tier 2 (Max) -> matches C:\Apps\FastCalc.exe (3 non-zero .text pages)
        "FASTCALC.exe",          // tier 1 (High) duplicate -> must keep max tier = 2!
        "tools/helper32.exe",    // tier 1 (High) path suffix -> matches C:\Tools\Helper32.exe (1 page)
        "wrongdir/helper32.exe", // tier 2 -> MUST NOT match C:\Tools\Helper32.exe!
        "tinyres.exe",           // tier 2 (Max) -> matches resident C:\Apps\TinyRes.exe (1 page)
    };
    const uint8_t tiers[] = { 2, 1, 1, 2, 2 };

    const char *disks[2] = { raw_path, qcow2_path };
    const char *outs[2]  = { out_raw, out_qcow2 };
    const char *labels[2] = { "RAW", "QCOW2" };

    for (int k = 0; k < 2; k++) {
        size_t matched = 0, hashed = 0;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        int rc = VIMGuestDiskExtractPriorityPageHashes(disks[k], targets, tiers, 5, outs[k], &matched, &hashed);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
        CHECK(rc == 0);
        CHECK(matched == 3);
        CHECK(hashed == 5); // 3 from FastCalc + 1 from Helper32 + 1 from TinyRes

        // Load sidecar using real HVDBT CEngine aot_priority_load_file() + aot_priority_lookup()!
        aot_priority_reset();
        CHECK(!aot_priority_active());
        CHECK(aot_priority_load_file(outs[k]));
        CHECK(aot_priority_active());

        AotPriorityStats ps = aot_priority_get_stats();
        CHECK(ps.pages_loaded == 5);
        CHECK(aot_priority_lookup(h_p0) == 2);
        CHECK(aot_priority_lookup(h_p2) == 2);
        CHECK(aot_priority_lookup(h_p3) == 2);
        CHECK(aot_priority_lookup(h_32) == 1);
        CHECK(aot_priority_lookup(h_res) == 2);
        CHECK(aot_priority_lookup(h_ign) == 0);
        CHECK(aot_priority_lookup(h_zero) == 0);

        printf("PASS [%s]: matched_exes=%zu hashed_pages=%zu (%.2f ms) — bit-exact XXH64 match with aot_hash_page()!\n",
               labels[k], matched, hashed, ms);
    }

    // Verify env-var spec loader too (LC_HVDBT_PRIORITY_HASHES)
    aot_priority_reset();
    char spec[256];
    snprintf(spec, sizeof(spec), "%016llx:1,0x%016llx:2",
             (unsigned long long)h_32, (unsigned long long)h_p0);
    CHECK(aot_priority_load_env_spec(spec));
    CHECK(aot_priority_active());
    CHECK(aot_priority_lookup(h_32) == 1);
    CHECK(aot_priority_lookup(h_p0) == 2);
    CHECK(aot_priority_lookup(h_ign) == 0);
    aot_priority_reset();
    CHECK(!aot_priority_active());
    CHECK(aot_priority_lookup(h_p0) == 0);
    printf("PASS [ENV_SPEC]: LC_HVDBT_PRIORITY_HASHES parsing + lookup + reset verified!\n");

    unlink(raw_path);
    unlink(qcow2_path);
    unlink(out_raw);
    unlink(out_qcow2);
    rmdir(dir);
    free(disk);
    free(pe64);
    free(pe32);
    free(respe);
    free(ignpe);

    test_dll_closure_and_pe_extract();
    return 0;
}
