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
    return 0;
}
