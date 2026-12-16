#include "VIMGuestDiskScanner.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t count;
} TestHvPrioHdr;

typedef struct {
    uint64_t page_hash;
    uint8_t tier;
    uint8_t pad[7];
} TestHvPrioEntry;

static inline void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void wr64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}

static inline uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

// Mirrors vim_hash_page_4096 in VIMGuestDiskScanner.c
static uint64_t hash_page_4096(const uint8_t *page) {
    static const uint64_t SEED = 0x4856444254504147ULL;
    static const uint64_t P1 = 0x9E3779B185EBCA87ULL;
    static const uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
    static const uint64_t P3 = 0x165667B19E3779F9ULL;
    static const uint64_t P4 = 0x85EBCA77C2B2AE63ULL;

    uint64_t v1 = SEED + P1 + P2;
    uint64_t v2 = SEED + P2;
    uint64_t v3 = SEED;
    uint64_t v4 = SEED - P1;

    for (size_t off = 0; off < 4096; off += 32) {
        uint64_t k1, k2, k3, k4;
        memcpy(&k1, page + off + 0, 8);
        memcpy(&k2, page + off + 8, 8);
        memcpy(&k3, page + off + 16, 8);
        memcpy(&k4, page + off + 24, 8);
        v1 = rotl64(v1 + k1 * P2, 31) * P1;
        v2 = rotl64(v2 + k2 * P2, 31) * P1;
        v3 = rotl64(v3 + k3 * P2, 31) * P1;
        v4 = rotl64(v4 + k4 * P2, 31) * P1;
    }

    uint64_t h = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
    uint64_t vs[4] = { v1, v2, v3, v4 };
    for (int i = 0; i < 4; i++) {
        uint64_t k = rotl64(vs[i] * P2, 31) * P1;
        h ^= k;
        h = h * P1 + P4;
    }
    h += 4096ULL;
    h ^= h >> 33;
    h *= P2;
    h ^= h >> 29;
    h *= P3;
    h ^= h >> 32;
    return h;
}

static void fill_pe32plus(uint8_t *buf, size_t buf_sz, bool is_dll,
                          uint8_t code_seed, const char *import_dll,
                          uint64_t *out_text_hash) {
    memset(buf, 0, buf_sz);
    buf[0] = 'M';
    buf[1] = 'Z';
    wr32(buf + 60, 0x80);

    uint8_t *pe = buf + 0x80;
    memcpy(pe, "PE\0\0", 4);
    wr16(pe + 4, 0x8664); // x86-64
    wr16(pe + 6, 2);      // 2 sections
    wr16(pe + 20, 0xF0);  // OptionalHeader size
    wr16(pe + 22, is_dll ? 0x2022 : 0x0022);

    uint8_t *opt = pe + 24;
    wr16(opt + 0, 0x020B);
    wr32(opt + 32, 0x1000);
    wr32(opt + 36, 0x0200);
    wr32(opt + 56, 0x3000);
    wr32(opt + 60, 0x0400);
    wr32(opt + 108, 16);
    if (import_dll && import_dll[0]) {
        wr32(opt + 112 + 8, 0x2000);
        wr32(opt + 112 + 12, 40);
    }

    uint8_t *s0 = opt + 0xF0;
    memcpy(s0, ".text\0\0\0", 8);
    wr32(s0 + 8, 0x1000);
    wr32(s0 + 12, 0x1000);
    wr32(s0 + 16, 0x1000);
    wr32(s0 + 20, 0x0400);
    wr32(s0 + 36, 0x60000020U);

    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata\0\0", 8);
    wr32(s1 + 8, 0x1000);
    wr32(s1 + 12, 0x2000);
    wr32(s1 + 16, 0x1000);
    wr32(s1 + 20, 0x1400);
    wr32(s1 + 36, 0x40000040U);

    uint8_t *text = buf + 0x400;
    for (size_t i = 0; i < 4096; i++) {
        text[i] = (uint8_t)(code_seed ^ (uint8_t)((i * 41U + 17U) & 0xFFU));
    }
    if (out_text_hash) *out_text_hash = hash_page_4096(text);

    if (import_dll && import_dll[0]) {
        uint8_t *rdata = buf + 0x1400;
        wr32(rdata + 12, 0x2100);
        size_t n = strlen(import_dll);
        if (n >= 63) n = 63;
        memcpy(rdata + 0x100, import_dll, n);
        rdata[0x100 + n] = '\0';
    }
}

static void finalize_mft_record(uint8_t *rec, uint32_t rec_size, uint16_t usn) {
    uint16_t usa_off = 48;
    uint16_t usa_cnt = (uint16_t)(1 + rec_size / 512);
    wr16(rec + 4, usa_off);
    wr16(rec + 6, usa_cnt);
    wr16(rec + usa_off, usn);
    for (uint16_t i = 1; i < usa_cnt; i++) {
        uint32_t end = (uint32_t)i * 512U;
        rec[usa_off + i * 2U] = rec[end - 2U];
        rec[usa_off + i * 2U + 1U] = rec[end - 1U];
        wr16(rec + end - 2U, usn);
    }
}

static void write_mft_record_ex(uint8_t *mft_base,
                                uint32_t rec_id,
                                uint64_t parent_id,
                                const char *name,
                                bool is_dir,
                                uint64_t data_start_lcn,
                                uint64_t real_clusters,
                                uint64_t sparse_clusters,
                                uint64_t data_real_size,
                                uint64_t fn_real_size) {
    const uint32_t rec_size = 1024;
    uint8_t *rec = mft_base + (size_t)rec_id * rec_size;
    memset(rec, 0, rec_size);
    memcpy(rec, "FILE", 4);
    wr16(rec + 20, 56);
    wr16(rec + 22, is_dir ? 0x03 : 0x01);
    wr32(rec + 28, rec_size);
    wr32(rec + 44, rec_id);

    uint32_t off = 56;
    size_t nlen = strlen(name);
    uint32_t fn_body = (uint32_t)(66 + nlen * 2U);
    uint32_t fn_attr = (uint32_t)((24U + fn_body + 7U) & ~7U);
    wr32(rec + off + 0, 0x30);
    wr32(rec + off + 4, fn_attr);
    rec[off + 8] = 0;
    wr32(rec + off + 16, fn_body);
    wr16(rec + off + 20, 24);
    uint8_t *fn = rec + off + 24;
    wr64(fn + 0, parent_id);
    wr64(fn + 48, fn_real_size);
    fn[64] = (uint8_t)nlen;
    fn[65] = 3;
    for (size_t i = 0; i < nlen; i++) {
        wr16(fn + 66 + i * 2U, (uint16_t)(unsigned char)name[i]);
    }
    off += fn_attr;

    if (!is_dir && real_clusters > 0) {
        uint8_t runs[24];
        size_t rpos = 0;
        runs[rpos++] = 0x22;
        wr16(runs + rpos, (uint16_t)real_clusters); rpos += 2;
        wr16(runs + rpos, (uint16_t)data_start_lcn); rpos += 2;
        if (sparse_clusters > 0) {
            runs[rpos++] = 0x02; // 2-byte sparse length, 0-byte LCN offset
            wr16(runs + rpos, (uint16_t)sparse_clusters); rpos += 2;
        }
        runs[rpos++] = 0x00;

        uint64_t total_clusters = real_clusters + sparse_clusters;
        uint32_t attr_len = (uint32_t)((64U + rpos + 7U) & ~7U);
        wr32(rec + off + 0, 0x80);
        wr32(rec + off + 4, attr_len);
        rec[off + 8] = 1;
        wr64(rec + off + 16, 0);
        wr64(rec + off + 24, total_clusters - 1ULL);
        wr16(rec + off + 32, 64);
        wr64(rec + off + 40, total_clusters * 4096ULL);
        wr64(rec + off + 48, data_real_size);
        wr64(rec + off + 56, data_real_size);
        memcpy(rec + off + 64, runs, rpos);
        off += attr_len;
    }

    wr32(rec + off, 0xFFFFFFFFU);
    wr32(rec + 24, off + 8U);
    finalize_mft_record(rec, rec_size, 0x0001);
}

static void write_mft_record(uint8_t *mft_base,
                             uint32_t rec_id,
                             uint64_t parent_id,
                             const char *name,
                             bool is_dir,
                             uint64_t data_start_lcn,
                             uint64_t real_clusters,
                             uint64_t sparse_clusters,
                             uint64_t real_size) {
    write_mft_record_ex(mft_base, rec_id, parent_id, name, is_dir,
                        data_start_lcn, real_clusters, sparse_clusters,
                        real_size, real_size);
}

static bool contains_hash(const TestHvPrioEntry *ents, uint32_t count, uint64_t hash, uint8_t *out_tier) {
    for (uint32_t i = 0; i < count; i++) {
        if (ents[i].page_hash == hash) {
            if (out_tier) *out_tier = ents[i].tier;
            return true;
        }
    }
    return false;
}

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); \
        return 1; \
    } \
} while (0)

int main(void) {
    char tmp_dir[] = "/tmp/vim-prio-scanner-XXXXXX";
    CHECK(mkdtemp(tmp_dir) != NULL, "mkdtemp failed: %s", strerror(errno));

    char disk_path[512];
    snprintf(disk_path, sizeof(disk_path), "%s/synth-ntfs.raw", tmp_dir);

    const uint64_t part_lba = 2048;
    const uint64_t part_off = part_lba * 512ULL;
    const uint32_t cluster_bytes = 4096;
    const uint64_t total_size = part_off + 256ULL * cluster_bytes;
    uint8_t *img = (uint8_t *)calloc(1, (size_t)total_size);
    CHECK(img != NULL, "calloc disk image failed");

    // MBR NTFS partition
    uint8_t *pe = img + 446;
    pe[4] = 0x07;
    wr32(pe + 8, (uint32_t)part_lba);
    wr32(pe + 12, (uint32_t)(256U * (cluster_bytes / 512U)));
    img[510] = 0x55;
    img[511] = 0xAA;

    // NTFS boot sector
    uint8_t *bs = img + part_off;
    memcpy(bs + 3, "NTFS    ", 8);
    wr16(bs + 11, 512);
    bs[13] = 8;
    wr64(bs + 40, 256ULL * 8ULL);
    wr64(bs + 48, 4);
    bs[64] = (uint8_t)(int8_t)-10;
    bs[510] = 0x55;
    bs[511] = 0xAA;

    uint8_t *mft = img + part_off + 4ULL * cluster_bytes;
    write_mft_record(mft, 0, 5, "$MFT", false, 4, 8, 0, 32 * 1024);
    write_mft_record(mft, 5, 5, ".", true, 0, 0, 0, 0);
    write_mft_record(mft, 10, 5, "Apps", true, 0, 0, 0, 0);
    write_mft_record(mft, 11, 5, "Windows", true, 0, 0, 0, 0);
    write_mft_record(mft, 12, 11, "System32", true, 0, 0, 0, 0);

    // Prepare 4 PE32+ files in clusters 12, 16, 20, 24 (0x3000 = 3 clusters each for header+.text+.rdata)
    uint64_t h_exe = 0, h_small = 0, h_bloated = 0, h_ntdll = 0;
    fill_pe32plus(img + part_off + 12ULL * cluster_bytes, 0x3000, false, 0x11, "ntdll.dll", &h_exe);
    fill_pe32plus(img + part_off + 16ULL * cluster_bytes, 0x3000, true,  0x22, "kernel32.dll", &h_small);
    fill_pe32plus(img + part_off + 20ULL * cluster_bytes, 0x3000, true,  0x33, NULL, &h_bloated);
    fill_pe32plus(img + part_off + 24ULL * cluster_bytes, 0x3000, true,  0x44, NULL, &h_ntdll);

    // MFT 13: C:\Apps\geekbench7.exe (normal size 0x3000, imports ntdll.dll)
    write_mft_record(mft, 13, 10, "geekbench7.exe", false, 12, 3, 0, 0x3000);
    // MFT 14: C:\Apps\small_helper.dll (normal companion DLL, size 0x3000, imports kernel32.dll)
    write_mft_record(mft, 14, 10, "small_helper.dll", false, 16, 3, 0, 0x3000);
    // MFT 15: C:\Apps\tensorrt_rtx_1_6.dll (bloated 40 MiB companion DLL -> 3 real + 10237 sparse clusters)
    const uint64_t bloated_size = 40ULL << 20;
    write_mft_record(mft, 15, 10, "tensorrt_rtx_1_6.dll", false, 20, 3, (bloated_size / 4096ULL) - 3ULL, bloated_size);
    // MFT 16: C:\Windows\System32\ntdll.dll (core OS DLL)
    write_mft_record(mft, 16, 12, "ntdll.dll", false, 24, 3, 0, 0x3000);

    FILE *fp = fopen(disk_path, "wb");
    CHECK(fp != NULL, "fopen disk failed");
    CHECK(fwrite(img, 1, (size_t)total_size, fp) == (size_t)total_size, "fwrite disk failed");
    fclose(fp);
    free(img);

    // ------------------------------------------------------------------------
    // Test 1: PriorityExecutable = "geekbench7.exe" (tier = MAX=2)
    // Expected:
    //  (a) tensorrt_rtx_1_6.dll (> 32 MiB) skipped by Phase B
    //  (b) System32\ntdll.dll NOT promoted to HVPRIO01 in Phase C
    //  (c) geekbench7.exe + small_helper.dll scanned cleanly at tier 2
    // ------------------------------------------------------------------------
    char hvprio_path[512];
    snprintf(hvprio_path, sizeof(hvprio_path), "%s/hvprio-gb7.bin", tmp_dir);
    const char *exe1[] = { "geekbench7.exe" };
    const uint8_t tier1[] = { VIM_HVPRIO_TIER_MAX };
    size_t matched1 = 0, pages1 = 0;
    int rc = VIMGuestDiskExtractPriorityPageHashes(disk_path, exe1, tier1, 1,
                                                   hvprio_path, &matched1, &pages1);
    CHECK(rc == 0, "ExtractPriorityPageHashes failed rc=%d", rc);
    CHECK(matched1 == 2 && pages1 == 2,
          "Expected matched=2 (geekbench7.exe + small_helper.dll) pages=2, got matched=%zu pages=%zu",
          matched1, pages1);

    FILE *bfp = fopen(hvprio_path, "rb");
    CHECK(bfp != NULL, "open hvprio_path failed");
    TestHvPrioHdr hdr;
    CHECK(fread(&hdr, 1, sizeof(hdr), bfp) == sizeof(hdr), "read hdr failed");
    CHECK(memcmp(hdr.magic, "HVPRIO01", 8) == 0 && hdr.count == 2,
          "Expected HVPRIO01 count=2, got count=%u", hdr.count);
    TestHvPrioEntry ents[8];
    CHECK(fread(ents, sizeof(TestHvPrioEntry), hdr.count, bfp) == hdr.count, "read entries failed");
    fclose(bfp);

    uint8_t t = 0;
    CHECK(contains_hash(ents, hdr.count, h_exe, &t) && t == VIM_HVPRIO_TIER_MAX,
          "geekbench7.exe page missing or wrong tier (%u)", t);
    CHECK(contains_hash(ents, hdr.count, h_small, &t) && t == VIM_HVPRIO_TIER_MAX,
          "small_helper.dll companion page missing or wrong tier (%u)", t);
    CHECK(!contains_hash(ents, hdr.count, h_bloated, NULL),
          "Bloated >32 MiB DLL (tensorrt_rtx_1_6.dll) MUST be skipped by Phase B!");
    CHECK(!contains_hash(ents, hdr.count, h_ntdll, NULL),
          "System32\\ntdll.dll MUST NOT be promoted into HVPRIO01 by Phase C!");

    // ------------------------------------------------------------------------
    // Test 2: Explicit match in PriorityExecutables overrides Phase B 32 MiB cap
    // ------------------------------------------------------------------------
    char hvprio_explicit[512];
    snprintf(hvprio_explicit, sizeof(hvprio_explicit), "%s/hvprio-explicit.bin", tmp_dir);
    const char *exe2[] = { "tensorrt_rtx_1_6.dll" };
    const uint8_t tier2[] = { VIM_HVPRIO_TIER_HIGH };
    size_t matched2 = 0, pages2 = 0;
    rc = VIMGuestDiskExtractPriorityPageHashes(disk_path, exe2, tier2, 1,
                                               hvprio_explicit, &matched2, &pages2);
    CHECK(rc == 0 && matched2 == 1 && pages2 == 1,
          "Explicitly listed >32 MiB DLL must still match cleanly (rc=%d matched=%zu pages=%zu)",
          rc, matched2, pages2);

    // ------------------------------------------------------------------------
    // Test 3: Performance Monitor process page attribution still preserves sysHashes
    // ------------------------------------------------------------------------
    uint64_t *ownH = NULL, *sysH = NULL;
    size_t ownN = 0, sysN = 0, modN = 0;
    char **mods = NULL;
    rc = VIMGuestDiskExtractProcessPageHashes(disk_path, "geekbench7.exe",
                                              &ownH, &ownN, &sysH, &sysN, &mods, &modN);
    CHECK(rc == 0 && ownN == 2 && sysN == 1 && modN == 2,
          "PerfMon ProcessPageHashes must retain own=2 sys=1 mods=2 (got rc=%d own=%zu sys=%zu mods=%zu)",
          rc, ownN, sysN, modN);
    CHECK(sysH[0] == h_ntdll, "PerfMon sysHashes[0] must be ntdll.dll");
    VIMGuestFreeProcessPageHashes(ownH, sysH, mods, modN);

    // ------------------------------------------------------------------------
    // Test 4: Offline PE file extraction excludes core OS DLLs (System32\ntdll.dll)
    // ------------------------------------------------------------------------
    char out_pe_dir[512];
    snprintf(out_pe_dir, sizeof(out_pe_dir), "%s/extracted-pes", tmp_dir);
    mkdir(out_pe_dir, 0755);
    VIMGuestExtractedPEList list;
    rc = VIMGuestDiskExtractPriorityPEFiles(disk_path, exe1, tier1, 1,
                                            out_pe_dir, 64ULL << 20, 128ULL << 20, &list);
    CHECK(rc == 0, "ExtractPriorityPEFiles failed rc=%d (%s)", rc, list.error);
    bool saw_exe = false, saw_small = false;
    for (size_t i = 0; i < list.count; i++) {
        const char *gp = list.items[i].guest_path ? list.items[i].guest_path : "";
        const char *slash = strrchr(gp, '\\');
        const char *bname = slash ? (slash + 1) : gp;
        if (strcasecmp(bname, "geekbench7.exe") == 0) {
            saw_exe = true;
            CHECK(list.items[i].tier == VIM_HVPRIO_TIER_MAX, "geekbench7.exe offline tier expected 2");
        } else if (strcasecmp(bname, "small_helper.dll") == 0) {
            saw_small = true;
            CHECK(list.items[i].tier == VIM_HVPRIO_TIER_MAX, "small_helper.dll offline tier expected 2");
        } else {
            CHECK(strcasecmp(bname, "ntdll.dll") != 0,
                  "Core OS DLL ntdll.dll must NOT be extracted for application analysis!");
        }
        CHECK(strcasecmp(bname, "tensorrt_rtx_1_6.dll") != 0,
              "tensorrt_rtx_1_6.dll >32 MiB must NOT be extracted by Phase B");
    }
    CHECK(saw_exe && saw_small, "Offline PE extraction missing geekbench7.exe or small_helper.dll");
    VIMGuestFreeExtractedPEList(&list);

    // ------------------------------------------------------------------------
    // Test 5: Case-insensitive System32/SysWOW64 resolution (NTDLL.DLL / KERNELBASE.DLL)
    //         and >128 MiB companion DLL flood budget (6 x 25 MiB = 150 MiB -> capped <= 128 MiB)
    // ------------------------------------------------------------------------
    {
        char flood_disk[512];
        snprintf(flood_disk, sizeof(flood_disk), "%s/synth-flood.raw", tmp_dir);
        uint8_t *fimg = (uint8_t *)calloc(1, (size_t)total_size);
        CHECK(fimg != NULL, "calloc flood image failed");
        uint8_t *fpe = fimg + 446;
        fpe[4] = 0x07;
        wr32(fpe + 8, (uint32_t)part_lba);
        wr32(fpe + 12, (uint32_t)(256U * (cluster_bytes / 512U)));
        fimg[510] = 0x55; fimg[511] = 0xAA;
        uint8_t *fbs = fimg + part_off;
        memcpy(fbs + 3, "NTFS    ", 8);
        wr16(fbs + 11, 512); fbs[13] = 8;
        wr64(fbs + 40, 256ULL * 8ULL); wr64(fbs + 48, 4);
        fbs[64] = (uint8_t)(int8_t)-10; fbs[510] = 0x55; fbs[511] = 0xAA;

        uint8_t *fmft = fimg + part_off + 4ULL * cluster_bytes;
        write_mft_record(fmft, 0, 5, "$MFT", false, 4, 8, 0, 32 * 1024);
        write_mft_record(fmft, 5, 5, ".", true, 0, 0, 0, 0);
        write_mft_record(fmft, 10, 5, "Apps", true, 0, 0, 0, 0);
        write_mft_record(fmft, 11, 5, "Windows", true, 0, 0, 0, 0);
        write_mft_record(fmft, 12, 11, "SYSTEM32", true, 0, 0, 0, 0);
        write_mft_record(fmft, 13, 11, "SysWOW64", true, 0, 0, 0, 0);

        uint64_t h_fexe = 0, h_fnt = 0, h_fkb = 0, h_over33 = 0, h_flood[6] = {0};
        fill_pe32plus(fimg + part_off + 12ULL * cluster_bytes, 0x3000, false, 0x61, "NTDLL.DLL", &h_fexe);
        fill_pe32plus(fimg + part_off + 16ULL * cluster_bytes, 0x3000, true, 0x62, NULL, &h_fnt);
        // PE32 in SysWOW64\KERNELBASE.DLL
        fill_pe32plus(fimg + part_off + 20ULL * cluster_bytes, 0x3000, true, 0x63, NULL, &h_fkb);
        wr16(fimg + part_off + 20ULL * cluster_bytes + 0x80 + 4, 0x014C);
        wr16(fimg + part_off + 20ULL * cluster_bytes + 0x80 + 20, 0xE0);
        wr16(fimg + part_off + 20ULL * cluster_bytes + 0x80 + 24, 0x010B);

        write_mft_record(fmft, 14, 10, "floodapp.exe", false, 12, 3, 0, 0x3000);
        write_mft_record(fmft, 15, 12, "NTDLL.DLL", false, 16, 3, 0, 0x3000);
        write_mft_record(fmft, 16, 13, "KERNELBASE.DLL", false, 20, 3, 0, 0x3000);

        // Regression for $FILE_NAME.real_size == 0 + non-resident $DATA sizes:
        //  - 6 x 25 MiB companion DLLs (= 150 MiB total) -> Phase B must cap at 5 companions (<= 128 MiB)
        //  - 1 x 33 MiB companion DLL -> Phase B must skip completely (> 32 MiB)
        const uint64_t comp25 = 25ULL << 20;
        const uint64_t over33 = 33ULL << 20;
        for (int i = 0; i < 6; i++) {
            uint64_t cl = 24ULL + (uint64_t)i * 4ULL;
            fill_pe32plus(fimg + part_off + cl * cluster_bytes, 0x3000, true, (uint8_t)(0x70 + i), NULL, &h_flood[i]);
            char dn[32];
            snprintf(dn, sizeof(dn), "comp_%d.dll", i);
            write_mft_record_ex(fmft, (uint32_t)(17 + i), 10, dn, false, cl, 3, (comp25 / 4096ULL) - 3ULL, comp25, 0);
        }
        fill_pe32plus(fimg + part_off + 48ULL * cluster_bytes, 0x3000, true, 0x7A, NULL, &h_over33);
        write_mft_record_ex(fmft, 23, 10, "over_33mb.dll", false, 48, 3, (over33 / 4096ULL) - 3ULL, over33, 0);
        FILE *ffp = fopen(flood_disk, "wb");
        CHECK(ffp != NULL, "fopen flood disk failed");
        CHECK(fwrite(fimg, 1, (size_t)total_size, ffp) == (size_t)total_size, "fwrite flood disk failed");
        fclose(ffp);
        free(fimg);

        char fhvp[512];
        snprintf(fhvp, sizeof(fhvp), "%s/hvprio-flood.bin", tmp_dir);
        const char *fexes[] = { "floodapp.exe" };
        const uint8_t ftiers[] = { VIM_HVPRIO_TIER_MAX };
        size_t fm = 0, fp_cnt = 0;
        rc = VIMGuestDiskExtractPriorityPageHashes(flood_disk, fexes, ftiers, 1, fhvp, &fm, &fp_cnt);
        CHECK(rc == 0 && fm == 6 && fp_cnt == 6,
              "150 MiB companion flood with $FILE_NAME.real_size=0 must cap at 5 companions + 1 exe = 6 (got rc=%d m=%zu p=%zu)",
              rc, fm, fp_cnt);
        FILE *fhfp = fopen(fhvp, "rb");
        CHECK(fhfp != NULL, "open hvprio-flood failed");
        TestHvPrioHdr fhdr;
        CHECK(fread(&fhdr, 1, sizeof(fhdr), fhfp) == sizeof(fhdr) && fhdr.count == 6, "read flood hdr failed");
        TestHvPrioEntry fents[16];
        CHECK(fread(fents, sizeof(TestHvPrioEntry), fhdr.count, fhfp) == fhdr.count, "read flood entries failed");
        fclose(fhfp);
        CHECK(!contains_hash(fents, fhdr.count, h_over33, NULL),
              "33 MiB companion DLL with $FILE_NAME.real_size=0 MUST be skipped by Phase B!");
        CHECK(contains_hash(fents, fhdr.count, h_fexe, NULL) && !contains_hash(fents, fhdr.count, h_fnt, NULL),
              "floodapp.exe must be hashed and SYSTEM32\\NTDLL.DLL must be excluded from HVPRIO01");

        char fout[512];
        snprintf(fout, sizeof(fout), "%s/extracted-flood", tmp_dir);
        VIMGuestExtractedPEList flist;
        rc = VIMGuestDiskExtractPriorityPEFiles(flood_disk, fexes, ftiers, 1, fout, 1024ULL << 20, 512ULL << 20, &flist);
        CHECK(rc == 0 && flist.total_bytes <= (128ULL << 20) + 0x3000ULL,
              "Extracted companion flood must stay <= 128 MiB + app exe (got total_bytes=%llu)",
              (unsigned long long)flist.total_bytes);
        bool saw_nt_ci = false;
        for (size_t i = 0; i < flist.count; i++) {
            const char *gp = flist.items[i].guest_path ? flist.items[i].guest_path : "";
            if (strcasecmp(gp, "C:\\Windows\\SYSTEM32\\NTDLL.DLL") == 0) {
                saw_nt_ci = true;
            }
        }
        CHECK(!saw_nt_ci, "Core OS DLL SYSTEM32\\NTDLL.DLL must NOT be extracted for application analysis");
        // Verify case-insensitive SYSTEM32\NTDLL.DLL still resolves for PerfMon process page attribution
        uint64_t *fown = NULL, *fsys = NULL;
        size_t fownN = 0, fsysN = 0, fmodN = 0;
        char **fmods = NULL;
        rc = VIMGuestDiskExtractProcessPageHashes(flood_disk, "floodapp.exe",
                                                  &fown, &fownN, &fsys, &fsysN, &fmods, &fmodN);
        CHECK(rc == 0 && fsysN == 1 && fsys[0] == h_fnt,
              "Case-varied SYSTEM32\\NTDLL.DLL must resolve via Phase C for PerfMon (rc=%d fsysN=%zu)", rc, fsysN);
        VIMGuestFreeProcessPageHashes(fown, fsys, fmods, fmodN);
        VIMGuestFreeExtractedPEList(&flist);
        unlink(fhvp);
        unlink(flood_disk);
    }

    // Cleanup temp artifacts
    unlink(hvprio_path);
    unlink(hvprio_explicit);
    unlink(disk_path);
    // Clean extracted dir entries if present
    char rm_cmd[600];
    snprintf(rm_cmd, sizeof(rm_cmd), "/bin/rm -rf '%s'", tmp_dir);
    system(rm_cmd);

    printf("PASS: test-priority-pe-scanner (Phase B 32 MiB cap, explicit target override, Phase C OS DLL anti-poisoning, normal app scan)\n");
    return 0;
}
