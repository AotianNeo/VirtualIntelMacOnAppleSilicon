// Offline Tier-3 HVDBT AOT Cache Injector & Inspector.
// Links directly against CEngine/aot_cache.c so the on-disk HVDBTAOT v2 format,
// XXH64 checksums, and aot_compute_abi_hash() are 100% binary-identical to engine-run.

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

#include "aot_cache.h"

// Exact mirror of on-disk HVDBTAOT v2 structures from CEngine/aot_cache.c (verified via _Static_assert).
typedef struct {
    char     magic[8];
    uint32_t format_version;
    uint32_t header_bytes;
    uint64_t abi_hash;
    uint32_t index_buckets;
    uint32_t entry_count;
    uint32_t t2_entry_count;
    uint32_t flags;
    uint64_t index_offset;
    uint64_t payload_offset;
    uint64_t file_bytes;
    uint64_t payload_xxh64;
} DiskFileHdr;

typedef struct {
    uint64_t key_hash;
    uint64_t rec_off;
} DiskIdxSlot;

typedef struct {
    AotKey   key;
    uint64_t orig_rip;
    uint32_t code_words;
    uint16_t pcm_count;
    uint16_t reloc_count;
    uint16_t read_off;
    uint16_t read_bytes;
    uint16_t t2_patch_word_off;
    uint16_t t2_head_off;
    uint16_t t2_min_off;
    uint16_t t2_span_bytes;
    uint32_t priority;
    uint32_t rec_xxh32;
    uint8_t  has_t2_meta;
    uint8_t  pad[3];
} DiskRecHdr;

_Static_assert(sizeof(DiskFileHdr) == 72, "DiskFileHdr mismatch");
_Static_assert(sizeof(DiskIdxSlot) == 16, "DiskIdxSlot mismatch");
_Static_assert(sizeof(DiskRecHdr) == 64, "DiskRecHdr mismatch");

// Compact binary input produced by t3_compile.py (.t3bin).
typedef struct __attribute__((packed)) {
    char     magic[8]; // "HVDBTT3B"
    uint64_t head_rip;
    uint16_t page_offset;
    uint16_t min_off;
    uint16_t span_bytes;
    uint16_t t3_flags; // bit 0: inject as Tier-1 AOT record (for multi-block OP_JMP diamond loops)
    uint32_t code_words;
    uint32_t pcm_count;
    uint32_t reloc_count;
} T3BinHdr;

static bool probe_sysctl_u32(const char *name) {
#ifdef __APPLE__
    uint32_t v = 0;
    size_t len = sizeof v;
    return sysctlbyname(name, &v, &len, NULL, 0) == 0 && v != 0;
#else
    (void)name;
    return false;
#endif
}

// Compute default engine-run (ENGINE_FAST_FLAGS=1, CPL=3, 64-bit, Tier-2) AotKey mode_bits & flags.
static void default_mode_and_flags(int cpl, bool precise_flags, bool tzcnt,
                                   uint32_t *out_mode, uint16_t *out_flags) {
    uint32_t m = (uint32_t)(cpl & 3);
    m |= AOT_MODE_IS_T2;
    if (precise_flags) m |= AOT_MODE_PRECISE_FLAGS;
    if (tzcnt) m |= AOT_MODE_TZCNT_LZCNT;
    if (probe_sysctl_u32("hw.optional.arm.FEAT_AFP")) m |= AOT_MODE_FPCR_MERGE;
    m |= AOT_MODE_NATIVE_DAG;
    m |= AOT_MODE_NATIVE_L1;
    m |= AOT_MODE_OPT_PEEP;
    m |= AOT_MODE_OPT_YMM_CACHE;
    if (!precise_flags) m |= AOT_MODE_T2_ENABLED;
    m |= AOT_MODE_KEEP_KPTI; // Engine.swift sets keep_kernel_tables = !options.hybrid
    if (probe_sysctl_u32("hw.optional.arm.FEAT_DotProd")) m |= AOT_MODE_ISA_DP;
    if (probe_sysctl_u32("hw.optional.arm.FEAT_I8MM")) m |= AOT_MODE_ISA_I8MM;
    m |= AOT_MODE_HW_POPCNT;
    m |= AOT_MODE_INLINE_PIC;

    uint16_t f = 0;
    if (probe_sysctl_u32("hw.optional.arm.FEAT_CSSC")) f |= AOT_FLAG_HOST_CSSC;

    *out_mode = m;
    *out_flags = f;
}

static size_t align8(size_t n) { return (n + 7U) & ~(size_t)7U; }

static bool unpack_disk_rec(const uint8_t *buf, size_t fsz, uint64_t off, AotBlockView *out) {
    if ((off & 7ULL) != 0 || off + sizeof(DiskRecHdr) > fsz) return false;
    const DiskRecHdr *h = (const DiskRecHdr *)(buf + off);
    size_t pos = sizeof(DiskRecHdr);
    const uint32_t *code = (const uint32_t *)(buf + off + pos);
    pos += (size_t)h->code_words * 4;
    const PcMap *pcm = (const PcMap *)(buf + off + pos);
    pos += (size_t)h->pcm_count * sizeof(PcMap);
    const AotReloc *relocs = (const AotReloc *)(buf + off + pos);
    pos += (size_t)h->reloc_count * sizeof(AotReloc);
    pos = align8(pos);
    const T2TrapMeta *tm = h->has_t2_meta ? (const T2TrapMeta *)(buf + off + pos) : NULL;
    if (h->has_t2_meta) pos += sizeof(T2TrapMeta);
    if (off + pos > fsz) return false;

    memset(out, 0, sizeof *out);
    out->key = h->key;
    out->orig_rip = h->orig_rip;
    out->code = code;
    out->code_words = h->code_words;
    out->pcm = pcm;
    out->pcm_count = h->pcm_count;
    out->relocs = relocs;
    out->reloc_count = h->reloc_count;
    out->read_off = h->read_off;
    out->read_bytes = h->read_bytes;
    out->t2_patch_word_off = h->t2_patch_word_off;
    out->t2_head_off = h->t2_head_off;
    out->t2_min_off = h->t2_min_off;
    out->t2_span_bytes = h->t2_span_bytes;
    out->priority = h->priority;
    out->has_t2_meta = (h->has_t2_meta != 0);
    if (tm) out->t2_meta = *tm;
    return true;
}

static uint8_t *read_whole_file(const char *path, size_t *out_sz) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    *out_sz = (size_t)sz;
    return buf;
}

static int cmd_inspect(const char *path) {
    size_t fsz = 0;
    uint8_t *buf = read_whole_file(path, &fsz);
    if (!buf || fsz < sizeof(DiskFileHdr)) {
        fprintf(stderr, "t3_aot_inject: cannot read %s\n", path);
        free(buf);
        return 1;
    }
    const DiskFileHdr *fh = (const DiskFileHdr *)buf;
    if (memcmp(fh->magic, AOT_MAGIC_STR, 8) != 0 || fh->format_version != AOT_FORMAT_VERSION) {
        fprintf(stderr, "t3_aot_inject: invalid HVDBTAOT header in %s\n", path);
        free(buf);
        return 1;
    }
    uint64_t local_abi = aot_compute_abi_hash(0);
    printf("AOT file: %s\n", path);
    printf("  format_version=%u entry_count=%u t2_entry_count=%u buckets=%u file_bytes=%" PRIu64 "\n",
           fh->format_version, fh->entry_count, fh->t2_entry_count, fh->index_buckets, fh->file_bytes);
    printf("  abi_hash=0x%016" PRIx64 " (local=0x%016" PRIx64 ", match=%s)\n",
           fh->abi_hash, local_abi, fh->abi_hash == local_abi ? "YES" : "NO");

    const DiskIdxSlot *idx = (const DiskIdxSlot *)(buf + fh->index_offset);
    for (uint32_t i = 0; i < fh->index_buckets; i++) {
        if (!idx[i].rec_off) continue;
        AotBlockView v;
        if (!unpack_disk_rec(buf, fsz, idx[i].rec_off, &v)) continue;
        printf("  [%s] rip=0x%012" PRIx64 " page_hash=0x%016" PRIx64 " off=0x%03x mode=0x%08x flags=0x%04x words=%u pcm=%u relocs=%u prio=%u\n",
               (v.key.mode_bits & AOT_MODE_IS_T2) ? "T2" : "T1",
               v.orig_rip, v.key.page_hash, v.key.page_offset,
               v.key.mode_bits, v.key.flags, v.code_words, v.pcm_count, v.reloc_count, v.priority);
    }
    free(buf);
    return 0;
}

typedef struct {
    AotBlockView view;
    uint8_t *raw_buf;
} LoadedT3Block;

static bool load_t3bin(const char *path, uint64_t abi_hash, uint32_t mode_bits, uint16_t flags, LoadedT3Block *out) {
    size_t fsz = 0;
    uint8_t *buf = read_whole_file(path, &fsz);
    if (!buf || fsz < sizeof(T3BinHdr) + 4096) {
        fprintf(stderr, "t3_aot_inject: invalid .t3bin %s\n", path);
        free(buf);
        return false;
    }
    const T3BinHdr *h = (const T3BinHdr *)buf;
    if (memcmp(h->magic, "HVDBTT3B", 8) != 0) {
        fprintf(stderr, "t3_aot_inject: bad magic in %s\n", path);
        free(buf);
        return false;
    }
    size_t off = sizeof(T3BinHdr);
    const uint8_t *page = buf + off;
    off += 4096;
    const uint32_t *code = (const uint32_t *)(buf + off);
    off += (size_t)h->code_words * 4;
    const PcMap *pcm = (const PcMap *)(buf + off);
    off += (size_t)h->pcm_count * sizeof(PcMap);
    const AotReloc *relocs = (const AotReloc *)(buf + off);
    off += (size_t)h->reloc_count * sizeof(AotReloc);
    if (off > fsz) {
        fprintf(stderr, "t3_aot_inject: truncated .t3bin %s\n", path);
        free(buf);
        return false;
    }

    bool as_t1 = (h->t3_flags & 1u) != 0;
    memset(out, 0, sizeof *out);
    out->raw_buf = buf;
    out->view.key.page_hash = aot_hash_page(page);
    out->view.key.abi_hash = abi_hash;
    out->view.key.mode_bits = as_t1 ? (mode_bits & ~AOT_MODE_IS_T2) : (mode_bits | AOT_MODE_IS_T2);
    out->view.key.page_offset = h->page_offset;
    out->view.key.flags = flags;
    out->view.orig_rip = h->head_rip;
    out->view.code = code;
    out->view.code_words = h->code_words;
    out->view.pcm = pcm;
    out->view.pcm_count = (uint16_t)h->pcm_count;
    out->view.relocs = relocs;
    out->view.reloc_count = (uint16_t)h->reloc_count;
    out->view.read_off = h->min_off;
    out->view.read_bytes = h->span_bytes;
    out->view.t2_patch_word_off = AOT_NO_PATCH_WORD;
    out->view.t2_head_off = 0; // pcm_base_rip == head_rip
    out->view.t2_min_off = h->min_off;
    out->view.t2_span_bytes = h->span_bytes;
    out->view.priority = as_t1 ? AOT_PRIO_TIER1 : AOT_PRIO_TIER2;
    out->view.has_t2_meta = false;
    return true;
}

static bool key_eq(const AotKey *a, const AotKey *b) {
    return a->page_hash == b->page_hash && a->abi_hash == b->abi_hash &&
           a->mode_bits == b->mode_bits && a->page_offset == b->page_offset && a->flags == b->flags;
}

static void usage(void) {
    fprintf(stderr,
            "Usage:\n"
            "  t3_aot_inject --inspect <cache.aot>\n"
            "  t3_aot_inject --out <tier3.aot> [--seed <seed.aot>] [--cpl <0..3>] [--mode-bits <hex>] [--flags <hex>] --block <a.t3bin> [--block <b.t3bin> ...]\n");
}

int main(int argc, char **argv) {
    const char *inspect_path = NULL;
    const char *out_path = NULL;
    const char *seed_path = NULL;
    const char *blocks[256];
    int block_cnt = 0;
    int cpl = 3;
    bool have_mode = false, have_flags = false;
    uint32_t cli_mode = 0;
    uint16_t cli_flags = 0;
    uint64_t build_stamp = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--inspect") && i + 1 < argc) inspect_path = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out_path = argv[++i];
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed_path = argv[++i];
        else if (!strcmp(argv[i], "--block") && i + 1 < argc) {
            if (block_cnt < 256) blocks[block_cnt++] = argv[++i];
        }
        else if (!strcmp(argv[i], "--cpl") && i + 1 < argc) cpl = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--mode-bits") && i + 1 < argc) { cli_mode = (uint32_t)strtoull(argv[++i], NULL, 0); have_mode = true; }
        else if (!strcmp(argv[i], "--flags") && i + 1 < argc) { cli_flags = (uint16_t)strtoull(argv[++i], NULL, 0); have_flags = true; }
        else if (!strcmp(argv[i], "--build-stamp") && i + 1 < argc) build_stamp = strtoull(argv[++i], NULL, 0);
        else { usage(); return 2; }
    }

    if (inspect_path) return cmd_inspect(inspect_path);
    if (!out_path || block_cnt == 0) { usage(); return 2; }

    uint64_t abi_hash = aot_compute_abi_hash(build_stamp);
    uint32_t mode_bits = 0;
    uint16_t flags = 0;
    default_mode_and_flags(cpl, false, true, &mode_bits, &flags);

    // Optionally load seed .aot to inherit exact runtime mode_bits/flags and preserve existing blocks
    uint8_t *seed_buf = NULL;
    size_t seed_sz = 0;
    if (seed_path) {
        seed_buf = read_whole_file(seed_path, &seed_sz);
        if (seed_buf && seed_sz >= sizeof(DiskFileHdr)) {
            const DiskFileHdr *fh = (const DiskFileHdr *)seed_buf;
            if (memcmp(fh->magic, AOT_MAGIC_STR, 8) == 0 && fh->format_version == AOT_FORMAT_VERSION &&
                fh->abi_hash == abi_hash) {
                const DiskIdxSlot *idx = (const DiskIdxSlot *)(seed_buf + fh->index_offset);
                for (uint32_t i = 0; i < fh->index_buckets; i++) {
                    if (!idx[i].rec_off) continue;
                    AotBlockView sv;
                    if (unpack_disk_rec(seed_buf, seed_sz, idx[i].rec_off, &sv)) {
                        if ((int)(sv.key.mode_bits & AOT_MODE_CPL_MASK) == cpl) {
                            if (!have_mode) mode_bits = sv.key.mode_bits | AOT_MODE_IS_T2;
                            if (!have_flags) flags = (uint16_t)(sv.key.flags & ~AOT_FLAG_T2_MULTIPAGE);
                            break;
                        }
                    }
                }
            }
        }
    }
    if (have_mode) mode_bits = cli_mode | AOT_MODE_IS_T2;
    if (have_flags) flags = cli_flags;

    LoadedT3Block *loaded = (LoadedT3Block *)calloc((size_t)block_cnt, sizeof(LoadedT3Block));
    for (int i = 0; i < block_cnt; i++) {
        if (!load_t3bin(blocks[i], abi_hash, mode_bits, flags, &loaded[i])) {
            free(seed_buf);
            for (int j = 0; j < i; j++) free(loaded[j].raw_buf);
            free(loaded);
            return 1;
        }
    }

    // Write cleanly to a fresh AOT file (so replaced keys from seed_path are truly upgraded!)
    unlink(out_path);
    AotCache *cache = aot_open(out_path, abi_hash, AOT_DEFAULT_MAX_BYTES);
    if (!cache) {
        fprintf(stderr, "t3_aot_inject: aot_open(%s) failed\n", out_path);
        return 1;
    }

    // 1. Record all Tier-3 LLVM blocks first (AOT_PRIO_TIER2)
    for (int i = 0; i < block_cnt; i++) {
        if (!aot_record(cache, &loaded[i].view)) {
            fprintf(stderr, "t3_aot_inject: aot_record failed for block %d\n", i);
            aot_close(cache, false);
            return 1;
        }
    }

    // 2. Carry forward non-overridden blocks from seed_path (if any)
    uint32_t carried = 0, replaced = 0;
    if (seed_buf && seed_sz >= sizeof(DiskFileHdr)) {
        const DiskFileHdr *fh = (const DiskFileHdr *)seed_buf;
        if (memcmp(fh->magic, AOT_MAGIC_STR, 8) == 0 && fh->format_version == AOT_FORMAT_VERSION &&
            fh->abi_hash == abi_hash) {
            const DiskIdxSlot *idx = (const DiskIdxSlot *)(seed_buf + fh->index_offset);
            for (uint32_t i = 0; i < fh->index_buckets; i++) {
                if (!idx[i].rec_off) continue;
                AotBlockView sv;
                if (!unpack_disk_rec(seed_buf, seed_sz, idx[i].rec_off, &sv)) continue;
                bool dup = false;
                for (int k = 0; k < block_cnt; k++) {
                    if (key_eq(&sv.key, &loaded[k].view.key)) { dup = true; break; }
                }
                if (dup) { replaced++; continue; }
                if (aot_record(cache, &sv)) carried++;
            }
        }
    }

    bool ok = aot_save(cache);
    aot_close(cache, false);

    fprintf(stderr,
            "[t3_aot_inject] %s out=%s injected=%d replaced=%u carried=%u abi=0x%016" PRIx64 " mode=0x%08x flags=0x%04x\n",
            ok ? "OK" : "FAIL", out_path, block_cnt, replaced, carried, abi_hash, mode_bits, flags);

    free(seed_buf);
    for (int i = 0; i < block_cnt; i++) free(loaded[i].raw_buf);
    free(loaded);
    return ok ? 0 : 1;
}
