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
    uint32_t pinned_entry_count;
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
#define T3BIN_FLAG_AS_T1    (1u << 0) // multi-block OP_JMP diamond loop (inject under T1 key, prio=AOT_PRIO_TIER3)
#define T3BIN_FLAG_COMPAT   (1u << 1) // 32-bit WOW64 compat / Legacy32 (AOT_MODE_COMPAT)
#define T3BIN_FLAG_LEGACY32 (1u << 2) // 32-bit Legacy32 XP protected mode (AOT_MODE_COMPAT | AOT_FLAG_LEGACY32)
#define T3BIN_FLAG_GUEST_FP (1u << 3) // loop reads/writes guest XMM/YMM (TS=0 view ONLY; pure-int=0 records BOTH TS=0 and TS=1)

typedef struct __attribute__((packed)) {
    char     magic[8]; // "HVDBTT3B"
    uint64_t head_rip;
    uint16_t page_offset;
    uint16_t min_off;
    uint16_t span_bytes;
    uint16_t t3_flags; // T3BIN_FLAG_*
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

// Compute exact default HybridHypervisor runtime AotKey mode_bits & flags on this Apple Silicon host.
static void default_mode_and_flags(int cpl, bool compat, bool legacy32,
                                   bool precise_flags, bool tzcnt,
                                   bool hybrid, bool smp,
                                   uint32_t *out_mode, uint16_t *out_flags) {
    uint32_t m = (uint32_t)(cpl & 3);
    if (compat || legacy32) m |= AOT_MODE_COMPAT;
    m |= AOT_MODE_IS_T2;
    if (smp) m |= AOT_MODE_SMP;
    if (precise_flags) m |= AOT_MODE_PRECISE_FLAGS;
    if (tzcnt) m |= AOT_MODE_TZCNT_LZCNT;
    if (hybrid) m |= AOT_MODE_HYBRID;
    if (probe_sysctl_u32("hw.optional.arm.FEAT_AFP")) m |= AOT_MODE_FPCR_MERGE;
    m |= AOT_MODE_NATIVE_DAG;
    m |= AOT_MODE_NATIVE_L1;
    m |= AOT_MODE_OPT_PEEP;
    m |= AOT_MODE_OPT_YMM_CACHE;
    if (!precise_flags) m |= AOT_MODE_T2_ENABLED;
    if (!hybrid) m |= AOT_MODE_KEEP_KPTI; // Engine.swift sets keep_kernel_tables = !options.hybrid
    if (probe_sysctl_u32("hw.optional.arm.FEAT_DotProd")) m |= AOT_MODE_ISA_DP;
    if (probe_sysctl_u32("hw.optional.arm.FEAT_I8MM")) m |= AOT_MODE_ISA_I8MM;
    m |= AOT_MODE_HW_POPCNT;
    m |= AOT_MODE_INLINE_PIC;

    uint16_t f = 0;
    if (legacy32) f |= AOT_FLAG_LEGACY32;
    if (probe_sysctl_u32("hw.optional.arm.FEAT_CSSC")) f |= AOT_FLAG_HOST_CSSC;

    *out_mode = m;
    *out_flags = f;
}

static size_t align8(size_t n) { return (n + 7U) & ~(size_t)7U; }

static bool valid_index_span(const DiskFileHdr *fh, size_t fsz) {
    if (!fh || fh->index_buckets == 0 || fh->index_offset > fsz)
        return false;
    uint64_t avail = (uint64_t)(fsz - fh->index_offset);
    return (uint64_t)fh->index_buckets <= avail / sizeof(DiskIdxSlot);
}

static bool unpack_disk_rec(const uint8_t *buf, size_t fsz, uint64_t off, AotBlockView *out) {
    if ((off & 7ULL) != 0 || off > fsz || (size_t)(fsz - off) < sizeof(DiskRecHdr)) return false;
    const DiskRecHdr *h = (const DiskRecHdr *)(buf + off);
    if (h->code_words == 0 || h->code_words > 12288U ||
        h->pcm_count > 1536U || h->reloc_count > 512U)
        return false;
    uint64_t pos = sizeof(DiskRecHdr);
    const uint32_t *code = (const uint32_t *)(buf + off + pos);
    pos += (uint64_t)h->code_words * 4ULL;
    const PcMap *pcm = (const PcMap *)(buf + off + pos);
    pos += (uint64_t)h->pcm_count * sizeof(PcMap);
    const AotReloc *relocs = (const AotReloc *)(buf + off + pos);
    pos += (uint64_t)h->reloc_count * sizeof(AotReloc);
    pos = (pos + 7ULL) & ~7ULL;
    if (pos > (uint64_t)(fsz - off)) return false;
    const T2TrapMeta *tm = h->has_t2_meta ? (const T2TrapMeta *)(buf + off + pos) : NULL;
    if (h->has_t2_meta) {
        if ((uint64_t)(fsz - off) - pos < sizeof(T2TrapMeta)) return false;
        pos += sizeof(T2TrapMeta);
    }
    if (pos > (uint64_t)(fsz - off)) return false;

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
    // Count leading AOT_PRIO_TIER3 records starting at payload_offset
    uint32_t t3_leading = 0;
    uint64_t walk = fh->payload_offset;
    while (t3_leading < fh->entry_count && walk + sizeof(DiskRecHdr) <= fsz) {
        const DiskRecHdr *rh = (const DiskRecHdr *)(buf + walk);
        if (rh->code_words == 0 || rh->priority != AOT_PRIO_TIER3) break;
        size_t rsz = sizeof(DiskRecHdr) + (size_t)rh->code_words * 4 +
                     (size_t)rh->pcm_count * sizeof(PcMap) +
                     (size_t)rh->reloc_count * sizeof(AotReloc);
        rsz = align8(rsz);
        if (rh->has_t2_meta) rsz += sizeof(T2TrapMeta);
        rsz = align8(rsz);
        if (walk + rsz > fsz) break;
        t3_leading++;
        walk += rsz;
    }

    printf("AOT file: %s\n", path);
    printf("  format_version=%u entry_count=%u t2_entry_count=%u pinned_entry_count=%u t3_entry_count=%u buckets=%u file_bytes=%" PRIu64 "\n",
           fh->format_version, fh->entry_count, fh->t2_entry_count, fh->pinned_entry_count,
           t3_leading, fh->index_buckets, fh->file_bytes);
    printf("  abi_hash=0x%016" PRIx64 " (local=0x%016" PRIx64 ", match=%s)\n",
           fh->abi_hash, local_abi, fh->abi_hash == local_abi ? "YES" : "NO");

    if (!valid_index_span(fh, fsz)) {
        fprintf(stderr, "t3_aot_inject: corrupted index table in %s\n", path);
        free(buf);
        return 1;
    }
    const DiskIdxSlot *idx = (const DiskIdxSlot *)(buf + fh->index_offset);
    for (uint32_t i = 0; i < fh->index_buckets; i++) {
        if (!idx[i].rec_off) continue;
        AotBlockView v;
        if (!unpack_disk_rec(buf, fsz, idx[i].rec_off, &v)) continue;
        const char *ptag = (v.priority >= AOT_PRIO_TIER3) ? "T3" :
                           (v.priority >= AOT_PRIO_PINNED) ? "PIN" :
                           (v.key.mode_bits & AOT_MODE_IS_T2) ? "T2" : "T1";
        const char *mtag = (v.key.flags & AOT_FLAG_LEGACY32) ? "leg32" :
                           (v.key.mode_bits & AOT_MODE_COMPAT) ? "wow64" : "x64";
        printf("  [%s/%s] rip=0x%012" PRIx64 " page_hash=0x%016" PRIx64 " off=0x%03x mode=0x%08x flags=0x%04x words=%u pcm=%u relocs=%u prio=%u\n",
               ptag, mtag,
               v.orig_rip, v.key.page_hash, v.key.page_offset,
               v.key.mode_bits, v.key.flags, v.code_words, v.pcm_count, v.reloc_count, v.priority);
    }
    free(buf);
    return 0;
}

typedef struct {
    AotBlockView view;
    uint8_t *raw_buf;
    bool also_as_t1;
    bool guest_fp;
} LoadedT3Block;

typedef struct {
    bool found;
    uint32_t mode_bits;
    uint16_t flags;
} SeedModeInfo;

static int mode_bucket(bool compat, bool legacy32) {
    if (legacy32) return 2;
    if (compat) return 1;
    return 0;
}

static bool load_t3bin(const char *path, uint64_t abi_hash,
                       int cpl, bool cli_compat, bool cli_legacy32,
                       bool no_tzcnt, bool hybrid, bool smp,
                       bool have_cli_mode, uint32_t cli_mode,
                       bool have_cli_flags, uint16_t cli_flags,
                       const SeedModeInfo seed_modes[3], const SeedModeInfo *seed_any_cpl,
                       LoadedT3Block *out) {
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
    if (h->code_words == 0 || h->code_words > 12288U ||
        h->pcm_count > 1536U || h->reloc_count > 512U) {
        fprintf(stderr, "t3_aot_inject: resource limits exceeded in %s (words=%u pcm=%u relocs=%u)\n",
                path, h->code_words, h->pcm_count, h->reloc_count);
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

    bool as_t1 = (h->t3_flags & T3BIN_FLAG_AS_T1) != 0;
    bool guest_fp = (h->t3_flags & T3BIN_FLAG_GUEST_FP) != 0;
    bool blk_legacy32 = cli_legacy32 || ((h->t3_flags & T3BIN_FLAG_LEGACY32) != 0);
    bool blk_compat = blk_legacy32 || cli_compat || ((h->t3_flags & T3BIN_FLAG_COMPAT) != 0);
    int mb = mode_bucket(blk_compat, blk_legacy32);

    uint32_t mode_bits = 0;
    uint16_t flags = 0;
    if (seed_modes[mb].found) {
        mode_bits = seed_modes[mb].mode_bits;
        flags = seed_modes[mb].flags;
    } else if (seed_any_cpl->found) {
        mode_bits = seed_any_cpl->mode_bits;
        flags = seed_any_cpl->flags;
        if (blk_compat) mode_bits |= AOT_MODE_COMPAT;
        else mode_bits &= ~AOT_MODE_COMPAT;
        if (blk_legacy32) flags |= AOT_FLAG_LEGACY32;
        else flags &= (uint16_t)~AOT_FLAG_LEGACY32;
    } else {
        default_mode_and_flags(cpl, blk_compat, blk_legacy32, false, !no_tzcnt, hybrid, smp,
                               &mode_bits, &flags);
    }

    if (have_cli_mode) {
        mode_bits = cli_mode;
        if (blk_compat) mode_bits |= AOT_MODE_COMPAT;
    }
    if (have_cli_flags) {
        flags = cli_flags;
        if (blk_legacy32) flags |= AOT_FLAG_LEGACY32;
    }
    mode_bits |= AOT_MODE_IS_T2;
    flags &= (uint16_t)~(AOT_FLAG_T2_MULTIPAGE | AOT_FLAG_T2_PRIO_MAX | AOT_FLAG_FP_TRAP);

    memset(out, 0, sizeof *out);
    out->raw_buf = buf;
    out->also_as_t1 = as_t1;
    out->guest_fp = guest_fp;
    out->view.key.page_hash = aot_hash_page(page);
    out->view.key.abi_hash = abi_hash;
    out->view.key.mode_bits = mode_bits;
    out->view.key.page_offset = h->page_offset;
    out->view.key.flags = flags;
    out->view.orig_rip = blk_compat ? (uint64_t)(uint32_t)h->head_rip : h->head_rip;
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
    out->view.priority = AOT_PRIO_TIER3;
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
            "  t3_aot_inject --out <tier3.aot> [--seed <seed.aot>] [--cpl <0..3>] [--compat | --legacy32]\n"
            "                [--no-tzcnt] [--hybrid] [--smp] [--mode-bits <hex>] [--flags <hex>]\n"
            "                --block <a.t3bin> [--block <b.t3bin> ...]\n");
}

int main(int argc, char **argv) {
    const char *inspect_path = NULL;
    const char *out_path = NULL;
    const char *seed_path = NULL;
    const char **blocks = NULL;
    int block_cnt = 0, block_cap = 0;
    int cpl = 3;
    bool cli_compat = false, cli_legacy32 = false;
    bool no_tzcnt = false, hybrid = false, smp = false;
    bool replace_tier3 = false;
    bool have_mode = false, have_flags = false;
    uint32_t cli_mode = 0;
    uint16_t cli_flags = 0;
    uint64_t build_stamp = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--inspect") && i + 1 < argc) inspect_path = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out_path = argv[++i];
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed_path = argv[++i];
        else if (!strcmp(argv[i], "--block") && i + 1 < argc) {
            if (block_cnt == block_cap) {
                block_cap = block_cap ? block_cap * 2 : 64;
                blocks = (const char **)realloc(blocks, (size_t)block_cap * sizeof(const char *));
                if (!blocks) return 1;
            }
            blocks[block_cnt++] = argv[++i];
        }
        else if (!strcmp(argv[i], "--cpl") && i + 1 < argc) cpl = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--compat")) cli_compat = true;
        else if (!strcmp(argv[i], "--legacy32")) { cli_legacy32 = true; cli_compat = true; }
        else if (!strcmp(argv[i], "--no-tzcnt")) no_tzcnt = true;
        else if (!strcmp(argv[i], "--hybrid")) hybrid = true;
        else if (!strcmp(argv[i], "--smp")) smp = true;
        else if (!strcmp(argv[i], "--replace-tier3")) replace_tier3 = true;
        else if (!strcmp(argv[i], "--mode-bits") && i + 1 < argc) { cli_mode = (uint32_t)strtoull(argv[++i], NULL, 0); have_mode = true; }
        else if (!strcmp(argv[i], "--flags") && i + 1 < argc) { cli_flags = (uint16_t)strtoull(argv[++i], NULL, 0); have_flags = true; }
        else if (!strcmp(argv[i], "--build-stamp") && i + 1 < argc) build_stamp = strtoull(argv[++i], NULL, 0);
        else { free(blocks); usage(); return 2; }
    }

    if (inspect_path) { free(blocks); return cmd_inspect(inspect_path); }
    if (!out_path || (block_cnt == 0 && !(replace_tier3 && seed_path))) { free(blocks); usage(); return 2; }

    uint64_t abi_hash = aot_compute_abi_hash(build_stamp);

    // Optionally load seed .aot to inherit exact per-mode runtime mode_bits/flags and carry existing blocks.
    SeedModeInfo seed_modes[3];
    SeedModeInfo seed_any_cpl;
    memset(seed_modes, 0, sizeof seed_modes);
    memset(&seed_any_cpl, 0, sizeof seed_any_cpl);

    uint8_t *seed_buf = NULL;
    size_t seed_sz = 0;
    if (seed_path) {
        seed_buf = read_whole_file(seed_path, &seed_sz);
        if (seed_buf && seed_sz >= sizeof(DiskFileHdr)) {
            const DiskFileHdr *fh = (const DiskFileHdr *)seed_buf;
            if (memcmp(fh->magic, AOT_MAGIC_STR, 8) == 0 && fh->format_version == AOT_FORMAT_VERSION &&
                fh->abi_hash == abi_hash && valid_index_span(fh, seed_sz)) {
                const DiskIdxSlot *idx = (const DiskIdxSlot *)(seed_buf + fh->index_offset);
                for (uint32_t i = 0; i < fh->index_buckets; i++) {
                    if (!idx[i].rec_off) continue;
                    AotBlockView sv;
                    if (unpack_disk_rec(seed_buf, seed_sz, idx[i].rec_off, &sv)) {
                        if (replace_tier3 && sv.priority == AOT_PRIO_TIER3)
                            continue;
                        if ((int)(sv.key.mode_bits & AOT_MODE_CPL_MASK) != cpl)
                            continue;
                        bool s_leg32 = (sv.key.flags & AOT_FLAG_LEGACY32) != 0;
                        bool s_compat = s_leg32 || ((sv.key.mode_bits & AOT_MODE_COMPAT) != 0);
                        int mb = mode_bucket(s_compat, s_leg32);
                        uint32_t sm = sv.key.mode_bits | AOT_MODE_IS_T2;
                        uint16_t sf = (uint16_t)(sv.key.flags & ~(AOT_FLAG_T2_MULTIPAGE | AOT_FLAG_T2_PRIO_MAX | AOT_FLAG_FP_TRAP));
                        if (!seed_modes[mb].found) {
                            seed_modes[mb].found = true;
                            seed_modes[mb].mode_bits = sm;
                            seed_modes[mb].flags = sf;
                        }
                        if (!seed_any_cpl.found) {
                            seed_any_cpl.found = true;
                            seed_any_cpl.mode_bits = sm;
                            seed_any_cpl.flags = sf;
                        }
                    }
                }
            }
        }
    }

    LoadedT3Block *loaded = (LoadedT3Block *)calloc((size_t)block_cnt, sizeof(LoadedT3Block));
    int rej_invalid_t3bin = 0;
    for (int i = 0; i < block_cnt; i++) {
        if (!load_t3bin(blocks[i], abi_hash, cpl, cli_compat, cli_legacy32,
                        no_tzcnt, hybrid, smp,
                        have_mode, cli_mode, have_flags, cli_flags,
                        seed_modes, &seed_any_cpl, &loaded[i])) {
            rej_invalid_t3bin++;
            free(seed_buf);
            free(blocks);
            for (int j = 0; j < i; j++) free(loaded[j].raw_buf);
            free(loaded);
            fprintf(stderr, "[t3_aot_inject] REJECT reason=invalid_t3bin file=%s rejected=%d\n", blocks ? "" : "", rej_invalid_t3bin);
            return 1;
        }
    }

    // Write cleanly to a fresh AOT file (so replaced keys from seed_path are truly upgraded!)
    unlink(out_path);
    AotCache *cache = aot_open(out_path, abi_hash, AOT_DEFAULT_MAX_BYTES);
    if (!cache) {
        fprintf(stderr, "t3_aot_inject: aot_open(%s) failed\n", out_path);
        free(seed_buf);
        free(blocks);
        for (int i = 0; i < block_cnt; i++) free(loaded[i].raw_buf);
        free(loaded);
        return 1;
    }

    // 1. Record all Tier-3 LLVM blocks first (AOT_PRIO_TIER3 = 4).
    // For multi-block OP_JMP diamond loops without bailout (`also_as_t1`), record under BOTH
    // T2 (AOT_MODE_IS_T2=1, hit when translate.c DAG-expands from prologue) and T1 (AOT_MODE_IS_T2=0,
    // hit when entered directly at head_rip), ensuring 100% 0-ms cold-start attachment either way!
    int injected_cnt = 0;
    int injected_t3 = 0, injected_t1_alias = 0, injected_fp_trap = 0;
    for (int i = 0; i < block_cnt; i++) {
        if (!aot_record(cache, &loaded[i].view)) {
            fprintf(stderr, "t3_aot_inject: aot_record failed for block %d\n", i);
            aot_close(cache, false);
            free(seed_buf);
            free(blocks);
            for (int j = 0; j < block_cnt; j++) free(loaded[j].raw_buf);
            free(loaded);
            return 1;
        }
        injected_cnt++;
        injected_t3++;
        if (loaded[i].also_as_t1) {
            AotBlockView t1v = loaded[i].view;
            t1v.key.mode_bits &= ~AOT_MODE_IS_T2;
            if (!aot_record(cache, &t1v)) {
                fprintf(stderr, "t3_aot_inject: aot_record(t1 alias) failed for block %d\n", i);
                aot_close(cache, false);
                free(seed_buf);
                free(blocks);
                for (int j = 0; j < block_cnt; j++) free(loaded[j].raw_buf);
                free(loaded);
                return 1;
            }
            injected_cnt++;
            injected_t1_alias++;
        }
        if (!loaded[i].guest_fp) {
            AotBlockView v_ts = loaded[i].view;
            v_ts.key.flags |= AOT_FLAG_FP_TRAP;
            if (!aot_record(cache, &v_ts)) {
                fprintf(stderr, "t3_aot_inject: aot_record(fp_trap alias) failed for block %d\n", i);
                aot_close(cache, false);
                free(seed_buf);
                free(blocks);
                for (int j = 0; j < block_cnt; j++) free(loaded[j].raw_buf);
                free(loaded);
                return 1;
            }
            injected_cnt++;
            injected_fp_trap++;
            if (loaded[i].also_as_t1) {
                AotBlockView t1v_ts = v_ts;
                t1v_ts.key.mode_bits &= ~AOT_MODE_IS_T2;
                if (!aot_record(cache, &t1v_ts)) {
                    fprintf(stderr, "t3_aot_inject: aot_record(t1 fp_trap alias) failed for block %d\n", i);
                    aot_close(cache, false);
                    free(seed_buf);
                    free(blocks);
                    for (int j = 0; j < block_cnt; j++) free(loaded[j].raw_buf);
                    free(loaded);
                    return 1;
                }
                injected_cnt++;
                injected_t1_alias++;
            }
        }
    }

    // 2. Carry forward non-overridden blocks from seed_path (if any)
    uint32_t carried = 0, replaced = 0, skipped_stale_t3 = 0, skipped_seed_bad = 0;
    if (seed_buf && seed_sz >= sizeof(DiskFileHdr)) {
        const DiskFileHdr *fh = (const DiskFileHdr *)seed_buf;
        if (memcmp(fh->magic, AOT_MAGIC_STR, 8) == 0 && fh->format_version == AOT_FORMAT_VERSION &&
            fh->abi_hash == abi_hash && valid_index_span(fh, seed_sz)) {
            const DiskIdxSlot *idx = (const DiskIdxSlot *)(seed_buf + fh->index_offset);
            for (uint32_t i = 0; i < fh->index_buckets; i++) {
                if (!idx[i].rec_off) continue;
                AotBlockView sv;
                if (!unpack_disk_rec(seed_buf, seed_sz, idx[i].rec_off, &sv)) { skipped_seed_bad++; continue; }
                if (replace_tier3 && sv.priority == AOT_PRIO_TIER3) { replaced++; skipped_stale_t3++; continue; }
                bool dup = false;
                for (int k = 0; k < block_cnt; k++) {
                    AotKey k0 = loaded[k].view.key;
                    if (key_eq(&sv.key, &k0)) { dup = true; break; }
                    if (loaded[k].also_as_t1) {
                        AotKey tk = k0;
                        tk.mode_bits &= ~AOT_MODE_IS_T2;
                        if (key_eq(&sv.key, &tk)) { dup = true; break; }
                    }
                    if (!loaded[k].guest_fp) {
                        AotKey kts = k0;
                        kts.flags |= AOT_FLAG_FP_TRAP;
                        if (key_eq(&sv.key, &kts)) { dup = true; break; }
                        if (loaded[k].also_as_t1) {
                            kts.mode_bits &= ~AOT_MODE_IS_T2;
                            if (key_eq(&sv.key, &kts)) { dup = true; break; }
                        }
                    }
                }
                if (dup) { replaced++; continue; }
                if (aot_record(cache, &sv)) carried++;
            }
        } else {
            skipped_seed_bad++;
        }
    }

    bool ok = aot_save(cache);
    aot_close(cache, false);

    uint32_t rep_mode = block_cnt > 0 ? loaded[0].view.key.mode_bits : 0;
    uint16_t rep_flags = block_cnt > 0 ? loaded[0].view.key.flags : 0;
    fprintf(stderr,
            "[t3_aot_inject] %s out=%s injected=%d (t3=%d t1_alias=%d fp_trap=%d) blocks=%d replaced=%u (stale_t3=%u) carried=%u skipped_seed=%u abi=0x%016" PRIx64 " mode=0x%08x flags=0x%04x prio=%u\n",
            ok ? "OK" : "FAIL", out_path, injected_cnt, injected_t3, injected_t1_alias, injected_fp_trap,
            block_cnt, replaced, skipped_stale_t3, carried, skipped_seed_bad, abi_hash, rep_mode, rep_flags, AOT_PRIO_TIER3);

    free(seed_buf);
    free(blocks);
    for (int i = 0; i < block_cnt; i++) free(loaded[i].raw_buf);
    free(loaded);
    return ok ? 0 : 1;
}
