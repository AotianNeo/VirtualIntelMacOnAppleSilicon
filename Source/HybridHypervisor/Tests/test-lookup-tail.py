#!/usr/bin/env python3
"""Check the production cross-key tail encodings and link guards on Apple Silicon.

The fixture intercepts instruction-cache maintenance and inspects emitted words.
It needs a release libEngine.a for the encoder and ChimeraVM helper functions.
"""
import argparse
from pathlib import Path
import subprocess


CHECKS = r'''
#include <assert.h>
#include <libkern/OSCacheControl.h>
#include <stdio.h>
#include <string.h>

static void *invalidated[8];
static size_t lengths[8];
static unsigned invalidations;
static void record_cache(void *address, size_t bytes) {
    assert(invalidations < 8);
    invalidated[invalidations] = address;
    lengths[invalidations++] = bytes;
}
#define sys_icache_invalidate record_cache
// Production loops compare signed indices to the unsigned HB_MAX_FRAMES.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#include "translate.c"
#pragma clang diagnostic pop
#undef sys_icache_invalidate

static const u64 target_rip = 0x7fff50000000ULL;
static void reset(void) {
    memset(&stats, 0, sizeof(stats));
    for (int part = 0; part < 2; part++) {
        u32 base = part ? CC_PART2_WORD : 0;
        memset(cc_base + base, 0, 1024 * sizeof(*cc_base));
        cc_cursor[part] = cc_base + base + 512;
        hblock_count[part] = 1;
        hblocks[BLOCK_BASE(part)] = (HostBlock){
            .rip = part ? target_rip : 0x7fff10000000ULL,
            .view = part ? 7 : 0x40000001,
            .entry_word = base + 32,
        };
    }
    invalidations = 0;
}

static u32 svc_word(int kind) { return 0xD4000001u | (u32)kind << 5; }
static void tail(int kind, int part) {
    reset();
    u32 *site = cc_base + hblocks[BLOCK_BASE(part)].entry_word + 4;
    u32 *start = cc_cursor[part];
    site[0] = kind == SVC_CALL ? 0x94000003u : svc_word(kind);
    site[1] = 0x12345678; site[2] = 0x76543210; site[3] = 0x42;
    const u64 target = 0x7FFF12345678ULL;
    const u64 generation = ctx_ptr->code_gen;
    tr_lookup_tail(tr_cc_va(site), target);
    u32 branch = kind == SVC_CALL ? 0x94000000u : 0x14000000u;
    assert(site[0] == (branch | (u32)(start - site)));
    assert(site[1] == 0x12345678 && site[2] == 0x76543210 && site[3] == 0x42);
    assert(invalidations == 2 && invalidated[0] == start && lengths[0] == 28);
    assert(invalidated[1] == site && lengths[1] == 4);
    assert(cc_cursor[part] == start + 7);
    assert(ctx_ptr->code_gen > generation);
    assert(stats.call_tails == (kind == SVC_CALL) && stats.jump_tails == (kind != SVC_CALL));
    // Materialize x86 RIP, preserve LR across the per-view lookup, then
    // BR its result. None of these instructions may modify NZCV.
    assert(start[0] == (0xD2800000u | 0x5678u << 5 | S0));
    assert(start[1] == (0xF2800000u | 1u << 21 | 0x1234u << 5 | S0));
    assert(start[2] == (0xF2800000u | 2u << 21 | 0x7fffu << 5 | S0));
    assert(start[3] == (0xAA0003E0u | LR << 16 | S4));
    assert((start[4] & 0xFC000000u) == 0x94000000u);
    assert(start[5] == (0xAA0003E0u | S4 << 16 | LR));
    assert(start[6] == (0xD61F0000u | S2 << 5));
    if (kind != SVC_CALL) {
        // A second jump request may neither rewrite B nor allocate another tail.
        tr_lookup_tail(tr_cc_va(site), target);
        assert(cc_cursor[part] == start + 7 && invalidations == 2);
    }
}

int main(void) {
    // Reserve the production offsets but touch only two small code regions,
    // their HostBlock entries, and one context for code_published().
    cfg.priv = calloc(1, PRIV_SIZE);
    hblocks = calloc(BLOCKS_MAX + BLOCKS_MAX_PRIV, sizeof(*hblocks));
    assert(cfg.priv && hblocks);
    cc_base = (u32 *)(cfg.priv + OFF_CC);
    ctx_ptr = (EngineCtx *)(cfg.priv + OFF_CTX);
    cc_limit = CC_SIZE;
    tr_stub_lookup = PRIV_VA + OFF_STUBS;
    for (int part = 0; part < 2; part++) {
        tail(SVC_CALL, part); tail(SVC_DIRECT, part); tail(SVC_JCC, part); tail(SVC_DEAD, part);
    }

    u32 *site = cc_base + 36;
    u64 from = tr_cc_va(site), to = tr_cc_va(cc_base + CC_PART2_WORD + 32);
    const u32 rejected[] = {0xD503201Fu, 0x14000001u, 0, svc_word(SVC_LOOKUP_MISS), svc_word(SVC_SINGLE_DONE)};
    for (unsigned i = 0; i < sizeof(rejected)/sizeof(rejected[0]); i++) {
        reset(); *site = rejected[i];
        tr_lookup_tail(from, target_rip);
        assert(*site == rejected[i] && cc_cursor[0] == cc_base + 512 && !invalidations);
    }
    for (int kind = SVC_DIRECT; kind <= SVC_CALL; kind++) {
        reset(); *site = kind == SVC_CALL ? 0x94000001u : svc_word(kind);
        tr_link(from, kind, to, 7, target_rip);
        assert(invalidations == 2 && (stats.call_tails + stats.jump_tails) == 1);
    }

    // Real cache parts are more than 128 MiB apart. A same-key direct B
    // needs a second block within reach in the source's own part.
    reset(); *site = svc_word(SVC_DIRECT);
    hblocks[1] = (HostBlock){.rip = target_rip, .view = hblocks[0].view, .entry_word = 128};
    hblock_count[0] = 2;
    tr_link(from, SVC_DIRECT, tr_cc_va(cc_base + 128), hblocks[0].view, target_rip);
    assert(*site == (0x14000000u | (128 - 36)));
    assert(invalidations == 1 && !stats.call_tails && !stats.jump_tails);

    // Reject mismatched target RIP, key, non-entry addresses and non-BL call sites.
    reset(); *site = svc_word(SVC_DIRECT);
    tr_link(from, SVC_DIRECT, to, 7, target_rip + 1);
    tr_link(from, SVC_DIRECT, to, 8, target_rip);
    tr_link(from, SVC_DIRECT, to + 4, 7, target_rip);
    assert(*site == svc_word(SVC_DIRECT) && !invalidations);
    reset(); *site = 0xD503201Fu;
    tr_link(from, SVC_CALL, to, 7, target_rip);
    assert(*site == 0xD503201Fu && !invalidations);

    free(hblocks);
    free(cfg.priv);
    puts("PASS actual cross-key call/direct/conditional/dead tail encodings, LR/flags preservation, both cache parts, exact-site guards and same-key links");
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='existing isolated scratch directory')
    hv = Path(__file__).resolve().parents[1]
    parser.add_argument('--lib', type=Path, default=hv / '.build/release/libEngine.a')
    args = parser.parse_args()
    if not args.lib.is_file():
        parser.error(f'{args.lib} missing, build the release Engine library first')
    source = hv / 'Sources/CEngine'
    code = args.output / 'lookup-tail-check.c'
    code.write_text(CHECKS)
    program = args.output / 'lookup-tail-check'
    subprocess.run(['xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-I'+str(source), '-I'+str(source/'include'), str(code), str(args.lib),
                    '-Wl,-dead_strip', '-o', str(program)], check=True)
    subprocess.run([str(program)], check=True)


if __name__ == '__main__':
    main()
