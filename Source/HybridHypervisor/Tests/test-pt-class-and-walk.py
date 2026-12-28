#!/usr/bin/env python3
"""Verify verbatim Monitor/monitor.c PT classification, walk validation, RW downgrade, and next_boundary_pc().

Extracts the real production functions from Monitor/monitor.c, compiles them on
the host with -Wall -Wextra -Werror, and verifies:
  1. classify_high_pt_write() (including X_A 1->0 rejection on L1/L2/L3 non-leaf & large-page).
  2. walk_still_valid() (X_A 1->0 rejection across all 3 paging modes).
  3. pte_arch_same() (X_A 1->0 rejection on L0 and L1).
  4. downgrade_table_rw() (downgrades PI_DIRECT / high-direct AP_RW entries even when d->rw_count == 0).
  5. next_boundary_pc() (stops at m[0] when landing on block entry SMP nop word=0 < m[0].arm_word=1).
  6. Structural invariants in monitor.c (CR0.WP=0 kernel_slot, synchronous HC_VIEW_FORGET,
     user_pt_parent concurrent fallback, demand_fill !me->retain_n, lstar/sysenter rs_gen).
"""
from pathlib import Path
import re
import subprocess
import tempfile


def extract_function(source: str, name: str) -> str:
    found = re.search(r'(?m)^static [^\n;{]*\b' + re.escape(name) + r'\([^;{]*\)\s*\{', source)
    if not found:
        raise ValueError(f'missing production function: {name}')
    depth, at = 1, found.end()
    while depth:
        ch = source[at]
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
        at += 1
    return source[found.start():at]


HARNESS_PREFIX = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t  u8;
typedef int64_t  i64;
typedef int32_t  i32;

#define X_P    1ULL
#define X_RW   2ULL
#define X_US   4ULL
#define X_A    0x20ULL
#define X_D    0x40ULL
#define X_PS   0x80ULL
#define X_NX   (1ULL << 63)
#define X_ADDR 0x000FFFFFFFFFF000ULL

#define PTE_BLOCK 1ULL
#define PTE_VALID 3ULL
#define PTE_CONT  (1ULL << 52)
#define AP_RW     (1ULL << 6)
#define AP_RO     (3ULL << 6)
#define PTE_ADDR  0x0000FFFFFFFFF000ULL
static inline bool is_table_desc(u64 e) { return (e & 3ULL) == PTE_VALID; }
static inline bool is_block_desc(u64 e) { return (e & 3ULL) == PTE_BLOCK; }

typedef struct {
    u64 *chain[4];
    u64 read[4];
    int leaf_level;
    u32 walk_mode;
    u8 retained;
} Walk;

// Minimal stubs for verbatim downgrade_table_rw() and next_boundary_pc() testing.
typedef struct {
    u32 level;
    u16 rw_count;
} ShadowDesc;

typedef struct {
    u64 ram_size;
    u64 x[31];
} MockCtx;
#define R_LR 30

static MockCtx mock_ctx = { .ram_size = 0x10000000ULL };
static MockCtx *c = &mock_ctx;
static ShadowDesc desc[4];
static u64 mock_pool[4][512] __attribute__((aligned(4096)));
static u32 rmap_remove_calls;
static u32 rmap2m_remove_calls;
static u32 break_cont_calls;

static inline u64 *pool_page(u32 idx) { return mock_pool[idx]; }
static inline u32 pool_index(const void *p) { return (u32)(((const u8 *)p - (const u8 *)mock_pool) / 4096); }
static inline u64 IPA_TO_VA(u64 ipa) { return (u64)&mock_pool[ipa >> 12][0]; }
static void rmap_remove(u64 gpa, u64 *pte) {
    (void)gpa;
    u32 idx = pool_index(pte);
    rmap_remove_calls++;
    if (desc[idx].rw_count)
        desc[idx].rw_count--;
}
static void rmap2m_remove(u64 gpa, u64 *pte) { (void)gpa; (void)pte; rmap2m_remove_calls++; }
static void break_cont_group(u64 *pte, ShadowDesc *d, bool remove_self) {
    (void)remove_self;
    break_cont_calls++;
    *pte &= ~PTE_CONT;
    *pte |= AP_RO;
    if (d->rw_count)
        d->rw_count--;
}

typedef struct {
    u32 arm_off;
    u16 map_count;
    u32 map_off;
} BlockEntry;
typedef struct {
    u16 arm_word;
    u16 rip_off;
} PcMap;

static u32 mock_cc[256] __attribute__((aligned(4096)));
static PcMap mock_pcmap[16];
static BlockEntry mock_block;
static bool mock_has_block = true;
#define PRIV_VA ((u64)mock_cc)
#define OFF_CC 0ULL
#define OFF_PCMAP 0ULL
static inline void *PRIV(u64 off) { (void)off; return mock_pcmap; }
static inline bool in_x87_stub(u64 pc) { (void)pc; return false; }
static inline bool in_rep_stub(u64 pc) { (void)pc; return false; }
static BlockEntry *find_block(u64 pc) { (void)pc; return mock_has_block ? &mock_block : NULL; }
'''

HARNESS_CHECKS = r'''
static void check_classify_high_pt_write(void) {
    const u64 base_nonleaf = X_P | X_RW | X_US | X_A | 0x000012345000ULL;
    const u64 base_large   = X_P | X_RW | X_US | X_A | X_D | X_PS | 0x000012200000ULL;

    for (u32 lvl = 1; lvl <= 3; lvl++) {
        // 1. Unknown old value must fall back to zap (class 6).
        assert(classify_high_pt_write(lvl, false, base_nonleaf, base_nonleaf) == 6u);
        // 2. Identical 64-bit value -> preserved (0).
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf) == 0u);
        // 3. Not-present -> not-present when a shadow entry still exists -> zap (5), never preserve!
        assert(classify_high_pt_write(lvl, true, 0x00001000ULL, 0x00002000ULL) == 5u);
        // 4. Present cleared 1->0 -> p_clear (5).
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf & ~X_P) == 5u);
        // 5. Present set 0->1 -> pfn_remap (2).
        assert(classify_high_pt_write(lvl, true, base_nonleaf & ~X_P, base_nonleaf) == 2u);
        // 6. PFN changed -> pfn_remap (2).
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf + 0x1000ULL) == 2u);
        // 7. PS toggled -> ps_split (3).
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf | X_PS) == 3u);
        assert(classify_high_pt_write(lvl, true, base_large, base_large & ~X_PS) == 3u);
        // 8. US or NX changed (either direction) -> us_nx (4).
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf & ~X_US) == 4u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf & ~X_US, base_nonleaf) == 4u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf | X_NX) == 4u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf | X_NX, base_nonleaf) == 4u);
        // 9. Non-leaf X_A 1->0 MUST NOT be preserved (working-set aging -> class 4);
        //    X_A 0->1, non-leaf X_D, and software / cache bits -> preserved (0).
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf & ~X_A) == 4u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf & ~X_A, base_nonleaf) == 0u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf | X_D) == 0u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf | X_D, base_nonleaf) == 0u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf | (7ULL << 9) | (0x7FFULL << 52)) == 0u);
        // 10. Non-leaf X_RW 0->1 (upgrade) -> preserved (0); X_RW 1->0 (downgrade) -> rw_downgraded (1).
        assert(classify_high_pt_write(lvl, true, base_nonleaf & ~X_RW, base_nonleaf) == 0u);
        assert(classify_high_pt_write(lvl, true, base_nonleaf, base_nonleaf & ~X_RW) == 1u);
    }

    // 11. Large-page leaf (L1 2 MiB / L2 1 GiB with PS=1):
    //     X_A 1->0 -> class 4 (not preserved); X_A 0->1 / SW bits / X_D 0->1 -> preserved (0);
    //     X_D 1->0 -> rw_downgraded (1); X_RW 1->0 -> rw_downgraded (1).
    for (u32 lvl = 1; lvl <= 2; lvl++) {
        assert(classify_high_pt_write(lvl, true, base_large, base_large & ~X_A) == 4u);
        assert(classify_high_pt_write(lvl, true, base_large & ~X_A, base_large) == 0u);
        assert(classify_high_pt_write(lvl, true, base_large, base_large | (5ULL << 9)) == 0u);
        assert(classify_high_pt_write(lvl, true, base_large & ~X_D, base_large) == 0u);
        assert(classify_high_pt_write(lvl, true, base_large, base_large & ~X_D) == 1u);
        assert(classify_high_pt_write(lvl, true, base_large, base_large & ~X_RW) == 1u);
    }
    // L3 (PML4) has no valid PS=1 large page, so X_D 1->0 on non-leaf L3 is still preserved (0).
    assert(classify_high_pt_write(3u, true, base_nonleaf | X_D, base_nonleaf) == 0u);
}

static void check_pte_arch_same(void) {
    const u64 pte = X_P | X_RW | X_US | X_A | X_D | 0x000012345000ULL;
    for (u32 lvl = 0; lvl <= 1; lvl++) {
        assert(pte_arch_same(0ULL, 0x2000ULL, lvl));                    // both non-present
        assert(pte_arch_same(pte, pte | (7ULL << 9) | (0x7FFULL << 52), lvl)); // sw bits
        assert(pte_arch_same(pte & ~X_A, pte, lvl));                    // X_A 0->1 allowed
        assert(!pte_arch_same(pte, pte & ~X_A, lvl));                   // X_A 1->0 MUST reject!
        assert(!pte_arch_same(pte, pte & ~X_RW, lvl));                  // X_RW changed
        assert(!pte_arch_same(pte, pte & ~X_P, lvl));                   // X_P cleared
        assert(!pte_arch_same(pte, pte + 0x1000ULL, lvl));              // PFN changed
    }
    assert(!pte_arch_same(pte, pte | X_PS, 1u));
}

static void check_downgrade_table_rw(void) {
    // Regression: L0 table with d->rw_count == 0 holding PI_DIRECT / high-direct AP_RW leaf entries
    // MUST still downgrade them to AP_RO (cannot early-return on !d->rw_count).
    for (u32 p = 0; p < 4; p++) {
        for (u32 i = 0; i < 512; i++)
            mock_pool[p][i] = 0;
        desc[p].level = 0;
        desc[p].rw_count = 0;
    }
    rmap_remove_calls = 0;
    desc[0].level = 0;
    desc[0].rw_count = 0;
    mock_pool[0][7]   = 0x0000000005000000ULL | PTE_VALID | AP_RW; // PI_DIRECT in RAM range (untracked)
    mock_pool[0][511] = 0x0000000300000000ULL | PTE_VALID | AP_RW; // high-direct BAR >= ram_size
    assert(downgrade_table_rw(0));
    assert((mock_pool[0][7] & AP_RO) == AP_RO);
    assert((mock_pool[0][511] & AP_RO) == AP_RO);
    assert(rmap_remove_calls == 1u); // only entry < ram_size probes rmap_remove

    // Also verify mixed normal RAM (rw_count=1) + later high-direct entry at slot 500 both downgrade.
    desc[1].level = 0;
    desc[1].rw_count = 1;
    mock_pool[1][2]   = 0x0000000001000000ULL | PTE_VALID | AP_RW;
    mock_pool[1][500] = 0x0000000300001000ULL | PTE_VALID | AP_RW;
    assert(downgrade_table_rw(1));
    assert((mock_pool[1][2] & AP_RO) == AP_RO);
    assert((mock_pool[1][500] & AP_RO) == AP_RO);
    assert(desc[1].rw_count == 0);
}

static void check_next_boundary_pc(void) {
    // Fill mock_cc with harmless ARM64 NOPs (0xD503201F).
    for (u32 i = 0; i < 64; i++)
        mock_cc[i] = 0xD503201Fu;
    mock_has_block = true;
    mock_block.arm_off = 10;
    mock_block.map_off = 0;
    mock_block.map_count = 2;
    mock_pcmap[0].arm_word = 1; // SMP entry nop is at word 0; first x86 insn is at word 1
    mock_pcmap[0].rip_off  = 0;
    mock_pcmap[1].arm_word = 4; // second x86 insn is at word 4
    mock_pcmap[1].rip_off  = 3;

    u64 base = PRIV_VA + (u64)mock_block.arm_off * 4ULL;
    // Regression: word == 0 (< m[0].arm_word) MUST target m[0] (word 1), NOT m[1] (word 4)!
    assert(next_boundary_pc(base + 0 * 4ULL) == base + 1 * 4ULL);
    // Already at boundary m[0] -> 0.
    assert(next_boundary_pc(base + 1 * 4ULL) == 0ULL);
    // Inside insn 0 (word 2) -> target m[1] (word 4).
    assert(next_boundary_pc(base + 2 * 4ULL) == base + 4 * 4ULL);
    // Past last map entry (word 5) -> 0.
    assert(next_boundary_pc(base + 5 * 4ULL) == 0ULL);
    // Single-instruction block with SMP entry nop (map_count == 1, m[0].arm_word == 1):
    // word == 0 MUST STILL target m[0]!
    mock_block.map_count = 1;
    assert(next_boundary_pc(base + 0 * 4ULL) == base + 1 * 4ULL);
    assert(next_boundary_pc(base + 1 * 4ULL) == 0ULL);
    // Empty map_count == 0 -> 0.
    mock_block.map_count = 0;
    assert(next_boundary_pc(base + 0 * 4ULL) == 0ULL);
}

static void check_walk_still_valid(void) {
    // Mode 0: 64-bit 4-level paging
    u64 ptes64[4] = {
        X_P | X_RW | X_A | X_D | 0x10000ULL,
        X_P | X_RW | X_A | 0x20000ULL,
        X_P | X_RW | X_A | 0x30000ULL,
        X_P | X_RW | X_A | 0x40000ULL,
    };
    Walk w = {0};
    w.walk_mode = 0;
    w.leaf_level = 0;
    for (int l = 0; l < 4; l++) {
        w.chain[l] = &ptes64[l];
        w.read[l] = ptes64[l];
    }
    assert(walk_still_valid(&w));

    // Track 3 core fix: X_A cleared 1->0 at ANY level MUST be rejected!
    for (int l = 0; l < 4; l++) {
        ptes64[l] &= ~X_A;
        assert(!walk_still_valid(&w));
        ptes64[l] |= X_A;
        assert(walk_still_valid(&w));
    }

    // Concurrent X_A set 0->1 MUST be accepted!
    for (int l = 0; l < 4; l++) {
        w.read[l] &= ~X_A;
        assert(walk_still_valid(&w));
        w.read[l] |= X_A;
    }

    // X_D change (either direction), X_RW, X_US, X_NX, X_P, PFN MUST be rejected.
    const u64 mut_bits[] = {X_D, X_RW, X_US, X_NX, X_P, 0x1000ULL};
    for (size_t i = 0; i < sizeof(mut_bits) / sizeof(mut_bits[0]); i++) {
        ptes64[0] ^= mut_bits[i];
        assert(!walk_still_valid(&w));
        ptes64[0] ^= mut_bits[i];
        assert(walk_still_valid(&w));
    }

    // Retained L3 skipped, non-retained L0 X_A 1->0 still rejected.
    w.retained = (1u << 3);
    ptes64[3] ^= 0x1000ULL;
    assert(walk_still_valid(&w));
    ptes64[0] &= ~X_A;
    assert(!walk_still_valid(&w));
    ptes64[0] |= X_A;
    ptes64[3] ^= 0x1000ULL;
    w.retained = 0;

    // Mode 1: 32-bit PAE paging
    u64 ptes_pae[3] = {
        X_P | X_RW | X_A | 0x11000ULL,
        X_P | X_RW | X_A | 0x22000ULL,
        X_P | 0x33000ULL,
    };
    Walk wp = {0};
    wp.walk_mode = 1;
    wp.leaf_level = 0;
    for (int l = 0; l < 3; l++) {
        wp.chain[l] = &ptes_pae[l];
        wp.read[l] = ptes_pae[l];
    }
    assert(walk_still_valid(&wp));
    ptes_pae[0] &= ~X_A;
    assert(!walk_still_valid(&wp));
    ptes_pae[0] |= X_A;
    ptes_pae[1] &= ~X_A;
    assert(!walk_still_valid(&wp));
    ptes_pae[1] |= X_A;
    wp.read[0] &= ~X_A;
    assert(walk_still_valid(&wp));

    // Mode 2: 32-bit non-PAE paging
    u32 ptes32[2] = {
        (u32)(X_P | X_RW | X_A | 0x11000U),
        (u32)(X_P | X_RW | X_A | 0x22000U),
    };
    Walk w32 = {0};
    w32.walk_mode = 2;
    w32.leaf_level = 0;
    w32.chain[0] = (u64 *)&ptes32[0];
    w32.chain[1] = (u64 *)&ptes32[1];
    w32.read[0] = ptes32[0];
    w32.read[1] = ptes32[1];
    assert(walk_still_valid(&w32));
    ptes32[0] &= ~(u32)X_A;
    assert(!walk_still_valid(&w32));
    ptes32[0] |= (u32)X_A;
    ptes32[1] &= ~(u32)X_A;
    assert(!walk_still_valid(&w32));
    ptes32[1] |= (u32)X_A;
    w32.read[0] &= ~X_A;
    assert(walk_still_valid(&w32));
}

int main(void) {
    check_classify_high_pt_write();
    check_walk_still_valid();
    check_pte_arch_same();
    check_downgrade_table_rw();
    check_next_boundary_pc();
    puts("PASS verbatim monitor.c classify_high_pt_write() + walk_still_valid() + pte_arch_same() + downgrade_table_rw() + next_boundary_pc()");
    return 0;
}
'''


def check_structural_invariants(src: str) -> None:
    # 1. CR0.WP=0 kernel views (cpl == 8) must trigger kernel_slot forget.
    zap_src = extract_function(src, 'zap_entry')
    assert '(vv->cpl & 3) == 0' in zap_src, 'zap_entry must handle CR0.WP=0 kernel views ((vv->cpl & 3) == 0)'
    assert 'pending_forgets' not in src, 'HC_VIEW_FORGET must run synchronously under mon_lock (no pending_forgets race)'
    # 2. Concurrent PT write path must fall back to mon_lock for 64-bit SHARED_USER_BASE..END views too.
    conc_src = extract_function(src, 'handle_data_abort_pt_write_concurrent')
    assert conc_src.count('SHARED_USER_BASE') >= 2, 'concurrent PT write must guard both L0 flood and L1 child teardown for user_pt_parent'
    # 3. Cached SYSCALL/SYSENTER entry targets must check views[c->view].rs_gen.
    sc_src = extract_function(src, 'do_syscall')
    se_src = extract_function(src, 'do_sysenter')
    assert 'lstar_rgen' in sc_src and 'views[c->view].rs_gen' in sc_src, 'do_syscall must validate lstar_rgen'
    assert 'sysenter_rgen' in se_src and 'views[c->view].rs_gen' in se_src, 'do_sysenter must validate sysenter_rgen'
    # 4. demand_fill in handle_data_abort must guard against active compat PDPT retention.
    da_src = extract_function(src, 'handle_data_abort')
    assert da_src.count('!me->retain_n') >= 4, 'handle_data_abort demand_fill fast paths must guard !me->retain_n'


def main() -> None:
    monitor_c = Path(__file__).resolve().parents[1] / 'Monitor' / 'monitor.c'
    src = monitor_c.read_text()
    check_structural_invariants(src)
    body = '\n\n'.join((
        HARNESS_PREFIX,
        extract_function(src, 'classify_high_pt_write'),
        extract_function(src, 'walk_still_valid'),
        extract_function(src, 'pte_arch_same'),
        extract_function(src, 'downgrade_table_rw'),
        extract_function(src, 'next_boundary_pc'),
        HARNESS_CHECKS,
    ))
    with tempfile.TemporaryDirectory(prefix='pt-class-walk-') as td:
        c_path = Path(td) / 'check.c'
        bin_path = Path(td) / 'check'
        c_path.write_text(body)
        subprocess.run(['xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror', str(c_path), '-o', str(bin_path)], check=True)
        subprocess.run([str(bin_path)], check=True)


if __name__ == '__main__':
    main()
