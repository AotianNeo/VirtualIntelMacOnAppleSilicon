// Regression test for reuse_dead_block() key propagation and tr_link()
// self-link / revived-entry guards (issue #234: 1-vCPU Win8.0/8.1 x86 hang in
// nt!KeAreInterruptsEnabled after KILL_DEVICE_MOVED + SVC_DEAD revival).
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "translator.h"

#define TEST_RAM_BYTES   (16ULL << 20)
#define TEST_PDPT_GPA    0x001000ULL
#define TEST_PD_GPA      0x002000ULL
#define TEST_PT_GPA      0x003000ULL
#define TEST_CODE_GPA    0x010000ULL
#define TEST_CODE2_GPA   0x011000ULL
#define TEST_CODE_VA     0x81559000ULL
#define TEST_CODE2_VA    0x8155A000ULL
#define WORD_DEAD        (0xD4000001u | (SVC_DEAD << 5))

static uint8_t *g_priv;
static uint8_t *g_ram;

static void setup_pae_page_tables(void) {
    memset(g_ram, 0, 0x20000);
    // 32-bit PAE: CR3 = PDPT (4 x 64-bit PDPTEs).
    // VA 0x81559000 -> pdpt_idx=2, pd_idx=10 (0x01400000..0x015fffff), pt_idx=0x159, 0x15a.
    uint64_t *pdpt = (uint64_t *)(g_ram + TEST_PDPT_GPA);
    uint64_t *pd   = (uint64_t *)(g_ram + TEST_PD_GPA);
    uint64_t *pt   = (uint64_t *)(g_ram + TEST_PT_GPA);
    pdpt[2] = TEST_PD_GPA | 0x1ULL;          // Present
    pd[10]  = TEST_PT_GPA | 0x3ULL;          // Present | RW
    pt[0x159] = TEST_CODE_GPA  | 0x3ULL;     // Present | RW (exec)
    pt[0x15a] = TEST_CODE2_GPA | 0x3ULL;     // Present | RW (exec)

    uint8_t *pi = g_priv + OFF_PAGEINFO;
    pi[TEST_PDPT_GPA >> 12]  = PI_RAM;
    pi[TEST_PD_GPA >> 12]    = PI_RAM;
    pi[TEST_PT_GPA >> 12]    = PI_RAM;
    pi[TEST_CODE_GPA >> 12]  = PI_RAM | PI_CODE;
    pi[TEST_CODE2_GPA >> 12] = PI_RAM | PI_CODE;
}

static uint32_t *cc_host_ptr(uint64_t va) {
    return (uint32_t *)(g_priv + OFF_CC + (va - PRIV_VA - OFF_CC));
}

int main(void) {
    g_priv = mmap(NULL, PRIV_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    g_ram  = mmap(NULL, TEST_RAM_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(g_priv != MAP_FAILED && g_ram != MAP_FAILED);

    EngineCtx *ctx = (EngineCtx *)(g_priv + OFF_CTX);
    ctx->vcpu_count = 1; // 1-vCPU allows non-NOP first_word revival in reuse_dead_block()

    setup_pae_page_tables();

    // nt!KeAreInterruptsEnabled (Win8 x86): starts with pushfl -> ARM64 first word is `bl _stub_pushf` (0x94......).
    static const uint8_t ke_are_irqs_enabled[] = {
        0x9c,                   // pushfl
        0x58,                   // pop eax
        0xc1, 0xe8, 0x09,       // shr eax, 9
        0x83, 0xe0, 0x01,       // and eax, 1
        0xc3,                   // ret
    };
    static const uint8_t helper_nop_ret[] = {
        0x90,                   // nop
        0xc3,                   // ret
    };
    const uint64_t rip1 = TEST_CODE_VA + 0x23c;
    const uint64_t rip2 = TEST_CODE2_VA + 0x100;
    memcpy(g_ram + TEST_CODE_GPA + 0x23c, ke_are_irqs_enabled, sizeof(ke_are_irqs_enabled));
    memcpy(g_ram + TEST_CODE2_GPA + 0x100, helper_nop_ret, sizeof(helper_nop_ret));

    TrConfig cfg = {0};
    cfg.priv = g_priv;
    cfg.ram = g_ram;
    cfg.ram_size = TEST_RAM_BYTES;
    cfg.stub_lookup = PRIV_VA + OFF_STUBS;
    cfg.stub_ret_miss = PRIV_VA + OFF_STUBS + 0x80;
    cfg.stub_pushf = PRIV_VA + OFF_STUBS + 0x100;
    cfg.stub_sahf = PRIV_VA + OFF_STUBS + 0x180;
    cfg.has_tzcnt_lzcnt = true;
    cfg.hybrid = true;
    tr_init(&cfg);
    x86_zydis_register();
    tr_set_walk_mode(TR_WALK_LEGACY32 | TR_WALK_PAE | TR_WALK_PSE | TR_WALK_NXE);

    // 1. Cold-translate KeAreInterruptsEnabled in view=1 (legacy32 PAE kernel view).
    TrResult r1 = tr_translate(1, TEST_PDPT_GPA, 0, true, rip1, false);
    assert(r1.arm != 0 && !r1.fetch_fault_va && !r1.unprotected);
    assert(r1.key == 1);
    uint32_t *entry1 = cc_host_ptr(r1.arm);
    uint32_t orig_first = *entry1;
    // Confirm the first emitted ARM64 word really is BL _stub_pushf (0x94......).
    if ((orig_first & 0xFC000000u) != 0x94000000u) {
        fprintf(stderr, "FAIL: expected first word BL (0x94xxxxxx), got 0x%08x\n", orig_first);
        return 1;
    }

    // Also compile a second block in view=2 for cross-domain tests below.
    TrResult r_v2 = tr_translate(2, TEST_PDPT_GPA, 0, true, rip2, false);
    assert(r_v2.arm != 0 && r_v2.key == 2);

    // 2. Kill the frame (as KILL_DEVICE_MOVED does during PCI BAR probing).
    int killed = tr_invalidate_frame(TEST_CODE_GPA, KILL_DEVICE_MOVED);
    assert(killed >= 1);
    assert(*entry1 == WORD_DEAD);

    // 3. Re-translate via SVC_DEAD path: reuse_dead_block() must revive entry1 in-place
    //    AND preserve res.key == 1 (regression: previously left res.key == 0).
    uint64_t reused_before = tr_stats().reused;
    uint64_t call_tails_before = tr_stats().call_tails;
    TrResult r2 = tr_translate(1, TEST_PDPT_GPA, 0, true, rip1, false);
    if (r2.arm != r1.arm) {
        fprintf(stderr, "FAIL: expected in-place reuse arm=0x%llx, got 0x%llx\n",
                (unsigned long long)r1.arm, (unsigned long long)r2.arm);
        return 1;
    }
    if (tr_stats().reused != reused_before + 1) {
        fprintf(stderr, "FAIL: expected stats.reused to increment\n");
        return 1;
    }
    if (r2.key != 1) {
        fprintf(stderr, "FAIL: reuse_dead_block() returned key=%d, expected 1\n", r2.key);
        return 1;
    }
    assert(*entry1 == orig_first);

    // 4. Simulate Engine.swift calling tr_link(site=entry, kind=SVC_DIRECT, arm=entry, key=r2.key, rip1).
    tr_link(r1.arm, SVC_DIRECT, r2.arm, r2.key, rip1);
    if (*entry1 != orig_first || tr_stats().call_tails != call_tails_before) {
        fprintf(stderr, "FAIL: tr_link corrupted revived entry: word=0x%08x (orig 0x%08x), call_tails=%llu\n",
                *entry1, orig_first, (unsigned long long)tr_stats().call_tails);
        return 1;
    }

    // 5. Defense-in-depth: even if tr_link() is called with a mismatched key on site==arm,
    //    or with kind==SVC_DIRECT on an already-revived BL entry word, or with a mismatched target RIP,
    //    or with kind==SVC_CALL on a non-BL opcode, it MUST NOT smash *entry1.
    tr_link(r1.arm, SVC_DIRECT, r1.arm, 0, rip1);
    if (*entry1 != orig_first || tr_stats().call_tails != call_tails_before) {
        fprintf(stderr, "FAIL: tr_link self-link guard failed (word=0x%08x)\n", *entry1);
        return 1;
    }
    tr_link(r1.arm, SVC_DIRECT, r_v2.arm, r_v2.key, rip2);
    if (*entry1 != orig_first || tr_stats().call_tails != call_tails_before) {
        fprintf(stderr, "FAIL: tr_link revived non-SVC entry guard failed (word=0x%08x)\n", *entry1);
        return 1;
    }

    // 6. Target RIP mismatch & invalid SVC_CALL site opcode rejection.
    killed = tr_invalidate_frame(TEST_CODE_GPA, KILL_DEVICE_MOVED);
    assert(killed >= 1 && *entry1 == WORD_DEAD);
    uint64_t jump_tails_before = tr_stats().jump_tails;
    // Mismatched target RIP on a dead site must be rejected.
    tr_link(r1.arm, SVC_DIRECT, r_v2.arm, r_v2.key, rip2 + 1);
    if (*entry1 != WORD_DEAD || tr_stats().jump_tails != jump_tails_before) {
        fprintf(stderr, "FAIL: tr_link target RIP mismatch guard failed (word=0x%08x)\n", *entry1);
        return 1;
    }
    // SVC_CALL on a non-BL (SVC_DEAD) site must be rejected.
    tr_link(r1.arm, SVC_CALL, r_v2.arm, r_v2.key, rip2);
    if (*entry1 != WORD_DEAD || tr_stats().call_tails != call_tails_before) {
        fprintf(stderr, "FAIL: tr_link SVC_CALL non-BL opcode guard failed (word=0x%08x)\n", *entry1);
        return 1;
    }

    // 7. Positive control: a STILL-DEAD block (*entry == WORD_DEAD) hit from another domain
    //    with arm != site and exact target RIP SHOULD still receive a cross-domain jump tail (`b tail`, 0x14......).
    tr_link(r1.arm, SVC_DIRECT, r_v2.arm, r_v2.key, rip2);
    if ((*entry1 & 0xFC000000u) != 0x14000000u || tr_stats().jump_tails != jump_tails_before + 1) {
        fprintf(stderr, "FAIL: legitimate cross-domain dead-entry jump tail broken (word=0x%08x)\n", *entry1);
        return 1;
    }

    printf("ALL 7/7 reuse_dead_block + tr_link regression tests PASS\n");
    munmap(g_ram, TEST_RAM_BYTES);
    munmap(g_priv, PRIV_SIZE);
    return 0;
}
