// Regression test for #417: fetch_cache stale-entry isolation across CR3/CPL/COW
// transitions and KEY_PFN_USER physical-frame consistency in tr_translate(),
// do_translate(), reuse_dead_block(), and tr_link().
//
// Models the exact Win8.1 x86 .NET 4.0 clr.dll+0x1786/0x1a21 -> 0x1b38 (GetThread)
// COW patching sequence under 32-bit PAE with share_user_pfn enabled:
//   1. Cross-CR3 COW after a map_find() hit warmed fetch_cache with (VA -> PFN_RO):
//      the post-COW process MUST translate from PFN_COW into a private per-view block
//      and MUST NOT get poisoned KEY_PFN_USER|PFN_RO or direct-link BL to PFN_RO's callee.
//   2. Same-CR3 COW after a map_find() hit warmed fetch_cache:
//      tr_translate() entry reset MUST walk live CR3 rather than hitting stale fetch_cache.
//   3. No false shared-frame promotion of PFN_COW in frame_first_cr3 when another CR3
//      maps the same VA to PFN_RO.
//   4. reuse_dead_block() preserves PFN-shared revival when the frame still matches and
//      tr_link() rejects cross-frame direct links.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "engine_abi.h"
#include "translator.h"

#define TEST_RAM_BYTES   (16ULL << 20)
#define CLR_PAGE_VA      0x72591000ULL // >= 0x50000000 so pfn_user_key() admits it
#define CLR_PAGE2_VA     0x72592000ULL

#define CR3_PROC1_GPA    0x00010000ULL
#define CR3_PROC2_GPA    0x00020000ULL
#define CR3_PROC3_GPA    0x00030000ULL

#define PFN_RO_GPA       0x00100000ULL
#define PFN_COW2_GPA     0x00101000ULL
#define PFN_COW1_GPA     0x00102000ULL
#define PFN_SH2_GPA      0x00103000ULL
#define PFN_SH2_ALT_GPA  0x00104000ULL

#define WORD_DEAD        (0xD4000001u | (SVC_DEAD << 5))

static uint8_t *g_priv;
static uint8_t *g_ram;

static void map_pae32_page(uint64_t cr3, uint32_t va, uint64_t gpa) {
    uint64_t pdpt = cr3;
    uint64_t pd   = cr3 + 0x1000ULL;
    uint64_t pt   = cr3 + 0x2000ULL;
    uint64_t *pdpt_p = (uint64_t *)(g_ram + pdpt);
    uint64_t *pd_p   = (uint64_t *)(g_ram + pd);
    uint64_t *pt_p   = (uint64_t *)(g_ram + pt);
    pdpt_p[(va >> 30) & 3u]    = pd  | 1ULL; // Present
    pd_p[(va >> 21) & 0x1ffu]  = pt  | 7ULL; // Present | RW | US
    pt_p[(va >> 12) & 0x1ffu]  = gpa | 7ULL; // Present | RW | US (exec)
    uint8_t *pi = g_priv + OFF_PAGEINFO;
    pi[pdpt >> 12] = PI_RAM;
    pi[pd   >> 12] = PI_RAM;
    pi[pt   >> 12] = PI_RAM;
    pi[gpa  >> 12] = PI_RAM | PI_CODE;
}

static BlockEntry *find_block_entry(uint64_t arm) {
    bool part1 = arm >= PRIV_VA + OFF_CC2;
    BlockEntry *blocks = (BlockEntry *)(g_priv + (part1 ? OFF_BLOCKS2 : OFF_BLOCKS));
    uint32_t max_blocks = (uint32_t)(part1 ? BLOCKS_MAX_PRIV : BLOCKS_MAX);
    uint32_t want_off = (uint32_t)((arm - (PRIV_VA + OFF_CC)) >> 2);
    for (uint32_t i = 0; i < max_blocks; i++) {
        if (blocks[i].arm_words && blocks[i].arm_off == want_off)
            return &blocks[i];
    }
    return NULL;
}

static bool block_has_direct_bl_to(const BlockEntry *b, uint64_t target_arm) {
    const uint32_t *cc = (const uint32_t *)(g_priv + OFF_CC);
    for (uint32_t w = 0; w < b->arm_words; w++) {
        uint32_t insn = cc[b->arm_off + w];
        if ((insn & 0xFC000000u) == 0x94000000u) {
            int32_t imm26 = (int32_t)(insn & 0x03FFFFFFu);
            if (imm26 & (1 << 25))
                imm26 |= ~0x03FFFFFF;
            uint64_t site_va = PRIV_VA + OFF_CC + ((uint64_t)(b->arm_off + w) << 2);
            uint64_t dst_va = (uint64_t)((int64_t)site_va + ((int64_t)imm26 << 2));
            if (dst_va == target_arm)
                return true;
        }
    }
    return false;
}

static void write_clr_page_ro(uint64_t gpa) {
    memset(g_ram + gpa, 0x90, 4096);
    // 0x773: JIT_MonReliableEnter-like caller calling same-page 0xB38 (rel32 = 0xB38 - 0x778 = +0x3C0)
    static const uint8_t caller_code[] = {
        0xe8, 0xc0, 0x03, 0x00, 0x00, // 0x773: call +0x3c0 (-> 0x72591b38)
        0x8b, 0xf0,                   // 0x778: mov esi, eax
        0x8b, 0x46, 0x04,             // 0x77a: mov eax, [esi+4]
        0xc3,                         // 0x77d: ret
    };
    // 0x790: Second caller on same page for promotion check
    static const uint8_t caller2_code[] = {
        0xb8, 0x42, 0x00, 0x00, 0x00, // 0x790: mov eax, 0x42
        0xc3,                         // 0x795: ret
    };
    // 0xB38: Unpatched RO GetThread returning NULL
    static const uint8_t ro_callee[] = {
        0x33, 0xc0,                   // 0xb38: xor eax, eax
        0xc3,                         // 0xb3a: ret
    };
    memcpy(g_ram + gpa + 0x773, caller_code, sizeof(caller_code));
    memcpy(g_ram + gpa + 0x790, caller2_code, sizeof(caller2_code));
    memcpy(g_ram + gpa + 0xB38, ro_callee, sizeof(ro_callee));
}

static void write_clr_page_cow(uint64_t gpa, uint32_t tls_off) {
    write_clr_page_ro(gpa);
    // 0xB38: SetupTls-patched GetThread: mov eax, fs:[tls_off]; ret
    uint8_t cow_callee[] = {
        0x64, 0xa1,
        (uint8_t)(tls_off & 0xffu),
        (uint8_t)((tls_off >> 8) & 0xffu),
        (uint8_t)((tls_off >> 16) & 0xffu),
        (uint8_t)((tls_off >> 24) & 0xffu),
        0xc3,
    };
    memcpy(g_ram + gpa + 0xB38, cow_callee, sizeof(cow_callee));
}

int main(void) {
    g_priv = mmap(NULL, PRIV_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    g_ram  = mmap(NULL, TEST_RAM_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(g_priv != MAP_FAILED && g_ram != MAP_FAILED);

    EngineCtx *ctx = (EngineCtx *)(g_priv + OFF_CTX);
    ctx->vcpu_count = 1;

    TrConfig cfg = {0};
    cfg.priv = g_priv;
    cfg.ram = g_ram;
    cfg.ram_size = TEST_RAM_BYTES;
    cfg.precise_flags = true;
    cfg.stub_lookup = PRIV_VA + OFF_STUBS;
    cfg.stub_ret_miss = PRIV_VA + OFF_STUBS + 0x80;
    cfg.stub_pushf = PRIV_VA + OFF_STUBS + 0x100;
    cfg.stub_sahf = PRIV_VA + OFF_STUBS + 0x180;
    cfg.has_tzcnt_lzcnt = false; // matches has_avx=false calls below (AVX-disabled views stay private when AVX-capable)
    cfg.hybrid = true;
    cfg.share_user_pfn = true;
    tr_init(&cfg);
    x86_zydis_register();
    tr_set_walk_mode(TR_WALK_LEGACY32 | TR_WALK_PAE | TR_WALK_PSE | TR_WALK_NXE);

    write_clr_page_ro(PFN_RO_GPA);
    map_pae32_page(CR3_PROC1_GPA, (uint32_t)CLR_PAGE_VA, PFN_RO_GPA);
    map_pae32_page(CR3_PROC2_GPA, (uint32_t)CLR_PAGE_VA, PFN_RO_GPA);
    map_pae32_page(CR3_PROC3_GPA, (uint32_t)CLR_PAGE_VA, PFN_RO_GPA);

    const uint64_t rip_caller  = CLR_PAGE_VA + 0x773ULL;
    const uint64_t rip_caller2 = CLR_PAGE_VA + 0x790ULL;
    const uint64_t rip_callee  = CLR_PAGE_VA + 0xB38ULL;
    const uint32_t key_pfn_ro  = KEY_PFN_USER | KEY_PFN_LEGACY | KEY_PFN_COMPAT | (uint32_t)(PFN_RO_GPA >> 12);

    // ---- Case 1: Cross-CR3 COW after a map_find() hit warmed fetch_cache ----
    // Proc 1 translates callee -> records frame_first_cr3[PFN_RO] = tag1 (private view 1).
    TrResult r_p1_cal = tr_translate(1, CR3_PROC1_GPA, 3, true, rip_callee, false);
    assert(r_p1_cal.arm && !r_p1_cal.fetch_fault_va && !r_p1_cal.unprotected);
    assert(r_p1_cal.key == 1 && r_p1_cal.frames[0] == PFN_RO_GPA);

    // Proc 2 translates callee -> promotes PFN_RO to FRAME_SHARED_BIT (KEY_PFN_USER|PFN_RO).
    TrResult r_ro_cal = tr_translate(2, CR3_PROC2_GPA, 3, true, rip_callee, false);
    assert(r_ro_cal.arm && !r_ro_cal.fetch_fault_va && !r_ro_cal.unprotected);
    assert((uint32_t)r_ro_cal.key == key_pfn_ro && r_ro_cal.frames[0] == PFN_RO_GPA);

    // Proc 1 translates callee again -> hits map_find(key_pfn_ro, rip_callee) and leaves
    // fetch_cache warm with (CLR_PAGE_VA -> PFN_RO) under CR3_PROC1.
    TrResult r_hit = tr_translate(1, CR3_PROC1_GPA, 3, true, rip_callee, false);
    assert(r_hit.arm == r_ro_cal.arm && (uint32_t)r_hit.key == key_pfn_ro);

    // Proc 2 COWs CLR_PAGE_VA -> PFN_COW2 and patches 0xB38 (SetupTls).
    write_clr_page_cow(PFN_COW2_GPA, 0x0e14u);
    map_pae32_page(CR3_PROC2_GPA, (uint32_t)CLR_PAGE_VA, PFN_COW2_GPA);

    // Immediately translate same-page caller in Proc 2 (with fetch_cache warmed by Proc 1!).
    TrResult r_p2_caller = tr_translate(2, CR3_PROC2_GPA, 3, true, rip_caller, false);
    assert(r_p2_caller.arm && !r_p2_caller.fetch_fault_va && !r_p2_caller.unprotected);
    if (r_p2_caller.frames[0] != PFN_COW2_GPA) {
        fprintf(stderr, "FAIL [case1-cross-cr3-cow]: wrong frame 0x%llx (want 0x%llx)\n",
                (unsigned long long)r_p2_caller.frames[0], (unsigned long long)PFN_COW2_GPA);
        return 1;
    }
    if (r_p2_caller.key != 2 || IS_KEY_PFN_USER(r_p2_caller.key)) {
        fprintf(stderr, "FAIL [case1-cross-cr3-cow]: poisoned key 0x%x (want private view 2)\n",
                (unsigned)r_p2_caller.key);
        return 1;
    }
    BlockEntry *be_p2_caller = find_block_entry(r_p2_caller.arm);
    assert(be_p2_caller != NULL);
    if (be_p2_caller->key != 2u || r_p2_caller.arm < PRIV_VA + OFF_CC2) {
        fprintf(stderr, "FAIL [case1-cross-cr3-cow]: block placed in wrong domain key=0x%x arm=0x%llx\n",
                be_p2_caller->key, (unsigned long long)r_p2_caller.arm);
        return 1;
    }
    if (block_has_direct_bl_to(be_p2_caller, r_ro_cal.arm)) {
        fprintf(stderr, "FAIL [case1-cross-cr3-cow]: caller direct-linked BL to stale PFN_RO callee!\n");
        return 1;
    }
    printf("PASS [case1-cross-cr3-cow]\n");

    // ---- Case 2: Same-CR3 COW after a map_find() hit warmed fetch_cache ----
    // Warm fetch_cache with (CR3_PROC1, CPL=3, CLR_PAGE_VA -> PFN_RO) via map_find() hit.
    TrResult r_hit_same = tr_translate(1, CR3_PROC1_GPA, 3, true, rip_callee, false);
    assert(r_hit_same.arm == r_ro_cal.arm && (uint32_t)r_hit_same.key == key_pfn_ro);

    // Same process (CR3_PROC1!) COWs its own PTE from PFN_RO -> PFN_COW1 without any invalidation call.
    write_clr_page_cow(PFN_COW1_GPA, 0x0e18u);
    map_pae32_page(CR3_PROC1_GPA, (uint32_t)CLR_PAGE_VA, PFN_COW1_GPA);

    TrResult r_p1_caller = tr_translate(1, CR3_PROC1_GPA, 3, true, rip_caller, false);
    assert(r_p1_caller.arm && !r_p1_caller.fetch_fault_va && !r_p1_caller.unprotected);
    if (r_p1_caller.frames[0] != PFN_COW1_GPA || r_p1_caller.key != 1 || IS_KEY_PFN_USER(r_p1_caller.key)) {
        fprintf(stderr, "FAIL [case2-same-cr3-cow]: frame=0x%llx key=0x%x (want frame 0x%llx, key 1)\n",
                (unsigned long long)r_p1_caller.frames[0], (unsigned)r_p1_caller.key,
                (unsigned long long)PFN_COW1_GPA);
        return 1;
    }
    BlockEntry *be_p1_caller = find_block_entry(r_p1_caller.arm);
    assert(be_p1_caller != NULL);
    if (block_has_direct_bl_to(be_p1_caller, r_ro_cal.arm)) {
        fprintf(stderr, "FAIL [case2-same-cr3-cow]: same-CR3 caller direct-linked BL to stale PFN_RO callee!\n");
        return 1;
    }
    printf("PASS [case2-same-cr3-cow]\n");

    // ---- Case 3: No false promotion of PFN_COW2 in frame_first_cr3 ----
    // Proc 3 still maps CLR_PAGE_VA -> PFN_RO (NOT PFN_COW2). Translate in Proc 3 after Proc 2.
    TrResult r_p3_cal = tr_translate(3, CR3_PROC3_GPA, 3, true, rip_callee, false);
    assert(r_p3_cal.arm == r_ro_cal.arm && (uint32_t)r_p3_cal.key == key_pfn_ro);

    // Proc 2 translates another block on PFN_COW2: PFN_COW2 must remain private to Proc 2 (key == 2).
    TrResult r_p2_caller2 = tr_translate(2, CR3_PROC2_GPA, 3, true, rip_caller2, false);
    assert(r_p2_caller2.arm && r_p2_caller2.frames[0] == PFN_COW2_GPA);
    if (r_p2_caller2.key != 2 || IS_KEY_PFN_USER(r_p2_caller2.key)) {
        fprintf(stderr, "FAIL [case3-no-false-promote]: PFN_COW2 falsely promoted! key=0x%x\n",
                (unsigned)r_p2_caller2.key);
        return 1;
    }
    printf("PASS [case3-no-false-promote]\n");

    // ---- Case 4: KEY_PFN_USER reuse_dead_block() positive control & tr_link() cross-frame guard ----
    static const uint8_t simple_ret[] = { 0x90, 0xc3 }; // nop; ret
    memset(g_ram + PFN_SH2_GPA, 0x90, 4096);
    memset(g_ram + PFN_SH2_ALT_GPA, 0x90, 4096);
    memcpy(g_ram + PFN_SH2_GPA + 0x080, simple_ret, sizeof(simple_ret));
    memcpy(g_ram + PFN_SH2_GPA + 0x100, simple_ret, sizeof(simple_ret));
    memcpy(g_ram + PFN_SH2_ALT_GPA + 0x100, simple_ret, sizeof(simple_ret));
    map_pae32_page(CR3_PROC1_GPA, (uint32_t)CLR_PAGE2_VA, PFN_SH2_GPA);
    map_pae32_page(CR3_PROC2_GPA, (uint32_t)CLR_PAGE2_VA, PFN_SH2_GPA);

    const uint64_t rip_sh2_prime = CLR_PAGE2_VA + 0x080ULL;
    const uint64_t rip_sh2 = CLR_PAGE2_VA + 0x100ULL;
    const uint32_t key_sh2 = KEY_PFN_USER | KEY_PFN_LEGACY | KEY_PFN_COMPAT | (uint32_t)(PFN_SH2_GPA >> 12);

    // Promote PFN_SH2 to FRAME_SHARED_BIT via rip_sh2_prime, then compile rip_sh2 solely as KEY_PFN_USER.
    TrResult r_pr1 = tr_translate(1, CR3_PROC1_GPA, 3, true, rip_sh2_prime, false);
    assert(r_pr1.arm && r_pr1.key == 1);
    TrResult r_pr2 = tr_translate(2, CR3_PROC2_GPA, 3, true, rip_sh2_prime, false);
    assert(r_pr2.arm && (uint32_t)r_pr2.key == key_sh2);
    TrResult r_s2 = tr_translate(2, CR3_PROC2_GPA, 3, true, rip_sh2, false);
    assert(r_s2.arm && (uint32_t)r_s2.key == key_sh2 && r_s2.frames[0] == PFN_SH2_GPA);

    // Kill PFN_SH2 (leaves dead block for rip_sh2 in dead_slots under key_sh2).
    int killed = tr_invalidate_frame(PFN_SH2_GPA, KILL_DEVICE_MOVED);
    assert(killed >= 1);
    uint32_t *sh2_entry = (uint32_t *)(g_priv + OFF_CC + (r_s2.arm - (PRIV_VA + OFF_CC)));
    assert(*sh2_entry == WORD_DEAD);

    // Re-promote PFN_SH2 via rip_sh2_prime, then re-translate rip_sh2 -> reuse_dead_block() must revive r_s2 in-place!
    uint64_t reused_before = tr_stats().reused;
    TrResult r_pr1_re = tr_translate(1, CR3_PROC1_GPA, 3, true, rip_sh2_prime, false);
    assert(r_pr1_re.arm && r_pr1_re.key == 1);
    TrResult r_pr2_re = tr_translate(2, CR3_PROC2_GPA, 3, true, rip_sh2_prime, false);
    assert(r_pr2_re.arm && (uint32_t)r_pr2_re.key == key_sh2);
    TrResult r_s2_re = tr_translate(2, CR3_PROC2_GPA, 3, true, rip_sh2, false);
    if (r_s2_re.arm != r_s2.arm || (uint32_t)r_s2_re.key != key_sh2 ||
        r_s2_re.frames[0] != PFN_SH2_GPA || tr_stats().reused < reused_before + 1) {
        fprintf(stderr, "FAIL [case4-reuse-pfn-ok]: arm=0x%llx(want 0x%llx) key=0x%x frame=0x%llx reused=%llu\n",
                (unsigned long long)r_s2_re.arm, (unsigned long long)r_s2.arm,
                (unsigned)r_s2_re.key, (unsigned long long)r_s2_re.frames[0],
                (unsigned long long)tr_stats().reused);
        return 1;
    }

    // tr_link() cross-frame/cross-domain defense-in-depth: attempting to link PFN_COW2's caller
    // directly to PFN_RO's callee under key_pfn_ro MUST NOT emit a direct BL to r_ro_cal.arm.
    uint32_t *p2_cc = (uint32_t *)(g_priv + OFF_CC + (r_p2_caller.arm - (PRIV_VA + OFF_CC)));
    uint64_t call_site_va = 0;
    for (uint32_t w = 0; w < be_p2_caller->arm_words; w++) {
        if ((p2_cc[w] & 0xFC000000u) == 0x94000000u) {
            call_site_va = r_p2_caller.arm + ((uint64_t)w << 2);
            break;
        }
    }
    assert(call_site_va != 0);
    tr_link(call_site_va, SVC_CALL, r_ro_cal.arm, (int)key_pfn_ro, rip_callee);
    if (block_has_direct_bl_to(be_p2_caller, r_ro_cal.arm)) {
        fprintf(stderr, "FAIL [case4-tr-link-guard]: tr_link emitted direct BL across private/shared PFN domains!\n");
        return 1;
    }
    printf("PASS [case4-reuse-and-tr-link-guard]\n");

    // ---- Case 5: Cross-CPL isolation (supervisor-only page translated at CPL=0 MUST fault at CPL=3) ----
    const uint64_t kern_va = 0x80010000ULL;
    const uint64_t kern_gpa = 0x00105000ULL;
    memset(g_ram + kern_gpa, 0x90, 4096);
    memcpy(g_ram + kern_gpa + 0x100, simple_ret, sizeof(simple_ret));
    // Map kern_va in CR3_PROC1 as supervisor-only (Present | RW, US=0).
    {
        uint64_t pdpt = CR3_PROC1_GPA;
        uint64_t pd   = CR3_PROC1_GPA + 0x3000ULL;
        uint64_t pt   = CR3_PROC1_GPA + 0x4000ULL;
        *(uint64_t *)(g_ram + pdpt + ((kern_va >> 30) & 3u) * 8)    = pd  | 1ULL;
        *(uint64_t *)(g_ram + pd   + ((kern_va >> 21) & 0x1ffu) * 8) = pt  | 3ULL; // US=0
        *(uint64_t *)(g_ram + pt   + ((kern_va >> 12) & 0x1ffu) * 8) = kern_gpa | 3ULL; // US=0
        uint8_t *pi = g_priv + OFF_PAGEINFO;
        pi[pd >> 12] = PI_RAM;
        pi[pt >> 12] = PI_RAM;
        pi[kern_gpa >> 12] = PI_RAM | PI_CODE;
    }
    TrResult r_k0 = tr_translate(0, CR3_PROC1_GPA, 0, true, kern_va + 0x100, false);
    assert(r_k0.arm && !r_k0.fetch_fault_va && r_k0.frames[0] == kern_gpa);
    TrResult r_u3 = tr_translate(1, CR3_PROC1_GPA, 3, true, kern_va + 0x100, false);
    if (r_u3.arm != 0 || r_u3.fetch_fault_va != kern_va + 0x100) {
        fprintf(stderr, "FAIL [case5-cross-cpl]: CPL=3 bypassed supervisor US=0 check! arm=0x%llx fault=0x%llx\n",
                (unsigned long long)r_u3.arm, (unsigned long long)r_u3.fetch_fault_va);
        return 1;
    }
    printf("PASS [case5-cross-cpl]\n");

    printf("ALL 5/5 pfn-fetch-cache-cow (#417) regression tests PASS\n");
    munmap(g_ram, TEST_RAM_BYTES);
    munmap(g_priv, PRIV_SIZE);
    return 0;
}
