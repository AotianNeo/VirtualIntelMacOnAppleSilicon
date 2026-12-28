// Unit tests for 128K per-view hash tables, two-strike 64-bit DLL KEY_PFN_USER
// promotion (keeping single-process and sequential standby-cache relaunch DLLs in
// Part 1 until a 2nd concurrently live view shares the frame), in_shared_hash
// insertion/invalidation/revival tracking, and empty-view tr_view_forget/tr_view_drop guards.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "engine_abi.h"
#include "translator.h"

#define TEST_RAM_BYTES (32ULL << 20)

#define CR3_PROC1 0x00010000ULL
#define CR3_PROC2 0x00020000ULL
#define CR3_PROC3 0x00030000ULL
#define CR3_PROC4 0x00040000ULL

#define PFN_DLL_GPA       0x00100000ULL
#define PFN_EXE7_GPA      0x00101000ULL
#define PFN_EXE14_GPA     0x00102000ULL
#define PFN_STANDBY_A_GPA 0x00103000ULL
#define PFN_STANDBY_B_GPA 0x00104000ULL
#define PFN_REUSE_GPA     0x00105000ULL

static uint8_t *g_priv;
static uint32_t view_bucket(uint64_t rip) {
    uint32_t h;
    __asm__ volatile("crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(rip));
    return h & (HASH_ENTRIES - 1);
}

static uint64_t bucket_zero(void) {
    for (uint64_t rip = 0xfffff80000000000ULL; ; rip++)
        if (view_bucket(rip) == 0) return rip;
}

static uint8_t *g_ram;

static uint64_t g_pt_alloc = 0x00200000ULL;

static uint64_t alloc_pt_page(void) {
    uint64_t gpa = g_pt_alloc;
    g_pt_alloc += 0x1000ULL;
    assert(g_pt_alloc <= TEST_RAM_BYTES);
    memset(g_ram + gpa, 0, 0x1000);
    g_priv[OFF_PAGEINFO + (gpa >> 12)] = PI_RAM;
    return gpa;
}

static void map_64_page(uint64_t cr3, uint64_t va, uint64_t gpa) {
    uint64_t *pml4 = (uint64_t *)(g_ram + cr3);
    g_priv[OFF_PAGEINFO + (cr3 >> 12)] = PI_RAM;
    uint32_t i4 = (uint32_t)((va >> 39) & 0x1ffu);
    uint32_t i3 = (uint32_t)((va >> 30) & 0x1ffu);
    uint32_t i2 = (uint32_t)((va >> 21) & 0x1ffu);
    uint32_t i1 = (uint32_t)((va >> 12) & 0x1ffu);

    if (!(pml4[i4] & 1ULL))
        pml4[i4] = alloc_pt_page() | 7ULL;
    uint64_t *pdpt = (uint64_t *)(g_ram + (pml4[i4] & 0x000FFFFFFFFFF000ULL));
    if (!(pdpt[i3] & 1ULL))
        pdpt[i3] = alloc_pt_page() | 7ULL;
    uint64_t *pd = (uint64_t *)(g_ram + (pdpt[i3] & 0x000FFFFFFFFFF000ULL));
    if (!(pd[i2] & 1ULL))
        pd[i2] = alloc_pt_page() | 7ULL;
    uint64_t *pt = (uint64_t *)(g_ram + (pd[i2] & 0x000FFFFFFFFFF000ULL));
    pt[i1] = gpa | 7ULL;
    g_priv[OFF_PAGEINFO + (gpa >> 12)] = PI_RAM | PI_CODE;
}

static uint64_t probe_view_hash(int view, uint64_t rip) {
    const uint64_t *t = (const uint64_t *)(g_priv + OFF_HASH + (uint64_t)view * HASH_BYTES);
    uint32_t h = view_bucket(rip);
    for (uint32_t n = 0; n < HASH_ENTRIES; n++, h = (h + 1) & (uint32_t)(HASH_ENTRIES - 1)) {
        uint64_t k = t[h * 2];
        if (!k)
            return 0;
        if (k == rip)
            return t[h * 2 + 1];
    }
    return 0;
}

static SharedHashEntry *find_shared_entry(uint32_t key, uint64_t rip) {
    SharedHashEntry *st = (SharedHashEntry *)(g_priv + OFF_SHARED_HASH);
    uint32_t h;
    uint64_t hk = rip ^ ((uint64_t)key << 40);
    __asm__ volatile("crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(hk));
    h &= (uint32_t)(SHARED_HASH_ENTRIES - 1);
    for (uint32_t n = 0; n < SHARED_HASH_ENTRIES; n++, h = (h + 1) & (uint32_t)(SHARED_HASH_ENTRIES - 1)) {
        if (!st[h].rip)
            return NULL;
        if (st[h].rip == rip && st[h].key == key)
            return &st[h];
    }
    return NULL;
}

static SharedHashEntry *shared_slot_at(uint32_t key, uint64_t rip) {
    SharedHashEntry *st = (SharedHashEntry *)(g_priv + OFF_SHARED_HASH);
    uint32_t h;
    uint64_t hk = rip ^ ((uint64_t)key << 40);
    __asm__ volatile("crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(hk));
    h &= (uint32_t)(SHARED_HASH_ENTRIES - 1);
    return &st[h];
}

int main(void) {
    assert(HASH_ENTRIES == (1ULL << 17));
    assert(HASH_BYTES == (1ULL << 21));

    g_priv = mmap(NULL, PRIV_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    g_ram  = mmap(NULL, TEST_RAM_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(g_priv != MAP_FAILED && g_ram != MAP_FAILED);

    EngineCtx *ctx = (EngineCtx *)(g_priv + OFF_CTX);
    ctx->vcpu_count = 1;
    ctx->share_user = 1;

    TrConfig cfg = {0};
    cfg.priv = g_priv;
    cfg.ram = g_ram;
    cfg.ram_size = TEST_RAM_BYTES;
    cfg.precise_flags = true;
    cfg.stub_lookup = PRIV_VA + OFF_STUBS;
    cfg.stub_ret_miss = PRIV_VA + OFF_STUBS + 0x80;
    cfg.stub_pushf = PRIV_VA + OFF_STUBS + 0x100;
    cfg.stub_sahf = PRIV_VA + OFF_STUBS + 0x180;
    cfg.has_tzcnt_lzcnt = true;
    cfg.hybrid = true;
    cfg.share_user_pfn = true;
    tr_init(&cfg);
    x86_zydis_register();
    tr_set_walk_mode(TR_WALK_NXE | TR_WALK_AVX);

    // ---- T1: 128K view hash capacity (80,000 entries -> 0 refills; refill at 98,304) ----
    {
        const uint32_t n_no_refill = 80000;
        for (uint32_t i = 0; i < n_no_refill; i++) {
            uint64_t rip = 0x7FF800000000ULL + (uint64_t)i * 16ULL;
            uint64_t arm = PRIV_VA + OFF_CC + (uint64_t)(i + 1) * 16ULL;
            tr_hash_insert(1, rip, arm);
        }
        assert(tr_stats().hash_refills == 0);
        for (uint32_t i = 0; i < n_no_refill; i++) {
            uint64_t rip = 0x7FF800000000ULL + (uint64_t)i * 16ULL;
            uint64_t arm = PRIV_VA + OFF_CC + (uint64_t)(i + 1) * 16ULL;
            assert(probe_view_hash(1, rip) == arm);
        }
        // Push past 75% threshold (98,304) to verify refill still triggers cleanly at 128K*3/4.
        for (uint32_t i = n_no_refill; i < 98305; i++) {
            uint64_t rip = 0x7FF800000000ULL + (uint64_t)i * 16ULL;
            uint64_t arm = PRIV_VA + OFF_CC + (uint64_t)(i + 1) * 16ULL;
            tr_hash_insert(1, rip, arm);
        }
        assert(tr_stats().hash_refills == 1);
        printf("PASS T1: 128K view hash holds 80,000 entries with 0 refills and refills at 98,304\n");
    }

    // ---- T2: 64-bit 0x7FFA... DLL stays private Part 1 on Proc 1, promotes to KEY_PFN_USER on Proc 2 ----
    // Write small x86-64 function: mov eax, 0x1234; ret
    static const uint8_t fn_bytes[] = {0xB8, 0x34, 0x12, 0x00, 0x00, 0xC3};
    memcpy(g_ram + PFN_DLL_GPA + 0x100, fn_bytes, sizeof(fn_bytes));
    memcpy(g_ram + PFN_EXE7_GPA + 0x100, fn_bytes, sizeof(fn_bytes));
    memcpy(g_ram + PFN_EXE14_GPA + 0x100, fn_bytes, sizeof(fn_bytes));

    const uint64_t dll_va = 0x7FFA00010100ULL;
    const uint64_t exe7_va = 0x7FF710001100ULL;
    const uint64_t exe14_va = 0x0000000140001100ULL;

    map_64_page(CR3_PROC1, dll_va, PFN_DLL_GPA);
    map_64_page(CR3_PROC2, dll_va, PFN_DLL_GPA);
    map_64_page(CR3_PROC3, dll_va, PFN_DLL_GPA);
    map_64_page(CR3_PROC1, exe7_va, PFN_EXE7_GPA);
    map_64_page(CR3_PROC2, exe7_va, PFN_EXE7_GPA);
    map_64_page(CR3_PROC3, exe7_va, PFN_EXE7_GPA);
    map_64_page(CR3_PROC1, exe14_va, PFN_EXE14_GPA);
    map_64_page(CR3_PROC2, exe14_va, PFN_EXE14_GPA);
    map_64_page(CR3_PROC3, exe14_va, PFN_EXE14_GPA);

    {
        uint32_t want_key = KEY_PFN_USER | (uint32_t)(PFN_DLL_GPA >> 12);
        uint64_t found_before = tr_stats().shared_found;

        // Proc 1: single-process 0x7FFA... DLL MUST stay private Part 1 (keeps cross-page direct links).
        TrResult r1 = tr_translate(1, CR3_PROC1, 3, false, dll_va, false);
        assert(r1.arm != 0 && !r1.fetch_fault_va && !r1.unprotected);
        assert(r1.key == 1 && !IS_KEY_PFN_USER(r1.key));
        assert(r1.arm >= PRIV_VA + OFF_CC2); // Part 1!
        assert(find_shared_entry(want_key, dll_va) == NULL);

        // Proc 2: second distinct CR3 mapping PFN_DLL promotes frame_first_cr3 to KEY_PFN_USER (Part 0).
        TrResult r2 = tr_translate(2, CR3_PROC2, 3, false, dll_va, false);
        assert(r2.arm != 0 && !r2.fetch_fault_va && !r2.unprotected);
        assert((uint32_t)r2.key == want_key);
        assert(r2.arm < PRIV_VA + OFF_CC2); // Part 0!
        SharedHashEntry *se = find_shared_entry(want_key, dll_va);
        assert(se != NULL && se->arm == r2.arm && (se->seq & 1ULL) == 0 && se->seq >= 2ULL);
        uint64_t seq2 = se->seq;

        // Proc 3: hits map_find(want_key, dll_va) -> reuses r2.arm; in_shared_hash skips redundant insert.
        TrResult r3_hit = tr_translate(3, CR3_PROC3, 3, false, dll_va, false);
        assert(r3_hit.arm == r2.arm && (uint32_t)r3_hit.key == want_key);
        assert(tr_stats().shared_found == found_before + 1);
        assert(se->seq == seq2); // in_shared_hash prevented redundant OFF_SHARED_HASH write
        printf("PASS T2: 64-bit 0x7FFA DLL stays Part 1 on Proc 1, promotes on Proc 2, reuses on Proc 3\n");

        // ---- T4: invalidate -> tombstone -> revive -> re-insert in OFF_SHARED_HASH ----
        int killed = tr_invalidate_frame(PFN_DLL_GPA, KILL_STORE);
        assert(killed >= 1);
        SharedHashEntry *slot = shared_slot_at(want_key, dll_va);
        assert(slot->rip == 1ULL && slot->seq == seq2 + 2ULL);

        // Frame was cleared in frame_first_cr3 on invalidation; re-prime with Proc 1 + Proc 2.
        TrResult r_re1 = tr_translate(1, CR3_PROC1, 3, false, dll_va, false);
        assert(r_re1.key == 1 && r_re1.arm >= PRIV_VA + OFF_CC2);
        TrResult r_re2 = tr_translate(2, CR3_PROC2, 3, false, dll_va, false);
        assert(r_re2.arm != 0 && (uint32_t)r_re2.key == want_key && r_re2.arm < PRIV_VA + OFF_CC2);
        SharedHashEntry *se2 = find_shared_entry(want_key, dll_va);
        assert(se2 != NULL && se2->arm == r_re2.arm && (se2->seq & 1ULL) == 0 && se2->seq >= seq2 + 4ULL);
        uint64_t seq_revived = se2->seq;

        // Proc 3 hits map_find with in_shared_hash already true -> no seq bump.
        TrResult r_re3 = tr_translate(3, CR3_PROC3, 3, false, dll_va, false);
        assert(r_re3.arm == r_re2.arm && se2->seq == seq_revived);
        printf("PASS T4: in_shared_hash clears on invalidation and re-inserts cleanly on revival\n");
    }

    // ---- T3: 0x7FF7 (high-entropy ASLR EXE) & 0x140001000 stay private on Proc 1, promote on Proc 2 ----
    {
        uint32_t want_exe7 = KEY_PFN_USER | (uint32_t)(PFN_EXE7_GPA >> 12);
        TrResult e1 = tr_translate(1, CR3_PROC1, 3, false, exe7_va, false);
        assert(e1.arm >= PRIV_VA + OFF_CC2 && e1.key == 1);
        TrResult e2 = tr_translate(2, CR3_PROC2, 3, false, exe7_va, false);
        assert(e2.arm < PRIV_VA + OFF_CC2 && (uint32_t)e2.key == want_exe7);
        TrResult e3 = tr_translate(3, CR3_PROC3, 3, false, exe7_va, false);
        assert(e3.arm == e2.arm && (uint32_t)e3.key == want_exe7);

        uint32_t want_exe14 = KEY_PFN_USER | (uint32_t)(PFN_EXE14_GPA >> 12);
        TrResult m1 = tr_translate(1, CR3_PROC1, 3, false, exe14_va, false);
        assert(m1.arm >= PRIV_VA + OFF_CC2 && m1.key == 1);
        TrResult m2 = tr_translate(2, CR3_PROC2, 3, false, exe14_va, false);
        assert(m2.arm < PRIV_VA + OFF_CC2 && (uint32_t)m2.key == want_exe14);
        TrResult m3 = tr_translate(3, CR3_PROC3, 3, false, exe14_va, false);
        assert(m3.arm == m2.arm && (uint32_t)m3.key == want_exe14);
        printf("PASS T3: 0x7FF7 and 0x140001000 keep Part 1 private on Proc 1 and promote on Proc 2\n");
    }

    // ---- T5: tr_view_forget / tr_view_drop skip untouched views and clear populated views ----
    {
        uint64_t *v5 = (uint64_t *)(g_priv + OFF_HASH + 5ULL * HASH_BYTES);
        v5[1] = 0xDEADBEEF12345678ULL; // canary in untouched view (hash_slots_used[5] == 0)
        tr_view_forget(5);
        assert(v5[1] == 0xDEADBEEF12345678ULL);
        tr_view_drop(5);
        assert(v5[1] == 0xDEADBEEF12345678ULL);

        uint64_t *v6 = (uint64_t *)(g_priv + OFF_HASH + 6ULL * HASH_BYTES);
        uint64_t rip6 = bucket_zero();
        tr_hash_insert(6, rip6, PRIV_VA + OFF_CC + 0x40ULL);
        assert(v6[0] == rip6 && v6[1] == PRIV_VA + OFF_CC + 0x40ULL);
        tr_view_forget(6);
        assert(v6[0] == 0ULL && v6[1] == PRIV_VA + OFF_CC + 0x40ULL); // keys cleared only
        tr_hash_insert(6, rip6, PRIV_VA + OFF_CC + 0x80ULL);
        assert(v6[0] == rip6 && v6[1] == PRIV_VA + OFF_CC + 0x80ULL);
        tr_view_drop(6);
        assert(v6[0] == 0ULL && v6[1] == 0ULL); // full table memset
        printf("PASS T5: empty-view tr_view_forget/tr_view_drop guard + non-empty clear verified\n");
    }

    // ---- T6: Sequential standby-cache relaunch stays Part 1; concurrent live sharing promotes ----
    {
        // Standby page A calls cross-page callee on standby page B (+0x1000): e8 fb 0f 00 00 c3
        static const uint8_t call_next_page[] = {0xE8, 0xFB, 0x0F, 0x00, 0x00, 0xC3};
        memcpy(g_ram + PFN_STANDBY_A_GPA + 0x000, call_next_page, sizeof(call_next_page));
        memcpy(g_ram + PFN_STANDBY_B_GPA + 0x000, fn_bytes, sizeof(fn_bytes));
        memcpy(g_ram + PFN_REUSE_GPA + 0x100, fn_bytes, sizeof(fn_bytes));

        const uint64_t sb_a_va = 0x7FFA00050000ULL;
        const uint64_t sb_b_va = 0x7FFA00051000ULL;
        const uint64_t reuse_va = 0x7FFA00060100ULL;
        const uint64_t reuse_va2 = 0x7FFA00070100ULL;

        uint64_t cr3s[4] = {CR3_PROC1, CR3_PROC2, CR3_PROC3, CR3_PROC4};
        for (int i = 0; i < 4; i++) {
            map_64_page(cr3s[i], sb_a_va, PFN_STANDBY_A_GPA);
            map_64_page(cr3s[i], sb_b_va, PFN_STANDBY_B_GPA);
            map_64_page(cr3s[i], reuse_va, PFN_REUSE_GPA);
            map_64_page(cr3s[i], reuse_va2, PFN_REUSE_GPA);
        }

        // T6a: Proc 1 runs -> exits via leaf PTE invalidation (tr_invalidate_view_va, standby cache keeps PFN!)
        //      -> Proc 2 runs same PFN -> MUST stay Part 1 (no false promotion) with cross-page direct linking!
        TrResult p1a = tr_translate(10, CR3_PROC1, 3, false, sb_a_va, false);
        TrResult p1b = tr_translate(10, CR3_PROC1, 3, false, sb_b_va, false);
        assert(p1a.key == 10 && p1a.arm >= PRIV_VA + OFF_CC2);
        assert(p1b.key == 10 && p1b.arm >= PRIV_VA + OFF_CC2);

        assert(tr_invalidate_view_va(10, sb_a_va, KILL_PT_LEAF, false, false) >= 1);
        assert(tr_invalidate_view_va(10, sb_b_va, KILL_PT_LEAF, false, false) >= 1);

        TrResult p2a = tr_translate(11, CR3_PROC2, 3, false, sb_a_va, false);
        TrResult p2b = tr_translate(11, CR3_PROC2, 3, false, sb_b_va, false);
        assert(p2a.key == 11 && !IS_KEY_PFN_USER(p2a.key) && p2a.arm >= PRIV_VA + OFF_CC2);
        assert(p2b.key == 11 && !IS_KEY_PFN_USER(p2b.key) && p2b.arm >= PRIV_VA + OFF_CC2);

        // T6b: Proc 2 exits via tr_view_drop -> Proc 3 runs same PFN -> STILL stays Part 1!
        tr_view_drop(11);
        TrResult p3a = tr_translate(12, CR3_PROC3, 3, false, sb_a_va, false);
        TrResult p3b = tr_translate(12, CR3_PROC3, 3, false, sb_b_va, false);
        assert(p3a.key == 12 && !IS_KEY_PFN_USER(p3a.key) && p3a.arm >= PRIV_VA + OFF_CC2);
        assert(p3b.key == 12 && !IS_KEY_PFN_USER(p3b.key) && p3b.arm >= PRIV_VA + OFF_CC2);

        // T6c: While Proc 3 (view 12) stays LIVE on PFN_STANDBY_A_GPA, Proc 4 (view 13) translates it
        //      -> MUST promote to KEY_PFN_USER (Part 0) for genuine concurrent sharing!
        uint32_t want_sb_a = KEY_PFN_USER | (uint32_t)(PFN_STANDBY_A_GPA >> 12);
        TrResult p4a = tr_translate(13, CR3_PROC4, 3, false, sb_a_va, false);
        assert((uint32_t)p4a.key == want_sb_a && p4a.arm < PRIV_VA + OFF_CC2);

        // T6d: Dead-block pruning + reuse_dead_block re-linking onto frame_head[1] + concurrent promotion.
        TrResult u1 = tr_translate(14, CR3_PROC1, 3, false, reuse_va, false);
        assert(u1.key == 14 && u1.arm >= PRIV_VA + OFF_CC2);
        assert(tr_invalidate_view_va(14, reuse_va, KILL_PT_LEAF, false, false) == 1);
        // Proc 2 runs at a distinct VA (different ASLR base), pruning view 14's dead block off frame_head[1] and staying Part 1
        TrResult u2 = tr_translate(15, CR3_PROC2, 3, false, reuse_va2, false);
        assert(u2.key == 15 && u2.arm >= PRIV_VA + OFF_CC2);
        tr_view_drop(15);
        // Proc 1 revives its dead block via reuse_dead_block (re-links onto frame_head[1]) and stays Part 1
        uint64_t reused_before = tr_stats().reused;
        TrResult u1_rev = tr_translate(14, CR3_PROC1, 3, false, reuse_va, false);
        assert(u1_rev.key == 14 && u1_rev.arm == u1.arm && tr_stats().reused == reused_before + 1);
        // Concurrent Proc 3 MUST see view 14's revived live block on frame_head[1] and promote!
        uint32_t want_reuse = KEY_PFN_USER | (uint32_t)(PFN_REUSE_GPA >> 12);
        TrResult u3 = tr_translate(16, CR3_PROC3, 3, false, reuse_va, false);
        assert((uint32_t)u3.key == want_reuse && u3.arm < PRIV_VA + OFF_CC2);
        printf("PASS T6: sequential standby relaunch (va-inval + view-drop + reuse) stays Part 1; concurrent promotes\n");
    }

    printf("ALL 6/6 test-pfn-sharing-and-hash128k tests PASS\n");
    return 0;
}
