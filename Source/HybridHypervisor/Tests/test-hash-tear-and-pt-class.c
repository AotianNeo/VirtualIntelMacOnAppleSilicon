// Multi-threaded ARM64 regression test for Track 2 CPL=0 lock-free hash-table
// tearing/ABA fixes and inline hash probe codegen:
//   1. Concurrent writer hammering real tr_hash_insert() + tr_view_forget() on
//      colliding 64K view-hash buckets vs 4 ARM64 reader threads executing the
//      exact _stub_lookup address-dependent key->arm->key assembly sequence and
//      monitor view_lookup() C protocol: asserts 0 torn (rip, arm) observations.
//   2. Concurrent writer hammering SharedHashEntry 64-bit seqlock slots (exact
//      shared_hash_insert / invalidate_shared_hashes protocol + real tr_translate
//      / tr_invalidate_frame) vs 4 ARM64 reader threads executing the exact
//      _stub_lookup_shared seq1->rip->key->arm->seq2 assembly sequence and
//      monitor shared_hash_lookup() C protocol: asserts 0 torn/ABA observations.
//   3. Verifies emit_inline_hash_probe() on SMP (vcpu_count > 1) emits tear-free
//      separate loads + address-dependent key re-check (no bare ldp on [x23]).
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "engine_abi.h"
#include "translator.h"

#define TEST_RAM_BYTES (16ULL << 20)
#define NUM_READERS    4
#define READS_PER_THR  2000000U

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

// ---- Part 1: Real OFF_HASH concurrent tearing stress ----
// Collide on the actual 128K CRC32C bucket used in Chimera's stubs.
#define VIEW_KEYS 8
static uint64_t g_view_rips[VIEW_KEYS];

static inline uint64_t make_view_arm(uint32_t idx, uint32_t gen) {
    // Encode key index in bits [15:8] and generation in bits [27:16] within Part 0 CC VA.
    return (PRIV_VA + OFF_CC) + ((uint64_t)(gen & 0xFFFu) << 16) + ((uint64_t)(idx & 0xFFu) << 8) + 0x40ULL;
}

static inline bool arm_matches_view_idx(uint64_t arm, uint32_t idx) {
    uint64_t off = arm - (PRIV_VA + OFF_CC);
    return ((off >> 8) & 0xFFu) == idx && (off & 0xFFu) == 0x40u;
}

// Exact ARM64 assembly protocol from Monitor/vectors.s _stub_lookup (key -> addr-dep arm -> addr-dep key2).
static __attribute__((noinline)) uint64_t stub_lookup_asm(const uint64_t *table, uint64_t rip) {
    uint64_t arm = 0;
    uint64_t h, tmp, slot;
    __asm__ volatile(
        "crc32cx %w[h], wzr, %x[rip]\n"
        "and %w[h], %w[h], #0x1ffff\n"
        "1:\n"
        "add %[slot], %[tbl], %[h], lsl #4\n"
        "ldr %[tmp], [%[slot]]\n"
        "cbz %[tmp], 2f\n"
        "eor %[tmp], %[tmp], %[rip]\n"
        "cbnz %[tmp], 3f\n"
        "add %[slot], %[slot], %[tmp]\n"
        "ldr %[arm], [%[slot], #8]\n"
        "cbz %[arm], 2f\n"
        "eor %[tmp], %[arm], %[arm]\n"
        "ldr %[tmp], [%[slot], %[tmp]]\n"
        "eor %[tmp], %[tmp], %[rip]\n"
        "cbnz %[tmp], 2f\n"
        "b 4f\n"
        "3:\n"
        "add %w[h], %w[h], #1\n"
        "and %w[h], %w[h], #0x1ffff\n"
        "b 1b\n"
        "2:\n"
        "mov %[arm], xzr\n"
        "4:\n"
        : [arm] "=&r"(arm), [h] "=&r"(h), [tmp] "=&r"(tmp), [slot] "=&r"(slot)
        : [tbl] "r"(table), [rip] "r"(rip)
        : "memory");
    return arm;
}

// Exact C monitor view_lookup() protocol from Monitor/monitor.c.
static uint64_t mon_view_lookup_c(const uint64_t *t, uint64_t rip) {
    uint32_t h = view_bucket(rip);
    for (uint32_t n = 0; n < HASH_ENTRIES; n++, h = (h + 1) & (uint32_t)(HASH_ENTRIES - 1)) {
        uint64_t key = __atomic_load_n(&t[h * 2], __ATOMIC_ACQUIRE);
        if (!key)
            return 0;
        if (key == rip) {
            uint64_t arm = __atomic_load_n(&t[h * 2 + 1], __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&t[h * 2], __ATOMIC_RELAXED) == rip)
                return arm;
            return 0;
        }
    }
    return 0;
}

static atomic_int g_view_stop;
static atomic_uint_fast64_t g_view_hits;
static atomic_uint_fast64_t g_view_tears;

static void *view_writer_thread(void *arg) {
    (void)arg;
    uint32_t gen = 1;
    while (!atomic_load_explicit(&g_view_stop, memory_order_relaxed)) {
        // Repeatedly update existing keys in-place and periodically clear the whole table via tr_view_forget().
        for (uint32_t r = 0; r < 32; r++) {
            for (uint32_t i = 0; i < VIEW_KEYS; i++)
                tr_hash_insert(1, g_view_rips[i], make_view_arm(i, gen++));
        }
        tr_view_forget(1);
        for (uint32_t i = 0; i < VIEW_KEYS; i++) {
            // Re-insert in reversed order so slot ownership shifts across the colliding chain!
            uint32_t idx = VIEW_KEYS - 1 - i;
            tr_hash_insert(1, g_view_rips[idx], make_view_arm(idx, gen++));
        }
        tr_view_forget(1);
    }
    return NULL;
}

static void *view_reader_thread(void *arg) {
    uint32_t tid = (uint32_t)(uintptr_t)arg;
    const uint64_t *table = (const uint64_t *)(g_priv + OFF_HASH + 1ULL * HASH_BYTES);
    uint64_t hits = 0, tears = 0;
    for (uint32_t iter = 0; iter < READS_PER_THR; iter++) {
        uint32_t idx = (iter + tid) & (VIEW_KEYS - 1);
        uint64_t rip = g_view_rips[idx];
        uint64_t arm = (iter & 1) ? stub_lookup_asm(table, rip) : mon_view_lookup_c(table, rip);
        if (arm) {
            hits++;
            if (!arm_matches_view_idx(arm, idx))
                tears++;
        }
    }
    atomic_fetch_add(&g_view_hits, hits);
    atomic_fetch_add(&g_view_tears, tears);
    return NULL;
}

// ---- Part 2: OFF_SHARED_HASH 64-bit seqlock concurrent tearing/ABA stress ----
#define SH_SLOTS 16U
#define SH_MASK  (SH_SLOTS - 1U)
static SharedHashEntry g_sh_table[SH_SLOTS];

static const uint64_t g_sh_rips[4] = {
    0xFFFFF80001000010ULL, 0xFFFFF80001000020ULL,
    0xFFFFF80001000030ULL, 0xFFFFF80001000040ULL,
};
static const uint32_t g_sh_keys[4] = {
    0x40000101u, 0x40000202u, 0x40000303u, 0x40000404u,
};

static inline uint64_t make_sh_arm(uint32_t rip_i, uint32_t key_i, uint32_t gen) {
    return (PRIV_VA + OFF_CC) + ((uint64_t)(gen & 0xFFFu) << 16) +
           ((uint64_t)(rip_i & 0xFu) << 12) + ((uint64_t)(key_i & 0xFu) << 8) + 0x80ULL;
}

static inline bool arm_matches_sh(uint64_t arm, uint32_t rip_i, uint32_t key_i) {
    uint64_t off = arm - (PRIV_VA + OFF_CC);
    return ((off >> 12) & 0xFu) == rip_i && ((off >> 8) & 0xFu) == key_i && (off & 0xFFu) == 0x80u;
}

// Exact writer protocol from translate.c shared_hash_insert() + invalidate_shared_hashes().
static void sh_writer_upsert(uint32_t h_start, uint32_t key, uint64_t rip, uint64_t arm) {
    uint32_t h = h_start & SH_MASK;
    uint32_t tomb = ~0u;
    for (uint32_t n = 0; n < SH_SLOTS; n++, h = (h + 1) & SH_MASK) {
        uint64_t erip = g_sh_table[h].rip;
        if (erip == rip && g_sh_table[h].key == key) {
            if (g_sh_table[h].arm != arm) {
                uint64_t s = g_sh_table[h].seq;
                __atomic_store_n(&g_sh_table[h].seq, s + 1ULL, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                __atomic_store_n(&g_sh_table[h].arm, arm, __ATOMIC_RELAXED);
                __atomic_store_n(&g_sh_table[h].seq, s + 2ULL, __ATOMIC_RELEASE);
            }
            return;
        }
        if (erip == 1 && tomb == ~0u)
            tomb = h;
        if (erip == 0) {
            if (tomb != ~0u)
                h = tomb;
            uint64_t s = g_sh_table[h].seq;
            __atomic_store_n(&g_sh_table[h].seq, s + 1ULL, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            __atomic_store_n(&g_sh_table[h].arm, arm, __ATOMIC_RELAXED);
            __atomic_store_n(&g_sh_table[h].key, key, __ATOMIC_RELAXED);
            __atomic_store_n(&g_sh_table[h].rip, rip, __ATOMIC_RELEASE);
            __atomic_store_n(&g_sh_table[h].seq, s + 2ULL, __ATOMIC_RELEASE);
            return;
        }
    }
}

static void sh_writer_remove(uint32_t h_start, uint32_t key, uint64_t rip) {
    uint32_t h = h_start & SH_MASK;
    for (uint32_t n = 0; n < SH_SLOTS; n++, h = (h + 1) & SH_MASK) {
        uint64_t erip = g_sh_table[h].rip;
        if (!erip)
            return;
        if (erip == rip && g_sh_table[h].key == key) {
            uint64_t s = g_sh_table[h].seq;
            __atomic_store_n(&g_sh_table[h].seq, s + 1ULL, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            __atomic_store_n(&g_sh_table[h].rip, 1ULL, __ATOMIC_RELEASE);
            __atomic_store_n(&g_sh_table[h].seq, s + 2ULL, __ATOMIC_RELEASE);
            return;
        }
    }
}

// Exact ARM64 assembly seqlock probe from Monitor/vectors.s _stub_lookup_shared.
static __attribute__((noinline)) uint64_t stub_lookup_shared_asm(const SharedHashEntry *base, uint32_t h_start, uint32_t key, uint64_t rip) {
    uint64_t arm = 0;
    uint64_t h = h_start & SH_MASK;
    uint64_t ptr = (uint64_t)base;
    uint64_t k = key;
    uint64_t seq1, tmp;
    __asm__ volatile(
        "6:\n"
        "add %[arm], %[ptr], %[h], lsl #5\n"
        "ldr %[arm], [%[arm]]\n"
        "cbz %[arm], 9f\n"
        "eor %[arm], %[arm], %[rip]\n"
        "cbnz %[arm], 7f\n"
        "add %[arm], %[ptr], %[arm]\n"
        "add %[arm], %[arm], %[h], lsl #5\n"
        "ldr %w[arm], [%[arm], #16]\n"
        "eor %w[arm], %w[arm], %w[k]\n"
        "cbnz %w[arm], 7f\n"
        // Candidate match: full 64-bit seqlock snapshot (seq1 -> rip -> key -> arm -> seq2).
        "add %[ptr], %[ptr], %[h], lsl #5\n"
        "ldr %[seq1], [%[ptr], #24]\n"
        "tbnz %[seq1], #0, 9f\n"
        "eor %[arm], %[seq1], %[seq1]\n"
        "add %[ptr], %[ptr], %[arm]\n"
        "ldr %[arm], [%[ptr]]\n"
        "eor %[arm], %[arm], %[rip]\n"
        "cbnz %[arm], 9f\n"
        "add %[ptr], %[ptr], %[arm]\n"
        "ldr %w[arm], [%[ptr], #16]\n"
        "eor %w[arm], %w[arm], %w[k]\n"
        "cbnz %w[arm], 9f\n"
        "add %[ptr], %[ptr], %[arm]\n"
        "ldr %[arm], [%[ptr], #8]\n"
        "cbz %[arm], 9f\n"
        "eor %[tmp], %[arm], %[arm]\n"
        "add %[ptr], %[ptr], %[tmp]\n"
        "ldr %[tmp], [%[ptr], #24]\n"
        "eor %[tmp], %[tmp], %[seq1]\n"
        "cbnz %[tmp], 9f\n"
        "b 8f\n"
        "7:\n"
        "add %w[h], %w[h], #1\n"
        "and %w[h], %w[h], #15\n"
        "b 6b\n"
        "9:\n"
        "mov %[arm], xzr\n"
        "8:\n"
        : [arm] "=&r"(arm), [h] "+&r"(h), [ptr] "+&r"(ptr), [seq1] "=&r"(seq1), [tmp] "=&r"(tmp)
        : [rip] "r"(rip), [k] "r"(k)
        : "memory");
    return arm;
}

// Exact C monitor shared_hash_lookup() protocol from Monitor/monitor.c.
static uint64_t mon_shared_lookup_c(const SharedHashEntry *t, uint32_t h_start, uint32_t key, uint64_t rip) {
    uint32_t h = h_start & SH_MASK;
    for (uint32_t n = 0; n < SH_SLOTS; n++, h = (h + 1) & SH_MASK) {
        uint64_t seq1 = __atomic_load_n(&t[h].seq, __ATOMIC_ACQUIRE);
        uint64_t erip = __atomic_load_n(&t[h].rip, __ATOMIC_ACQUIRE);
        if (!erip)
            return 0;
        if (erip == rip && __atomic_load_n(&t[h].key, __ATOMIC_RELAXED) == key) {
            if (seq1 & 1ULL)
                return 0;
            uint64_t arm = __atomic_load_n(&t[h].arm, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&t[h].seq, __ATOMIC_RELAXED) == seq1 &&
                __atomic_load_n(&t[h].rip, __ATOMIC_RELAXED) == rip &&
                __atomic_load_n(&t[h].key, __ATOMIC_RELAXED) == key)
                return arm;
            return 0;
        }
    }
    return 0;
}

static atomic_int g_sh_stop;
static atomic_uint_fast64_t g_sh_hits;
static atomic_uint_fast64_t g_sh_tears;

static void *sh_writer_thread(void *arg) {
    (void)arg;
    uint32_t gen = 1;
    // Keep slot 7 empty (erip == 0) so linear probing always terminates cleanly,
    // and aggressively recycle tombstones across slots 0..5 with colliding (rip, key) pairs!
    while (!atomic_load_explicit(&g_sh_stop, memory_order_relaxed)) {
        for (uint32_t a = 0; a < 4; a++) {
            uint32_t k0 = a;
            uint32_t k1 = (a + 1) & 3;
            sh_writer_upsert(0, g_sh_keys[k0], g_sh_rips[a], make_sh_arm(a, k0, gen++));
            sh_writer_upsert(0, g_sh_keys[k1], g_sh_rips[a], make_sh_arm(a, k1, gen++));
        }
        // In-place arm updates + tombstone recycling across different (rip, key) identities (ABA torture).
        for (uint32_t a = 0; a < 4; a++) {
            uint32_t k0 = a;
            uint32_t k1 = (a + 1) & 3;
            sh_writer_remove(0, g_sh_keys[k0], g_sh_rips[a]);
            sh_writer_upsert(0, g_sh_keys[(a + 2) & 3], g_sh_rips[(a + 1) & 3],
                             make_sh_arm((a + 1) & 3, (a + 2) & 3, gen++));
            sh_writer_remove(0, g_sh_keys[k1], g_sh_rips[a]);
            sh_writer_remove(0, g_sh_keys[(a + 2) & 3], g_sh_rips[(a + 1) & 3]);
        }
    }
    return NULL;
}

static void *sh_reader_thread(void *arg) {
    uint32_t tid = (uint32_t)(uintptr_t)arg;
    uint64_t hits = 0, tears = 0;
    for (uint32_t iter = 0; iter < READS_PER_THR; iter++) {
        uint32_t rip_i = (iter + tid) & 3u;
        uint32_t key_i = (rip_i + ((iter >> 2) & 1u)) & 3u;
        uint64_t arm = (iter & 1)
                           ? stub_lookup_shared_asm(g_sh_table, 0, g_sh_keys[key_i], g_sh_rips[rip_i])
                           : mon_shared_lookup_c(g_sh_table, 0, g_sh_keys[key_i], g_sh_rips[rip_i]);
        if (arm) {
            hits++;
            if (!arm_matches_sh(arm, rip_i, key_i))
                tears++;
        }
    }
    atomic_fetch_add(&g_sh_hits, hits);
    atomic_fetch_add(&g_sh_tears, tears);
    return NULL;
}

// ---- Part 3: Verify emit_inline_hash_probe SMP codegen + real tr_translate shared_hash_insert ----
static void setup_64bit_tables(uint64_t cr3, uint64_t va, uint64_t gpa) {
    uint64_t pml4 = cr3;
    uint64_t pdpt = cr3 + 0x1000;
    uint64_t pd   = cr3 + 0x2000;
    uint64_t pt   = cr3 + 0x3000;
    memset(g_ram + cr3, 0, 0x4000);
    *(uint64_t *)(g_ram + pml4 + ((va >> 39) & 0x1ff) * 8) = pdpt | 7ULL;
    *(uint64_t *)(g_ram + pdpt + ((va >> 30) & 0x1ff) * 8) = pd   | 7ULL;
    *(uint64_t *)(g_ram + pd   + ((va >> 21) & 0x1ff) * 8) = pt   | 7ULL;
    *(uint64_t *)(g_ram + pt   + ((va >> 12) & 0x1ff) * 8) = gpa  | 7ULL;
    uint8_t *pi = g_priv + OFF_PAGEINFO;
    pi[pml4 >> 12] = PI_RAM;
    pi[pdpt >> 12] = PI_RAM;
    pi[pd >> 12]   = PI_RAM;
    pi[pt >> 12]   = PI_RAM;
    pi[gpa >> 12]  = PI_RAM | PI_CODE;
}

static void verify_inline_hash_probe_and_real_shared_hash(void) {
    const uint64_t cr3 = 0x10000ULL;
    const uint64_t code_gpa = 0x20000ULL;
    const uint64_t code_va = 0xFFFFF80000100000ULL;
    setup_64bit_tables(cr3, code_va, code_gpa);

    // x86-64: jmp rax (FF E0) -> triggers emit_inline_hash_probe(false) at CPL=0!
    static const uint8_t jmp_rax[] = {0xFF, 0xE0};
    memcpy(g_ram + code_gpa, jmp_rax, sizeof(jmp_rax));

    EngineCtx *ctx = (EngineCtx *)(g_priv + OFF_CTX);
    ctx->vcpu_count = 4; // SMP => need_sync = true => tear-free probe required!
    tr_set_walk_mode(TR_WALK_NXE | TR_WALK_AVX);

    TrResult r = tr_translate(1, cr3, 0, false, code_va, false);
    assert(r.arm != 0 && !r.fetch_fault_va && !r.unprotected);

    uint32_t *insns = (uint32_t *)(g_priv + OFF_CC + (r.arm - PRIV_VA - OFF_CC));
    // Scan emitted block (first 40 words) for:
    //   - cbz x16, L_miss ((w & 0xFF00001Fu) == 0xB4000010u) BEFORE ldr x20, [x23]
    //   - NO ldp x20, x22, [x23] (0xA9405AF4)
    //   - ldr x20, [x23] (0xF94002F4)
    //   - add x23, x23, x20 (0x8B1402F7)
    //   - ldr x22, [x23, #8] (0xF94006F6)
    //   - eor x20, x22, x22 (0xCA1602D4)
    //   - add x20, x23, x20 (0x8B1402F4)
    //   - ldr x20, [x20] (0xF9400294)
    bool saw_ldp = false, saw_cbz_rip = false, saw_ubfiz = false, saw_ldr_key = false, saw_add_dep1 = false;
    bool saw_ldr_arm = false, saw_eor_dep2 = false, saw_ldr_recheck = false;
    int idx_cbz_rip = -1, idx_ldr_key = -1;
    for (int i = 0; i < 40; i++) {
        uint32_t w = insns[i];
        if (w == 0xA9405AF4u) saw_ldp = true;
        if ((w & 0xFF00001Fu) == 0xB4000010u && idx_cbz_rip < 0) { saw_cbz_rip = true; idx_cbz_rip = i; }
        if (w == 0xD37C4231u) saw_ubfiz = true; // ubfiz x17, x17, #4, #17 (128K view hash mask)
        if (w == 0xF94002F4u) { saw_ldr_key = true; if (idx_ldr_key < 0) idx_ldr_key = i; }
        if (w == 0x8B1402F7u) saw_add_dep1 = true;
        if (w == 0xF94006F6u) saw_ldr_arm = true;
        if (w == 0xCA1602D4u) saw_eor_dep2 = true;
        if (w == 0xF9400294u) saw_ldr_recheck = true;
    }
    if (saw_ldp || !saw_cbz_rip || !saw_ubfiz || idx_cbz_rip >= idx_ldr_key ||
        !saw_ldr_key || !saw_add_dep1 || !saw_ldr_arm || !saw_eor_dep2 || !saw_ldr_recheck) {
        fprintf(stderr, "FAIL: emit_inline_hash_probe SMP tear-free check failed "
                        "(ldp=%d cbz_rip=%d@%d ubfiz=%d ldr_key=%d@%d dep1=%d ldr_arm=%d dep2=%d recheck=%d)\n",
                saw_ldp, saw_cbz_rip, idx_cbz_rip, saw_ubfiz, saw_ldr_key, idx_ldr_key,
                saw_add_dep1, saw_ldr_arm, saw_eor_dep2, saw_ldr_recheck);
        for (int i = 0; i < 28; i++)
            fprintf(stderr, "  [%2d] 0x%08x\n", i, insns[i]);
        exit(1);
    }

    // Verify rip==0 never matches an empty slot holding stale non-zero arm after tr_view_forget().
    {
        uint64_t *tbl = (uint64_t *)(g_priv + OFF_HASH + 1ULL * HASH_BYTES);
        tr_hash_insert(1, bucket_zero(), make_view_arm(0, 99)); // hashes to bucket 0
        tr_view_forget(1); // clears keys only, leaving stale non-zero arm in slot 0
        assert(tbl[0] == 0ULL && tbl[1] != 0ULL);
        assert(stub_lookup_asm(tbl, 0ULL) == 0ULL);
        assert(mon_view_lookup_c(tbl, 0ULL) == 0ULL);
    }

    // Also verify real shared_hash_insert() + invalidate_shared_hashes() bumped seq cleanly (even, >= 2, then >= 4).
    assert(((uint32_t)r.key & 0x40000000u) != 0);
    {
        SharedHashEntry *st = (SharedHashEntry *)(g_priv + OFF_SHARED_HASH);
        uint32_t h;
        uint64_t hk = code_va ^ ((uint64_t)(uint32_t)r.key << 40);
        __asm__ volatile("crc32cx %w0, wzr, %x1" : "=r"(h) : "r"(hk));
        h &= (uint32_t)(SHARED_HASH_ENTRIES - 1);
        assert(st[h].rip == code_va && st[h].key == (uint32_t)r.key && st[h].arm == r.arm);
        assert((st[h].seq & 1ULL) == 0 && st[h].seq >= 2ULL);
        uint64_t seq_after_ins = st[h].seq;
        int killed = tr_invalidate_frame(code_gpa, KILL_STORE);
        assert(killed >= 1);
        assert(st[h].rip == 1ULL);
        assert((st[h].seq & 1ULL) == 0 && st[h].seq == seq_after_ins + 2ULL);
    }
    printf("PASS Part 3: SMP emit_inline_hash_probe tear-free codegen + real shared_hash seqlock seq lifecycle\n");
}

int main(void) {
    g_priv = mmap(NULL, PRIV_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    g_ram  = mmap(NULL, TEST_RAM_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(g_priv != MAP_FAILED && g_ram != MAP_FAILED);

    EngineCtx *ctx = (EngineCtx *)(g_priv + OFF_CTX);
    ctx->vcpu_count = 4;
    ctx->share_user = 1;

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

    // Part 1: Multi-threaded OFF_HASH concurrent stress via real tr_hash_insert + tr_view_forget.
    pthread_t w1, r1[NUM_READERS];
    unsigned used = 0;
    for (uint64_t rip = 0xfffff80000000000ULL; used < VIEW_KEYS; rip++)
        if (view_bucket(rip) == 0x1234) g_view_rips[used++] = rip;
    atomic_store(&g_view_stop, 0);
    assert(pthread_create(&w1, NULL, view_writer_thread, NULL) == 0);
    for (uint32_t i = 0; i < NUM_READERS; i++)
        assert(pthread_create(&r1[i], NULL, view_reader_thread, (void *)(uintptr_t)i) == 0);
    for (uint32_t i = 0; i < NUM_READERS; i++)
        pthread_join(r1[i], NULL);
    atomic_store(&g_view_stop, 1);
    pthread_join(w1, NULL);

    uint64_t v_hits = atomic_load(&g_view_hits);
    uint64_t v_tears = atomic_load(&g_view_tears);
    printf("Part 1 (OFF_HASH 4-reader x %u probes): hits=%llu tears=%llu\n",
           READS_PER_THR, (unsigned long long)v_hits, (unsigned long long)v_tears);
    if (v_hits == 0 || v_tears != 0) {
        fprintf(stderr, "FAIL Part 1: hits=%llu tears=%llu\n",
                (unsigned long long)v_hits, (unsigned long long)v_tears);
        return 1;
    }

    // Part 2: Multi-threaded OFF_SHARED_HASH 64-bit seqlock concurrent stress.
    pthread_t w2, r2[NUM_READERS];
    atomic_store(&g_sh_stop, 0);
    assert(pthread_create(&w2, NULL, sh_writer_thread, NULL) == 0);
    for (uint32_t i = 0; i < NUM_READERS; i++)
        assert(pthread_create(&r2[i], NULL, sh_reader_thread, (void *)(uintptr_t)i) == 0);
    for (uint32_t i = 0; i < NUM_READERS; i++)
        pthread_join(r2[i], NULL);
    atomic_store(&g_sh_stop, 1);
    pthread_join(w2, NULL);

    uint64_t s_hits = atomic_load(&g_sh_hits);
    uint64_t s_tears = atomic_load(&g_sh_tears);
    printf("Part 2 (OFF_SHARED_HASH seqlock 4-reader x %u probes): hits=%llu tears=%llu\n",
           READS_PER_THR, (unsigned long long)s_hits, (unsigned long long)s_tears);
    if (s_hits == 0 || s_tears != 0) {
        fprintf(stderr, "FAIL Part 2: hits=%llu tears=%llu\n",
                (unsigned long long)s_hits, (unsigned long long)s_tears);
        return 1;
    }

    // Part 3: Real emit_inline_hash_probe SMP codegen + real shared_hash_insert/invalidate_shared_hashes.
    verify_inline_hash_probe_and_real_shared_hash();

    printf("ALL 3/3 hash-tear + seqlock + SMP inline-probe regression tests PASS\n");
    munmap(g_ram, TEST_RAM_BYTES);
    munmap(g_priv, PRIV_SIZE);
    return 0;
}
