// Build like test-t2-pending.c. Exercise the production watch reservation
// code with a sparse private mapping, no hypervisor or guest code required.
#include "../Sources/CEngine/translate.c"
#include <assert.h>

// Race the two sides of the store/load handshake. Only the test driver
// writes the watch list. The invalidator reads just the fast-path count.
enum { ROUNDS = 4096 };
static unsigned start_round, done_round;
static bool saw_watch;

static void *invalidate(void *unused) {
    (void)unused;
    for (unsigned i = 1; i <= ROUNDS; ++i) {
        while (__atomic_load_n(&start_round, __ATOMIC_ACQUIRE) != i) {}
        if (i & 1)
            tr_code_page_inval_view_va(1, 0x3004);
        else
            tr_code_page_inval_frame(4096);
        saw_watch = t2_watches_after_invalidation();
        __atomic_store_n(&done_round, i, __ATOMIC_RELEASE);
    }
    return NULL;
}

static void check_publication_race(const HostBlock *hb) {
    pthread_t thread;
    T2PageSlice slice = {0x3000, 4096, 32, 16};
    const u8 expected[16] = {0};
    const u8 *bytes[] = {expected};
    const bool watch[] = {true};
    assert(pthread_create(&thread, NULL, invalidate, NULL) == 0);
    for (unsigned i = 1; i <= ROUNDS; ++i) {
        u32 old;
        tr_code_page_note(1, 3, false, 0x3000, 4096);
        pthread_mutex_lock(&t2_pub_lock);
        __atomic_store_n(&start_round, i, __ATOMIC_RELEASE);
        bool published = t2_reserve_watches_locked(hb, 7, &slice, 1, bytes, watch, &old);
        while (__atomic_load_n(&done_round, __ATOMIC_ACQUIRE) != i) {}
        assert(!published || saw_watch);
        assert(old == 0 && t2_extra_watch_cnt == (u32)published);
        t2_extra_watch_clear_locked(true, -1, true);
        pthread_mutex_unlock(&t2_pub_lock);
    }
    assert(pthread_join(thread, NULL) == 0);
}

int main(void) {
    const size_t map_bytes = OFF_SMC_MAX + 4096;
    cfg.priv = mmap(NULL, map_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(cfg.priv != MAP_FAILED);
    u8 ram[8192] = {0};
    cfg.ram_size = sizeof(ram);
    cfg.ram = ram;
    cfg.priv[OFF_PAGEINFO] = cfg.priv[OFF_PAGEINFO + 1] = PI_CODE;

    HostBlock hb = { .rip = 0x1010, .view = 1, .cpl = 3,
                     .frame = {0, ~0ULL, ~0ULL}, .extra_page = {~0ULL, ~0ULL},
                     .read_off = 16, .read_bytes = 16 };
    T2PageSlice slices[] = { {0x1000, 0, 16, 16}, {0x2000, 0, 256, 16}, {0x3000, 4096, 32, 16} };
    u8 expected[16] = {0};
    const u8 *bytes[] = {expected, expected, expected};
    bool watch[T2_MAX_PAGES];
    u32 old;
    // Same physical frame, different virtual page. INVLPG for 0x2000
    // must reach this caller even though its T1 only mentions 0x1000.
    assert(t2_verify_slices(&hb, slices, 3, bytes, watch));
    assert(!watch[0] && watch[1] && watch[2]);
    tr_code_page_note(1, 3, false, 0x2000, 0);
    tr_code_page_note(1, 3, false, 0x3000, 4096);
    pthread_mutex_lock(&t2_pub_lock);
    t2_extra_watch_cnt = T2_EXTRA_WATCH_MAX - 1;
    assert(!t2_reserve_watches_locked(&hb, 7, slices, 3, bytes, watch, &old));
    assert(t2_extra_watch_cnt == T2_EXTRA_WATCH_MAX - 1);
    assert(t2_reserve_watches_locked(&hb, 7, slices, 2, bytes, watch, &old));
    assert(t2_extra_watch_cnt == T2_EXTRA_WATCH_MAX);
    assert(t2_extra_watch[old].page_va == 0x2000 && t2_extra_watch[old].t1_idx == 7);
    assert(!t2_reserve_watches_locked(&hb, 8, slices, 2, bytes, watch, &old));
    assert(t2_extra_watch_cnt == T2_EXTRA_WATCH_MAX);
    t2_extra_watch_clear_locked(true, -1, true);

    // A remap or callee change after initial verification must reject the
    // entire watch set without leaking the first reservation.
    tr_code_page_inval_view_va(1, 0x3004);
    assert(!t2_reserve_watches_locked(&hb, 7, slices, 3, bytes, watch, &old));
    assert(!t2_extra_watch_cnt);
    tr_code_page_note(1, 3, false, 0x3000, 4096);
    ram[4096 + 32] = 1;
    assert(!t2_reserve_watches_locked(&hb, 7, slices, 3, bytes, watch, &old));
    assert(!t2_extra_watch_cnt);
    ram[4096 + 32] = 0;
    assert(t2_reserve_watches_locked(&hb, BLOCKS_MAX, slices, 3, bytes, watch, &old));
    assert(t2_extra_watch_cnt == 2 && cfg.priv[OFF_SMC_MAX + 1] == 255);
    assert(t2_reserve_watches_locked(&hb, 7, slices, 2, bytes, watch, &old));
    t2_extra_watch_clear_locked(true, 0, false);
    assert(t2_extra_watch_cnt == 2 && t2_extra_watch[0].t1_idx == BLOCKS_MAX);
    t2_extra_watch_remove_block_locked(BLOCKS_MAX);
    assert(!t2_extra_watch_cnt);
    pthread_mutex_unlock(&t2_pub_lock);
    check_publication_race(&hb);

    // A same-page dynamic callee may reside above the highest T1 byte.
    cfg.priv[OFF_SMC_MAX] = 0;
    assert(smc_has_exact_range(&hb));
    smc_max_note_block(&hb, 0);
    assert(cfg.priv[OFF_SMC_MAX] == 2);
    hb.t2_dynamic_ic = true;
    assert(!smc_has_exact_range(&hb));
    smc_max_note_block(&hb, 0);
    assert(cfg.priv[OFF_SMC_MAX] == 255);
    munmap(cfg.priv, map_bytes);
    puts("PASS Tier-2 dynamic IC watches, alias invalidation, capacity rollback and publication races");
}
