// Build with -O2 -Wl,-dead_strip -I ../Sources/CEngine -I ../Sources/CEngine/include
// from Tests. The production transition functions are private to tier2.c.
#include "../Sources/CEngine/tier2.c"
#include <assert.h>

_Thread_local bool tr_x87_resident, tr_avx_cap;
bool tr_walk_is_legacy32(void) { return false; }
bool tr_is_fp_trap(void) { return false; }
void aot_priority_note_page_matched(void) { abort(); }

static void check_counts(void) {
    u32 ic = t2_pending_ic_cnt, prio = t2_pending_prio_cnt;
    t2_recount_pending_ic_locked();
    assert(ic == t2_pending_ic_cnt && prio == t2_pending_prio_cnt);
}

static void register_at(u32 key, u32 word) {
    t2_register_loop(key, 0, 0, word, 4, word, word, word, 0, 0, 4, key, 3, false, 1);
    assert(t2_t1_map_find(key)->entry_word == word);
}

// Simulate the monitor's ring producer and claim real descriptors without
// starting the worker, compiling guest code, or depending on host timing.
static void enqueue_samples(u32 vi, u32 start, u32 count) {
    EngineCtx *ctx = (EngineCtx *)((u8 *)t2_ctx + vi * CTX_SLOT);
    for (u32 i = 0; i < count; ++i) {
        u32 head = ctx->t2_sample_head;
        u32 word = t2_t1_map_find(start + i)->entry_word;
        ctx->t2_sample_ring[head & (T2_SAMPLE_RING - 1U)] = PRIV_VA + OFF_CC + 4ULL * word;
        __atomic_store_n(&ctx->t2_sample_head, head + 1U, __ATOMIC_RELEASE);
    }
}

static void reset_jobs(void) {
    t2_on_flush(true, -1, false, 3, 2);
    memset(t2_ctx, 0, 2 * CTX_SLOT);
    memset(t2_sample_tail, 0, sizeof t2_sample_tail);
    t2_stat_samples = t2_stat_batch_backlog = t2_stat_ring_overrun = 0;
    for (u32 i = 0; i < 96; ++i) register_at(i, i * 5);
}

static void collect(T2SampleCursor *cursor, int expected, bool backlog) {
    T2LoopDesc batch[16];
    pthread_mutex_lock(&t2_meta_lock);
    int n = t2_collect_batch_locked(batch, t2_old_promo ? 4 : 16, 2,
                                    t2_pending_prio_cnt != 0, true, 1000, cursor);
    assert(n == expected && cursor->backlog == backlog);
    for (int i = 0; i < n; ++i) {
        T2LoopDesc *ld = t2_t1_map_find(batch[i].t1_idx);
        assert(ld && ld->state == T2_COMPILING && ld->attempts == 1);
        t2_finish_locked(ld, T2_RES_PROMOTED);
    }
    check_counts();
    pthread_mutex_unlock(&t2_meta_lock);
}

static void check_priority_policy(void) {
    T2RegionPages rp = {.n_pages = 1, .prio_tier = 2};
    t2_configure_priority(4096, NULL);
    assert(!t2_limit_priority && t2_allow_prio_max(2));
    assert(t2_aot_region_flags(&rp) == AOT_FLAG_T2_PRIO_MAX);
    rp.n_pages = 2;
    assert(t2_aot_region_flags(&rp) == (AOT_FLAG_T2_PRIO_MAX | AOT_FLAG_T2_MULTIPAGE));
    t2_configure_priority(4097, NULL);
    assert(t2_limit_priority && !t2_allow_prio_max(2));
    assert(t2_aot_region_flags(&rp) == AOT_FLAG_T2_MULTIPAGE);
    rp.n_pages = 1;
    assert(t2_aot_region_flags(&rp) == 0);

    // A large table must not demote priority samples to normal samples.
    // Disable fast-burst promotion so there is only one reason to claim.
    reset_jobs();
    t2_old_promo = true;
    T2SampleCursor cursor = {0};
    t2_t1_map_find(1)->prio_tier = 1;
    t2_t1_map_find(2)->prio_tier = 2;
    enqueue_samples(0, 0, 3);
    collect(&cursor, 2, false);
    assert(t2_t1_map_find(0)->state == T2_IDLE);
    assert(t2_t1_map_find(1)->state == T2_PROMOTED && t2_t1_map_find(1)->hits == 1);
    assert(t2_t1_map_find(2)->state == T2_PROMOTED && t2_t1_map_find(2)->hits == 1);
    t2_old_promo = false;

    t2_configure_priority(76416, "0"); // Presence alone restores the old override.
    assert(!t2_limit_priority && t2_aot_region_flags(&rp) == AOT_FLAG_T2_PRIO_MAX);
    rp.prio_tier = 1;
    assert(!t2_allow_prio_max(1) && t2_aot_region_flags(&rp) == 0);
    rp.prio_tier = 0;
    assert(!t2_allow_prio_max(0) && t2_aot_region_flags(&rp) == 0);
    t2_configure_priority(0, NULL);
    assert(!t2_limit_priority);
}

static void check_sample_batches(void) {
    t2_ctx = calloc(2, CTX_SLOT);
    assert(t2_ctx);
    check_priority_policy();
    T2SampleCursor cursor = {0};

    // Seventeen one-shot loops. A full batch must leave #17 unconsumed.
    reset_jobs();
    enqueue_samples(0, 0, 17);
    collect(&cursor, 16, true);
    assert(t2_sample_tail[0] == 16 && t2_t1_map_find(16)->hits == 0);
    collect(&cursor, 1, false);
    assert(t2_stat_samples == 17 && t2_stat_batch_backlog == 1);
    for (u32 i = 0; i < 17; ++i)
        assert(t2_t1_map_find(i)->state == T2_PROMOTED && t2_t1_map_find(i)->hits == 1);

    // Exactly full at a ring boundary. Even if vCPU 0 refills immediately,
    // the single vCPU 1 hit must run in the next batch.
    reset_jobs();
    cursor = (T2SampleCursor){0};
    enqueue_samples(0, 0, 16);
    enqueue_samples(1, 32, 1);
    collect(&cursor, 16, true);
    enqueue_samples(0, 16, 16);
    collect(&cursor, 16, true);
    assert(t2_sample_tail[0] == 31 && t2_sample_tail[1] == 1);
    assert(t2_t1_map_find(32)->state == T2_PROMOTED);
    collect(&cursor, 1, false);

    // Priority and sampled work both make progress. A duplicate across
    // rings and a sample of an already claimed priority job cost no slots.
    reset_jobs();
    cursor = (T2SampleCursor){0};
    for (u32 i = 40; i < 60; ++i)
        t2_prio_add_locked(t2_t1_map_find(i));
    enqueue_samples(0, 40, 1);
    enqueue_samples(0, 0, 24);
    enqueue_samples(1, 0, 1);
    enqueue_samples(1, 24, 1);
    collect(&cursor, 16, true);
    assert(t2_pending_prio_cnt == 12 && t2_sample_tail[0] == 9);
    collect(&cursor, 16, true);
    assert(t2_pending_prio_cnt == 4 && t2_sample_tail[1] == 2);
    collect(&cursor, 13, false);
    assert(!t2_pending_prio_cnt && t2_stat_samples == 27);

    // Distinguish producer overwrite from a deferred batch, including
    // unsigned head wrap. Keep the legacy four-job limit for sampled work.
    reset_jobs();
    cursor = (T2SampleCursor){0};
    t2_old_promo = true;
    t2_ctx->t2_sample_head = t2_sample_tail[0] = ~0U - 2U;
    for (u32 i = 0; i <= T2_SAMPLE_RING; ++i) t2_t1_map_find(i)->prio_tier = 1;
    enqueue_samples(0, 0, T2_SAMPLE_RING + 1);
    for (u32 i = 0; i < T2_SAMPLE_RING; i += 4)
        collect(&cursor, 4, i + 4 != T2_SAMPLE_RING);
    assert(t2_stat_ring_overrun == 1 && t2_stat_samples == T2_SAMPLE_RING);
    assert(t2_t1_map_find(0)->hits == 0 && t2_t1_map_find(T2_SAMPLE_RING)->hits == 1);
    t2_old_promo = false;
    free(t2_ctx);
    t2_ctx = NULL;
}

static void check_fifo_no_starvation(void) {
    // 18 initial jobs + 16 new arrivals per batch for 64 batches:
    // FIFO ordering guarantees job 1 completes in batch 1 and job 17 completes in batch 2.
    T2LoopDesc *saved = t2_buckets[0];
    t2_buckets[0] = calloc(2048, sizeof(T2LoopDesc));
    assert(t2_buckets[0]);
    t2_on_flush(true, -1, false, 4, 2);
    u32 next_id = 0;
    for (u32 i = 0; i < 18; ++i, ++next_id) {
        register_at(next_id, next_id * 5);
        t2_prio_add_locked(t2_t1_map_find(next_id));
    }
    T2SampleCursor cursor = {0};
    T2LoopDesc batch[16];
    for (u32 b = 0; b < 64; ++b) {
        pthread_mutex_lock(&t2_meta_lock);
        int n = t2_collect_batch_locked(batch, 16, 1, t2_pending_prio_cnt != 0, false, 2000 + b, &cursor);
        assert(n == 16);
        for (int i = 0; i < n; ++i) {
            assert(batch[i].t1_idx == b * 16U + (u32)i);
            T2LoopDesc *ld = t2_t1_map_find(batch[i].t1_idx);
            assert(ld && ld->state == T2_COMPILING);
            t2_finish_locked(ld, T2_RES_PROMOTED);
        }
        pthread_mutex_unlock(&t2_meta_lock);
        if (b == 0)
            assert(t2_t1_map_find(1)->state == T2_PROMOTED);
        if (b == 1)
            assert(t2_t1_map_find(17)->state == T2_PROMOTED);
        for (u32 i = 0; i < 16; ++i, ++next_id) {
            register_at(next_id, next_id * 5);
            t2_prio_add_locked(t2_t1_map_find(next_id));
        }
        assert(t2_pending_prio_cnt == 18);
    }
    // Verify FIFO ordering and unlink integrity on the pending-IC list too.
    t2_on_flush(true, -1, false, 5, 2);
    for (u32 i = 0; i < 18; ++i) {
        register_at(i, i * 5);
        T2LoopDesc *ld = t2_t1_map_find(i);
        t2_claim_locked(ld);
        t2_finish_locked(ld, T2_RES_DEFER_IC);
    }
    assert(t2_pending_ic_cnt == 18 && t2_pending_ic_list.head == 0 && t2_pending_ic_list.tail == 17);
    // Out-of-order insert shifts live descriptors via memmove; t1_idx links must stay intact.
    register_at(100, 1);
    t2_on_kill(100);
    // Unlink head, middle, and tail cleanly.
    t2_on_kill(0);
    t2_on_kill(9);
    t2_on_kill(17);
    assert(t2_pending_ic_cnt == 15 && t2_pending_ic_list.head == 1 && t2_pending_ic_list.tail == 16);
    u32 cur = t2_pending_ic_list.head, seen = 0, last_id = 0;
    while (cur != T2_IDX_NONE) {
        T2LoopDesc *ld = t2_t1_map_find(cur);
        assert(ld && ld->has_pending_ic && ld->t1_idx > last_id);
        last_id = ld->t1_idx;
        cur = ld->pic_next;
        seen++;
    }
    assert(seen == 15);
    check_counts();
    t2_on_flush(true, -1, false, 6, 2);
    free(t2_buckets[0]);
    t2_buckets[0] = saved;
}

int main(void) {
    t2_is_enabled = true;
    mach_timebase_info(&t2_tb);
    t2_t1_map = calloc(T2_T1_HASH_SIZE, sizeof(T2T1Map));
    t2_buckets[0] = calloc(128, sizeof(T2LoopDesc));
    assert(t2_t1_map && t2_buckets[0]);

    register_at(99, 1000);
    t2_on_kill(99);
    assert(!t2_t1_map_find(99));
    // Sorted insertion moves the killed entry. Its former index must stay absent.
    for (u32 i = 0; i < 96; ++i) register_at(i, i * 5);
    assert(!t2_t1_map_find(99));
    for (u32 i = 0; i < 96; ++i) {
        T2LoopDesc *ld = t2_t1_map_find(i);
        assert(ld && ld->t1_idx == i);
        t2_claim_locked(ld);
        t2_finish_locked(ld, T2_RES_DEFER_IC);
        assert(ld->attempts == 0 && ld->ic_defer_cnt == 1);
        if (i % 2 == 0)
            t2_prio_add_locked(ld);
        check_counts();
    }
    assert(t2_pending_ic_cnt == 96 && t2_pending_prio_cnt == 48);
    // A mix of worker jobs, direct AOT hits, kills and repeated deferrals.
    for (u32 batch = 0; batch < 6; ++batch) {
        for (u32 i = 16 * batch; i < 16 * batch + 16; ++i) {
            if (i % 5 == 0) t2_on_kill(i);
            else if (i % 5 == 1) t2_mark_promoted(i);
            else t2_claim_locked(t2_t1_map_find(i));
            check_counts();
        }
        for (u32 i = 16 * batch; i < 16 * batch + 16; ++i) {
            T2LoopDesc *ld = t2_t1_map_find(i);
            if (!ld || ld->state != T2_COMPILING) continue;
            u64 started = ld->ic_wait_start_ms;
            t2_finish_locked(ld, i % 3);
            assert(started == ld->ic_wait_start_ms);
            check_counts();
        }
    }
    assert(t2_pending_ic_cnt && !t2_pending_prio_cnt);
    t2_on_flush(false, 1, true, 2, 1);
    check_counts();
    assert(!t2_pending_ic_cnt && !t2_pending_prio_cnt);
    t2_on_flush(true, -1, false, 3, 2);
    assert(!t2_t1_map_find(1));
    check_sample_batches();
    check_fifo_no_starvation();
    free(t2_t1_map);
    free(t2_buckets[0]);
    puts("PASS Tier-2 pending counters, invalidation, out-of-order registration, sample scheduling and AOT priority flags");
}
