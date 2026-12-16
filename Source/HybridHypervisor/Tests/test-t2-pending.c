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
        if (i % 2 == 0) {
            ld->prio_eager_pending = true;
            ++t2_pending_prio_cnt;
        }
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
    free(t2_t1_map);
    free(t2_buckets[0]);
    puts("PASS Tier-2 pending counters, invalidation and out-of-order registration");
}
