// Run via test-live-tier3-scope.sh in its private directory. Include tier2.c
// here so that the probe needs no public API for the poller or the job queue.
#include <spawn.h>
#include <string.h>

static void (*on_lift)(void);
static int compiler_gate = -1;

static int observe_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                         const posix_spawnattr_t *attr, char *const args[], char *const env[]) {
    if (!strcmp(args[1], "--raw")) {
        if (on_lift) on_lift();
    } else {
        compiler_gate = 0;
        for (int i = 1; args[i]; ++i)
            if (!strcmp(args[i], "--profitability-gate")) compiler_gate = 1;
    }
    return posix_spawn(pid, path, actions, attr, args, env);
}

#define posix_spawn observe_spawn
#include "../Sources/CEngine/tier2.c"
#undef posix_spawn

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); exit(1); \
} } while (0)

// Stand in for translation and patching only. Use real priority files, control
// polling, sweeps, publication, queueing and worker argument construction.
_Atomic int tr_live_max_tier = 3;
_Atomic int tr_live_tier_scope;
_Atomic int tr_live_t3_enable = 1;
bool tr_t3_is_deopt_blacklisted(u64 rip) { return false; }
u32 tr_invalidate_direct_hi_blocks(void) { return 0; }
bool tr_live_patch_anchor(u32 idx, u32 part, u32 slot, u64 epoch,
                          u32 word, u64 target, bool *dead) { return true; }
bool tr_aot_get_stats(AotStats *out) { return false; }
bool tr_aot_record_t3_live(const AotBlockView *view, bool as_t1, bool fp) { abort(); }
bool tr_t3_publish_live(u32 idx, u32 part, u32 slot, u64 epoch, u64 rip, u32 key,
                        u8 cpl, bool compat, u32 word, u64 frame, u16 off, u16 len,
                        const u8 *snap, const AotBlockView *view, bool patch,
                        u32 **code, u64 *va, bool *patched) { abort(); }

enum { LISTED = 100, CAP1, CAP2, OLD, NEWLY_LISTED };

static void priorities(bool updated) {
    AotPrioFileEntry entries[] = {
        {LISTED, AOT_PRIO_TIER_LIVE_T3},
        {CAP1, AOT_PRIO_TIER_CAP_T1},
        {CAP2, AOT_PRIO_TIER_CAP_T2},
        {NEWLY_LISTED, updated ? AOT_PRIO_TIER_LIVE_T3 : AOT_PRIO_TIER_CAP_T2},
        {OLD, AOT_PRIO_TIER_CAP_T1},
    };
    AotPrioFileHeader header = {AOT_PRIO_MAGIC_STR, AOT_PRIO_FORMAT_VERSION, updated ? 4 : 5};
    FILE *f = fopen("pages.tmp", "wb");
    CHECK(f && fwrite(&header, sizeof header, 1, f) == 1);
    CHECK(fwrite(entries, sizeof *entries, header.count, f) == header.count);
    CHECK(!fclose(f) && !rename("pages.tmp", "pages"));
}

static void control(unsigned seq, const char *body) {
    static u64 tick;
    FILE *f = fopen("ctl.tmp", "w");
    CHECK(f && fprintf(f, "seq=%u\n%s\n", seq, body) > 0);
    CHECK(!fclose(f) && !rename("ctl.tmp", t2_live_ctl_path));
    t2_live_ctl_poll(++tick, false);
}

static bool eligible(u64 hash) {
    T2TierAnchor a = {.has_page_snap = true, .page_hash = hash, .head_rip = hash << 12};
    pthread_mutex_lock(&t2_anchor_lock);
    bool result = t3_anchor_is_eligible_locked(&a);
    pthread_mutex_unlock(&t2_anchor_lock);
    return result;
}

static T2TierAnchor *publish(u64 hash) {
    static const u8 page[4096];
    u32 idx = t2_anchor_cnt;
    t2_anchor_on_t2_published(idx, 0, 0, 1, 0, NULL, 0, NULL, 0x2000,
                              hash, 0, hash << 12, hash << 12, 0, 3, false, false,
                              2, 0, 0, 32, NULL, page);
    CHECK(t2_anchor_cnt == idx + 1);
    return t2_anchors[idx];
}

static void run_next(u64 hash, int expected_gate) {
    CHECK(t3_q_count > 0);
    T3Job job = t3_q_ring[t3_q_head++];
    --t3_q_count;
    CHECK(job.page_hash == hash);
    compiler_gate = -1;
    t3_process_job(&job);
    printf("page=%llu force_t3=%d --profitability-gate=%d\n",
           (unsigned long long)hash, job.force_t3, compiler_gate);
    CHECK(compiler_gate == expected_gate && job.force_t3 == !expected_gate);
}

#define PRIORITY "max_tier=3\ntier_scope=priority\nt3_enable=1"
#define ALL "max_tier=3\ntier_scope=all\nt3_enable=1\nforce_t3=1"

static void return_to_priority(void) {
    // Both loops were capped during All. On this sweep one loses its cap
    // and is unlisted, the other becomes listed and must get an ordinary job.
    on_lift = NULL;
    priorities(true);
    control(3, PRIORITY "\nprio_reload=pages");
}

static void check_priority(bool first, bool second, T2TierAnchor *old, T2TierAnchor *newly_listed) {
    bool third = eligible(3);
    printf("seq=1,2,3 fresh unlisted eligibility=%d -> %d -> %d; "
           "global_force=%d old_force=%d old_queued=%d listed_queued=%d\n",
           first, second, third, t3_force_live, old->t3_force, old->t3_queued, newly_listed->t3_queued);
    CHECK(t2_live_ctl_last_seq == 3 && !tr_live_tier_scope);
    CHECK(first == 0 && second == 1 && third == 0);
    CHECK(aot_priority_lookup(OLD) == AOT_PRIO_TIER_NONE);
    CHECK(!t3_force_live && !old->t3_force && !old->t3_queued);
    CHECK(!newly_listed->t3_force && newly_listed->t3_queued);
    CHECK(eligible(LISTED) && !eligible(CAP1) && !eligible(CAP2));
}

int main(void) {
    setbuf(stdout, NULL);
    strcpy(t2_live_ctl_path, "ctl");
    t3_thread_started = true; // Keep the FIFO deterministic and drain it explicitly.
    priorities(false);
    control(1, PRIORITY "\nprio_reload=pages");
    bool first = eligible(1);
    CHECK(!first && eligible(LISTED) && !eligible(CAP1) && !eligible(CAP2));
    T2TierAnchor *old = publish(OLD);
    T2TierAnchor *newly_listed = publish(NEWLY_LISTED);
    T2TierAnchor *compiled = publish(50);
    compiled->t3_code_va = 0x3000;
    CHECK(!publish(1)->t3_queued && !t3_q_count);

    control(2, ALL);
    bool second = eligible(2);
    CHECK(second && tr_live_tier_scope && t3_force_live && old->t3_force);
    CHECK(!eligible(CAP1) && !eligible(CAP2) && t3_q_count == 1);
    CHECK(publish(2)->t3_queued && t3_q_count == 2);
    control(1, PRIORITY);
    control(2, PRIORITY);
    CHECK(tr_live_tier_scope && t3_force_live && old->t3_force);

    // Trigger the transition inside the lift of job 1. Both the running and
    // already queued jobs retain their force copy. Only new selections change.
    on_lift = return_to_priority;
    run_next(1, 0);
    check_priority(first, second, old, newly_listed);
    CHECK(!on_lift && compiled->active_tier == 3 && compiled->t3_code_va == 0x3000);
    CHECK(!publish(3)->t3_queued && publish(LISTED)->t3_queued);
    run_next(2, 0);
    run_next(NEWLY_LISTED, 1);
    run_next(LISTED, 1);
    CHECK(!t3_q_count);

    control(2, ALL);
    control(3, ALL);
    CHECK(t2_live_ctl_last_seq == 3 && !tr_live_tier_scope && !t3_force_live);
    control(4, "prio_reload=pages");
    CHECK(!tr_live_tier_scope && !t3_force_live && !eligible(4) && !t3_q_count);
    control(5, "t3_enable=0");
    CHECK(!eligible(LISTED) && !publish(LISTED)->t3_queued);
    control(6, "max_tier=1\nt3_enable=1");
    CHECK(!eligible(LISTED) && !t3_q_count);
    control(7, "max_tier=2");
    CHECK(!eligible(LISTED) && !t3_q_count);
    control(8, ALL);
    priorities(false);
    t2_live_ctl_poll(100, false); // Implicit file reload without a control update.
    CHECK(aot_priority_lookup(OLD) == AOT_PRIO_TIER_CAP_T1);
    CHECK(tr_live_tier_scope && t3_force_live && eligible(8));
    priorities(true);
    control(9, "prio_reload=pages");
    CHECK(aot_priority_lookup(OLD) == AOT_PRIO_TIER_NONE);
    CHECK(tr_live_tier_scope && t3_force_live && eligible(9));
    CHECK(!eligible(CAP1) && !eligible(CAP2));
    control(10, PRIORITY);
    CHECK(!tr_live_tier_scope && !t3_force_live && !old->t3_force && !eligible(10));
    puts("PASS Priority/All/Priority, caps, disable, reload, sequence, retained code and job boundary");
    return 0;
}
