// Tier-2 Hot-Loop Background Asynchronous Recompiler (Round 2).
// Discovers Top-1% hot inner loops via lockless EL1 IRQ PC sampling (EngineCtx.t2_sample_ring),
// asynchronously optimizes them on a low-priority QOS_CLASS_UTILITY pthread without blocking vCPUs,
// and atomically hot-swaps the loop header's single WORD_NOP to a 32-bit B into CC_T2 (mid-loop OSR).
//
// Round 2 architecture (100% exact #PF / IRQ / SMC / trap architectural semantics):
//   1. Memop-safe full dirty YMM8..15 cross-iteration residency in {v24,v25,v29,v31} backed by
//      per-T2-block T2TrapMeta (OFF_META_T2) and zero-hot-path-cost EL1 trap sync (t2_sync_on_trap).
//   2. Guarded stack-slot register promotion ([rsp+disp]/[rbp+disp] -> {x29/S5, x24/S4}) with
//      sound zero-flag alias guard (falling back directly to T1_body on overlap) and exact exit/trap writeback.
//   3. 4x unrolling for ultra-tight loops (<=10 insns), 2x unrolling up to 64 insns, loop admission up to 96 insns,
//      expanded AVX2/scalar Preheader LICM (tr_ad_page), and exact PcMap at every x86 instruction.
//   4. Publication verifies epoch, !hb->dead, and raw guest byte snapshot under t2_pub_lock (< 5 us).
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#include "tr_internal.h"

extern char **environ;
extern void sse_mmx_cache_reset(void);
extern bool tr_walk_is_legacy32(void);

#define T2_MAX_LOOPS_PER_BUCKET 65536U
#define T2_BUCKETS 5U // 0..3: p0 ring slots 0..3, 4: p1 private
#define T2_MAX_BODY_INSNS 640
#define T2_MAX_UNROLL_INSNS 640
#define T2_MAX_INLINE_INSNS 64
#define T2_MAX_INLINE_INSNS_MAX 160
#define T2_MAX_INLINE_CALLS 4
#define T2_MAX_INLINE_CALLS_MAX 6
#define T2_MAX_CODE_WORDS 12288
#define T2_MAX_PCMAP 1536
#define T2_MAX_PEND 384
#define T2_MAX_FWD 768
#define T2_MAX_BAIL 24
#define T2_MAX_INNER_LOOPS 4
#define T2_MAX_INNER_LEN 80
#define T2_WINDOW_MS 2000ULL
#define T2_FAST_WINDOW_MS 200ULL
#define T2_OLD_WINDOW_MS 400ULL
#define T2_POLL_US 4000U
#define T2_OLD_POLL_US 15000U

enum { T2_IDLE = 0, T2_COMPILING = 1, T2_PROMOTED = 2, T2_REJECTED = 3, T2_DEAD = 4 };
enum { T2_RES_REJECT = 0, T2_RES_PROMOTED = 1, T2_RES_DEFER_IC = 2 };
enum {
    T2_K_NORMAL = 0,
    T2_K_COLD_EXIT = 1,
    T2_K_INLINE_CALL = 2,
    T2_K_INLINE_RET = 3,
    T2_K_IC_CALL_INLINE = 4,
    T2_K_IC_CALL_DIRECT = 5,
    T2_K_IC_JMPI = 6,
    T2_K_CALLI_L1 = 7,
    T2_K_CALL_DIRECT = 8,
};

typedef struct {
    u32 t1_idx;
    u32 part;
    u32 p0_slot;
    u32 entry_word;
    u32 arm_words;
    u32 patch_word;
    u32 key;
    u64 entry_rip;
    u64 head_rip;
    u64 page0_hash;
    T2RegionPages rp;
    u64 epoch;
    u8 cpl;
    u8 prio_tier;
    bool prio_eager_pending;
    bool has_backedge;
    bool compat;
    bool legacy32;
    bool fp_trap;
    bool x87_resident;
    u8 state;
    u8 attempts;
    u8 ic_defer_cnt;
    bool has_pending_ic;
    u32 hits;
    u64 win_start_ms;
    u64 first_hit_ms;
    u64 ic_wait_start_ms;
} T2LoopDesc;

#define T2_MAX_FOLD_IV 4
#define T2_MAX_PRE_GUARDS 12
#define T2_MAX_ITER_GUARDS 8
#define T2_MAX_LICM_VEC 2
#define T2_MAX_LICM_PTR 4

typedef struct {
    u8 cnt;
    u8 reg[T2_MAX_FOLD_IV];
    u8 sz[T2_MAX_FOLD_IV];
    i32 delta[T2_MAX_FOLD_IV];
} T2IvFixup;

typedef struct {
    u32 *site;
    u64 target;
    u32 kind;
    int form;
    u8 dirty_cnt;
    u8 dirty_vreg[T2_MAX_YMM_SLOTS];
    u8 dirty_xreg[T2_MAX_YMM_SLOTS];
    u8 x87_rel_top;
    u8 x87_occ;
    T2IvFixup iv_fix;
} T2Pend;

static void t2_add_pend_full(T2Pend *pend, int *pend_cnt, u32 *site, u64 target, int form, bool has_t2_dirty,
                             bool force_direct, u8 x87_rel_top, u8 x87_occ, const T2IvFixup *iv_fix) {
    if (*pend_cnt >= T2_MAX_PEND)
        return;
    T2Pend *p = &pend[(*pend_cnt)++];
    p->site = site;
    p->target = target;
    p->form = form;
    p->dirty_cnt = (u8)ext_ymm_cache_snapshot_dirty(p->dirty_vreg, p->dirty_xreg);
    if (iv_fix && iv_fix->cnt > 0)
        p->iv_fix = *iv_fix;
    else
        p->iv_fix.cnt = 0;
    p->kind = (force_direct || p->dirty_cnt || has_t2_dirty || p->iv_fix.cnt > 0 || form == 1) ? SVC_DIRECT : SVC_JCC;
    p->x87_rel_top = x87_rel_top;
    p->x87_occ = x87_occ;
}

static inline void t2_add_pend_ex(T2Pend *pend, int *pend_cnt, u32 *site, u64 target, int form, bool has_t2_dirty,
                                  bool force_direct, u8 x87_rel_top, u8 x87_occ) {
    t2_add_pend_full(pend, pend_cnt, site, target, form, has_t2_dirty, force_direct, x87_rel_top, x87_occ, NULL);
}

static inline void t2_add_pend_iv(T2Pend *pend, int *pend_cnt, u32 *site, u64 target, int form, bool has_t2_dirty,
                                  bool force_direct, const T2IvFixup *iv_fix, const T2X87Plan *x87p) {
    t2_add_pend_full(pend, pend_cnt, site, target, form, has_t2_dirty, force_direct,
                     (x87p && x87p->active) ? x87p->cur_rel_top : 0,
                     (x87p && x87p->active) ? x87p->cur_occ : 0,
                     iv_fix);
}

static inline void t2_add_call_pend(T2Pend *pend, int *pend_cnt, u32 *site, u64 target) {
    if (*pend_cnt >= T2_MAX_PEND)
        return;
    T2Pend *p = &pend[(*pend_cnt)++];
    p->site = site;
    p->target = target;
    p->form = 1;
    p->dirty_cnt = 0;
    p->kind = SVC_CALL;
    p->x87_rel_top = 0;
    p->x87_occ = 0;
    p->iv_fix.cnt = 0;
}

static inline void t2_add_pend(T2Pend *pend, int *pend_cnt, u32 *site, u64 target, int form, bool has_t2_dirty,
                               const T2X87Plan *x87p) {
    t2_add_pend_iv(pend, pend_cnt, site, target, form, has_t2_dirty, false, NULL, x87p);
}

static void t2_emit_iv_fixup(const T2IvFixup *fx) {
    if (!fx || fx->cnt == 0)
        return;
    for (u8 m = 0; m < fx->cnt; m++) {
        u8 r = fx->reg[m];
        int sf = (fx->sz[m] == 8) ? 1 : 0;
        i64 dlt = (i64)fx->delta[m];
        if (dlt == 0)
            continue;
        bool neg = dlt < 0;
        u64 mag = (u64)(neg ? -dlt : dlt);
        if (mag < 4096ULL) {
            add_imm(sf, neg ? 1 : 0, 0, r, r, (u32)mag);
        } else {
            movimm(S0, mag);
            add_reg(sf, neg ? 1 : 0, 0, r, r, S0, 0);
        }
    }
}

typedef struct {
    u32 *site;
    int target_idx;
    int form;
} T2Fwd;

static pthread_mutex_t t2_meta_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t t2_wake_cond = PTHREAD_COND_INITIALIZER;
static pthread_cond_t t2_exit_cond = PTHREAD_COND_INITIALIZER;
static bool t2_worker_sleeping;
static bool t2_worker_exited;
static u32 t2_wake_gen;
static u32 t2_pending_ic_cnt;
static u32 t2_pending_prio_cnt;
static T2LoopDesc *t2_buckets[T2_BUCKETS];
static u32 t2_bucket_cnt[T2_BUCKETS];

// Hash table mapping t1_idx -> (bucket << 24) | pos + 1 for O(1) kill & eager promotion.
#define T2_T1_HASH_BITS 19
#define T2_T1_HASH_SIZE (1U << T2_T1_HASH_BITS)
typedef struct {
    u32 t1_idx;
    u32 encoded; // 0 = empty, ~0u = deleted, else ((bucket << 24) | (pos + 1))
} T2T1Map;
static T2T1Map *t2_t1_map;

#define T2_KILL_HIST_SZ 64U
typedef struct {
    u32 key;
    u64 head_rip;
    u32 kills;
} T2KillHistEnt;
static T2KillHistEnt t2_kill_hist[T2_KILL_HIST_SZ];
static u32 t2_kill_hist_cursor;

static void t2_kill_hist_note_locked(u32 key, u64 head_rip) {
    if (!head_rip)
        return;
    for (u32 i = 0; i < T2_KILL_HIST_SZ; i++) {
        if (t2_kill_hist[i].kills > 0 && t2_kill_hist[i].key == key && t2_kill_hist[i].head_rip == head_rip) {
            if (t2_kill_hist[i].kills < 1000U)
                t2_kill_hist[i].kills++;
            return;
        }
    }
    u32 idx = t2_kill_hist_cursor++ % T2_KILL_HIST_SZ;
    t2_kill_hist[idx] = (T2KillHistEnt){ key, head_rip, 1U };
}

static u32 t2_kill_hist_count_locked(u32 key, u64 head_rip) {
    for (u32 i = 0; i < T2_KILL_HIST_SZ; i++) {
        if (t2_kill_hist[i].kills > 0 && t2_kill_hist[i].key == key && t2_kill_hist[i].head_rip == head_rip)
            return t2_kill_hist[i].kills;
    }
    return 0U;
}

bool t2_kill_hist_cooled(u32 key, u64 head_rip) {
    if (!t2_t1_map)
        return false;
    pthread_mutex_lock(&t2_meta_lock);
    u32 k = t2_kill_hist_count_locked(key, head_rip);
    pthread_mutex_unlock(&t2_meta_lock);
    return k >= 3U;
}

static TrConfig t2_cfg;
static EngineCtx *t2_ctx;
static u32 *t2_cc_base;
static bool t2_is_enabled;
static bool t2_is_eager;
static bool t2_log_enabled;
static bool t2_no_mem_ymm;
static bool t2_no_stk_promo;
static bool t2_no_unroll4;
static bool t2_max96;
static bool t2_old_promo;
static bool t2_no_wide_pool;
static bool t2_no_acyclic;
static bool t2_no_inline;
static bool t2_no_cold_exit;
static bool t2_no_pair64;
static bool t2_no_borrow64;
static bool t2_no_x87_res;
static bool t2_no_multipage;
static bool t2_no_ic;
static bool t2_no_aot_direct;
static bool t2_thresh_overridden;
static bool t2_no_iv_fold;
static bool t2_no_ldp;
static bool t2_no_licm;
static bool t2_no_sched;
static u32 t2_hit_thresh = 3;
static u64 t2_fast_win_ms = T2_FAST_WINDOW_MS;
static u64 t2_steady_win_ms = T2_WINDOW_MS;
static pthread_t t2_thread;
static bool t2_thread_started;
static volatile bool t2_thread_stop;
static mach_timebase_info_data_t t2_tb;
static u32 t2_sample_tail[MAX_VCPUS];

// Diagnostics (relaxed counters).
static u64 t2_stat_registered;
static u64 t2_stat_samples;
static u64 t2_stat_compiled;
static u64 t2_stat_promoted;
static u64 t2_stat_unrolled;
static u64 t2_stat_unrolled4;
static u64 t2_stat_ro_ymm_loops;
static u64 t2_stat_res_ymm_loops;
static u64 t2_stat_wide_ymm_loops;
static u64 t2_stat_large_loops;
static u64 t2_stat_stk_promo_loops;
static u64 t2_stat_licm_ad_loops;
static u64 t2_stat_acyclic;
static u64 t2_stat_inlined_calls;
static u64 t2_stat_cold_exits;
static u64 t2_stat_pair64_fused;
static u64 t2_stat_x87_loops;
static u64 t2_stat_x87_res_loops;
static u64 t2_stat_multipage;
static u64 t2_stat_ic_inline;
static u64 t2_stat_ic_direct;
static u64 t2_stat_aot_direct;
static u64 t2_stat_iv_folded_loops;
static u64 t2_stat_ldp_stp_paired;
static u64 t2_stat_licm_const_loops;
static u64 t2_stat_licm_ptr_loops;
static u64 t2_stat_sched_hoisted;

static inline u64 t2_now_ms(void) {
    u64 t = mach_absolute_time();
    return (u64)((__uint128_t)t * t2_tb.numer / ((u64)t2_tb.denom * 1000000ULL));
}

static inline u8 *t2_ram_at(u64 gpa) {
    return t2_cfg.ram + (t2_cfg.ram_below_4g && gpa >= (1ULL << 32) ? gpa - (1ULL << 32) + t2_cfg.ram_below_4g : gpa);
}

static inline u32 t2_bucket_of(u32 part, u32 p0_slot) {
    return part ? 4U : (p0_slot & 3U);
}

static inline u32 t2_t1_hash(u32 t1_idx) {
    return (u32)((t1_idx * 2654435761U) >> (32 - T2_T1_HASH_BITS));
}

static void t2_t1_map_insert(u32 t1_idx, u32 bucket, u32 pos) {
    u32 enc = (bucket << 24) | (pos + 1U);
    u32 first_tomb = ~0U;
    for (u32 h = t2_t1_hash(t1_idx), n = 0; n < T2_T1_HASH_SIZE; n++, h = (h + 1U) & (T2_T1_HASH_SIZE - 1U)) {
        u32 cur = t2_t1_map[h].encoded;
        if (cur == 0) {
            u32 dst = (first_tomb != ~0U) ? first_tomb : h;
            t2_t1_map[dst].t1_idx = t1_idx;
            t2_t1_map[dst].encoded = enc;
            return;
        }
        if (cur == ~0U) {
            if (first_tomb == ~0U)
                first_tomb = h;
            continue;
        }
        if (t2_t1_map[h].t1_idx == t1_idx) {
            t2_t1_map[h].encoded = enc;
            return;
        }
    }
    if (first_tomb != ~0U) {
        t2_t1_map[first_tomb].t1_idx = t1_idx;
        t2_t1_map[first_tomb].encoded = enc;
    }
}

static T2LoopDesc *t2_t1_map_find(u32 t1_idx) {
    if (!t2_t1_map)
        return NULL;
    for (u32 h = t2_t1_hash(t1_idx), n = 0; n < T2_T1_HASH_SIZE; n++, h = (h + 1U) & (T2_T1_HASH_SIZE - 1U)) {
        u32 enc = t2_t1_map[h].encoded;
        if (enc == 0)
            return NULL;
        if (enc != ~0U && t2_t1_map[h].t1_idx == t1_idx) {
            u32 b = enc >> 24;
            u32 pos = (enc & 0xFFFFFFU) - 1U;
            if (b < T2_BUCKETS && pos < t2_bucket_cnt[b])
                return &t2_buckets[b][pos];
            return NULL;
        }
    }
    return NULL;
}

static void t2_t1_map_remove(u32 t1_idx) {
    if (!t2_t1_map)
        return;
    for (u32 h = t2_t1_hash(t1_idx), n = 0; n < T2_T1_HASH_SIZE; n++, h = (h + 1U) & (T2_T1_HASH_SIZE - 1U)) {
        u32 enc = t2_t1_map[h].encoded;
        if (enc == 0)
            return;
        if (enc != ~0U && t2_t1_map[h].t1_idx == t1_idx) {
            t2_t1_map[h].encoded = ~0U;
            return;
        }
    }
}

static void t2_t1_map_rebuild(void) {
    if (!t2_t1_map)
        return;
    memset(t2_t1_map, 0, T2_T1_HASH_SIZE * sizeof(T2T1Map));
    for (u32 b = 0; b < T2_BUCKETS; b++) {
        T2LoopDesc *arr = t2_buckets[b];
        u32 cnt = t2_bucket_cnt[b];
        if (!arr)
            continue;
        for (u32 i = 0; i < cnt; i++) {
            if (arr[i].state != T2_DEAD)
                t2_t1_map_insert(arr[i].t1_idx, b, i);
        }
    }
}

static void t2_clear_bucket(u32 b) {
    if (b >= T2_BUCKETS || !t2_buckets[b])
        return;
    t2_bucket_cnt[b] = 0;
    t2_t1_map_rebuild();
}

bool t2_enabled(void) { return t2_is_enabled; }
bool t2_eager_mode(void) { return t2_is_enabled && t2_is_eager; }
int t2_max_body_insns(void) { return t2_max96 ? 96 : T2_MAX_BODY_INSNS; }
bool t2_acyclic_enabled(void) { return t2_is_enabled && !t2_no_acyclic; }
bool t2_inline_enabled(void) { return t2_is_enabled && !t2_no_inline; }
bool t2_cold_exit_enabled(void) { return t2_is_enabled && !t2_no_cold_exit; }
bool t2_x87_res_enabled(void) { return t2_is_enabled && !t2_no_x87_res; }
bool t2_multipage_enabled(void) { return t2_is_enabled && !t2_no_multipage; }
bool t2_ic_enabled(void) { return t2_is_enabled && !t2_no_ic; }
bool t2_aot_direct_enabled(void) { return t2_is_enabled && !t2_no_aot_direct; }
static void t2_note_promo_ts(u64 now_ms);
void t2_note_aot_direct(bool is_multipage) {
    __atomic_add_fetch(&t2_stat_aot_direct, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&t2_stat_promoted, 1, __ATOMIC_RELAXED);
    t2_note_promo_ts(t2_now_ms());
    if (is_multipage)
        __atomic_add_fetch(&t2_stat_multipage, 1, __ATOMIC_RELAXED);
}
void t2_mark_promoted(u32 t1_idx) {
    if (!t2_is_enabled || !t2_t1_map)
        return;
    pthread_mutex_lock(&t2_meta_lock);
    T2LoopDesc *ld = t2_t1_map_find(t1_idx);
    if (ld && ld->state != T2_DEAD) {
        if (ld->has_pending_ic) {
            ld->has_pending_ic = false;
            u32 prev = __atomic_load_n(&t2_pending_ic_cnt, __ATOMIC_RELAXED);
            if (prev > 0)
                __atomic_store_n(&t2_pending_ic_cnt, prev - 1U, __ATOMIC_RELEASE);
        }
        if (ld->prio_eager_pending) {
            ld->prio_eager_pending = false;
            u32 prev = __atomic_load_n(&t2_pending_prio_cnt, __ATOMIC_RELAXED);
            if (prev > 0)
                __atomic_store_n(&t2_pending_prio_cnt, prev - 1U, __ATOMIC_RELEASE);
        }
        ld->state = T2_PROMOTED;
    }
    pthread_mutex_unlock(&t2_meta_lock);
}
static inline bool t2_pair64_enabled(void) { return t2_is_enabled && !t2_no_pair64; }
static inline bool t2_addr32_bad(const Insn *in) { return in->addr32 && !tr_compat; }
u32 t2_ablation_bits(void) {
    u32 b = 0;
    if (t2_no_mem_ymm) b |= AOT_MODE_T2_NO_MEM_YMM;
    if (t2_no_stk_promo) b |= AOT_MODE_T2_NO_STK_PROMO;
    if (t2_no_unroll4) b |= AOT_MODE_T2_NO_UNROLL4;
    if (t2_max96) b |= AOT_MODE_T2_MAX96;
    if (t2_no_wide_pool) b |= AOT_MODE_T2_NO_WIDE_POOL;
    return b;
}
u16 t2_ablation_flags(void) {
    u16 f = 0;
    if (t2_no_acyclic) f |= AOT_FLAG_T2_NO_ACYCLIC;
    if (t2_no_inline) f |= AOT_FLAG_T2_NO_INLINE;
    if (t2_no_cold_exit) f |= AOT_FLAG_T2_NO_COLD_EXIT;
    if (t2_no_pair64) f |= AOT_FLAG_T2_NO_PAIR64;
    if (t2_no_x87_res) f |= AOT_FLAG_T2_NO_X87_RES;
    if (t2_no_multipage) f |= AOT_FLAG_T2_NO_MULTIPAGE;
    if (t2_no_ic) f |= AOT_FLAG_T2_NO_IC;
    return f;
}

// ---- Tier-2 instruction classification & safety checks ----
static inline bool t2_op_hard_forbidden(const Insn *in) {
    return tr_t2_op_hard_forbidden(in);
}

static inline bool t2_is_call_or_ret_op(u8 op) {
    return op == OP_CALL || op == OP_CALLI || op == OP_JMPI || op == OP_RET;
}

static bool t2_insn_preserves_ad(const Insn *in) {
    if (!tr_ad_page_safe_op(in->op))
        return false;
    if (in->op == OP_ALU && (in->sub == ALU_ADC || in->sub == ALU_SBB) && in->sz < 4)
        return false; // narrow ADC/SBB alu_flags clobbers AD
    if (in->op == OP_LEA && !in->riprel)
        return false;
    if (in->op == OP_LEA && in->riprel) {
        if (in->seg || in->addr32 || in->addr16 || tr_compat)
            return false;
        return true;
    }
    if (!in->memop)
        return true;
    if (in->seg || in->addr32 || in->addr16 || in->vsib)
        return false;
    bool simple_ldst = (in->op == OP_MOV) || (in->op == OP_MOVZX) || (in->op == OP_MOVSX) ||
                       (in->op == OP_ALU && in->to_reg) || (in->op == OP_SSE) || (in->op == OP_EXT);
    if (!simple_ldst)
        return false;
    if (in->op == OP_EXT) {
        for (u8 i = 0; i < in->ext.op_cnt; i++) {
            if (in->ext.op_type[i] == EXT_OP_MEM && in->ext.op_bytes[i] == 32) {
                if (in->riprel) {
                    if (tr_compat || i == 0) // store (mem as op 0) uses ext_store256_pair
                        return false;
                    u64 target = in->next + (u64)in->disp;
                    u32 off = (u32)(target & 0xfffULL);
                    return off <= 0xfe0u && (off & 15u) == 0;
                }
                if (in->no_base || !in->no_index || tr_compat)
                    return false;
                // Matches ext_load256_pair / ext_store256_pair fast paths that never call addr_reg().
                if (in->disp >= -1024 && in->disp <= 1008 && (in->disp & 15) == 0)
                    return true;
                if (in->disp >= 0 && !(in->disp & 15) && ((in->disp + 16) >> 4) < 4096)
                    return true;
                return in->disp >= -256 && in->disp + 16 < 256;
            }
        }
    }
    if (in->riprel) {
        if (tr_compat)
            return false;
        u64 target = in->next + (u64)in->disp;
        u32 off = (u32)(target & 0xfffULL);
        int access = in->op == OP_SSE ? 16 : (in->sz ? in->sz : 8);
        if (in->op == OP_EXT) {
            access = 16;
            for (u8 i = 0; i < in->ext.op_cnt; i++) {
                if (in->ext.op_type[i] == EXT_OP_MEM && in->ext.op_bytes[i]) {
                    access = in->ext.op_bytes[i];
                    break;
                }
            }
            if (access == 32)
                return off <= 0xfe0u && (off & 15u) == 0;
        }
        return (off & (u32)(access - 1)) == 0 || off < 256;
    }
    // addr_prepare() never clobbers AD for [base + disp] (no index, no seg, !addr32, !riprel).
    return !in->no_base && in->no_index && in->disp >= -256 && in->disp <= 4095;
}

// ---- Round 2 Guarded Stack-Slot Register Promotion helpers ----
static inline int t2_gpr_phys(int r, bool high) { return high ? r - 4 : r; }

static u16 t2_insn_written_gprs(const Insn *in) {
    switch (in->op) {
        case OP_NOP: case OP_FENCE: case OP_PREFETCH: case OP_CLFLUSH:
        case OP_JCC: case OP_JMP: case OP_CLC: case OP_STC: case OP_CMC:
        case OP_CLD: case OP_STD: case OP_LDMXCSR: case OP_STMXCSR:
            return 0;
        case OP_MOV:
            if (in->to_reg)
                return (u16)(1u << t2_gpr_phys(in->reg, in->high_reg));
            if (in->rm_reg)
                return (u16)(1u << t2_gpr_phys(in->rm, in->high_rm));
            return 0;
        case OP_ALU:
            if (in->sub == ALU_CMP || in->sub == ALU_TEST)
                return 0;
            if (in->to_reg)
                return (u16)(1u << t2_gpr_phys(in->reg, in->high_reg));
            if (in->rm_reg)
                return (u16)(1u << t2_gpr_phys(in->rm, in->high_rm));
            return 0;
        case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_SHIFT: case OP_SHD:
        case OP_BSWAP: case OP_SETCC:
            return in->rm_reg ? (u16)(1u << t2_gpr_phys(in->rm, in->high_rm)) : 0;
        case OP_BT:
            return (in->sub != 0 && in->rm_reg) ? (u16)(1u << in->rm) : 0;
        case OP_LEA: case OP_MOVZX: case OP_MOVSX: case OP_CMOV: case OP_IMUL:
        case OP_BSF: case OP_BSR: case OP_TZCNT: case OP_LZCNT: case OP_POPCNT: case OP_CRC32:
            return (u16)(1u << in->reg);
        case OP_MOVBE:
            return in->to_reg ? (u16)(1u << in->reg) : 0;
        case OP_XCHG: {
            u16 m = (u16)(1u << t2_gpr_phys(in->reg, in->high_reg));
            if (in->rm_reg) m |= (u16)(1u << t2_gpr_phys(in->rm, in->high_rm));
            return m;
        }
        case OP_MUL: case OP_DIV:
            return (u16)((1u << 0) | (1u << 2)); // RAX, RDX
        case OP_CBW:
            return (u16)(1u << 0);
        case OP_CWD:
            return (u16)(1u << 2);
        case OP_JRCXZ:
            return in->sub >= 2 ? (u16)(1u << 1) : 0;
        case OP_EXT:
            return ext_insn_written_gprs(in);
        case OP_SSE: {
            u16 m = (u16)(1u << in->reg);
            if (in->rm_reg) m |= (u16)(1u << in->rm);
            m |= (u16)(1u << 1); // conservative for PCMPISTRI (RCX)
            return m;
        }
        case OP_X87: {
            bool weax = false;
            if (tr_x87_insn_info(in, NULL, NULL, NULL, NULL, &weax))
                return weax ? (u16)(1u << 0) : 0;
            return 0xFFFFu;
        }
        default:
            return 0xFFFFu;
    }
}

// Conservative bitmask of ALL guest GPRs (0..15) read or written (explicitly or implicitly) by `in`.
// Used by 64-bit Tier-2 cold R8..R15 guest GPR borrowing so borrowed registers are provably dead across the loop.
static u16 t2_insn_used_gprs(const Insn *in) {
    u16 u = 0;
    if (in->memop || in->op == OP_LEA || in->op == OP_PREFETCH || in->op == OP_CLFLUSH) {
        if (!in->riprel && !in->no_base && in->base < 16)
            u |= (u16)(1u << in->base);
        if (!in->riprel && !in->no_index && !in->vsib && in->index < 16)
            u |= (u16)(1u << in->index);
        if (in->addr16)
            u |= 0x00FFu;
    }
    switch (in->op) {
        case OP_NOP: case OP_FENCE: case OP_PREFETCH: case OP_CLFLUSH:
        case OP_JCC: case OP_JMP: case OP_CLC: case OP_STC: case OP_CMC:
        case OP_CLD: case OP_STD: case OP_LDMXCSR: case OP_STMXCSR:
            return u;
        case OP_JRCXZ:
            return (u16)(u | (1u << 1));
        case OP_MOV: case OP_ALU: case OP_XCHG: case OP_XADD: case OP_CMPXCHG:
        case OP_IMUL: case OP_BT: case OP_SHD: case OP_MOVZX: case OP_MOVSX:
        case OP_CMOV: case OP_BSF: case OP_BSR: case OP_TZCNT: case OP_LZCNT:
        case OP_POPCNT: case OP_CRC32: case OP_MOVBE: case OP_LEA:
            if (in->rm_reg)
                u |= (u16)(1u << t2_gpr_phys(in->rm, in->high_rm));
            if (!in->has_imm || in->op == OP_IMUL || in->op == OP_SHD || in->op == OP_MOVZX ||
                in->op == OP_MOVSX || in->op == OP_CMOV || in->op == OP_BSF || in->op == OP_BSR ||
                in->op == OP_TZCNT || in->op == OP_LZCNT || in->op == OP_POPCNT || in->op == OP_CRC32 ||
                in->op == OP_MOVBE || in->op == OP_LEA || (in->op == OP_MOV && in->to_reg))
                u |= (u16)(1u << t2_gpr_phys(in->reg, in->high_reg));
            if (in->op == OP_CMPXCHG)
                u |= (u16)(1u << 0);
            if (in->op == OP_SHD && in->by_cl)
                u |= (u16)(1u << 1);
            return u;
        case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_SHIFT:
        case OP_BSWAP: case OP_SETCC: case OP_MUL: case OP_DIV:
            if (in->rm_reg)
                u |= (u16)(1u << t2_gpr_phys(in->rm, in->high_rm));
            if (in->op == OP_SHIFT && in->by_cl)
                u |= (u16)(1u << 1);
            if (in->op == OP_MUL || in->op == OP_DIV)
                u |= (u16)((1u << 0) | (1u << 2));
            return u;
        case OP_CBW: case OP_LAHF: case OP_SAHF: case OP_AAD:
            return (u16)(u | (1u << 0));
        case OP_CWD:
            return (u16)(u | (1u << 0) | (1u << 2));
        case OP_XLAT:
            return (u16)(u | (1u << 0) | (1u << 3));
        case OP_STRING:
            return (u16)(u | (1u << 0) | (1u << 1) | (1u << 6) | (1u << 7));
        case OP_CMPXCHG8B:
            return (u16)(u | 0x000Fu);
        case OP_EXT:
            return (u16)(u | ext_insn_used_gprs(in));
        case OP_SSE: {
            u8 opc = in->opc, sub = in->sub;
            if (sub == 5) // PCMPISTRI
                return (u16)(u | (1u << 0) | (1u << 1) | (1u << 2));
            if (opc == 0xF7) // MASKMOVDQU
                return (u16)(u | (1u << 7));
            bool gpr_sse = (sub == 0 && (opc == 0x2A || opc == 0x2C || opc == 0x2D || opc == 0x50 ||
                                         opc == 0x6E || opc == 0x7E || opc == 0xC4 || opc == 0xC5 || opc == 0xD7)) ||
                           (sub == 4 && (opc == 0x14 || opc == 0x15 || opc == 0x16 || opc == 0x17 ||
                                         opc == 0x20 || opc == 0x22));
            if (gpr_sse) {
                if (in->reg < 16) u |= (u16)(1u << in->reg);
                if (in->rm_reg && in->rm < 16) u |= (u16)(1u << in->rm);
            }
            return u;
        }
        case OP_X87:
            return (u16)(u | (1u << 0)); // conservative for FNSTSW AX; never touches R8..R15
        case OP_CALLI:
        case OP_JMPI:
            if (in->rm_reg)
                u |= (u16)(1u << t2_gpr_phys(in->rm, in->high_rm));
            if (in->op == OP_CALLI)
                u |= (u16)(1u << 4);
            return u;
        default:
            return 0xFFFFu;
    }
}

static bool t2_insn_stores_mem(const Insn *in) {
    if (!in->memop)
        return false;
    switch (in->op) {
        case OP_PREFETCH: case OP_CLFLUSH: case OP_LEA:
            return false;
        case OP_MOV: case OP_MOVBE:
            return !in->to_reg;
        case OP_MOVZX: case OP_MOVSX: case OP_CMOV: case OP_IMUL: case OP_MUL: case OP_DIV:
        case OP_BSF: case OP_BSR: case OP_TZCNT: case OP_LZCNT: case OP_POPCNT: case OP_CRC32:
        case OP_LDMXCSR:
            return false;
        case OP_ALU:
            return !in->to_reg && in->sub != ALU_CMP && in->sub != ALU_TEST;
        case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_SHIFT: case OP_SHD:
        case OP_SETCC: case OP_STMXCSR:
            return !in->rm_reg;
        case OP_BT:
            return in->sub != 0 && !in->rm_reg;
        case OP_EXT:
            return in->ext.op_cnt >= 1 && in->ext.op_type[0] == EXT_OP_MEM;
        case OP_SSE:
            return !in->to_reg;
        case OP_X87: {
            bool st = true;
            if (tr_x87_insn_info(in, NULL, NULL, &st, NULL, NULL))
                return st;
            return true;
        }
        default:
            return true;
    }
}

static bool t2_insn_uses_s5(const Insn *in, int live) {
    if (in->op == OP_SHIFT || in->op == OP_SHD || in->op == OP_CMPXCHG || in->op == OP_CMPXCHG8B ||
        in->op == OP_STRING || in->op == OP_X87 || in->op == OP_FXSAVE || in->op == OP_FXRSTOR)
        return true;
    if ((in->op == OP_JCC || in->op == OP_CMOV || in->op == OP_SETCC) && (in->cc == 10 || in->cc == 11))
        return true; // emit_parity() clobbers S5
    if ((in->op == OP_ALU || in->op == OP_INCDEC || in->op == OP_NEG || in->op == OP_XADD || in->op == OP_AAD) &&
        live != 0 && in->sz < 4)
        return true; // narrow alu_flags() clobbers S5
    if (in->op == OP_SSE)
        return true; // conservative (covers PCMPISTRI)
    if (in->op == OP_EXT && !ext_insn_s5_free(in))
        return true;
    return false;
}

static bool t2_insn_uses_s4(const Insn *in, int live, bool is_promoted) {
    if (in->op == OP_SHIFT || in->op == OP_SHD || in->op == OP_MUL || in->op == OP_IMUL ||
        in->op == OP_DIV || in->op == OP_BT || in->op == OP_STRING || in->op == OP_CMPXCHG ||
        in->op == OP_CMPXCHG8B || in->op == OP_SSE || in->op == OP_X87 ||
        in->op == OP_FXSAVE || in->op == OP_FXRSTOR)
        return true;
    if (in->op == OP_ALU && (in->sub == ALU_ADC || in->sub == ALU_SBB))
        return true;
    if (in->op == OP_INCDEC && (live & F_C) && (!in->rm_reg || in->sz < 4) && !is_promoted)
        return true;
    if (in->op == OP_LEA && (in->disp < -4095 || in->disp > 4095))
        return true;
    if ((in->op == OP_JCC || in->op == OP_CMOV || in->op == OP_SETCC) && (in->cc == 10 || in->cc == 11))
        return true;
    if (in->op == OP_EXT && !ext_insn_s4_free(in))
        return true;
    if (in->memop && !is_promoted && in->op != OP_EXT) {
        int sz = in->sz ? in->sz : 8;
        bool imm_ok = !in->riprel && !in->no_base && in->no_index && !in->seg && !t2_addr32_bad(in) && !in->addr16 &&
                      ((in->disp >= 0 && !(in->disp & (sz - 1)) && (in->disp / sz) < 4096) ||
                       (in->disp >= -256 && in->disp < 256));
        if (!imm_ok)
            return true; // addr_reg() or ldst() may spill large disp via S4
    }
    return false;
}

static bool t2_stk_op_supported(const Insn *in, bool *out_reads, bool *out_writes) {
    *out_reads = false;
    *out_writes = false;
    if (!in->memop || in->rm_reg || in->riprel || in->no_base || !in->no_index ||
        in->seg || t2_addr32_bad(in) || in->addr16 || in->vsib || in->lock ||
        in->high_reg || in->high_rm)
        return false;
    if (in->disp < -1024 || in->disp > 1024)
        return false;
    switch (in->op) {
        case OP_MOV:
            if (in->sz != 4 && in->sz != 8)
                return false;
            *out_reads = in->to_reg;
            *out_writes = !in->to_reg;
            return true;
        case OP_ALU:
            if ((in->sz != 4 && in->sz != 8) || ((in->sub == ALU_ADC || in->sub == ALU_SBB) && in->sz < 4))
                return false;
            *out_reads = true;
            *out_writes = !in->to_reg && in->sub != ALU_CMP && in->sub != ALU_TEST;
            return true;
        case OP_INCDEC:
        case OP_NEG:
        case OP_NOT:
            if (in->sz != 4 && in->sz != 8)
                return false;
            *out_reads = true;
            *out_writes = true;
            return true;
        case OP_CMOV:
            if (in->sz != 4 && in->sz != 8)
                return false;
            *out_reads = true;
            return true;
        case OP_IMUL:
            if (in->sz != 4 && in->sz != 8)
                return false;
            *out_reads = true;
            return true;
        case OP_MOVSX:
            if (in->srcsz != 4 || in->sz != 8)
                return false;
            *out_reads = true;
            return true;
        default:
            return false;
    }
}

static int t2_mem_access_bytes(const Insn *in) {
    if (in->op == OP_EXT) {
        for (u8 i = 0; i < in->ext.op_cnt; i++)
            if (in->ext.op_type[i] == EXT_OP_MEM && in->ext.op_bytes[i])
                return in->ext.op_bytes[i];
        return 32;
    }
    if (in->op == OP_SSE)
        return 16;
    if (in->op == OP_X87) {
        int mb = 8;
        tr_x87_insn_info(in, NULL, NULL, NULL, &mb, NULL);
        return mb ? mb : 8;
    }
    if (in->op == OP_MOVZX || in->op == OP_MOVSX)
        return in->srcsz ? in->srcsz : 8;
    return in->sz ? in->sz : 8;
}

static bool t2_gpr_bounded_stride(const Insn *body, int bcnt, u8 r, i64 *out_max_abs) {
    i64 max_abs = 0;
    int ptr_sz = tr_compat ? 4 : 8;
    for (int i = 0; i < bcnt; i++) {
        const Insn *in = &body[i];
        if (!(t2_insn_written_gprs(in) & (1u << r)))
            continue;
        if (in->op == OP_ALU && in->rm_reg && in->rm == r && !in->to_reg && in->has_imm &&
            in->sz == ptr_sz && (in->sub == ALU_ADD || in->sub == ALU_SUB)) {
            i64 d = in->imm;
            if (d < -2048 || d > 2048)
                return false;
            max_abs += d < 0 ? -d : d;
        } else if (in->op == OP_INCDEC && in->rm_reg && in->rm == r && in->sz == ptr_sz) {
            max_abs += 1;
        } else if (in->op == OP_LEA && in->reg == r && in->sz == ptr_sz && !in->riprel &&
                   !in->no_base && in->no_index && in->base == r && !in->seg && !t2_addr32_bad(in) && !in->addr16) {
            i64 d = in->disp;
            if (d < -2048 || d > 2048)
                return false;
            max_abs += d < 0 ? -d : d;
        } else if (in->op == OP_JRCXZ && in->sub >= 2 && r == 1 && !t2_addr32_bad(in) && !in->addr16) {
            max_abs += 1;
        } else {
            return false;
        }
        if (max_abs > 2048)
            return false;
    }
    *out_max_abs = max_abs;
    return true;
}

// Emit 64-bit save/restore of a borrowed WOW64 architectural GPR (R8..R15) in EngineCtx.t2_saved_gpr[k].
// Single ARM64 unsigned-offset STR/LDR [CTX, #off]: zero scratch regs, zero flags modified, never faults.
static void t2_emit_borrow_gpr_save(int k, u8 phys) {
    u32 off = (u32)(offsetof(EngineCtx, t2_saved_gpr) + (size_t)k * 8U);
    E(0xF9000000u | ((off >> 3) << 10) | ((u32)CTX << 5) | (u32)phys);
}

static void t2_emit_borrow_gpr_restore(int k, u8 phys) {
    u32 off = (u32)(offsetof(EngineCtx, t2_saved_gpr) + (size_t)k * 8U);
    E(0xF9400000u | ((off >> 3) << 10) | ((u32)CTX << 5) | (u32)phys);
}

// Emit 32/64-bit load/store for promoted stack slot using only S0 (never clobbers S4, S5, AD, or NZCV).
static void t2_emit_stk_ldst(bool load, int sz, int rt, int base, i64 disp) {
    u32 s = sz == 8 ? 3u : 2u;
    u32 opc = load ? 1u : 0u;
    if (disp >= 0 && !(disp & (sz - 1)) && (disp >> s) < 4096) {
        E(s << 30 | 0x39000000u | opc << 22 | (u32)(disp >> s) << 10 | (u32)base << 5 | (u32)rt);
    } else if (disp >= -256 && disp < 256) {
        E(s << 30 | 0x38000000u | opc << 22 | ((u32)disp & 0x1ffu) << 12 | (u32)base << 5 | (u32)rt);
    } else {
        bool neg = disp < 0;
        u32 mag = (u32)(neg ? -disp : disp);
        add_imm(!tr_compat, neg ? 1 : 0, 0, S0, base, mag);
        E(s << 30 | 0x39000000u | opc << 22 | (u32)S0 << 5 | (u32)rt);
    }
}

typedef struct {
    i64 disp;
    u8 sz;
    u8 phys;
    bool writes;
    bool is_licm_borrow;
    int accesses;
} T2StkSlot;

typedef struct {
    u8 base;          // 0xFF = no base register
    u8 idx;           // 0xFF = no index register
    u8 scale;         // 0..3
    u8 ref_reg;       // reference GPR (e.g. stk_base or licm_base), or 0xFF to use ref_abs_page
    u64 abs_page;     // 4 KiB-aligned absolute address when base == 0xFF && idx == 0xFF
    u64 ref_abs_page; // 4 KiB-aligned reference page when ref_reg == 0xFF (RIP-rel LICM)
} T2GuardExpr;

typedef struct {
    int body_idx;
    u8 dst_v;
    u8 dst_bytes;
    u8 mem_bytes;
    u8 vr_lo;
    u8 vr_hi;
    u8 bcast_eb;
    bool is_sse;
    bool is_bcast;
    bool only_writer;
} T2LicmVec;

typedef struct {
    int body_idx;
    u8 base;
    i64 disp;
    bool riprel;
    u8 sz;
    u8 phys;
    u8 dst_gpr;
    bool is_mov;
    bool only_writer;
} T2LicmPtr;

typedef struct {
    u8 reg;
    u8 sz;
    int u_pos;
    i64 step;
    bool is_latch_cnt;
} T2FoldIv;

typedef struct {
    u8 base;       // GPR or LICM phys holding base pointer
    u8 idx;        // 0xFF if no index
    u8 scale;      // 0..3
    i64 min_off;
    i64 max_end;
} T2PageCheck;

// Zero-flag ±8 KiB alias guard: branches via CBZ S0 to bail stub if |(ea0) - ref| < 8192.
// Covers disp_store in [-1024,1024] + disp_slot in [-1024,1024] + stride*copies <= 2048 + 32B width = 4128 < 8192,
// and 4 KiB page-aligned absolute globals [abs_page + 0..4095] vs [ref - 1024..+1032] = 5150 < 8192.
static u32 *t2_emit_alias_guard(T2GuardExpr g) {
    int sf = !tr_compat;
    int ref = g.ref_reg;
    if (ref == 0xFF) {
        tr_emit_movimm_gva(S1, g.ref_abs_page, false);
        ref = S1;
    }
    if (g.base == 0xFF && g.idx == 0xFF) {
        if (g.scale)
            tr_emit_movimm_gva(S0, g.abs_page, false);
        else
            movimm(S0, g.abs_page);
        add_reg(sf, 1, 0, S0, S0, ref, 0);                 // sub x16/w16, abs_page, ref
    } else if (g.base == 0xFF) {
        add_reg(sf, 0, 0, S0, XZR, g.idx, g.scale);        // lsl x16/w16, idx, #scale
        add_reg(sf, 1, 0, S0, S0, ref, 0);                 // sub x16/w16, x16/w16, ref
    } else if (g.idx == 0xFF) {
        add_reg(sf, 1, 0, S0, g.base, ref, 0);             // sub x16/w16, rb, ref
    } else {
        add_reg(sf, 0, 0, S0, g.base, g.idx, g.scale);     // add x16/w16, rb, idx, lsl #scale
        add_reg(sf, 1, 0, S0, S0, ref, 0);                 // sub x16/w16, x16/w16, ref
    }
    add_imm_lsl12(sf, 0, 0, S0, S0, 2);                    // add x16/w16, x16/w16, #0x2000 (+8192)
    lsr_imm(sf, S0, S0, 14);                               // lsr x16/w16, x16/w16, #14 (0 iff diff in [-8192, +8192))
    u32 *site = tr_cc;
    cbz(0, sf, S0, 0);                                     // cbz x16/w16, bail_stub
    return site;
}

static int t2_match_stk_slot(const Insn *in, u8 stk_base, const T2StkSlot *slots, int cnt) {
    if (cnt <= 0 || !in->memop || in->rm_reg || in->riprel || in->no_base || !in->no_index ||
        in->seg || t2_addr32_bad(in) || in->addr16 || in->base != stk_base)
        return -1;
    bool rd = false, wr = false;
    if (!t2_stk_op_supported(in, &rd, &wr))
        return -1;
    int msz = (in->op == OP_MOVSX) ? in->srcsz : in->sz;
    for (int k = 0; k < cnt; k++) {
        if (slots[k].is_licm_borrow)
            continue;
        if (slots[k].disp == in->disp && slots[k].sz == (u8)msz)
            return k;
    }
    return -1;
}

static inline Insn t2_subst_stk(const Insn *in, u8 stk_base, const T2StkSlot *slots, int cnt, int *out_sk) {
    int sk = t2_match_stk_slot(in, stk_base, slots, cnt);
    if (out_sk)
        *out_sk = sk;
    if (sk < 0)
        return *in;
    Insn tmp = *in;
    tmp.rm_reg = true;
    tmp.memop = false;
    tmp.rm = slots[sk].phys;
    return tmp;
}

// NZCV-preserving runtime EA non-aliasing guard for arbitrary stores/loads alongside promoted stack slots.
static void t2_emit_stk_alias_chk(const Insn *in, u8 stk_base, i64 stk_min_disp, i64 stk_max_end,
                                  T2Pend *pend, int *pend_cnt, bool has_t2_dirty,
                                  const T2IvFixup *iv_fix, const T2X87Plan *x87p) {
    int sf = (!tr_compat && !in->addr32) ? 1 : 0;
    if (!in->no_base)
        mov_reg(sf, S0, in->base);
    else
        mov_reg(sf, S0, XZR);
    if (!in->no_index)
        add_reg(sf, 0, 0, S0, S0, in->index, in->scale);
    if (in->disp != 0) {
        if (in->disp > 0 && in->disp <= 4095) {
            add_imm(sf, 0, 0, S0, S0, (u32)in->disp);
        } else if (in->disp < 0 && -in->disp <= 4095) {
            add_imm(sf, 1, 0, S0, S0, (u32)(-in->disp));
        } else {
            movimm(S1, sf ? (u64)in->disp : (u64)(u32)in->disp);
            add_reg(sf, 0, 0, S0, S0, S1, 0);
        }
    }
    i64 lo_off = stk_min_disp - 32;
    if (lo_off >= 0)
        add_imm(sf, 0, 0, S1, stk_base, (u32)lo_off);
    else
        add_imm(sf, 1, 0, S1, stk_base, (u32)(-lo_off));
    add_reg(sf, 1, 0, S0, S0, S1, 0);
    i64 need = stk_max_end - stk_min_disp + 32;
    int shift = need <= 256 ? 8 : (need <= 512 ? 9 : 10);
    lsr_imm(sf, S0, S0, shift);
    t2_add_pend_iv(pend, pend_cnt, tr_cc, in->rip, 0, has_t2_dirty, true, iv_fix, x87p);
    cbz(0, sf, S0, 0);
}

// ---- Track T2-A Helpers: IV Folding, LDP/STP Pairing, LICM, and Safe Load Scheduling ----
static bool t2_classify_simd_ldst(const Insn *in, bool *out_load, u8 *out_vreg, u8 *out_bytes, bool *out_vex) {
    if (!in->memop || in->rm_reg || in->lock || in->vsib)
        return false;
    if (in->op == OP_EXT) {
        bool ld = false;
        u8 vr = 0, vb = 0;
        if (ext_insn_pure_vec_load_store(in, &ld, &vr, &vb) && (vb == 8 || vb == 16)) {
            *out_load = ld;
            *out_vreg = vr;
            *out_bytes = vb;
            *out_vex = true;
            return true;
        }
        return false;
    }
    if (in->op == OP_SSE && in->sub == 0) {
        u8 opc = in->opc, pfx = in->pfx;
        bool ld16 = (opc == 0x10 && (pfx == 0 || pfx == 0x66)) ||
                    (opc == 0x28 && (pfx == 0 || pfx == 0x66)) ||
                    (opc == 0x6F && (pfx == 0x66 || pfx == 0xF3));
        bool st16 = (opc == 0x11 && (pfx == 0 || pfx == 0x66)) ||
                    (opc == 0x29 && (pfx == 0 || pfx == 0x66)) ||
                    (opc == 0x7F && (pfx == 0x66 || pfx == 0xF3));
        bool ld8 = (opc == 0x10 && pfx == 0xF2) || (opc == 0x7E && pfx == 0xF3);
        bool st8 = (opc == 0x11 && pfx == 0xF2) || (opc == 0xD6 && pfx == 0x66);
        if (ld16 || st16 || ld8 || st8) {
            *out_load = (ld16 || ld8);
            *out_vreg = in->reg;
            *out_bytes = (ld16 || st16) ? 16 : 8;
            *out_vex = false;
            return true;
        }
    }
    return false;
}

static bool t2_insn_vec_rw(const Insn *in, u16 *out_rd, u16 *out_wr) {
    *out_rd = 0;
    *out_wr = 0;
    if (in->op == OP_EXT)
        return ext_insn_vec_rw(in, out_rd, out_wr);
    if (in->op == OP_SSE) {
        if (in->sub != 0) {
            if (in->sub == 5 || in->opc == 0x10 || in->opc == 0x14 || in->opc == 0x15)
                return false; // PCMPISTRI / implicit XMM0 blends
            *out_rd = (u16)(1u << in->reg);
            *out_wr = (u16)(1u << in->reg);
            if (in->rm_reg)
                *out_rd |= (u16)(1u << in->rm);
            return true;
        }
        u8 opc = in->opc, pfx = in->pfx;
        if (pfx == 0 && ((opc >= 0x60 && opc <= 0x77) || (opc >= 0xD1 && opc <= 0xFE && opc != 0xE6) ||
                         opc == 0x7E || opc == 0x7F || opc == 0xC4 || opc == 0xC5))
            return false; // MMX
        if (opc == 0xF7)
            return false; // MASKMOVDQU
        bool pure_ld = !in->rm_reg && ((opc == 0x10 && (pfx == 0 || pfx == 0x66 || pfx == 0xF2 || pfx == 0xF3)) ||
                                       (opc == 0x28 && (pfx == 0 || pfx == 0x66)) ||
                                       (opc == 0x6F && (pfx == 0x66 || pfx == 0xF3)) ||
                                       (opc == 0x6E) || (opc == 0x7E && pfx == 0xF3) || (opc == 0xF0));
        bool pure_st = !in->rm_reg && ((opc == 0x11 && (pfx == 0 || pfx == 0x66 || pfx == 0xF2 || pfx == 0xF3)) ||
                                       (opc == 0x29 && (pfx == 0 || pfx == 0x66)) ||
                                       (opc == 0x7F && (pfx == 0x66 || pfx == 0xF3)) ||
                                       (opc == 0x2B) || (opc == 0xE7) || (opc == 0xD6 && pfx == 0x66) ||
                                       (opc == 0x7E && pfx == 0x66));
        if (pure_ld) {
            *out_wr = (u16)(1u << in->reg);
            return true;
        }
        if (pure_st) {
            *out_rd = (u16)(1u << in->reg);
            return true;
        }
        if (opc == 0x2E || opc == 0x2F) { // UCOMIS/COMIS
            *out_rd = (u16)(1u << in->reg);
            if (in->rm_reg) *out_rd |= (u16)(1u << in->rm);
            return true;
        }
        if (opc == 0x50 || opc == 0xD7 || opc == 0xC5 || opc == 0x2C || opc == 0x2D) {
            if (in->rm_reg) *out_rd = (u16)(1u << in->rm);
            return true;
        }
        *out_rd = (u16)(1u << in->reg);
        *out_wr = (u16)(1u << in->reg);
        if (in->rm_reg)
            *out_rd |= (u16)(1u << in->rm);
        return true;
    }
    if (in->op == OP_X87 || in->op == OP_FXSAVE || in->op == OP_FXRSTOR ||
        in->op == OP_LDMXCSR || in->op == OP_STMXCSR)
        return false;
    return true;
}

static u16 t2_insn_addr_gprs(const Insn *in) {
    u16 m = 0;
    if (in->memop || in->op == OP_LEA) {
        if (!in->riprel && !in->no_base && in->base < 16)
            m |= (u16)(1u << in->base);
        if (!in->riprel && !in->no_index && !in->vsib && in->index < 16)
            m |= (u16)(1u << in->index);
    }
    return m;
}

static bool t2_is_pure_load(const Insn *in, bool *out_is_vec, u8 *out_dst, int *out_bytes) {
    if (!in->memop || in->rm_reg || in->lock || in->seg || in->riprel || in->addr16 || t2_addr32_bad(in) || in->vsib)
        return false;
    if (in->op == OP_MOV && in->to_reg && !in->has_imm && !in->high_reg && (in->sz == 4 || in->sz == 8)) {
        *out_is_vec = false;
        *out_dst = in->reg;
        *out_bytes = in->sz;
        return true;
    }
    if ((in->op == OP_MOVZX || in->op == OP_MOVSX) && !in->high_reg && in->srcsz >= 1 && in->srcsz <= 4) {
        *out_is_vec = false;
        *out_dst = in->reg;
        *out_bytes = in->srcsz;
        return true;
    }
    bool ld = false, vex = false;
    u8 vr = 0, vb = 0;
    if (t2_classify_simd_ldst(in, &ld, &vr, &vb, &vex) && ld) {
        *out_is_vec = true;
        *out_dst = vr;
        *out_bytes = (int)vb;
        return true;
    }
    if (in->op == OP_EXT && ext_insn_pure_vec_load_store(in, &ld, &vr, &vb) && ld && vb == 32) {
        *out_is_vec = true;
        *out_dst = vr;
        *out_bytes = 32;
        return true;
    }
    return false;
}

static bool t2_mem_provably_disjoint(const Insn *a, int a_bytes, const Insn *b, int b_bytes) {
    if (!a->memop || !b->memop || a->riprel || b->riprel || a->no_base || b->no_base ||
        a->seg != b->seg || t2_addr32_bad(a) || t2_addr32_bad(b) || a->addr16 || b->addr16 || a->vsib || b->vsib)
        return false;
    if (a->base != b->base || a->no_index != b->no_index)
        return false;
    if (!a->no_index && (a->index != b->index || a->scale != b->scale))
        return false;
    i64 alo = a->disp, ahi = a->disp + (i64)a_bytes;
    i64 blo = b->disp, bhi = b->disp + (i64)b_bytes;
    return ahi <= blo || bhi <= alo;
}

// Returns true iff GPR `r` is ONLY referenced inside `in`'s memory/LEA effective address computation
// (never read as a data value and never written), and outputs `*out_scale_mult = (base==r ? 1 : 0) + (idx==r ? 1<<scale : 0)`.
static bool t2_insn_iv_addr_only(const Insn *in, u8 r, i64 *out_scale_mult) {
    if (t2_insn_written_gprs(in) & (1u << r))
        return false;
    if ((!in->memop && in->op != OP_LEA) || in->riprel || in->seg || t2_addr32_bad(in) || in->addr16 || in->vsib)
        return false;
    i64 mult = 0;
    if (!in->no_base && in->base == r)
        mult += 1;
    if (!in->no_index && in->index == r)
        mult += (1LL << in->scale);
    if (mult == 0)
        return false;
    switch (in->op) {
        case OP_LEA:
            break;
        case OP_MOV:
        case OP_ALU:
        case OP_MOVZX:
        case OP_MOVSX:
        case OP_CMOV:
        case OP_IMUL:
        case OP_BT:
        case OP_BSF:
        case OP_BSR:
        case OP_TZCNT:
        case OP_LZCNT:
        case OP_POPCNT:
        case OP_CRC32:
        case OP_MOVBE:
            if (in->rm_reg)
                return false;
            if ((!in->has_imm || in->op == OP_IMUL || in->op == OP_MOVZX || in->op == OP_MOVSX ||
                 in->op == OP_CMOV || in->op == OP_BSF || in->op == OP_BSR || in->op == OP_TZCNT ||
                 in->op == OP_LZCNT || in->op == OP_POPCNT || in->op == OP_CRC32 || in->op == OP_MOVBE) &&
                t2_gpr_phys(in->reg, in->high_reg) == (int)r)
                return false;
            break;
        case OP_INCDEC:
        case OP_NEG:
        case OP_NOT:
        case OP_SETCC:
            if (in->rm_reg)
                return false;
            break;
        case OP_SHIFT:
            if (in->rm_reg || (in->by_cl && r == 1))
                return false;
            break;
        case OP_EXT:
            if (ext_insn_used_gprs(in) & (1u << r))
                return false;
            break;
        case OP_SSE: {
            if (in->sub == 5 && r <= 2)
                return false;
            u8 opc = in->opc, sub = in->sub;
            bool gpr_sse = (sub == 0 && (opc == 0x2A || opc == 0x2C || opc == 0x2D || opc == 0x50 ||
                                         opc == 0x6E || opc == 0x7E || opc == 0xC4 || opc == 0xC5 || opc == 0xD7)) ||
                           (sub == 4 && (opc == 0x14 || opc == 0x15 || opc == 0x16 || opc == 0x17 ||
                                         opc == 0x20 || opc == 0x22));
            if (gpr_sse && (in->reg == r || (in->rm_reg && in->rm == r)))
                return false;
            break;
        }
        default:
            return false;
    }
    *out_scale_mult = mult;
    return true;
}

static void t2_run_liveness(const Insn *ulist, const u8 *u_kind, const int *u_tgt, const int *u_fall,
                            const bool *u_skip_nop, const u8 *ext_tgt_live, const u8 *ext_fall_live,
                            int ucnt, u8 *live_after, u8 *live_before) {
    memset(live_after, 0, (size_t)ucnt);
    memset(live_before, 0, (size_t)ucnt);
    bool changed = true;
    for (int pass = 0; pass < 12 && changed; pass++) {
        changed = false;
        for (int i = ucnt - 1; i >= 0; i--) {
            const Insn *in = &ulist[i];
            u8 out = 0, lb = 0;
            if (u_skip_nop[i]) {
                int f = u_fall[i];
                out = f == -2 ? live_before[0] : (f >= 0 ? live_before[f] : ext_fall_live[i]);
                lb = out;
            } else if (u_kind[i] == T2_K_COLD_EXIT || u_kind[i] == T2_K_IC_CALL_DIRECT ||
                       u_kind[i] == T2_K_IC_JMPI || u_kind[i] == T2_K_CALLI_L1 ||
                       u_kind[i] == T2_K_CALL_DIRECT) {
                out = F_ARITH;
                lb = F_ARITH;
            } else if (u_kind[i] == T2_K_IC_CALL_INLINE) {
                int f = u_fall[i];
                out = f == -2 ? live_before[0] : (f >= 0 ? live_before[f] : ext_fall_live[i]);
                lb = F_ARITH; // miss path bails to Tier-1 at in->rip
            } else if (u_kind[i] == T2_K_INLINE_CALL || u_kind[i] == T2_K_INLINE_RET) {
                int f = u_fall[i];
                out = f == -2 ? live_before[0] : (f >= 0 ? live_before[f] : ext_fall_live[i]);
                lb = out;
            } else {
                if (in->op == OP_JMP) {
                    int t = u_tgt[i];
                    out = t == -2 ? live_before[0] : (t >= 0 ? live_before[t] : ext_tgt_live[i]);
                } else if (in->op == OP_JCC || in->op == OP_JRCXZ) {
                    int t = u_tgt[i], f = u_fall[i];
                    u8 lt = t == -2 ? live_before[0] : (t >= 0 ? live_before[t] : ext_tgt_live[i]);
                    u8 lf = f == -2 ? live_before[0] : (f >= 0 ? live_before[f] : ext_fall_live[i]);
                    out = (u8)(lt | lf);
                } else {
                    int f = u_fall[i];
                    out = f == -2 ? live_before[0] : (f >= 0 ? live_before[f] : ext_fall_live[i]);
                }
                lb = (u8)((out & ~in->writes) | tr_insn_reads(in));
            }
            if (out != live_after[i] || lb != live_before[i]) {
                live_after[i] = out;
                live_before[i] = lb;
                changed = true;
            }
        }
    }
    if (changed) {
        memset(live_after, F_ARITH, (size_t)ucnt);
        memset(live_before, F_ARITH, (size_t)ucnt);
    }
}

static bool t2_add_guard_unique(T2GuardExpr *arr, int *cnt, int cap, T2GuardExpr g) {
    for (int i = 0; i < *cnt; i++) {
        if (arr[i].base == g.base && arr[i].idx == g.idx && arr[i].scale == g.scale &&
            arr[i].ref_reg == g.ref_reg && arr[i].abs_page == g.abs_page && arr[i].ref_abs_page == g.ref_abs_page)
            return true;
    }
    if (*cnt >= cap)
        return false;
    arr[(*cnt)++] = g;
    return true;
}

// Verify all stores in `body` can be soundly ±8 KiB alias-guarded against a read-only LICM source
// (either `[ref_reg + ref_disp]` with ref_reg<16, or RIP-rel `ref_abs_page` with ref_reg==0xFF).
static bool t2_collect_licm_alias_guards(const Insn *body, const u8 *b_kind, int bcnt, int copies,
                                         u16 gpr_written, u8 ref_reg, i64 ref_disp, u64 ref_abs_page,
                                         T2GuardExpr *pre_g, int *pre_cnt, int pre_cap,
                                         T2GuardExpr *iter_g, int *iter_cnt, int iter_cap) {
    int save_pre = *pre_cnt, save_iter = *iter_cnt;
    for (int i = 0; i < bcnt; i++) {
        if (b_kind[i] != T2_K_NORMAL)
            continue;
        const Insn *in = &body[i];
        if (!t2_insn_stores_mem(in))
            continue;
        if (in->riprel) {
            if (ref_reg == 0xFF) {
                u64 st_va = in->next + (u64)in->disp;
                int st_sz = t2_mem_access_bytes(in);
                u64 st_pg = st_va & ~0xFFFULL;
                if (st_pg == ref_abs_page || ((st_va + (u64)st_sz - 1ULL) & ~0xFFFULL) == ref_abs_page)
                    goto fail;
                continue;
            }
            u64 st_pg = (in->next + (u64)in->disp) & ~0xFFFULL;
            T2GuardExpr g = {0xFF, 0xFF, 1, ref_reg, st_pg, 0};
            if (!t2_add_guard_unique(pre_g, pre_cnt, pre_cap, g))
                goto fail;
            continue;
        }
        if (in->seg || t2_addr32_bad(in) || in->addr16 || in->vsib)
            goto fail;
        if (in->no_base && in->no_index) {
            u64 abs_pg = (tr_compat ? (u64)(u32)in->disp : (u64)in->disp) & ~0xFFFULL;
            if (ref_reg == 0xFF) {
                if (abs_pg == ref_abs_page)
                    goto fail;
                continue;
            }
            T2GuardExpr g = {0xFF, 0xFF, 0, ref_reg, abs_pg, 0};
            if (!t2_add_guard_unique(pre_g, pre_cnt, pre_cap, g))
                goto fail;
        } else if (!in->no_base && in->no_index) {
            if (ref_reg != 0xFF && in->base == ref_reg) {
                // Same invariant base: statically check non-overlap!
                int st_sz = t2_mem_access_bytes(in);
                if (in->disp < ref_disp + 32 && in->disp + st_sz > ref_disp)
                    goto fail;
                continue;
            }
            if (in->disp < -1024 || in->disp > 1024)
                goto fail;
            u8 rb = in->base;
            T2GuardExpr g = {rb, 0xFF, 0, ref_reg, 0, ref_abs_page};
            if (!(gpr_written & (1u << rb))) {
                if (!t2_add_guard_unique(pre_g, pre_cnt, pre_cap, g))
                    goto fail;
            } else {
                i64 stride = 0;
                if (!t2_gpr_bounded_stride(body, bcnt, rb, &stride) || stride * copies > 2048)
                    goto fail;
                if (!t2_add_guard_unique(iter_g, iter_cnt, iter_cap, g))
                    goto fail;
            }
        } else if (!in->no_base && !in->no_index && in->disp >= -1024 && in->disp <= 1024 &&
                   !(gpr_written & (1u << in->base))) {
            u8 rb = in->base, idx = in->index, sc = in->scale;
            T2GuardExpr g = {rb, idx, sc, ref_reg, 0, ref_abs_page};
            if (!(gpr_written & (1u << idx))) {
                if (!t2_add_guard_unique(pre_g, pre_cnt, pre_cap, g))
                    goto fail;
            } else {
                i64 stride = 0;
                if (!t2_gpr_bounded_stride(body, bcnt, idx, &stride) || (stride << sc) * copies > 2048)
                    goto fail;
                if (!t2_add_guard_unique(iter_g, iter_cnt, iter_cap, g))
                    goto fail;
            }
        } else {
            goto fail;
        }
    }
    return true;
fail:
    *pre_cnt = save_pre;
    *iter_cnt = save_iter;
    return false;
}

// Unified consecutive LDP/STP pairing for 64/32-bit GPR MOV and 128-bit/64-bit SIMD loads & stores.
static bool t2_try_emit_ldp_stp_pair(const Insn *in, const Insn *nx) {
    if (t2_no_ldp || tr_precise_flags)
        return false;
    if (in->seg || nx->seg || in->riprel || nx->riprel || t2_addr32_bad(in) || t2_addr32_bad(nx) ||
        in->addr16 || nx->addr16 || in->no_base || nx->no_base || in->base != nx->base ||
        in->no_index != nx->no_index)
        return false;
    if (!in->no_index && (in->index != nx->index || in->scale != nx->scale))
        return false;
    if (!(tr_cpl == 3 || in->base == 4 || in->base == 5 || tr_t2_same_page_mem))
        return false;

    // 1) GPR 64-bit / 32-bit MOV pairing (LDP X/W, STP X/W)
    if (in->op == OP_MOV && nx->op == OP_MOV && !in->has_imm && !nx->has_imm &&
        !in->rm_reg && !nx->rm_reg && in->to_reg == nx->to_reg &&
        in->sz == nx->sz && (in->sz == 4 || in->sz == 8)) {
        int sz = in->sz;
        i64 d1 = in->disp, d2 = nx->disp;
        bool fwd_pair = (d2 == d1 + sz);
        bool rev_pair = tr_t2_same_page_mem && (d1 == d2 + sz);
        if (!fwd_pair && !rev_pair)
            return false;
        i64 lo_disp = fwd_pair ? d1 : d2;
        int r_lo = fwd_pair ? in->reg : nx->reg;
        int r_hi = fwd_pair ? nx->reg : in->reg;
        if (in->to_reg) {
            if (r_lo == r_hi || r_lo == (int)in->base || r_hi == (int)in->base)
                return false;
            if (!in->no_index && (r_lo == (int)in->index || r_hi == (int)in->index))
                return false;
        }
        if ((lo_disp & (sz - 1)) != 0 || lo_disp < -64 * sz || lo_disp > 63 * sz)
            return false;
        int ea_reg = in->base;
        if (!in->no_index) {
            add_reg(!tr_compat, 0, 0, S0, in->base, in->index, in->scale);
            ea_reg = S0;
        }
        u32 imm7 = (u32)(lo_disp / sz) & 0x7fu;
        u32 opc = sz == 8 ? (in->to_reg ? 0xA9400000u : 0xA9000000u)
                          : (in->to_reg ? 0x29400000u : 0x29000000u);
        E(opc | (imm7 << 15) | ((u32)r_hi << 10) | ((u32)ea_reg << 5) | (u32)r_lo);
        if (in->to_reg) {
            tr_update_zext(in);
            tr_update_zext(nx);
        }
        __atomic_add_fetch(&t2_stat_ldp_stp_paired, 1, __ATOMIC_RELAXED);
        return true;
    }

    // 2) SIMD 128-bit (LDP Q/STP Q) and scalar 64-bit FP (LDP D/STP D) pairing (legacy SSE or VEX)
    bool ld1 = false, ld2 = false, vex1 = false, vex2 = false;
    u8 v1 = 0, v2 = 0, b1 = 0, b2 = 0;
    if (t2_classify_simd_ldst(in, &ld1, &v1, &b1, &vex1) &&
        t2_classify_simd_ldst(nx, &ld2, &v2, &b2, &vex2) &&
        ld1 == ld2 && b1 == b2 && vex1 == vex2 && (!vex1 || ext_avx_is_active())) {
        int sz = (int)b1;
        i64 d1 = in->disp, d2 = nx->disp;
        bool fwd_pair = (d2 == d1 + sz);
        bool rev_pair = tr_t2_same_page_mem && (d1 == d2 + sz);
        if (!fwd_pair && !rev_pair)
            return false;
        if (ld1 && v1 == v2)
            return false;
        i64 lo_disp = fwd_pair ? d1 : d2;
        int r_lo = fwd_pair ? v1 : v2;
        int r_hi = fwd_pair ? v2 : v1;
        if ((lo_disp & (sz - 1)) != 0 || lo_disp < -64 * sz || lo_disp > 63 * sz)
            return false;
        int ea_reg = in->base;
        if (!in->no_index) {
            add_reg(!tr_compat, 0, 0, S0, in->base, in->index, in->scale);
            ea_reg = S0;
        }
        u32 imm7 = (u32)(lo_disp / sz) & 0x7fu;
        u32 opc = (sz == 16) ? (ld1 ? 0xAD400000u : 0xAD000000u)
                             : (ld1 ? 0x6D400000u : 0x6D000000u);
        E(opc | (imm7 << 15) | ((u32)r_hi << 10) | ((u32)ea_reg << 5) | (u32)r_lo);
        if (ld1 && vex1) {
            ext_ymm_zero_hi_reg(v1);
            ext_ymm_zero_hi_reg(v2);
        }
        __atomic_add_fetch(&t2_stat_ldp_stp_paired, 1, __ATOMIC_RELAXED);
        return true;
    }
    return false;
}

// 32-bit 64-bit integer-pair fusion delegates to shared tr_try_emit_pair64() in translate.c.
// Cross-file Tier-2 Pass-4 peepholes implemented in translate.c without touching tr_internal.h.
bool tr_try_emit_mov_reg_op(const Insn *in, const Insn *nx, int live_in, int live_nx);
bool tr_try_emit_shift_alu(const Insn *in, const Insn *nx, int live_in, int live_nx);

static int t2_find_rip(const Insn *list, int count, u64 rip) {
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (list[mid].rip < rip)
            lo = mid + 1;
        else
            hi = mid;
    }
    return (lo < count && list[lo].rip == rip) ? lo : -1;
}

static inline void t2_stub_lit(u64 v) {
    tr_aot_note_gva64_lit(tr_cc);
    E((u32)v);
    E((u32)(v >> 32));
}

static inline void t2_fix(u32 *site, int form, u32 *to) {
    i64 d = to - site;
    if (form == 0)
        *site = (*site & ~(0x7ffffu << 5)) | (((u32)d & 0x7ffffu) << 5);
    else if (form == 2)
        *site = (*site & ~(0x3fffu << 5)) | (((u32)d & 0x3fffu) << 5);
    else
        *site = (*site & 0xFC000000u) | ((u32)d & 0x3ffffffu);
}

static inline bool t2_is_uncond_term(u8 op) {
    return op == OP_JMP || op == OP_JMPI || op == OP_RET || op == OP_BAD || op == OP_UD || op == OP_IRET;
}

static inline bool t2_ir_uncond_term(const Insn *in, u8 kind) {
    if (kind == T2_K_COLD_EXIT || kind == T2_K_IC_JMPI)
        return true;
    if (kind == T2_K_INLINE_CALL || kind == T2_K_INLINE_RET ||
        kind == T2_K_IC_CALL_INLINE || kind == T2_K_IC_CALL_DIRECT ||
        kind == T2_K_CALLI_L1 || kind == T2_K_CALL_DIRECT)
        return false;
    return t2_is_uncond_term(in->op);
}

static inline bool t2_overlaps(const Insn *list, int cnt, u64 s, u64 e) {
    for (int i = 0; i < cnt; i++)
        if (!(e <= list[i].rip || s >= list[i].next))
            return true;
    return false;
}

static inline bool t2_va_in_slices(u64 va, const T2PageSlice *snaps, int snap_cnt) {
    for (int i = 0; i < snap_cnt; i++) {
        u64 lo = snaps[i].page_va + snaps[i].snap_off;
        u64 hi = lo + snaps[i].snap_len;
        if (va >= lo && va < hi)
            return true;
    }
    return false;
}

static bool t2_range_in_slices(u64 va, u64 end_va, const T2PageSlice *snaps, int snap_cnt) {
    if (end_va <= va)
        return false;
    u64 cur = va;
    while (cur < end_va) {
        bool hit = false;
        for (int i = 0; i < snap_cnt; i++) {
            u64 lo = snaps[i].page_va + snaps[i].snap_off;
            u64 hi = lo + snaps[i].snap_len;
            if (cur >= lo && cur < hi) {
                cur = hi < end_va ? hi : end_va;
                hit = true;
                break;
            }
        }
        if (!hit)
            return false;
    }
    return true;
}

// Decode a pure leaf callee (up to 64 insns, acyclic, zero stores, zero RSP writes, plain RET,
// supporting cross-page placement within `snaps` and internal short forward conditional/unconditional branches).
static inline bool t2_tbz_internal_ok(int target_i, int cur_after_i, u32 *const *insn_arm, const u32 *cur_cc) {
    if (target_i >= cur_after_i)
        return (target_i - cur_after_i) <= 128;
    i64 bd = insn_arm[target_i] - cur_cc;
    return bd >= -(1 << 13) + 64 && bd < (1 << 13);
}

static int t2_decode_leaf_callee(u64 callee_rip, u64 head_rip, const T2PageSlice *snaps, int snap_cnt,
                                 Insn *out, int max_out) {
    if (!t2_inline_enabled() || tr_precise_flags || max_out <= 0 || callee_rip == head_rip)
        return 0;
    if (!t2_va_in_slices(callee_rip, snaps, snap_cnt))
        return 0;
    u64 diff_head = callee_rip > head_rip ? (callee_rip - head_rip) : (head_rip - callee_rip);
    if (diff_head > 60000ULL)
        return 0;
    if (max_out > T2_MAX_INLINE_INSNS_MAX)
        max_out = T2_MAX_INLINE_INSNS_MAX;
    int count = 0;
    u64 q[64];
    int qh = 0, qt = 0;
    q[qt++] = callee_rip;
    while (qh < qt && count < max_out) {
        u64 spc = q[qh++];
        if (!t2_va_in_slices(spc, snaps, snap_cnt))
            return 0;
        bool seen = false;
        for (int i = 0; i < count; i++)
            if (out[i].rip == spc) { seen = true; break; }
        if (seen)
            continue;
        while (count < max_out) {
            bool hit = false;
            for (int i = 0; i < count; i++)
                if (out[i].rip == spc) { hit = true; break; }
            if (hit)
                break;
            if (!t2_va_in_slices(spc, snaps, snap_cnt))
                return 0;
            Insn *in = &out[count];
            memset(in, 0, sizeof *in);
            x86_decode(spc, in);
            if (in->next <= in->rip || !t2_range_in_slices(in->rip, in->next, snaps, snap_cnt) ||
                t2_op_hard_forbidden(in))
                return 0;
            if (in->op == OP_CALL || in->op == OP_CALLI || in->op == OP_JMPI ||
                in->op == OP_PUSH || in->op == OP_POP || in->op == OP_FENCE ||
                in->op == OP_LDMXCSR || in->op == OP_STMXCSR)
                return 0;
            if (in->op == OP_RET) {
                if (in->imm != 0 && (!tr_compat || in->imm < 0 || in->imm > 512 || (in->imm & 3) != 0))
                    return 0;
            } else {
                if (t2_insn_stores_mem(in) || (t2_insn_written_gprs(in) & (1u << 4)))
                    return 0;
            }
            if (t2_overlaps(out, count, in->rip, in->next))
                return 0;
            count++;
            spc = in->next;
            if (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) {
                u64 t = in->target;
                if (t <= in->rip || t >= callee_rip + 1024ULL || !t2_va_in_slices(t, snaps, snap_cnt))
                    return 0; // only strictly forward short internal branches stay inside the leaf callee
                bool dup = false;
                for (int k = 0; k < qt; k++)
                    if (q[k] == t) { dup = true; break; }
                if (!dup) {
                    if (qt >= 64)
                        return 0;
                    q[qt++] = t;
                }
            }
            if (insn_is_terminator(in))
                break;
        }
    }
    if (count < 1 || qh < qt)
        return 0;
    for (int i = 1; i < count; i++) {
        Insn cur = out[i];
        int j = i - 1;
        while (j >= 0 && out[j].rip > cur.rip) {
            out[j + 1] = out[j];
            j--;
        }
        out[j + 1] = cur;
    }
    if (out[0].rip != callee_rip)
        return 0;
    bool has_ret = false;
    for (int i = 0; i < count; i++) {
        u8 op = out[i].op;
        if (op == OP_RET)
            has_ret = true;
        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) {
            int ti = t2_find_rip(out, count, out[i].target);
            if (ti <= i)
                return 0; // every branch inside leaf callee must target a strictly forward instruction in callee
        }
    }
    return has_ret ? count : 0;
}

static int t2_find_ic_site(const T2RegionPages *rp, u64 rip) {
    for (u8 k = 0; k < rp->ic_cnt && k < T2_MAX_IC_SITES; k++) {
        if (rp->ic[k].site_rip == rip)
            return (int)k;
    }
    return -1;
}

#define T2_WORD_NOP 0xD503201Fu

static inline bool t2_prio_table_is_bloated(void) {
    AotPriorityStats ps = aot_priority_get_stats();
    return (ps.pages_loaded > 4096ULL && !getenv("LC_HVDBT_PRIO_UNBOUNDED"));
}

static inline bool t2_allow_prio_max(u8 prio_tier) {
    if (!aot_prio_is_max_t2(prio_tier))
        return false;
    if (t2_prio_table_is_bloated() && prio_tier < AOT_PRIO_TIER_LIVE_T3)
        return false;
    return true;
}

// Decode a clean single-entry loop (up to 3 distinct 4KB pages) OR acyclic hot superblock/diamond starting at head_rip.
static int t2_decode_region(const T2LoopDesc *d, const T2PageSlice *snaps, int snap_cnt,
                            const u64 *ic_targets, const bool *ic_poly, Insn *body, bool *out_is_acyclic, bool *out_need_defer) {
    *out_is_acyclic = false;
    *out_need_defer = false;
    bool prio_max = t2_allow_prio_max(d->prio_tier);
    int max_body = prio_max ? T2_MAX_BODY_INSNS : t2_max_body_insns();
    int max_inline_insns = prio_max ? T2_MAX_INLINE_INSNS_MAX : T2_MAX_INLINE_INSNS;
    int count = 0;

    u64 q[96];
    int qh = 0, qt = 0;
    q[qt++] = d->head_rip;

    while (qh < qt && count < max_body) {
        u64 spc = q[qh++];
        if (!t2_va_in_slices(spc, snaps, snap_cnt))
            continue;
        bool seen = false;
        for (int i = 0; i < count; i++)
            if (body[i].rip == spc) { seen = true; break; }
        if (seen)
            continue;

        Insn tmp[T2_MAX_BODY_INSNS];
        int tc = 0;
        bool ok = true;
        while (count + tc < max_body) {
            bool hit = false;
            for (int i = 0; i < count; i++)
                if (body[i].rip == spc) { hit = true; break; }
            for (int i = 0; !hit && i < tc; i++)
                if (tmp[i].rip == spc) { hit = true; break; }
            if (hit)
                break;
            if (!t2_va_in_slices(spc, snaps, snap_cnt)) {
                ok = false;
                break;
            }
            memset(&tmp[tc], 0, sizeof(Insn));
            x86_decode(spc, &tmp[tc]);
            Insn *in = &tmp[tc];
            if (in->next <= in->rip || !t2_range_in_slices(in->rip, in->next, snaps, snap_cnt) ||
                t2_op_hard_forbidden(in)) {
                ok = false;
                break;
            }
            if (t2_overlaps(body, count, in->rip, in->next)) {
                ok = false;
                break;
            }
            bool stop_bb = false;
            if (t2_is_call_or_ret_op(in->op)) {
                bool handled = false;
                if (in->op == OP_CALL && in->target != d->head_rip) {
                    if (t2_inline_enabled() && t2_va_in_slices(in->target, snaps, snap_cnt)) {
                        Insn probe[T2_MAX_INLINE_INSNS_MAX];
                        if (t2_decode_leaf_callee(in->target, d->head_rip, snaps, snap_cnt,
                                                  probe, max_inline_insns) > 0)
                            handled = true;
                    }
                    if (!handled && !d->fp_trap && count < 256)
                        handled = true; // T2_K_CALL_DIRECT direct BL SVC_CALL inside loop
                } else if (t2_ic_enabled() && (in->op == OP_CALLI || in->op == OP_JMPI)) {
                    int ik = t2_find_ic_site(&d->rp, in->rip);
                    u64 hot = (ik >= 0) ? ic_targets[ik] : 0ULL;
                    if (hot != 0ULL) {
                        handled = true;
                        if (in->op == OP_JMPI) {
                            stop_bb = true;
                            if (hot > d->head_rip && (hot - d->head_rip) < 60000ULL &&
                                t2_va_in_slices(hot, snaps, snap_cnt)) {
                                bool dup = false;
                                for (int k = 0; k < qt; k++)
                                    if (q[k] == hot) { dup = true; break; }
                                if (!dup && qt < 96)
                                    q[qt++] = hot;
                            }
                        }
                    } else if (ik >= 0 && !ic_poly[ik] && d->ic_defer_cnt < 10) {
                        *out_need_defer = true;
                        return 0;
                    } else if (in->op == OP_CALLI && tr_use_native_l1(d->cpl, d->compat)) {
                        handled = true;
                    }
                } else if (in->op == OP_CALLI && tr_use_native_l1(d->cpl, d->compat)) {
                    handled = true;
                }
                if (!handled) {
                    if (t2_cold_exit_enabled() && (count + tc) > 0) {
                        stop_bb = true; // emit as cold side-exit to Tier-1 at in->rip
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            spc = in->next;
            tc++;
            if (stop_bb || insn_is_terminator(in) ||
                ((in->op == OP_JCC || in->op == OP_JRCXZ) && in->target == d->head_rip))
                break;
        }
        if (!ok || tc == 0) {
            if (count == 0)
                return 0;
            continue;
        }
        memcpy(&body[count], tmp, (size_t)tc * sizeof(Insn));
        int base = count;
        count += tc;
        for (int i = base; i < count; i++) {
            u8 op = body[i].op;
            if (op != OP_JCC && op != OP_JRCXZ && op != OP_JMP)
                continue;
            u64 t = body[i].target;
            if (t <= body[i].rip || t < d->head_rip || (t - d->head_rip) >= 60000ULL ||
                !t2_va_in_slices(t, snaps, snap_cnt))
                continue;
            bool dup = false;
            for (int k = 0; k < qt; k++)
                if (q[k] == t) { dup = true; break; }
            if (!dup && qt < 96)
                q[qt++] = t;
        }
    }
    if (count < 2)
        return 0;

    // Sort by rip ascending.
    for (int i = 1; i < count; i++) {
        Insn cur = body[i];
        int j = i - 1;
        while (j >= 0 && body[j].rip > cur.rip) {
            body[j + 1] = body[j];
            j--;
        }
        body[j + 1] = cur;
    }
    if (body[0].rip != d->head_rip)
        return 0;

    // Trim any instructions strictly after the last backedge to head_rip (post-loop tail stays in Tier-1).
    int last_back = -1;
    for (int i = 0; i < count; i++) {
        u8 op = body[i].op;
        if ((op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) && body[i].target == d->head_rip)
            last_back = i;
        else if (t2_ic_enabled() && op == OP_JMPI) {
            int ik = t2_find_ic_site(&d->rp, body[i].rip);
            if (ik >= 0 && ic_targets[ik] == d->head_rip)
                last_back = i;
        }
    }
    if (last_back >= 1) {
        count = last_back + 1;
        // Allow 0 inner backedges, or up to T2_MAX_INNER_LOOPS disjoint single-entry inner loops (<= T2_MAX_INNER_LEN insns each, zero x87/calls).
        int inner_h[T2_MAX_INNER_LOOPS], inner_t[T2_MAX_INNER_LOOPS];
        int inner_cnt = 0;
        for (int i = 0; i < count; i++) {
            u8 op = body[i].op;
            if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) {
                int ti = t2_find_rip(body, count, body[i].target);
                if (ti > 0 && ti <= i) {
                    if (inner_cnt >= T2_MAX_INNER_LOOPS || (i - ti + 1) > T2_MAX_INNER_LEN ||
                        (inner_cnt > 0 && ti <= inner_t[inner_cnt - 1]))
                        return 0;
                    inner_h[inner_cnt] = ti;
                    inner_t[inner_cnt] = i;
                    inner_cnt++;
                }
            }
        }
        if (inner_cnt > 0) {
            for (int i = 0; i < count; i++) {
                if (body[i].op == OP_X87)
                    return 0;
            }
            for (int m = 0; m < inner_cnt; m++) {
                for (int i = 0; i < count; i++) {
                    if (i >= inner_h[m] && i <= inner_t[m]) {
                        if (t2_is_call_or_ret_op(body[i].op))
                            return 0;
                    } else {
                        u8 op = body[i].op;
                        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) {
                            int ti = t2_find_rip(body, count, body[i].target);
                            if (ti > inner_h[m] && ti <= inner_t[m])
                                return 0;
                        }
                    }
                }
            }
        }
        *out_is_acyclic = false;
        return count;
    }
    // Acyclic hot superblock / diamond CFG mode (no backedges allowed).
    if (!t2_acyclic_enabled() || count < 6)
        return 0;
    for (int i = 0; i < count; i++) {
        u8 op = body[i].op;
        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) {
            int ti = t2_find_rip(body, count, body[i].target);
            if (ti >= 0 && ti <= i)
                return 0;
        }
    }
    *out_is_acyclic = true;
    return count;
}

// Exit flag-liveness peek inside the SMC-verified snapshot slices:
// eliminates dead CF/AF/PF/OF preservation whenever post-loop code overwrites flags.
static u8 t2_peek_exit_flags(u64 rip, const T2PageSlice *snaps, int snap_cnt) {
    u8 need = 0, written = 0;
    for (int i = 0; i < 16; i++) {
        if (!t2_range_in_slices(rip, rip + 15ULL, snaps, snap_cnt))
            return (u8)(need | (F_ARITH & ~written));
        Insn in;
        memset(&in, 0, sizeof in);
        x86_decode(rip, &in);
        if (in.op == OP_BAD || in.op == OP_UD || in.next <= rip ||
            !t2_range_in_slices(rip, in.next, snaps, snap_cnt))
            return (u8)(need | (F_ARITH & ~written));
        need |= (u8)(tr_insn_reads(&in) & ~written);
        written |= in.writes;
        if ((written & F_ARITH) == F_ARITH)
            return need;
        if (in.op == OP_JMP) {
            rip = in.target;
            continue;
        }
        if (in.op == OP_JCC || in.op == OP_JRCXZ || in.op == OP_CALL || in.op == OP_CALLI ||
            in.op == OP_RET || in.op == OP_JMPI || tr_is_monitor_or_stop_op(in.op))
            return (u8)(need | (F_ARITH & ~written));
        rip = in.next;
    }
    return (u8)(need | (F_ARITH & ~written));
}

static int t2_compile_and_publish(const T2LoopDesc *d) {
    if (d->rp.n_pages == 0 || d->rp.n_pages > T2_MAX_PAGES)
        return T2_RES_REJECT;
    if (d->rp.n_pages > 1 && !t2_multipage_enabled())
        return T2_RES_REJECT;

    T2PageSlice snaps[T2_MAX_PAGES];
    u8 snap_buf[T2_MAX_PAGES][4096];
    int snap_cnt = (int)d->rp.n_pages;
    for (int i = 0; i < snap_cnt; i++) {
        snaps[i] = d->rp.pages[i];
        if (snaps[i].frame_gpa == ~0ULL || snaps[i].frame_gpa >= t2_cfg.ram_size ||
            snaps[i].snap_len == 0 || (u32)snaps[i].snap_off + snaps[i].snap_len > 4096U)
            return T2_RES_REJECT;
        if (i > 0 && t2_cfg.priv &&
            (__atomic_load_n(&t2_cfg.priv[OFF_PAGEINFO + (snaps[i].frame_gpa >> 12)], __ATOMIC_ACQUIRE) & PI_HOT_SMC) != 0)
            return T2_RES_REJECT;
        memcpy(snap_buf[i], t2_ram_at(snaps[i].frame_gpa + snaps[i].snap_off), snaps[i].snap_len);
    }

    // Resolve monomorphic IC targets from OFF_PIC_TABLE and attach any cross-page IC callee slices (within 3-page budget).
    u64 ic_targets[T2_MAX_IC_SITES];
    bool ic_poly[T2_MAX_IC_SITES];
    memset(ic_targets, 0, sizeof ic_targets);
    memset(ic_poly, 0, sizeof ic_poly);
    if (t2_ic_enabled() && d->rp.ic_cnt > 0) {
        for (u8 k = 0; k < d->rp.ic_cnt && k < T2_MAX_IC_SITES; k++) {
            u64 tgt = tr_t2_ic_lookup_target_ex(d->key, d->rp.ic[k].site_rip, d->rp.ic[k].pic_slot, &ic_poly[k]);
            ic_targets[k] = tgt;
            if (!tgt)
                continue;
            u64 tpg = tgt & ~0xfffULL;
            u32 toff = (u32)(tgt & 0xfffULL);
            u32 tend = toff + 1024U <= 4096U ? (toff + 1024U) : 4096U;
            int found = -1;
            for (int s = 0; s < snap_cnt; s++) {
                if (snaps[s].page_va == tpg) { found = s; break; }
            }
            if (found >= 0) {
                u32 lo = snaps[found].snap_off;
                u32 hi = lo + snaps[found].snap_len;
                if (toff < lo) lo = toff;
                if (tend > hi) hi = tend;
                if (lo != snaps[found].snap_off || (hi - lo) != snaps[found].snap_len) {
                    snaps[found].snap_off = (u16)lo;
                    snaps[found].snap_len = (u16)(hi - lo);
                    memcpy(snap_buf[found], t2_ram_at(snaps[found].frame_gpa + lo), hi - lo);
                }
            } else if (snap_cnt < (int)T2_MAX_PAGES && t2_multipage_enabled()) {
                u64 diff = tpg > d->head_rip ? (tpg - d->head_rip) : (d->head_rip - tpg);
                u64 tfr = ~0ULL;
                if (diff <= 60000ULL &&
                    tr_t2_lookup_code_frame(d->rp.view, d->cpl, d->compat, tgt, &tfr) &&
                    tfr < t2_cfg.ram_size) {
                    snaps[snap_cnt] = (T2PageSlice){ tpg, tfr, (u16)toff, (u16)(tend - toff) };
                    memcpy(snap_buf[snap_cnt], t2_ram_at(tfr + toff), tend - toff);
                    snap_cnt++;
                }
            }
        }
    }

    u64 base_vas[T2_MAX_PAGES];
    const u8 *snap_ptrs[T2_MAX_PAGES];
    u32 snap_lens[T2_MAX_PAGES];
    for (int i = 0; i < snap_cnt; i++) {
        base_vas[i] = snaps[i].page_va + snaps[i].snap_off;
        snap_ptrs[i] = snap_buf[i];
        snap_lens[i] = snaps[i].snap_len;
    }

    tr_t2_mode = true;
    tr_cpl = (int)d->cpl;
    tr_compat = d->compat;
    tr_set_walk_mode((d->legacy32 ? TR_WALK_LEGACY32 : 0) | (d->fp_trap ? TR_WALK_FP_TRAP : 0));
    x87_set_resident_mode(d->x87_resident);
    {
        bool avx_cap = !d->x87_resident && t2_ctx &&
                       ((__atomic_load_n(&t2_ctx->cr4, __ATOMIC_RELAXED) & (1ULL << 18)) != 0) &&
                       ((__atomic_load_n(&t2_ctx->xcr0, __ATOMIC_RELAXED) & 4ULL) != 0);
        ext_set_avx_mode(avx_cap, avx_cap);
    }
    cur_part = (int)d->part;
    tr_t2_set_snapshot_slices(snap_cnt, base_vas, snap_ptrs, snap_lens);

    Insn raw[T2_MAX_BODY_INSNS];
    bool is_acyclic = false;
    bool need_defer = false;
    int rcnt = t2_decode_region(d, snaps, snap_cnt, ic_targets, ic_poly, raw, &is_acyclic, &need_defer);
    if (rcnt < 2) {
        tr_t2_clear_snapshot();
        tr_t2_mode = false;
        return need_defer ? T2_RES_DEFER_IC : T2_RES_REJECT;
    }

    // ---- Pass 0: Inline Pure Leaf Callees (Direct & Guarded IC) & Build Unified Explicit CFG ----
    bool prio_max = t2_allow_prio_max(d->prio_tier);
    int max_body = prio_max ? T2_MAX_BODY_INSNS : t2_max_body_insns();
    int max_inline_insns = prio_max ? T2_MAX_INLINE_INSNS_MAX : T2_MAX_INLINE_INSNS;
    int max_inline_calls = prio_max ? T2_MAX_INLINE_CALLS_MAX : T2_MAX_INLINE_CALLS;
    Insn body[T2_MAX_BODY_INSNS];
    u8 b_kind[T2_MAX_BODY_INSNS];
    int b_tgt[T2_MAX_BODY_INSNS];
    int b_fall[T2_MAX_BODY_INSNS];
    u64 b_ext_tgt[T2_MAX_BODY_INSNS];
    u64 b_ext_fall[T2_MAX_BODY_INSNS];
    u64 b_ic_target[T2_MAX_BODY_INSNS];
    bool b_in_callee[T2_MAX_BODY_INSNS];
    memset(b_in_callee, 0, sizeof b_in_callee);
    memset(b_ic_target, 0, sizeof b_ic_target);

    Insn callees[T2_MAX_INLINE_CALLS_MAX][T2_MAX_INLINE_INSNS_MAX];
    int callee_len[T2_MAX_INLINE_CALLS_MAX];
    int caller_inline_slot[T2_MAX_BODY_INSNS];
    u8 caller_ic_kind[T2_MAX_BODY_INSNS];
    u64 caller_ic_tgt[T2_MAX_BODY_INSNS];
    int caller_pos[T2_MAX_BODY_INSNS];
    int inlined_calls = 0;
    int ic_inlined = 0;
    int ic_direct = 0;
    int direct_calls = 0;
    int cold_exits = 0;
    int bcnt = 0;

    for (int ci = 0; ci < rcnt; ci++) {
        caller_inline_slot[ci] = -1;
        caller_ic_kind[ci] = T2_K_NORMAL;
        caller_ic_tgt[ci] = 0ULL;
        caller_pos[ci] = bcnt;
        if (bcnt >= max_body) {
            tr_t2_clear_snapshot();
            tr_t2_mode = false;
            return T2_RES_REJECT;
        }
        bcnt++;
        if (raw[ci].op == OP_CALL && raw[ci].target != d->head_rip) {
            bool did_inl = false;
            if (t2_inline_enabled() && inlined_calls < max_inline_calls &&
                t2_va_in_slices(raw[ci].target, snaps, snap_cnt)) {
                int rem = max_body - bcnt;
                if (rem > max_inline_insns)
                    rem = max_inline_insns;
                int clen = t2_decode_leaf_callee(raw[ci].target, d->head_rip, snaps, snap_cnt,
                                                 callees[inlined_calls], rem);
                if (clen > 0) {
                    caller_inline_slot[ci] = inlined_calls;
                    callee_len[inlined_calls] = clen;
                    bcnt += clen;
                    inlined_calls++;
                    did_inl = true;
                }
            }
            if (!did_inl && !d->fp_trap) {
                caller_ic_kind[ci] = T2_K_CALL_DIRECT;
                caller_ic_tgt[ci] = raw[ci].target;
                direct_calls++;
            }
        } else if (t2_ic_enabled() && (raw[ci].op == OP_CALLI || raw[ci].op == OP_JMPI)) {
            int ik = t2_find_ic_site(&d->rp, raw[ci].rip);
            u64 hot = (ik >= 0) ? ic_targets[ik] : 0ULL;
            if (hot != 0ULL) {
                caller_ic_tgt[ci] = hot;
                if (raw[ci].op == OP_CALLI) {
                    bool did_inl = false;
                    if (t2_inline_enabled() && inlined_calls < max_inline_calls &&
                        hot != d->head_rip && t2_va_in_slices(hot, snaps, snap_cnt)) {
                        int rem = max_body - bcnt;
                        if (rem > max_inline_insns)
                            rem = max_inline_insns;
                        int clen = t2_decode_leaf_callee(hot, d->head_rip, snaps, snap_cnt,
                                                         callees[inlined_calls], rem);
                        if (clen > 0) {
                            caller_inline_slot[ci] = inlined_calls;
                            caller_ic_kind[ci] = T2_K_IC_CALL_INLINE;
                            callee_len[inlined_calls] = clen;
                            bcnt += clen;
                            inlined_calls++;
                            ic_inlined++;
                            did_inl = true;
                        }
                    }
                    if (!did_inl) {
                        caller_ic_kind[ci] = T2_K_IC_CALL_DIRECT;
                        ic_direct++;
                    }
                } else {
                    caller_ic_kind[ci] = T2_K_IC_JMPI;
                    ic_direct++;
                }
            } else if (ik >= 0 && !ic_poly[ik] && d->ic_defer_cnt < 10) {
                tr_t2_clear_snapshot();
                tr_t2_mode = false;
                return T2_RES_DEFER_IC;
            } else if (raw[ci].op == OP_CALLI && tr_use_native_l1(d->cpl, d->compat)) {
                caller_ic_kind[ci] = T2_K_CALLI_L1;
                ic_direct++;
            }
        } else if (raw[ci].op == OP_CALLI && tr_use_native_l1(d->cpl, d->compat)) {
            caller_ic_kind[ci] = T2_K_CALLI_L1;
            ic_direct++;
        }
    }

    if (direct_calls > 0 && rcnt < 48) {
        tr_t2_clear_snapshot();
        tr_t2_mode = false;
        return T2_RES_REJECT;
    }

    for (int ci = 0; ci < rcnt; ci++) {
        int pos = caller_pos[ci];
        body[pos] = raw[ci];
        b_tgt[pos] = -3;
        b_fall[pos] = -3;
        b_ext_tgt[pos] = 0;
        b_ext_fall[pos] = 0;
        b_ic_target[pos] = caller_ic_tgt[ci];

        int islot = caller_inline_slot[ci];
        if (islot >= 0) {
            b_kind[pos] = (caller_ic_kind[ci] == T2_K_IC_CALL_INLINE) ? T2_K_IC_CALL_INLINE : T2_K_INLINE_CALL;
            b_fall[pos] = pos + 1;
            int ret_next_idx = -1;
            u64 ret_next_rip = raw[ci].next;
            int fi = t2_find_rip(raw, rcnt, ret_next_rip);
            if (fi == 0 && !is_acyclic)
                ret_next_idx = -2;
            else if (fi >= 0)
                ret_next_idx = caller_pos[fi];
            int clen = callee_len[islot];
            const Insn *cal = callees[islot];
            for (int k = 0; k < clen; k++) {
                int cpos = pos + 1 + k;
                body[cpos] = cal[k];
                b_in_callee[cpos] = true;
                b_tgt[cpos] = -3;
                b_fall[cpos] = -3;
                b_ext_tgt[cpos] = 0;
                b_ext_fall[cpos] = 0;
                b_ic_target[cpos] = 0;
                if (cal[k].op == OP_RET) {
                    b_kind[cpos] = T2_K_INLINE_RET;
                    b_fall[cpos] = ret_next_idx;
                    if (ret_next_idx == -1)
                        b_ext_fall[cpos] = ret_next_rip;
                } else {
                    b_kind[cpos] = T2_K_NORMAL;
                    u8 cop = cal[k].op;
                    if (cop == OP_JCC || cop == OP_JRCXZ || cop == OP_JMP) {
                        int ti = t2_find_rip(cal, clen, cal[k].target);
                        if (ti >= 0) {
                            b_tgt[cpos] = pos + 1 + ti;
                        } else {
                            b_tgt[cpos] = -1;
                            b_ext_tgt[cpos] = cal[k].target;
                        }
                    }
                    if (!t2_is_uncond_term(cop)) {
                        int cfi = t2_find_rip(cal, clen, cal[k].next);
                        if (cfi >= 0) {
                            b_fall[cpos] = pos + 1 + cfi;
                        } else {
                            b_fall[cpos] = -1;
                            b_ext_fall[cpos] = cal[k].next;
                        }
                    }
                }
            }
            continue;
        }

        if (caller_ic_kind[ci] == T2_K_IC_CALL_DIRECT || caller_ic_kind[ci] == T2_K_CALLI_L1 ||
            caller_ic_kind[ci] == T2_K_CALL_DIRECT) {
            b_kind[pos] = caller_ic_kind[ci];
            int fi = t2_find_rip(raw, rcnt, raw[ci].next);
            if (fi == 0 && !is_acyclic) {
                b_fall[pos] = -2;
            } else if (fi >= 0) {
                b_fall[pos] = caller_pos[fi];
            } else {
                b_fall[pos] = -1;
                b_ext_fall[pos] = raw[ci].next;
            }
            continue;
        }

        if (caller_ic_kind[ci] == T2_K_IC_JMPI) {
            b_kind[pos] = T2_K_IC_JMPI;
            u64 hot = caller_ic_tgt[ci];
            if (!is_acyclic && hot == d->head_rip) {
                b_tgt[pos] = -2;
            } else {
                int ti = t2_find_rip(raw, rcnt, hot);
                if (ti >= 0) {
                    b_tgt[pos] = caller_pos[ti];
                } else {
                    b_tgt[pos] = -1;
                    b_ext_tgt[pos] = hot;
                }
            }
            continue;
        }

        if (t2_is_call_or_ret_op(raw[ci].op)) {
            if (is_acyclic || !t2_cold_exit_enabled() || pos == 0) {
                tr_t2_clear_snapshot();
                tr_t2_mode = false;
                return T2_RES_REJECT;
            }
            b_kind[pos] = T2_K_COLD_EXIT;
            b_tgt[pos] = -1;
            b_ext_tgt[pos] = raw[ci].rip;
            cold_exits++;
            continue;
        }

        b_kind[pos] = T2_K_NORMAL;
        u8 op = raw[ci].op;
        if (op == OP_JCC || op == OP_JRCXZ || op == OP_JMP) {
            if (!is_acyclic && raw[ci].target == d->head_rip) {
                b_tgt[pos] = -2;
            } else {
                int ti = t2_find_rip(raw, rcnt, raw[ci].target);
                if (ti >= 0) {
                    b_tgt[pos] = caller_pos[ti];
                } else {
                    b_tgt[pos] = -1;
                    b_ext_tgt[pos] = raw[ci].target;
                }
            }
        }
        if (!t2_is_uncond_term(op)) {
            int fi = t2_find_rip(raw, rcnt, raw[ci].next);
            if (fi == 0 && !is_acyclic) {
                b_fall[pos] = -2;
            } else if (fi >= 0) {
                b_fall[pos] = caller_pos[fi];
            } else {
                b_fall[pos] = -1;
                b_ext_fall[pos] = raw[ci].next;
            }
        }
    }

    // For loops containing cold exits, verify at least one cyclic hot spine reaches a backedge without bailing out.
    if (!is_acyclic && cold_exits > 0) {
        bool reach[T2_MAX_BODY_INSNS];
        memset(reach, 0, (size_t)bcnt * sizeof(bool));
        reach[0] = true;
        bool back_reached = false;
        for (int i = 0; i < bcnt; i++) {
            if (!reach[i] || b_kind[i] == T2_K_COLD_EXIT)
                continue;
            if (b_tgt[i] == -2 || b_fall[i] == -2)
                back_reached = true;
            if (b_tgt[i] > i && b_tgt[i] < bcnt)
                reach[b_tgt[i]] = true;
            if (b_fall[i] > i && b_fall[i] < bcnt)
                reach[b_fall[i]] = true;
        }
        if (!back_reached) {
            tr_t2_clear_snapshot();
            tr_t2_mode = false;
            return T2_RES_REJECT;
        }
    }

    // Detect nested disjoint single-entry inner loops inside [0 .. bcnt-1] (copies forced to 1).
    bool has_inner = false;
    int inner_h[T2_MAX_INNER_LOOPS], inner_t[T2_MAX_INNER_LOOPS];
    int inner_cnt = 0;
    for (int i = 0; i < bcnt; i++) {
        if (b_kind[i] != T2_K_NORMAL)
            continue;
        int bt = (b_tgt[i] >= 0 && b_tgt[i] <= i) ? b_tgt[i] : -1;
        int bf = (b_fall[i] >= 0 && b_fall[i] <= i) ? b_fall[i] : -1;
        int lo = (bt >= 0 && bf >= 0) ? (bt < bf ? bt : bf) : (bt >= 0 ? bt : bf);
        if (lo >= 0) {
            has_inner = true;
            if (inner_cnt < T2_MAX_INNER_LOOPS && (inner_cnt == 0 || lo > inner_t[inner_cnt - 1])) {
                inner_h[inner_cnt] = lo;
                inner_t[inner_cnt] = i;
                inner_cnt++;
            } else {
                int idx = inner_cnt > 0 ? inner_cnt - 1 : 0;
                if (inner_h[idx] < 0 || lo < inner_h[idx]) inner_h[idx] = lo;
                if (i > inner_t[idx]) inner_t[idx] = i;
                if (inner_cnt == 0) inner_cnt = 1;
            }
        }
    }

    // Verify balanced x87 stack depth (net 0 per iteration) & analyze cross-backedge x87 residency before Pass 1.
    T2X87Plan x87_plan;
    memset(&x87_plan, 0, sizeof x87_plan);
    u8 body_x87_rt[T2_MAX_BODY_INSNS];
    u8 body_x87_occ[T2_MAX_BODY_INSNS];
    bool body_has_popcnt = false;
    int x87_cnt = 0;
    for (int i = 0; i < bcnt; i++) {
        if (b_kind[i] == T2_K_NORMAL) {
            if (body[i].op == OP_X87)
                x87_cnt++;
            if (body[i].op == OP_POPCNT && !tr_has_isa_cssc)
                body_has_popcnt = true;
        }
    }
    if (x87_cnt > 0) {
        if (is_acyclic || has_inner || inlined_calls > 0 || ic_inlined > 0 || ic_direct > 0 ||
            tr_precise_flags || !tr_x87_fold_enabled() ||
            (!d->x87_resident && !t2_x87_res_enabled())) {
            tr_t2_clear_snapshot();
            tr_t2_mode = false;
            return T2_RES_REJECT;
        }
        u8 cold_mask[T2_MAX_BODY_INSNS];
        for (int i = 0; i < bcnt; i++)
            cold_mask[i] = (b_kind[i] == T2_K_COLD_EXIT) ? 1 : 0;
        if (!tr_t2_x87_region_balanced(body, b_tgt, b_fall, cold_mask, bcnt)) {
            tr_t2_clear_snapshot();
            tr_t2_mode = false;
            return T2_RES_REJECT;
        }
        if (t2_x87_res_enabled()) {
            t2_x87_analyze_loop(body, b_kind, b_tgt, b_fall, bcnt,
                                d->x87_resident, body_has_popcnt,
                                &x87_plan, body_x87_rt, body_x87_occ);
        }
        if (!x87_plan.active && !d->x87_resident) {
            tr_t2_clear_snapshot();
            tr_t2_mode = false;
            return false;
        }
    }

    // ---- Pass 1: Loop/Region Analysis (memop, memop-safe YMM8..15 residency, LICM tr_ad_page, 4x/2x unroll) ----
    bool has_memop = false;
    bool ext_has_memop = false;
    bool all_ymm_safe = true;
    bool all_v26_free = true;
    bool has_4vec_blend = false;
    bool all_preserve_ad = true;
    u16 touched_vecs = 0;
    u64 licm_ad_page = ~0ULL;
    int licm_ad_pages = 0;
    u16 ymm_rd256 = 0, ymm_wr_any = 0;
    u16 insn_hi_any[T2_MAX_BODY_INSNS];
    u16 ymm_freq[16];
    memset(ymm_freq, 0, sizeof ymm_freq);
    memset(insn_hi_any, 0, sizeof insn_hi_any);
    int backedge_cnt = 0;
    int est_words = 0;

    for (int i = 0; i < bcnt; i++) {
        if (b_kind[i] == T2_K_COLD_EXIT) {
            est_words += 2;
            continue;
        }
        if (b_kind[i] == T2_K_INLINE_CALL) {
            has_memop = true;
            est_words += 6;
            continue;
        }
        if (b_kind[i] == T2_K_INLINE_RET) {
            est_words += 2;
            continue;
        }
        if (b_kind[i] == T2_K_IC_CALL_INLINE) {
            has_memop = true;
            all_preserve_ad = false;
            est_words += 14;
            continue;
        }
        if (b_kind[i] == T2_K_IC_CALL_DIRECT || b_kind[i] == T2_K_CALLI_L1 || b_kind[i] == T2_K_CALL_DIRECT) {
            has_memop = true;
            all_ymm_safe = false;
            all_v26_free = false;
            all_preserve_ad = false;
            est_words += 18;
            continue;
        }
        if (b_kind[i] == T2_K_IC_JMPI) {
            if (body[i].memop) has_memop = true;
            all_preserve_ad = false;
            if (b_tgt[i] == -2) backedge_cnt++;
            est_words += 10;
            continue;
        }
        const Insn *in = &body[i];
        touched_vecs |= ext_insn_touched_vecs(in);
        if (in->memop || in->op == OP_PUSH || in->op == OP_POP)
            has_memop = true;
        if (in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR || in->op == OP_X87) {
            all_ymm_safe = false;
            all_v26_free = false;
        } else if (in->op == OP_EXT) {
            if (!ext_insn_keeps_ymm_cache(in))
                all_ymm_safe = false;
            if (!ext_insn_v26_free(in))
                all_v26_free = false;
            if (in->memop)
                ext_has_memop = true;
            u16 r256 = 0, wany = 0;
            ext_insn_ymm_rw(in, &r256, &wany);
            ymm_rd256 |= r256;
            ymm_wr_any |= wany;
            u16 hi_any = (u16)((r256 | wany) & 0xFF00u);
            insn_hi_any[i] = hi_any;
            for (int r = 8; r < 16; r++) {
                if (r256 & (1u << r))
                    ymm_freq[r] += 2;
                if (wany & (1u << r))
                    ymm_freq[r] += 2;
            }
            if (in->ext.op_cnt >= 4 && in->ext.op_type[3] == EXT_OP_VEC)
                has_4vec_blend = true;
        }
        if (all_preserve_ad) {
            if (!t2_insn_preserves_ad(in)) {
                all_preserve_ad = false;
            } else if (in->riprel && (in->memop || in->op == OP_LEA)) {
                u64 pg = (in->next + (u64)in->disp) & ~0xfffULL;
                if (licm_ad_pages == 0) {
                    licm_ad_page = pg;
                    licm_ad_pages = 1;
                } else if (pg != licm_ad_page) {
                    licm_ad_pages = 2;
                }
            }
        }
        if (b_tgt[i] == -2)
            backedge_cnt++;
        est_words += in->op == OP_EXT ? 16 : in->op == OP_SSE ? 12 : in->op == OP_X87 ? 6 : 4;
    }
    if (!all_preserve_ad || licm_ad_pages != 1)
        licm_ad_page = ~0ULL;

    // Select memop-safe full RW resident YMM8..15 slots (up to 8 slots across {v24,v25,v29,v31} + v26 + v30 +
    // up to 2 borrowed unused guest XMM registers) backed by T2TrapMeta trap sync.
    // Invariant: res_ymm_cnt + max_unres_per_insn <= pool_slots so ymm_cache_get() can NEVER overflow.
    u8 res_ymm_regs[T2_MAX_YMM_SLOTS], ro_pin_regs[4], rw_preload_regs[4];
    u8 extra_vregs[T2_MAX_YMM_SLOTS - 4];
    u8 borrow_vregs[T2_MAX_BORROW_XMM];
    int res_ymm_cnt = 0, ro_pin_cnt = 0, rw_preload_cnt = 0;
    int extra_cnt = 0, borrow_cnt = 0;
    u8 res_ymm_wr_mask = 0;
    bool all_hi_fit_pool = false;
    if (tr_opt_ymm_cache && all_ymm_safe && !tr_precise_flags) {
        // For acyclic regions, ONLY promote registers with actual 256-bit reads (avoid loading/storing 128-bit-only XMM8..15!).
        u16 all_hi = (u16)((is_acyclic ? ymm_rd256 : (ymm_rd256 | ymm_wr_any)) & 0xFF00u);
        int total_hi = __builtin_popcount((unsigned)all_hi);
        all_hi_fit_pool = (total_hi > 0 && total_hi <= 4);

        if (!t2_no_mem_ymm && total_hi > 0) {
            if (!t2_no_wide_pool && total_hi > 4) {
                if (all_v26_free)
                    extra_vregs[extra_cnt++] = 26;
                if (!ext_has_memop && total_hi > 4 + extra_cnt)
                    extra_vregs[extra_cnt++] = 30;
                for (int r = 15; r >= 0 && borrow_cnt < (int)T2_MAX_BORROW_XMM &&
                                 4 + extra_cnt < (int)T2_MAX_YMM_SLOTS && 4 + extra_cnt < total_hi; r--) {
                    if (!(touched_vecs & (1u << r))) {
                        extra_vregs[extra_cnt++] = (u8)r;
                        borrow_vregs[borrow_cnt++] = (u8)r;
                    }
                }
            }
            int pool_slots = 4 + extra_cnt;
            // Rank candidate ymm8..15 descending by access weight (tie-break: written regs first).
            u8 cands[8];
            int ncands = 0;
            u16 rem = all_hi;
            while (rem) {
                int best = -1;
                for (int r = 8; r < 16; r++) {
                    if (!(rem & (1u << r)))
                        continue;
                    bool b_wr = (ymm_wr_any & (1u << r)) != 0;
                    bool cur_wr = best >= 0 && ((ymm_wr_any & (1u << best)) != 0);
                    if (best < 0 || ymm_freq[r] > ymm_freq[best] ||
                        (ymm_freq[r] == ymm_freq[best] && b_wr && !cur_wr))
                        best = r;
                }
                if (best < 0)
                    break;
                cands[ncands++] = (u8)best;
                rem &= (u16)~(1u << best);
            }
            int try_max = ncands < pool_slots ? ncands : pool_slots;
            int chosen_need = 0;
            for (int k = try_max; k >= 1; k--) {
                u16 rmask = 0;
                for (int j = 0; j < k; j++)
                    rmask |= (u16)(1u << cands[j]);
                int max_unres = 0;
                for (int i = 0; i < bcnt; i++) {
                    int un = __builtin_popcount((unsigned)(insn_hi_any[i] & ~rmask));
                    if (un > max_unres)
                        max_unres = un;
                }
                if (k + max_unres <= pool_slots) {
                    res_ymm_cnt = k;
                    chosen_need = k + max_unres;
                    for (int j = 0; j < k; j++) {
                        res_ymm_regs[j] = cands[j];
                        if (ymm_wr_any & (1u << cands[j]))
                            res_ymm_wr_mask |= (u8)(1u << j);
                    }
                    break;
                }
            }
            // Trim any unused borrowed XMM registers so Preheader/exit emit zero unnecessary saves/restores.
            while (borrow_cnt > 0 && chosen_need <= 4 + extra_cnt - 1) {
                extra_cnt--;
                borrow_cnt--;
            }
            if (res_ymm_cnt == 0) {
                extra_cnt = 0;
                borrow_cnt = 0;
            }
        } else {
            // Legacy Round-1 fallback (when LC_HVDBT_T2_NO_MEM_YMM=1): RO pins + mem-free RW preload.
            u16 ro_mask = (u16)(ymm_rd256 & ~ymm_wr_any & 0xFF00u);
            u16 rw_mask = (u16)(ymm_rd256 & ymm_wr_any & 0xFF00u);
            int max_pins = 0;
            if (ro_mask) {
                if (total_hi <= 4) max_pins = 4;
                else if (!has_4vec_blend) max_pins = 1;
            }
            while (ro_pin_cnt < max_pins && ro_mask) {
                int best = -1;
                for (int r = 8; r < 16; r++) {
                    if (!(ro_mask & (1u << r)))
                        continue;
                    if (best < 0 || ymm_freq[r] > ymm_freq[best])
                        best = r;
                }
                if (best < 0)
                    break;
                ro_pin_regs[ro_pin_cnt++] = (u8)best;
                ro_mask &= (u16)~(1u << best);
            }
            if (!has_memop && all_hi_fit_pool && backedge_cnt == 1) {
                for (int r = 8; r < 16 && ro_pin_cnt + rw_preload_cnt < 4; r++) {
                    if (rw_mask & (1u << r))
                        rw_preload_regs[rw_preload_cnt++] = (u8)r;
                }
            }
        }
    }
    if (x87_plan.active && x87_plan.borrow_cnt > 0) {
        for (u8 j = 0; j < x87_plan.borrow_cnt && borrow_cnt < (int)T2_MAX_BORROW_XMM; j++)
            borrow_vregs[borrow_cnt++] = x87_plan.borrow_vreg[j];
    }

    // Decide unroll factor with branch-density gating so branchy state machines (e.g. 7z LZMA bit-trees)
    // never blow up Apple Silicon L1I/BTB while tight arithmetic/IV/SIMD/x87 loops unroll 4x or 2x.
    const Insn *latch = &body[bcnt - 1];
    bool clean_latch = !is_acyclic && (backedge_cnt == 1) && (b_kind[bcnt - 1] == T2_K_NORMAL) &&
                       (b_tgt[bcnt - 1] == -2) &&
                       (latch->op == OP_JMP || latch->op == OP_JCC ||
                        (latch->op == OP_JRCXZ && latch->sub == 2 && !latch->addr16));
    int internal_br_cnt = 0;
    int side_exit_cnt = 0;
    for (int i = 0; i < bcnt - 1; i++) {
        const Insn *bi = &body[i];
        if (b_kind[i] == T2_K_NORMAL &&
            (bi->op == OP_JCC || bi->op == OP_JRCXZ || bi->op == OP_JMP) &&
            b_tgt[i] >= 0)
            internal_br_cnt++;
        if (b_tgt[i] == -1 || b_fall[i] == -1 || b_kind[i] == T2_K_COLD_EXIT)
            side_exit_cnt++;
    }
    int copies = 1;
    if (clean_latch && !has_inner) {
        if (prio_max) {
            if (!t2_no_unroll4 && ic_inlined == 0 && ic_direct == 0 &&
                internal_br_cnt == 0 && side_exit_cnt <= 1 &&
                (bcnt <= 24 || (touched_vecs != 0 && bcnt <= 40)) &&
                est_words * 4 <= (T2_MAX_CODE_WORDS - 2048) && bcnt * 4 <= T2_MAX_UNROLL_INSNS)
                copies = 4;
            else if (internal_br_cnt <= 2 && side_exit_cnt <= 2 &&
                     !(tr_compat && d->legacy32 && touched_vecs == 0 && bcnt >= 32 && internal_br_cnt >= 2) &&
                     bcnt <= (touched_vecs != 0 ? 128 : 48) &&
                     est_words * 2 <= (T2_MAX_CODE_WORDS - 2048) && bcnt * 2 <= T2_MAX_UNROLL_INSNS)
                copies = 2;
        } else {
            if (!t2_no_unroll4 && ic_inlined == 0 && ic_direct == 0 &&
                internal_br_cnt == 0 && side_exit_cnt <= 1 &&
                (bcnt <= 10 || (x87_cnt > 0 && bcnt <= 24)) &&
                est_words * 4 <= 2048 && bcnt * 4 <= T2_MAX_UNROLL_INSNS)
                copies = 4;
            else if (internal_br_cnt <= 2 && side_exit_cnt <= 2 &&
                     !(tr_compat && d->legacy32 && touched_vecs == 0 && bcnt >= 32 && internal_br_cnt >= 2) &&
                     bcnt <= (touched_vecs != 0 ? 96 : 36) &&
                     est_words * 2 <= 2400 && bcnt * 2 <= T2_MAX_UNROLL_INSNS)
                copies = 2;
        }
    }
    bool dirty_ymm_boost = !has_memop && all_ymm_safe && ((ymm_wr_any & 0xFF00u) != 0);

    // ---- Pass 2: Build Unrolled IR & Explicit CFG ----
    Insn ulist[T2_MAX_UNROLL_INSNS];
    u8 u_kind[T2_MAX_UNROLL_INSNS];
    int u_tgt[T2_MAX_UNROLL_INSNS];      // >=0 internal idx, -2 backedge to loop_hdr (idx 0), -1 external
    int u_fall[T2_MAX_UNROLL_INSNS];     // >=0 internal idx, -2 backedge to 0, -1 external, -3 none
    u64 u_ext_tgt[T2_MAX_UNROLL_INSNS];
    u64 u_ext_fall[T2_MAX_UNROLL_INSNS];
    u64 u_ic_target[T2_MAX_UNROLL_INSNS];
    bool u_is_target[T2_MAX_UNROLL_INSNS];
    bool u_iter0_jrcxz_inv[T2_MAX_UNROLL_INSNS];
    bool u_skip_nop[T2_MAX_UNROLL_INSNS];
    bool u_in_callee[T2_MAX_UNROLL_INSNS];

    int ucnt = bcnt * copies;
    memset(u_is_target, 0, (size_t)ucnt * sizeof(bool));
    memset(u_iter0_jrcxz_inv, 0, (size_t)ucnt * sizeof(bool));
    memset(u_skip_nop, 0, (size_t)ucnt * sizeof(bool));
    memset(u_in_callee, 0, (size_t)ucnt * sizeof(bool));
    memset(u_ic_target, 0, (size_t)ucnt * sizeof(u64));

    for (int c = 0; c < copies; c++) {
        int base = c * bcnt;
        for (int j = 0; j < bcnt; j++) {
            int idx = base + j;
            ulist[idx] = body[j];
            u_kind[idx] = b_kind[j];
            u_in_callee[idx] = b_in_callee[j];
            u_ic_target[idx] = b_ic_target[j];
            Insn *in = &ulist[idx];
            u_tgt[idx] = -3;
            u_fall[idx] = -3;
            u_ext_tgt[idx] = 0;
            u_ext_fall[idx] = 0;

            bool is_mid_latch = (copies > 1) && (c < copies - 1) && (j == bcnt - 1);
            if (is_mid_latch) {
                int next_iter = (c + 1) * bcnt;
                if (in->op == OP_JMP) {
                    // Eliminate intermediate backedge JMP completely: fall straight into next copy!
                    u_skip_nop[idx] = true;
                    in->op = OP_NOP;
                    in->reads = 0;
                    in->writes = 0;
                    u_fall[idx] = next_iter;
                } else if (in->op == OP_JCC) {
                    // Invert condition to exit on !cc, falling straight through into next copy!
                    in->cc ^= 1;
                    in->reads = cc_reads[in->cc];
                    u_tgt[idx] = -1;
                    u_ext_tgt[idx] = body[j].next; // loop exit RIP
                    u_fall[idx] = next_iter;
                } else {
                    // OP_JRCXZ sub==2 (loop): decrement rcx/ecx and cbz -> exit, falling into next copy!
                    u_iter0_jrcxz_inv[idx] = true;
                    u_tgt[idx] = -1;
                    u_ext_tgt[idx] = body[j].next;
                    u_fall[idx] = next_iter;
                }
                continue;
            }

            if (b_tgt[j] >= 0) {
                u_tgt[idx] = base + b_tgt[j];
                u_is_target[base + b_tgt[j]] = true;
            } else {
                u_tgt[idx] = b_tgt[j];
                u_ext_tgt[idx] = b_ext_tgt[j];
            }
            if (b_fall[j] >= 0) {
                u_fall[idx] = base + b_fall[j];
                if (b_fall[j] != j + 1)
                    u_is_target[base + b_fall[j]] = true;
            } else {
                u_fall[idx] = b_fall[j];
                u_ext_fall[idx] = b_ext_fall[j];
            }
            if (j > 0 && b_fall[j - 1] != j)
                u_is_target[idx] = true;
        }
    }

    // ---- Pass 3: Cross-Backedge Fixed-Point Flag Liveness (with multi-page exit peek) ----
    u8 ext_tgt_live[T2_MAX_UNROLL_INSNS];
    u8 ext_fall_live[T2_MAX_UNROLL_INSNS];
    int u_orig_body_idx[T2_MAX_UNROLL_INSNS];
    int u_copy_idx[T2_MAX_UNROLL_INSNS];
    T2IvFixup u_iv_fix[T2_MAX_UNROLL_INSNS];
    bool u_sched_no_pcmap[T2_MAX_UNROLL_INSNS];
    u64 u_sched_pcm_rip[T2_MAX_UNROLL_INSNS];
    for (int i = 0; i < ucnt; i++) {
        ext_tgt_live[i] = u_tgt[i] == -1 ? t2_peek_exit_flags(u_ext_tgt[i], snaps, snap_cnt) : F_ARITH;
        ext_fall_live[i] = u_fall[i] == -1 ? t2_peek_exit_flags(u_ext_fall[i], snaps, snap_cnt) : F_ARITH;
        u_orig_body_idx[i] = i % bcnt;
        u_copy_idx[i] = i / bcnt;
        u_iv_fix[i].cnt = 0;
        u_sched_no_pcmap[i] = false;
        u_sched_pcm_rip[i] = ulist[i].rip;
    }
    tr_t2_clear_snapshot();

    u8 live_after[T2_MAX_UNROLL_INSNS];
    u8 live_before[T2_MAX_UNROLL_INSNS];
    t2_run_liveness(ulist, u_kind, u_tgt, u_fall, u_skip_nop, ext_tgt_live, ext_fall_live, ucnt, live_after, live_before);

    // ---- Shared Body Analysis (GPR RW masks, post-dominance, S5 availability) ----
    bool body_loop_ok = !is_acyclic && !tr_precise_flags;
    u16 gpr_written = 0;
    u16 gpr_used = 0;
    for (int i = 0; i < bcnt; i++) {
        if (b_kind[i] == T2_K_IC_CALL_DIRECT || b_kind[i] == T2_K_CALLI_L1 || b_kind[i] == T2_K_CALL_DIRECT) {
            body_loop_ok = false;
            break;
        }
        if (b_kind[i] == T2_K_IC_CALL_INLINE || b_kind[i] == T2_K_IC_JMPI) {
            if (!tr_compat)
                gpr_used |= t2_insn_used_gprs(&body[i]);
            if (b_kind[i] == T2_K_IC_CALL_INLINE)
                gpr_written |= (u16)(1u << 4);
            continue;
        }
        if (b_kind[i] != T2_K_NORMAL)
            continue;
        const Insn *in = &body[i];
        if (in->lock || in->op == OP_FENCE || in->op == OP_PUSH || in->op == OP_POP) {
            body_loop_ok = false;
            break;
        }
        gpr_written |= t2_insn_written_gprs(in);
        if (!tr_compat)
            gpr_used |= t2_insn_used_gprs(in);
    }
    bool body_uncond[T2_MAX_BODY_INSNS];
    memset(body_uncond, 0, (size_t)bcnt * sizeof(bool));
    {
        bool saw_exit = false;
        int max_fwd = -1;
        for (int i = 0; i < bcnt; i++) {
            body_uncond[i] = (!saw_exit && i >= max_fwd);
            if (b_kind[i] == T2_K_COLD_EXIT || b_kind[i] == T2_K_IC_CALL_DIRECT ||
                b_kind[i] == T2_K_IC_CALL_INLINE || b_kind[i] == T2_K_IC_JMPI ||
                b_kind[i] == T2_K_CALLI_L1 || b_kind[i] == T2_K_CALL_DIRECT) {
                saw_exit = true;
                continue;
            }
            const Insn *in = &body[i];
            if (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP) {
                if (b_tgt[i] == -2) {
                    if (in->op == OP_JMP)
                        saw_exit = true;
                } else if (b_tgt[i] == -1) {
                    saw_exit = true;
                } else if (b_tgt[i] >= 0 && b_tgt[i] <= i) {
                    if (in->op == OP_JMP)
                        saw_exit = true;
                } else if (b_tgt[i] > i && b_tgt[i] > max_fwd) {
                    max_fwd = b_tgt[i];
                }
            }
            if (b_fall[i] == -1)
                saw_exit = true;
            else if (b_fall[i] > i + 1 && b_fall[i] > max_fwd)
                max_fwd = b_fall[i];
        }
    }
    bool s5_free = body_loop_ok;
    u8 cold64_phys[8];
    int cold64_cnt = 0;
    if (!tr_compat && body_loop_ok) {
        for (int i = 0; s5_free && i < ucnt; i++) {
            if (!u_skip_nop[i] && u_kind[i] == T2_K_NORMAL && t2_insn_uses_s5(&ulist[i], live_after[i]))
                s5_free = false;
        }
        if (!t2_no_borrow64) {
            // Borrow only provably unused R15..R8 (no x86 insn implicitly accesses R8..R15).
            for (int r = 15; r >= 8; r--) {
                if (!(gpr_used & (1u << r)))
                    cold64_phys[cold64_cnt++] = (u8)r;
            }
        }
    }

    // ---- Pass 3B: Guarded Stack-Slot Register Promotion ----
    // 64-bit: {S5, S4} (if free, zero save/restore) + up to 6 cold unused R8..R15 (saved in EngineCtx.t2_saved_gpr[]);
    // legacy32: {x10..x15} (6 zero-save slots; x8/x9 reserved for resident x87);
    // WOW64 long-mode compat: {x10..x15, x8, x9} (up to 8 borrowed slots saved in EngineCtx.t2_saved_gpr[] + T2TrapMeta).
    T2StkSlot stk_slots[T2_MAX_STK_SLOTS_32];
    int stk_cnt = 0;
    u8 stk_base = 0;
    u8 stk_dirty_mask = 0;
    bool borrow_gpr = false;
    T2GuardExpr pre_guards[T2_MAX_PRE_GUARDS];
    int pre_guard_cnt = 0;
    T2GuardExpr iter_guards[T2_MAX_ITER_GUARDS];
    int iter_guard_cnt = 0;
    bool stk_need_same_page = false;
    i64 stk_min_disp = 0, stk_max_end = 0;
    bool body_stk_chk[T2_MAX_BODY_INSNS];
    memset(body_stk_chk, 0, sizeof body_stk_chk);

    if (!is_acyclic && !t2_no_stk_promo && !tr_precise_flags && body_loop_ok) {
        bool compat_gpr = tr_compat;
        bool compat_borrow = tr_compat && !d->legacy32;
        if (compat_gpr || s5_free || cold64_cnt > 0) {
            u32 inner_gpr_written = 0;
            if (has_inner) {
                for (int m = 0; m < inner_cnt; m++) {
                    for (int i = inner_h[m]; i <= inner_t[m]; i++) {
                        if (b_kind[i] == T2_K_NORMAL)
                            inner_gpr_written |= t2_insn_written_gprs(&body[i]);
                    }
                }
            }

            // Try RSP (4) first, then RBP (5).
            const u8 bases[2] = {4, 5};
            for (int bi = 0; bi < 2 && stk_cnt == 0; bi++) {
                u8 cand_base = bases[bi];
                // When leaf calls are inlined, T2_K_INLINE_CALL shifts hardware x4 (RSP) by -ptr_sz inside the callee;
                // disable RSP-based stack promotion so traps/IRQs/exits inside callees never flush slots over the return address.
                if (inlined_calls > 0 && cand_base == 4)
                    continue;
                if (gpr_written & (1u << cand_base))
                    continue;
                // Reject base if any instruction performs indexed addressing through cand_base.
                bool indexed_base = false;
                for (int i = 0; i < bcnt; i++) {
                    if (b_kind[i] != T2_K_NORMAL)
                        continue;
                    const Insn *in = &body[i];
                    if (in->memop && !in->riprel && !in->no_index &&
                        ((!in->no_base && in->base == cand_base) || in->index == cand_base)) {
                        indexed_base = true;
                        break;
                    }
                }
                if (indexed_base)
                    continue;

                // Gather candidate [cand_base + disp] slots.
                struct {
                    i64 disp;
                    u8 sz;
                    int reads, writes;
                    int uncond_reads, uncond_writes;
                    bool bad;
                } cands[16];
                int ncand = 0;
                for (int i = 0; i < bcnt; i++) {
                    if (b_kind[i] != T2_K_NORMAL)
                        continue;
                    if (b_in_callee[i] && cand_base == 4)
                        continue;
                    const Insn *in = &body[i];
                    if (!in->memop || in->rm_reg || in->riprel || in->no_base || !in->no_index ||
                        in->seg || t2_addr32_bad(in) || in->addr16 || in->base != cand_base)
                        continue;
                    // When leaf calls are inlined, T2_K_INLINE_CALL writes [esp - ptr_sz]; keep caller slots at disp >= 0.
                    if (inlined_calls > 0 && cand_base == 4 && in->disp < 0)
                        continue;
                    bool rd = false, wr = false;
                    if (!t2_stk_op_supported(in, &rd, &wr))
                        continue;
                    u8 msz = (u8)(in->op == OP_MOVSX ? in->srcsz : in->sz);
                    int found = -1;
                    for (int k = 0; k < ncand; k++) {
                        if (cands[k].disp == in->disp && cands[k].sz == msz) { found = k; break; }
                    }
                    if (found < 0 && ncand < 16) {
                        found = ncand++;
                        cands[found].disp = in->disp;
                        cands[found].sz = msz;
                        cands[found].reads = cands[found].writes = 0;
                        cands[found].uncond_reads = cands[found].uncond_writes = 0;
                        cands[found].bad = false;
                    }
                    if (found >= 0) {
                        if (rd) { cands[found].reads++; if (body_uncond[i]) cands[found].uncond_reads++; }
                        if (wr) { cands[found].writes++; if (body_uncond[i]) cands[found].uncond_writes++; }
                    }
                }
                if (ncand == 0)
                    continue;

                // Disqualify any candidate overlapping a different-size/different-disp/unsupported access on cand_base (incl. shifted callee ESP).
                i64 call_stk_adj = tr_compat ? 4 : 8;
                for (int i = 0; i < bcnt; i++) {
                    if (b_kind[i] != T2_K_NORMAL)
                        continue;
                    const Insn *in = &body[i];
                    if (!in->memop || in->rm_reg || in->riprel || in->no_base || !in->no_index ||
                        in->seg || t2_addr32_bad(in) || in->addr16 || in->base != cand_base)
                        continue;
                    bool rd = false, wr = false;
                    bool supp = !(b_in_callee[i] && cand_base == 4) && t2_stk_op_supported(in, &rd, &wr);
                    int msz = supp ? (in->op == OP_MOVSX ? in->srcsz : in->sz) : t2_mem_access_bytes(in);
                    i64 eff_d = (b_in_callee[i] && cand_base == 4) ? (in->disp - call_stk_adj) : in->disp;
                    i64 lo = eff_d, hi = eff_d + msz;
                    for (int k = 0; k < ncand; k++) {
                        i64 clo = cands[k].disp, chi = cands[k].disp + cands[k].sz;
                        if (lo < chi && hi > clo) {
                            if (!supp || lo != clo || msz != cands[k].sz)
                                cands[k].bad = true;
                        }
                    }
                }

                // Zero speculative #PF filter + benefit filter; pick up to 8 slots (WOW64 borrowed x10..x15,x8,x9),
                // 6 slots (legacy32 free x10..x15), or 64-bit ({S5,S4} if free + up to 6 cold unused R15..R8, cap 6).
                static const u8 compat_phys[T2_MAX_STK_SLOTS_32] = {10, 11, 12, 13, 14, 15, 8, 9};
                u8 phys_pool[T2_MAX_STK_SLOTS_32 + 2];
                int pool_cnt = 0;
                int max_stk = 0;
                int s4_pool_idx = -1;
                if (compat_gpr) {
                    max_stk = compat_borrow ? (int)T2_MAX_STK_SLOTS_32 : 6;
                    for (int p = 0; p < max_stk; p++)
                        phys_pool[pool_cnt++] = compat_phys[p];
                } else {
                    if (s5_free) {
                        phys_pool[pool_cnt++] = S5;
                        s4_pool_idx = pool_cnt;
                        phys_pool[pool_cnt++] = S4;
                    }
                    for (int p = 0; p < cold64_cnt && pool_cnt < (int)T2_MAX_STK_SLOTS_32 + 1; p++)
                        phys_pool[pool_cnt++] = cold64_phys[p];
                    max_stk = pool_cnt < 6 ? pool_cnt : 6;
                    if (max_stk > (int)T2_MAX_STK_SLOTS_32)
                        max_stk = (int)T2_MAX_STK_SLOTS_32;
                }
                T2StkSlot picked[T2_MAX_STK_SLOTS_32];
                int npick = 0;
                bool have_uncond_wr = false;
                bool cand_need_same_page = false;
                for (int pass = 0; pass < 2 && npick < max_stk; pass++) {
                    if (pass == 1 && !have_uncond_wr)
                        break;
                    for (; npick < max_stk; ) {
                        int best = -1, best_score = 0;
                        for (int k = 0; k < ncand; k++) {
                            if (cands[k].bad)
                                continue;
                            // Pass 0: require unconditional access. Pass 1: allow cond-write slots with uncond_reads
                            // on the same 4KB page when an uncond-write slot already proved stack page writability.
                            if (pass == 0) {
                                if (cands[k].writes > 0) {
                                    if (cands[k].uncond_writes == 0)
                                        continue;
                                } else {
                                    if (cands[k].uncond_reads == 0)
                                        continue;
                                }
                            } else {
                                if (cands[k].writes == 0 || cands[k].uncond_writes > 0 || cands[k].uncond_reads == 0)
                                    continue;
                            }
                            int total = cands[k].reads + cands[k].writes;
                            if (total < 2 && cands[k].writes == 0 && copies <= 1 && !(tr_compat && d->legacy32))
                                continue;
                            // Must not overlap already-picked slots.
                            bool ov = false;
                            i64 nlo = cands[k].disp, nhi = cands[k].disp + cands[k].sz;
                            for (int p = 0; p < npick; p++) {
                                if (picked[p].disp == cands[k].disp && picked[p].sz == cands[k].sz)
                                    ov = true;
                                if (cands[k].disp < picked[p].disp + picked[p].sz &&
                                    cands[k].disp + cands[k].sz > picked[p].disp)
                                    ov = true;
                                if (picked[p].disp < nlo) nlo = picked[p].disp;
                                if (picked[p].disp + picked[p].sz > nhi) nhi = picked[p].disp + picked[p].sz;
                            }
                            if (ov || (pass == 1 && (nhi - nlo) > 512))
                                continue;
                            int score = cands[k].writes * 3 + cands[k].reads * 2;
                            if (score > best_score) {
                                best_score = score;
                                best = k;
                            }
                        }
                        if (best < 0)
                            break;
                        picked[npick].disp = cands[best].disp;
                        picked[npick].sz = cands[best].sz;
                        picked[npick].writes = cands[best].writes > 0;
                        picked[npick].is_licm_borrow = false;
                        picked[npick].accesses = cands[best].reads + cands[best].writes;
                        picked[npick].phys = phys_pool[npick];
                        if (cands[best].uncond_writes > 0)
                            have_uncond_wr = true;
                        if (pass == 1)
                            cand_need_same_page = true;
                        npick++;
                    }
                }
                if (npick == 0)
                    continue;

                // When S4 (x24) was assigned in 64-bit mode, verify S4 is free across non-promoted instructions;
                // if clobbered, substitute the next unused cold GPR instead of losing the slot!
                if (!compat_gpr && s4_pool_idx >= 0 && npick > s4_pool_idx) {
                    bool s4_free = true;
                    for (int i = 0; s4_free && i < ucnt; i++) {
                        if (u_skip_nop[i] || u_kind[i] != T2_K_NORMAL)
                            continue;
                        bool prom = t2_match_stk_slot(&ulist[i], cand_base, picked, npick) >= 0;
                        if (t2_insn_uses_s4(&ulist[i], live_after[i], prom))
                            s4_free = false;
                    }
                    if (!s4_free) {
                        if (npick < pool_cnt) {
                            picked[s4_pool_idx].phys = phys_pool[npick];
                        } else {
                            if (s4_pool_idx < npick - 1)
                                picked[s4_pool_idx].phys = picked[npick - 1].phys;
                            npick--;
                        }
                    }
                }
                if (npick == 0)
                    continue;

                // Sound alias analysis for ALL non-promoted stores (plus non-promoted loads if any slot is dirty).
                i64 c_min_d = picked[0].disp, c_max_e = picked[0].disp + picked[0].sz;
                bool has_dirty_stk = false;
                for (int p = 0; p < npick; p++) {
                    if (picked[p].disp < c_min_d) c_min_d = picked[p].disp;
                    if (picked[p].disp + picked[p].sz > c_max_e) c_max_e = picked[p].disp + picked[p].sz;
                    if (picked[p].writes)
                        has_dirty_stk = true;
                }
                T2GuardExpr pg[T2_MAX_PRE_GUARDS], ig[T2_MAX_ITER_GUARDS];
                int pg_cnt = 0, ig_cnt = 0;
                bool cand_stk_chk[T2_MAX_BODY_INSNS];
                memset(cand_stk_chk, 0, (size_t)bcnt * sizeof(bool));
                int cand_chk_cnt = 0;
                bool can_inline_chk = (c_min_d >= -1024 && c_max_e <= 1024 && (c_max_e - c_min_d + 32) <= 1024);
                bool alias_ok = true;
                for (int i = 0; i < bcnt && alias_ok; i++) {
                    if (b_kind[i] != T2_K_NORMAL && b_kind[i] != T2_K_IC_CALL_INLINE && b_kind[i] != T2_K_IC_JMPI)
                        continue;
                    const Insn *in = &body[i];
                    if (!in->memop || in->op == OP_PREFETCH || in->op == OP_CLFLUSH)
                        continue;
                    bool is_ic_load = (b_kind[i] == T2_K_IC_CALL_INLINE || b_kind[i] == T2_K_IC_JMPI);
                    if (!has_dirty_stk && (is_ic_load || !t2_insn_stores_mem(in)))
                        continue;
                    if (!is_ic_load && !(b_in_callee[i] && cand_base == 4) && t2_match_stk_slot(in, cand_base, picked, npick) >= 0)
                        continue;
                    i64 chk_disp = (b_in_callee[i] && !in->no_base && in->base == 4)
                                       ? (in->disp - call_stk_adj)
                                       : in->disp;
                    bool site_ok = true;
                    if (!in->riprel && in->no_base && in->no_index && !in->seg && !t2_addr32_bad(in) && !in->addr16) {
                        u64 abs_pg = (tr_compat ? (u64)(u32)chk_disp : (u64)chk_disp) & ~0xFFFULL;
                        if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){0xFF, 0xFF, 0, cand_base, abs_pg, 0}))
                            site_ok = false;
                    } else if (!in->riprel && in->no_base && !in->no_index && !in->seg &&
                               !t2_addr32_bad(in) && !in->addr16 && chk_disp >= -1024 && chk_disp <= 1024 &&
                               in->index != cand_base) {
                        u8 idx = in->index, sc = in->scale;
                        if (!(gpr_written & (1u << idx))) {
                            if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){0xFF, idx, sc, cand_base, 0, 0}))
                                site_ok = false;
                        } else {
                            i64 stride = 0;
                            if ((has_inner && (inner_gpr_written & (1u << idx))) ||
                                !t2_gpr_bounded_stride(body, bcnt, idx, &stride) ||
                                (stride << sc) * copies > 2048 ||
                                !t2_add_guard_unique(ig, &ig_cnt, 4, (T2GuardExpr){0xFF, idx, sc, cand_base, 0, 0}))
                                site_ok = false;
                        }
                    } else if (!in->riprel && !in->no_base && in->no_index && !in->seg && !t2_addr32_bad(in) && !in->addr16) {
                        if (in->base == cand_base)
                            continue; // already verified non-overlapping with picked[] above
                        if (chk_disp < -1024 || chk_disp > 1024) {
                            site_ok = false;
                        } else {
                            u8 rb = in->base;
                            if (!(gpr_written & (1u << rb))) {
                                if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){rb, 0xFF, 0, cand_base, 0, 0}))
                                    site_ok = false;
                            } else {
                                i64 stride = 0;
                                if ((has_inner && (inner_gpr_written & (1u << rb))) ||
                                    !t2_gpr_bounded_stride(body, bcnt, rb, &stride) || stride * copies > 2048 ||
                                    !t2_add_guard_unique(ig, &ig_cnt, 4, (T2GuardExpr){rb, 0xFF, 0, cand_base, 0, 0}))
                                    site_ok = false;
                            }
                        }
                    } else if (!in->riprel && !in->no_base && !in->no_index && !in->seg &&
                               !t2_addr32_bad(in) && !in->addr16 && chk_disp >= -1024 && chk_disp <= 1024 &&
                               in->base != cand_base && in->index != cand_base &&
                               !(gpr_written & (1u << in->base))) {
                        u8 rb = in->base, idx = in->index, sc = in->scale;
                        if (!(gpr_written & (1u << idx))) {
                            if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){rb, idx, sc, cand_base, 0, 0}))
                                site_ok = false;
                        } else {
                            i64 stride = 0;
                            if ((has_inner && (inner_gpr_written & (1u << idx))) ||
                                !t2_gpr_bounded_stride(body, bcnt, idx, &stride) ||
                                (stride << sc) * copies > 2048 ||
                                !t2_add_guard_unique(ig, &ig_cnt, 4, (T2GuardExpr){rb, idx, sc, cand_base, 0, 0}))
                                site_ok = false;
                        }
                    } else {
                        site_ok = false;
                    }
                    if (!site_ok) {
                        if (can_inline_chk && b_kind[i] == T2_K_NORMAL && !b_in_callee[i] &&
                            !in->riprel && !in->seg && !t2_addr32_bad(in) && !in->addr16 && !in->vsib &&
                            in->op != OP_PUSH && in->op != OP_POP && in->op != OP_STRING && cand_chk_cnt < 8) {
                            cand_stk_chk[i] = true;
                            cand_chk_cnt++;
                        } else {
                            alias_ok = false;
                        }
                    }
                }
                if (!alias_ok)
                    continue;

                stk_base = cand_base;
                stk_cnt = npick;
                borrow_gpr = compat_borrow;
                stk_need_same_page = cand_need_same_page;
                stk_min_disp = c_min_d;
                stk_max_end = c_max_e;
                memcpy(body_stk_chk, cand_stk_chk, (size_t)bcnt * sizeof(bool));
                for (int k = 0; k < npick; k++) {
                    stk_slots[k] = picked[k];
                    if (picked[k].writes)
                        stk_dirty_mask |= (u8)(1u << k);
                    if (!compat_gpr && picked[k].phys < 16U)
                        borrow_gpr = true;
                }
                pre_guard_cnt = pg_cnt;
                for (int g = 0; g < pg_cnt; g++) pre_guards[g] = pg[g];
                iter_guard_cnt = ig_cnt;
                for (int g = 0; g < ig_cnt; g++) iter_guards[g] = ig[g];
            }
        }
    }

    // ---- Pass 3B-LICM: Loop-Invariant Vector Constant/Broadcast & Pointer Load Hoisting ----
    T2LicmVec licm_vecs[T2_MAX_LICM_VEC];
    int licm_vec_cnt = 0;
    T2LicmPtr licm_ptrs[T2_MAX_LICM_PTR];
    int licm_ptr_cnt = 0;
    u8 licm_ptr_phys_of_gpr[16];
    memset(licm_ptr_phys_of_gpr, 0xFF, sizeof licm_ptr_phys_of_gpr);

    if (!t2_no_licm && !is_acyclic && !has_inner && !tr_precise_flags &&
        x87_cnt == 0 && inlined_calls == 0 && body_loop_ok) {
        // 1) Vector constant / broadcast LICM (into borrowed unused XMM regs backed by T2TrapMeta)
        u16 used_borrow_v = 0;
        for (int j = 0; j < borrow_cnt; j++)
            used_borrow_v |= (u16)(1u << borrow_vregs[j]);
        // Precompute how many instructions in body write each XMM/YMM register.
        int vec_wr_cnt[16];
        memset(vec_wr_cnt, 0, sizeof vec_wr_cnt);
        bool vec_rw_exact = true;
        for (int j = 0; j < bcnt; j++) {
            if (b_kind[j] != T2_K_NORMAL)
                continue;
            u16 rd = 0, wr = 0;
            if (!t2_insn_vec_rw(&body[j], &rd, &wr)) {
                vec_rw_exact = false;
                break;
            }
            for (int r = 0; r < 16; r++)
                if (wr & (1u << r))
                    vec_wr_cnt[r]++;
        }
        for (int j = 0; j < bcnt && licm_vec_cnt < T2_MAX_LICM_VEC && borrow_cnt < (int)T2_MAX_BORROW_XMM; j++) {
            if (b_kind[j] != T2_K_NORMAL || !body_uncond[j])
                continue;
            const Insn *in = &body[j];
            if (!in->memop || in->seg || t2_addr32_bad(in) || in->addr16 || in->vsib || in->lock)
                continue;
            bool is_riprel = in->riprel;
            bool is_inv_base = !in->riprel && !in->no_base && in->no_index &&
                               in->disp >= -1024 && in->disp <= 1024 &&
                               !(gpr_written & (1u << in->base));
            if (!is_riprel && !is_inv_base)
                continue;
            u8 dst_v = 0, dst_b = 0, mem_b = 0, bcast_eb = 0;
            bool is_bcast = false, is_sse_ld = false;
            if (in->op == OP_EXT) {
                if (!ext_insn_is_licm_vec_const(in, &dst_v, &dst_b, &mem_b, &is_bcast, &bcast_eb))
                    continue;
                if (dst_b == 32 && !ext_avx_is_active())
                    continue; // preserve SVC_AVX_MODE transition when avx_active == 0
            } else if (in->op == OP_SSE && in->sub == 0 && !in->rm_reg) {
                bool ld = false, vex = false;
                u8 vr = 0, vb = 0;
                if (!t2_classify_simd_ldst(in, &ld, &vr, &vb, &vex) || !ld || vb != 16)
                    continue;
                dst_v = vr; dst_b = 16; mem_b = 16; is_bcast = false; bcast_eb = 0; is_sse_ld = true;
            } else {
                continue;
            }
            int need_vr = (dst_b == 32 && !is_bcast) ? 2 : 1;
            if (borrow_cnt + need_vr > (int)T2_MAX_BORROW_XMM)
                continue;
            // Find free unused guest XMM registers (15..0).
            u8 pick_vr[2] = {0xFF, 0xFF};
            int found_vr = 0;
            for (int r = 15; r >= 0 && found_vr < need_vr; r--) {
                if (!(touched_vecs & (1u << r)) && !(used_borrow_v & (1u << r)))
                    pick_vr[found_vr++] = (u8)r;
            }
            if (found_vr < need_vr)
                continue;
            u8 ref_reg = is_riprel ? 0xFF : in->base;
            i64 ref_disp = is_riprel ? 0 : in->disp;
            u64 ref_pg = is_riprel ? ((in->next + (u64)in->disp) & ~0xFFFULL) : 0ULL;
            if (!t2_collect_licm_alias_guards(body, b_kind, bcnt, copies, gpr_written,
                                              ref_reg, ref_disp, ref_pg,
                                              pre_guards, &pre_guard_cnt, T2_MAX_PRE_GUARDS,
                                              iter_guards, &iter_guard_cnt, T2_MAX_ITER_GUARDS))
                continue;
            for (int k = 0; k < need_vr; k++) {
                borrow_vregs[borrow_cnt++] = pick_vr[k];
                used_borrow_v |= (u16)(1u << pick_vr[k]);
            }
            T2LicmVec *lv = &licm_vecs[licm_vec_cnt++];
            lv->body_idx = j;
            lv->dst_v = dst_v;
            lv->dst_bytes = dst_b;
            lv->mem_bytes = mem_b;
            lv->vr_lo = pick_vr[0];
            lv->vr_hi = is_bcast ? pick_vr[0] : (need_vr == 2 ? pick_vr[1] : pick_vr[0]);
            lv->bcast_eb = bcast_eb;
            lv->is_sse = is_sse_ld;
            lv->is_bcast = is_bcast;
            lv->only_writer = vec_rw_exact && (vec_wr_cnt[dst_v] == 1);
        }

        // 2) Loop-invariant pointer / scalar GPR load LICM (into free S5 or borrowed cold R15..R8)
        bool s5_claimed = !s5_free;
        u16 claimed_cold = 0;
        for (int k = 0; k < stk_cnt; k++) {
            if (stk_slots[k].phys == S5) s5_claimed = true;
            if (stk_slots[k].phys < 16U) claimed_cold |= (u16)(1u << stk_slots[k].phys);
        }
        // Count GPR writes per register across body.
        int gpr_wr_cnt[16];
        memset(gpr_wr_cnt, 0, sizeof gpr_wr_cnt);
        for (int j = 0; j < bcnt; j++) {
            if (b_kind[j] != T2_K_NORMAL)
                continue;
            u16 w = t2_insn_written_gprs(&body[j]);
            for (int r = 0; r < 16; r++)
                if (w & (1u << r))
                    gpr_wr_cnt[r]++;
        }
        // Check if S5 is also safe under F_ARITH (for slow_1x).
        if (!s5_claimed) {
            for (int j = 0; j < bcnt; j++) {
                if (b_kind[j] == T2_K_NORMAL && t2_insn_uses_s5(&body[j], F_ARITH)) {
                    s5_claimed = true;
                    break;
                }
            }
        }
        for (int j = 0; j < bcnt && licm_ptr_cnt < T2_MAX_LICM_PTR; j++) {
            if (b_kind[j] != T2_K_NORMAL || !body_uncond[j])
                continue;
            const Insn *in = &body[j];
            if (!in->memop || in->rm_reg || in->seg || t2_addr32_bad(in) || in->addr16 || in->vsib || in->lock)
                continue;
            if (in->high_reg || in->high_rm || (in->sz != 4 && in->sz != 8))
                continue;
            bool is_mov = (in->op == OP_MOV && in->to_reg && !in->has_imm);
            bool is_alu = (in->op == OP_ALU && in->to_reg && !in->has_imm &&
                           in->sub != ALU_ADC && in->sub != ALU_SBB);
            if (!is_mov && !is_alu)
                continue;
            if (stk_cnt > 0 && t2_match_stk_slot(in, stk_base, stk_slots, stk_cnt) >= 0)
                continue;
            bool is_riprel = in->riprel;
            bool is_inv_base = !in->riprel && !in->no_base && in->no_index &&
                               in->disp >= -1024 && in->disp <= 1024 &&
                               !(gpr_written & (1u << in->base));
            if (!is_riprel && !is_inv_base)
                continue;
            // Pick physical register: S5 first (zero save/restore), else free Legacy32 x10..x15 or borrowed cold GPRs.
            u8 phys = 0xFF;
            bool uses_borrow = false;
            if (!s5_claimed) {
                phys = S5;
            } else if (tr_compat) {
                if (d->legacy32 || stk_cnt < (int)T2_MAX_STK_SLOTS_32) {
                    for (u8 r = 10; r <= 15; r++) {
                        if (!(claimed_cold & (1u << r))) {
                            phys = r;
                            uses_borrow = !d->legacy32;
                            break;
                        }
                    }
                }
            } else if (stk_cnt < (int)T2_MAX_BORROW_GPR) {
                for (int p = 0; p < cold64_cnt; p++) {
                    u8 r = cold64_phys[p];
                    if (!(claimed_cold & (1u << r))) {
                        phys = r;
                        uses_borrow = true;
                        break;
                    }
                }
            }
            if (phys == 0xFF)
                continue;
            u8 ref_reg = is_riprel ? 0xFF : in->base;
            i64 ref_disp = is_riprel ? 0 : in->disp;
            u64 ref_pg = is_riprel ? ((in->next + (u64)in->disp) & ~0xFFFULL) : 0ULL;
            if (!t2_collect_licm_alias_guards(body, b_kind, bcnt, copies, gpr_written,
                                              ref_reg, ref_disp, ref_pg,
                                              pre_guards, &pre_guard_cnt, T2_MAX_PRE_GUARDS,
                                              iter_guards, &iter_guard_cnt, T2_MAX_ITER_GUARDS))
                continue;
            if (phys == S5) {
                s5_claimed = true;
            } else {
                claimed_cold |= (u16)(1u << phys);
                if (uses_borrow) {
                    T2StkSlot *bs = &stk_slots[stk_cnt++];
                    memset(bs, 0, sizeof *bs);
                    bs->disp = 0;
                    bs->sz = tr_compat ? 4 : 8;
                    bs->phys = phys;
                    bs->writes = false;
                    bs->is_licm_borrow = true;
                    borrow_gpr = true;
                }
            }
            T2LicmPtr *lp = &licm_ptrs[licm_ptr_cnt++];
            lp->body_idx = j;
            lp->base = is_riprel ? 0xFF : in->base;
            lp->disp = in->disp;
            lp->riprel = is_riprel;
            lp->sz = in->sz;
            lp->phys = phys;
            lp->dst_gpr = in->reg;
            lp->is_mov = is_mov;
            lp->only_writer = is_mov && (gpr_wr_cnt[in->reg] == 1);
            if (lp->only_writer && in->sz == (tr_compat ? 4 : 8))
                licm_ptr_phys_of_gpr[in->reg] = phys;
        }
    }

    // ---- Pass 2B: Unrolled Induction-Variable (IV) Folding ----
    // Folds constant-step IV updates (add/sub/inc/dec/lea) across copies 0..U-1 into memory/LEA
    // displacements and a single consolidated U*step update, guarded by exact zero-flag same-page
    // and trip-count guards routing boundary/tail iterations to in-block unfolded slow_1x!
    T2FoldIv fold_ivs[T2_MAX_FOLD_IV];
    int fold_iv_cnt = 0;
    T2PageCheck pg_checks[4];
    int pg_check_cnt = 0;
    bool iv_fold_active = false;
    bool iv_counted_latch = false;
    int iv_latch_kind = 0; // 1=dec/jnz, 2=cmp unsigned < / != / <= (step>0), 3=cmp signed < / <= (step>0), 4=cmp > / != (step<0)
    int iv_latch_iv_idx = -1;
    int iv_latch_cmp_pos = -1;
    bool iv_latch_limit_imm = false;
    u8 iv_latch_limit_reg = 0;
    i64 iv_latch_limit_val = 0;
    int iv_fold_first_defer_idx = -1;
    bool ir_modified = false;

    if (!t2_no_iv_fold && copies > 1 && !is_acyclic && !has_inner && inlined_calls == 0 &&
        x87_cnt == 0 && !tr_precise_flags && body_loop_ok) {
        const u8 ptr_sz = tr_compat ? 4 : 8;
        const u8 max_iv_gpr = tr_compat ? 8 : 16;
        // Verify single-BB straight-line body (optional external side-exits only; no internal branches or trapping ops).
        bool iv_body_ok = (b_kind[bcnt - 1] == T2_K_NORMAL && b_tgt[bcnt - 1] == -2 && b_fall[bcnt - 1] == -1 &&
                           (body[bcnt - 1].op == OP_JCC));
        bool has_mid_exit = false;
        int last_memop_idx = -1;
        for (int j = 0; iv_body_ok && j < bcnt; j++) {
            if (b_kind[j] != T2_K_NORMAL) { iv_body_ok = false; break; }
            const Insn *in = &body[j];
            if (in->lock || in->vsib || in->op == OP_DIV || in->op == OP_LDMXCSR || in->op == OP_STMXCSR ||
                in->op == OP_STRING || in->op == OP_XCHG || in->op == OP_XADD ||
                in->op == OP_CMPXCHG || in->op == OP_CMPXCHG8B) {
                iv_body_ok = false; break;
            }
            if (in->memop)
                last_memop_idx = j;
            if (j < bcnt - 1) {
                if (b_fall[j] != j + 1) { iv_body_ok = false; break; }
                if (in->op == OP_JMP) { iv_body_ok = false; break; }
                if (in->op == OP_JCC || in->op == OP_JRCXZ) {
                    if (b_tgt[j] != -1) { iv_body_ok = false; break; }
                    has_mid_exit = true;
                }
            }
        }
        if (iv_body_ok) {
            // Check countable latch pattern (only when no mid-body exits and loop-header entry flags are dead).
            int cand_latch_kind = 0, cand_latch_cmp = -1, cand_latch_u = -1;
            u8 cand_latch_reg = 0xFF, cand_latch_sz = 0, cand_lim_reg = 0;
            bool cand_lim_imm = false;
            i64 cand_lim_val = 0, cand_latch_step = 0;

            if (!has_mid_exit && live_before[0] == 0) {
                const Insn *lat = &body[bcnt - 1];
                // Pattern L1: dec/sub1 r; jnz .loop
                if (bcnt >= 2 && lat->cc == 5) {
                    const Insn *u = &body[bcnt - 2];
                    if (u->op == OP_INCDEC && u->sub == 1 && u->rm_reg && !u->high_rm && (u->sz == 4 || u->sz == 8) && u->rm != 4) {
                        cand_latch_kind = 1; cand_latch_u = bcnt - 2; cand_latch_reg = u->rm; cand_latch_sz = u->sz; cand_latch_step = -1;
                    } else if (u->op == OP_ALU && u->rm_reg && !u->high_rm && !u->to_reg && u->has_imm && (u->sz == 4 || u->sz == 8) && u->rm != 4 &&
                               ((u->sub == ALU_SUB && u->imm == 1) || (u->sub == ALU_ADD && u->imm == -1))) {
                        cand_latch_kind = 1; cand_latch_u = bcnt - 2; cand_latch_reg = u->rm; cand_latch_sz = u->sz; cand_latch_step = -1;
                    }
                }
                // Pattern L2: add/sub/inc/dec/lea r, step; ...; cmp r, limit; jcc .loop
                if (cand_latch_kind == 0 && bcnt >= 3) {
                    const Insn *cm = &body[bcnt - 2];
                    if (cm->op == OP_ALU && cm->sub == ALU_CMP && cm->rm_reg && !cm->high_rm && !cm->to_reg &&
                        (cm->sz == 4 || cm->sz == 8) && cm->rm != 4) {
                        bool lim_ok = false;
                        if (cm->has_imm) {
                            lim_ok = true; cand_lim_imm = true; cand_lim_val = cm->imm;
                        } else if (!cm->high_reg && cm->reg != cm->rm && !(gpr_written & (1u << cm->reg))) {
                            lim_ok = true; cand_lim_imm = false; cand_lim_reg = cm->reg;
                        }
                        if (lim_ok) {
                            u8 lr = cm->rm;
                            int wcnt = 0, wpos = -1;
                            for (int j = 0; j < bcnt - 2; j++) {
                                if (t2_insn_written_gprs(&body[j]) & (1u << lr)) { wcnt++; wpos = j; }
                            }
                            if (wcnt == 1 && wpos > last_memop_idx) {
                                const Insn *u = &body[wpos];
                                i64 st = 0;
                                bool step_ok = false;
                                if (u->op == OP_ALU && u->rm_reg && !u->high_rm && u->rm == lr && !u->to_reg && u->has_imm &&
                                    u->sz == cm->sz && (u->sub == ALU_ADD || u->sub == ALU_SUB)) {
                                    st = (u->sub == ALU_ADD) ? u->imm : -u->imm; step_ok = true;
                                } else if (u->op == OP_INCDEC && u->rm_reg && !u->high_rm && u->rm == lr && u->sz == cm->sz) {
                                    st = (u->sub == 0) ? 1 : -1; step_ok = true;
                                } else if (u->op == OP_LEA && u->reg == lr && u->sz == ptr_sz && cm->sz == ptr_sz && !u->riprel &&
                                           !u->no_base && u->no_index && u->base == lr && !u->seg && !t2_addr32_bad(u) && !u->addr16) {
                                    st = u->disp; step_ok = true;
                                }
                                // Ensure no insn strictly between wpos and bcnt-2 reads flags.
                                bool mid_reads_f = false;
                                for (int k = wpos + 1; k < bcnt - 2; k++)
                                    if (tr_insn_reads(&body[k]) != 0) mid_reads_f = true;
                                if (step_ok && !mid_reads_f && st != 0 && st >= -512 && st <= 512) {
                                    u8 cc = lat->cc;
                                    if (st > 0 && (cc == 2 || cc == 5 || cc == 6)) {
                                        cand_latch_kind = 2;
                                    } else if (st > 0 && (cc == 12 || cc == 14)) {
                                        cand_latch_kind = 3;
                                    } else if (st < 0 && (cc == 7 || cc == 5 || cc == 15)) {
                                        cand_latch_kind = (cc == 15) ? 5 : 4;
                                    }
                                    if (cand_latch_kind != 0) {
                                        cand_latch_u = wpos;
                                        cand_latch_cmp = bcnt - 2;
                                        cand_latch_reg = lr;
                                        cand_latch_sz = cm->sz;
                                        cand_latch_step = st;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Scan candidate IV registers r in 0..max_iv_gpr-1 (excluding RSP/ESP=4).
            for (u8 r = 0; r < max_iv_gpr && fold_iv_cnt < T2_MAX_FOLD_IV; r++) {
                if (r == 4)
                    continue;
                int wcnt = 0, u_pos = -1;
                for (int j = 0; j < bcnt; j++) {
                    if (t2_insn_written_gprs(&body[j]) & (1u << r)) {
                        wcnt++;
                        u_pos = j;
                    }
                }
                if (wcnt != 1 || u_pos <= last_memop_idx)
                    continue;
                const Insn *u = &body[u_pos];
                i64 step = 0;
                u8 iv_sz = 0;
                if (u->op == OP_ALU && u->rm_reg && !u->high_rm && u->rm == r && !u->to_reg && u->has_imm &&
                    (tr_compat ? (u->sz == 4) : (u->sz == 8 || u->sz == 4)) &&
                    (u->sub == ALU_ADD || u->sub == ALU_SUB)) {
                    step = (u->sub == ALU_ADD) ? u->imm : -u->imm;
                    iv_sz = u->sz;
                } else if (u->op == OP_INCDEC && u->rm_reg && !u->high_rm && u->rm == r &&
                           (tr_compat ? (u->sz == 4) : (u->sz == 8 || u->sz == 4))) {
                    step = (u->sub == 0) ? 1 : -1;
                    iv_sz = u->sz;
                } else if (u->op == OP_LEA && u->reg == r && u->sz == ptr_sz && !u->riprel &&
                           !u->no_base && u->no_index && u->base == r && !u->seg && !t2_addr32_bad(u) && !u->addr16) {
                    step = u->disp;
                    iv_sz = ptr_sz;
                } else {
                    continue;
                }
                if (step == 0 || step < -512 || step > 512)
                    continue;
                bool is_latch = (cand_latch_kind != 0 && r == cand_latch_reg && u_pos == cand_latch_u &&
                                 iv_sz == cand_latch_sz && step == cand_latch_step);
                if (!is_latch) {
                    // Non-latch IV: flags written by u_pos must be completely dead across all copies!
                    if ((live_after[u_pos] & u->writes) != 0)
                        continue;
                    if (iv_sz != ptr_sz)
                        continue;
                }
                // Verify EVERY other use of r in body[0..bcnt-1] is either latch CMP or pure address-only (disp fits!).
                bool uses_ok = true;
                int addr_uses = 0;
                for (int j = 0; j < bcnt && uses_ok; j++) {
                    if (j == u_pos)
                        continue;
                    if (is_latch && j == cand_latch_cmp)
                        continue;
                    if (!(t2_insn_used_gprs(&body[j]) & (1u << r)))
                        continue;
                    if (iv_sz != ptr_sz) { uses_ok = false; break; }
                    i64 mult = 0;
                    if (!t2_insn_iv_addr_only(&body[j], r, &mult)) { uses_ok = false; break; }
                    i64 d_end = body[j].disp + (i64)(copies - 1) * step * mult;
                    if (d_end < -1024 || d_end > 2048 || body[j].disp < -1024 || body[j].disp > 2048) {
                        uses_ok = false; break;
                    }
                    addr_uses++;
                }
                if (!uses_ok)
                    continue;
                if (!is_latch && addr_uses == 0)
                    continue; // don't fold unused non-latch IV without memory benefit
                T2FoldIv *iv = &fold_ivs[fold_iv_cnt++];
                iv->reg = r;
                iv->sz = iv_sz;
                iv->u_pos = u_pos;
                iv->step = step;
                iv->is_latch_cnt = is_latch;
                if (is_latch) {
                    iv_counted_latch = true;
                    iv_latch_kind = cand_latch_kind;
                    iv_latch_iv_idx = fold_iv_cnt - 1;
                    iv_latch_cmp_pos = cand_latch_cmp;
                    iv_latch_limit_imm = cand_lim_imm;
                    iv_latch_limit_reg = cand_lim_reg;
                    iv_latch_limit_val = cand_lim_val;
                }
            }

            // Build same-page checks covering EVERY memory access in body[0..bcnt-1] across copies 0..U-1.
            if (fold_iv_cnt > 0) {
                u16 iv_mask = 0;
                for (int m = 0; m < fold_iv_cnt; m++)
                    iv_mask |= (u16)(1u << fold_ivs[m].reg);
                bool pg_ok = true;
                for (int j = 0; j < bcnt && pg_ok; j++) {
                    const Insn *in = &body[j];
                    if (!in->memop)
                        continue;
                    if (in->riprel)
                        continue; // constant VA: copy 0 touches exact same page as copies 1..U-1
                    if (in->seg || t2_addr32_bad(in) || in->addr16 || in->vsib) { pg_ok = false; break; }
                    if (in->no_base && in->no_index)
                        continue; // constant absolute VA
                    u16 ag = t2_insn_addr_gprs(in);
                    if (!(ag & iv_mask)) {
                        // Non-IV memory op: safe iff every address GPR is loop-invariant (not written, or LICM-invariant).
                        for (int r = 0; r < 16; r++) {
                            if ((ag & (1u << r)) && (gpr_written & (1u << r)) && licm_ptr_phys_of_gpr[r] == 0xFF) {
                                pg_ok = false; break;
                            }
                        }
                        continue;
                    }
                    // Address uses at least one folded IV!
                    if (in->no_base) { pg_ok = false; break; }
                    u8 chk_base = in->base;
                    if ((gpr_written & (1u << chk_base)) && !(iv_mask & (1u << chk_base))) {
                        if (licm_ptr_phys_of_gpr[chk_base] != 0xFF)
                            chk_base = licm_ptr_phys_of_gpr[chk_base]; // use Preheader-loaded LICM phys at loop_hdr_arm!
                        else { pg_ok = false; break; }
                    }
                    u8 chk_idx = in->no_index ? 0xFF : in->index;
                    if (chk_idx != 0xFF && (gpr_written & (1u << chk_idx)) && !(iv_mask & (1u << chk_idx))) {
                        if (licm_ptr_phys_of_gpr[chk_idx] != 0xFF)
                            chk_idx = licm_ptr_phys_of_gpr[chk_idx];
                        else { pg_ok = false; break; }
                    }
                    i64 per_iter_delta = 0;
                    for (int m = 0; m < fold_iv_cnt; m++) {
                        if (!in->no_base && in->base == fold_ivs[m].reg)
                            per_iter_delta += fold_ivs[m].step;
                        if (!in->no_index && in->index == fold_ivs[m].reg)
                            per_iter_delta += fold_ivs[m].step << in->scale;
                    }
                    int mb = t2_mem_access_bytes(in);
                    i64 d0 = in->disp;
                    i64 dN = in->disp + (i64)(copies - 1) * per_iter_delta;
                    i64 lo = d0 < dN ? d0 : dN;
                    i64 hi = (d0 > dN ? d0 : dN) + (i64)mb;
                    int found = -1;
                    for (int g = 0; g < pg_check_cnt; g++) {
                        if (pg_checks[g].base == chk_base && pg_checks[g].idx == chk_idx &&
                            (chk_idx == 0xFF || pg_checks[g].scale == in->scale)) {
                            found = g; break;
                        }
                    }
                    if (found < 0) {
                        if (pg_check_cnt >= 4) { pg_ok = false; break; }
                        pg_checks[pg_check_cnt++] = (T2PageCheck){chk_base, chk_idx, in->no_index ? 0 : in->scale, lo, hi};
                    } else {
                        if (lo < pg_checks[found].min_off) pg_checks[found].min_off = lo;
                        if (hi > pg_checks[found].max_end) pg_checks[found].max_end = hi;
                    }
                }
                for (int g = 0; g < pg_check_cnt; g++) {
                    i64 span = pg_checks[g].max_end - pg_checks[g].min_off;
                    if (span <= 0 || span > 2048 || pg_checks[g].min_off < -2048 || pg_checks[g].min_off > 2048)
                        pg_ok = false;
                }
                if (pg_ok) {
                    iv_fold_active = true;
                    ir_modified = true;
                    iv_fold_first_defer_idx = bcnt;
                    for (int m = 0; m < fold_iv_cnt; m++) {
                        if (fold_ivs[m].u_pos < iv_fold_first_defer_idx)
                            iv_fold_first_defer_idx = fold_ivs[m].u_pos;
                    }
                    // Apply IV folding transformation across ulist[0..ucnt-1].
                    for (int c = 0; c < copies; c++) {
                        for (int j = 0; j < bcnt; j++) {
                            int idx = c * bcnt + j;
                            // Record exact pending IV fixups for any side-exit taken from idx.
                            T2IvFixup fx;
                            fx.cnt = 0;
                            for (int m = 0; m < fold_iv_cnt; m++) {
                                i32 dlt = 0;
                                if (j < fold_ivs[m].u_pos)
                                    dlt = (i32)(c * fold_ivs[m].step);
                                else if (c < copies - 1)
                                    dlt = (i32)((c + 1) * fold_ivs[m].step);
                                if (dlt != 0) {
                                    fx.reg[fx.cnt] = fold_ivs[m].reg;
                                    fx.sz[fx.cnt] = fold_ivs[m].sz;
                                    fx.delta[fx.cnt] = dlt;
                                    fx.cnt++;
                                }
                            }
                            u_iv_fix[idx] = fx;

                            // Check if j is a folded IV update.
                            int iv_m = -1;
                            for (int m = 0; m < fold_iv_cnt; m++)
                                if (fold_ivs[m].u_pos == j) { iv_m = m; break; }
                            if (iv_m >= 0) {
                                if (c < copies - 1) {
                                    u_skip_nop[idx] = true;
                                } else {
                                    Insn *in = &ulist[idx];
                                    i64 tot = (i64)copies * fold_ivs[iv_m].step;
                                    if (in->op == OP_ALU) {
                                        in->imm = (in->sub == ALU_ADD) ? tot : -tot;
                                    } else if (in->op == OP_INCDEC) {
                                        in->op = OP_ALU;
                                        in->sub = (tot > 0) ? ALU_ADD : ALU_SUB;
                                        in->has_imm = true;
                                        in->to_reg = false;
                                        in->imm = tot > 0 ? tot : -tot;
                                        in->writes = F_ARITH;
                                    } else if (in->op == OP_LEA) {
                                        in->disp = tot;
                                    }
                                }
                                continue;
                            }
                            // Counted latch elimination: eliminate U-1 intermediate latches/cmps & final cmp;
                            // final latch becomes unconditional JMP back to loop_hdr_arm (rem > U*|step| proven!).
                            if (iv_counted_latch) {
                                if (c < copies - 1 && (j == bcnt - 1 || (iv_latch_cmp_pos >= 0 && j == iv_latch_cmp_pos))) {
                                    u_skip_nop[idx] = true;
                                    continue;
                                }
                                if (c == copies - 1 && iv_latch_cmp_pos >= 0 && j == iv_latch_cmp_pos) {
                                    u_skip_nop[idx] = true;
                                    continue;
                                }
                                if (c == copies - 1 && j == bcnt - 1) {
                                    ulist[idx].op = OP_JMP;
                                    ulist[idx].reads = 0;
                                    ulist[idx].writes = 0;
                                    u_tgt[idx] = -2;
                                    u_fall[idx] = -3;
                                    continue;
                                }
                            }
                            // Fold IV offsets into memory/LEA displacements across all copies 0..U-1
                            // (matching u_iv_fix: j < u_pos sees c*step; j > u_pos sees (c+1)*step for c < copies-1,
                            // and 0 for c == copies-1 where u_pos already applied copies*step).
                            if ((ulist[idx].memop || ulist[idx].op == OP_LEA) && !ulist[idx].riprel) {
                                i64 adj = 0;
                                for (int m = 0; m < fold_iv_cnt; m++) {
                                    i64 dlt = 0;
                                    if (j < fold_ivs[m].u_pos)
                                        dlt = (i64)c * fold_ivs[m].step;
                                    else if (c < copies - 1)
                                        dlt = (i64)(c + 1) * fold_ivs[m].step;
                                    if (!ulist[idx].no_base && ulist[idx].base == fold_ivs[m].reg)
                                        adj += dlt;
                                    if (!ulist[idx].no_index && ulist[idx].index == fold_ivs[m].reg)
                                        adj += dlt << ulist[idx].scale;
                                }
                                ulist[idx].disp += adj;
                            }
                        }
                    }
                } else {
                    fold_iv_cnt = 0;
                    pg_check_cnt = 0;
                    iv_counted_latch = false;
                }
            }
        }
    }

    // Eliminate redundant copy 1..U-1 materializations of single-writer LICM vec/ptr insns on single-BB loops!
    if ((licm_vec_cnt > 0 || licm_ptr_cnt > 0) && copies > 1 && !has_inner && !is_acyclic) {
        bool single_bb_licm = true;
        for (int j = 0; j < bcnt - 1; j++) {
            if (b_kind[j] != T2_K_NORMAL || b_fall[j] != j + 1 ||
                body[j].op == OP_JMP || ((body[j].op == OP_JCC || body[j].op == OP_JRCXZ) && b_tgt[j] >= 0)) {
                single_bb_licm = false;
                break;
            }
        }
        if (single_bb_licm) {
            for (int c = 1; c < copies; c++) {
                for (int k = 0; k < licm_vec_cnt; k++) {
                    if (licm_vecs[k].only_writer) {
                        u_skip_nop[c * bcnt + licm_vecs[k].body_idx] = true;
                        ir_modified = true;
                    }
                }
                for (int k = 0; k < licm_ptr_cnt; k++) {
                    if (licm_ptrs[k].only_writer) {
                        u_skip_nop[c * bcnt + licm_ptrs[k].body_idx] = true;
                        ir_modified = true;
                    }
                }
            }
        }
    }

    // ---- Pass 2C: Intra-Block Safe Load Hoisting / Instruction Scheduling ----
    int sched_hoisted = 0;
    if (!t2_no_sched && !tr_precise_flags && !is_acyclic && x87_cnt == 0 && inlined_calls == 0) {
        int s_lo = 0;
        while (s_lo < ucnt) {
            // Find maximal straight-line non-branching basic-block span [s_lo .. s_hi].
            int s_hi = s_lo;
            while (s_hi < ucnt) {
                if (s_hi > s_lo && u_is_target[s_hi])
                    break;
                if (u_kind[s_hi] != T2_K_NORMAL)
                    break;
                const Insn *in = &ulist[s_hi];
                if (!u_skip_nop[s_hi]) {
                    if (in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP || in->op == OP_CALL ||
                        in->op == OP_CALLI || in->op == OP_RET || in->op == OP_JMPI || in->op == OP_FENCE ||
                        in->op == OP_PUSH || in->op == OP_POP || in->op == OP_X87 || in->op == OP_LDMXCSR ||
                        in->op == OP_STMXCSR || in->lock || in->op >= OP_SYSCALL)
                        break;
                    if (u_fall[s_hi] != s_hi + 1)
                        break;
                }
                s_hi++;
            }
            // Span is [s_lo .. s_hi - 1]
            for (int j = s_lo + 1; j < s_hi; j++) {
                if (u_skip_nop[j])
                    continue;
                // Skip loads already promoted by stack-slot promotion or LICM.
                if (stk_cnt > 0 && t2_match_stk_slot(&ulist[j], stk_base, stk_slots, stk_cnt) >= 0)
                    continue;
                bool is_licm_j = false;
                for (int k = 0; k < licm_vec_cnt; k++)
                    if (u_orig_body_idx[j] == licm_vecs[k].body_idx) is_licm_j = true;
                for (int k = 0; k < licm_ptr_cnt; k++)
                    if (u_orig_body_idx[j] == licm_ptrs[k].body_idx) is_licm_j = true;
                if (is_licm_j)
                    continue;

                bool l_is_vec = false;
                u8 l_dst = 0;
                int l_bytes = 0;
                if (!t2_is_pure_load(&ulist[j], &l_is_vec, &l_dst, &l_bytes))
                    continue;
                u16 l_addr = t2_insn_addr_gprs(&ulist[j]);
                bool l_non_trap = iv_fold_active && (u_copy_idx[j] >= 1);
                if (!l_non_trap)
                    continue;

                // Don't hoist a load that is ALREADY immediately paired with the preceding active load!
                int prev_act = j - 1;
                while (prev_act >= s_lo && u_skip_nop[prev_act])
                    prev_act--;
                if (prev_act >= s_lo) {
                    bool p_vec = false; u8 p_dst = 0; int p_bytes = 0;
                    if (t2_is_pure_load(&ulist[prev_act], &p_vec, &p_dst, &p_bytes) &&
                        p_vec == l_is_vec && p_bytes == l_bytes &&
                        !ulist[prev_act].no_base && !ulist[j].no_base &&
                        ulist[prev_act].base == ulist[j].base && ulist[prev_act].no_index == ulist[j].no_index &&
                        (ulist[j].no_index || (ulist[prev_act].index == ulist[j].index && ulist[prev_act].scale == ulist[j].scale)) &&
                        (ulist[j].disp == ulist[prev_act].disp + l_bytes || ulist[prev_act].disp == ulist[j].disp + l_bytes))
                        continue;
                }

                int best_k = j;
                int active_crossed = 0;
                for (int k = j - 1; k >= s_lo && active_crossed < 6; k--) {
                    if (u_copy_idx[k] != u_copy_idx[j])
                        break;
                    if (u_skip_nop[k])
                        continue;
                    const Insn *m = &ulist[k];
                    if (m->op == OP_DIV || m->op == OP_MUL || m->op == OP_XCHG || m->op == OP_XADD ||
                        m->op == OP_CMPXCHG || m->op == OP_CMPXCHG8B || m->op == OP_STRING ||
                        m->op == OP_PREFETCH || m->op == OP_CLFLUSH)
                        break;
                    // RAW hazard on load's address GPRs
                    if (t2_insn_written_gprs(m) & l_addr)
                        break;
                    // WAR / WAW hazard on load's destination register
                    if (!l_is_vec) {
                        if ((t2_insn_used_gprs(m) | t2_insn_written_gprs(m)) & (1u << l_dst))
                            break;
                    } else {
                        u16 m_vrd = 0, m_vwr = 0;
                        if (!t2_insn_vec_rw(m, &m_vrd, &m_vwr) || ((m_vrd | m_vwr) & (1u << l_dst)))
                            break;
                    }
                    // Memory ordering & fault-safety checks
                    if (t2_insn_stores_mem(m)) {
                        // Only cross a store if provably non-aliasing AND both load and store are COW/fault-safe (copy >= 1).
                        if (!l_non_trap || u_copy_idx[k] < 1)
                            break;
                        if (!t2_mem_provably_disjoint(&ulist[j], l_bytes, m, t2_mem_access_bytes(m)))
                            break;
                    } else if (m->memop) {
                        // Only cross another load m if BOTH are non-trapping (copy >= 1) AND doing so pairs L with
                        // a contiguous same-base load immediately before m (e.g. dot_f64 [rdi+0], [rsi+0], [rdi+8]!).
                        if (!l_non_trap || u_copy_idx[k] < 1)
                            break;
                        int pp = k - 1;
                        while (pp >= s_lo && u_skip_nop[pp])
                            pp--;
                        bool pairs_before_m = false;
                        if (pp >= s_lo) {
                            bool p_vec = false; u8 p_dst = 0; int p_bytes = 0;
                            if (t2_is_pure_load(&ulist[pp], &p_vec, &p_dst, &p_bytes) &&
                                p_vec == l_is_vec && p_bytes == l_bytes && p_dst != l_dst &&
                                !ulist[pp].no_base && !ulist[j].no_base &&
                                ulist[pp].base == ulist[j].base && ulist[pp].no_index == ulist[j].no_index &&
                                (ulist[j].no_index || (ulist[pp].index == ulist[j].index && ulist[pp].scale == ulist[j].scale)) &&
                                (ulist[j].disp == ulist[pp].disp + l_bytes || ulist[pp].disp == ulist[j].disp + l_bytes))
                                pairs_before_m = true;
                        }
                        if (!pairs_before_m)
                            break;
                    }
                    // Do not split an existing peephole pair by landing between (k-1) and (k) when k-1 is CMP/TEST/BT/SETCC/PMOVMSKB/ADD+ADC.
                    bool splits_peep = false;
                    int kp = k - 1;
                    while (kp >= s_lo && u_skip_nop[kp])
                        kp--;
                    if (kp >= s_lo) {
                        const Insn *pm = &ulist[kp];
                        if ((pm->op == OP_SETCC && m->op == OP_MOVZX) ||
                            (pm->op == OP_ALU && (pm->sub == ALU_ADD || pm->sub == ALU_SUB) &&
                             m->op == OP_ALU && (m->sub == ALU_ADC || m->sub == ALU_SBB)) ||
                            (pm->op == OP_EXT && m->op == OP_EXT && (m->op == OP_EXT && !m->memop && pm->memop == false))) {
                            // Keep conservative on SSE/EXT madd dot pairs if adjacent
                            if (pm->op == OP_SETCC || (pm->op == OP_ALU && (m->sub == ALU_ADC || m->sub == ALU_SBB)))
                                splits_peep = true;
                        }
                    }
                    active_crossed++;
                    if (!splits_peep)
                        best_k = k;
                }
                if (best_k < j) {
                    // Rotate [best_k .. j] right by 1 so ulist[j] moves into best_k!
                    Insn tmp_in = ulist[j];
                    u8 tmp_k = u_kind[j];
                    bool tmp_cal = u_in_callee[j];
                    bool tmp_nop = u_skip_nop[j];
                    int tmp_orig = u_orig_body_idx[j];
                    int tmp_copy = u_copy_idx[j];
                    T2IvFixup tmp_fx = u_iv_fix[j];
                    bool best_k_no_pcm = u_sched_no_pcmap[best_k];
                    u64 earliest_rip = u_sched_pcm_rip[best_k];
                    for (int m = j; m > best_k; m--) {
                        ulist[m] = ulist[m - 1];
                        u_kind[m] = u_kind[m - 1];
                        u_in_callee[m] = u_in_callee[m - 1];
                        u_skip_nop[m] = u_skip_nop[m - 1];
                        u_orig_body_idx[m] = u_orig_body_idx[m - 1];
                        u_copy_idx[m] = u_copy_idx[m - 1];
                        u_iv_fix[m] = u_iv_fix[m - 1];
                        u_sched_no_pcmap[m] = true;
                        u_sched_pcm_rip[m] = u_sched_pcm_rip[m - 1];
                    }
                    ulist[best_k] = tmp_in;
                    u_kind[best_k] = tmp_k;
                    u_in_callee[best_k] = tmp_cal;
                    u_skip_nop[best_k] = tmp_nop;
                    u_orig_body_idx[best_k] = tmp_orig;
                    u_copy_idx[best_k] = tmp_copy;
                    u_iv_fix[best_k] = tmp_fx;
                    u_sched_no_pcmap[best_k] = best_k_no_pcm;
                    u_sched_pcm_rip[best_k] = earliest_rip;
                    sched_hoisted++;
                    ir_modified = true;
                }
            }
            s_lo = (s_hi == s_lo) ? (s_lo + 1) : s_hi;
        }
    }

    if (ir_modified)
        t2_run_liveness(ulist, u_kind, u_tgt, u_fall, u_skip_nop, ext_tgt_live, ext_fall_live, ucnt, live_after, live_before);

    // Compute exact per-instruction flag liveness for 1x unfolded slow_1x fallback (when iv_fold_active).
    u8 body_live_after[T2_MAX_BODY_INSNS];
    u8 body_live_before[T2_MAX_BODY_INSNS];
    if (iv_fold_active) {
        u8 b_ext_t[T2_MAX_BODY_INSNS], b_ext_f[T2_MAX_BODY_INSNS];
        bool b_nop[T2_MAX_BODY_INSNS];
        memset(b_nop, 0, (size_t)bcnt * sizeof(bool));
        for (int j = 0; j < bcnt; j++) {
            b_ext_t[j] = (b_tgt[j] == -1) ? ext_tgt_live[j] : F_ARITH;
            b_ext_f[j] = (b_fall[j] == -1) ? ext_fall_live[(copies - 1) * bcnt + j] : F_ARITH;
        }
        t2_run_liveness(body, b_kind, b_tgt, b_fall, b_nop, b_ext_t, b_ext_f, bcnt, body_live_after, body_live_before);
    }

    // Only promote if at least one Tier-2 optimization genuinely improves this region over Tier-1.
    if (is_acyclic) {
        int res_ymm_acc = 0;
        for (int k = 0; k < res_ymm_cnt; k++) {
            if (ymm_rd256 & (1u << res_ymm_regs[k]))
                res_ymm_acc += ymm_freq[res_ymm_regs[k]] / 2;
        }
        bool acyclic_win = (res_ymm_cnt > 0 && res_ymm_acc >= 2 * res_ymm_cnt + 4);
        if (!acyclic_win) {
            tr_t2_mode = false;
            return T2_RES_REJECT;
        }
    } else {
        // For large non-unrolled loops (bcnt > 64, copies == 1), require >=2 saved flag writes or substantive
        // YMM/stack/LICM/inline/IC/multi-page wins.
        bool flag_elim_saved = false;
        if (copies <= 1 && bcnt <= T2_MAX_BODY_INSNS) {
            int flag_elim_cnt = 0;
            u8 t1_live = F_ARITH;
            for (int i = bcnt - 1; i >= 0; i--) {
                if (b_kind[i] != T2_K_NORMAL) {
                    if (b_kind[i] == T2_K_COLD_EXIT || b_kind[i] == T2_K_IC_CALL_DIRECT ||
                        b_kind[i] == T2_K_IC_JMPI || b_kind[i] == T2_K_CALLI_L1 ||
                        b_kind[i] == T2_K_CALL_DIRECT)
                        t1_live = F_ARITH;
                    continue;
                }
                u8 op = body[i].op;
                if (op == OP_JMP || op == OP_JCC || op == OP_JRCXZ)
                    t1_live = F_ARITH;
                if (body[i].writes != 0 &&
                    (op == OP_ALU || op == OP_INCDEC || op == OP_NEG || op == OP_SHIFT) &&
                    (live_after[i] & body[i].writes) != (t1_live & body[i].writes)) {
                    flag_elim_cnt++;
                    if (bcnt <= 64 || flag_elim_cnt >= 2) {
                        flag_elim_saved = true;
                        break;
                    }
                }
                t1_live = (u8)((t1_live & ~body[i].writes) | tr_insn_reads(&body[i]));
            }
        }
        bool x87_win = x87_plan.active || (x87_cnt > 0 && d->x87_resident && tr_x87_fold_enabled());
        if (copies <= 1 && res_ymm_cnt == 0 && ro_pin_cnt == 0 && stk_cnt == 0 &&
            licm_ad_page == ~0ULL && licm_vec_cnt == 0 && licm_ptr_cnt == 0 &&
            !iv_fold_active && sched_hoisted == 0 &&
            !dirty_ymm_boost && !flag_elim_saved && inlined_calls == 0 &&
            ic_inlined == 0 && ic_direct == 0 && snap_cnt <= 1 && !x87_win && !has_inner) {
            tr_t2_mode = false;
            return T2_RES_REJECT;
        }
    }

    bool has_t2_dirty = (res_ymm_wr_mask != 0) || (stk_dirty_mask != 0) || (borrow_cnt > 0) ||
                        (borrow_gpr && stk_cnt > 0) || x87_plan.active;

    // ---- Pass 4: Emit Preheader + Optimized Loop Body into Thread-Local Buffer ----
    u32 local_buf[T2_MAX_CODE_WORDS];
    PcMap local_pcm[T2_MAX_PCMAP];
    u32 pcm_cnt = 0;
    u32 *insn_arm[T2_MAX_UNROLL_INSNS];
    T2Pend pend[T2_MAX_PEND];
    int pend_cnt = 0;
    T2Fwd fwd[T2_MAX_FWD];
    int fwd_cnt = 0;
    u32 *pre_bail_sites[16];
    int pre_bail_cnt = 0;
    u32 *body_bail_sites[16];
    int body_bail_cnt = 0;
    u32 *slow_1x_sites[16];
    int slow_1x_forms[16];
    int slow_1x_cnt = 0;
    u32 bail_sites[T2_MAX_BAIL];
    u32 bail_cnt = 0;
    T2StubReloc stub_relocs[T2_MAX_STUB_RELOCS];
    u32 stub_reloc_cnt = 0;
    struct {
        u32 *site;
        u64 call_rip;
        u64 ret_rip;
        int fall_u;
        u64 ext_fall;
    } ic_miss_l1[32];
    int ic_miss_l1_cnt = 0;
    bool overflow = false;

    u64 pcm_base_rip = d->head_rip;
    for (int i = 0; i < bcnt; i++) {
        if (body[i].rip && body[i].rip < pcm_base_rip)
            pcm_base_rip = body[i].rip;
    }
    for (int i = 0; i < bcnt; i++) {
        if (body[i].rip >= pcm_base_rip && (body[i].rip - pcm_base_rip) > 65000ULL) {
            tr_t2_mode = false;
            return T2_RES_REJECT;
        }
    }

    bool allow_t2_aot = (ic_inlined == 0 && ic_direct == 0 && direct_calls == 0 &&
                         d->rp.ic_cnt == 0 && (d->head_rip - pcm_base_rip) <= 65000ULL);
    tr_cc = local_buf;
    if (tr_aot_active && allow_t2_aot) {
        tr_aot_block_start = local_buf;
        aot_capture_begin(&tr_aot_cap);
    } else {
        tr_aot_cap.active = false;
    }
    tr_ad_page = ~0ULL;
    tr_zext8 = tr_zext16 = 0;
    tr_const_gpr_mask = 0;
    tr_alignment_forget();
    ext_ymm_cache_reset();
    sse_mmx_cache_reset();
    ext_sha1_reset();

    // Entry PcMap at offset 0 (head_rip).
    local_pcm[pcm_cnt++] = (PcMap){0, (u16)(d->head_rip - pcm_base_rip)};

    // Preheader (non-flag-setting instructions only: preserves NZCV/R_PF/R_AF from Tier-1 OSR entry!).
    // 1. Preheader-only alias guards (before modifying any resident YMM/borrowed XMM/stack state -> zero-flush direct B to T1_body!).
    for (int g = 0; g < pre_guard_cnt; g++)
        pre_bail_sites[pre_bail_cnt++] = t2_emit_alias_guard(pre_guards[g]);
    if (stk_cnt > 0 && stk_need_same_page) {
        if (pre_bail_cnt >= 16) {
            overflow = true;
        } else {
            int sf = !tr_compat;
            i64 d0 = stk_min_disp, d1 = stk_max_end - 1;
            if (d0 >= 0) add_imm(sf, 0, 0, S0, stk_base, (u32)d0);
            else         add_imm(sf, 1, 0, S0, stk_base, (u32)(-d0));
            if (d1 >= 0) add_imm(sf, 0, 0, S1, stk_base, (u32)d1);
            else         add_imm(sf, 1, 0, S1, stk_base, (u32)(-d1));
            logic_reg(sf, 2, 0, S0, S0, S1);
            lsr_imm(sf, S0, S0, 12);
            pre_bail_sites[pre_bail_cnt++] = tr_cc;
            cbz(1, sf, S0, 0);
        }
    }
    // 1b. Preheader x87 residency guards + live-in loads (0 guest state modified on bail -> direct B to T1_body!).
    if (x87_plan.active) {
        u32 *x87_pre_bail = t2_x87_emit_preheader_guards(&x87_plan);
        if (bail_cnt < T2_MAX_BAIL)
            bail_sites[bail_cnt++] = (u32)(x87_pre_bail - local_buf);
        else
            overflow = true;
    }
    // 2. Save borrowed unused guest XMM regs and borrowed architectural GPRs (PRIV_VA only: cannot fault).
    for (int j = 0; j < borrow_cnt; j++)
        ext_emit_t2_borrow_save(j, borrow_vregs[j]);
    if (borrow_gpr) {
        for (int k = 0; k < stk_cnt; k++)
            if (stk_slots[k].phys < 16U)
                t2_emit_borrow_gpr_save(k, stk_slots[k].phys);
    }
    u32 pre_restore_word = (u32)(tr_cc - local_buf);
    // 2a. Finalize x87 residency (move staged borrowed live-in slots + save FPSR; PRIV_VA only: cannot fault).
    if (x87_plan.active)
        t2_x87_emit_preheader_finalize(&x87_plan);
    // 2b. Expand YMM8..15 pool and pin resident/RO slots (PRIV_VA only: cannot fault).
    for (int j = 0; j < extra_cnt; j++)
        ext_ymm_cache_add_pool_vreg(extra_vregs[j]);
    for (int k = 0; k < res_ymm_cnt; k++)
        ext_ymm_cache_pin_rw(res_ymm_regs[k]);
    for (int k = 0; k < ro_pin_cnt; k++)
        ext_ymm_cache_pin_ro(ro_pin_regs[k]);
    for (int k = 0; k < rw_preload_cnt; k++)
        ext_ymm_cache_preload_clean(rw_preload_regs[k]);
    // 3. Load promoted stack slots + write-probe dirty RW slots, plus Preheader LICM vec/ptr preloads,
    //    before body_start_word. Any #PF here falls in [pre_restore_word, body_start_word), so
    //    t2_sync_on_trap() restores borrowed XMM/GPRs without flushing unwritten dirty slots.
    for (int k = 0; k < stk_cnt; k++) {
        if (stk_slots[k].is_licm_borrow)
            continue;
        t2_emit_stk_ldst(true, stk_slots[k].sz, stk_slots[k].phys, stk_base, stk_slots[k].disp);
        if (stk_slots[k].writes)
            t2_emit_stk_ldst(false, stk_slots[k].sz, stk_slots[k].phys, stk_base, stk_slots[k].disp);
    }
    for (int k = 0; k < licm_vec_cnt; k++) {
        const T2LicmVec *lv = &licm_vecs[k];
        ext_emit_licm_vec_preload(&body[lv->body_idx], lv->vr_lo,
                                  lv->is_bcast ? -1 : (lv->dst_bytes == 32 ? lv->vr_hi : -1),
                                  lv->is_bcast, lv->bcast_eb);
    }
    for (int k = 0; k < licm_ptr_cnt; k++) {
        const T2LicmPtr *lp = &licm_ptrs[k];
        if (!lp->riprel)
            t2_emit_stk_ldst(true, lp->sz, lp->phys, lp->base, lp->disp);
        else
            ldst(1, lp->sz, lp->phys, addr_prepare(&body[lp->body_idx], lp->sz));
    }
    // 4. Preheader LICM: hoist RIP-relative page base into AD (x20).
    if (licm_ad_page != ~0ULL && tr_ad_page != licm_ad_page) {
        tr_emit_movimm_gva(AD, licm_ad_page, false);
        tr_ad_page = licm_ad_page;
    }
    if (dirty_ymm_boost)
        ext_ymm_set_dirty_limit(24);

    u32 *loop_hdr_arm = tr_cc;
    u32 body_start_word = (u32)(loop_hdr_arm - local_buf);
    if (loop_hdr_arm > local_buf && pcm_cnt < T2_MAX_PCMAP)
        local_pcm[pcm_cnt++] = (PcMap){(u16)body_start_word, (u16)(d->head_rip - pcm_base_rip)};

    u32 x87_map[T2_MAX_UNROLL_INSNS + 8];
    u32 x87_map_cnt = 0;
    if (x87_plan.active) {
        x87_map[x87_map_cnt++] = ((u32)x87_plan.live_in_mask << 16) | (u32)(body_start_word & 0xFFFFu);
    }

    // Per-unrolled-iteration alias guards (for bounded-stride stores): placed atomically at loop_hdr_arm (head_rip).
    for (int g = 0; g < iter_guard_cnt; g++)
        body_bail_sites[body_bail_cnt++] = t2_emit_alias_guard(iter_guards[g]);

    // IV-folding header guards (trip count + 4 KiB same-page check): route tail / boundary iterations to slow_1x.
    if (iv_fold_active && iv_counted_latch) {
        const T2FoldIv *liv = &fold_ivs[iv_latch_iv_idx];
        int sf = (liv->sz == 8) ? 1 : 0;
        u32 dist = (u32)((i64)copies * (liv->step > 0 ? liv->step : -liv->step));
        if (iv_latch_kind == 1) {
            // dec/sub1 r; jnz .loop -> need (u)(r - 1) >= copies (i.e. r not in 1..copies)
            add_imm(sf, 1, 0, S0, liv->reg, 1);
            add_imm(sf, 1, 1, XZR, S0, dist);
            slow_1x_sites[slow_1x_cnt] = tr_cc;
            slow_1x_forms[slow_1x_cnt++] = 0;
            b_cond(3 /*LO*/, 0);
        } else {
            int lim_r;
            if (iv_latch_limit_imm) {
                movimm(S1, sf ? (u64)iv_latch_limit_val : (u64)(u32)iv_latch_limit_val);
                lim_r = S1;
            } else {
                lim_r = iv_latch_limit_reg;
            }
            if (iv_latch_kind == 2) {
                add_reg(sf, 1, 1, S0, lim_r, liv->reg, 0);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(3 /*LO: lim <u r*/, 0);
                add_imm(sf, 1, 1, XZR, S0, dist);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(9 /*LS: rem <=u dist*/, 0);
            } else if (iv_latch_kind == 3) {
                add_reg(sf, 1, 1, XZR, liv->reg, lim_r, 0);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(10 /*GE: r >=s lim*/, 0);
                add_reg(sf, 1, 0, S0, lim_r, liv->reg, 0);
                add_imm(sf, 1, 1, XZR, S0, dist);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(9 /*LS: rem <=u dist*/, 0);
            } else if (iv_latch_kind == 4) {
                add_reg(sf, 1, 1, S0, liv->reg, lim_r, 0);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(9 /*LS: r <=u lim*/, 0);
                add_imm(sf, 1, 1, XZR, S0, dist);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(9 /*LS: rem <=u dist*/, 0);
            } else if (iv_latch_kind == 5) {
                add_reg(sf, 1, 1, XZR, liv->reg, lim_r, 0);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(13 /*LE: r <=s lim*/, 0);
                add_reg(sf, 1, 0, S0, liv->reg, lim_r, 0);
                add_imm(sf, 1, 1, XZR, S0, dist);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                b_cond(9 /*LS: rem <=u dist*/, 0);
            }
        }
    }
    if (iv_fold_active && pg_check_cnt > 0) {
        int acc_reg = S1;
        for (int g = 0; g < pg_check_cnt; g++) {
            const T2PageCheck *pc = &pg_checks[g];
            int ea = pc->base;
            if (pc->idx != 0xFF) {
                add_reg(1, 0, 0, S0, pc->base, pc->idx, pc->scale);
                ea = S0;
            }
            if (pc->min_off != 0) {
                bool neg = pc->min_off < 0;
                u32 mag = (u32)(neg ? -pc->min_off : pc->min_off);
                add_imm(1, neg ? 1 : 0, 0, S0, ea, mag);
                ea = S0;
            }
            u32 span_m1 = (u32)(pc->max_end - pc->min_off - 1);
            add_imm(1, 0, 0, S1, ea, span_m1);
            if (tr_compat) {
                // Reject any 32-bit 4 GiB / negative underflow wrap (0 <= ea_lo <= ea_hi <= 0xFFFFFFFF).
                lsr_imm(1, S3, S1, 32);
                slow_1x_sites[slow_1x_cnt] = tr_cc;
                slow_1x_forms[slow_1x_cnt++] = 0;
                cbz(1, 1, S3, 0);
            }
            if (pg_check_cnt == 1) {
                logic_reg(1, 2, 0, S1, S1, ea);
                acc_reg = S1;
            } else if (g == 0) {
                logic_reg(1, 2, 0, S2, S1, ea);
                acc_reg = S2;
            } else {
                logic_reg(1, 2, 0, S1, S1, ea);
                logic_reg(1, 1, 0, S2, S2, S1);
                acc_reg = S2;
            }
        }
        slow_1x_sites[slow_1x_cnt] = tr_cc;
        slow_1x_forms[slow_1x_cnt++] = 2; // TBZ/TBNZ
        tbz(1, acc_reg, 12, 0);
    }

    int dirty_limit = dirty_ymm_boost ? 24 : 8;
    int pcmap_suppress_until = -1;
    int local_ldp_stp = 0;
    int local_pair64 = 0;
    tr_t2_same_page_mem = iv_fold_active;

    for (int i = 0; i < ucnt; i++) {
        if ((u32)(tr_cc - local_buf) >= T2_MAX_CODE_WORDS - 512) {
            overflow = true;
            break;
        }
        const Insn *in = &ulist[i];
        u8 kind = u_kind[i];
        if (u_skip_nop[i]) {
            insn_arm[i] = tr_cc;
            continue;
        }
        bool prev_fell = i > 0 && !u_skip_nop[i - 1] &&
                         !t2_ir_uncond_term(&ulist[i - 1], u_kind[i - 1]) &&
                         u_fall[i - 1] == i;
        if (u_is_target[i]) {
            if (prev_fell) {
                if (tr_sha1_rev_mask)
                    ext_sha1_rev_flush_all();
                if (ext_ymm_cache_has_dirty())
                    ext_ymm_cache_flush_dirty();
                if (x87_plan.active && t2_x87_vmap_dirty(&x87_plan))
                    t2_x87_sync_vmap(&x87_plan);
            } else if (x87_plan.active) {
                for (int r = 0; r < 8; r++)
                    x87_plan.vmap[r] = x87_plan.dreg[r];
            }
            if (x87_plan.active) {
                x87_plan.cur_rel_top = body_x87_rt[i % bcnt];
                x87_plan.cur_occ = body_x87_occ[i % bcnt];
            }
            if (licm_ad_page == ~0ULL)
                tr_ad_page = ~0ULL;
            tr_zext8 = tr_zext16 = 0;
            tr_const_gpr_mask = 0;
            pcmap_suppress_until = -1;
            tr_alignment_forget();
            ext_ymm_cache_reset_unpinned();
            sse_mmx_cache_reset();
            ext_sha1_reset();
        } else if (x87_plan.active && i > 0 && !prev_fell) {
            for (int r = 0; r < 8; r++)
                x87_plan.vmap[r] = x87_plan.dreg[r];
            x87_plan.cur_rel_top = body_x87_rt[i % bcnt];
            x87_plan.cur_occ = body_x87_occ[i % bcnt];
        }
        if (x87_plan.active && t2_x87_vmap_dirty(&x87_plan)) {
            bool next_is_br = (i + 1 < ucnt) && !u_skip_nop[i + 1] && u_kind[i + 1] == T2_K_NORMAL &&
                              (ulist[i + 1].op == OP_JCC || ulist[i + 1].op == OP_JRCXZ || ulist[i + 1].op == OP_JMP);
            if (kind != T2_K_NORMAL || u_iter0_jrcxz_inv[i] ||
                in->memop || in->op == OP_PUSH || in->op == OP_POP || in->op == OP_DIV ||
                in->op == OP_JCC || in->op == OP_JRCXZ || in->op == OP_JMP ||
                next_is_br || i == ucnt - 1) {
                t2_x87_sync_vmap(&x87_plan);
            }
        }
        if (kind != T2_K_NORMAL || !tr_alignment_keeps(in))
            tr_alignment_forget();
        // Non-resident dynamic YMM slots still flush cleanly before memop/target/dirty_limit/inline-call;
        // resident slots (ymm_t2_resident_mask) are skipped by ext_ymm_cache_has_dirty() and stay live!
        bool op_needs_flush = dirty_ymm_boost
                                  ? (in->memop || kind != T2_K_NORMAL || u_is_target[i] ||
                                     ext_ymm_cache_dirty_run() >= dirty_limit ||
                                     in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR)
                                  : (kind != T2_K_NORMAL || in->op != OP_EXT || in->memop ||
                                     u_is_target[i] || ext_ymm_cache_dirty_run() >= dirty_limit);
        if (ext_ymm_cache_has_dirty() && op_needs_flush) {
            ext_ymm_cache_flush_dirty();
        }
        if (kind == T2_K_NORMAL && (in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR)) {
            ext_ymm_cache_flush_and_drop();
        }
        if (licm_ad_page == ~0ULL && kind == T2_K_NORMAL && !tr_ad_page_safe_op(in->op))
            tr_ad_page = ~0ULL;
        if (kind != T2_K_NORMAL || !ext_sha1_commutes(in))
            ext_sha1_rev_flush_all();

        insn_arm[i] = tr_cc;
        bool x87_vdirty = x87_plan.active && t2_x87_vmap_dirty(&x87_plan);
        if (!ext_ymm_cache_has_dirty() && !tr_sha1_rev_mask && !x87_vdirty && i > pcmap_suppress_until &&
            !u_sched_no_pcmap[i] && !(iv_fold_active && i >= iv_fold_first_defer_idx) &&
            pcm_cnt < T2_MAX_PCMAP) {
            // Keep PcMap at loop_hdr_arm (before guards) when i == 0 has header guards.
            if (!(i == 0 && (iter_guard_cnt > 0 || slow_1x_cnt > 0))) {
                u16 aw = (u16)(tr_cc - local_buf);
                u16 ro = (u16)(u_sched_pcm_rip[i] - pcm_base_rip);
                if (pcm_cnt == 0 || local_pcm[pcm_cnt - 1].arm_word != aw) {
                    local_pcm[pcm_cnt++] = (PcMap){aw, ro};
                    if (x87_plan.active && x87_map_cnt < T2_MAX_UNROLL_INSNS + 8) {
                        u32 ent = ((u32)(x87_plan.cur_rel_top & 7u) << 24) |
                                  ((u32)x87_plan.cur_occ << 16) | (u32)aw;
                        if (x87_map_cnt == 0 ||
                            ((x87_map[x87_map_cnt - 1] >> 16) != (ent >> 16) &&
                             (x87_map[x87_map_cnt - 1] & 0xFFFFu) != (u32)aw)) {
                            x87_map[x87_map_cnt++] = ent;
                        }
                    }
                }
            }
        }

        // Peephole fusions across adjacent non-target instructions (with promoted stack slots & LICM pre-substituted).
        int sk_in = -1;
        bool can_subst = (kind == T2_K_NORMAL) && !(u_in_callee[i] && stk_base == 4);
        Insn eff = can_subst ? t2_subst_stk(in, stk_base, stk_slots, stk_cnt, &sk_in) : *in;
        bool has_stk_chk = (stk_cnt > 0 && kind == T2_K_NORMAL && !u_in_callee[i] &&
                            body_stk_chk[u_orig_body_idx[i]] && sk_in < 0);
        bool fused = false;
        bool is_licm_i = false;
        if (kind == T2_K_NORMAL) {
            int ob = u_orig_body_idx[i];
            for (int lk = 0; lk < licm_vec_cnt; lk++) {
                if (licm_vecs[lk].body_idx == ob) {
                    const T2LicmVec *lv = &licm_vecs[lk];
                    if (lv->is_sse) {
                        E(0x4EA01C00u | ((u32)lv->vr_lo << 16) | ((u32)lv->vr_lo << 5) | (u32)lv->dst_v);
                    } else {
                        ext_emit_licm_vec_materialize(lv->dst_v, lv->dst_bytes, lv->vr_lo,
                                                      lv->is_bcast ? -1 : lv->vr_hi);
                    }
                    fused = true;
                    is_licm_i = true;
                    break;
                }
            }
            if (!fused) {
                for (int lk = 0; lk < licm_ptr_cnt; lk++) {
                    if (licm_ptrs[lk].body_idx == ob) {
                        const T2LicmPtr *lp = &licm_ptrs[lk];
                        is_licm_i = true;
                        if (lp->is_mov) {
                            mov_reg(lp->sz == 8, lp->dst_gpr, lp->phys);
                            tr_update_zext(in);
                            fused = true;
                        } else {
                            eff.rm_reg = true;
                            eff.memop = false;
                            eff.rm = lp->phys;
                        }
                        break;
                    }
                }
            }
        }
        if (!fused && !has_stk_chk && kind == T2_K_NORMAL && tr_opt_peep && in->op == OP_EXT) {
            int sxt_consumed = 0, sxt_dead_until = -1;
            if (ext_try_emit_sxt_madd_dot(ulist, i, ucnt, u_is_target, &sxt_consumed, &sxt_dead_until)) {
                for (int k = 1; k < sxt_consumed; k++)
                    insn_arm[i + k] = insn_arm[i];
                if (sxt_dead_until > pcmap_suppress_until)
                    pcmap_suppress_until = sxt_dead_until;
                tr_zext8 = tr_zext16 = 0;
                tr_const_gpr_mask = 0;
                i += sxt_consumed - 1;
                fused = true;
            }
        }
        // Unified consecutive LDP/STP pairing (64/32-bit GPR X/W, 128-bit SIMD Q, 64-bit scalar FP D).
        // Runs outside next_same_seq so scheduled loads brought adjacent and loads separated by skipped IV NOPs also pair!
        if (!fused && !has_stk_chk && tr_opt_peep && !t2_no_ldp && kind == T2_K_NORMAL && sk_in < 0 && !is_licm_i) {
            int nx_i = i + 1;
            bool path_ok = (u_fall[i] == nx_i);
            while (path_ok && nx_i < ucnt && u_skip_nop[nx_i]) {
                if (u_is_target[nx_i] || u_fall[nx_i] != nx_i + 1) {
                    path_ok = false;
                    break;
                }
                nx_i++;
            }
            if (path_ok && nx_i < ucnt && u_kind[nx_i] == T2_K_NORMAL && !u_is_target[nx_i] && !u_skip_nop[nx_i]) {
                bool is_licm_nx = false;
                int ob_nx = u_orig_body_idx[nx_i];
                for (int lk = 0; lk < licm_vec_cnt; lk++)
                    if (licm_vecs[lk].body_idx == ob_nx) is_licm_nx = true;
                for (int lk = 0; lk < licm_ptr_cnt; lk++)
                    if (licm_ptrs[lk].body_idx == ob_nx) is_licm_nx = true;
                int sk_nx_p = -1;
                if (!(u_in_callee[nx_i] && stk_base == 4))
                    sk_nx_p = t2_match_stk_slot(&ulist[nx_i], stk_base, stk_slots, stk_cnt);
                if (!is_licm_nx && !body_stk_chk[ob_nx] && sk_nx_p < 0 && t2_try_emit_ldp_stp_pair(in, &ulist[nx_i])) {
                    local_ldp_stp++;
                    for (int k = i + 1; k <= nx_i; k++)
                        insn_arm[k] = insn_arm[i];
                    i = nx_i;
                    fused = true;
                }
            }
        }
        bool next_same_seq = !fused && !has_stk_chk && kind == T2_K_NORMAL && (i + 1 < ucnt) &&
                             u_kind[i + 1] == T2_K_NORMAL && !u_is_target[i + 1] && !u_skip_nop[i + 1] &&
                             !(!u_in_callee[i + 1] && body_stk_chk[u_orig_body_idx[i + 1]]) &&
                             (u_fall[i] == i + 1) && (in->next == ulist[i + 1].rip);
        if (tr_opt_peep && next_same_seq) {
            const Insn *nx = &ulist[i + 1];
            int sk_nx = -1;
            bool can_subst_nx = !(u_in_callee[i + 1] && stk_base == 4);
            Insn nx_eff = can_subst_nx ? t2_subst_stk(nx, stk_base, stk_slots, stk_cnt, &sk_nx) : *nx;
            // Wave 2.2a: (V)PMOVMSKB + TEST/CMP 0 + JE/JNE -> NEON SHRN .8b, .8h, #4 fast zero-test path.
            if (tr_opt_pmovmskb_shrn && !tr_precise_flags && (i + 2 < ucnt) &&
                u_kind[i + 2] == T2_K_NORMAL && !u_is_target[i + 2] && !u_skip_nop[i + 2] &&
                u_fall[i + 1] == i + 2 && nx->next == ulist[i + 2].rip &&
                ulist[i + 2].op == OP_JCC && (ulist[i + 2].cc == 4 || ulist[i + 2].cc == 5) &&
                live_after[i + 2] == 0 && sk_nx < 0) {
                int pm_rd = -1, pm_src = -1;
                bool pm_256 = false;
                if (ext_is_pmovmskb_insn(in, &pm_rd, &pm_src, &pm_256)) {
                    bool is_ztest = (nx->op == OP_ALU && nx->rm_reg && !nx->high_rm && (nx->sz == 4 || nx->sz == 8) &&
                                     nx->rm == (u8)pm_rd &&
                                     ((nx->sub == ALU_TEST && !nx->has_imm && !nx->high_reg && nx->reg == (u8)pm_rd) ||
                                      (nx->sub == ALU_CMP && nx->has_imm && nx->imm == 0)));
                    if (is_ztest) {
                        const Insn *prev_in = (i > 0 && u_kind[i - 1] == T2_K_NORMAL && !u_skip_nop[i - 1]) ? &ulist[i - 1] : NULL;
                        bool known_mask = !u_is_target[i] && ext_prev_is_byte_mask_for(prev_in, pm_src, pm_256);
                        int hi_vr = -1;
                        ext_emit_pmovmskb_shrn_zero_test(pm_src, pm_256, known_mask, &hi_vr);
                        mov_reg(0, pm_rd, XZR); // exact architectural rd=0 on zero path
                        int t = u_tgt[i + 2];
                        bool dirty_now = ext_ymm_cache_has_dirty();
                        if ((t == -2 || t >= 0) && dirty_now)
                            ext_ymm_cache_flush_dirty();
                        if (ulist[i + 2].cc == 4) {
                            // JE: branch directly on S0==0 (rd already 0); fallthrough materializes exact mask when S0!=0.
                            if (t == -2) {
                                cbz(0, 1, S0, (int)(loop_hdr_arm - tr_cc));
                            } else if (t >= 0) {
                                if (fwd_cnt < T2_MAX_FWD)
                                    fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                                cbz(0, 1, S0, 0);
                            } else {
                                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 2], 0, has_t2_dirty, false, &u_iv_fix[i + 2], &x87_plan);
                                cbz(0, 1, S0, 0);
                            }
                            ext_emit_pmovmskb_exact(pm_rd, pm_src, pm_256, hi_vr);
                        } else {
                            // JNE: skip past cold exact-mask + branch when S0==0 (rd already 0).
                            u32 *skip_nz = tr_cc;
                            cbz(0, 1, S0, 0);
                            ext_emit_pmovmskb_exact(pm_rd, pm_src, pm_256, hi_vr);
                            if (t == -2) {
                                b_rel((int)(loop_hdr_arm - tr_cc));
                            } else if (t >= 0) {
                                if (fwd_cnt < T2_MAX_FWD)
                                    fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 1};
                                b_rel(0);
                            } else {
                                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 2], 1, has_t2_dirty, false, &u_iv_fix[i + 2], &x87_plan);
                                b_rel(0);
                            }
                            *skip_nz |= ((u32)(tr_cc - skip_nz) & 0x7ffffu) << 5;
                        }
                        tr_zext8 &= (u16)~(1u << pm_rd);
                        tr_zext16 &= (u16)~(1u << pm_rd);
                        tr_const_gpr_mask &= (u16)~(1u << pm_rd);
                        insn_arm[i + 1] = insn_arm[i];
                        insn_arm[i + 2] = insn_arm[i];
                        i += 2;
                        fused = true;
                    }
                }
            }
            // Wave 2.2b: (V)PMOVMSKB_128 + TZCNT/BSF -> NEON SHRN .8b, .8h, #4 + CTZ>>2.
            if (!fused && sk_nx < 0) {
                const Insn *prev_in = (i > 0 && u_kind[i - 1] == T2_K_NORMAL && !u_skip_nop[i - 1]) ? &ulist[i - 1] : NULL;
                if (ext_try_emit_pmovmskb_tzcnt(prev_in, in, nx, u_is_target[i], live_after[i + 1])) {
                    tr_update_zext(nx);
                    insn_arm[i + 1] = insn_arm[i];
                    i++;
                    fused = true;
                }
            }
            int madd_consumed = 0;
            if (fused) {
            } else if (in->op == OP_EXT && nx->op == OP_EXT &&
                ext_try_emit_madd_dot(ulist, i, ucnt, u_is_target, &madd_consumed)) {
                for (int k = 1; k < madd_consumed; k++)
                    insn_arm[i + k] = insn_arm[i];
                tr_zext8 = tr_zext16 = 0;
                tr_const_gpr_mask = 0;
                i += madd_consumed - 1;
                fused = true;
            } else if (in->op == OP_SSE && nx->op == OP_SSE &&
                       sse_try_emit_madd_dot(ulist, i, ucnt, u_is_target, &madd_consumed)) {
                for (int k = 1; k < madd_consumed; k++)
                    insn_arm[i + k] = insn_arm[i];
                tr_zext8 = tr_zext16 = 0;
                tr_const_gpr_mask = 0;
                i += madd_consumed - 1;
                fused = true;
            } else if (x87_plan.active && in->op == OP_X87 && nx->op == OP_JCC && live_after[i + 1] == 0) {
                int fcomi_cc = -1;
                if (t2_x87_try_emit_fcomi_jcc(in, nx, live_after[i + 1], &x87_plan, &fcomi_cc)) {
                    int t = u_tgt[i + 1];
                    if (t == -2) {
                        b_cond(fcomi_cc, (int)(loop_hdr_arm - tr_cc));
                    } else if (t >= 0) {
                        if (fwd_cnt < T2_MAX_FWD)
                            fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                        b_cond(fcomi_cc, 0);
                    } else {
                        t2_add_pend(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 1], 0, has_t2_dirty, &x87_plan);
                        b_cond(fcomi_cc, 0);
                    }
                    insn_arm[i + 1] = insn_arm[i];
                    i++;
                    fused = true;
                }
            }
            if (!fused && eff.op == OP_ALU && nx->op == OP_JCC && (nx->cc == 4 || nx->cc == 5) && live_after[i + 1] == 0) {
                int cbz_reg = -1, cbz_sf = 0;
                if (eff.sub == ALU_TEST && !eff.has_imm && eff.rm_reg && !eff.high_reg && !eff.high_rm && eff.reg == eff.rm) {
                    if (eff.sz == 4 || eff.sz == 8) { cbz_reg = eff.rm; cbz_sf = eff.sz == 8; }
                    else if (sk_in < 0 && eff.sz == 1 && (tr_zext8 & (1u << eff.rm))) { cbz_reg = eff.rm; cbz_sf = 0; }
                    else if (sk_in < 0 && eff.sz == 2 && (tr_zext16 & (1u << eff.rm))) { cbz_reg = eff.rm; cbz_sf = 0; }
                } else if (eff.sub == ALU_CMP && eff.has_imm && eff.imm == 0 && eff.rm_reg && !eff.high_rm) {
                    if (eff.sz == 4 || eff.sz == 8) { cbz_reg = eff.rm; cbz_sf = eff.sz == 8; }
                    else if (sk_in < 0 && eff.sz == 1 && (tr_zext8 & (1u << eff.rm))) { cbz_reg = eff.rm; cbz_sf = 0; }
                    else if (sk_in < 0 && eff.sz == 2 && (tr_zext16 & (1u << eff.rm))) { cbz_reg = eff.rm; cbz_sf = 0; }
                }
                if (cbz_reg >= 0) {
                    int t = u_tgt[i + 1];
                    bool dirty_now = ext_ymm_cache_has_dirty();
                    if (t == -2) {
                        if (dirty_now) ext_ymm_cache_flush_dirty();
                        cbz(nx->cc == 5, cbz_sf, cbz_reg, (int)(loop_hdr_arm - tr_cc));
                    } else if (t >= 0) {
                        if (dirty_now) ext_ymm_cache_flush_dirty();
                        if (fwd_cnt < T2_MAX_FWD)
                            fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                        cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                    } else {
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 1], 0, has_t2_dirty, false, &u_iv_fix[i + 1], &x87_plan);
                        cbz(nx->cc == 5, cbz_sf, cbz_reg, 0);
                    }
                    insn_arm[i + 1] = insn_arm[i];
                    i++;
                    fused = true;
                }
            }
            // 1b) TEST r, r + JS/JNS or CMP r, 0 + JL/JGE -> TBZ/TBNZ #(bits-1) (sign-bit fusion)
            if (!fused && eff.op == OP_ALU && eff.rm_reg && !eff.high_rm && (eff.sz == 4 || eff.sz == 8) &&
                nx->op == OP_JCC && live_after[i + 1] == 0 &&
                (((nx->cc == 8 || nx->cc == 9) && eff.sub == ALU_TEST && !eff.has_imm && !eff.high_reg && eff.reg == eff.rm) ||
                 ((nx->cc == 12 || nx->cc == 13) && eff.sub == ALU_CMP && eff.has_imm && eff.imm == 0))) {
                int bit = (eff.sz == 8) ? 63 : 31;
                int nz = (nx->cc == 8 || nx->cc == 12) ? 1 : 0;
                int t = u_tgt[i + 1];
                bool dirty_now = ext_ymm_cache_has_dirty();
                if (t == -2) {
                    if (dirty_now) ext_ymm_cache_flush_dirty();
                    i64 bd = loop_hdr_arm - tr_cc;
                    if (bd >= -(1 << 13) && bd < (1 << 13)) {
                        tbz(nz, eff.rm, bit, (int)bd);
                        insn_arm[i + 1] = insn_arm[i];
                        i++;
                        fused = true;
                    }
                } else if (t >= 0 && t2_tbz_internal_ok(t, i + 1, insn_arm, tr_cc)) {
                    if (dirty_now) ext_ymm_cache_flush_dirty();
                    if (fwd_cnt < T2_MAX_FWD)
                        fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 2};
                    tbz(nz, eff.rm, bit, 0);
                    insn_arm[i + 1] = insn_arm[i];
                    i++;
                    fused = true;
                }
            }
            // 2) TEST r, pow2 + JZ/JNZ -> TBZ/TBNZ
            if (!fused && eff.op == OP_ALU && eff.sub == ALU_TEST && eff.has_imm && eff.rm_reg && !eff.high_rm &&
                nx->op == OP_JCC && (nx->cc == 4 || nx->cc == 5) && live_after[i + 1] == 0) {
                u64 mask = eff.sz == 8 ? (u64)eff.imm : eff.sz == 4 ? (u32)eff.imm : eff.sz == 2 ? (u16)eff.imm : (u8)eff.imm;
                if (mask && (mask & (mask - 1)) == 0) {
                    int bit = __builtin_ctzll(mask);
                    int t = u_tgt[i + 1];
                    bool dirty_now = ext_ymm_cache_has_dirty();
                    if (t == -2) {
                        if (dirty_now) ext_ymm_cache_flush_dirty();
                        i64 bd = loop_hdr_arm - tr_cc;
                        if (bd >= -(1 << 13) && bd < (1 << 13)) {
                            tbz(nx->cc == 5, eff.rm, bit, (int)bd);
                            insn_arm[i + 1] = insn_arm[i];
                            i++;
                            fused = true;
                        }
                    } else if (t >= 0 && t2_tbz_internal_ok(t, i + 1, insn_arm, tr_cc)) {
                        if (dirty_now) ext_ymm_cache_flush_dirty();
                        if (fwd_cnt < T2_MAX_FWD)
                            fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 2};
                        tbz(nx->cc == 5, eff.rm, bit, 0);
                        insn_arm[i + 1] = insn_arm[i];
                        i++;
                        fused = true;
                    }
                }
            }
            // 2b) CMP r32/64, #pow2 + JB/JAE -> TST r32/64, #~(pow2-1); B.EQ/B.NE
            if (!fused && eff.op == OP_ALU && eff.sub == ALU_CMP && eff.has_imm &&
                eff.rm_reg && !eff.high_rm && (eff.sz == 4 || eff.sz == 8) &&
                nx->op == OP_JCC && (nx->cc == 2 || nx->cc == 3) && live_after[i + 1] == 0) {
                int sf = eff.sz == 8;
                u64 p = sf ? (u64)eff.imm : (u32)eff.imm;
                u64 mask = ~(p - 1ULL);
                if (!sf)
                    mask &= 0xffffffffULL;
                u32 enc = 0;
                if (p >= 4096ULL && (p & (p - 1ULL)) == 0 && logimm(mask, sf, &enc)) {
                    E((u32)sf << 31 | 0x7200001Fu | enc | ((u32)eff.rm << 5));
                    int acc = (nx->cc == 2) ? 0 : 1;
                    int t = u_tgt[i + 1];
                    bool dirty_now = ext_ymm_cache_has_dirty();
                    if (t == -2) {
                        if (dirty_now) ext_ymm_cache_flush_dirty();
                        b_cond(acc, (int)(loop_hdr_arm - tr_cc));
                    } else if (t >= 0) {
                        if (dirty_now) ext_ymm_cache_flush_dirty();
                        if (fwd_cnt < T2_MAX_FWD)
                            fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                        b_cond(acc, 0);
                    } else {
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 1], 0, has_t2_dirty, false, &u_iv_fix[i + 1], &x87_plan);
                        b_cond(acc, 0);
                    }
                    insn_arm[i + 1] = insn_arm[i];
                    i++;
                    fused = true;
                }
            }
            // 3) BT r32/64, imm + JC/JNC -> TBNZ/TBZ
            if (!fused && in->op == OP_BT && in->sub == 0 && in->has_imm && in->rm_reg && in->sz >= 4 &&
                nx->op == OP_JCC && (nx->cc == 2 || nx->cc == 3) && live_after[i + 1] == 0) {
                int bit = (int)in->imm & (in->sz * 8 - 1);
                int t = u_tgt[i + 1];
                bool dirty_now = ext_ymm_cache_has_dirty();
                if (t == -2) {
                    if (dirty_now) ext_ymm_cache_flush_dirty();
                    i64 bd = loop_hdr_arm - tr_cc;
                    if (bd >= -(1 << 13) && bd < (1 << 13)) {
                        tbz(nx->cc == 2, in->rm, bit, (int)bd);
                        insn_arm[i + 1] = insn_arm[i];
                        i++;
                        fused = true;
                    }
                } else if (t >= 0 && t2_tbz_internal_ok(t, i + 1, insn_arm, tr_cc)) {
                    if (dirty_now) ext_ymm_cache_flush_dirty();
                    if (fwd_cnt < T2_MAX_FWD)
                        fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 2};
                    tbz(nx->cc == 2, in->rm, bit, 0);
                    insn_arm[i + 1] = insn_arm[i];
                    i++;
                    fused = true;
                }
            }
            // 4) SETcc r8 + MOVZX r32/64, r8 -> single CSET
            if (!fused && in->op == OP_SETCC && in->rm_reg && !in->high_rm &&
                nx->op == OP_MOVZX && nx->rm_reg && !nx->high_rm && nx->srcsz == 1 &&
                nx->rm == in->rm && nx->reg == in->rm && x86_to_arm_cc[in->cc] >= 0) {
                cset(nx->reg, x86_to_arm_cc[in->cc]);
                tr_zext8 |= (u16)(1u << nx->reg);
                tr_zext16 |= (u16)(1u << nx->reg);
                insn_arm[i + 1] = insn_arm[i];
                i++;
                fused = true;
            }
            // 6) 32-bit 64-bit integer-pair fusion (ADD+ADC, SUB+SBB, SHLD+SHL, SHRD+SHR/SAR)
            if (!fused && t2_pair64_enabled() && tr_try_emit_pair64(&eff, &nx_eff, live_after[i + 1])) {
                local_pair64++;
                tr_update_zext(&eff);
                tr_update_zext(&nx_eff);
                insn_arm[i + 1] = insn_arm[i];
                i++;
                fused = true;
                __atomic_add_fetch(&t2_stat_pair64_fused, 1, __ATOMIC_RELAXED);
            }
            // 7) MOV r_d, r_s; SHIFT/ALU and SHIFT #imm; ADD/AND/OR/XOR -> 1 ARM64 insn (incl. x10..x13 slots via eff/nx_eff)
            if (!fused &&
                (tr_try_emit_mov_reg_op(&eff, &nx_eff, live_after[i], live_after[i + 1]) ||
                 tr_try_emit_shift_alu(&eff, &nx_eff, live_after[i], live_after[i + 1]))) {
                tr_update_zext(&eff);
                tr_update_zext(&nx_eff);
                insn_arm[i + 1] = insn_arm[i];
                i++;
                fused = true;
            }
        }

        if (!fused) {
            if (has_stk_chk && !is_licm_i)
                t2_emit_stk_alias_chk(in, stk_base, stk_min_disp, stk_max_end, pend, &pend_cnt, has_t2_dirty,
                                      &u_iv_fix[i], &x87_plan);
            if (kind == T2_K_COLD_EXIT) {
                if (tr_sha1_rev_mask) ext_sha1_rev_flush_all();
                if (ext_ymm_cache_has_dirty()) ext_ymm_cache_flush_dirty();
                t2_add_pend_iv(pend, &pend_cnt, tr_cc, in->rip, 1, has_t2_dirty, false, &u_iv_fix[i], &x87_plan);
                b_rel(0);
            } else if (kind == T2_K_INLINE_CALL) {
                // Push exact x86 return address onto guest stack (4B in tr_compat, 8B in 64-bit).
                tr_emit_movimm_gva(S0, in->next, tr_compat);
                if (tr_compat)
                    E(0xB8000C00u | ((u32)-4 & 0x1ffu) << 12 | 4u << 5 | (u32)S0); // str w16, [x4, #-4]!
                else
                    E(0xF81F8C80u | (u32)S0); // str x16, [x4, #-8]!
                tr_zext8 &= (u16)~(1u << 4);
                tr_zext16 &= (u16)~(1u << 4);
                tr_const_gpr_mask &= (u16)~(1u << 4);
            } else if (kind == T2_K_IC_CALL_INLINE) {
                // Monomorphic IC guard -> inline hot leaf callee (zero-flag guard, exact miss bail to in->rip).
                if (in->rm_reg) {
                    if (in->sz < 4) ubfx(0, S0, in->rm, 0, in->sz * 8);
                    else mov_reg(!tr_compat, S0, in->rm);
                } else {
                    ldst(1, in->sz, S0, addr_prepare(in, in->sz));
                }
                tr_emit_movimm_gva(S1, u_ic_target[i], tr_compat);
                logic_reg(1, 2, 0, S1, S1, S0); // eor x17, x17, x16 (preserves NZCV!)
                u32 *ic_miss = tr_cc;
                cbz(1, 1, S1, 0);               // cbnz x17, L_ic_miss
                if (in->rip == d->head_rip && body_bail_cnt < 16)
                    body_bail_sites[body_bail_cnt++] = ic_miss;
                else
                    t2_add_pend_ex(pend, &pend_cnt, ic_miss, in->rip, 0, has_t2_dirty, true, 0, 0);
                tr_emit_movimm_gva(S0, in->next, tr_compat);
                if (tr_compat)
                    E(0xB8000C00u | ((u32)-4 & 0x1ffu) << 12 | 4u << 5 | (u32)S0);
                else
                    E(0xF81F8C80u | (u32)S0);
                tr_zext8 &= (u16)~(1u << 4);
                tr_zext16 &= (u16)~(1u << 4);
                tr_const_gpr_mask &= (u16)~(1u << 4);
            } else if (kind == T2_K_IC_CALL_DIRECT) {
                // Monomorphic IC guard -> direct-linked BL SVC_CALL hot_rip (non-leaf virtual call devirtualization).
                if (in->rm_reg) {
                    if (in->sz < 4) ubfx(0, S0, in->rm, 0, in->sz * 8);
                    else mov_reg(!tr_compat, S0, in->rm);
                } else {
                    ldst(1, in->sz, S0, addr_prepare(in, in->sz));
                }
                tr_emit_movimm_gva(S1, u_ic_target[i], tr_compat);
                logic_reg(1, 2, 0, S1, S1, S0);
                u32 *ic_miss = tr_cc;
                cbz(1, 1, S1, 0);
                if (tr_use_native_l1(d->cpl, d->compat) && !has_t2_dirty && ic_miss_l1_cnt < 32) {
                    ic_miss_l1[ic_miss_l1_cnt].site = ic_miss;
                    ic_miss_l1[ic_miss_l1_cnt].call_rip = in->rip;
                    ic_miss_l1[ic_miss_l1_cnt].ret_rip = in->next;
                    ic_miss_l1[ic_miss_l1_cnt].fall_u = u_fall[i];
                    ic_miss_l1[ic_miss_l1_cnt].ext_fall = u_ext_fall[i];
                    ic_miss_l1_cnt++;
                } else if (in->rip == d->head_rip && body_bail_cnt < 16)
                    body_bail_sites[body_bail_cnt++] = ic_miss;
                else
                    t2_add_pend_ex(pend, &pend_cnt, ic_miss, in->rip, 0, has_t2_dirty, true, 0, 0);
                tr_emit_movimm_gva(S0, in->next, tr_compat);
                if (tr_compat)
                    E(0xB8000C00u | ((u32)-4 & 0x1ffu) << 12 | 4u << 5 | (u32)S0);
                else
                    E(0xF81F8C80u | (u32)S0);
                adr_words(S1, 3);
                E(0xA9800000u | ((u32)-2 & 0x7fu) << 15 | (u32)S1 << 10 | (u32)RS << 5 | (u32)S0);
                t2_add_call_pend(pend, &pend_cnt, tr_cc, u_ic_target[i]);
                bl_rel(0);
                tr_ad_page = ~0ULL;
                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                ext_ymm_cache_reset();
                sse_mmx_cache_reset();
            } else if (kind == T2_K_CALL_DIRECT) {
                tr_emit_movimm_gva(S0, in->next, tr_compat);
                if (tr_compat)
                    E(0xB8000C00u | ((u32)-4 & 0x1ffu) << 12 | 4u << 5 | (u32)S0);
                else
                    E(0xF81F8C80u | (u32)S0);
                adr_words(S1, 3);
                E(0xA9800000u | ((u32)-2 & 0x7fu) << 15 | (u32)S1 << 10 | (u32)RS << 5 | (u32)S0);
                t2_add_call_pend(pend, &pend_cnt, tr_cc, u_ic_target[i]);
                bl_rel(0);
                tr_ad_page = ~0ULL;
                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                ext_ymm_cache_reset();
                sse_mmx_cache_reset();
            } else if (kind == T2_K_CALLI_L1) {
                if (in->rm_reg) {
                    if (in->sz < 4) ubfx(0, S0, in->rm, 0, in->sz * 8);
                    else mov_reg(!tr_compat, S0, in->rm);
                } else {
                    ldst(1, in->sz, S0, addr_prepare(in, in->sz));
                }
                tr_emit_movimm_gva(S1, in->next, tr_compat);
                if (tr_compat)
                    E(0xB8000C00u | ((u32)-4 & 0x1ffu) << 12 | 4u << 5 | (u32)S1);
                else
                    E(0xF81F8C80u | (u32)S1);
                adr_words(AD, 4);
                E(0xA9800000u | ((u32)-2 & 0x7fu) << 15 | (u32)AD << 10 | (u32)RS << 5 | (u32)S1);
                if (stub_reloc_cnt < T2_MAX_STUB_RELOCS)
                    stub_relocs[stub_reloc_cnt++] = (T2StubReloc){ (u32)(tr_cc - local_buf), AOT_STUB_LOOKUP_L1_FAST, 1, 0 };
                else
                    overflow = true;
                tr_aot_note_stub(tr_cc, AOT_STUB_LOOKUP_L1_FAST, true);
                bl_rel(0);
                blr(S2);
                tr_ad_page = ~0ULL;
                tr_zext8 = tr_zext16 = tr_const_gpr_mask = 0;
                ext_ymm_cache_reset();
                sse_mmx_cache_reset();
            } else if (kind == T2_K_IC_JMPI) {
                // Monomorphic IC guard -> direct branch/fallthrough for jump-table / virtual tail OP_JMPI.
                if (in->rm_reg) {
                    if (in->sz < 4) ubfx(0, S0, in->rm, 0, in->sz * 8);
                    else mov_reg(!tr_compat, S0, in->rm);
                } else {
                    ldst(1, in->sz, S0, addr_prepare(in, in->sz));
                }
                tr_emit_movimm_gva(S1, u_ic_target[i], tr_compat);
                logic_reg(1, 2, 0, S1, S1, S0);
                u32 *ic_miss = tr_cc;
                cbz(1, 1, S1, 0);
                if (in->rip == d->head_rip && body_bail_cnt < 16)
                    body_bail_sites[body_bail_cnt++] = ic_miss;
                else
                    t2_add_pend_ex(pend, &pend_cnt, ic_miss, in->rip, 0, has_t2_dirty, true, 0, 0);
                int t = u_tgt[i];
                if (t == i + 1) {
                    // Fall straight through into hot switch case (0 extra instructions!).
                } else if (t == -2) {
                    b_rel((int)(loop_hdr_arm - tr_cc));
                } else if (t >= 0) {
                    if (fwd_cnt < T2_MAX_FWD)
                        fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 1};
                    b_rel(0);
                } else {
                    t2_add_pend_ex(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 1, has_t2_dirty, true, 0, 0);
                    b_rel(0);
                }
            } else if (kind == T2_K_INLINE_RET) {
                // Pop return address (plus any __stdcall ret imm16) and continue directly to call_in->next.
                u32 pop_bytes = (u32)(tr_compat ? 4 : 8) + (u32)in->imm;
                add_imm(!tr_compat, 0, 0, 4, 4, pop_bytes);
                tr_zext8 &= (u16)~(1u << 4);
                tr_zext16 &= (u16)~(1u << 4);
            } else if (u_iter0_jrcxz_inv[i]) {
                // Intermediate inverted LOOP (sub==2, !addr16): dec rcx/ecx; cbz -> exit, else fall into next copy.
                int sf = in->addr32 ? 0 : 1;
                add_imm(sf, 1, 0, 1, 1, 1);
                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i], &x87_plan);
                cbz(0, sf, 1, 0);
            } else if (in->op == OP_JCC) {
                int t = u_tgt[i];
                bool dirty_now = ext_ymm_cache_has_dirty();
                if (t == -2) {
                    if (dirty_now) ext_ymm_cache_flush_dirty();
                } else if (t >= 0 && dirty_now) {
                    ext_ymm_cache_flush_dirty();
                }
                int acc = x86_to_arm_cc[in->cc];
                if (acc < 0) {
                    emit_parity(S4);
                    if (t == -2) {
                        cbz(in->cc == 10, 0, S4, (int)(loop_hdr_arm - tr_cc));
                    } else if (t >= 0) {
                        if (fwd_cnt < T2_MAX_FWD)
                            fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                        cbz(in->cc == 10, 0, S4, 0);
                    } else {
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i], &x87_plan);
                        cbz(in->cc == 10, 0, S4, 0);
                    }
                } else {
                    if (t == -2) {
                        b_cond(acc, (int)(loop_hdr_arm - tr_cc));
                    } else if (t >= 0) {
                        if (fwd_cnt < T2_MAX_FWD)
                            fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                        b_cond(acc, 0);
                    } else {
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i], &x87_plan);
                        b_cond(acc, 0);
                    }
                }
            } else if (in->op == OP_JRCXZ) {
                int t = u_tgt[i];
                bool dirty_now = ext_ymm_cache_has_dirty();
                if (t == -2) {
                    if (dirty_now) ext_ymm_cache_flush_dirty();
                } else if (t >= 0 && dirty_now) {
                    ext_ymm_cache_flush_dirty();
                }
                int sub = in->sub, sf = in->addr32 ? 0 : 1;
                if (in->addr16) {
                    if (sub >= 2) {
                        add_imm(0, 1, 0, S0, 1, 1);
                        bfi(1, 1, S0, 0, 16);
                    }
                    ubfx(0, S0, 1, 0, 16);
                    u32 *over = NULL;
                    if (sub >= 3) { over = tr_cc; b_cond(sub == 3 ? 1 : 0, 0); }
                    if (t == -2) {
                        cbz(sub >= 2, 0, S0, (int)(loop_hdr_arm - tr_cc));
                    } else if (t >= 0) {
                        if (fwd_cnt < T2_MAX_FWD) fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                        cbz(sub >= 2, 0, S0, 0);
                    } else {
                        t2_add_pend(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, &x87_plan);
                        cbz(sub >= 2, 0, S0, 0);
                    }
                    if (over) *over |= ((u32)(tr_cc - over) & 0x7ffffu) << 5;
                } else {
                    if (sub >= 2) add_imm(sf, 1, 0, 1, 1, 1);
                    u32 *over = NULL;
                    if (sub >= 3) { over = tr_cc; b_cond(sub == 3 ? 1 : 0, 0); }
                    int csf = (sub == 0) ? 1 : (sub == 1 ? 0 : sf);
                    if (t == -2) {
                        cbz(sub >= 2, csf, 1, (int)(loop_hdr_arm - tr_cc));
                    } else if (t >= 0) {
                        if (fwd_cnt < T2_MAX_FWD) fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 0};
                        cbz(sub >= 2, csf, 1, 0);
                    } else {
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i], &x87_plan);
                        cbz(sub >= 2, csf, 1, 0);
                    }
                    if (over) *over |= ((u32)(tr_cc - over) & 0x7ffffu) << 5;
                }
                tr_update_zext(in);
            } else if (in->op == OP_JMP) {
                int t = u_tgt[i];
                if (ext_ymm_cache_has_dirty()) ext_ymm_cache_flush_dirty();
                if (t == -2) {
                    b_rel((int)(loop_hdr_arm - tr_cc));
                } else if (t >= 0) {
                    if (fwd_cnt < T2_MAX_FWD)
                        fwd[fwd_cnt++] = (T2Fwd){tr_cc, t, 1};
                    b_rel(0);
                } else {
                    // Route external JMP through cold post-body_end_word stub so all exit flushes stay strictly outside body.
                    t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 1, has_t2_dirty, false, &u_iv_fix[i], &x87_plan);
                    b_rel(0);
                }
            } else if (in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR) {
                emit_sse(in, live_after[i]);
                tr_update_zext(in);
            } else if (in->op == OP_X87) {
                if (x87_plan.active) {
                    u8 pre_rt = x87_plan.cur_rel_top;
                    u8 pre_occ = x87_plan.cur_occ;
                    u32 *slow_site = NULL;
                    bool slow_tbz = false;
                    if (!t2_x87_emit_insn(in, &x87_plan, live_after[i] != 0, &slow_site, &slow_tbz)) {
                        overflow = true;
                        break;
                    }
                    if (slow_site) {
                        if (pend_cnt < T2_MAX_PEND) {
                            t2_add_pend_ex(pend, &pend_cnt, slow_site, in->rip, slow_tbz ? 2 : 0,
                                           has_t2_dirty, true, pre_rt, pre_occ);
                        } else {
                            overflow = true;
                            break;
                        }
                    }
                    if (in->rm_reg && in->sub == 7 && in->opc == 0xE0) {
                        tr_zext8 &= (u16)~1u;
                        tr_zext16 &= (u16)~1u;
                        tr_const_gpr_mask &= (u16)~1u;
                    }
                    if (!in->rm_reg)
                        tr_ad_page = ~0ULL;
                    goto step_done;
                }
                if (tr_x87_fold_enabled()) {
                    Insn fold_insns[T2_MAX_UNROLL_INSNS];
                    bool fold_tgt[T2_MAX_UNROLL_INSNS];
                    u8 fold_live[T2_MAX_UNROLL_INSNS];
                    int span = 0;
                    while (span < T2_MAX_UNROLL_INSNS && i + span < ucnt) {
                        int k = i + span;
                        if (u_kind[k] != T2_K_NORMAL || u_skip_nop[k])
                            break;
                        if (span > 0 && (u_is_target[k] || u_in_callee[k] != u_in_callee[i]))
                            break;
                        int sk_k = -1;
                        bool can_sub_k = !(u_in_callee[k] && stk_base == 4);
                        fold_insns[span] = can_sub_k ? t2_subst_stk(&ulist[k], stk_base, stk_slots, stk_cnt, &sk_k) : ulist[k];
                        fold_tgt[span] = (span == 0) ? false : u_is_target[k];
                        fold_live[span] = live_after[k];
                        span++;
                        if (u_fall[k] != k + 1 || (i + span < ucnt && ulist[k].next != ulist[i + span].rip))
                            break;
                    }
                    TrX87PcMapCtx xctx = {
                        .dst = local_pcm, .n = &pcm_cnt, .cap = T2_MAX_PCMAP,
                        .start = local_buf, .base_rip = pcm_base_rip, .overflow = &overflow,
                    };
                    X87FoldColdBail cold_bail;
                    memset(&cold_bail, 0, sizeof cold_bail);
                    int xconsumed = emit_x87_try_fold_ex(fold_insns, 0, span, fold_tgt, fold_live,
                                                          &tr_zext8, &tr_zext16,
                                                          (i > pcmap_suppress_until) ? tr_x87_pcm_cb : NULL,
                                                          &xctx, T2_MAX_UNROLL_INSNS, &cold_bail);
                    if (xconsumed > 0) {
                        bool can_head_bail = (i == 0) && !ext_ymm_cache_has_dirty();
                        for (u8 g = 0; g < cold_bail.guard_cnt; g++) {
                            if (can_head_bail && !cold_bail.guard_is_tbz[g] && body_bail_cnt < 8) {
                                body_bail_sites[body_bail_cnt++] = cold_bail.guard_sites[g];
                            } else if (pend_cnt < T2_MAX_PEND) {
                                t2_add_pend_ex(pend, &pend_cnt, cold_bail.guard_sites[g],
                                               fold_insns[0].rip, cold_bail.guard_is_tbz[g] ? 2 : 0,
                                               has_t2_dirty, true, 0, 0);
                            } else {
                                overflow = true;
                                break;
                            }
                        }
                        for (int k = 1; k < xconsumed; k++)
                            insn_arm[i + k] = insn_arm[i];
                        i += xconsumed - 1;
                        tr_ad_page = ~0ULL;
                        tr_zext8 = tr_zext16 = 0;
                        tr_const_gpr_mask = 0;
                        goto step_done;
                    }
                }
                emit_x87(in);
                tr_ad_page = ~0ULL;
                tr_zext8 = tr_zext16 = 0;
                tr_const_gpr_mask = 0;
            step_done: ;
            } else if (in->op == OP_EXT) {
                if (tr_opt_dead_ymm_zero && in->ext.op_cnt >= 2 &&
                    in->ext.op_type[0] == EXT_OP_VEC && in->ext.op_bytes[0] == 16) {
                    int dr = in->ext.op_reg[0];
                    int dk = ext_ymm_hi_dead_until(ulist, i, ucnt, u_is_target, dr);
                    if (dk > i) {
                        tr_dead_ymm_hi_mask = (u16)(1u << dr);
                        if (dk > pcmap_suppress_until)
                            pcmap_suppress_until = dk;
                    }
                }
                emit_ext(in, live_after[i]);
                tr_dead_ymm_hi_mask = 0;
                tr_update_zext(in);
            } else {
                emit_int(&eff, live_after[i]);
                tr_update_zext(in);
            }
        }

        // Disconnected fallthrough (non-adjacent sub-block inside region or early inline return).
        int f = u_fall[i];
        if (!t2_ir_uncond_term(&ulist[i], u_kind[i]) && f != i + 1 && i + 1 < ucnt) {
            ext_sha1_rev_flush_all();
            if (ext_ymm_cache_has_dirty()) ext_ymm_cache_flush_dirty();
            if (x87_plan.active && t2_x87_vmap_dirty(&x87_plan))
                t2_x87_sync_vmap(&x87_plan);
            if (f == -2) {
                b_rel((int)(loop_hdr_arm - tr_cc));
            } else if (f >= 0) {
                if (fwd_cnt < T2_MAX_FWD)
                    fwd[fwd_cnt++] = (T2Fwd){tr_cc, f, 1};
                b_rel(0);
            } else if (f == -1) {
                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_fall[i], 1, has_t2_dirty, false, &u_iv_fix[i], &x87_plan);
                b_rel(0);
            }
        }
    }

    tr_t2_same_page_mem = false;

    if (overflow) {
        ext_ymm_cache_reset();
        sse_mmx_cache_reset();
        ext_sha1_reset();
        tr_t2_mode = false;
        return T2_RES_REJECT;
    }

    ext_sha1_rev_flush_all();
    if (ext_ymm_cache_has_dirty())
        ext_ymm_cache_flush_dirty();
    if (x87_plan.active && t2_x87_vmap_dirty(&x87_plan))
        t2_x87_sync_vmap(&x87_plan);

    // Mark exact end of live resident-state loop body before epilogue & cold exit stubs.
    u32 body_end_word = (u32)(tr_cc - local_buf);

    // Resolve internal forward jumps.
    for (int k = 0; k < fwd_cnt; k++)
        t2_fix(fwd[k].site, fwd[k].form, insn_arm[fwd[k].target_idx]);

    u32 stub_headroom = x87_plan.active ? 256U : 48U;

    // Fallthrough after last instruction of region (loop exit after final latch JCC, or end of acyclic superblock).
    int last_f = u_fall[ucnt - 1];
    if (!t2_ir_uncond_term(&ulist[ucnt - 1], u_kind[ucnt - 1])) {
        if (last_f == -2) {
            b_rel((int)(loop_hdr_arm - tr_cc));
        } else if (last_f == -1) {
            if ((u32)(tr_cc - local_buf) >= T2_MAX_CODE_WORDS - stub_headroom) {
                overflow = true;
            } else {
                t2_emit_iv_fixup(&u_iv_fix[ucnt - 1]);
                if (res_ymm_wr_mask)
                    ext_ymm_emit_resident_flush(res_ymm_wr_mask);
                for (int sk = 0; sk < stk_cnt; sk++)
                    if (stk_slots[sk].writes)
                        t2_emit_stk_ldst(false, stk_slots[sk].sz, stk_slots[sk].phys, stk_base, stk_slots[sk].disp);
                if (borrow_gpr) {
                    for (int sk = 0; sk < stk_cnt; sk++)
                        if (stk_slots[sk].phys < 16U)
                            t2_emit_borrow_gpr_restore(sk, stk_slots[sk].phys);
                }
                if (x87_plan.active)
                    t2_x87_emit_exit_flush(&x87_plan, x87_plan.cur_rel_top, x87_plan.cur_occ);
                for (int j = 0; j < borrow_cnt; j++)
                    ext_emit_t2_borrow_restore(j, borrow_vregs[j]);
                if (x87_plan.active)
                    t2_x87_emit_fpsr_restore();
                svc(SVC_DIRECT);
                t2_stub_lit(u_ext_fall[ucnt - 1]);
            }
        }
    }

    // Emit EL0 polymorphic IC-miss fast-lookup stubs (stay inside Tier-2 on indirect call IC misses).
    for (int m = 0; !overflow && m < ic_miss_l1_cnt; m++) {
        if ((u32)(tr_cc - local_buf) >= T2_MAX_CODE_WORDS - (stub_headroom + 24U)) {
            overflow = true;
            break;
        }
        u32 *stub = tr_cc;
        t2_fix(ic_miss_l1[m].site, 0, stub);
        tr_emit_movimm_gva(S1, ic_miss_l1[m].ret_rip, tr_compat);
        if (pcm_cnt < T2_MAX_PCMAP && ic_miss_l1[m].call_rip >= pcm_base_rip)
            local_pcm[pcm_cnt++] = (PcMap){ (u32)(tr_cc - local_buf), (u16)(ic_miss_l1[m].call_rip - pcm_base_rip) };
        if (tr_compat)
            E(0xB8000C00u | ((u32)-4 & 0x1ffu) << 12 | 4u << 5 | (u32)S1);
        else
            E(0xF81F8C80u | (u32)S1);
        adr_words(AD, 4);
        E(0xA9800000u | ((u32)-2 & 0x7fu) << 15 | (u32)AD << 10 | (u32)RS << 5 | (u32)S1);
        if (stub_reloc_cnt < T2_MAX_STUB_RELOCS)
            stub_relocs[stub_reloc_cnt++] = (T2StubReloc){ (u32)(tr_cc - local_buf), AOT_STUB_LOOKUP_L1_FAST, 1, 0 };
        else {
            overflow = true;
            break;
        }
        tr_aot_note_stub(tr_cc, AOT_STUB_LOOKUP_L1_FAST, true);
        bl_rel(0);
        blr(S2);
        int fu = ic_miss_l1[m].fall_u;
        if (fu == -2)
            b_rel((int)(loop_hdr_arm - tr_cc));
        else if (fu >= 0)
            b_rel((int)(insn_arm[fu] - tr_cc));
        else {
            t2_add_pend_ex(pend, &pend_cnt, tr_cc, ic_miss_l1[m].ext_fall, 1, has_t2_dirty, true, 0, 0);
            b_rel(0);
        }
    }

    // Emit side-exit stubs (with exact deferred IV fixups + dirty YMM8..15 + stack/GPR + x87 + borrowed XMM + FPSR restore).
    for (int k = 0; !overflow && k < pend_cnt; k++) {
        if ((u32)(tr_cc - local_buf) >= T2_MAX_CODE_WORDS - (stub_headroom + 16U)) {
            overflow = true;
            break;
        }
        u32 *stub = tr_cc;
        if (pend[k].kind == SVC_CALL) {
            svc(SVC_CALL);
            t2_stub_lit(pend[k].target);
            t2_fix(pend[k].site, 1, stub);
        } else if (pend[k].dirty_cnt > 0 || has_t2_dirty || pend[k].iv_fix.cnt > 0) {
            t2_emit_iv_fixup(&pend[k].iv_fix);
            if (pend[k].dirty_cnt > 0)
                ext_ymm_emit_flush_list(pend[k].dirty_cnt, pend[k].dirty_vreg, pend[k].dirty_xreg);
            if (res_ymm_wr_mask)
                ext_ymm_emit_resident_flush(res_ymm_wr_mask);
            for (int sk = 0; sk < stk_cnt; sk++)
                if (stk_slots[sk].writes)
                    t2_emit_stk_ldst(false, stk_slots[sk].sz, stk_slots[sk].phys, stk_base, stk_slots[sk].disp);
            if (borrow_gpr) {
                for (int sk = 0; sk < stk_cnt; sk++)
                    if (stk_slots[sk].phys < 16U)
                        t2_emit_borrow_gpr_restore(sk, stk_slots[sk].phys);
            }
            if (x87_plan.active)
                t2_x87_emit_exit_flush(&x87_plan, pend[k].x87_rel_top, pend[k].x87_occ);
            for (int j = 0; j < borrow_cnt; j++)
                ext_emit_t2_borrow_restore(j, borrow_vregs[j]);
            if (x87_plan.active)
                t2_x87_emit_fpsr_restore();
            svc(SVC_DIRECT);
            t2_stub_lit(pend[k].target);
            t2_fix(pend[k].site, pend[k].form, stub);
        } else {
            svc(pend[k].kind);
            t2_stub_lit(pend[k].target);
            if (pend[k].kind == SVC_JCC)
                E((u32)(stub - pend[k].site));
            t2_fix(pend[k].site, pend[k].form, stub);
        }
    }

    // Emit alias-guard & IV-fold tail/page-boundary Tier-1 fallback trampolines (patched by tr_t2_publish to direct B (t1_patch + 1)).
    if (!overflow && pre_bail_cnt > 0) {
        if ((u32)(tr_cc - local_buf) < T2_MAX_CODE_WORDS - 8 && bail_cnt < T2_MAX_BAIL) {
            u32 *stub = tr_cc;
            for (int g = 0; g < pre_bail_cnt; g++)
                t2_fix(pre_bail_sites[g], 0, stub);
            bail_sites[bail_cnt++] = (u32)(tr_cc - local_buf);
            b_rel(0);
        } else {
            overflow = true;
        }
    }
    if (!overflow && (body_bail_cnt > 0 || slow_1x_cnt > 0)) {
        if ((u32)(tr_cc - local_buf) < T2_MAX_CODE_WORDS - stub_headroom && bail_cnt < T2_MAX_BAIL) {
            u32 *stub = tr_cc;
            for (int g = 0; g < body_bail_cnt; g++)
                t2_fix(body_bail_sites[g], 0, stub);
            for (int g = 0; g < slow_1x_cnt; g++)
                t2_fix(slow_1x_sites[g], slow_1x_forms[g], stub);
            if (res_ymm_wr_mask)
                ext_ymm_emit_resident_flush(res_ymm_wr_mask);
            for (int sk = 0; sk < stk_cnt; sk++)
                if (stk_slots[sk].writes)
                    t2_emit_stk_ldst(false, stk_slots[sk].sz, stk_slots[sk].phys, stk_base, stk_slots[sk].disp);
            if (borrow_gpr) {
                for (int sk = 0; sk < stk_cnt; sk++)
                    if (stk_slots[sk].phys < 16U)
                        t2_emit_borrow_gpr_restore(sk, stk_slots[sk].phys);
            }
            if (x87_plan.active)
                t2_x87_emit_exit_flush(&x87_plan, 0, x87_plan.live_in_mask);
            for (int j = 0; j < borrow_cnt; j++)
                ext_emit_t2_borrow_restore(j, borrow_vregs[j]);
            if (x87_plan.active)
                t2_x87_emit_fpsr_restore();
            bail_sites[bail_cnt++] = (u32)(tr_cc - local_buf);
            b_rel(0);
        } else {
            overflow = true;
        }
    }

    // Append cold read-only x87 trap state-map table (zero hot-loop overhead, persisted automatically in AOT cache).
    u32 x87_map_off = 0;
    if (!overflow && x87_plan.active) {
        if ((u32)(tr_cc - local_buf) + x87_map_cnt >= T2_MAX_CODE_WORDS) {
            overflow = true;
        } else {
            x87_map_off = (u32)(tr_cc - local_buf);
            for (u32 m = 0; m < x87_map_cnt; m++)
                E(x87_map[m]);
        }
    }

    T2TrapMeta tmeta;
    memset(&tmeta, 0, sizeof tmeta);
    if (has_t2_dirty) {
        tmeta.body_start_word = (u16)body_start_word;
        tmeta.body_end_word = (u16)body_end_word;
        tmeta.pre_restore_word = (u16)((borrow_cnt > 0 || (borrow_gpr && stk_cnt > 0)) ? pre_restore_word : body_start_word);
        if (x87_plan.active) {
            for (int r = 0; r < 8; r++)
                tmeta.ymm_vreg[r] = x87_plan.dreg[r];
            tmeta.x87_map_off = (u16)x87_map_off;
            tmeta.x87_map_cnt = (u16)x87_map_cnt;
            tmeta.x87_used_mask = x87_plan.used_mask;
            tmeta.x87_wr_mask = x87_plan.wr_mask;
        } else {
            ext_ymm_cache_get_resident_map(tmeta.ymm_reg, tmeta.ymm_vreg);
            tmeta.ymm_wr_mask = res_ymm_wr_mask;
        }
        tmeta.stk_cnt = (u8)stk_cnt;
        tmeta.stk_base = stk_base;
        tmeta.stk_dirty_mask = stk_dirty_mask;
        tmeta.stk_sz_mask = 0;
        bool use_d16 = tr_compat || borrow_gpr;
        for (int sk = 0; sk < stk_cnt; sk++) {
            if (stk_slots[sk].sz == 8)
                tmeta.stk_sz_mask |= (u8)(1U << sk);
            tmeta.stk_phys[sk] = stk_slots[sk].phys;
            if (use_d16)
                tmeta.stk_disp.d16[sk] = (int16_t)stk_slots[sk].disp;
            else
                tmeta.stk_disp.d64[sk] = stk_slots[sk].disp;
        }
        tmeta.borrow_cnt = (u8)borrow_cnt;
        for (int j = 0; j < borrow_cnt; j++)
            tmeta.borrow_vreg[j] = borrow_vregs[j];
        tmeta.flags = (u8)(T2_META_FLAG_ACTIVE |
                           (tr_compat ? T2_META_FLAG_COMPAT32 : 0U) |
                           ((borrow_gpr && stk_cnt > 0) ? T2_META_FLAG_BORROW_GPR : 0U) |
                           (x87_plan.active ? T2_META_FLAG_X87_RES : 0U));
    }

    u32 code_words = (u32)(tr_cc - local_buf);
    ext_ymm_cache_reset();
    sse_mmx_cache_reset();
    ext_sha1_reset();
    tr_t2_mode = false;

    if (overflow || code_words == 0 || code_words >= T2_MAX_CODE_WORDS) {
        tr_aot_cap.active = false;
        return T2_RES_REJECT;
    }

    bool t2_profitable = is_acyclic || (copies > 1) || (res_ymm_cnt > 0) || (ro_pin_cnt > 0) ||
                         (rw_preload_cnt > 0) || x87_plan.active || (x87_cnt >= 2) ||
                         (stk_cnt >= 2 || stk_dirty_mask != 0) ||
                         (inlined_calls > 0) || (ic_inlined > 0) || (ic_direct > 0) || iv_fold_active ||
                         (licm_vec_cnt > 0) || (licm_ptr_cnt > 0) || (licm_ad_page != ~0ULL) ||
                         (sched_hoisted > 0) || (local_ldp_stp >= 2) || (local_pair64 >= 2);
    if (!t2_profitable && !getenv("LC_HVDBT_T2_ALLOW_UNOPT")) {
        tr_aot_cap.active = false;
        return T2_RES_REJECT;
    }

    __atomic_add_fetch(&t2_stat_compiled, 1, __ATOMIC_RELAXED);
    u32 pub_hint = TR_OPT_BIT_T2_LOOP;
    if (prio_max)
        pub_hint |= TR_OPT_BIT_T2_MAX;
    if (aot_prio_is_boosted(d->prio_tier))
        pub_hint |= TR_OPT_BIT_AOT_PIN;
    if (res_ymm_cnt > 0 || ro_pin_cnt > 0)
        pub_hint |= TR_OPT_BIT_YMM_CACHE;
    if (ic_inlined > 0 || ic_direct > 0)
        pub_hint |= TR_OPT_BIT_INLINE_PIC;
    tr_t2_set_pub_opt_hint(pub_hint);
    bool ok = tr_t2_publish_mp(d->t1_idx, d->part, d->p0_slot, d->epoch, d->head_rip, pcm_base_rip,
                               d->key, d->cpl, d->compat, d->patch_word,
                               snaps, snap_cnt, snap_ptrs,
                               local_buf, code_words, local_pcm, pcm_cnt,
                               &tmeta, bail_sites, bail_cnt,
                               stub_reloc_cnt ? stub_relocs : NULL, stub_reloc_cnt);
    tr_t2_set_pub_opt_hint(0);
    if (ok) {
        if (allow_t2_aot && tr_aot_active && tr_aot_cap.active && !tr_aot_cap.ineligible) {
            tr_aot_record_t2_mp(&d->rp, d->head_rip, pcm_base_rip, d->cpl, d->compat,
                                local_buf, code_words, local_pcm, pcm_cnt,
                                &tmeta, bail_sites, bail_cnt, &tr_aot_cap);
        }
        tr_aot_cap.active = false;
        __atomic_add_fetch(&t2_stat_promoted, 1, __ATOMIC_RELAXED);
        t2_note_promo_ts(t2_now_ms());
        if (aot_prio_is_boosted(d->prio_tier))
            aot_priority_note_t2_promoted();
        if (is_acyclic) __atomic_add_fetch(&t2_stat_acyclic, 1, __ATOMIC_RELAXED);
        if (inlined_calls > 0) __atomic_add_fetch(&t2_stat_inlined_calls, (u64)inlined_calls, __ATOMIC_RELAXED);
        if (cold_exits > 0) __atomic_add_fetch(&t2_stat_cold_exits, (u64)cold_exits, __ATOMIC_RELAXED);
        if (copies == 4) __atomic_add_fetch(&t2_stat_unrolled4, 1, __ATOMIC_RELAXED);
        else if (copies == 2) __atomic_add_fetch(&t2_stat_unrolled, 1, __ATOMIC_RELAXED);
        if (res_ymm_cnt > 0) __atomic_add_fetch(&t2_stat_res_ymm_loops, 1, __ATOMIC_RELAXED);
        if (extra_cnt > 0) __atomic_add_fetch(&t2_stat_wide_ymm_loops, 1, __ATOMIC_RELAXED);
        if (bcnt > 96) __atomic_add_fetch(&t2_stat_large_loops, 1, __ATOMIC_RELAXED);
        if (ro_pin_cnt > 0) __atomic_add_fetch(&t2_stat_ro_ymm_loops, 1, __ATOMIC_RELAXED);
        if (stk_cnt > 0) __atomic_add_fetch(&t2_stat_stk_promo_loops, 1, __ATOMIC_RELAXED);
        if (licm_ad_page != ~0ULL) __atomic_add_fetch(&t2_stat_licm_ad_loops, 1, __ATOMIC_RELAXED);
        if (x87_cnt > 0) __atomic_add_fetch(&t2_stat_x87_loops, 1, __ATOMIC_RELAXED);
        if (x87_plan.active) __atomic_add_fetch(&t2_stat_x87_res_loops, 1, __ATOMIC_RELAXED);
        if (snap_cnt > 1) __atomic_add_fetch(&t2_stat_multipage, 1, __ATOMIC_RELAXED);
        if (ic_inlined > 0) __atomic_add_fetch(&t2_stat_ic_inline, (u64)ic_inlined, __ATOMIC_RELAXED);
        if (ic_direct > 0) __atomic_add_fetch(&t2_stat_ic_direct, (u64)ic_direct, __ATOMIC_RELAXED);
        if (iv_fold_active) __atomic_add_fetch(&t2_stat_iv_folded_loops, 1, __ATOMIC_RELAXED);
        if (licm_vec_cnt > 0) __atomic_add_fetch(&t2_stat_licm_const_loops, 1, __ATOMIC_RELAXED);
        if (licm_ptr_cnt > 0) __atomic_add_fetch(&t2_stat_licm_ptr_loops, 1, __ATOMIC_RELAXED);
        if (sched_hoisted > 0) __atomic_add_fetch(&t2_stat_sched_hoisted, (u64)sched_hoisted, __ATOMIC_RELAXED);
        if (t2_log_enabled) {
            fprintf(stderr, "[hvdbt-t2] promoted rip=%llx part=%u slot=%u pages=%d prio=%u acyclic=%d inline=%d ic_inl=%d ic_dir=%d cold=%d body=%d unroll=%d res_ymm=%d(pool=%d,borrow=%d,wr=%x) x87_res=%d(used=%x,wr=%x,borrow=%d) stk=%d(wr=%x,pg=%d,ig=%d) licm_ad=%d words=%u\n",
                    (unsigned long long)d->head_rip, d->part, d->p0_slot, snap_cnt, (unsigned)d->prio_tier, is_acyclic ? 1 : 0,
                    inlined_calls, ic_inlined, ic_direct, cold_exits, bcnt, copies,
                    res_ymm_cnt, 4 + extra_cnt, borrow_cnt, res_ymm_wr_mask,
                    x87_plan.active ? 1 : 0, x87_plan.used_mask, x87_plan.wr_mask, x87_plan.borrow_cnt,
                    stk_cnt, stk_dirty_mask,
                    pre_guard_cnt, iter_guard_cnt, licm_ad_page != ~0ULL ? 1 : 0, code_words);
        }
        return T2_RES_PROMOTED;
    }
    tr_aot_cap.active = false;
    return T2_RES_REJECT;
}

static T2LoopDesc *t2_find_by_word_locked(u32 word) {
    u32 b;
    if (word >= CC_PART2_WORD) {
        b = 4U;
    } else if (t2_ctx && t2_ctx->p0_ring_active) {
        int s = engine_p0_slot_of_word(word);
        if (s < 0)
            return NULL;
        b = (u32)s;
    } else {
        b = 0U;
    }
    T2LoopDesc *arr = t2_buckets[b];
    u32 cnt = t2_bucket_cnt[b];
    if (!arr || cnt == 0)
        return NULL;
    u32 lo = 0, hi = cnt;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2;
        if (arr[mid].entry_word <= word)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return NULL;
    T2LoopDesc *ld = &arr[lo - 1];
    return (word >= ld->entry_word && word < ld->entry_word + ld->arm_words) ? ld : NULL;
}

// ---- Runtime Live Tier Switching (T1 <-> T2 <-> T3), T2TierRegistry, Online Async t3_worker & LC_HVDBT_LIVE_CTL ----

#define T2_TIER_ANCHOR_MAX 4096U
#define T2_PROMO_RING_SZ   256U
#define T2_PAGE_ACT_CAP    2048U
#define T3_QUEUE_CAP       256U
#define T3_SUBPROC_TIMEOUT_MS 15000ULL

#define T3BIN_FLAG_AS_T1    (1u << 0)
#define T3BIN_FLAG_COMPAT   (1u << 1)
#define T3BIN_FLAG_LEGACY32 (1u << 2)
#define T3BIN_FLAG_GUEST_FP (1u << 3)

typedef struct __attribute__((packed)) {
    char     magic[8]; // "HVDBTT3B"
    uint64_t head_rip;
    uint16_t page_offset;
    uint16_t min_off;
    uint16_t span_bytes;
    uint16_t t3_flags;
    uint32_t code_words;
    uint32_t pcm_count;
    uint32_t reloc_count;
} LiveT3BinHdr;
_Static_assert(sizeof(LiveT3BinHdr) == 36, "LiveT3BinHdr must be 36 bytes");

typedef struct {
    u32 *t1_patch_ptr;
    u64  t1_patch_va;
    u32  t1_patch_word;
    u32 *t2_code_ptr;
    u64  t2_code_va;
    u32 *t3_code_ptr;
    u64  t3_code_va;
    u64  page_hash;
    u64  frame0;
    u64  head_rip;
    u64  entry_rip;
    AotKey t2_key;
    u32  t1_idx;
    u32  key;
    u64  epoch;
    int  part;
    u32  p0_slot;
    u8   cpl;
    u8   active_tier; // 1, 2, or 3 currently patched at t1_patch_ptr
    bool dead;
    bool compat;
    bool legacy32;
    bool t3_queued;
    bool t3_attempted;
    bool t3_failed;
    bool t3_force;
    u8   t3_skip_reason; // 0=none, 1=write, 2=reloc, 3=call, 4=backedge, 5=priv, 6=other
    u32  opt_bits;
    u16  t2_min_off;
    u16  t2_span_bytes;
    u64  last_seen_ms;
    u8   page_snap[4096];
    bool has_page_snap;
} T2TierAnchor;

typedef struct {
    u64 page_hash;
    u32 aot_hits;
    u32 t3_direct;
    u32 pinned_hits;
    u32 opt_bits;
    u64 last_seen_ms;
} TrPageActivity;

typedef struct {
    u32    anchor_idx;
    u32    t1_idx;
    u32    part;
    u32    p0_slot;
    u32    key;
    u32    t1_patch_word;
    u64    epoch;
    u64    head_rip;
    u64    page_hash;
    u64    frame0;
    AotKey t2_key;
    u8     cpl;
    bool   compat;
    bool   legacy32;
    bool   force_t3;
    u8     page_snap[4096];
} T3Job;

static pthread_mutex_t t2_anchor_lock = PTHREAD_MUTEX_INITIALIZER;
static T2TierAnchor   *t2_anchors[T2_TIER_ANCHOR_MAX];
static u32             t2_anchor_cnt;
static u64             t2_anchor_change_gen;

static pthread_mutex_t t2_page_act_lock = PTHREAD_MUTEX_INITIALIZER;
static TrPageActivity  t2_page_act[T2_PAGE_ACT_CAP];

static pthread_mutex_t t2_promo_ring_lock = PTHREAD_MUTEX_INITIALIZER;
static u64             t2_promo_ts_ring[T2_PROMO_RING_SZ];
static u32             t2_promo_ts_head;

static pthread_mutex_t t3_q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  t3_q_cond = PTHREAD_COND_INITIALIZER;
static pthread_cond_t  t3_exit_cond = PTHREAD_COND_INITIALIZER;
static T3Job          *t3_q_ring;
static u32             t3_q_head;
static u32             t3_q_tail;
static u32             t3_q_count;
static pthread_t       t3_thread;
static bool            t3_thread_started;
static bool            t3_worker_exited;
static volatile bool   t3_thread_stop;
static _Atomic int     t3_busy_flag;
static _Atomic pid_t   t3_active_child_pid;
static _Atomic u64     t3_stat_compiled_live;
static _Atomic u64     t3_stat_hotpatched_live;
static _Atomic u64     t3_stat_errors;
static _Atomic u64     t3_tmp_seq;
static _Atomic int     t3_force_live;

static pthread_mutex_t t2_status_write_lock = PTHREAD_MUTEX_INITIALIZER;
static char            t2_live_ctl_path[PATH_MAX];
static char            t2_live_status_path[PATH_MAX];
static char            t2_live_prio_path[PATH_MAX];
static bool            t2_live_ctl_have_stat;
static int64_t         t2_live_ctl_mtime_ns;
static off_t           t2_live_ctl_size;
static ino_t           t2_live_ctl_ino;
static bool            t2_live_ctl_seen_seq;
static u64             t2_live_ctl_last_seq;
static bool            t2_live_prio_have_stat;
static int64_t         t2_live_prio_mtime_ns;
static off_t           t2_live_prio_size;
static ino_t           t2_live_prio_ino;
static u64             t2_live_last_status_ms;
static u64             t2_live_last_status_gen;
static bool            t2_live_log_enabled;
static bool            t2_quiesce_atexit_registered;

static inline int64_t t2_stat_mtime_ns(const struct stat *st) {
#ifdef __APPLE__
    return (int64_t)st->st_mtimespec.tv_sec * 1000000000LL + (int64_t)st->st_mtimespec.tv_nsec;
#else
    return (int64_t)st->st_mtim.tv_sec * 1000000000LL + (int64_t)st->st_mtim.tv_nsec;
#endif
}

static void t2_cond_timedwait_us(pthread_cond_t *cv, pthread_mutex_t *mtx, u32 us) {
#ifdef __APPLE__
    struct timespec ts = { (time_t)(us / 1000000U), (long)((us % 1000000U) * 1000U) };
    pthread_cond_timedwait_relative_np(cv, mtx, &ts);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(us / 1000000U);
    ts.tv_nsec += (long)((us % 1000000U) * 1000U);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(cv, mtx, &ts);
#endif
}

static void t2_note_promo_ts(u64 now_ms) {
    pthread_mutex_lock(&t2_promo_ring_lock);
    t2_promo_ts_ring[t2_promo_ts_head & (T2_PROMO_RING_SZ - 1U)] = now_ms ? now_ms : 1ULL;
    t2_promo_ts_head++;
    pthread_mutex_unlock(&t2_promo_ring_lock);
}

static u64 t2_count_hot_recent(u64 now_ms) {
    u64 cnt = 0;
    pthread_mutex_lock(&t2_promo_ring_lock);
    u32 n = t2_promo_ts_head < T2_PROMO_RING_SZ ? t2_promo_ts_head : T2_PROMO_RING_SZ;
    for (u32 i = 0; i < n; i++) {
        u64 ts = t2_promo_ts_ring[i];
        if (ts > 0 && now_ms >= ts && (now_ms - ts) <= 5000ULL)
            cnt++;
    }
    pthread_mutex_unlock(&t2_promo_ring_lock);
    return cnt;
}

void t2_page_note_activity(u64 page_hash, u32 add_aot_hits, u32 add_t3_direct,
                           u32 add_pinned, u32 add_opt_bits) {
    if (!page_hash)
        return;
    u64 now = t2_now_ms();
    pthread_mutex_lock(&t2_page_act_lock);
    u32 mask = T2_PAGE_ACT_CAP - 1U;
    u32 h = (u32)((page_hash ^ (page_hash >> 32)) * 2654435761U) & mask;
    for (u32 n = 0; n < T2_PAGE_ACT_CAP; n++, h = (h + 1U) & mask) {
        TrPageActivity *e = &t2_page_act[h];
        if (e->page_hash == 0ULL || e->page_hash == page_hash) {
            e->page_hash = page_hash;
            e->aot_hits += add_aot_hits;
            e->t3_direct += add_t3_direct;
            e->pinned_hits += add_pinned;
            e->opt_bits |= add_opt_bits;
            e->last_seen_ms = now;
            break;
        }
    }
    pthread_mutex_unlock(&t2_page_act_lock);
    __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);
}

void t2_anchor_demote_deopt_rip(uint64_t head_rip) {
    typedef struct {
        u32 anchor_idx;
        u32 t1_idx;
        u32 part;
        u32 p0_slot;
        u64 epoch;
        u32 patch_word;
        u64 want_va;
        u8  want_tier;
    } DemoteWork;
    DemoteWork work[16];
    u32 wn = 0;
    pthread_mutex_lock(&t2_anchor_lock);
    for (u32 i = 0; i < t2_anchor_cnt && wn < 16U; i++) {
        T2TierAnchor *a = t2_anchors[i];
        if (!a || a->dead || a->head_rip != head_rip || a->t3_code_va == 0ULL)
            continue;
        a->t3_code_va = 0ULL;
        a->t3_code_ptr = NULL;
        u64 want_va = a->t2_code_va;
        u8 want_tier = want_va ? 2U : 1U;
        work[wn++] = (DemoteWork){
            .anchor_idx = i,
            .t1_idx = a->t1_idx,
            .part = (u32)a->part,
            .p0_slot = a->p0_slot,
            .epoch = a->epoch,
            .patch_word = a->t1_patch_word,
            .want_va = want_va,
            .want_tier = want_tier,
        };
    }
    pthread_mutex_unlock(&t2_anchor_lock);
    for (u32 k = 0; k < wn; k++) {
        bool dead = false;
        bool ok = tr_live_patch_anchor(work[k].t1_idx, work[k].part, work[k].p0_slot,
                                       work[k].epoch, work[k].patch_word, work[k].want_va, &dead);
        pthread_mutex_lock(&t2_anchor_lock);
        T2TierAnchor *a = (work[k].anchor_idx < t2_anchor_cnt) ? t2_anchors[work[k].anchor_idx] : NULL;
        if (a && a->t1_idx == work[k].t1_idx && a->epoch == work[k].epoch) {
            if (dead)
                a->dead = true;
            else if (ok)
                a->active_tier = work[k].want_tier;
        }
        pthread_mutex_unlock(&t2_anchor_lock);
    }
}

void t2_page_clear_direct_t3(u64 page_hash) {
    if (!page_hash)
        return;
    pthread_mutex_lock(&t2_page_act_lock);
    u32 mask = T2_PAGE_ACT_CAP - 1U;
    u32 h = (u32)((page_hash ^ (page_hash >> 32)) * 2654435761U) & mask;
    for (u32 n = 0; n < T2_PAGE_ACT_CAP; n++, h = (h + 1U) & mask) {
        TrPageActivity *e = &t2_page_act[h];
        if (e->page_hash == 0ULL)
            break;
        if (e->page_hash == page_hash) {
            e->t3_direct = 0U;
            break;
        }
    }
    pthread_mutex_unlock(&t2_page_act_lock);
    __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);
}

static void t2_live_write_status(u64 now_ms);
static void t3_sweep_and_enqueue_eligible(void);
static void t3_ensure_worker_started(void);

static bool t3_anchor_is_eligible_locked(const T2TierAnchor *a) {
    if (!a || a->dead || !a->has_page_snap || a->t3_code_va != 0ULL || a->t3_queued || a->t3_attempted ||
        tr_t3_is_deopt_blacklisted(a->head_rip))
        return false;
    if (atomic_load_explicit(&tr_live_t3_enable, memory_order_acquire) == 0)
        return false;
    if (tr_effective_max_tier_for_page(a->page_hash) < 3)
        return false;
    int scope = atomic_load_explicit(&tr_live_tier_scope, memory_order_acquire);
    if (scope == 1 || a->t3_force || atomic_load_explicit(&t3_force_live, memory_order_acquire) != 0)
        return true;
    return aot_prio_is_live_t3(aot_priority_lookup(a->page_hash));
}

static bool t3_enqueue_job(const T3Job *job) {
    bool queued = false;
    pthread_mutex_lock(&t3_q_lock);
    if (!t3_q_ring)
        t3_q_ring = (T3Job *)calloc(T3_QUEUE_CAP, sizeof(T3Job));
    if (t3_q_ring && t3_q_count < T3_QUEUE_CAP && !__atomic_load_n(&t3_thread_stop, __ATOMIC_ACQUIRE)) {
        t3_q_ring[t3_q_tail] = *job;
        t3_q_tail = (t3_q_tail + 1U) % T3_QUEUE_CAP;
        t3_q_count++;
        pthread_cond_signal(&t3_q_cond);
        queued = true;
    }
    pthread_mutex_unlock(&t3_q_lock);
    if (queued)
        t3_ensure_worker_started();
    return queued;
}

static void t3_sweep_and_enqueue_eligible(void) {
    if (atomic_load_explicit(&tr_live_t3_enable, memory_order_acquire) == 0)
        return;
    if (atomic_load_explicit(&tr_live_max_tier, memory_order_acquire) < 3)
        return;

    T3Job *pending = NULL;
    u32 pend_n = 0;
    u32 pend_cap = 0;

    pthread_mutex_lock(&t2_anchor_lock);
    for (u32 i = 0; i < t2_anchor_cnt; i++) {
        T2TierAnchor *a = t2_anchors[i];
        if (!t3_anchor_is_eligible_locked(a))
            continue;
        if (pend_n >= T3_QUEUE_CAP)
            break;
        if (pend_n == pend_cap) {
            u32 ncap = pend_cap ? pend_cap * 2U : 8U;
            if (ncap > T3_QUEUE_CAP) ncap = T3_QUEUE_CAP;
            T3Job *np = (T3Job *)realloc(pending, (size_t)ncap * sizeof(T3Job));
            if (!np)
                break;
            pending = np;
            pend_cap = ncap;
        }
        bool want_force = a->t3_force || (atomic_load_explicit(&t3_force_live, memory_order_acquire) != 0);
        a->t3_queued = true;
        T3Job *j = &pending[pend_n++];
        memset(j, 0, sizeof *j);
        j->anchor_idx = i;
        j->t1_idx = a->t1_idx;
        j->part = (u32)a->part;
        j->p0_slot = a->p0_slot;
        j->key = a->key;
        j->t1_patch_word = a->t1_patch_word;
        j->epoch = a->epoch;
        j->head_rip = a->head_rip;
        j->page_hash = a->page_hash;
        j->frame0 = a->frame0;
        j->t2_key = a->t2_key;
        j->cpl = a->cpl;
        j->compat = a->compat;
        j->legacy32 = a->legacy32;
        j->force_t3 = want_force;
        memcpy(j->page_snap, a->page_snap, 4096);
    }
    pthread_mutex_unlock(&t2_anchor_lock);

    for (u32 k = 0; k < pend_n; k++) {
        if (!t3_enqueue_job(&pending[k])) {
            pthread_mutex_lock(&t2_anchor_lock);
            u32 idx = pending[k].anchor_idx;
            if (idx < t2_anchor_cnt && t2_anchors[idx] &&
                t2_anchors[idx]->t1_idx == pending[k].t1_idx &&
                t2_anchors[idx]->epoch == pending[k].epoch) {
                t2_anchors[idx]->t3_queued = false;
            }
            pthread_mutex_unlock(&t2_anchor_lock);
        }
    }
    free(pending);
}

static T2TierAnchor *t2_anchor_find_or_alloc_locked(u32 t1_idx, u64 epoch, u32 *out_idx) {
    u32 free_slot = T2_TIER_ANCHOR_MAX;
    for (u32 i = 0; i < t2_anchor_cnt; i++) {
        T2TierAnchor *a = t2_anchors[i];
        if (!a) {
            if (free_slot == T2_TIER_ANCHOR_MAX)
                free_slot = i;
            continue;
        }
        if (!a->dead && a->t1_idx == t1_idx && a->epoch == epoch) {
            if (out_idx) *out_idx = i;
            return a;
        }
        if (a->dead && free_slot == T2_TIER_ANCHOR_MAX)
            free_slot = i;
    }
    u32 slot = free_slot;
    if (slot == T2_TIER_ANCHOR_MAX) {
        if (t2_anchor_cnt >= T2_TIER_ANCHOR_MAX)
            return NULL;
        slot = t2_anchor_cnt++;
    }
    if (!t2_anchors[slot]) {
        t2_anchors[slot] = (T2TierAnchor *)calloc(1, sizeof(T2TierAnchor));
        if (!t2_anchors[slot])
            return NULL;
    } else {
        memset(t2_anchors[slot], 0, sizeof(T2TierAnchor));
    }
    if (out_idx) *out_idx = slot;
    return t2_anchors[slot];
}

void t2_anchor_on_t2_published(u32 t1_idx, u32 part, u32 p0_slot, u64 epoch,
                               u32 patch_word, u32 *t1_patch_ptr, u64 t1_patch_va,
                               u32 *t2_code_ptr, u64 t2_code_va,
                               u64 page_hash, u64 frame0, u64 entry_rip, u64 head_rip,
                               u32 key, u8 cpl, bool compat, bool legacy32,
                               u8 active_tier, u32 opt_bits, u16 min_off, u16 span_bytes,
                               const AotKey *t2_key, const u8 page_snap[4096]) {
    u64 now = t2_now_ms();
    bool enqueue_now = false;
    T3Job *job = NULL;
    pthread_mutex_lock(&t2_anchor_lock);
    u32 aidx = 0;
    T2TierAnchor *a = t2_anchor_find_or_alloc_locked(t1_idx, epoch, &aidx);
    if (a) {
        a->t1_patch_ptr = t1_patch_ptr;
        a->t1_patch_va = t1_patch_va;
        a->t1_patch_word = patch_word;
        a->t2_code_ptr = t2_code_ptr;
        a->t2_code_va = t2_code_va;
        a->page_hash = page_hash;
        a->frame0 = frame0;
        a->head_rip = head_rip;
        a->entry_rip = entry_rip;
        if (t2_key) a->t2_key = *t2_key;
        a->t1_idx = t1_idx;
        a->key = key;
        a->epoch = epoch;
        a->part = (int)part;
        a->p0_slot = p0_slot;
        a->cpl = cpl;
        a->active_tier = active_tier;
        a->dead = false;
        a->compat = compat;
        a->legacy32 = legacy32;
        a->opt_bits |= opt_bits;
        a->t2_min_off = min_off;
        a->t2_span_bytes = span_bytes;
        a->last_seen_ms = now;
        if (page_snap && !a->has_page_snap) {
            memcpy(a->page_snap, page_snap, 4096);
            a->has_page_snap = true;
        }
        if (t3_anchor_is_eligible_locked(a)) {
            job = (T3Job *)calloc(1, sizeof(T3Job));
            if (job) {
                a->t3_queued = true;
                job->anchor_idx = aidx;
                job->t1_idx = t1_idx;
                job->part = part;
                job->p0_slot = p0_slot;
                job->key = key;
                job->t1_patch_word = patch_word;
                job->epoch = epoch;
                job->head_rip = head_rip;
                job->page_hash = page_hash;
                job->frame0 = frame0;
                job->t2_key = a->t2_key;
                job->cpl = cpl;
                job->compat = compat;
                job->legacy32 = legacy32;
                job->force_t3 = a->t3_force || (atomic_load_explicit(&t3_force_live, memory_order_acquire) != 0);
                memcpy(job->page_snap, a->page_snap, 4096);
                enqueue_now = true;
            }
        }
    }
    pthread_mutex_unlock(&t2_anchor_lock);
    __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);

        if (enqueue_now && job) {
        if (!t3_enqueue_job(job)) {
            pthread_mutex_lock(&t2_anchor_lock);
            if (aidx < t2_anchor_cnt && t2_anchors[aidx] &&
                t2_anchors[aidx]->t1_idx == t1_idx && t2_anchors[aidx]->epoch == epoch)
                t2_anchors[aidx]->t3_queued = false;
            pthread_mutex_unlock(&t2_anchor_lock);
        }
        free(job);
    }
}

static void t2_register_t3_fallback_anchor(const T2LoopDesc *d) {
    if (!d || !d->has_backedge || !t2_cc_base)
        return;
    if (atomic_load_explicit(&tr_live_t3_enable, memory_order_acquire) == 0)
        return;
    if (!tr_t2_loop_alive_for_anchor(d->t1_idx, d->part, d->p0_slot, d->epoch, d->patch_word))
        return;
    u64 frame0 = d->rp.pages[0].frame_gpa;
    if (frame0 == ~0ULL || frame0 >= t2_cfg.ram_size)
        return;
    u16 soff = d->rp.pages[0].snap_off;
    u16 slen = d->rp.pages[0].snap_len;
    if (slen == 0 || (u32)soff + slen > 4096U) {
        soff = 0;
        slen = 4096U;
    }
    u32 *t1_patch = t2_cc_base + d->patch_word;
    tr_set_walk_mode((d->legacy32 ? TR_WALK_LEGACY32 : 0) | (d->fp_trap ? TR_WALK_FP_TRAP : 0));
    AotKey t3k = tr_build_t3_key(d->page0_hash, d->head_rip, d->cpl, d->compat, d->legacy32);
    u8 page_snap[4096];
    memcpy(page_snap, t2_ram_at(frame0), 4096);
    if (!tr_t2_loop_alive_for_anchor(d->t1_idx, d->part, d->p0_slot, d->epoch, d->patch_word))
        return;
    t2_anchor_on_t2_published(d->t1_idx, d->part, d->p0_slot, d->epoch,
                              d->patch_word, t1_patch, tr_cc_va(t1_patch),
                              NULL, 0ULL,
                              d->page0_hash, frame0, d->entry_rip, d->head_rip,
                              d->key, d->cpl, d->compat, d->legacy32,
                              1U, 0U, soff, slen, &t3k, page_snap);
}

void t2_anchor_on_t3_published(u32 t1_idx, u32 part, u32 p0_slot, u64 epoch,
                               u32 patch_word, u32 *t1_patch_ptr, u64 t1_patch_va,
                               u32 *t3_code_ptr, u64 t3_code_va,
                               u64 page_hash, u64 frame0, u64 entry_rip, u64 head_rip,
                               u32 key, u8 cpl, bool compat, bool legacy32,
                               u8 active_tier, u32 opt_bits, u16 min_off, u16 span_bytes,
                               const AotKey *t2_key, const u8 page_snap[4096]) {
    u64 now = t2_now_ms();
    pthread_mutex_lock(&t2_anchor_lock);
    T2TierAnchor *a = t2_anchor_find_or_alloc_locked(t1_idx, epoch, NULL);
    if (a) {
        a->t1_patch_ptr = t1_patch_ptr;
        a->t1_patch_va = t1_patch_va;
        a->t1_patch_word = patch_word;
        a->t3_code_ptr = t3_code_ptr;
        a->t3_code_va = t3_code_va;
        a->page_hash = page_hash;
        a->frame0 = frame0;
        a->head_rip = head_rip;
        a->entry_rip = entry_rip;
        if (t2_key) a->t2_key = *t2_key;
        a->t1_idx = t1_idx;
        a->key = key;
        a->epoch = epoch;
        a->part = (int)part;
        a->p0_slot = p0_slot;
        a->cpl = cpl;
        a->active_tier = active_tier;
        a->dead = false;
        a->compat = compat;
        a->legacy32 = legacy32;
        a->t3_queued = false;
        a->t3_attempted = true;
        a->t3_failed = false;
        a->opt_bits |= (opt_bits | TR_OPT_BIT_T3_LLVM);
        a->t2_min_off = min_off;
        a->t2_span_bytes = span_bytes;
        a->last_seen_ms = now;
        if (page_snap && !a->has_page_snap) {
            memcpy(a->page_snap, page_snap, 4096);
            a->has_page_snap = true;
        }
    }
    pthread_mutex_unlock(&t2_anchor_lock);
    __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);
}

static void t2_anchor_on_kill(u32 t1_idx) {
    pthread_mutex_lock(&t2_anchor_lock);
    for (u32 i = 0; i < t2_anchor_cnt; i++) {
        T2TierAnchor *a = t2_anchors[i];
        if (a && !a->dead && a->t1_idx == t1_idx)
            a->dead = true;
    }
    pthread_mutex_unlock(&t2_anchor_lock);
    __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);
}

static void t2_anchor_on_flush(bool everything, int evicted_p0_slot, bool reset_t2_p0) {
    pthread_mutex_lock(&t2_anchor_lock);
    for (u32 i = 0; i < t2_anchor_cnt; i++) {
        T2TierAnchor *a = t2_anchors[i];
        if (!a || a->dead)
            continue;
        if (everything) {
            a->dead = true;
        } else if (evicted_p0_slot < 0) {
            if (a->part == 1)
                a->dead = true;
        } else {
            if (a->part == 0 && (reset_t2_p0 || a->p0_slot == (u32)evicted_p0_slot))
                a->dead = true;
        }
    }
    pthread_mutex_unlock(&t2_anchor_lock);
    __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);
}

// Re-evaluates ALL active anchors against global tr_live_max_tier + per-page HVPRIO01 overrides,
// atomically hot-patching every OSR anchor (WORD_NOP <-> B t2 <-> B t3) in <0.1 ms with zero reboot!
static void tr_live_reconcile_all(bool check_direct_downgrade) {
    typedef struct {
        u32 anchor_idx;
        u32 t1_idx;
        u32 part;
        u32 p0_slot;
        u64 epoch;
        u32 patch_word;
        u64 page_hash;
        u64 desired_va;
        u8  desired_tier;
        bool need_t2_compile;
    } AnchorWork;

    AnchorWork *work = NULL;
    u32 wn = 0;

    pthread_mutex_lock(&t2_anchor_lock);
    if (t2_anchor_cnt > 0)
        work = (AnchorWork *)malloc((size_t)t2_anchor_cnt * sizeof(AnchorWork));
    for (u32 i = 0; work && i < t2_anchor_cnt; i++) {
        T2TierAnchor *a = t2_anchors[i];
        if (!a || a->dead)
            continue;
        int eff = tr_effective_max_tier_for_page(a->page_hash);
        if (eff >= 3 && tr_t3_is_deopt_blacklisted(a->head_rip))
            eff = 2;
        u64 want_va = 0ULL;
        u8 want_tier = 1U;
        bool need_t2 = false;
        if (eff >= 3) {
            if (a->t3_code_va != 0ULL) {
                want_va = a->t3_code_va;
                want_tier = 3U;
            } else if (a->t2_code_va != 0ULL) {
                want_va = a->t2_code_va;
                want_tier = 2U;
            } else {
                want_va = 0ULL;
                want_tier = 1U;
                need_t2 = true;
            }
        } else if (eff == 2) {
            if (a->t2_code_va != 0ULL) {
                want_va = a->t2_code_va;
                want_tier = 2U;
            } else {
                want_va = 0ULL;
                want_tier = 1U;
                need_t2 = true;
            }
        } else {
            want_va = 0ULL;
            want_tier = 1U;
        }
        work[wn++] = (AnchorWork){
            .anchor_idx = i,
            .t1_idx = a->t1_idx,
            .part = (u32)a->part,
            .p0_slot = a->p0_slot,
            .epoch = a->epoch,
            .patch_word = a->t1_patch_word,
            .page_hash = a->page_hash,
            .desired_va = want_va,
            .desired_tier = want_tier,
            .need_t2_compile = need_t2,
        };
    }
    pthread_mutex_unlock(&t2_anchor_lock);

    u32 *requeue_t2 = wn ? (u32 *)malloc((size_t)wn * sizeof(u32)) : NULL;
    u32 req_n = 0;

    for (u32 k = 0; k < wn; k++) {
        bool dead = false;
        bool ok = tr_live_patch_anchor(work[k].t1_idx, work[k].part, work[k].p0_slot,
                                       work[k].epoch, work[k].patch_word, work[k].desired_va, &dead);
        pthread_mutex_lock(&t2_anchor_lock);
        T2TierAnchor *a = (work[k].anchor_idx < t2_anchor_cnt) ? t2_anchors[work[k].anchor_idx] : NULL;
        if (a && a->t1_idx == work[k].t1_idx && a->epoch == work[k].epoch) {
            if (dead)
                a->dead = true;
            else if (ok)
                a->active_tier = work[k].desired_tier;
        }
        pthread_mutex_unlock(&t2_anchor_lock);
        if (!dead && work[k].need_t2_compile && requeue_t2)
            requeue_t2[req_n++] = work[k].t1_idx;
    }
    free(work);

    // Anti-leak downgrade guard for unanchored direct-attached AOT Tier-3 blocks.
    if (check_direct_downgrade)
        (void)tr_invalidate_direct_hi_blocks();

    // Wake Tier-2 worker for:
    //  (a) anchors that downgraded from AOT Tier-3 -> Tier-2 and need a live Tier-2 compile, AND
    //  (b) T2_IDLE loops whose page is now permitted (>= 2) and either had prior hits or became priority-boosted.
    bool wake_t2 = false;
    pthread_mutex_lock(&t2_meta_lock);
    for (u32 r = 0; r < req_n; r++) {
        T2LoopDesc *ld = t2_t1_map_find(requeue_t2[r]);
        if (ld && ld->state != T2_DEAD && ld->state != T2_COMPILING &&
            tr_effective_max_tier_for_page(ld->page0_hash) >= 2) {
            ld->state = T2_IDLE;
            ld->attempts = 0;
            ld->prio_eager_pending = true;
            wake_t2 = true;
        }
    }
    for (u32 b = 0; b < T2_BUCKETS; b++) {
        T2LoopDesc *arr = t2_buckets[b];
        u32 cnt = t2_bucket_cnt[b];
        if (!arr)
            continue;
        for (u32 i = 0; i < cnt; i++) {
            T2LoopDesc *ld = &arr[i];
            if (ld->state != T2_IDLE)
                continue;
            u8 p = ld->page0_hash ? aot_priority_lookup(ld->page0_hash) : 0U;
            ld->prio_tier = aot_prio_is_boosted(p) ? p : 0U;
            ld->rp.prio_tier = ld->prio_tier;
            if (tr_effective_max_tier_for_page(ld->page0_hash) >= 2) {
                if (ld->prio_tier >= 1 || ld->hits >= 1U) {
                    ld->prio_eager_pending = true;
                    wake_t2 = true;
                }
            }
        }
    }
    if (wake_t2) {
        u32 ic_c = 0, pr_c = 0;
        for (u32 b = 0; b < T2_BUCKETS; b++) {
            T2LoopDesc *arr = t2_buckets[b];
            u32 cnt = t2_bucket_cnt[b];
            for (u32 i = 0; arr && i < cnt; i++) {
                if (arr[i].state == T2_IDLE) {
                    if (arr[i].has_pending_ic) ic_c++;
                    if (arr[i].prio_eager_pending) pr_c++;
                }
            }
        }
        __atomic_store_n(&t2_pending_ic_cnt, ic_c, __ATOMIC_RELEASE);
        __atomic_store_n(&t2_pending_prio_cnt, pr_c, __ATOMIC_RELEASE);
        t2_wake_gen++;
        pthread_cond_signal(&t2_wake_cond);
    }
    pthread_mutex_unlock(&t2_meta_lock);
    free(requeue_t2);

    // Enqueue any live anchors newly eligible for online Tier-3 compilation.
    t3_sweep_and_enqueue_eligible();
    __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);
}

typedef enum { T3_FORCE_KEEP, T3_FORCE_SET, T3_FORCE_CLEAR } T3ForceAction;

static void tr_live_switch_tier(int new_max_tier, int new_scope, int t3_enable, T3ForceAction action) {
    if (new_max_tier < 1) new_max_tier = 1;
    if (new_max_tier > 3) new_max_tier = 3;
    if (new_scope != 0) new_scope = 1;

    // Both the sweep and Tier-2 publication select jobs under this lock.
    // Already selected jobs keep their own force_t3 copy.
    pthread_mutex_lock(&t2_anchor_lock);
    if (action != T3_FORCE_KEEP) {
        bool force = action == T3_FORCE_SET;
        for (u32 i = 0; i < t2_anchor_cnt; i++) {
            T2TierAnchor *a = t2_anchors[i];
            if (!a) continue;
            if (!force) {
                a->t3_force = false;
            } else if (!a->dead && !a->t3_code_va) {
                a->t3_attempted = false;
                a->t3_failed = false;
                a->t3_skip_reason = 0;
                a->t3_force = true;
            }
        }
        atomic_store_explicit(&t3_force_live, force, memory_order_release);
    }
    int old_max = atomic_exchange_explicit(&tr_live_max_tier, new_max_tier, memory_order_acq_rel);
    atomic_store_explicit(&tr_live_t3_enable, t3_enable, memory_order_release);
    atomic_store_explicit(&tr_live_tier_scope, new_scope, memory_order_release);
    pthread_mutex_unlock(&t2_anchor_lock);
    // Always run direct-T3 downgrade check on global downgrade OR whenever per-page overrides are active.
    tr_live_reconcile_all(new_max_tier < old_max || aot_priority_active());
}

void tr_live_apply_page_overrides(void) {
    tr_live_reconcile_all(true);
}

// ---- Online Async t3_worker (Subprocess Lift + LLVM 23 -O3 Compile + Live Atomic Hot-Patch) ----

static bool t3_path_is_exec(const char *p) { return p && p[0] && access(p, X_OK) == 0; }
static bool t3_path_is_read(const char *p) { return p && p[0] && access(p, R_OK) == 0; }

static bool t3_dir_has_llvm(const char *dir) {
    if (!dir || !dir[0])
        return false;
    char p1[PATH_MAX], p2[PATH_MAX], p3[PATH_MAX];
    snprintf(p1, sizeof p1, "%s/opt", dir);
    snprintf(p2, sizeof p2, "%s/llc", dir);
    snprintf(p3, sizeof p3, "%s/llvm-objdump", dir);
    return t3_path_is_exec(p1) && t3_path_is_exec(p2) && t3_path_is_exec(p3);
}

static bool t3_try_dir_tools(const char *dir, char *out_lift, size_t lift_sz,
                             char *out_compile, size_t comp_sz) {
    if (!dir || !dir[0])
        return false;
    char cand[PATH_MAX];
    if (!out_compile[0]) {
        snprintf(cand, sizeof cand, "%s/t3_compile.py", dir);
        if (t3_path_is_read(cand))
            snprintf(out_compile, comp_sz, "%s", cand);
    }
    if (!out_lift[0]) {
        snprintf(cand, sizeof cand, "%s/t3_lift", dir);
        if (t3_path_is_exec(cand)) {
            snprintf(out_lift, lift_sz, "%s", cand);
        } else {
            snprintf(cand, sizeof cand, "%s/../.build/tier3/t3_lift", dir);
            if (t3_path_is_exec(cand))
                snprintf(out_lift, lift_sz, "%s", cand);
        }
    }
    return out_lift[0] && out_compile[0];
}

static bool t3_resolve_tools(char *lift_out, size_t lift_sz,
                             char *comp_out, size_t comp_sz,
                             char *llvm_out, size_t llvm_sz,
                             char *py_out, size_t py_sz) {
    lift_out[0] = comp_out[0] = llvm_out[0] = py_out[0] = '\0';

    const char *e_lift = getenv("LC_HVDBT_T3_LIFT");
    if (t3_path_is_exec(e_lift))
        snprintf(lift_out, lift_sz, "%s", e_lift);
    const char *e_comp = getenv("LC_HVDBT_T3_COMPILE");
    if (t3_path_is_read(e_comp))
        snprintf(comp_out, comp_sz, "%s", e_comp);

    const char *e_opt = getenv("LC_HVDBT_TIER3_OPT");
    if (e_opt && e_opt[0]) {
        struct stat st;
        if (stat(e_opt, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                (void)t3_try_dir_tools(e_opt, lift_out, lift_sz, comp_out, comp_sz);
            } else {
                char dir[PATH_MAX];
                snprintf(dir, sizeof dir, "%s", e_opt);
                char *sl = strrchr(dir, '/');
                if (sl) {
                    *sl = '\0';
                    (void)t3_try_dir_tools(dir, lift_out, lift_sz, comp_out, comp_sz);
                }
            }
        }
    }

    if (!lift_out[0] || !comp_out[0]) {
        char exe_buf[PATH_MAX];
        exe_buf[0] = '\0';
#ifdef __APPLE__
        uint32_t esz = (uint32_t)sizeof exe_buf;
        if (_NSGetExecutablePath(exe_buf, &esz) != 0)
            exe_buf[0] = '\0';
#else
        ssize_t r = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1U);
        if (r > 0) exe_buf[r] = '\0';
#endif
        if (exe_buf[0]) {
            char real_exe[PATH_MAX];
            const char *base_p = realpath(exe_buf, real_exe) ? real_exe : exe_buf;
            char exe_dir[PATH_MAX];
            snprintf(exe_dir, sizeof exe_dir, "%s", base_p);
            char *sl = strrchr(exe_dir, '/');
            if (sl) {
                *sl = '\0';
                static const char *const rels[] = {
                    "%s/tier3",
                    "%s/../tier3",
                    "%s/../../Tier3LLVM",
                    "%s/../Resources/Runtime/tier3",
                    "%s/../../../Tier3LLVM",
                };
                for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]) && (!lift_out[0] || !comp_out[0]); i++) {
                    char d[PATH_MAX];
                    snprintf(d, sizeof d, rels[i], exe_dir);
                    (void)t3_try_dir_tools(d, lift_out, lift_sz, comp_out, comp_sz);
                }
            }
        }
    }

    const char *llvm_cands[] = {
        getenv("LC_HVDBT_LLVM_BIN"),
        getenv("HVDBT_LLVM_BIN"),
        "/opt/homebrew/opt/llvm/bin",
        "/usr/local/opt/llvm/bin",
        "/usr/bin",
    };
    for (size_t i = 0; i < sizeof(llvm_cands) / sizeof(llvm_cands[0]); i++) {
        if (t3_dir_has_llvm(llvm_cands[i])) {
            snprintf(llvm_out, llvm_sz, "%s", llvm_cands[i]);
            break;
        }
    }

    const char *py_cands[] = {
        getenv("LC_HVDBT_PYTHON3"),
        "/opt/homebrew/bin/python3",
        "/usr/bin/python3",
        "/usr/local/bin/python3",
    };
    for (size_t i = 0; i < sizeof(py_cands) / sizeof(py_cands[0]); i++) {
        if (t3_path_is_exec(py_cands[i])) {
            snprintf(py_out, py_sz, "%s", py_cands[i]);
            break;
        }
    }
    if (!py_out[0])
        snprintf(py_out, py_sz, "python3");

    return lift_out[0] && comp_out[0] && llvm_out[0];
}

static bool t3_run_cmd_timeout_err(char *const argv[], u64 timeout_ms, const char *err_path) {
    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0)
        return false;
    (void)posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    if (err_path && err_path[0])
        (void)posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, err_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    else if (!t2_log_enabled && !t2_live_log_enabled)
        (void)posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    pid_t pid = 0;
    int rc = (strchr(argv[0], '/') != NULL)
                 ? posix_spawn(&pid, argv[0], &fa, NULL, argv, environ)
                 : posix_spawnp(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0 || pid <= 0)
        return false;

    atomic_store_explicit(&t3_active_child_pid, pid, memory_order_release);
    u64 start_ms = t2_now_ms();
    int status = 0;
    bool ok = false;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            ok = WIFEXITED(status) && (WEXITSTATUS(status) == 0);
            break;
        }
        if (w < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (__atomic_load_n(&t3_thread_stop, __ATOMIC_ACQUIRE) || (t2_now_ms() - start_ms) >= timeout_ms) {
            kill(pid, SIGTERM);
            for (int k = 0; k < 20; k++) {
                struct timespec sl = { 0, 5000000L };
                nanosleep(&sl, NULL);
                if (waitpid(pid, &status, WNOHANG) == pid) {
                    pid = 0;
                    break;
                }
            }
            if (pid > 0) {
                kill(pid, SIGKILL);
                (void)waitpid(pid, &status, 0);
            }
            ok = false;
            break;
        }
        struct timespec sl = { 0, 5000000L }; // 5 ms poll
        nanosleep(&sl, NULL);
    }
    atomic_store_explicit(&t3_active_child_pid, (pid_t)0, memory_order_release);
    return ok;
}

static bool t3_run_cmd_timeout(char *const argv[], u64 timeout_ms) {
    return t3_run_cmd_timeout_err(argv, timeout_ms, NULL);
}

static bool t3_write_raw_page(const char *path, const u8 page[4096]) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return false;
    size_t done = 0;
    while (done < 4096U) {
        ssize_t w = write(fd, page + done, 4096U - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(path);
            return false;
        }
        done += (size_t)w;
    }
    if (close(fd) != 0) {
        unlink(path);
        return false;
    }
    return true;
}

static u8 *t3_read_whole_file(const char *path, size_t *out_sz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (off_t)(4U << 20)) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    u8 *buf = (u8 *)malloc(sz);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t done = 0;
    while (done < sz) {
        ssize_t r = read(fd, buf + done, sz - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0)
            break;
        done += (size_t)r;
    }
    close(fd);
    if (done != sz) {
        free(buf);
        return NULL;
    }
    *out_sz = sz;
    return buf;
}

static void t3_process_job(const T3Job *job) {
    // Skip quickly if anchor died while waiting in FIFO.
    bool still_alive = false;
    pthread_mutex_lock(&t2_anchor_lock);
    if (job->anchor_idx < t2_anchor_cnt) {
        T2TierAnchor *a = t2_anchors[job->anchor_idx];
        if (a && !a->dead && a->t1_idx == job->t1_idx && a->epoch == job->epoch && a->t3_code_va == 0ULL) {
            a->t3_queued = false;
            a->t3_attempted = true;
            still_alive = true;
        }
    }
    pthread_mutex_unlock(&t2_anchor_lock);
    if (!still_alive)
        return;

    char lift_path[PATH_MAX], comp_path[PATH_MAX], llvm_dir[PATH_MAX], py_path[PATH_MAX];
    if (!t3_resolve_tools(lift_path, sizeof lift_path, comp_path, sizeof comp_path,
                          llvm_dir, sizeof llvm_dir, py_path, sizeof py_path)) {
        if (t2_log_enabled || t2_live_log_enabled)
            fprintf(stderr, "[hvdbt-live-t3] tools unavailable (set LC_HVDBT_TIER3_OPT / LC_HVDBT_LLVM_BIN)\n");
        pthread_mutex_lock(&t2_anchor_lock);
        if (job->anchor_idx < t2_anchor_cnt && t2_anchors[job->anchor_idx] &&
            t2_anchors[job->anchor_idx]->t1_idx == job->t1_idx &&
            t2_anchors[job->anchor_idx]->epoch == job->epoch)
            t2_anchors[job->anchor_idx]->t3_failed = true;
        pthread_mutex_unlock(&t2_anchor_lock);
        atomic_fetch_add_explicit(&t3_stat_errors, 1ULL, memory_order_relaxed);
        return;
    }

    u64 seq = atomic_fetch_add_explicit(&t3_tmp_seq, 1ULL, memory_order_relaxed) + 1ULL;
    long pid_l = (long)getpid();
    char raw_p[256], ll_p[256], opt_ll_p[256], obj_p[256], meta_p[256], json_p[256], t3bin_p[256], err_p[256];
    snprintf(raw_p,    sizeof raw_p,    "/tmp/hvdbt-live-t3-%ld-%llu.raw",    pid_l, (unsigned long long)seq);
    snprintf(ll_p,     sizeof ll_p,     "/tmp/hvdbt-live-t3-%ld-%llu.ll",     pid_l, (unsigned long long)seq);
    snprintf(opt_ll_p, sizeof opt_ll_p, "/tmp/hvdbt-live-t3-%ld-%llu.opt.ll", pid_l, (unsigned long long)seq);
    snprintf(obj_p,    sizeof obj_p,    "/tmp/hvdbt-live-t3-%ld-%llu.o",      pid_l, (unsigned long long)seq);
    snprintf(meta_p,   sizeof meta_p,   "/tmp/hvdbt-live-t3-%ld-%llu.meta",   pid_l, (unsigned long long)seq);
    snprintf(json_p,   sizeof json_p,   "/tmp/hvdbt-live-t3-%ld-%llu.json",   pid_l, (unsigned long long)seq);
    snprintf(t3bin_p,  sizeof t3bin_p,  "/tmp/hvdbt-live-t3-%ld-%llu.t3bin",  pid_l, (unsigned long long)seq);
    snprintf(err_p,    sizeof err_p,    "/tmp/hvdbt-live-t3-%ld-%llu.err",    pid_l, (unsigned long long)seq);

    bool ok = false;
    u8 skip_code = 0;
    u8 *bin_buf = NULL;
    size_t bin_sz = 0;
    u32 *code_aligned = NULL;
    PcMap *pcm_aligned = NULL;
    AotReloc *reloc_aligned = NULL;

    if (!t3_write_raw_page(raw_p, job->page_snap))
        goto cleanup;

    bool is_32 = job->compat || job->legacy32;
    u64 rip_u = is_32 ? (job->head_rip & 0xFFFFFFFFULL) : job->head_rip;
    u64 base_u = rip_u & ~0xFFFULL;
    char base_hex[32], rip_hex[32];
    snprintf(base_hex, sizeof base_hex, "0x%llx", (unsigned long long)base_u);
    snprintf(rip_hex,  sizeof rip_hex,  "0x%llx", (unsigned long long)rip_u);

    char *lift_argv[16];
    int la = 0;
    lift_argv[la++] = lift_path;
    lift_argv[la++] = "--raw";
    lift_argv[la++] = raw_p;
    lift_argv[la++] = "--base";
    lift_argv[la++] = base_hex;
    lift_argv[la++] = "--rip";
    lift_argv[la++] = rip_hex;
    if (job->legacy32)
        lift_argv[la++] = "--legacy32";
    else if (job->compat)
        lift_argv[la++] = "--compat";
    lift_argv[la++] = "--out-ll";
    lift_argv[la++] = ll_p;
    lift_argv[la++] = "--out-meta";
    lift_argv[la++] = meta_p;
    lift_argv[la] = NULL;

    if (!t3_run_cmd_timeout_err(lift_argv, T3_SUBPROC_TIMEOUT_MS, err_p)) {
        size_t esz = 0;
        u8 *ebuf = t3_read_whole_file(err_p, &esz);
        skip_code = 6; // other
        if (ebuf && esz > 0) {
            char *es = (char *)malloc(esz + 1);
            if (es) {
                memcpy(es, ebuf, esz);
                es[esz] = '\0';
                if (strstr(es, "unsafe_mem")) skip_code = 1;
                else if (strstr(es, "reloc_overlap")) skip_code = 2;
                else if (strstr(es, "call_ret")) skip_code = 3;
                else if (strstr(es, "inner_backedge")) skip_code = 4;
                else if (strstr(es, "priv") || strstr(es, "lock") || strstr(es, "smc")) skip_code = 5;
                free(es);
            }
            free(ebuf);
        }
        goto cleanup;
    }

    char *comp_argv[16];
    int ca = 0;
    comp_argv[ca++] = py_path;
    comp_argv[ca++] = comp_path;
    comp_argv[ca++] = "--ll";
    comp_argv[ca++] = ll_p;
    comp_argv[ca++] = "--meta";
    comp_argv[ca++] = meta_p;
    comp_argv[ca++] = "--out";
    comp_argv[ca++] = json_p;
    comp_argv[ca++] = "--llvm-bin";
    comp_argv[ca++] = llvm_dir;
    const char *no_t3_gate = getenv("LC_HVDBT_T3_NO_GATE");
    if (!job->force_t3 && !(no_t3_gate && !strcmp(no_t3_gate, "1")))
        comp_argv[ca++] = "--profitability-gate";
    comp_argv[ca] = NULL;

    if (!t3_run_cmd_timeout(comp_argv, T3_SUBPROC_TIMEOUT_MS)) {
        skip_code = 6;
        goto cleanup;
    }

    bin_buf = t3_read_whole_file(t3bin_p, &bin_sz);
    if (!bin_buf || bin_sz < sizeof(LiveT3BinHdr) + 4096U)
        goto cleanup;

    LiveT3BinHdr hdr;
    memcpy(&hdr, bin_buf, sizeof hdr);
    if (memcmp(hdr.magic, "HVDBTT3B", 8) != 0 ||
        hdr.code_words == 0 || hdr.code_words > 12288U ||
        hdr.pcm_count == 0 || hdr.pcm_count > 1536U ||
        hdr.reloc_count > AOT_MAX_RELOCS_PER_BLOCK)
        goto cleanup;

    size_t off = sizeof(LiveT3BinHdr);
    const u8 *page_p = bin_buf + off;
    off += 4096U;
    size_t code_bytes = (size_t)hdr.code_words * sizeof(u32);
    size_t pcm_bytes = (size_t)hdr.pcm_count * sizeof(PcMap);
    size_t reloc_bytes = (size_t)hdr.reloc_count * sizeof(AotReloc);
    if (off + code_bytes + pcm_bytes + reloc_bytes > bin_sz)
        goto cleanup;
    if (aot_hash_page(page_p) != job->page_hash)
        goto cleanup;

    code_aligned = (u32 *)malloc(code_bytes);
    pcm_aligned = (PcMap *)malloc(pcm_bytes);
    reloc_aligned = reloc_bytes ? (AotReloc *)malloc(reloc_bytes) : NULL;
    if (!code_aligned || !pcm_aligned || (reloc_bytes && !reloc_aligned))
        goto cleanup;
    memcpy(code_aligned, bin_buf + off, code_bytes); off += code_bytes;
    memcpy(pcm_aligned, bin_buf + off, pcm_bytes); off += pcm_bytes;
    if (reloc_bytes) memcpy(reloc_aligned, bin_buf + off, reloc_bytes);

    AotBlockView view;
    memset(&view, 0, sizeof view);
    view.key = job->t2_key;
    view.key.page_hash = job->page_hash;
    view.key.page_offset = hdr.page_offset;
    view.orig_rip = is_32 ? (u64)(u32)hdr.head_rip : hdr.head_rip;
    view.code = code_aligned;
    view.code_words = hdr.code_words;
    view.pcm = pcm_aligned;
    view.pcm_count = (u16)hdr.pcm_count;
    view.relocs = reloc_aligned;
    view.reloc_count = (u16)hdr.reloc_count;
    view.read_off = hdr.min_off;
    view.read_bytes = hdr.span_bytes;
    view.t2_patch_word_off = AOT_NO_PATCH_WORD;
    view.t2_head_off = 0;
    view.t2_min_off = hdr.min_off;
    view.t2_span_bytes = hdr.span_bytes;
    view.priority = AOT_PRIO_TIER3;
    view.has_t2_meta = false;

    u16 soff = hdr.min_off;
    u16 slen = hdr.span_bytes;
    if (slen == 0 || (u32)soff + slen > 4096U) {
        soff = 0;
        slen = 4096U;
    }

    bool also_t1 = (hdr.t3_flags & T3BIN_FLAG_AS_T1) != 0;
    bool guest_fp = (hdr.t3_flags & T3BIN_FLAG_GUEST_FP) != 0;
    bool job_fp_trap = (job->t2_key.flags & AOT_FLAG_FP_TRAP) != 0;
    bool allow_patch = !(guest_fp && job_fp_trap);
    u32 *t3_ptr = NULL;
    u64 t3_va = 0ULL;
    bool patched_live = false;
    bool pub_ok = allow_patch &&
                  tr_t3_publish_live(job->t1_idx, job->part, job->p0_slot, job->epoch,
                                     job->head_rip, job->key, job->cpl, job->compat,
                                     job->t1_patch_word, job->frame0,
                                     soff, slen, job->page_snap + soff,
                                     &view, true, &t3_ptr, &t3_va, &patched_live);
    if (pub_ok) {
        ok = true;
        u32 t3_opts = TR_OPT_BIT_T3_LLVM | TR_OPT_BIT_AOT_PIN;
        if (job->legacy32) t3_opts |= TR_OPT_BIT_LEGACY32;
        else if (job->compat) t3_opts |= TR_OPT_BIT_COMPAT32;

        pthread_mutex_lock(&t2_anchor_lock);
        if (job->anchor_idx < t2_anchor_cnt) {
            T2TierAnchor *a = t2_anchors[job->anchor_idx];
            if (a && !a->dead && a->t1_idx == job->t1_idx && a->epoch == job->epoch) {
                a->t3_code_ptr = t3_ptr;
                a->t3_code_va = t3_va;
                if (patched_live)
                    a->active_tier = 3U;
                a->opt_bits |= t3_opts;
                a->t3_failed = false;
                a->t3_skip_reason = 0;
                a->last_seen_ms = t2_now_ms();
            }
        }
        pthread_mutex_unlock(&t2_anchor_lock);

        atomic_fetch_add_explicit(&t3_stat_compiled_live, 1ULL, memory_order_relaxed);
        if (patched_live)
            atomic_fetch_add_explicit(&t3_stat_hotpatched_live, 1ULL, memory_order_relaxed);
        __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);

        // Persist as AOT_PRIO_TIER3 = 4 so next boot hits at 0 ms!
        (void)tr_aot_record_t3_live(&view, also_t1, guest_fp);

        if (t2_log_enabled || t2_live_log_enabled) {
            fprintf(stderr,
                    "[hvdbt-live-t3] HOTPATCHED rip=0x%llx ph=%016llx mode=%s words=%u patched=%d\n",
                    (unsigned long long)job->head_rip, (unsigned long long)job->page_hash,
                    job->legacy32 ? "leg32" : (job->compat ? "compat32" : "x64"),
                    hdr.code_words, patched_live ? 1 : 0);
        }
    }

cleanup:
    unlink(raw_p);
    unlink(ll_p);
    unlink(opt_ll_p);
    unlink(obj_p);
    unlink(meta_p);
    unlink(json_p);
    unlink(t3bin_p);
    unlink(err_p);
    free(bin_buf);
    free(code_aligned);
    free(pcm_aligned);
    free(reloc_aligned);

    if (!ok) {
        pthread_mutex_lock(&t2_anchor_lock);
        if (job->anchor_idx < t2_anchor_cnt) {
            T2TierAnchor *a = t2_anchors[job->anchor_idx];
            if (a && a->t1_idx == job->t1_idx && a->epoch == job->epoch) {
                a->t3_failed = true;
                a->t3_skip_reason = skip_code ? skip_code : 6;
            }
        }
        pthread_mutex_unlock(&t2_anchor_lock);
        __atomic_fetch_add(&t2_anchor_change_gen, 1ULL, __ATOMIC_RELAXED);
        if (!__atomic_load_n(&t3_thread_stop, __ATOMIC_ACQUIRE))
            atomic_fetch_add_explicit(&t3_stat_errors, 1ULL, memory_order_relaxed);
    }
}

static void *t3_worker_main(void *arg) {
    (void)arg;
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
#endif
    T3Job *job = (T3Job *)malloc(sizeof(T3Job));
    for (;;) {
        pthread_mutex_lock(&t3_q_lock);
        while (t3_q_count == 0 && !__atomic_load_n(&t3_thread_stop, __ATOMIC_ACQUIRE))
            t2_cond_timedwait_us(&t3_q_cond, &t3_q_lock, 100000U);
        if (__atomic_load_n(&t3_thread_stop, __ATOMIC_ACQUIRE)) {
            pthread_mutex_unlock(&t3_q_lock);
            break;
        }
        bool have = false;
        if (t3_q_count > 0 && t3_q_ring && job) {
            *job = t3_q_ring[t3_q_head];
            t3_q_head = (t3_q_head + 1U) % T3_QUEUE_CAP;
            t3_q_count--;
            have = true;
        }
        pthread_mutex_unlock(&t3_q_lock);

        if (have) {
            atomic_store_explicit(&t3_busy_flag, 1, memory_order_release);
            t2_live_write_status(t2_now_ms());
            t3_process_job(job);
            atomic_store_explicit(&t3_busy_flag, 0, memory_order_release);
            t2_live_write_status(t2_now_ms());
        }
    }
    free(job);
    pthread_mutex_lock(&t3_q_lock);
    t3_worker_exited = true;
    t3_thread_started = false;
    pthread_cond_broadcast(&t3_exit_cond);
    pthread_mutex_unlock(&t3_q_lock);
    return NULL;
}

static void t3_ensure_worker_started(void) {
    pthread_mutex_lock(&t3_q_lock);
    if (!t3_thread_started && !__atomic_load_n(&t3_thread_stop, __ATOMIC_ACQUIRE)) {
        t3_worker_exited = false;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);
        if (pthread_create(&t3_thread, &attr, t3_worker_main, NULL) == 0) {
            pthread_detach(t3_thread);
            t3_thread_started = true;
        }
        pthread_attr_destroy(&attr);
    }
    pthread_mutex_unlock(&t3_q_lock);
}

// ---- Atomic <LC_HVDBT_LIVE_CTL>.status JSON Writer (including per-page hot_pages[]) ----

typedef struct {
    u64 page_hash;
    u32 t1;
    u32 t2;
    u32 t3;
    u32 pinned;
    u8  active_tier;
    u32 aot_hits;
    u32 opt_bits;
    u64 last_seen_ms;
} HotPageAgg;

static int hot_page_cmp_desc(const void *pa, const void *pb) {
    const HotPageAgg *a = (const HotPageAgg *)pa;
    const HotPageAgg *b = (const HotPageAgg *)pb;
    if (a->active_tier != b->active_tier) return (b->active_tier > a->active_tier) ? 1 : -1;
    u32 ah = a->t3 + a->t2, bh = b->t3 + b->t2;
    if (ah != bh) return (bh > ah) ? 1 : -1;
    if (a->aot_hits != b->aot_hits) return (b->aot_hits > a->aot_hits) ? 1 : -1;
    if (a->t1 != b->t1) return (b->t1 > a->t1) ? 1 : -1;
    if (a->last_seen_ms != b->last_seen_ms) return (b->last_seen_ms > a->last_seen_ms) ? 1 : -1;
    return (a->page_hash < b->page_hash) ? -1 : (a->page_hash > b->page_hash ? 1 : 0);
}

static void t2_live_write_status(u64 now_ms) {
    if (!t2_live_status_path[0])
        return;
    pthread_mutex_lock(&t2_status_write_lock);

    u32 anchors_total = 0, anchors_t1 = 0, anchors_t2 = 0, anchors_t3 = 0, t3_skipped = 0;
    u32 skip_cnts[7] = {0};
    u32 agg_cap = 64, agg_n = 0;
    HotPageAgg *agg = (HotPageAgg *)calloc(agg_cap, sizeof(HotPageAgg));

    pthread_mutex_lock(&t2_anchor_lock);
    for (u32 i = 0; i < t2_anchor_cnt; i++) {
        const T2TierAnchor *a = t2_anchors[i];
        if (!a || a->dead)
            continue;
        anchors_total++;
        if (a->active_tier == 3U) anchors_t3++;
        else if (a->active_tier == 2U) anchors_t2++;
        else anchors_t1++;
        if (a->t3_failed && a->t3_code_va == 0ULL) {
            t3_skipped++;
            u8 sr = a->t3_skip_reason;
            if (sr >= 1 && sr <= 6) skip_cnts[sr]++;
            else skip_cnts[6]++;
        }

        if (!agg || a->page_hash == 0ULL)
            continue;
        u32 idx = agg_n;
        for (u32 j = 0; j < agg_n; j++) {
            if (agg[j].page_hash == a->page_hash) { idx = j; break; }
        }
        if (idx == agg_n) {
            if (agg_n == agg_cap) {
                u32 ncap = agg_cap * 2U;
                HotPageAgg *na = (HotPageAgg *)realloc(agg, (size_t)ncap * sizeof(HotPageAgg));
                if (!na) continue;
                agg = na;
                agg_cap = ncap;
            }
            memset(&agg[idx], 0, sizeof(HotPageAgg));
            agg[idx].page_hash = a->page_hash;
            agg_n++;
        }
        HotPageAgg *hp = &agg[idx];
        if (a->active_tier == 3U) hp->t3++;
        else if (a->active_tier == 2U) hp->t2++;
        else hp->t1++;
        if (a->active_tier > hp->active_tier)
            hp->active_tier = a->active_tier;
        u8 prio_t = aot_priority_lookup(a->page_hash);
        if ((a->opt_bits & TR_OPT_BIT_AOT_PIN) || a->t3_code_va != 0ULL || aot_prio_is_max_t2(prio_t))
            hp->pinned++;
        hp->opt_bits |= a->opt_bits;
        if (a->t3_code_va != 0ULL) hp->opt_bits |= TR_OPT_BIT_T3_LLVM;
        if (a->t2_code_va != 0ULL) hp->opt_bits |= TR_OPT_BIT_T2_LOOP;
        if (a->last_seen_ms > hp->last_seen_ms)
            hp->last_seen_ms = a->last_seen_ms;
    }
    pthread_mutex_unlock(&t2_anchor_lock);

    // Merge per-page live AOT hits & direct-T3 activity.
    pthread_mutex_lock(&t2_page_act_lock);
    for (u32 i = 0; agg && i < T2_PAGE_ACT_CAP; i++) {
        const TrPageActivity *act = &t2_page_act[i];
        if (act->page_hash == 0ULL)
            continue;
        if (act->aot_hits == 0U && act->t3_direct == 0U && act->opt_bits == 0U)
            continue;
        u32 idx = agg_n;
        for (u32 j = 0; j < agg_n; j++) {
            if (agg[j].page_hash == act->page_hash) { idx = j; break; }
        }
        if (idx == agg_n) {
            if (act->aot_hits == 0U && act->t3_direct == 0U)
                continue;
            if (agg_n == agg_cap) {
                u32 ncap = agg_cap * 2U;
                HotPageAgg *na = (HotPageAgg *)realloc(agg, (size_t)ncap * sizeof(HotPageAgg));
                if (!na) continue;
                agg = na;
                agg_cap = ncap;
            }
            memset(&agg[idx], 0, sizeof(HotPageAgg));
            agg[idx].page_hash = act->page_hash;
            agg_n++;
        }
        HotPageAgg *hp = &agg[idx];
        hp->aot_hits += act->aot_hits;
        hp->t3 += act->t3_direct;
        if (act->t3_direct > 0 && hp->active_tier < 3U)
            hp->active_tier = 3U;
        if (hp->active_tier == 0U)
            hp->active_tier = 1U;
        if (hp->pinned == 0U && act->pinned_hits > 0U)
            hp->pinned = act->pinned_hits;
        else if (act->t3_direct > 0U)
            hp->pinned += act->t3_direct;
        hp->opt_bits |= act->opt_bits;
        if (act->last_seen_ms > hp->last_seen_ms)
            hp->last_seen_ms = act->last_seen_ms;
    }
    pthread_mutex_unlock(&t2_page_act_lock);

    if (agg && agg_n > 1U)
        qsort(agg, agg_n, sizeof(HotPageAgg), hot_page_cmp_desc);
    if (agg_n > 512U)
        agg_n = 512U;

    pthread_mutex_lock(&t3_q_lock);
    u32 q_depth = t3_q_count;
    pthread_mutex_unlock(&t3_q_lock);

    AotPriorityStats ps = aot_priority_get_stats();
    int max_t = atomic_load_explicit(&tr_live_max_tier, memory_order_acquire);
    int scope = atomic_load_explicit(&tr_live_tier_scope, memory_order_acquire);
    int t3_en = atomic_load_explicit(&tr_live_t3_enable, memory_order_acquire);
    int t3_busy = atomic_load_explicit(&t3_busy_flag, memory_order_acquire);
    u64 c_live = atomic_load_explicit(&t3_stat_compiled_live, memory_order_relaxed);
    u64 h_live = atomic_load_explicit(&t3_stat_hotpatched_live, memory_order_relaxed);
    u64 t3_err = atomic_load_explicit(&t3_stat_errors, memory_order_relaxed);
    u64 t2_prom = __atomic_load_n(&t2_stat_promoted, __ATOMIC_RELAXED);
    u64 hot_rec = t2_count_hot_recent(now_ms);
    u64 seq_out = t2_live_ctl_last_seq;
    AotStats aot_st;
    memset(&aot_st, 0, sizeof(aot_st));
    (void)tr_aot_get_stats(&aot_st);

    char reject_summary[160];
    reject_summary[0] = '\0';
    {
        static const char *const sr_names[7] = {"", "write", "reloc", "call", "backedge", "priv", "other"};
        size_t pos = 0;
        for (int s = 1; s <= 6; s++) {
            if (!skip_cnts[s]) continue;
            int nw = snprintf(reject_summary + pos, sizeof reject_summary - pos,
                              "%s%u %s", pos ? ", " : "", skip_cnts[s], sr_names[s]);
            if (nw > 0 && pos + (size_t)nw < sizeof reject_summary)
                pos += (size_t)nw;
        }
    }

    char tmp_path[PATH_MAX + 32];
    snprintf(tmp_path, sizeof tmp_path, "%s.tmp.%ld", t2_live_status_path, (long)getpid());
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        FILE *fp = fdopen(fd, "wb");
        if (fp) {
            fprintf(fp,
                    "{\"seq\":%llu,\"active_max_tier\":%d,\"tier_scope\":\"%s\",\"t3_enable\":%s,"
                    "\"anchors_total\":%u,\"anchors_t1\":%u,\"anchors_t2\":%u,\"anchors_t3\":%u,"
                    "\"t3_queued\":%u,\"t3_queue_depth\":%u,\"t3_skipped\":%u,\"t3_reject_summary\":\"%s\","
                    "\"t3_compiled_live\":%llu,\"t3_hotpatched_live\":%llu,"
                    "\"t3_errors\":%llu,\"t3_busy\":%s,\"t2_promotions_total\":%llu,"
                    "\"t2_hot_recent\":%llu,\"prio_pages_loaded\":%llu,\"prio_tier3_pages\":%llu,"
                    "\"aot_loaded\":%llu,\"aot_hits_t1\":%llu,\"aot_hits_t2\":%llu,"
                    "\"aot_hits_t3\":%llu,\"aot_misses\":%llu,"
                    "\"hot_pages\":[",
                    (unsigned long long)seq_out,
                    max_t,
                    scope ? "all" : "priority",
                    t3_en ? "true" : "false",
                    anchors_total, anchors_t1, anchors_t2, anchors_t3,
                    q_depth, q_depth, t3_skipped, reject_summary,
                    (unsigned long long)c_live,
                    (unsigned long long)h_live,
                    (unsigned long long)t3_err,
                    t3_busy ? "true" : "false",
                    (unsigned long long)t2_prom,
                    (unsigned long long)hot_rec,
                    (unsigned long long)ps.pages_loaded,
                    (unsigned long long)ps.tier3_pages,
                    (unsigned long long)aot_st.loaded_from_disk,
                    (unsigned long long)aot_st.hits_t1,
                    (unsigned long long)aot_st.hits_t2,
                    (unsigned long long)aot_st.hits_t3,
                    (unsigned long long)aot_st.misses);
            for (u32 i = 0; i < agg_n; i++) {
                const HotPageAgg *hp = &agg[i];
                u8 pt = aot_priority_lookup(hp->page_hash);
                u32 ob = hp->opt_bits;
                if (aot_prio_is_max_t2(pt))
                    ob |= TR_OPT_BIT_AOT_PIN;
                fprintf(fp, "%s{\"ph\":\"%016llx\",\"t1\":%u,\"t2\":%u,\"t3\":%u,\"pinned\":%u,\"active_tier\":%u,\"aot_hits\":%u,\"opts\":[",
                        i ? "," : "",
                        (unsigned long long)hp->page_hash,
                        hp->t1, hp->t2, hp->t3, hp->pinned, (unsigned)hp->active_tier, hp->aot_hits);
                int oc = 0;
                if (ob & TR_OPT_BIT_T3_LLVM)    fprintf(fp, "%s\"T3-LLVM\"",    oc++ ? "," : "");
                if (ob & TR_OPT_BIT_T2_MAX)     fprintf(fp, "%s\"T2-Max\"",     oc++ ? "," : "");
                if (ob & TR_OPT_BIT_T2_LOOP)    fprintf(fp, "%s\"T2-Loop\"",    oc++ ? "," : "");
                if (ob & TR_OPT_BIT_AOT_PIN)    fprintf(fp, "%s\"AOT-Pin\"",    oc++ ? "," : "");
                if (ob & TR_OPT_BIT_X87_RES)    fprintf(fp, "%s\"x87-Res\"",    oc++ ? "," : "");
                if (ob & TR_OPT_BIT_INLINE_PIC) fprintf(fp, "%s\"Inline-PIC\"", oc++ ? "," : "");
                if (ob & TR_OPT_BIT_YMM_CACHE)  fprintf(fp, "%s\"YMM-Cache\"",  oc++ ? "," : "");
                if (ob & TR_OPT_BIT_COMPAT32)   fprintf(fp, "%s\"Compat32\"",   oc++ ? "," : "");
                if (ob & TR_OPT_BIT_LEGACY32)   fprintf(fp, "%s\"Legacy32\"",   oc++ ? "," : "");
                fputs("]}", fp);
            }
            fputs("]}\n", fp);
            fflush(fp);
            fclose(fp);
            if (rename(tmp_path, t2_live_status_path) != 0)
                unlink(tmp_path);
        } else {
            close(fd);
            unlink(tmp_path);
        }
    }
    t2_live_last_status_ms = now_ms;
    t2_live_last_status_gen = __atomic_load_n(&t2_anchor_change_gen, __ATOMIC_RELAXED);
    free(agg);
    pthread_mutex_unlock(&t2_status_write_lock);
}

static char *t2_trim_ws(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

static void t2_live_ctl_poll(u64 now_ms, bool force_status) {
    bool status_dirty = force_status;

    if (t2_live_ctl_path[0]) {
        struct stat st;
        if (stat(t2_live_ctl_path, &st) == 0 && S_ISREG(st.st_mode)) {
            int64_t mt = t2_stat_mtime_ns(&st);
            bool changed = !t2_live_ctl_have_stat ||
                           mt != t2_live_ctl_mtime_ns ||
                           st.st_size != t2_live_ctl_size ||
                           st.st_ino != t2_live_ctl_ino;
            if (changed) {
                t2_live_ctl_have_stat = true;
                t2_live_ctl_mtime_ns = mt;
                t2_live_ctl_size = st.st_size;
                t2_live_ctl_ino = st.st_ino;

                FILE *fp = fopen(t2_live_ctl_path, "rb");
                if (fp) {
                    bool has_seq = false, has_max = false, has_scope = false, has_t3 = false, has_prio = false, force_t3 = false;
                    u64 seq = 0;
                    int max_t = atomic_load_explicit(&tr_live_max_tier, memory_order_relaxed);
                    int scope = atomic_load_explicit(&tr_live_tier_scope, memory_order_relaxed);
                    int t3_en = atomic_load_explicit(&tr_live_t3_enable, memory_order_relaxed);
                    char prio_p[PATH_MAX];
                    prio_p[0] = '\0';

                    char line[PATH_MAX + 64];
                    while (fgets(line, sizeof line, fp)) {
                        char *s = t2_trim_ws(line);
                        if (!s[0] || s[0] == '#')
                            continue;
                        char *eq = strchr(s, '=');
                        if (!eq)
                            continue;
                        *eq = '\0';
                        char *k = t2_trim_ws(s);
                        char *v = t2_trim_ws(eq + 1);
                        if (!strcmp(k, "seq")) {
                            seq = strtoull(v, NULL, 0);
                            has_seq = true;
                        } else if (!strcmp(k, "max_tier")) {
                            int mv = atoi(v);
                            if (mv >= 1 && mv <= 3) { max_t = mv; has_max = true; }
                        } else if (!strcmp(k, "tier_scope")) {
                            if (!strcmp(v, "all") || !strcmp(v, "1")) { scope = 1; has_scope = true; }
                            else if (!strcmp(v, "priority") || !strcmp(v, "0")) { scope = 0; has_scope = true; }
                        } else if (!strcmp(k, "t3_enable")) {
                            if (!strcmp(v, "1") || !strcmp(v, "true") || !strcmp(v, "yes")) { t3_en = 1; has_t3 = true; }
                            else if (!strcmp(v, "0") || !strcmp(v, "false") || !strcmp(v, "no")) { t3_en = 0; has_t3 = true; }
                        } else if (!strcmp(k, "force_t3")) {
                            if (!strcmp(v, "1") || !strcmp(v, "true") || !strcmp(v, "yes"))
                                force_t3 = true;
                        } else if (!strcmp(k, "prio_reload") && v[0]) {
                            snprintf(prio_p, sizeof prio_p, "%s", v);
                            has_prio = true;
                        }
                    }
                    fclose(fp);

                    bool should_apply = has_seq ? (!t2_live_ctl_seen_seq || seq > t2_live_ctl_last_seq) : true;
                    if (should_apply) {
                        if (has_seq) {
                            t2_live_ctl_last_seq = seq;
                            t2_live_ctl_seen_seq = true;
                        }
                        if (has_prio) {
                            if (aot_priority_load_file(prio_p)) {
                                snprintf(t2_live_prio_path, sizeof t2_live_prio_path, "%s", prio_p);
                                struct stat pst;
                                if (stat(t2_live_prio_path, &pst) == 0) {
                                    t2_live_prio_have_stat = true;
                                    t2_live_prio_mtime_ns = t2_stat_mtime_ns(&pst);
                                    t2_live_prio_size = pst.st_size;
                                    t2_live_prio_ino = pst.st_ino;
                                }
                            }
                        }
                        if (has_max || has_scope || has_prio || has_t3 || force_t3) {
                            T3ForceAction action = force_t3 ? T3_FORCE_SET : T3_FORCE_KEEP;
                            if (has_scope && scope == 0) action = T3_FORCE_CLEAR;
                            tr_live_switch_tier(max_t, scope, t3_en, action);
                        }
                        status_dirty = true;
                        if (t2_log_enabled || t2_live_log_enabled) {
                            fprintf(stderr,
                                    "[hvdbt-live-ctl] applied seq=%llu max_tier=%d scope=%s t3_enable=%d prio=%s\n",
                                    (unsigned long long)t2_live_ctl_last_seq,
                                    max_t, scope ? "all" : "priority", t3_en,
                                    has_prio ? prio_p : "-");
                        }
                    }
                }
            }
        }
    }

    // Also auto-hot-reload HVPRIO01 whenever LC_HVDBT_PRIORITY_PAGES (or last prio_reload) file mtime changes!
    if (t2_live_prio_path[0]) {
        struct stat pst;
        if (stat(t2_live_prio_path, &pst) == 0 && S_ISREG(pst.st_mode)) {
            int64_t pmt = t2_stat_mtime_ns(&pst);
            bool pchanged = !t2_live_prio_have_stat ||
                            pmt != t2_live_prio_mtime_ns ||
                            pst.st_size != t2_live_prio_size ||
                            pst.st_ino != t2_live_prio_ino;
            if (pchanged) {
                t2_live_prio_have_stat = true;
                t2_live_prio_mtime_ns = pmt;
                t2_live_prio_size = pst.st_size;
                t2_live_prio_ino = pst.st_ino;
                if (aot_priority_load_file(t2_live_prio_path)) {
                    tr_live_apply_page_overrides();
                    status_dirty = true;
                }
            }
        }
    }

    if (t2_live_status_path[0]) {
        u64 cur_gen = __atomic_load_n(&t2_anchor_change_gen, __ATOMIC_RELAXED);
        bool gen_changed = (cur_gen != t2_live_last_status_gen) && (now_ms - t2_live_last_status_ms >= 100ULL);
        bool periodic = (now_ms - t2_live_last_status_ms >= 1000ULL);
        if (status_dirty || gen_changed || periodic)
            t2_live_write_status(now_ms);
    }
}

static void *t2_worker_main(void *arg);

static void t2_ensure_worker_started(void) {
    pthread_mutex_lock(&t2_meta_lock);
    bool start = t2_is_enabled && !t2_thread_started;
    if (start) {
        t2_thread_stop = false;
        t2_worker_exited = false;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);
        if (pthread_create(&t2_thread, &attr, t2_worker_main, NULL) == 0) {
            pthread_detach(t2_thread);
            t2_thread_started = true;
        }
        pthread_attr_destroy(&attr);
    }
    if (t2_worker_sleeping) {
        t2_wake_gen++;
        pthread_cond_signal(&t2_wake_cond);
    }
    pthread_mutex_unlock(&t2_meta_lock);
}

static void t2_recount_pending_ic_locked(void) {
    u32 ic_cnt = 0;
    u32 prio_cnt = 0;
    for (u32 b = 0; b < T2_BUCKETS; b++) {
        T2LoopDesc *arr = t2_buckets[b];
        u32 n = t2_bucket_cnt[b];
        if (!arr)
            continue;
        for (u32 i = 0; i < n; i++) {
            if (arr[i].state == T2_IDLE) {
                if (arr[i].has_pending_ic)
                    ic_cnt++;
                if (arr[i].prio_eager_pending)
                    prio_cnt++;
            }
        }
    }
    __atomic_store_n(&t2_pending_ic_cnt, ic_cnt, __ATOMIC_RELEASE);
    __atomic_store_n(&t2_pending_prio_cnt, prio_cnt, __ATOMIC_RELEASE);
}

static void *t2_worker_main(void *arg) {
    (void)arg;
#ifdef __APPLE__
    pthread_set_qos_class_self_np(t2_old_promo ? QOS_CLASS_UTILITY : QOS_CLASS_USER_INITIATED, 0);
#endif
    const u32 base_us = t2_old_promo ? T2_OLD_POLL_US : T2_POLL_US;
    const u32 max_us = (t2_live_ctl_path[0] || t2_live_prio_path[0]) ? 50000U : (t2_old_promo ? 1000000U : 50000U);
    u32 poll_us = __atomic_load_n(&t2_pending_ic_cnt, __ATOMIC_ACQUIRE) ? 200U : base_us;
    const int batch_max = t2_old_promo ? 4 : 16;
    u32 last_wake_gen = 0;
    u64 last_ctl_poll_ms = 0;
    bool first_ctl = true;

    for (;;) {
        bool stopping = __atomic_load_n(&t2_thread_stop, __ATOMIC_ACQUIRE);
        bool has_prio_now = __atomic_load_n(&t2_pending_prio_cnt, __ATOMIC_ACQUIRE) != 0;
        if (stopping && !has_prio_now)
            break;

        bool fresh_ic_wake = false;
        bool woke_by_signal = false;
        if (!has_prio_now) {
            pthread_mutex_lock(&t2_meta_lock);
            if (t2_wake_gen == last_wake_gen &&
                __atomic_load_n(&t2_pending_prio_cnt, __ATOMIC_ACQUIRE) == 0 &&
                !__atomic_load_n(&t2_thread_stop, __ATOMIC_ACQUIRE)) {
                t2_worker_sleeping = true;
                t2_cond_timedwait_us(&t2_wake_cond, &t2_meta_lock, poll_us);
                t2_worker_sleeping = false;
            }
            if (t2_wake_gen != last_wake_gen) {
                last_wake_gen = t2_wake_gen;
                woke_by_signal = true;
                if (__atomic_load_n(&t2_pending_ic_cnt, __ATOMIC_ACQUIRE) != 0) {
                    fresh_ic_wake = true;
                    poll_us = 200U;
                } else {
                    poll_us = base_us;
                }
            }
            pthread_mutex_unlock(&t2_meta_lock);
        }
        stopping = __atomic_load_n(&t2_thread_stop, __ATOMIC_ACQUIRE);
        has_prio_now = __atomic_load_n(&t2_pending_prio_cnt, __ATOMIC_ACQUIRE) != 0;
        if (stopping && !has_prio_now)
            break;
        if (!t2_ctx || !t2_is_enabled) {
            if (stopping)
                break;
            poll_us = (poll_us < max_us / 2U) ? (poll_us * 2U) : max_us;
            continue;
        }

        // Poll LC_HVDBT_LIVE_CTL & HVPRIO01 mtime every ~50ms with zero I/O when unchanged.
        if (!stopping && (t2_live_ctl_path[0] || t2_live_prio_path[0])) {
            u64 ctl_now = t2_now_ms();
            if (first_ctl || ctl_now - last_ctl_poll_ms >= 50ULL) {
                last_ctl_poll_ms = ctl_now;
                t2_live_ctl_poll(ctl_now, first_ctl);
                first_ctl = false;
                has_prio_now = __atomic_load_n(&t2_pending_prio_cnt, __ATOMIC_ACQUIRE) != 0;
            }
        }

        u32 vc = __atomic_load_n(&t2_ctx->vcpu_count, __ATOMIC_RELAXED);
        if (vc == 0) vc = 1;
        if (vc > MAX_VCPUS) vc = MAX_VCPUS;

        bool any_samples = false;
        if (!stopping) {
            for (u32 vi = 0; vi < vc; vi++) {
                const EngineCtx *vc_ctx = (const EngineCtx *)((const u8 *)t2_ctx + (u64)vi * CTX_SLOT);
                if (__atomic_load_n(&vc_ctx->t2_sample_head, __ATOMIC_ACQUIRE) !=
                    __atomic_load_n(&t2_sample_tail[vi], __ATOMIC_RELAXED)) {
                    any_samples = true;
                    break;
                }
            }
        }
        bool has_pic = !stopping && (__atomic_load_n(&t2_pending_ic_cnt, __ATOMIC_ACQUIRE) != 0);
        if (!has_prio_now && !any_samples && !has_pic) {
            if (!woke_by_signal)
                poll_us = (poll_us < max_us / 2U) ? (poll_us * 2U) : max_us;
            continue;
        }
        poll_us = has_pic ? (fresh_ic_wake ? 200U : 500U) : base_us;

        u64 now = t2_now_ms();
        u64 win_ms = t2_old_promo ? T2_OLD_WINDOW_MS : t2_steady_win_ms;
        u64 fast_ms = t2_fast_win_ms;
        bool fast_burst_ok = !t2_old_promo && !t2_thresh_overridden && (fast_ms <= 500ULL);
        T2LoopDesc batch[16];
        int batch_n = 0;
        const int prio_batch_max = 16;

        pthread_mutex_lock(&t2_meta_lock);
        if (has_prio_now) {
            u32 still_prio = 0;
            for (u32 b = 0; b < T2_BUCKETS; b++) {
                T2LoopDesc *arr = t2_buckets[b];
                u32 cnt = t2_bucket_cnt[b];
                if (!arr)
                    continue;
                for (u32 i = 0; i < cnt; i++) {
                    T2LoopDesc *ld = &arr[i];
                    if (ld->state != T2_IDLE || !ld->prio_eager_pending)
                        continue;
                    if (tr_effective_max_tier_for_page(ld->page0_hash) < 2) {
                        ld->prio_eager_pending = false;
                        continue;
                    }
                    if (batch_n < prio_batch_max && ld->attempts < 2) {
                        ld->prio_eager_pending = false;
                        ld->state = T2_COMPILING;
                        ld->attempts++;
                        batch[batch_n++] = *ld;
                    } else if (ld->attempts < 2) {
                        still_prio++;
                    } else {
                        ld->prio_eager_pending = false;
                    }
                }
            }
            __atomic_store_n(&t2_pending_prio_cnt, still_prio, __ATOMIC_RELEASE);
        }
        if (any_samples) {
            for (u32 vi = 0; vi < vc; vi++) {
                const EngineCtx *vc_ctx = (const EngineCtx *)((const u8 *)t2_ctx + (u64)vi * CTX_SLOT);
                u32 head = __atomic_load_n(&vc_ctx->t2_sample_head, __ATOMIC_ACQUIRE);
                u32 tail = t2_sample_tail[vi];
                if (head == tail)
                    continue;
                if (head - tail > T2_SAMPLE_RING)
                    tail = head - T2_SAMPLE_RING;
                while (tail != head) {
                    u64 pc = vc_ctx->t2_sample_ring[tail & (T2_SAMPLE_RING - 1U)];
                    tail++;
                    t2_stat_samples++;
                    if (pc < PRIV_VA + OFF_CC || pc >= PRIV_VA + OFF_CC2 + CC_SIZE)
                        continue;
                    u32 word = (u32)((pc - (PRIV_VA + OFF_CC)) >> 2);
                    if ((word >= CC_T2_WORD0 && word < CC_T2_WORD0 + CC_T2_WORDS) ||
                        (word >= CC_T2_WORD1 && word < CC_T2_WORD1 + CC_T2_WORDS))
                        continue;
                    T2LoopDesc *ld = t2_find_by_word_locked(word);
                    if (!ld || ld->state != T2_IDLE)
                        continue;
                    if (ld->hits == 0 || now - ld->win_start_ms > win_ms) {
                        ld->win_start_ms = now;
                        ld->first_hit_ms = now;
                        ld->hits = (ld->hits == 0 || t2_old_promo) ? 1U : ((ld->hits >> 1) + 1U);
                    } else {
                        ld->hits++;
                    }
                    if (tr_effective_max_tier_for_page(ld->page0_hash) < 2)
                        continue;
                    bool hot_now = (aot_prio_is_boosted(ld->prio_tier) && ld->hits >= 1U) ||
                                   (fast_burst_ok && ld->has_backedge && ld->hits >= 1U) ||
                                   (ld->hits >= t2_hit_thresh) ||
                                   (fast_burst_ok && ld->hits >= 2U && (now - ld->first_hit_ms) <= fast_ms);
                    if (hot_now && ld->attempts < 2 && batch_n < batch_max) {
                        ld->prio_eager_pending = false;
                        ld->state = T2_COMPILING;
                        ld->attempts++;
                        batch[batch_n++] = *ld;
                    }
                }
                __atomic_store_n(&t2_sample_tail[vi], tail, __ATOMIC_RELAXED);
            }
        }
        if (has_pic && batch_n < batch_max) {
            u32 still_pending = 0;
            bool young_ic = false;
            for (u32 b = 0; b < T2_BUCKETS; b++) {
                T2LoopDesc *arr = t2_buckets[b];
                u32 cnt = t2_bucket_cnt[b];
                if (!arr)
                    continue;
                for (u32 i = 0; i < cnt; i++) {
                    T2LoopDesc *ld = &arr[i];
                    if (ld->state != T2_IDLE || !ld->has_pending_ic)
                        continue;
                    if (tr_effective_max_tier_for_page(ld->page0_hash) < 2)
                        continue;
                    bool ready = false;
                    for (u8 k = 0; k < ld->rp.ic_cnt && k < T2_MAX_IC_SITES; k++) {
                        bool poly = false;
                        if (tr_t2_ic_lookup_target_ex(ld->key, ld->rp.ic[k].site_rip, ld->rp.ic[k].pic_slot, &poly) != 0ULL || poly) {
                            ready = true;
                            break;
                        }
                    }
                    if (ready && batch_n < batch_max) {
                        ld->state = T2_COMPILING;
                        ld->attempts++;
                        batch[batch_n++] = *ld;
                    } else if (now - ld->ic_wait_start_ms > 500ULL) {
                        ld->has_pending_ic = false; // expire cold IC wait cleanly so idle sleep resumes
                    } else {
                        still_pending++;
                        if (now - ld->ic_wait_start_ms < 5ULL)
                            young_ic = true;
                    }
                }
            }
            __atomic_store_n(&t2_pending_ic_cnt, still_pending, __ATOMIC_RELEASE);
            if (still_pending == 0)
                poll_us = base_us;
            else if (young_ic)
                poll_us = 200U;
        }
        pthread_mutex_unlock(&t2_meta_lock);

        for (int i = 0; i < batch_n; i++) {
            int res = t2_compile_and_publish(&batch[i]);
            pthread_mutex_lock(&t2_meta_lock);
            T2LoopDesc *ld = t2_t1_map_find(batch[i].t1_idx);
            if (ld && ld->epoch == batch[i].epoch && ld->state == T2_COMPILING) {
                if (res == T2_RES_DEFER_IC) {
                    ld->state = T2_IDLE;
                    if (ld->attempts > 0) ld->attempts--;
                    ld->ic_defer_cnt++;
                    if (!ld->has_pending_ic) {
                        ld->has_pending_ic = true;
                        ld->ic_wait_start_ms = t2_now_ms();
                    }
                    poll_us = 200U;
                } else {
                    ld->has_pending_ic = false;
                    ld->prio_eager_pending = false;
                    ld->state = (res == T2_RES_PROMOTED) ? T2_PROMOTED : T2_REJECTED;
                }
                t2_recount_pending_ic_locked();
            }
            pthread_mutex_unlock(&t2_meta_lock);
            if (res == T2_RES_REJECT)
                t2_register_t3_fallback_anchor(&batch[i]);
        }
    }
    if (t2_live_status_path[0])
        t2_live_write_status(t2_now_ms());
    pthread_mutex_lock(&t2_meta_lock);
    t2_worker_exited = true;
    t2_thread_started = false;
    pthread_cond_broadcast(&t2_exit_cond);
    pthread_mutex_unlock(&t2_meta_lock);
    return NULL;
}

void t2_quiesce_for_exit(void) {
    // 1. Stop t3_worker first (terminating any in-flight t3_lift/t3_compile subprocess cleanly).
    pthread_mutex_lock(&t3_q_lock);
    if (t3_thread_started && !t3_worker_exited) {
        __atomic_store_n(&t3_thread_stop, true, __ATOMIC_RELEASE);
        pid_t cpid = atomic_load_explicit(&t3_active_child_pid, memory_order_acquire);
        if (cpid > 0)
            kill(cpid, SIGTERM);
        pthread_cond_broadcast(&t3_q_cond);
        if (!t3_worker_exited)
            t2_cond_timedwait_us(&t3_exit_cond, &t3_q_lock, 500000U);
    }
    pthread_mutex_unlock(&t3_q_lock);

    // 2. Stop t2_worker_main cleanly.
    pthread_mutex_lock(&t2_meta_lock);
    if (!t2_thread_started || t2_worker_exited) {
        pthread_mutex_unlock(&t2_meta_lock);
        return;
    }
    __atomic_store_n(&t2_thread_stop, true, __ATOMIC_RELEASE);
    t2_wake_gen++;
    pthread_cond_broadcast(&t2_wake_cond);
    if (!t2_worker_exited)
        t2_cond_timedwait_us(&t2_exit_cond, &t2_meta_lock, 500000U);
    pthread_mutex_unlock(&t2_meta_lock);
}

static bool t2_summary_registered;
static void t2_print_summary(void) {
    t2_quiesce_for_exit();
    u64 reg = __atomic_load_n(&t2_stat_registered, __ATOMIC_RELAXED);
    u64 smp = __atomic_load_n(&t2_stat_samples, __ATOMIC_RELAXED);
    u64 cmp = __atomic_load_n(&t2_stat_compiled, __ATOMIC_RELAXED);
    u64 pro = __atomic_load_n(&t2_stat_promoted, __ATOMIC_RELAXED);
    u64 unr = __atomic_load_n(&t2_stat_unrolled, __ATOMIC_RELAXED);
    u64 un4 = __atomic_load_n(&t2_stat_unrolled4, __ATOMIC_RELAXED);
    u64 res = __atomic_load_n(&t2_stat_res_ymm_loops, __ATOMIC_RELAXED);
    u64 wid = __atomic_load_n(&t2_stat_wide_ymm_loops, __ATOMIC_RELAXED);
    u64 lrg = __atomic_load_n(&t2_stat_large_loops, __ATOMIC_RELAXED);
    u64 ro  = __atomic_load_n(&t2_stat_ro_ymm_loops, __ATOMIC_RELAXED);
    u64 stk = __atomic_load_n(&t2_stat_stk_promo_loops, __ATOMIC_RELAXED);
    u64 ad  = __atomic_load_n(&t2_stat_licm_ad_loops, __ATOMIC_RELAXED);
    u64 acy = __atomic_load_n(&t2_stat_acyclic, __ATOMIC_RELAXED);
    u64 inl = __atomic_load_n(&t2_stat_inlined_calls, __ATOMIC_RELAXED);
    u64 cld = __atomic_load_n(&t2_stat_cold_exits, __ATOMIC_RELAXED);
    u64 p64 = __atomic_load_n(&t2_stat_pair64_fused, __ATOMIC_RELAXED);
    u64 x87l = __atomic_load_n(&t2_stat_x87_loops, __ATOMIC_RELAXED);
    u64 x87r = __atomic_load_n(&t2_stat_x87_res_loops, __ATOMIC_RELAXED);
    u64 mp   = __atomic_load_n(&t2_stat_multipage, __ATOMIC_RELAXED);
    u64 ici  = __atomic_load_n(&t2_stat_ic_inline, __ATOMIC_RELAXED);
    u64 icd  = __atomic_load_n(&t2_stat_ic_direct, __ATOMIC_RELAXED);
    u64 aotd = __atomic_load_n(&t2_stat_aot_direct, __ATOMIC_RELAXED);
    u64 ivf  = __atomic_load_n(&t2_stat_iv_folded_loops, __ATOMIC_RELAXED);
    u64 ldp  = __atomic_load_n(&t2_stat_ldp_stp_paired, __ATOMIC_RELAXED);
    u64 lvc  = __atomic_load_n(&t2_stat_licm_const_loops, __ATOMIC_RELAXED);
    u64 lpt  = __atomic_load_n(&t2_stat_licm_ptr_loops, __ATOMIC_RELAXED);
    u64 sch  = __atomic_load_n(&t2_stat_sched_hoisted, __ATOMIC_RELAXED);
    AotPriorityStats ps = aot_priority_get_stats();
    fprintf(stderr, "[hvdbt-t2-summary] reg=%llu samples=%llu compiled=%llu promoted=%llu unroll2=%llu unroll4=%llu res_ymm=%llu wide_ymm=%llu large=%llu ro_ymm=%llu stk_promo=%llu licm_ad=%llu acyclic=%llu inline=%llu cold_exit=%llu pair64=%llu x87=%llu x87_res=%llu multipage=%llu ic_inline=%llu ic_direct=%llu aot_direct=%llu iv_fold=%llu ldp_stp=%llu licm_vec=%llu licm_ptr=%llu sched=%llu priority_pages_loaded=%llu priority_pages_matched=%llu priority_t2_promoted=%llu priority_aot_pinned=%llu\n",
            (unsigned long long)reg, (unsigned long long)smp, (unsigned long long)cmp,
            (unsigned long long)pro, (unsigned long long)unr, (unsigned long long)un4,
            (unsigned long long)res, (unsigned long long)wid, (unsigned long long)lrg,
            (unsigned long long)ro, (unsigned long long)stk, (unsigned long long)ad,
            (unsigned long long)acy, (unsigned long long)inl, (unsigned long long)cld,
            (unsigned long long)p64, (unsigned long long)x87l, (unsigned long long)x87r,
            (unsigned long long)mp, (unsigned long long)ici, (unsigned long long)icd, (unsigned long long)aotd,
            (unsigned long long)ivf, (unsigned long long)ldp,
            (unsigned long long)lvc, (unsigned long long)lpt, (unsigned long long)sch,
            (unsigned long long)ps.pages_loaded, (unsigned long long)ps.pages_matched,
            (unsigned long long)ps.t2_promoted, (unsigned long long)ps.aot_pinned);
}

void t2_init(const TrConfig *cfg, EngineCtx *ctx, u32 *cc_base_p) {
    t2_quiesce_for_exit();
    mach_timebase_info(&t2_tb);
    const char *no_t2 = getenv("LC_HVDBT_NO_T2");
    const char *eager = getenv("LC_HVDBT_T2_EAGER");
    const char *thresh = getenv("LC_HVDBT_T2_THRESH");
    if (!thresh || !thresh[0])
        thresh = getenv("LC_HVDBT_T2_MIN_SAMPLES");
    const char *win_e = getenv("LC_HVDBT_T2_WINDOW_MS");
    const char *log_e = getenv("LC_HVDBT_T2_LOG");
    const char *live_log_e = getenv("LC_HVDBT_LIVE_T3_LOG");
    const char *stats_e = getenv("LC_HVDBT_T2_STATS");
    const char *no_mem_ymm = getenv("LC_HVDBT_T2_NO_MEM_YMM");
    const char *no_stk = getenv("LC_HVDBT_T2_NO_STK_PROMO");
    const char *no_u4 = getenv("LC_HVDBT_T2_NO_UNROLL4");
    const char *max96 = getenv("LC_HVDBT_T2_MAX96");
    const char *old_promo = getenv("LC_HVDBT_T2_OLD_PROMO");
    const char *no_wide = getenv("LC_HVDBT_T2_NO_WIDE_POOL");
    const char *no_acy = getenv("LC_HVDBT_T2_NO_ACYCLIC");
    const char *no_inl = getenv("LC_HVDBT_T2_NO_INLINE");
    const char *no_cld = getenv("LC_HVDBT_T2_NO_COLD_EXIT");
    const char *no_p64 = getenv("LC_HVDBT_T2_NO_PAIR64");
    const char *no_b64 = getenv("LC_HVDBT_T2_NO_BORROW64");
    const char *no_x87r = getenv("LC_HVDBT_T2_NO_X87_RES");
    const char *no_mp = getenv("LC_HVDBT_T2_NO_MULTIPAGE");
    const char *no_ic = getenv("LC_HVDBT_T2_NO_IC");
    const char *no_aot_dir = getenv("LC_HVDBT_T2_NO_AOT_DIRECT");
    const char *no_ivf = getenv("LC_HVDBT_T2_NO_IV_FOLD");
    const char *no_ldp = getenv("LC_HVDBT_T2_NO_LDP");
    const char *no_licm = getenv("LC_HVDBT_T2_NO_LICM");
    const char *no_sch = getenv("LC_HVDBT_T2_NO_SCHED");

    t2_is_enabled = !(no_t2 && !strcmp(no_t2, "1")) && !cfg->precise_flags && !cfg->all_flags_live && !cfg->profile_compile_inputs;
    t2_is_eager = (eager && !strcmp(eager, "1"));
    t2_log_enabled = (log_e && !strcmp(log_e, "1"));
    t2_live_log_enabled = (live_log_e && !strcmp(live_log_e, "1"));
    t2_no_mem_ymm = (no_mem_ymm && !strcmp(no_mem_ymm, "1"));
    t2_no_stk_promo = (no_stk && !strcmp(no_stk, "1"));
    t2_no_unroll4 = (no_u4 && !strcmp(no_u4, "1"));
    t2_max96 = (max96 && !strcmp(max96, "1"));
    t2_old_promo = (old_promo && !strcmp(old_promo, "1"));
    t2_no_iv_fold = (no_ivf && !strcmp(no_ivf, "1"));
    t2_no_ldp = (no_ldp && !strcmp(no_ldp, "1"));
    t2_no_licm = (no_licm && !strcmp(no_licm, "1"));
    t2_no_sched = (no_sch && !strcmp(no_sch, "1"));
    t2_no_wide_pool = (no_wide && !strcmp(no_wide, "1"));
    t2_no_acyclic = (no_acy && !strcmp(no_acy, "1"));
    t2_no_inline = (no_inl && !strcmp(no_inl, "1"));
    t2_no_cold_exit = (no_cld && !strcmp(no_cld, "1"));
    t2_no_pair64 = (no_p64 && !strcmp(no_p64, "1"));
    t2_no_borrow64 = (no_b64 && !strcmp(no_b64, "1"));
    t2_no_x87_res = (no_x87r && !strcmp(no_x87r, "1"));
    t2_no_multipage = (no_mp && !strcmp(no_mp, "1"));
    t2_no_ic = (no_ic && !strcmp(no_ic, "1"));
    t2_no_aot_direct = (no_aot_dir && !strcmp(no_aot_dir, "1"));
    if ((t2_log_enabled || (stats_e && !strcmp(stats_e, "1"))) && !t2_summary_registered) {
        atexit(t2_print_summary);
        t2_summary_registered = true;
    }
    if (!t2_quiesce_atexit_registered) {
        atexit(t2_quiesce_for_exit);
        t2_quiesce_atexit_registered = true;
    }
    t2_hit_thresh = t2_old_promo ? 4U : 3U;
    t2_thresh_overridden = false;
    if (thresh && thresh[0]) {
        int v = atoi(thresh);
        if (v >= 1 && v <= 1000) {
            t2_hit_thresh = (u32)v;
            t2_thresh_overridden = true;
        }
    }
    t2_fast_win_ms = T2_FAST_WINDOW_MS;
    t2_steady_win_ms = T2_WINDOW_MS;
    if (win_e && win_e[0]) {
        unsigned long long v = strtoull(win_e, NULL, 10);
        if (v >= 50ULL && v <= 60000ULL) {
            t2_fast_win_ms = (u64)v;
            if ((u64)v > t2_steady_win_ms)
                t2_steady_win_ms = (u64)v;
        }
    }

    // Reset live tier registry, per-page activity, and t3_worker state cleanly.
    pthread_mutex_lock(&t2_anchor_lock);
    for (u32 i = 0; i < t2_anchor_cnt; i++) {
        free(t2_anchors[i]);
        t2_anchors[i] = NULL;
    }
    t2_anchor_cnt = 0;
    pthread_mutex_unlock(&t2_anchor_lock);
    __atomic_store_n(&t2_anchor_change_gen, 0ULL, __ATOMIC_RELEASE);

    pthread_mutex_lock(&t2_page_act_lock);
    memset(t2_page_act, 0, sizeof t2_page_act);
    pthread_mutex_unlock(&t2_page_act_lock);

    pthread_mutex_lock(&t2_promo_ring_lock);
    memset(t2_promo_ts_ring, 0, sizeof t2_promo_ts_ring);
    t2_promo_ts_head = 0;
    pthread_mutex_unlock(&t2_promo_ring_lock);

    pthread_mutex_lock(&t3_q_lock);
    t3_q_head = t3_q_tail = t3_q_count = 0;
    __atomic_store_n(&t3_thread_stop, false, __ATOMIC_RELEASE);
    t3_worker_exited = false;
    pthread_mutex_unlock(&t3_q_lock);
    atomic_store_explicit(&t3_busy_flag, 0, memory_order_release);
    atomic_store_explicit(&t3_active_child_pid, (pid_t)0, memory_order_release);
    atomic_store_explicit(&t3_stat_compiled_live, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&t3_stat_hotpatched_live, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&t3_stat_errors, 0ULL, memory_order_relaxed);

    t2_live_ctl_path[0] = '\0';
    t2_live_status_path[0] = '\0';
    t2_live_prio_path[0] = '\0';
    t2_live_ctl_have_stat = false;
    t2_live_ctl_seen_seq = false;
    t2_live_ctl_last_seq = 0ULL;
    t2_live_prio_have_stat = false;
    t2_live_last_status_ms = 0ULL;
    t2_live_last_status_gen = 0ULL;

    const char *ctl_env = getenv("LC_HVDBT_LIVE_CTL");
    if (ctl_env && ctl_env[0]) {
        snprintf(t2_live_ctl_path, sizeof t2_live_ctl_path, "%s", ctl_env);
        snprintf(t2_live_status_path, sizeof t2_live_status_path, "%s.status", ctl_env);
    }
    const char *prio_env = getenv("LC_HVDBT_PRIORITY_PAGES");
    if (prio_env && prio_env[0]) {
        snprintf(t2_live_prio_path, sizeof t2_live_prio_path, "%s", prio_env);
        struct stat pst;
        if (stat(t2_live_prio_path, &pst) == 0 && S_ISREG(pst.st_mode)) {
            t2_live_prio_have_stat = true;
            t2_live_prio_mtime_ns = t2_stat_mtime_ns(&pst);
            t2_live_prio_size = pst.st_size;
            t2_live_prio_ino = pst.st_ino;
        }
    }

    pthread_mutex_lock(&t2_meta_lock);
    t2_cfg = *cfg;
    t2_ctx = ctx;
    t2_cc_base = cc_base_p;
    if (t2_ctx)
        __atomic_store_n(&t2_ctx->t2_sample_pad, t2_old_promo ? 255U : 0U, __ATOMIC_RELEASE);
    memset(t2_sample_tail, 0, sizeof t2_sample_tail);
    memset(t2_kill_hist, 0, sizeof t2_kill_hist);
    t2_kill_hist_cursor = 0;
    __atomic_store_n(&t2_pending_ic_cnt, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&t2_pending_prio_cnt, 0U, __ATOMIC_RELEASE);
    if (!t2_t1_map)
        t2_t1_map = calloc(T2_T1_HASH_SIZE, sizeof(T2T1Map));
    else
        memset(t2_t1_map, 0, T2_T1_HASH_SIZE * sizeof(T2T1Map));
    for (u32 b = 0; b < T2_BUCKETS; b++) {
        if (!t2_buckets[b])
            t2_buckets[b] = calloc(T2_MAX_LOOPS_PER_BUCKET, sizeof(T2LoopDesc));
        t2_bucket_cnt[b] = 0;
    }
    t2_stat_registered = t2_stat_samples = t2_stat_compiled = t2_stat_promoted = 0;
    t2_stat_unrolled = t2_stat_unrolled4 = t2_stat_ro_ymm_loops = t2_stat_res_ymm_loops = 0;
    t2_stat_wide_ymm_loops = t2_stat_large_loops = 0;
    t2_stat_stk_promo_loops = t2_stat_licm_ad_loops = 0;
    t2_stat_acyclic = t2_stat_inlined_calls = t2_stat_cold_exits = t2_stat_pair64_fused = t2_stat_x87_loops = t2_stat_x87_res_loops = 0;
    t2_stat_multipage = t2_stat_ic_inline = t2_stat_ic_direct = t2_stat_aot_direct = 0;
    t2_stat_iv_folded_loops = t2_stat_ldp_stp_paired = t2_stat_licm_const_loops = t2_stat_licm_ptr_loops = t2_stat_sched_hoisted = 0;
    pthread_mutex_unlock(&t2_meta_lock);

    // Apply any pre-existing LC_HVDBT_LIVE_CTL file & emit initial .status BEFORE guest execution starts!
    if (t2_live_ctl_path[0])
        t2_live_ctl_poll(t2_now_ms(), true);

    if (t2_is_enabled && (!t2_is_eager || t2_live_ctl_path[0] || t2_live_prio_path[0]))
        t2_ensure_worker_started();
}

void t2_register_loop_mp(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                         u32 patch_word, u64 entry_rip, u64 head_rip, const T2RegionPages *rp,
                         u32 key, u8 cpl, bool compat, u64 epoch) {
    if (!t2_is_enabled || !t2_t1_map || !rp || rp->n_pages == 0 || rp->n_pages > T2_MAX_PAGES)
        return;
    u64 p0h = (rp->pages[0].frame_gpa != ~0ULL && rp->pages[0].frame_gpa < t2_cfg.ram_size)
                  ? aot_hash_page(t2_ram_at(rp->pages[0].frame_gpa))
                  : 0ULL;
    u32 b = t2_bucket_of(part, p0_slot);
    pthread_mutex_lock(&t2_meta_lock);
    if (t2_kill_hist_count_locked(key, head_rip) >= 3U) {
        pthread_mutex_unlock(&t2_meta_lock);
        return;
    }
    if (t2_buckets[b] && t2_bucket_cnt[b] < T2_MAX_LOOPS_PER_BUCKET) {
        T2LoopDesc *arr = t2_buckets[b];
        u32 cnt = t2_bucket_cnt[b];
        u32 ins = cnt;
        bool dup = false;
        if (cnt > 0 && arr[cnt - 1].entry_word >= entry_word) {
            u32 lo = 0, hi = cnt;
            while (lo < hi) {
                u32 mid = lo + (hi - lo) / 2;
                if (arr[mid].entry_word < entry_word)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            if (lo < cnt && arr[lo].entry_word == entry_word)
                dup = true;
            else
                ins = lo;
        }
        if (!dup) {
            if (ins < cnt)
                memmove(&arr[ins + 1], &arr[ins], (size_t)(cnt - ins) * sizeof(T2LoopDesc));
            T2LoopDesc *ld = &arr[ins];
            memset(ld, 0, sizeof *ld);
            ld->t1_idx = t1_idx;
            ld->part = part;
            ld->p0_slot = p0_slot;
            ld->entry_word = entry_word;
            ld->arm_words = arm_words;
            ld->patch_word = patch_word;
            ld->key = key;
            ld->entry_rip = entry_rip;
            ld->head_rip = head_rip;
            ld->page0_hash = p0h;
            ld->rp = *rp;
            ld->epoch = epoch;
            ld->cpl = cpl;
            ld->prio_tier = aot_prio_is_boosted(rp->prio_tier) ? rp->prio_tier : 0U;
            ld->prio_eager_pending = false;
            ld->has_backedge = (rp->has_backedge != 0);
            ld->compat = compat;
            ld->legacy32 = tr_walk_is_legacy32();
            ld->fp_trap = tr_is_fp_trap();
            ld->x87_resident = tr_x87_resident;
            ld->state = T2_IDLE;
            t2_bucket_cnt[b] = cnt + 1U;
            for (u32 k = ins; k <= cnt; k++)
                t2_t1_map_insert(arr[k].t1_idx, b, k);
            t2_stat_registered++;
            if (aot_prio_is_boosted(ld->prio_tier))
                aot_priority_note_page_matched();
            if (t2_worker_sleeping && !t2_is_eager) {
                t2_wake_gen++;
                pthread_cond_signal(&t2_wake_cond);
            }
        }
    }
    pthread_mutex_unlock(&t2_meta_lock);
}

void t2_register_loop_ex(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                         u32 patch_word, u64 entry_rip, u64 head_rip, u64 frame0,
                         u64 frame1, bool frame1_prev, u16 min_off, u16 span_bytes,
                         u64 cal_va, u16 cal_len, u64 cal_frame,
                         u32 key, u8 cpl, bool compat, u64 epoch) {
    T2RegionPages rp;
    memset(&rp, 0, sizeof rp);
    rp.has_backedge = 1U;
    u64 page = head_rip & ~0xfffULL;
    u32 avail0 = 4096U - (u32)min_off;
    u32 len0 = (u32)span_bytes <= avail0 ? (u32)span_bytes : avail0;
    u32 len1 = (u32)span_bytes - len0;
    rp.pages[rp.n_pages++] = (T2PageSlice){ page, frame0, min_off, (u16)len0 };
    if (len1 > 0 && frame1 != ~0ULL && !frame1_prev && rp.n_pages < T2_MAX_PAGES)
        rp.pages[rp.n_pages++] = (T2PageSlice){ page + 4096ULL, frame1, 0, (u16)len1 };
    if (cal_len > 0 && cal_frame != ~0ULL && rp.n_pages < T2_MAX_PAGES) {
        u64 cpg = cal_va & ~0xfffULL;
        if (cpg != page)
            rp.pages[rp.n_pages++] = (T2PageSlice){ cpg, cal_frame, (u16)(cal_va & 0xfffULL), cal_len };
    }
    t2_register_loop_mp(t1_idx, part, p0_slot, entry_word, arm_words,
                        patch_word, entry_rip, head_rip, &rp, key, cpl, compat, epoch);
}

void t2_register_loop(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                      u32 patch_word, u64 entry_rip, u64 head_rip, u64 frame0,
                      u16 min_off, u16 span_bytes, u32 key, u8 cpl, bool compat, u64 epoch) {
    T2RegionPages rp;
    memset(&rp, 0, sizeof rp);
    rp.n_pages = 1;
    rp.has_backedge = 1U;
    rp.pages[0] = (T2PageSlice){ head_rip & ~0xfffULL, frame0, min_off, span_bytes };
    t2_register_loop_mp(t1_idx, part, p0_slot, entry_word, arm_words,
                        patch_word, entry_rip, head_rip, &rp, key, cpl, compat, epoch);
}

void t2_on_kill(u32 t1_idx) {
    if (!t2_is_enabled || !t2_t1_map)
        return;
    pthread_mutex_lock(&t2_meta_lock);
    T2LoopDesc *ld = t2_t1_map_find(t1_idx);
    if (ld) {
        t2_kill_hist_note_locked(ld->key, ld->head_rip);
        bool was_pic = ld->has_pending_ic || ld->prio_eager_pending;
        ld->has_pending_ic = false;
        ld->prio_eager_pending = false;
        ld->state = T2_DEAD;
        t2_t1_map_remove(t1_idx);
        if (was_pic)
            t2_recount_pending_ic_locked();
    }
    pthread_mutex_unlock(&t2_meta_lock);
    t2_anchor_on_kill(t1_idx);
}

void t2_on_flush(bool everything, int evicted_p0_slot, bool reset_t2_p0, u64 new_epoch0, u64 new_epoch1) {
    (void)new_epoch1;
    if (!t2_t1_map)
        return;
    pthread_mutex_lock(&t2_meta_lock);
    if (everything) {
        for (u32 b = 0; b < T2_BUCKETS; b++)
            t2_bucket_cnt[b] = 0;
        memset(t2_t1_map, 0, T2_T1_HASH_SIZE * sizeof(T2T1Map));
        memset(t2_kill_hist, 0, sizeof t2_kill_hist);
        t2_kill_hist_cursor = 0;
    } else {
        if (evicted_p0_slot >= 0 && evicted_p0_slot < (int)P0_SLOTS) {
            t2_clear_bucket((u32)evicted_p0_slot);
            if (reset_t2_p0) {
                for (u32 b = 0; b < P0_SLOTS; b++) {
                    if (b == (u32)evicted_p0_slot || !t2_buckets[b])
                        continue;
                    T2LoopDesc *arr = t2_buckets[b];
                    u32 cnt = t2_bucket_cnt[b];
                    for (u32 i = 0; i < cnt; i++) {
                        if (arr[i].state != T2_DEAD) {
                            arr[i].state = T2_IDLE;
                            arr[i].hits = 0;
                            arr[i].attempts = 0;
                            arr[i].has_pending_ic = false;
                            arr[i].prio_eager_pending = false;
                            arr[i].ic_defer_cnt = 0;
                            arr[i].epoch = (new_epoch0 << 32) | (arr[i].epoch & 0xFFFFFFFFULL);
                        }
                    }
                }
            }
        } else if (evicted_p0_slot < 0) {
            t2_clear_bucket(4U); // private p1 flush
        }
    }
    t2_recount_pending_ic_locked();
    pthread_mutex_unlock(&t2_meta_lock);
    t2_anchor_on_flush(everything, evicted_p0_slot, reset_t2_p0);
}

void t2_trigger_priority_promote(u32 t1_idx) {
    if (!t2_is_enabled || !t2_t1_map)
        return;
    bool wake = false;
    pthread_mutex_lock(&t2_meta_lock);
    T2LoopDesc *ld = t2_t1_map_find(t1_idx);
    if (ld && ld->state == T2_IDLE && aot_prio_is_boosted(ld->prio_tier) &&
        !(t2_prio_table_is_bloated() && !aot_prio_is_live_t3(ld->prio_tier)) &&
        !ld->prio_eager_pending && tr_effective_max_tier_for_page(ld->page0_hash) >= 2) {
        ld->prio_eager_pending = true;
        __atomic_fetch_add(&t2_pending_prio_cnt, 1U, __ATOMIC_RELEASE);
        t2_wake_gen++;
        pthread_cond_signal(&t2_wake_cond);
        wake = true;
    }
    pthread_mutex_unlock(&t2_meta_lock);
    if (wake)
        t2_ensure_worker_started();
}

void t2_eager_promote_now(u32 t1_idx) {
    if (!t2_is_enabled || !t2_is_eager)
        return;
    T2LoopDesc desc;
    bool found = false;
    pthread_mutex_lock(&t2_meta_lock);
    T2LoopDesc *ld = t2_t1_map_find(t1_idx);
    if (ld && ld->state == T2_IDLE && tr_effective_max_tier_for_page(ld->page0_hash) >= 2) {
        bool had_prio = ld->prio_eager_pending;
        ld->prio_eager_pending = false;
        ld->state = T2_COMPILING;
        ld->attempts++;
        desc = *ld;
        found = true;
        if (had_prio)
            t2_recount_pending_ic_locked();
    }
    pthread_mutex_unlock(&t2_meta_lock);
    if (!found)
        return;
    int res = t2_compile_and_publish(&desc);
    bool need_worker = false;
    pthread_mutex_lock(&t2_meta_lock);
    ld = t2_t1_map_find(t1_idx);
    if (ld && ld->epoch == desc.epoch && ld->state == T2_COMPILING) {
        if (res == T2_RES_DEFER_IC) {
            ld->state = T2_IDLE;
            if (ld->attempts > 0) ld->attempts--;
            ld->ic_defer_cnt++;
            ld->has_pending_ic = true;
            ld->ic_wait_start_ms = t2_now_ms();
            t2_recount_pending_ic_locked();
            t2_wake_gen++;
            pthread_cond_signal(&t2_wake_cond);
            need_worker = true;
        } else {
            ld->has_pending_ic = false;
            ld->state = (res == T2_RES_PROMOTED) ? T2_PROMOTED : T2_REJECTED;
        }
    }
    pthread_mutex_unlock(&t2_meta_lock);
    if (res == T2_RES_REJECT)
        t2_register_t3_fallback_anchor(&desc);
    if (need_worker)
        t2_ensure_worker_started();
}
