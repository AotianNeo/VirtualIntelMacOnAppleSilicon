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
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "tr_internal.h"

extern void sse_mmx_cache_reset(void);
extern bool tr_walk_is_legacy32(void);
void tr_t2_set_snapshot_cal(u64 cal_va, const u8 *cal_bytes, u32 cal_len);
void t2_register_loop_ex(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                         u32 patch_word, u64 entry_rip, u64 head_rip, u64 frame0,
                         u64 frame1, bool frame1_prev, u16 min_off, u16 span_bytes,
                         u64 cal_va, u16 cal_len, u64 cal_frame,
                         u32 key, u8 cpl, bool compat, u64 epoch);
bool tr_t2_publish_ex(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch, u64 head_rip, u64 pcm_base_rip,
                      u32 key, u8 cpl, bool compat, u32 patch_word, u64 frame0, u64 frame1, bool frame1_prev,
                      u16 snap_off, u16 snap_len, const u8 *snap_bytes,
                      u64 cal_va, u16 cal_len, const u8 *cal_bytes,
                      const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                      const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt);

#define T2_MAX_LOOPS_PER_BUCKET 65536U
#define T2_BUCKETS 5U // 0..3: p0 ring slots 0..3, 4: p1 private
#define T2_MAX_BODY_INSNS 384
#define T2_MAX_UNROLL_INSNS 384
#define T2_MAX_INLINE_INSNS 24
#define T2_MAX_INLINE_CALLS 2
#define T2_MAX_CODE_WORDS 12288
#define T2_MAX_PCMAP 1536
#define T2_MAX_PEND 384
#define T2_MAX_FWD 512
#define T2_MAX_BAIL 16
#define T2_MAX_INNER_LOOPS 4
#define T2_MAX_INNER_LEN 80
#define T2_WINDOW_MS 2000ULL
#define T2_OLD_WINDOW_MS 400ULL
#define T2_POLL_US 15000U
#define T2_OLD_POLL_US 15000U

enum { T2_IDLE = 0, T2_COMPILING = 1, T2_PROMOTED = 2, T2_REJECTED = 3, T2_DEAD = 4 };
enum { T2_K_NORMAL = 0, T2_K_COLD_EXIT = 1, T2_K_INLINE_CALL = 2, T2_K_INLINE_RET = 3 };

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
    u64 frame0;
    u64 frame1;
    bool frame1_prev;
    u64 cal_va;
    u64 cal_frame;
    u16 cal_len;
    u64 epoch;
    u16 min_off;
    u16 span_bytes;
    u8 cpl;
    bool compat;
    bool legacy32;
    bool x87_resident;
    u8 state;
    u8 attempts;
    u32 hits;
    u64 win_start_ms;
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
    T2IvFixup iv_fix;
} T2Pend;

static void t2_add_pend_iv(T2Pend *pend, int *pend_cnt, u32 *site, u64 target, int form, bool has_t2_dirty,
                           bool force_direct, const T2IvFixup *iv_fix) {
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
}

static inline void t2_add_pend_ex(T2Pend *pend, int *pend_cnt, u32 *site, u64 target, int form, bool has_t2_dirty,
                                  bool force_direct) {
    t2_add_pend_iv(pend, pend_cnt, site, target, form, has_t2_dirty, force_direct, NULL);
}

static inline void t2_add_pend(T2Pend *pend, int *pend_cnt, u32 *site, u64 target, int form, bool has_t2_dirty) {
    t2_add_pend_iv(pend, pend_cnt, site, target, form, has_t2_dirty, false, NULL);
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
static bool t2_no_iv_fold;
static bool t2_no_ldp;
static bool t2_no_licm;
static bool t2_no_sched;
static u32 t2_hit_thresh = 3;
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
        a->seg != b->seg || a->addr32 || b->addr32 || a->addr16 || b->addr16 || a->vsib || b->vsib)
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
    if ((!in->memop && in->op != OP_LEA) || in->riprel || in->seg || in->addr32 || in->addr16 || in->vsib)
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
            } else if (u_kind[i] == T2_K_COLD_EXIT) {
                out = F_ARITH;
                lb = F_ARITH;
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
            T2GuardExpr g = {0xFF, 0xFF, 0, ref_reg, st_pg, 0};
            if (!t2_add_guard_unique(pre_g, pre_cnt, pre_cap, g))
                goto fail;
            continue;
        }
        if (in->seg || in->addr32 || in->addr16 || in->vsib)
            goto fail;
        if (in->no_base && in->no_index) {
            u64 abs_pg = (u64)in->disp & ~0xFFFULL;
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
    if (!in->no_index && (tr_compat || in->index != nx->index || in->scale != nx->scale))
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
        bool rev_pair = (d1 == d2 + sz);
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
            add_reg(1, 0, 0, S0, in->base, in->index, in->scale);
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
        bool rev_pair = (d1 == d2 + sz);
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
            add_reg(1, 0, 0, S0, in->base, in->index, in->scale);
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
    if (kind == T2_K_COLD_EXIT)
        return true;
    if (kind == T2_K_INLINE_CALL || kind == T2_K_INLINE_RET)
        return false;
    return t2_is_uncond_term(in->op);
}

static inline bool t2_overlaps(const Insn *list, int cnt, u64 s, u64 e) {
    for (int i = 0; i < cnt; i++)
        if (!(e <= list[i].rip || s >= list[i].next))
            return true;
    return false;
}

// Decode a short same-page pure leaf callee (<=24 insns, acyclic, zero stores, zero RSP writes, plain RET)
// strictly within [max(head_rip, win_lo), win_hi) so PcMap (rip - head_rip) and [RSP] return address are 100% exact.
static inline bool t2_tbz_internal_ok(int target_i, int cur_after_i, u32 *const *insn_arm, const u32 *cur_cc) {
    if (target_i >= cur_after_i)
        return (target_i - cur_after_i) <= 128;
    i64 bd = insn_arm[target_i] - cur_cc;
    return bd >= -(1 << 13) + 64 && bd < (1 << 13);
}

static int t2_decode_leaf_callee(u64 callee_rip, u64 head_rip, u64 win_lo, u64 win_hi,
                                 u64 cal_lo, u64 cal_hi, Insn *out, int max_out) {
    if (!t2_inline_enabled() || tr_precise_flags || max_out <= 0 || callee_rip == head_rip)
        return 0;
    u64 page = head_rip & ~0xfffULL;
    u64 sub_lo, sub_hi;
    if (callee_rip > head_rip && callee_rip >= win_lo && callee_rip < win_hi && (callee_rip & ~0xfffULL) == page) {
        sub_lo = head_rip > win_lo ? head_rip : win_lo;
        sub_hi = win_hi < page + 4096ULL ? win_hi : page + 4096ULL;
    } else if (cal_hi > cal_lo && callee_rip >= cal_lo && callee_rip < cal_hi) {
        sub_lo = cal_lo;
        sub_hi = cal_hi;
    } else {
        return 0;
    }
    u64 sub_page = sub_lo & ~0xfffULL;
    if (max_out > T2_MAX_INLINE_INSNS)
        max_out = T2_MAX_INLINE_INSNS;
    int count = 0;
    u64 q[16];
    int qh = 0, qt = 0;
    q[qt++] = callee_rip;
    while (qh < qt && count < max_out) {
        u64 spc = q[qh++];
        if (spc < sub_lo || spc >= sub_hi)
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
            if (spc < sub_lo || spc >= sub_hi || (spc & ~0xfffULL) != sub_page)
                return 0;
            Insn *in = &out[count];
            memset(in, 0, sizeof *in);
            x86_decode(spc, in);
            if (in->next <= in->rip || in->next > sub_hi || t2_op_hard_forbidden(in))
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
                if (t > in->rip && t < sub_hi && t < callee_rip + 192ULL) {
                    bool dup = false;
                    for (int k = 0; k < qt; k++)
                        if (q[k] == t) { dup = true; break; }
                    if (!dup && qt < 16)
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
            if (ti >= 0 && ti <= i)
                return 0; // acyclic leaf only
        }
    }
    return has_ret ? count : 0;
}

// Decode a clean single-entry loop OR acyclic hot superblock/diamond starting at head_rip inside the immutable snapshot.
static int t2_decode_region(const T2LoopDesc *d, Insn *body, bool *out_is_acyclic) {
    *out_is_acyclic = false;
    int max_body = t2_max_body_insns();
    u64 page = d->head_rip & ~0xfffULL;
    u64 win_lo = page + d->min_off;
    u64 win_hi = win_lo + d->span_bytes;
    u64 max_page_hi = (d->frame1 != ~0ULL && !d->frame1_prev) ? (page + 8192ULL) : (page + 4096ULL);
    u64 cal_lo = d->cal_va;
    u64 cal_hi = d->cal_len ? (d->cal_va + d->cal_len) : 0ULL;
    int count = 0;

    u64 q[64];
    int qh = 0, qt = 0;
    q[qt++] = d->head_rip;

    while (qh < qt && count < max_body) {
        u64 spc = q[qh++];
        if (spc < d->head_rip || spc < win_lo || spc >= win_hi)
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
            if (hit)
                break;
            if (spc < d->head_rip || spc < win_lo || spc >= win_hi || spc < page || spc >= max_page_hi) {
                ok = false;
                break;
            }
            memset(&tmp[tc], 0, sizeof(Insn));
            x86_decode(spc, &tmp[tc]);
            Insn *in = &tmp[tc];
            if (in->next <= in->rip || in->next > win_hi || in->next > max_page_hi || t2_op_hard_forbidden(in)) {
                ok = false;
                break;
            }
            if (t2_overlaps(body, count, in->rip, in->next)) {
                ok = false;
                break;
            }
            bool stop_bb = false;
            if (t2_is_call_or_ret_op(in->op)) {
                bool inlineable = false;
                if (in->op == OP_CALL && t2_inline_enabled() && in->target != d->head_rip &&
                    ((in->target > d->head_rip && in->target >= win_lo && in->target < win_hi &&
                      (in->target & ~0xfffULL) == page) ||
                     (cal_hi > cal_lo && in->target >= cal_lo && in->target < cal_hi))) {
                    Insn probe[T2_MAX_INLINE_INSNS];
                    if (t2_decode_leaf_callee(in->target, d->head_rip, win_lo, win_hi, cal_lo, cal_hi,
                                              probe, T2_MAX_INLINE_INSNS) > 0)
                        inlineable = true;
                }
                if (!inlineable) {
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
            if (t <= body[i].rip || t < d->head_rip || t >= win_hi)
                continue;
            bool dup = false;
            for (int k = 0; k < qt; k++)
                if (q[k] == t) { dup = true; break; }
            if (!dup && qt < 64)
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

// Same-page exit flag-liveness peek inside the SMC-verified snapshot window:
// eliminates dead CF/AF/PF/OF preservation (e.g. `dec rcx` 5 insns -> 1 `subs`!) whenever post-loop code overwrites flags.
static u8 t2_peek_exit_flags(u64 rip, u64 win_lo, u64 win_hi) {
    u8 need = 0, written = 0;
    for (int i = 0; i < 16; i++) {
        if (rip < win_lo || rip + 15 > win_hi)
            return (u8)(need | (F_ARITH & ~written));
        Insn in;
        memset(&in, 0, sizeof in);
        x86_decode(rip, &in);
        if (in.op == OP_BAD || in.op == OP_UD || in.next <= rip || in.next > win_hi)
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

static bool t2_compile_and_publish(const T2LoopDesc *d) {
    if (d->span_bytes == 0 || d->span_bytes > 4096 || d->min_off >= 4096 || d->frame0 >= t2_cfg.ram_size)
        return false;

    u64 page = d->head_rip & ~0xfffULL;
    u32 avail0 = 4096U - (u32)d->min_off;
    u32 len0 = (u32)d->span_bytes <= avail0 ? (u32)d->span_bytes : avail0;
    u32 len1 = (u32)d->span_bytes - len0;
    if (len1 > 0 && (d->frame1 == ~0ULL || d->frame1_prev || d->frame1 >= t2_cfg.ram_size || len1 > 4096U))
        return false;

    u8 snap[4096];
    memcpy(snap, t2_ram_at(d->frame0 + d->min_off), len0);
    if (len1 > 0)
        memcpy(snap + len0, t2_ram_at(d->frame1), len1);

    u8 cal_snap[512];
    u64 cal_lo = 0ULL, cal_hi = 0ULL;
    if (d->cal_len > 0) {
        if (d->cal_len > 512U || (d->cal_va & 0xfffULL) + d->cal_len > 4096ULL)
            return false;
        u64 cal_page = d->cal_va & ~0xfffULL;
        u64 cframe = ~0ULL;
        if (cal_page == page) {
            cframe = d->frame0;
        } else if (page >= 4096ULL && cal_page == page - 4096ULL && d->frame1 != ~0ULL && d->frame1_prev) {
            cframe = d->frame1;
            if (t2_cfg.priv &&
                (__atomic_load_n(&t2_cfg.priv[OFF_PAGEINFO + (cframe >> 12)], __ATOMIC_ACQUIRE) &
                 (PI_CODE | PI_HOT_SMC)) != PI_CODE)
                return false;
        }
        if (cframe >= t2_cfg.ram_size)
            return false;
        memcpy(cal_snap, t2_ram_at(cframe + (d->cal_va & 0xfffULL)), d->cal_len);
        cal_lo = d->cal_va;
        cal_hi = d->cal_va + d->cal_len;
    }

    u64 win_lo = page + d->min_off;
    u64 win_hi = win_lo + d->span_bytes;
    tr_t2_mode = true;
    tr_cpl = (int)d->cpl;
    tr_compat = d->compat;
    tr_set_walk_mode(d->legacy32 ? TR_WALK_LEGACY32 : 0);
    x87_set_resident_mode(d->x87_resident);
    cur_part = (int)d->part;
    tr_t2_set_snapshot(win_lo, snap, d->span_bytes);
    if (d->cal_len > 0)
        tr_t2_set_snapshot_cal(cal_lo, cal_snap, d->cal_len);

    Insn raw[T2_MAX_BODY_INSNS];
    bool is_acyclic = false;
    int rcnt = t2_decode_region(d, raw, &is_acyclic);
    if (rcnt < 2) {
        tr_t2_clear_snapshot();
        tr_t2_mode = false;
        return false;
    }

    // ---- Pass 0: Inline Short Same-Page Leaf Callees & Build Unified Explicit CFG ----
    int max_body = t2_max_body_insns();
    Insn body[T2_MAX_BODY_INSNS];
    u8 b_kind[T2_MAX_BODY_INSNS];
    int b_tgt[T2_MAX_BODY_INSNS];
    int b_fall[T2_MAX_BODY_INSNS];
    u64 b_ext_tgt[T2_MAX_BODY_INSNS];
    u64 b_ext_fall[T2_MAX_BODY_INSNS];
    bool b_in_callee[T2_MAX_BODY_INSNS];
    memset(b_in_callee, 0, sizeof b_in_callee);

    Insn callees[T2_MAX_INLINE_CALLS][T2_MAX_INLINE_INSNS];
    int callee_len[T2_MAX_INLINE_CALLS];
    int caller_inline_slot[T2_MAX_BODY_INSNS];
    int caller_pos[T2_MAX_BODY_INSNS];
    int inlined_calls = 0;
    int cold_exits = 0;
    int bcnt = 0;

    for (int ci = 0; ci < rcnt; ci++) {
        caller_inline_slot[ci] = -1;
        caller_pos[ci] = bcnt;
        if (bcnt >= max_body) {
            tr_t2_clear_snapshot();
            tr_t2_mode = false;
            return false;
        }
        bcnt++;
        if (raw[ci].op == OP_CALL && t2_inline_enabled() &&
            inlined_calls < T2_MAX_INLINE_CALLS && raw[ci].target != d->head_rip &&
            ((raw[ci].target > d->head_rip && raw[ci].target >= win_lo && raw[ci].target < win_hi &&
              (raw[ci].target & ~0xfffULL) == page) ||
             (cal_hi > cal_lo && raw[ci].target >= cal_lo && raw[ci].target < cal_hi))) {
            int rem = max_body - bcnt;
            if (rem > T2_MAX_INLINE_INSNS)
                rem = T2_MAX_INLINE_INSNS;
            int clen = t2_decode_leaf_callee(raw[ci].target, d->head_rip, win_lo, win_hi,
                                             cal_lo, cal_hi, callees[inlined_calls], rem);
            if (clen > 0) {
                caller_inline_slot[ci] = inlined_calls;
                callee_len[inlined_calls] = clen;
                bcnt += clen;
                inlined_calls++;
            }
        }
    }

    for (int ci = 0; ci < rcnt; ci++) {
        int pos = caller_pos[ci];
        body[pos] = raw[ci];
        b_tgt[pos] = -3;
        b_fall[pos] = -3;
        b_ext_tgt[pos] = 0;
        b_ext_fall[pos] = 0;

        int islot = caller_inline_slot[ci];
        if (islot >= 0) {
            b_kind[pos] = T2_K_INLINE_CALL;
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

        if (t2_is_call_or_ret_op(raw[ci].op)) {
            if (is_acyclic || !t2_cold_exit_enabled() || pos == 0) {
                tr_t2_clear_snapshot();
                tr_t2_mode = false;
                return false;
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
            return false;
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

    // Verify balanced x87 stack depth (net 0 per iteration) before Pass 1 when OP_X87 is present.
    int x87_cnt = 0;
    for (int i = 0; i < bcnt; i++) {
        if (b_kind[i] == T2_K_NORMAL && body[i].op == OP_X87)
            x87_cnt++;
    }
    if (x87_cnt > 0) {
        if (is_acyclic || has_inner || inlined_calls > 0 || !d->x87_resident || tr_precise_flags || !tr_x87_fold_enabled()) {
            tr_t2_clear_snapshot();
            tr_t2_mode = false;
            return false;
        }
        u8 cold_mask[T2_MAX_BODY_INSNS];
        for (int i = 0; i < bcnt; i++)
            cold_mask[i] = (b_kind[i] == T2_K_COLD_EXIT) ? 1 : 0;
        if (!tr_t2_x87_region_balanced(body, b_tgt, b_fall, cold_mask, bcnt)) {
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

    // Decide unroll factor: 4x for ultra-tight loops (<=10 insns), 2x up to 144 insns (within est_words*2<=2400), 1x up to 256 insns.
    const Insn *latch = &body[bcnt - 1];
    bool clean_latch = !is_acyclic && (backedge_cnt == 1) && (b_kind[bcnt - 1] == T2_K_NORMAL) &&
                       (b_tgt[bcnt - 1] == -2) &&
                       (latch->op == OP_JMP || latch->op == OP_JCC ||
                        (latch->op == OP_JRCXZ && latch->sub == 2 && !latch->addr16));
    int copies = 1;
    if (clean_latch && !has_inner) {
        if (!t2_no_unroll4 && (bcnt <= 10 || (x87_cnt > 0 && bcnt <= 24)) &&
            est_words * 4 <= 2048 && bcnt * 4 <= T2_MAX_UNROLL_INSNS)
            copies = 4;
        else if (bcnt <= 144 && est_words * 2 <= 2400 && bcnt * 2 <= T2_MAX_UNROLL_INSNS)
            copies = 2;
    }
    bool dirty_ymm_boost = !has_memop && all_ymm_safe && ((ymm_wr_any & 0xFF00u) != 0);

    // ---- Pass 2: Build Unrolled IR & Explicit CFG ----
    Insn ulist[T2_MAX_UNROLL_INSNS];
    u8 u_kind[T2_MAX_UNROLL_INSNS];
    int u_tgt[T2_MAX_UNROLL_INSNS];      // >=0 internal idx, -2 backedge to loop_hdr (idx 0), -1 external
    int u_fall[T2_MAX_UNROLL_INSNS];     // >=0 internal idx, -2 backedge to 0, -1 external, -3 none
    u64 u_ext_tgt[T2_MAX_UNROLL_INSNS];
    u64 u_ext_fall[T2_MAX_UNROLL_INSNS];
    bool u_is_target[T2_MAX_UNROLL_INSNS];
    bool u_iter0_jrcxz_inv[T2_MAX_UNROLL_INSNS];
    bool u_skip_nop[T2_MAX_UNROLL_INSNS];
    bool u_in_callee[T2_MAX_UNROLL_INSNS];

    int ucnt = bcnt * copies;
    memset(u_is_target, 0, (size_t)ucnt * sizeof(bool));
    memset(u_iter0_jrcxz_inv, 0, (size_t)ucnt * sizeof(bool));
    memset(u_skip_nop, 0, (size_t)ucnt * sizeof(bool));
    memset(u_in_callee, 0, (size_t)ucnt * sizeof(bool));

    for (int c = 0; c < copies; c++) {
        int base = c * bcnt;
        for (int j = 0; j < bcnt; j++) {
            int idx = base + j;
            ulist[idx] = body[j];
            u_kind[idx] = b_kind[j];
            u_in_callee[idx] = b_in_callee[j];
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

    // ---- Pass 3: Cross-Backedge Fixed-Point Flag Liveness (with same-page exit peek) ----
    u8 ext_tgt_live[T2_MAX_UNROLL_INSNS];
    u8 ext_fall_live[T2_MAX_UNROLL_INSNS];
    int u_orig_body_idx[T2_MAX_UNROLL_INSNS];
    int u_copy_idx[T2_MAX_UNROLL_INSNS];
    T2IvFixup u_iv_fix[T2_MAX_UNROLL_INSNS];
    bool u_sched_no_pcmap[T2_MAX_UNROLL_INSNS];
    u64 u_sched_pcm_rip[T2_MAX_UNROLL_INSNS];
    for (int i = 0; i < ucnt; i++) {
        ext_tgt_live[i] = u_tgt[i] == -1 ? t2_peek_exit_flags(u_ext_tgt[i], win_lo, win_hi) : F_ARITH;
        ext_fall_live[i] = u_fall[i] == -1 ? t2_peek_exit_flags(u_ext_fall[i], win_lo, win_hi) : F_ARITH;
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
            if (b_kind[i] == T2_K_COLD_EXIT) {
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
                for (int pick_i = 0; pick_i < max_stk; pick_i++) {
                    int best = -1, best_score = 0;
                    for (int k = 0; k < ncand; k++) {
                        if (cands[k].bad)
                            continue;
                        // Unconditional access guarantees Preheader LDR (and write-probe STR for RW) never speculatively #PFs.
                        if (cands[k].writes > 0) {
                            if (cands[k].uncond_writes == 0)
                                continue;
                        } else {
                            if (cands[k].uncond_reads == 0)
                                continue;
                        }
                        int total = cands[k].reads + cands[k].writes;
                        if (total < 2 && cands[k].writes == 0 && copies <= 1)
                            continue;
                        // Must not overlap already-picked slots.
                        bool ov = false;
                        for (int p = 0; p < npick; p++) {
                            if (cands[k].disp < picked[p].disp + picked[p].sz &&
                                cands[k].disp + cands[k].sz > picked[p].disp)
                                ov = true;
                        }
                        if (ov)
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
                    npick++;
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
                bool has_dirty_stk = false;
                for (int p = 0; p < npick; p++) {
                    if (picked[p].writes)
                        has_dirty_stk = true;
                }
                T2GuardExpr pg[T2_MAX_PRE_GUARDS], ig[T2_MAX_ITER_GUARDS];
                int pg_cnt = 0, ig_cnt = 0;
                bool alias_ok = true;
                for (int i = 0; i < bcnt && alias_ok; i++) {
                    if (b_kind[i] != T2_K_NORMAL)
                        continue;
                    const Insn *in = &body[i];
                    if (!in->memop || in->op == OP_PREFETCH || in->op == OP_CLFLUSH)
                        continue;
                    if (!has_dirty_stk && !t2_insn_stores_mem(in))
                        continue;
                    if (!(b_in_callee[i] && cand_base == 4) && t2_match_stk_slot(in, cand_base, picked, npick) >= 0)
                        continue;
                    i64 chk_disp = (b_in_callee[i] && !in->no_base && in->base == 4)
                                       ? (in->disp - call_stk_adj)
                                       : in->disp;
                    if (!in->riprel && in->no_base && in->no_index && !in->seg && !t2_addr32_bad(in) && !in->addr16) {
                        u64 abs_pg = (tr_compat ? (u64)(u32)chk_disp : (u64)chk_disp) & ~0xFFFULL;
                        if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){0xFF, 0xFF, 0, cand_base, abs_pg, 0})) {
                            alias_ok = false; break;
                        }
                    } else if (!in->riprel && in->no_base && !in->no_index && !in->seg &&
                               !t2_addr32_bad(in) && !in->addr16 && chk_disp >= -1024 && chk_disp <= 1024 &&
                               in->index != cand_base) {
                        u8 idx = in->index, sc = in->scale;
                        if (!(gpr_written & (1u << idx))) {
                            if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){0xFF, idx, sc, cand_base, 0, 0})) {
                                alias_ok = false; break;
                            }
                        } else {
                            i64 stride = 0;
                            if ((has_inner && (inner_gpr_written & (1u << idx))) ||
                                !t2_gpr_bounded_stride(body, bcnt, idx, &stride) ||
                                (stride << sc) * copies > 2048) {
                                alias_ok = false;
                                break;
                            }
                            if (!t2_add_guard_unique(ig, &ig_cnt, 4, (T2GuardExpr){0xFF, idx, sc, cand_base, 0, 0})) {
                                alias_ok = false; break;
                            }
                        }
                    } else if (!in->riprel && !in->no_base && in->no_index && !in->seg && !t2_addr32_bad(in) && !in->addr16) {
                        if (in->base == cand_base)
                            continue; // already verified non-overlapping with picked[] above
                        if (chk_disp < -1024 || chk_disp > 1024) {
                            alias_ok = false;
                            break;
                        }
                        u8 rb = in->base;
                        if (!(gpr_written & (1u << rb))) {
                            if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){rb, 0xFF, 0, cand_base, 0, 0})) {
                                alias_ok = false; break;
                            }
                        } else {
                            i64 stride = 0;
                            if ((has_inner && (inner_gpr_written & (1u << rb))) ||
                                !t2_gpr_bounded_stride(body, bcnt, rb, &stride) || stride * copies > 2048) {
                                alias_ok = false;
                                break;
                            }
                            if (!t2_add_guard_unique(ig, &ig_cnt, 4, (T2GuardExpr){rb, 0xFF, 0, cand_base, 0, 0})) {
                                alias_ok = false; break;
                            }
                        }
                    } else if (!in->riprel && !in->no_base && !in->no_index && !in->seg &&
                               !t2_addr32_bad(in) && !in->addr16 && chk_disp >= -1024 && chk_disp <= 1024 &&
                               in->base != cand_base && in->index != cand_base &&
                               !(gpr_written & (1u << in->base))) {
                        u8 rb = in->base, idx = in->index, sc = in->scale;
                        if (!(gpr_written & (1u << idx))) {
                            if (!t2_add_guard_unique(pg, &pg_cnt, 8, (T2GuardExpr){rb, idx, sc, cand_base, 0, 0})) {
                                alias_ok = false; break;
                            }
                        } else {
                            i64 stride = 0;
                            if ((has_inner && (inner_gpr_written & (1u << idx))) ||
                                !t2_gpr_bounded_stride(body, bcnt, idx, &stride) ||
                                (stride << sc) * copies > 2048) {
                                alias_ok = false;
                                break;
                            }
                            if (!t2_add_guard_unique(ig, &ig_cnt, 4, (T2GuardExpr){rb, idx, sc, cand_base, 0, 0})) {
                                alias_ok = false; break;
                            }
                        }
                    } else {
                        alias_ok = false;
                    }
                }
                if (!alias_ok)
                    continue;

                stk_base = cand_base;
                stk_cnt = npick;
                borrow_gpr = compat_borrow;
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

    if (!t2_no_licm && !is_acyclic && !has_inner && !tr_precise_flags && !tr_compat &&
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
            if (!in->memop || in->seg || in->addr32 || in->addr16 || in->vsib || in->lock)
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
            if (!in->memop || in->rm_reg || in->seg || in->addr32 || in->addr16 || in->vsib || in->lock)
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
            // Pick physical register: S5 first (zero save/restore), else cold borrowed R15..R8.
            u8 phys = 0xFF;
            bool uses_borrow = false;
            if (!s5_claimed) {
                phys = S5;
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
            } else if (uses_borrow) {
                claimed_cold |= (u16)(1u << phys);
                T2StkSlot *bs = &stk_slots[stk_cnt++];
                memset(bs, 0, sizeof *bs);
                bs->disp = 0;
                bs->sz = 8;
                bs->phys = phys;
                bs->writes = false;
                bs->is_licm_borrow = true;
                borrow_gpr = true;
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
            if (lp->only_writer && in->sz == 8)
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
        x87_cnt == 0 && !tr_precise_flags && !tr_compat && body_loop_ok) {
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
                                } else if (u->op == OP_LEA && u->reg == lr && u->sz == 8 && cm->sz == 8 && !u->riprel &&
                                           !u->no_base && u->no_index && u->base == lr && !u->seg && !u->addr32 && !u->addr16) {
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

            // Scan candidate IV registers r in 0..15 (excluding RSP=4).
            for (u8 r = 0; r < 16 && fold_iv_cnt < T2_MAX_FOLD_IV; r++) {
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
                    (u->sz == 8 || u->sz == 4) && (u->sub == ALU_ADD || u->sub == ALU_SUB)) {
                    step = (u->sub == ALU_ADD) ? u->imm : -u->imm;
                    iv_sz = u->sz;
                } else if (u->op == OP_INCDEC && u->rm_reg && !u->high_rm && u->rm == r && (u->sz == 8 || u->sz == 4)) {
                    step = (u->sub == 0) ? 1 : -1;
                    iv_sz = u->sz;
                } else if (u->op == OP_LEA && u->reg == r && u->sz == 8 && !u->riprel &&
                           !u->no_base && u->no_index && u->base == r && !u->seg && !u->addr32 && !u->addr16) {
                    step = u->disp;
                    iv_sz = 8;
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
                    if (iv_sz != 8)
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
                    if (iv_sz != 8) { uses_ok = false; break; }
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
                    if (in->seg || in->addr32 || in->addr16 || in->vsib) { pg_ok = false; break; }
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
                            // Fold IV offsets into memory/LEA displacements of copies 1..U-1.
                            if (c > 0 && (ulist[idx].memop || ulist[idx].op == OP_LEA) && !ulist[idx].riprel) {
                                i64 adj = 0;
                                for (int m = 0; m < fold_iv_cnt; m++) {
                                    if (!ulist[idx].no_base && ulist[idx].base == fold_ivs[m].reg)
                                        adj += (i64)c * fold_ivs[m].step;
                                    if (!ulist[idx].no_index && ulist[idx].index == fold_ivs[m].reg)
                                        adj += (i64)c * (fold_ivs[m].step << ulist[idx].scale);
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
            return false;
        }
    } else {
        // For large non-unrolled loops (bcnt > 64, copies == 1), require >=2 saved flag writes or substantive
        // YMM/stack/LICM/inline wins (promotes deflate/CRC32/LZMA loops while skipping GB7's 1-flag calibration chain).
        bool flag_elim_saved = false;
        if (copies <= 1 && bcnt <= T2_MAX_BODY_INSNS) {
            int flag_elim_cnt = 0;
            u8 t1_live = F_ARITH;
            for (int i = bcnt - 1; i >= 0; i--) {
                if (b_kind[i] != T2_K_NORMAL) {
                    if (b_kind[i] == T2_K_COLD_EXIT)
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
        bool x87_win = (x87_cnt > 0 && d->x87_resident && tr_x87_fold_enabled());
        if (copies <= 1 && res_ymm_cnt == 0 && ro_pin_cnt == 0 && stk_cnt == 0 &&
            licm_ad_page == ~0ULL && licm_vec_cnt == 0 && licm_ptr_cnt == 0 &&
            !iv_fold_active && sched_hoisted == 0 &&
            !dirty_ymm_boost && !flag_elim_saved && inlined_calls == 0 && !x87_win && !has_inner) {
            tr_t2_mode = false;
            return false;
        }
    }

    bool has_t2_dirty = (res_ymm_wr_mask != 0) || (stk_dirty_mask != 0) || (borrow_cnt > 0) ||
                        (borrow_gpr && stk_cnt > 0);

    // ---- Pass 4: Emit Preheader + Optimized Loop Body into Thread-Local Buffer ----
    u32 local_buf[T2_MAX_CODE_WORDS];
    PcMap local_pcm[T2_MAX_PCMAP];
    u32 pcm_cnt = 0;
    u32 *insn_arm[T2_MAX_UNROLL_INSNS];
    T2Pend pend[T2_MAX_PEND];
    int pend_cnt = 0;
    T2Fwd fwd[T2_MAX_FWD];
    int fwd_cnt = 0;
    u32 *pre_bail_sites[T2_MAX_PRE_GUARDS];
    int pre_bail_cnt = 0;
    u32 *body_bail_sites[T2_MAX_ITER_GUARDS + 4];
    int body_bail_cnt = 0;
    u32 *slow_1x_sites[8];
    int slow_1x_forms[8];
    int slow_1x_cnt = 0;
    u32 bail_sites[T2_MAX_BAIL];
    u32 bail_cnt = 0;
    bool overflow = false;

    u64 pcm_base_rip = d->head_rip;
    for (int i = 0; i < bcnt; i++) {
        if (body[i].rip && body[i].rip < pcm_base_rip)
            pcm_base_rip = body[i].rip;
    }
    for (int i = 0; i < bcnt; i++) {
        if (body[i].rip >= pcm_base_rip && (body[i].rip - pcm_base_rip) > 65000ULL) {
            tr_t2_mode = false;
            return false;
        }
    }

    bool allow_t2_aot = (d->frame1 == ~0ULL && pcm_base_rip == d->head_rip);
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
    // 2. Save borrowed unused guest XMM regs and borrowed architectural GPRs (PRIV_VA only: cannot fault).
    for (int j = 0; j < borrow_cnt; j++)
        ext_emit_t2_borrow_save(j, borrow_vregs[j]);
    if (borrow_gpr) {
        for (int k = 0; k < stk_cnt; k++)
            if (stk_slots[k].phys < 16U)
                t2_emit_borrow_gpr_save(k, stk_slots[k].phys);
    }
    u32 pre_restore_word = (u32)(tr_cc - local_buf);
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
        if (!ext_ymm_cache_has_dirty() && !tr_sha1_rev_mask && i > pcmap_suppress_until &&
            !u_sched_no_pcmap[i] && !(iv_fold_active && i >= iv_fold_first_defer_idx) &&
            pcm_cnt < T2_MAX_PCMAP) {
            // Keep PcMap at loop_hdr_arm (before guards) when i == 0 has header guards.
            if (!(i == 0 && (iter_guard_cnt > 0 || slow_1x_cnt > 0))) {
                u16 aw = (u16)(tr_cc - local_buf);
                u16 ro = (u16)(u_sched_pcm_rip[i] - pcm_base_rip);
                if (pcm_cnt == 0 || local_pcm[pcm_cnt - 1].arm_word != aw)
                    local_pcm[pcm_cnt++] = (PcMap){aw, ro};
            }
        }

        // Peephole fusions across adjacent non-target instructions (with promoted stack slots & LICM pre-substituted).
        int sk_in = -1;
        bool can_subst = (kind == T2_K_NORMAL) && !(u_in_callee[i] && stk_base == 4);
        Insn eff = can_subst ? t2_subst_stk(in, stk_base, stk_slots, stk_cnt, &sk_in) : *in;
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
        if (!fused && kind == T2_K_NORMAL && tr_opt_peep && in->op == OP_EXT) {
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
        if (!fused && tr_opt_peep && !t2_no_ldp && kind == T2_K_NORMAL && sk_in < 0 && !is_licm_i) {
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
                if (!is_licm_nx && sk_nx_p < 0 && t2_try_emit_ldp_stp_pair(in, &ulist[nx_i])) {
                    for (int k = i + 1; k <= nx_i; k++)
                        insn_arm[k] = insn_arm[i];
                    i = nx_i;
                    fused = true;
                }
            }
        }
        bool next_same_seq = !fused && kind == T2_K_NORMAL && (i + 1 < ucnt) &&
                             u_kind[i + 1] == T2_K_NORMAL && !u_is_target[i + 1] && !u_skip_nop[i + 1] &&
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
                                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 2], 0, has_t2_dirty, false, &u_iv_fix[i + 2]);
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
                                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 2], 1, has_t2_dirty, false, &u_iv_fix[i + 2]);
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
            } else if (eff.op == OP_ALU && nx->op == OP_JCC && (nx->cc == 4 || nx->cc == 5) && live_after[i + 1] == 0) {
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
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 1], 0, has_t2_dirty, false, &u_iv_fix[i + 1]);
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
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i + 1], 0, has_t2_dirty, false, &u_iv_fix[i + 1]);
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
            if (kind == T2_K_COLD_EXIT) {
                if (tr_sha1_rev_mask) ext_sha1_rev_flush_all();
                if (ext_ymm_cache_has_dirty()) ext_ymm_cache_flush_dirty();
                t2_add_pend_iv(pend, &pend_cnt, tr_cc, in->rip, 1, has_t2_dirty, false, &u_iv_fix[i]);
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
                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i]);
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
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i]);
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
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i]);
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
                        t2_add_pend(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty);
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
                        t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 0, has_t2_dirty, false, &u_iv_fix[i]);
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
                    t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_tgt[i], 1, has_t2_dirty, false, &u_iv_fix[i]);
                    b_rel(0);
                }
            } else if (in->op == OP_SSE || in->op == OP_LDMXCSR || in->op == OP_STMXCSR) {
                emit_sse(in, live_after[i]);
                tr_update_zext(in);
            } else if (in->op == OP_X87) {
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
                                               has_t2_dirty, true);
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
            if (f == -2) {
                b_rel((int)(loop_hdr_arm - tr_cc));
            } else if (f >= 0) {
                if (fwd_cnt < T2_MAX_FWD)
                    fwd[fwd_cnt++] = (T2Fwd){tr_cc, f, 1};
                b_rel(0);
            } else if (f == -1) {
                t2_add_pend_iv(pend, &pend_cnt, tr_cc, u_ext_fall[i], 1, has_t2_dirty, false, &u_iv_fix[i]);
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
        return false;
    }

    ext_sha1_rev_flush_all();
    if (ext_ymm_cache_has_dirty())
        ext_ymm_cache_flush_dirty();

    // Mark exact end of live resident-state loop body before epilogue & cold exit stubs.
    u32 body_end_word = (u32)(tr_cc - local_buf);

    // Resolve internal forward jumps.
    for (int k = 0; k < fwd_cnt; k++)
        t2_fix(fwd[k].site, fwd[k].form, insn_arm[fwd[k].target_idx]);

    // Fallthrough after last instruction of region (loop exit after final latch JCC, or end of acyclic superblock).
    int last_f = u_fall[ucnt - 1];
    if (!t2_ir_uncond_term(&ulist[ucnt - 1], u_kind[ucnt - 1])) {
        if (last_f == -2) {
            b_rel((int)(loop_hdr_arm - tr_cc));
        } else if (last_f == -1) {
            t2_emit_iv_fixup(&u_iv_fix[ucnt - 1]);
            if (res_ymm_wr_mask)
                ext_ymm_emit_resident_flush(res_ymm_wr_mask);
            for (int j = 0; j < borrow_cnt; j++)
                ext_emit_t2_borrow_restore(j, borrow_vregs[j]);
            for (int sk = 0; sk < stk_cnt; sk++)
                if (stk_slots[sk].writes)
                    t2_emit_stk_ldst(false, stk_slots[sk].sz, stk_slots[sk].phys, stk_base, stk_slots[sk].disp);
            if (borrow_gpr) {
                for (int sk = 0; sk < stk_cnt; sk++)
                    if (stk_slots[sk].phys < 16U)
                        t2_emit_borrow_gpr_restore(sk, stk_slots[sk].phys);
            }
            svc(SVC_DIRECT);
            t2_stub_lit(u_ext_fall[ucnt - 1]);
        }
    }

    // Emit side-exit stubs (with exact deferred IV fixups + dirty YMM8..15 + borrowed XMM/GPR restore + dirty stack flush).
    for (int k = 0; k < pend_cnt; k++) {
        if ((u32)(tr_cc - local_buf) >= T2_MAX_CODE_WORDS - 64) {
            overflow = true;
            break;
        }
        u32 *stub = tr_cc;
        if (pend[k].dirty_cnt > 0 || has_t2_dirty || pend[k].iv_fix.cnt > 0) {
            t2_emit_iv_fixup(&pend[k].iv_fix);
            if (pend[k].dirty_cnt > 0)
                ext_ymm_emit_flush_list(pend[k].dirty_cnt, pend[k].dirty_vreg, pend[k].dirty_xreg);
            if (res_ymm_wr_mask)
                ext_ymm_emit_resident_flush(res_ymm_wr_mask);
            for (int j = 0; j < borrow_cnt; j++)
                ext_emit_t2_borrow_restore(j, borrow_vregs[j]);
            for (int sk = 0; sk < stk_cnt; sk++)
                if (stk_slots[sk].writes)
                    t2_emit_stk_ldst(false, stk_slots[sk].sz, stk_slots[sk].phys, stk_base, stk_slots[sk].disp);
            if (borrow_gpr) {
                for (int sk = 0; sk < stk_cnt; sk++)
                    if (stk_slots[sk].phys < 16U)
                        t2_emit_borrow_gpr_restore(sk, stk_slots[sk].phys);
            }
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
    if (pre_bail_cnt > 0) {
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
    if (body_bail_cnt > 0 || slow_1x_cnt > 0) {
        if ((u32)(tr_cc - local_buf) < T2_MAX_CODE_WORDS - 48 && bail_cnt < T2_MAX_BAIL) {
            u32 *stub = tr_cc;
            for (int g = 0; g < body_bail_cnt; g++)
                t2_fix(body_bail_sites[g], 0, stub);
            for (int g = 0; g < slow_1x_cnt; g++)
                t2_fix(slow_1x_sites[g], slow_1x_forms[g], stub);
            if (res_ymm_wr_mask)
                ext_ymm_emit_resident_flush(res_ymm_wr_mask);
            for (int j = 0; j < borrow_cnt; j++)
                ext_emit_t2_borrow_restore(j, borrow_vregs[j]);
            for (int sk = 0; sk < stk_cnt; sk++)
                if (stk_slots[sk].writes)
                    t2_emit_stk_ldst(false, stk_slots[sk].sz, stk_slots[sk].phys, stk_base, stk_slots[sk].disp);
            if (borrow_gpr) {
                for (int sk = 0; sk < stk_cnt; sk++)
                    if (stk_slots[sk].phys < 16U)
                        t2_emit_borrow_gpr_restore(sk, stk_slots[sk].phys);
            }
            bail_sites[bail_cnt++] = (u32)(tr_cc - local_buf);
            b_rel(0);
        } else {
            overflow = true;
        }
    }

    T2TrapMeta tmeta;
    memset(&tmeta, 0, sizeof tmeta);
    if (has_t2_dirty) {
        tmeta.body_start_word = (u16)body_start_word;
        tmeta.body_end_word = (u16)body_end_word;
        tmeta.pre_restore_word = (u16)((borrow_cnt > 0 || (borrow_gpr && stk_cnt > 0)) ? pre_restore_word : body_start_word);
        ext_ymm_cache_get_resident_map(tmeta.ymm_reg, tmeta.ymm_vreg);
        tmeta.ymm_wr_mask = res_ymm_wr_mask;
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
                           ((borrow_gpr && stk_cnt > 0) ? T2_META_FLAG_BORROW_GPR : 0U));
    }

    u32 code_words = (u32)(tr_cc - local_buf);
    ext_ymm_cache_reset();
    sse_mmx_cache_reset();
    ext_sha1_reset();
    tr_t2_mode = false;

    if (overflow || code_words == 0 || code_words >= T2_MAX_CODE_WORDS) {
        tr_aot_cap.active = false;
        return false;
    }

    __atomic_add_fetch(&t2_stat_compiled, 1, __ATOMIC_RELAXED);
    bool ok = tr_t2_publish_ex(d->t1_idx, d->part, d->p0_slot, d->epoch, d->head_rip, pcm_base_rip,
                               d->key, d->cpl, d->compat, d->patch_word, d->frame0, d->frame1, d->frame1_prev,
                               d->min_off, d->span_bytes, snap,
                               d->cal_va, d->cal_len, d->cal_len ? cal_snap : NULL,
                               local_buf, code_words, local_pcm, pcm_cnt,
                               &tmeta, bail_sites, bail_cnt);
    if (ok) {
        if (allow_t2_aot && tr_aot_active && tr_aot_cap.active && !tr_aot_cap.ineligible) {
            tr_aot_record_t2(d->frame0, d->head_rip, d->cpl, d->compat,
                             local_buf, code_words, local_pcm, pcm_cnt,
                             &tmeta, bail_sites, bail_cnt, &tr_aot_cap);
        }
        tr_aot_cap.active = false;
        __atomic_add_fetch(&t2_stat_promoted, 1, __ATOMIC_RELAXED);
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
        if (iv_fold_active) __atomic_add_fetch(&t2_stat_iv_folded_loops, 1, __ATOMIC_RELAXED);
        if (licm_vec_cnt > 0) __atomic_add_fetch(&t2_stat_licm_const_loops, 1, __ATOMIC_RELAXED);
        if (licm_ptr_cnt > 0) __atomic_add_fetch(&t2_stat_licm_ptr_loops, 1, __ATOMIC_RELAXED);
        if (sched_hoisted > 0) __atomic_add_fetch(&t2_stat_sched_hoisted, (u64)sched_hoisted, __ATOMIC_RELAXED);
        if (t2_log_enabled) {
            fprintf(stderr, "[hvdbt-t2] promoted rip=%llx part=%u slot=%u acyclic=%d inline=%d cold=%d body=%d unroll=%d res_ymm=%d(pool=%d,borrow=%d,wr=%x) stk=%d(wr=%x,pg=%d,ig=%d) licm_ad=%d words=%u\n",
                    (unsigned long long)d->head_rip, d->part, d->p0_slot, is_acyclic ? 1 : 0,
                    inlined_calls, cold_exits, bcnt, copies,
                    res_ymm_cnt, 4 + extra_cnt, borrow_cnt, res_ymm_wr_mask, stk_cnt, stk_dirty_mask,
                    pre_guard_cnt, iter_guard_cnt, licm_ad_page != ~0ULL ? 1 : 0, code_words);
        }
    } else {
        tr_aot_cap.active = false;
    }
    return ok;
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

static void *t2_worker_main(void *arg) {
    (void)arg;
    pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
    const u32 base_us = t2_old_promo ? T2_OLD_POLL_US : T2_POLL_US;
    const u32 max_us = 1000000U;
    u32 poll_us = base_us;
    const u64 win_ms = t2_old_promo ? T2_OLD_WINDOW_MS : T2_WINDOW_MS;
    const int batch_max = t2_old_promo ? 4 : 8;

    while (!__atomic_load_n(&t2_thread_stop, __ATOMIC_ACQUIRE)) {
        struct timespec ts = {
            (time_t)(poll_us / 1000000U),
            (long)((poll_us % 1000000U) * 1000U)
        };
        nanosleep(&ts, NULL);
        if (!t2_ctx || !t2_is_enabled) {
            poll_us = poll_us < 120000U ? poll_us * 2U : (poll_us < 250000U ? 250000U : (poll_us < 500000U ? 500000U : max_us));
            continue;
        }
        u32 vc = __atomic_load_n(&t2_ctx->vcpu_count, __ATOMIC_RELAXED);
        if (vc == 0) vc = 1;
        if (vc > MAX_VCPUS) vc = MAX_VCPUS;

        // Lockless pre-scan: avoid taking t2_meta_lock and exponentially back off (15->30->60->120->250->500->1000ms)
        // when 0 PC samples arrived across all vCPUs; reset instantaneously to 15ms on any sample.
        bool any_samples = false;
        for (u32 vi = 0; vi < vc; vi++) {
            const EngineCtx *vc_ctx = (const EngineCtx *)((const u8 *)t2_ctx + (u64)vi * CTX_SLOT);
            if (__atomic_load_n(&vc_ctx->t2_sample_head, __ATOMIC_ACQUIRE) !=
                __atomic_load_n(&t2_sample_tail[vi], __ATOMIC_RELAXED)) {
                any_samples = true;
                break;
            }
        }
        if (!any_samples) {
            if (poll_us < 120000U)
                poll_us *= 2U;
            else if (poll_us < 250000U)
                poll_us = 250000U;
            else if (poll_us < 500000U)
                poll_us = 500000U;
            else
                poll_us = max_us;
            continue;
        }
        poll_us = base_us;

        u64 now = t2_now_ms();
        T2LoopDesc batch[16];
        int batch_n = 0;

        pthread_mutex_lock(&t2_meta_lock);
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
                // Ignore samples already inside CC_T2.
                if ((word >= CC_T2_WORD0 && word < CC_T2_WORD0 + CC_T2_WORDS) ||
                    (word >= CC_T2_WORD1 && word < CC_T2_WORD1 + CC_T2_WORDS))
                    continue;
                T2LoopDesc *ld = t2_find_by_word_locked(word);
                if (!ld || ld->state != T2_IDLE)
                    continue;
                if (now - ld->win_start_ms > win_ms) {
                    ld->win_start_ms = now;
                    // Smooth half-life decay prevents low-frequency IRQ sampling from wiping warm loops back to 1.
                    ld->hits = t2_old_promo ? 1U : ((ld->hits >> 1) + 1U);
                } else {
                    ld->hits++;
                }
                if (ld->hits >= t2_hit_thresh && ld->attempts < 2 && batch_n < batch_max) {
                    ld->state = T2_COMPILING;
                    ld->attempts++;
                    batch[batch_n++] = *ld;
                }
            }
            __atomic_store_n(&t2_sample_tail[vi], tail, __ATOMIC_RELAXED);
        }
        pthread_mutex_unlock(&t2_meta_lock);

        for (int i = 0; i < batch_n; i++) {
            bool ok = t2_compile_and_publish(&batch[i]);
            pthread_mutex_lock(&t2_meta_lock);
            T2LoopDesc *ld = t2_t1_map_find(batch[i].t1_idx);
            if (ld && ld->epoch == batch[i].epoch && ld->state == T2_COMPILING)
                ld->state = ok ? T2_PROMOTED : T2_REJECTED;
            pthread_mutex_unlock(&t2_meta_lock);
        }
    }
    return NULL;
}

static bool t2_summary_registered;
static void t2_print_summary(void) {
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
    u64 ivf = __atomic_load_n(&t2_stat_iv_folded_loops, __ATOMIC_RELAXED);
    u64 ldp = __atomic_load_n(&t2_stat_ldp_stp_paired, __ATOMIC_RELAXED);
    u64 lvc = __atomic_load_n(&t2_stat_licm_const_loops, __ATOMIC_RELAXED);
    u64 lpt = __atomic_load_n(&t2_stat_licm_ptr_loops, __ATOMIC_RELAXED);
    u64 sch = __atomic_load_n(&t2_stat_sched_hoisted, __ATOMIC_RELAXED);
    fprintf(stderr, "[hvdbt-t2-summary] reg=%llu samples=%llu compiled=%llu promoted=%llu unroll2=%llu unroll4=%llu res_ymm=%llu wide_ymm=%llu large=%llu ro_ymm=%llu stk_promo=%llu licm_ad=%llu acyclic=%llu inline=%llu cold_exit=%llu pair64=%llu x87=%llu iv_fold=%llu ldp_stp=%llu licm_vec=%llu licm_ptr=%llu sched=%llu\n",
            (unsigned long long)reg, (unsigned long long)smp, (unsigned long long)cmp,
            (unsigned long long)pro, (unsigned long long)unr, (unsigned long long)un4,
            (unsigned long long)res, (unsigned long long)wid, (unsigned long long)lrg,
            (unsigned long long)ro, (unsigned long long)stk, (unsigned long long)ad,
            (unsigned long long)acy, (unsigned long long)inl, (unsigned long long)cld,
            (unsigned long long)p64, (unsigned long long)x87l,
            (unsigned long long)ivf, (unsigned long long)ldp,
            (unsigned long long)lvc, (unsigned long long)lpt, (unsigned long long)sch);
}

void t2_init(const TrConfig *cfg, EngineCtx *ctx, u32 *cc_base_p) {
    mach_timebase_info(&t2_tb);
    const char *no_t2 = getenv("LC_HVDBT_NO_T2");
    const char *eager = getenv("LC_HVDBT_T2_EAGER");
    const char *thresh = getenv("LC_HVDBT_T2_THRESH");
    const char *log_e = getenv("LC_HVDBT_T2_LOG");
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
    const char *no_ivf = getenv("LC_HVDBT_T2_NO_IV_FOLD");
    const char *no_ldp = getenv("LC_HVDBT_T2_NO_LDP");
    const char *no_licm = getenv("LC_HVDBT_T2_NO_LICM");
    const char *no_sch = getenv("LC_HVDBT_T2_NO_SCHED");

    t2_is_enabled = !(no_t2 && !strcmp(no_t2, "1")) && !cfg->precise_flags && !cfg->all_flags_live && !cfg->profile_compile_inputs;
    t2_is_eager = (eager && !strcmp(eager, "1"));
    t2_log_enabled = (log_e && !strcmp(log_e, "1"));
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
    if ((t2_log_enabled || (stats_e && !strcmp(stats_e, "1"))) && !t2_summary_registered) {
        atexit(t2_print_summary);
        t2_summary_registered = true;
    }
    t2_hit_thresh = t2_old_promo ? 4U : 3U;
    if (thresh && thresh[0]) {
        int v = atoi(thresh);
        if (v >= 1 && v <= 1000)
            t2_hit_thresh = (u32)v;
    }

    pthread_mutex_lock(&t2_meta_lock);
    t2_cfg = *cfg;
    t2_ctx = ctx;
    t2_cc_base = cc_base_p;
    memset(t2_sample_tail, 0, sizeof t2_sample_tail);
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
    t2_stat_acyclic = t2_stat_inlined_calls = t2_stat_cold_exits = t2_stat_pair64_fused = t2_stat_x87_loops = 0;
    t2_stat_iv_folded_loops = t2_stat_ldp_stp_paired = t2_stat_licm_const_loops = t2_stat_licm_ptr_loops = t2_stat_sched_hoisted = 0;
    pthread_mutex_unlock(&t2_meta_lock);

    if (t2_is_enabled && !t2_is_eager && !t2_thread_started) {
        t2_thread_stop = false;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 1024 * 1024);
        if (pthread_create(&t2_thread, &attr, t2_worker_main, NULL) == 0) {
            pthread_detach(t2_thread);
            t2_thread_started = true;
        }
        pthread_attr_destroy(&attr);
    }
}

void t2_register_loop_ex(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                         u32 patch_word, u64 entry_rip, u64 head_rip, u64 frame0,
                         u64 frame1, bool frame1_prev, u16 min_off, u16 span_bytes,
                         u64 cal_va, u16 cal_len, u64 cal_frame,
                         u32 key, u8 cpl, bool compat, u64 epoch) {
    if (!t2_is_enabled || !t2_t1_map)
        return;
    u32 b = t2_bucket_of(part, p0_slot);
    pthread_mutex_lock(&t2_meta_lock);
    if (t2_buckets[b] && t2_bucket_cnt[b] < T2_MAX_LOOPS_PER_BUCKET) {
        T2LoopDesc *arr = t2_buckets[b];
        u32 cnt = t2_bucket_cnt[b];
        u32 ins = cnt;
        bool dup = false;
        if (cnt > 0 && arr[cnt - 1].entry_word >= entry_word) {
            // Parallel AOT hits can register unlocked out of entry_word order: insert sorted so no loop is dropped.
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
            ld->frame0 = frame0;
            ld->frame1 = frame1;
            ld->frame1_prev = frame1_prev;
            ld->cal_va = cal_va;
            ld->cal_len = cal_len;
            ld->cal_frame = cal_frame;
            ld->epoch = epoch;
            ld->min_off = min_off;
            ld->span_bytes = span_bytes;
            ld->cpl = cpl;
            ld->compat = compat;
            ld->legacy32 = tr_walk_is_legacy32();
            ld->x87_resident = tr_x87_resident;
            ld->state = T2_IDLE;
            t2_bucket_cnt[b] = cnt + 1U;
            for (u32 k = ins; k <= cnt; k++)
                t2_t1_map_insert(arr[k].t1_idx, b, k);
            t2_stat_registered++;
        }
    }
    pthread_mutex_unlock(&t2_meta_lock);
}

void t2_register_loop(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                      u32 patch_word, u64 entry_rip, u64 head_rip, u64 frame0,
                      u16 min_off, u16 span_bytes, u32 key, u8 cpl, bool compat, u64 epoch) {
    t2_register_loop_ex(t1_idx, part, p0_slot, entry_word, arm_words,
                        patch_word, entry_rip, head_rip, frame0, ~0ULL, false,
                        min_off, span_bytes, 0ULL, 0, ~0ULL, key, cpl, compat, epoch);
}

void t2_on_kill(u32 t1_idx) {
    if (!t2_is_enabled || !t2_t1_map)
        return;
    pthread_mutex_lock(&t2_meta_lock);
    T2LoopDesc *ld = t2_t1_map_find(t1_idx);
    if (ld) {
        ld->state = T2_DEAD;
        t2_t1_map_remove(t1_idx);
    }
    pthread_mutex_unlock(&t2_meta_lock);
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
                            arr[i].epoch = (new_epoch0 << 32) | (arr[i].epoch & 0xFFFFFFFFULL);
                        }
                    }
                }
            }
        } else if (evicted_p0_slot < 0) {
            t2_clear_bucket(4U); // private p1 flush
        }
    }
    pthread_mutex_unlock(&t2_meta_lock);
}

void t2_eager_promote_now(u32 t1_idx) {
    if (!t2_is_enabled || !t2_is_eager)
        return;
    T2LoopDesc desc;
    bool found = false;
    pthread_mutex_lock(&t2_meta_lock);
    T2LoopDesc *ld = t2_t1_map_find(t1_idx);
    if (ld && ld->state == T2_IDLE) {
        ld->state = T2_COMPILING;
        ld->attempts++;
        desc = *ld;
        found = true;
    }
    pthread_mutex_unlock(&t2_meta_lock);
    if (!found)
        return;
    bool ok = t2_compile_and_publish(&desc);
    pthread_mutex_lock(&t2_meta_lock);
    ld = t2_t1_map_find(t1_idx);
    if (ld && ld->epoch == desc.epoch && ld->state == T2_COMPILING)
        ld->state = ok ? T2_PROMOTED : T2_REJECTED;
    pthread_mutex_unlock(&t2_meta_lock);
}
