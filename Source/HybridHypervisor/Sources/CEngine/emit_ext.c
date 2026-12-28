// Extended x86-64 ISA translator backed by Zydis v4.1.1 decoder and Box64's MIT arm64_emitter.h.
// Covers Alder Lake scalar/crypto/vector extensions (XGETBV, BMI1, BMI2, ADX, SHA-NI, AVX/AVX2/FMA).
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tr_internal.h"
#include <Zydis.h>
#include "arm64_emitter.h"

_Static_assert(ZYDIS_MNEMONIC_MAX_VALUE <= 65535, "ZydisMnemonic must fit in u16");

#define RRR(base, rd, rn, rm) E((u32)(base) | (u32)(rm) << 16 | (u32)(rn) << 5 | (u32)(rd))
#define RR(base, rd, rn) E((u32)(base) | (u32)(rn) << 5 | (u32)(rd))

int convert_bitmask(uint64_t bitmask) {
    u32 enc;
    return logimm(bitmask, 1, &enc) ? (int)enc : 0;
}

static _Thread_local ZydisDecoder dec64, dec32;
static _Thread_local bool dec_inited;

static void ensure_decoders(void) {
    if (__builtin_expect(dec_inited, 1))
        return;
    ZydisDecoderInit(&dec64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisDecoderInit(&dec32, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);
    dec_inited = true;
}

static const ZydisDecoder *active_decoder(void) {
    ensure_decoders();
    return tr_compat ? &dec32 : &dec64;
}

// Pure x86 instruction byte-length probe (1..15) via Zydis without mutating translator state.
// Used by static TCG fallback lookahead to advance past unsupported VEX/EVEX/x87/etc. opcodes.
int x86_ext_insn_len(const u8 *b, int avail, bool compat, bool *out_is_ud) {
    return x86_zydis_insn_len(b, avail, compat, out_is_ud);
}

static int zydis_gpr_idx(ZydisRegister r, u8 *sz, bool *high) {
    if (high)
        *high = false;
    if (r >= ZYDIS_REGISTER_RAX && r <= ZYDIS_REGISTER_R15) {
        if (sz) *sz = 8;
        return (int)(r - ZYDIS_REGISTER_RAX);
    }
    if (r >= ZYDIS_REGISTER_EAX && r <= ZYDIS_REGISTER_R15D) {
        if (sz) *sz = 4;
        return (int)(r - ZYDIS_REGISTER_EAX);
    }
    if (r >= ZYDIS_REGISTER_AX && r <= ZYDIS_REGISTER_R15W) {
        if (sz) *sz = 2;
        return (int)(r - ZYDIS_REGISTER_AX);
    }
    if (r >= ZYDIS_REGISTER_AL && r <= ZYDIS_REGISTER_R15B) {
        if (r >= ZYDIS_REGISTER_AH && r <= ZYDIS_REGISTER_BH) {
            if (sz) *sz = 1;
            if (high) *high = true;
            return (int)(r - ZYDIS_REGISTER_AH) + 4;
        }
        if (sz) *sz = 1;
        return (int)(r - ZYDIS_REGISTER_AL);
    }
    return -1;
}

static int zydis_vec_idx(ZydisRegister r, u8 *bytes) {
    if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM15) {
        if (bytes) *bytes = 16;
        return (int)(r - ZYDIS_REGISTER_XMM0);
    }
    if (r >= ZYDIS_REGISTER_YMM0 && r <= ZYDIS_REGISTER_YMM15) {
        if (bytes) *bytes = 32;
        return (int)(r - ZYDIS_REGISTER_YMM0);
    }
    return -1;
}

// YMM upper 128-bit state. ymm0-7 highs stay in v16-v23 across translated blocks.
// Monitor/vectors.s spills those eight regs to EngineCtx.ymm_hi on every EL0
// exception and reloads them in mon_enter_guest. ymm8-15 live in EngineCtx.ymm_hi
// across blocks, and are dynamically cached within blocks in {v24, v25, v29, v31}.
static inline u32 ymm_hi_off(int reg) {
    return (u32)(offsetof(EngineCtx, ymm_hi) + (size_t)reg * 16);
}

_Thread_local bool tr_avx_cap = true;    // CR4.OSXSAVE && XCR0.AVX
_Thread_local bool tr_avx_active = true; // L2 avx_active state (false when !tr_avx_cap or idle)
_Thread_local bool tr_t2_same_page_mem = false;
static _Thread_local bool ext_ymm_armed = false;

void ext_set_avx_mode(bool avx_cap, bool avx_active) {
    tr_avx_cap = avx_cap;
    tr_avx_active = avx_cap && avx_active;
    ext_ymm_armed = false;
}

static inline int ymm_resident(int reg) {
    return (tr_avx_active && reg < 8) ? 16 + reg : -1;
}

#define YMM_CACHE_BASE_SLOTS 4
#define YMM_T1_SLOTS 6
#define YMM_CACHE_SLOTS ((int)T2_MAX_YMM_SLOTS)
static _Thread_local u8 ymm_pool_vreg[YMM_CACHE_SLOTS];
static _Thread_local int ymm_active_slots;
typedef struct {
    int8_t xreg; // 8..15, or -1 if empty
    bool dirty;
    u32 age;
} YmmCacheSlot;
static _Thread_local YmmCacheSlot ymm_cache[YMM_CACHE_SLOTS];
static _Thread_local u32 ymm_cache_clk;
static _Thread_local u16 ymm_zero_mask; // bit r (0..15): architectural ymm_hi[r] is known all-zero
static _Thread_local u16 ymm_allones128_mask, ymm_allones256_mask; // bit r: reg known all-0xFFFF (from vpcmpeqw r,x,x)
static _Thread_local u16 ymm_ones16_128_mask, ymm_ones16_256_mask; // bit r: reg known all-0x0001 i16 lanes
static _Thread_local u16 ymm_bcast16_mask;       // bit r: xmm[r] holds 8 identical 16-bit elements (from vpbroadcastw)
static _Thread_local u16 ymm_sxt8_128_mask;      // bit r: xmm[r] holds 8 sign-extended i8->i16 lanes (from vpmovsxbw)
static _Thread_local u16 ymm_sxt8_256_mask;      // bit r: ymm[r] holds 16 sign-extended i8->i16 lanes (from vpmovsxbw)
static _Thread_local u16 ymm_sxt8_bcast16_mask;  // bit r: ymm[r] holds 16 sign-extended i8->i16 lanes repeating [a0,a1] (ymm_hi == xmm)
_Thread_local u16 tr_dead_ymm_hi_mask;           // bit r: next non-faulting insn(s) overwrite ymm_hi[r] before read/PcMap
_Thread_local u16 tr_sha1_rev_mask;              // bit r (0..15): xmm[r] currently holds 32-bit lane-reversed [w3,w2,w1,w0]
static _Thread_local int8_t tr_sha1_k_func = -1; // 0..3 if v28 holds dup.4s(sha1_k[func]) and v27 holds 0
static _Thread_local bool tr_sha256_valid;       // true when v28=[A,B,C,D], v29=[E,F,G,H] matches (abef, cdgh)
static _Thread_local int tr_sha256_abef = -1;
static _Thread_local int tr_sha256_cdgh = -1;
static _Thread_local int ymm_dirty_run_cnt;
static _Thread_local u8 ymm_pinned_mask; // bit s (0..7): Preheader/loop-pinned slot (never evicted/dropped inside loop)
static _Thread_local u8 ymm_t2_resident_mask; // bit s (0..7): Tier-2 full RW resident slot (trap-synced via T2TrapMeta)
static _Thread_local int ymm_dirty_run_limit = 12;
static _Thread_local bool ymm_cache_allow_defer = true;
static _Thread_local const YmmInsnHint *ymm_cur_hint;

static inline void ymm_pool_ensure_init(void) {
    if (__builtin_expect(ymm_active_slots <= 0, 0)) {
        ymm_active_slots = tr_t2_mode ? YMM_CACHE_BASE_SLOTS : YMM_T1_SLOTS;
        ymm_pool_vreg[0] = 24;
        ymm_pool_vreg[1] = 25;
        ymm_pool_vreg[2] = 29;
        ymm_pool_vreg[3] = 31;
        ymm_pool_vreg[4] = tr_t2_mode ? 0 : 26;
        ymm_pool_vreg[5] = tr_t2_mode ? 0 : 30;
        for (int s = 6; s < YMM_CACHE_SLOTS; s++)
            ymm_pool_vreg[s] = 0;
        for (int s = 0; s < YMM_CACHE_SLOTS; s++) {
            ymm_cache[s].xreg = -1;
            ymm_cache[s].dirty = false;
            ymm_cache[s].age = 0;
        }
    }
}

void ext_ymm_cache_reset(void) {
    ymm_active_slots = tr_t2_mode ? YMM_CACHE_BASE_SLOTS : YMM_T1_SLOTS;
    ymm_pool_vreg[0] = 24;
    ymm_pool_vreg[1] = 25;
    ymm_pool_vreg[2] = 29;
    ymm_pool_vreg[3] = 31;
    ymm_pool_vreg[4] = tr_t2_mode ? 0 : 26;
    ymm_pool_vreg[5] = tr_t2_mode ? 0 : 30;
    for (int s = 6; s < YMM_CACHE_SLOTS; s++)
        ymm_pool_vreg[s] = 0;
    for (int s = 0; s < YMM_CACHE_SLOTS; s++) {
        ymm_cache[s].xreg = -1;
        ymm_cache[s].dirty = false;
        ymm_cache[s].age = 0;
    }
    ymm_zero_mask = tr_avx_active ? 0 : 0xffffu;
    ymm_allones128_mask = ymm_allones256_mask = 0;
    ymm_ones16_128_mask = ymm_ones16_256_mask = 0;
    ymm_bcast16_mask = 0;
    ymm_sxt8_128_mask = ymm_sxt8_256_mask = ymm_sxt8_bcast16_mask = 0;
    tr_dead_ymm_hi_mask = 0;
    ymm_dirty_run_cnt = 0;
    ymm_pinned_mask = 0;
    ymm_t2_resident_mask = 0;
    ymm_dirty_run_limit = 12;
    ymm_cache_allow_defer = true;
    ymm_cur_hint = NULL;
    ext_ymm_armed = false;
    tr_sha256_cache_invalidate();
}

void ext_ymm_cache_reset_unpinned(void) {
    ymm_pool_ensure_init();
    for (int s = 0; s < ymm_active_slots; s++) {
        if (ymm_pinned_mask & (1u << s))
            continue;
        ymm_cache[s].xreg = -1;
        ymm_cache[s].dirty = false;
        ymm_cache[s].age = 0;
    }
    ymm_zero_mask = tr_avx_active ? 0 : 0xffffu;
    ymm_allones128_mask = ymm_allones256_mask = 0;
    ymm_ones16_128_mask = ymm_ones16_256_mask = 0;
    ymm_bcast16_mask = 0;
    ymm_sxt8_128_mask = ymm_sxt8_256_mask = ymm_sxt8_bcast16_mask = 0;
    tr_dead_ymm_hi_mask = 0;
    ymm_dirty_run_cnt = 0;
    ext_ymm_armed = false;
    tr_sha256_cache_invalidate();
}

void ext_ymm_cache_add_pool_vreg(u8 vreg) {
    ymm_pool_ensure_init();
    if (ymm_active_slots >= YMM_CACHE_SLOTS)
        return;
    for (int s = 0; s < ymm_active_slots; s++)
        if (ymm_pool_vreg[s] == vreg)
            return;
    int slot = ymm_active_slots++;
    ymm_pool_vreg[slot] = vreg;
    ymm_cache[slot].xreg = -1;
    ymm_cache[slot].dirty = false;
    ymm_cache[slot].age = 0;
}

void ext_emit_t2_borrow_save(int idx, u8 vreg) {
    if (idx < 0 || idx >= (int)T2_MAX_BORROW_XMM || vreg >= 16)
        return;
    u32 off = (u32)(offsetof(EngineCtx, t2_saved_xmm) + (size_t)idx * 16);
    VSTR128_U12(vreg, CTX, off);
}

void ext_emit_t2_borrow_restore(int idx, u8 vreg) {
    if (idx < 0 || idx >= (int)T2_MAX_BORROW_XMM || vreg >= 16)
        return;
    u32 off = (u32)(offsetof(EngineCtx, t2_saved_xmm) + (size_t)idx * 16);
    VLDR128_U12(vreg, CTX, off);
}

void ext_ymm_set_dirty_limit(int limit) {
    ymm_dirty_run_limit = limit > 0 ? limit : 8;
}

void ext_ymm_cache_pin_ro(int xreg) {
    ymm_pool_ensure_init();
    if (!tr_opt_ymm_cache || xreg < 8 || xreg > 15)
        return;
    for (int s = 0; s < ymm_active_slots; s++) {
        if (ymm_cache[s].xreg == (int8_t)xreg) {
            ymm_pinned_mask |= (u8)(1u << s);
            return;
        }
    }
    for (int s = 0; s < ymm_active_slots; s++) {
        if (!(ymm_pinned_mask & (1u << s)) && ymm_cache[s].xreg < 0) {
            int vreg = ymm_pool_vreg[s];
            VLDR128_U12(vreg, CTX, ymm_hi_off(xreg));
            ymm_cache[s].xreg = (int8_t)xreg;
            ymm_cache[s].dirty = false;
            ymm_cache[s].age = ++ymm_cache_clk;
            ymm_pinned_mask |= (u8)(1u << s);
            return;
        }
    }
}

void ext_ymm_cache_pin_rw(int xreg) {
    ymm_pool_ensure_init();
    if (!tr_opt_ymm_cache || xreg < 8 || xreg > 15)
        return;
    for (int s = 0; s < ymm_active_slots; s++) {
        if (ymm_cache[s].xreg == (int8_t)xreg) {
            ymm_pinned_mask |= (u8)(1u << s);
            ymm_t2_resident_mask |= (u8)(1u << s);
            ymm_cache[s].dirty = false;
            return;
        }
    }
    for (int s = 0; s < ymm_active_slots; s++) {
        if (!(ymm_pinned_mask & (1u << s)) && ymm_cache[s].xreg < 0) {
            int vreg = ymm_pool_vreg[s];
            // Always preload entry value so a #PF/trap before the first write in Iter 0 reconstructs exact state.
            VLDR128_U12(vreg, CTX, ymm_hi_off(xreg));
            ymm_cache[s].xreg = (int8_t)xreg;
            ymm_cache[s].dirty = false;
            ymm_cache[s].age = ++ymm_cache_clk;
            ymm_pinned_mask |= (u8)(1u << s);
            ymm_t2_resident_mask |= (u8)(1u << s);
            return;
        }
    }
}

void ext_ymm_cache_get_resident_map(u8 out_regs[T2_MAX_YMM_SLOTS], u8 out_vregs[T2_MAX_YMM_SLOTS]) {
    ymm_pool_ensure_init();
    for (int s = 0; s < (int)T2_MAX_YMM_SLOTS; s++) {
        if (s < ymm_active_slots && (ymm_t2_resident_mask & (1u << s)) && ymm_cache[s].xreg >= 8) {
            out_regs[s] = (u8)ymm_cache[s].xreg;
            out_vregs[s] = ymm_pool_vreg[s];
        } else {
            out_regs[s] = 0;
            out_vregs[s] = 0;
        }
    }
}

void ext_ymm_emit_resident_flush(u8 wr_mask) {
    ymm_pool_ensure_init();
    for (int s = 0; s < ymm_active_slots; s++) {
        if ((ymm_t2_resident_mask & (1u << s)) && (wr_mask & (1u << s)) && ymm_cache[s].xreg >= 8)
            VSTR128_U12(ymm_pool_vreg[s], CTX, ymm_hi_off(ymm_cache[s].xreg));
    }
}

void ext_ymm_cache_preload_clean(int xreg) {
    ymm_pool_ensure_init();
    if (!tr_opt_ymm_cache || xreg < 8 || xreg > 15)
        return;
    for (int s = 0; s < ymm_active_slots; s++)
        if (ymm_cache[s].xreg == (int8_t)xreg)
            return;
    for (int s = 0; s < ymm_active_slots; s++) {
        if (!(ymm_pinned_mask & (1u << s)) && ymm_cache[s].xreg < 0) {
            int vreg = ymm_pool_vreg[s];
            VLDR128_U12(vreg, CTX, ymm_hi_off(xreg));
            ymm_cache[s].xreg = (int8_t)xreg;
            ymm_cache[s].dirty = false;
            ymm_cache[s].age = ++ymm_cache_clk;
            return;
        }
    }
}

bool ext_ymm_cache_has_dirty(void) {
    for (int s = 0; s < ymm_active_slots; s++)
        if (!(ymm_t2_resident_mask & (1u << s)) && ymm_cache[s].xreg >= 8 && ymm_cache[s].dirty)
            return true;
    return false;
}

int ext_ymm_cache_dirty_run(void) {
    return ymm_dirty_run_cnt;
}

int ext_ymm_cache_snapshot_dirty(u8 vregs[T2_MAX_YMM_SLOTS], u8 xregs[T2_MAX_YMM_SLOTS]) {
    int n = 0;
    for (int s = 0; s < ymm_active_slots; s++) {
        if (!(ymm_t2_resident_mask & (1u << s)) && ymm_cache[s].xreg >= 8 && ymm_cache[s].dirty) {
            vregs[n] = ymm_pool_vreg[s];
            xregs[n] = (u8)ymm_cache[s].xreg;
            n++;
        }
    }
    return n;
}

void ext_ymm_emit_flush_list(int cnt, const u8 vregs[T2_MAX_YMM_SLOTS], const u8 xregs[T2_MAX_YMM_SLOTS]) {
    for (int i = 0; i < cnt; i++)
        VSTR128_U12(vregs[i], CTX, ymm_hi_off(xregs[i]));
}

void ext_ymm_cache_set_defer(bool allow_defer) {
    ymm_cache_allow_defer = allow_defer;
}

void ext_ymm_cache_set_hint(const YmmInsnHint *hint) {
    ymm_cur_hint = hint;
}

static int ymm_cache_find_slot(int reg) {
    for (int s = 0; s < ymm_active_slots; s++)
        if (ymm_cache[s].xreg == (int8_t)reg)
            return s;
    return -1;
}

static void ymm_cache_store_slot_src(int s, int src_vreg) {
    VSTR128_U12(src_vreg, CTX, ymm_hi_off(ymm_cache[s].xreg));
    ymm_cache[s].dirty = false;
}

static void ymm_cache_store_slot(int s) {
    ymm_cache_store_slot_src(s, ymm_pool_vreg[s]);
}

void ext_ymm_cache_flush_dirty(void) {
    for (int s = 0; s < ymm_active_slots; s++) {
        if (!(ymm_t2_resident_mask & (1u << s)) && ymm_cache[s].xreg >= 8 && ymm_cache[s].dirty)
            ymm_cache_store_slot(s);
    }
    ymm_dirty_run_cnt = 0;
}

void ext_ymm_cache_flush_and_drop(void) {
    for (int s = 0; s < ymm_active_slots; s++) {
        if (ymm_cache[s].xreg >= 8 && (ymm_cache[s].dirty || (ymm_t2_resident_mask & (1u << s))))
            VSTR128_U12(ymm_pool_vreg[s], CTX, ymm_hi_off(ymm_cache[s].xreg));
        ymm_cache[s].xreg = -1;
        ymm_cache[s].dirty = false;
    }
    ymm_allones128_mask = ymm_allones256_mask = 0;
    ymm_ones16_128_mask = ymm_ones16_256_mask = 0;
    ymm_bcast16_mask = 0;
    ymm_sxt8_128_mask = ymm_sxt8_256_mask = ymm_sxt8_bcast16_mask = 0;
    tr_dead_ymm_hi_mask = 0;
    ymm_dirty_run_cnt = 0;
    ymm_pinned_mask = 0;
    ymm_t2_resident_mask = 0;
}

void ext_ymm_cache_drop_unpinned(void) {
    ext_ymm_cache_flush_dirty();
    for (int s = 0; s < ymm_active_slots; s++) {
        if (!(ymm_pinned_mask & (1u << s))) {
            ymm_cache[s].xreg = -1;
            ymm_cache[s].dirty = false;
        }
    }
}

void ext_ymm_cache_evict_above(int keep_slots) {
    if (tr_t2_mode)
        return;
    ymm_pool_ensure_init();
    for (int s = keep_slots; s < ymm_active_slots; s++) {
        if (ymm_cache[s].xreg >= 8 && ymm_cache[s].dirty)
            ymm_cache_store_slot(s);
        ymm_cache[s].xreg = -1;
        ymm_cache[s].dirty = false;
        ymm_pinned_mask &= (u8)~(1u << s);
    }
}

void ext_ymm_cache_emit_preload(const u8 *regs, int cnt) {
    ymm_pool_ensure_init();
    for (int s = 0; s < cnt && s < ymm_active_slots; s++)
        VLDR128_U12(ymm_pool_vreg[s], CTX, ymm_hi_off(regs[s]));
}

void ext_ymm_cache_pin_loop(const u8 *regs, int cnt, bool armed) {
    ext_ymm_cache_reset();
    for (int s = 0; s < cnt && s < ymm_active_slots; s++) {
        ymm_cache[s].xreg = (int8_t)regs[s];
        ymm_cache[s].dirty = false;
        ymm_cache[s].age = ++ymm_cache_clk;
        ymm_pinned_mask |= (u8)(1u << s);
    }
    ext_ymm_armed = armed;
}

static void ymm_cache_evict_vreg(int vreg) {
    for (int s = 0; s < ymm_active_slots; s++) {
        if (ymm_pool_vreg[s] == (u8)vreg) {
            if (ymm_cache[s].xreg >= 8 && (ymm_cache[s].dirty || (ymm_t2_resident_mask & (1u << s))))
                VSTR128_U12(vreg, CTX, ymm_hi_off(ymm_cache[s].xreg));
            ymm_cache[s].xreg = -1;
            ymm_cache[s].dirty = false;
            ymm_pinned_mask &= (u8)~(1u << s);
            ymm_t2_resident_mask &= (u8)~(1u << s);
            return;
        }
    }
}

static void ymm_cache_drop_xreg(int reg) {
    for (int s = 0; s < ymm_active_slots; s++) {
        if (ymm_cache[s].xreg == (int8_t)reg) {
            if (ymm_t2_resident_mask & (1u << s))
                return;
            ymm_cache[s].xreg = -1;
            ymm_cache[s].dirty = false;
            ymm_pinned_mask &= (u8)~(1u << s);
            return;
        }
    }
}

static void ymm_cache_mark_written_src(int reg, int alt_src) {
    if (reg < 8)
        return;
    int s = ymm_cache_find_slot(reg);
    if (s < 0)
        return;
    if (ymm_t2_resident_mask & (1u << s))
        return;
    bool want_defer = ymm_cache_allow_defer && !tr_single_step &&
                      (!ymm_cur_hint || (((ymm_cur_hint->rewrite_mask >> (reg - 8)) & 1u) != 0));
    if (!want_defer) {
        ymm_cache_store_slot_src(s, alt_src >= 0 ? alt_src : ymm_pool_vreg[s]);
    } else {
        ymm_cache[s].dirty = true;
        ymm_dirty_run_cnt++;
    }
}

static void ymm_cache_mark_written(int reg) {
    ymm_cache_mark_written_src(reg, -1);
}

// Acquire a physical NEON register holding ymm_hi[reg] (0..15).
// For reg < 8 returns v16+reg. For reg >= 8 uses Belady next-use eviction + cold one-shot bypass
// over {v24,v25,v29,v31,v26,v30} in Tier-1 (up to 8 slots in Tier-2).
// Callers MUST invoke ymm_cache_mark_written[_src](reg, ...) after writing to a cached reg >= 8.
static int ymm_cache_get_ex(int reg, bool load_if_miss, bool will_write, bool allow_bypass,
                            int slot_limit, u8 *pin_mask) {
    int home = ymm_resident(reg);
    if (home >= 0) {
        if (will_write)
            ymm_zero_mask &= (u16)~(1u << reg);
        return home;
    }
    if (!tr_opt_ymm_cache || tr_single_step)
        return -1;
    ymm_pool_ensure_init();
    int lim = (tr_t2_mode || slot_limit > ymm_active_slots) ? ymm_active_slots : slot_limit;
    for (int s = 0; s < lim; s++) {
        if (ymm_cache[s].xreg == (int8_t)reg) {
            ymm_cache[s].age = ++ymm_cache_clk;
            if (will_write) {
                ymm_zero_mask &= (u16)~(1u << reg);
                if (tr_t2_mode && !(ymm_t2_resident_mask & (1u << s)))
                    ymm_pinned_mask &= (u8)~(1u << s);
            }
            if (pin_mask)
                *pin_mask |= (u8)(1u << s);
            return ymm_pool_vreg[s];
        }
    }
    u16 reg_nu = ymm_cur_hint ? ymm_cur_hint->next_use[reg - 8] : 0u;
    bool reg_rw = will_write && ymm_cache_allow_defer && ymm_cur_hint &&
                  (((ymm_cur_hint->rewrite_mask >> (reg - 8)) & 1u) != 0);
    if (allow_bypass && ymm_cur_hint && reg_nu == 0xFFFFu && !reg_rw) {
        if (will_write)
            ymm_zero_mask &= (u16)~(1u << reg);
        return -1;
    }
    int pick = -1;
    u16 best_nu = 0;
    for (int s = 0; s < lim; s++) {
        if (ymm_pinned_mask & (1u << s))
            continue;
        if (pin_mask && (*pin_mask & (1u << s)))
            continue;
        if (ymm_cache[s].xreg < 0) {
            pick = s;
            break;
        }
        u16 s_nu = ymm_cur_hint ? ymm_cur_hint->next_use[ymm_cache[s].xreg - 8] : 0u;
        if (pick < 0 ||
            s_nu > best_nu ||
            (s_nu == best_nu && !ymm_cache[s].dirty && ymm_cache[pick].dirty) ||
            (s_nu == best_nu && ymm_cache[s].dirty == ymm_cache[pick].dirty && ymm_cache[s].age < ymm_cache[pick].age)) {
            pick = s;
            best_nu = s_nu;
        }
    }
    if (pick < 0) {
        if (will_write)
            ymm_zero_mask &= (u16)~(1u << reg);
        return -1;
    }
    if (allow_bypass && ymm_cur_hint && ymm_cache[pick].xreg >= 8 &&
        best_nu != 0xFFFFu && reg_nu >= best_nu && !reg_rw) {
        if (will_write)
            ymm_zero_mask &= (u16)~(1u << reg);
        return -1;
    }
    int vreg = ymm_pool_vreg[pick];
    if (ymm_cache[pick].xreg >= 8 && ymm_cache[pick].dirty)
        ymm_cache_store_slot(pick);
    ymm_cache[pick].xreg = (int8_t)reg;
    ymm_cache[pick].dirty = false;
    ymm_cache[pick].age = ++ymm_cache_clk;
    if (pin_mask)
        *pin_mask |= (u8)(1u << pick);
    if (load_if_miss) {
        if (ymm_zero_mask & (1u << reg))
            VEORQ(vreg, vreg, vreg);
        else
            VLDR128_U12(vreg, CTX, ymm_hi_off(reg));
    }
    if (will_write)
        ymm_zero_mask &= (u16)~(1u << reg);
    return vreg;
}

static inline void ymm_zero_hi(int reg) {
    if (__builtin_expect((tr_dead_ymm_hi_mask & (1u << reg)) != 0, 0)) {
        // Subsequent non-faulting instruction(s) inside this PcMap-atomic span overwrite ymm_hi[reg] completely.
        ymm_zero_mask &= (u16)~(1u << reg);
        if (reg >= 8) {
            int ps = ymm_cache_find_slot(reg);
            if (ps >= 0 && !(ymm_pinned_mask & (1u << ps)))
                ymm_cache_drop_xreg(reg);
        }
        return;
    }
    if (reg >= 8) {
        int ps = ymm_cache_find_slot(reg);
        if (ps >= 0 && (ymm_pinned_mask & (1u << ps))) {
            if (ymm_t2_resident_mask & (1u << ps)) {
                if (!(tr_opt_ymm_cache && (ymm_zero_mask & (1u << reg)))) {
                    int vreg = ymm_pool_vreg[ps];
                    VEORQ(vreg, vreg, vreg);
                }
                if (tr_opt_ymm_cache)
                    ymm_zero_mask |= (u16)(1u << reg);
                return;
            }
            // Tier-1 pinned loop slot: keep pinned, zero vreg, and write through 0 to EngineCtx.ymm_hi.
            if (!(tr_opt_ymm_cache && (ymm_zero_mask & (1u << reg)))) {
                int vreg = ymm_pool_vreg[ps];
                VEORQ(vreg, vreg, vreg);
                ymm_cache_store_slot(ps);
            } else if (ymm_cache[ps].dirty) {
                ymm_cache_store_slot(ps);
            }
            if (tr_opt_ymm_cache)
                ymm_zero_mask |= (u16)(1u << reg);
            return;
        }
    }
    if (tr_opt_ymm_cache && (ymm_zero_mask & (1u << reg))) {
        if (reg >= 8)
            ymm_cache_drop_xreg(reg);
        return;
    }
    int home = ymm_resident(reg);
    if (home >= 0) {
        VEORQ(home, home, home);
        if (tr_opt_ymm_cache)
            ymm_zero_mask |= (u16)(1u << reg);
        return;
    }
    ymm_cache_drop_xreg(reg);
    u32 off = ymm_hi_off(reg);
    STRx_U12(XZR, CTX, off);
    STRx_U12(XZR, CTX, off + 8);
    if (tr_opt_ymm_cache)
        ymm_zero_mask |= (u16)(1u << reg);
}

static inline void ymm_load_hi(int vtmp, int reg) {
    int home = ymm_resident(reg);
    if (home >= 0) {
        if (vtmp != home)
            VMOVQ(vtmp, home);
        return;
    }
    if (reg >= 8) {
        int ps = ymm_cache_find_slot(reg);
        if (ps >= 0) {
            int vreg = ymm_pool_vreg[ps];
            if (vtmp != vreg)
                VMOVQ(vtmp, vreg);
            return;
        }
    }
    if (tr_opt_ymm_cache && (ymm_zero_mask & (1u << reg))) {
        VEORQ(vtmp, vtmp, vtmp);
        return;
    }
    VLDR128_U12(vtmp, CTX, ymm_hi_off(reg));
}

static inline void ymm_store_hi(int vtmp, int reg) {
    ymm_zero_mask &= (u16)~(1u << reg);
    int home = ymm_resident(reg);
    if (home >= 0) {
        if (vtmp != home)
            VMOVQ(home, vtmp);
        return;
    }
    if (reg >= 8) {
        int ps = ymm_cache_find_slot(reg);
        if (ps >= 0 && (ymm_pinned_mask & (1u << ps))) {
            int vreg = ymm_pool_vreg[ps];
            if (vtmp != vreg)
                VMOVQ(vreg, vtmp);
            if (!(ymm_t2_resident_mask & (1u << ps)))
                ymm_cache_store_slot_src(ps, vtmp);
            return;
        }
    }
    ymm_cache_drop_xreg(reg);
    VSTR128_U12(vtmp, CTX, ymm_hi_off(reg));
}

static inline void vmov128(int rd, int rn) {
    if (rd != rn)
        VMOVQ(rd, rn);
}

static inline void ins_elem(int rd, int di, int rn, int si, int bytes) {
    int ls = log2sz(bytes);
    u32 imm5 = (u32)(di << (ls + 1)) | (1u << ls);
    u32 imm4 = (u32)si << ls;
    E(0x6E000400u | imm5 << 16 | imm4 << 11 | (u32)rn << 5 | (u32)rd);
}

static inline void umov_d(int rd, int rn, int lane) {
    E(0x4E083C00u | (u32)lane << 20 | (u32)rn << 5 | (u32)rd);
}

static inline void ins_x(int v, int lane, int x) {
    E(0x4E081C00u | (u32)lane << 20 | (u32)x << 5 | (u32)v);
}

static inline void fmov_to_d(int v, int x) {
    RR(0x9E670000u, v, x);
}

// Vector memory load/store (kind: 0=8b, 1=16b, 2=32b, 3=64b, 4=128b).
static void ext_vldst(int kind, bool load, int rt, Addr a) {
    u32 size = kind == 4 ? 0 : (u32)kind;
    u32 opc = kind == 4 ? (load ? 3 : 2) : (load ? 1 : 0);
    int bytes = 1 << kind;
    if (a.reg_form) {
        E(size << 30 | 0x3C200800u | opc << 22 | a.index << 16 | 3u << 13 | (a.shift ? 1u : 0) << 12 | a.base << 5 | rt);
    } else if (a.imm >= 0 && !(a.imm & (bytes - 1)) && (a.imm >> kind) < 4096) {
        E(size << 30 | 0x3D000000u | opc << 22 | (u32)(a.imm >> kind) << 10 | a.base << 5 | rt);
    } else if (a.imm >= -256 && a.imm < 256) {
        E(size << 30 | 0x3C000000u | opc << 22 | ((u32)a.imm & 0x1ff) << 12 | a.base << 5 | rt);
    } else {
        movimm(S4, (u64)a.imm);
        E(size << 30 | 0x3C200800u | opc << 22 | S4 << 16 | 3u << 13 | a.base << 5 | rt);
    }
}

static bool ext_simple_base_disp(const Insn *in) {
    return !in->riprel && !in->no_base && in->no_index && in->seg == 0 && !in->addr32 && !in->addr16 && !tr_compat;
}

static void ext_load256_pair(const Insn *in, int vlo, int vhi) {
    int tmp = (vlo < 16) ? (vhi != 27 ? 27 : 28) : vlo;
    if (ext_simple_base_disp(in)) {
        if (vlo != vhi && in->disp >= -1024 && in->disp <= 1008 && (in->disp & 15) == 0) {
            VLDP128_I7(vlo, vhi, in->base, in->disp);
            return;
        }
        if ((in->disp >= 0 && !(in->disp & 15) && ((in->disp + 16) >> 4) < 4096) ||
            (in->disp >= -256 && in->disp + 16 < 256)) {
            ext_vldst(4, true, tmp, (Addr){.base = in->base, .imm = in->disp});
            ext_vldst(4, true, vhi, (Addr){.base = in->base, .imm = in->disp + 16});
            if (tmp != vlo)
                vmov128(vlo, tmp);
            return;
        }
    }
    if (in->riprel && !tr_compat && !in->seg && !in->addr32 && !in->addr16) {
        u64 target = in->next + (u64)in->disp;
        u64 pg = target & ~0xfffULL;
        u32 off = (u32)(target & 0xfffULL);
        if (off <= 0xfe0u && (off & 15u) == 0) {
            if (tr_ad_page != pg) {
                tr_emit_movimm_gva(AD, pg, false);
                tr_ad_page = pg;
            }
            if (vlo != vhi && off <= 1008u) {
                VLDP128_I7(vlo, vhi, AD, (i32)off);
                return;
            }
            VLDR128_U12(tmp, AD, off);
            VLDR128_U12(vhi, AD, off + 16u);
            if (tmp != vlo)
                vmov128(vlo, tmp);
            return;
        }
    }
    if (!in->riprel && !in->no_base && !in->no_index && in->seg == 0 && !in->addr32 && !in->addr16 && !tr_compat &&
        vlo != vhi && in->disp >= -1024 && in->disp <= 1008 && (in->disp & 15) == 0) {
        add_reg(1, 0, 0, S0, in->base, in->index, in->scale);
        VLDP128_I7(vlo, vhi, S0, (i32)in->disp);
        return;
    }
    int r = addr_reg(in);
    if (vlo != vhi) {
        VLDP128_I7(vlo, vhi, r, 0);
        return;
    }
    ext_vldst(4, true, tmp, (Addr){.base = r, .imm = 0});
    ext_vldst(4, true, vhi, (Addr){.base = r, .imm = 16});
    if (tmp != vlo && vlo != vhi)
        vmov128(vlo, tmp);
}

static void ext_store256_pair(const Insn *in, int vlo, int vhi) {
    if (ext_simple_base_disp(in)) {
        if (in->disp >= -1024 && in->disp <= 1008 && (in->disp & 15) == 0) {
            VSTP128_I7(vlo, vhi, in->base, in->disp);
            return;
        }
        if ((in->disp >= 0 && !(in->disp & 15) && ((in->disp + 16) >> 4) < 4096) ||
            (in->disp >= -256 && in->disp + 16 < 256)) {
            ext_vldst(4, false, vlo, (Addr){.base = in->base, .imm = in->disp});
            ext_vldst(4, false, vhi, (Addr){.base = in->base, .imm = in->disp + 16});
            return;
        }
    }
    if (!in->riprel && !in->no_base && !in->no_index && in->seg == 0 && !in->addr32 && !in->addr16 && !tr_compat &&
        in->disp >= -1024 && in->disp <= 1008 && (in->disp & 15) == 0) {
        add_reg(1, 0, 0, S0, in->base, in->index, in->scale);
        VSTP128_I7(vlo, vhi, S0, (i32)in->disp);
        return;
    }
    int r = addr_reg(in);
    VSTP128_I7(vlo, vhi, r, 0);
}

static int ext_vec_src128(const Insn *in, int opi, int scratch_v) {
    if (in->ext.op_type[opi] == EXT_OP_VEC)
        return in->ext.op_reg[opi];
    Addr a = addr_prepare(in, 16);
    ext_vldst(4, true, scratch_v, a);
    return scratch_v;
}

// SHA-NI and legacy GFNI require a 16-byte aligned m128 source. Check
// alignment before accessing guest memory, after the shared #UD/#NM guards.
static int legacy_aligned_src128(const Insn *in) {
    if (in->ext.op_type[1] == EXT_OP_VEC || tr_alignment_known(in, 4))
        return ext_vec_src128(in, 1, V_MEM);
    int ar = addr_reg(in);
    ubfx(1, S1, ar, 0, 4);
    cbz(0, 1, S1, 2);
    svc(SVC_GP0);
    ext_vldst(4, true, V_MEM, (Addr){.base = ar});
    return V_MEM;
}

static int ext_gpr_src_raw(const Insn *in, int opi, int sz, int scratch_r) {
    if (in->ext.op_type[opi] == EXT_OP_GPR)
        return in->ext.op_reg[opi];
    Addr a = addr_prepare(in, sz);
    ldst(1, sz, scratch_r, a);
    return scratch_r;
}

static int ext_gpr_src(const Insn *in, int opi, int sz, int scratch_r) {
    if (in->ext.op_type[opi] == EXT_OP_GPR) {
        int r = in->ext.op_reg[opi];
        if (sz == 4) {
            mov_reg(0, scratch_r, r);
            return scratch_r;
        }
        return r;
    }
    Addr a = addr_prepare(in, sz);
    ldst(1, sz, scratch_r, a);
    return scratch_r;
}

static bool ext_populate_mem(const ZydisDecodedInstruction *zi, const ZydisDecodedOperand *op, Insn *in) {
    if (op->type != ZYDIS_OPERAND_TYPE_MEMORY)
        return true;
    const ZydisDecodedOperandMem *m = &op->mem;
    if (m->type != ZYDIS_MEMOP_TYPE_MEM && m->type != ZYDIS_MEMOP_TYPE_VSIB)
        return false;
    in->memop = true;
    in->vsib = m->type == ZYDIS_MEMOP_TYPE_VSIB;
    if (m->segment == ZYDIS_REGISTER_FS)
        in->seg = 1;
    else if (m->segment == ZYDIS_REGISTER_GS)
        in->seg = 2;
    else if (m->segment != ZYDIS_REGISTER_DS && m->segment != ZYDIS_REGISTER_SS &&
             m->segment != ZYDIS_REGISTER_ES && m->segment != ZYDIS_REGISTER_CS &&
             m->segment != ZYDIS_REGISTER_NONE)
        return false;

    if (zi->address_width == 16)
        in->addr16 = tr_compat;
    else if (zi->address_width == 32)
        in->addr32 = true;

    if (m->base == ZYDIS_REGISTER_RIP || m->base == ZYDIS_REGISTER_EIP) {
        in->riprel = true;
    } else if (m->base == ZYDIS_REGISTER_NONE) {
        in->no_base = true;
    } else {
        int b = zydis_gpr_idx(m->base, NULL, NULL);
        if (b < 0)
            return false;
        in->base = (u8)b;
    }

    if (m->index == ZYDIS_REGISTER_NONE) {
        in->no_index = true;
    } else if (in->vsib) {
        // Qword-indexed dword gathers have an XMM destination for both
        // vector lengths. Preserve the VSIB index width to distinguish them.
        int ix = zydis_vec_idx(m->index, &in->srcsz);
        if (ix < 0)
            return false;
        in->no_index = false;
        in->index = (u8)ix;
        in->scale = m->scale == 8 ? 3 : m->scale == 4 ? 2 : m->scale == 2 ? 1 : 0;
    } else {
        int ix = zydis_gpr_idx(m->index, NULL, NULL);
        if (ix < 0)
            return false;
        in->no_index = false;
        in->index = (u8)ix;
        in->scale = m->scale == 8 ? 3 : m->scale == 4 ? 2 : m->scale == 2 ? 1 : 0;
    }

    in->disp = m->disp.has_displacement ? m->disp.value : 0;
    return true;
}
static bool is_fma_mnemonic(ZydisMnemonic m, int *order, int *kind, bool *is_scalar, bool *is_double) {
    int ord = 0, k = 0;
    bool sc = false, dbl = false;
    switch (m) {
        #define FMA_CASE(ORD, KIND, SUF, SC, DBL) \
            case ZYDIS_MNEMONIC_V##KIND##ORD##SUF: ord = ORD; k = KIND_ID_##KIND; sc = SC; dbl = DBL; break
        enum { KIND_ID_FMADD = 0, KIND_ID_FMSUB = 1, KIND_ID_FNMADD = 2, KIND_ID_FNMSUB = 3,
               KIND_ID_FMADDSUB = 4, KIND_ID_FMSUBADD = 5 };
        FMA_CASE(132, FMADD, PS, false, false); FMA_CASE(213, FMADD, PS, false, false); FMA_CASE(231, FMADD, PS, false, false);
        FMA_CASE(132, FMADD, PD, false, true);  FMA_CASE(213, FMADD, PD, false, true);  FMA_CASE(231, FMADD, PD, false, true);
        FMA_CASE(132, FMADD, SS, true,  false); FMA_CASE(213, FMADD, SS, true,  false); FMA_CASE(231, FMADD, SS, true,  false);
        FMA_CASE(132, FMADD, SD, true,  true);  FMA_CASE(213, FMADD, SD, true,  true);  FMA_CASE(231, FMADD, SD, true,  true);

        FMA_CASE(132, FMSUB, PS, false, false); FMA_CASE(213, FMSUB, PS, false, false); FMA_CASE(231, FMSUB, PS, false, false);
        FMA_CASE(132, FMSUB, PD, false, true);  FMA_CASE(213, FMSUB, PD, false, true);  FMA_CASE(231, FMSUB, PD, false, true);
        FMA_CASE(132, FMSUB, SS, true,  false); FMA_CASE(213, FMSUB, SS, true,  false); FMA_CASE(231, FMSUB, SS, true,  false);
        FMA_CASE(132, FMSUB, SD, true,  true);  FMA_CASE(213, FMSUB, SD, true,  true);  FMA_CASE(231, FMSUB, SD, true,  true);

        FMA_CASE(132, FNMADD, PS, false, false); FMA_CASE(213, FNMADD, PS, false, false); FMA_CASE(231, FNMADD, PS, false, false);
        FMA_CASE(132, FNMADD, PD, false, true);  FMA_CASE(213, FNMADD, PD, false, true);  FMA_CASE(231, FNMADD, PD, false, true);
        FMA_CASE(132, FNMADD, SS, true,  false); FMA_CASE(213, FNMADD, SS, true,  false); FMA_CASE(231, FNMADD, SS, true,  false);
        FMA_CASE(132, FNMADD, SD, true,  true);  FMA_CASE(213, FNMADD, SD, true,  true);  FMA_CASE(231, FNMADD, SD, true,  true);

        FMA_CASE(132, FNMSUB, PS, false, false); FMA_CASE(213, FNMSUB, PS, false, false); FMA_CASE(231, FNMSUB, PS, false, false);
        FMA_CASE(132, FNMSUB, PD, false, true);  FMA_CASE(213, FNMSUB, PD, false, true);  FMA_CASE(231, FNMSUB, PD, false, true);
        FMA_CASE(132, FNMSUB, SS, true,  false); FMA_CASE(213, FNMSUB, SS, true,  false); FMA_CASE(231, FNMSUB, SS, true,  false);
        FMA_CASE(132, FNMSUB, SD, true,  true);  FMA_CASE(213, FNMSUB, SD, true,  true);  FMA_CASE(231, FNMSUB, SD, true,  true);

        // Even lane subtracts the addend, odd lane adds it. No scalar form.
        FMA_CASE(132, FMADDSUB, PS, false, false); FMA_CASE(213, FMADDSUB, PS, false, false); FMA_CASE(231, FMADDSUB, PS, false, false);
        FMA_CASE(132, FMADDSUB, PD, false, true);  FMA_CASE(213, FMADDSUB, PD, false, true);  FMA_CASE(231, FMADDSUB, PD, false, true);
        FMA_CASE(132, FMSUBADD, PS, false, false); FMA_CASE(213, FMSUBADD, PS, false, false); FMA_CASE(231, FMSUBADD, PS, false, false);
        FMA_CASE(132, FMSUBADD, PD, false, true);  FMA_CASE(213, FMSUBADD, PD, false, true);  FMA_CASE(231, FMSUBADD, PD, false, true);
        #undef FMA_CASE
        default:
            return false;
    }
    if (order) *order = ord;
    if (kind) *kind = k;
    if (is_scalar) *is_scalar = sc;
    if (is_double) *is_double = dbl;
    return true;
}

static int vnni_kind(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_VPDPBUSD:  return 1;
        case ZYDIS_MNEMONIC_VPDPBUSDS: return 2;
        case ZYDIS_MNEMONIC_VPDPWSSD:  return 3;
        case ZYDIS_MNEMONIC_VPDPWSSDS: return 4;
        default: return 0;
    }
}

static bool is_lanewise_vex(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_VADDPS: case ZYDIS_MNEMONIC_VADDPD:
        case ZYDIS_MNEMONIC_VSUBPS: case ZYDIS_MNEMONIC_VSUBPD:
        case ZYDIS_MNEMONIC_VMULPS: case ZYDIS_MNEMONIC_VMULPD:
        case ZYDIS_MNEMONIC_VDIVPS: case ZYDIS_MNEMONIC_VDIVPD:
        case ZYDIS_MNEMONIC_VMINPS: case ZYDIS_MNEMONIC_VMINPD:
        case ZYDIS_MNEMONIC_VMAXPS: case ZYDIS_MNEMONIC_VMAXPD:
        case ZYDIS_MNEMONIC_VSQRTPS: case ZYDIS_MNEMONIC_VSQRTPD:
        case ZYDIS_MNEMONIC_VRSQRTPS: case ZYDIS_MNEMONIC_VRCPPS:
        case ZYDIS_MNEMONIC_VANDPS: case ZYDIS_MNEMONIC_VANDPD: case ZYDIS_MNEMONIC_VPAND:
        case ZYDIS_MNEMONIC_VORPS:  case ZYDIS_MNEMONIC_VORPD:  case ZYDIS_MNEMONIC_VPOR:
        case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR:
        case ZYDIS_MNEMONIC_VANDNPS: case ZYDIS_MNEMONIC_VANDNPD: case ZYDIS_MNEMONIC_VPANDN:
        case ZYDIS_MNEMONIC_VPADDB: case ZYDIS_MNEMONIC_VPADDW: case ZYDIS_MNEMONIC_VPADDD: case ZYDIS_MNEMONIC_VPADDQ:
        case ZYDIS_MNEMONIC_VPSUBB: case ZYDIS_MNEMONIC_VPSUBW: case ZYDIS_MNEMONIC_VPSUBD: case ZYDIS_MNEMONIC_VPSUBQ:
        case ZYDIS_MNEMONIC_VPADDSB: case ZYDIS_MNEMONIC_VPADDSW:
        case ZYDIS_MNEMONIC_VPADDUSB: case ZYDIS_MNEMONIC_VPADDUSW:
        case ZYDIS_MNEMONIC_VPSUBSB: case ZYDIS_MNEMONIC_VPSUBSW:
        case ZYDIS_MNEMONIC_VPSUBUSB: case ZYDIS_MNEMONIC_VPSUBUSW:
        case ZYDIS_MNEMONIC_VPMULLW: case ZYDIS_MNEMONIC_VPMULLD:
        case ZYDIS_MNEMONIC_VPMULHW: case ZYDIS_MNEMONIC_VPMULHUW: case ZYDIS_MNEMONIC_VPMULHRSW:
        case ZYDIS_MNEMONIC_VPMULUDQ: case ZYDIS_MNEMONIC_VPMULDQ:
        case ZYDIS_MNEMONIC_VPMADDWD: case ZYDIS_MNEMONIC_VPMADDUBSW:
        case ZYDIS_MNEMONIC_VPAVGB: case ZYDIS_MNEMONIC_VPAVGW:
        case ZYDIS_MNEMONIC_VPMINSB: case ZYDIS_MNEMONIC_VPMINSW: case ZYDIS_MNEMONIC_VPMINSD:
        case ZYDIS_MNEMONIC_VPMAXSB: case ZYDIS_MNEMONIC_VPMAXSW: case ZYDIS_MNEMONIC_VPMAXSD:
        case ZYDIS_MNEMONIC_VPMINUB: case ZYDIS_MNEMONIC_VPMINUW: case ZYDIS_MNEMONIC_VPMINUD:
        case ZYDIS_MNEMONIC_VPMAXUB: case ZYDIS_MNEMONIC_VPMAXUW: case ZYDIS_MNEMONIC_VPMAXUD:
        case ZYDIS_MNEMONIC_VPABSB: case ZYDIS_MNEMONIC_VPABSW: case ZYDIS_MNEMONIC_VPABSD:
        case ZYDIS_MNEMONIC_VPSIGNB: case ZYDIS_MNEMONIC_VPSIGNW: case ZYDIS_MNEMONIC_VPSIGND:
        case ZYDIS_MNEMONIC_VPCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQW: case ZYDIS_MNEMONIC_VPCMPEQD: case ZYDIS_MNEMONIC_VPCMPEQQ:
        case ZYDIS_MNEMONIC_VPCMPGTB: case ZYDIS_MNEMONIC_VPCMPGTW: case ZYDIS_MNEMONIC_VPCMPGTD: case ZYDIS_MNEMONIC_VPCMPGTQ:
        case ZYDIS_MNEMONIC_VPSHUFB: case ZYDIS_MNEMONIC_VPSHUFD: case ZYDIS_MNEMONIC_VPSHUFHW: case ZYDIS_MNEMONIC_VPSHUFLW:
        case ZYDIS_MNEMONIC_VSHUFPS: case ZYDIS_MNEMONIC_VSHUFPD:
        case ZYDIS_MNEMONIC_VPUNPCKLBW: case ZYDIS_MNEMONIC_VPUNPCKLWD: case ZYDIS_MNEMONIC_VPUNPCKLDQ: case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
        case ZYDIS_MNEMONIC_VPUNPCKHBW: case ZYDIS_MNEMONIC_VPUNPCKHWD: case ZYDIS_MNEMONIC_VPUNPCKHDQ: case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
        case ZYDIS_MNEMONIC_VUNPCKLPS: case ZYDIS_MNEMONIC_VUNPCKLPD:
        case ZYDIS_MNEMONIC_VUNPCKHPS: case ZYDIS_MNEMONIC_VUNPCKHPD:
        case ZYDIS_MNEMONIC_VPACKSSWB: case ZYDIS_MNEMONIC_VPACKSSDW:
        case ZYDIS_MNEMONIC_VPACKUSWB: case ZYDIS_MNEMONIC_VPACKUSDW:
        case ZYDIS_MNEMONIC_VPSADBW:
        case ZYDIS_MNEMONIC_VPERMILPS: case ZYDIS_MNEMONIC_VPERMILPD:
        case ZYDIS_MNEMONIC_VPALIGNR:
        case ZYDIS_MNEMONIC_VPSLLDQ: case ZYDIS_MNEMONIC_VPSRLDQ:
        case ZYDIS_MNEMONIC_VPSLLW: case ZYDIS_MNEMONIC_VPSLLD: case ZYDIS_MNEMONIC_VPSLLQ:
        case ZYDIS_MNEMONIC_VPSRLW: case ZYDIS_MNEMONIC_VPSRLD: case ZYDIS_MNEMONIC_VPSRLQ:
        case ZYDIS_MNEMONIC_VPSRAW: case ZYDIS_MNEMONIC_VPSRAD:
        case ZYDIS_MNEMONIC_VPSLLVD: case ZYDIS_MNEMONIC_VPSLLVQ:
        case ZYDIS_MNEMONIC_VPSRLVD: case ZYDIS_MNEMONIC_VPSRLVQ:
        case ZYDIS_MNEMONIC_VPSRAVD:
        case ZYDIS_MNEMONIC_VPBLENDW: case ZYDIS_MNEMONIC_VBLENDPS: case ZYDIS_MNEMONIC_VBLENDPD:
        case ZYDIS_MNEMONIC_VPBLENDVB: case ZYDIS_MNEMONIC_VBLENDVPS: case ZYDIS_MNEMONIC_VBLENDVPD:
        case ZYDIS_MNEMONIC_VHADDPS: case ZYDIS_MNEMONIC_VHADDPD:
        case ZYDIS_MNEMONIC_VHSUBPS: case ZYDIS_MNEMONIC_VHSUBPD:
        case ZYDIS_MNEMONIC_VPHADDW: case ZYDIS_MNEMONIC_VPHADDD: case ZYDIS_MNEMONIC_VPHADDSW:
        case ZYDIS_MNEMONIC_VPHSUBW: case ZYDIS_MNEMONIC_VPHSUBD: case ZYDIS_MNEMONIC_VPHSUBSW:
        case ZYDIS_MNEMONIC_VADDSUBPS: case ZYDIS_MNEMONIC_VADDSUBPD:
        case ZYDIS_MNEMONIC_VDPPS: case ZYDIS_MNEMONIC_VDPPD:
        case ZYDIS_MNEMONIC_VROUNDPS: case ZYDIS_MNEMONIC_VROUNDPD:
        case ZYDIS_MNEMONIC_VCMPPS: case ZYDIS_MNEMONIC_VCMPPD:
        case ZYDIS_MNEMONIC_VMOVSHDUP: case ZYDIS_MNEMONIC_VMOVSLDUP: case ZYDIS_MNEMONIC_VMOVDDUP:
        case ZYDIS_MNEMONIC_VAESENC: case ZYDIS_MNEMONIC_VAESENCLAST:
        case ZYDIS_MNEMONIC_VAESDEC: case ZYDIS_MNEMONIC_VAESDECLAST:
        case ZYDIS_MNEMONIC_VAESIMC: case ZYDIS_MNEMONIC_VAESKEYGENASSIST:
        case ZYDIS_MNEMONIC_VPCLMULQDQ:
        case ZYDIS_MNEMONIC_VGF2P8MULB:
        case ZYDIS_MNEMONIC_VGF2P8AFFINEQB:
        case ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB:
            return true;
        default:
            return false;
    }
}

static bool ext_is_supported(const ZydisDecodedInstruction *zi, const ZydisDecodedOperand *ops, Insn *in) {
    if (zi->attributes & ZYDIS_ATTRIB_HAS_LOCK)
        return false;
    for (u8 i = 0; i < zi->operand_count_visible; i++) {
        if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            ops[i].reg.value >= ZYDIS_REGISTER_ZMM0 && ops[i].reg.value <= ZYDIS_REGISTER_ZMM31)
            return false;
    }
    if (is_fma_mnemonic(zi->mnemonic, NULL, NULL, NULL, NULL))
        return true;
    if (vnni_kind(zi->mnemonic))
        return true;
    if ((zi->mnemonic == ZYDIS_MNEMONIC_VAESIMC || zi->mnemonic == ZYDIS_MNEMONIC_VAESKEYGENASSIST) &&
        (zi->attributes & ZYDIS_ATTRIB_HAS_VEX) &&
        (zi->raw.vex.L != 0 || zi->raw.vex.vvvv != 15)) {
        return false; // Intel SDM: 128-bit only and VEX.vvvv must be 1111b -> #UD
    }
    if (is_lanewise_vex(zi->mnemonic))
        return true;
    switch (zi->mnemonic) {
        // Stage 3: XGETBV (XSETBV runs on TCG fallback once at boot so QEMU env->xcr0 stays in sync)
        case ZYDIS_MNEMONIC_XGETBV:
            return true;

        // Stage 4a: BMI1
        case ZYDIS_MNEMONIC_ANDN:
        case ZYDIS_MNEMONIC_BEXTR:
        case ZYDIS_MNEMONIC_BLSI:
        case ZYDIS_MNEMONIC_BLSMSK:
        case ZYDIS_MNEMONIC_BLSR:
            in->writes = F_ARITH;
            return true;

        // Stage 4b: BMI2
        case ZYDIS_MNEMONIC_BZHI:
            in->writes = F_ARITH;
            return true;
        case ZYDIS_MNEMONIC_MULX:
        case ZYDIS_MNEMONIC_RORX:
        case ZYDIS_MNEMONIC_SARX:
        case ZYDIS_MNEMONIC_SHLX:
        case ZYDIS_MNEMONIC_SHRX:
        case ZYDIS_MNEMONIC_PDEP:
        case ZYDIS_MNEMONIC_PEXT:
            return true;

        // Stage 4c: ADX
        case ZYDIS_MNEMONIC_ADCX:
            in->reads = F_C;
            in->writes = F_C;
            return true;
        case ZYDIS_MNEMONIC_ADOX:
            in->reads = F_V;
            in->writes = F_V;
            return true;

        // Stage 4d: SHA-NI
        case ZYDIS_MNEMONIC_SHA1NEXTE:
        case ZYDIS_MNEMONIC_SHA1MSG1:
        case ZYDIS_MNEMONIC_SHA1MSG2:
        case ZYDIS_MNEMONIC_SHA1RNDS4:
        case ZYDIS_MNEMONIC_SHA256MSG1:
        case ZYDIS_MNEMONIC_SHA256MSG2:
        case ZYDIS_MNEMONIC_SHA256RNDS2:
            return true;

        // Legacy 128-bit GFNI (VEX forms go through is_lanewise_vex above)
        case ZYDIS_MNEMONIC_GF2P8MULB:
        case ZYDIS_MNEMONIC_GF2P8AFFINEQB:
        case ZYDIS_MNEMONIC_GF2P8AFFINEINVQB:
            return true;

        // Stage 5: Special / cross-lane / scalar VEX AVX & AVX2
        case ZYDIS_MNEMONIC_VZEROUPPER:
        case ZYDIS_MNEMONIC_VZEROALL:
        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVUPD:
        case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_VMOVNTDQ: case ZYDIS_MNEMONIC_VMOVNTDQA:
        case ZYDIS_MNEMONIC_VMOVNTPS: case ZYDIS_MNEMONIC_VMOVNTPD:
        case ZYDIS_MNEMONIC_VLDDQU:
        case ZYDIS_MNEMONIC_VMOVSS:  case ZYDIS_MNEMONIC_VMOVSD:
        case ZYDIS_MNEMONIC_VMOVD:   case ZYDIS_MNEMONIC_VMOVQ:
        case ZYDIS_MNEMONIC_VMOVLPS: case ZYDIS_MNEMONIC_VMOVLPD:
        case ZYDIS_MNEMONIC_VMOVHPS: case ZYDIS_MNEMONIC_VMOVHPD:
        case ZYDIS_MNEMONIC_VMOVLHPS: case ZYDIS_MNEMONIC_VMOVHLPS:
        case ZYDIS_MNEMONIC_VADDSS:  case ZYDIS_MNEMONIC_VADDSD:
        case ZYDIS_MNEMONIC_VSUBSS:  case ZYDIS_MNEMONIC_VSUBSD:
        case ZYDIS_MNEMONIC_VMULSS:  case ZYDIS_MNEMONIC_VMULSD:
        case ZYDIS_MNEMONIC_VDIVSS:  case ZYDIS_MNEMONIC_VDIVSD:
        case ZYDIS_MNEMONIC_VMINSS:  case ZYDIS_MNEMONIC_VMINSD:
        case ZYDIS_MNEMONIC_VMAXSS:  case ZYDIS_MNEMONIC_VMAXSD:
        case ZYDIS_MNEMONIC_VSQRTSS: case ZYDIS_MNEMONIC_VSQRTSD:
        case ZYDIS_MNEMONIC_VRSQRTSS: case ZYDIS_MNEMONIC_VRCPSS:
        case ZYDIS_MNEMONIC_VBROADCASTSS: case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VBROADCASTF128: case ZYDIS_MNEMONIC_VBROADCASTI128:
        case ZYDIS_MNEMONIC_VPBROADCASTB: case ZYDIS_MNEMONIC_VPBROADCASTW:
        case ZYDIS_MNEMONIC_VPBROADCASTD: case ZYDIS_MNEMONIC_VPBROADCASTQ:
        case ZYDIS_MNEMONIC_VINSERTF128:  case ZYDIS_MNEMONIC_VINSERTI128:
        case ZYDIS_MNEMONIC_VEXTRACTF128: case ZYDIS_MNEMONIC_VEXTRACTI128:
        case ZYDIS_MNEMONIC_VPERM2F128:   case ZYDIS_MNEMONIC_VPERM2I128:
        case ZYDIS_MNEMONIC_VPERMQ:       case ZYDIS_MNEMONIC_VPERMPD:
        case ZYDIS_MNEMONIC_VPERMD:       case ZYDIS_MNEMONIC_VPERMPS:
        case ZYDIS_MNEMONIC_VPBLENDD:
        case ZYDIS_MNEMONIC_VPEXTRB: case ZYDIS_MNEMONIC_VPEXTRW: case ZYDIS_MNEMONIC_VPEXTRD: case ZYDIS_MNEMONIC_VPEXTRQ:
        case ZYDIS_MNEMONIC_VPINSRB: case ZYDIS_MNEMONIC_VPINSRW: case ZYDIS_MNEMONIC_VPINSRD: case ZYDIS_MNEMONIC_VPINSRQ:
        case ZYDIS_MNEMONIC_VINSERTPS:
        case ZYDIS_MNEMONIC_VEXTRACTPS:
        case ZYDIS_MNEMONIC_VROUNDSS: case ZYDIS_MNEMONIC_VROUNDSD:
        case ZYDIS_MNEMONIC_VCMPSS: case ZYDIS_MNEMONIC_VCMPSD:
        case ZYDIS_MNEMONIC_VLDMXCSR: case ZYDIS_MNEMONIC_VSTMXCSR:
        case ZYDIS_MNEMONIC_VPMASKMOVD: case ZYDIS_MNEMONIC_VPMASKMOVQ:
        case ZYDIS_MNEMONIC_VMASKMOVPS: case ZYDIS_MNEMONIC_VMASKMOVPD:
        case ZYDIS_MNEMONIC_VGATHERDPS: case ZYDIS_MNEMONIC_VGATHERDPD:
        case ZYDIS_MNEMONIC_VGATHERQPS: case ZYDIS_MNEMONIC_VGATHERQPD:
        case ZYDIS_MNEMONIC_VPGATHERDD: case ZYDIS_MNEMONIC_VPGATHERDQ:
        case ZYDIS_MNEMONIC_VPGATHERQD: case ZYDIS_MNEMONIC_VPGATHERQQ:
        case ZYDIS_MNEMONIC_PHMINPOSUW:
        case ZYDIS_MNEMONIC_VPHMINPOSUW:
        case ZYDIS_MNEMONIC_VMPSADBW:
        case ZYDIS_MNEMONIC_MPSADBW:
        case ZYDIS_MNEMONIC_VMASKMOVDQU:
        case ZYDIS_MNEMONIC_MASKMOVDQU:
            if (zi->mnemonic == ZYDIS_MNEMONIC_MASKMOVDQU || zi->mnemonic == ZYDIS_MNEMONIC_VMASKMOVDQU) {
                if (zi->address_width == 32)
                    in->addr32 = true;
                if (zi->attributes & ZYDIS_ATTRIB_HAS_SEGMENT_FS)
                    in->seg = 1;
                else if (zi->attributes & ZYDIS_ATTRIB_HAS_SEGMENT_GS)
                    in->seg = 2;
            }
            return true;
        case ZYDIS_MNEMONIC_VPMOVMSKB: case ZYDIS_MNEMONIC_VMOVMSKPS: case ZYDIS_MNEMONIC_VMOVMSKPD:
        case ZYDIS_MNEMONIC_VPMOVSXBW: case ZYDIS_MNEMONIC_VPMOVSXBD: case ZYDIS_MNEMONIC_VPMOVSXBQ:
        case ZYDIS_MNEMONIC_VPMOVSXWD: case ZYDIS_MNEMONIC_VPMOVSXWQ: case ZYDIS_MNEMONIC_VPMOVSXDQ:
        case ZYDIS_MNEMONIC_VPMOVZXBW: case ZYDIS_MNEMONIC_VPMOVZXBD: case ZYDIS_MNEMONIC_VPMOVZXBQ:
        case ZYDIS_MNEMONIC_VPMOVZXWD: case ZYDIS_MNEMONIC_VPMOVZXWQ: case ZYDIS_MNEMONIC_VPMOVZXDQ:
        case ZYDIS_MNEMONIC_VCVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SD:
        case ZYDIS_MNEMONIC_VCVTSS2SI: case ZYDIS_MNEMONIC_VCVTTSS2SI:
        case ZYDIS_MNEMONIC_VCVTSD2SI: case ZYDIS_MNEMONIC_VCVTTSD2SI:
        case ZYDIS_MNEMONIC_VCVTSS2SD: case ZYDIS_MNEMONIC_VCVTSD2SS:
        case ZYDIS_MNEMONIC_VCVTPH2PS: case ZYDIS_MNEMONIC_VCVTPS2PH:
        case ZYDIS_MNEMONIC_VCVTPS2PD: case ZYDIS_MNEMONIC_VCVTPD2PS:
        case ZYDIS_MNEMONIC_VCVTDQ2PD: case ZYDIS_MNEMONIC_VCVTPD2DQ: case ZYDIS_MNEMONIC_VCVTTPD2DQ:
        case ZYDIS_MNEMONIC_VCVTDQ2PS: case ZYDIS_MNEMONIC_VCVTPS2DQ: case ZYDIS_MNEMONIC_VCVTTPS2DQ:
            return true;

        case ZYDIS_MNEMONIC_VPTEST:
        case ZYDIS_MNEMONIC_VTESTPS:
        case ZYDIS_MNEMONIC_VTESTPD:
        case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VUCOMISD:
        case ZYDIS_MNEMONIC_VCOMISS:  case ZYDIS_MNEMONIC_VCOMISD:
        case ZYDIS_MNEMONIC_VPCMPISTRI:
        case ZYDIS_MNEMONIC_PCMPISTRM:
        case ZYDIS_MNEMONIC_VPCMPISTRM:
        case ZYDIS_MNEMONIC_PCMPESTRI:
        case ZYDIS_MNEMONIC_VPCMPESTRI:
        case ZYDIS_MNEMONIC_PCMPESTRM:
        case ZYDIS_MNEMONIC_VPCMPESTRM:
            in->writes = F_ARITH;
            if (zi->mnemonic == ZYDIS_MNEMONIC_PCMPESTRI || zi->mnemonic == ZYDIS_MNEMONIC_VPCMPESTRI ||
                zi->mnemonic == ZYDIS_MNEMONIC_PCMPESTRM || zi->mnemonic == ZYDIS_MNEMONIC_VPCMPESTRM) {
                bool w64 = (zi->attributes & ZYDIS_ATTRIB_HAS_VEX) ? (zi->raw.vex.W != 0) : (zi->raw.rex.W != 0);
                in->sz = w64 ? 8 : 4;
            }
            return true;

        default:
            return false;
    }
}

// -1: the instruction starts in the last 14 bytes of a page and this fetch did
// not accept it. The next page may be absent, or mapped but not yet the final
// bytes (a 15-byte read then does not end on the boundary). A cached one-byte
// #UD watches only this page, so the store that fills the rest never kills it.
static int ext_reject(u64 rip) {
    if ((rip & 0xfff) > 4096 - 15)
        return -1;
    return 0;
}

static bool ext_fill_from_zydis(const ZydisDecodedInstruction *zi, const ZydisDecodedOperand *ops, Insn *in) {
    in->ext.mnem = (u16)zi->mnemonic;
    u8 cnt = zi->operand_count_visible <= 4 ? zi->operand_count_visible : 4;
    in->ext.op_cnt = cnt;
    for (u8 i = 0; i < 4; i++) {
        in->ext.op_type[i] = EXT_OP_NONE;
        in->ext.op_reg[i] = 0;
        in->ext.op_bytes[i] = 0;
    }
    for (u8 i = 0; i < cnt; i++) {
        if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            u8 vb = 0;
            int vr = zydis_vec_idx(ops[i].reg.value, &vb);
            if (vr >= 0) {
                in->ext.op_type[i] = EXT_OP_VEC;
                in->ext.op_reg[i] = (u8)vr;
                in->ext.op_bytes[i] = vb;
            } else {
                u8 gs = 0;
                int gr = zydis_gpr_idx(ops[i].reg.value, &gs, NULL);
                if (gr < 0)
                    return false;
                in->ext.op_type[i] = EXT_OP_GPR;
                in->ext.op_reg[i] = (u8)gr;
                in->ext.op_bytes[i] = gs;
            }
        } else if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            in->ext.op_type[i] = EXT_OP_MEM;
            in->ext.op_bytes[i] = (u8)(ops[i].size >> 3);
        } else if (ops[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            in->ext.op_type[i] = EXT_OP_IMM;
            in->ext.op_bytes[i] = (u8)(ops[i].size >> 3);
            in->imm = (i64)ops[i].imm.value.u;
        } else {
            return false;
        }
    }
    return true;
}

static bool fast_vex_modrm(const u8 **pp, const u8 *end, int R, int X, int B, Insn *in, u8 *out_mod, u8 *out_reg, u8 *out_rm) {
    if (*pp >= end)
        return false;
    u8 m = *(*pp)++;
    u8 mod = m >> 6, rm = m & 7;
    *out_mod = mod;
    *out_reg = (u8)(((m >> 3) & 7) | (R << 3));
    if (mod == 3) {
        *out_rm = (u8)(rm | (B << 3));
        return true;
    }
    in->memop = true;
    in->no_index = true;
    if (rm == 4) {
        if (*pp >= end)
            return false;
        u8 s = *(*pp)++;
        u8 idx = (u8)(((s >> 3) & 7) | (X << 3));
        u8 bs = s & 7;
        if (idx != 4) {
            in->no_index = false;
            in->index = idx;
            in->scale = s >> 6;
        }
        if (bs == 5 && mod == 0) {
            if (*pp + 4 > end)
                return false;
            in->no_base = true;
            i32 d;
            memcpy(&d, *pp, 4);
            in->disp = d;
            *pp += 4;
        } else {
            in->base = (u8)(bs | (B << 3));
        }
    } else if (rm == 5 && mod == 0) {
        if (*pp + 4 > end)
            return false;
        in->riprel = true;
        i32 d;
        memcpy(&d, *pp, 4);
        in->disp = d;
        *pp += 4;
    } else {
        in->base = (u8)(rm | (B << 3));
    }
    if (mod == 1) {
        if (*pp >= end)
            return false;
        in->disp = *(const int8_t *)(*pp)++;
    } else if (mod == 2) {
        if (*pp + 4 > end)
            return false;
        i32 d;
        memcpy(&d, *pp, 4);
        in->disp = d;
        *pp += 4;
    }
    return true;
}

static inline void ext_set_op(ExtDecoded *e, int idx, u8 type, u8 reg, u8 bytes) {
    e->op_type[idx] = type;
    e->op_reg[idx] = reg;
    e->op_bytes[idx] = bytes;
}

// Box64-style direct byte decoder for hot 64-bit VEX (0xC5/0xC4) AVX/AVX2/FMA/BMI1/BMI2 instructions.
// Bypasses ZydisDecoderDecodeFull (~500 ns -> ~15 ns). Falls back to Zydis on any uncommon/invalid/edge encoding.
static bool fast_decode_vex(u64 rip, Insn *in, const u8 *b, int avail) {
    if (tr_compat || avail < 3 || (b[0] != 0xC5 && b[0] != 0xC4))
        return false;
    const u8 *end = b + (avail > 15 ? 15 : avail);
    const u8 *p;
    int R, X, B, W, L, pp, mm, vvvv;
    u8 opc;
    if (b[0] == 0xC5) {
        u8 b1 = b[1];
        R = !(b1 >> 7);
        X = 0; B = 0; W = 0;
        mm = 1;
        vvvv = (~(b1 >> 3)) & 15;
        L = (b1 >> 2) & 1;
        pp = b1 & 3;
        opc = b[2];
        p = b + 3;
    } else {
        if (avail < 4)
            return false;
        u8 b1 = b[1], b2 = b[2];
        R = !(b1 >> 7);
        X = !((b1 >> 6) & 1);
        B = !((b1 >> 5) & 1);
        mm = b1 & 0x1f;
        if (mm < 1 || mm > 3)
            return false;
        W = (b2 >> 7) & 1;
        vvvv = (~(b2 >> 3)) & 15;
        L = (b2 >> 2) & 1;
        pp = b2 & 3;
        opc = b[3];
        p = b + 4;
    }

    u8 vb = L ? 32 : 16;
    Insn tmp = *in;
    tmp.op = OP_EXT;
    tmp.sub = 0;
    tmp.reads = 0;
    tmp.writes = 0;
    tmp.memop = false;
    tmp.riprel = false;
    tmp.no_base = false;
    tmp.no_index = true;
    tmp.vsib = false;
    tmp.seg = 0;
    tmp.addr32 = false;
    tmp.addr16 = false;
    tmp.disp = 0;
    tmp.imm = 0;
    memset(&tmp.ext, 0, sizeof tmp.ext);

    // Special no-ModRM VEX opcodes: VZEROUPPER / VZEROALL
    if (mm == 1 && opc == 0x77) {
        if (pp != 0 || vvvv != 0)
            return false;
        tmp.ext.mnem = (u16)(L ? ZYDIS_MNEMONIC_VZEROALL : ZYDIS_MNEMONIC_VZEROUPPER);
        tmp.ext.op_cnt = 0;
        tmp.next = rip + (u64)(p - b);
        *in = tmp;
        return true;
    }

    u8 mod = 0, reg = 0, rm = 0;
    if (!fast_vex_modrm(&p, end, R, X, B, &tmp, &mod, &reg, &rm))
        return false;
    u8 rm_type = mod == 3 ? EXT_OP_VEC : EXT_OP_MEM;
    u8 rm_reg = mod == 3 ? rm : 0;

    u16 mn = 0;
    bool need_imm = false;
    int form = 0;
    // form: 1=3vec(reg,vvvv,rm), 2=2vec(reg,rm,vvvv==0), 3=2vec_store(rm,reg,vvvv==0),
    //       4=3vec_imm(reg,rm,imm,vvvv==0), 5=4vec_imm(reg,vvvv,rm,imm),
    //       6=custom (already filled tmp.ext)

    if (mm == 1) {
        switch (opc) {
            case 0x10: case 0x11:
                if (pp <= 1) {
                    if (vvvv != 0) return false;
                    mn = pp ? ZYDIS_MNEMONIC_VMOVUPD : ZYDIS_MNEMONIC_VMOVUPS;
                    form = opc == 0x10 ? 2 : 3;
                } else {
                    if (L != 0) return false;
                    mn = pp == 2 ? ZYDIS_MNEMONIC_VMOVSS : ZYDIS_MNEMONIC_VMOVSD;
                    u8 mb = pp == 2 ? 4 : 8;
                    if (mod == 3) {
                        tmp.ext.op_cnt = 3;
                        if (opc == 0x10) {
                            ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                            ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 16);
                            ext_set_op(&tmp.ext, 2, EXT_OP_VEC, rm, 16);
                        } else {
                            ext_set_op(&tmp.ext, 0, EXT_OP_VEC, rm, 16);
                            ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 16);
                            ext_set_op(&tmp.ext, 2, EXT_OP_VEC, reg, 16);
                        }
                    } else {
                        if (vvvv != 0) return false;
                        tmp.ext.op_cnt = 2;
                        if (opc == 0x10) {
                            ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                            ext_set_op(&tmp.ext, 1, EXT_OP_MEM, 0, mb);
                        } else {
                            ext_set_op(&tmp.ext, 0, EXT_OP_MEM, 0, mb);
                            ext_set_op(&tmp.ext, 1, EXT_OP_VEC, reg, 16);
                        }
                    }
                    form = 6;
                }
                break;
            case 0x28: case 0x29:
                if (pp > 1 || vvvv != 0) return false;
                mn = pp ? ZYDIS_MNEMONIC_VMOVAPD : ZYDIS_MNEMONIC_VMOVAPS;
                form = opc == 0x28 ? 2 : 3;
                break;
            case 0x6F: case 0x7F:
                if ((pp != 1 && pp != 2) || vvvv != 0) return false;
                mn = pp == 1 ? ZYDIS_MNEMONIC_VMOVDQA : ZYDIS_MNEMONIC_VMOVDQU;
                form = opc == 0x6F ? 2 : 3;
                break;
            case 0x6E:
                if (pp != 1 || L != 0 || vvvv != 0) return false;
                mn = W ? ZYDIS_MNEMONIC_VMOVQ : ZYDIS_MNEMONIC_VMOVD;
                tmp.ext.op_cnt = 2;
                ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                ext_set_op(&tmp.ext, 1, mod == 3 ? EXT_OP_GPR : EXT_OP_MEM, rm_reg, W ? 8 : 4);
                form = 6;
                break;
            case 0x7E:
                if (L != 0 || vvvv != 0) return false;
                if (pp == 1) {
                    mn = W ? ZYDIS_MNEMONIC_VMOVQ : ZYDIS_MNEMONIC_VMOVD;
                    tmp.ext.op_cnt = 2;
                    ext_set_op(&tmp.ext, 0, mod == 3 ? EXT_OP_GPR : EXT_OP_MEM, rm_reg, W ? 8 : 4);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, reg, 16);
                    form = 6;
                } else if (pp == 2) {
                    mn = ZYDIS_MNEMONIC_VMOVQ;
                    tmp.ext.op_cnt = 2;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                    ext_set_op(&tmp.ext, 1, rm_type, rm_reg, mod == 3 ? 16 : 8);
                    form = 6;
                } else return false;
                break;
            case 0xD6:
                if (pp != 1 || L != 0 || vvvv != 0) return false;
                mn = ZYDIS_MNEMONIC_VMOVQ;
                tmp.ext.op_cnt = 2;
                ext_set_op(&tmp.ext, 0, rm_type, rm_reg, mod == 3 ? 16 : 8);
                ext_set_op(&tmp.ext, 1, EXT_OP_VEC, reg, 16);
                form = 6;
                break;
            case 0x58: case 0x59: case 0x5C: case 0x5D: case 0x5E: case 0x5F: {
                static const u16 fp_tbl[6][4] = {
                    {ZYDIS_MNEMONIC_VADDPS, ZYDIS_MNEMONIC_VADDPD, ZYDIS_MNEMONIC_VADDSS, ZYDIS_MNEMONIC_VADDSD},
                    {ZYDIS_MNEMONIC_VMULPS, ZYDIS_MNEMONIC_VMULPD, ZYDIS_MNEMONIC_VMULSS, ZYDIS_MNEMONIC_VMULSD},
                    {ZYDIS_MNEMONIC_VSUBPS, ZYDIS_MNEMONIC_VSUBPD, ZYDIS_MNEMONIC_VSUBSS, ZYDIS_MNEMONIC_VSUBSD},
                    {ZYDIS_MNEMONIC_VMINPS, ZYDIS_MNEMONIC_VMINPD, ZYDIS_MNEMONIC_VMINSS, ZYDIS_MNEMONIC_VMINSD},
                    {ZYDIS_MNEMONIC_VDIVPS, ZYDIS_MNEMONIC_VDIVPD, ZYDIS_MNEMONIC_VDIVSS, ZYDIS_MNEMONIC_VDIVSD},
                    {ZYDIS_MNEMONIC_VMAXPS, ZYDIS_MNEMONIC_VMAXPD, ZYDIS_MNEMONIC_VMAXSS, ZYDIS_MNEMONIC_VMAXSD},
                };
                int row = opc == 0x58 ? 0 : opc == 0x59 ? 1 : opc - 0x5A;
                mn = fp_tbl[row][pp];
                if (pp >= 2) {
                    if (L != 0) return false;
                    tmp.ext.op_cnt = 3;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 16);
                    ext_set_op(&tmp.ext, 2, rm_type, rm_reg, mod == 3 ? 16 : (pp == 2 ? 4 : 8));
                    form = 6;
                } else {
                    form = 1;
                }
                break;
            }
            case 0x51:
                if (pp <= 1) {
                    if (vvvv != 0) return false;
                    mn = pp ? ZYDIS_MNEMONIC_VSQRTPD : ZYDIS_MNEMONIC_VSQRTPS;
                    form = 2;
                } else {
                    if (L != 0) return false;
                    mn = pp == 2 ? ZYDIS_MNEMONIC_VSQRTSS : ZYDIS_MNEMONIC_VSQRTSD;
                    tmp.ext.op_cnt = 3;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 16);
                    ext_set_op(&tmp.ext, 2, rm_type, rm_reg, mod == 3 ? 16 : (pp == 2 ? 4 : 8));
                    form = 6;
                }
                break;
            case 0x52: case 0x53:
                if (pp == 0) {
                    if (vvvv != 0) return false;
                    mn = opc == 0x52 ? ZYDIS_MNEMONIC_VRSQRTPS : ZYDIS_MNEMONIC_VRCPPS;
                    form = 2;
                } else if (pp == 2 && L == 0) {
                    mn = opc == 0x52 ? ZYDIS_MNEMONIC_VRSQRTSS : ZYDIS_MNEMONIC_VRCPSS;
                    tmp.ext.op_cnt = 3;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 16);
                    ext_set_op(&tmp.ext, 2, rm_type, rm_reg, mod == 3 ? 16 : 4);
                    form = 6;
                } else return false;
                break;
            case 0x54: if (pp > 1) return false; mn = pp ? ZYDIS_MNEMONIC_VANDPD : ZYDIS_MNEMONIC_VANDPS; form = 1; break;
            case 0x55: if (pp > 1) return false; mn = pp ? ZYDIS_MNEMONIC_VANDNPD : ZYDIS_MNEMONIC_VANDNPS; form = 1; break;
            case 0x56: if (pp > 1) return false; mn = pp ? ZYDIS_MNEMONIC_VORPD : ZYDIS_MNEMONIC_VORPS; form = 1; break;
            case 0x57: if (pp > 1) return false; mn = pp ? ZYDIS_MNEMONIC_VXORPD : ZYDIS_MNEMONIC_VXORPS; form = 1; break;
            case 0x14: if (pp > 1) return false; mn = pp ? ZYDIS_MNEMONIC_VUNPCKLPD : ZYDIS_MNEMONIC_VUNPCKLPS; form = 1; break;
            case 0x15: if (pp > 1) return false; mn = pp ? ZYDIS_MNEMONIC_VUNPCKHPD : ZYDIS_MNEMONIC_VUNPCKHPS; form = 1; break;
            case 0x7C: if (pp != 1 && pp != 3) return false; mn = pp == 1 ? ZYDIS_MNEMONIC_VHADDPD : ZYDIS_MNEMONIC_VHADDPS; form = 1; break;
            case 0x7D: if (pp != 1 && pp != 3) return false; mn = pp == 1 ? ZYDIS_MNEMONIC_VHSUBPD : ZYDIS_MNEMONIC_VHSUBPS; form = 1; break;
            case 0xD0: if (pp != 1 && pp != 3) return false; mn = pp == 1 ? ZYDIS_MNEMONIC_VADDSUBPD : ZYDIS_MNEMONIC_VADDSUBPS; form = 1; break;
            case 0x12:
                if (vvvv != 0) return false;
                if (pp == 2) { mn = ZYDIS_MNEMONIC_VMOVSLDUP; form = 2; }
                else if (pp == 3) {
                    mn = ZYDIS_MNEMONIC_VMOVDDUP;
                    tmp.ext.op_cnt = 2;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
                    ext_set_op(&tmp.ext, 1, rm_type, rm_reg, (mod == 3 || L) ? vb : 8);
                    form = 6;
                } else return false;
                break;
            case 0x16:
                if (pp != 2 || vvvv != 0) return false;
                mn = ZYDIS_MNEMONIC_VMOVSHDUP; form = 2;
                break;
            case 0x5B:
                if (pp > 2 || vvvv != 0) return false;
                mn = pp == 0 ? ZYDIS_MNEMONIC_VCVTDQ2PS : pp == 1 ? ZYDIS_MNEMONIC_VCVTPS2DQ : ZYDIS_MNEMONIC_VCVTTPS2DQ;
                form = 2;
                break;
            case 0x2E: case 0x2F:
                if (pp > 1 || L != 0 || vvvv != 0) return false;
                mn = opc == 0x2E ? (pp ? ZYDIS_MNEMONIC_VUCOMISD : ZYDIS_MNEMONIC_VUCOMISS)
                                 : (pp ? ZYDIS_MNEMONIC_VCOMISD : ZYDIS_MNEMONIC_VCOMISS);
                tmp.writes = F_ARITH;
                tmp.ext.op_cnt = 2;
                ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                ext_set_op(&tmp.ext, 1, rm_type, rm_reg, mod == 3 ? 16 : (pp ? 8 : 4));
                form = 6;
                break;
            case 0x50:
                if (pp > 1 || vvvv != 0 || mod != 3) return false;
                mn = pp ? ZYDIS_MNEMONIC_VMOVMSKPD : ZYDIS_MNEMONIC_VMOVMSKPS;
                tmp.ext.op_cnt = 2;
                ext_set_op(&tmp.ext, 0, EXT_OP_GPR, reg, 4);
                ext_set_op(&tmp.ext, 1, EXT_OP_VEC, rm, vb);
                form = 6;
                break;
            case 0xD7:
                if (pp != 1 || vvvv != 0 || mod != 3) return false;
                mn = ZYDIS_MNEMONIC_VPMOVMSKB;
                tmp.ext.op_cnt = 2;
                ext_set_op(&tmp.ext, 0, EXT_OP_GPR, reg, 4);
                ext_set_op(&tmp.ext, 1, EXT_OP_VEC, rm, vb);
                form = 6;
                break;
            case 0x70:
                if (pp == 0 || vvvv != 0) return false;
                mn = pp == 1 ? ZYDIS_MNEMONIC_VPSHUFD : pp == 2 ? ZYDIS_MNEMONIC_VPSHUFHW : ZYDIS_MNEMONIC_VPSHUFLW;
                form = 4; need_imm = true;
                break;
            case 0xC6:
                if (pp > 1) return false;
                mn = pp ? ZYDIS_MNEMONIC_VSHUFPD : ZYDIS_MNEMONIC_VSHUFPS;
                form = 5; need_imm = true;
                break;
            case 0xC2:
                if (pp <= 1) {
                    mn = pp ? ZYDIS_MNEMONIC_VCMPPD : ZYDIS_MNEMONIC_VCMPPS;
                    form = 5; need_imm = true;
                } else {
                    if (L != 0 || p >= end) return false;
                    mn = pp == 2 ? ZYDIS_MNEMONIC_VCMPSS : ZYDIS_MNEMONIC_VCMPSD;
                    tmp.imm = *p++;
                    tmp.ext.op_cnt = 4;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 16);
                    ext_set_op(&tmp.ext, 2, rm_type, rm_reg, mod == 3 ? 16 : (pp == 2 ? 4 : 8));
                    ext_set_op(&tmp.ext, 3, EXT_OP_IMM, 0, 1);
                    form = 6;
                }
                break;
            case 0x71: case 0x72: case 0x73: {
                if (pp != 1 || mod != 3 || R != 0 || p >= end) return false;
                int sub = reg & 7;
                if (opc == 0x71)
                    mn = sub == 2 ? ZYDIS_MNEMONIC_VPSRLW : sub == 4 ? ZYDIS_MNEMONIC_VPSRAW : sub == 6 ? ZYDIS_MNEMONIC_VPSLLW : 0;
                else if (opc == 0x72)
                    mn = sub == 2 ? ZYDIS_MNEMONIC_VPSRLD : sub == 4 ? ZYDIS_MNEMONIC_VPSRAD : sub == 6 ? ZYDIS_MNEMONIC_VPSLLD : 0;
                else
                    mn = sub == 2 ? ZYDIS_MNEMONIC_VPSRLQ : sub == 3 ? ZYDIS_MNEMONIC_VPSRLDQ :
                         sub == 6 ? ZYDIS_MNEMONIC_VPSLLQ : sub == 7 ? ZYDIS_MNEMONIC_VPSLLDQ : 0;
                if (!mn) return false;
                tmp.imm = *p++;
                tmp.ext.op_cnt = 3;
                ext_set_op(&tmp.ext, 0, EXT_OP_VEC, (u8)vvvv, vb);
                ext_set_op(&tmp.ext, 1, EXT_OP_VEC, rm, vb);
                ext_set_op(&tmp.ext, 2, EXT_OP_IMM, 0, 1);
                form = 6;
                break;
            }
            default:
                if (pp != 1) return false;
                switch (opc) {
                    case 0x60: mn = ZYDIS_MNEMONIC_VPUNPCKLBW; break;
                    case 0x61: mn = ZYDIS_MNEMONIC_VPUNPCKLWD; break;
                    case 0x62: mn = ZYDIS_MNEMONIC_VPUNPCKLDQ; break;
                    case 0x63: mn = ZYDIS_MNEMONIC_VPACKSSWB; break;
                    case 0x64: mn = ZYDIS_MNEMONIC_VPCMPGTB; break;
                    case 0x65: mn = ZYDIS_MNEMONIC_VPCMPGTW; break;
                    case 0x66: mn = ZYDIS_MNEMONIC_VPCMPGTD; break;
                    case 0x67: mn = ZYDIS_MNEMONIC_VPACKUSWB; break;
                    case 0x68: mn = ZYDIS_MNEMONIC_VPUNPCKHBW; break;
                    case 0x69: mn = ZYDIS_MNEMONIC_VPUNPCKHWD; break;
                    case 0x6A: mn = ZYDIS_MNEMONIC_VPUNPCKHDQ; break;
                    case 0x6B: mn = ZYDIS_MNEMONIC_VPACKSSDW; break;
                    case 0x6C: mn = ZYDIS_MNEMONIC_VPUNPCKLQDQ; break;
                    case 0x6D: mn = ZYDIS_MNEMONIC_VPUNPCKHQDQ; break;
                    case 0x74: mn = ZYDIS_MNEMONIC_VPCMPEQB; break;
                    case 0x75: mn = ZYDIS_MNEMONIC_VPCMPEQW; break;
                    case 0x76: mn = ZYDIS_MNEMONIC_VPCMPEQD; break;
                    case 0xD4: mn = ZYDIS_MNEMONIC_VPADDQ; break;
                    case 0xD5: mn = ZYDIS_MNEMONIC_VPMULLW; break;
                    case 0xD8: mn = ZYDIS_MNEMONIC_VPSUBUSB; break;
                    case 0xD9: mn = ZYDIS_MNEMONIC_VPSUBUSW; break;
                    case 0xDA: mn = ZYDIS_MNEMONIC_VPMINUB; break;
                    case 0xDB: mn = ZYDIS_MNEMONIC_VPAND; break;
                    case 0xDC: mn = ZYDIS_MNEMONIC_VPADDUSB; break;
                    case 0xDD: mn = ZYDIS_MNEMONIC_VPADDUSW; break;
                    case 0xDE: mn = ZYDIS_MNEMONIC_VPMAXUB; break;
                    case 0xDF: mn = ZYDIS_MNEMONIC_VPANDN; break;
                    case 0xE0: mn = ZYDIS_MNEMONIC_VPAVGB; break;
                    case 0xE3: mn = ZYDIS_MNEMONIC_VPAVGW; break;
                    case 0xE4: mn = ZYDIS_MNEMONIC_VPMULHUW; break;
                    case 0xE5: mn = ZYDIS_MNEMONIC_VPMULHW; break;
                    case 0xE8: mn = ZYDIS_MNEMONIC_VPSUBSB; break;
                    case 0xE9: mn = ZYDIS_MNEMONIC_VPSUBSW; break;
                    case 0xEA: mn = ZYDIS_MNEMONIC_VPMINSW; break;
                    case 0xEB: mn = ZYDIS_MNEMONIC_VPOR; break;
                    case 0xEC: mn = ZYDIS_MNEMONIC_VPADDSB; break;
                    case 0xED: mn = ZYDIS_MNEMONIC_VPADDSW; break;
                    case 0xEE: mn = ZYDIS_MNEMONIC_VPMAXSW; break;
                    case 0xEF: mn = ZYDIS_MNEMONIC_VPXOR; break;
                    case 0xF4: mn = ZYDIS_MNEMONIC_VPMULUDQ; break;
                    case 0xF5: mn = ZYDIS_MNEMONIC_VPMADDWD; break;
                    case 0xF6: mn = ZYDIS_MNEMONIC_VPSADBW; break;
                    case 0xF8: mn = ZYDIS_MNEMONIC_VPSUBB; break;
                    case 0xF9: mn = ZYDIS_MNEMONIC_VPSUBW; break;
                    case 0xFA: mn = ZYDIS_MNEMONIC_VPSUBD; break;
                    case 0xFB: mn = ZYDIS_MNEMONIC_VPSUBQ; break;
                    case 0xFC: mn = ZYDIS_MNEMONIC_VPADDB; break;
                    case 0xFD: mn = ZYDIS_MNEMONIC_VPADDW; break;
                    case 0xFE: mn = ZYDIS_MNEMONIC_VPADDD; break;
                    default: return false;
                }
                form = 1;
                break;
        }
    } else if (mm == 2) {
        if (pp == 1 && opc >= 0x96 && opc <= 0xBF) {
            int grp = (opc - 0x90) >> 4; // 0=132, 1=213, 2=231
            int lo = opc & 0xf;
            if (lo < 6) return false;
            static const u16 fma_ps[3][10] = {
                {ZYDIS_MNEMONIC_VFMADDSUB132PS, ZYDIS_MNEMONIC_VFMSUBADD132PS, ZYDIS_MNEMONIC_VFMADD132PS, ZYDIS_MNEMONIC_VFMADD132SS,
                 ZYDIS_MNEMONIC_VFMSUB132PS, ZYDIS_MNEMONIC_VFMSUB132SS, ZYDIS_MNEMONIC_VFNMADD132PS, ZYDIS_MNEMONIC_VFNMADD132SS,
                 ZYDIS_MNEMONIC_VFNMSUB132PS, ZYDIS_MNEMONIC_VFNMSUB132SS},
                {ZYDIS_MNEMONIC_VFMADDSUB213PS, ZYDIS_MNEMONIC_VFMSUBADD213PS, ZYDIS_MNEMONIC_VFMADD213PS, ZYDIS_MNEMONIC_VFMADD213SS,
                 ZYDIS_MNEMONIC_VFMSUB213PS, ZYDIS_MNEMONIC_VFMSUB213SS, ZYDIS_MNEMONIC_VFNMADD213PS, ZYDIS_MNEMONIC_VFNMADD213SS,
                 ZYDIS_MNEMONIC_VFNMSUB213PS, ZYDIS_MNEMONIC_VFNMSUB213SS},
                {ZYDIS_MNEMONIC_VFMADDSUB231PS, ZYDIS_MNEMONIC_VFMSUBADD231PS, ZYDIS_MNEMONIC_VFMADD231PS, ZYDIS_MNEMONIC_VFMADD231SS,
                 ZYDIS_MNEMONIC_VFMSUB231PS, ZYDIS_MNEMONIC_VFMSUB231SS, ZYDIS_MNEMONIC_VFNMADD231PS, ZYDIS_MNEMONIC_VFNMADD231SS,
                 ZYDIS_MNEMONIC_VFNMSUB231PS, ZYDIS_MNEMONIC_VFNMSUB231SS},
            };
            static const u16 fma_pd[3][10] = {
                {ZYDIS_MNEMONIC_VFMADDSUB132PD, ZYDIS_MNEMONIC_VFMSUBADD132PD, ZYDIS_MNEMONIC_VFMADD132PD, ZYDIS_MNEMONIC_VFMADD132SD,
                 ZYDIS_MNEMONIC_VFMSUB132PD, ZYDIS_MNEMONIC_VFMSUB132SD, ZYDIS_MNEMONIC_VFNMADD132PD, ZYDIS_MNEMONIC_VFNMADD132SD,
                 ZYDIS_MNEMONIC_VFNMSUB132PD, ZYDIS_MNEMONIC_VFNMSUB132SD},
                {ZYDIS_MNEMONIC_VFMADDSUB213PD, ZYDIS_MNEMONIC_VFMSUBADD213PD, ZYDIS_MNEMONIC_VFMADD213PD, ZYDIS_MNEMONIC_VFMADD213SD,
                 ZYDIS_MNEMONIC_VFMSUB213PD, ZYDIS_MNEMONIC_VFMSUB213SD, ZYDIS_MNEMONIC_VFNMADD213PD, ZYDIS_MNEMONIC_VFNMADD213SD,
                 ZYDIS_MNEMONIC_VFNMSUB213PD, ZYDIS_MNEMONIC_VFNMSUB213SD},
                {ZYDIS_MNEMONIC_VFMADDSUB231PD, ZYDIS_MNEMONIC_VFMSUBADD231PD, ZYDIS_MNEMONIC_VFMADD231PD, ZYDIS_MNEMONIC_VFMADD231SD,
                 ZYDIS_MNEMONIC_VFMSUB231PD, ZYDIS_MNEMONIC_VFMSUB231SD, ZYDIS_MNEMONIC_VFNMADD231PD, ZYDIS_MNEMONIC_VFNMADD231SD,
                 ZYDIS_MNEMONIC_VFNMSUB231PD, ZYDIS_MNEMONIC_VFNMSUB231SD},
            };
            bool is_sc = lo >= 9 && (lo & 1);
            mn = W ? fma_pd[grp][lo - 6] : fma_ps[grp][lo - 6];
            if (is_sc) {
                if (L != 0) return false;
                tmp.ext.op_cnt = 3;
                ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 16);
                ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 16);
                ext_set_op(&tmp.ext, 2, rm_type, rm_reg, mod == 3 ? 16 : (W ? 8 : 4));
                form = 6;
            } else {
                form = 1;
            }
        } else if (opc >= 0xF2 && opc <= 0xF7) {
            if (L != 0) return false;
            u8 gsz = W ? 8 : 4;
            u8 grm_t = mod == 3 ? EXT_OP_GPR : EXT_OP_MEM;
            if (opc == 0xF2 && pp == 0) {
                mn = ZYDIS_MNEMONIC_ANDN;
                tmp.writes = F_ARITH;
                tmp.ext.op_cnt = 3;
                ext_set_op(&tmp.ext, 0, EXT_OP_GPR, reg, gsz);
                ext_set_op(&tmp.ext, 1, EXT_OP_GPR, (u8)vvvv, gsz);
                ext_set_op(&tmp.ext, 2, grm_t, rm_reg, gsz);
                form = 6;
            } else if (opc == 0xF3 && pp == 0 && R == 0) {
                int sub = reg & 7;
                mn = sub == 1 ? ZYDIS_MNEMONIC_BLSR : sub == 2 ? ZYDIS_MNEMONIC_BLSMSK : sub == 3 ? ZYDIS_MNEMONIC_BLSI : 0;
                if (!mn) return false;
                tmp.writes = F_ARITH;
                tmp.ext.op_cnt = 2;
                ext_set_op(&tmp.ext, 0, EXT_OP_GPR, (u8)vvvv, gsz);
                ext_set_op(&tmp.ext, 1, grm_t, rm_reg, gsz);
                form = 6;
            } else if (opc == 0xF5 && (pp == 0 || pp == 2 || pp == 3)) {
                mn = pp == 0 ? ZYDIS_MNEMONIC_BZHI : pp == 2 ? ZYDIS_MNEMONIC_PEXT : ZYDIS_MNEMONIC_PDEP;
                if (pp == 0) tmp.writes = F_ARITH;
                tmp.ext.op_cnt = 3;
                ext_set_op(&tmp.ext, 0, EXT_OP_GPR, reg, gsz);
                if (pp == 0) {
                    ext_set_op(&tmp.ext, 1, grm_t, rm_reg, gsz);
                    ext_set_op(&tmp.ext, 2, EXT_OP_GPR, (u8)vvvv, gsz);
                } else {
                    ext_set_op(&tmp.ext, 1, EXT_OP_GPR, (u8)vvvv, gsz);
                    ext_set_op(&tmp.ext, 2, grm_t, rm_reg, gsz);
                }
                form = 6;
            } else if (opc == 0xF6 && pp == 3) {
                mn = ZYDIS_MNEMONIC_MULX;
                tmp.ext.op_cnt = 3;
                ext_set_op(&tmp.ext, 0, EXT_OP_GPR, reg, gsz);
                ext_set_op(&tmp.ext, 1, EXT_OP_GPR, (u8)vvvv, gsz);
                ext_set_op(&tmp.ext, 2, grm_t, rm_reg, gsz);
                form = 6;
            } else if (opc == 0xF7) {
                mn = pp == 0 ? ZYDIS_MNEMONIC_BEXTR : pp == 1 ? ZYDIS_MNEMONIC_SHLX : pp == 2 ? ZYDIS_MNEMONIC_SARX : ZYDIS_MNEMONIC_SHRX;
                if (pp == 0) tmp.writes = F_ARITH;
                tmp.ext.op_cnt = 3;
                ext_set_op(&tmp.ext, 0, EXT_OP_GPR, reg, gsz);
                ext_set_op(&tmp.ext, 1, grm_t, rm_reg, gsz);
                ext_set_op(&tmp.ext, 2, EXT_OP_GPR, (u8)vvvv, gsz);
                form = 6;
            } else return false;
        } else if (pp == 1) {
            switch (opc) {
                case 0x00: mn = ZYDIS_MNEMONIC_VPSHUFB; form = 1; break;
                case 0x01: mn = ZYDIS_MNEMONIC_VPHADDW; form = 1; break;
                case 0x02: mn = ZYDIS_MNEMONIC_VPHADDD; form = 1; break;
                case 0x03: mn = ZYDIS_MNEMONIC_VPHADDSW; form = 1; break;
                case 0x04: mn = ZYDIS_MNEMONIC_VPMADDUBSW; form = 1; break;
                case 0x05: mn = ZYDIS_MNEMONIC_VPHSUBW; form = 1; break;
                case 0x06: mn = ZYDIS_MNEMONIC_VPHSUBD; form = 1; break;
                case 0x07: mn = ZYDIS_MNEMONIC_VPHSUBSW; form = 1; break;
                case 0x08: mn = ZYDIS_MNEMONIC_VPSIGNB; form = 1; break;
                case 0x09: mn = ZYDIS_MNEMONIC_VPSIGNW; form = 1; break;
                case 0x0A: mn = ZYDIS_MNEMONIC_VPSIGND; form = 1; break;
                case 0x0B: mn = ZYDIS_MNEMONIC_VPMULHRSW; form = 1; break;
                case 0x0E: if (vvvv || W) return false; mn = ZYDIS_MNEMONIC_VTESTPS; tmp.writes = F_ARITH; form = 2; break;
                case 0x0F: if (vvvv || W) return false; mn = ZYDIS_MNEMONIC_VTESTPD; tmp.writes = F_ARITH; form = 2; break;
                case 0x16: if (!L || W) return false; mn = ZYDIS_MNEMONIC_VPERMPS; form = 1; break;
                case 0x17: if (vvvv || W) return false; mn = ZYDIS_MNEMONIC_VPTEST; tmp.writes = F_ARITH; form = 2; break;
                case 0x1C: if (vvvv) return false; mn = ZYDIS_MNEMONIC_VPABSB; form = 2; break;
                case 0x1D: if (vvvv) return false; mn = ZYDIS_MNEMONIC_VPABSW; form = 2; break;
                case 0x1E: if (vvvv) return false; mn = ZYDIS_MNEMONIC_VPABSD; form = 2; break;
                case 0x28: mn = ZYDIS_MNEMONIC_VPMULDQ; form = 1; break;
                case 0x29: mn = ZYDIS_MNEMONIC_VPCMPEQQ; form = 1; break;
                case 0x2B: mn = ZYDIS_MNEMONIC_VPACKUSDW; form = 1; break;
                case 0x36: if (!L || W) return false; mn = ZYDIS_MNEMONIC_VPERMD; form = 1; break;
                case 0x37: mn = ZYDIS_MNEMONIC_VPCMPGTQ; form = 1; break;
                case 0x38: mn = ZYDIS_MNEMONIC_VPMINSB; form = 1; break;
                case 0x39: mn = ZYDIS_MNEMONIC_VPMINSD; form = 1; break;
                case 0x3A: mn = ZYDIS_MNEMONIC_VPMINUW; form = 1; break;
                case 0x3B: mn = ZYDIS_MNEMONIC_VPMINUD; form = 1; break;
                case 0x3C: mn = ZYDIS_MNEMONIC_VPMAXSB; form = 1; break;
                case 0x3D: mn = ZYDIS_MNEMONIC_VPMAXSD; form = 1; break;
                case 0x3E: mn = ZYDIS_MNEMONIC_VPMAXUW; form = 1; break;
                case 0x3F: mn = ZYDIS_MNEMONIC_VPMAXUD; form = 1; break;
                case 0x40: mn = ZYDIS_MNEMONIC_VPMULLD; form = 1; break;
                case 0x45: mn = W ? ZYDIS_MNEMONIC_VPSRLVQ : ZYDIS_MNEMONIC_VPSRLVD; form = 1; break;
                case 0x46: if (W) return false; mn = ZYDIS_MNEMONIC_VPSRAVD; form = 1; break;
                case 0x47: mn = W ? ZYDIS_MNEMONIC_VPSLLVQ : ZYDIS_MNEMONIC_VPSLLVD; form = 1; break;
                case 0x50: if (W) return false; mn = ZYDIS_MNEMONIC_VPDPBUSD; form = 1; break;
                case 0x51: if (W) return false; mn = ZYDIS_MNEMONIC_VPDPBUSDS; form = 1; break;
                case 0x52: if (W) return false; mn = ZYDIS_MNEMONIC_VPDPWSSD; form = 1; break;
                case 0x53: if (W) return false; mn = ZYDIS_MNEMONIC_VPDPWSSDS; form = 1; break;
                case 0x18: case 0x19: case 0x1A: case 0x58: case 0x59: case 0x5A: case 0x78: case 0x79: {
                    if (vvvv || W) return false;
                    u8 eb = 4;
                    if (opc == 0x18) { mn = ZYDIS_MNEMONIC_VBROADCASTSS; eb = 4; }
                    else if (opc == 0x19) { if (!L) return false; mn = ZYDIS_MNEMONIC_VBROADCASTSD; eb = 8; }
                    else if (opc == 0x1A) { if (!L || mod == 3) return false; mn = ZYDIS_MNEMONIC_VBROADCASTF128; eb = 16; }
                    else if (opc == 0x5A) { if (!L || mod == 3) return false; mn = ZYDIS_MNEMONIC_VBROADCASTI128; eb = 16; }
                    else if (opc == 0x78) { mn = ZYDIS_MNEMONIC_VPBROADCASTB; eb = 1; }
                    else if (opc == 0x79) { mn = ZYDIS_MNEMONIC_VPBROADCASTW; eb = 2; }
                    else if (opc == 0x58) { mn = ZYDIS_MNEMONIC_VPBROADCASTD; eb = 4; }
                    else { mn = ZYDIS_MNEMONIC_VPBROADCASTQ; eb = 8; }
                    tmp.ext.op_cnt = 2;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
                    ext_set_op(&tmp.ext, 1, rm_type, rm_reg, mod == 3 ? 16 : eb);
                    form = 6;
                    break;
                }
                case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25:
                case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: {
                    if (vvvv) return false;
                    static const u16 sx_tbl[6] = {
                        ZYDIS_MNEMONIC_VPMOVSXBW, ZYDIS_MNEMONIC_VPMOVSXBD, ZYDIS_MNEMONIC_VPMOVSXBQ,
                        ZYDIS_MNEMONIC_VPMOVSXWD, ZYDIS_MNEMONIC_VPMOVSXWQ, ZYDIS_MNEMONIC_VPMOVSXDQ,
                    };
                    static const u16 zx_tbl[6] = {
                        ZYDIS_MNEMONIC_VPMOVZXBW, ZYDIS_MNEMONIC_VPMOVZXBD, ZYDIS_MNEMONIC_VPMOVZXBQ,
                        ZYDIS_MNEMONIC_VPMOVZXWD, ZYDIS_MNEMONIC_VPMOVZXWQ, ZYDIS_MNEMONIC_VPMOVZXDQ,
                    };
                    static const u8 mb128[6] = {8, 4, 2, 8, 4, 8};
                    int k = opc & 7;
                    mn = opc < 0x30 ? sx_tbl[k] : zx_tbl[k];
                    tmp.ext.op_cnt = 2;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
                    ext_set_op(&tmp.ext, 1, rm_type, rm_reg, mod == 3 ? 16 : (u8)(mb128[k] << L));
                    form = 6;
                    break;
                }
                default: return false;
            }
        } else return false;
    } else { // mm == 3
        if (opc == 0xF0) {
            if (pp != 3 || L != 0 || vvvv != 0 || p >= end) return false;
            u8 gsz = W ? 8 : 4;
            mn = ZYDIS_MNEMONIC_RORX;
            tmp.imm = *p++;
            tmp.ext.op_cnt = 3;
            ext_set_op(&tmp.ext, 0, EXT_OP_GPR, reg, gsz);
            ext_set_op(&tmp.ext, 1, mod == 3 ? EXT_OP_GPR : EXT_OP_MEM, rm_reg, gsz);
            ext_set_op(&tmp.ext, 2, EXT_OP_IMM, 0, 1);
            form = 6;
        } else if (pp == 1) {
            switch (opc) {
                case 0x00: if (!L || !W || vvvv) return false; mn = ZYDIS_MNEMONIC_VPERMQ; form = 4; need_imm = true; break;
                case 0x01: if (!L || !W || vvvv) return false; mn = ZYDIS_MNEMONIC_VPERMPD; form = 4; need_imm = true; break;
                case 0x02: if (W) return false; mn = ZYDIS_MNEMONIC_VPBLENDD; form = 5; need_imm = true; break;
                case 0x04: if (W || vvvv) return false; mn = ZYDIS_MNEMONIC_VPERMILPS; form = 4; need_imm = true; break;
                case 0x05: if (W || vvvv) return false; mn = ZYDIS_MNEMONIC_VPERMILPD; form = 4; need_imm = true; break;
                case 0x06: if (!L || W) return false; mn = ZYDIS_MNEMONIC_VPERM2F128; form = 5; need_imm = true; break;
                case 0x08: if (vvvv) return false; mn = ZYDIS_MNEMONIC_VROUNDPS; form = 4; need_imm = true; break;
                case 0x09: if (vvvv) return false; mn = ZYDIS_MNEMONIC_VROUNDPD; form = 4; need_imm = true; break;
                case 0x0C: mn = ZYDIS_MNEMONIC_VBLENDPS; form = 5; need_imm = true; break;
                case 0x0D: mn = ZYDIS_MNEMONIC_VBLENDPD; form = 5; need_imm = true; break;
                case 0x0E: mn = ZYDIS_MNEMONIC_VPBLENDW; form = 5; need_imm = true; break;
                case 0x0F: mn = ZYDIS_MNEMONIC_VPALIGNR; form = 5; need_imm = true; break;
                case 0x18: case 0x38:
                    if (!L || W || p >= end) return false;
                    mn = opc == 0x18 ? ZYDIS_MNEMONIC_VINSERTF128 : ZYDIS_MNEMONIC_VINSERTI128;
                    tmp.imm = *p++;
                    tmp.ext.op_cnt = 4;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, 32);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, 32);
                    ext_set_op(&tmp.ext, 2, rm_type, rm_reg, 16);
                    ext_set_op(&tmp.ext, 3, EXT_OP_IMM, 0, 1);
                    form = 6;
                    break;
                case 0x19: case 0x39:
                    if (!L || W || vvvv || p >= end) return false;
                    mn = opc == 0x19 ? ZYDIS_MNEMONIC_VEXTRACTF128 : ZYDIS_MNEMONIC_VEXTRACTI128;
                    tmp.imm = *p++;
                    tmp.ext.op_cnt = 3;
                    ext_set_op(&tmp.ext, 0, rm_type, rm_reg, 16);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, reg, 32);
                    ext_set_op(&tmp.ext, 2, EXT_OP_IMM, 0, 1);
                    form = 6;
                    break;
                case 0x40: mn = ZYDIS_MNEMONIC_VDPPS; form = 5; need_imm = true; break;
                case 0x41: if (L) return false; mn = ZYDIS_MNEMONIC_VDPPD; form = 5; need_imm = true; break;
                case 0x46: if (!L || W) return false; mn = ZYDIS_MNEMONIC_VPERM2I128; form = 5; need_imm = true; break;
                case 0x4A: case 0x4B: case 0x4C: {
                    if (W || p >= end) return false;
                    u8 im = *p++;
                    mn = opc == 0x4A ? ZYDIS_MNEMONIC_VBLENDVPS : opc == 0x4B ? ZYDIS_MNEMONIC_VBLENDVPD : ZYDIS_MNEMONIC_VPBLENDVB;
                    tmp.ext.op_cnt = 4;
                    ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
                    ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, vb);
                    ext_set_op(&tmp.ext, 2, rm_type, rm_reg, vb);
                    ext_set_op(&tmp.ext, 3, EXT_OP_VEC, (u8)(im >> 4), vb);
                    form = 6;
                    break;
                }
                default: return false;
            }
        } else return false;
    }

    if (need_imm) {
        if (p >= end)
            return false;
        tmp.imm = *p++;
    }
    int len = (int)(p - b);
    if (len > 15 || len > avail)
        return false;

    tmp.ext.mnem = mn;
    if (form == 1) {
        tmp.ext.op_cnt = 3;
        ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
        ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, vb);
        ext_set_op(&tmp.ext, 2, rm_type, rm_reg, vb);
    } else if (form == 2) {
        tmp.ext.op_cnt = 2;
        ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
        ext_set_op(&tmp.ext, 1, rm_type, rm_reg, vb);
    } else if (form == 3) {
        tmp.ext.op_cnt = 2;
        ext_set_op(&tmp.ext, 0, rm_type, rm_reg, vb);
        ext_set_op(&tmp.ext, 1, EXT_OP_VEC, reg, vb);
    } else if (form == 4) {
        tmp.ext.op_cnt = 3;
        ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
        ext_set_op(&tmp.ext, 1, rm_type, rm_reg, vb);
        ext_set_op(&tmp.ext, 2, EXT_OP_IMM, 0, 1);
    } else if (form == 5) {
        tmp.ext.op_cnt = 4;
        ext_set_op(&tmp.ext, 0, EXT_OP_VEC, reg, vb);
        ext_set_op(&tmp.ext, 1, EXT_OP_VEC, (u8)vvvv, vb);
        ext_set_op(&tmp.ext, 2, rm_type, rm_reg, vb);
        ext_set_op(&tmp.ext, 3, EXT_OP_IMM, 0, 1);
    }
    tmp.next = rip + (u64)len;
    *in = tmp;
    return true;
}

static int verify_fast_vex_mode = -1;

int x86_decode_ext(u64 rip, Insn *in, const u8 *b, int avail) {
    int vmode = __atomic_load_n(&verify_fast_vex_mode, __ATOMIC_RELAXED);
    if (__builtin_expect(vmode < 0, 0)) {
        const char *e = getenv("LC_HVDBT_VERIFY_FAST_VEX");
        vmode = (e && e[0] == '2') ? 2 : (e && e[0] == '1') ? 1 : 0;
        __atomic_store_n(&verify_fast_vex_mode, vmode, __ATOMIC_RELAXED);
    }
    Insn fast_in = *in;
    if (fast_decode_vex(rip, &fast_in, b, avail)) {
        if (__builtin_expect(!vmode, 1)) {
            *in = fast_in;
            return 1;
        }
        // Self-verification mode: compare every decoded field against Zydis!
        ZydisDecodedInstruction zi;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        ZyanStatus st = ZydisDecoderDecodeFull(active_decoder(), b, avail > 0 ? (ZyanUSize)avail : 0, &zi, ops);
        Insn z_in = *in;
        z_in.op = OP_EXT;
        z_in.sub = 0;
        z_in.next = rip + zi.length;
        z_in.reads = 0; z_in.writes = 0; z_in.memop = false; z_in.riprel = false;
        z_in.no_base = false; z_in.no_index = true; z_in.vsib = false;
        z_in.seg = 0; z_in.addr32 = tr_compat; z_in.addr16 = false; z_in.disp = 0; z_in.imm = 0;
        memset(&z_in.ext, 0, sizeof z_in.ext);
        bool z_ok = ZYAN_SUCCESS(st) && zi.length > 0 && zi.length <= 15 && zi.length <= (u8)avail;
        if (z_ok) {
            for (u8 i = 0; i < zi.operand_count_visible; i++)
                if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && !ext_populate_mem(&zi, &ops[i], &z_in))
                    z_ok = false;
            if (z_ok && (!ext_is_supported(&zi, ops, &z_in) || !ext_fill_from_zydis(&zi, ops, &z_in)))
                z_ok = false;
        }
        if (!z_ok || fast_in.next != z_in.next || fast_in.reads != z_in.reads || fast_in.writes != z_in.writes ||
            fast_in.memop != z_in.memop || fast_in.riprel != z_in.riprel || fast_in.no_base != z_in.no_base ||
            fast_in.no_index != z_in.no_index || fast_in.base != z_in.base || fast_in.index != z_in.index ||
            fast_in.scale != z_in.scale || fast_in.disp != z_in.disp || fast_in.imm != z_in.imm ||
            memcmp(&fast_in.ext, &z_in.ext, sizeof(ExtDecoded)) != 0) {
            fprintf(stderr, "FAST_VEX_MISMATCH rip=%llx bytes=%02x %02x %02x %02x %02x %02x z_ok=%d "
                    "fast(mn=%u cnt=%u len=%llu r=%u w=%u m=%d rip=%d nb=%d ni=%d b=%u i=%u s=%u d=%lld im=%lld "
                    "op=[%u:%u:%u,%u:%u:%u,%u:%u:%u,%u:%u:%u]) "
                    "zydis(mn=%u cnt=%u len=%llu r=%u w=%u m=%d rip=%d nb=%d ni=%d b=%u i=%u s=%u d=%lld im=%lld "
                    "op=[%u:%u:%u,%u:%u:%u,%u:%u:%u,%u:%u:%u])\n",
                    (unsigned long long)rip, b[0], b[1], b[2], b[3], b[4], b[5], z_ok,
                    fast_in.ext.mnem, fast_in.ext.op_cnt, (unsigned long long)(fast_in.next - rip),
                    fast_in.reads, fast_in.writes, fast_in.memop, fast_in.riprel, fast_in.no_base, fast_in.no_index,
                    fast_in.base, fast_in.index, fast_in.scale, (long long)fast_in.disp, (long long)fast_in.imm,
                    fast_in.ext.op_type[0], fast_in.ext.op_reg[0], fast_in.ext.op_bytes[0],
                    fast_in.ext.op_type[1], fast_in.ext.op_reg[1], fast_in.ext.op_bytes[1],
                    fast_in.ext.op_type[2], fast_in.ext.op_reg[2], fast_in.ext.op_bytes[2],
                    fast_in.ext.op_type[3], fast_in.ext.op_reg[3], fast_in.ext.op_bytes[3],
                    z_in.ext.mnem, z_in.ext.op_cnt, (unsigned long long)(z_in.next - rip),
                    z_in.reads, z_in.writes, z_in.memop, z_in.riprel, z_in.no_base, z_in.no_index,
                    z_in.base, z_in.index, z_in.scale, (long long)z_in.disp, (long long)z_in.imm,
                    z_in.ext.op_type[0], z_in.ext.op_reg[0], z_in.ext.op_bytes[0],
                    z_in.ext.op_type[1], z_in.ext.op_reg[1], z_in.ext.op_bytes[1],
                    z_in.ext.op_type[2], z_in.ext.op_reg[2], z_in.ext.op_bytes[2],
                    z_in.ext.op_type[3], z_in.ext.op_reg[3], z_in.ext.op_bytes[3]);
            if (vmode == 1)
                abort();
        }
        *in = fast_in;
        return 1;
    }

    ZydisDecodedInstruction zi;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    // Pass only the bytes tr_fetch really read. The buffer past `avail` is
    // zero padding, and Zydis will happily finish a VEX opcode from those
    // zeros.
    ZyanStatus st = ZydisDecoderDecodeFull(active_decoder(), b, avail > 0 ? (ZyanUSize)avail : 0, &zi, ops);
    if (!ZYAN_SUCCESS(st))
        return ext_reject(rip);
    if (zi.length == 0 || zi.length > 15)
        return ext_reject(rip);
    if (zi.length > (u8)avail)
        return ext_reject(rip);

    Insn tmp = *in;
    tmp.op = OP_EXT;
    tmp.next = rip + zi.length;
    tmp.reads = 0;
    tmp.writes = 0;
    tmp.memop = false;
    tmp.riprel = false;
    tmp.no_base = false;
    tmp.no_index = true;
    tmp.vsib = false;
    tmp.seg = 0;
    tmp.addr32 = tr_compat;
    tmp.addr16 = false;
    tmp.disp = 0;
    tmp.imm = 0;
    memset(&tmp.ext, 0, sizeof tmp.ext);

    for (u8 i = 0; i < zi.operand_count_visible; i++) {
        if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && !ext_populate_mem(&zi, &ops[i], &tmp))
            return ext_reject(rip);
    }
    if (!ext_is_supported(&zi, ops, &tmp))
        return ext_reject(rip);
    if (!ext_fill_from_zydis(&zi, ops, &tmp))
        return ext_reject(rip);
    // Mark heavy GFNI inverse ops via in->sub so standalone x86_decode.c stays free of emit_ext.c symbols.
    tmp.sub = (zi.mnemonic == ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB ||
               zi.mnemonic == ZYDIS_MNEMONIC_GF2P8AFFINEINVQB) ? 1 : 0;

    *in = tmp;
    return 1;
}
// Sets SF, ZF, PF from res (width sz=4 or 8), clears OF and AF, and sets x86 CF:
// cf_mode == 0: CF = 0 (Arm64 C = 1)
// cf_mode == 1: CF = cf_reg[0] (Arm64 C = !cf_reg[0])
// cf_mode == 2: CF = !cf_reg[0] (Arm64 C = cf_reg[0])
static void emit_bmi_flags(int sf, int res, int live, int cf_mode, int cf_reg) {
    if (!live)
        return;
    if (live & (F_N | F_Z | F_V | F_C))
        logic_reg(sf, 3, 0, XZR, res, res); // ANDS XZR, res, res -> N=SF, Z=ZF, C=0, V=0
    if (live & F_C) {
        if (cf_mode == 0) {
            cfinv(); // Arm64 C = 1 (x86 CF = 0)
        } else if (cf_mode == 1) {
            rmif(cf_reg, 63, 2); // Arm64 C = cf_reg[0]
            cfinv();             // Arm64 C = !cf_reg[0]
        } else {
            rmif(cf_reg, 63, 2); // Arm64 C = cf_reg[0] (x86 CF = !cf_reg[0])
        }
    }
    if (live & F_P)
        mov_reg(0, R_PF, res);
    if (live & F_A)
        mov_reg(1, R_AF, R_PF);
}

static inline void vrev128_32(int vd, int vn) {
    VREV64Q_32(vd, vn);
    VEXTQ_8(vd, vd, vd, 8);
}

void ext_sha1_reset(void) {
    tr_sha1_rev_mask = 0;
    tr_sha1_k_func = -1;
    tr_sha256_cache_invalidate();
}

void tr_sha256_cache_invalidate(void) {
    tr_sha256_valid = false;
    tr_sha256_abef = -1;
    tr_sha256_cdgh = -1;
}

static bool sha256_claim_v28_v29(void) {
    ymm_pool_ensure_init();
    for (int s = 0; s < ymm_active_slots; s++) {
        if ((ymm_pool_vreg[s] == 28 || ymm_pool_vreg[s] == 29) && ymm_cache[s].xreg >= 8) {
            if ((ymm_pinned_mask | ymm_t2_resident_mask) & (1u << s))
                return false;
        }
    }
    for (int s = 0; s < ymm_active_slots; s++) {
        if ((ymm_pool_vreg[s] == 28 || ymm_pool_vreg[s] == 29) && ymm_cache[s].xreg >= 8) {
            if (ymm_cache[s].dirty)
                ymm_cache_store_slot(s);
            ymm_cache[s].xreg = -1;
            ymm_cache[s].dirty = false;
        }
    }
    tr_sha1_k_func = -1;
    sse_mmx_cache_reset();
    return true;
}

void tr_sha256_cache_before_insn(const Insn *in) {
    if (!tr_sha256_valid)
        return;
    switch (in->op) {
        case OP_MOV:
        case OP_ALU:
        case OP_LEA:
        case OP_INCDEC:
        case OP_NOP:
        case OP_MOVZX:
        case OP_MOVSX:
        case OP_SHIFT:
        case OP_PREFETCH:
            return;
        case OP_SSE:
            // MMX ops, gf2p8affineinvqb (sub=4, opc=0xCF), and PCMP*STR* (sub=5)
            // may clobber v28/v29 or implicit xmm0 state.
            if ((in->sub < 3 && in->pfx == 0) || (in->sub == 0 && in->opc == 0x77) ||
                (in->sub == 4 && in->opc == 0xCF) || in->sub == 5) {
                tr_sha256_cache_invalidate();
                return;
            }
            if (in->reg == tr_sha256_abef || in->reg == tr_sha256_cdgh) {
                tr_sha256_cache_invalidate();
                return;
            }
            if (in->rm_reg && in->sub == 0 &&
                (in->opc == 0x11 || in->opc == 0x29 || in->opc == 0x7F || in->opc == 0xD6 ||
                 in->opc == 0x71 || in->opc == 0x72 || in->opc == 0x73) &&
                (in->rm == tr_sha256_abef || in->rm == tr_sha256_cdgh)) {
                tr_sha256_cache_invalidate();
            }
            return;
        case OP_EXT: {
            if (in->memop) {
                tr_sha256_cache_invalidate();
                return;
            }
            ZydisMnemonic mnem = (ZydisMnemonic)in->ext.mnem;
            if (mnem == ZYDIS_MNEMONIC_SHA256RNDS2)
                return;
            if (mnem == ZYDIS_MNEMONIC_SHA256MSG1 || mnem == ZYDIS_MNEMONIC_SHA256MSG2) {
                int dst = in->ext.op_reg[0];
                if (dst == tr_sha256_abef || dst == tr_sha256_cdgh)
                    tr_sha256_cache_invalidate();
                return;
            }
            tr_sha256_cache_invalidate();
            return;
        }
        default:
            tr_sha256_cache_invalidate();
            return;
    }
}

static bool is_sha256_xmm0_hi_to_lo(const Insn *in) {
    if (in->op != OP_SSE || in->sub != 0 || in->pfx != 0x66 || !in->rm_reg || in->memop || in->writes)
        return false;
    if (in->opc == 0x70 && in->reg == 0 && in->rm == 0 && ((u32)in->imm & 0xFu) == 0xEu)
        return true; // pshufd $0x?E, xmm0, xmm0
    if (in->opc == 0x73 && (in->reg & 7) == 3 && in->rm == 0 && ((u32)in->imm & 0xFFu) == 8u)
        return true; // psrldq $8, xmm0
    if (in->opc == 0x6D && in->reg == 0 && in->rm == 0)
        return true; // punpckhqdq xmm0, xmm0
    return false;
}

static bool is_sha256_safe_intervening(const Insn *in, int vd1, int vs1) {
    if (in->memop || in->writes)
        return false;
    if (in->op == OP_EXT) {
        ZydisMnemonic mnem = (ZydisMnemonic)in->ext.mnem;
        if (mnem != ZYDIS_MNEMONIC_SHA256MSG1 && mnem != ZYDIS_MNEMONIC_SHA256MSG2)
            return false;
        if (in->ext.op_cnt < 2 || in->ext.op_type[0] != EXT_OP_VEC || in->ext.op_type[1] != EXT_OP_VEC)
            return false;
        int d = in->ext.op_reg[0], s = in->ext.op_reg[1];
        return d != 0 && d != vd1 && d != vs1 && s != 0 && s != vd1 && s != vs1;
    }
    if (in->op != OP_SSE || !in->rm_reg)
        return false;
    if (in->reg == 0 || in->reg == vd1 || in->reg == vs1 ||
        in->rm == 0 || in->rm == vd1 || in->rm == vs1)
        return false;
    if (in->sub == 0 && in->pfx == 0x66 &&
        (in->opc == 0x6F || in->opc == 0x7F || in->opc == 0xFE || in->opc == 0xEF || in->opc == 0x70))
        return true; // movdqa, paddd, pxor, pshufd
    if (in->sub == 1 && in->pfx == 0x66 && in->opc == 0x00)
        return true; // pshufb
    if (in->sub == 2 && in->pfx == 0x66 && in->opc == 0x0F)
        return true; // palignr
    return false;
}

int tr_try_emit_sha256_pair_fusion(const Insn *list, int idx, int span_end, const bool *is_target) {
    if (tr_precise_flags)
        return 0;
    const Insn *in0 = &list[idx];
    if (in0->op != OP_EXT || (ZydisMnemonic)in0->ext.mnem != ZYDIS_MNEMONIC_SHA256RNDS2 ||
        in0->memop || in0->ext.op_cnt < 2 ||
        in0->ext.op_type[0] != EXT_OP_VEC || in0->ext.op_type[1] != EXT_OP_VEC)
        return 0;
    int vd1 = in0->ext.op_reg[0], vs1 = in0->ext.op_reg[1];
    if (vd1 == vs1 || vd1 == 0 || vs1 == 0)
        return 0;
    int limit = idx + 8;
    if (limit >= span_end)
        limit = span_end - 1;
    int k_shuf = -1, k_end = -1;
    for (int j = idx + 1; j <= limit; j++) {
        if (is_target[j] || list[j - 1].next != list[j].rip)
            return 0;
        const Insn *ij = &list[j];
        if (ij->op == OP_EXT && (ZydisMnemonic)ij->ext.mnem == ZYDIS_MNEMONIC_SHA256RNDS2 &&
            !ij->memop && ij->ext.op_cnt >= 2 &&
            ij->ext.op_type[0] == EXT_OP_VEC && ij->ext.op_type[1] == EXT_OP_VEC &&
            ij->ext.op_reg[0] == vs1 && ij->ext.op_reg[1] == vd1) {
            if (k_shuf >= 0)
                k_end = j;
            break;
        }
        if (k_shuf < 0 && is_sha256_xmm0_hi_to_lo(ij)) {
            k_shuf = j;
            continue;
        }
        if (!is_sha256_safe_intervening(ij, vd1, vs1))
            return 0;
    }
    if (k_end < 0 || !sha256_claim_v28_v29())
        return 0;

    bool hit = tr_sha256_valid && tr_sha256_abef == vs1 && tr_sha256_cdgh == vd1;
    if (!hit) {
        VREV64Q_32(V_S0, vs1);
        VREV64Q_32(V_S1, vd1);
        VZIP2Q_64(28, V_S0, V_S1); // v28 = [A0,B0,C0,D0]
        VZIP1Q_64(29, V_S0, V_S1); // v29 = [E0,F0,G0,H0]
    }
    VMOVQ(V_S0, 28);               // save [A0,B0,C0,D0]
    SHA256H(28, 29, 0);            // v28 = [A4,B4,A2,B2]
    SHA256H2(29, V_S0, 0);         // v29 = [E4,F4,E2,F2]
    // Materialize both architectural destinations eagerly so fault/interrupt boundaries stay exact.
    VZIP2Q_64(vd1, 29, 28);        // [E2,F2,A2,B2]
    VREV64Q_32(vd1, vd1);          // [F2,E2,B2,A2]
    VZIP1Q_64(vs1, 29, 28);        // [E4,F4,A4,B4]
    VREV64Q_32(vs1, vs1);          // [F4,E4,B4,A4]

    for (int j = idx + 1; j < k_end; j++) {
        if (list[j].op == OP_EXT)
            emit_ext(&list[j], 0);
        else
            emit_sse(&list[j], 0);
    }

    tr_sha256_valid = true;
    tr_sha256_abef = vs1;
    tr_sha256_cdgh = vd1;
    return k_end - idx + 1;
}

void ext_sha1_rev_flush_all(void) {
    u16 m = tr_sha1_rev_mask;
    tr_sha1_rev_mask = 0;
    tr_sha1_k_func = -1;
    for (int r = 0; m; r++, m >>= 1) {
        if (m & 1u)
            vrev128_32(r, r);
    }
}

static inline void sha1_ensure_rev(int r) {
    if (!(tr_sha1_rev_mask & (1u << r))) {
        vrev128_32(r, r);
        tr_sha1_rev_mask |= (u16)(1u << r);
    }
}

bool ext_sha1_commutes(const Insn *in) {
    if (!tr_opt_sha1 || tr_precise_flags || in->op != OP_EXT || in->memop)
        return false;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    switch (mnem) {
        case ZYDIS_MNEMONIC_SHA1RNDS4:
        case ZYDIS_MNEMONIC_SHA1MSG2:
        case ZYDIS_MNEMONIC_SHA1MSG1:
        case ZYDIS_MNEMONIC_SHA1NEXTE:
            return true;
        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVUPD:
        case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
            return ex->op_bytes[0] == 16 && ex->op_type[0] == EXT_OP_VEC && ex->op_type[1] == EXT_OP_VEC;
        case ZYDIS_MNEMONIC_VPXOR: case ZYDIS_MNEMONIC_VXORPS:
        case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPADDD:
            return ex->op_bytes[0] == 16 && ex->op_cnt == 3 &&
                   ex->op_type[0] == EXT_OP_VEC && ex->op_type[1] == EXT_OP_VEC && ex->op_type[2] == EXT_OP_VEC;
        default:
            return false;
    }
}

static bool ext_emit_pshufd128(int d, int s, u8 imm8, int t0);

static void ext_lanes32(int d, int src1, int src2, int imm) {
    enum { T0 = 27 };
    imm &= 0xff;
    if (src1 == src2 && ext_emit_pshufd128(d, src1, (u8)imm, T0))
        return;
    if (imm == 0x44) {
        VZIP1Q_64(d, src1, src2);
        return;
    }
    if (imm == 0xEE) {
        VZIP2Q_64(d, src1, src2);
        return;
    }
    if (imm == 0x4E) {
        VEXTQ_8(d, src1, src2, 8);
        return;
    }
    if (imm == 0x88) {
        RRR(0x4E801800u, d, src1, src2); // uzp1 .4s
        return;
    }
    if (imm == 0xDD) {
        RRR(0x4E805800u, d, src1, src2); // uzp2 .4s
        return;
    }
    if (imm == 0xE4) {
        int dst = (d == src2 && d != src1) ? T0 : d;
        vmov128(dst, src1);
        ins_elem(dst, 1, src2, 1, 8);
        vmov128(d, dst);
        return;
    }
    int tmp = (d != src1 && d != src2) ? d : T0;
    if ((imm & 0xf) == 0x4) {
        ins_elem(tmp, 0, src1, 0, 8);
    } else if ((imm & 0xf) == 0xe) {
        ins_elem(tmp, 0, src1, 1, 8);
    } else {
        ins_elem(tmp, 0, src1, imm & 3, 4);
        ins_elem(tmp, 1, src1, (imm >> 2) & 3, 4);
    }
    if ((imm >> 4) == 0x4) {
        ins_elem(tmp, 1, src2, 0, 8);
    } else if ((imm >> 4) == 0xe) {
        ins_elem(tmp, 1, src2, 1, 8);
    } else {
        ins_elem(tmp, 2, src2, (imm >> 4) & 3, 4);
        ins_elem(tmp, 3, src2, (imm >> 6) & 3, 4);
    }
    if (tmp != d)
        vmov128(d, tmp);
}

static void ext_shift_imm128(int d, int s, int esize, int kind, int n) {
    if (kind != 2 && n >= esize) {
        VEORQ(d, d, d);
        return;
    }
    if (kind == 2 && n >= esize)
        n = esize - 1;
    if (n == 0) {
        vmov128(d, s);
        return;
    }
    if (kind == 0) {
        u32 immhb = (u32)(esize + n);
        E(0x4F005400u | immhb << 16 | (u32)s << 5 | (u32)d);
    } else {
        u32 immhb = (u32)(2 * esize - n);
        E((kind == 1 ? 0x6F000400u : 0x4F000400u) | immhb << 16 | (u32)s << 5 | (u32)d);
    }
}

static void ext_shift_cnt128(int d, int s, int vcnt, int esize, int kind) {
    enum { T0 = 27 };
    u32 sz = esize == 16 ? 1 : esize == 32 ? 2 : 3;
    umov_d(S0, vcnt, 0);
    movimm(S1, (u64)esize);
    lsr_imm(1, S2, S0, esize == 16 ? 4 : esize == 32 ? 5 : 6);
    cbz(0, 1, S2, 2);
    mov_reg(1, S0, S1);
    if (kind)
        add_reg(1, 1, 0, S0, XZR, S0, 0);
    u32 imm5 = esize == 16 ? 2 : esize == 32 ? 4 : 8;
    E(0x4E000C00u | imm5 << 16 | S0 << 5 | T0);
    if (kind == 2)
        RRR(0x4E204400u | sz << 22, d, s, T0); // sshl
    else
        RRR(0x6E204400u | sz << 22, d, s, T0); // ushl
}

// Per-lane variable shifts: VPSLLVD/Q (kind=0), VPSRLVD/Q (kind=1), VPSRAVD (kind=2).
static void ext_shift_var128(int d, int s, int vcnt, int esize, int kind) {
    enum { T0 = 27, T1 = 28 };
    u32 sz = esize == 32 ? 2 : 3;
    // Clamp unsigned lane counts in vcnt to esize (32 or 64) so counts >= esize produce 0 (or sign bit for SAR).
    if (esize == 32) {
        E(0x4F010400u | T0); // movi T0.4s, #32
        RRR(0x6EA06C00u, T1, vcnt, T0); // umin v.4s, vcnt.4s, T0.4s
    } else {
        movimm(S0, 64);
        VDUPQD(T0, S0);
        // T1 = (64 > vcnt); BSL T1, vcnt, T0 selects vcnt where (64 > vcnt), else keeps T0 (64).
        RRR(0x6EE03400u, T1, T0, vcnt); // cmhi v.2d, T0.2d, vcnt.2d
        RRR(0x6E601C00u, T1, vcnt, T0); // bsl T1.16b, vcnt.16b, T0.16b
    }
    if (kind != 0)
        RR(0x6E20B800u | sz << 22, T1, T1); // neg T1.<T>, T1.<T>
    if (kind == 2)
        RRR(0x4E204400u | sz << 22, d, s, T1); // sshl
    else
        RRR(0x6E204400u | sz << 22, d, s, T1); // ushl
}

static void umov_w(int rd, int rn, int lane, int bytes) {
    int ls = log2sz(bytes);
    u32 imm5 = (u32)(lane << (ls + 1)) | (1u << ls);
    E(0x0E003C00u | imm5 << 16 | (u32)rn << 5 | (u32)rd);
}

static void ins_gpr(int vd, int lane, int rt, int bytes) {
    int ls = log2sz(bytes);
    u32 imm5 = (u32)(lane << (ls + 1)) | (1u << ls);
    E(0x4E001C00u | imm5 << 16 | (u32)rt << 5 | (u32)vd);
}

// Boolean result of VCMP*. pred bit 4 only changes exception signaling, which this engine does not raise.
static void emit_vcmp_mask(int d, int n, int s, int pred, bool isd) {
    enum { T0 = 27, T1 = 28 };
    int p = pred & 15;
    u32 sz = isd ? 1u << 22 : 0;
    u32 eq = 0x4E20E400u | sz, ge = 0x6E20E400u | sz, gt = 0x6EA0E400u | sz;
    switch (p) {
        case 0: RRR(eq, d, n, s); return;
        case 1: RRR(gt, d, s, n); return;
        case 2: RRR(ge, d, s, n); return;
        case 3:
            RRR(eq, T0, n, n);
            RRR(eq, T1, s, s);
            VANDQ(d, T0, T1);
            RR(0x6E205800u, d, d);
            return;
        case 4: RRR(eq, d, n, s); RR(0x6E205800u, d, d); return;
        case 5: RRR(gt, d, s, n); RR(0x6E205800u, d, d); return;
        case 6: RRR(ge, d, s, n); RR(0x6E205800u, d, d); return;
        case 7:
            RRR(eq, T0, n, n);
            RRR(eq, T1, s, s);
            VANDQ(d, T0, T1);
            return;
        case 8: // EQ_UQ
        case 12: // NEQ_OQ
            // Ordered and unequal iff n>s or s>n. Consume both sources
            // before writing d since either input may alias d.
            RRR(gt, T0, n, s);
            RRR(gt, d, s, n);
            VORRQ(d, d, T0);
            if (p == 8)
                RR(0x6E205800u, d, d);
            return;
        case 9: RRR(ge, d, n, s); RR(0x6E205800u, d, d); return;
        case 10: RRR(gt, d, n, s); RR(0x6E205800u, d, d); return;
        case 11: VEORQ(d, d, d); return;
        case 13: RRR(ge, d, n, s); return;
        case 14: RRR(gt, d, n, s); return;
        default:
            VEORQ(d, d, d);
            RR(0x6E205800u, d, d);
            return;
    }
}

// VPERMILPS variable: each dword's low 2 bits select a dword inside this 128-bit lane.
static void ext_permilps128(int d, int data, int ctrl) {
    enum { T0 = 27, T1 = 28, T2 = 29 };
    vmov128(T2, data);
    movimm(S0, 0x0000000300000003ULL);
    fmov_to_d(T0, S0);
    ins_x(T0, 1, S0);
    VANDQ(T1, ctrl, T0);
    ext_shift_imm128(T1, T1, 32, 0, 2); // low byte of each dword is 0, 4, 8 or 12
    movimm(S0, 0x0101010101010101ULL);
    fmov_to_d(T0, S0);
    ins_x(T0, 1, S0);
    RRR(0x4EA09C00u, T1, T1, T0); // mul.4s: splat that byte across the dword
    movimm(S0, 0x0302010003020100ULL);
    fmov_to_d(T0, S0);
    ins_x(T0, 1, S0);
    VADDQ_32(T1, T1, T0);
    RRR(0x4E000000u, d, T2, T1);
}

// VPERMILPD variable: bit 1 of each qword selects the low or high double of this lane.
static void ext_permilpd128(int d, int data, int ctrl) {
    umov_d(S0, ctrl, 0);
    umov_d(S1, ctrl, 1);
    ubfx(1, S0, S0, 1, 1);
    ubfx(1, S1, S1, 1, 1);
    umov_d(S2, data, 0);
    umov_d(S3, data, 1);
    mrs_nzcv(S4);
    add_reg(1, 1, 1, XZR, S0, XZR, 0);
    csel(1, S0, S3, S2, 1);
    add_reg(1, 1, 1, XZR, S1, XZR, 0);
    csel(1, S1, S3, S2, 1);
    msr_nzcv(S4);
    VEORQ(d, d, d);
    ins_x(d, 0, S0);
    ins_x(d, 1, S1);
}

// Pure-C ARM64 NEON lowering helpers (replacing fex_emit_ext.cpp for standalone CEngine).
static void ext_emit_permq_half(int d, int s_lo, int s_hi, u8 sel4) {
    switch (sel4 & 0xf) {
        case 0x0: VDUPQ_64(d, s_lo, 0); break;
        case 0x1: VEXTQ_8(d, s_lo, s_lo, 8); break;
        case 0x2: VZIP1Q_64(d, s_hi, s_lo); break;
        case 0x3: VEXTQ_8(d, s_hi, s_lo, 8); break;
        case 0x4: vmov128(d, s_lo); break;
        case 0x5: VDUPQ_64(d, s_lo, 1); break;
        case 0x6:
            vmov128(d, s_hi);
            ins_elem(d, 1, s_lo, 1, 8);
            break;
        case 0x7: RRR(0x4EC06800u, d, s_hi, s_lo); break; // trn2 .2d
        case 0x8: VZIP1Q_64(d, s_lo, s_hi); break;
        case 0x9: VEXTQ_8(d, s_lo, s_hi, 8); break;
        case 0xA: VDUPQ_64(d, s_hi, 0); break;
        case 0xB: VEXTQ_8(d, s_hi, s_hi, 8); break;
        case 0xC:
            vmov128(d, s_lo);
            ins_elem(d, 1, s_hi, 1, 8);
            break;
        case 0xD: RRR(0x4EC06800u, d, s_lo, s_hi); break; // trn2 .2d
        case 0xE: vmov128(d, s_hi); break;
        case 0xF: VDUPQ_64(d, s_hi, 1); break;
    }
}

static bool ext_emit_pshufd128(int d, int s, u8 imm8, int t0) {
    switch (imm8) {
        case 0xE4: vmov128(d, s); return true;
        case 0x00: case 0x55: case 0xAA: case 0xFF:
            VDUPQ_32(d, s, imm8 & 3); return true;
        case 0x44: VDUPQ_64(d, s, 0); return true;
        case 0xEE: VDUPQ_64(d, s, 1); return true;
        case 0xB1: VREV64Q_32(d, s); return true;
        case 0x4E: VEXTQ_8(d, s, s, 8); return true;
        case 0x39: VEXTQ_8(d, s, s, 4); return true;
        case 0x93: VEXTQ_8(d, s, s, 12); return true;
        case 0x50: VZIP1Q_32(d, s, s); return true;
        case 0xFA: VZIP2Q_32(d, s, s); return true;
        case 0x88: RRR(0x4E801800u, d, s, s); return true; // uzp1 .4s
        case 0xDD: RRR(0x4E805800u, d, s, s); return true; // uzp2 .4s
        case 0xA0: RRR(0x4E802800u, d, s, s); return true; // trn1 .4s
        case 0xF5: RRR(0x4E806800u, d, s, s); return true; // trn2 .4s
        case 0x1B:
            VREV64Q_32(t0, s);
            VEXTQ_8(d, t0, t0, 8);
            return true;
        case 0x11:
            VREV64Q_32(t0, s);
            VZIP1Q_64(d, t0, t0);
            return true;
        case 0xBB:
            VREV64Q_32(t0, s);
            VZIP2Q_64(d, t0, t0);
            return true;
        case 0x33:
            VEXTQ_8(t0, s, s, 4);
            VZIP2Q_64(d, t0, t0);
            return true;
        case 0x22:
            VEXTQ_8(t0, s, s, 8);
            RRR(0x4E801800u, d, t0, t0); // uzp1 .4s -> [2,0,2,0]
            return true;
        case 0x77:
            VEXTQ_8(t0, s, s, 8);
            RRR(0x4E805800u, d, t0, t0); // uzp2 .4s -> [3,1,3,1]
            return true;
        case 0x99:
            VEXTQ_8(t0, s, s, 4);
            VZIP1Q_64(d, t0, t0); // [1,2,1,2]
            return true;
        default:
            return false;
    }
}

static void ext_emit_vblend32_128(int d, int n, int s, u8 mask4, int t0) {
    mask4 &= 0xf;
    if (mask4 == 0x0) {
        vmov128(d, n);
        return;
    }
    if (mask4 == 0xF) {
        vmov128(d, s);
        return;
    }
    if (mask4 == 0x3 || mask4 == 0xC) {
        int lane64 = mask4 == 0xC ? 1 : 0;
        int dst = (d == s && d != n) ? t0 : d;
        vmov128(dst, n);
        ins_elem(dst, lane64, s, lane64, 8);
        vmov128(d, dst);
        return;
    }
    if (mask4 == 0x5) {
        VREV64Q_32(t0, s);
        RRR(0x4E806800u, d, t0, n); // trn2 .4s
        return;
    }
    if (mask4 == 0xA) {
        VREV64Q_32(t0, n);
        RRR(0x4E806800u, d, t0, s); // trn2 .4s
        return;
    }
    int dst = (d == s && d != n) ? t0 : d;
    vmov128(dst, n);
    for (int i = 0; i < 4; i++)
        if ((mask4 >> i) & 1)
            ins_elem(dst, i, s, i, 4);
    vmov128(d, dst);
}

static void ext_emit_vaes128(int d, int n, int s, bool dec, bool last, int t0, int t1) {
    E(0x4F00E400u | (u32)t0); // movi t0.16b, #0
    int work = (d == s) ? t1 : d;
    vmov128(work, n);
    if (dec) {
        RR(0x4E285800u, work, t0); // aesd
        if (!last)
            RR(0x4E287800u, work, work); // aesimc
    } else {
        RR(0x4E284800u, work, t0); // aese
        if (!last)
            RR(0x4E286800u, work, work); // aesmc
    }
    VEORQ(d, work, s);
}

static void ext_emit_vpermd_indices(int dst, int idx, int t_mask, int t_rep, int t_tmp) {
    VANDQ(dst, idx, t_mask);
    RRR(0x4E002800u, t_tmp, dst, dst); // trn1 .16b
    RRR(0x4E402800u, dst, t_tmp, t_tmp); // trn1 .8h
    E(0x4F0A5400u | (u32)dst << 5 | (u32)dst); // shl dst.16b, dst.16b, #2
    VADDQ_8(dst, dst, t_rep);
}

static void ext_emit_pmovmskb128(int rd_gpr, int src_vec, int t0) {
    RR(0x6F090400u, t0, src_vec);  // ushr t0.16b, src.16b, #7
    RR(0x6F191400u, t0, t0);       // usra t0.8h, t0.8h, #7
    RR(0x6F321400u, t0, t0);       // usra t0.4s, t0.4s, #14
    RR(0x6F641400u, t0, t0);       // usra t0.2d, t0.2d, #28
    ins_elem(t0, 1, t0, 8, 1);     // ins t0.b[1], t0.b[8]
    umov_w(rd_gpr, t0, 0, 2);      // umov w_rd, t0.h[0]
}

static void ext_emit_vpmovmskb256(int rd_gpr, int src_lo, int src_hi, int t0, int t1) {
    RR(0x6F090400u, t0, src_lo);   // ushr t0.16b, src_lo.16b, #7
    RR(0x6F090400u, t1, src_hi);   // ushr t1.16b, src_hi.16b, #7
    RR(0x6F191400u, t0, t0);       // usra t0.8h, t0.8h, #7
    RR(0x6F191400u, t1, t1);       // usra t1.8h, t1.8h, #7
    RR(0x6F321400u, t0, t0);       // usra t0.4s, t0.4s, #14
    RR(0x6F321400u, t1, t1);       // usra t1.4s, t1.4s, #14
    RR(0x6F641400u, t0, t0);       // usra t0.2d, t0.2d, #28
    RR(0x6F641400u, t1, t1);       // usra t1.2d, t1.2d, #28
    ins_elem(t0, 1, t0, 8, 1);
    ins_elem(t0, 2, t1, 0, 1);
    ins_elem(t0, 3, t1, 8, 1);
    umov_w(rd_gpr, t0, 0, 4);      // umov w_rd, t0.s[0] (full 32-bit mask!)
}

// ---- Wave 2.2: (V)PMOVMSKB + TEST/CMP 0 / TZCNT/BSF -> NEON SHRN .8b, .8h, #4 Peephole Helpers ----
// Uses only T0 (v27) and T1 (v28) as vector scratch so Tier-2 resident YMM8..15 pool {q24..26,q29..31} is untouched.
bool ext_is_pmovmskb_insn(const Insn *in, int *out_rd, int *out_src, bool *out_is256) {
    if (in->op == OP_SSE && in->sub == 0 && in->opc == 0xD7 && in->pfx == 0x66 && in->rm_reg) {
        *out_rd = in->reg;
        *out_src = in->rm;
        *out_is256 = false;
        return true;
    }
    if (in->op == OP_EXT && in->ext.mnem == ZYDIS_MNEMONIC_VPMOVMSKB && tr_avx_cap) {
        bool is256 = in->ext.op_bytes[1] == 32;
        if (is256 && !tr_avx_active)
            return false;
        *out_rd = in->ext.op_reg[0];
        *out_src = in->ext.op_reg[1];
        *out_is256 = is256;
        return true;
    }
    return false;
}

bool ext_prev_is_byte_mask_for(const Insn *prev, int src_vec, bool is256) {
    if (!prev)
        return false;
    if (!is256 && prev->op == OP_SSE && prev->pfx == 0x66 && prev->reg == (u8)src_vec) {
        if (prev->sub == 0 && (prev->opc == 0x74 || prev->opc == 0x75 || prev->opc == 0x76 ||
                               prev->opc == 0x64 || prev->opc == 0x65 || prev->opc == 0x66))
            return true;
        if (prev->sub == 3 && (prev->opc == 0x29 || prev->opc == 0x37))
            return true;
        return false;
    }
    if (prev->op == OP_EXT && prev->ext.op_cnt >= 2 &&
        prev->ext.op_type[0] == EXT_OP_VEC && prev->ext.op_reg[0] == (u8)src_vec &&
        prev->ext.op_bytes[0] == (is256 ? 32 : 16)) {
        switch (prev->ext.mnem) {
            case ZYDIS_MNEMONIC_VPCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQW:
            case ZYDIS_MNEMONIC_VPCMPEQD: case ZYDIS_MNEMONIC_VPCMPEQQ:
            case ZYDIS_MNEMONIC_VPCMPGTB: case ZYDIS_MNEMONIC_VPCMPGTW:
            case ZYDIS_MNEMONIC_VPCMPGTD: case ZYDIS_MNEMONIC_VPCMPGTQ:
                return true;
            default:
                return false;
        }
    }
    return false;
}

void ext_emit_pmovmskb_shrn_zero_test(int src_vec, bool is256, bool known_mask, int *out_hi_vreg) {
    enum { T0 = 27, T1 = 28 };
    int hi = -1;
    if (!is256) {
        if (known_mask) {
            RR(0x0F0C8400u, T0, src_vec);  // shrn v27.8b, src.8h, #4
        } else {
            RR(0x4E20A800u, T0, src_vec);  // cmlt v27.16b, src.16b, #0 (sign bit -> 0x00/0xFF)
            RR(0x0F0C8400u, T0, T0);       // shrn v27.8b, v27.8h, #4
        }
        RR(0x9E660000u, S0, T0);           // fmov x16, d27
    } else {
        u8 pin = 0;
        hi = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(src_vec, true, false, true, YMM_T1_SLOTS, &pin) : ymm_resident(src_vec);
        if (hi < 0) {
            ymm_load_hi(T1, src_vec);
            hi = T1;
        }
        VORRQ(T0, src_vec, hi);            // orr v27.16b, src_lo, src_hi (zero sign bits iff both halves zero!)
        if (!known_mask)
            RR(0x4E20A800u, T0, T0);       // cmlt v27.16b, v27.16b, #0
        RR(0x0F0C8400u, T0, T0);           // shrn v27.8b, v27.8h, #4
        RR(0x9E660000u, S0, T0);           // fmov x16, d27
    }
    if (out_hi_vreg)
        *out_hi_vreg = hi;
}

void ext_emit_pmovmskb_exact(int rd, int src_vec, bool is256, int hi_vreg) {
    enum { T0 = 27, T1 = 28 };
    if (!is256) {
        ext_emit_pmovmskb128(rd, src_vec, T0);
    } else {
        ext_emit_vpmovmskb256(rd, src_vec, hi_vreg, T0, T1);
    }
}

bool ext_try_emit_pmovmskb_tzcnt(const Insn *prev, const Insn *in0, const Insn *in1, bool in0_is_target, int live1) {
    if (!tr_opt_pmovmskb_shrn || tr_precise_flags || tr_is_fp_trap() || live1 != 0)
        return false;
    int rd = -1, src = -1;
    bool is256 = false;
    if (!ext_is_pmovmskb_insn(in0, &rd, &src, &is256))
        return false;
    if ((in1->op != OP_TZCNT && in1->op != OP_BSF) || !in1->rm_reg || in1->high_rm || in1->high_reg)
        return false;
    if ((in1->sz != 4 && in1->sz != 8) || in1->rm != (u8)rd || in1->reg != (u8)rd)
        return false;
    bool known_mask = !in0_is_target && ext_prev_is_byte_mask_for(prev, src, is256);
    if (!is256) {
        ext_emit_pmovmskb_shrn_zero_test(src, false, known_mask, NULL);
        // S0 has 16 4-bit nibbles (0xF per set byte bit 7, 0x0 per clear): ctz(S0) >> 2 == exact LSB index!
        if (tr_has_isa_cssc) {
            ctz(1, S1, S0);
        } else {
            rbit(1, S1, S0);
            clz(1, S1, S1);
        }
        lsr_imm(1, S1, S1, 2);
        add_imm(1, 1, 1, XZR, S0, 0); // cmp x16, #0 (live1 == 0)
        if (in1->op == OP_TZCNT && tr_has_tzcnt) {
            movimm(S2, in1->sz == 8 ? 64 : 32);
            csel(in1->sz == 8, rd, S2, S1, 0); // eq -> 32/64, ne -> ctz>>2
        } else {
            csel(in1->sz == 8, rd, XZR, S1, 0); // eq -> 0 (matches pmovmskb=0 preserved by bsf)
        }
        return true;
    }
    // 256-bit VPMOVMSKB + TZCNT/BSF: SHRN low 16B into S0, high 16B into S1 (T0/T1 only, preserves all 6 YMM slots).
    enum { T0 = 27, T1 = 28 };
    if (known_mask) {
        RR(0x0F0C8400u, T0, src);
    } else {
        RR(0x4E20A800u, T0, src);
        RR(0x0F0C8400u, T0, T0);
    }
    RR(0x9E660000u, S0, T0);
    u8 pin = 0;
    int hi = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(src, true, false, true, YMM_T1_SLOTS, &pin) : ymm_resident(src);
    if (hi < 0) {
        ymm_load_hi(T1, src);
        hi = T1;
    }
    if (known_mask) {
        RR(0x0F0C8400u, T1, hi);
    } else {
        RR(0x4E20A800u, T1, hi);
        RR(0x0F0C8400u, T1, T1);
    }
    RR(0x9E660000u, S1, T1);
    if (tr_has_isa_cssc) {
        ctz(1, S2, S0);
        ctz(1, S3, S1);
    } else {
        rbit(1, S2, S0);
        clz(1, S2, S2);
        rbit(1, S3, S1);
        clz(1, S3, S3);
    }
    lsr_imm(1, S2, S2, 2);
    lsr_imm(1, S3, S3, 2);
    add_imm(1, 0, 0, S3, S3, 16);
    add_imm(1, 1, 1, XZR, S0, 0);
    csel(1, S2, S2, S3, 1); // S2 = (S0 != 0) ? lo_idx : hi_idx (32 if both zero)
    if (in1->op == OP_TZCNT && tr_has_tzcnt) {
        if (in1->sz == 4) {
            mov_reg(0, rd, S2);
        } else {
            logic_reg(1, 1, 0, S0, S0, S1);
            add_imm(1, 1, 1, XZR, S0, 0);
            movimm(S3, 64);
            csel(1, rd, S2, S3, 1);
        }
    } else {
        logic_reg(1, 1, 0, S0, S0, S1);
        add_imm(1, 1, 1, XZR, S0, 0);
        csel(in1->sz == 8, rd, S2, XZR, 1);
    }
    return true;
}

// Executes one 128-bit lane operation: vd = op(vn, vm, vc, imm).
// Uses only T0=27, T1=28, T2=29 as internal vector scratch so caller's V_S0(24), V_S1(25), V_S2(26), V_MEM(30) are untouched.
// Single 128-bit lane bytewise GF(2^8) multiplicative inverse mod 0x11B (inv(0) = 0) via 4x 64-byte TBL4/TBX4
// from EL0 read-only OFF_CONST_GF2P8_INV. Uses {V_S0(24), V_S1(25), V_S2(26), 27(27)} and S0.
// Caller guarantees dst, src, idx_tmp are pairwise distinct and all outside 24..27.
static void emit_gf2p8inv_lane(int dst, int src, int idx_tmp) {
    _Static_assert(V_S0 == 24 && V_S1 == 25 && V_S2 == 26,
                   "GFNI TBL4 requires v24..v27 to be consecutive");
    movimm(S0, PRIV_VA + OFF_CONST_GF2P8_INV);
    for (int chunk = 0; chunk < 4; chunk++) {
        u32 off0 = (u32)(chunk * 4);       // scaled by 16 bytes (0, 64, 128, 192)
        u32 off1 = (u32)(chunk * 4 + 2);   // scaled by 16 bytes (32, 96, 160, 224)
        if (chunk > 0) {
            E(0x4F02E400u | V_S0); // movi v24.16b, #64
            RRR(0x6E208400u, idx_tmp, chunk == 1 ? src : idx_tmp, V_S0); // sub idx_tmp.16b, prev, #64
        }
        E(0xAD400000u | (off0 << 15) | ((u32)V_S1 << 10) | ((u32)S0 << 5) | (u32)V_S0); // ldp q24, q25, [S0, #off]
        E(0xAD400000u | (off1 << 15) | ((u32)27 << 10) | ((u32)S0 << 5) | (u32)V_S2); // ldp q26, q27, [S0, #off+32]
        RRR(chunk == 0 ? 0x4E006000u : 0x4E007000u, dst, V_S0, chunk == 0 ? src : idx_tmp); // tbl / tbx {v24..v27}
    }
}

static void emit_lane128_op(ZydisMnemonic m, int d, int n, int s, int c, int imm, bool has_imm) {
    enum { T0 = 27, T1 = 28, T2 = 29 };
    switch (m) {
        // FP packed arithmetic
        case ZYDIS_MNEMONIC_VADDPS:  RRR(0x4E20D400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VADDPD:  RRR(0x4E60D400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VSUBPS:  RRR(0x4EA0D400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VSUBPD:  RRR(0x4EE0D400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VMULPS:  RRR(0x6E20DC00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VMULPD:  RRR(0x6E60DC00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VDIVPS:  RRR(0x6E20FC00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VDIVPD:  RRR(0x6E60FC00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VMINPS:
            if (tr_fpcr_merges_scalar) RRR(0x4EA0F400u, d, n, s);
            else { RRR(0x6EA0E400u, T0, s, n); RRR(0x6E601C00u, T0, n, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VMINPD:
            if (tr_fpcr_merges_scalar) RRR(0x4EE0F400u, d, n, s);
            else { RRR(0x6EE0E400u, T0, s, n); RRR(0x6E601C00u, T0, n, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VMAXPS:
            if (tr_fpcr_merges_scalar) RRR(0x4E20F400u, d, n, s);
            else { RRR(0x6EA0E400u, T0, n, s); RRR(0x6E601C00u, T0, n, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VMAXPD:
            if (tr_fpcr_merges_scalar) RRR(0x4E60F400u, d, n, s);
            else { RRR(0x6EE0E400u, T0, n, s); RRR(0x6E601C00u, T0, n, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VSQRTPS: RR(0x6EA1F800u, d, n); return;
        case ZYDIS_MNEMONIC_VSQRTPD: RR(0x6EE1F800u, d, n); return;
        case ZYDIS_MNEMONIC_VRSQRTPS:
        case ZYDIS_MNEMONIC_VRCPPS:
            emit_recip(d, n, m == ZYDIS_MNEMONIC_VRSQRTPS, false);
            return;

        // Bitwise logical
        case ZYDIS_MNEMONIC_VANDPS:
        case ZYDIS_MNEMONIC_VANDPD:
        case ZYDIS_MNEMONIC_VPAND:
            VANDQ(d, n, s);
            return;
        case ZYDIS_MNEMONIC_VORPS:
        case ZYDIS_MNEMONIC_VORPD:
        case ZYDIS_MNEMONIC_VPOR:
            VORRQ(d, n, s);
            return;
        case ZYDIS_MNEMONIC_VXORPS:
        case ZYDIS_MNEMONIC_VXORPD:
        case ZYDIS_MNEMONIC_VPXOR:
            VEORQ(d, n, s);
            return;
        case ZYDIS_MNEMONIC_VANDNPS:
        case ZYDIS_MNEMONIC_VANDNPD:
        case ZYDIS_MNEMONIC_VPANDN:
            VBICQ(d, s, n); // ~n & s
            return;

        // Integer add / sub / sat / avg / min / max / abs / sign / cmp
        case ZYDIS_MNEMONIC_VPADDB:   VADDQ_8(d, n, s); return;
        case ZYDIS_MNEMONIC_VPADDW:   VADDQ_16(d, n, s); return;
        case ZYDIS_MNEMONIC_VPADDD:   VADDQ_32(d, n, s); return;
        case ZYDIS_MNEMONIC_VPADDQ:   VADDQ_64(d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBB:   VSUBQ_8(d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBW:   VSUBQ_16(d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBD:   VSUBQ_32(d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBQ:   VSUBQ_64(d, n, s); return;
        case ZYDIS_MNEMONIC_VPADDSB:  RRR(0x4E200C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPADDSW:  RRR(0x4E600C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPADDUSB: RRR(0x6E200C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPADDUSW: RRR(0x6E600C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBSB:  RRR(0x4E202C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBSW:  RRR(0x4E602C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBUSB: RRR(0x6E202C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPSUBUSW: RRR(0x6E602C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPAVGB:   RRR(0x6E201400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPAVGW:   RRR(0x6E601400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMINSB:  RRR(0x4E206C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMINSW:  RRR(0x4E606C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMINSD:  RRR(0x4EA06C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMAXSB:  RRR(0x4E206400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMAXSW:  RRR(0x4E606400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMAXSD:  RRR(0x4EA06400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMINUB:  RRR(0x6E206C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMINUW:  RRR(0x6E606C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMINUD:  RRR(0x6EA06C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMAXUB:  RRR(0x6E206400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMAXUW:  RRR(0x6E606400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMAXUD:  RRR(0x6EA06400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPABSB:   RR(0x4E20B800u, d, n); return;
        case ZYDIS_MNEMONIC_VPABSW:   RR(0x4E60B800u, d, n); return;
        case ZYDIS_MNEMONIC_VPABSD:   RR(0x4EA0B800u, d, n); return;
        case ZYDIS_MNEMONIC_VPSIGNB:
        case ZYDIS_MNEMONIC_VPSIGNW:
        case ZYDIS_MNEMONIC_VPSIGND: {
            u32 sz = m == ZYDIS_MNEMONIC_VPSIGNB ? 0 : m == ZYDIS_MNEMONIC_VPSIGNW ? 1 : 2;
            RR(0x6E20B800u | sz << 22, T0, n); // neg
            RR(0x4E20A800u | sz << 22, T1, s); // cmlt #0
            vmov128(T2, n);
            RRR(0x6EA01C00u, T2, T0, T1);      // bit
            RR(0x4E209800u | sz << 22, T1, s); // cmeq #0
            RRR(0x4E601C00u, d, T2, T1);       // bic
            return;
        }
        case ZYDIS_MNEMONIC_VPCMPEQB: RRR(0x6E208C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPCMPEQW: RRR(0x6E608C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPCMPEQD: RRR(0x6EA08C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPCMPEQQ: RRR(0x6EE08C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPCMPGTB: RRR(0x4E203400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPCMPGTW: RRR(0x4E603400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPCMPGTD: RRR(0x4EA03400u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPCMPGTQ: RRR(0x4EE03400u, d, n, s); return;

        // Multiplies
        case ZYDIS_MNEMONIC_VPMULLW:  RRR(0x4E609C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMULLD:  RRR(0x4EA09C00u, d, n, s); return;
        case ZYDIS_MNEMONIC_VPMULHUW:
        case ZYDIS_MNEMONIC_VPMULHW: {
            bool uns = m == ZYDIS_MNEMONIC_VPMULHUW;
            RRR(uns ? 0x2E60C000u : 0x0E60C000u, T0, n, s);
            RRR(uns ? 0x6E60C000u : 0x4E60C000u, T1, n, s);
            RRR(0x4E405800u, d, T0, T1); // uzp2 .8h
            return;
        }
        case ZYDIS_MNEMONIC_VPMULHRSW:
            RRR(0x0E60C000u, T0, n, s);
            RRR(0x4E60C000u, T1, n, s);
            E(0x4F002400u | 49u << 16 | T0 << 5 | T0);
            E(0x4F002400u | 49u << 16 | T1 << 5 | T1);
            RRR(0x4E401800u, d, T0, T1);
            return;
        case ZYDIS_MNEMONIC_VPMULUDQ:
            RR(0x0EA12800u, T0, n);
            RR(0x0EA12800u, T1, s);
            RRR(0x2EA0C000u, d, T0, T1);
            return;
        case ZYDIS_MNEMONIC_VPMULDQ:
            RR(0x0EA12800u, T0, n);
            RR(0x0EA12800u, T1, s);
            RRR(0x0EA0C000u, d, T0, T1);
            return;
        case ZYDIS_MNEMONIC_VPMADDWD:
            RRR(0x0E60C000u, T0, n, s);
            RRR(0x4E60C000u, T1, n, s);
            RRR(0x4EA0BC00u, d, T0, T1);
            return;
        case ZYDIS_MNEMONIC_VPMADDUBSW:
            if (tr_has_isa_i8mm && d != s) {
                // FEAT_I8MM USDOT with dst as even-pair accumulator; uses only T0(v27), T1(v28).
                // Safe for d != n && d != s, d == n && d != s, and n == s (avoids T2/v29 and GPR roundtrip).
                E(0x4F07C7E0u | T0);               // movi  T0.4s, #0xff, msl #8 (0x0000FFFF x4)
                RRR(0x4E201C00u, T1, n, T0);       // and   T1.16b, n.16b, T0.16b (even byte pairs)
                RRR(0x4E601C00u, T0, n, T0);       // bic   T0.16b, n.16b, T0.16b (odd byte pairs)
                E(0x4F00E400u | (u32)d);           // movi  d.16b, #0
                RRR(0x4E809C00u, d, T1, s);        // usdot d.4s, T1.16b, s.16b
                E(0x4F00E400u | T1);               // movi  T1.16b, #0
                RRR(0x4E809C00u, T1, T0, s);       // usdot T1.4s, T0.16b, s.16b
                RR(0x0E614800u, d, d);             // sqxtn d.4h, d.4s
                RR(0x0E614800u, T1, T1);           // sqxtn T1.4h, T1.4s
                RRR(0x4E403800u, d, d, T1);        // zip1  d.8h, d.8h, T1.8h
            } else if (d != n && d != s) {
                // 9 insns, uses only T0(v27), T1(v28), d — NEVER clobbers T2(v29), preserving YMM8..15 cache!
                RR(0x2F08A400u, T0, n);       // ushll  T0.8h, n.8b, #0
                RR(0x0F08A400u, T1, s);       // sshll  T1.8h, s.8b, #0
                RRR(0x4E609C00u, d, T0, T1);  // mul    d.8h, T0.8h, T1.8h
                RR(0x6F08A400u, T0, n);       // ushll2 T0.8h, n.16b, #0
                RR(0x4F08A400u, T1, s);       // sshll2 T1.8h, s.16b, #0
                RRR(0x4E609C00u, T0, T0, T1); // mul    T0.8h, T0.8h, T1.8h
                RRR(0x4E401800u, T1, d, T0);  // uzp1   T1.8h, d.8h, T0.8h
                RRR(0x4E405800u, T0, d, T0);  // uzp2   T0.8h, d.8h, T0.8h
                RRR(0x4E600C00u, d, T1, T0);  // sqadd  d.8h, T1.8h, T0.8h
            } else {
                // Aliasing (d == n || d == s): avoids T2(v29) by parking low 4x i16 in GPR S0.
                RR(0x2F08A400u, T0, n);       // ushll  T0.8h, n.8b, #0
                RR(0x0F08A400u, T1, s);       // sshll  T1.8h, s.8b, #0
                RRR(0x4E609C00u, T0, T0, T1); // mul    T0.8h, T0.8h, T1.8h
                RRR(0x4E401800u, T1, T0, T0); // uzp1   T1.8h, T0.8h, T0.8h
                RRR(0x4E405800u, T0, T0, T0); // uzp2   T0.8h, T0.8h, T0.8h
                RRR(0x0E600C00u, T0, T1, T0); // sqadd  T0.4h, T1.4h, T0.4h
                RR(0x9E660000u, S0, T0);      // fmov   x16, d27
                RR(0x6F08A400u, T0, n);       // ushll2 T0.8h, n.16b, #0
                RR(0x4F08A400u, T1, s);       // sshll2 T1.8h, s.16b, #0
                RRR(0x4E609C00u, T0, T0, T1); // mul    T0.8h, T0.8h, T1.8h
                RRR(0x4E401800u, T1, T0, T0); // uzp1   T1.8h, T0.8h, T0.8h
                RRR(0x4E405800u, T0, T0, T0); // uzp2   T0.8h, T0.8h, T0.8h
                RRR(0x4E600C00u, d, T1, T0);  // sqadd  d.8h, T1.8h, T0.8h (lanes 4..7 in both halves)
                ins_x(d, 0, S0);              // mov    d.d[0], x16
            }
            return;

        // Shuffles / unpacks / packs / alignr
        case ZYDIS_MNEMONIC_VPSHUFB:
            E(0x4F04E400u | 15 << 5 | T0); // movi v27.16b, #0x8f
            VANDQ(T0, s, T0);
            E(0x4E000000u | T0 << 16 | n << 5 | d); // tbl d.16b, {n.16b}, T0.16b
            return;
        case ZYDIS_MNEMONIC_VPSHUFD:
            if (!ext_emit_pshufd128(d, n, (u8)imm, T0))
                ext_lanes32(d, n, n, imm);
            return;
        case ZYDIS_MNEMONIC_VPSHUFHW:
        case ZYDIS_MNEMONIC_VPSHUFLW: {
            bool hi = m == ZYDIS_MNEMONIC_VPSHUFHW;
            int im = imm & 0xff;
            if (im == 0xE4) {
                vmov128(d, n);
                return;
            }
            if (im == 0x00 || im == 0x55 || im == 0xAA || im == 0xFF) {
                int k = (hi ? 4 : 0) + (im & 3);
                E(0x4E020400u | (u32)k << 18 | (u32)n << 5 | T0); // dup T0.8h, n.h[k]
                ins_elem(T0, hi ? 0 : 1, n, hi ? 0 : 1, 8);
                vmov128(d, T0);
                return;
            }
            if (im == 0x1B || im == 0xB1 || im == 0x4E) {
                u32 rev = im == 0x1B ? 0x4E600800u : im == 0xB1 ? 0x6E600800u : 0x4EA00800u;
                RR(rev, T0, n);
                ins_elem(T0, hi ? 0 : 1, n, hi ? 0 : 1, 8);
                vmov128(d, T0);
                return;
            }
            int base = hi ? 4 : 0;
            ins_elem(T0, hi ? 0 : 1, n, hi ? 0 : 1, 8);
            for (int i = 0; i < 4; i++)
                ins_elem(T0, base + i, n, base + ((im >> (2 * i)) & 3), 2);
            vmov128(d, T0);
            return;
        }
        case ZYDIS_MNEMONIC_VSHUFPS:
            ext_lanes32(d, n, s, imm);
            return;
        case ZYDIS_MNEMONIC_VSHUFPD: {
            int im = imm & 3;
            if (im == 0) {
                VZIP1Q_64(d, n, s);
            } else if (im == 3) {
                VZIP2Q_64(d, n, s);
            } else if (im == 1) {
                VEXTQ_8(d, n, s, 8);
            } else {
                int dst = (d == s && d != n) ? T0 : d;
                vmov128(dst, n);
                ins_elem(dst, 1, s, 1, 8);
                vmov128(d, dst);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VPUNPCKLBW:  VZIP1Q_8(d, n, s); return;
        case ZYDIS_MNEMONIC_VPUNPCKLWD:  VZIP1Q_16(d, n, s); return;
        case ZYDIS_MNEMONIC_VPUNPCKLDQ:
        case ZYDIS_MNEMONIC_VUNPCKLPS:   VZIP1Q_32(d, n, s); return;
        case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
        case ZYDIS_MNEMONIC_VUNPCKLPD:   VZIP1Q_64(d, n, s); return;
        case ZYDIS_MNEMONIC_VPUNPCKHBW:  VZIP2Q_8(d, n, s); return;
        case ZYDIS_MNEMONIC_VPUNPCKHWD:  VZIP2Q_16(d, n, s); return;
        case ZYDIS_MNEMONIC_VPUNPCKHDQ:
        case ZYDIS_MNEMONIC_VUNPCKHPS:   VZIP2Q_32(d, n, s); return;
        case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
        case ZYDIS_MNEMONIC_VUNPCKHPD:   VZIP2Q_64(d, n, s); return;
        case ZYDIS_MNEMONIC_VPACKSSWB:
            if (d != s) { RR(0x0E214800u, d, n); RR(0x4E214800u, d, s); }
            else { RR(0x0E214800u, T0, n); RR(0x4E214800u, T0, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VPACKSSDW:
            if (d != s) { RR(0x0E614800u, d, n); RR(0x4E614800u, d, s); }
            else { RR(0x0E614800u, T0, n); RR(0x4E614800u, T0, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VPACKUSWB:
            if (d != s) { RR(0x2E212800u, d, n); RR(0x6E212800u, d, s); }
            else { RR(0x2E212800u, T0, n); RR(0x6E212800u, T0, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VPACKUSDW:
            if (d != s) { RR(0x2E612800u, d, n); RR(0x6E612800u, d, s); }
            else { RR(0x2E612800u, T0, n); RR(0x6E612800u, T0, s); vmov128(d, T0); }
            return;
        case ZYDIS_MNEMONIC_VPALIGNR: {
            int k = imm & 0xff;
            if (k >= 32) {
                VEORQ(d, d, d);
            } else if (k >= 16) {
                VEORQ(T0, T0, T0);
                if (k == 16)
                    vmov128(d, n);
                else
                    VEXTQ_8(d, n, T0, k - 16);
            } else if (k == 0) {
                vmov128(d, s);
            } else {
                VEXTQ_8(d, s, n, k);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VPSLLDQ:
        case ZYDIS_MNEMONIC_VPSRLDQ: {
            int k = imm & 0xff;
            if (k > 15) {
                VEORQ(d, d, d);
                return;
            }
            if (k == 0) {
                vmov128(d, n);
                return;
            }
            VEORQ(T0, T0, T0);
            if (m == ZYDIS_MNEMONIC_VPSRLDQ)
                VEXTQ_8(d, n, T0, k);
            else
                VEXTQ_8(d, T0, n, 16 - k);
            return;
        }

        // Shifts (immediate, register count, and variable per-lane)
        case ZYDIS_MNEMONIC_VPSLLW:
        case ZYDIS_MNEMONIC_VPSLLD:
        case ZYDIS_MNEMONIC_VPSLLQ:
        case ZYDIS_MNEMONIC_VPSRLW:
        case ZYDIS_MNEMONIC_VPSRLD:
        case ZYDIS_MNEMONIC_VPSRLQ:
        case ZYDIS_MNEMONIC_VPSRAW:
        case ZYDIS_MNEMONIC_VPSRAD: {
            int esize = (m == ZYDIS_MNEMONIC_VPSLLW || m == ZYDIS_MNEMONIC_VPSRLW || m == ZYDIS_MNEMONIC_VPSRAW) ? 16 :
                        (m == ZYDIS_MNEMONIC_VPSLLD || m == ZYDIS_MNEMONIC_VPSRLD || m == ZYDIS_MNEMONIC_VPSRAD) ? 32 : 64;
            int kind = (m == ZYDIS_MNEMONIC_VPSLLW || m == ZYDIS_MNEMONIC_VPSLLD || m == ZYDIS_MNEMONIC_VPSLLQ) ? 0 :
                       (m == ZYDIS_MNEMONIC_VPSRLW || m == ZYDIS_MNEMONIC_VPSRLD || m == ZYDIS_MNEMONIC_VPSRLQ) ? 1 : 2;
            if (has_imm)
                ext_shift_imm128(d, n, esize, kind, imm & 0xff);
            else
                ext_shift_cnt128(d, n, s, esize, kind);
            return;
        }
        case ZYDIS_MNEMONIC_VPSLLVD: ext_shift_var128(d, n, s, 32, 0); return;
        case ZYDIS_MNEMONIC_VPSLLVQ: ext_shift_var128(d, n, s, 64, 0); return;
        case ZYDIS_MNEMONIC_VPSRLVD: ext_shift_var128(d, n, s, 32, 1); return;
        case ZYDIS_MNEMONIC_VPSRLVQ: ext_shift_var128(d, n, s, 64, 1); return;
        case ZYDIS_MNEMONIC_VPSRAVD: ext_shift_var128(d, n, s, 32, 2); return;

        // Blends
        case ZYDIS_MNEMONIC_VBLENDPS:
            ext_emit_vblend32_128(d, n, s, (u8)imm, T0);
            return;
        case ZYDIS_MNEMONIC_VPBLENDW:
        case ZYDIS_MNEMONIC_VBLENDPD: {
            int bytes = m == ZYDIS_MNEMONIC_VPBLENDW ? 2 : 8;
            int lanes = 16 / bytes;
            int mask = imm & ((1 << lanes) - 1);
            if (mask == 0) {
                vmov128(d, n);
                return;
            }
            if (mask == (1 << lanes) - 1) {
                vmov128(d, s);
                return;
            }
            if (bytes == 2) {
                if (mask == 0x0F || mask == 0xF0) {
                    int lane64 = mask == 0xF0 ? 1 : 0;
                    int dst = (d == s && d != n) ? T0 : d;
                    vmov128(dst, n);
                    ins_elem(dst, lane64, s, lane64, 8);
                    vmov128(d, dst);
                    return;
                }
                if (mask == 0x55) {
                    RR(0x6E600800u, T0, s);         // rev32 .8h
                    RRR(0x4E406800u, d, T0, n);     // trn2 .8h
                    return;
                }
                if (mask == 0xAA) {
                    RR(0x6E600800u, T0, n);         // rev32 .8h
                    RRR(0x4E406800u, d, T0, s);     // trn2 .8h
                    return;
                }
                if (mask == 0x33 || mask == 0xCC) {
                    ext_emit_vblend32_128(d, n, s, mask == 0x33 ? 0x5 : 0xA, T0);
                    return;
                }
                if (((mask & 0x55) << 1) == (mask & 0xAA)) {
                    u8 m4 = (u8)((mask & 1) | ((mask >> 1) & 2) | ((mask >> 2) & 4) | ((mask >> 3) & 8));
                    ext_emit_vblend32_128(d, n, s, m4, T0);
                    return;
                }
            }
            int s_cnt = __builtin_popcount((unsigned)mask);
            bool use_n = (lanes - s_cnt) >= s_cnt;
            int base_v = use_n ? n : s, patch_v = use_n ? s : n;
            int dst = (d == patch_v && d != base_v) ? T0 : d;
            vmov128(dst, base_v);
            for (int i = 0; i < lanes; i++) {
                bool from_s = (mask >> i) & 1;
                if (from_s == use_n)
                    ins_elem(dst, i, patch_v, i, bytes);
            }
            vmov128(d, dst);
            return;
        }
        case ZYDIS_MNEMONIC_VPBLENDVB:
        case ZYDIS_MNEMONIC_VBLENDVPS:
        case ZYDIS_MNEMONIC_VBLENDVPD: {
            // Sign bit selects s, else n. BSL/BIT/BIF read the mask as a full bit mask, so CMLT #0 first.
            u32 cmlt = m == ZYDIS_MNEMONIC_VPBLENDVB ? 0x4E20A800u : m == ZYDIS_MNEMONIC_VBLENDVPS ? 0x4EA0A800u : 0x4EE0A800u;
            if (d != n && d != s) {
                RR(cmlt, d, c);                  // d = mask
                RRR(0x6E601C00u, d, s, n);       // bsl d, s, n
            } else if (d == n) {
                RR(cmlt, T0, c);
                RRR(0x6EA01C00u, d, s, T0);      // bit d, s, mask: keep d where the mask bit is 0
            } else {
                RR(cmlt, T0, c);
                RRR(0x6EE01C00u, d, n, T0);      // bif d, n, mask: keep d where the mask bit is 1
            }
            return;
        }

        // Horizontal add/sub & addsub & round & cmpps/pd & movdup
        case ZYDIS_MNEMONIC_VHADDPS:
        case ZYDIS_MNEMONIC_VHADDPD: {
            u32 fsz = m == ZYDIS_MNEMONIC_VHADDPD ? 1u << 22 : 0;
            RRR(0x6E20D400u | fsz, d, n, s);
            return;
        }
        case ZYDIS_MNEMONIC_VHSUBPS:
        case ZYDIS_MNEMONIC_VHSUBPD: {
            u32 fsz = m == ZYDIS_MNEMONIC_VHSUBPD ? 1u << 22 : 0;
            u32 zsz = m == ZYDIS_MNEMONIC_VHSUBPD ? 3u << 22 : 2u << 22;
            RRR(0x4E001800u | zsz, T0, n, s);
            RRR(0x4E005800u | zsz, T1, n, s);
            RRR(0x4EA0D400u | fsz, d, T0, T1);
            return;
        }
        case ZYDIS_MNEMONIC_VPHADDW:
        case ZYDIS_MNEMONIC_VPHADDD: {
            u32 sz = m == ZYDIS_MNEMONIC_VPHADDW ? 1 : 2;
            RRR(0x4E20BC00u | sz << 22, d, n, s);
            return;
        }
        case ZYDIS_MNEMONIC_VPHADDSW:
        case ZYDIS_MNEMONIC_VPHSUBW:
        case ZYDIS_MNEMONIC_VPHSUBD:
        case ZYDIS_MNEMONIC_VPHSUBSW: {
            u32 sz = m == ZYDIS_MNEMONIC_VPHSUBD ? 2 : 1;
            RRR(0x4E001800u | sz << 22, T0, n, s);
            RRR(0x4E005800u | sz << 22, T1, n, s);
            if (m == ZYDIS_MNEMONIC_VPHADDSW)
                RRR(0x4E200C00u | sz << 22, d, T0, T1);
            else if (m == ZYDIS_MNEMONIC_VPHSUBSW)
                RRR(0x4E202C00u | sz << 22, d, T0, T1);
            else
                RRR(0x6E208400u | sz << 22, d, T0, T1);
            return;
        }
        case ZYDIS_MNEMONIC_VADDSUBPS:
        case ZYDIS_MNEMONIC_VADDSUBPD: {
            bool isd = m == ZYDIS_MNEMONIC_VADDSUBPD;
            if (!tr_precise_flags) {
                if (isd) {
                    RRR(0x4EE0D400u, T0, n, s); // fsub .2d
                    RRR(0x4E60D400u, T1, n, s); // fadd .2d
                    ins_elem(T0, 1, T1, 1, 8);
                    vmov128(d, T0);
                } else {
                    RRR(0x4EA0D400u, T0, n, s); // fsub .4s
                    RRR(0x4E20D400u, T1, n, s); // fadd .4s
                    RR(0x4EA00800u, T0, T0);    // rev64 .4s
                    RRR(0x4E806800u, d, T0, T1); // trn2 .4s
                }
                return;
            }
            int bytes = isd ? 8 : 4, lanes = 16 / bytes;
            u32 ftype = isd ? 1u << 22 : 0;
            for (int i = 0; i < lanes; i++) {
                ins_elem(T0, 0, n, i, bytes);
                ins_elem(T1, 0, s, i, bytes);
                RRR((i & 1 ? 0x1E202800u : 0x1E203800u) | ftype, T0, T0, T1);
                ins_elem(T2, i, T0, 0, bytes);
            }
            vmov128(d, T2);
            return;
        }
        case ZYDIS_MNEMONIC_VROUNDPS:
        case ZYDIS_MNEMONIC_VROUNDPD: {
            static const u32 fixed[4] = {0, 2, 1, 3};
            static const u32 packed[8] = {0x4E218800u, 0x4EA18800u, 0x4E219800u, 0x4EA19800u, 0, 0, 0x6E219800u, 0x6EA19800u};
            u32 rmode = (imm & 4) ? ((imm & 8) ? 7 : 6) : fixed[imm & 3];
            bool dbl = m == ZYDIS_MNEMONIC_VROUNDPD;
            // Fixed-mode FRINT does not set IXC. Mirror SSE ROUNDPS/PD
            // by using FRINTX for its flags before the actual round.
            if (!(imm & 12))
                RR(packed[6] | (dbl ? 1u << 22 : 0), T0, n);
            RR(packed[rmode] | (dbl ? 1u << 22 : 0), d, n);
            return;
        }
        case ZYDIS_MNEMONIC_VCMPPS:
        case ZYDIS_MNEMONIC_VCMPPD:
            emit_vcmp_mask(d, n, s, imm, m == ZYDIS_MNEMONIC_VCMPPD);
            return;
        case ZYDIS_MNEMONIC_VPERMILPS:
            if (has_imm) {
                if (!ext_emit_pshufd128(d, n, (u8)imm, T0))
                    ext_lanes32(d, n, n, imm);
            } else {
                ext_permilps128(d, n, s);
            }
            return;
        case ZYDIS_MNEMONIC_VPERMILPD:
            if (has_imm) {
                int im = imm & 3;
                if (im == 0) VDUPQ_64(d, n, 0);
                else if (im == 3) VDUPQ_64(d, n, 1);
                else if (im == 1) VEXTQ_8(d, n, n, 8);
                else vmov128(d, n);
            } else {
                ext_permilpd128(d, n, s);
            }
            return;
        case ZYDIS_MNEMONIC_VPSADBW:
            RRR(0x6E207400u, T0, n, s);
            RR(0x6E202800u, T0, T0);
            RR(0x6E602800u, T0, T0);
            RR(0x6EA02800u, d, T0);
            return;
        case ZYDIS_MNEMONIC_VMOVSLDUP:
            RRR(0x4E802800u, d, n, n); // trn1 .4s
            return;
        case ZYDIS_MNEMONIC_VMOVSHDUP:
            RRR(0x4E806800u, d, n, n); // trn2 .4s
            return;
        case ZYDIS_MNEMONIC_VMOVDDUP:
            VDUPQ_64(d, n, 0);
            return;

        // VEX AES-NI & VPCLMULQDQ
        case ZYDIS_MNEMONIC_VAESIMC:
            AESIMC(d, n);
            return;
        case ZYDIS_MNEMONIC_VAESENC:
        case ZYDIS_MNEMONIC_VAESENCLAST:
        case ZYDIS_MNEMONIC_VAESDEC:
        case ZYDIS_MNEMONIC_VAESDECLAST: {
            bool dec = m == ZYDIS_MNEMONIC_VAESDEC || m == ZYDIS_MNEMONIC_VAESDECLAST;
            bool last = m == ZYDIS_MNEMONIC_VAESENCLAST || m == ZYDIS_MNEMONIC_VAESDECLAST;
            ext_emit_vaes128(d, n, s, dec, last, T0, T1);
            return;
        }
        case ZYDIS_MNEMONIC_VAESKEYGENASSIST:
            VEORQ(T0, T0, T0);
            vmov128(T1, n);
            AESE(T1, T0);
            movimm(S0, 0x040B0E010B0E0104ULL);
            fmov_to_d(T2, S0);
            movimm(S0, 0x0C0306090306090CULL);
            ins_x(T2, 1, S0);
            RRR(0x4E000000u, d, T1, T2); // tbl
            movimm(S0, (u64)(imm & 0xff) << 32);
            fmov_to_d(T0, S0);
            ins_x(T0, 1, S0);
            VEORQ(d, d, T0);
            return;
        case ZYDIS_MNEMONIC_VPCLMULQDQ:
            ins_elem(T0, 0, n, imm & 1, 8);
            ins_elem(T1, 0, s, (imm >> 4) & 1, 8);
            RRR(0x0EE0E000u, d, T0, T1);
            return;
        case ZYDIS_MNEMONIC_VGF2P8MULB:
        case ZYDIS_MNEMONIC_VGF2P8AFFINEQB:
        case ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB: {
            // Helper uses v24..v27 (mul/affine scratch) and v29,v31 (inverse); leaves v30 (V_MEM) untouched.
            if (m == ZYDIS_MNEMONIC_VGF2P8MULB) {
                RRR(0x0E20E000u, V_S0, n, s);          // pmull  V_S0.8h, n.8b, s.8b
                RRR(0x4E20E000u, V_S1, n, s);          // pmull2 V_S1.8h, n.16b, s.16b
                RRR(0x4E001800u, V_S2, V_S0, V_S1);    // uzp1   V_S2.16b, V_S0.16b, V_S1.16b
                RRR(0x4E005800u, V_S0, V_S0, V_S1);    // uzp2   V_S0.16b, V_S0.16b, V_S1.16b
                E(0x4F00E400u | ((0x1Bu & 0xE0u) << 11) | ((0x1Bu & 0x1Fu) << 5) | (u32)T0);
                RRR(0x0E20E000u, V_S1, V_S0, T0);
                RRR(0x4E20E000u, V_S0, V_S0, T0);
                RRR(0x4E001800u, d, V_S1, V_S0);
                RRR(0x4E005800u, V_S0, V_S1, V_S0);
                RRR(0x6E209C00u, V_S0, V_S0, T0);
                RRR(0x6E201C00u, d, d, V_S2);
                RRR(0x6E201C00u, d, d, V_S0);
                return;
            }
            int src_a = n;
            if (m == ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB) {
                // The affine matrix can occupy v30, and the source can be
                // loaded into v28. Keep both intact through all four lookups.
                emit_gf2p8inv_lane(31, n, 29);
                src_a = 31;
            }
            E(0x4F00E400u | ((1u & 0xE0u) << 11) | ((1u & 0x1Fu) << 5) | (u32)T0);
            E(0x4F00E400u | ((8u & 0xE0u) << 11) | ((8u & 0x1Fu) << 5) | (u32)V_S2);
            VEORQ(V_S0, V_S0, V_S0);
            ins_elem(V_S2, 0, V_S0, 0, 8);
            for (int k = 0; k < 8; k++) {
                RRR(0x4E000000u, V_S0, s, V_S2);
                RRR(0x4E201C00u, V_S0, V_S0, src_a);
                RR(0x4E205800u, V_S0, V_S0);
                if (k == 0) {
                    RRR(0x4E201C00u, V_S1, V_S0, T0);
                } else {
                    RRR(0x4E201C00u, V_S0, V_S0, T0);
                    RR(0x4F095400u, V_S1, V_S1);
                    RRR(0x4EA01C00u, V_S1, V_S1, V_S0);
                }
                if (k < 7)
                    RRR(0x4E208400u, V_S2, V_S2, T0);
            }
            u8 im = (u8)(imm & 0xFF);
            if (im != 0) {
                E(0x4F00E400u | (((u32)im & 0xE0u) << 11) | (((u32)im & 0x1Fu) << 5) | (u32)V_S0);
                VEORQ(d, V_S1, V_S0);
            } else {
                vmov128(d, V_S1);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VDPPS:
        case ZYDIS_MNEMONIC_VDPPD: {
            // FEX VDPPSOpImpl: mask products, pairwise-add against zero, broadcast.
            // YMM VDPPS is two independent 128-bit operations, which is how the caller splits it.
            bool dbl = m == ZYDIS_MNEMONIC_VDPPD;
            unsigned srcm = dbl ? ((unsigned)imm >> 4) & 3u : ((unsigned)imm >> 4) & 0xfu;
            unsigned dstm = dbl ? (unsigned)imm & 3u : (unsigned)imm & 0xfu;
            unsigned full = dbl ? 3u : 0xfu;
            if (srcm == 0 || dstm == 0) {
                VEORQ(d, d, d);
                return;
            }
            RRR(dbl ? 0x6E60DC00u : 0x6E20DC00u, T0, n, s);
            if (srcm != full) {
                if (dbl) {
                    if (srcm == 1)
                        RR(0x1E604000u, T0, T0); // fmov d, d: clear lane 1
                    else
                        ins_gpr(T0, 0, XZR, 8);
                } else if (srcm == 0x3) {
                    RR(0x1E604000u, T0, T0); // clear lanes 2,3
                } else if (srcm == 0xC) {
                    ins_gpr(T0, 0, XZR, 8);  // clear lanes 0,1
                } else {
                    for (int i = 0; i < 4; i++)
                        if (!(srcm & (1u << i)))
                            ins_gpr(T0, i, XZR, 4);
                }
            }
            VEORQ(T1, T1, T1);
            RRR(dbl ? 0x6E60D400u : 0x6E20D400u, T0, T0, T1);
            if (!dbl)
                RRR(0x6E20D400u, T0, T0, T1);
            if (dstm == full) {
                if (dbl) VDUPQ_64(d, T0, 0);
                else VDUPQ_32(d, T0, 0);
                return;
            }
            VEORQ(T1, T1, T1);
            int lanes = dbl ? 2 : 4, es = dbl ? 8 : 4;
            for (int i = 0; i < lanes; i++)
                if (dstm & (1u << i))
                    ins_elem(T1, i, T0, 0, es);
            vmov128(d, T1);
            return;
        }

        default:
            break;
    }
}

static void emit_fma128(int d, int op1, int op2, int op3, int order, int kind, bool is_scalar, bool is_double) {
    enum { T0 = 27, T1 = 28 };
    int mulA = order == 132 ? op1 : op2;
    int mulB = order == 213 ? op1 : op3;
    int acc  = order == 132 ? op2 : (order == 213 ? op3 : op1);
    // vfmadd231 / vfnmadd231: acc ± a*b in-place when d == acc. NEON FMLA/FMLS reads sources
    // before writing d, so a destination aliasing a multiplier is exact.
    if (!is_scalar && (kind == 0 || kind == 2) && d == acc) {
        if (kind == 0) {
            if (is_double) VFMLAQD(d, mulA, mulB); else VFMLAQS(d, mulA, mulB);
        } else {
            if (is_double) VFMLSQD(d, mulA, mulB); else VFMLSQS(d, mulA, mulB);
        }
        return;
    }
    // FEX VFMAddSubImpl: XOR the sign bit of even (FMADDSUB) or odd (FMSUBADD)
    // addend lanes, then one FMLA. That is a single rounding of product ± addend.
    if (kind >= 4) {
        bool sub_even = kind == 4;
        if (!is_double) {
            E(0x4F046400u | (u32)T1); // movi T1.4s, #0x80, lsl #24
            if (sub_even)
                RR(0x6F600400u, T1, T1); // ushr T1.2d, T1.2d, #32 -> [0x80000000, 0, 0x80000000, 0]
            else
                RR(0x4F605400u, T1, T1); // shl T1.2d, T1.2d, #32 -> [0, 0x80000000, 0, 0x80000000]
        } else {
            E(0x0F046400u | (u32)T1); // movi T1.2s, #0x80, lsl #24 (d0=0x80000000_80000000, d1=0)
            RR(0x5F605400u, T1, T1);  // shl dT1, dT1, #32 -> [0x80000000_00000000, 0]
            if (!sub_even)
                VEXTQ_8(T1, T1, T1, 8); // [0, 0x80000000_00000000]
        }
        RRR(0x4E20E400u | (is_double ? 1u << 22 : 0u), T0, acc, acc); // fcmeq: only negate numbers, leave NaN sign bit unchanged
        VANDQ(T1, T1, T0);
        VEORQ(T0, acc, T1);
        if (is_double) VFMLAQD(T0, mulA, mulB); else VFMLAQS(T0, mulA, mulB);
        vmov128(d, T0);
        return;
    }
    if (is_scalar) {
        // ARM64 scalar FMADD(d, a, b, c) = c + a*b; FMSUB = c - a*b; FNMADD = -c - a*b; FNMSUB = -c + a*b
        // x86: FMADD = a*b + c (FMADD), FMSUB = a*b - c (FNMSUB), FNMADD = -a*b + c (FMSUB), FNMSUB = -a*b - c (FNMADD)
        u32 base = is_double ? 0x1F400000u : 0x1F000000u;
        u32 arm_op = kind == 0 ? 0u : (kind == 1 ? 0x00208000u : (kind == 2 ? 0x00008000u : 0x00200000u));
        E(base | arm_op | (u32)mulB << 16 | (u32)acc << 10 | (u32)mulA << 5 | T0);
        if (d != op1)
            vmov128(d, op1);
        ins_elem(d, 0, T0, 0, is_double ? 8 : 4);
        return;
    }
    // Packed 128-bit FMA:
    // kind 0 (FMADD):  acc + mulA * mulB -> T0 = acc; FMLA(T0, mulA, mulB)
    // kind 1 (FMSUB): -acc + mulA * mulB -> T0 = -acc; FMLA(T0, mulA, mulB)
    // kind 2 (FNMADD): acc - mulA * mulB -> T0 = acc; FMLS(T0, mulA, mulB)
    // kind 3 (FNMSUB):-acc - mulA * mulB -> T0 = -acc; FMLS(T0, mulA, mulB)
    int dst = (d != mulA && d != mulB) ? d : T0;
    if (kind == 1 || kind == 3) {
        if (is_double) VFNEGQD(dst, acc); else VFNEGQS(dst, acc);
    } else {
        vmov128(dst, acc);
    }
    if (kind == 0 || kind == 1) {
        if (is_double) VFMLAQD(dst, mulA, mulB); else VFMLAQS(dst, mulA, mulB);
    } else {
        if (is_double) VFMLSQD(dst, mulA, mulB); else VFMLSQS(dst, mulA, mulB);
    }
    vmov128(d, dst);
}

// One 128-bit lane of AVX-VNNI: vk = 1 VPDPBUSD, 2 VPDPBUSDS, 3 VPDPWSSD, 4 VPDPWSSDS.
// Uses only T0(27), T1(28), and (for !i8mm && !dp fallback) S0(16), preserving YMM8..15 cache (T2=29 untouched).
static void emit_vnni128(int vk, int d, int n, int s) {
    enum { T0 = 27, T1 = 28 };
    if (vk == 1 || vk == 2) {
        bool sat = (vk == 2);
        if (tr_has_isa_i8mm) {
            if (!sat) {
                RRR(0x4E809C00u, d, n, s);        // usdot d.4s, n.16b, s.16b
            } else {
                E(0x4F00E400u | (u32)T0);          // movi  T0.16b, #0
                RRR(0x4E809C00u, T0, n, s);        // usdot T0.4s, n.16b, s.16b
                RRR(0x4EA00C00u, d, d, T0);        // sqadd d.4s, d.4s, T0.4s
            }
            return;
        }
        if (tr_has_isa_dp) {
            // M1-M3 FEAT_DotProd path: u8*s8 = ((i8)(u8^0x80))*s8 + 128*s8, zero T2 usage.
            E(0x4F00E400u | (u32)T1);              // movi T1.16b, #0
            E(0x4F00E400u | (1u << 5) | (u32)T0);  // movi T0.16b, #1
            RRR(0x4E809400u, T1, T0, s);           // sdot T1.4s, T0.16b, s.16b
            RR(0x4F275400u, T1, T1);               // shl  T1.4s, T1.4s, #7
            E(0x4F04E400u | (u32)T0);              // movi T0.16b, #0x80
            VEORQ(T0, n, T0);                      // eor  T0.16b, n.16b, T0.16b
            RRR(0x4E809400u, T1, T0, s);           // sdot T1.4s, T0.16b, s.16b
            if (sat) RRR(0x4EA00C00u, d, d, T1);   // sqadd d.4s, d.4s, T1.4s
            else     VADDQ_32(d, d, T1);           // add   d.4s, d.4s, T1.4s
            return;
        }
        // Pure-NEON fallback (!I8MM && !DotProd): uxtl/sxtl/mul/saddlp/addp preserving T2.
        RR(0x2F08A400u, T0, n);        // uxtl   T0.8h, n.8b
        RR(0x0F08A400u, T1, s);        // sxtl   T1.8h, s.8b
        RRR(0x4E609C00u, T0, T0, T1);  // mul    T0.8h, T0.8h, T1.8h
        RR(0x4E602800u, T0, T0);       // saddlp T0.4s, T0.8h
        RRR(0x4EA0BC00u, T0, T0, T0);  // addp   T0.4s, T0.4s, T0.4s
        RR(0x9E660000u, S0, T0);       // fmov   x16, d27
        RR(0x6F08A400u, T0, n);        // uxtl2  T0.8h, n.16b
        RR(0x4F08A400u, T1, s);        // sxtl2  T1.8h, s.16b
        RRR(0x4E609C00u, T0, T0, T1);  // mul    T0.8h, T0.8h, T1.8h
        RR(0x4E602800u, T0, T0);       // saddlp T0.4s, T0.8h
        RRR(0x4EA0BC00u, T0, T0, T0);  // addp   T0.4s, T0.4s, T0.4s
        ins_x(T0, 0, S0);              // mov    T0.d[0], x16
        if (sat) RRR(0x4EA00C00u, d, d, T0);
        else     VADDQ_32(d, d, T0);
        return;
    }
    // vk == 3 (VPDPWSSD) or vk == 4 (VPDPWSSDS)
    RRR(0x0E60C000u, T0, n, s);        // smull  T0.4s, n.4h, s.4h
    RRR(0x4E60C000u, T1, n, s);        // smull2 T1.4s, n.8h, s.8h
    if (vk == 3) {
        RRR(0x4EA0BC00u, T0, T0, T1);  // addp   T0.4s, T0.4s, T1.4s
        VADDQ_32(d, d, T0);            // add    d.4s, d.4s, T0.4s
    } else {
        // Widen pairwise sums to i64 so (-32768)*(-32768)*2 (= +2^31) never wraps before saturation.
        RR(0x4EA02800u, T0, T0);       // saddlp T0.2d, T0.4s
        RR(0x4EA02800u, T1, T1);       // saddlp T1.2d, T1.4s
        RRR(0x0EA01000u, T0, T0, d);   // saddw  T0.2d, T0.2d, d.2s
        RRR(0x4EA01000u, T1, T1, d);   // saddw2 T1.2d, T1.2d, d.4s
        RR(0x0EA14800u, d, T0);        // sqxtn  d.2s, T0.2d
        RR(0x4EA14800u, d, T1);        // sqxtn2 d.4s, T1.2d
    }
}

// S0 holds the sign-extended element index. The address is left in S1.
static void gather_addr(const Insn *in) {
    if (in->riprel) {
        tr_emit_movimm_gva(S1, (u64)(in->next + in->disp), false);
        add_reg(1, 0, 0, S1, S1, S0, in->scale);
    } else {
        if (in->no_base)
            add_reg(1, 0, 0, S1, XZR, S0, in->scale);
        else
            add_reg(1, 0, 0, S1, in->base, S0, in->scale);
        if (in->disp > 0 && in->disp < 4096)
            add_imm(1, 0, 0, S1, S1, (u32)in->disp);
        else if (in->disp < 0 && in->disp > -4096)
            add_imm(1, 1, 0, S1, S1, (u32)-in->disp);
        else if (in->disp) {
            movimm(S4, (u64)in->disp);
            add_reg(1, 0, 0, S1, S1, S4, 0);
        }
    }
    if (in->seg == 1)
        add_reg(1, 0, 0, S1, S1, R_FS, 0);
    else if (in->seg == 2)
        add_reg(1, 0, 0, S1, S1, R_GS, 0);
    if (in->addr32)
        mov_reg(0, S1, S1);
    else if (in->addr16)
        ubfx(0, S1, S1, 0, 16);
}

static void emit_mpsadbw_lane(int vd, int vs1, int vs2, u8 lane_imm) {
    int s1_off = (lane_imm & 4) ? 4 : 0;
    int s2_off = (lane_imm & 3) * 4;
    int acc = 27;
    for (int k = 0; k < 4; k++) {
        u32 imm5_b = (u32)(((s2_off + k) << 1) | 1);
        E(0x4E000400u | (imm5_b << 16) | ((u32)vs2 << 5) | V_S2); // DUP V_S2.16B, vs2.B[s2_off+k]
        VEXTQ_8(V_S1, vs1, vs1, s1_off + k);
        if (k == 0)
            E(0x2E207000u | ((u32)V_S2 << 16) | ((u32)V_S1 << 5) | acc); // UABDL acc.8H, V_S1.8B, V_S2.8B
        else
            E(0x2E205000u | ((u32)V_S2 << 16) | ((u32)V_S1 << 5) | acc); // UABAL acc.8H, V_S1.8B, V_S2.8B
    }
    vmov128(vd, acc);
}

static bool ext_lane_is_zero_scratch(ZydisMnemonic m, bool has_imm) {
    switch (m) {
        case ZYDIS_MNEMONIC_VADDPS: case ZYDIS_MNEMONIC_VADDPD:
        case ZYDIS_MNEMONIC_VSUBPS: case ZYDIS_MNEMONIC_VSUBPD:
        case ZYDIS_MNEMONIC_VMULPS: case ZYDIS_MNEMONIC_VMULPD:
        case ZYDIS_MNEMONIC_VDIVPS: case ZYDIS_MNEMONIC_VDIVPD:
        case ZYDIS_MNEMONIC_VSQRTPS: case ZYDIS_MNEMONIC_VSQRTPD:
        case ZYDIS_MNEMONIC_VANDPS: case ZYDIS_MNEMONIC_VANDPD: case ZYDIS_MNEMONIC_VPAND:
        case ZYDIS_MNEMONIC_VORPS:  case ZYDIS_MNEMONIC_VORPD:  case ZYDIS_MNEMONIC_VPOR:
        case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR:
        case ZYDIS_MNEMONIC_VANDNPS: case ZYDIS_MNEMONIC_VANDNPD: case ZYDIS_MNEMONIC_VPANDN:
        case ZYDIS_MNEMONIC_VPADDB: case ZYDIS_MNEMONIC_VPADDW: case ZYDIS_MNEMONIC_VPADDD: case ZYDIS_MNEMONIC_VPADDQ:
        case ZYDIS_MNEMONIC_VPSUBB: case ZYDIS_MNEMONIC_VPSUBW: case ZYDIS_MNEMONIC_VPSUBD: case ZYDIS_MNEMONIC_VPSUBQ:
        case ZYDIS_MNEMONIC_VPADDSB: case ZYDIS_MNEMONIC_VPADDSW:
        case ZYDIS_MNEMONIC_VPADDUSB: case ZYDIS_MNEMONIC_VPADDUSW:
        case ZYDIS_MNEMONIC_VPSUBSB: case ZYDIS_MNEMONIC_VPSUBSW:
        case ZYDIS_MNEMONIC_VPSUBUSB: case ZYDIS_MNEMONIC_VPSUBUSW:
        case ZYDIS_MNEMONIC_VPAVGB: case ZYDIS_MNEMONIC_VPAVGW:
        case ZYDIS_MNEMONIC_VPMINSB: case ZYDIS_MNEMONIC_VPMINSW: case ZYDIS_MNEMONIC_VPMINSD:
        case ZYDIS_MNEMONIC_VPMAXSB: case ZYDIS_MNEMONIC_VPMAXSW: case ZYDIS_MNEMONIC_VPMAXSD:
        case ZYDIS_MNEMONIC_VPMINUB: case ZYDIS_MNEMONIC_VPMINUW: case ZYDIS_MNEMONIC_VPMINUD:
        case ZYDIS_MNEMONIC_VPMAXUB: case ZYDIS_MNEMONIC_VPMAXUW: case ZYDIS_MNEMONIC_VPMAXUD:
        case ZYDIS_MNEMONIC_VPABSB: case ZYDIS_MNEMONIC_VPABSW: case ZYDIS_MNEMONIC_VPABSD:
        case ZYDIS_MNEMONIC_VPCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQW: case ZYDIS_MNEMONIC_VPCMPEQD: case ZYDIS_MNEMONIC_VPCMPEQQ:
        case ZYDIS_MNEMONIC_VPCMPGTB: case ZYDIS_MNEMONIC_VPCMPGTW: case ZYDIS_MNEMONIC_VPCMPGTD: case ZYDIS_MNEMONIC_VPCMPGTQ:
        case ZYDIS_MNEMONIC_VPMULLW: case ZYDIS_MNEMONIC_VPMULLD:
        case ZYDIS_MNEMONIC_VPUNPCKLBW: case ZYDIS_MNEMONIC_VPUNPCKLWD: case ZYDIS_MNEMONIC_VPUNPCKLDQ: case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
        case ZYDIS_MNEMONIC_VPUNPCKHBW: case ZYDIS_MNEMONIC_VPUNPCKHWD: case ZYDIS_MNEMONIC_VPUNPCKHDQ: case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
        case ZYDIS_MNEMONIC_VUNPCKLPS: case ZYDIS_MNEMONIC_VUNPCKLPD:
        case ZYDIS_MNEMONIC_VUNPCKHPS: case ZYDIS_MNEMONIC_VUNPCKHPD:
        case ZYDIS_MNEMONIC_VHADDPS: case ZYDIS_MNEMONIC_VHADDPD:
        case ZYDIS_MNEMONIC_VPHADDW: case ZYDIS_MNEMONIC_VPHADDD:
        case ZYDIS_MNEMONIC_VMOVSLDUP: case ZYDIS_MNEMONIC_VMOVSHDUP: case ZYDIS_MNEMONIC_VMOVDDUP:
        case ZYDIS_MNEMONIC_VAESIMC:
            return true;
        case ZYDIS_MNEMONIC_VMINPS: case ZYDIS_MNEMONIC_VMINPD:
        case ZYDIS_MNEMONIC_VMAXPS: case ZYDIS_MNEMONIC_VMAXPD:
            return tr_fpcr_merges_scalar;
        case ZYDIS_MNEMONIC_VPSLLW: case ZYDIS_MNEMONIC_VPSLLD: case ZYDIS_MNEMONIC_VPSLLQ:
        case ZYDIS_MNEMONIC_VPSRLW: case ZYDIS_MNEMONIC_VPSRLD: case ZYDIS_MNEMONIC_VPSRLQ:
        case ZYDIS_MNEMONIC_VPSRAW: case ZYDIS_MNEMONIC_VPSRAD:
            return has_imm;
        default:
            return false;
    }
}

// How many Tier-1 YMM8..15 cache slots (0..6, in pool order {v24,v25,v29,v31,v26,v30}) are
// guaranteed untouched by `in`. Returns 6 (T0/T1 only), 5 (uses V_MEM=v30), 4 (uses V_S2=v26 & V_MEM=v30),
// or 0 (may clobber v24/v25/v29/v31 or calls monitor SVC -> flush & drop).
static bool ext_recip_uses_tables(ZydisMnemonic m) {
    return (!tr_fpcr_merges_scalar || tr_recip_tables) &&
           (m == ZYDIS_MNEMONIC_VRSQRTPS || m == ZYDIS_MNEMONIC_VRCPPS ||
            m == ZYDIS_MNEMONIC_VRSQRTSS || m == ZYDIS_MNEMONIC_VRCPSS);
}

int ext_insn_ymm_slot_limit(const Insn *in) {
    if (in->op != OP_EXT)
        return 0;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (ext_recip_uses_tables(mnem))
        return 0;
    int fma_ord = 0, fma_kind = 0;
    bool fma_sc = false, fma_dbl = false;
    if (is_fma_mnemonic(mnem, &fma_ord, &fma_kind, &fma_sc, &fma_dbl)) {
        if (!in->memop)
            return YMM_T1_SLOTS;
        return (!fma_sc && ex->op_bytes[0] == 32) ? 4 : 5;
    }
    if (vnni_kind(mnem)) {
        if (!in->memop)
            return YMM_T1_SLOTS;
        return ex->op_bytes[0] == 32 ? 4 : 5;
    }
    if (is_lanewise_vex(mnem)) {
        bool has_imm = false;
        for (u8 i = 0; i < ex->op_cnt; i++)
            if (ex->op_type[i] == EXT_OP_IMM)
                has_imm = true;
        bool uses_t2 = mnem == ZYDIS_MNEMONIC_VPSIGNB || mnem == ZYDIS_MNEMONIC_VPSIGNW ||
                       mnem == ZYDIS_MNEMONIC_VPSIGND ||
                       (tr_precise_flags && (mnem == ZYDIS_MNEMONIC_VADDSUBPS || mnem == ZYDIS_MNEMONIC_VADDSUBPD)) ||
                       (mnem == ZYDIS_MNEMONIC_VPERMILPS && !has_imm) ||
                       mnem == ZYDIS_MNEMONIC_VAESKEYGENASSIST ||
                       mnem == ZYDIS_MNEMONIC_VGF2P8MULB ||
                       mnem == ZYDIS_MNEMONIC_VGF2P8AFFINEQB ||
                       mnem == ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB;
        if (uses_t2)
            return 0;
        if (!in->memop)
            return YMM_T1_SLOTS;
        if (ex->op_bytes[0] != 32)
            return 5;
        if (ext_lane_is_zero_scratch(mnem, has_imm))
            return YMM_T1_SLOTS;
        bool cnt_is_128 = (mnem == ZYDIS_MNEMONIC_VPSLLW || mnem == ZYDIS_MNEMONIC_VPSLLD ||
                           mnem == ZYDIS_MNEMONIC_VPSLLQ || mnem == ZYDIS_MNEMONIC_VPSRLW ||
                           mnem == ZYDIS_MNEMONIC_VPSRLD || mnem == ZYDIS_MNEMONIC_VPSRLQ ||
                           mnem == ZYDIS_MNEMONIC_VPSRAW || mnem == ZYDIS_MNEMONIC_VPSRAD) && !has_imm;
        return cnt_is_128 ? 5 : 4;
    }
    switch (mnem) {
        case ZYDIS_MNEMONIC_ANDN: case ZYDIS_MNEMONIC_BEXTR: case ZYDIS_MNEMONIC_BLSI:
        case ZYDIS_MNEMONIC_BLSMSK: case ZYDIS_MNEMONIC_BLSR: case ZYDIS_MNEMONIC_BZHI:
        case ZYDIS_MNEMONIC_MULX: case ZYDIS_MNEMONIC_RORX: case ZYDIS_MNEMONIC_SARX:
        case ZYDIS_MNEMONIC_SHLX: case ZYDIS_MNEMONIC_SHRX: case ZYDIS_MNEMONIC_PDEP:
        case ZYDIS_MNEMONIC_PEXT: case ZYDIS_MNEMONIC_ADCX: case ZYDIS_MNEMONIC_ADOX:
        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVUPD:
        case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_VMOVNTDQ: case ZYDIS_MNEMONIC_VMOVNTDQA:
        case ZYDIS_MNEMONIC_VMOVNTPS: case ZYDIS_MNEMONIC_VMOVNTPD:
        case ZYDIS_MNEMONIC_VLDDQU:
        case ZYDIS_MNEMONIC_VMOVSS: case ZYDIS_MNEMONIC_VMOVSD:
        case ZYDIS_MNEMONIC_VMOVD: case ZYDIS_MNEMONIC_VMOVQ:
        case ZYDIS_MNEMONIC_VMOVLPS: case ZYDIS_MNEMONIC_VMOVLPD:
        case ZYDIS_MNEMONIC_VMOVHPS: case ZYDIS_MNEMONIC_VMOVHPD:
        case ZYDIS_MNEMONIC_VMOVLHPS: case ZYDIS_MNEMONIC_VMOVHLPS:
        case ZYDIS_MNEMONIC_VBROADCASTF128: case ZYDIS_MNEMONIC_VBROADCASTI128:
        case ZYDIS_MNEMONIC_VBROADCASTSS: case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VPBROADCASTB: case ZYDIS_MNEMONIC_VPBROADCASTW:
        case ZYDIS_MNEMONIC_VPBROADCASTD: case ZYDIS_MNEMONIC_VPBROADCASTQ:
        case ZYDIS_MNEMONIC_VEXTRACTF128: case ZYDIS_MNEMONIC_VEXTRACTI128:
        case ZYDIS_MNEMONIC_VPMOVMSKB: case ZYDIS_MNEMONIC_VMOVMSKPS: case ZYDIS_MNEMONIC_VMOVMSKPD:
        case ZYDIS_MNEMONIC_VPEXTRB: case ZYDIS_MNEMONIC_VPEXTRW:
        case ZYDIS_MNEMONIC_VPEXTRD: case ZYDIS_MNEMONIC_VPEXTRQ:
        case ZYDIS_MNEMONIC_VPINSRB: case ZYDIS_MNEMONIC_VPINSRW:
        case ZYDIS_MNEMONIC_VPINSRD: case ZYDIS_MNEMONIC_VPINSRQ:
        case ZYDIS_MNEMONIC_VEXTRACTPS:
        case ZYDIS_MNEMONIC_VCVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SD:
            return YMM_T1_SLOTS;
        case ZYDIS_MNEMONIC_VADDSS: case ZYDIS_MNEMONIC_VADDSD:
        case ZYDIS_MNEMONIC_VSUBSS: case ZYDIS_MNEMONIC_VSUBSD:
        case ZYDIS_MNEMONIC_VMULSS: case ZYDIS_MNEMONIC_VMULSD:
        case ZYDIS_MNEMONIC_VDIVSS: case ZYDIS_MNEMONIC_VDIVSD:
        case ZYDIS_MNEMONIC_VMINSS: case ZYDIS_MNEMONIC_VMINSD:
        case ZYDIS_MNEMONIC_VMAXSS: case ZYDIS_MNEMONIC_VMAXSD:
        case ZYDIS_MNEMONIC_VSQRTSS: case ZYDIS_MNEMONIC_VSQRTSD:
        case ZYDIS_MNEMONIC_VRSQRTSS: case ZYDIS_MNEMONIC_VRCPSS:
        case ZYDIS_MNEMONIC_VCVTSS2SI: case ZYDIS_MNEMONIC_VCVTTSS2SI:
        case ZYDIS_MNEMONIC_VCVTSD2SI: case ZYDIS_MNEMONIC_VCVTTSD2SI:
        case ZYDIS_MNEMONIC_VCVTSS2SD: case ZYDIS_MNEMONIC_VCVTSD2SS:
        case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VUCOMISD:
        case ZYDIS_MNEMONIC_VCOMISS: case ZYDIS_MNEMONIC_VCOMISD:
        case ZYDIS_MNEMONIC_VINSERTF128: case ZYDIS_MNEMONIC_VINSERTI128:
        case ZYDIS_MNEMONIC_VINSERTPS:
        case ZYDIS_MNEMONIC_VROUNDSS: case ZYDIS_MNEMONIC_VROUNDSD:
        case ZYDIS_MNEMONIC_VPMOVSXBW: case ZYDIS_MNEMONIC_VPMOVSXBD: case ZYDIS_MNEMONIC_VPMOVSXBQ:
        case ZYDIS_MNEMONIC_VPMOVSXWD: case ZYDIS_MNEMONIC_VPMOVSXWQ: case ZYDIS_MNEMONIC_VPMOVSXDQ:
        case ZYDIS_MNEMONIC_VPMOVZXBW: case ZYDIS_MNEMONIC_VPMOVZXBD: case ZYDIS_MNEMONIC_VPMOVZXBQ:
        case ZYDIS_MNEMONIC_VPMOVZXWD: case ZYDIS_MNEMONIC_VPMOVZXWQ: case ZYDIS_MNEMONIC_VPMOVZXDQ:
            return in->memop ? 5 : YMM_T1_SLOTS;
        case ZYDIS_MNEMONIC_VPBLENDD:
        case ZYDIS_MNEMONIC_VPERMQ: case ZYDIS_MNEMONIC_VPERMPD:
        case ZYDIS_MNEMONIC_VCVTDQ2PS: case ZYDIS_MNEMONIC_VCVTPS2DQ: case ZYDIS_MNEMONIC_VCVTTPS2DQ:
            if (!in->memop)
                return YMM_T1_SLOTS;
            return ex->op_bytes[0] == 32 ? 4 : 5;
        case ZYDIS_MNEMONIC_VPERM2F128: case ZYDIS_MNEMONIC_VPERM2I128:
        case ZYDIS_MNEMONIC_VCMPSS: case ZYDIS_MNEMONIC_VCMPSD:
        case ZYDIS_MNEMONIC_VPTEST:
            return 4;
        default:
            return 0;
    }
}

bool ext_insn_is_cache_safe_nonfaulting(const Insn *in) {
    if (in->op != OP_EXT || in->memop || !tr_avx_cap || !tr_avx_active)
        return false;
    return ext_insn_ymm_slot_limit(in) == YMM_T1_SLOTS;
}

int ext_insn_peel_dyn_need(const Insn *in, u8 pin_bits) {
    if (in->op != OP_EXT)
        return 0;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    u16 rd16 = 0, wr16 = 0;
    ext_insn_ymm_rw(in, &rd16, &wr16);
    u8 unp_rd = (u8)((rd16 >> 8) & ~pin_bits);
    u8 unp_wr = (u8)((wr16 >> 8) & ~pin_bits);
    u8 unp_all = (u8)(unp_rd | unp_wr);
    if (!unp_all)
        return 0;
    int fma_ord = 0, fma_kind = 0;
    bool fma_sc = false, fma_dbl = false;
    if (is_fma_mnemonic(mnem, &fma_ord, &fma_kind, &fma_sc, &fma_dbl)) {
        if (fma_sc || ex->op_bytes[0] != 32)
            return 0;
        if (!in->memop && fma_kind < 4) {
            int d = ex->op_reg[0], n = ex->op_reg[1], s = ex->op_reg[2];
            u8 d_bit = d >= 8 ? (u8)(1u << (d - 8)) : 0u;
            if (d_bit && unp_all == d_bit && n != d && s != d)
                return 0; // fast T0/T1 bypass for destination d
        }
        return __builtin_popcount((unsigned)unp_all);
    }
    if (vnni_kind(mnem))
        return ex->op_bytes[0] == 32 ? __builtin_popcount((unsigned)unp_all) : 0;
    if (is_lanewise_vex(mnem)) {
        if (ex->op_bytes[0] != 32)
            return 0;
        bool has_imm = false;
        for (u8 i = 0; i < ex->op_cnt; i++)
            if (ex->op_type[i] == EXT_OP_IMM)
                has_imm = true;
        if (ext_lane_is_zero_scratch(mnem, has_imm))
            return 0; // bypasses cleanly via T0/T1
        return __builtin_popcount((unsigned)unp_all);
    }
    switch (mnem) {
        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVUPD:
        case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_VMOVNTDQ: case ZYDIS_MNEMONIC_VMOVNTDQA:
        case ZYDIS_MNEMONIC_VMOVNTPS: case ZYDIS_MNEMONIC_VMOVNTPD:
        case ZYDIS_MNEMONIC_VLDDQU:
        case ZYDIS_MNEMONIC_VBROADCASTF128: case ZYDIS_MNEMONIC_VBROADCASTI128:
        case ZYDIS_MNEMONIC_VBROADCASTSS: case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VPBROADCASTB: case ZYDIS_MNEMONIC_VPBROADCASTW:
        case ZYDIS_MNEMONIC_VPBROADCASTD: case ZYDIS_MNEMONIC_VPBROADCASTQ:
        case ZYDIS_MNEMONIC_VINSERTF128: case ZYDIS_MNEMONIC_VINSERTI128:
        case ZYDIS_MNEMONIC_VEXTRACTF128: case ZYDIS_MNEMONIC_VEXTRACTI128:
        case ZYDIS_MNEMONIC_VPMOVSXBW: case ZYDIS_MNEMONIC_VPMOVSXBD: case ZYDIS_MNEMONIC_VPMOVSXBQ:
        case ZYDIS_MNEMONIC_VPMOVSXWD: case ZYDIS_MNEMONIC_VPMOVSXWQ: case ZYDIS_MNEMONIC_VPMOVSXDQ:
        case ZYDIS_MNEMONIC_VPMOVZXBW: case ZYDIS_MNEMONIC_VPMOVZXBD: case ZYDIS_MNEMONIC_VPMOVZXBQ:
        case ZYDIS_MNEMONIC_VPMOVZXWD: case ZYDIS_MNEMONIC_VPMOVZXWQ: case ZYDIS_MNEMONIC_VPMOVZXDQ:
        case ZYDIS_MNEMONIC_VPMOVMSKB: case ZYDIS_MNEMONIC_VMOVMSKPS: case ZYDIS_MNEMONIC_VMOVMSKPD:
        case ZYDIS_MNEMONIC_VCVTDQ2PS: case ZYDIS_MNEMONIC_VCVTPS2DQ: case ZYDIS_MNEMONIC_VCVTTPS2DQ:
        case ZYDIS_MNEMONIC_VMOVD: case ZYDIS_MNEMONIC_VMOVQ:
            return 0;
        case ZYDIS_MNEMONIC_VPBLENDD:
            return ex->op_bytes[0] == 32 ? __builtin_popcount((unsigned)unp_all) : 0;
        case ZYDIS_MNEMONIC_VPERMQ: case ZYDIS_MNEMONIC_VPERMPD:
            return (!in->memop && unp_rd) ? 1 : 0;
        case ZYDIS_MNEMONIC_VPERM2F128: case ZYDIS_MNEMONIC_VPERM2I128:
        case ZYDIS_MNEMONIC_VPTEST:
            return __builtin_popcount((unsigned)unp_all);
        default:
            return 0;
    }
}

bool ext_insn_keeps_ymm_cache(const Insn *in) {
    return ext_insn_ymm_slot_limit(in) >= 4;
}

bool ext_insn_v26_free(const Insn *in) {
    if (in->op != OP_EXT || !ext_insn_keeps_ymm_cache(in))
        return false;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (ext_recip_uses_tables(mnem))
        return false;
    int fma_ord = 0, fma_kind = 0;
    bool fma_sc = false, fma_dbl = false;
    if (is_fma_mnemonic(mnem, &fma_ord, &fma_kind, &fma_sc, &fma_dbl))
        return !in->memop || ex->op_bytes[0] != 32;
    if (vnni_kind(mnem))
        return !in->memop || ex->op_bytes[0] != 32;
    if (is_lanewise_vex(mnem)) {
        if (!in->memop || ex->op_bytes[0] != 32)
            return true;
        bool has_imm = false;
        for (u8 i = 0; i < ex->op_cnt; i++)
            if (ex->op_type[i] == EXT_OP_IMM)
                has_imm = true;
        return ext_lane_is_zero_scratch(mnem, has_imm);
    }
    switch (mnem) {
        case ZYDIS_MNEMONIC_ANDN: case ZYDIS_MNEMONIC_BEXTR: case ZYDIS_MNEMONIC_BLSI:
        case ZYDIS_MNEMONIC_BLSMSK: case ZYDIS_MNEMONIC_BLSR: case ZYDIS_MNEMONIC_BZHI:
        case ZYDIS_MNEMONIC_MULX: case ZYDIS_MNEMONIC_RORX: case ZYDIS_MNEMONIC_SARX:
        case ZYDIS_MNEMONIC_SHLX: case ZYDIS_MNEMONIC_SHRX: case ZYDIS_MNEMONIC_PDEP:
        case ZYDIS_MNEMONIC_PEXT: case ZYDIS_MNEMONIC_ADCX: case ZYDIS_MNEMONIC_ADOX:
        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVUPD:
        case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_VMOVNTDQ: case ZYDIS_MNEMONIC_VMOVNTDQA:
        case ZYDIS_MNEMONIC_VMOVNTPS: case ZYDIS_MNEMONIC_VMOVNTPD:
        case ZYDIS_MNEMONIC_VLDDQU:
        case ZYDIS_MNEMONIC_VMOVSS: case ZYDIS_MNEMONIC_VMOVSD:
        case ZYDIS_MNEMONIC_VMOVD: case ZYDIS_MNEMONIC_VMOVQ:
        case ZYDIS_MNEMONIC_VMOVLPS: case ZYDIS_MNEMONIC_VMOVLPD:
        case ZYDIS_MNEMONIC_VMOVHPS: case ZYDIS_MNEMONIC_VMOVHPD:
        case ZYDIS_MNEMONIC_VMOVLHPS: case ZYDIS_MNEMONIC_VMOVHLPS:
        case ZYDIS_MNEMONIC_VADDSS: case ZYDIS_MNEMONIC_VADDSD:
        case ZYDIS_MNEMONIC_VSUBSS: case ZYDIS_MNEMONIC_VSUBSD:
        case ZYDIS_MNEMONIC_VMULSS: case ZYDIS_MNEMONIC_VMULSD:
        case ZYDIS_MNEMONIC_VDIVSS: case ZYDIS_MNEMONIC_VDIVSD:
        case ZYDIS_MNEMONIC_VMINSS: case ZYDIS_MNEMONIC_VMINSD:
        case ZYDIS_MNEMONIC_VMAXSS: case ZYDIS_MNEMONIC_VMAXSD:
        case ZYDIS_MNEMONIC_VSQRTSS: case ZYDIS_MNEMONIC_VSQRTSD:
        case ZYDIS_MNEMONIC_VRSQRTSS: case ZYDIS_MNEMONIC_VRCPSS:
        case ZYDIS_MNEMONIC_VCVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SD:
        case ZYDIS_MNEMONIC_VCVTSS2SI: case ZYDIS_MNEMONIC_VCVTTSS2SI:
        case ZYDIS_MNEMONIC_VCVTSD2SI: case ZYDIS_MNEMONIC_VCVTTSD2SI:
        case ZYDIS_MNEMONIC_VCVTSS2SD: case ZYDIS_MNEMONIC_VCVTSD2SS:
        case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VUCOMISD:
        case ZYDIS_MNEMONIC_VCOMISS: case ZYDIS_MNEMONIC_VCOMISD:
        case ZYDIS_MNEMONIC_VBROADCASTF128: case ZYDIS_MNEMONIC_VBROADCASTI128:
        case ZYDIS_MNEMONIC_VBROADCASTSS: case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VPBROADCASTB: case ZYDIS_MNEMONIC_VPBROADCASTW:
        case ZYDIS_MNEMONIC_VPBROADCASTD: case ZYDIS_MNEMONIC_VPBROADCASTQ:
        case ZYDIS_MNEMONIC_VPEXTRB: case ZYDIS_MNEMONIC_VPEXTRW:
        case ZYDIS_MNEMONIC_VPEXTRD: case ZYDIS_MNEMONIC_VPEXTRQ:
        case ZYDIS_MNEMONIC_VPINSRB: case ZYDIS_MNEMONIC_VPINSRW:
        case ZYDIS_MNEMONIC_VPINSRD: case ZYDIS_MNEMONIC_VPINSRQ:
        case ZYDIS_MNEMONIC_VINSERTPS: case ZYDIS_MNEMONIC_VEXTRACTPS:
        case ZYDIS_MNEMONIC_VROUNDSS: case ZYDIS_MNEMONIC_VROUNDSD:
        case ZYDIS_MNEMONIC_VPMOVSXBW: case ZYDIS_MNEMONIC_VPMOVSXBD: case ZYDIS_MNEMONIC_VPMOVSXBQ:
        case ZYDIS_MNEMONIC_VPMOVSXWD: case ZYDIS_MNEMONIC_VPMOVSXWQ: case ZYDIS_MNEMONIC_VPMOVSXDQ:
        case ZYDIS_MNEMONIC_VPMOVZXBW: case ZYDIS_MNEMONIC_VPMOVZXBD: case ZYDIS_MNEMONIC_VPMOVZXBQ:
        case ZYDIS_MNEMONIC_VPMOVZXWD: case ZYDIS_MNEMONIC_VPMOVZXWQ: case ZYDIS_MNEMONIC_VPMOVZXDQ:
        case ZYDIS_MNEMONIC_VPMOVMSKB: case ZYDIS_MNEMONIC_VMOVMSKPS: case ZYDIS_MNEMONIC_VMOVMSKPD:
            return true;
        case ZYDIS_MNEMONIC_VPTEST:
        case ZYDIS_MNEMONIC_VCVTDQ2PS: case ZYDIS_MNEMONIC_VCVTPS2DQ: case ZYDIS_MNEMONIC_VCVTTPS2DQ:
            return !in->memop || ex->op_bytes[0] != 32;
        default:
            return false;
    }
}

u16 ext_insn_touched_vecs(const Insn *in) {
    if (in->op == OP_SSE || in->op == OP_X87 || in->op == OP_FXSAVE || in->op == OP_FXRSTOR)
        return 0xFFFFu;
    if (in->op != OP_EXT)
        return 0;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (mnem == ZYDIS_MNEMONIC_VZEROUPPER || mnem == ZYDIS_MNEMONIC_VZEROALL)
        return 0xFFFFu;
    u16 m = 0;
    if (mnem == ZYDIS_MNEMONIC_PCMPISTRM || mnem == ZYDIS_MNEMONIC_VPCMPISTRM ||
        mnem == ZYDIS_MNEMONIC_PCMPESTRM || mnem == ZYDIS_MNEMONIC_VPCMPESTRM)
        m |= 1u; // implicitly writes XMM0 (and zeros YMM0 hi for VEX)
    for (u8 i = 0; i < ex->op_cnt; i++) {
        if (ex->op_type[i] == EXT_OP_VEC)
            m |= (u16)(1u << ex->op_reg[i]);
    }
    return m;
}

void ext_insn_ymm_rw(const Insn *in, u16 *out_read_256, u16 *out_write_any) {
    u16 rd = 0, wr = 0;
    if (in->op != OP_EXT) {
        *out_read_256 = 0;
        *out_write_any = 0;
        return;
    }
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (mnem == ZYDIS_MNEMONIC_VZEROUPPER || mnem == ZYDIS_MNEMONIC_VZEROALL) {
        *out_read_256 = 0;
        *out_write_any = 0xFFFFu;
        return;
    }
    if (mnem == ZYDIS_MNEMONIC_GF2P8MULB ||
        mnem == ZYDIS_MNEMONIC_GF2P8AFFINEQB ||
        mnem == ZYDIS_MNEMONIC_GF2P8AFFINEINVQB) {
        // Legacy 128-bit SSE-encoded GFNI preserves the upper 128 bits of YMM[d].
        *out_read_256 = 0;
        *out_write_any = 0;
        return;
    }
    // Zeroing idiom (vpxor/vxorps/vxorpd d, r, r): overwrites full YMM[d] without reading r!
    if ((mnem == ZYDIS_MNEMONIC_VPXOR || mnem == ZYDIS_MNEMONIC_VXORPS || mnem == ZYDIS_MNEMONIC_VXORPD) &&
        ex->op_cnt == 3 && ex->op_type[0] == EXT_OP_VEC &&
        ex->op_type[1] == EXT_OP_VEC && ex->op_type[2] == EXT_OP_VEC &&
        ex->op_reg[1] == ex->op_reg[2]) {
        *out_read_256 = 0;
        *out_write_any = (u16)(1u << ex->op_reg[0]);
        return;
    }
    bool is_pcmp_mask = (mnem == ZYDIS_MNEMONIC_PCMPISTRM || mnem == ZYDIS_MNEMONIC_VPCMPISTRM ||
                         mnem == ZYDIS_MNEMONIC_PCMPESTRM || mnem == ZYDIS_MNEMONIC_VPCMPESTRM);
    bool op0_read_only = (mnem == ZYDIS_MNEMONIC_VPTEST || mnem == ZYDIS_MNEMONIC_VTESTPS ||
                          mnem == ZYDIS_MNEMONIC_VTESTPD || mnem == ZYDIS_MNEMONIC_VUCOMISS ||
                          mnem == ZYDIS_MNEMONIC_VUCOMISD || mnem == ZYDIS_MNEMONIC_VCOMISS ||
                          mnem == ZYDIS_MNEMONIC_VCOMISD || mnem == ZYDIS_MNEMONIC_VPCMPISTRI ||
                          mnem == ZYDIS_MNEMONIC_PCMPESTRI || mnem == ZYDIS_MNEMONIC_VPCMPESTRI ||
                          is_pcmp_mask || mnem == ZYDIS_MNEMONIC_MASKMOVDQU ||
                          mnem == ZYDIS_MNEMONIC_VMASKMOVDQU);
    if (is_pcmp_mask)
        wr |= 1u; // implicitly writes XMM0/YMM0
    int fma_ord = 0, fma_kind = 0;
    bool fma_sc = false, fma_dbl = false;
    bool op0_is_rw = is_fma_mnemonic(mnem, &fma_ord, &fma_kind, &fma_sc, &fma_dbl) ||
                     (vnni_kind(mnem) != 0);
    for (u8 i = 0; i < ex->op_cnt; i++) {
        if (ex->op_type[i] != EXT_OP_VEC)
            continue;
        u16 bit = (u16)(1u << ex->op_reg[i]);
        if (i == 0) {
            if (op0_read_only) {
                if (ex->op_bytes[0] == 32)
                    rd |= bit;
            } else {
                wr |= bit;
                if (op0_is_rw && ex->op_bytes[0] == 32)
                    rd |= bit;
            }
        } else {
            if (ex->op_bytes[i] == 32)
                rd |= bit;
        }
    }
    *out_read_256 = rd;
    *out_write_any = wr;
}

bool ext_insn_s5_free(const Insn *in) {
    if (in->op != OP_EXT)
        return true;
    ZydisMnemonic mnem = (ZydisMnemonic)in->ext.mnem;
    if (ext_recip_uses_tables(mnem))
        return false;
    switch (mnem) {
        case ZYDIS_MNEMONIC_PDEP:
        case ZYDIS_MNEMONIC_PEXT:
        case ZYDIS_MNEMONIC_VPCMPISTRI:
        case ZYDIS_MNEMONIC_PCMPISTRM:
        case ZYDIS_MNEMONIC_VPCMPISTRM:
        case ZYDIS_MNEMONIC_PCMPESTRI:
        case ZYDIS_MNEMONIC_VPCMPESTRI:
        case ZYDIS_MNEMONIC_PCMPESTRM:
        case ZYDIS_MNEMONIC_VPCMPESTRM:
            return false;
        default:
            return true;
    }
}

bool ext_insn_keeps_gprs(const Insn *in) {
    if (in->op != OP_EXT)
        return false;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (ex->op_cnt == 0 || ex->op_type[0] == EXT_OP_GPR)
        return false;
    switch (mnem) {
        case ZYDIS_MNEMONIC_VZEROUPPER:
        case ZYDIS_MNEMONIC_VZEROALL:
        case ZYDIS_MNEMONIC_XGETBV:
        case ZYDIS_MNEMONIC_XSETBV:
        case ZYDIS_MNEMONIC_VPCMPISTRI:
        case ZYDIS_MNEMONIC_PCMPISTRM:
        case ZYDIS_MNEMONIC_VPCMPISTRM:
        case ZYDIS_MNEMONIC_PCMPESTRI:
        case ZYDIS_MNEMONIC_VPCMPESTRI:
        case ZYDIS_MNEMONIC_PCMPESTRM:
        case ZYDIS_MNEMONIC_VPCMPESTRM:
            return false;
        default:
            return true;
    }
}

bool ext_insn_s4_free(const Insn *in) {
    if (in->op != OP_EXT)
        return true;
    ZydisMnemonic mnem = (ZydisMnemonic)in->ext.mnem;
    switch (mnem) {
        case ZYDIS_MNEMONIC_ADCX:
        case ZYDIS_MNEMONIC_ADOX:
        case ZYDIS_MNEMONIC_BEXTR:
        case ZYDIS_MNEMONIC_BZHI:
        case ZYDIS_MNEMONIC_PDEP:
        case ZYDIS_MNEMONIC_PEXT:
        case ZYDIS_MNEMONIC_VCVTPS2PH:
        case ZYDIS_MNEMONIC_PHMINPOSUW:
        case ZYDIS_MNEMONIC_VPHMINPOSUW:
        case ZYDIS_MNEMONIC_VPCMPISTRI:
        case ZYDIS_MNEMONIC_PCMPISTRM:
        case ZYDIS_MNEMONIC_VPCMPISTRM:
        case ZYDIS_MNEMONIC_PCMPESTRI:
        case ZYDIS_MNEMONIC_VPCMPESTRI:
        case ZYDIS_MNEMONIC_PCMPESTRM:
        case ZYDIS_MNEMONIC_VPCMPESTRM:
        case ZYDIS_MNEMONIC_VGATHERDPS:
        case ZYDIS_MNEMONIC_VGATHERDPD:
        case ZYDIS_MNEMONIC_VGATHERQPS:
        case ZYDIS_MNEMONIC_VGATHERQPD:
        case ZYDIS_MNEMONIC_VPGATHERDD:
        case ZYDIS_MNEMONIC_VPGATHERDQ:
        case ZYDIS_MNEMONIC_VPGATHERQD:
        case ZYDIS_MNEMONIC_VPGATHERQQ:
            return false;
        default:
            break;
    }
    if (in->memop) {
        if (in->riprel || in->no_base || !in->no_index || in->seg || in->addr32 || in->addr16 || tr_compat)
            return false;
        if (in->disp < -256 || in->disp > 1008 || (in->disp & 15) != 0)
            return false;
    }
    return true;
}

u16 ext_insn_written_gprs(const Insn *in) {
    if (in->op != OP_EXT)
        return 0;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (mnem == ZYDIS_MNEMONIC_VPCMPISTRI || mnem == ZYDIS_MNEMONIC_PCMPESTRI || mnem == ZYDIS_MNEMONIC_VPCMPESTRI)
        return (u16)(1u << 1); // writes RCX/ECX
    if (mnem == ZYDIS_MNEMONIC_XGETBV)
        return (u16)((1u << 0) | (1u << 2));
    if (mnem == ZYDIS_MNEMONIC_MULX) {
        u16 m = 0;
        if (ex->op_cnt >= 1 && ex->op_type[0] == EXT_OP_GPR) m |= (u16)(1u << ex->op_reg[0]);
        if (ex->op_cnt >= 2 && ex->op_type[1] == EXT_OP_GPR) m |= (u16)(1u << ex->op_reg[1]);
        return m;
    }
    if (ex->op_cnt >= 1 && ex->op_type[0] == EXT_OP_GPR)
        return (u16)(1u << ex->op_reg[0]);
    return 0;
}

u16 ext_insn_used_gprs(const Insn *in) {
    if (in->op != OP_EXT)
        return 0;
    const ExtDecoded *ex = &in->ext;
    u16 m = ext_insn_written_gprs(in);
    for (u8 k = 0; k < ex->op_cnt; k++) {
        if (ex->op_type[k] == EXT_OP_GPR && ex->op_reg[k] < 16)
            m |= (u16)(1u << ex->op_reg[k]);
    }
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (mnem == ZYDIS_MNEMONIC_MULX)
        m |= (u16)(1u << 2); // implicit RDX/EDX
    else if (mnem == ZYDIS_MNEMONIC_VPCMPISTRI || mnem == ZYDIS_MNEMONIC_PCMPESTRI || mnem == ZYDIS_MNEMONIC_VPCMPESTRI)
        m |= (u16)((1u << 0) | (1u << 1) | (1u << 2));
    else if (mnem == ZYDIS_MNEMONIC_MASKMOVDQU || mnem == ZYDIS_MNEMONIC_VMASKMOVDQU)
        m |= (u16)(1u << 7);
    return m;
}

// Exceptions to the ordinary addr_prepare / ext_load256_pair rules in Tier-2.
bool ext_insn_uses_ad_scratch(const Insn *in) {
    switch ((ZydisMnemonic)in->ext.mnem) {
        case ZYDIS_MNEMONIC_VZEROUPPER: case ZYDIS_MNEMONIC_VZEROALL:
            // Clearing upper halves can use AD to address the YMM backing slots.
            return true;
        case ZYDIS_MNEMONIC_VPMASKMOVD: case ZYDIS_MNEMONIC_VPMASKMOVQ:
        case ZYDIS_MNEMONIC_VMASKMOVPS: case ZYDIS_MNEMONIC_VMASKMOVPD:
            // Masked memory operations call addr_reg even for an empty mask.
            // A plain [base] needs no address calculation.
            return in->riprel || in->no_base || !in->no_index || in->disp != 0;
        case ZYDIS_MNEMONIC_SHA1NEXTE: case ZYDIS_MNEMONIC_SHA1MSG1:
        case ZYDIS_MNEMONIC_SHA1MSG2: case ZYDIS_MNEMONIC_SHA1RNDS4:
        case ZYDIS_MNEMONIC_SHA256MSG1: case ZYDIS_MNEMONIC_SHA256MSG2:
        case ZYDIS_MNEMONIC_SHA256RNDS2:
        case ZYDIS_MNEMONIC_GF2P8MULB: case ZYDIS_MNEMONIC_GF2P8AFFINEQB:
        case ZYDIS_MNEMONIC_GF2P8AFFINEINVQB:
        case ZYDIS_MNEMONIC_VGF2P8MULB: case ZYDIS_MNEMONIC_VGF2P8AFFINEQB:
        case ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB:
            // Alignment guards may call addr_reg(in) directly (clobbering AD).
            return in->memop;
        default:
            return false;
    }
}

bool ext_insn_t2_forbidden(const Insn *in) {
    if (in->op != OP_EXT)
        return false;
    ZydisMnemonic m = (ZydisMnemonic)in->ext.mnem;
    return m == ZYDIS_MNEMONIC_MASKMOVDQU || m == ZYDIS_MNEMONIC_VMASKMOVDQU ||
           m == ZYDIS_MNEMONIC_PCMPISTRM || m == ZYDIS_MNEMONIC_VPCMPISTRM ||
           m == ZYDIS_MNEMONIC_PCMPESTRI || m == ZYDIS_MNEMONIC_VPCMPESTRI ||
           m == ZYDIS_MNEMONIC_PCMPESTRM || m == ZYDIS_MNEMONIC_VPCMPESTRM;
}

bool ext_avx_is_active(void) {
    return tr_avx_active;
}

void ext_ymm_zero_hi_reg(int reg) {
    if (reg >= 0 && reg < 16) {
        u16 wbit = (u16)(1u << reg);
        ymm_allones128_mask &= (u16)~wbit;
        ymm_allones256_mask &= (u16)~wbit;
        ymm_ones16_128_mask &= (u16)~wbit;
        ymm_ones16_256_mask &= (u16)~wbit;
        ymm_bcast16_mask &= (u16)~wbit;
        ymm_sxt8_128_mask &= (u16)~wbit;
        ymm_sxt8_256_mask &= (u16)~wbit;
        ymm_sxt8_bcast16_mask &= (u16)~wbit;
        ymm_zero_hi(reg);
    }
}

bool ext_insn_vec_rw(const Insn *in, u16 *out_read, u16 *out_write) {
    *out_read = 0;
    *out_write = 0;
    if (in->op != OP_EXT)
        return true;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    switch (mnem) {
        case ZYDIS_MNEMONIC_VZEROUPPER: case ZYDIS_MNEMONIC_VZEROALL:
        case ZYDIS_MNEMONIC_MASKMOVDQU: case ZYDIS_MNEMONIC_VMASKMOVDQU:
        case ZYDIS_MNEMONIC_VPMASKMOVD: case ZYDIS_MNEMONIC_VPMASKMOVQ:
        case ZYDIS_MNEMONIC_VMASKMOVPS: case ZYDIS_MNEMONIC_VMASKMOVPD:
        case ZYDIS_MNEMONIC_VGATHERDPS: case ZYDIS_MNEMONIC_VGATHERDPD:
        case ZYDIS_MNEMONIC_VGATHERQPS: case ZYDIS_MNEMONIC_VGATHERQPD:
        case ZYDIS_MNEMONIC_VPGATHERDD: case ZYDIS_MNEMONIC_VPGATHERDQ:
        case ZYDIS_MNEMONIC_VPGATHERQD: case ZYDIS_MNEMONIC_VPGATHERQQ:
        case ZYDIS_MNEMONIC_XGETBV:     case ZYDIS_MNEMONIC_XSETBV:
        case ZYDIS_MNEMONIC_VLDMXCSR:   case ZYDIS_MNEMONIC_VSTMXCSR:
        case ZYDIS_MNEMONIC_SHA1NEXTE:  case ZYDIS_MNEMONIC_SHA1MSG1:
        case ZYDIS_MNEMONIC_SHA1MSG2:   case ZYDIS_MNEMONIC_SHA1RNDS4:
        case ZYDIS_MNEMONIC_SHA256MSG1: case ZYDIS_MNEMONIC_SHA256MSG2:
        case ZYDIS_MNEMONIC_SHA256RNDS2:
            return false;
        default:
            break;
    }
    bool op0_read_only = (mnem == ZYDIS_MNEMONIC_VPTEST || mnem == ZYDIS_MNEMONIC_VTESTPS ||
                          mnem == ZYDIS_MNEMONIC_VTESTPD || mnem == ZYDIS_MNEMONIC_VUCOMISS ||
                          mnem == ZYDIS_MNEMONIC_VUCOMISD || mnem == ZYDIS_MNEMONIC_VCOMISS ||
                          mnem == ZYDIS_MNEMONIC_VCOMISD || mnem == ZYDIS_MNEMONIC_VPCMPISTRI ||
                          mnem == ZYDIS_MNEMONIC_PCMPESTRI || mnem == ZYDIS_MNEMONIC_VPCMPESTRI);
    int fma_ord = 0, fma_kind = 0;
    bool fma_sc = false, fma_dbl = false;
    bool op0_is_rw = is_fma_mnemonic(mnem, &fma_ord, &fma_kind, &fma_sc, &fma_dbl) ||
                     (vnni_kind(mnem) != 0);
    bool op0_write_only_2op =
        (mnem == ZYDIS_MNEMONIC_VMOVAPS || mnem == ZYDIS_MNEMONIC_VMOVAPD ||
         mnem == ZYDIS_MNEMONIC_VMOVUPS || mnem == ZYDIS_MNEMONIC_VMOVUPD ||
         mnem == ZYDIS_MNEMONIC_VMOVDQA || mnem == ZYDIS_MNEMONIC_VMOVDQU ||
         mnem == ZYDIS_MNEMONIC_VMOVNTDQA || mnem == ZYDIS_MNEMONIC_VLDDQU ||
         mnem == ZYDIS_MNEMONIC_VMOVSS || mnem == ZYDIS_MNEMONIC_VMOVSD ||
         mnem == ZYDIS_MNEMONIC_VMOVD || mnem == ZYDIS_MNEMONIC_VMOVQ ||
         mnem == ZYDIS_MNEMONIC_VBROADCASTSS || mnem == ZYDIS_MNEMONIC_VBROADCASTSD ||
         mnem == ZYDIS_MNEMONIC_VBROADCASTF128 || mnem == ZYDIS_MNEMONIC_VBROADCASTI128 ||
         mnem == ZYDIS_MNEMONIC_VPBROADCASTB || mnem == ZYDIS_MNEMONIC_VPBROADCASTW ||
         mnem == ZYDIS_MNEMONIC_VPBROADCASTD || mnem == ZYDIS_MNEMONIC_VPBROADCASTQ ||
         mnem == ZYDIS_MNEMONIC_VPMOVSXBW || mnem == ZYDIS_MNEMONIC_VPMOVSXBD ||
         mnem == ZYDIS_MNEMONIC_VPMOVSXBQ || mnem == ZYDIS_MNEMONIC_VPMOVSXWD ||
         mnem == ZYDIS_MNEMONIC_VPMOVSXWQ || mnem == ZYDIS_MNEMONIC_VPMOVSXDQ ||
         mnem == ZYDIS_MNEMONIC_VPMOVZXBW || mnem == ZYDIS_MNEMONIC_VPMOVZXBD ||
         mnem == ZYDIS_MNEMONIC_VPMOVZXBQ || mnem == ZYDIS_MNEMONIC_VPMOVZXWD ||
         mnem == ZYDIS_MNEMONIC_VPMOVZXWQ || mnem == ZYDIS_MNEMONIC_VPMOVZXDQ ||
         mnem == ZYDIS_MNEMONIC_VCVTDQ2PS || mnem == ZYDIS_MNEMONIC_VCVTPS2DQ ||
         mnem == ZYDIS_MNEMONIC_VCVTTPS2DQ || mnem == ZYDIS_MNEMONIC_VCVTPS2PD ||
         mnem == ZYDIS_MNEMONIC_VCVTDQ2PD || mnem == ZYDIS_MNEMONIC_VCVTPD2PS ||
         mnem == ZYDIS_MNEMONIC_VCVTPD2DQ || mnem == ZYDIS_MNEMONIC_VCVTTPD2DQ);
    u16 rd = 0, wr = 0;
    for (u8 i = 0; i < ex->op_cnt; i++) {
        if (ex->op_type[i] != EXT_OP_VEC)
            continue;
        u16 bit = (u16)(1u << ex->op_reg[i]);
        if (i == 0) {
            if (op0_read_only) {
                rd |= bit;
            } else {
                wr |= bit;
                if (op0_is_rw || (ex->op_cnt <= 2 && !op0_write_only_2op))
                    rd |= bit;
            }
        } else {
            rd |= bit;
        }
    }
    *out_read = rd;
    *out_write = wr;
    return true;
}

bool ext_insn_pure_vec_load_store(const Insn *in, bool *out_is_load, u8 *out_vreg, u8 *out_bytes) {
    if (in->op != OP_EXT || !in->memop || in->ext.op_cnt != 2)
        return false;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    bool is_vec_mov = (mnem == ZYDIS_MNEMONIC_VMOVAPS || mnem == ZYDIS_MNEMONIC_VMOVAPD ||
                       mnem == ZYDIS_MNEMONIC_VMOVUPS || mnem == ZYDIS_MNEMONIC_VMOVUPD ||
                       mnem == ZYDIS_MNEMONIC_VMOVDQA || mnem == ZYDIS_MNEMONIC_VMOVDQU ||
                       mnem == ZYDIS_MNEMONIC_VMOVNTDQ || mnem == ZYDIS_MNEMONIC_VMOVNTDQA ||
                       mnem == ZYDIS_MNEMONIC_VMOVNTPS || mnem == ZYDIS_MNEMONIC_VMOVNTPD ||
                       mnem == ZYDIS_MNEMONIC_VLDDQU);
    bool is_64_mov = (mnem == ZYDIS_MNEMONIC_VMOVSD || mnem == ZYDIS_MNEMONIC_VMOVQ);
    if (!is_vec_mov && !is_64_mov)
        return false;
    if (ex->op_type[0] == EXT_OP_VEC && ex->op_type[1] == EXT_OP_MEM) {
        u8 mb = is_64_mov ? 8 : ex->op_bytes[0];
        if (mb != 8 && mb != 16 && mb != 32)
            return false;
        *out_is_load = true;
        *out_vreg = ex->op_reg[0];
        *out_bytes = mb;
        return true;
    }
    if (ex->op_type[0] == EXT_OP_MEM && ex->op_type[1] == EXT_OP_VEC) {
        u8 mb = is_64_mov ? 8 : ex->op_bytes[1];
        if (mb != 8 && mb != 16 && mb != 32)
            return false;
        *out_is_load = false;
        *out_vreg = ex->op_reg[1];
        *out_bytes = mb;
        return true;
    }
    return false;
}

bool ext_insn_is_licm_vec_const(const Insn *in, u8 *out_dst_vreg, u8 *out_dst_bytes,
                                u8 *out_mem_bytes, bool *out_is_broadcast, u8 *out_bcast_ebytes) {
    if (in->op != OP_EXT || !in->memop || in->ext.op_cnt != 2)
        return false;
    const ExtDecoded *ex = &in->ext;
    if (ex->op_type[0] != EXT_OP_VEC || ex->op_type[1] != EXT_OP_MEM)
        return false;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    u8 db = ex->op_bytes[0];
    if (db != 16 && db != 32)
        return false;
    switch (mnem) {
        case ZYDIS_MNEMONIC_VPBROADCASTB:
            *out_is_broadcast = true; *out_bcast_ebytes = 1; *out_mem_bytes = 1; break;
        case ZYDIS_MNEMONIC_VPBROADCASTW:
            *out_is_broadcast = true; *out_bcast_ebytes = 2; *out_mem_bytes = 2; break;
        case ZYDIS_MNEMONIC_VBROADCASTSS:
        case ZYDIS_MNEMONIC_VPBROADCASTD:
            *out_is_broadcast = true; *out_bcast_ebytes = 4; *out_mem_bytes = 4; break;
        case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VPBROADCASTQ:
            *out_is_broadcast = true; *out_bcast_ebytes = 8; *out_mem_bytes = 8; break;
        case ZYDIS_MNEMONIC_VBROADCASTF128:
        case ZYDIS_MNEMONIC_VBROADCASTI128:
            *out_is_broadcast = true; *out_bcast_ebytes = 16; *out_mem_bytes = 16; break;
        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVUPD:
        case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_VMOVNTDQA: case ZYDIS_MNEMONIC_VLDDQU:
            *out_is_broadcast = false; *out_bcast_ebytes = 0; *out_mem_bytes = db; break;
        default:
            return false;
    }
    *out_dst_vreg = ex->op_reg[0];
    *out_dst_bytes = db;
    return true;
}

void ext_emit_licm_vec_preload(const Insn *in, int dst_vr_lo, int dst_vr_hi, bool is_broadcast, u8 bcast_ebytes) {
    if (is_broadcast) {
        if (bcast_ebytes == 16) {
            ext_vldst(4, true, dst_vr_lo, addr_prepare(in, 16));
        } else {
            ext_vldst(log2sz(bcast_ebytes), true, V_MEM, addr_prepare(in, bcast_ebytes));
            if (bcast_ebytes == 1) VDUPQ_8(dst_vr_lo, V_MEM, 0);
            else if (bcast_ebytes == 2) VDUPQ_16(dst_vr_lo, V_MEM, 0);
            else if (bcast_ebytes == 4) VDUPQ_32(dst_vr_lo, V_MEM, 0);
            else VDUPQ_64(dst_vr_lo, V_MEM, 0);
        }
    } else if (dst_vr_hi >= 0 && dst_vr_hi != dst_vr_lo) {
        ext_load256_pair(in, dst_vr_lo, dst_vr_hi);
    } else {
        ext_vldst(4, true, dst_vr_lo, addr_prepare(in, 16));
    }
}

void ext_emit_licm_vec_materialize(int dst_xreg, int dst_bytes, int src_vr_lo, int src_vr_hi) {
    u16 wbit = (u16)(1u << dst_xreg);
    ymm_allones128_mask &= (u16)~wbit;
    ymm_allones256_mask &= (u16)~wbit;
    ymm_ones16_128_mask &= (u16)~wbit;
    ymm_ones16_256_mask &= (u16)~wbit;
    ymm_bcast16_mask &= (u16)~wbit;
    ymm_sxt8_128_mask &= (u16)~wbit;
    ymm_sxt8_256_mask &= (u16)~wbit;
    ymm_sxt8_bcast16_mask &= (u16)~wbit;
    if (dst_bytes == 32 && tr_avx_active && !ext_ymm_armed) {
        ldst(1, 4, S0, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, mon_fp_mode)});
        u32 *already_on = tr_cc;
        tbz(1, S0, 0, 0);
        for (int hr = 16; hr < 24; hr++)
            VEORQ(hr, hr, hr);
        movimm(S1, 1);
        STRx_U12(S1, CTX, (u32)offsetof(EngineCtx, avx_active));
        logic_reg(0, 1, 0, S0, S0, S1);
        ldst(0, 4, S0, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, mon_fp_mode)});
        *already_on |= ((u32)(tr_cc - already_on) & 0x3fffu) << 5;
        ext_ymm_armed = true;
    }
    vmov128(dst_xreg, src_vr_lo);
    if (dst_bytes == 32) {
        int hi = (src_vr_hi >= 0) ? src_vr_hi : src_vr_lo;
        if (tr_opt_ymm_cache) {
            u8 pin = 0;
            int dh = ymm_cache_get_ex(dst_xreg, false, true, false, ymm_active_slots, &pin);
            if (dh >= 0) {
                vmov128(dh, hi);
                ymm_cache_mark_written_src(dst_xreg, hi);
            } else {
                ymm_store_hi(hi, dst_xreg);
            }
        } else {
            ymm_store_hi(hi, dst_xreg);
        }
    } else {
        ymm_zero_hi(dst_xreg);
    }
}

static void ext_track_ones_mask(const Insn *in) {
    u16 rd256 = 0, wr_any = 0;
    ext_insn_ymm_rw(in, &rd256, &wr_any);
    u16 prev_all128 = ymm_allones128_mask;
    u16 prev_all256 = ymm_allones256_mask;
    u16 prev_bcast16 = ymm_bcast16_mask;
    u16 prev_sxt8_128 = ymm_sxt8_128_mask;
    u16 prev_sxt8_256 = ymm_sxt8_256_mask;
    u16 prev_sxt8_b16 = ymm_sxt8_bcast16_mask;
    ymm_allones128_mask &= (u16)~wr_any;
    ymm_allones256_mask &= (u16)~wr_any;
    ymm_ones16_128_mask &= (u16)~wr_any;
    ymm_ones16_256_mask &= (u16)~wr_any;
    ymm_bcast16_mask &= (u16)~wr_any;
    ymm_sxt8_128_mask &= (u16)~wr_any;
    ymm_sxt8_256_mask &= (u16)~wr_any;
    ymm_sxt8_bcast16_mask &= (u16)~wr_any;
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (mnem == ZYDIS_MNEMONIC_VPCMPEQW && ex->op_cnt == 3 &&
        ex->op_type[0] == EXT_OP_VEC && ex->op_type[1] == EXT_OP_VEC &&
        ex->op_type[2] == EXT_OP_VEC && ex->op_reg[1] == ex->op_reg[2]) {
        u16 bit = (u16)(1u << ex->op_reg[0]);
        ymm_allones128_mask |= bit;
        if (ex->op_bytes[0] == 32)
            ymm_allones256_mask |= bit;
    } else if (mnem == ZYDIS_MNEMONIC_VPSRLW && ex->op_cnt == 3 &&
               ex->op_type[0] == EXT_OP_VEC && ex->op_type[1] == EXT_OP_VEC &&
               ex->op_type[2] == EXT_OP_IMM && ((u8)in->imm == 15)) {
        u16 nbit = (u16)(1u << ex->op_reg[1]);
        u16 dbit = (u16)(1u << ex->op_reg[0]);
        if (ex->op_bytes[0] == 32 && (prev_all256 & nbit)) {
            ymm_ones16_128_mask |= dbit;
            ymm_ones16_256_mask |= dbit;
        } else if (ex->op_bytes[0] == 16 && (prev_all128 & nbit)) {
            ymm_ones16_128_mask |= dbit;
        }
    } else if (mnem == ZYDIS_MNEMONIC_VPBROADCASTW && ex->op_cnt >= 2 &&
               ex->op_type[0] == EXT_OP_VEC) {
        ymm_bcast16_mask |= (u16)(1u << ex->op_reg[0]);
    } else if (mnem == ZYDIS_MNEMONIC_VPMOVSXBW && ex->op_cnt >= 2 &&
               ex->op_type[0] == EXT_OP_VEC) {
        u16 dbit = (u16)(1u << ex->op_reg[0]);
        ymm_sxt8_128_mask |= dbit;
        if (ex->op_bytes[0] == 32) {
            ymm_sxt8_256_mask |= dbit;
            if (ex->op_type[1] == EXT_OP_VEC && (prev_bcast16 & (1u << ex->op_reg[1])))
                ymm_sxt8_bcast16_mask |= dbit;
        }
    } else if ((mnem == ZYDIS_MNEMONIC_VMOVDQA || mnem == ZYDIS_MNEMONIC_VMOVDQU ||
                mnem == ZYDIS_MNEMONIC_VMOVAPS || mnem == ZYDIS_MNEMONIC_VMOVUPS) &&
               ex->op_cnt >= 2 && ex->op_type[0] == EXT_OP_VEC && ex->op_type[1] == EXT_OP_VEC) {
        u16 dbit = (u16)(1u << ex->op_reg[0]);
        u16 sbit = (u16)(1u << ex->op_reg[1]);
        if (prev_bcast16 & sbit)
            ymm_bcast16_mask |= dbit;
        if (prev_sxt8_128 & sbit)
            ymm_sxt8_128_mask |= dbit;
        if (ex->op_bytes[0] == 32) {
            if (prev_sxt8_256 & sbit)
                ymm_sxt8_256_mask |= dbit;
            if (prev_sxt8_b16 & sbit)
                ymm_sxt8_bcast16_mask |= dbit;
        }
    }
}

static bool is_sha_mnemonic(ZydisMnemonic mnem) {
    switch (mnem) {
        case ZYDIS_MNEMONIC_SHA1NEXTE:
        case ZYDIS_MNEMONIC_SHA1MSG1:
        case ZYDIS_MNEMONIC_SHA1MSG2:
        case ZYDIS_MNEMONIC_SHA1RNDS4:
        case ZYDIS_MNEMONIC_SHA256MSG1:
        case ZYDIS_MNEMONIC_SHA256MSG2:
        case ZYDIS_MNEMONIC_SHA256RNDS2:
            return true;
        default:
            return false;
    }
}

static bool ext_insn_requires_avx(const Insn *in) {
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (mnem == ZYDIS_MNEMONIC_VZEROUPPER || mnem == ZYDIS_MNEMONIC_VZEROALL)
        return true;
    if (is_sha_mnemonic(mnem))
        return false;
    if (mnem == ZYDIS_MNEMONIC_GF2P8MULB ||
        mnem == ZYDIS_MNEMONIC_GF2P8AFFINEQB ||
        mnem == ZYDIS_MNEMONIC_GF2P8AFFINEINVQB)
        return false;
    for (u8 i = 0; i < ex->op_cnt && i < 4; i++) {
        if (ex->op_type[i] == EXT_OP_VEC)
            return true;
    }
    return false;
}

bool ext_insn_is_vex_avx(const Insn *in) {
    return in->op == OP_EXT && ext_insn_requires_avx(in);
}

static bool ext_insn_writes_256(const Insn *in) {
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    if (mnem == ZYDIS_MNEMONIC_VPTEST)
        return false;
    return ex->op_cnt >= 1 && ex->op_type[0] == EXT_OP_VEC && ex->op_bytes[0] == 32;
}

bool ext_insn_writes_256_public(const Insn *in) {
    return in->op == OP_EXT && ext_insn_writes_256(in);
}

bool ext_insn_is_pure_gpr(u16 mnem) {
    switch ((ZydisMnemonic)mnem) {
        case ZYDIS_MNEMONIC_XGETBV:
        case ZYDIS_MNEMONIC_XSETBV:
        case ZYDIS_MNEMONIC_ANDN:
        case ZYDIS_MNEMONIC_BEXTR:
        case ZYDIS_MNEMONIC_BLSI:
        case ZYDIS_MNEMONIC_BLSMSK:
        case ZYDIS_MNEMONIC_BLSR:
        case ZYDIS_MNEMONIC_BZHI:
        case ZYDIS_MNEMONIC_MULX:
        case ZYDIS_MNEMONIC_RORX:
        case ZYDIS_MNEMONIC_SARX:
        case ZYDIS_MNEMONIC_SHLX:
        case ZYDIS_MNEMONIC_SHRX:
        case ZYDIS_MNEMONIC_PDEP:
        case ZYDIS_MNEMONIC_PEXT:
        case ZYDIS_MNEMONIC_ADCX:
        case ZYDIS_MNEMONIC_ADOX:
            return true;
        default:
            return false;
    }
}

void emit_ext(const Insn *in, int live) {
    const ExtDecoded *ex = &in->ext;
    ZydisMnemonic mnem = (ZydisMnemonic)ex->mnem;
    u8 op_cnt = ex->op_cnt;
    if (mnem == ZYDIS_MNEMONIC_INVALID) {
        emit_stop(in->rip, "ext: invalid cached opcode");
        return;
    }
    if (!tr_avx_cap && ext_insn_requires_avx(in)) {
        // The translating view has AVX disabled. This is a known #UD even
        // for a valid VEX opcode, so deliver it without retrying on TCG.
        svc(SVC_UD2);
        return;
    }
    if (tr_is_fp_trap() && !ext_insn_is_pure_gpr(ex->mnem)) {
        svc(ext_insn_requires_avx(in) ? SVC_AVX_TRAP : SVC_SIMD_TRAP);
        return;
    }
    if (!tr_avx_active && ext_insn_writes_256(in)) {
        // First 256-bit VEX write in an avx_active==0 block: transition to avx_active=1 via monitor.
        movimm(S0, 1);
        svc(SVC_AVX_MODE);
        return;
    }
    if (tr_avx_active && !ext_ymm_armed && ext_insn_writes_256(in)) {
        // Re-arm EL0 MON_FP_AVX_YMM if an earlier VZEROUPPER cleared bit 0 without trapping.
        // Zero q16..q23 before exposing MON_FP_AVX_YMM=1 so async traps never observe stale EL0/Monitor scratch.
        ldst(1, 4, S0, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, mon_fp_mode)});
        u32 *already_on = tr_cc;
        tbz(1, S0, 0, 0);
        for (int hr = 16; hr < 24; hr++)
            VEORQ(hr, hr, hr);
        movimm(S1, 1);
        STRx_U12(S1, CTX, (u32)offsetof(EngineCtx, avx_active));
        logic_reg(0, 1, 0, S0, S0, S1);
        ldst(0, 4, S0, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, mon_fp_mode)});
        *already_on |= ((u32)(tr_cc - already_on) & 0x3fffu) << 5;
        ext_ymm_armed = true;
    }
    ext_track_ones_mask(in);
    if (!ext_sha1_commutes(in)) {
        if (tr_sha1_rev_mask)
            ext_sha1_rev_flush_all();
        else
            tr_sha1_k_func = -1;
    }
    int slot_limit = ext_insn_ymm_slot_limit(in);
    if (slot_limit == 0)
        ext_ymm_cache_flush_and_drop();
    else if (!tr_t2_mode && slot_limit < ymm_active_slots)
        ext_ymm_cache_evict_above(slot_limit);

    int fma_ord = 0, fma_kind = 0;
    bool fma_sc = false, fma_dbl = false;
    if (is_fma_mnemonic(mnem, &fma_ord, &fma_kind, &fma_sc, &fma_dbl)) {
        u8 vbytes = ex->op_bytes[0];
        int d = ex->op_reg[0];
        int n = ex->op_reg[1];
        if (fma_sc) {
            int s = ex->op_type[2] == EXT_OP_VEC
                        ? ex->op_reg[2]
                        : (ext_vldst(fma_dbl ? 3 : 2, true, V_MEM, addr_prepare(in, fma_dbl ? 8 : 4)), V_MEM);
            emit_fma128(d, d, n, s, fma_ord, fma_kind, true, fma_dbl);
            ymm_zero_hi(d);
            return;
        }
        if (vbytes == 16) {
            int s = ext_vec_src128(in, 2, V_MEM);
            emit_fma128(d, d, n, s, fma_ord, fma_kind, false, fma_dbl);
            ymm_zero_hi(d);
            return;
        }
        if (tr_opt_ymm_cache && !tr_single_step) {
            u8 pin = 0;
            int s_lo = V_MEM, s_hi_r = V_S2;
            bool s_is_vec = (ex->op_type[2] == EXT_OP_VEC);
            int sr = s_is_vec ? ex->op_reg[2] : -1;
            if (!s_is_vec)
                ext_load256_pair(in, V_MEM, V_S2);
            bool allow_d_bypass = (!in->memop && fma_kind < 4 && n != d && (!s_is_vec || sr != d));
            int d_hi_r = ymm_cache_get_ex(d, true, true, allow_d_bypass, slot_limit, &pin);
            int n_hi_r = (n == d) ? d_hi_r : ymm_cache_get_ex(n, true, false, false, slot_limit, &pin);
            if (s_is_vec) {
                s_lo = sr;
                s_hi_r = (sr == d) ? d_hi_r : (sr == n) ? n_hi_r
                                                        : ymm_cache_get_ex(sr, true, false, false, slot_limit, &pin);
            }
            if (d_hi_r >= 0 && n_hi_r >= 0 && s_hi_r >= 0) {
                emit_fma128(d, d, n, s_lo, fma_ord, fma_kind, false, fma_dbl);
                emit_fma128(d_hi_r, d_hi_r, n_hi_r, s_hi_r, fma_ord, fma_kind, false, fma_dbl);
                ymm_cache_mark_written(d);
                return;
            }
            if (d_hi_r < 0 && n_hi_r >= 0 && s_hi_r >= 0 && allow_d_bypass) {
                emit_fma128(d, d, n, s_lo, fma_ord, fma_kind, false, fma_dbl);
                if (fma_ord == 231 && (fma_kind == 0 || fma_kind == 2)) {
                    ymm_load_hi(27, d);
                    emit_fma128(27, 27, n_hi_r, s_hi_r, 231, fma_kind, false, fma_dbl);
                    ymm_store_hi(27, d);
                } else {
                    ymm_load_hi(28, d);
                    emit_fma128(27, 28, n_hi_r, s_hi_r, fma_ord, fma_kind, false, fma_dbl);
                    ymm_store_hi(27, d);
                }
                return;
            }
            if (d_hi_r < 0)
                d_hi_r = ymm_cache_get_ex(d, true, true, false, slot_limit, &pin);
            if (n_hi_r < 0)
                n_hi_r = (n == d) ? d_hi_r : ymm_cache_get_ex(n, true, false, false, slot_limit, &pin);
            if (s_is_vec && s_hi_r < 0)
                s_hi_r = (sr == d) ? d_hi_r : (sr == n) ? n_hi_r
                                                        : ymm_cache_get_ex(sr, true, false, false, slot_limit, &pin);
            if (d_hi_r >= 0 && n_hi_r >= 0 && s_hi_r >= 0) {
                emit_fma128(d, d, n, s_lo, fma_ord, fma_kind, false, fma_dbl);
                emit_fma128(d_hi_r, d_hi_r, n_hi_r, s_hi_r, fma_ord, fma_kind, false, fma_dbl);
                ymm_cache_mark_written(d);
                return;
            }
            ext_ymm_cache_flush_and_drop();
        }
        int s_lo = V_MEM, s_hi_r = V_S2;
        if (ex->op_type[2] == EXT_OP_VEC) {
            int sr = ex->op_reg[2];
            s_lo = sr;
            int home = ymm_resident(sr);
            if (home >= 0)
                s_hi_r = home;
            else
                ymm_load_hi(V_S2, sr);
        } else {
            ext_load256_pair(in, V_MEM, V_S2);
        }
        int d_home = ymm_resident(d);
        int n_home = ymm_resident(n);
        int d_hi_r = d_home;
        int n_hi_r = n_home;
        if (d_home < 0) {
            ymm_load_hi(V_S0, d);
            d_hi_r = V_S0;
        }
        if (n_home < 0) {
            ymm_load_hi(V_S1, n);
            n_hi_r = V_S1;
        }
        emit_fma128(d, d, n, s_lo, fma_ord, fma_kind, false, fma_dbl);
        emit_fma128(d_hi_r, d_hi_r, n_hi_r, s_hi_r, fma_ord, fma_kind, false, fma_dbl);
        if (d_home < 0)
            ymm_store_hi(d_hi_r, d);
        else
            ymm_zero_mask &= (u16)~(1u << d);
        return;
    }

    int vk = vnni_kind(mnem);
    if (vk) {
        u8 vbytes = ex->op_bytes[0];
        int d = ex->op_reg[0];
        int n = ex->op_reg[1];
        if (vbytes == 16) {
            int s = ext_vec_src128(in, 2, V_MEM);
            emit_vnni128(vk, d, n, s);
            ymm_zero_hi(d);
            return;
        }
        if (tr_opt_ymm_cache && !tr_single_step) {
            u8 pin = 0;
            int s_lo = V_MEM, s_hi_r = V_S2;
            bool s_is_vec = (ex->op_type[2] == EXT_OP_VEC);
            int sr = s_is_vec ? ex->op_reg[2] : -1;
            if (!s_is_vec)
                ext_load256_pair(in, V_MEM, V_S2);
            int d_hi_r = ymm_cache_get_ex(d, true, true, false, slot_limit, &pin);
            int n_hi_r = (n == d) ? d_hi_r : ymm_cache_get_ex(n, true, false, false, slot_limit, &pin);
            if (s_is_vec) {
                s_lo = sr;
                s_hi_r = (sr == d) ? d_hi_r : (sr == n) ? n_hi_r
                                                        : ymm_cache_get_ex(sr, true, false, false, slot_limit, &pin);
            }
            if (s_hi_r >= 0 && n_hi_r >= 0 && d_hi_r >= 0) {
                emit_vnni128(vk, d, n, s_lo);
                emit_vnni128(vk, d_hi_r, n_hi_r, s_hi_r);
                ymm_cache_mark_written(d);
                return;
            }
            ext_ymm_cache_flush_and_drop();
        }
        int s_lo = V_MEM, s_hi_r = V_S2;
        if (ex->op_type[2] == EXT_OP_VEC) {
            int sr = ex->op_reg[2];
            s_lo = sr;
            int home = ymm_resident(sr);
            if (home >= 0)
                s_hi_r = home;
            else
                ymm_load_hi(V_S2, sr);
        } else {
            ext_load256_pair(in, V_MEM, V_S2);
        }
        int d_home = ymm_resident(d);
        int n_home = ymm_resident(n);
        int d_hi_r = d_home;
        int n_hi_r = n_home;
        if (d_home < 0) {
            ymm_load_hi(V_S0, d);
            d_hi_r = V_S0;
        }
        if (n_home < 0) {
            ymm_load_hi(V_S1, n);
            n_hi_r = V_S1;
        }
        emit_vnni128(vk, d, n, s_lo);
        emit_vnni128(vk, d_hi_r, n_hi_r, s_hi_r);
        if (d_home < 0)
            ymm_store_hi(d_hi_r, d);
        else
            ymm_zero_mask &= (u16)~(1u << d);
        return;
    }

    if ((mnem == ZYDIS_MNEMONIC_VRSQRTPS || mnem == ZYDIS_MNEMONIC_VRCPPS) && ext_recip_uses_tables(mnem)) {
        // v24..v27 are table scratch. Fetch both halves before committing
        // anything, including when the source aliases the destination.
        bool wide = ex->op_bytes[0] == 32;
        int d = ex->op_reg[0], src = ex->op_reg[1];
        int lo = src, hi = 28;
        if (ex->op_type[1] == EXT_OP_MEM) {
            lo = V_MEM;
            if (wide)
                ext_load256_pair(in, lo, hi);
            else
                ext_vldst(4, true, lo, addr_prepare(in, 16));
        } else if (wide) {
            int vr = ymm_resident(src);
            if (vr < 0)
                ymm_load_hi(hi, src);
            else
                hi = vr;
        }
        bool rsqrt = mnem == ZYDIS_MNEMONIC_VRSQRTPS;
        emit_recip(d, lo, rsqrt, false);
        if (wide) {
            emit_recip(28, hi, rsqrt, false);
            ymm_store_hi(28, d);
        } else {
            ymm_zero_hi(d);
        }
        return;
    }

    if (is_lanewise_vex(mnem)) {
        u8 vbytes = ex->op_bytes[0];
        int d = ex->op_reg[0];
        int n = ex->op_reg[1];
        if (tr_sha1_rev_mask && vbytes == 16 && !in->memop && op_cnt == 3 &&
            ex->op_type[0] == EXT_OP_VEC && ex->op_type[1] == EXT_OP_VEC && ex->op_type[2] == EXT_OP_VEC &&
            (mnem == ZYDIS_MNEMONIC_VPXOR || mnem == ZYDIS_MNEMONIC_VXORPS ||
             mnem == ZYDIS_MNEMONIC_VXORPD || mnem == ZYDIS_MNEMONIC_VPADDD)) {
            int s = ex->op_reg[2];
            if (tr_sha1_rev_mask & ((1u << n) | (1u << s))) {
                sha1_ensure_rev(n);
                sha1_ensure_rev(s);
                if (mnem == ZYDIS_MNEMONIC_VPADDD)
                    VADDQ_32(d, n, s);
                else
                    VEORQ(d, n, s);
                ymm_zero_hi(d);
                tr_sha1_rev_mask |= (u16)(1u << d);
                return;
            }
            tr_sha1_rev_mask &= (u16)~(1u << d);
        }
        int s_idx = 2;
        bool two_vec = (op_cnt == 2) || (op_cnt == 3 && ex->op_type[2] == EXT_OP_IMM);
        if (two_vec)
            s_idx = 1;
        int imm = (int)in->imm;
        bool has_imm = false;
        int c_reg = 0;
        for (u8 i = 0; i < op_cnt; i++) {
            if (ex->op_type[i] == EXT_OP_IMM) {
                has_imm = true;
            }
        }
        bool has_c = (mnem == ZYDIS_MNEMONIC_VPBLENDVB ||
                      mnem == ZYDIS_MNEMONIC_VBLENDVPS ||
                      mnem == ZYDIS_MNEMONIC_VBLENDVPD);
        if (has_c)
            c_reg = ex->op_reg[3];
        bool cnt_is_128 = (mnem == ZYDIS_MNEMONIC_VPSLLW || mnem == ZYDIS_MNEMONIC_VPSLLD ||
                           mnem == ZYDIS_MNEMONIC_VPSLLQ || mnem == ZYDIS_MNEMONIC_VPSRLW ||
                           mnem == ZYDIS_MNEMONIC_VPSRLD || mnem == ZYDIS_MNEMONIC_VPSRLQ ||
                           mnem == ZYDIS_MNEMONIC_VPSRAW || mnem == ZYDIS_MNEMONIC_VPSRAD) && !has_imm;
        bool uses_t2 = mnem == ZYDIS_MNEMONIC_VPSIGNB || mnem == ZYDIS_MNEMONIC_VPSIGNW ||
                       mnem == ZYDIS_MNEMONIC_VPSIGND ||
                       (tr_precise_flags && (mnem == ZYDIS_MNEMONIC_VADDSUBPS || mnem == ZYDIS_MNEMONIC_VADDSUBPD)) ||
                       (mnem == ZYDIS_MNEMONIC_VPERMILPS && !has_imm) ||
                       mnem == ZYDIS_MNEMONIC_VAESKEYGENASSIST;
        if (uses_t2)
            ymm_cache_evict_vreg(29);

        if (mnem == ZYDIS_MNEMONIC_VGF2P8MULB ||
            mnem == ZYDIS_MNEMONIC_VGF2P8AFFINEQB ||
            mnem == ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB) {
            // GFNI helper uses {v24..v27} (plus {v29,v31} for AFFINEINVQB); leaves v30 (V_MEM) untouched.
            // Flush and drop cached YMM high slots so live values in {v24,v25,v26,v29,v31} are never clobbered.
            ext_ymm_cache_flush_and_drop();
            if (vbytes == 16) {
                int s = ext_vec_src128(in, s_idx, V_MEM);
                emit_lane128_op(mnem, d, n, s, 0, imm, has_imm);
                ymm_zero_hi(d);
                return;
            }
            if (ex->op_type[s_idx] != EXT_OP_VEC) {
                // Fault-safe 32B probe: read low 128b and probe byte +31 before modifying d.
                int ar = addr_reg(in);
                ext_vldst(4, true, V_MEM, (Addr){.base = ar, .imm = 0});
                ldst(1, 1, S0, (Addr){.base = ar, .imm = 31});
                ext_vldst(4, true, V_MEM, (Addr){.base = ar, .imm = 16});
                int n_hi = ymm_resident(n);
                if (n_hi < 0) {
                    ymm_load_hi(28, n);
                    n_hi = 28;
                }
                int d_home = ymm_resident(d);
                int out_h = d_home >= 0 ? d_home : 28;
                emit_lane128_op(mnem, out_h, n_hi, V_MEM, 0, imm, has_imm);
                int ar2 = addr_reg(in);
                ext_vldst(4, true, V_MEM, (Addr){.base = ar2, .imm = 0});
                if (d_home < 0)
                    ymm_store_hi(out_h, d);
                else
                    ymm_zero_mask &= (u16)~(1u << d);
                emit_lane128_op(mnem, d, n, V_MEM, 0, imm, has_imm);
                return;
            }
            int sr = ex->op_reg[s_idx];
            int n_hi = ymm_resident(n);
            if (n_hi < 0) {
                ymm_load_hi(28, n);
                n_hi = 28;
            }
            int s_hi = ymm_resident(sr);
            if (s_hi < 0) {
                ymm_load_hi(V_MEM, sr);
                s_hi = V_MEM;
            }
            int d_home = ymm_resident(d);
            int out_h = d_home >= 0 ? d_home : 28;
            emit_lane128_op(mnem, out_h, n_hi, s_hi, 0, imm, has_imm);
            // Store high half before low lane runs.
            if (d_home < 0)
                ymm_store_hi(out_h, d);
            else
                ymm_zero_mask &= (u16)~(1u << d);
            emit_lane128_op(mnem, d, n, sr, 0, imm, has_imm);
            return;
        }

        if (vbytes == 16) {
            int s = 0;
            if (mnem == ZYDIS_MNEMONIC_VMOVDDUP && in->memop) {
                // VEX.128 duplicates one m64. Reading m128 can cross a page.
                ext_vldst(3, true, V_MEM, addr_prepare(in, 8));
                n = V_MEM;
            } else if (two_vec) {
                n = ext_vec_src128(in, 1, V_MEM);
            } else {
                s = ext_vec_src128(in, s_idx, V_MEM);
            }
            emit_lane128_op(mnem, d, n, s, c_reg, imm, has_imm);
            ymm_zero_hi(d);
            return;
        }

        // 256-bit YMM lane-wise operation
        if ((mnem == ZYDIS_MNEMONIC_VXORPS || mnem == ZYDIS_MNEMONIC_VXORPD ||
             mnem == ZYDIS_MNEMONIC_VPXOR) &&
            ex->op_type[s_idx] == EXT_OP_VEC && ex->op_reg[s_idx] == (u8)n) {
            VEORQ(d, d, d);
            ymm_zero_hi(d);
            return;
        }
        int hi_imm = (mnem == ZYDIS_MNEMONIC_VBLENDPS) ? (imm >> 4) :
                     (mnem == ZYDIS_MNEMONIC_VBLENDPD || mnem == ZYDIS_MNEMONIC_VSHUFPD ||
                      mnem == ZYDIS_MNEMONIC_VPERMILPD) ? (imm >> 2) : imm;
        bool zscr = ext_lane_is_zero_scratch(mnem, has_imm);
        if (zscr && in->memop) {
            // Zero-scratch 256-bit memop: load into (T0=27, T1=28), execute low half first (freeing T0=27)
            // so ALL 6 Tier-1 slots {v24,v25,v29,v31,v26,v30} stay preserved with zero slot eviction!
            ext_load256_pair(in, 27, 28);
            emit_lane128_op(mnem, d, two_vec ? 27 : n, two_vec ? 0 : 27, 0, imm, has_imm);
            u8 pin = 0;
            int n_hi = 28, s_hi = 0;
            if (!two_vec) {
                n_hi = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(n, true, false, true, slot_limit, &pin) : ymm_resident(n);
                if (n_hi < 0) {
                    ymm_load_hi(27, n);
                    n_hi = 27;
                }
                s_hi = 28;
            }
            int d_hi = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, false, true, true, slot_limit, &pin) : ymm_resident(d);
            int out_h = d_hi >= 0 ? d_hi : 27;
            emit_lane128_op(mnem, out_h, n_hi, s_hi, 0, hi_imm, has_imm);
            if (d_hi >= 0) {
                if (d >= 8)
                    ymm_cache_mark_written(d);
                else
                    ymm_zero_mask &= (u16)~(1u << d);
            } else {
                ymm_store_hi(out_h, d);
            }
            return;
        }
        if (zscr && !in->memop && tr_opt_ymm_cache && !tr_single_step) {
            // Zero-scratch 256-bit reg-reg: cold operands bypass cleanly via T0=27 / T1=28.
            u8 pin = 0;
            int n_hi = ymm_cache_get_ex(n, true, false, true, slot_limit, &pin);
            if (n_hi < 0) {
                ymm_load_hi(27, n);
                n_hi = 27;
            }
            int s_lo = 0, s_hi = 0;
            if (!two_vec) {
                int sr = ex->op_reg[s_idx];
                s_lo = sr;
                s_hi = (sr == n) ? n_hi : ymm_cache_get_ex(sr, true, false, true, slot_limit, &pin);
                if (s_hi < 0) {
                    ymm_load_hi(28, sr);
                    s_hi = 28;
                }
            }
            int d_hi = ymm_cache_get_ex(d, false, true, true, slot_limit, &pin);
            int out_h = d_hi >= 0 ? d_hi : 27;
            emit_lane128_op(mnem, out_h, n_hi, s_hi, 0, hi_imm, has_imm);
            emit_lane128_op(mnem, d, n, s_lo, 0, imm, has_imm);
            if (d_hi >= 0) {
                if (d >= 8)
                    ymm_cache_mark_written(d);
                else
                    ymm_zero_mask &= (u16)~(1u << d);
            } else {
                ymm_store_hi(out_h, d);
            }
            return;
        }
        if (tr_opt_ymm_cache && !tr_single_step && slot_limit > 0) {
            u8 pin = 0;
            int n_lo = n, n_hi = V_S2, s_lo = 0, s_hi = V_S2, c_lo = c_reg, c_hi = c_reg;
            if (two_vec) {
                if (ex->op_type[1] == EXT_OP_VEC) {
                    int nr = ex->op_reg[1];
                    n_lo = nr;
                    n_hi = ymm_cache_get_ex(nr, true, false, false, slot_limit, &pin);
                } else {
                    ext_load256_pair(in, V_MEM, V_S2);
                    n_lo = V_MEM;
                    n_hi = V_S2;
                }
            } else if (cnt_is_128) {
                s_lo = ext_vec_src128(in, s_idx, V_MEM);
                s_hi = s_lo;
                n_hi = ymm_cache_get_ex(n, true, false, false, slot_limit, &pin);
            } else {
                if (ex->op_type[s_idx] != EXT_OP_VEC) {
                    ext_load256_pair(in, V_MEM, V_S2);
                    s_lo = V_MEM;
                    s_hi = V_S2;
                }
                n_hi = ymm_cache_get_ex(n, true, false, false, slot_limit, &pin);
                if (ex->op_type[s_idx] == EXT_OP_VEC) {
                    int sr = ex->op_reg[s_idx];
                    s_lo = sr;
                    s_hi = (sr == n) ? n_hi : ymm_cache_get_ex(sr, true, false, false, slot_limit, &pin);
                }
            }
            if (has_c) {
                if (c_reg == n && (!two_vec || ex->op_type[1] == EXT_OP_VEC))
                    c_hi = n_hi;
                else if (!two_vec && !cnt_is_128 && ex->op_type[s_idx] == EXT_OP_VEC && c_reg == ex->op_reg[s_idx])
                    c_hi = s_hi;
                else
                    c_hi = ymm_cache_get_ex(c_reg, true, false, false, slot_limit, &pin);
            }
            int d_hi = ymm_cache_get_ex(d, false, true, false, slot_limit, &pin);
            if (n_hi >= 0 && (two_vec || cnt_is_128 || s_hi >= 0) && (!has_c || c_hi >= 0) && d_hi >= 0) {
                emit_lane128_op(mnem, d_hi, n_hi, s_hi, c_hi, hi_imm, has_imm);
                emit_lane128_op(mnem, d, n_lo, s_lo, c_lo, imm, has_imm);
                ymm_cache_mark_written(d);
                return;
            }
            ext_ymm_cache_flush_and_drop();
        }
        int n_lo = n, n_hi = V_S0, s_lo = 0, s_hi = V_S2, c_lo = c_reg, c_hi = c_reg;
        if (two_vec) {
            if (ex->op_type[1] == EXT_OP_VEC) {
                int nr = ex->op_reg[1];
                n_lo = nr;
                int nh = ymm_resident(nr);
                if (nh >= 0) n_hi = nh;
                else ymm_load_hi(V_S0, nr);
            } else {
                ext_load256_pair(in, V_MEM, V_S0);
                n_lo = V_MEM;
            }
        } else if (cnt_is_128) {
            // Shift count operand is always 128-bit XMM/m128 for both halves!
            int nh = ymm_resident(n);
            if (nh >= 0) n_hi = nh;
            else ymm_load_hi(V_S0, n);
            s_lo = ext_vec_src128(in, s_idx, V_MEM);
            s_hi = s_lo;
        } else {
            int nh = ymm_resident(n);
            if (nh >= 0) n_hi = nh;
            else ymm_load_hi(V_S0, n);
            if (ex->op_type[s_idx] == EXT_OP_VEC) {
                int sr = ex->op_reg[s_idx];
                s_lo = sr;
                int sh = ymm_resident(sr);
                if (sh >= 0) s_hi = sh;
                else ymm_load_hi(V_S2, sr);
            } else {
                ext_load256_pair(in, V_MEM, V_S2);
                s_lo = V_MEM;
            }
        }
        // Compute high 128-bit half first so if d == s_lo (e.g. cnt_is_128), s_lo is not clobbered before high half uses it.
        if (has_c) {
            int ch = ymm_resident(c_reg);
            if (ch >= 0) c_hi = ch;
            else { ymm_load_hi(V_S1, c_reg); c_hi = V_S1; }
        }
        int d_home = ymm_resident(d);
        bool d_hi_direct = d_home >= 0 && !(cnt_is_128 && d == s_lo) &&
                           !(mnem == ZYDIS_MNEMONIC_VPBLENDVB && d == 0);
        int d_hi = d_hi_direct ? d_home : V_S0;
        emit_lane128_op(mnem, d_hi, n_hi, s_hi, c_hi, hi_imm, has_imm);
        emit_lane128_op(mnem, d, n_lo, s_lo, c_lo, imm, has_imm);
        if (!d_hi_direct)
            ymm_store_hi(d_hi, d);
        else
            ymm_zero_mask &= (u16)~(1u << d);
        return;
    }

    switch (mnem) {
        case ZYDIS_MNEMONIC_XGETBV: {
            // Intel SDM: check CR4.OSXSAVE (#UD) before ECX (#GP(0)); ECX=0 runs inline,
            // ECX!=0 verifies ECX==1 and CPUID.(0DH,1):EAX[2] in monitor (#GP(0) otherwise).
            LDRx_U12(S0, CTX, (u32)offsetof(EngineCtx, cr4));
            u32 *bad_cr4 = tr_cc;
            tbz(0, S0, 18, 0);
            u32 *ecx_zero = tr_cc;
            cbz(0, 0, 1, 0); // wECX == 0? (ignores upper 32 bits of RCX, preserves flags)
            svc(SVC_XGETBV1);
            u32 *done_svc = tr_cc;
            b_rel(0);
            *ecx_zero |= ((u32)(tr_cc - ecx_zero) & 0x7ffff) << 5;
            LDRx_U12(S0, CTX, (u32)offsetof(EngineCtx, xcr0));
            mov_reg(0, 0, S0);
            lsr_imm(1, 2, S0, 32);
            u32 *done = tr_cc;
            b_rel(0);
            *bad_cr4 |= ((u32)(tr_cc - bad_cr4) & 0x3fff) << 5;
            svc(SVC_UD);
            *done_svc |= (u32)(tr_cc - done_svc) & 0x3ffffff;
            *done |= (u32)(tr_cc - done) & 0x3ffffff;
            return;
        }
        case ZYDIS_MNEMONIC_GF2P8MULB:
        case ZYDIS_MNEMONIC_GF2P8AFFINEQB:
        case ZYDIS_MNEMONIC_GF2P8AFFINEINVQB: {
            ext_ymm_cache_flush_and_drop();
            int vd = ex->op_reg[0];
            int vs = legacy_aligned_src128(in);
            ZydisMnemonic vm = mnem == ZYDIS_MNEMONIC_GF2P8MULB ? ZYDIS_MNEMONIC_VGF2P8MULB
                             : mnem == ZYDIS_MNEMONIC_GF2P8AFFINEQB ? ZYDIS_MNEMONIC_VGF2P8AFFINEQB
                             : ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB;
            int imm = (ex->op_cnt >= 3 && ex->op_type[2] == EXT_OP_IMM) ? (int)(in->imm & 0xFF) : 0;
            emit_lane128_op(vm, vd, vd, vs, 0, imm, ex->op_cnt >= 3);
            return;
        }
        case ZYDIS_MNEMONIC_XSETBV: {
            mov_reg(0, S0, 0);
            bfi(1, S0, 2, 32, 32);
            STRx_U12(S0, CTX, (u32)offsetof(EngineCtx, xcr0));
            movimm(S0, 2);
            svc(SVC_AVX_MODE);
            return;
        }

        // ---- BMI1 ----
        case ZYDIS_MNEMONIC_ANDN: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src1 = ex->op_reg[1];
            int src2 = ext_gpr_src(in, 2, sz, S0);
            logic_reg(sf, 0, 1, dst, src2, src1);
            emit_bmi_flags(sf, dst, live, 0, 0);
            return;
        }
        case ZYDIS_MNEMONIC_BEXTR: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8, width = sf ? 64 : 32;
            int src1 = ext_gpr_src(in, 1, sz, S0);
            int src2 = ex->op_reg[2];
            ubfx(1, S1, src2, 0, 8);
            ubfx(1, S2, src2, 8, 8);
            var_shift(sf, 1, S3, src1, S1);
            add_imm(1, 1, 1, XZR, S1, (u32)width);
            csel(sf, S3, S3, XZR, 3);
            movimm(S1, ~0ULL);
            var_shift(1, 0, S4, S1, S2);
            add_imm(1, 1, 1, XZR, S2, (u32)width);
            csel(1, S4, S4, XZR, 3);
            logic_reg(sf, 0, 1, dst, S3, S4);
            emit_bmi_flags(sf, dst, live, 0, 0);
            return;
        }
        case ZYDIS_MNEMONIC_BLSI: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src = ext_gpr_src_raw(in, 1, sz, S0);
            if (live & F_C) {
                add_imm(sf, 1, 1, XZR, src, 0);
                cset(S3, 1);
            }
            add_reg(sf, 1, 0, S1, XZR, src, 0);
            if (!(live & F_C)) {
                logic_reg(sf, (live & (F_N | F_Z | F_V)) ? 3 : 0, 0, dst, S1, src);
                if (live & F_P)
                    mov_reg(0, R_PF, dst);
                if (live & F_A)
                    mov_reg(1, R_AF, R_PF);
                return;
            }
            logic_reg(sf, 0, 0, dst, S1, src);
            emit_bmi_flags(sf, dst, live, 1, S3);
            return;
        }
        case ZYDIS_MNEMONIC_BLSMSK: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src = ext_gpr_src_raw(in, 1, sz, S0);
            if (live & F_C) {
                add_imm(sf, 1, 1, XZR, src, 0);
                cset(S3, 0);
            }
            add_imm(sf, 1, 0, S1, src, 1);
            logic_reg(sf, 2, 0, dst, S1, src);
            emit_bmi_flags(sf, dst, live, 1, S3);
            return;
        }
        case ZYDIS_MNEMONIC_BLSR: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src = ext_gpr_src_raw(in, 1, sz, S0);
            if (live & F_C) {
                add_imm(sf, 1, 1, XZR, src, 0);
                cset(S3, 0);
            }
            add_imm(sf, 1, 0, S1, src, 1);
            if (!(live & F_C)) {
                logic_reg(sf, (live & (F_N | F_Z | F_V)) ? 3 : 0, 0, dst, S1, src);
                if (live & F_P)
                    mov_reg(0, R_PF, dst);
                if (live & F_A)
                    mov_reg(1, R_AF, R_PF);
                return;
            }
            logic_reg(sf, 0, 0, dst, S1, src);
            emit_bmi_flags(sf, dst, live, 1, S3);
            return;
        }

        // ---- BMI2 ----
        case ZYDIS_MNEMONIC_BZHI: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8, width = sf ? 64 : 32;
            int src1 = ext_gpr_src_raw(in, 1, sz, S0);
            int src2 = ex->op_reg[2];
            ubfx(1, S1, src2, 0, 8);
            movimm(S2, ~0ULL);
            var_shift(1, 0, S2, S2, S1);
            add_imm(1, 1, 1, XZR, S1, (u32)width);
            csel(1, S2, S2, XZR, 3);
            if (live & F_C)
                cset(S3, 2);
            logic_reg(sf, 0, 1, dst, src1, S2);
            emit_bmi_flags(sf, dst, live, 1, S3);
            return;
        }
        case ZYDIS_MNEMONIC_MULX: {
            u8 sz = ex->op_bytes[0];
            int hi = ex->op_reg[0];
            int lo = ex->op_reg[1];
            int sf = sz == 8;
            int src2 = ext_gpr_src(in, 2, sz, S0);
            if (sf) {
                mul(1, S1, 2, src2);
                umulh(S2, 2, src2);
                mov_reg(1, lo, S1);
                mov_reg(1, hi, S2);
            } else {
                mov_reg(0, S1, 2);
                mov_reg(0, S2, src2);
                mul(1, S1, S1, S2);
                mov_reg(0, lo, S1);
                lsr_imm(1, hi, S1, 32);
            }
            return;
        }
        case ZYDIS_MNEMONIC_RORX: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src = ext_gpr_src_raw(in, 1, sz, S0);
            int count = (int)((u64)in->imm & (sf ? 63 : 31));
            extr(sf, dst, src, src, count);
            return;
        }
        case ZYDIS_MNEMONIC_SARX:
        case ZYDIS_MNEMONIC_SHLX:
        case ZYDIS_MNEMONIC_SHRX: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src1 = ext_gpr_src_raw(in, 1, sz, S0);
            int src2 = ex->op_reg[2];
            int op2 = mnem == ZYDIS_MNEMONIC_SHLX ? 0 : (mnem == ZYDIS_MNEMONIC_SHRX ? 1 : 2);
            var_shift(sf, op2, dst, src1, src2);
            return;
        }
        case ZYDIS_MNEMONIC_PDEP: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src1 = ex->op_reg[1];
            // Wave 2.4: Constant-mask PDEP -> branchless UBFX/BFI unroll for <= 6 contiguous 1-bit runs.
            if (tr_opt_const_pext && ex->op_type[2] == EXT_OP_GPR &&
                ex->op_reg[2] < 16 && (tr_const_gpr_mask & (1u << ex->op_reg[2]))) {
                u64 m = sf ? tr_const_gpr_val[ex->op_reg[2]] : (u32)tr_const_gpr_val[ex->op_reg[2]];
                u64 full_m = sf ? ~0ULL : 0xFFFFFFFFULL;
                if (m == 0) {
                    mov_reg(1, dst, XZR);
                    return;
                }
                if (m == full_m) {
                    mov_reg(sf, dst, src1);
                    return;
                }
                int lo[7], wid[7], runs = 0;
                u64 rem = m;
                while (rem && runs <= 6) {
                    int b0 = __builtin_ctzll(rem);
                    u64 sh = rem >> b0;
                    int w = (~sh == 0ULL) ? (64 - b0) : __builtin_ctzll(~sh);
                    lo[runs] = b0;
                    wid[runs] = w;
                    runs++;
                    rem &= ~((w >= 64 ? ~0ULL : ((1ULL << w) - 1ULL)) << b0);
                }
                if (runs <= 6) {
                    int out = (dst != src1) ? dst : S1;
                    int pos = 0;
                    if (lo[0] == 0) {
                        ubfx(sf, out, src1, 0, wid[0]);
                    } else {
                        mov_reg(1, out, XZR);
                        bfi(sf, out, src1, lo[0], wid[0]);
                    }
                    pos += wid[0];
                    for (int k = 1; k < runs; k++) {
                        lsr_imm(sf, S2, src1, pos);
                        bfi(sf, out, S2, lo[k], wid[k]);
                        pos += wid[k];
                    }
                    if (out != dst)
                        mov_reg(sf, dst, out);
                    return;
                }
            }
            int mask = ext_gpr_src(in, 2, sz, S0);
            mov_reg(sf, S1, src1);
            mov_reg(sf, S2, mask);
            mov_reg(1, S3, XZR);
            u32 *skip = tr_cc;
            cbz(0, sf, S2, 0);
            u32 *loop = tr_cc;
            add_reg(sf, 1, 0, S4, XZR, S2, 0);
            logic_reg(sf, 0, 0, S4, S4, S2);
            sbfx(sf, S5, S1, 0, 1);
            logic_reg(sf, 0, 0, S5, S5, S4);
            logic_reg(sf, 1, 0, S3, S3, S5);
            lsr_imm(sf, S1, S1, 1);
            logic_reg(sf, 2, 0, S2, S2, S4);
            cbz(1, sf, S2, (int)(loop - tr_cc));
            *skip |= ((u32)(tr_cc - skip) & 0x7ffff) << 5;
            mov_reg(sf, dst, S3);
            return;
        }
        case ZYDIS_MNEMONIC_PEXT: {
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src1 = ex->op_reg[1];
            // Wave 2.4: Constant-mask PEXT -> branchless UBFX/BFI unroll for <= 6 contiguous 1-bit runs.
            if (tr_opt_const_pext && ex->op_type[2] == EXT_OP_GPR &&
                ex->op_reg[2] < 16 && (tr_const_gpr_mask & (1u << ex->op_reg[2]))) {
                u64 m = sf ? tr_const_gpr_val[ex->op_reg[2]] : (u32)tr_const_gpr_val[ex->op_reg[2]];
                u64 full_m = sf ? ~0ULL : 0xFFFFFFFFULL;
                if (m == 0) {
                    mov_reg(1, dst, XZR);
                    return;
                }
                if (m == full_m) {
                    mov_reg(sf, dst, src1);
                    return;
                }
                int lo[7], wid[7], runs = 0;
                u64 rem = m;
                while (rem && runs <= 6) {
                    int b0 = __builtin_ctzll(rem);
                    u64 sh = rem >> b0;
                    int w = (~sh == 0ULL) ? (64 - b0) : __builtin_ctzll(~sh);
                    lo[runs] = b0;
                    wid[runs] = w;
                    runs++;
                    rem &= ~((w >= 64 ? ~0ULL : ((1ULL << w) - 1ULL)) << b0);
                }
                if (runs <= 6) {
                    int out = (dst != src1) ? dst : S1;
                    int pos = 0;
                    ubfx(sf, out, src1, lo[0], wid[0]);
                    pos += wid[0];
                    for (int k = 1; k < runs; k++) {
                        ubfx(sf, S2, src1, lo[k], wid[k]);
                        bfi(sf, out, S2, pos, wid[k]);
                        pos += wid[k];
                    }
                    if (out != dst)
                        mov_reg(sf, dst, out);
                    return;
                }
            }
            int mask = ext_gpr_src(in, 2, sz, S0);
            mov_reg(sf, S1, src1);
            mov_reg(sf, S2, mask);
            mov_reg(1, S3, XZR);
            movimm(S4, 1);
            u32 *skip = tr_cc;
            cbz(0, sf, S2, 0);
            u32 *loop = tr_cc;
            add_reg(sf, 1, 0, S5, XZR, S2, 0);
            logic_reg(sf, 0, 0, S5, S5, S2);
            logic_reg(sf, 2, 0, S2, S2, S5);
            logic_reg(sf, 0, 0, S5, S1, S5);
            add_reg(1, 1, 0, S0, XZR, S5, 0);
            logic_reg(1, 1, 0, S5, S5, S0);
            asr_imm(1, S5, S5, 63);
            logic_reg(sf, 0, 0, S5, S5, S4);
            logic_reg(sf, 1, 0, S3, S3, S5);
            lsl_imm(sf, S4, S4, 1);
            cbz(1, sf, S2, (int)(loop - tr_cc));
            *skip |= ((u32)(tr_cc - skip) & 0x7ffff) << 5;
            mov_reg(sf, dst, S3);
            return;
        }

        // ---- ADX ----
        case ZYDIS_MNEMONIC_ADCX:
        case ZYDIS_MNEMONIC_ADOX: {
            bool is_adcx = mnem == ZYDIS_MNEMONIC_ADCX;
            u8 sz = ex->op_bytes[0];
            int dst = ex->op_reg[0];
            int sf = sz == 8;
            int src = ext_gpr_src(in, 1, sz, S0);
            if (tr_opt_rmif_adx) {
                // Wave 2.3: FEAT_FlagM2 RMIF zero-MRS/zero-MSR path (preserves all other NZCV bits in hardware!).
                // ARM64 C == !x86 CF (cc=3 LO means CF==1); ARM64 V == x86 OF (cc=6 VS means OF==1).
                cset(S2, is_adcx ? 3 : 6);
                if (!sf) {
                    mov_reg(0, S1, dst);
                    mov_reg(0, S0, src);
                    add_reg(1, 0, 0, S1, S1, S0, 0);
                    add_reg(1, 0, 0, S1, S1, S2, 0);
                    mov_reg(0, dst, S1);
                    if (live & (is_adcx ? F_C : F_V)) {
                        if (is_adcx) {
                            logic_reg(1, 1, 1, S1, XZR, S1); // bit 32 = !carry_out
                            rmif(S1, 31, 2);                 // ROR(S1, 31)[1] = S1[32] -> C
                        } else {
                            rmif(S1, 32, 1);                 // ROR(S1, 32)[0] = S1[32] -> V
                        }
                    }
                } else {
                    add_reg(1, 0, 0, S1, dst, src, 0);
                    add_reg(1, 0, 0, S1, S1, S2, 0);
                    if (live & (is_adcx ? F_C : F_V)) {
                        // Exact unsigned carry-out in bit 63: ((a & b) | ((a | b) & ~sum))[63].
                        logic_reg(1, 0, 0, S2, dst, src);
                        logic_reg(1, 1, 0, S3, dst, src);
                        logic_reg(1, 0, 1, S3, S3, S1);
                        logic_reg(1, 1, 0, S2, S2, S3);
                        mov_reg(1, dst, S1);
                        if (is_adcx) {
                            logic_reg(1, 1, 1, S2, XZR, S2); // bit 63 = !carry_out
                            rmif(S2, 62, 2);                 // ROR(S2, 62)[1] = S2[63] -> C
                        } else {
                            rmif(S2, 63, 1);                 // ROR(S2, 63)[0] = S2[63] -> V
                        }
                    } else {
                        mov_reg(1, dst, S1);
                    }
                }
                return;
            }
            mrs_nzcv(S3);
            if (is_adcx) {
                logic_reg(1, 1, 1, S2, XZR, S3);
                ubfx(1, S2, S2, 29, 1);
            } else {
                ubfx(1, S2, S3, 28, 1);
            }
            if (!sf) {
                mov_reg(0, S1, dst);
                mov_reg(0, S0, src);
                add_reg(1, 0, 0, S1, S1, S0, 0);
                add_reg(1, 0, 0, S1, S1, S2, 0);
                lsr_imm(1, S2, S1, 32);
                mov_reg(0, dst, S1);
            } else {
                add_reg(1, 0, 1, S1, dst, src, 0);
                cset(S4, 2);
                add_reg(1, 0, 1, dst, S1, S2, 0);
                cset(S2, 2);
                logic_reg(1, 1, 0, S2, S4, S2);
            }
            if (live & (is_adcx ? F_C : F_V)) {
                if (is_adcx) {
                    logic_reg(1, 1, 1, S2, XZR, S2);
                    bfi(1, S3, S2, 29, 1);
                } else {
                    bfi(1, S3, S2, 28, 1);
                }
            }
            msr_nzcv(S3);
            return;
        }

        // ---- SHA-NI ----
        case ZYDIS_MNEMONIC_SHA1NEXTE: {
            int vd = ex->op_reg[0];
            if (tr_opt_sha1 && !tr_precise_flags && !in->memop && ex->op_type[1] == EXT_OP_VEC) {
                int vs = ex->op_reg[1];
                sha1_ensure_rev(vd);
                sha1_ensure_rev(vs);
                SHA1H(V_S0, vd);
                VADDQ_32(vd, vs, V_S0);
                tr_sha1_rev_mask |= (u16)(1u << vd);
                return;
            }
            int vs = legacy_aligned_src128(in);
            VDUPQ_32(V_S0, vd, 3);
            SHA1H(V_S0, V_S0);
            VEXTQ_8(V_S0, V_S0, V_S0, 4);
            VADDQ_32(vd, vs, V_S0);
            return;
        }
        case ZYDIS_MNEMONIC_SHA1MSG1: {
            int vd = ex->op_reg[0];
            if (tr_opt_sha1 && !tr_precise_flags && !in->memop && ex->op_type[1] == EXT_OP_VEC &&
                (tr_sha1_rev_mask & ((1u << vd) | (1u << ex->op_reg[1])))) {
                int vs = ex->op_reg[1];
                sha1_ensure_rev(vd);
                sha1_ensure_rev(vs);
                VEXTQ_8(V_S0, vd, vs, 8);
                VEORQ(vd, vd, V_S0);
                tr_sha1_rev_mask |= (u16)(1u << vd);
                return;
            }
            int vs = legacy_aligned_src128(in);
            VEXTQ_8(V_S0, vs, vd, 8);
            VEORQ(vd, vd, V_S0);
            return;
        }
        case ZYDIS_MNEMONIC_SHA1MSG2: {
            int vd = ex->op_reg[0];
            if (tr_opt_sha1 && !tr_precise_flags && !in->memop && ex->op_type[1] == EXT_OP_VEC) {
                int vs = ex->op_reg[1];
                sha1_ensure_rev(vd);
                sha1_ensure_rev(vs);
                SHA1SU1(vd, vs);
                tr_sha1_rev_mask |= (u16)(1u << vd);
                return;
            }
            int vs = legacy_aligned_src128(in);
            vrev128_32(V_S0, vd);
            vrev128_32(V_S1, vs);
            SHA1SU1(V_S0, V_S1);
            vrev128_32(vd, V_S0);
            return;
        }
        case ZYDIS_MNEMONIC_SHA1RNDS4: {
            static const u32 sha1_k[4] = {0x5A827999u, 0x6ED9EBA1u, 0x8F1BBCDCu, 0xCA62C1D6u};
            int vd = ex->op_reg[0];
            int func = (int)((u64)in->imm & 3);
            if (tr_opt_sha1 && !tr_precise_flags && !in->memop && ex->op_type[1] == EXT_OP_VEC) {
                int vs = ex->op_reg[1];
                sha1_ensure_rev(vd);
                sha1_ensure_rev(vs);
                if (tr_sha1_k_func != func) {
                    if (tr_sha1_k_func < 0)
                        VEORQ(27, 27, 27);
                    movimm(S0, sha1_k[func]);
                    VDUPQS(28, S0);
                    tr_sha1_k_func = (int8_t)func;
                }
                VADDQ_32(V_S1, vs, 28);
                if (func == 0)
                    SHA1C(vd, 27, V_S1);
                else if (func == 2)
                    SHA1M(vd, 27, V_S1);
                else
                    SHA1P(vd, 27, V_S1);
                tr_sha1_rev_mask |= (u16)(1u << vd);
                return;
            }
            int vs = legacy_aligned_src128(in);
            vrev128_32(V_S0, vd);
            vrev128_32(V_S1, vs);
            movimm(S0, sha1_k[func]);
            VDUPQS(V_S2, S0);
            VADDQ_32(V_S1, V_S1, V_S2);
            VEORQ(V_S2, V_S2, V_S2);
            if (func == 0)
                SHA1C(V_S0, V_S2, V_S1);
            else if (func == 2)
                SHA1M(V_S0, V_S2, V_S1);
            else
                SHA1P(V_S0, V_S2, V_S1);
            vrev128_32(vd, V_S0);
            return;
        }
        case ZYDIS_MNEMONIC_SHA256MSG1: {
            int vd = ex->op_reg[0];
            int vs = legacy_aligned_src128(in);
            SHA256SU0(vd, vs);
            return;
        }
        case ZYDIS_MNEMONIC_SHA256MSG2: {
            int vd = ex->op_reg[0];
            int vs = legacy_aligned_src128(in);
            VEORQ(V_S0, V_S0, V_S0);
            VZIP2Q_64(V_S1, V_S0, vs);
            SHA256SU1(vd, V_S0, V_S1);
            return;
        }
        case ZYDIS_MNEMONIC_SHA256RNDS2: {
            int vd = ex->op_reg[0];
            if (!tr_precise_flags && !in->memop && ex->op_cnt >= 2 &&
                ex->op_type[1] == EXT_OP_VEC && vd != ex->op_reg[1] && vd != 0 && ex->op_reg[1] != 0 &&
                sha256_claim_v28_v29()) {
                int vs = ex->op_reg[1];
                bool hit = tr_sha256_valid && tr_sha256_abef == vs && tr_sha256_cdgh == vd;
                if (!hit) {
                    VREV64Q_32(V_S0, vs);
                    VREV64Q_32(V_S1, vd);
                    VZIP2Q_64(28, V_S0, V_S1); // [A0,B0,C0,D0]
                    VZIP1Q_64(29, V_S0, V_S1); // [E0,F0,G0,H0]
                }
                VMOVQ(V_S0, 28);
                VMOVQ(V_S1, 29);
                SHA256H(28, 29, 0);
                SHA256H2(29, V_S0, 0);
                VZIP2Q_64(vd, 29, 28);
                VREV64Q_32(vd, vd);
                VEXTQ_8(28, 28, V_S0, 8); // [A2,B2,A0,B0]
                VEXTQ_8(29, 29, V_S1, 8); // [E2,F2,E0,F0]
                tr_sha256_valid = true;
                tr_sha256_abef = vd;
                tr_sha256_cdgh = vs;
                return;
            }
            tr_sha256_cache_invalidate();
            int vs = legacy_aligned_src128(in);
            VREV64Q_32(V_S0, vs);
            VREV64Q_32(V_S1, vd);
            VZIP2Q_64(V_S2, V_S0, V_S1);
            VZIP1Q_64(V_S0, V_S0, V_S1);
            VMOVQ(V_S1, V_S2);
            SHA256H(V_S2, V_S0, 0);
            SHA256H2(V_S0, V_S1, 0);
            VZIP2Q_64(vd, V_S0, V_S2);
            VREV64Q_32(vd, vd);
            return;
        }

        // ---- Stage 5: Special / Cross-lane / Scalar VEX AVX & AVX2 ----
        case ZYDIS_MNEMONIC_VZEROUPPER:
        case ZYDIS_MNEMONIC_VZEROALL: {
            bool all = mnem == ZYDIS_MNEMONIC_VZEROALL;
            if (all) {
                // 32-bit VZEROALL only clears registers 0..7. The host
                // d8..d15 can contain live legacy x87 stack entries.
                for (int r = 0; r < (tr_compat ? 8 : 16); r++)
                    VEORQ(r, r, r);
            }
            // If avx_active==0 already, ymm0-15 high halves and ymm_hi are already zero.
            if (tr_avx_active) {
                for (int r = 0; r < 8; r++)
                    ymm_zero_hi(r);
                for (int s = 0; s < YMM_CACHE_SLOTS; s++) {
                    ymm_cache[s].xreg = -1;
                    ymm_cache[s].dirty = false;
                }
                ymm_dirty_run_cnt = 0;
                u32 hi_need = tr_opt_ymm_cache ? (~(u32)(ymm_zero_mask >> 8) & 0xffu) : 0xffu;
                // While MON_FP_AVX_YMM is clear, a trap doesn't spill q16..q23, so the next XSAVE, host exit or
                // re-arm uses the backing slots of YMM0..7: they must be zero too, not the last spilled values.
                bool hi_all = !tr_compat && __builtin_popcount(hi_need) >= 3;
                tr_ad_page = ~0ULL;
                VEORQ(27, 27, 27);
                movimm(AD, ymm_hi_off(0));
                add_reg(1, 0, 0, AD, CTX, AD, 0);
                // 32-bit code leaves YMM8..15 intact.
                for (int off = 0; off < (hi_all ? 256 : 128); off += 32)
                    VSTP128_I7(27, 27, AD, off);
                if (hi_all) {
                    if (tr_opt_ymm_cache)
                        ymm_zero_mask = 0xffffu;
                } else if (!tr_compat) {
                    for (int r = 8; r < 16; r++)
                        ymm_zero_hi(r);
                }
                // Clear avx_active, then MON_FP_AVX_YMM, in EL0 (reclaiming q16..q23 across exceptions). A trap
                // between the two makes the monitor clear the mode bit itself. The other order would let it set
                // the bit again and leave it set with avx_active 0.
                STRx_U12(XZR, CTX, (u32)offsetof(EngineCtx, avx_active));
                ldst(1, 4, S0, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, mon_fp_mode)});
                movimm(S1, 1);
                logic_reg(0, 0, 1, S0, S0, S1);
                ldst(0, 4, S0, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, mon_fp_mode)});
                ext_ymm_armed = false;
            } else {
                ymm_zero_mask = 0xffffu;
            }
            return;
        }

        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVUPD:
        case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_VMOVNTDQ: case ZYDIS_MNEMONIC_VMOVNTDQA:
        case ZYDIS_MNEMONIC_VMOVNTPS: case ZYDIS_MNEMONIC_VMOVNTPD:
        case ZYDIS_MNEMONIC_VLDDQU: {
            if (in->memop && (mnem == ZYDIS_MNEMONIC_VMOVAPS || mnem == ZYDIS_MNEMONIC_VMOVAPD ||
                              mnem == ZYDIS_MNEMONIC_VMOVDQA || mnem == ZYDIS_MNEMONIC_VMOVNTDQ ||
                              mnem == ZYDIS_MNEMONIC_VMOVNTDQA || mnem == ZYDIS_MNEMONIC_VMOVNTPS ||
                              mnem == ZYDIS_MNEMONIC_VMOVNTPD)) {
                int bits = ex->op_bytes[0] == 32 ? 5 : 4;
                if (!tr_alignment_known(in, bits)) {
                    int ar = addr_reg(in);
                    ubfx(1, S0, ar, 0, bits);
                    cbz(0, 1, S0, 2);
                    svc(SVC_GP0);
                }
            }
            if (ex->op_type[0] == EXT_OP_VEC) {
                u8 vbytes = ex->op_bytes[0];
                int d = ex->op_reg[0];
                if (ex->op_type[1] == EXT_OP_VEC) {
                    int s = ex->op_reg[1];
                    vmov128(d, s);
                    if (vbytes == 32) {
                        if (tr_opt_ymm_cache && (ymm_zero_mask & (1u << s))) {
                            ymm_zero_hi(d);
                        } else if (tr_opt_ymm_cache && !tr_single_step) {
                            u8 pin = 0;
                            int sh = ymm_cache_get_ex(s, true, false, true, slot_limit, &pin);
                            if (sh < 0) {
                                ymm_load_hi(28, s);
                                sh = 28;
                            }
                            int dh = ymm_cache_get_ex(d, false, true, true, slot_limit, &pin);
                            if (dh >= 0) {
                                vmov128(dh, sh);
                                ymm_cache_mark_written_src(d, sh);
                            } else {
                                ymm_store_hi(sh, d);
                            }
                        } else {
                            int sh = ymm_resident(s);
                            if (sh >= 0) {
                                ymm_store_hi(sh, d);
                            } else {
                                ymm_load_hi(27, s);
                                ymm_store_hi(27, d);
                            }
                        }
                    } else {
                        ymm_zero_hi(d);
                        if (tr_sha1_rev_mask & (1u << s))
                            tr_sha1_rev_mask |= (u16)(1u << d);
                        else
                            tr_sha1_rev_mask &= (u16)~(1u << d);
                    }
                } else if (vbytes == 32) {
                    if (tr_opt_ymm_cache && !tr_single_step) {
                        u8 pin = 0;
                        if (tr_t2_mode && !tr_t2_same_page_mem) {
                            // Cross-page #PF exactness: stage into (T0=27, T1=28) before committing d and dh.
                            ext_load256_pair(in, 27, 28);
                            int dh = ymm_cache_get_ex(d, false, true, false, slot_limit, &pin);
                            vmov128(d, 27);
                            if (dh >= 0) {
                                vmov128(dh, 28);
                                ymm_cache_mark_written_src(d, 28);
                            } else {
                                ymm_store_hi(28, d);
                            }
                        } else {
                            int dh = ymm_cache_get_ex(d, false, true, true, slot_limit, &pin);
                            if (dh >= 0) {
                                ext_load256_pair(in, d, dh);
                                ymm_cache_mark_written(d);
                            } else {
                                ext_load256_pair(in, d, 28);
                                ymm_store_hi(28, d);
                            }
                        }
                    } else {
                        int dh = ymm_resident(d);
                        if (dh >= 0) {
                            ext_load256_pair(in, d, dh);
                        } else {
                            ext_load256_pair(in, d, 28);
                            ymm_store_hi(28, d);
                        }
                    }
                } else {
                    ext_vldst(4, true, d, addr_prepare(in, 16));
                    ymm_zero_hi(d);
                }
            } else {
                u8 vbytes = ex->op_bytes[1];
                int s = ex->op_reg[1];
                if (vbytes == 32) {
                    if (tr_opt_ymm_cache && !tr_single_step) {
                        u8 pin = 0;
                        int sh = ymm_cache_get_ex(s, true, false, true, slot_limit, &pin);
                        if (sh < 0) {
                            ymm_load_hi(27, s);
                            sh = 27;
                        }
                        ext_store256_pair(in, s, sh);
                    } else {
                        int sh = ymm_resident(s);
                        if (sh >= 0) {
                            ext_store256_pair(in, s, sh);
                        } else {
                            ymm_load_hi(27, s);
                            ext_store256_pair(in, s, 27);
                        }
                    }
                } else {
                    ext_vldst(4, false, s, addr_prepare(in, 16));
                }
            }
            return;
        }

        case ZYDIS_MNEMONIC_VMOVSS:
        case ZYDIS_MNEMONIC_VMOVSD: {
            enum { T0 = 27 };
            bool isd = mnem == ZYDIS_MNEMONIC_VMOVSD;
            int kind = isd ? 3 : 2, bytes = isd ? 8 : 4;
            if (op_cnt == 3) {
                int d = ex->op_reg[0], n = ex->op_reg[1], s = ex->op_reg[2];
                int dst = (d == s && d != n) ? T0 : d;
                vmov128(dst, n);
                ins_elem(dst, 0, s, 0, bytes);
                vmov128(d, dst);
                ymm_zero_hi(d);
            } else if (ex->op_type[0] == EXT_OP_VEC) {
                int d = ex->op_reg[0];
                ext_vldst(kind, true, d, addr_prepare(in, bytes));
                ymm_zero_hi(d);
            } else {
                int s = ex->op_reg[1];
                ext_vldst(kind, false, s, addr_prepare(in, bytes));
            }
            return;
        }

        case ZYDIS_MNEMONIC_VMOVD:
        case ZYDIS_MNEMONIC_VMOVQ: {
            if (ex->op_type[0] == EXT_OP_VEC) {
                int d = ex->op_reg[0];
                if (ex->op_type[1] == EXT_OP_VEC) {
                    RR(0x1E604000u, d, ex->op_reg[1]); // fmov d, ds (clears upper 64 bits)
                } else if (ex->op_type[1] == EXT_OP_GPR) {
                    RR(ex->op_bytes[1] == 8 ? 0x9E670000u : 0x1E270000u, d, ex->op_reg[1]);
                } else {
                    bool is64 = mnem == ZYDIS_MNEMONIC_VMOVQ;
                    ext_vldst(is64 ? 3 : 2, true, d, addr_prepare(in, is64 ? 8 : 4));
                }
                ymm_zero_hi(d);
            } else {
                int s = ex->op_reg[1];
                if (ex->op_type[0] == EXT_OP_GPR) {
                    RR(ex->op_bytes[0] == 8 ? 0x9E660000u : 0x1E260000u, ex->op_reg[0], s);
                } else {
                    bool is64 = mnem == ZYDIS_MNEMONIC_VMOVQ;
                    ext_vldst(is64 ? 3 : 2, false, s, addr_prepare(in, is64 ? 8 : 4));
                }
            }
            return;
        }

        case ZYDIS_MNEMONIC_VMOVLPS:
        case ZYDIS_MNEMONIC_VMOVLPD:
        case ZYDIS_MNEMONIC_VMOVHPS:
        case ZYDIS_MNEMONIC_VMOVHPD: {
            enum { T0 = 27 };
            bool hi = mnem == ZYDIS_MNEMONIC_VMOVHPS || mnem == ZYDIS_MNEMONIC_VMOVHPD;
            if (op_cnt == 3) {
                int d = ex->op_reg[0], n = ex->op_reg[1];
                ext_vldst(3, true, T0, addr_prepare(in, 8));
                vmov128(d, n);
                ins_elem(d, hi ? 1 : 0, T0, 0, 8);
                ymm_zero_hi(d);
            } else {
                int s = ex->op_reg[1];
                Addr a = addr_prepare(in, 8);
                if (hi) {
                    ins_elem(T0, 0, s, 1, 8);
                    ext_vldst(3, false, T0, a);
                } else {
                    ext_vldst(3, false, s, a);
                }
            }
            return;
        }
        case ZYDIS_MNEMONIC_VMOVLHPS:
        case ZYDIS_MNEMONIC_VMOVHLPS: {
            enum { T0 = 27 };
            bool lh = mnem == ZYDIS_MNEMONIC_VMOVLHPS;
            int d = ex->op_reg[0], n = ex->op_reg[1], s = ex->op_reg[2];
            int dst = (d == s && d != n) ? T0 : d;
            vmov128(dst, n);
            ins_elem(dst, lh ? 1 : 0, s, lh ? 0 : 1, 8);
            vmov128(d, dst);
            ymm_zero_hi(d);
            return;
        }

        case ZYDIS_MNEMONIC_VCVTPH2PS: {
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            int s = ex->op_type[1] == EXT_OP_VEC
                        ? ex->op_reg[1]
                        : (ext_vldst(vbytes == 32 ? 4 : 3, true, V_MEM, addr_prepare(in, vbytes == 32 ? 16 : 8)), V_MEM);
            int src = s;
            if (d == s) {
                vmov128(V_S1, s);
                src = V_S1;
            }
            RR(0x0E217800u, d, src); // fcvtl.4s, .4h
            if (vbytes == 32) {
                RR(0x4E217800u, V_S0, src); // fcvtl2
                ymm_store_hi(V_S0, d);
            } else {
                ymm_zero_hi(d);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VCVTPS2PH: {
            u8 vbytes = ex->op_bytes[1];
            int s = ex->op_reg[1];
            int imm = (int)in->imm;
            bool mxcsr = (imm & 4) != 0;
            if (!mxcsr) {
                int arm = (int[]){0, 2, 1, 3}[imm & 3];
                E(0xD53B4400u | S4); // mrs FPCR
                movimm(S0, ~(3ULL << 22));
                logic_reg(1, 0, 0, S3, S4, S0);
                if (arm) {
                    movimm(S0, (u64)arm << 22);
                    logic_reg(1, 1, 0, S3, S3, S0);
                }
                E(0xD51B4400u | S3);
            }
            int packed = V_S1;
            if (vbytes == 32) {
                ymm_load_hi(V_S0, s);
                RR(0x0E216800u, packed, s);      // fcvtn low 4
                RR(0x4E216800u, packed, V_S0);   // fcvtn2 high 4
            } else {
                RR(0x0E216800u, packed, s);
            }
            if (!mxcsr)
                E(0xD51B4400u | S4);
            if (ex->op_type[0] == EXT_OP_VEC) {
                int d = ex->op_reg[0];
                vmov128(d, packed);
                ymm_zero_hi(d);
            } else {
                ext_vldst(vbytes == 32 ? 4 : 3, false, packed, addr_prepare(in, vbytes == 32 ? 16 : 8));
            }
            return;
        }

        case ZYDIS_MNEMONIC_VRSQRTSS:
        case ZYDIS_MNEMONIC_VRCPSS: {
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int s = ex->op_type[2] == EXT_OP_VEC
                        ? ex->op_reg[2]
                        : (ext_vldst(2, true, V_MEM, addr_prepare(in, 4)), V_MEM);
            // Preserve the first operand's upper lanes and any aliased source.
            // The upper lanes come from n below. In the hardware path
            // write the estimate directly to the uncached temporary, so
            // scalar_fp_result does not alias a live v24 YMM cache slot.
            if (ext_recip_uses_tables(mnem))
                emit_recip(28, s, mnem == ZYDIS_MNEMONIC_VRSQRTSS, true);
            else
                RR(mnem == ZYDIS_MNEMONIC_VRSQRTSS ? 0x7EA1D800u : 0x5EA1D800u, 28, s);
            vmov128(d, n);
            ins_elem(d, 0, 28, 0, 4);
            ymm_zero_hi(d);
            return;
        }
        case ZYDIS_MNEMONIC_VADDSS:  case ZYDIS_MNEMONIC_VADDSD:
        case ZYDIS_MNEMONIC_VSUBSS:  case ZYDIS_MNEMONIC_VSUBSD:
        case ZYDIS_MNEMONIC_VMULSS:  case ZYDIS_MNEMONIC_VMULSD:
        case ZYDIS_MNEMONIC_VDIVSS:  case ZYDIS_MNEMONIC_VDIVSD:
        case ZYDIS_MNEMONIC_VMINSS:  case ZYDIS_MNEMONIC_VMINSD:
        case ZYDIS_MNEMONIC_VMAXSS:  case ZYDIS_MNEMONIC_VMAXSD:
        case ZYDIS_MNEMONIC_VSQRTSS: case ZYDIS_MNEMONIC_VSQRTSD: {
            enum { T0 = 27 };
            bool isd = mnem == ZYDIS_MNEMONIC_VADDSD || mnem == ZYDIS_MNEMONIC_VSUBSD ||
                       mnem == ZYDIS_MNEMONIC_VMULSD || mnem == ZYDIS_MNEMONIC_VDIVSD ||
                       mnem == ZYDIS_MNEMONIC_VMINSD || mnem == ZYDIS_MNEMONIC_VMAXSD ||
                       mnem == ZYDIS_MNEMONIC_VSQRTSD;
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int s = ex->op_type[2] == EXT_OP_VEC
                        ? ex->op_reg[2]
                        : (ext_vldst(isd ? 3 : 2, true, V_MEM, addr_prepare(in, isd ? 8 : 4)), V_MEM);
            u32 fsz = isd ? 1u << 22 : 0;
            bool direct_d = (d == n) && tr_fpcr_merges_scalar;
            int res_v = direct_d ? d : T0;
            if (mnem == ZYDIS_MNEMONIC_VSQRTSS || mnem == ZYDIS_MNEMONIC_VSQRTSD) {
                RR(0x1E21C000u | fsz, res_v, s);
            } else if (!tr_fpcr_merges_scalar &&
                       (mnem == ZYDIS_MNEMONIC_VMINSS || mnem == ZYDIS_MNEMONIC_VMINSD ||
                        mnem == ZYDIS_MNEMONIC_VMAXSS || mnem == ZYDIS_MNEMONIC_VMAXSD)) {
                bool is_max = mnem == ZYDIS_MNEMONIC_VMAXSS || mnem == ZYDIS_MNEMONIC_VMAXSD;
                RRR(0x7EA0E400u | fsz, res_v, is_max ? n : s, is_max ? s : n); // fcmgt scalar
                RRR(0x6E601C00u, res_v, n, s);                                 // bsl
            } else {
                u32 base = (mnem == ZYDIS_MNEMONIC_VADDSS || mnem == ZYDIS_MNEMONIC_VADDSD) ? 0x1E202800u :
                           (mnem == ZYDIS_MNEMONIC_VSUBSS || mnem == ZYDIS_MNEMONIC_VSUBSD) ? 0x1E203800u :
                           (mnem == ZYDIS_MNEMONIC_VMULSS || mnem == ZYDIS_MNEMONIC_VMULSD) ? 0x1E200800u :
                           (mnem == ZYDIS_MNEMONIC_VDIVSS || mnem == ZYDIS_MNEMONIC_VDIVSD) ? 0x1E201800u :
                           (mnem == ZYDIS_MNEMONIC_VMINSS || mnem == ZYDIS_MNEMONIC_VMINSD) ? 0x1E205800u : 0x1E204800u;
                RRR(base | fsz, res_v, n, s);
            }
            if (!direct_d) {
                vmov128(d, n);
                ins_elem(d, 0, T0, 0, isd ? 8 : 4);
            }
            ymm_zero_hi(d);
            return;
        }

        // Scalar FP conversions & comparisons
        case ZYDIS_MNEMONIC_VCVTSI2SS:
        case ZYDIS_MNEMONIC_VCVTSI2SD: {
            enum { T0 = 27 };
            bool isd = mnem == ZYDIS_MNEMONIC_VCVTSI2SD;
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int sz = ex->op_bytes[2] == 8 ? 8 : 4;
            int sr = ext_gpr_src(in, 2, sz, S0);
            bool direct_d = (d == n) && tr_fpcr_merges_scalar;
            RR((sz == 8 ? 0x9E220000u : 0x1E220000u) | (isd ? 1u << 22 : 0), direct_d ? d : T0, sr);
            if (!direct_d) {
                vmov128(d, n);
                ins_elem(d, 0, T0, 0, isd ? 8 : 4);
            }
            ymm_zero_hi(d);
            return;
        }
        case ZYDIS_MNEMONIC_VCVTSS2SI:
        case ZYDIS_MNEMONIC_VCVTTSS2SI:
        case ZYDIS_MNEMONIC_VCVTSD2SI:
        case ZYDIS_MNEMONIC_VCVTTSD2SI: {
            enum { T0 = 27 };
            bool isd = mnem == ZYDIS_MNEMONIC_VCVTSD2SI || mnem == ZYDIS_MNEMONIC_VCVTTSD2SI;
            bool trunc = mnem == ZYDIS_MNEMONIC_VCVTTSS2SI || mnem == ZYDIS_MNEMONIC_VCVTTSD2SI;
            u8 gsz = ex->op_bytes[0];
            int gd = ex->op_reg[0];
            int s = ex->op_type[1] == EXT_OP_VEC
                        ? ex->op_reg[1]
                        : (ext_vldst(isd ? 3 : 2, true, V_MEM, addr_prepare(in, isd ? 8 : 4)), V_MEM);
            // Always use ARMv8.5 FEAT_FRINTTS (FRINT32Z/X, FRINT64Z/X) + FCVTZS for exact x86 Integer Indefinite.
            u32 frint = (trunc ? (gsz == 8 ? 0x1E294000u : 0x1E284000u)
                               : (gsz == 8 ? 0x1E29C000u : 0x1E28C000u)) | (isd ? 1u << 22 : 0);
            if (tr_fpcr_merges_scalar)
                E(0x6F00E400u | T0); // break FPCR.NEP dependency chain
            RR(frint, T0, s);
            RR((gsz == 8 ? 0x9E380000u : 0x1E380000u) | (isd ? 1u << 22 : 0), gd, T0);
            return;
        }
        case ZYDIS_MNEMONIC_VCVTSS2SD:
        case ZYDIS_MNEMONIC_VCVTSD2SS: {
            enum { T0 = 27 };
            bool to_dbl = mnem == ZYDIS_MNEMONIC_VCVTSS2SD;
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int s = ex->op_type[2] == EXT_OP_VEC
                        ? ex->op_reg[2]
                        : (ext_vldst(to_dbl ? 2 : 3, true, V_MEM, addr_prepare(in, to_dbl ? 4 : 8)), V_MEM);
            bool direct_d = (d == n) && tr_fpcr_merges_scalar;
            RR(to_dbl ? 0x1E22C000u : 0x1E624000u, direct_d ? d : T0, s);
            if (!direct_d) {
                vmov128(d, n);
                ins_elem(d, 0, T0, 0, to_dbl ? 8 : 4);
            }
            ymm_zero_hi(d);
            return;
        }
        case ZYDIS_MNEMONIC_VCVTPS2PD:
        case ZYDIS_MNEMONIC_VCVTDQ2PD: {
            bool is_int = mnem == ZYDIS_MNEMONIC_VCVTDQ2PD;
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            if (vbytes == 16) {
                int s = ex->op_type[1] == EXT_OP_VEC
                            ? ex->op_reg[1]
                            : (ext_vldst(3, true, V_MEM, addr_prepare(in, 8)), V_MEM);
                if (is_int) {
                    E(0x0F20A400u | (u32)s << 5 | V_S0); // sshll vS0.2d, vS.2s, #0
                    RR(0x4E61D800u, d, V_S0);            // scvtf vD.2d, vS0.2d
                } else {
                    RR(0x0E617800u, d, s);               // fcvtl vD.2d, vS.2s
                }
                ymm_zero_hi(d);
            } else {
                int s = ex->op_type[1] == EXT_OP_VEC
                            ? ex->op_reg[1]
                            : (ext_vldst(4, true, V_MEM, addr_prepare(in, 16)), V_MEM);
                vmov128(V_S0, s);
                if (is_int) {
                    E(0x4F20A400u | (u32)V_S0 << 5 | V_S1); // sshll2 vS1.2d, vS0.4s, #0
                    RR(0x4E61D800u, V_S1, V_S1);            // scvtf vS1.2d, vS1.2d
                    E(0x0F20A400u | (u32)V_S0 << 5 | V_S0); // sshll vS0.2d, vS0.2s, #0
                    RR(0x4E61D800u, d, V_S0);               // scvtf vD.2d, vS0.2d
                } else {
                    RR(0x4E617800u, V_S1, V_S0);            // fcvtl2 vS1.2d, vS0.4s
                    RR(0x0E617800u, d, V_S0);               // fcvtl vD.2d, vS0.2s
                }
                ymm_store_hi(V_S1, d);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VCVTPD2PS:
        case ZYDIS_MNEMONIC_VCVTPD2DQ:
        case ZYDIS_MNEMONIC_VCVTTPD2DQ: {
            bool is_ps = mnem == ZYDIS_MNEMONIC_VCVTPD2PS;
            bool trunc = mnem == ZYDIS_MNEMONIC_VCVTTPD2DQ;
            int d = ex->op_reg[0];
            u8 sbytes = ex->op_bytes[1] == 32 ? 32 : 16;
            if (sbytes == 16) {
                int s = ex->op_type[1] == EXT_OP_VEC
                            ? ex->op_reg[1]
                            : (ext_vldst(4, true, V_MEM, addr_prepare(in, 16)), V_MEM);
                if (is_ps) {
                    RR(0x0E616800u, d, s); // fcvtn vD.2s, vS.2d
                } else {
                    RR(trunc ? 0x4E61E800u : 0x6E61E800u, V_S0, s);
                    RR(0x4EE1B800u, V_S0, V_S0);
                    RR(0x0EA12800u, d, V_S0); // xtn vD.2s, vS0.2d
                }
            } else {
                int s_lo = V_MEM, s_hi = V_S2;
                if (ex->op_type[1] == EXT_OP_VEC) {
                    int sr = ex->op_reg[1];
                    vmov128(V_MEM, sr);
                    ymm_load_hi(V_S2, sr);
                } else {
                    ext_load256_pair(in, V_MEM, V_S2);
                }
                if (is_ps) {
                    RR(0x0E616800u, d, s_lo);    // fcvtn vD.2s, s_lo.2d
                    RR(0x4E616800u, d, s_hi);    // fcvtn2 vD.4s, s_hi.2d
                } else {
                    RR(trunc ? 0x4E61E800u : 0x6E61E800u, V_S0, s_lo);
                    RR(0x4EE1B800u, V_S0, V_S0);
                    RR(trunc ? 0x4E61E800u : 0x6E61E800u, V_S1, s_hi);
                    RR(0x4EE1B800u, V_S1, V_S1);
                    RR(0x0EA12800u, d, V_S0);    // xtn vD.2s, vS0.2d
                    RR(0x4EA12800u, d, V_S1);    // xtn2 vD.4s, vS1.2d
                }
            }
            ymm_zero_hi(d);
            return;
        }
        case ZYDIS_MNEMONIC_VCVTDQ2PS:
        case ZYDIS_MNEMONIC_VCVTPS2DQ:
        case ZYDIS_MNEMONIC_VCVTTPS2DQ: {
            enum { T0 = 27, T1 = 28 };
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            u8 pin = 0;
            int s_lo = V_MEM, s_hi = V_S2;
            if (ex->op_type[1] == EXT_OP_VEC) {
                int sr = ex->op_reg[1];
                s_lo = sr;
                if (vbytes == 32) {
                    int sh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(sr, true, false, true, slot_limit, &pin) : ymm_resident(sr);
                    if (sh >= 0) s_hi = sh;
                    else { ymm_load_hi(T1, sr); s_hi = T1; }
                }
            } else if (vbytes == 32) {
                ext_load256_pair(in, V_MEM, V_S2);
            } else {
                ext_vldst(4, true, V_MEM, addr_prepare(in, 16));
            }
            int d_hi = T1;
            bool d_hi_cached = false;
            if (vbytes == 32) {
                int dh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, false, true, true, slot_limit, &pin) : ymm_resident(d);
                if (dh >= 0) {
                    d_hi = dh;
                    d_hi_cached = true;
                }
            }
            for (int lane = 0; lane < (vbytes == 32 ? 2 : 1); lane++) {
                int src = lane == 0 ? s_lo : s_hi;
                int dst = lane == 0 ? d : d_hi;
                if (mnem == ZYDIS_MNEMONIC_VCVTDQ2PS) {
                    RR(0x4E21D800u, dst, src);
                } else {
                    RR(mnem == ZYDIS_MNEMONIC_VCVTPS2DQ ? 0x6E21E800u : 0x4E21E800u, T0, src);
                    RR(0x4EA1B800u, dst, T0);
                }
            }
            if (vbytes == 32) {
                if (!d_hi_cached)
                    ymm_store_hi(d_hi, d);
                else if (d >= 8)
                    ymm_cache_mark_written(d);
                else
                    ymm_zero_mask &= (u16)~(1u << d);
            } else {
                ymm_zero_hi(d);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VUCOMISD:
        case ZYDIS_MNEMONIC_VCOMISS:  case ZYDIS_MNEMONIC_VCOMISD: {
            bool isd = mnem == ZYDIS_MNEMONIC_VUCOMISD || mnem == ZYDIS_MNEMONIC_VCOMISD;
            bool sig = mnem == ZYDIS_MNEMONIC_VCOMISS || mnem == ZYDIS_MNEMONIC_VCOMISD;
            int d = ex->op_reg[0];
            int s = ex->op_type[1] == EXT_OP_VEC
                        ? ex->op_reg[1]
                        : (ext_vldst(isd ? 3 : 2, true, V_MEM, addr_prepare(in, isd ? 8 : 4)), V_MEM);
            E((sig ? 0x1E202010u : 0x1E202000u) | (isd ? 1u << 22 : 0) | (u32)s << 16 | (u32)d << 5);
            if (live & F_P)
                cset(R_PF, 7);
            axflag();
            if (live & F_A)
                mov_reg(1, R_AF, R_PF);
            return;
        }

        // Broadcasts (use T0=27 for memop scalar/128b staging -> preserves ALL 6 Tier-1 slots!)
        case ZYDIS_MNEMONIC_VBROADCASTF128:
        case ZYDIS_MNEMONIC_VBROADCASTI128: {
            int d = ex->op_reg[0];
            if (tr_t2_mode) {
                ext_vldst(4, true, 27, addr_prepare(in, 16));
                vmov128(d, 27);
            } else {
                ext_vldst(4, true, d, addr_prepare(in, 16));
            }
            if (tr_opt_ymm_cache && !tr_single_step) {
                u8 pin = 0;
                int dh = ymm_cache_get_ex(d, false, true, true, slot_limit, &pin);
                if (dh >= 0) {
                    vmov128(dh, d);
                    ymm_cache_mark_written_src(d, d);
                } else {
                    ymm_store_hi(d, d);
                }
            } else {
                ymm_store_hi(d, d);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VBROADCASTSS:
        case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VPBROADCASTB:
        case ZYDIS_MNEMONIC_VPBROADCASTW:
        case ZYDIS_MNEMONIC_VPBROADCASTD:
        case ZYDIS_MNEMONIC_VPBROADCASTQ: {
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            int ebytes = mnem == ZYDIS_MNEMONIC_VPBROADCASTB ? 1 :
                         mnem == ZYDIS_MNEMONIC_VPBROADCASTW ? 2 :
                         (mnem == ZYDIS_MNEMONIC_VBROADCASTSD || mnem == ZYDIS_MNEMONIC_VPBROADCASTQ) ? 8 : 4;
            int s = 27;
            if (ex->op_type[1] == EXT_OP_VEC) {
                s = ex->op_reg[1];
            } else {
                ext_vldst(log2sz(ebytes), true, 27, addr_prepare(in, ebytes));
            }
            if (ebytes == 1) VDUPQ_8(d, s, 0);
            else if (ebytes == 2) VDUPQ_16(d, s, 0);
            else if (ebytes == 4) VDUPQ_32(d, s, 0);
            else VDUPQ_64(d, s, 0);
            if (vbytes == 32) {
                if (tr_opt_ymm_cache && !tr_single_step) {
                    u8 pin = 0;
                    int dh = ymm_cache_get_ex(d, false, true, true, slot_limit, &pin);
                    if (dh >= 0) {
                        vmov128(dh, d);
                        ymm_cache_mark_written_src(d, d);
                    } else {
                        ymm_store_hi(d, d);
                    }
                } else {
                    ymm_store_hi(d, d);
                }
            } else {
                ymm_zero_hi(d);
            }
            return;
        }

        // Insert / Extract 128-bit half (YMM cache-aware: uses only T0=27, T1=28, and V_MEM=30 on memop)
        case ZYDIS_MNEMONIC_VINSERTF128:
        case ZYDIS_MNEMONIC_VINSERTI128: {
            enum { T0 = 27, T1 = 28 };
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int s = ext_vec_src128(in, 2, V_MEM);
            int lane = (int)((u64)in->imm & 1);
            u8 pin = 0;
            if (lane == 0) {
                int nh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(n, true, false, true, slot_limit, &pin) : ymm_resident(n);
                int n_hi = nh >= 0 ? nh : (ymm_load_hi(T0, n), T0);
                int dh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, false, true, true, slot_limit, &pin) : ymm_resident(d);
                if (dh >= 0) {
                    vmov128(dh, n_hi);
                    if (d >= 8) ymm_cache_mark_written_src(d, n_hi);
                    else ymm_zero_mask &= (u16)~(1u << d);
                } else {
                    ymm_store_hi(n_hi, d);
                }
                vmov128(d, s);
            } else {
                int dh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, false, true, true, slot_limit, &pin) : ymm_resident(d);
                if (dh >= 0) {
                    vmov128(dh, s);
                    if (d >= 8) ymm_cache_mark_written_src(d, s);
                    else ymm_zero_mask &= (u16)~(1u << d);
                } else {
                    vmov128(T1, s);
                    ymm_store_hi(T1, d);
                }
                vmov128(d, n);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VEXTRACTF128:
        case ZYDIS_MNEMONIC_VEXTRACTI128: {
            enum { T0 = 27 };
            int s = ex->op_reg[1];
            int lane = (int)((u64)in->imm & 1);
            int src = s;
            if (lane == 1) {
                u8 pin = 0;
                int sh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(s, true, false, true, slot_limit, &pin) : ymm_resident(s);
                if (sh >= 0) {
                    src = sh;
                } else {
                    ymm_load_hi(T0, s);
                    src = T0;
                }
            }
            if (ex->op_type[0] == EXT_OP_VEC) {
                int d = ex->op_reg[0];
                vmov128(d, src);
                ymm_zero_hi(d);
            } else {
                ext_vldst(4, false, src, addr_prepare(in, 16));
            }
            return;
        }

        // 256-bit cross-lane permutations (YMM cache-aware)
        case ZYDIS_MNEMONIC_VPERM2F128:
        case ZYDIS_MNEMONIC_VPERM2I128: {
            enum { T0 = 27, T1 = 28 };
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int imm = (int)((u64)in->imm & 0xff);
            u8 pin = 0;
            int s_lo = V_MEM, s_hi = V_S2;
            if (ex->op_type[2] == EXT_OP_VEC) {
                int sr = ex->op_reg[2];
                s_lo = sr;
                int sh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(sr, true, false, false, slot_limit, &pin) : ymm_resident(sr);
                if (sh >= 0) s_hi = sh;
                else ymm_load_hi(V_S2, sr);
            } else {
                ext_load256_pair(in, V_MEM, V_S2);
            }
            int nh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(n, true, false, false, slot_limit, &pin) : ymm_resident(n);
            int n_hi = nh;
            if (n_hi < 0) {
                if (ex->op_type[2] == EXT_OP_VEC) {
                    ymm_load_hi(V_MEM, n);
                    n_hi = V_MEM;
                } else {
                    ext_ymm_cache_flush_and_drop();
                    ymm_load_hi(V_S1, n);
                    n_hi = V_S1;
                }
            }
            int halves[4] = {n, n_hi, s_lo, s_hi};
            if (imm & 0x08) VEORQ(T0, T0, T0); else vmov128(T0, halves[imm & 3]);
            if (imm & 0x80) VEORQ(T1, T1, T1); else vmov128(T1, halves[(imm >> 4) & 3]);
            vmov128(d, T0);
            u8 dpin = 0;
            int dh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, false, true, true, slot_limit, &dpin) : ymm_resident(d);
            if (dh >= 0) {
                vmov128(dh, T1);
                if (d >= 8) ymm_cache_mark_written_src(d, T1);
                else ymm_zero_mask &= (u16)~(1u << d);
            } else {
                ymm_store_hi(T1, d);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VPERMQ:
        case ZYDIS_MNEMONIC_VPERMPD: {
            enum { T0 = 27, T1 = 28 };
            int d = ex->op_reg[0];
            int imm = (int)((u64)in->imm & 0xff);
            u8 pin = 0;
            int s_lo = V_MEM, s_hi = V_S2;
            if (ex->op_type[1] == EXT_OP_VEC) {
                int sr = ex->op_reg[1];
                s_lo = sr;
                int sh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(sr, true, false, false, slot_limit, &pin) : ymm_resident(sr);
                if (sh >= 0) s_hi = sh;
                else {
                    if (tr_opt_ymm_cache && !tr_single_step)
                        ext_ymm_cache_evict_above(4);
                    ymm_load_hi(V_S2, sr);
                }
            } else {
                ext_load256_pair(in, V_MEM, V_S2);
            }
            int dh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, false, true, true, slot_limit, &pin) : ymm_resident(d);
            bool direct_hi = dh >= 0 && dh != s_lo && dh != s_hi;
            int out_lo = (d != s_lo && d != s_hi) ? d : T0;
            int out_hi = direct_hi ? dh : T1;
            ext_emit_permq_half(out_lo, s_lo, s_hi, (u8)(imm & 0xf));
            if ((imm & 0xf) == ((imm >> 4) & 0xf))
                vmov128(out_hi, out_lo);
            else
                ext_emit_permq_half(out_hi, s_lo, s_hi, (u8)((imm >> 4) & 0xf));
            vmov128(d, out_lo);
            if (dh >= 0) {
                if (!direct_hi)
                    vmov128(dh, out_hi);
                if (d >= 8) ymm_cache_mark_written_src(d, out_hi);
                else ymm_zero_mask &= (u16)~(1u << d);
            } else {
                ymm_store_hi(out_hi, d);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VPERMD:
        case ZYDIS_MNEMONIC_VPERMPS: {
            enum { T0 = 27, T1 = 28, T2 = 29 };
            int d = ex->op_reg[0];
            int idx_r = ex->op_reg[1];
            if (ex->op_type[2] == EXT_OP_VEC) {
                int sr = ex->op_reg[2];
                vmov128(V_S0, sr);
                ymm_load_hi(V_S1, sr);
            } else {
                ext_load256_pair(in, V_S0, V_S1);
            }
            E(0x4F000400u | (7u << 5) | T2); // movi T2.4s, #7
            movimm(S0, 0x03020100u);
            VDUPQS(V_MEM, S0);
            ext_emit_vpermd_indices(T0, idx_r, T2, V_MEM, V_S2);
            E(0x4E002000u | (u32)T0 << 16 | (u32)V_S0 << 5 | (u32)T0); // tbl T0.16b, {v24.16b, v25.16b}, T0.16b
            int idx_hi = ymm_resident(idx_r);
            if (idx_hi < 0) {
                ymm_load_hi(T1, idx_r);
                idx_hi = T1;
            }
            ext_emit_vpermd_indices(T1, idx_hi, T2, V_MEM, V_S2);
            E(0x4E002000u | (u32)T1 << 16 | (u32)V_S0 << 5 | (u32)T1); // tbl T1.16b, {v24.16b, v25.16b}, T1.16b
            vmov128(d, T0);
            ymm_store_hi(T1, d);
            return;
        }
        case ZYDIS_MNEMONIC_VPBLENDD: {
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int imm = (int)((u64)in->imm & 0xff);
            if (vbytes == 16) {
                int s = ext_vec_src128(in, 2, V_MEM);
                ext_emit_vblend32_128(d, n, s, (u8)(imm & 0xf), 27);
                ymm_zero_hi(d);
                return;
            }
            if (tr_opt_ymm_cache && !tr_single_step) {
                u8 pin = 0;
                int s_lo = V_MEM, s_hi = V_S2;
                bool s_is_vec = (ex->op_type[2] == EXT_OP_VEC);
                if (!s_is_vec)
                    ext_load256_pair(in, V_MEM, V_S2);
                int n_hi = ymm_cache_get_ex(n, true, false, false, slot_limit, &pin);
                if (s_is_vec) {
                    int sr = ex->op_reg[2];
                    s_lo = sr;
                    s_hi = (sr == n) ? n_hi : ymm_cache_get_ex(sr, true, false, false, slot_limit, &pin);
                }
                int d_hi = ymm_cache_get_ex(d, false, true, false, slot_limit, &pin);
                if (n_hi >= 0 && (!s_is_vec || s_hi >= 0) && d_hi >= 0) {
                    ext_emit_vblend32_128(d_hi, n_hi, s_hi, (u8)((imm >> 4) & 0xf), 27);
                    ext_emit_vblend32_128(d, n, s_lo, (u8)(imm & 0xf), 27);
                    ymm_cache_mark_written(d);
                    return;
                }
                ext_ymm_cache_flush_and_drop();
            }
            {
                int s_lo = V_MEM, s_hi = V_S2;
                if (ex->op_type[2] == EXT_OP_VEC) {
                    int sr = ex->op_reg[2];
                    s_lo = sr;
                    int sh = ymm_resident(sr);
                    if (sh >= 0) s_hi = sh;
                    else ymm_load_hi(V_S2, sr);
                } else {
                    ext_load256_pair(in, V_MEM, V_S2);
                }
                int nh = ymm_resident(n);
                int n_hi = nh >= 0 ? nh : (ymm_load_hi(V_S0, n), V_S0);
                int dh = ymm_resident(d);
                int d_hi = dh >= 0 ? dh : V_S0;
                ext_emit_vblend32_128(d_hi, n_hi, s_hi, (u8)((imm >> 4) & 0xf), 27);
                ext_emit_vblend32_128(d, n, s_lo, (u8)(imm & 0xf), 27);
                if (dh < 0)
                    ymm_store_hi(d_hi, d);
                else
                    ymm_zero_mask &= (u16)~(1u << d);
            }
            return;
        }

        // VPEXTR* / VPINSR*
        case ZYDIS_MNEMONIC_VPEXTRB:
        case ZYDIS_MNEMONIC_VPEXTRW:
        case ZYDIS_MNEMONIC_VPEXTRD:
        case ZYDIS_MNEMONIC_VPEXTRQ: {
            int bytes = mnem == ZYDIS_MNEMONIC_VPEXTRB ? 1 :
                        mnem == ZYDIS_MNEMONIC_VPEXTRW ? 2 :
                        mnem == ZYDIS_MNEMONIC_VPEXTRD ? 4 : 8;
            int s = ex->op_reg[1];
            int lane = (int)((u64)in->imm & (u64)(16 / bytes - 1));
            u32 umov = (bytes == 8 ? 0x4E003C00u : 0x0E003C00u) | (u32)(lane << (log2sz(bytes) + 1) | bytes) << 16 | (u32)s << 5;
            if (ex->op_type[0] == EXT_OP_GPR) {
                E(umov | (u32)ex->op_reg[0]);
            } else {
                Addr a = addr_prepare(in, bytes);
                E(umov | S0);
                ldst(0, bytes, S0, a);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VPINSRB:
        case ZYDIS_MNEMONIC_VPINSRW:
        case ZYDIS_MNEMONIC_VPINSRD:
        case ZYDIS_MNEMONIC_VPINSRQ: {
            int bytes = mnem == ZYDIS_MNEMONIC_VPINSRB ? 1 :
                        mnem == ZYDIS_MNEMONIC_VPINSRW ? 2 :
                        mnem == ZYDIS_MNEMONIC_VPINSRD ? 4 : 8;
            int d = ex->op_reg[0], n = ex->op_reg[1];
            int sr = ext_gpr_src(in, 2, bytes, S0);
            int lane = (int)((u64)in->imm & (u64)(16 / bytes - 1));
            vmov128(d, n);
            E(0x4E001C00u | (u32)(lane << (log2sz(bytes) + 1) | bytes) << 16 | (u32)sr << 5 | (u32)d);
            ymm_zero_hi(d);
            return;
        }

        // VPMOVSX* / VPMOVZX* (128-bit and 256-bit, YMM cache-aware)
        case ZYDIS_MNEMONIC_VPMOVSXBW: case ZYDIS_MNEMONIC_VPMOVSXBD: case ZYDIS_MNEMONIC_VPMOVSXBQ:
        case ZYDIS_MNEMONIC_VPMOVSXWD: case ZYDIS_MNEMONIC_VPMOVSXWQ: case ZYDIS_MNEMONIC_VPMOVSXDQ:
        case ZYDIS_MNEMONIC_VPMOVZXBW: case ZYDIS_MNEMONIC_VPMOVZXBD: case ZYDIS_MNEMONIC_VPMOVZXBQ:
        case ZYDIS_MNEMONIC_VPMOVZXWD: case ZYDIS_MNEMONIC_VPMOVZXWQ: case ZYDIS_MNEMONIC_VPMOVZXDQ: {
            enum { T0 = 27, T1 = 28 };
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            bool sx = mnem >= ZYDIS_MNEMONIC_VPMOVSXBD && mnem <= ZYDIS_MNEMONIC_VPMOVSXWQ;
            int from = (mnem == ZYDIS_MNEMONIC_VPMOVSXBW || mnem == ZYDIS_MNEMONIC_VPMOVSXBD ||
                        mnem == ZYDIS_MNEMONIC_VPMOVSXBQ || mnem == ZYDIS_MNEMONIC_VPMOVZXBW ||
                        mnem == ZYDIS_MNEMONIC_VPMOVZXBD || mnem == ZYDIS_MNEMONIC_VPMOVZXBQ) ? 0 :
                       (mnem == ZYDIS_MNEMONIC_VPMOVSXDQ || mnem == ZYDIS_MNEMONIC_VPMOVZXDQ) ? 2 : 1;
            int to = (mnem == ZYDIS_MNEMONIC_VPMOVSXBW || mnem == ZYDIS_MNEMONIC_VPMOVZXBW) ? 1 :
                     (mnem == ZYDIS_MNEMONIC_VPMOVSXBD || mnem == ZYDIS_MNEMONIC_VPMOVSXWD ||
                      mnem == ZYDIS_MNEMONIC_VPMOVZXBD || mnem == ZYDIS_MNEMONIC_VPMOVZXWD) ? 2 : 3;
            int half_bytes = 16 >> (to - from);
            int s = V_MEM;
            if (ex->op_type[1] == EXT_OP_VEC) {
                s = ex->op_reg[1];
            } else {
                int load_bytes = vbytes == 32 ? half_bytes * 2 : half_bytes;
                ext_vldst(log2sz(load_bytes), true, V_MEM, addr_prepare(in, load_bytes));
            }
            u32 base = sx ? 0x0F00A400u : 0x2F00A400u;
            // Each widening consumes the lower 64 bits. Share all but the last
            // step, when the two 64-bit halves feed separate 128-bit results.
            for (int w = from; w < to - 1; ++w) {
                RR(base | (1u << (19 + w)), T0, s);
                s = T0;
            }
            u32 last = base | (1u << (19 + to - 1));
            if (vbytes == 32) {
                u8 pin = 0;
                int dh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, false, true, true, slot_limit, &pin) : ymm_resident(d);
                int hi_dst = dh >= 0 ? dh : T1;
                // Read the upper half before overwriting s when d == s.
                RR(last | 0x40000000u, hi_dst, s); // SXTL2 / UXTL2
                RR(last, d, s);
                if (dh >= 0) {
                    if (d >= 8) ymm_cache_mark_written(d);
                    else ymm_zero_mask &= (u16)~(1u << d);
                } else {
                    ymm_store_hi(hi_dst, d);
                }
            } else {
                RR(last, d, s);
                ymm_zero_hi(d);
            }
            return;
        }

        // VPMOVMSKB / VMOVMSKPS / VMOVMSKPD (zero-constant USHR+USRA+XTN, single FMOV/UMOV, YMM cache-aware)
        case ZYDIS_MNEMONIC_VPMOVMSKB: {
            enum { T0 = 27, T1 = 28 };
            int gd = ex->op_reg[0];
            u8 vbytes = ex->op_bytes[1];
            int s = ex->op_reg[1];
            if (vbytes == 32) {
                u8 pin = 0;
                int sh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(s, true, false, true, slot_limit, &pin) : ymm_resident(s);
                if (sh < 0) {
                    ymm_load_hi(T1, s);
                    sh = T1;
                }
                ext_emit_vpmovmskb256(gd, s, sh, T0, T1);
            } else {
                ext_emit_pmovmskb128(gd, s, T0);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VMOVMSKPS:
        case ZYDIS_MNEMONIC_VMOVMSKPD: {
            enum { T0 = 27, T1 = 28 };
            bool isd = mnem == ZYDIS_MNEMONIC_VMOVMSKPD;
            int gd = ex->op_reg[0];
            u8 vbytes = ex->op_bytes[1];
            int s = ex->op_reg[1];
            if (vbytes == 16) {
                if (!isd) {
                    RR(0x6F210400u, T0, s);    // ushr T0.4s, s.4s, #31
                    RR(0x6F611400u, T0, T0);   // usra T0.2d, T0.2d, #31
                    RR(0x0EA12800u, T0, T0);   // xtn T0.2s, T0.2d
                    RR(0x7F621400u, T0, T0);   // usra dT0, dT0, #30
                    RR(0x1E260000u, gd, T0);   // fmov w_gd, sT0
                } else {
                    RR(0x6F410400u, T0, s);    // ushr T0.2d, s.2d, #63
                    RR(0x0EA12800u, T0, T0);   // xtn T0.2s, T0.2d
                    RR(0x7F611400u, T0, T0);   // usra dT0, dT0, #31
                    RR(0x1E260000u, gd, T0);   // fmov w_gd, sT0
                }
                return;
            }
            u8 pin = 0;
            int sh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(s, true, false, true, slot_limit, &pin) : ymm_resident(s);
            if (sh < 0) {
                ymm_load_hi(T1, s);
                sh = T1;
            }
            if (!isd) {
                RR(0x6F210400u, T0, s);    // ushr T0.4s, s.4s, #31
                RR(0x6F210400u, T1, sh);   // ushr T1.4s, sh.4s, #31
                RR(0x6F611400u, T0, T0);   // usra T0.2d, #31
                RR(0x6F611400u, T1, T1);   // usra T1.2d, #31
                RR(0x0EA12800u, T0, T0);   // xtn T0.2s, T0.2d
                RR(0x4EA12800u, T0, T1);   // xtn2 T0.4s, T1.2d
                RR(0x6F621400u, T0, T0);   // usra T0.2d, #30
                RR(0x0EA12800u, T0, T0);   // xtn T0.2s, T0.2d
                RR(0x7F641400u, T0, T0);   // usra dT0, dT0, #28
                RR(0x1E260000u, gd, T0);   // fmov w_gd, sT0
            } else {
                RR(0x6F410400u, T0, s);    // ushr T0.2d, s.2d, #63
                RR(0x6F410400u, T1, sh);   // ushr T1.2d, sh.2d, #63
                RR(0x0EA12800u, T0, T0);   // xtn T0.2s, T0.2d
                RR(0x4EA12800u, T0, T1);   // xtn2 T0.4s, T1.2d
                RR(0x6F611400u, T0, T0);   // usra T0.2d, #31
                RR(0x0EA12800u, T0, T0);   // xtn T0.2s, T0.2d
                RR(0x7F621400u, T0, T0);   // usra dT0, dT0, #30
                RR(0x1E260000u, gd, T0);   // fmov w_gd, sT0
            }
            return;
        }

        // VPTEST (YMM cache-aware + UMAXP + d==s & live==F_Z/F_C fast paths) / VTESTPS / VTESTPD
        case ZYDIS_MNEMONIC_VPTEST: {
            enum { T0 = 27, T1 = 28 };
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            u8 pin = 0;
            bool same_reg = (ex->op_type[1] == EXT_OP_VEC && ex->op_reg[1] == (u8)d);
            int s_lo = V_MEM, s_hi = V_S2;
            if (ex->op_type[1] == EXT_OP_VEC) {
                int sr = ex->op_reg[1];
                s_lo = sr;
                if (vbytes == 32) {
                    int sh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(sr, true, false, true, slot_limit, &pin) : ymm_resident(sr);
                    if (sh >= 0) s_hi = sh;
                    else ymm_load_hi(V_S2, sr);
                }
            } else if (vbytes == 32) {
                ext_load256_pair(in, V_MEM, V_S2);
            } else {
                s_lo = ext_vec_src128(in, 1, V_MEM);
            }
            if (!live)
                return;
            int d_hi = -1;
            if (vbytes == 32) {
                if (same_reg) {
                    d_hi = s_hi;
                } else {
                    int dh = (tr_opt_ymm_cache && !tr_single_step) ? ymm_cache_get_ex(d, true, false, true, slot_limit, &pin) : ymm_resident(d);
                    if (dh >= 0) d_hi = dh;
                    else { ymm_load_hi(T1, d); d_hi = T1; }
                }
            }
            if (live == F_Z) {
                int av;
                if (same_reg) {
                    if (vbytes == 32) { VORRQ(T0, d, d_hi); av = T0; }
                    else av = d;
                } else {
                    VANDQ(T0, d, s_lo);
                    if (vbytes == 32) {
                        VANDQ(V_MEM, d_hi, s_hi);
                        VORRQ(T0, T0, V_MEM);
                    }
                    av = T0;
                }
                RRR(0x6EA0A400u, T0, av, av); // umaxp .4s
                RR(0x9E660000u, S0, T0);      // fmov xS0, d27
                add_imm(1, 1, 1, XZR, S0, 0); // cmp xS0, #0 -> Z=(S0==0)
                return;
            }
            if (live == F_C) {
                if (same_reg) {
                    rmif(XZR, 0, 2); // ~d & d == 0 -> CF=1 -> Arm64 C=0
                    return;
                }
                VBICQ(T0, s_lo, d);
                if (vbytes == 32) {
                    VBICQ(V_MEM, s_hi, d_hi);
                    VORRQ(T0, T0, V_MEM);
                }
                RRR(0x6EA0A400u, T0, T0, T0);
                RR(0x9E660000u, S1, T0);
                add_imm(1, 1, 1, XZR, S1, 1); // cmp xS1, #1 -> C=(S1!=0)=!CF
                return;
            }
            if (same_reg) {
                int av = d;
                if (vbytes == 32) { VORRQ(T0, d, d_hi); av = T0; }
                RRR(0x6EA0A400u, T0, av, av);
                RR(0x9E660000u, S0, T0);
                add_imm(1, 1, 1, XZR, S0, 0);
                cset(S0, 0);
                lsl_imm(1, S0, S0, 30);
                msr_nzcv(S0);
            } else {
                VANDQ(T0, d, s_lo);
                if (vbytes == 32) {
                    VANDQ(V_MEM, d_hi, s_hi);
                    VORRQ(T0, T0, V_MEM);
                }
                VBICQ(V_MEM, s_lo, d);
                if (vbytes == 32) {
                    VBICQ(T1, s_hi, d_hi);
                    VORRQ(V_MEM, V_MEM, T1);
                }
                RRR(0x6EA0A400u, T0, T0, V_MEM); // d[0]=any(a), d[1]=any(b)
                RR(0x9E660000u, S0, T0);
                umov_d(S1, T0, 1);
                add_imm(1, 1, 1, XZR, S0, 0);
                cset(S0, 0);
                add_imm(1, 1, 1, XZR, S1, 0);
                cset(S1, 1);
                lsl_imm(1, S0, S0, 30);
                logic_sh(1, 1, 0, S0, S0, S1, 0, 29);
                msr_nzcv(S0);
            }
            if (live & (F_P | F_A)) {
                movimm(R_PF, 1);
                mov_reg(1, R_AF, R_PF);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VTESTPS:
        case ZYDIS_MNEMONIC_VTESTPD: {
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            int s_lo = V_MEM, s_hi = V_S2;
            if (ex->op_type[1] == EXT_OP_VEC) {
                int sr = ex->op_reg[1];
                s_lo = sr;
                if (vbytes == 32)
                    ymm_load_hi(V_S2, sr);
            } else if (vbytes == 32) {
                ext_load256_pair(in, V_MEM, V_S2);
            } else {
                s_lo = ext_vec_src128(in, 1, V_MEM);
            }
            u32 cmlt = mnem == ZYDIS_MNEMONIC_VTESTPD ? 0x4EE0A800u : 0x4EA0A800u;
            enum { T0 = 27, T1 = 28, T2 = 29 };
            RR(cmlt, T0, d);
            RR(cmlt, T1, s_lo);
            VANDQ(V_S0, T0, T1);
            VBICQ(V_S1, T1, T0);
            if (vbytes == 32) {
                ymm_load_hi(T0, d);
                RR(cmlt, T0, T0);
                RR(cmlt, T1, s_hi);
                VANDQ(T2, T0, T1);
                VORRQ(V_S0, V_S0, T2);
                VBICQ(T2, T1, T0);
                VORRQ(V_S1, V_S1, T2);
            }
            RRR(0x6EA0A400u, V_S0, V_S0, V_S1);
            RR(0x9E660000u, S0, V_S0);
            umov_d(S1, V_S0, 1);
            add_imm(1, 1, 1, XZR, S0, 0);
            cset(S0, 0);
            add_imm(1, 1, 1, XZR, S1, 0);
            cset(S1, 1);
            lsl_imm(1, S0, S0, 30);
            logic_sh(1, 1, 0, S0, S0, S1, 0, 29);
            msr_nzcv(S0);
            if (live & (F_P | F_A)) {
                movimm(R_PF, 1);
                mov_reg(1, R_AF, R_PF);
            }
            return;
        }

        case ZYDIS_MNEMONIC_VROUNDSS:
        case ZYDIS_MNEMONIC_VROUNDSD: {
            enum { T0 = 27 };
            bool dbl = mnem == ZYDIS_MNEMONIC_VROUNDSD;
            int bytes = dbl ? 8 : 4;
            int d = ex->op_reg[0], src2 = ex->op_reg[1];
            int imm = (int)in->imm;
            int scalar = V_MEM;
            if (ex->op_type[2] == EXT_OP_VEC)
                scalar = ex->op_reg[2];
            else
                ext_vldst(dbl ? 3 : 2, true, V_MEM, addr_prepare(in, bytes));
            static const u32 fixed[4] = {0, 2, 1, 3};
            u32 rmode = (imm & 4) ? ((imm & 8) ? 7 : 6) : fixed[imm & 3];
            bool report = !(imm & 4) && !(imm & 8);
            if (report)
                E(0x1E244000u | (dbl ? 1u << 22 : 0) | 6u << 15 | (u32)scalar << 5 | T0);
            E(0x1E244000u | (dbl ? 1u << 22 : 0) | rmode << 15 | (u32)scalar << 5 | T0);
            vmov128(d, src2);
            ins_elem(d, 0, T0, 0, bytes);
            ymm_zero_hi(d);
            return;
        }

        case ZYDIS_MNEMONIC_VCMPSS:
        case ZYDIS_MNEMONIC_VCMPSD: {
            enum { T0 = 27, T1 = 28 };
            bool dbl = mnem == ZYDIS_MNEMONIC_VCMPSD;
            int bytes = dbl ? 8 : 4;
            int d = ex->op_reg[0], src1 = ex->op_reg[1];
            int imm = (int)in->imm;
            int scalar = V_MEM;
            if (ex->op_type[2] == EXT_OP_VEC)
                scalar = ex->op_reg[2];
            else
                ext_vldst(dbl ? 3 : 2, true, V_MEM, addr_prepare(in, bytes));
            emit_vcmp_mask(V_S2, src1, scalar, imm, dbl);
            vmov128(d, src1);
            ins_elem(d, 0, V_S2, 0, bytes);
            ymm_zero_hi(d);
            return;
        }

        case ZYDIS_MNEMONIC_VINSERTPS: {
            enum { T0 = 27 };
            int d = ex->op_reg[0], src2 = ex->op_reg[1];
            int imm = (int)in->imm;
            int lane = 0;
            int src3 = V_MEM;
            if (ex->op_type[2] == EXT_OP_VEC) {
                lane = (imm >> 6) & 3;
                src3 = ex->op_reg[2];
            } else {
                ext_vldst(2, true, V_MEM, addr_prepare(in, 4));
            }
            int dst = (d == src3 && d != src2) ? T0 : d;
            vmov128(dst, src2);
            ins_elem(dst, (imm >> 4) & 3, src3, lane, 4);
            for (int i = 0; i < 4; i++)
                if ((imm >> i) & 1)
                    ins_gpr(dst, i, XZR, 4);
            vmov128(d, dst);
            ymm_zero_hi(d);
            return;
        }

        case ZYDIS_MNEMONIC_VEXTRACTPS: {
            int src = ex->op_reg[1];
            int lane = (int)((u64)in->imm & 3);
            if (ex->op_type[0] == EXT_OP_GPR) {
                umov_w(ex->op_reg[0], src, lane, 4);
            } else {
                Addr a = addr_prepare(in, 4);
                umov_w(S0, src, lane, 4);
                ldst(0, 4, S0, a);
            }
            return;
        }

        case ZYDIS_MNEMONIC_VLDMXCSR:
            ldst(1, 4, S0, addr_prepare(in, 4));
            emit_ldmxcsr_s0();
            return;
        case ZYDIS_MNEMONIC_VSTMXCSR: {
            Addr a = addr_prepare(in, 4);
            emit_stmxcsr_s0();
            ldst(0, 4, S0, a);
            return;
        }

        case ZYDIS_MNEMONIC_PHMINPOSUW:
        case ZYDIS_MNEMONIC_VPHMINPOSUW: {
            bool is_vex = mnem == ZYDIS_MNEMONIC_VPHMINPOSUW;
            int d = ex->op_reg[0];
            int src = ext_vec_src128(in, 1, V_MEM);
            mrs_nzcv(S4);
            RR(0x6E71A800u, V_S0, src); // uminv h0, v.8h: lowest unsigned word
            umov_w(S0, V_S0, 0, 2);
            movimm(S1, 0);
            u32 *leave[8];
            for (int i = 0; i < 8; i++) {
                umov_w(S2, src, i, 2);
                add_reg(0, 1, 1, XZR, S2, S0, 0); // cmp the zero-extended words
                u32 *ne = tr_cc;
                b_cond(1, 0);
                movimm(S1, (u64)i);
                leave[i] = tr_cc;
                b_rel(0);
                *ne |= ((u32)(tr_cc - ne) & 0x7ffff) << 5;
            }
            for (int i = 0; i < 8; i++)
                *leave[i] |= (u32)(tr_cc - leave[i]) & 0x3ffffff;
            lsl_imm(0, S1, S1, 16);
            logic_reg(0, 1, 0, S0, S0, S1);
            VEORQ(d, d, d);
            ins_gpr(d, 0, S0, 4);
            if (is_vex)
                ymm_zero_hi(d);
            msr_nzcv(S4);
            return;
        }

        case ZYDIS_MNEMONIC_VGATHERDPS:
        case ZYDIS_MNEMONIC_VGATHERDPD:
        case ZYDIS_MNEMONIC_VGATHERQPS:
        case ZYDIS_MNEMONIC_VGATHERQPD:
        case ZYDIS_MNEMONIC_VPGATHERDD:
        case ZYDIS_MNEMONIC_VPGATHERDQ:
        case ZYDIS_MNEMONIC_VPGATHERQD:
        case ZYDIS_MNEMONIC_VPGATHERQQ: {
            ZydisMnemonic gm = mnem;
            bool qindex = gm == ZYDIS_MNEMONIC_VGATHERQPS || gm == ZYDIS_MNEMONIC_VGATHERQPD ||
                          gm == ZYDIS_MNEMONIC_VPGATHERQD || gm == ZYDIS_MNEMONIC_VPGATHERQQ;
            bool qdata = gm == ZYDIS_MNEMONIC_VGATHERDPD || gm == ZYDIS_MNEMONIC_VGATHERQPD ||
                         gm == ZYDIS_MNEMONIC_VPGATHERDQ || gm == ZYDIS_MNEMONIC_VPGATHERQQ;
            int idx_sz = qindex ? 8 : 4;
            int data_sz = qdata ? 8 : 4;
            u8 db = ex->op_bytes[0];
            int dest = ex->op_reg[0];
            int mask = ex->op_reg[2];
            int idx = in->index;
            bool two_dwords = qindex && !qdata && in->srcsz == 16;
            int nlanes = two_dwords ? 2 : (int)db / data_sz;
            int index_bytes = nlanes * idx_sz;
            int sign = data_sz * 8 - 1;
            if (!in->vsib) {
                emit_stop(in->rip, "ext: gather operand");
                return;
            }
            // Intel SDM Vol. 2: #UD if any two of dest, idx, mask specify the same register.
            if (dest == idx || dest == mask || idx == mask) {
                svc(SVC_UD);
                return;
            }
            // Stage dest low half in v27 and high half in V_S2 so a mid-gather #PF never leaves partial dest with stale mask.
            if (two_dwords)
                RRR(0x0EA01C00u, 27, dest, dest); // MOV v27.8b, vDest.8b clears unused bits 127:64
            else
                vmov128(27, dest);
            if (index_bytes > 16)
                ymm_load_hi(V_S0, idx);
            if (db == 32) {
                ymm_load_hi(V_S2, dest);
                ymm_load_hi(V_S1, mask);
            }
            for (int i = 0; i < nlanes; i++) {
                int dhalf = (i * data_sz) >= 16;
                int dlane = ((i * data_sz) & 15) / data_sz;
                int ihalf = (i * idx_sz) >= 16;
                int ilane = ((i * idx_sz) & 15) / idx_sz;
                int mvec = dhalf ? V_S1 : mask;
                int ivec = ihalf ? V_S0 : idx;
                int dvec = dhalf ? V_S2 : 27;
                if (data_sz == 8)
                    umov_d(S0, mvec, dlane);
                else
                    umov_w(S0, mvec, dlane, 4);
                u32 *skip = tr_cc;
                tbz(0, S0, sign, 0);
                if (idx_sz == 8)
                    umov_d(S0, ivec, ilane);
                else {
                    umov_w(S0, ivec, ilane, 4);
                    sbfx(1, S0, S0, 0, 32);
                }
                gather_addr(in);
                Addr a = {.base = S1, .imm = 0};
                ldst(1, data_sz, S2, a);
                ins_gpr(dvec, dlane, S2, data_sz);
                *skip |= ((u32)(tr_cc - skip) & 0x3fff) << 5;
            }
            vmov128(dest, 27);
            if (db == 32)
                ymm_store_hi(V_S2, dest);
            else
                ymm_zero_hi(dest);
            VEORQ(mask, mask, mask);
            ymm_zero_hi(mask);
            return;
        }

        case ZYDIS_MNEMONIC_VPMASKMOVD:
        case ZYDIS_MNEMONIC_VPMASKMOVQ:
        case ZYDIS_MNEMONIC_VMASKMOVPS:
        case ZYDIS_MNEMONIC_VMASKMOVPD: {
            bool qword = mnem == ZYDIS_MNEMONIC_VPMASKMOVQ || mnem == ZYDIS_MNEMONIC_VMASKMOVPD;
            int esize = qword ? 8 : 4;
            int per = 16 / esize;
            int sign = esize * 8 - 1;
            bool load = ex->op_type[0] == EXT_OP_VEC;
            u8 vbytes = load ? ex->op_bytes[0] : ex->op_bytes[2];
            int mask = ex->op_reg[1];
            int data = load ? ex->op_reg[0] : ex->op_reg[2];
            int nlanes = (int)vbytes / esize;
            int base = addr_reg(in);
            if (base != S3)
                mov_reg(1, S3, base);

            int m_hi = -1;
            if (vbytes == 32) {
                int mh = ymm_resident(mask);
                if (mh >= 0) {
                    m_hi = mh;
                } else {
                    ymm_load_hi(V_S0, mask);
                    m_hi = V_S0;
                }
            }

            u32 cmlt = qword ? 0x4EE0A800u : 0x4EA0A800u;
            RR(cmlt, 28, mask);
            if (vbytes == 32)
                RR(cmlt, 29, m_hi);

            u16 saved_zmask = ymm_zero_mask;
            int any_vec = 28;
            if (vbytes == 32) {
                VORRQ(V_MEM, 28, 29);
                any_vec = V_MEM;
            }
            umov_d(S0, any_vec, 0);
            umov_d(S1, any_vec, 1);
            logic_reg(1, 1, 0, S0, S0, S1);
            u32 *not_all_zero = tr_cc;
            cbz(1, 1, S0, 0);
            if (load) {
                VEORQ(data, data, data);
                ymm_zero_hi(data);
            }
            u32 *done_zero = tr_cc;
            b_rel(0);

            *not_all_zero |= ((u32)(tr_cc - not_all_zero) & 0x7ffffu) << 5;
            ymm_zero_mask = saved_zmask;

            int all_vec = 28;
            if (vbytes == 32) {
                VANDQ(V_MEM, 28, 29);
                all_vec = V_MEM;
            }
            umov_d(S0, all_vec, 0);
            umov_d(S1, all_vec, 1);
            logic_reg(1, 0, 0, S0, S0, S1);
            E(0xAA2003E0u | (u32)S0 << 16 | (u32)S0);
            u32 *to_partial = tr_cc;
            cbz(1, 1, S0, 0);
            if (load) {
                if (vbytes == 32) {
                    int dh = ymm_resident(data);
                    if (dh >= 0) {
                        VLDP128_I7(data, dh, S3, 0);
                    } else {
                        VLDP128_I7(data, V_S1, S3, 0);
                        ymm_store_hi(V_S1, data);
                    }
                } else {
                    ext_vldst(4, true, data, (Addr){.base = S3, .imm = 0});
                    ymm_zero_hi(data);
                }
            } else {
                if (vbytes == 32) {
                    int dh = ymm_resident(data);
                    if (dh >= 0) {
                        VSTP128_I7(data, dh, S3, 0);
                    } else {
                        ymm_load_hi(V_S1, data);
                        VSTP128_I7(data, V_S1, S3, 0);
                    }
                } else {
                    ext_vldst(4, false, data, (Addr){.base = S3, .imm = 0});
                }
            }
            u32 *done_ones = tr_cc;
            b_rel(0);

            *to_partial |= ((u32)(tr_cc - to_partial) & 0x7ffffu) << 5;
            ymm_zero_mask = saved_zmask;
            int d_hi = V_S1;
            if (!load && vbytes == 32) {
                int dh = ymm_resident(data);
                if (dh >= 0)
                    d_hi = dh;
                else
                    ymm_load_hi(V_S1, data);
            }
            int lo_res = V_S2, hi_res = 27;
            if (load) {
                VEORQ(lo_res, lo_res, lo_res);
                if (vbytes == 32)
                    VEORQ(hi_res, hi_res, hi_res);
            }
            for (int i = 0; i < nlanes; i++) {
                int half = i >= per;
                int lane = i - half * per;
                int mvec = half ? m_hi : mask;
                if (esize == 8)
                    umov_d(S0, mvec, lane);
                else
                    umov_w(S0, mvec, lane, 4);
                u32 *skip = tr_cc;
                tbz(0, S0, sign, 0);
                Addr a = {.base = S3, .imm = (i64)i * esize};
                if (load) {
                    int res = half ? hi_res : lo_res;
                    ldst(1, esize, S1, a);
                    ins_gpr(res, lane, S1, esize);
                } else {
                    int dvec = half ? d_hi : data;
                    if (esize == 8)
                        umov_d(S1, dvec, lane);
                    else
                        umov_w(S1, dvec, lane, 4);
                    ldst(0, esize, S1, a);
                }
                *skip |= ((u32)(tr_cc - skip) & 0x3fff) << 5;
            }
            if (load) {
                vmov128(data, lo_res);
                if (vbytes == 32)
                    ymm_store_hi(hi_res, data);
                else
                    ymm_zero_hi(data);
                if (vbytes == 32)
                    ymm_zero_mask = (u16)(saved_zmask & ~(1u << data));
                else if (tr_opt_ymm_cache)
                    ymm_zero_mask = (u16)(saved_zmask | (1u << data));
            }
            *done_zero |= (u32)(tr_cc - done_zero) & 0x3ffffffu;
            *done_ones |= (u32)(tr_cc - done_ones) & 0x3ffffffu;
            return;
        }

        case ZYDIS_MNEMONIC_VPCMPISTRI: {
            int d = ex->op_reg[0];
            int s = ext_vec_src128(in, 1, V_MEM);
            u8 imm = (u8)in->imm;
            emit_pcmpistri_el0(d, s, imm, live);
            return;
        }
        case ZYDIS_MNEMONIC_PCMPISTRM:
        case ZYDIS_MNEMONIC_VPCMPISTRM:
        case ZYDIS_MNEMONIC_PCMPESTRI:
        case ZYDIS_MNEMONIC_VPCMPESTRI:
        case ZYDIS_MNEMONIC_PCMPESTRM:
        case ZYDIS_MNEMONIC_VPCMPESTRM: {
            bool is_vex = (mnem == ZYDIS_MNEMONIC_VPCMPISTRM ||
                           mnem == ZYDIS_MNEMONIC_VPCMPESTRI ||
                           mnem == ZYDIS_MNEMONIC_VPCMPESTRM);
            bool is_explicit = (mnem == ZYDIS_MNEMONIC_PCMPESTRI || mnem == ZYDIS_MNEMONIC_VPCMPESTRI ||
                                mnem == ZYDIS_MNEMONIC_PCMPESTRM || mnem == ZYDIS_MNEMONIC_VPCMPESTRM);
            bool is_mask = (mnem == ZYDIS_MNEMONIC_PCMPISTRM || mnem == ZYDIS_MNEMONIC_VPCMPISTRM ||
                            mnem == ZYDIS_MNEMONIC_PCMPESTRM || mnem == ZYDIS_MNEMONIC_VPCMPESTRM);
            int d = ex->op_reg[0];
            int s = ext_vec_src128(in, 1, V_MEM);
            u64 flags = (u64)(u8)in->imm | (is_explicit ? 0x100ULL : 0ULL) |
                        (is_mask ? 0x200ULL : 0ULL) | ((is_explicit && in->sz == 8) ? 0x400ULL : 0ULL);
            umov_d(S0, d, 0);
            umov_d(S1, d, 1);
            umov_d(S2, s, 0);
            umov_d(S3, s, 1);
            movimm(S4, flags);
            svc(SVC_H_PCMPISTRI);
            if (is_mask) {
                fmov_to_d(0, S0);
                ins_x(0, 1, S1);
                if (is_vex)
                    ymm_zero_hi(0);
            } else {
                mov_reg(0, 1, S0); // RCX = zero-extended 32-bit index
            }
            if (live) {
                msr_nzcv(S2);
                mov_reg(1, R_PF, S3);
                mov_reg(1, R_AF, S4);
            }
            return;
        }

        case ZYDIS_MNEMONIC_MPSADBW:
        case ZYDIS_MNEMONIC_VMPSADBW: {
            bool is_vex = mnem == ZYDIS_MNEMONIC_VMPSADBW;
            u8 vbytes = ex->op_bytes[0];
            int d = ex->op_reg[0];
            int n = is_vex ? ex->op_reg[1] : d;
            int s_idx = is_vex ? 2 : 1;
            u8 imm = (u8)in->imm;

            if (vbytes == 16) {
                int s = ext_vec_src128(in, s_idx, V_MEM);
                emit_mpsadbw_lane(d, n, s, imm & 7);
                if (is_vex)
                    ymm_zero_hi(d);
                return;
            }
            int s_lo = V_MEM, s_hi = V_S0;
            if (ex->op_type[s_idx] == EXT_OP_VEC) {
                int sr = ex->op_reg[s_idx];
                s_lo = sr;
                int home = ymm_resident(sr);
                if (home >= 0)
                    s_hi = home;
                else
                    ymm_load_hi(V_S0, sr);
            } else {
                ext_load256_pair(in, V_MEM, V_S0);
            }
            // Both lane calls overwrite V_S1 with sliding byte windows. Keep
            // src1.high in v28, which can take the result after the last window.
            enum { T1 = 28 };
            int n_home = ymm_resident(n);
            int n_hi = n_home >= 0 ? n_home : (ymm_load_hi(T1, n), T1);
            emit_mpsadbw_lane(d, n, s_lo, imm & 7);
            int d_home = ymm_resident(d);
            int d_hi = d_home >= 0 ? d_home : T1;
            emit_mpsadbw_lane(d_hi, n_hi, s_hi, (imm >> 3) & 7);
            if (d_home < 0)
                ymm_store_hi(d_hi, d);
            else
                ymm_zero_mask &= (u16)~(1u << d);
            return;
        }

        case ZYDIS_MNEMONIC_MASKMOVDQU:
        case ZYDIS_MNEMONIC_VMASKMOVDQU: {
            int src = ex->op_reg[0];
            int mask = ex->op_reg[1];
            int base = 7; // RDI
            if (tr_compat || in->addr32) {
                mov_reg(0, S2, 7);
                base = S2;
            }
            if (in->seg) {
                int sreg = in->seg == 1 ? R_FS : R_GS;
                add_reg(1, 0, 0, S2, base, sreg, 0);
                base = S2;
            }
            for (int i = 0; i < 16; i++) {
                u32 imm5_b = (u32)((i << 1) | 1);
                E(0x0E003C00u | (imm5_b << 16) | ((u32)mask << 5) | S0); // UMOV wS0, mask.B[i]
                tbz(0, S0, 7, 3); // if bit 7 == 0, skip next 2 insns
                E(0x0E003C00u | (imm5_b << 16) | ((u32)src << 5) | S1);  // UMOV wS1, src.B[i]
                E(0x39000000u | ((u32)i << 10) | ((u32)base << 5) | S1); // STRB wS1, [base, #i]
            }
            return;
        }

        default:
            break;
    }

    emit_stop(in->rip, "ext: unimplemented opcode");
}

// ---- Fused VPMADDUBSW + VPMADDWD (+ optional VPADDD) -> Hardware USDOT (M4/M5) / SDOT (M1-M3) ----
// Mathematically 100% bit-exact: guards `ones == all-1s` and `max(|s[2k]| + |s[2k+1]|) <= 128`
// (guaranteeing |u8*s8 + u8*s8| <= 255*128 = 32640 <= 32767, so VPMADDUBSW never saturates i16).
// Preserves NZCV (uses `add #127; lsr #8; cbnz`) and uses ONLY T0(v27), T1(v28), S0(x16) (never T2/v29).

static void ext_emit_madd_dot_fast_lane(int d, int u, int s, bool accum) {
    enum { T0 = 27, T1 = 28 };
    if (tr_has_isa_i8mm) {
        if (accum) {
            RRR(0x4E809C00u, d, u, s); // usdot d.4s, u.16b, s.16b (1 insn!)
        } else if (d != u && d != s) {
            VEORQ(d, d, d);
            RRR(0x4E809C00u, d, u, s); // 2 insns!
        } else {
            VEORQ(T0, T0, T0);
            RRR(0x4E809C00u, T0, u, s);
            vmov128(d, T0);            // 3 insns, alias-safe
        }
    } else {
        // FEAT_DotProd (M1-M3 fallback): u8*s8 = (u^0x80)*s8 + 128*s8 (exact in i32).
        if (accum) {
            RR(0x4E202800u, T1, s);              // saddlp T1.8h, s.16b
            RR(0x4E602800u, T1, T1);             // saddlp T1.4s, T1.8h
            E(0x4F275400u | (u32)T1 << 5 | T1);  // shl    T1.4s, T1.4s, #7
            E(0x4F04E400u | T0);                 // movi   T0.16b, #0x80
            VEORQ(T0, u, T0);                    // eor    T0.16b, u.16b, T0.16b
            RRR(0x4E809400u, d, T0, s);          // sdot   d.4s, T0.16b, s.16b
            VADDQ_32(d, d, T1);                  // add    d.4s, d.4s, T1.4s
        } else {
            int out = (d != u && d != s) ? d : T1;
            RR(0x4E202800u, out, s);             // saddlp out.8h, s.16b
            RR(0x4E602800u, out, out);           // saddlp out.4s, out.8h
            E(0x4F275400u | (u32)out << 5 | out);// shl    out.4s, out.4s, #7
            E(0x4F04E400u | T0);                 // movi   T0.16b, #0x80
            VEORQ(T0, u, T0);                    // eor    T0.16b, u.16b, T0.16b
            RRR(0x4E809400u, out, T0, s);        // sdot   out.4s, T0.16b, s.16b
            if (out != d)
                vmov128(d, out);
        }
    }
}

static void ext_emit_madd_dot_slow_lane(int d, int u, int s, int ones, bool accum) {
    enum { T0 = 27, T1 = 28 };
    // Exact saturating VPMADDUBSW(u, s) -> T0, using only T0(v27), T1(v28), S0(x16).
    RR(0x2F08A400u, T0, u);
    RR(0x0F08A400u, T1, s);
    RRR(0x4E609C00u, T0, T0, T1);
    RRR(0x4E401800u, T1, T0, T0);
    RRR(0x4E405800u, T0, T0, T0);
    RRR(0x0E600C00u, T0, T1, T0); // sqadd T0.4h
    RR(0x9E660000u, S0, T0);      // fmov x16, d27
    RR(0x6F08A400u, T0, u);
    RR(0x4F08A400u, T1, s);
    RRR(0x4E609C00u, T0, T0, T1);
    RRR(0x4E401800u, T1, T0, T0);
    RRR(0x4E405800u, T0, T0, T0);
    RRR(0x4E600C00u, T0, T1, T0); // sqadd T0.8h ([s4..s7, s4..s7])
    ins_x(T0, 0, S0);             // T0.8h = [s0..s7]
    // Exact VPMADDWD(T0, ones) -> T0
    RRR(0x0E60C000u, T1, T0, ones); // smull  T1.4s, T0.4h, ones.4h
    RRR(0x4E60C000u, T0, T0, ones); // smull2 T0.4s, T0.8h, ones.8h
    RRR(0x4EA0BC00u, T0, T1, T0);   // addp   T0.4s, T1.4s, T0.4s
    if (accum)
        VADDQ_32(d, d, T0);
    else
        vmov128(d, T0);
}

void ext_emit_madd_dot_lane128(int dst, int u, int s, int ones, bool accum, bool ones_known) {
    enum { T0 = 27, T1 = 28 };
    RR(0x4E20B800u, T0, s);             // abs    T0.16b, s.16b (u8 range 0..128)
    RR(0x6E202800u, T0, T0);            // uaddlp T0.8h, T0.16b (u16 range 0..256)
    if (!ones_known) {
        E(0x4F008420u | T1);            // movi   T1.8h, #1
        VEORQ(T1, ones, T1);            // eor    T1.16b, ones.16b, T1.16b
        RRR(0x4E608C00u, T1, T1, T1);   // cmtst  T1.8h, T1.8h, T1.8h (0xFFFF if any lane != 1)
        VORRQ(T0, T0, T1);              // orr    T0.16b, T0.16b, T1.16b
    }
    RR(0x6E70A800u, T0, T0);            // umaxv  h27, T0.8h
    E(0x1E260000u | (u32)T0 << 5 | S0); // fmov   w16, s27
    add_imm(0, 0, 0, S0, S0, 127);      // add    w16, w16, #127 (NZCV-preserving!)
    u32 *br_slow;
    if (ones_known) {
        // w16 in [127..383]: bit 8 is 1 iff original max in [129..256] (saves lsr #8!).
        br_slow = tr_cc;
        tbz(1, S0, 8, 0);               // tbnz   w16, #8, Lslow
    } else {
        lsr_imm(0, S0, S0, 8);          // lsr    w16, w16, #8 (0 iff max <= 128 && ones == 1)
        br_slow = tr_cc;
        cbz(1, 0, S0, 0);               // cbnz   w16, Lslow
    }
    ext_emit_madd_dot_fast_lane(dst, u, s, accum);
    u32 *br_done = tr_cc;
    b_rel(0);
    u32 *slow = tr_cc;
    if (ones_known)
        *br_slow |= ((u32)(slow - br_slow) & 0x3fffu) << 5;
    else
        *br_slow |= ((u32)(slow - br_slow) & 0x7ffffu) << 5;
    ext_emit_madd_dot_slow_lane(dst, u, s, ones, accum);
    *br_done |= (u32)(tr_cc - br_done) & 0x3ffffffu;
}

static void ext_emit_madd_dot_pair256(int dst_lo, int dst_hi, int u_lo, int u_hi,
                                      int s_lo, int s_hi, int ones_lo, int ones_hi,
                                      bool accum, bool ones_known) {
    enum { T0 = 27, T1 = 28 };
    if (!ones_known) {
        E(0x4F008420u | T1);            // movi   T1.8h, #1
        VEORQ(T0, ones_lo, T1);         // T0 = ones_lo ^ 1
        VEORQ(T1, ones_hi, T1);         // T1 = ones_hi ^ 1
        VORRQ(T1, T0, T1);              // T1 = (ones_lo ^ 1) | (ones_hi ^ 1)
        RRR(0x4E608C00u, T1, T1, T1);   // cmtst  T1.8h (0xFFFF if any lane != 1)
        RR(0x4E20B800u, T0, s_lo);      // abs    T0.16b, s_lo.16b
        RR(0x6E202800u, T0, T0);        // uaddlp T0.8h, T0.16b
        VORRQ(T1, T1, T0);              // merge s_lo pair sums with ones error mask
        RR(0x4E20B800u, T0, s_hi);      // abs    T0.16b, s_hi.16b
        RR(0x6E202800u, T0, T0);        // uaddlp T0.8h, T0.16b
        RRR(0x6E606400u, T0, T0, T1);   // umax   T0.8h, T0.8h, T1.8h
    } else {
        // Combine |s_lo| and |s_hi| with umax.16b BEFORE uaddlp.8h: ONLY 4 NEON ops!
        // Soundness: max(|a0|,|b0|) + max(|a1|,|b1|) <= 128 => BOTH |a0|+|a1| <= 128 AND |b0|+|b1| <= 128.
        RR(0x4E20B800u, T0, s_lo);      // abs    T0.16b, s_lo.16b
        RR(0x4E20B800u, T1, s_hi);      // abs    T1.16b, s_hi.16b
        RRR(0x6E206400u, T0, T0, T1);   // umax   T0.16b, T0.16b, T1.16b
        RR(0x6E202800u, T0, T0);        // uaddlp T0.8h, T0.16b
    }
    RR(0x6E70A800u, T0, T0);            // umaxv  h27, T0.8h
    E(0x1E260000u | (u32)T0 << 5 | S0); // fmov   w16, s27
    add_imm(0, 0, 0, S0, S0, 127);      // add    w16, w16, #127 (NZCV-preserving!)
    u32 *br_slow;
    if (ones_known) {
        br_slow = tr_cc;
        tbz(1, S0, 8, 0);               // tbnz   w16, #8, Lslow
    } else {
        lsr_imm(0, S0, S0, 8);          // lsr    w16, w16, #8
        br_slow = tr_cc;
        cbz(1, 0, S0, 0);               // cbnz   w16, Lslow
    }
    ext_emit_madd_dot_fast_lane(dst_hi, u_hi, s_hi, accum);
    ext_emit_madd_dot_fast_lane(dst_lo, u_lo, s_lo, accum);
    u32 *br_done = tr_cc;
    b_rel(0);
    u32 *slow = tr_cc;
    if (ones_known)
        *br_slow |= ((u32)(slow - br_slow) & 0x3fffu) << 5;
    else
        *br_slow |= ((u32)(slow - br_slow) & 0x7ffffu) << 5;
    ext_emit_madd_dot_slow_lane(dst_hi, u_hi, s_hi, ones_hi, accum);
    ext_emit_madd_dot_slow_lane(dst_lo, u_lo, s_lo, ones_lo, accum);
    *br_done |= (u32)(tr_cc - br_done) & 0x3ffffffu;
}

// No PcMap suppression follows this fusion. Only omit the intermediate
// product if we can also consume its unconditional register clear now.
// A memory overwrite is not a kill on its faulting path.
static bool ext_clears_product(const Insn *in, int tmp, u8 width) {
    if (in->op != OP_EXT || in->memop || in->vsib)
        return false;
    const ExtDecoded *ex = &in->ext;
    if (ex->op_cnt != 3 || ex->op_bytes[0] != width ||
        (ex->mnem != ZYDIS_MNEMONIC_VPXOR && ex->mnem != ZYDIS_MNEMONIC_VXORPS &&
         ex->mnem != ZYDIS_MNEMONIC_VXORPD))
        return false;
    for (int k = 0; k < 3; k++)
        if (ex->op_type[k] != EXT_OP_VEC || ex->op_reg[k] != tmp)
            return false;
    return true;
}

static bool ymm_cache_can_hold_regs_limit(u16 hi_mask, int lim) {
    ymm_pool_ensure_init();
    if (tr_t2_mode || lim > ymm_active_slots)
        lim = ymm_active_slots;
    u8 pinned_other = 0;
    u16 already_pinned = 0;
    for (int s = 0; s < lim; s++) {
        if (ymm_pinned_mask & (1u << s)) {
            if (ymm_cache[s].xreg >= 8 && (hi_mask & (1u << ymm_cache[s].xreg)))
                already_pinned |= (u16)(1u << ymm_cache[s].xreg);
            else
                pinned_other++;
        }
    }
    int need = __builtin_popcount((unsigned)(hi_mask & ~already_pinned));
    return need <= (lim - (int)pinned_other);
}

static bool ymm_cache_can_hold_regs(u16 hi_mask) {
    return ymm_cache_can_hold_regs_limit(hi_mask, ymm_active_slots);
}

static bool ymm_reg_is_pinned(int xreg) {
    if (xreg < 8)
        return false;
    ymm_pool_ensure_init();
    for (int s = 0; s < ymm_active_slots; s++)
        if ((ymm_pinned_mask & (1u << s)) && ymm_cache[s].xreg == (int8_t)xreg)
            return true;
    return false;
}

bool ext_try_emit_madd_dot(const Insn *list, int idx, int count, const bool *is_target, int *out_consumed) {
    if (!tr_avx_cap || tr_is_fp_trap())
        return false;
    if (!tr_has_isa_i8mm && !tr_has_isa_dp)
        return false;
    if (idx + 1 >= count)
        return false;
    if (is_target && is_target[idx + 1])
        return false;
    const Insn *in0 = &list[idx];
    const Insn *in1 = &list[idx + 1];
    if (in0->next != in1->rip)
        return false;
    if (in0->op != OP_EXT || in1->op != OP_EXT)
        return false;
    const ExtDecoded *e0 = &in0->ext;
    const ExtDecoded *e1 = &in1->ext;
    if ((ZydisMnemonic)e0->mnem != ZYDIS_MNEMONIC_VPMADDUBSW ||
        (ZydisMnemonic)e1->mnem != ZYDIS_MNEMONIC_VPMADDWD)
        return false;
    if (e0->op_cnt != 3 || e1->op_cnt != 3 || in1->memop)
        return false;
    u8 vbytes = e0->op_bytes[0];
    if ((vbytes != 16 && vbytes != 32) || e1->op_bytes[0] != vbytes)
        return false;
    // Let emit_ext perform the first-write transition, including after VZEROUPPER.
    if (vbytes == 32 && (!tr_avx_active || !ext_ymm_armed))
        return false;
    if (e0->op_type[0] != EXT_OP_VEC || e0->op_type[1] != EXT_OP_VEC ||
        (e0->op_type[2] != EXT_OP_VEC && e0->op_type[2] != EXT_OP_MEM))
        return false;
    if (e1->op_type[0] != EXT_OP_VEC || e1->op_type[1] != EXT_OP_VEC || e1->op_type[2] != EXT_OP_VEC)
        return false;

    int tmp = e0->op_reg[0];
    int u_reg = e0->op_reg[1];
    bool s_is_vec = (e0->op_type[2] == EXT_OP_VEC);
    int s_reg = s_is_vec ? e0->op_reg[2] : -1;

    // Require VPMADDWD overwrites tmp (d1 == tmp) and multiplies tmp by distinct `ones` reg.
    if (e1->op_reg[0] != (u8)tmp)
        return false;
    int ones_reg = -1;
    if (e1->op_reg[1] == (u8)tmp && e1->op_reg[2] != (u8)tmp)
        ones_reg = e1->op_reg[2];
    else if (e1->op_reg[2] == (u8)tmp && e1->op_reg[1] != (u8)tmp)
        ones_reg = e1->op_reg[1];
    else
        return false;

    // Check optional 3rd instruction: VPADDD acc, acc, tmp (with tmp provably dead afterwards).
    bool accum = false;
    int dst_reg = tmp;
    int consumed = 2;
    if (!tr_precise_flags && idx + 3 < count &&
        !(is_target && (is_target[idx + 2] || is_target[idx + 3])) &&
        in1->next == list[idx + 2].rip && list[idx + 2].next == list[idx + 3].rip) {
        const Insn *in2 = &list[idx + 2];
        const ExtDecoded *e2 = &in2->ext;
        if (in2->op == OP_EXT && (ZydisMnemonic)e2->mnem == ZYDIS_MNEMONIC_VPADDD &&
            !in2->memop && e2->op_cnt == 3 && e2->op_bytes[0] == vbytes &&
            e2->op_type[0] == EXT_OP_VEC && e2->op_type[1] == EXT_OP_VEC && e2->op_type[2] == EXT_OP_VEC) {
            int acc = -1;
            if (e2->op_reg[1] == (u8)tmp && e2->op_reg[2] != (u8)tmp && e2->op_reg[0] == e2->op_reg[2])
                acc = e2->op_reg[2];
            else if (e2->op_reg[2] == (u8)tmp && e2->op_reg[1] != (u8)tmp && e2->op_reg[0] == e2->op_reg[1])
                acc = e2->op_reg[1];
            if (acc >= 0 && !ymm_reg_is_pinned(tmp) &&
                ext_clears_product(&list[idx + 3], tmp, vbytes)) {
                accum = true;
                dst_reg = acc;
                consumed = 4;
            }
        }
    }

    bool ones_known = (vbytes == 32)
                          ? ((ymm_ones16_256_mask & (1u << ones_reg)) != 0)
                          : ((ymm_ones16_128_mask & (1u << ones_reg)) != 0);

    if (vbytes == 16) {
        if (!s_is_vec && !tr_t2_mode)
            ext_ymm_cache_evict_above(5);
        int s = s_is_vec ? s_reg : ext_vec_src128(in0, 2, V_MEM);
        ext_emit_madd_dot_lane128(dst_reg, u_reg, s, ones_reg, accum, ones_known);
        ymm_zero_hi(dst_reg);
        if (accum) {
            VEORQ(tmp, tmp, tmp);
            ymm_zero_hi(tmp);
        }
        u16 clr = (u16)((1u << dst_reg) | (1u << tmp));
        ymm_allones128_mask &= (u16)~clr;
        ymm_allones256_mask &= (u16)~clr;
        ymm_ones16_128_mask &= (u16)~clr;
        ymm_ones16_256_mask &= (u16)~clr;
        ymm_bcast16_mask &= (u16)~clr;
        ymm_sxt8_128_mask &= (u16)~clr;
        ymm_sxt8_256_mask &= (u16)~clr;
        ymm_sxt8_bcast16_mask &= (u16)~clr;
        *out_consumed = consumed;
        return true;
    }

    // 256-bit YMM fused path: verify YMM8..15 cache can hold all distinct high operands without evicting pinned slots.
    int mlim = (!tr_t2_mode && !s_is_vec) ? 4 : YMM_T1_SLOTS;
    u16 hi_need = 0;
    if (u_reg >= 8) hi_need |= (u16)(1u << u_reg);
    if (s_is_vec && s_reg >= 8) hi_need |= (u16)(1u << s_reg);
    if (ones_reg >= 8) hi_need |= (u16)(1u << ones_reg);
    if (dst_reg >= 8) hi_need |= (u16)(1u << dst_reg);
    if (tr_opt_ymm_cache && !tr_single_step && !ymm_cache_can_hold_regs_limit(hi_need, mlim))
        return false;

    if (!s_is_vec && !tr_t2_mode)
        ext_ymm_cache_evict_above(4);
    // Load memory operand FIRST (before mutating any architectural/cache state) for exact #PF semantics.
    int s_lo = s_is_vec ? s_reg : V_MEM;
    int s_hi = V_S2;
    if (!s_is_vec)
        ext_load256_pair(in0, V_MEM, V_S2);

    if (tr_opt_ymm_cache && !tr_single_step) {
        if (accum && tmp != dst_reg && tmp >= 8 &&
            tmp != u_reg && (!s_is_vec || tmp != s_reg) && tmp != ones_reg)
            ymm_cache_drop_xreg(tmp);
        u8 pin = 0;
        int u_hi = ymm_cache_get_ex(u_reg, true, false, false, mlim, &pin);
        if (s_is_vec)
            s_hi = (s_reg == u_reg) ? u_hi : ymm_cache_get_ex(s_reg, true, false, false, mlim, &pin);
        int ones_hi = (ones_reg == u_reg) ? u_hi : (s_is_vec && ones_reg == s_reg) ? s_hi : ymm_cache_get_ex(ones_reg, true, false, false, mlim, &pin);
        int dst_hi = ymm_cache_get_ex(dst_reg, accum, true, false, mlim, &pin);
        ext_emit_madd_dot_pair256(dst_reg, dst_hi, u_reg, u_hi, s_lo, s_hi, ones_reg, ones_hi, accum, ones_known);
        const YmmInsnHint *saved_hint = ymm_cur_hint;
        if (ymm_cur_hint)
            ymm_cur_hint = saved_hint + (accum ? 2 : 1); // instruction writing dst_reg
        ymm_cache_mark_written(dst_reg);
        ymm_cur_hint = saved_hint;
    } else {
        int u_home = ymm_resident(u_reg);
        int u_hi = u_home >= 0 ? u_home : (ymm_load_hi(V_S0, u_reg), V_S0);
        if (s_is_vec) {
            int s_home = ymm_resident(s_reg);
            s_hi = s_home >= 0 ? s_home : (ymm_load_hi(V_S1, s_reg), V_S1);
        }
        int ones_home = ymm_resident(ones_reg);
        int ones_hi = ones_home >= 0 ? ones_home : (ymm_load_hi(29, ones_reg), 29);
        int dst_home = ymm_resident(dst_reg);
        int dst_hi = dst_home >= 0 ? dst_home : (accum ? (ymm_load_hi(31, dst_reg), 31) : 31);
        ext_emit_madd_dot_pair256(dst_reg, dst_hi, u_reg, u_hi, s_lo, s_hi, ones_reg, ones_hi, accum, ones_known);
        if (dst_home < 0)
            ymm_store_hi(dst_hi, dst_reg);
        else
            ymm_zero_mask &= (u16)~(1u << dst_reg);
    }

    if (accum) {
        VEORQ(tmp, tmp, tmp);
        ymm_zero_hi(tmp);
    }
    u16 clr = (u16)((1u << dst_reg) | (1u << tmp));
    ymm_allones128_mask &= (u16)~clr;
    ymm_allones256_mask &= (u16)~clr;
    ymm_ones16_128_mask &= (u16)~clr;
    ymm_ones16_256_mask &= (u16)~clr;
    ymm_bcast16_mask &= (u16)~clr;
    ymm_sxt8_128_mask &= (u16)~clr;
    ymm_sxt8_256_mask &= (u16)~clr;
    ymm_sxt8_bcast16_mask &= (u16)~clr;
    *out_consumed = consumed;
    return true;
}

// ---- Dead ymm_hi Zero-Store Elimination (100% #PF & IRQ exact via PcMap span suppression) ----
static bool ext_insn_full_overwrites_vec(const Insn *nk, int r, bool check_low_reads) {
    if (nk->op != OP_EXT || nk->vsib)
        return false;
    const ExtDecoded *ex = &nk->ext;
    ZydisMnemonic m = (ZydisMnemonic)ex->mnem;
    if (m == ZYDIS_MNEMONIC_VZEROALL)
        return true;
    if (!check_low_reads && m == ZYDIS_MNEMONIC_VZEROUPPER)
        return true;
    int fma_o = 0, fma_k = 0;
    bool fma_s = false, fma_d = false;
    bool op0_read_only = (m == ZYDIS_MNEMONIC_VPTEST || m == ZYDIS_MNEMONIC_VTESTPS ||
                          m == ZYDIS_MNEMONIC_VTESTPD || m == ZYDIS_MNEMONIC_VUCOMISS ||
                          m == ZYDIS_MNEMONIC_VUCOMISD || m == ZYDIS_MNEMONIC_VCOMISS ||
                          m == ZYDIS_MNEMONIC_VCOMISD || m == ZYDIS_MNEMONIC_VPCMPISTRI ||
                          m == ZYDIS_MNEMONIC_VPCMPESTRI || m == ZYDIS_MNEMONIC_VPCMPISTRM ||
                          m == ZYDIS_MNEMONIC_VPCMPESTRM || m == ZYDIS_MNEMONIC_VMASKMOVDQU);
    if (!check_low_reads) {
        if (op0_read_only || ex->op_cnt < 1 || ex->op_type[0] != EXT_OP_VEC || ex->op_reg[0] != (u8)r)
            return false;
        u16 rd256 = 0, wr_any = 0;
        ext_insn_ymm_rw(nk, &rd256, &wr_any);
        return (wr_any & (1u << r)) != 0 && !(rd256 & (1u << r));
    }
    bool op0_reads = is_fma_mnemonic(m, &fma_o, &fma_k, &fma_s, &fma_d) || op0_read_only;
    if (op0_reads || ex->op_cnt < 2 || ex->op_type[0] != EXT_OP_VEC || ex->op_reg[0] != (u8)r)
        return false;
    for (u8 j = 1; j < ex->op_cnt; j++)
        if (ex->op_type[j] == EXT_OP_VEC && ex->op_reg[j] == (u8)r)
            return false;
    return is_lanewise_vex(m) ||
           m == ZYDIS_MNEMONIC_VMOVDQU || m == ZYDIS_MNEMONIC_VMOVDQA ||
           m == ZYDIS_MNEMONIC_VMOVUPS || m == ZYDIS_MNEMONIC_VMOVAPS ||
           m == ZYDIS_MNEMONIC_VMOVUPD || m == ZYDIS_MNEMONIC_VMOVAPD ||
           m == ZYDIS_MNEMONIC_VLDDQU || m == ZYDIS_MNEMONIC_VPBROADCASTB ||
           m == ZYDIS_MNEMONIC_VPBROADCASTW || m == ZYDIS_MNEMONIC_VPBROADCASTD ||
           m == ZYDIS_MNEMONIC_VPBROADCASTQ || m == ZYDIS_MNEMONIC_VBROADCASTSS ||
           m == ZYDIS_MNEMONIC_VBROADCASTSD || m == ZYDIS_MNEMONIC_VBROADCASTI128 ||
           m == ZYDIS_MNEMONIC_VBROADCASTF128 ||
           m == ZYDIS_MNEMONIC_VPMOVSXBW || m == ZYDIS_MNEMONIC_VPMOVSXBD ||
           m == ZYDIS_MNEMONIC_VPMOVSXBQ || m == ZYDIS_MNEMONIC_VPMOVSXWD ||
           m == ZYDIS_MNEMONIC_VPMOVSXWQ || m == ZYDIS_MNEMONIC_VPMOVSXDQ ||
           m == ZYDIS_MNEMONIC_VPMOVZXBW || m == ZYDIS_MNEMONIC_VPMOVZXBD ||
           m == ZYDIS_MNEMONIC_VPMOVZXBQ || m == ZYDIS_MNEMONIC_VPMOVZXWD ||
           m == ZYDIS_MNEMONIC_VPMOVZXWQ || m == ZYDIS_MNEMONIC_VPMOVZXDQ ||
           m == ZYDIS_MNEMONIC_VCVTDQ2PS || m == ZYDIS_MNEMONIC_VCVTPS2DQ ||
           m == ZYDIS_MNEMONIC_VCVTTPS2DQ || m == ZYDIS_MNEMONIC_VCVTPS2PD ||
           m == ZYDIS_MNEMONIC_VCVTDQ2PD;
}

static inline bool ext_insn_cannot_fault_or_branch(const Insn *nk) {
    if (nk->memop || nk->op == OP_PUSH || nk->op == OP_POP || nk->op == OP_DIV ||
        tr_is_monitor_or_stop_op(nk->op) || insn_is_terminator(nk))
        return false;
    if (nk->op == OP_EXT && (ZydisMnemonic)nk->ext.mnem == ZYDIS_MNEMONIC_XGETBV)
        return false; // XGETBV can #UD (!CR4.OSXSAVE) or #GP(0) (ECX!=0 / !XG1)
    if (nk->op == OP_SSE || nk->op == OP_X87 || nk->op == OP_FXSAVE || nk->op == OP_FXRSTOR ||
        nk->op == OP_JCC || nk->op == OP_JRCXZ || nk->op == OP_JMP || nk->op == OP_JMPI ||
        nk->op == OP_CALL || nk->op == OP_CALLI || nk->op == OP_RET || nk->op == OP_STRING)
        return false;
    return true;
}

// Returns index k > idx of a non-faulting straight-line instruction that completely overwrites
// ymm_hi[reg] without any intervening read of ymm_hi[reg], faultable op, or branch; else -1.
// Caller suppresses PcMap across (idx .. k] so neither #PF nor async IRQ can observe stale ymm_hi[reg].
int ext_ymm_hi_dead_until(const Insn *list, int idx, int count, const bool *is_target, int reg) {
    int limit = idx + 7;
    if (limit > count)
        limit = count;
    for (int k = idx + 1; k < limit; k++) {
        if (is_target && is_target[k])
            return -1;
        if (list[k - 1].next != list[k].rip)
            return -1;
        const Insn *nk = &list[k];
        if (!ext_insn_cannot_fault_or_branch(nk))
            return -1;
        if (nk->op != OP_EXT)
            continue;
        u16 rd256 = 0, wr_any = 0;
        ext_insn_ymm_rw(nk, &rd256, &wr_any);
        if (rd256 & (1u << reg))
            return -1;
        if (ext_insn_full_overwrites_vec(nk, reg, false))
            return k;
    }
    return -1;
}

// Non-faulting straight-line full-register deadness proof (returns overwriting insn index k, or -1).
// Safe even for Tier-2 resident YMM registers when caller suppresses PcMap through index k.
static int ext_vec_dead_after_nofault(const Insn *list, int after_idx, int count, const bool *is_target, int r) {
    int limit = after_idx + 17;
    if (limit > count)
        limit = count;
    for (int k = after_idx + 1; k < limit; k++) {
        if (is_target && is_target[k])
            return -1;
        if (list[k - 1].next != list[k].rip)
            return -1;
        const Insn *nk = &list[k];
        if (!ext_insn_cannot_fault_or_branch(nk))
            return -1;
        if (nk->op != OP_EXT)
            continue;
        const ExtDecoded *ex = &nk->ext;
        ZydisMnemonic m = (ZydisMnemonic)ex->mnem;
        if (nk->vsib)
            return -1;
        int fma_o = 0, fma_k = 0;
        bool fma_s = false, fma_d = false;
        bool op0_reads = is_fma_mnemonic(m, &fma_o, &fma_k, &fma_s, &fma_d) ||
                         (vnni_kind(m) != 0) ||
                         m == ZYDIS_MNEMONIC_VPTEST || m == ZYDIS_MNEMONIC_VTESTPS ||
                         m == ZYDIS_MNEMONIC_VTESTPD || m == ZYDIS_MNEMONIC_VUCOMISS ||
                         m == ZYDIS_MNEMONIC_VUCOMISD || m == ZYDIS_MNEMONIC_VCOMISS ||
                         m == ZYDIS_MNEMONIC_VCOMISD || m == ZYDIS_MNEMONIC_VPCMPISTRI;
        for (u8 j = 0; j < ex->op_cnt; j++) {
            if (ex->op_type[j] != EXT_OP_VEC)
                continue;
            if ((j > 0 || op0_reads) && ex->op_reg[j] == (u8)r)
                return -1;
        }
        if (ext_insn_full_overwrites_vec(nk, r, true))
            return k;
    }
    return -1;
}

// ---- Universal M1-M5 Hardware SDOT Fusion for VPMOVSXBW + VPMADDWD (+ optional VPADDD) ----
// When both inputs n, s of VPMADDWD came from VPMOVSXBW (each i16 lane is a sign-extended i8 [x, sx]),
// `BIC T0.8H, #0xFF, LSL #8` zeros the sign bytes of s so T0 = [y0, 0, y1, 0, ...].
// Then `SDOT d.4S, n.16B, T0.16B` computes exact wrapping i32:
//   d.s[k] += (i8)x[2k]*(i8)y[2k] + sx[2k]*0 + (i8)x[2k+1]*(i8)y[2k+1] + sx[2k+1]*0
//           = d.s[k] + x[2k]*y[2k] + x[2k+1]*y[2k+1]
// 100% bit-exact for ALL 256^4 signed int8 combinations (including -128*-128 + -128*-128 = +32768)!
// Uses ONLY T0 (v27) and T1 (v28) — never clobbers T2 (v29), V_S2 (v26), V_MEM (v30), or NZCV.
static void ext_emit_sxt_sdot_lane(int dst, int n, int s_masked_t0, bool accum) {
    enum { T1 = 28 };
    if (accum) {
        RRR(0x4E809400u, dst, n, s_masked_t0); // sdot dst.4s, n.16b, T0.16b
    } else if (dst != n) {
        VEORQ(dst, dst, dst);
        RRR(0x4E809400u, dst, n, s_masked_t0);
    } else {
        VEORQ(T1, T1, T1);
        RRR(0x4E809400u, T1, n, s_masked_t0);
        vmov128(dst, T1);
    }
}

bool ext_try_emit_sxt_madd_dot(const Insn *list, int idx, int count, const bool *is_target,
                               int *out_consumed, int *out_dead_until) {
    *out_dead_until = -1;
    if (!tr_avx_cap || tr_is_fp_trap() || !tr_has_isa_dp || !tr_opt_sdot_gemm)
        return false;
    const Insn *in0 = &list[idx];
    if (in0->op != OP_EXT || in0->memop)
        return false;
    const ExtDecoded *e0 = &in0->ext;
    if ((ZydisMnemonic)e0->mnem != ZYDIS_MNEMONIC_VPMADDWD || e0->op_cnt != 3)
        return false;
    u8 vbytes = e0->op_bytes[0];
    if (vbytes != 16 && vbytes != 32)
        return false;
    if (vbytes == 32 && (!tr_avx_active || !ext_ymm_armed))
        return false;
    if (e0->op_type[0] != EXT_OP_VEC || e0->op_type[1] != EXT_OP_VEC || e0->op_type[2] != EXT_OP_VEC)
        return false;

    int tmp = e0->op_reg[0];
    int n_reg = e0->op_reg[1];
    int s_reg = e0->op_reg[2];
    u16 sxt_mask = (vbytes == 32) ? ymm_sxt8_256_mask : ymm_sxt8_128_mask;
    if (!(sxt_mask & (1u << n_reg)) || !(sxt_mask & (1u << s_reg)))
        return false;

    // Optional fusion with immediately following VPADDD acc, acc, tmp (when tmp is provably dead without fault).
    bool accum = false;
    int dst_reg = tmp;
    int consumed = 1;
    int dead_until = -1;
    if (!tr_precise_flags && idx + 1 < count && !(is_target && is_target[idx + 1]) &&
        in0->next == list[idx + 1].rip) {
        const Insn *in1 = &list[idx + 1];
        const ExtDecoded *e1 = &in1->ext;
        if (in1->op == OP_EXT && (ZydisMnemonic)e1->mnem == ZYDIS_MNEMONIC_VPADDD &&
            !in1->memop && e1->op_cnt == 3 && e1->op_bytes[0] == vbytes &&
            e1->op_type[0] == EXT_OP_VEC && e1->op_type[1] == EXT_OP_VEC && e1->op_type[2] == EXT_OP_VEC) {
            int acc = -1;
            if (e1->op_reg[1] == (u8)tmp && e1->op_reg[2] != (u8)tmp && e1->op_reg[0] == e1->op_reg[2])
                acc = e1->op_reg[2];
            else if (e1->op_reg[2] == (u8)tmp && e1->op_reg[1] != (u8)tmp && e1->op_reg[0] == e1->op_reg[1])
                acc = e1->op_reg[1];
            if (acc >= 0 && !ymm_reg_is_pinned(tmp)) {
                int dk = ext_vec_dead_after_nofault(list, idx + 1, count, is_target, tmp);
                if (dk >= 0) {
                    accum = true;
                    dst_reg = acc;
                    consumed = 2;
                    dead_until = dk;
                }
            }
        }
    }

    enum { T0 = 27 };
    if (vbytes == 16) {
        vmov128(T0, s_reg);
        E(0x6F07B7E0u | (u32)T0); // bic T0.8h, #0xff, lsl #8
        ext_emit_sxt_sdot_lane(dst_reg, n_reg, T0, accum);
        ymm_zero_hi(dst_reg);
        u16 clr = (u16)((1u << dst_reg) | (1u << tmp));
        ymm_allones128_mask &= (u16)~clr;
        ymm_allones256_mask &= (u16)~clr;
        ymm_ones16_128_mask &= (u16)~clr;
        ymm_ones16_256_mask &= (u16)~clr;
        ymm_bcast16_mask &= (u16)~clr;
        ymm_sxt8_128_mask &= (u16)~clr;
        ymm_sxt8_256_mask &= (u16)~clr;
        ymm_sxt8_bcast16_mask &= (u16)~clr;
        *out_consumed = consumed;
        *out_dead_until = dead_until;
        return true;
    }

    // 256-bit YMM path: if either operand came from vpbroadcastw + vpmovsxbw (ymm_hi == xmm),
    // place it in s_reg so we only emit ONE `bic` for both halves and NEVER touch s_hi!
    bool s_bcast = (ymm_sxt8_bcast16_mask & (1u << s_reg)) != 0;
    bool n_bcast = (ymm_sxt8_bcast16_mask & (1u << n_reg)) != 0;
    if (n_bcast && !s_bcast) {
        int sw = n_reg;
        n_reg = s_reg;
        s_reg = sw;
        s_bcast = true;
    }

    u16 hi_need = 0;
    if (n_reg >= 8) hi_need |= (u16)(1u << n_reg);
    if (!s_bcast && s_reg >= 8) hi_need |= (u16)(1u << s_reg);
    if (dst_reg >= 8) hi_need |= (u16)(1u << dst_reg);
    if (tr_opt_ymm_cache && !tr_single_step && !ymm_cache_can_hold_regs(hi_need))
        return false;

    if (tr_opt_ymm_cache && !tr_single_step) {
        if (accum && tmp != dst_reg && tmp >= 8 &&
            tmp != n_reg && tmp != s_reg)
            ymm_cache_drop_xreg(tmp);
        u8 pin = 0;
        int n_hi = ymm_cache_get_ex(n_reg, true, false, false, YMM_T1_SLOTS, &pin);
        int s_hi = s_bcast ? -1 : ((s_reg == n_reg) ? n_hi : ymm_cache_get_ex(s_reg, true, false, false, YMM_T1_SLOTS, &pin));
        int dst_hi = ymm_cache_get_ex(dst_reg, accum, true, false, YMM_T1_SLOTS, &pin);
        if (s_bcast) {
            vmov128(T0, s_reg);
            E(0x6F07B7E0u | (u32)T0); // bic T0.8h, #0xff, lsl #8
            ext_emit_sxt_sdot_lane(dst_hi, n_hi, T0, accum);
            ext_emit_sxt_sdot_lane(dst_reg, n_reg, T0, accum);
        } else {
            vmov128(T0, s_hi);
            E(0x6F07B7E0u | (u32)T0);
            ext_emit_sxt_sdot_lane(dst_hi, n_hi, T0, accum);
            vmov128(T0, s_reg);
            E(0x6F07B7E0u | (u32)T0);
            ext_emit_sxt_sdot_lane(dst_reg, n_reg, T0, accum);
        }
        const YmmInsnHint *saved_hint = ymm_cur_hint;
        if (ymm_cur_hint)
            ymm_cur_hint = saved_hint + (consumed - 1);
        ymm_cache_mark_written(dst_reg);
        ymm_cur_hint = saved_hint;
    } else {
        int n_home = ymm_resident(n_reg);
        int n_hi = n_home >= 0 ? n_home : (ymm_load_hi(V_S0, n_reg), V_S0);
        int s_hi = -1;
        if (!s_bcast) {
            int s_home = ymm_resident(s_reg);
            s_hi = s_home >= 0 ? s_home : (ymm_load_hi(V_S1, s_reg), V_S1);
        }
        int dst_home = ymm_resident(dst_reg);
        int dst_hi = dst_home >= 0 ? dst_home : (accum ? (ymm_load_hi(31, dst_reg), 31) : 31);
        if (s_bcast) {
            vmov128(T0, s_reg);
            E(0x6F07B7E0u | (u32)T0);
            ext_emit_sxt_sdot_lane(dst_hi, n_hi, T0, accum);
            ext_emit_sxt_sdot_lane(dst_reg, n_reg, T0, accum);
        } else {
            vmov128(T0, s_hi);
            E(0x6F07B7E0u | (u32)T0);
            ext_emit_sxt_sdot_lane(dst_hi, n_hi, T0, accum);
            vmov128(T0, s_reg);
            E(0x6F07B7E0u | (u32)T0);
            ext_emit_sxt_sdot_lane(dst_reg, n_reg, T0, accum);
        }
        if (dst_home < 0)
            ymm_store_hi(dst_hi, dst_reg);
        else
            ymm_zero_mask &= (u16)~(1u << dst_reg);
    }

    u16 clr = (u16)((1u << dst_reg) | (1u << tmp));
    ymm_allones128_mask &= (u16)~clr;
    ymm_allones256_mask &= (u16)~clr;
    ymm_ones16_128_mask &= (u16)~clr;
    ymm_ones16_256_mask &= (u16)~clr;
    ymm_bcast16_mask &= (u16)~clr;
    ymm_sxt8_128_mask &= (u16)~clr;
    ymm_sxt8_256_mask &= (u16)~clr;
    ymm_sxt8_bcast16_mask &= (u16)~clr;
    *out_consumed = consumed;
    *out_dead_until = dead_until;
    return true;
}
