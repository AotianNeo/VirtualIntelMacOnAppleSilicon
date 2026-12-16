// Translator internals: AArch64 encoders, the decoded x86 instruction, and what the emit files share.
#pragma once
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include "engine_abi.h"
#include "translator.h"
#include "aot_cache.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t i32;
typedef int64_t i64;

#define S0 R_S0
#define S1 R_S1
#define S2 R_S2
#define S3 R_S3
#define S4 R_S4
#define S5 R_S5
#define AD R_AD
#define PFR R_PF
#define AFR R_AF
#define RS R_RS
#define LR R_LR
#define CTX R_CTX
#define XZR 31
#define V_S0 24 // SIMD scratch, v24-v31 are free
#define V_S1 25
#define V_S2 26
#define V_MEM 30 // memory operand of the current SSE instruction

// x86 flags as tracked by liveness.
enum { F_V = 1, F_C = 2, F_Z = 4, F_N = 8, F_P = 16, F_A = 32, F_ARITH = 63, F_NZCV = 15 };

enum { ALU_ADD, ALU_OR, ALU_ADC, ALU_SBB, ALU_AND, ALU_SUB, ALU_XOR, ALU_CMP, ALU_TEST };
enum { SH_ROL, SH_ROR, SH_RCL, SH_RCR, SH_SHL, SH_SHR, SH_SAL, SH_SAR };

enum {
    OP_BAD,
    OP_NOP,
    OP_ALU,
    OP_INCDEC, // sub: 0 inc, 1 dec
    OP_MOV,
    OP_LEA,
    OP_MOVZX,
    OP_MOVSX,
    OP_XCHG,
    OP_XADD,
    OP_CMPXCHG,
    OP_CMPXCHG8B,
    OP_PUSH, // reg, imm or mem
    OP_POP, // reg or mem
    OP_PUSHF,
    OP_POPF,
    OP_LEAVE,
    OP_ENTER, // imm size, sub level
    OP_SHIFT,
    OP_SHD, // shld/shrd; sub 0 left, 1 right
    OP_NEG,
    OP_NOT,
    OP_MUL, // one operand; sub 0 unsigned, 1 signed
    OP_IMUL, // two or three operand
    OP_DIV, // sub 0 unsigned, 1 signed
    OP_CMOV,
    OP_SETCC,
    OP_JCC,
    OP_JRCXZ, // sub 0 jrcxz, 1 jecxz, 2 loop, 3 loope, 4 loopne
    OP_JMP,
    OP_CALL,
    OP_JMPI,
    OP_CALLI,
    OP_RET, // imm: extra pop
    OP_BT, // sub 0 bt, 1 bts, 2 btr, 3 btc
    OP_BSF,
    OP_BSR,
    OP_TZCNT,
    OP_LZCNT,
    OP_POPCNT,
    OP_CRC32,
    OP_BSWAP,
    OP_CBW, // cbw, cwde, cdqe per size
    OP_CWD, // cwd, cdq, cqo per size
    OP_LAHF,
    OP_SAHF,
    OP_CMC,
    OP_CLC,
    OP_STC,
    OP_CLD,
    OP_STD,
    OP_STRING, // sub: 0 movs, 1 cmps, 2 stos, 3 lods, 4 scas
    OP_XLAT,
    OP_MOVBE,
    OP_FENCE, // sub 0 mfence, 1 sfence, 2 lfence
    OP_PREFETCH,
    OP_CLFLUSH,
    OP_SSE,
    OP_SYSCALL,
    OP_SYSRET,
    OP_IRET,
    OP_INT,
    OP_INT3,
    OP_HLT,
    OP_UD,
    OP_CPUID,
    OP_RDTSC,
    OP_RDTSCP,
    OP_RDMSR,
    OP_WRMSR,
    OP_CLI,
    OP_STI,
    OP_MOV_CR, // to_reg: read
    OP_MOV_DR,
    OP_INVLPG,
    OP_INVPCID,
    OP_WBINVD,
    OP_CLTS,
    OP_LGDT, // sub 0 lgdt, 1 lidt, 2 sgdt, 3 sidt
    OP_LTR, // sub 0 ltr, 1 str, 2 lldt, 3 sldt
    OP_MOV_SEG, // to_reg: read segment into reg
    OP_IN,
    OP_OUT,
    OP_SWAPGS,
    OP_LDMXCSR,
    OP_STMXCSR,
    OP_FXSAVE,
    OP_FXRSTOR,
    OP_X87, // sub: low three bits of the escape byte, 8 for fwait. opc: the modrm byte
    OP_EXT, // Zydis-decoded extended ISA (BMI1/BMI2/ADX/SHA-NI/AVX/AVX2/FMA/XGETBV) -> emit_ext.c
    OP_FSGSBASE, // sub: 0 rdfsbase, 1 rdgsbase, 2 wrfsbase, 3 wrgsbase (64-bit mode only, gated by CR4.FSGSBASE)
    OP_PUSHA, // sub 0 pushad, 1 popad
    OP_SYSENTER,
    OP_SYSEXIT,
    OP_FAR, // sub 0 retf, 1 call, 2 jmp. has_imm: direct, imm the offset, disp the selector
    OP_AAD, // 32-bit BCD adjust before division (D5 imm8)
};

enum { EXT_OP_NONE = 0, EXT_OP_GPR = 1, EXT_OP_VEC = 2, EXT_OP_MEM = 3, EXT_OP_IMM = 4 };

typedef struct {
    u16 mnem;        // ZydisMnemonic
    u8  op_cnt;      // visible operand count (0..4)
    u8  op_type[4];  // EXT_OP_*
    u8  op_reg[4];   // GPR/VEC index 0..15
    u8  op_bytes[4]; // operand size in bytes (1, 2, 4, 8, 16, 32)
} ExtDecoded;

typedef struct {
    u8 op, sz, srcsz, sub, cc, rm, reg, base, index, scale;
    u8 reads, writes; // flag liveness
    u8 seg; // 0 none, 1 fs, 2 gs
    u8 rep; // 0 none, 0xF2, 0xF3
    u8 pfx; // SSE mandatory prefix: 0 none, 0x66, 0xF2, 0xF3
    u8 opc; // SSE: second opcode byte; 0F38/0F3A are not advertised and stop
    u8 imm_len;
    bool rm_reg, to_reg, has_imm, by_cl, lock, addr32, addr16, pop_seg, riprel, no_base, no_index, high_reg, high_rm, memop, vsib;
    i64 disp, imm;
    u64 rip, next, target;
    ExtDecoded ext;
    const char *why;
} Insn;

extern const signed char x86_to_arm_cc[16];
extern const u8 cc_reads[16];

// Reads up to n guest bytes at va. Returns the count readable (may stop at an unmapped page).
int tr_fetch(u64 va, u8 *out, int n);
// Fast direct host-RAM pointer fetch when va stays safely within the cached guest page (>=32B headroom); NULL -> fallback to tr_fetch.
const u8 *tr_fetch_fast(u64 va, int *avail);
void x86_decode_init(void);
void x86_decode(u64 rip, Insn *in);
bool insn_is_terminator(const Insn *in);

// ---- emit state (thread-local so Tier-2 background compiler runs concurrently with Tier-1) ----
extern _Thread_local u32 *tr_cc; // write cursor
extern bool tr_precise_flags, tr_has_tzcnt, tr_hybrid, tr_no_bulk_rep;
extern bool tr_fpcr_merges_scalar;
extern bool tr_has_isa_dp, tr_has_isa_i8mm, tr_has_isa_cssc;
extern bool tr_opt_hw_popcnt, tr_opt_inline_pic;
extern bool tr_opt_dead_ymm_zero, tr_opt_sdot_gemm;
extern bool tr_opt_sha1, tr_opt_mxcsr;
extern bool tr_opt_pmovmskb_shrn, tr_opt_const_pext, tr_opt_rmif_adx;
extern _Thread_local u16 tr_dead_ymm_hi_mask;
extern _Thread_local u16 tr_sha1_rev_mask;
extern _Thread_local u64 tr_ad_page;
extern _Thread_local u16 tr_zext8, tr_zext16;
extern _Thread_local u16 tr_const_gpr_mask;
extern _Thread_local u64 tr_const_gpr_val[16];
extern bool tr_opt_peep, tr_opt_ymm_cache;
extern _Thread_local bool tr_avx_cap, tr_avx_active;
typedef struct {
    u16 next_use[8]; // distance to next read of ymm8..15 before drop/overwrite/exit (0xFFFF = none)
    u8 rewrite_mask; // bit r (0..7): ymm(8+r) will be written again before next flush point (safe to defer STR)
} YmmInsnHint;
void ext_sha1_reset(void);
void ext_sha1_rev_flush_all(void);
bool ext_sha1_commutes(const Insn *in);
void ext_ymm_cache_reset(void);
void ext_ymm_cache_reset_unpinned(void);
void ext_ymm_cache_add_pool_vreg(u8 vreg);
void ext_emit_t2_borrow_save(int idx, u8 vreg);
void ext_emit_t2_borrow_restore(int idx, u8 vreg);
void ext_ymm_cache_flush_dirty(void);
void ext_ymm_cache_flush_and_drop(void);
void ext_ymm_cache_drop_unpinned(void);
void ext_ymm_cache_evict_above(int keep_slots);
void ext_ymm_cache_set_defer(bool allow_defer);
void ext_ymm_cache_set_hint(const YmmInsnHint *hint);
void ext_ymm_cache_emit_preload(const u8 *regs, int cnt);
void ext_ymm_cache_pin_loop(const u8 *regs, int cnt, bool armed);
void ext_ymm_cache_pin_ro(int xreg);
void ext_ymm_cache_pin_rw(int xreg);
void ext_ymm_cache_preload_clean(int xreg);
void ext_ymm_set_dirty_limit(int limit);
bool ext_ymm_cache_has_dirty(void);
int ext_ymm_cache_dirty_run(void);
int ext_ymm_cache_snapshot_dirty(u8 vregs[T2_MAX_YMM_SLOTS], u8 xregs[T2_MAX_YMM_SLOTS]);
void ext_ymm_emit_flush_list(int cnt, const u8 vregs[T2_MAX_YMM_SLOTS], const u8 xregs[T2_MAX_YMM_SLOTS]);
void ext_ymm_cache_get_resident_map(u8 out_regs[T2_MAX_YMM_SLOTS], u8 out_vregs[T2_MAX_YMM_SLOTS]);
void ext_ymm_emit_resident_flush(u8 wr_mask);
bool ext_insn_keeps_ymm_cache(const Insn *in);
int  ext_insn_ymm_slot_limit(const Insn *in);
bool ext_insn_is_cache_safe_nonfaulting(const Insn *in);
bool ext_insn_is_vex_avx(const Insn *in);
bool ext_insn_writes_256_public(const Insn *in);
int  ext_insn_peel_dyn_need(const Insn *in, u8 pin_bits);
bool ext_insn_v26_free(const Insn *in);
u16 ext_insn_touched_vecs(const Insn *in);
void ext_insn_ymm_rw(const Insn *in, u16 *out_read_256, u16 *out_write_any);
int ext_ymm_hi_dead_until(const Insn *list, int idx, int count, const bool *is_target, int reg);
bool ext_insn_s5_free(const Insn *in);
bool ext_insn_s4_free(const Insn *in);
u16 ext_insn_written_gprs(const Insn *in);
u16 ext_insn_used_gprs(const Insn *in);
bool ext_insn_t2_forbidden(const Insn *in);
bool ext_avx_is_active(void);
bool ext_insn_vec_rw(const Insn *in, u16 *out_read, u16 *out_write);
bool ext_insn_pure_vec_load_store(const Insn *in, bool *out_is_load, u8 *out_vreg, u8 *out_bytes);
void ext_ymm_zero_hi_reg(int reg);
bool ext_insn_is_licm_vec_const(const Insn *in, u8 *out_dst_vreg, u8 *out_dst_bytes,
                                u8 *out_mem_bytes, bool *out_is_broadcast, u8 *out_bcast_ebytes);
void ext_emit_licm_vec_preload(const Insn *in, int dst_vr_lo, int dst_vr_hi, bool is_broadcast, u8 bcast_ebytes);
void ext_emit_licm_vec_materialize(int dst_xreg, int dst_bytes, int src_vr_lo, int src_vr_hi);
extern bool tr_profile_shift_helpers;
extern bool tr_inline_shr8;
extern bool tr_page_rep;
extern _Thread_local int tr_cpl;
extern _Thread_local bool tr_compat; // the block being built is 32-bit user code
extern _Thread_local bool tr_t2_mode; // true on Tier-2 background optimizer thread
extern _Thread_local bool tr_t2_same_page_mem; // true while emitting same-page-guarded T2 fast path
extern _Thread_local bool tr_single_step; // true while compiling a single-step fallback block
static inline void E(u32 v) { *tr_cc++ = v; }

// Global to the block being built.
u64 tr_cc_va(const u32 *p);

// Tier-2 multi-page region & monomorphic IC descriptors shared by translate.c and tier2.c.
#define T2_MAX_PAGES 3U
#define T2_MAX_IC_SITES 4U
#define T2_MAX_STUB_RELOCS 16U

typedef struct {
    u64 page_va;   // 4KB-aligned guest VA
    u64 frame_gpa; // 4KB-aligned guest physical frame GPA
    u16 snap_off;  // byte offset inside page (0..4095)
    u16 snap_len;  // byte count inside page (1..4096, snap_off + snap_len <= 4096)
} T2PageSlice;

typedef struct {
    u64 site_rip;  // guest RIP of OP_CALLI or OP_JMPI inside the Tier-2 region
    u32 pic_slot;  // OFF_PIC_TABLE slot (>= PIC_FIRST_SLOT), or PIC_SLOT_NONE
    u8  is_call;   // 1 = OP_CALLI, 0 = OP_JMPI
    u8  pad[3];
} T2IcSite;

typedef struct {
    u8  n_pages;                        // 1..T2_MAX_PAGES
    u8  ic_cnt;                         // 0..T2_MAX_IC_SITES
    u8  prio_tier;                      // 0=normal, 1=High, 2=Max, 3=LiveT3 (boost tier; caps 4/5 map to 0)
    u8  has_backedge;                   // 1 = true loop with backward branch to head_rip; 0 = acyclic superblock
    u16 view;                           // guest address-space view ID (for code-page lookup)
    T2PageSlice pages[T2_MAX_PAGES];    // pages[0] is always the head_rip page
    T2IcSite    ic[T2_MAX_IC_SITES];
} T2RegionPages;

// Genuine optimization tag bitmask reported per hot page in <LC_HVDBT_LIVE_CTL>.status.
#define TR_OPT_BIT_T3_LLVM    (1U << 0)
#define TR_OPT_BIT_T2_MAX     (1U << 1)
#define TR_OPT_BIT_T2_LOOP    (1U << 2)
#define TR_OPT_BIT_AOT_PIN    (1U << 3)
#define TR_OPT_BIT_X87_RES    (1U << 4)
#define TR_OPT_BIT_INLINE_PIC (1U << 5)
#define TR_OPT_BIT_YMM_CACHE  (1U << 6)
#define TR_OPT_BIT_COMPAT32   (1U << 7)
#define TR_OPT_BIT_LEGACY32   (1U << 8)

// Runtime live tier switching & online Tier-3 controls (defined in translate.c).
extern _Atomic int tr_live_max_tier;   // default 3, valid 1 | 2 | 3
extern _Atomic int tr_live_tier_scope; // 0 = priority, 1 = all
extern _Atomic int tr_live_t3_enable;  // 0 or 1

static inline int tr_effective_max_tier_for_page(uint64_t page_hash) {
    int g = atomic_load_explicit(&tr_live_max_tier, memory_order_relaxed);
    if (g < 1) g = 1;
    if (g > 3) g = 3;
    uint8_t p = aot_priority_lookup(page_hash);
    if (p == AOT_PRIO_TIER_CAP_T1) return 1;
    if (p == AOT_PRIO_TIER_CAP_T2) return g < 2 ? g : 2;
    return g;
}

// Live Tier-2/Tier-3 OSR anchor registry + zero-reboot switching hooks (tier2.c <-> translate.c).
void tr_live_switch_tier(int new_max_tier, int new_scope);
void tr_live_apply_page_overrides(void);
void t2_anchor_on_t2_published(u32 t1_idx, u32 part, u32 p0_slot, u64 epoch,
                               u32 patch_word, u32 *t1_patch_ptr, u64 t1_patch_va,
                               u32 *t2_code_ptr, u64 t2_code_va,
                               u64 page_hash, u64 frame0, u64 entry_rip, u64 head_rip,
                               u32 key, u8 cpl, bool compat, bool legacy32,
                               u8 active_tier, u32 opt_bits, u16 min_off, u16 span_bytes,
                               const AotKey *t2_key, const u8 page_snap[4096]);
void t2_anchor_on_t3_published(u32 t1_idx, u32 part, u32 p0_slot, u64 epoch,
                               u32 patch_word, u32 *t1_patch_ptr, u64 t1_patch_va,
                               u32 *t3_code_ptr, u64 t3_code_va,
                               u64 page_hash, u64 frame0, u64 entry_rip, u64 head_rip,
                               u32 key, u8 cpl, bool compat, bool legacy32,
                               u8 active_tier, u32 opt_bits, u16 min_off, u16 span_bytes,
                               const AotKey *t2_key, const u8 page_snap[4096]);
void t2_page_note_activity(u64 page_hash, u32 add_aot_hits, u32 add_t3_direct,
                           u32 add_pinned, u32 add_opt_bits);
void t2_page_clear_direct_t3(u64 page_hash);

// translate.c live-patching & Tier-3 materialization helpers (called by tier2.c / t3_worker).
bool   tr_is_fp_trap(void);
bool   ext_insn_is_pure_gpr(u16 mnem);
AotKey tr_build_t3_key(u64 page_hash, u64 head_rip, u8 cpl, bool compat, bool legacy32);
bool   tr_live_patch_anchor(u32 t1_idx, u32 part, u32 p0_slot, u64 epoch,
                            u32 patch_word, u64 target_va, bool *out_dead);
bool   tr_t3_publish_live(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch,
                          u64 head_rip, u32 key, u8 cpl, bool compat, u32 patch_word,
                          u64 frame0, u16 snap_off, u16 snap_len, const u8 *snap_bytes,
                          const AotBlockView *view, bool patch_now,
                          u32 **out_code_ptr, u64 *out_code_va, bool *out_patched);
bool   tr_aot_record_t3_live(const AotBlockView *view, bool also_as_t1, bool guest_fp);
u32    tr_invalidate_direct_hi_blocks(void);
void   tr_t2_set_pub_opt_hint(u32 opt_bits);
bool   tr_use_native_l1(int cpl, bool compat);
bool   tr_aot_get_stats(AotStats *out);
bool   tr_t3_is_deopt_blacklisted(uint64_t rip);
void   t2_anchor_demote_deopt_rip(uint64_t head_rip);

typedef struct {
    u32 word_off;
    u8  stub_id;
    u8  is_bl;
    u16 pad;
} T2StubReloc;

// Tier-2 hot-loop optimizer hooks (implemented in tier2.c / translate.c).
void t2_init(const TrConfig *cfg, EngineCtx *ctx, u32 *cc_base_p);
void t2_register_loop(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                      u32 patch_word, u64 entry_rip, u64 head_rip, u64 frame0,
                      u16 min_off, u16 span_bytes, u32 key, u8 cpl, bool compat, u64 epoch);
void t2_register_loop_mp(u32 t1_idx, u32 part, u32 p0_slot, u32 entry_word, u32 arm_words,
                         u32 patch_word, u64 entry_rip, u64 head_rip, const T2RegionPages *rp,
                         u32 key, u8 cpl, bool compat, u64 epoch);
void t2_on_kill(u32 t1_idx);
bool t2_kill_hist_cooled(u32 key, u64 head_rip);
void t2_on_flush(bool everything, int evicted_p0_slot, bool reset_t2_p0, u64 new_epoch0, u64 new_epoch1);
bool t2_enabled(void);
bool t2_eager_mode(void);
int t2_max_body_insns(void);
bool t2_acyclic_enabled(void);
bool t2_inline_enabled(void);
bool t2_cold_exit_enabled(void);
bool t2_x87_res_enabled(void);
bool t2_multipage_enabled(void);
bool t2_ic_enabled(void);
bool t2_aot_direct_enabled(void);
void t2_note_aot_direct(bool is_multipage);
void t2_mark_promoted(u32 t1_idx);
u16 t2_ablation_flags(void);
void t2_eager_promote_now(u32 t1_idx);
void t2_trigger_priority_promote(u32 t1_idx);
void t2_quiesce_for_exit(void);
void tr_t2_set_snapshot(u64 base_va, const u8 *bytes, u32 len);
void tr_t2_set_snapshot_slices(int cnt, const u64 *base_vas, const u8 *const *ptrs, const u32 *lens);
void tr_t2_clear_snapshot(void);
u64  tr_t2_ic_lookup_target(u32 key, u64 site_rip, u32 hint_pic_slot);
u64  tr_t2_ic_lookup_target_ex(u32 key, u64 site_rip, u32 hint_pic_slot, bool *out_poly);
bool tr_t2_lookup_code_frame(u16 view, u8 cpl, bool compat, u64 va, u64 *out_frame_gpa);
bool tr_t2_loop_alive_for_anchor(u32 t1_idx, u32 part, u32 p0_slot, u64 epoch, u32 patch_word);
bool tr_t2_publish(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch, u64 head_rip,
                   u32 key, u8 cpl, bool compat, u32 patch_word, u64 frame0,
                   u16 snap_off, u16 snap_len, const u8 *snap_bytes,
                   const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                   const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt);
bool tr_t2_publish_mp(u32 t1_idx, u32 part, u32 p0_slot, u64 start_epoch, u64 head_rip, u64 pcm_base_rip,
                      u32 key, u8 cpl, bool compat, u32 patch_word,
                      const T2PageSlice *snaps, int snap_cnt, const u8 *const *snap_bytes,
                      const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                      const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt,
                      const T2StubReloc *stub_relocs, u32 stub_reloc_cnt);
u8 tr_insn_reads(const Insn *in);
void tr_update_zext(const Insn *in);
bool tr_ad_page_safe_op(u8 op);
bool tr_is_monitor_or_stop_op(u8 op);
bool tr_try_emit_pair64(const Insn *in, const Insn *nx, int live_next);

// ---- AArch64 encoders, integer ----
static inline void add_imm(int sf, int sub, int s, int rd, int rn, u32 imm) {
    E((u32)sf << 31 | sub << 30 | s << 29 | 0x11u << 24 | imm << 10 | rn << 5 | rd);
}
static inline void add_imm_lsl12(int sf, int sub, int s, int rd, int rn, u32 imm12) {
    E((u32)sf << 31 | sub << 30 | s << 29 | 0x11400000u | (imm12 & 0xfffu) << 10 | rn << 5 | rd);
}
// shift: 0 lsl, 1 lsr, 2 asr
static inline void add_reg_sh(int sf, int sub, int s, int rd, int rn, int rm, int shift, int amt) {
    E((u32)sf << 31 | sub << 30 | s << 29 | 0x0Bu << 24 | shift << 22 | rm << 16 | amt << 10 | rn << 5 | rd);
}
static inline void add_reg(int sf, int sub, int s, int rd, int rn, int rm, int lsl) {
    add_reg_sh(sf, sub, s, rd, rn, rm, 0, lsl);
}
static inline void adc(int sf, int sub, int s, int rd, int rn, int rm) {
    E((u32)sf << 31 | sub << 30 | s << 29 | 0x1A000000u | rm << 16 | rn << 5 | rd);
}
// opc: 0 and, 1 orr, 2 eor, 3 ands. n inverts rm. shift 0 lsl, 1 lsr, 2 asr, 3 ror
static inline void logic_sh(int sf, int opc, int n, int rd, int rn, int rm, int shift, int amt) {
    E((u32)sf << 31 | opc << 29 | 0x0Au << 24 | shift << 22 | n << 21 | rm << 16 | amt << 10 | rn << 5 | rd);
}
static inline void logic_reg(int sf, int opc, int n, int rd, int rn, int rm) { logic_sh(sf, opc, n, rd, rn, rm, 0, 0); }
static inline void mov_reg(int sf, int rd, int rm) { logic_reg(sf, 1, 0, rd, XZR, rm); }
// add x, sp-capable form is never needed: x31 is never used as sp here.
static inline void bitfield(int sf, int opc, int rd, int rn, int immr, int imms) { // opc 0 sbfm, 1 bfm, 2 ubfm
    E((u32)sf << 31 | opc << 29 | 0x26u << 23 | sf << 22 | immr << 16 | imms << 10 | rn << 5 | rd);
}
static inline void lsl_imm(int sf, int rd, int rn, int n) {
    int sz = sf ? 64 : 32;
    bitfield(sf, 2, rd, rn, (sz - n) % sz, sz - 1 - n);
}
static inline void lsr_imm(int sf, int rd, int rn, int n) { bitfield(sf, 2, rd, rn, n, sf ? 63 : 31); }
static inline void asr_imm(int sf, int rd, int rn, int n) { bitfield(sf, 0, rd, rn, n, sf ? 63 : 31); }
static inline void ubfx(int sf, int rd, int rn, int lsb, int width) { bitfield(sf, 2, rd, rn, lsb, lsb + width - 1); }
static inline void ubfiz(int sf, int rd, int rn, int lsb, int width) {
    int sz = sf ? 64 : 32;
    bitfield(sf, 2, rd, rn, (sz - lsb) % sz, width - 1);
}
static inline void sbfx(int sf, int rd, int rn, int lsb, int width) { bitfield(sf, 0, rd, rn, lsb, lsb + width - 1); }
// rd[lsb+width-1:lsb] = rn[width-1:0], rest of rd kept
static inline void bfi(int sf, int rd, int rn, int lsb, int width) {
    int sz = sf ? 64 : 32;
    bitfield(sf, 1, rd, rn, (sz - lsb) % sz, width - 1);
}
static inline void extr(int sf, int rd, int rn, int rm, int lsb) {
    E((u32)sf << 31 | 0x13800000u | (u32)sf << 22 | rm << 16 | lsb << 10 | rn << 5 | rd);
}
static inline void var_shift(int sf, int op2, int rd, int rn, int rm) { // op2 0 lsl, 1 lsr, 2 asr, 3 ror
    E(0x1AC02000u | (u32)sf << 31 | rm << 16 | op2 << 10 | rn << 5 | rd);
}
static inline void csel(int sf, int rd, int rn, int rm, int cond) {
    E(0x1A800000u | (u32)sf << 31 | rm << 16 | cond << 12 | rn << 5 | rd);
}
static inline void csinc(int sf, int rd, int rn, int rm, int cond) {
    E(0x1A800400u | (u32)sf << 31 | rm << 16 | cond << 12 | rn << 5 | rd);
}
static inline void csinv(int sf, int rd, int rn, int rm, int cond) {
    E(0x5A800000u | (u32)sf << 31 | rm << 16 | cond << 12 | rn << 5 | rd);
}
static inline void cset(int rd, int cond) { csinc(1, rd, XZR, XZR, cond ^ 1); }
static inline void cfinv(void) { E(0xD500401Fu); }
static inline void rmif(int rn, int shift, int mask) { E(0xBA000400u | shift << 15 | rn << 5 | mask); }
static inline void setf8(int rn) { E(0x3A00080Du | rn << 5); }
static inline void setf16(int rn) { E(0x3A00480Du | rn << 5); }
static inline void axflag(void) { E(0xD500405Fu); }
static inline void mrs_nzcv(int rt) { E(0xD53B4200u | rt); }
static inline void msr_nzcv(int rt) { E(0xD51B4200u | rt); }
static inline void svc(u32 imm) { E(0xD4000001u | imm << 5); }
static inline void cbz(int nz, int sf, int rt, int words) {
    E((u32)sf << 31 | 0x34000000u | nz << 24 | ((u32)words & 0x7ffff) << 5 | rt);
}
static inline void tbz(int nz, int rt, int bit, int words) {
    E((u32)(bit >> 5) << 31 | 0x36000000u | nz << 24 | (bit & 31) << 19 | ((u32)words & 0x3fff) << 5 | rt);
}
static inline void b_cond(int cond, int words) { E(0x54000000u | ((u32)words & 0x7ffff) << 5 | cond); }
static inline void b_rel(int words) { E(0x14000000u | ((u32)words & 0x3ffffff)); }
static inline void bl_rel(int words) { E(0x94000000u | ((u32)words & 0x3ffffff)); }
static inline void br(int rn) { E(0xD61F0000u | rn << 5); }
static inline void blr(int rn) { E(0xD63F0000u | rn << 5); }
static inline void ret_reg(int rn) { E(0xD65F0000u | rn << 5); }
static inline void adr_words(int rd, int words) { // pc-relative, words forward or back
    i32 off = words * 4;
    E(0x10000000u | ((u32)off & 3) << 29 | (((u32)off >> 2) & 0x7ffff) << 5 | rd);
}
static inline void madd(int sf, int rd, int rn, int rm, int ra) {
    E(0x1B000000u | (u32)sf << 31 | rm << 16 | ra << 10 | rn << 5 | rd);
}
static inline void msub(int sf, int rd, int rn, int rm, int ra) {
    E(0x1B008000u | (u32)sf << 31 | rm << 16 | ra << 10 | rn << 5 | rd);
}
static inline void mul(int sf, int rd, int rn, int rm) { madd(sf, rd, rn, rm, XZR); }
static inline void smulh(int rd, int rn, int rm) { E(0x9B407C00u | rm << 16 | rn << 5 | rd); }
static inline void umulh(int rd, int rn, int rm) { E(0x9BC07C00u | rm << 16 | rn << 5 | rd); }
static inline void udiv(int sf, int rd, int rn, int rm) { E(0x1AC00800u | (u32)sf << 31 | rm << 16 | rn << 5 | rd); }
static inline void sdiv(int sf, int rd, int rn, int rm) { E(0x1AC00C00u | (u32)sf << 31 | rm << 16 | rn << 5 | rd); }
static inline void rbit(int sf, int rd, int rn) { E(0x5AC00000u | (u32)sf << 31 | rn << 5 | rd); }
static inline void clz(int sf, int rd, int rn) { E(0x5AC01000u | (u32)sf << 31 | rn << 5 | rd); }
static inline void ctz(int sf, int rd, int rn) { E(0x5AC01800u | (u32)sf << 31 | (u32)rn << 5 | (u32)rd); }
static inline void cnt(int sf, int rd, int rn) { E(0x5AC01C00u | (u32)sf << 31 | (u32)rn << 5 | (u32)rd); }
static inline void rev16w(int rd, int rn) { E(0x5AC00400u | rn << 5 | rd); }
static inline void rev32(int sf, int rd, int rn) { E(sf ? 0xDAC00800u | rn << 5 | rd : 0x5AC00800u | rn << 5 | rd); }
static inline void rev64(int rd, int rn) { E(0xDAC00C00u | rn << 5 | rd); }
static inline void dmb(int opt) { E(0xD50330BFu | opt << 8); }
void movimm(int rd, u64 v);
bool logimm(u64 v, int sf, u32 *out);

// Addressing.
typedef struct {
    int base, index, shift;
    i64 imm;
    bool reg_form;
} Addr;
Addr addr_prepare(const Insn *in, int access);
// Leaves the effective address in AD (or returns a reg holding it).
int addr_reg(const Insn *in);
// opc: 0 store, 1 load, 2 signed load to 64, 3 signed load to 32. sz 1,2,4,8.
void ldst(int opc, int sz, int rt, Addr a);
static inline int log2sz(int sz) { return sz == 16 ? 4 : sz == 8 ? 3 : sz == 4 ? 2 : sz == 2 ? 1 : 0; }

// Exact load/store of guest GPRs (handles ah..bh).
int gpr_read(int reg, int sz, bool high, int scratch);
void gpr_write(int reg, int sz, bool high, int src);

// Pushes the condition on `reg`: nonzero iff cc holds, via branches-free flags. PF conditions use lazy state.
void emit_parity(int rd); // rd = 1 if PF set, from R_PF. Clobbers S4 and S5 unless rd is one of them.
void emit_stop(u64 rip, const char *why);

void emit_int(const Insn *in, int live); // every non-control x86 op
void emit_mov_seg_el0(const Insn *in); // EL0 CPL=0 fast path for OP_MOV_SEG
void emit_sse(const Insn *in, int live); // OP_SSE, ldmxcsr, stmxcsr
void tr_alignment_forget(void); // emit_sse.c: drop block-local 16-byte alignment tracking
void sse_mmx_cache_reset(void); // emit_sse.c: reset resident MMX cache across targets/x87/SSE/exits
bool tr_alignment_keeps(const Insn *in);
bool ext_insn_keeps_gprs(const Insn *in);
// S0 holds the guest MXCSR. Masked values (the Geekbench case) write FPCR/FPSR
// here; a reserved bit or an unmasked exception still takes the monitor SVC.
void emit_ldmxcsr_s0(void);
// Leaves STMXCSR's result in S0. Same split as emit_ldmxcsr_s0.
void emit_stmxcsr_s0(void);
// Control-only STMXCSR (skips MRS FPSR when sticky bits [5:0] are provably dead & overwritten in-block).
void emit_stmxcsr_ctrl_only_s0(void);
void emit_x87(const Insn *in); // OP_X87
bool tr_fx_inline_available(void);
u32 *emit_fx_inline(bool save, bool wide); // emit_x87.c: EL0 fxsave/fxrstor, returns branch over monitor svc
typedef void (*X87PcMapFn)(void *ctx, u64 rip);
extern _Thread_local bool tr_x87_resident;
typedef struct {
    PcMap *dst;
    u32 *n;
    u32 cap;
    u32 *start;
    u64 base_rip;
    bool *overflow;
} TrX87PcMapCtx;
void tr_x87_pcm_cb(void *vctx, u64 insn_rip);
void x87_set_resident_mode(bool resident);
void ext_set_avx_mode(bool avx_cap, bool avx_active);
typedef struct {
    int end;
    u8 guard_cnt;
    u8 guard_is_tbz[3];
    u32 *guard_sites[3];
} X87FoldColdBail;
int emit_x87_try_fold(const Insn *list, int idx, int count, const bool *is_target,
                      const u8 *live_after, u16 *zext8, u16 *zext16,
                      X87PcMapFn pcm_cb, void *pcm_ctx);
int emit_x87_try_fold_ex(const Insn *list, int idx, int count, const bool *is_target,
                         const u8 *live_after, u16 *zext8, u16 *zext16,
                         X87PcMapFn pcm_cb, void *pcm_ctx,
                         int max_lookahead, X87FoldColdBail *cold_bail);
bool tr_x87_fold_enabled(void);
bool tr_x87_insn_info(const Insn *in, int *delta_depth, int *req_depth,
                      bool *stores_mem, int *mem_bytes, bool *writes_eax);
bool tr_t2_op_hard_forbidden(const Insn *in);
bool tr_t2_x87_region_balanced(const Insn *insns, const int *tgt, const int *fall,
                               const u8 *cold_mask, int n);
// Tier-2 x87 cross-backedge loop residency (64-bit, WOW64 32-bit, and Legacy32).
typedef struct {
    bool active;
    bool legacy_res;          // d->x87_resident (MON_FP_RES_X87)
    u8 used_mask;             // relative slots 0..7 touched in loop body
    u8 live_in_mask;          // relative slots 0..7 required occupied at loop entry
    u8 req_empty_mask;        // relative slots 0..7 required empty at loop entry
    u8 wr_mask;               // relative slots 0..7 written/pushed/exchanged in loop body
    u8 dreg[8];               // canonical ARM64 d-reg for rel slot r (0..31, or 0xFF)
    u8 vmap[8];               // current ARM64 d-reg for rel slot r (bijection; canonical when vmap[r]==dreg[r])
    u8 cur_rel_top;           // current compile-time rel_top (0..7)
    u8 cur_occ;               // current compile-time occ_mask over used_mask
    u8 borrow_cnt;            // 0..2 borrowed unused guest XMM regs used for 8-slot loops
    u8 borrow_vreg[T2_MAX_BORROW_XMM];
    u8 borrow_slot[T2_MAX_BORROW_XMM];
} T2X87Plan;
bool t2_x87_analyze_loop(const Insn *body, const u8 *b_kind, const int *b_tgt, const int *b_fall,
                         int bcnt, bool legacy_res, bool has_popcnt,
                         T2X87Plan *out, u8 *out_rel_top, u8 *out_occ);
u32 *t2_x87_emit_preheader_guards(const T2X87Plan *plan);
void t2_x87_emit_preheader_finalize(const T2X87Plan *plan);
bool t2_x87_vmap_dirty(const T2X87Plan *plan);
void t2_x87_sync_vmap(T2X87Plan *plan);
bool t2_x87_emit_insn(const Insn *in, T2X87Plan *plan, bool preserve_nzcv,
                      u32 **out_slow_site, bool *out_slow_is_tbz);
bool t2_x87_try_emit_fcomi_jcc(const Insn *in, const Insn *nx, int live_after_jcc,
                               T2X87Plan *plan, int *out_arm_cc);
void t2_x87_emit_exit_flush(const T2X87Plan *plan, u8 exit_rel_top, u8 exit_occ);
void t2_x87_emit_fpsr_restore(void);
// 1: translated into *in. 0: not this translator's instruction. -1: the fetched
// bytes run off a page, so the caller must raise a fetch fault and try again.
int x86_decode_ext(u64 rip, Insn *in, const u8 *b, int avail);
void emit_ext(const Insn *in, int live);
bool ext_try_emit_madd_dot(const Insn *list, int idx, int count, const bool *is_target, int *out_consumed);
bool ext_try_emit_sxt_madd_dot(const Insn *list, int idx, int count, const bool *is_target,
                               int *out_consumed, int *out_dead_until);
void ext_emit_madd_dot_lane128(int dst, int u, int s, int ones, bool accum, bool ones_known);
bool sse_try_emit_madd_dot(const Insn *list, int idx, int count, const bool *is_target, int *out_consumed);
bool ext_is_pmovmskb_insn(const Insn *in, int *out_rd, int *out_src, bool *out_is256);
bool ext_prev_is_byte_mask_for(const Insn *prev, int src_vec, bool is256);
void ext_emit_pmovmskb_shrn_zero_test(int src_vec, bool is256, bool known_mask, int *out_hi_vreg);
void ext_emit_pmovmskb_exact(int rd, int src_vec, bool is256, int hi_vreg);
bool ext_try_emit_pmovmskb_tzcnt(const Insn *prev, const Insn *in0, const Insn *in1, bool in0_is_target, int live1);

// Inline EL0 PCMPISTRI/VPCMPISTRI lowering (shared by emit_sse.c and emit_ext.c).
void emit_pcmpistri_el0(int d, int s, u8 imm, int live);

// Stub entry points, relative to the stubs region. Filled in by the Swift loader from the monitor image's symbols.
extern u64 tr_stub_lookup, tr_stub_ret_miss, tr_stub_pushf, tr_stub_sahf;
extern _Thread_local int cur_part;

// Parallel lock-free translation capture (active during unlocked tr_translate_prepare).
extern _Thread_local bool tr_par_active;
extern _Thread_local u32 *tr_par_block_start;
void tr_par_record_stub(u32 word_off, AotStubId id, bool is_bl);
void tr_par_record_cc_branch(u32 word_off, AotCcBranchKind kind, u32 lit_off);
void tr_par_record_pic(u32 add_off, u32 meta_slot_off, u32 cold_add_off, u8 ways, u64 site_rip);

// Persistent AOT cache relocation capture (inert when tr_aot_active == false).
extern bool tr_aot_active;
extern _Thread_local AotCapture tr_aot_cap;
extern _Thread_local u32 *tr_aot_block_start;
u32 t2_ablation_bits(void);
void tr_aot_record_t2(u64 frame0, u64 head_rip, u8 cpl, bool compat,
                      const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                      const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt,
                      const AotCapture *cap);
void tr_aot_record_t2_mp(const T2RegionPages *rp, u64 head_rip, u64 pcm_base_rip, u8 cpl, bool compat,
                         const u32 *code, u32 code_words, const PcMap *pcm, u32 pcm_count,
                         const T2TrapMeta *trap_meta, const u32 *bail_sites, u32 bail_cnt,
                         const AotCapture *cap);

static inline void tr_emit_movimm_gva(int rd, u64 gva, bool force32) {
    if (__builtin_expect(tr_aot_active && tr_aot_cap.active, 0)) {
        aot_emit_movimm_gva(&tr_cc, tr_aot_block_start, &tr_aot_cap, rd, gva, force32);
        return;
    }
    movimm(rd, force32 ? (gva & 0xffffffffULL) : gva);
}

static inline void tr_aot_note_gva64_lit(u32 *lit_site) {
    if (__builtin_expect(tr_aot_active && tr_aot_cap.active, 0))
        aot_capture_add(&tr_aot_cap, (u32)(lit_site - tr_aot_block_start), AOT_RELOC_GVA64_LIT, 0, 0);
}

static inline void tr_aot_note_stub(u32 *branch_site, AotStubId id, bool is_bl) {
    if (__builtin_expect(tr_par_active, 0))
        tr_par_record_stub((u32)(branch_site - tr_par_block_start), id, is_bl);
    if (__builtin_expect(tr_aot_active && tr_aot_cap.active, 0))
        aot_capture_add(&tr_aot_cap, (u32)(branch_site - tr_aot_block_start),
                        AOT_RELOC_STUB_BRANCH, (u8)((u8)id | (is_bl ? 0x80u : 0u)), 0);
}

static inline void tr_aot_note_cc_branch(u32 *site, AotCcBranchKind kind, u32 *lit_site) {
    if (__builtin_expect(tr_par_active, 0))
        tr_par_record_cc_branch((u32)(site - tr_par_block_start), kind, (u32)(lit_site - tr_par_block_start));
    if (__builtin_expect(tr_aot_active && tr_aot_cap.active, 0)) {
        u32 lit_off = (u32)(lit_site - tr_aot_block_start);
        if (lit_off > 0xFFFFU) {
            aot_capture_mark_ineligible(&tr_aot_cap);
            return;
        }
        aot_capture_add(&tr_aot_cap, (u32)(site - tr_aot_block_start),
                        AOT_RELOC_CC_BRANCH, (u8)kind, (u16)lit_off);
    }
}

static inline void tr_aot_note_pic(u32 *add_site, u32 *meta_slot_site, u32 *cold_add_site, u8 ways, u64 site_rip) {
    u32 cold_off = cold_add_site ? (u32)(cold_add_site - (tr_par_active ? tr_par_block_start : tr_aot_block_start)) : 0U;
    if (__builtin_expect(tr_par_active, 0))
        tr_par_record_pic((u32)(add_site - tr_par_block_start), (u32)(meta_slot_site - tr_par_block_start), cold_off, ways, site_rip);
    if (__builtin_expect(tr_aot_active && tr_aot_cap.active, 0)) {
        u32 meta_off = (u32)(meta_slot_site - tr_aot_block_start);
        u32 aot_cold_off = cold_add_site ? (u32)(cold_add_site - tr_aot_block_start) : 0U;
        if (meta_off > 0xFFFFU || aot_cold_off > 0xFFFFU) {
            aot_capture_mark_ineligible(&tr_aot_cap);
            return;
        }
        aot_capture_add_ext(&tr_aot_cap, (u32)(add_site - tr_aot_block_start),
                            AOT_RELOC_PIC_SLOT, ways, (u16)meta_off, (u16)aot_cold_off);
    }
}
#ifdef OFF_STUBS_HI
#define STUB(address) ((address) + ((tr_cc_va(tr_cc) >= PRIV_VA + (cur_part ? OFF_CC2 : OFF_CC) + (124ULL << 20)) \
    ? (cur_part ? (OFF_STUBS2_HI - OFF_STUBS) : (OFF_STUBS_HI - OFF_STUBS)) \
    : (cur_part ? (OFF_STUBS2 - OFF_STUBS) : 0)))
#else
#define STUB(address) ((address) + (cur_part ? (OFF_STUBS2 - OFF_STUBS) : 0)) // the copy in reach of the part being written
#endif
