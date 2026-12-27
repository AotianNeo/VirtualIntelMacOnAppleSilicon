// x87 Complete Extreme Fast Mode + 32-bit Full 8-Slot Resident Pipeline & Static Top Folding:
// - 64-bit / non-resident (!tr_x87_resident): runs directly in EL0 on EngineCtx::fp_d[0..7]
//   tracked by ctx->fp_d_valid, lazily populating from (mm, fp_exp) and flushing back on traps.
// - 32-bit legacy32 compat (tr_x87_resident):
//   * d8..d15 permanently mirror fp_d[0..7] across blocks (0 ctx->fp_d memory loads/stores).
//   * w8 permanently mirrors *(u32*)&ctx->fp_top ({fsw, fp_tags, fp_top}).
//   * w9 permanently mirrors {fcw[31:16], flags[15:8] (bit 8 = !CR0.(TS|EM), bit 9 = FCW_RN_MASKED), fp_d_valid[7:0]}.
//   * Static Top Folding (emit_x87_try_fold) collapses multi-op x87+int spans into 1:1 native
//     d8..d15 ALU pipelines (with compile-time FXCH permutation folding and fault-precise w8/w9 commits).
#include <pthread.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "tr_internal.h"

_Thread_local bool tr_x87_resident = false;
static u32 tr_x87_fold_mask = 7;
static pthread_once_t x87_fold_mask_once = PTHREAD_ONCE_INIT;

static void init_x87_fold_mask(void) {
    const char *m = getenv("LC_HVDBT_X87_FOLD_MASK");
    if (m && *m) {
        u32 v = 0;
        for (const char *p = m; *p >= '0' && *p <= '9'; p++)
            v = v * 10 + (u32)(*p - '0');
        tr_x87_fold_mask = v;
    }
}

// 0 = accurate (or unset, strict exact/80-bit default for differential tests)
// 1 = balanced (non-resident EL0 fast paths + PC=53 inexact inline scalar arith)
// 2 = fast     (non-resident EL0 fast paths + PC=53 inexact inline scalar arith)
int x87_emitter_mode(void) {
    static int mode = -1;
    int m = __atomic_load_n(&mode, __ATOMIC_RELAXED);
    if (__builtin_expect(m < 0, 0)) {
        const char *e = getenv("VAG_X87_MODE");
        if (e && strcmp(e, "fast") == 0)
            m = 2;
        else if (e && strcmp(e, "balanced") == 0)
            m = 1;
        else
            m = 0;
        __atomic_store_n(&mode, m, __ATOMIC_RELAXED);
    }
    return m;
}

bool x87_nonres_fast(void) {
    return x87_emitter_mode() >= 1;
}

static inline bool x87_allow_inexact_pc53(void) {
    return x87_emitter_mode() >= 1;
}

void x87_set_resident_mode(bool resident) {
    tr_x87_resident = resident;
}

enum { NONE, LOAD16, LOAD32, LOAD64, LOAD80, AREA_READ, AREA_WRITE, STORE16, STORE32, STORE64, STORE80 };

static int mem_kind(int esc, int reg) {
    static const u8 table[8][8] = {
        {LOAD32, LOAD32, LOAD32, LOAD32, LOAD32, LOAD32, LOAD32, LOAD32}, // D8
        {LOAD32, NONE, STORE32, STORE32, AREA_READ, LOAD16, AREA_WRITE, STORE16}, // D9
        {LOAD32, LOAD32, LOAD32, LOAD32, LOAD32, LOAD32, LOAD32, LOAD32}, // DA
        {LOAD32, STORE32, STORE32, STORE32, NONE, LOAD80, NONE, STORE80}, // DB
        {LOAD64, LOAD64, LOAD64, LOAD64, LOAD64, LOAD64, LOAD64, LOAD64}, // DC
        {LOAD64, STORE64, STORE64, STORE64, AREA_READ, NONE, AREA_WRITE, STORE16}, // DD
        {LOAD16, LOAD16, LOAD16, LOAD16, LOAD16, LOAD16, LOAD16, LOAD16}, // DE
        {LOAD16, STORE16, STORE16, STORE16, LOAD80, LOAD64, STORE80, STORE64}, // DF
    };
    return table[esc][reg];
}

static inline int sw_reg(void) { return tr_x87_resident ? 8 : S3; }

static void call_x87_monitor(const Insn *in, u32 flags) {
    svc(SVC_X87);
    E(flags | (u32)(in->sub == 8 ? 0xFFFF : in->sub << 8 | in->opc) | (u32)in->seg << 16 | (in->pfx == 0x66 ? 1u << 18 : 0));
    tr_aot_note_gva64_lit(tr_cc);
    E((u32)in->rip);
    E((u32)(in->rip >> 32));
}

static void call_monitor(const Insn *in) {
    call_x87_monitor(in, 0);
}

// Match the monitor's saved exception environment on successful memory
// instructions. AD still contains the operand address. Record the relocation
// for cached blocks, and never update these fields ahead of a guest store.
static void nonres_mem_env(const Insn *in, int tmp) {
    if (tr_x87_resident)
        return;
    ldst(0, 8, AD, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fdp)});
    tr_emit_movimm_gva(tmp, in->rip, tr_compat);
    ldst(0, 8, tmp, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fip)});
    movimm(tmp, in->sub << 8 | in->opc);
    ldst(0, 2, tmp, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fop)});
    int seg = in->seg == 1 ? 4 : in->seg == 2 ? 5 : 3;
    ldst(1, 2, tmp, (Addr){.base = CTX, .imm = offsetof(EngineCtx, seg_sel) + 2});
    ldst(0, 2, tmp, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcs)});
    ldst(1, 2, tmp, (Addr){.base = CTX, .imm = offsetof(EngineCtx, seg_sel) + seg * 2});
    ldst(0, 2, tmp, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fds)});
}

typedef struct {
    u32 *p[64];
    u8 is_tbz[64];
    u8 is_bcond[64];
    int n;
} SlowList;

static inline void add_cbz(SlowList *sl, int nz, int sf, int rt) {
    sl->p[sl->n] = tr_cc;
    sl->is_tbz[sl->n] = 0;
    sl->is_bcond[sl->n] = 0;
    sl->n++;
    cbz(nz, sf, rt, 0);
}

static inline void add_tbz(SlowList *sl, int nz, int rt, int bit) {
    sl->p[sl->n] = tr_cc;
    sl->is_tbz[sl->n] = 1;
    sl->is_bcond[sl->n] = 0;
    sl->n++;
    tbz(nz, rt, bit, 0);
}

static inline void patch_slow(const SlowList *sl) {
    for (int i = 0; i < sl->n; i++) {
        u32 off = (u32)(tr_cc - sl->p[i]);
        if (sl->is_tbz[i])
            *sl->p[i] |= (off & 0x3fffu) << 5;
        else
            *sl->p[i] |= (off & 0x7ffffu) << 5;
    }
}

static inline void patch_b(u32 *p) { *p |= (u32)(tr_cc - p) & 0x3ffffffu; }
static inline void patch_cbz_here(u32 *p) { *p |= ((u32)(tr_cc - p) & 0x7ffffu) << 5; }

static inline void emit_logic_imm32(u32 opc, int rd, int rn, u32 imm) {
    u32 enc;
    if (logimm(imm, 0, &enc)) {
        E(0x12000000u | (opc << 29) | enc | ((u32)rn << 5) | (u32)rd);
        return;
    }
    movimm(S1, imm);
    logic_reg(0, (int)opc, 0, rd, rn, S1);
}

static inline void emit_bic_imm32(int rd, int rn, u32 imm) {
    u32 enc;
    if (logimm(~(u64)imm & 0xffffffffULL, 0, &enc)) {
        E(0x12000000u | enc | ((u32)rn << 5) | (u32)rd);
        return;
    }
    movimm(S1, imm);
    logic_reg(0, 0, 1, rd, rn, S1);
}

// All encodings verified against clang -arch arm64 + objdump.
static inline void fmov_d(int dd, int dn) {
    if (dd != dn)
        E(0x1E604000u | (u32)dn << 5 | (u32)dd);
}
static inline void fmov_d_x(int dd, int xn) { E(0x9E670000u | (u32)xn << 5 | (u32)dd); }
static inline void fmov_x_d(int xd, int dn) { E(0x9E660000u | (u32)dn << 5 | (u32)xd); }
static inline void fmov_s_w(int sd, int wn) { E(0x1E270000u | (u32)wn << 5 | (u32)sd); }
static inline void fmov_w_s(int wd, int sn) { E(0x1E260000u | (u32)sn << 5 | (u32)wd); }
static inline void fcvt_d_s(int dd, int sn) { E(0x1E22C000u | (u32)sn << 5 | (u32)dd); }
static inline void fcvt_s_d(int sd, int dn) { E(0x1E624000u | (u32)dn << 5 | (u32)sd); }
static inline void fadd_d(int dd, int dn, int dm) { E(0x1E602800u | (u32)dm << 16 | (u32)dn << 5 | (u32)dd); }
static inline void fsub_d(int dd, int dn, int dm) { E(0x1E603800u | (u32)dm << 16 | (u32)dn << 5 | (u32)dd); }
static inline void fmul_d(int dd, int dn, int dm) { E(0x1E600800u | (u32)dm << 16 | (u32)dn << 5 | (u32)dd); }
static inline void fdiv_d(int dd, int dn, int dm) { E(0x1E601800u | (u32)dm << 16 | (u32)dn << 5 | (u32)dd); }
static inline void fsqrt_d(int dd, int dn) { E(0x1E61C000u | (u32)dn << 5 | (u32)dd); }
static inline void fneg_d(int dd, int dn) { E(0x1E614000u | (u32)dn << 5 | (u32)dd); }
static inline void fabs_d(int dd, int dn) { E(0x1E60C000u | (u32)dn << 5 | (u32)dd); }
static inline void fmadd_d(int dd, int dn, int dm, int da) { E(0x1F400000u | (u32)dm << 16 | (u32)da << 10 | (u32)dn << 5 | (u32)dd); }
static inline void fmsub_d(int dd, int dn, int dm, int da) { E(0x1F408000u | (u32)dm << 16 | (u32)da << 10 | (u32)dn << 5 | (u32)dd); }
static inline void fcmp_d(int dn, int dm) { E(0x1E602000u | (u32)dm << 16 | (u32)dn << 5); }
static inline void scvtf_d_w(int dd, int wn) { E(0x1E620000u | (u32)wn << 5 | (u32)dd); }
static inline void frintn_d(int dd, int dn) { E(0x1E644000u | (u32)dn << 5 | (u32)dd); }
static inline void frintm_d(int dd, int dn) { E(0x1E654000u | (u32)dn << 5 | (u32)dd); }
static inline void frintp_d(int dd, int dn) { E(0x1E64C000u | (u32)dn << 5 | (u32)dd); }
static inline void frintz_d(int dd, int dn) { E(0x1E65C000u | (u32)dn << 5 | (u32)dd); }
static inline void fcvtns_w_d(int wd, int dn) { E(0x1E600000u | (u32)dn << 5 | (u32)wd); }
static inline void fcvtms_w_d(int wd, int dn) { E(0x1E700000u | (u32)dn << 5 | (u32)wd); }
static inline void fcvtps_w_d(int wd, int dn) { E(0x1E680000u | (u32)dn << 5 | (u32)wd); }
static inline void fcvtzs_w_d(int wd, int dn) { E(0x1E780000u | (u32)dn << 5 | (u32)wd); }
static inline void fcvtns_x_d(int xd, int dn) { E(0x9E600000u | (u32)dn << 5 | (u32)xd); }
static inline void fcvtms_x_d(int xd, int dn) { E(0x9E700000u | (u32)dn << 5 | (u32)xd); }
static inline void fcvtps_x_d(int xd, int dn) { E(0x9E680000u | (u32)dn << 5 | (u32)xd); }
static inline void fcvtzs_x_d(int xd, int dn) { E(0x9E780000u | (u32)dn << 5 | (u32)xd); }
// Save/restore ARM64 FPSR around inline x87 FP ops so x87 never pollutes guest SSE MXCSR sticky flags.
static inline void mrs_fpsr(int xd) { E(0xD53B4420u | (u32)xd); }
static inline void msr_fpsr(int xn) { E(0xD51B4420u | (u32)xn); }
// Conditional FPSR restore: skips the serializing MSR FPSR (~10ns on Apple Silicon) whenever the FP op
// did not change FPSR (exact ops or flags already set). Does NOT modify NZCV.
static inline void emit_fpsr_restore_if_changed(int saved, int tmp) {
    mrs_fpsr(tmp);
    logic_reg(1, 2, 0, tmp, tmp, saved); // eor x_tmp, x_cur, x_saved (0 NZCV touch)
    cbz(0, 1, tmp, 2);                   // skip msr fpsr if unchanged
    msr_fpsr(saved);
}
// Pure-integer trunc(f64) -> int64 in S4 for |x| < 2^62 (0 FP insns, 0 FPSR touch, 0 NZCV touch).
// Inputs: S4 = f64 bits, S1 = exp64 (< 1085). Clobbers S1, S2, S5. Output: S4 = (i64)trunc(x).
// For a non-resident FISTTP m64, stage PE in S3 until the guest write
// succeeds. Shift out the integer part, including the implicit leading bit.
static void emit_f64_trunc_int(bool stage_pe) {
    add_imm(0, 1, 0, S1, S1, 1023);        // W_S1 = e = exp64 - 1023
    u32 *lt_one = tr_cc;
    tbz(1, S1, 31, 0);                     // tbnz W_S1, #31, lt_one (|x| < 1.0 -> 0)
    asr_imm(1, S5, S4, 63);                // X_S5 = sign mask (0 or -1)
    lsl_imm(1, S4, S4, 11);                // X_S4 = mantissa << 11
    if (stage_pe) {
        add_imm(0, 0, 0, S2, S1, 1); // e + 1 in [1, 62]
        var_shift(1, 0, S2, S4, S2);
        cbz(0, 1, S2, 2);
        emit_logic_imm32(1, S3, S3, 1u << 21);
    }
    movimm(S2, 1ULL << 63);
    logic_reg(1, 1, 0, S4, S4, S2);        // X_S4 = sig64 (implicit leading 1 at bit 63)
    movimm(S2, 63);
    add_reg(0, 1, 0, S2, S2, S1, 0);       // W_S2 = 63 - e (in [2, 63])
    var_shift(1, 1, S4, S4, S2);           // X_S4 = mag = sig64 >> (63 - e)
    logic_reg(1, 2, 0, S4, S4, S5);        // X_S4 = mag ^ sign_mask
    add_reg(1, 1, 0, S4, S4, S5, 0);       // X_S4 = (mag ^ sign_mask) - sign_mask = +-mag
    u32 *done = tr_cc;
    b_rel(0);
    *lt_one |= ((u32)(tr_cc - lt_one) & 0x3fffu) << 5;
    if (stage_pe) {
        lsl_imm(1, S2, S4, 1); // nonzero magnitude below one
        cbz(0, 1, S2, 2);
        emit_logic_imm32(1, S3, S3, 1u << 21);
    }
    movimm(S4, 0);
    patch_b(done);
}

// Scalar FP load/store (kind: 2=32-bit s, 3=64-bit d), honoring SXTW (a.shift & 0x80). Clobbers S4 only if imm out of range.
static void x87_vldst(int kind, bool load, int vt, Addr a) {
    u32 size = (u32)kind;
    u32 opc = load ? 1u : 0u;
    int bytes = 1 << kind;
    if (a.reg_form) {
        u32 opt = (a.shift & 0x80) ? 6u : 3u;
        u32 sbit = (a.shift & 0x7f) ? 1u : 0u;
        E(size << 30 | 0x3C200800u | opc << 22 | (u32)a.index << 16 | opt << 13 | sbit << 12 | (u32)a.base << 5 | (u32)vt);
    } else if (a.imm >= 0 && !(a.imm & (bytes - 1)) && (a.imm >> kind) < 4096) {
        E(size << 30 | 0x3D000000u | opc << 22 | (u32)(a.imm >> kind) << 10 | (u32)a.base << 5 | (u32)vt);
    } else if (a.imm >= -256 && a.imm < 256) {
        E(size << 30 | 0x3C000000u | opc << 22 | ((u32)a.imm & 0x1ffu) << 12 | (u32)a.base << 5 | (u32)vt);
    } else {
        movimm(S4, (u64)a.imm);
        E(size << 30 | 0x3C200800u | opc << 22 | (u32)S4 << 16 | 3u << 13 | (u32)a.base << 5 | (u32)vt);
    }
}

// Inline 18-word register-indexed transfer between d8..d15 and an FP/GP register.
// kind: 0 = d(a)<-d(8+b), 1 = d(8+a)<-d(b), 2 = x(a)<-d(8+b), 3 = d(8+a)<-x(b).
// Clobbers S2 ONLY (idx reg and value reg must NOT be S2).
static void res_dyn_xfer(int kind, int a, int b) {
    int idx = (kind == 0 || kind == 2) ? b : a;
    adr_words(S2, 3);
    E(0x8B204C00u | (u32)idx << 16 | (u32)S2 << 5 | (u32)S2); // add xS2, xS2, w_idx, uxtw #3
    br(S2);
    for (int p = 0; p < 8; p++) {
        switch (kind) {
            case 0: fmov_d(a, 8 + p); break;
            case 1: fmov_d(8 + p, b); break;
            case 2: fmov_x_d(a, 8 + p); break;
            default: fmov_d_x(8 + p, b); break;
        }
        if (p < 7)
            b_rel((7 - p) * 2);
    }
}

static inline void emit_ad_from_in(const Insn *in) {
    int r = addr_reg(in);
    if (r != AD)
        mov_reg(1, AD, r);
}

static inline void emit_commit_sw(void) {
    if (!tr_x87_resident)
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
}

static inline void emit_slow_sync_sw(void) {
    if (tr_x87_resident)
        mov_reg(0, 8, S3);
}

_Static_assert((offsetof(EngineCtx, fp_top) & 7) == 0 &&
               offsetof(EngineCtx, fcw) == offsetof(EngineCtx, fp_top) + 4,
               "fp_top..fcw must be packed in one 8-byte aligned word");

// Guard: CR0.TS|EM == 0 and FSW.ES == 0.
// Non-resident: loads S3 = *(u32*)&ctx->fp_top. Resident: checks w9[8] and w8[23] in 2 insns.
static void emit_x87_guard(SlowList *sl) {
    if (tr_x87_resident) {
        add_tbz(sl, 0, 9, 8);  // !CR0.(TS|EM)
        add_tbz(sl, 1, 8, 23); // FSW.ES
        return;
    }
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    add_cbz(sl, 1, 1, S1);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    add_tbz(sl, 1, S3, 23); // FSW.ES
}

// Guard: CR0.(TS|EM)==0, FSW.ES==0, and all 6 x87 exceptions masked ((fcw & 0x3F) == 0x3F).
// Used for ops that handle all 4 FCW.RC modes inline or do lossless data transfers.
static void emit_x87_guard_masked(SlowList *sl) {
    if (tr_x87_resident) {
        add_tbz(sl, 0, 9, 8);
        add_tbz(sl, 1, 8, 23);
        ubfx(0, S1, 9, 16, 6);
        movimm(S5, 0x3F);
        logic_reg(0, 2, 0, S1, S1, S5);
        add_cbz(sl, 1, 0, S1);
        return;
    }
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    add_cbz(sl, 1, 1, S1);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    add_tbz(sl, 1, S3, 23);
    ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    movimm(S5, 0x3F);
    logic_reg(0, 0, 1, S1, S5, S1); // 0x3F & ~fcw == 0 iff all 6 x87 exceptions masked
    add_cbz(sl, 1, 0, S1);
}

// FPCR tracks SSE state. A non-default SSE rounding mode or FTZ/DAZ
// must not change x87 arithmetic, even after a Tier-2 bailout.
static void emit_x87_guard_mxcsr(SlowList *sl) {
    // Verify MXCSR has RNE rounding and no FTZ/DAZ ((mxcsr & 0xE040) == 0).
    ldst(1, 4, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, mxcsr)});
    movimm(S5, 0xE040);
    logic_reg(0, 0, 0, S1, S1, S5);
    add_cbz(sl, 1, 0, S1);
}

// An FP64 operation rounds to 53 significant bits at each instruction.
// Include both precision-control bits. PC=64 (e.g. FNINIT) must retain
// extended intermediate precision in the monitor until an explicit store.
// Keep FLDCW, Tier-2 and Monitor/vectors.s in sync with this condition.
// Guard: CR0.(TS|EM)==0, FSW.ES==0, and (fcw & 0x0F3F) == 0x023F (all 6 masked, RNE, PC=53).
// Used for arithmetic, compare, sqrt, transcendentals, and narrowing m32 stores.
static void emit_x87_guard_precision(SlowList *sl, bool exact_only) {
    emit_x87_guard_mxcsr(sl);
    if (tr_x87_resident) {
        add_tbz(sl, 0, 9, 8);  // !CR0.(TS|EM)
        add_tbz(sl, 0, 9, 9);  // (fcw & 0x0F3F) == 0x023F
        add_tbz(sl, 1, 8, 23); // FSW.ES
        return;
    }
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    add_cbz(sl, 1, 1, S1);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    add_tbz(sl, 1, S3, 23);
    ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    // PC=64 is also safe if the binary64 result is proven exact before
    // commit and both inputs were represented losslessly.
    movimm(S5, exact_only ? 0x0E3F : 0x0F3F);
    logic_reg(0, 0, 0, S1, S1, S5);
    movimm(S5, 0x023F);
    logic_reg(0, 2, 0, S1, S1, S5);
    add_cbz(sl, 1, 0, S1);
}

static void emit_x87_guard_fcw(SlowList *sl) {
    emit_x87_guard_precision(sl, false);
}

// Compute physical reg index p = (top + i) & 7 into `rd`, and verify tag bit is set (non-empty).
static void emit_st_phys_nonempty(int rd, int i, SlowList *sl) {
    int sr = sw_reg();
    if (i == 0) {
        ubfx(0, rd, sr, 0, 3);
    } else {
        add_imm(0, 0, 0, rd, sr, (u32)i);
        ubfx(0, rd, rd, 0, 3);
    }
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, rd);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 0, S5, sr, S1);
    add_cbz(sl, 0, 0, S5); // empty -> slow
}

// Cache only exact binary64 values. FLD, register moves and loop entry are
// not rounding points. The monitor retains the low 11 significand bits and
// applies the guest rounding mode when an operation actually narrows them.
// Callers range-check reg_e (biased exponent minus 15361) and handle zero.
static void emit_f80_to_f64_exact(int reg_m, int reg_e, int reg_es, SlowList *sl) {
    add_tbz(sl, 0, reg_m, 63);             // unnormal
    ubfx(1, S2, reg_m, 0, 11);
    add_cbz(sl, 1, 1, S2);                 // cannot cache without rounding
    lsr_imm(1, reg_m, reg_m, 11);
    lsl_imm(1, reg_e, reg_e, 52);
    add_reg(1, 0, 0, reg_m, reg_e, reg_m, 0); // explicit leading bit adds 1 to exponent
    ubfx(1, S2, reg_es, 15, 1);
    bfi(1, reg_m, S2, 63, 1);
}

// Load physical slot `phys` into `dreg`.
// Resident fast path: checks w9 bit `phys`, reads d(8+phys) via res_dyn_xfer with 0 memory reads.
// Cold path: inline f80 -> f64 conversion from (mm, fp_exp), populates d(8+phys)/fp_d[phys] & valid bit.
static void emit_load_cached_d(int phys, int dreg, SlowList *sl) {
    if (tr_x87_resident) {
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, phys);
        logic_reg(0, 0, 0, S2, 9, S5);
        u32 *miss = tr_cc;
        cbz(0, 0, S2, 0);

        res_dyn_xfer(0, dreg, phys);
        u32 *have_d = tr_cc;
        b_rel(0);

        patch_cbz_here(miss);
        add_reg(1, 0, 0, S1, CTX, phys, 3);
        ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S1, CTX, phys, 1);
        ldst(1, 2, S5, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
        ubfx(0, S1, S5, 0, 15);
        u32 *is_zero = tr_cc;
        cbz(0, 0, S1, 0);

        movimm(S2, 15361);
        add_reg(0, 1, 0, S1, S1, S2, 0);
        lsr_imm(0, S2, S1, 11);
        add_cbz(sl, 1, 0, S2);
        add_imm(0, 0, 0, S2, S1, 3);
        add_tbz(sl, 1, S2, 11);

        emit_f80_to_f64_exact(S4, S1, S5, sl);
        u32 *cache_it = tr_cc;
        b_rel(0);

        patch_cbz_here(is_zero);
        add_cbz(sl, 1, 1, S4); // subnormal -> slow
        ubfx(1, S4, S5, 15, 1);
        lsl_imm(1, S4, S4, 63);

        patch_b(cache_it);
        res_dyn_xfer(3, phys, S4);
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, phys);
        logic_reg(0, 1, 0, 9, 9, S5);
        fmov_d_x(dreg, S4);

        patch_b(have_d);
        return;
    }

    ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
    movimm(S5, 1);
    var_shift(0, 0, S5, S5, phys);
    logic_reg(0, 0, 0, S2, S4, S5);
    u32 *miss = tr_cc;
    cbz(0, 0, S2, 0);

    add_reg(1, 0, 0, S1, CTX, phys, 3);
    ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    u32 *have_d = tr_cc;
    b_rel(0);

    patch_cbz_here(miss);
    add_reg(1, 0, 0, S1, CTX, phys, 3);
    ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S1, CTX, phys, 1);
    ldst(1, 2, S5, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
    ubfx(0, S1, S5, 0, 15);
    u32 *is_zero = tr_cc;
    cbz(0, 0, S1, 0);

    movimm(S2, 15361);
    add_reg(0, 1, 0, S1, S1, S2, 0);
    lsr_imm(0, S2, S1, 11);
    add_cbz(sl, 1, 0, S2);
    add_imm(0, 0, 0, S2, S1, 3);
    add_tbz(sl, 1, S2, 11);

    emit_f80_to_f64_exact(S4, S1, S5, sl);
    u32 *cache_it = tr_cc;
    b_rel(0);

    patch_cbz_here(is_zero);
    add_cbz(sl, 1, 1, S4);
    ubfx(1, S4, S5, 15, 1);
    lsl_imm(1, S4, S4, 63);

    patch_b(cache_it);
    add_reg(1, 0, 0, S1, CTX, phys, 3);
    ldst(0, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    ldst(1, 8, S2, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
    movimm(S5, 1);
    var_shift(0, 0, S5, S5, phys);
    logic_reg(0, 1, 0, S2, S2, S5);
    ldst(0, 8, S2, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});

    patch_b(have_d);
    fmov_d_x(dreg, S4);
}

// Store `dreg` into fp_d[phys] (or d(8+phys)) and set bit `phys` in valid mask. Clobbers S1, S2, S4, S5.
static void emit_store_cached_d(int dreg, int phys) {
    if (tr_x87_resident) {
        res_dyn_xfer(1, phys, dreg);
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, phys);
        logic_reg(0, 1, 0, 9, 9, S5);
        return;
    }
    fmov_x_d(S4, dreg);
    add_reg(1, 0, 0, S1, CTX, phys, 3);
    ldst(0, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
    movimm(S5, 1);
    var_shift(0, 0, S5, S5, phys);
    logic_reg(0, 1, 0, S4, S4, S5);
    ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
}

// Clear bit `phys` in fp_d_valid (or w9). Clobbers S4, S5.
static void emit_clear_cached_bit(int phys) {
    if (tr_x87_resident) {
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, phys);
        logic_reg(0, 0, 1, 9, 9, S5);
        return;
    }
    ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
    movimm(S5, 1);
    var_shift(0, 0, S5, S5, phys);
    logic_reg(0, 0, 1, S4, S4, S5); // BIC
    ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
}

// Pop ST(0): clear tag bit + valid bit for `p0` and advance fp_top = (p0 + 1) & 7.
static void emit_pop_st0(int p0) {
    int sr = sw_reg();
    emit_clear_cached_bit(p0);
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, p0);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 1, sr, sr, S1);
    add_imm(0, 0, 0, S2, p0, 1);
    ubfx(0, S2, S2, 0, 3);
    bfi(0, sr, S2, 0, 3);
    emit_commit_sw();
}

// Push raw IEEE-754 double bits in `val_reg` (must NOT be S1/S2/S4/S5) into new ST(0).
static void emit_push_cached_x64(int val_reg, SlowList *sl) {
    int sr = sw_reg();
    if (tr_x87_resident) {
        add_imm(0, 1, 0, S4, sr, 1);
        ubfx(0, S4, S4, 0, 3);
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, S4); // bit (1 << new_top)
        lsl_imm(0, S5, S1, 8);
        logic_reg(0, 0, 0, S5, sr, S5);
        add_cbz(sl, 1, 0, S5); // overflow -> slow

        res_dyn_xfer(3, S4, val_reg); // d(8 + new_top) <- val_reg (clobbers S2)
        logic_reg(0, 1, 0, 9, 9, S1);
        movimm(S5, (1u << 25) | 7u);
        logic_reg(0, 0, 1, 8, 8, S5);
        logic_reg(0, 1, 0, 8, 8, S4);
        lsl_imm(0, S1, S1, 8);
        logic_reg(0, 1, 0, 8, 8, S1);
        return;
    }

    add_imm(0, 1, 0, S2, S3, 1);
    ubfx(0, S2, S2, 0, 3);
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, S2);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 0, S5, S3, S1);
    add_cbz(sl, 1, 0, S5); // overflow -> slow

    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(0, 8, val_reg, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_d)});
    ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
    lsr_imm(0, S5, S1, 8);
    logic_reg(0, 1, 0, S4, S4, S5);
    ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});

    movimm(S4, (1u << 25) | 7);
    logic_reg(0, 0, 1, S3, S3, S4);
    logic_reg(0, 1, 0, S3, S3, S2);
    logic_reg(0, 1, 0, S3, S3, S1);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
}

// Dispatch 4-way FCW.RC (bits 11:10) on dreg (V_S0 for dyn, or arbitrary dreg in folded mode).
// mode: 0 -> W_S4 (int32), 1 -> X_S4 (int64), 2 -> frint* on dreg. Clobbers S1, S2, S4, S5.
static void emit_fcw_round_dispatch_reg(int mode, int dreg) {
    mrs_fpsr(S5);
    if (tr_x87_resident)
        ubfx(0, S1, 9, 26, 2); // w9[27:26] == FCW.RC
    else {
        ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
        ubfx(0, S1, S1, 10, 2);
    }
    u32 *b_n = tr_cc; cbz(0, 0, S1, 0);
    add_imm(0, 1, 0, S2, S1, 1);
    u32 *b_m = tr_cc; cbz(0, 0, S2, 0);
    add_imm(0, 1, 0, S2, S1, 2);
    u32 *b_p = tr_cc; cbz(0, 0, S2, 0);
    if (mode == 0) fcvtzs_w_d(S4, dreg);
    else if (mode == 1) fcvtzs_x_d(S4, dreg);
    else frintz_d(dreg, dreg);
    u32 *d3 = tr_cc; b_rel(0);

    patch_cbz_here(b_n);
    if (mode == 0) fcvtns_w_d(S4, dreg);
    else if (mode == 1) fcvtns_x_d(S4, dreg);
    else frintn_d(dreg, dreg);
    u32 *d0 = tr_cc; b_rel(0);

    patch_cbz_here(b_m);
    if (mode == 0) fcvtms_w_d(S4, dreg);
    else if (mode == 1) fcvtms_x_d(S4, dreg);
    else frintm_d(dreg, dreg);
    u32 *d1 = tr_cc; b_rel(0);

    patch_cbz_here(b_p);
    if (mode == 0) fcvtps_w_d(S4, dreg);
    else if (mode == 1) fcvtps_x_d(S4, dreg);
    else frintp_d(dreg, dreg);

    patch_b(d0);
    patch_b(d1);
    patch_b(d3);
    emit_fpsr_restore_if_changed(S5, S1);
}

static inline void emit_fcw_round_dispatch(int mode) {
    emit_fcw_round_dispatch_reg(mode, V_S0);
}

// Fast EL0 FLD m80 (DB /5)
static void load_m80_fast(const Insn *in) {
    SlowList sl = {.n = 0};
    emit_x87_guard_masked(&sl);
    if (tr_x87_resident) {
        Addr a0 = addr_prepare(in, 8);
        ldst(1, 8, S0, a0);
        Addr a1 = a0;
        if (!a1.reg_form) {
            a1.imm += 8;
            ldst(1, 2, S1, a1);
        } else {
            emit_ad_from_in(in);
            ldst(1, 2, S1, (Addr){.base = AD, .imm = 8});
        }
    } else {
        ldst(1, 2, S1, (Addr){.base = AD, .imm = 8});
    }
    ubfx(0, S4, S1, 0, 15);
    u32 *is_zero = tr_cc;
    cbz(0, 0, S4, 0);

    movimm(S2, 15361);
    add_reg(0, 1, 0, S4, S4, S2, 0);
    lsr_imm(0, S2, S4, 11);
    add_cbz(&sl, 1, 0, S2);
    add_imm(0, 0, 0, S2, S4, 3);
    add_tbz(&sl, 1, S2, 11);

    emit_f80_to_f64_exact(S0, S4, S1, &sl);
    u32 *have_d = tr_cc;
    b_rel(0);

    patch_cbz_here(is_zero);
    add_cbz(&sl, 1, 1, S0);
    ubfx(1, S0, S1, 15, 1);
    lsl_imm(1, S0, S0, 63);

    patch_b(have_d);
    emit_push_cached_x64(S0, &sl);
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    ldst(1, 8, S0, (Addr){.base = AD});
    ldst(1, 2, S1, (Addr){.base = AD, .imm = 8});
    call_monitor(in);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Fast EL0 FSTP m80 (DB /7)
static void store_m80_fast(const Insn *in, Addr a, Addr hi) {
    SlowList sl = {.n = 0};
    emit_x87_guard_masked(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    // Exact 80-bit slot (e.g. wide FILD m64 / FXRSTOR): store (mm[p], fp_exp[p]) directly with zero f64 rounding!
    if (tr_x87_resident) {
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, S0);
        logic_reg(0, 0, 0, S5, 9, S5);
    } else {
        ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, S0);
        logic_reg(0, 0, 0, S5, S4, S5);
    }
    u32 *is_exact80 = tr_cc;
    cbz(0, 0, S5, 0);

    if (tr_x87_resident) {
        res_dyn_xfer(2, S4, S0);
    } else {
        add_reg(1, 0, 0, S1, CTX, S0, 3);
        ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    }
    ubfx(1, S1, S4, 52, 11);
    u32 *is_zero = tr_cc;
    cbz(0, 0, S1, 0);

    add_imm(0, 0, 0, S2, S1, 1);
    add_tbz(&sl, 1, S2, 11);

    movimm(S2, 15360);
    add_reg(0, 0, 0, S5, S1, S2, 0);
    ubfx(1, S2, S4, 63, 1);
    bfi(0, S5, S2, 15, 1);
    lsl_imm(1, S4, S4, 11);
    movimm(S2, 1ULL << 63);
    logic_reg(1, 1, 0, S4, S4, S2);
    u32 *do_store = tr_cc;
    b_rel(0);

    patch_cbz_here(is_zero);
    ubfx(1, S2, S4, 0, 52);
    add_cbz(&sl, 1, 1, S2);
    ubfx(1, S5, S4, 63, 1);
    lsl_imm(0, S5, S5, 15);
    movimm(S4, 0);
    u32 *do_store_zero = tr_cc;
    b_rel(0);

    patch_cbz_here(is_exact80);
    add_reg(1, 0, 0, S1, CTX, S0, 3);
    ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S1, CTX, S0, 1);
    ldst(1, 2, S5, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});

    patch_b(do_store);
    patch_b(do_store_zero);
    if (tr_x87_resident) {
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare/ldst/emit_pop_st0
        mov_reg(1, S0, S4); // S0/S1 never clobbered by addr_prepare or ldst
        mov_reg(0, S1, S5);
        Addr fa = addr_prepare(in, 8);
        ldst(0, 8, S0, fa);
        if (!fa.reg_form) {
            Addr fhi = fa;
            fhi.imm += 8;
            ldst(0, 2, S1, fhi);
        } else {
            emit_ad_from_in(in);
            ldst(0, 2, S1, (Addr){.base = AD, .imm = 8});
        }
        emit_pop_st0(S3);
    } else {
        ldst(0, 2, S5, hi);
        ldst(0, 8, S4, a);
        emit_pop_st0(S0);
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    call_monitor(in);
    ldst(0, 2, S1, hi);
    ldst(0, 8, S0, a);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

static inline void res_update_w9_fcw(int fcw_reg) {
    // w9[31:16] = fcw_reg[15:0]; w9[9] = ((fcw_reg & 0x0F3F) == 0x023F)
    bfi(0, 9, fcw_reg, 16, 16);
    movimm(S1, 0x0F3F);
    logic_reg(0, 0, 0, S1, fcw_reg, S1);
    movimm(S2, 0x023F);
    logic_reg(0, 2, 0, S1, S1, S2); // eor: 0 iff EQ
    movimm(S2, 0);
    u32 *not_eq = tr_cc;
    cbz(1, 0, S1, 0);               // cbnz wS1 -> keep 0
    movimm(S2, 1);
    patch_cbz_here(not_eq);
    bfi(0, 9, S2, 9, 1);
}

// Fast EL0 FLDCW (D9 /5) & FNSTCW (D9 /7)
static void fcw_fast(const Insn *in, Addr a, bool is_store) {
    SlowList sl = {.n = 0};
    if (tr_x87_resident) {
        add_tbz(&sl, 0, 9, 8);
        Addr fa = addr_prepare(in, 2);
        if (is_store) {
            lsr_imm(0, S0, 9, 16);
            ldst(0, 2, S0, fa);
        } else {
            ldst(1, 2, S0, fa);
            lsr_imm(0, S1, 8, 16); // fsw
            logic_reg(0, 0, 1, S1, S1, S0);
            movimm(S2, 0x3F);
            logic_reg(0, 0, 0, S1, S1, S2);
            add_cbz(&sl, 1, 0, S1);
            ldst(0, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
            res_update_w9_fcw(S0);
        }
        u32 *done = tr_cc;
        b_rel(0);

        patch_slow(&sl);
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
        if (!is_store)
            ldst(1, 2, S0, a);
        call_monitor(in);
        if (is_store) {
            ldst(0, 2, S0, a);
            ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
            mov_reg(0, 8, S3);
        }
        patch_b(done);
        tr_ad_page = ~0ULL;
        return;
    }

    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    add_cbz(&sl, 1, 1, S1);
    if (is_store) {
        ldst(1, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
        ldst(0, 2, S0, a);
    } else {
        ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fsw)});
        logic_reg(0, 0, 1, S1, S1, S0);
        movimm(S2, 0x3F);
        logic_reg(0, 0, 0, S1, S1, S2);
        add_cbz(&sl, 1, 0, S1);
        ldst(0, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    call_monitor(in);
    if (is_store) {
        ldst(0, 2, S0, a);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    }
    patch_b(done);
}

// Fast FLD m32 (D9 /0) / FLD m64 (DD /0)
static void load_fast_fp(const Insn *in, bool is32) {
    SlowList sl = {.n = 0};
    emit_x87_guard_masked(&sl);
    if (tr_x87_resident) {
        Addr a = addr_prepare(in, is32 ? 4 : 8);
        ldst(1, is32 ? 4 : 8, S0, a);
    }
    // Test the exponent before conversion. A denormal can set x87 DE
    // even if widening produces a perfectly normal FP64 number. Preserve
    // signed zero, and let the monitor distinguish infinities and NaNs.
    ubfx(!is32, S1, S0, is32 ? 23 : 52, is32 ? 8 : 11);
    add_imm(0, 0, 0, S2, S1, 1);
    add_tbz(&sl, 1, S2, is32 ? 8 : 11);
    cbz(1, 0, S1, 3);
    lsl_imm(!is32, S2, S0, 1);
    add_cbz(&sl, 1, !is32, S2);
    if (is32) {
        fmov_s_w(V_S0, S0);
        fcvt_d_s(V_S0, V_S0);
        fmov_x_d(S0, V_S0);
    }
    emit_push_cached_x64(S0, &sl);
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
        ldst(1, is32 ? 4 : 8, S0, (Addr){.base = AD});
    } else if (is32) {
        ldst(1, 4, S0, (Addr){.base = AD});
    }
    call_monitor(in);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Fast FST/FSTP m64 (DD /2, /3) or m32 (D9 /2, /3)
static void store_fast_fp(const Insn *in, Addr a, bool is32, bool pop) {
    SlowList sl = {.n = 0};
    if (is32)
        emit_x87_guard_fcw(&sl);
    else
        emit_x87_guard_masked(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    if (tr_x87_resident) {
        if (is32) {
            mrs_fpsr(S1);
            fcvt_s_d(V_S0, V_S0);
            emit_fpsr_restore_if_changed(S1, S2);
        }
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare
        Addr fa = addr_prepare(in, is32 ? 4 : 8);
        if (is32) {
            x87_vldst(2, false, V_S0, fa);
        } else {
            x87_vldst(3, false, V_S0, fa);
        }
        if (pop)
            emit_pop_st0(S3);
    } else {
        if (is32) {
            mrs_fpsr(S1);
            fcvt_s_d(V_S0, V_S0);
            emit_fpsr_restore_if_changed(S1, S2);
            fmov_w_s(S4, V_S0);
            ldst(0, 4, S4, a);
        } else {
            fmov_x_d(S4, V_S0);
            ldst(0, 8, S4, a);
        }
        if (pop)
            emit_pop_st0(S0);
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    call_monitor(in);
    ldst(0, is32 ? 4 : 8, S0, a);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Update x87 FSW C3/C2/C0 from ARM64 FCMP d0, d1, optionally skipping dead x86 NZCV save/restore.
static void emit_fcom_body_regs(int p0, int d0, int d1, bool pop, bool preserve_nzcv) {
    int sr = sw_reg();
    if (preserve_nzcv)
        mrs_nzcv(S4);
    mrs_fpsr(S1);
    fcmp_d(d0, d1);
    emit_fpsr_restore_if_changed(S1, S2);
    cset(S2, 11);                  // lt: 1 iff LT (N=1,V=0) or UN (N=0,V=1); 0 iff GT or EQ
    movimm(S1, 0x40u);
    csel(0, S2, S1, S2, 0);        // eq -> C3 (0x40)
    movimm(S1, 0x45u);
    csel(0, S2, S1, S2, 6);        // vs -> C3|C2|C0 (0x45)
    if (preserve_nzcv)
        msr_nzcv(S4);
    movimm(S1, 0x47000000u);
    logic_reg(0, 0, 1, sr, sr, S1);
    logic_sh(0, 1, 0, sr, sr, S2, 0, 24);
    if (pop)
        emit_pop_st0(p0);
    else
        emit_commit_sw();
}

static inline void emit_fcom_body(int p0, bool pop) {
    emit_fcom_body_regs(p0, V_S0, V_S1, pop, true);
}

// A popped x87 slot is still visible to MMX and FXSAVE. Write the
// physical FP80 value now, in addition to the cached FP64 view. S0
// holds the physical slot. S4 is a normal binary64 value or signed zero.
static void sync_exact_mem_result(void) {
    ubfx(1, S5, S4, 52, 11);
    u32 *zero = tr_cc;
    cbz(0, 0, S5, 0);
    movimm(S1, 15360);
    add_reg(0, 0, 0, S5, S5, S1, 0);
    lsl_imm(1, S2, S4, 11);
    movimm(S1, 1ULL << 63);
    logic_reg(1, 1, 0, S2, S2, S1);
    u32 *done = tr_cc;
    b_rel(0);
    patch_cbz_here(zero);
    movimm(S2, 0);
    patch_b(done);
    ubfx(1, S1, S4, 63, 1);
    bfi(0, S5, S1, 15, 1);
    add_reg(1, 0, 0, S1, CTX, S0, 3);
    ldst(0, 8, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S1, CTX, S0, 1);
    ldst(0, 2, S5, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
}

// Only commit exact arithmetic in accurate mode or under PC=64.
// In balanced/fast mode under guarded PC=53/RNE/masked FCW, ARM64 FP64
// arithmetic is bit-exact with x87 PC=53; allow inexact (FPSR.IXC bit 4)
// inline, setting FSW.PE while still bailing to the monitor on real faults
// (IOC|DZC|OFC|UFC|IDC = 0x8F) and restoring host FPSR so guest SSE MXCSR
// sticky flags are never polluted.
static void begin_x87_scalar_arith(bool finite_basic) {
    mrs_fpsr(S1);
    if (finite_basic)
        ubfx(0, S2, S1, 2, 3);
    cbz(0, 1, finite_basic ? S2 : S1, 2);
    msr_fpsr(XZR);
}

static void finish_x87_scalar_arith(SlowList *sl, bool finite_basic, bool allow_inexact, bool check_pc64_on_ixc) {
    mrs_fpsr(S2);
    logic_reg(1, 2, 0, S5, S1, S2);
    cbz(0, 1, S5, 2);
    msr_fpsr(S1);
    // Test the operation's flags, not the XOR. It can re-raise a flag
    // that was already set before the operation.
    if (allow_inexact) {
        if (finite_basic) {
            // Normal/zero inputs for add/sub/mul can only raise OFC(2), UFC(3), IXC(4).
            ubfx(0, S5, S2, 2, 2);
            add_cbz(sl, 1, 0, S5);
        } else {
            // Bail on IOC(0), DZC(1), OFC(2), UFC(3), IDC(7); allow IXC(4).
            movimm(S5, 0x8Fu);
            logic_reg(0, 0, 0, S5, S2, S5);
            add_cbz(sl, 1, 0, S5);
        }
        if (check_pc64_on_ixc) {
            // When the entry guard allowed both PC=53 and PC=64 (exact64 m64 path),
            // bail to the 80-bit monitor if the result is inexact under PC=64 (fcw bit 8 == 1).
            u32 *exact_ok = tr_cc;
            tbz(0, S2, 4, 0);
            ldst(1, 2, S5, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
            add_tbz(sl, 1, S5, 8);
            *exact_ok |= ((u32)(tr_cc - exact_ok) & 0x3fffu) << 5;
        }
        return;
    }
    if (finite_basic)
        ubfx(0, S2, S2, 2, 3);
    add_cbz(sl, 1, 1, S2);
}

static void commit_arith_status(bool allow_inexact, int ixc_reg) {
    if (allow_inexact) {
        // If this operation raised FPSR.IXC (bit 4), latch x87 FSW.PE (bit 21 of packed sw_reg).
        u32 *no_pe = tr_cc;
        tbz(0, ixc_reg, 4, 0);
        emit_logic_imm32(1, sw_reg(), sw_reg(), 1u << 21);
        *no_pe |= ((u32)(tr_cc - no_pe) & 0x3fffu) << 5;
    }
    bfi(0, sw_reg(), XZR, 25, 1); // clear FSW.C1
    emit_commit_sw();
}

// Exclude infinities, NaNs and denormals even when FPSR would stay
// clear. Both signed zeroes are safe. Only S1 and S2 are scratch.
static void guard_normal_or_zero(SlowList *sl, int bits) {
    lsl_imm(1, S2, bits, 1);
    u32 *zero = tr_cc;
    cbz(0, 1, S2, 0);
    ubfx(1, S1, bits, 52, 11);
    add_cbz(sl, 0, 0, S1);
    add_imm(0, 0, 0, S1, S1, 1);
    add_tbz(sl, 1, S1, 11);
    patch_cbz_here(zero);
}

// Fast DC m64, D8 m32, DA int32, DE int16 arithmetic & compare.
// kind_mode: 0=m64, 1=m32, 2=int32, 3=int16
static void arith_mem_fast(const Insn *in, int reg, int kind_mode) {
    SlowList sl = {.n = 0};
    bool allow_inexact = x87_allow_inexact_pc53();
    bool exact64 = !tr_x87_resident && !allow_inexact && kind_mode == 0 && reg != 2 && reg != 3;
    bool finite_basic = exact64 && reg < 6;
    // Keep the already loaded operand unchanged even on guard failure.
    // A second read can observe different data or trigger MMIO twice.
    if (!tr_x87_resident)
        fmov_d_x(V_MEM, S0);
    emit_x87_guard_precision(&sl, exact64);
    if (exact64)
        guard_normal_or_zero(&sl, S0);
    if (tr_x87_resident) {
        int acc = kind_mode == 0 ? 8 : kind_mode == 3 ? 2 : 4;
        Addr fa = addr_prepare(in, acc);
        if (kind_mode == 0) {
            x87_vldst(3, true, V_S1, fa);
        } else if (kind_mode == 1) {
            x87_vldst(2, true, V_S1, fa);
            mrs_fpsr(S1);
            fcvt_d_s(V_S1, V_S1);
            emit_fpsr_restore_if_changed(S1, S2);
        } else {
            ldst(1, acc, S0, fa);
            if (kind_mode == 3)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(V_S1, S0);
        }
    } else {
        if (kind_mode == 0) {
            fmov_d_x(V_S1, S0);
        } else if (kind_mode == 1) {
            fmov_s_w(V_S1, S0);
            mrs_fpsr(S1);
            fcvt_d_s(V_S1, V_S1);
            emit_fpsr_restore_if_changed(S1, S2);
        } else {
            if (kind_mode == 3)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(V_S1, S0);
        }
    }
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    if (exact64) {
        fmov_x_d(S4, V_S0);
        guard_normal_or_zero(&sl, S4);
    }
    if (reg == 2 || reg == 3) {
        emit_fcom_body(S0, reg == 3);
    } else if (allow_inexact) {
        // Under guarded PC=53/RNE/masked FCW and RNE/no-FTZ MXCSR, ARM64 FP64
        // arithmetic matches x87 PC=53 directly without serializing MSR FPSR(0) flushes.
        mrs_fpsr(S1);
        switch (reg) {
            case 0: fadd_d(V_S0, V_S0, V_S1); break;
            case 1: fmul_d(V_S0, V_S0, V_S1); break;
            case 4: fsub_d(V_S0, V_S0, V_S1); break;
            case 5: fsub_d(V_S0, V_S1, V_S0); break;
            case 6: fdiv_d(V_S0, V_S0, V_S1); break;
            case 7: fdiv_d(V_S0, V_S1, V_S0); break;
        }
        emit_fpsr_restore_if_changed(S1, S2);
        emit_store_cached_d(V_S0, S0);
        nonres_mem_env(in, S1);
    } else {
        begin_x87_scalar_arith(finite_basic);
        switch (reg) {
            case 0: fadd_d(V_S0, V_S0, V_S1); break;
            case 1: fmul_d(V_S0, V_S0, V_S1); break;
            case 4: fsub_d(V_S0, V_S0, V_S1); break;
            case 5: fsub_d(V_S0, V_S1, V_S0); break;
            case 6: fdiv_d(V_S0, V_S0, V_S1); break;
            case 7: fdiv_d(V_S0, V_S1, V_S0); break;
        }
        finish_x87_scalar_arith(&sl, finite_basic, false, false);
        if (exact64) {
            // An exact result can still be subnormal in binary64.
            fmov_x_d(S4, V_S0);
            guard_normal_or_zero(&sl, S4);
            sync_exact_mem_result();
        }
        commit_arith_status(false, S2);
        emit_store_cached_d(V_S0, S0);
        nonres_mem_env(in, S1);
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    if (tr_x87_resident)
        ldst(1, kind_mode == 0 ? 8 : kind_mode == 3 ? 2 : 4, S0, (Addr){.base = AD});
    else
        fmov_x_d(S0, V_MEM);
    call_monitor(in);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Lossless EL0 FILD m16 (DF /0) and FILD m32 (DB /0)
static void fild_int32_fast(const Insn *in, bool is16) {
    SlowList sl = {.n = 0};
    emit_x87_guard_masked(&sl);
    if (tr_x87_resident) {
        Addr fa = addr_prepare(in, is16 ? 2 : 4);
        ldst(1, is16 ? 2 : 4, S0, fa);
    }
    if (is16)
        sbfx(0, S0, S0, 0, 16);
    scvtf_d_w(V_S0, S0);
    fmov_x_d(S0, V_S0);
    emit_push_cached_x64(S0, &sl);
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    ldst(1, is16 ? 2 : 4, S0, (Addr){.base = AD});
    call_monitor(in);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Fast EL0 FIST/FISTP/FISTTP m16 (DF /1,/2,/3) and m32 (DB /1,/2,/3) honoring all 4 FCW.RC modes (or chop for FISTTP)!
static void fist_int_fast(const Insn *in, Addr a, bool is16, bool pop, bool chop) {
    SlowList sl = {.n = 0};
    emit_x87_guard_masked(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    fmov_x_d(S4, V_S0);
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, is16 ? 1037 : 1053); // |x| < 2^14 or 2^30
    add_reg(0, 1, 0, S2, S1, S2, 0);
    add_tbz(&sl, 0, S2, 31);
    if (chop) {
        emit_f64_trunc_int(false); // X_S4 = truncated int (0 FP insns, 0 FPSR touch)
    } else {
        emit_fcw_round_dispatch(0); // W_S4 = rounded int32
    }
    if (tr_x87_resident) {
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare
        mov_reg(0, S0, S4); // S0 is safe across addr_prepare/ldst
        Addr fa = addr_prepare(in, is16 ? 2 : 4);
        ldst(0, is16 ? 2 : 4, S0, fa);
        if (pop)
            emit_pop_st0(S3);
    } else {
        ldst(0, is16 ? 2 : 4, S4, a);
        if (pop)
            emit_pop_st0(S0);
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    call_monitor(in);
    ldst(0, is16 ? 2 : 4, S0, a);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Bit-exact EL0 FILD m64 (DF /5)
static void fild_m64_fast(const Insn *in) {
    SlowList sl = {.n = 0};
    int sr = sw_reg();
    emit_x87_guard_masked(&sl);
    if (tr_x87_resident) {
        Addr fa = addr_prepare(in, 8);
        ldst(1, 8, S0, fa);
    }
    add_imm(0, 1, 0, S2, sr, 1);
    ubfx(0, S2, S2, 0, 3);
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, S2);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 0, S5, sr, S1);
    add_cbz(&sl, 1, 0, S5);

    // The source has been read and all slow exits precede the first
    // write. AD becomes scratch below, so capture FDP now.
    nonres_mem_env(in, S4);
    u32 *is_zero = tr_cc;
    cbz(0, 1, S0, 0);

    asr_imm(1, S4, S0, 63);
    logic_reg(1, 2, 0, S5, S0, S4);
    add_reg(1, 1, 0, S5, S5, S4, 0);
    clz(1, S4, S5);
    var_shift(1, 0, S5, S5, S4);
    // Never clobber S3 here: when !tr_x87_resident, sw_reg() IS S3. After the SlowList checks above, AD is free.
    movimm(AD, 16446);
    add_reg(0, 1, 0, S4, AD, S4, 0);
    ubfx(1, AD, S0, 63, 1);
    bfi(0, S4, AD, 15, 1);
    u32 *do_store = tr_cc;
    b_rel(0);

    patch_cbz_here(is_zero);
    movimm(S5, 0);
    movimm(S4, 0);

    patch_b(do_store);
    add_reg(1, 0, 0, AD, CTX, S2, 3);
    ldst(0, 8, S5, (Addr){.base = AD, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, AD, CTX, S2, 1);
    ldst(0, 2, S4, (Addr){.base = AD, .imm = offsetof(EngineCtx, fp_exp)});
    emit_clear_cached_bit(S2);
    movimm(S0, (1u << 25) | 7);
    logic_reg(0, 0, 1, sr, sr, S0);
    logic_reg(0, 1, 0, sr, sr, S2);
    logic_reg(0, 1, 0, sr, sr, S1);
    emit_commit_sw();
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
        ldst(1, 8, S0, (Addr){.base = AD});
    }
    call_monitor(in);
    patch_b(done);
    tr_ad_page = ~0ULL; // FILD uses AD as scratch in both paths
}

// Dual-path EL0 FISTP m64 (DF /7) and FISTTP m64 (DD /1): cached double + exact 64-bit integer path.
static void fistp_m64_fast(const Insn *in, Addr a, bool chop) {
    SlowList sl = {.n = 0};
    emit_x87_guard_masked(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    if (tr_x87_resident) {
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, S0);
        logic_reg(0, 0, 0, S5, 9, S5);
    } else {
        ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, S0);
        logic_reg(0, 0, 0, S5, S4, S5);
    }
    u32 *is_exact80 = tr_cc;
    cbz(0, 0, S5, 0);

    // Cached double path: require |x| < 2^62 (exp64 < 1085) -> guaranteed no int64 overflow
    if (tr_x87_resident) {
        res_dyn_xfer(2, S4, S0);
    } else {
        add_reg(1, 0, 0, S1, CTX, S0, 3);
        ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    }
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, 1085);
    add_reg(0, 1, 0, S2, S1, S2, 0);
    add_tbz(&sl, 0, S2, 31);
    if (chop) {
        emit_f64_trunc_int(!tr_x87_resident); // X_S4 = truncated int64 (0 FP insns, 0 FPSR touch)
    } else {
        if (!tr_x87_resident)
            guard_normal_or_zero(&sl, S4);
        fmov_d_x(V_S0, S4);
        emit_fcw_round_dispatch(1); // X_S4 = rounded int64
        if (!tr_x87_resident) {
            // The integer rounded from a binary64 is itself exactly
            // representable. Compare absolute IEEE encodings without
            // touching NZCV. A negative difference means rounding up
            // in magnitude. Stage PE and C1 until the store succeeds.
            E(0x9E620000u | (u32)S4 << 5 | V_S1); // scvtf dV_S1, xS4
            fmov_x_d(S1, V_S0);
            fmov_x_d(S2, V_S1);
            ubfx(1, S1, S1, 0, 63);
            ubfx(1, S2, S2, 0, 63);
            add_reg(1, 1, 0, S1, S1, S2, 0);
            cbz(0, 1, S1, 2);
            emit_logic_imm32(1, S3, S3, 1u << 21);
            lsr_imm(1, S1, S1, 63);
            bfi(0, S3, S1, 25, 1);
        }
    }
    if (tr_x87_resident) {
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare
        mov_reg(1, S0, S4); // S0 is safe across addr_prepare/ldst
        Addr fa = addr_prepare(in, 8);
        ldst(0, 8, S0, fa);
        emit_pop_st0(S3);
    } else {
        ldst(0, 8, S4, a);
        if (chop)
            bfi(0, S3, XZR, 25, 1);
        emit_pop_st0(S0);
        nonres_mem_env(in, S1);
    }
    u32 *done_d = tr_cc;
    b_rel(0);

    patch_cbz_here(is_exact80);
    add_reg(1, 0, 0, S1, CTX, S0, 3);
    ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S1, CTX, S0, 1);
    ldst(1, 2, S5, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});

    ubfx(0, S1, S5, 0, 15);
    u32 *is_zero = tr_cc;
    cbz(0, 0, S1, 0);
    add_tbz(&sl, 0, S4, 63); // unnormal -> slow

    movimm(S2, 16383);
    add_reg(0, 1, 0, S1, S1, S2, 0);
    lsr_imm(0, S2, S1, 6);
    add_cbz(&sl, 1, 0, S2);
    add_imm(0, 0, 0, S2, S1, 1);
    add_tbz(&sl, 1, S2, 6);

    movimm(S2, 63);
    add_reg(0, 1, 0, S2, S2, S1, 0);
    add_imm(0, 0, 0, S1, S1, 1);
    var_shift(1, 0, S1, S4, S1);
    add_cbz(&sl, 1, 1, S1);

    var_shift(1, 1, S4, S4, S2);
    u32 *pos = tr_cc;
    tbz(0, S5, 15, 0);
    add_reg(1, 1, 0, S4, XZR, S4, 0);
    u32 *do_store = tr_cc;
    b_rel(0);

    patch_cbz_here(is_zero);
    add_cbz(&sl, 1, 1, S4);
    movimm(S4, 0);

    patch_b(do_store);
    *pos |= ((u32)(tr_cc - pos) & 0x3fffu) << 5;
    if (tr_x87_resident) {
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare/ldst
        mov_reg(1, S0, S4); // S0 safe across addr_prepare/ldst
        Addr fa = addr_prepare(in, 8);
        ldst(0, 8, S0, fa);
        emit_pop_st0(S3);
    } else {
        ldst(0, 8, S4, a);
        bfi(0, S3, XZR, 25, 1); // exact integer
        emit_pop_st0(S0);
        nonres_mem_env(in, S1);
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    call_x87_monitor(in, tr_x87_resident ? 0 : X87_DEFER_MEM_ENV);
    ldst(0, 8, S0, a);
    nonres_mem_env(in, S1);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    patch_b(done);
    patch_b(done_d);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Fast register-register x87 ops.
static bool try_fast_reg(const Insn *in) {
    int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
    int sr = sw_reg();

    // FWAIT (9B)
    if (esc == 8) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // DF E0: FNSTSW AX
    if (esc == 7 && m == 0xE0) {
        SlowList sl = {.n = 0};
        if (tr_x87_resident) {
            add_tbz(&sl, 0, 9, 8);
        } else {
            ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
            movimm(S5, 0xC);
            logic_reg(1, 0, 0, S1, S1, S5);
            add_cbz(&sl, 1, 1, S1);
            ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        }
        lsr_imm(0, S0, sr, 16);
        ubfx(0, S1, sr, 0, 3);
        bfi(0, S0, S1, 11, 3);
        gpr_write(0, 2, false, S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        gpr_write(0, 2, false, S0);
        patch_b(done);
        return true;
    }

    // D9 D0: FNOP
    if (esc == 1 && m == 0xD0) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 E8..EE: FLD1, FLDL2T, FLDL2E, FLDPI, FLDLG2, FLDLN2, FLDZ
    if (esc == 1 && m >= 0xE8 && m <= 0xEE) {
        static const u64 kconsts[7] = {
            0x3FF0000000000000ULL, // 1.0
            0x400A934F0979A371ULL, // log2(10)
            0x3FF71547652B82FEULL, // log2(e)
            0x400921FB54442D18ULL, // pi
            0x3FD34413509F79FFULL, // log10(2)
            0x3FE62E42FEFA39EFULL, // ln(2)
            0x0000000000000000ULL, // 0.0
        };
        SlowList sl = {.n = 0};
        if (m == 0xE8 || m == 0xEE)
            emit_x87_guard_masked(&sl);
        else
            emit_x87_guard_fcw(&sl);
        movimm(S0, kconsts[m - 0xE8]);
        emit_push_cached_x64(S0, &sl);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 E4: FTST (compare ST(0) with +0.0)
    if (esc == 1 && m == 0xE4) {
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_d_x(V_S1, XZR);
        emit_fcom_body(S0, false);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 E5: FXAM (fast path for normal finite numbers & zero; rare subnormal/Inf/NaN/empty -> monitor)
    if (esc == 1 && m == 0xE5) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S4, V_S0);
        ubfx(1, S1, S4, 52, 11);
        movimm(S5, 0x7FF);
        logic_reg(1, 2, 0, S2, S1, S5);
        add_cbz(&sl, 0, 1, S2); // Inf or NaN -> slow
        u32 *b_exp_nz = tr_cc;
        cbz(1, 1, S1, 0);
        ubfx(1, S2, S4, 0, 52);
        add_cbz(&sl, 1, 1, S2);
        movimm(S1, 0x4000u << 16); // FC3
        u32 *b_have_cc = tr_cc;
        b_rel(0);
        patch_cbz_here(b_exp_nz);
        movimm(S1, 0x0400u << 16); // FC2 (normal)
        patch_b(b_have_cc);
        lsr_imm(1, S2, S4, 63);
        lsl_imm(0, S2, S2, 25);
        logic_reg(0, 1, 0, S1, S1, S2);
        movimm(S5, 0x4700u << 16);
        logic_reg(0, 0, 1, sr, sr, S5);
        logic_reg(0, 1, 0, sr, sr, S1);
        emit_commit_sw();
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 F6 (FDECSTP) / D9 F7 (FINCSTP)
    if (esc == 1 && (m == 0xF6 || m == 0xF7)) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        add_imm(0, 0, 0, S1, sr, m == 0xF7 ? 1u : 7u);
        ubfx(0, S1, S1, 0, 3);
        bfi(0, sr, S1, 0, 3);
        emit_commit_sw();
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 F5 (FPREM1) / D9 F8 (FPREM)
    if (esc == 1 && (m == 0xF5 || m == 0xF8)) {
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, 1, &sl); // Never use S3 here: when !tr_x87_resident, sw_reg() IS S3.
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        mrs_fpsr(S1);
        fdiv_d(V_S2, V_S0, V_S1);
        emit_fpsr_restore_if_changed(S1, S2);
        fmov_x_d(S1, V_S2);
        ubfx(1, S2, S1, 52, 11);
        movimm(S5, 1073); // |q| < 2^50
        add_reg(1, 1, 0, S1, S2, S5, 0);
        add_tbz(&sl, 0, S1, 63);
        mrs_fpsr(S1);
        if (m == 0xF5)
            frintn_d(V_S2, V_S2);
        else
            frintz_d(V_S2, V_S2);
        fcvtzs_x_d(S4, V_S2);
        fmsub_d(V_S0, V_S2, V_S1, V_S0);
        emit_fpsr_restore_if_changed(S1, S2);
        add_reg(1, 1, 0, S1, XZR, S4, 0);
        u32 *q_pos = tr_cc;
        tbz(1, S4, 63, 0);
        mov_reg(1, S4, S1);
        *q_pos |= ((u32)(tr_cc - q_pos) & 0x3fffu) << 5;
        movimm(S5, 0x4700u << 16);
        logic_reg(0, 0, 1, sr, sr, S5);
        ubfx(0, S1, S4, 0, 1);
        bfi(0, sr, S1, 25, 1);
        ubfx(0, S1, S4, 1, 1);
        bfi(0, sr, S1, 30, 1);
        ubfx(0, S1, S4, 2, 1);
        bfi(0, sr, S1, 24, 1);
        emit_commit_sw();
        emit_store_cached_d(V_S0, S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 FD: FSCALE (ST(0) *= 2^trunc(ST(1)))
    if (esc == 1 && m == 0xFD) {
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, 1, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        fmov_x_d(S4, V_S0);
        ubfx(1, S1, S4, 52, 11);
        add_cbz(&sl, 0, 0, S1);
        movimm(S5, 0x7FF);
        logic_reg(1, 2, 0, S2, S1, S5);
        add_cbz(&sl, 0, 1, S2);
        fmov_x_d(S2, V_S1);
        ubfx(1, S2, S2, 52, 11);
        movimm(S5, 1032);
        add_reg(1, 1, 0, S2, S2, S5, 0);
        add_tbz(&sl, 0, S2, 63);
        mrs_fpsr(S5);
        fcvtzs_w_d(S2, V_S1);
        emit_fpsr_restore_if_changed(S5, AD);
        sbfx(1, S2, S2, 0, 32);
        add_reg(1, 0, 0, S1, S1, S2, 0);
        add_imm(1, 1, 0, S2, S1, 1);
        add_tbz(&sl, 1, S2, 63);
        movimm(S5, 2046);
        add_reg(1, 1, 0, S2, S2, S5, 0);
        add_tbz(&sl, 0, S2, 63);
        bfi(1, S4, S1, 52, 11);
        if (tr_x87_resident) {
            res_dyn_xfer(3, S0, S4);
        } else {
            add_reg(1, 0, 0, S1, CTX, S0, 3);
            ldst(0, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
        }
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 F2: FPTAN
    if (esc == 1 && m == 0xF2) {
        static const u64 ktan_c[12] = {
            0x3FD5555555555555ULL, 0x3FC1111111111111ULL, 0x3FABA1BA1BA1BA1CULL, 0x3F9664F4882C10FAULL,
            0x3F8226E355E6C23DULL, 0x3F6D6D3D0E157DE0ULL, 0x3F57DA36452B75E3ULL, 0x3F43558248036744ULL,
            0x3F2F57D7734D1664ULL, 0x3F1967E18AFCAFADULL, 0x3F0497D8EEA25259ULL, 0x3EEF1E3B2B1B7C50ULL,
        };
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        add_imm(0, 0, 0, S1, sr, 7);
        ubfx(0, S1, S1, 0, 3);
        lsr_imm(0, S2, sr, 8);
        var_shift(0, 1, S2, S2, S1);
        add_tbz(&sl, 1, S2, 0);
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S1, V_S0);
        ubfx(1, S2, S1, 0, 63);
        movimm(S5, 0x4090000000000000ULL);
        add_reg(1, 1, 0, S1, S2, S5, 0);
        add_tbz(&sl, 0, S1, 63);
        mrs_fpsr(S2);
        movimm(S1, 0x3FE45F306DC9C883ULL);
        fmov_d_x(28, S1);
        fmul_d(V_S1, V_S0, 28);
        frintn_d(V_S1, V_S1);
        fcvtzs_w_d(S4, V_S1);
        movimm(S1, 0x3FF921FB54400000ULL);
        fmov_d_x(28, S1);
        fmsub_d(V_S0, V_S1, 28, V_S0);
        movimm(S1, 0x3DD0B4611A626331ULL);
        fmov_d_x(28, S1);
        fmsub_d(V_S0, V_S1, 28, V_S0);
        movimm(S1, 0x3FE0000000000000ULL);
        fmov_d_x(28, S1);
        fmul_d(V_S0, V_S0, 28);
        fmul_d(V_S1, V_S0, V_S0);
        fmul_d(27, V_S0, V_S1);
        movimm(S1, ktan_c[11]);
        fmov_d_x(V_S2, S1);
        for (int ci = 10; ci >= 0; ci--) {
            movimm(S1, ktan_c[ci]);
            fmov_d_x(28, S1);
            fmadd_d(V_S2, V_S2, V_S1, 28);
        }
        fmadd_d(V_S0, 27, V_S2, V_S0);
        fadd_d(27, V_S0, V_S0);
        movimm(S1, 0x3FF0000000000000ULL);
        fmov_d_x(28, S1);
        fmsub_d(V_S1, V_S0, V_S0, 28);
        fdiv_d(V_S0, 27, V_S1);
        u32 *b_even = tr_cc;
        tbz(0, S4, 0, 0);
        movimm(S1, 0xBFF0000000000000ULL);
        fmov_d_x(28, S1);
        fdiv_d(V_S0, 28, V_S0);
        *b_even |= ((u32)(tr_cc - b_even) & 0x3fffu) << 5;
        emit_fpsr_restore_if_changed(S2, S1);
        emit_store_cached_d(V_S0, S0);
        movimm(S1, 1u << 26);
        logic_reg(0, 0, 1, sr, sr, S1);
        movimm(S0, 0x3FF0000000000000ULL);
        emit_push_cached_x64(S0, &sl);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 F0: F2XM1
    if (esc == 1 && m == 0xF0) {
        static const u64 kexp_c[14] = {
            0x3FE0000000000000ULL, 0x3FC5555555555555ULL, 0x3FA5555555555555ULL, 0x3F81111111111111ULL,
            0x3F56C16C16C16C17ULL, 0x3F2A01A01A01A01AULL, 0x3EFA01A01A01A01AULL, 0x3EC71DE3A556C734ULL,
            0x3E927E4FB7789F5CULL, 0x3E5AE64567F544E4ULL, 0x3E21EED8EFF8D898ULL, 0x3DE6124613A86D09ULL,
            0x3DA93974A8C07C9DULL, 0x3D6AE7F3E733B81FULL,
        };
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S1, V_S0);
        ubfx(1, S2, S1, 0, 63);
        movimm(S5, 0x3FF0000000000000ULL);
        add_reg(1, 1, 0, S1, S5, S2, 0);
        add_tbz(&sl, 1, S1, 63);
        mrs_fpsr(S2);
        movimm(S1, 0x3FE62E42FEFA39EFULL);
        fmov_d_x(28, S1);
        fmul_d(V_S0, V_S0, 28);
        fmul_d(V_S1, V_S0, V_S0);
        movimm(S1, kexp_c[13]);
        fmov_d_x(V_S2, S1);
        for (int ci = 12; ci >= 0; ci--) {
            movimm(S1, kexp_c[ci]);
            fmov_d_x(28, S1);
            fmadd_d(V_S2, V_S2, V_S0, 28);
        }
        fmadd_d(V_S0, V_S1, V_S2, V_S0);
        emit_fpsr_restore_if_changed(S2, S1);
        emit_store_cached_d(V_S0, S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 FB (FSINCOS) / D9 FE (FSIN) / D9 FF (FCOS — binary64 fast path only outside accurate mode)
    if (esc == 1 && (m == 0xFB || m == 0xFE || (m == 0xFF && x87_emitter_mode() != 0))) {
        static const u64 ksin_c[7] = {
            0xBFC5555555555555ULL, 0x3F81111111111111ULL, 0xBF2A01A01A01A01AULL,
            0x3EC71DE3A556C734ULL, 0xBE5AE64567F544E4ULL, 0x3DE6124613A86D09ULL,
            0xBD6AE7F3E733B81FULL,
        };
        static const u64 kcos_c[7] = {
            0xBFE0000000000000ULL, 0x3FA5555555555555ULL, 0xBF56C16C16C16C17ULL,
            0x3EFA01A01A01A01AULL, 0xBE927E4FB7789F5CULL, 0x3E21EED8EFF8D898ULL,
            0xBDA93974A8C07C9DULL,
        };
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        if (m == 0xFB) {
            add_imm(0, 0, 0, S1, sr, 7);
            ubfx(0, S1, S1, 0, 3);
            lsr_imm(0, S2, sr, 8);
            var_shift(0, 1, S2, S2, S1);
            add_tbz(&sl, 1, S2, 0);
        }
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S1, V_S0);
        ubfx(1, S2, S1, 0, 63);
        movimm(S5, 0x4090000000000000ULL);
        add_reg(1, 1, 0, S1, S2, S5, 0);
        add_tbz(&sl, 0, S1, 63);
        mrs_fpsr(S2);
        movimm(S1, 0x3FE45F306DC9C883ULL);
        fmov_d_x(28, S1);
        fmul_d(V_S1, V_S0, 28);
        frintn_d(V_S1, V_S1);
        fcvtzs_w_d(S4, V_S1);
        movimm(S1, 0x3FF921FB54400000ULL);
        fmov_d_x(28, S1);
        fmsub_d(V_S0, V_S1, 28, V_S0);
        movimm(S1, 0x3DD0B4611A626331ULL);
        fmov_d_x(28, S1);
        fmsub_d(V_S0, V_S1, 28, V_S0);
        fmul_d(V_S1, V_S0, V_S0);
        fmul_d(27, V_S0, V_S1);
        movimm(S1, ksin_c[6]);
        fmov_d_x(V_S2, S1);
        for (int ci = 5; ci >= 0; ci--) {
            movimm(S1, ksin_c[ci]);
            fmov_d_x(28, S1);
            fmadd_d(V_S2, V_S2, V_S1, 28);
        }
        fmadd_d(V_S2, 27, V_S2, V_S0);
        movimm(S1, kcos_c[6]);
        fmov_d_x(29, S1);
        for (int ci = 5; ci >= 0; ci--) {
            movimm(S1, kcos_c[ci]);
            fmov_d_x(28, S1);
            fmadd_d(29, 29, V_S1, 28);
        }
        movimm(S1, 0x3FF0000000000000ULL);
        fmov_d_x(28, S1);
        fmadd_d(29, V_S1, 29, 28);
        u32 *b_k0 = tr_cc;
        tbz(0, S4, 0, 0);
        fneg_d(28, V_S2);
        fmov_d(V_S2, 29);
        fmov_d(29, 28);
        *b_k0 |= ((u32)(tr_cc - b_k0) & 0x3fffu) << 5;
        u32 *b_k1 = tr_cc;
        tbz(0, S4, 1, 0);
        fneg_d(V_S2, V_S2);
        fneg_d(29, 29);
        *b_k1 |= ((u32)(tr_cc - b_k1) & 0x3fffu) << 5;
        emit_fpsr_restore_if_changed(S2, S1);
        movimm(S1, 1u << 26);
        logic_reg(0, 0, 1, sr, sr, S1);
        if (m == 0xFE) {
            emit_store_cached_d(V_S2, S0);
            emit_commit_sw();
        } else if (m == 0xFF) {
            emit_store_cached_d(29, S0);
            emit_commit_sw();
        } else {
            emit_store_cached_d(V_S2, S0);
            fmov_x_d(S0, 29);
            emit_push_cached_x64(S0, &sl);
        }
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 FA (FSQRT) / D9 FC (FRNDINT)
    if (esc == 1 && (m == 0xFA || m == 0xFC)) {
        SlowList sl = {.n = 0};
        if (m == 0xFA)
            emit_x87_guard_fcw(&sl);
        else
            emit_x87_guard_masked(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        if (m == 0xFA) {
            mrs_fpsr(S1);
            fsqrt_d(V_S0, V_S0);
            emit_fpsr_restore_if_changed(S1, S2);
        } else {
            emit_fcw_round_dispatch(2);
        }
        emit_store_cached_d(V_S0, S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 C0..C7: FLD ST(i)
    if (esc == 1 && reg == 0) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, rm, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S0, V_S0);
        emit_push_cached_x64(S0, &sl);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 C8..CF: FXCH ST(i)
    if (esc == 1 && reg == 1) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, rm, &sl);
        if (rm != 0) {
            emit_load_cached_d(S0, V_S0, &sl);
            emit_load_cached_d(AD, V_S1, &sl);
            if (tr_x87_resident) {
                res_dyn_xfer(1, S0, V_S1);
                res_dyn_xfer(1, AD, V_S0);
            } else {
                fmov_x_d(S4, V_S1);
                fmov_x_d(S5, V_S0);
                add_reg(1, 0, 0, S1, CTX, S0, 3);
                ldst(0, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
                add_reg(1, 0, 0, S1, CTX, AD, 3);
                ldst(0, 8, S5, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
            }
        }
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 E0 (FCHS) / D9 E1 (FABS)
    if (esc == 1 && (m == 0xE0 || m == 0xE1)) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S4, V_S0);
        movimm(S5, 1ULL << 63);
        if (m == 0xE0)
            logic_reg(1, 2, 0, S4, S4, S5);
        else
            logic_reg(1, 0, 1, S4, S4, S5);
        if (tr_x87_resident) {
            res_dyn_xfer(3, S0, S4);
        } else {
            add_reg(1, 0, 0, S1, CTX, S0, 3);
            ldst(0, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
        }
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // DD C0..C7: FFREE ST(i)
    if (esc == 5 && reg == 0) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        add_imm(0, 0, 0, S0, sr, (u32)rm);
        ubfx(0, S0, S0, 0, 3);
        emit_clear_cached_bit(S0);
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, S0);
        lsl_imm(0, S1, S1, 8);
        logic_reg(0, 0, 1, sr, sr, S1);
        emit_commit_sw();
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // DD D0..DF: FST/FSTP ST(i)
    if (esc == 5 && (reg == 2 || reg == 3)) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        if (rm != 0) {
            emit_load_cached_d(S0, V_S0, &sl);
            add_imm(0, 0, 0, AD, sr, (u32)rm);
            ubfx(0, AD, AD, 0, 3);
            emit_store_cached_d(V_S0, AD);
            movimm(S1, 1);
            var_shift(0, 0, S1, S1, AD);
            lsl_imm(0, S1, S1, 8);
            logic_reg(0, 1, 0, sr, sr, S1);
            if (reg == 2)
                emit_commit_sw();
        }
        if (reg == 3)
            emit_pop_st0(S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // DE D9 (FCOMPP) / DA E9 (FUCOMPP)
    if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) {
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, 1, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        emit_fcom_body(S0, true);
        emit_pop_st0(AD);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // DB E8..F7 (FUCOMI/FCOMI) & DF E8..F7 (FUCOMIP/FCOMIP)
    if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) {
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, rm, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        mrs_fpsr(S1);
        fcmp_d(V_S0, V_S1);
        emit_fpsr_restore_if_changed(S1, S2);
        movimm(S4, 0x20000000u);
        movimm(S1, 0x00000000u);
        csel(0, S4, S1, S4, 4);
        movimm(S1, 0x60000000u);
        csel(0, S4, S1, S4, 0);
        movimm(S1, 0x40000000u);
        csel(0, S4, S1, S4, 6);
        cset(PFR, 7);
        mov_reg(1, AFR, PFR);
        msr_nzcv(S4);
        if (esc == 7)
            emit_pop_st0(S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D8 D0..DF (FCOM/FCOMP ST(i)) and DD E0..EF (FUCOM/FUCOMP ST(i))
    if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) {
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, rm, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        emit_fcom_body(S0, (reg & 1) != 0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D8 / DC / DE register-register binary arithmetic
    if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) {
        SlowList sl = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, rm, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        int dst_phys = (esc == 0) ? S0 : AD;
        bool allow_inexact = x87_allow_inexact_pc53();
        if (allow_inexact)
            mrs_fpsr(S1);
        else
            begin_x87_scalar_arith(false);
        if (esc == 0) {
            switch (reg) {
                case 0: fadd_d(V_S0, V_S0, V_S1); break;
                case 1: fmul_d(V_S0, V_S0, V_S1); break;
                case 4: fsub_d(V_S0, V_S0, V_S1); break;
                case 5: fsub_d(V_S0, V_S1, V_S0); break;
                case 6: fdiv_d(V_S0, V_S0, V_S1); break;
                case 7: fdiv_d(V_S0, V_S1, V_S0); break;
            }
        } else {
            switch (reg) {
                case 0: fadd_d(V_S0, V_S1, V_S0); break;
                case 1: fmul_d(V_S0, V_S1, V_S0); break;
                case 4: fsub_d(V_S0, V_S0, V_S1); break;
                case 5: fsub_d(V_S0, V_S1, V_S0); break;
                case 6: fdiv_d(V_S0, V_S0, V_S1); break;
                case 7: fdiv_d(V_S0, V_S1, V_S0); break;
            }
        }
        if (allow_inexact) {
            emit_fpsr_restore_if_changed(S1, S2);
        } else {
            finish_x87_scalar_arith(&sl, false, false, false);
            commit_arith_status(false, S2);
        }
        emit_store_cached_d(V_S0, dst_phys);
        if (esc == 6)
            emit_pop_st0(S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }
    return false;
}

void emit_x87(const Insn *in) {
    sse_mmx_cache_reset();
    if (!in->rm_reg && mem_kind(in->sub, (in->opc >> 3) & 7) == NONE) {
        emit_stop(in->rip, "x87: reserved memory form");
        return;
    }
    if (tr_is_fp_trap()) {
        if (in->sub == 8)
            call_monitor(in);
        else
            svc(SVC_NM);
        return;
    }
    if (in->rm_reg) {
        if ((tr_x87_resident || x87_nonres_fast()) && try_fast_reg(in))
            return;
        call_monitor(in);
        if (in->sub == 7 && in->opc == 0xE0)
            gpr_write(0, 2, false, S0);
        return;
    }
    int reg = (in->opc >> 3) & 7, kind = mem_kind(in->sub, reg);
    // A pending #MF on a waiting instruction takes precedence over
    // #PF on its operand. The monitor checks #NM first and delivers
    // the exception without looking at S0/AD. Exclude control loads.
    if (kind >= LOAD16 && kind <= LOAD80 && !(in->sub == 1 && reg == 5)) {
        if (!tr_x87_resident)
            ldst(1, 4, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        u32 *no_pending = tr_cc;
        tbz(0, tr_x87_resident ? 8 : S1, 23, 0);
        call_monitor(in);
        *no_pending |= ((u32)(tr_cc - no_pending) & 0x3fffu) << 5;
    }
    // Resident 32-bit fast paths skip upfront V_MEM/addr_reg so addr_prepare([ebp/esp+disp], SXTW, tr_ad_page) applies directly;
    // slow tails still emit V_MEM first for exact #NM > #PF ordering.
    if (tr_x87_resident) {
        Addr dummy_ad = {.base = AD}, dummy_hi = {.base = AD, .imm = 8};
        if ((in->sub == 1 || in->sub == 5) && reg == 0) {
            load_fast_fp(in, in->sub == 1);
            return;
        }
        if (in->sub == 3 && reg == 5) {
            load_m80_fast(in);
            return;
        }
        if (in->sub == 3 && reg == 7) {
            store_m80_fast(in, dummy_ad, dummy_hi);
            return;
        }
        if (in->sub == 1 && (reg == 5 || reg == 7)) {
            fcw_fast(in, dummy_ad, reg == 7);
            return;
        }
        if (in->sub == 5 && reg == 7) { // fnstsw m16
            SlowList sl = {.n = 0};
            add_tbz(&sl, 0, 9, 8);
            Addr fa = addr_prepare(in, 2);
            lsr_imm(0, S0, 8, 16);
            ubfx(0, S1, 8, 0, 3);
            bfi(0, S0, S1, 11, 3);
            ldst(0, 2, S0, fa);
            u32 *done = tr_cc;
            b_rel(0);
            patch_slow(&sl);
            E(0x4F00E400u | V_MEM);
            emit_ad_from_in(in);
            call_monitor(in);
            ldst(0, 2, S0, dummy_ad);
            ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
            mov_reg(0, 8, S3);
            patch_b(done);
            tr_ad_page = ~0ULL;
            return;
        }
        if ((in->sub == 3 || in->sub == 7) && reg == 0) {
            fild_int32_fast(in, in->sub == 7);
            return;
        }
        if ((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) {
            fist_int_fast(in, dummy_ad, in->sub == 7, reg != 2, reg == 1);
            return;
        }
        if (in->sub == 7 && reg == 5) {
            fild_m64_fast(in);
            return;
        }
        if ((in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) {
            fistp_m64_fast(in, dummy_ad, in->sub == 5);
            return;
        }
        if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) {
            store_fast_fp(in, dummy_ad, in->sub == 1, reg == 3);
            return;
        }
        if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) {
            int km = in->sub == 4 ? 0 : in->sub == 0 ? 1 : in->sub == 2 ? 2 : 3;
            arith_mem_fast(in, reg, km);
            return;
        }
    }

    E(0x4F00E400u | V_MEM); // movi v30.16b, #0: TS gives #NM ahead of any fault on the operand
    int r = addr_reg(in);
    if (r != AD)
        mov_reg(1, AD, r);
    Addr a = {.base = AD}, hi = {.base = AD, .imm = 8};
    switch (kind) {
        case LOAD16:
            ldst(1, 2, S0, a);
            break;
        case LOAD32:
            ldst(1, 4, S0, a);
            break;
        case LOAD64:
            ldst(1, 8, S0, a);
            break;
        case LOAD80:
            ldst(1, 8, S0, a);
            ldst(1, 2, S1, hi);
            break;
        case AREA_READ:
        case AREA_WRITE: {
            int bytes = in->sub == 1 ? (in->pfx == 0x66 ? 14 : 28) : (in->pfx == 0x66 ? 94 : 108);
            Addr last = {.base = AD, .imm = bytes - 1};
            ldst(1, 1, S0, a);
            ldst(1, 1, S1, last);
            if (kind == AREA_WRITE) {
                ldst(0, 1, S0, a);
                ldst(0, 1, S1, last);
            }
            break;
        }
        default:
            break;
    }
    if ((tr_x87_resident || x87_nonres_fast()) && (in->sub == 1 || in->sub == 5) && reg == 0) {
        load_fast_fp(in, in->sub == 1);
        return;
    }
    if ((tr_x87_resident || x87_nonres_fast()) && in->sub == 3 && reg == 5) { // fld m80
        load_m80_fast(in);
        return;
    }
    if ((tr_x87_resident || x87_nonres_fast()) && in->sub == 3 && reg == 7) { // fstp m80
        store_m80_fast(in, a, hi);
        return;
    }
    if (in->sub == 1 && (reg == 5 || reg == 7)) { // fldcw / fnstcw
        fcw_fast(in, a, reg == 7);
        return;
    }
    if (in->sub == 5 && reg == 7) { // fnstsw m16
        SlowList sl = {.n = 0};
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
        movimm(S5, 0xC);
        logic_reg(1, 0, 0, S1, S1, S5);
        add_cbz(&sl, 1, 1, S1);
        ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        lsr_imm(0, S0, S3, 16);
        ubfx(0, S1, S3, 0, 3);
        bfi(0, S0, S1, 11, 3);
        ldst(0, 2, S0, a);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        ldst(0, 2, S0, a);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        patch_b(done);
        return;
    }
    if ((tr_x87_resident || x87_nonres_fast()) && (in->sub == 3 || in->sub == 7) && reg == 0) { // fild m32 / m16
        fild_int32_fast(in, in->sub == 7);
        return;
    }
    if ((tr_x87_resident || x87_nonres_fast()) && (in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) { // fisttp / fist / fistp m32 / m16
        fist_int_fast(in, a, in->sub == 7, reg != 2, reg == 1);
        return;
    }
    if (in->sub == 7 && reg == 5) { // fild m64
        fild_m64_fast(in);
        return;
    }
    if ((in->sub == 5 && reg == 1) || (in->sub == 7 && reg == 7)) { // fisttp / fistp m64
        fistp_m64_fast(in, a, in->sub == 5);
        return;
    }
    if ((tr_x87_resident || x87_nonres_fast()) && (in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // fst / fstp m64 / m32
        store_fast_fp(in, a, in->sub == 1, reg == 3);
        return;
    }
    if ((in->sub == 4 && reg != 2 && reg != 3) ||
        (x87_nonres_fast() && (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6))) {
        int km = in->sub == 4 ? 0 : in->sub == 0 ? 1 : in->sub == 2 ? 2 : 3;
        arith_mem_fast(in, reg, km);
        return;
    }
    call_monitor(in);
    if (kind < STORE16) {
        if (tr_x87_resident)
            tr_ad_page = ~0ULL;
        return;
    }
    switch (kind) {
        case STORE16:
            ldst(0, 2, S0, a);
            break;
        case STORE32:
            ldst(0, 4, S0, a);
            break;
        case STORE64:
            ldst(0, 8, S0, a);
            break;
        case STORE80:
            ldst(0, 2, S1, hi);
            ldst(0, 8, S0, a);
            break;
        default:
            break;
    }
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// ---- Static Top Folding (32-bit legacy32 compat, full 8-slot d8..d15 resident pipeline) ----

enum { SYM_UNK = 0, SYM_OCC = 1, SYM_FREE = 2 };

typedef struct {
    u8 cur_top;
    u8 committed_top;
    u8 cur_tags;       // bit p == 1 -> occupied
    u8 cur_tag_known;  // bit p == 1 -> bit p in cur_tags is statically known
    u8 committed_tags;
    u8 committed_tag_known;
    u8 cur_valid;      // bit p == 1 -> d(8+p) holds valid double
    u8 cur_valid_known;
    u8 committed_valid;
    u8 committed_valid_known;
    u8 vreg_map[8];    // logical slot p currently stored in d(8 + vreg_map[p])
    bool s3_pg_valid;
    u32 s3_pg;
    bool s2_valid;
    u8 s2_base;
    u32 s2_bias;
    bool ea_valid[2];  // [0]=S5, [1]=AD cached [base + index<<scale]
    u8 ea_base[2];
    u8 ea_index[2];
    u8 ea_scale[2];
    u8 ea_next;
} X87FoldState;

static inline bool x87_fold_insn_may_trap(const Insn *in) {
    if (in->op == OP_X87)
        return !in->rm_reg;
    return in->memop || in->op == OP_PUSH || in->op == OP_POP;
}

static bool int_insn_fold_safe(const Insn *in) {
    if (!(tr_x87_fold_mask & 1u))
        return false;
    switch (in->op) {
        case OP_NOP: case OP_ALU: case OP_INCDEC: case OP_MOV: case OP_LEA:
        case OP_MOVZX: case OP_MOVSX: case OP_PUSH: case OP_POP:
        case OP_SHIFT: case OP_SHD: case OP_NEG: case OP_NOT: case OP_IMUL:
        case OP_CMOV: case OP_SETCC: case OP_BT: case OP_BSF: case OP_BSR:
        case OP_BSWAP: case OP_CBW: case OP_CWD: case OP_CLC: case OP_STC:
        case OP_CMC: case OP_CLD: case OP_STD: case OP_MOVBE:
            return true;
        default:
            return false;
    }
}

static bool x87_insn_foldable(const Insn *in) {
    if (in->op != OP_X87)
        return false;
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7;
        if (esc == 8) return true; // FWAIT
        if (esc == 7 && m == 0xE0) return true; // FNSTSW AX
        if (esc == 1 && m == 0xD0) return true; // FNOP
        if (esc == 1 && m >= 0xE8 && m <= 0xEE) return true; // FLD1..FLDZ
        if (esc == 1 && m == 0xE4) return (tr_x87_fold_mask & 4u) != 0; // FTST
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) return true; // FDECSTP/FINCSTP
        if (esc == 1 && (m == 0xFA || m == 0xFC)) return true; // FSQRT/FRNDINT
        if (esc == 1 && reg == 0) return true; // FLD ST(i)
        if (esc == 1 && reg == 1) return true; // FXCH ST(i)
        if (esc == 1 && (m == 0xE0 || m == 0xE1)) return true; // FCHS/FABS
        if (esc == 5 && reg == 0) return true; // FFREE ST(i)
        if (esc == 5 && (reg == 2 || reg == 3)) return true; // FST/FSTP ST(i)
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) return (tr_x87_fold_mask & 4u) != 0; // FCOMPP/FUCOMPP
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) return (tr_x87_fold_mask & 4u) != 0; // FCOMI*
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) return (tr_x87_fold_mask & 4u) != 0; // FCOM*
        if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) return true; // bin arith
        return false;
    }
    if (!(tr_x87_fold_mask & 2u))
        return false;
    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 1 || in->sub == 5) && reg == 0) return true; // FLD m32/m64
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) return true; // FST/FSTP m64/m32
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) return true; // mem arith/cmp
    if ((in->sub == 3 || in->sub == 7) && reg == 0) return true; // FILD m32/m16
    if ((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) return true; // FISTTP/FIST/FISTP m32/m16
    if ((in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) return true; // FISTP/FISTTP m64 (_ftol2_sse / SSE3)
    if (in->sub == 1 && (reg == 5 || reg == 7)) return true; // FLDCW/FNSTCW
    if (in->sub == 5 && reg == 7) return true; // FNSTSW m16
    return false;
}

static void xf_sync_regs(X87FoldState *xf) {
    u8 todo = xf->cur_tags & xf->cur_tag_known;
    for (int p = 0; p < 8; p++) {
        if (!(xf->cur_tag_known & (1u << p)) && xf->vreg_map[p] != p)
            todo |= (u8)(1u << p);
    }
    for (int p = 0; p < 8; p++) {
        if ((todo & (1u << p)) && xf->vreg_map[p] == p)
            todo &= (u8)~(1u << p);
    }
    u8 cur_src[8];
    memcpy(cur_src, xf->vreg_map, 8);
    while (todo) {
        int progressed = 0;
        for (int p = 0; p < 8; p++) {
            if (!(todo & (1u << p)))
                continue;
            bool needed_by_other = false;
            for (int q = 0; q < 8; q++) {
                if (q != p && (todo & (1u << q)) && cur_src[q] == p) {
                    needed_by_other = true;
                    break;
                }
            }
            if (!needed_by_other) {
                fmov_d(8 + p, 8 + cur_src[p]);
                todo &= (u8)~(1u << p);
                progressed = 1;
            }
        }
        if (!progressed) {
            int p = __builtin_ctz(todo);
            fmov_d(V_S0, 8 + p);
            int dst = p;
            for (;;) {
                int src = cur_src[dst];
                if (src == p) {
                    fmov_d(8 + dst, V_S0);
                    todo &= (u8)~(1u << dst);
                    break;
                }
                fmov_d(8 + dst, 8 + src);
                todo &= (u8)~(1u << dst);
                dst = src;
            }
        }
    }
    for (int p = 0; p < 8; p++)
        xf->vreg_map[p] = (u8)p;
}

static void xf_sync_w8_w9(X87FoldState *xf) {
    if (xf->cur_top != xf->committed_top) {
        u32 enc;
        u32 diff = (u32)(xf->cur_top ^ xf->committed_top);
        if (xf->cur_top == 0) {
            bfi(0, 8, XZR, 0, 3);
        } else if (diff && logimm(diff, 0, &enc)) {
            E(0x12000000u | (2u << 29) | enc | (8u << 5) | 8u); // eor w8, w8, #top_diff
        } else {
            movimm(S1, xf->cur_top);
            bfi(0, 8, S1, 0, 3);
        }
        xf->committed_top = xf->cur_top;
    }
    u8 tset = (xf->cur_tags & xf->cur_tag_known) & (u8)~(xf->committed_tags & xf->committed_tag_known);
    u8 tclr = ((u8)~xf->cur_tags & xf->cur_tag_known) & (u8)~((u8)~xf->committed_tags & xf->committed_tag_known);
    if (tset) {
        emit_logic_imm32(1, 8, 8, (u32)tset << 8);
        xf->committed_tags |= tset;
        xf->committed_tag_known |= tset;
    }
    if (tclr) {
        emit_bic_imm32(8, 8, (u32)tclr << 8);
        xf->committed_tags &= (u8)~tclr;
        xf->committed_tag_known |= tclr;
    }
    u8 vset = (xf->cur_valid & xf->cur_valid_known) & (u8)~(xf->committed_valid & xf->committed_valid_known);
    u8 vclr = ((u8)~xf->cur_valid & xf->cur_valid_known) & (u8)~((u8)~xf->committed_valid & xf->committed_valid_known);
    if (vset) {
        emit_logic_imm32(1, 9, 9, vset);
        xf->committed_valid |= vset;
        xf->committed_valid_known |= vset;
    }
    if (vclr) {
        emit_bic_imm32(9, 9, vclr);
        xf->committed_valid &= (u8)~vclr;
        xf->committed_valid_known |= vclr;
    }
}

typedef struct {
    int end;
    int x87_count;
    u8 spec_top;
    u8 req_one;
    u8 req_zero;
    u8 req_valid;
} X87FoldPlan;

static bool x87_dry_run_step(const Insn *in, int *top, u8 sym[8], u8 entry_req[8], u8 *entry_valid) {
    u8 t = (u8)*top;
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0) || (esc == 7 && m == 0xE0))
            return true;
        if (esc == 1 && m >= 0xE8 && m <= 0xEE) { // FLD1..FLDZ
            u8 nt = (u8)((t + 7) & 7);
            if (sym[nt] == SYM_OCC) return false;
            if (sym[nt] == SYM_UNK) entry_req[nt] = 2;
            sym[nt] = SYM_OCC;
            *top = nt;
            return true;
        }
        if (esc == 1 && reg == 0) { // FLD ST(i)
            u8 s = (u8)((t + rm) & 7);
            if (sym[s] == SYM_FREE) return false;
            if (sym[s] == SYM_UNK) { sym[s] = SYM_OCC; entry_req[s] = 1; *entry_valid |= (u8)(1u << s); }
            u8 nt = (u8)((t + 7) & 7);
            if (sym[nt] == SYM_OCC) return false;
            if (sym[nt] == SYM_UNK) entry_req[nt] = 2;
            sym[nt] = SYM_OCC;
            *top = nt;
            return true;
        }
        if (esc == 1 && reg == 1) { // FXCH ST(i)
            u8 s = (u8)((t + rm) & 7);
            if (sym[t] == SYM_FREE || sym[s] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            if (sym[s] == SYM_UNK) { sym[s] = SYM_OCC; entry_req[s] = 1; *entry_valid |= (u8)(1u << s); }
            return true;
        }
        if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xE4 || m == 0xFA || m == 0xFC)) {
            if (sym[t] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            return true;
        }
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) {
            *top = (t + (m == 0xF7 ? 1 : 7)) & 7;
            return true;
        }
        if (esc == 5 && reg == 0) { // FFREE ST(i)
            u8 s = (u8)((t + rm) & 7);
            sym[s] = SYM_FREE;
            return true;
        }
        if (esc == 5 && (reg == 2 || reg == 3)) { // FST/FSTP ST(i)
            if (sym[t] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            u8 d = (u8)((t + rm) & 7);
            sym[d] = SYM_OCC;
            if (reg == 3) {
                sym[t] = SYM_FREE;
                *top = (t + 1) & 7;
            }
            return true;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) { // FCOMPP/FUCOMPP
            u8 p1 = (u8)((t + 1) & 7);
            if (sym[t] == SYM_FREE || sym[p1] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            if (sym[p1] == SYM_UNK) { sym[p1] = SYM_OCC; entry_req[p1] = 1; *entry_valid |= (u8)(1u << p1); }
            sym[t] = SYM_FREE;
            sym[p1] = SYM_FREE;
            *top = (t + 2) & 7;
            return true;
        }
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) { // FCOMI*
            u8 s = (u8)((t + rm) & 7);
            if (sym[t] == SYM_FREE || sym[s] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            if (sym[s] == SYM_UNK) { sym[s] = SYM_OCC; entry_req[s] = 1; *entry_valid |= (u8)(1u << s); }
            if (esc == 7) {
                sym[t] = SYM_FREE;
                *top = (t + 1) & 7;
            }
            return true;
        }
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) { // FCOM*
            u8 s = (u8)((t + rm) & 7);
            if (sym[t] == SYM_FREE || sym[s] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            if (sym[s] == SYM_UNK) { sym[s] = SYM_OCC; entry_req[s] = 1; *entry_valid |= (u8)(1u << s); }
            if (reg & 1) {
                sym[t] = SYM_FREE;
                *top = (t + 1) & 7;
            }
            return true;
        }
        if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) {
            u8 s = (u8)((t + rm) & 7);
            if (sym[t] == SYM_FREE || sym[s] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            if (sym[s] == SYM_UNK) { sym[s] = SYM_OCC; entry_req[s] = 1; *entry_valid |= (u8)(1u << s); }
            if (esc == 6) {
                sym[t] = SYM_FREE;
                *top = (t + 1) & 7;
            }
            return true;
        }
        return false;
    }
    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 1 || in->sub == 5) && reg == 0) { // FLD mem
        u8 nt = (u8)((t + 7) & 7);
        if (sym[nt] == SYM_OCC) return false;
        if (sym[nt] == SYM_UNK) entry_req[nt] = 2;
        sym[nt] = SYM_OCC;
        *top = nt;
        return true;
    }
    if ((in->sub == 3 || in->sub == 7) && reg == 0) { // FILD m32/m16
        u8 nt = (u8)((t + 7) & 7);
        if (sym[nt] == SYM_OCC) return false;
        if (sym[nt] == SYM_UNK) entry_req[nt] = 2;
        sym[nt] = SYM_OCC;
        *top = nt;
        return true;
    }
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // FST/FSTP mem
        if (sym[t] == SYM_FREE) return false;
        if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
        if (reg == 3) {
            sym[t] = SYM_FREE;
            *top = (t + 1) & 7;
        }
        return true;
    }
    if (((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) ||
        (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) { // FIST/FISTP/FISTTP
        if (sym[t] == SYM_FREE) return false;
        if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
        if (reg == 1 || reg == 3 || reg == 7) {
            sym[t] = SYM_FREE;
            *top = (t + 1) & 7;
        }
        return true;
    }
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) { // arith/cmp mem
        if (sym[t] == SYM_FREE) return false;
        if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
        if (reg == 3) {
            sym[t] = SYM_FREE;
            *top = (t + 1) & 7;
        }
        return true;
    }
    return true; // FLDCW/FNSTCW/FNSTSW m16
}

static inline bool is_ctrl_x87(const Insn *in) {
    if (in->rm_reg)
        return in->sub == 8 || (in->sub == 1 && in->opc == 0xD0) || (in->sub == 7 && in->opc == 0xE0);
    int reg = (in->opc >> 3) & 7;
    return (in->sub == 1 && (reg == 5 || reg == 7)) || (in->sub == 5 && reg == 7);
}

static bool build_x87_fold_plan_ex(const Insn *list, int idx, int count, const bool *is_target,
                                    int min_x87, bool disallow_fldcw, int max_lookahead, X87FoldPlan *plan) {
    if (idx >= count || list[idx].op != OP_X87 || !x87_insn_foldable(&list[idx]) || is_ctrl_x87(&list[idx]))
        return false;
    int win = max_lookahead <= 0 ? 384 : (max_lookahead > 512 ? 512 : max_lookahead);
    int limit = count < idx + win ? count : idx + win;
    int last_x87 = idx;
    int x87_cnt = 0;
    int useful_cnt = 0;
    int rel_depth = 0;
    int max_needed = 0;
    int step_max[512];

    for (int k = idx; k < limit; k++) {
        if (k > idx && is_target && is_target[k])
            break;
        if (list[k].op == OP_X87) {
            if (!x87_insn_foldable(&list[k]))
                break;
            if (disallow_fldcw && !list[k].rm_reg && list[k].sub == 1 && ((list[k].opc >> 3) & 7) == 5)
                break;
            x87_cnt++;
            if (!is_ctrl_x87(&list[k]))
                useful_cnt++;
            last_x87 = k;
            const Insn *in = &list[k];
            if (in->rm_reg) {
                int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
                if (esc == 1 && reg == 0) {
                    int n = -rel_depth + rm + 1;
                    if (n > max_needed) max_needed = n;
                    rel_depth++;
                } else if (esc == 1 && m >= 0xE8 && m <= 0xEE) {
                    rel_depth++;
                } else if (esc == 1 && reg == 1) {
                    int n = -rel_depth + rm + 1;
                    if (n > max_needed) max_needed = n;
                } else if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xE4 || m == 0xFA || m == 0xFC)) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                } else if (esc == 1 && (m == 0xF6 || m == 0xF7)) {
                    rel_depth += (m == 0xF7 ? -1 : 1);
                } else if (esc == 5 && (reg == 2 || reg == 3)) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg == 3) rel_depth--;
                } else if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) {
                    int n = -rel_depth + 2;
                    if (n > max_needed) max_needed = n;
                    rel_depth -= 2;
                } else if (((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) ||
                           (esc == 0 && (reg == 2 || reg == 3)) ||
                           (esc == 5 && (reg == 4 || reg == 5)) ||
                           ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4))) {
                    int n = -rel_depth + rm + 1;
                    if (n > max_needed) max_needed = n;
                    if (esc == 6 || esc == 7 || (esc == 0 && reg == 3) || (esc == 5 && reg == 5))
                        rel_depth--;
                }
            } else {
                int reg = (in->opc >> 3) & 7;
                if (((in->sub == 1 || in->sub == 5) && reg == 0) || ((in->sub == 3 || in->sub == 7) && reg == 0)) {
                    rel_depth++;
                } else if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg == 3) rel_depth--;
                } else if (((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) ||
                           (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg == 1 || reg == 3 || reg == 7) rel_depth--;
                } else if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg == 3) rel_depth--;
                }
            }
            step_max[k - idx] = max_needed;
        } else if (!int_insn_fold_safe(&list[k])) {
            break;
        } else {
            step_max[k - idx] = max_needed;
        }
    }
    if (x87_cnt < min_x87 || useful_cnt < min_x87)
        return false;

    int cand_end = last_x87 + 1;
    if (max_needed > 8) {
        int px = 0, upx = 0, plast = idx;
        for (int k = idx; k < cand_end; k++) {
            if (step_max[k - idx] > 8)
                break;
            if (list[k].op == OP_X87) {
                px++;
                if (!is_ctrl_x87(&list[k]))
                    upx++;
                plast = k;
            }
        }
        if (px < min_x87 || upx < min_x87)
            return false;
        cand_end = plast + 1;
        max_needed = step_max[plast - idx];
    }

    u8 spec_top = (u8)((8 - (max_needed & 7)) & 7);
    u8 sym[8], entry_req[8], entry_valid;
    int valid_end, valid_x87, valid_useful;
    for (;;) {
        int top = spec_top;
        memset(sym, 0, sizeof(sym));
        memset(entry_req, 0, sizeof(entry_req));
        entry_valid = 0;
        valid_end = idx;
        valid_x87 = 0;
        valid_useful = 0;
        for (int k = idx; k < cand_end; k++) {
            if (list[k].op == OP_X87) {
                if (!x87_dry_run_step(&list[k], &top, sym, entry_req, &entry_valid))
                    break;
                valid_x87++;
                if (!is_ctrl_x87(&list[k]))
                    valid_useful++;
                valid_end = k + 1;
            }
        }
        if (valid_x87 < min_x87 || valid_useful < min_x87)
            return false;
        u8 trimmed_top = (u8)((8 - (step_max[valid_end - 1 - idx] & 7)) & 7);
        if (trimmed_top == spec_top)
            break;
        spec_top = trimmed_top;
        cand_end = valid_end;
    }

    plan->end = valid_end;
    plan->x87_count = valid_x87;
    plan->spec_top = spec_top;
    plan->req_one = 0;
    plan->req_zero = 0;
    plan->req_valid = entry_valid;
    for (int p = 0; p < 8; p++) {
        if (entry_req[p] == 1)
            plan->req_one |= (u8)(1u << p);
        else if (entry_req[p] == 2)
            plan->req_zero |= (u8)(1u << p);
    }
    return true;
}

static bool build_x87_fold_plan_at_top(const Insn *list, int idx, int end, u8 spec_top,
                                         int x87_count, X87FoldPlan *out) {
    int top = spec_top;
    u8 sym[8] = {0}, entry_req[8] = {0}, entry_valid = 0;
    for (int k = idx; k < end; k++) {
        if (list[k].op == OP_X87) {
            if (!x87_dry_run_step(&list[k], &top, sym, entry_req, &entry_valid))
                return false;
        }
    }
    out->end = end;
    out->x87_count = x87_count;
    out->spec_top = spec_top;
    out->req_one = 0;
    out->req_zero = 0;
    out->req_valid = entry_valid;
    for (int p = 0; p < 8; p++) {
        if (entry_req[p] == 1)
            out->req_one |= (u8)(1u << p);
        else if (entry_req[p] == 2)
            out->req_zero |= (u8)(1u << p);
    }
    return true;
}

static inline bool build_x87_fold_plan(const Insn *list, int idx, int count, const bool *is_target,
                                         int max_lookahead, X87FoldPlan *plan) {
    // The guard is hoisted to the start of the span. FLDCW changes
    // precision, rounding and exception masks, so end the span there.
    return build_x87_fold_plan_ex(list, idx, count, is_target, 2, true, max_lookahead, plan);
}

static inline int xf_d(const X87FoldState *xf, int i) {
    u8 p = (u8)((xf->cur_top + i) & 7);
    return 8 + xf->vreg_map[p];
}

static inline bool x87_disp_fits_arm_imm(i64 disp, int acc) {
    u32 s = acc == 8 ? 3u : (acc == 4 ? 2u : 1u);
    return (disp >= 0 && !(disp & (acc - 1)) && (disp >> s) < 4096) ||
           (disp >= -256 && disp < 256);
}

static Addr x87_fold_addr(const Insn *in, int acc, X87FoldState *xf) {
    if (tr_compat && !in->addr16 && !in->riprel && in->seg == 0) {
        if (in->no_base && in->no_index) {
            u32 target = (u32)in->disp;
            bool aligned = (target & (u32)(acc - 1)) == 0;
            u32 span = aligned ? ((u32)acc << 12) : 256u; // ARM64 ldr/str uimm12 reaches 4096 * acc (32KB for double)
            u32 cur_off = (xf->s3_pg_valid && target >= xf->s3_pg) ? (target - xf->s3_pg) : ~0u;
            bool cur_ok = xf->s3_pg_valid && target >= xf->s3_pg &&
                          (cur_off < 256u || (aligned && cur_off < span && (cur_off & (u32)(acc - 1)) == 0));
            if (!cur_ok) {
                u32 mask = aligned ? ~(span - 1u) : ~0xfffu;
                u32 base = target & mask;
                u32 off = target - base;
                if (aligned || off < 256u) {
                    movimm(S3, base);
                    xf->s3_pg_valid = true;
                    xf->s3_pg = base;
                    cur_off = off;
                    cur_ok = true;
                }
            }
            if (cur_ok)
                return (Addr){.base = S3, .imm = (i64)cur_off};
        } else if (!in->no_base && in->no_index && in->base < 16 && in->disp < -256) {
            if (xf->s2_valid && xf->s2_base == in->base) {
                i64 rel = in->disp + (i64)xf->s2_bias;
                if (x87_disp_fits_arm_imm(rel, acc))
                    return (Addr){.base = S2, .imm = rel};
            }
            u64 neg = (u64)(-in->disp);
            u64 bias_pages = (neg + 0xfffULL) >> 12;
            if (bias_pages >= 1 && bias_pages < 4096) {
                u32 bias = (u32)(bias_pages << 12);
                i64 rel = in->disp + (i64)bias;
                if (x87_disp_fits_arm_imm(rel, acc)) {
                    // Use 64-bit SUB so (xBase - bias) + (bias + disp) matches 64-bit base + sext(disp) for any xBase.
                    add_imm_lsl12(1, 1, 0, S2, in->base, (u32)bias_pages);
                    xf->s2_valid = true;
                    xf->s2_base = in->base;
                    xf->s2_bias = bias;
                    return (Addr){.base = S2, .imm = rel};
                }
            }
        } else if (!in->no_base && !in->no_index && in->base < 16 && in->index < 16 &&
                   x87_disp_fits_arm_imm(in->disp, acc)) {
            for (int s = 0; s < 2; s++) {
                if (xf->ea_valid[s] && xf->ea_base[s] == in->base &&
                    xf->ea_index[s] == in->index && xf->ea_scale[s] == in->scale) {
                    return (Addr){.base = (s == 0 ? S5 : AD), .imm = in->disp};
                }
            }
            int s = !xf->ea_valid[0] ? 0 : (!xf->ea_valid[1] ? 1 : (int)(xf->ea_next & 1u));
            if (xf->ea_valid[0] && xf->ea_valid[1])
                xf->ea_next ^= 1u;
            int rd = (s == 0) ? S5 : AD;
            add_reg(0, 0, 0, rd, in->base, in->index, in->scale);
            if (rd == AD)
                tr_ad_page = ~0ULL;
            xf->ea_valid[s] = true;
            xf->ea_base[s] = in->base;
            xf->ea_index[s] = in->index;
            xf->ea_scale[s] = in->scale;
            return (Addr){.base = rd, .imm = in->disp};
        }
    }
    xf->ea_valid[1] = false; // addr_prepare may overwrite AD
    return addr_prepare(in, acc);
}

static inline bool x87_fcom_nzcv_dead(const Insn *list, int k, int end, const u8 *live_after) {
    if (!live_after)
        return false;
    if (!(live_after[k] & F_NZCV))
        return true;
    // x86_decode tags all OP_X87 with in->reads = F_ARITH; scan forward past fault-free reg x87 ops
    // (FWAIT/FNOP/FNSTSW AX/FLD/FXCH/FST/FSTP reg) to observe true post-x87 NZCV liveness (e.g. TEST AH / SAHF).
    for (int j = k + 1; j < end; j++) {
        const Insn *nj = &list[j];
        if (nj->op == OP_X87 && nj->rm_reg) {
            int esc = nj->sub, m = nj->opc, reg = (m >> 3) & 7;
            if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) // FCOMI* overwrites F_NZCV
                return true;
            if ((esc == 8) || (esc == 1 && m == 0xD0) || (esc == 7 && m == 0xE0) ||
                (esc == 5 && (reg == 2 || reg == 3)) ||
                (esc == 1 && (reg == 0 || reg == 1))) {
                if (!(live_after[j] & F_NZCV))
                    return true;
                continue;
            }
        }
        break;
    }
    return false;
}

static void emit_x87_folded_insn(const Insn *in, X87FoldState *xf, bool preserve_nzcv) {
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0))
            return;
        if (esc == 7 && m == 0xE0) { // FNSTSW AX (always reflect xf->cur_top directly)
            lsr_imm(0, S0, 8, 16);
            if (xf->cur_top == 0) {
                bfi(0, S0, XZR, 11, 3);
            } else {
                movimm(S1, xf->cur_top);
                bfi(0, S0, S1, 11, 3);
            }
            gpr_write(0, 2, false, S0);
            return;
        }
        if (esc == 1 && m >= 0xE8 && m <= 0xEE) { // FLD1..FLDZ
            static const u64 kconsts[7] = {
                0x3FF0000000000000ULL, 0x400A934F0979A371ULL, 0x3FF71547652B82FEULL,
                0x400921FB54442D18ULL, 0x3FD34413509F79FFULL, 0x3FE62E42FEFA39EFULL,
                0x0000000000000000ULL,
            };
            u8 nt = (u8)((xf->cur_top + 7) & 7);
            if (m == 0xEE) {
                fmov_d_x(8 + xf->vreg_map[nt], XZR);
            } else {
                movimm(S0, kconsts[m - 0xE8]);
                fmov_d_x(8 + xf->vreg_map[nt], S0);
            }
            xf->cur_top = nt;
            xf->cur_tags |= (u8)(1u << nt);
            xf->cur_tag_known |= (u8)(1u << nt);
            xf->cur_valid |= (u8)(1u << nt);
            xf->cur_valid_known |= (u8)(1u << nt);
            return;
        }
        if (esc == 1 && reg == 0) { // FLD ST(i)
            int dsrc = xf_d(xf, rm);
            u8 nt = (u8)((xf->cur_top + 7) & 7);
            fmov_d(8 + xf->vreg_map[nt], dsrc);
            xf->cur_top = nt;
            xf->cur_tags |= (u8)(1u << nt);
            xf->cur_tag_known |= (u8)(1u << nt);
            xf->cur_valid |= (u8)(1u << nt);
            xf->cur_valid_known |= (u8)(1u << nt);
            return;
        }
        if (esc == 1 && reg == 1) { // FXCH ST(i) -> pure compile-time remap (0 ARM64 insns!)
            if (rm != 0) {
                u8 p0 = xf->cur_top, pi = (u8)((xf->cur_top + rm) & 7);
                u8 tmp = xf->vreg_map[p0];
                xf->vreg_map[p0] = xf->vreg_map[pi];
                xf->vreg_map[pi] = tmp;
            }
            return;
        }
        if (esc == 1 && (m == 0xE0 || m == 0xE1)) { // FCHS / FABS
            int d0 = xf_d(xf, 0);
            if (m == 0xE0)
                fneg_d(d0, d0);
            else
                fabs_d(d0, d0);
            return;
        }
        if (esc == 1 && (m == 0xFA || m == 0xFC)) { // FSQRT / FRNDINT
            int d0 = xf_d(xf, 0);
            if (m == 0xFA) {
                mrs_fpsr(S1);
                fsqrt_d(d0, d0);
                emit_fpsr_restore_if_changed(S1, S4);
            } else {
                xf->s2_valid = false;
                xf->ea_valid[0] = false;
                emit_fcw_round_dispatch_reg(2, d0);
            }
            return;
        }
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) {
            xf->cur_top = (u8)((xf->cur_top + (m == 0xF7 ? 1 : 7)) & 7);
            return;
        }
        if (esc == 5 && reg == 0) { // FFREE ST(i)
            u8 p = (u8)((xf->cur_top + rm) & 7);
            xf->cur_tags &= (u8)~(1u << p);
            xf->cur_tag_known |= (u8)(1u << p);
            xf->cur_valid &= (u8)~(1u << p);
            xf->cur_valid_known |= (u8)(1u << p);
            return;
        }
        if (esc == 5 && (reg == 2 || reg == 3)) { // FST / FSTP ST(i)
            int d0 = xf_d(xf, 0);
            if (rm != 0) {
                u8 pi = (u8)((xf->cur_top + rm) & 7);
                fmov_d(8 + xf->vreg_map[pi], d0);
                xf->cur_tags |= (u8)(1u << pi);
                xf->cur_tag_known |= (u8)(1u << pi);
                xf->cur_valid |= (u8)(1u << pi);
                xf->cur_valid_known |= (u8)(1u << pi);
            }
            if (reg == 3) {
                u8 p0 = xf->cur_top;
                xf->cur_tags &= (u8)~(1u << p0);
                xf->cur_tag_known |= (u8)(1u << p0);
                xf->cur_valid &= (u8)~(1u << p0);
                xf->cur_valid_known |= (u8)(1u << p0);
                xf->cur_top = (u8)((p0 + 1) & 7);
            }
            return;
        }
        if (esc == 1 && m == 0xE4) { // FTST
            int d0 = xf_d(xf, 0);
            fmov_d_x(V_S1, XZR);
            xf->s2_valid = false;
            emit_fcom_body_regs(xf->cur_top, d0, V_S1, false, preserve_nzcv);
            return;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) { // FCOMPP / FUCOMPP
            int d0 = xf_d(xf, 0), d1 = xf_d(xf, 1);
            xf->s2_valid = false;
            emit_fcom_body_regs(xf->cur_top, d0, d1, false, preserve_nzcv);
            u8 p0 = xf->cur_top, p1 = (u8)((p0 + 1) & 7);
            xf->cur_tags &= (u8)~((1u << p0) | (1u << p1));
            xf->cur_tag_known |= (u8)((1u << p0) | (1u << p1));
            xf->cur_valid &= (u8)~((1u << p0) | (1u << p1));
            xf->cur_valid_known |= (u8)((1u << p0) | (1u << p1));
            xf->cur_top = (u8)((p0 + 2) & 7);
            return;
        }
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) { // FCOMI*
            int d0 = xf_d(xf, 0), di = xf_d(xf, rm);
            mrs_fpsr(S1);
            fcmp_d(d0, di);
            emit_fpsr_restore_if_changed(S1, S4);
            movimm(S4, 0x20000000u);
            movimm(S1, 0x00000000u);
            csel(0, S4, S1, S4, 4);
            movimm(S1, 0x60000000u);
            csel(0, S4, S1, S4, 0);
            movimm(S1, 0x40000000u);
            csel(0, S4, S1, S4, 6);
            cset(PFR, 7);
            mov_reg(1, AFR, PFR);
            msr_nzcv(S4);
            if (esc == 7) {
                u8 p0 = xf->cur_top;
                xf->cur_tags &= (u8)~(1u << p0);
                xf->cur_tag_known |= (u8)(1u << p0);
                xf->cur_valid &= (u8)~(1u << p0);
                xf->cur_valid_known |= (u8)(1u << p0);
                xf->cur_top = (u8)((p0 + 1) & 7);
            }
            return;
        }
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) { // FCOM*
            int d0 = xf_d(xf, 0), di = xf_d(xf, rm);
            xf->s2_valid = false;
            emit_fcom_body_regs(xf->cur_top, d0, di, false, preserve_nzcv);
            if (reg & 1) {
                u8 p0 = xf->cur_top;
                xf->cur_tags &= (u8)~(1u << p0);
                xf->cur_tag_known |= (u8)(1u << p0);
                xf->cur_valid &= (u8)~(1u << p0);
                xf->cur_valid_known |= (u8)(1u << p0);
                xf->cur_top = (u8)((p0 + 1) & 7);
            }
            return;
        }
        // D8 / DC / DE register-register binary arithmetic -> 1 native ARM64 FP instruction!
        int d0 = xf_d(xf, 0), di = xf_d(xf, rm), dd = (esc == 0) ? d0 : di;
        mrs_fpsr(S1);
        if (esc == 0) {
            switch (reg) {
                case 0: fadd_d(dd, d0, di); break;
                case 1: fmul_d(dd, d0, di); break;
                case 4: fsub_d(dd, d0, di); break;
                case 5: fsub_d(dd, di, d0); break;
                case 6: fdiv_d(dd, d0, di); break;
                case 7: fdiv_d(dd, di, d0); break;
            }
        } else {
            switch (reg) {
                case 0: fadd_d(dd, di, d0); break;
                case 1: fmul_d(dd, di, d0); break;
                case 4: fsub_d(dd, d0, di); break;
                case 5: fsub_d(dd, di, d0); break;
                case 6: fdiv_d(dd, d0, di); break;
                case 7: fdiv_d(dd, di, d0); break;
            }
        }
        emit_fpsr_restore_if_changed(S1, S4);
        if (esc == 6) {
            u8 p0 = xf->cur_top;
            xf->cur_tags &= (u8)~(1u << p0);
            xf->cur_tag_known |= (u8)(1u << p0);
            xf->cur_valid &= (u8)~(1u << p0);
            xf->cur_valid_known |= (u8)(1u << p0);
            xf->cur_top = (u8)((p0 + 1) & 7);
        }
        return;
    }

    int reg = (in->opc >> 3) & 7;

    if ((in->sub == 1 || in->sub == 5) && reg == 0) { // FLD m32 / m64
        bool is32 = in->sub == 1;
        Addr a = x87_fold_addr(in, is32 ? 4 : 8, xf);
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        int dt = 8 + xf->vreg_map[nt];
        if (is32) {
            x87_vldst(2, true, V_S0, a);
            mrs_fpsr(S1);
            fcvt_d_s(dt, V_S0);
            emit_fpsr_restore_if_changed(S1, S4);
        } else {
            x87_vldst(3, true, dt, a);
        }
        xf->cur_top = nt;
        xf->cur_tags |= (u8)(1u << nt);
        xf->cur_tag_known |= (u8)(1u << nt);
        xf->cur_valid |= (u8)(1u << nt);
        xf->cur_valid_known |= (u8)(1u << nt);
        return;
    }
    if ((in->sub == 3 || in->sub == 7) && reg == 0) { // FILD m32 / m16
        bool is16 = in->sub == 7;
        Addr a = x87_fold_addr(in, is16 ? 2 : 4, xf);
        ldst(1, is16 ? 2 : 4, S0, a);
        if (is16)
            sbfx(0, S0, S0, 0, 16);
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        scvtf_d_w(8 + xf->vreg_map[nt], S0);
        xf->cur_top = nt;
        xf->cur_tags |= (u8)(1u << nt);
        xf->cur_tag_known |= (u8)(1u << nt);
        xf->cur_valid |= (u8)(1u << nt);
        xf->cur_valid_known |= (u8)(1u << nt);
        return;
    }
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // FST / FSTP m64 / m32
        bool is32 = in->sub == 1;
        Addr a = x87_fold_addr(in, is32 ? 4 : 8, xf);
        int d0 = xf_d(xf, 0);
        if (is32) {
            mrs_fpsr(S1);
            fcvt_s_d(V_S0, d0);
            emit_fpsr_restore_if_changed(S1, S4);
            x87_vldst(2, false, V_S0, a);
        } else {
            x87_vldst(3, false, d0, a);
        }
        if (reg == 3) {
            u8 p0 = xf->cur_top;
            xf->cur_tags &= (u8)~(1u << p0);
            xf->cur_tag_known |= (u8)(1u << p0);
            xf->cur_valid &= (u8)~(1u << p0);
            xf->cur_valid_known |= (u8)(1u << p0);
            xf->cur_top = (u8)((p0 + 1) & 7);
        }
        return;
    }
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) { // mem arith & cmp
        int km = in->sub == 4 ? 0 : in->sub == 0 ? 1 : in->sub == 2 ? 2 : 3;
        int acc = km == 0 ? 8 : km == 3 ? 2 : 4;
        Addr a = x87_fold_addr(in, acc, xf);
        if (km == 0) {
            x87_vldst(3, true, V_S1, a);
        } else if (km == 1) {
            x87_vldst(2, true, V_S1, a);
            mrs_fpsr(S1);
            fcvt_d_s(V_S1, V_S1);
            emit_fpsr_restore_if_changed(S1, S4);
        } else {
            ldst(1, acc, S0, a);
            if (km == 3)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(V_S1, S0);
        }
        int d0 = xf_d(xf, 0);
        if (reg == 2 || reg == 3) {
            xf->s2_valid = false;
            emit_fcom_body_regs(xf->cur_top, d0, V_S1, false, preserve_nzcv);
            if (reg == 3) {
                u8 p0 = xf->cur_top;
                xf->cur_tags &= (u8)~(1u << p0);
                xf->cur_tag_known |= (u8)(1u << p0);
                xf->cur_valid &= (u8)~(1u << p0);
                xf->cur_valid_known |= (u8)(1u << p0);
                xf->cur_top = (u8)((p0 + 1) & 7);
            }
        } else {
            mrs_fpsr(S1);
            switch (reg) {
                case 0: fadd_d(d0, d0, V_S1); break;
                case 1: fmul_d(d0, d0, V_S1); break;
                case 4: fsub_d(d0, d0, V_S1); break;
                case 5: fsub_d(d0, V_S1, d0); break;
                case 6: fdiv_d(d0, d0, V_S1); break;
                case 7: fdiv_d(d0, V_S1, d0); break;
            }
            emit_fpsr_restore_if_changed(S1, S4);
        }
        return;
    }
    if (in->sub == 1 && (reg == 5 || reg == 7)) { // FLDCW / FNSTCW
        xf->ea_valid[1] = false;
        bool is_store = reg == 7;
        Addr a = addr_prepare(in, 2);
        if (is_store) {
            lsr_imm(0, S0, 9, 16);
            ldst(0, 2, S0, a);
        } else {
            xf->s3_pg_valid = false;
            xf->s2_valid = false;
            xf->ea_valid[0] = false;
            SlowList sl = {.n = 0};
            ldst(1, 2, S0, a);
            lsr_imm(0, S1, 8, 16);
            logic_reg(0, 0, 1, S1, S1, S0);
            movimm(S2, 0x3F);
            logic_reg(0, 0, 0, S1, S1, S2);
            add_cbz(&sl, 1, 0, S1);
            ldst(0, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
            res_update_w9_fcw(S0);
            u32 *done = tr_cc;
            b_rel(0);

            patch_slow(&sl);
            E(0x4F00E400u | V_MEM);
            emit_ad_from_in(in);
            ldst(1, 2, S0, (Addr){.base = AD});
            call_monitor(in);
            movimm(S1, 0xFF);
            logic_reg(0, 0, 1, 9, 9, S1);
            if (xf->cur_valid) {
                movimm(S1, xf->cur_valid);
                logic_reg(0, 1, 0, 9, 9, S1);
            }
            patch_b(done);
            tr_ad_page = ~0ULL;
        }
        return;
    }
    if (in->sub == 5 && reg == 7) { // FNSTSW m16
        xf->ea_valid[1] = false;
        Addr a = addr_prepare(in, 2);
        lsr_imm(0, S0, 8, 16);
        ubfx(0, S1, 8, 0, 3);
        bfi(0, S0, S1, 11, 3);
        ldst(0, 2, S0, a);
        return;
    }
    // FIST / FISTP / FISTTP m16, m32, m64 (including _ftol2_sse DF /7 & SSE3 FISTTP!)
    xf->s3_pg_valid = false;
    xf->s2_valid = false;
    xf->ea_valid[0] = xf->ea_valid[1] = false;
    bool is64 = (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1);
    bool is16 = in->sub == 7 && (reg == 1 || reg == 2 || reg == 3);
    bool is_chop = (reg == 1);
    bool is_pop = is64 || reg == 3 || reg == 1;
    int sz = is64 ? 8 : (is16 ? 2 : 4);
    int d0 = xf_d(xf, 0);
    SlowList sl = {.n = 0};
    fmov_x_d(S4, d0);
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, is64 ? 1085 : (is16 ? 1037 : 1053));
    add_reg(0, 1, 0, S2, S1, S2, 0);
    add_tbz(&sl, 0, S2, 31);
    if (is_chop) {
        emit_f64_trunc_int(false); // X_S4 = truncated int (0 FP insns, 0 FPSR touch)
    } else {
        emit_fcw_round_dispatch_reg(is64 ? 1 : 0, d0); // X_S4 / W_S4
    }
    mov_reg(1, S0, S4); // S0 is safe across addr_prepare/ldst
    Addr a = addr_prepare(in, sz);
    ldst(0, sz, S0, a);
    u8 next_valid = is_pop ? (u8)(xf->cur_valid & ~(1u << xf->cur_top)) : xf->cur_valid;
    if (is_pop) {
        u8 p0 = xf->cur_top;
        xf->cur_tags &= (u8)~(1u << p0);
        xf->cur_tag_known |= (u8)(1u << p0);
        xf->cur_valid &= (u8)~(1u << p0);
        xf->cur_valid_known |= (u8)(1u << p0);
        xf->cur_top = (u8)((p0 + 1) & 7);
        xf_sync_w8_w9(xf);
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    E(0x4F00E400u | V_MEM);
    emit_ad_from_in(in);
    call_monitor(in);
    ldst(0, sz, S0, (Addr){.base = AD});
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    mov_reg(0, 8, S3);
    movimm(S1, 0xFF);
    logic_reg(0, 0, 1, 9, 9, S1);
    if (next_valid) {
        movimm(S1, next_valid);
        logic_reg(0, 1, 0, 9, 9, S1);
    }
    patch_b(done);
    tr_ad_page = ~0ULL;
}

static void emit_x87_fold_guard(const X87FoldPlan *plan, SlowList *sl) {
    emit_x87_guard_mxcsr(sl);
    // Check {FSW.ES==0, tags&mask==req_one, top==spec_top} in 1 cbz/cbnz (±1 MB range, 0 NZCV touch).
    u32 care_w8 = (1u << 23) | 7u | ((u32)(plan->req_one | plan->req_zero) << 8);
    u32 expect_w8 = (u32)plan->spec_top | ((u32)plan->req_one << 8);
    emit_logic_imm32(0, S0, 8, care_w8);
    if (expect_w8 != 0)
        emit_logic_imm32(2, S0, S0, expect_w8);
    add_cbz(sl, 1, 0, S0);

    // Check {CR0.(TS|EM)==0 (w9[8]==1), FCW_RN_MASKED (w9[9]==1), req_valid bits set} in 1 cbz/cbnz (±1 MB range, 0 NZCV touch).
    u32 need_w9 = (3u << 8) | (u32)plan->req_valid;
    movimm(S1, need_w9);
    logic_reg(0, 0, 1, S0, S1, 9);
    add_cbz(sl, 1, 0, S0);
}

typedef struct {
    u8 seg, base, index, scale, read_width, write_width;
    bool no_base, no_index, addr16, addr32;
    i64 disp;
} X87SafeMem;

static bool x87_memop_classify(const Insn *in, bool *out_write, u8 *out_width) {
    if (in->op == OP_X87) {
        if (in->rm_reg) return false;
        int reg = (in->opc >> 3) & 7;
        if ((in->sub == 1 || in->sub == 5) && reg == 0) { // FLD m32 / m64
            *out_write = false; *out_width = (in->sub == 1) ? 4 : 8; return true;
        }
        if ((in->sub == 3 || in->sub == 7) && reg == 0) { // FILD m32 / m16
            *out_write = false; *out_width = (in->sub == 7) ? 2 : 4; return true;
        }
        if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // FST / FSTP m64 / m32
            *out_write = true; *out_width = (in->sub == 1) ? 4 : 8; return true;
        }
        if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) { // mem arith & cmp
            *out_write = false;
            *out_width = (in->sub == 4) ? 8 : (in->sub == 6 ? 2 : 4);
            return true;
        }
        return false;
    }
    if (in->op == OP_MOV && in->memop && in->to_reg && !in->high_reg && !in->high_rm &&
        in->sz <= 8 && !in->riprel) {
        *out_write = false;
        *out_width = (u8)in->sz;
        return true;
    }
    return false;
}

static inline void x87_pg_cache_add(u32 pg, u32 *pgs, int *pg_n, int *pg_next) {
    for (int i = 0; i < *pg_n; i++) {
        if (pgs[i] == pg)
            return;
    }
    int slot = *pg_n < 8 ? (*pg_n)++ : ((*pg_next)++ & 7);
    pgs[slot] = pg;
}

static inline bool x87_safe_mem_hit(const Insn *in, bool is_write, u8 width,
                                    const X87SafeMem *sm, int sm_n,
                                    const u32 *pgs, int pg_n,
                                    const u32 *pgs_rw, int pg_rw_n) {
    if (in->riprel)
        return false;
    if (tr_compat && !in->addr16 && in->seg == 0 &&
        in->no_base && in->no_index) {
        u32 va = (u32)in->disp;
        if ((va & 0xfffU) + width <= 0x1000U) {
            u32 pg = va & ~0xfffU;
            const u32 *arr = is_write ? pgs_rw : pgs;
            int n = is_write ? pg_rw_n : pg_n;
            for (int i = 0; i < n; i++) {
                if (arr[i] == pg)
                    return true;
            }
        }
    }
    for (int i = 0; i < sm_n; i++) {
        const X87SafeMem *e = &sm[i];
        u8 safe_w = is_write ? e->write_width : e->read_width;
        if (e->seg == in->seg && e->addr16 == in->addr16 && e->addr32 == in->addr32 &&
            e->no_base == in->no_base && e->no_index == in->no_index &&
            (in->no_base || e->base == in->base) &&
            (in->no_index || (e->index == in->index && e->scale == in->scale)) &&
            e->disp == in->disp && width <= safe_w) {
            return true;
        }
    }
    return false;
}

static inline void x87_safe_mem_add(const Insn *in, bool is_write, u8 width,
                                    X87SafeMem *sm, int *sm_n, int *sm_next,
                                    u32 *pgs, int *pg_n, int *pg_next,
                                    u32 *pgs_rw, int *pg_rw_n, int *pg_rw_next) {
    if (in->riprel)
        return;
    if (tr_compat && !in->addr16 && in->seg == 0 &&
        in->no_base && in->no_index) {
        u32 va = (u32)in->disp;
        if ((va & 0xfffU) + width <= 0x1000U) {
            u32 pg = va & ~0xfffU;
            x87_pg_cache_add(pg, pgs, pg_n, pg_next);
            if (is_write)
                x87_pg_cache_add(pg, pgs_rw, pg_rw_n, pg_rw_next);
        }
    }
    for (int i = 0; i < *sm_n; i++) {
        X87SafeMem *e = &sm[i];
        if (e->seg == in->seg && e->addr16 == in->addr16 && e->addr32 == in->addr32 &&
            e->no_base == in->no_base && e->no_index == in->no_index &&
            (in->no_base || e->base == in->base) &&
            (in->no_index || (e->index == in->index && e->scale == in->scale)) &&
            e->disp == in->disp) {
            if (width > e->read_width) e->read_width = width;
            if (is_write && width > e->write_width) e->write_width = width;
            return;
        }
    }
    int slot = *sm_n < 64 ? (*sm_n)++ : ((*sm_next)++ & 63);
    sm[slot] = (X87SafeMem){
        .seg = in->seg, .base = in->base, .index = in->index, .scale = in->scale,
        .read_width = width, .write_width = is_write ? width : 0,
        .no_base = in->no_base, .no_index = in->no_index, .addr16 = in->addr16, .addr32 = in->addr32,
        .disp = in->disp,
    };
}

static u16 int_written_gpr_mask(const Insn *in) {
    switch (in->op) {
        case OP_NOP: case OP_CLC: case OP_STC: case OP_CMC: case OP_CLD: case OP_STD:
            return 0;
        case OP_LEA:
        case OP_CMOV: case OP_MOVZX: case OP_MOVSX:
        case OP_BSF: case OP_BSR:
            return (u16)(1u << (in->reg & 15));
        case OP_ALU:
            if (in->sub == ALU_CMP || in->sub == ALU_TEST)
                return 0;
            /* fallthrough */
        case OP_MOV: case OP_SETCC: case OP_MOVBE: {
            if (!in->to_reg && !in->rm_reg) return 0;
            int r = in->to_reg ? in->reg : in->rm;
            bool hi = in->to_reg ? in->high_reg : in->high_rm;
            u16 m = (u16)(1u << (r & 15));
            if (hi && in->sz == 1 && r >= 4 && r < 8)
                m |= (u16)(1u << (r - 4));
            return m;
        }
        case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_SHIFT: {
            if (!in->rm_reg) return 0;
            u16 m = (u16)(1u << (in->rm & 15));
            if (in->high_rm && in->sz == 1 && in->rm >= 4 && in->rm < 8)
                m |= (u16)(1u << (in->rm - 4));
            return m;
        }
        case OP_PUSH:
            return (u16)(1u << 4);
        case OP_POP:
            return (u16)((1u << 4) | (in->rm_reg ? (1u << (in->rm & 15)) : 0));
        default:
            return 0xFFFFu;
    }
}

static void emit_x87_fold_fast_span(const Insn *list, int idx, int end, const u8 *live_after,
                                    u16 *zext8, u16 *zext16, X87PcMapFn pcm_cb, void *pcm_ctx,
                                    const X87FoldPlan *plan) {
    X87FoldState xf = {
        .cur_top = plan->spec_top,
        .committed_top = plan->spec_top,
        .cur_tags = plan->req_one,
        .cur_tag_known = (u8)(plan->req_one | plan->req_zero),
        .committed_tags = plan->req_one,
        .committed_tag_known = (u8)(plan->req_one | plan->req_zero),
        .cur_valid = plan->req_valid,
        .cur_valid_known = plan->req_valid,
        .committed_valid = plan->req_valid,
        .committed_valid_known = plan->req_valid,
    };
    for (int p = 0; p < 8; p++)
        xf.vreg_map[p] = (u8)p;
    if (zext8) *zext8 = 0;
    if (zext16) *zext16 = 0;

    X87SafeMem sm[64];
    u32 pgs[8], pgs_rw[8];
    int sm_n = 0, sm_next = 0, pg_n = 0, pg_next = 0, pg_rw_n = 0, pg_rw_next = 0;

    for (int k = idx; k < end; k++) {
        bool cls_write = false;
        u8 cls_width = 0;
        bool has_cls = x87_memop_classify(&list[k], &cls_write, &cls_width);
        bool skip_trap_sync = has_cls && x87_safe_mem_hit(&list[k], cls_write, cls_width, sm, sm_n, pgs, pg_n, pgs_rw, pg_rw_n);

        // Materialize pending register/w8/w9 state only before possibly-faulting memory accesses;
        // repeated identical-EA/const-page memory accesses already survived #PF earlier in this span.
        if (k > idx && x87_fold_insn_may_trap(&list[k]) && !skip_trap_sync) {
            xf_sync_regs(&xf);
            xf_sync_w8_w9(&xf);
            if (pcm_cb)
                pcm_cb(pcm_ctx, list[k].rip);
        }
        if (has_cls)
            x87_safe_mem_add(&list[k], cls_write, cls_width, sm, &sm_n, &sm_next, pgs, &pg_n, &pg_next, pgs_rw, &pg_rw_n, &pg_rw_next);

        if (list[k].op == OP_X87) {
            emit_x87_folded_insn(&list[k], &xf, !x87_fcom_nzcv_dead(list, k, end, live_after));
        } else {
            const Insn *ii = &list[k];
            bool simple_mov = ii->op == OP_MOV && ii->sz == 4 && !ii->high_reg && !ii->high_rm &&
                              (ii->rm_reg || ii->no_index) && ii->seg == 0 && !ii->addr16 && !ii->riprel &&
                              !(ii->no_base && ii->no_index);
            emit_int(ii, live_after[k]);
            if (zext8) *zext8 = 0;
            if (zext16) *zext16 = 0;
            u16 wmask = int_written_gpr_mask(ii);
            if (!simple_mov) {
                xf.s3_pg_valid = false;
                xf.s2_valid = false;
                xf.ea_valid[0] = false;
                xf.ea_valid[1] = false;
            } else {
                if (xf.s2_valid && (wmask & (1u << xf.s2_base)))
                    xf.s2_valid = false;
                for (int s = 0; s < 2; s++) {
                    if (xf.ea_valid[s] && (wmask & ((1u << xf.ea_base[s]) | (1u << xf.ea_index[s]))))
                        xf.ea_valid[s] = false;
                }
            }
            if (wmask) {
                for (int i = 0; i < sm_n; ) {
                    bool hit_g = (!sm[i].no_base && (wmask & (1u << sm[i].base))) ||
                                 (!sm[i].no_index && (wmask & (1u << sm[i].index)));
                    if (hit_g)
                        sm[i] = sm[--sm_n];
                    else
                        i++;
                }
            }
        }
    }
    xf_sync_regs(&xf);
    xf_sync_w8_w9(&xf);
}

static inline void x87_emit_rotl8(int dst_reg, u8 m, int shift_reg) {
    movimm(dst_reg, ((u32)m << 8) | (u32)m);
    var_shift(0, 0, dst_reg, dst_reg, shift_reg);
    ubfx(0, dst_reg, dst_reg, 8, 8);
}

typedef struct {
    int end;
    int x87_count;
    u8 need_occ;
    u8 need_free;
    u8 touched;
    u8 reg_of[8];
} NonresX87Plan;

static bool nonres_x87_foldable(const Insn *in) {
    if (in->op != OP_X87)
        return false;
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7;
        if (esc == 8) return true; // FWAIT
        if (esc == 7 && m == 0xE0) return true; // FNSTSW AX
        if (esc == 1 && m == 0xD0) return true; // FNOP
        if (esc == 1 && m >= 0xE8 && m <= 0xEE) return true; // FLD1..FLDZ
        if (esc == 1 && m == 0xE4) return (tr_x87_fold_mask & 4u) != 0; // FTST
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) return true; // FDECSTP/FINCSTP
        if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xFA)) return true; // FCHS/FABS/FSQRT
        if (esc == 1 && (reg == 0 || reg == 1)) return true; // FLD/FXCH ST(i)
        if (esc == 5 && (reg == 0 || reg == 2 || reg == 3)) return true; // FFREE/FST/FSTP ST(i)
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) return (tr_x87_fold_mask & 4u) != 0; // FCOMPP/FUCOMPP
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) return (tr_x87_fold_mask & 4u) != 0; // FCOMI*
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) return (tr_x87_fold_mask & 4u) != 0; // FCOM*
        if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) return true; // bin arith
        return false;
    }
    if (!(tr_x87_fold_mask & 2u))
        return false;
    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 1 || in->sub == 5) && reg == 0) return true; // FLD m32/m64
    if ((in->sub == 3 || in->sub == 7) && reg == 0) return true; // FILD m32/m16
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) return true; // FST/FSTP m64/m32
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) return true; // mem arith/cmp
    return false;
}

static bool nonres_plan_step(const Insn *in, u8 *cur_rel, u8 sym[8],
                             u8 *need_occ, u8 *need_free, u8 *touched) {
    u8 rel = *cur_rel;
    #define NR_REQ_OCC(slot) do { \
        u8 _p = (u8)(slot); \
        if (sym[_p] == SYM_FREE) return false; \
        if (sym[_p] == SYM_UNK) { sym[_p] = SYM_OCC; *need_occ |= (u8)(1u << _p); } \
        *touched |= (u8)(1u << _p); \
    } while (0)
    #define NR_REQ_PUSH(slot) do { \
        u8 _p = (u8)(slot); \
        if (sym[_p] == SYM_OCC) return false; \
        if (sym[_p] == SYM_UNK) { *need_free |= (u8)(1u << _p); } \
        sym[_p] = SYM_OCC; \
        *touched |= (u8)(1u << _p); \
    } while (0)

    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0) || (esc == 7 && m == 0xE0))
            return true;
        if (esc == 1 && m >= 0xE8 && m <= 0xEE) {
            u8 nt = (u8)((rel + 7) & 7);
            NR_REQ_PUSH(nt);
            *cur_rel = nt;
            return true;
        }
        if (esc == 1 && reg == 0) {
            u8 src = (u8)((rel + rm) & 7), nt = (u8)((rel + 7) & 7);
            NR_REQ_OCC(src);
            NR_REQ_PUSH(nt);
            *cur_rel = nt;
            return true;
        }
        if (esc == 1 && reg == 1) {
            u8 p0 = rel, pi = (u8)((rel + rm) & 7);
            NR_REQ_OCC(p0);
            NR_REQ_OCC(pi);
            return true;
        }
        if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xE4 || m == 0xFA)) {
            NR_REQ_OCC(rel);
            return true;
        }
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) {
            *cur_rel = (u8)((rel + (m == 0xF7 ? 1 : 7)) & 7);
            return true;
        }
        if (esc == 5 && reg == 0) {
            sym[(rel + rm) & 7] = SYM_FREE;
            return true;
        }
        if (esc == 5 && (reg == 2 || reg == 3)) {
            u8 p0 = rel, pi = (u8)((rel + rm) & 7);
            NR_REQ_OCC(p0);
            if (rm != 0) {
                sym[pi] = SYM_OCC;
                *touched |= (u8)(1u << pi);
            }
            if (reg == 3) {
                sym[p0] = SYM_FREE;
                *cur_rel = (u8)((p0 + 1) & 7);
            }
            return true;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) {
            u8 p0 = rel, p1 = (u8)((rel + 1) & 7);
            NR_REQ_OCC(p0);
            NR_REQ_OCC(p1);
            sym[p0] = SYM_FREE;
            sym[p1] = SYM_FREE;
            *cur_rel = (u8)((rel + 2) & 7);
            return true;
        }
        if (((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) ||
            (esc == 0 && (reg == 2 || reg == 3)) ||
            (esc == 5 && (reg == 4 || reg == 5))) {
            u8 p0 = rel, pi = (u8)((rel + rm) & 7);
            NR_REQ_OCC(p0);
            NR_REQ_OCC(pi);
            if (esc == 7 || (esc == 0 && reg == 3) || (esc == 5 && reg == 5)) {
                sym[p0] = SYM_FREE;
                *cur_rel = (u8)((p0 + 1) & 7);
            }
            return true;
        }
        if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) {
            u8 p0 = rel, pi = (u8)((rel + rm) & 7);
            NR_REQ_OCC(p0);
            NR_REQ_OCC(pi);
            if (esc == 6) {
                sym[p0] = SYM_FREE;
                *cur_rel = (u8)((p0 + 1) & 7);
            }
            return true;
        }
        return false;
    }
    int reg = (in->opc >> 3) & 7;
    if (((in->sub == 1 || in->sub == 5) && reg == 0) ||
        ((in->sub == 3 || in->sub == 7) && reg == 0)) {
        u8 nt = (u8)((rel + 7) & 7);
        NR_REQ_PUSH(nt);
        *cur_rel = nt;
        return true;
    }
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) {
        NR_REQ_OCC(rel);
        if (reg == 3) {
            sym[rel] = SYM_FREE;
            *cur_rel = (u8)((rel + 1) & 7);
        }
        return true;
    }
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) {
        NR_REQ_OCC(rel);
        if (reg == 3) {
            sym[rel] = SYM_FREE;
            *cur_rel = (u8)((rel + 1) & 7);
        }
        return true;
    }
    #undef NR_REQ_OCC
    #undef NR_REQ_PUSH
    return false;
}

static bool build_nonres_x87_plan(const Insn *list, int idx, int count, const bool *is_target,
                                  int max_lookahead, NonresX87Plan *plan) {
    if (idx >= count || list[idx].op != OP_X87 || !nonres_x87_foldable(&list[idx]) || is_ctrl_x87(&list[idx]))
        return false;
    int win = max_lookahead <= 0 ? 64 : (max_lookahead > 64 ? 64 : max_lookahead);
    int limit = count < idx + win ? count : idx + win;
    u8 cur_rel = 0, sym[8] = {0}, need_occ = 0, need_free = 0, touched = 0;
    int last_x87 = -1, x87_cnt = 0, useful_cnt = 0;
    u8 best_need_occ = 0, best_need_free = 0, best_touched = 0;

    for (int k = idx; k < limit; k++) {
        if (k > idx && is_target && is_target[k])
            break;
        if (list[k].op == OP_X87) {
            if (!nonres_x87_foldable(&list[k]))
                break;
            u8 n_rel = cur_rel, n_sym[8], n_occ = need_occ, n_free = need_free, n_touch = touched;
            memcpy(n_sym, sym, 8);
            if (!nonres_plan_step(&list[k], &n_rel, n_sym, &n_occ, &n_free, &n_touch))
                break;
            if (__builtin_popcount(n_touch) > 6)
                break;
            cur_rel = n_rel;
            memcpy(sym, n_sym, 8);
            need_occ = n_occ;
            need_free = n_free;
            touched = n_touch;
            x87_cnt++;
            if (!is_ctrl_x87(&list[k]))
                useful_cnt++;
            last_x87 = k;
            best_need_occ = need_occ;
            best_need_free = need_free;
            best_touched = touched;
        } else if (!int_insn_fold_safe(&list[k])) {
            break;
        }
    }
    if (x87_cnt < 2 || useful_cnt < 2 || last_x87 < idx)
        return false;
    memset(plan, 0, sizeof(*plan));
    plan->end = last_x87 + 1;
    plan->x87_count = x87_cnt;
    plan->need_occ = best_need_occ;
    plan->need_free = best_need_free;
    plan->touched = best_touched;
    int next_d = 26; // d26..d31 (6 free FP scratch regs; V_S0=24, V_S1=25 remain temps)
    for (int r = 0; r < 8; r++) {
        if (best_touched & (1u << r))
            plan->reg_of[r] = (u8)next_d++;
    }
    return true;
}

typedef struct {
    u8 cur_rel;
    u8 synced_rel;
    u8 dirty_val;
    u8 tags_set;
    u8 tags_clr;
    u8 vmap[8];
    bool fpsr_dirty;
} NonresFoldState;

static void nonres_fold_flush(NonresFoldState *ns) {
    if (ns->fpsr_dirty) {
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});
        emit_fpsr_restore_if_changed(S1, S2);
        ns->fpsr_dirty = false;
    }
    if (!ns->dirty_val && ns->cur_rel == ns->synced_rel && !ns->tags_set && !ns->tags_clr)
        return;
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    if (ns->synced_rel == 0) {
        ubfx(0, S0, S3, 0, 3);
    } else {
        add_imm(0, 0, 0, S0, S3, (u32)((8u - ns->synced_rel) & 7u));
        ubfx(0, S0, S0, 0, 3);
    }
    for (int r = 0; r < 8; r++) {
        if (!(ns->dirty_val & (1u << r)))
            continue;
        if (r == 0) {
            mov_reg(0, S1, S0);
        } else {
            add_imm(0, 0, 0, S1, S0, (u32)r);
            ubfx(0, S1, S1, 0, 3);
        }
        add_reg(1, 0, 0, S1, CTX, S1, 3);
        x87_vldst(3, false, ns->vmap[r], (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    }
    if (ns->cur_rel != ns->synced_rel || ns->tags_set || ns->tags_clr) {
        if (ns->cur_rel != ns->synced_rel) {
            add_imm(0, 0, 0, S1, S0, ns->cur_rel);
            bfi(0, S3, S1, 0, 3);
        }
        if (ns->tags_set) {
            x87_emit_rotl8(S1, ns->tags_set, S0);
            logic_sh(0, 1, 0, S3, S3, S1, 0, 8);
        }
        if (ns->tags_clr) {
            x87_emit_rotl8(S2, ns->tags_clr, S0);
            logic_sh(0, 0, 1, S3, S3, S2, 0, 8);
        }
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        if (ns->tags_set || ns->tags_clr) {
            ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            if (ns->tags_set)
                logic_reg(1, 1, 0, S4, S4, S1);
            if (ns->tags_clr)
                logic_reg(1, 0, 1, S4, S4, S2);
            ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
        }
    }
    ns->dirty_val = 0;
    ns->tags_set = 0;
    ns->tags_clr = 0;
    ns->synced_rel = ns->cur_rel;
}

static void nonres_fold_fcom(NonresFoldState *ns, int d0, int d1, bool preserve_nzcv) {
    if (preserve_nzcv)
        mrs_nzcv(S4);
    fcmp_d(d0, d1);
    ns->fpsr_dirty = true;
    cset(S2, 11);
    movimm(S1, 0x40u);
    csel(0, S2, S1, S2, 0);
    movimm(S1, 0x45u);
    csel(0, S2, S1, S2, 6);
    if (preserve_nzcv)
        msr_nzcv(S4);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    movimm(S1, 0x47000000u);
    logic_reg(0, 0, 1, S3, S3, S1);
    logic_sh(0, 1, 0, S3, S3, S2, 0, 24);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
}

static void emit_nonres_folded_x87(const Insn *in, NonresFoldState *ns, bool preserve_nzcv, bool may_trap) {
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0))
            return;
        if (esc == 7 && m == 0xE0) { // FNSTSW AX
            ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
            lsr_imm(0, S0, S3, 16);
            u32 delta = (u32)((ns->cur_rel - ns->synced_rel) & 7u);
            if (delta)
                add_imm(0, 0, 0, S1, S3, delta);
            else
                mov_reg(0, S1, S3);
            ubfx(0, S1, S1, 0, 3);
            bfi(0, S0, S1, 11, 3);
            gpr_write(0, 2, false, S0);
            return;
        }
        if (esc == 1 && m >= 0xE8 && m <= 0xEE) { // FLD1..FLDZ
            static const u64 kconsts[7] = {
                0x3FF0000000000000ULL, 0x400A934F0979A371ULL, 0x3FF71547652B82FEULL,
                0x400921FB54442D18ULL, 0x3FD34413509F79FFULL, 0x3FE62E42FEFA39EFULL,
                0x0000000000000000ULL,
            };
            u8 nt = (u8)((ns->cur_rel + 7) & 7);
            if (m == 0xEE) {
                fmov_d_x(ns->vmap[nt], XZR);
            } else {
                movimm(S0, kconsts[m - 0xE8]);
                fmov_d_x(ns->vmap[nt], S0);
            }
            ns->cur_rel = nt;
            ns->dirty_val |= (u8)(1u << nt);
            ns->tags_set |= (u8)(1u << nt);
            ns->tags_clr &= (u8)~(1u << nt);
            return;
        }
        if (esc == 1 && reg == 0) { // FLD ST(i)
            u8 src = (u8)((ns->cur_rel + rm) & 7);
            u8 nt = (u8)((ns->cur_rel + 7) & 7);
            fmov_d(ns->vmap[nt], ns->vmap[src]);
            ns->cur_rel = nt;
            ns->dirty_val |= (u8)(1u << nt);
            ns->tags_set |= (u8)(1u << nt);
            ns->tags_clr &= (u8)~(1u << nt);
            return;
        }
        if (esc == 1 && reg == 1) { // FXCH ST(i) -> 0 ARM64 insns!
            if (rm != 0) {
                u8 p0 = ns->cur_rel, pi = (u8)((ns->cur_rel + rm) & 7);
                u8 tmp = ns->vmap[p0];
                ns->vmap[p0] = ns->vmap[pi];
                ns->vmap[pi] = tmp;
                ns->dirty_val |= (u8)((1u << p0) | (1u << pi));
            }
            return;
        }
        if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xFA)) { // FCHS/FABS/FSQRT
            u8 p0 = ns->cur_rel;
            int d0 = ns->vmap[p0];
            if (m == 0xE0)
                fneg_d(d0, d0);
            else if (m == 0xE1)
                fabs_d(d0, d0);
            else {
                fsqrt_d(d0, d0);
                ns->fpsr_dirty = true;
            }
            ns->dirty_val |= (u8)(1u << p0);
            return;
        }
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) {
            ns->cur_rel = (u8)((ns->cur_rel + (m == 0xF7 ? 1 : 7)) & 7);
            return;
        }
        if (esc == 5 && reg == 0) { // FFREE ST(i)
            u8 p = (u8)((ns->cur_rel + rm) & 7);
            ns->dirty_val &= (u8)~(1u << p);
            ns->tags_clr |= (u8)(1u << p);
            ns->tags_set &= (u8)~(1u << p);
            return;
        }
        if (esc == 5 && (reg == 2 || reg == 3)) { // FST/FSTP ST(i)
            u8 p0 = ns->cur_rel;
            if (rm != 0) {
                u8 pi = (u8)((p0 + rm) & 7);
                fmov_d(ns->vmap[pi], ns->vmap[p0]);
                ns->dirty_val |= (u8)(1u << pi);
                ns->tags_set |= (u8)(1u << pi);
                ns->tags_clr &= (u8)~(1u << pi);
            }
            if (reg == 3) {
                ns->dirty_val &= (u8)~(1u << p0);
                ns->tags_clr |= (u8)(1u << p0);
                ns->tags_set &= (u8)~(1u << p0);
                ns->cur_rel = (u8)((p0 + 1) & 7);
            }
            return;
        }
        if (esc == 1 && m == 0xE4) { // FTST
            fmov_d_x(V_S1, XZR);
            nonres_fold_fcom(ns, ns->vmap[ns->cur_rel], V_S1, preserve_nzcv);
            return;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) { // FCOMPP/FUCOMPP
            u8 p0 = ns->cur_rel, p1 = (u8)((p0 + 1) & 7);
            nonres_fold_fcom(ns, ns->vmap[p0], ns->vmap[p1], preserve_nzcv);
            u8 pm = (u8)((1u << p0) | (1u << p1));
            ns->dirty_val &= (u8)~pm;
            ns->tags_clr |= pm;
            ns->tags_set &= (u8)~pm;
            ns->cur_rel = (u8)((p0 + 2) & 7);
            return;
        }
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) { // FCOMI*
            u8 p0 = ns->cur_rel, pi = (u8)((p0 + rm) & 7);
            fcmp_d(ns->vmap[p0], ns->vmap[pi]);
            ns->fpsr_dirty = true;
            movimm(S4, 0x20000000u);
            movimm(S1, 0x00000000u);
            csel(0, S4, S1, S4, 4);
            movimm(S1, 0x60000000u);
            csel(0, S4, S1, S4, 0);
            movimm(S1, 0x40000000u);
            csel(0, S4, S1, S4, 6);
            cset(PFR, 7);
            mov_reg(1, AFR, PFR);
            msr_nzcv(S4);
            if (esc == 7) {
                ns->dirty_val &= (u8)~(1u << p0);
                ns->tags_clr |= (u8)(1u << p0);
                ns->tags_set &= (u8)~(1u << p0);
                ns->cur_rel = (u8)((p0 + 1) & 7);
            }
            return;
        }
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) { // FCOM*
            u8 p0 = ns->cur_rel, pi = (u8)((p0 + rm) & 7);
            nonres_fold_fcom(ns, ns->vmap[p0], ns->vmap[pi], preserve_nzcv);
            if (reg & 1) {
                ns->dirty_val &= (u8)~(1u << p0);
                ns->tags_clr |= (u8)(1u << p0);
                ns->tags_set &= (u8)~(1u << p0);
                ns->cur_rel = (u8)((p0 + 1) & 7);
            }
            return;
        }
        // D8 / DC / DE reg-reg binary arith -> 1 ARM64 FP instruction!
        u8 p0 = ns->cur_rel, pi = (u8)((p0 + rm) & 7);
        u8 pd = (esc == 0) ? p0 : pi;
        int d0 = ns->vmap[p0], di = ns->vmap[pi], dd = ns->vmap[pd];
        if (esc == 0) {
            switch (reg) {
                case 0: fadd_d(dd, d0, di); break;
                case 1: fmul_d(dd, d0, di); break;
                case 4: fsub_d(dd, d0, di); break;
                case 5: fsub_d(dd, di, d0); break;
                case 6: fdiv_d(dd, d0, di); break;
                case 7: fdiv_d(dd, di, d0); break;
            }
        } else {
            switch (reg) {
                case 0: fadd_d(dd, di, d0); break;
                case 1: fmul_d(dd, di, d0); break;
                case 4: fsub_d(dd, d0, di); break;
                case 5: fsub_d(dd, di, d0); break;
                case 6: fdiv_d(dd, d0, di); break;
                case 7: fdiv_d(dd, di, d0); break;
            }
        }
        ns->fpsr_dirty = true;
        ns->dirty_val |= (u8)(1u << pd);
        if (esc == 6) {
            ns->dirty_val &= (u8)~(1u << p0);
            ns->tags_clr |= (u8)(1u << p0);
            ns->tags_set &= (u8)~(1u << p0);
            ns->cur_rel = (u8)((p0 + 1) & 7);
        }
        return;
    }

    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 1 || in->sub == 5) && reg == 0) { // FLD m32/m64
        bool is32 = in->sub == 1;
        Addr a = addr_prepare(in, is32 ? 4 : 8);
        u8 nt = (u8)((ns->cur_rel + 7) & 7);
        int dt = ns->vmap[nt];
        if (is32) {
            x87_vldst(2, true, V_S0, a);
            fcvt_d_s(dt, V_S0);
            ns->fpsr_dirty = true;
        } else {
            x87_vldst(3, true, dt, a);
        }
        ns->cur_rel = nt;
        ns->dirty_val |= (u8)(1u << nt);
        ns->tags_set |= (u8)(1u << nt);
        ns->tags_clr &= (u8)~(1u << nt);
        return;
    }
    if ((in->sub == 3 || in->sub == 7) && reg == 0) { // FILD m32/m16
        bool is16 = in->sub == 7;
        Addr a = addr_prepare(in, is16 ? 2 : 4);
        ldst(1, is16 ? 2 : 4, S0, a);
        if (is16)
            sbfx(0, S0, S0, 0, 16);
        u8 nt = (u8)((ns->cur_rel + 7) & 7);
        scvtf_d_w(ns->vmap[nt], S0);
        ns->cur_rel = nt;
        ns->dirty_val |= (u8)(1u << nt);
        ns->tags_set |= (u8)(1u << nt);
        ns->tags_clr &= (u8)~(1u << nt);
        return;
    }
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // FST/FSTP m64/m32
        bool is32 = in->sub == 1;
        u8 p0 = ns->cur_rel;
        int d0 = ns->vmap[p0];
        if (is32) {
            fcvt_s_d(V_S0, d0);
            if (may_trap) {
                // Restore host FPSR before the potentially faulting store so a #PF never
                // leaks sticky FP flags from fcvt into the guest's MXCSR.
                ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});
                emit_fpsr_restore_if_changed(S1, S2);
            } else {
                ns->fpsr_dirty = true;
            }
            Addr a = addr_prepare(in, 4);
            x87_vldst(2, false, V_S0, a);
        } else {
            Addr a = addr_prepare(in, 8);
            x87_vldst(3, false, d0, a);
        }
        if (reg == 3) {
            ns->dirty_val &= (u8)~(1u << p0);
            ns->tags_clr |= (u8)(1u << p0);
            ns->tags_set &= (u8)~(1u << p0);
            ns->cur_rel = (u8)((p0 + 1) & 7);
        }
        return;
    }
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) { // mem arith & cmp
        int km = in->sub == 4 ? 0 : in->sub == 0 ? 1 : in->sub == 2 ? 2 : 3;
        int acc = km == 0 ? 8 : km == 3 ? 2 : 4;
        Addr a = addr_prepare(in, acc);
        if (km == 0) {
            x87_vldst(3, true, V_S1, a);
        } else if (km == 1) {
            x87_vldst(2, true, V_S1, a);
            fcvt_d_s(V_S1, V_S1);
            ns->fpsr_dirty = true;
        } else {
            ldst(1, acc, S0, a);
            if (km == 3)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(V_S1, S0);
        }
        u8 p0 = ns->cur_rel;
        int d0 = ns->vmap[p0];
        if (reg == 2 || reg == 3) {
            nonres_fold_fcom(ns, d0, V_S1, preserve_nzcv);
            if (reg == 3) {
                ns->dirty_val &= (u8)~(1u << p0);
                ns->tags_clr |= (u8)(1u << p0);
                ns->tags_set &= (u8)~(1u << p0);
                ns->cur_rel = (u8)((p0 + 1) & 7);
            }
        } else {
            switch (reg) {
                case 0: fadd_d(d0, d0, V_S1); break;
                case 1: fmul_d(d0, d0, V_S1); break;
                case 4: fsub_d(d0, d0, V_S1); break;
                case 5: fsub_d(d0, V_S1, d0); break;
                case 6: fdiv_d(d0, d0, V_S1); break;
                case 7: fdiv_d(d0, V_S1, d0); break;
            }
            ns->fpsr_dirty = true;
            ns->dirty_val |= (u8)(1u << p0);
        }
    }
}

static int emit_x87_try_fold_nonres(const Insn *list, int idx, int count, const bool *is_target,
                                    const u8 *live_after, u16 *zext8, u16 *zext16,
                                    X87PcMapFn pcm_cb, void *pcm_ctx, int max_lookahead) {
    NonresX87Plan plan;
    if (!build_nonres_x87_plan(list, idx, count, is_target, max_lookahead, &plan))
        return 0;
    sse_mmx_cache_reset();
    tr_ad_page = ~0ULL;

    // 1. Single entry guard for ANY entry TOP (0..7), zero NZCV touch.
    SlowList to_cold = {.n = 0};
    emit_x87_guard_fcw(&to_cold); // loads S3 = *(u32*)&ctx->fp_top, verifies CR0, FSW.ES, FCW=0x023F, MXCSR
    ubfx(0, S0, S3, 0, 3);        // S0 = entry_top (0..7)
    if (plan.need_free || plan.need_occ) {
        ubfx(0, S1, S3, 8, 8);
        logic_sh(0, 1, 0, S1, S1, S1, 0, 8);
        var_shift(0, 1, S1, S1, S0); // S1[7:0] = tags rotated right by entry_top
        if (plan.need_free) {
            movimm(S5, plan.need_free);
            logic_reg(0, 0, 0, S5, S1, S5);
            add_cbz(&to_cold, 1, 0, S5);
        }
        if (plan.need_occ) {
            ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            logic_sh(0, 1, 0, S2, S4, S4, 0, 8);
            var_shift(0, 1, S2, S2, S0);
            logic_reg(0, 0, 0, S2, S2, S1);
            movimm(S5, plan.need_occ);
            logic_reg(0, 0, 1, S5, S5, S2); // need_occ & ~(tags_rel & valid_rel)
            add_cbz(&to_cold, 1, 0, S5);
        }
    }

    // 2. Load live input slots once into d26..d31 and snapshot host FPSR once.
    for (int r = 0; r < 8; r++) {
        if (!(plan.need_occ & (1u << r)))
            continue;
        if (r == 0) {
            mov_reg(0, S1, S0);
        } else {
            add_imm(0, 0, 0, S1, S0, (u32)r);
            ubfx(0, S1, S1, 0, 3);
        }
        add_reg(1, 0, 0, S1, CTX, S1, 3);
        x87_vldst(3, true, plan.reg_of[r], (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    }
    mrs_fpsr(S1);
    ldst(0, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});

    // 3. Emit folded body [idx .. plan.end) with fault-precise flushing before trapping memops.
    NonresFoldState ns = {0};
    memcpy(ns.vmap, plan.reg_of, 8);
    if (zext8) *zext8 = 0;
    if (zext16) *zext16 = 0;

    X87SafeMem sm[64];
    u32 pgs[8], pgs_rw[8];
    int sm_n = 0, sm_next = 0, pg_n = 0, pg_next = 0, pg_rw_n = 0, pg_rw_next = 0;

    for (int k = idx; k < plan.end; k++) {
        bool cls_write = false;
        u8 cls_width = 0;
        bool has_cls = x87_memop_classify(&list[k], &cls_write, &cls_width);
        bool skip_trap_sync = has_cls && x87_safe_mem_hit(&list[k], cls_write, cls_width, sm, sm_n, pgs, pg_n, pgs_rw, pg_rw_n);
        if (k > idx && x87_fold_insn_may_trap(&list[k]) && !skip_trap_sync) {
            nonres_fold_flush(&ns);
            if (pcm_cb)
                pcm_cb(pcm_ctx, list[k].rip);
        }
        if (has_cls)
            x87_safe_mem_add(&list[k], cls_write, cls_width, sm, &sm_n, &sm_next, pgs, &pg_n, &pg_next, pgs_rw, &pg_rw_n, &pg_rw_next);

        u16 wmask = 0;
        if (list[k].op == OP_X87) {
            emit_nonres_folded_x87(&list[k], &ns,
                                   !x87_fcom_nzcv_dead(list, k, plan.end, live_after),
                                   !skip_trap_sync);
            if (list[k].rm_reg && list[k].sub == 7 && list[k].opc == 0xE0)
                wmask = 1u; // FNSTSW AX modifies RAX
        } else {
            emit_int(&list[k], live_after[k]);
            if (zext8) *zext8 = 0;
            if (zext16) *zext16 = 0;
            wmask = int_written_gpr_mask(&list[k]);
        }
        if (wmask) {
            for (int i = 0; i < sm_n; ) {
                bool hit_g = (!sm[i].no_base && (wmask & (1u << sm[i].base))) ||
                             (!sm[i].no_index && (wmask & (1u << sm[i].index)));
                if (hit_g)
                    sm[i] = sm[--sm_n];
                else
                    i++;
            }
        }
    }
    nonres_fold_flush(&ns);
    u32 *merge_b = tr_cc;
    b_rel(0);

    // 4. Cold fallback tail on guard miss (un-cached fp80 slot, non-PC53 FCW, stack fault, etc.).
    patch_slow(&to_cold);
    tr_ad_page = ~0ULL;
    if (zext8) *zext8 = 0;
    if (zext16) *zext16 = 0;
    for (int k = idx; k < plan.end; k++) {
        if (pcm_cb)
            pcm_cb(pcm_ctx, list[k].rip);
        if (list[k].op == OP_X87) {
            emit_x87(&list[k]);
            tr_ad_page = ~0ULL;
        } else {
            emit_int(&list[k], live_after[k]);
        }
        if (zext8) *zext8 = 0;
        if (zext16) *zext16 = 0;
    }
    patch_b(merge_b);
    tr_ad_page = ~0ULL;
    if (zext8) *zext8 = 0;
    if (zext16) *zext16 = 0;
    return plan.end - idx;
}

int emit_x87_try_fold_ex(const Insn *list, int idx, int count, const bool *is_target,
                         const u8 *live_after, u16 *zext8, u16 *zext16,
                         X87PcMapFn pcm_cb, void *pcm_ctx,
                         int max_lookahead, X87FoldColdBail *cold_bail) {
    if (cold_bail)
        memset(cold_bail, 0, sizeof(*cold_bail));
    if (tr_single_step || tr_is_fp_trap() || idx >= count || list[idx].op != OP_X87)
        return 0;
    pthread_once(&x87_fold_mask_once, init_x87_fold_mask);
    if (!tr_x87_resident) {
        if (!cold_bail && x87_nonres_fast())
            return emit_x87_try_fold_nonres(list, idx, count, is_target, live_after, zext8, zext16, pcm_cb, pcm_ctx, max_lookahead);
        return 0;
    }
    X87FoldPlan plan;
    if (!build_x87_fold_plan(list, idx, count, is_target, max_lookahead, &plan))
        return 0;
    sse_mmx_cache_reset();

    // 1. Entry guard (branches to caller-patched pend[] or cold fallback tail without touching ARM64 NZCV).
    SlowList to_cold = {.n = 0};
    emit_x87_fold_guard(&plan, &to_cold);

    // 2. Fast folded body [idx .. plan.end) with deferred FXCH & w8/w9 across non-trapping ops.
    emit_x87_fold_fast_span(list, idx, plan.end, live_after, zext8, zext16, pcm_cb, pcm_ctx, &plan);
    if (cold_bail) {
        cold_bail->end = plan.end;
        cold_bail->guard_cnt = (u8)to_cold.n;
        for (int i = 0; i < to_cold.n && i < 3; i++) {
            cold_bail->guard_is_tbz[i] = to_cold.is_tbz[i];
            cold_bail->guard_sites[i] = to_cold.p[i];
        }
        tr_ad_page = ~0ULL;
        if (zext8) *zext8 = 0;
        if (zext16) *zext16 = 0;
        return plan.end - idx;
    }

    u32 *merge_b = tr_cc;
    b_rel(0);

    // Optional TOP == 7 / TOP == 6 alternate fast entry for compact Tier-1 blocks returning/reading ST(0).
    u32 *merge_b2 = NULL;
    X87FoldPlan alt_plan;
    u8 alt_top = plan.spec_top == 0 ? 7 : 6;
    if ((plan.spec_top == 0 || plan.spec_top == 7) && plan.x87_count <= 20 &&
        build_x87_fold_plan_at_top(list, idx, plan.end, alt_top, plan.x87_count, &alt_plan)) {
        patch_slow(&to_cold);
        tr_ad_page = ~0ULL;
        if (pcm_cb)
            pcm_cb(pcm_ctx, list[idx].rip);
        to_cold.n = 0;
        emit_x87_fold_guard(&alt_plan, &to_cold);
        emit_x87_fold_fast_span(list, idx, plan.end, live_after, zext8, zext16, pcm_cb, pcm_ctx, &alt_plan);
        merge_b2 = tr_cc;
        b_rel(0);
    }

    // 3. EL0 fast dynamic-top fallback tail [idx .. plan.end) (0 SVC_X87 traps on arbitrary TOP).
    patch_slow(&to_cold);
    tr_ad_page = ~0ULL;
    if (zext8) *zext8 = 0;
    if (zext16) *zext16 = 0;
    for (int k = idx; k < plan.end; k++) {
        if (pcm_cb)
            pcm_cb(pcm_ctx, list[k].rip);
        if (list[k].op == OP_X87) {
            emit_x87(&list[k]);
            tr_ad_page = ~0ULL;
        } else {
            emit_int(&list[k], live_after[k]);
        }
        if (zext8) *zext8 = 0;
        if (zext16) *zext16 = 0;
    }

    patch_b(merge_b);
    if (merge_b2)
        patch_b(merge_b2);
    tr_ad_page = ~0ULL;
    if (zext8) *zext8 = 0;
    if (zext16) *zext16 = 0;
    return plan.end - idx;
}

int emit_x87_try_fold(const Insn *list, int idx, int count, const bool *is_target,
                      const u8 *live_after, u16 *zext8, u16 *zext16,
                      X87PcMapFn pcm_cb, void *pcm_ctx) {
    return emit_x87_try_fold_ex(list, idx, count, is_target, live_after, zext8, zext16, pcm_cb, pcm_ctx, 384, NULL);
}

bool tr_fx_inline_available(void) {
    return !tr_x87_resident;
}

// EL0 FXSAVE / FXRSTOR for !tr_x87_resident (64-bit / non-legacy32).
// S0 holds guest image VA (416B probed, STTR write-probed on save). Returns branch over monitor SVC.
u32 *emit_fx_inline(bool save, bool wide) {
    if (tr_x87_resident)
        return NULL;
    enum { MRS_FPSR = 0xD53B4420u, MSR_FPSR = 0xD51B4420u, MSR_FPCR = 0xD51B4400u, STP = 0xA9000000u, LDP = 0xA9400000u, STR_Q = 0x3D800000u, LDR_Q = 0x3DC00000u };
    Addr state = {.base = CTX, .imm = (i64)offsetof(EngineCtx, fp_top)}; // fp_top, fp_tags, fsw, fcw, fop = 8 bytes
    Addr fip = {.base = CTX, .imm = (i64)offsetof(EngineCtx, fip)}, fdp = {.base = CTX, .imm = (i64)offsetof(EngineCtx, fdp)};
    Addr fcs = {.base = CTX, .imm = (i64)offsetof(EngineCtx, fcs)}, fds = {.base = CTX, .imm = (i64)offsetof(EngineCtx, fds)};
    Addr mxcsr = {.base = CTX, .imm = (i64)offsetof(EngineCtx, mxcsr)};
    Addr fp_d_valid = {.base = CTX, .imm = (i64)offsetof(EngineCtx, fp_d_valid)};
    _Static_assert(offsetof(EngineCtx, fp_tags) == offsetof(EngineCtx, fp_top) + 1 && offsetof(EngineCtx, fsw) == offsetof(EngineCtx, fp_top) + 2 &&
                       offsetof(EngineCtx, fcw) == offsetof(EngineCtx, fp_top) + 4 && offsetof(EngineCtx, fop) == offsetof(EngineCtx, fp_top) + 6,
                   "emit_fx_inline moves these as one word");
    u32 *slow_at[6];
    bool slow_is_tb[6];
    unsigned slows = 0;
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, cr0)});
    ubfx(1, S1, S1, 2, 2); // EM, TS
    slow_at[slows] = tr_cc; slow_is_tb[slows++] = false;
    cbz(1, 1, S1, 0);
    if (tr_hybrid) {
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, cr4)});
        slow_at[slows] = tr_cc; slow_is_tb[slows++] = true;
        tbz(0, S1, 9, 0); // OSFXSR
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, efer)});
        slow_at[slows] = tr_cc; slow_is_tb[slows++] = true;
        tbz(1, S1, 14, 0); // FFXSR
    }
    if (save) {
        // Lazy IEEE-754 double slots in fp_d[0..7]: flush via SVC_FXSAVE if any bit in fp_d_valid is set.
        ldst(1, 8, S1, fp_d_valid);
        slow_at[slows] = tr_cc; slow_is_tb[slows++] = false;
        cbz(1, 1, S1, 0);

        ldst(1, 8, S3, state);
        ubfx(1, S1, S3, 32, 16); // fcw
        ubfx(1, S2, S3, 16, 16); // fsw (TOP clear)
        ubfx(1, S4, S3, 0, 3);
        logic_sh(1, 1, 0, S2, S2, S4, 0, 11);
        logic_sh(1, 1, 0, S1, S1, S2, 0, 16);
        ubfx(1, S2, S3, 8, 8); // abridged tags
        logic_sh(1, 1, 0, S1, S1, S2, 0, 32);
        lsr_imm(1, S2, S3, 48); // fop
        logic_sh(1, 1, 0, S1, S1, S2, 0, 48);
        ldst(1, wide ? 8 : 4, S2, fip);
        if (!wide) {
            ldst(1, 2, S5, fcs);
            logic_sh(1, 1, 0, S2, S2, S5, 0, 32);
        }
        E(STP | (u32)S2 << 10 | (u32)S0 << 5 | (u32)S1);
        ldst(1, wide ? 8 : 4, S1, fdp);
        if (!wide) {
            ldst(1, 2, S5, fds);
            logic_sh(1, 1, 0, S1, S1, S5, 0, 32);
        }
        ldst(1, 4, S2, mxcsr);
        E(MRS_FPSR | (u32)S5);
        ubfx(0, AD, S5, 0, 1);
        logic_reg(0, 1, 0, S2, S2, AD);
        ubfx(0, AD, S5, 1, 4);
        logic_sh(0, 1, 0, S2, S2, AD, 0, 2);
        ubfx(0, AD, S5, 7, 1);
        logic_sh(0, 1, 0, S2, S2, AD, 0, 1);
        movimm(AD, 0xFFFFULL << 32); // MXCSR_MASK
        logic_reg(1, 1, 0, S2, S2, AD);
        E(STP | 2u << 15 | (u32)S2 << 10 | (u32)S0 << 5 | (u32)S1);
    } else {
        ldst(1, 4, S1, (Addr){.base = S0, .imm = 24});
        lsr_imm(0, S3, S1, 16);
        slow_at[slows] = tr_cc; slow_is_tb[slows++] = false;
        cbz(1, 0, S3, 0); // reserved MXCSR bits -> #GP
        if (!tr_hybrid) {
            movimm(S3, 0x1F80);
            logic_reg(0, 0, 1, S3, S3, S1);
            slow_at[slows] = tr_cc; slow_is_tb[slows++] = false;
            cbz(1, 0, S3, 0);
        }
        // Clear lazy fp_d_valid before overwriting x87 image.
        ldst(0, 8, XZR, fp_d_valid);
        E(LDP | (u32)S4 << 10 | (u32)S0 << 5 | (u32)S3);
        ubfx(1, S5, S3, 27, 3); // TOP
        ubfx(1, AD, S3, 32, 8);
        logic_sh(1, 1, 0, S5, S5, AD, 0, 8);
        ubfx(1, AD, S3, 16, 16);
        movimm(S2, 0x3800);
        logic_reg(1, 0, 1, AD, AD, S2);
        logic_sh(1, 1, 0, S5, S5, AD, 0, 16);
        ubfx(1, AD, S3, 0, 16);
        logic_sh(1, 1, 0, S5, S5, AD, 0, 32);
        ubfx(1, AD, S3, 48, 11);
        logic_sh(1, 1, 0, S5, S5, AD, 0, 48);
        ldst(1, 8, AD, (Addr){.base = S0, .imm = 16});
        ldst(0, 8, S5, state);
        ubfx(1, S2, S5, 0, 3);
        if (wide) {
            ldst(0, 8, S4, fip);
            ldst(0, 8, AD, fdp);
        } else {
            ubfx(1, S5, S4, 0, 32);
            ldst(0, 8, S5, fip);
            lsr_imm(1, S5, S4, 32);
            ldst(0, 2, S5, fcs);
            ubfx(1, S5, AD, 0, 32);
            ldst(0, 8, S5, fdp);
            lsr_imm(1, S5, AD, 32);
            ldst(0, 2, S5, fds);
        }
    }
    int top = save ? S4 : S2, mm = S3, exp = save ? S2 : S4;
    movimm(mm, offsetof(EngineCtx, mm));
    add_reg(1, 0, 0, mm, CTX, mm, 0);
    add_imm(1, 0, 0, exp, mm, (u32)(offsetof(EngineCtx, fp_exp) - offsetof(EngineCtx, mm)));
    for (u32 i = 0; i < 8; i++) {
        Addr m = {.base = mm, .index = top, .shift = 1, .reg_form = true}, e = {.base = exp, .index = top, .shift = 1, .reg_form = true};
        if (save) {
            ldst(1, 8, S1, m);
            ldst(1, 2, S5, e);
            E(STP | (4 + 2 * i) << 15 | (u32)S5 << 10 | (u32)S0 << 5 | (u32)S1);
        } else {
            E(LDP | (4 + 2 * i) << 15 | (u32)AD << 10 | (u32)S0 << 5 | (u32)S5);
            ldst(0, 8, S5, m);
            ldst(0, 2, AD, e);
        }
        if (i < 7) {
            add_imm(0, 0, 0, top, top, 1);
            ubfx(0, top, top, 0, 3);
        }
    }
    u32 n_xmm = tr_compat ? 8u : 16u;
    for (u32 i = 0; i < n_xmm; i++)
        E((save ? STR_Q : LDR_Q) | (10 + i) << 10 | (u32)S0 << 5 | i);
    if (!save) {
        movimm(S4, 6);
        ubfx(0, AD, S1, 6, 1);
        logic_reg(0, 1, 0, S4, S4, AD);
        ubfx(0, AD, S1, 15, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 24);
        ubfx(0, AD, S1, 13, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 23);
        ubfx(0, AD, S1, 14, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 22);
        E(MSR_FPCR | (u32)S4);
        ubfx(0, S4, S1, 0, 1);
        ubfx(0, AD, S1, 2, 4);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 1);
        ubfx(0, AD, S1, 1, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 7);
        E(MSR_FPSR | (u32)S4);
        lsr_imm(0, S4, S1, 6);
        lsl_imm(0, S4, S4, 6);
        ldst(0, 4, S4, mxcsr);
    }
    u32 *done = tr_cc;
    b_rel(0);
    for (unsigned i = 0; i < slows; i++) {
        u32 off = (u32)(tr_cc - slow_at[i]);
        *slow_at[i] |= (slow_is_tb[i] ? (off & 0x3fffu) : (off & 0x7ffffu)) << 5;
    }
    if (save)
        movimm(S2, wide ? 1ULL : 0ULL);
    return done;
}

// ============================================================================
// Tier-2 x87 Cross-Backedge Loop Residency (64-bit, WOW64 32-bit, Legacy32)
// ============================================================================
// Keeps live x87 stack slots ST(0)..ST(7) permanently resident in ARM64 d-regs
// across the entire Tier-2 loop and backedge (0 per-iteration guards, 0 FPSR
// save/restore per op, 0 EngineCtx.fp_d/fsw/fp_d_valid traffic, compile-time
// FXCH register renaming, and FCOMI+JCC fusion). Indexed by relative slot
// r = (phys - entry_top) & 7 so one compiled block handles every runtime TOP.

static inline int t2_x87_rel(const T2X87Plan *p, int k) {
    return ((int)p->cur_rel_top + k) & 7;
}

static inline int t2_x87_reg(const T2X87Plan *p, int k) {
    return (int)p->vmap[t2_x87_rel(p, k)];
}

// Simulate one OP_X87 instruction on abstract state (rt, occ, emp) during Pass 1 or concrete (rt, occ) during Pass 2.
// Pass 1 (discover=true): unknown slot touched by read -> entry_need_occ; touched by push -> entry_need_empty.
// Pass 2 (discover=false): concrete occupancy check; accumulates used_mask and wr_mask.
static bool t2_x87_sim_op(const Insn *in, bool discover,
                          u8 *io_rt, u8 *io_occ, u8 *io_emp,
                          u8 *entry_need_occ, u8 *entry_need_emp,
                          u8 *used_mask, u8 *wr_mask) {
    if (in->op != OP_X87)
        return true;
    u8 rt = *io_rt, occ = *io_occ, emp = *io_emp;

#define X87_NEED_OCC(slot_r) do { \
    u8 b_ = (u8)(1u << ((slot_r) & 7)); \
    if (discover) { \
        if (emp & b_) return false; \
        if (!(occ & b_)) { *entry_need_occ |= b_; occ |= b_; } \
    } else { \
        if (!(occ & b_)) return false; \
        *used_mask |= b_; \
    } \
} while (0)

#define X87_MARK_WR(slot_r) do { \
    u8 b_ = (u8)(1u << ((slot_r) & 7)); \
    if (discover) { \
        occ |= b_; emp &= (u8)~b_; \
    } else { \
        occ |= b_; *used_mask |= b_; *wr_mask |= b_; \
    } \
} while (0)

#define X87_PUSH() do { \
    u8 nr_ = (u8)((rt + 7u) & 7u); \
    u8 b_ = (u8)(1u << nr_); \
    if (discover) { \
        if (occ & b_) return false; \
        if (!(emp & b_)) *entry_need_emp |= b_; \
        occ |= b_; emp &= (u8)~b_; \
    } else { \
        if (occ & b_) return false; \
        occ |= b_; *used_mask |= b_; *wr_mask |= b_; \
    } \
    rt = nr_; \
} while (0)

#define X87_POP() do { \
    u8 b_ = (u8)(1u << rt); \
    if (discover) { \
        if (emp & b_) return false; \
        if (!(occ & b_)) *entry_need_occ |= b_; \
        occ &= (u8)~b_; emp |= b_; \
    } else { \
        if (!(occ & b_)) return false; \
        occ &= (u8)~b_; *used_mask |= b_; \
    } \
    rt = (u8)((rt + 1u) & 7u); \
} while (0)

    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0) || (esc == 7 && m == 0xE0)) {
            // FWAIT / FNOP / FNSTSW AX
        } else if (esc == 1 && m >= 0xE8 && m <= 0xEE) {
            X87_PUSH();
        } else if (esc == 1 && m == 0xE4) {
            X87_NEED_OCC(rt); // FTST
        } else if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xFA || m == 0xFC)) {
            X87_NEED_OCC(rt);
            X87_MARK_WR(rt); // FCHS / FABS / FSQRT / FRNDINT
        } else if (esc == 1 && reg == 0) {
            X87_NEED_OCC(rt + rm); // FLD ST(i): read before push!
            X87_PUSH();
        } else if (esc == 1 && reg == 1) {
            X87_NEED_OCC(rt); // FXCH ST(i)
            if (rm != 0) {
                X87_NEED_OCC(rt + rm);
                X87_MARK_WR(rt);
                X87_MARK_WR(rt + rm);
            }
        } else if (esc == 5 && (reg == 2 || reg == 3)) {
            X87_NEED_OCC(rt); // FST/FSTP ST(i)
            if (rm != 0) {
                u8 target_r = (u8)((rt + rm) & 7u);
                u8 tb = (u8)(1u << target_r);
                if (discover && !(occ & tb) && !(emp & tb))
                    *entry_need_occ |= tb;
                X87_MARK_WR(target_r);
            }
            if (reg == 3)
                X87_POP();
        } else if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) {
            X87_NEED_OCC(rt);
            X87_NEED_OCC(rt + 1);
            X87_POP();
            X87_POP();
        } else if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) {
            X87_NEED_OCC(rt);
            X87_NEED_OCC(rt + rm);
            if (esc == 7)
                X87_POP();
        } else if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) {
            X87_NEED_OCC(rt);
            X87_NEED_OCC(rt + rm);
            if (reg & 1)
                X87_POP();
        } else if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) {
            X87_NEED_OCC(rt);
            X87_NEED_OCC(rt + rm);
            X87_MARK_WR(esc == 0 ? rt : (rt + rm));
            if (esc == 6)
                X87_POP();
        } else {
            return false;
        }
    } else {
        int esc = in->sub, reg = (in->opc >> 3) & 7;
        if (((esc == 1 || esc == 5) && reg == 0) || ((esc == 3 || esc == 7) && reg == 0)) {
            X87_PUSH(); // FLD m32/m64, FILD m32/m16
        } else if ((esc == 1 || esc == 5) && (reg == 2 || reg == 3)) {
            X87_NEED_OCC(rt); // FST/FSTP m32/m64
            if (reg == 3)
                X87_POP();
        } else if (((esc == 3 || esc == 7) && (reg == 1 || reg == 2 || reg == 3)) ||
                   (esc == 7 && reg == 7) || (esc == 5 && reg == 1)) {
            X87_NEED_OCC(rt); // FIST/FISTP/FISTTP m16/m32/m64
            if ((esc == 7 && reg == 7) || (esc == 5 && reg == 1) || reg != 2)
                X87_POP();
        } else if (esc == 0 || esc == 2 || esc == 4 || esc == 6) {
            X87_NEED_OCC(rt); // mem arith & cmp
            if (reg == 2) {
                // FCOM mem (read-only)
            } else if (reg == 3) {
                X87_POP(); // FCOMP mem
            } else {
                X87_MARK_WR(rt);
            }
        } else if ((esc == 1 && reg == 7) || (esc == 5 && reg == 7)) {
            // FNSTCW / FNSTSW m16
        } else {
            return false;
        }
    }

#undef X87_NEED_OCC
#undef X87_MARK_WR
#undef X87_PUSH
#undef X87_POP

    *io_rt = rt;
    *io_occ = occ;
    *io_emp = emp;
    return true;
}

bool t2_x87_analyze_loop(const Insn *body, const u8 *b_kind, const int *b_tgt, const int *b_fall,
                         int bcnt, bool legacy_res, bool has_popcnt,
                         T2X87Plan *out, u8 *out_rel_top, u8 *out_occ) {
    memset(out, 0, sizeof *out);
    out->legacy_res = legacy_res;
    for (int r = 0; r < 8; r++) {
        out->dreg[r] = 0xFFu;
        out->vmap[r] = 0xFFu;
    }
    if (bcnt <= 0 || bcnt > 384)
        return false;

    int x87_ops = 0;
    for (int i = 0; i < bcnt; i++) {
        if (b_kind[i] == 1) // T2_K_COLD_EXIT
            continue;
        if (b_kind[i] != 0) // inline call/ret not supported with x87 residency
            return false;
        const Insn *in = &body[i];
        if (in->op == OP_SSE || in->op == OP_EXT || in->op == OP_LDMXCSR ||
            in->op == OP_STMXCSR || in->op == OP_FXSAVE || in->op == OP_FXRSTOR)
            return false;
        if (in->op == OP_X87) {
            if (!tr_x87_insn_info(in, NULL, NULL, NULL, NULL, NULL))
                return false;
            x87_ops++;
        }
    }
    if (x87_ops == 0)
        return false;

    // Pass 1: Discover entry_need_occ / entry_need_emp and verify net-0 rel_top across all internal CFG paths.
    int8_t rt1[384];
    u8 occ1[384], emp1[384];
    for (int i = 0; i < bcnt; i++) {
        rt1[i] = -1;
        occ1[i] = 0;
        emp1[i] = 0;
    }
    rt1[0] = 0;
    u8 entry_need_occ = 0, entry_need_emp = 0, dummy_u = 0, dummy_w = 0;
    int backedges = 0;
    for (int i = 0; i < bcnt; i++) {
        if (rt1[i] < 0)
            continue;
        if (b_kind[i] != 0)
            continue;
        u8 rt = (u8)rt1[i], occ = occ1[i], emp = emp1[i];
        if (body[i].op == OP_X87) {
            if (!t2_x87_sim_op(&body[i], true, &rt, &occ, &emp,
                               &entry_need_occ, &entry_need_emp, &dummy_u, &dummy_w))
                return false;
        }
        int edges[2] = {b_tgt[i], b_fall[i]};
        for (int ei = 0; ei < 2; ei++) {
            int e = edges[ei];
            if (e == -2) {
                if (rt != 0)
                    return false;
                backedges++;
            } else if (e > i && e < bcnt) {
                if (rt1[e] < 0) {
                    rt1[e] = (int8_t)rt;
                    occ1[e] = occ;
                    emp1[e] = emp;
                } else {
                    if (rt1[e] != (int8_t)rt)
                        return false;
                    // Intersect known constraints at merge; Pass 2 verifies exact concrete equality.
                    occ1[e] &= occ;
                    emp1[e] &= emp;
                }
            } else if (e >= 0 && e <= i) {
                return false; // internal backward edge unsupported
            }
        }
    }
    if (backedges == 0 || (entry_need_occ & entry_need_emp) != 0)
        return false;

    // Pass 2: Concrete forward verification with entry occ = entry_need_occ.
    int8_t rt2[384];
    u8 occ2[384];
    for (int i = 0; i < bcnt; i++) {
        rt2[i] = -1;
        occ2[i] = 0;
        out_rel_top[i] = 0;
        out_occ[i] = entry_need_occ;
    }
    rt2[0] = 0;
    occ2[0] = entry_need_occ;
    u8 used_mask = entry_need_occ, wr_mask = 0;
    backedges = 0;
    for (int i = 0; i < bcnt; i++) {
        if (rt2[i] < 0)
            continue;
        u8 rt = (u8)rt2[i], occ = occ2[i], emp = (u8)~occ;
        out_rel_top[i] = rt;
        out_occ[i] = occ;
        if (b_kind[i] != 0)
            continue;
        if (body[i].op == OP_X87) {
            if (!t2_x87_sim_op(&body[i], false, &rt, &occ, &emp,
                               &entry_need_occ, &entry_need_emp, &used_mask, &wr_mask))
                return false;
        }
        int edges[2] = {b_tgt[i], b_fall[i]};
        for (int ei = 0; ei < 2; ei++) {
            int e = edges[ei];
            if (e == -2) {
                if (rt != 0 || occ != entry_need_occ)
                    return false;
                backedges++;
            } else if (e > i && e < bcnt) {
                if (rt2[e] < 0) {
                    rt2[e] = (int8_t)rt;
                    occ2[e] = occ;
                } else if (rt2[e] != (int8_t)rt || occ2[e] != occ) {
                    return false;
                }
            } else if (e >= 0 && e <= i) {
                return false;
            }
        }
    }
    if (backedges == 0 || used_mask == 0)
        return false;

    // Register allocation: zero-save scratch d25..d31 (skipping d27 if OP_POPCNT without CSSC),
    // then up to 2 borrowed unused guest XMMs (15, 14 in 64-bit/WOW64; 7, 6 in Legacy32).
    // Assign live-in slots to zero-save scratch regs FIRST so push-only slots take borrowed regs when possible.
    u8 pool[7];
    int pool_n = 0;
    for (int dr = 25; dr <= 31; dr++) {
        if (has_popcnt && dr == 27)
            continue;
        pool[pool_n++] = (u8)dr;
    }
    const u8 borrow_cands[2] = { legacy_res ? 7u : 15u, legacy_res ? 6u : 14u };
    int p_idx = 0, b_idx = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (int r = 0; r < 8; r++) {
            if (!(used_mask & (1u << r)))
                continue;
            bool is_live_in = (entry_need_occ & (1u << r)) != 0;
            if ((pass == 0 && !is_live_in) || (pass == 1 && is_live_in))
                continue;
            if (p_idx < pool_n) {
                out->dreg[r] = pool[p_idx++];
            } else if (b_idx < (int)T2_MAX_BORROW_XMM) {
                u8 bv = borrow_cands[b_idx];
                out->dreg[r] = bv;
                out->borrow_vreg[b_idx] = bv;
                out->borrow_slot[b_idx] = (u8)r;
                b_idx++;
            } else {
                return false;
            }
            out->vmap[r] = out->dreg[r];
        }
    }

    out->active = true;
    out->used_mask = used_mask;
    out->live_in_mask = entry_need_occ;
    out->req_empty_mask = (u8)(used_mask & ~entry_need_occ);
    out->wr_mask = wr_mask;
    out->cur_rel_top = 0;
    out->cur_occ = entry_need_occ;
    out->borrow_cnt = (u8)b_idx;
    return true;
}

// Preheader guards + live-in load into zero-save d-regs (borrowed live-in slots staged in d24 / d27).
// Preserves NZCV, R_PF, R_AF, FPSR, and all guest architectural registers/EngineCtx on bailout.
// Returns the single unconditional B bailout trampoline word (to be registered in bail_sites[]).
u32 *t2_x87_emit_preheader_guards(const T2X87Plan *plan) {
    SlowList sl = {.n = 0};
    int sr = plan->legacy_res ? 8 : S3;

    if (plan->legacy_res) {
        add_tbz(&sl, 0, 9, 8);  // !CR0.(TS|EM)
        add_tbz(&sl, 0, 9, 9);  // (fcw & 0x0F3F) == 0x023F
        add_tbz(&sl, 1, 8, 23); // FSW.ES == 0
    } else {
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
        movimm(S5, 0xC);
        logic_reg(1, 0, 0, S1, S1, S5);
        add_cbz(&sl, 1, 1, S1);
        ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        add_tbz(&sl, 1, S3, 23);
        ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
        movimm(S5, 0x0F3F);
        logic_reg(0, 0, 0, S1, S1, S5);
        movimm(S5, 0x023F);
        logic_reg(0, 2, 0, S1, S1, S5);
        add_cbz(&sl, 1, 0, S1);
    }

    emit_x87_guard_mxcsr(&sl);

    // Check rotated fp_tags: ((rot_right(fp_tags, entry_top) & used_mask) == live_in_mask).
    ubfx(0, S0, sr, 0, 3);
    ubfx(0, S1, sr, 8, 8);
    logic_sh(0, 1, 0, S1, S1, S1, 0, 8);
    var_shift(0, 1, S1, S1, S0);
    movimm(S5, plan->used_mask);
    logic_reg(0, 0, 0, S1, S1, S5);
    if (plan->live_in_mask != 0) {
        movimm(S5, plan->live_in_mask);
        logic_reg(0, 2, 0, S1, S1, S5);
    }
    add_cbz(&sl, 1, 0, S1);

    // Load live-in slots (zero guest-state mutation: cold f80->f64 does not touch EngineCtx or w9).
    for (int r = 0; r < 8; r++) {
        if (!(plan->live_in_mask & (1u << r)))
            continue;
        int dst_d = (int)plan->dreg[r];
        if (dst_d < 16) {
            // Borrowed XMM: stage in V_S0 (d24) for borrow #0, or d27 (free when borrow_cnt==2) for borrow #1.
            dst_d = (plan->borrow_cnt >= 2 && plan->borrow_slot[1] == (u8)r) ? 27 : V_S0;
        }
        if (r == 0) {
            ubfx(0, S0, sr, 0, 3);
        } else {
            add_imm(0, 0, 0, S0, sr, (u32)r);
            ubfx(0, S0, S0, 0, 3);
        }
        u32 *miss, *have_d;
        if (plan->legacy_res) {
            movimm(S5, 1);
            var_shift(0, 0, S5, S5, S0);
            logic_reg(0, 0, 0, S2, 9, S5);
            miss = tr_cc;
            cbz(0, 0, S2, 0);
            res_dyn_xfer(0, dst_d, S0); // clobbers S2 ONLY
            have_d = tr_cc;
            b_rel(0);
        } else {
            ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            movimm(S5, 1);
            var_shift(0, 0, S5, S5, S0);
            logic_reg(0, 0, 0, S2, S4, S5);
            miss = tr_cc;
            cbz(0, 0, S2, 0);
            add_reg(1, 0, 0, S1, CTX, S0, 3);
            ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
            fmov_d_x(dst_d, S4);
            have_d = tr_cc;
            b_rel(0);
        }

        patch_cbz_here(miss);
        add_reg(1, 0, 0, S1, CTX, S0, 3);
        ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S1, CTX, S0, 1);
        ldst(1, 2, S5, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
        ubfx(0, S1, S5, 0, 15);
        u32 *is_zero = tr_cc;
        cbz(0, 0, S1, 0);

        movimm(S2, 15361);
        add_reg(0, 1, 0, S1, S1, S2, 0);
        lsr_imm(0, S2, S1, 11);
        add_cbz(&sl, 1, 0, S2);
        add_imm(0, 0, 0, S2, S1, 3);
        add_tbz(&sl, 1, S2, 11);
        emit_f80_to_f64_exact(S4, S1, S5, &sl);
        u32 *got_f80 = tr_cc;
        b_rel(0);

        patch_cbz_here(is_zero);
        add_cbz(&sl, 1, 1, S4); // subnormal -> bail to Tier-1
        ubfx(1, S4, S5, 15, 1);
        lsl_imm(1, S4, S4, 63);

        patch_b(got_f80);
        fmov_d_x(dst_d, S4);
        patch_b(have_d);
    }

    u32 *ok = tr_cc;
    b_rel(0);
    patch_slow(&sl);
    u32 *bail_site = tr_cc;
    b_rel(0);
    patch_b(ok);
    return bail_site;
}

// Finalize preheader after borrowed XMM saves (cannot fault, 0 NZCV touch, 0 FPSR modification).
void t2_x87_emit_preheader_finalize(const T2X87Plan *plan) {
    if (plan->borrow_cnt >= 1 && (plan->live_in_mask & (1u << plan->borrow_slot[0])))
        fmov_d(plan->borrow_vreg[0], V_S0);
    if (plan->borrow_cnt >= 2 && (plan->live_in_mask & (1u << plan->borrow_slot[1])))
        fmov_d(plan->borrow_vreg[1], 27);
    mrs_fpsr(S0);
    ldst(0, 8, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});
}

bool t2_x87_vmap_dirty(const T2X87Plan *plan) {
    if (!plan->active)
        return false;
    for (int r = 0; r < 8; r++) {
        if ((plan->used_mask & (1u << r)) && plan->vmap[r] != plan->dreg[r])
            return true;
    }
    return false;
}

void t2_x87_sync_vmap(T2X87Plan *plan) {
    if (!plan->active)
        return;
    u8 done = 0;
    for (int r = 0; r < 8; r++) {
        if (!(plan->used_mask & (1u << r)) || (done & (1u << r)))
            continue;
        if (plan->vmap[r] == plan->dreg[r]) {
            done |= (u8)(1u << r);
            continue;
        }
        u8 start_reg = plan->dreg[r];
        fmov_d(V_S0, start_reg);
        int cur = r;
        for (int step = 0; step < 8; step++) {
            done |= (u8)(1u << cur);
            u8 src = plan->vmap[cur];
            if (src == start_reg) {
                fmov_d(plan->dreg[cur], V_S0);
                break;
            }
            fmov_d(plan->dreg[cur], src);
            int next = -1;
            for (int k = 0; k < 8; k++) {
                if ((plan->used_mask & (1u << k)) && plan->dreg[k] == src) {
                    next = k;
                    break;
                }
            }
            if (next < 0)
                break;
            cur = next;
        }
    }
    for (int r = 0; r < 8; r++)
        plan->vmap[r] = plan->dreg[r];
}

static void t2_x87_emit_fcom_fsw(const T2X87Plan *plan, int d0, int d1, bool preserve_nzcv) {
    if (preserve_nzcv)
        mrs_nzcv(S4);
    fcmp_d(d0, d1);
    cset(S2, 11);                  // lt: 1 iff LT or UN; 0 iff GT or EQ
    movimm(S1, 0x40u);
    csel(0, S2, S1, S2, 0);        // eq -> C3 (0x40)
    movimm(S1, 0x45u);
    csel(0, S2, S1, S2, 6);        // vs -> C3|C2|C0 (0x45)
    if (preserve_nzcv)
        msr_nzcv(S4);
    if (plan->legacy_res) {
        movimm(S1, 0x47000000u);
        logic_reg(0, 0, 1, 8, 8, S1);
        logic_sh(0, 1, 0, 8, 8, S2, 0, 24);
    } else {
        ldst(1, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fsw)});
        movimm(S1, 0x4700u);
        logic_reg(0, 0, 1, S0, S0, S1);
        logic_sh(0, 1, 0, S0, S0, S2, 0, 8);
        ldst(0, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fsw)});
    }
}

static void t2_x87_emit_fnstsw_val(const T2X87Plan *plan, int rd) {
    if (plan->legacy_res) {
        lsr_imm(0, rd, 8, 16);
        if (plan->cur_rel_top == 0)
            ubfx(0, S1, 8, 0, 3);
        else
            add_imm(0, 0, 0, S1, 8, plan->cur_rel_top);
        bfi(0, rd, S1, 11, 3);
    } else {
        ldst(1, 4, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        lsr_imm(0, rd, S1, 16);
        if (plan->cur_rel_top != 0)
            add_imm(0, 0, 0, S1, S1, plan->cur_rel_top);
        bfi(0, rd, S1, 11, 3);
    }
}

bool t2_x87_try_emit_fcomi_jcc(const Insn *in, const Insn *nx, int live_after_jcc,
                               T2X87Plan *plan, int *out_arm_cc) {
    if (!plan->active || in->op != OP_X87 || !in->rm_reg || nx->op != OP_JCC || live_after_jcc != 0)
        return false;
    int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
    if (!((esc == 3 || esc == 7) && (reg == 5 || reg == 6)))
        return false;
    int arm_cc = -1;
    switch (nx->cc) {
        case 7:  arm_cc = 12; break; // JA  -> GT (GT only)
        case 6:  arm_cc = 13; break; // JBE -> LE (LT | EQ | UN)
        case 3:  arm_cc = 10; break; // JAE -> GE (GT | EQ)
        case 2:  arm_cc = 11; break; // JB  -> LT (LT | UN)
        case 10: arm_cc = 6;  break; // JP  -> VS (UN)
        case 11: arm_cc = 7;  break; // JNP -> VC (ordered)
        default: return false;
    }
    int d0 = t2_x87_reg(plan, 0), di = t2_x87_reg(plan, rm);
    fcmp_d(d0, di);
    if (esc == 7) {
        plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
        plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
    }
    *out_arm_cc = arm_cc;
    return true;
}

bool t2_x87_emit_insn(const Insn *in, T2X87Plan *plan, bool preserve_nzcv,
                      u32 **out_slow_site, bool *out_slow_is_tbz) {
    if (out_slow_site) *out_slow_site = NULL;
    if (out_slow_is_tbz) *out_slow_is_tbz = false;
    if (!plan->active || in->op != OP_X87)
        return false;

    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0))
            return true; // FWAIT / FNOP
        if (esc == 7 && m == 0xE0) {
            t2_x87_emit_fnstsw_val(plan, S0);
            gpr_write(0, 2, false, S0);
            return true;
        }
        if (esc == 1 && m >= 0xE8 && m <= 0xEE) {
            static const u64 kconsts[7] = {
                0x3FF0000000000000ULL, // 1.0
                0x400A934F0979A371ULL, // log2(10)
                0x3FF71547652B82FEULL, // log2(e)
                0x400921FB54442D18ULL, // pi
                0x3FD34413509F79FFULL, // log10(2)
                0x3FE62E42FEFA39EFULL, // ln(2)
                0x0000000000000000ULL, // 0.0
            };
            u8 nr = (u8)((plan->cur_rel_top + 7u) & 7u);
            int dd = (int)plan->vmap[nr];
            if (m == 0xEE) {
                fmov_d_x(dd, XZR);
            } else {
                movimm(S0, kconsts[m - 0xE8]);
                fmov_d_x(dd, S0);
            }
            plan->cur_rel_top = nr;
            plan->cur_occ |= (u8)(1u << nr);
            return true;
        }
        if (esc == 1 && m == 0xE0) {
            int d0 = t2_x87_reg(plan, 0);
            fneg_d(d0, d0);
            return true;
        }
        if (esc == 1 && m == 0xE1) {
            int d0 = t2_x87_reg(plan, 0);
            fabs_d(d0, d0);
            return true;
        }
        if (esc == 1 && m == 0xFA) {
            int d0 = t2_x87_reg(plan, 0);
            fsqrt_d(d0, d0);
            return true;
        }
        if (esc == 1 && m == 0xFC) {
            int d0 = t2_x87_reg(plan, 0);
            frintn_d(d0, d0);
            return true;
        }
        if (esc == 1 && m == 0xE4) {
            fmov_d_x(V_S0, XZR);
            t2_x87_emit_fcom_fsw(plan, t2_x87_reg(plan, 0), V_S0, preserve_nzcv);
            return true;
        }
        if (esc == 1 && reg == 0) {
            int src = t2_x87_reg(plan, rm);
            u8 nr = (u8)((plan->cur_rel_top + 7u) & 7u);
            fmov_d((int)plan->vmap[nr], src);
            plan->cur_rel_top = nr;
            plan->cur_occ |= (u8)(1u << nr);
            return true;
        }
        if (esc == 1 && reg == 1) {
            if (rm != 0) {
                int r0 = t2_x87_rel(plan, 0), ri = t2_x87_rel(plan, rm);
                u8 tmp = plan->vmap[r0];
                plan->vmap[r0] = plan->vmap[ri];
                plan->vmap[ri] = tmp;
            }
            return true;
        }
        if (esc == 5 && (reg == 2 || reg == 3)) {
            int src = t2_x87_reg(plan, 0);
            if (rm != 0) {
                int ri = t2_x87_rel(plan, rm);
                fmov_d((int)plan->vmap[ri], src);
                plan->cur_occ |= (u8)(1u << ri);
            }
            if (reg == 3) {
                plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
                plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
            }
            return true;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) {
            t2_x87_emit_fcom_fsw(plan, t2_x87_reg(plan, 0), t2_x87_reg(plan, 1), preserve_nzcv);
            plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
            plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
            plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
            plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
            return true;
        }
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) {
            fcmp_d(t2_x87_reg(plan, 0), t2_x87_reg(plan, rm));
            movimm(S4, 0x20000000u);
            movimm(S1, 0x00000000u);
            csel(0, S4, S1, S4, 4);
            movimm(S1, 0x60000000u);
            csel(0, S4, S1, S4, 0);
            movimm(S1, 0x40000000u);
            csel(0, S4, S1, S4, 6);
            cset(PFR, 7);
            mov_reg(1, AFR, PFR);
            msr_nzcv(S4);
            if (esc == 7) {
                plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
                plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
            }
            return true;
        }
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) {
            t2_x87_emit_fcom_fsw(plan, t2_x87_reg(plan, 0), t2_x87_reg(plan, rm), preserve_nzcv);
            if (reg & 1) {
                plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
                plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
            }
            return true;
        }
        if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) {
            int d0 = t2_x87_reg(plan, 0), di = t2_x87_reg(plan, rm);
            if (esc == 0) {
                switch (reg) {
                    case 0: fadd_d(d0, d0, di); break;
                    case 1: fmul_d(d0, d0, di); break;
                    case 4: fsub_d(d0, d0, di); break;
                    case 5: fsub_d(d0, di, d0); break;
                    case 6: fdiv_d(d0, d0, di); break;
                    case 7: fdiv_d(d0, di, d0); break;
                }
            } else {
                switch (reg) {
                    case 0: fadd_d(di, di, d0); break;
                    case 1: fmul_d(di, di, d0); break;
                    case 4: fsub_d(di, d0, di); break;
                    case 5: fsub_d(di, di, d0); break;
                    case 6: fdiv_d(di, d0, di); break;
                    case 7: fdiv_d(di, di, d0); break;
                }
                if (esc == 6) {
                    plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
                    plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
                }
            }
            return true;
        }
        return false;
    }

    // Memory operand x87 instructions (all loads/stores happen before any slot mutation -> 100% #PF precise).
    int esc = in->sub, reg = (in->opc >> 3) & 7;
    if ((esc == 1 || esc == 5) && reg == 0) {
        u8 nr = (u8)((plan->cur_rel_top + 7u) & 7u);
        int dd = (int)plan->vmap[nr];
        if (esc == 5) {
            Addr fa = addr_prepare(in, 8);
            x87_vldst(3, true, dd, fa);
        } else {
            Addr fa = addr_prepare(in, 4);
            x87_vldst(2, true, V_S0, fa);
            fcvt_d_s(dd, V_S0);
        }
        plan->cur_rel_top = nr;
        plan->cur_occ |= (u8)(1u << nr);
        return true;
    }
    if ((esc == 3 || esc == 7) && reg == 0) {
        bool is16 = (esc == 7);
        u8 nr = (u8)((plan->cur_rel_top + 7u) & 7u);
        int dd = (int)plan->vmap[nr];
        Addr fa = addr_prepare(in, is16 ? 2 : 4);
        ldst(1, is16 ? 2 : 4, S0, fa);
        if (is16)
            sbfx(0, S0, S0, 0, 16);
        scvtf_d_w(dd, S0);
        plan->cur_rel_top = nr;
        plan->cur_occ |= (u8)(1u << nr);
        return true;
    }
    if ((esc == 1 || esc == 5) && (reg == 2 || reg == 3)) {
        int d0 = t2_x87_reg(plan, 0);
        if (esc == 5) {
            Addr fa = addr_prepare(in, 8);
            x87_vldst(3, false, d0, fa);
        } else {
            fcvt_s_d(V_S0, d0);
            Addr fa = addr_prepare(in, 4);
            x87_vldst(2, false, V_S0, fa);
        }
        if (reg == 3) {
            plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
            plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
        }
        return true;
    }
    if (((esc == 3 || esc == 7) && (reg == 1 || reg == 2 || reg == 3)) ||
        (esc == 7 && reg == 7) || (esc == 5 && reg == 1)) {
        bool is64 = (esc == 7 && reg == 7) || (esc == 5 && reg == 1);
        bool is16 = (esc == 7 && reg >= 1 && reg <= 3);
        bool is_chop = (reg == 1);
        bool is_pop = is64 || (reg != 2);
        int sz = is64 ? 8 : (is16 ? 2 : 4);
        int d0 = t2_x87_reg(plan, 0);
        fmov_x_d(S4, d0);
        ubfx(1, S1, S4, 52, 11);
        movimm(S2, is64 ? 1085 : (is16 ? 1037 : 1053));
        add_reg(0, 1, 0, S2, S1, S2, 0);
        if (out_slow_site) *out_slow_site = tr_cc;
        if (out_slow_is_tbz) *out_slow_is_tbz = true;
        tbz(0, S2, 31, 0);
        if (is_chop) {
            if (is64) fcvtzs_x_d(S0, d0);
            else      fcvtzs_w_d(S0, d0);
        } else {
            if (is64) fcvtns_x_d(S0, d0);
            else      fcvtns_w_d(S0, d0);
        }
        Addr fa = addr_prepare(in, sz);
        ldst(0, sz, S0, fa);
        if (is_pop) {
            plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
            plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
        }
        return true;
    }
    if (esc == 0 || esc == 2 || esc == 4 || esc == 6) {
        int d0 = t2_x87_reg(plan, 0);
        if (esc == 4) {
            Addr fa = addr_prepare(in, 8);
            x87_vldst(3, true, V_S0, fa);
        } else if (esc == 0) {
            Addr fa = addr_prepare(in, 4);
            x87_vldst(2, true, V_S0, fa);
            fcvt_d_s(V_S0, V_S0);
        } else {
            int acc = (esc == 6) ? 2 : 4;
            Addr fa = addr_prepare(in, acc);
            ldst(1, acc, S0, fa);
            if (esc == 6)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(V_S0, S0);
        }
        if (reg == 2 || reg == 3) {
            t2_x87_emit_fcom_fsw(plan, d0, V_S0, preserve_nzcv);
            if (reg == 3) {
                plan->cur_occ &= (u8)~(1u << plan->cur_rel_top);
                plan->cur_rel_top = (u8)((plan->cur_rel_top + 1u) & 7u);
            }
        } else {
            switch (reg) {
                case 0: fadd_d(d0, d0, V_S0); break;
                case 1: fmul_d(d0, d0, V_S0); break;
                case 4: fsub_d(d0, d0, V_S0); break;
                case 5: fsub_d(d0, V_S0, d0); break;
                case 6: fdiv_d(d0, d0, V_S0); break;
                case 7: fdiv_d(d0, V_S0, d0); break;
            }
        }
        return true;
    }
    if ((esc == 1 && reg == 7) || (esc == 5 && reg == 7)) {
        if (esc == 1) {
            if (plan->legacy_res)
                lsr_imm(0, S0, 9, 16);
            else
                ldst(1, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
        } else {
            t2_x87_emit_fnstsw_val(plan, S0);
        }
        Addr fa = addr_prepare(in, 2);
        ldst(0, 2, S0, fa);
        return true;
    }
    return false;
}

// Helper: rotate 8-bit constant `m` left by `shift_reg` (0..7) into `dst_reg` (0 NZCV touch).
static inline void t2_x87_emit_rotl8(int dst_reg, u8 m, int shift_reg) {
    movimm(dst_reg, ((u32)m << 8) | (u32)m);
    var_shift(0, 0, dst_reg, dst_reg, shift_reg);
    ubfx(0, dst_reg, dst_reg, 8, 8);
}

// Emit 0-NZCV architectural exit flush of resident x87 d-regs (including borrowed XMMs BEFORE restore).
void t2_x87_emit_exit_flush(const T2X87Plan *plan, u8 exit_rel_top, u8 exit_occ) {
    if (!plan->active)
        return;
    int sr = plan->legacy_res ? 8 : S3;
    if (!plan->legacy_res)
        ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    ubfx(0, S0, sr, 0, 3); // wS0 = entry_top

    u8 flush_mask = (u8)(exit_occ & plan->wr_mask);
    for (int r = 0; r < 8; r++) {
        if (!(flush_mask & (1u << r)))
            continue;
        if (r == 0) {
            mov_reg(0, S1, S0);
        } else {
            add_imm(0, 0, 0, S1, S0, (u32)r);
            ubfx(0, S1, S1, 0, 3);
        }
        if (plan->legacy_res) {
            res_dyn_xfer(1, S1, (int)plan->dreg[r]); // d(8+p) <- dreg[r], clobbers S2 ONLY
        } else {
            add_reg(1, 0, 0, S2, CTX, S1, 3);
            x87_vldst(3, false, (int)plan->dreg[r], (Addr){.base = S2, .imm = offsetof(EngineCtx, fp_d)});
        }
    }

    bool tags_or_top_changed = (exit_rel_top != 0) || (exit_occ != plan->live_in_mask);
    u8 tag_clr = (u8)(plan->used_mask & ~exit_occ);
    u8 tag_set = (u8)(plan->used_mask & exit_occ);
    if (tags_or_top_changed) {
        if (tag_clr) {
            t2_x87_emit_rotl8(S2, tag_clr, S0);
            logic_sh(0, 0, 1, sr, sr, S2, 0, 8); // bic sr, sr, S2 << 8
        }
        if (tag_set) {
            t2_x87_emit_rotl8(S2, tag_set, S0);
            logic_sh(0, 1, 0, sr, sr, S2, 0, 8); // orr sr, sr, S2 << 8
        }
        if (exit_rel_top != 0) {
            add_imm(0, 0, 0, S1, S0, exit_rel_top);
            bfi(0, sr, S1, 0, 3);
        }
        if (!plan->legacy_res)
            ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    }

    u8 val_clr = tags_or_top_changed ? tag_clr : 0;
    u8 val_set = flush_mask;
    if (val_clr || val_set) {
        if (plan->legacy_res) {
            if (val_clr) {
                t2_x87_emit_rotl8(S2, val_clr, S0);
                logic_reg(0, 0, 1, 9, 9, S2);
            }
            if (val_set) {
                t2_x87_emit_rotl8(S2, val_set, S0);
                logic_reg(0, 1, 0, 9, 9, S2);
            }
        } else {
            ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            if (val_clr) {
                t2_x87_emit_rotl8(S2, val_clr, S0);
                logic_reg(0, 0, 1, S4, S4, S2);
            }
            if (val_set) {
                t2_x87_emit_rotl8(S2, val_set, S0);
                logic_reg(0, 1, 0, S4, S4, S2);
            }
            ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
        }
    }
}

void t2_x87_emit_fpsr_restore(void) {
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});
    emit_fpsr_restore_if_changed(S1, S2);
}
