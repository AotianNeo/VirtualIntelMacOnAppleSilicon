// x87 Complete Extreme Fast Mode + 32-bit Full 8-Slot Resident Pipeline & Static Top Folding:
// - 64-bit / non-resident (!tr_x87_resident): runs directly in EL0 on EngineCtx::fp_d[0..7]
//   tracked by ctx->fp_d_valid, lazily populating from (mm, fp_exp) and flushing back on traps.
// - 32-bit legacy32 compat (tr_x87_resident):
//   * d8..d15 permanently mirror fp_d[0..7] across blocks (0 ctx->fp_d memory loads/stores).
//   * w8 permanently mirrors *(u32*)&ctx->fp_top ({fsw, fp_tags, fp_top}).
//   * w9 permanently mirrors {fcw[31:16], flags[15:8] (bit 8 = !CR0.(TS|EM), bit 9 = strict 0x023F,
//     bit 10 = masked & RC in {0,3}, bit 12 = masked & RC in {0,3} & PC in {0,2,3}, bit 13 = masked), fp_d_valid[7:0]}.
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

u32 x87_fold_mask(void) {
    pthread_once(&x87_fold_mask_once, init_x87_fold_mask);
    return tr_x87_fold_mask;
}

// Set during tr_init, before publishing work to any Tier-2 compiler.
static u32 x87_mode = X87_MODE_ACCURATE;

void x87_set_emitter_mode(u32 mode) {
    x87_mode = mode <= X87_MODE_FAST ? mode : X87_MODE_ACCURATE;
}

int x87_emitter_mode(void) {
    return (int)x87_mode;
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
static void emit_mem_env_always(const Insn *in, int tmp) {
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

static void nonres_mem_env(const Insn *in, int tmp) {
    if (tr_x87_resident)
        return;
    emit_mem_env_always(in, tmp);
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
static inline void fnmsub_d(int dd, int dn, int dm, int da) { E(0x1F608000u | (u32)dm << 16 | (u32)da << 10 | (u32)dn << 5 | (u32)dd); }
static inline void fcsel_d(int dd, int dn, int dm, int cond) { E(0x1E600C00u | (u32)dm << 16 | (u32)cond << 12 | (u32)dn << 5 | (u32)dd); }
static inline void fcmp_d(int dn, int dm) { E(0x1E602000u | (u32)dm << 16 | (u32)dn << 5); }
static inline void scvtf_d_w(int dd, int wn) { E(0x1E620000u | (u32)wn << 5 | (u32)dd); }
static inline void scvtf_d_x(int dd, int xn) { E(0x9E620000u | (u32)xn << 5 | (u32)dd); }
static inline void frint32z_d(int dd, int dn) { E(0x1E684000u | (u32)dn << 5 | (u32)dd); }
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
        u32 *no_pe = tr_cc;
        cbz(0, 1, S2, 0);
        emit_logic_imm32(1, S3, S3, 1u << 21);
        patch_cbz_here(no_pe);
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
        u32 *no_pe = tr_cc;
        cbz(0, 1, S2, 0);
        emit_logic_imm32(1, S3, S3, 1u << 21);
        patch_cbz_here(no_pe);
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
        add_tbz(sl, 0, 9, 13); // (fcw & 0x003F) == 0x003F
        add_tbz(sl, 1, 8, 23);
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
// Guard: CR0.(TS|EM)==0, FSW.ES==0, MXCSR RNE/no-FTZ, and strict PC=53/RC=RNE/masked:
// (fcw & 0x0F3F) == 0x023F (or 0x0E3F for exact_only in non-resident mode; w9[9] in resident mode).
// Used for arithmetic, compare, sqrt, transcendentals, and narrowing m32 stores.
static void emit_x87_guard_precision(SlowList *sl, bool exact_only) {
    emit_x87_guard_mxcsr(sl);
    if (tr_x87_resident) {
        add_tbz(sl, 0, 9, 8);                  // !CR0.(TS|EM)
        if (exact_only) {
            add_tbz(sl, 0, 9, 13);             // masked
            ubfx(0, S1, 9, 25, 3);             // FCW.RC and PC bit 9
            emit_logic_imm32(2, S1, S1, 1);    // PC=53/64, RNE
            add_cbz(sl, 1, 0, S1);
        } else {
            add_tbz(sl, 0, 9, 9);              // PC=53, RNE, masked
        }
        add_tbz(sl, 1, 8, 23);                 // FSW.ES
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

// Store 80-bit value (mm_reg, exp_reg) to [AD]. When straddling a 4KB page boundary
// ((AD & 0xfff) + 9 >= 4096), probe [AD] (lower page) and [AD+9] (upper page) writable
// before mutating memory so neither lower-page nor upper-page #PF leaves partial writes.
// Preserves NZCV on both same-page and cross-page paths.
void emit_x87_store80_at_ad(int mm_reg, int exp_reg, int tmp_reg) {
    Addr a = {.base = AD}, hi = {.base = AD, .imm = 8}, last = {.base = AD, .imm = 9};
    u32 enc;
    logimm(0xfff, 0, &enc);
    E(0x12000000u | enc | (u32)AD << 5 | (u32)tmp_reg);
    add_imm(0, 0, 0, tmp_reg, tmp_reg, 9);
    u32 *same_page = tr_cc;
    tbz(0, tmp_reg, 12, 0);
    ldst(1, 1, tmp_reg, a);
    ldst(0, 1, tmp_reg, a);
    ldst(1, 1, tmp_reg, last);
    ldst(0, 1, tmp_reg, last);
    *same_page |= ((u32)(tr_cc - same_page) & 0x3fffu) << 5;
    ldst(0, 2, exp_reg, hi);
    ldst(0, 8, mm_reg, a);
}

// Fast EL0 FSTP m80 (DB /7)
static void store_m80_fast(const Insn *in) {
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
        mov_reg(0, S3, S0); // preserve p0 across emit_ad_from_in / emit_x87_store80_at_ad / emit_pop_st0
        mov_reg(1, S0, S4); // S0/S1 never clobbered by emit_ad_from_in
        mov_reg(0, S1, S5);
        emit_ad_from_in(in);
        emit_x87_store80_at_ad(S0, S1, S2);
        emit_pop_st0(S3);
    } else {
        emit_x87_store80_at_ad(S4, S5, S2);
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
    emit_x87_store80_at_ad(S0, S1, S2);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

static inline void res_update_w9_fcw(int fcw_reg) {
    // Locked w9 contract (matches Monitor/vectors.s and engine_abi.h):
    //   w9[31:16] = fcw_reg[15:0]
    //   w9[9]     = ((fcw_reg & 0x0F3F) == 0x023F) (strict: masked, RC=0 RNE, PC=2 53-bit)
    //   w9[10]    = masked && RC in {0, 3}
    //   w9[12]    = w9[10] && PC in {0, 2, 3}
    //   w9[13]    = ((fcw_reg & 0x003F) == 0x003F)
    bfi(0, 9, fcw_reg, 16, 16);
    emit_bic_imm32(9, 9, (1u << 9) | (1u << 10) | (1u << 12) | (1u << 13));
    movimm(S1, 0x003Fu);
    logic_reg(0, 0, 1, S1, S1, fcw_reg);
    u32 *unmasked = tr_cc;
    cbz(1, 0, S1, 0);
    emit_logic_imm32(1, 9, 9, 1u << 13);

    lsr_imm(0, S1, fcw_reg, 1);
    logic_reg(0, 2, 0, S1, fcw_reg, S1);
    u32 *bad_rc = tr_cc;
    tbz(1, S1, 10, 0);
    emit_logic_imm32(1, 9, 9, 1u << 10);

    ubfx(0, S1, fcw_reg, 8, 2);
    movimm(S2, 1u);
    logic_reg(0, 2, 0, S2, S1, S2);
    u32 *bad_pc = tr_cc;
    cbz(0, 0, S2, 0);
    emit_logic_imm32(1, 9, 9, 1u << 12);

    movimm(S2, 0x0F00u);
    logic_reg(0, 0, 0, S1, fcw_reg, S2);
    movimm(S2, 0x0200u);
    logic_reg(0, 2, 0, S1, S1, S2);
    u32 *not_strict = tr_cc;
    cbz(1, 0, S1, 0);
    emit_logic_imm32(1, 9, 9, 1u << 9);

    patch_cbz_here(unmasked);
    *bad_rc |= ((u32)(tr_cc - bad_rc) & 0x3fffu) << 5;
    patch_cbz_here(bad_pc);
    patch_cbz_here(not_strict);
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
            add_tbz(&sl, 1, 8, 23); // pending ES: FLDCW may re-mask the exception and clear ES/B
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

    if (!is_store && x87_nonres_fast()) {
        // Refresh x87_fast guards as well as FCW before entering a Turbo region.
        call_monitor(in);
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
        add_tbz(&sl, 1, S1, 7); // monitor recomputes both ES and B when re-masking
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
    if (tr_x87_resident)
        emit_ad_from_in(in);
    emit_mem_env_always(in, S1);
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
static void emit_fcom_body_regs(int p0, int d0, int d1, bool pop, bool preserve_nzcv, bool ordered) {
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
    if (ordered) {
        // FCOM and FTST raise sticky invalid for either kind of NaN.
        // FUCOM accepts a quiet NaN without raising invalid.
        cset(S1, 6); // VS = unordered
        logic_sh(0, 1, 0, sr, sr, S1, 0, 16);
    }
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

static inline void emit_fcom_body(int p0, bool pop, bool ordered) {
    emit_fcom_body_regs(p0, V_S0, V_S1, pop, true, ordered);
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
    // Even under PC=64, exact binary64 operations have no intermediate
    // rounding. Check the operands, result and FPSR before committing.
    bool exact64 = kind_mode == 0 && reg != 2 && reg != 3;
    bool allow_inexact = !exact64 && x87_allow_inexact_pc53();
    bool finite_basic = exact64 && reg < 6;
    // Keep the already loaded operand unchanged even on guard failure.
    // A second read can observe different data or trigger MMIO twice.
    if (!tr_x87_resident)
        fmov_d_x(V_MEM, S0);
    emit_x87_guard_precision(&sl, exact64);
    if (!tr_x87_resident && exact64)
        guard_normal_or_zero(&sl, S0);
    if (tr_x87_resident) {
        int acc = kind_mode == 0 ? 8 : kind_mode == 3 ? 2 : 4;
        Addr fa = addr_prepare(in, acc);
        if (kind_mode == 0) {
            x87_vldst(3, true, V_S1, fa);
            if (exact64) {
                fmov_x_d(S4, V_S1);
                guard_normal_or_zero(&sl, S4);
            }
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
        emit_fcom_body(S0, reg == 3, true);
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
    }
    if (tr_x87_resident)
        emit_ad_from_in(in);
    emit_mem_env_always(in, S1);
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

// S3 holds the pending status until the store succeeds. In resident
// mode its low bits hold the stack slot rather than the packed status.
static void stage_fist_round_flags(bool wide) {
    // The integer rounded from a binary64 is itself exactly
    // representable. Compare absolute IEEE encodings without
    // touching NZCV. A negative difference means rounding up
    // in magnitude. Stage PE and C1 in S3 until the store succeeds.
    if (wide)
        scvtf_d_x(V_S1, S4);
    else
        scvtf_d_w(V_S1, S4);
    fmov_x_d(S1, V_S0);
    fmov_x_d(S2, V_S1);
    ubfx(1, S1, S1, 0, 63);
    ubfx(1, S2, S2, 0, 63);
    add_reg(1, 1, 0, S1, S1, S2, 0);
    u32 *exact_int = tr_cc;
    cbz(0, 1, S1, 0);
    emit_logic_imm32(1, S3, S3, 1u << 21);
    patch_cbz_here(exact_int);
    lsr_imm(1, S1, S1, 63);
    bfi(0, S3, S1, 25, 1);
}

static void commit_resident_fist_flags(void) {
    ubfx(0, S1, S3, 25, 1);
    bfi(0, 8, S1, 25, 1);
    emit_logic_imm32(0, S1, S3, 1u << 21);
    logic_reg(0, 1, 0, 8, 8, S1);
    ubfx(0, S3, S3, 0, 3);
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
    if (tr_x87_resident)
        mov_reg(0, S3, S0);
    if (chop) {
        emit_f64_trunc_int(true);
        bfi(0, S3, XZR, 25, 1);
    } else {
        emit_fcw_round_dispatch(0);
        stage_fist_round_flags(false);
    }
    if (tr_x87_resident) {
        mov_reg(0, S0, S4);
        Addr fa = addr_prepare(in, is16 ? 2 : 4);
        ldst(0, is16 ? 2 : 4, S0, fa);
        commit_resident_fist_flags();
        if (pop)
            emit_pop_st0(S3);
        emit_ad_from_in(in);
    } else {
        ldst(0, is16 ? 2 : 4, S4, a);
        if (pop)
            emit_pop_st0(S0);
        else
            emit_commit_sw();
    }
    emit_mem_env_always(in, S1);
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

// EL0 FILD m64 (DF /5):
// - accurate: exact integer-only 80-bit (mm, fp_exp)
// - balanced: lossless SCVTF into fp_d[]/d8..d15 for [-2^53, 2^53 - 1], exact 80-bit inline outside
// - fast:     use the same guarded conversion to preserve 64-bit integer round-trips
static void fild_m64_fast(const Insn *in) {
    SlowList sl = {.n = 0};
    int sr = sw_reg();
    int mode = x87_emitter_mode();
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
    if (tr_x87_resident)
        emit_ad_from_in(in);
    emit_mem_env_always(in, S4);
    u32 *done_fast = NULL;
    if (mode >= 1) {
        // Outside [-2^53, 2^53 - 1], double rounding loses low integer bits; always use exact 80-bit inline path.
        sbfx(1, S4, S0, 0, 54);
        logic_reg(1, 2, 0, S4, S4, S0);
        u32 *wide_80 = tr_cc;
        cbz(1, 1, S4, 0);
        scvtf_d_x(V_S0, S0); // The range guard guarantees exact conversion in every mode.
        fmov_x_d(S5, V_S0);
        if (tr_x87_resident) {
            mov_reg(1, AD, S2);          // preserve new_top (res_dyn_xfer clobbers S2)
            res_dyn_xfer(3, AD, S5);
            lsr_imm(0, S4, S1, 8);
            logic_reg(0, 1, 0, 9, 9, S4);
            mov_reg(0, S2, AD);
        } else {
            add_reg(1, 0, 0, AD, CTX, S2, 3);
            ldst(0, 8, S5, (Addr){.base = AD, .imm = offsetof(EngineCtx, fp_d)});
            ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            lsr_imm(0, S5, S1, 8);
            logic_reg(0, 1, 0, S4, S4, S5);
            ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
        }
        // Populate authoritative 80-bit mm/fp_exp from S0 as well so MMX/FXSAVE never sees stale bits.
        u32 *fz = tr_cc;
        cbz(0, 1, S0, 0);
        asr_imm(1, S4, S0, 63);
        logic_reg(1, 2, 0, S5, S0, S4);
        add_reg(1, 1, 0, S5, S5, S4, 0);
        clz(1, S4, S5);
        var_shift(1, 0, S5, S5, S4);
        movimm(AD, 16446);
        add_reg(0, 1, 0, S4, AD, S4, 0);
        ubfx(1, AD, S0, 63, 1);
        bfi(0, S4, AD, 15, 1);
        u32 *fstore = tr_cc;
        b_rel(0);
        patch_cbz_here(fz);
        movimm(S5, 0);
        movimm(S4, 0);
        patch_b(fstore);
        add_reg(1, 0, 0, AD, CTX, S2, 3);
        ldst(0, 8, S5, (Addr){.base = AD, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, AD, CTX, S2, 1);
        ldst(0, 2, S4, (Addr){.base = AD, .imm = offsetof(EngineCtx, fp_exp)});
        movimm(S4, (1u << 25) | 7);
        logic_reg(0, 0, 1, sr, sr, S4);
        logic_reg(0, 1, 0, sr, sr, S2);
        logic_reg(0, 1, 0, sr, sr, S1);
        emit_commit_sw();
        done_fast = tr_cc;
        b_rel(0);
        patch_cbz_here(wide_80);
    }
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
    if (done_fast)
        patch_b(done_fast);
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
    if (tr_x87_resident)
        mov_reg(0, S3, S0); // S3[2:0]=p0, S3[21]=staged PE, S3[25]=staged C1 (store-precise)
    if (chop) {
        emit_f64_trunc_int(true); // X_S4 = truncated int64, stages PE in S3
    } else {
        if (!tr_x87_resident)
            guard_normal_or_zero(&sl, S4);
        fmov_d_x(V_S0, S4);
        emit_fcw_round_dispatch(1); // X_S4 = rounded int64
        stage_fist_round_flags(true);
    }
    if (tr_x87_resident) {
        mov_reg(1, S0, S4); // S0 is safe across addr_prepare/ldst
        Addr fa = addr_prepare(in, 8);
        ldst(0, 8, S0, fa);
        commit_resident_fist_flags();
        emit_pop_st0(S3);
        emit_ad_from_in(in);
        emit_mem_env_always(in, S1);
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
        bfi(0, 8, XZR, 25, 1); // exact integer
        emit_pop_st0(S3);
        emit_ad_from_in(in);
        emit_mem_env_always(in, S1);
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
        emit_fcom_body(S0, false, true);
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
        emit_fcom_body(S0, true, esc == 6);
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
        emit_fcom_body(S0, (reg & 1) != 0, esc == 0);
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

    // DA/DB C0..DF: FCMOVcc ST(0), ST(i) — never modifies ARM64 NZCV or R_PF.
    if ((esc == 2 || esc == 3) && reg <= 3) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, rm, &sl);
        if (rm != 0) {
            u32 *skip_move;
            if (reg < 3) {
                static const u8 arm_cc[2][3] = {
                    {3, 0, 9}, // DA: B(LO), E(EQ), BE(LS)
                    {2, 1, 8}, // DB: NB(HS), NE(NE), NBE(HI)
                };
                skip_move = tr_cc;
                b_cond(arm_cc[esc == 3][reg] ^ 1, 0);
            } else {
                logic_sh(0, 2, 0, S1, R_PF, R_PF, 1, 4);
                ubfx(0, S1, S1, 0, 4);
                movimm(S2, 0x9669);
                var_shift(0, 1, S2, S2, S1);
                skip_move = tr_cc;
                tbz(esc == 3 ? 1 : 0, S2, 0, 0);
            }
            if (tr_x87_resident) {
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, AD);
                logic_reg(0, 0, 0, S1, 9, S5);
                u32 *use_80 = tr_cc;
                cbz(0, 0, S1, 0);
                res_dyn_xfer(0, V_S0, AD);
                res_dyn_xfer(1, S0, V_S0);
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, S0);
                logic_reg(0, 1, 0, 9, 9, S5);
                u32 *copy_done = tr_cc;
                b_rel(0);

                patch_cbz_here(use_80);
                add_reg(1, 0, 0, S1, CTX, AD, 3);
                ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
                add_reg(1, 0, 0, S1, CTX, S0, 3);
                ldst(0, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
                add_reg(1, 0, 0, S1, CTX, AD, 1);
                ldst(1, 2, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
                add_reg(1, 0, 0, S1, CTX, S0, 1);
                ldst(0, 2, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, S0);
                logic_reg(0, 0, 1, 9, 9, S5);
                patch_b(copy_done);
            } else {
                ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, AD);
                logic_reg(0, 0, 0, S1, S4, S5);
                u32 *use_80 = tr_cc;
                cbz(0, 0, S1, 0);
                add_reg(1, 0, 0, S1, CTX, AD, 3);
                ldst(1, 8, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
                add_reg(1, 0, 0, S1, CTX, S0, 3);
                ldst(0, 8, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, S0);
                logic_reg(1, 1, 0, S4, S4, S5);
                ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
                u32 *copy_done = tr_cc;
                b_rel(0);

                patch_cbz_here(use_80);
                add_reg(1, 0, 0, S1, CTX, AD, 3);
                ldst(1, 8, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
                add_reg(1, 0, 0, S1, CTX, S0, 3);
                ldst(0, 8, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
                add_reg(1, 0, 0, S1, CTX, AD, 1);
                ldst(1, 2, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
                add_reg(1, 0, 0, S1, CTX, S0, 1);
                ldst(0, 2, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, S0);
                logic_reg(1, 0, 1, S4, S4, S5);
                ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
                patch_b(copy_done);
            }
            if (reg < 3)
                *skip_move |= ((u32)(tr_cc - skip_move) & 0x7ffffu) << 5;
            else
                *skip_move |= ((u32)(tr_cc - skip_move) & 0x3fffu) << 5;
        }
        bfi(0, sr, XZR, 25, 1); // clear FSW.C1
        tr_emit_movimm_gva(S1, in->rip, tr_compat);
        ldst(0, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fip)});
        movimm(S1, in->sub << 8 | in->opc);
        ldst(0, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fop)});
        ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, seg_sel) + 2});
        ldst(0, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcs)});
        emit_commit_sw();
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 F1 (FYL2X) / D9 F9 (FYL2XP1) / D9 F3 (FPATAN) — EL0 polynomial/FMA inline (balanced/fast).
    // Uses only d24..d31 and S1/S2/S4/S5 (S0=p0, AD=p1, S3=sw_reg preserved, FPSR saved in t2_saved_fpsr).
    if (esc == 1 && (m == 0xF1 || m == 0xF9 || m == 0xF3) && x87_allow_inexact_pc53()) {
        static const u64 klog2_c[11] = {
            0x40071547652B82FEULL, // L0_hi = 2/ln2 hi
            0x3C8777D0FFDA0D24ULL, // L0_lo = 2/ln2 lo
            0x3FEEC709DC3A03FDULL, // L1
            0x3FE2776C50EF9BFEULL, // L2
            0x3FDA61762A7ADED9ULL, // L3
            0x3FD484B13D7C02A9ULL, // L4
            0x3FD0C9A84994022DULL, // L5
            0x3FCC68F568D31760ULL, // L6
            0x3FC89F3B1694CFFEULL, // L7
            0x3FC5B9AC9B743F0DULL, // L8
            0x3FC3703C1F4D0FFEULL, // L9
        };
        static const u64 katan_c[13] = {
            0x3FDA827999FCEF32ULL, // sqrt(2)-1
            0xBFD5555555555555ULL, // c1
            0x3FC9999999999953ULL, // c2
            0xBFC249249248D7EEULL, // c3
            0x3FBC71C71C304B68ULL, // c4
            0xBFB745D165DF3F95ULL, // c5
            0x3FB3B1392D9E785CULL, // c6
            0xBFB110E880A7A521ULL, // c7
            0x3FAE19A13B9FC6DFULL, // c8
            0xBFAAC7A938B69C93ULL, // c9
            0x3FA74DDD408BB4C1ULL, // c10
            0xBFA1B33B923AA954ULL, // c11
            0x3F90AD36A455CAFBULL, // c12
        };
        static const u64 kpi_base[4][2] = {
            {0x3FE921FB54442D18ULL, 0x3C81A62633145C07ULL}, // pi/4
            {0x3FF921FB54442D18ULL, 0x3C91A62633145C07ULL}, // pi/2
            {0x4002D97C7F3321D2ULL, 0x3C9A79394C9E8A0AULL}, // 3pi/4
            {0x400921FB54442D18ULL, 0x3CA1A62633145C07ULL}, // pi
        };
        SlowList sl = {.n = 0};
        SlowList sl_fpsr = {.n = 0};
        emit_x87_guard_fcw(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, 1, &sl);
        emit_load_cached_d(S0, V_S0, &sl); // d24 = x (ST(0))
        emit_load_cached_d(AD, V_S1, &sl); // d25 = y (ST(1))

        mrs_fpsr(S1);
        ldst(0, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});

        if (m == 0xF1 || m == 0xF9) { // FYL2X / FYL2XP1
            if (m == 0xF1) {
                fmov_x_d(S1, V_S0);
                add_tbz(&sl_fpsr, 1, S1, 63); // x <= -0.0 or neg NaN
                ubfx(1, S2, S1, 52, 11);
                add_cbz(&sl_fpsr, 0, 0, S2);  // +0 or subnormal
                movimm(S4, 2047);
                logic_reg(0, 2, 0, S4, S2, S4);
                add_cbz(&sl_fpsr, 0, 0, S4);  // +Inf or NaN
                fmov_x_d(S4, V_S1);
                ubfx(1, S5, S4, 52, 11);
                add_cbz(&sl_fpsr, 0, 0, S5);  // y 0/subnormal
                movimm(S2, 2047);
                logic_reg(0, 2, 0, S5, S5, S2);
                add_cbz(&sl_fpsr, 0, 0, S5);  // y Inf/NaN
                movimm(S5, 0x3FF0000000000000ULL);
                logic_reg(1, 2, 0, S5, S1, S5);
                u32 *not_one = tr_cc;
                cbz(1, 1, S5, 0);
                // x == 1.0 -> signed zero matching sign(y)
                movimm(S5, 0x8000000000000000ULL);
                logic_reg(1, 0, 0, S4, S4, S5);
                fmov_d_x(V_S0, S4);
                u32 *log_done = tr_cc;
                b_rel(0);

                patch_cbz_here(not_one);
                // x == 2^k (k != 0) produces exact y * k; bail to monitor for exact 80-bit result and FSW.PE.
                movimm(S2, 0x000FFFFFFFFFFFFFULL);
                logic_reg(1, 0, 0, S2, S1, S2);
                add_cbz(&sl_fpsr, 0, 1, S2);
                ubfx(1, S5, S1, 52, 11);
                add_imm(0, 1, 0, S5, S5, 1023);
                movimm(S2, 0x000FFFFFFFFFFFFFULL);
                logic_reg(1, 0, 0, S1, S1, S2);
                movimm(S2, 0x3FF0000000000000ULL);
                logic_reg(1, 1, 0, S1, S1, S2);
                movimm(S2, 0x3FF6A09E667F3BCDULL); // sqrt(2)
                add_reg(1, 1, 0, S4, S1, S2, 0);
                u32 *lt_sqrt2 = tr_cc;
                tbz(1, S4, 63, 0);
                movimm(S2, 0x0010000000000000ULL);
                add_reg(1, 1, 0, S1, S1, S2, 0);
                add_imm(0, 0, 0, S5, S5, 1);
                *lt_sqrt2 |= ((u32)(tr_cc - lt_sqrt2) & 0x3fffu) << 5;
                sbfx(1, S5, S5, 0, 32);
                fmov_d_x(V_S0, S1);
                scvtf_d_x(26, S5);              // d26 = kd
                movimm(S1, 0x3FF0000000000000ULL);
                fmov_d_x(27, S1);
                fsub_d(V_S0, V_S0, 27);         // f = m - 1.0
                movimm(S1, 0x4000000000000000ULL);
                fmov_d_x(27, S1);
                fadd_d(28, 27, V_S0);           // den = 2.0 + f
                fdiv_d(29, V_S0, 28);           // u = f / den
                fmsub_d(30, 29, 27, V_S0);
                fmsub_d(30, 29, V_S0, 30);
                fdiv_d(30, 30, 28);             // du
                // X87_LOG2_POLY
                fmul_d(V_S0, 29, 29);
                movimm(S1, klog2_c[10]); fmov_d_x(27, S1);
                for (int ci = 9; ci >= 2; ci--) {
                    movimm(S1, klog2_c[ci]); fmov_d_x(28, S1);
                    fmadd_d(27, V_S0, 27, 28);
                }
                fmul_d(V_S0, V_S0, 29);
                fmul_d(27, V_S0, 27);
                movimm(S1, klog2_c[0]); fmov_d_x(V_S0, S1);
                fmul_d(28, 29, V_S0);
                fnmsub_d(31, 29, V_S0, 28);
                fmadd_d(31, 30, V_S0, 31);
                movimm(S1, klog2_c[1]); fmov_d_x(V_S0, S1);
                fmadd_d(31, 29, V_S0, 31);
                fadd_d(31, 31, 27);
                // TwoSum(kd=d26, t_hi=d28) + d31
                fadd_d(V_S0, 26, 28);
                fsub_d(27, V_S0, 26);
                fsub_d(29, V_S0, 27);
                fsub_d(26, 26, 29);
                fsub_d(28, 28, 27);
                fadd_d(26, 26, 28);
                fadd_d(26, 26, 31);
                fmul_d(26, V_S1, 26);
                fmadd_d(V_S0, V_S1, V_S0, 26);
                fmov_x_d(S1, V_S0);
                ubfx(1, S2, S1, 52, 11);
                add_cbz(&sl_fpsr, 0, 0, S2);
                movimm(S4, 1075);
                add_reg(0, 1, 0, S4, S2, S4, 0);
                add_tbz(&sl_fpsr, 1, S4, 31); // exp >= 1075 -> monitor 80-bit precision
                emit_logic_imm32(1, sr, sr, 1u << 21); // transcendental FYL2X sets FSW.PE
                patch_b(log_done);
            } else { // FYL2XP1
                fmov_x_d(S1, V_S0);
                ubfx(1, S2, S1, 0, 63);
                ubfx(1, S4, S2, 52, 11);
                add_cbz(&sl_fpsr, 0, 0, S4);
                movimm(S4, 0x3FD2BEC333018866ULL); // 1 - sqrt(2)/2
                add_reg(1, 1, 0, S4, S4, S2, 0);
                add_tbz(&sl_fpsr, 1, S4, 63);
                fmov_x_d(S1, V_S1);
                ubfx(1, S2, S1, 52, 11);
                add_cbz(&sl_fpsr, 0, 0, S2);
                movimm(S4, 2047);
                logic_reg(0, 2, 0, S4, S2, S4);
                add_cbz(&sl_fpsr, 0, 0, S4);
                movimm(S1, 0x4000000000000000ULL);
                fmov_d_x(27, S1);
                fadd_d(28, 27, V_S0);
                fdiv_d(29, V_S0, 28);
                fmsub_d(30, 29, 27, V_S0);
                fmsub_d(30, 29, V_S0, 30);
                fdiv_d(30, 30, 28);
                // X87_LOG2_POLY
                fmul_d(V_S0, 29, 29);
                movimm(S1, klog2_c[10]); fmov_d_x(27, S1);
                for (int ci = 9; ci >= 2; ci--) {
                    movimm(S1, klog2_c[ci]); fmov_d_x(28, S1);
                    fmadd_d(27, V_S0, 27, 28);
                }
                fmul_d(V_S0, V_S0, 29);
                fmul_d(27, V_S0, 27);
                movimm(S1, klog2_c[0]); fmov_d_x(V_S0, S1);
                fmul_d(28, 29, V_S0);
                fnmsub_d(31, 29, V_S0, 28);
                fmadd_d(31, 30, V_S0, 31);
                movimm(S1, klog2_c[1]); fmov_d_x(V_S0, S1);
                fmadd_d(31, 29, V_S0, 31);
                fadd_d(31, 31, 27);
                fmul_d(26, V_S1, 31);
                fmadd_d(V_S0, V_S1, 28, 26);
                fmov_x_d(S1, V_S0);
                ubfx(1, S2, S1, 52, 11);
                add_cbz(&sl_fpsr, 0, 0, S2);
                movimm(S4, 2047);
                logic_reg(0, 2, 0, S4, S2, S4);
                add_cbz(&sl_fpsr, 0, 0, S4);
                emit_logic_imm32(1, sr, sr, 1u << 21); // non-zero FYL2XP1 in range sets FSW.PE
            }
        } else { // FPATAN: atan2(y=d25, x=d24)
            fmov_x_d(S1, V_S0);
            ubfx(1, S2, S1, 52, 11);
            add_cbz(&sl_fpsr, 0, 0, S2);
            movimm(S4, 2047);
            logic_reg(0, 2, 0, S4, S2, S4);
            add_cbz(&sl_fpsr, 0, 0, S4);
            lsr_imm(1, S5, S1, 63); // S5[0] = xneg
            fmov_x_d(S1, V_S1);
            ubfx(1, S2, S1, 52, 11);
            add_cbz(&sl_fpsr, 0, 0, S2);
            movimm(S4, 2047);
            logic_reg(0, 2, 0, S4, S2, S4);
            add_cbz(&sl_fpsr, 0, 0, S4);
            lsr_imm(1, S2, S1, 63);
            logic_sh(0, 1, 0, S5, S5, S2, 0, 1); // S5[1] = yneg
            fabs_d(V_S0, V_S0);
            fabs_d(V_S1, V_S1);
            // Preserve guest NZCV across both FCMPs in S5[31:28] (restored on both paths and before sl_fpsr).
            mrs_nzcv(S4);
            logic_reg(0, 1, 0, S5, S5, S4);
            fcmp_d(V_S1, V_S0);
            u32 *no_swap = tr_cc;
            b_cond(13, 0); // b.le (ay <= ax)
            emit_logic_imm32(1, S5, S5, 4u); // S5[2] = swapped
            fmov_d(26, V_S0);
            fmov_d(V_S0, V_S1);
            fmov_d(V_S1, 26);
            *no_swap |= ((u32)(tr_cc - no_swap) & 0x7ffffu) << 5;
            movimm(S1, katan_c[0]); // sqrt(2) - 1
            fmov_d_x(26, S1);
            fmul_d(26, 26, V_S0);
            fcmp_d(V_S1, 26);
            u32 *is_mid = tr_cc;
            b_cond(12, 0); // b.gt (lo > thresh * hi)
            // mid == 0
            msr_nzcv(S5);
            fdiv_d(26, V_S1, V_S0);
            fmov_x_d(S2, 26);
            ubfx(1, S2, S2, 52, 11);
            add_cbz(&sl_fpsr, 0, 0, S2);
            fmsub_d(27, 26, V_S0, V_S1);
            fdiv_d(27, 27, V_S0);
            u32 *do_poly = tr_cc;
            b_rel(0);

            // mid == 1
            *is_mid |= ((u32)(tr_cc - is_mid) & 0x7ffffu) << 5;
            msr_nzcv(S5);
            emit_logic_imm32(1, S5, S5, 8u); // S5[3] = mid
            fsub_d(26, V_S1, V_S0);
            fadd_d(27, V_S0, 26);
            fsub_d(27, V_S1, 27);
            fadd_d(28, V_S0, V_S1);
            fsub_d(29, 28, V_S0);
            fsub_d(29, V_S1, 29);
            fdiv_d(30, 26, 28);
            fmov_x_d(S2, 30);
            ubfx(1, S2, S2, 0, 63);
            u32 *u_zero = tr_cc;
            cbz(0, 1, S2, 0);
            lsr_imm(1, S2, S2, 52);
            add_cbz(&sl_fpsr, 0, 0, S2); // subnormal u -> slow
            patch_cbz_here(u_zero);
            fmsub_d(26, 30, 28, 26);
            fmsub_d(26, 30, 29, 26);
            fadd_d(26, 26, 27);
            fdiv_d(27, 26, 28);
            fmov_d(26, 30);

            patch_b(do_poly);
            fmul_d(V_S0, 26, 26); // u2
            movimm(S1, katan_c[12]); fmov_d_x(28, S1);
            for (int ci = 11; ci >= 1; ci--) {
                movimm(S1, katan_c[ci]); fmov_d_x(29, S1);
                fmadd_d(28, V_S0, 28, 29);
            }
            fmul_d(29, 26, V_S0); // u3
            movimm(S1, 0x3FF0000000000000ULL);
            fmov_d_x(30, S1);
            fadd_d(30, 30, V_S0);
            fdiv_d(27, 27, 30);
            fmadd_d(27, 29, 28, 27);
            fadd_d(V_S0, 26, 27);
            fsub_d(V_S1, 26, V_S0);
            fadd_d(V_S1, V_S1, 27);

            emit_logic_imm32(0, S2, S5, 0xDu); // mid | swapped | xneg
            u32 *skip_base = tr_cc;
            cbz(0, 0, S2, 0);
            u32 *b_mid1 = tr_cc;
            tbz(1, S5, 3, 0);
            // mid == 0
            u32 *b_not_swap = tr_cc;
            tbz(0, S5, 2, 0);
            movimm(S1, kpi_base[1][0]); fmov_d_x(26, S1); // pi/2
            movimm(S1, kpi_base[1][1]); fmov_d_x(27, S1);
            u32 *b_add_sx = tr_cc;
            tbz(1, S5, 0, 0);
            u32 *b_neg_at = tr_cc;
            b_rel(0);
            *b_not_swap |= ((u32)(tr_cc - b_not_swap) & 0x3fffu) << 5;
            movimm(S1, kpi_base[3][0]); fmov_d_x(26, S1); // pi
            movimm(S1, kpi_base[3][1]); fmov_d_x(27, S1);
            u32 *b_neg_at2 = tr_cc;
            b_rel(0);
            // mid == 1
            *b_mid1 |= ((u32)(tr_cc - b_mid1) & 0x3fffu) << 5;
            u32 *b_xneg0 = tr_cc;
            tbz(0, S5, 0, 0);
            movimm(S1, kpi_base[2][0]); fmov_d_x(26, S1); // 3pi/4
            movimm(S1, kpi_base[2][1]); fmov_d_x(27, S1);
            u32 *b_add_34 = tr_cc;
            tbz(1, S5, 2, 0);
            u32 *b_neg_at3 = tr_cc;
            b_rel(0);
            *b_xneg0 |= ((u32)(tr_cc - b_xneg0) & 0x3fffu) << 5;
            movimm(S1, kpi_base[0][0]); fmov_d_x(26, S1); // pi/4
            movimm(S1, kpi_base[0][1]); fmov_d_x(27, S1);
            u32 *b_add_14 = tr_cc;
            tbz(0, S5, 2, 0);
            patch_b(b_neg_at);
            patch_b(b_neg_at2);
            patch_b(b_neg_at3);
            fneg_d(V_S0, V_S0);
            fneg_d(V_S1, V_S1);
            *b_add_sx |= ((u32)(tr_cc - b_add_sx) & 0x3fffu) << 5;
            *b_add_34 |= ((u32)(tr_cc - b_add_34) & 0x3fffu) << 5;
            *b_add_14 |= ((u32)(tr_cc - b_add_14) & 0x3fffu) << 5;
            // TwoSum (d26, d27) + (d24, d25)
            fadd_d(28, 26, V_S0);
            fsub_d(29, 28, 26);
            fsub_d(30, 28, 29);
            fsub_d(30, 26, 30);
            fsub_d(V_S0, V_S0, 29);
            fadd_d(30, 30, V_S0);
            fadd_d(30, 30, 27);
            fadd_d(30, 30, V_S1);
            fadd_d(V_S0, 28, 30);
            patch_cbz_here(skip_base);
            u32 *pos_y = tr_cc;
            tbz(0, S5, 1, 0);
            fneg_d(V_S0, V_S0);
            *pos_y |= ((u32)(tr_cc - pos_y) & 0x3fffu) << 5;
            fmov_x_d(S1, V_S0);
            ubfx(1, S2, S1, 52, 11);
            add_cbz(&sl_fpsr, 0, 0, S2);
            movimm(S4, 2047);
            logic_reg(0, 2, 0, S4, S2, S4);
            add_cbz(&sl_fpsr, 0, 0, S4);
            emit_logic_imm32(1, sr, sr, 1u << 21); // non-zero finite FPATAN sets FSW.PE
        }

        ldst(1, 8, S2, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});
        emit_fpsr_restore_if_changed(S2, S1);
        emit_store_cached_d(V_S0, AD);
        bfi(0, sr, XZR, 25, 1); // clear FSW.C1
        emit_pop_st0(S0);
        u32 *done = tr_cc;
        b_rel(0);

        patch_slow(&sl_fpsr);
        ldst(1, 8, S2, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});
        emit_fpsr_restore_if_changed(S2, S1);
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
        if (tr_x87_resident && tr_x87_mode == X87_MODE_FAST && in->sub != 6) {
            emit_x87_res(in);
            return;
        }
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
    // Wide integer loads/stores and m64 arithmetic use the lossless
    // handlers below to retain exact integers and C1/PE on either path.
    bool wide_int = (in->sub == 7 && (reg == 5 || reg == 7)) || (in->sub == 5 && reg == 1);
    if (tr_x87_resident && tr_x87_mode == X87_MODE_FAST && !wide_int && in->sub != 4 &&
        !((in->sub == 1 || in->sub == 5) && reg == 0)) {
        emit_x87_res(in);
        return;
    }
    // Resident 32-bit fast paths skip upfront V_MEM/addr_reg so addr_prepare([ebp/esp+disp], SXTW, tr_ad_page) applies directly;
    // slow tails still emit V_MEM first for exact #NM > #PF ordering.
    if (tr_x87_resident) {
        Addr dummy_ad = {.base = AD};
        if ((in->sub == 1 || in->sub == 5) && reg == 0) {
            load_fast_fp(in, in->sub == 1);
            return;
        }
        if (in->sub == 3 && reg == 5) {
            load_m80_fast(in);
            return;
        }
        if (in->sub == 3 && reg == 7) {
            store_m80_fast(in);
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
        store_m80_fast(in);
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
            emit_x87_store80_at_ad(S0, S1, S2);
            break;
        default:
            break;
    }
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// ---- Cross-instruction x87 macro-fusions (fcom+fnstsw+(test|sahf)+jcc, fldcw+fist*+fldcw, fstp+cvttsd2si, _ftol2_sse, fld+fstp m80) ----

static bool match_x87_fcom_insn(const Insn *in, bool *out_is_mem, int *out_km, int *out_rm,
                                int *out_pop_cnt, bool *out_ordered, bool *out_ftst) {
    if (in->op != OP_X87)
        return false;
    *out_is_mem = false;
    *out_km = 0;
    *out_rm = 0;
    *out_pop_cnt = 0;
    *out_ordered = false;
    *out_ftst = false;
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 1 && m == 0xE4) { *out_ordered = true; *out_ftst = true; return true; } // FTST
        if (esc == 6 && m == 0xD9) { *out_rm = 1; *out_pop_cnt = 2; *out_ordered = true; return true; } // FCOMPP
        if (esc == 2 && m == 0xE9) { *out_rm = 1; *out_pop_cnt = 2; return true; } // FUCOMPP
        if (esc == 0 && (reg == 2 || reg == 3)) { *out_rm = rm; *out_pop_cnt = (reg == 3); *out_ordered = true; return true; } // FCOM/FCOMP
        if (esc == 5 && (reg == 4 || reg == 5)) { *out_rm = rm; *out_pop_cnt = (reg == 5); return true; } // FUCOM/FUCOMP
        return false;
    }
    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 0 || in->sub == 2 || in->sub == 4 || in->sub == 6) && (reg == 2 || reg == 3)) {
        *out_is_mem = true;
        *out_km = in->sub == 4 ? 0 : (in->sub == 0 ? 1 : (in->sub == 2 ? 2 : 3));
        *out_pop_cnt = (reg == 3);
        *out_ordered = true;
        return true;
    }
    return false;
}

static bool match_x87_cmp_jcc_tail(const Insn *in_mid, const Insn *in_jcc,
                                     bool *out_is_sahf, u8 *out_mask, int *out_arm_cc) {
    if (in_jcc->op != OP_JCC)
        return false;
    bool is_sahf = false;
    u8 mask = 0, cc = in_jcc->cc;
    if (in_mid->op == OP_SAHF) {
        if (cc != 2 && cc != 3 && cc != 4 && cc != 5 && cc != 6 && cc != 7 && cc != 10 && cc != 11)
            return false;
        is_sahf = true;
    } else if (in_mid->op == OP_ALU && in_mid->sub == ALU_TEST && in_mid->rm_reg &&
               in_mid->sz == 1 && in_mid->rm == 4 && in_mid->high_rm && in_mid->has_imm) {
        mask = (u8)in_mid->imm;
        if ((mask & ~0x47u) != 0 || (mask & 0x45u) == 0)
            return false;
        if (cc != 4 && cc != 5 && cc != 10 && cc != 11)
            return false;
    } else {
        return false;
    }
    static const u8 fsw_outcomes[4] = {0x00u, 0x01u, 0x40u, 0x45u}; // GT, LT, EQ, UN
    u8 fp_mask = 0;
    for (int k = 0; k < 4; k++) {
        u8 v = fsw_outcomes[k];
        bool taken = false;
        if (is_sahf) {
            bool c0 = (v & 1u) != 0, c2 = (v & 4u) != 0, c3 = (v & 0x40u) != 0;
            switch (cc) {
                case 2: taken = c0; break;
                case 3: taken = !c0; break;
                case 4: taken = c3; break;
                case 5: taken = !c3; break;
                case 6: taken = c0 || c3; break;
                case 7: taken = !c0 && !c3; break;
                case 10: taken = c2; break;
                case 11: taken = !c2; break;
            }
        } else {
            u8 r = v & mask;
            bool zf = (r == 0);
            bool pf = (__builtin_popcount((unsigned)r) & 1) == 0;
            switch (cc) {
                case 4: taken = zf; break;
                case 5: taken = !zf; break;
                case 10: taken = pf; break;
                case 11: taken = !pf; break;
            }
        }
        if (taken)
            fp_mask |= (u8)(1u << k);
    }
    static const signed char fp_to_arm[16] = {
        -1, 12, 4, -2, 0, 10, 9, 7, 6, 8, 11, 1, -3, 5, 13, -1
    };
    int arm_cc = fp_to_arm[fp_mask];
    if (arm_cc == -1)
        return false;
    *out_is_sahf = is_sahf;
    *out_mask = mask;
    *out_arm_cc = arm_cc;
    return true;
}

static bool is_fcom_fnstsw_jcc_seq(const Insn *list, int i, int count, const bool *is_target) {
    if (i + 3 >= count)
        return false;
    if (is_target && (is_target[i + 1] || is_target[i + 2] || is_target[i + 3]))
        return false;
    bool is_mem = false, ordered = false, ftst = false, is_sahf = false;
    int km = 0, rm = 0, pops = 0, arm_cc = -1;
    u8 mask = 0;
    if (!match_x87_fcom_insn(&list[i], &is_mem, &km, &rm, &pops, &ordered, &ftst))
        return false;
    const Insn *i1 = &list[i + 1];
    if (i1->op != OP_X87 || !i1->rm_reg || i1->sub != 7 || i1->opc != 0xE0)
        return false;
    return match_x87_cmp_jcc_tail(&list[i + 2], &list[i + 3], &is_sahf, &mask, &arm_cc);
}

// #3: Macro-fuse fcom/fcomp/fucom/fucomp/fcompp/fucompp/ftst + fnstsw ax + (test ah|sahf) + jcc.
// Only engages when !tr_precise_flags && x87_nonres_fast() and post-jcc arithmetic flags are dead.
bool emit_x87_fcom_fnstsw_jcc(const Insn *list, int idx, int count, const bool *is_target,
                              const u8 *live_after, X87PcMapFn pcm_cb, void *pcm_ctx,
                              X87JccFn jcc_cb, void *jcc_ctx) {
    if (tr_single_step || tr_precise_flags || tr_is_fp_trap() || !x87_nonres_fast() || !jcc_cb)
        return false;
    if (!is_fcom_fnstsw_jcc_seq(list, idx, count, is_target))
        return false;
    if (live_after && (live_after[idx + 3] & F_ARITH) != 0)
        return false;
    const Insn *in0 = &list[idx], *in1 = &list[idx + 1], *in2 = &list[idx + 2], *in3 = &list[idx + 3];
    bool is_mem = false, ordered = false, ftst = false, is_sahf = false;
    int km = 0, rm = 0, pops = 0, arm_cc = -1;
    u8 mask = 0;
    match_x87_fcom_insn(in0, &is_mem, &km, &rm, &pops, &ordered, &ftst);
    match_x87_cmp_jcc_tail(in2, in3, &is_sahf, &mask, &arm_cc);
    (void)mask;
    sse_mmx_cache_reset();
    SlowList sl = {.n = 0};
    SlowList sl_sub = {.n = 0};
    int sr = sw_reg();
    emit_x87_guard_fcw(&sl);
    if (is_mem && !tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in0);
        int acc = km == 0 ? 8 : (km == 3 ? 2 : 4);
        ldst(1, acc, S0, (Addr){.base = AD});
        fmov_d_x(V_MEM, S0);
    }
    emit_st_phys_nonempty(S0, 0, &sl);
    if (is_mem) {
        int acc = km == 0 ? 8 : (km == 3 ? 2 : 4);
        if (tr_x87_resident) {
            Addr fa = addr_prepare(in0, acc);
            if (km == 0) {
                x87_vldst(3, true, V_S1, fa);
                fmov_x_d(S1, V_S1);
                ubfx(1, S2, S1, 0, 63);
                ubfx(1, S4, S2, 52, 11);
                u32 *not_sub = tr_cc;
                cbz(1, 1, S4, 0);
                fmov_d_x(V_MEM, S1);
                add_cbz(&sl_sub, 1, 1, S2); // subnormal m64 -> monitor sets FSW.DE without re-reading
                patch_cbz_here(not_sub);
            } else if (km == 1) {
                ldst(1, 4, S4, fa);
                ubfx(0, S2, S4, 0, 31);
                ubfx(0, S1, S2, 23, 8);
                u32 *not_sub32 = tr_cc;
                cbz(1, 0, S1, 0);
                fmov_d_x(V_MEM, S4);
                add_cbz(&sl_sub, 1, 0, S2); // subnormal m32 -> monitor sets FSW.DE without re-reading
                patch_cbz_here(not_sub32);
                fmov_s_w(V_S1, S4);
                mrs_fpsr(S1);
                fcvt_d_s(V_S1, V_S1);
                emit_fpsr_restore_if_changed(S1, S2);
            } else {
                ldst(1, acc, S4, fa);
                if (km == 3)
                    sbfx(0, S4, S4, 0, 16);
                scvtf_d_w(V_S1, S4);
            }
        } else {
            // S0 now holds p0; recover the preloaded memory operand from V_MEM.
            if (km == 0) {
                fmov_d(V_S1, V_MEM);
                fmov_x_d(S1, V_MEM);
                ubfx(1, S2, S1, 0, 63);
                ubfx(1, S4, S2, 52, 11);
                u32 *not_sub = tr_cc;
                cbz(1, 1, S4, 0);
                add_cbz(&sl, 1, 1, S2); // subnormal m64 -> monitor sets FSW.DE (reuses V_MEM)
                patch_cbz_here(not_sub);
            } else if (km == 1) {
                fmov_x_d(S4, V_MEM);
                ubfx(0, S2, S4, 0, 31);
                ubfx(0, S1, S2, 23, 8);
                u32 *not_sub32 = tr_cc;
                cbz(1, 0, S1, 0);
                add_cbz(&sl, 1, 0, S2); // subnormal m32 -> monitor sets FSW.DE (reuses V_MEM)
                patch_cbz_here(not_sub32);
                fmov_s_w(V_S1, S4);
                mrs_fpsr(S1);
                fcvt_d_s(V_S1, V_S1);
                emit_fpsr_restore_if_changed(S1, S2);
            } else {
                fmov_x_d(S4, V_MEM);
                if (km == 3)
                    sbfx(0, S4, S4, 0, 16);
                scvtf_d_w(V_S1, S4);
            }
        }
        emit_load_cached_d(S0, V_S0, &sl);
    } else if (ftst) {
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_d_x(V_S1, XZR);
    } else {
        emit_st_phys_nonempty(AD, rm, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
    }

    mrs_fpsr(S1);
    fcmp_d(V_S0, V_S1);
    emit_fpsr_restore_if_changed(S1, S2);
    // Write FSW C3/C2/C1/C0 (and sticky IE on ordered unordered NaN) without touching NZCV!
    cset(S2, 11);
    movimm(S1, 0x40u);
    csel(0, S2, S1, S2, 0);
    movimm(S1, 0x45u);
    csel(0, S2, S1, S2, 6);
    movimm(S1, 0x47000000u);
    logic_reg(0, 0, 1, sr, sr, S1);
    logic_sh(0, 1, 0, sr, sr, S2, 0, 24);
    if (ordered) {
        cset(S1, 6); // VS = unordered
        logic_sh(0, 1, 0, sr, sr, S1, 0, 16);
    }
    if (pops == 1) {
        emit_pop_st0(S0);
    } else if (pops == 2) {
        emit_pop_st0(S0);
        emit_pop_st0(AD);
    } else {
        emit_commit_sw();
    }
    // FNSTSW AX always reflects post-pop TOP and C3/C2/C0.
    lsr_imm(0, S0, sr, 16);
    ubfx(0, S1, sr, 0, 3);
    bfi(0, S0, S1, 11, 3);
    gpr_write(0, 2, false, S0);
    if (is_mem)
        nonres_mem_env(in0, S1);
    if (arm_cc >= 0) {
        jcc_cb(jcc_ctx, in3, idx + 3, arm_cc, -1, 0);
    } else {
        // -2 = {GT,LT} (!EQ && !UN), -3 = {EQ,UN} (EQ || UN)
        cset(S4, 0);
        cset(S1, 6);
        logic_reg(0, 1, 0, S4, S4, S1);
        jcc_cb(jcc_ctx, in3, idx + 3, -1, S4, arm_cc == -3 ? 1 : 0);
    }
    u32 *done = tr_cc;
    b_rel(0);

    u32 *sub_to_in1 = NULL;
    if (sl_sub.n > 0) {
        patch_slow(&sl_sub);
        tr_ad_page = ~0ULL;
        if (pcm_cb)
            pcm_cb(pcm_ctx, in0->rip);
        emit_ad_from_in(in0);
        fmov_x_d(S0, V_MEM);
        call_monitor(in0);
        sub_to_in1 = tr_cc;
        b_rel(0);
    }

    patch_slow(&sl);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
    if (pcm_cb)
        pcm_cb(pcm_ctx, in0->rip);
    if (is_mem && !tr_x87_resident) {
        // Reuse the preloaded operand in V_MEM to avoid rereading MMIO on guard failure.
        fmov_x_d(S0, V_MEM);
        call_monitor(in0);
    } else {
        emit_x87(in0);
    }
    if (sub_to_in1)
        patch_b(sub_to_in1);
    if (pcm_cb)
        pcm_cb(pcm_ctx, in1->rip);
    emit_x87(in1);
    emit_int(in2, F_ARITH);
    jcc_cb(jcc_ctx, in3, idx + 3, -1, -1, 0);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
    return true;
}

// #4: Macro-fuse `fldcw [mem1]; fist/fistp [mem2]; fldcw [mem3]` when `mem1` sets RC=3 (chop)
// with all exceptions masked and `mem3` restores the unchanged `c->fcw` without overlapping `mem2`.
int emit_x87_fldcw_fist_bracket(const Insn *list, int idx, int count, const bool *is_target,
                                X87PcMapFn pcm_cb, void *pcm_ctx) {
    // Disabled until cw3 read/fault ordering and resident PE/mem-env commit are strictly preserved.
    (void)list; (void)idx; (void)count; (void)is_target; (void)pcm_cb; (void)pcm_ctx;
    return 0;
    if (is_target && (is_target[idx + 1] || is_target[idx + 2]))
        return 0;
    const Insn *in1 = &list[idx], *in2 = &list[idx + 1], *in3 = &list[idx + 2];
    if (in1->op != OP_X87 || in1->rm_reg || in1->sub != 1 || ((in1->opc >> 3) & 7) != 5)
        return 0;
    if (in3->op != OP_X87 || in3->rm_reg || in3->sub != 1 || ((in3->opc >> 3) & 7) != 5)
        return 0;
    if (in2->op != OP_X87 || in2->rm_reg)
        return 0;
    int reg2 = (in2->opc >> 3) & 7;
    int store_sz = 0;
    bool pop = false;
    u32 max_exp = 0;
    if (in2->sub == 3 && (reg2 == 2 || reg2 == 3)) {
        store_sz = 4; pop = (reg2 == 3); max_exp = 1054; // |x| < 2^31
    } else if (in2->sub == 7 && (reg2 == 2 || reg2 == 3)) {
        store_sz = 2; pop = (reg2 == 3); max_exp = 1038; // |x| < 2^15
    } else if (in2->sub == 7 && reg2 == 7) {
        store_sz = 8; pop = true;        max_exp = 1085; // |x| < 2^62 (safe for emit_f64_trunc_int)
    } else {
        return 0;
    }

    sse_mmx_cache_reset();
    SlowList sl = {.n = 0};
    int sr = sw_reg();
    E(0x4F00E400u | V_MEM); // #NM ahead of any operand #PF on mem1
    emit_x87_guard_masked(&sl);

    // 1. Load cw1 and require all 6 exceptions masked + RC == 3 (truncate).
    int r1 = addr_reg(in1);
    ldst(1, 2, S0, (Addr){.base = r1});
    movimm(S4, 0x0C3F);
    logic_reg(0, 0, 0, S0, S0, S4);
    logic_reg(0, 2, 0, S0, S0, S4);
    add_cbz(&sl, 1, 0, S0);

    // 2. Check ST(0) non-empty and cached double valid, and |x| < 2^max_bit.
    emit_st_phys_nonempty(S0, 0, &sl); // S0 = p0
    if (tr_x87_resident) {
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, S0);
        logic_reg(0, 0, 0, S1, 9, S5);
        add_cbz(&sl, 0, 0, S1);
        res_dyn_xfer(2, S4, S0);
    } else {
        ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
        movimm(S5, 1);
        var_shift(0, 0, S5, S5, S0);
        logic_reg(0, 0, 0, S1, S4, S5);
        add_cbz(&sl, 0, 0, S1);
        add_reg(1, 0, 0, S1, CTX, S0, 3);
        ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    }
    ubfx(1, S1, S4, 52, 11);
    movimm(S5, max_exp);
    add_reg(0, 1, 0, S5, S1, S5, 0);
    add_tbz(&sl, 0, S5, 31);
    fmov_d_x(V_S0, S4); // backup double bits in d24 across addr_reg

    // 3. Load cw3 and verify cw3 == c->fcw. Keep addr3 in S1 (never clobbered by addr_reg).
    if (tr_x87_resident)
        mov_reg(0, S3, S0); // preserve p0 in S3 (sw_reg is w8 when resident)
    else
        fmov_d_x(V_S1, S0); // preserve p0 in d25 (sw_reg is S3 when non-resident)
    int r3 = addr_reg(in3);
    if (r3 != S1)
        mov_reg(1, S1, r3);
    ldst(1, 2, S0, (Addr){.base = S1});
    if (tr_x87_resident)
        lsr_imm(0, S4, 9, 16);
    else
        ldst(1, 2, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    logic_reg(0, 2, 0, S0, S0, S4);
    add_cbz(&sl, 1, 0, S0);

    // 4. Compute addr2 into AD and verify [addr2, addr2+store_sz) does not overlap [addr3, addr3+2).
    // Preserves NZCV via S0.
    int r2 = addr_reg(in2);
    if (r2 != AD)
        mov_reg(1, AD, r2);
    int ov_sf = tr_compat ? 0 : 1;
    add_reg(ov_sf, 1, 0, S4, S1, AD, 0); // addr3 - addr2
    add_imm(ov_sf, 0, 0, S4, S4, 1);     // addr3 - addr2 + 1
    mrs_nzcv(S0);
    movimm(S5, (u64)(store_sz + 1));
    add_reg(ov_sf, 1, 1, XZR, S4, S5, 0); // unsigned compare diff vs store_sz + 1
    cset(S4, 3);                          // 1 iff unsigned(diff) < store_sz + 1 (overlap)
    msr_nzcv(S0);
    add_cbz(&sl, 1, 0, S4);

    // 5. Pure-integer trunc(f64) -> int in X_S4 (0 FP insns, 0 FPSR touch).
    fmov_x_d(S4, V_S0);
    ubfx(1, S1, S4, 52, 11);
    emit_f64_trunc_int(!tr_x87_resident);
    ldst(0, store_sz, S4, (Addr){.base = AD});
    if (tr_x87_resident) {
        mov_reg(0, S0, S3);
        bfi(0, sr, XZR, 25, 1);
    } else {
        fmov_x_d(S0, V_S1);
        bfi(0, sr, XZR, 25, 1);
    }
    if (pop)
        emit_pop_st0(S0);
    else
        emit_commit_sw();
    nonres_mem_env(in2, S1);
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
    if (pcm_cb) pcm_cb(pcm_ctx, in1->rip);
    emit_x87(in1);
    if (pcm_cb) pcm_cb(pcm_ctx, in2->rip);
    emit_x87(in2);
    if (pcm_cb) pcm_cb(pcm_ctx, in3->rip);
    emit_x87(in3);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
    return 3;
}

// #5: FSTP m64; CVTTSD2SI r32, m64 fusion (with 061be1a3 fixes: ldst(0,...) stores and FRINT32Z=0x1E684000u).
void emit_x87_fstp_cvttsd2si(const Insn *in, int dst_gpr) {
    sse_mmx_cache_reset();
    SlowList sl = {.n = 0};
    if (!tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    emit_x87_guard(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    if (tr_x87_resident) {
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare
        Addr fa = addr_prepare(in, 8);
        x87_vldst(3, false, V_S0, fa);
        emit_pop_st0(S3);
        x87_vldst(3, true, V_S0, fa); // preserve CVTTSD2SI read semantics (e.g. MMIO)
    } else {
        fmov_x_d(S4, V_S0);
        ldst(0, 8, S4, (Addr){.base = AD});
        emit_pop_st0(S0);
        nonres_mem_env(in, S1);
        ldst(1, 8, S4, (Addr){.base = AD}); // preserve CVTTSD2SI read semantics (e.g. MMIO)
        fmov_d_x(V_S0, S4);
    }
    frint32z_d(V_S0, V_S0);                            // 0x1E684000u (NOT 0x1E694000u)
    fcvtzs_w_d(dst_gpr, V_S0);
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    call_monitor(in);
    ldst(0, 8, S0, (Addr){.base = AD});                // 061be1a3 fix: store (0), not load (1)
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    ldst(1, 8, S0, (Addr){.base = AD});                // preserve CVTTSD2SI read semantics (e.g. MMIO)
    fmov_d_x(V_S0, S0);
    frint32z_d(V_S0, V_S0);
    fcvtzs_w_d(dst_gpr, V_S0);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Inline the 28-byte 32-bit MSVC _ftol2_sse fast branch. A negative
// spec_top means the dynamic path already has the physical ST0 in S0 and
// the cached double in V_S0. Both paths enter with x87 state committed.
// The stack stores are guest-visible even though the frame is short-lived.
void emit_x87_ftol2_body(const Insn *in, u32 flag_va, int spec_top,
                        X87PcMapFn pcm_cb, void *pcm_ctx, u32 **cold_stack, u32 **cold_flag) {
    // Leave wrapping or split-page stack frames to the regular CALL.
    ubfx(0, S1, 4, 0, 12);
    add_imm(0, 1, 0, S1, S1, 24);
    *cold_stack = tr_cc;
    tbz(1, S1, 31, 0);

    // CALL pushes the return address before the callee can fault on its
    // feature flag. A fault on STR itself must still have the caller's ESP.
    tr_emit_movimm_gva(S1, in->next, true);
    E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | S1);
    if (pcm_cb) pcm_cb(pcm_ctx, in->target);
    tr_emit_movimm_gva(S1, flag_va, true);
    ldst(1, 4, S2, (Addr){.base = S1});
    cbz(1, 0, S2, 3);
    add_imm(0, 0, 0, 4, 4, 4); // undo the push before the normal CALL
    *cold_flag = tr_cc;
    b_rel(0);

    // CMP [flag],0; PUSH EBP; MOV EBP,ESP. Preserve CMP flags on a fault
    // during the push. The helper subsequently leaves AND ESP,-8 flags.
    add_imm(0, 1, 1, XZR, S2, 0);
    mov_reg(0, R_PF, S2);
    mov_reg(0, R_AF, S2);
    if (pcm_cb) pcm_cb(pcm_ctx, in->target + 9);
    E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | 5);
    mov_reg(0, 5, 4);
    add_imm(0, 1, 0, 4, 4, 8);
    movimm(S1, 0xfffffff8u);
    logic_reg(0, 3, 0, 4, 4, S1);
    cfinv(); // x86 CF=0 maps to AArch64 C=1
    mov_reg(0, R_PF, 4);
    mov_reg(0, R_AF, 4);

    if (pcm_cb) pcm_cb(pcm_ctx, in->target + 18);
    x87_vldst(3, false, spec_top < 0 ? V_S0 : 8 + spec_top, (Addr){.base = 4});
    if (spec_top >= 0) movimm(S0, (u32)spec_top);
    emit_pop_st0(S0);
    if (pcm_cb) pcm_cb(pcm_ctx, in->target + 21);
    x87_vldst(3, true, V_S0, (Addr){.base = 4});
    frint32z_d(V_S0, V_S0);
    fcvtzs_w_d(0, V_S0);
    if (pcm_cb) pcm_cb(pcm_ctx, in->target + 26);
    mov_reg(0, 4, 5);
    ldst(1, 4, 5, (Addr){.base = 4});
    add_imm(0, 0, 0, 4, 4, 8); // POP EBP + RET
}

void emit_x87_ftol2_sse_call(const Insn *in, int idx, u32 flag_va,
                             X87PcMapFn pcm_cb, void *pcm_ctx,
                             X87CallFn call_cb, void *call_ctx) {
    if (!pcm_cb) {
        if (call_cb) call_cb(call_ctx, in, idx);
        return;
    }
    SlowList sl = {.n = 0};
    pcm_cb(pcm_ctx, in->rip);
    emit_x87_guard_masked(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    u32 *cold_stack, *cold_flag;
    emit_x87_ftol2_body(in, flag_va, -1, pcm_cb, pcm_ctx, &cold_stack, &cold_flag);
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    *cold_stack |= ((u32)(tr_cc - cold_stack) & 0x3fffu) << 5;
    patch_b(cold_flag);
    pcm_cb(pcm_ctx, in->rip);
    if (call_cb)
        call_cb(call_ctx, in, idx);
    patch_b(done);
    tr_ad_cache_forget();
}

// #11: Zero-conversion FLD m80 + FSTP m80 copy fusion (exact 80-bit transfer, #NM > #PF precise).
bool tr_try_emit_x87_fld_fstp_m80(const Insn *in_fld, const Insn *in_fstp,
                                  X87PcMapFn pcm_cb, void *pcm_ctx) {
    if (tr_single_step || tr_is_fp_trap())
        return false;
    if (in_fld->op != OP_X87 || in_fld->rm_reg || in_fld->sub != 3 || ((in_fld->opc >> 3) & 7) != 5)
        return false;
    if (in_fstp->op != OP_X87 || in_fstp->rm_reg || in_fstp->sub != 3 || ((in_fstp->opc >> 3) & 7) != 7)
        return false;

    sse_mmx_cache_reset();
    SlowList sl = {.n = 0};
    int sr = sw_reg();
    E(0x4F00E400u | V_MEM); // #NM ahead of any operand #PF when CR0.TS=1
    emit_x87_guard_masked(&sl);
    add_imm(0, 1, 0, S2, sr, 1);
    ubfx(0, S2, S2, 0, 3);
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, S2);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 0, S5, sr, S1);
    add_cbz(&sl, 1, 0, S5); // stack overflow -> slow

    int r = addr_reg(in_fld);
    if (r != AD)
        mov_reg(1, AD, r);
    ldst(1, 8, S0, (Addr){.base = AD});
    ldst(1, 2, S4, (Addr){.base = AD, .imm = 8});

    SlowList sl_val = {.n = 0};
    ubfx(0, S5, S4, 0, 15);
    u32 *not_zero = tr_cc;
    cbz(1, 0, S5, 0);
    add_cbz(&sl_val, 1, 1, S0); // denormal -> push once, run emit_x87(in_fstp)
    u32 *val_ok = tr_cc;
    b_rel(0);
    patch_cbz_here(not_zero);
    add_tbz(&sl_val, 0, S0, 63); // unnormal -> push once, run emit_x87(in_fstp)
    add_imm(0, 0, 0, S5, S5, 1);
    add_tbz(&sl_val, 1, S5, 15); // Inf / NaN -> push once, run emit_x87(in_fstp)
    patch_b(val_ok);

    // Push exact 80-bit value so a #PF on FSTP observes exact x87 stack state.
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(0, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(0, 2, S4, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
    movimm(S5, (1u << 25) | 7);
    logic_reg(0, 0, 1, sr, sr, S5);
    logic_reg(0, 1, 0, sr, sr, S2);
    logic_reg(0, 1, 0, sr, sr, S1);
    // Save 16-bit exponent into S1 before emit_clear_cached_bit(S2) clobbers S4 in non-resident mode.
    mov_reg(0, S1, S4);
    emit_clear_cached_bit(S2);
    emit_commit_sw();
    nonres_mem_env(in_fld, S5);

    // Preserve 80-bit value across addr_reg(in_fstp): S0 and S1 are never clobbered by addr_reg.
    if (pcm_cb)
        pcm_cb(pcm_ctx, in_fstp->rip);
    int w = addr_reg(in_fstp);
    if (w != AD)
        mov_reg(1, AD, w);
    emit_x87_store80_at_ad(S0, S1, S2);
    ubfx(0, S0, sr, 0, 3); // pushed new_top
    bfi(0, sr, XZR, 25, 1); // clear C1
    emit_pop_st0(S0);
    nonres_mem_env(in_fstp, S1);
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl_val);
    // Exceptional m80 operand already loaded once into (S0, S4): push once, never re-read in_fld.
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(0, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(0, 2, S4, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
    movimm(S5, (1u << 25) | 7);
    logic_reg(0, 0, 1, sr, sr, S5);
    logic_reg(0, 1, 0, sr, sr, S2);
    logic_reg(0, 1, 0, sr, sr, S1);
    emit_clear_cached_bit(S2);
    emit_commit_sw();
    nonres_mem_env(in_fld, S5);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
    if (pcm_cb)
        pcm_cb(pcm_ctx, in_fstp->rip);
    emit_x87(in_fstp);
    u32 *done_val = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
    if (pcm_cb)
        pcm_cb(pcm_ctx, in_fld->rip);
    emit_x87(in_fld);
    if (pcm_cb)
        pcm_cb(pcm_ctx, in_fstp->rip);
    emit_x87(in_fstp);
    patch_b(done);
    patch_b(done_val);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
    return true;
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
        if ((esc == 2 || esc == 3) && reg <= 3) return true; // FCMOVcc
        return false;
    }
    if (!(tr_x87_fold_mask & 2u))
        return false;
    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 1 || in->sub == 5) && reg == 0) return true; // FLD m32/m64
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) return true; // FST/FSTP m64/m32
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) return true; // mem arith/cmp
    if ((in->sub == 3 || in->sub == 7) && reg == 0) return true; // FILD m32/m16
    if (in->sub == 7 && reg == 5) return false; // FILD m64 -> fild_m64_fast (exact 80-bit + cached)
    if ((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) return true; // FISTTP/FIST/FISTP m32/m16
    if ((in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) return false; // FISTP/FISTTP m64 -> fistp_m64_fast (exact PE/C1/mem_env)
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
        } else if (xf->committed_top < 8 && diff && logimm(diff, 0, &enc)) {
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
        if ((esc == 2 || esc == 3) && reg <= 3) { // FCMOVcc
            u8 s = (u8)((t + rm) & 7);
            if (sym[t] == SYM_FREE || sym[s] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            if (sym[s] == SYM_UNK) { sym[s] = SYM_OCC; entry_req[s] = 1; *entry_valid |= (u8)(1u << s); }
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
    if (((in->sub == 3 || in->sub == 7) && reg == 0) || (in->sub == 7 && reg == 5)) { // FILD m32/m16/m64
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
    int win = max_lookahead <= 0 ? 128 : (max_lookahead > 128 ? 128 : max_lookahead);
    int limit = count < idx + win ? count : idx + win;
    int last_x87 = idx;
    int x87_cnt = 0;
    int useful_cnt = 0;
    int fcmovu_cnt = 0;
    int est_words = 80; // guard + cold tail overhead; stay well within TBNZ 8191-word reach & PAR_CODE_CAP
    int rel_depth = 0;
    int max_needed = 0;
    int step_max[128];

    for (int k = idx; k < limit; k++) {
        if (k > idx && is_target && is_target[k])
            break;
        if (list[k].op == OP_X87) {
            if (!x87_insn_foldable(&list[k]))
                break;
            if (disallow_fldcw && !list[k].rm_reg && list[k].sub == 1 && ((list[k].opc >> 3) & 7) == 5)
                break;
            bool is_fcmovu = list[k].rm_reg && (list[k].sub == 2 || list[k].sub == 3) && ((list[k].opc >> 3) & 7) == 3;
            int step_words = is_fcmovu ? 96 : 80;
            if (x87_cnt >= 48 || (is_fcmovu && fcmovu_cnt >= 12) || est_words + step_words > 4096)
                break;
            est_words += step_words;
            if (is_fcmovu)
                fcmovu_cnt++;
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
                           ((esc == 2 || esc == 3) && reg <= 3) ||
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
                if (((in->sub == 1 || in->sub == 5) && reg == 0) || ((in->sub == 3 || in->sub == 7) && reg == 0) ||
                    (in->sub == 7 && reg == 5)) {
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
            if (est_words + 20 > 4096)
                break;
            est_words += 20;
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
                    tr_emit_movimm_gva(S3, base, true);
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
            if ((esc == 2 || esc == 3) && reg <= 3) // FCMOVcc reads NZCV!
                return false;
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
            emit_fcom_body_regs(xf->cur_top, d0, V_S1, false, preserve_nzcv, true);
            return;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) { // FCOMPP / FUCOMPP
            int d0 = xf_d(xf, 0), d1 = xf_d(xf, 1);
            xf->s2_valid = false;
            emit_fcom_body_regs(xf->cur_top, d0, d1, false, preserve_nzcv, esc == 6);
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
            emit_fcom_body_regs(xf->cur_top, d0, di, false, preserve_nzcv, esc == 0);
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
        if ((esc == 2 || esc == 3) && reg <= 3) { // FCMOVcc ST(0), ST(i) (never touches NZCV)
            if (rm != 0) {
                int d0 = xf_d(xf, 0), di = xf_d(xf, rm);
                if (reg < 3) {
                    static const u8 arm_cc[2][3] = {
                        {3, 0, 9}, // DA: LO, EQ, LS
                        {2, 1, 8}, // DB: HS, NE, HI
                    };
                    fcsel_d(d0, di, d0, arm_cc[esc == 3][reg]);
                } else {
                    logic_sh(0, 2, 0, S1, R_PF, R_PF, 1, 4);
                    ubfx(0, S1, S1, 0, 4);
                    xf->s2_valid = false;
                    movimm(S2, 0x9669);
                    var_shift(0, 1, S2, S2, S1);
                    u32 *skip_mv = tr_cc;
                    tbz(esc == 3 ? 1 : 0, S2, 0, 0);
                    fmov_d(d0, di);
                    *skip_mv |= ((u32)(tr_cc - skip_mv) & 0x3fffu) << 5;
                }
            }
            bfi(0, 8, XZR, 25, 1); // clear C1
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
    if (((in->sub == 3 || in->sub == 7) && reg == 0) || (in->sub == 7 && reg == 5)) { // FILD m32 / m16 / m64(fast)
        bool is64 = (in->sub == 7 && reg == 5);
        bool is16 = (in->sub == 7 && reg == 0);
        Addr a = x87_fold_addr(in, is64 ? 8 : (is16 ? 2 : 4), xf);
        ldst(1, is64 ? 8 : (is16 ? 2 : 4), S0, a);
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        if (is64) {
            mrs_fpsr(S1);
            scvtf_d_x(8 + xf->vreg_map[nt], S0);
            emit_fpsr_restore_if_changed(S1, S4);
        } else {
            if (is16)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(8 + xf->vreg_map[nt], S0);
        }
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
            emit_fcom_body_regs(xf->cur_top, d0, V_S1, false, preserve_nzcv, true);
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

    // Check {CR0.(TS|EM)==0 (w9[8]==1), strict PC=53/RC=RNE/masked (w9[9]==1), req_valid bits set}.
    u32 need_w9 = (1u << 8) | (1u << 9) | (u32)plan->req_valid;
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
        if (in->sub == 7 && reg == 5) { // FILD m64
            *out_write = false; *out_width = 8; return true;
        }
        if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // FST / FSTP m64 / m32
            *out_write = true; *out_width = (in->sub == 1) ? 4 : 8; return true;
        }
        if ((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) { // FIST/FISTP/FISTTP m32/m16
            *out_write = true; *out_width = (in->sub == 7) ? 2 : 4; return true;
        }
        if ((in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) { // FISTP/FISTTP m64
            *out_write = true; *out_width = 8; return true;
        }
        if ((in->sub == 1 && reg == 7) || (in->sub == 5 && reg == 7)) { // FNSTCW / FNSTSW m16
            *out_write = true; *out_width = 2; return true;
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
        case OP_MOV: case OP_MOVBE: {
            if (!in->to_reg && !in->rm_reg) return 0;
            int r = in->to_reg ? in->reg : in->rm;
            bool hi = in->to_reg ? in->high_reg : in->high_rm;
            u16 m = (u16)(1u << (r & 15));
            if (hi && in->sz == 1 && r >= 4 && r < 8)
                m |= (u16)(1u << (r - 4));
            return m;
        }
        case OP_SETCC: case OP_INCDEC: case OP_NEG: case OP_NOT: case OP_SHIFT: {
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

static inline bool nonres_is_fist_mem(const Insn *in);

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
        bool skip_trap_sync = tr_x87_mode == X87_MODE_FAST && has_cls && x87_safe_mem_hit(&list[k], cls_write, cls_width, sm, sm_n, pgs, pg_n, pgs_rw, pg_rw_n);
        bool is_fnstsw_mem = list[k].op == OP_X87 && !list[k].rm_reg && list[k].sub == 5 && ((list[k].opc >> 3) & 7) == 7;
        // Resident FIST* range bailouts call the monitor and must observe synced ST(0)/w8/w9 even on repeated destinations;
        // FNSTSW m16 reads w8 directly for TOP/FSW and must observe synced w8.
        if ((list[k].op == OP_X87 && nonres_is_fist_mem(&list[k])) || is_fnstsw_mem)
            skip_trap_sync = false;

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
            if (list[k].rm_reg && list[k].sub == 7 && list[k].opc == 0xE0) {
                // FNSTSW AX modifies RAX (GPR 0); invalidate cached base/EA state and sm[] entries referencing RAX.
                xf.s2_valid = false;
                xf.ea_valid[0] = false;
                xf.ea_valid[1] = false;
                for (int i = 0; i < sm_n; ) {
                    bool hit_g = (!sm[i].no_base && sm[i].base == 0) ||
                                 (!sm[i].no_index && sm[i].index == 0);
                    if (hit_g)
                        sm[i] = sm[--sm_n];
                    else
                        i++;
                }
            }
        } else {
            const Insn *ii = &list[k];
            bool simple_mov = ii->op == OP_MOV && ii->sz == 4 && !ii->high_reg && !ii->high_rm &&
                              ii->seg == 0 && !ii->addr16 && !ii->riprel &&
                              (ii->rm_reg || (!ii->no_base && ii->no_index && x87_disp_fits_arm_imm(ii->disp, 4)));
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
        if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xFA || m == 0xFC)) return true; // FCHS/FABS/FSQRT/FRNDINT
        if (esc == 1 && (reg == 0 || reg == 1)) return true; // FLD/FXCH ST(i)
        if (esc == 5 && (reg == 0 || reg == 2 || reg == 3)) return true; // FFREE/FST/FSTP ST(i)
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) return (tr_x87_fold_mask & 4u) != 0; // FCOMPP/FUCOMPP
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) return (tr_x87_fold_mask & 4u) != 0; // FCOMI*
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) return (tr_x87_fold_mask & 4u) != 0; // FCOM*
        if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) return true; // bin arith
        if ((esc == 2 || esc == 3) && reg <= 3) return true; // FCMOVcc
        return false;
    }
    if (!(tr_x87_fold_mask & 2u))
        return false;
    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 1 || in->sub == 5) && reg == 0) return true; // FLD m32/m64
    if ((in->sub == 3 || in->sub == 7) && reg == 0) return true; // FILD m32/m16
    if (in->sub == 7 && reg == 5) return false; // FILD m64 -> fild_m64_fast (exact 80-bit + cached)
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) return true; // FST/FSTP m64/m32
    if ((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) return true; // FIST/FISTP/FISTTP m32/m16 (tail)
    if ((in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) return true; // FISTP/FISTTP m64 (tail)
    if ((in->sub == 1 && reg == 7) || (in->sub == 5 && reg == 7)) return true; // FNSTCW / FNSTSW m16
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) return true; // mem arith/cmp
    return false;
}

static inline bool nonres_is_fist_mem(const Insn *in) {
    if (in->op != OP_X87 || in->rm_reg)
        return false;
    int reg = (in->opc >> 3) & 7;
    return ((in->sub == 3 || in->sub == 7) && (reg == 1 || reg == 2 || reg == 3)) ||
           (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1);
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
        if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xE4 || m == 0xFA || m == 0xFC)) {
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
        if ((esc == 2 || esc == 3) && reg <= 3) { // FCMOVcc
            NR_REQ_OCC(rel);
            NR_REQ_OCC((rel + rm) & 7);
            return true;
        }
        return false;
    }
    int reg = (in->opc >> 3) & 7;
    if (((in->sub == 1 || in->sub == 5) && reg == 0) ||
        ((in->sub == 3 || in->sub == 7) && reg == 0) ||
        (in->sub == 7 && reg == 5)) {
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
    if (nonres_is_fist_mem(in)) {
        NR_REQ_OCC(rel);
        bool is64 = (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1);
        if (is64 || reg != 2) {
            sym[rel] = SYM_FREE;
            *cur_rel = (u8)((rel + 1) & 7);
        }
        return true;
    }
    if ((in->sub == 1 && reg == 7) || (in->sub == 5 && reg == 7)) {
        return true; // FNSTCW / FNSTSW m16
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
    int win = max_lookahead <= 0 ? 32 : (max_lookahead > 32 ? 32 : max_lookahead);
    int limit = count < idx + win ? count : idx + win;
    u8 cur_rel = 0, sym[8] = {0}, need_occ = 0, need_free = 0, touched = 0;
    int last_x87 = -1, x87_cnt = 0, useful_cnt = 0, int_cnt = 0, flush_est = 0;
    int est_words = 64; // entry guard + final flush overhead; avoid code-ring bloat on cold tails
    u8 best_need_occ = 0, best_need_free = 0, best_touched = 0;

    for (int k = idx; k < limit; k++) {
        if (k > idx && is_target && is_target[k])
            break;
        if (list[k].op == OP_X87) {
            if (is_fcom_fnstsw_jcc_seq(list, k, count, is_target))
                break; // let #3 fcom+fnstsw+(test|sahf)+jcc macro-fuse cleanly
            if (!nonres_x87_foldable(&list[k]))
                break;
            if (x87_cnt >= 16)
                break;
            bool is_mem_trap = k > idx && x87_fold_insn_may_trap(&list[k]);
            int step_words = 52 + (is_mem_trap ? 36 : 0);
            if (x87_cnt >= 2 && ((is_mem_trap && flush_est >= 2) || est_words + step_words > 420))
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
            est_words += step_words;
            if (is_mem_trap)
                flush_est++;
            if (!is_ctrl_x87(&list[k]))
                useful_cnt++;
            last_x87 = k;
            best_need_occ = need_occ;
            best_need_free = need_free;
            best_touched = touched;
            if (nonres_is_fist_mem(&list[k]))
                break; // FIST* terminates nonres span so slow fallback exits directly to merge_b
        } else if (!int_insn_fold_safe(&list[k])) {
            break;
        } else {
            bool is_mem_trap = k > idx && x87_fold_insn_may_trap(&list[k]);
            int step_words = 16 + (is_mem_trap ? 36 : 0);
            if (int_cnt >= 12 || (x87_cnt >= 2 && ((is_mem_trap && flush_est >= 2) || est_words + step_words > 420)))
                break;
            int_cnt++;
            est_words += step_words;
            if (is_mem_trap)
                flush_est++;
        }
    }
    if (x87_cnt < 2 || useful_cnt < 2 || last_x87 < idx)
        return false;
    if (__builtin_popcount(best_touched) > 6)
        return false;
    memset(plan, 0, sizeof(*plan));
    plan->end = last_x87 + 1;
    plan->x87_count = x87_cnt;
    plan->need_occ = best_need_occ;
    plan->need_free = best_need_free;
    plan->touched = best_touched;
    int next_d = 26; // d26..d31 (6 free FP scratch regs; V_S0=24, V_S1=25 remain temps)
    for (int r = 0; r < 8; r++) {
        if (best_touched & (1u << r)) {
            if (next_d > 31)
                return false; // e467aabc budget guard
            plan->reg_of[r] = (u8)next_d++;
        }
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
    bool clr_c1;
} NonresFoldState;

static void nonres_fold_flush(NonresFoldState *ns) {
    if (ns->fpsr_dirty) {
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, t2_saved_fpsr)});
        emit_fpsr_restore_if_changed(S1, S2);
        ns->fpsr_dirty = false;
    }
    if (!ns->dirty_val && ns->cur_rel == ns->synced_rel && !ns->tags_set && !ns->tags_clr && !ns->clr_c1)
        return;
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    if (ns->synced_rel == 0) {
        ubfx(0, S0, S3, 0, 3);
    } else {
        add_imm(0, 0, 0, S0, S3, (u32)((8u - ns->synced_rel) & 7u));
        ubfx(0, S0, S0, 0, 3);
    }
    // Static TOP==0 specialization: direct constant offsets & zero rotl8 shifts on the dominant path.
    u32 *not_top0 = tr_cc;
    cbz(1, 0, S0, 0);
    for (int r = 0; r < 8; r++) {
        if (!(ns->dirty_val & (1u << r)))
            continue;
        x87_vldst(3, false, ns->vmap[r], (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, fp_d) + (i64)r * 8});
    }
    if (ns->cur_rel != ns->synced_rel || ns->tags_set || ns->tags_clr || ns->clr_c1) {
        if (ns->cur_rel != ns->synced_rel) {
            movimm(S1, ns->cur_rel);
            bfi(0, S3, S1, 0, 3);
        }
        if (ns->clr_c1)
            emit_bic_imm32(S3, S3, 1u << 25);
        if (ns->tags_set)
            emit_logic_imm32(1, S3, S3, (u32)ns->tags_set << 8);
        if (ns->tags_clr)
            emit_bic_imm32(S3, S3, (u32)ns->tags_clr << 8);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        if (ns->tags_set || ns->tags_clr) {
            ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            if (ns->tags_set) {
                movimm(S1, ns->tags_set);
                logic_reg(1, 1, 0, S4, S4, S1);
            }
            if (ns->tags_clr) {
                movimm(S2, ns->tags_clr);
                logic_reg(1, 0, 1, S4, S4, S2);
            }
            ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
        }
    }
    u32 *flush_done = tr_cc;
    b_rel(0);

    patch_cbz_here(not_top0);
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
    if (ns->cur_rel != ns->synced_rel || ns->tags_set || ns->tags_clr || ns->clr_c1) {
        if (ns->cur_rel != ns->synced_rel) {
            add_imm(0, 0, 0, S1, S0, ns->cur_rel);
            bfi(0, S3, S1, 0, 3);
        }
        if (ns->clr_c1)
            emit_bic_imm32(S3, S3, 1u << 25);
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
    patch_b(flush_done);
    ns->dirty_val = 0;
    ns->tags_set = 0;
    ns->tags_clr = 0;
    ns->clr_c1 = false;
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
            if (ns->clr_c1)
                bfi(0, S0, XZR, 9, 1);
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
        if (esc == 1 && (m == 0xE0 || m == 0xE1 || m == 0xFA || m == 0xFC)) { // FCHS/FABS/FSQRT/FRNDINT
            u8 p0 = ns->cur_rel;
            int d0 = ns->vmap[p0];
            if (m == 0xE0)
                fneg_d(d0, d0);
            else if (m == 0xE1)
                fabs_d(d0, d0);
            else if (m == 0xFA) {
                fsqrt_d(d0, d0);
                ns->fpsr_dirty = true;
            } else {
                emit_fcw_round_dispatch_reg(2, d0);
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
        if ((esc == 2 || esc == 3) && reg <= 3) { // FCMOVcc ST(0), ST(i) (never touches NZCV)
            u8 p0 = ns->cur_rel, pi = (u8)((p0 + rm) & 7);
            if (rm != 0) {
                int d0 = ns->vmap[p0], di = ns->vmap[pi];
                if (reg < 3) {
                    static const u8 arm_cc[2][3] = {
                        {3, 0, 9},
                        {2, 1, 8},
                    };
                    fcsel_d(d0, di, d0, arm_cc[esc == 3][reg]);
                } else {
                    logic_sh(0, 2, 0, S1, R_PF, R_PF, 1, 4);
                    ubfx(0, S1, S1, 0, 4);
                    movimm(S2, 0x9669);
                    var_shift(0, 1, S2, S2, S1);
                    u32 *skip_mv = tr_cc;
                    tbz(esc == 3 ? 1 : 0, S2, 0, 0);
                    fmov_d(d0, di);
                    *skip_mv |= ((u32)(tr_cc - skip_mv) & 0x3fffu) << 5;
                }
                ns->dirty_val |= (u8)(1u << p0);
            }
            ns->clr_c1 = true;
            return;
        }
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
    if (((in->sub == 3 || in->sub == 7) && reg == 0) || (in->sub == 7 && reg == 5)) { // FILD m32/m16/m64(fast)
        bool is64 = (in->sub == 7 && reg == 5);
        bool is16 = (in->sub == 7 && reg == 0);
        Addr a = addr_prepare(in, is64 ? 8 : (is16 ? 2 : 4));
        ldst(1, is64 ? 8 : (is16 ? 2 : 4), S0, a);
        u8 nt = (u8)((ns->cur_rel + 7) & 7);
        if (is64) {
            scvtf_d_x(ns->vmap[nt], S0);
            ns->fpsr_dirty = true;
        } else {
            if (is16)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(ns->vmap[nt], S0);
        }
        ns->cur_rel = nt;
        ns->dirty_val |= (u8)(1u << nt);
        ns->tags_set |= (u8)(1u << nt);
        ns->tags_clr &= (u8)~(1u << nt);
        return;
    }
    if ((in->sub == 1 && reg == 7) || (in->sub == 5 && reg == 7)) { // FNSTCW / FNSTSW m16
        Addr a = addr_prepare(in, 2);
        if (in->sub == 1) {
            ldst(1, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
        } else {
            ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
            lsr_imm(0, S0, S3, 16);
            if (ns->clr_c1)
                bfi(0, S0, XZR, 9, 1);
            u32 delta = (u32)((ns->cur_rel - ns->synced_rel) & 7u);
            if (delta)
                add_imm(0, 0, 0, S1, S3, delta);
            else
                mov_reg(0, S1, S3);
            ubfx(0, S1, S1, 0, 3);
            bfi(0, S0, S1, 11, 3);
        }
        ldst(0, 2, S0, a);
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

    // 1. Single entry guard with static TOP==0 specialization (zero NZCV touch).
    SlowList to_cold = {.n = 0};
    emit_x87_guard_fcw(&to_cold); // loads S3 = *(u32*)&ctx->fp_top
    ubfx(0, S0, S3, 0, 3);        // S0 = entry_top (0..7)
    u32 *entry_not_top0 = NULL;
    u32 *entry_loaded = NULL;
    if (plan.need_free || plan.need_occ) {
        entry_not_top0 = tr_cc;
        cbz(1, 0, S0, 0);
        // Fast TOP==0 path: zero shifts, direct constant offsets!
        ubfx(0, S1, S3, 8, 8);
        if (plan.need_free) {
            movimm(S5, plan.need_free);
            logic_reg(0, 0, 0, S5, S1, S5);
            add_cbz(&to_cold, 1, 0, S5);
        }
        if (plan.need_occ) {
            ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            logic_reg(0, 0, 0, S2, S4, S1);
            movimm(S5, plan.need_occ);
            logic_reg(0, 0, 1, S5, S5, S2);
            add_cbz(&to_cold, 1, 0, S5);
            for (int r = 0; r < 8; r++) {
                if (plan.need_occ & (1u << r))
                    x87_vldst(3, true, plan.reg_of[r], (Addr){.base = CTX, .imm = (i64)offsetof(EngineCtx, fp_d) + (i64)r * 8});
            }
        }
        entry_loaded = tr_cc;
        b_rel(0);

        patch_cbz_here(entry_not_top0);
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

    // 2. Load live input slots once into d26..d31 (dynamic-TOP path) and snapshot host FPSR once.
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
    if (entry_loaded)
        patch_b(entry_loaded);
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

    u32 *merge_b = NULL;
    u32 *fist_slow = NULL;
    for (int k = idx; k < plan.end; k++) {
        bool cls_write = false;
        u8 cls_width = 0;
        bool has_cls = x87_memop_classify(&list[k], &cls_write, &cls_width);
        bool skip_trap_sync = tr_x87_mode == X87_MODE_FAST && has_cls && x87_safe_mem_hit(&list[k], cls_write, cls_width, sm, sm_n, pgs, pg_n, pgs_rw, pg_rw_n);
        // Resident FIST* range bailouts call the monitor and must observe synced ST(0)/w8/w9 even on repeated destinations.
        if (list[k].op == OP_X87 && nonres_is_fist_mem(&list[k]))
            skip_trap_sync = false;
        if (k > idx && x87_fold_insn_may_trap(&list[k]) && !skip_trap_sync) {
            nonres_fold_flush(&ns);
            if (pcm_cb)
                pcm_cb(pcm_ctx, list[k].rip);
        }
        if (has_cls)
            x87_safe_mem_add(&list[k], cls_write, cls_width, sm, &sm_n, &sm_next, pgs, &pg_n, &pg_next, pgs_rw, &pg_rw_n, &pg_rw_next);

        u16 wmask = 0;
        if (list[k].op == OP_X87 && nonres_is_fist_mem(&list[k])) {
            // Flush folded state and delegate to emit_x87() (fistp_m64_fast / fist_int_fast) for exact PE/C1/FIP/FDP/FOP.
            const Insn *fi = &list[k];
            nonres_fold_flush(&ns);
            if (pcm_cb)
                pcm_cb(pcm_ctx, fi->rip);
            emit_x87(fi);
            fist_slow = tr_cc;
            break;
        }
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
    if (!fist_slow)
        nonres_fold_flush(&ns);
    merge_b = tr_cc;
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
    (void)x87_fold_mask();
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
        for (int i = 0; i < to_cold.n && i < 6; i++) {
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

// Forward branches: point one at the current position, whatever its form (b, b.cond/cbz, tbz).
static void x87_land(u32 *at) {
    u32 words = (u32)(tr_cc - at), op = *at;
    if ((op & 0x7C000000u) == 0x14000000u) *at |= words & 0x3FFFFFFu;
    else if ((op & 0x7E000000u) == 0x36000000u) *at |= (words & 0x3FFFu) << 5;
    else *at |= (words & 0x7FFFFu) << 5;
}
static inline void v_ldst_d(bool load, int vt, int rn, u32 imm) {
    E((load ? 0xFD400000u : 0xFD000000u) | ((imm >> 3) << 10) | (u32)rn << 5 | (u32)vt);
}

static inline void v_fcvt_s_to_d(int vd, int sn) { E(0x1E22C000u | (u32)sn << 5 | (u32)vd); }
static inline void v_fcvt_d_to_s(int sd, int dn) { E(0x1E624000u | (u32)dn << 5 | (u32)sd); }
static inline void v_scvtf_d_w(int vd, int wn) { E(0x1E620000u | (u32)wn << 5 | (u32)vd); }
static inline void v_scvtf_d_x(int vd, int xn) { E(0x9E620000u | (u32)xn << 5 | (u32)vd); }
static inline void v_fmov_d(int vd, int dn) { E(0x1E604000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fneg_d(int vd, int dn) { E(0x1E614000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fabs_d(int vd, int dn) { E(0x1E60C000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fsqrt_d(int vd, int dn) { E(0x1E61C000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fcmp_d(int dn, int dm) { E(0x1E602000u | (u32)dm << 16 | (u32)dn << 5); }

// ---- Block-level register-cached native-FP x87 Turbo Regions ----

enum {
    TK_NONE = 0,
    TK_NOP,
    TK_INT,
    TK_FLD_M32,
    TK_FLD_M64,
    TK_FILD_M32,
    TK_FILD_M16,
    TK_FILD_M64,
    TK_FLDZ,
    TK_FLD1,
    TK_FLDCST,
    TK_FLD_ST,
    TK_FXCH,
    TK_FCHS,
    TK_FABS,
    TK_FSQRT,
    TK_FST_ST,
    TK_FFREE,
    TK_ARITH_MEM,
    TK_ARITH_REG,
    TK_CMP_MEM,
    TK_CMP_REG,
    TK_STORE_MEM,
    TK_FIST_MEM,
    TK_FNSTSW_AX,
    TK_FCOMI,
    TK_FCMOV,
    TK_TRANS,
};

typedef struct {
    u8 kind;
    u8 rm;
    u8 arith_op;
    u8 int_sz;
    u8 cst_idx;
    u8 trans_op;
    u8 fcmov_cond;
    bool mem64;
    bool dst_is_rm;
    bool pop;
    u8 pop_count;
    bool cmp_ftst;
    bool cmp_ordered;
    bool fist_chop;
    bool int_mem_load;
    bool int_writes_flags;
} TurboOp;

static bool classify_turbo_int(const Insn *in, u8 live_after, TurboOp *out,
                               u32 *in_mask_out, u8 *dst_gpr_out, bool *full_write_out) {
    u32 in_mask = 0;
    u8 dst_gpr = 0;
    bool full_write = false;
    bool mem_load = false;
    bool writes_flags = false;

    u32 mem_regs = 0;
    if (!in->rm_reg && !in->riprel) {
        if (!in->no_base)
            mem_regs |= 1u << in->base;
        if (!in->no_index)
            mem_regs |= 1u << in->index;
    }

    switch (in->op) {
        case OP_LEA:
            in_mask = mem_regs;
            dst_gpr = in->reg;
            full_write = (in->sz >= 4);
            break;
        case OP_MOV:
            if (!in->rm_reg && !in->to_reg)
                return false; // memory store
            if (in->has_imm) {
                u8 rd = in->to_reg ? in->reg : in->rm;
                bool hi = in->to_reg ? in->high_reg : in->high_rm;
                dst_gpr = (in->sz == 1 && hi) ? (u8)(rd - 4) : rd;
                full_write = (in->sz >= 4);
            } else if (in->rm_reg) {
                u8 src = in->to_reg ? in->rm : in->reg;
                bool shi = in->to_reg ? in->high_rm : in->high_reg;
                u8 rd = in->to_reg ? in->reg : in->rm;
                bool dhi = in->to_reg ? in->high_reg : in->high_rm;
                in_mask = 1u << ((in->sz == 1 && shi) ? (src - 4) : src);
                dst_gpr = (in->sz == 1 && dhi) ? (u8)(rd - 4) : rd;
                full_write = (in->sz >= 4);
            } else {
                in_mask = mem_regs;
                mem_load = true;
                dst_gpr = (in->sz == 1 && in->high_reg) ? (u8)(in->reg - 4) : in->reg;
                full_write = (in->sz >= 4);
            }
            break;
        case OP_MOVZX:
        case OP_MOVSX:
            dst_gpr = in->reg;
            full_write = (in->sz >= 4);
            if (in->rm_reg) {
                u8 src = (in->srcsz == 1 && in->high_rm) ? (u8)(in->rm - 4) : in->rm;
                in_mask = 1u << src;
            } else {
                in_mask = mem_regs;
                mem_load = true;
            }
            break;
        case OP_ALU:
            if (in->lock || in->sz < 4 || (!in->rm_reg && !in->to_reg))
                return false;
            if (in->sub != ALU_ADD && in->sub != ALU_SUB && in->sub != ALU_AND &&
                in->sub != ALU_OR && in->sub != ALU_XOR)
                return false;
            dst_gpr = in->to_reg ? in->reg : in->rm;
            full_write = true;
            writes_flags = (live_after != 0);
            if (in->sub == ALU_XOR && in->rm_reg && in->reg == in->rm) {
                in_mask = 0;
            } else {
                in_mask = 1u << dst_gpr;
                if (!in->rm_reg) {
                    in_mask |= mem_regs;
                    mem_load = true;
                } else if (!in->has_imm) {
                    u8 src = in->to_reg ? in->rm : in->reg;
                    in_mask |= 1u << src;
                }
            }
            break;
        case OP_INCDEC:
            if (in->lock || !in->rm_reg || in->sz < 4 || live_after != 0)
                return false;
            dst_gpr = in->rm;
            in_mask = 1u << dst_gpr;
            full_write = true;
            break;
        case OP_SHIFT:
            if (!in->rm_reg || in->sz < 4 || live_after != 0)
                return false;
            if (in->sub != SH_SHL && in->sub != SH_SAL && in->sub != SH_SHR && in->sub != SH_SAR)
                return false;
            dst_gpr = in->rm;
            in_mask = 1u << dst_gpr;
            if (in->by_cl)
                in_mask |= 1u << 1; // rcx/cl
            full_write = true;
            break;
        default:
            return false;
    }

    out->kind = TK_INT;
    out->int_mem_load = mem_load;
    out->int_writes_flags = writes_flags;
    *in_mask_out = in_mask;
    *dst_gpr_out = dst_gpr;
    *full_write_out = full_write;
    return true;
}

static TurboOp classify_turbo_x87(const Insn *in) {
    TurboOp t = {0};
    if (in->op == OP_NOP && in->sub == 0) {
        t.kind = TK_NOP;
        return t;
    }
    if (in->op != OP_X87)
        return t;
    u32 esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
    if (!in->rm_reg) {
        if (esc == 1 && reg == 0) { t.kind = TK_FLD_M32; return t; }
        if (esc == 5 && reg == 0) { t.kind = TK_FLD_M64; return t; }
        if (esc == 3 && reg == 0) { t.kind = TK_FILD_M32; return t; }
        if (esc == 7 && reg == 0) { t.kind = TK_FILD_M16; return t; }
        if (esc == 7 && reg == 5) { t.kind = TK_FILD_M64; return t; }
        if ((esc == 0 || esc == 4 || esc == 2 || esc == 6) && reg != 2 && reg != 3) {
            t.kind = TK_ARITH_MEM;
            t.mem64 = (esc == 4);
            t.int_sz = (esc == 2) ? 4 : (esc == 6) ? 2 : 0;
            t.arith_op = (u8)reg;
            return t;
        }
        if ((esc == 0 || esc == 4 || esc == 2 || esc == 6) && (reg == 2 || reg == 3)) {
            t.kind = TK_CMP_MEM;
            t.mem64 = (esc == 4);
            t.int_sz = (esc == 2) ? 4 : (esc == 6) ? 2 : 0;
            t.pop_count = (u8)(reg == 3 ? 1 : 0);
            t.cmp_ordered = true;
            return t;
        }
        if ((esc == 1 || esc == 5) && (reg == 2 || reg == 3)) {
            t.kind = TK_STORE_MEM;
            t.mem64 = (esc == 5);
            t.pop = (reg == 3);
            return t;
        }
        if ((esc == 3 || esc == 7) && reg >= 1 && reg <= 3) {
            t.kind = TK_FIST_MEM;
            t.int_sz = (esc == 3) ? 4 : 2;
            t.fist_chop = (reg == 1);
            t.pop = (reg != 2);
            return t;
        }
        if ((esc == 5 && reg == 1) || (esc == 7 && reg == 7)) {
            t.kind = TK_FIST_MEM;
            t.int_sz = 8;
            t.fist_chop = (esc == 5);
            t.pop = true;
            return t;
        }
        return t;
    }
    if (esc == 8) return t; // fwait
    if (esc == 1 && reg == 0) { t.kind = TK_FLD_ST; t.rm = (u8)rm; return t; }
    if (esc == 1 && reg == 1) { t.kind = TK_FXCH; t.rm = (u8)rm; return t; }
    if (esc == 1 && m == 0xE0) { t.kind = TK_FCHS; return t; }
    if (esc == 1 && m == 0xE1) { t.kind = TK_FABS; return t; }
    if (esc == 1 && m == 0xE4) { t.kind = TK_CMP_REG; t.cmp_ftst = true; t.cmp_ordered = true; return t; }
    if (esc == 1 && m == 0xE8) { t.kind = TK_FLD1; return t; }
    if (esc == 1 && m == 0xEE) { t.kind = TK_FLDZ; return t; }
    if (tr_x87_mode >= X87_MODE_FAST && esc == 1 && m >= 0xE9 && m <= 0xED) {
        t.kind = TK_FLDCST;
        t.cst_idx = (u8)(m - 0xE9);
        return t;
    }
    if (tr_x87_mode >= X87_MODE_BALANCED && (tr_x87_stubs_mask & 0x400000u) && esc == 1) {
        int top = -1;
        switch (m) {
            case 0xFE: top = 0; break; // fsin
            case 0xFF: top = 1; break; // fcos
            case 0xFB: top = 2; break; // fsincos
            case 0xF2: top = 3; break; // fptan
            case 0xF3: top = 4; break; // fpatan
            case 0xF0: top = 5; break; // f2xm1
            case 0xF1: top = 6; break; // fyl2x
            case 0xF9: top = 7; break; // fyl2xp1
            case 0xFD: top = 8; break; // fscale
            default: break;
        }
        if (top >= 0) {
            t.kind = TK_TRANS;
            t.trans_op = (u8)top;
            return t;
        }
    }
    if (esc == 1 && m == 0xFA) { t.kind = TK_FSQRT; return t; }
    if (esc == 5 && reg == 0) { t.kind = TK_FFREE; t.rm = (u8)rm; return t; }
    if (esc == 5 && (reg == 2 || reg == 3)) {
        t.kind = TK_FST_ST;
        t.rm = (u8)rm;
        t.pop = (reg == 3);
        return t;
    }
    if (esc == 0 && (reg == 2 || reg == 3)) {
        t.kind = TK_CMP_REG;
        t.rm = (u8)rm;
        t.pop_count = (u8)(reg == 3 ? 1 : 0);
        t.cmp_ordered = true;
        return t;
    }
    if (esc == 5 && (reg == 4 || reg == 5)) {
        t.kind = TK_CMP_REG;
        t.rm = (u8)rm;
        t.pop_count = (u8)(reg == 5 ? 1 : 0);
        return t;
    }
    if (esc == 6 && m == 0xD9) {
        t.kind = TK_CMP_REG;
        t.rm = 1;
        t.pop_count = 2;
        t.cmp_ordered = true;
        return t;
    }
    if (esc == 2 && m == 0xE9) {
        t.kind = TK_CMP_REG;
        t.rm = 1;
        t.pop_count = 2;
        return t;
    }
    if ((esc == 0 || esc == 4 || esc == 6) && reg != 2 && reg != 3) {
        bool dst_is_rm = (esc == 4 || esc == 6);
        t.kind = TK_ARITH_REG;
        t.rm = (u8)rm;
        t.dst_is_rm = dst_is_rm;
        t.pop = (esc == 6);
        t.arith_op = (u8)(dst_is_rm ? (reg >= 4 ? (reg ^ 1) : reg) : reg);
        return t;
    }
    if (esc == 7 && m == 0xE0) {
        t.kind = TK_FNSTSW_AX;
        return t;
    }
    if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) {
        t.kind = TK_FCOMI;
        t.rm = (u8)rm;
        t.pop = (esc == 7);
        return t;
    }
    if ((esc == 2 || esc == 3) && reg <= 3) {
        static const u8 fcmov_map[2][4] = {
            {3, 0, 9, 0x10}, // DA: B(LO), E(EQ), BE(LS), U(PF==1)
            {2, 1, 8, 0x11}, // DB: NB(HS), NE(NE), NBE(HI), NU(PF==0)
        };
        t.kind = TK_FCMOV;
        t.rm = (u8)rm;
        t.fcmov_cond = fcmov_map[esc == 3][reg];
        return t;
    }
    return t;
}

static bool turbo_is_terminal(u8 kind) {
    return kind == TK_FNSTSW_AX || kind == TK_FIST_MEM;
}

static bool turbo_touches_mem(u8 kind) {
    return kind == TK_FLD_M32 || kind == TK_FLD_M64 || kind == TK_FILD_M32 || kind == TK_FILD_M16 ||
           kind == TK_FILD_M64 || kind == TK_ARITH_MEM || kind == TK_CMP_MEM || kind == TK_STORE_MEM ||
           kind == TK_FIST_MEM;
}

static void emit_slot_d_addr(int reg_phys, int k) {
    if (k == 0) {
        add_reg(1, 0, 0, reg_phys, CTX, S2, 3);
    } else {
        add_imm(0, 0, 0, S0, S2, (u32)k);
        ubfx(0, S0, S0, 0, 3);
        add_reg(1, 0, 0, reg_phys, CTX, S0, 3);
    }
}

static void emit_turbo_fcom_flags(int da, int db, bool cmp_ordered) {
    // Branchlessly set C3 (bit 30), C2 (bit 26), C1=0 (bit 25), C0 (bit 24) in w23 without touching NZCV or S5.
    // Use only V_S0 (d24) as scratch so db (which may be V_S1 = d25 for TK_CMP_MEM/ftst) is preserved across all 3 compares.
    E(0x5E60E400u | (u32)db << 16 | (u32)da << 5 | (u32)V_S0); // fcmeq d24, da, db
    E(0x9E660000u | (u32)V_S0 << 5 | (u32)S0);                 // fmov x16, d24 (eq)
    E(0x7EE0E400u | (u32)da << 16 | (u32)db << 5 | (u32)V_S0); // fcmgt d24, db, da (a < b)
    E(0x9E660000u | (u32)V_S0 << 5 | (u32)S1);                 // fmov x17, d24 (lt)
    E(0x7EE0E400u | (u32)db << 16 | (u32)da << 5 | (u32)V_S0); // fcmgt d24, da, db (a > b)
    E(0x9E660000u | (u32)V_S0 << 5 | (u32)S4);                 // fmov x24, d24 (gt)
    logic_reg(0, 1, 0, S1, S1, S4);                            // w17 = lt | gt
    logic_reg(0, 1, 0, S0, S0, S4);                            // w16 = eq | gt
    logic_reg(0, 1, 0, S4, S1, S0);                            // w24 = eq | lt | gt
    logic_reg(0, 1, 1, S1, XZR, S1);                           // C3 = !(lt | gt) = eq | unord
    logic_reg(0, 1, 1, S0, XZR, S0);                           // C0 = !(eq | gt) = lt | unord
    logic_reg(0, 1, 1, S4, XZR, S4);                           // C2 = !(eq | lt | gt) = unord
    bfi(0, S3, S1, 30, 1);
    bfi(0, S3, S4, 26, 1);
    bfi(0, S3, XZR, 25, 1);
    bfi(0, S3, S0, 24, 1);
    if (cmp_ordered) {
        ubfx(0, S1, S4, 0, 1);
        logic_sh(0, 1, 0, S3, S3, S1, 0, 16); // sticky FSW.IE on unordered (NaN)
    }
}

// Turbo x87 allocates up to 6 live stack slots dynamically across ARM64 d26..d31 (never touching d16..d23,
// which hold resident ymm0..7 upper halves, or d24/d25 = V_S0/V_S1 scratch).
#define TURBO_V_BASE 26
#define TURBO_MAX_LIVE 6

static inline u8 turbo_alloc_reg(u32 *free_regs) {
    int bit = __builtin_ctz(*free_regs);
    *free_regs &= ~(1u << bit);
    return (u8)(TURBO_V_BASE + bit);
}

static inline void turbo_free_slot(u8 reg_of[8], u32 *free_regs, int s) {
    if (reg_of[s] != 0xFF) {
        *free_regs |= 1u << (reg_of[s] - TURBO_V_BASE);
        reg_of[s] = 0xFF;
    }
}

int emit_x87_turbo_region(const Insn *list, const u8 *live_after, int start_idx, int count) {
    tr_ad_cache_forget();
    if (!tr_can_add_pending())
        return 0;

    bool fast_mode = (tr_x87_mode == X87_MODE_FAST);
    int limit = fast_mode ? 96 : 48;
    int max_end = start_idx + limit;
    if (max_end > count)
        max_end = count;
    int max_int_streak = fast_mode ? 8 : 6;
    int max_int_total = fast_mode ? 24 : 12;

    int top_off = 0;
    u32 sim_occ = 0, sim_emp = 0, need_emp = 0, read_entry = 0, written_occ = 0;
    bool need_store32 = false, need_hybrid_f64 = false, seen_mem_store = false, seen_mem_load = false, seen_flag_write = false;
    bool seen_irreversible = false;
    u32 gpr_live_in_read = 0, gpr_killed = 0, gpr_written = 0;
    int int_streak = 0, int_total = 0, trans_count = 0, fild64_count = 0;
    int x87_ops = 0;
    int last_x87_idx = -1;

    int last_cmp_idx = -1;
    int fused_cmp_idx = -1, fused_jcc_idx = -1;
    bool fused_is_sahf = false;
    u8 fused_test_mask = 0;
    int fused_arm_cc = -1;

    TurboOp ops[96];
    u8 hist_peak[96];
    u8 hist_freed[96];
    int hist_n = 0;
    u32 ever_freed = 0;
    for (int i = start_idx; i < max_end; i++) {
        const Insn *in = &list[i];
        TurboOp t = classify_turbo_x87(in);
        if (t.kind == TK_NONE) {
            u32 int_in = 0;
            u8 int_dst = 0;
            bool int_full = false;
            if (int_streak >= max_int_streak || int_total >= max_int_total ||
                !classify_turbo_int(in, live_after[i], &t, &int_in, &int_dst, &int_full))
                break;
            if ((seen_flag_write || seen_irreversible || (!fast_mode && seen_mem_store)) && t.int_mem_load)
                break;
            if (t.int_mem_load)
                seen_mem_load = true;
            gpr_live_in_read |= (int_in & ~gpr_killed);
            bool irrev = (t.int_writes_flags && live_after[i] != 0) ||
                         (gpr_live_in_read & (1u << int_dst)) != 0 ||
                         (!((gpr_killed & (1u << int_dst)) != 0) &&
                          ((int_in & (1u << int_dst)) != 0 || !int_full));
            if (irrev) {
                seen_irreversible = true;
                if (t.int_writes_flags && live_after[i] != 0)
                    seen_flag_write = true;
            } else if (int_full) {
                gpr_killed |= 1u << int_dst;
            }
            gpr_written |= 1u << int_dst;
            last_cmp_idx = -1;
            ops[i - start_idx] = t;
            int_streak++;
            int_total++;
            continue;
        }
        if (t.kind == TK_NOP) {
            ops[i - start_idx] = t;
            continue;
        }
        if ((seen_flag_write || seen_irreversible) && turbo_touches_mem(t.kind))
            break;
        if (!fast_mode && seen_mem_store && turbo_touches_mem(t.kind)) {
            if (seen_mem_load || t.kind != TK_STORE_MEM)
                break;
        }
        if (t.kind == TK_FILD_M64) {
            if (seen_mem_store || seen_irreversible || seen_flag_write || gpr_written != 0 || fild64_count >= 8)
                break;
        }
        if (t.kind == TK_FIST_MEM) {
            if (seen_mem_store || seen_irreversible || seen_flag_write || gpr_written != 0)
                break;
        }
        if (t.kind == TK_TRANS) {
            if (seen_mem_store || seen_irreversible || seen_flag_write || gpr_written != 0 || trans_count >= 8)
                break;
        }
        if (t.kind == TK_FCMOV && trans_count > 0 && !seen_flag_write)
            break;

        u32 next_occ = sim_occ, next_emp = sim_emp;
        u32 next_need_emp = need_emp;
        u32 next_read = read_entry, next_written = written_occ;
        int next_top = top_off;
        bool next_s32 = need_store32;
        u32 next_peak = next_occ;
        u32 step_freed = 0;

        #define REQ_OCC(slot_expr) do { \
            int _s = (slot_expr) & 7; \
            if (next_emp & (1u << _s)) goto stop_scan; \
            if (!(next_occ & (1u << _s))) { \
                next_read |= 1u << _s; \
                next_occ |= 1u << _s; \
                next_peak |= next_occ; \
            } \
        } while (0)

        #define PUSH_ONE() do { \
            int _s = (next_top - 1) & 7; \
            if (next_occ & (1u << _s)) goto stop_scan; \
            if (!(next_emp & (1u << _s))) \
                next_need_emp |= 1u << _s; \
            next_top = _s; \
            next_occ |= 1u << _s; \
            next_peak |= next_occ; \
            next_emp &= ~(1u << _s); \
        } while (0)

        #define POP_ONE() do { \
            int _s = next_top & 7; \
            step_freed |= 1u << _s; \
            next_occ &= ~(1u << _s); \
            next_emp |= 1u << _s; \
            next_top = (next_top + 1) & 7; \
        } while (0)

        switch (t.kind) {
            case TK_FLD_M32:
            case TK_FLD_M64:
            case TK_FILD_M32:
            case TK_FILD_M16:
            case TK_FILD_M64:
            case TK_FLDZ:
            case TK_FLD1:
                PUSH_ONE();
                break;
            case TK_FLDCST:
                PUSH_ONE();
                need_hybrid_f64 = true;
                break;
            case TK_FLD_ST:
                REQ_OCC(next_top + t.rm);
                PUSH_ONE();
                break;
            case TK_FXCH:
                REQ_OCC(next_top);
                REQ_OCC(next_top + t.rm);
                break;
            case TK_FCHS:
            case TK_FABS:
            case TK_FSQRT:
            case TK_ARITH_MEM:
                REQ_OCC(next_top);
                break;
            case TK_FST_ST:
                REQ_OCC(next_top);
                if (t.rm > 0) {
                    int _sk = (next_top + t.rm) & 7;
                    next_occ |= 1u << _sk;
                    next_peak |= next_occ;
                    next_emp &= ~(1u << _sk);
                    next_written |= 1u << _sk;
                }
                if (t.pop)
                    POP_ONE();
                break;
            case TK_FFREE: {
                int _sk = (next_top + t.rm) & 7;
                step_freed |= 1u << _sk;
                next_occ &= ~(1u << _sk);
                next_emp |= 1u << _sk;
                break;
            }
            case TK_ARITH_REG:
                REQ_OCC(next_top);
                REQ_OCC(next_top + t.rm);
                if (t.pop)
                    POP_ONE();
                break;
            case TK_CMP_MEM:
                REQ_OCC(next_top);
                for (int p = 0; p < t.pop_count; p++)
                    POP_ONE();
                break;
            case TK_CMP_REG:
                REQ_OCC(next_top);
                if (!t.cmp_ftst)
                    REQ_OCC(next_top + t.rm);
                for (int p = 0; p < t.pop_count; p++)
                    POP_ONE();
                break;
            case TK_STORE_MEM:
                REQ_OCC(next_top);
                if (!t.mem64)
                    next_s32 = true;
                if (t.pop)
                    POP_ONE();
                break;
            case TK_FIST_MEM:
                REQ_OCC(next_top);
                if (t.pop)
                    POP_ONE();
                break;
            case TK_FNSTSW_AX:
                break;
            case TK_FCOMI:
                REQ_OCC(next_top);
                REQ_OCC(next_top + t.rm);
                if (t.pop)
                    POP_ONE();
                break;
            case TK_FCMOV:
                REQ_OCC(next_top);
                REQ_OCC(next_top + t.rm);
                break;
            case TK_TRANS:
                REQ_OCC(next_top);
                if (t.trans_op == 2 || t.trans_op == 3) {
                    PUSH_ONE();
                } else if (t.trans_op == 4 || t.trans_op == 6 || t.trans_op == 7) {
                    REQ_OCC(next_top + 1);
                    POP_ONE();
                } else if (t.trans_op == 8) {
                    REQ_OCC(next_top + 1);
                }
                need_hybrid_f64 = true;
                trans_count++;
                break;
        }
        #undef REQ_OCC
        #undef PUSH_ONE
        #undef POP_ONE

        // read_entry slots are pre-allocated in d26..d31 at region entry; verify the budget fits
        // both this step and every earlier step in the region before committing it.
        if (__builtin_popcount(next_peak | (next_read & ~ever_freed)) > TURBO_MAX_LIVE)
            goto stop_scan;
        if (next_read != read_entry) {
            for (int j = 0; j < hist_n; j++) {
                if (__builtin_popcount((u32)hist_peak[j] | (next_read & ~(u32)hist_freed[j])) > TURBO_MAX_LIVE)
                    goto stop_scan;
            }
        }

        hist_peak[hist_n] = (u8)next_peak;
        hist_freed[hist_n] = (u8)ever_freed;
        hist_n++;
        ever_freed |= step_freed;

        top_off = next_top;
        sim_occ = next_occ;
        sim_emp = next_emp;
        need_emp = next_need_emp;
        read_entry = next_read;
        written_occ = next_written;
        need_store32 = next_s32;
        if (!in->rm_reg && !in->riprel) {
            u32 mem_regs = 0;
            if (!in->no_base)
                mem_regs |= 1u << in->base;
            if (!in->no_index)
                mem_regs |= 1u << in->index;
            gpr_live_in_read |= (mem_regs & ~gpr_killed);
        }
        ops[i - start_idx] = t;
        int_streak = 0;
        x87_ops++;
        last_x87_idx = i;
        if (t.kind == TK_FILD_M64)
            fild64_count++;
        if (t.kind == TK_FLD_M32 || t.kind == TK_FLD_M64 || t.kind == TK_FILD_M32 ||
            t.kind == TK_FILD_M16 || t.kind == TK_FILD_M64 || t.kind == TK_ARITH_MEM || t.kind == TK_CMP_MEM)
            seen_mem_load = true;
        if (t.kind == TK_STORE_MEM || t.kind == TK_FIST_MEM)
            seen_mem_store = true;
        if (t.kind == TK_FCOMI)
            seen_flag_write = true;

        if (t.kind == TK_CMP_MEM || t.kind == TK_CMP_REG) {
            last_cmp_idx = i - start_idx;
        } else if (turbo_touches_mem(t.kind) || t.kind == TK_FCOMI || t.kind == TK_FCMOV || t.kind == TK_TRANS) {
            last_cmp_idx = -1;
        }

        if (t.kind == TK_FNSTSW_AX) {
            if (last_cmp_idx >= 0 && i + 2 < count) {
                bool sahf_flag = false;
                u8 test_m = 0;
                int acc = -1;
                if (match_x87_cmp_jcc_tail(&list[i + 1], &list[i + 2], &sahf_flag, &test_m, &acc)) {
                    fused_cmp_idx = last_cmp_idx;
                    fused_jcc_idx = (i - start_idx) + 2;
                    fused_is_sahf = sahf_flag;
                    fused_test_mask = test_m;
                    fused_arm_cc = acc;
                    last_x87_idx = i + 2;
                }
            }
            break;
        }
        if (turbo_is_terminal(t.kind))
            break;
    }

stop_scan:
    if (x87_ops < 2)
        return 0;

    int consumed = last_x87_idx - start_idx + 1;
    int body_end = fused_jcc_idx >= 0 ? (fused_jcc_idx - 1) : consumed;

    // Dry-run the exact alloc/free sequence across d26..d31 so FXCH or aliasing can never exhaust free_regs.
    {
        u8 sim_reg[8];
        for (int k = 0; k < 8; k++)
            sim_reg[k] = 0xFF;
        u32 sim_free = (1u << TURBO_MAX_LIVE) - 1u;
        int sim_top = 0;
        for (int k = 0; k < 8; k++) {
            if (read_entry & (1u << k)) {
                if (!sim_free)
                    return 0;
                sim_reg[k] = turbo_alloc_reg(&sim_free);
            }
        }
        for (int idx = 0; idx < body_end; idx++) {
            TurboOp t = ops[idx];
            switch (t.kind) {
                case TK_FLD_M32: case TK_FLD_M64: case TK_FILD_M32: case TK_FILD_M16: case TK_FILD_M64:
                case TK_FLDZ: case TK_FLD1: case TK_FLDCST: case TK_FLD_ST:
                    sim_top = (sim_top - 1) & 7;
                    if (sim_reg[sim_top] == 0xFF) {
                        if (!sim_free) return 0;
                        sim_reg[sim_top] = turbo_alloc_reg(&sim_free);
                    }
                    break;
                case TK_FXCH:
                    if (t.rm > 0) {
                        int sk = (sim_top + t.rm) & 7;
                        u8 tmp = sim_reg[sim_top];
                        sim_reg[sim_top] = sim_reg[sk];
                        sim_reg[sk] = tmp;
                    }
                    break;
                case TK_FST_ST:
                    if (t.rm > 0) {
                        int sk = (sim_top + t.rm) & 7;
                        if (sim_reg[sk] == 0xFF) {
                            if (!sim_free) return 0;
                            sim_reg[sk] = turbo_alloc_reg(&sim_free);
                        }
                    }
                    if (t.pop) {
                        turbo_free_slot(sim_reg, &sim_free, sim_top);
                        sim_top = (sim_top + 1) & 7;
                    }
                    break;
                case TK_FFREE:
                    turbo_free_slot(sim_reg, &sim_free, (sim_top + t.rm) & 7);
                    break;
                case TK_ARITH_REG:
                case TK_STORE_MEM:
                case TK_FIST_MEM:
                case TK_FCOMI:
                    if (t.pop) {
                        turbo_free_slot(sim_reg, &sim_free, sim_top);
                        sim_top = (sim_top + 1) & 7;
                    }
                    break;
                case TK_CMP_MEM:
                case TK_CMP_REG:
                    for (int p = 0; p < t.pop_count; p++) {
                        turbo_free_slot(sim_reg, &sim_free, sim_top);
                        sim_top = (sim_top + 1) & 7;
                    }
                    break;
                case TK_TRANS:
                    if (t.trans_op == 2 || t.trans_op == 3) {
                        sim_top = (sim_top - 1) & 7;
                        if (sim_reg[sim_top] == 0xFF) {
                            if (!sim_free) return 0;
                            sim_reg[sim_top] = turbo_alloc_reg(&sim_free);
                        }
                    } else if (t.trans_op == 4 || t.trans_op == 6 || t.trans_op == 7) {
                        turbo_free_slot(sim_reg, &sim_free, sim_top);
                        sim_top = (sim_top + 1) & 7;
                    }
                    break;
                default:
                    break;
            }
        }
    }

    tr_const_gpr_mask = 0;
    tr_zext8 = tr_zext16 = 0;
    tr_ad_page = ~0ULL;
    sse_mmx_cache_reset();
    // 1. Entry guard (never modifies NZCV; leaves x22=entry_top, w23=fp_top, w29=x87_fast).
    // Check mode bits (9/12/13) and per-slot fp_d shadow validity rather than bit 15 (fast_all_d),
    // which an earlier fld m80 clears until the next monitor call.
    u32 *slow_b[128];
    int nslow = 0;
    ldst(1, 4, S5, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
    slow_b[nslow++] = tr_cc;
    tbz(0, S5, need_store32 ? 12 : 9, 0);
    if (need_hybrid_f64 && !need_store32) {
        slow_b[nslow++] = tr_cc;
        tbz(0, S5, 13, 0);
    }
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    // x87_fast is guard-only in Chimera. The Tier-2/MMX-validity word has
    // its own ABI offset and is the sole non-resident source of slot validity.
    ldst(1, 8, S5, (Addr){.base = CTX, .imm = CTX_FP_D_VALID_OFFSET});
    ubfx(0, S2, S3, 0, 3); // entry_top (0..7)

    // 2. Allocate entry slots in d26..d31 and load entry values, specialized for TOP == 0.
    u8 reg_of[8], init_reg_of[8];
    for (int k = 0; k < 8; k++) {
        reg_of[k] = 0xFF;
        init_reg_of[k] = 0xFF;
    }
    u32 free_regs = (1u << TURBO_MAX_LIVE) - 1u;
    for (int k = 0; k < 8; k++) {
        if (read_entry & (1u << k)) {
            reg_of[k] = turbo_alloc_reg(&free_regs);
            init_reg_of[k] = reg_of[k];
        }
    }
    bool need_top_pro = (read_entry != 0 || need_emp != 0);
    u32 *top_nz_pro = NULL;
    if (need_top_pro) {
        top_nz_pro = tr_cc;
        cbz(1, 0, S2, 0); // cbnz w22, L_top_nz_prologue
        ubfx(0, S0, S3, 8, 8);
        if (read_entry) {
            logic_reg(0, 0, 0, S1, S0, S5);
            if ((read_entry & (read_entry - 1)) == 0) {
                slow_b[nslow++] = tr_cc;
                tbz(0, S1, __builtin_ctz(read_entry), 0);
            } else {
                movimm(S4, read_entry);
                logic_reg(0, 0, 1, S4, S4, S1);
                slow_b[nslow++] = tr_cc;
                cbz(1, 0, S4, 0);
            }
        }
        if (need_emp) {
            if ((need_emp & (need_emp - 1)) == 0) {
                slow_b[nslow++] = tr_cc;
                tbz(1, S0, __builtin_ctz(need_emp), 0);
            } else {
                movimm(S1, need_emp);
                logic_reg(0, 0, 0, S1, S0, S1);
                slow_b[nslow++] = tr_cc;
                cbz(1, 0, S1, 0);
            }
        }
        for (int k = 0; k < 8; k++) {
            if (read_entry & (1u << k))
                v_ldst_d(true, init_reg_of[k], CTX, CTX_FP_D_OFFSET + (u32)(k * 8));
        }
    }
    u32 *body_start = tr_cc;

    // 3. Emit region body using dynamic virtual x87 register file in d26..d31.
    u32 dirty = 0;
    int emit_top = 0;
    bool c1_dirty = false, wrote_fsw_cc = false;
    bool region_mutated = false;

    for (int i = 0; i < body_end; i++) {
        const Insn *in = &list[start_idx + i];
        TurboOp t = ops[i];
        if (t.kind == TK_NOP)
            continue;
        if (t.kind == TK_INT) {
            emit_int(in, live_after[start_idx + i]);
            region_mutated = true;
            continue;
        }

        switch (t.kind) {
            case TK_FLD_M32: {
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, 4);
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                x87_vldst(2, true, V_S0, a);
                v_fcvt_s_to_d(reg_of[emit_top], V_S0);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FLD_M64: {
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, 8);
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                x87_vldst(3, true, reg_of[emit_top], a);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FILD_M32: {
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, 4);
                ldst(1, 4, S0, a);
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                v_scvtf_d_w(reg_of[emit_top], S0);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FILD_M16: {
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, 2);
                ldst(1, 2, S0, a);
                sbfx(0, S0, S0, 0, 16);
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                v_scvtf_d_w(reg_of[emit_top], S0);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FILD_M64: {
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, 8);
                ldst(1, 8, S0, a);
                {
                    sbfx(1, S4, S0, 0, 54);
                    logic_reg(1, 2, 0, S4, S4, S0);
                    slow_b[nslow++] = tr_cc;
                    cbz(1, 1, S4, 0);
                }
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                v_scvtf_d_x(reg_of[emit_top], S0);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FLDZ:
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                E(0x4F00E400u | reg_of[emit_top]); // movi v<dst>.16b, #0
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            case TK_FLD1:
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                E(0x1E6E1000u | reg_of[emit_top]); // fmov d<dst>, #1.0
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            case TK_FLDCST: {
                static const u64 cst_bits[5] = {
                    0x400A934F0979A371ULL, // log2(10)
                    0x3FF71547652B82FEULL, // log2(e)
                    0x400921FB54442D18ULL, // pi
                    0x3FD34413509F79FFULL, // log10(2)
                    0x3FE62E42FEFA39EFULL, // ln(2)
                };
                movimm(S0, cst_bits[t.cst_idx]);
                emit_top = (emit_top - 1) & 7;
                if (reg_of[emit_top] == 0xFF)
                    reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                E(0x9E670000u | (u32)S0 << 5 | (u32)reg_of[emit_top]); // fmov d<dst>, x16
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FLD_ST: {
                int src_r = reg_of[(emit_top + t.rm) & 7];
                int dst_s = (emit_top - 1) & 7;
                if (reg_of[dst_s] == 0xFF)
                    reg_of[dst_s] = turbo_alloc_reg(&free_regs);
                v_fmov_d(reg_of[dst_s], src_r);
                emit_top = dst_s;
                dirty |= 1u << dst_s;
                c1_dirty = true;
                break;
            }
            case TK_FXCH:
                if (t.rm > 0) {
                    int sk = (emit_top + t.rm) & 7;
                    u8 tmp = reg_of[emit_top];
                    reg_of[emit_top] = reg_of[sk];
                    reg_of[sk] = tmp;
                    dirty |= (1u << emit_top) | (1u << sk);
                }
                c1_dirty = true;
                break;
            case TK_FCHS:
                v_fneg_d(reg_of[emit_top], reg_of[emit_top]);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            case TK_FABS:
                v_fabs_d(reg_of[emit_top], reg_of[emit_top]);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            case TK_FSQRT:
                v_fsqrt_d(reg_of[emit_top], reg_of[emit_top]);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            case TK_FST_ST:
                if (t.rm > 0) {
                    int sk = (emit_top + t.rm) & 7;
                    if (reg_of[sk] == 0xFF)
                        reg_of[sk] = turbo_alloc_reg(&free_regs);
                    v_fmov_d(reg_of[sk], reg_of[emit_top]);
                    dirty |= 1u << sk;
                }
                if (t.pop) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = true;
                break;
            case TK_FFREE:
                turbo_free_slot(reg_of, &free_regs, (emit_top + t.rm) & 7);
                c1_dirty = true;
                break;
            case TK_ARITH_MEM: {
                int ab = t.int_sz ? t.int_sz : (t.mem64 ? 8 : 4);
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, ab);
                if (t.int_sz) {
                    ldst(1, t.int_sz, S0, a);
                    if (t.int_sz == 2)
                        sbfx(0, S0, S0, 0, 16);
                    v_scvtf_d_w(V_S1, S0);
                } else if (t.mem64) {
                    x87_vldst(3, true, V_S1, a);
                } else {
                    x87_vldst(2, true, V_S0, a);
                    v_fcvt_s_to_d(V_S1, V_S0);
                }
                int dst_d = reg_of[emit_top];
                int rn = (t.arith_op == 5 || t.arith_op == 7) ? V_S1 : dst_d;
                int rm_v = (t.arith_op == 5 || t.arith_op == 7) ? dst_d : V_S1;
                u32 enc = t.arith_op == 0 ? 0x1E602800u : t.arith_op == 1 ? 0x1E600800u :
                          (t.arith_op == 4 || t.arith_op == 5) ? 0x1E603800u : 0x1E601800u;
                E(enc | (u32)rm_v << 16 | (u32)rn << 5 | (u32)dst_d);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_ARITH_REG: {
                int s0 = emit_top;
                int sk = (emit_top + t.rm) & 7;
                int dst_s = t.dst_is_rm ? sk : s0;
                int d_a = reg_of[dst_s];
                int d_b = reg_of[t.dst_is_rm ? s0 : sk];
                int rn = (t.arith_op == 5 || t.arith_op == 7) ? d_b : d_a;
                int rm_v = (t.arith_op == 5 || t.arith_op == 7) ? d_a : d_b;
                u32 enc = t.arith_op == 0 ? 0x1E602800u : t.arith_op == 1 ? 0x1E600800u :
                          (t.arith_op == 4 || t.arith_op == 5) ? 0x1E603800u : 0x1E601800u;
                E(enc | (u32)rm_v << 16 | (u32)rn << 5 | (u32)d_a);
                dirty |= 1u << dst_s;
                if (t.pop) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = true;
                break;
            }
            case TK_CMP_MEM: {
                int ab = t.int_sz ? t.int_sz : (t.mem64 ? 8 : 4);
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, ab);
                if (t.int_sz) {
                    ldst(1, t.int_sz, S0, a);
                    if (t.int_sz == 2)
                        sbfx(0, S0, S0, 0, 16);
                    v_scvtf_d_w(V_S1, S0);
                } else if (t.mem64) {
                    x87_vldst(3, true, V_S1, a);
                } else {
                    x87_vldst(2, true, V_S0, a);
                    v_fcvt_s_to_d(V_S1, V_S0);
                }
                if (i == fused_cmp_idx) {
                    if (fused_is_sahf && (live_after[start_idx + fused_jcc_idx] & F_V))
                        mrs_nzcv(S4);
                    v_fcmp_d(reg_of[emit_top], V_S1);
                    movimm(S0, 0x40);
                    csel(0, S0, S0, XZR, 0);
                    movimm(S1, 0x01);
                    csel(0, S0, S1, S0, 4);
                    movimm(S1, 0x45);
                    csel(0, S0, S1, S0, 6);
                    movimm(S1, 0x47000000u);
                    logic_reg(0, 0, 1, S3, S3, S1);
                    logic_sh(0, 1, 0, S3, S3, S0, 0, 24);
                    if (t.cmp_ordered) {
                        ubfx(0, S1, S0, 2, 1);
                        logic_sh(0, 1, 0, S3, S3, S1, 0, 16);
                    }
                    if (!fused_is_sahf && live_after[start_idx + fused_jcc_idx] != 0)
                        mov_reg(0, S4, S0);
                } else {
                    emit_turbo_fcom_flags(reg_of[emit_top], V_S1, t.cmp_ordered);
                }
                for (int p = 0; p < t.pop_count; p++) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = false;
                wrote_fsw_cc = true;
                break;
            }
            case TK_CMP_REG: {
                int db;
                if (t.cmp_ftst) {
                    E(0x4F00E400u | V_S1); // movi v25.16b, #0
                    db = V_S1;
                } else {
                    db = reg_of[(emit_top + t.rm) & 7];
                }
                if (i == fused_cmp_idx) {
                    if (fused_is_sahf && (live_after[start_idx + fused_jcc_idx] & F_V))
                        mrs_nzcv(S4);
                    v_fcmp_d(reg_of[emit_top], db);
                    movimm(S0, 0x40);
                    csel(0, S0, S0, XZR, 0);
                    movimm(S1, 0x01);
                    csel(0, S0, S1, S0, 4);
                    movimm(S1, 0x45);
                    csel(0, S0, S1, S0, 6);
                    movimm(S1, 0x47000000u);
                    logic_reg(0, 0, 1, S3, S3, S1);
                    logic_sh(0, 1, 0, S3, S3, S0, 0, 24);
                    if (t.cmp_ordered) {
                        ubfx(0, S1, S0, 2, 1);
                        logic_sh(0, 1, 0, S3, S3, S1, 0, 16);
                    }
                    if (!fused_is_sahf && live_after[start_idx + fused_jcc_idx] != 0)
                        mov_reg(0, S4, S0);
                } else {
                    emit_turbo_fcom_flags(reg_of[emit_top], db, t.cmp_ordered);
                }
                for (int p = 0; p < t.pop_count; p++) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = false;
                wrote_fsw_cc = true;
                break;
            }
            case TK_STORE_MEM: {
                Addr a = region_mutated ? (Addr){.base = addr_reg(in)} : addr_prepare(in, t.mem64 ? 8 : 4);
                int src_d = reg_of[emit_top];
                if (t.mem64) {
                    x87_vldst(3, false, src_d, a);
                } else {
                    v_fcvt_d_to_s(V_S0, src_d);
                    x87_vldst(2, false, V_S0, a);
                }
                region_mutated = true;
                if (t.pop) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = true;
                break;
            }
            case TK_FIST_MEM: {
                Addr a = addr_prepare(in, t.int_sz);
                int src_d = reg_of[emit_top];
                int bits = t.int_sz * 8;
                u32 max_exp = (bits == 16) ? 0x40E : (bits == 32) ? 0x41E : 0x43E;
                E(0x9E660000u | (u32)src_d << 5 | (u32)S0); // fmov x16, d_src
                ubfx(1, S4, S0, 52, 11);
                u32 *not_zero = tr_cc; cbz(1, 0, S4, 0);
                lsl_imm(1, S1, S0, 1);
                slow_b[nslow++] = tr_cc; cbz(1, 1, S1, 0); // subnormal -> slow
                movimm(S0, 0);
                bfi(0, S3, XZR, 25, 1);
                u32 *zero_store = tr_cc; b_rel(0);

                x87_land(not_zero);
                movimm(S1, max_exp);
                add_reg(0, 1, 0, S4, S4, S1, 0);
                slow_b[nslow++] = tr_cc; tbz(0, S4, 31, 0); // Inf/NaN/out-of-range -> slow
                if (t.fist_chop) {
                    E(0x9E780000u | (u32)src_d << 5 | (u32)S0); // fcvtzs x16, d_src
                } else {
                    ldst(1, 2, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
                    ubfx(0, S4, S4, 10, 2);
                    slow_b[nslow++] = tr_cc; cbz(1, 0, S4, 0); // RC != RN -> slow
                    E(0x9E600000u | (u32)src_d << 5 | (u32)S0); // fcvtns x16, d_src
                    if (bits < 64) {
                        sbfx(1, S1, S0, 0, bits);
                        logic_reg(1, 2, 0, S1, S1, S0);
                        slow_b[nslow++] = tr_cc; cbz(1, 1, S1, 0); // overflow -> slow
                    }
                }
                bfi(0, S3, XZR, 25, 1);
                if (bits < 64)
                    v_scvtf_d_w(V_S1, S0);
                else
                    v_scvtf_d_x(V_S1, S0);
                E(0x5E60E400u | (u32)src_d << 16 | (u32)V_S1 << 5 | (u32)V_S0); // fcmeq d24, d25, d_src
                E(0x9E660000u | (u32)V_S0 << 5 | (u32)S4);
                u32 *exact = tr_cc; cbz(1, 1, S4, 0);
                movimm(S4, 1u << 21);
                logic_reg(0, 1, 0, S3, S3, S4); // FE_PE
                if (!t.fist_chop) {
                    v_fabs_d(V_S1, V_S1);
                    v_fabs_d(V_S0, src_d);
                    E(0x7EE0E400u | (u32)V_S0 << 16 | (u32)V_S1 << 5 | (u32)V_S0); // fcmgt d24, |res|, |orig|
                    E(0x9E660000u | (u32)V_S0 << 5 | (u32)S4);
                    u32 *no_c1 = tr_cc; cbz(0, 1, S4, 0);
                    movimm(S4, 1u << 25);
                    logic_reg(0, 1, 0, S3, S3, S4); // FSW.C1
                    x87_land(no_c1);
                }
                x87_land(exact); x87_land(zero_store);
                ldst(0, t.int_sz, S0, a);
                region_mutated = true;
                if (t.pop) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = false;
                wrote_fsw_cc = true;
                break;
            }
            case TK_FNSTSW_AX: {
                region_mutated = true;
                if (c1_dirty) {
                    bfi(0, S3, XZR, 25, 1);
                    c1_dirty = false;
                    wrote_fsw_cc = true;
                }
                add_imm(0, 0, 0, S1, S2, (u32)emit_top);
                ubfx(0, S1, S1, 0, 3);
                lsr_imm(0, S0, S3, 16);
                bfi(0, S0, S1, 11, 3);
                gpr_write(0, 2, false, S0);
                break;
            }
            case TK_FCOMI: {
                region_mutated = true;
                int d0 = reg_of[emit_top];
                int dk = reg_of[(emit_top + t.rm) & 7];
                v_fcmp_d(d0, dk);
                cset(R_PF, 7);
                axflag();
                mov_reg(1, R_AF, R_PF);
                if (t.pop) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = true;
                break;
            }
            case TK_FCMOV: {
                if (t.rm > 0) {
                    int d0 = reg_of[emit_top];
                    int dk = reg_of[(emit_top + t.rm) & 7];
                    if (t.fcmov_cond < 16) {
                        E(0x1E600C00u | (u32)d0 << 16 | (u32)t.fcmov_cond << 12 | (u32)dk << 5 | (u32)d0);
                    } else {
                        logic_sh(0, 2, 0, S0, R_PF, R_PF, 1, 4);
                        ubfx(0, S0, S0, 0, 4);
                        movimm(S1, 0x9669);
                        var_shift(0, 1, S1, S1, S0);
                        u32 *skip = tr_cc;
                        tbz(t.fcmov_cond & 1, S1, 0, 0);
                        v_fmov_d(d0, dk);
                        *skip |= (u32)(tr_cc - skip) << 5;
                    }
                    dirty |= 1u << emit_top;
                }
                c1_dirty = true;
                break;
            }
            case TK_TRANS: {
                static const u64 trans_stubs[9] = {
                    STUB_OFF_X87_FSIN,
                    STUB_OFF_X87_FCOS,
                    STUB_OFF_X87_FSINCOS,
                    STUB_OFF_X87_FPTAN,
                    STUB_OFF_X87_FPATAN,
                    STUB_OFF_X87_F2XM1,
                    STUB_OFF_X87_FYL2X,
                    STUB_OFF_X87_FYL2XP1,
                    STUB_OFF_X87_FSCALE,
                };
                v_fmov_d(V_S0, reg_of[emit_top]);
                bool two_args = (t.trans_op == 4 || t.trans_op == 6 || t.trans_op == 7 || t.trans_op == 8);
                bool pops_st0 = (t.trans_op == 4 || t.trans_op == 6 || t.trans_op == 7);
                if (two_args)
                    v_fmov_d(V_S1, reg_of[(emit_top + 1) & 7]);
                u32 save_mask = 0;
                for (int s = 0; s < 8; s++) {
                    if (reg_of[s] == 0xFF || s == emit_top)
                        continue;
                    if (pops_st0 && s == ((emit_top + 1) & 7))
                        continue;
                    save_mask |= 1u << (reg_of[s] - TURBO_V_BASE);
                }
                if (t.trans_op == 8)
                    save_mask &= 1u; // L_fscale_core only clobbers d24, d26
                if (save_mask) {
                    movimm(S0, __builtin_offsetof(EngineCtx, x87_turbo_tmp));
                    add_reg(1, 0, 0, S0, CTX, S0, 0);
                    for (int b = 0; b < TURBO_MAX_LIVE; b++) {
                        if (save_mask & (1u << b))
                            v_ldst_d(false, TURBO_V_BASE + b, S0, (u32)(b * 8));
                    }
                }
                movimm(S1, 0x80);
                tr_aot_note_stub(tr_cc, (AotStubId)(AOT_STUB_X87_FSIN + t.trans_op), true);
                bl_rel((int)((i64)(STUB(PRIV_VA + OFF_STUBS + trans_stubs[t.trans_op]) - tr_cc_va(tr_cc)) / 4));
                slow_b[nslow++] = tr_cc;
                cbz(1, 0, S4, 0);
                if (save_mask) {
                    movimm(S0, __builtin_offsetof(EngineCtx, x87_turbo_tmp));
                    add_reg(1, 0, 0, S0, CTX, S0, 0);
                    for (int b = 0; b < TURBO_MAX_LIVE; b++) {
                        if (save_mask & (1u << b))
                            v_ldst_d(true, TURBO_V_BASE + b, S0, (u32)(b * 8));
                    }
                }
                if (t.trans_op == 0 || t.trans_op == 1 || t.trans_op == 5 || t.trans_op == 8) {
                    v_fmov_d(reg_of[emit_top], V_S0);
                    dirty |= 1u << emit_top;
                } else if (t.trans_op == 2 || t.trans_op == 3) {
                    v_fmov_d(reg_of[emit_top], V_S0);
                    dirty |= 1u << emit_top;
                    emit_top = (emit_top - 1) & 7;
                    if (reg_of[emit_top] == 0xFF)
                        reg_of[emit_top] = turbo_alloc_reg(&free_regs);
                    if (t.trans_op == 2)
                        v_fmov_d(reg_of[emit_top], V_S1);
                    else
                        E(0x1E6E1000u | reg_of[emit_top]); // fmov d<dst>, #1.0
                    dirty |= 1u << emit_top;
                } else {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                    v_fmov_d(reg_of[emit_top], V_S0);
                    dirty |= 1u << emit_top;
                }
                c1_dirty = true;
                if (t.trans_op <= 3) {
                    bfi(0, S3, XZR, 26, 1); // clear C2
                    wrote_fsw_cc = true;
                }
                break;
            }
        }
    }

    // 4. Commit live dirty fp_d[], fp_d_valid[7:0], and fp_top AFTER all possible faulting accesses, specialized for TOP == 0.
    u32 live_out_dirty = sim_occ & dirty;
    u32 new_fp_d = live_out_dirty & ~read_entry;
    u32 occ_set = (sim_occ & ~read_entry) | (written_occ & sim_occ);
    u32 occ_clr = sim_emp & ~need_emp;
    bool need_fp_top_write = (occ_clr || occ_set || top_off != 0 || c1_dirty || wrote_fsw_cc);
    bool need_top_epi = (live_out_dirty || new_fp_d || occ_clr || occ_set || top_off != 0);
    u32 *top_nz_epi = NULL;
    if (need_top_epi) {
        top_nz_epi = tr_cc;
        cbz(1, 0, S2, 0); // cbnz w22, L_top_nz_epilogue
        for (int k = 0; k < 8; k++) {
            if (live_out_dirty & (1u << k))
                v_ldst_d(false, reg_of[k], CTX, CTX_FP_D_OFFSET + (u32)(k * 8));
        }
        if (new_fp_d) {
            u32 enc;
            if (logimm(new_fp_d, 0, &enc)) {
                E(0x32000000u | enc | (u32)S5 << 5 | (u32)S1);
            } else {
                movimm(S0, new_fp_d);
                logic_reg(0, 1, 0, S1, S5, S0);
            }
            ldst(0, 8, S1, (Addr){.base = CTX, .imm = CTX_FP_D_VALID_OFFSET});
        }
        if (occ_clr) {
            u32 enc;
            u32 clr_val = occ_clr << 8;
            if (logimm((u64)(~clr_val), 0, &enc)) {
                E(0x12000000u | enc | (u32)S3 << 5 | (u32)S3);
            } else {
                movimm(S0, clr_val);
                logic_reg(0, 0, 1, S3, S3, S0);
            }
        }
        if (occ_set) {
            u32 enc;
            u32 set_val = occ_set << 8;
            if (logimm(set_val, 0, &enc)) {
                E(0x32000000u | enc | (u32)S3 << 5 | (u32)S3);
            } else {
                movimm(S0, set_val);
                logic_reg(0, 1, 0, S3, S3, S0);
            }
        }
        if (top_off != 0)
            add_imm(0, 0, 0, S3, S3, (u32)(top_off & 7));
        if (c1_dirty)
            bfi(0, S3, XZR, 25, 1);
        if (need_fp_top_write)
            ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    } else if (need_fp_top_write) {
        if (c1_dirty)
            bfi(0, S3, XZR, 25, 1);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    }
    u32 *epi_done = tr_cc;

    // 4b. A1 fused compare-and-branch exit. (Use S2 for predicate since _stub_sahf clobbers AD/S0/S1.)
    if (fused_jcc_idx >= 0) {
        const Insn *in_jcc = &list[start_idx + fused_jcc_idx];
        u8 jcc_live = live_after[start_idx + fused_jcc_idx];
        u32 *back = tr_internal_target(in_jcc->target, start_idx);
        if (jcc_live == 0) {
            if (fused_arm_cc >= 0) {
                if (back) {
                    b_cond(fused_arm_cc, (int)(back - tr_cc));
                } else {
                    tr_add_pending(tr_cc, in_jcc->target, SVC_JCC, 0);
                    b_cond(fused_arm_cc, 0);
                }
            } else {
                cset(S2, 0);
                csinc(0, S2, S2, XZR, 7);
                int branch_nz = (fused_arm_cc == -3) ? 1 : 0;
                if (back) {
                    cbz(branch_nz, 0, S2, (int)(back - tr_cc));
                } else {
                    tr_add_pending(tr_cc, in_jcc->target, SVC_JCC, 0);
                    cbz(branch_nz, 0, S2, 0);
                }
            }
        } else {
            int branch_nz = 1;
            if (fused_arm_cc >= 0) {
                cset(S2, fused_arm_cc);
            } else {
                cset(S2, 0);
                csinc(0, S2, S2, XZR, 7);
                branch_nz = (fused_arm_cc == -3) ? 1 : 0;
            }
            if (!fused_is_sahf) {
                movimm(S0, fused_test_mask);
                logic_reg(0, 3, 0, S1, S4, S0);
                cfinv();
                if (jcc_live & F_P)
                    mov_reg(0, R_PF, S1);
                if (jcc_live & F_A)
                    mov_reg(0, R_AF, S1);
            } else {
                if (jcc_live & F_V)
                    msr_nzcv(S4);
                ubfx(1, S0, 0, 8, 8);
                tr_aot_note_stub(tr_cc, AOT_STUB_SAHF, true);
                bl_rel((int)((i64)(STUB(tr_stub_sahf) - tr_cc_va(tr_cc)) / 4));
            }
            if (back) {
                cbz(branch_nz, 0, S2, (int)(back - tr_cc));
            } else {
                tr_add_pending(tr_cc, in_jcc->target, SVC_JCC, 0);
                cbz(branch_nz, 0, S2, 0);
            }
        }
    }

    // 5. Cold TOP != 0 helpers and slow-path tail.
    u32 *done = tr_cc;
    b_rel(0);

    if (need_top_pro) {
        *top_nz_pro |= (u32)(tr_cc - top_nz_pro) << 5;
        ubfx(0, S0, S3, 8, 8); // tags[7:0], upper bits zeroed
        if (read_entry) {
            logic_reg(0, 0, 0, S1, S0, S5); // occ & fp_d_valid
            logic_sh(0, 1, 0, S1, S1, S1, 0, 8);
            var_shift(0, 1, S1, S1, S2); // bit k is occ(k) && fp_d_valid(k)
            if ((read_entry & (read_entry - 1)) == 0) {
                slow_b[nslow++] = tr_cc;
                tbz(0, S1, __builtin_ctz(read_entry), 0);
            } else {
                movimm(S4, read_entry);
                logic_reg(0, 0, 1, S4, S4, S1);
                slow_b[nslow++] = tr_cc;
                cbz(1, 0, S4, 0);
            }
        }
        if (need_emp) {
            logic_sh(0, 1, 0, S0, S0, S0, 0, 8);
            var_shift(0, 1, S0, S0, S2); // bit k is occ(k)
            if ((need_emp & (need_emp - 1)) == 0) {
                slow_b[nslow++] = tr_cc;
                tbz(1, S0, __builtin_ctz(need_emp), 0);
            } else {
                movimm(S1, need_emp);
                logic_reg(0, 0, 0, S1, S0, S1);
                slow_b[nslow++] = tr_cc;
                cbz(1, 0, S1, 0);
            }
        }
        for (int k = 0; k < 8; k++) {
            if (!(read_entry & (1u << k)))
                continue;
            emit_slot_d_addr(S1, k);
            v_ldst_d(true, init_reg_of[k], S1, CTX_FP_D_OFFSET);
        }
        b_rel((int)(body_start - tr_cc));
    }

    if (need_top_epi) {
        *top_nz_epi |= (u32)(tr_cc - top_nz_epi) << 5;
        for (int k = 0; k < 8; k++) {
            if (!(live_out_dirty & (1u << k)))
                continue;
            emit_slot_d_addr(S1, k);
            v_ldst_d(false, reg_of[k], S1, CTX_FP_D_OFFSET);
        }
        if (new_fp_d) {
            movimm(S0, new_fp_d | (new_fp_d << 8));
            var_shift(0, 0, S0, S0, S2);
            ubfx(0, S0, S0, 8, 8);
            logic_reg(0, 1, 0, S1, S5, S0);
            ldst(0, 8, S1, (Addr){.base = CTX, .imm = CTX_FP_D_VALID_OFFSET});
        }
        if (occ_clr) {
            movimm(S0, occ_clr | (occ_clr << 8));
            var_shift(0, 0, S0, S0, S2);
            ubfx(0, S0, S0, 8, 8);
            logic_sh(0, 0, 1, S3, S3, S0, 0, 8);
        }
        if (occ_set) {
            movimm(S0, occ_set | (occ_set << 8));
            var_shift(0, 0, S0, S0, S2);
            ubfx(0, S0, S0, 8, 8);
            logic_sh(0, 1, 0, S3, S3, S0, 0, 8);
        }
        if (top_off != 0) {
            add_imm(0, 0, 0, S0, S2, (u32)top_off);
            bfi(0, S3, S0, 0, 3);
        }
        if (c1_dirty)
            bfi(0, S3, XZR, 25, 1);
        if (need_fp_top_write)
            ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        b_rel((int)(epi_done - tr_cc));
    }

    for (int i = 0; i < nslow; i++)
        x87_land(slow_b[i]);
    tr_ad_page = ~0ULL;
    emit_x87(&list[start_idx]);
    tr_add_pending(tr_cc, list[start_idx].next, SVC_DIRECT, 1);
    b_rel(0);
    *done |= (u32)(tr_cc - done);
    tr_ad_page = ~0ULL;
    return consumed;
}

int emit_x87_try_fold(const Insn *list, int idx, int count, const bool *is_target,
                      const u8 *live_after, u16 *zext8, u16 *zext16,
                      X87PcMapFn pcm_cb, void *pcm_ctx) {
    if (!tr_x87_resident && tr_x87_turbo && !tr_t2_mode && !tr_single_step && !tr_is_fp_trap() &&
        !tr_precise_flags && x87_nonres_fast()) {
        int end = idx + 1;
        while (end < count && (!is_target || !is_target[end]))
            ++end;
        int n = emit_x87_turbo_region(list, live_after, idx, end);
        if (n)
            return n;
    }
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
