// x87 Complete Extreme Fast Mode + 32-bit Full 8-Slot Resident Pipeline & Static Top Folding:
// - 64-bit / non-resident (!tr_x87_resident): runs directly in EL0 on EngineCtx::fp_d[0..7]
//   tracked by ctx->fp_d_valid, lazily populating from (mm, fp_exp) and flushing back on traps.
// - 32-bit legacy32 compat (tr_x87_resident):
//   * d8..d15 permanently mirror fp_d[0..7] across blocks (0 ctx->fp_d memory loads/stores).
//   * w8 permanently mirrors *(u32*)&ctx->fp_top ({fsw, fp_tags, fp_top}).
//   * w9 permanently mirrors {fcw[31:16], flags[15:8] (bit 8 = !CR0.(TS|EM), bits 9..13 = Chimera FCW guards), fp_d_valid[7:0]}.
//   * Static Top Folding (emit_x87_try_fold) collapses multi-op x87+int spans into 1:1 native
//     d8..d15 ALU pipelines (with compile-time FXCH permutation folding and fault-precise w8/w9 commits).
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "tr_internal.h"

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

static void call_monitor(const Insn *in) {
    svc(SVC_X87);
    E((u32)(in->sub == 8 ? 0xFFFF : in->sub << 8 | in->opc) | (u32)in->seg << 16 | (in->pfx == 0x66 ? 1u << 18 : 0));
    tr_aot_note_gva64_lit(tr_cc);
    E((u32)in->rip);
    E((u32)(in->rip >> 32));
}

typedef struct {
    u32 *p[32];
    u8 is_tbz[32];
    u8 is_bcond[32];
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

// All encodings verified against clang -arch arm64 + objdump.
static inline void fmov_d(int dd, int dn) {
    if (dd != dn)
        E(0x1E604000u | (u32)dn << 5 | (u32)dd);
}
static inline void fmov_s(int sd, int sn) {
    if (sd != sn)
        E(0x1E204000u | (u32)sn << 5 | (u32)sd);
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
static inline void fcsel_d(int dd, int dn, int dm, int cond) {
    E(0x1E600C00u | (u32)dm << 16 | (u32)cond << 12 | (u32)dn << 5 | (u32)dd);
}

// ARM64 condition codes for FCMOVcc reg 0..2 (x86 CF = !ARM_C, ZF = ARM_Z):
//   DA (esc==2): 0=B(LO), 1=E(EQ), 2=BE(LS)
//   DB (esc==3): 0=NB(HS), 1=NE(NE), 2=NBE(HI)
static const u8 k_fcmov_arm_cc[2][3] = {
    {3, 0, 9},
    {2, 1, 8},
};

// Branch past FCMOVU/FCMOVNU move body when x86 PF condition is NOT met.
// Clobbers tmp0 and tmp1 (tmp0 only when tr_has_isa_cssc). Preserves NZCV, PFR, AFR.
static u32 *emit_fcmov_skip_pf(int esc, int tmp0, int tmp1) {
    if (tr_has_isa_cssc) {
        ubfx(0, tmp0, PFR, 0, 8);
        cnt(0, tmp0, tmp0); // bit 0 == 0 iff even parity (PF==1), 1 iff odd parity (PF==0)
        u32 *skip = tr_cc;
        tbz(esc == 2 ? 1 : 0, tmp0, 0, 0); // DA(U): skip if odd (bit0==1); DB(NU): skip if even (bit0==0)
        return skip;
    }
    logic_sh(0, 2, 0, tmp0, PFR, PFR, 1, 4);
    ubfx(0, tmp0, tmp0, 0, 4);
    movimm(tmp1, 0x9669);
    var_shift(0, 1, tmp1, tmp1, tmp0); // bit 0 == 1 iff even parity (PF==1), 0 iff odd parity (PF==0)
    u32 *skip = tr_cc;
    tbz(esc == 3 ? 1 : 0, tmp1, 0, 0); // DA(U): skip if bit0==0; DB(NU): skip if bit0==1
    return skip;
}
static inline void scvtf_d_w(int dd, int wn) { E(0x1E620000u | (u32)wn << 5 | (u32)dd); }
static inline void scvtf_d_x(int dd, int xn) { E(0x9E620000u | (u32)xn << 5 | (u32)dd); }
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

// Helper: exact IEEE-754 round-to-nearest-even narrowing from 80-bit extended (reg_m = 64-bit significand,
// reg_e = biased_exp - 15361 in [0, 2044], reg_es = raw fp_exp word with sign in bit 15) into f64 bits in reg_m.
// Preserves NZCV (no flag-setting ops). Bails to slow path for unnormals (bit 63 == 0) or exp >= 17406 (carry overflow).
static void emit_f80_to_f64_rne(int reg_m, int reg_e, int reg_es, SlowList *sl) {
    add_tbz(sl, 0, reg_m, 63);            // unnormal (integer bit == 0) -> slow
    ubfx(1, S2, reg_m, 0, 11);            // S2 = rem = m & 0x7FF
    lsr_imm(1, reg_m, reg_m, 11);         // reg_m = q = m >> 11 (bit 52 == 1, bit 0 == LSB)
    add_imm(1, 0, 0, S2, S2, 0x3FF);      // S2 = rem + 0x3FF
    lsl_imm(1, reg_e, reg_e, 52);         // reg_e = (e64 - 1) << 52
    add_reg(1, 0, 0, reg_e, reg_e, reg_m, 0); // reg_e = ((e64 - 1) << 52) + q
    ubfx(1, reg_m, reg_m, 0, 1);          // reg_m = lsb
    add_reg(1, 0, 0, S2, S2, reg_m, 0);   // S2 = rem + 0x3FF + lsb
    lsr_imm(1, S2, S2, 11);               // S2 = RNE carry in {0, 1}
    add_reg(1, 0, 0, reg_m, reg_e, S2, 0); // reg_m = rounded exponent + mantissa (handles mantissa carry into exp!)
    ubfx(1, S2, reg_es, 15, 1);           // S2 = sign
    bfi(1, reg_m, S2, 63, 1);             // reg_m = sign | f64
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

        ubfx(1, S3, S4, 0, 11); // non-zero iff 80-bit mantissa has rounded-away low bits
        emit_f80_to_f64_rne(S4, S1, S5, sl);
        u32 *cache_it = tr_cc;
        b_rel(0);

        patch_cbz_here(is_zero);
        add_cbz(sl, 1, 1, S4); // subnormal -> slow
        ubfx(1, S4, S5, 15, 1);
        lsl_imm(1, S4, S4, 63);
        movimm(S3, 0); // signed zero is lossless

        patch_b(cache_it);
        {
            u32 *skip_cache = NULL;
            if (tr_x87_mode < X87_MODE_FAST) {
                skip_cache = tr_cc;
                cbz(1, 1, S3, 0); // don't mark lossy 80-bit value cached in BALANCED
            }
            res_dyn_xfer(3, phys, S4);
            movimm(S5, 1);
            var_shift(0, 0, S5, S5, phys);
            logic_reg(0, 1, 0, 9, 9, S5);
            if (skip_cache)
                patch_cbz_here(skip_cache);
        }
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

    emit_f80_to_f64_rne(S4, S1, S5, sl);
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
    emit_x87_guard(&sl);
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

    emit_f80_to_f64_rne(S0, S4, S1, &sl);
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


// Fast EL0 FSTP m80 (DB /7): preserves exact 80-bit mm[]/fp_exp[] when fp_d_valid bit is clear.
static void store_m80_fast(const Insn *in) {
    SlowList sl = {.n = 0};
    emit_x87_guard(&sl);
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
    u32 *use_raw80 = tr_cc;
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

    patch_cbz_here(use_raw80);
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
    emit_x87_guard(&sl);
    if (tr_x87_resident) {
        Addr a = addr_prepare(in, is32 ? 4 : 8);
        if (is32) {
            x87_vldst(2, true, V_S0, a);
            fcvt_d_s(V_S0, V_S0);
            fmov_x_d(S0, V_S0);
        } else {
            ldst(1, 8, S0, a);
        }
    } else {
        if (is32) {
            fmov_s_w(V_S0, S0);
            fcvt_d_s(V_S0, V_S0);
            fmov_x_d(S0, V_S0);
        }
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
    emit_x87_guard(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    if (tr_x87_resident) {
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare
        Addr fa = addr_prepare(in, is32 ? 4 : 8);
        if (is32) {
            mrs_fpsr(S1);
            fcvt_s_d(V_S0, V_S0);
            emit_fpsr_restore_if_changed(S1, S2);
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

// Fast DC m64, D8 m32, DA int32, DE int16 arithmetic & compare.
// kind_mode: 0=m64, 1=m32, 2=int32, 3=int16
static void arith_mem_fast(const Insn *in, int reg, int kind_mode) {
    SlowList sl = {.n = 0};
    emit_x87_guard(&sl);
    if (tr_x87_resident) {
        int acc = kind_mode == 0 ? 8 : kind_mode == 3 ? 2 : 4;
        Addr fa = addr_prepare(in, acc);
        if (kind_mode == 0) {
            x87_vldst(3, true, V_S1, fa);
        } else if (kind_mode == 1) {
            x87_vldst(2, true, V_S1, fa);
            fcvt_d_s(V_S1, V_S1);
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
            fcvt_d_s(V_S1, V_S1);
        } else {
            if (kind_mode == 3)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(V_S1, S0);
        }
    }
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    if (reg == 2 || reg == 3) {
        emit_fcom_body(S0, reg == 3, true);
    } else {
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
    }
    u32 *done = tr_cc;
    b_rel(0);

    patch_slow(&sl);
    if (tr_x87_resident) {
        E(0x4F00E400u | V_MEM);
        emit_ad_from_in(in);
    }
    ldst(1, kind_mode == 0 ? 8 : kind_mode == 3 ? 2 : 4, S0, (Addr){.base = AD});
    call_monitor(in);
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Lossless EL0 FILD m16 (DF /0) and FILD m32 (DB /0)
static void fild_int32_fast(const Insn *in, bool is16) {
    SlowList sl = {.n = 0};
    emit_x87_guard(&sl);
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

// Fast EL0 FISTTP/FIST/FISTP m16 (DF /1,/2,/3) and m32 (DB /1,/2,/3) honoring all 4 FCW.RC modes (or truncation for FISTTP)!
static void fist_int_fast(const Insn *in, Addr a, bool is16, bool pop, bool chop) {
    SlowList sl = {.n = 0};
    emit_x87_guard(&sl);
    if (tr_x87_resident && tr_x87_mode < X87_MODE_FAST)
        add_tbz(&sl, 0, 9, 21); // unmasked #P -> monitor
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    fmov_x_d(S4, V_S0);
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, is16 ? 1037 : 1053); // |x| < 2^14 or 2^30
    add_reg(0, 1, 0, S1, S1, S2, 0);
    add_tbz(&sl, 0, S1, 31);
    if (chop) {
        mrs_fpsr(S1);
        fcvtzs_w_d(S4, V_S0);
        emit_fpsr_restore_if_changed(S1, S2);
    } else
        emit_fcw_round_dispatch(0); // W_S4 = rounded int32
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

// Fast EL0 FILD m64 (DF /5): lossless double into d8..d15/fp_d[] for [-2^53, 2^53 - 1]
// (and all int64 in X87_MODE_FAST); bit-exact 80-bit mm[]/fp_exp[] for |v| >= 2^53 in balanced.
static void fild_m64_fast(const Insn *in) {
    SlowList sl = {.n = 0};
    int sr = sw_reg();
    emit_x87_guard(&sl);
    if (tr_x87_resident) {
        Addr fa = addr_prepare(in, 8);
        ldst(1, 8, S0, fa);
    }
    if (tr_x87_mode >= X87_MODE_FAST) {
        scvtf_d_x(V_S0, S0);
        fmov_x_d(S0, V_S0);
        emit_push_cached_x64(S0, &sl);
        u32 *done = tr_cc;
        b_rel(0);

        patch_slow(&sl);
        if (tr_x87_resident) {
            E(0x4F00E400u | V_MEM);
            emit_ad_from_in(in);
        }
        ldst(1, 8, S0, (Addr){.base = AD});
        call_monitor(in);
        patch_b(done);
        if (tr_x87_resident)
            tr_ad_page = ~0ULL;
        return;
    }

    // X87_MODE_BALANCED: fast exact double when v in [-2^53, 2^53 - 1]; exact 80-bit inline otherwise.
    sbfx(1, S4, S0, 0, 54);
    logic_reg(1, 2, 0, S4, S4, S0);
    u32 *wide_80 = tr_cc;
    cbz(1, 1, S4, 0);

    scvtf_d_x(V_S0, S0);
    fmov_x_d(S0, V_S0);
    emit_push_cached_x64(S0, &sl);
    u32 *done_d = tr_cc;
    b_rel(0);

    patch_cbz_here(wide_80);
    add_imm(0, 1, 0, S2, sr, 1);
    ubfx(0, S2, S2, 0, 3);
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, S2);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 0, S5, sr, S1);
    add_cbz(&sl, 1, 0, S5);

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
    }
    ldst(1, 8, S0, (Addr){.base = AD});
    call_monitor(in);
    patch_b(done);
    patch_b(done_d);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Dual-path EL0 FISTP/FISTTP m64 (DF /7, DD /1): cached double (all 4 FCW.RC or trunc) + exact 64-bit integer memcpy.
static void fistp_m64_fast(const Insn *in, Addr a, bool chop) {
    SlowList sl = {.n = 0};
    emit_x87_guard(&sl);
    if (tr_x87_resident && tr_x87_mode < X87_MODE_FAST)
        add_tbz(&sl, 0, 9, 21); // unmasked #P -> monitor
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

    // Cached double path: require |x| < 2^63 (exp64 < 1086) -> guaranteed no int64 overflow (max double is 2^63 - 1024)
    if (tr_x87_resident) {
        res_dyn_xfer(2, S4, S0);
    } else {
        add_reg(1, 0, 0, S1, CTX, S0, 3);
        ldst(1, 8, S4, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
    }
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, 1086);
    add_reg(0, 1, 0, S1, S1, S2, 0);
    add_tbz(&sl, 0, S1, 31);
    fmov_d_x(V_S0, S4);
    if (chop)
        fcvtzs_x_d(S4, V_S0);
    else
        emit_fcw_round_dispatch(1); // X_S4 = rounded int64
    if (tr_x87_resident) {
        mov_reg(0, S3, S0); // preserve p0 across addr_prepare
        mov_reg(1, S0, S4); // S0 is safe across addr_prepare/ldst
        Addr fa = addr_prepare(in, 8);
        ldst(0, 8, S0, fa);
        emit_pop_st0(S3);
    } else {
        ldst(0, 8, S4, a);
        emit_pop_st0(S0);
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
    ldst(0, 8, S0, a);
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
    // In BALANCED mode, only FLD1 (0xE8) and FLDZ (0xEE) are lossless f64; FLDPI..FLDLN2 keep exact 80-bit via monitor.
    if (esc == 1 && (m == 0xE8 || m == 0xEE || (tr_x87_mode >= X87_MODE_FAST && m >= 0xE8 && m <= 0xEE))) {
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
        emit_x87_guard(&sl);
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
        emit_x87_guard(&sl);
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
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, 1, &sl); // Never use S3 here: when !tr_x87_resident, sw_reg() IS S3.
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        fdiv_d(V_S2, V_S0, V_S1);
        fmov_x_d(S1, V_S2);
        ubfx(1, S2, S1, 52, 11);
        movimm(S5, 1073); // |q| < 2^50
        add_reg(1, 1, 0, S1, S2, S5, 0);
        add_tbz(&sl, 0, S1, 63);
        if (m == 0xF5)
            frintn_d(V_S2, V_S2);
        else
            frintz_d(V_S2, V_S2);
        fcvtzs_x_d(S4, V_S2);
        fmsub_d(V_S0, V_S2, V_S1, V_S0);
        emit_store_cached_d(V_S0, S0);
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
        emit_x87_guard(&sl);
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
        fcvtzs_w_d(S2, V_S1);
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
            movimm(S5, 1);
            var_shift(0, 0, S5, S5, S0);
            logic_reg(0, 1, 0, 9, 9, S5);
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
        emit_x87_guard(&sl);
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
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S1, V_S0);
        ubfx(1, S2, S1, 0, 63);
        movimm(S5, 0x3FF0000000000000ULL);
        add_reg(1, 1, 0, S1, S5, S2, 0);
        add_tbz(&sl, 1, S1, 63);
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
        emit_store_cached_d(V_S0, S0);
        u32 *done = tr_cc;
        b_rel(0);
        patch_slow(&sl);
        call_monitor(in);
        patch_b(done);
        return true;
    }

    // D9 FB (FSINCOS) / D9 FE (FSIN) / D9 FF (FCOS)
    if (esc == 1 && (m == 0xFB || m == 0xFE || m == 0xFF)) {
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
        emit_x87_guard(&sl);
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
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        if (m == 0xFA) {
            mrs_fpsr(S1);
            fsqrt_d(V_S0, V_S0);
            emit_fpsr_restore_if_changed(S1, S2);
        } else
            emit_fcw_round_dispatch(2);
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
            if (tr_x87_mode < X87_MODE_FAST) {
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, S0);
                logic_reg(0, 0, 0, S2, 9, S5);
                add_cbz(&sl, 0, 0, S2);
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, AD);
                logic_reg(0, 0, 0, S2, 9, S5);
                add_cbz(&sl, 0, 0, S2);
            }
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
        if (tr_x87_mode < X87_MODE_FAST) {
            movimm(S5, 1);
            var_shift(0, 0, S5, S5, S0);
            logic_reg(0, 0, 0, S2, 9, S5);
            add_cbz(&sl, 0, 0, S2);
        }
        emit_load_cached_d(S0, V_S0, &sl);
        fmov_x_d(S4, V_S0);
        movimm(S5, 1ULL << 63);
        if (m == 0xE0)
            logic_reg(1, 2, 0, S4, S4, S5);
        else
            logic_reg(1, 0, 1, S4, S4, S5);
        if (tr_x87_resident) {
            res_dyn_xfer(3, S0, S4);
            movimm(S5, 1);
            var_shift(0, 0, S5, S5, S0);
            logic_reg(0, 1, 0, 9, 9, S5);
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

    // DA/DB C0..DF: FCMOVB, FCMOVE, FCMOVBE, FCMOVU, FCMOVNB, FCMOVNE, FCMOVNBE, FCMOVNU
    if ((esc == 2 || esc == 3) && reg <= 3 && tr_x87_mode != X87_MODE_ACCURATE) {
        SlowList sl = {.n = 0};
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        if (rm != 0) {
            emit_st_phys_nonempty(AD, rm, &sl);

            u32 *skip_move;
            if (reg < 3) {
                skip_move = tr_cc;
                b_cond(k_fcmov_arm_cc[esc == 3][reg] ^ 1, 0);
            } else {
                skip_move = emit_fcmov_skip_pf(esc, S1, S2);
            }

            // Move taken: copy fp_d/d(8+AD) -> ST(0) when src double-cached, else preserve exact 80-bit mm/fp_exp.
            if (tr_x87_resident) {
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, AD);
                logic_reg(0, 0, 0, S2, 9, S5);
            } else {
                ldst(1, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, AD);
                logic_reg(0, 0, 0, S2, S4, S5);
            }
            u32 *use_80 = tr_cc;
            cbz(0, 0, S2, 0);

            if (tr_x87_resident) {
                res_dyn_xfer(0, V_S0, AD);
                res_dyn_xfer(1, S0, V_S0);
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, S0);
                logic_reg(0, 1, 0, 9, 9, S5);
            } else {
                add_reg(1, 0, 0, S1, CTX, AD, 3);
                ldst(1, 8, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
                add_reg(1, 0, 0, S1, CTX, S0, 3);
                ldst(0, 8, S2, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_d)});
                movimm(S5, 1);
                var_shift(0, 0, S5, S5, S0);
                logic_reg(0, 1, 0, S4, S4, S5);
                ldst(0, 8, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_d_valid)});
            }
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
            emit_clear_cached_bit(S0);

            patch_b(copy_done);
            if (reg < 3)
                patch_cbz_here(skip_move);
            else
                *skip_move |= ((u32)(tr_cc - skip_move) & 0x3fffu) << 5;
        }
        bfi(0, sr, XZR, 25, 1); // clear FSW.C1
        emit_commit_sw();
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
        emit_x87_guard(&sl);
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
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, rm, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        fcmp_d(V_S0, V_S1);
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
        emit_x87_guard(&sl);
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
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(AD, rm, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(AD, V_S1, &sl);
        int dst_phys = (esc == 0) ? S0 : AD;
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

void emit_x87_res(const Insn *in) {
    tr_ad_cache_forget();
    if (in->rm_reg) {
        if (try_fast_reg(in))
            return;
        call_monitor(in);
        if (in->sub == 7 && in->opc == 0xE0)
            gpr_write(0, 2, false, S0);
        return;
    }
    int reg = (in->opc >> 3) & 7, kind = mem_kind(in->sub, reg);
    if (kind == NONE) {
        emit_stop(in->rip, "x87: reserved memory form");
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
        if ((in->sub == 3 || in->sub == 7) && reg >= 1 && reg <= 3) {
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
    if ((in->sub == 1 || in->sub == 5) && reg == 0) {
        load_fast_fp(in, in->sub == 1);
        return;
    }
    if (in->sub == 3 && reg == 5) { // fld m80
        load_m80_fast(in);
        return;
    }
    if (in->sub == 3 && reg == 7) { // fstp m80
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
    if ((in->sub == 3 || in->sub == 7) && reg == 0) { // fild m32 / m16
        fild_int32_fast(in, in->sub == 7);
        return;
    }
    if ((in->sub == 3 || in->sub == 7) && reg >= 1 && reg <= 3) { // fisttp / fist / fistp m32 / m16
        fist_int_fast(in, a, in->sub == 7, reg != 2, reg == 1);
        return;
    }
    if (in->sub == 7 && reg == 5) { // fild m64
        fild_m64_fast(in);
        return;
    }
    if ((in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) { // fistp / fisttp m64
        fistp_m64_fast(in, a, in->sub == 5);
        return;
    }
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // fst / fstp m64 / m32
        store_fast_fp(in, a, in->sub == 1, reg == 3);
        return;
    }
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) { // DC m64, D8 m32, DA int32, DE int16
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

// ---- Static Top Folding (32-bit legacy32 compat, full 8-slot d8..d15 resident pipeline) ----

enum { SYM_UNK = 0, SYM_OCC = 1, SYM_FREE = 2 };

typedef struct {
    bool valid;
    bool is64;
    u8 base; // 4 (ESP) or 5 (EBP)
    i64 disp;
} X87StkFltSlot;

typedef struct {
    bool valid;
    u8 base; // 4 (ESP) or 5 (EBP)
    u8 gpr;  // 0..7
    i64 disp;
} X87StkIntSlot;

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
    bool c1_dirty;     // pending FSW.C1 clear (w8[25])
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
    X87StkFltSlot flt_stk[4]; // cached float32/float64 stack slots in v26..v29
    u8 flt_stk_next;
    X87StkIntSlot int_stk[2]; // cached int32 stack slots in x86 GPR 0..7
    u8 int_stk_next;
} X87FoldState;

static inline void xf_clear_stk(X87FoldState *xf) {
    memset(xf->flt_stk, 0, sizeof(xf->flt_stk));
    memset(xf->int_stk, 0, sizeof(xf->int_stk));
}

static inline bool xf_is_stk_addr(const Insn *in) {
    return tr_compat && !in->addr16 && !in->riprel && in->seg == 0 &&
           !in->no_base && in->no_index && (in->base == 4 || in->base == 5);
}

static void xf_inv_stk_range(X87FoldState *xf, u8 base, i64 disp, int width) {
    i64 end = disp + width;
    for (int i = 0; i < 4; i++) {
        if (!xf->flt_stk[i].valid)
            continue;
        if (xf->flt_stk[i].base != base) {
            xf->flt_stk[i].valid = false;
            continue;
        }
        i64 sd = xf->flt_stk[i].disp;
        i64 se = sd + (xf->flt_stk[i].is64 ? 8 : 4);
        if (disp < se && sd < end)
            xf->flt_stk[i].valid = false;
    }
    for (int i = 0; i < 2; i++) {
        if (!xf->int_stk[i].valid)
            continue;
        if (xf->int_stk[i].base != base) {
            xf->int_stk[i].valid = false;
            continue;
        }
        i64 sd = xf->int_stk[i].disp;
        i64 se = sd + 4;
        if (disp < se && sd < end)
            xf->int_stk[i].valid = false;
    }
}

static void xf_inv_stk_gpr(X87FoldState *xf, u32 wmask) {
    if (!wmask)
        return;
    for (int i = 0; i < 4; i++) {
        if (xf->flt_stk[i].valid && (wmask & (1u << xf->flt_stk[i].base)))
            xf->flt_stk[i].valid = false;
    }
    for (int i = 0; i < 2; i++) {
        if (xf->int_stk[i].valid &&
            (wmask & ((1u << xf->int_stk[i].base) | (1u << xf->int_stk[i].gpr))))
            xf->int_stk[i].valid = false;
    }
}

static void xf_record_flt_stk(X87FoldState *xf, u8 base, i64 disp, bool is64, int reg) {
    int slot = -1;
    for (int i = 0; i < 4; i++) {
        if (!xf->flt_stk[i].valid) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        slot = xf->flt_stk_next++ & 3;
    int vreg = 26 + slot;
    if (is64)
        fmov_d(vreg, reg);
    else
        fmov_s(vreg, reg);
    xf->flt_stk[slot] = (X87StkFltSlot){.valid = true, .is64 = is64, .base = base, .disp = disp};
}

static int xf_find_flt_stk(const X87FoldState *xf, const Insn *in, bool is64) {
    if (!xf_is_stk_addr(in))
        return -1;
    for (int i = 0; i < 4; i++) {
        if (xf->flt_stk[i].valid && xf->flt_stk[i].is64 == is64 &&
            xf->flt_stk[i].base == in->base && xf->flt_stk[i].disp == in->disp)
            return 26 + i;
    }
    return -1;
}

static void xf_record_int_stk(X87FoldState *xf, u8 base, i64 disp, u8 gpr) {
    int slot = -1;
    for (int i = 0; i < 2; i++) {
        if (!xf->int_stk[i].valid) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        slot = xf->int_stk_next++ & 1;
    xf->int_stk[slot] = (X87StkIntSlot){.valid = true, .base = base, .gpr = gpr, .disp = disp};
}

static int xf_find_int_stk(const X87FoldState *xf, const Insn *in) {
    if (!xf_is_stk_addr(in))
        return -1;
    for (int i = 0; i < 2; i++) {
        if (xf->int_stk[i].valid && xf->int_stk[i].base == in->base && xf->int_stk[i].disp == in->disp)
            return xf->int_stk[i].gpr;
    }
    return -1;
}

static bool int_insn_writes_mem(const Insn *in) {
    switch (in->op) {
        case OP_PUSH:
            return true;
        case OP_ALU:
            if (in->sub == ALU_CMP || in->sub == ALU_TEST)
                return false;
            return in->memop && !in->to_reg;
        case OP_MOV:
        case OP_MOVBE:
            return in->memop && !in->to_reg;
        case OP_BT:
            return in->sub != 0 && in->memop;
        case OP_INCDEC:
        case OP_SHIFT:
        case OP_SHD:
        case OP_NEG:
        case OP_NOT:
        case OP_SETCC:
            return in->memop;
        default:
            return false;
    }
}

static inline bool x87_fold_insn_may_trap(const Insn *in) {
    if (in->op == OP_X87)
        return !in->rm_reg;
    if (in->op == OP_CALL)
        return false;
    return in->memop || in->op == OP_PUSH || in->op == OP_POP;
}

static bool int_insn_fold_safe(const Insn *in) {
    if (!(x87_fold_mask() & 1u))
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
    const u32 fold_mask = x87_fold_mask();
    if (in->op != OP_X87)
        return false;
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7;
        if (esc == 8) return true; // FWAIT
        if (esc == 7 && m == 0xE0) return true; // FNSTSW AX
        if (esc == 1 && m == 0xD0) return true; // FNOP
        if (esc == 1 && (m == 0xE8 || m == 0xEE || (tr_x87_mode >= X87_MODE_FAST && m >= 0xE8 && m <= 0xEE))) return true; // FLD1/FLDZ (+ FLDL2T..FLDLN2 in FAST)
        if (esc == 1 && m == 0xE4) return (fold_mask & 4u) != 0; // FTST
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) return true; // FDECSTP/FINCSTP
        if (esc == 1 && (m == 0xFA || m == 0xFC)) return true; // FSQRT/FRNDINT
        if (esc == 1 && reg == 0) return true; // FLD ST(i)
        if (esc == 1 && reg == 1) return true; // FXCH ST(i)
        if (esc == 1 && (m == 0xE0 || m == 0xE1)) return true; // FCHS/FABS
        if (esc == 5 && reg == 0) return true; // FFREE ST(i)
        if (esc == 5 && (reg == 2 || reg == 3)) return true; // FST/FSTP ST(i)
        if ((esc == 2 || esc == 3) && reg <= 3) return tr_x87_mode != X87_MODE_ACCURATE && (fold_mask & 4u) != 0; // FCMOVcc
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) return (fold_mask & 4u) != 0; // FCOMPP/FUCOMPP
        if ((esc == 3 || esc == 7) && (reg == 5 || reg == 6)) return (fold_mask & 4u) != 0; // FCOMI*
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) return (fold_mask & 4u) != 0; // FCOM*
        if ((esc == 0 || esc == 4 || esc == 6) && (reg == 0 || reg == 1 || reg >= 4)) return true; // bin arith
        return false;
    }
    if (!(fold_mask & 2u))
        return false;
    int reg = (in->opc >> 3) & 7;
    if ((in->sub == 1 || in->sub == 5) && reg == 0) return true; // FLD m32/m64
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) return true; // FST/FSTP m64/m32
    if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) return true; // mem arith/cmp
    if ((in->sub == 3 || in->sub == 7) && reg == 0) return true; // FILD m32/m16
    if (in->sub == 7 && reg == 5) return true; // FILD m64
    if ((in->sub == 3 || in->sub == 7) && reg >= 1 && reg <= 3) return true; // FISTTP/FIST/FISTP m32/m16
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
    if (xf->c1_dirty) {
        bfi(0, 8, XZR, 25, 1);
        xf->c1_dirty = false;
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
    if (in->op == OP_CALL && in->sub == CALL_SUB_FTOL2_SSE) {
        if (sym[t] == SYM_FREE) return false;
        if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
        sym[t] = SYM_FREE;
        *top = (t + 1) & 7;
        return true;
    }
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
        if ((esc == 2 || esc == 3) && reg <= 3) { // FCMOVcc
            u8 s = (u8)((t + rm) & 7);
            if (sym[t] == SYM_FREE || sym[s] == SYM_FREE) return false;
            if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
            if (sym[s] == SYM_UNK) { sym[s] = SYM_OCC; entry_req[s] = 1; *entry_valid |= (u8)(1u << s); }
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
    if (((in->sub == 3 || in->sub == 7) && reg >= 1 && reg <= 3) ||
        (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) { // FISTTP/FIST/FISTP
        if (sym[t] == SYM_FREE) return false;
        if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
        if (reg != 2) {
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

static inline bool is_ftol2_fold_call(const Insn *in, const u8 *live_after, int k) {
    (void)live_after;
    (void)k;
    return in->op == OP_CALL && in->sub == CALL_SUB_FTOL2_SSE;
}

static bool build_x87_fold_plan_ex(const Insn *list, int idx, int count, const bool *is_target,
                                     const u8 *live_after, int min_x87, bool disallow_fldcw,
                                     int max_lookahead, X87FoldPlan *plan) {
    bool start_call = (idx < count) && is_ftol2_fold_call(&list[idx], live_after, idx);
    if (idx >= count || (!start_call && (list[idx].op != OP_X87 || !x87_insn_foldable(&list[idx]) || is_ctrl_x87(&list[idx]))))
        return false;
    // Leave headroom for expanded cold paths and bounded PcMap arrays.
    int win = max_lookahead <= 0 || max_lookahead > 96 ? 96 : max_lookahead;
    int limit = count < idx + win ? count : idx + win;
    int last_x87 = idx;
    int x87_cnt = 0;
    int useful_cnt = 0;
    int fild64_cnt = 0;
    int rel_depth = 0;
    int max_needed = 0;
    int step_max[512];

    for (int k = idx; k < limit; k++) {
        if (k > idx && is_target && is_target[k])
            break;
        if (is_ftol2_fold_call(&list[k], live_after, k)) {
            x87_cnt++;
            useful_cnt++;
            last_x87 = k;
            int n = -rel_depth + 1;
            if (n > max_needed) max_needed = n;
            rel_depth--;
            step_max[k - idx] = max_needed;
            // A real call on the cold branch may have entirely different
            // x87 state on return. Resume ordinary translation there.
            break;
        } else if (list[k].op == OP_X87) {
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
                } else if ((esc == 1 && reg == 1) || ((esc == 2 || esc == 3) && reg <= 3)) {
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
                if (in->sub == 7 && reg == 5 && ++fild64_cnt > 24)
                    break;
                if (((in->sub == 1 || in->sub == 5) && reg == 0) ||
                    ((in->sub == 3 || in->sub == 7) && reg == 0) ||
                    (in->sub == 7 && reg == 5)) {
                    rel_depth++;
                } else if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg == 3) rel_depth--;
                } else if (((in->sub == 3 || in->sub == 7) && reg >= 1 && reg <= 3) ||
                           (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg != 2) rel_depth--;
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
            if (list[k].op == OP_X87 || is_ftol2_fold_call(&list[k], live_after, k)) {
                px++;
                if (list[k].op == OP_CALL || !is_ctrl_x87(&list[k]))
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
            if (list[k].op == OP_X87 || is_ftol2_fold_call(&list[k], live_after, k)) {
                if (!x87_dry_run_step(&list[k], &top, sym, entry_req, &entry_valid))
                    break;
                valid_x87++;
                if (list[k].op == OP_CALL || !is_ctrl_x87(&list[k]))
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

static bool build_x87_fold_plan_at_top(const Insn *list, int idx, int end, const u8 *live_after,
                                         u8 spec_top, int x87_count, X87FoldPlan *out) {
    int top = spec_top;
    u8 sym[8] = {0}, entry_req[8] = {0}, entry_valid = 0;
    for (int k = idx; k < end; k++) {
        if (list[k].op == OP_X87 || is_ftol2_fold_call(&list[k], live_after, k)) {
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
                                         const u8 *live_after, int max_lookahead, X87FoldPlan *plan) {
    // The guard was hoisted. A new FCW invalidates its assumptions.
    return build_x87_fold_plan_ex(list, idx, count, is_target, live_after, 2, true, max_lookahead, plan);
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

typedef struct {
    u32 *sites[64];
    int ks[64];
    int n;
} X87MidDeopt;

static void emit_x87_folded_insn(const Insn *in, X87FoldState *xf, bool preserve_nzcv,
                                 X87MidDeopt *deopt, int insn_k) {
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0))
            return;
        if (esc == 7 && m == 0xE0) { // FNSTSW AX (always reflect xf->cur_top directly)
            if (xf->c1_dirty) {
                bfi(0, 8, XZR, 25, 1);
                xf->c1_dirty = false;
            }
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
                mrs_fpsr(S0);
                fsqrt_d(d0, d0);
                emit_fpsr_restore_if_changed(S0, S1);
            } else {
                xf->s2_valid = false;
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
            xf->c1_dirty = false;
            return;
        }
        if ((esc == 2 || esc == 3) && reg <= 3) { // FCMOVcc
            if (rm != 0) {
                int d0 = xf_d(xf, 0), di = xf_d(xf, rm);
                if (reg < 3) {
                    fcsel_d(d0, di, d0, k_fcmov_arm_cc[esc == 3][reg]);
                } else {
                    u32 *skip = emit_fcmov_skip_pf(esc, S0, S1);
                    fmov_d(d0, di);
                    *skip |= ((u32)(tr_cc - skip) & 0x3fffu) << 5;
                }
            }
            xf->c1_dirty = true;
            return;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) { // FCOMPP / FUCOMPP
            int d0 = xf_d(xf, 0), d1 = xf_d(xf, 1);
            xf->s2_valid = false;
            emit_fcom_body_regs(xf->cur_top, d0, d1, false, preserve_nzcv, esc == 6);
            xf->c1_dirty = false;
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
            fcmp_d(d0, di);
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
            xf->c1_dirty = false;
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
        mrs_fpsr(S0);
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
        emit_fpsr_restore_if_changed(S0, S1);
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
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        int dt = 8 + xf->vreg_map[nt];
        int fhit = xf_find_flt_stk(xf, in, !is32);
        if (fhit >= 0) {
            if (is32)
                fcvt_d_s(dt, fhit);
            else
                fmov_d(dt, fhit);
        } else {
            Addr a = x87_fold_addr(in, is32 ? 4 : 8, xf);
            if (is32) {
                x87_vldst(2, true, V_S0, a);
                fcvt_d_s(dt, V_S0);
            } else {
                x87_vldst(3, true, dt, a);
            }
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
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        int ihit = is16 ? -1 : xf_find_int_stk(xf, in);
        if (ihit >= 0) {
            scvtf_d_w(8 + xf->vreg_map[nt], ihit);
        } else {
            Addr a = x87_fold_addr(in, is16 ? 2 : 4, xf);
            ldst(1, is16 ? 2 : 4, S0, a);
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
    if (in->sub == 7 && reg == 5) { // FILD m64
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        Addr a = x87_fold_addr(in, 8, xf);
        ldst(1, 8, S0, a);
        if (deopt) {
            // In every mode, wide int64 outside [-2^53, 2^53 - 1] deopts directly to step 3's
            // exact-80-bit fild_m64_fast at insn_k (w8/w9/d8..d15 are already synced before this insn).
            sbfx(1, S4, S0, 0, 54);
            logic_reg(1, 2, 0, S4, S4, S0);
            deopt->sites[deopt->n] = tr_cc;
            deopt->ks[deopt->n] = insn_k;
            deopt->n++;
            cbz(1, 1, S4, 0);
        }
        scvtf_d_x(8 + xf->vreg_map[nt], S0);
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
            mrs_fpsr(S0);
            fcvt_s_d(V_S0, d0);
            emit_fpsr_restore_if_changed(S0, S1);
            x87_vldst(2, false, V_S0, a);
        } else {
            x87_vldst(3, false, d0, a);
        }
        if (xf_is_stk_addr(in)) {
            xf_inv_stk_range(xf, in->base, in->disp, is32 ? 4 : 8);
            xf_record_flt_stk(xf, in->base, in->disp, !is32, is32 ? V_S0 : d0);
        } else {
            xf_clear_stk(xf);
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
        int fhit = (km == 0 || km == 1) ? xf_find_flt_stk(xf, in, km == 0) : -1;
        int ihit = (km == 2) ? xf_find_int_stk(xf, in) : -1;
        if (fhit >= 0) {
            if (km == 1)
                fcvt_d_s(V_S1, fhit);
            else
                fmov_d(V_S1, fhit);
        } else if (ihit >= 0) {
            scvtf_d_w(V_S1, ihit);
        } else {
            Addr a = x87_fold_addr(in, acc, xf);
            if (km == 0) {
                x87_vldst(3, true, V_S1, a);
            } else if (km == 1) {
                x87_vldst(2, true, V_S1, a);
                fcvt_d_s(V_S1, V_S1);
            } else {
                ldst(1, acc, S0, a);
                if (km == 3)
                    sbfx(0, S0, S0, 0, 16);
                scvtf_d_w(V_S1, S0);
            }
        }
        int d0 = xf_d(xf, 0);
        if (reg == 2 || reg == 3) {
            xf->s2_valid = false;
            emit_fcom_body_regs(xf->cur_top, d0, V_S1, false, preserve_nzcv, true);
            xf->c1_dirty = false;
            if (reg == 3) {
                u8 p0 = xf->cur_top;
                xf->cur_tags &= (u8)~(1u << p0);
                xf->cur_tag_known |= (u8)(1u << p0);
                xf->cur_valid &= (u8)~(1u << p0);
                xf->cur_valid_known |= (u8)(1u << p0);
                xf->cur_top = (u8)((p0 + 1) & 7);
            }
        } else {
            mrs_fpsr(S0);
            switch (reg) {
                case 0: fadd_d(d0, d0, V_S1); break;
                case 1: fmul_d(d0, d0, V_S1); break;
                case 4: fsub_d(d0, d0, V_S1); break;
                case 5: fsub_d(d0, V_S1, d0); break;
                case 6: fdiv_d(d0, d0, V_S1); break;
                case 7: fdiv_d(d0, V_S1, d0); break;
            }
            emit_fpsr_restore_if_changed(S0, S1);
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
            if (xf_is_stk_addr(in))
                xf_inv_stk_range(xf, in->base, in->disp, 2);
            else
                xf_clear_stk(xf);
        } else {
            xf_clear_stk(xf);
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
            patch_b(done);
            tr_ad_page = ~0ULL;
        }
        return;
    }
    if (in->sub == 5 && reg == 7) { // FNSTSW m16
        if (xf->c1_dirty) {
            bfi(0, 8, XZR, 25, 1);
            xf->c1_dirty = false;
        }
        xf->ea_valid[1] = false;
        Addr a = addr_prepare(in, 2);
        lsr_imm(0, S0, 8, 16);
        if (xf->cur_top == 0) {
            bfi(0, S0, XZR, 11, 3);
        } else {
            movimm(S1, xf->cur_top);
            bfi(0, S0, S1, 11, 3);
        }
        ldst(0, 2, S0, a);
        if (xf_is_stk_addr(in))
            xf_inv_stk_range(xf, in->base, in->disp, 2);
        else
            xf_clear_stk(xf);
        return;
    }
    // FISTTP / FIST / FISTP m16, m32, m64 (including _ftol2_sse DF /7 & SSE3 DD /1!)
    xf_clear_stk(xf);
    xf->s3_pg_valid = false;
    xf->s2_valid = false;
    xf->ea_valid[0] = xf->ea_valid[1] = false;
    bool is64 = (in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1);
    bool is16 = (in->sub == 7 && reg >= 1 && reg <= 3);
    bool is_chop = (in->sub == 5 && reg == 1) || ((in->sub == 3 || in->sub == 7) && reg == 1);
    bool is_pop = is64 || reg != 2;
    int sz = is64 ? 8 : (is16 ? 2 : 4);
    int d0 = xf_d(xf, 0);
    SlowList sl = {.n = 0};
    if (tr_x87_mode < X87_MODE_FAST)
        add_tbz(&sl, 0, 9, 21); // unmasked #P -> monitor
    fmov_x_d(S4, d0);
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, is64 ? 1086 : (is16 ? 1037 : 1053));
    add_reg(0, 1, 0, S1, S1, S2, 0);
    add_tbz(&sl, 0, S1, 31);
    if (is_chop) {
        mrs_fpsr(S1);
        if (is64)
            fcvtzs_x_d(S4, d0);
        else
            fcvtzs_w_d(S4, d0);
        emit_fpsr_restore_if_changed(S1, S2);
    } else {
        emit_fcw_round_dispatch_reg(is64 ? 1 : 0, d0); // X_S4 / W_S4
    }
    mov_reg(1, S0, S4); // S0 is safe across addr_prepare/ldst
    Addr a = addr_prepare(in, sz);
    ldst(0, sz, S0, a);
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
    if (is_pop) {
        u8 pop_p0 = (u8)((xf->cur_top + 7) & 7);
        movimm(S1, 1u << pop_p0);
        logic_reg(0, 0, 1, 9, 9, S1);
    }
    patch_b(done);
    tr_ad_page = ~0ULL;
}

static void emit_x87_fold_guard(const X87FoldPlan *plan, SlowList *sl, bool preserve_wide) {
    // Check {FSW.ES==0, tags&mask==req_one, top==spec_top} in 1 cbz/cbnz (±1 MB range, 0 NZCV touch).
    u32 care_w8 = (1u << 23) | 7u | ((u32)(plan->req_one | plan->req_zero) << 8);
    u32 expect_w8 = (u32)plan->spec_top | ((u32)plan->req_one << 8);
    emit_logic_imm32(0, S0, 8, care_w8);
    if (expect_w8 != 0)
        emit_logic_imm32(2, S0, S0, expect_w8);
    add_cbz(sl, 1, 0, S0);

    // Check {CR0.(TS|EM)==0 (w9[8]==1), req_valid bits set} in 1 cbz/cbnz (±1 MB range, 0 NZCV touch).
    u32 need_w9 = (1u << 8) | (u32)plan->req_valid;
    if (tr_x87_mode < X87_MODE_FAST || preserve_wide)
        need_w9 |= (1u << 9); // require masked PC=53/RNE for balanced arithmetic
    movimm(S1, need_w9);
    logic_reg(0, 0, 1, S0, S1, 9);
    add_cbz(sl, 1, 0, S0);
}

typedef struct {
    u8 seg, base, index, scale, width;
    bool no_base, no_index, addr16, addr32, writable;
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
        if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) { // mem arith & cmp
            *out_write = false;
            *out_width = (in->sub == 4) ? 8 : (in->sub == 6 ? 2 : 4);
            return true;
        }
        return false;
    }
    if (in->op == OP_MOV && in->memop && !in->high_reg && !in->high_rm &&
        in->sz <= 8 && !in->riprel) {
        *out_write = !in->to_reg;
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
    if (tr_compat && !in->addr16 && !in->riprel && in->seg == 0 &&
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
        if (e->seg == in->seg && e->addr16 == in->addr16 && e->addr32 == in->addr32 &&
            e->no_base == in->no_base && e->no_index == in->no_index &&
            (in->no_base || e->base == in->base) &&
            (in->no_index || (e->index == in->index && e->scale == in->scale)) &&
            e->disp == in->disp && width <= e->width && (!is_write || e->writable)) {
            return true;
        }
    }
    return false;
}

static inline void x87_safe_mem_add(const Insn *in, bool is_write, u8 width,
                                    X87SafeMem *sm, int *sm_n, int *sm_next,
                                    u32 *pgs, int *pg_n, int *pg_next,
                                    u32 *pgs_rw, int *pg_rw_n, int *pg_rw_next) {
    if (tr_compat && !in->addr16 && !in->riprel && in->seg == 0 &&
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
            if (is_write) e->writable = true;
            if (width > e->width) e->width = width;
            return;
        }
    }
    int slot = *sm_n < 64 ? (*sm_n)++ : ((*sm_next)++ & 63);
    sm[slot] = (X87SafeMem){
        .seg = in->seg, .base = in->base, .index = in->index, .scale = in->scale, .width = width,
        .no_base = in->no_base, .no_index = in->no_index, .addr16 = in->addr16, .addr32 = in->addr32,
        .writable = is_write, .disp = in->disp,
    };
}

static u16 int_written_gpr_mask(const Insn *in) {
    switch (in->op) {
        case OP_NOP: case OP_CLC: case OP_STC: case OP_CMC: case OP_CLD: case OP_STD:
            return 0;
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
        case OP_MOVZX: case OP_MOVSX: case OP_LEA:
        case OP_CMOV: case OP_BSF: case OP_BSR:
            return (u16)(1u << (in->reg & 15));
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

static void emit_x87_fold_fast_span(const Insn *list, int idx, int end, const u8 *live_after,
                                    u16 *zext8, u16 *zext16, X87PcMapFn pcm_cb, void *pcm_ctx,
                                    X87CallFn call_cb, void *call_ctx,
                                    const X87FoldPlan *plan, X87MidDeopt *deopt) {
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
        bool skip_trap_sync = (tr_x87_mode >= X87_MODE_FAST) && has_cls && x87_safe_mem_hit(&list[k], cls_write, cls_width, sm, sm_n, pgs, pg_n, pgs_rw, pg_rw_n);

        // A range bailout on FIST* calls the monitor even for an already mapped
        // address. FNSTSW reads w8, so its pending TOP/FSW must be committed.
        if (has_cls && list[k].op == OP_X87) {
            int sub = list[k].sub, reg = (list[k].opc >> 3) & 7;
            if ((sub == 7 && reg == 5) ||
                ((sub == 3 || sub == 7) && reg >= 1 && reg <= 3) ||
                (sub == 5 && (reg == 1 || reg == 7)) || (sub == 7 && reg == 7))
                skip_trap_sync = false;
        }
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
            emit_x87_folded_insn(&list[k], &xf, !x87_fcom_nzcv_dead(list, k, end, live_after), deopt, k);
        } else if (list[k].op == OP_CALL && list[k].sub == CALL_SUB_FTOL2_SSE) {
            const Insn *in = &list[k];
            xf_sync_regs(&xf);
            xf_sync_w8_w9(&xf);
            pcm_cb(pcm_ctx, in->rip);
            u32 *cold_stack, *cold_flag;
            emit_x87_ftol2_body(in, (u32)in->imm, xf.cur_top, pcm_cb, pcm_ctx,
                                &cold_stack, &cold_flag);
            u32 *done = tr_cc;
            b_rel(0);
            *cold_stack |= ((u32)(tr_cc - cold_stack) & 0x3fffu) << 5;
            patch_b(cold_flag);
            pcm_cb(pcm_ctx, in->rip);
            call_cb(call_ctx, in, k);
            patch_b(done);
            if (zext8) *zext8 = 0;
            if (zext16) *zext16 = 0;
            tr_ad_cache_forget();
            return; // emit_x87_ftol2_body committed the pop before CVTTSD2SI.
        } else {
            const Insn *ii = &list[k];
            bool simple_mov = ii->op == OP_MOV && ii->sz == 4 && !ii->high_reg && !ii->high_rm &&
                              ii->seg == 0 && !ii->addr16 && !ii->riprel &&
                              (ii->rm_reg || (!ii->no_base && ii->no_index && x87_disp_fits_arm_imm(ii->disp, 4)));
            emit_int(ii, live_after[k]);
            if (zext8) *zext8 = 0;
            if (zext16) *zext16 = 0;
            u16 wmask = int_written_gpr_mask(ii);
            if (ii->op == OP_PUSH || ii->op == OP_POP || wmask == 0xFFFFu) {
                xf_clear_stk(&xf);
            } else {
                xf_inv_stk_gpr(&xf, wmask);
                if (int_insn_writes_mem(ii)) {
                    if (ii->op == OP_MOV && !ii->to_reg && ii->memop && ii->sz == 4 &&
                        !ii->has_imm && !ii->high_reg && !ii->high_rm && ii->reg < 8 && xf_is_stk_addr(ii)) {
                        xf_inv_stk_range(&xf, ii->base, ii->disp, 4);
                        xf_record_int_stk(&xf, ii->base, ii->disp, ii->reg);
                    } else if (xf_is_stk_addr(ii)) {
                        int w = ii->sz > 0 ? ii->sz : 8;
                        xf_inv_stk_range(&xf, ii->base, ii->disp, w);
                    } else {
                        xf_clear_stk(&xf);
                    }
                }
            }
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

int emit_x87_try_fold_res(const Insn *list, int idx, int count, const bool *is_target,
                      const u8 *live_after, u16 *zext8, u16 *zext16,
                      X87PcMapFn pcm_cb, void *pcm_ctx,
                      X87CallFn call_cb, void *call_ctx) {
    tr_ad_cache_forget();
    if (!tr_x87_resident || tr_single_step || tr_is_fp_trap() || idx >= count ||
        (list[idx].op != OP_X87 && !is_ftol2_fold_call(&list[idx], live_after, idx)))
        return 0;
    X87FoldPlan plan;
    if (!build_x87_fold_plan(list, idx, count, is_target, live_after, 384, &plan))
        return 0;

    if (list[plan.end - 1].op == OP_CALL && (!pcm_cb || !call_cb))
        return 0;
    sse_mmx_cache_reset();
    tr_const_gpr_mask = 0;
    tr_ad_page = ~0ULL;
    // 1. Entry guard (branches to cold fallback tail without touching ARM64 NZCV).
    SlowList to_cold = {.n = 0};
    // Native binary64 is safe for the complete FCW.PC=53 pipeline.
    // At PC=64 the dynamic integer path retains all 64 bits, including
    // the exact significand visible to MMX and the FXSAVE environment.
    bool preserve_wide = false;
    for (int k = idx; k < plan.end; ++k) {
        const Insn *in = &list[k];
        if (in->op == OP_X87 && !in->rm_reg) {
            int reg = (in->opc >> 3) & 7;
            if ((in->sub == 7 && (reg == 5 || reg == 7)) || (in->sub == 5 && reg == 1))
                preserve_wide = true;
        }
    }
    emit_x87_fold_guard(&plan, &to_cold, preserve_wide);

    // 2. Fast folded body [idx .. plan.end) with deferred FXCH & w8/w9 across non-trapping ops.
    X87MidDeopt mid_deopt = {.n = 0};
    emit_x87_fold_fast_span(list, idx, plan.end, live_after, zext8, zext16, pcm_cb, pcm_ctx, call_cb, call_ctx, &plan, &mid_deopt);

    u32 *merge_b = tr_cc;
    b_rel(0);

    // Optional TOP == 7 / TOP == 6 alternate fast entry for compact Tier-1 blocks returning/reading ST(0).
    u32 *merge_b2 = NULL;
    X87FoldPlan alt_plan;
    u8 alt_top = plan.spec_top == 0 ? 7 : 6;
    if ((plan.spec_top == 0 || plan.spec_top == 7) && plan.x87_count <= 20 &&
        build_x87_fold_plan_at_top(list, idx, plan.end, live_after, alt_top, plan.x87_count, &alt_plan)) {
        patch_slow(&to_cold);
        tr_ad_page = ~0ULL;
        if (pcm_cb)
            pcm_cb(pcm_ctx, list[idx].rip);
        to_cold.n = 0;
        emit_x87_fold_guard(&alt_plan, &to_cold, preserve_wide);
        emit_x87_fold_fast_span(list, idx, plan.end, live_after, zext8, zext16, pcm_cb, pcm_ctx, call_cb, call_ctx, &alt_plan, &mid_deopt);
        merge_b2 = tr_cc;
        b_rel(0);
    }

    // 3. EL0 fast dynamic-top fallback tail [idx .. plan.end) (0 SVC_X87 traps on arbitrary TOP).
    patch_slow(&to_cold);
    tr_ad_page = ~0ULL;
    if (zext8) *zext8 = 0;
    if (zext16) *zext16 = 0;
    for (int k = idx; k < plan.end; k++) {
        for (int j = 0; j < mid_deopt.n; j++) {
            if (mid_deopt.ks[j] == k)
                patch_cbz_here(mid_deopt.sites[j]);
        }
        if (pcm_cb)
            pcm_cb(pcm_ctx, list[k].rip);
        if (list[k].op == OP_X87) {
            emit_x87(&list[k]);
            tr_ad_page = ~0ULL;
        } else if (list[k].op == OP_CALL) {
            if (call_cb)
                call_cb(call_ctx, &list[k], k);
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
