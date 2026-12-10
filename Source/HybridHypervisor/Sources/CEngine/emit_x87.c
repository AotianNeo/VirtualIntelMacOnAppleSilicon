// x87 Complete Extreme Fast Mode + 32-bit Full 8-Slot Resident Pipeline & Static Top Folding:
// - 64-bit / non-resident (!tr_x87_resident): runs directly in EL0 on EngineCtx::fp_d[0..7]
//   tracked by ctx->fp_d_valid, lazily populating from (mm, fp_exp) and flushing back on traps.
// - 32-bit legacy32 compat (tr_x87_resident):
//   * d8..d15 permanently mirror fp_d[0..7] across blocks (0 ctx->fp_d memory loads/stores).
//   * w8 permanently mirrors *(u32*)&ctx->fp_top ({fsw, fp_tags, fp_top}).
//   * w9 permanently mirrors {fcw[31:16], flags[15:8] (bit 8 = !CR0.(TS|EM), bit 9 = FCW_RN_MASKED), fp_d_valid[7:0]}.
//   * Static Top Folding (emit_x87_try_fold) collapses multi-op x87+int spans into 1:1 native
//     d8..d15 ALU pipelines (with compile-time FXCH permutation folding and fault-precise w8/w9 commits).
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "tr_internal.h"

_Thread_local bool tr_x87_resident = false;
static u32 tr_x87_fold_mask = 7;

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

static inline void add_bcond(SlowList *sl, int cond) {
    sl->p[sl->n] = tr_cc;
    sl->is_tbz[sl->n] = 0;
    sl->is_bcond[sl->n] = 1;
    sl->n++;
    b_cond(cond, 0);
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
        add_imm(0, 0, 0, S2, S1, 2);
        add_tbz(sl, 1, S2, 11);

        add_imm(0, 0, 0, S1, S1, 1);
        ubfx(1, S4, S4, 11, 52);
        bfi(1, S4, S1, 52, 11);
        ubfx(1, S2, S5, 15, 1);
        bfi(1, S4, S2, 63, 1);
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
    add_imm(0, 0, 0, S2, S1, 2);
    add_tbz(sl, 1, S2, 11);

    add_imm(0, 0, 0, S1, S1, 1);
    ubfx(1, S4, S4, 11, 52);
    bfi(1, S4, S1, 52, 11);
    ubfx(1, S2, S5, 15, 1);
    bfi(1, S4, S2, 63, 1);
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
// mode: 0 -> W_S4 (int32), 1 -> X_S4 (int64), 2 -> frint* on dreg. Clobbers S1, S2, S4.
static void emit_fcw_round_dispatch_reg(int mode, int dreg) {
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
    add_imm(0, 0, 0, S2, S4, 2);
    add_tbz(&sl, 1, S2, 11);

    add_imm(0, 0, 0, S4, S4, 1);
    ubfx(1, S0, S0, 11, 52);
    bfi(1, S0, S4, 52, 11);
    ubfx(1, S2, S1, 15, 1);
    bfi(1, S0, S2, 63, 1);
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
    emit_x87_guard(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    fmov_x_d(S4, V_S0);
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

    patch_b(do_store);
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
        ldst(0, 8, S4, a);
        ldst(0, 2, S5, hi);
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
    ldst(0, 2, S1, hi);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    emit_slow_sync_sw();
    patch_b(done);
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

static inline void res_update_w9_fcw(int fcw_reg) {
    // w9[31:16] = fcw_reg[15:0]; w9[9] = ((fcw_reg & 0x0C3F) == 0x003F)
    bfi(0, 9, fcw_reg, 16, 16);
    movimm(S1, 0x0C3F);
    logic_reg(0, 0, 0, S1, fcw_reg, S1);
    movimm(S2, 0x003F);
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
            fcvt_s_d(V_S0, V_S0);
            x87_vldst(2, false, V_S0, fa);
        } else {
            x87_vldst(3, false, V_S0, fa);
        }
        if (pop)
            emit_pop_st0(S3);
    } else {
        if (is32) {
            fcvt_s_d(V_S0, V_S0);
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

// Update x87 FSW C3/C2/C0 from ARM64 FCMP d0, d1 without clobbering x86 NZCV.
static void emit_fcom_body_regs(int p0, int d0, int d1, bool pop) {
    int sr = sw_reg();
    mrs_nzcv(S4);
    fcmp_d(d0, d1);
    movimm(S2, 0);
    movimm(S1, 0x40000000u); // C3 (EQ)
    csel(0, S2, S1, S2, 0);
    movimm(S1, 0x01000000u); // C0 (LT: N==1)
    csel(0, S2, S1, S2, 4);
    movimm(S1, 0x45000000u); // C3|C2|C0 (VS: unordered)
    csel(0, S2, S1, S2, 6);
    msr_nzcv(S4);
    movimm(S1, 0x47000000u);
    logic_reg(0, 0, 1, sr, sr, S1);
    logic_reg(0, 1, 0, sr, sr, S2);
    if (pop)
        emit_pop_st0(p0);
    else
        emit_commit_sw();
}

static inline void emit_fcom_body(int p0, bool pop) {
    emit_fcom_body_regs(p0, V_S0, V_S1, pop);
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
        emit_fcom_body(S0, reg == 3);
    } else {
        switch (reg) {
            case 0: fadd_d(V_S0, V_S0, V_S1); break;
            case 1: fmul_d(V_S0, V_S0, V_S1); break;
            case 4: fsub_d(V_S0, V_S0, V_S1); break;
            case 5: fsub_d(V_S0, V_S1, V_S0); break;
            case 6: fdiv_d(V_S0, V_S0, V_S1); break;
            case 7: fdiv_d(V_S0, V_S1, V_S0); break;
        }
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

// Fast EL0 FIST/FISTP m16 (DF /2,/3) and m32 (DB /2,/3) honoring all 4 FCW.RC modes!
static void fist_int_fast(const Insn *in, Addr a, bool is16, bool pop) {
    SlowList sl = {.n = 0};
    emit_x87_guard(&sl);
    emit_st_phys_nonempty(S0, 0, &sl);
    emit_load_cached_d(S0, V_S0, &sl);
    fmov_x_d(S4, V_S0);
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, is16 ? 1037 : 1053); // |x| < 2^14 or 2^30
    add_reg(0, 1, 0, S1, S1, S2, 0);
    add_tbz(&sl, 0, S1, 31);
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

// Bit-exact EL0 FILD m64 (DF /5)
static void fild_m64_fast(const Insn *in) {
    SlowList sl = {.n = 0};
    int sr = sw_reg();
    emit_x87_guard(&sl);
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

    u32 *is_zero = tr_cc;
    cbz(0, 1, S0, 0);

    asr_imm(1, S4, S0, 63);
    logic_reg(1, 2, 0, S5, S0, S4);
    add_reg(1, 1, 0, S5, S5, S4, 0);
    clz(1, S4, S5);
    var_shift(1, 0, S5, S5, S4);
    movimm(S3, 16446); // avoid clobbering AD if not needed; Wait: use S3 safely here!
    add_reg(0, 1, 0, S4, S3, S4, 0);
    ubfx(1, S3, S0, 63, 1);
    bfi(0, S4, S3, 15, 1);
    u32 *do_store = tr_cc;
    b_rel(0);

    patch_cbz_here(is_zero);
    movimm(S5, 0);
    movimm(S4, 0);

    patch_b(do_store);
    add_reg(1, 0, 0, S3, CTX, S2, 3);
    ldst(0, 8, S5, (Addr){.base = S3, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S3, CTX, S2, 1);
    ldst(0, 2, S4, (Addr){.base = S3, .imm = offsetof(EngineCtx, fp_exp)});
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
    if (tr_x87_resident)
        tr_ad_page = ~0ULL;
}

// Dual-path EL0 FISTP m64 (DF /7): cached double (all 4 FCW.RC) + exact 64-bit integer memcpy.
static void fistp_m64_fast(const Insn *in, Addr a) {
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
    add_reg(0, 1, 0, S1, S1, S2, 0);
    add_tbz(&sl, 0, S1, 31);
    fmov_d_x(V_S0, S4);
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
        emit_x87_guard(&sl);
        emit_st_phys_nonempty(S0, 0, &sl);
        emit_st_phys_nonempty(S3, 1, &sl);
        emit_load_cached_d(S0, V_S0, &sl);
        emit_load_cached_d(S3, V_S1, &sl);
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
        if (m == 0xFA)
            fsqrt_d(V_S0, V_S0);
        else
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
        emit_x87_guard(&sl);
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

void emit_x87(const Insn *in) {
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
        if ((in->sub == 3 || in->sub == 7) && (reg == 2 || reg == 3)) {
            fist_int_fast(in, dummy_ad, in->sub == 7, reg == 3);
            return;
        }
        if (in->sub == 7 && reg == 5) {
            fild_m64_fast(in);
            return;
        }
        if (in->sub == 7 && reg == 7) {
            fistp_m64_fast(in, dummy_ad);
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
    if ((in->sub == 3 || in->sub == 7) && reg == 0) { // fild m32 / m16
        fild_int32_fast(in, in->sub == 7);
        return;
    }
    if ((in->sub == 3 || in->sub == 7) && (reg == 2 || reg == 3)) { // fist / fistp m32 / m16
        fist_int_fast(in, a, in->sub == 7, reg == 3);
        return;
    }
    if (in->sub == 7 && reg == 5) { // fild m64
        fild_m64_fast(in);
        return;
    }
    if (in->sub == 7 && reg == 7) { // fistp m64
        fistp_m64_fast(in, a);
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
            ldst(0, 8, S0, a);
            ldst(0, 2, S1, hi);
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
} X87FoldState;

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
    if ((in->sub == 3 || in->sub == 7) && (reg == 2 || reg == 3)) return true; // FIST/FISTP m32/m16
    if (in->sub == 7 && reg == 7) return true; // FISTP m64 (_ftol2_sse)
    if (in->sub == 1 && (reg == 5 || reg == 7)) return true; // FLDCW/FNSTCW
    if (in->sub == 5 && reg == 7) return true; // FNSTSW m16
    return false;
}

static void xf_sync_w8_w9(X87FoldState *xf) {
    if (xf->cur_top != xf->committed_top) {
        if (xf->cur_top == 0) {
            bfi(0, 8, XZR, 0, 3);
        } else {
            movimm(S1, xf->cur_top);
            bfi(0, 8, S1, 0, 3);
        }
        xf->committed_top = xf->cur_top;
    }
    u8 tset = (xf->cur_tags & xf->cur_tag_known) & (u8)~(xf->committed_tags & xf->committed_tag_known);
    u8 tclr = ((u8)~xf->cur_tags & xf->cur_tag_known) & (u8)~((u8)~xf->committed_tags & xf->committed_tag_known);
    if (tset) {
        movimm(S1, (u32)tset << 8);
        logic_reg(0, 1, 0, 8, 8, S1);
        xf->committed_tags |= tset;
        xf->committed_tag_known |= tset;
    }
    if (tclr) {
        movimm(S1, (u32)tclr << 8);
        logic_reg(0, 0, 1, 8, 8, S1);
        xf->committed_tags &= (u8)~tclr;
        xf->committed_tag_known |= tclr;
    }
    u8 vset = (xf->cur_valid & xf->cur_valid_known) & (u8)~(xf->committed_valid & xf->committed_valid_known);
    u8 vclr = ((u8)~xf->cur_valid & xf->cur_valid_known) & (u8)~((u8)~xf->committed_valid & xf->committed_valid_known);
    if (vset) {
        movimm(S1, vset);
        logic_reg(0, 1, 0, 9, 9, S1);
        xf->committed_valid |= vset;
        xf->committed_valid_known |= vset;
    }
    if (vclr) {
        movimm(S1, vclr);
        logic_reg(0, 0, 1, 9, 9, S1);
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
    if (((in->sub == 3 || in->sub == 7) && (reg == 2 || reg == 3)) || (in->sub == 7 && reg == 7)) { // FIST/FISTP
        if (sym[t] == SYM_FREE) return false;
        if (sym[t] == SYM_UNK) { sym[t] = SYM_OCC; entry_req[t] = 1; *entry_valid |= (u8)(1u << t); }
        if (reg == 3 || reg == 7) {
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

static bool build_x87_fold_plan(const Insn *list, int idx, int count, const bool *is_target, X87FoldPlan *plan) {
    int limit = count < idx + 28 ? count : idx + 28;
    int last_x87 = idx;
    int x87_cnt = 0;
    int rel_depth = 0;
    int max_needed = 0;

    for (int k = idx; k < limit; k++) {
        if (k > idx && is_target[k])
            break;
        if (list[k].op == OP_X87) {
            if (!x87_insn_foldable(&list[k]))
                break;
            x87_cnt++;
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
                    if (esc == 6 || esc == 7 || ((esc == 0 || esc == 5) && (reg & 1)))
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
                } else if (((in->sub == 3 || in->sub == 7) && (reg == 2 || reg == 3)) || (in->sub == 7 && reg == 7)) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg == 3 || reg == 7) rel_depth--;
                } else if (in->sub == 4 || in->sub == 0 || in->sub == 2 || in->sub == 6) {
                    int n = -rel_depth + 1;
                    if (n > max_needed) max_needed = n;
                    if (reg == 3) rel_depth--;
                }
            }
        } else if (!int_insn_fold_safe(&list[k])) {
            break;
        }
    }
    if (x87_cnt < 2 || max_needed > 8)
        return false;

    u8 spec_top = (u8)((8 - (max_needed & 7)) & 7);
    int top = spec_top;
    u8 sym[8] = {0}, entry_req[8] = {0}, entry_valid = 0;
    int valid_end = idx;
    int valid_x87 = 0;
    int cand_end = last_x87 + 1;
    for (int k = idx; k < cand_end; k++) {
        if (list[k].op == OP_X87) {
            if (!x87_dry_run_step(&list[k], &top, sym, entry_req, &entry_valid))
                break;
            valid_x87++;
            valid_end = k + 1;
        }
    }
    if (valid_x87 < 2)
        return false;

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

static inline int xf_d(const X87FoldState *xf, int i) {
    return 8 + ((xf->cur_top + i) & 7);
}

static void emit_x87_folded_insn(const Insn *in, X87FoldState *xf) {
    if (in->rm_reg) {
        int esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
        if (esc == 8 || (esc == 1 && m == 0xD0))
            return;
        if (esc == 7 && m == 0xE0) { // FNSTSW AX
            xf_sync_w8_w9(xf);
            lsr_imm(0, S0, 8, 16);
            ubfx(0, S1, 8, 0, 3);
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
            u8 nt = (u8)((xf->cur_top + 7) & 7);
            movimm(S0, kconsts[m - 0xE8]);
            fmov_d_x(8 + nt, S0);
            xf->cur_top = nt;
            xf->cur_tags |= (u8)(1u << nt);
            xf->cur_tag_known |= (u8)(1u << nt);
            xf->cur_valid |= (u8)(1u << nt);
            xf->cur_valid_known |= (u8)(1u << nt);
            xf_sync_w8_w9(xf);
            return;
        }
        if (esc == 1 && reg == 0) { // FLD ST(i)
            int dsrc = xf_d(xf, rm);
            u8 nt = (u8)((xf->cur_top + 7) & 7);
            fmov_d(8 + nt, dsrc);
            xf->cur_top = nt;
            xf->cur_tags |= (u8)(1u << nt);
            xf->cur_tag_known |= (u8)(1u << nt);
            xf->cur_valid |= (u8)(1u << nt);
            xf->cur_valid_known |= (u8)(1u << nt);
            xf_sync_w8_w9(xf);
            return;
        }
        if (esc == 1 && reg == 1) { // FXCH ST(i) -> immediate register swap (0-cycle rename on Apple Silicon)
            if (rm != 0) {
                int d0 = xf_d(xf, 0), di = xf_d(xf, rm);
                fmov_d(V_S0, d0);
                fmov_d(d0, di);
                fmov_d(di, V_S0);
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
            if (m == 0xFA)
                fsqrt_d(d0, d0);
            else
                emit_fcw_round_dispatch_reg(2, d0);
            return;
        }
        if (esc == 1 && (m == 0xF6 || m == 0xF7)) {
            xf->cur_top = (u8)((xf->cur_top + (m == 0xF7 ? 1 : 7)) & 7);
            xf_sync_w8_w9(xf);
            return;
        }
        if (esc == 5 && reg == 0) { // FFREE ST(i)
            u8 p = (u8)((xf->cur_top + rm) & 7);
            xf->cur_tags &= (u8)~(1u << p);
            xf->cur_tag_known |= (u8)(1u << p);
            xf->cur_valid &= (u8)~(1u << p);
            xf->cur_valid_known |= (u8)(1u << p);
            xf_sync_w8_w9(xf);
            return;
        }
        if (esc == 5 && (reg == 2 || reg == 3)) { // FST / FSTP ST(i)
            int d0 = xf_d(xf, 0);
            if (rm != 0) {
                u8 pi = (u8)((xf->cur_top + rm) & 7);
                fmov_d(8 + pi, d0);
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
            xf_sync_w8_w9(xf);
            return;
        }
        if (esc == 1 && m == 0xE4) { // FTST
            int d0 = xf_d(xf, 0);
            fmov_d_x(V_S1, XZR);
            emit_fcom_body_regs(xf->cur_top, d0, V_S1, false);
            return;
        }
        if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) { // FCOMPP / FUCOMPP
            int d0 = xf_d(xf, 0), d1 = xf_d(xf, 1);
            emit_fcom_body_regs(xf->cur_top, d0, d1, false);
            u8 p0 = xf->cur_top, p1 = (u8)((p0 + 1) & 7);
            xf->cur_tags &= (u8)~((1u << p0) | (1u << p1));
            xf->cur_tag_known |= (u8)((1u << p0) | (1u << p1));
            xf->cur_valid &= (u8)~((1u << p0) | (1u << p1));
            xf->cur_valid_known |= (u8)((1u << p0) | (1u << p1));
            xf->cur_top = (u8)((p0 + 2) & 7);
            xf_sync_w8_w9(xf);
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
                xf_sync_w8_w9(xf);
            }
            return;
        }
        if ((esc == 0 && (reg == 2 || reg == 3)) || (esc == 5 && (reg == 4 || reg == 5))) { // FCOM*
            int d0 = xf_d(xf, 0), di = xf_d(xf, rm);
            emit_fcom_body_regs(xf->cur_top, d0, di, false);
            if (reg & 1) {
                u8 p0 = xf->cur_top;
                xf->cur_tags &= (u8)~(1u << p0);
                xf->cur_tag_known |= (u8)(1u << p0);
                xf->cur_valid &= (u8)~(1u << p0);
                xf->cur_valid_known |= (u8)(1u << p0);
                xf->cur_top = (u8)((p0 + 1) & 7);
                xf_sync_w8_w9(xf);
            }
            return;
        }
        // D8 / DC / DE register-register binary arithmetic -> 1 native ARM64 FP instruction!
        int d0 = xf_d(xf, 0), di = xf_d(xf, rm), dd = (esc == 0) ? d0 : di;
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
        if (esc == 6) {
            u8 p0 = xf->cur_top;
            xf->cur_tags &= (u8)~(1u << p0);
            xf->cur_tag_known |= (u8)(1u << p0);
            xf->cur_valid &= (u8)~(1u << p0);
            xf->cur_valid_known |= (u8)(1u << p0);
            xf->cur_top = (u8)((p0 + 1) & 7);
            xf_sync_w8_w9(xf);
        }
        return;
    }

    int reg = (in->opc >> 3) & 7;

    if ((in->sub == 1 || in->sub == 5) && reg == 0) { // FLD m32 / m64
        bool is32 = in->sub == 1;
        Addr a = addr_prepare(in, is32 ? 4 : 8);
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        int dt = 8 + nt;
        if (is32) {
            x87_vldst(2, true, V_S0, a);
            fcvt_d_s(dt, V_S0);
        } else {
            x87_vldst(3, true, dt, a);
        }
        xf->cur_top = nt;
        xf->cur_tags |= (u8)(1u << nt);
        xf->cur_tag_known |= (u8)(1u << nt);
        xf->cur_valid |= (u8)(1u << nt);
        xf->cur_valid_known |= (u8)(1u << nt);
        xf_sync_w8_w9(xf);
        return;
    }
    if ((in->sub == 3 || in->sub == 7) && reg == 0) { // FILD m32 / m16
        bool is16 = in->sub == 7;
        Addr a = addr_prepare(in, is16 ? 2 : 4);
        ldst(1, is16 ? 2 : 4, S0, a);
        if (is16)
            sbfx(0, S0, S0, 0, 16);
        u8 nt = (u8)((xf->cur_top + 7) & 7);
        scvtf_d_w(8 + nt, S0);
        xf->cur_top = nt;
        xf->cur_tags |= (u8)(1u << nt);
        xf->cur_tag_known |= (u8)(1u << nt);
        xf->cur_valid |= (u8)(1u << nt);
        xf->cur_valid_known |= (u8)(1u << nt);
        xf_sync_w8_w9(xf);
        return;
    }
    if ((in->sub == 5 || in->sub == 1) && (reg == 2 || reg == 3)) { // FST / FSTP m64 / m32
        bool is32 = in->sub == 1;
        Addr a = addr_prepare(in, is32 ? 4 : 8);
        int d0 = 8 + xf->cur_top;
        if (is32) {
            fcvt_s_d(V_S0, d0);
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
            xf_sync_w8_w9(xf);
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
        } else {
            ldst(1, acc, S0, a);
            if (km == 3)
                sbfx(0, S0, S0, 0, 16);
            scvtf_d_w(V_S1, S0);
        }
        int d0 = 8 + xf->cur_top;
        if (reg == 2 || reg == 3) {
            emit_fcom_body_regs(xf->cur_top, d0, V_S1, false);
            if (reg == 3) {
                u8 p0 = xf->cur_top;
                xf->cur_tags &= (u8)~(1u << p0);
                xf->cur_tag_known |= (u8)(1u << p0);
                xf->cur_valid &= (u8)~(1u << p0);
                xf->cur_valid_known |= (u8)(1u << p0);
                xf->cur_top = (u8)((p0 + 1) & 7);
                xf_sync_w8_w9(xf);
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
        }
        return;
    }
    if (in->sub == 1 && (reg == 5 || reg == 7)) { // FLDCW / FNSTCW
        bool is_store = reg == 7;
        Addr a = addr_prepare(in, 2);
        if (is_store) {
            lsr_imm(0, S0, 9, 16);
            ldst(0, 2, S0, a);
        } else {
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
        Addr a = addr_prepare(in, 2);
        lsr_imm(0, S0, 8, 16);
        ubfx(0, S1, 8, 0, 3);
        bfi(0, S0, S1, 11, 3);
        ldst(0, 2, S0, a);
        return;
    }
    // FIST / FISTP m16, m32, m64 (including _ftol2_sse DF /7!)
    bool is64 = in->sub == 7 && reg == 7;
    bool is16 = in->sub == 7 && (reg == 2 || reg == 3);
    bool is_pop = is64 || reg == 3;
    int sz = is64 ? 8 : (is16 ? 2 : 4);
    int d0 = 8 + xf->cur_top;
    SlowList sl = {.n = 0};
    fmov_x_d(S4, d0);
    ubfx(1, S1, S4, 52, 11);
    movimm(S2, is64 ? 1085 : (is16 ? 1037 : 1053));
    add_reg(0, 1, 0, S1, S1, S2, 0);
    add_tbz(&sl, 0, S1, 31);
    emit_fcw_round_dispatch_reg(is64 ? 1 : 0, d0); // X_S4 / W_S4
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

int emit_x87_try_fold(const Insn *list, int idx, int count, const bool *is_target,
                      const u8 *live_after, u16 *zext8, u16 *zext16,
                      X87PcMapFn pcm_cb, void *pcm_ctx) {
    if (!tr_x87_resident || tr_single_step || idx >= count || list[idx].op != OP_X87)
        return 0;
    {
        static int inited = 0;
        if (!inited) {
            const char *m = getenv("LC_HVDBT_X87_FOLD_MASK");
            if (m && *m) {
                u32 v = 0;
                for (const char *p = m; *p >= '0' && *p <= '9'; p++) v = v * 10 + (u32)(*p - '0');
                tr_x87_fold_mask = v;
            }
            inited = 1;
        }
    }
    X87FoldPlan plan;
    if (!build_x87_fold_plan(list, idx, count, is_target, &plan))
        return 0;

    // 1. Entry guard (branches to cold fallback tail without touching ARM64 NZCV).
    // Note: translate.c already recorded PcMap for list[idx] right before calling emit_x87_try_fold.
    SlowList to_cold = {.n = 0};
    ubfx(0, S0, 8, 0, 3);
    if (plan.spec_top == 0) {
        add_cbz(&to_cold, 1, 0, S0); // cbnz wS0, cold
    } else {
        movimm(S1, plan.spec_top);
        logic_reg(0, 2, 0, S0, S0, S1);
        add_cbz(&to_cold, 1, 0, S0);
    }
    u32 care_w8 = (1u << 23) | ((u32)(plan.req_one | plan.req_zero) << 8);
    u32 expect_w8 = (u32)plan.req_one << 8;
    movimm(S0, care_w8);
    logic_reg(0, 0, 0, S0, 8, S0);
    if (expect_w8 == 0) {
        add_cbz(&to_cold, 1, 0, S0);
    } else {
        movimm(S1, expect_w8);
        logic_reg(0, 2, 0, S0, S0, S1);
        add_cbz(&to_cold, 1, 0, S0);
    }
    if (plan.req_valid == 0) {
        add_tbz(&to_cold, 0, 9, 8);
    } else {
        u32 need_w9 = (1u << 8) | (u32)plan.req_valid;
        movimm(S0, need_w9);
        logic_reg(0, 0, 0, S0, 9, S0);
        movimm(S1, need_w9);
        logic_reg(0, 2, 0, S0, S0, S1);
        add_cbz(&to_cold, 1, 0, S0);
    }

    // 2. Fast folded body [idx .. plan.end) — w8/w9/d8..d15 remain IRQ-exact at every PcMap boundary.
    X87FoldState xf = {
        .cur_top = plan.spec_top,
        .committed_top = plan.spec_top,
        .cur_tags = plan.req_one,
        .cur_tag_known = (u8)(plan.req_one | plan.req_zero),
        .committed_tags = plan.req_one,
        .committed_tag_known = (u8)(plan.req_one | plan.req_zero),
        .cur_valid = plan.req_valid,
        .cur_valid_known = plan.req_valid,
        .committed_valid = plan.req_valid,
        .committed_valid_known = plan.req_valid,
    };

    for (int k = idx; k < plan.end; k++) {
        if (k > idx && pcm_cb)
            pcm_cb(pcm_ctx, list[k].rip);
        if (list[k].op == OP_X87) {
            emit_x87_folded_insn(&list[k], &xf);
        } else {
            emit_int(&list[k], live_after[k]);
            if (zext8) *zext8 = 0;
            if (zext16) *zext16 = 0;
        }
    }
    xf_sync_w8_w9(&xf);
    u32 *merge_b = tr_cc;
    b_rel(0);

    // 3. Cold dynamic resident tail [idx .. plan.end).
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
    for (u32 i = 0; i < 16; i++)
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
