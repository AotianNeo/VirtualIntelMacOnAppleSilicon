// x87: memory operands move at EL0, so faults take the ordinary shadow/device
// path. Normal exact loads can widen inline; other operations use the monitor.
// Nothing commits before the last access that can fault. A store gets its value
// and new state word from the monitor, writes memory, then writes the word.
#include <stddef.h>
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

static void call_monitor(const Insn *in) {
    svc(SVC_X87);
    E((u32)(in->sub == 8 ? 0xFFFF : in->sub << 8 | in->opc) | (u32)in->seg << 16 | (in->pfx == 0x66 ? 1u << 18 : 0));
    E((u32)in->rip);
    E((u32)(in->rip >> 32));
}

static void emit_x87_stub_call(const Insn *in, u64 stub_off, bool has_arg, u32 arg) {
    if (has_arg)
        movimm(S1, arg);
    bl_abs(STUB(PRIV_VA + OFF_STUBS + stub_off));
    u32 *ok = tr_cc;
    cbz(0, 0, S4, 0);
    call_monitor(in);
    *ok |= (u32)(tr_cc - ok) << 5;
}

// A normal binary32/64 load widens EXACTLY to x87's existing 80-bit format.
// Avoid an EL0 -> EL1 service for this common case, not x87 precision or
// exception checks. All operand accesses precede these stores. Special values,
// full stacks, pending/unmasked exceptions and CR0.EM/TS retain x87_op.
static void load_normal(const Insn *in) {
    if (tr_x87_stubs_mask & (in->sub == 1 ? 0x001u : 0x002u)) {
        emit_x87_stub_call(in, in->sub == 1 ? STUB_OFF_X87_LOAD_M32 : STUB_OFF_X87_LOAD_M64, false, 0);
        return;
    }
    int fraction = in->sub == 1 ? 23 : 52, exponent = in->sub == 1 ? 8 : 11;
    u32 *slow[6];
    ldst(1, 8, S1, (Addr){.base=CTX,.imm=offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    slow[0]=tr_cc; cbz(1, 1, S1, 0);
    ldst(1, 2, S1, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fcw)});
    movimm(S5, 0x3F);
    logic_reg(0, 0, 0, S1, S1, S5);
    logic_reg(0, 2, 0, S1, S1, S5);
    slow[1]=tr_cc; cbz(1, 0, S1, 0);
    ldst(1, 4, S3, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fp_top)});
    slow[2]=tr_cc; tbz(1, S3, 23, 0); // FSW.ES, not a condition-code flag
    add_imm(0, 1, 0, S2, S3, 1);
    ubfx(0, S2, S2, 0, 3);
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, S2);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 0, S5, S3, S1);
    slow[3]=tr_cc; cbz(1, 0, S5, 0);
    ubfx(1, S4, S0, fraction, exponent);
    u32 *nz = tr_cc; cbz(1, 0, S4, 0);
    // exp == 0: signed zero iff fraction bits are all 0; denormal -> slow
    if (in->sub == 1) {
        lsl_imm(0, S5, S0, 1);
        slow[4] = tr_cc; cbz(1, 0, S5, 0);
    } else {
        lsl_imm(1, S5, S0, 1);
        slow[4] = tr_cc; cbz(1, 1, S5, 0);
    }
    ubfx(1, S5, S0, fraction + exponent, 1);
    lsl_imm(0, S4, S5, 15);
    movimm(S0, 0);
    u32 *widened = tr_cc; b_rel(0);

    *nz |= (u32)(tr_cc - nz) << 5;
    movimm(S5, (1u<<exponent)-1);
    logic_reg(0, 2, 0, S5, S5, S4);
    slow[5]=tr_cc; cbz(0, 0, S5, 0);

    // Sign/exponent and significand use only integer operations: host FPCR,
    // MXCSR and x87 rounding/precision modes cannot affect widening.
    movimm(S5, 16383-((1<<(exponent-1))-1));
    add_reg(0, 0, 0, S4, S4, S5, 0);
    ubfx(1, S5, S0, fraction+exponent, 1);
    bfi(0, S4, S5, 15, 1);
    lsl_imm(1, S0, S0, 63-fraction);
    movimm(S5, 1ULL<<63);
    logic_reg(1, 1, 0, S0, S0, S5);

    *widened |= (u32)(tr_cc - widened);
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(0, 8, S0, (Addr){.base=S5,.imm=offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(0, 2, S4, (Addr){.base=S5,.imm=offsetof(EngineCtx, fp_exp)});
    movimm(S0, in->sub<<8 | in->opc);
    ldst(0, 2, S0, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fop)});
    movimm(S0, in->rip);
    ldst(0, 8, S0, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fip)});
    ldst(1, 2, S0, (Addr){.base=CTX,.imm=offsetof(EngineCtx, seg_sel)+2});
    ldst(0, 2, S0, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fcs)});
    ldst(0, 8, AD, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fdp)});
    int segment=in->seg==1 ? 4 : in->seg==2 ? 5 : 3;
    ldst(1, 2, S0, (Addr){.base=CTX,.imm=offsetof(EngineCtx, seg_sel)+segment*2});
    ldst(0, 2, S0, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fds)});
    movimm(S0, (1u<<25)|7); // clear C1 and replace TOP; preserve every other flag
    logic_reg(0, 0, 1, S3, S3, S0);
    logic_reg(0, 1, 0, S3, S3, S2);
    logic_reg(0, 1, 0, S3, S3, S1);
    ldst(0, 4, S3, (Addr){.base=CTX,.imm=offsetof(EngineCtx, fp_top)});
    u32 *done=tr_cc; b_rel(0);
    for(unsigned i=0;i<6;i++)*slow[i]|=(u32)(tr_cc-slow[i])<<5;
    call_monitor(in);
    *done|=(u32)(tr_cc-done);
}

static void emit_x87_meta(const Insn *in, bool has_mem) {
    movimm(S0, in->sub << 8 | in->opc);
    ldst(0, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fop)});
    movimm(S0, in->rip);
    ldst(0, 8, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fip)});
    ldst(1, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, seg_sel) + 2});
    ldst(0, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcs)});
    if (has_mem) {
        ldst(0, 8, AD, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fdp)});
        int segment = in->seg == 1 ? 4 : in->seg == 2 ? 5 : 3;
        ldst(1, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, seg_sel) + segment * 2});
        ldst(0, 2, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fds)});
    }
}

// Guard common to all EL0 x87 fast paths: CR0.EM/TS == 0, FSW.ES == 0,
// and either FCW == exact_fcw (when exact_fcw != 0) or all 6 exceptions masked.
// Leaves fp_top (packed top/tags/fsw) in S3. Never modifies NZCV.
static void emit_x87_guard(u32 **slow, int *nslow, u32 exact_fcw, bool check_fpcr) {
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    slow[(*nslow)++] = tr_cc; cbz(1, 1, S1, 0);
    ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    if (exact_fcw) {
        movimm(S5, exact_fcw);
        logic_reg(0, 2, 0, S1, S1, S5); // eor
        slow[(*nslow)++] = tr_cc; cbz(1, 0, S1, 0);
    } else {
        movimm(S5, 0x3F);
        logic_reg(0, 0, 0, S1, S1, S5);
        logic_reg(0, 2, 0, S1, S1, S5);
        slow[(*nslow)++] = tr_cc; cbz(1, 0, S1, 0);
    }
    if (check_fpcr) {
        E(0xD53B4400u | S1); // mrs x1, fpcr
        movimm(S5, 3ULL << 22); // RMode == RN (normal-only path rejects subnormals & UFC, so FZ/FIZ don't affect result)
        logic_reg(1, 0, 0, S1, S1, S5);
        slow[(*nslow)++] = tr_cc; cbz(1, 1, S1, 0);
    }
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    slow[(*nslow)++] = tr_cc; tbz(1, S3, 23, 0); // FSW.ES
}

// Check tag bit for physical slot in slot_reg (0..7), branch to slow if empty (want_empty=false) or full (want_empty=true).
// Clobbers S1, S5.
static void emit_x87_check_tag(int slot_reg, bool want_empty, u32 **slow, int *nslow) {
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, slot_reg);
    lsl_imm(0, S1, S1, 8);
    logic_reg(0, 0, 0, S5, S3, S1);
    slow[(*nslow)++] = tr_cc; cbz(want_empty ? 1 : 0, 0, S5, 0);
}

// Convert 80-bit (mm in mm_reg, fp_exp in exp_reg) to IEEE double in d-reg `vd`.
// Branches to slow on NaN, Inf, denormal, exponent out of double normal range, or non-zero low 11 bits of mm.
// Clobbers mm_reg, S4, S5. Never modifies NZCV.
static void emit_f80_to_d(int vd, int mm_reg, int exp_reg, u32 **slow, int *nslow) {
    movimm(S5, 0x7FFF);
    logic_reg(0, 0, 0, S4, exp_reg, S5); // S4 = biased 80-bit exp (0..32767)
    u32 *not_zero = tr_cc; cbz(1, 0, S4, 0);
    // exp == 0: zero iff mm == 0; otherwise denormal -> slow
    slow[(*nslow)++] = tr_cc; cbz(1, 1, mm_reg, 0);
    // signed zero: bit 15 of exp_reg -> bit 63 of mm_reg
    lsr_imm(1, S5, exp_reg, 15);
    lsl_imm(1, mm_reg, S5, 63);
    u32 *done_zero = tr_cc; b_rel(0);

    *not_zero |= (u32)(tr_cc - not_zero) << 5;
    // non-zero: require integer bit 63 set and low 11 bits zero
    slow[(*nslow)++] = tr_cc; tbz(0, mm_reg, 63, 0);
    movimm(S5, 0x7FF);
    logic_reg(1, 0, 0, S5, mm_reg, S5);
    slow[(*nslow)++] = tr_cc; cbz(1, 1, S5, 0);
    // double biased exp = S4 - 15360, must be in [1..2046]
    movimm(S5, 15360);
    add_reg(0, 1, 0, S4, S4, S5, 0); // S4 = e_dbl
    slow[(*nslow)++] = tr_cc; cbz(0, 0, S4, 0); // e_dbl == 0
    lsr_imm(0, S5, S4, 11);
    slow[(*nslow)++] = tr_cc; cbz(1, 0, S5, 0); // e_dbl >= 2048 or negative
    movimm(S5, 2047);
    logic_reg(0, 2, 0, S5, S5, S4);
    slow[(*nslow)++] = tr_cc; cbz(0, 0, S5, 0); // e_dbl == 2047
    // Assemble IEEE double in mm_reg
    lsr_imm(1, mm_reg, mm_reg, 11);
    bfi(1, mm_reg, S4, 52, 11);
    lsr_imm(1, S5, exp_reg, 15);
    bfi(1, mm_reg, S5, 63, 1);

    *done_zero |= (u32)(tr_cc - done_zero);
    E(0x9E670000u | (u32)mm_reg << 5 | (u32)vd); // fmov d_vd, x_mm
}

// Convert IEEE double in d-reg `vd` to 80-bit (mm in S0, fp_exp in S1).
// Branches to slow on subnormal, Inf, or NaN. Clobbers S0, S1, S4, S5. Never modifies NZCV.
static void emit_d_to_f80(int vd, u32 **slow, int *nslow) {
    E(0x9E660000u | (u32)vd << 5 | (u32)S0); // fmov x_S0, d_vd
    ubfx(1, S4, S0, 52, 11); // S4 = double exp (0..2047)
    u32 *not_zero = tr_cc; cbz(1, 0, S4, 0);
    // exp == 0: zero iff (S0 << 1) == 0
    lsl_imm(1, S5, S0, 1);
    slow[(*nslow)++] = tr_cc; cbz(1, 1, S5, 0);
    lsr_imm(1, S1, S0, 48);
    movimm(S5, 0x8000);
    logic_reg(0, 0, 0, S1, S1, S5);
    movimm(S0, 0);
    u32 *done_zero = tr_cc; b_rel(0);

    *not_zero |= (u32)(tr_cc - not_zero) << 5;
    movimm(S5, 2047);
    logic_reg(0, 2, 0, S5, S5, S4);
    slow[(*nslow)++] = tr_cc; cbz(0, 0, S5, 0); // Inf/NaN
    movimm(S5, 15360);
    add_reg(0, 0, 0, S1, S4, S5, 0);
    ubfx(1, S5, S0, 63, 1);
    bfi(0, S1, S5, 15, 1);
    lsl_imm(1, S0, S0, 11);
    movimm(S5, 1ULL << 63);
    logic_reg(1, 1, 0, S0, S0, S5);

    *done_zero |= (u32)(tr_cc - done_zero);
}

// Fast EL0 path for register-only x87 ops that don't do FP math:
// FLD ST(i), FXCH ST(i), FST/FSTP ST(i), FCHS, FABS, FLDZ, FLD1.
static bool emit_x87_reg_simple(const Insn *in) {
    u32 esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
    bool is_fld_st = (esc == 1 && reg == 0);
    bool is_fxch = (esc == 1 && reg == 1);
    bool is_fchs = (esc == 1 && m == 0xE0);
    bool is_fabs = (esc == 1 && m == 0xE1);
    bool is_fld1 = (esc == 1 && m == 0xE8);
    bool is_fldz = (esc == 1 && m == 0xEE);
    bool is_fst_st = (esc == 5 && (reg == 2 || reg == 3));
    if (!is_fld_st && !is_fxch && !is_fchs && !is_fabs && !is_fld1 && !is_fldz && !is_fst_st)
        return false;
    if (tr_x87_stubs_mask & 0x080u) {
        u32 kind = is_fldz ? 0 : is_fld1 ? 1 : is_fld_st ? 2 : is_fxch ? 3 : is_fchs ? 4 : is_fabs ? 5 : (reg == 3 ? 7u : 6u);
        emit_x87_stub_call(in, STUB_OFF_X87_REG_SIMPLE, true, kind | (rm << 3));
        return true;
    }

    u32 *slow[8];
    int nslow = 0;
    emit_x87_guard(slow, &nslow, 0, false);

    if (is_fld1 || is_fldz) {
        // new_top = (top - 1) & 7, must be empty
        add_imm(0, 1, 0, S2, S3, 1);
        ubfx(0, S2, S2, 0, 3);
        emit_x87_check_tag(S2, true, slow, &nslow); // S1 = tag bit << 8
        movimm(S0, is_fld1 ? (1ULL << 63) : 0ULL);
        movimm(S4, is_fld1 ? 16383u : 0u);
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(0, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(0, 2, S4, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_x87_meta(in, false);
        movimm(S0, (1u << 25) | 7);
        logic_reg(0, 0, 1, S3, S3, S0);
        logic_reg(0, 1, 0, S3, S3, S2);
        logic_reg(0, 1, 0, S3, S3, S1);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    } else if (is_fld_st) {
        // src = (top + rm) & 7 must be non-empty; dst = (top - 1) & 7 must be empty
        add_imm(0, 0, 0, S4, S3, rm);
        ubfx(0, S4, S4, 0, 3);
        emit_x87_check_tag(S4, false, slow, &nslow);
        add_imm(0, 1, 0, S2, S3, 1);
        ubfx(0, S2, S2, 0, 3);
        emit_x87_check_tag(S2, true, slow, &nslow); // S1 = dst tag bit << 8
        add_reg(1, 0, 0, S5, CTX, S4, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(0, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S4, 1);
        ldst(1, 2, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(0, 2, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_x87_meta(in, false);
        movimm(S0, (1u << 25) | 7);
        logic_reg(0, 0, 1, S3, S3, S0);
        logic_reg(0, 1, 0, S3, S3, S2);
        logic_reg(0, 1, 0, S3, S3, S1);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    } else if (is_fxch) {
        ubfx(0, S2, S3, 0, 3); // top
        emit_x87_check_tag(S2, false, slow, &nslow);
        add_imm(0, 0, 0, S4, S3, rm);
        ubfx(0, S4, S4, 0, 3); // slot i
        emit_x87_check_tag(S4, false, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, AD, CTX, S4, 3);
        ldst(1, 8, S1, (Addr){.base = AD, .imm = offsetof(EngineCtx, mm)});
        ldst(0, 8, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        ldst(0, 8, S0, (Addr){.base = AD, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(1, 2, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        add_reg(1, 0, 0, AD, CTX, S4, 1);
        ldst(1, 2, S1, (Addr){.base = AD, .imm = offsetof(EngineCtx, fp_exp)});
        ldst(0, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        ldst(0, 2, S0, (Addr){.base = AD, .imm = offsetof(EngineCtx, fp_exp)});
        emit_x87_meta(in, false);
        movimm(S0, 1u << 25);
        logic_reg(0, 0, 1, S3, S3, S0); // clear C1
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    } else if (is_fchs || is_fabs) {
        ubfx(0, S2, S3, 0, 3);
        emit_x87_check_tag(S2, false, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(1, 2, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        if (is_fchs) {
            movimm(S1, 0x8000);
            logic_reg(0, 2, 0, S0, S0, S1);
        } else {
            movimm(S1, 0x7FFF);
            logic_reg(0, 0, 0, S0, S0, S1);
        }
        ldst(0, 2, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_x87_meta(in, false);
        movimm(S0, 1u << 25);
        logic_reg(0, 0, 1, S3, S3, S0);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    } else if (is_fst_st) {
        bool pop = (reg == 3);
        ubfx(0, S2, S3, 0, 3); // top
        emit_x87_check_tag(S2, false, slow, &nslow); // S1 = top tag bit << 8
        add_imm(0, 0, 0, S4, S3, rm);
        ubfx(0, S4, S4, 0, 3); // dst
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, AD, CTX, S4, 3);
        ldst(0, 8, S0, (Addr){.base = AD, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(1, 2, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        add_reg(1, 0, 0, AD, CTX, S4, 1);
        ldst(0, 2, S0, (Addr){.base = AD, .imm = offsetof(EngineCtx, fp_exp)});
        // mark dst non-empty; then if pop, mark old top empty and increment top
        movimm(S0, 1);
        var_shift(0, 0, S0, S0, S4);
        lsl_imm(0, S0, S0, 8);
        logic_reg(0, 1, 0, S3, S3, S0);
        if (pop) {
            logic_reg(0, 0, 1, S3, S3, S1); // clear old top tag
            add_imm(0, 0, 0, S2, S2, 1);
            ubfx(0, S2, S2, 0, 3);
            movimm(S0, (1u << 25) | 7);
            logic_reg(0, 0, 1, S3, S3, S0);
            logic_reg(0, 1, 0, S3, S3, S2);
        } else {
            movimm(S0, 1u << 25);
            logic_reg(0, 0, 1, S3, S3, S0);
        }
        emit_x87_meta(in, false);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    }

    u32 *done = tr_cc; b_rel(0);
    for (int i = 0; i < nslow; i++) *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    call_monitor(in);
    *done |= (u32)(tr_cc - done);
    return true;
}

// Fast EL0 path for FST/FSTP m32/m64 (D9 /2,/3 and DD /2,/3).
// AD holds guest address. Never modifies NZCV.
static void emit_x87_store_normal(const Insn *in, bool is64, bool pop) {
    if (tr_x87_stubs_mask & 0x004u) {
        emit_x87_stub_call(in, STUB_OFF_X87_STORE, true, (is64 ? 1u : 0u) | (pop ? 2u : 0u));
        ldst(0, is64 ? 8 : 4, S0, (Addr){.base = AD});
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        return;
    }
    u32 *slow[16];
    int nslow = 0;
    // Guard: CR0.EM/TS == 0, all exceptions masked, RC == 0 (RN), FPCR == 0, FSW.ES == 0
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    slow[nslow++] = tr_cc; cbz(1, 1, S1, 0);
    ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    movimm(S5, 0xC3F);
    logic_reg(0, 0, 0, S1, S1, S5);
    movimm(S5, 0x003F); // RC==0 and all 6 exceptions masked
    logic_reg(0, 2, 0, S1, S1, S5);
    slow[nslow++] = tr_cc; cbz(1, 0, S1, 0);
    E(0xD53B4400u | S1); // mrs x1, fpcr
    movimm(S5, 3ULL << 22); // RMode == RN
    logic_reg(1, 0, 0, S1, S1, S5);
    slow[nslow++] = tr_cc; cbz(1, 1, S1, 0);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    slow[nslow++] = tr_cc; tbz(1, S3, 23, 0);

    ubfx(0, S2, S3, 0, 3); // top
    emit_x87_check_tag(S2, false, slow, &nslow); // S1 = top tag bit << 8 (save in S2? recompute later)
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
    emit_f80_to_d(V_S0, S0, S1, slow, &nslow);

    if (is64) {
        // S0 already holds exact IEEE double
        ldst(0, 8, S0, (Addr){.base = AD});
    } else if (tr_hybrid) {
        E(0x1E624000u | (u32)V_S0 << 5 | (u32)V_S0); // fcvt s24, d24
        E(0x1E260000u | (u32)V_S0 << 5 | (u32)S0); // fmov w0, s24
        ubfx(0, S4, S0, 23, 8);
        u32 *f_nz = tr_cc; cbz(1, 0, S4, 0);
        lsl_imm(0, S5, S0, 1);
        slow[nslow++] = tr_cc; cbz(1, 0, S5, 0); // subnormal m32 -> slow
        u32 *f_ok = tr_cc; b_rel(0);
        *f_nz |= (u32)(tr_cc - f_nz) << 5;
        movimm(S5, 255);
        logic_reg(0, 2, 0, S5, S5, S4);
        slow[nslow++] = tr_cc; cbz(0, 0, S5, 0); // Inf/NaN m32 -> slow
        *f_ok |= (u32)(tr_cc - f_ok);
        ldst(0, 4, S0, (Addr){.base = AD});
    } else {
        E(0xD51B443Fu); // msr fpsr, xzr
        E(0x1E624000u | (u32)V_S0 << 5 | (u32)V_S0); // fcvt s24, d24
        E(0xD53B4420u | S5); // mrs x5, fpsr
        movimm(S4, 0x0F); // IOC | DZC | OFC | UFC
        logic_reg(0, 0, 0, S4, S5, S4);
        slow[nslow++] = tr_cc; cbz(1, 0, S4, 0);
        // Check IXC (bit 4) -> set FE_PE (bit 21) in S3
        u32 *no_pe = tr_cc; tbz(0, S5, 4, 0);
        movimm(S4, 1u << 21);
        logic_reg(0, 1, 0, S3, S3, S4);
        *no_pe |= (u32)(tr_cc - no_pe) << 5;
        E(0x1E260000u | (u32)V_S0 << 5 | (u32)S0); // fmov w0, s24
        ldst(0, 4, S0, (Addr){.base = AD});
    }

    // Store succeeded (no page fault): commit metadata and fp_top
    if (pop) {
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, S2);
        lsl_imm(0, S1, S1, 8);
        logic_reg(0, 0, 1, S3, S3, S1);
        add_imm(0, 0, 0, S2, S2, 1);
        ubfx(0, S2, S2, 0, 3);
        movimm(S0, (1u << 25) | 7);
        logic_reg(0, 0, 1, S3, S3, S0);
        logic_reg(0, 1, 0, S3, S3, S2);
    } else {
        movimm(S0, 1u << 25);
        logic_reg(0, 0, 1, S3, S3, S0);
    }
    emit_x87_meta(in, true);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    u32 *done = tr_cc; b_rel(0);
    for (int i = 0; i < nslow; i++) *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    call_monitor(in);
    ldst(0, is64 ? 8 : 4, S0, (Addr){.base = AD});
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    *done |= (u32)(tr_cc - done);
}

// Fast EL0 path for 53-bit double precision (FCW & 0x0F3F == 0x023F, matching Windows 0x023F / 0x027F)
// FADD/FMUL/FSUB/FSUBR/FDIV/FDIVR. Handles both memory (D8/DC) and register (D8/DC/DE) forms. Never modifies NZCV.
static bool emit_x87_arith_f64(const Insn *in, bool is_mem, bool mem64) {
    u32 esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
    if (reg == 2 || reg == 3)
        return false; // fcom/fcomp
    if (is_mem && esc != 0 && esc != 4)
        return false;
    if (!is_mem && esc != 0 && esc != 4 && esc != 6)
        return false;
    if (!is_mem && esc == 6 && m == 0xD9)
        return false; // fcompp

    bool dst_is_rm = (!is_mem && (esc == 4 || esc == 6));
    bool pop = (!is_mem && esc == 6);
    u32 op = dst_is_rm ? (reg >= 4 ? (reg ^ 1) : reg) : reg;
    if (tr_x87_stubs_mask & (is_mem ? 0x008u : 0x010u)) {
        static const u64 m32_stubs[8] = {
            STUB_OFF_X87_FADD_M32, STUB_OFF_X87_FMUL_M32, 0, 0,
            STUB_OFF_X87_FSUB_M32, STUB_OFF_X87_FSUBR_M32, STUB_OFF_X87_FDIV_M32, STUB_OFF_X87_FDIVR_M32,
        };
        static const u64 m64_stubs[8] = {
            STUB_OFF_X87_FADD_M64, STUB_OFF_X87_FMUL_M64, 0, 0,
            STUB_OFF_X87_FSUB_M64, STUB_OFF_X87_FSUBR_M64, STUB_OFF_X87_FDIV_M64, STUB_OFF_X87_FDIVR_M64,
        };
        static const u64 reg_stubs[8] = {
            STUB_OFF_X87_FADD_REG, STUB_OFF_X87_FMUL_REG, 0, 0,
            STUB_OFF_X87_FSUB_REG, STUB_OFF_X87_FSUBR_REG, STUB_OFF_X87_FDIV_REG, STUB_OFF_X87_FDIVR_REG,
        };
        if (is_mem)
            emit_x87_stub_call(in, mem64 ? m64_stubs[op] : m32_stubs[op], false, 0);
        else
            emit_x87_stub_call(in, reg_stubs[op], true, rm | ((u32)dst_is_rm << 3) | ((u32)pop << 4));
        return true;
    }

    u32 *slow[24];
    int nslow = 0;
    if (is_mem) {
        if (mem64)
            E(0x9E670000u | (u32)S0 << 5 | (u32)V_S2); // fmov d26, x0 (backup for slow path)
        else
            E(0x1E270000u | (u32)S0 << 5 | (u32)V_S2); // fmov s26, w0 (backup for slow path)
    }
    // Guard: CR0.EM/TS == 0, FCW RC==RN & all 6 masks & PC==53b (or 64b in hybrid VM mode), FPCR RN, FSW.ES == 0
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    slow[nslow++] = tr_cc; cbz(1, 1, S1, 0);
    ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    movimm(S5, tr_hybrid ? 0x0E3F : 0x0F3F);
    logic_reg(0, 0, 0, S4, S1, S5);
    movimm(S5, 0x023F);
    logic_reg(0, 2, 0, S4, S4, S5);
    slow[nslow++] = tr_cc; cbz(1, 0, S4, 0);
    E(0xD53B4400u | S4); // mrs x4, fpcr
    movimm(S5, 3ULL << 22); // RMode == RN
    logic_reg(1, 0, 0, S4, S4, S5);
    slow[nslow++] = tr_cc; cbz(1, 1, S4, 0);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    slow[nslow++] = tr_cc; tbz(1, S3, 23, 0); // FSW.ES

    if (is_mem) {
        // S0 holds loaded m32 or m64; unpack to V_S1
        if (mem64) {
            ubfx(1, S4, S0, 52, 11);
            u32 *m_nz = tr_cc; cbz(1, 0, S4, 0);
            lsl_imm(1, S5, S0, 1);
            slow[nslow++] = tr_cc; cbz(1, 1, S5, 0); // subnormal m64
            u32 *m_done = tr_cc; b_rel(0);
            *m_nz |= (u32)(tr_cc - m_nz) << 5;
            movimm(S5, 2047);
            logic_reg(0, 2, 0, S5, S5, S4);
            slow[nslow++] = tr_cc; cbz(0, 0, S5, 0); // Inf/NaN m64
            *m_done |= (u32)(tr_cc - m_done);
            E(0x9E670000u | (u32)S0 << 5 | (u32)V_S1); // fmov d25, x0
        } else {
            ubfx(0, S4, S0, 23, 8);
            u32 *m_nz = tr_cc; cbz(1, 0, S4, 0);
            lsl_imm(0, S5, S0, 1);
            slow[nslow++] = tr_cc; cbz(1, 0, S5, 0); // subnormal m32
            u32 *m_done = tr_cc; b_rel(0);
            *m_nz |= (u32)(tr_cc - m_nz) << 5;
            movimm(S5, 255);
            logic_reg(0, 2, 0, S5, S5, S4);
            slow[nslow++] = tr_cc; cbz(0, 0, S5, 0); // Inf/NaN m32
            *m_done |= (u32)(tr_cc - m_done);
            E(0x1E270000u | (u32)S0 << 5 | (u32)V_S1); // fmov s25, w0
            E(0x1E22C000u | (u32)V_S1 << 5 | (u32)V_S1); // fcvt d25, s25
        }
        // Load ST(0) into V_S0
        ubfx(0, S2, S3, 0, 3); // slot_dst = top
        emit_x87_check_tag(S2, false, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_f80_to_d(V_S0, S0, S1, slow, &nslow);
    } else {
        // Register form: load ST(0) -> V_S0, ST(rm) -> V_S1
        ubfx(0, S2, S3, 0, 3); // top
        emit_x87_check_tag(S2, false, slow, &nslow);
        add_imm(0, 0, 0, AD, S3, rm);
        ubfx(0, AD, AD, 0, 3); // slot rm
        emit_x87_check_tag(AD, false, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_f80_to_d(dst_is_rm ? V_S1 : V_S0, S0, S1, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, AD, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, AD, 1);
        ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_f80_to_d(dst_is_rm ? V_S0 : V_S1, S0, S1, slow, &nslow);
        if (dst_is_rm) {
            mov_reg(0, S4, S2);
            mov_reg(0, S2, AD);
            mov_reg(0, AD, S4);
        }
    }

    // Now V_S0 = a, V_S1 = b, S2 = dst physical slot (and if pop, AD = old top physical slot)
    if (!tr_hybrid)
        E(0xD51B443Fu); // msr fpsr, xzr
    u32 rn = (op == 5 || op == 7) ? (u32)V_S1 : (u32)V_S0;
    u32 rm_v = (op == 5 || op == 7) ? (u32)V_S0 : (u32)V_S1;
    if (op == 0)
        E(0x1E602800u | rm_v << 16 | rn << 5 | (u32)V_S0); // fadd d24, rn, rm
    else if (op == 1)
        E(0x1E600800u | rm_v << 16 | rn << 5 | (u32)V_S0); // fmul d24, rn, rm
    else if (op == 4 || op == 5)
        E(0x1E603800u | rm_v << 16 | rn << 5 | (u32)V_S0); // fsub d24, rn, rm
    else
        E(0x1E601800u | rm_v << 16 | rn << 5 | (u32)V_S0); // fdiv d24, rn, rm
    if (!tr_hybrid) {
        E(0xD53B4420u | S5); // mrs x5, fpsr
        movimm(S4, 0x0F); // IOC | DZC | OFC | UFC
        logic_reg(0, 0, 0, S4, S5, S4);
        slow[nslow++] = tr_cc; cbz(1, 0, S4, 0);

        u32 *no_pe = tr_cc; tbz(0, S5, 4, 0);
        movimm(S4, 1u << 21);
        logic_reg(0, 1, 0, S3, S3, S4);
        *no_pe |= (u32)(tr_cc - no_pe) << 5;
    }

    emit_d_to_f80(V_S0, slow, &nslow);

    // Commit result to dst slot S2
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(0, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(0, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
    if (pop) {
        // Clear old top (AD) tag and increment top
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, AD);
        lsl_imm(0, S1, S1, 8);
        logic_reg(0, 0, 1, S3, S3, S1);
        add_imm(0, 0, 0, S2, AD, 1);
        ubfx(0, S2, S2, 0, 3);
        movimm(S0, (1u << 25) | 7);
        logic_reg(0, 0, 1, S3, S3, S0);
        logic_reg(0, 1, 0, S3, S3, S2);
    } else {
        movimm(S0, 1u << 25);
        logic_reg(0, 0, 1, S3, S3, S0);
    }
    emit_x87_meta(in, is_mem);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    u32 *done = tr_cc; b_rel(0);
    for (int i = 0; i < nslow; i++) *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    if (is_mem) {
        // Restore S0 from V_S2 for call_monitor
        if (mem64)
            E(0x9E660000u | (u32)V_S2 << 5 | (u32)S0); // fmov x0, d26
        else
            E(0x1E260000u | (u32)V_S2 << 5 | (u32)S0); // fmov w0, s26
    }
    call_monitor(in);
    *done |= (u32)(tr_cc - done);
    return true;
}

// Fast EL0 path for FCOM/FCOMP/FUCOM/FUCOMP/FCOMPP:
//   mem: D8 /2,/3 (m32), DC /2,/3 (m64)
//   reg: D8 D0..DF (FCOM/FCOMP ST(i)), DD E0..EF (FUCOM/FUCOMP ST(i)), DE D9 (FCOMPP)
// Uses scalar NEON fcmeq/fcmgt so ARM64 NZCV (lazy x86 EFLAGS) is never modified.
static bool emit_x87_compare(const Insn *in, bool is_mem, bool mem64) {
    u32 esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
    int pop_count = 0;
    if (is_mem) {
        if ((esc != 0 && esc != 4) || (reg != 2 && reg != 3))
            return false;
        pop_count = (reg == 3) ? 1 : 0;
    } else {
        if (esc == 0 && (reg == 2 || reg == 3))
            pop_count = (reg == 3) ? 1 : 0;
        else if (esc == 5 && (reg == 4 || reg == 5))
            pop_count = (reg == 5) ? 1 : 0;
        else if (esc == 6 && m == 0xD9) {
            pop_count = 2;
            rm = 1;
        } else
            return false;
    }
    if (tr_x87_stubs_mask & (is_mem ? 0x020u : 0x040u)) {
        if (is_mem)
            emit_x87_stub_call(in, STUB_OFF_X87_CMP_MEM, true, (u32)pop_count | ((u32)mem64 << 2));
        else
            emit_x87_stub_call(in, STUB_OFF_X87_CMP_REG, true, (u32)pop_count | (rm << 2));
        return true;
    }

    u32 *slow[24];
    int nslow = 0;
    if (is_mem) {
        if (mem64)
            E(0x9E670000u | (u32)S0 << 5 | (u32)V_S2); // fmov d26, x0
        else
            E(0x1E270000u | (u32)S0 << 5 | (u32)V_S2); // fmov s26, w0
    }
    emit_x87_guard(slow, &nslow, 0, false);

    if (is_mem) {
        if (mem64) {
            ubfx(1, S4, S0, 52, 11);
            u32 *m_nz = tr_cc; cbz(1, 0, S4, 0);
            lsl_imm(1, S5, S0, 1);
            slow[nslow++] = tr_cc; cbz(1, 1, S5, 0);
            u32 *m_done = tr_cc; b_rel(0);
            *m_nz |= (u32)(tr_cc - m_nz) << 5;
            movimm(S5, 2047);
            logic_reg(0, 2, 0, S5, S5, S4);
            slow[nslow++] = tr_cc; cbz(0, 0, S5, 0);
            *m_done |= (u32)(tr_cc - m_done);
            E(0x9E670000u | (u32)S0 << 5 | (u32)V_S1); // fmov d25, x0
        } else {
            ubfx(0, S4, S0, 23, 8);
            u32 *m_nz = tr_cc; cbz(1, 0, S4, 0);
            lsl_imm(0, S5, S0, 1);
            slow[nslow++] = tr_cc; cbz(1, 0, S5, 0);
            u32 *m_done = tr_cc; b_rel(0);
            *m_nz |= (u32)(tr_cc - m_nz) << 5;
            movimm(S5, 255);
            logic_reg(0, 2, 0, S5, S5, S4);
            slow[nslow++] = tr_cc; cbz(0, 0, S5, 0);
            *m_done |= (u32)(tr_cc - m_done);
            E(0x1E270000u | (u32)S0 << 5 | (u32)V_S1); // fmov s25, w0
            E(0x1E22C000u | (u32)V_S1 << 5 | (u32)V_S1); // fcvt d25, s25
        }
        ubfx(0, S2, S3, 0, 3); // top
        emit_x87_check_tag(S2, false, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_f80_to_d(V_S0, S0, S1, slow, &nslow);
    } else {
        ubfx(0, S2, S3, 0, 3); // top
        emit_x87_check_tag(S2, false, slow, &nslow);
        add_imm(0, 0, 0, AD, S3, rm);
        ubfx(0, AD, AD, 0, 3); // slot rm
        emit_x87_check_tag(AD, false, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, S2, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, S2, 1);
        ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_f80_to_d(V_S0, S0, S1, slow, &nslow);
        add_reg(1, 0, 0, S5, CTX, AD, 3);
        ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S5, CTX, AD, 1);
        ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
        emit_f80_to_d(V_S1, S0, S1, slow, &nslow);
    }

    // All slow checks passed; V_S0 = a, V_S1 = b (both finite doubles).
    // Clear C3 (bit 30), C2 (bit 26), C1 (bit 25), C0 (bit 24).
    movimm(S0, 0x47000000u);
    logic_reg(0, 0, 1, S3, S3, S0);
    E(0x5E60E400u | (u32)V_S1 << 16 | (u32)V_S0 << 5 | (u32)V_S2); // fcmeq d26, d24, d25
    E(0x9E660000u | (u32)V_S2 << 5 | (u32)S4); // fmov x4, d26
    u32 *not_eq = tr_cc; cbz(0, 1, S4, 0);
    movimm(S0, 1u << 30); // C3 = 1
    logic_reg(0, 1, 0, S3, S3, S0);
    u32 *cmp_done = tr_cc; b_rel(0);

    *not_eq |= (u32)(tr_cc - not_eq) << 5;
    E(0x7EE0E400u | (u32)V_S0 << 16 | (u32)V_S1 << 5 | (u32)V_S2); // fcmgt d26, d25, d24 (b > a <=> a < b)
    E(0x9E660000u | (u32)V_S2 << 5 | (u32)S4); // fmov x4, d26
    u32 *not_lt = tr_cc; cbz(0, 1, S4, 0);
    movimm(S0, 1u << 24); // C0 = 1
    logic_reg(0, 1, 0, S3, S3, S0);
    *not_lt |= (u32)(tr_cc - not_lt) << 5;
    *cmp_done |= (u32)(tr_cc - cmp_done);

    if (pop_count >= 1) {
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, S2);
        lsl_imm(0, S1, S1, 8);
        logic_reg(0, 0, 1, S3, S3, S1);
        if (pop_count == 2) {
            // AD holds (top + 1) & 7 for FCOMPP
            movimm(S1, 1);
            var_shift(0, 0, S1, S1, AD);
            lsl_imm(0, S1, S1, 8);
            logic_reg(0, 0, 1, S3, S3, S1);
        }
        add_imm(0, 0, 0, S2, S2, (u32)pop_count);
        ubfx(0, S2, S2, 0, 3);
        movimm(S0, 7);
        logic_reg(0, 0, 1, S3, S3, S0);
        logic_reg(0, 1, 0, S3, S3, S2);
    }
    emit_x87_meta(in, is_mem);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    u32 *done = tr_cc; b_rel(0);
    for (int i = 0; i < nslow; i++) *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    if (is_mem) {
        if (mem64)
            E(0x9E660000u | (u32)V_S2 << 5 | (u32)S0);
        else
            E(0x1E260000u | (u32)V_S2 << 5 | (u32)S0);
    }
    call_monitor(in);
    *done |= (u32)(tr_cc - done);
    return true;
}

// Fast EL0 path for 53-bit double precision FSQRT (D9 FA) on non-negative finite ST(0).
static void emit_x87_fsqrt(const Insn *in) {
    if (tr_x87_stubs_mask & 0x100u) {
        emit_x87_stub_call(in, STUB_OFF_X87_FSQRT, false, 0);
        return;
    }
    u32 *slow[16];
    int nslow = 0;
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    slow[nslow++] = tr_cc; cbz(1, 1, S1, 0);
    ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    movimm(S5, tr_hybrid ? 0x0E3F : 0x0F3F);
    logic_reg(0, 0, 0, S4, S1, S5);
    movimm(S5, 0x023F);
    logic_reg(0, 2, 0, S4, S4, S5);
    slow[nslow++] = tr_cc; cbz(1, 0, S4, 0);
    E(0xD53B4400u | S4); // mrs x4, fpcr
    movimm(S5, 3ULL << 22);
    logic_reg(1, 0, 0, S4, S4, S5);
    slow[nslow++] = tr_cc; cbz(1, 1, S4, 0);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    slow[nslow++] = tr_cc; tbz(1, S3, 23, 0);

    ubfx(0, S2, S3, 0, 3);
    emit_x87_check_tag(S2, false, slow, &nslow);
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(1, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(1, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
    slow[nslow++] = tr_cc; tbz(1, S1, 15, 0); // negative (incl. -0.0) -> slow
    emit_f80_to_d(V_S0, S0, S1, slow, &nslow);

    if (!tr_hybrid)
        E(0xD51B443Fu); // msr fpsr, xzr
    E(0x1E61C000u | (u32)V_S0 << 5 | (u32)V_S0); // fsqrt d24, d24
    if (!tr_hybrid) {
        E(0xD53B4420u | S5); // mrs x5, fpsr
        movimm(S4, 0x0F);
        logic_reg(0, 0, 0, S4, S5, S4);
        slow[nslow++] = tr_cc; cbz(1, 0, S4, 0);
        u32 *no_pe = tr_cc; tbz(0, S5, 4, 0);
        movimm(S4, 1u << 21);
        logic_reg(0, 1, 0, S3, S3, S4);
        *no_pe |= (u32)(tr_cc - no_pe) << 5;
    }

    emit_d_to_f80(V_S0, slow, &nslow);
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(0, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(0, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
    movimm(S0, 1u << 25);
    logic_reg(0, 0, 1, S3, S3, S0);
    emit_x87_meta(in, false);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    u32 *done = tr_cc; b_rel(0);
    for (int i = 0; i < nslow; i++) *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    call_monitor(in);
    *done |= (u32)(tr_cc - done);
}

// Fast EL0 path for FILD m32 (DB /0): every signed 32-bit int widens exactly via IEEE double.
static void emit_x87_fild32(const Insn *in) {
    if (tr_x87_stubs_mask & 0x200u) {
        emit_x87_stub_call(in, STUB_OFF_X87_FILD32, false, 0);
        return;
    }
    u32 *slow[8];
    int nslow = 0;
    emit_x87_guard(slow, &nslow, 0, false);
    add_imm(0, 1, 0, S2, S3, 1);
    ubfx(0, S2, S2, 0, 3);
    emit_x87_check_tag(S2, true, slow, &nslow); // S1 = new tag bit << 8
    E(0x1E620000u | (u32)S0 << 5 | (u32)V_S0); // scvtf d24, w0
    emit_d_to_f80(V_S0, slow, &nslow);
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(0, 8, S0, (Addr){.base = S5, .imm = offsetof(EngineCtx, mm)});
    add_reg(1, 0, 0, S5, CTX, S2, 1);
    ldst(0, 2, S1, (Addr){.base = S5, .imm = offsetof(EngineCtx, fp_exp)});
    emit_x87_meta(in, true);
    movimm(S1, 1);
    var_shift(0, 0, S1, S1, S2);
    lsl_imm(0, S1, S1, 8);
    movimm(S0, (1u << 25) | 7);
    logic_reg(0, 0, 1, S3, S3, S0);
    logic_reg(0, 1, 0, S3, S3, S2);
    logic_reg(0, 1, 0, S3, S3, S1);
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    u32 *done = tr_cc; b_rel(0);
    for (int i = 0; i < nslow; i++) *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    call_monitor(in);
    *done |= (u32)(tr_cc - done);
}

void emit_x87(const Insn *in) {
    if (in->rm_reg) {
        if (in->sub == 8) { // fwait
            if (tr_x87_stubs_mask & 0x8000u) {
                emit_x87_stub_call(in, STUB_OFF_X87_FWAIT, false, 0);
                return;
            }
            call_monitor(in);
            return;
        }
        if (in->sub == 7 && in->opc == 0xE0) { // fnstsw ax
            if (tr_x87_stubs_mask & 0x400u) {
                emit_x87_stub_call(in, STUB_OFF_X87_FNSTSW, false, 0);
                gpr_write(0, 2, false, S0);
                return;
            }
            if (tr_hybrid) {
                ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
                movimm(S5, 0xC);
                logic_reg(1, 0, 0, S1, S1, S5);
                u32 *slow = tr_cc; cbz(1, 1, S1, 0);
                ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
                lsr_imm(0, S0, S3, 16);
                ubfx(0, S1, S3, 0, 3);
                bfi(0, S0, S1, 11, 3);
                u32 *done = tr_cc; b_rel(0);
                *slow |= (u32)(tr_cc - slow) << 5;
                call_monitor(in);
                *done |= (u32)(tr_cc - done);
            } else {
                call_monitor(in);
            }
            gpr_write(0, 2, false, S0);
            return;
        }
        if ((tr_hybrid || tr_x87_stubs_mask) && in->sub == 1 && in->opc == 0xFA) { // fsqrt
            emit_x87_fsqrt(in);
            return;
        }
        if (in->sub == 1 && in->opc == 0xFC && (tr_x87_stubs_mask & 0x1000u)) { // frndint
            emit_x87_stub_call(in, STUB_OFF_X87_FRNDINT, false, 0);
            return;
        }
        if ((tr_hybrid || tr_x87_stubs_mask) && emit_x87_reg_simple(in))
            return;
        if ((tr_hybrid || tr_x87_stubs_mask) && emit_x87_compare(in, false, false))
            return;
        if ((tr_hybrid || tr_x87_stubs_mask) && emit_x87_arith_f64(in, false, false))
            return;
        call_monitor(in);
        return;
    }
    int reg = (in->opc >> 3) & 7, kind = mem_kind(in->sub, reg);
    if (kind == NONE) {
        emit_stop(in->rip, "x87: reserved memory form");
        return;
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
            // fldenv, fnstenv, frstor, fnsave: the monitor copies these through its walker, so make sure both ends are
            // there and writable.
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
    if((in->sub==1 || in->sub==5) && reg==0) {
        load_normal(in);
        return;
    }
    if ((tr_hybrid || tr_x87_stubs_mask) && (in->sub == 1 || in->sub == 5) && (reg == 2 || reg == 3)) {
        emit_x87_store_normal(in, in->sub == 5, reg == 3);
        return;
    }
    if ((tr_hybrid || tr_x87_stubs_mask) && (in->sub == 0 || in->sub == 4) && emit_x87_compare(in, true, in->sub == 4)) {
        return;
    }
    if ((tr_hybrid || tr_x87_stubs_mask) && (in->sub == 0 || in->sub == 4) && emit_x87_arith_f64(in, true, in->sub == 4)) {
        return;
    }
    if ((tr_hybrid || tr_x87_stubs_mask) && in->sub == 3 && reg == 0) { // fild m32 (DB /0)
        emit_x87_fild32(in);
        return;
    }
    if (in->sub == 3 && (reg == 1 || reg == 2 || reg == 3) && (tr_x87_stubs_mask & 0x800u)) { // fisttp/fist/fistp m32
        u32 arg = (reg != 2 ? 1u : 0u) | (reg == 1 ? 2u : 0u);
        emit_x87_stub_call(in, STUB_OFF_X87_FIST32, true, arg);
        ldst(0, 4, S0, a);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        return;
    }
    if (in->sub == 1 && reg == 5 && (tr_x87_stubs_mask & 0x2000u)) { // fldcw m16
        emit_x87_stub_call(in, STUB_OFF_X87_FLDCW, false, 0);
        return;
    }
    if (in->sub == 1 && reg == 7 && (tr_x87_stubs_mask & 0x4000u)) { // fnstcw m16
        emit_x87_stub_call(in, STUB_OFF_X87_FNSTCW, false, 0);
        ldst(0, 2, S0, a);
        return;
    }
    call_monitor(in);
    if (kind < STORE16)
        return;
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
        default:
            // A fault on either page must leave both as they were: write the first eight bytes back, then the last two,
            // then the first eight for real.
            ldst(1, 8, S2, a);
            ldst(0, 8, S2, a);
            ldst(0, 2, S1, hi);
            ldst(0, 8, S0, a);
            break;
    }
    Addr state = {.base = CTX, .imm = offsetof(EngineCtx, fp_top)};
    ldst(0, 4, S3, state);
}

// ---- Block-level register-cached native-FP x87 Turbo Regions ----

static inline void v_ldst_s(bool load, int vt, int rn) {
    E((load ? 0xBD400000u : 0xBD000000u) | (u32)rn << 5 | (u32)vt);
}

static inline void v_ldst_d(bool load, int vt, int rn, u32 imm) {
    E((load ? 0xFD400000u : 0xFD000000u) | ((imm >> 3) << 10) | (u32)rn << 5 | (u32)vt);
}

static inline void v_fcvt_s_to_d(int vd, int sn) { E(0x1E22C000u | (u32)sn << 5 | (u32)vd); }
static inline void v_fcvt_d_to_s(int sd, int dn) { E(0x1E624000u | (u32)dn << 5 | (u32)sd); }
static inline void v_scvtf_d_w(int vd, int wn) { E(0x1E620000u | (u32)wn << 5 | (u32)vd); }
static inline void v_fmov_d(int vd, int dn) { E(0x1E604000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fneg_d(int vd, int dn) { E(0x1E614000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fabs_d(int vd, int dn) { E(0x1E60C000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fsqrt_d(int vd, int dn) { E(0x1E61C000u | (u32)dn << 5 | (u32)vd); }
static inline void v_fcmp_d(int dn, int dm) { E(0x1E602000u | (u32)dm << 16 | (u32)dn << 5); }

enum {
    TK_NONE = 0,
    TK_NOP,
    TK_FLD_M32,
    TK_FLD_M64,
    TK_FILD_M32,
    TK_FLDZ,
    TK_FLD1,
    TK_FLD_ST,
    TK_FXCH,
    TK_FCHS,
    TK_FABS,
    TK_FSQRT,
    TK_FST_ST,
    TK_ARITH_MEM,
    TK_ARITH_REG,
    TK_CMP_MEM,
    TK_CMP_REG,
    TK_STORE_MEM,
    TK_FNSTSW_AX,
    TK_FCOMI,
};

typedef struct {
    u8 kind;
    u8 rm;
    u8 arith_op;
    bool mem64;
    bool dst_is_rm;
    bool pop;
    u8 pop_count;
    bool ordered_cmp; // unused flag placeholder
    bool cmp_ftst;
} TurboOp;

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
        if ((esc == 0 || esc == 4) && reg != 2 && reg != 3) {
            t.kind = TK_ARITH_MEM;
            t.mem64 = (esc == 4);
            t.arith_op = (u8)reg;
            return t;
        }
        if ((esc == 0 || esc == 4) && (reg == 2 || reg == 3)) {
            t.kind = TK_CMP_MEM;
            t.mem64 = (esc == 4);
            t.pop_count = (u8)(reg == 3 ? 1 : 0);
            return t;
        }
        if ((esc == 1 || esc == 5) && (reg == 2 || reg == 3)) {
            t.kind = TK_STORE_MEM;
            t.mem64 = (esc == 5);
            t.pop = (reg == 3);
            return t;
        }
        return t;
    }
    if (esc == 8) return t; // fwait
    if (esc == 1 && reg == 0) { t.kind = TK_FLD_ST; t.rm = (u8)rm; return t; }
    if (esc == 1 && reg == 1) { t.kind = TK_FXCH; t.rm = (u8)rm; return t; }
    if (esc == 1 && m == 0xE0) { t.kind = TK_FCHS; return t; }
    if (esc == 1 && m == 0xE1) { t.kind = TK_FABS; return t; }
    if (esc == 1 && m == 0xE4) { t.kind = TK_CMP_REG; t.cmp_ftst = true; return t; }
    if (esc == 1 && m == 0xE8) { t.kind = TK_FLD1; return t; }
    if (esc == 1 && m == 0xEE) { t.kind = TK_FLDZ; return t; }
    if (esc == 1 && m == 0xFA) { t.kind = TK_FSQRT; return t; }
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
    return t;
}

static bool turbo_is_terminal(u8 kind) {
    return kind == TK_STORE_MEM || kind == TK_FNSTSW_AX || kind == TK_FCOMI;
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

static void emit_turbo_fcom_flags(int da, int db) {
    // Clear C3 (bit 30), C2 (bit 26), C1 (bit 25), C0 (bit 24) in w23 without modifying NZCV.
    movimm(S0, 0x47000000u);
    logic_reg(0, 0, 1, S3, S3, S0);
    E(0x5E60E400u | (u32)db << 16 | (u32)da << 5 | (u32)V_S0); // fcmeq d24, da, db
    E(0x9E660000u | (u32)V_S0 << 5 | (u32)S0); // fmov x16, d24
    u32 *not_eq = tr_cc; cbz(0, 1, S0, 0);
    movimm(S0, 1u << 30); // C3 = 1
    logic_reg(0, 1, 0, S3, S3, S0);
    u32 *cmp_done = tr_cc; b_rel(0);

    *not_eq |= (u32)(tr_cc - not_eq) << 5;
    E(0x7EE0E400u | (u32)da << 16 | (u32)db << 5 | (u32)V_S0); // fcmgt d24, db, da (a < b)
    E(0x9E660000u | (u32)V_S0 << 5 | (u32)S0);
    u32 *not_lt = tr_cc; cbz(0, 1, S0, 0);
    movimm(S0, 1u << 24); // C0 = 1
    logic_reg(0, 1, 0, S3, S3, S0);
    u32 *cmp_done2 = tr_cc; b_rel(0);

    *not_lt |= (u32)(tr_cc - not_lt) << 5;
    E(0x7EE0E400u | (u32)db << 16 | (u32)da << 5 | (u32)V_S0); // fcmgt d24, da, db (a > b)
    E(0x9E660000u | (u32)V_S0 << 5 | (u32)S0);
    u32 *is_gt = tr_cc; cbz(1, 1, S0, 0);
    movimm(S0, 0x45000000u); // Unordered: C3 | C2 | C0
    logic_reg(0, 1, 0, S3, S3, S0);

    *is_gt |= (u32)(tr_cc - is_gt) << 5;
    *cmp_done |= (u32)(tr_cc - cmp_done);
    *cmp_done2 |= (u32)(tr_cc - cmp_done2);
}

int emit_x87_turbo_region(const Insn *list, int start_idx, int count) {
    if (!tr_can_add_pending())
        return 0;

    int max_end = start_idx + 32;
    if (max_end > count)
        max_end = count;

    int top_off = 0;
    u32 sim_occ = 0, sim_emp = 0, need_occ = 0, need_emp = 0, read_entry = 0, written_occ = 0;
    bool need_store32 = false;
    int x87_ops = 0;
    int last_x87_idx = -1;

    TurboOp ops[32];
    for (int i = start_idx; i < max_end; i++) {
        TurboOp t = classify_turbo_x87(&list[i]);
        if (t.kind == TK_NONE)
            break;
        if (t.kind == TK_NOP) {
            ops[i - start_idx] = t;
            continue;
        }

        u32 next_occ = sim_occ, next_emp = sim_emp;
        u32 next_need_occ = need_occ, next_need_emp = need_emp;
        u32 next_read = read_entry, next_written = written_occ;
        int next_top = top_off;
        bool next_s32 = need_store32;

        #define REQ_OCC(slot_expr) do { \
            int _s = (slot_expr) & 7; \
            if (next_emp & (1u << _s)) goto stop_scan; \
            if (!(next_occ & (1u << _s))) { \
                next_need_occ |= 1u << _s; \
                next_read |= 1u << _s; \
                next_occ |= 1u << _s; \
            } \
        } while (0)

        #define PUSH_ONE() do { \
            int _s = (next_top - 1) & 7; \
            if (next_occ & (1u << _s)) goto stop_scan; \
            if (!(next_emp & (1u << _s))) \
                next_need_emp |= 1u << _s; \
            next_top = _s; \
            next_occ |= 1u << _s; \
            next_emp &= ~(1u << _s); \
        } while (0)

        #define POP_ONE() do { \
            int _s = next_top & 7; \
            next_occ &= ~(1u << _s); \
            next_emp |= 1u << _s; \
            next_top = (next_top + 1) & 7; \
        } while (0)

        switch (t.kind) {
            case TK_FLD_M32:
            case TK_FLD_M64:
            case TK_FILD_M32:
            case TK_FLDZ:
            case TK_FLD1:
                PUSH_ONE();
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
                    next_emp &= ~(1u << _sk);
                    next_written |= 1u << _sk;
                }
                if (t.pop)
                    POP_ONE();
                break;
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
            case TK_FNSTSW_AX:
                break;
            case TK_FCOMI:
                REQ_OCC(next_top);
                REQ_OCC(next_top + t.rm);
                if (t.pop)
                    POP_ONE();
                break;
        }
        #undef REQ_OCC
        #undef PUSH_ONE
        #undef POP_ONE

        top_off = next_top;
        sim_occ = next_occ;
        sim_emp = next_emp;
        need_occ = next_need_occ;
        need_emp = next_need_emp;
        read_entry = next_read;
        written_occ = next_written;
        need_store32 = next_s32;
        ops[i - start_idx] = t;
        x87_ops++;
        last_x87_idx = i;

        if (turbo_is_terminal(t.kind))
            break;
    }

stop_scan:
    if (x87_ops < 2)
        return 0;

    int consumed = last_x87_idx - start_idx + 1;

    // 1. Entry guard (never modifies NZCV; leaves x22=entry_top, w23=fp_top, w29=x87_fast).
    u32 *slow_b[8];
    int nslow = 0;
    ldst(1, 4, S5, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
    slow_b[nslow++] = tr_cc;
    tbz(0, S5, need_store32 ? 12 : 9, 0);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    ubfx(0, S2, S3, 0, 3); // entry_top (0..7)
    if (need_emp || need_occ) {
        ubfx(0, S0, S3, 8, 8);
        logic_sh(0, 1, 0, S0, S0, S0, 0, 8); // w16 |= w16 << 8
        var_shift(0, 1, S0, S0, S2);        // lsr w16, w16, w22 -> bit k is entry occupied(k)
        if (need_emp) {
            movimm(S1, need_emp);
            logic_reg(0, 0, 0, S1, S0, S1);
            slow_b[nslow++] = tr_cc;
            cbz(1, 0, S1, 0);
        }
        if (need_occ) {
            movimm(S1, need_occ);
            logic_reg(0, 0, 1, S1, S1, S0);
            slow_b[nslow++] = tr_cc;
            cbz(1, 0, S1, 0);
        }
    }
    if (read_entry) {
        movimm(S1, 0xFF);
        logic_reg(0, 0, 0, S1, S5, S1);
        logic_sh(0, 1, 0, S1, S1, S1, 0, 8);
        var_shift(0, 1, S1, S1, S2); // bit k is fp_d valid for entry slot k
        movimm(S4, read_entry);
        logic_reg(0, 0, 1, S4, S4, S1);
        slow_b[nslow++] = tr_cc;
        cbz(1, 0, S4, 0);
    }

    // 2. Load entry slots into d16..d23.
    for (int k = 0; k < 8; k++) {
        if (!(read_entry & (1u << k)))
            continue;
        emit_slot_d_addr(S1, k);
        v_ldst_d(true, 16 + k, S1, CTX_FP_D_OFFSET);
    }

    // 3. Emit region body using virtual x87 register file d16..d23.
    u8 reg_of[8];
    for (int k = 0; k < 8; k++)
        reg_of[k] = (u8)(16 + k);
    u32 dirty = 0;
    int emit_top = 0;
    bool c1_dirty = false;

    for (int i = 0; i < consumed; i++) {
        const Insn *in = &list[start_idx + i];
        TurboOp t = ops[i];
        if (t.kind == TK_NOP)
            continue;

        switch (t.kind) {
            case TK_FLD_M32: {
                int addr = addr_reg(in);
                emit_top = (emit_top - 1) & 7;
                v_ldst_s(true, V_S0, addr);
                v_fcvt_s_to_d(reg_of[emit_top], V_S0);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FLD_M64: {
                int addr = addr_reg(in);
                emit_top = (emit_top - 1) & 7;
                v_ldst_d(true, reg_of[emit_top], addr, 0);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FILD_M32: {
                int addr = addr_reg(in);
                ldst(1, 4, S0, (Addr){.base = addr});
                emit_top = (emit_top - 1) & 7;
                v_scvtf_d_w(reg_of[emit_top], S0);
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            }
            case TK_FLDZ:
                emit_top = (emit_top - 1) & 7;
                E(0x4F00E400u | reg_of[emit_top]); // movi v<dst>.16b, #0
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            case TK_FLD1:
                emit_top = (emit_top - 1) & 7;
                E(0x1E6E1000u | reg_of[emit_top]); // fmov d<dst>, #1.0
                dirty |= 1u << emit_top;
                c1_dirty = true;
                break;
            case TK_FLD_ST: {
                int src_s = (emit_top + t.rm) & 7;
                int dst_s = (emit_top - 1) & 7;
                v_fmov_d(reg_of[dst_s], reg_of[src_s]);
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
                    v_fmov_d(reg_of[sk], reg_of[emit_top]);
                    dirty |= 1u << sk;
                }
                if (t.pop)
                    emit_top = (emit_top + 1) & 7;
                c1_dirty = true;
                break;
            case TK_ARITH_MEM: {
                int addr = addr_reg(in);
                if (t.mem64) {
                    v_ldst_d(true, V_S1, addr, 0);
                } else {
                    v_ldst_s(true, V_S0, addr);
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
                if (t.pop)
                    emit_top = (emit_top + 1) & 7;
                c1_dirty = true;
                break;
            }
            case TK_CMP_MEM: {
                int addr = addr_reg(in);
                if (t.mem64) {
                    v_ldst_d(true, V_S1, addr, 0);
                } else {
                    v_ldst_s(true, V_S0, addr);
                    v_fcvt_s_to_d(V_S1, V_S0);
                }
                emit_turbo_fcom_flags(reg_of[emit_top], V_S1);
                if (t.pop_count)
                    emit_top = (emit_top + t.pop_count) & 7;
                c1_dirty = false;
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
                emit_turbo_fcom_flags(reg_of[emit_top], db);
                if (t.pop_count)
                    emit_top = (emit_top + t.pop_count) & 7;
                c1_dirty = false;
                break;
            }
            case TK_STORE_MEM: {
                int addr = addr_reg(in);
                int src_d = reg_of[emit_top];
                if (t.mem64) {
                    v_ldst_d(false, src_d, addr, 0);
                } else {
                    v_fcvt_d_to_s(V_S0, src_d);
                    v_ldst_s(false, V_S0, addr);
                }
                if (t.pop)
                    emit_top = (emit_top + 1) & 7;
                c1_dirty = true;
                break;
            }
            case TK_FNSTSW_AX: {
                if (c1_dirty) {
                    movimm(S0, 1u << 25);
                    logic_reg(0, 0, 1, S3, S3, S0);
                    c1_dirty = false;
                }
                add_imm(0, 0, 0, S1, S2, (u32)emit_top);
                ubfx(0, S1, S1, 0, 3);
                lsr_imm(0, S0, S3, 16);
                bfi(0, S0, S1, 11, 3);
                gpr_write(0, 2, false, S0);
                break;
            }
            case TK_FCOMI: {
                int d0 = reg_of[emit_top];
                int dk = reg_of[(emit_top + t.rm) & 7];
                v_fcmp_d(d0, dk);
                cset(R_PF, 7);
                axflag();
                mov_reg(1, R_AF, R_PF);
                if (t.pop)
                    emit_top = (emit_top + 1) & 7;
                c1_dirty = true;
                break;
            }
        }
    }

    // 4. Commit live dirty fp_d[], x87_fast[7:0], and fp_top AFTER all possible faulting accesses.
    u32 live_out_dirty = sim_occ & dirty;
    for (int k = 0; k < 8; k++) {
        if (!(live_out_dirty & (1u << k)))
            continue;
        emit_slot_d_addr(S1, k);
        v_ldst_d(false, reg_of[k], S1, CTX_FP_D_OFFSET);
    }
    if (live_out_dirty) {
        movimm(S0, live_out_dirty | (live_out_dirty << 8));
        var_shift(0, 0, S0, S0, S2);
        ubfx(0, S0, S0, 8, 8);
        ldst(1, 1, S1, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
        logic_reg(0, 1, 0, S1, S1, S0);
        ldst(0, 1, S1, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
    }

    u32 occ_set = (sim_occ & ~need_occ) | (written_occ & sim_occ);
    u32 occ_clr = sim_emp & ~need_emp;
    if (occ_clr) {
        movimm(S0, occ_clr | (occ_clr << 8));
        var_shift(0, 0, S0, S0, S2);
        ubfx(0, S0, S0, 8, 8);
        logic_sh(0, 0, 1, S3, S3, S0, 0, 8); // bic w23, w23, w16, lsl #8
    }
    if (occ_set) {
        movimm(S0, occ_set | (occ_set << 8));
        var_shift(0, 0, S0, S0, S2);
        ubfx(0, S0, S0, 8, 8);
        logic_sh(0, 1, 0, S3, S3, S0, 0, 8); // orr w23, w23, w16, lsl #8
    }
    if (top_off != 0) {
        add_imm(0, 0, 0, S0, S2, (u32)top_off);
        ubfx(0, S0, S0, 0, 3);
        movimm(S1, (1u << 25) | 7u);
        logic_reg(0, 0, 1, S3, S3, S1);
        logic_reg(0, 1, 0, S3, S3, S0);
    } else if (c1_dirty) {
        movimm(S0, 1u << 25);
        logic_reg(0, 0, 1, S3, S3, S0);
    }
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    // 5. Slow-path tail for cold 80-bit values, #NM, non-default FCW, or stack underflow/overflow.
    u32 *done = tr_cc;
    b_rel(0);
    for (int i = 0; i < nslow; i++)
        *slow_b[i] |= (u32)(tr_cc - slow_b[i]) << 5;
    emit_x87(&list[start_idx]);
    tr_add_pending(tr_cc, list[start_idx].next, SVC_DIRECT, 1);
    b_rel(0);
    *done |= (u32)(tr_cc - done);
    return consumed;
}
