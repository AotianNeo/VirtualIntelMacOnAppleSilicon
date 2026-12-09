// x87: memory operands move at EL0, so faults take the ordinary shadow/device
// path. Normal exact loads can widen inline; other operations use the monitor.
// Nothing commits before the last access that can fault. A store gets its value
// and new state word from the monitor, writes memory, then writes the word.
#include <stddef.h>
#include "tr_internal.h"

// Forward branches: point one at the current position, whatever its form (b, b.cond/cbz, tbz).
static void x87_land(u32 *at) {
    u32 words = (u32)(tr_cc - at), op = *at;
    if ((op & 0x7C000000u) == 0x14000000u) *at |= words & 0x3FFFFFFu;
    else if ((op & 0x7E000000u) == 0x36000000u) *at |= (words & 0x3FFFu) << 5;
    else *at |= (words & 0x7FFFFu) << 5;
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
    } else if (tr_x87_mode >= X87_MODE_BALANCED) {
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
    // Guard: CR0.EM/TS == 0, FCW RC in {0,3} & all 6 masks & PC in {0,2,3} (or RC==0 & PC==2 in accurate), FPCR RN, FSW.ES == 0
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    movimm(S5, 0xC);
    logic_reg(1, 0, 0, S1, S1, S5);
    slow[nslow++] = tr_cc; cbz(1, 1, S1, 0);
    ldst(1, 2, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    if (tr_x87_mode >= X87_MODE_BALANCED) {
        movimm(S5, 0x003F);
        logic_reg(0, 0, 0, S4, S1, S5);
        logic_reg(0, 2, 0, S4, S4, S5);
        slow[nslow++] = tr_cc; cbz(1, 0, S4, 0); // unmasked exceptions -> slow
        lsr_imm(0, S4, S1, 1);
        logic_reg(0, 2, 0, S4, S1, S4);
        slow[nslow++] = tr_cc; tbz(1, S4, 10, 0); // RC in {1, 2} -> slow
        ubfx(0, S4, S1, 8, 2);
        movimm(S5, 1);
        logic_reg(0, 2, 0, S4, S4, S5);
        slow[nslow++] = tr_cc; cbz(0, 0, S4, 0); // PC == 1 (reserved) -> slow
    } else {
        movimm(S5, 0x0F3F);
        logic_reg(0, 0, 0, S4, S1, S5);
        movimm(S5, 0x023F);
        logic_reg(0, 2, 0, S4, S4, S5);
        slow[nslow++] = tr_cc; cbz(1, 0, S4, 0);
    }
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
    if (tr_x87_mode == X87_MODE_ACCURATE)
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
    if (tr_x87_mode == X87_MODE_ACCURATE) {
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
        else if ((esc == 6 && m == 0xD9) || (esc == 2 && m == 0xE9)) {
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
    if (tr_x87_mode >= X87_MODE_BALANCED) {
        movimm(S5, 0x003F);
        logic_reg(0, 0, 0, S4, S1, S5);
        logic_reg(0, 2, 0, S4, S4, S5);
        slow[nslow++] = tr_cc; cbz(1, 0, S4, 0); // unmasked exceptions -> slow
        lsr_imm(0, S4, S1, 1);
        logic_reg(0, 2, 0, S4, S1, S4);
        slow[nslow++] = tr_cc; tbz(1, S4, 10, 0); // RC in {1, 2} -> slow
        ubfx(0, S4, S1, 8, 2);
        movimm(S5, 1);
        logic_reg(0, 2, 0, S4, S4, S5);
        slow[nslow++] = tr_cc; cbz(0, 0, S4, 0); // PC == 1 (reserved) -> slow
    } else {
        movimm(S5, 0x0F3F);
        logic_reg(0, 0, 0, S4, S1, S5);
        movimm(S5, 0x023F);
        logic_reg(0, 2, 0, S4, S4, S5);
        slow[nslow++] = tr_cc; cbz(1, 0, S4, 0);
    }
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

    if (tr_x87_mode == X87_MODE_ACCURATE)
        E(0xD51B443Fu); // msr fpsr, xzr
    E(0x1E61C000u | (u32)V_S0 << 5 | (u32)V_S0); // fsqrt d24, d24
    if (tr_x87_mode == X87_MODE_ACCURATE) {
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

// Fast EL0 path for FCMOVcc (DA/DB C0..DF): conditional move from ST(i) to ST(0).
// Never modifies ARM64 NZCV or lazy R_PF. Requires both ST(0) and ST(i) non-empty via x87_fast[8].
static bool emit_x87_fcmov(const Insn *in) {
    u32 esc = in->sub, m = in->opc, reg = (m >> 3) & 7, rm = m & 7;
    if ((esc != 2 && esc != 3) || reg > 3)
        return false;

    u32 *slow[4];
    int nslow = 0;
    ldst(1, 4, S5, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
    slow[nslow++] = tr_cc;
    tbz(0, S5, 8, 0);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    ubfx(0, S2, S3, 0, 3); // top
    add_imm(0, 0, 0, S4, S3, rm);
    ubfx(0, S4, S4, 0, 3); // src
    ubfx(0, S0, S3, 8, 8);
    var_shift(0, 1, S1, S0, S2);
    slow[nslow++] = tr_cc;
    tbz(0, S1, 0, 0); // ST(0) empty -> slow
    if (rm != 0) {
        var_shift(0, 1, S1, S0, S4);
        slow[nslow++] = tr_cc;
        tbz(0, S1, 0, 0); // ST(i) empty -> slow

        u32 *skip_move;
        if (reg < 3) {
            static const u8 arm_cc[2][3] = {
                {3, 0, 9}, // DA: B(LO), E(EQ), BE(LS)
                {2, 1, 8}, // DB: NB(HS), NE(NE), NBE(HI)
            };
            skip_move = tr_cc;
            b_cond(arm_cc[esc == 3][reg] ^ 1, 0);
        } else {
            logic_sh(0, 2, 0, S0, R_PF, R_PF, 1, 4);
            ubfx(0, S0, S0, 0, 4);
            movimm(S1, 0x9669);
            var_shift(0, 1, S1, S1, S0);
            skip_move = tr_cc;
            tbz(esc == 3 ? 1 : 0, S1, 0, 0);
        }

        // Move taken: copy fp_d[src]->fp_d[top] if src fp_d valid, else mm/fp_exp[src]->[top].
        var_shift(0, 1, S0, S5, S4);
        u32 *use_80 = tr_cc;
        tbz(0, S0, 0, 0);

        add_reg(1, 0, 0, S1, CTX, S4, 3);
        ldst(1, 8, S0, (Addr){.base = S1, .imm = CTX_FP_D_OFFSET});
        add_reg(1, 0, 0, S1, CTX, S2, 3);
        ldst(0, 8, S0, (Addr){.base = S1, .imm = CTX_FP_D_OFFSET});
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, S2);
        logic_reg(0, 1, 0, S5, S5, S1);
        ldst(0, 1, S5, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
        u32 *copy_done = tr_cc;
        b_rel(0);

        *use_80 |= (u32)(tr_cc - use_80) << 5;
        add_reg(1, 0, 0, S1, CTX, S4, 3);
        ldst(1, 8, S0, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S1, CTX, S2, 3);
        ldst(0, 8, S0, (Addr){.base = S1, .imm = offsetof(EngineCtx, mm)});
        add_reg(1, 0, 0, S1, CTX, S4, 1);
        ldst(1, 2, S0, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
        add_reg(1, 0, 0, S1, CTX, S2, 1);
        ldst(0, 2, S0, (Addr){.base = S1, .imm = offsetof(EngineCtx, fp_exp)});
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, S2);
        movimm(S0, 1u << 15);
        logic_reg(0, 1, 0, S1, S1, S0);
        logic_reg(0, 0, 1, S5, S5, S1);
        ldst(0, 4, S5, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});

        *copy_done |= (u32)(tr_cc - copy_done);
        *skip_move |= (u32)(tr_cc - skip_move) << 5;
    }

    if (tr_x87_mode == X87_MODE_ACCURATE)
        emit_x87_meta(in, false);
    bfi(0, S3, XZR, 25, 1); // clear C1
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    u32 *done = tr_cc;
    b_rel(0);
    for (int i = 0; i < nslow; i++)
        *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    call_monitor(in);
    *done |= (u32)(tr_cc - done);
    return true;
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
        if ((tr_x87_stubs_mask & 0x200000u) && in->sub == 5 && ((in->opc >> 3) & 7) == 0) { // ffree st(i)
            emit_x87_stub_call(in, STUB_OFF_X87_MISC, true, (in->opc & 7u) << 3);
            return;
        }
        if ((tr_x87_stubs_mask & 0x200000u) && in->sub == 1 && in->opc == 0xE4) { // ftst
            emit_x87_stub_call(in, STUB_OFF_X87_MISC, true, 1u);
            return;
        }
        if (tr_x87_mode >= X87_MODE_BALANCED && (tr_x87_stubs_mask & 0x200000u) && in->sub == 1 && in->opc >= 0xE9 && in->opc <= 0xED) { // fld* constants
            emit_x87_stub_call(in, STUB_OFF_X87_MISC, true, (u32)(in->opc - 0xE9) + 2u);
            return;
        }
        if (tr_x87_mode >= X87_MODE_BALANCED && (tr_x87_stubs_mask & 0x400000u) && in->sub == 1) {
            u64 off = 0;
            switch (in->opc) {
                case 0xF0: off = STUB_OFF_X87_F2XM1; break;
                case 0xF1: off = STUB_OFF_X87_FYL2X; break;
                case 0xF2: off = STUB_OFF_X87_FPTAN; break;
                case 0xF3: off = STUB_OFF_X87_FPATAN; break;
                case 0xF9: off = STUB_OFF_X87_FYL2XP1; break;
                case 0xFB: off = STUB_OFF_X87_FSINCOS; break;
                case 0xFD: off = STUB_OFF_X87_FSCALE; break;
                case 0xFE: off = STUB_OFF_X87_FSIN; break;
                case 0xFF: off = STUB_OFF_X87_FCOS; break;
                default: break;
            }
            if (off) {
                emit_x87_stub_call(in, off, true, 0);
                return;
            }
        }
        if ((tr_x87_stubs_mask & 0x80000u) && (in->sub == 3 || in->sub == 7) && (((in->opc >> 3) & 7) == 5 || ((in->opc >> 3) & 7) == 6)) { // fcomi/fucomi/fcomip/fucomip
            emit_x87_stub_call(in, STUB_OFF_X87_FCOMI, true, (in->sub == 7 ? 1u : 0u) | ((in->opc & 7u) << 2));
            return;
        }
        if ((tr_hybrid || tr_x87_stubs_mask) && emit_x87_fcmov(in))
            return;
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
    if (in->sub == 7 && (reg == 1 || reg == 2 || reg == 3) && (tr_x87_stubs_mask & 0x40000u)) { // fisttp/fist/fistp m16
        u32 arg = 4u | (reg != 2 ? 1u : 0u) | (reg == 1 ? 2u : 0u);
        emit_x87_stub_call(in, STUB_OFF_X87_FIST32, true, arg);
        ldst(0, 2, S0, a);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        return;
    }
    if (((in->sub == 7 && reg == 7) || (in->sub == 5 && reg == 1)) && (tr_x87_stubs_mask & 0x40000u)) { // fistp/fisttp m64
        u32 arg = 1u | (in->sub == 5 ? 2u : 0u);
        emit_x87_stub_call(in, STUB_OFF_X87_FIST64, true, arg);
        ldst(0, 8, S0, a);
        ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
        return;
    }
    if (in->sub == 7 && (reg == 0 || reg == 5) && (tr_x87_stubs_mask & 0x100000u)) { // fild m16/m64
        emit_x87_stub_call(in, STUB_OFF_X87_FILD_EX, true, reg == 5 ? 1u : 0u);
        return;
    }
    if (in->sub == 5 && reg == 7 && (tr_x87_stubs_mask & 0x400u)) { // fnstsw m16 (DD /7)
        emit_x87_stub_call(in, STUB_OFF_X87_FNSTSW, false, 0);
        ldst(0, 2, S0, a);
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
    TK_INT,
    TK_FLD_M32,
    TK_FLD_M64,
    TK_FILD_M32,
    TK_FILD_M16,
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
    if (tr_x87_mode >= X87_MODE_BALANCED && esc == 1 && m >= 0xE9 && m <= 0xED) {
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
    return kind == TK_FNSTSW_AX;
}

static bool turbo_touches_mem(u8 kind) {
    return kind == TK_FLD_M32 || kind == TK_FLD_M64 || kind == TK_FILD_M32 || kind == TK_FILD_M16 ||
           kind == TK_ARITH_MEM || kind == TK_CMP_MEM || kind == TK_STORE_MEM;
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

// Compute 4-bit FP outcome mask (bit 0=GT, bit 1=LT, bit 2=EQ, bit 3=UN) and ARM64 fcmp cond.
// Returns true iff the sequence is a valid non-degenerate fcom+fnstsw+(test ah|sahf)+jcc fusion.
static bool match_x87_cmp_jcc_tail(const Insn *in_mid, const Insn *in_jcc,
                                     bool *is_sahf_out, u8 *mask_out, int *arm_cc_out) {
    if (in_jcc->op != OP_JCC)
        return false;
    bool is_sahf = false;
    u8 mask = 0;
    u8 cc = in_jcc->cc;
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
            bool c0 = (v & 1u) != 0;
            bool c2 = (v & 4u) != 0;
            bool c3 = (v & 0x40u) != 0;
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
    if (fp_mask == 0 || fp_mask == 0xF)
        return false;

    static const signed char fp_to_arm[16] = {
        -1, 12, 4, -2, 0, 10, 9, 7, 6, 8, 11, 1, -3, 5, 13, -1
    };
    int arm_cc = fp_to_arm[fp_mask];
    if (arm_cc == -1)
        return false;

    *is_sahf_out = is_sahf;
    *mask_out = mask;
    *arm_cc_out = arm_cc;
    return true;
}

// A5: Macro-fuse `fldcw [mem1]; fist/fistp [mem2]; fldcw [mem3]` when `mem1` sets RC=3 (truncate)
// with all exceptions masked and `mem3` restores the unchanged `c->fcw` without overlapping `mem2`.
int emit_x87_fldcw_fist_bracket(const Insn *list, int start_idx, int count) {
    if (start_idx + 2 >= count || !tr_can_add_pending())
        return 0;
    const Insn *in1 = &list[start_idx];
    const Insn *in2 = &list[start_idx + 1];
    const Insn *in3 = &list[start_idx + 2];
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
        store_sz = 4;
        pop = (reg2 == 3);
        max_exp = 0x41E;
    } else if (in2->sub == 7 && (reg2 == 2 || reg2 == 3)) {
        store_sz = 2;
        pop = (reg2 == 3);
        max_exp = 0x40E;
    } else if (in2->sub == 7 && reg2 == 7) {
        store_sz = 8;
        pop = true;
        max_exp = 0x43E;
    } else {
        return 0;
    }

    u32 *slow[10];
    int nslow = 0;
    // Guard CR0.EM/TS == 0, FSW.ES == 0, and current FCW all masked before touching any guest memory.
    ldst(1, 4, S5, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
    slow[nslow++] = tr_cc;
    tbz(0, S5, 8, 0);

    // 1. Load cw1 and require all exceptions masked + RC == 3 (truncate).
    int r1 = addr_reg(in1);
    ldst(1, 2, S0, (Addr){.base = r1});
    movimm(S4, 0x0C3F);
    logic_reg(0, 0, 0, S0, S0, S4);
    logic_reg(0, 2, 0, S0, S0, S4);
    slow[nslow++] = tr_cc;
    cbz(1, 0, S0, 0);

    // 2. Check ST(0) non-empty and fp_d[top] valid, then check biased double exp < max_exp.
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
    ubfx(0, S2, S3, 0, 3);
    emit_x87_check_tag(S2, false, slow, &nslow); // S1 = tag bit << 8
    var_shift(0, 1, S0, S5, S2);
    slow[nslow++] = tr_cc;
    tbz(0, S0, 0, 0);
    add_reg(1, 0, 0, S5, CTX, S2, 3);
    ldst(1, 8, S0, (Addr){.base = S5, .imm = CTX_FP_D_OFFSET});
    ubfx(1, S4, S0, 52, 11);
    movimm(S5, max_exp);
    add_reg(0, 1, 0, S4, S4, S5, 0);
    slow[nslow++] = tr_cc;
    tbz(0, S4, 31, 0);
    E(0x9E670000u | (u32)S0 << 5 | (u32)V_S0); // fmov d24, x16

    // 3. Load cw3 and verify cw3 == c->fcw. Keep addr3 in S1 (x17).
    int r3 = addr_reg(in3);
    if (r3 != S1)
        mov_reg(1, S1, r3);
    ldst(1, 2, S0, (Addr){.base = S1});
    ldst(1, 2, S4, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fcw)});
    logic_reg(0, 2, 0, S0, S0, S4);
    slow[nslow++] = tr_cc;
    cbz(1, 0, S0, 0);

    // 4. Compute addr2 into AD (x20) and verify [addr2, addr2 + store_sz) does not overlap [addr3, addr3 + 2).
    int r2 = addr_reg(in2);
    if (r2 != AD)
        mov_reg(1, AD, r2);
    add_reg(1, 1, 0, S4, S1, AD, 0);
    add_imm(1, 0, 0, S4, S4, 1);
    lsr_imm(1, S0, S4, 4);
    u32 *no_ov = tr_cc;
    cbz(1, 1, S0, 0);
    add_imm(0, 1, 0, S4, S4, (u32)(store_sz + 1));
    slow[nslow++] = tr_cc;
    tbz(1, S4, 31, 0);
    *no_ov |= (u32)(tr_cc - no_ov) << 5;

    // 5. Convert with fcvtzs, compute PE (C1 is always 0 under RC=3), store mem2, then commit fp_top.
    E(0x9E780000u | (u32)V_S0 << 5 | (u32)S0); // fcvtzs x16, d24
    bfi(0, S3, XZR, 25, 1);                    // clear C1
    E(0x9E620000u | (u32)S0 << 5 | (u32)V_S1); // scvtf d25, x16
    E(0x5E60E400u | (u32)V_S0 << 16 | (u32)V_S1 << 5 | (u32)V_S2); // fcmeq d26, d25, d24
    E(0x9E660000u | (u32)V_S2 << 5 | (u32)S4); // fmov x24, d26
    u32 *exact = tr_cc;
    cbz(1, 1, S4, 0);
    movimm(S4, 1u << 21);
    logic_reg(0, 1, 0, S3, S3, S4); // FE_PE
    *exact |= (u32)(tr_cc - exact) << 5;

    ldst(0, store_sz, S0, (Addr){.base = AD});
    if (pop) {
        movimm(S1, 1);
        var_shift(0, 0, S1, S1, S2);
        lsl_imm(0, S1, S1, 8);
        logic_reg(0, 0, 1, S3, S3, S1);
        add_imm(0, 0, 0, S2, S2, 1);
        bfi(0, S3, S2, 0, 3);
    }
    ldst(0, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});

    u32 *done = tr_cc;
    b_rel(0);
    for (int i = 0; i < nslow; i++)
        *slow[i] |= (u32)(tr_cc - slow[i]) << 5;
    emit_x87(in1);
    tr_add_pending(tr_cc, in1->next, SVC_DIRECT, 1);
    b_rel(0);
    *done |= (u32)(tr_cc - done);
    return 3;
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
    int int_streak = 0, int_total = 0, trans_count = 0;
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
        if (t.kind == TK_FLD_M32 || t.kind == TK_FLD_M64 || t.kind == TK_FILD_M32 ||
            t.kind == TK_FILD_M16 || t.kind == TK_ARITH_MEM || t.kind == TK_CMP_MEM)
            seen_mem_load = true;
        if (t.kind == TK_STORE_MEM)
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
                case TK_FLD_M32: case TK_FLD_M64: case TK_FILD_M32: case TK_FILD_M16:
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

    // 1. Entry guard (never modifies NZCV; leaves x22=entry_top, w23=fp_top, w29=x87_fast).
    u32 *slow_b[32];
    int nslow = 0;
    ldst(1, 4, S5, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
    if (fast_mode) {
        slow_b[nslow++] = tr_cc;
        tbz(0, S5, 15, 0);
    } else {
        slow_b[nslow++] = tr_cc;
        tbz(0, S5, need_store32 ? 12 : 9, 0);
        if (need_hybrid_f64 && !need_store32) {
            slow_b[nslow++] = tr_cc;
            tbz(0, S5, 13, 0);
        }
    }
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, fp_top)});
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
            int chk_reg = S0;
            if (!fast_mode) {
                logic_reg(0, 0, 0, S1, S0, S5);
                chk_reg = S1;
            }
            if ((read_entry & (read_entry - 1)) == 0) {
                slow_b[nslow++] = tr_cc;
                tbz(0, chk_reg, __builtin_ctz(read_entry), 0);
            } else {
                movimm(S4, read_entry);
                logic_reg(0, 0, 1, S4, S4, chk_reg);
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
                vldst(2, true, V_S0, a);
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
                vldst(3, true, reg_of[emit_top], a);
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
                    vldst(3, true, V_S1, a);
                } else {
                    vldst(2, true, V_S0, a);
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
                    vldst(3, true, V_S1, a);
                } else {
                    vldst(2, true, V_S0, a);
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
                    vldst(3, false, src_d, a);
                } else {
                    v_fcvt_d_to_s(V_S0, src_d);
                    vldst(2, false, V_S0, a);
                }
                region_mutated = true;
                if (t.pop) {
                    turbo_free_slot(reg_of, &free_regs, emit_top);
                    emit_top = (emit_top + 1) & 7;
                }
                c1_dirty = true;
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
                bl_abs(STUB(PRIV_VA + OFF_STUBS + trans_stubs[t.trans_op]));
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

    // 4. Commit live dirty fp_d[], x87_fast[7:0], and fp_top AFTER all possible faulting accesses, specialized for TOP == 0.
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
            ldst(0, 1, S1, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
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
                bl_abs(STUB(tr_stub_sahf));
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
        if (fast_mode) {
            logic_sh(0, 1, 0, S0, S0, S0, 0, 8);
            var_shift(0, 1, S0, S0, S2); // bit k is occ(k)
            if (read_entry) {
                if ((read_entry & (read_entry - 1)) == 0) {
                    slow_b[nslow++] = tr_cc;
                    tbz(0, S0, __builtin_ctz(read_entry), 0);
                } else {
                    movimm(S4, read_entry);
                    logic_reg(0, 0, 1, S4, S4, S0);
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
        } else {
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
            ldst(0, 1, S1, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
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
        *slow_b[i] |= (u32)(tr_cc - slow_b[i]) << 5;
    emit_x87(&list[start_idx]);
    tr_add_pending(tr_cc, list[start_idx].next, SVC_DIRECT, 1);
    b_rel(0);
    *done |= (u32)(tr_cc - done);
    return consumed;
}

// fxsave and fxrstor without the monitor, which costs them a round trip each at every context switch. All they move is
// in reach here: the x87 state in the context, FPSR and FPCR, the vector registers, and the image through its own
// address, which the caller has probed at both ends. A save onto a frame holding page tables still goes to TCG, as when
// the monitor wrote the image past the store traps: the caller's probes are sttr, which the monitor takes for that. On a
// device no access here decodes, so that goes to TCG too. The monitor keeps what needs it: #NM, lazy fp_d[] shadows
// (x87_fast[7:0]), the CR4 and EFER settings it leaves to QEMU, and an MXCSR image it must refuse. S0: the image.
// Returns the branch over the monitor call, for the caller to land.
u32 *emit_fx_inline(bool save, bool wide) {
    enum { MRS_FPSR = 0xD53B4420u, MSR_FPSR = 0xD51B4420u, MSR_FPCR = 0xD51B4400u, STP = 0xA9000000u, LDP = 0xA9400000u, STR_Q = 0x3D800000u, LDR_Q = 0x3DC00000u };
    Addr state = {.base = CTX, .imm = offsetof(EngineCtx, fp_top)}; // top, tags, fsw, fcw and fop: eight bytes together
    Addr fip = {.base = CTX, .imm = offsetof(EngineCtx, fip)}, fdp = {.base = CTX, .imm = offsetof(EngineCtx, fdp)};
    Addr fcs = {.base = CTX, .imm = offsetof(EngineCtx, fcs)}, fds = {.base = CTX, .imm = offsetof(EngineCtx, fds)};
    Addr mxcsr = {.base = CTX, .imm = offsetof(EngineCtx, mxcsr)};
    _Static_assert(offsetof(EngineCtx, fp_tags) == offsetof(EngineCtx, fp_top) + 1 && offsetof(EngineCtx, fsw) == offsetof(EngineCtx, fp_top) + 2 &&
                       offsetof(EngineCtx, fcw) == offsetof(EngineCtx, fp_top) + 4 && offsetof(EngineCtx, fop) == offsetof(EngineCtx, fp_top) + 6,
                   "emit_fx_inline moves these as one word");
    u32 *slow[6];
    unsigned slows = 0;
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr0)});
    ubfx(1, S1, S1, 2, 2); // EM, TS
    slow[slows++] = tr_cc;
    cbz(1, 1, S1, 0);
    if (tr_hybrid) {
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, cr4)});
        slow[slows++] = tr_cc;
        tbz(0, S1, 9, 0); // OSFXSR
        ldst(1, 8, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, efer)});
        slow[slows++] = tr_cc;
        tbz(1, S1, 14, 0); // FFXSR
    }
    if (save) {
        // Defer to SVC_FXSAVE -> x87_flush_d() if any slot has an unflushed IEEE-double shadow in fp_d[].
        ldst(1, 1, S1, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
        slow[slows++] = tr_cc;
        cbz(1, 0, S1, 0);
        ldst(1, 8, S3, state);
        ubfx(1, S1, S3, 32, 16); // fcw
        ubfx(1, S2, S3, 16, 16); // fsw, its TOP bits clear
        ubfx(1, S4, S3, 0, 3);
        logic_sh(1, 1, 0, S2, S2, S4, 0, 11);
        logic_sh(1, 1, 0, S1, S1, S2, 0, 16);
        ubfx(1, S2, S3, 8, 8); // the abridged tags
        logic_sh(1, 1, 0, S1, S1, S2, 0, 32);
        lsr_imm(1, S2, S3, 48); // fop
        logic_sh(1, 1, 0, S1, S1, S2, 0, 48);
        ldst(1, wide ? 8 : 4, S2, fip);
        if (!wide) {
            ldst(1, 2, S5, fcs);
            logic_sh(1, 1, 0, S2, S2, S5, 0, 32);
        }
        E(STP | S2 << 10 | S0 << 5 | S1);
        ldst(1, wide ? 8 : 4, S1, fdp);
        if (!wide) {
            ldst(1, 2, S5, fds);
            logic_sh(1, 1, 0, S1, S1, S5, 0, 32);
        }
        ldst(1, 4, S2, mxcsr); // the control bits; the flags are FPSR's IOC DZC OFC UFC IXC, and IDC at bit 7
        E(MRS_FPSR | S5);
        ubfx(0, AD, S5, 0, 1);
        logic_reg(0, 1, 0, S2, S2, AD);
        ubfx(0, AD, S5, 1, 4);
        logic_sh(0, 1, 0, S2, S2, AD, 0, 2);
        ubfx(0, AD, S5, 7, 1);
        logic_sh(0, 1, 0, S2, S2, AD, 0, 1);
        movimm(AD, 0xFFFFULL << 32); // MXCSR_MASK
        logic_reg(1, 1, 0, S2, S2, AD);
        E(STP | 2u << 15 | S2 << 10 | S0 << 5 | S1);
    } else {
        ldst(1, 4, S1, (Addr){.base = S0, .imm = 24});
        lsr_imm(0, S3, S1, 16);
        slow[slows++] = tr_cc;
        cbz(1, 0, S3, 0); // reserved MXCSR bits: #GP
        if (!tr_hybrid) {
            movimm(S3, 0x1F80);
            logic_reg(0, 0, 1, S3, S3, S1);
            slow[slows++] = tr_cc;
            cbz(1, 0, S3, 0); // an unmasked exception could not trap: the monitor stops
        }
        E(LDP | S4 << 10 | S0 << 5 | S3);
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
    // ST(i) is physical register (TOP + i) & 7. Its slot in the image: the significand, the sign and exponent, six bytes of zero.
    int top = save ? S4 : S2, mm = S3, exp = save ? S2 : S4;
    movimm(mm, offsetof(EngineCtx, mm));
    add_reg(1, 0, 0, mm, CTX, mm, 0);
    add_imm(1, 0, 0, exp, mm, offsetof(EngineCtx, fp_exp) - offsetof(EngineCtx, mm));
    for (u32 i = 0; i < 8; i++) {
        Addr m = {.base = mm, .index = top, .shift = 1, .reg_form = true}, e = {.base = exp, .index = top, .shift = 1, .reg_form = true};
        if (save) {
            ldst(1, 8, S1, m);
            ldst(1, 2, S5, e);
            E(STP | (4 + 2 * i) << 15 | S5 << 10 | S0 << 5 | S1);
        } else {
            E(LDP | (4 + 2 * i) << 15 | AD << 10 | S0 << 5 | S5);
            ldst(0, 8, S5, m);
            ldst(0, 2, AD, e);
        }
        if (i < 7) {
            add_imm(0, 0, 0, top, top, 1);
            ubfx(0, top, top, 0, 3);
        }
    }
    for (u32 i = 0; i < 16; i++)
        E((save ? STR_Q : LDR_Q) | (10 + i) << 10 | S0 << 5 | i);
    if (!save) { // as the monitor's mxcsr_apply: FIZ from DAZ, FZ, RMode with RC's two bits the other way round, always AH and NEP
        movimm(S4, 6);
        ubfx(0, AD, S1, 6, 1);
        logic_reg(0, 1, 0, S4, S4, AD);
        ubfx(0, AD, S1, 15, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 24);
        ubfx(0, AD, S1, 13, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 23);
        ubfx(0, AD, S1, 14, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 22);
        E(MSR_FPCR | S4);
        ubfx(0, S4, S1, 0, 1);
        ubfx(0, AD, S1, 2, 4);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 1);
        ubfx(0, AD, S1, 1, 1);
        logic_sh(0, 1, 0, S4, S4, AD, 0, 7);
        E(MSR_FPSR | S4);
        lsr_imm(0, S4, S1, 6);
        lsl_imm(0, S4, S4, 6);
        ldst(0, 4, S4, mxcsr);
        // Clear lazy fp_d[] shadows and pre-checked fast flags so the next x87 op reflects restored state.
        ldst(0, 4, XZR, (Addr){.base = CTX, .imm = CTX_X87_FAST_OFFSET});
    }
    u32 *done = tr_cc;
    b_rel(0);
    for (unsigned i = 0; i < slows; i++)
        x87_land(slow[i]);
    return done;
}
