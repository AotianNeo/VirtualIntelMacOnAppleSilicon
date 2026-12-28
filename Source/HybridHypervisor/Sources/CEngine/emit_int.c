// Integer x86-64 to AArch64 emitters. Rule for every emitter: nothing guest-visible (registers, NZCV, lazy PF/AF) changes
// before the instruction's last access that can fault, so any data abort is precise at the x86 instruction start.
#include <stddef.h>
#include "tr_internal.h"

// ---- basics ----
void movimm(int rd, u64 v) {
    int zeros = 0, ones = 0;
    for (int i = 0; i < 4; i++) {
        u32 h = (v >> (i * 16)) & 0xffff;
        zeros += h == 0;
        ones += h == 0xffff;
    }
    if (zeros == 4) {
        mov_reg(1, rd, XZR);
        return;
    }
    if (zeros < 3 && ones < 3) {
        u32 enc;
        if (logimm(v, 1, &enc)) {
            E(0xB2000000u | enc | XZR << 5 | rd); // orr x_rd, xzr, #bitmask
            return;
        }
    }
    bool inv = ones > zeros, first = true;
    for (int i = 0; i < 4; i++) {
        u32 h = (v >> (i * 16)) & 0xffff;
        if (h == (inv ? 0xffffu : 0))
            continue;
        if (first)
            E((inv ? 0x92800000u : 0xD2800000u) | i << 21 | (inv ? ~h & 0xffff : h) << 5 | rd);
        else
            E(0xF2800000u | i << 21 | h << 5 | rd);
        first = false;
    }
    if (first)
        E(0x92800000u | rd); // all ones
}

bool logimm(u64 v, int sf, u32 *out) {
    if (!sf)
        v = (v & 0xffffffffULL) | (v << 32);
    if (v == 0 || v == ~0ULL)
        return false;
    int size = 64;
    while (size > 2) {
        int half = size / 2;
        u64 mask = (1ULL << half) - 1;
        if ((v & mask) != ((v >> half) & mask))
            break;
        size = half;
    }
    u64 mask = size == 64 ? ~0ULL : (1ULL << size) - 1, elt = v & mask;
    for (int r = 0; r < size; r++) {
        u64 rot = r ? ((elt >> r) | (elt << (size - r))) & mask : elt;
        if ((rot & (rot + 1)) == 0) {
            int ones = __builtin_popcountll(rot), immr = (size - r) % size;
            int imms = ((~(size * 2 - 1)) & 0x3f) | (ones - 1);
            *out = (size == 64) << 22 | immr << 16 | imms << 10;
            return true;
        }
    }
    return false;
}

static void and_imm_w(int rd, int rn, u32 imm) { // imm must encode
    u32 enc;
    logimm(imm, 0, &enc);
    E(0x12000000u | enc | rn << 5 | rd);
}

static void and_imm_x(int rd, int rn, u64 imm) { // imm must encode
    u32 enc;
    logimm(imm, 1, &enc);
    E(0x92000000u | enc | rn << 5 | rd);
}

void tr_ad_cache_forget(void) {
    tr_ad_page = ~0ULL;
}

int addr_reg(const Insn *in) {
    tr_ad_cache_forget();
    int cur = XZR;
    int segr = in->seg == 1 ? R_FS : in->seg == 2 ? R_GS : -1;
    int sf = !tr_compat; // 32-bit code's sums wrap at 4 GB, and its registers already have clear top halves
    if (in->riprel) {
        tr_emit_movimm_gva(AD, in->next + in->disp, false);
        cur = AD;
    } else {
        if (!in->no_base)
            cur = in->base;
        if (!in->no_index) {
            add_reg(sf, 0, 0, AD, cur, in->index, in->scale);
            cur = AD;
        }
        if (in->disp) {
            if (in->disp > 0 && in->disp < 4096 && cur != XZR)
                add_imm(sf, 0, 0, AD, cur, (u32)in->disp);
            else if (in->disp < 0 && in->disp > -4096 && cur != XZR)
                add_imm(sf, 1, 0, AD, cur, (u32)-in->disp);
            else if (in->disp > 0 && !(in->disp & 0xfffLL) && (in->disp >> 12) < 4096 && cur != XZR)
                add_imm_lsl12(sf, 0, 0, AD, cur, (u32)(in->disp >> 12));
            else if (in->disp < 0 && !((-in->disp) & 0xfffLL) && ((-in->disp) >> 12) < 4096 && cur != XZR)
                add_imm_lsl12(sf, 1, 0, AD, cur, (u32)((-in->disp) >> 12));
            else if (cur == XZR)
                movimm(AD, tr_compat ? (u32)in->disp : (u64)in->disp);
            else {
                movimm(S4, (u64)in->disp);
                add_reg(sf, 0, 0, AD, cur, S4, 0);
            }
            cur = AD;
        }
    }
    if (in->addr16) {
        ubfx(0, AD, cur, 0, 16);
        cur = AD;
    } else if (in->addr32 && !tr_compat) {
        mov_reg(0, AD, cur);
        cur = AD;
    }
    if (segr >= 0) {
        add_reg(sf, 0, 0, AD, cur, segr, 0);
        cur = AD;
    }
    if (cur == XZR) { // address 0: x31 as a base would be SP
        mov_reg(1, AD, XZR);
        cur = AD;
    }
    return cur;
}

static inline bool disp_fits_arm_imm(i64 disp, int access) {
    u32 s = log2sz(access);
    return (disp >= 0 && !(disp & (access - 1)) && (disp >> s) < 4096) ||
           (disp >= -256 && disp < 256);
}

Addr addr_prepare(const Insn *in, int access) {
    Addr a = {0};
    int segr = in->seg == 1 ? R_FS : in->seg == 2 ? R_GS : -1;
    bool riprel_cache_op = in->op == OP_SSE || in->op == OP_EXT ||
                           (tr_opt_peep && (in->op == OP_MOV || in->op == OP_ALU || in->op == OP_MOVZX ||
                                            in->op == OP_MOVSX || in->op == OP_INCDEC || in->op == OP_CMOV ||
                                            in->op == OP_SETCC));
    if (riprel_cache_op && in->riprel && segr < 0 && !in->addr32 && !in->addr16 && !tr_compat) {
        u64 target = in->next + (u64)in->disp;
        u64 pg = target & ~0xfffULL;
        u32 off = (u32)(target & 0xfffULL);
        if ((off & (u32)(access - 1)) == 0 || off < 256) {
            if (pg != tr_ad_page) {
                tr_emit_movimm_gva(AD, pg, false);
                tr_ad_page = pg;
            }
            a.base = AD;
            a.imm = (i64)off;
            return a;
        }
        a.base = addr_reg(in);
        return a;
    }
    if (in->addr32 || in->riprel) {
        // 32-bit Legacy / Compat fast addressing: fold ARM-immediate offsets, 32-bit [disp32] page base caching,
        // and indexed [base + index<<scale] directly into ARM64 load/store instructions. Stage-1 unmapped >= 4 GiB
        // space traps any 4 GiB wrap and falls back to tr_single_step + addr_reg.
        if (tr_compat && !in->addr16 && !in->riprel && !tr_single_step) {
            if (segr >= 0) {
                if (in->no_base && in->no_index && in->disp >= 0 && disp_fits_arm_imm(in->disp, access)) {
                    a.base = segr;
                    a.imm = in->disp;
                    return a;
                }
                if (!in->no_base && in->no_index && disp_fits_arm_imm(in->disp, access)) {
                    tr_ad_page = ~0ULL;
                    add_reg(0, 0, 0, AD, in->base, segr, 0);
                    a.base = AD;
                    a.imm = in->disp;
                    return a;
                }
                a.base = addr_reg(in);
                return a;
            }
            if (in->no_base && in->no_index) {
                u64 target = (u32)in->disp;
                u64 pg = target & ~0xfffULL;
                u32 off = (u32)(target & 0xfffULL);
                if (tr_opt_peep && ((off & (u32)(access - 1)) == 0 || off < 256)) {
                    if (pg != tr_ad_page) {
                        movimm(AD, pg);
                        tr_ad_page = pg;
                    }
                    a.base = AD;
                    a.imm = (i64)off;
                    return a;
                }
                a.base = addr_reg(in);
                return a;
            }
            if (in->no_base) {
                if (disp_fits_arm_imm(in->disp, access)) {
                    tr_ad_page = ~0ULL;
                    add_reg(0, 0, 0, AD, XZR, in->index, in->scale);
                    a.base = AD;
                    a.imm = in->disp;
                    return a;
                }
                a.base = addr_reg(in);
                return a;
            }
            if (in->no_index) {
                if (disp_fits_arm_imm(in->disp, access)) {
                    a.base = in->base;
                    a.imm = in->disp;
                    return a;
                }
                a.base = addr_reg(in);
                return a;
            }
            if (disp_fits_arm_imm(in->disp, access)) {
                tr_ad_page = ~0ULL;
                add_reg(0, 0, 0, AD, in->base, in->index, in->scale);
                a.base = AD;
                a.imm = in->disp;
                return a;
            }
        }
        a.base = addr_reg(in);
        return a;
    }
    if (segr >= 0) {
        if (in->no_base && in->no_index) {
            a.base = segr;
            a.imm = in->disp;
            return a;
        }
        if (in->no_index) {
            tr_ad_page = ~0ULL;
            add_reg(1, 0, 0, AD, in->base, segr, 0);
            a.base = AD;
            a.imm = in->disp;
            return a;
        }
        a.base = addr_reg(in);
        return a;
    }
    if (in->no_base && in->no_index) {
        tr_ad_page = ~0ULL;
        movimm(AD, (u64)in->disp);
        a.base = AD;
        return a;
    }
    if (in->no_base) {
        tr_ad_page = ~0ULL;
        add_reg(1, 0, 0, AD, XZR, in->index, in->scale);
        a.base = AD;
        a.imm = in->disp;
        return a;
    }
    if (in->no_index) {
        a.base = in->base;
        a.imm = in->disp;
        return a;
    }
    if (!in->disp && (in->scale == 0 || in->scale == log2sz(access))) {
        a.base = in->base;
        a.index = in->index;
        a.shift = in->scale;
        a.reg_form = true;
        return a;
    }
    tr_ad_page = ~0ULL;
    add_reg(1, 0, 0, AD, in->base, in->index, in->scale);
    a.base = AD;
    a.imm = in->disp;
    return a;
}

void ldst(int opc, int sz, int rt, Addr a) {
    u32 s = log2sz(sz);
    if (a.reg_form) {
        u32 opt = (a.shift & 0x80) ? 6u : 3u;
        u32 sh = (a.shift & 7) ? 1u : 0u;
        E(s << 30 | 0x38200800u | opc << 22 | a.index << 16 | opt << 13 | sh << 12 | a.base << 5 | rt);
    } else if (a.imm >= 0 && !(a.imm & (sz - 1)) && (a.imm >> s) < 4096) {
        E(s << 30 | 0x39000000u | opc << 22 | (u32)(a.imm >> s) << 10 | a.base << 5 | rt);
    } else if (a.imm >= -256 && a.imm < 256) {
        E(s << 30 | 0x38000000u | opc << 22 | ((u32)a.imm & 0x1ff) << 12 | a.base << 5 | rt);
    } else {
        movimm(S4, (u64)a.imm);
        E(s << 30 | 0x38200800u | opc << 22 | S4 << 16 | 3u << 13 | a.base << 5 | rt);
    }
}

int gpr_read(int reg, int sz, bool high, int scratch) {
    if (sz == 1 && high) {
        ubfx(0, scratch, reg - 4, 8, 8);
        return scratch;
    }
    return reg;
}

void gpr_write(int reg, int sz, bool high, int src) {
    if (sz == 8) {
        if (reg != src)
            mov_reg(1, reg, src);
    } else if (sz == 4)
        mov_reg(0, reg, src);
    else if (sz == 2)
        bfi(1, reg, src, 0, 16);
    else if (high)
        bfi(1, reg - 4, src, 8, 8);
    else
        bfi(1, reg, src, 0, 8);
}

void emit_parity(int rd) {
    if (tr_has_isa_cssc) {
        ubfx(0, rd, R_PF, 0, 8);
        cnt(0, rd, rd);
        int one = rd == S5 ? S4 : S5;
        movimm(one, 1);
        logic_reg(0, 0, 1, rd, one, rd);
        return;
    }
    logic_sh(0, 2, 0, S5, R_PF, R_PF, 1, 4);
    and_imm_w(S5, S5, 0xf);
    movimm(rd, 0x9669);
    var_shift(0, 1, rd, rd, S5);
    and_imm_w(rd, rd, 1);
}

static void uext(int rd, int rn, int sz) { // zero-extend to the operand size
    if (sz == 8) {
        if (rd != rn)
            mov_reg(1, rd, rn);
    } else if (sz == 4)
        mov_reg(0, rd, rn);
    else
        ubfx(0, rd, rn, 0, sz * 8);
}
static void sext64(int rd, int rn, int sz) {
    if (sz == 8) {
        if (rd != rn)
            mov_reg(1, rd, rn);
    } else
        sbfx(1, rd, rn, 0, sz * 8);
}

static void bl_abs(u64 target) { bl_rel((int)((i64)(target - tr_cc_va(tr_cc)) / 4)); }

// Atomics. op: 0 add, 1 clr, 2 eor, 3 set; 8 is swp.
static void lse(int op, int sz, int rs, int rt, int rn) {
    u32 s = log2sz(sz);
    E(s << 30 | 0x38E00000u | (op & 7) << 12 | (op == 8 ? 0x8000u : 0) | rs << 16 | rn << 5 | rt);
}
static void casal(int sz, int rs, int rt, int rn) {
    E((u32)log2sz(sz) << 30 | 0x08E0FC00u | rs << 16 | rn << 5 | rt);
}

// ---- ALU ----
static void alu_value(int alu, int sz, int rd, int a, int b) {
    int sf = sz == 8;
    switch (alu) {
        case ALU_ADD:
            add_reg(sf, 0, 0, rd, a, b, 0);
            break;
        case ALU_SUB:
        case ALU_CMP:
            add_reg(sf, 1, 0, rd, a, b, 0);
            break;
        case ALU_AND:
        case ALU_TEST:
            logic_reg(sf, 0, 0, rd, a, b);
            break;
        case ALU_OR:
            logic_reg(sf, 1, 0, rd, a, b);
            break;
        case ALU_XOR:
            logic_reg(sf, 2, 0, rd, a, b);
            break;
        case ALU_ADC: // NZCV must survive: flags are computed after the store
            cset(S4, 3);
            add_reg(sf, 0, 0, rd, a, b, 0);
            add_reg(sf, 0, 0, rd, rd, S4, 0);
            break;
        case ALU_SBB:
            adc(sf, 1, 0, rd, a, b);
            break;
    }
}

// Sets flags for a op b; r holds the value (needed for PF and for or/xor). Uses S3, S4, S5, AD.
static void alu_flags(int alu, int sz, int live, int a, int b, int r) {
    if (!live)
        return;
    int sf = sz == 8, narrow = sz < 4, k = 32 - sz * 8;
    bool arith = alu == ALU_ADD || alu == ALU_SUB || alu == ALU_CMP || alu == ALU_ADC || alu == ALU_SBB;
    if (arith && (live & F_A))
        logic_reg(1, 2, 0, R_AF, a, b);
    if (alu == ALU_ADD || alu == ALU_SUB || alu == ALU_CMP) {
        bool sub = alu != ALU_ADD;
        if (narrow) {
            lsl_imm(0, S5, a, k);
            add_reg(0, sub, 1, XZR, S5, b, k);
        } else
            add_reg(sf, sub, 1, XZR, a, b, 0);
        if (!sub && (live & F_C))
            cfinv();
    } else if (alu == ALU_ADC || alu == ALU_SBB) {
        bool sub = alu == ALU_SBB;
        if (!narrow) {
            if (!sub)
                cfinv();
            adc(sf, sub, 1, XZR, a, b);
            if (!sub && (live & F_C))
                cfinv();
        } else {
            tr_ad_page = ~0ULL;
            cset(S4, 3); // CF. AD is free here: any store already happened, and a or b may be S3 (a high byte)
            sext64(S5, a, sz);
            sext64(AD, b, sz);
            add_reg(1, sub, 0, S5, S5, AD, 0);
            add_reg(1, sub, 0, S5, S5, S4, 0);
            if (sz == 1)
                setf8(S5);
            else
                setf16(S5);
            uext(S5, a, sz);
            uext(AD, b, sz);
            add_reg(1, sub, 0, S5, S5, AD, 0);
            add_reg(1, sub, 0, S5, S5, S4, 0);
            logic_reg(1, 1, 1, S5, XZR, S5); // canonical C is the inverse of carry or borrow
            rmif(S5, (sz * 8 - 1) & 63, 2);
        }
    } else { // logic: C=0 in x86 terms, V=0
        if (narrow) {
            if (alu == ALU_AND || alu == ALU_TEST) {
                lsl_imm(0, S5, a, k);
                logic_sh(0, 3, 0, XZR, S5, b, 0, k);
            } else if (!(live & (F_C | F_V))) {
                // FEAT_FlagM2 SETF8/SETF16: 1-instruction N/Z when C and V are dead (avoids LSL+TST and S5 clobber).
                if (sz == 1)
                    setf8(r);
                else
                    setf16(r);
            } else {
                lsl_imm(0, S5, r, k);
                logic_reg(0, 3, 0, XZR, S5, S5);
            }
        } else if (alu == ALU_AND || alu == ALU_TEST)
            logic_reg(sf, 3, 0, XZR, a, b);
        else
            logic_reg(sf, 3, 0, XZR, r, r);
        if (live & F_C)
            cfinv();
    }
    if (!arith && (live & F_A))
        mov_reg(0, R_AF, r);
    if ((live & F_P) && r != R_PF)
        mov_reg(0, R_PF, r);
}

static int imm_to(const Insn *in, int scratch) {
    u64 v = (u64)in->imm;
    if (in->sz == 4)
        v &= 0xffffffffULL;
    else if (in->sz == 2)
        v &= 0xffff;
    else if (in->sz == 1)
        v &= 0xff;
    if (!v)
        return XZR;
    // Materialize masks such as 0x00ffffff in one word. ORR from ZR
    // does not set flags, and the W form still zero-extends the result.
    if (v > 0xffff && tr_opt_peep) {
        u32 enc;
        int wide = v > 0xffffffffULL;
        if (logimm(v, wide, &enc)) {
            E(((u32)wide << 31) | 0x32000000u | enc | (XZR << 5) | scratch);
            return scratch;
        }
    }
    movimm(scratch, v);
    return scratch;
}

static void emit_ud(void) { svc(SVC_UD); }

// lock-prefixed ALU, memory destination. Value is computed without touching NZCV; flags follow the atomic.
static void emit_lock_alu(const Insn *in, int live) {
    int alu = in->sub, sz = in->sz;
    if (in->rm_reg || alu == ALU_CMP || alu == ALU_TEST) {
        emit_ud();
        return;
    }
    int src = in->has_imm ? imm_to(in, S1) : gpr_read(in->reg, sz, in->high_reg, S1);
    int addr = addr_reg(in);
    int r = S2;
    switch (alu) {
        case ALU_ADD:
            lse(0, sz, src, S0, addr);
            break;
        case ALU_SUB:
            add_reg(1, 1, 0, S3, XZR, src, 0);
            lse(0, sz, S3, S0, addr);
            break;
        case ALU_AND:
            logic_reg(1, 1, 1, S3, XZR, src);
            lse(1, sz, S3, S0, addr);
            break;
        case ALU_XOR:
            lse(2, sz, src, S0, addr);
            break;
        case ALU_OR:
            lse(3, sz, src, S0, addr);
            break;
        default: { // adc, sbb: compare and swap loop; C is read inside and NZCV stays put until the swap lands
            u32 *head = tr_cc;
            Addr a = {.base = addr};
            ldst(1, sz, S0, a);
            alu_value(alu, sz, r, S0, src);
            mov_reg(1, S3, S0);
            casal(sz, S3, r, addr);
            logic_reg(1, 2, 0, S3, S3, S0);
            cbz(1, 1, S3, (int)(head - tr_cc));
        }
    }
    if ((live & F_P) || alu == ALU_OR || alu == ALU_XOR) {
        if (alu != ALU_ADC && alu != ALU_SBB)
            alu_value(alu, sz, r, S0, src);
    }
    alu_flags(alu, sz, live, S0, src, r);
}

static void emit_alu(const Insn *in, int live) {
    if (in->lock) {
        emit_lock_alu(in, live);
        return;
    }
    int sz = in->sz, sf = sz == 8, alu = in->sub;
    bool narrow = sz < 4, wb = alu != ALU_CMP && alu != ALU_TEST;
    bool mem = !in->rm_reg;
    Addr a = {0};
    if (mem) {
        a = addr_prepare(in, sz);
        ldst(1, sz, S0, a);
    }
    int dst, src = XZR;
    bool use_imm = false;
    if (in->to_reg) {
        dst = gpr_read(in->reg, sz, in->high_reg, S3);
        src = mem ? S0 : gpr_read(in->rm, sz, in->high_rm, S1);
    } else {
        dst = mem ? S0 : gpr_read(in->rm, sz, in->high_rm, S3);
        if (in->has_imm)
            use_imm = true;
        else
            src = gpr_read(in->reg, sz, in->high_reg, S1);
    }
    bool dst_is_reg = in->to_reg || !mem;
    int dst_gpr = in->to_reg ? in->reg : in->rm;
    bool dst_high = in->to_reg ? in->high_reg : in->high_rm;

    // Fast path: narrow (8/16-bit) sbb r, r -> 2..4 ARM64 insns, zero AD clobber!
    if (narrow && alu == ALU_SBB && dst_is_reg && !mem && !use_imm && !dst_high &&
        !in->high_reg && !in->high_rm && dst_gpr == src) {
        if (live & F_A)
            mov_reg(1, R_AF, XZR);
        if (live & F_NZCV)
            adc(0, 1, 1, S2, XZR, XZR); // sbcs wS2, wzr, wzr (exact N,Z,C,V and wS2 = -CF)
        else
            adc(0, 1, 0, S2, XZR, XZR); // sbc wS2, wzr, wzr
        if (live & (F_P | F_A))
            mov_reg(0, R_PF, S2);
        bfi(1, dst_gpr, S2, 0, sz * 8);
        return;
    }

    // Fast path: 32/64-bit, no store. One flag-setting ALU instruction.
    if (!narrow && (dst_is_reg || !wb)) {
        int rd = !wb ? XZR : dst_gpr;
        bool sets = live != 0;
        bool arith = alu == ALU_ADD || alu == ALU_SUB || alu == ALU_CMP;
        i64 imm = (u64)in->imm;
        if (sz == 4)
            imm &= 0xffffffffLL;
        if (use_imm && arith) {
            bool sub = alu != ALU_ADD;
            i64 simm = sz == 4 ? (i64)(int32_t)imm : imm;
            u32 imm12 = 0;
            int sh12 = 0;
            bool ok = false, flip_sub = false;
            if (imm >= 0 && imm < 4096) {
                imm12 = (u32)imm;
                ok = true;
            } else if (simm < 0 && simm > -4096) {
                imm12 = (u32)(-simm);
                flip_sub = true;
                ok = true;
            } else if (imm > 0 && !(imm & 0xfffLL) && (imm >> 12) < 4096) {
                imm12 = (u32)(imm >> 12);
                sh12 = 1;
                ok = true;
            }
            if (ok) {
                if (live & F_A) {
                    // Lazy AF observes only bit 4 of (R_AF ^ R_PF).
                    u32 enc;
                    if (logimm((u64)imm & 0x10, 1, &enc))
                        E(0xD2000000u | enc | dst << 5 | R_AF);
                    else
                        mov_reg(1, R_AF, dst);
                }
                if (rd == XZR && !sets)
                    return; // a dead compare
                int eff_sub = sub ^ flip_sub;
                int d_out = (rd == XZR && (live & (F_P | F_A))) ? (tr_opt_peep ? R_PF : S2) : rd;
                if (sh12)
                    E((u32)sf << 31 | (u32)eff_sub << 30 | (u32)sets << 29 | 0x11400000u | (imm12 & 0xfffu) << 10 | (u32)dst << 5 | (u32)d_out);
                else
                    add_imm(sf, eff_sub, sets, d_out, dst, imm12);
                if ((live & (F_P | F_A)) && d_out != R_PF)
                    mov_reg(0, R_PF, d_out);
                if (!sub && (live & F_C))
                    cfinv();
                return;
            }
        }
        if (use_imm && !arith && alu != ALU_ADC && alu != ALU_SBB) {
            u32 enc;
            if (logimm((u64)imm, sf, &enc)) {
                u32 opc = alu == ALU_OR ? 1 : alu == ALU_XOR ? 2 : sets ? 3 : 0;
                int d = (rd == XZR && (live & (F_P | F_A))) ? (tr_opt_peep ? R_PF : S2) : rd;
                E((u32)sf << 31 | opc << 29 | 0x12000000u | enc | dst << 5 | d);
                if (sets && (alu == ALU_OR || alu == ALU_XOR))
                    logic_reg(sf, 3, 0, XZR, d, d);
                if (live & F_A)
                    mov_reg(0, R_AF, d);
                if ((live & (F_P | F_A)) && d != R_PF)
                    mov_reg(0, R_PF, d);
                if (live & F_C)
                    cfinv();
                return;
            }
        }
        // SBC(d, all_ones) = AddWithCarry(d, 0, C). Our host C
        // already represents !CF. This preserves NZCV and avoids loading
        // the all-ones register. Keep the normal lazy AF path when needed.
        if (tr_opt_peep && use_imm && alu == ALU_SBB && !(live & F_A) &&
            imm == (sf ? -1LL : 0xffffffffLL)) {
            adc(sf, 0, sets, rd, dst, XZR);
            if ((live & F_P) && rd != R_PF)
                mov_reg(0, R_PF, rd);
            return;
        }
        if (use_imm)
            src = imm_to(in, S1);
        if (tr_opt_peep && (alu == ALU_XOR || alu == ALU_SUB) && dst == src && dst_is_reg && !mem && !use_imm) {
            if (live & F_NZCV) {
                add_reg(sf, 1, 1, rd, XZR, XZR, 0); // subs rd, xzr, xzr -> rd=0, N=0, Z=1, C=1(CF=0), V=0
            } else {
                mov_reg(sf, rd, XZR);
            }
            if (live) {
                if (live & (F_P | F_A))
                    mov_reg(0, R_PF, XZR);
                if (live & F_A)
                    mov_reg(0, R_AF, XZR);
            }
            return;
        }
        if (alu == ALU_XOR && dst == src && dst_is_reg && !mem && !(live & F_P) && !live) {
            mov_reg(sf, rd, XZR);
            return;
        }
        if (arith || alu == ALU_ADC || alu == ALU_SBB) {
            if (live & F_A)
                logic_reg(1, 2, 0, R_AF, dst, src);
            int d = (rd == XZR && (live & (F_P | F_A))) ? (tr_opt_peep ? R_PF : S2) : rd;
            if (alu == ALU_ADC) {
                cfinv();
                adc(sf, 0, sets, d, dst, src);
                if (live & F_C)
                    cfinv();
            } else if (alu == ALU_SBB)
                adc(sf, 1, sets, d, dst, src);
            else {
                add_reg(sf, alu != ALU_ADD, sets, d, dst, src, 0);
                if (alu == ALU_ADD && (live & F_C))
                    cfinv();
            }
            if ((live & (F_P | F_A)) && d != R_PF)
                mov_reg(0, R_PF, d);
            return;
        }
        int d = (rd == XZR && (live & (F_P | F_A))) ? (tr_opt_peep ? R_PF : S2) : rd;
        if (alu == ALU_AND || alu == ALU_TEST)
            logic_reg(sf, sets ? 3 : 0, 0, d, dst, src);
        else {
            logic_reg(sf, alu == ALU_OR ? 1 : 2, 0, d, dst, src);
            if (sets)
                logic_reg(sf, 3, 0, XZR, d, d);
        }
        if (live & F_A)
            mov_reg(0, R_AF, d);
        if ((live & (F_P | F_A)) && d != R_PF)
            mov_reg(0, R_PF, d);
        if (live & F_C)
            cfinv();
        return;
    }

    // Narrow (8/16-bit) CMP/TEST fast path when N and V are dead: avoids 6-word shift-left alu_flags & S5 clobber.
    if (tr_opt_peep && narrow && !wb && !(live & (F_N | F_V))) {
        if (!live)
            return;
        u16 zmask = sz == 1 ? tr_zext8 : tr_zext16;
        bool dst_is_mem = !in->to_reg && mem;
        bool dst_zext = dst_is_mem || (dst_is_reg && (dst_high || ((zmask >> dst_gpr) & 1u)));
        bool src_is_mem = in->to_reg && mem;
        int src_gpr = in->to_reg ? in->rm : in->reg;
        bool src_high = in->to_reg ? in->high_rm : in->high_reg;
        bool src_zext = use_imm || src_is_mem || src_high || ((zmask >> src_gpr) & 1u);
        u64 mask = sz == 1 ? 0xffULL : 0xffffULL;

        if (alu == ALU_TEST) {
            if (use_imm && !(live & (F_P | F_A))) {
                u64 iv = (u64)in->imm & mask;
                u32 enc;
                if (iv && logimm(iv, 0, &enc)) {
                    E(3u << 29 | 0x12000000u | enc | (u32)dst << 5 | XZR); // TST Wdst, #iv
                    if (live & F_C)
                        cfinv();
                    return;
                }
            } else if (!use_imm && dst == src && !(live & (F_P | F_A))) {
                u32 enc;
                if (logimm(mask, 0, &enc)) {
                    E(3u << 29 | 0x12000000u | enc | (u32)dst << 5 | XZR); // TST Wdst, #0xff / #0xffff
                    if (live & F_C)
                        cfinv();
                    return;
                }
            }
            if (!use_imm) {
                int d_reg = dst, s_reg = src;
                if (!dst_zext) {
                    ubfx(0, S2, d_reg, 0, sz * 8);
                    d_reg = S2;
                }
                if (!src_zext) {
                    ubfx(0, S1, s_reg, 0, sz * 8);
                    s_reg = S1;
                }
                int d_out = (live & (F_P | F_A)) ? R_PF : XZR;
                logic_reg(0, 3, 0, d_out, d_reg, s_reg);
                if (live & F_A)
                    mov_reg(0, R_AF, d_out);
                if (live & F_C)
                    cfinv();
                return;
            }
        } else if (alu == ALU_CMP) {
            int d_reg = dst;
            if (!dst_zext) {
                ubfx(0, S2, d_reg, 0, sz * 8);
                d_reg = S2;
            }
            int d_out = (live & (F_P | F_A)) ? R_PF : XZR;
            if (use_imm) {
                u32 iv = (u32)((u64)in->imm & mask);
                if (iv < 4096) {
                    if (live & F_A) {
                        u32 enc;
                        if (logimm((u64)iv & 0x10, 1, &enc))
                            E(0xD2000000u | enc | d_reg << 5 | R_AF);
                        else
                            mov_reg(1, R_AF, d_reg);
                    }
                    add_imm(0, 1, 1, d_out, d_reg, iv);
                    return;
                }
                movimm(S1, iv);
                if (live & F_A)
                    logic_reg(1, 2, 0, R_AF, d_reg, S1);
                add_reg(0, 1, 1, d_out, d_reg, S1, 0);
                return;
            }
            int s_reg = src;
            if (!src_zext) {
                ubfx(0, S1, s_reg, 0, sz * 8);
                s_reg = S1;
            }
            if (live & F_A)
                logic_reg(1, 2, 0, R_AF, d_reg, s_reg);
            add_reg(0, 1, 1, d_out, d_reg, s_reg, 0);
            return;
        }
    }

    // Legacy non-peep narrow TEST/CMP immediate fast path when only Z (and optionally C) are live.
    if (narrow && !wb && use_imm && !(live & (F_N | F_V | F_P | F_A))) {
        u64 mask = sz == 1 ? 0xffULL : 0xffffULL;
        u64 iv = (u64)in->imm & mask;
        if (alu == ALU_TEST) {
            u32 enc;
            if (iv && logimm(iv, 0, &enc)) {
                E(3u << 29 | 0x12000000u | enc | (u32)dst << 5 | XZR); // TST Wdst, #iv
                if (live & F_C)
                    cfinv();
                return;
            }
        } else if (alu == ALU_CMP && iv == 0 && mem) {
            // S0 was just loaded with LDRB/LDRH so upper bits are already zero.
            add_imm(0, 1, 1, XZR, S0, 0); // SUBS WZR, S0, #0 -> Z=(val==0), C=1 (CF=0)
            return;
        }
    }

    // Memory-destination 32/64-bit immediate fast path: avoids movimm(S1, imm).
    if (!narrow && wb && !dst_is_reg && use_imm) {
        i64 imm = sz == 4 ? (i64)(int32_t)in->imm : (i64)in->imm;
        if (alu == ALU_ADD || alu == ALU_SUB) {
            bool sub = alu != ALU_ADD;
            u32 imm12 = 0;
            bool ok = false, flip_sub = false;
            if (imm >= 0 && imm < 4096) {
                imm12 = (u32)imm;
                ok = true;
            } else if (imm < 0 && imm > -4096) {
                imm12 = (u32)(-imm);
                flip_sub = true;
                ok = true;
            }
            if (ok) {
                int eff_sub = sub ^ flip_sub;
                add_imm(sf, eff_sub, 0, S2, S0, imm12);
                ldst(0, sz, S2, a);
                if (live) {
                    if (live & F_A) {
                        u32 enc;
                        if (logimm((u64)imm & 0x10, 1, &enc))
                            E(0xD2000000u | enc | S0 << 5 | R_AF);
                        else
                            mov_reg(1, R_AF, S0);
                    }
                    add_imm(sf, eff_sub, 1, XZR, S0, imm12);
                    if (!sub && (live & F_C))
                        cfinv();
                    if (live & F_P)
                        mov_reg(0, R_PF, S2);
                }
                return;
            }
        } else if (alu == ALU_AND || alu == ALU_OR || alu == ALU_XOR) {
            u64 uimm = sf ? (u64)in->imm : ((u64)in->imm & 0xffffffffULL);
            u32 enc;
            if (logimm(uimm, sf, &enc)) {
                u32 opc = alu == ALU_OR ? 1 : alu == ALU_XOR ? 2 : 0;
                E((u32)sf << 31 | opc << 29 | 0x12000000u | enc | (u32)S0 << 5 | S2);
                ldst(0, sz, S2, a);
                if (live) {
                    logic_reg(sf, 3, 0, XZR, S2, S2);
                    if (live & F_C)
                        cfinv();
                    if (live & F_A)
                        mov_reg(0, R_AF, S2);
                    if (live & F_P)
                        mov_reg(0, R_PF, S2);
                }
                return;
            }
        }
    }

    // General path: value, then store or register write, then flags.
    if (use_imm)
        src = imm_to(in, S1);
    bool need_r = wb || (live & F_P) || alu == ALU_OR || alu == ALU_XOR;
    int rv = (tr_opt_peep && !wb && (live & F_P)) ? R_PF : S2;
    if (need_r)
        alu_value(alu, sz, rv, dst, src);
    if (wb && !dst_is_reg)
        ldst(0, sz, rv, a);
    if (live) {
        // A register destination must keep its old value until flags are done: dst may be a pinned register.
        alu_flags(alu, sz, live, dst, src, rv);
    }
    if (wb && dst_is_reg)
        gpr_write(dst_gpr, sz, dst_high, rv);
}

static void emit_incdec(const Insn *in, int live) {
    int sz = in->sz, sf = sz == 8;
    bool dec = in->sub, mem = !in->rm_reg;
    if (in->lock && mem) {
        movimm(S1, dec ? ~0ULL : 1);
        int addr = addr_reg(in);
        lse(0, sz, S1, S0, addr);
        if (live & F_C)
            cset(S2, 2);
        if (live) {
            movimm(S1, 1);
            alu_value(dec ? ALU_SUB : ALU_ADD, sz, S3, S0, S1);
            mov_reg(1, AD, S2);
            alu_flags(dec ? ALU_SUB : ALU_ADD, sz, live & ~F_C, S0, S1, S3);
            if (live & F_C)
                rmif(AD, 63, 2);
        }
        return;
    }
    Addr a = {0};
    if (mem) {
        a = addr_prepare(in, sz);
        ldst(1, sz, S0, a);
    }
    int d = mem ? S0 : gpr_read(in->rm, sz, in->high_rm, S3);
    if (sz >= 4 && !mem) {
        if (live & F_C)
            cset(S2, 2);
        if (live & F_A)
            mov_reg(1, R_AF, d); // bit 4 of 1 is 0, so (d ^ 1 ^ res)[4] == (d ^ res)[4]
        add_imm(sf, dec, live != 0, in->rm, d, 1);
        if (live & F_P)
            mov_reg(0, R_PF, in->rm);
        if (live & F_C)
            rmif(S2, 63, 2);
        return;
    }
    if (sz >= 4 && mem) {
        add_imm(sf, dec, 0, S2, d, 1);
        ldst(0, sz, S2, a);
        if (live) {
            if (live & F_C)
                cset(S4, 2);
            if (live & F_A)
                mov_reg(1, R_AF, d);
            add_imm(sf, dec, 1, XZR, d, 1);
            if (live & F_P)
                mov_reg(0, R_PF, S2);
            if (live & F_C)
                rmif(S4, 63, 2);
        }
        return;
    }
    movimm(S1, 1);
    alu_value(dec ? ALU_SUB : ALU_ADD, sz, S2, d, S1);
    if (mem)
        ldst(0, sz, S2, a);
    if (live) {
        if (live & F_C)
            cset(S0 == d ? S4 : S0, 2);
        int saved = S0 == d ? S4 : S0;
        if (saved == S4) {
            // alu_flags clobbers S4 only for adc/sbb, which is not this path.
        }
        alu_flags(dec ? ALU_SUB : ALU_ADD, sz, live & ~F_C, d, S1, S2);
        if (live & F_C)
            rmif(saved, 63, 2);
    }
    if (!mem)
        gpr_write(in->rm, sz, in->high_rm, S2);
}

static void emit_neg_not(const Insn *in, int live) {
    int sz = in->sz, sf = sz == 8;
    bool mem = !in->rm_reg, neg = in->op == OP_NEG;
    if (in->lock && !mem) {
        emit_ud();
        return;
    }
    if (in->lock) {
        int addr = addr_reg(in);
        Addr a0 = {.base = addr};
        u32 *head = tr_cc;
        ldst(1, sz, S0, a0);
        if (neg)
            add_reg(1, 1, 0, S2, XZR, S0, 0);
        else
            logic_reg(1, 1, 1, S2, XZR, S0);
        mov_reg(1, S3, S0);
        casal(sz, S3, S2, addr);
        logic_reg(1, 2, 0, S3, S3, S0);
        cbz(1, 1, S3, (int)(head - tr_cc));
        if (neg)
            alu_flags(ALU_SUB, sz, live, XZR, S0, S2);
        return;
    }
    Addr a = {0};
    if (mem) {
        a = addr_prepare(in, sz);
        ldst(1, sz, S0, a);
    }
    int d = mem ? S0 : gpr_read(in->rm, sz, in->high_rm, S3);
    if (!mem && sz >= 4) {
        if (!neg) {
            logic_reg(sf, 1, 1, in->rm, XZR, d);
            return;
        }
        if (live & F_A)
            mov_reg(1, R_AF, d);
        add_reg(sf, 1, live != 0, in->rm, XZR, d, 0);
        if (live & F_P)
            mov_reg(0, R_PF, in->rm);
        return;
    }
    if (neg)
        add_reg(1, 1, 0, S2, XZR, d, 0);
    else
        logic_reg(1, 1, 1, S2, XZR, d);
    if (mem)
        ldst(0, sz, S2, a);
    if (neg)
        alu_flags(ALU_SUB, sz, live, XZR, d, S2);
    if (!mem)
        gpr_write(in->rm, sz, in->high_rm, S2);
}

// ---- shifts ----
static void apply_helper_flags(void) {
    msr_nzcv(S2);
    mov_reg(1, R_PF, S3);
    mov_reg(1, R_AF, S4);
}

static u64 shift_helper_descriptor(const Insn *in, int kind) {
    u64 descriptor = (u64)kind | (u64)in->sz << 8;
    if (tr_profile_shift_helpers) {
        descriptor |= SHIFT_HELPER_PROFILE_MARK;
        if (!in->rm_reg)
            descriptor |= SHIFT_HELPER_PROFILE_MEM;
        if (in->by_cl)
            descriptor |= SHIFT_HELPER_PROFILE_CL;
    }
    return descriptor;
}

// The count has already been masked by the decoder. A zero count
// preserves flags and data, but the memory form still checks write access.
// Match the existing CL=0 path and keep faults at the guest instruction.
static void emit_zero_count_shift(const Insn *in) {
    if (!in->rm_reg) {
        Addr a = addr_prepare(in, in->sz);
        ldst(1, in->sz, S0, a);
        ldst(0, in->sz, S0, a);
    } else if (in->sz == 4) {
        mov_reg(0, in->rm, in->rm);
    }
}

static void emit_shift(const Insn *in, int live) {
    int sz = in->sz, sf = sz == 8, bits = sz * 8, kind = in->sub == SH_SAL ? SH_SHL : in->sub;
    bool mem = !in->rm_reg, rot = kind < SH_SHL, thru = kind == SH_RCL || kind == SH_RCR;
    Addr a = {0};
    if (in->has_imm && !in->imm) {
        emit_zero_count_shift(in);
        return;
    }
    if (mem) {
        a = addr_prepare(in, sz);
        ldst(1, sz, S0, a);
    }
    int d = mem ? S0 : gpr_read(in->rm, sz, in->high_rm, S3);
    if (sz < 4 && !thru && !live && !(in->by_cl && rot)) {
        // Narrow with no flags wanted: the value extended to 32 bits, a 32-bit shift, whose count is masked to 5 bits as x86's is, then the low part.
        if (kind == SH_SAR)
            sbfx(0, S0, d, 0, bits);
        else
            ubfx(0, S0, d, 0, bits);
        if (in->by_cl) {
            var_shift(0, kind == SH_SHL ? 0 : kind == SH_SHR ? 1 : 2, S0, S0, 1);
        } else {
            int count = (int)in->imm & 31;
            if (rot) {
                int k = count % bits;
                k = kind == SH_ROL ? k : (bits - k) % bits;
                if (k) { // as a left rotate
                    lsl_imm(0, S1, S0, k);
                    logic_sh(0, 1, 0, S0, S1, S0, 1, bits - k);
                }
            } else if (count) {
                if (kind == SH_SHL)
                    lsl_imm(0, S0, S0, count);
                else if (kind == SH_SHR)
                    lsr_imm(0, S0, S0, count);
                else
                    asr_imm(0, S0, S0, count);
            }
        }
        if (mem)
            ldst(0, sz, S0, a);
        else
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (!mem && sz == 2 && kind == SH_SAR && in->has_imm) {
        // Keep the narrow helper's complete flag model live without an SVC. The signed 32-bit result has
        // the same N/Z as its low word; BFI below preserves the destination's other 48 bits.
        int n = (int)in->imm & 31; // zero was handled above; SAR saturates at the operand's sign bit
        sbfx(0, S0, d, 0, 16);
        asr_imm(0, S0, S0, n);
        logic_reg(0, 3, 0, XZR, S0, S0); // N/Z, V=0 for every nonzero count, as h_shift
        if (live & F_C) {
            int bit = n < 16 ? n - 1 : 15;
            rmif(d, (bit - 1) & 63, 2);
            cfinv(); // canonical C is inverse x86 CF
        }
        if (live & F_P)
            mov_reg(0, R_PF, S0);
        if (live & F_A)
            mov_reg(0, R_AF, S0); // h_shift reports undefined AF as zero: AF = R_AF ^ R_PF
        gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (!mem && sz == 2 && kind == SH_SHR && in->has_imm) {
        // Common in period 32-bit graphics libraries. Preserve the helper's
        // complete flag model, including deterministic undefined OF/AF,
        // without an EL0->monitor service for an ordinary register shift.
        // Masked-zero counts returned above; no guest memory can fault here.
        int n = (int)in->imm & 31;
        ubfx(0, S1, d, 0, 16);
        if (n < 16)
            lsr_imm(0, S0, S1, n);
        else
            movimm(S0, 0);
        logic_reg(0, 3, 0, XZR, S0, S0);
        if ((live & F_C) && n <= 16)
            rmif(S1, (n - 2) & 63, 2);
        if (live & F_C)
            cfinv();
        if (live & F_V)
            rmif(S1, 15, 1);
        if (live & (F_P | F_A))
            mov_reg(0, R_PF, S0);
        if (live & F_A)
            mov_reg(1, R_AF, R_PF);
        gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (tr_inline_shr8 && !mem && sz == 1 && kind == SH_SHR && in->has_imm) {
        // Match h_shift, including its deterministic undefined OF/AF model.
        // Keep the original byte for CF/OF; high-byte aliases were extracted above.
        int n = (int)in->imm & 31; // the masked-zero path returned before any write
        ubfx(0, S1, d, 0, 8);
        if (n < 8)
            lsr_imm(0, S0, S1, n);
        else
            movimm(S0, 0);
        logic_reg(0, 3, 0, XZR, S0, S0); // N/Z, C=0, V=0
        if ((live & F_C) && n <= 8)
            rmif(S1, (n - 2) & 63, 2);
        if (live & F_C)
            cfinv(); // CF is zero for counts above 8; canonical C is inverted
        if (live & F_V)
            rmif(S1, 7, 1); // h_shift keeps the original bit 7 for every nonzero count
        if (live & (F_P | F_A))
            mov_reg(0, R_PF, S0);
        if (live & F_A)
            mov_reg(1, R_AF, R_PF); // AF = bit4(R_AF ^ R_PF) = 0, even for AF-only liveness
        gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (sz < 4 && !thru && !rot && !live) {
        // Exact inline 8/16-bit SHL/SHR/SAR when flags are dead (both register and memory operands).
        if (kind == SH_SHR)
            ubfx(0, S0, d, 0, bits);
        else if (kind == SH_SAR)
            sbfx(0, S0, d, 0, bits);
        else
            mov_reg(0, S0, d);
        if (in->by_cl) {
            and_imm_w(S1, 1, 31);
            var_shift(0, kind == SH_SHL ? 0 : kind == SH_SHR ? 1 : 2, S0, S0, S1);
        } else {
            int n = (int)in->imm & 31;
            if (n) {
                if (kind == SH_SHL)
                    lsl_imm(0, S0, S0, n);
                else if (kind == SH_SHR)
                    lsr_imm(0, S0, S0, n);
                else
                    asr_imm(0, S0, S0, n);
            }
        }
        if (mem)
            ldst(0, sz, S0, a);
        else
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (sz < 4 && rot && !thru && !live && in->has_imm) {
        // Exact inline 8/16-bit ROL/ROR by immediate when flags are dead.
        int r = (int)in->imm & (bits - 1);
        ubfx(0, S0, d, 0, bits);
        if (r) {
            logic_sh(0, 1, 0, S0, S0, S0, 0, bits); // S0 |= S0 << bits (fits in 32-bit W reg)
            lsr_imm(0, S0, S0, kind == SH_ROR ? r : bits - r);
        }
        if (mem)
            ldst(0, sz, S0, a);
        else
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (sz < 4 && !thru && !rot && in->has_imm) {
        // Exact inline 8/16-bit SHL/SHR/SAR by immediate (1..31) with live flags (reg or mem).
        int n = (int)in->imm & 31;
        if (kind == SH_SAR)
            sbfx(0, S1, d, 0, bits);
        else
            ubfx(0, S1, d, 0, bits);
        if (n < bits) {
            if (kind == SH_SHL) {
                lsl_imm(0, S0, S1, n);
                ubfx(0, S0, S0, 0, bits);
            } else if (kind == SH_SHR) {
                lsr_imm(0, S0, S1, n);
            } else {
                asr_imm(0, S0, S1, n);
                ubfx(0, S0, S0, 0, bits);
            }
        } else if (kind == SH_SAR) {
            asr_imm(0, S0, S1, bits - 1);
            ubfx(0, S0, S0, 0, bits);
        } else {
            mov_reg(0, S0, XZR);
        }
        if (mem)
            ldst(0, sz, S0, a); // store before touching flags so faults are clean
        lsl_imm(0, S2, S0, 32 - bits);
        logic_reg(0, 3, 0, XZR, S2, S2); // N = MSB(res), Z = (res == 0), C = 0, V = 0
        if (live & F_C) {
            if (kind == SH_SHL) {
                if (n <= bits) {
                    rmif(S1, (bits - n - 1) & 63, 2);
                    cfinv();
                } else {
                    cfinv(); // CF = 0 -> C = 1
                }
            } else if (kind == SH_SHR) {
                if (n <= bits) {
                    rmif(S1, (n - 2) & 63, 2);
                    cfinv();
                } else {
                    cfinv();
                }
            } else {
                rmif(S1, ((n >= bits ? bits - 1 : n - 1) - 1) & 63, 2);
                cfinv();
            }
        }
        if (live & F_V) {
            if (kind == SH_SHL) {
                if (n <= bits) {
                    lsr_imm(0, S3, S1, bits - n);
                    logic_sh(0, 2, 0, S2, S3, S0, 1, bits - 1);
                    rmif(S2, 0, 1);
                } else {
                    rmif(S0, bits - 1, 1);
                }
            } else if (kind == SH_SHR) {
                rmif(S1, bits - 1, 1);
            }
        }
        if (live & (F_P | F_A))
            mov_reg(0, R_PF, S0);
        if (live & F_A)
            mov_reg(1, R_AF, R_PF);
        if (!mem)
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (sz < 4 && !thru && !rot && in->by_cl) {
        // Exact inline 8/16-bit SHL/SHR/SAR by CL with live flags (reg or mem).
        if (kind == SH_SAR)
            sbfx(1, S2, d, 0, bits);
        else
            ubfx(1, S2, d, 0, bits);
        and_imm_w(S1, 1, 31); // effective count = CL & 31
        var_shift(0, kind == SH_SHL ? 0 : kind == SH_SHR ? 1 : 2, S0, S2, S1);
        ubfx(0, S0, S0, 0, bits);
        if (mem)
            ldst(0, sz, S0, a); // store before touching flags
        u32 *skip_flags = tr_cc;
        cbz(0, 0, S1, 0);
        // Compute CF bit into S3 before ANDS sets N,Z (so CMP wS1,#bits cannot clobber N,Z).
        if (live & (F_C | F_V)) {
            if (kind == SH_SHL) {
                movimm(S4, (u64)bits);
                add_reg(0, 1, 0, S3, S4, S1, 0); // bits - cnt
                var_shift(1, 1, S3, S2, S3);     // S2 >> (bits - cnt)
                add_imm(0, 1, 1, XZR, S1, (u32)bits);
                csel(1, S3, S3, XZR, 9);         // LS (cnt <= bits) ? S3 : 0
            } else if (kind == SH_SHR && (live & F_C)) {
                add_imm(0, 1, 0, S3, S1, 1);
                var_shift(1, 1, S3, S2, S3);
                add_imm(0, 1, 1, XZR, S1, (u32)bits);
                csel(1, S3, S3, XZR, 9);         // LS (cnt <= bits) ? S3 : 0
            } else if (kind == SH_SAR && (live & F_C)) {
                add_imm(0, 1, 0, S3, S1, 1);
                var_shift(1, 2, S3, S2, S3);     // 64-bit signed ASR gives sign bit for cnt >= bits
            }
        }
        lsl_imm(0, S4, S0, 32 - bits);
        logic_reg(0, 3, 0, XZR, S4, S4); // N = MSB(res), Z = (res == 0), C = 0, V = 0
        if (live & F_C) {
            rmif(S3, 63, 2);
            cfinv();
        }
        if (live & F_V) {
            if (kind == SH_SHL) {
                logic_sh(0, 2, 0, S4, S3, S0, 1, bits - 1);
                rmif(S4, 0, 1);
            } else if (kind == SH_SHR) {
                rmif(S2, bits - 1, 1);
            }
        }
        if (live & (F_P | F_A))
            mov_reg(0, R_PF, S0);
        if (live & F_A)
            mov_reg(1, R_AF, R_PF);
        *skip_flags |= ((u32)(tr_cc - skip_flags) & 0x7ffffu) << 5;
        if (!mem)
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (sz < 4 && rot && !thru) {
        // Exact inline 8/16-bit ROL/ROR (imm or CL, dead or live flags, reg or mem).
        ubfx(0, S2, d, 0, bits);
        logic_sh(0, 1, 0, S0, S2, S2, 0, bits); // S0 = S2 | (S2 << bits)
        if (in->by_cl) {
            and_imm_w(S1, 1, 31);          // effective count = CL & 31
            and_imm_w(S3, S1, bits - 1);   // r = count % bits
            if (kind == SH_ROL) {
                movimm(S4, (u64)bits);
                add_reg(0, 1, 0, S3, S4, S3, 0); // bits - r (works for r == 0 too)
            }
            var_shift(0, 1, S0, S0, S3);
            ubfx(0, S0, S0, 0, bits);
        } else {
            int r = (int)in->imm & (bits - 1);
            if (r)
                lsr_imm(0, S0, S0, kind == SH_ROR ? r : bits - r);
            ubfx(0, S0, S0, 0, bits);
        }
        if (mem)
            ldst(0, sz, S0, a); // store before touching flags
        if (live & (F_C | F_V)) {
            u32 *skip_flags = NULL;
            if (in->by_cl) {
                skip_flags = tr_cc;
                cbz(0, 0, S1, 0);
            }
            if (live & F_C) {
                rmif(S0, kind == SH_ROL ? 63 : (bits - 2) & 63, 2);
                cfinv();
            }
            if (live & F_V) {
                if (kind == SH_ROL) {
                    logic_sh(0, 2, 0, S3, S0, S0, 1, bits - 1);
                    rmif(S3, 0, 1);
                } else {
                    logic_sh(0, 2, 0, S3, S0, S0, 1, 1);
                    rmif(S3, bits - 2, 1);
                }
            }
            if (skip_flags)
                *skip_flags |= ((u32)(tr_cc - skip_flags) & 0x7ffffu) << 5;
        }
        if (!mem)
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (thru && in->has_imm && ((int)in->imm & (sz == 8 ? 63 : 31)) == 1) {
        // Exact inline RCL/RCR by 1 for 8/16/32/64-bit (reg or mem). Only CF and OF are affected.
        int sf = sz == 8;
        cset(S1, 3); // x86 CF = !ARM64 C (CC = C==0 -> 1, CS = C==1 -> 0)
        if (sz < 4)
            ubfx(0, S2, d, 0, bits);
        else
            mov_reg(sf, S2, d);
        if (kind == SH_RCL) {
            logic_sh(sf, 1, 0, S0, S1, S2, 0, 1); // S0 = (S2 << 1) | old_cf
            if (sz < 4)
                ubfx(0, S0, S0, 0, bits);
        } else {
            lsr_imm(sf, S0, S2, 1);
            logic_sh(sf, 1, 0, S0, S0, S1, 0, bits - 1); // S0 = (S2 >> 1) | (old_cf << (bits-1))
        }
        if (mem)
            ldst(0, sz, S0, a); // store before touching flags so faults are clean
        if (live & F_C) {
            if (kind == SH_RCL)
                rmif(S2, (bits - 2) & 63, 2);
            else
                rmif(S2, 63, 2);
            cfinv();
        }
        if (live & F_V) {
            if (kind == SH_RCL) {
                logic_reg(sf, 2, 0, S2, S2, S0); // bit (bits-1) = new_cf ^ MSB(res)
                rmif(S2, (bits - 1) & 63, 1);
            } else {
                logic_sh(sf, 2, 0, S2, S0, S0, 1, 1); // bit (bits-2) = bit(bits-2) ^ bit(bits-1)
                rmif(S2, (bits - 2) & 63, 1);
            }
        }
        if (!mem)
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    if (sz < 4 || thru) {
        // Helper: exact semantics for multi-bit RCL/RCR. Flags come back as data so a store can still fault first.
        if (d != S0)
            mov_reg(1, S0, d);
        if (in->by_cl)
            mov_reg(1, S1, 1);
        else
            movimm(S1, (u64)in->imm);
        movimm(S2, shift_helper_descriptor(in, kind));
        svc(SVC_H_SHIFT);
        if (mem)
            ldst(0, sz, S0, a);
        apply_helper_flags();
        if (!mem)
            gpr_write(in->rm, sz, in->high_rm, S0);
        return;
    }
    bool need_old_d = mem || (live & (F_C | F_V)) || (in->by_cl && live);
    if (need_old_d) {
        if (d != S0)
            mov_reg(1, S0, d);
        d = S0;
    }
    int rd = mem ? S2 : in->rm;
    if (in->by_cl) {
        if (rot) {
            bool count_in_dest = !mem && in->rm == 1 && (live & (F_C | F_V));
            if (count_in_dest)
                and_imm_w(S3, 1, bits - 1);
            if (kind == SH_ROL) {
                add_reg(1, 1, 0, S1, XZR, 1, 0);
                var_shift(sf, 3, rd, d, S1);
            } else {
                var_shift(sf, 3, rd, d, 1);
            }
            if (mem)
                ldst(0, sz, rd, a);
            if (live & (F_C | F_V)) {
                int cnt_r = count_in_dest ? S3 : S1;
                if (!count_in_dest)
                    and_imm_w(S1, 1, bits - 1);
                u32 *skip = tr_cc;
                cbz(0, 0, cnt_r, 0);
                if (live & F_C) {
                    rmif(rd, kind == SH_ROL ? 63 : (bits - 2) & 63, 2);
                    cfinv();
                }
                if (live & F_V) {
                    if (kind == SH_ROL) {
                        logic_sh(1, 2, 0, S4, rd, rd, 1, bits - 1);
                        rmif(S4, 0, 1);
                    } else {
                        logic_sh(1, 2, 0, S4, rd, rd, 1, 1);
                        rmif(S4, bits - 2, 1);
                    }
                }
                *skip |= ((u32)(tr_cc - skip) & 0x7ffffu) << 5;
            }
            return;
        }
        int op2 = kind == SH_SHL ? 0 : kind == SH_SHR ? 1 : 2;
        // RCX/ECX can be both the value and CL. Save the effective flag count before writing it.
        // Do not move this ahead of memory shifts: their prepared address may still occupy S1.
        bool count_in_destination = !mem && in->rm == 1 && live;
        if (count_in_destination)
            and_imm_w(S1, 1, bits - 1);
        var_shift(sf, op2, rd, d, 1);
        if (mem)
            ldst(0, sz, rd, a);
        if (live) {
            if (!count_in_destination)
                and_imm_w(S1, 1, bits - 1);
            u32 *skip = tr_cc;
            cbz(0, 0, S1, 0);
            if (kind == SH_SHL) {
                add_reg(0, 1, 0, S3, XZR, S1, 0); // -count, mod width: bits - count
                var_shift(sf, 1, S3, d, S3);
            } else {
                add_imm(0, 1, 0, S3, S1, 1);
                var_shift(sf, 1, S3, d, S3);
            }
            logic_reg(sf, 3, 0, XZR, rd, rd);
            rmif(S3, 63, 2);
            cfinv();
            if (live & F_V) { // only count 1 defines OF; the other counts may take the same value
                if (kind == SH_SHL) {
                    logic_sh(1, 2, 0, S3, S3, rd, 1, bits - 1);
                    rmif(S3, 0, 1);
                } else if (kind == SH_SHR)
                    rmif(d, bits - 1, 1);
            }
            if (live & F_P)
                mov_reg(0, R_PF, rd);
            *skip |= ((u32)(tr_cc - skip) & 0x7ffff) << 5;
        }
        return;
    }
    int n = (int)in->imm;
    if (rot) {
        int amount = kind == SH_ROL ? bits - n : n;
        extr(sf, rd, d, d, amount);
        if (mem)
            ldst(0, sz, rd, a);
        if (live & F_C) {
            rmif(rd, kind == SH_ROL ? 63 : (bits - 2) & 63, 2);
            cfinv();
        }
        if ((live & F_V) && n == 1) {
            if (kind == SH_ROL) {
                logic_sh(1, 2, 0, S3, rd, rd, 1, bits - 1); // r ^ (r >> msb): bit 0 is msb ^ bit 0
                rmif(S3, 0, 1);
            } else {
                logic_sh(1, 2, 0, S3, rd, rd, 1, 1);
                rmif(S3, bits - 2, 1);
            }
        }
        return;
    }
    if (kind == SH_SHL)
        lsl_imm(sf, rd, d, n);
    else
        bitfield(sf, kind == SH_SHR ? 2 : 0, rd, d, n, bits - 1);
    if (mem)
        ldst(0, sz, rd, a);
    if (live) {
        if (live & (F_N | F_Z | F_V))
            logic_reg(sf, 3, 0, XZR, rd, rd);
        if (live & F_C) {
            int bit = kind == SH_SHL ? bits - n : n - 1;
            rmif(d, (bit - 1) & 63, 2);
            cfinv();
        }
        if ((live & F_V) && n == 1) {
            if (kind == SH_SHL) {
                logic_sh(1, 2, 0, S3, d, d, 0, 1);
                rmif(S3, bits - 1, 1);
            } else if (kind == SH_SHR)
                rmif(d, bits - 1, 1);
        }
        if (live & F_P)
            mov_reg(0, R_PF, rd);
    }
}

static void emit_shd(const Insn *in, int live) {
    int sz = in->sz, sf = sz == 8, bits = sz * 8;
    bool mem = !in->rm_reg, right = in->sub;
    Addr a = {0};
    if (in->has_imm && !in->imm) {
        emit_zero_count_shift(in);
        return;
    }
    if (mem) {
        a = addr_prepare(in, sz);
        ldst(1, sz, S0, a);
    }
    int d = mem ? S0 : in->rm;
    if (sz >= 4 && in->has_imm) {
        int n = (int)in->imm;
        if (d != S0) {
            mov_reg(1, S0, d);
            d = S0;
        }
        int rd = mem ? S2 : in->rm;
        if (right)
            extr(sf, rd, in->reg, d, n);
        else
            extr(sf, rd, d, in->reg, bits - n);
        if (mem)
            ldst(0, sz, rd, a);
        if (live) {
            logic_reg(sf, 3, 0, XZR, rd, rd);
            if (live & F_C) {
                int bit = right ? n - 1 : bits - n;
                rmif(d, (bit - 1) & 63, 2);
                cfinv();
            }
            if ((live & F_V) && n == 1) {
                logic_reg(1, 2, 0, S3, d, rd);
                rmif(S3, bits - 1, 1);
            }
            if (live & F_P)
                mov_reg(0, R_PF, rd);
        }
        return;
    }
    if (sz >= 4 && in->by_cl) {
        // Inline EL0 SHLD/SHRD by CL for 32/64-bit (reg or mem, dead or live flags):
        // avoids ~800-cycle SVC_H_SHD trap while matching h_shd() bit-for-bit.
        if (d != S0)
            mov_reg(sf, S0, d);
        else if (!sf)
            mov_reg(0, S0, S0);
        and_imm_w(S1, 1, bits - 1);
        mov_reg(sf, S2, S0);
        u32 *skip_shift = tr_cc;
        cbz(0, 0, S1, 0);
        add_reg(0, 1, 0, S3, XZR, S1, 0); // -cnt (mod bits == bits - cnt for 1 <= cnt < bits)
        if (right) {
            var_shift(sf, 1, S2, S0, S1);
            var_shift(sf, 0, S4, in->reg, S3);
        } else {
            var_shift(sf, 0, S2, S0, S1);
            var_shift(sf, 1, S4, in->reg, S3);
        }
        logic_reg(sf, 1, 0, S2, S2, S4);
        *skip_shift |= ((u32)(tr_cc - skip_shift) & 0x7ffffu) << 5;
        if (mem)
            ldst(0, sz, S2, a); // store before touching flags so faults remain precise
        if (live) {
            u32 *skip_flags = tr_cc;
            cbz(0, 0, S1, 0);
            if (live & (F_N | F_Z | F_V))
                logic_reg(sf, 3, 0, XZR, S2, S2); // N, Z, C=0, V=0
            if (live & F_C) {
                if (right) {
                    add_imm(0, 1, 0, S4, S1, 1);
                    var_shift(sf, 1, S4, S0, S4);
                } else {
                    var_shift(sf, 1, S4, S0, S3);
                }
                rmif(S4, 63, 2);
                cfinv();
            }
            if (live & F_V) {
                logic_reg(sf, 2, 0, S4, S0, S2);
                rmif(S4, bits - 1, 1);
            }
            if (live & (F_P | F_A))
                mov_reg(0, R_PF, S2);
            if (live & F_A)
                mov_reg(1, R_AF, R_PF);
            *skip_flags |= ((u32)(tr_cc - skip_flags) & 0x7ffffu) << 5;
        }
        if (!mem)
            mov_reg(sf, in->rm, S2);
        return;
    }
    if (d != S0)
        mov_reg(1, S0, d);
    mov_reg(1, S1, in->reg);
    if (in->by_cl)
        mov_reg(1, S2, 1);
    else
        movimm(S2, (u64)in->imm);
    movimm(S3, (u64)sz | (u64)right << 8);
    svc(SVC_H_SHD);
    if (mem)
        ldst(0, sz, S0, a);
    apply_helper_flags();
    if (!mem)
        gpr_write(in->rm, sz, false, S0);
}

// ---- multiply and divide ----
// EQ means the product fits. ARM C is inverted x86 CF, so set C:V to 10 if it fits, 01 otherwise.
static void mul_flags_from_eq(void) {
    cset(S4, 0);
    add_imm(1, 0, 0, S4, S4, 1);
    rmif(S4, 0, 3);
}

static void mul_flags(int hi, int cmp_val, int live) {
    if (!(live & (F_C | F_V)))
        return;
    add_reg(1, 1, 1, XZR, hi, cmp_val, 0);
    mul_flags_from_eq();
}

// Both inputs are read before any guest register is written, including EAX/EDX aliases.
static void mul32_wide(int a, int b, bool sign, int live) {
    // SMULL/UMULL Xtmp, Wa, Wb ignores the upper halves and retains the full product.
    E((sign ? 0x9B207C00u : 0x9BA07C00u) | b << 16 | a << 5 | S2);
    if (live & (F_C | F_V)) {
        // CMP Xtmp, Wtmp, SXTW/UXTW subtracts the same extended low half as mul_flags.
        // Keep the resulting N/Z and leave lazy PF/AF untouched, as in the generic path.
        E(0xEB20001Fu | S2 << 16 | (sign ? 6u : 2u) << 13 | S2 << 5);
        mul_flags_from_eq();
    }
}

static void emit_mul1(const Insn *in, int live) {
    int sz = in->sz;
    bool sign = in->sub;
    if (!in->rm_reg)
        ldst(1, sz, S0, addr_prepare(in, sz));
    int s = in->rm_reg ? gpr_read(in->rm, sz, in->high_rm, S0) : S0;
    if (sz == 4 && tr_opt_peep) {
        mul32_wide(0, s, sign, live);
        mov_reg(0, 0, S2);
        lsr_imm(1, 2, S2, 32); // logical shift also clears the upper half of RDX
        return;
    }
    if (sz == 8) {
        if (sign)
            smulh(S2, 0, s);
        else
            umulh(S2, 0, s);
        mul(1, S3, 0, s);
        if (sign) {
            asr_imm(1, S1, S3, 63);
            mul_flags(S2, S1, live);
        } else
            mul_flags(S2, XZR, live);
        mov_reg(1, 0, S3);
        mov_reg(1, 2, S2);
        return;
    }
    if (sign) {
        sext64(S1, 0, sz);
        sext64(S3, s, sz);
    } else {
        uext(S1, 0, sz);
        uext(S3, s, sz);
    }
    mul(1, S2, S1, S3);
    if (sign)
        sext64(S1, S2, sz);
    else
        uext(S1, S2, sz);
    mul_flags(S2, S1, live);
    if (sz == 4) {
        mov_reg(0, 0, S2);
        lsr_imm(1, S2, S2, 32);
        mov_reg(0, 2, S2);
    } else if (sz == 2) {
        bfi(1, 0, S2, 0, 16);
        lsr_imm(0, S2, S2, 16);
        bfi(1, 2, S2, 0, 16);
    } else
        bfi(1, 0, S2, 0, 16);
}

static void emit_imul(const Insn *in, int live) {
    int sz = in->sz;
    if (!in->rm_reg)
        ldst(1, sz, S0, addr_prepare(in, sz));
    int s = in->rm_reg ? in->rm : S0;
    if (tr_opt_peep && in->has_imm && !(live & (F_C | F_V)) && (sz == 4 || sz == 8)) {
        int sf = sz == 8;
        i64 iv = sf ? in->imm : (i64)(i32)in->imm;
        if (iv == 0) {
            mov_reg(sf, in->reg, XZR);
            return;
        }
        if (iv == 1) {
            if (!sf || in->reg != s)
                mov_reg(sf, in->reg, s);
            return;
        }
        if (iv == -1) {
            add_reg(sf, 1, 0, in->reg, XZR, s, 0);
            return;
        }
        if (iv > 0 && (iv & (iv - 1)) == 0) {
            int sh = __builtin_ctzll((u64)iv);
            if (sh < (sf ? 64 : 32)) {
                lsl_imm(sf, in->reg, s, sh);
                return;
            }
        }
        if (iv == 3 || iv == 5 || iv == 9) {
            add_reg(sf, 0, 0, in->reg, s, s, iv == 3 ? 1 : iv == 5 ? 2 : 3);
            return;
        }
    }
    int a = in->has_imm ? S1 : in->reg;
    if (in->has_imm)
        movimm(S1, (u64)in->imm);
    if (sz == 8) {
        if (live & (F_C | F_V)) {
            smulh(S3, a, s);
            mul(1, S2, a, s);
            asr_imm(1, S4, S2, 63);
            add_reg(1, 1, 1, XZR, S3, S4, 0);
            cset(S4, 0);
            add_imm(1, 0, 0, S4, S4, 1);
            rmif(S4, 0, 3);
            mov_reg(1, in->reg, S2);
        } else
            mul(1, in->reg, a, s);
        return;
    }
    if (sz == 4 && !(live & (F_C | F_V))) {
        mul(0, in->reg, a, s);
        return;
    }
    if (sz == 4 && tr_opt_peep) {
        mul32_wide(a, s, true, live);
        mov_reg(0, in->reg, S2);
        return;
    }
    sext64(S3, a, sz);
    sext64(S2, s, sz);
    mul(1, S2, S3, S2);
    sext64(S3, S2, sz);
    mul_flags(S2, S3, live);
    gpr_write(in->reg, sz, false, S2);
}

static void emit_div(const Insn *in) {
    int sz = in->sz;
    bool sign = in->sub;
    if (!in->rm_reg)
        ldst(1, sz, S0, addr_prepare(in, sz));
    int s = in->rm_reg ? gpr_read(in->rm, sz, in->high_rm, S0) : S0;
    if (sz == 4) {
        // edx:eax in 64 bits fits the hardware divider; a quotient that does not fit is #DE.
        if (sign)
            sext64(S1, s, 4);
        else
            uext(S1, s, 4);
        cbz(1, 1, S1, 2);
        svc(SVC_DE);
        mov_reg(0, S3, 0);
        logic_sh(1, 1, 0, S3, S3, 2, 0, 32);
        if (sign)
            sdiv(1, S2, S3, S1);
        else
            udiv(1, S2, S3, S1);
        if (sign)
            sext64(S4, S2, 4);
        else
            uext(S4, S2, 4);
        logic_reg(1, 2, 0, S4, S4, S2);
        cbz(0, 1, S4, 2);
        svc(SVC_DE);
        msub(1, S3, S2, S1, S3);
        mov_reg(0, 0, S2);
        mov_reg(0, 2, S3);
        return;
    }
    if (sz == 8) {
        cbz(1, 1, s, 2);
        svc(SVC_DE);
        u32 *to_slow;
        if (sign) {
            logic_sh(1, 2, 0, S1, 2, 0, 2, 63); // rdx ^ (rax >> 63), arithmetic
            to_slow = tr_cc;
            cbz(1, 1, S1, 0);
            add_imm(1, 0, 0, S1, s, 1);
            u32 *to_slow2 = tr_cc;
            cbz(0, 1, S1, 0);
            sdiv(1, S2, 0, s);
            msub(1, S3, S2, s, 0);
            mov_reg(1, 0, S2);
            mov_reg(1, 2, S3);
            u32 *done = tr_cc;
            b_rel(0);
            *to_slow |= ((u32)(tr_cc - to_slow) & 0x7ffff) << 5;
            *to_slow2 |= ((u32)(tr_cc - to_slow2) & 0x7ffff) << 5;
            mov_reg(1, S2, s);
            mov_reg(1, S0, 0);
            mov_reg(1, S1, 2);
            movimm(S3, 8 | 1 << 8);
            svc(SVC_H_DIV);
            mov_reg(1, 0, S0);
            mov_reg(1, 2, S1);
            *done |= (u32)(tr_cc - done) & 0x3ffffff;
        } else {
            to_slow = tr_cc;
            cbz(1, 1, 2, 0);
            udiv(1, S2, 0, s);
            msub(1, S3, S2, s, 0);
            mov_reg(1, 0, S2);
            mov_reg(1, 2, S3);
            u32 *done = tr_cc;
            b_rel(0);
            *to_slow |= ((u32)(tr_cc - to_slow) & 0x7ffff) << 5;
            mov_reg(1, S2, s);
            mov_reg(1, S0, 0);
            mov_reg(1, S1, 2);
            movimm(S3, 8);
            svc(SVC_H_DIV);
            mov_reg(1, 0, S0);
            mov_reg(1, 2, S1);
            *done |= (u32)(tr_cc - done) & 0x3ffffff;
        }
        return;
    }
    // 8-bit divides AX, 16-bit divides DX:AX. The quotient has to fit the low half.
    if (sign)
        sext64(S1, s, sz);
    else
        uext(S1, s, sz);
    cbz(1, 1, S1, 2);
    svc(SVC_DE);
    uext(S0, 0, 2); // AX
    if (sz == 2) {
        uext(S3, 2, 2); // DX
        logic_sh(1, 1, 0, S0, S0, S3, 0, 16);
        if (sign)
            sext64(S0, S0, 4);
    } else if (sign)
        sext64(S0, S0, 2);
    if (sign)
        sdiv(1, S2, S0, S1);
    else
        udiv(1, S2, S0, S1);
    if (sign)
        sext64(S4, S2, sz);
    else
        uext(S4, S2, sz);
    logic_reg(1, 2, 0, S4, S4, S2);
    cbz(0, 1, S4, 2);
    svc(SVC_DE);
    msub(1, S3, S2, S1, S0);
    if (sz == 2) {
        bfi(1, 0, S2, 0, 16);
        bfi(1, 2, S3, 0, 16);
    } else {
        bfi(1, 0, S2, 0, 8);
        bfi(1, 0, S3, 8, 8);
    }
}

// ---- bit operations ----
static void emit_bt(const Insn *in, int live) {
    int sz = in->sz, bits = sz * 8, sub = in->sub;
    bool mem = !in->rm_reg;
    if (in->lock && (!mem || sub == 0)) {
        emit_ud();
        return;
    }
    if (in->has_imm && !in->lock) {
        // Immediate bit index: direct RMIF for CF and 1-insn logical immediate for BTS/BTR/BTC.
        int bit = (int)((u64)in->imm & (u64)(bits - 1));
        Addr a = {0};
        if (mem) {
            a = addr_prepare(in, sz);
            ldst(1, sz, S0, a);
        }
        int v = mem ? S0 : in->rm;
        if (sub) {
            u64 mask = 1ULL << bit;
            u32 enc = 0;
            int opc = sub == 1 ? 1 : sub == 2 ? 0 : 2; // ORR / AND(~mask) / EOR
            logimm(sub == 2 ? ~mask : mask, 1, &enc);
            int dst = (!mem && sz >= 4 && !(live & F_C)) ? in->rm : S2;
            E(0x92000000u | (u32)opc << 29 | enc | (u32)v << 5 | (u32)dst);
            if (mem)
                ldst(0, sz, dst, a);
            else if (dst != in->rm) {
                if (live & F_C) {
                    rmif(v, (bit - 1) & 63, 2);
                    cfinv();
                }
                gpr_write(in->rm, sz, false, dst);
                return;
            } else if (sz == 4) {
                mov_reg(0, in->rm, in->rm);
            }
        }
        if (live & F_C) {
            rmif(v, (bit - 1) & 63, 2);
            cfinv();
        }
        return;
    }
    int cnt = S1;
    Addr a = {0};
    int addr = -1;
    if (in->has_imm)
        movimm(S1, (u64)in->imm & (bits - 1));
    else if (!mem)
        and_imm_w(S1, in->reg, bits - 1);
    else {
        // The bit offset is signed and can reach outside the addressed operand.
        addr = addr_reg(in);
        sext64(S3, in->reg, sz);
        asr_imm(1, S3, S3, bits == 64 ? 6 : bits == 32 ? 5 : 4);
        add_reg(!tr_compat, 0, 0, AD, addr, S3, log2sz(sz));
        addr = AD;
        and_imm_w(S1, in->reg, bits - 1);
    }
    if (mem && addr < 0) {
        if (in->lock || sub) {
            addr = addr_reg(in);
        }
    }
    if (in->lock) {
        movimm(S4, 1);
        var_shift(1, 0, S4, S4, cnt);
        lse(sub == 1 ? 3 : sub == 2 ? 1 : 2, sz, S4, S0, addr);
        var_shift(1, 1, S3, S0, cnt);
        if (live & F_C) {
            rmif(S3, 63, 2);
            cfinv();
        }
        return;
    }
    if (mem) {
        if (addr >= 0) {
            a.base = addr;
            a.imm = 0;
            a.reg_form = false;
        } else
            a = addr_prepare(in, sz);
        ldst(1, sz, S0, a);
    }
    int v = mem ? S0 : in->rm;
    var_shift(1, 1, S3, v, cnt);
    if (sub) {
        movimm(S4, 1);
        var_shift(1, 0, S4, S4, cnt);
        logic_reg(1, sub == 1 ? 1 : sub == 2 ? 0 : 2, sub == 2, S2, v, S4);
        if (mem)
            ldst(0, sz, S2, a);
        else
            gpr_write(in->rm, sz, false, S2);
    } else if (!mem && sz == 4) {
        // bt does not write its register operand.
    }
    if (live & F_C) {
        rmif(S3, 63, 2);
        cfinv();
    }
}

static void emit_popcnt_swar(void) {
    // Pure-integer 64-bit SWAR popcnt (S1 -> S2; clobbers S2, S3).
    // The final count fits in the low byte of S2.
    lsr_imm(1, S2, S1, 1);
    and_imm_x(S2, S2, 0x5555555555555555ULL);
    add_reg(1, 1, 0, S2, S1, S2, 0);          // S2 = S1 - ((S1 >> 1) & 0x5555...)
    and_imm_x(S3, S2, 0x3333333333333333ULL);
    lsr_imm(1, S2, S2, 2);
    and_imm_x(S2, S2, 0x3333333333333333ULL);
    add_reg(1, 0, 0, S2, S3, S2, 0);          // S2 = (S2 & 0x3333...) + ((S2 >> 2) & 0x3333...)
    add_reg_sh(1, 0, 0, S2, S2, S2, 1, 4);    // S2 = S2 + (S2 >> 4)
    and_imm_x(S2, S2, 0x0f0f0f0f0f0f0f0fULL);
    add_reg_sh(1, 0, 0, S2, S2, S2, 1, 8);
    add_reg_sh(1, 0, 0, S2, S2, S2, 1, 16);
    add_reg_sh(1, 0, 0, S2, S2, S2, 1, 32);
    and_imm_x(S2, S2, 0x7fULL);
}

static void emit_bitscan(const Insn *in, int live) {
    int sz = in->sz, sf = sz == 8;
    if (!in->rm_reg)
        ldst(1, sz, S0, addr_prepare(in, sz));
    int s0 = in->rm_reg ? in->rm : S0;
    bool direct = in->op == OP_POPCNT && tr_opt_hw_popcnt && tr_has_isa_cssc && sz >= 4;
    int s1 = (sz == 8 || direct) ? s0 : S1;
    if (sz != 8 && !direct)
        uext(S1, s0, sz);
    if (in->op == OP_BSF || in->op == OP_BSR) {
        logic_reg(1, 3, 0, XZR, s1, s1); // Z set for a zero source; the other flags are undefined
        if (in->op == OP_BSF) {
            if (tr_has_isa_cssc) {
                ctz(1, S2, s1);
            } else {
                rbit(1, S2, s1);
                clz(1, S2, S2);
            }
        } else {
            clz(1, S2, s1);
            E(0xD2401400u | (u32)S2 << 5 | (u32)S2); // eor x22, x22, #63 (= 63 - clz)
        }
        if (sz == 2) {
            mov_reg(0, S3, in->reg);
            csel(0, S3, S3, S2, 0);
            bfi(1, in->reg, S3, 0, 16);
        } else if (sz == 4) {
            // A zero source leaves the register unchanged, including its top half.
            csel(1, in->reg, in->reg, S2, 0);
        } else
            csel(sf, in->reg, in->reg, S2, 0);
        if (live & F_P)
            mov_reg(0, R_PF, s1);
        return;
    }
    // CNT Wd, Wn ignores the upper half. Preserve other guest bits
    // only for a 16-bit destination. The result also supplies ZF even
    // when the input register aliases the destination.
    if (sz == 8 && !direct)
        mov_reg(1, S1, s1);
    if (tr_opt_hw_popcnt && tr_has_isa_cssc) {
        cnt(sf, direct ? in->reg : S2, s1);
    } else if (tr_opt_hw_popcnt && (!tr_hybrid || tr_cpl == 3)) {
        // Hardware NEON POPCNT (4 insns vs 13-insn SWAR): ZF for a zero source, other arith flags clear.
        // Uses v27 (outside YMM8..15 cache pool {v24,v25,v29,v31}) so YMM cache stays warm.
        // In hybrid Ring-3, if CR0.TS=1 traps EC=0x07 on fmov d27, x17, Monitor/monitor.c emulates
        // this exact 4-word sequence in EL1 without delivering a spurious #NM.
        // Encodings: 0x9E67023B, 0x0E205B7B, 0x0E31BB7B, 0x1E260376.
        enum { V_POP = 27 };
        E(0x9E670000u | (u32)S1 << 5 | V_POP);
        E(0x0E205800u | V_POP << 5 | V_POP);
        E(0x0E31B800u | V_POP << 5 | V_POP);
        E(0x1E260000u | V_POP << 5 | (u32)S2);
    } else if (tr_opt_hw_popcnt) {
        // Ring-0 hybrid M1-M3 fast path: guard NEON POPCNT on CR0.TS == 0 (bit 3) so it
        // never triggers a spurious #NM when CR0.TS=1 (falls back to pure-integer SWAR).
        // Uses v27 (outside YMM8..15 cache pool {v24,v25,v29,v31,v26,v30}).
        Addr cr0_a = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, cr0)};
        ldst(1, 4, S2, cr0_a);
        u32 *slow = tr_cc;
        tbz(1, S2, 3, 0);
        enum { V_POP = 27 };
        E(0x9E670000u | (u32)S1 << 5 | V_POP);
        E(0x0E205800u | V_POP << 5 | V_POP);
        E(0x0E31B800u | V_POP << 5 | V_POP);
        E(0x1E260000u | V_POP << 5 | (u32)S2);
        u32 *done = tr_cc;
        b_rel(0);
        *slow |= ((u32)(tr_cc - slow) & 0x3fffu) << 5;
        emit_popcnt_swar();
        *done |= (u32)(tr_cc - done) & 0x3ffffffu;
    } else {
        // Pure-integer 64-bit SWAR popcnt (LC_HVDBT_NO_HW_POPCNT=1).
        emit_popcnt_swar();
    }
    if (!direct)
        gpr_write(in->reg, sz, false, S2);
    if (live & F_NZCV) {
        // Count is in 0..64, so TST clears N and V along with host C.
        int count = direct ? in->reg : S2;
        logic_reg(0, 3, 0, XZR, count, count);
        if (live & F_C)
            cfinv();
    }
    if (live & F_P)
        movimm(R_PF, 1);
    if (live & F_A)
        mov_reg(1, R_AF, R_PF);
}

// ---- strings ----
static void emit_rle_fill_upto63(int dst_reg, int len_reg, int fill_reg) {
    u32 *b32 = tr_cc;
    tbz(0, len_reg, 5, 0);
    E(0xA9000000u | (0u << 15) | ((u32)fill_reg << 10) | ((u32)dst_reg << 5) | (u32)fill_reg);
    E(0xA9000000u | (2u << 15) | ((u32)fill_reg << 10) | ((u32)dst_reg << 5) | (u32)fill_reg);
    add_imm(1, 0, 0, dst_reg, dst_reg, 32);
    *b32 |= ((u32)(tr_cc - b32) & 0x3fffu) << 5;

    u32 *b16 = tr_cc;
    tbz(0, len_reg, 4, 0);
    E(0xA9000000u | (0u << 15) | ((u32)fill_reg << 10) | ((u32)dst_reg << 5) | (u32)fill_reg);
    add_imm(1, 0, 0, dst_reg, dst_reg, 16);
    *b16 |= ((u32)(tr_cc - b16) & 0x3fffu) << 5;

    u32 *b8 = tr_cc;
    tbz(0, len_reg, 3, 0);
    E(0xF8000400u | (8u << 12) | ((u32)dst_reg << 5) | (u32)fill_reg);
    *b8 |= ((u32)(tr_cc - b8) & 0x3fffu) << 5;

    u32 *b4 = tr_cc;
    tbz(0, len_reg, 2, 0);
    E(0xB8000400u | (4u << 12) | ((u32)dst_reg << 5) | (u32)fill_reg);
    *b4 |= ((u32)(tr_cc - b4) & 0x3fffu) << 5;

    u32 *b2 = tr_cc;
    tbz(0, len_reg, 1, 0);
    E(0x78000400u | (2u << 12) | ((u32)dst_reg << 5) | (u32)fill_reg);
    *b2 |= ((u32)(tr_cc - b2) & 0x3fffu) << 5;

    u32 *b1 = tr_cc;
    tbz(0, len_reg, 0, 0);
    E(0x38000400u | (1u << 12) | ((u32)dst_reg << 5) | (u32)fill_reg);
    *b1 |= ((u32)(tr_cc - b1) & 0x3fffu) << 5;
}

static void emit_string(const Insn *in, int live) {
    int sz = in->sz, sub = in->sub, ls = log2sz(sz);
    if (in->addr16 || in->seg) {
        emit_stop(in->rip, "string instruction with an address-size or segment override");
        return;
    }
    bool addr32_64 = (!tr_compat && in->addr32);
    int cnt_sf = (!tr_compat && !in->addr32) ? 1 : 0;
    int sf = cnt_sf;
    u32 *start = tr_cc;
    u32 *skip = 0;
    Addr rsi = {.base = addr32_64 ? S3 : 6}, rdi = {.base = addr32_64 ? AD : 7};
    u32 *const_done = NULL, *const_done_bwd = NULL, *const_done_rle = NULL, *const_done_pg_rle = NULL;
    bool skip_dyn_fast = false;
    if (in->rep && !addr32_64 && ((tr_const_gpr_mask >> 1) & 1u) && (sub == 0 || sub == 2)) {
        u64 cnt = tr_compat ? (u32)tr_const_gpr_val[1] : tr_const_gpr_val[1];
        if (cnt == 0)
            return;
        if (cnt == 1) {
            E(0xF9400000u | (u32)(offsetof(EngineCtx, df) / 8) << 10 | CTX << 5 | S4);
            if (sub == 0) {
                ldst(1, sz, S2, rsi);
                ldst(0, sz, S2, rdi);
                add_reg(sf, 0, 0, 6, 6, S4, ls);
                add_reg(sf, 0, 0, 7, 7, S4, ls);
            } else {
                ldst(0, sz, 0, rdi);
                add_reg(sf, 0, 0, 7, 7, S4, ls);
            }
            mov_reg(sf, 1, XZR);
            return;
        }
        if (cnt >= 2 && cnt <= 64 && cnt * (u64)sz <= 64 && !tr_no_bulk_rep) {
            u32 bytes = (u32)(cnt * (u64)sz);
            u32 back_off = bytes - (u32)sz;
            E(0xF9400000u | (u32)(offsetof(EngineCtx, df) / 8) << 10 | CTX << 5 | S4);
            u32 *bwd_df = tr_cc;
            tbz(1, S4, 63, 0);
            and_imm_w(S0, 7, 0xfff);
            add_imm(0, 0, 0, S0, S0, bytes - 1);
            u32 *slow_p1 = tr_cc;
            tbz(1, S0, 12, 0);
            u32 *slow_p2 = NULL;
            u32 *slow_ovl = NULL;
            if (sub == 0) {
                and_imm_w(S0, 6, 0xfff);
                add_imm(0, 0, 0, S0, S0, bytes - 1);
                slow_p2 = tr_cc;
                tbz(1, S0, 12, 0);
                if (bytes >= 16) {
                    add_reg(1, 1, 0, S0, 7, 6, 0); // x16 = rdi - rsi; bail to element loop if 0 <= rdi - rsi < 16
                    lsr_imm(1, S0, S0, 4);
                    slow_ovl = tr_cc;
                    cbz(0, 1, S0, 0);
                }
            }
            if (sub == 0) {
                if (bytes >= 16) {
                    u32 off = 0;
                    for (; off + 16 <= bytes; off += 16) {
                        u32 imm7 = (off / 8) & 0x7fu;
                        E(0xA9400000u | (imm7 << 15) | ((u32)S3 << 10) | (6u << 5) | (u32)S2); // ldp x22, x23, [x6, #off]
                        E(0xA9000000u | (imm7 << 15) | ((u32)S3 << 10) | (7u << 5) | (u32)S2); // stp x22, x23, [x7, #off]
                    }
                    for (u32 w = 8; w >= 1; w >>= 1) {
                        if (bytes - off >= w) {
                            ldst(1, (int)w, S2, (Addr){.base = 6, .imm = (i64)off});
                            ldst(0, (int)w, S2, (Addr){.base = 7, .imm = (i64)off});
                            off += w;
                        }
                    }
                } else {
                    for (u32 k = 0; k < (u32)cnt; k++) {
                        Addr rs = {.base = 6, .imm = (i64)(k * (u32)sz)};
                        Addr rd = {.base = 7, .imm = (i64)(k * (u32)sz)};
                        ldst(1, sz, S2, rs);
                        ldst(0, sz, S2, rd);
                    }
                }
                add_imm(sf, 0, 0, 6, 6, bytes);
            } else {
                int fill_r = 0;
                u64 elem_mask = (sz == 8) ? ~0ULL : ((1ULL << (sz * 8)) - 1ULL);
                if ((tr_const_gpr_mask & 1u) && (tr_const_gpr_val[0] & elem_mask) == 0ULL) {
                    fill_r = XZR;
                } else if (sz != 8) {
                    ubfx(1, S2, 0, 0, sz * 8);
                    int stop_w = (bytes >= 8) ? 64 : (bytes >= 4) ? 32 : 16;
                    for (int width = sz * 8; width < stop_w; width *= 2)
                        logic_sh(1, 1, 0, S2, S2, S2, 0, width);
                    fill_r = S2;
                }
                u32 off = 0;
                for (; off + 16 <= bytes; off += 16) {
                    u32 imm7 = (off / 8) & 0x7fu;
                    E(0xA9000000u | (imm7 << 15) | ((u32)fill_r << 10) | (7u << 5) | (u32)fill_r); // stp fill, fill, [x7, #off]
                }
                for (u32 w = 8; w >= 1; w >>= 1) {
                    if (bytes - off >= w) {
                        ldst(0, (int)w, fill_r, (Addr){.base = 7, .imm = (i64)off});
                        off += w;
                    }
                }
            }
            add_imm(sf, 0, 0, 7, 7, bytes);
            mov_reg(sf, 1, XZR);
            const_done = tr_cc;
            b_rel(0);

            // Backward (DF == -1) constant-count fast path: range [ptr - back_off .. ptr + sz - 1].
            *bwd_df |= ((u32)(tr_cc - bwd_df) & 0x3fffu) << 5;
            u32 *bslow[5] = {NULL, NULL, NULL, NULL, NULL};
            and_imm_w(S0, 7, 0xfff);
            add_imm(0, 1, 0, S1, S0, back_off);
            bslow[0] = tr_cc;
            tbz(1, S1, 31, 0);
            if (sz > 1) {
                add_imm(0, 0, 0, S0, S0, (u32)(sz - 1));
                bslow[1] = tr_cc;
                tbz(1, S0, 12, 0);
            }
            if (sub == 0) {
                and_imm_w(S0, 6, 0xfff);
                add_imm(0, 1, 0, S1, S0, back_off);
                bslow[2] = tr_cc;
                tbz(1, S1, 31, 0);
                if (sz > 1) {
                    add_imm(0, 0, 0, S0, S0, (u32)(sz - 1));
                    bslow[3] = tr_cc;
                    tbz(1, S0, 12, 0);
                }
                if (bytes >= 16) {
                    add_reg(1, 1, 0, S0, 6, 7, 0); // x16 = rsi - rdi; bail if 0 <= rsi - rdi < 16
                    lsr_imm(1, S0, S0, 4);
                    bslow[4] = tr_cc;
                    cbz(0, 1, S0, 0);
                }
                if (bytes >= 16) {
                    add_imm(sf, 1, 0, S0, 6, back_off);
                    add_imm(sf, 1, 0, S1, 7, back_off);
                    u32 rem = bytes;
                    for (u32 w = 1; w <= 4; w <<= 1) {
                        if (rem & w) {
                            rem -= w;
                            ldst(1, (int)w, S2, (Addr){.base = S0, .imm = (i64)rem});
                            ldst(0, (int)w, S2, (Addr){.base = S1, .imm = (i64)rem});
                        }
                    }
                    while (rem >= 16) {
                        rem -= 16;
                        u32 imm7 = (rem / 8) & 0x7fu;
                        E(0xA9400000u | (imm7 << 15) | ((u32)S3 << 10) | ((u32)S0 << 5) | (u32)S2);
                        E(0xA9000000u | (imm7 << 15) | ((u32)S3 << 10) | ((u32)S1 << 5) | (u32)S2);
                    }
                    if (rem == 8) {
                        ldst(1, 8, S2, (Addr){.base = S0});
                        ldst(0, 8, S2, (Addr){.base = S1});
                    }
                } else {
                    for (u32 k = 0; k < (u32)cnt; k++) {
                        Addr rs = {.base = 6, .imm = -(i64)(k * (u32)sz)};
                        Addr rd = {.base = 7, .imm = -(i64)(k * (u32)sz)};
                        ldst(1, sz, S2, rs);
                        ldst(0, sz, S2, rd);
                    }
                }
                add_imm(sf, 1, 0, 6, 6, bytes);
            } else {
                int fill_r = 0;
                u64 elem_mask = (sz == 8) ? ~0ULL : ((1ULL << (sz * 8)) - 1ULL);
                if ((tr_const_gpr_mask & 1u) && (tr_const_gpr_val[0] & elem_mask) == 0ULL) {
                    fill_r = XZR;
                } else if (sz != 8) {
                    ubfx(1, S2, 0, 0, sz * 8);
                    int stop_w = (bytes >= 8) ? 64 : (bytes >= 4) ? 32 : 16;
                    for (int width = sz * 8; width < stop_w; width *= 2)
                        logic_sh(1, 1, 0, S2, S2, S2, 0, width);
                    fill_r = S2;
                }
                add_imm(sf, 1, 0, S1, 7, back_off);
                u32 off = 0;
                for (; off + 16 <= bytes; off += 16) {
                    u32 imm7 = (off / 8) & 0x7fu;
                    E(0xA9000000u | (imm7 << 15) | ((u32)fill_r << 10) | ((u32)S1 << 5) | (u32)fill_r);
                }
                for (u32 w = 8; w >= 1; w >>= 1) {
                    if (bytes - off >= w) {
                        ldst(0, (int)w, fill_r, (Addr){.base = S1, .imm = (i64)off});
                        off += w;
                    }
                }
            }
            add_imm(sf, 1, 0, 7, 7, bytes);
            mov_reg(sf, 1, XZR);
            const_done_bwd = tr_cc;
            b_rel(0);

            u32 *slow_ovl_not1 = NULL;
            u32 *slow_pg_not1 = NULL;
            u32 *slow_pg_wrap = NULL;
            if (sub == 0 && sz == 1 && bytes >= 16 && slow_ovl) {
                *slow_ovl |= ((u32)(tr_cc - slow_ovl) & 0x7ffffu) << 5;
                slow_ovl = NULL;
                add_reg(1, 1, 0, S0, 7, 6, 0);
                add_imm(1, 1, 0, S0, S0, 1);
                slow_ovl_not1 = tr_cc;
                cbz(1, 1, S0, 0);
                ldst(1, 1, S2, rsi);
                for (int width = 8; width < 64; width *= 2)
                    logic_sh(1, 1, 0, S2, S2, S2, 0, width);
                u32 *same_pg_fill = tr_cc;
                u32 off = 0;
                for (; off + 16 <= bytes; off += 16) {
                    u32 imm7 = (off / 8) & 0x7fu;
                    E(0xA9000000u | (imm7 << 15) | ((u32)S2 << 10) | (7u << 5) | (u32)S2);
                }
                for (u32 w = 8; w >= 1; w >>= 1) {
                    if (bytes - off >= w) {
                        ldst(0, (int)w, S2, (Addr){.base = 7, .imm = (i64)off});
                        off += w;
                    }
                }
                add_imm(sf, 0, 0, 6, 6, bytes);
                add_imm(sf, 0, 0, 7, 7, bytes);
                mov_reg(sf, 1, XZR);
                const_done_rle = tr_cc;
                b_rel(0);

                // Page-crossing RLE (bytes 16..64, rdi - rsi == 1): read [rsi] first, then fill Page A & commit before Page B.
                *slow_p1 |= ((u32)(tr_cc - slow_p1) & 0x3fffu) << 5;
                slow_p1 = NULL;
                if (slow_p2) {
                    *slow_p2 |= ((u32)(tr_cc - slow_p2) & 0x3fffu) << 5;
                    slow_p2 = NULL;
                }
                add_reg(1, 1, 0, S0, 7, 6, 0);
                add_imm(1, 1, 0, S0, S0, 1);
                slow_pg_not1 = tr_cc;
                cbz(1, 1, S0, 0);
                if (tr_compat) {
                    add_imm(1, 0, 0, S0, 7, bytes);
                    lsr_imm(1, S0, S0, 32);
                    slow_pg_wrap = tr_cc;
                    cbz(1, 1, S0, 0);
                }
                ldst(1, 1, S2, rsi);
                for (int width = 8; width < 64; width *= 2)
                    logic_sh(1, 1, 0, S2, S2, S2, 0, width);
                and_imm_w(S0, 7, 0xfff);
                movimm(S1, 4096);
                add_reg(0, 1, 0, S0, S1, S0, 0);
                add_imm(0, 1, 0, S1, S0, bytes);
                tbz(0, S1, 31, (int)(same_pg_fill - tr_cc)); // zero-NZCV: if n1 >= bytes, all dst bytes fit on 1 page
                mov_reg(1, S3, 7);
                emit_rle_fill_upto63(S3, S0, S2);
                add_reg(sf, 0, 0, 6, 6, S0, 0);
                mov_reg(sf, 7, S3);
                add_reg(sf, 1, 0, 1, 1, S0, 0);
                movimm(S1, bytes);
                add_reg(0, 1, 0, S0, S1, S0, 0);
                emit_rle_fill_upto63(S3, S0, S2);
                add_reg(sf, 0, 0, 6, 6, S0, 0);
                mov_reg(sf, 7, S3);
                mov_reg(sf, 1, XZR);
                const_done_pg_rle = tr_cc;
                b_rel(0);
            }

            if (slow_p1)
                *slow_p1 |= ((u32)(tr_cc - slow_p1) & 0x3fffu) << 5;
            if (slow_p2)
                *slow_p2 |= ((u32)(tr_cc - slow_p2) & 0x3fffu) << 5;
            if (slow_ovl)
                *slow_ovl |= ((u32)(tr_cc - slow_ovl) & 0x7ffffu) << 5;
            if (slow_ovl_not1)
                *slow_ovl_not1 |= ((u32)(tr_cc - slow_ovl_not1) & 0x7ffffu) << 5;
            if (slow_pg_not1)
                *slow_pg_not1 |= ((u32)(tr_cc - slow_pg_not1) & 0x7ffffu) << 5;
            if (slow_pg_wrap)
                *slow_pg_wrap |= ((u32)(tr_cc - slow_pg_wrap) & 0x7ffffu) << 5;
            for (int b = 0; b < 4; b++)
                if (bslow[b])
                    *bslow[b] |= ((u32)(tr_cc - bslow[b]) & 0x3fffu) << 5;
            if (bslow[4])
                *bslow[4] |= ((u32)(tr_cc - bslow[4]) & 0x7ffffu) << 5;
            skip_dyn_fast = true;
        }
    }
    if (in->rep && (sub == 1 || sub == 4)) {
        // Preload DF<<ls and SCAS lhs once; scan without reloading DF or computing full flags on every byte.
        skip = tr_cc;
        cbz(0, sf, 1, 0);
        E(0xF9400000u | (u32)(offsetof(EngineCtx, df) / 8) << 10 | CTX << 5 | S4);
        if (ls)
            lsl_imm(1, S4, S4, ls);
        int lhs = S0, rhs = S1;
        if (sub == 4) {
            rhs = S0;
            if (sz == 1) {
                and_imm_w(S3, 0, 0xff);
                lhs = S3;
            } else if (sz == 2) {
                and_imm_w(S3, 0, 0xffff);
                lhs = S3;
            } else {
                lhs = 0;
            }
        }
        u32 *swar_br_stop = NULL;
        u32 *cmps_swar_mismatch = NULL;
        u32 *cmps_swar_eq_done = NULL;
        if (in->rep == 0xF2 && sub == 4 && sz == 1 && !tr_no_bulk_rep && !addr32_64) {
            tr_ad_cache_forget();
            u32 *to_byte_neg = tr_cc;
            tbz(1, S4, 63, 0);
            add_imm(1, 1, 1, XZR, 1, 8);
            u32 *to_byte_cnt = tr_cc;
            b_cond(9, 0); // b.ls byte_loop (rcx <= 8)
            and_imm_w(S0, 7, 0xfff);
            add_imm(0, 1, 1, XZR, S0, 4088);
            u32 *to_byte_page = tr_cc;
            b_cond(8, 0); // b.hi byte_loop (within 8B of page end)
            movimm(S0, 0x0101010101010101ULL);
            mul(1, S5, S3, S0);
            lsl_imm(1, AD, S0, 7); // AD = 0x8080808080808080
            u32 *swar_loop = tr_cc;
            ldst(1, 8, S1, rdi);
            logic_reg(1, 2, 0, S1, S1, S5);
            add_reg(1, 1, 0, S2, S1, S0, 0);
            logic_reg(1, 0, 1, S2, S2, S1);
            logic_reg(1, 0, 0, S2, S2, AD);
            swar_br_stop = tr_cc;
            cbz(1, 1, S2, 0); // cbnz S2, swar_hit
            add_imm(sf, 0, 0, 7, 7, 8);
            add_imm(1, 1, 0, 1, 1, 8);
            add_imm(1, 1, 1, XZR, 1, 8);
            u32 *swar_rem = tr_cc;
            b_cond(9, 0); // b.ls byte_loop
            and_imm_w(S1, 7, 0xfff);
            add_imm(0, 1, 1, XZR, S1, 4088);
            u32 *swar_pg2 = tr_cc;
            b_cond(8, 0); // b.hi byte_loop
            and_imm_w(S1, 1, 120);
            cbz(1, 0, S1, (int)(swar_loop - tr_cc));
            *to_byte_neg |= ((u32)(tr_cc - to_byte_neg) & 0x3fffu) << 5;
            *to_byte_cnt |= ((u32)(tr_cc - to_byte_cnt) & 0x7ffffu) << 5;
            *to_byte_page |= ((u32)(tr_cc - to_byte_page) & 0x7ffffu) << 5;
            *swar_rem |= ((u32)(tr_cc - swar_rem) & 0x7ffffu) << 5;
            *swar_pg2 |= ((u32)(tr_cc - swar_pg2) & 0x7ffffu) << 5;
        } else if (in->rep == 0xF3 && sub == 1 && sz == 1 && !tr_no_bulk_rep && !addr32_64) {
            u32 *c_neg = tr_cc;
            tbz(1, S4, 63, 0);
            lsr_imm(sf, S2, 1, 3);
            u32 *c_cnt = tr_cc;
            cbz(0, sf, S2, 0); // rcx < 8 -> byte loop (NZCV untouched)
            and_imm_w(S2, 6, 0xfff);
            add_imm(0, 0, 0, S2, S2, 7);
            and_imm_w(S3, 7, 0xfff);
            add_imm(0, 0, 0, S3, S3, 7);
            logic_reg(0, 1, 0, S2, S2, S3);
            u32 *c_page = tr_cc;
            tbz(1, S2, 12, 0); // either pointer within 8B of page end -> byte loop
            u32 *cmps_swar_loop = tr_cc;
            ldst(1, 8, S0, rsi);
            ldst(1, 8, S1, rdi);
            logic_reg(1, 2, 0, S2, S0, S1);
            cmps_swar_mismatch = tr_cc;
            cbz(1, 1, S2, 0);
            add_imm(sf, 0, 0, 6, 6, 8);
            add_imm(sf, 0, 0, 7, 7, 8);
            add_imm(sf, 1, 0, 1, 1, 8);
            cmps_swar_eq_done = tr_cc;
            cbz(0, sf, 1, 0);
            lsr_imm(sf, S2, 1, 3);
            u32 *c_rem = tr_cc;
            cbz(0, sf, S2, 0);
            and_imm_w(S2, 6, 0xfff);
            add_imm(0, 0, 0, S2, S2, 7);
            and_imm_w(S3, 7, 0xfff);
            add_imm(0, 0, 0, S3, S3, 7);
            logic_reg(0, 1, 0, S2, S2, S3);
            u32 *c_pg2 = tr_cc;
            tbz(1, S2, 12, 0);
            and_imm_w(S2, 1, 120);
            cbz(1, 0, S2, (int)(cmps_swar_loop - tr_cc));
            *c_neg |= ((u32)(tr_cc - c_neg) & 0x3fffu) << 5;
            *c_cnt |= ((u32)(tr_cc - c_cnt) & 0x7ffffu) << 5;
            *c_page |= ((u32)(tr_cc - c_page) & 0x3fffu) << 5;
            *c_rem |= ((u32)(tr_cc - c_rem) & 0x7ffffu) << 5;
            *c_pg2 |= ((u32)(tr_cc - c_pg2) & 0x3fffu) << 5;
        }
        u32 *elem = tr_cc;
        if (addr32_64) {
            tr_ad_cache_forget();
            if (sub == 1)
                mov_reg(0, S3, 6); // zero-extend ESI without mutating RSI before memop
            mov_reg(0, AD, 7);     // zero-extend EDI without mutating RDI before memop
        }
        if (sub == 4) {
            ldst(1, sz, S0, rdi);
            add_reg(sf, 0, 0, 7, 7, S4, 0);
        } else {
            ldst(1, sz, S0, rsi);
            ldst(1, sz, S1, rdi);
            add_reg(sf, 0, 0, 6, 6, S4, 0);
            add_reg(sf, 0, 0, 7, 7, S4, 0);
        }
        add_imm(sf, 1, 0, 1, 1, 1);
        logic_reg(sz == 8, 2, 0, S2, lhs, rhs);
        u32 *br_stop = tr_cc;
        cbz(in->rep == 0xF3 ? 1 : 0, sz == 8, S2, 0);
        u32 *br_zero = tr_cc;
        cbz(0, sf, 1, 0);
        and_imm_w(S2, 1, 15);
        cbz(1, 0, S2, (int)(elem - tr_cc));
        // Interrupt checkpoint every 16 elements: materialize F_ARITH before jumping to start.
        alu_value(ALU_SUB, sz, S2, lhs, rhs);
        alu_flags(ALU_SUB, sz, F_ARITH, lhs, rhs, S2);
        b_rel((int)(start - tr_cc));
        if (swar_br_stop) {
            *swar_br_stop |= ((u32)(tr_cc - swar_br_stop) & 0x7ffffu) << 5;
            rbit(1, S2, S2);
            clz(1, S2, S2);
            lsr_imm(1, S2, S2, 3);
            add_imm(1, 0, 0, S2, S2, 1);
            add_reg(sf, 0, 0, 7, 7, S2, 0);
            add_reg(1, 1, 0, 1, 1, S2, 0);
            mov_reg(0, S0, S3);
        }
        if (cmps_swar_mismatch) {
            *cmps_swar_mismatch |= ((u32)(tr_cc - cmps_swar_mismatch) & 0x7ffffu) << 5;
            if (tr_has_isa_cssc)
                ctz(1, S2, S2);
            else {
                rbit(1, S2, S2);
                clz(1, S2, S2);
            }
            lsr_imm(1, S2, S2, 3);
            if (live) {
                lsl_imm(1, S3, S2, 3);
                var_shift(1, 1, S0, S0, S3);
                var_shift(1, 1, S1, S1, S3);
                and_imm_w(S0, S0, 0xff);
                and_imm_w(S1, S1, 0xff);
            }
            add_imm(1, 0, 0, S2, S2, 1);
            add_reg(sf, 0, 0, 6, 6, S2, 0);
            add_reg(sf, 0, 0, 7, 7, S2, 0);
            add_reg(sf, 1, 0, 1, 1, S2, 0);
            if (live)
                b_rel(3);
        }
        if (cmps_swar_eq_done && live) {
            *cmps_swar_eq_done |= ((u32)(tr_cc - cmps_swar_eq_done) & 0x7ffffu) << 5;
            mov_reg(0, S0, XZR);
            mov_reg(0, S1, XZR);
        }
        *br_stop |= ((u32)(tr_cc - br_stop) & 0x7ffffu) << 5;
        *br_zero |= ((u32)(tr_cc - br_zero) & 0x7ffffu) << 5;
        if (live) {
            alu_value(ALU_SUB, sz, S2, lhs, rhs);
            alu_flags(ALU_SUB, sz, live, lhs, rhs, S2);
        }
        if (cmps_swar_eq_done && !live)
            *cmps_swar_eq_done |= ((u32)(tr_cc - cmps_swar_eq_done) & 0x7ffffu) << 5;
        *skip |= ((u32)(tr_cc - skip) & 0x7ffffu) << 5;
        return;
    }

    u32 *rem_done = 0;
    u32 *pos_done1 = 0;
    u32 *done8 = 0;
    u32 *rle8_done = 0;
    u32 *gen_done = 0;
    u32 *bulk_br = NULL;
    u32 *neg_df = NULL;
    u32 *wraps[2] = {0, 0};
    u32 *pos_fast_entry = NULL;
    if (in->rep && !skip_dyn_fast) {
        skip = tr_cc;
        cbz(0, cnt_sf, 1, 0);
    }
    if (in->rep && !skip_dyn_fast && !tr_no_bulk_rep && !addr32_64 && (sub == 0 || sub == 2)) {
        // Preload DF before length branching; keep DF==+1 (<64B) fast path active in both 64-bit and 32-bit compat.
        E(0xF9400000u | (u32)(offsetof(EngineCtx, df) / 8) << 10 | CTX << 5 | S4);
        neg_df = tr_cc;
        tbz(1, S4, 63, 0); // tbnz S4, #63 -> generic loop on DF == -1
        if (tr_compat) {
            // Fast DF==+1 paths (bulk, 8B inline, post-index tail) advance 64-bit x6/x7 and use x1:
            // zero-extend ECX before 64-bit checks and fall back on 4 GB wrap.
            mov_reg(0, 1, 1);
            add_reg(1, 0, 0, S0, 7, 1, ls);
            lsr_imm(1, S0, S0, 32);
            wraps[0] = tr_cc;
            cbz(1, 1, S0, 0);
            if (sub == 0) {
                add_reg(1, 0, 0, S0, 6, 1, ls);
                lsr_imm(1, S0, S0, 32);
                wraps[1] = tr_cc;
                cbz(1, 1, S0, 0);
            }
        }
        u32 *to_loop8 = NULL;
        u32 *rle8_chk = NULL;
        if (sz < 8) {
            pos_fast_entry = tr_cc;
            add_imm(1, 1, 0, S0, 1, (u32)(8 / sz));
            to_loop8 = tr_cc;
            tbz(0, S0, 63, 0); // 8..63 bytes -> bulk check then inline 8-byte loop
        } else {
            add_imm(1, 1, 0, S0, 1, (u32)(64 / sz));
            bulk_br = tr_cc;
            tbz(0, S0, 63, 0); // tbz S0, #63 -> bulk stub when rcx >= 64/sz
            pos_fast_entry = tr_cc;
        }
        u32 *pos_elem = tr_cc;
        if (sub == 0) {
            ldst(1, sz, S2, rsi);
            E((u32)ls << 30 | 0x38000400u | ((u32)sz & 0x1ffu) << 12 | 7 << 5 | S2); // str [x7], #sz
            add_imm(1, 0, 0, 6, 6, (u32)sz);
        } else {
            E((u32)ls << 30 | 0x38000400u | ((u32)sz & 0x1ffu) << 12 | 7 << 5 | 0);  // str [x7], #sz
        }
        add_imm(1, 1, 0, 1, 1, 1);
        cbz(1, 1, 1, (int)(pos_elem - tr_cc));
        pos_done1 = tr_cc;
        b_rel(0);

        if (sz < 8) {
            *to_loop8 |= ((u32)(tr_cc - to_loop8) & 0x3fffu) << 5;
            add_imm(1, 1, 0, S0, 1, (u32)(64 / sz));
            bulk_br = tr_cc;
            tbz(0, S0, 63, 0); // tbz S0, #63 -> bulk stub when rcx >= 64/sz
            // Guard against crossing a 4 KB page boundary anywhere inside the <64B 8-byte loop (preserves exact #PF element state).
            add_imm(1, 0, 0, S0, 7, 63);
            logic_reg(1, 2, 0, S0, S0, 7);
            tbz(1, S0, 12, (int)(pos_elem - tr_cc));
            if (sub == 0) {
                add_imm(1, 0, 0, S0, 6, 63);
                logic_reg(1, 2, 0, S0, S0, 6);
                tbz(1, S0, 12, (int)(pos_elem - tr_cc));
                add_reg(1, 1, 0, S0, 7, 6, 0);
                lsr_imm(1, S0, S0, 3);
                if (sz == 1) {
                    rle8_chk = tr_cc;
                    cbz(0, 1, S0, 0);
                } else {
                    cbz(0, 1, S0, (int)(pos_elem - tr_cc)); // 0 <= rdi - rsi < 8: exact element loop
                }
            } else {
                ubfx(1, S2, 0, 0, sz * 8);
                for (int width = sz * 8; width < 64; width *= 2)
                    logic_sh(1, 1, 0, S2, S2, S2, 0, width);
            }
            u32 *loop8 = tr_cc;
            if (sub == 0) {
                ldst(1, 8, S2, rsi);
                E(0xF8000400u | 8u << 12 | 7u << 5 | S2); // str x22, [x7], #8
                add_imm(1, 0, 0, 6, 6, 8);
            } else {
                E(0xF8000400u | 8u << 12 | 7u << 5 | S2); // str x22, [x7], #8
            }
            add_imm(1, 1, 0, 1, 1, (u32)(8 / sz));
            add_imm(1, 1, 0, S0, 1, (u32)(8 / sz));
            tbz(0, S0, 63, (int)(loop8 - tr_cc));
            done8 = tr_cc;
            cbz(0, 1, 1, 0);
            b_rel((int)(pos_elem - tr_cc));
            if (rle8_chk) {
                *rle8_chk |= ((u32)(tr_cc - rle8_chk) & 0x7ffffu) << 5;
                add_reg(1, 1, 0, S0, 7, 6, 0);
                add_imm(1, 1, 0, S0, S0, 1);
                u32 *rle8_not1 = tr_cc;
                cbz(1, 1, S0, 0);
                ldst(1, 1, S2, rsi);
                for (int width = 8; width < 64; width *= 2)
                    logic_sh(1, 1, 0, S2, S2, S2, 0, width);
                u32 *loop_rle8 = tr_cc;
                E(0xF8000400u | 8u << 12 | 7u << 5 | S2);
                add_imm(1, 0, 0, 6, 6, 8);
                add_imm(1, 1, 0, 1, 1, 8);
                add_imm(1, 1, 0, S0, 1, 8);
                tbz(0, S0, 63, (int)(loop_rle8 - tr_cc));
                rle8_done = tr_cc;
                cbz(0, 1, 1, 0);
                *rle8_not1 |= ((u32)(tr_cc - rle8_not1) & 0x7ffffu) << 5;
                b_rel((int)(pos_elem - tr_cc));
            }
        }

        *bulk_br |= ((u32)(tr_cc - bulk_br) & 0x3fffu) << 5;
        movimm(S1, (u64)(32 / sz));
        if (sub == 2) { // pattern in integer register: under CR0.TS, NEON would trap
            if (sz == 8)
                mov_reg(1, S2, 0);
            else
                ubfx(1, S2, 0, 0, sz * 8);
            for (int width = sz * 8; width < 64; width *= 2)
                logic_sh(1, 1, 0, S2, S2, S2, 0, width);
        }
        u64 stub = tr_page_rep ? (sub == 0 ? STUB_OFF_REP_PAGE_MOVS : STUB_OFF_REP_PAGE_STOS)
                               : (sub == 0 ? STUB_OFF_REP_MOVS : STUB_OFF_REP_STOS);
        AotStubId sid = tr_page_rep ? (sub == 0 ? AOT_STUB_REP_PAGE_MOVS : AOT_STUB_REP_PAGE_STOS)
                                    : (sub == 0 ? AOT_STUB_REP_MOVS : AOT_STUB_REP_STOS);
        tr_aot_note_stub(tr_cc, sid, true);
        bl_abs(STUB(PRIV_VA + OFF_STUBS + stub));
        rem_done = tr_cc;
        cbz(0, 1, 1, 0);
        // Short tail (<64B) uses DF==+1 fast path; huge overlapping fallback uses generic interruptible loop.
        add_imm(1, 1, 0, S0, 1, (u32)(64 / sz));
        tbz(1, S0, 63, (int)(pos_fast_entry - tr_cc));
        *neg_df |= ((u32)(tr_cc - neg_df) & 0x3fffu) << 5;
        for (int i = 0; i < 2; i++)
            if (wraps[i])
                *wraps[i] |= ((u32)(tr_cc - wraps[i]) & 0x7ffffu) << 5;
    }
    u32 *gen_start = tr_cc;
    E(0xF9400000u | (u32)(offsetof(EngineCtx, df) / 8) << 10 | CTX << 5 | S4);
    if (ls)
        lsl_imm(1, S4, S4, ls);
    u32 *element = tr_cc;
    if (addr32_64) {
        tr_ad_cache_forget();
        if (sub == 0 || sub == 1 || sub == 3)
            mov_reg(0, S3, 6); // zero-extend ESI without mutating RSI before memop
        if (sub == 0 || sub == 1 || sub == 2 || sub == 4)
            mov_reg(0, AD, 7); // zero-extend EDI without mutating RDI before memop
    }
    switch (sub) {
        case 0: // movs
            ldst(1, sz, S2, rsi);
            ldst(0, sz, S2, rdi);
            add_reg(sf, 0, 0, 6, 6, S4, 0);
            add_reg(sf, 0, 0, 7, 7, S4, 0);
            break;
        case 2: // stos
            ldst(0, sz, 0, rdi);
            add_reg(sf, 0, 0, 7, 7, S4, 0);
            break;
        case 3: // lods
            ldst(1, sz, S2, rsi);
            gpr_write(0, sz, false, S2);
            add_reg(sf, 0, 0, 6, 6, S4, 0);
            break;
        case 4: // scas: rax minus [rdi]
            ldst(1, sz, S0, rdi);
            add_reg(sf, 0, 0, 7, 7, S4, 0);
            if (live) {
                alu_value(ALU_SUB, sz, S2, 0, S0);
                alu_flags(ALU_SUB, sz, live, 0, S0, S2);
            }
            break;
        case 1: // cmps: [rsi] minus [rdi]
            ldst(1, sz, S0, rsi);
            ldst(1, sz, S1, rdi);
            add_reg(sf, 0, 0, 6, 6, S4, 0);
            add_reg(sf, 0, 0, 7, 7, S4, 0);
            if (live) {
                alu_value(ALU_SUB, sz, S2, S0, S1);
                alu_flags(ALU_SUB, sz, live, S0, S1, S2);
            }
            break;
    }
    if (in->rep) {
        add_imm(cnt_sf, 1, 0, 1, 1, 1);
        // Registers are exact after every element; check for interrupts at start every 16 elements.
        gen_done = tr_cc;
        cbz(0, cnt_sf, 1, 0);
        and_imm_w(S0, 1, 15);
        cbz(1, 0, S0, (int)(element - tr_cc));
        b_rel((int)((const_done ? gen_start : start) - tr_cc));
        if (const_done)
            *const_done |= (u32)(tr_cc - const_done) & 0x3ffffffu;
        if (const_done_bwd)
            *const_done_bwd |= (u32)(tr_cc - const_done_bwd) & 0x3ffffffu;
        if (const_done_rle)
            *const_done_rle |= (u32)(tr_cc - const_done_rle) & 0x3ffffffu;
        if (const_done_pg_rle)
            *const_done_pg_rle |= (u32)(tr_cc - const_done_pg_rle) & 0x3ffffffu;
        if (rem_done)
            *rem_done |= ((u32)(tr_cc - rem_done) & 0x7ffff) << 5;
        if (pos_done1)
            *pos_done1 |= (u32)(tr_cc - pos_done1) & 0x3ffffffu;
        if (done8)
            *done8 |= ((u32)(tr_cc - done8) & 0x7ffff) << 5;
        if (rle8_done)
            *rle8_done |= ((u32)(tr_cc - rle8_done) & 0x7ffff) << 5;
        if (gen_done)
            *gen_done |= ((u32)(tr_cc - gen_done) & 0x7ffff) << 5;
        if (skip)
            *skip |= ((u32)(tr_cc - skip) & 0x7ffff) << 5;
    }
}

// ---- everything else ----
static void emit_mov(const Insn *in) {
    int sz = in->sz;
    if (in->has_imm) {
        if (in->rm_reg || in->to_reg) {
            int rd = in->to_reg ? in->reg : in->rm;
            bool hi = in->to_reg ? in->high_reg : in->high_rm;
            if (sz == 8)
                movimm(rd, (u64)in->imm);
            else if (sz == 4)
                movimm(rd, (u64)in->imm & 0xffffffffULL);
            else {
                movimm(S0, (u64)in->imm & (sz == 2 ? 0xffff : 0xff));
                gpr_write(rd, sz, hi, S0);
            }
        } else {
            Addr a = addr_prepare(in, sz);
            int v = XZR;
            u64 m = sz == 8 ? (u64)in->imm : (u64)in->imm & ((1ULL << (sz * 8)) - 1);
            if (m) {
                movimm(S0, m);
                v = S0;
            }
            ldst(0, sz, v, a);
        }
    } else if (in->rm_reg) {
        int src = gpr_read(in->to_reg ? in->rm : in->reg, sz, in->to_reg ? in->high_rm : in->high_reg, S0);
        gpr_write(in->to_reg ? in->reg : in->rm, sz, in->to_reg ? in->high_reg : in->high_rm, src);
    } else {
        Addr a = addr_prepare(in, sz);
        if (!in->to_reg) {
            int src = gpr_read(in->reg, sz, in->high_reg, S0);
            ldst(0, sz, src, a);
        } else if (sz >= 4)
            ldst(1, sz, in->reg, a);
        else {
            ldst(1, sz, S0, a);
            gpr_write(in->reg, sz, in->high_reg, S0);
        }
    }
}

static void emit_lea(const Insn *in) {
    // Fast direct-to-destination LEA for 32/64-bit without addr16/addr32 override: avoids trailing MOV rd, AD.
    if ((in->sz == 8 || in->sz == 4) && !in->addr16 && (!in->addr32 || tr_compat)) {
        int rd = in->reg, sf = in->sz == 8;
        if (in->riprel) {
            u64 target = in->next + in->disp;
            u64 pg = target & ~0xfffULL;
            u32 off = (u32)(target & 0xfffULL);
            if (tr_opt_peep && tr_ad_page == pg) {
                if (off == 0)
                    mov_reg(sf, rd, AD);
                else
                    add_imm(sf, 0, 0, rd, AD, off);
                return;
            }
            tr_emit_movimm_gva(rd, target, !sf);
            return;
        }
        int cur = in->no_base ? XZR : in->base;
        bool has_idx = !in->no_index;
        bool has_disp = in->disp != 0;
        if (!has_idx && !has_disp) {
            if (cur == XZR)
                mov_reg(sf, rd, XZR);
            else if (sf ? (rd != cur) : true)
                mov_reg(sf, rd, cur);
            return;
        }
        if (!has_idx && cur == XZR && tr_compat && tr_opt_peep) {
            u64 target = (u32)in->disp;
            u64 pg = target & ~0xfffULL;
            u32 off = (u32)(target & 0xfffULL);
            if (tr_ad_page == pg) {
                if (off == 0)
                    mov_reg(sf, rd, AD);
                else
                    add_imm(sf, 0, 0, rd, AD, off);
                return;
            }
        }
        if (has_idx) {
            int dst_idx = has_disp ? AD : rd;
            if (has_disp)
                tr_ad_page = ~0ULL;
            add_reg(sf, 0, 0, dst_idx, cur, in->index, in->scale);
            cur = dst_idx;
        }
        if (has_disp) {
            if (in->disp > 0 && in->disp < 4096 && cur != XZR)
                add_imm(sf, 0, 0, rd, cur, (u32)in->disp);
            else if (in->disp < 0 && in->disp > -4096 && cur != XZR)
                add_imm(sf, 1, 0, rd, cur, (u32)-in->disp);
            else if (in->disp > 0 && !(in->disp & 0xfffLL) && (in->disp >> 12) < 4096 && cur != XZR)
                add_imm_lsl12(sf, 0, 0, rd, cur, (u32)(in->disp >> 12));
            else if (in->disp < 0 && !((-in->disp) & 0xfffLL) && ((-in->disp) >> 12) < 4096 && cur != XZR)
                add_imm_lsl12(sf, 1, 0, rd, cur, (u32)((-in->disp) >> 12));
            else if (cur == XZR)
                movimm(rd, sf ? (u64)in->disp : ((u64)in->disp & 0xffffffffULL));
            else {
                movimm(S4, sf ? (u64)in->disp : ((u64)in->disp & 0xffffffffULL));
                add_reg(sf, 0, 0, rd, cur, S4, 0);
            }
        }
        return;
    }
    Insn t = *in;
    t.seg = 0; // lea ignores segment bases
    int r = addr_reg(&t);
    gpr_write(in->reg, in->sz, false, r == XZR ? XZR : r);
}

static void emit_movx(const Insn *in) {
    bool sx = in->op == OP_MOVSX;
    int rd = in->reg, sz = in->sz, ss = in->srcsz;
    if (in->rm_reg) {
        int src = gpr_read(in->rm, ss, in->high_rm, S0);
        if (sz >= 4) {
            if (!sx && ss == 4)
                mov_reg(0, rd, src);
            else if (sx)
                bitfield(sz == 8, 0, rd, src, 0, ss * 8 - 1);
            else
                bitfield(0, 2, rd, src, 0, ss * 8 - 1);
        } else {
            if (sx)
                sext64(S0, src, ss);
            else
                uext(S0, src, ss);
            gpr_write(rd, sz, false, S0);
        }
        return;
    }
    Addr a = addr_prepare(in, ss);
    if (sz >= 4) {
        ldst(sx ? (sz == 8 ? 2 : (ss == 4 ? 1 : 3)) : 1, ss, rd, a);
    } else {
        ldst(sx ? 2 : 1, ss, S0, a);
        gpr_write(rd, sz, false, S0);
    }
}

static void emit_xchg(const Insn *in) {
    int sz = in->sz;
    if (in->rm_reg) {
        int a = gpr_read(in->rm, sz, in->high_rm, S0), b = gpr_read(in->reg, sz, in->high_reg, S1);
        mov_reg(1, S2, a);
        mov_reg(1, S3, b);
        gpr_write(in->rm, sz, in->high_rm, S3);
        gpr_write(in->reg, sz, in->high_reg, S2);
        return;
    }
    int addr = addr_reg(in);
    int src = gpr_read(in->reg, sz, in->high_reg, S1);
    lse(8, sz, src, S0, addr);
    gpr_write(in->reg, sz, in->high_reg, S0);
}

static void emit_xadd(const Insn *in, int live) {
    int sz = in->sz;
    int src = gpr_read(in->reg, sz, in->high_reg, S1);
    if (in->rm_reg) {
        int d = gpr_read(in->rm, sz, in->high_rm, S3);
        mov_reg(1, S0, d);
        add_reg(1, 0, 0, S2, S0, src, 0);
        alu_flags(ALU_ADD, sz, live, S0, src, S2);
        gpr_write(in->reg, sz, in->high_reg, S0); // destination last: xadd of a register with itself leaves the sum
        gpr_write(in->rm, sz, in->high_rm, S2);
        return;
    }
    if (in->lock) {
        int addr = addr_reg(in);
        lse(0, sz, src, S0, addr);
        add_reg(1, 0, 0, S2, S0, src, 0);
    } else {
        Addr a = addr_prepare(in, sz);
        ldst(1, sz, S0, a);
        add_reg(1, 0, 0, S2, S0, src, 0);
        ldst(0, sz, S2, a);
    }
    alu_flags(ALU_ADD, sz, live, S0, src, S2);
    gpr_write(in->reg, sz, in->high_reg, S0);
}

static void emit_cmpxchg(const Insn *in, int live) {
    int sz = in->sz;
    int src = gpr_read(in->reg, sz, in->high_reg, S1);
    uext(S0, 0, sz);
    uext(S3, 0, sz); // S3: accumulator, kept for the flags
    if (in->rm_reg) {
        int d = gpr_read(in->rm, sz, in->high_rm, S2);
        mov_reg(1, S0, d); // S0: old destination
        uext(S0, S0, sz);
        logic_reg(1, 2, 0, S4, S0, S3);
        u32 *ne = tr_cc;
        cbz(1, 1, S4, 0);
        gpr_write(in->rm, sz, in->high_rm, src);
        u32 *done = tr_cc;
        b_rel(0);
        *ne |= ((u32)(tr_cc - ne) & 0x7ffff) << 5;
        if (sz == 4)
            mov_reg(0, in->rm, in->rm); // the destination is written back in both cases, which zero-extends it
        gpr_write(0, sz, false, S0);
        *done |= (u32)(tr_cc - done) & 0x3ffffff;
    } else {
        int addr = addr_reg(in);
        casal(sz, S0, src, addr);
        if (sz == 8 || sz == 4) {
            int sf = (sz == 8);
            if (live) {
                int rreg = XZR;
                if (live & F_P) {
                    add_reg(sf, 1, 0, S2, S3, S0, 0);
                    rreg = S2;
                }
                alu_flags(ALU_CMP, sz, live, S3, S0, rreg);
            }
            // Predicted-hit skip breaks the casal -> x0 loop-carried dependency on
            // uncontended CAS and preserves RAX[63:32] on 32-bit hit (zero-extending on miss).
            logic_reg(sf, 2, 0, S4, S0, S3);
            cbz(0, sf, S4, 2);
            mov_reg(sf, 0, S0);
            return;
        }
        logic_reg(1, 2, 0, S4, S0, S3);
        u32 *eq = tr_cc;
        cbz(0, 1, S4, 0);
        gpr_write(0, sz, false, S0);
        *eq |= ((u32)(tr_cc - eq) & 0x7ffff) << 5;
    }
    if (live) {
        add_reg(1, 1, 0, S2, S3, S0, 0);
        alu_flags(ALU_CMP, sz, live, S3, S0, S2);
    }
}

static void emit_cmpxchg8b(const Insn *in, int live) {
    int addr = addr_reg(in);
    if (in->sz == 8) {
        {
            ubfx(1, S4, addr, 0, 4);
            cbz(0, 1, S4, 2);
            svc(SVC_GP0);
        }
        mov_reg(1, S0, 0);
        mov_reg(1, S1, 2);
        mov_reg(1, S2, 3);
        mov_reg(1, S3, 1);
        E(0x4860FC00u | S0 << 16 | addr << 5 | S2); // caspal x16, x17, x22, x23, [addr]
        if (live & F_Z) {
            logic_reg(1, 2, 0, S4, S0, 0);
            logic_reg(1, 2, 0, S5, S1, 2);
            logic_reg(1, 1, 0, S4, S4, S5);
            if (!(live & (F_N | F_C | F_V))) {
                logic_reg(1, 3, 0, XZR, S4, S4);
            } else {
                clz(1, S5, S4);
                lsr_imm(1, S5, S5, 6);
                rmif(S5, 62, 4);
            }
        }
        mov_reg(1, 0, S0);
        mov_reg(1, 2, S1);
        return;
    }
    mov_reg(0, S0, 0);
    logic_sh(1, 1, 0, S0, S0, 2, 0, 32);
    mov_reg(1, S1, S0);
    mov_reg(0, S2, 3);
    logic_sh(1, 1, 0, S2, S2, 1, 0, 32);
    casal(8, S0, S2, addr);
    bool have_xor = (live & F_Z) || !tr_compat;
    if (have_xor)
        logic_reg(1, 2, 0, S4, S0, S1);
    if (live & F_Z) {
        if (!(live & (F_N | F_C | F_V))) {
            logic_reg(1, 3, 0, XZR, S4, S4);
        } else {
            clz(1, S5, S4);
            lsr_imm(1, S5, S5, 6);
            rmif(S5, 62, 4);
        }
    }
    if (tr_compat) {
        mov_reg(0, 0, S0);
        lsr_imm(1, 2, S0, 32);
    } else {
        u32 *eq = tr_cc;
        cbz(0, 1, S4, 0);
        mov_reg(0, 0, S0);
        lsr_imm(1, 2, S0, 32);
        *eq |= ((u32)(tr_cc - eq) & 0x7ffff) << 5;
    }
}

static void emit_push(const Insn *in) {
    int sz = in->sz;
    int v;
    if (in->sub) { // a segment register, zero-extended as TCG writes it. Real parts may write only 16 bits.
        E(0x79400000u | (u32)((offsetof(EngineCtx, seg_sel) + (in->sub - 1) * 2) / 2) << 10 | CTX << 5 | S0);
        v = S0;
    } else if (in->has_imm) {
        movimm(S0, (u64)in->imm);
        v = S0;
    } else if (in->rm_reg) {
        v = in->rm;
        if (v == 4) {
            mov_reg(1, S0, 4);
            v = S0;
        }
    } else {
        ldst(1, sz, S0, addr_prepare(in, sz));
        v = S0;
    }
    if (sz == 8)
        E(0xF8000C00u | ((u32)-8 & 0x1ff) << 12 | 4 << 5 | v);
    else if (sz == 4)
        E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | v);
    else
        E(0x78000C00u | ((u32)-2 & 0x1ff) << 12 | 4 << 5 | v);
}

static void emit_pusha(const Insn *in) {
    static const u8 order[8] = {7, 6, 5, 4, 3, 2, 1, 0}; // edi at the lowest address
    int sz = in->sz;
    if (!in->sub) { // through a scratch pointer: esp moves only after the last store
        add_imm(0, 1, 0, S0, 4, sz * 8);
        for (int i = 7; i >= 0; i--) {
            Addr a = {.base = S0, .imm = i * sz};
            ldst(0, sz, order[i], a);
        }
        mov_reg(0, 4, S0);
        return;
    }
    // Both ends first, which covers any page boundary in 32 bytes: no register changes until no load can fault.
    Addr top = {.base = 4, .imm = 7 * sz}, bottom = {.base = 4};
    ldst(1, sz, XZR, top);
    ldst(1, sz, XZR, bottom);
    for (int i = 0; i < 8; i++) {
        if (order[i] == 4)
            continue; // the saved esp is dropped
        Addr a = {.base = 4, .imm = i * sz};
        if (sz == 4)
            ldst(1, 4, order[i], a);
        else {
            ldst(1, 2, S0, a);
            bfi(1, order[i], S0, 0, 16);
        }
    }
    add_imm(0, 0, 0, 4, 4, sz * 8);
}

static void emit_pop(const Insn *in) {
    int sz = in->sz;
    if (in->rm_reg) {
        if (in->rm == 4) {
            Addr a = {.base = 4};
            if (sz >= 4)
                ldst(1, sz, 4, a);
            else {
                ldst(1, 2, S0, a);
                add_imm(!tr_compat, 0, 0, 4, 4, 2);
                bfi(1, 4, S0, 0, 16);
            }
            return;
        }
        if (sz == 8)
            E(0xF8400400u | 8 << 12 | 4 << 5 | in->rm);
        else if (sz == 4)
            E(0xB8400400u | 4 << 12 | 4 << 5 | in->rm);
        else {
            Addr a = {.base = 4};
            ldst(1, 2, S0, a);
            bfi(1, in->rm, S0, 0, 16);
            add_imm(!tr_compat, 0, 0, 4, 4, 2);
        }
        return;
    }
    // pop m: load, then the address is computed with rsp already incremented; rsp itself moves after the store.
    Addr s = {.base = 4};
    ldst(1, sz, S2, s);
    Insn t = *in;
    add_imm(!tr_compat, 0, 0, S3, 4, sz);
    if (!t.no_base && t.base == 4)
        t.base = S3;
    if (!t.no_index && t.index == 4)
        t.index = S3;
    int addr = addr_reg(&t);
    Addr d = {.base = addr};
    ldst(0, sz, S2, d);
    add_imm(!tr_compat, 0, 0, 4, 4, sz);
}

static void patch_cond_branches(u32 **sites, const u8 *kinds, int count, u32 *target) {
    for (int i = 0; i < count; i++) {
        i64 off = target - sites[i];
        u32 mask = kinds[i] ? 0x3fffu : 0x7ffffu;
        *sites[i] |= ((u32)off & mask) << 5;
    }
}

static void emit_popf(const Insn *in) {
    int sz = in->sz;
    Addr a = {.base = 4};
    ldst(1, sz, S0, a);
    if (sz == 2 || tr_single_step || (tr_cpl != 0 && tr_cpl != 3)) {
        add_imm(!tr_compat, 0, 0, S1, 4, (u32)sz);
        movimm(S2, (u64)sz);
        svc(SVC_POPF);
        return;
    }

    // EL0 fast path: avoids SVC_POPF trap unless TF=1, IOPL/NT/AC/ID (or CPL=3 IF) changes,
    // or CPL=0 opens IF while an interrupt is waiting. Keeps S0 and RSP unmodified until commit.
    u32 *slow_sites[4];
    u8 slow_kind[4]; // 0 = cbz/cbnz (19-bit), 1 = tbz/tbnz (14-bit)
    int nslow = 0;

    slow_sites[nslow] = tr_cc;
    slow_kind[nslow++] = 1;
    tbz(1, S0, 8, 0); // TF (bit 8) set -> slow

    ldst(1, 8, S3, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, rflags_sys)});
    logic_reg(1, 2, 0, S1, S0, S3);
    movimm(S2, tr_cpl == 0 ? 0x247000ULL : 0x247200ULL);
    logic_reg(1, 0, 0, S1, S1, S2);
    slow_sites[nslow] = tr_cc;
    slow_kind[nslow++] = 0;
    cbz(1, 1, S1, 0);

    if (tr_cpl == 0) {
        logic_reg(1, 0, 1, S1, S0, S3); // (S0 & ~rflags_sys): bit 9 set iff IF opens 0 -> 1
        if (!tr_hybrid) {
            slow_sites[nslow] = tr_cc;
            slow_kind[nslow++] = 1;
            tbz(1, S1, 9, 0);
        } else {
            u32 *no_open = tr_cc;
            tbz(0, S1, 9, 0);
            ldst(1, 4, S1, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, irq_pending)});
            ldst(1, 4, S2, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, irq_line)});
            logic_sh(0, 1, 0, S1, S1, S2, 0, 0);
            movimm(S2, __builtin_offsetof(EngineCtx, hybrid_fast_irr_prio));
            add_reg(1, 0, 0, S2, CTX, S2, 0);
            E(0x88DFFC00u | (u32)S2 << 5 | (u32)S2); // ldar wS2, [xS2]
            ldst(1, 4, S4, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, apic_tpr)});
            and_imm_w(S4, S4, 0xf0);
            add_reg(0, 1, 0, S4, S4, S2, 0); // bit 31 set iff hybrid_fast_irr_prio > (apic_tpr & 0xf0)
            lsr_imm(0, S2, S4, 31);
            logic_sh(0, 1, 0, S1, S1, S2, 0, 0);
            slow_sites[nslow] = tr_cc;
            slow_kind[nslow++] = 0;
            cbz(1, 0, S1, 0);
            *no_open |= ((u32)(tr_cc - no_open) & 0x3fffu) << 5;
        }
        ubfx(1, S1, S0, 9, 1);
        bfi(1, S3, S1, 9, 1);
        ldst(0, 8, S3, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, rflags_sys)});
    }

    // Update DF (+1 / -1), lazy PF/AF, and ARM64 NZCV to match Monitor rflags_set().
    ubfx(1, S1, S0, 10, 1);
    movimm(S2, 1);
    lsl_imm(1, S1, S1, 1);
    add_reg(1, 1, 0, S1, S2, S1, 0);
    ldst(0, 8, S1, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, df)});

    ubfx(0, PFR, S0, 2, 1);
    movimm(S1, 1);
    logic_reg(0, 2, 0, PFR, PFR, S1);
    and_imm_w(S1, S0, 0x10);
    logic_reg(1, 2, 0, AFR, PFR, S1);

    ubfx(0, S1, S0, 7, 1);
    lsl_imm(0, S2, S1, 31);
    ubfx(0, S1, S0, 6, 1);
    logic_sh(0, 1, 0, S2, S2, S1, 0, 30);
    ubfx(0, S1, S0, 0, 1);
    movimm(S3, 1);
    logic_reg(0, 2, 0, S1, S1, S3);
    logic_sh(0, 1, 0, S2, S2, S1, 0, 29);
    ubfx(0, S1, S0, 11, 1);
    logic_sh(0, 1, 0, S2, S2, S1, 0, 28);
    msr_nzcv(S2);

    add_imm(!tr_compat, 0, 0, 4, 4, (u32)sz);
    u32 *done = tr_cc;
    b_rel(0);

    u32 *slow = tr_cc;
    patch_cond_branches(slow_sites, slow_kind, nslow, slow);
    add_imm(!tr_compat, 0, 0, S1, 4, (u32)sz);
    movimm(S2, (u64)sz);
    svc(SVC_POPF);
    *done |= (u32)(tr_cc - done) & 0x3ffffffu;
}

// EL0 fast path for 32-bit ES/DS/FS/GS loads:
// - At CPL=0: validates live GDT entries and handles null FS/GS inline without touching NZCV/ESP before fault checks.
// - At CPL=3: handles null FS/GS inline; non-null selectors trap to EL1 because User View unmaps U=0 supervisor GDT pages.
void emit_mov_seg_el0(const Insn *in) {
    int sr = in->sub;
    if (!in->pop_seg && in->to_reg) {
        Addr from = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_sel) + sr * 2};
        ldst(1, 2, S0, from);
        if (in->rm_reg)
            gpr_write(in->rm, in->sz == 2 ? 2 : in->sz, false, S0);
        else
            ldst(0, 2, S0, addr_prepare(in, 2));
        return;
    }
    if (in->pop_seg) {
        Addr a = {.base = 4};
        ldst(1, in->sz, S1, a);
    } else if (in->rm_reg) {
        mov_reg(1, S1, in->rm);
    } else {
        ldst(1, 2, S1, addr_prepare(in, 2));
    }

    bool compat_ok = tr_compat && !tr_single_step && (sr == 0 || sr == 3 || sr == 4 || sr == 5);
    if (!compat_ok || (tr_cpl != 0 && !(tr_cpl == 3 && sr >= 4))) {
        movimm(S0, (u64)sr | (in->pop_seg ? ((u64)in->sz << 8) : 0ULL));
        svc(SVC_MOV_SEG_WRITE);
        return;
    }

    ubfx(0, S1, S1, 0, 16);
    u32 bit = 1u << (u32)sr;
    if (tr_cpl == 3) {
        // User View (CPL=3): only null FS/GS (TI=0, idx=0) can execute without reading U=0 GDT.
        lsr_imm(0, S0, S1, 2);
        u32 *not_null = tr_cc;
        cbz(1, 0, S0, 0); // cbnz wS0, slow
        ldst(1, 4, S0, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_bad)});
        movimm(S4, ~((u64)bit | ((u64)bit << 8)));
        logic_reg(0, 0, 0, S0, S0, S4);
        ldst(0, 4, S0, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_bad)});
        ldst(0, 2, S1, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_sel) + (i64)sr * 2});
        mov_reg(1, sr == 4 ? R_FS : R_GS, XZR);
        if (in->pop_seg)
            add_imm(0, 0, 0, 4, 4, (u32)in->sz);
        u32 *done = tr_cc;
        b_rel(0);
        *not_null |= ((u32)(tr_cc - not_null) & 0x7ffffu) << 5;
        movimm(S0, (u64)sr | (in->pop_seg ? ((u64)in->sz << 8) : 0ULL));
        svc(SVC_MOV_SEG_WRITE);
        *done |= (u32)(tr_cc - done) & 0x3ffffffu;
        return;
    }

    u32 *slow_sites[6];
    u8 slow_kind[6];
    int nslow = 0;

    // CPL=0: LDT selectors go to monitor; FS/GS null selectors (TI=0, idx=0) run inline; DS/ES null go to monitor.
    slow_sites[nslow] = tr_cc;
    slow_kind[nslow++] = 1;
    tbz(1, S1, 2, 0); // tbnz wS1, #2 (LDT)

    lsr_imm(0, S0, S1, 3);
    u32 *null_fast = NULL;
    if (sr >= 4) {
        null_fast = tr_cc;
        cbz(0, 0, S0, 0); // cbz wS0 (null FS/GS fast path)
    } else {
        slow_sites[nslow] = tr_cc;
        slow_kind[nslow++] = 0;
        cbz(0, 0, S0, 0); // cbz wS0 (null DS/ES -> slow)
    }

    lsl_imm(0, S0, S0, 3);
    add_imm(0, 0, 0, S3, S0, 7);
    ldst(1, 4, S2, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, gdtr_limit)});
    add_reg(1, 1, 0, S3, S2, S3, 0);
    slow_sites[nslow] = tr_cc;
    slow_kind[nslow++] = 1;
    tbz(1, S3, 63, 0); // tbnz xS3, #63 (idx + 7 > gdtr_limit)

    ldst(1, 8, S2, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, gdtr_base)});
    ldst(1, 8, S2, (Addr){.base = S2, .index = S0, .reg_form = true});

    // Require P=1 (bit47), S=1 (bit44), Code=0 (bit43), ExpandDown=0 (bit42).
    ubfx(1, S0, S2, 40, 8);
    movimm(S4, 0x9cu);
    logic_reg(0, 0, 0, S3, S0, S4);
    movimm(S4, 0x90u);
    logic_reg(0, 2, 0, S3, S3, S4);
    slow_sites[nslow] = tr_cc;
    slow_kind[nslow++] = 0;
    cbz(1, 0, S3, 0);

    // CPL=0 allows DPL == 3 (all RPL) or DPL == 0 && RPL == 0 (kernel seg such as FS=0x30).
    ubfx(0, S3, S0, 5, 2);
    movimm(S4, 3);
    logic_reg(0, 2, 0, S4, S3, S4);
    u32 *dpl_is_3 = tr_cc;
    cbz(0, 0, S4, 0);
    and_imm_w(S4, S1, 3);
    logic_reg(0, 1, 0, S4, S3, S4);
    slow_sites[nslow] = tr_cc;
    slow_kind[nslow++] = 0;
    cbz(1, 0, S4, 0);
    *dpl_is_3 |= ((u32)(tr_cc - dpl_is_3) & 0x7ffffu) << 5;

    if (sr < 4) {
        // ES/DS require flat base=0 and 4 GiB limit (G=1, limit=0xFFFFF).
        movimm(S4, 0xFF8F00FFFFFFFFFFULL);
        logic_reg(1, 0, 0, S0, S2, S4);
        movimm(S4, 0x008F00000000FFFFULL);
        logic_reg(1, 2, 0, S0, S0, S4);
        slow_sites[nslow] = tr_cc;
        slow_kind[nslow++] = 0;
        cbz(1, 1, S0, 0);
    }

    // Update seg_bad, seg_sel[sr], FS/GS hidden base, and optional pop stack advance.
    ldst(1, 4, S0, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_bad)});
    movimm(S4, ~((u64)bit | ((u64)bit << 8)));
    logic_reg(0, 0, 0, S0, S0, S4);
    u32 *skip_bad = tr_cc;
    cbz(1, 0, S3, 0); // dpl == 3 -> user & kernel both eligible
    movimm(S4, (u64)bit);
    logic_reg(0, 1, 0, S0, S0, S4);
    *skip_bad |= ((u32)(tr_cc - skip_bad) & 0x7ffffu) << 5;
    ldst(0, 4, S0, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_bad)});

    ldst(0, 2, S1, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_sel) + (i64)sr * 2});
    if (sr >= 4) {
        ubfx(1, S0, S2, 16, 24);
        lsr_imm(1, S2, S2, 56);
        bfi(1, S0, S2, 24, 8);
        mov_reg(1, sr == 4 ? R_FS : R_GS, S0);
    }
    if (in->pop_seg)
        add_imm(0, 0, 0, 4, 4, (u32)in->sz);
    u32 *done = tr_cc;
    b_rel(0);

    u32 *null_done = NULL;
    if (null_fast) {
        *null_fast |= ((u32)(tr_cc - null_fast) & 0x7ffffu) << 5;
        ldst(1, 4, S0, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_bad)});
        movimm(S4, ~((u64)bit | ((u64)bit << 8)));
        logic_reg(0, 0, 0, S0, S0, S4);
        ldst(0, 4, S0, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_bad)});
        ldst(0, 2, S1, (Addr){.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, seg_sel) + (i64)sr * 2});
        mov_reg(1, sr == 4 ? R_FS : R_GS, XZR);
        if (in->pop_seg)
            add_imm(0, 0, 0, 4, 4, (u32)in->sz);
        null_done = tr_cc;
        b_rel(0);
    }

    u32 *slow = tr_cc;
    patch_cond_branches(slow_sites, slow_kind, nslow, slow);
    movimm(S0, (u64)sr | (in->pop_seg ? ((u64)in->sz << 8) : 0ULL));
    svc(SVC_MOV_SEG_WRITE);
    *done |= (u32)(tr_cc - done) & 0x3ffffffu;
    if (null_done)
        *null_done |= (u32)(tr_cc - null_done) & 0x3ffffffu;
}

void emit_int(const Insn *in, int live) {
    if (live & F_A)
        live |= F_P; // AF is read as R_AF ^ R_PF, so R_PF must be current as well
    int sz = in->sz;
    switch (in->op) {
        case OP_NOP:
            if (in->sub == 1)
                E(0xD503203Fu); // yield (for x86 F3 90 PAUSE)
            break;
        case OP_ALU:
            emit_alu(in, live);
            break;
        case OP_INCDEC:
            emit_incdec(in, live);
            break;
        case OP_NEG:
        case OP_NOT:
            emit_neg_not(in, live);
            break;
        case OP_SHIFT:
            emit_shift(in, live);
            break;
        case OP_SHD:
            emit_shd(in, live);
            break;
        case OP_MOV:
            emit_mov(in);
            break;
        case OP_LEA:
            emit_lea(in);
            break;
        case OP_MOVZX:
        case OP_MOVSX:
            emit_movx(in);
            break;
        case OP_XCHG:
            emit_xchg(in);
            break;
        case OP_XADD:
            emit_xadd(in, live);
            break;
        case OP_CMPXCHG:
            emit_cmpxchg(in, live);
            break;
        case OP_CMPXCHG8B:
            emit_cmpxchg8b(in, live);
            break;
        case OP_PUSH:
            emit_push(in);
            break;
        case OP_POP:
            emit_pop(in);
            break;
        case OP_PUSHA:
            emit_pusha(in);
            break;
        case OP_PUSHF:
            tr_aot_note_stub(tr_cc, AOT_STUB_PUSHF, true);
            bl_abs(STUB(tr_stub_pushf));
            if (sz == 8)
                E(0xF8000C00u | ((u32)-8 & 0x1ff) << 12 | 4 << 5 | S0);
            else if (sz == 4)
                E(0xB8000C00u | ((u32)-4 & 0x1ff) << 12 | 4 << 5 | S0);
            else
                E(0x78000C00u | ((u32)-2 & 0x1ff) << 12 | 4 << 5 | S0);
            break;
        case OP_POPF:
            emit_popf(in);
            break;
        case OP_ENTER: {
            // All stores go below rsp through a scratch pointer; registers change only after the last one.
            int level = in->sub, size = (int)in->imm;
            Addr a = {.base = S0};
            add_imm(!tr_compat, 1, 0, S0, 4, sz);
            ldst(0, sz, 5, a);
            mov_reg(1, S3, S0);
            for (int i = 1; i < level; i++) {
                Addr prev = {.base = 5, .imm = -(i64)i * sz};
                ldst(1, sz, S1, prev);
                add_imm(!tr_compat, 1, 0, S0, S0, sz);
                ldst(0, sz, S1, a);
            }
            if (level) {
                add_imm(!tr_compat, 1, 0, S0, S0, sz);
                ldst(0, sz, S3, a);
            }
            movimm(S2, (u64)size);
            add_reg(!tr_compat, 1, 0, 4, S0, S2, 0);
            gpr_write(5, sz, false, S3);
            break;
        }
        case OP_LEAVE: {
            if (sz == 2) {
                emit_stop(in->rip, "16-bit leave");
                break;
            }
            Addr a = {.base = 5};
            if (tr_compat) {
                ldst(1, 4, S0, a);
                add_imm(0, 0, 0, 4, 5, 4);
                mov_reg(0, 5, S0);
                break;
            }
            ldst(1, 8, S0, a);
            add_imm(1, 0, 0, 4, 5, 8);
            mov_reg(1, 5, S0);
            break;
        }
        case OP_MUL:
            emit_mul1(in, live);
            break;
        case OP_IMUL:
            emit_imul(in, live);
            break;
        case OP_DIV:
            emit_div(in);
            break;
        case OP_BT:
            emit_bt(in, live);
            break;
        case OP_BSF:
        case OP_BSR:
        case OP_POPCNT:
            // Early Windows boot needs kernel bit scans. emit_bitscan uses
            // scalar CNT or integer SWAR for hybrid CPL 0, even with CR0.TS.
            emit_bitscan(in, live);
            break;
        case OP_TZCNT:
        case OP_LZCNT: {
            if (!tr_has_tzcnt) { // as on a CPU without BMI1 and ABM, these encodings execute as bsf and bsr
                Insn t = *in;
                t.op = in->op == OP_TZCNT ? OP_BSF : OP_BSR;
                emit_bitscan(&t, live);
                break;
            }
            if (!in->rm_reg)
                ldst(1, sz, S0, addr_prepare(in, sz));
            if (sz >= 4) {
                int sf = sz == 8;
                int src = in->rm_reg ? in->rm : S0;
                if (!(live & (F_C | F_Z))) {
                    if (in->op == OP_TZCNT) {
                        if (tr_has_isa_cssc) {
                            ctz(sf, in->reg, src);
                        } else {
                            rbit(sf, in->reg, src);
                            clz(sf, in->reg, in->reg);
                        }
                    } else {
                        clz(sf, in->reg, src);
                    }
                    break;
                }
                if (in->op == OP_TZCNT) {
                    if (tr_has_isa_cssc) {
                        ctz(sf, S2, src);
                    } else {
                        rbit(sf, S2, src);
                        clz(sf, S2, S2);
                    }
                } else {
                    clz(sf, S2, src);
                }
                if (live & F_C) {
                    add_imm(sf, 1, 1, XZR, src, 1); // C=1 iff src!=0 (exact inverse of x86 CF=(src==0))
                    if (live & F_Z) {
                        clz(1, S3, S2);
                        lsr_imm(1, S3, S3, 6);
                        rmif(S3, 62, 4); // ZF: result == 0
                    }
                } else {
                    add_imm(0, 1, 1, XZR, S2, 0); // only ZF live: 1-word compare against 0
                }
                mov_reg(sf, in->reg, S2);
                break;
            }
            uext(S1, in->rm_reg ? in->rm : S0, sz);
            if (in->op == OP_TZCNT) {
                movimm(S2, 1ULL << (sz * 8));
                logic_reg(1, 1, 0, S2, S1, S2);
                if (tr_has_isa_cssc) {
                    ctz(1, S2, S2);
                } else {
                    rbit(1, S2, S2);
                    clz(1, S2, S2);
                }
            } else {
                clz(1, S2, S1);
                add_imm(1, 1, 0, S2, S2, 64 - sz * 8);
            }
            if (live & (F_C | F_Z)) {
                add_imm(1, 1, 1, XZR, S1, 1);
                uext(S3, S2, sz);
                clz(1, S3, S3);
                lsr_imm(1, S3, S3, 6);
                rmif(S3, 62, 4);
            }
            gpr_write(in->reg, sz, false, S2);
            break;
        }
        case OP_BSWAP:
            if (sz == 8)
                rev64(in->rm, in->rm);
            else if (sz == 4)
                rev32(0, in->rm, in->rm);
            else
                bfi(1, in->rm, XZR, 0, 16); // bswap r16 clears the low word on real parts; the manual says undefined
            break;
        case OP_CBW:
            if (sz == 8)
                sbfx(1, 0, 0, 0, 32);
            else if (sz == 4)
                sbfx(0, 0, 0, 0, 16);
            else {
                sbfx(0, S0, 0, 0, 8);
                bfi(1, 0, S0, 0, 16);
            }
            break;
        case OP_CWD:
            if (sz == 8)
                asr_imm(1, 2, 0, 63);
            else if (sz == 4) {
                sbfx(0, S0, 0, 0, 32);
                asr_imm(0, 2, S0, 31);
            } else {
                sbfx(0, S0, 0, 0, 16);
                asr_imm(0, S0, S0, 15);
                bfi(1, 2, S0, 0, 16);
            }
            break;
        case OP_LAHF:
            tr_aot_note_stub(tr_cc, AOT_STUB_PUSHF, true);
            bl_abs(STUB(tr_stub_pushf));
            bfi(1, 0, S0, 8, 8);
            break;
        case OP_SAHF:
            ubfx(1, S0, 0, 8, 8);
            tr_aot_note_stub(tr_cc, AOT_STUB_SAHF, true);
            bl_abs(STUB(tr_stub_sahf));
            break;
        case OP_CMC:
            cfinv();
            break;
        case OP_CLC:
            movimm(S0, 2);
            rmif(S0, 0, 2);
            break;
        case OP_STC:
            rmif(XZR, 0, 2);
            break;
        case OP_CLD:
        case OP_STD:
            movimm(S0, in->op == OP_CLD ? 1 : ~0ULL);
            E(0xF9000000u | (u32)(offsetof(EngineCtx, df) / 8) << 10 | CTX << 5 | S0);
            break;
        case OP_CMOV: {
            int src = in->rm_reg ? in->rm : S0;
            if (!in->rm_reg)
                ldst(1, sz, S0, addr_prepare(in, sz));
            int acc = x86_to_arm_cc[in->cc];
            if (acc < 0) {
                emit_parity(S4);
                u32 *over = tr_cc;
                cbz(in->cc == 11, 0, S4, 0); // skip the move unless the condition holds
                gpr_write(in->reg, sz, false, src);
                u32 *done = tr_cc;
                if (sz == 4) { // a 32-bit cmov zero-extends even when the move does not happen
                    b_rel(2);
                    *over |= ((u32)(tr_cc - over) & 0x7ffff) << 5;
                    mov_reg(0, in->reg, in->reg);
                } else
                    *over |= ((u32)(tr_cc - over) & 0x7ffff) << 5;
                (void)done;
            } else if (sz >= 4)
                csel(sz == 8, in->reg, src, in->reg, acc);
            else {
                csel(0, S1, src, in->reg, acc);
                bfi(1, in->reg, S1, 0, 16);
            }
            break;
        }
        case OP_SETCC: {
            int acc = x86_to_arm_cc[in->cc];
            if (acc < 0) {
                emit_parity(S0);
                if (in->cc == 11)
                    E(0x52000000u | S0 << 5 | S0); // eor w16, w16, #1
            } else
                cset(S0, acc);
            if (in->rm_reg)
                gpr_write(in->rm, 1, in->high_rm, S0);
            else
                ldst(0, 1, S0, addr_prepare(in, 1));
            break;
        }
        case OP_STRING:
            emit_string(in, live);
            break;
        case OP_XLAT:
            if ((in->addr32 && !tr_compat) || in->addr16 || in->seg) {
                emit_stop(in->rip, "xlat with an override");
                break;
            }
            ubfx(0, S0, 0, 0, 8);
            if (tr_compat) {
                add_reg(0, 0, 0, S0, 3, S0, 0);
                E(0x39400000u | S0 << 5 | S0); // ldrb w16, [x16]
            } else
                E(0x38606800u | S0 << 16 | 3 << 5 | S0); // ldrb w16, [x3, x16]
            bfi(1, 0, S0, 0, 8);
            break;
        case OP_AAD:
            ubfx(0, S0, 0, 8, 8);
            movimm(S1, (u64)(u8)in->imm);
            ubfx(0, S2, 0, 0, 8);
            E(0x1B000000u | (u32)S1 << 16 | (u32)S2 << 10 | (u32)S0 << 5 | (u32)S0); // madd wS0, wS0, wS1, wS2
            ubfx(0, S0, S0, 0, 8);
            bfi(1, 0, S0, 0, 16);
            alu_flags(ALU_OR, 1, live, S0, S0, S0);
            break;
        case OP_CRC32: {
            int width = in->srcsz ? in->srcsz : sz, src = S0;
            if (in->rm_reg)
                src = gpr_read(in->rm, width, in->high_rm, S0);
            else
                ldst(1, width, S0, addr_prepare(in, width));
            int size = width == 1 ? 0 : width == 2 ? 1 : width == 4 ? 2 : 3;
            E((width == 8 ? 0x9AC05000u : 0x1AC05000u) | (u32)src << 16 | (u32)size << 10 | (u32)in->reg << 5 | (u32)in->reg); // crc32c directly into rd (zero-extends 32->64)
            break;
        }
        case OP_MOVBE: {
            if (in->rm_reg) {
                emit_ud();
                break;
            }
            Addr a = addr_prepare(in, sz);
            if (in->to_reg) {
                ldst(1, sz, S0, a);
                if (sz == 8)
                    rev64(S0, S0);
                else if (sz == 4)
                    rev32(0, S0, S0);
                else
                    rev16w(S0, S0);
                gpr_write(in->reg, sz, false, S0);
            } else {
                if (sz == 8)
                    rev64(S0, in->reg);
                else if (sz == 4)
                    rev32(0, S0, in->reg);
                else
                    rev16w(S0, in->reg);
                ldst(0, sz, S0, a);
            }
            break;
        }
        case OP_FENCE:
            dmb(in->sub == 0 ? 0xB : in->sub == 1 ? 0xA : 0x9);
            break;
        case OP_SERIALIZE:
            E(0xD5033B9Fu); // dsb ish
            E(0xD5033FDFu); // isb
            break;
        case OP_RDPID:
            // Returns IA32_TSC_AUX (zero-extended to 64-bit) without touching flags.
            svc(SVC_RDPID);
            mov_reg(0, in->rm, S0);
            break;
        case OP_RDRAND:
            movimm(S0, (u64)in->sub); // 0=RDRAND, 1=RDSEED
            movimm(S1, (u64)in->sz);  // 2, 4, or 8 bytes
            svc(SVC_RDRAND);
            if (in->sz == 2) {
                bfi(1, in->rm, S0, 0, 16);
            } else if (in->sz == 4) {
                mov_reg(0, in->rm, S0);
            } else {
                mov_reg(1, in->rm, S0);
            }
            break;
        case OP_PREFETCH:
            break; // prefetch never faults
        case OP_CLFLUSH: {
            Addr a = addr_prepare(in, 1);
            ldst(1, 1, XZR, a); // probes the page as x86 does. shortcut: no cache maintenance, fine while all RAM is coherent
            break;
        }
        case OP_FSGSBASE: {
            // Inline EL0 RDFSBASE / RDGSBASE / WRFSBASE / WRGSBASE (never touches NZCV flags!).
            // Dynamically checks CR4.FSGSBASE (bit 16) from EngineCtx so runtime CR4 toggles are exact.
            E(0xF9400000u | (u32)(CTX_CR4_OFFSET / 8) << 10 | CTX << 5 | S0); // ldr xS0, [CTX, #cr4]
            tbz(1, S0, 16, 2); // if CR4.FSGSBASE == 1, skip svc(SVC_UD)
            svc(SVC_UD);
            int sr = (in->sub & 1) ? R_GS : R_FS;
            int sf = (in->sz == 8) ? 1 : 0;
            if (in->sub < 2) {
                // RDFSBASE / RDGSBASE: 32-bit form zero-extends into 64-bit guest GPR automatically.
                mov_reg(sf, in->rm, sr);
            } else if (!sf) {
                // 32-bit WRFSBASE / WRGSBASE: zero-extended 32-bit value is always 48-bit canonical.
                mov_reg(0, sr, in->rm);
            } else {
                // 64-bit WRFSBASE / WRGSBASE: enforce 48-bit canonical address without clobbering NZCV.
                // xRm is canonical iff ((i64)xRm >> 47) is 0 or -1  <=>  (((xRm >> 47) + 1) >> 1) == 0.
                asr_imm(1, S0, in->rm, 47);
                add_imm(1, 0, 0, S0, S0, 1);
                ubfx(1, S0, S0, 1, 63);
                cbz(0, 1, S0, 2); // canonical -> skip svc(SVC_GP0)
                svc(SVC_GP0);
                mov_reg(1, sr, in->rm);
            }
            break;
        }
        default:
            emit_stop(in->rip, "no emitter for this instruction");
    }
}
