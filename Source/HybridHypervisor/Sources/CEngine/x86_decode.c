// x86-64 decoder. Anything outside the supported set becomes OP_BAD or OP_UD, which only stops if it is reached.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "engine_api.h"
#include "tr_internal.h"

extern int x86_ext_insn_len(const u8 *b, int avail, bool compat, bool *out_is_ud);

const signed char x86_to_arm_cc[16] = {6, 7, 3, 2, 0, 1, 9, 8, 4, 5, -1, -1, 11, 10, 13, 12};
const u8 cc_reads[16] = {F_V, F_V, F_C,   F_C,   F_Z,       F_Z,       F_C | F_Z,       F_C | F_Z,
                         F_N, F_N, F_P,   F_P,   F_N | F_V, F_N | F_V, F_N | F_V | F_Z, F_N | F_V | F_Z};

static void set_bad(Insn *in, const char *why) {
    in->op = OP_BAD;
    in->why = why;
    in->reads = F_ARITH;
    in->writes = 0;
}

// True when the extended decoder consumed the instruction, including a
// cross-page fetch that has to be raised and translated again. A VEX opcode
// that starts in the last bytes of a not-yet-present next page used to become
// a cached one-byte #UD, and every later hit left the engine for TCG.
static bool take_ext(u64 rip, Insn *in, const u8 *b, int avail) {
    int ext = x86_decode_ext(rip, in, b, avail);
    if (ext > 0)
        return true;
    if (ext < 0) {
        set_bad(in, "FETCH_FAULT");
        in->target = rip + (u64)avail;
        in->next = rip + (u64)avail;
        return true;
    }
    return false;
}

// 16-bit addressing, which is 67h in compatibility mode: bx, si, di, bp only. The emitter wraps the sum at 16 bits.
static const u8 *modrm16(Insn *in, int mod, int rm, const u8 *p) {
    static const u8 base[8] = {3, 3, 5, 5, 6, 7, 5, 3}, index[8] = {6, 7, 6, 7};
    if (rm < 4) {
        in->no_index = false;
        in->index = index[rm];
    }
    if (mod == 0 && rm == 6) {
        in->no_base = true;
        in->disp = *(u16 *)p;
        return p + 2;
    }
    in->base = base[rm];
    if (mod == 1) {
        in->disp = *(int8_t *)p;
        return p + 1;
    }
    if (mod == 2) {
        in->disp = *(u16 *)p;
        return p + 2;
    }
    return p;
}

// x87 forms that stay on TCG, by name for the tally; NULL for the ones the monitor does. Trigonometry and logarithms, which TCG itself only approximates and
// nothing has shown to be hot, and the 287 leftovers and undocumented aliases, where only TCG knows what the CPU model does.
static const char *x87_rare(int esc, u8 m) {
    if (m < 0xC0)
        return NULL;
    u8 r = m & 0xF8;
    switch (esc) {
        case 1:
            return r == 0xC0 || r == 0xC8 || m == 0xD0 || (m >= 0xE0 && m != 0xE2 && m != 0xE3 && m != 0xE6 && m != 0xE7 && m != 0xEF) ? NULL : "x87: reserved D9 form";
        case 2: return m < 0xE0 || m == 0xE9 ? NULL : "x87: reserved DA form";
        case 3: return m < 0xE0 || m == 0xE2 || m == 0xE3 || (m >= 0xE8 && m < 0xF8) ? NULL : "x87: reserved or 287 DB form";
        case 4: return r == 0xD0 || r == 0xD8 ? "x87: DC alias of fcom" : NULL;
        case 5: return r == 0xC0 || r == 0xD0 || r == 0xD8 || r == 0xE0 || r == 0xE8 ? NULL : "x87: reserved DD form";
        case 6: return r == 0xC0 || r == 0xC8 || m == 0xD9 || r >= 0xE0 ? NULL : "x87: reserved DE form";
        case 7: return m == 0xE0 || (m >= 0xE8 && m < 0xF8) ? NULL : "x87: reserved or alias DF form";
        default: return NULL;
    }
}

static void decode_inner(u64 rip, Insn *in, const u8 *b, int avail) {
    const u8 *p = b;
    int rex = 0, sz = 4;
    bool has_rex = false, any_rex = false, p66 = false;
    u8 last_mand = 0;
    in->addr32 = tr_compat;
    for (;; p++) {
        if (p - b > 14) {
            set_bad(in, "too many prefixes");
            return;
        }
        u8 c = *p;
        if (!tr_compat && (c & 0xF0) == 0x40) { // in 32-bit code these are inc and dec
            rex = c & 15;
            has_rex = true;
            any_rex = true;
            continue;
        }
        if (c == 0x66) {
            p66 = true;
            sz = 2;
        } else if (c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26) {
            // cs, ss, ds, es overrides are ignored in 64-bit mode
        } else if (c == 0x64)
            in->seg = 1;
        else if (c == 0x65)
            in->seg = 2;
        else if (c == 0x67) {
            in->addr32 = true;
            in->addr16 = tr_compat;
        } else if (c == 0xF0)
            in->lock = true;
        else if (c == 0xF2 || c == 0xF3) {
            in->rep = c;
            last_mand = c;
        } else
            break;
        // Intel SDM Vol. 2A 2.2.1: only a REX immediately preceding the opcode/escape takes effect;
        // any legacy prefix following a REX cancels the earlier REX.
        rex = 0;
        has_rex = false;
    }
    if (rex & 8)
        sz = 8;
    int w = sz;
    const int stack_w = sz == 2 ? 2 : tr_compat ? 4 : 8;
    u8 opc = *p++;
    bool two = false;
    if (opc == 0x0F) {
        two = true;
        opc = *p++;
    }

#define MODRM()                                                                                                        \
    do {                                                                                                               \
        u8 m_ = *p++;                                                                                                  \
        int mod_ = m_ >> 6, rm_ = m_ & 7;                                                                              \
        in->reg = ((m_ >> 3) & 7) | ((rex & 4) << 1);                                                                  \
        if (mod_ == 3) {                                                                                               \
            in->rm_reg = true;                                                                                         \
            in->rm = rm_ | ((rex & 1) << 3);                                                                           \
            break;                                                                                                     \
        }                                                                                                              \
        in->memop = true;                                                                                              \
        in->no_index = true;                                                                                           \
        if (in->addr16) {                                                                                              \
            p = modrm16(in, mod_, rm_, p);                                                                             \
            break;                                                                                                     \
        }                                                                                                              \
        if (tr_compat && rm_ == 5 && mod_ == 0) { /* no rip-relative form: an absolute address */                      \
            in->no_base = true;                                                                                        \
            in->disp = *(i32 *)p;                                                                                      \
            p += 4;                                                                                                    \
            break;                                                                                                     \
        }                                                                                                              \
        if (rm_ == 4) {                                                                                                \
            u8 s_ = *p++;                                                                                              \
            int idx_ = ((s_ >> 3) & 7) | ((rex & 2) << 2), bs_ = s_ & 7;                                               \
            if (idx_ != 4) {                                                                                           \
                in->no_index = false;                                                                                  \
                in->index = idx_;                                                                                      \
                in->scale = s_ >> 6;                                                                                   \
            }                                                                                                          \
            if (bs_ == 5 && mod_ == 0) {                                                                               \
                in->no_base = true;                                                                                    \
                in->disp = *(i32 *)p;                                                                                  \
                p += 4;                                                                                                \
            } else                                                                                                     \
                in->base = bs_ | ((rex & 1) << 3);                                                                     \
        } else if (rm_ == 5 && mod_ == 0) {                                                                            \
            in->riprel = true;                                                                                         \
            in->disp = *(i32 *)p;                                                                                      \
            p += 4;                                                                                                    \
        } else                                                                                                         \
            in->base = rm_ | ((rex & 1) << 3);                                                                         \
        if (mod_ == 1) {                                                                                               \
            in->disp = *(int8_t *)p;                                                                                   \
            p++;                                                                                                       \
        } else if (mod_ == 2) {                                                                                        \
            in->disp = *(i32 *)p;                                                                                      \
            p += 4;                                                                                                    \
        }                                                                                                              \
    } while (0)
#define IMM(n)                                                                                                         \
    do {                                                                                                               \
        in->has_imm = true;                                                                                            \
        in->imm_len = (n);                                                                                             \
        if ((n) == 1) {                                                                                                \
            in->imm = *(int8_t *)p;                                                                                    \
            p += 1;                                                                                                    \
        } else if ((n) == 2) {                                                                                         \
            in->imm = *(int16_t *)p;                                                                                   \
            p += 2;                                                                                                    \
        } else if ((n) == 4) {                                                                                         \
            in->imm = *(i32 *)p;                                                                                       \
            p += 4;                                                                                                    \
        } else {                                                                                                       \
            in->imm = *(i64 *)p;                                                                                       \
            p += 8;                                                                                                    \
        }                                                                                                              \
    } while (0)
#define IMMSZ(s) ((s) == 8 ? 4 : (s))
#define BADUD(msg) do { in->op = OP_UD; in->sub = 0; in->writes = 0; in->why = msg; } while (0)
    // A byte-register number 4-7 without any REX prefix means ah, ch, dh, bh.
#define MARK_HIGH()                                                                                                    \
    do {                                                                                                               \
        if (w == 1 && !has_rex) {                                                                                      \
            if (in->reg >= 4 && in->reg <= 7)                                                                          \
                in->high_reg = true;                                                                                   \
            if (in->rm_reg && in->rm >= 4 && in->rm <= 7)                                                              \
                in->high_rm = true;                                                                                    \
        }                                                                                                              \
    } while (0)

    if (!two) {
        if (tr_compat && opc >= 0x40 && opc <= 0x4F) {
            in->op = OP_INCDEC;
            in->sub = opc >= 0x48;
            in->writes = F_V | F_Z | F_N | F_P | F_A;
            in->rm_reg = true;
            in->rm = opc & 7;
        } else if (tr_compat && (opc == 0x06 || opc == 0x0E || opc == 0x16 || opc == 0x1E)) {
            in->op = OP_PUSH;
            in->sub = (opc >> 3) + 1;
            w = stack_w;
        } else if (tr_compat && (opc == 0x07 || opc == 0x17 || opc == 0x1F)) {
            in->op = OP_MOV_SEG;
            in->pop_seg = true;
            in->sub = opc >> 3;
            w = stack_w;
        } else if (tr_compat && (opc == 0x60 || opc == 0x61)) {
            in->op = OP_PUSHA;
            in->sub = opc & 1;
            in->memop = true;
        } else if (tr_compat && opc >= 0xA0 && opc <= 0xA3) { // moffs
            w = (opc & 1) ? sz : 1;
            in->op = OP_MOV;
            in->memop = true;
            in->no_base = true;
            in->to_reg = opc < 0xA2;
            if (in->addr16) {
                in->disp = *(u16 *)p;
                p += 2;
            } else {
                in->disp = *(i32 *)p;
                p += 4;
            }
        } else if (!tr_compat && opc >= 0xA0 && opc <= 0xA3) { // moffs64 (or moffs32 with 0x67), with optional FS:/GS: (e.g. Windows gs:[0x30] TEB/KPCR)
            w = (opc & 1) ? sz : 1;
            in->op = OP_MOV;
            in->memop = true;
            in->no_base = in->no_index = true;
            in->to_reg = opc < 0xA2;
            if (in->addr32) {
                in->disp = (i64)(u64)(*(u32 *)p);
                p += 4;
            } else {
                in->disp = *(i64 *)p;
                p += 8;
            }
        } else if (tr_compat && (opc == 0x9A || opc == 0xEA)) {
            in->op = OP_FAR;
            in->sub = opc == 0x9A ? 1 : 2;
            in->memop = true;
            in->reads = F_ARITH;
            in->has_imm = true;
            in->imm = sz == 2 ? *(u16 *)p : *(u32 *)p;
            p += sz;
            in->disp = *(u16 *)p;
            p += 2;
        } else if (tr_compat && opc == 0x63) {
            set_bad(in, "arpl");
        } else if (tr_compat && opc == 0xD5) {
            in->op = OP_AAD;
            in->writes = F_ARITH;
            IMM(1);
        } else if (tr_compat && (opc == 0x27 || opc == 0x2F || opc == 0x37 || opc == 0x3F || opc == 0xD4 || opc == 0xD6)) {
            set_bad(in, "BCD adjust or salc");
        } else if (tr_compat && (opc == 0x62 || opc == 0xCE)) {
            set_bad(in, "bound or into");
        } else if (tr_compat && (opc == 0xC4 || opc == 0xC5) && (p - b) < avail && (*p >> 6) != 3) {
            set_bad(in, "les or lds");
        } else if (opc < 0x40 && (opc & 7) < 6) {
            int form = opc & 7;
            in->op = OP_ALU;
            in->sub = opc >> 3;
            in->writes = F_ARITH;
            if (in->sub == ALU_ADC || in->sub == ALU_SBB)
                in->reads = F_C;
            w = (form & 1) ? sz : 1;
            if (form < 4) {
                MODRM();
                in->to_reg = form >= 2;
                MARK_HIGH();
            } else {
                in->rm_reg = true;
                in->to_reg = false;
                IMM(IMMSZ(w));
            }
        } else if (opc >= 0x50 && opc <= 0x5F) {
            in->op = opc < 0x58 ? OP_PUSH : OP_POP;
            in->rm_reg = true;
            in->rm = (opc & 7) | ((rex & 1) << 3);
            w = stack_w;
        } else if (opc == 0x63) {
            MODRM();
            in->op = OP_MOVSX;
            in->srcsz = 4;
        } else if (opc == 0x68 || opc == 0x6A) {
            in->op = OP_PUSH;
            w = stack_w;
            IMM(opc == 0x6A ? 1 : (sz == 2 ? 2 : 4));
        } else if (opc == 0x69 || opc == 0x6B) {
            MODRM();
            in->op = OP_IMUL;
            in->writes = F_ARITH;
            IMM(opc == 0x6B ? 1 : IMMSZ(sz));
        } else if (opc >= 0x70 && opc <= 0x7F) {
            in->op = OP_JCC;
            in->cc = opc & 15;
            in->reads = cc_reads[in->cc];
            IMM(1);
        } else if (opc == 0x80 || opc == 0x81 || opc == 0x83 || (tr_compat && opc == 0x82)) {
            w = opc == 0x80 || opc == 0x82 ? 1 : sz;
            MODRM();
            in->op = OP_ALU;
            in->sub = in->reg & 7;
            in->writes = F_ARITH;
            if (in->sub == ALU_ADC || in->sub == ALU_SBB)
                in->reads = F_C;
            IMM(opc == 0x81 ? IMMSZ(w) : 1);
            in->reg = 0;
            MARK_HIGH();
            in->high_reg = false;
        } else if (opc == 0x84 || opc == 0x85) {
            w = opc == 0x84 ? 1 : sz;
            MODRM();
            in->op = OP_ALU;
            in->sub = ALU_TEST;
            in->writes = F_ARITH;
            in->to_reg = false;
            MARK_HIGH();
        } else if (opc == 0x86 || opc == 0x87) {
            w = opc == 0x86 ? 1 : sz;
            MODRM();
            in->op = OP_XCHG;
            MARK_HIGH();
        } else if (opc >= 0x88 && opc <= 0x8B) {
            w = (opc & 1) ? sz : 1;
            MODRM();
            in->op = OP_MOV;
            in->to_reg = opc & 2;
            MARK_HIGH();
        } else if (opc == 0x8C || opc == 0x8E) {
            MODRM();
            in->op = OP_MOV_SEG;
            in->to_reg = opc == 0x8C;
            in->sub = in->reg & 7;
            if (in->sub > 5)
                BADUD("mov to or from a nonexistent segment");
            w = in->rm_reg ? (sz == 2 ? 2 : sz) : 2;
        } else if (opc == 0x8D) {
            MODRM();
            if (in->rm_reg)
                BADUD("lea with a register operand");
            else {
                in->op = OP_LEA;
                in->memop = false;
            }
        } else if (opc == 0x8F) {
            MODRM();
            if ((in->reg & 7) != 0)
                set_bad(in, "XOP or unknown 8F encoding");
            else {
                in->op = OP_POP;
                w = stack_w;
            }
        } else if (opc >= 0x90 && opc <= 0x97) {
            if (opc == 0x90 && !(rex & 1)) {
                in->op = OP_NOP;
                in->sub = (in->rep == 0xF3) ? 1 : 0; // F3 90 = PAUSE -> emit ARM64 yield
                in->rep = 0;
            } else {
                in->op = OP_XCHG;
                in->rm_reg = true;
                in->rm = 0;
                in->reg = (opc & 7) | ((rex & 1) << 3);
            }
        } else if (opc == 0x98) {
            in->op = OP_CBW;
        } else if (opc == 0x99) {
            in->op = OP_CWD;
        } else if (opc == 0x9B) {
            in->op = OP_X87; // fwait, with no modrm byte
            in->sub = 8;
            in->rm_reg = true;
            in->reads = F_ARITH;
        } else if (opc == 0x9C) {
            in->op = OP_PUSHF;
            in->memop = true;
            in->reads = F_ARITH;
            w = stack_w;
        } else if (opc == 0x9D) {
            in->op = OP_POPF;
            in->memop = true;
            in->writes = F_ARITH;
            w = stack_w;
        } else if (opc == 0x9E) {
            in->op = OP_SAHF;
            in->writes = F_C | F_Z | F_N | F_P | F_A;
        } else if (opc == 0x9F) {
            in->op = OP_LAHF;
            in->reads = F_C | F_Z | F_N | F_P | F_A;
        } else if (opc >= 0xA4 && opc <= 0xA7) {
            in->op = OP_STRING;
            in->sub = (opc >> 1) & 1;
            w = (opc & 1) ? sz : 1;
            in->memop = true;
        } else if (opc == 0xA8 || opc == 0xA9) {
            w = opc == 0xA8 ? 1 : sz;
            in->rm_reg = true;
            IMM(IMMSZ(w));
            in->op = OP_ALU;
            in->sub = ALU_TEST;
            in->writes = F_ARITH;
        } else if (opc >= 0xAA && opc <= 0xAF) {
            in->op = OP_STRING;
            in->sub = 2 + ((opc - 0xAA) >> 1);
            w = (opc & 1) ? sz : 1;
            in->memop = true;
        } else if (opc >= 0xB0 && opc <= 0xB7) {
            in->op = OP_MOV;
            in->to_reg = true;
            in->rm_reg = true;
            w = 1;
            in->reg = (opc & 7) | ((rex & 1) << 3);
            if (!has_rex && (opc & 7) >= 4)
                in->high_reg = true;
            IMM(1);
        } else if (opc >= 0xB8 && opc <= 0xBF) {
            in->op = OP_MOV;
            in->to_reg = true;
            in->rm_reg = true;
            in->reg = (opc & 7) | ((rex & 1) << 3);
            IMM(sz);
        } else if (opc == 0xC0 || opc == 0xC1 || (opc >= 0xD0 && opc <= 0xD3)) {
            w = (opc & 1) ? sz : 1;
            MODRM();
            in->op = OP_SHIFT;
            in->sub = in->reg & 7;
            in->reg = 0;
            MARK_HIGH();
            in->high_reg = false;
            bool rot = in->sub < SH_SHL, thru = in->sub == SH_RCL || in->sub == SH_RCR;
            if (opc >= 0xD2) {
                in->by_cl = true;
                in->reads = F_ARITH; // a zero count leaves every flag as it was
                in->writes = 0;
            } else {
                in->has_imm = true;
                if (opc <= 0xC1)
                    in->imm = *p++;
                else
                    in->imm = 1;
                in->imm &= w == 8 ? 63 : 31;
                if (thru)
                    in->reads = F_C;
                if (in->imm)
                    in->writes = rot ? (F_C | F_V) : F_ARITH;
            }
        } else if (opc == 0xC2) {
            in->op = OP_RET;
            in->memop = true;
            in->has_imm = true;
            in->imm = *(u16 *)p;
            p += 2;
        } else if (opc == 0xC3) {
            in->op = OP_RET;
            in->memop = true;
            in->rep = 0; // rep ret
        } else if (opc == 0xC6 || opc == 0xC7) {
            w = opc == 0xC6 ? 1 : sz;
            MODRM();
            if ((in->reg & 7) != 0)
                set_bad(in, "C6/C7 group entry");
            else {
                in->op = OP_MOV;
                in->reg = 0;
                IMM(IMMSZ(w));
                MARK_HIGH();
                in->high_reg = false;
            }
        } else if (opc == 0xC9) {
            in->op = OP_LEAVE;
            in->memop = true;
        } else if (opc == 0xCC) {
            in->op = OP_INT3;
        } else if (opc == 0xCD) {
            in->op = OP_INT;
            in->imm = *p++;
        } else if (opc == 0xCF) {
            in->op = OP_IRET;
            in->memop = true;
            in->writes = F_ARITH;
        } else if (opc == 0xD7) {
            in->op = OP_XLAT;
            in->memop = true;
        } else if (opc >= 0xD8 && opc <= 0xDF) {
            u8 m = *p;
            const char *rare = x87_rare(opc & 7, m);
            MODRM();
            if (rare) {
                set_bad(in, rare);
            } else {
                in->op = OP_X87;
                in->sub = opc & 7;
                in->opc = m;
                in->pfx = p66 ? 0x66 : 0; // the small fnstenv and fnsave images
                in->reads = F_ARITH; // #NM and a fallback show the flags, and fcmov reads them
                if ((in->sub == 3 || in->sub == 7) && m >= 0xE8 && m < 0xF8)
                    in->writes = F_ARITH; // fucomi, fcomi and their popping forms
            }
        } else if (opc >= 0xE0 && opc <= 0xE3) {
            in->op = OP_JRCXZ;
            in->sub = opc == 0xE3 ? (in->addr32 ? 1 : 0) : opc == 0xE2 ? 2 : opc == 0xE1 ? 3 : 4;
            if (opc == 0xE1 || opc == 0xE0)
                in->reads = F_Z;
            IMM(1);
        } else if (opc == 0xE4 || opc == 0xE5 || opc == 0xE6 || opc == 0xE7) {
            w = (opc & 1) ? (sz == 8 ? 4 : sz) : 1;
            in->op = opc < 0xE6 ? OP_IN : OP_OUT;
            in->imm = *p++;
            in->has_imm = true;
        } else if (opc == 0xE8) {
            in->op = OP_CALL;
            in->memop = true;
            IMM(4);
        } else if (opc == 0xE9) {
            in->op = OP_JMP;
            IMM(4);
        } else if (opc == 0xEB) {
            in->op = OP_JMP;
            IMM(1);
        } else if (opc == 0xEC || opc == 0xED || opc == 0xEE || opc == 0xEF) {
            w = (opc & 1) ? (sz == 8 ? 4 : sz) : 1;
            in->op = opc < 0xEE ? OP_IN : OP_OUT;
        } else if (opc == 0xF4) {
            in->op = OP_HLT;
        } else if (opc == 0xF5) {
            in->op = OP_CMC;
            in->reads = F_C;
            in->writes = F_C;
        } else if (opc == 0xF6 || opc == 0xF7) {
            w = opc == 0xF6 ? 1 : sz;
            MODRM();
            int s = in->reg & 7;
            in->reg = 0;
            MARK_HIGH();
            in->high_reg = false;
            switch (s) {
                case 0:
                case 1:
                    in->op = OP_ALU;
                    in->sub = ALU_TEST;
                    in->writes = F_ARITH;
                    IMM(IMMSZ(w));
                    break;
                case 2:
                    in->op = OP_NOT;
                    break;
                case 3:
                    in->op = OP_NEG;
                    in->writes = F_ARITH;
                    break;
                case 4:
                case 5:
                    in->op = OP_MUL;
                    in->sub = s - 4;
                    in->writes = F_ARITH;
                    break;
                default:
                    in->op = OP_DIV;
                    in->sub = s - 6;
                    in->writes = F_ARITH;
                    break;
            }
        } else if (opc == 0xF8) {
            in->op = OP_CLC;
            in->writes = F_C;
        } else if (opc == 0xF9) {
            in->op = OP_STC;
            in->writes = F_C;
        } else if (opc == 0xFA) {
            in->op = OP_CLI;
        } else if (opc == 0xFB) {
            in->op = OP_STI;
        } else if (opc == 0xFC) {
            in->op = OP_CLD;
        } else if (opc == 0xFD) {
            in->op = OP_STD;
        } else if (opc == 0xFE || opc == 0xFF) {
            w = opc == 0xFE ? 1 : sz;
            MODRM();
            int s = in->reg & 7;
            in->reg = 0;
            if (s == 0 || s == 1) {
                in->op = OP_INCDEC;
                in->sub = s;
                in->writes = F_V | F_Z | F_N | F_P | F_A;
                MARK_HIGH();
                in->high_reg = false;
            } else if (opc == 0xFF && s == 2) {
                w = tr_compat ? 4 : 8;
                in->op = OP_CALLI;
                in->memop = true;
            } else if (opc == 0xFF && s == 4) {
                w = tr_compat ? 4 : 8;
                in->op = OP_JMPI;
            } else if (opc == 0xFF && s == 6) {
                w = stack_w;
                in->op = OP_PUSH;
            } else if (opc == 0xFF && (s == 3 || s == 5)) {
                if (in->rm_reg || (tr_cpl == 0 && s == 3))
                    set_bad(in, "far call or jump through memory");
                else {
                    in->op = OP_FAR;
                    in->sub = s == 3 ? 1 : 2;
                    in->memop = true;
                    in->reads = F_ARITH;
                }
            } else
                BADUD("FE/FF group entry");
        } else if (opc == 0x6C || opc == 0x6D || opc == 0x6E || opc == 0x6F) {
            set_bad(in, "ins/outs");
        } else if ((opc == 0xCA || opc == 0xCB) && tr_cpl == 0) {
            set_bad(in, "far return");
        } else if (opc == 0xCA || opc == 0xCB) {
            in->op = OP_FAR;
            in->memop = true;
            in->reads = F_ARITH;
            if (opc == 0xCA) {
                in->imm = *(u16 *)p;
                p += 2;
            }
        } else if (opc == 0xC8) {
            in->op = OP_ENTER;
            in->memop = true;
            in->imm = *(u16 *)p;
            p += 2;
            in->sub = *p++ & 31;
            w = stack_w;
        } else if (opc == 0x06 || opc == 0x07 || opc == 0x0E || opc == 0x16 || opc == 0x17 || opc == 0x1E ||
                   opc == 0x1F || opc == 0x27 || opc == 0x2F || opc == 0x37 || opc == 0x3F || opc == 0x60 ||
                   opc == 0x61 || opc == 0x62 || opc == 0x82 || opc == 0x9A || opc == 0xC4 || opc == 0xC5 ||
                   opc == 0xCE || opc == 0xD4 || opc == 0xD5 || opc == 0xD6 || opc == 0xEA) {
            if (opc == 0xC4 || opc == 0xC5) {
                if (p66 || in->rep || in->lock || any_rex) {
                    BADUD("legacy prefix before VEX");
                } else if (take_ext(rip, in, b, avail)) {
                    return;
                } else {
                    BADUD("invalid in 64-bit mode (or VEX)");
                }
            } else
                BADUD("invalid in 64-bit mode (or VEX)");
        } else {
            set_bad(in, "untranslated one-byte opcode");
        }
    } else {
        // Two-byte map. SSE decodes by opcode and mandatory prefix in emit_sse.c.
        u8 mand = last_mand ? last_mand : p66 ? 0x66 : 0;
#define SSE_FORM()                                                                                                     \
    do {                                                                                                               \
        MODRM();                                                                                                       \
        in->op = OP_SSE;                                                                                               \
        in->opc = opc;                                                                                                 \
        in->pfx = mand;                                                                                                \
        in->rep = 0;                                                                                                   \
    } while (0)
        if (opc >= 0x10 && opc <= 0x17) {
            SSE_FORM();
        } else if (opc == 0x18) {
            MODRM();
            if (in->rm_reg)
                in->op = OP_NOP;
            else {
                in->op = OP_PREFETCH;
                in->memop = false;
            }
        } else if (opc >= 0x19 && opc <= 0x1F) {
            MODRM();
            in->op = OP_NOP;
            in->memop = false;
        } else if (opc >= 0x28 && opc <= 0x2F) {
            SSE_FORM();
            if (opc >= 0x2E)
                in->writes = F_ARITH; // ucomis, comis
        } else if (opc == 0x77) {
            in->op = OP_SSE;
            in->opc = opc;
            in->pfx = mand;
            in->rep = 0;
        } else if (opc >= 0x50 && opc <= 0x7F) {
            SSE_FORM();
            if ((opc >= 0x71 && opc <= 0x73) || opc == 0x70) {
                in->has_imm = true;
                in->imm = *p++;
            }
        } else if (opc == 0xC2 || opc == 0xC4 || opc == 0xC5 || opc == 0xC6) {
            SSE_FORM();
            in->has_imm = true;
            in->imm = *p++;
        } else if (opc == 0xF7 && mand == 0x66) {
            if (take_ext(rip, in, b, avail))
                return;
            SSE_FORM();
        } else if (opc >= 0xD0 && opc <= 0xFE) {
            SSE_FORM();
        } else if (opc == 0x34 || opc == 0x35) {
            in->op = opc == 0x34 ? OP_SYSENTER : OP_SYSEXIT;
            in->writes = F_ARITH;
            in->reads = F_ARITH;
        } else if (opc == 0xA0 || opc == 0xA8) {
            in->op = OP_PUSH;
            in->sub = (opc == 0xA0 ? 4 : 5) + 1;
            w = stack_w;
        } else if (opc == 0xA1 || opc == 0xA9) {
            in->op = OP_MOV_SEG;
            in->pop_seg = true;
            in->sub = opc == 0xA1 ? 4 : 5;
            w = stack_w;
        } else if (opc == 0x05) {
            in->op = OP_SYSCALL;
            in->writes = F_ARITH;
            in->reads = F_ARITH;
        } else if (opc == 0x07) {
            in->op = OP_SYSRET;
            in->writes = F_ARITH;
        } else if (opc == 0x0B) {
            BADUD("ud2");
            // Architectural UD2 (0F 0B) unconditionally raises #UD when length <= 15 bytes without LOCK.
            if (p - b <= 15 && !in->lock)
                in->sub = 1;
        } else if (opc == 0x0D) {
            MODRM();
            in->op = in->rm_reg ? OP_UD : OP_PREFETCH;
            in->memop = false;
        } else if (opc == 0x00) {
            MODRM();
            int s = in->reg & 7;
            if (s == 0 || s == 1 || s == 2 || s == 3) {
                in->op = OP_LTR;
                in->sub = s == 0 ? 3 : s == 1 ? 1 : s == 2 ? 2 : 0;
                w = in->rm_reg && (s < 2) ? sz : 2;
            } else if (s == 4 || s == 5) {
                in->op = OP_LTR;
                in->sub = s; // 4 verr, 5 verw
                in->writes = F_Z;
                w = 2;
            } else
                set_bad(in, "verr, verw");
        } else if (opc == 0x02 || opc == 0x03) {
            MODRM();
            in->op = opc == 0x02 ? OP_LAR : OP_LTR;
            in->sub = opc == 0x03 ? 6 : 0; // LSL shares the VERR/VERW descriptor path
            in->writes = F_Z;
            w = sz;
        } else if (opc == 0x01) {
            u8 m = *p;
            if (m == 0xF8) {
                p++;
                in->op = OP_SWAPGS;
            } else if (m == 0xF9) {
                p++;
                in->op = OP_RDTSCP;
            } else if (m == 0xE8) {
                p++;
                if (p66 || in->rep || in->lock) {
                    BADUD("serialize invalid prefix");
                } else {
                    in->op = OP_SERIALIZE;
                }
            } else if (m == 0xD1) {
                p++;
                in->op = OP_XSETBV;
            } else if (m == 0xD0) {
                if (take_ext(rip, in, b, avail))
                    return;
                set_bad(in, "xgetbv");
                p++;
            } else {
                MODRM();
                int s = in->reg & 7;
                if (in->rm_reg)
                    set_bad(in, "unsupported 0F 01 register form");
                else if (s <= 3) {
                    in->op = OP_LGDT;
                    in->sub = s == 2 ? 0 : s == 3 ? 1 : s == 0 ? 2 : 3;
                } else if (s == 7) {
                    in->op = OP_INVLPG;
                    in->memop = false;
                } else
                    set_bad(in, "smsw, lmsw");
            }
        } else if (opc == 0x06) {
            in->op = OP_CLTS;
        } else if (opc == 0x08 || opc == 0x09) {
            in->op = OP_WBINVD;
        } else if (opc == 0x20 || opc == 0x22) {
            u8 m = *p++;
            in->op = OP_MOV_CR;
            in->to_reg = opc == 0x20;
            in->rm_reg = true;
            in->rm = (m & 7) | ((rex & 1) << 3);
            in->reg = ((m >> 3) & 7) | ((rex & 4) << 1);
        } else if (opc == 0x21 || opc == 0x23) {
            u8 m = *p++;
            in->op = OP_MOV_DR;
            in->to_reg = opc == 0x21;
            in->rm_reg = true;
            in->rm = (m & 7) | ((rex & 1) << 3);
            in->reg = ((m >> 3) & 7) | ((rex & 4) << 1);
        } else if (opc == 0x30) {
            in->op = OP_WRMSR;
        } else if (opc == 0x31) {
            in->op = OP_RDTSC;
        } else if (opc == 0x32) {
            in->op = OP_RDMSR;
        } else if (opc == 0x38 || opc == 0x3A) {
            if (opc == 0x38 && (p[0] == 0xF0 || p[0] == 0xF1) && last_mand == 0xF2) {
                bool byte = p[0] == 0xF0;
                p++;
                MODRM();
                in->op = OP_CRC32;
                in->srcsz = byte ? 1 : 0;
                if (byte && !has_rex && in->rm_reg && in->rm >= 4 && in->rm <= 7)
                    in->high_rm = true;
            } else if (opc == 0x38 && p[0] == 0xF0 && mand != 0xF2 && mand != 0xF3) { // movbe
                p++;
                MODRM();
                in->op = OP_MOVBE;
                in->to_reg = true;
            } else if (opc == 0x38 && p[0] == 0xF1 && mand != 0xF2 && mand != 0xF3) {
                p++;
                MODRM();
                in->op = OP_MOVBE;
                in->to_reg = false;
            } else if ((!mand || mand == 0x66) && ((opc == 0x38 && (p[0] <= 0x0B || (p[0] >= 0x1C && p[0] <= 0x1E))) || (opc == 0x3A && p[0] == 0x0F))) {
                // SSSE3. macOS compilers assume it for x86_64, so real binaries contain it.
                bool imm = opc == 0x3A;
                opc = *p++;
                SSE_FORM();
                in->sub = imm ? 2 : 1;
                if (imm) {
                    in->has_imm = true;
                    in->imm = *p++;
                }
            } else if (mand == 0x66 && opc == 0x38 &&
                       (p[0] == 0x10 || p[0] == 0x14 || p[0] == 0x15 || p[0] == 0x17 || (p[0] >= 0x20 && p[0] <= 0x25) ||
                        (p[0] >= 0x28 && p[0] <= 0x2B) || (p[0] >= 0x30 && p[0] <= 0x35) || (p[0] >= 0x37 && p[0] <= 0x40) ||
                        (p[0] >= 0xDB && p[0] <= 0xDF))) {
                opc = *p++;
                SSE_FORM();
                in->sub = 3;
                if (opc == 0x17)
                    in->writes = F_ARITH; // ptest
            } else if (mand == 0x66 && opc == 0x3A &&
                       ((p[0] >= 0x08 && p[0] <= 0x0E) || (p[0] >= 0x14 && p[0] <= 0x17) || (p[0] >= 0x20 && p[0] <= 0x22) ||
                        p[0] == 0x40 || p[0] == 0x41 || p[0] == 0x44 || p[0] == 0xDF)) {
                opc = *p++;
                SSE_FORM();
                in->sub = 4;
                in->has_imm = true;
                in->imm = *p++;
            } else if (mand == 0x66 && opc == 0x3A && p[0] == 0x63) { // pcmpistri: a Mavericks strcmp, thousands to an application's start
                opc = *p++;
                SSE_FORM();
                in->sub = 5;
                in->has_imm = true;
                in->imm = *p++;
                in->writes = F_ARITH;
            } else {
                if (take_ext(rip, in, b, avail))
                    return;
                BADUD("SSE4 opcode map: TCG has it");
            }
        } else if (opc >= 0x40 && opc <= 0x4F) {
            MODRM();
            in->op = OP_CMOV;
            in->cc = opc & 15;
            in->reads = cc_reads[in->cc];
        } else if (opc >= 0x80 && opc <= 0x8F) {
            in->op = OP_JCC;
            in->cc = opc & 15;
            in->reads = cc_reads[in->cc];
            IMM(4);
        } else if (opc >= 0x90 && opc <= 0x9F) {
            w = 1;
            MODRM();
            in->op = OP_SETCC;
            in->cc = opc & 15;
            in->reads = cc_reads[in->cc];
            MARK_HIGH();
            in->high_reg = false;
        } else if (opc == 0xA2) {
            in->op = OP_CPUID;
        } else if (opc == 0xA3 || opc == 0xAB || opc == 0xB3 || opc == 0xBB) {
            MODRM();
            in->op = OP_BT;
            in->sub = opc == 0xA3 ? 0 : opc == 0xAB ? 1 : opc == 0xB3 ? 2 : 3;
            in->writes = F_ARITH & ~F_Z;
        } else if (opc == 0xBA) {
            MODRM();
            int s = in->reg & 7;
            if (s < 4)
                BADUD("0F BA group entry");
            else {
                in->op = OP_BT;
                in->sub = s - 4;
                in->writes = F_ARITH & ~F_Z;
                in->has_imm = true;
                in->imm = *p++;
            }
        } else if (opc == 0xA4 || opc == 0xA5 || opc == 0xAC || opc == 0xAD) {
            MODRM();
            in->op = OP_SHD;
            in->sub = opc >= 0xAC;
            if (opc & 1) {
                in->by_cl = true;
                in->reads = F_ARITH;
            } else {
                in->has_imm = true;
                in->imm = *p++;
                in->imm &= sz == 8 ? 63 : 31;
                if (in->imm)
                    in->writes = F_ARITH;
            }
        } else if (opc == 0xAE) {
            u8 m = *p;
            int s = (m >> 3) & 7;
            if ((m >> 6) == 3 && !mand) {
                p++;
                if (s == 5 || s == 6 || s == 7) {
                    in->op = OP_FENCE;
                    in->sub = s == 6 ? 0 : s == 7 ? 1 : 2;
                } else
                    set_bad(in, "0F AE register form");
            } else if ((m >> 6) != 3 && !mand) {
                MODRM();
                in->reg = s;
                if (s == 0 || s == 4 || s == 6) {
                    in->op = OP_FXSAVE;
                    in->sub = s != 0;
                } else if (s == 1 || s == 5) {
                    in->op = OP_FXRSTOR;
                    in->sub = s != 1;
                } else if (s == 2) {
                    in->op = OP_LDMXCSR;
                } else if (s == 3) {
                    in->op = OP_STMXCSR;
                } else if (s == 7) {
                    in->op = OP_CLFLUSH;
                    in->memop = false;
                } else
                    set_bad(in, "xsave family");
            } else if ((m >> 6) != 3 && mand == 0x66 && (s == 6 || s == 7)) {
                // CLWB (66 0F AE /6) and CLFLUSHOPT (66 0F AE /7): cache-coherent no-op on Apple Silicon.
                MODRM();
                in->op = OP_CLFLUSH;
                in->memop = false;
            } else if ((m >> 6) == 3 && last_mand == 0xF3 && s <= 3) {
                // F3 0F AE /0../3: RDFSBASE, RDGSBASE, WRFSBASE, WRGSBASE (64-bit mode only; #UD with 0x66/LOCK/compat).
                p++;
                if (tr_compat || p66 || in->lock) {
                    BADUD("fsgsbase invalid prefix or mode");
                } else {
                    in->op = OP_FSGSBASE;
                    in->sub = (u8)s;
                    in->rm_reg = true;
                    in->rm = (m & 7) | ((rex & 1) << 3);
                    w = (rex & 8) ? 8 : 4;
                }
            } else
                set_bad(in, "0F AE with a mandatory prefix");
        } else if (opc == 0xAF) {
            MODRM();
            in->op = OP_IMUL;
            in->writes = F_ARITH;
        } else if (opc == 0xB0 || opc == 0xB1) {
            w = opc == 0xB0 ? 1 : sz;
            MODRM();
            in->op = OP_CMPXCHG;
            in->writes = F_ARITH;
            MARK_HIGH();
        } else if (opc == 0xB6 || opc == 0xB7 || opc == 0xBE || opc == 0xBF) {
            MODRM();
            in->op = opc < 0xBE ? OP_MOVZX : OP_MOVSX;
            in->srcsz = (opc & 1) ? 2 : 1;
            if (in->srcsz == 1 && !has_rex && in->rm_reg && in->rm >= 4 && in->rm <= 7)
                in->high_rm = true;
        } else if (opc == 0xB8 && mand == 0xF3) {
            MODRM();
            in->op = OP_POPCNT;
            in->rep = 0;
            in->writes = F_ARITH;
        } else if (opc == 0xBC || opc == 0xBD) {
            MODRM();
            if (mand == 0xF3) {
                in->op = opc == 0xBC ? OP_TZCNT : OP_LZCNT;
                in->rep = 0;
            } else
                in->op = opc == 0xBC ? OP_BSF : OP_BSR;
            in->writes = F_ARITH;
            // A zero source leaves the destination. Flags other than ZF are undefined.
        } else if (opc == 0xC0 || opc == 0xC1) {
            w = opc == 0xC0 ? 1 : sz;
            MODRM();
            in->op = OP_XADD;
            in->writes = F_ARITH;
            MARK_HIGH();
        } else if (opc == 0xC3) {
            MODRM();
            if (in->rm_reg)
                BADUD("movnti with a register operand");
            else
                in->op = OP_MOV;
            in->to_reg = false;
        } else if (opc == 0xC7) {
            MODRM();
            if ((in->reg & 7) == 1 && !in->rm_reg) {
                in->op = OP_CMPXCHG8B;
                in->writes = F_Z;
            } else if ((in->reg & 7) == 6 && in->rm_reg && (!mand || mand == 0x66)) {
                // 0F C7 /6: RDRAND (both 64-bit and 32-bit compatibility mode; 16/32/64-bit operand sizes).
                in->op = OP_RDRAND;
                in->sub = 0;
                in->writes = F_ARITH;
            } else if ((in->reg & 7) == 7 && in->rm_reg) {
                if (last_mand == 0xF3 && !in->lock) {
                    // F3 0F C7 /7: RDPID (ignores 66H prefix per Intel SDM; 32-bit zero-extended IA32_TSC_AUX, no flags modified).
                    in->op = OP_RDPID;
                    in->rep = 0;
                    w = tr_compat ? 4 : 8;
                } else if (!mand || mand == 0x66) {
                    // 0F C7 /7: RDSEED (16/32/64-bit operand sizes).
                    in->op = OP_RDRAND;
                    in->sub = 1;
                    in->writes = F_ARITH;
                } else {
                    set_bad(in, "0F C7 /7 invalid prefix");
                }
            } else
                set_bad(in, "0F C7 group entry");
        } else if (opc >= 0xC8 && opc <= 0xCF) {
            in->op = OP_BSWAP;
            in->rm_reg = true;
            in->rm = (opc & 7) | ((rex & 1) << 3);
        } else if (opc == 0xFF) {
            BADUD("0F FF");
        } else {
            if (take_ext(rip, in, b, avail))
                return;
            set_bad(in, "untranslated two-byte opcode");
        }
    }
    (void)avail;
    if (in->lock && in->op != OP_BAD && in->op != OP_UD) {
        // Intel SDM Vol. 2A: LOCK (0xF0) is legal only on RMW memory-destination forms of
        // ADD/ADC/AND/XOR/OR/SBB/SUB, INC/DEC, NEG/NOT, BTS/BTR/BTC, XCHG, XADD, CMPXCHG, CMPXCHG8B/16B.
        bool lock_ok = false;
        if (!in->rm_reg) {
            switch (in->op) {
                case OP_ALU:
                    lock_ok = !in->to_reg && in->sub != ALU_CMP && in->sub != ALU_TEST;
                    break;
                case OP_INCDEC:
                case OP_NOT:
                case OP_NEG:
                case OP_XCHG:
                case OP_XADD:
                case OP_CMPXCHG:
                case OP_CMPXCHG8B:
                    lock_ok = true;
                    break;
                case OP_BT:
                    lock_ok = (in->sub != 0);
                    break;
                default:
                    break;
            }
        }
        if (!lock_ok)
            BADUD("illegal LOCK prefix");
    }
    if (in->op == OP_JCC && in->cc >= 16)
        set_bad(in, "bad condition");
    if (tr_compat && p66 && (in->op == OP_JCC || in->op == OP_JMP || in->op == OP_CALL || in->op == OP_JRCXZ || in->op == OP_JMPI || in->op == OP_CALLI || in->op == OP_RET))
        set_bad(in, "16-bit near branch"); // the target wraps at 64 KB, and call and ret move two bytes
    in->sz = w;
    in->next = rip + (p - b);
    if (in->op == OP_JCC || in->op == OP_JMP || in->op == OP_CALL || in->op == OP_JRCXZ)
        in->target = tr_compat ? (u32)(in->next + in->imm) : in->next + in->imm;
}

static int no_fast_scalar_mode = -1;
static int verify_fast_scalar_mode = -1;
static bool x86_dec_inited = false;
static bool fast_scalar_off = false;
static bool fast_scalar_verify = false;

void x86_decode_init(void) {
    const char *e1 = getenv("LC_HVDBT_NO_FAST_SCALAR");
    const char *e2 = getenv("LC_HVDBT_VERIFY_FAST_SCALAR");
    fast_scalar_off = (e1 && !strcmp(e1, "1"));
    fast_scalar_verify = (e2 && !strcmp(e2, "1"));
    __atomic_store_n(&no_fast_scalar_mode, fast_scalar_off ? 1 : 0, __ATOMIC_RELAXED);
    __atomic_store_n(&verify_fast_scalar_mode, fast_scalar_verify ? 1 : 0, __ATOMIC_RELAXED);
    __atomic_store_n(&x86_dec_inited, true, __ATOMIC_RELEASE);
}

// 1 for x86 legacy prefixes (operand/addr size, segment overrides, LOCK, REP/REPNE).
static const u8 scalar_legacy_pfx[256] = {
    [0x26] = 1, [0x2E] = 1, [0x36] = 1, [0x3E] = 1,
    [0x64] = 1, [0x65] = 1, [0x66] = 1, [0x67] = 1,
    [0xF0] = 1, [0xF2] = 1, [0xF3] = 1,
};

static inline const u8 *fast_modrm64(Insn *in, int rex, const u8 *p) {
    u8 m = *p++;
    int mod = m >> 6, rm = m & 7;
    in->reg = (u8)(((m >> 3) & 7) | ((rex & 4) << 1));
    if (mod == 3) {
        in->rm_reg = true;
        in->rm = (u8)(rm | ((rex & 1) << 3));
        return p;
    }
    in->memop = true;
    if (rm == 4) {
        u8 s = *p++;
        int idx = ((s >> 3) & 7) | ((rex & 2) << 2);
        int bs = s & 7;
        if (idx != 4) {
            in->no_index = false;
            in->index = (u8)idx;
            in->scale = s >> 6;
        }
        if (bs == 5 && mod == 0) {
            in->no_base = true;
            i32 d;
            memcpy(&d, p, 4);
            in->disp = d;
            return p + 4;
        }
        in->base = (u8)(bs | ((rex & 1) << 3));
    } else if (rm == 5 && mod == 0) {
        in->riprel = true;
        i32 d;
        memcpy(&d, p, 4);
        in->disp = d;
        return p + 4;
    } else {
        in->base = (u8)(rm | ((rex & 1) << 3));
    }
    if (mod == 1) {
        in->disp = (int8_t)*p++;
    } else if (mod == 2) {
        i32 d;
        memcpy(&d, p, 4);
        in->disp = d;
        p += 4;
    }
    return p;
}

static inline const u8 *fast_imm(Insn *in, int n, const u8 *p) {
    in->has_imm = true;
    in->imm_len = (u8)n;
    if (n == 1) {
        in->imm = (int8_t)*p;
        return p + 1;
    }
    if (n == 2) {
        int16_t v;
        memcpy(&v, p, 2);
        in->imm = v;
        return p + 2;
    }
    if (n == 4) {
        i32 v;
        memcpy(&v, p, 4);
        in->imm = v;
        return p + 4;
    }
    i64 v;
    memcpy(&v, p, 8);
    in->imm = v;
    return p + 8;
}

// Direct jump-table fast-path decoder for the hottest 64-bit scalar integer instructions.
// Returns true on fast-path hit (100% bit-exact with decode_inner()); false falls back to decode_inner().
static bool fast_decode_scalar(u64 rip, Insn *in, const u8 *b, int avail) {
    if (__builtin_expect(tr_compat || avail < 15, 0))
        return false;

    const u8 *p = b;
    int sz = 4;
    u8 p66 = 0;

    if (__builtin_expect(scalar_legacy_pfx[*p], 0)) {
        u8 c = *p;
        if (c == 0x66) {
            p66 = 1;
            sz = 2;
            p++;
        } else if (c == 0x65) {
            in->seg = 2;
            p++;
        } else if (c == 0x64) {
            in->seg = 1;
            p++;
        } else {
            return false;
        }
        // Only handle a single hot legacy prefix on the fast path; multi-prefix falls back cleanly.
        if (__builtin_expect(scalar_legacy_pfx[*p], 0))
            return false;
    }

    int rex = 0;
    bool has_rex = false;
    if ((*p & 0xF0) == 0x40) {
        rex = *p++ & 15;
        has_rex = true;
        if (rex & 8)
            sz = 8;
    }
    int w = sz;
    const int stack_w = (sz == 2) ? 2 : 8;
    u8 opc = *p++;

#define F_IMMSZ(s) ((s) == 8 ? 4 : (s))
#define F_MARK_HIGH()                                                          \
    do {                                                                       \
        if (w == 1 && !has_rex) {                                              \
            if (in->reg >= 4 && in->reg <= 7)                                  \
                in->high_reg = true;                                           \
            if (in->rm_reg && in->rm >= 4 && in->rm <= 7)                      \
                in->high_rm = true;                                            \
        }                                                                      \
    } while (0)
#define F_MARK_HIGH_RM()                                                       \
    do {                                                                       \
        if (w == 1 && !has_rex && in->rm_reg && in->rm >= 4 && in->rm <= 7)    \
            in->high_rm = true;                                                \
    } while (0)

    switch (opc) {
        // ---- MOV r/m, r and r, r/m (hottest x86-64 opcode family) ----
        case 0x88: case 0x89: case 0x8A: case 0x8B:
            w = (opc & 1) ? sz : 1;
            p = fast_modrm64(in, rex, p);
            in->op = OP_MOV;
            in->to_reg = (opc & 2) != 0;
            F_MARK_HIGH();
            break;

        // ---- LEA ----
        case 0x8D:
            p = fast_modrm64(in, rex, p);
            if (__builtin_expect(in->rm_reg, 0))
                return false;
            in->op = OP_LEA;
            in->memop = false;
            break;

        // ---- MOV r8, imm8 & MOV r, imm ----
        case 0xB0: case 0xB1: case 0xB2: case 0xB3:
        case 0xB4: case 0xB5: case 0xB6: case 0xB7:
            in->op = OP_MOV;
            in->to_reg = true;
            in->rm_reg = true;
            w = 1;
            in->reg = (u8)((opc & 7) | ((rex & 1) << 3));
            if (!has_rex && (opc & 7) >= 4)
                in->high_reg = true;
            p = fast_imm(in, 1, p);
            break;
        case 0xB8: case 0xB9: case 0xBA: case 0xBB:
        case 0xBC: case 0xBD: case 0xBE: case 0xBF:
            in->op = OP_MOV;
            in->to_reg = true;
            in->rm_reg = true;
            in->reg = (u8)((opc & 7) | ((rex & 1) << 3));
            p = fast_imm(in, sz, p);
            break;

        // ---- MOV r/m, imm ----
        case 0xC6: case 0xC7:
            w = (opc == 0xC6) ? 1 : sz;
            p = fast_modrm64(in, rex, p);
            if (__builtin_expect((in->reg & 7) != 0, 0))
                return false;
            in->op = OP_MOV;
            in->reg = 0;
            p = fast_imm(in, F_IMMSZ(w), p);
            F_MARK_HIGH_RM();
            break;

        // ---- ALU r/m, r / r, r/m / rAX, imm (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP) ----
        case 0x00: case 0x01: case 0x02: case 0x03: case 0x04: case 0x05:
        case 0x08: case 0x09: case 0x0A: case 0x0B: case 0x0C: case 0x0D:
        case 0x10: case 0x11: case 0x12: case 0x13: case 0x14: case 0x15:
        case 0x18: case 0x19: case 0x1A: case 0x1B: case 0x1C: case 0x1D:
        case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25:
        case 0x28: case 0x29: case 0x2A: case 0x2B: case 0x2C: case 0x2D:
        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:
        case 0x38: case 0x39: case 0x3A: case 0x3B: case 0x3C: case 0x3D: {
            int form = opc & 7;
            u8 sub = opc >> 3;
            in->op = OP_ALU;
            in->sub = sub;
            in->writes = F_ARITH;
            if (sub == ALU_ADC || sub == ALU_SBB)
                in->reads = F_C;
            w = (form & 1) ? sz : 1;
            if (form < 4) {
                p = fast_modrm64(in, rex, p);
                in->to_reg = form >= 2;
                F_MARK_HIGH();
            } else {
                in->rm_reg = true;
                in->to_reg = false;
                p = fast_imm(in, F_IMMSZ(w), p);
            }
            break;
        }

        // ---- ALU r/m, imm8 / imm32 ----
        case 0x80: case 0x81: case 0x83:
            w = (opc == 0x80) ? 1 : sz;
            p = fast_modrm64(in, rex, p);
            in->op = OP_ALU;
            in->sub = in->reg & 7;
            in->writes = F_ARITH;
            if (in->sub == ALU_ADC || in->sub == ALU_SBB)
                in->reads = F_C;
            p = fast_imm(in, opc == 0x81 ? F_IMMSZ(w) : 1, p);
            in->reg = 0;
            F_MARK_HIGH_RM();
            break;

        // ---- TEST ----
        case 0x84: case 0x85:
            w = (opc == 0x84) ? 1 : sz;
            p = fast_modrm64(in, rex, p);
            in->op = OP_ALU;
            in->sub = ALU_TEST;
            in->writes = F_ARITH;
            in->to_reg = false;
            F_MARK_HIGH();
            break;
        case 0xA8: case 0xA9:
            w = (opc == 0xA8) ? 1 : sz;
            in->rm_reg = true;
            p = fast_imm(in, F_IMMSZ(w), p);
            in->op = OP_ALU;
            in->sub = ALU_TEST;
            in->writes = F_ARITH;
            break;

        // ---- PUSH / POP reg & PUSH imm ----
        case 0x50: case 0x51: case 0x52: case 0x53:
        case 0x54: case 0x55: case 0x56: case 0x57:
            in->op = OP_PUSH;
            in->rm_reg = true;
            in->rm = (u8)((opc & 7) | ((rex & 1) << 3));
            w = stack_w;
            break;
        case 0x58: case 0x59: case 0x5A: case 0x5B:
        case 0x5C: case 0x5D: case 0x5E: case 0x5F:
            in->op = OP_POP;
            in->rm_reg = true;
            in->rm = (u8)((opc & 7) | ((rex & 1) << 3));
            w = stack_w;
            break;
        case 0x68: case 0x6A:
            in->op = OP_PUSH;
            w = stack_w;
            p = fast_imm(in, opc == 0x6A ? 1 : (sz == 2 ? 2 : 4), p);
            break;

        // ---- MOVSXD ----
        case 0x63:
            p = fast_modrm64(in, rex, p);
            in->op = OP_MOVSX;
            in->srcsz = 4;
            break;

        // ---- IMUL r, r/m, imm ----
        case 0x69: case 0x6B:
            p = fast_modrm64(in, rex, p);
            in->op = OP_IMUL;
            in->writes = F_ARITH;
            p = fast_imm(in, opc == 0x6B ? 1 : F_IMMSZ(sz), p);
            break;

        // ---- Jcc rel8 ----
        case 0x70: case 0x71: case 0x72: case 0x73:
        case 0x74: case 0x75: case 0x76: case 0x77:
        case 0x78: case 0x79: case 0x7A: case 0x7B:
        case 0x7C: case 0x7D: case 0x7E: case 0x7F:
            in->op = OP_JCC;
            in->cc = opc & 15;
            in->reads = cc_reads[in->cc];
            p = fast_imm(in, 1, p);
            break;

        // ---- CALL / JMP / RET / LEAVE ----
        case 0xE8:
            in->op = OP_CALL;
            in->memop = true;
            p = fast_imm(in, 4, p);
            break;
        case 0xE9:
            in->op = OP_JMP;
            p = fast_imm(in, 4, p);
            break;
        case 0xEB:
            in->op = OP_JMP;
            p = fast_imm(in, 1, p);
            break;
        case 0xC2: {
            in->op = OP_RET;
            in->memop = true;
            in->has_imm = true;
            u16 v;
            memcpy(&v, p, 2);
            in->imm = v;
            p += 2;
            break;
        }
        case 0xC3:
            in->op = OP_RET;
            in->memop = true;
            in->rep = 0;
            break;
        case 0xC9:
            in->op = OP_LEAVE;
            in->memop = true;
            break;

        // ---- XCHG / NOP / CBW / CWD ----
        case 0x86: case 0x87:
            w = (opc == 0x86) ? 1 : sz;
            p = fast_modrm64(in, rex, p);
            in->op = OP_XCHG;
            F_MARK_HIGH();
            break;
        case 0x90: case 0x91: case 0x92: case 0x93:
        case 0x94: case 0x95: case 0x96: case 0x97:
            if (opc == 0x90 && !(rex & 1)) {
                in->op = OP_NOP;
                in->sub = (in->rep == 0xF3) ? 1 : 0; // F3 90 = PAUSE -> emit ARM64 yield
                in->rep = 0;
            } else {
                in->op = OP_XCHG;
                in->rm_reg = true;
                in->rm = 0;
                in->reg = (u8)((opc & 7) | ((rex & 1) << 3));
            }
            break;
        case 0x98:
            in->op = OP_CBW;
            break;
        case 0x99:
            in->op = OP_CWD;
            break;

        // ---- SHIFTS / ROTATES ----
        case 0xC0: case 0xC1: case 0xD0: case 0xD1: case 0xD2: case 0xD3: {
            w = (opc & 1) ? sz : 1;
            p = fast_modrm64(in, rex, p);
            in->op = OP_SHIFT;
            in->sub = in->reg & 7;
            in->reg = 0;
            F_MARK_HIGH_RM();
            bool rot = in->sub < SH_SHL;
            bool thru = (in->sub == SH_RCL || in->sub == SH_RCR);
            if (opc >= 0xD2) {
                in->by_cl = true;
                in->reads = F_ARITH;
                in->writes = 0;
            } else {
                in->has_imm = true;
                in->imm = (opc <= 0xC1) ? (i64)(*p++) : 1;
                in->imm &= (w == 8) ? 63 : 31;
                if (thru)
                    in->reads = F_C;
                if (in->imm)
                    in->writes = rot ? (F_C | F_V) : F_ARITH;
            }
            break;
        }

        // ---- Group 3: TEST imm / NOT / NEG / MUL / IMUL / DIV / IDIV ----
        case 0xF6: case 0xF7: {
            w = (opc == 0xF6) ? 1 : sz;
            p = fast_modrm64(in, rex, p);
            int s = in->reg & 7;
            in->reg = 0;
            F_MARK_HIGH_RM();
            switch (s) {
                case 0: case 1:
                    in->op = OP_ALU;
                    in->sub = ALU_TEST;
                    in->writes = F_ARITH;
                    p = fast_imm(in, F_IMMSZ(w), p);
                    break;
                case 2:
                    in->op = OP_NOT;
                    break;
                case 3:
                    in->op = OP_NEG;
                    in->writes = F_ARITH;
                    break;
                case 4: case 5:
                    in->op = OP_MUL;
                    in->sub = (u8)(s - 4);
                    in->writes = F_ARITH;
                    break;
                default:
                    in->op = OP_DIV;
                    in->sub = (u8)(s - 6);
                    in->writes = F_ARITH;
                    break;
            }
            break;
        }

        // ---- Group 4/5: INC / DEC / CALLI / JMPI / PUSH mem ----
        case 0xFE: case 0xFF: {
            w = (opc == 0xFE) ? 1 : sz;
            p = fast_modrm64(in, rex, p);
            int s = in->reg & 7;
            in->reg = 0;
            if (s == 0 || s == 1) {
                in->op = OP_INCDEC;
                in->sub = (u8)s;
                in->writes = F_V | F_Z | F_N | F_P | F_A;
                F_MARK_HIGH_RM();
            } else if (opc == 0xFF && s == 2) {
                w = 8;
                in->op = OP_CALLI;
                in->memop = true;
            } else if (opc == 0xFF && s == 4) {
                w = 8;
                in->op = OP_JMPI;
            } else if (opc == 0xFF && s == 6) {
                w = stack_w;
                in->op = OP_PUSH;
            } else {
                return false;
            }
            break;
        }

        // ---- Hot 2-byte 0x0F scalar opcodes ----
        case 0x0F: {
            u8 op2 = *p++;
            switch (op2) {
                case 0x19: case 0x1A: case 0x1B: case 0x1C:
                case 0x1D: case 0x1E: case 0x1F:
                    p = fast_modrm64(in, rex, p);
                    in->op = OP_NOP;
                    in->memop = false;
                    break;
                case 0x40: case 0x41: case 0x42: case 0x43:
                case 0x44: case 0x45: case 0x46: case 0x47:
                case 0x48: case 0x49: case 0x4A: case 0x4B:
                case 0x4C: case 0x4D: case 0x4E: case 0x4F:
                    p = fast_modrm64(in, rex, p);
                    in->op = OP_CMOV;
                    in->cc = op2 & 15;
                    in->reads = cc_reads[in->cc];
                    break;
                case 0x80: case 0x81: case 0x82: case 0x83:
                case 0x84: case 0x85: case 0x86: case 0x87:
                case 0x88: case 0x89: case 0x8A: case 0x8B:
                case 0x8C: case 0x8D: case 0x8E: case 0x8F:
                    in->op = OP_JCC;
                    in->cc = op2 & 15;
                    in->reads = cc_reads[in->cc];
                    p = fast_imm(in, 4, p);
                    break;
                case 0x90: case 0x91: case 0x92: case 0x93:
                case 0x94: case 0x95: case 0x96: case 0x97:
                case 0x98: case 0x99: case 0x9A: case 0x9B:
                case 0x9C: case 0x9D: case 0x9E: case 0x9F:
                    w = 1;
                    p = fast_modrm64(in, rex, p);
                    in->op = OP_SETCC;
                    in->cc = op2 & 15;
                    in->reads = cc_reads[in->cc];
                    F_MARK_HIGH_RM();
                    break;
                case 0xA3: case 0xAB: case 0xB3: case 0xBB:
                    p = fast_modrm64(in, rex, p);
                    in->op = OP_BT;
                    in->sub = (op2 == 0xA3) ? 0 : (op2 == 0xAB) ? 1 : (op2 == 0xB3) ? 2 : 3;
                    in->writes = F_ARITH & ~F_Z;
                    break;
                case 0xBA: {
                    p = fast_modrm64(in, rex, p);
                    int s = in->reg & 7;
                    if (__builtin_expect(s < 4, 0))
                        return false;
                    in->op = OP_BT;
                    in->sub = (u8)(s - 4);
                    in->writes = F_ARITH & ~F_Z;
                    in->has_imm = true;
                    in->imm = *p++;
                    break;
                }
                case 0xA4: case 0xA5: case 0xAC: case 0xAD:
                    p = fast_modrm64(in, rex, p);
                    in->op = OP_SHD;
                    in->sub = op2 >= 0xAC;
                    if (op2 & 1) {
                        in->by_cl = true;
                        in->reads = F_ARITH;
                    } else {
                        in->has_imm = true;
                        in->imm = (*p++) & (sz == 8 ? 63 : 31);
                        if (in->imm)
                            in->writes = F_ARITH;
                    }
                    break;
                case 0xAF:
                    p = fast_modrm64(in, rex, p);
                    in->op = OP_IMUL;
                    in->writes = F_ARITH;
                    break;
                case 0xB6: case 0xB7: case 0xBE: case 0xBF:
                    p = fast_modrm64(in, rex, p);
                    in->op = (op2 < 0xBE) ? OP_MOVZX : OP_MOVSX;
                    in->srcsz = (op2 & 1) ? 2 : 1;
                    if (in->srcsz == 1 && !has_rex && in->rm_reg && in->rm >= 4 && in->rm <= 7)
                        in->high_rm = true;
                    break;
                case 0xBC: case 0xBD:
                    // Fast path never sees 0xF3 prefix, so always BSF/BSR (TZCNT/LZCNT goes to decode_inner).
                    p = fast_modrm64(in, rex, p);
                    in->op = (op2 == 0xBC) ? OP_BSF : OP_BSR;
                    in->writes = F_ARITH;
                    break;
                case 0xC8: case 0xC9: case 0xCA: case 0xCB:
                case 0xCC: case 0xCD: case 0xCE: case 0xCF:
                    in->op = OP_BSWAP;
                    in->rm_reg = true;
                    in->rm = (u8)((op2 & 7) | ((rex & 1) << 3));
                    break;
                default:
                    return false;
            }
            break;
        }

        default:
            return false;
    }

#undef F_IMMSZ
#undef F_MARK_HIGH
#undef F_MARK_HIGH_RM

    (void)p66;
    in->sz = (u8)w;
    in->next = rip + (u64)(p - b);
    if (in->op == OP_JCC || in->op == OP_JMP || in->op == OP_CALL)
        in->target = in->next + (u64)in->imm;
    return true;
}

void x86_decode(u64 rip, Insn *in) {
    if (__builtin_expect(!x86_dec_inited, 0))
        x86_decode_init();
    const bool no_fast = fast_scalar_off;
    const bool verify = fast_scalar_verify;

    u8 b_stack[32];
    const u8 *b = NULL;
    int got = 0;
    if (__builtin_expect(!no_fast, 1))
        b = tr_fetch_fast(rip, &got);
    if (__builtin_expect(!b, 0)) {
        memset(b_stack, 0, sizeof b_stack);
        got = tr_fetch(rip, b_stack, 15);
        b = b_stack;
    }

    // On scalar fast-path (when not verifying), zero only header/operand fields before ExtDecoded ext (72B vs 96B).
    if (__builtin_expect(!no_fast && !verify, 1)) {
        memset(in, 0, __builtin_offsetof(Insn, ext));
        in->rip = rip;
        in->no_index = true;
        if (__builtin_expect(fast_decode_scalar(rip, in, b, got), 1)) {
            int len = (int)(in->next - rip);
            if (__builtin_expect(len <= 15 && in->next != 0 && len <= got, 1))
                return;
        }
        // Fallback: full zeroing + reference decode_inner()
        memset(in, 0, sizeof *in);
        in->rip = rip;
        in->no_index = true;
        decode_inner(rip, in, b, got);
    } else if (!no_fast) {
        // Strict LC_HVDBT_VERIFY_FAST_SCALAR=1 mode: full zeroing + bit-exact memcmp vs decode_inner()!
        memset(in, 0, sizeof *in);
        in->rip = rip;
        in->no_index = true;
        if (!fast_decode_scalar(rip, in, b, got)) {
            memset(in, 0, sizeof *in);
            in->rip = rip;
            in->no_index = true;
            decode_inner(rip, in, b, got);
        } else {
            Insn ref;
            memset(&ref, 0, sizeof ref);
            ref.rip = rip;
            ref.no_index = true;
            decode_inner(rip, &ref, b, got);
            if (memcmp(in, &ref, sizeof(Insn)) != 0) {
                fprintf(stderr,
                        "FAST_SCALAR_MISMATCH rip=%llx bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n"
                        "  fast: op=%u sz=%u srcsz=%u sub=%u cc=%u rm=%u reg=%u base=%u idx=%u sc=%u "
                        "r=%u w=%u seg=%u rep=%u rm_reg=%d to_reg=%d has_imm=%d imm_len=%u by_cl=%d "
                        "riprel=%d nb=%d ni=%d hr=%d hrm=%d memop=%d disp=%lld imm=%lld next=%llx tgt=%llx\n"
                        "  ref : op=%u sz=%u srcsz=%u sub=%u cc=%u rm=%u reg=%u base=%u idx=%u sc=%u "
                        "r=%u w=%u seg=%u rep=%u rm_reg=%d to_reg=%d has_imm=%d imm_len=%u by_cl=%d "
                        "riprel=%d nb=%d ni=%d hr=%d hrm=%d memop=%d disp=%lld imm=%lld next=%llx tgt=%llx\n",
                        (unsigned long long)rip, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                        in->op, in->sz, in->srcsz, in->sub, in->cc, in->rm, in->reg, in->base, in->index, in->scale,
                        in->reads, in->writes, in->seg, in->rep, in->rm_reg, in->to_reg, in->has_imm, in->imm_len, in->by_cl,
                        in->riprel, in->no_base, in->no_index, in->high_reg, in->high_rm, in->memop,
                        (long long)in->disp, (long long)in->imm, (unsigned long long)in->next, (unsigned long long)in->target,
                        ref.op, ref.sz, ref.srcsz, ref.sub, ref.cc, ref.rm, ref.reg, ref.base, ref.index, ref.scale,
                        ref.reads, ref.writes, ref.seg, ref.rep, ref.rm_reg, ref.to_reg, ref.has_imm, ref.imm_len, ref.by_cl,
                        ref.riprel, ref.no_base, ref.no_index, ref.high_reg, ref.high_rm, ref.memop,
                        (long long)ref.disp, (long long)ref.imm, (unsigned long long)ref.next, (unsigned long long)ref.target);
                abort();
            }
        }
    } else {
        memset(in, 0, sizeof *in);
        in->rip = rip;
        in->no_index = true;
        decode_inner(rip, in, b, got);
    }

    int len = (int)(in->next - rip);
    if (len > 15 || in->next == 0) {
        memset(in, 0, sizeof *in);
        in->rip = rip;
        in->next = rip + 1;
        in->op = OP_UD;
        in->why = "instruction longer than 15 bytes";
    } else if (len > got) {
        // The rest of the instruction lies on an unmapped page.
        u64 fault_va = rip + got;
        memset(in, 0, sizeof *in);
        in->rip = rip;
        in->next = fault_va;
        in->target = fault_va;
        set_bad(in, "FETCH_FAULT");
    } else if (in->op == OP_BAD || (in->op == OP_UD && got < 15)) {
        // An unsupported opcode can still require bytes from the next page.
        // Preserve #PF priority and the true boundary for fallback lookahead.
        bool ud;
        int n = x86_ext_insn_len(b, got, tr_compat, &ud);
        if (n < 0 && got < 15) {
            memset(in, 0, sizeof *in);
            in->rip = rip;
            in->target = in->next = rip + got;
            set_bad(in, "FETCH_FAULT");
        } else if (n > 0 && in->op == OP_BAD && (!in->why || strcmp(in->why, "FETCH_FAULT") != 0)) {
            in->next = rip + n;
        }
    }
}

bool insn_is_terminator(const Insn *in) {
    switch (in->op) {
        case OP_JMP:
        case OP_JMPI:
        case OP_RET:
        case OP_BAD:
        case OP_UD:
        case OP_SYSCALL:
        case OP_SYSRET:
        case OP_IRET:
        case OP_INT:
        case OP_INT3:
        case OP_HLT:
        case OP_POPF:
        case OP_CLI:
        case OP_STI:
        case OP_CPUID:
        case OP_RDTSC:
        case OP_RDTSCP:
        case OP_SERIALIZE:
        case OP_RDRAND:
        case OP_RDPID:
        case OP_RDMSR:
        case OP_WRMSR:
        case OP_MOV_CR:
        case OP_MOV_DR:
        case OP_INVLPG:
        case OP_INVPCID:
        case OP_WBINVD:
        case OP_CLTS:
        case OP_LGDT:
        case OP_LTR:
        case OP_MOV_SEG:
        case OP_IN:
        case OP_OUT:
        case OP_SWAPGS:
        case OP_LDMXCSR:
        case OP_SYSENTER:
        case OP_SYSEXIT:
        case OP_FAR:
        case OP_FXSAVE:
        case OP_FXRSTOR:
        case OP_LAR:
        case OP_XSETBV:
            return true;
        case OP_EXT:
            return in->sub != 0;
        default:
            return false;
    }
}

/* ---- Static TCG fallback lookahead & privilege-boundary classification ---- */

static bool x86_bytes_is_vmfunc(const u8 *code, int len) {
    return code && len == 3 && code[0] == 0x0F && code[1] == 0x01 && code[2] == 0xD4;
}

static bool x86_decode_one_buf(u64 rip, const u8 *code, size_t avail,
                               bool compat, Insn *in, int *out_len) {
    if (!code || avail == 0) {
        *out_len = 0;
        return false;
    }
    // The fast decoder assumes padded input, like tr_fetch_fast. The
    // lookahead API can also receive an exact-size buffer at a page end.
    if (!compat && avail >= 32) {
        memset(in, 0, __builtin_offsetof(Insn, ext));
        in->rip = rip;
        in->no_index = true;
        if (fast_decode_scalar(rip, in, code, 15)) {
            int flen = (int)(in->next - rip);
            if (flen > 0 && flen <= 15) {
                *out_len = flen;
                return true;
            }
        }
    }
    int n = (int)(avail > 15 ? 15 : avail);
    u8 b[32] = {0};
    memcpy(b, code, (size_t)n);

    memset(in, 0, sizeof *in);
    in->rip = rip;
    in->no_index = true;
    decode_inner(rip, in, b, n);

    int len = (in->next > rip && in->next - rip <= 15) ? (int)(in->next - rip) : 0;
    if (in->op == OP_BAD || in->op == OP_UD || len <= 0 || len > n) {
        /*
         * decode_inner() may stop mid-instruction on unsupported VEX/EVEX/etc.
         * or hit ext_reject() near a page end. Ask Zydis for the true x86
         * instruction length within the bytes we actually fetched.
         */
        bool is_ud = false;
        int zlen = x86_ext_insn_len(b, n, compat, &is_ud);
        if (zlen > 0 && zlen <= n) {
            if (in->op == OP_UD && !is_ud) {
                /* Valid x86 instruction (e.g. EVEX or unimplemented VEX) tagged
                 * OP_UD by BADUD: reclassify as OP_BAD so lookahead scans past it. */
                in->op = OP_BAD;
            }
            in->next = rip + (u64)zlen;
            *out_len = zlen;
            return true;
        }
        if (zlen >= 0 && in->op == OP_BAD && len > 0 && len <= n &&
            (!in->why || strcmp(in->why, "FETCH_FAULT") != 0)) {
            *out_len = len;
            return true;
        }
        *out_len = 0;
        return false;
    }

    *out_len = len;
    return true;
}

static bool x86_insn_is_priv_boundary(const Insn *in) {
    switch (in->op) {
        case OP_SYSCALL:
        case OP_SYSRET:
        case OP_SYSENTER:
        case OP_SYSEXIT:
        case OP_INT:
        case OP_INT3:
        case OP_IRET:
        case OP_FAR:
            return true;
        case OP_MOV_CR:
            return !in->to_reg && (in->reg == 0 || in->reg == 3 || in->reg == 4);
        default:
            return false;
    }
}

static bool x86_insn_is_priv_or_io(const Insn *in) {
    if (x86_insn_is_priv_boundary(in))
        return true;
    switch (in->op) {
        case OP_HLT:
        case OP_MOV_CR:
        case OP_MOV_DR:
        case OP_INVLPG:
        case OP_INVPCID:
        case OP_WBINVD:
        case OP_CLTS:
        case OP_LGDT:
        case OP_LTR:
        case OP_MOV_SEG:
        case OP_SWAPGS:
        case OP_CLI:
        case OP_STI:
        case OP_RDMSR:
        case OP_WRMSR:
        case OP_IN:
        case OP_OUT:
        case OP_CPUID:
        case OP_RDTSC:
        case OP_RDTSCP:
            return true;
        default:
            return false;
    }
}

static bool x86_insn_stops_lookahead(const Insn *in) {
    if (x86_insn_is_priv_boundary(in))
        return true;
    switch (in->op) {
        case OP_JCC:
        case OP_JRCXZ:
        case OP_JMP:
        case OP_JMPI:
        case OP_CALL:
        case OP_CALLI:
        case OP_RET:
        case OP_HLT:
        case OP_UD:
            return true;
        default:
            return false;
    }
}

static bool x86_insn_is_tight_backedge(const Insn *in, u64 anchor_rip, bool compat) {
    if (in->op != OP_JCC && in->op != OP_JRCXZ && in->op != OP_JMP)
        return false;
    if (compat) {
        u32 tgt = (u32)in->target;
        u32 anc = (u32)anchor_rip;
        return tgt <= anc && (anc - tgt) <= 128u;
    }
    return in->target <= anchor_rip && (anchor_rip - in->target) <= 128ULL;
}

static bool x86_sse_natively_supported(const Insn *in) {
    if (in->sub != 0)
        return true; /* emit_ssse3 / emit_sse41 natively translate all decoded sub!=0 forms */
    u8 opc = in->opc, pfx = in->pfx;
    bool intop = (opc >= 0x60 && opc <= 0x76) || (opc >= 0xD1 && opc <= 0xFE && opc != 0xE6);

    if (pfx == 0 && (intop || opc == 0x77 || opc == 0x7E || opc == 0x7F || opc == 0xC4 || opc == 0xC5)) {
        return opc != 0xF7 || in->rm_reg;
    }
    if (intop && pfx != 0x66 && !(opc == 0x6F || opc == 0x70 || opc == 0xD6 || opc == 0xF0)) {
        return false;
    }
    switch (opc) {
        case 0x2A:
        case 0x2C:
        case 0x2D:
            return pfx == 0 || pfx == 0x66 || pfx == 0xF3 || pfx == 0xF2;
        case 0x71:
        case 0x72:
        case 0x73:
            return in->rm_reg;
        case 0x7E:
            return pfx == 0x66 || pfx == 0xF3;
        case 0xC4:
            return pfx == 0x66;
        case 0xC5:
            return pfx == 0x66 && in->rm_reg;
        case 0xD6:
            return pfx == 0x66 || (in->rm_reg && (pfx == 0xF3 || pfx == 0xF2));
        case 0xF7:
            return in->rm_reg && pfx == 0x66;
        default:
            return true;
    }
}

static bool x86_insn_natively_supported(const Insn *in, bool compat) {
    switch (in->op) {
        case OP_BAD:
        case OP_HLT:
            return false;
        case OP_UD:
            return true; /* translated natively via svc(SVC_UD); stops lookahead as trap boundary */
        case OP_STRING:
            return !(in->addr16 || in->seg);
        case OP_XLAT:
            return !((in->addr32 && !compat) || in->addr16 || in->seg);
        case OP_LEAVE:
            return in->sz != 2;
        case OP_SSE:
            return x86_sse_natively_supported(in);
        case OP_X87:
            if (!in->rm_reg) {
                int reg = (in->opc >> 3) & 7;
                if ((in->sub == 1 && reg == 1) ||
                    (in->sub == 3 && (reg == 4 || reg == 6)) ||
                    (in->sub == 5 && reg == 5)) {
                    return false;
                }
            }
            return true;
        default:
            return true;
    }
}

void engine_probe_fallback_lookahead(uint64_t rip, const uint8_t *code, size_t code_len,
                                     int cpl, bool compat, int max_lookahead,
                                     EngineFallbackProbe *out) {
    memset(out, 0, sizeof *out);
    if (!code || code_len == 0) {
        out->truncated = true;
        return;
    }
    if (max_lookahead < 0)
        max_lookahead = 0;
    if (max_lookahead > 16)
        max_lookahead = 16;

    bool saved_compat = tr_compat;
    int saved_cpl = tr_cpl;
    bool saved_x87_res = tr_x87_resident;
    tr_compat = compat;
    tr_cpl = cpl;

    Insn cur;
    int cur_len = 0;
    if (!x86_decode_one_buf(rip, code, code_len, compat, &cur, &cur_len)) {
        out->truncated = true;
        tr_compat = saved_compat;
        tr_cpl = saved_cpl;
        tr_x87_resident = saved_x87_res;
        return;
    }

    out->current_decoded = true;
    out->current_len = (uint8_t)cur_len;
    out->current_supported = x86_insn_natively_supported(&cur, compat);
    out->current_is_priv_or_io = x86_insn_is_priv_or_io(&cur) || x86_bytes_is_vmfunc(code, cur_len);

    size_t off = (size_t)cur_len;
    u64 scan_rip = rip + (u64)cur_len;
    if (x86_insn_stops_lookahead(&cur) || x86_bytes_is_vmfunc(code, cur_len)) {
        out->stopped_at_branch = true;
        tr_compat = saved_compat;
        tr_cpl = saved_cpl;
        tr_x87_resident = saved_x87_res;
        return;
    }

    for (int i = 0; i < max_lookahead; i++) {
        if (off >= code_len) {
            out->truncated = true;
            break;
        }
        Insn next_in;
        int next_len = 0;
        if (!x86_decode_one_buf(scan_rip, code + off, code_len - off, compat, &next_in, &next_len)) {
            out->truncated = true;
            break;
        }
        out->lookahead_scanned++;
        if (x86_bytes_is_vmfunc(code + off, next_len) || x86_insn_stops_lookahead(&next_in)) {
            if (x86_insn_is_tight_backedge(&next_in, rip, compat)) {
                out->tight_loop_backedge = true;
            }
            out->stopped_at_branch = true;
            break;
        }
        if (!x86_insn_natively_supported(&next_in, compat)) {
            out->lookahead_unsupported++;
        }
        off += (size_t)next_len;
        scan_rip += (u64)next_len;
    }

    tr_compat = saved_compat;
    tr_cpl = saved_cpl;
    tr_x87_resident = saved_x87_res;
}

int engine_lookahead_supported(const uint8_t *code, size_t len, uint64_t rip,
                               int cpl, bool compat, int max_insns) {
    if (!code || len == 0 || max_insns <= 0)
        return -1;
    if (max_insns > 16)
        max_insns = 16;

    bool saved_compat = tr_compat;
    int saved_cpl = tr_cpl;
    bool saved_x87_res = tr_x87_resident;
    tr_compat = compat;
    tr_cpl = cpl;

    size_t off = 0;
    u64 scan_rip = rip;
    int scanned = 0;
    int unsupported = 0;

    for (int i = 0; i < max_insns; i++) {
        if (off >= len)
            break;
        Insn in;
        int ilen = 0;
        if (!x86_decode_one_buf(scan_rip, code + off, len - off, compat, &in, &ilen)) {
            if (scanned == 0) {
                tr_compat = saved_compat;
                tr_cpl = saved_cpl;
                tr_x87_resident = saved_x87_res;
                return -1;
            }
            break;
        }
        scanned++;
        if (x86_bytes_is_vmfunc(code + off, ilen) || x86_insn_stops_lookahead(&in)) {
            break;
        }
        if (!x86_insn_natively_supported(&in, compat)) {
            unsupported++;
        }
        off += (size_t)ilen;
        scan_rip += (u64)ilen;
    }

    tr_compat = saved_compat;
    tr_cpl = saved_cpl;
    tr_x87_resident = saved_x87_res;
    return scanned == 0 ? -1 : unsupported;
}

bool engine_is_priv_boundary_insn(uint64_t rip, const uint8_t *code, size_t code_len,
                                   int cpl, bool compat) {
    if (!code || code_len == 0)
        return false;
    bool saved_compat = tr_compat;
    int saved_cpl = tr_cpl;
    bool saved_x87_res = tr_x87_resident;
    tr_compat = compat;
    tr_cpl = cpl;

    Insn in;
    int len = 0;
    bool ok = x86_decode_one_buf(rip, code, code_len, compat, &in, &len);

    tr_compat = saved_compat;
    tr_cpl = saved_cpl;
    tr_x87_resident = saved_x87_res;
    return ok && (x86_insn_is_priv_boundary(&in) || x86_bytes_is_vmfunc(code, len));
}
