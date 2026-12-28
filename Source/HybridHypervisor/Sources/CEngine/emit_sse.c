// SSE and SSE2 to NEON. Where supported, FPCR.AH selects alternate FP behavior for min/max and NaNs.
// MXCSR status lives in FPSR. Unmasked FP exceptions cannot be trapped on this hardware, so the monitor stops on them.
#include <stddef.h>
#include "engine_api.h"
#include "tr_internal.h"
#include "recip.h"

static void logic_imm(int sf, int opc, int rd, int rn, u64 imm) {
    u32 enc = 0;
    logimm(imm, sf, &enc);
    u32 base = opc == 0 ? 0x12000000u : opc == 1 ? 0x32000000u : 0x52000000u;
    if (sf)
        base |= 0x80000000u;
    E(base | enc | (u32)rn << 5 | (u32)rd);
}

static void patch_tb(u32 *at, const u32 *target) {
    *at |= ((u32)(target - at) & 0x3fffu) << 5;
}

static void patch_cb(u32 *at, const u32 *target) {
    *at |= ((u32)(target - at) & 0x7ffffu) << 5;
}

static void patch_b(u32 *at, const u32 *target) {
    *at |= (u32)(target - at) & 0x3ffffffu;
}

// Monitor mxcsr_apply, for the value Geekbench actually writes: exceptions masked,
// no reserved bits. Dual-view FP_TRAP guarantees CR0.TS=0 && CR0.EM=0 here (0 runtime CR0 checks).
void emit_ldmxcsr_s0(void) {
    lsr_imm(0, S1, S0, 16);
    u32 *to_slow_hi = tr_cc;
    cbz(1, 0, S1, 0);
    logic_imm(1, 0, S1, S0, 0x1F80);
    logic_imm(1, 2, S1, S1, 0x1F80);
    u32 *to_slow_mask = tr_cc;
    cbz(1, 1, S1, 0);

    logic_imm(1, 0, S2, S0, 0xFFC0);
    ldst(1, 4, S3, (Addr){.base = CTX, .imm = offsetof(EngineCtx, mxcsr)});
    logic_reg(0, 2, 0, S3, S2, S3);
    u32 *skip_fpcr = tr_cc;
    cbz(0, 0, S3, 0);

    movimm(S1, 6);
    u32 *skip_daz = tr_cc;
    tbz(0, S0, 6, 0);
    logic_imm(1, 1, S1, S1, 1);
    patch_tb(skip_daz, tr_cc);
    u32 *skip_ftz = tr_cc;
    tbz(0, S0, 15, 0);
    logic_imm(1, 1, S1, S1, 1ULL << 24);
    patch_tb(skip_ftz, tr_cc);
    ubfx(0, S2, S0, 13, 2);
    lsr_imm(0, S3, S2, 1);
    logic_imm(1, 0, S2, S2, 1);
    logic_sh(0, 1, 0, S2, S3, S2, 0, 1);
    logic_sh(1, 1, 0, S1, S1, S2, 0, 22);
    E(0xD51B4400u | S1); // msr fpcr, x
    logic_imm(1, 0, S1, S0, 0xFFC0);
    ldst(0, 4, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, mxcsr)});
    patch_cb(skip_fpcr, tr_cc);

    if (tr_opt_mxcsr) {
        // Branchless MXCSR[5:0] -> ARM64 FPSR packing + unconditional MSR FPSR:
        // on Apple Silicon MRS FPSR (~3.8ns) + conditional MSR FPSR (~5.9ns) is strictly
        // slower than unconditional MSR FPSR (~2.65ns same / ~5.86ns changed).
        logic_imm(0, 0, S1, S0, 1);          // bit 0: IE -> FPSR.IOC[0]
        ubfx(0, S2, S0, 2, 4);               // bits 5:2: ZE,OE,UE,PE -> FPSR[4:1]
        logic_sh(0, 1, 0, S1, S1, S2, 0, 1);
        ubfx(0, S2, S0, 1, 1);               // bit 1: DE -> FPSR.IDC[7]
        logic_sh(0, 1, 0, S1, S1, S2, 0, 7);
        E(0xD51B4420u | S1);                 // msr fpsr, x
    } else {
        logic_imm(1, 0, S1, S0, 1);
        ubfx(0, S2, S0, 2, 4);
        logic_sh(0, 1, 0, S1, S1, S2, 0, 1);
        u32 *skip_de = tr_cc;
        tbz(0, S0, 1, 0);
        logic_imm(1, 1, S1, S1, 128);
        patch_tb(skip_de, tr_cc);
        E(0xD53B4420u | S2); // mrs x, fpsr
        logic_reg(1, 2, 0, S2, S2, S1);
        u32 *skip_fpsr = tr_cc;
        cbz(0, 1, S2, 0);
        E(0xD51B4420u | S1); // msr fpsr, x
        patch_cb(skip_fpsr, tr_cc);
    }
    u32 *skip_svc = tr_cc;
    b_rel(0);

    u32 *slow = tr_cc;
    svc(SVC_LDMXCSR);
    patch_cb(to_slow_hi, slow);
    patch_cb(to_slow_mask, slow);
    patch_b(skip_svc, tr_cc);
}

void emit_stmxcsr_ctrl_only_s0(void) {
    ldst(1, 4, S0, (Addr){.base = CTX, .imm = offsetof(EngineCtx, mxcsr)});
}

void emit_stmxcsr_s0(void) {
    E(0xD53B4420u | S0); // mrs x, fpsr
    ldst(1, 4, S1, (Addr){.base = CTX, .imm = offsetof(EngineCtx, mxcsr)});
    logic_imm(1, 0, S2, S0, 1);
    ubfx(0, S3, S0, 7, 1);
    logic_sh(0, 1, 0, S2, S2, S3, 0, 1);
    ubfx(0, S3, S0, 1, 4);
    logic_sh(0, 1, 0, S2, S2, S3, 0, 2);
    logic_reg(0, 1, 0, S0, S1, S2);
}

// kind: 2 s, 3 d, 4 q
static void vldst(int kind, bool load, int rt, Addr a) {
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

// #GP(0) unless 16-byte aligned, as every legacy SSE memory operand of that size requires.
static void align16(int r) {
    ubfx(1, S0, r, 0, 4);
    cbz(0, 1, S0, 2);
    svc(SVC_GP0);
}

static _Thread_local struct {
    u8 base, index, scale, seg, form, low, bits;
} aligned_seen[8];
static _Thread_local int aligned_count;

void tr_alignment_forget(void) { aligned_count = 0; }

bool tr_alignment_keeps(const Insn *in) {
    if (in->op == OP_EXT)
        return ext_insn_keeps_gprs(in);
    if (in->op != OP_SSE || in->sub)
        return false;
    int o = in->opc;
    return (o >= 0x10 && o <= 0x17) || o == 0x28 || o == 0x29 || o == 0x2B ||
           (o >= 0x51 && o <= 0x7D) || o == 0x7F || o == 0xC2 || o == 0xC6 || (o >= 0xD0 && o != 0xD7);
}

static void aligned_kill_gpr(int gpr) {
    int w = 0;
    int n = aligned_count < 8 ? aligned_count : 8;
    for (int i = 0; i < n; i++) {
        bool hit_base = !(aligned_seen[i].form & 1) && aligned_seen[i].base == gpr;
        bool hit_idx = !(aligned_seen[i].form & 2) && aligned_seen[i].index == gpr;
        if (!hit_base && !hit_idx)
            aligned_seen[w++] = aligned_seen[i];
    }
    aligned_count = w;
}

void tr_alignment_update(const Insn *in) {
    if (!aligned_count)
        return;
    if (tr_alignment_keeps(in))
        return;
    switch (in->op) {
        case OP_NOP:
        case OP_PREFETCH:
        case OP_FENCE:
        case OP_JCC:
        case OP_JMP:
        case OP_CLC:
        case OP_STC:
        case OP_CMC:
        case OP_CLD:
        case OP_STD:
        case OP_STMXCSR:
        case OP_LDMXCSR:
            return;
        case OP_CMPXCHG8B:
            aligned_kill_gpr(0);
            aligned_kill_gpr(2);
            return;
        case OP_RDPID:
            aligned_kill_gpr(in->rm);
            return;
        case OP_ALU:
            if (in->sub == ALU_CMP || in->sub == ALU_TEST)
                return;
            if (!in->memop && in->rm_reg && !in->high_rm && !in->high_reg) {
                int dst = in->to_reg ? in->reg : in->rm;
                if ((in->sub == ALU_ADD || in->sub == ALU_SUB) && in->rm_reg && in->has_imm &&
                    (in->sz == 8 || (tr_compat && in->sz == 4))) {
                    int w = 0;
                    int n = aligned_count < 8 ? aligned_count : 8;
                    for (int i = 0; i < n; i++) {
                        u64 mask = (1ULL << aligned_seen[i].bits) - 1ULL;
                        bool hit_base = !(aligned_seen[i].form & 1) && aligned_seen[i].base == dst;
                        bool hit_idx = !(aligned_seen[i].form & 2) && aligned_seen[i].index == dst;
                        bool keep = true;
                        if (hit_base && (((u64)in->imm) & mask) != 0)
                            keep = false;
                        if (hit_idx && ((((u64)in->imm) << aligned_seen[i].scale) & mask) != 0)
                            keep = false;
                        if (keep)
                            aligned_seen[w++] = aligned_seen[i];
                    }
                    aligned_count = w;
                    return;
                }
                if (in->sz >= 2 || !in->high_rm) {
                    aligned_kill_gpr(dst);
                    return;
                }
            } else if (!in->to_reg && !in->rm_reg) {
                return; // memory destination ALU writes no GPR
            }
            break;
        case OP_MOV:
            if (!in->to_reg && !in->rm_reg)
                return; // store to memory writes no GPR
            if (in->to_reg) {
                aligned_kill_gpr(in->high_reg ? (in->reg - 4) : in->reg);
                return;
            }
            if (in->rm_reg) {
                aligned_kill_gpr(in->high_rm ? (in->rm - 4) : in->rm);
                return;
            }
            break;
        case OP_LEA:
            if (!in->riprel && !in->seg && !in->addr16 && in->no_index && !in->no_base &&
                in->base == in->reg && (in->sz == 8 || (tr_compat && in->sz == 4))) {
                int w = 0;
                int n = aligned_count < 8 ? aligned_count : 8;
                for (int i = 0; i < n; i++) {
                    u64 mask = (1ULL << aligned_seen[i].bits) - 1ULL;
                    bool hit_base = !(aligned_seen[i].form & 1) && aligned_seen[i].base == in->reg;
                    bool hit_idx = !(aligned_seen[i].form & 2) && aligned_seen[i].index == in->reg;
                    bool keep = true;
                    if (hit_base && (((u64)in->disp) & mask) != 0)
                        keep = false;
                    if (hit_idx)
                        keep = false;
                    if (keep)
                        aligned_seen[w++] = aligned_seen[i];
                }
                aligned_count = w;
                return;
            }
            aligned_kill_gpr(in->reg);
            return;
        case OP_MOVZX:
        case OP_MOVSX:
        case OP_CMOV:
        case OP_BSF:
        case OP_BSR:
        case OP_TZCNT:
        case OP_LZCNT:
        case OP_POPCNT:
        case OP_IMUL:
            aligned_kill_gpr(in->reg);
            return;
        case OP_SETCC:
        case OP_INCDEC:
        case OP_SHIFT:
        case OP_NEG:
        case OP_NOT:
        case OP_BSWAP:
            if (in->rm_reg) {
                aligned_kill_gpr(in->high_rm ? (in->rm - 4) : in->rm);
                return;
            }
            if (!in->memop)
                return;
            if (in->op == OP_SETCC || in->op == OP_INCDEC || in->op == OP_SHIFT || in->op == OP_NEG || in->op == OP_NOT)
                return; // memory destination
            break;
        case OP_PUSH:
            aligned_kill_gpr(4); // RSP
            return;
        case OP_POP:
            if (in->rm_reg) {
                aligned_kill_gpr(4);
                aligned_kill_gpr(in->rm);
                return;
            }
            break;
        default:
            break;
    }
    tr_alignment_forget();
}

static bool aligned_already(const Insn *in, int bits) {
    u8 form = (u8)(in->no_base | (in->no_index << 1) | (in->addr32 << 2) | (in->addr16 << 3));
    u8 low = (u8)(in->disp & 31);
    for (int i = 0; i < aligned_count && i < 8; i++) {
        if (aligned_seen[i].base == in->base && aligned_seen[i].index == in->index &&
            aligned_seen[i].scale == in->scale && aligned_seen[i].seg == in->seg &&
            aligned_seen[i].form == form && aligned_seen[i].bits >= bits &&
            !((aligned_seen[i].low ^ low) & ((1 << bits) - 1))) {
            return true;
        }
    }
    aligned_seen[aligned_count++ & 7] = (typeof(aligned_seen[0])){in->base, in->index, in->scale, in->seg, form, low, (u8)bits};
    return false;
}

bool tr_alignment_known(const Insn *in, int bits) {
    if (in->riprel)
        return !in->seg && !((in->next + (u64)in->disp) & ((1ULL << bits) - 1));
    return !in->addr16 && aligned_already(in, bits);
}

static Addr mem16(const Insn *in, bool check) {
    if (!check || tr_alignment_known(in, 4))
        return addr_prepare(in, 16);
    int r = addr_reg(in);
    align16(r);
    return (Addr){.base = r};
}

// Returns the v-reg holding the rm operand, loading kind-sized memory into V_MEM.
static int src_op(const Insn *in, int kind, bool check) {
    if (in->rm_reg)
        return in->rm;
    if (kind == 4) {
        vldst(4, true, V_MEM, mem16(in, check));
    } else {
        vldst(kind, true, V_MEM, addr_prepare(in, 1 << kind));
    }
    return V_MEM;
}

#define RRR(base, rd, rn, rm) E((u32)(base) | (u32)(rm) << 16 | (u32)(rn) << 5 | (rd))
#define RR(base, rd, rn) E((u32)(base) | (u32)(rn) << 5 | (rd))

static void vmov(int rd, int rn) {
    if (rd != rn)
        E(0x4EA01C00u | rn << 16 | rn << 5 | rd);
}
// ins: lane sizes 1,2,4,8 bytes
static void ins_elem(int rd, int di, int rn, int si, int bytes) {
    int ls = log2sz(bytes);
    u32 imm5 = (u32)(di << (ls + 1)) | (1u << ls);
    u32 imm4 = (u32)si << ls;
    E(0x6E000400u | imm5 << 16 | imm4 << 11 | rn << 5 | rd);
}

// Legacy scalar SSE replaces only the low lane. On hosts without FEAT_AFP
// (including M1), NEP reads as zero and a scalar ARM result clears upper lanes.
// With NEP a scalar result written straight to dest waits for dest's old value, so a run of them into one register runs one after another
// at the full latency of the operation. Into a zeroed scratch register first, as Rosetta does, only the insert waits. In place costs nothing.
static void scalar_fp_result(u32 opcode, int dest, int src, int bytes, bool src_vec) {
    if (tr_fpcr_merges_scalar && src_vec && src == dest) {
        RR(opcode, dest, src);
        return;
    }
    if (tr_fpcr_merges_scalar)
        E(0x6F00E400u | V_S0); // movi #0
    RR(opcode, V_S0, src);
    ins_elem(dest, 0, V_S0, 0, bytes);
}


static void umov_d(int rd, int rn, int lane) { E(0x4E083C00u | (u32)lane << 20 | rn << 5 | rd); }

static void movi32(int rd, u32 imm8, int lsl) { E(0x4F000400u | (u32)(lsl / 8) << 13 | (imm8 >> 5) << 16 | (imm8 & 31) << 5 | (u32)rd); } // movi v.4s
// rcpps, rsqrtps and their scalar forms as recip.h has them, which is as Rosetta does. With FEAT_AFP that is what frecpe and frsqrte compute
// under FPCR.AH, raising nothing, and NEP keeps a scalar's other lanes. A host without it, an M1, gets the same from the tables: all integer
// work, so FPSR is not touched, the mantissa by a load a lane, then the exponent and every special case for all four lanes at once.
void emit_recip(int d, int s, bool rsqrt, bool scalar) {
    enum { BODY = V_S0, EXP = V_S1, A = V_S2, B = 27 };
    if (tr_fpcr_merges_scalar && !tr_recip_tables) {
        u32 op = (scalar ? 0x5EA1D800u : 0x4EA1D800u) | (rsqrt ? 1u << 29 : 0);
        if (scalar && d != s)
            scalar_fp_result(op, d, s, 4, true);
        else
            RR(op, d, s);
        return;
    }
    int lsb = rsqrt ? 13 : 12;
    movimm(S5, PRIV_VA + OFF_CONST + (rsqrt ? RECIP_ENTRIES * 4 : 0));
    if (scalar) {
        RR(0x1E260000u, S0, s); // fmov w, s
        ubfx(0, S1, S0, lsb, 11);
        E(0xB8607800u | S1 << 16 | S5 << 5 | S1); // ldr w, [table, index, lsl #2]
        RR(0x1E270000u, BODY, S1); // fmov s, w
    } else {
        for (int half = 0; half < 2; half++) {
            umov_d(S0, s, half);
            ubfx(0, S1, S0, lsb, 11);
            ubfx(1, S2, S0, 32 + lsb, 11);
            E(0xB8607800u | S1 << 16 | S5 << 5 | S1);
            E(0xB8607800u | S2 << 16 | S5 << 5 | S2);
            logic_sh(1, 1, 0, S1, S1, S2, 0, 32);
            if (half)
                E(0x4E081C00u | 1u << 20 | S1 << 5 | BODY); // ins v.d[1], x
            else
                RR(0x9E670000u, BODY, S1); // fmov d, x
        }
    }
    E(0x4F215400u | (u32)s << 5 | EXP); // shl #1, ushr #24: the exponent
    E(0x6F280400u | EXP << 5 | EXP);
    if (rsqrt) {
        E(0x6F3F2400u | EXP << 5 | A); // urshr #1: 190 - (e + 1) / 2 is (380 - e) / 2
        movi32(B, 190, 0);
        RRR(0x6EA08400u, A, B, A);
    } else {
        movi32(A, 253, 0);
        RRR(0x6EA08400u, A, A, EXP); // 253 - e
    }
    E(0x4F375400u | A << 5 | A); // shl #23
    RRR(0x4EA01C00u, BODY, BODY, A);
    movi32(A, rsqrt ? 254 : 252, 0); // infinity, and for rcp any result too small for a normal number: zero
    RRR(0x6EA03400u, A, EXP, A); // cmhi
    RRR(0x4E601C00u, BODY, BODY, A); // bic
    E(0x4EA09800u | EXP << 5 | A); // cmeq #0. Zero and denormals: infinity, 7f800000 out of the mask
    RRR(0x4E601C00u, BODY, BODY, A);
    E(0x4F385400u | A << 5 | B); // shl #24
    E(0x6F3F0400u | B << 5 | B); // ushr #1
    RRR(0x4EA01C00u, BODY, BODY, B);
    movi32(B, 0x80, 24); // the sign
    RRR(0x4E201C00u, B, B, s);
    RRR(0x4EA01C00u, BODY, BODY, B);
    if (rsqrt) { // below zero: the default NaN, ffc00000 out of the mask
        E(0x4EA0A800u | (u32)s << 5 | B); // cmlt #0
        RRR(0x4E601C00u, B, B, A); // but not the zeros
        RRR(0x4E601C00u, BODY, BODY, B);
        E(0x4F365400u | B << 5 | B); // shl #22
        RRR(0x4EA01C00u, BODY, BODY, B);
    }
    E(0x4F215400u | (u32)s << 5 | A); // a NaN comes back quiet, with its sign and payload
    movi32(B, 0xff, 24);
    RRR(0x6EA03400u, A, A, B); // cmhi: above infinity once the sign is shifted out
    movi32(B, 0x40, 16);
    RRR(0x4EA01C00u, B, B, s);
    RRR(0x6EA01C00u, BODY, B, A); // bit
    if (scalar)
        ins_elem(d, 0, BODY, 0, 4);
    else
        vmov(d, BODY);
}


static void bad(const Insn *in, const char *why) { emit_stop(in->rip, why); }

// Floating-point arithmetic, packed and scalar. sel: pfx-derived. Encoded as (packed 4s base, scalar s base).
typedef struct {
    u32 packed, scalar;
} FpOp;
static const FpOp fp_add = {0x4E20D400u, 0x1E202800u}, fp_sub = {0x4EA0D400u, 0x1E203800u}, fp_mul = {0x6E20DC00u, 0x1E200800u},
                  fp_div = {0x6E20FC00u, 0x1E201800u}, fp_min = {0x4EA0F400u, 0x1E205800u}, fp_max = {0x4E20F400u, 0x1E204800u};

static void fp_arith(const Insn *in, FpOp op) {
    int kind = in->pfx == 0xF3 ? 2 : in->pfx == 0xF2 ? 3 : 4;
    int s = src_op(in, kind, true);
    if (kind == 4) {
        u32 enc = in->pfx == 0x66 ? op.packed | 1u << 22 : op.packed;
        RRR(enc, in->reg, in->reg, s);
    } else {
        u32 enc = kind == 3 ? op.scalar | 1u << 22 : op.scalar;
        RRR(enc, tr_fpcr_merges_scalar ? in->reg : V_S0, in->reg, s);
        if (!tr_fpcr_merges_scalar)
            ins_elem(in->reg, 0, V_S0, 0, 1 << kind);
    }
}

// x86 MIN/MAX returns src2 on NaN or signed zeros (dst < src ? dst : src, or dst > src ? dst : src).
// On M2+ (FEAT_AFP / FPCR.AH=1), ARM64 FMIN/FMAX matches x86 directly; on M1 (!tr_fpcr_merges_scalar), use FCMGT + BSL.
static void fp_minmax(const Insn *in, bool is_max) {
    if (tr_fpcr_merges_scalar) {
        fp_arith(in, is_max ? fp_max : fp_min);
        return;
    }
    int kind = in->pfx == 0xF3 ? 2 : in->pfx == 0xF2 ? 3 : 4;
    int s = src_op(in, kind, true);
    int d = in->reg;
    bool isd = kind == 3 || (kind == 4 && in->pfx == 0x66);
    u32 fsz = isd ? 1u << 22 : 0;
    u32 gt = (kind == 4 ? 0x6EA0E400u : 0x7EA0E400u) | fsz;
    RRR(gt, V_S1, is_max ? d : s, is_max ? s : d);
    RRR(0x6E601C00u, V_S1, d, s); // bsl v25.16b, v_d.16b, v_s.16b
    if (kind == 4)
        RRR(0x4EA01C00u, d, V_S1, V_S1); // mov v_d.16b, v25.16b
    else
        ins_elem(d, 0, V_S1, 0, 1 << kind);
}

// x86 cmpps predicates (hardware masks imm8 to 3 bits for legacy SSE).
static void emit_cmp_pred(const Insn *in) {
    int kind = in->pfx == 0xF3 ? 2 : in->pfx == 0xF2 ? 3 : 4;
    int s = src_op(in, kind, true), d = in->reg, pred = (int)in->imm & 7;
    bool isd = kind == 3 || (kind == 4 && in->pfx == 0x66);
    u32 sz = isd ? 1u << 22 : 0;
    u32 eq = (kind == 4 ? 0x4E20E400u : 0x5E20E400u) | sz, ge = (kind == 4 ? 0x6E20E400u : 0x7E20E400u) | sz,
        gt = (kind == 4 ? 0x6EA0E400u : 0x7EA0E400u) | sz;
    int t = (kind == 4 && pred != 3 && pred != 7) ? d : V_S0;
    switch (pred) {
        case 0:
            RRR(eq, t, d, s);
            break;
        case 1:
            RRR(gt, t, s, d);
            break;
        case 2:
            RRR(ge, t, s, d);
            break;
        case 3:
        case 7:
            RRR(eq, t, d, d);
            RRR(eq, V_S1, s, s);
            E(0x4E201C00u | V_S1 << 16 | t << 5 | t); // and
            if (pred == 3)
                E(0x6E205800u | t << 5 | t); // mvn
            break;
        case 4:
            RRR(eq, t, d, s);
            E(0x6E205800u | t << 5 | t);
            break;
        case 5:
            RRR(gt, t, s, d);
            E(0x6E205800u | t << 5 | t);
            break;
        case 6:
            RRR(ge, t, s, d);
            E(0x6E205800u | t << 5 | t);
            break;
    }
    if (kind == 4) {
        if (t != d)
            vmov(d, t);
    } else
        ins_elem(d, 0, t, 0, kind == 2 ? 4 : 8);
}

static void emit_shift_xmm(const Insn *in, int esize, int kind) { // kind 0 left, 1 logical right, 2 arithmetic right
    int s = src_op(in, 4, true), d = in->reg;
    u32 sz = esize == 16 ? 1 : esize == 32 ? 2 : 3;
    umov_d(S0, s, 0);
    // Counts above the element width behave as the element width.
    movimm(S1, (u64)esize);
    lsr_imm(1, S2, S0, esize == 16 ? 4 : esize == 32 ? 5 : 6);
    cbz(0, 1, S2, 2); // below the width, keep the count
    mov_reg(1, S0, S1);
    if (kind)
        add_reg(1, 1, 0, S0, XZR, S0, 0);
    // dup v24.<T>, x16
    u32 imm5 = esize == 16 ? 2 : esize == 32 ? 4 : 8;
    E(0x4E000C00u | imm5 << 16 | S0 << 5 | V_S0);
    if (kind == 2)
        RRR(0x4E204400u | sz << 22, d, d, V_S0); // sshl
    else
        RRR(0x6E204400u | sz << 22, d, d, V_S0); // ushl
}

static void emit_shift_imm(const Insn *in, int esize, int kind) {
    int d = in->rm, n = (int)(in->imm & 0xff);
    if (!in->rm_reg) {
        emit_stop(in->rip, "shift immediate group with a memory operand");
        return;
    }
    if (kind != 2 && n >= esize) {
        E(0x6E201C00u | d << 16 | d << 5 | d); // eor: zero
        return;
    }
    if (kind == 2 && n >= esize)
        n = esize - 1;
    if (kind == 0) {
        u32 immhb = (u32)(esize + n);
        E(0x4F005400u | immhb << 16 | d << 5 | d);
    } else {
        u32 immhb = (u32)(2 * esize - n);
        if (n == 0)
            return; // an ARM right shift of zero does not exist; x86 leaves the value
        E((kind == 1 ? 0x6F000400u : 0x4F000400u) | immhb << 16 | d << 5 | d);
    }
}

static void pack(const Insn *in, u32 base, u32 base2) {
    int s = src_op(in, 4, true), d = in->reg;
    RR(base, V_S0, d);
    RR(base2, V_S0, s);
    vmov(d, V_S0);
}

static void emit_lanes32(int d, int src1, int src2, int imm) {
    imm &= 0xff;
    if (src1 == src2) {
        switch (imm) {
            case 0xE4: vmov(d, src1); return;
            case 0x00: case 0x55: case 0xAA: case 0xFF: {
                int k = imm & 3;
                E(0x4E040400u | (u32)k << 19 | (u32)src1 << 5 | (u32)d); // dup v.4s, vn.s[k]
                return;
            }
            case 0x44: E(0x4E080400u | (u32)src1 << 5 | (u32)d); return; // dup v.2d, vn.d[0]
            case 0xEE: E(0x4E180400u | (u32)src1 << 5 | (u32)d); return; // dup v.2d, vn.d[1]
            case 0xB1: RR(0x4EA00800u, d, src1); return; // rev64 v.4s, vn.4s
            case 0x4E: E(0x6E004000u | (u32)src1 << 16 | (u32)src1 << 5 | (u32)d); return; // ext #8
            case 0x39: E(0x6E002000u | (u32)src1 << 16 | (u32)src1 << 5 | (u32)d); return; // ext #4
            case 0x93: E(0x6E006000u | (u32)src1 << 16 | (u32)src1 << 5 | (u32)d); return; // ext #12
            case 0x50: RRR(0x4E803800u, d, src1, src1); return; // zip1 .4s
            case 0xFA: RRR(0x4E807800u, d, src1, src1); return; // zip2 .4s
            case 0x88: RRR(0x4E801800u, d, src1, src1); return; // uzp1 .4s
            case 0xDD: RRR(0x4E805800u, d, src1, src1); return; // uzp2 .4s
            case 0xA0: RRR(0x4E802800u, d, src1, src1); return; // trn1 .4s
            case 0xF5: RRR(0x4E806800u, d, src1, src1); return; // trn2 .4s
            case 0x1B:
                RR(0x4EA00800u, V_S0, src1);
                E(0x6E004000u | (u32)V_S0 << 16 | (u32)V_S0 << 5 | (u32)d);
                return;
            case 0x11:
                RR(0x4EA00800u, V_S0, src1);
                RRR(0x4EC03800u, d, V_S0, V_S0);
                return;
            case 0xBB:
                RR(0x4EA00800u, V_S0, src1);
                RRR(0x4EC07800u, d, V_S0, V_S0);
                return;
            case 0x33:
                E(0x6E002000u | (u32)src1 << 16 | (u32)src1 << 5 | V_S0);
                RRR(0x4EC07800u, d, V_S0, V_S0);
                return;
            case 0x22:
                E(0x6E004000u | (u32)src1 << 16 | (u32)src1 << 5 | V_S0); // ext #8 -> [2,3,0,1]
                RRR(0x4E801800u, d, V_S0, V_S0); // uzp1 .4s -> [2,0,2,0]
                return;
            case 0x77:
                E(0x6E004000u | (u32)src1 << 16 | (u32)src1 << 5 | V_S0); // ext #8 -> [2,3,0,1]
                RRR(0x4E805800u, d, V_S0, V_S0); // uzp2 .4s -> [3,1,3,1]
                return;
            case 0x99:
                E(0x6E002000u | (u32)src1 << 16 | (u32)src1 << 5 | V_S0); // ext #4 -> [1,2,3,0]
                RRR(0x4EC03800u, d, V_S0, V_S0); // zip1 .2d -> [1,2,1,2]
                return;
            default:
                break;
        }
    }
    if (imm == 0x44) {
        RRR(0x4EC03800u, d, src1, src2); // zip1 v.2d, vsrc1.2d, vsrc2.2d
        return;
    }
    if (imm == 0xEE) {
        RRR(0x4EC07800u, d, src1, src2); // zip2 v.2d, vsrc1.2d, vsrc2.2d
        return;
    }
    if (imm == 0x4E) {
        E(0x6E004000u | (u32)src2 << 16 | (u32)src1 << 5 | (u32)d); // ext .16b, src1, src2, #8
        return;
    }
    if (imm == 0x88) {
        RRR(0x4E801800u, d, src1, src2); // uzp1 v.4s, vsrc1.4s, vsrc2.4s
        return;
    }
    if (imm == 0xDD) {
        RRR(0x4E805800u, d, src1, src2); // uzp2 v.4s, vsrc1.4s, vsrc2.4s
        return;
    }
    if (imm == 0xE4) {
        int dst = (d == src2 && d != src1) ? V_S0 : d;
        vmov(dst, src1);
        ins_elem(dst, 1, src2, 1, 8);
        if (dst != d)
            vmov(d, dst);
        return;
    }
    int tmp = (d != src1 && d != src2) ? d : V_S0;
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
        vmov(d, tmp);
}

static void lanes32(const Insn *in, int src1, int src2) {
    emit_lanes32(in->reg, src1, src2, (int)in->imm);
}

static void shuffle16(int rd, int s, int imm, bool high) {
    int idx[4] = {imm & 3, (imm >> 2) & 3, (imm >> 4) & 3, (imm >> 6) & 3};
    int base = high ? 4 : 0;
    if (imm == 0xE4) {
        vmov(rd, s);
        return;
    }
    u32 op = imm == 0x1B   ? 0x0E600800u // rev64.4h
             : imm == 0xB1 ? 0x2E600800u // rev32.4h
             : imm == 0x50 ? 0x0E403800u // zip1.4h
             : imm == 0xFA ? 0x0E407800u // zip2.4h
             : imm == 0x88 ? 0x0E401800u // uzp1.4h
             : imm == 0xDD ? 0x0E405800u // uzp2.4h
             : imm == 0xA0 ? 0x0E402800u // trn1.4h
             : imm == 0xF5 ? 0x0E406800u // trn2.4h
                           : 0;
    int rot = imm == 0x39 ? 2 : imm == 0x4E ? 4 : imm == 0x93 ? 6 : 0;
    if (idx[0] == idx[1] && idx[1] == idx[2] && idx[2] == idx[3]) {
        E(0x0E020400u | (u32)(base + idx[0]) << 18 | (u32)s << 5 | V_S0); // dup.4h
    } else if (op || rot) {
        int x = s;
        if (high) {
            E(0x6E004000u | (u32)s << 16 | (u32)s << 5 | V_S1); // ext #8 -> high half low
            x = V_S1;
        }
        if (rot)
            E(0x2E000000u | (u32)x << 16 | (u32)rot << 11 | (u32)x << 5 | V_S0); // ext.8b
        else if (imm == 0x1B || imm == 0xB1)
            RR(op, V_S0, x);
        else
            RRR(op, V_S0, x, x);
    } else {
        E(0x0E020400u | (u32)(base + idx[0]) << 18 | (u32)s << 5 | V_S0);
        for (int k = 1; k < 4; k++)
            if (idx[k] != idx[0])
                ins_elem(V_S0, k, s, base + idx[k], 2);
    }
    vmov(rd, s);
    ins_elem(rd, high, V_S0, 0, 8);
}

// pmovmskb: 6-insn zero-constant NEON USHR+USRA bit-pack, single UMOV, no NZCV.
static void emit_pmovmskb(int rd, int s) {
    RR(0x6F090400u, V_S0, s);      // ushr v24.16b, vs.16b, #7
    RR(0x6F191400u, V_S0, V_S0);   // usra v24.8h, v24.8h, #7
    RR(0x6F321400u, V_S0, V_S0);   // usra v24.4s, v24.4s, #14
    RR(0x6F641400u, V_S0, V_S0);   // usra v24.2d, v24.2d, #28
    ins_elem(V_S0, 1, V_S0, 8, 1); // ins v24.b[1], v24.b[8]
    E(0x0E023C00u | (u32)V_S0 << 5 | (u32)rd); // umov w_rd, v24.h[0]
}

// SSSE3: opcode from the 0F 38 or 0F 3A map, 66 prefix checked by the decoder.
static void emit_ssse3(const Insn *in) {
    int opc = in->opc, d = in->reg;
    int s = src_op(in, 4, true);
    if (in->sub == 2) { // palignr
        int n = (int)(in->imm & 0xff);
        if (n >= 32) {
            E(0x6E201C00u | d << 16 | d << 5 | d);
        } else if (n >= 16) {
            E(0x6E201C00u | V_S0 << 16 | V_S0 << 5 | V_S0);
            if (n > 16)
                E(0x6E000000u | V_S0 << 16 | (u32)(n - 16) << 11 | d << 5 | d);
        } else if (n == 0) {
            vmov(d, s);
        } else {
            E(0x6E000000u | d << 16 | (u32)n << 11 | s << 5 | d);
        }
        return;
    }
    u32 sz = opc <= 0x0B && opc != 0 ? 0 : 0;
    switch (opc) {
        case 0x00: // pshufb: bit 7 clears the byte, otherwise the low nibble picks one. tbl reads 0 for an index out of range.
            E(0x4F04E400u | 15 << 5 | V_S0); // movi v24.16b, #0x8f
            E(0x4E201C00u | V_S0 << 16 | s << 5 | V_S0);
            E(0x4E000000u | V_S0 << 16 | d << 5 | d);
            return;
        case 0x01: // phaddw
        case 0x02: // phaddd
            sz = opc == 1 ? 1 : 2;
            RRR(0x4E20BC00u | sz << 22, d, d, s);
            return;
        case 0x03: // phaddsw
        case 0x05: // phsubw
        case 0x06: // phsubd
        case 0x07: // phsubsw
            sz = opc == 6 ? 2 : 1;
            RRR(0x4E001800u | sz << 22, V_S0, d, s); // uzp1
            RRR(0x4E005800u | sz << 22, V_S1, d, s); // uzp2
            if (opc == 3)
                RRR(0x4E200C00u | sz << 22, d, V_S0, V_S1); // sqadd
            else if (opc == 7)
                RRR(0x4E202C00u | sz << 22, d, V_S0, V_S1); // sqsub
            else
                RRR(0x6E208400u | sz << 22, d, V_S0, V_S1); // sub
            return;
        case 0x04: // pmaddubsw: unsigned bytes of d by signed bytes of s, pairs added with saturation
            if (tr_has_isa_i8mm) {
                // ARMv8.6 FEAT_I8MM USDOT fast path (Apple M2-M5; uses only V_S0..V_S2 and v27):
                // Split d's 16-bit byte-pairs into even/odd halves within each 32-bit lane so
                // unmodified s feeds both USDOTs directly, then saturate in parallel and zip1.
                // Both movi #0 zero-idioms execute at rename (8 NEON uops vs 9 in the M1 path).
                E(0x4F07C7E0u | V_S2);            // movi   V_S2.4s, #0xff, msl #8 (0x0000FFFF x4)
                RRR(0x4E201C00u, V_S0, d, V_S2);  // and    V_S0.16b, d.16b, V_S2.16b (even pairs)
                RRR(0x4E601C00u, V_S1, d, V_S2);  // bic    V_S1.16b, d.16b, V_S2.16b (odd pairs)
                E(0x4F00E400u | 27);              // movi   v27.16b, #0
                RRR(0x4E809C00u, 27, V_S0, s);    // usdot  v27.4s,  V_S0.16b, s.16b
                E(0x4F00E400u | V_S2);            // movi   V_S2.16b, #0
                RRR(0x4E809C00u, V_S2, V_S1, s);  // usdot  V_S2.4s, V_S1.16b, s.16b
                RR(0x0E614800u, 27, 27);          // sqxtn  v27.4h,  v27.4s
                RR(0x0E614800u, V_S2, V_S2);      // sqxtn  V_S2.4h, V_S2.4s
                RRR(0x4E403800u, d, 27, V_S2);    // zip1   d.8h,    v27.8h, V_S2.8h
                return;
            }
            RR(0x2F08A400u, V_S0, d); // ushll
            RR(0x6F08A400u, V_S1, d); // ushll2
            RR(0x0F08A400u, V_S2, s); // sshll
            RR(0x4F08A400u, 27, s); // sshll2
            RRR(0x4E609C00u, V_S0, V_S0, V_S2); // mul
            RRR(0x4E609C00u, V_S1, V_S1, 27);
            RRR(0x4E401800u, V_S2, V_S0, V_S1); // uzp1
            RRR(0x4E405800u, 27, V_S0, V_S1); // uzp2
            RRR(0x4E600C00u, d, V_S2, 27); // sqadd
            return;
        case 0x08: // psignb
        case 0x09: // psignw
        case 0x0A: // psignd
            sz = (u32)(opc - 8);
            RR(0x6E20B800u | sz << 22, V_S0, d); // neg
            RR(0x4E20A800u | sz << 22, V_S1, s); // cmlt #0
            RRR(0x6EA01C00u, d, V_S0, V_S1); // bit: take the negated lane where s is negative
            RR(0x4E209800u | sz << 22, V_S1, s); // cmeq #0
            RRR(0x4E601C00u, d, d, V_S1); // bic: clear where s is zero
            return;
        case 0x0B: // pmulhrsw: as hardware, -32768 squared wraps to 0x8000 where sqrdmulh would saturate
            RRR(0x0E60C000u, V_S0, d, s); // smull
            RRR(0x4E60C000u, V_S1, d, s); // smull2
            E(0x4F002400u | 49u << 16 | V_S0 << 5 | V_S0); // srshr .4s, #15
            E(0x4F002400u | 49u << 16 | V_S1 << 5 | V_S1);
            RRR(0x4E401800u, d, V_S0, V_S1); // uzp1 .8h: the low half of each
            return;
        case 0x1C: // pabsb
        case 0x1D: // pabsw
        case 0x1E: // pabsd
            sz = (u32)(opc - 0x1C);
            RR(0x4E20B800u | sz << 22, d, s);
            return;
        default:
            svc(SVC_UD);
    }
}

// addsubps and addsubpd: lane-by-lane scalar ops ensure exact x86 MXCSR sticky flags (no spurious discarded-lane PE/UE).
static void emit_addsub(const Insn *in) {
    bool isd = in->pfx == 0x66;
    int s = src_op(in, 4, true), d = in->reg;
    int bytes = isd ? 8 : 4, lanes = 16 / bytes;
    u32 ftype = isd ? 1u << 22 : 0;
    for (int i = 0; i < lanes; i++) {
        ins_elem(V_S0, 0, d, i, bytes);
        ins_elem(V_S1, 0, s, i, bytes);
        RRR((i & 1 ? 0x1E202800u : 0x1E203800u) | ftype, V_S2, V_S0, V_S1);
        ins_elem(27, i, V_S2, 0, bytes);
    }
    vmov(d, 27);
}

static void fmov_to_d(int v, int x) { RR(0x9E670000u, v, x); }
static void ins_x(int v, int lane, int x) { E(0x4E081C00u | (u32)lane << 20 | (u32)x << 5 | v); } // ins v.d[lane], x

static void pcmp_mask_from_cmp(int rd_gpr, int cmp_vec, int v_mask, int vt, bool words) {
    RRR(0x4E201C00u, vt, cmp_vec, v_mask); // and vt.16b, cmp_vec.16b, v_mask.16b
    if (words) {
        RR(0x4E71B800u, vt, vt); // addv h_vt, vt.8h
    } else {
        RRR(0x4E20BC00u, vt, vt, vt); // addp vt.16b, vt.16b, vt.16b
        RRR(0x4E20BC00u, vt, vt, vt); // addp vt.16b, vt.16b, vt.16b
        RRR(0x0E20BC00u, vt, vt, vt); // addp vt.8b, vt.8b, vt.8b
    }
    E(0x0E023C00u | (u32)vt << 5 | (u32)rd_gpr); // umov w_rd, vt.h[0]
}

// Inline EL0 PCMPISTRI / VPCMPISTRI for hot aggregation modes:
// - agg == 2 (Equal Each, 8-bit & 16-bit, all polarities, LSB & MSB) -> strlen, wcslen, strcmp, strncmp
// - agg == 0 (Equal Any, 8-bit, all polarities, LSB & MSB) -> strchr, strpbrk, strcspn, strspn
// - agg == 1 (Ranges, 8-bit unsigned, all polarities, LSB & MSB) -> lexer/tokenizer ranges
// Falls back to SVC_H_PCMPISTRI for rare modes (agg == 3 Equal Ordered, 16-bit Equal Any/Ranges, signed Ranges).
void emit_pcmpistri_el0(int d, int s, u8 imm, int live) {
    bool words = (imm & 1) != 0;
    bool is_signed = (imm & 2) != 0;
    int agg = (imm >> 2) & 3;
    int pol = (imm >> 4) & 3;
    bool msb = (imm & 0x40) != 0;
    bool supported = (agg == 2) || (agg == 0 && !words) || (agg == 1 && !words && !is_signed);
    if (!supported) {
        umov_d(S0, d, 0);
        umov_d(S1, d, 1);
        umov_d(S2, s, 0);
        umov_d(S3, s, 1);
        movimm(S4, (u64)imm);
        svc(SVC_H_PCMPISTRI);
        mov_reg(0, 1, S0);
        msr_nzcv(S2);
        mov_reg(1, R_PF, S3);
        mov_reg(1, R_AF, S4);
        return;
    }

    int n = words ? 8 : 16;
    u32 all = (1u << n) - 1;
    u32 sz = words ? 1u : 0u;
    enum { VT = 27, VM = 28 };
    if (words) {
        movimm(S0, 0x0008000400020001ULL);
        fmov_to_d(VM, S0);
        movimm(S0, 0x0080004000200010ULL);
        ins_x(VM, 1, S0);
    } else {
        movimm(S0, 0x8040201008040201ULL);
        fmov_to_d(VM, S0);
        ins_x(VM, 1, S0);
    }

    // S0 = za (zero mask of a), S1 = zb (zero mask of b)
    RR(0x4E209800u | sz << 22, VT, d); // cmeq #0
    pcmp_mask_from_cmp(S0, VT, VM, VT, words);
    RR(0x4E209800u | sz << 22, VT, s); // cmeq #0
    pcmp_mask_from_cmp(S1, VT, VM, VT, words);

    // S3 = valid_a = (za - 1) & ~za & all, S4 = valid_b = (zb - 1) & ~zb & all
    add_imm(0, 1, 0, S3, S0, 1);
    logic_reg(0, 0, 1, S3, S3, S0);
    logic_imm(0, 0, S3, S3, all);
    add_imm(0, 1, 0, S4, S1, 1);
    logic_reg(0, 0, 1, S4, S4, S1);
    logic_imm(0, 0, S4, S4, all);

    // Compute raw match bitmask in S2.
    if (agg == 2) {
        RRR(0x6E208C00u | sz << 22, VT, d, s); // cmeq d, s
        pcmp_mask_from_cmp(S2, VT, VM, VT, words);
        logic_reg(0, 0, 0, S5, S3, S4); // valid_a & valid_b
        logic_reg(0, 0, 0, S2, S2, S5); // eq & valid_a & valid_b
        movimm(S5, all);
        logic_reg(0, 0, 1, S5, S5, S3); // all & ~valid_a
        logic_reg(0, 0, 1, S5, S5, S4); // all & ~valid_a & ~valid_b
        logic_reg(0, 1, 0, S2, S2, S5); // res
    } else if (agg == 0) {
        vmov(V_S0, d);
        E(0x6E201C00u | V_S1 << 16 | V_S1 << 5 | V_S1); // eor V_S1, V_S1, V_S1
        u32 *skip_loop = tr_cc;
        cbz(0, 0, S3, 0);
        u32 *loop = tr_cc;
        E(0x4E010400u | (u32)V_S0 << 5 | V_S2);          // dup V_S2.16b, V_S0.b[0]
        RRR(0x6E208C00u, V_S2, V_S2, s);                 // cmeq V_S2.16b, V_S2.16b, s.16b
        RRR(0x4EA01C00u, V_S1, V_S1, V_S2);              // orr V_S1.16b, V_S1.16b, V_S2.16b
        E(0x6E000800u | (u32)V_S0 << 16 | (u32)V_S0 << 5 | V_S0); // ext V_S0, V_S0, V_S0, #1
        lsr_imm(0, S3, S3, 1);
        cbz(1, 0, S3, (int)(loop - tr_cc));
        patch_cb(skip_loop, tr_cc);
        pcmp_mask_from_cmp(S2, V_S1, VM, VT, false);
        logic_reg(0, 0, 0, S2, S2, S4); // res &= valid_b
    } else {
        // agg == 1, unsigned 8-bit Ranges
        vmov(V_S0, d);
        E(0x6E201C00u | V_S1 << 16 | V_S1 << 5 | V_S1);
        lsr_imm(0, S5, S3, 1);
        u32 *skip_loop = tr_cc;
        cbz(0, 0, S5, 0);
        u32 *loop = tr_cc;
        E(0x4E010400u | (u32)V_S0 << 5 | V_S2);          // dup V_S2.16b, V_S0.b[0] (lo)
        E(0x4E030400u | (u32)V_S0 << 5 | VT);            // dup VT.16b, V_S0.b[1] (hi)
        RRR(0x6E203C00u, V_S2, s, V_S2);                 // cmhs V_S2.16b, s.16b, lo.16b (s >= lo)
        RRR(0x6E203C00u, VT, VT, s);                     // cmhs VT.16b, hi.16b, s.16b (hi >= s)
        RRR(0x4E201C00u, V_S2, V_S2, VT);                // and V_S2, V_S2, VT
        RRR(0x4EA01C00u, V_S1, V_S1, V_S2);              // orr V_S1, V_S1, V_S2
        E(0x6E001000u | (u32)V_S0 << 16 | (u32)V_S0 << 5 | V_S0); // ext V_S0, V_S0, V_S0, #2
        lsr_imm(0, S3, S3, 2);
        lsr_imm(0, S5, S3, 1);
        cbz(1, 0, S5, (int)(loop - tr_cc));
        patch_cb(skip_loop, tr_cc);
        pcmp_mask_from_cmp(S2, V_S1, VM, VT, false);
        logic_reg(0, 0, 0, S2, S2, S4); // res &= valid_b
    }

    // Apply polarity (1: invert all, 3: invert valid_b only).
    if (pol == 1) {
        movimm(S5, all);
        logic_reg(0, 2, 0, S2, S2, S5);
    } else if (pol == 3) {
        logic_reg(0, 2, 0, S2, S2, S4);
    }

    // Write result index into ECX (zero-extended to RCX).
    if (!msb) {
        logic_imm(0, 1, S5, S2, 1ULL << n);
        rbit(0, S5, S5);
        clz(0, 1, S5);
    } else {
        clz(0, S5, S2);
        movimm(S3, 31);
        add_reg(0, 1, 0, S5, S3, S5, 0);
        add_imm(0, 1, 1, XZR, S2, 0);
        movimm(S3, (u64)n);
        csel(0, 1, S3, S5, 0);
    }

    // Flags: SF=(za!=0), ZF=(zb!=0), CF=(res!=0) [Arm64 C=(res==0)], OF=(res&1), PF=0, AF=0.
    if (live) {
        add_imm(0, 1, 1, XZR, S0, 0);
        cset(S5, 1); // NE: za != 0 -> N
        lsl_imm(1, S5, S5, 31);
        add_imm(0, 1, 1, XZR, S1, 0);
        cset(S3, 1); // NE: zb != 0 -> Z
        logic_sh(1, 1, 0, S5, S5, S3, 0, 30);
        add_imm(0, 1, 1, XZR, S2, 0);
        cset(S3, 0); // EQ: res == 0 -> C (inverted x86 CF)
        logic_sh(1, 1, 0, S5, S5, S3, 0, 29);
        ubfx(1, S3, S2, 0, 1);
        logic_sh(1, 1, 0, S5, S5, S3, 0, 28);
        msr_nzcv(S5);
        if (live & (F_P | F_A))
            movimm(R_PF, 1);
        if (live & F_A)
            mov_reg(1, R_AF, R_PF);
    }
}

// SSE4.1, AES and PCLMUL, the forms libraries and kexts reach for, each with an exact NEON or crypto counterpart.
static void emit_sse41(const Insn *in, int live) {
    int opc = in->opc, d = in->reg, imm = (int)(in->imm & 0xff);
    if (in->sub == 5) {
        int s = src_op(in, 4, false);
        emit_pcmpistri_el0(d, s, (u8)imm, live);
        return;
    }
    if (in->sub == 4) {
        switch (opc) {
            case 0x08:
            case 0x09:
            case 0x0A:
            case 0x0B: {
                // Bit 2 takes the mode from MXCSR, which FPCR follows. Bit 3 suppresses the precision flag. NEON's fixed-mode rounds never set it, so
                // to report it an frintx runs first, its result unused: whether a value is whole does not depend on the mode.
                static const u32 fixed[4] = {0, 2, 1, 3}; // x86 nearest, down, up, zero; ARM rmode N, M is 2, P is 1, Z
                u32 rmode = (imm & 4) ? ((imm & 8) ? 7 : 6) : fixed[imm & 3];
                bool dbl = opc & 1, report = !(imm & 4) && !(imm & 8);
                if (opc >= 0x0A) {
                    int s = src_op(in, dbl ? 3 : 2, false);
                    if (report)
                        E(0x1E244000u | (dbl ? 1u << 22 : 0) | 6u << 15 | (u32)s << 5 | V_S1);
                    E(0x1E244000u | (dbl ? 1u << 22 : 0) | rmode << 15 | (u32)s << 5 | V_S0);
                    ins_elem(d, 0, V_S0, 0, dbl ? 8 : 4);
                } else {
                    int s = src_op(in, 4, true);
                    static const u32 packed[8] = {0x4E218800u, 0x4EA18800u, 0x4E219800u, 0x4EA19800u, 0, 0, 0x6E219800u, 0x6EA19800u};
                    if (report)
                        RR(packed[6] | (dbl ? 1u << 22 : 0), V_S1, s);
                    RR(packed[rmode] | (dbl ? 1u << 22 : 0), d, s);
                }
                return;
            }
            case 0x0C:
            case 0x0D:
            case 0x0E: {
                int s = src_op(in, 4, true), bytes = opc == 0x0C ? 4 : opc == 0x0D ? 8 : 2;
                int lanes = 16 / bytes;
                int mask = imm & ((1 << lanes) - 1);
                if (mask == 0)
                    return;
                if (mask == (1 << lanes) - 1) {
                    vmov(d, s);
                    return;
                }
                if (bytes == 4) {
                    if (mask == 0x3) { ins_elem(d, 0, s, 0, 8); return; }
                    if (mask == 0xC) { ins_elem(d, 1, s, 1, 8); return; }
                    if (mask == 0x5) { RR(0x4EA00800u, V_S0, s); RRR(0x4E806800u, d, V_S0, d); return; }
                    if (mask == 0xA) { RR(0x4EA00800u, V_S0, d); RRR(0x4E806800u, d, V_S0, s); return; }
                } else if (bytes == 2) {
                    if (mask == 0x0F) { ins_elem(d, 0, s, 0, 8); return; }
                    if (mask == 0xF0) { ins_elem(d, 1, s, 1, 8); return; }
                    if (mask == 0x55) { RR(0x6E600800u, V_S0, s); RRR(0x4E406800u, d, V_S0, d); return; }
                    if (mask == 0xAA) { RR(0x6E600800u, V_S0, d); RRR(0x4E406800u, d, V_S0, s); return; }
                    if (mask == 0x33) { RR(0x4EA00800u, V_S0, s); RRR(0x4E806800u, d, V_S0, d); return; }
                    if (mask == 0xCC) { RR(0x4EA00800u, V_S0, d); RRR(0x4E806800u, d, V_S0, s); return; }
                    // Coalesce adjacent matching 16-bit lanes into 32-bit INS when possible.
                    if (((mask & 0x55) << 1) == (mask & 0xAA)) {
                        for (int i = 0; i < 4; i++)
                            if ((mask >> (2 * i)) & 1)
                                ins_elem(d, i, s, i, 4);
                        return;
                    }
                }
                for (int i = 0; i < lanes; i++)
                    if ((mask >> i) & 1)
                        ins_elem(d, i, s, i, bytes);
                return;
            }
            case 0x14:
            case 0x15:
            case 0x16:
            case 0x17: {
                int bytes = opc == 0x14 ? 1 : opc == 0x15 ? 2 : (opc == 0x16 && in->sz == 8) ? 8 : 4, lane = imm & (16 / bytes - 1);
                u32 umov = (bytes == 8 ? 0x4E003C00u : 0x0E003C00u) | (u32)(lane << (log2sz(bytes) + 1) | bytes) << 16 | (u32)d << 5;
                if (in->rm_reg) {
                    E(umov | (u32)in->rm);
                } else {
                    Addr a = addr_prepare(in, bytes);
                    E(umov | S0);
                    ldst(0, bytes, S0, a);
                }
                return;
            }
            case 0x20:
            case 0x22: {
                int bytes = opc == 0x20 ? 1 : in->sz == 8 ? 8 : 4, lane = imm & (16 / bytes - 1), s = in->rm;
                if (!in->rm_reg) {
                    ldst(1, bytes, S0, addr_prepare(in, bytes));
                    s = S0;
                }
                E(0x4E001C00u | (u32)(lane << (log2sz(bytes) + 1) | bytes) << 16 | (u32)s << 5 | d);
                return;
            }
            case 0x40: // dpps
            case 0x41: { // dppd. Same product-mask / pairwise-add / broadcast as FEX VDPPSOpImpl.
                bool dbl = opc == 0x41;
                int s = src_op(in, 4, true);
                unsigned srcm = dbl ? ((unsigned)imm >> 4) & 3u : ((unsigned)imm >> 4) & 0xfu;
                unsigned dstm = dbl ? (unsigned)imm & 3u : (unsigned)imm & 0xfu;
                unsigned full = dbl ? 3u : 0xfu;
                if (srcm == 0 || dstm == 0) {
                    E(0x6E201C00u | d << 16 | d << 5 | d);
                    return;
                }
                RRR(dbl ? 0x6E60DC00u : 0x6E20DC00u, V_S0, d, s);
                if (srcm != full) {
                    if (dbl) {
                        if (srcm == 1)
                            RR(0x1E604000u, V_S0, V_S0); // fmov d, d: clear lane 1
                        else
                            E(0x4E081C00u | (u32)XZR << 5 | V_S0); // ins v.d[0], xzr
                    } else if (srcm == 0x3) {
                        RR(0x1E604000u, V_S0, V_S0); // fmov d, d: clear lanes 2,3
                    } else if (srcm == 0xC) {
                        E(0x4E081C00u | (u32)XZR << 5 | V_S0); // ins v.d[0], xzr: clear lanes 0,1
                    } else {
                        for (int i = 0; i < 4; i++)
                            if (!(srcm & (1u << i)))
                                E(0x4E041C00u | (u32)i << 19 | (u32)XZR << 5 | V_S0); // ins v.s[i], wzr
                    }
                }
                E(0x6E201C00u | V_S1 << 16 | V_S1 << 5 | V_S1);
                RRR(dbl ? 0x6E60D400u : 0x6E20D400u, V_S0, V_S0, V_S1);
                if (!dbl)
                    RRR(0x6E20D400u, V_S0, V_S0, V_S1);
                if (dstm == full) {
                    if (dbl)
                        E(0x4E080400u | (u32)V_S0 << 5 | d); // dup.2d
                    else
                        E(0x4E040400u | (u32)V_S0 << 5 | d); // dup.4s
                    return;
                }
                E(0x6E201C00u | V_S1 << 16 | V_S1 << 5 | V_S1);
                int lanes = dbl ? 2 : 4, es = dbl ? 8 : 4;
                for (int i = 0; i < lanes; i++)
                    if (dstm & (1u << i))
                        ins_elem(V_S1, i, V_S0, 0, es);
                vmov(d, V_S1);
                return;
            }
            case 0x21: { // insertps: count_s, count_d, zero mask
                int s = src_op(in, 2, false);
                ins_elem(V_S0, 0, s, in->rm_reg ? (imm >> 6) & 3 : 0, 4);
                ins_elem(d, (imm >> 4) & 3, V_S0, 0, 4);
                for (int i = 0; i < 4; i++)
                    if ((imm >> i) & 1)
                        E(0x4E041C00u | (u32)i << 19 | (u32)XZR << 5 | d);
                return;
            }
            case 0x44: { // pclmulqdq
                int s = src_op(in, 4, true);
                ins_elem(V_S0, 0, d, imm & 1, 8);
                ins_elem(V_S1, 0, s, (imm >> 4) & 1, 8);
                RRR(0x0EE0E000u, d, V_S0, V_S1);
                return;
            }
            case 0xDF: { // aeskeygenassist: aese does ShiftRows and SubBytes, and the table puts each byte back where the x86 result wants it
                int s = src_op(in, 4, true);
                E(0x6E201C00u | V_S0 << 16 | V_S0 << 5 | V_S0);
                vmov(V_S1, s);
                RR(0x4E284800u, V_S1, V_S0);
                movimm(S0, 0x040B0E010B0E0104ULL);
                fmov_to_d(V_S2, S0);
                movimm(S0, 0x0C0306090306090CULL);
                ins_x(V_S2, 1, S0);
                RRR(0x4E000000u, d, V_S1, V_S2); // tbl
                movimm(S0, (u64)imm << 32);
                fmov_to_d(V_S0, S0);
                ins_x(V_S0, 1, S0);
                RRR(0x6E201C00u, d, d, V_S0);
                return;
            }
        }
        svc(SVC_UD);
        return;
    }
    if ((opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35)) { // pmovsx, pmovzx: widen by one step at a time
        static const u8 kind[6] = {3, 2, 1, 3, 2, 3}, from[6] = {0, 0, 0, 1, 1, 2}, to[6] = {1, 2, 3, 2, 3, 3};
        int k = opc & 7, s = src_op(in, kind[k], false);
        u32 base = opc < 0x30 ? 0x0F00A400u : 0x2F00A400u;
        for (int w = from[k]; w < to[k]; ++w) {
            RR(base | (1u << (19 + w)), d, s);
            s = d;
        }
        return;
    }
    if (opc == 0x2A) { // movntdqa
        if (in->rm_reg)
            svc(SVC_UD);
        else
            vldst(4, true, d, mem16(in, true));
        return;
    }
    int s = src_op(in, 4, true);
    switch (opc) {
        case 0x10:
        case 0x14:
        case 0x15:
            RR(opc == 0x10 ? 0x4E20A800u : opc == 0x14 ? 0x4EA0A800u : 0x4EE0A800u, V_S0, 0); // cmlt #0 of xmm0: each lane's top bit picks
            RRR(0x6EA01C00u, d, s, V_S0); // bit
            return;
        case 0x17: { // ptest: ZF from d AND s, CF from NOT d AND s, the rest clear
            if (!live)
                return;
            if (live == F_Z) {
                int av = d;
                if (d != s) {
                    RRR(0x4E201C00u, V_S0, d, s);
                    av = V_S0;
                }
                RRR(0x6EA0A400u, V_S0, av, av); // umaxp .4s
                RR(0x9E660000u, S0, V_S0);      // fmov xS0, d24
                add_imm(1, 1, 1, XZR, S0, 0);   // cmp xS0, #0 -> Z = (S0 == 0)
                return;
            }
            if (live == F_C) {
                if (d == s) {
                    rmif(XZR, 0, 2); // ~d & d == 0 -> x86 CF=1 -> Arm64 C=0
                    return;
                }
                RRR(0x4E601C00u, V_S1, s, d);   // bic
                RRR(0x6EA0A400u, V_S1, V_S1, V_S1); // umaxp .4s
                RR(0x9E660000u, S1, V_S1);      // fmov xS1, d25
                add_imm(1, 1, 1, XZR, S1, 1);   // cmp xS1, #1 -> C = (S1 != 0) = !CF
                return;
            }
            if (d == s) {
                RRR(0x6EA0A400u, V_S0, d, d);   // umaxp .4s
                RR(0x9E660000u, S0, V_S0);      // fmov xS0, d24
                add_imm(1, 1, 1, XZR, S0, 0);
                cset(S0, 0);
                lsl_imm(1, S0, S0, 30);         // Z=(d==0), C=0(CF=1), N=0, V=0
                E(0xD51B4200u | S0);            // msr nzcv
            } else {
                RRR(0x4E201C00u, V_S0, d, s);
                RRR(0x4E601C00u, V_S1, s, d);   // bic
                RRR(0x6EA0A400u, V_S0, V_S0, V_S1); // umaxp .4s: d[0]=any(V_S0), d[1]=any(V_S1)
                RR(0x9E660000u, S0, V_S0);      // fmov xS0, d24
                umov_d(S1, V_S0, 1);
                add_imm(1, 1, 1, XZR, S0, 0);
                cset(S0, 0);
                add_imm(1, 1, 1, XZR, S1, 0);
                cset(S1, 1); // the engine keeps x86 CF inverted in C
                lsl_imm(1, S0, S0, 30);
                logic_sh(1, 1, 0, S0, S0, S1, 0, 29);
                E(0xD51B4200u | S0); // msr nzcv
            }
            if (live & (F_P | F_A)) {
                movimm(R_PF, 1); // an odd low byte: PF clear
                mov_reg(1, R_AF, R_PF);
            }
            return;
        }
        case 0x28: // pmuldq: the low half of each 64-bit lane, signed
            RR(0x0EA12800u, V_S0, d);
            RR(0x0EA12800u, V_S1, s);
            RRR(0x0EA0C000u, d, V_S0, V_S1);
            return;
        case 0x29:
            RRR(0x6EE08C00u, d, d, s);
            return;
        case 0x2B: // packusdw
            RR(0x2E612800u, V_S0, d);
            RR(0x6E612800u, V_S0, s);
            vmov(d, V_S0);
            return;
        case 0x37:
            RRR(0x4EE03400u, d, d, s);
            return;
        case 0x38:
            RRR(0x4E206C00u, d, d, s);
            return;
        case 0x39:
            RRR(0x4EA06C00u, d, d, s);
            return;
        case 0x3A:
            RRR(0x6E606C00u, d, d, s);
            return;
        case 0x3B:
            RRR(0x6EA06C00u, d, d, s);
            return;
        case 0x3C:
            RRR(0x4E206400u, d, d, s);
            return;
        case 0x3D:
            RRR(0x4EA06400u, d, d, s);
            return;
        case 0x3E:
            RRR(0x6E606400u, d, d, s);
            return;
        case 0x3F:
            RRR(0x6EA06400u, d, d, s);
            return;
        case 0x40:
            RRR(0x4EA09C00u, d, d, s);
            return;
        case 0xDB:
            RR(0x4E287800u, d, s); // aesimc
            return;
        case 0xDC:
        case 0xDD:
        case 0xDE:
        case 0xDF: { // x86 xors the round key last, ARM first: AESE/AESD with a zero key, then the xor
            bool dec = opc >= 0xDE, last = opc & 1;
            int tmp = (s == d) ? V_S1 : d;
            if (tmp != d)
                vmov(tmp, d);
            E(0x4F00E400u | V_S0); // movi v24.16b, #0
            RR(dec ? 0x4E285800u : 0x4E284800u, tmp, V_S0);
            if (!last)
                RR(dec ? 0x4E287800u : 0x4E286800u, tmp, tmp);
            RRR(0x6E201C00u, d, tmp, s);
            return;
        }
    }
    svc(SVC_UD);
}

static bool aes_is_sse_xor(const Insn *in) {
    return in->op == OP_SSE && in->sub == 0 &&
           ((in->opc == 0xEF && in->pfx == 0x66) || (in->opc == 0x57 && (in->pfx == 0 || in->pfx == 0x66)));
}

static bool aes_is_op(const Insn *in, bool *dec, bool *last) {
    if (in->op != OP_SSE || in->sub != 3 || in->pfx != 0x66)
        return false;
    if (in->opc < 0xDC || in->opc > 0xDF)
        return false;
    *dec = in->opc >= 0xDE;
    *last = (in->opc & 1) != 0;
    return true;
}

static bool aes_simple_key_op(const Insn *in, int *mem_base) {
    if (in->rm_reg)
        return true;
    if (in->addr16 || (!tr_compat && in->addr32) || in->no_base || !in->no_index || in->riprel || in->seg != 0)
        return false;
    if (in->disp & 15)
        return false;
    if (*mem_base < 0)
        *mem_base = in->base;
    else if (*mem_base != in->base)
        return false;
    return true;
}

static bool aes_has_branch_into(const Insn *list, int count, u64 lo_rip, u64 hi_rip) {
    for (int i = 0; i < count; i++) {
        const Insn *b = &list[i];
        if (b->op == OP_JCC || b->op == OP_JMP || b->op == OP_JRCXZ) {
            if (b->target >= lo_rip && b->target <= hi_rip)
                return true;
        }
    }
    return false;
}

static int aes_find_or_add_disp(i64 *uniq_disp, int *n_mem, i64 disp) {
    for (int i = 0; i < *n_mem; i++) {
        if (uniq_disp[i] == disp)
            return i;
    }
    if (*n_mem >= 16)
        return -1;
    int slot = (*n_mem)++;
    uniq_disp[slot] = disp;
    return slot;
}

static int try_aes_chain_k(const Insn *list, int start_idx, int count, int k, u32 **done_branch) {
    if (start_idx + 2 * k > count)
        return 0;
    u8 dst[8];
    u32 dst_mask = 0;
    int mem_base = -1;
    i64 min_disp = 0, max_disp = 0;
    bool has_mem = false;
    // Only allow memory operands in the chain when round 0 lane 0 itself accesses
    // memory; otherwise a fault on a later round would report RIP at the reg-key
    // pxor before pxor updated dst[0].
    bool allow_mem = !list[start_idx].rm_reg;
    i64 uniq_disp[16];
    int n_mem = 0;
    int mem_slot[16][8];
    const Insn *chain[16][8];

    for (int j = 0; j < k; j++) {
        const Insn *in = &list[start_idx + j];
        if (!aes_is_sse_xor(in) || !aes_simple_key_op(in, &mem_base))
            return 0;
        if (!allow_mem && !in->rm_reg)
            return 0;
        u32 bit = 1u << in->reg;
        if (dst_mask & bit)
            return 0;
        dst_mask |= bit;
        dst[j] = in->reg;
        chain[0][j] = in;
        if (!in->rm_reg) {
            int slot = aes_find_or_add_disp(uniq_disp, &n_mem, in->disp);
            if (slot < 0)
                return 0;
            mem_slot[0][j] = slot;
            if (!has_mem) {
                min_disp = max_disp = in->disp;
                has_mem = true;
            } else {
                if (in->disp < min_disp) min_disp = in->disp;
                if (in->disp > max_disp) max_disp = in->disp;
            }
            if (max_disp - min_disp > 4080)
                return 0;
        }
    }
    for (int j = 0; j < k; j++) {
        if (chain[0][j]->rm_reg && (dst_mask & (1u << chain[0][j]->rm)))
            return 0;
    }

    int rounds = 0;
    bool chain_dec = false, final_last = false;
    for (int r = 0; r < 15; r++) {
        int base_idx = start_idx + (r + 1) * k;
        if (base_idx + k > count)
            break;
        bool r_dec = false, r_last = false, ok = true;
        int cand_mem_base = mem_base;
        i64 cand_min = min_disp, cand_max = max_disp;
        bool cand_has_mem = has_mem;
        i64 cand_uniq[16];
        int cand_n_mem = n_mem;
        for (int m = 0; m < n_mem; m++)
            cand_uniq[m] = uniq_disp[m];
        for (int j = 0; j < k; j++) {
            const Insn *in = &list[base_idx + j];
            bool d = false, l = false;
            if (!aes_is_op(in, &d, &l) || in->reg != dst[j] || !aes_simple_key_op(in, &cand_mem_base)) {
                ok = false;
                break;
            }
            if (!allow_mem && !in->rm_reg) {
                ok = false;
                break;
            }
            if (in->rm_reg && (dst_mask & (1u << in->rm))) {
                ok = false;
                break;
            }
            if (j == 0) {
                if (r == 0)
                    chain_dec = d;
                else if (d != chain_dec) {
                    ok = false;
                    break;
                }
                r_dec = d;
                r_last = l;
            } else if (d != r_dec || l != r_last) {
                ok = false;
                break;
            }
            if (!in->rm_reg) {
                int slot = aes_find_or_add_disp(cand_uniq, &cand_n_mem, in->disp);
                if (slot < 0) {
                    ok = false;
                    break;
                }
                mem_slot[r + 1][j] = slot;
                if (!cand_has_mem) {
                    cand_min = cand_max = in->disp;
                    cand_has_mem = true;
                } else {
                    if (in->disp < cand_min) cand_min = in->disp;
                    if (in->disp > cand_max) cand_max = in->disp;
                }
            }
            chain[r + 1][j] = in;
        }
        if (!ok)
            break;
        if (cand_has_mem && (cand_max - cand_min) > 4080)
            break;
        mem_base = cand_mem_base;
        min_disp = cand_min;
        max_disp = cand_max;
        has_mem = cand_has_mem;
        n_mem = cand_n_mem;
        for (int m = 0; m < n_mem; m++)
            uniq_disp[m] = cand_uniq[m];
        rounds = r + 1;
        final_last = r_last;
        if (final_last)
            break;
    }
    if (rounds == 0)
        return 0;

    int total = (rounds + 1) * k;
    if (aes_has_branch_into(list, count, list[start_idx + 1].rip, list[start_idx + total - 1].rip))
        return 0;

    _Static_assert(V_S0 >= V_YMM_HI + YMM_PINNED && V_S0 + 7 <= 31,
                   "AES chain scratch pool must stay above pinned YMM upper halves");

    // Trigger #NM before touching alignment or guest registers when CR0.TS is set.
    E(0x6E201C00u | (u32)V_S0 << 16 | (u32)V_S0 << 5 | (u32)V_S0);
    u32 *slow_br = NULL;
    // Free NEON scratch pool is v24..v31 (8 regs, keeping v16..v23 / V_YMM_HI untouched).
    // Chains with <= 8 distinct memory round keys stay entirely in v24..v31; longer chains
    // (e.g. AES-128/256 with 11/15 keys) keep slots 0..6 in v24..v30 and spill slots 7..15
    // into per-vCPU EngineCtx.aes_key_scratch while still preloading every guest key before
    // mutating any dst[j].
    int reg_cap = (n_mem <= 8) ? n_mem : 7;
    if (has_mem) {
        // Run the fused path only when all referenced key addresses lie on the
        // same 4 KiB page (and within 32-bit range in compat mode) as chain[0][0].
        // Cross-page key schedules fall through to per-instruction emission so
        // every fault reports exact RIP, CR2, and intermediate XMM state.
        bool need_guard = (min_disp != max_disp) || (tr_compat && min_disp != 0);
        if (need_guard) {
            int a_reg = mem_base;
            if (min_disp != 0) {
                if (min_disp > 0 && min_disp < 4096) {
                    add_imm(1, 0, 0, S0, mem_base, (u32)min_disp);
                } else if (min_disp < 0 && -min_disp < 4096) {
                    add_imm(1, 1, 0, S0, mem_base, (u32)(-min_disp));
                } else {
                    movimm(S4, (u64)min_disp);
                    add_reg(1, 0, 0, S0, mem_base, S4, 0);
                }
                a_reg = S0;
            }
            if (min_disp != max_disp) {
                add_imm(1, 0, 0, S1, a_reg, (u32)(max_disp - min_disp));
                logic_reg(1, 2, 0, S1, a_reg, S1);
                lsr_imm(1, S1, S1, 12);
                if (tr_compat)
                    logic_sh(1, 1, 0, S1, S1, a_reg, 1, 32);
            } else {
                lsr_imm(1, S1, a_reg, 32);
            }
            slow_br = tr_cc;
            cbz(1, 1, S1, 0);
        }
        // Safe because chain[0][0] itself is a 16-byte aligned [mem_base + disp0] operand.
        align16(mem_base);
        // Preload every distinct referenced round key before mutating any dst[j],
        // loading chain[0][0]'s address (uniq_disp[0]) first:
        //   - Unmapped page faults immediately at chain[0][0] with exact RIP & CR2.
        //   - Never touches unreferenced intermediate pages.
        //   - Concurrent SMP unmap between loads leaves dst[0..k-1] untouched so
        //     restarting at chain[0][0] after #PF cannot corrupt partial rounds.
        for (int m = 0; m < reg_cap; m++)
            vldst(4, true, V_S0 + m, (Addr){.base = mem_base, .imm = uniq_disp[m]});
        for (int m = reg_cap; m < n_mem; m++) {
            vldst(4, true, V_S0 + 7, (Addr){.base = mem_base, .imm = uniq_disp[m]});
            vldst(4, false, V_S0 + 7, (Addr){
                .base = CTX,
                .imm = (i64)__builtin_offsetof(EngineCtx, aes_key_scratch) + (m - 7) * 16
            });
        }
    }

    int loaded_spill = -1;
    for (int r = 0; r < rounds; r++) {
        for (int j = 0; j < k; j++) {
            int kr;
            if (chain[r][j]->rm_reg) {
                kr = chain[r][j]->rm;
            } else {
                int slot = mem_slot[r][j];
                if (slot < reg_cap) {
                    kr = V_S0 + slot;
                } else {
                    if (loaded_spill != slot) {
                        vldst(4, true, V_S0 + 7, (Addr){
                            .base = CTX,
                            .imm = (i64)__builtin_offsetof(EngineCtx, aes_key_scratch) + (slot - 7) * 16
                        });
                        loaded_spill = slot;
                    }
                    kr = V_S0 + 7;
                }
            }
            RR(chain_dec ? 0x4E285800u : 0x4E284800u, dst[j], kr);
            if (!(r == rounds - 1 && final_last))
                RR(chain_dec ? 0x4E287800u : 0x4E286800u, dst[j], dst[j]);
        }
    }
    for (int j = 0; j < k; j++) {
        int kr;
        if (chain[rounds][j]->rm_reg) {
            kr = chain[rounds][j]->rm;
        } else {
            int slot = mem_slot[rounds][j];
            if (slot < reg_cap) {
                kr = V_S0 + slot;
            } else {
                if (loaded_spill != slot) {
                    vldst(4, true, V_S0 + 7, (Addr){
                        .base = CTX,
                        .imm = (i64)__builtin_offsetof(EngineCtx, aes_key_scratch) + (slot - 7) * 16
                    });
                    loaded_spill = slot;
                }
                kr = V_S0 + 7;
            }
        }
        RRR(0x6E201C00u, dst[j], dst[j], kr);
    }
    if (slow_br) {
        *done_branch = tr_cc;
        b_rel(0);
        *slow_br |= ((u32)(tr_cc - slow_br) & 0x7ffffu) << 5;
    }
    return total;
}

static int try_aes_reg_chain_k(const Insn *list, int start_idx, int count, int k) {
    if (start_idx + 2 * k > count)
        return 0;
    u8 dst[4];
    u32 dst_mask = 0;
    const Insn *chain[15][4];
    bool round_last[15];
    bool chain_dec = false;

    for (int j = 0; j < k; j++) {
        const Insn *in = &list[start_idx + j];
        bool d = false, l = false;
        if (!aes_is_op(in, &d, &l) || !in->rm_reg)
            return 0;
        u32 bit = 1u << in->reg;
        if (dst_mask & bit)
            return 0;
        if (j == 0) {
            chain_dec = d;
            round_last[0] = l;
        } else if (d != chain_dec || l != round_last[0]) {
            return 0;
        }
        dst_mask |= bit;
        dst[j] = in->reg;
        chain[0][j] = in;
    }
    for (int j = 0; j < k; j++) {
        if (dst_mask & (1u << chain[0][j]->rm))
            return 0;
    }

    int rounds = 1;
    for (int r = 1; r < 15 && !round_last[r - 1]; r++) {
        int base_idx = start_idx + r * k;
        if (base_idx + k > count)
            break;
        bool r_last = false, ok = true;
        for (int j = 0; j < k; j++) {
            const Insn *in = &list[base_idx + j];
            bool d = false, l = false;
            if (!aes_is_op(in, &d, &l) || !in->rm_reg || d != chain_dec ||
                in->reg != dst[j] || (dst_mask & (1u << in->rm))) {
                ok = false;
                break;
            }
            if (j == 0)
                r_last = l;
            else if (l != r_last) {
                ok = false;
                break;
            }
            chain[r][j] = in;
        }
        if (!ok)
            break;
        round_last[r] = r_last;
        rounds = r + 1;
    }
    if (rounds < 2)
        return 0;

    int total = rounds * k;
    if (aes_has_branch_into(list, count, list[start_idx + 1].rip, list[start_idx + total - 1].rip))
        return 0;

    // Zero V_S0 once (also traps #NM if CR0.TS=1 before mutating dst[]).
    E(0x6E201C00u | (u32)V_S0 << 16 | (u32)V_S0 << 5 | (u32)V_S0);
    for (int j = 0; j < k; j++) {
        RR(chain_dec ? 0x4E285800u : 0x4E284800u, dst[j], V_S0);
        if (!round_last[0])
            RR(chain_dec ? 0x4E287800u : 0x4E286800u, dst[j], dst[j]);
    }
    for (int r = 1; r < rounds; r++) {
        for (int j = 0; j < k; j++) {
            RR(chain_dec ? 0x4E285800u : 0x4E284800u, dst[j], chain[r - 1][j]->rm);
            if (!round_last[r])
                RR(chain_dec ? 0x4E287800u : 0x4E286800u, dst[j], dst[j]);
        }
    }
    for (int j = 0; j < k; j++)
        RRR(0x6E201C00u, dst[j], dst[j], chain[rounds - 1][j]->rm);
    return total;
}

int emit_aes_chain(const Insn *list, int start_idx, int count, u32 **done_branch) {
    *done_branch = NULL;
    if (aes_is_sse_xor(&list[start_idx])) {
        int max_k = 0;
        u32 seen_dst = 0;
        while (max_k < 8 && start_idx + max_k < count) {
            const Insn *in = &list[start_idx + max_k];
            if (!aes_is_sse_xor(in))
                break;
            u32 bit = 1u << in->reg;
            if (seen_dst & bit)
                break;
            seen_dst |= bit;
            max_k++;
        }
        if (max_k > 1) {
            int n = try_aes_chain_k(list, start_idx, count, max_k, done_branch);
            if (n > 0)
                return n;
        }
        int n1 = try_aes_chain_k(list, start_idx, count, 1, done_branch);
        return n1;
    }
    bool d = false, l = false;
    if (!aes_is_op(&list[start_idx], &d, &l) || !list[start_idx].rm_reg)
        return 0;
    int max_k = 0;
    u32 seen_dst = 0;
    while (max_k < 4 && start_idx + max_k < count) {
        const Insn *in = &list[start_idx + max_k];
        bool d2 = false, l2 = false;
        if (!aes_is_op(in, &d2, &l2) || !in->rm_reg || d2 != d || l2 != l)
            break;
        u32 bit = 1u << in->reg;
        if (seen_dst & bit)
            break;
        seen_dst |= bit;
        max_k++;
    }
    if (max_k > 1) {
        int n = try_aes_reg_chain_k(list, start_idx, count, max_k);
        if (n > 0)
            return n;
    }
    int n1 = try_aes_reg_chain_k(list, start_idx, count, 1);
    return n1;
}

extern _Thread_local bool tr_x87_resident;
extern _Thread_local bool tr_avx_active;

static _Thread_local bool sse_mmx_reset_wired = false;
static _Thread_local bool sse_mmx_entered = false;
static _Thread_local bool sse_mmx_res_mode = false;
static _Thread_local u8 sse_mmx_exp_written = 0;
static _Thread_local u8 sse_mmx_reg_valid = 0;

static inline void sse_mmx_seq_break(void) {
    sse_mmx_entered = false;
    sse_mmx_exp_written = 0;
    sse_mmx_reg_valid = 0;
}

void sse_mmx_cache_reset(void) {
    sse_mmx_reset_wired = true;
    sse_mmx_seq_break();
}

// MMX: the operands in vectors whose upper halves are zero, the xmm form of the operation on those, and the low half written back. Every
// path touches NEON first, so CR0.TS gives #NM as it does for SSE. Like TCG this raises no #MF for a pending x87 exception.
static void mm_ldst(bool load, int v, int mm) {
    if (load && tr_x87_resident && tr_x87_mode != X87_MODE_FAST) {
        // Flush resident x87 double cache only if slot `mm` is currently live in d(8+mm).
        u32 *no_flush = tr_cc;
        tbz(0, 9, mm, 0);
        movimm(S0, 3);
        svc(SVC_AVX_MODE);
        *no_flush |= ((u32)(tr_cc - no_flush) & 0x3fffu) << 5;
    }
    Addr a = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, mm) + mm * 8};
    vldst(3, load, v, a);
    if (load)
        return;
    // An MMX write leaves the register reading as a NaN to x87 code, whatever it held.
    Addr e = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, fp_exp) + mm * 2};
    movimm(S1, 0xFFFF);
    ldst(0, 2, S1, e);
}
static void mmx_nonres_ensure_flushed(void) {
    if (tr_x87_mode == X87_MODE_FAST)
        return;
    // Flush all dirty non-resident lazy fp_d[] slots to physical mm[]/fp_exp[] before
    // any MMX read/write or mmx_enter()/mmx_emms() clears fp_d_valid.
    ldst(1, 8, S1, (Addr){.base = CTX, .imm = __builtin_offsetof(EngineCtx, fp_d_valid)});
    u32 *no_flush = tr_cc;
    cbz(0, 1, S1, 0);
    movimm(S0, 3);
    svc(SVC_AVX_MODE);
    patch_cb(no_flush, tr_cc);
}
// TOP cleared and every tag valid; emms empties every tag and leaves TOP.
static void mmx_enter(void) {
    ldst(0, 8, XZR, (Addr){.base = CTX, .imm = __builtin_offsetof(EngineCtx, fp_d_valid)});
    if (tr_x87_mode == X87_MODE_FAST) {
        Addr guard = {.base = CTX, .imm = CTX_X87_FAST_OFFSET};
        ldst(1, 2, S1, guard);
        logic_imm(0, 0, S1, S1, 0x7FFF);
        ldst(0, 2, S1, guard);
    }
    Addr a = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, fp_top)};
    movimm(S1, 0xFF00);
    ldst(0, 2, S1, a);
    if (tr_x87_resident) {
        bfi(0, 8, S1, 0, 16);
        logic_imm(0, 0, 9, 9, 0xFFFFFF00ULL);
    }
}
static void mmx_emms(void) {
    if (tr_x87_mode == X87_MODE_FAST) {
        Addr guard = {.base = CTX, .imm = CTX_X87_FAST_OFFSET};
        ldst(1, 2, S1, guard);
        ubfx(0, S4, S1, 9, 1);
        bfi(0, S1, S4, 15, 1);
        ldst(0, 2, S1, guard);
    }
    ldst(0, 8, XZR, (Addr){.base = CTX, .imm = __builtin_offsetof(EngineCtx, fp_d_valid)});
    Addr a = {.base = CTX, .imm = __builtin_offsetof(EngineCtx, fp_tags)};
    ldst(0, 1, XZR, a);
    if (tr_x87_resident) {
        logic_imm(0, 0, 9, 9, 0xFFFFFF00ULL);
        logic_imm(0, 0, 8, 8, 0xFFFF00FFULL);
    }
}

// Resident 32-bit helpers: Monitor/vectors.s syncs w8/w9 <-> ctx on every trap/exit, so hot MMX loops avoid ctx->fp_top/fp_d_valid writes
// and collapse x87 flush + tag checks into one guard.
static void mmx_res_ensure_flushed(void) {
    if (tr_x87_mode == X87_MODE_FAST)
        return;
    logic_imm(0, 0, S1, 9, 0xFF);
    u32 *no_flush = tr_cc;
    cbz(0, 0, S1, 0);
    movimm(S0, 3);
    svc(SVC_AVX_MODE);
    patch_cb(no_flush, tr_cc);
}

static void mmx_ensure_flushed(void) {
    if (tr_x87_resident)
        mmx_res_ensure_flushed();
    else
        mmx_nonres_ensure_flushed();
}

static void mmx_res_ensure_entered_post(void) {
    // Only called when !entered_here (after flush + memop succeeded); branchless 2-insn commit is faster than test+cbz.
    movimm(S1, 0xFF00);
    bfi(0, 8, S1, 0, 16);
    if (tr_x87_mode == X87_MODE_FAST)
        logic_imm(0, 0, 9, 9, 0xFFFFFF00ULL);
}

static void mmx_res_prepare_reg_only(void) {
    if (tr_x87_mode == X87_MODE_FAST) {
        E(0x4F00E400u | 28); // take #NM before modifying w8/w9
        mmx_res_ensure_entered_post();
        return;
    }
    ubfx(0, S0, 8, 0, 16);
    logic_imm(0, 2, S0, S0, 0xFF00);
    logic_imm(0, 0, S1, 9, 0xFF);
    logic_reg(0, 1, 0, S0, S0, S1);
    u32 *fast = tr_cc;
    cbz(0, 0, S0, 0);
    E(0x4F00E400u | 28); // trigger #NM before mutating w8/w9
    u32 *no_svc = tr_cc;
    cbz(0, 0, S1, 0);
    movimm(S0, 3);
    svc(SVC_AVX_MODE);
    patch_cb(no_svc, tr_cc);
    movimm(S1, 0xFF00);
    bfi(0, 8, S1, 0, 16);
    patch_cb(fast, tr_cc);
}

static void mmx_res_load_v(int v, int mm, bool allow_vcache, bool need_zero_hi) {
    if (allow_vcache && (sse_mmx_reg_valid & (1u << mm))) {
        int cached = 16 + mm;
        if (v != cached || need_zero_hi)
            E(0x1E604000u | (u32)cached << 5 | (u32)v); // fmov d_v, d_cached (zeroes [127:64])
        return;
    }
    Addr a = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, mm) + mm * 8};
    vldst(3, true, v, a);
    if (allow_vcache && v == 16 + mm)
        sse_mmx_reg_valid |= (u8)(1u << mm);
}

static void mmx_res_store_v(int v, int mm, bool allow_vcache, bool track_exp) {
    Addr a = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, mm) + mm * 8};
    vldst(3, false, v, a);
    if (allow_vcache) {
        int cached = 16 + mm;
        if (v != cached)
            E(0x1E604000u | (u32)v << 5 | (u32)cached);
        sse_mmx_reg_valid |= (u8)(1u << mm);
    }
    if (!track_exp || !(sse_mmx_exp_written & (1u << mm))) {
        Addr e = {.base = CTX, .imm = (i64)__builtin_offsetof(EngineCtx, fp_exp) + mm * 2};
        movimm(S1, 0xFFFF);
        ldst(0, 2, S1, e);
        if (track_exp)
            sse_mmx_exp_written |= (u8)(1u << mm);
    }
}

// Returns 1 if (reg == rm) always produces all-zero, 2 if all-ones, 0 otherwise.
static inline int sse_same_reg_const(int opc) {
    if (opc == 0xEF || opc == 0xDF || opc == 0x55 || opc == 0x57 ||
        (opc >= 0xF8 && opc <= 0xFB) || (opc >= 0x64 && opc <= 0x66))
        return 1;
    if (opc >= 0x74 && opc <= 0x76)
        return 2;
    return 0;
}

static void emit_sse_core(const Insn *in, int live);
// MASKMOVDQU / VMASKMOVDQU (16 bytes) and MASKMOVQ (8 bytes): conditional byte stores to [RDI/EDI], zero flag clobber.
static void emit_maskmov_bytes(const Insn *in, int src_v, int mask_v, bool is_128) {
    tr_ad_cache_forget();
    if (in->addr16)
        ubfx(0, AD, 7, 0, 16);
    else
        mov_reg(in->addr32 ? 0 : 1, AD, 7); // RDI or zero-extended EDI
    if (in->seg)
        add_reg(1, 0, 0, AD, AD, in->seg == 1 ? R_FS : R_GS, 0);
    for (int h = 0; h < (is_128 ? 2 : 1); h++) {
        umov_d(S0, mask_v, h);
        umov_d(S1, src_v, h);
        movimm(S2, 8);
        u32 *loop = tr_cc;
        tbz(0, S0, 7, 2);
        E(0x39000000u | (u32)AD << 5 | S1); // strb w17, [x20]
        add_imm(1, 0, 0, AD, AD, 1);
        lsr_imm(1, S0, S0, 8);
        lsr_imm(1, S1, S1, 8);
        add_imm(0, 1, 0, S2, S2, 1);
        cbz(1, 0, S2, (int)(loop - tr_cc));
    }
}

static void emit_mmx_ssse3(const Insn *in) {
    enum { A = 28, B = 29 };
    int opc = in->opc, dm = in->reg & 7, sm = in->rm & 7;
    sse_mmx_seq_break();
    if (tr_x87_resident)
        mmx_res_ensure_flushed();
    else
        mmx_nonres_ensure_flushed();
    mm_ldst(true, A, dm);
    if (in->rm_reg)
        mm_ldst(true, B, sm);
    else
        vldst(3, true, B, addr_prepare(in, 8));
    if (in->sub == 2) {
        int n = (int)(in->imm & 0xff);
        if (n >= 16) {
            E(0x6E201C00u | A << 16 | A << 5 | A);
        } else if (n == 0) {
            vmov(A, B);
        } else {
            ins_elem(B, 1, A, 0, 8);
            E(0x6E201C00u | V_S0 << 16 | V_S0 << 5 | V_S0);
            E(0x6E000000u | V_S0 << 16 | (u32)n << 11 | B << 5 | A);
        }
    } else if (opc == 0x00) {
        E(0x4F04E400u | 7 << 5 | V_S0); // movi v24.16b, #0x87: bit 7 clears, bits 2:0 select mm1 byte
        E(0x4E201C00u | V_S0 << 16 | B << 5 | B);
        E(0x4E000000u | B << 16 | A << 5 | A);
    } else {
        Insn t = *in;
        t.pfx = 0x66;
        t.reg = A;
        t.rm_reg = true;
        if (opc == 0x01 || opc == 0x02 || opc == 0x03 || opc == 0x05 || opc == 0x06 || opc == 0x07) {
            ins_elem(A, 1, B, 0, 8);
            t.rm = A;
        } else {
            t.rm = B;
        }
        emit_ssse3(&t);
    }
    mm_ldst(false, A, dm);
    mmx_enter();
}

static void emit_mmx(const Insn *in, int live) {
    enum { A = 28, B = 29 }; // the operations use v24-v27 and V_MEM
    int opc = in->opc, dm = in->reg & 7, sm = in->rm & 7, write = dm;
    Insn t = *in;
    t.pfx = 0x66;

    if (opc == 0x77) {
        if (tr_x87_resident) {
            E(0x4F00E400u | A);
            logic_imm(0, 0, 9, 9, 0xFFFFFF00ULL);
            logic_imm(0, 0, 8, 8, 0xFFFF00FFULL);
        } else {
            mmx_nonres_ensure_flushed();
            mm_ldst(true, A, 0);
            mmx_emms();
        }
        sse_mmx_seq_break();
        return;
    }
    if (opc == 0xF7) {
        if (!in->rm_reg) {
            svc(SVC_UD);
            return;
        }
        if (tr_x87_resident)
            mmx_res_ensure_flushed();
        else
            mmx_nonres_ensure_flushed();
        mm_ldst(true, A, dm);
        mm_ldst(true, B, sm);
        emit_maskmov_bytes(in, A, B, false);
        mmx_enter();
        sse_mmx_seq_break();
        return;
    }
    if (opc == 0x6C || opc == 0x6D || opc == 0xD6 || opc == 0xF0 ||
        ((opc == 0xC5 || opc == 0xD7) && !in->rm_reg) ||
        (opc == 0xE7 && in->rm_reg)) {
        svc(SVC_UD);
        sse_mmx_seq_break();
        return;
    }
    if (opc == 0x71 || opc == 0x72 || opc == 0x73) {
        int sub = in->reg & 7;
        int kind = sub == 6 ? 0 : sub == 2 ? 1 : sub == 4 && opc != 0x73 ? 2 : -1;
        if (kind < 0) {
            svc(SVC_UD);
            sse_mmx_seq_break();
            return;
        }
    }

    if (tr_x87_resident) {
        // Keep sse_mmx_entered, fp_exp tracking, and d16..d23 read cache warm across interleaved
        // integer ALU/addr/mov/branch-fallthrough instructions; cleared at targets/calls/x87/SSE/EMMS.
        bool seq_ok = sse_mmx_reset_wired && sse_mmx_entered && sse_mmx_res_mode;
        if (!seq_ok) {
            sse_mmx_entered = false;
            sse_mmx_exp_written = 0;
            sse_mmx_reg_valid = 0;
        }
        bool allow_vcache = sse_mmx_reset_wired && !tr_avx_active;
        bool track_exp = sse_mmx_reset_wired;
        bool entered_here = sse_mmx_entered;
        bool wrote_mm = true;

        if (!entered_here) {
            if (in->rm_reg) {
                mmx_res_prepare_reg_only();
                entered_here = true;
            } else {
                mmx_res_ensure_flushed();
            }
        }

        switch (opc) {
            case 0x6E: {
                int dst_v = allow_vcache ? 16 + dm : A;
                t.reg = (u8)dst_v;
                emit_sse_core(&t, live);
                mmx_res_store_v(dst_v, dm, allow_vcache, track_exp);
                if (!entered_here)
                    mmx_res_ensure_entered_post();
                break;
            }
            case 0x7E: {
                int src_v = allow_vcache ? 16 + dm : A;
                mmx_res_load_v(src_v, dm, allow_vcache, false);
                t.reg = (u8)src_v;
                emit_sse_core(&t, live);
                if (!entered_here)
                    mmx_res_ensure_entered_post();
                wrote_mm = false;
                break;
            }
            case 0x6F: {
                int dst_v = allow_vcache ? 16 + dm : A;
                if (in->rm_reg) {
                    if (dm != sm || !(allow_vcache && (sse_mmx_reg_valid & (1u << dm)) &&
                                      (!track_exp || (sse_mmx_exp_written & (1u << dm))))) {
                        int src_v = allow_vcache ? 16 + sm : A;
                        mmx_res_load_v(src_v, sm, allow_vcache, false);
                        mmx_res_store_v(src_v, dm, allow_vcache, track_exp);
                    }
                } else {
                    vldst(3, true, dst_v, addr_prepare(in, 8));
                    mmx_res_store_v(dst_v, dm, allow_vcache, track_exp);
                    if (!entered_here)
                        mmx_res_ensure_entered_post();
                }
                break;
            }
            case 0xE7:
            case 0x7F: {
                if (in->rm_reg) {
                    if (dm != sm || !(allow_vcache && (sse_mmx_reg_valid & (1u << dm)) &&
                                      (!track_exp || (sse_mmx_exp_written & (1u << dm))))) {
                        int src_v = allow_vcache ? 16 + dm : A;
                        mmx_res_load_v(src_v, dm, allow_vcache, false);
                        mmx_res_store_v(src_v, sm, allow_vcache, track_exp);
                    }
                } else {
                    Addr a = addr_prepare(in, 8);
                    int src_v = allow_vcache ? 16 + dm : A;
                    mmx_res_load_v(src_v, dm, allow_vcache, false);
                    vldst(3, false, src_v, a);
                    if (!entered_here)
                        mmx_res_ensure_entered_post();
                    wrote_mm = false;
                }
                break;
            }
            case 0x71:
            case 0x72:
            case 0x73: {
                int dst_v = allow_vcache ? 16 + sm : A;
                mmx_res_load_v(dst_v, sm, allow_vcache, false);
                t.rm = (u8)dst_v;
                emit_sse_core(&t, live);
                mmx_res_store_v(dst_v, sm, allow_vcache, track_exp);
                break;
            }
            case 0xC4: {
                int dst_v = allow_vcache ? 16 + dm : A;
                mmx_res_load_v(dst_v, dm, allow_vcache, false);
                t.reg = (u8)dst_v;
                t.imm &= 3;
                emit_sse_core(&t, live);
                mmx_res_store_v(dst_v, dm, allow_vcache, track_exp);
                if (!entered_here)
                    mmx_res_ensure_entered_post();
                break;
            }
            case 0xC5: {
                int src_v = allow_vcache ? 16 + sm : B;
                mmx_res_load_v(src_v, sm, allow_vcache, false);
                t.rm = (u8)src_v;
                t.imm &= 3;
                emit_sse_core(&t, live);
                wrote_mm = false;
                break;
            }
            case 0xD7: {
                mmx_res_load_v(B, sm, allow_vcache, true);
                t.rm = B;
                emit_sse_core(&t, live);
                wrote_mm = false;
                break;
            }
            default: {
                bool is_punpckh = (opc >= 0x68 && opc <= 0x6A);
                bool is_pack = (opc == 0x63 || opc == 0x67 || opc == 0x6B);
                bool is_var_shift = (opc == 0xD1 || opc == 0xD2 || opc == 0xD3 ||
                                     opc == 0xE1 || opc == 0xE2 ||
                                     opc == 0xF1 || opc == 0xF2 || opc == 0xF3);
                if (is_punpckh || is_pack) {
                    int b_reg = B;
                    if (in->rm_reg) {
                        mmx_res_load_v(B, sm, allow_vcache, false);
                    } else {
                        vldst(3, true, B, addr_prepare(in, 8));
                    }
                    mmx_res_load_v(A, dm, allow_vcache, false);
                    t.reg = A;
                    t.rm = (u8)b_reg;
                    t.rm_reg = true;
                    if (is_punpckh) {
                        E(0x7F600400u | A << 5 | A);
                        E(0x7F600400u | b_reg << 5 | b_reg);
                        t.opc = opc - 8;
                    } else {
                        ins_elem(A, 1, b_reg, 0, 8);
                    }
                    emit_sse_core(&t, live);
                    mmx_res_store_v(A, write, allow_vcache, track_exp);
                } else {
                    int ckind = (in->rm_reg && dm == sm) ? sse_same_reg_const(opc) : 0;
                    int a_reg = allow_vcache ? 16 + dm : A;
                    if (ckind != 0) {
                        E((ckind == 1 ? 0x0F00E400u : 0x0F07E7E0u) | (u32)a_reg); // movi vd.8b, #0 / #0xff
                        mmx_res_store_v(a_reg, write, allow_vcache, track_exp);
                    } else {
                        int b_reg;
                        if (in->rm_reg) {
                            if (is_var_shift) {
                                mmx_res_load_v(B, sm, allow_vcache, true);
                                b_reg = B;
                            } else if (allow_vcache) {
                                b_reg = 16 + sm;
                                mmx_res_load_v(b_reg, sm, true, false);
                            } else {
                                mmx_res_load_v(B, sm, false, false);
                                b_reg = B;
                            }
                        } else {
                            // Low MMX unpack reads only the low 32 bits of its source.
                            int size = opc >= 0x60 && opc <= 0x62 ? 2 : 3;
                            vldst(size, true, B, addr_prepare(in, 1 << size));
                            b_reg = B;
                        }
                        mmx_res_load_v(a_reg, dm, allow_vcache, false);
                        t.reg = (u8)a_reg;
                        t.rm = (u8)b_reg;
                        t.rm_reg = true;
                        if (opc == 0x70)
                            t.pfx = 0xF2;
                        emit_sse_core(&t, live);
                        mmx_res_store_v(a_reg, write, allow_vcache, track_exp);
                    }
                }
                if (!entered_here)
                    mmx_res_ensure_entered_post();
                break;
            }
        }
        (void)wrote_mm;
        if (sse_mmx_reset_wired) {
            sse_mmx_entered = true;
            sse_mmx_res_mode = true;
        }
        return;
    }

    mmx_nonres_ensure_flushed();

    switch (opc) {
        case 0x6E:
            t.reg = A;
            emit_sse_core(&t, live);
            break;
        case 0x7E:
            mm_ldst(true, A, dm);
            t.reg = A;
            emit_sse_core(&t, live);
            mmx_enter();
            return;
        case 0x6F:
            if (in->rm_reg)
                mm_ldst(true, A, sm);
            else
                vldst(3, true, A, addr_prepare(in, 8));
            break;
        case 0xE7:
        case 0x7F:
            mm_ldst(true, A, dm);
            if (in->rm_reg) {
                mm_ldst(false, A, sm);
            } else {
                vldst(3, false, A, addr_prepare(in, 8));
            }
            mmx_enter();
            return;
        case 0x71:
        case 0x72:
        case 0x73:
            mm_ldst(true, A, sm);
            t.rm = A;
            emit_sse_core(&t, live);
            write = sm;
            break;
        case 0xC4:
            mm_ldst(true, A, dm);
            t.reg = A;
            t.imm &= 3;
            emit_sse_core(&t, live);
            break;
        case 0xC5:
        case 0xD7:
            mm_ldst(true, B, sm);
            t.rm = B;
            t.imm &= 3;
            emit_sse_core(&t, live); // the destination is a general register
            mmx_enter();
            return;
        default: { // two operands, the second register or memory
            mm_ldst(true, A, dm);
            if (in->rm_reg)
                mm_ldst(true, B, sm);
            else {
                // Low MMX unpack reads only the low 32 bits of its source.
                int size = opc >= 0x60 && opc <= 0x62 ? 2 : 3;
                vldst(size, true, B, addr_prepare(in, 1 << size));
            }
            t.reg = A;
            t.rm = B;
            t.rm_reg = true;
            if (opc == 0x70) {
                t.pfx = 0xF2; // pshuflw treats the low half as pshufw does
            } else if (opc >= 0x68 && opc <= 0x6A) { // the 64-bit "high half" is what punpckl takes after a shift
                E(0x7F600400u | A << 5 | A);
                E(0x7F600400u | B << 5 | B);
                t.opc = opc - 8;
            } else if (opc == 0x63 || opc == 0x67 || opc == 0x6B) { // the xmm form packs each register apart: pack them as one
                ins_elem(A, 1, B, 0, 8);
            }
            emit_sse_core(&t, live);
        }
    }
    mm_ldst(false, A, write);
    mmx_enter();
}

void emit_sse(const Insn *in, int live) {
    if (tr_is_fp_trap()) {
        sse_mmx_seq_break();
        svc(SVC_SIMD_TRAP);
        return;
    }
    bool intop = in->op == OP_SSE && in->sub == 0 &&
                 ((in->opc >= 0x60 && in->opc <= 0x76) || (in->opc >= 0xD1 && in->opc <= 0xFE && in->opc != 0xE6));
    bool is_mmx = in->op == OP_SSE && in->sub == 0 && in->pfx == 0 &&
                  (intop || in->opc == 0x77 || in->opc == 0x7E || in->opc == 0x7F || in->opc == 0xC4 || in->opc == 0xC5);
    if (in->op == OP_SSE && in->pfx == 0 && (in->sub == 1 || in->sub == 2)) {
        emit_mmx_ssse3(in);
        return;
    }
    if (is_mmx) {
        emit_mmx(in, live);
        return;
    }
    sse_mmx_seq_break();
    emit_sse_core(in, live);
}

static void emit_sse_core(const Insn *in, int live) {
    int opc = in->opc, pfx = in->pfx, d = in->reg;
    if (in->op == OP_SSE && in->sub >= 3) {
        emit_sse41(in, live);
        return;
    }
    if (in->op == OP_SSE && in->sub) {
        emit_ssse3(in);
        return;
    }
    if (in->op == OP_LDMXCSR) {
        ldst(1, 4, S0, addr_prepare(in, 4));
        emit_ldmxcsr_s0();
        return;
    }
    if (in->op == OP_STMXCSR) {
        Addr a = addr_prepare(in, 4);
        // The value comes back in x16. The address is ready first, so a fault on the store is precise.
        emit_stmxcsr_s0();
        ldst(0, 4, S0, a);
        return;
    }
    // Integer vector opcodes without a 66 prefix are MMX.
    bool intop = (opc >= 0x60 && opc <= 0x76) || (opc >= 0xD1 && opc <= 0xFE && opc != 0xE6);
    if (pfx == 0 && (intop || opc == 0x77 || opc == 0x7E || opc == 0x7F || opc == 0xC4 || opc == 0xC5)) {
        emit_mmx(in, live);
        return;
    }
    if (intop && pfx != 0x66 && !(opc == 0x6F || opc == 0x70 || opc == 0xD6 || opc == 0xF0)) {
        bad(in, "unsupported prefix on an integer SSE opcode");
        return;
    }
    if (in->op == OP_SSE && in->sub == 0 && in->rm_reg && d == in->rm &&
        (intop || ((opc == 0x55 || opc == 0x57) && (pfx == 0 || pfx == 0x66)))) {
        int ckind = sse_same_reg_const(opc);
        if (ckind != 0) {
            E((ckind == 1 ? 0x6F00E400u : 0x4F07E7E0u) | (u32)d); // movi vd.2d, #0 / vd.16b, #0xff
            return;
        }
    }
    switch (opc) {
        case 0x10:
        case 0x11: {
            bool load = opc == 0x10;
            int kind = pfx == 0xF3 ? 2 : pfx == 0xF2 ? 3 : 4;
            if (in->rm_reg) {
                int rd = load ? d : in->rm, rn = load ? in->rm : d;
                if (kind == 4)
                    vmov(rd, rn);
                else
                    ins_elem(rd, 0, rn, 0, kind == 2 ? 4 : 8);
            } else if (kind == 4)
                vldst(4, load, d, addr_prepare(in, 16));
            else
                vldst(kind, load, d, addr_prepare(in, 1 << kind));
            break;
        }
        case 0x12:
        case 0x13:
            if (opc == 0x12 && pfx == 0xF3) { // movsldup
                int s = src_op(in, 4, true);
                RRR(0x4E802800u, d, s, s); // trn1 .4s
            } else if (opc == 0x12 && pfx == 0xF2) { // movddup
                int s = src_op(in, 3, false);
                E(0x4E080400u | (u32)s << 5 | d);
            } else if (pfx == 0xF3 || pfx == 0xF2) {
                svc(SVC_UD);
            } else if (in->rm_reg) {
                if (opc == 0x12 && pfx == 0)
                    ins_elem(d, 0, in->rm, 1, 8); // movhlps
                else
                    svc(SVC_UD);
            } else if (opc == 0x12) {
                vldst(3, true, V_MEM, addr_prepare(in, 8));
                ins_elem(d, 0, V_MEM, 0, 8);
            } else
                vldst(3, false, d, addr_prepare(in, 8));
            break;
        case 0x14:
        case 0x15: {
            if (pfx != 0 && pfx != 0x66) {
                svc(SVC_UD);
                break;
            }
            int s = src_op(in, 4, true);
            u32 sz = pfx == 0x66 ? 3 : 2;
            RRR((opc == 0x14 ? 0x4E003800u : 0x4E007800u) | sz << 22, d, d, s);
            break;
        }
        case 0x16:
        case 0x17:
            if (opc == 0x16 && pfx == 0xF3) { // movshdup
                int s = src_op(in, 4, true);
                RRR(0x4E806800u, d, s, s); // trn2 .4s
            } else if (pfx == 0xF3 || pfx == 0xF2) {
                svc(SVC_UD);
            } else if (in->rm_reg) {
                if (opc == 0x16 && pfx == 0)
                    ins_elem(d, 1, in->rm, 0, 8); // movlhps
                else
                    svc(SVC_UD);
            } else if (opc == 0x16) {
                vldst(3, true, V_MEM, addr_prepare(in, 8));
                ins_elem(d, 1, V_MEM, 0, 8);
            } else {
                Addr a = addr_prepare(in, 8);
                ins_elem(V_S0, 0, d, 1, 8);
                vldst(3, false, V_S0, a);
            }
            break;
        case 0x28:
        case 0x29:
            if (pfx != 0 && pfx != 0x66) {
                svc(SVC_UD);
                break;
            }
            if (in->rm_reg) {
                if (opc == 0x28)
                    vmov(d, in->rm);
                else
                    vmov(in->rm, d);
            } else
                vldst(4, opc == 0x28, d, mem16(in, true));
            break;
        case 0x2A: {
            if (pfx == 0 || pfx == 0x66) { // cvtpi2ps / cvtpi2pd (MMX/m64 -> XMM)
                if (in->rm_reg) {
                    mmx_ensure_flushed();
                    mm_ldst(true, V_S0, in->rm & 7);
                } else
                    vldst(3, true, V_S0, addr_prepare(in, 8));
                if (pfx == 0) {
                    RR(0x0E21D800u, V_S0, V_S0); // scvtf.2s
                    ins_elem(d, 0, V_S0, 0, 8);
                } else {
                    RR(0x0F20A400u, V_S0, V_S0); // sxtl.2d
                    RR(0x4E61D800u, d, V_S0);    // scvtf.2d
                }
                if (in->rm_reg)
                    mmx_enter();
                break;
            }
            bool x = in->sz == 8;
            int s = in->rm;
            if (!in->rm_reg) {
                ldst(1, x ? 8 : 4, S0, addr_prepare(in, x ? 8 : 4));
                s = S0;
            }
            bool dbl = pfx == 0xF2;
            scalar_fp_result((x ? 0x9E220000u : 0x1E220000u) | (dbl ? 1u << 22 : 0), d, s, dbl ? 8 : 4, false);
            break;
        }
        case 0x2B:
            if (in->rm_reg || (pfx != 0 && pfx != 0x66))
                svc(SVC_UD);
            else
                vldst(4, false, d, mem16(in, true));
            break;
        case 0x2C:
        case 0x2D: {
            if (pfx == 0 || pfx == 0x66) { // cvttps2pi/cvtps2pi / cvttpd2pi/cvtpd2pi (XMM/m -> MMX)
                mmx_ensure_flushed();
                if (pfx == 0) {
                    int s = src_op(in, 3, false);
                    RR(opc == 0x2C ? 0x0E21E800u : 0x2E21E800u, V_S0, s); // frint32z/x.2s
                    RR(0x0EA1B800u, V_S0, V_S0);                           // fcvtzs.2s
                } else {
                    int s = src_op(in, 4, true);
                    RR(opc == 0x2C ? 0x4E61E800u : 0x6E61E800u, V_S0, s); // frint32z/x.2d
                    RR(0x4EE1B800u, V_S0, V_S0);                           // fcvtzs.2d
                    RR(0x0EA12800u, V_S0, V_S0);                           // xtn.2s
                }
                mm_ldst(false, V_S0, d & 7);
                mmx_enter();
                break;
            }
            bool x = in->sz == 8, isd = pfx == 0xF2;
            int s = src_op(in, isd ? 3 : 2, false);
            // Always use ARMv8.5 FEAT_FRINTTS (FRINT32Z/X, FRINT64Z/X) + FCVTZS so out-of-range and NaN
            // always return exact x86 Integer Indefinite (0x80000000 / 0x8000000000000000) even under FAST_FLAGS.
            u32 frint = (opc == 0x2C ? (x ? 0x1E294000u : 0x1E284000u) : (x ? 0x1E29C000u : 0x1E28C000u)) | (isd ? 1u << 22 : 0);
            if (tr_fpcr_merges_scalar)
                E(0x6F00E400u | V_S0);
            RR(frint, V_S0, s);
            RR((x ? 0x9E380000u : 0x1E380000u) | (isd ? 1u << 22 : 0), d, V_S0);
            break;
        }
        case 0x2E:
        case 0x2F: {
            bool isd = pfx == 0x66;
            if (pfx != 0 && pfx != 0x66) {
                svc(SVC_UD);
                break;
            }
            int s = src_op(in, isd ? 3 : 2, false);
            // fcmp is quiet, fcmpe signals on every NaN: ucomis and comis respectively.
            E((opc == 0x2E ? 0x1E202000u : 0x1E202010u) | (isd ? 1u << 22 : 0) | (u32)s << 16 | (u32)d << 5);
            if (live & F_P)
                cset(R_PF, 7); // vc: ordered gives an odd byte, PF clear; unordered gives 0, PF set
            axflag();
            if (live & F_A)
                mov_reg(1, R_AF, R_PF);
            break;
        }
        case 0x50: {
            if (!in->rm_reg) {
                svc(SVC_UD);
                break;
            }
            if (pfx == 0) {
                // movmskps: 5-insn pure NEON USHR+USRA+XTN + single FMOV.
                RR(0x6F210400u, V_S0, in->rm); // ushr v24.4s, vrm.4s, #31
                RR(0x6F611400u, V_S0, V_S0);   // usra v24.2d, v24.2d, #31
                RR(0x0EA12800u, V_S0, V_S0);   // xtn v24.2s, v24.2d
                RR(0x7F621400u, V_S0, V_S0);   // usra d24, d24, #30
                RR(0x1E260000u, d, V_S0);      // fmov w_d, s24
            } else {
                // movmskpd: 4-insn pure NEON USHR+XTN+USRA + single FMOV.
                RR(0x6F410400u, V_S0, in->rm); // ushr v24.2d, vrm.2d, #63
                RR(0x0EA12800u, V_S0, V_S0);   // xtn v24.2s, v24.2d
                RR(0x7F611400u, V_S0, V_S0);   // usra d24, d24, #31
                RR(0x1E260000u, d, V_S0);      // fmov w_d, s24
            }
            break;
        }
        case 0x51: {
            int kind = pfx == 0xF3 ? 2 : pfx == 0xF2 ? 3 : 4;
            int s = src_op(in, kind, true);
            if (kind == 4)
                RR(pfx == 0x66 ? 0x6EE1F800u : 0x6EA1F800u, d, s);
            else
                scalar_fp_result(kind == 3 ? 0x1E61C000u : 0x1E21C000u, d, s, 1 << kind, true);
            break;
        }
        case 0x52:
        case 0x53: {
            if (pfx != 0 && pfx != 0xF3) {
                svc(SVC_UD);
                break;
            }
            bool scalar = pfx == 0xF3;
            int s = src_op(in, scalar ? 2 : 4, !scalar);
            emit_recip(d, s, opc == 0x52, scalar);
            break;
        }
        case 0x54:
        case 0x55:
        case 0x56:
        case 0x57: {
            if (pfx != 0 && pfx != 0x66) {
                svc(SVC_UD);
                break;
            }
            int s = src_op(in, 4, true);
            if (opc == 0x54)
                RRR(0x4E201C00u, d, d, s);
            else if (opc == 0x55)
                RRR(0x4E601C00u, d, s, d); // bic d, s, d: ~d & s
            else if (opc == 0x56)
                RRR(0x4EA01C00u, d, d, s);
            else
                RRR(0x6E201C00u, d, d, s);
            break;
        }
        case 0x58:
            fp_arith(in, fp_add);
            break;
        case 0x59:
            fp_arith(in, fp_mul);
            break;
        case 0x5A:
            if (pfx == 0xF3) {
                int s = src_op(in, 2, false);
                scalar_fp_result(0x1E22C000u, d, s, 8, true);
            } else if (pfx == 0xF2) {
                int s = src_op(in, 3, false);
                scalar_fp_result(0x1E624000u, d, s, 4, true);
            } else if (pfx == 0) {
                int s = src_op(in, 3, false);
                RR(0x0E617800u, d, s); // fcvtl
            } else {
                int s = src_op(in, 4, true);
                RR(0x0E616800u, d, s); // fcvtn, clears the top half
            }
            break;
        case 0x5B: {
            int s = src_op(in, 4, true);
            if (pfx == 0)
                RR(0x4E21D800u, d, s);
            else {
                RR(pfx == 0x66 ? 0x6E21E800u : 0x4E21E800u, V_S0, s); // frint32x, frint32z
                RR(0x4EA1B800u, d, V_S0); // fcvtzs .4s
            }
            break;
        }
        case 0x5C:
            fp_arith(in, fp_sub);
            break;
        case 0x5D:
            fp_minmax(in, false);
            break;
        case 0x5E:
            fp_arith(in, fp_div);
            break;
        case 0x5F:
            fp_minmax(in, true);
            break;
        case 0x7C: // haddpd, haddps
        case 0x7D: { // hsubpd, hsubps
            if (pfx != 0x66 && pfx != 0xF2) {
                svc(SVC_UD);
                break;
            }
            int s = src_op(in, 4, true);
            u32 fsz = pfx == 0x66 ? 1u << 22 : 0;
            if (opc == 0x7C)
                RRR(0x6E20D400u | fsz, d, d, s); // faddp
            else {
                u32 zsz = pfx == 0x66 ? 3u << 22 : 2u << 22;
                RRR(0x4E001800u | zsz, V_S0, d, s);
                RRR(0x4E005800u | zsz, V_S1, d, s);
                RRR(0x4EA0D400u | fsz, d, V_S0, V_S1); // fsub, even minus odd
            }
            break;
        }
        case 0xD0: // addsubpd, addsubps
            if (pfx != 0x66 && pfx != 0xF2)
                svc(SVC_UD);
            else
                emit_addsub(in);
            break;
        case 0xF0: // lddqu
            if (pfx != 0xF2 || in->rm_reg)
                svc(SVC_UD);
            else
                vldst(4, true, d, addr_prepare(in, 16));
            break;
        // punpck
        case 0x60:
        case 0x61:
        case 0x62:
        case 0x6C:
        case 0x68:
        case 0x69:
        case 0x6A:
        case 0x6D: {
            int s = src_op(in, 4, true);
            u32 sz = opc == 0x60 || opc == 0x68 ? 0 : opc == 0x61 || opc == 0x69 ? 1 : opc == 0x62 || opc == 0x6A ? 2 : 3;
            bool hi = opc >= 0x68 && opc != 0x6C;
            RRR((hi ? 0x4E007800u : 0x4E003800u) | sz << 22, d, d, s);
            break;
        }
        case 0x63:
            pack(in, 0x0E214800u, 0x4E214800u);
            break; // packsswb
        case 0x6B:
            pack(in, 0x0E614800u, 0x4E614800u);
            break; // packssdw
        case 0x67:
            pack(in, 0x2E212800u, 0x6E212800u);
            break; // packuswb
        case 0x64:
        case 0x65:
        case 0x66: {
            int s = src_op(in, 4, true);
            RRR(0x4E203400u | (u32)(opc - 0x64) << 22, d, d, s);
            break;
        }
        case 0x6E: {
            bool x = in->sz == 8;
            if (in->rm_reg)
                RR(x ? 0x9E670000u : 0x1E270000u, d, in->rm);
            else
                vldst(x ? 3 : 2, true, d, addr_prepare(in, x ? 8 : 4));
            break;
        }
        case 0x6F:
        case 0x7F: {
            if (pfx == 0) {
                bad(in, "MMX instruction");
                break;
            }
            if (pfx != 0x66 && pfx != 0xF3) {
                svc(SVC_UD);
                break;
            }
            if (in->rm_reg) {
                if (opc == 0x6F)
                    vmov(d, in->rm);
                else
                    vmov(in->rm, d);
            } else
                vldst(4, opc == 0x6F, d, mem16(in, pfx == 0x66));
            break;
        }
        case 0x70: {
            if (pfx == 0) {
                bad(in, "pshufw (MMX)");
                break;
            }
            int s = src_op(in, 4, true), imm = (int)in->imm & 0xff;
            if (pfx == 0x66)
                emit_lanes32(d, s, s, imm);
            else
                shuffle16(d, s, imm, pfx == 0xF3);
            break;
        }
        case 0x71:
        case 0x72:
        case 0x73: {
            int sub = d & 7;
            int esize = opc == 0x71 ? 16 : opc == 0x72 ? 32 : 64;
            if (opc == 0x73 && (sub == 3 || sub == 7)) {
                int n = (int)(in->imm & 0xff), rm = in->rm;
                if (n > 15) {
                    E(0x6E201C00u | rm << 16 | rm << 5 | rm);
                    break;
                }
                E(0x6E201C00u | V_S0 << 16 | V_S0 << 5 | V_S0);
                if (n == 0)
                    break;
                if (sub == 3)
                    E(0x6E000000u | V_S0 << 16 | (u32)n << 11 | rm << 5 | rm); // psrldq
                else
                    E(0x6E000000u | (u32)rm << 16 | (u32)(16 - n) << 11 | V_S0 << 5 | rm); // pslldq
                break;
            }
            int kind = sub == 6 ? 0 : sub == 2 ? 1 : sub == 4 && opc != 0x73 ? 2 : -1;
            if (kind < 0) {
                svc(SVC_UD);
                break;
            }
            emit_shift_imm(in, esize, kind);
            break;
        }
        case 0x74:
        case 0x75:
        case 0x76: {
            int s = src_op(in, 4, true);
            RRR(0x6E208C00u | (u32)(opc - 0x74) << 22, d, d, s);
            break;
        }
        case 0x7E:
            if (pfx == 0xF3) { // movq xmm, xmm/m64
                if (in->rm_reg)
                    RR(0x1E604000u, d, in->rm);
                else
                    vldst(3, true, d, addr_prepare(in, 8));
            } else if (pfx == 0x66) {
                bool x = in->sz == 8;
                if (in->rm_reg)
                    RR(x ? 0x9E660000u : 0x1E260000u, in->rm, d);
                else
                    vldst(x ? 3 : 2, false, d, addr_prepare(in, x ? 8 : 4));
            } else
                bad(in, "MMX instruction");
            break;
        case 0xC2:
            emit_cmp_pred(in);
            break;
        case 0xC4: {
            if (pfx != 0x66) {
                bad(in, "pinsrw (MMX)");
                break;
            }
            int s = in->rm;
            if (!in->rm_reg) {
                ldst(1, 2, S0, addr_prepare(in, 2));
                s = S0;
            }
            E(0x4E021C00u | ((u32)(in->imm & 7) << 18) | (u32)s << 5 | d); // ins v.h[i], w
            break;
        }
        case 0xC5: {
            if (pfx != 0x66 || !in->rm_reg) {
                bad(in, "pextrw form");
                break;
            }
            E(0x0E023C00u | ((u32)(in->imm & 7) << 18) | (u32)in->rm << 5 | d); // umov w, v.h[i]
            break;
        }
        case 0xC6: {
            if (pfx != 0 && pfx != 0x66) {
                svc(SVC_UD);
                break;
            }
            int s = src_op(in, 4, true);
            if (pfx == 0)
                lanes32(in, d, s);
            else {
                int imm = (int)in->imm & 3;
                if (imm == 0)
                    RRR(0x4EC03800u, d, d, s); // zip1 .2d
                else if (imm == 3)
                    RRR(0x4EC07800u, d, d, s); // zip2 .2d
                else if (imm == 1)
                    E(0x6E004000u | (u32)s << 16 | (u32)d << 5 | (u32)d); // ext .16b, d, s, #8
                else
                    ins_elem(d, 1, s, 1, 8);
            }
            break;
        }
        case 0xD1:
            emit_shift_xmm(in, 16, 1);
            break;
        case 0xD2:
            emit_shift_xmm(in, 32, 1);
            break;
        case 0xD3:
            emit_shift_xmm(in, 64, 1);
            break;
        case 0xE1:
            emit_shift_xmm(in, 16, 2);
            break;
        case 0xE2:
            emit_shift_xmm(in, 32, 2);
            break;
        case 0xF1:
            emit_shift_xmm(in, 16, 0);
            break;
        case 0xF2:
            emit_shift_xmm(in, 32, 0);
            break;
        case 0xF3:
            emit_shift_xmm(in, 64, 0);
            break;
        case 0xD6:
            if (pfx == 0xF3 || pfx == 0xF2) {
                if (!in->rm_reg) {
                    svc(SVC_UD);
                    break;
                }
                mmx_ensure_flushed();
                if (pfx == 0xF3)
                    mm_ldst(true, d, in->rm & 7); // MOVQ2DQ loads D and zeroes the high half
                else
                    mm_ldst(false, in->rm, d & 7); // MOVDQ2Q also marks the x87 exponent
                mmx_enter();
            } else if (pfx != 0x66) {
                svc(SVC_UD);
            } else if (in->rm_reg)
                RR(0x1E604000u, in->rm, d);
            else
                vldst(3, false, d, addr_prepare(in, 8));
            break;
        case 0xD7:
            if (!in->rm_reg)
                svc(SVC_UD);
            else
                emit_pmovmskb(d, in->rm);
            break;
        case 0xE4:
        case 0xE5: {
            int s = src_op(in, 4, true);
            u32 lo = opc == 0xE4 ? 0x2E60C000u : 0x0E60C000u, hi = opc == 0xE4 ? 0x6E60C000u : 0x4E60C000u;
            RRR(lo, V_S0, d, s);
            RRR(hi, V_S1, d, s);
            RRR(0x4E405800u, d, V_S0, V_S1); // uzp2 .8h
            break;
        }
        case 0xE6: {
            if (pfx == 0xF3) {
                int s = src_op(in, 3, false);
                E(0x0F20A400u | (u32)s << 5 | V_S0); // sshll
                RR(0x4E61D800u, d, V_S0);
            } else if (pfx == 0x66 || pfx == 0xF2) {
                int s = src_op(in, 4, true);
                RR(pfx == 0x66 ? 0x4E61E800u : 0x6E61E800u, V_S0, s); // frint32z, frint32x
                RR(0x4EE1B800u, V_S0, V_S0); // fcvtzs .2d
                RR(0x0EA12800u, d, V_S0); // xtn
            } else
                svc(SVC_UD);
            break;
        }
        case 0xE7:
            if (in->rm_reg)
                svc(SVC_UD);
            else
                vldst(4, false, d, mem16(in, true));
            break;
        case 0xF4: {
            int s = src_op(in, 4, true);
            RR(0x0EA12800u, V_S0, d);
            RR(0x0EA12800u, V_S1, s);
            RRR(0x2EA0C000u, d, V_S0, V_S1);
            break;
        }
        case 0xF5: {
            int s = src_op(in, 4, true);
            RRR(0x0E60C000u, V_S0, d, s);
            RRR(0x4E60C000u, V_S1, d, s);
            RRR(0x4EA0BC00u, d, V_S0, V_S1);
            break;
        }
        case 0xF6: {
            int s = src_op(in, 4, true);
            RRR(0x6E207400u, V_S0, d, s);
            RR(0x6E202800u, V_S0, V_S0);
            RR(0x6E602800u, V_S0, V_S0);
            RR(0x6EA02800u, d, V_S0);
            break;
        }
        case 0xF7:
            if (pfx != 0x66 || !in->rm_reg)
                svc(SVC_UD);
            else
                emit_maskmov_bytes(in, d, in->rm, true);
            break;
        default: {
            // The plain three-register integer table. 0 means no such opcode here.
            u32 enc = 0;
            switch (opc) {
                case 0xD4:
                    enc = 0x4EE08400u;
                    break;
                case 0xD5:
                    enc = 0x4E609C00u;
                    break;
                case 0xD8:
                    enc = 0x6E202C00u;
                    break;
                case 0xD9:
                    enc = 0x6E602C00u;
                    break;
                case 0xDA:
                    enc = 0x6E206C00u;
                    break;
                case 0xDB:
                    enc = 0x4E201C00u;
                    break;
                case 0xDC:
                    enc = 0x6E200C00u;
                    break;
                case 0xDD:
                    enc = 0x6E600C00u;
                    break;
                case 0xDE:
                    enc = 0x6E206400u;
                    break;
                case 0xE0:
                    enc = 0x6E201400u;
                    break;
                case 0xE3:
                    enc = 0x6E601400u;
                    break;
                case 0xE8:
                    enc = 0x4E202C00u;
                    break;
                case 0xE9:
                    enc = 0x4E602C00u;
                    break;
                case 0xEA:
                    enc = 0x4E606C00u;
                    break;
                case 0xEB:
                    enc = 0x4EA01C00u;
                    break;
                case 0xEC:
                    enc = 0x4E200C00u;
                    break;
                case 0xED:
                    enc = 0x4E600C00u;
                    break;
                case 0xEE:
                    enc = 0x4E606400u;
                    break;
                case 0xEF:
                    enc = 0x6E201C00u;
                    break;
                case 0xF8:
                    enc = 0x6E208400u;
                    break;
                case 0xF9:
                    enc = 0x6E608400u;
                    break;
                case 0xFA:
                    enc = 0x6EA08400u;
                    break;
                case 0xFB:
                    enc = 0x6EE08400u;
                    break;
                case 0xFC:
                    enc = 0x4E208400u;
                    break;
                case 0xFD:
                    enc = 0x4E608400u;
                    break;
                case 0xFE:
                    enc = 0x4EA08400u;
                    break;
                case 0xDF: {
                    int s = src_op(in, 4, true);
                    RRR(0x4E601C00u, d, s, d);
                    return;
                }
                default:
                    bad(in, "untranslated SSE opcode");
                    return;
            }
            int s = src_op(in, 4, true);
            RRR(enc, d, d, s);
        }
    }
}

// Do not discard a product across a PcMap boundary. A later load can
// fault before overwriting it, and PXOR without 66 only touches MMX.
// Consume an adjacent register clear in the same emitted group instead.
static bool sse_clears_product(const Insn *in, int tmp) {
    return in->op == OP_SSE && in->sub == 0 && in->rm_reg && !in->memop &&
           in->reg == tmp && in->rm == tmp &&
           ((in->opc == 0xEF && in->pfx == 0x66) ||
            (in->opc == 0x57 && (in->pfx == 0 || in->pfx == 0x66)));
}

bool sse_try_emit_madd_dot(const Insn *list, int idx, int count, const bool *is_target, int *out_consumed) {
    if (tr_is_fp_trap())
        return false;
    if (!tr_has_isa_i8mm && !tr_has_isa_dp)
        return false;
    if (idx + 1 >= count || (is_target && is_target[idx + 1]))
        return false;
    const Insn *in0 = &list[idx];
    const Insn *in1 = &list[idx + 1];
    if (in0->next != in1->rip)
        return false;
    // in0: SSSE3 PMADDUBSW (66 0F 38 04 -> op=OP_SSE, sub=1, pfx=0x66, opc=0x04)
    if (in0->op != OP_SSE || in0->sub != 1 || in0->pfx != 0x66 || in0->opc != 0x04)
        return false;
    // in1: SSE2 PMADDWD (66 0F F5 -> op=OP_SSE, sub=0, pfx=0x66, opc=0xF5), reg-reg only for exact #PF semantics
    if (in1->op != OP_SSE || in1->sub != 0 || in1->pfx != 0x66 || in1->opc != 0xF5 || !in1->rm_reg)
        return false;
    int tmp = in0->reg;
    if (in1->reg != (u8)tmp || in1->rm == (u8)tmp)
        return false;
    int ones_reg = in1->rm;

    bool accum = false;
    int dst_reg = tmp;
    int consumed = 2;
    if (!tr_precise_flags && idx + 3 < count &&
        !(is_target && (is_target[idx + 2] || is_target[idx + 3])) &&
        in1->next == list[idx + 2].rip && list[idx + 2].next == list[idx + 3].rip) {
        const Insn *in2 = &list[idx + 2];
        // in2: SSE2 PADDD acc, tmp (66 0F FE -> sub=0, pfx=0x66, opc=0xFE, rm_reg, rm==tmp, reg!=tmp)
        if (in2->op == OP_SSE && in2->sub == 0 && in2->pfx == 0x66 && in2->opc == 0xFE &&
            in2->rm_reg && in2->rm == (u8)tmp && in2->reg != (u8)tmp &&
            sse_clears_product(&list[idx + 3], tmp)) {
            accum = true;
            dst_reg = in2->reg;
            consumed = 4;
        }
    }

    int s = src_op(in0, 4, true); // loads mem into V_MEM first (exact #PF at in0->rip)
    ext_emit_madd_dot_lane128(dst_reg, tmp, s, ones_reg, accum, false);
    if (accum)
        E(0x6F00E400u | (u32)tmp); // movi vd.2d, #0 (preserve YMM upper)
    *out_consumed = consumed;
    return true;
}
