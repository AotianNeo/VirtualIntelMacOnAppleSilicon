// Verification suite for Stage A x87 optimizations (A1, A2, A4, A5).
// Compared differentially against Rosetta x86-64 (flatrun) under default, STUBS+TURBO, and FAST_FLAGS+STUBS+TURBO.
#include "flatlibc.h"

typedef struct {
    uint16_t cw, sw;
    uint8_t tags, reserved;
    uint16_t op;
    uint64_t ip, dp;
    uint32_t mxcsr, mask;
    uint8_t regs[8][16], rest[352];
} __attribute__((aligned(16))) Image;

static uint64_t hash = 0xcbf29ce484222325ULL;
static uint64_t cases = 0;

static void mix(uint64_t v) {
    hash = (hash ^ v) * 0x100000001b3ULL;
    hash ^= hash >> 29;
}

static uint64_t d_bits(double d) {
    uint64_t u;
    memcpy(&u, &d, 8);
    return u;
}

static double u_to_d(uint64_t u) {
    double d;
    memcpy(&d, &u, 8);
    return d;
}

// ---- A1: Macro-fusion (fcom/fcomp/fucom/fucomp/ftst + fnstsw ax + (test ah | sahf) + jcc) ----

// Helper macro for start_idx == 0 (indirect-call entry directly on x87 instruction)
// and start_idx > 0 (integer prologue immediately before x87 in the same basic block).
// Tests both live and dead EFLAGS after JCC (flags saved when inspect_flags=1).

#define DEF_A1_SAHF_START0(name, cmp_op, jcc_op) \
    __attribute__((noinline)) static uint64_t name(const double *pa, const double *pb, uint16_t *ax_out, uint64_t *ef_out) { \
        uint64_t taken = 0, ef = 0; \
        uint16_t axv = 0; \
        __asm__ volatile( \
            "fldl (%[pb])\n\t" \
            "fldl (%[pa])\n\t" \
            cmp_op "\n\t" \
            "fnstsw %%ax\n\t" \
            "sahf\n\t" \
            jcc_op " 1f\n\t" \
            "pushfq\n\t" \
            "popq %[ef]\n\t" \
            "jmp 2f\n\t" \
            "1:\n\t" \
            "pushfq\n\t" \
            "popq %[ef]\n\t" \
            "movq $1, %[taken]\n\t" \
            "2:\n\t" \
            "movw %%ax, %[axv]\n\t" \
            "ffree %%st(0)\n\t" \
            "fincstp\n\t" \
            "ffree %%st(0)\n\t" \
            "fincstp\n\t" \
            : [taken] "+r"(taken), [ef] "=&r"(ef), [axv] "=m"(axv) \
            : [pa] "r"(pa), [pb] "r"(pb) \
            : "rax", "cc", "memory"); \
        *ax_out = axv; \
        *ef_out = ef & 0x8D5ULL; \
        return taken; \
    }

// Starts with an integer prologue setting OF=1 (0x7fffffff + 1) so start_idx > 0 AND OF must survive sahf!
#define DEF_A1_SAHF_PROLOGUE(name, cmp_op, jcc_op) \
    __attribute__((noinline)) static uint64_t name(const double *pa, const double *pb, uint16_t *ax_out, uint64_t *ef_out) { \
        uint64_t taken = 0, ef = 0; \
        uint16_t axv = 0; \
        __asm__ volatile( \
            "movl $0x7fffffff, %%ecx\n\t" \
            "addl $1, %%ecx\n\t" /* OF = 1, CF = 0, ZF = 0 */ \
            "fldl (%[pb])\n\t" \
            "fldl (%[pa])\n\t" \
            cmp_op "\n\t" \
            "fnstsw %%ax\n\t" \
            "sahf\n\t" \
            jcc_op " 1f\n\t" \
            "pushfq\n\t" \
            "popq %[ef]\n\t" \
            "jmp 2f\n\t" \
            "1:\n\t" \
            "pushfq\n\t" \
            "popq %[ef]\n\t" \
            "movq $1, %[taken]\n\t" \
            "2:\n\t" \
            "movw %%ax, %[axv]\n\t" \
            "ffree %%st(0)\n\t" \
            "fincstp\n\t" \
            "ffree %%st(0)\n\t" \
            "fincstp\n\t" \
            : [taken] "+r"(taken), [ef] "=&r"(ef), [axv] "=m"(axv) \
            : [pa] "r"(pa), [pb] "r"(pb) \
            : "rax", "rcx", "cc", "memory"); \
        *ax_out = axv; \
        *ef_out = ef & 0x8D5ULL; \
        return taken; \
    }

#define DEF_A1_TEST_AH(name, mask_imm, jcc_op) \
    __attribute__((noinline)) static uint64_t name(const double *pa, const double *pb, int prologue, uint16_t *ax_out, uint64_t *ef_out) { \
        uint64_t taken = 0, ef = 0; \
        uint16_t axv = 0; \
        if (prologue) { \
            __asm__ volatile( \
                "movl $0x7fffffff, %%ecx\n\t" \
                "addl $1, %%ecx\n\t" \
                "fldl (%[pb])\n\t" \
                "fldl (%[pa])\n\t" \
                "fucompp\n\t" \
                "fnstsw %%ax\n\t" \
                "testb $" #mask_imm ", %%ah\n\t" \
                jcc_op " 1f\n\t" \
                "pushfq\n\t" \
                "popq %[ef]\n\t" \
                "jmp 2f\n\t" \
                "1:\n\t" \
                "pushfq\n\t" \
                "popq %[ef]\n\t" \
                "movq $1, %[taken]\n\t" \
                "2:\n\t" \
                "movw %%ax, %[axv]\n\t" \
                : [taken] "+r"(taken), [ef] "=&r"(ef), [axv] "=m"(axv) \
                : [pa] "r"(pa), [pb] "r"(pb) \
                : "rax", "rcx", "cc", "memory"); \
        } else { \
            __asm__ volatile( \
                "fldl (%[pb])\n\t" \
                "fldl (%[pa])\n\t" \
                "fcompp\n\t" \
                "fnstsw %%ax\n\t" \
                "testb $" #mask_imm ", %%ah\n\t" \
                jcc_op " 1f\n\t" \
                "xorl %%ecx, %%ecx\n\t" /* kills flags cleanly in dead-flag variant */ \
                "jmp 2f\n\t" \
                "1:\n\t" \
                "xorl %%ecx, %%ecx\n\t" \
                "movq $1, %[taken]\n\t" \
                "2:\n\t" \
                "movw %%ax, %[axv]\n\t" \
                : [taken] "+r"(taken), [axv] "=m"(axv) \
                : [pa] "r"(pa), [pb] "r"(pb) \
                : "rax", "rcx", "cc", "memory"); \
            ef = 0; \
        } \
        *ax_out = axv; \
        *ef_out = ef & 0x8D5ULL; \
        return taken; \
    }

DEF_A1_SAHF_START0(a1_s0_jb,  "fcomp %%st(1)", "jb")
DEF_A1_SAHF_START0(a1_s0_jae, "fcomp %%st(1)", "jae")
DEF_A1_SAHF_START0(a1_s0_je,  "fucomp %%st(1)", "je")
DEF_A1_SAHF_START0(a1_s0_jne, "fucomp %%st(1)", "jne")
DEF_A1_SAHF_START0(a1_s0_jbe, "fcom %%st(1)",  "jbe")
DEF_A1_SAHF_START0(a1_s0_ja,  "fcom %%st(1)",  "ja")
DEF_A1_SAHF_START0(a1_s0_jp,  "fucom %%st(1)", "jp")
DEF_A1_SAHF_START0(a1_s0_jnp, "fucom %%st(1)", "jnp")

DEF_A1_SAHF_PROLOGUE(a1_p_jb,  "fcompp", "jb")
DEF_A1_SAHF_PROLOGUE(a1_p_jae, "fcompp", "jae")
DEF_A1_SAHF_PROLOGUE(a1_p_je,  "fucompp", "je")
DEF_A1_SAHF_PROLOGUE(a1_p_jne, "fucompp", "jne")
DEF_A1_SAHF_PROLOGUE(a1_p_jbe, "fcomp %%st(1)", "jbe")
DEF_A1_SAHF_PROLOGUE(a1_p_ja,  "fcomp %%st(1)", "ja")
DEF_A1_SAHF_PROLOGUE(a1_p_jp,  "fucomp %%st(1)", "jp")
DEF_A1_SAHF_PROLOGUE(a1_p_jnp, "fucomp %%st(1)", "jnp")

DEF_A1_TEST_AH(a1_t_01_je,  0x01, "je")
DEF_A1_TEST_AH(a1_t_04_jnp, 0x04, "jnp")
DEF_A1_TEST_AH(a1_t_05_jp,  0x05, "jp")
DEF_A1_TEST_AH(a1_t_40_jne, 0x40, "jne")
DEF_A1_TEST_AH(a1_t_41_je,  0x41, "je")
DEF_A1_TEST_AH(a1_t_44_jp,  0x44, "jp")
DEF_A1_TEST_AH(a1_t_45_jnp, 0x45, "jnp")

__attribute__((noinline)) static uint64_t a1_ftst_and_mem(const double *pa, const double *pb, uint16_t *ax_out, uint64_t *ef_out) {
    uint64_t res = 0, ef = 0;
    uint16_t ax1 = 0, ax2 = 0;
    float fb = (float)*pb;
    __asm__ volatile(
        "movl $0x7fffffff, %%ecx\n\t"
        "addl $1, %%ecx\n\t"
        "fldl (%[pa])\n\t"
        "ftst\n\t"
        "fnstsw %%ax\n\t"
        "sahf\n\t"
        "ja 1f\n\t"
        "jmp 2f\n\t"
        "1:\n\t"
        "orq $1, %[res]\n\t"
        "2:\n\t"
        "movw %%ax, %[ax1]\n\t"
        "fcomps (%[pfb])\n\t"
        "fnstsw %%ax\n\t"
        "testb $0x45, %%ah\n\t"
        "je 3f\n\t"
        "pushfq\n\t"
        "popq %[ef]\n\t"
        "jmp 4f\n\t"
        "3:\n\t"
        "pushfq\n\t"
        "popq %[ef]\n\t"
        "orq $2, %[res]\n\t"
        "4:\n\t"
        "movw %%ax, %[ax2]\n\t"
        : [res] "+r"(res), [ef] "=&r"(ef), [ax1] "=m"(ax1), [ax2] "=m"(ax2)
        : [pa] "r"(pa), [pfb] "r"(&fb)
        : "rax", "rcx", "cc", "memory");
    *ax_out = (uint16_t)(ax1 ^ ax2);
    *ef_out = ef & 0x8D5ULL;
    return res;
}

typedef uint64_t (*a1_sahf_fn)(const double *, const double *, uint16_t *, uint64_t *);
typedef uint64_t (*a1_test_fn)(const double *, const double *, int, uint16_t *, uint64_t *);

static void test_a1(uint16_t cw) {
    __asm__ volatile("fldcw %0" : : "m"(cw));
    double vals[4] = {1.5, 2.5, -3.25, u_to_d(0x7FF8000000000001ULL)};
    static const a1_sahf_fn sahf_fns[] = {
        a1_s0_jb, a1_s0_jae, a1_s0_je, a1_s0_jne, a1_s0_jbe, a1_s0_ja, a1_s0_jp, a1_s0_jnp,
        a1_p_jb,  a1_p_jae,  a1_p_je,  a1_p_jne,  a1_p_jbe,  a1_p_ja,  a1_p_jp,  a1_p_jnp,
    };
    static const a1_test_fn test_fns[] = {
        a1_t_01_je, a1_t_04_jnp, a1_t_05_jp, a1_t_40_jne, a1_t_41_je, a1_t_44_jp, a1_t_45_jnp,
    };
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            for (unsigned f = 0; f < sizeof(sahf_fns) / sizeof(sahf_fns[0]); f++) {
                uint16_t ax = 0;
                uint64_t ef = 0;
                uint64_t t = sahf_fns[f](&vals[i], &vals[j], &ax, &ef);
                mix(t); mix(ax); mix(ef); cases++;
            }
            for (unsigned f = 0; f < sizeof(test_fns) / sizeof(test_fns[0]); f++) {
                for (int pro = 0; pro < 2; pro++) {
                    uint16_t ax = 0;
                    uint64_t ef = 0;
                    uint64_t t = test_fns[f](&vals[i], &vals[j], pro, &ax, &ef);
                    mix(t); mix(ax); mix(ef); cases++;
                }
            }
            uint16_t axm = 0;
            uint64_t efm = 0;
            uint64_t rm = a1_ftst_and_mem(&vals[i], &vals[j], &axm, &efm);
            mix(rm); mix(axm); mix(efm); cases++;
        }
    }
}

// ---- A2: Bridged integer ops interleaved inside multi-iteration Turbo x87 loop ----
__attribute__((noinline)) static void a2_strided_dot(
    const double *a, const int32_t *b_int, const uint8_t *scales,
    unsigned long n, double *out, uint64_t *gpr_check) {
    uint64_t idx = 0, acc_mask = 0x55aa;
    double sum = 0.0;
    __asm__ volatile(
        "fldz\n\t"
        "1:\n\t"
        "fldl (%[a], %[idx], 8)\n\t"
        "movl (%[bi], %[idx], 4), %%ecx\n\t"
        "movzbl (%[sc], %[idx], 1), %%edx\n\t"
        "movslq %%ecx, %%rcx\n\t"
        "shll $1, %%edx\n\t"
        "addq %%rdx, %%rcx\n\t"
        "xorl $3, %%edx\n\t"
        "incq %[idx]\n\t"
        "andl $0xff, %%edx\n\t"
        "orq %%rdx, %[acc]\n\t"
        "subq $0, %%rcx\n\t"
        "movq %%rcx, (%[tmp])\n\t"
        "fildll (%[tmp])\n\t"
        "fmulp %%st(1)\n\t"
        "faddp %%st(1)\n\t"
        "cmpq %[n], %[idx]\n\t"
        "jb 1b\n\t"
        "fstpl (%[out])\n\t"
        : [idx] "+r"(idx), [acc] "+r"(acc_mask)
        : [a] "r"(a), [bi] "r"(b_int), [sc] "r"(scales), [n] "r"(n), [out] "r"(out), [tmp] "r"(&sum)
        : "rcx", "rdx", "cc", "memory");
    *gpr_check = idx ^ acc_mask;
}

__attribute__((noinline)) static uint64_t a2_bridge_gpr_verify(const double *arr, double *dst0, double *dst1) {
    uint64_t out_r8 = 0, out_r9 = 0;
    __asm__ volatile(
        "fldl (%[arr])\n\t"
        "leaq 8(%[arr]), %%r8\n\t"
        "fldl (%%r8)\n\t"
        "movl $7, %%r9d\n\t"
        "addl $5, %%r9d\n\t"
        "incl %%r9d\n\t"
        "decl %%r9d\n\t"
        "shll $2, %%r9d\n\t"
        "shrl $1, %%r9d\n\t"
        "sarl $1, %%r9d\n\t"
        "andl $0x3f, %%r9d\n\t"
        "orl  $0x80, %%r9d\n\t"
        "xorl $0x11, %%r9d\n\t"
        "subl $3, %%r9d\n\t"
        "faddp %%st(1)\n\t"
        "fldl 16(%[arr])\n\t"
        "fmull 8(%[arr])\n\t"
        "fstpl (%[d0])\n\t"
        "fstpl (%[d1])\n\t"
        "movq %%r8, %[o8]\n\t"
        "movq %%r9, %[o9]\n\t"
        : [o8] "=r"(out_r8), [o9] "=r"(out_r9)
        : [arr] "r"(arr), [d0] "r"(dst0), [d1] "r"(dst1)
        : "r8", "r9", "cc", "memory");
    return (out_r8 - (uint64_t)arr) ^ out_r9;
}

static void test_a2(uint16_t cw) {
    __asm__ volatile("fldcw %0" : : "m"(cw));
    double arr[8] = {1.5, 2.25, -4.5, 0.75, 3.0, -1.25, 5.5, 0.125};
    int32_t bi[8] = {3, -2, 7, 0, -5, 4, 1, -8};
    uint8_t sc[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    double out = 0, d0 = 0, d1 = 0;
    uint64_t gpr = 0;
    a2_strided_dot(arr, bi, sc, 8, &out, &gpr);
    mix(d_bits(out)); mix(gpr); cases++;
    uint64_t gr = a2_bridge_gpr_verify(arr, &d0, &d1);
    mix(d_bits(d0)); mix(d_bits(d1)); mix(gr); cases++;
}

// ---- A4: Static TOP tracking & TOP == 0 vs TOP == 1..7 specialization ----
__attribute__((noinline)) static void a4_turbo_stack_work(double a, double b, double *out0, double *out1) {
    __asm__ volatile(
        "fldl %[a]\n\t"
        "fldl %[b]\n\t"
        "fadd %%st(1), %%st(0)\n\t"
        "fxch %%st(1)\n\t"
        "fmull %[b]\n\t"
        "fstpl %[out0]\n\t"
        "fstpl %[out1]\n\t"
        : [out0] "=m"(*out0), [out1] "=m"(*out1)
        : [a] "m"(a), [b] "m"(b)
        : "memory");
}

__attribute__((noinline)) static void a4_turbo_wrap_read(double *out) {
    __asm__ volatile(
        "fld %%st(0)\n\t"
        "fadd %%st(2), %%st(0)\n\t"
        "fsubp %%st(1)\n\t"
        "fstpl %[out]\n\t"
        : [out] "=m"(*out)
        :
        : "memory");
}

static void test_a4(uint16_t cw) {
    for (unsigned top = 0; top < 8; top++) {
        Image before = {0}, after = {0};
        before.cw = cw;
        before.mxcsr = 0x1f80;
        // Pre-populate 3 slots at logical ST(0..2) relative to `top`
        uint8_t tags = 0;
        for (unsigned k = 0; k < 3; k++) {
            unsigned phys = (top + k) & 7;
            tags |= (uint8_t)(1u << phys);
            uint64_t sig = 0x8000000000000000ULL | ((uint64_t)(k + 1) << 59);
            uint16_t exp = (uint16_t)(0x3FFF + k);
            // FXRSTOR regs[0..7] are indexed logically ST(0..7)!
            memcpy(before.regs[k], &sig, 8);
            memcpy(before.regs[k] + 8, &exp, 2);
        }
        before.sw = (uint16_t)(top << 11);
        before.tags = tags;

        double o0 = 0, o1 = 0, o2 = 0;
        __asm__ volatile("fxrstor64 %0" : : "m"(before) : "memory");
        a4_turbo_stack_work(1.5 + top * 0.25, -2.0 + top * 0.5, &o0, &o1);
        a4_turbo_wrap_read(&o2);
        __asm__ volatile("fxsave64 %0\n\tfninit" : "=m"(after) : : "memory");
        mix(d_bits(o0)); mix(d_bits(o1)); mix(d_bits(o2));
        mix(after.sw); mix(after.tags);
        for (int r = 0; r < 8; r++) {
            uint64_t s = 0; uint16_t e = 0;
            memcpy(&s, after.regs[r], 8);
            memcpy(&e, after.regs[r] + 8, 2);
            if (after.tags & (1u << (((after.sw >> 11) + r) & 7))) {
                mix(s); mix(e);
            }
        }
        cases++;
    }
}

// ---- A5: fldcw [cw1]; fist/fistp (m16/m32/m64); fldcw [cw3] macro-fusion ----
__attribute__((noinline)) static void a5_fistp16(double x, const uint16_t *cw1, int16_t *out, const uint16_t *cw3, Image *img) {
    __asm__ volatile(
        "fldl %[x]\n\t"
        "fldcw (%[cw1])\n\t"
        "fistps (%[out])\n\t"
        "fldcw (%[cw3])\n\t"
        "fxsave64 (%[img])\n\t"
        "fninit\n\t"
        : : [x] "m"(x), [cw1] "r"(cw1), [out] "r"(out), [cw3] "r"(cw3), [img] "r"(img) : "memory");
}

__attribute__((noinline)) static void a5_fistp32(double x, const uint16_t *cw1, int32_t *out, const uint16_t *cw3, Image *img) {
    __asm__ volatile(
        "fldl %[x]\n\t"
        "fldcw (%[cw1])\n\t"
        "fistpl (%[out])\n\t"
        "fldcw (%[cw3])\n\t"
        "fxsave64 (%[img])\n\t"
        "fninit\n\t"
        : : [x] "m"(x), [cw1] "r"(cw1), [out] "r"(out), [cw3] "r"(cw3), [img] "r"(img) : "memory");
}

__attribute__((noinline)) static void a5_fist32_nopop(double x, const uint16_t *cw1, int32_t *out, const uint16_t *cw3, Image *img) {
    __asm__ volatile(
        "fldl %[x]\n\t"
        "fldcw (%[cw1])\n\t"
        "fistl (%[out])\n\t"
        "fldcw (%[cw3])\n\t"
        "fxsave64 (%[img])\n\t"
        "fninit\n\t"
        : : [x] "m"(x), [cw1] "r"(cw1), [out] "r"(out), [cw3] "r"(cw3), [img] "r"(img) : "memory");
}

__attribute__((noinline)) static void a5_fistp64(double x, const uint16_t *cw1, int64_t *out, const uint16_t *cw3, Image *img) {
    __asm__ volatile(
        "fldl %[x]\n\t"
        "fldcw (%[cw1])\n\t"
        "fistpll (%[out])\n\t"
        "fldcw (%[cw3])\n\t"
        "fxsave64 (%[img])\n\t"
        "fninit\n\t"
        : : [x] "m"(x), [cw1] "r"(cw1), [out] "r"(out), [cw3] "r"(cw3), [img] "r"(img) : "memory");
}

static void mix_image_x87(const Image *img) {
    mix(img->cw);
    mix(img->sw);
    mix(img->tags);
}

static void test_a5(uint16_t cw_orig) {
    static const uint64_t test_vals[] = {
        0x0000000000000000ULL, // +0.0
        0x8000000000000000ULL, // -0.0
        0x4045000000000000ULL, // 42.0
        0xC045000000000000ULL, // -42.0
        0x400E000000000000ULL, // 3.75
        0xC00E000000000000ULL, // -3.75
        0x3FE0000000000000ULL, // 0.5
        0xBFE0000000000000ULL, // -0.5
        0x40DFFFCE00000000ULL, // 32767.21875
        0xC0E0001E00000000ULL, // -32768.9375
        0x40E0000000000000ULL, // 32768.0 (m16 overflow)
        0x41DFFFFFFFC00000ULL, // 2147483647.0
        0xC1E0000000000000ULL, // -2147483648.0
        0x41E0000000000000ULL, // 2147483648.0 (m32 overflow)
        0x433FFFFFFFFFFFFFULL, // 2^52 - 1 (exact in double/i64)
        0x43E0000000000000ULL, // 2^63 (m64 overflow)
        0x7FF0000000000000ULL, // +Inf
        0xFFF0000000000000ULL, // -Inf
        0x7FF8000000000001ULL, // qNaN
    };
    uint16_t cw_trunc = 0x0F7Fu;
    uint16_t cw_other = 0x0B7Fu;
    for (unsigned k = 0; k < sizeof(test_vals) / sizeof(test_vals[0]); k++) {
        double x = u_to_d(test_vals[k]);
        Image img = {0};
        int16_t o16 = 0; int32_t o32 = 0, o32np = 0; int64_t o64 = 0;

        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw_orig));
        a5_fistp16(x, &cw_trunc, &o16, &cw_orig, &img);
        mix((uint16_t)o16); mix_image_x87(&img);

        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw_orig));
        a5_fistp32(x, &cw_trunc, &o32, &cw_orig, &img);
        mix((uint32_t)o32); mix_image_x87(&img);

        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw_orig));
        a5_fist32_nopop(x, &cw_trunc, &o32np, &cw_orig, &img);
        mix((uint32_t)o32np); mix_image_x87(&img);

        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw_orig));
        a5_fistp64(x, &cw_trunc, &o64, &cw_orig, &img);
        mix((uint64_t)o64); mix_image_x87(&img);
        cases += 4;
    }

    // Mismatched cw3 != cw_orig (must NOT restore cw_orig!)
    {
        Image img = {0};
        int32_t o32 = 0;
        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw_orig));
        a5_fistp32(12.75, &cw_trunc, &o32, &cw_other, &img);
        mix((uint32_t)o32); mix_image_x87(&img);
        cases++;
    }

    // Overlapping mem2 / mem3 (fistp writes new cw value into mem3 before fldcw mem3 reads it!)
    {
        Image img = {0};
        union { int64_t i64; uint16_t u16[4]; } ov;
        ov.i64 = cw_orig; // before fistp, mem3 holds cw_orig; after fistp(0x0B7F.0), mem3 holds 0x0B7F!
        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw_orig));
        a5_fistp64((double)0x0B7F, &cw_trunc, &ov.i64, &ov.u16[0], &img);
        mix((uint64_t)ov.i64); mix_image_x87(&img);
        cases++;
    }
}

int flat_main(unsigned long a0, unsigned long a1) {
    (void)a0;
    (void)a1;
    static const uint16_t cws[] = {0x027F, 0x037F};
    for (unsigned i = 0; i < 2; i++) {
        test_a1(cws[i]);
        test_a2(cws[i]);
        test_a4(cws[i]);
        test_a5(cws[i]);
    }
    printf("PASS x87 stage_a %llu cases hash=%016llx\n", cases, hash);
    return 0;
}
