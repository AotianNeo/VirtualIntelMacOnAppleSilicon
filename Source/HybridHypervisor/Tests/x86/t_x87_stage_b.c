// Verification suite for Stage B x87 optimizations (B1 Global Double-Only, B2 Coalesced Multi-fld/fstp Blocks).
// Run with no args (a0=0) for exact 0-diff differential parity vs Rosetta (flatrun) under accurate, balanced, and fast.
// Run with a0=1 for strict 80-bit fld m80 / fstp m80 differential parity (accurate == flatrun; fast rounds to double).
// Run with a0=2 for coalesced multi-fld/fstp + EL0 transcendental sequences.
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

static void mix_h(uint64_t *h, uint64_t v) {
    *h = (*h ^ v) * 0x100000001b3ULL;
    *h ^= *h >> 29;
}

static uint64_t d_bits(double d) {
    uint64_t u;
    memcpy(&u, &d, 8);
    return u;
}

static void mix_fx_regs(const Image *img, bool exact_sw) {
    mix(img->cw);
    if (exact_sw)
        mix(img->sw);
    else
        mix(img->sw & 0x7F7Fu);
    mix(img->tags);
    uint32_t top = (img->sw >> 11) & 7u;
    for (int i = 0; i < 8; i++) {
        uint32_t p = (top + (uint32_t)i) & 7u;
        if (!(img->tags & (1u << p)))
            continue;
        uint64_t lo = 0;
        uint16_t exp = 0;
        memcpy(&lo, img->regs[i], 8);
        memcpy(&exp, img->regs[i] + 8, 2);
        mix(lo);
        mix(exp);
    }
}

// B2: Coalesced PhysX-style 3x3 matrix-vector multiply + offset, interleaved fld/fmul/fadd/fstp + integer index ops.
__attribute__((noinline)) static uint64_t b2_mat3_transform_f64(const double *m, const double *v, const double *bias, double *out, const double *thresh) {
    uint64_t above = 0;
    __asm__ volatile(
        // row 0: out[0] = m[0]*v[0] + m[1]*v[1] + m[2]*v[2] + bias[0]
        "movq %[v], %%rax\n\t"
        "fldl (%%rax)\n\t"
        "fmull (%[m])\n\t"
        "leaq 8(%%rax), %%rcx\n\t"
        "fldl (%%rcx)\n\t"
        "fmull 8(%[m])\n\t"
        "faddp %%st(1)\n\t"
        "fldl 16(%%rax)\n\t"
        "fmull 16(%[m])\n\t"
        "faddp %%st(1)\n\t"
        "faddl (%[bias])\n\t"
        "fstpl (%[out])\n\t"
        // row 1 with in-block store-to-load forward + fxch
        "fldl (%%rax)\n\t"
        "fmull 24(%[m])\n\t"
        "fldl 8(%%rax)\n\t"
        "fmull 32(%[m])\n\t"
        "fxch %%st(1)\n\t"
        "faddp %%st(1)\n\t"
        "fldl 16(%%rax)\n\t"
        "fmull 40(%[m])\n\t"
        "faddp %%st(1)\n\t"
        "faddl 8(%[bias])\n\t"
        "fstpl 8(%[out])\n\t"
        // row 2 + read back out[0], out[1], compare dot/sum against thresh -> A1 jcc
        "fldl (%%rax)\n\t"
        "fmull 48(%[m])\n\t"
        "fldl 8(%%rax)\n\t"
        "fmull 56(%[m])\n\t"
        "faddp %%st(1)\n\t"
        "fldl 16(%%rax)\n\t"
        "fmull 64(%[m])\n\t"
        "faddp %%st(1)\n\t"
        "faddl 16(%[bias])\n\t"
        "fstpl 16(%[out])\n\t"
        "fldl (%[out])\n\t"
        "faddl 8(%[out])\n\t"
        "faddl 16(%[out])\n\t"
        "fcompl (%[thresh])\n\t"
        "fnstsw %%ax\n\t"
        "testb $0x45, %%ah\n\t"
        "je 1f\n\t"
        "jmp 2f\n\t"
        "1:\n\t"
        "movq $1, %[above]\n\t"
        "2:\n\t"
        : [above] "+r"(above)
        : [m] "r"(m), [v] "r"(v), [bias] "r"(bias), [out] "r"(out), [thresh] "r"(thresh)
        : "rax", "rcx", "cc", "memory");
    return above;
}

// B2: Float (m32) multi-fld/fstp coalesced loop + store-to-load forward + ffree.
__attribute__((noinline)) static void b2_vec3_f32_coalesced(const float *a, const float *b, float *tmp_out, float *dst) {
    __asm__ volatile(
        "flds (%[a])\n\t"
        "fadds (%[b])\n\t"
        "fstps (%[tmp])\n\t"
        "flds (%[tmp])\n\t"
        "fmuls 4(%[b])\n\t"
        "flds 4(%[a])\n\t"
        "fsubs 4(%[b])\n\t"
        "fxch %%st(1)\n\t"
        "fstps (%[dst])\n\t"
        "fstps 4(%[dst])\n\t"
        "flds 8(%[a])\n\t"
        "fdivs 8(%[b])\n\t"
        "fstps 8(%[dst])\n\t"
        : : [a] "r"(a), [b] "r"(b), [tmp] "r"(tmp_out), [dst] "r"(dst)
        : "memory");
}

static void test_b2(void) {
    static const double m[9] = {
        1.5, -2.0, 0.25,
        -0.5, 3.0, 1.25,
        2.0, 0.5, -1.5,
    };
    static const double v[3] = {2.0, -1.5, 4.0};
    static const double bias[3] = {0.5, -0.25, 1.0};
    static const double thresh[3] = {-10.0, 2.75, 100.0};

    for (int cw_i = 0; cw_i < 2; cw_i++) {
        uint16_t cw = cw_i == 0 ? 0x027Fu : 0x037Fu;
        for (int top = 0; top < 8; top++) {
            __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw));
            for (int k = 0; k < top; k++) {
                __asm__ volatile("fdecstp");
            }
            for (int ti = 0; ti < 3; ti++) {
                double out[3] = {0, 0, 0};
                uint64_t ab = b2_mat3_transform_f64(m, v, bias, out, &thresh[ti]);
                mix(ab);
                for (int r = 0; r < 3; r++)
                    mix(d_bits(out[r]));
                cases++;
            }
            float fa[3] = {1.5f, 5.25f, 9.0f};
            float fb[3] = {2.5f, 1.25f, 3.0f};
            float ftmp = 0.0f, fdst[3] = {0, 0, 0};
            b2_vec3_f32_coalesced(fa, fb, &ftmp, fdst);
            mix(d_bits((double)ftmp));
            for (int r = 0; r < 3; r++)
                mix(d_bits((double)fdst[r]));
            cases++;
        }
    }
}

// B1: FXSAVE/FXRSTOR coherence, MMX/emms x87 transition without corruption, fldcw/ldmxcsr mode switching.
__attribute__((noinline)) static void b1_dirty_fxsave(const double *in, Image *img_save, Image *img_restored, double *out) {
    __asm__ volatile(
        "fldl 16(%[in])\n\t"
        "fldl 8(%[in])\n\t"
        "fldl (%[in])\n\t"
        "faddl 24(%[in])\n\t"
        "fxch %%st(1)\n\t"
        "fmull 32(%[in])\n\t"
        "fxch %%st(2)\n\t"
        "fsubl 40(%[in])\n\t"
        "fxsave64 (%[s1])\n\t"
        "fninit\n\t"
        "fxrstor64 (%[s1])\n\t"
        "fxsave64 (%[s2])\n\t"
        "fstpl (%[out])\n\t"
        "fstpl 8(%[out])\n\t"
        "fstpl 16(%[out])\n\t"
        : : [in] "r"(in), [s1] "r"(img_save), [s2] "r"(img_restored), [out] "r"(out)
        : "memory");
}

__attribute__((noinline)) static void b1_mmx_then_x87(const uint64_t *mm_in, const double *fp_in, Image *img_mmx, uint64_t *mm_out, double *fp_out) {
    __asm__ volatile(
        // First do dirty x87 ops
        "fldl (%[fpin])\n\t"
        "faddl 8(%[fpin])\n\t"
        // Now run MMX operations while x87 stack had valid fp_d[]!
        "movq (%[mmin]), %%mm0\n\t"
        "movq 8(%[mmin]), %%mm1\n\t"
        "paddd %%mm0, %%mm1\n\t"
        "movq %%mm1, (%[mmout])\n\t"
        "fxsave64 (%[immx])\n\t"
        // emms + immediate coalesced x87 Turbo sequence
        "emms\n\t"
        "fldl (%[fpin])\n\t"
        "fmull 8(%[fpin])\n\t"
        "faddl 16(%[fpin])\n\t"
        "fstpl (%[fpout])\n\t"
        "fldl 8(%[fpin])\n\t"
        "fsubl (%[fpin])\n\t"
        "fstpl 8(%[fpout])\n\t"
        : : [mmin] "r"(mm_in), [fpin] "r"(fp_in), [immx] "r"(img_mmx), [mmout] "r"(mm_out), [fpout] "r"(fp_out)
        : "memory");
}

__attribute__((noinline)) static void b1_mode_switch_turbo(const double *in, uint16_t cw1, uint16_t cw2, uint32_t mx1, uint32_t mx2, double *out) {
    __asm__ volatile(
        "fldcw %[cw1]\n\t"
        "ldmxcsr %[mx1]\n\t"
        "fldl (%[in])\n\t"
        "faddl 8(%[in])\n\t"
        "fstpl (%[out])\n\t"
        "fldcw %[cw2]\n\t"
        "ldmxcsr %[mx2]\n\t"
        "fldl 8(%[in])\n\t"
        "fmull 16(%[in])\n\t"
        "fstpl 8(%[out])\n\t"
        "fldcw %[cw1]\n\t"
        "ldmxcsr %[mx1]\n\t"
        : : [in] "r"(in), [cw1] "m"(cw1), [cw2] "m"(cw2), [mx1] "m"(mx1), [mx2] "m"(mx2), [out] "r"(out)
        : "memory");
}

__attribute__((noinline)) static void b1_emms_direct_x87(const double *in, double *out) {
    __asm__ volatile(
        "fldl (%[in])\n\t"
        "faddl 8(%[in])\n\t"
        "emms\n\t"
        "fldl (%[in])\n\t"
        "fmull 8(%[in])\n\t"
        "faddl 16(%[in])\n\t"
        "fstpl (%[out])\n\t"
        : : [in] "r"(in), [out] "r"(out)
        : "memory");
}

static const uint64_t mm_pairs[3][2] = {
    {0x0000000100000002ULL, 0x0000000300000004ULL},
    {0x3ff0000000000001ULL, 0x7ff0000000000000ULL},
    {0xffffffff12345678ULL, 0x80000000abcdef01ULL},
};

static void test_b1(void) {
    static const double vals[6] = {1.5, 2.25, 3.0, 0.5, 4.0, 1.25};
    static const uint16_t cws[2] = {0x027Fu, 0x037Fu};
    for (int i = 0; i < 2; i++) {
        Image s1 = {0}, s2 = {0};
        double out[3] = {0, 0, 0};
        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cws[i]));
        b1_dirty_fxsave(vals, &s1, &s2, out);
        mix_fx_regs(&s1, true);
        mix_fx_regs(&s2, true);
        for (int k = 0; k < 3; k++)
            mix(d_bits(out[k]));
        cases++;
    }

    // MMX + emms + x87 Turbo interleaving (fxsave MMX aliasing tested separately under a0=3; Rosetta skips MMX->x87 FXSAVE).
    for (int i = 0; i < 3; i++) {
        Image immx = {0};
        uint64_t mm_out = 0;
        double fp_out[2] = {0, 0}, direct_out = 0;
        __asm__ volatile("fninit\n\tmovw $0x027f, %%ax\n\tpushq %%rax\n\tfldcw (%%rsp)\n\tpopq %%rax" : : : "rax", "memory");
        b1_mmx_then_x87(mm_pairs[i], vals, &immx, &mm_out, fp_out);
        mix(mm_out);
        mix(d_bits(fp_out[0]));
        mix(d_bits(fp_out[1]));
        b1_emms_direct_x87(vals, &direct_out);
        mix(d_bits(direct_out));
        cases += 2;
    }

    // fldcw + ldmxcsr toggles with exact binary ops (valid in all rounding modes)
    {
        double out[2] = {0, 0};
        __asm__ volatile("fninit");
        b1_mode_switch_turbo(vals, 0x027Fu, 0x0E7Fu, 0x1F80u, 0x3F80u, out);
        mix(d_bits(out[0]));
        mix(d_bits(out[1]));
        b1_mode_switch_turbo(vals, 0x027Fu, 0x037Fu, 0x1F80u, 0x5F80u, out);
        mix(d_bits(out[0]));
        mix(d_bits(out[1]));
        __asm__ volatile("fninit");
        cases += 2;
    }
}

static int verify_mmx_fxsave(void) {
    static const double vals[6] = {1.5, 2.25, 3.0, 0.5, 4.0, 1.25};
    for (int i = 0; i < 3; i++) {
        Image immx = {0};
        uint64_t mm_out = 0;
        double fp_out[2] = {0, 0};
        __asm__ volatile("fninit\n\tmovw $0x027f, %%ax\n\tpushq %%rax\n\tfldcw (%%rsp)\n\tpopq %%rax" : : : "rax", "memory");
        b1_mmx_then_x87(mm_pairs[i], vals, &immx, &mm_out, fp_out);
        uint64_t r0 = 0, r1 = 0;
        uint16_t e0 = 0, e1 = 0;
        memcpy(&r0, immx.regs[0], 8);
        memcpy(&e0, immx.regs[0] + 8, 2);
        memcpy(&r1, immx.regs[1], 8);
        memcpy(&e1, immx.regs[1] + 8, 2);
        if (immx.sw != 0 || immx.tags != 0xFF || r0 != mm_pairs[i][0] || e0 != 0xFFFF || r1 != mm_out || e1 != 0xFFFF) {
            printf("FAIL mmx_fxsave case %d sw=%x tags=%x r0=%016llx:%04x r1=%016llx:%04x (mm_out=%016llx)\n",
                i, immx.sw, immx.tags, r0, e0, r1, e1, mm_out);
            return 1;
        }
    }
    printf("PASS mmx_fxsave\n");
    return 0;
}

__attribute__((noinline)) static void run_f80_m80(const uint8_t *in10, uint8_t *out10) {
    __asm__ volatile(
        "fldt (%[in])\n\t"
        "fadd %%st(0)\n\t"
        "fstpt (%[out])\n\t"
        : : [in] "r"(in10), [out] "r"(out10)
        : "memory");
}

__attribute__((noinline)) static void run_coalesced_trans(const double *args, double *out) {
    __asm__ volatile(
        "fldl (%[a])\n\t"
        "fsin\n\t"
        "fmull 8(%[a])\n\t"
        "fstpl (%[o])\n\t"
        "fldl 16(%[a])\n\t"
        "fcos\n\t"
        "fstpl 8(%[o])\n\t"
        "fldl 24(%[a])\n\t"
        "fsincos\n\t"
        "fstpl 16(%[o])\n\t"
        "fstpl 24(%[o])\n\t"
        "fldl 32(%[a])\n\t"
        "fptan\n\t"
        "fstpl 32(%[o])\n\t"
        "fstpl 40(%[o])\n\t"
        "fldl 40(%[a])\n\t"
        "fldl 48(%[a])\n\t"
        "fpatan\n\t"
        "fstpl 48(%[o])\n\t"
        "fldl 56(%[a])\n\t"
        "f2xm1\n\t"
        "fstpl 56(%[o])\n\t"
        "fldl 64(%[a])\n\t"
        "fldl 72(%[a])\n\t"
        "fyl2x\n\t"
        "fstpl 64(%[o])\n\t"
        "fldl 80(%[a])\n\t"
        "fldl 88(%[a])\n\t"
        "fyl2xp1\n\t"
        "fstpl 72(%[o])\n\t"
        : : [a] "r"(args), [o] "r"(out)
        : "memory");
}

static int verify_pc0_d3d9(void) {
    static const uint16_t cws[6] = {0x007Fu, 0x003Fu, 0x017Fu, 0x0F3Fu, 0x077Fu, 0x007Fu};
    uint64_t tmp_hash = 0xcbf29ce484222325ULL;
    for (int ci = 0; ci < 6; ci++) {
        uint16_t cw = cws[ci];
        uint16_t trunc_cw = (uint16_t)((cw & ~0x0C00u) | 0x0C00u);
        uint32_t mx1 = 0x1F80u, mx2 = 0x9FC0u;
        double out_d[4] = {0};
        int32_t i32 = 0;
        int64_t i64 = 0;
        uint64_t branch_bits = 0;
        static const double args[4] = {1.5, 2.25, 0.5, 9.0};
        for (int iter = 0; iter < 500; iter++) {
            double a = args[0] + (iter & 7) * 0.125;
            double b = args[1] + (iter & 3) * 0.25;
            double c = args[2];
            double r9 = args[3] + (iter & 3);
            __asm__ volatile(
                "fninit\n\t"
                "fldcw %[cw]\n\t"
                "ldmxcsr %[mx2]\n\t"
                "fldl %[a]\n\t"
                "faddl %[b]\n\t"
                "fmull %[c]\n\t"
                "fsubl %[b]\n\t"
                "fdivl %[a]\n\t"
                "fstpl %[o0]\n\t"
                "fldl %[r9]\n\t"
                "fsqrt\n\t"
                "fstpl %[o1]\n\t"
                "fldl %[o0]\n\t"
                "fcompl %[o1]\n\t"
                "fnstsw %%ax\n\t"
                "testb $0x45, %%ah\n\t"
                "je 1f\n\t"
                "movq $1, %[br]\n\t"
                "jmp 2f\n\t"
                "1:\n\t"
                "movq $2, %[br]\n\t"
                "2:\n\t"
                "fldl %[a]\n\t"
                "fldl %[b]\n\t"
                "fcomip %%st(1), %%st(0)\n\t"
                "fstp %%st(0)\n\t"
                "jbe 3f\n\t"
                "orq $4, %[br]\n\t"
                "3:\n\t"
                "fldl %[b]\n\t"
                "fldcw %[tcw]\n\t"
                "fistpl %[i32]\n\t"
                "fldcw %[cw]\n\t"
                "fldl %[a]\n\t"
                "fmull %[r9]\n\t"
                "fldcw %[tcw]\n\t"
                "fistpq %[i64]\n\t"
                "fldcw %[cw]\n\t"
                "ldmxcsr %[mx1]\n\t"
                "fldl %[o1]\n\t"
                "faddl %[o0]\n\t"
                "fstpl %[o2]\n\t"
                : [o0] "=m"(out_d[0]), [o1] "=m"(out_d[1]), [o2] "=m"(out_d[2]),
                  [i32] "=m"(i32), [i64] "=m"(i64), [br] "+r"(branch_bits)
                : [cw] "m"(cw), [tcw] "m"(trunc_cw), [mx1] "m"(mx1), [mx2] "m"(mx2),
                  [a] "m"(a), [b] "m"(b), [c] "m"(c), [r9] "m"(r9)
                : "rax", "cc", "memory");
            tmp_hash = (tmp_hash ^ d_bits(out_d[0])) * 0x100000001b3ULL; tmp_hash ^= tmp_hash >> 29;
            tmp_hash = (tmp_hash ^ d_bits(out_d[1])) * 0x100000001b3ULL; tmp_hash ^= tmp_hash >> 29;
            tmp_hash = (tmp_hash ^ d_bits(out_d[2])) * 0x100000001b3ULL; tmp_hash ^= tmp_hash >> 29;
            tmp_hash = (tmp_hash ^ (uint64_t)(uint32_t)i32) * 0x100000001b3ULL; tmp_hash ^= tmp_hash >> 29;
            tmp_hash = (tmp_hash ^ (uint64_t)i64) * 0x100000001b3ULL; tmp_hash ^= tmp_hash >> 29;
            tmp_hash = (tmp_hash ^ branch_bits) * 0x100000001b3ULL; tmp_hash ^= tmp_hash >> 29;
        }
    }
    printf("PASS x87 pc0 hash=%016llx\n", tmp_hash);
    return 0;
}

static int verify_fcmov(void) {
    static const double pairs[4][2] = {
        {1.0, 2.0},   // a < b
        {2.5, 2.5},   // a == b
        {3.5, -1.0},  // a > b
        {0.0, 0.0},   // overridden with NaN for unordered
    };
    static const uint8_t pi80[10] = {0x35, 0xc2, 0x68, 0x21, 0xa2, 0xda, 0x0f, 0xc9, 0x00, 0x40};
    uint64_t nan_bits = 0x7FF8000000000123ULL;
    double nan_v = 0;
    memcpy(&nan_v, &nan_bits, 8);
    uint64_t h = 0xcbf29ce484222325ULL;
    uint16_t cw = 0x027Fu;

    for (int p = 0; p < 4; p++) {
        double a = (p == 3) ? nan_v : pairs[p][0];
        double b = pairs[p][1];
        double out[12] = {0};
        uint64_t fl = 0;
        // Turbo path: fcomi + all 8 fcmovcc variants + rm==0 + RFLAGS preservation check
        __asm__ volatile(
            "fninit\n\tfldcw %[cw]\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\t"
            "pushfq\n\tpopq %[fl]\n\t"
            "fstp %%st(0)\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovb %%st(1), %%st(0)\n\tfstpl %[o0]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovnb %%st(1), %%st(0)\n\tfstpl %[o1]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmove %%st(1), %%st(0)\n\tfstpl %[o2]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovne %%st(1), %%st(0)\n\tfstpl %[o3]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovbe %%st(1), %%st(0)\n\tfstpl %[o4]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovnbe %%st(1), %%st(0)\n\tfstpl %[o5]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovu %%st(1), %%st(0)\n\tfstpl %[o6]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovnu %%st(1), %%st(0)\n\tfstpl %[o7]\n\tfstp %%st(0)\n\t"
            "fldl %[b]\n\tfldl %[a]\n\tfcomi %%st(1), %%st(0)\n\tfcmovb %%st(0), %%st(0)\n\tfcmovnb %%st(0), %%st(0)\n\tfstpl %[o8]\n\tfstp %%st(0)\n\t"
            : [fl] "=&r"(fl), [o0] "=m"(out[0]), [o1] "=m"(out[1]), [o2] "=m"(out[2]), [o3] "=m"(out[3]),
              [o4] "=m"(out[4]), [o5] "=m"(out[5]), [o6] "=m"(out[6]), [o7] "=m"(out[7]), [o8] "=m"(out[8])
            : [cw] "m"(cw), [a] "m"(a), [b] "m"(b)
            : "cc", "memory");
        mix_h(&h, fl & 0x8D5ULL);
        for (int k = 0; k < 9; k++)
            mix_h(&h, d_bits(out[k]));

        // Standalone path (non-Turbo brackets clc/stc around single fcmov* and 80-bit source)
        uint64_t fl_after = 0;
        uint8_t out80[10] = {0};
        for (int take = 0; take < 2; take++) {
            double s0 = 11.25, s1 = -7.5;
            __asm__ volatile(
                "fninit\n\tfldcw %[cw]\n\t"
                "fldl %[s1]\n\tfldl %[s0]\n\t"
                "movq %[flg], %%rax\n\tpushq %%rax\n\tpopfq\n\t"
                "fcmovb %%st(1), %%st(0)\n\t"
                "pushfq\n\tpopq %[fa]\n\t"
                "fstpl %[o9]\n\tfstp %%st(0)\n\t"
                "fldl %[s1]\n\tfldl %[s0]\n\t"
                "movq %[flg], %%rax\n\tpushq %%rax\n\tpopfq\n\t"
                "fcmovu %%st(1), %%st(0)\n\t"
                "fstpl %[o10]\n\tfstp %%st(0)\n\t"
                "fldl %[s1]\n\tfldl %[s0]\n\t"
                "movq %[flg], %%rax\n\tpushq %%rax\n\tpopfq\n\t"
                "fcmovnu %%st(1), %%st(0)\n\t"
                "fstpl %[o11]\n\tfstp %%st(0)\n\t"
                "fldt (%[pi])\n\tfldl %[s0]\n\t"
                "movq %[flg], %%rax\n\tpushq %%rax\n\tpopfq\n\t"
                "fcmovbe %%st(1), %%st(0)\n\t"
                "fstpt (%[o80])\n\tfstp %%st(0)\n\t"
                : [fa] "=&r"(fl_after), [o9] "=m"(out[9]), [o10] "=m"(out[10]), [o11] "=m"(out[11])
                : [cw] "m"(cw), [s0] "m"(s0), [s1] "m"(s1), [flg] "r"((uint64_t)(take ? 0x0045ULL : 0x0002ULL)),
                  [pi] "r"(pi80), [o80] "r"(out80)
                : "rax", "cc", "memory");
            mix_h(&h, fl_after & 0x8D5ULL);
            mix_h(&h, d_bits(out[9]));
            mix_h(&h, d_bits(out[10]));
            mix_h(&h, d_bits(out[11]));
            if (p != 3) {
                uint64_t lo = 0; uint16_t ex = 0;
                memcpy(&lo, out80, 8); memcpy(&ex, out80 + 8, 2);
                mix_h(&h, lo); mix_h(&h, ex);
            }
        }

        // FUCOMPP (DA E9) standalone and in Turbo
        uint16_t sw1 = 0, sw2 = 0;
        __asm__ volatile(
            "fninit\n\tfldcw %[cw]\n\t"
            "fldl %[b]\n\tfldl %[a]\n\t"
            "clc\n\tfucompp\n\tclc\n\t"
            "fnstsw %[sw1]\n\t"
            "fldl %[b]\n\tfldl %[a]\n\t"
            "fucompp\n\tfnstsw %[sw2]\n\t"
            : [sw1] "=m"(sw1), [sw2] "=m"(sw2)
            : [cw] "m"(cw), [a] "m"(a), [b] "m"(b)
            : "cc", "memory");
        mix_h(&h, sw1);
        mix_h(&h, sw2);
    }

    // Stack underflow (#IS) on empty stack
    uint16_t sw_uf = 0;
    __asm__ volatile(
        "fninit\n\tfcmovb %%st(1), %%st(0)\n\tfnstsw %[sw]\n\tfninit\n\t"
        : [sw] "=m"(sw_uf) : : "cc", "memory");
    mix_h(&h, sw_uf);
    printf("PASS x87 fcmov hash=%016llx\n", h);
    return 0;
}

int flat_main(unsigned long a0, unsigned long a1) {
    (void)a1;
    if (a0 == 3)
        return verify_mmx_fxsave();
    if (a0 == 4)
        return verify_pc0_d3d9();
    if (a0 == 5)
        return verify_fcmov();
    test_b2();
    test_b1();
    if (a0 == 1) {
        // 80-bit pi: 0x4000 c90fdaa2 2168c235 (low 11 bits non-zero)
        static const uint8_t pi80[10] = {0x35, 0xc2, 0x68, 0x21, 0xa2, 0xda, 0x0f, 0xc9, 0x00, 0x40};
        uint8_t out80[10] = {0};
        uint16_t cw = 0x037Fu;
        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw));
        run_f80_m80(pi80, out80);
        uint64_t lo = 0;
        uint16_t exp = 0;
        memcpy(&lo, out80, 8);
        memcpy(&exp, out80 + 8, 2);
        printf("f80_m80 lo=%016llx exp=%04x\n", lo, exp);
    } else if (a0 == 2) {
        static const double args[12] = {0.75, 2.0, -0.5, 1.25, 0.4, 3.0, -4.0, 0.5, 2.0, 8.0, 3.0, 0.25};
        double out[10] = {0};
        uint16_t cw = 0x027Fu;
        __asm__ volatile("fninit\n\tfldcw %0" : : "m"(cw));
        run_coalesced_trans(args, out);
        printf("trans");
        for (int i = 0; i < 10; i++)
            printf(" %016llx", d_bits(out[i]));
        printf("\n");
    } else {
        printf("PASS x87 stage_b %llu cases hash=%016llx\n", cases, hash);
    }
    return 0;
}
