#!/usr/bin/env python3
"""Standalone correctness & throughput test for inline x87 FILD m64 (DF /5) and FISTTP/FISTP m64
across accurate, balanced, and fast modes in BOTH 64-bit and 32-bit compatibility modes.

Covers:
  - Edge-case int64 values: 0, +-1, +-42, INT32_MIN/MAX, +-(2^52-1), +-2^52,
    +-(2^53-1), +-2^53, +-(2^53+1), +-(2^53+3), +-(2^62-1), +-2^62, +-(2^62+1),
    INT64_MAX-1, INT64_MAX, INT64_MIN+1, INT64_MIN
  - Exact 80-bit FXSAVE representation & zero MXCSR pollution in every mode
  - FILD m64 -> FSTP m80 exact 10-byte store
  - FILD m64 -> FISTTP/FISTP m64 round-trip (standalone & fused/folded)
  - FILD m64 -> FADD m64 -> FISTTP/FISTP m64 under all 4 FCW.RC modes (RN/RM/RP/RZ)
  - Mid-span FILD m64 (fldl; fildll; faddp; fisttpll) for both small and wide int64
  - Stack-full #IS overflow (small & wide int64, standalone & fused)
  - Unmapped-page #PF on FILD m64 load and FISTTP m64 store (verifies CR2 & untouched x87 stack)
  - EFLAGS preservation across FILD m64 (small & wide)
  - FISTTP m16 (DF /1) & FISTTP m32 (DB /1) truncation under all 4 FCW.RC modes
  - Microbenchmarks (both 64-bit & 32-bit compat):
      x87_fild_fisttp_i64, x87_fild_fistp_i64, x87_fild_fistp_i32, x87_fild_m64_wide_rt

Usage:
  python3 Source/HybridHypervisor/Tests/test-x87-fild64.py [--modes accurate,balanced,fast] [--bench-only]
"""
import argparse
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HV_ROOT = os.path.abspath(os.path.join(HERE, ".."))
X86_DIR = os.path.join(HERE, "x86")
COMPAT_DIR = os.path.join(X86_DIR, "compat")
ENGINE = os.path.join(HV_ROOT, ".build", "release", "engine-run")

# Shared C test suite compiled for both 64-bit (kernel) and 32-bit (ring-3 compat).
SHARED_TESTS_H = r"""
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;
typedef int32_t  i32;
typedef int16_t  i16;

#define NOINLINE __attribute__((noinline))

typedef struct {
    u16 cw, sw;
    u8  tags, rsv;
    u16 op;
    u64 ip, dp;
    u32 mxcsr, mxcsr_mask;
    u8  regs[8][16];
    u8  rest[352];
} __attribute__((aligned(16))) FxImage;

static inline u64 rd_tsc(void) {
    u32 a, d;
    __asm__ __volatile__("rdtsc" : "=a"(a), "=d"(d));
    return ((u64)d << 32) | a;
}

static void mem_zero(void *p, u32 n) {
    u8 *b = (u8 *)p;
    for (u32 i = 0; i < n; i++) b[i] = 0;
}

static void expected_f80_exact(i64 v, u64 *out_mm, u16 *out_exp) {
    if (v == 0) { *out_mm = 0; *out_exp = 0; return; }
    u16 sign = (v < 0) ? 0x8000u : 0u;
    u64 mag = (v < 0) ? (u64)(-(u64)v) : (u64)v;
    int lz = __builtin_clzll(mag);
    *out_mm = mag << lz;
    *out_exp = (u16)(sign | (u16)(16383 + 63 - lz));
}

static const i64 EDGE_VALS[] = {
    0LL,
    1LL,
    -1LL,
    42LL,
    -42LL,
    2147483647LL,
    -2147483648LL,
    (1LL << 52) - 1LL,
    -((1LL << 52) - 1LL),
    (1LL << 52),
    -(1LL << 52),
    (1LL << 53) - 1LL,
    -((1LL << 53) - 1LL),
    (1LL << 53),
    -(1LL << 53),
    (1LL << 53) + 1LL,
    -((1LL << 53) + 1LL),
    (1LL << 53) + 3LL,
    -((1LL << 53) + 3LL),
    (1LL << 62) - 1LL,
    -((1LL << 62) - 1LL),
    (1LL << 62),
    -(1LL << 62),
    (1LL << 62) + 1LL,
    -((1LL << 62) + 1LL),
    0x7FFFFFFFFFFFFFFELL,
    0x7FFFFFFFFFFFFFFFLL,
    (i64)0x8000000000000001ULL,
    (i64)0x8000000000000000ULL,
};
#define N_EDGE ((int)(sizeof(EDGE_VALS) / sizeof(EDGE_VALS[0])))

static volatile u32 g_mxcsr_default = 0x1F80u;
static volatile u16 g_cw_rn = 0x037Fu;
static volatile u16 g_cw_rm = 0x077Fu;
static volatile u16 g_cw_rp = 0x0B7Fu;
static volatile u16 g_cw_rz = 0x0F7Fu;

static NOINLINE void do_fild64_fxsave(const i64 *pv, FxImage *img) {
    u32 mx = g_mxcsr_default;
    __asm__ __volatile__(
        "fninit\n\t"
        "ldmxcsr %[mx]\n\t"
        "fildll (%[pv])\n\t"
#ifdef __x86_64__
        "fxsave64 (%[img])\n\t"
#else
        "fxsave (%[img])\n\t"
#endif
        "fninit\n\t"
        :
        : [pv] "r"(pv), [img] "r"(img), [mx] "m"(mx)
        : "memory"
    );
}

static NOINLINE void do_fild64_fstpt(const i64 *pv, u8 out10[10]) {
    __asm__ __volatile__(
        "fninit\n\t"
        "fildll (%[pv])\n\t"
        "fstpt (%[out])\n\t"
        :
        : [pv] "r"(pv), [out] "r"(out10)
        : "memory"
    );
}

static NOINLINE i64 do_fild64_fisttp64_fused(const i64 *pv) {
    i64 w = 0;
    __asm__ __volatile__(
        "fildll (%[pv])\n\t"
        "fisttpll %[w]\n\t"
        : [w] "=m"(w)
        : [pv] "r"(pv)
        : "memory"
    );
    return w;
}

static NOINLINE i64 do_fild64_fistp64_fused(const i64 *pv) {
    i64 w = 0;
    __asm__ __volatile__(
        "fildll (%[pv])\n\t"
        "fistpll %[w]\n\t"
        : [w] "=m"(w)
        : [pv] "r"(pv)
        : "memory"
    );
    return w;
}

// Separate blocks (forced via serializing cpuid/barrier? No, indirect jmp or noinline call)
static NOINLINE void do_fild64_only(const i64 *pv) {
    __asm__ __volatile__("fildll (%[pv])\n\t" : : [pv] "r"(pv) : "memory");
}
static NOINLINE i64 do_fisttp64_only(void) {
    i64 w = 0;
    __asm__ __volatile__("fisttpll %[w]\n\t" : [w] "=m"(w) : : "memory");
    return w;
}
static NOINLINE i64 do_fistp64_only(void) {
    i64 w = 0;
    __asm__ __volatile__("fistpll %[w]\n\t" : [w] "=m"(w) : : "memory");
    return w;
}

static NOINLINE i64 do_fild64_fadd_fisttp64(const i64 *pv, const double *pbias) {
    i64 w = 0;
    __asm__ __volatile__(
        "fildll (%[pv])\n\t"
        "faddl (%[pb])\n\t"
        "fisttpll %[w]\n\t"
        : [w] "=m"(w)
        : [pv] "r"(pv), [pb] "r"(pbias)
        : "memory"
    );
    return w;
}

static NOINLINE i64 do_fild64_fadd_fistp64(const i64 *pv, const double *pbias, u16 cw) {
    i64 w = 0;
    __asm__ __volatile__(
        "fldcw %[cw]\n\t"
        "fildll (%[pv])\n\t"
        "faddl (%[pb])\n\t"
        "fistpll %[w]\n\t"
        "fldcw %[rn]\n\t"
        : [w] "=m"(w)
        : [pv] "r"(pv), [pb] "r"(pbias), [cw] "m"(cw), [rn] "m"(g_cw_rn)
        : "memory"
    );
    return w;
}

static NOINLINE i64 do_midspan_fld_fild64_faddp_fisttp64(const double *pa, const i64 *pb, u16 cw) {
    i64 w = 0;
    __asm__ __volatile__(
        "fldcw %[cw]\n\t"
        "fldl (%[pa])\n\t"
        "fildll (%[pb])\n\t"
        "faddp %%st(0), %%st(1)\n\t"
        "fisttpll %[w]\n\t"
        "fldcw %[rn]\n\t"
        : [w] "=m"(w)
        : [pa] "r"(pa), [pb] "r"(pb), [cw] "m"(cw), [rn] "m"(g_cw_rn)
        : "memory"
    );
    return w;
}

static NOINLINE void do_fild64_overflow(const i64 *pv, FxImage *img) {
    __asm__ __volatile__(
        "fninit\n\t"
        "fld1\n\t" "fld1\n\t" "fld1\n\t" "fld1\n\t"
        "fld1\n\t" "fld1\n\t" "fld1\n\t" "fld1\n\t"
        "fildll (%[pv])\n\t"
#ifdef __x86_64__
        "fxsave64 (%[img])\n\t"
#else
        "fxsave (%[img])\n\t"
#endif
        "fninit\n\t"
        :
        : [pv] "r"(pv), [img] "r"(img)
        : "memory"
    );
}

static NOINLINE void do_fild64_overflow_fused(const i64 *pv, FxImage *img) {
    double one = 1.0;
    __asm__ __volatile__(
        "fninit\n\t"
        "fld1\n\t" "fld1\n\t" "fld1\n\t" "fld1\n\t"
        "fld1\n\t" "fld1\n\t" "fld1\n\t" "fld1\n\t"
        "fildll (%[pv])\n\t"
        "faddl %[one]\n\t"
#ifdef __x86_64__
        "fxsave64 (%[img])\n\t"
#else
        "fxsave (%[img])\n\t"
#endif
        "fninit\n\t"
        :
        : [pv] "r"(pv), [img] "r"(img), [one] "m"(one)
        : "memory"
    );
}

static NOINLINE u32 do_fild64_eflags_check(const i64 *pv, u32 in_flags) {
    u32 out_flags = 0;
#ifdef __x86_64__
    u64 in64 = (u64)in_flags | 2ULL;
    u64 out64 = 0;
    __asm__ __volatile__(
        "fninit\n\t"
        "pushq %[inf]\n\t"
        "popfq\n\t"
        "fildll (%[pv])\n\t"
        "pushfq\n\t"
        "popq %[outf]\n\t"
        "fninit\n\t"
        : [outf] "=&r"(out64)
        : [pv] "r"(pv), [inf] "r"(in64)
        : "cc", "memory"
    );
    out_flags = (u32)out64;
#else
    u32 in32 = in_flags | 2u;
    __asm__ __volatile__(
        "fninit\n\t"
        "pushl %[inf]\n\t"
        "popfl\n\t"
        "fildll (%[pv])\n\t"
        "pushfl\n\t"
        "popl %[outf]\n\t"
        "fninit\n\t"
        : [outf] "=&r"(out_flags)
        : [pv] "r"(pv), [inf] "r"(in32)
        : "cc", "memory"
    );
#endif
    return out_flags & 0x8D5u;
}

static NOINLINE i32 do_fisttp32_with_cw(const double *pd, u16 cw) {
    i32 w = 0;
    __asm__ __volatile__(
        "fldcw %[cw]\n\t"
        "fldl (%[pd])\n\t"
        "fisttpl %[w]\n\t"
        "fldcw %[rn]\n\t"
        : [w] "=m"(w)
        : [pd] "r"(pd), [cw] "m"(cw), [rn] "m"(g_cw_rn)
        : "memory"
    );
    return w;
}

static NOINLINE i16 do_fisttp16_with_cw(const double *pd, u16 cw) {
    i16 w = 0;
    __asm__ __volatile__(
        "fldcw %[cw]\n\t"
        "fldl (%[pd])\n\t"
        "fisttps %[w]\n\t"
        "fldcw %[rn]\n\t"
        : [w] "=m"(w)
        : [pd] "r"(pd), [cw] "m"(cw), [rn] "m"(g_cw_rn)
        : "memory"
    );
    return w;
}

static NOINLINE u64 bench_fild_fisttp_i64(const i64 *in, i64 *out, int len, int reps) {
    double bias = 17.75;
    u64 acc = 0;
    for (int r = 0; r < reps; r++) {
        for (int i = 0; i < len; i++) {
            i64 v = in[i];
            i64 w;
            __asm__ __volatile__(
                "fildll   %[v]\n\t"
                "faddl    %[bias]\n\t"
                "fisttpll %[w]\n\t"
                : [w] "=m"(w)
                : [v] "m"(v), [bias] "m"(bias)
                : "memory"
            );
            out[i] = w;
            acc += (u64)w;
        }
    }
    return acc;
}

static NOINLINE u64 bench_fild_fistp_i64(const i64 *in, i64 *out, int len, int reps) {
    double bias = 17.75;
    u64 acc = 0;
    for (int r = 0; r < reps; r++) {
        for (int i = 0; i < len; i++) {
            i64 v = in[i];
            i64 w;
            __asm__ __volatile__(
                "fildll  %[v]\n\t"
                "faddl   %[bias]\n\t"
                "fistpll %[w]\n\t"
                : [w] "=m"(w)
                : [v] "m"(v), [bias] "m"(bias)
                : "memory"
            );
            out[i] = w;
            acc += (u64)w;
        }
    }
    return acc;
}

static NOINLINE u64 bench_fild_fistp_i32(const i32 *in, i32 *out, int len, int reps) {
    double scale = 1.25;
    double bias  = 3.5;
    u64 acc = 0;
    for (int r = 0; r < reps; r++) {
        for (int i = 0; i < len; i++) {
            i32 v = in[i];
            i32 w;
            __asm__ __volatile__(
                "fildl  %[v]\n\t"
                "fmull  %[scale]\n\t"
                "faddl  %[bias]\n\t"
                "fistpl %[w]\n\t"
                : [w] "=m"(w)
                : [v] "m"(v), [scale] "m"(scale), [bias] "m"(bias)
                : "memory"
            );
            out[i] = w;
            acc += (u32)w;
        }
    }
    return acc;
}

static NOINLINE u64 bench_fild_wide_rt_i64(const i64 *in, i64 *out, int len, int reps) {
    u64 acc = 0;
    for (int r = 0; r < reps; r++) {
        for (int i = 0; i < len; i++) {
            i64 v = in[i];
            i64 w;
            __asm__ __volatile__(
                "fildll   %[v]\n\t"
                "fisttpll %[w]\n\t"
                : [w] "=m"(w)
                : [v] "m"(v)
                : "memory"
            );
            out[i] = w;
            acc += (u64)w;
        }
    }
    return acc;
}

// mode_id: 0 = accurate, 1 = balanced, 2 = fast
static u32 run_fild64_suite(u32 mode_id, int bench_only) {
    u32 fails = 0;
    FxImage img;

    if (!bench_only) {
        // Test A, B, C: all 29 edge values across FXSAVE, FSTPT, FISTTP/FISTP (fused & standalone)
        for (int i = 0; i < N_EDGE; i++) {
            i64 v = EDGE_VALS[i];
            u64 want_mm = 0, got_mm = 0;
            u16 want_exp = 0, got_exp = 0;
            expected_f80_exact(v, &want_mm, &want_exp);

            // A: FXSAVE 80-bit + TOP/FTW/C1/MXCSR
            mem_zero(&img, sizeof(img));
            do_fild64_fxsave(&v, &img);
            got_mm  = *(const u64 *)(img.regs[0]);
            got_exp = *(const u16 *)(img.regs[0] + 8);
            u16 top = (img.sw >> 11) & 7u;
            u16 c1  = (img.sw >> 9) & 1u;
            if (got_mm != want_mm || got_exp != want_exp || top != 7 || img.tags != 0x80 || c1 != 0) {
                t_fail("fxsave", i, got_mm, want_mm, ((u64)got_exp << 32) | ((u64)want_exp << 16) | img.sw);
                fails++;
            }
            if ((uintptr_t)img.dp != (uintptr_t)&v || (img.op & 0x738) != 0x728) {
                t_fail("fild_env", i, (uintptr_t)img.dp, (uintptr_t)&v, img.op);
                fails++;
            }
            if ((img.mxcsr & 0x3Fu) != 0) {
                t_fail("mxcsr_polluted", i, img.mxcsr, 0x1F80u, (u64)v);
                fails++;
            }

            // B: FILD m64 -> FSTP m80
            u8 b10[10] = {0};
            do_fild64_fstpt(&v, b10);
            got_mm  = *(const u64 *)b10;
            got_exp = *(const u16 *)(b10 + 8);
            if (got_mm != want_mm || got_exp != want_exp) {
                t_fail("fstpt", i, got_mm, want_mm, ((u64)got_exp << 16) | want_exp);
                fails++;
            }

            // C: FILD m64 -> FISTTP/FISTP m64 (both fused & standalone)
            i64 want_i = v;
            i64 g1 = do_fild64_fisttp64_fused(&v);
            i64 g2 = do_fild64_fistp64_fused(&v);
            do_fild64_only(&v);
            i64 g3 = do_fisttp64_only();
            do_fild64_only(&v);
            i64 g4 = do_fistp64_only();
            if (g1 != want_i || g2 != want_i || g3 != want_i || g4 != want_i) {
                t_fail("roundtrip", i, (u64)g1, (u64)want_i, ((u64)(g2 != want_i) << 8) | ((u64)(g3 != want_i) << 4) | (u64)(g4 != want_i));
                fails++;
            }
        }

        // The integer result alone cannot detect a lost PE, a stale C1
        // or a saved data pointer still referring to the input operand.
        {
            static const double offsets[] = {0, -0.5, 1.0, 17.75, -17.75, 0.5, 0};
            static const i64 inputs[] = {0, 0, -1, 50, -50, (1LL<<51), (1LL<<55)};
            static const i64 outputs[] = {0, 0, 0, 67, -67, (1LL<<51), (1LL<<55)};
            for (int i = 0; i < 7; ++i) {
                i64 out;
                u16 pe = (i == 1 || i == 3 || i == 4 || i == 5) ? 0x20 : 0;
                __asm__ __volatile__(
                    "fninit\n\t"
                    "fildll %[v]\n\t"
                    "faddl %[b]\n\t"
                    "fisttpll %[w]\n\t"
#ifdef __x86_64__
                    "fxsave64 %[img]\n\t"
#else
                    "fxsave %[img]\n\t"
#endif
                    "fninit\n\t"
                    : [w] "=m"(out), [img] "=m"(img)
                    : [v] "m"(inputs[i]), [b] "m"(offsets[i])
                    : "memory");
                if (out != outputs[i] || (img.sw & 0x3a3f) != pe || img.tags ||
                    (img.op & 0x738) != 0x508 || (uintptr_t)img.dp != (uintptr_t)&out) {
                    t_fail("fisttp_state", i, img.sw, pe, img.op);
                    fails++;
                }
            }
        }

        // MM7 aliases the physical slot holding 1 + 0.5. Entering MMX
        // discards x87 cache tags but must not discard the significand.
        {
            i64 v = 1;
            double half = 0.5;
            u64 bits;
            __asm__ __volatile__(
                "fninit\n\t"
                "fildll %[v]\n\t"
                "faddl %[b]\n\t"
                "movq %%mm7, %[bits]\n\t"
                "emms\n\t"
                "fninit\n\t"
                : [bits] "=m"(bits)
                : [v] "m"(v), [b] "m"(half)
                : "memory");
            if (bits != 0xc000000000000000ULL) {
                t_fail("fadd_mmx", 0, bits, 0xc000000000000000ULL, 0);
                fails++;
            }
        }

        // FISTP rounds per FCW, sets PE on a discarded fraction,
        // and sets C1 only when rounding increased the magnitude.
        {
            static const double offsets[] = {0.75, -0.75, 0.25, -0.25, 0.0};
            static const i64 rounded[4][5] = {
                { 2, -2,  1, -1, 1}, { 1, -2,  1, -2, 1},
                { 2, -1,  2, -1, 1}, { 1, -1,  1, -1, 1}
            };
            for (int rc = 0; rc < 4; ++rc) {
                u16 cw = 0x037fu | (rc << 10);
                for (int i = 0; i < 5; ++i) {
                    i64 v = i & 1 ? -1 : 1, out;
                    u16 sw;
                    __asm__ __volatile__(
                        "fninit\n\t"
                        "fldcw %[cw]\n\t"
                        "fildll %[v]\n\t"
                        "faddl %[b]\n\t"
                        "fistpll %[w]\n\t"
                        "fnstsw %[sw]\n\t"
                        "fninit\n\t"
                        : [w] "=m"(out), [sw] "=m"(sw)
                        : [v] "m"(v), [b] "m"(offsets[i]), [cw] "m"(cw)
                        : "memory");
                    u16 flags = i == 4 ? 0 : rounded[rc][i] == v ? 0x20 : 0x220;
                    if (out != rounded[rc][i] || (sw & 0x3a3f) != flags) {
                        t_fail("fistp_flags", rc*5+i, sw, flags, (u64)out);
                        fails++;
                    }
                }
            }
        }

        // Test D: FILD m64 -> FADD m64 -> FISTTP/FISTP under all 4 FCW.RC modes
        {
            static const i64 base_vals[] = { 0, 100, -100, 1000003LL, -1000003LL, (1LL << 40) + 7LL, -((1LL << 40) + 7LL) };
            static const double biases[] = { 17.75, -17.75, 0.5, -0.5, 1.5, -1.5 };
            for (int bi = 0; bi < 7; bi++) {
                i64 bv = base_vals[bi];
                for (int di = 0; di < 6; di++) {
                    double b = biases[di];
                    // Compute exact expected results for all 4 RCs using integer math on (bv + b_num/4)
                    // b * 4 is exact integer!
                    i64 b4 = (di == 0) ? 71 : (di == 1) ? -71 : (di == 2) ? 2 : (di == 3) ? -2 : (di == 4) ? 6 : -6;
                    i64 num = bv * 4 + b4; // exact quarter-units
                    i64 trunc_v = num / 4; // C99 truncates toward zero
                    i64 rem = num - trunc_v * 4; // in [-3..+3]
                    i64 floor_v = (rem < 0) ? (trunc_v - 1) : trunc_v;
                    i64 ceil_v  = (rem > 0) ? (trunc_v + 1) : trunc_v;
                    i64 rn_v = trunc_v;
                    if (rem == 3 || (rem == 2 && (trunc_v & 1))) rn_v = trunc_v + 1;
                    else if (rem == -3 || (rem == -2 && (trunc_v & 1))) rn_v = trunc_v - 1;

                    // FISTTP must ALWAYS truncate regardless of FCW.RC!
                    static const u16 cws[4] = { 0x037Fu, 0x077Fu, 0x0B7Fu, 0x0F7Fu };
                    for (int rc = 0; rc < 4; rc++) {
                        __asm__ __volatile__("fldcw %0" : : "m"(cws[rc]));
                        i64 gt = do_fild64_fadd_fisttp64(&bv, &b);
                        __asm__ __volatile__("fldcw %0" : : "m"(g_cw_rn));
                        if (gt != trunc_v) {
                            t_fail("fadd_fisttp", bi * 100 + di * 10 + rc, (u64)gt, (u64)trunc_v, rc);
                            fails++;
                        }
                    }

                    i64 g_rn = do_fild64_fadd_fistp64(&bv, &b, g_cw_rn);
                    i64 g_rm = do_fild64_fadd_fistp64(&bv, &b, g_cw_rm);
                    i64 g_rp = do_fild64_fadd_fistp64(&bv, &b, g_cw_rp);
                    i64 g_rz = do_fild64_fadd_fistp64(&bv, &b, g_cw_rz);
                    if (g_rn != rn_v || g_rm != floor_v || g_rp != ceil_v || g_rz != trunc_v) {
                        t_fail("fadd_fistp_rc", bi * 10 + di, (u64)g_rn, (u64)rn_v, (u64)g_rm);
                        fails++;
                    }
                }
            }
        }

        // Test D2: Mid-span FILD m64 (fldl; fildll; faddp; fisttpll) for small and wide values
        {
            double a = 10.75;
            i64 s1 = 123456789012LL;
            i64 r1 = do_midspan_fld_fild64_faddp_fisttp64(&a, &s1, 0x037F);
            if (r1 != 123456789022LL) { t_fail("midspan_small", 0, (u64)r1, 123456789022ULL, 0); fails++; }
            // PC=64 keeps the odd integer exactly. PC=53 rounds the
            // halfway sum to its even neighbour, regardless of host mode.
            i64 w1 = (1LL << 53) + 1LL;
            for (int wide = 0; wide <= 1; ++wide) {
                u16 cw = wide ? 0x037Fu : 0x027Fu;
                for (int bias = 0; bias <= 8; bias += 8) {
                    double addend = bias;
                    i64 got = do_midspan_fld_fild64_faddp_fisttp64(&addend, &w1, cw);
                    i64 want = (1LL << 53) + bias + wide;
                    if (got != want) {
                        t_fail("midspan_wide", bias, (u64)got, (u64)want, cw);
                        fails++;
                    }
                }
            }
        }

        // Test E: Stack-full #IS overflow (small & wide, standalone & fused)
        {
            static const i64 ov_vals[2] = { 42LL, 0x7FFFFFFFFFFFFFFFLL };
            for (int k = 0; k < 2; k++) {
                mem_zero(&img, sizeof(img));
                do_fild64_overflow(&ov_vals[k], &img);
                u64 mm = *(const u64 *)(img.regs[0]);
                u16 exp = *(const u16 *)(img.regs[0] + 8);
                u16 top = (img.sw >> 11) & 7u;
                // IE=0x01, SF=0x40, C1=0x200 -> (sw & 0x241) == 0x241
                if (mm != 0xC000000000000000ULL || exp != 0xFFFFu || top != 7 || (img.sw & 0x241u) != 0x241u) {
                    t_fail("overflow_standalone", k, mm, 0xC000000000000000ULL, ((u64)exp << 16) | img.sw);
                    fails++;
                }
                mem_zero(&img, sizeof(img));
                do_fild64_overflow_fused(&ov_vals[k], &img);
                mm = *(const u64 *)(img.regs[0]);
                exp = *(const u16 *)(img.regs[0] + 8);
                top = (img.sw >> 11) & 7u;
                // faddl clears C1 while preserving sticky IE (0x01) and SF (0x40) and QNaN indef!
                if (mm != 0xC000000000000000ULL || exp != 0xFFFFu || top != 7 || (img.sw & 0x041u) != 0x041u) {
                    t_fail("overflow_fused", k, mm, 0xC000000000000000ULL, ((u64)exp << 16) | img.sw);
                    fails++;
                }
            }
        }

        // Test G: EFLAGS preservation across FILD m64 (small & wide)
        {
            static const i64 fv[3] = { 0LL, 12345LL, (1LL << 53) + 1LL };
            static const u32 fm[3] = { 0x000u, 0x8D5u, 0x045u };
            for (int i = 0; i < 3; i++) {
                for (int j = 0; j < 3; j++) {
                    u32 got = do_fild64_eflags_check(&fv[i], fm[j]);
                    if (got != fm[j]) {
                        t_fail("eflags", i * 10 + j, got, fm[j], (u64)fv[i]);
                        fails++;
                    }
                }
            }
        }

        // Test H: FISTTP m16 & m32 under all 4 FCW.RC modes
        {
            static const double tv[4] = { 17.75, -17.75, 0.9, -0.9 };
            static const i32    tw[4] = { 17, -17, 0, 0 };
            static const u16 cws[4] = { 0x037Fu, 0x077Fu, 0x0B7Fu, 0x0F7Fu };
            for (int i = 0; i < 4; i++) {
                for (int rc = 0; rc < 4; rc++) {
                    i32 g32 = do_fisttp32_with_cw(&tv[i], cws[rc]);
                    i16 g16 = do_fisttp16_with_cw(&tv[i], cws[rc]);
                    if (g32 != tw[i] || g16 != (i16)tw[i]) {
                        t_fail("fisttp16_32", i * 10 + rc, (u64)(u32)g32, (u64)(u32)tw[i], (u64)(u16)g16);
                        fails++;
                    }
                }
            }
        }

        // Test I: MXCSR/FPSR preservation across inline x87 ops (FADD, FMUL, FDIV, FSQRT, FST m32, FISTP, FISTTP)
        {
            u32 mx_in = 0x1F80u, mx_out = 0;
            double d1 = 1.0, d3 = 3.0, d2 = 2.0, dfrac = 17.75;
            float f32 = 0.0f;
            i32 i32_out = 0;
            i64 i64_out = 0;
            __asm__ __volatile__(
                "fninit\n\t"
                "ldmxcsr %[mxi]\n\t"
                "fldl %[d1]\n\t"
                "fdivl %[d3]\n\t"     // 1.0/3.0 -> inexact (IXC if FPSR not preserved!)
                "fstps %[f32]\n\t"    // f64->f32 -> inexact
                "fldl %[d2]\n\t"
                "fsqrt\n\t"           // sqrt(2) -> inexact
                "fstpl %[d2]\n\t"
                "fldl %[dfrac]\n\t"
                "fistpl %[i32o]\n\t"  // 17.75 -> 18, inexact
                "fldl %[dfrac]\n\t"
                "fisttpll %[i64o]\n\t"// 17.75 -> 17, inexact
                "stmxcsr %[mxo]\n\t"
                "fninit\n\t"
                : [mxo] "=m"(mx_out), [f32] "=m"(f32), [i32o] "=m"(i32_out), [i64o] "=m"(i64_out), [d2] "+m"(d2)
                : [mxi] "m"(mx_in), [d1] "m"(d1), [d3] "m"(d3), [dfrac] "m"(dfrac)
                : "memory"
            );
            if (mx_out != mx_in || i32_out != 18 || i64_out != 17) {
                t_fail("mxcsr_x87_clean", 0, mx_out, mx_in, ((u64)(u32)i32_out << 32) | (u32)i64_out);
                fails++;
            }
            // Pre-existing SSE IE flag (0x1F81) must also be preserved (never wiped by x87)!
            u32 mx_pre = 0x1F81u, mx_post = 0;
            __asm__ __volatile__(
                "fninit\n\t"
                "ldmxcsr %[mxi]\n\t"
                "fldl %[d1]\n\t"
                "fdivl %[d3]\n\t"
                "fisttpll %[i64o]\n\t"
                "stmxcsr %[mxo]\n\t"
                "fninit\n\t"
                : [mxo] "=m"(mx_post), [i64o] "=m"(i64_out)
                : [mxi] "m"(mx_pre), [d1] "m"(d1), [d3] "m"(d3)
                : "memory"
            );
            if (mx_post != mx_pre) {
                t_fail("mxcsr_x87_preserve", 1, mx_post, mx_pre, 0);
                fails++;
            }
        }
    }

    // Microbenchmarks (1024 * 1000 = 1,024,000 ops per kernel -> ~2-80 ms)
    {
        enum { BLEN = 1024, BREPS = 1000 };
        static i64 la[BLEN], lo[BLEN], lw[BLEN];
        static i32 ia[BLEN], io[BLEN];
        for (int i = 0; i < BLEN; i++) {
            la[i] = ((i64)i * 100003LL) - 50000000LL;
            lw[i] = ((1LL << 53) + 1LL) + (i64)i * 3LL;
            ia[i] = (i * 17) - 5000;
        }
        u64 sink = 0;
        sink ^= bench_fild_fisttp_i64(la, lo, BLEN, 20);
        u64 t0 = rd_tsc();
        sink ^= bench_fild_fisttp_i64(la, lo, BLEN, BREPS);
        u64 dt_tp64 = rd_tsc() - t0;

        sink ^= bench_fild_fistp_i64(la, lo, BLEN, 20);
        t0 = rd_tsc();
        sink ^= bench_fild_fistp_i64(la, lo, BLEN, BREPS);
        u64 dt_p64 = rd_tsc() - t0;

        sink ^= bench_fild_fistp_i32(ia, io, BLEN, 20);
        t0 = rd_tsc();
        sink ^= bench_fild_fistp_i32(ia, io, BLEN, BREPS);
        u64 dt_p32 = rd_tsc() - t0;

        sink ^= bench_fild_wide_rt_i64(lw, lo, BLEN, 20);
        t0 = rd_tsc();
        sink ^= bench_fild_wide_rt_i64(lw, lo, BLEN, BREPS);
        u64 dt_wide = rd_tsc() - t0;

        // Report ps/op (rdtsc is ns, so dt * 1000 / (BLEN * BREPS) is exact ps/op!)
        u64 ops = (u64)BLEN * (u64)BREPS;
        t_bench("x87_fild_fisttp_i64", (dt_tp64 * 1000ULL) / ops, sink);
        t_bench("x87_fild_fistp_i64",  (dt_p64  * 1000ULL) / ops, sink);
        t_bench("x87_fild_fistp_i32",  (dt_p32  * 1000ULL) / ops, sink);
        t_bench("x87_fild_wide_rt",    (dt_wide * 1000ULL) / ops, sink);
    }
    return fails;
}
"""

USER32_S = r"""
.set SYS_EXIT, 1
.set SYS_PRINT_FAIL, 2
.set SYS_PRINT_BENCH, 3
.set UNMAPPED, 0x0F300000

.text
.globl _start
_start:
    cmpl $0, %eax
    je 1f
    cmpl $1, %eax
    je do_pf_load_standalone
    cmpl $2, %eax
    je do_pf_load_fused
    cmpl $3, %eax
    je do_pf_store_fused
    ud2
1:
    // ebx = mode_id, edx = bench_only
    pushl %edx
    pushl %ebx
    call user32_main
    movl %eax, %ebx
    movl $SYS_EXIT, %eax
    int $0x80
    ud2

do_pf_load_standalone:
    fninit
    fldl val_1p5
    movl $UNMAPPED, %eax
    fildll (%eax)
    ud2

do_pf_load_fused:
    fninit
    fldl val_1p5
    movl $UNMAPPED, %eax
    fildll (%eax)
    faddl val_bias
    fisttpll scratch_i64
    ud2

do_pf_store_fused:
    fninit
    fldl val_1p5
    movl $UNMAPPED, %eax
    fildll val_42
    faddl val_bias
    fisttpll (%eax)
    ud2

.globl u32_sys_fail
u32_sys_fail:
    // cdecl: (const char *tag, int idx, u64 got, u64 want, u64 extra)
    pushl %ebx
    pushl %esi
    pushl %edi
    leal 16(%esp), %ebx
    movl $SYS_PRINT_FAIL, %eax
    int $0x80
    popl %edi
    popl %esi
    popl %ebx
    ret

.globl u32_sys_bench
u32_sys_bench:
    // cdecl: (const char *name, u64 ps_per_op, u64 sink)
    pushl %ebx
    leal 8(%esp), %ebx
    movl $SYS_PRINT_BENCH, %eax
    int $0x80
    popl %ebx
    ret

.data
.p2align 3
val_1p5:     .double 1.5
val_bias:    .double 17.75
val_42:      .quad 42
scratch_i64: .quad 0
"""

USER32_C = r"""
#include <stdint.h>
extern void u32_sys_fail(const char *tag, int idx, uint64_t got, uint64_t want, uint64_t extra);
extern void u32_sys_bench(const char *name, uint64_t ps_per_op, uint64_t sink);
static void t_fail(const char *tag, int idx, uint64_t got, uint64_t want, uint64_t extra) {
    u32_sys_fail(tag, idx, got, want, extra);
}
static void t_bench(const char *name, uint64_t ps_per_op, uint64_t sink) {
    u32_sys_bench(name, ps_per_op, sink);
}
// Minimal 64-bit unsigned divmod for clang i386 -ffreestanding
static uint64_t udivmod64(uint64_t n, uint64_t d, uint64_t *rem) {
    uint64_t q = 0, r = 0;
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1ULL);
        if (r >= d) { r -= d; q |= 1ULL << i; }
    }
    if (rem) *rem = r;
    return q;
}
uint64_t __udivdi3(uint64_t n, uint64_t d) { return udivmod64(n, d, 0); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r = 0; udivmod64(n, d, &r); return r; }
int64_t __divdi3(int64_t a, int64_t b) {
    int neg = (a < 0) ^ (b < 0);
    uint64_t ua = a < 0 ? (uint64_t)(-(uint64_t)a) : (uint64_t)a;
    uint64_t ub = b < 0 ? (uint64_t)(-(uint64_t)b) : (uint64_t)b;
    uint64_t q = udivmod64(ua, ub, 0);
    return neg ? (int64_t)(-(uint64_t)q) : (int64_t)q;
}
#include "shared_tests.h"

uint32_t user32_main(uint32_t mode_id, int bench_only) {
    return run_fild64_suite(mode_id, bench_only);
}
"""

KSTUBS_S = r"""
.set USER_CS, 0x17
.set USER_DS, 0x1f
.set USER_CTHREAD, 0x37

.text
.macro ISR n, has_err
    .globl _isr\n
_isr\n:
    .if \has_err == 0
    pushq $0
    .endif
    pushq $\n
    jmp isr_common
.endm
ISR 6, 0
ISR 13, 1
ISR 14, 1
ISR 16, 0
ISR 128, 0

isr_common:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, %rdi
    cld
    call _trap_dispatch
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $16, %rsp
    iretq

.globl _enter_compat
_enter_compat:
    // rdi=eip, rsi=esp, rdx=eax, rcx=ebx, r8=edx
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, _resume_rsp(%rip)
    movw $USER_DS, %ax
    movw %ax, %ds
    movw %ax, %es
    xorl %eax, %eax
    movw %ax, %fs
    movw $USER_CTHREAD, %ax
    movw %ax, %gs
    pushq $USER_DS
    pushq %rsi
    pushq $0x202
    pushq $USER_CS
    pushq %rdi
    movq %rdx, %rax
    movq %rcx, %rbx
    movq %r8, %rdx
    iretq

.globl _return_from_user
_return_from_user:
    movq _resume_rsp(%rip), %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

.data
.p2align 3
.globl _resume_rsp
_resume_rsp: .quad 0

.const
.p2align 12
.globl _user_blob, _user_blob_end
_user_blob:
    .incbin "user32.bin"
_user_blob_end:
.p2align 12
"""

KERNEL_C = r"""
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>

#define PHYSMAP  0xFFFF880000000000ULL
#define P 1ULL
#define W 2ULL
#define U 4ULL
#define ADDR 0x000FFFFFFFFFF000ULL
#define UCODE      0x00100000ULL
#define USTACK_TOP 0xBFFF0000ULL
#define GS_AREA    0x0F000000ULL
#define UNMAPPED   0x0F300000ULL
#define KERNEL_LDT 0x40

static inline void outb(uint16_t port, uint8_t v) { __asm__ __volatile__("outb %0, %1" : : "a"(v), "Nd"(port)); }
static inline void outl(uint16_t port, uint32_t v) { __asm__ __volatile__("outl %0, %1" : : "a"(v), "Nd"(port)); }
static inline uint64_t read_cr2(void) { uint64_t v; __asm__ __volatile__("mov %%cr2, %0" : "=r"(v)); return v; }
static void putc_(char c) { outb(0xE9, (uint8_t)c); }
static void puts_(const char *s) { while (*s) putc_(*s++); }
static void putu(uint64_t v) {
    char b[24]; int n = 0;
    do { b[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (n) putc_(b[--n]);
}
static void putx(uint64_t v) {
    char b[24]; int n = 0;
    do { b[n++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    while (n) putc_(b[--n]);
}
static __attribute__((noreturn)) void kexit(uint32_t code) { for (;;) outl(0xF4, code); }

static const char *g_arch_tag = "x64";
static void t_fail(const char *tag, int idx, uint64_t got, uint64_t want, uint64_t extra) {
    puts_("FAIL "); puts_(g_arch_tag); puts_(" "); puts_(tag);
    puts_("["); putu((uint64_t)(uint32_t)idx); puts_("] got=0x"); putx(got);
    puts_(" want=0x"); putx(want); puts_(" extra=0x"); putx(extra); puts_("\n");
}
static void t_bench(const char *name, uint64_t ps_per_op, uint64_t sink) {
    puts_("BENCH "); puts_(g_arch_tag); puts_(" "); puts_(name);
    puts_(" "); putu(ps_per_op / 1000ULL); puts_(".");
    uint64_t frac = ps_per_op % 1000ULL;
    if (frac < 100) putc_('0');
    if (frac < 10)  putc_('0');
    putu(frac);
    puts_(" ns/op (sink=0x"); putx(sink); puts_(")\n");
}

#include "shared_tests.h"

static uint64_t next_frame, ram_size;
static inline uint64_t *phys(uint64_t pa) { return (uint64_t *)(PHYSMAP + pa); }
static uint64_t frame_alloc(void) {
    uint64_t f = next_frame; next_frame += 4096;
    if (next_frame > ram_size) { puts_("OOM\n"); kexit(90); }
    mem_zero(phys(f), 4096);
    return f;
}
static uint64_t *pte_slot(uint64_t root, uint64_t va, bool create) {
    uint64_t table = root;
    for (int level = 3; level > 0; level--) {
        uint64_t *e = phys(table) + ((va >> (12 + 9 * level)) & 0x1ff);
        if (!(*e & P)) {
            if (!create) return 0;
            *e = frame_alloc() | P | W | U;
        }
        table = *e & ADDR;
    }
    return phys(table) + ((va >> 12) & 0x1ff);
}
static void map4k(uint64_t root, uint64_t va, uint64_t pa, uint64_t flags) {
    *pte_slot(root, va, true) = pa | flags;
}

static uint64_t gdt[10] __attribute__((aligned(16)));
static uint64_t ldt[8]  __attribute__((aligned(16)));
static struct { uint32_t r0; uint64_t rsp[3]; uint64_t r1; uint64_t ist[7]; uint64_t r2; uint16_t r3, iomap; } __attribute__((packed)) tss;
typedef struct { uint16_t off0, sel; uint8_t ist, attr; uint16_t off1; uint32_t off2, r; } __attribute__((packed)) Gate;
static Gate idt[256] __attribute__((aligned(16)));
static uint8_t kstack[32768] __attribute__((aligned(16)));
static uint64_t kernel_pml4[512] __attribute__((aligned(4096)));

extern char isr6[], isr13[], isr14[], isr16[], isr128[], user_blob[], user_blob_end[];
extern void enter_compat(uint64_t eip, uint64_t esp, uint64_t eax, uint64_t ebx, uint64_t edx);
extern __attribute__((noreturn)) void return_from_user(void);

static void set_gate(int v, void *h, int dpl) {
    uint64_t a = (uint64_t)h;
    idt[v] = (Gate){(uint16_t)a, 8, 0, (uint8_t)(0x8E | (dpl << 5)), (uint16_t)(a >> 16), (uint32_t)(a >> 32), 0};
}
static uint64_t descriptor(uint64_t base, uint64_t limit, uint64_t flags) {
    return (limit & 0xffff) | ((base & 0xffffff) << 16) | (((limit >> 16) & 0xf) << 48) | (((base >> 24) & 0xff) << 56) | flags;
}

static void setup_tables(void) {
    gdt[1] = 0x00AF9A000000FFFFULL; // 0x08 kernel code
    gdt[2] = 0x00CF92000000FFFFULL; // 0x10 kernel data
    uint64_t t = (uint64_t)&tss;
    gdt[6] = ((t & 0xffff) << 16) | (((t >> 16) & 0xff) << 32) | (0x89ULL << 40) | (((t >> 24) & 0xff) << 56) | (sizeof tss - 1);
    gdt[7] = t >> 32;
    uint64_t l = (uint64_t)ldt;
    gdt[8] = ((l & 0xffff) << 16) | (((l >> 16) & 0xff) << 32) | (0x82ULL << 40) | (((l >> 24) & 0xff) << 56) | (sizeof ldt - 1);
    gdt[9] = l >> 32;

    ldt[2] = 0x00CFFA000000FFFFULL; // 0x17 user32 code
    ldt[3] = 0x00CFF2000000FFFFULL; // 0x1f user32 data
    ldt[6] = descriptor(GS_AREA, 1, (0xF2ULL << 40) | (0xCULL << 52)); // 0x37 gs

    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) d = { sizeof gdt - 1, (uint64_t)gdt };
    __asm__ __volatile__("lgdt %0" : : "m"(d));
    __asm__ __volatile__("mov %0, %%ds\n mov %0, %%es\n mov %0, %%ss" : : "r"(0x10));
    __asm__ __volatile__("lldt %%ax" : : "a"(KERNEL_LDT));
    tss.rsp[0] = (uint64_t)kstack + sizeof kstack;
    __asm__ __volatile__("ltr %%ax" : : "a"(0x30));
    set_gate(6, isr6, 0);
    set_gate(13, isr13, 0);
    set_gate(14, isr14, 0);
    set_gate(16, isr16, 0);
    set_gate(128, isr128, 3);
    d.limit = sizeof idt - 1; d.base = (uint64_t)idt;
    __asm__ __volatile__("lidt %0" : : "m"(d));
}

typedef struct {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rdx, rcx, rbx, rax, vector, err, rip, cs, rflags, rsp, ss;
} Frame;

static volatile uint64_t g_pf_seen = 0, g_pf_cr2 = 0, g_pf_recover_rip = 0;
static volatile uint32_t g_user_status = 0xDEADu;
static FxImage g_pf_fx;

void trap_dispatch(Frame *f) {
    if (f->vector == 128) {
        if (f->rax == 1) {
            g_user_status = (uint32_t)f->rbx;
            return_from_user();
        } else if (f->rax == 2) {
            // (const char *tag, int idx, u64 got, u64 want, u64 extra) at 32-bit stack ptr f->rbx
            const uint32_t *args = (const uint32_t *)(uintptr_t)(uint32_t)f->rbx;
            const char *tag = (const char *)(uintptr_t)args[0];
            int idx = (int)args[1];
            uint64_t got   = (uint64_t)args[2] | ((uint64_t)args[3] << 32);
            uint64_t want  = (uint64_t)args[4] | ((uint64_t)args[5] << 32);
            uint64_t extra = (uint64_t)args[6] | ((uint64_t)args[7] << 32);
            t_fail(tag, idx, got, want, extra);
            return;
        } else if (f->rax == 3) {
            const uint32_t *args = (const uint32_t *)(uintptr_t)(uint32_t)f->rbx;
            const char *name = (const char *)(uintptr_t)args[0];
            uint64_t ps   = (uint64_t)args[1] | ((uint64_t)args[2] << 32);
            uint64_t sink = (uint64_t)args[3] | ((uint64_t)args[4] << 32);
            t_bench(name, ps, sink);
            return;
        }
    }
    if (f->vector == 16 && g_pf_recover_rip) {
        g_pf_seen = 16;
        __asm__ __volatile__("fnclex\n\tfninit" : : : "memory");
        f->rip = g_pf_recover_rip;
        g_pf_recover_rip = 0;
        return;
    }
    if (f->vector == 14) {
        g_pf_seen = 1;
        g_pf_cr2 = read_cr2();
        mem_zero(&g_pf_fx, sizeof(g_pf_fx));
        __asm__ __volatile__("fxsave64 %0\n\t fninit\n\t" : "=m"(g_pf_fx) : : "memory");
        if ((f->cs & 3) == 3) {
            g_user_status = 0x0F00u;
            return_from_user();
        }
        if (g_pf_recover_rip) {
            f->rip = g_pf_recover_rip;
            g_pf_recover_rip = 0;
            return;
        }
    }
    puts_("UNEXPECTED TRAP vec="); putu(f->vector);
    puts_(" rip=0x"); putx(f->rip); puts_(" cr2=0x"); putx(read_cr2()); puts_("\n");
    kexit(99);
}

static uint32_t check_pf_after_add(const char *label) {
    // ST0=59.75, ST1=1.5. The failed FISTTP must not raise PE, change
    // the saved opcode, pop the stack or roll back the preceding FADD.
    if (!g_pf_seen || g_pf_cr2 != UNMAPPED || (g_pf_fx.sw & 0x3a3f) != (6u << 11) ||
        g_pf_fx.tags != 0xc0 || (g_pf_fx.op & 0x738) != 0x400 ||
        *(const uint64_t *)g_pf_fx.regs[0] != 0xef00000000000000ULL ||
        *(const uint16_t *)(g_pf_fx.regs[0]+8) != 0x4004 ||
        *(const uint64_t *)g_pf_fx.regs[1] != 0xc000000000000000ULL ||
        *(const uint16_t *)(g_pf_fx.regs[1]+8) != 0x3fff) {
        t_fail(label, 0, g_pf_fx.sw, 6u << 11, g_pf_fx.op);
        return 1;
    }
    return 0;
}

static uint32_t check_pf_x87_untouched(const char *label) {
    uint64_t mm = *(const uint64_t *)(g_pf_fx.regs[0]);
    uint16_t exp = *(const uint16_t *)(g_pf_fx.regs[0] + 8);
    uint16_t top = (g_pf_fx.sw >> 11) & 7u;
    // 1.5 in 80-bit = mm 0xC000000000000000, exp 0x3FFF, top = 7, tags = 0x80
    if (!g_pf_seen || g_pf_cr2 != UNMAPPED || top != 7 || g_pf_fx.tags != 0x80 ||
        mm != 0xC000000000000000ULL || exp != 0x3FFFu) {
        t_fail(label, 0, g_pf_cr2, UNMAPPED, ((uint64_t)top << 32) | ((uint64_t)g_pf_fx.tags << 24) | exp);
        return 1;
    }
    return 0;
}

static uint32_t run_x64_pf_tests(void) {
    uint32_t fails = 0;
    static const double v_1p5 = 1.5, v_bias = 17.75;
    static const i64 v_42 = 42;
    volatile i64 scratch = 0;

    // A waiting load must deliver the pending #MF before #PF.
    {
        uint64_t saved;
        FxImage pending;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(saved));
        __asm__ __volatile__("mov %0, %%cr0" : : "r"(saved | 0x20ULL) : "memory");
        __asm__ __volatile__("fninit\n\tfxsave64 %0" : "=m"(pending) : : "memory");
        pending.cw = 0x037e;
        pending.sw = 0x8081;
        g_pf_seen = 0;
        __asm__ __volatile__(
            "leaq 1f(%%rip), %%rax\n\t"
            "movq %%rax, %[rec]\n\t"
            "movq %[unm], %%rdx\n\t"
            "fxrstor64 %[image]\n\t"
            "fildll (%%rdx)\n\t"
            "1:\n\t"
            : [rec] "=m"(g_pf_recover_rip)
            : [image] "m"(pending), [unm] "i"(UNMAPPED)
            : "rax", "rdx", "memory");
        __asm__ __volatile__("mov %0, %%cr0" : : "r"(saved) : "memory");
        if (g_pf_seen != 16) {
            t_fail("mf_before_pf", 0, g_pf_seen, 16, g_pf_cr2);
            fails++;
        }
    }

    // 1. Standalone FILD m64 #PF
    g_pf_seen = 0; g_pf_cr2 = 0;
    __asm__ __volatile__(
        "fninit\n\t"
        "fldl %[v15]\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[rec]\n\t"
        "movq %[unm], %%rdx\n\t"
        "fildll (%%rdx)\n\t"
        "1:\n\t"
        : [rec] "=m"(g_pf_recover_rip)
        : [v15] "m"(v_1p5), [unm] "i"(UNMAPPED)
        : "rax", "rdx", "memory"
    );
    fails += check_pf_x87_untouched("pf_x64_fild_standalone");

    // 2. Fused turbo FILD m64 -> FADD -> FISTTP #PF on load
    g_pf_seen = 0; g_pf_cr2 = 0;
    __asm__ __volatile__(
        "fninit\n\t"
        "fldl %[v15]\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[rec]\n\t"
        "movq %[unm], %%rdx\n\t"
        "fildll (%%rdx)\n\t"
        "faddl %[bias]\n\t"
        "fisttpll %[scr]\n\t"
        "1:\n\t"
        : [rec] "=m"(g_pf_recover_rip), [scr] "=m"(scratch)
        : [v15] "m"(v_1p5), [bias] "m"(v_bias), [unm] "i"(UNMAPPED)
        : "rax", "rdx", "memory"
    );
    fails += check_pf_x87_untouched("pf_x64_fild_fused");

    // 3. Fused turbo FILD m64 -> FADD -> FISTTP #PF on store
    g_pf_seen = 0; g_pf_cr2 = 0;
    __asm__ __volatile__(
        "fninit\n\t"
        "fldl %[v15]\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[rec]\n\t"
        "movq %[unm], %%rdx\n\t"
        "fildll %[v42]\n\t"
        "faddl %[bias]\n\t"
        "fisttpll (%%rdx)\n\t"
        "1:\n\t"
        : [rec] "=m"(g_pf_recover_rip)
        : [v15] "m"(v_1p5), [v42] "m"(v_42), [bias] "m"(v_bias), [unm] "i"(UNMAPPED)
        : "rax", "rdx", "memory"
    );
    fails += check_pf_after_add("pf_x64_store_fused");

    // INT64_MIN takes the monitor path, which must defer its saved
    // environment until after a successful guest store as well.
    static const i64 wide = (i64)0x8000000000000000ULL;
    g_pf_seen = 0; g_pf_cr2 = 0;
    __asm__ __volatile__(
        "fninit\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[rec]\n\t"
        "movq %[unm], %%rdx\n\t"
        "fildll %[wide]\n\t"
        "fisttpll (%%rdx)\n\t"
        "1:\n\t"
        : [rec] "=m"(g_pf_recover_rip)
        : [wide] "m"(wide), [unm] "i"(UNMAPPED)
        : "rax", "rdx", "memory");
    if (!g_pf_seen || g_pf_cr2 != UNMAPPED || (g_pf_fx.sw & 0x3a3f) != (7u << 11) ||
        g_pf_fx.tags != 0x80 || (g_pf_fx.op & 0x738) != 0x728 || g_pf_fx.dp != (uintptr_t)&wide) {
        t_fail("pf_x64_wide_store", 0, g_pf_fx.dp, (uintptr_t)&wide, g_pf_fx.op);
        fails++;
    }
    return fails;
}

void kmain(uint64_t ram) {
    ram_size = ram;
    next_frame = 32ULL << 20;
    setup_tables();

    uint64_t boot_root;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(boot_root));
    uint64_t *bp = phys(boot_root & ADDR);
    for (int i = 0; i < 512; i++) kernel_pml4[i] = bp[i];

    // Build user address space with UCODE, USTACK, GS_AREA mapped; UNMAPPED unmapped!
    uint64_t root = frame_alloc();
    uint64_t *r = phys(root);
    for (int i = 256; i < 512; i++) r[i] = kernel_pml4[i];
    uint64_t usize = (uint64_t)(user_blob_end - user_blob);
    for (uint64_t off = 0; off < usize + 65536; off += 4096) {
        uint64_t f = frame_alloc();
        if (off < usize) {
            uint64_t n = usize - off; if (n > 4096) n = 4096;
            uint8_t *dst = (uint8_t *)phys(f);
            for (uint64_t j = 0; j < n; j++) dst[j] = (uint8_t)user_blob[off + j];
        }
        map4k(root, UCODE + off, f, P | W | U);
    }
    for (uint64_t off = 0; off < 65536; off += 4096)
        map4k(root, USTACK_TOP - 65536 + off, frame_alloc(), P | W | U);
    for (uint64_t off = 0; off < 8192; off += 4096)
        map4k(root, GS_AREA + off, frame_alloc(), P | W | U);
    __asm__ __volatile__("mov %0, %%cr3" : : "r"(root) : "memory");

    uint32_t mode_id = TEST_MODE_ID;
    int bench_only = TEST_BENCH_ONLY;
    uint32_t fails = 0;

    // 1. 64-bit suite
    g_arch_tag = "x64";
    fails += run_fild64_suite(mode_id, bench_only);
    if (!bench_only)
        fails += run_x64_pf_tests();

    // 2. 32-bit compatibility suite (resident x87 in balanced/fast!)
    g_arch_tag = "x86";
    g_user_status = 0xDEADu;
    enter_compat(UCODE, USTACK_TOP - 64, 0, mode_id, (uint64_t)bench_only);
    fails += g_user_status;

    if (!bench_only) {
        // 32-bit #PF tests (1: standalone load, 2: folded load, 3: folded store)
        static const char *pf_names[3] = { "pf_x86_fild_standalone", "pf_x86_fild_folded", "pf_x86_store_folded" };
        for (uint64_t t = 1; t <= 3; t++) {
            g_pf_seen = 0; g_pf_cr2 = 0;
            enter_compat(UCODE, USTACK_TOP - 64, t, 0, 0);
            if (t == 3) {
                fails += check_pf_after_add(pf_names[t - 1]);
            } else {
                fails += check_pf_x87_untouched(pf_names[t - 1]);
            }
        }
    }

    if (fails == 0) {
        puts_("PASS mode="); putu(mode_id); puts_("\n");
    } else {
        puts_("TOTAL_FAILS="); putu(fails); puts_("\n");
    }
    kexit(fails ? 1 : 0);
}
"""


def build_and_run_mode(mode: str, bench_only: bool, check_perf: bool = True) -> str:
    mode_id = {"strict": 0, "accurate": 0, "balanced": 1, "unified": 1, "fast": 2}[mode]
    with tempfile.TemporaryDirectory(prefix=f"hvdbt-fild64-{mode}-") as td:
        with open(os.path.join(td, "shared_tests.h"), "w") as f:
            f.write(SHARED_TESTS_H)
        with open(os.path.join(td, "user32.s"), "w") as f:
            f.write(USER32_S)
        with open(os.path.join(td, "user32.c"), "w") as f:
            f.write(USER32_C)
        with open(os.path.join(td, "kstubs.s"), "w") as f:
            f.write(KSTUBS_S)
        with open(os.path.join(td, "kernel.c"), "w") as f:
            f.write(KERNEL_C)

        run = lambda cmd: subprocess.run(cmd, check=True)
        run(["clang", "-target", "i386-unknown-none-elf", "-march=pentium4", "-msse3",
             "-c", os.path.join(td, "user32.s"), "-o", os.path.join(td, "user32_s.o")])
        run(["clang", "-target", "i386-unknown-none-elf", "-march=pentium4", "-msse3", "-mfpmath=sse",
             "-fno-pic", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-fno-asynchronous-unwind-tables", "-nostdlibinc", f"-I{td}",
             "-c", os.path.join(td, "user32.c"), "-o", os.path.join(td, "user32_c.o")])
        user_bin = os.path.join(td, "user32.bin")
        run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0x100000", user_bin,
             os.path.join(td, "user32_s.o"), os.path.join(td, "user32_c.o")])

        run(["clang", "-target", "x86_64-apple-macos10.9", "-march=core2", "-O2",
             "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
             "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-static",
             "-mno-implicit-float", "-fno-vectorize", "-fno-slp-vectorize",
             f"-I{td}", f"-DTEST_MODE_ID={mode_id}", f"-DTEST_BENCH_ONLY={1 if bench_only else 0}",
             "-c", os.path.join(td, "kernel.c"), "-o", os.path.join(td, "kernel.o")])
        run(["clang", "-target", "x86_64-apple-macos10.9",
             "-c", os.path.join(X86_DIR, "kernel", "kentry.s"), "-o", os.path.join(td, "kentry.o")])
        run(["clang", "-target", "x86_64-apple-macos10.9", f"-I{td}",
             "-c", os.path.join(td, "kstubs.s"), "-o", os.path.join(td, "kstubs.o")])
        img = os.path.join(td, "fild64_kernel")
        run(["ld", "-arch", "x86_64", "-preload", "-e", "_kstart", "-no_uuid", "-pagezero_size", "0",
             "-segaddr", "__TEXT", "0xFFFF800000100000", "-segaddr", "__DATA", "0xFFFF800000800000",
             "-o", img, os.path.join(td, "kentry.o"), os.path.join(td, "kernel.o"), os.path.join(td, "kstubs.o")])

        env = os.environ.copy()
        if mode == "unified":
            env.pop("VAG_X87_MODE", None)
        else:
            env["VAG_X87_MODE"] = mode
        env["ENGINE_ALARM"] = "60"
        res = subprocess.run([ENGINE, "--kernel", img], env=env, capture_output=True, text=True, timeout=60)
        if res.returncode != 0 or f"PASS mode={mode_id}" not in res.stdout:
            print(f"=== FAILED mode={mode} (rc={res.returncode}) ===")
            print(res.stdout)
            if res.stderr:
                print(res.stderr, file=sys.stderr)
            raise SystemExit(1)
        if check_perf:
            benches = {}
            for line in res.stdout.splitlines():
                if line.startswith("BENCH "):
                    parts = line.split()
                    if len(parts) >= 4:
                        benches[(parts[1], parts[2])] = float(parts[3])
            for arch in ("x64", "x86"):
                tp = benches.get((arch, "x87_fild_fisttp_i64"), 0.0)
                p = benches.get((arch, "x87_fild_fistp_i64"), 0.0)
                if not (0.0 < tp <= 20.0 and p > 0.0 and tp <= p * 4.0 + 5.0):
                    print(f"=== FAILED inline FISTTP perf ({arch}): fisttp={tp:.3f} ns/op vs fistp={p:.3f} ns/op ===")
                    print(res.stdout)
                    raise SystemExit(1)
        return res.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--modes", default="accurate,balanced,fast")
    ap.add_argument("--bench-only", action="store_true")
    ap.add_argument("--no-perf-gate", action="store_true")
    args = ap.parse_args()
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    for mode in modes:
        out = build_and_run_mode(mode, args.bench_only, check_perf=not args.no_perf_gate)
        print(f"=== mode={mode} ===")
        for line in out.splitlines():
            if line.startswith(("BENCH ", "PASS ", "FAIL ", "TOTAL_FAILS")):
                print("  " + line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
