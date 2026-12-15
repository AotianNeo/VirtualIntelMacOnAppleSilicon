#!/usr/bin/env python3
"""Comprehensive correctness + Rosetta bit-for-bit verification + benchmark suite
for Tier-2 Track T2-A optimizations:
  1. Unrolled Induction-Variable (IV) Folding (2x/4x unroll, base & indexed IVs,
     counted latch folding, mid-unroll #PF & side-exit exactness)
  2. Consecutive LDP/STP Pairing (64-bit GPR X, 64-bit scalar FP D, 128-bit SIMD Q,
     256-bit same-page direct VLDP128)
  3. Loop-Invariant Constant/Pointer LICM (RIP-relative vector constants/broadcasts,
     alias-guarded invariant pointer & broadcast loads with T2TrapMeta trap restore)
  4. Intra-Block Safe Load Hoisting / Instruction Scheduling (latency hiding + LDP
     exposure while strictly honoring RAW/WAR/WAW, aliasing stores, and trap safety)

Usage:
  python3 test-t2-iv-ldp-sched.py              # full correctness (Rosetta + fast + precise + bare-metal #PF/side-exit/alias)
  python3 test-t2-iv-ldp-sched.py --bench      # correctness + median-of-5 Rosetta vs Engine benchmarks
  python3 test-t2-iv-ldp-sched.py --ablate     # correctness + full A/B ablation table
"""
from pathlib import Path
import argparse
import os
import re
import statistics
import struct
import subprocess
import sys
import tempfile

FLAT_BENCH_C = r'''
#include "flatlibc.h"
#include <stddef.h>
#include <stdint.h>

static uint64_t now_us(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

static inline uint64_t f64_bits(double v) {
    union { double d; uint64_t u; } x;
    x.d = v;
    return x.u;
}

static inline uint32_t f32_bits(float v) {
    union { float f; uint32_t u; } x;
    x.f = v;
    return x.u;
}

static uint64_t hash_bytes(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* ---- Shared test buffers (64B aligned) ---- */
#define F64_N 4096
#define U64_N 8192
#define F32_N 4096
#define SCHED_N 8192

static double g_da[F64_N] __attribute__((aligned(64)));
static double g_db[F64_N] __attribute__((aligned(64)));
static double g_dy[F64_N] __attribute__((aligned(64)));
static double g_dy0[F64_N] __attribute__((aligned(64)));
static uint64_t g_ua[U64_N] __attribute__((aligned(64)));
static uint64_t g_ub[U64_N] __attribute__((aligned(64)));
static uint64_t g_uc[U64_N] __attribute__((aligned(64)));
static float g_fa[F32_N] __attribute__((aligned(64)));
static float g_fx[F32_N] __attribute__((aligned(64)));
static uint64_t g_sa[SCHED_N] __attribute__((aligned(64)));
static uint64_t g_sb[SCHED_N] __attribute__((aligned(64)));

static const double axpy_alpha __attribute__((used, aligned(32))) = 1.375;

typedef struct {
    const float *row;
    float alpha;
    float pad;
} MvDesc;

/* ---- Workload 1: dot_f64 (unrolled double dot product with IV + loads + FMA) ---- */
__attribute__((noinline))
static double kern_dot_f64(const double *a, const double *b, uint64_t pairs) {
    double acc0 = 0.0, acc1 = 0.0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "vmovsd (%[a]), %%xmm1\n"
        "vmovsd (%[b]), %%xmm2\n"
        "vfmadd231sd %%xmm1, %%xmm2, %[s0]\n"
        "vmovsd 8(%[a]), %%xmm3\n"
        "vmovsd 8(%[b]), %%xmm4\n"
        "vfmadd231sd %%xmm3, %%xmm4, %[s1]\n"
        "addq $16, %[a]\n"
        "addq $16, %[b]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(pairs), [s0] "+x"(acc0), [s1] "+x"(acc1)
        :
        : "xmm1", "xmm2", "xmm3", "xmm4", "cc", "memory");
    return acc0 + acc1;
}

/* ---- Workload 2: axpy_avx2 (256-bit y[i] += a * x[i] + RIP-rel vbroadcastsd LICM) ---- */
__attribute__((noinline))
static void kern_axpy_avx2(double *y, const double *x, uint64_t vecs) {
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "vbroadcastsd _axpy_alpha(%%rip), %%ymm4\n"
        "vmovupd (%[x]), %%ymm0\n"
        "vmovupd (%[y]), %%ymm1\n"
        "vfmadd231pd %%ymm4, %%ymm0, %%ymm1\n"
        "vmovupd %%ymm1, (%[y])\n"
        "addq $32, %[x]\n"
        "addq $32, %[y]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        "vzeroupper\n"
        : [y] "+r"(y), [x] "+r"(x), [n] "+r"(vecs)
        :
        : "ymm0", "ymm1", "ymm4", "cc", "memory");
}

/* ---- Workload 3: stride_sum_i64 (4x unrolled IV folding + LDP x) ---- */
__attribute__((noinline))
static uint64_t kern_stride_sum_i64(const uint64_t *a, uint64_t pairs) {
    uint64_t s0 = 0, s1 = 0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq (%[a]), %%r8\n"
        "movq 8(%[a]), %%r9\n"
        "addq %%r8, %[s0]\n"
        "addq %%r9, %[s1]\n"
        "addq $16, %[a]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [a] "+r"(a), [n] "+r"(pairs), [s0] "+r"(s0), [s1] "+r"(s1)
        :
        : "r8", "r9", "cc", "memory");
    return s0 + s1;
}

/* ---- Workload 4: copy_xor_u64 (LDP + STP pairing + IV folding) ---- */
__attribute__((noinline))
static void kern_copy_xor_u64(uint64_t *dst, const uint64_t *src, uint64_t pairs, uint64_t key) {
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq (%[src]), %%r8\n"
        "movq 8(%[src]), %%r9\n"
        "xorq %[key], %%r8\n"
        "xorq %[key], %%r9\n"
        "movq %%r8, (%[dst])\n"
        "movq %%r9, 8(%[dst])\n"
        "addq $16, %[src]\n"
        "addq $16, %[dst]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [dst] "+r"(dst), [src] "+r"(src), [n] "+r"(pairs)
        : [key] "r"(key)
        : "r8", "r9", "cc", "memory");
}

/* ---- Workload 5: matvec_f32 (broadcast scalar + packed vector FMA + pointer LICM + 128b LDP Q) ---- */
__attribute__((noinline))
static uint64_t kern_matvec_f32(const MvDesc *desc, const float *x, uint64_t bytes) {
    uint64_t idx = 0;
    float out[8] __attribute__((aligned(32)));
    __asm__ volatile(
        "vxorps %%xmm2, %%xmm2, %%xmm2\n"
        "vxorps %%xmm3, %%xmm3, %%xmm3\n"
        ".balign 16\n"
        "1:\n"
        "movq (%[desc]), %%r8\n"
        "vbroadcastss 8(%[desc]), %%xmm4\n"
        "vmovups (%%r8, %[idx]), %%xmm0\n"
        "vmovups 16(%%r8, %[idx]), %%xmm1\n"
        "vmulps (%[x], %[idx]), %%xmm0, %%xmm0\n"
        "vfmadd231ps %%xmm4, %%xmm0, %%xmm2\n"
        "vfmadd231ps %%xmm4, %%xmm1, %%xmm3\n"
        "addq $32, %[idx]\n"
        "cmpq %[lim], %[idx]\n"
        "jb 1b\n"
        "vmovups %%xmm2, (%[out])\n"
        "vmovups %%xmm3, 16(%[out])\n"
        : [idx] "+r"(idx)
        : [desc] "r"(desc), [x] "r"(x), [lim] "r"(bytes), [out] "r"(out)
        : "r8", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "cc", "memory");
    return hash_bytes(out, sizeof out);
}

/* ---- Workload 6: sched_chain (latency-bound load-then-ALU sequence exercising safe load hoisting) ---- */
__attribute__((noinline))
static uint64_t kern_sched_chain(const uint64_t *a, const uint64_t *b, uint64_t blocks) {
    uint64_t s0 = 0x123456789abcdef0ULL, s1 = 0x0fedcba987654321ULL;
    uint64_t k1 = 0x9e3779b97f4a7c15ULL, k2 = 0xbf58476d1ce4e5b9ULL;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq (%[a]), %%r8\n"
        "imulq %[k1], %%r8\n"
        "xorq %[k2], %%r8\n"
        "addq %%r8, %[s0]\n"
        "movq (%[b]), %%r9\n"
        "imulq %[k1], %%r9\n"
        "xorq %[k2], %%r9\n"
        "addq %%r9, %[s1]\n"
        "movq 64(%[a]), %%r10\n"
        "imulq %[k1], %%r10\n"
        "xorq %[k2], %%r10\n"
        "addq %%r10, %[s0]\n"
        "movq 64(%[b]), %%r11\n"
        "imulq %[k1], %%r11\n"
        "xorq %[k2], %%r11\n"
        "addq %%r11, %[s1]\n"
        "addq $128, %[a]\n"
        "addq $128, %[b]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(blocks), [s0] "+r"(s0), [s1] "+r"(s1)
        : [k1] "r"(k1), [k2] "r"(k2)
        : "r8", "r9", "r10", "r11", "cc", "memory");
    return s0 ^ (s1 * 3ULL);
}

/* ---- Edge checks in flat mode (Rosetta bit-exact) ---- */
/* Edge A: 128-bit SSE/AVX LDP Q + STP Q copy-xor */
__attribute__((noinline))
static void kern_vec128_copy(uint64_t *dst, const uint64_t *src, uint64_t pairs128) {
    __asm__ volatile(
        "vpcmpeqd %%xmm4, %%xmm4, %%xmm4\n"
        ".balign 16\n"
        "1:\n"
        "vmovdqu (%[src]), %%xmm0\n"
        "vmovdqu 16(%[src]), %%xmm1\n"
        "vpxor %%xmm4, %%xmm0, %%xmm0\n"
        "vpxor %%xmm4, %%xmm1, %%xmm1\n"
        "vmovdqu %%xmm0, (%[dst])\n"
        "vmovdqu %%xmm1, 16(%[dst])\n"
        "addq $32, %[src]\n"
        "addq $32, %[dst]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [dst] "+r"(dst), [src] "+r"(src), [n] "+r"(pairs128)
        :
        : "xmm0", "xmm1", "xmm4", "cc", "memory");
}

/* Edge B: mid-unroll side exit at phases 0, 1, 2, 3 of a 4x-unrolled IV-folded loop */
__attribute__((noinline))
static uint64_t kern_side_exit_scan(const uint64_t *a, const uint64_t *b, uint64_t n, uint64_t needle,
                                    uint64_t *out_a, uint64_t *out_b, uint64_t *out_rem) {
    uint64_t sum = 0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq (%[a]), %%r8\n"
        "cmpq %[needle], %%r8\n"
        "je 2f\n"
        "addq (%[b]), %%r8\n"
        "addq %%r8, %[sum]\n"
        "addq $8, %[a]\n"
        "addq $16, %[b]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        "2:\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(n), [sum] "+r"(sum)
        : [needle] "r"(needle)
        : "r8", "cc", "memory");
    *out_a = (uint64_t)a;
    *out_b = (uint64_t)b;
    *out_rem = n;
    return sum;
}

/* Edge C: aliasing store between [rdi] and [rdi+8] MUST prevent LDP & load hoisting */
__attribute__((noinline))
static uint64_t kern_alias_store_between(uint64_t *p, uint64_t *q, uint64_t n, uint64_t val) {
    uint64_t acc = 0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq (%[p]), %%r8\n"
        "movq %[val], (%[q])\n"
        "movq 8(%[p]), %%r9\n"
        "addq %%r8, %[acc]\n"
        "xorq %%r9, %[acc]\n"
        "addq $8, %[p]\n"
        "addq $8, %[q]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [p] "+r"(p), [q] "+r"(q), [n] "+r"(n), [acc] "+r"(acc)
        : [val] "r"(val)
        : "r8", "r9", "cc", "memory");
    return acc;
}

/* Edge D: aliasing store into LICM pointer/broadcast descriptor */
__attribute__((noinline))
static uint64_t kern_licm_alias_store(uint64_t *desc, uint64_t *dst, uint64_t n) {
    uint64_t acc = 0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq (%[desc]), %%r8\n"
        "addq %%r8, %[acc]\n"
        "movq %[acc], (%[dst])\n"
        "addq $8, %[dst]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [dst] "+r"(dst), [n] "+r"(n), [acc] "+r"(acc)
        : [desc] "r"(desc)
        : "r8", "cc", "memory");
    return acc;
}

static void init_data(void) {
    uint64_t s = 0x243f6a8885a308d3ULL;
    for (int i = 0; i < F64_N; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_da[i] = (double)((int32_t)(s >> 32) & 0xFFFF) * 0.0009765625;
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_db[i] = (double)((int32_t)(s >> 32) & 0xFFFF) * 0.00048828125;
        g_dy0[i] = g_da[i] * 0.5 - g_db[i] * 0.25;
        g_dy[i] = g_dy0[i];
    }
    for (int i = 0; i < U64_N; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_ua[i] = s;
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_sa[i] = s;
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_sb[i] = s;
    }
    for (int i = 0; i < F32_N; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_fa[i] = (float)((int32_t)(s >> 32) & 0x3FFF) * 0.0009765625f;
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_fx[i] = (float)((int32_t)(s >> 32) & 0x3FFF) * 0.00048828125f;
    }
}

int flat_main(unsigned long a0, unsigned long a1) {
    (void)a1;
    int bench = (a0 != 0);
    init_data();

    MvDesc mv = { g_fa, 1.25f, 0.0f };

    /* Correctness checks across multiple odd/edge trip counts */
    uint64_t chk_dot = 0;
    const uint64_t odd_counts[] = {1, 2, 3, 4, 5, 7, 13, F64_N / 2};
    for (int k = 0; k < 8; k++) {
        chk_dot ^= f64_bits(kern_dot_f64(g_da, g_db, odd_counts[k])) + (uint64_t)k * 0x9e3779b97f4a7c15ULL;
    }

    memcpy(g_dy, g_dy0, sizeof g_dy);
    kern_axpy_avx2(g_dy, g_da, F64_N / 4);
    kern_axpy_avx2(g_dy, g_da, 1);
    kern_axpy_avx2(g_dy, g_da, 3);
    kern_axpy_avx2(g_dy, g_da, 7);
    uint64_t chk_axpy = hash_bytes(g_dy, sizeof g_dy);

    uint64_t chk_sum = 0;
    for (int k = 0; k < 8; k++) {
        uint64_t n = k < 7 ? odd_counts[k] : (U64_N / 2);
        chk_sum = (chk_sum * 1315423911ULL) ^ kern_stride_sum_i64(g_ua, n);
    }

    memset(g_ub, 0, sizeof g_ub);
    kern_copy_xor_u64(g_ub, g_ua, U64_N / 2, 0xA5A55A5AF00DCAFEULL);
    kern_copy_xor_u64(g_ub, g_ua, 3, 0x1122334455667788ULL);
    uint64_t chk_copy = hash_bytes(g_ub, sizeof g_ub);

    uint64_t chk_mv = 0;
    const uint64_t mv_bytes[] = {32, 64, 96, 128, 160, 224, F32_N * 4};
    for (int k = 0; k < 7; k++) {
        chk_mv = (chk_mv * 31ULL) ^ kern_matvec_f32(&mv, g_fx, mv_bytes[k]);
    }

    uint64_t chk_sched = 0;
    const uint64_t sc_cnt[] = {1, 2, 3, 4, 5, 7, SCHED_N / 16};
    for (int k = 0; k < 7; k++) {
        chk_sched ^= kern_sched_chain(g_sa, g_sb, sc_cnt[k]) + (uint64_t)k;
    }

    /* Edge A: 128-bit LDP Q / STP Q */
    memset(g_uc, 0, sizeof g_uc);
    kern_vec128_copy(g_uc, g_ua, U64_N / 4);
    kern_vec128_copy(g_uc, g_ua, 3);
    uint64_t chk_v128 = hash_bytes(g_uc, sizeof g_uc);

    /* Edge B: mid-unroll side-exit exact architectural IVs at phases 0, 1, 2, 3 */
    uint64_t chk_side = 0;
    for (int phase = 0; phase < 4; phase++) {
        uint64_t pos = 40 + (uint64_t)phase;
        uint64_t saved = g_ua[pos];
        g_ua[pos] = 0xDEADBEEFCAFEBABEULL;
        uint64_t oa = 0, ob = 0, orem = 0;
        uint64_t s = kern_side_exit_scan(g_ua, g_sa, 128, 0xDEADBEEFCAFEBABEULL, &oa, &ob, &orem);
        g_ua[pos] = saved;
        uint64_t da = oa - (uint64_t)g_ua;
        uint64_t db = ob - (uint64_t)g_sa;
        if (da != pos * 8ULL || db != pos * 16ULL || orem != 128ULL - pos) {
            printf("SIDE_EXIT_FAIL phase=%d da=%lu db=%lu rem=%lu\n", phase, (unsigned long)da, (unsigned long)db, (unsigned long)orem);
            return 10 + phase;
        }
        chk_side = (chk_side * 131ULL) ^ s ^ da ^ db ^ orem;
    }

    /* Edge C: aliasing store between [p] and [p+8] (q == p + 1) */
    uint64_t abuf[128];
    for (int i = 0; i < 128; i++) abuf[i] = 0x100000000ULL + (uint64_t)i * 17ULL;
    uint64_t a_non = kern_alias_store_between(abuf, g_ub, 64, 0x7777777788888888ULL);
    uint64_t a_ali = kern_alias_store_between(abuf, abuf + 1, 64, 0x5555555566666666ULL);
    uint64_t chk_alias = a_non ^ a_ali ^ hash_bytes(abuf, sizeof abuf);

    /* Edge D: aliasing store into LICM descriptor (non-aliasing warm call -> aliasing call!) */
    uint64_t lbuf[64];
    for (int i = 0; i < 64; i++) lbuf[i] = 100ULL + (uint64_t)i;
    uint64_t l_warm = kern_licm_alias_store(&lbuf[0], &lbuf[32], 16);
    uint64_t l_ali  = kern_licm_alias_store(&lbuf[4], &lbuf[0], 16); /* overwrites lbuf[4] at iter 4! */
    uint64_t chk_licm_ali = l_warm ^ l_ali ^ hash_bytes(lbuf, sizeof lbuf);

    printf("CHECKSUMS dot=%016lx axpy=%016lx sum=%016lx copy=%016lx mv=%016lx sched=%016lx v128=%016lx side=%016lx alias=%016lx lali=%016lx\n",
           (unsigned long)chk_dot, (unsigned long)chk_axpy, (unsigned long)chk_sum,
           (unsigned long)chk_copy, (unsigned long)chk_mv, (unsigned long)chk_sched,
           (unsigned long)chk_v128, (unsigned long)chk_side, (unsigned long)chk_alias,
           (unsigned long)chk_licm_ali);

    if (bench) {
        volatile uint64_t sink = 0;
        uint64_t t0, dt;

        /* dot_f64: 20000 reps * 2048 pairs = 40.96M pairs */
        for (int w = 0; w < 4; w++) sink ^= f64_bits(kern_dot_f64(g_da, g_db, F64_N / 2));
        t0 = now_us();
        for (int r = 0; r < 20000; r++) sink ^= f64_bits(kern_dot_f64(g_da, g_db, F64_N / 2));
        dt = now_us() - t0;
        printf("BENCH dot_f64 %.3f\n", (double)dt / 1000.0);

        /* axpy_avx2: 60000 reps * 1024 vecs = 61.44M 256b vecs */
        memcpy(g_dy, g_dy0, sizeof g_dy);
        for (int w = 0; w < 4; w++) kern_axpy_avx2(g_dy, g_da, F64_N / 4);
        t0 = now_us();
        for (int r = 0; r < 60000; r++) kern_axpy_avx2(g_dy, g_da, F64_N / 4);
        dt = now_us() - t0;
        sink ^= f64_bits(g_dy[0]);
        printf("BENCH axpy_avx2 %.3f\n", (double)dt / 1000.0);

        /* stride_sum_i64: 40000 reps * 4096 pairs = 163.84M pairs */
        for (int w = 0; w < 4; w++) sink ^= kern_stride_sum_i64(g_ua, U64_N / 2);
        t0 = now_us();
        for (int r = 0; r < 40000; r++) sink ^= kern_stride_sum_i64(g_ua, U64_N / 2);
        dt = now_us() - t0;
        printf("BENCH stride_sum_i64 %.3f\n", (double)dt / 1000.0);

        /* copy_xor_u64: 30000 reps * 4096 pairs = 122.88M pairs */
        for (int w = 0; w < 4; w++) kern_copy_xor_u64(g_ub, g_ua, U64_N / 2, 0x55AA55AA12345678ULL);
        t0 = now_us();
        for (int r = 0; r < 30000; r++) kern_copy_xor_u64(g_ub, g_ua, U64_N / 2, 0x55AA55AA12345678ULL);
        dt = now_us() - t0;
        sink ^= g_ub[0];
        printf("BENCH copy_xor_u64 %.3f\n", (double)dt / 1000.0);

        /* matvec_f32: 60000 reps * 512 iters = 30.72M iters */
        for (int w = 0; w < 4; w++) sink ^= kern_matvec_f32(&mv, g_fx, F32_N * 4);
        t0 = now_us();
        for (int r = 0; r < 60000; r++) sink ^= kern_matvec_f32(&mv, g_fx, F32_N * 4);
        dt = now_us() - t0;
        printf("BENCH matvec_f32 %.3f\n", (double)dt / 1000.0);

        /* sched_chain: 60000 reps * 512 blocks = 30.72M blocks (122.88M loads) */
        for (int w = 0; w < 4; w++) sink ^= kern_sched_chain(g_sa, g_sb, SCHED_N / 16);
        t0 = now_us();
        for (int r = 0; r < 60000; r++) sink ^= kern_sched_chain(g_sa, g_sb, SCHED_N / 16);
        dt = now_us() - t0;
        printf("BENCH sched_chain %.3f\n", (double)dt / 1000.0);

        (void)sink;
    }
    return 0;
}
'''

EDGE_GUEST_S = r'''
.code64
.globl _start
_start:
    leaq gdt_desc(%rip), %rax
    lgdt (%rax)
    leaq idt_desc(%rip), %rax
    lidt (%rax)
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movq $0x0007F000, %rsp
    movw $0x38, %ax
    ltr %ax

    /* Install IDT entry 14 (#PF) -> pf_handler */
    movq $0x00011000, %rdi
    leaq pf_handler(%rip), %rax
    movw %ax, 14*16(%rdi)
    movw $0x0008, 14*16+2(%rdi)
    movb $0, 14*16+4(%rdi)
    movb $0x8E, 14*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 14*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 14*16+8(%rdi)
    movl $0, 14*16+12(%rdi)

    movq $0x0007F000, 0x00012004 /* TSS RSP0 */

    /* Drop to Ring-3 64-bit user mode (CS=0x33, SS=0x2B, IF=1, IOPL=3) */
    movw $0x2B, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushq $0x2B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x33
    leaq user64_main(%rip), %rax
    pushq %rax
    iretq

.balign 16
pf_handler:
    /* Snapshot ALL registers at exact #PF time into 0x30200+ */
    pushq %rax
    pushq %rbx
    movq %cr2, %rax
    andq $~0xFFF, %rax

    /* Case 1: 0x00090000 -> mid-unroll #PF inside 4x IV-folded stride loop */
    cmpq $0x00090000, %rax
    jne .Lpf_case2
    incl 0x00030100
    movq %cr2, %rbx;         movq %rbx, 0x00030200
    movq %rdi, 0x00030208                       /* exact IV pointer RDI! */
    movq %rcx, 0x00030210                       /* exact counter RCX! */
    movq 8(%rsp), %rbx;      movq %rbx, 0x00030218 /* exact running RAX! */
    movq 24(%rsp), %rbx;     movq %rbx, 0x00030220 /* exact faulting RIP! */
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    jmp .Lpf_ret

.Lpf_case2:
    /* Case 2: 0x00091000 -> mid-loop #PF inside LICM (vector broadcast + pointer) loop */
    cmpq $0x00091000, %rax
    jne .Lpf_bad
    incl 0x00030104
    movq %cr2, %rbx;         movq %rbx, 0x00030240
    movq %rdi, 0x00030248
    movq %r14, 0x00030250                       /* unused R14 sentinel intact! */
    movq %r15, 0x00030258                       /* unused R15 sentinel intact! */
    vmovdqu %xmm14, 0x00030260                  /* unused XMM14 sentinel intact! */
    vmovdqu %xmm15, 0x00030270                  /* unused XMM15 sentinel intact! */
    movq $0x00091007, 0x00023000 + 0x91*8
    invlpg 0x00091000
    jmp .Lpf_ret

.Lpf_bad:
    movq %cr2, %rbx
    movq %rbx, 0x000301F0
    movq 24(%rsp), %rbx
    movq %rbx, 0x000301F8
    movl $0xBAD00001, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.Lpf_ret:
    popq %rbx
    popq %rax
    addq $8, %rsp
    iretq

.balign 16
user64_main:
    /* Populate 0x0008F000..0x0008FFFF (mapped) */
    movq $0x0008F000, %rdi
    movl $512, %ecx
    movq $1, %rax
.Linit_8f:
    movq %rax, (%rdi)
    addq $3, %rax
    addq $8, %rdi
    decl %ecx
    jnz .Linit_8f

    /* Warm call on mapped 0x0008F000 so Tier-2 eager compiles & patches iv_pf_fn */
    movq $0x0008F000, %rdi
    movq $32, %rcx
    call iv_pf_fn
    movq %rax, 0x00030000

    /* TEST 1: Mid-unroll #PF across page boundary 0x8F000 -> 0x90000 (unmapped)!
     * Start at 0x0008FFD8 (5 elements before 0x90000 = 40 bytes):
     * Iter 0..3: 0x8FFD8, 0x8FFE0, 0x8FFE8, 0x8FFF0 (full 4x fast path!),
     * Next header at 0x8FFF8 (crosses 0x90000 within 32B):
     *   0x8FFF8 succeeds, then 0x90000 FAULTS with exact RDI=0x90000, RCX=15! */
    movq $0x0008FFD8, %rdi
    movq $20, %rcx
    call iv_pf_fn
    movq %rax, 0x00030008
    movq %rdi, 0x00030010
    movq %rcx, 0x00030018

    /* TEST 2: Mid-loop #PF inside LICM (vector broadcast + pointer load) loop!
     * Set R14, R15, XMM14, XMM15 sentinels that T2 might borrow and MUST restore on #PF! */
    movabsq $0x1414141455667788, %r14
    movabsq $0x1515151599AABBCC, %r15
    vmovdqu xmm14_sent(%rip), %xmm14
    vmovdqu xmm15_sent(%rip), %xmm15

    /* Descriptor at 0x00050000: [0]=0x00051000 (dummy ptr), [8]=float 2.5f */
    movq $0x00051000, 0x00050000
    movl $0x40200000, 0x00050008 /* 2.5f */
    movq $0x00051000, %rdi
    movl $64, %ecx
.Linit_51:
    movl $0x3F800000, (%rdi) /* 1.0f */
    addq $4, %rdi
    decl %ecx
    jnz .Linit_51

    /* Warm call on mapped 0x0008F800 */
    movq $0x00050000, %r12
    movq $0x0008F800, %rdi
    movq $16, %rcx
    call licm_pf_fn
    movq %rax, 0x00030020

    /* Faulting call crossing from 0x00090FE0 into unmapped 0x00091000 */
    movq $0x00050000, %r12
    movq $0x00090FE0, %rdi
    movq $16, %rcx
    call licm_pf_fn
    movq %rax, 0x00030028

    /* Verify sentinels still intact after exit */
    movq %r14, 0x00030280
    movq %r15, 0x00030288
    vmovdqu %xmm14, 0x00030290
    vmovdqu %xmm15, 0x000302A0

    /* TEST 3: Post-u_pos OP_LEA IV-folded unrolled loop (Win10 Windows.UI.Xaml.dll+0x1CCCDF pattern):
     *   mov [rbx], r9; mov 8[rbx], r10; add rbx, 0x10; lea rcx, [r8 + rbx]; cmp rcx, rdx; jne
     * Test both odd & even iteration counts (1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17) near unmapped page 0x92000
     * so any +0x10/+0x30 overrun past rdx faults or corrupts the trailing canary! */
    xorq %r13, %r13
    leaq xaml_counts(%rip), %r12
    movl $11, %ebp
.Lxaml_outer:
    movzbl (%r12), %eax       /* count in 1..17 */
    shlq $4, %rax             /* count * 16 bytes */
    movq $0x00092000, %rbx
    subq %rax, %rbx           /* rbx_0 = 0x92000 - count*16 (ends right at unmapped 0x92000 boundary!) */
    movq $0x00055000, %r8
    leaq (%r8,%rbx), %rdx
    addq %rax, %rdx           /* rdx = r8 + rbx_0 + count*16 = r8 + 0x92000 */
    call xaml_post_iv_lea_fn
    imulq $16777619, %r13, %r13
    xorq %rbx, %r13
    xorq %rcx, %r13
    subq %rax, %rbx
    xorq (%rbx), %r13
    xorq -8(%rbx,%rax), %r13
    incq %r12
    decl %ebp
    jnz .Lxaml_outer
    movq %r13, 0x00030030

    /* TEST 4: x64 Scaled-Index [base + idx*8 + 0/+4] & [+16/+24] LDP/STP fusion (7z Bt4 son[cur*2..+1]) */
    movq $0x00056000, %rdi
    xorl %edx, %edx
.Lseed_bt4_64:
    leal 0x2001(,%edx,8), %eax
    movl %eax, (%rdi,%rdx,8)
    xorl $0x3C3CC3C3, %eax
    movl %eax, 4(%rdi,%rdx,8)
    incl %edx
    cmpl $64, %edx
    jl .Lseed_bt4_64

    call bt4_scaled_ldp64_fn
    movq %rax, 0x00030038

    movl $0xCAFE72A0, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.balign 16
iv_pf_fn:
    xorl %eax, %eax
.balign 16
.Liv_pf_loop:
    movq (%rdi), %rdx
    addq %rdx, %rax
    addq $8, %rdi
    decq %rcx
    jnz .Liv_pf_loop
    ret

.balign 16
licm_pf_fn:
    vxorps %xmm2, %xmm2, %xmm2
    xorl %eax, %eax
.balign 16
.Llicm_pf_loop:
    movq (%r12), %r8
    vbroadcastss 8(%r12), %xmm4
    vmovups (%rdi), %xmm0
    vfmadd231ps %xmm4, %xmm0, %xmm2
    addq (%r8), %rax
    addq $16, %rdi
    decq %rcx
    jnz .Llicm_pf_loop
    vmovd %xmm2, %edx
    xorq %rdx, %rax
    ret

.balign 16
xaml_post_iv_lea_fn:
    movabsq $0xA1B2C3D4E5F60718, %r9
    movabsq $0x1122334455667788, %r10
.balign 16
.Lxaml_lea_loop:
    movq %r9, (%rbx)
    movq %r10, 8(%rbx)
    addq $0x10, %rbx
    leaq (%r8,%rbx), %rcx
    cmpq %rdx, %rcx
    jne .Lxaml_lea_loop
    ret

.balign 16
bt4_scaled_ldp64_fn:
    xorl %eax, %eax
    xorl %edx, %edx
.balign 16
.Lbt4_64_loop:
    movl (%rdi,%rdx,8), %r8d
    movl 4(%rdi,%rdx,8), %r9d
    addl $0x01020304, %r8d
    xorl $0x05060708, %r9d
    movl %r8d, (%rdi,%rdx,8)
    movl %r9d, 4(%rdi,%rdx,8)
    addq %r8, %rax
    xorq %r9, %rax
    incq %rdx
    cmpq $64, %rdx
    jl .Lbt4_64_loop
    ret

xaml_counts:
    .byte 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17

.balign 16
xmm14_sent:
    .quad 0x1111222233334444, 0x5555666677778888
xmm15_sent:
    .quad 0x9999AAAABBBBCCCC, 0xDDDDEEEEFFFF0001
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0x7FF
    .quad 0x00011000
'''

EDGE_RUNNER_C = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "engine_api.h"

#define RAM_BYTES (16u * 1024u * 1024u)

typedef struct {
    EngineHandle *engine;
    int exited;
    uint32_t exit_val;
} Harness;

static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return ~0U; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xF4) {
        h->exited = 1;
        h->exit_val = v;
        engine_request_exit(h->engine);
    }
}
static bool cb_rdmsr(void *o, uint32_t m, uint64_t *v) { (void)o; (void)m; *v = 0; return true; }
static bool cb_wrmsr(void *o, uint32_t m, uint64_t v) { (void)o; (void)m; (void)v; return true; }
static void cb_cpuid(void *o, uint32_t l, uint32_t sl, uint32_t out[4]) { (void)o; (void)l; (void)sl; memset(out, 0, 16); }
static int cb_ack(void *o) { (void)o; return -1; }
static bool cb_has_irq(void *o) { (void)o; return false; }
static bool cb_wfi(void *o, uint64_t d) { (void)o; (void)d; return false; }
static void cb_eoi(void *o, uint8_t v) { (void)o; (void)v; }
static void cb_icr(void *o, uint64_t v) { (void)o; (void)v; }

static uint64_t make_desc(uint32_t base, uint32_t lim, uint8_t access, uint8_t gran) {
    uint64_t d = (lim & 0xFFFFu);
    d |= ((uint64_t)(base & 0xFFFFFFu)) << 16;
    d |= ((uint64_t)access) << 40;
    d |= ((uint64_t)((lim >> 16) & 0xFu)) << 48;
    d |= ((uint64_t)(gran & 0xFu)) << 52;
    d |= ((uint64_t)((base >> 24) & 0xFFu)) << 56;
    return d;
}
static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }
static uint64_t r64(const uint8_t *r, uint32_t a) { uint64_t v; memcpy(&v, r + a, 8); return v; }

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    Harness h = {0};
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .kernel_model = true,
        .precise_flags = false,
        .tso = false,
        .tzcnt_lzcnt = true,
        .hybrid = false,
    };
    EngineMachineOps ops = {
        .opaque = &h,
        .mmio_read = cb_mmio_r, .mmio_write = cb_mmio_w,
        .port_read = cb_port_r, .port_write = cb_port_w,
        .read_msr = cb_rdmsr,   .write_msr = cb_wrmsr,
        .cpuid = cb_cpuid,
        .acknowledge_interrupt = cb_ack,
        .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wfi,
        .apic_eoi = cb_eoi,     .apic_icr = cb_icr,
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) return 1;
    uint8_t *ram = (uint8_t *)engine_ram(h.engine);
    memset(ram, 0, RAM_BYTES);

    /* Pre-populate page 0x90000 and 0x91000 physical RAM so after mapping they hold deterministic data */
    for (uint32_t i = 0; i < 512; i++) {
        w64(ram, 0x00090000u + i * 8u, 0x10000ULL + (uint64_t)i * 7ULL);
        w64(ram, 0x00091000u + i * 8u, 0x3F8000003F800000ULL); /* two 1.0f */
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x00100000u, 1, 0x00080000u, f);
    fclose(f);
    if (nr == 0) return 3;

    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA);
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);
    gdt[3] = 0;
    gdt[4] = make_desc(0, 0xFFFFFu, 0xFA, 0xC);
    gdt[5] = make_desc(0, 0xFFFFFu, 0xF2, 0xC);
    gdt[6] = make_desc(0, 0xFFFFFu, 0xFA, 0xA);
    gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);
    gdt[8] = 0;

    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    w64(ram, 0x00022000u, 0x00023007ULL);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x90u || i == 0x91u || i == 0x92u) continue; /* unmapped for #PF & overrun guard tests */
        w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
    }

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
    st.tr = 0x38;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.sel[1] = 0x08;
    st.cpl = 0;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 7;
    st.gpr[4] = 0x0007F000ULL;

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE72A0u) {
        fprintf(stderr, "FAIL edge run rr=%d exit=0x%x bad_cr2=0x%llx bad_rip=0x%llx err=%s\n",
                rr, h.exit_val,
                (unsigned long long)r64(ram, 0x301F0), (unsigned long long)r64(ram, 0x301F8),
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    printf("EDGE_RESULTS pf1=%u pf2=%u warm=%016llx sum=%016llx end_rdi=%016llx end_rcx=%016llx "
           "pf1_cr2=%016llx pf1_rdi=%016llx pf1_rcx=%016llx pf1_rax=%016llx pf1_rip=%016llx "
           "licm_w=%016llx licm_f=%016llx pf2_cr2=%016llx pf2_rdi=%016llx "
           "pf2_r14=%016llx pf2_r15=%016llx pf2_x14=%016llx%016llx pf2_x15=%016llx%016llx "
           "end_r14=%016llx end_r15=%016llx end_x14=%016llx%016llx end_x15=%016llx%016llx "
           "xaml_lea=%016llx bt4_64=%016llx\n",
           r32(ram, 0x30100), r32(ram, 0x30104),
           (unsigned long long)r64(ram, 0x30000), (unsigned long long)r64(ram, 0x30008),
           (unsigned long long)r64(ram, 0x30010), (unsigned long long)r64(ram, 0x30018),
           (unsigned long long)r64(ram, 0x30200), (unsigned long long)r64(ram, 0x30208),
           (unsigned long long)r64(ram, 0x30210), (unsigned long long)r64(ram, 0x30218),
           (unsigned long long)r64(ram, 0x30220),
           (unsigned long long)r64(ram, 0x30020), (unsigned long long)r64(ram, 0x30028),
           (unsigned long long)r64(ram, 0x30240), (unsigned long long)r64(ram, 0x30248),
           (unsigned long long)r64(ram, 0x30250), (unsigned long long)r64(ram, 0x30258),
           (unsigned long long)r64(ram, 0x30268), (unsigned long long)r64(ram, 0x30260),
           (unsigned long long)r64(ram, 0x30278), (unsigned long long)r64(ram, 0x30270),
           (unsigned long long)r64(ram, 0x30280), (unsigned long long)r64(ram, 0x30288),
           (unsigned long long)r64(ram, 0x30298), (unsigned long long)r64(ram, 0x30290),
           (unsigned long long)r64(ram, 0x302A8), (unsigned long long)r64(ram, 0x302A0),
           (unsigned long long)r64(ram, 0x30030), (unsigned long long)r64(ram, 0x30038));
    engine_destroy(h.engine);
    return 0;
}
'''


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> None:
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        secs.append(struct.unpack_from('<IIQQQQIIQQ', data, off))
    shstr_off = secs[e_shstrndx][4]
    def sname(idx):
        p = shstr_off + idx
        return data[p:data.index(0, p)].decode()
    text_idx = next(i for i, s in enumerate(secs) if sname(s[0]) == '.text')
    text_off, text_sz = secs[text_idx][4], secs[text_idx][5]
    buf = bytearray(data[text_off:text_off + text_sz])
    symtab_idx = next(i for i, s in enumerate(secs) if s[1] == 2)
    sym_off, sym_sz, sym_entsz = secs[symtab_idx][4], secs[symtab_idx][5], secs[symtab_idx][9]
    syms = [struct.unpack_from('<IBBHQQ', data, sym_off + o) for o in range(0, sym_sz, sym_entsz)]
    for s in secs:
        if s[1] == 4 and s[7] == text_idx:
            r_off0, r_sz, r_entsz = s[4], s[5], s[9]
            for o in range(0, r_sz, r_entsz):
                r_off, r_info, r_add = struct.unpack_from('<QQq', data, r_off0 + o)
                r_sym, r_type = r_info >> 32, r_info & 0xffffffff
                sym_val = load_va + syms[r_sym][4]
                if r_type == 1:
                    struct.pack_into('<Q', buf, r_off, (sym_val + r_add) & 0xffffffffffffffff)
                elif r_type in (2, 4):
                    struct.pack_into('<i', buf, r_off, (sym_val + r_add) - (load_va + r_off))
                elif r_type in (10, 11):
                    struct.pack_into('<I', buf, r_off, (sym_val + r_add) & 0xffffffff)
                else:
                    raise RuntimeError(f'unsupported reloc type {r_type}')
    out.write_bytes(buf)


def run_flat(cmd: list[str], extra_env: dict[str, str], label: str) -> tuple[str, dict[str, float], str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith('LC_HVDBT') or k.startswith('ENGINE_'):
            env.pop(k)
    env.update(extra_env)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        sys.stderr.write(f'FAIL [{label}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n')
        raise SystemExit(1)
    chk = next((l for l in res.stdout.splitlines() if l.startswith('CHECKSUMS ')), '')
    if not chk:
        sys.stderr.write(f'FAIL [{label}] missing CHECKSUMS\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n')
        raise SystemExit(1)
    benches = {}
    for l in res.stdout.splitlines():
        if l.startswith('BENCH '):
            parts = l.split()
            benches[parts[1]] = float(parts[2])
    return chk, benches, res.stderr


def run_edge(exe: Path, guest_bin: Path, extra_env: dict[str, str], label: str) -> tuple[str, str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith('LC_HVDBT') or k.startswith('ENGINE_'):
            env.pop(k)
    env.update(extra_env)
    res = subprocess.run([str(exe), str(guest_bin)], env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        sys.stderr.write(f'FAIL [edge:{label}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n')
        raise SystemExit(1)
    line = next((l for l in res.stdout.splitlines() if l.startswith('EDGE_RESULTS ')), '')
    if not line:
        sys.stderr.write(f'FAIL [edge:{label}] missing EDGE_RESULTS\n{res.stdout}\n{res.stderr}\n')
        raise SystemExit(1)
    return line, res.stderr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--bench', action='store_true', help='Run median-of-N benchmarks vs Rosetta')
    ap.add_argument('--ablate', action='store_true', help='Run full A/B ablation suite for IV/LDP/LICM/SCHED')
    ap.add_argument('--runs', type=int, default=5, help='Benchmark repetitions (default 5)')
    args = ap.parse_args()
    if os.environ.get('T2_BENCH') == '1':
        args.bench = True
    if os.environ.get('T2_ABLATE') == '1':
        args.ablate = True
        args.bench = True

    here = Path(__file__).resolve().parent
    hv = here.parent
    images = hv / '.build/images'
    engine_run = hv / '.build/release/engine-run'
    flatrun = images / 'flatrun'
    flatlibc_o = images / 'flatlibc.o'
    lib_engine = hv / '.build/release/libEngine.a'
    for p in (engine_run, flatrun, flatlibc_o, lib_engine):
        if not p.is_file():
            sys.exit(f'missing build artifact {p}; run build.sh release first')

    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'

    with tempfile.TemporaryDirectory(prefix='hvdbt-t2-a-') as td:
        work = Path(td)
        # 1) Build flat benchmark/correctness Mach-O
        bench_c = work / 'bench.c'
        bench_o = work / 'bench.o'
        bench_img = work / 'bench_img'
        bench_c.write_text(FLAT_BENCH_C)
        cflags = [
            '-target', 'x86_64-apple-macos10.9', '-march=x86-64', '-mavx2', '-mfma', '-O2',
            '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-unwind-tables',
            '-fno-asynchronous-unwind-tables', '-fno-exceptions', '-mno-red-zone',
            '-I', str(here / 'x86'), '-Wno-incompatible-library-redeclaration', '-Wno-format',
        ]
        subprocess.run(['clang', *cflags, '-c', str(bench_c), '-o', str(bench_o)], check=True)
        subprocess.run([
            'ld', '-arch', 'x86_64', '-preload', '-e', '_flat_start', '-no_uuid', '-pagezero_size', '0',
            '-segaddr', '__TEXT', '0x100000000000', '-segaddr', '__DATA', '0x100010000000',
            '-o', str(bench_img), str(bench_o), str(flatlibc_o),
        ], check=True)

        # Verify bit-for-bit vs Rosetta under BOTH fast-flags T2-eager AND default precise-flags T2-eager
        ro_chk, _, _ = run_flat(['arch', '-x86_64', str(flatrun), str(bench_img), '0'], {}, 'rosetta')
        fast_chk, _, fast_err = run_flat(
            [str(engine_run), str(bench_img), '0'],
            {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_T2_STATS': '1', 'LC_HVDBT_NO_AOT': '1'},
            'engine-fast-t2',
        )
        prec_chk, _, _ = run_flat(
            [str(engine_run), str(bench_img), '0'],
            {'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1'},
            'engine-precise-t2',
        )
        if fast_chk != ro_chk:
            sys.stderr.write(f'FAIL [engine-fast-t2] checksum mismatch vs Rosetta!\nRosetta: {ro_chk}\nEngine:  {fast_chk}\n{fast_err}\n')
            return 1
        if prec_chk != ro_chk:
            sys.stderr.write(f'FAIL [engine-precise-t2] checksum mismatch vs Rosetta!\nRosetta: {ro_chk}\nEngine:  {prec_chk}\n')
            return 1

        # Also verify every individual ablation toggle produces bit-for-bit identical checksums!
        ablation_modes = [
            ('no-iv-fold', {'LC_HVDBT_T2_NO_IV_FOLD': '1'}),
            ('no-ldp',     {'LC_HVDBT_T2_NO_LDP': '1'}),
            ('no-licm',    {'LC_HVDBT_T2_NO_LICM': '1'}),
            ('no-sched',   {'LC_HVDBT_T2_NO_SCHED': '1'}),
            ('all-off',    {'LC_HVDBT_T2_NO_IV_FOLD': '1', 'LC_HVDBT_T2_NO_LDP': '1',
                            'LC_HVDBT_T2_NO_LICM': '1', 'LC_HVDBT_T2_NO_SCHED': '1'}),
        ]
        for lbl, extra in ablation_modes:
            env = {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1'}
            env.update(extra)
            chk, _, _ = run_flat([str(engine_run), str(bench_img), '0'], env, lbl)
            if chk != ro_chk:
                sys.stderr.write(f'FAIL [{lbl}] checksum mismatch vs Rosetta!\nRosetta: {ro_chk}\nGot:     {chk}\n')
                return 1

        # 2) Build & run bare-metal #PF + sentinel + IV-exactness harness
        edge_s, edge_o, edge_bin = work / 'edge.S', work / 'edge.o', work / 'edge.bin'
        edge_c, edge_exe = work / 'edge_runner.c', work / 'edge_runner'
        edge_s.write_text(EDGE_GUEST_S)
        edge_c.write_text(EDGE_RUNNER_C)
        subprocess.run(['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-c', str(edge_s), '-o', str(edge_o)], check=True)
        link_elf64_flat(0x00100000, edge_o, edge_bin)
        subprocess.run([
            'xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror',
            '-target', 'arm64-apple-macosx11.0',
            '-I', str(hv / 'Sources/CEngine/include'),
            str(edge_c), str(lib_engine), '-lc++', '-lpthread',
            '-L', str(swift_libs), '-L/usr/lib/swift',
            '-lswiftCompatibility56', '-lswiftCompatibilityConcurrency',
            '-Wl,-rpath,/usr/lib/swift',
            '-framework', 'Foundation', '-framework', 'Hypervisor',
            '-o', str(edge_exe),
        ], check=True)
        subprocess.run(['codesign', '--force', '--sign', '-', '--entitlements', str(hv / 'Engine.entitlements'), str(edge_exe)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        edge_ref, _ = run_edge(edge_exe, edge_bin, {'LC_HVDBT_NO_T2': '1', 'LC_HVDBT_NO_NATIVE_PEEP': '1', 'LC_HVDBT_FAST_FLAGS': '0', 'LC_HVDBT_NO_AOT': '1'}, 't1-precise')
        edge_t2, edge_err = run_edge(edge_exe, edge_bin, {'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_T2_LOG': '1', 'LC_HVDBT_NO_AOT': '1'}, 't2-all-on')
        if edge_t2 != edge_ref:
            sys.stderr.write(f'FAIL [edge:t2-all-on] mismatch vs t1-precise!\nref: {edge_ref}\ngot: {edge_t2}\n{edge_err}\n')
            return 1
        if 'pf1=1 pf2=1' not in edge_t2 or 'pf1_cr2=0000000000090000 pf1_rdi=0000000000090000 pf1_rcx=000000000000000f' not in edge_t2:
            sys.stderr.write(f'FAIL [edge:t2-all-on] unexpected #PF state:\n{edge_t2}\n')
            return 1

        # 3) Verify branch-density unrolling gate + t2_profitable zero-benefit rejection even under HVPRIO01 tier=2 (prio_max)!
        br_c = work / 'branchy_lzma.c'
        br_o = work / 'branchy_lzma.o'
        br_img = work / 'branchy_lzma_img'
        br_prio = work / 'branchy_lzma.hvprio'
        br_c.write_text(r'''
#include "flatlibc.h"
#include <stdint.h>
__attribute__((noinline, aligned(4096)))
uint64_t branchy_bittree(const uint32_t *prob, uint64_t n, uint64_t state) {
    uint64_t acc = state;
    __asm__ volatile(
        "1:\n"
        "movl (%[p], %[s], 4), %%edx\n"
        "cmpl $0x400, %%edx\n"
        "jb 2f\n"
        "addq $3, %[s]\n"
        "testq $1, %[s]\n"
        "jz 3f\n"
        "xorq $0x55, %[acc]\n"
        "jmp 4f\n"
        "2:\n"
        "addq $1, %[s]\n"
        "testq $2, %[s]\n"
        "jnz 3f\n"
        "addq $0x11, %[acc]\n"
        "jmp 4f\n"
        "3:\n"
        "rolq $3, %[acc]\n"
        "4:\n"
        "andq $63, %[s]\n"
        "xorq %%rdx, %[acc]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [s] "+r"(state), [n] "+r"(n), [acc] "+r"(acc)
        : [p] "r"(prob)
        : "rdx", "cc");
    return acc;
}
__attribute__((noinline, aligned(4096)))
int flat_main(void) {
    static uint32_t tbl[64];
    for (int i = 0; i < 64; i++) tbl[i] = (uint32_t)((i * 97) & 0x7FF);
    uint64_t r = branchy_bittree(tbl, 4096, 7);
    printf("CHECKSUMS branchy=%016llx\n", (unsigned long long)r);
    flush_out();
    return 0;
}
''')
        subprocess.run(['clang', *cflags, '-c', str(br_c), '-o', str(br_o)], check=True)
        subprocess.run([
            'ld', '-arch', 'x86_64', '-preload', '-e', '_flat_start', '-no_uuid', '-pagezero_size', '0',
            '-segaddr', '__TEXT', '0x100000000000', '-segaddr', '__DATA', '0x100010000000',
            '-o', str(br_img), str(br_o), str(flatlibc_o),
        ], check=True)
        nm_out = subprocess.check_output(['nm', str(br_img)], text=True)
        sym_va = next(int(l.split()[0], 16) for l in nm_out.splitlines() if l.endswith(' _branchy_bittree'))
        sym_page = sym_va & ~0xFFF
        br_ro, _, _ = run_flat(['arch', '-x86_64', str(flatrun), str(br_img), '0'], {}, 'branchy-rosetta')
        # Capture ONLY _branchy_bittree's isolated 4 KiB page hash from br_probe.aot (matched by page_offset / orig_rip)!
        tmp_aot = work / 'br_probe.aot'
        run_flat([str(engine_run), str(br_img), '0'],
                 {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_AOT_CACHE': str(tmp_aot)}, 'branchy-probe')
        raw_aot = tmp_aot.read_bytes()
        nbuckets, = struct.unpack_from('<I', raw_aot, 24)
        idx_off, = struct.unpack_from('<Q', raw_aot, 40)
        br_page_hashes = set()
        for bi in range(nbuckets):
            kh, roff = struct.unpack_from('<QQ', raw_aot, idx_off + bi * 16)
            if kh or roff:
                ph, _rabi, _mb, _poff, _fl, orig_rip = struct.unpack_from('<QQIHHQ', raw_aot, roff)
                if (orig_rip & ~0xFFF) == sym_page:
                    br_page_hashes.add(ph)
        assert len(br_page_hashes) == 1, f"Expected exact 1 page hash for _branchy_bittree page 0x{sym_page:x}, got {br_page_hashes}"
        prio_buf = bytearray(struct.pack('<8sII', b'HVPRIO01', 1, 1))
        prio_buf += struct.pack('<QB7x', next(iter(br_page_hashes)), 2)  # tier=2 (AOT_PRIO_TIER_MAX)
        br_prio.write_bytes(prio_buf)
        br_chk, _, br_err = run_flat(
            [str(engine_run), str(br_img), '0'],
            {
                'ENGINE_FAST_FLAGS': '1',
                'LC_HVDBT_T2_EAGER': '1',
                'LC_HVDBT_T2_LOG': '1',
                'LC_HVDBT_T2_STATS': '1',
                'LC_HVDBT_NO_AOT': '1',
                'LC_HVDBT_PRIORITY_PAGES': str(br_prio),
            },
            'branchy-prio-max',
        )
        assert br_chk == br_ro, f'branchy mismatch: {br_chk} vs {br_ro}'
        for l in br_err.splitlines():
            if '[hvdbt-t2] promoted rip=' in l:
                m_rip = re.search(r'rip=([0-9a-fA-F]+)', l)
                assert m_rip is not None
                p_rip = int(m_rip.group(1), 16)
                assert not (sym_page <= p_rip < sym_page + 4096), (
                    f'Branchy zero-benefit loop on 0x{sym_page:x} must NOT promote or unroll under prio_max: {l}'
                )
        br_sum = next((l for l in br_err.splitlines() if '[hvdbt-t2-summary]' in l), '')
        assert 'priority_t2_promoted=0' in br_sum, (
            f'Expected priority_t2_promoted=0 on branchy zero-benefit prio_max page, got: {br_sum}'
        )

        print(f'PASS [test-t2-iv-ldp-sched]: Rosetta bit-for-bit match (fast + precise + 5 ablations) & exact mid-unroll #PF/side-exit/alias')
        for l in fast_err.splitlines():
            if '[hvdbt-t2-summary]' in l:
                print(' ', l)

        if args.bench:
            workloads = ['dot_f64', 'axpy_avx2', 'stride_sum_i64', 'copy_xor_u64', 'matvec_f32', 'sched_chain']
            configs = [
                ('rosetta', ['arch', '-x86_64', str(flatrun), str(bench_img), '1'], {}),
                ('t2_on',   [str(engine_run), str(bench_img), '1'], {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1'}),
            ]
            if args.ablate:
                configs.extend([
                    ('all_off',    [str(engine_run), str(bench_img), '1'], {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1',
                                    'LC_HVDBT_T2_NO_IV_FOLD': '1', 'LC_HVDBT_T2_NO_LDP': '1', 'LC_HVDBT_T2_NO_LICM': '1', 'LC_HVDBT_T2_NO_SCHED': '1'}),
                    ('no_iv_fold', [str(engine_run), str(bench_img), '1'], {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1', 'LC_HVDBT_T2_NO_IV_FOLD': '1'}),
                    ('no_ldp',     [str(engine_run), str(bench_img), '1'], {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1', 'LC_HVDBT_T2_NO_LDP': '1'}),
                    ('no_licm',    [str(engine_run), str(bench_img), '1'], {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1', 'LC_HVDBT_T2_NO_LICM': '1'}),
                    ('no_sched',   [str(engine_run), str(bench_img), '1'], {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1', 'LC_HVDBT_T2_NO_SCHED': '1'}),
                ])
            samples = {name: {w: [] for w in workloads} for name, _, _ in configs}
            for _ in range(args.runs):
                for name, cmd, env in configs:
                    chk, b, _ = run_flat(cmd, env, f'bench:{name}')
                    if chk != ro_chk:
                        sys.stderr.write(f'FAIL [bench:{name}] checksum mismatch!\n')
                        return 1
                    for w in workloads:
                        samples[name][w].append(b[w])

            hdr = ['workload'] + [n for n, _, _ in configs] + ['t2_on/rosetta']
            if args.ablate:
                hdr.append('all_off/t2_on')
            print('\n| ' + ' | '.join(hdr) + ' |')
            print('|' + '---|' * len(hdr))
            for w in workloads:
                meds = {n: statistics.median(samples[n][w]) for n, _, _ in configs}
                row = [w] + [f'{meds[n]:.2f} ms' for n, _, _ in configs]
                row.append(f'{meds["t2_on"] / meds["rosetta"]:.2f}x')
                if args.ablate:
                    row.append(f'{meds["all_off"] / meds["t2_on"]:.2f}x')
                print('| ' + ' | '.join(row) + ' |')

        return 0


if __name__ == '__main__':
    raise SystemExit(main())
