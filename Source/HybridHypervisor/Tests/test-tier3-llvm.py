#!/usr/bin/env python3
"""End-to-End Verification & Benchmark Suite for Phase 4: Offline Tier-3 LLVM 23 Optimizer.

Verifies:
  1. Full pipeline: x86-64 Mach-O -> t3_lift -> LLVM 23 opt -O3 -> llc -mcpu=apple-m4
     -> t3_compile (Mach-O audit + HVDBT EL0 ABI wrapper) -> t3_aot_inject -> HVDBTAOT v2 .aot
  2. 0-ms cold-start loading inside engine-run via LC_HVDBT_AOT_CACHE=<tier3.aot> (NO T2_EAGER!)
  3. 100% bit-for-bit identical output vs Rosetta 2 across 6 realistic compute kernels:
       - poly_crc_hash     (branchy bitwise hash + arithmetic: GVN + InstCombine + csel)
       - dot_f64_scalar    (scalar SSE2/FMA 2-acc double dot: SLP -> 2-wide NEON fmla.2d)
       - saxpy_f32_scalar  (scalar SSE/FMA float SAXPY: LoopVectorize -> 8-wide NEON fmla.4s + alias check)
       - sum_i32_stride    (scalar int32 reduction: LoopVectorize -> 16-wide NEON add.4s + addv.4s)
       - diamond_cmov_mix  (control-flow diamond + mul-add: SimplifyCFG -> branchless csel + madd)
       - flag_exact_mix    (exact live-out RFLAGS CF/PF/AF/ZF/SF/OF + XMM sentinel preservation)
  4. Edge trip counts {0, 1, 2, 3, 7, 15, 16, 1000}, overlapping alias SAXPY, XMM sentinel check
  5. Bare-metal guest #PF mid-array trap safety inside a NEON-vectorized Tier-3 LLVM block
  6. Clean BEFORE -> AFTER benchmark table (Rosetta 2 vs HVDBT Tier-2 vs HVDBT Tier-3 LLVM -O3)

Usage:
  python3 test-tier3-llvm.py            # full correctness + #PF + benchmark table (median of 5)
  python3 test-tier3-llvm.py --runs 3   # faster benchmark run count
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

FLAT_TIER3_C = r'''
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

static uint64_t hash_bytes(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

#define F64_N 4096
#define F32_N 8192
#define I32_N 16384

static double  g_da[F64_N] __attribute__((aligned(64)));
static double  g_db[F64_N] __attribute__((aligned(64)));
static float   g_fx[F32_N] __attribute__((aligned(64)));
static float   g_fy[F32_N] __attribute__((aligned(64)));
static float   g_fy0[F32_N] __attribute__((aligned(64)));
static int32_t g_ia[I32_N] __attribute__((aligned(64)));
static float   g_avx_dot_out[96] __attribute__((aligned(64)));
static float   g_sgemm_a[2048] __attribute__((aligned(64)));
static float   g_sgemm_b[4096] __attribute__((aligned(64)));
static float   g_sgemm_c[64] __attribute__((aligned(64)));
static double  g_f64v_out[64] __attribute__((aligned(64)));
static float   g_i32v_out[64] __attribute__((aligned(64)));
static uint32_t g_null_vals[1024] __attribute__((aligned(64)));
static const uint32_t *g_null_ptrs[1024] __attribute__((aligned(64)));
static const uint32_t *g_all_null[64] __attribute__((aligned(64)));
static uint8_t  g_lzma_buf[8192] __attribute__((aligned(64)));
static uint32_t g_lzma_probs[16] __attribute__((aligned(64)));
static uint32_t g_big_buf[512] __attribute__((aligned(64)));

/* 1) poly_crc_hash: branchy CRC-like bitwise + redundant arithmetic loop
 *    (LLVM -O3 applies if-conversion -> csel, InstCombine, GVN, scheduling) */
__attribute__((noinline))
uint64_t kern_poly_crc_hash(uint64_t seed, uint64_t iters) {
    if (iters == 0) return seed;
    uint64_t acc = seed;
    uint64_t state = seed ^ 0x9E3779B97F4A7C15ULL;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq %[st], %%r8\n"
        "shrq $1, %[st]\n"
        "testq $1, %%r8\n"
        "jz 2f\n"
        "movabsq $0xC96C5795D7870F42, %%r9\n"
        "xorq %%r9, %[st]\n"
        "2:\n"
        "movq %[st], %%r10\n"
        "rolq $13, %%r10\n"
        "movq %[st], %%r11\n"
        "rolq $13, %%r11\n"
        "addq %%r10, %[acc]\n"
        "xorq %%r11, %[acc]\n"
        "imulq $0x2545F491, %[acc], %[acc]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [acc] "+r"(acc), [st] "+r"(state), [n] "+r"(iters)
        :
        : "r8", "r9", "r10", "r11", "cc");
    return acc ^ state;
}

/* 2) dot_f64_scalar: 2-way scalar SSE2/FMA double dot product
 *    (LLVM -O3 SLP auto-vectorizes into 2-wide NEON fmla.2d, 100% IEEE-754 bit-exact!) */
__attribute__((noinline))
double kern_dot_f64_scalar(const double *a, const double *b, uint64_t pairs) {
    if (pairs == 0) return 0.0;
    double acc0 = 0.0, acc1 = 0.0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "vmovsd (%[a]), %%xmm1\n"
        "vfmadd231sd (%[b]), %%xmm1, %[s0]\n"
        "vmovsd 8(%[a]), %%xmm1\n"
        "vfmadd231sd 8(%[b]), %%xmm1, %[s1]\n"
        "addq $16, %[a]\n"
        "addq $16, %[b]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(pairs), [s0] "+x"(acc0), [s1] "+x"(acc1)
        :
        : "xmm1", "cc", "memory");
    return acc0 + acc1;
}

/* 3) saxpy_f32_scalar: scalar SSE/FMA float SAXPY y[i] = a*x[i] + y[i]
 *    (LLVM -O3 LoopVectorize -> 8-wide NEON fmla.4s + automatic overlap runtime check!) */
__attribute__((noinline))
void kern_saxpy_f32_scalar(float *y, const float *x, float alpha, uint64_t n) {
    if (n == 0) return;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "vmovss (%[x]), %%xmm1\n"
        "vmovss (%[y]), %%xmm2\n"
        "vfmadd231ss %[a], %%xmm1, %%xmm2\n"
        "vmovss %%xmm2, (%[y])\n"
        "addq $4, %[x]\n"
        "addq $4, %[y]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [y] "+r"(y), [x] "+r"(x), [n] "+r"(n)
        : [a] "x"(alpha)
        : "xmm1", "xmm2", "cc", "memory");
}

/* 4) sum_i32_stride: scalar 32-bit integer reduction
 *    (LLVM -O3 LoopVectorize -> 16-wide NEON ldp q + add.4s + addv.4s!) */
__attribute__((noinline))
uint32_t kern_sum_i32_stride(const int32_t *a, uint64_t n) {
    if (n == 0) return 0;
    uint32_t sum = 0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "addl (%[a]), %[sum]\n"
        "addq $4, %[a]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [a] "+r"(a), [n] "+r"(n), [sum] "+r"(sum)
        :
        : "cc", "memory");
    return sum;
}

/* 5) diamond_cmov_mix: branchy control-flow diamond + multiply-add chain
 *    (LLVM -O3 SimplifyCFG if-converts diamond into branchless csel + madd!) */
__attribute__((noinline))
uint64_t kern_diamond_cmov_mix(uint64_t x, uint64_t y, uint64_t n) {
    if (n == 0) return x ^ y;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq %[x], %%r8\n"
        "xorq %[y], %%r8\n"
        "testq $4, %%r8\n"
        "jz 2f\n"
        "imulq $3, %[x], %%r9\n"
        "addq %[y], %%r9\n"
        "addq $7, %%r9\n"
        "jmp 3f\n"
        "2:\n"
        "imulq $5, %[y], %%r9\n"
        "subq %[x], %%r9\n"
        "xorq $0x5A5A5A5A, %%r9\n"
        "3:\n"
        "movq %%r9, %[x]\n"
        "rorq $7, %[y]\n"
        "addq %%r9, %[y]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [x] "+r"(x), [y] "+r"(y), [n] "+r"(n)
        :
        : "r8", "r9", "cc");
    return x ^ (y * 17ULL);
}

/* 6) flag_exact_mix: exercises live-out RFLAGS (CF/PF/AF/ZF/SF/OF) + ADC + ROL + CMP */
__attribute__((noinline))
uint64_t kern_flag_exact_mix(uint64_t a, uint64_t b, uint64_t n, uint64_t *out_rflags) {
    if (n == 0) {
        *out_rflags = 0;
        return a ^ b;
    }
    uint64_t rf = 0;
    __asm__ volatile(
        "clc\n"
        ".balign 16\n"
        "1:\n"
        "addq %[b], %[a]\n"
        "adcq $0x12345, %[b]\n"
        "rolq $5, %[a]\n"
        "xorq %[a], %[b]\n"
        "subq $1, %[n]\n"
        "jnz 1b\n"
        "pushfq\n"
        "popq %[rf]\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(n), [rf] "=r"(rf)
        :
        : "cc");
    *out_rflags = rf & 0x8D5ULL; /* CF(0) | PF(2) | AF(4) | ZF(6) | SF(7) | OF(11) */
    return a ^ b;
}

/* Verify that NEON-vectorized integer loop (sum_i32_stride) preserves live guest XMM0..XMM7! */
__attribute__((noinline))
static uint64_t check_xmm_preservation(void) {
    uint64_t sent[16] __attribute__((aligned(16)));
    uint64_t after[16] __attribute__((aligned(16)));
    for (int i = 0; i < 16; i++) sent[i] = 0x1122334455667700ULL + (uint64_t)i * 0x0101010101010101ULL;
    uint32_t s = 0;
    __asm__ volatile(
        "movdqa 0(%[src]), %%xmm0\n"
        "movdqa 16(%[src]), %%xmm1\n"
        "movdqa 32(%[src]), %%xmm2\n"
        "movdqa 48(%[src]), %%xmm3\n"
        "movdqa 64(%[src]), %%xmm4\n"
        "movdqa 80(%[src]), %%xmm5\n"
        "movdqa 96(%[src]), %%xmm6\n"
        "movdqa 112(%[src]), %%xmm7\n"
        :
        : [src] "r"(sent)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7");
    /* Call sum_i32_stride inline via register args (SysV ABI doesn't preserve XMM0..7 across calls,
     * so we invoke the asm loop directly through a wrapper that expects callee-live XMMs!) */
    const int32_t *p = g_ia;
    uint64_t n = 1000;
    s = kern_sum_i32_stride(p, n);
    /* Re-verify inside a caller holding XMM8..XMM15 (or test XMM0..7 via direct call wrapper):
     * actually SysV ABI allows caller-clobber of XMM0..15 in C, so test direct jump around sum loop
     * by saving/checking XMM0..7 right around kern_sum_i32_stride which itself touches ZERO XMMs in x86! */
    __asm__ volatile(
        "movdqa 0(%[src]), %%xmm0\n"
        "movdqa 16(%[src]), %%xmm1\n"
        "movdqa 32(%[src]), %%xmm2\n"
        "movdqa 48(%[src]), %%xmm3\n"
        "movdqa 64(%[src]), %%xmm4\n"
        "movdqa 80(%[src]), %%xmm5\n"
        "movdqa 96(%[src]), %%xmm6\n"
        "movdqa 112(%[src]), %%xmm7\n"
        "movq %[arr], %%rdi\n"
        "movq $1000, %%rsi\n"
        "call _kern_sum_i32_stride\n"
        "movdqa %%xmm0, 0(%[dst])\n"
        "movdqa %%xmm1, 16(%[dst])\n"
        "movdqa %%xmm2, 32(%[dst])\n"
        "movdqa %%xmm3, 48(%[dst])\n"
        "movdqa %%xmm4, 64(%[dst])\n"
        "movdqa %%xmm5, 80(%[dst])\n"
        "movdqa %%xmm6, 96(%[dst])\n"
        "movdqa %%xmm7, 112(%[dst])\n"
        :
        : [src] "r"(sent), [dst] "r"(after), [arr] "r"(g_ia)
        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "cc", "memory");
    for (int i = 0; i < 16; i++) {
        if (after[i] != sent[i]) {
            printf("XMM_SENTINEL_CORRUPTED idx=%d want=%016lx got=%016lx\n",
                   i, (unsigned long)sent[i], (unsigned long)after[i]);
            return 0xDEADDEADULL;
        }
    }
    return (uint64_t)s ^ hash_bytes(after, sizeof after);
}

/* 8) avx2_fma_dot: 12-accumulator 256-bit YMM (ymm4..15) FMA3 dot product */
__attribute__((noinline))
void kern_avx2_fma_dot(const float *a, const float *b, float *out, uint64_t nblocks) {
    if (nblocks == 0) return;
    __asm__ volatile(
        "vxorps %%ymm4,  %%ymm4,  %%ymm4\n"
        "vxorps %%ymm5,  %%ymm5,  %%ymm5\n"
        "vxorps %%ymm6,  %%ymm6,  %%ymm6\n"
        "vxorps %%ymm7,  %%ymm7,  %%ymm7\n"
        "vxorps %%ymm8,  %%ymm8,  %%ymm8\n"
        "vxorps %%ymm9,  %%ymm9,  %%ymm9\n"
        "vxorps %%ymm10, %%ymm10, %%ymm10\n"
        "vxorps %%ymm11, %%ymm11, %%ymm11\n"
        "vxorps %%ymm12, %%ymm12, %%ymm12\n"
        "vxorps %%ymm13, %%ymm13, %%ymm13\n"
        "vxorps %%ymm14, %%ymm14, %%ymm14\n"
        "vxorps %%ymm15, %%ymm15, %%ymm15\n"
        ".balign 16\n"
        "1:\n"
        "vmovups   0(%[a]), %%ymm0\n"
        "vmovups  32(%[a]), %%ymm1\n"
        "vmovups  64(%[a]), %%ymm2\n"
        "vmovups  96(%[a]), %%ymm3\n"
        "vfmadd231ps   0(%[b]), %%ymm0, %%ymm4\n"
        "vfmadd231ps  32(%[b]), %%ymm1, %%ymm5\n"
        "vfmadd231ps  64(%[b]), %%ymm2, %%ymm6\n"
        "vfmadd231ps  96(%[b]), %%ymm3, %%ymm7\n"
        "vfmadd231ps 128(%[b]), %%ymm0, %%ymm8\n"
        "vfmadd231ps 160(%[b]), %%ymm1, %%ymm9\n"
        "vfmadd231ps 192(%[b]), %%ymm2, %%ymm10\n"
        "vfmadd231ps 224(%[b]), %%ymm3, %%ymm11\n"
        "vfmadd231ps 256(%[b]), %%ymm0, %%ymm12\n"
        "vfmadd231ps 288(%[b]), %%ymm1, %%ymm13\n"
        "vfmadd231ps 320(%[b]), %%ymm2, %%ymm14\n"
        "vfmadd231ps 352(%[b]), %%ymm3, %%ymm15\n"
        "addq $128, %[a]\n"
        "addq $384, %[b]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        "vmovups %%ymm4,    0(%[out])\n"
        "vmovups %%ymm5,   32(%[out])\n"
        "vmovups %%ymm6,   64(%[out])\n"
        "vmovups %%ymm7,   96(%[out])\n"
        "vmovups %%ymm8,  128(%[out])\n"
        "vmovups %%ymm9,  160(%[out])\n"
        "vmovups %%ymm10, 192(%[out])\n"
        "vmovups %%ymm11, 224(%[out])\n"
        "vmovups %%ymm12, 256(%[out])\n"
        "vmovups %%ymm13, 288(%[out])\n"
        "vmovups %%ymm14, 320(%[out])\n"
        "vmovups %%ymm15, 352(%[out])\n"
        "vzeroupper\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(nblocks)
        : [out] "r"(out)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
          "cc", "memory");
}

/* 9) avx2_sgemm_4x4: 4x16 YMM8..15 FMA3 + vbroadcastss microkernel */
__attribute__((noinline))
void kern_avx2_sgemm_4x4(const float *a, const float *b, float *c, uint64_t k) {
    if (k == 0) return;
    __asm__ volatile(
        "vmovups   0(%[c]), %%ymm8\n"
        "vmovups  32(%[c]), %%ymm9\n"
        "vmovups  64(%[c]), %%ymm10\n"
        "vmovups  96(%[c]), %%ymm11\n"
        "vmovups 128(%[c]), %%ymm12\n"
        "vmovups 160(%[c]), %%ymm13\n"
        "vmovups 192(%[c]), %%ymm14\n"
        "vmovups 224(%[c]), %%ymm15\n"
        ".balign 16\n"
        "1:\n"
        "vmovups   0(%[b]), %%ymm0\n"
        "vmovups  32(%[b]), %%ymm1\n"
        "vbroadcastss  0(%[a]), %%ymm2\n"
        "vbroadcastss  4(%[a]), %%ymm3\n"
        "vbroadcastss  8(%[a]), %%ymm4\n"
        "vbroadcastss 12(%[a]), %%ymm5\n"
        "vfmadd231ps %%ymm2, %%ymm0, %%ymm8\n"
        "vfmadd231ps %%ymm2, %%ymm1, %%ymm9\n"
        "vfmadd231ps %%ymm3, %%ymm0, %%ymm10\n"
        "vfmadd231ps %%ymm3, %%ymm1, %%ymm11\n"
        "vfmadd231ps %%ymm4, %%ymm0, %%ymm12\n"
        "vfmadd231ps %%ymm4, %%ymm1, %%ymm13\n"
        "vfmadd231ps %%ymm5, %%ymm0, %%ymm14\n"
        "vfmadd231ps %%ymm5, %%ymm1, %%ymm15\n"
        "addq $16, %[a]\n"
        "addq $64, %[b]\n"
        "decq %[k]\n"
        "jnz 1b\n"
        "vmovups %%ymm8,    0(%[c])\n"
        "vmovups %%ymm9,   32(%[c])\n"
        "vmovups %%ymm10,  64(%[c])\n"
        "vmovups %%ymm11,  96(%[c])\n"
        "vmovups %%ymm12, 128(%[c])\n"
        "vmovups %%ymm13, 160(%[c])\n"
        "vmovups %%ymm14, 192(%[c])\n"
        "vmovups %%ymm15, 224(%[c])\n"
        "vzeroupper\n"
        : [a] "+r"(a), [b] "+r"(b), [k] "+r"(k)
        : [c] "r"(c)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
          "cc", "memory");
}

/* 10) avx2_f64_alu_vec: <4 x double> FMA3 + permute/extract/insert/blend/min/max */
__attribute__((noinline))
void kern_avx2_f64_alu_vec(const double *a, const double *b, double *out, uint64_t n4) {
    if (n4 == 0) return;
    __asm__ volatile(
        "vmovupd  0(%[out]), %%ymm4\n"
        "vmovupd 32(%[out]), %%ymm5\n"
        ".balign 16\n"
        "1:\n"
        "vmovupd (%[a]), %%ymm0\n"
        "vmovupd (%[b]), %%ymm1\n"
        "vfmadd231pd %%ymm1, %%ymm0, %%ymm4\n"
        "vpermpd $0x4E, %%ymm1, %%ymm2\n"
        "vfmsub213pd %%ymm0, %%ymm2, %%ymm5\n"
        "vextractf128 $1, %%ymm4, %%xmm3\n"
        "vinsertf128 $0, %%xmm3, %%ymm5, %%ymm6\n"
        "vblendpd $0x5, %%ymm6, %%ymm4, %%ymm4\n"
        "vmaxpd %%ymm0, %%ymm5, %%ymm5\n"
        "vminpd %%ymm1, %%ymm4, %%ymm4\n"
        "addq $32, %[a]\n"
        "addq $32, %[b]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        "vmovupd %%ymm4,  0(%[out])\n"
        "vmovupd %%ymm5, 32(%[out])\n"
        "vzeroupper\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(n4)
        : [out] "r"(out)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "cc", "memory");
}

/* 11) avx2_i32_mix: <8 x i32> packed ALU, broadcast, shifts, permutes, blends & converts */
__attribute__((noinline))
void kern_avx2_i32_mix(const int32_t *a, const int32_t *b, float *out, uint64_t n8) {
    if (n8 == 0) return;
    __asm__ volatile(
        "vmovdqu  0(%[out]), %%ymm4\n"
        "vmovdqu 32(%[out]), %%ymm5\n"
        ".balign 16\n"
        "1:\n"
        "vmovdqu (%[a]), %%ymm0\n"
        "vpbroadcastd (%[b]), %%ymm1\n"
        "vpaddd %%ymm1, %%ymm0, %%ymm2\n"
        "vpmulld %%ymm0, %%ymm2, %%ymm3\n"
        "vpmaddwd %%ymm1, %%ymm3, %%ymm6\n"
        "vpxor %%ymm6, %%ymm2, %%ymm2\n"
        "vpslld $3, %%ymm2, %%ymm2\n"
        "vperm2i128 $0x21, %%ymm3, %%ymm2, %%ymm7\n"
        "vpsrad $16, %%ymm7, %%ymm7\n"
        "vcvtdq2ps %%ymm7, %%ymm7\n"
        "vshufps $0xB1, %%ymm7, %%ymm4, %%ymm8\n"
        "vblendps $0x5A, %%ymm8, %%ymm4, %%ymm4\n"
        "vaddps %%ymm7, %%ymm4, %%ymm4\n"
        "vcvttps2dq %%ymm4, %%ymm9\n"
        "vblendvps %%ymm8, %%ymm9, %%ymm5, %%ymm5\n"
        "addq $32, %[a]\n"
        "addq $32, %[b]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        "vmovups %%ymm4,  0(%[out])\n"
        "vmovdqu %%ymm5, 32(%[out])\n"
        "vzeroupper\n"
        : [a] "+r"(a), [b] "+r"(b), [n] "+r"(n8)
        : [out] "r"(out)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5",
          "ymm6", "ymm7", "ymm8", "ymm9", "cc", "memory");
}

/* 12) vex128_sse_loop: VEX 128-bit write MUST zero ymm0[255:128],
 *     while legacy SSE write MUST preserve ymm1[255:128]! */
__attribute__((noinline))
void kern_vex128_sse_loop(uint64_t n) {
    if (n == 0) return;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "vaddps %%xmm2, %%xmm0, %%xmm0\n"
        "addps  %%xmm2, %%xmm1\n"
        "vpaddd %%xmm2, %%xmm3, %%xmm3\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [n] "+r"(n)
        :
        : "xmm0", "xmm1", "xmm2", "xmm3", "cc");
}

__attribute__((noinline))
static uint64_t check_vex128_vs_sse(void) {
    static const uint64_t s_in[16] __attribute__((aligned(32))) = {
        0x3f8000003f000000ULL, 0x4000000040400000ULL, 0xAAAA555511112222ULL, 0xBBBB666633334444ULL,
        0x3f8000003f000000ULL, 0x4000000040400000ULL, 0xCCCC777755556666ULL, 0xDDDD888877778888ULL,
        0x3e8000003e000000ULL, 0x3f0000003f400000ULL, 0xEEEEEEEE99990000ULL, 0xFFFFFFFF11112222ULL,
        0x0001000200030004ULL, 0x0005000600070008ULL, 0x123456789ABCDEF0ULL, 0x0FEDCBA987654321ULL,
    };
    uint64_t out[12] __attribute__((aligned(32)));
    __asm__ volatile(
        "vmovdqa  0(%[src]), %%ymm0\n"
        "vmovdqa 32(%[src]), %%ymm1\n"
        "vmovdqa 64(%[src]), %%ymm2\n"
        "vmovdqa 96(%[src]), %%ymm3\n"
        "movq $7, %%rdi\n"
        "call _kern_vex128_sse_loop\n"
        "vmovdqu %%ymm0,  0(%[dst])\n"
        "vmovdqu %%ymm1, 32(%[dst])\n"
        "vmovdqu %%ymm3, 64(%[dst])\n"
        "vzeroupper\n"
        :
        : [src] "r"(s_in), [dst] "r"(out)
        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
          "ymm0", "ymm1", "ymm2", "ymm3", "cc", "memory");
    /* ymm0[255:128] MUST be zeroed by VEX128 vaddps; ymm1[255:128] MUST be preserved! */
    if (out[2] != 0 || out[3] != 0) return 0xBAD12801ULL;
    if (out[6] != s_in[6] || out[7] != s_in[7]) return 0xBAD12802ULL;
    if (out[10] != 0 || out[11] != 0) return 0xBAD12803ULL;
    return hash_bytes(out, sizeof out);
}

/* 12) M2 diamond_null_guard: multi-BB diamond with guarded [ptr] deref inside conditional BB.
 *     MUST keep `movl (%r8), %r9d` strictly inside its conditional BB (never hoisted/speculated!). */
__attribute__((noinline))
uint64_t kern_diamond_null_guard(const uint32_t *const *ptrs, uint64_t n, uint64_t seed) {
    if (n == 0) return seed;
    uint64_t acc = seed;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movq (%[p]), %%r8\n"
        "testq %%r8, %%r8\n"
        "jz 2f\n"
        "movl (%%r8), %%r9d\n"
        "addq %%r9, %[acc]\n"
        "imulq $0x1E3779B1, %[acc], %[acc]\n"
        "jmp 3f\n"
        "2:\n"
        "rorq $7, %[acc]\n"
        "xorq $0x517CC1B7, %[acc]\n"
        "3:\n"
        "addq $8, %[p]\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [p] "+r"(ptrs), [n] "+r"(n), [acc] "+r"(acc)
        :
        : "r8", "r9", "cc", "memory");
    return acc;
}

/* 13) M2 lzma_branchy_loop: 7-Zip LZMA-style multi-BB range decoder + conditional prob R/W + normalize diamond */
__attribute__((noinline))
uint64_t kern_lzma_branchy_loop(const uint8_t *buf, uint32_t *probs, uint64_t n) {
    if (n == 0) return 0;
    uint32_t range = 0xFFFFFFFFu, code = 0x13572468u;
    uint64_t state = 0x9E3779B97F4A7C15ULL;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movzbl (%[buf]), %%r8d\n"
        "incq %[buf]\n"
        "testl $1, %%r8d\n"
        "jnz 2f\n"
        "movl (%[pr]), %%r10d\n"
        "jmp 3f\n"
        "2:\n"
        "movl 4(%[pr]), %%r10d\n"
        "3:\n"
        "movl %[rng], %%r11d\n"
        "shrl $11, %%r11d\n"
        "imull %%r10d, %%r11d\n"
        "cmpl %%r11d, %[cod]\n"
        "jae 4f\n"
        "movl %%r11d, %[rng]\n"
        "movl $2048, %%eax\n"
        "subl %%r10d, %%eax\n"
        "shrl $5, %%eax\n"
        "addl %%eax, %%r10d\n"
        "testl $1, %%r8d\n"
        "jnz 31f\n"
        "movl %%r10d, (%[pr])\n"
        "jmp 32f\n"
        "31:\n"
        "movl %%r10d, 4(%[pr])\n"
        "32:\n"
        "xorq %%r8, %[st]\n"
        "rolq $5, %[st]\n"
        "jmp 5f\n"
        "4:\n"
        "subl %%r11d, %[rng]\n"
        "subl %%r11d, %[cod]\n"
        "movl %%r10d, %%eax\n"
        "shrl $5, %%eax\n"
        "subl %%eax, %%r10d\n"
        "testl $2, %%r8d\n"
        "jnz 41f\n"
        "movl %%r10d, 8(%[pr])\n"
        "jmp 42f\n"
        "41:\n"
        "movl %%r10d, 12(%[pr])\n"
        "42:\n"
        "addq $0x517CC1B7, %[st]\n"
        "rorq $3, %[st]\n"
        "5:\n"
        "cmpl $0x01000000, %[rng]\n"
        "jae 6f\n"
        "shll $8, %[rng]\n"
        "shll $8, %[cod]\n"
        "orl %%r8d, %[cod]\n"
        "6:\n"
        "decq %[n]\n"
        "jnz 1b\n"
        : [buf] "+r"(buf), [rng] "+r"(range), [cod] "+r"(code), [st] "+r"(state), [n] "+r"(n)
        : [pr] "r"(probs)
        : "rax", "r8", "r10", "r11", "cc", "memory");
    return state ^ ((uint64_t)range << 32) ^ (uint64_t)code;
}

/* 14) M2 multi_exit_big_loop: 350+ insn reducible multi-BB diamond loop with 3 cold exits */
#define BIG_STEP(MASK, LBL_ELSE, LBL_JOIN) \
    "testl $" #MASK ", %%r8d\n"            \
    "jz " LBL_ELSE "f\n"                   \
    "addq %%r8, %[acc]\n"                  \
    "rolq $7, %[acc]\n"                    \
    "xorq $0x1E3779B9, %[acc]\n"           \
    "imulq $0x2545F491, %[acc], %[acc]\n"  \
    "addq $17, %[acc]\n"                   \
    "rorq $3, %[acc]\n"                    \
    "jmp " LBL_JOIN "f\n"                  \
    LBL_ELSE ":\n"                         \
    "xorq %%r8, %[acc]\n"                  \
    "rorq $5, %[acc]\n"                    \
    "addq $0x517CC1B7, %[acc]\n"           \
    "imulq $0x1B873593, %[acc], %[acc]\n"  \
    "subq $13, %[acc]\n"                   \
    "rolq $9, %[acc]\n"                    \
    LBL_JOIN ":\n"

__attribute__((noinline))
uint64_t kern_multi_exit_big_loop(const uint32_t *buf, uint64_t n, uint64_t seed) {
    if (n == 0) return seed;
    const uint32_t *buf0 = buf;
    uint64_t acc = seed;
    uint64_t tag = 0;
    __asm__ volatile(
        ".balign 16\n"
        "1:\n"
        "movl (%[buf]), %%r8d\n"
        "addq $4, %[buf]\n"
        "cmpl $0x7FFFFFFE, %%r8d\n"
        "je 10f\n"
        "cmpl $0x7FFFFFFD, %%r8d\n"
        "je 11f\n"
        BIG_STEP(0x001, "101", "102")
        BIG_STEP(0x002, "103", "104")
        BIG_STEP(0x004, "105", "106")
        BIG_STEP(0x008, "107", "108")
        BIG_STEP(0x010, "109", "110")
        BIG_STEP(0x020, "111", "112")
        BIG_STEP(0x040, "113", "114")
        BIG_STEP(0x080, "115", "116")
        BIG_STEP(0x100, "117", "118")
        BIG_STEP(0x200, "119", "120")
        BIG_STEP(0x400, "121", "122")
        BIG_STEP(0x800, "123", "124")
        BIG_STEP(0x003, "125", "126")
        BIG_STEP(0x00C, "127", "128")
        BIG_STEP(0x030, "129", "130")
        BIG_STEP(0x0C0, "131", "132")
        BIG_STEP(0x300, "133", "134")
        BIG_STEP(0xC00, "135", "136")
        BIG_STEP(0x005, "137", "138")
        BIG_STEP(0x00A, "139", "140")
        BIG_STEP(0x050, "141", "142")
        BIG_STEP(0x0A0, "143", "144")
        BIG_STEP(0x500, "145", "146")
        "decq %[n]\n"
        "jnz 1b\n"
        "movq $3, %[tag]\n"
        "jmp 12f\n"
        "10:\n"
        "addq $0x1111, %[acc]\n"
        "movq $1, %[tag]\n"
        "jmp 12f\n"
        "11:\n"
        "xorq $0x2222, %[acc]\n"
        "movq $2, %[tag]\n"
        "12:\n"
        : [buf] "+r"(buf), [n] "+r"(n), [acc] "+r"(acc), [tag] "+r"(tag)
        :
        : "r8", "cc", "memory");
    return acc ^ (tag << 48) ^ (n << 32) ^ (uint64_t)(buf - buf0);
}

static void init_data(void) {
    uint64_t s = 0x243f6a8885a308d3ULL;
    for (int i = 0; i < F64_N; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_da[i] = (double)((int32_t)(s >> 32) & 0xFFFF) * 0.0009765625;
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_db[i] = (double)((int32_t)(s >> 32) & 0xFFFF) * 0.00048828125;
    }
    for (int i = 0; i < F32_N; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_fx[i] = (float)((int32_t)(s >> 32) & 0x3FFF) * 0.0009765625f;
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_fy0[i] = (float)((int32_t)(s >> 32) & 0x3FFF) * 0.00048828125f;
        g_fy[i] = g_fy0[i];
        if (i < 2048) g_sgemm_a[i] = g_fx[i] * 0.25f;
        if (i < 4096) g_sgemm_b[i] = g_fy0[i] * 0.5f;
    }
    for (int i = 0; i < I32_N; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_ia[i] = (int32_t)(s >> 32);
        if (i < 1024) {
            g_null_vals[i] = (uint32_t)g_ia[i] ^ 0xA5A55A5Au;
            g_null_ptrs[i] = ((i & 3) == 1) ? NULL : &g_null_vals[i];
        }
        if (i < 8192) {
            g_lzma_buf[i] = (uint8_t)((uint32_t)g_ia[i] >> 16);
        }
        if (i < 512) {
            g_big_buf[i] = ((uint32_t)g_ia[i]) & 0x0FFFFFFFu;
        }
    }
    for (int i = 0; i < 16; i++) g_lzma_probs[i] = 1024u;
}

int flat_main(unsigned long a0, unsigned long a1) {
    (void)a1;
    int bench = (a0 != 0);
    init_data();

    const uint64_t edges[] = {0, 1, 2, 3, 7, 15, 16, 17, 31, 32, 1000};
    const int nedges = (int)(sizeof(edges) / sizeof(edges[0]));

    /* 1. poly_crc_hash across all edge trip counts */
    uint64_t chk_crc = 0;
    for (int k = 0; k < nedges; k++) {
        chk_crc = (chk_crc * 1315423911ULL) ^ kern_poly_crc_hash(0xCAFEBABE00000001ULL + (uint64_t)k * 77ULL, edges[k]);
    }

    /* 2. dot_f64_scalar across edge trip counts + full buffer */
    uint64_t chk_dot = 0;
    for (int k = 0; k < nedges; k++) {
        uint64_t n = edges[k] <= (F64_N / 2) ? edges[k] : (F64_N / 2);
        chk_dot ^= f64_bits(kern_dot_f64_scalar(g_da, g_db, n)) + (uint64_t)k * 0x9e3779b97f4a7c15ULL;
    }
    chk_dot ^= f64_bits(kern_dot_f64_scalar(g_da, g_db, F64_N / 2));

    /* 3. saxpy_f32_scalar: edge counts + full buffer + OVERLAPPING ALIAS test! */
    memcpy(g_fy, g_fy0, sizeof g_fy);
    for (int k = 0; k < nedges; k++) {
        kern_saxpy_f32_scalar(g_fy, g_fx, 1.375f, edges[k]);
    }
    kern_saxpy_f32_scalar(g_fy, g_fx, -0.625f, F32_N);
    /* Overlapping alias: y = g_fy + 1, x = g_fy (1-float forward overlap, MUST take scalar path!) */
    kern_saxpy_f32_scalar(g_fy + 1, g_fy, 0.25f, 256);
    uint64_t chk_saxpy = hash_bytes(g_fy, sizeof g_fy);

    /* 4. sum_i32_stride across edge trip counts + misaligned + full buffer */
    uint64_t chk_sum = 0;
    for (int k = 0; k < nedges; k++) {
        chk_sum = (chk_sum * 131ULL) ^ (uint64_t)kern_sum_i32_stride(g_ia, edges[k]);
    }
    chk_sum ^= (uint64_t)kern_sum_i32_stride(g_ia + 3, I32_N - 3);

    /* 5. diamond_cmov_mix across edge trip counts */
    uint64_t chk_dia = 0;
    for (int k = 0; k < nedges; k++) {
        chk_dia = (chk_dia * 31ULL) ^ kern_diamond_cmov_mix(0x123456789ABCDEF0ULL + (uint64_t)k, 0xFEDCBA9876543210ULL - (uint64_t)k * 9ULL, edges[k]);
    }

    /* 6. flag_exact_mix: exact live-out RFLAGS + register results across edge counts */
    uint64_t chk_flg = 0;
    for (int k = 0; k < nedges; k++) {
        uint64_t rf = 0;
        uint64_t v = kern_flag_exact_mix(0xFFFFFFFFFFFFFFF0ULL + (uint64_t)k, 0x0000000000000023ULL + (uint64_t)k * 3ULL, edges[k], &rf);
        chk_flg = (chk_flg * 257ULL) ^ v ^ (rf << 40) ^ rf;
    }

    /* 7. XMM0..7 live sentinel preservation across NEON-vectorized integer loop */
    uint64_t chk_xmm = check_xmm_preservation();
    if (chk_xmm == 0xDEADDEADULL) return 99;

    /* 8. M1 AVX2/FMA/VEX128 correctness */
    memset(g_avx_dot_out, 0, sizeof g_avx_dot_out);
    kern_avx2_fma_dot(g_fx, g_fy0, g_avx_dot_out, 1);
    kern_avx2_fma_dot(g_fx, g_fy0, g_avx_dot_out, 16);
    uint64_t chk_avxdot = hash_bytes(g_avx_dot_out, sizeof g_avx_dot_out);

    memset(g_sgemm_c, 0, sizeof g_sgemm_c);
    kern_avx2_sgemm_4x4(g_sgemm_a, g_sgemm_b, g_sgemm_c, 1);
    kern_avx2_sgemm_4x4(g_sgemm_a, g_sgemm_b, g_sgemm_c, 64);
    uint64_t chk_sgemm = hash_bytes(g_sgemm_c, sizeof g_sgemm_c);

    for (int i = 0; i < 8; i++) g_f64v_out[i] = (double)(i + 1) * 0.25;
    kern_avx2_f64_alu_vec(g_da, g_db, g_f64v_out, 1);
    kern_avx2_f64_alu_vec(g_da, g_db, g_f64v_out, 64);
    uint64_t chk_f64v = hash_bytes(g_f64v_out, 64);

    for (int i = 0; i < 16; i++) g_i32v_out[i] = 0.0f;
    kern_avx2_i32_mix(g_ia, g_ia + 64, g_i32v_out, 1);
    kern_avx2_i32_mix(g_ia, g_ia + 64, g_i32v_out, 64);
    uint64_t chk_i32v = hash_bytes(g_i32v_out, 64);

    uint64_t chk_vex128 = check_vex128_vs_sse();
    if (chk_vex128 == 0xBAD12801ULL || chk_vex128 == 0xBAD12802ULL || chk_vex128 == 0xBAD12803ULL) {
        printf("VEX128_SSE_FAIL code=%016lx\n", (unsigned long)chk_vex128);
        return 98;
    }

    /* 9. M2 multi-BB non-speculative guarded load + LZMA branchy + 350+ insn multi-exit loop */
    uint64_t chk_dnull = 0;
    for (int k = 0; k < nedges; k++) {
        uint64_t n = edges[k] <= 1024 ? edges[k] : 1024;
        chk_dnull = (chk_dnull * 131ULL) ^ kern_diamond_null_guard(g_null_ptrs, n, 0xCAFE1234ULL + (uint64_t)k);
    }
    chk_dnull ^= kern_diamond_null_guard(g_all_null, 64, 0xDEAD0001ULL);

    for (int i = 0; i < 16; i++) g_lzma_probs[i] = 1024u;
    uint64_t chk_lzma = 0;
    for (int k = 0; k < nedges; k++) {
        chk_lzma = (chk_lzma * 33ULL) ^ kern_lzma_branchy_loop(g_lzma_buf, g_lzma_probs, edges[k]);
    }
    chk_lzma ^= kern_lzma_branchy_loop(g_lzma_buf, g_lzma_probs, 8192);
    chk_lzma ^= hash_bytes(g_lzma_probs, sizeof g_lzma_probs);

    uint64_t chk_big = kern_multi_exit_big_loop(g_big_buf, 64, 0x123456789ABCDEF0ULL);
    g_big_buf[7] = 0x7FFFFFFEu;
    chk_big ^= kern_multi_exit_big_loop(g_big_buf, 64, 0x123456789ABCDEF0ULL) * 31ULL;
    g_big_buf[7] = 0x1234u;
    g_big_buf[19] = 0x7FFFFFFDu;
    chk_big ^= kern_multi_exit_big_loop(g_big_buf, 64, 0x123456789ABCDEF0ULL) * 131ULL;
    g_big_buf[19] = 0x5678u;

    printf("CHECKSUMS crc=%016lx dot=%016lx saxpy=%016lx sum=%016lx dia=%016lx flg=%016lx xmm=%016lx avxdot=%016lx sgemm=%016lx f64v=%016lx i32v=%016lx vex128=%016lx dnull=%016lx lzma=%016lx big=%016lx\n",
           (unsigned long)chk_crc, (unsigned long)chk_dot, (unsigned long)chk_saxpy,
           (unsigned long)chk_sum, (unsigned long)chk_dia, (unsigned long)chk_flg,
           (unsigned long)chk_xmm, (unsigned long)chk_avxdot, (unsigned long)chk_sgemm,
           (unsigned long)chk_f64v, (unsigned long)chk_i32v, (unsigned long)chk_vex128,
           (unsigned long)chk_dnull, (unsigned long)chk_lzma, (unsigned long)chk_big);

    if (bench) {
        volatile uint64_t sink = 0;
        uint64_t t0, dt;

        /* 1. poly_crc_hash: 20M iters */
        sink ^= kern_poly_crc_hash(0x123456789ULL, 10000);
        t0 = now_us();
        for (int r = 0; r < 2000; r++) sink ^= kern_poly_crc_hash(0x123456789ULL + (uint64_t)r, 10000);
        dt = now_us() - t0;
        printf("BENCH poly_crc_hash %.3f\n", (double)dt / 1000.0);

        /* 2. dot_f64_scalar: 25000 reps * 2048 pairs = 51.2M pairs (102.4M doubles) */
        for (int w = 0; w < 4; w++) sink ^= f64_bits(kern_dot_f64_scalar(g_da, g_db, F64_N / 2));
        t0 = now_us();
        for (int r = 0; r < 25000; r++) sink ^= f64_bits(kern_dot_f64_scalar(g_da, g_db, F64_N / 2));
        dt = now_us() - t0;
        printf("BENCH dot_f64_scalar %.3f\n", (double)dt / 1000.0);

        /* 3. saxpy_f32_scalar: 12000 reps * 8192 floats = 98.3M floats */
        memcpy(g_fy, g_fy0, sizeof g_fy);
        for (int w = 0; w < 4; w++) kern_saxpy_f32_scalar(g_fy, g_fx, 1.0001f, F32_N);
        t0 = now_us();
        for (int r = 0; r < 12000; r++) kern_saxpy_f32_scalar(g_fy, g_fx, 1.0001f, F32_N);
        dt = now_us() - t0;
        sink ^= (uint64_t)g_fy[0];
        printf("BENCH saxpy_f32_scalar %.3f\n", (double)dt / 1000.0);

        /* 4. sum_i32_stride: 12000 reps * 16384 int32s = 196.6M int32s */
        for (int w = 0; w < 4; w++) sink ^= (uint64_t)kern_sum_i32_stride(g_ia, I32_N);
        t0 = now_us();
        for (int r = 0; r < 12000; r++) sink ^= (uint64_t)kern_sum_i32_stride(g_ia, I32_N);
        dt = now_us() - t0;
        printf("BENCH sum_i32_stride %.3f\n", (double)dt / 1000.0);

        /* 5. diamond_cmov_mix: 20M iters */
        sink ^= kern_diamond_cmov_mix(1, 2, 10000);
        t0 = now_us();
        for (int r = 0; r < 2000; r++) sink ^= kern_diamond_cmov_mix(1ULL + (uint64_t)r, 2ULL + (uint64_t)r, 10000);
        dt = now_us() - t0;
        printf("BENCH diamond_cmov_mix %.3f\n", (double)dt / 1000.0);

        /* 6. avx2_fma_dot: 20000 reps * 64 blocks = 15.36M 256-bit FMAs */
        for (int w = 0; w < 4; w++) kern_avx2_fma_dot(g_fx, g_fy0, g_avx_dot_out, 64);
        t0 = now_us();
        for (int r = 0; r < 20000; r++) {
            kern_avx2_fma_dot(g_fx, g_fy0, g_avx_dot_out, 64);
            sink ^= (uint64_t)(uintptr_t)g_avx_dot_out + (uint64_t)r;
        }
        dt = now_us() - t0;
        sink ^= hash_bytes(g_avx_dot_out, sizeof g_avx_dot_out);
        printf("BENCH avx2_fma_dot %.3f\n", (double)dt / 1000.0);

        /* 7. avx2_sgemm_4x4: 20000 reps * 64 k = 10.24M 256-bit FMAs */
        memset(g_sgemm_c, 0, sizeof g_sgemm_c);
        for (int w = 0; w < 4; w++) kern_avx2_sgemm_4x4(g_sgemm_a, g_sgemm_b, g_sgemm_c, 64);
        t0 = now_us();
        for (int r = 0; r < 20000; r++) {
            kern_avx2_sgemm_4x4(g_sgemm_a, g_sgemm_b, g_sgemm_c, 64);
        }
        dt = now_us() - t0;
        sink ^= hash_bytes(g_sgemm_c, sizeof g_sgemm_c);
        printf("BENCH avx2_sgemm_4x4 %.3f\n", (double)dt / 1000.0);

        /* 8. lzma_branchy_loop: 3000 reps * 8192 bytes = 24.58M LZMA decode steps */
        for (int i = 0; i < 16; i++) g_lzma_probs[i] = 1024u;
        for (int w = 0; w < 4; w++) sink ^= kern_lzma_branchy_loop(g_lzma_buf, g_lzma_probs, 8192);
        t0 = now_us();
        for (int r = 0; r < 3000; r++) sink ^= kern_lzma_branchy_loop(g_lzma_buf, g_lzma_probs, 8192);
        dt = now_us() - t0;
        printf("BENCH lzma_branchy_loop %.3f\n", (double)dt / 1000.0);

        (void)sink;
    }
    return 0;
}
'''

# Bare-metal guest verifying 100% #PF trap-safety inside a NEON-vectorized Tier-3 LLVM block
PF_GUEST_S = r'''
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

    /* Install IDT entry 14 (#PF) -> pf_handler, entry 7 (#NM) -> nm_handler, entry 0x31 (DPL=3) -> set_ts_handler */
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

    leaq nm_handler(%rip), %rax
    movw %ax, 7*16(%rdi)
    movw $0x0008, 7*16+2(%rdi)
    movb $0, 7*16+4(%rdi)
    movb $0x8E, 7*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 7*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 7*16+8(%rdi)
    movl $0, 7*16+12(%rdi)

    leaq set_ts_handler(%rip), %rax
    movw %ax, 0x31*16(%rdi)
    movw $0x0008, 0x31*16+2(%rdi)
    movb $0, 0x31*16+4(%rdi)
    movb $0xEE, 0x31*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 0x31*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 0x31*16+8(%rdi)
    movl $0, 0x31*16+12(%rdi)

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
    pushq %rax
    pushq %rbx
    movq %cr2, %rax
    andq $~0xFFF, %rax
    cmpq $0x00090000, %rax
    je .Lpf_page90
    cmpq $0x00091000, %rax
    je .Lpf_page91
    jmp .Lpf_bad

.Lpf_page90:
    incl 0x00030100
    movq %cr2, %rbx;          movq %rbx, 0x00030200
    movq %rdi, 0x00030208
    movq %rcx, 0x00030210
    movq 8(%rsp), %rbx;       movq %rbx, 0x00030218 /* exact RAX */
    movq 24(%rsp), %rbx;      movq %rbx, 0x00030220 /* exact faulting RIP */
    movdqu %xmm0, 0x00030230  /* XMM0 sentinel must be intact at #PF time! */
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    popq %rbx
    popq %rax
    addq $8, %rsp
    iretq

.Lpf_page91:
    incl 0x00030104
    movq %rcx, 0x00030320     /* RCX must equal StubVtbl[3] (0x91FF0), NOT clobbered across M! */
    movq 24(%rsp), %rbx
    movq %rbx, 0x00030328     /* exact faulting RIP must equal ole32_pass2c_l3_rip! */
    movq $0x00091007, 0x00023000 + 0x91*8
    invlpg 0x00091000
    popq %rbx
    popq %rax
    addq $8, %rsp
    iretq

.balign 16
nm_handler:
    incl 0x00030304
    pushq %rax
    movq 8(%rsp), %rax
    movq %rax, 0x00030310     /* exact faulting RIP of SSE insn */
    popq %rax
    clts
    iretq

.balign 16
set_ts_handler:
    pushq %rax
    movq %cr0, %rax
    orq $8, %rax
    movq %rax, %cr0
    popq %rax
    iretq

.Lpf_bad:
    movq %cr2, %rbx
    movq %rbx, 0x000301F0
    movq 24(%rsp), %rbx
    movq %rbx, 0x000301F8
    movl $0xBAD00001, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.balign 16
user64_main:
    /* Populate 0x0008F000..0x0008FFFF with deterministic int32 values */
    movq $0x0008F000, %rdi
    movl $1024, %ecx
    movl $1, %eax
.Linit_8f:
    movl %eax, (%rdi)
    addl $3, %eax
    addq $4, %rdi
    decl %ecx
    jnz .Linit_8f

    /* Load live XMM0 sentinel before calling NEON-vectorized sum_i32_pf! */
    movdqu xmm0_sent(%rip), %xmm0

    /* Crossing call: start at 0x0008FFD0 (12 int32s before unmapped 0x00090000), count=40!
     * Chunk 0 runs 12 elements on 0x8F000 -> advances RDI=0x90000, RCX=28, RAX=exact_sum_12.
     * Chunk 1 probes [0x90000] -> triggers #PF with exact RDI/RCX/RAX/RIP/XMM0!
     * After iretq, finishes remaining 28 elements on 0x90000! */
    movq $0x0008FFD0, %rdi
    movq $40, %rcx
    call sum_i32_pf
    movq %rax, 0x00030008
    movq %rdi, 0x00030010
    movq %rcx, 0x00030018
    movdqu %xmm0, 0x00030240

    /* ---- Test B: 64-bit CR0.TS=1 Zero-Trap Lazy-FPU + Tier-3 NEON v24..v31 + POPCNT + REP STOSB ---- */
    movdqu 0x00031000 + 0*16,  %xmm0
    movdqu 0x00031000 + 1*16,  %xmm1
    movdqu 0x00031000 + 2*16,  %xmm2
    movdqu 0x00031000 + 3*16,  %xmm3
    movdqu 0x00031000 + 4*16,  %xmm4
    movdqu 0x00031000 + 5*16,  %xmm5
    movdqu 0x00031000 + 6*16,  %xmm6
    movdqu 0x00031000 + 7*16,  %xmm7
    movdqu 0x00031000 + 8*16,  %xmm8
    movdqu 0x00031000 + 9*16,  %xmm9
    movdqu 0x00031000 + 10*16, %xmm10
    movdqu 0x00031000 + 11*16, %xmm11
    movdqu 0x00031000 + 12*16, %xmm12
    movdqu 0x00031000 + 13*16, %xmm13
    movdqu 0x00031000 + 14*16, %xmm14
    movdqu 0x00031000 + 15*16, %xmm15

    int $0x31                 /* CR0.TS = 1 (switches to FP_TRAP=1 view) */
    movabsq $0xF0F0F0F055AA55AA, %rax
    popcntq %rax, %rdx        /* Ring-3 hardware POPCNT (uses v29 in v24..v31): MUST NOT trap #NM! */
    movq %rdx, 0x00030318
    movq $0x00031400, %rdi
    movl $0x5A, %eax
    movl $128, %ecx
    rep stosb                 /* rep_stub: MUST NOT trap #NM! */
    movq $0x0008F000, %rdi
    movq $256, %rcx
    call sum_i32_pf           /* Tier-3 NEON in v24..v31 under CR0.TS=1: 0 #NM, 0 bailouts, 0 XMM clobber! */
    movq %rax, 0x00030308
    /* Also run 16-byte NEON literal-pool SLP Tier-3 loop in Stage-1 execute-only OFF_CC while CR0.TS=1! */
    movq $0x00033000, %rdi
    movq $32, %rcx
    call slp_lit_fn
    movq $0x00033000, %rdi
    movq $128, %rcx
    call sum_i32_pf
    movq %rax, 0x00030338
    movl 0x00030304, %eax
    movl %eax, 0x00030300     /* nm_after_pure_int MUST be 0! */

.balign 16
.globl sse_ts1_probe
sse_ts1_probe:
    movdqu %xmm0, 0x00031200  /* Real guest SSE with CR0.TS=1 -> exact #NM -> CLTS -> TS=0 view! */
    movdqu %xmm1,  0x00031200 + 1*16
    movdqu %xmm2,  0x00031200 + 2*16
    movdqu %xmm3,  0x00031200 + 3*16
    movdqu %xmm4,  0x00031200 + 4*16
    movdqu %xmm5,  0x00031200 + 5*16
    movdqu %xmm6,  0x00031200 + 6*16
    movdqu %xmm7,  0x00031200 + 7*16
    movdqu %xmm8,  0x00031200 + 8*16
    movdqu %xmm9,  0x00031200 + 9*16
    movdqu %xmm10, 0x00031200 + 10*16
    movdqu %xmm11, 0x00031200 + 11*16
    movdqu %xmm12, 0x00031200 + 12*16
    movdqu %xmm13, 0x00031200 + 13*16
    movdqu %xmm14, 0x00031200 + 14*16
    movdqu %xmm15, 0x00031200 + 15*16

    /* ---- Test C: Tier-2 Pass 2C Demand-Paged #PF Base-Clobber Guard (Win7 ole32.dll+0x16fb4d) ---- */
    movq $0x00032000, %r13
    xorl %edi, %edi
    xorl %ebx, %ebx
    movl $4, %r12d
.balign 16
.globl ole32_pass2c_pf_loop
ole32_pass2c_pf_loop:
    movq (%r13), %rcx
    xorl %ebp, %ebp
    movq 0x8(%rcx), %rax
    movq (%rdi,%rax), %rcx
.globl ole32_pass2c_l3_rip
ole32_pass2c_l3_rip:
    movq 0x8(%rcx), %rax
    movq (%rax), %rax
    addq %rax, %rbx
    addq $8, %rdi
    decq %r12
    jnz ole32_pass2c_pf_loop
    movq %rbx, 0x00030330

    movl $0xCAFE7300, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

/* Exact loop header exported at known symbol `sum_i32_pf_loop` */
.balign 16
sum_i32_pf:
    xorl %eax, %eax
.balign 16
.globl sum_i32_pf_loop
sum_i32_pf_loop:
    addl (%rdi), %eax
    addq $4, %rdi
    decq %rcx
    jnz sum_i32_pf_loop
    ret

.balign 16
slp_lit_fn:
.balign 16
.globl slp_lit_loop
slp_lit_loop:
    addl $0x12345678, (%rdi)
    addl $0x23456789, 4(%rdi)
    addl $0x3456789A, 8(%rdi)
    addl $0x456789AB, 12(%rdi)
    addq $16, %rdi
    decq %rcx
    jnz slp_lit_loop
    ret

.balign 16
xmm0_sent:
    .quad 0x1122334455667788, 0x99AABBCCDDEEFF01
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0x7FF
    .quad 0x00011000
'''

PF_RUNNER_C = r'''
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
static void w32(uint8_t *r, uint32_t a, uint32_t v) { memcpy(r + a, &v, 4); }
static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }
static uint64_t r64(const uint8_t *r, uint32_t a) { uint64_t v; memcpy(&v, r + a, 8); return v; }

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) return 64;
    Harness h = {0};
    const char *irq_ts_env = getenv("LC_T3_TEST_IRQ_TS");
    int test_irq_ts = (irq_ts_env && strcmp(irq_ts_env, "1") == 0);
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .kernel_model = true,
        .precise_flags = false,
        .tso = false,
        .tzcnt_lzcnt = true,
        .hybrid = test_irq_ts ? true : false,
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

    for (uint32_t i = 0; i < 1024; i++)
        w32(ram, 0x00090000u + i * 4u, 0x10000u + i * 7u);
    for (uint32_t i = 0; i < 128; i++)
        w32(ram, 0x00033000u + i * 4u, 0x1000u + i * 13u);

    /* XMM0..15 distinct 128-bit sentinels at 0x00031000 */
    for (uint32_t r = 0; r < 16; r++) {
        w64(ram, 0x00031000u + r * 16u,      0xA5A5000011223344ULL ^ ((uint64_t)r << 48));
        w64(ram, 0x00031000u + r * 16u + 8u, 0x5A5A000099AABBCCULL ^ ((uint64_t)r << 48));
    }

    /* Win7 ole32.dll+0x16fb4d ProxyFileInfo / StubVtbl demand-paged pointer chain:
     *   *R13 (0x32000) -> ProxyFileInfo (0x32010), pStubVtblList ([0x32018]) -> 0x32040
     *   pStubVtblList[0..2] -> 0x32100, 0x32110, 0x32120 (mapped, -> pServerInfo 0x32200 = 0x1111222233334444)
     *   pStubVtblList[3]    -> 0x00091FF0 (unmapped page 0x91000! [0x91FF8] -> 0x32208 = 0x5555666677778888) */
    w64(ram, 0x00032000u, 0x00032010ULL);
    w64(ram, 0x00032018u, 0x00032040ULL);
    w64(ram, 0x00032040u, 0x00032100ULL);
    w64(ram, 0x00032048u, 0x00032110ULL);
    w64(ram, 0x00032050u, 0x00032120ULL);
    w64(ram, 0x00032058u, 0x00091FF0ULL);
    w64(ram, 0x00032108u, 0x00032200ULL);
    w64(ram, 0x00032118u, 0x00032200ULL);
    w64(ram, 0x00032128u, 0x00032200ULL);
    w64(ram, 0x00091FF8u, 0x00032208ULL);
    w64(ram, 0x00032200u, 0x1111222233334444ULL);
    w64(ram, 0x00032208u, 0x5555666677778888ULL);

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
        if (i == 0x90u || i == 0x91u) continue; /* unmapped for #PF tests */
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
    if (argc >= 3 && strcmp(argv[2], "avx") == 0) {
        while (rr == ENGINE_RUN_EXIT && h.exited && (h.exit_val == 0xCAFE7301u || h.exit_val == 0xCAFE7302u)) {
            uint32_t cmd = h.exit_val;
            h.exited = 0;
            h.exit_val = 0;
            engine_get_state(h.engine, &st);
            st.xcr0 = (cmd == 0xCAFE7301u) ? 1ULL : 7ULL;
            engine_set_state(h.engine, &st);
            rr = engine_run(h.engine);
        }
        if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE7300u) {
            fprintf(stderr, "FAIL pf_runner(avx) rr=%d exit=0x%x bad_vec=%u bad_cr2=0x%llx bad_rip=0x%llx err=%s\n",
                    rr, h.exit_val, r32(ram, 0x34000),
                    (unsigned long long)r64(ram, 0x34008), (unsigned long long)r64(ram, 0x34010),
                    engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
            return 1;
        }
        printf("AVX_RESULTS pf_cnt=%u pf_cr2=%016llx pf_rdi=%016llx pf_rcx=%016llx pf_rip=%016llx "
               "nm_cnt=%u nm_rip=%016llx ud_osxs=%u ud_osxs_rip=%016llx ud_xcr0=%u ud_xcr0_rip=%016llx "
               "y1=%016llx%016llx%016llx%016llx y8=%016llx%016llx%016llx%016llx y9=%016llx%016llx%016llx%016llx "
               "y8nm=%016llx%016llx%016llx%016llx\n",
               r32(ram, 0x34020),
               (unsigned long long)r64(ram, 0x34028),
               (unsigned long long)r64(ram, 0x34030),
               (unsigned long long)r64(ram, 0x34038),
               (unsigned long long)r64(ram, 0x34040),
               r32(ram, 0x34050), (unsigned long long)r64(ram, 0x34058),
               r32(ram, 0x34060), (unsigned long long)r64(ram, 0x34068),
               r32(ram, 0x34070), (unsigned long long)r64(ram, 0x34078),
               (unsigned long long)r64(ram, 0x34098), (unsigned long long)r64(ram, 0x34090),
               (unsigned long long)r64(ram, 0x34088), (unsigned long long)r64(ram, 0x34080),
               (unsigned long long)r64(ram, 0x340B8), (unsigned long long)r64(ram, 0x340B0),
               (unsigned long long)r64(ram, 0x340A8), (unsigned long long)r64(ram, 0x340A0),
               (unsigned long long)r64(ram, 0x340D8), (unsigned long long)r64(ram, 0x340D0),
               (unsigned long long)r64(ram, 0x340C8), (unsigned long long)r64(ram, 0x340C0),
               (unsigned long long)r64(ram, 0x340F8), (unsigned long long)r64(ram, 0x340F0),
               (unsigned long long)r64(ram, 0x340E8), (unsigned long long)r64(ram, 0x340E0));
        engine_destroy(h.engine);
        return 0;
    }

    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE7300u) {
        fprintf(stderr, "FAIL pf_runner rr=%d exit=0x%x bad_cr2=0x%llx bad_rip=0x%llx err=%s\n",
                rr, h.exit_val,
                (unsigned long long)r64(ram, 0x301F0), (unsigned long long)r64(ram, 0x301F8),
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    if (memcmp(ram + 0x00031000u, ram + 0x00031200u, 256) != 0) {
        fprintf(stderr, "FAIL pf_runner: XMM0..15 corrupted across CR0.TS=1 Tier-3 NEON / POPCNT / rep_stub!\n");
        return 2;
    }
    for (uint32_t k = 0; k < 128; k++) {
        if (ram[0x00031400u + k] != 0x5Au) {
            fprintf(stderr, "FAIL pf_runner: rep stosb under CR0.TS=1 mismatch at %u\n", k);
            return 3;
        }
    }
    if (r32(ram, 0x30300) != 0u || r32(ram, 0x30304) != 1u || r64(ram, 0x30318) != 32ULL ||
        r32(ram, 0x30104) != 1u || r64(ram, 0x30320) != 0x00091FF0ULL) {
        fprintf(stderr, "FAIL pf_runner invariants: nm_pure=%u nm_tot=%u popcnt=%llu pf91=%u p2c_rcx=0x%llx\n",
                r32(ram, 0x30300), r32(ram, 0x30304), (unsigned long long)r64(ram, 0x30318),
                r32(ram, 0x30104), (unsigned long long)r64(ram, 0x30320));
        return 4;
    }

    printf("PF_RESULTS cnt=%u sum=%016llx end_rdi=%016llx end_rcx=%016llx "
           "pf_cr2=%016llx pf_rdi=%016llx pf_rcx=%016llx pf_rax=%016llx pf_rip=%016llx "
           "pf_x0=%016llx%016llx end_x0=%016llx%016llx "
           "ts1_sum=%016llx lit_sum=%016llx nm_rip=%016llx p2c_sum=%016llx p2c_rip=%016llx\n",
           r32(ram, 0x30100),
           (unsigned long long)r64(ram, 0x30008),
           (unsigned long long)r64(ram, 0x30010),
           (unsigned long long)r64(ram, 0x30018),
           (unsigned long long)r64(ram, 0x30200),
           (unsigned long long)r64(ram, 0x30208),
           (unsigned long long)r64(ram, 0x30210),
           (unsigned long long)r64(ram, 0x30218),
           (unsigned long long)r64(ram, 0x30220),
           (unsigned long long)r64(ram, 0x30238), (unsigned long long)r64(ram, 0x30230),
           (unsigned long long)r64(ram, 0x30248), (unsigned long long)r64(ram, 0x30240),
           (unsigned long long)r64(ram, 0x30308),
           (unsigned long long)r64(ram, 0x30338),
           (unsigned long long)r64(ram, 0x30310),
           (unsigned long long)r64(ram, 0x30330),
           (unsigned long long)r64(ram, 0x30328));
    engine_destroy(h.engine);
    return 0;
}
'''

AVX_GUARD_GUEST_S = r'''
.code64
.globl _start
_start:
    cli
    lgdt gdt_desc(%rip)
    lidt idt_desc(%rip)

    movq $0x00011000, %rdi
    /* #UD (vector 6, DPL=0) */
    leaq ud_handler(%rip), %rax
    movw %ax, 6*16(%rdi)
    movw $0x0008, 6*16+2(%rdi)
    movb $0, 6*16+4(%rdi)
    movb $0x8E, 6*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 6*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 6*16+8(%rdi)
    movl $0, 6*16+12(%rdi)

    /* #NM (vector 7, DPL=0) */
    leaq nm_handler(%rip), %rax
    movw %ax, 7*16(%rdi)
    movw $0x0008, 7*16+2(%rdi)
    movb $0, 7*16+4(%rdi)
    movb $0x8E, 7*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 7*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 7*16+8(%rdi)
    movl $0, 7*16+12(%rdi)

    /* #PF (vector 14, DPL=0) */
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

    /* int $0x31 -> CR0.TS = 1 */
    leaq gate_set_ts(%rip), %rax
    movw %ax, 0x31*16(%rdi); movw $0x0008, 0x31*16+2(%rdi); movb $0, 0x31*16+4(%rdi); movb $0xEE, 0x31*16+5(%rdi)
    shrq $16, %rax; movw %ax, 0x31*16+6(%rdi); shrq $16, %rax; movl %eax, 0x31*16+8(%rdi); movl $0, 0x31*16+12(%rdi)

    /* int $0x32 -> CR4.OSXSAVE = 0 */
    leaq gate_clr_osxs(%rip), %rax
    movw %ax, 0x32*16(%rdi); movw $0x0008, 0x32*16+2(%rdi); movb $0, 0x32*16+4(%rdi); movb $0xEE, 0x32*16+5(%rdi)
    shrq $16, %rax; movw %ax, 0x32*16+6(%rdi); shrq $16, %rax; movl %eax, 0x32*16+8(%rdi); movl $0, 0x32*16+12(%rdi)

    /* int $0x33 -> XCR0.AVX = 0 (XCR0 = 1) */
    leaq gate_clr_xcr0_avx(%rip), %rax
    movw %ax, 0x33*16(%rdi); movw $0x0008, 0x33*16+2(%rdi); movb $0, 0x33*16+4(%rdi); movb $0xEE, 0x33*16+5(%rdi)
    shrq $16, %rax; movw %ax, 0x33*16+6(%rdi); shrq $16, %rax; movl %eax, 0x33*16+8(%rdi); movl $0, 0x33*16+12(%rdi)

    movq $0x0007F000, 0x00012004
    movw $0x2B, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %fs; movw %ax, %gs
    pushq $0x2B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x33
    leaq user64_avx(%rip), %rax
    pushq %rax
    iretq

.balign 16
pf_handler:
    pushq %rax
    pushq %rbx
    movq %cr2, %rax
    andq $~0xFFF, %rax
    cmpq $0x00090000, %rax
    je .Lpf_ok
    movl $14, 0x00034000
    movq %cr2, %rbx; movq %rbx, 0x00034008
    movq 24(%rsp), %rbx; movq %rbx, 0x00034010
    movl $0xBAD00002, %eax
    outl %eax, $0xF4
1:  hlt; jmp 1b

.Lpf_ok:
    incl 0x00034020
    movq %cr2, %rbx; movq %rbx, 0x00034028
    movq %rdi, 0x00034030
    movq %rcx, 0x00034038
    movq 24(%rsp), %rbx; movq %rbx, 0x00034040
    /* Map 0x00090000 and initialize with deterministic floats */
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    pushq %rcx
    movq $0x00090000, %rbx
    movl $1024, %ecx
    movl $0x3f800000, %eax
.Lfill90:
    movl %eax, (%rbx)
    addl $0x00010000, %eax
    addq $4, %rbx
    decl %ecx
    jnz .Lfill90
    popq %rcx
    popq %rbx
    popq %rax
    addq $8, %rsp
    iretq

.balign 16
nm_handler:
    pushq %rax
    incl 0x00034050
    movq 8(%rsp), %rax
    movq %rax, 0x00034058
    clts
    popq %rax
    iretq

.balign 16
ud_handler:
    pushq %rax
    pushq %rcx
    pushq %rdx
.Lpf_bad_end:
    movq %cr4, %rax
    testq $(1<<18), %rax
    jnz .Lud_chk_xcr0
    /* CR4.OSXSAVE was 0: record and re-enable CR4.OSXSAVE */
    incl 0x00034060
    movq 24(%rsp), %rdx
    movq %rdx, 0x00034068
    orq $(1<<18), %rax
    movq %rax, %cr4
    jmp .Lud_ret
.Lud_chk_xcr0:
    incl 0x00034070
    movq 24(%rsp), %rdx
    movq %rdx, 0x00034078
    movl $0xCAFE7302, %eax
    outl %eax, $0xF4
.Lud_ret:
    popq %rdx
    popq %rcx
    popq %rax
    iretq

.balign 16
gate_set_ts:
    pushq %rax; movq %cr0, %rax; orq $8, %rax; movq %rax, %cr0; popq %rax; iretq

.balign 16
gate_clr_osxs:
    pushq %rax; movq %cr4, %rax; andq $~(1<<18), %rax; movq %rax, %cr4; popq %rax; iretq

.balign 16
gate_clr_xcr0_avx:
    pushq %rax
    movl $0xCAFE7301, %eax
    outl %eax, $0xF4
    popq %rax
    iretq

.balign 16
user64_avx:
    /* Populate page 0x0008F000 with deterministic floats */
    movq $0x0008F000, %rdi
    movl $1024, %ecx
    movl $0x3f000000, %eax
.Lfill8f:
    movl %eax, (%rdi)
    addl $0x00010000, %eax
    addq $4, %rdi
    decl %ecx
    jnz .Lfill8f

    /* CRITICAL: First initialize XMM1/XMM2/XMM8 using legacy SSE ONLY so avx_active==0
     * upon entering Tier-3 YMM256 avx_pure_loop! Exercises SVC_AVX_MODE(x16=1) directly! */
    movdqu f32_a(%rip), %xmm1
    movdqu f32_b(%rip), %xmm2
    pxor %xmm8, %xmm8
    movq $8, %rcx
    call avx_pure_fn

    /* Mid-256-bit vmovups page-crossing #PF test (RDI=0x0008FFDF, stride=32, RCX=4):
     * Iter 0 reads [0x8FFDF..0x8FFFE]; Iter 1 reads [0x8FFFF..0x9001E] crossing 0x90000 on byte 1! */
    vmovups f32_ymm(%rip), %ymm1
    vmovups f32_ymm(%rip), %ymm2
    vmovups f32_ymm(%rip), %ymm3
    vmovups f32_ymm(%rip), %ymm9
    movq $0x0008FFDF, %rdi
    movq $4, %rcx
    call avx_pf_fn
    vmovdqu %ymm1, 0x00034080
    vmovdqu %ymm9, 0x000340C0

    /* Trap test 1: CR0.TS=1 -> #NM at avx_pure_loop (preserve all 256 bits of ymm8 across #NM) */
    int $0x31
    movq $4, %rcx
    call avx_pure_fn
    vmovdqu %ymm8, 0x000340E0

    /* Clear upper YMM before OSXSAVE/XCR0 disable tests (architectural clean boundary) */
    vzeroupper

    /* Trap test 2: CR4.OSXSAVE=0 -> #UD at avx_pure_loop */
    int $0x32
    movq $4, %rcx
    call avx_pure_fn

    /* Trap test 3: XCR0.AVX=0 -> #UD at avx_pure_loop */
    int $0x33
    movq $4, %rcx
    call avx_pure_fn

    vmovdqu %ymm8, 0x000340A0
    vpxor %ymm0, %ymm0, %ymm0
    vpaddd 0x000340E0, %ymm0, %ymm0
    vmovdqu %ymm0, 0x000340E0
    vzeroupper
    movl $0xCAFE7300, %eax
    outl %eax, $0xF4
1:  hlt; jmp 1b

.balign 16
avx_pure_fn:
.balign 16
.globl avx_pure_loop
avx_pure_loop:
    vfmadd231ps %ymm2, %ymm1, %ymm8
    vaddps %ymm2, %ymm1, %ymm1
    decq %rcx
    jnz avx_pure_loop
    ret

.balign 16
avx_pf_fn:
.balign 16
.globl avx_pf_loop
avx_pf_loop:
    vmovups (%rdi), %ymm0
    vfmadd231ps %ymm2, %ymm0, %ymm1
    vfmadd231ps %ymm3, %ymm0, %ymm9
    addq $32, %rdi
    decq %rcx
    jnz avx_pf_loop
    ret

.balign 32
f32_a:   .float 1.25, -0.5, 2.0, 0.75
f32_b:   .float 0.5, 1.5, -0.25, 3.0
f32_ymm: .float 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0
gdt_desc: .word 0x47; .quad 0x00010000
idt_desc: .word 0x7FF; .quad 0x00011000
'''


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> dict[str, int]:
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = secs[e_shstrndx][4]

    def sname(idx: int) -> str:
        p = shstr_off + idx
        return data[p : data.index(0, p)].decode()

    text_idx = next(i for i, s in enumerate(secs) if sname(s[0]) == ".text")
    text_off, text_sz = secs[text_idx][4], secs[text_idx][5]
    buf = bytearray(data[text_off : text_off + text_sz])

    symtab_idx = next(i for i, s in enumerate(secs) if s[1] == 2)
    sym_off, sym_sz, sym_entsz = secs[symtab_idx][4], secs[symtab_idx][5], secs[symtab_idx][9]
    strtab_off = secs[secs[symtab_idx][6]][4]
    syms = [struct.unpack_from("<IBBHQQ", data, sym_off + o) for o in range(0, sym_sz, sym_entsz)]

    sym_addrs: dict[str, int] = {}
    for sym in syms:
        p = strtab_off + sym[0]
        nm = data[p : data.index(0, p)].decode()
        if nm:
            sym_addrs[nm] = load_va + sym[4]

    for s in secs:
        if s[1] == 4 and s[7] == text_idx:
            r_off0, r_sz, r_entsz = s[4], s[5], s[9]
            for o in range(0, r_sz, r_entsz):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, r_off0 + o)
                r_sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                sym_val = load_va + syms[r_sym][4]
                if r_type == 1:
                    struct.pack_into("<Q", buf, r_off, (sym_val + r_add) & 0xFFFFFFFFFFFFFFFF)
                elif r_type in (2, 4):
                    struct.pack_into("<i", buf, r_off, (sym_val + r_add) - (load_va + r_off))
                elif r_type in (10, 11):
                    struct.pack_into("<I", buf, r_off, (sym_val + r_add) & 0xFFFFFFFF)
                else:
                    raise RuntimeError(f"unsupported reloc type {r_type}")
    out.write_bytes(buf)
    return sym_addrs


def link_elf32_flat(load_va: int, obj: Path, out: Path) -> dict[str, int]:
    """Flatten a single ELF32 relocatable object to raw image loaded at `load_va`, returning symbol addresses."""
    d = obj.read_bytes()
    assert d[:6] == b"\x7fELF\x01\x01", f"not ELF32 LE: {obj}"
    shoff, = struct.unpack_from("<I", d, 32)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 46)
    sh = [struct.unpack_from("<10I", d, shoff + i * shentsize) for i in range(shnum)]
    str_off = sh[shstrndx][4]
    names = [d[str_off + s[0] : d.index(b"\0", str_off + s[0])].decode() for s in sh]

    SHT_SYMTAB, SHT_NOBITS, SHT_REL, SHF_ALLOC = 2, 8, 9, 2
    alloc_secs = [i for i, s in enumerate(sh) if s[2] & SHF_ALLOC]
    alloc_secs.sort(key=lambda i: (not names[i].startswith(".text"), i))

    at = load_va
    image = bytearray()
    addr: dict[int, int] = {}
    for i in alloc_secs:
        s = sh[i]
        align = max(s[8], 1)
        at = (at + align - 1) & ~(align - 1)
        image.extend(b"\0" * (at - load_va - len(image)))
        addr[i] = at
        image.extend(b"\0" * s[5] if s[1] == SHT_NOBITS else d[s[4] : s[4] + s[5]])
        at += s[5]

    sym_sec = next(s for s in sh if s[1] == SHT_SYMTAB)
    sym_str = sh[sym_sec[6]][4]
    syms = []
    sym_addrs: dict[str, int] = {}
    for n in range(sym_sec[5] // 16):
        name_off, val, sz, info, other, shndx = struct.unpack_from("<IIIBBH", d, sym_sec[4] + n * 16)
        nm = d[sym_str + name_off : d.index(b"\0", sym_str + name_off)].decode()
        syms.append((nm, val, info, shndx))
        if nm and shndx in addr:
            sym_addrs[nm] = addr[shndx] + val

    for s in sh:
        target = s[7]
        if s[1] != SHT_REL or target not in addr:
            continue
        for n in range(s[5] // 8):
            off, info = struct.unpack_from("<II", d, s[4] + n * 8)
            kind, sym_i = info & 0xFF, info >> 8
            nm, val, _inf, shndx = syms[sym_i]
            sv = val if shndx == 0xFFF1 else addr[shndx] + val
            place_at = addr[target] + off
            p = place_at - load_va
            if kind == 1:  # R_386_32
                struct.pack_into("<I", image, p, (struct.unpack_from("<I", image, p)[0] + sv) & 0xFFFFFFFF)
            elif kind in (2, 4):  # R_386_PC32 / R_386_PLT32
                struct.pack_into("<I", image, p, (struct.unpack_from("<I", image, p)[0] + sv - place_at) & 0xFFFFFFFF)
            else:
                raise RuntimeError(f"unsupported ELF32 reloc type {kind}")

    out.write_bytes(image)
    return sym_addrs


def parse_aot_summary(stderr_text: str) -> dict[str, int]:
    line = next((l for l in stderr_text.splitlines() if "[hvdbt-aot-summary]" in l), "")
    out: dict[str, int] = {}
    for k, v in re.findall(r"([a-z0-9_]+)=(\d+)", line):
        out[k] = int(v)
    return out


# ---- Unit test for AOT_PRIO_TIER3 persistence, contiguous layout, non-overwrite & eviction ----
AOT_PRIO_UNIT_C = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aot_cache.h"

typedef struct {
    char     magic[8];
    uint32_t format_version;
    uint32_t header_bytes;
    uint64_t abi_hash;
    uint32_t index_buckets;
    uint32_t entry_count;
    uint32_t t2_entry_count;
    uint32_t pinned_entry_count;
    uint64_t index_offset;
    uint64_t payload_offset;
    uint64_t file_bytes;
    uint64_t payload_xxh64;
} DiskHdr;

typedef struct {
    AotKey   key;
    uint64_t orig_rip;
    uint32_t code_words;
    uint16_t pcm_count;
    uint16_t reloc_count;
    uint16_t read_off;
    uint16_t read_bytes;
    uint16_t t2_patch_word_off;
    uint16_t t2_head_off;
    uint16_t t2_min_off;
    uint16_t t2_span_bytes;
    uint32_t priority;
    uint32_t rec_xxh32;
    uint8_t  has_t2_meta;
    uint8_t  pad[3];
} DiskRec;

_Static_assert(sizeof(DiskHdr) == 72, "AotFileHeader must remain strictly 72 bytes");
_Static_assert(sizeof(DiskRec) == 64, "AotDiskRecordHeader must remain strictly 64 bytes");
_Static_assert(AOT_FORMAT_VERSION == 2U, "HVDBTAOT format must stay v2");
_Static_assert(AOT_PRIO_TIER3 == 4, "AOT_PRIO_TIER3 must equal 4");

static size_t align8(size_t n) { return (n + 7U) & ~(size_t)7U; }

static AotBlockView make_blk(uint64_t abi, uint64_t ph, uint16_t off, uint32_t prio, uint32_t *code, uint32_t nwords) {
    AotBlockView v;
    memset(&v, 0, sizeof v);
    v.key.page_hash = ph;
    v.key.abi_hash = abi;
    v.key.mode_bits = 3U | (prio >= AOT_PRIO_TIER2 ? AOT_MODE_IS_T2 : 0U);
    v.key.page_offset = off;
    v.key.flags = 0;
    v.orig_rip = 0x100000ULL + off;
    v.code = code;
    v.code_words = nwords;
    v.t2_patch_word_off = AOT_NO_PATCH_WORD;
    v.priority = prio;
    return v;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *path = argv[1];
    uint64_t abi = aot_compute_abi_hash(0);

    uint32_t code_t3_a[32], code_t3_b[32], code_pin[32], code_t2[32], code_t1[32], code_bad[32];
    for (int i = 0; i < 32; i++) {
        code_t3_a[i] = 0xAA000000u + (uint32_t)i;
        code_t3_b[i] = 0xBB000000u + (uint32_t)i;
        code_pin[i]  = 0xCC000000u + (uint32_t)i;
        code_t2[i]   = 0xDD000000u + (uint32_t)i;
        code_t1[i]   = 0xEE000000u + (uint32_t)i;
        code_bad[i]  = 0xDEAD0000u + (uint32_t)i;
    }

    AotCache *c = aot_open(path, abi, 1024 * 1024);
    assert(c != NULL);

    AotBlockView t1_0 = make_blk(abi, 0x1001, 0x10, AOT_PRIO_TIER1,  code_t1, 32);
    AotBlockView t1_1 = make_blk(abi, 0x1002, 0x20, AOT_PRIO_TIER1,  code_t1, 32);
    AotBlockView t2_0 = make_blk(abi, 0x2001, 0x30, AOT_PRIO_TIER2,  code_t2, 32);
    AotBlockView t2_1 = make_blk(abi, 0x2002, 0x40, AOT_PRIO_TIER2,  code_t2, 32);
    AotBlockView pn_0 = make_blk(abi, 0x3001, 0x50, AOT_PRIO_PINNED, code_pin, 32);
    AotBlockView pn_1 = make_blk(abi, 0x3002, 0x60, AOT_PRIO_PINNED, code_pin, 32);
    AotBlockView t3_0 = make_blk(abi, 0x4001, 0x70, AOT_PRIO_TIER3,  code_t3_a, 32);
    AotBlockView t3_1 = make_blk(abi, 0x4002, 0x80, AOT_PRIO_TIER3,  code_t3_b, 32);

    assert(aot_record(c, &t1_0));
    assert(aot_record(c, &t1_1));
    assert(aot_record(c, &t2_0));
    assert(aot_record(c, &t2_1));
    assert(aot_record(c, &pn_0));
    assert(aot_record(c, &pn_1));
    assert(aot_record(c, &t3_0));
    assert(aot_record(c, &t3_1));

    // Attempt to overwrite staged T3 with T1, T2, PINNED using exact same AotKey!
    AotBlockView ov = t3_0;
    ov.code = code_bad;
    ov.priority = AOT_PRIO_TIER1;  assert(aot_record(c, &ov));
    ov.priority = AOT_PRIO_TIER2;  assert(aot_record(c, &ov));
    ov.priority = AOT_PRIO_PINNED; assert(aot_record(c, &ov));

    AotBlockView got;
    assert(aot_lookup(c, &t3_0.key, &got));
    assert(got.priority == AOT_PRIO_TIER3);
    assert(got.code[0] == code_t3_a[0]);
    AotStats st = aot_get_stats(c);
    assert(st.recorded_t3 == 2);
    assert(st.hits_t3 == 1 && st.hits_t2 == 1);

    assert(aot_save(c));
    st = aot_get_stats(c);
    assert(st.saved_t3_last == 2);
    assert(st.saved_pinned_last == 4);
    assert(st.saved_t2_last == 6);
    assert(st.saved_blocks_last == 8);
    aot_close(c, false);

    // Inspect raw disk file: verify 72B header counts & contiguous-first T3 > PINNED > T2 > T1 layout!
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    size_t fsz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *raw = (uint8_t *)malloc(fsz);
    assert(raw && fread(raw, 1, fsz, f) == fsz);
    fclose(f);

    const DiskHdr *fh = (const DiskHdr *)raw;
    assert(fh->format_version == 2U && fh->header_bytes == 72U);
    assert(fh->entry_count == 8U && fh->t2_entry_count == 6U && fh->pinned_entry_count == 4U);

    uint8_t want_prios[8] = {
        AOT_PRIO_TIER3, AOT_PRIO_TIER3,
        AOT_PRIO_PINNED, AOT_PRIO_PINNED,
        AOT_PRIO_TIER2, AOT_PRIO_TIER2,
        AOT_PRIO_TIER1, AOT_PRIO_TIER1
    };
    uint64_t pos = fh->payload_offset;
    for (int i = 0; i < 8; i++) {
        assert(pos + sizeof(DiskRec) <= fsz);
        const DiskRec *rh = (const DiskRec *)(raw + pos);
        assert(rh->priority == want_prios[i]);
        size_t rsz = sizeof(DiskRec) + (size_t)rh->code_words * 4 + (size_t)rh->pcm_count * sizeof(PcMap) +
                     (size_t)rh->reloc_count * sizeof(AotReloc);
        rsz = align8(rsz);
        if (rh->has_t2_meta) rsz += sizeof(T2TrapMeta);
        pos += rsz;
    }
    assert(pos == fsz);
    free(raw);

    // Reopen from disk: check loaded_t3_from_disk == 2, non-overwrite on disk T3, and T2->T3 upgrade!
    c = aot_open(path, abi, 1024 * 1024);
    assert(c != NULL);
    st = aot_get_stats(c);
    assert(st.loaded_from_disk == 8 && st.loaded_t2_from_disk == 6 &&
           st.loaded_pinned_from_disk == 4 && st.loaded_t3_from_disk == 2);

    // Try overwriting disk T3 with PINNED/T2/T1 -> must NOT overwrite!
    ov = t3_1;
    ov.code = code_bad;
    ov.priority = AOT_PRIO_PINNED; assert(aot_record(c, &ov));
    ov.priority = AOT_PRIO_TIER2;  assert(aot_record(c, &ov));
    assert(aot_lookup(c, &t3_1.key, &got));
    assert(got.priority == AOT_PRIO_TIER3 && got.code[0] == code_t3_b[0]);

    // Upgrade disk T2 (t2_0) to T3 -> lookup must return upgraded T3 immediately!
    AotBlockView up = t2_0;
    up.code = code_t3_a;
    up.priority = AOT_PRIO_TIER3;
    assert(aot_record(c, &up));
    assert(aot_lookup(c, &t2_0.key, &got));
    assert(got.priority == AOT_PRIO_TIER3 && got.code[0] == code_t3_a[0]);
    st = aot_get_stats(c);
    assert(st.hits_t3 == 2 && st.hits_t2 == 2);

    assert(aot_save(c));
    st = aot_get_stats(c);
    assert(st.saved_blocks_last == 8 && st.saved_t3_last == 3);
    aot_close(c, false);

    // Tight max_bytes eviction: allow ONLY 3 records + 64 index slots + header (~1800 bytes) ->
    // MUST evict T1, T2, PINNED and preserve ALL 3 T3 blocks!
    size_t one_rec = sizeof(DiskRec) + 32 * 4;
    size_t tight_max = sizeof(DiskHdr) + 64 * 16 + 3 * one_rec + 16;
    c = aot_open(path, abi, tight_max);
    assert(c != NULL);
    assert(aot_get_stats(c).loaded_t3_from_disk == 3);
    // Force dirty save by attempting a small new T1 record? No, aot_save always writes if dirty or let's add 1 T1!
    AotBlockView t1_extra = make_blk(abi, 0x9999, 0x90, AOT_PRIO_TIER1, code_t1, 32);
    (void)aot_record(c, &t1_extra);
    assert(aot_save(c));
    st = aot_get_stats(c);
    assert(st.saved_t3_last == 3);
    assert(st.saved_blocks_last == 3);
    aot_close(c, false);

    c = aot_open(path, abi, 1024 * 1024);
    assert(c != NULL);
    st = aot_get_stats(c);
    assert(st.loaded_from_disk == 3 && st.loaded_t3_from_disk == 3);
    assert(aot_lookup(c, &t3_0.key, &got) && got.priority == AOT_PRIO_TIER3);
    assert(aot_lookup(c, &t3_1.key, &got) && got.priority == AOT_PRIO_TIER3);
    assert(aot_lookup(c, &t2_0.key, &got) && got.priority == AOT_PRIO_TIER3);
    aot_close(c, false);

    printf("AOT_PRIO_UNIT_OK\n");
    return 0;
}
'''

# ---- Shared 32-bit x86 Kernels (used by BOTH WOW64 --compat AND Legacy32 XP --legacy32!) ----
KERNELS_32_S = r'''
/* 1) 32-bit sum_i32_32: scalar int32 reduction -> LLVM LoopVectorize -> NEON add.4s + addv.4s */
.balign 16
.globl fn_sum_i32_32
fn_sum_i32_32:
    /* eax = ptr, edx = count -> returns eax = sum */
    pushl %esi
    movl %eax, %esi
    movl %edx, %ecx
    xorl %eax, %eax
    testl %ecx, %ecx
    jz .Lsum32_done
.balign 16
.globl loop_sum_i32_32
loop_sum_i32_32:
    addl (%esi), %eax
    addl $4, %esi
    decl %ecx
    jnz loop_sum_i32_32
.Lsum32_done:
    popl %esi
    ret

/* 2) 32-bit lzma_mix_32: branchy LZMA-style integer loop exercising [ebp-disp], [esp+disp],
 *    8/16/32-bit sub-regs (al/ah/bl/bh/dx), movzx/movsx, lea, shl/shr/sar/rol/ror, imul, cmov, jcc+diamond */
.balign 16
.globl fn_lzma_mix_32
fn_lzma_mix_32:
    /* eax = seed, edx = iters -> returns eax */
    pushl %ebp
    movl %esp, %ebp
    pushl %ebx
    pushl %esi
    pushl %edi
    subl $24, %esp
    movl %eax, -16(%ebp)
    xorl $0x9E3779B9, %eax
    movl %eax, -20(%ebp)
    movl $0x13579BDF, 4(%esp)
    movl %edx, %ecx
    testl %ecx, %ecx
    jz .Llzma32_done
    movl -16(%ebp), %eax
    movl -20(%ebp), %ebx
.balign 16
.globl loop_lzma_mix_32
loop_lzma_mix_32:
    movl %eax, %edx
    shrl $11, %edx
    imull -16(%ebp), %edx
    testl $1, %eax
    jz .Llzma32_else
    leal 7(%edx,%ebx,2), %esi
    movzbl %al, %edi
    addl %edi, %esi
    roll $5, %esi
    jmp .Llzma32_join
.Llzma32_else:
    movsbl %bh, %edi
    leal (%edx,%edi,4), %esi
    xorl $0x5A5A5A5A, %esi
    rorl $3, %esi
.Llzma32_join:
    xorl 4(%esp), %esi
    movl %esi, %edx
    sarl $2, %edx
    cmpl %ebx, %esi
    cmovgl %edx, %esi
    addb %bl, %al
    xorb %ah, %bl
    movw %si, %dx
    movzwl %dx, %edi
    addl %edi, %ebx
    xorl %esi, %eax
    addl %eax, -20(%ebp)
    xorl %ebx, -16(%ebp)
    addl $0x01010101, %eax
    decl %ecx
    jnz loop_lzma_mix_32
.Llzma32_done:
    xorl -20(%ebp), %eax
    xorl -16(%ebp), %eax
    xorl %ebx, %eax
    addl $24, %esp
    popl %edi
    popl %esi
    popl %ebx
    popl %ebp
    ret

/* 3) 32-bit SSE2 saxpy_f32_32: scalar float SAXPY -> LLVM LoopVectorize -> NEON fmul.4s + fadd.4s + alias check */
.balign 16
.globl fn_saxpy_f32_32
fn_saxpy_f32_32:
    /* eax = y, edx = x, ecx = n, xmm0 = alpha */
    pushl %esi
    pushl %edi
    movl %edx, %esi
    movl %eax, %edi
    testl %ecx, %ecx
    jz .Lsaxpy32_done
.balign 16
.globl loop_saxpy_f32_32
loop_saxpy_f32_32:
    movss (%esi), %xmm1
    mulss %xmm0, %xmm1
    addss (%edi), %xmm1
    movss %xmm1, (%edi)
    addl $4, %esi
    addl $4, %edi
    decl %ecx
    jnz loop_saxpy_f32_32
.Lsaxpy32_done:
    popl %edi
    popl %esi
    ret

/* Common 32-bit driver: runs correctness (edges + alias) & optional bench (if [0x30000] != 0) */
.balign 16
run_all_32_workloads:
    pushl %ebp
    movl %esp, %ebp
    pushl %ebx
    pushl %esi
    pushl %edi

    /* Memory layout in guest RAM:
     *   0x00040000: int32 g_i32[4096] (16 KiB)
     *   0x00050000: float g_fx[4096]  (16 KiB)
     *   0x00060000: float g_fy[4096]  (16 KiB)
     *   0x00030000: uint32 bench_flag (0=correctness only, 1=run timed bench)
     *   0x00030100: results[0..7] */
    xorl %ebx, %ebx
    movl $0, %edi
.Ledge_sum:
    movl edge_counts(,%edi,4), %edx
    movl $0x00040000, %eax
    call fn_sum_i32_32
    imull $131, %ebx, %ebx
    xorl %eax, %ebx
    incl %edi
    cmpl $10, %edi
    jl .Ledge_sum
    movl $0x0004000C, %eax          /* misaligned +3 int32s */
    movl $4093, %edx
    call fn_sum_i32_32
    xorl %eax, %ebx
    movl %ebx, 0x00030100

    xorl %ebx, %ebx
    movl $0, %edi
.Ledge_lzma:
    movl edge_counts(,%edi,4), %edx
    movl $0xCAFEBAB1, %eax
    addl %edi, %eax
    call fn_lzma_mix_32
    imull $31, %ebx, %ebx
    xorl %eax, %ebx
    incl %edi
    cmpl $10, %edi
    jl .Ledge_lzma
    movl %ebx, 0x00030104

    /* SSE2 saxpy_f32_32: edges + full 4096 + overlapping alias (y = x + 1) */
    movss alpha_pos, %xmm0
    movl $0, %edi
.Ledge_saxpy:
    movl edge_counts(,%edi,4), %ecx
    movl $0x00060000, %eax
    movl $0x00050000, %edx
    call fn_saxpy_f32_32
    incl %edi
    cmpl $10, %edi
    jl .Ledge_saxpy
    movss alpha_neg, %xmm0
    movl $0x00060000, %eax
    movl $0x00050000, %edx
    movl $4096, %ecx
    call fn_saxpy_f32_32
    /* Forward overlap alias: y = 0x60004, x = 0x60000, n = 256 */
    movss alpha_alias, %xmm0
    movl $0x00060004, %eax
    movl $0x00060000, %edx
    movl $256, %ecx
    call fn_saxpy_f32_32
    /* Hash g_fy[0..4095] with fn_sum_i32_32 (interpreting float bits as int32s) */
    movl $0x00060000, %eax
    movl $4096, %edx
    call fn_sum_i32_32
    movl %eax, 0x00030108
    /* Also fold g_fy[0]..g_fy[7] XOR for sensitivity to element order */
    xorl %ebx, %ebx
    movl $0, %edi
.Lfy_chk:
    imull $16777619, %ebx, %ebx
    xorl 0x00060000(,%edi,4), %ebx
    incl %edi
    cmpl $4096, %edi
    jl .Lfy_chk
    movl %ebx, 0x0003010C

    /* Optional benchmark phase if [0x00030000] != 0 */
    cmpl $0, 0x00030000
    je .Ldone_32_work

    /* Warmup */
    movl $0x00040000, %eax; movl $4096, %edx; call fn_sum_i32_32
    movl $0x12345678, %eax; movl $2000, %edx; call fn_lzma_mix_32
    movss alpha_bench, %xmm0; movl $0x00060000, %eax; movl $0x00050000, %edx; movl $4096, %ecx; call fn_saxpy_f32_32

    /* Bench 0: sum_i32_32 (16000 reps * 4096 int32s = 65.5M int32s) */
    movl $0x1000, %eax; outl %eax, $0xF5
    movl $16000, %ebx
    xorl %edi, %edi
.Lb_sum32:
    movl $0x00040000, %eax
    movl $4096, %edx
    call fn_sum_i32_32
    xorl %eax, %edi
    decl %ebx
    jnz .Lb_sum32
    movl $0x2000, %eax; outl %eax, $0xF5
    movl %edi, 0x00030110

    /* Bench 1: lzma_mix_32 (2000 reps * 4000 iters = 8M iters) */
    movl $0x1001, %eax; outl %eax, $0xF5
    movl $2000, %ebx
    xorl %edi, %edi
.Lb_lzma32:
    movl %ebx, %eax
    movl $4000, %edx
    call fn_lzma_mix_32
    xorl %eax, %edi
    decl %ebx
    jnz .Lb_lzma32
    movl $0x2001, %eax; outl %eax, $0xF5
    movl %edi, 0x00030114

    /* Bench 2: saxpy_f32_32 (12000 reps * 4096 floats = 49.2M floats) */
    movl $0x1002, %eax; outl %eax, $0xF5
    movss alpha_bench, %xmm0
    movl $12000, %ebx
.Lb_saxpy32:
    movl $0x00060000, %eax
    movl $0x00050000, %edx
    movl $4096, %ecx
    call fn_saxpy_f32_32
    decl %ebx
    jnz .Lb_saxpy32
    movl $0x2002, %eax; outl %eax, $0xF5
    movl 0x00060000, %eax
    movl %eax, 0x00030118

.Ldone_32_work:
    popl %edi
    popl %esi
    popl %ebx
    popl %ebp
    ret

.balign 16
edge_counts:
    .long 0, 1, 2, 3, 7, 15, 16, 17, 31, 256
alpha_pos:
    .float 1.375
alpha_neg:
    .float -0.625
alpha_alias:
    .float 0.25
alpha_bench:
    .float 1.0001
'''

# ---- WOW64 (Long Mode EFER.LMA=1, Ring-3 CS=0x23 Compat -> Heaven's Gate CS=0x33) Guest ----
WOW64_GUEST_S = r'''
.code64
.text
.globl _start
_start:
    movq $0x00018000, %rax
    movq %rax, 0x00012004
    movw $0x002B, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs

    /* Seed 64-bit R8..R15 AND XMM8..15 sentinels that MUST survive 32-bit WOW64 Tier-3 LLVM execution! */
    movabsq $0x08080808CAFEBABE, %r8
    movabsq $0x09090909DEADBEEF, %r9
    movabsq $0x10101010AAAABBBB, %r10
    movabsq $0x11111111CCCCDDDD, %r11
    movabsq $0x1212121200288000, %r12
    movabsq $0x131313130009FDA0, %r13
    movabsq $0xFFFFFFFFFFFFFFFF, %r14
    movabsq $0x15151515ABCD1234, %r15
    leaq xmm_sent_tbl(%rip), %rax
    movdqu 0(%rax), %xmm8
    movdqu 16(%rax), %xmm9
    movdqu 32(%rax), %xmm10
    movdqu 48(%rax), %xmm11
    movdqu 64(%rax), %xmm12
    movdqu 80(%rax), %xmm13
    movdqu 96(%rax), %xmm14
    movdqu 112(%rax), %xmm15

    /* Drop to Ring-3 32-bit Compat Mode (SS=0x2B, RSP=0x88000, RFLAGS=0x3202, CS=0x23) */
    pushq $0x0000002B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x00000023
    pushq $wow64_compat_entry
    iretq

.balign 16
wow64_exit64:
    /* Back in 64-bit Ring-3 (CS=0x33): save R8..R15 & XMM8..15 for host sentinel verification */
    movq %r8,  0x00030200
    movq %r9,  0x00030208
    movq %r10, 0x00030210
    movq %r11, 0x00030218
    movq %r12, 0x00030220
    movq %r13, 0x00030228
    movq %r14, 0x00030230
    movq %r15, 0x00030238
    movdqu %xmm8,  0x00030280
    movdqu %xmm9,  0x00030290
    movdqu %xmm10, 0x000302A0
    movdqu %xmm11, 0x000302B0
    movdqu %xmm12, 0x000302C0
    movdqu %xmm13, 0x000302D0
    movdqu %xmm14, 0x000302E0
    movdqu %xmm15, 0x000302F0
    movl $0xCAFE3264, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.balign 16
xmm_sent_tbl:
    .quad 0x0800000011223344, 0x0800000055667788
    .quad 0x0900000011223344, 0x0900000055667788
    .quad 0x0A00000011223344, 0x0A00000055667788
    .quad 0x0B00000011223344, 0x0B00000055667788
    .quad 0x0C00000011223344, 0x0C00000055667788
    .quad 0x0D00000011223344, 0x0D00000055667788
    .quad 0x0E00000011223344, 0x0E00000055667788
    .quad 0x0F00000011223344, 0x0F00000055667788

.code32
.balign 16
wow64_compat_entry:
    /* If [0x00030004] != 0, run external PE32 test hook at [0x00030004], else standard 32-bit suite */
    movl 0x00030004, %eax
    testl %eax, %eax
    jnz .Lrun_pe32_ext
    call run_all_32_workloads
    ljmp $0x0033, $wow64_exit64

.Lrun_pe32_ext:
    /* Call PE32 page entry: [0x00030004] = fn_pe_sum32, [0x00030008] = fn_pe_saxpy32 */
    movl $0x00040000, %eax
    movl $4096, %edx
    call *0x00030004
    movl %eax, 0x00030100
    movss alpha_pos, %xmm0
    movl $0x00060000, %eax
    movl $0x00050000, %edx
    movl $4096, %ecx
    call *0x00030008
    movl $0x00060000, %eax
    movl $4096, %edx
    call *0x00030004
    movl %eax, 0x00030104
    ljmp $0x0033, $wow64_exit64
''' + KERNELS_32_S

# ---- Legacy32 XP (Non-PAE 32-bit Protected Mode, Ring-3 CS=0x1B, Live Resident x87 State) Guest ----
LEGACY32_GUEST_S = r'''
.code32
.text
.globl _start
_start:
    movl $0x00018000, %eax
    movl %eax, 0x00012004
    movl $0x00000010, 0x00012008

    /* Install 32-bit IDT gates at 0x00011000:
     *   vec 0x07 (#NM, DPL=0, 0x8E00): leg32_isr_nm
     *   vec 0x31 (int $0x31 set CR0.TS=1, DPL=3, 0xEE00): leg32_isr_set_ts
     *   vec 0x40 (external IRQ, DPL=0, 0x8E00): leg32_isr_irq */
    movl $leg32_isr_nm, %eax
    movw %ax, 0x00011038
    movw $0x0008, 0x0001103A
    movw $0x8E00, 0x0001103C
    shrl $16, %eax
    movw %ax, 0x0001103E

    movl $leg32_isr_set_ts, %eax
    movw %ax, 0x00011188
    movw $0x0008, 0x0001118A
    movw $0xEE00, 0x0001118C
    shrl $16, %eax
    movw %ax, 0x0001118E

    movl $leg32_isr_irq, %eax
    movw %ax, 0x00011200
    movw $0x0008, 0x00011202
    movw $0x8E00, 0x00011204
    shrl $16, %eax
    movw %ax, 0x00011206

    movw $0x0023, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushl $0x00000023
    pushl $0x00088000
    pushl $0x00003202
    pushl $0x0000001B
    pushl $leg32_user_entry
    iretl

.balign 16
leg32_isr_nm:
    incl 0x00030224
    pushl %eax
    movl 4(%esp), %eax
    movl %eax, 0x00030228
    popl %eax
    clts
    iretl

.balign 16
leg32_isr_set_ts:
    pushl %eax
    movl %cr0, %eax
    orl $8, %eax
    movl %eax, %cr0
    popl %eax
    iretl

.balign 16
leg32_isr_irq:
    incl 0x00030220
    iretl

.balign 16
leg32_user_entry:
    /* Push 3 live resident x87 values onto the x87 stack (d8..d15, w8, w9 in Legacy32!) */
    fninit
    fldl x87_sent0
    fldl x87_sent1
    fldl x87_sent2

    cmpl $0, 0x0003000C
    je .Lleg_normal_dispatch

    /* CR0.TS=1 + live Hardware IRQ stress across Tier-3 Legacy32 MON_FP_RES_X87 & XMM0..7!
     * 1) Preload XMM0..XMM7 sentinels while TS=0, arm live 60us IRQ storm (port 0xF6 = 1), then set CR0.TS=1 (int $0x31).
     * 2) Run NEON-vectorized pure-integer fn_sum_i32_32 AND fn_lzma_mix_32 while CR0.TS=1 under active Lirq interrupts ->
     *    MUST run at full Tier-3 NEON speed in v24..v31 with 0 #NM traps and 0 bytes of XMM0..7 / x87 st(0..2) modified!
     * 3) Trigger exact #NM at sse_leg32_ts1_probe (`movdqu %xmm0, 0x30300`), dump XMM1..7 for bit-exact verification,
     *    then run fn_saxpy_f32_32 + 24 full workload passes under active Lirq storm! */
    movdqu 0x00030400 + 0*16, %xmm0
    movdqu 0x00030400 + 1*16, %xmm1
    movdqu 0x00030400 + 2*16, %xmm2
    movdqu 0x00030400 + 3*16, %xmm3
    movdqu 0x00030400 + 4*16, %xmm4
    movdqu 0x00030400 + 5*16, %xmm5
    movdqu 0x00030400 + 6*16, %xmm6
    movdqu 0x00030400 + 7*16, %xmm7
    movl $1, %eax
    outl %eax, $0xF6          /* Arm live Lirq storm BEFORE CR0.TS=1 pure-int NEON! */
    int $0x31                 /* CR0.TS = 1 */
    movl $0x00040000, %eax
    movl $4096, %edx
    call fn_sum_i32_32
    movl $0x12345678, %eax
    movl $2048, %edx
    call fn_lzma_mix_32
    movl 0x00030224, %edx
    movl %edx, 0x0003022C     /* nm_after_int MUST be 0! */

    int $0x31                 /* ensure CR0.TS = 1 for real SSE trap test */
    movss alpha_pos, %xmm0    /* MUST trap #NM at this exact SSE RIP, CLTS in handler, then load alpha_pos! */
    /* XMM1..XMM7 were NEVER touched by alpha_pos load: dump & verify all 7 XMM1..7 sentinels! */
    movdqu %xmm1, 0x00030500 + 1*16
    movdqu %xmm2, 0x00030500 + 2*16
    movdqu %xmm3, 0x00030500 + 3*16
    movdqu %xmm4, 0x00030500 + 4*16
    movdqu %xmm5, 0x00030500 + 5*16
    movdqu %xmm6, 0x00030500 + 6*16
    movdqu %xmm7, 0x00030500 + 7*16

    int $0x31                 /* set CR0.TS = 1 again -> fn_saxpy_f32_32 MUST trap #NM at loop_saxpy_f32_32! */
    movl $0x00070000, %eax
    movl $0x00050000, %edx
    movl $64, %ecx
    call fn_saxpy_f32_32

    pushl %esi
    movl $24, %esi
.Lleg_irq_stress_loop:
    movl $1, %eax
    outl %eax, $0xF7
    call run_all_32_workloads
    decl %esi
    jnz .Lleg_irq_stress_loop
    popl %esi
    xorl %eax, %eax
    outl %eax, $0xF6
    jmp .Lleg_check_x87

.Lleg_normal_dispatch:
    movl 0x00030004, %eax
    testl %eax, %eax
    jnz .Lleg_pe32_ext
    call run_all_32_workloads
    jmp .Lleg_check_x87

.Lleg_pe32_ext:
    movl $0x00040000, %eax
    movl $4096, %edx
    call *0x00030004
    movl %eax, 0x00030100
    movss alpha_pos, %xmm0
    movl $0x00060000, %eax
    movl $0x00050000, %edx
    movl $4096, %ecx
    call *0x00030008
    movl $0x00060000, %eax
    movl $4096, %edx
    call *0x00030004
    movl %eax, 0x00030104

.Lleg_check_x87:
    /* Pop & store x87 stack in reverse order (st0=sent2, st1=sent1, st2=sent0) + status word! */
    fstpl 0x00030210
    fstpl 0x00030208
    fstpl 0x00030200
    fnstsw %ax
    movzwl %ax, %eax
    movl %eax, 0x00030218

    movl $0xCAFE3232, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.balign 8
x87_sent0: .double 3.141592653589793
x87_sent1: .double -271.8281828459045
x87_sent2: .double 42.625
''' + KERNELS_32_S

# ---- Unified Bare-Metal Runner for WOW64 (--compat), Legacy32 (--legacy32), and 64-bit PE32+ Live Exec ----
MODE_RUNNER_C = r'''
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "engine_api.h"

#define RAM_BYTES (16u * 1024u * 1024u)

typedef struct {
    EngineHandle *engine;
    uint8_t *ram;
    int exited;
    uint32_t exit_val;
    int irq_armed;
    int irq_stop;
    int irq_pending;
    pthread_t irq_thread;
    uint64_t t_start[8];
    uint64_t t_ns[8];
} Harness;

static void init_arrays(uint8_t *ram);

static void *irq_injector(void *arg) {
    Harness *h = (Harness *)arg;
    while (!__atomic_load_n(&h->irq_stop, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&h->irq_armed, __ATOMIC_ACQUIRE)) {
            if (!__atomic_exchange_n(&h->irq_pending, 1, __ATOMIC_ACQ_REL)) {
                engine_set_irq_line(h->engine, true);
                engine_kick(h->engine);
            }
            usleep(60);
        } else {
            usleep(100);
        }
    }
    return NULL;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return ~0U; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xF4) {
        __atomic_store_n(&h->irq_armed, 0, __ATOMIC_RELEASE);
        h->exited = 1;
        h->exit_val = v;
        engine_request_exit(h->engine);
    } else if (p == 0xF6) {
        __atomic_store_n(&h->irq_armed, v != 0 ? 1 : 0, __ATOMIC_RELEASE);
        if (!v) {
            __atomic_store_n(&h->irq_pending, 0, __ATOMIC_RELEASE);
            engine_set_irq_line(h->engine, false);
        }
    } else if (p == 0xF7) {
        if (h->ram) init_arrays(h->ram);
    } else if (p == 0xF5) {
        uint32_t id = v & 0xFFu;
        if (id < 8u) {
            if ((v & 0xF000u) == 0x1000u) h->t_start[id] = mono_ns();
            else if ((v & 0xF000u) == 0x2000u) h->t_ns[id] = mono_ns() - h->t_start[id];
        }
    }
}
static bool cb_rdmsr(void *o, uint32_t m, uint64_t *v) { (void)o; (void)m; *v = 0; return true; }
static bool cb_wrmsr(void *o, uint32_t m, uint64_t v) { (void)o; (void)m; (void)v; return true; }
static void cb_cpuid(void *o, uint32_t l, uint32_t sl, uint32_t out[4]) { (void)o; (void)l; (void)sl; memset(out, 0, 16); }
static int cb_ack(void *o) {
    Harness *h = (Harness *)o;
    if (__atomic_exchange_n(&h->irq_pending, 0, __ATOMIC_ACQ_REL)) {
        engine_set_irq_line(h->engine, false);
        return 0x40;
    }
    return -1;
}
static bool cb_has_irq(void *o) {
    Harness *h = (Harness *)o;
    return __atomic_load_n(&h->irq_pending, __ATOMIC_ACQUIRE) != 0;
}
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
static void w32(uint8_t *r, uint32_t a, uint32_t v) { memcpy(r + a, &v, 4); }
static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }
static uint64_t r64(const uint8_t *r, uint32_t a) { uint64_t v; memcpy(&v, r + a, 8); return v; }

static void init_arrays(uint8_t *ram) {
    uint64_t s = 0x243f6a8885a308d3ULL;
    int32_t *ia = (int32_t *)(ram + 0x00040000u);
    float   *fx = (float   *)(ram + 0x00050000u);
    float   *fy = (float   *)(ram + 0x00060000u);
    for (int i = 0; i < 4096; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        ia[i] = (int32_t)(s >> 32);
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        fx[i] = (float)((int32_t)(s >> 32) & 0x3FFF) * 0.0009765625f;
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        fy[i] = (float)((int32_t)(s >> 32) & 0x3FFF) * 0.00048828125f;
    }
}

int main(int argc, char **argv) {
    /* argv: <mode: wow64|legacy32|pe64> <guest.bin> <bench:0|1> [pe_page.bin pe_load_va fn0_off fn1_off] */
    if (argc < 4) return 64;
    const char *mode = argv[1];
    const char *guest_path = argv[2];
    int bench = atoi(argv[3]);
    int is_leg32 = (strcmp(mode, "legacy32") == 0);
    int is_wow64 = (strcmp(mode, "wow64") == 0);
    int is_pe64  = (strcmp(mode, "pe64") == 0);

    Harness h = {0};
    const char *irq_ts_env = getenv("LC_T3_TEST_IRQ_TS");
    int test_irq_ts = (irq_ts_env && strcmp(irq_ts_env, "1") == 0);
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .kernel_model = true,
        .precise_flags = false,
        .tso = false,
        .tzcnt_lzcnt = true,
        .hybrid = test_irq_ts ? true : false,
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
    h.ram = ram;
    memset(ram, 0, RAM_BYTES);
    init_arrays(ram);
    w32(ram, 0x00030000u, (uint32_t)bench);
    if (test_irq_ts) {
        w32(ram, 0x0003000Cu, 1u);
        for (uint32_t r = 0; r < 8; r++) {
            w64(ram, 0x00030400u + r * 16u,      0xC3C3000013572468ULL ^ ((uint64_t)r << 48));
            w64(ram, 0x00030400u + r * 16u + 8u, 0x3C3C0000FDB97531ULL ^ ((uint64_t)r << 48));
        }
    }

    FILE *f = fopen(guest_path, "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x00100000u, 1, 0x00018000u, f);
    fclose(f);
    if (nr == 0) return 3;

    if (argc >= 8) {
        const char *pe_page = argv[4];
        uint32_t pe_va = (uint32_t)strtoul(argv[5], NULL, 0);
        uint32_t fn0 = (uint32_t)strtoul(argv[6], NULL, 0);
        uint32_t fn1 = (uint32_t)strtoul(argv[7], NULL, 0);
        FILE *pf = fopen(pe_page, "rb");
        if (!pf) return 4;
        size_t pr = fread(ram + pe_va, 1, 4096, pf);
        fclose(pf);
        if (pr == 0) return 5;
        if (is_pe64) {
            w64(ram, 0x00030008u, (uint64_t)(pe_va + fn0));
            w64(ram, 0x00030010u, (uint64_t)(pe_va + fn1));
        } else {
            w32(ram, 0x00030004u, pe_va + fn0);
            w32(ram, 0x00030008u, pe_va + fn1);
        }
    }

    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    EngineX86State st = {0};
    if (is_leg32) {
        gdt[0] = 0;
        gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xC);
        gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);
        gdt[3] = make_desc(0, 0xFFFFFu, 0xFA, 0xC);
        gdt[4] = make_desc(0, 0xFFFFFu, 0xF2, 0xC);
        gdt[5] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);
        w32(ram, 0x00020000u, 0x00021007u);
        for (uint32_t i = 0; i < 512; i++)
            w32(ram, 0x00021000u + i * 4, (i << 12) | 7u);
        st.rip = 0x00100000u;
        st.rflags = 0x002;
        st.cr0 = 0x80010033u;
        st.cr3 = 0x00020000u;
        st.cr4 = (1u << 4) | (1u << 9) | (1u << 10);
        st.gdt_base = 0x00010000u; st.gdt_limit = 0x2Fu;
        st.idt_base = 0x00011000u; st.idt_limit = 0x7FFu;
        st.tss_base = 0x00012000u; st.tss_limit = 0x67u;
        st.tr = 0x28;
        st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
        st.sel[1] = 0x08;
        st.cpl = 0;
        st.compat = 1;
        st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 1;
        st.gpr[4] = 0x00018000u;
    } else {
        gdt[0] = 0;
        gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA);
        gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);
        gdt[3] = 0;
        gdt[4] = make_desc(0, 0xFFFFFu, 0xFA, 0xC); /* 0x23 R3 compat32 */
        gdt[5] = make_desc(0, 0xFFFFFu, 0xF2, 0xC); /* 0x2B R3 data */
        gdt[6] = make_desc(0, 0xFFFFFu, 0xFA, 0xA); /* 0x33 R3 code64 */
        gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);
        gdt[8] = 0;
        w64(ram, 0x00020000u, 0x00021007ULL);
        w64(ram, 0x00021000u, 0x00022007ULL);
        w64(ram, 0x00022000u, 0x00023007ULL);
        for (uint32_t i = 0; i < 512; i++)
            w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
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
        st.compat = 0;
        st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 7;
        st.gpr[4] = 0x00018000ULL;
    }

    engine_set_state(h.engine, &st);
    if (test_irq_ts)
        pthread_create(&h.irq_thread, NULL, irq_injector, &h);
    EngineRunResult rr;
    for (;;) {
        rr = engine_run(h.engine);
        if (test_irq_ts && rr == ENGINE_RUN_FALLBACK) {
            EngineX86State fst = {0};
            engine_get_state(h.engine, &fst);
            /* Only HLT at exit reaches fallback if h.exited was set */
            if (h.exited) { rr = ENGINE_RUN_EXIT; break; }
            fprintf(stderr, "FAIL unexpected fallback at rip=0x%llx\n", (unsigned long long)fst.rip);
            break;
        }
        break;
    }
    if (test_irq_ts) {
        __atomic_store_n(&h.irq_stop, 1, __ATOMIC_RELEASE);
        pthread_join(h.irq_thread, NULL);
    }
    uint32_t want_exit = is_leg32 ? 0xCAFE3232u : (is_wow64 ? 0xCAFE3264u : 0xCAFE6464u);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != want_exit) {
        fprintf(stderr, "FAIL mode=%s rr=%d exit=0x%x want=0x%x err=%s\n",
                mode, rr, h.exit_val, want_exit,
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    if (is_wow64) {
        static const uint64_t want_r[8] = {
            0x08080808CAFEBABEULL, 0x09090909DEADBEEFULL,
            0x10101010AAAABBBBULL, 0x11111111CCCCDDDDULL,
            0x1212121200288000ULL, 0x131313130009FDA0ULL,
            0xFFFFFFFFFFFFFFFFULL, 0x15151515ABCD1234ULL,
        };
        for (int i = 0; i < 8; i++) {
            uint64_t got = r64(ram, 0x00030200u + (uint32_t)i * 8u);
            if (got != want_r[i]) {
                fprintf(stderr, "FAIL wow64 R%d clobbered want=%016llx got=%016llx\n",
                        8 + i, (unsigned long long)want_r[i], (unsigned long long)got);
                return 2;
            }
            uint64_t wlo = ((uint64_t)(8 + i) << 56) | 0x11223344ULL;
            uint64_t whi = ((uint64_t)(8 + i) << 56) | 0x55667788ULL;
            uint64_t glo = r64(ram, 0x00030280u + (uint32_t)i * 16u);
            uint64_t ghi = r64(ram, 0x00030288u + (uint32_t)i * 16u);
            if (glo != wlo || ghi != whi) {
                fprintf(stderr, "FAIL wow64 XMM%d clobbered want=%016llx:%016llx got=%016llx:%016llx\n",
                        8 + i, (unsigned long long)whi, (unsigned long long)wlo,
                        (unsigned long long)ghi, (unsigned long long)glo);
                return 3;
            }
        }
    } else if (is_leg32) {
        double want_x87[3] = { 3.141592653589793, -271.8281828459045, 42.625 };
        for (int i = 0; i < 3; i++) {
            uint64_t wbits = 0; memcpy(&wbits, &want_x87[i], 8);
            uint64_t gbits = r64(ram, 0x00030200u + (uint32_t)i * 8u);
            if (gbits != wbits) {
                fprintf(stderr, "FAIL legacy32 resident x87[%d] clobbered want=%016llx got=%016llx\n",
                        i, (unsigned long long)wbits, (unsigned long long)gbits);
                return 4;
            }
        }
        if (test_irq_ts) {
            uint32_t irq_cnt = r32(ram, 0x00030220u);
            uint32_t nm_tot  = r32(ram, 0x00030224u);
            uint32_t nm_eip  = r32(ram, 0x00030228u);
            uint32_t nm_int  = r32(ram, 0x0003022Cu);
            if (memcmp(ram + 0x00030400u + 16u, ram + 0x00030500u + 16u, 7u * 16u) != 0) {
                fprintf(stderr, "FAIL legacy32 XMM1..7 clobbered by CR0.TS=1 Tier-3 NEON + Lirq!\n");
                return 6;
            }
            if (nm_int != 0u || nm_tot != 2u || irq_cnt == 0u) {
                fprintf(stderr, "FAIL legacy32 IRQ/CR0.TS check: irq_cnt=%u nm_after_int=%u (want 0) nm_tot=%u (want 2) nm_eip=0x%x\n",
                        irq_cnt, nm_int, nm_tot, nm_eip);
                return 5;
            }
            fprintf(stderr, "[leg32-irq-ts] irq_cnt=%u nm_after_int=%u nm_tot=%u nm_eip=0x%08x\n",
                    irq_cnt, nm_int, nm_tot, nm_eip);
        }
    }

    if (is_pe64) {
        printf("RESULTS %016llx %016llx\n",
               (unsigned long long)r64(ram, 0x00030100u),
               (unsigned long long)r64(ram, 0x00030108u));
    } else {
        printf("RESULTS %08x %08x %08x %08x\n",
               r32(ram, 0x00030100u), r32(ram, 0x00030104u),
               r32(ram, 0x00030108u), r32(ram, 0x0003010Cu));
    }
    if (bench) {
        printf("BENCH sum_i32_32 %.3f\n", (double)h.t_ns[0] / 1e6);
        printf("BENCH lzma_mix_32 %.3f\n", (double)h.t_ns[1] / 1e6);
        printf("BENCH saxpy_f32_32 %.3f\n", (double)h.t_ns[2] / 1e6);
    }
    engine_destroy(h.engine);
    return 0;
}
'''

AVX_GUARD_GUEST_S = r'''
.code64
.globl _start
_start:
    cli
    lgdt gdt_desc(%rip)
    lidt idt_desc(%rip)

    movq $0x00011000, %rdi
    /* #UD (vector 6, DPL=0) */
    leaq ud_handler(%rip), %rax
    movw %ax, 6*16(%rdi)
    movw $0x0008, 6*16+2(%rdi)
    movb $0, 6*16+4(%rdi)
    movb $0x8E, 6*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 6*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 6*16+8(%rdi)
    movl $0, 6*16+12(%rdi)

    /* #NM (vector 7, DPL=0) */
    leaq nm_handler(%rip), %rax
    movw %ax, 7*16(%rdi)
    movw $0x0008, 7*16+2(%rdi)
    movb $0, 7*16+4(%rdi)
    movb $0x8E, 7*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 7*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 7*16+8(%rdi)
    movl $0, 7*16+12(%rdi)

    /* #PF (vector 14, DPL=0) */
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

    /* int $0x31 -> CR0.TS = 1 */
    leaq gate_set_ts(%rip), %rax
    movw %ax, 0x31*16(%rdi); movw $0x0008, 0x31*16+2(%rdi); movb $0, 0x31*16+4(%rdi); movb $0xEE, 0x31*16+5(%rdi)
    shrq $16, %rax; movw %ax, 0x31*16+6(%rdi); shrq $16, %rax; movl %eax, 0x31*16+8(%rdi); movl $0, 0x31*16+12(%rdi)

    /* int $0x32 -> CR4.OSXSAVE = 0 */
    leaq gate_clr_osxs(%rip), %rax
    movw %ax, 0x32*16(%rdi); movw $0x0008, 0x32*16+2(%rdi); movb $0, 0x32*16+4(%rdi); movb $0xEE, 0x32*16+5(%rdi)
    shrq $16, %rax; movw %ax, 0x32*16+6(%rdi); shrq $16, %rax; movl %eax, 0x32*16+8(%rdi); movl $0, 0x32*16+12(%rdi)

    /* int $0x33 -> XCR0.AVX = 0 (XCR0 = 1) */
    leaq gate_clr_xcr0_avx(%rip), %rax
    movw %ax, 0x33*16(%rdi); movw $0x0008, 0x33*16+2(%rdi); movb $0, 0x33*16+4(%rdi); movb $0xEE, 0x33*16+5(%rdi)
    shrq $16, %rax; movw %ax, 0x33*16+6(%rdi); shrq $16, %rax; movl %eax, 0x33*16+8(%rdi); movl $0, 0x33*16+12(%rdi)

    movq $0x0007F000, 0x00012004
    movw $0x2B, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %fs; movw %ax, %gs
    pushq $0x2B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x33
    leaq user64_avx(%rip), %rax
    pushq %rax
    iretq

.balign 16
pf_handler:
    pushq %rax
    pushq %rbx
    movq %cr2, %rax
    andq $~0xFFF, %rax
    cmpq $0x00090000, %rax
    je .Lpf_ok
    movl $14, 0x00034000
    movq %cr2, %rbx; movq %rbx, 0x00034008
    movq 24(%rsp), %rbx; movq %rbx, 0x00034010
    movl $0xBAD00002, %eax
    outl %eax, $0xF4
1:  hlt; jmp 1b

.Lpf_ok:
    incl 0x00034020
    movq %cr2, %rbx; movq %rbx, 0x00034028
    movq %rdi, 0x00034030
    movq %rcx, 0x00034038
    movq 24(%rsp), %rbx; movq %rbx, 0x00034040
    /* Map 0x00090000 and initialize with deterministic floats */
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    pushq %rcx
    movq $0x00090000, %rbx
    movl $1024, %ecx
    movl $0x3f800000, %eax
.Lfill90:
    movl %eax, (%rbx)
    addl $0x00010000, %eax
    addq $4, %rbx
    decl %ecx
    jnz .Lfill90
    popq %rcx
    popq %rbx
    popq %rax
    addq $8, %rsp
    iretq

.balign 16
nm_handler:
    pushq %rax
    incl 0x00034050
    movq 8(%rsp), %rax
    movq %rax, 0x00034058
    clts
    popq %rax
    iretq

.balign 16
ud_handler:
    pushq %rax
    pushq %rcx
    pushq %rdx
.Lpf_bad_end:
    movq %cr4, %rax
    testq $(1<<18), %rax
    jnz .Lud_chk_xcr0
    /* CR4.OSXSAVE was 0: record and re-enable CR4.OSXSAVE */
    incl 0x00034060
    movq 24(%rsp), %rdx
    movq %rdx, 0x00034068
    orq $(1<<18), %rax
    movq %rax, %cr4
    jmp .Lud_ret
.Lud_chk_xcr0:
    incl 0x00034070
    movq 24(%rsp), %rdx
    movq %rdx, 0x00034078
    movl $0xCAFE7302, %eax
    outl %eax, $0xF4
.Lud_ret:
    popq %rdx
    popq %rcx
    popq %rax
    iretq

.balign 16
gate_set_ts:
    pushq %rax; movq %cr0, %rax; orq $8, %rax; movq %rax, %cr0; popq %rax; iretq

.balign 16
gate_clr_osxs:
    pushq %rax; movq %cr4, %rax; andq $~(1<<18), %rax; movq %rax, %cr4; popq %rax; iretq

.balign 16
gate_clr_xcr0_avx:
    pushq %rax
    movl $0xCAFE7301, %eax
    outl %eax, $0xF4
    popq %rax
    iretq

.balign 16
user64_avx:
    /* Populate page 0x0008F000 with deterministic floats */
    movq $0x0008F000, %rdi
    movl $1024, %ecx
    movl $0x3f000000, %eax
.Lfill8f:
    movl %eax, (%rdi)
    addl $0x00010000, %eax
    addq $4, %rdi
    decl %ecx
    jnz .Lfill8f

    /* CRITICAL: First initialize XMM1/XMM2/XMM8 using legacy SSE ONLY so avx_active==0
     * upon entering Tier-3 YMM256 avx_pure_loop! Exercises SVC_AVX_MODE(x16=1) directly! */
    movdqu f32_a(%rip), %xmm1
    movdqu f32_b(%rip), %xmm2
    pxor %xmm8, %xmm8
    movq $8, %rcx
    call avx_pure_fn

    /* Mid-256-bit vmovups page-crossing #PF test (RDI=0x0008FFDF, stride=32, RCX=4):
     * Iter 0 reads [0x8FFDF..0x8FFFE]; Iter 1 reads [0x8FFFF..0x9001E] crossing 0x90000 on byte 1! */
    vmovups f32_ymm(%rip), %ymm1
    vmovups f32_ymm(%rip), %ymm2
    vmovups f32_ymm(%rip), %ymm3
    vmovups f32_ymm(%rip), %ymm9
    movq $0x0008FFDF, %rdi
    movq $4, %rcx
    call avx_pf_fn
    vmovdqu %ymm1, 0x00034080
    vmovdqu %ymm9, 0x000340C0

    /* Trap test 1: CR0.TS=1 -> #NM at avx_pure_loop (preserve all 256 bits of ymm8 across #NM) */
    int $0x31
    movq $4, %rcx
    call avx_pure_fn
    vmovdqu %ymm8, 0x000340E0

    /* Clear upper YMM before OSXSAVE/XCR0 disable tests (architectural clean boundary) */
    vzeroupper

    /* Trap test 2: CR4.OSXSAVE=0 -> #UD at avx_pure_loop */
    int $0x32
    movq $4, %rcx
    call avx_pure_fn

    /* Trap test 3: XCR0.AVX=0 -> #UD at avx_pure_loop */
    int $0x33
    movq $4, %rcx
    call avx_pure_fn

    vmovdqu %ymm8, 0x000340A0
    vpxor %ymm0, %ymm0, %ymm0
    vpaddd 0x000340E0, %ymm0, %ymm0
    vmovdqu %ymm0, 0x000340E0
    vzeroupper
    movl $0xCAFE7300, %eax
    outl %eax, $0xF4
1:  hlt; jmp 1b

.balign 16
avx_pure_fn:
.balign 16
.globl avx_pure_loop
avx_pure_loop:
    vfmadd231ps %ymm2, %ymm1, %ymm8
    vaddps %ymm2, %ymm1, %ymm1
    decq %rcx
    jnz avx_pure_loop
    ret

.balign 16
avx_pf_fn:
.balign 16
.globl avx_pf_loop
avx_pf_loop:
    vmovups (%rdi), %ymm0
    vfmadd231ps %ymm2, %ymm0, %ymm1
    vfmadd231ps %ymm3, %ymm0, %ymm9
    addq $32, %rdi
    decq %rcx
    jnz avx_pf_loop
    ret

.balign 32
f32_a:   .float 1.25, -0.5, 2.0, 0.75
f32_b:   .float 0.5, 1.5, -0.25, 3.0
f32_ymm: .float 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0
gdt_desc: .word 0x47; .quad 0x00010000
idt_desc: .word 0x7FF; .quad 0x00011000
'''

# ---- Bare-metal Ring-3 64-bit host guest to execute an ASLR-relocated PE32+ .text page live ----
PE_HOST64_S = r'''
.code64
.text
.globl _start
_start:
    movq $0x00018000, %rax
    movq %rax, 0x00012004
    movw $0x002B, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushq $0x0000002B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x00000033
    leaq pe64_user_main(%rip), %rax
    pushq %rax
    iretq

.balign 16
pe64_user_main:
    /* Call PE32+ fn0: sum_i32(rdi=0x40000, rcx=4096) -> rax */
    movq $0x00040000, %rdi
    movq $4096, %rcx
    movq 0x00030008, %r11
    call *%r11
    movq %rax, 0x00030100

    /* Call PE32+ fn1: crc_mix(rax=0xCAFEBABE12345678, rcx=4096) -> rax */
    movabsq $0xCAFEBABE12345678, %rax
    movq $4096, %rcx
    movq 0x00030010, %r11
    call *%r11
    movq %rax, 0x00030108

    movl $0xCAFE6464, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b
'''

# ---- PE32 (.text page 0 clean + page 1 relocated) and PE32+ (.text page 0 clean + page 1 relocated) payloads ----
PE32_TEXT_S = r'''
.code32
.text
/* Page 0 (offset 0x0000..0x0FFF): CLEAN hot loops (zero base relocations!) */
.globl pe32_fn_sum
pe32_fn_sum:
    pushl %esi
    movl %eax, %esi
    movl %edx, %ecx
    xorl %eax, %eax
    testl %ecx, %ecx
    jz 2f
.balign 16
.globl pe32_loop_sum
pe32_loop_sum:
    addl (%esi), %eax
    addl $4, %esi
    decl %ecx
    jnz pe32_loop_sum
2:
    popl %esi
    ret

.balign 16
.globl pe32_fn_saxpy
pe32_fn_saxpy:
    pushl %esi
    pushl %edi
    movl %edx, %esi
    movl %eax, %edi
    testl %ecx, %ecx
    jz 2f
.balign 16
.globl pe32_loop_saxpy
pe32_loop_saxpy:
    movss (%esi), %xmm1
    mulss %xmm0, %xmm1
    addss (%edi), %xmm1
    movss %xmm1, (%edi)
    addl $4, %esi
    addl $4, %edi
    decl %ecx
    jnz pe32_loop_saxpy
2:
    popl %edi
    popl %esi
    ret

/* Page 1 (offset 0x1000..0x1FFF): Same-page relocation coexistence!
 * pe32_reloc_loop contains a HIGHLOW-relocated 32-bit immediate (`addl $imm32, %eax` at +0x1001),
 * while pe32_samepage_clean_loop at +0x1040 on the EXACT same 4KB page has ZERO reloc overlap. */
.org 0x1000
.globl pe32_reloc_loop
pe32_reloc_loop:
    addl $0x12345678, %eax
    roll $3, %eax
    xorl $0x9E3779B9, %eax
    decl %ecx
    jnz pe32_reloc_loop
    ret

.org 0x1040
.globl pe32_samepage_clean_loop
pe32_samepage_clean_loop:
    addl (%edi), %eax
    addl $4, %edi
    decl %ecx
    jnz pe32_samepage_clean_loop
    ret
'''

PE64_TEXT_S = r'''
.code64
.text
/* Page 0 (offset 0x0000..0x0FFF): CLEAN 64-bit hot loops (zero base relocations!) */
.globl pe64_fn_sum
pe64_fn_sum:
    xorl %eax, %eax
    testq %rcx, %rcx
    jz 2f
.balign 16
.globl pe64_loop_sum
pe64_loop_sum:
    addl (%rdi), %eax
    addq $4, %rdi
    decq %rcx
    jnz pe64_loop_sum
2:
    ret

.balign 16
.globl pe64_fn_crc
pe64_fn_crc:
    movq %rax, %rdx
    xorq $0x1E3779B9, %rdx
    testq %rcx, %rcx
    jz 2f
.balign 16
.globl pe64_loop_crc
pe64_loop_crc:
    movq %rdx, %r8
    shrq $1, %rdx
    testq $1, %r8
    jz 1f
    xorq $0x5A5A5A5A, %rdx
1:
    rolq $7, %rax
    addq %rdx, %rax
    imulq $0x2545F491, %rax, %rax
    decq %rcx
    jnz pe64_loop_crc
2:
    xorq %rdx, %rax
    ret

/* Page 1 (offset 0x1000..0x1FFF): Same-page relocation coexistence!
 * pe64_reloc_loop contains a DIR64-relocated 64-bit immediate (`movabsq $imm64, %rdx` at +0x1002),
 * while pe64_samepage_clean_loop at +0x1040 on the EXACT same 4KB page has ZERO reloc overlap. */
.org 0x1000
.globl pe64_reloc_loop
pe64_reloc_loop:
    movabsq $0x0000000140001000, %rdx
    addq %rdx, %rax
    rolq $5, %rax
    xorq $0x13579BDF, %rax
    decq %rcx
    jnz pe64_reloc_loop
    ret

.org 0x1040
.globl pe64_samepage_clean_loop
pe64_samepage_clean_loop:
    addl (%rdi), %eax
    addq $4, %rdi
    decq %rcx
    jnz pe64_samepage_clean_loop
    ret
'''


def build_minimal_pe(
    out_path: Path,
    is_pe64: bool,
    image_base: int,
    text_bytes: bytes,
    reloc_page_rva: int | None = None,
    reloc_offset_in_page: int = 0,
    dynamic_base: bool = True,
) -> None:
    """Construct a valid minimal Windows PE32 (0x10B) or PE32+ (0x20B) binary with .text and optional .reloc."""
    sect_align = 0x1000
    file_align = 0x200
    text_rva = 0x1000
    text_vsize = max(len(text_bytes), 1)
    text_raw = text_bytes + b"\x00" * ((file_align - (len(text_bytes) % file_align)) % file_align)
    if len(text_raw) == 0:
        text_raw = b"\x00" * file_align

    has_reloc = reloc_page_rva is not None
    reloc_raw = b""
    reloc_vsize = 0
    reloc_rva = ((text_rva + text_vsize + sect_align - 1) // sect_align) * sect_align
    if has_reloc:
        reloc_type = 10 if is_pe64 else 3  # IMAGE_REL_BASED_DIR64 / IMAGE_REL_BASED_HIGHLOW
        entry = ((reloc_type & 0xF) << 12) | (reloc_offset_in_page & 0xFFF)
        block = struct.pack("<IIHH", reloc_page_rva, 12, entry, 0)
        reloc_vsize = len(block)
        reloc_raw = block + b"\x00" * ((file_align - (len(block) % file_align)) % file_align)

    num_sections = 2 if has_reloc else 1
    size_of_headers = file_align
    text_ptr = size_of_headers
    reloc_ptr = text_ptr + len(text_raw)
    size_of_image = reloc_rva + (sect_align if has_reloc else 0)
    dll_chars = 0x0040 if dynamic_base else 0x0000

    # DOS header (0x80 bytes, e_lfanew = 0x80)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # COFF FileHeader
    machine = 0x8664 if is_pe64 else 0x014C
    opt_size = 240 if is_pe64 else 224
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", machine, num_sections, 0, 0, 0, opt_size, 0x0022)

    # OptionalHeader (PE32 or PE32+) with 16 data directories
    opt = bytearray(opt_size)
    if is_pe64:
        struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", opt, 0,
                         0x020B, 14, 0, len(text_raw), 0, 0, text_rva, text_rva,
                         image_base, sect_align, file_align,
                         6, 0, 0, 0, 6, 0, 0, size_of_image, size_of_headers, 0,
                         3, dll_chars, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        dd_off = 112
    else:
        struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", opt, 0,
                         0x010B, 14, 0, len(text_raw), 0, 0, text_rva, text_rva, 0,
                         image_base & 0xFFFFFFFF, sect_align, file_align,
                         5, 1, 0, 0, 5, 1, 0, size_of_image, size_of_headers, 0,
                         3, dll_chars, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        dd_off = 96

    if has_reloc:
        struct.pack_into("<II", opt, dd_off + 5 * 8, reloc_rva, reloc_vsize)

    # Section Headers
    sh_text = struct.pack("<8sIIIIIIHHI", b".text\0\0\0", text_vsize, text_rva,
                          len(text_raw), text_ptr, 0, 0, 0, 0, 0x60000020)
    sh_reloc = b""
    if has_reloc:
        sh_reloc = struct.pack("<8sIIIIIIHHI", b".reloc\0\0", reloc_vsize, reloc_rva,
                               len(reloc_raw), reloc_ptr, 0, 0, 0, 0, 0x42000040)

    hdrs = bytes(dos) + coff + bytes(opt) + sh_text + sh_reloc
    assert len(hdrs) <= size_of_headers
    hdrs += b"\x00" * (size_of_headers - len(hdrs))
    out_path.write_bytes(hdrs + text_raw + reloc_raw)


def run_flat(cmd: list[str], extra_env: dict[str, str], label: str) -> tuple[str, dict[str, float], str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("LC_HVDBT") or k.startswith("ENGINE_"):
            env.pop(k)
    if "rosetta" in label:
        env["ROSETTA_ADVERTISE_AVX"] = "1"
    env.update(extra_env)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        sys.stderr.write(f"FAIL [{label}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n")
        raise SystemExit(1)
    chk = next((l for l in res.stdout.splitlines() if l.startswith("CHECKSUMS ")), "")
    if not chk:
        sys.stderr.write(f"FAIL [{label}] missing CHECKSUMS\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n")
        raise SystemExit(1)
    benches: dict[str, float] = {}
    for l in res.stdout.splitlines():
        if l.startswith("BENCH "):
            parts = l.split()
            benches[parts[1]] = float(parts[2])
    return chk, benches, res.stderr


def main() -> int:
    ap = argparse.ArgumentParser(description="Phase 4 Tier-3 LLVM 23 E2E Verification & Benchmarks")
    ap.add_argument("--runs", type=int, default=5, help="Benchmark repetitions (median of N)")
    ap.add_argument("--no-bench", action="store_true", help="Skip timing benchmarks (correctness + #PF only)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    hv = here.parent
    tier3_opt = hv / "Tier3LLVM/hvdbt-tier3-opt"
    images = hv / ".build/images"
    engine_run = hv / ".build/release/engine-run"
    flatrun = images / "flatrun"
    flatlibc_o = images / "flatlibc.o"
    lib_engine = hv / ".build/release/libEngine.a"

    for p in (tier3_opt, engine_run, flatrun, flatlibc_o, lib_engine):
        if not p.is_file():
            sys.exit(f"missing artifact {p}; run build.sh release first")

    # Ensure t3_lift and t3_aot_inject are freshly built
    subprocess.run(["make", "-C", str(hv / "Tier3LLVM")], check=True)

    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib/swift/macosx"

    with tempfile.TemporaryDirectory(prefix="hvdbt-tier3-test-") as td:
        work = Path(td)
        bench_c = work / "tier3_bench.c"
        bench_o = work / "tier3_bench.o"
        bench_img = work / "tier3_bench_img"
        tier3_aot = work / "tier3_llvm.aot"
        bench_c.write_text(FLAT_TIER3_C)

        cflags = [
            "-target", "x86_64-apple-macos10.9", "-march=x86-64", "-mavx2", "-mfma", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-mno-red-zone",
            "-I", str(here / "x86"), "-Wno-incompatible-library-redeclaration", "-Wno-format",
        ]
        subprocess.run(["clang", *cflags, "-c", str(bench_c), "-o", str(bench_o)], check=True)
        subprocess.run([
            "ld", "-arch", "x86_64", "-preload", "-e", "_flat_start", "-no_uuid", "-pagezero_size", "0",
            "-segaddr", "__TEXT", "0x100000000000", "-segaddr", "__DATA", "0x100010000000",
            "-o", str(bench_img), str(bench_o), str(flatlibc_o),
        ], check=True)

        # ---- 1. Run Offline Tier-3 LLVM 23 Optimizer on ALL 14 kernels (6 baseline + 5 M1 AVX2/FMA/VEX128 + 3 M2 multi-BB) ----
        target_syms = ",".join([
            "_kern_poly_crc_hash",
            "_kern_dot_f64_scalar",
            "_kern_saxpy_f32_scalar",
            "_kern_sum_i32_stride",
            "_kern_diamond_cmov_mix",
            "_kern_flag_exact_mix",
            "_kern_avx2_fma_dot",
            "_kern_avx2_sgemm_4x4",
            "_kern_avx2_f64_alu_vec",
            "_kern_avx2_i32_mix",
            "_kern_vex128_sse_loop",
            "_kern_diamond_null_guard",
            "_kern_lzma_branchy_loop",
            "_kern_multi_exit_big_loop",
        ])
        opt_cmd = [
            str(tier3_opt),
            "--image", str(bench_img),
            "--syms", target_syms,
            "--out", str(tier3_aot),
            "--mcpu", "apple-m4",
            "--work-dir", str(work / "ir"),
        ]
        if args.verbose:
            opt_cmd.append("-v")
        opt_res = subprocess.run(opt_cmd, capture_output=True, text=True)
        if opt_res.returncode != 0:
            raise RuntimeError(f"hvdbt-tier3-opt failed ({opt_res.returncode}):\nSTDOUT:\n{opt_res.stdout}\nSTDERR:\n{opt_res.stderr}")
        print("=== Tier-3 LLVM 23 Offline Compilation Summary ===")
        for line in opt_res.stderr.splitlines():
            if line.startswith("[t3_"):
                print(" ", line)

        # Verify LLVM 23 actually auto-vectorized our scalar SSE/int loops AND lifted 256-bit YMM vectors!
        assert "fmla.2d" in opt_res.stderr, f"Expected NEON fmla.2d SLP vectorization:\n{opt_res.stderr}"
        assert "fmla.4s" in opt_res.stderr, f"Expected NEON fmla.4s LoopVectorize:\n{opt_res.stderr}"
        assert "add.4s" in opt_res.stderr, f"Expected NEON add.4s LoopVectorize:\n{opt_res.stderr}"
        assert "csel" in opt_res.stderr, f"Expected branchless csel if-conversion:\n{opt_res.stderr}"
        all_ll = "\n".join(p.read_text() for p in sorted((work / "ir").glob("*.ll")))
        assert "<8 x float>" in all_ll, "Expected <8 x float> 256-bit YMM IR vector type"
        assert "<4 x double>" in all_ll, "Expected <4 x double> 256-bit YMM IR vector type"
        assert "<8 x i32>" in all_ll, "Expected <8 x i32> 256-bit YMM IR vector type"
        assert "define { i64, i64 } @t3_loop(" in all_ll, "Expected <=16B {i64, i64} register-passing signature"
        assert "sret" not in all_ll, "M3 IR MUST NOT use stack sret!"
        sgemm_t3 = json.loads(next((work / "ir").glob("*avx2_sgemm_4x4*.t3bin.json")).read_text())
        assert sgemm_t3["stats"].get("hoisted_save_restore") and len(sgemm_t3["stats"].get("reg_args", [])) >= 3 and len(sgemm_t3["stats"].get("vec_args", [])) == 8, (
            f"Expected direct register-passing args in avx2_sgemm_4x4 stats: {sgemm_t3['stats']}"
        )
        sgemm_o = next((work / "ir").glob("*avx2_sgemm_4x4*.o"))
        sgemm_dis = subprocess.check_output(["xcrun", "objdump", "-d", str(sgemm_o)], text=True)
        assert (not re.search(r"\b(?:str|stp)\b[^\n]*\[x8\b", sgemm_dis)) or bool(
            re.search(r"\b(?:sub|add|mov)\s+x8,", sgemm_dis)
        ), (
            f"Unexpected stack sret [x8] store in avx2_sgemm_4x4:\n{sgemm_dis}"
        )
        f64_ll = next((work / "ir").glob("*avx2_f64_alu_vec*.ll")).read_text()
        assert "llvm.fma.v4f64" in f64_ll, f"Expected llvm.fma.v4f64 in avx2_f64_alu_vec IR"
        f64_o = next((work / "ir").glob("*avx2_f64_alu_vec*.o"))
        f64_dis = subprocess.check_output(["xcrun", "objdump", "-d", str(f64_o)], text=True)
        assert "fmla.2d" in f64_dis, f"Expected fmla.2d in avx2_f64_alu_vec disasm:\n{f64_dis}"
        dot_o = next((work / "ir").glob("*avx2_fma_dot*.o"))
        dot_dis = subprocess.check_output(["xcrun", "objdump", "-d", str(dot_o)], text=True)
        assert "fmla.4s" in dot_dis, f"Expected fmla.4s in avx2_fma_dot disasm:\n{dot_dis}"
        vex_meta = json.loads(next((work / "ir").glob("*vex128_sse_loop*.meta.json")).read_text())
        assert vex_meta.get("ymm256_write_mask", -1) == 0 and (vex_meta.get("vex128_xmm_write_mask", 0) & 0x9) == 0x9 and (vex_meta.get("xmm_write_mask", 0) & 0x2), (
            f"Unexpected VEX128 vs SSE masks in vex128_sse_loop meta: {vex_meta}"
        )
        # Verify M2 multi-BB metadata & strict-dominance non-speculation on diamond_null_guard / lzma / multi_exit_big_loop
        dnull_meta = json.loads(next((work / "ir").glob("*diamond_null_guard*.meta.json")).read_text())
        assert not dnull_meta["single_bb"] and not dnull_meta["has_inner_backedge"] and (dnull_meta.get("deopt_ro", False) or (dnull_meta["chunk_ok"] and dnull_meta.get("guarded_mem_ok", False))), (
            f"Unexpected diamond_null_guard meta: {dnull_meta}"
        )
        dnull_opt = next((work / "ir").glob("*diamond_null_guard*.opt.ll")).read_text()
        assert not any(
            ("dereferenceable" in ln or "nonnull" in ln)
            for ln in dnull_opt.splitlines()
            if "load " in ln
        ), f"M2 guest load MUST NOT fabricate dereferenceable/nonnull:\n{dnull_opt}"
        # Ensure conditional 32-bit pointer deref `load i32` in diamond_null_guard is NEVER in entry/bb_0/header!
        dnull_blocks: dict[str, str] = {}
        cur_lbl = "_pre"
        for ln in dnull_opt.splitlines():
            if re.match(r"^[A-Za-z0-9_.$]+:", ln):
                cur_lbl = ln.split(":", 1)[0]
                dnull_blocks[cur_lbl] = ""
            elif cur_lbl in dnull_blocks:
                dnull_blocks[cur_lbl] += ln + "\n"
        load32_bbs = [lbl for lbl, body in dnull_blocks.items() if re.search(r"load\s+(?:volatile\s+)?i32\b", body)]
        assert load32_bbs and all(lbl not in ("entry", "bb_0") for lbl in load32_bbs), (
            f"Conditional `load i32` speculated into entry/bb_0! BBs={load32_bbs}\n{dnull_opt}"
        )
        big_meta = json.loads(next((work / "ir").glob("*multi_exit_big_loop*.meta.json")).read_text())
        big_t3 = json.loads(next((work / "ir").glob("*multi_exit_big_loop*.t3bin.json")).read_text())
        assert big_t3["stats"]["x86_insns"] >= 320 and len(big_meta["exits"]) >= 3 and not big_meta["has_inner_backedge"], (
            f"Expected >=320 insns & >=3 exits in multi_exit_big_loop meta/t3bin: meta={big_meta} stats={big_t3['stats']}"
        )

        # ---- 2. Correctness Verification: Rosetta 2 vs Tier-2 vs Tier-3 LLVM AOT (0-ms cold start!) ----
        ro_chk, _, _ = run_flat(["arch", "-x86_64", str(flatrun), str(bench_img), "0"], {}, "rosetta")
        t2_chk, _, t2_err = run_flat(
            [str(engine_run), str(bench_img), "0"],
            {"ENGINE_FAST_FLAGS": "1", "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_T2_STATS": "1", "LC_HVDBT_NO_AOT": "1"},
            "hvdbt-tier2",
        )
        # CRITICAL: Run Tier-3 AOT WITHOUT LC_HVDBT_T2_EAGER! Proves 0-ms cold-start AOT attach!
        t3_chk, _, t3_err = run_flat(
            [str(engine_run), str(bench_img), "0"],
            {"ENGINE_FAST_FLAGS": "1", "ENGINE_STATS": "1", "LC_HVDBT_AOT_CACHE": str(tier3_aot), "LC_HVDBT_T2_STATS": "1"},
            "hvdbt-tier3-aot",
        )

        if t2_chk != ro_chk:
            sys.stderr.write(f"FAIL [tier2] mismatch vs Rosetta!\nRosetta: {ro_chk}\nTier-2:  {t2_chk}\n")
            return 1
        if t3_chk != ro_chk:
            sys.stderr.write(f"FAIL [tier3-llvm] mismatch vs Rosetta!\nRosetta: {ro_chk}\nTier-3:  {t3_chk}\n{t3_err}\n")
            return 1

        # Verify ALL 6 Tier-3 LLVM blocks attached directly via AOT (5 T2 aot_direct + 1 T1 multi-block JMP diamond, compiled=0!)
        t3_summary = next((l for l in t3_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
        t3_aot_st = parse_aot_summary(t3_err)
        m_aotd = re.search(r"aot_direct=(\d+)", t3_summary)
        m_comp = re.search(r"compiled=(\d+)", t3_summary)
        aot_direct = int(m_aotd.group(1)) if m_aotd else 0
        compiled = int(m_comp.group(1)) if m_comp else -1
        if aot_direct < 10 or not (0 <= compiled <= 2) or t3_aot_st.get("loaded_t3", 0) < 14 or t3_aot_st.get("hits_t3", 0) < 14:
            sys.stderr.write(f"FAIL [tier3-aot] expected aot_direct>=10, compiled<=2, loaded_t3>=14, hits_t3>=14, got:\n{t3_err}\n")
            return 1

        print(f"PASS [correctness]: 100% Rosetta 2 bit-for-bit match on ALL 14 kernels (M1 AVX2/FMA/VEX128 + M2 multi-BB NULL-guard/LZMA/360-insn 3-exit) + edges(0..1000) + flags + alias + XMM sentinels!")
        print(f"  Checksums: {t3_chk}")
        print(f"  Tier-3 AOT telemetry (NO T2_EAGER): loaded_t3={t3_aot_st['loaded_t3']} hits_t3={t3_aot_st['hits_t3']} aot_direct={aot_direct} compiled={compiled}")

        # ---- 2b. Existing-Cache Merge Verification (--seed into real engine-run .aot) ----
        seed_aot = work / "seed_t2.aot"
        merged_aot = work / "merged_t3.aot"
        t3_inject_bin = hv / ".build/tier3/t3_aot_inject"
        seed_chk, _, _ = run_flat(
            [str(engine_run), str(bench_img), "0"],
            {"ENGINE_FAST_FLAGS": "1", "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_AOT_CACHE": str(seed_aot)},
            "hvdbt-seed-gen",
        )
        assert seed_chk == ro_chk and seed_aot.is_file(), "failed to generate seed .aot from engine-run"
        merge_res = subprocess.run([
            str(tier3_opt), "--image", str(bench_img), "--syms", target_syms,
            "--seed", str(seed_aot), "--out", str(merged_aot), "--mcpu", "apple-m4",
        ], capture_output=True, text=True, check=True)
        m_rep = re.search(r"replaced=(\d+)", merge_res.stderr)
        m_car = re.search(r"carried=(\d+)", merge_res.stderr)
        replaced = int(m_rep.group(1)) if m_rep else 0
        carried = int(m_car.group(1)) if m_car else 0
        if replaced < 5 or carried < 1:
            sys.stderr.write(f"FAIL [seed-merge] expected replaced>=5 and carried>=1, got:\n{merge_res.stderr}\n")
            return 1
        insp = subprocess.run([str(t3_inject_bin), "--inspect", str(merged_aot)], capture_output=True, text=True, check=True)
        m_t3c = re.search(r"t3_entry_count=(\d+)", insp.stdout)
        assert m_t3c and int(m_t3c.group(1)) >= 6 and "[T3/" in insp.stdout, f"unexpected --inspect output:\n{insp.stdout}"
        merged_chk, _, merged_err = run_flat(
            [str(engine_run), str(bench_img), "0"],
            {"ENGINE_FAST_FLAGS": "1", "LC_HVDBT_AOT_CACHE": str(merged_aot), "LC_HVDBT_T2_STATS": "1"},
            "hvdbt-merged-aot",
        )
        m_sum = next((l for l in merged_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
        m_aot_st = parse_aot_summary(merged_err)
        mm_aotd = re.search(r"aot_direct=(\d+)", m_sum)
        mm_comp = re.search(r"compiled=(\d+)", m_sum)
        if (merged_chk != ro_chk or (int(mm_aotd.group(1)) if mm_aotd else 0) < 10 or
                not (0 <= (int(mm_comp.group(1)) if mm_comp else -1) <= 2) or m_aot_st.get("hits_t3", 0) < 11):
            sys.stderr.write(f"FAIL [seed-merge-run] mismatch or compile fallback:\n{merged_chk}\n{merged_err}\n")
            return 1
        print(f"PASS [seed-merge]: Replaced {replaced} T2 blocks & carried {carried} T1 blocks in HVDBTAOT v2 (loaded_t3={m_aot_st['loaded_t3']} hits_t3={m_aot_st['hits_t3']})")

        # ---- 2c. AOT_PRIO_TIER3 Persistence, Contiguous-First Layout, Eviction & Non-Overwrite Unit Test ----
        aot_unit_c = work / "aot_prio_unit.c"
        aot_unit_exe = work / "aot_prio_unit"
        aot_unit_file = work / "aot_prio_unit.aot"
        aot_unit_c.write_text(AOT_PRIO_UNIT_C)
        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", str(hv / "Sources/CEngine"), "-I", str(hv / "Sources/CEngine/include"),
            str(aot_unit_c), str(hv / ".build/tier3/aot_cache.o"), "-lpthread",
            "-o", str(aot_unit_exe),
        ], check=True)
        u_res = subprocess.run([str(aot_unit_exe), str(aot_unit_file)], capture_output=True, text=True)
        if u_res.returncode != 0 or "AOT_PRIO_UNIT_OK" not in u_res.stdout:
            sys.stderr.write(f"FAIL [aot-prio-unit] rc={u_res.returncode}\nSTDOUT:\n{u_res.stdout}\nSTDERR:\n{u_res.stderr}\n")
            return 1
        print("PASS [aot-prio-tier3]: 72B v2 header, T3>PINNED>T2>T1 contiguous-first layout, eviction survival, non-overwrite & T2->T3 upgrade verified!")

        # ---- 3. Bare-Metal Guest #PF Trap-Safety Verification Inside NEON-Vectorized Tier-3 Block ----
        pf_s, pf_o, pf_bin = work / "pf.S", work / "pf.o", work / "pf.bin"
        pf_c, pf_exe, pf_aot = work / "pf_runner.c", work / "pf_runner", work / "pf_tier3.aot"
        pf_s.write_text(PF_GUEST_S)
        pf_c.write_text(PF_RUNNER_C)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(pf_s), "-o", str(pf_o)], check=True)
        sym_addrs = link_elf64_flat(0x00100000, pf_o, pf_bin)
        pf_loop_rip = sym_addrs["sum_i32_pf_loop"]
        slp_lit_rip = sym_addrs["slp_lit_loop"]
        pf_ir_dir = work / "pf_ir"

        # Lift & compile sum_i32_pf_loop + slp_lit_loop (CPL=3, __literal16 pool!) into pf_tier3.aot!
        subprocess.run([
            str(tier3_opt),
            "--raw", str(pf_bin),
            "--base", "0x100000",
            "--rips", f"{hex(pf_loop_rip)},{hex(slp_lit_rip)}",
            "--cpl", "3",
            "--work-dir", str(pf_ir_dir),
            "--out", str(pf_aot),
        ], check=True)
        slp_t3json = next(
            json.loads(p.read_text()) for p in pf_ir_dir.glob("*.t3bin.json")
            if json.loads(p.read_text())["head_rip"] == slp_lit_rip
        )
        assert slp_t3json["stats"]["lit_pool_words"] >= 4, f"Expected >=4 lit_pool_words in slp_lit_loop: {slp_t3json['stats']}"
        assert all((w & 0x3B000000) != 0x18000000 for w in slp_t3json["code_words"]), (
            "PC-relative literal LDR leaked into execute-only OFF_CC Tier-3 block!"
        )

        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-target", "arm64-apple-macosx11.0",
            "-I", str(hv / "Sources/CEngine/include"),
            str(pf_c), str(lib_engine), "-lc++", "-lpthread",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift",
            "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(pf_exe),
        ], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(hv / "Engine.entitlements"), str(pf_exe)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def run_pf(env_extra: dict[str, str], lbl: str) -> tuple[str, str]:
            env = os.environ.copy()
            for k in list(env):
                if k.startswith("LC_HVDBT") or k.startswith("ENGINE_"):
                    env.pop(k)
            env.update(env_extra)
            r = subprocess.run([str(pf_exe), str(pf_bin)], env=env, capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                sys.stderr.write(f"FAIL [pf:{lbl}] rc={r.returncode}\n{r.stdout}\n{r.stderr}\n")
                raise SystemExit(1)
            line = next((l for l in r.stdout.splitlines() if l.startswith("PF_RESULTS ")), "")
            return line, r.stderr

        pf_ref, _ = run_pf({"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, "t1-ref")
        pf_t2, pf_t2_err = run_pf({"LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_NO_AOT": "1", "LC_HVDBT_T2_STATS": "1"}, "t2-pass2c-pf")
        if pf_t2 != pf_ref:
            sys.stderr.write(f"FAIL [pf:t2-pass2c-pf] Tier-2 Pass 2C #PF base-clobber mismatch vs Tier-1!\nRef: {pf_ref}\nT2:  {pf_t2}\n{pf_t2_err}\n")
            return 1
        pf_t3, pf_t3_err = run_pf({"LC_HVDBT_AOT_CACHE": str(pf_aot), "LC_HVDBT_T2_STATS": "1"}, "tier3-aot")
        if pf_t3 != pf_ref:
            sys.stderr.write(f"FAIL [pf:tier3-aot] mismatch vs Tier-1 reference!\nRef: {pf_ref}\nT3:  {pf_t3}\n{pf_t3_err}\n")
            return 1
        pf_sum = next((l for l in pf_t3_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
        pf_aot_st = parse_aot_summary(pf_t3_err)
        pm_aotd = re.search(r"aot_direct=(\d+)", pf_sum)
        pm_comp = re.search(r"compiled=(\d+)", pf_sum)
        pf_aotd = int(pm_aotd.group(1)) if pm_aotd else 0
        pf_comp = int(pm_comp.group(1)) if pm_comp else -1
        want_sse_nm_rip = f"nm_rip={sym_addrs['sse_ts1_probe']:016x}"
        want_p2c_rip = f"p2c_rip={sym_addrs['ole32_pass2c_l3_rip']:016x}"
        if (pf_aotd < 2 or pf_comp != 0 or pf_aot_st.get("hits_t3", 0) < 2 or
                "[hvdbt-flush]" in pf_t3_err or
                "cnt=1 " not in pf_t3 or "pf_rdi=0000000000090000 pf_rcx=000000000000001c" not in pf_t3 or
                want_sse_nm_rip not in pf_t3 or want_p2c_rip not in pf_t3):
            sys.stderr.write(f"FAIL [pf:tier3-aot] unexpected #PF/#NM state or dual-view hits_t3:\n{pf_t3}\n{pf_t3_err}\n")
            return 1
        print(f"PASS [pf+dual-view+pass2c]: Mid-array #PF + 64-bit CR0.TS=1 Zero-Trap Tier-3 NEON (hits_t3={pf_aot_st['hits_t3']}, 0 flushes, XMM0..15 intact) + Tier-2 Pass 2C #PF base-clobber guard all match Tier-1 BIT-FOR-BIT!")
        print(f"  {pf_t3}")

        # ---- 3a2. M1 Bare-Metal AVX2/YMM Mid-256-bit #PF, SVC_AVX_MODE (0->1), CR0.TS=1 (#NM), CR4.OSXSAVE=0 / XCR0.AVX=0 (#UD) ----
        avx_s, avx_o, avx_bin, avx_aot = work / "avx_pf.S", work / "avx_pf.o", work / "avx_pf.bin", work / "avx_pf.aot"
        avx_s.write_text(AVX_GUARD_GUEST_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(avx_s), "-o", str(avx_o)], check=True)
        avx_syms = link_elf64_flat(0x00100000, avx_o, avx_bin)
        avx_pure_rip, avx_pf_rip = avx_syms["avx_pure_loop"], avx_syms["avx_pf_loop"]
        subprocess.run([
            str(tier3_opt),
            "--raw", str(avx_bin), "--base", "0x100000",
            "--rips", f"{hex(avx_pure_rip)},{hex(avx_pf_rip)}",
            "--cpl", "3", "--work-dir", str(work / "avx_ir"), "--out", str(avx_aot),
        ], check=True, capture_output=True, text=True)

        def run_avx_pf(env_extra: dict[str, str], lbl: str) -> tuple[str, str]:
            env = os.environ.copy()
            for k in list(env):
                if k.startswith("LC_HVDBT") or k.startswith("ENGINE_"):
                    env.pop(k)
            env.update(env_extra)
            r = subprocess.run([str(pf_exe), str(avx_bin), "avx"], env=env, capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                sys.stderr.write(f"FAIL [avx-pf:{lbl}] rc={r.returncode}\n{r.stdout}\n{r.stderr}\n")
                raise SystemExit(1)
            line = next((l for l in r.stdout.splitlines() if l.startswith("AVX_RESULTS ")), "")
            return line, r.stderr

        avx_ref, _ = run_avx_pf({"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, "t1-ref")
        avx_t3, avx_t3_err = run_avx_pf({"LC_HVDBT_AOT_CACHE": str(avx_aot), "LC_HVDBT_T2_STATS": "1"}, "tier3-aot")
        if avx_t3 != avx_ref:
            sys.stderr.write(f"FAIL [avx-pf:tier3-aot] mismatch vs Tier-1 ref!\nRef: {avx_ref}\nT3:  {avx_t3}\n{avx_t3_err}\n")
            return 1
        avx_aot_st = parse_aot_summary(avx_t3_err)
        avx_t3_sum = next((l for l in avx_t3_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
        avx_comp = int(re.search(r"compiled=(\d+)", avx_t3_sum).group(1)) if re.search(r"compiled=(\d+)", avx_t3_sum) else -1
        want_avx_pf_rip = f"pf_rip={avx_pf_rip:016x}"
        want_avx_pure_rip = f"nm_rip={avx_pure_rip:016x} ud_osxs=1 ud_osxs_rip={avx_pure_rip:016x} ud_xcr0=1 ud_xcr0_rip={avx_pure_rip:016x}"
        if (avx_aot_st.get("hits_t3", 0) < 2 or avx_comp != 0 or
                "pf_cnt=1 pf_cr2=0000000000090000 pf_rdi=000000000008ffff pf_rcx=0000000000000003" not in avx_t3 or
                want_avx_pf_rip not in avx_t3 or want_avx_pure_rip not in avx_t3):
            sys.stderr.write(f"FAIL [avx-pf:tier3-aot] unexpected trap/YMM/hits_t3 state:\n{avx_t3}\n{avx_t3_err}\n")
            return 1
        print(f"PASS [avx2-ymm-guards+pf]: SVC_AVX_MODE (avx_active 0->1), mid-256-bit vmovups #PF (CR2=0x90000, YMM1/YMM9 intact), CR0.TS=1 #NM, CR4.OSXSAVE=0 #UD, and XCR0.AVX=0 #UD all match Tier-1 BIT-FOR-BIT (hits_t3={avx_aot_st['hits_t3']})!")
        print(f"  {avx_t3}")

        # ---- 3b. 32-bit WOW64 (--compat) & Legacy32 XP (--legacy32) Verification + Benchmarks ----
        mode_runner_c = work / "mode_runner.c"
        mode_runner_exe = work / "mode_runner"
        mode_runner_c.write_text(MODE_RUNNER_C)
        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-target", "arm64-apple-macosx11.0",
            "-I", str(hv / "Sources/CEngine/include"),
            str(mode_runner_c), str(lib_engine), "-lc++", "-lpthread",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift",
            "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(mode_runner_exe),
        ], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(hv / "Engine.entitlements"), str(mode_runner_exe)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def run_mode_guest(mode: str, guest_bin: Path, bench_flag: int, env_extra: dict[str, str],
                           label: str, extra_args: list[str] | None = None) -> tuple[str, dict[str, float], str]:
            env = os.environ.copy()
            for k in list(env):
                if k.startswith("LC_HVDBT") or k.startswith("ENGINE_"):
                    env.pop(k)
            env.update(env_extra)
            cmd = [str(mode_runner_exe), mode, str(guest_bin), str(bench_flag)]
            if extra_args:
                cmd.extend(extra_args)
            r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                sys.stderr.write(f"FAIL [{label}] rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}\n")
                raise SystemExit(1)
            res_line = next((l for l in r.stdout.splitlines() if l.startswith("RESULTS ")), "")
            if not res_line:
                sys.stderr.write(f"FAIL [{label}] missing RESULTS\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}\n")
                raise SystemExit(1)
            bmap: dict[str, float] = {}
            for l in r.stdout.splitlines():
                if l.startswith("BENCH "):
                    p = l.split()
                    bmap[p[1]] = float(p[2])
            return res_line, bmap, r.stderr

        # Assemble WOW64 (ELF64 with .code64 + .code32) and Legacy32 (ELF32 .code32) guests
        wow_s, wow_o, wow_bin = work / "wow64.S", work / "wow64.o", work / "wow64.bin"
        wow_s.write_text(WOW64_GUEST_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(wow_s), "-o", str(wow_o)], check=True)
        wow_syms = link_elf64_flat(0x00100000, wow_o, wow_bin)

        leg_s, leg_o, leg_bin = work / "leg32.S", work / "leg32.o", work / "leg32.bin"
        leg_s.write_text(LEGACY32_GUEST_S)
        subprocess.run(["xcrun", "clang", "-target", "i386-unknown-none-elf", "-c", str(leg_s), "-o", str(leg_o)], check=True)
        leg_syms = link_elf32_flat(0x00100000, leg_o, leg_bin)

        bench32_tables: dict[str, dict[str, dict[str, list[float]]]] = {}
        for mode_name, gbin, gsyms, cli_flag in [
            ("wow64", wow_bin, wow_syms, "--compat"),
            ("legacy32", leg_bin, leg_syms, "--legacy32"),
        ]:
            rips_32 = ",".join(hex(gsyms[s]) for s in ("loop_sum_i32_32", "loop_lzma_mix_32", "loop_saxpy_f32_32"))
            cold_aot = work / f"{mode_name}_cold_t3.aot"
            seed32_aot = work / f"{mode_name}_seed_t2.aot"
            seeded_aot = work / f"{mode_name}_seeded_t3.aot"

            # 1) Cold Tier-3 compile & inject WITHOUT --seed!
            opt32 = subprocess.run([
                str(tier3_opt), "--raw", str(gbin), "--base", "0x100000",
                "--rips", rips_32, cli_flag, "--cpl", "3",
                "--out", str(cold_aot), "--work-dir", str(work / f"ir_{mode_name}"),
            ], capture_output=True, text=True, check=True)
            assert "add.4s" in opt32.stderr, f"Expected 32-bit NEON add.4s in {mode_name}:\n{opt32.stderr}"
            assert "fmul.4s" in opt32.stderr or "fmla.4s" in opt32.stderr, f"Expected 32-bit NEON fmul.4s/fmla.4s in {mode_name}:\n{opt32.stderr}"
            if args.verbose:
                print(opt32.stderr)

            # 2) Verify Tier-1 ref, Tier-2 (+ generate seed), Cold Tier-3 (NO --seed!), and Seeded Tier-3!
            ref_r, _, _ = run_mode_guest(mode_name, gbin, 0, {"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, f"{mode_name}:t1-ref")
            t2_r, _, _ = run_mode_guest(mode_name, gbin, 0, {"LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_AOT_CACHE": str(seed32_aot)}, f"{mode_name}:t2-seed")
            assert t2_r == ref_r and seed32_aot.is_file(), f"FAIL [{mode_name}:t2] mismatch:\nRef: {ref_r}\nT2:  {t2_r}"

            # Cold Tier-3 (WITHOUT --seed, WITHOUT T2_EAGER!)
            cold_r, _, cold_err = run_mode_guest(mode_name, gbin, 0, {"LC_HVDBT_AOT_CACHE": str(cold_aot), "LC_HVDBT_T2_STATS": "1"}, f"{mode_name}:cold-t3")
            cold_aot_st = parse_aot_summary(cold_err)
            cold_t2_sum = next((l for l in cold_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
            cold_comp = int(re.search(r"compiled=(\d+)", cold_t2_sum).group(1)) if re.search(r"compiled=(\d+)", cold_t2_sum) else -1
            if cold_r != ref_r or cold_aot_st.get("loaded_t3", 0) < 3 or cold_aot_st.get("hits_t3", 0) < 3 or cold_comp != 0:
                sys.stderr.write(f"FAIL [{mode_name}:cold-t3] Ref={ref_r} Got={cold_r}\n{cold_err}\n")
                return 1

            # Seeded Tier-3 (WITH --seed!)
            m32 = subprocess.run([
                str(tier3_opt), "--raw", str(gbin), "--base", "0x100000",
                "--rips", rips_32, cli_flag, "--cpl", "3",
                "--seed", str(seed32_aot), "--out", str(seeded_aot),
            ], capture_output=True, text=True, check=True)
            rep32 = int(re.search(r"replaced=(\d+)", m32.stderr).group(1)) if re.search(r"replaced=(\d+)", m32.stderr) else 0
            car32 = int(re.search(r"carried=(\d+)", m32.stderr).group(1)) if re.search(r"carried=(\d+)", m32.stderr) else 0
            seed_r, _, seed_err = run_mode_guest(mode_name, gbin, 0, {"LC_HVDBT_AOT_CACHE": str(seeded_aot), "LC_HVDBT_T2_STATS": "1"}, f"{mode_name}:seeded-t3")
            seed_aot_st = parse_aot_summary(seed_err)
            seed_t2_sum = next((l for l in seed_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
            seed_comp = int(re.search(r"compiled=(\d+)", seed_t2_sum).group(1)) if re.search(r"compiled=(\d+)", seed_t2_sum) else -1
            if seed_r != ref_r or rep32 < 2 or car32 < 1 or seed_aot_st.get("hits_t3", 0) < 3 or seed_comp != 0:
                sys.stderr.write(f"FAIL [{mode_name}:seeded-t3] rep={rep32} car={car32} Ref={ref_r} Got={seed_r}\n{seed_err}\n")
                return 1

            sent_note = "R8..R15 + XMM8..15 preserved across Heaven's Gate" if mode_name == "wow64" else "resident x87 st(0..2) preserved"
            print(f"PASS [32-bit {mode_name}]: Bit-for-bit match on sum_i32_32 + lzma_mix_32 + saxpy_f32_32 ({sent_note})!")
            print(f"  Cold (no --seed):   loaded_t3={cold_aot_st['loaded_t3']} hits_t3={cold_aot_st['hits_t3']} compiled={cold_comp}")
            print(f"  Seeded (--seed):    replaced={rep32} carried={car32} hits_t3={seed_aot_st['hits_t3']} compiled={seed_comp}")

            if mode_name == "legacy32":
                # Live HVF Legacy32 MON_FP_RES_X87 + EL1 Lirq storm + CR0.TS=1 (#NM) regression test!
                # Note: hybrid=true flips AOT_MODE_HYBRID/KEEP_KPTI in AotKey.mode_bits, so build a matching --hybrid AOT cache.
                hyb_leg_aot = work / "legacy32_hybrid_t3.aot"
                subprocess.run([
                    str(tier3_opt), "--raw", str(gbin), "--base", "0x00100000",
                    "--rips", rips_32, "--legacy32", "--hybrid", "--cpl", "3",
                    "--out", str(hyb_leg_aot), "--mcpu", "apple-m4",
                ], capture_output=True, text=True, check=True)
                irq_r, _, irq_err = run_mode_guest(
                    "legacy32", gbin, 0,
                    {"LC_HVDBT_AOT_CACHE": str(hyb_leg_aot), "LC_HVDBT_T2_STATS": "1", "LC_T3_TEST_IRQ_TS": "1"},
                    "legacy32:irq-ts-x87",
                )
                irq_st = parse_aot_summary(irq_err)
                saxpy_head = gsyms["loop_saxpy_f32_32"]
                assert irq_r == ref_r and irq_st.get("hits_t3", 0) >= 3 and f"nm_eip=0x{saxpy_head:08x}" in irq_err, (
                    f"FAIL [legacy32:irq-ts-x87] Ref={ref_r} Got={irq_r} want nm_eip=0x{saxpy_head:08x}\n{irq_err}"
                )
                print(f"  IRQ + CR0.TS=1:     PASS ({next(l.strip() for l in irq_err.splitlines() if '[leg32-irq-ts]' in l)}, hits_t3={irq_st['hits_t3']})")

            if not args.no_bench:
                w32_list = ["sum_i32_32", "lzma_mix_32", "saxpy_f32_32"]
                s32 = {"t2": {w: [] for w in w32_list}, "t3": {w: [] for w in w32_list}}
                for _ in range(args.runs):
                    r_t2, b_t2, _ = run_mode_guest(mode_name, gbin, 1, {"LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_NO_AOT": "1"}, f"{mode_name}:bench-t2")
                    r_t3, b_t3, _ = run_mode_guest(mode_name, gbin, 1, {"LC_HVDBT_AOT_CACHE": str(cold_aot)}, f"{mode_name}:bench-t3")
                    assert r_t2 == ref_r and r_t3 == ref_r, f"FAIL [{mode_name}:bench] result mismatch!"
                    for w in w32_list:
                        s32["t2"][w].append(b_t2[w])
                        s32["t3"][w].append(b_t3[w])
                bench32_tables[mode_name] = s32

        # ---- 3c. Direct Windows PE32 & PE32+ (--pe / --pe-dir) Auto-Scan + Reloc Skip + Live Exec ----
        pe_dir = work / "pe_samples"
        pe_dir.mkdir()

        # Assemble PE32 .text (clean page 0 + relocated page 1)
        pe32_s, pe32_o, pe32_raw = work / "pe32_text.S", work / "pe32_text.o", work / "pe32_text.bin"
        pe32_s.write_text(PE32_TEXT_S)
        subprocess.run(["xcrun", "clang", "-target", "i386-unknown-none-elf", "-c", str(pe32_s), "-o", str(pe32_o)], check=True)
        pe32_syms = link_elf32_flat(0x00120000, pe32_o, pe32_raw)
        pe32_text_bytes = pe32_raw.read_bytes()
        assert len(pe32_text_bytes) > 0x1000
        pe32_exe = pe_dir / "sample_wow32.exe"
        # ImageBase = 0x0011F000, .text RVA = 0x1000 -> preferred VA 0x00120000 (matches Legacy32 direct load!);
        # Page 1 (RVA 0x2000) has a real HIGHLOW base relocation entry at offset +1 of mov imm32.
        build_minimal_pe(pe32_exe, is_pe64=False, image_base=0x0011F000,
                         text_bytes=pe32_text_bytes, reloc_page_rva=0x2000, reloc_offset_in_page=1, dynamic_base=True)

        # Assemble PE32+ .text (clean page 0 + relocated page 1)
        pe64_s, pe64_o, pe64_raw = work / "pe64_text.S", work / "pe64_text.o", work / "pe64_text.bin"
        pe64_s.write_text(PE64_TEXT_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(pe64_s), "-o", str(pe64_o)], check=True)
        pe64_syms = link_elf64_flat(0x140001000, pe64_o, pe64_raw)
        pe64_text_bytes = pe64_raw.read_bytes()
        assert len(pe64_text_bytes) > 0x1000
        pe64_dll = pe_dir / "sample_win64.dll"
        build_minimal_pe(pe64_dll, is_pe64=True, image_base=0x140000000,
                         text_bytes=pe64_text_bytes, reloc_page_rva=0x2000, reloc_offset_in_page=2, dynamic_base=True)

        # 0-loop PE32+ (tests clean exit 0 & seed preservation)
        pe_empty = pe_dir / "empty_noloops.dll"
        build_minimal_pe(pe_empty, is_pe64=True, image_base=0x180000000,
                         text_bytes=b"\x31\xC0\xC3", reloc_page_rva=None, dynamic_base=True)

        pe_auto_aot = work / "pe_auto.aot"
        pe_work_dir = work / "pe_scan_work"
        pe_cmd = [
            str(tier3_opt),
            "--pe-dir", str(pe_dir),
            "--guest-mode", "auto",
            "--max-loops", "16",
            "--jobs", "2",
            "--tools-dir", str(hv / ".build/tier3"),
            "--llvm-bin", "/opt/homebrew/opt/llvm/bin",
            "--progress-json",
            "--work-dir", str(pe_work_dir),
            "--out", str(pe_auto_aot),
        ]
        pe_res = subprocess.run(pe_cmd, capture_output=True, text=True, check=True)
        prog_lines = [json.loads(l) for l in pe_res.stdout.splitlines() if l.strip()]
        assert prog_lines and prog_lines[-1]["stage"] == "done", f"bad --progress-json:\n{pe_res.stdout}"
        done_ev = prog_lines[-1]
        assert done_ev["scanned_files"] == 3, f"expected 3 scanned PEs, got {done_ev}"
        assert done_ev["lifted"] == 6 and done_ev["compiled"] == 6 and done_ev["injected"] == 6, (
            f"expected 6 clean loops (2+1 PE32 + 2+1 PE32+ with same-page reloc coexistence), got {done_ev}\nSTDERR:\n{pe_res.stderr}"
        )

        # Inspect manifests to prove per-instruction byte-range reloc overlap skips ONLY relocated loops
        # while STILL lifting clean same-page loops (`pe32_samepage_clean_loop` & `pe64_samepage_clean_loop`)!
        reloc_skipped_pages = 0
        reloc_skipped_loops = 0
        reloc_reject_stat = 0
        lifted_rips: set[int] = set()
        for mf in sorted(pe_work_dir.glob("pe_*/manifest.json")):
            mdata = json.loads(mf.read_text())
            reloc_skipped_pages += int(mdata.get("skipped_reloc_pages", 0))
            reloc_skipped_loops += int(mdata.get("skipped_reloc_loops", 0))
            reloc_reject_stat += int(mdata.get("reject_stats", {}).get("reloc_overlap", 0))
            for lp in mdata.get("loops", []):
                lifted_rips.add(int(lp["head_rip"]))
        assert reloc_skipped_pages == 0, f"per-instruction reloc filtering must NOT skip whole pages, got {reloc_skipped_pages}"
        assert reloc_skipped_loops == 2 and reloc_reject_stat >= 2, (
            f"expected 2 skipped_reloc_loops & >=2 reject_stats.reloc_overlap, got loops={reloc_skipped_loops} stat={reloc_reject_stat}"
        )
        assert pe32_syms["pe32_reloc_loop"] not in lifted_rips, "PE32 relocated-insn loop MUST be skipped!"
        assert pe64_syms["pe64_reloc_loop"] not in lifted_rips, "PE32+ relocated-insn loop MUST be skipped!"
        assert pe32_syms["pe32_samepage_clean_loop"] in lifted_rips, "PE32 same-page non-overlapping clean loop MUST lift!"
        assert pe64_syms["pe64_samepage_clean_loop"] in lifted_rips, "PE32+ same-page non-overlapping clean loop MUST lift!"
        assert pe32_syms["pe32_loop_sum"] in lifted_rips and pe32_syms["pe32_loop_saxpy"] in lifted_rips
        assert pe64_syms["pe64_loop_sum"] in lifted_rips and pe64_syms["pe64_loop_crc"] in lifted_rips

        # Test 0-loop PE clean exit-0 + seed preservation
        pe_zero_out = work / "pe_zero_preserved.aot"
        z_res = subprocess.run([
            str(tier3_opt), "--pe", str(pe_empty), "--seed", str(pe_auto_aot),
            "--out", str(pe_zero_out), "--progress-json",
        ], capture_output=True, text=True, check=True)
        z_done = json.loads(z_res.stdout.splitlines()[-1])
        assert z_done["stage"] == "done" and z_done["injected"] == 0
        assert pe_zero_out.read_bytes() == pe_auto_aot.read_bytes(), "0-loop PE must preserve --seed to --out!"

        # Test --guest-mode legacy32 on --pe-dir (skips PE32+, injects PE32 with AOT_FLAG_LEGACY32!)
        pe_leg32_aot = work / "pe_leg32.aot"
        leg_pe_res = subprocess.run([
            str(tier3_opt), "--pe-dir", str(pe_dir), "--guest-mode", "legacy32",
            "--max-loops", "16", "--jobs", "2", "--progress-json", "--out", str(pe_leg32_aot),
        ], capture_output=True, text=True, check=True)
        leg_pe_done = json.loads(leg_pe_res.stdout.splitlines()[-1])
        assert leg_pe_done["scanned_files"] == 1 and leg_pe_done["injected"] >= 2, f"unexpected legacy32 PE scan: {leg_pe_done}"
        leg_pe_insp = subprocess.run([str(t3_inject_bin), "--inspect", str(pe_leg32_aot)], capture_output=True, text=True, check=True)
        assert "[T3/leg32]" in leg_pe_insp.stdout, f"expected [T3/leg32] in {leg_pe_insp.stdout}"

        # LIVE HybridHypervisor execution of auto-scanned PE32 & PE32+ clean .text pages!
        pe32_page0 = work / "pe32_page0.bin"
        pe32_page0.write_bytes(pe32_text_bytes[:4096].ljust(4096, b"\x00"))
        pe64_page0 = work / "pe64_page0.bin"
        pe64_page0.write_bytes(pe64_text_bytes[:4096].ljust(4096, b"\x00"))

        pe32_fn0_off = pe32_syms["pe32_fn_sum"] - 0x00120000
        pe32_fn1_off = pe32_syms["pe32_fn_saxpy"] - 0x00120000
        pe64_fn0_off = pe64_syms["pe64_fn_sum"] - 0x140001000
        pe64_fn1_off = pe64_syms["pe64_fn_crc"] - 0x140001000

        # 1) Live PE32 under WOW64 at ASLR-SHIFTED VA 0x00130000 (PE preferred was 0x00120000, delta=+0x10000!)
        pe32_wow_args = [str(pe32_page0), "0x00130000", hex(pe32_fn0_off), hex(pe32_fn1_off)]
        pe32_wow_ref, _, _ = run_mode_guest("wow64", wow_bin, 0, {"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, "pe32:wow64-ref", pe32_wow_args)
        pe32_wow_t3, _, pe32_wow_err = run_mode_guest("wow64", wow_bin, 0, {"LC_HVDBT_AOT_CACHE": str(pe_auto_aot), "LC_HVDBT_T2_STATS": "1"}, "pe32:wow64-t3", pe32_wow_args)
        pe32_wow_st = parse_aot_summary(pe32_wow_err)
        assert pe32_wow_t3 == pe32_wow_ref and pe32_wow_st.get("hits_t3", 0) >= 2, (
            f"FAIL [pe32:wow64-aslr] ref={pe32_wow_ref} got={pe32_wow_t3}\n{pe32_wow_err}"
        )

        # 2) Live PE32 under Legacy32 XP at preferred VA 0x00120000 (delta=0)
        pe32_leg_args = [str(pe32_page0), "0x00120000", hex(pe32_fn0_off), hex(pe32_fn1_off)]
        pe32_leg_ref, _, _ = run_mode_guest("legacy32", leg_bin, 0, {"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, "pe32:leg32-ref", pe32_leg_args)
        pe32_leg_t3, _, pe32_leg_err = run_mode_guest("legacy32", leg_bin, 0, {"LC_HVDBT_AOT_CACHE": str(pe_leg32_aot), "LC_HVDBT_T2_STATS": "1"}, "pe32:leg32-t3", pe32_leg_args)
        pe32_leg_st = parse_aot_summary(pe32_leg_err)
        assert pe32_leg_t3 == pe32_leg_ref and pe32_leg_st.get("hits_t3", 0) >= 2, (
            f"FAIL [pe32:leg32] ref={pe32_leg_ref} got={pe32_leg_t3}\n{pe32_leg_err}"
        )

        # 3) Live PE32+ under 64-bit Ring-3 at ASLR-SHIFTED VA 0x00130000 (PE preferred was 0x140001000!)
        pe64_host_s, pe64_host_o, pe64_host_bin = work / "pe_host64.S", work / "pe_host64.o", work / "pe_host64.bin"
        pe64_host_s.write_text(PE_HOST64_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(pe64_host_s), "-o", str(pe64_host_o)], check=True)
        link_elf64_flat(0x00100000, pe64_host_o, pe64_host_bin)
        pe64_args = [str(pe64_page0), "0x00130000", hex(pe64_fn0_off), hex(pe64_fn1_off)]
        pe64_ref, _, _ = run_mode_guest("pe64", pe64_host_bin, 0, {"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, "pe64:ref", pe64_args)
        pe64_t3, _, pe64_err = run_mode_guest("pe64", pe64_host_bin, 0, {"LC_HVDBT_AOT_CACHE": str(pe_auto_aot), "LC_HVDBT_T2_STATS": "1"}, "pe64:t3", pe64_args)
        pe64_st = parse_aot_summary(pe64_err)
        assert pe64_t3 == pe64_ref and pe64_st.get("hits_t3", 0) >= 2, (
            f"FAIL [pe64:aslr] ref={pe64_ref} got={pe64_t3}\n{pe64_err}"
        )

        print("PASS [pe-autoscan]: Direct PE32 & PE32+ --pe-dir auto-scan + same-page reloc granularity + 0-loop preservation + LIVE ASLR hits_t3!")
        print(f"  Auto-scan JSON:     scanned={done_ev['scanned_files']} lifted={done_ev['lifted']} compiled={done_ev['compiled']} injected={done_ev['injected']} skipped_reloc_pages={reloc_skipped_pages} skipped_reloc_loops={reloc_skipped_loops}")
        print(f"  Live ASLR hits_t3:  PE32(WOW64 ASLR)={pe32_wow_st['hits_t3']} PE32(Legacy32)={pe32_leg_st['hits_t3']} PE32+(Win64 ASLR)={pe64_st['hits_t3']}")

        # M3 PriorityPE scan-pe hardening: system DLLs (`ntdll.dll`) & oversized (>32 MiB) DLLs must be skipped!
        t3_lift_bin = hv / ".build/tier3/t3_lift"
        pe_sys_dir = work / "pe_sys_guard"
        pe_sys_dir.mkdir(exist_ok=True)
        ntdll_copy = pe_sys_dir / "ntdll.dll"
        ntdll_copy.write_bytes(pe64_dll.read_bytes())
        big_dll = pe_sys_dir / "tensorrt_giant.dll"
        big_dll.write_bytes(pe64_dll.read_bytes().ljust(33 * 1024 * 1024, b"\x00"))
        sys_out = pe_sys_dir / "out_sys"
        big_out = pe_sys_dir / "out_big"
        allow_out = pe_sys_dir / "out_allow"
        subprocess.run([str(t3_lift_bin), "--pe", str(ntdll_copy), "--scan-pe", "--out-dir", str(sys_out), "--out-manifest", str(sys_out / "manifest.json")], check=True, capture_output=True)
        subprocess.run([str(t3_lift_bin), "--pe", str(big_dll), "--scan-pe", "--out-dir", str(big_out), "--out-manifest", str(big_out / "manifest.json")], check=True, capture_output=True)
        subprocess.run([str(t3_lift_bin), "--pe", str(ntdll_copy), "--scan-pe", "--allow-system-dll", "--out-dir", str(allow_out), "--out-manifest", str(allow_out / "manifest.json")], check=True, capture_output=True)
        sys_man = json.loads((sys_out / "manifest.json").read_text())
        big_man = json.loads((big_out / "manifest.json").read_text())
        allow_man = json.loads((allow_out / "manifest.json").read_text())
        assert sys_man["lifted_count"] == 0 and sys_man.get("skipped_reason") == "system_dll", f"ntdll.dll should be skipped: {sys_man}"
        assert big_man["lifted_count"] == 0 and big_man.get("skipped_reason") == "oversized_pe", f"33MiB DLL should be skipped: {big_man}"
        assert allow_man["lifted_count"] >= 2, f"--allow-system-dll override failed: {allow_man}"
        print("PASS [pe-scan-guard]: ntdll.dll & >32 MiB oversized DLL skipped cleanly in --scan-pe (0 loops lifted, exit 0)!")

        # ---- 3b. Regression Guards: Seqlock/Spinlock LICM `b #0`, Pre-Increment #PF, and Self-Branch Verifier ----
        t3_lift_bin = hv / ".build/tier3/t3_lift"
        t3_comp_py = hv / "Tier3LLVM/t3_compile.py"

        # (a) Exact Windows XP kernel32!GetSystemTimeAsFileTime seqlock (must NEVER lift as fixed_mem_ok or compile to `b #0`)
        seqlock_bin = work / "xp_seqlock.bin"
        seqlock_bin.write_bytes(bytes.fromhex("8b72048b3a3b720875f6").ljust(4096, b"\x90"))
        seq_ll, seq_meta, seq_out = work / "seq.ll", work / "seq.meta.json", work / "seq.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(seqlock_bin), "--base", "0x7c80a000", "--rip", "0x7c80a000",
            "--legacy32", "--out-ll", str(seq_ll), "--out-meta", str(seq_meta),
        ], check=True, capture_output=True)
        seq_m = json.loads(seq_meta.read_text())
        assert seq_m["has_mem_ops"] and not seq_m["chunk_ok"] and not seq_m.get("fixed_mem_ok", False), (
            f"Seqlock must not be chunk_ok or fixed_mem_ok: {seq_m}"
        )
        seq_comp = subprocess.run([
            sys.executable, str(t3_comp_py), "--ll", str(seq_ll), "--meta", str(seq_meta), "--out", str(seq_out),
        ], capture_output=True, text=True)
        assert seq_comp.returncode != 0, "t3_compile MUST reject KUSER_SHARED_DATA seqlock loop!"

        # (b) Pre-increment linear loop: read-only lifts cleanly via T3_DEOPT_RO, whereas with a memory store it MUST reject (#PF-unsafe)!
        preinc_bin = work / "preinc_loop.bin"
        preinc_bin.write_bytes(bytes.fromhex("83c6048b0601c34975f6").ljust(4096, b"\x90"))
        pi_ll, pi_meta, pi_out = work / "pi.ll", work / "pi.meta.json", work / "pi.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(preinc_bin), "--base", "0x00401000", "--rip", "0x00401000",
            "--legacy32", "--out-ll", str(pi_ll), "--out-meta", str(pi_meta),
        ], check=True, capture_output=True)
        pi_m = json.loads(pi_meta.read_text())
        assert pi_m["has_mem_ops"] and not pi_m["chunk_ok"] and pi_m.get("deopt_ro", False), (
            f"Read-only pre-increment loop expected !chunk_ok & deopt_ro=True: {pi_m}"
        )
        preinc_rw_bin = work / "preinc_rw_loop.bin"
        preinc_rw_bin.write_bytes(bytes.fromhex("83c6048b0601074975f6").ljust(4096, b"\x90"))
        pirw_ll, pirw_meta, pirw_out = work / "pirw.ll", work / "pirw.meta.json", work / "pirw.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(preinc_rw_bin), "--base", "0x00401000", "--rip", "0x00401000",
            "--legacy32", "--out-ll", str(pirw_ll), "--out-meta", str(pirw_meta),
        ], check=True, capture_output=True)
        pirw_m = json.loads(pirw_meta.read_text())
        assert pirw_m["has_mem_ops"] and not pirw_m["chunk_ok"] and not pirw_m.get("deopt_ro", False), (
            f"Read/write pre-increment stream must NOT be chunk_ok or deopt_ro: {pirw_m}"
        )
        pi_comp = subprocess.run([
            sys.executable, str(t3_comp_py), "--ll", str(pirw_ll), "--meta", str(pirw_meta), "--out", str(pirw_out),
        ], capture_output=True, text=True)
        assert pi_comp.returncode != 0, "t3_compile MUST reject pre-increment read/write #PF-unsafe loop!"

        # (c) Post-compile ARM64 zero-offset self-branch verifier
        sys.path.insert(0, str(hv / "Tier3LLVM"))
        import t3_compile as _t3c
        for bad_w in (0x14000000, 0x54000001, 0xB5000008, 0x34000000, 0x36000000):
            try:
                _t3c.verify_no_self_branches([0xD503201F, bad_w, 0xD65F03C0], 0x1000)
                raise AssertionError(f"verify_no_self_branches failed to reject 0x{bad_w:08x}")
            except RuntimeError:
                pass
        _t3c.verify_no_self_branches([0x14000004, 0x54FFFFC1, 0xB5000048, 0xD65F03C0], 0x1000)

        # (d) LLVM LoopIdiomRecognize suppression ("no-builtins"): byte-fill loop must NOT synthesize bl _memset!
        # 88 07 48 ff c7 48 ff c9 75 f6 -> mov [rdi], al; inc rdi; dec rcx; jnz -10
        mset_bin = work / "memset_idiom.bin"
        mset_bin.write_bytes(bytes.fromhex("880748ffc748ffc975f6").ljust(4096, b"\x90"))
        ms_ll, ms_meta, ms_out = work / "ms.ll", work / "ms.meta.json", work / "ms.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(mset_bin), "--base", "0x00401000", "--rip", "0x00401000",
            "--out-ll", str(ms_ll), "--out-meta", str(ms_meta),
        ], check=True, capture_output=True)
        assert '"no-builtins"' in ms_ll.read_text(), "Expected \"no-builtins\" attribute on @t3_loop!"
        subprocess.run([
            sys.executable, str(t3_comp_py), "--ll", str(ms_ll), "--meta", str(ms_meta), "--out", str(ms_out),
        ], check=True, capture_output=True)

        # (d) Exact Windows XP ole32.dll 0x7ec1272d conditional-branch guarded pointer loop:
        #     `cmp dword ptr [ecx], 0; je +3; add ax, word ptr [edx]; add ecx, 4; inc edx; inc edx; dec edi; jne -16`
        #     Under M2: `ecx` is chunk_ok stream ONLY, `[edx]` is guarded conditional deref (`guarded_mem_ok=True`)
        #     strictly inside its conditional BB (NEVER hoisted/speculated!).
        ole32_bin = work / "xp_ole32_7ec1272d.bin"
        ole32_bin.write_bytes(bytes.fromhex("833900740366030283c10442424f75f0").ljust(4096, b"\x90"))
        ole_ll, ole_meta, ole_out = work / "ole.ll", work / "ole.meta.json", work / "ole.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(ole32_bin), "--base", "0x7ec12000", "--rip", "0x7ec12000",
            "--legacy32", "--out-ll", str(ole_ll), "--out-meta", str(ole_meta),
        ], check=True, capture_output=True)
        ole_m = json.loads(ole_meta.read_text())
        ole_streams = [s.get("base_reg") for s in ole_m.get("streams", [])]
        assert ole_m["has_mem_ops"] and not ole_m["single_bb"] and not ole_m["has_inner_backedge"] and (ole_m.get("deopt_ro", False) or (ole_m["chunk_ok"] and ole_m.get("guarded_mem_ok", False))), (
            f"XP ole32 conditional loop must lift as deopt_ro or chunk_ok + guarded_mem_ok: {ole_m}"
        )
        assert not ole_streams or (len(ole_streams) == 1 and ole_streams[0] in (1, "ecx")), (
            f"XP ole32 streams must never contain edx, got {ole_m.get('streams')}"
        )
        _t3c.compile_loop(ole_ll, ole_meta, ole_out, mcpu="apple-m4", keep_temps=True, profitability_gate=False)
        ole_opt_txt = ole_ll.with_suffix(".opt.ll").read_text()
        assert not any(
            ("dereferenceable" in ln or "nonnull" in ln)
            for ln in ole_opt_txt.splitlines()
            if "load " in ln
        ), f"XP ole32 guest load MUST NOT fabricate dereferenceable/nonnull!\n{ole_opt_txt}"
        ole_bbs: dict[str, str] = {}
        _cur_b = "_pre"
        for _ln in ole_opt_txt.splitlines():
            if re.match(r"^[A-Za-z0-9_.$]+:", _ln):
                _cur_b = _ln.split(":", 1)[0]
                ole_bbs[_cur_b] = ""
            elif _cur_b in ole_bbs:
                ole_bbs[_cur_b] += _ln + "\n"
        ole_ld16_bbs = [b for b, txt in ole_bbs.items() if re.search(r"load\s+(?:volatile\s+)?i16\b", txt)]
        assert ole_ld16_bbs and all(b not in ("entry", "bb_0") for b in ole_ld16_bbs), (
            f"XP ole32 conditional `load i16 [edx]` was speculated into entry/bb_0! BBs={ole_ld16_bbs}\n{ole_opt_txt}"
        )
        ole_s_txt = ole_ll.with_suffix(".s").read_text()
        assert re.search(r"(?:cbz|cbnz|b\.(?:eq|ne))\b[\s\S]*?\bldrh\b", ole_s_txt), (
            f"XP ole32 ARM64 asm must guard ldrh with conditional branch!\n{ole_s_txt}"
        )

        # Live Legacy32 execution of exact xp_ole32_7ec1272d bytes with NULL & unmapped `edx` when `[ecx]==0`,
        # plus mixed `[ecx]!=0` reads matching Tier-1 reference bit-for-bit with ZERO speculation faults!
        ole_page_s = work / "ole32_page.S"
        ole_page_o = work / "ole32_page.o"
        ole_page_bin = work / "ole32_page.bin"
        ole_page_s.write_text(r'''
.code32
.text
.globl ole32_fn0
ole32_fn0:
    pushl %ebx
    pushl %esi
    pushl %edi
    /* 1) Zero array at 0x38000 + edx=NULL (0): [edx] MUST NOT be accessed! */
    movl $0x00038000, %ecx
    xorl %edx, %edx
    movl $256, %edi
    movl $0x1234, %eax
    call ole32_core
    movl %eax, %ebx
    /* 2) Zero array at 0x38000 + edx=0xDEAD0000 (unmapped >2MB!): any speculation faults immediately! */
    movl $0x00038000, %ecx
    movl $0xDEAD0000, %edx
    movl $128, %edi
    xorl %eax, %eax
    call ole32_core
    xorl %eax, %ebx
    /* 3) Alternating zero/nonzero flags at 0x39000 + edx=0x40000 (live data): exercises taken + skipped */
    xorl %esi, %esi
1:
    movl %esi, %eax
    andl $1, %eax
    movl %eax, 0x00039000(,%esi,4)
    incl %esi
    cmpl $128, %esi
    jl 1b
    movl $0x00039000, %ecx
    movl $0x00040000, %edx
    movl $128, %edi
    movl $0x5678, %eax
    call ole32_core
    xorl %ebx, %eax
    popl %edi
    popl %esi
    popl %ebx
    ret

.balign 16
.globl ole32_core
ole32_core:
.globl ole32_loop
ole32_loop:
    .byte 0x83,0x39,0x00,0x74,0x03,0x66,0x03,0x02,0x83,0xc1,0x04,0x42,0x42,0x4f,0x75,0xf0
    ret

.balign 16
.globl ole32_fn1
ole32_fn1:
    ret
''')
        subprocess.run(["xcrun", "clang", "-target", "i686-unknown-none-elf", "-c", str(ole_page_s), "-o", str(ole_page_o)], check=True)
        ole_syms = link_elf32_flat(0x00130000, ole_page_o, ole_page_bin)
        ole_aot = work / "ole32_live.aot"
        subprocess.run([
            str(tier3_opt), "--raw", str(ole_page_bin), "--base", "0x00130000",
            "--rips", hex(ole_syms["ole32_loop"]), "--legacy32", "--out", str(ole_aot),
        ], check=True, capture_output=True)
        ole_args = [str(ole_page_bin), "0x00130000", hex(ole_syms["ole32_fn0"] - 0x00130000), hex(ole_syms["ole32_fn1"] - 0x00130000)]
        ole_ref, _, _ = run_mode_guest("legacy32", leg_bin, 0, {"LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, "ole32:ref", ole_args)
        ole_t3, _, ole_t3_err = run_mode_guest("legacy32", leg_bin, 0, {"LC_HVDBT_AOT_CACHE": str(ole_aot), "LC_HVDBT_T2_STATS": "1"}, "ole32:t3", ole_args)
        ole_st = parse_aot_summary(ole_t3_err)
        assert ole_t3 == ole_ref and ole_st.get("hits_t3", 0) >= 1, (
            f"FAIL [ole32:live-t3] ref={ole_ref} got={ole_t3} st={ole_st}\n{ole_t3_err}"
        )

        # (e) Zero-overhead static x8/x9/v8..v15 renaming + CR0.TS=1 pre-probe/bailout audit for Legacy32:
        #     1) Unit-verify rename_legacy32_asm on x8/w8 + sequential NEON list `ld2 { v8.4s, v9.4s }` + d12 -> v24..v31!
        synth_s = (
            "\t.text\n_t3_loop:\n"
            "\tldr\tw8, [x0]\n"
            "\tld2.4s\t{ v8, v9 }, [x8]\n"
            "\tfadd\td12, d8, d9\n"
            "\tstr\td12, [x0, #16]\n"
            "\tret\n"
        )
        ren_txt, ren_ok = _t3c.rename_legacy32_asm(synth_s)
        assert ren_ok and "w15" in ren_txt and "[x15]" in ren_txt, f"Expected x8/w8 -> x15/w15 rename: {ren_txt}"
        assert not re.search(r"\b[xw][89]\b", ren_txt), f"Residual x8/x9 in {ren_txt}"
        assert not re.search(r"\b[vqdsbh](?:8|9|1[0-5])\b", ren_txt), f"Residual v8..v15 in {ren_txt}"
        assert "{ v24, v25 }" in ren_txt, f"Expected contiguous scratch v24,v25 for ld2 list: {ren_txt}"

        #     2) Real compiled Tier-3 loops under Ultimate Zero-Trap Dual-View Lazy-FPU:
        #        - Pure-integer NEON loop (`loop_sum_i32_32` & 64-bit `sum_i32_pf_loop`):
        #          strictly isolated to `v24..v31` (`vreg_mask & 0x00FFFFFF == 0`), `save_xmms == 0`, `save_ymm_hi == 0`,
        #          ZERO `CR0.TS` check/bailout instructions, and `t3_flags & 8 == 0` (recorded under BOTH TS=0 and TS=1)!
        #        - Real guest SSE loop (`loop_saxpy_f32_32`):
        #          ZERO `fmov x20, d0` pre-probe instructions on TS=0 hotpath, `t3_flags & 8 != 0` (`T3BIN_FLAG_GUEST_FP`, TS=0 view only)!
        for sym_nm, is_guest_fp in (("loop_sum_i32_32", False), ("loop_saxpy_f32_32", True)):
            s_rip = hex(leg_syms[sym_nm])
            a_ll = work / f"audit_{sym_nm}.ll"
            a_meta = work / f"audit_{sym_nm}.meta.json"
            a_out = work / f"audit_{sym_nm}.t3bin.json"
            subprocess.run([
                str(t3_lift_bin), "--raw", str(leg_bin), "--base", "0x00100000", "--rip", s_rip,
                "--legacy32", "--out-ll", str(a_ll), "--out-meta", str(a_meta),
            ], check=True, capture_output=True)
            t3d = _t3c.compile_loop(a_ll, a_meta, a_out, keep_temps=True, profitability_gate=True)
            cw = t3d["code_words"]
            fn_start = t3d["stats"]["wrapper_arm_insns"]
            wrapper_w = cw[:fn_start]
            assert t3d["stats"]["legacy32_x87_static_clean"] is True, f"Expected static clean rename for {sym_nm}"
            assert (t3d["stats"]["save_gprs_mask"] & 0xFC00) == 0, f"Unexpected x10..x15 save on Legacy32 {sym_nm}: {t3d['stats']}"
            assert (t3d["stats"]["restore_gprs_mask"] & 0xFC00) == 0, f"Unexpected x10..x15 restore on Legacy32 {sym_nm}: {t3d['stats']}"
            am_json = json.loads(a_meta.read_text())
            wr_m = am_json["gpr_write_mask"] & 0xFF
            ra_m = sum(1 << r for r in t3d["stats"].get("reg_args", []))
            assert (t3d["stats"]["restore_gprs_mask"] & ~(t3d["stats"]["save_gprs_mask"] | (wr_m & ra_m))) == 0, (
                f"Unexpected non-arg/unwritten restore GPR in {sym_nm}: {t3d['stats']}"
            )
            assert (t3d["stats"]["save_gprs_mask"] & (wr_m & ra_m)) == 0, (
                f"Arg-passed written GPR should NOT be saved to T3State on entry in {sym_nm}: {t3d['stats']}"
            )
            a_audit = _t3c.analyze_objdump(
                a_ll.with_suffix(".o"),
                had_rewritten_adrp=True,
                legacy32_x87_clean=True,
                pure_int_v24_only=(not is_guest_fp),
            )
            assert (a_audit["gpr_mask"] & ((1 << 8) | (1 << 9))) == 0, f"fn_words touched x8/x9 in {sym_nm}"
            assert (a_audit["vreg_mask"] & 0xFF00) == 0, f"fn_words touched v8..v15 in {sym_nm}"
            assert (t3d["stats"]["save_gprs_mask"] & ((1 << 8) | (1 << 9))) == 0, f"Unexpected x8/x9 save/restore in {sym_nm}"
            assert 0xB912E656 not in wrapper_w, f"Unexpected mon_fp_mode store overhead in {sym_nm}"
            # ZERO CR0.TS check/pre-probe instructions on BOTH pure-int NEON and TS=0 guest-FP Tier-3 blocks!
            assert 0x9E660014 not in wrapper_w, f"Unexpected fmov x20, d0 pre-probe in {sym_nm}"
            assert _t3c.enc_ldr_w(22, 18, 416) not in wrapper_w, f"Unexpected CTX_CR0 load in {sym_nm}"
            t3bin_hdr = struct.unpack_from("<8sQHHHHIII", a_out.with_suffix(".t3bin").read_bytes(), 0)
            t3_flags_val = t3bin_hdr[5]
            if is_guest_fp:
                assert (t3_flags_val & 8) != 0, f"Expected T3BIN_FLAG_GUEST_FP on {sym_nm}"
            else:
                assert (t3_flags_val & 8) == 0, f"Pure-int {sym_nm} must NOT set T3BIN_FLAG_GUEST_FP"
                assert (a_audit["vreg_mask"] & 0x00FFFFFF) == 0 and (a_audit["vreg_mask"] >> 24) != 0, (
                    f"Expected pure-int NEON strictly in v24..v31 for {sym_nm}: vreg_mask=0x{a_audit['vreg_mask']:08x}"
                )
                assert t3d["stats"]["save_xmms_mask"] == 0 and t3d["stats"]["save_ymm_hi_mask"] == 0, (
                    f"Expected 0 XMM/YMM save/restore on pure-int {sym_nm}: {t3d['stats']}"
                )

        # (f) Tier-3 Static Profitability Gate (`--profitability-gate`) + `aot_lookup_tiered` (`max_tier < 3`):
        #     1) Unvectorized short scalar memory loops (7z.exe 0x402e0f LZMA 16-bit match-copy) MUST be rejected under --profitability-gate,
        #        while HW-accelerated scalar CRC32 (`crc32l (%esi), %eax; addl $4, %esi; decl %ecx; jnz`) MUST be accepted!
        gate_s = work / "gate_probe.S"
        gate_o = work / "gate_probe.o"
        gate_bin = work / "gate_probe.bin"
        gate_s.write_text(
            ".code32\n.text\n"
            ".balign 16\n.globl lzma_copy16_loop\nlzma_copy16_loop:\n"
            "  movw (%esi), %ax\n"
            "  movw %ax, (%edi)\n"
            "  addl $2, %esi\n"
            "  addl $2, %edi\n"
            "  decl %ecx\n"
            "  jnz lzma_copy16_loop\n"
            "  ret\n"
            ".balign 16\n.globl clz_hw_loop\nclz_hw_loop:\n"
            "  movl (%esi), %edx\n"
            "  orl $1, %edx\n"
            "  bsrl %edx, %edx\n"
            "  addl %edx, %eax\n"
            "  addl $4, %esi\n"
            "  decl %ecx\n"
            "  jnz clz_hw_loop\n"
            "  ret\n"
            ".balign 16\n.globl tiny_scalar_loop\ntiny_scalar_loop:\n"
            "  addl $3, %eax\n"
            "  xorl %ecx, %eax\n"
            "  decl %ecx\n"
            "  jnz tiny_scalar_loop\n"
            "  ret\n"
        )
        subprocess.run([
            "xcrun", "clang", "-target", "i386-unknown-none-elf",
            "-c", str(gate_s), "-o", str(gate_o),
        ], check=True)
        gate_syms = link_elf32_flat(0x00401000, gate_o, gate_bin)
        gate_bin.write_bytes(gate_bin.read_bytes().ljust(4096, b"\x90"))
        lz_ll, lz_meta, lz_out = work / "lz.ll", work / "lz.meta.json", work / "lz.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(gate_bin), "--base", "0x00401000",
            "--rip", hex(gate_syms["lzma_copy16_loop"]),
            "--legacy32", "--out-ll", str(lz_ll), "--out-meta", str(lz_meta),
        ], check=True, capture_output=True)
        lz_gated = subprocess.run([
            sys.executable, str(t3_comp_py), "--ll", str(lz_ll), "--meta", str(lz_meta),
            "--out", str(lz_out), "--profitability-gate",
        ], capture_output=True, text=True)
        assert lz_gated.returncode != 0 and "profitability gate rejected" in lz_gated.stderr, (
            f"Expected --profitability-gate to reject scalar LZMA match-copy loop, got rc={lz_gated.returncode}: {lz_gated.stderr}"
        )

        ts_ll, ts_meta, ts_out = work / "ts.ll", work / "ts.meta.json", work / "ts.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(gate_bin), "--base", "0x00401000",
            "--rip", hex(gate_syms["tiny_scalar_loop"]),
            "--legacy32", "--out-ll", str(ts_ll), "--out-meta", str(ts_meta),
        ], check=True, capture_output=True)
        ts_gated = subprocess.run([
            sys.executable, str(t3_comp_py), "--ll", str(ts_ll), "--meta", str(ts_meta),
            "--out", str(ts_out), "--profitability-gate",
        ], capture_output=True, text=True)
        assert ts_gated.returncode != 0 and "profitability gate rejected" in ts_gated.stderr, (
            f"Expected --profitability-gate to reject tiny scalar loop, got rc={ts_gated.returncode}: {ts_gated.stderr}"
        )

        # Verify HW-accelerated scalar loop (`bsrl` -> ARM64 `clz`) AND `kern_poly_crc_hash` (`crc32_poly`) pass `--profitability-gate`!
        clz_ll, clz_meta, clz_out = work / "clz.ll", work / "clz.meta.json", work / "clz.out.json"
        subprocess.run([
            str(t3_lift_bin), "--raw", str(gate_bin), "--base", "0x00401000",
            "--rip", hex(gate_syms["clz_hw_loop"]),
            "--legacy32", "--out-ll", str(clz_ll), "--out-meta", str(clz_meta),
        ], check=True, capture_output=True)
        clz_t3 = _t3c.compile_loop(clz_ll, clz_meta, clz_out, profitability_gate=True)
        assert clz_t3["stats"]["has_vector_regs"] or "clz" in clz_t3["stats"]["hw_scalar_ops"], (
            f"Expected vectorization or hardware clz op in clz_hw_loop stats: {clz_t3['stats']}"
        )
        assert (clz_t3["stats"]["save_gprs_mask"] & 0xFC00) == 0 and (clz_t3["stats"]["restore_gprs_mask"] & 0xFC00) == 0

        poly_ir_ll = next((work / "ir").glob("*poly_crc_hash*.ll"))
        poly_ir_meta = poly_ir_ll.with_suffix(".meta.json")
        poly_t3 = _t3c.compile_loop(poly_ir_ll, poly_ir_meta, work / "poly_gate.out.json", profitability_gate=True)
        assert poly_t3["stats"]["x86_insns"] >= 10, f"Expected poly_crc_hash accepted by profitability gate: {poly_t3['stats']}"

        #     2) `aot_lookup_tiered`: running with `LC_HVDBT_LIVE_MAX_TIER=2` (or `1`) against a warm Tier-3 `.aot`
        #        MUST keep `hits_t3 == 0` (and `hits_t2 == 0` at `MAX_TIER=1`) while matching Rosetta 2 bit-for-bit!
        cap2_chk, _, cap2_err = run_flat(
            [str(engine_run), str(bench_img), "0"],
            {"ENGINE_FAST_FLAGS": "1", "ENGINE_STATS": "1", "LC_HVDBT_AOT_CACHE": str(merged_aot), "LC_HVDBT_LIVE_MAX_TIER": "2"},
            "hvdbt-max-tier-2",
        )
        assert cap2_chk == ro_chk, f"MAX_TIER=2 checksum mismatch: {cap2_chk} vs {ro_chk}"
        cap2_st = parse_aot_summary(cap2_err)
        assert cap2_st.get("hits_t3", -1) == 0, f"Expected hits_t3==0 under LC_HVDBT_LIVE_MAX_TIER=2, got: {cap2_err}"

        cap1_chk, _, cap1_err = run_flat(
            [str(engine_run), str(bench_img), "0"],
            {"ENGINE_FAST_FLAGS": "1", "ENGINE_STATS": "1", "LC_HVDBT_AOT_CACHE": str(merged_aot), "LC_HVDBT_LIVE_MAX_TIER": "1"},
            "hvdbt-max-tier-1",
        )
        assert cap1_chk == ro_chk, f"MAX_TIER=1 checksum mismatch: {cap1_chk} vs {ro_chk}"
        cap1_st = parse_aot_summary(cap1_err)
        assert cap1_st.get("hits_t3", -1) == 0 and cap1_st.get("hits_t2", -1) == 0, (
            f"Expected hits_t3==0 & hits_t2==0 under LC_HVDBT_LIVE_MAX_TIER=1, got: {cap1_err}"
        )

        print("PASS [t3-safety-guards]: KUSER_SHARED_DATA seqlock, pre-increment #PF, XP ole32 conditional stream, strict v24..v31 pure-int NEON isolation, 0-check Dual-View Lazy-FPU, minimal T3State saves, profitability gate, aot_lookup_tiered, and ARM64 self-branch verifier all enforced!")

        # ---- 4. Benchmarks: Rosetta 2 vs HVDBT Tier-2 vs HVDBT Tier-3 LLVM -O3 (64-bit + 32-bit WOW64/Legacy32) ----
        if not args.no_bench:
            workloads = [
                "poly_crc_hash",
                "dot_f64_scalar",
                "saxpy_f32_scalar",
                "sum_i32_stride",
                "diamond_cmov_mix",
                "avx2_fma_dot",
                "avx2_sgemm_4x4",
                "lzma_branchy_loop",
            ]
            configs = [
                ("rosetta",    ["arch", "-x86_64", str(flatrun), str(bench_img), "1"], {}),
                ("hvdbt_t2",   [str(engine_run), str(bench_img), "1"], {"ENGINE_FAST_FLAGS": "1", "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_NO_AOT": "1"}),
                ("hvdbt_t3",   [str(engine_run), str(bench_img), "1"], {"ENGINE_FAST_FLAGS": "1", "LC_HVDBT_AOT_CACHE": str(tier3_aot)}),
            ]
            samples = {name: {w: [] for w in workloads} for name, _, _ in configs}
            for _ in range(args.runs):
                for name, cmd, env in configs:
                    chk, b, _ = run_flat(cmd, env, f"bench:{name}")
                    if chk != ro_chk:
                        sys.stderr.write(f"FAIL [bench:{name}] checksum mismatch!\n")
                        return 1
                    for w in workloads:
                        samples[name][w].append(b[w])

            print(f"\n=== 64-bit Benchmark Results (Median of {args.runs} runs) ===")
            print("| Workload | Rosetta 2 | HVDBT Tier-2 | HVDBT Tier-3 LLVM -O3 | T3 Speedup vs T2 | T3 vs Rosetta |")
            print("|---|---:|---:|---:|---:|---:|")
            for w in workloads:
                ro = statistics.median(samples["rosetta"][w])
                t2 = statistics.median(samples["hvdbt_t2"][w])
                t3 = statistics.median(samples["hvdbt_t3"][w])
                spd_t2 = t2 / t3 if t3 > 0 else 0.0
                vs_ro = ro / t3 if t3 > 0 else 0.0
                print(f"| `{w}` | {ro:.2f} ms | {t2:.2f} ms | **{t3:.2f} ms** | **{spd_t2:.2f}x** | **{vs_ro:.2f}x** |")
            assert statistics.median(samples["hvdbt_t3"]["lzma_branchy_loop"]) < statistics.median(samples["hvdbt_t2"]["lzma_branchy_loop"]), \
                "Expected lzma_branchy_loop Tier-3 faster than Tier-2"
            assert statistics.median(samples["hvdbt_t3"]["avx2_fma_dot"]) < statistics.median(samples["rosetta"]["avx2_fma_dot"]), \
                "Expected avx2_fma_dot Tier-3 faster than Rosetta 2"
            assert statistics.median(samples["hvdbt_t3"]["avx2_sgemm_4x4"]) < statistics.median(samples["rosetta"]["avx2_sgemm_4x4"]), \
                "Expected avx2_sgemm_4x4 Tier-3 faster than Rosetta 2"

            print(f"\n=== 32-bit WOW64 & Legacy32 Benchmark Results (Median of {args.runs} runs) ===")
            print("| Mode / Workload | HVDBT Tier-2 | HVDBT Tier-3 LLVM -O3 | T3 Speedup vs T2 |")
            print("|---|---:|---:|---:|")
            for mode_name in ("wow64", "legacy32"):
                s32 = bench32_tables[mode_name]
                for w in ("sum_i32_32", "lzma_mix_32", "saxpy_f32_32"):
                    t2 = statistics.median(s32["t2"][w])
                    t3 = statistics.median(s32["t3"][w])
                    spd = t2 / t3 if t3 > 0 else 0.0
                    print(f"| `{mode_name}/{w}` | {t2:.2f} ms | **{t3:.2f} ms** | **{spd:.2f}x** |")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
