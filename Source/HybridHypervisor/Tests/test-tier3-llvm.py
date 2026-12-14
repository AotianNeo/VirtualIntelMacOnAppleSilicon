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
    }
    for (int i = 0; i < I32_N; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_ia[i] = (int32_t)(s >> 32);
    }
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

    printf("CHECKSUMS crc=%016lx dot=%016lx saxpy=%016lx sum=%016lx dia=%016lx flg=%016lx xmm=%016lx\n",
           (unsigned long)chk_crc, (unsigned long)chk_dot, (unsigned long)chk_saxpy,
           (unsigned long)chk_sum, (unsigned long)chk_dia, (unsigned long)chk_flg,
           (unsigned long)chk_xmm);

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
    pushq %rax
    pushq %rbx
    movq %cr2, %rax
    andq $~0xFFF, %rax
    cmpq $0x00090000, %rax
    jne .Lpf_bad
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

    for (uint32_t i = 0; i < 1024; i++)
        w32(ram, 0x00090000u + i * 4u, 0x10000u + i * 7u);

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
        if (i == 0x90u) continue; /* unmapped for #PF test */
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
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE7300u) {
        fprintf(stderr, "FAIL pf_runner rr=%d exit=0x%x bad_cr2=0x%llx bad_rip=0x%llx err=%s\n",
                rr, h.exit_val,
                (unsigned long long)r64(ram, 0x301F0), (unsigned long long)r64(ram, 0x301F8),
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    printf("PF_RESULTS cnt=%u sum=%016llx end_rdi=%016llx end_rcx=%016llx "
           "pf_cr2=%016llx pf_rdi=%016llx pf_rcx=%016llx pf_rax=%016llx pf_rip=%016llx "
           "pf_x0=%016llx%016llx end_x0=%016llx%016llx\n",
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
           (unsigned long long)r64(ram, 0x30248), (unsigned long long)r64(ram, 0x30240));
    engine_destroy(h.engine);
    return 0;
}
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


def run_flat(cmd: list[str], extra_env: dict[str, str], label: str) -> tuple[str, dict[str, float], str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("LC_HVDBT") or k.startswith("ENGINE_"):
            env.pop(k)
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

        # ---- 1. Run Offline Tier-3 LLVM 23 Optimizer on ALL 6 kernels ----
        target_syms = ",".join([
            "_kern_poly_crc_hash",
            "_kern_dot_f64_scalar",
            "_kern_saxpy_f32_scalar",
            "_kern_sum_i32_stride",
            "_kern_diamond_cmov_mix",
            "_kern_flag_exact_mix",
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
        opt_res = subprocess.run(opt_cmd, capture_output=True, text=True, check=True)
        print("=== Tier-3 LLVM 23 Offline Compilation Summary ===")
        for line in opt_res.stderr.splitlines():
            if line.startswith("[t3_"):
                print(" ", line)

        # Verify LLVM 23 actually auto-vectorized our scalar SSE/int loops!
        assert "fmla.2d" in opt_res.stderr, f"Expected NEON fmla.2d SLP vectorization:\n{opt_res.stderr}"
        assert "fmla.4s" in opt_res.stderr, f"Expected NEON fmla.4s LoopVectorize:\n{opt_res.stderr}"
        assert "add.4s" in opt_res.stderr, f"Expected NEON add.4s LoopVectorize:\n{opt_res.stderr}"
        assert "csel" in opt_res.stderr, f"Expected branchless csel if-conversion:\n{opt_res.stderr}"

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
        m_aotd = re.search(r"aot_direct=(\d+)", t3_summary)
        m_comp = re.search(r"compiled=(\d+)", t3_summary)
        aot_direct = int(m_aotd.group(1)) if m_aotd else 0
        compiled = int(m_comp.group(1)) if m_comp else -1
        if aot_direct < 5 or compiled != 0:
            sys.stderr.write(f"FAIL [tier3-aot] expected aot_direct>=5 and compiled=0, got:\n{t3_err}\n")
            return 1

        print(f"PASS [correctness]: 100% Rosetta 2 bit-for-bit match on ALL 6 kernels + edges(0..1000) + flags + alias + XMM sentinels!")
        print(f"  Checksums: {t3_chk}")
        print(f"  Tier-3 AOT telemetry (NO T2_EAGER): {t3_summary}")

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
        merged_chk, _, merged_err = run_flat(
            [str(engine_run), str(bench_img), "0"],
            {"ENGINE_FAST_FLAGS": "1", "LC_HVDBT_AOT_CACHE": str(merged_aot), "LC_HVDBT_T2_STATS": "1"},
            "hvdbt-merged-aot",
        )
        m_sum = next((l for l in merged_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
        mm_aotd = re.search(r"aot_direct=(\d+)", m_sum)
        mm_comp = re.search(r"compiled=(\d+)", m_sum)
        if merged_chk != ro_chk or (int(mm_aotd.group(1)) if mm_aotd else 0) < 5 or (int(mm_comp.group(1)) if mm_comp else -1) != 0:
            sys.stderr.write(f"FAIL [seed-merge-run] mismatch or compile fallback:\n{merged_chk}\n{merged_err}\n")
            return 1
        print(f"PASS [seed-merge]: Replaced {replaced} T2 blocks & carried {carried} T1 blocks in existing HVDBTAOT v2 cache ({insp.stdout.splitlines()[0].strip()})")

        # ---- 3. Bare-Metal Guest #PF Trap-Safety Verification Inside NEON-Vectorized Tier-3 Block ----
        pf_s, pf_o, pf_bin = work / "pf.S", work / "pf.o", work / "pf.bin"
        pf_c, pf_exe, pf_aot = work / "pf_runner.c", work / "pf_runner", work / "pf_tier3.aot"
        pf_s.write_text(PF_GUEST_S)
        pf_c.write_text(PF_RUNNER_C)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(pf_s), "-o", str(pf_o)], check=True)
        sym_addrs = link_elf64_flat(0x00100000, pf_o, pf_bin)
        pf_loop_rip = sym_addrs["sum_i32_pf_loop"]

        # Lift & compile sum_i32_pf_loop (CPL=3) into pf_tier3.aot!
        subprocess.run([
            str(tier3_opt),
            "--raw", str(pf_bin),
            "--base", "0x100000",
            "--rips", hex(pf_loop_rip),
            "--cpl", "3",
            "--out", str(pf_aot),
        ], check=True)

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
        pf_t3, pf_t3_err = run_pf({"LC_HVDBT_AOT_CACHE": str(pf_aot), "LC_HVDBT_T2_STATS": "1"}, "tier3-aot")
        if pf_t3 != pf_ref:
            sys.stderr.write(f"FAIL [pf:tier3-aot] mismatch vs Tier-1 reference!\nRef: {pf_ref}\nT3:  {pf_t3}\n{pf_t3_err}\n")
            return 1
        pf_sum = next((l for l in pf_t3_err.splitlines() if "[hvdbt-t2-summary]" in l), "")
        pm_aotd = re.search(r"aot_direct=(\d+)", pf_sum)
        pm_comp = re.search(r"compiled=(\d+)", pf_sum)
        pf_aotd = int(pm_aotd.group(1)) if pm_aotd else 0
        pf_comp = int(pm_comp.group(1)) if pm_comp else -1
        if pf_aotd < 1 or pf_comp != 0 or "cnt=1 " not in pf_t3 or "pf_rdi=0000000000090000 pf_rcx=000000000000001c" not in pf_t3:
            sys.stderr.write(f"FAIL [pf:tier3-aot] unexpected #PF state or aot_direct:\n{pf_t3}\n{pf_t3_err}\n")
            return 1
        print(f"PASS [pf-safety]: Mid-array #PF inside NEON-vectorized Tier-3 LLVM block matches Tier-1 BIT-FOR-BIT!")
        print(f"  {pf_t3}")
        print(f"  Tier-3 #PF telemetry: {pf_sum}")

        # ---- 4. Benchmarks: Rosetta 2 vs HVDBT Tier-2 vs HVDBT Tier-3 LLVM -O3 ----
        if not args.no_bench:
            workloads = [
                "poly_crc_hash",
                "dot_f64_scalar",
                "saxpy_f32_scalar",
                "sum_i32_stride",
                "diamond_cmov_mix",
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

            print(f"\n=== Benchmark Results (Median of {args.runs} runs) ===")
            print("| Workload | Rosetta 2 | HVDBT Tier-2 | HVDBT Tier-3 LLVM -O3 | T3 Speedup vs T2 | T3 vs Rosetta |")
            print("|---|---:|---:|---:|---:|---:|")
            for w in workloads:
                ro = statistics.median(samples["rosetta"][w])
                t2 = statistics.median(samples["hvdbt_t2"][w])
                t3 = statistics.median(samples["hvdbt_t3"][w])
                spd_t2 = t2 / t3 if t3 > 0 else 0.0
                vs_ro = ro / t3 if t3 > 0 else 0.0
                print(f"| `{w}` | {ro:.2f} ms | {t2:.2f} ms | **{t3:.2f} ms** | **{spd_t2:.2f}x** | **{vs_ro:.2f}x** |")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
