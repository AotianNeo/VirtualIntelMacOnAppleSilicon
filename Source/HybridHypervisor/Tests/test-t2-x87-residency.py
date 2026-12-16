#!/usr/bin/env python3
"""Track T2-C: Tier-2 x87 Cross-Backedge Loop Residency verification & benchmark suite.

Tests BOTH 64-bit Long Mode AND 32-bit Compat (WOW64 + Legacy32) modes against a native
Rosetta 2 x86_64 bit-for-bit oracle (and Tier-1 precise-flags oracle):

Workloads (64-bit & 32-bit):
  1. x87_dot_f64       - x87 fld + fmul + faddp dot-product loop (1 live-in + 1 push temp)
  2. x87_poly_horner   - Horner polynomial evaluation with ST(0)..ST(3) live across backedge
  3. x87_biquad_dsp    - Classic Direct Form II Transposed IIR biquad filter with ST(0)..ST(4) + FXCH
  4. x87_fcomi_branch  - Loop with fcomip + conditional branches inside x87-resident loop

Correctness torture tests (64-bit, WOW64 32-bit, AND Legacy32):
  - Mid-loop #PF on memory operand while x87 temp slot is pushed (rel_top != 0):
      Ring-0 #PF handler runs FXSAVE and verifies exact ST(0)..ST(2), TOP, FTW, FSW, MXCSR
      (plus R8..R15 / XMM8..15 sentinels in WOW64), maps the page, and resumes to exact result.
  - 8-slot x87 loop (exercises borrowed guest XMM save/restore on mid-loop #PF & normal exit).
  - FCW unmasked exception (#MF on CR0.NE=1) & non-RNE rounding modes (RM 0x067F / RP 0x0A7F):
      Check FCW changes on the same promoted loop, including PC=53 to PC=64.
      Verify that the preheader exits to Tier-1 for unmasked exceptions and extended precision.
  - MXCSR preservation: verifies MXCSR=0x1F80 and MXCSR=0x1F81 remain bit-exact after
      100,000 iterations of an inexact x87-resident Tier-2 loop.

Usage:
  python3 Source/HybridHypervisor/Tests/test-t2-x87-residency.py [--bench-iters N] [--no-t2-assert]
"""
import argparse
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HV_ROOT = HERE.parent
LINK32 = HERE / "x86/compat/link32.py"

# ---------------------------------------------------------------------------
# Native x86_64 Rosetta Oracle & Benchmark Reference (runs via `arch -x86_64`)
# ---------------------------------------------------------------------------
ROSETTA_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define N_ELEM 4096

static double g_a[N_ELEM] __attribute__((aligned(64)));
static double g_b[N_ELEM] __attribute__((aligned(64)));
static double g_out[N_ELEM] __attribute__((aligned(64)));

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t d2u(double d) {
    uint64_t u;
    memcpy(&u, &d, 8);
    return u;
}

static void init_arrays(void) {
    uint32_t s = 0x12345678u;
    for (int i = 0; i < N_ELEM; i++) {
        s = s * 1664525u + 1013904223u;
        int32_t ia = (int32_t)(s >> 16) - 32768;
        s = s * 1664525u + 1013904223u;
        int32_t ib = (int32_t)(s >> 16) - 32768;
        g_a[i] = (double)ia * (1.0 / 32768.0);
        g_b[i] = (double)ib * (1.0 / 32768.0);
        g_out[i] = 0.0;
    }
}

__attribute__((noinline))
static double k_dot(const double *a, const double *b, uint64_t n) {
    double res;
    __asm__ __volatile__(
        "fldz\n\t"
        ".p2align 4\n\t"
        "1:\n\t"
        "fldl (%[a])\n\t"
        "fmull (%[b])\n\t"
        "faddp %%st(0), %%st(1)\n\t"
        "addq $8, %[a]\n\t"
        "addq $8, %[b]\n\t"
        "decq %[n]\n\t"
        "jnz 1b\n\t"
        "fstpl %[res]\n\t"
        : [res] "=m"(res), [a] "+r"(a), [b] "+r"(b), [n] "+r"(n)
        :
        : "cc", "st", "st(1)", "memory"
    );
    return res;
}

__attribute__((noinline))
static double k_horner(const double *x, uint64_t n, const double *c) {
    double res;
    __asm__ __volatile__(
        "fldl 16(%[c])\n\t"  // c3 -> ST(3)
        "fldl 8(%[c])\n\t"   // c2 -> ST(2)
        "fldl 0(%[c])\n\t"   // c1 -> ST(1)
        "fldz\n\t"           // acc -> ST(0)
        ".p2align 4\n\t"
        "1:\n\t"
        "fldl (%[x])\n\t"          // ST(0)=x, ST(1)=acc, ST(2)=c1, ST(3)=c2, ST(4)=c3
        "fld %%st(4)\n\t"          // ST(0)=c3, ST(1)=x, ST(2)=acc, ST(3)=c1, ST(4)=c2, ST(5)=c3
        "fmul %%st(1), %%st(0)\n\t"// c3*x
        "fadd %%st(4), %%st(0)\n\t"// c3*x + c2
        "fmul %%st(1), %%st(0)\n\t"// (c3*x + c2)*x
        "fadd %%st(3), %%st(0)\n\t"// (c3*x + c2)*x + c1
        "fmulp %%st(0), %%st(1)\n\t"// ((c3*x + c2)*x + c1)*x
        "faddp %%st(0), %%st(1)\n\t"// acc += poly(x)
        "addq $8, %[x]\n\t"
        "decq %[n]\n\t"
        "jnz 1b\n\t"
        "fstpl %[res]\n\t"
        "fstp %%st(0)\n\t"
        "fstp %%st(0)\n\t"
        "fstp %%st(0)\n\t"
        : [res] "=m"(res), [x] "+r"(x), [n] "+r"(n)
        : [c] "r"(c)
        : "cc", "memory"
    );
    return res;
}

__attribute__((noinline))
static double k_biquad(const double *in, double *out, uint64_t n, const double *coef) {
    // coef: [0]=b0, [1]=b1, [2]=b2, [3]=a1, [4]=a2
    // Live across backedge: ST(0)=s1, ST(1)=s2, ST(2)=b0, ST(3)=a1, ST(4)=b1
    double res;
    const double *c_tail = coef + 2; // [0]=b2, [2]=a2 -> pack b2, a2 at c_pair[0..1]
    double c_pair[2] = { coef[2], coef[4] };
    (void)c_tail;
    __asm__ __volatile__(
        "fldl 8(%[coef])\n\t"   // b1 -> ST(4)
        "fldl 24(%[coef])\n\t"  // a1 -> ST(3)
        "fldl 0(%[coef])\n\t"   // b0 -> ST(2)
        "fldz\n\t"              // s2 -> ST(1)
        "fldz\n\t"              // s1 -> ST(0)
        ".p2align 4\n\t"
        "1:\n\t"
        "fldl (%[in])\n\t"           // ST0=x, ST1=s1, ST2=s2, ST3=b0, ST4=a1, ST5=b1
        "fld %%st(0)\n\t"            // ST0=x, ST1=x, ST2=s1, ST3=s2, ST4=b0, ST5=a1, ST6=b1
        "fmul %%st(4), %%st(0)\n\t"  // b0*x
        "faddp %%st(0), %%st(2)\n\t" // ST0=x, ST1=y=b0*x+s1, ST2=s2, ST3=b0, ST4=a1, ST5=b1
        "fld %%st(1)\n\t"            // ST0=y, ST1=x, ST2=y, ST3=s2, ST4=b0, ST5=a1, ST6=b1
        "fstl (%[out])\n\t"          // out[i] = y
        "fmul %%st(5), %%st(0)\n\t"  // a1*y
        ".byte 0xDE, 0xEB\n\t"       // Intel FSUBP ST(3), ST(0): ST(3) = s2 - a1*y, pop!
        "fld %%st(0)\n\t"            // ST0=x, ST1=x, ST2=y, ST3=s2-a1*y, ST4=b0, ST5=a1, ST6=b1
        "fmul %%st(6), %%st(0)\n\t"  // b1*x
        "faddp %%st(0), %%st(3)\n\t" // ST0=x, ST1=y, ST2=s1'=b1*x+s2-a1*y, ST3=b0, ST4=a1, ST5=b1
        "fmull 0(%[cp])\n\t"         // ST0=b2*x
        "fxch %%st(1)\n\t"           // ST0=y, ST1=b2*x, ST2=s1', ST3=b0, ST4=a1, ST5=b1
        "fmull 8(%[cp])\n\t"         // ST0=a2*y
        ".byte 0xDE, 0xE9\n\t"       // Intel FSUBP ST(1), ST(0): ST(1) = b2*x - a2*y = s2', pop!
        "fxch %%st(1)\n\t"           // ST0=s1', ST1=s2', ST2=b0, ST3=a1, ST4=b1
        "addq $8, %[in]\n\t"
        "addq $8, %[out]\n\t"
        "decq %[n]\n\t"
        "jnz 1b\n\t"
        "faddp %%st(0), %%st(1)\n\t" // s1 + s2
        "fstpl %[res]\n\t"
        "fstp %%st(0)\n\t"
        "fstp %%st(0)\n\t"
        "fstp %%st(0)\n\t"
        : [res] "=m"(res), [in] "+r"(in), [out] "+r"(out), [n] "+r"(n)
        : [coef] "r"(coef), [cp] "r"(c_pair)
        : "cc", "memory"
    );
    return res + out[-1];
}

__attribute__((noinline))
static double k_fcomi_branch(const double *x, uint64_t n, double thresh, double *out_max) {
    double sum, mx;
    double neg_init = -1e9;
    __asm__ __volatile__(
        "fldl %[th]\n\t"     // ST(2) = thresh
        "fldl %[ni]\n\t"     // ST(1) = max_val
        "fldz\n\t"           // ST(0) = sum
        ".p2align 4\n\t"
        "1:\n\t"
        "fldl (%[x])\n\t"          // ST0=x, ST1=sum, ST2=max_val, ST3=thresh
        "fld %%st(0)\n\t"          // ST0=x, ST1=x, ST2=sum, ST3=max_val, ST4=thresh
        ".byte 0xDF, 0xF3\n\t"     // FCOMIP ST(0), ST(3) (x vs max_val, pop)
        "jbe 2f\n\t"
        "fst %%st(2)\n\t"          // max_val = x
        "2:\n\t"
        "fld %%st(0)\n\t"          // ST0=x, ST1=x, ST2=sum, ST3=max_val, ST4=thresh
        ".byte 0xDF, 0xF4\n\t"     // FCOMIP ST(0), ST(4) (x vs thresh, pop)
        "jb 3f\n\t"
        "fadd %%st(0), %%st(1)\n\t"// sum += x
        "3:\n\t"
        "fstp %%st(0)\n\t"         // pop x -> ST0=sum, ST1=max_val, ST2=thresh
        "addq $8, %[x]\n\t"
        "decq %[n]\n\t"
        "jnz 1b\n\t"
        "fstpl %[sum]\n\t"
        "fstpl %[mx]\n\t"
        "fstp %%st(0)\n\t"
        : [sum] "=m"(sum), [mx] "=m"(mx), [x] "+r"(x), [n] "+r"(n)
        : [th] "m"(thresh), [ni] "m"(neg_init)
        : "cc", "memory"
    );
    *out_max = mx;
    return sum;
}

int main(int argc, char **argv) {
    int reps = argc > 1 ? atoi(argv[1]) : 250;
    uint16_t cw53 = 0x027Fu;
    __asm__ __volatile__("fldcw %0" : : "m"(cw53));
    init_arrays();
    double hcoef[3] = { 0.75, -0.375, 0.125 };
    double bcoef[5] = { 0.0674552738890719, 0.1349105477781438, 0.0674552738890719, -1.1429805025399011, 0.4128015980961888 };
    double thresh = 0.125;

    // Warmup
    double d0 = k_dot(g_a, g_b, N_ELEM);
    double h0 = k_horner(g_a, N_ELEM, hcoef);
    double b0 = k_biquad(g_a, g_out, N_ELEM, bcoef);
    double mx0 = 0.0;
    double f0 = k_fcomi_branch(g_a, N_ELEM, thresh, &mx0);

    uint64_t t0, dt;
    volatile double sink = 0.0;

    t0 = now_ns();
    for (int r = 0; r < reps; r++) sink = k_dot(g_a, g_b, N_ELEM);
    dt = now_ns() - t0;
    printf("BENCH x87_dot_f64 bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)d2u(d0), (double)dt / ((double)reps * N_ELEM), (double)dt / 1e6);

    t0 = now_ns();
    for (int r = 0; r < reps; r++) sink = k_horner(g_a, N_ELEM, hcoef);
    dt = now_ns() - t0;
    printf("BENCH x87_poly_horner bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)d2u(h0), (double)dt / ((double)reps * N_ELEM), (double)dt / 1e6);

    t0 = now_ns();
    for (int r = 0; r < reps; r++) sink = k_biquad(g_a, g_out, N_ELEM, bcoef);
    dt = now_ns() - t0;
    printf("BENCH x87_biquad_dsp bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)d2u(b0), (double)dt / ((double)reps * N_ELEM), (double)dt / 1e6);

    t0 = now_ns();
    for (int r = 0; r < reps; r++) sink = k_fcomi_branch(g_a, N_ELEM, thresh, &mx0);
    dt = now_ns() - t0;
    printf("BENCH x87_fcomi_branch bits=%016llx max_bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)d2u(f0), (unsigned long long)d2u(mx0),
           (double)dt / ((double)reps * N_ELEM), (double)dt / 1e6);
    (void)sink;
    return 0;
}
"""

# ---------------------------------------------------------------------------
# 64-bit & WOW64 (32-bit Long-Mode Compat) Bare-Metal Guest Assembly
#   Memory layout (identity-mapped 0x000000..0x3FFFFF, 4 MiB):
#     0x010000 : GDT (64-bit Ring-0/3 + 32-bit Compat Ring-3)
#     0x011000 : IDT (256 x 16B)
#     0x012000 : TSS64
#     0x020000..0x025000 : PML4, PDPT, PD, PT0 (0..2M), PT1 (2M..4M)
#     0x030000 : Result / diagnostic / FXSAVE snapshot area
#     0x080000 : Ring-0 stack top (0x7F000), Ring-3 stack top (0x88000)
#     0x090000 : Guard page A (initially UNMAPPED for 64-bit mid-loop #PF)
#     0x091000 : Guard page B (initially UNMAPPED for 64-bit 8-slot #PF)
#     0x092000 : Guard page C (initially UNMAPPED for WOW64 mid-loop #PF)
#     0x093000 : Guard page D (initially UNMAPPED for WOW64 8-slot #PF)
#     0x100000 : Guest flat binary (_start)
#     0x200000 : Input array A (4096 doubles = 32 KiB)
#     0x210000 : Input array B (4096 doubles = 32 KiB)
#     0x220000 : Output array  (4096 doubles = 32 KiB)
#     0x230000 : Constants & scratch (aligned 64B)
#     Port 0xE0: Benchmark marker outl(id, 0xE0) -> host records exact mach_absolute_time!
#     Port 0xF4: Exit!
# ---------------------------------------------------------------------------
GUEST64_S = r"""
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

    /* Enable CR0.NE (bit 5) for direct #MF delivery on unmasked x87 exceptions, clear EM/TS */
    movq %cr0, %rax
    andq $~0x0C, %rax
    orq  $0x22, %rax
    movq %rax, %cr0

    /* Install IDT entry 14 (#PF) -> pf_handler, entry 16 (#MF) -> mf_handler */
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

    leaq mf_handler(%rip), %rax
    movw %ax, 16*16(%rdi)
    movw $0x0008, 16*16+2(%rdi)
    movb $0, 16*16+4(%rdi)
    movb $0x8E, 16*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 16*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 16*16+8(%rdi)
    movl $0, 16*16+12(%rdi)

    /* Ring-0 TSS RSP0 */
    movq $0x0007F000, 0x00012004

    /* Seed 64-bit Ring-3 entry target for WOW64 Heaven's Gate return */
    leaq gate64_done(%rip), %rax
    movq %rax, 0x000300F8

    /* Drop to 64-bit Ring-3 (CS=0x33, SS=0x2B, IOPL=3, IF=0) */
    movw $0x2B, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushq $0x2B
    pushq $0x00088000
    pushq $0x00003002
    pushq $0x33
    leaq user64_main(%rip), %rax
    pushq %rax
    iretq

.balign 16
pf_handler:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    movq %cr2, %rax
    andq $~0xFFF, %rax

    /* Case A: 0x90000 -> 64-bit mid-loop #PF inside x87 dot */
    cmpq $0x00090000, %rax
    jne .Lpf_chk_b
    incl 0x00030100
    fxsave64 0x00031000
    /* Map 0x90000 RWU and populate with g_b[512..1023] */
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    movq $0x00211000, %rbx
    movq $0x00090000, %rcx
    movl $512, %eax
1:  movq (%rbx), %rdx
    movq %rdx, (%rcx)
    addq $8, %rbx
    addq $8, %rcx
    decl %eax
    jnz 1b
    jmp .Lpf_ret

.Lpf_chk_b:
    /* Case B: 0x91000 -> 64-bit 8-slot x87 #PF (tests borrowed XMM15 restore!) */
    cmpq $0x00091000, %rax
    jne .Lpf_chk_c
    incl 0x00030104
    fxsave64 0x00031400
    movq $0x00091007, 0x00023000 + 0x91*8
    invlpg 0x00091000
    movq $0x00201000, %rbx
    movq $0x00091000, %rcx
    movl $512, %eax
2:  movq (%rbx), %rdx
    movq %rdx, (%rcx)
    addq $8, %rbx
    addq $8, %rcx
    decl %eax
    jnz 2b
    jmp .Lpf_ret

.Lpf_chk_c:
    /* Case C: 0x92000 -> WOW64 32-bit mid-loop #PF inside x87 dot */
    cmpq $0x00092000, %rax
    jne .Lpf_chk_d
    incl 0x00030108
    /* Snapshot R8..R15 & XMM8..15 & x87 via FXSAVE64 */
    fxsave64 0x00031800
    movq %r8,  0x00030600
    movq %r9,  0x00030608
    movq %r10, 0x00030610
    movq %r11, 0x00030618
    movq %r12, 0x00030620
    movq %r13, 0x00030628
    movq %r14, 0x00030630
    movq %r15, 0x00030638
    movq $0x00092007, 0x00023000 + 0x92*8
    invlpg 0x00092000
    movq $0x00211000, %rbx
    movq $0x00092000, %rcx
    movl $512, %eax
3:  movq (%rbx), %rdx
    movq %rdx, (%rcx)
    addq $8, %rbx
    addq $8, %rcx
    decl %eax
    jnz 3b
    jmp .Lpf_ret

.Lpf_chk_d:
    /* Case D: 0x93000 -> WOW64 32-bit 8-slot x87 #PF (tests borrowed XMM15 restore!) */
    cmpq $0x00093000, %rax
    jne .Lpf_bad
    incl 0x0003010C
    fxsave64 0x00031C00
    movq $0x00093007, 0x00023000 + 0x93*8
    invlpg 0x00093000
    movq $0x00201000, %rbx
    movq $0x00093000, %rcx
    movl $512, %eax
4:  movq (%rbx), %rdx
    movq %rdx, (%rcx)
    addq $8, %rbx
    addq $8, %rcx
    decl %eax
    jnz 4b
    jmp .Lpf_ret

.Lpf_bad:
    movq %rax, 0x000301F0
    movq 32(%rsp), %rax
    movq %rax, 0x000301F8
    movl $0xDEAD000E, %eax
    outl %eax, $0xF4
1:  jmp 1b

.Lpf_ret:
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $8, %rsp
    iretq

.balign 16
mf_handler:
    pushq %rax
    incl 0x00030110
    fnstsw %ax
    movw %ax, 0x00030114
    fnclex
    /* Restore masked FCW=0x037F so loop completes cleanly after proving #MF delivery */
    fldcw 0x00230040
    popq %rax
    iretq

.balign 16
gdt_desc:
    .word 71
    .quad 0x00010000
idt_desc:
    .word 2047
    .quad 0x00011000

/* =========================================================================
 * 64-BIT RING-3 WORKLOADS & TORTURE TESTS
 * ========================================================================= */
.code64
.balign 16
user64_main:
    /* Set clean MXCSR=0x1F80, FCW=0x027F (53-bit double precision: matches IEEE-754 f64 & Win32 CRT bit-for-bit) */
    fninit
    fldcw 0x002301D0
    ldmxcsr 0x00230048

    /* --- 64-bit Correctness + Benchmark 1: x87_dot_f64 --- */
    /* Warmup + capture result (also tests non-default TOP=5 with 2 sentinels below!) */
    fldl 0x00230050            /* sentinel S_A = 123.5 -> ST(2) */
    fldl 0x00230058            /* sentinel S_B = -456.25 -> ST(1) */
    movq $0x00200000, %rsi
    movq $0x00210000, %rdi
    movl $4096, %ecx
    call k64_dot
    fstpl 0x00030200           /* dot64_bits */
    fstpl 0x00030208           /* sentinel S_B check */
    fstpl 0x00030210           /* sentinel S_A check */

    /* Timed loop for x87_dot_f64 */
    movl $101, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx      /* reps */
.Lb64_dot:
    movq $0x00200000, %rsi
    movq $0x00210000, %rdi
    movl $4096, %ecx
    call k64_dot
    fstp %st(0)
    decl %ebx
    jnz .Lb64_dot
    movl $201, %eax
    outl %eax, $0xE0

    /* --- 64-bit Correctness + Benchmark 2: x87_poly_horner --- */
    movq $0x00200000, %rsi
    movq $0x00230000, %rdx
    movl $4096, %ecx
    call k64_horner
    fstpl 0x00030218

    movl $102, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lb64_horner:
    movq $0x00200000, %rsi
    movq $0x00230000, %rdx
    movl $4096, %ecx
    call k64_horner
    fstp %st(0)
    decl %ebx
    jnz .Lb64_horner
    movl $202, %eax
    outl %eax, $0xE0

    /* --- 64-bit Correctness + Benchmark 3: x87_biquad_dsp --- */
    movq $0x00200000, %rsi
    movq $0x00220000, %rdi
    movq $0x00230018, %rdx
    movl $4096, %ecx
    call k64_biquad
    fstpl 0x00030220

    movl $103, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lb64_biquad:
    movq $0x00200000, %rsi
    movq $0x00220000, %rdi
    movq $0x00230018, %rdx
    movl $4096, %ecx
    call k64_biquad
    fstp %st(0)
    decl %ebx
    jnz .Lb64_biquad
    movl $203, %eax
    outl %eax, $0xE0

    /* --- 64-bit Correctness + Benchmark 4: x87_fcomi_branch --- */
    movq $0x00200000, %rsi
    movl $4096, %ecx
    call k64_fcomi
    fstpl 0x00030228           /* sum */
    fstpl 0x00030230           /* max */

    movl $104, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lb64_fcomi:
    movq $0x00200000, %rsi
    movl $4096, %ecx
    call k64_fcomi
    fstp %st(0)
    fstp %st(0)
    decl %ebx
    jnz .Lb64_fcomi
    movl $204, %eax
    outl %eax, $0xE0

    /* --- 64-bit Torture 1: Mid-loop #PF inside x87-resident Tier-2 loop --- */
    /* Seed MXCSR=0x1F81 (IE=1, PE=0) and sentinel below stack! */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x0023004C         /* 0x1F81 */
    fldl 0x00230050            /* sentinel 123.5 -> ST(1) during dot */
    /* Point rsi to g_a[0..1023], rdi to 0x0008F000 (512 doubles copied from g_b[0..511], then 0x90000 unmapped!) */
    movq $0x00200000, %rsi
    movq $0x0008F000, %rdi
    movl $1024, %ecx
    call k64_dot
    fstpl 0x00030240           /* dot_pf64_res (must equal exact dot(0..1023)!) */
    fstpl 0x00030248           /* sentinel 123.5 intact */
    stmxcsr 0x00030250         /* must still be 0x1F81! */

    /* --- 64-bit Torture 1B: 8-slot x87 loop with borrowed XMM15 + mid-loop #PF --- */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x00230048
    movdqa 0x00230080, %xmm15  /* sentinel XMM15 = {0xDEADBEEF11223344, 0xCAFEBABE55667788} */
    movdqa 0x00230090, %xmm14  /* sentinel XMM14 */
    movq $0x00090000, %rsi     /* wait: use 0x00090000..0x00091FFF -> 0x90000 mapped, 0x91000 unmapped! */
    /* Actually seed 0x0008E000..0x0008EFFF? Easier: copy g_a[0..511] at 0x00090000? Wait, 0x90000 has g_b[512..1023]!
       Use 0x00090000 for 512 elems, then 0x00091000 unmapped -> pf_handler maps 0x91000 with g_a[512..1023]! */
    movq $0x00090000, %rsi
    movl $1024, %ecx
    call k64_slot8
    fstpl 0x00030260           /* slot8_res64 */
    movdqa %xmm15, 0x00030270  /* verify XMM15 intact! */
    movdqa %xmm14, 0x00030280  /* verify XMM14 intact! */

    /* --- 64-bit Torture 2A: FCW unmasked #ZM -> Preheader bail -> #MF delivery --- */
    fninit
    /* First warm k64_div_loop with masked FCW=0x027F so it promotes to Tier-2! */
    fldcw 0x002301D0
    movq $0x002300A0, %rsi     /* non-zero divisors (16 doubles = 2.0) */
    movl $16, %ecx
    call k64_div_loop
    fstp %st(0)
    /* Now unmask #ZM (FCW=0x027B) and divide by 0.0 inside the SAME Tier-2-promoted loop! */
    fldcw 0x00230042           /* 0x027B: ZM unmasked! */
    movq $0x00230120, %rsi     /* zeros (16 doubles = 0.0) */
    movl $16, %ecx
    call k64_div_loop
    fstp %st(0)
    fldcw 0x00230040

    /* --- 64-bit Torture 2B: Non-RNE rounding modes (RM 0x067F and RP 0x0A7F) --- */
    /* First warm k64_round_loop under RNE (0x027F) so it promotes to Tier-2! */
    fninit
    fldcw 0x002301D0           /* 0x027F RNE */
    movq $0x002301A0, %rsi     /* 1.0, 1e-16 */
    movl $1000, %ecx
    call k64_round_loop
    fstpl 0x00030290           /* RNE: 1.0 + 1000 * 1e-16 = 1.0 */

    /* Change only PC, then reuse the same translated backedge. */
    fldcw 0x00230040           /* 0x037F RNE */
    movq $0x002301A0, %rsi     /* 1.0, 1e-16 */
    movl $1000, %ecx
    call k64_round_loop
    fstpl 0x000302D0           /* PC=64: keep the extra bits until the binary64 store */

    /* Preserve every bit across a plain 80-bit load/store even in PC=53.
       Then change precision in a straight-line span with a live ST(0). */
    fldcw 0x002301D0
    fldt 0x002301E0
    fstpt 0x000302E0
    fldl 0x002301A0
    fldcw 0x00230040
    faddl 0x002301A8
    fsubl 0x002301A0
    fstpl 0x000302D8

    fldcw 0x00230044           /* 0x0A7F RP (+inf) */
    movq $0x002301A0, %rsi     /* 1.0, +1e-16 */
    movl $1000, %ecx
    call k64_round_loop
    fstpl 0x00030298           /* RP: 1.0 + 1000 * 2^-52 */

    fldcw 0x00230046           /* 0x067F RM (-inf) */
    movq $0x002301B0, %rsi     /* -1.0, -1e-16 */
    movl $1000, %ecx
    call k64_round_loop
    fstpl 0x000302A0           /* RM: -1.0 - 1000 * 2^-52 */
    fldcw 0x00230040

    /* --- 64-bit Torture 3: MXCSR preservation after 100,000 iterations --- */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x00230048         /* 0x1F80 (all sticky flags clear) */
    movl $100000, %ecx
    call k64_mxcsr_100k
    fstpl 0x000302A8
    stmxcsr 0x000302B0         /* MUST be 0x1F80 */

    ldmxcsr 0x0023004C         /* 0x1F81 (IE=1, PE=0) */
    movl $100000, %ecx
    call k64_mxcsr_100k
    fstpl 0x000302B8
    stmxcsr 0x000302C0         /* MUST be 0x1F81 */
    ldmxcsr 0x00230048

    /* =====================================================================
     * TRANSITION TO 32-BIT WOW64 COMPAT MODE (CS=0x23) WITH R8..R15 & XMM8..15 SENTINELS
     * ===================================================================== */
    movabsq $0x08080808CAFEBABE, %r8
    movabsq $0x09090909DEADBEEF, %r9
    movabsq $0x10101010AAAABBBB, %r10
    movabsq $0x11111111CCCCDDDD, %r11
    movabsq $0x1212121200288000, %r12
    movabsq $0x131313130009FDA0, %r13
    movabsq $0x1414141455667788, %r14
    movq    $0x00030000, %r15
    movdqa  0x00230080, %xmm15
    movdqa  0x00230090, %xmm14
    movdqa  0x00230080, %xmm8

    /* Far jump to 32-bit compat CS=0x23 */
    leaq compat32_main(%rip), %rax
    movl %eax, 0x000300E0
    movw $0x0023, 0x000300E4
    movq $0x000300E0, %rax
    ljmpl *(%rax)

.balign 16
gate64_done:
    /* Save final WOW64 R8..R15 & XMM8/14/15 sentinels for host verification */
    movq %r8,  0x00030640
    movq %r9,  0x00030648
    movq %r10, 0x00030650
    movq %r11, 0x00030658
    movq %r12, 0x00030660
    movq %r13, 0x00030668
    movq %r14, 0x00030670
    movq %r15, 0x00030678
    movdqa %xmm15, 0x00030680
    movdqa %xmm14, 0x00030690
    movdqa %xmm8,  0x000306A0

    movl $0x00000000, %eax
    outl %eax, $0xF4
1:  jmp 1b

/* ---- 64-bit Kernels ---- */
.balign 16
k64_dot:
    fldz
.balign 16
.Lk64_dot:
    fldl (%rsi)
    fmull (%rdi)
    faddp %st(0), %st(1)
    addq $8, %rsi
    addq $8, %rdi
    decl %ecx
    jnz .Lk64_dot
    ret

.balign 16
k64_horner:
    fldl 16(%rdx)
    fldl 8(%rdx)
    fldl 0(%rdx)
    fldz
.balign 16
.Lk64_horner:
    fldl (%rsi)
    fld %st(4)
    fmul %st(1), %st(0)
    fadd %st(4), %st(0)
    fmul %st(1), %st(0)
    fadd %st(3), %st(0)
    fmulp %st(0), %st(1)
    faddp %st(0), %st(1)
    addq $8, %rsi
    decl %ecx
    jnz .Lk64_horner
    fstp %st(3)
    fstp %st(0)
    fstp %st(0)
    ret

.balign 16
k64_biquad:
    /* rdx: [0]=b0,[8]=b1,[16]=b2,[24]=a1,[32]=a2; r8 = ptr to {b2, a2} at 0x00230070 */
    fldl 8(%rdx)
    fldl 24(%rdx)
    fldl 0(%rdx)
    fldz
    fldz
    movq $0x00230070, %r8
.balign 16
.Lk64_biquad:
    fldl (%rsi)
    fld %st(0)
    fmul %st(4), %st(0)
    faddp %st(0), %st(2)
    fld %st(1)
    fstl (%rdi)
    fmul %st(5), %st(0)
    .byte 0xDE, 0xEB
    fld %st(0)
    fmul %st(6), %st(0)
    faddp %st(0), %st(3)
    fmull 0(%r8)
    fxch %st(1)
    fmull 8(%r8)
    .byte 0xDE, 0xE9
    fxch %st(1)
    addq $8, %rsi
    addq $8, %rdi
    decl %ecx
    jnz .Lk64_biquad
    faddp %st(0), %st(1)
    faddl -8(%rdi)
    fstp %st(3)
    fstp %st(0)
    fstp %st(0)
    ret

.balign 16
k64_fcomi:
    fldl 0x00230030     /* thresh = 0.125 -> ST(2) */
    fldl 0x00230038     /* -1e9 -> ST(1) */
    fldz                /* sum = 0 -> ST(0) */
.balign 16
.Lk64_fcomi:
    fldl (%rsi)
    fld %st(0)
    .byte 0xDF, 0xF3    /* FCOMIP ST(0), ST(3) */
    jbe .Lk64_nomax
    fst %st(2)
.Lk64_nomax:
    fld %st(0)
    .byte 0xDF, 0xF4    /* FCOMIP ST(0), ST(4) */
    jb .Lk64_noadd
    fadd %st(0), %st(1)
.Lk64_noadd:
    fstp %st(0)
    addq $8, %rsi
    decl %ecx
    jnz .Lk64_fcomi
    /* Return ST(0)=sum, ST(1)=max (pop thresh at ST(2)) */
    fxch %st(2)
    fstp %st(0)
    fxch %st(1)
    ret

/* 8-slot x87 kernel: 7 live-in slots ST(0)..ST(6) + 1 push slot = ALL 8 slots used! */
.balign 16
k64_slot8:
    fld1                /* ST(6)=1 */
    fld1; fadd %st(0), %st(0) /* ST(5)=2 */
    fld1                /* ST(4)=1 */
    fld1                /* ST(3)=1 */
    fld1                /* ST(2)=1 */
    fld1                /* ST(1)=1 */
    fldz                /* ST(0)=acc */
.balign 16
.Lk64_slot8:
    fldl (%rsi)         /* push into 8th slot! ST0=x, ST1=acc, ST2..7=live */
    fadd %st(2), %st(0)
    fadd %st(3), %st(0)
    fadd %st(4), %st(0)
    fadd %st(5), %st(0)
    fadd %st(6), %st(0)
    fadd %st(7), %st(0)
    faddp %st(0), %st(1)/* pop -> ST0=acc + x + 7 */
    addq $8, %rsi
    decl %ecx
    jnz .Lk64_slot8
    fstp %st(6)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    ret

.balign 16
k64_div_loop:
    fld1
.balign 16
.Lk64_div:
    fstp %st(0)
    fld1
    fdivl (%rsi)
    addq $8, %rsi
    decl %ecx
    jnz .Lk64_div
    ret

.balign 16
k64_round_loop:
    fldl 0(%rsi)        /* start (1.0 or -1.0) */
.balign 16
.Lk64_round:
    faddl 8(%rsi)       /* += +-1e-16 */
    decl %ecx
    jnz .Lk64_round
    ret

.balign 16
k64_mxcsr_100k:
    fldl 0x00230000     /* 0.75 */
    fldl 0x00230008     /* -0.375 */
.balign 16
.Lk64_mxcsr:
    fldl 0x00230010     /* 0.125 */
    fmul %st(2), %st(0)
    faddp %st(0), %st(1)
    fmul %st(1), %st(0)
    decl %ecx
    jnz .Lk64_mxcsr
    fstp %st(1)
    ret

/* =========================================================================
 * 32-BIT WOW64 COMPAT MODE WORKLOADS & TORTURE TESTS
 * ========================================================================= */
.code32
.balign 16
compat32_main:
    fninit
    fldcw 0x002301D0
    ldmxcsr 0x00230048

    /* --- 32-bit WOW64 Correctness + Benchmark 1: x87_dot_f64 --- */
    fldl 0x00230050
    fldl 0x00230058
    movl $0x00200000, %esi
    movl $0x00210000, %edi
    movl $4096, %ecx
    call k32_dot
    fstpl 0x00030300
    fstpl 0x00030308
    fstpl 0x00030310

    movl $111, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lb32_dot:
    movl $0x00200000, %esi
    movl $0x00210000, %edi
    movl $4096, %ecx
    call k32_dot
    fstp %st(0)
    decl %ebx
    jnz .Lb32_dot
    movl $211, %eax
    outl %eax, $0xE0

    /* --- 32-bit WOW64 Correctness + Benchmark 2: x87_poly_horner --- */
    movl $0x00200000, %esi
    movl $0x00230000, %edx
    movl $4096, %ecx
    call k32_horner
    fstpl 0x00030318

    movl $112, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lb32_horner:
    movl $0x00200000, %esi
    movl $0x00230000, %edx
    movl $4096, %ecx
    call k32_horner
    fstp %st(0)
    decl %ebx
    jnz .Lb32_horner
    movl $212, %eax
    outl %eax, $0xE0

    /* --- 32-bit WOW64 Correctness + Benchmark 3: x87_biquad_dsp --- */
    movl $0x00200000, %esi
    movl $0x00220000, %edi
    movl $0x00230018, %edx
    movl $4096, %ecx
    call k32_biquad
    fstpl 0x00030320

    movl $113, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lb32_biquad:
    movl $0x00200000, %esi
    movl $0x00220000, %edi
    movl $0x00230018, %edx
    movl $4096, %ecx
    call k32_biquad
    fstp %st(0)
    decl %ebx
    jnz .Lb32_biquad
    movl $213, %eax
    outl %eax, $0xE0

    /* --- 32-bit WOW64 Correctness + Benchmark 4: x87_fcomi_branch --- */
    movl $0x00200000, %esi
    movl $4096, %ecx
    call k32_fcomi
    fstpl 0x00030328
    fstpl 0x00030330

    movl $114, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lb32_fcomi:
    movl $0x00200000, %esi
    movl $4096, %ecx
    call k32_fcomi
    fstp %st(0)
    fstp %st(0)
    decl %ebx
    jnz .Lb32_fcomi
    movl $214, %eax
    outl %eax, $0xE0

    /* --- WOW64 Torture 1: Mid-loop #PF on 0x92000 (with R8..R15 + XMM8..15 sentinels!) --- */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x0023004C         /* 0x1F81 */
    fldl 0x00230050
    movl $0x00200000, %esi
    movl $0x00091000, %edi     /* Wait: copy g_b[0..511] at 0x00091000? No, use 0x0008E000? Let's use 0x00091000..0x00092FFF?
                                  Wait: 0x00091000 was mapped with g_a[512..1023] earlier!
                                  Let's use a fresh mapped page 0x00091000? No, host pre-populates 0x00091000?
                                  Better: use 0x0008F000? No, 0x00092000 is unmapped! Put g_b[0..511] at 0x00091000? No, 0x00091000 was Case B!
                                  Use 0x00091000 -> overwrite 0x00091000 with g_b[0..511] right here! */
    pushl %ecx
    movl $0x00210000, %eax
    movl $0x00091000, %edx
    movl $1024, %ecx
1:  movl (%eax), %ebx
    movl %ebx, (%edx)
    addl $4, %eax
    addl $4, %edx
    decl %ecx
    jnz 1b
    popl %ecx
    movl $0x00200000, %esi
    movl $0x00091000, %edi     /* 0x91000 has g_b[0..511], 0x92000 is UNMAPPED -> Case C #PF! */
    movl $1024, %ecx
    call k32_dot
    fstpl 0x00030340
    fstpl 0x00030348
    stmxcsr 0x00030350

    /* --- WOW64 Torture 1B: 8-slot x87 + #PF on 0x93000 --- */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x00230048
    movl $0x00092000, %esi     /* 0x92000 has g_b[512..1023], 0x93000 is UNMAPPED -> Case D #PF! */
    movl $1024, %ecx
    call k32_slot8
    fstpl 0x00030360

    /* --- WOW64 Torture 2A: FCW unmasked #ZM -> #MF --- */
    fninit
    fldcw 0x002301D0
    movl $0x002300A0, %esi
    movl $16, %ecx
    call k32_div_loop
    fstp %st(0)
    fldcw 0x00230042
    movl $0x00230120, %esi
    movl $16, %ecx
    call k32_div_loop
    fstp %st(0)
    fldcw 0x00230040

    /* --- WOW64 Torture 2B: Non-RNE rounding modes --- */
    fninit
    fldcw 0x002301D0
    movl $0x002301A0, %esi
    movl $1000, %ecx
    call k32_round_loop
    fstpl 0x00030390

    /* Change only PC, then reuse the same translated backedge. */
    fldcw 0x00230040
    movl $0x002301A0, %esi
    movl $1000, %ecx
    call k32_round_loop
    fstpl 0x000303D0

    /* Preserve every bit across a plain 80-bit load/store even in PC=53.
       Then change precision in a straight-line span with a live ST(0). */
    fldcw 0x002301D0
    fldt 0x002301E0
    fstpt 0x000303E0
    fldl 0x002301A0
    fldcw 0x00230040
    faddl 0x002301A8
    fsubl 0x002301A0
    fstpl 0x000303D8

    fldcw 0x00230044
    movl $0x002301A0, %esi
    movl $1000, %ecx
    call k32_round_loop
    fstpl 0x00030398

    fldcw 0x00230046
    movl $0x002301B0, %esi
    movl $1000, %ecx
    call k32_round_loop
    fstpl 0x000303A0
    fldcw 0x00230040

    /* --- WOW64 Torture 3: MXCSR preservation 100k --- */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x00230048
    movl $100000, %ecx
    call k32_mxcsr_100k
    fstpl 0x000303A8
    stmxcsr 0x000303B0

    ldmxcsr 0x0023004C
    movl $100000, %ecx
    call k32_mxcsr_100k
    fstpl 0x000303B8
    stmxcsr 0x000303C0
    ldmxcsr 0x00230048

    /* Heaven's Gate back to 64-bit Ring-3 CS=0x33 -> gate64_done */
    ljmp $0x0033, $gate64_done

/* ---- 32-bit Kernels ---- */
.balign 16
k32_dot:
    fldz
.balign 16
.Lk32_dot:
    fldl (%esi)
    fmull (%edi)
    faddp %st(0), %st(1)
    addl $8, %esi
    addl $8, %edi
    decl %ecx
    jnz .Lk32_dot
    ret

.balign 16
k32_horner:
    fldl 16(%edx)
    fldl 8(%edx)
    fldl 0(%edx)
    fldz
.balign 16
.Lk32_horner:
    fldl (%esi)
    fld %st(4)
    fmul %st(1), %st(0)
    fadd %st(4), %st(0)
    fmul %st(1), %st(0)
    fadd %st(3), %st(0)
    fmulp %st(0), %st(1)
    faddp %st(0), %st(1)
    addl $8, %esi
    decl %ecx
    jnz .Lk32_horner
    fstp %st(3)
    fstp %st(0)
    fstp %st(0)
    ret

.balign 16
k32_biquad:
    pushl %ebp
    movl $0x00230070, %ebp
    fldl 8(%edx)
    fldl 24(%edx)
    fldl 0(%edx)
    fldz
    fldz
.balign 16
.Lk32_biquad:
    fldl (%esi)
    fld %st(0)
    fmul %st(4), %st(0)
    faddp %st(0), %st(2)
    fld %st(1)
    fstl (%edi)
    fmul %st(5), %st(0)
    .byte 0xDE, 0xEB
    fld %st(0)
    fmul %st(6), %st(0)
    faddp %st(0), %st(3)
    fmull 0(%ebp)
    fxch %st(1)
    fmull 8(%ebp)
    .byte 0xDE, 0xE9
    fxch %st(1)
    addl $8, %esi
    addl $8, %edi
    decl %ecx
    jnz .Lk32_biquad
    faddp %st(0), %st(1)
    faddl -8(%edi)
    fstp %st(3)
    fstp %st(0)
    fstp %st(0)
    popl %ebp
    ret

.balign 16
k32_fcomi:
    fldl 0x00230030
    fldl 0x00230038
    fldz
.balign 16
.Lk32_fcomi:
    fldl (%esi)
    fld %st(0)
    .byte 0xDF, 0xF3
    jbe .Lk32_nomax
    fst %st(2)
.Lk32_nomax:
    fld %st(0)
    .byte 0xDF, 0xF4
    jb .Lk32_noadd
    fadd %st(0), %st(1)
.Lk32_noadd:
    fstp %st(0)
    addl $8, %esi
    decl %ecx
    jnz .Lk32_fcomi
    fxch %st(2)
    fstp %st(0)
    fxch %st(1)
    ret

.balign 16
k32_slot8:
    fld1
    fld1; fadd %st(0), %st(0)
    fld1
    fld1
    fld1
    fld1
    fldz
.balign 16
.Lk32_slot8:
    fldl (%esi)
    fadd %st(2), %st(0)
    fadd %st(3), %st(0)
    fadd %st(4), %st(0)
    fadd %st(5), %st(0)
    fadd %st(6), %st(0)
    fadd %st(7), %st(0)
    faddp %st(0), %st(1)
    addl $8, %esi
    decl %ecx
    jnz .Lk32_slot8
    fstp %st(6)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    ret

.balign 16
k32_div_loop:
    fld1
.balign 16
.Lk32_div:
    fstp %st(0)
    fld1
    fdivl (%esi)
    addl $8, %esi
    decl %ecx
    jnz .Lk32_div
    ret

.balign 16
k32_round_loop:
    fldl 0(%esi)
.balign 16
.Lk32_round:
    faddl 8(%esi)
    decl %ecx
    jnz .Lk32_round
    ret

.balign 16
k32_mxcsr_100k:
    fldl 0x00230000
    fldl 0x00230008
.balign 16
.Lk32_mxcsr:
    fldl 0x00230010
    fmul %st(2), %st(0)
    faddp %st(0), %st(1)
    fmul %st(1), %st(0)
    decl %ecx
    jnz .Lk32_mxcsr
    fstp %st(1)
    ret
"""

# ---------------------------------------------------------------------------
# 32-bit Legacy Protected Mode (EFER.LMA == 0, MON_FP_RES_X87) Guest Assembly
# ---------------------------------------------------------------------------
GUEST_LEG32_S = r"""
.code32
.text
.globl _start
_start:
    /* Ring 0 entry at 0x00100000: enable CR0.NE (bit 5), install #PF (14) and #MF (16), drop to Ring-3 */
    movl %cr0, %eax
    andl $~0x0C, %eax
    orl  $0x22, %eax
    movl %eax, %cr0

    movl $0x00018000, %eax
    movl %eax, 0x00012004          /* TSS.esp0 */
    movl $0x00000010, 0x00012008   /* TSS.ss0 */

    movl $pf32_handler, %eax
    movw %ax, 0x00011000 + 14 * 8
    movw $0x0008, 0x00011000 + 14 * 8 + 2
    movw $0x8E00, 0x00011000 + 14 * 8 + 4
    shrl $16, %eax
    movw %ax, 0x00011000 + 14 * 8 + 6

    movl $mf32_handler, %eax
    movw %ax, 0x00011000 + 16 * 8
    movw $0x0008, 0x00011000 + 16 * 8 + 2
    movw $0x8E00, 0x00011000 + 16 * 8 + 4
    shrl $16, %eax
    movw %ax, 0x00011000 + 16 * 8 + 6

    movw $0x0023, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushl $0x00000023
    pushl $0x00088000
    pushl $0x00003002
    pushl $0x0000001B
    pushl $leg32_user
    iretl

.balign 16
pf32_handler:
    pushl %eax
    pushl %ebx
    pushl %ecx
    pushl %edx
    pushw %ds
    pushw %es
    movw $0x0010, %ax
    movw %ax, %ds
    movw %ax, %es
    movl %cr2, %eax
    andl $~0xFFF, %eax

    cmpl $0x00090000, %eax
    jne .Lpf32_chk_b
    incl 0x00030100
    fxsave 0x00031000
    /* Map 0x90000 RWU in legacy 32-bit PT0 at 0x00021000 + 0x90*4 */
    movl $0x00090007, 0x00021000 + 0x90 * 4
    invlpg 0x00090000
    movl $0x00211000, %ebx
    movl $0x00090000, %ecx
    movl $1024, %edx
1:  movl (%ebx), %eax
    movl %eax, (%ecx)
    addl $4, %ebx
    addl $4, %ecx
    decl %edx
    jnz 1b
    jmp .Lpf32_ret

.Lpf32_chk_b:
    cmpl $0x00091000, %eax
    jne .Lpf32_bad
    incl 0x00030104
    fxsave 0x00031400
    movl $0x00091007, 0x00021000 + 0x91 * 4
    invlpg 0x00091000
    movl $0x00201000, %ebx
    movl $0x00091000, %ecx
    movl $1024, %edx
2:  movl (%ebx), %eax
    movl %eax, (%ecx)
    addl $4, %ebx
    addl $4, %ecx
    decl %edx
    jnz 2b
    jmp .Lpf32_ret

.Lpf32_bad:
    movl %eax, 0x000301F0
    movl $0xDEAD000E, %eax
    outl %eax, $0xF4
1:  jmp 1b

.Lpf32_ret:
    popw %es
    popw %ds
    popl %edx
    popl %ecx
    popl %ebx
    popl %eax
    addl $4, %esp
    iretl

.balign 16
mf32_handler:
    pushl %eax
    pushw %ds
    movw $0x0010, %ax
    movw %ax, %ds
    incl 0x00030110
    fnstsw %ax
    movw %ax, 0x00030114
    fnclex
    fldcw 0x00230040
    popw %ds
    popl %eax
    iretl

.balign 16
leg32_user:
    fninit
    fldcw 0x002301D0
    ldmxcsr 0x00230048

    /* 1. x87_dot_f64 */
    fldl 0x00230050
    fldl 0x00230058
    movl $0x00200000, %esi
    movl $0x00210000, %edi
    movl $4096, %ecx
    call kl_dot
    fstpl 0x00030200
    fstpl 0x00030208
    fstpl 0x00030210

    movl $121, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lbl_dot:
    movl $0x00200000, %esi
    movl $0x00210000, %edi
    movl $4096, %ecx
    call kl_dot
    fstp %st(0)
    decl %ebx
    jnz .Lbl_dot
    movl $221, %eax
    outl %eax, $0xE0

    /* 2. x87_poly_horner */
    movl $0x00200000, %esi
    movl $0x00230000, %edx
    movl $4096, %ecx
    call kl_horner
    fstpl 0x00030218

    movl $122, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lbl_horner:
    movl $0x00200000, %esi
    movl $0x00230000, %edx
    movl $4096, %ecx
    call kl_horner
    fstp %st(0)
    decl %ebx
    jnz .Lbl_horner
    movl $222, %eax
    outl %eax, $0xE0

    /* 3. x87_biquad_dsp */
    movl $0x00200000, %esi
    movl $0x00220000, %edi
    movl $0x00230018, %edx
    movl $4096, %ecx
    call kl_biquad
    fstpl 0x00030220

    movl $123, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lbl_biquad:
    movl $0x00200000, %esi
    movl $0x00220000, %edi
    movl $0x00230018, %edx
    movl $4096, %ecx
    call kl_biquad
    fstp %st(0)
    decl %ebx
    jnz .Lbl_biquad
    movl $223, %eax
    outl %eax, $0xE0

    /* 4. x87_fcomi_branch */
    movl $0x00200000, %esi
    movl $4096, %ecx
    call kl_fcomi
    fstpl 0x00030228
    fstpl 0x00030230

    movl $124, %eax
    outl %eax, $0xE0
    movl 0x00230060, %ebx
.Lbl_fcomi:
    movl $0x00200000, %esi
    movl $4096, %ecx
    call kl_fcomi
    fstp %st(0)
    fstp %st(0)
    decl %ebx
    jnz .Lbl_fcomi
    movl $224, %eax
    outl %eax, $0xE0

    /* Torture 1: Mid-loop #PF on 0x90000 */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x0023004C         /* 0x1F81 */
    fldl 0x00230050
    movl $0x00200000, %esi
    movl $0x0008F000, %edi
    movl $1024, %ecx
    call kl_dot
    fstpl 0x00030240
    fstpl 0x00030248
    stmxcsr 0x00030250

    /* Torture 1B: 8-slot x87 + #PF on 0x91000 (borrows XMM7 in Legacy32!) */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x00230048
    movdqa 0x00230080, %xmm7
    movdqa 0x00230090, %xmm6
    movl $0x00090000, %esi
    movl $1024, %ecx
    call kl_slot8
    fstpl 0x00030260
    movdqa %xmm7, 0x00030270
    movdqa %xmm6, 0x00030280

    /* Torture 2A: FCW unmasked #ZM -> #MF */
    fninit
    fldcw 0x002301D0
    movl $0x002300A0, %esi
    movl $16, %ecx
    call kl_div_loop
    fstp %st(0)
    fldcw 0x00230042
    movl $0x00230120, %esi
    movl $16, %ecx
    call kl_div_loop
    fstp %st(0)
    fldcw 0x00230040

    /* Torture 2B: Non-RNE rounding */
    fninit
    fldcw 0x002301D0
    movl $0x002301A0, %esi
    movl $1000, %ecx
    call kl_round_loop
    fstpl 0x00030290

    /* Change only PC, then reuse the same translated backedge. */
    fldcw 0x00230040
    movl $0x002301A0, %esi
    movl $1000, %ecx
    call kl_round_loop
    fstpl 0x000302D0

    /* Preserve every bit across a plain 80-bit load/store even in PC=53.
       Then change precision in a straight-line span with a live ST(0). */
    fldcw 0x002301D0
    fldt 0x002301E0
    fstpt 0x000302E0
    fldl 0x002301A0
    fldcw 0x00230040
    faddl 0x002301A8
    fsubl 0x002301A0
    fstpl 0x000302D8

    fldcw 0x00230044
    movl $0x002301A0, %esi
    movl $1000, %ecx
    call kl_round_loop
    fstpl 0x00030298

    fldcw 0x00230046
    movl $0x002301B0, %esi
    movl $1000, %ecx
    call kl_round_loop
    fstpl 0x000302A0
    fldcw 0x00230040

    /* Torture 3: MXCSR preservation 100k */
    fninit
    fldcw 0x002301D0           /* PC=53: exercise the resident path */
    ldmxcsr 0x00230048
    movl $100000, %ecx
    call kl_mxcsr_100k
    fstpl 0x000302A8
    stmxcsr 0x000302B0

    ldmxcsr 0x0023004C
    movl $100000, %ecx
    call kl_mxcsr_100k
    fstpl 0x000302B8
    stmxcsr 0x000302C0
    ldmxcsr 0x00230048

    movl $0, %eax
    outl %eax, $0xF4
1:  jmp 1b

.balign 16
kl_dot:
    fldz
.balign 16
.Lkl_dot:
    fldl (%esi)
    fmull (%edi)
    faddp %st(0), %st(1)
    addl $8, %esi
    addl $8, %edi
    decl %ecx
    jnz .Lkl_dot
    ret

.balign 16
kl_horner:
    fldl 16(%edx)
    fldl 8(%edx)
    fldl 0(%edx)
    fldz
.balign 16
.Lkl_horner:
    fldl (%esi)
    fld %st(4)
    fmul %st(1), %st(0)
    fadd %st(4), %st(0)
    fmul %st(1), %st(0)
    fadd %st(3), %st(0)
    fmulp %st(0), %st(1)
    faddp %st(0), %st(1)
    addl $8, %esi
    decl %ecx
    jnz .Lkl_horner
    fstp %st(3)
    fstp %st(0)
    fstp %st(0)
    ret

.balign 16
kl_biquad:
    pushl %ebp
    movl $0x00230070, %ebp
    fldl 8(%edx)
    fldl 24(%edx)
    fldl 0(%edx)
    fldz
    fldz
.balign 16
.Lkl_biquad:
    fldl (%esi)
    fld %st(0)
    fmul %st(4), %st(0)
    faddp %st(0), %st(2)
    fld %st(1)
    fstl (%edi)
    fmul %st(5), %st(0)
    .byte 0xDE, 0xEB
    fld %st(0)
    fmul %st(6), %st(0)
    faddp %st(0), %st(3)
    fmull 0(%ebp)
    fxch %st(1)
    fmull 8(%ebp)
    .byte 0xDE, 0xE9
    fxch %st(1)
    addl $8, %esi
    addl $8, %edi
    decl %ecx
    jnz .Lkl_biquad
    faddp %st(0), %st(1)
    faddl -8(%edi)
    fstp %st(3)
    fstp %st(0)
    fstp %st(0)
    popl %ebp
    ret

.balign 16
kl_fcomi:
    fldl 0x00230030
    fldl 0x00230038
    fldz
.balign 16
.Lkl_fcomi:
    fldl (%esi)
    fld %st(0)
    .byte 0xDF, 0xF3
    jbe .Lkl_nomax
    fst %st(2)
.Lkl_nomax:
    fld %st(0)
    .byte 0xDF, 0xF4
    jb .Lkl_noadd
    fadd %st(0), %st(1)
.Lkl_noadd:
    fstp %st(0)
    addl $8, %esi
    decl %ecx
    jnz .Lkl_fcomi
    fxch %st(2)
    fstp %st(0)
    fxch %st(1)
    ret

.balign 16
kl_slot8:
    fld1
    fld1; fadd %st(0), %st(0)
    fld1
    fld1
    fld1
    fld1
    fldz
.balign 16
.Lkl_slot8:
    fldl (%esi)
    fadd %st(2), %st(0)
    fadd %st(3), %st(0)
    fadd %st(4), %st(0)
    fadd %st(5), %st(0)
    fadd %st(6), %st(0)
    fadd %st(7), %st(0)
    faddp %st(0), %st(1)
    addl $8, %esi
    decl %ecx
    jnz .Lkl_slot8
    fstp %st(6)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    fstp %st(0)
    ret

.balign 16
kl_div_loop:
    fld1
.balign 16
.Lkl_div:
    fstp %st(0)
    fld1
    fdivl (%esi)
    addl $8, %esi
    decl %ecx
    jnz .Lkl_div
    ret

.balign 16
kl_round_loop:
    fldl 0(%esi)
.balign 16
.Lkl_round:
    faddl 8(%esi)
    decl %ecx
    jnz .Lkl_round
    ret

.balign 16
kl_mxcsr_100k:
    fldl 0x00230000
    fldl 0x00230008
.balign 16
.Lkl_mxcsr:
    fldl 0x00230010
    fmul %st(2), %st(0)
    faddp %st(0), %st(1)
    fmul %st(1), %st(0)
    decl %ecx
    jnz .Lkl_mxcsr
    fstp %st(1)
    ret
"""

# ---------------------------------------------------------------------------
# ARM64 Host Harness (links libEngine.a, runs 64-bit+WOW64 AND Legacy32)
# ---------------------------------------------------------------------------
RUNNER_C = r"""
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include "engine_api.h"

#define RAM_BYTES (16ULL << 20)
#define N_ELEM 4096

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint32_t r32(const uint8_t *m, uint32_t off) {
    uint32_t v; memcpy(&v, m + off, 4); return v;
}
static inline uint64_t r64(const uint8_t *m, uint32_t off) {
    uint64_t v; memcpy(&v, m + off, 8); return v;
}
static inline uint16_t r16(const uint8_t *m, uint32_t off) {
    uint16_t v; memcpy(&v, m + off, 2); return v;
}
static inline void w32(uint8_t *m, uint32_t off, uint32_t v) { memcpy(m + off, &v, 4); }
static inline void w64(uint8_t *m, uint32_t off, uint64_t v) { memcpy(m + off, &v, 8); }
static inline void w16(uint8_t *m, uint32_t off, uint16_t v) { memcpy(m + off, &v, 2); }
static inline void wd(uint8_t *m, uint32_t off, double v) { memcpy(m + off, &v, 8); }

static inline double f80_to_d(const uint8_t *p) {
    uint64_t sig;
    uint16_t se;
    memcpy(&sig, p, 8);
    memcpy(&se, p + 8, 2);
    int sign = (se >> 15) & 1;
    int exp = se & 0x7FFF;
    if (exp == 0 && sig == 0) return sign ? -0.0 : 0.0;
    double v = ldexp((double)sig, (exp - 16383) - 63);
    return sign ? -v : v;
}

static inline uint64_t d2u(double d) {
    uint64_t u; memcpy(&u, &d, 8); return u;
}

typedef struct {
    EngineHandle *engine;
    bool exited;
    uint32_t exit_code;
    uint64_t t_start[32];
    uint64_t t_dur[32];
} Harness;

static uint64_t cb_mmio_read(void *u, uint64_t gpa, unsigned sz) {
    (void)u; (void)gpa; (void)sz; return 0;
}
static void cb_mmio_write(void *u, uint64_t gpa, unsigned sz, uint64_t val) {
    (void)u; (void)gpa; (void)sz; (void)val;
}
static uint32_t cb_port_read(void *u, uint16_t port, unsigned sz) {
    (void)u; (void)port; (void)sz; return 0;
}
static void cb_port_write(void *u, uint16_t port, unsigned sz, uint32_t val) {
    (void)sz;
    Harness *h = (Harness *)u;
    if (port == 0xE0) {
        if (val >= 100 && val < 132)
            h->t_start[val - 100] = now_ns();
        else if (val >= 200 && val < 232)
            h->t_dur[val - 200] = now_ns() - h->t_start[val - 200];
        return;
    }
    if (port == 0xF4) {
        h->exited = true;
        h->exit_code = val;
        engine_request_exit(h->engine);
    }
}
static bool cb_rdmsr(void *u, uint32_t msr, uint64_t *val) { (void)u; (void)msr; *val = 0; return true; }
static bool cb_wrmsr(void *u, uint32_t msr, uint64_t val) { (void)u; (void)msr; (void)val; return true; }
static void cb_cpuid(void *u, uint32_t l, uint32_t s, uint32_t out[4]) {
    (void)u; (void)s; out[0] = out[1] = out[2] = out[3] = 0;
    if (l == 1) out[3] = (1u << 0) | (1u << 24) | (1u << 25) | (1u << 26); // FPU, FXSR, SSE, SSE2
}
static int cb_ack_irq(void *u) { (void)u; return -1; }
static bool cb_has_irq(void *u) { (void)u; return false; }
static bool cb_wait_irq(void *u, uint64_t d) { (void)u; (void)d; return false; }
static void cb_eoi(void *u, uint8_t v) { (void)u; (void)v; }
static void cb_icr(void *u, uint64_t icr) { (void)u; (void)icr; }

static int run_64_and_wow64(const char *bin_path, uint32_t reps) {
    uint8_t *ram = mmap(NULL, RAM_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ram == MAP_FAILED) { perror("mmap"); return 1; }

    FILE *f = fopen(bin_path, "rb");
    if (!f) { perror("fopen64"); return 1; }
    size_t n = fread(ram + 0x00100000u, 1, 0x00080000u, f);
    fclose(f);
    if (!n) { fprintf(stderr, "empty 64-bit guest\n"); return 1; }

    /* Populate arrays & constants cleanly (NO overlapping offsets!) */
    uint32_t s = 0x12345678u;
    for (int i = 0; i < N_ELEM; i++) {
        s = s * 1664525u + 1013904223u;
        int32_t ia = (int32_t)(s >> 16) - 32768;
        s = s * 1664525u + 1013904223u;
        int32_t ib = (int32_t)(s >> 16) - 32768;
        wd(ram, 0x00200000u + (uint32_t)i * 8u, (double)ia * (1.0 / 32768.0));
        wd(ram, 0x00210000u + (uint32_t)i * 8u, (double)ib * (1.0 / 32768.0));
        wd(ram, 0x00220000u + (uint32_t)i * 8u, 0.0);
    }
    memcpy(ram + 0x0008F000u, ram + 0x00210000u, 512 * 8);

    wd(ram, 0x00230000u, 0.75);    // c1
    wd(ram, 0x00230008u, -0.375);  // c2
    wd(ram, 0x00230010u, 0.125);   // c3
    wd(ram, 0x00230018u, 0.0674552738890719);   // b0
    wd(ram, 0x00230020u, 0.1349105477781438);   // b1
    wd(ram, 0x00230028u, 0.0674552738890719);   // b2
    wd(ram, 0x00230030u, -1.1429805025399011);  // a1
    wd(ram, 0x00230038u, 0.4128015980961888);   // a2
    w16(ram, 0x00230040u, 0x037Fu);             // FCW masked RNE
    w16(ram, 0x00230042u, 0x027Bu);             // FCW unmasked #ZM
    w16(ram, 0x00230044u, 0x0A7Fu);             // FCW round +inf (53-bit double precision)
    w16(ram, 0x00230046u, 0x067Fu);             // FCW round -inf (53-bit double precision)
    w32(ram, 0x00230048u, 0x00001F80u);         // MXCSR clean
    w32(ram, 0x0023004Cu, 0x00001F81u);         // MXCSR IE=1
    wd(ram, 0x00230050u, 123.5);
    wd(ram, 0x00230058u, -456.25);
    w32(ram, 0x00230060u, reps);
    wd(ram, 0x00230070u, 0.0674552738890719);   // b2
    wd(ram, 0x00230078u, 0.4128015980961888);   // a2
    w64(ram, 0x00230080u, 0xDEADBEEF11223344ULL);
    w64(ram, 0x00230088u, 0xCAFEBABE55667788ULL);
    w64(ram, 0x00230090u, 0x0123456789ABCDEFULL);
    w64(ram, 0x00230098u, 0xFEDCBA9876543210ULL);
    for (int i = 0; i < 16; i++) {
        wd(ram, 0x002300A0u + (uint32_t)i * 8u, 2.0);
        wd(ram, 0x00230120u + (uint32_t)i * 8u, 0.0);
    }
    wd(ram, 0x002301A0u, 1.0);
    wd(ram, 0x002301A8u, 1e-16);
    wd(ram, 0x002301B0u, -1.0);
    wd(ram, 0x002301B8u, -1e-16);
    wd(ram, 0x002301C0u, 0.125);                // fcomi thresh
    wd(ram, 0x002301C8u, -1e9);                 // fcomi -1e9
    w64(ram, 0x002301E0u, 0x8000000000000008ULL); // 2^60 + 1
    w16(ram, 0x002301E8u, 0x403Bu);
    w16(ram, 0x002301D0u, 0x027Fu);             // FCW masked RNE PC=53 (Win32 CRT / IEEE-754 f64)

    /* GDT at 0x10000 */
    w64(ram, 0x00010000u + 0x08u, 0x00AF9A000000FFFFULL); // 0x08: 64-bit Ring-0 code
    w64(ram, 0x00010000u + 0x10u, 0x00CF92000000FFFFULL); // 0x10: Ring-0 data
    w64(ram, 0x00010000u + 0x20u, 0x00CFFA000000FFFFULL); // 0x23: 32-bit Compat Ring-3 code
    w64(ram, 0x00010000u + 0x28u, 0x00CFF2000000FFFFULL); // 0x2B: Ring-3 data
    w64(ram, 0x00010000u + 0x30u, 0x00AFFA000000FFFFULL); // 0x33: 64-bit Ring-3 code
    w64(ram, 0x00010000u + 0x38u, 0x0000890120000067ULL); // 0x38: TSS64 lo
    w64(ram, 0x00010000u + 0x40u, 0x0000000000000000ULL); // 0x40: TSS64 hi

    /* 4-level identity page tables mapping 0..4 MiB (leaving 0x90000..0x93000 UNMAPPED!) */
    w64(ram, 0x00020000u, 0x00021007ULL); // PML4[0] -> PDPT
    w64(ram, 0x00021000u, 0x00022007ULL); // PDPT[0] -> PD
    w64(ram, 0x00022000u, 0x00023007ULL); // PD[0] -> PT0 (0..2M)
    w64(ram, 0x00022008u, 0x00024007ULL); // PD[1] -> PT1 (2M..4M)
    for (uint32_t i = 0; i < 512; i++) {
        uint64_t pa0 = (uint64_t)i << 12;
        if (pa0 >= 0x00090000ULL && pa0 <= 0x00093000ULL)
            w64(ram, 0x00023000u + i * 8u, 0ULL); // unmapped guard pages!
        else
            w64(ram, 0x00023000u + i * 8u, pa0 | 7ULL);
        w64(ram, 0x00024000u + i * 8u, (0x00200000ULL + pa0) | 7ULL);
    }

    Harness h;
    memset(&h, 0, sizeof h);
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES, .ram_host = ram, .kernel_model = true,
        .precise_flags = false, .tso = false, .tzcnt_lzcnt = true,
        .ram_below_4g = 0, .hybrid = false,
    };
    EngineMachineOps ops = {
        .opaque = &h, .mmio_read = cb_mmio_read, .mmio_write = cb_mmio_write,
        .port_read = cb_port_read, .port_write = cb_port_write,
        .read_msr = cb_rdmsr, .write_msr = cb_wrmsr, .cpuid = cb_cpuid,
        .acknowledge_interrupt = cb_ack_irq, .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wait_irq, .apic_eoi = cb_eoi, .apic_icr = cb_icr,
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) { fprintf(stderr, "engine_create(64) failed\n"); return 1; }

    EngineX86State st;
    memset(&st, 0, sizeof st);
    st.rip = 0x00100000ULL;
    st.gpr[4] = 0x0007F000ULL;
    st.rflags = 0x0002ULL;
    st.cr0 = 0x80050033ULL; // PG|WP|NE|ET|MP|PE
    st.cr3 = 0x00020000ULL;
    st.cr4 = 0x00000620ULL; // OSXMMEXCPT|OSFXSR|PAE
    st.efer = 0x00000500ULL; // LMA|LME
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 71;
    st.idt_base = 0x00011000ULL; st.idt_limit = 2047;
    st.sel[1] = 0x08; st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.tr = 0x38; st.tss_base = 0x00012000ULL; st.tss_limit = 0x67;
    st.fcw = 0x037F; st.mxcsr = 0x1F80;
    engine_set_state(h.engine, &st);

    for (int step = 0; step < 32 && !h.exited; step++) {
        EngineRunResult rr = engine_run(h.engine);
        if (rr == ENGINE_RUN_EXIT && h.exited) break;
        if (rr == ENGINE_RUN_BOUNDARY) continue;
        fprintf(stderr, "64/WOW64 unexpected stop rr=%d err=%s\n", (int)rr, engine_error_text(h.engine));
        return 2;
    }
    if (!h.exited || h.exit_code != 0) {
        fprintf(stderr, "64/WOW64 bad exit exited=%d code=0x%x cr2=0x%llx rip=0x%llx\n",
                h.exited, h.exit_code,
                (unsigned long long)r64(ram, 0x000301F0u), (unsigned long long)r64(ram, 0x000301F8u));
        return 3;
    }

    // Print 64-bit results & benchmarks
    double den = (double)reps * N_ELEM;
    printf("M64 BENCH x87_dot_f64 bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030200u), (double)h.t_dur[1] / den, (double)h.t_dur[1] / 1e6);
    printf("M64 BENCH x87_poly_horner bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030218u), (double)h.t_dur[2] / den, (double)h.t_dur[2] / 1e6);
    printf("M64 BENCH x87_biquad_dsp bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030220u), (double)h.t_dur[3] / den, (double)h.t_dur[3] / 1e6);
    printf("M64 BENCH x87_fcomi_branch bits=%016llx max_bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030228u), (unsigned long long)r64(ram, 0x00030230u),
           (double)h.t_dur[4] / den, (double)h.t_dur[4] / 1e6);

    // Print WOW64 32-bit results & benchmarks
    printf("WOW64 BENCH x87_dot_f64 bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030300u), (double)h.t_dur[11] / den, (double)h.t_dur[11] / 1e6);
    printf("WOW64 BENCH x87_poly_horner bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030318u), (double)h.t_dur[12] / den, (double)h.t_dur[12] / 1e6);
    printf("WOW64 BENCH x87_biquad_dsp bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030320u), (double)h.t_dur[13] / den, (double)h.t_dur[13] / 1e6);
    printf("WOW64 BENCH x87_fcomi_branch bits=%016llx max_bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030328u), (unsigned long long)r64(ram, 0x00030330u),
           (double)h.t_dur[14] / den, (double)h.t_dur[14] / 1e6);

    // Compute exact reference for 1024-elem dot, partial 512-elem dot, and 1024-elem slot8
    double ref_dot512 = 0.0, ref_dot1024 = 0.0;
    for (int i = 0; i < 1024; i++) {
        double a, b;
        memcpy(&a, ram + 0x00200000u + (uint32_t)i * 8u, 8);
        memcpy(&b, ram + 0x00210000u + (uint32_t)i * 8u, 8);
        ref_dot1024 += a * b;
        if (i == 511) ref_dot512 = ref_dot1024;
    }
    double ref_a512;
    memcpy(&ref_a512, ram + 0x00200000u + 512 * 8u, 8);
    double ref_slot8_64 = 0.0;
    for (int i = 0; i < 512; i++) {
        double x;
        memcpy(&x, ram + 0x00211000u + (uint32_t)i * 8u, 8); // 0x90000 held g_b[512..1023]
        ref_slot8_64 += x + 7.0;
    }
    for (int i = 0; i < 512; i++) {
        double x;
        memcpy(&x, ram + 0x00201000u + (uint32_t)i * 8u, 8); // 0x91000 held g_a[512..1023]
        ref_slot8_64 += x + 7.0;
    }
    // At 1.0, a PC=64 significand has a step of 2^-63. 1e-16 rounds
    // to 922 such steps. Storing after 1000 additions rounds 922000/2048
    // to 450 binary64 steps. PC=53 instead rounds each addition away.
    const uint64_t ref_pc64 = d2u(1.0) + 450;
    double ref_rp = 1.0 + 1000.0 * ldexp(1.0, -52);
    double ref_rm = -1.0 - 1000.0 * ldexp(1.0, -52);

    // Verify 64-bit & WOW64 sentinels, #PF FXSAVE snapshots, #MF, rounding, MXCSR
    int err = 0;
    if (r64(ram, 0x00030208u) != d2u(-456.25) || r64(ram, 0x00030210u) != d2u(123.5)) {
        fprintf(stderr, "FAIL 64-bit below-stack sentinels corrupted\n"); err++;
    }
    if (r64(ram, 0x00030308u) != d2u(-456.25) || r64(ram, 0x00030310u) != d2u(123.5)) {
        fprintf(stderr, "FAIL WOW64 below-stack sentinels corrupted\n"); err++;
    }
    // Check #PF counts & FXSAVE snapshots for Case A (64-bit dot #PF) and Case C (WOW64 dot #PF)
    for (int mode = 0; mode < 2; mode++) {
        const char *mname = mode == 0 ? "M64" : "WOW64";
        uint32_t pf_cnt = r32(ram, mode == 0 ? 0x00030100u : 0x00030108u);
        uint32_t pf8_cnt = r32(ram, mode == 0 ? 0x00030104u : 0x0003010Cu);
        uint32_t fx_off = mode == 0 ? 0x00031000u : 0x00031800u;
        uint32_t res_base = mode == 0 ? 0x00030200u : 0x00030300u;
        uint16_t fsw = r16(ram, fx_off + 2);
        uint8_t  ftw = ram[fx_off + 4];
        uint32_t mxcsr_pf = r32(ram, fx_off + 24);
        uint32_t top = (fsw >> 11) & 7u;
        double st0 = f80_to_d(ram + fx_off + 32);
        double st1 = f80_to_d(ram + fx_off + 48);
        double st2 = f80_to_d(ram + fx_off + 64);
        if (pf_cnt != 1 || pf8_cnt != 1) {
            fprintf(stderr, "FAIL %s pf counts: dot=%u slot8=%u\n", mname, pf_cnt, pf8_cnt); err++;
        }
        // Entry had sentinel at TOP=7, k_dot pushed sum at TOP=6, then fld [rsi] pushed a[512] at TOP=5!
        uint8_t expect_ftw = (uint8_t)((1u << 7) | (1u << 6) | (1u << 5));
        if (top != 5 || ftw != expect_ftw || mxcsr_pf != 0x1F81u ||
            d2u(st0) != d2u(ref_a512) || d2u(st1) != d2u(ref_dot512) || d2u(st2) != d2u(123.5)) {
            fprintf(stderr, "FAIL %s mid-loop #PF FXSAVE mismatch: top=%u(want 5) ftw=0x%02x(want 0x%02x) mxcsr=0x%x(want 0x1f81)\n"
                    "  st0=%016llx(want %016llx) st1=%016llx(want %016llx) st2=%016llx(want %016llx)\n",
                    mname, top, ftw, expect_ftw, mxcsr_pf,
                    (unsigned long long)d2u(st0), (unsigned long long)d2u(ref_a512),
                    (unsigned long long)d2u(st1), (unsigned long long)d2u(ref_dot512),
                    (unsigned long long)d2u(st2), (unsigned long long)d2u(123.5));
            err++;
        }
        if (r64(ram, res_base + 0x40u) != d2u(ref_dot1024) || r64(ram, res_base + 0x48u) != d2u(123.5) ||
            r32(ram, res_base + 0x50u) != 0x1F81u) {
            fprintf(stderr, "FAIL %s post-#PF dot result: res=%016llx(want %016llx) sent=%016llx mxcsr=0x%x\n",
                    mname, (unsigned long long)r64(ram, res_base + 0x40u), (unsigned long long)d2u(ref_dot1024),
                    (unsigned long long)r64(ram, res_base + 0x48u), r32(ram, res_base + 0x50u));
            err++;
        }
        if (r64(ram, res_base + 0x60u) != d2u(ref_slot8_64)) {
            fprintf(stderr, "FAIL %s 8-slot #PF result: got=%016llx want=%016llx\n",
                    mname, (unsigned long long)r64(ram, res_base + 0x60u), (unsigned long long)d2u(ref_slot8_64));
            err++;
        }
        if (r64(ram, res_base + 0xE0u) != 0x8000000000000008ULL || r16(ram, res_base + 0xE8u) != 0x403Bu) {
            fprintf(stderr, "FAIL %s FLDT/FSTPT lost low bits\n", mname);
            err++;
        }
        if (r64(ram, res_base + 0xD8u) != d2u(ldexp(922.0, -63))) {
            fprintf(stderr, "FAIL %s changed FCW in straight-line arithmetic, got=%016llx\n",
                    mname, (unsigned long long)r64(ram, res_base + 0xD8u));
            err++;
        }
        if (r64(ram, res_base + 0xD0u) != ref_pc64) {
            fprintf(stderr, "FAIL %s RNE PC=64: got=%016llx want=%016llx\n", mname,
                    (unsigned long long)r64(ram, res_base + 0xD0u), (unsigned long long)ref_pc64);
            err++;
        }
        // Rounding checks
        if (r64(ram, res_base + 0x90u) != d2u(1.0) ||
            r64(ram, res_base + 0x98u) != d2u(ref_rp) ||
            r64(ram, res_base + 0xA0u) != d2u(ref_rm)) {
            fprintf(stderr, "FAIL %s non-RNE rounding: rne=%016llx(want %016llx) rp=%016llx(want %016llx) rm=%016llx(want %016llx)\n",
                    mname, (unsigned long long)r64(ram, res_base + 0x90u), (unsigned long long)d2u(1.0),
                    (unsigned long long)r64(ram, res_base + 0x98u), (unsigned long long)d2u(ref_rp),
                    (unsigned long long)r64(ram, res_base + 0xA0u), (unsigned long long)d2u(ref_rm));
            err++;
        }
        // MXCSR 100k checks
        if (r32(ram, res_base + 0xB0u) != 0x1F80u || r32(ram, res_base + 0xC0u) != 0x1F81u) {
            fprintf(stderr, "FAIL %s MXCSR 100k polluted: clean=0x%x(want 0x1f80) ie=0x%x(want 0x1f81)\n",
                    mname, r32(ram, res_base + 0xB0u), r32(ram, res_base + 0xC0u));
            err++;
        }
    }
    // Check 64-bit XMM15/XMM14 after 8-slot #PF
    if (r64(ram, 0x00030270u) != 0xDEADBEEF11223344ULL || r64(ram, 0x00030278u) != 0xCAFEBABE55667788ULL ||
        r64(ram, 0x00030280u) != 0x0123456789ABCDEFULL || r64(ram, 0x00030288u) != 0xFEDCBA9876543210ULL) {
        fprintf(stderr, "FAIL M64 borrowed XMM15/XMM14 clobbered!\n"); err++;
    }
    // Check WOW64 R8..R15 & XMM8/14/15 sentinels both at #PF time and at exit
    static const uint64_t rwant[8] = {
        0x08080808CAFEBABEULL, 0x09090909DEADBEEFULL, 0x10101010AAAABBBBULL, 0x11111111CCCCDDDDULL,
        0x1212121200288000ULL, 0x131313130009FDA0ULL, 0x1414141455667788ULL, 0x0000000000030000ULL,
    };
    for (int i = 0; i < 8; i++) {
        if (r64(ram, 0x00030600u + (uint32_t)i * 8u) != rwant[i] ||
            r64(ram, 0x00030640u + (uint32_t)i * 8u) != rwant[i]) {
            fprintf(stderr, "FAIL WOW64 R%d sentinel mismatch\n", 8 + i); err++;
        }
    }
    if (r64(ram, 0x00030680u) != 0xDEADBEEF11223344ULL || r64(ram, 0x00030688u) != 0xCAFEBABE55667788ULL ||
        r64(ram, 0x00030690u) != 0x0123456789ABCDEFULL || r64(ram, 0x00030698u) != 0xFEDCBA9876543210ULL ||
        r64(ram, 0x000306A0u) != 0xDEADBEEF11223344ULL || r64(ram, 0x000306A8u) != 0xCAFEBABE55667788ULL) {
        fprintf(stderr, "FAIL WOW64 XMM8/14/15 sentinel mismatch\n"); err++;
    }
    // Check #MF delivered in BOTH 64-bit and WOW64 (2 total!)
    uint32_t mf_cnt = r32(ram, 0x00030110u);
    if (mf_cnt < 2) {
        fprintf(stderr, "FAIL #MF count=%u (expected >= 2 for 64-bit + WOW64)\n", mf_cnt); err++;
    }

    printf("TORTURE64_WOW64 pf=%u,%u,%u,%u mf=%u err=%d\n",
           r32(ram, 0x00030100u), r32(ram, 0x00030104u), r32(ram, 0x00030108u), r32(ram, 0x0003010Cu),
           mf_cnt, err);

    engine_destroy(h.engine);
    munmap(ram, RAM_BYTES);
    return err ? 4 : 0;
}

static int run_legacy32(const char *bin_path, uint32_t reps) {
    uint8_t *ram = mmap(NULL, RAM_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ram == MAP_FAILED) { perror("mmap"); return 1; }

    FILE *f = fopen(bin_path, "rb");
    if (!f) { perror("fopen32"); return 1; }
    size_t n = fread(ram + 0x00100000u, 1, 0x00080000u, f);
    fclose(f);
    if (!n) { fprintf(stderr, "empty leg32 guest\n"); return 1; }

    uint32_t s = 0x12345678u;
    for (int i = 0; i < N_ELEM; i++) {
        s = s * 1664525u + 1013904223u;
        int32_t ia = (int32_t)(s >> 16) - 32768;
        s = s * 1664525u + 1013904223u;
        int32_t ib = (int32_t)(s >> 16) - 32768;
        wd(ram, 0x00200000u + (uint32_t)i * 8u, (double)ia * (1.0 / 32768.0));
        wd(ram, 0x00210000u + (uint32_t)i * 8u, (double)ib * (1.0 / 32768.0));
        wd(ram, 0x00220000u + (uint32_t)i * 8u, 0.0);
    }
    memcpy(ram + 0x0008F000u, ram + 0x00210000u, 512 * 8);

    wd(ram, 0x00230000u, 0.75);
    wd(ram, 0x00230008u, -0.375);
    wd(ram, 0x00230010u, 0.125);
    wd(ram, 0x00230018u, 0.0674552738890719);
    wd(ram, 0x00230020u, 0.1349105477781438);
    wd(ram, 0x00230028u, 0.0674552738890719);
    wd(ram, 0x00230030u, -1.1429805025399011);
    wd(ram, 0x00230038u, 0.4128015980961888);
    w16(ram, 0x00230040u, 0x037Fu);
    w16(ram, 0x00230042u, 0x027Bu);
    w16(ram, 0x00230044u, 0x0A7Fu);
    w16(ram, 0x00230046u, 0x067Fu);
    w32(ram, 0x00230048u, 0x00001F80u);
    w32(ram, 0x0023004Cu, 0x00001F81u);
    wd(ram, 0x00230050u, 123.5);
    wd(ram, 0x00230058u, -456.25);
    w32(ram, 0x00230060u, reps);
    wd(ram, 0x00230070u, 0.0674552738890719);
    wd(ram, 0x00230078u, 0.4128015980961888);
    w64(ram, 0x00230080u, 0xDEADBEEF11223344ULL);
    w64(ram, 0x00230088u, 0xCAFEBABE55667788ULL);
    w64(ram, 0x00230090u, 0x0123456789ABCDEFULL);
    w64(ram, 0x00230098u, 0xFEDCBA9876543210ULL);
    for (int i = 0; i < 16; i++) {
        wd(ram, 0x002300A0u + (uint32_t)i * 8u, 2.0);
        wd(ram, 0x00230120u + (uint32_t)i * 8u, 0.0);
    }
    wd(ram, 0x002301A0u, 1.0);
    wd(ram, 0x002301A8u, 1e-16);
    wd(ram, 0x002301B0u, -1.0);
    wd(ram, 0x002301B8u, -1e-16);
    wd(ram, 0x002301C0u, 0.125);
    wd(ram, 0x002301C8u, -1e9);
    w64(ram, 0x002301E0u, 0x8000000000000008ULL); // 2^60 + 1
    w16(ram, 0x002301E8u, 0x403Bu);
    w16(ram, 0x002301D0u, 0x027Fu);

    /* Legacy 32-bit GDT at 0x10000 */
    w64(ram, 0x00010000u + 0x08u, 0x00CF9A000000FFFFULL); // 0x08 Ring-0 32-bit code
    w64(ram, 0x00010000u + 0x10u, 0x00CF92000000FFFFULL); // 0x10 Ring-0 32-bit data
    w64(ram, 0x00010000u + 0x18u, 0x00CFFA000000FFFFULL); // 0x1B Ring-3 32-bit code
    w64(ram, 0x00010000u + 0x20u, 0x00CFF2000000FFFFULL); // 0x23 Ring-3 32-bit data
    w64(ram, 0x00010000u + 0x28u, 0x0000890120000067ULL); // 0x28 TSS32

    /* Legacy 32-bit 2-level page directory at 0x20000, PT0 at 0x21000 (0..4 MiB) */
    w32(ram, 0x00020000u, 0x00021007u);
    for (uint32_t i = 0; i < 1024; i++) {
        uint32_t pa = i << 12;
        if (pa == 0x00090000u || pa == 0x00091000u)
            w32(ram, 0x00021000u + i * 4u, 0u);
        else
            w32(ram, 0x00021000u + i * 4u, pa | 7u);
    }

    Harness h;
    memset(&h, 0, sizeof h);
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES, .ram_host = ram, .kernel_model = true,
        .precise_flags = false, .tso = false, .tzcnt_lzcnt = true,
        .ram_below_4g = 0, .hybrid = false,
    };
    EngineMachineOps ops = {
        .opaque = &h, .mmio_read = cb_mmio_read, .mmio_write = cb_mmio_write,
        .port_read = cb_port_read, .port_write = cb_port_write,
        .read_msr = cb_rdmsr, .write_msr = cb_wrmsr, .cpuid = cb_cpuid,
        .acknowledge_interrupt = cb_ack_irq, .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wait_irq, .apic_eoi = cb_eoi, .apic_icr = cb_icr,
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) { fprintf(stderr, "engine_create(leg32) failed\n"); return 1; }

    EngineX86State st;
    memset(&st, 0, sizeof st);
    st.rip = 0x00100000ULL;
    st.gpr[4] = 0x00018000ULL;
    st.rflags = 0x0002ULL;
    st.cr0 = 0x80050033ULL; // PG|WP|NE|ET|MP|PE
    st.cr3 = 0x00020000ULL;
    st.cr4 = 0x00000600ULL; // OSXMMEXCPT|OSFXSR (no PAE)
    st.efer = 0ULL;         // Legacy 32-bit protected mode -> MON_FP_RES_X87!
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 47;
    st.idt_base = 0x00011000ULL; st.idt_limit = 2047;
    st.sel[1] = 0x08; st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.tr = 0x28; st.tss_base = 0x00012000ULL; st.tss_limit = 0x67;
    st.compat = 1;
    st.fcw = 0x037F; st.mxcsr = 0x1F80; st.xcr0 = 1;
    engine_set_state(h.engine, &st);

    for (int step = 0; step < 32 && !h.exited; step++) {
        EngineRunResult rr = engine_run(h.engine);
        if (rr == ENGINE_RUN_EXIT && h.exited) break;
        if (rr == ENGINE_RUN_BOUNDARY) continue;
        fprintf(stderr, "LEG32 unexpected stop rr=%d err=%s\n", (int)rr, engine_error_text(h.engine));
        return 2;
    }
    if (!h.exited || h.exit_code != 0) {
        fprintf(stderr, "LEG32 bad exit exited=%d code=0x%x cr2=0x%x\n",
                h.exited, h.exit_code, r32(ram, 0x000301F0u));
        return 3;
    }

    double den = (double)reps * N_ELEM;
    printf("LEG32 BENCH x87_dot_f64 bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030200u), (double)h.t_dur[21] / den, (double)h.t_dur[21] / 1e6);
    printf("LEG32 BENCH x87_poly_horner bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030218u), (double)h.t_dur[22] / den, (double)h.t_dur[22] / 1e6);
    printf("LEG32 BENCH x87_biquad_dsp bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030220u), (double)h.t_dur[23] / den, (double)h.t_dur[23] / 1e6);
    printf("LEG32 BENCH x87_fcomi_branch bits=%016llx max_bits=%016llx ns_per_iter=%.3f total_ms=%.2f\n",
           (unsigned long long)r64(ram, 0x00030228u), (unsigned long long)r64(ram, 0x00030230u),
           (double)h.t_dur[24] / den, (double)h.t_dur[24] / 1e6);

    double ref_dot512 = 0.0, ref_dot1024 = 0.0;
    for (int i = 0; i < 1024; i++) {
        double a, b;
        memcpy(&a, ram + 0x00200000u + (uint32_t)i * 8u, 8);
        memcpy(&b, ram + 0x00210000u + (uint32_t)i * 8u, 8);
        ref_dot1024 += a * b;
        if (i == 511) ref_dot512 = ref_dot1024;
    }
    double ref_a512;
    memcpy(&ref_a512, ram + 0x00200000u + 512 * 8u, 8);
    double ref_slot8 = 0.0;
    for (int i = 0; i < 512; i++) {
        double x; memcpy(&x, ram + 0x00211000u + (uint32_t)i * 8u, 8); ref_slot8 += x + 7.0;
    }
    for (int i = 0; i < 512; i++) {
        double x; memcpy(&x, ram + 0x00201000u + (uint32_t)i * 8u, 8); ref_slot8 += x + 7.0;
    }
    // At 1.0, a PC=64 significand has a step of 2^-63. 1e-16 rounds
    // to 922 such steps. Storing after 1000 additions rounds 922000/2048
    // to 450 binary64 steps. PC=53 instead rounds each addition away.
    const uint64_t ref_pc64 = d2u(1.0) + 450;
    double ref_rp = 1.0 + 1000.0 * ldexp(1.0, -52);
    double ref_rm = -1.0 - 1000.0 * ldexp(1.0, -52);

    int err = 0;
    uint16_t fsw = r16(ram, 0x00031000u + 2);
    uint8_t  ftw = ram[0x00031000u + 4];
    uint32_t mxcsr_pf = r32(ram, 0x00031000u + 24);
    uint32_t top = (fsw >> 11) & 7u;
    double st0 = f80_to_d(ram + 0x00031000u + 32);
    double st1 = f80_to_d(ram + 0x00031000u + 48);
    double st2 = f80_to_d(ram + 0x00031000u + 64);
    uint8_t expect_ftw = (uint8_t)((1u << 7) | (1u << 6) | (1u << 5));
    if (r32(ram, 0x00030100u) != 1 || r32(ram, 0x00030104u) != 1 ||
        top != 5 || ftw != expect_ftw || mxcsr_pf != 0x1F81u ||
        d2u(st0) != d2u(ref_a512) || d2u(st1) != d2u(ref_dot512) || d2u(st2) != d2u(123.5)) {
        fprintf(stderr, "FAIL LEG32 mid-loop #PF FXSAVE: pf=%u,%u top=%u ftw=0x%02x mxcsr=0x%x st0=%016llx st1=%016llx st2=%016llx\n",
                r32(ram, 0x00030100u), r32(ram, 0x00030104u), top, ftw, mxcsr_pf,
                (unsigned long long)d2u(st0), (unsigned long long)d2u(st1), (unsigned long long)d2u(st2));
        err++;
    }
    if (r64(ram, 0x00030240u) != d2u(ref_dot1024) || r64(ram, 0x00030248u) != d2u(123.5) ||
        r32(ram, 0x00030250u) != 0x1F81u) {
        fprintf(stderr, "FAIL LEG32 post-#PF dot result\n"); err++;
    }
    if (r64(ram, 0x00030260u) != d2u(ref_slot8) ||
        r64(ram, 0x00030270u) != 0xDEADBEEF11223344ULL || r64(ram, 0x00030278u) != 0xCAFEBABE55667788ULL ||
        r64(ram, 0x00030280u) != 0x0123456789ABCDEFULL || r64(ram, 0x00030288u) != 0xFEDCBA9876543210ULL) {
        fprintf(stderr, "FAIL LEG32 8-slot #PF / XMM7/6 sentinel: res=%016llx(want %016llx)\n",
                (unsigned long long)r64(ram, 0x00030260u), (unsigned long long)d2u(ref_slot8));
        err++;
    }
    if (r64(ram, 0x00030200u + 0xE0u) != 0x8000000000000008ULL || r16(ram, 0x00030200u + 0xE8u) != 0x403Bu) {
        fprintf(stderr, "FAIL %s FLDT/FSTPT lost low bits\n", "LEG32");
        err++;
    }
    if (r64(ram, 0x00030200u + 0xD8u) != d2u(ldexp(922.0, -63))) {
        fprintf(stderr, "FAIL %s changed FCW in straight-line arithmetic, got=%016llx\n",
                "LEG32", (unsigned long long)r64(ram, 0x00030200u + 0xD8u));
        err++;
    }
    if (r64(ram, 0x000302D0u) != ref_pc64) {
        fprintf(stderr, "FAIL LEG32 RNE PC=64: got=%016llx want=%016llx\n",
                (unsigned long long)r64(ram, 0x000302D0u), (unsigned long long)ref_pc64);
        err++;
    }
    if (r64(ram, 0x00030290u) != d2u(1.0) || r64(ram, 0x00030298u) != d2u(ref_rp) || r64(ram, 0x000302A0u) != d2u(ref_rm)) {
        fprintf(stderr, "FAIL LEG32 non-RNE rounding: rne=%016llx rp=%016llx(want %016llx) rm=%016llx(want %016llx)\n",
                (unsigned long long)r64(ram, 0x00030290u), (unsigned long long)r64(ram, 0x00030298u),
                (unsigned long long)d2u(ref_rp), (unsigned long long)r64(ram, 0x000302A0u), (unsigned long long)d2u(ref_rm));
        err++;
    }
    if (r32(ram, 0x000302B0u) != 0x1F80u || r32(ram, 0x000302C0u) != 0x1F81u) {
        fprintf(stderr, "FAIL LEG32 MXCSR 100k: clean=0x%x ie=0x%x\n",
                r32(ram, 0x000302B0u), r32(ram, 0x000302C0u));
        err++;
    }
    uint32_t mf_cnt = r32(ram, 0x00030110u);
    if (mf_cnt < 1) {
        fprintf(stderr, "FAIL LEG32 #MF count=%u (expected >= 1)\n", mf_cnt); err++;
    }

    printf("TORTURE_LEG32 pf=%u,%u mf=%u err=%d\n",
           r32(ram, 0x00030100u), r32(ram, 0x00030104u), mf_cnt, err);
    engine_destroy(h.engine);
    munmap(ram, RAM_BYTES);
    return err ? 4 : 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <mode:64|leg32> <guest.bin> <reps>\n", argv[0]);
        return 2;
    }
    uint32_t reps = (uint32_t)atoi(argv[3]);
    if (!strcmp(argv[1], "64"))
        return run_64_and_wow64(argv[2], reps);
    return run_legacy32(argv[2], reps);
}
"""


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> None:
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(off: int) -> str:
        return shstr[off:shstr.index(0, off)].decode()

    text_idx = next(i for i, s in enumerate(shdrs) if sname(s[0]) == ".text")
    buf = bytearray(data[shdrs[text_idx][4]:shdrs[text_idx][4] + shdrs[text_idx][5]])
    sym_idx = next(i for i, s in enumerate(shdrs) if s[1] == 2)
    sym_off, sym_sz = shdrs[sym_idx][4], shdrs[sym_idx][5]
    syms = [struct.unpack_from("<IBBHQQ", data, sym_off + o) for o in range(0, sym_sz, 24)]
    for s in shdrs:
        if s[1] == 4 and s[7] == text_idx:
            for o in range(0, s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, s[4] + o)
                r_sym, r_type = r_info >> 32, r_info & 0xffffffff
                sym_val = load_va + syms[r_sym][4]
                if r_type == 1:
                    struct.pack_into("<Q", buf, r_off, (sym_val + r_add) & 0xffffffffffffffff)
                elif r_type in (2, 4):
                    struct.pack_into("<i", buf, r_off, (sym_val + r_add) - (load_va + r_off))
                elif r_type in (10, 11):
                    struct.pack_into("<I", buf, r_off, (sym_val + r_add) & 0xffffffff)
                else:
                    raise RuntimeError(f"unsupported reloc type {r_type}")
    out.write_bytes(buf)


def parse_benches(text: str, prefix: str = "") -> dict[str, dict]:
    out = {}
    for line in text.splitlines():
        toks = line.split()
        if prefix:
            if len(toks) < 3 or toks[0] != prefix or toks[1] != "BENCH":
                continue
            name = toks[2]
            kv = dict(t.split("=", 1) for t in toks[3:] if "=" in t)
        else:
            if len(toks) < 2 or toks[0] != "BENCH":
                continue
            name = toks[1]
            kv = dict(t.split("=", 1) for t in toks[2:] if "=" in t)
        out[name] = kv
    return out


def run_harness(exe: Path, mode: str, guest_bin: Path, reps: int, extra_env: dict[str, str], check_ok: bool = True):
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("LC_HVDBT"):
            env.pop(k)
    env.update(extra_env)
    res = subprocess.run([str(exe), mode, str(guest_bin), str(reps)], env=env, capture_output=True, text=True, timeout=120)
    if check_ok and res.returncode != 0:
        sys.stderr.write(f"FAIL [{mode} {extra_env}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n")
        raise SystemExit(1)
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=250, help="Outer reps per 4096-elem benchmark (default 250 = 1.024M iters)")
    ap.add_argument("--allow-torture-fail", action="store_true", help="Print BEFORE baseline even if baseline torture fails")
    ap.add_argument("--check-tier1", action="store_true", help="Also verify the rounding/trap probes without Tier-2")
    ap.add_argument("--skip-ablation", action="store_true", help="Skip LC_HVDBT_T2_NO_X87_RES=1 ablation run")
    args = ap.parse_args()

    lib_engine = HV_ROOT / ".build/release/libEngine.a"
    if not lib_engine.is_file():
        sys.exit(f"missing {lib_engine}; run build.sh release first")
    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib/swift/macosx"

    # Fix fcomi constant addresses in both guest assembly sources so they never overlap biquad a1/a2!
    g64_src = GUEST64_S.replace("fldl 0x00230030", "fldl 0x002301C0").replace("fldl 0x00230038", "fldl 0x002301C8")
    g32_src = GUEST_LEG32_S.replace("fldl 0x00230030", "fldl 0x002301C0").replace("fldl 0x00230038", "fldl 0x002301C8")

    with tempfile.TemporaryDirectory(prefix="t2-x87-res-") as td:
        work = Path(td)
        # 1. Build and run Rosetta 2 x86_64 oracle & speed reference
        ros_c, ros_bin = work / "rosetta.c", work / "rosetta_x86_64"
        ros_c.write_text(ROSETTA_C)
        subprocess.run(["xcrun", "clang", "-arch", "x86_64", "-O2", str(ros_c), "-o", str(ros_bin)], check=True)
        ros_res = subprocess.run(["arch", "-x86_64", str(ros_bin), str(args.reps)], capture_output=True, text=True, check=True)
        ros_b = parse_benches(ros_res.stdout)

        # 2. Build 64-bit+WOW64 guest, Legacy32 guest, and ARM64 libEngine harness
        g64_s, g64_o, g64_bin = work / "g64.S", work / "g64.o", work / "g64.bin"
        g32_s, g32_o, g32_bin = work / "g32.S", work / "g32.o", work / "g32.bin"
        run_c, run_exe = work / "runner.c", work / "runner"
        g64_s.write_text(g64_src)
        g32_s.write_text(g32_src)
        run_c.write_text(RUNNER_C)

        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(g64_s), "-o", str(g64_o)], check=True)
        link_elf64_flat(0x00100000, g64_o, g64_bin)
        subprocess.run(["xcrun", "clang", "-target", "i386-unknown-none-elf", "-c", str(g32_s), "-o", str(g32_o)], check=True)
        subprocess.run([sys.executable, str(LINK32), "0x00100000", str(g32_bin), str(g32_o)], check=True)

        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-target", "arm64-apple-macosx11.0",
            "-I", str(HV_ROOT / "Sources/CEngine/include"),
            str(run_c), str(lib_engine), "-lc++", "-lpthread", "-lm",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift",
            "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(run_exe),
        ], check=True)
        subprocess.run([
            "codesign", "--force", "--sign", "-",
            "--entitlements", str(HV_ROOT / "Engine.entitlements"), str(run_exe),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # run_harness deliberately strips inherited LC_HVDBT options.
        if args.check_tier1:
            t1 = {"LC_HVDBT_NO_T2": "1", "LC_HVDBT_T2_STATS": "1", "LC_HVDBT_NO_AOT": "1"}
            for mode, image in (("64", g64_bin), ("leg32", g32_bin)):
                trial = run_harness(run_exe, mode, image, args.reps, t1)
                if not re.search(r"\[hvdbt-t2-summary\].*\bpromoted=0\b", trial.stderr):
                    raise RuntimeError(f"Expected Tier-1 only for {mode}")
                print(f"PASS [Tier-1 {mode}] rounding and trap checks, 0 promotions")

        # 3. Run HVDBT T2-EAGER (default = x87 residency enabled)
        env_t2 = {"LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_T2_STATS": "1", "LC_HVDBT_NO_AOT": "1"}
        r64 = run_harness(run_exe, "64", g64_bin, args.reps, env_t2, check_ok=not args.allow_torture_fail)
        r32 = run_harness(run_exe, "leg32", g32_bin, args.reps, env_t2, check_ok=not args.allow_torture_fail)

        def check_residency(trials, enabled):
            for trial in trials:
                stat = re.search(r"\[hvdbt-t2-summary\].*\bx87_res=(\d+)\b", trial.stderr)
                if not stat or (int(stat.group(1)) > 0) != enabled:
                    raise RuntimeError(f"Expected x87 residency enabled={enabled}: {trial.stderr[-600:]}")
        check_residency((r64, r32), True)
        b_m64 = parse_benches(r64.stdout, "M64")
        b_wow = parse_benches(r64.stdout, "WOW64")
        b_leg = parse_benches(r32.stdout, "LEG32")

        # 4. Run Ablation (LC_HVDBT_T2_NO_X87_RES=1) if requested
        b_m64_ab = b_wow_ab = b_leg_ab = {}
        if not args.skip_ablation:
            env_ab = {"LC_HVDBT_T2_STATS": "1", "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_T2_NO_X87_RES": "1", "LC_HVDBT_NO_AOT": "1"}
            r64_ab = run_harness(run_exe, "64", g64_bin, args.reps, env_ab, check_ok=not args.allow_torture_fail)
            r32_ab = run_harness(run_exe, "leg32", g32_bin, args.reps, env_ab, check_ok=not args.allow_torture_fail)
            check_residency((r64_ab, r32_ab), False)
            b_m64_ab = parse_benches(r64_ab.stdout, "M64")
            b_wow_ab = parse_benches(r64_ab.stdout, "WOW64")
            b_leg_ab = parse_benches(r32_ab.stdout, "LEG32")

            if r64_ab.returncode or r32_ab.returncode:
                print(f"FAIL: no residency torture rc64={r64_ab.returncode} rc32={r32_ab.returncode}")
                return 1

        # 5. Bit-for-bit verification against Rosetta 2 oracle across ALL 3 modes!
        kernels = ["x87_dot_f64", "x87_poly_horner", "x87_biquad_dsp", "x87_fcomi_branch"]
        diffs = 0
        for k in kernels:
            ref_bits = ros_b[k]["bits"]
            ref_max = ros_b[k].get("max_bits")
            for mlabel, bd in [("M64", b_m64), ("WOW64", b_wow), ("LEG32", b_leg)]:
                got_bits = bd.get(k, {}).get("bits")
                got_max = bd.get(k, {}).get("max_bits")
                if got_bits != ref_bits or (ref_max and got_max != ref_max):
                    print(f"FAIL bit-diff {mlabel} {k}: got={got_bits}/{got_max} rosetta={ref_bits}/{ref_max}")
                    diffs += 1

        print("\n=== Track T2-C x87 Cross-Backedge Residency Benchmarks (ns/iter, lower is faster) ===")
        hdr = f"{'Kernel':<18} | {'Rosetta':>8} | {'64b T2':>8} | {'64b NoRes':>9} | {'WOW64 T2':>8} | {'WOW NoRes':>9} | {'Leg32 T2':>8} | {'L32 NoRes':>9}"
        print(hdr)
        print("-" * len(hdr))
        for k in kernels:
            def gv(d, name):
                return d.get(name, {}).get("ns_per_iter", "N/A")
            print(f"{k:<18} | {gv(ros_b, k):>8} | {gv(b_m64, k):>8} | {gv(b_m64_ab, k):>9} | "
                  f"{gv(b_wow, k):>8} | {gv(b_wow_ab, k):>9} | {gv(b_leg, k):>8} | {gv(b_leg_ab, k):>9}")

        for label, out, err in [("64+WOW64", r64.stdout, r64.stderr), ("LEG32", r32.stdout, r32.stderr)]:
            tline = next((l for l in out.splitlines() if l.startswith("TORTURE")), "")
            sline = next((l for l in err.splitlines() if "[hvdbt-t2-summary]" in l), "")
            print(f"[{label}] {tline}")
            if sline:
                print(f"[{label}] {sline}")
            if err and args.allow_torture_fail:
                for l in err.splitlines():
                    if "[hvdbt-t2-summary]" not in l:
                        print(f"[{label} STDERR] {l}")

        if diffs:
            print(f"FAIL: {diffs} Rosetta bit-for-bit mismatches!")
            return 1
        if r64.returncode != 0 or r32.returncode != 0:
            print(f"FAIL: torture rc64={r64.returncode} rc32={r32.returncode}")
            return 1
        print("PASS [test-t2-x87-residency]: 100% Rosetta bit-for-bit match + all 64-bit/WOW64/Legacy32 torture tests passed!")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
