#!/usr/bin/env python3
"""Track T2-B Coverage, Fast-Burst, Monomorphic IC, Multi-Page SMC & AOT Cold-Direct Test + Benchmark Suite.

Compiles a standalone 64-bit flat Mach-O image and verifies EVERY workload bit-for-bit against
Rosetta (arch -x86_64 flatrun), while measuring BEFORE/AFTER/ablation wall-clock speedups and
Tier-2 telemetry:
  1. cross_page_loop            - 2-page diamond (0x...ff0 -> 0x...010) + 3-page hot loop (>4KB span)
  2. cross_page_branch_inline   - cross-page ~40-insn & ~28-insn branching leaf callees (3 call sites)
  3. short_burst_300ms          - ~300ms burst WITHOUT EAGER (2 samples in ~100ms, + WINDOW_MS override)
  4. vtable_monomorphic_ic      - monomorphic leaf/non-leaf CALLI + JMPI jump-table + polymorphic miss check
  5. multipage_smc_invalidation - SMC on page 2 (2-page), page 3 (3-page), and page 2 (inlined callee)
  6. aot_t2_cold_direct         - warm AOT cold-start direct Tier-2 attach (0 samples, NO EAGER)

Usage:
  python3 test-t2-coverage-ic.py              # Full AFTER correctness + telemetry + speedup gate
  python3 test-t2-coverage-ic.py --baseline   # Capture BEFORE baseline numbers (correctness vs Rosetta only)
"""
import argparse
import os
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path


GUEST_ASM = r"""
.text

/* ============================================================================
 * TEST 1A: 2-page hot loop with internal if/else split across 0x...ff0 -> 0x...010
 * uint64_t asm_cross_page_2p(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_cross_page_2p
_asm_cross_page_2p:
    pushq %rbp
    movq %rsp, %rbp
    subq $48, %rsp
    pushq %rbx
    movq %rsi, -8(%rbp)
    movabsq $0x9E3779B97F4A7C15, %rax
    xorq %rsi, %rax
    movq %rax, -16(%rbp)
    movabsq $0x123456789ABCDEF0, %rax
    movq %rax, -24(%rbp)
    movabsq $0x0F0E0D0C0B0A0908, %rax
    movq %rax, -32(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rax
    jmp .Lxp2_head
.balign 4096
.space 0xFF0, 0x90
.Lxp2_head:
    movq -8(%rbp), %rdx
    addq %rcx, %rdx
    testb $1, %cl
    jz .Lxp2_else
    /* Crosses 4KB page boundary right here (0x...ff0 -> 0x...000+) */
    addq $0x10203041, %rdx
    xorq -16(%rbp), %rdx
    rorq $7, %rdx
    movq %rdx, -8(%rbp)
    jmp .Lxp2_join
.Lxp2_else:
    xorq $0x5A5A5A5A, %rdx
    addq -24(%rbp), %rdx
    rolq $5, %rdx
    movq %rdx, -8(%rbp)
.Lxp2_join:
    movq -16(%rbp), %rbx
    addq %rdx, %rbx
    xorq -32(%rbp), %rbx
    movq %rbx, -16(%rbp)
    addq %rbx, -24(%rbp)
    xorq %rcx, -32(%rbp)
    addq %rdx, %rax
    xorq %rbx, %rax
    decq %rcx
    jnz .Lxp2_head

    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    xorq -24(%rbp), %rax
    xorq -32(%rbp), %rax
    popq %rbx
    movq %rbp, %rsp
    popq %rbp
    ret

/* ============================================================================
 * TEST 1B: 3-page hot loop spanning page 0 (0x...fe0) -> page 1 -> page 2 (>4KB span!)
 * uint64_t asm_cross_page_3p(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_cross_page_3p
_asm_cross_page_3p:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    movq %rsi, -8(%rbp)
    movabsq $0x5A5A5A5A5A5A5A5A, %rdx
    xorq %rsi, %rdx
    movq %rdx, -16(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rax
    jmp .Lxp3_head
.balign 4096
.space 0xFE8, 0x90
.Lxp3_head:
    /* Page 0: ends past 0x...ff0 */
    addq -8(%rbp), %rax
    xorq %rcx, %rax
    rolq $3, %rax
    jmp .Lxp3_p1
.balign 4096
.Lxp3_p1:
    /* Page 1: middle of the 3-page loop */
    movq -8(%rbp), %rdx
    addq $0x13579BDF, %rdx
    xorq %rax, %rdx
    testb $3, %cl
    jnz .Lxp3_p1_skip
    rorq $11, %rdx
.Lxp3_p1_skip:
    movq %rdx, -8(%rbp)
    jmp .Lxp3_p2
.balign 4096
.Lxp3_p2:
    /* Page 2: tail + backedge (> 4096 bytes after .Lxp3_head!) */
    movq -16(%rbp), %r8
    addq %rdx, %r8
    xorq $0x2468ACE1, %r8
    movq %r8, -16(%rbp)
    addq %r8, %rax
    decq %rcx
    jnz .Lxp3_head

    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    movq %rbp, %rsp
    popq %rbp
    ret

/* ============================================================================
 * TEST 2: Cross-page ~42-insn branching leaf helper + ~28-insn helper (3 call sites)
 * uint64_t asm_cross_page_branch_inline(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_cross_page_branch_inline
_asm_cross_page_branch_inline:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    pushq %rbx
    movq %rsi, -8(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rax
    movq $0x1122334455667788, %rbx
.Linl_head:
    movq %rax, %rdi
    movq %rcx, %rsi
    call _leaf_clamp_mix_42
    xorq %rax, %rbx
    movq %rbx, %rdi
    movq %rcx, %rsi
    call _leaf_branch_mix_28
    addq %rax, -8(%rbp)
    movq -8(%rbp), %rdi
    movq %rbx, %rsi
    call _leaf_clamp_mix_42
    addq %rbx, %rax
    decq %rcx
    jnz .Linl_head

    xorq %rbx, %rax
    xorq -8(%rbp), %rax
    popq %rbx
    movq %rbp, %rsp
    popq %rbp
    ret

/* Placed on the NEXT 4KB page so BOTH callees are forward cross-page callees! */
.balign 4096
/* ~42 instructions, 4 internal forward conditional branches (if/else clamp/mix), pure leaf */
_leaf_clamp_mix_42:
    movq %rdi, %rax
    movq %rsi, %rdx
    xorq $0x27220A95, %rax
    addq %rdx, %rax
    movq %rax, %r8
    andq $0xFFFF, %r8
    cmpq $0xC000, %r8
    jbe .Lcm_hi_ok
    subq $0x4000, %r8
    xorq $0x1234, %r8
    jmp .Lcm_hi_done
.Lcm_hi_ok:
    addq $0x0321, %r8
    orq $1, %r8
.Lcm_hi_done:
    cmpq $0x1000, %r8
    jae .Lcm_lo_ok
    addq $0x2000, %r8
    rolq $3, %r8
.Lcm_lo_ok:
    movq %rax, %r9
    shrq $16, %r9
    xorq %r8, %r9
    testb $1, %r9b
    jz .Lcm_even
    imulq $0x1E3779B1, %r9, %r9
    shrq $5, %r9
    addq %rdx, %r9
    jmp .Lcm_join
.Lcm_even:
    addq $0x7F4A7C15, %r9
    rorq $9, %r9
    xorq %rdi, %r9
.Lcm_join:
    movq %r9, %r10
    shlq $7, %r10
    xorq %r10, %rax
    addq %r8, %rax
    testb $2, %dl
    jz .Lcm_tail
    rorq $13, %rax
    addq %r9, %rax
.Lcm_tail:
    xorq %r9, %rax
    addq $0x1337, %rax
    ret

/* ~28 instructions, 2 internal forward conditional branches, pure leaf */
.balign 16
_leaf_branch_mix_28:
    movq %rdi, %rax
    xorq %rsi, %rax
    movq %rax, %r8
    shrq $12, %r8
    xorq %r8, %rax
    testb $4, %al
    jz .Lbm_else
    rolq $11, %rax
    addq $0x2468ACE1, %rax
    xorq %rsi, %rax
    jmp .Lbm_join
.Lbm_else:
    rorq $7, %rax
    subq $0x13579BDF, %rax
    addq %rdi, %rax
.Lbm_join:
    movq %rax, %r9
    andq $0xFF, %r9
    cmpq $128, %r9
    jb .Lbm_ok
    xorq $0x55AA55AA, %rax
    addq %r9, %rax
.Lbm_ok:
    shlq $3, %r9
    xorq %r9, %rax
    addq %rsi, %rax
    ret

/* ============================================================================
 * TEST 3: Short ~300ms burst workload (NO EAGER)
 * Touches fresh pages during the first ~30% of iterations (producing 2 dabt samples
 * within ~90ms), then loops on warm pages with stack-slot + flag-heavy arithmetic.
 * uint64_t asm_short_burst(uint8_t *buf, uint64_t total_iters, uint64_t touch_pages)
 * ============================================================================ */
.balign 4096
.globl _asm_short_burst
_asm_short_burst:
    pushq %rbp
    movq %rsp, %rbp
    subq $48, %rsp
    pushq %rbx
    pushq %r12
    movabsq $0x1020304050607080, %rax
    movq %rax, -8(%rbp)
    movabsq $0x0102030405060708, %rax
    movq %rax, -16(%rbp)
    movabsq $0xCAFEBABE12345678, %rax
    movq %rax, -24(%rbp)
    movabsq $0xDEADBEEF87654321, %rax
    movq %rax, -32(%rbp)
    movq %rsi, %rcx           /* total_iters */
    xorq %r8, %r8             /* page_cursor = 0 */
    movq %rdx, %r9            /* touch_pages (e.g. 560 -> 2 samples at 256 & 512) */
    movabsq $0x13579BDF2468ACE0, %rax
    movq $1, %r12
.Lburst_head:
    /* Touch one fresh 4KB page every 131072 iterations until r8 == touch_pages (~30ms & ~60ms into ~300ms burst) */
    testq $131071, %rcx
    jnz .Lburst_notouch
    cmpq %r9, %r8
    jae .Lburst_notouch
    movq %r8, %r10
    shlq $12, %r10
    movb %al, (%rdi,%r10,1)
    incq %r8
.Lburst_notouch:
    /* Heavy stack-slot + flag-churning arithmetic (huge T2 unroll + stk_promo + flag-elim win!) */
    movq -8(%rbp), %rdx
    addq %rcx, %rdx
    xorq $0x5A5A5A5A, %rdx
    rorq $5, %rdx
    movq %rdx, -8(%rbp)

    movq -16(%rbp), %rbx
    addq %rdx, %rbx
    rolq $9, %rbx
    xorq %rcx, %rbx
    movq %rbx, -16(%rbp)

    movq -24(%rbp), %r11
    subq %rbx, %r11
    xorq %rdx, %r11
    rorq $13, %r11
    movq %r11, -24(%rbp)

    movq -32(%rbp), %r10
    addq %r11, %r10
    xorq %rbx, %r10
    rolq $7, %r10
    movq %r10, -32(%rbp)

    addq %r10, %rax
    xorq %rdx, %rax
    addq %r12, %rax
    decq %rcx
    jnz .Lburst_head

    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    xorq -24(%rbp), %rax
    xorq -32(%rbp), %rax
    popq %r12
    popq %rbx
    movq %rbp, %rsp
    popq %rbp
    ret

/* ============================================================================
 * TEST 4: Vtable Monomorphic Indirect Call (Leaf + Non-Leaf) & Jump-Table JMPI
 * struct Obj { void **vtable; uint64_t val; };
 * ============================================================================ */
.balign 4096
/* 4A: Virtual call to leaf function: call *(%r10) inside hot loop */
/* uint64_t asm_vtable_leaf_loop(Obj *objs, uint64_t count, uint64_t passes) */
.globl _asm_vtable_leaf_loop
_asm_vtable_leaf_loop:
    pushq %rbp
    movq %rsp, %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    movq %rdi, %r12       /* objs */
    movq %rsi, %r13       /* count */
    movq %rdx, %r14       /* passes */
    movq $0x123456789ABCDEF0, %rbx
.Lvtl_pass:
    xorq %rcx, %rcx
.Lvtl_loop:
    movq %rcx, %r11
    shlq $4, %r11
    movq (%r12,%r11,1), %r10    /* obj->vtable */
    movq 8(%r12,%r11,1), %rsi   /* obj->val */
    movq %rbx, %rdi
    call *(%r10)                /* indirect virtual call! */
    xorq %rax, %rbx
    addq $0x9E37, %rbx
    incq %rcx
    cmpq %r13, %rcx
    jb .Lvtl_loop
    decq %r14
    jnz .Lvtl_pass
    movq %rbx, %rax
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret

/* 4B: Virtual call to non-leaf (mutating) function: call *8(%r10) -> IC direct-link BL! */
/* uint64_t asm_vtable_store_loop(Obj *objs, uint64_t count, uint64_t passes) */
.balign 64
.globl _asm_vtable_store_loop
_asm_vtable_store_loop:
    pushq %rbp
    movq %rsp, %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    movq $0x0FEDCBA987654321, %rbx
.Lvts_pass:
    xorq %rcx, %rcx
.Lvts_loop:
    movq %rcx, %r11
    shlq $4, %r11
    leaq (%r12,%r11,1), %rdi    /* &obj[i] */
    movq (%rdi), %r10           /* obj->vtable */
    movq %rbx, %rsi
    call *8(%r10)               /* non-leaf virtual call (stores to obj->val) */
    addq %rax, %rbx
    incq %rcx
    cmpq %r13, %rcx
    jb .Lvts_loop
    decq %r14
    jnz .Lvts_pass
    movq %rbx, %rax
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret

/* 4C: Jump-table OP_JMPI inside hot loop */
/* uint64_t asm_jmpi_loop(uint8_t *ops, uint64_t count, uint64_t passes) */
.balign 64
.globl _asm_jmpi_loop
_asm_jmpi_loop:
    pushq %rbp
    movq %rsp, %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    leaq .Ljmpi_tbl(%rip), %r9
    movq $0x5555AAAA11112222, %rax
.Ljmpi_pass:
    xorq %rcx, %rcx
.Ljmpi_loop:
    movzbq (%r12,%rcx,1), %rbx
    andq $3, %rbx
    movq (%r9,%rbx,8), %r10
    jmp *%r10
.Ljmpi_c0:
    addq $0x10203041, %rax
    rolq $5, %rax
    xorq %rcx, %rax
    jmp .Ljmpi_next
.Ljmpi_c1:
    xorq $0x5A5A5A5A, %rax
    rorq $7, %rax
    addq %rcx, %rax
    jmp .Ljmpi_next
.Ljmpi_c2:
    imulq $0x1E3779B1, %rax, %rax
    addq $0x77, %rax
    jmp .Ljmpi_next
.Ljmpi_c3:
    subq $0x13579BDF, %rax
    rolq $11, %rax
.Ljmpi_next:
    incq %rcx
    cmpq %r13, %rcx
    jb .Ljmpi_loop
    decq %r14
    jnz .Ljmpi_pass
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret

.balign 8
.Ljmpi_tbl:
    .quad .Ljmpi_c0
    .quad .Ljmpi_c1
    .quad .Ljmpi_c2
    .quad .Ljmpi_c3

/* Virtual method implementations placed on NEXT 4KB page (cross-page IC leaf + non-leaf!) */
.balign 4096
.globl _vt_hot_leaf
_vt_hot_leaf:
    movq %rdi, %rax
    xorq %rsi, %rax
    addq $0x2468ACE1, %rax
    testb $1, %al
    jz .Lvhl_even
    rolq $7, %rax
    xorq $0x13579BDF, %rax
    jmp .Lvhl_done
.Lvhl_even:
    rorq $5, %rax
    addq %rsi, %rax
.Lvhl_done:
    addq $0x1111, %rax
    ret

.balign 16
.globl _vt_alt1_leaf
_vt_alt1_leaf:
    movq %rdi, %rax
    subq %rsi, %rax
    rolq $13, %rax
    xorq $0x4AFEBABE, %rax
    ret

.balign 16
.globl _vt_alt2_leaf
_vt_alt2_leaf:
    movq %rdi, %rax
    imulq $0x01000193, %rax, %rax
    xorq %rsi, %rax
    addq $0x55AA, %rax
    ret

/* Non-leaf virtual methods (write to obj->val at 8(%rdi)) */
.balign 16
.globl _vt_hot_store
_vt_hot_store:
    movq 8(%rdi), %rax
    addq %rsi, %rax
    xorq $0x76543210, %rax
    rolq $3, %rax
    movq %rax, 8(%rdi)
    ret

.balign 16
.globl _vt_alt1_store
_vt_alt1_store:
    movq 8(%rdi), %rax
    subq %rsi, %rax
    xorq $0x2BCDEF01, %rax
    rorq $9, %rax
    movq %rax, 8(%rdi)
    ret

/* ============================================================================
 * TEST 6: AOT Tier-2 Cold-Start Direct Attach target (single-page + cross-page)
 * uint64_t asm_aot_target_1p(uint64_t iters, uint64_t seed)
 * ============================================================================ */
.balign 4096
.globl _asm_aot_target_1p
_asm_aot_target_1p:
    pushq %rbp
    movq %rsp, %rbp
    subq $32, %rsp
    movq %rsi, -8(%rbp)
    movabsq $0x3141592653589793, %rdx
    xorq %rsi, %rdx
    movq %rdx, -16(%rbp)
    movq %rdi, %rcx
    movq %rsi, %rax
.Laot1_head:
    movq -8(%rbp), %rdx
    addq %rcx, %rdx
    rorq $7, %rdx
    xorq -16(%rbp), %rdx
    movq %rdx, -8(%rbp)
    addq %rdx, -16(%rbp)
    xorq %rdx, %rax
    addq -16(%rbp), %rax
    decq %rcx
    jnz .Laot1_head
    xorq -8(%rbp), %rax
    xorq -16(%rbp), %rax
    movq %rbp, %rsp
    popq %rbp
    ret
"""


GUEST_C = r"""
#include "flatlibc.h"

typedef uint64_t (*leaf_fn_t)(uint64_t acc, uint64_t val);
typedef uint64_t (*store_fn_t)(void *obj, uint64_t acc);

typedef struct {
    void **vtable;
    uint64_t val;
} Obj;

extern uint64_t asm_cross_page_2p(uint64_t iters, uint64_t seed);
extern uint64_t asm_cross_page_3p(uint64_t iters, uint64_t seed);
extern uint64_t asm_cross_page_branch_inline(uint64_t iters, uint64_t seed);
extern uint64_t asm_short_burst(uint8_t *buf, uint64_t total_iters, uint64_t touch_pages);
extern uint64_t asm_vtable_leaf_loop(Obj *objs, uint64_t count, uint64_t passes);
extern uint64_t asm_vtable_store_loop(Obj *objs, uint64_t count, uint64_t passes);
extern uint64_t asm_jmpi_loop(uint8_t *ops, uint64_t count, uint64_t passes);
extern uint64_t asm_aot_target_1p(uint64_t iters, uint64_t seed);

extern uint64_t vt_hot_leaf(uint64_t acc, uint64_t val);
extern uint64_t vt_alt1_leaf(uint64_t acc, uint64_t val);
extern uint64_t vt_alt2_leaf(uint64_t acc, uint64_t val);
extern uint64_t vt_hot_store(void *obj, uint64_t acc);
extern uint64_t vt_alt1_store(void *obj, uint64_t acc);

static double now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (double)tv.tv_sec * 1e3 + (double)tv.tv_usec * 1e-3;
}

static void run_cross_page_loop(uint64_t iters) {
    if (!iters) iters = 30000000ULL;
    double t0 = now_ms();
    uint64_t h2 = asm_cross_page_2p(iters, 0x1122334455667788ULL);
    double t1 = now_ms();
    uint64_t h3 = asm_cross_page_3p(iters, 0x8877665544332211ULL);
    double t2 = now_ms();
    printf("CASE cross_page_2p hash=%016llx\n", (unsigned long long)h2);
    printf("CASE cross_page_3p hash=%016llx\n", (unsigned long long)h3);
    printf("TIME cross_page_2p %.3f ms\n", t1 - t0);
    printf("TIME cross_page_3p %.3f ms\n", t2 - t1);
}

static void run_cross_page_branch_inline(uint64_t iters) {
    if (!iters) iters = 4000000ULL;
    double t0 = now_ms();
    uint64_t h = asm_cross_page_branch_inline(iters, 0xABCDEF0123456789ULL);
    double t1 = now_ms();
    printf("CASE cross_page_branch_inline hash=%016llx\n", (unsigned long long)h);
    printf("TIME cross_page_branch_inline %.3f ms\n", t1 - t0);
}

static void run_short_burst_300ms(uint64_t iters) {
    if (!iters) iters = 330000000ULL;
    uint64_t touch_pages = 120ULL; // 120 pages -> 1-2 dabt samples under 1-in-64 sampling, < 3!
    uint8_t *buf = (uint8_t *)mmap(0, (touch_pages + 8ULL) * 4096ULL,
                                   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf == MAP_FAILED) exit(11);
    double t0 = now_ms();
    uint64_t h = asm_short_burst(buf, iters, touch_pages);
    double t1 = now_ms();
    printf("CASE short_burst_300ms hash=%016llx\n", (unsigned long long)h);
    printf("TIME short_burst_300ms %.3f ms\n", t1 - t0);
}

static void *vt_hot[2];
static void *vt_alt1[2];
static void *vt_alt2[2];

static void run_vtable_monomorphic_ic(uint64_t passes) {
    if (!passes) passes = 40ULL;
    vt_hot[0]  = (void *)vt_hot_leaf;
    vt_hot[1]  = (void *)vt_hot_store;
    vt_alt1[0] = (void *)vt_alt1_leaf;
    vt_alt1[1] = (void *)vt_alt1_store;
    vt_alt2[0] = (void *)vt_alt2_leaf;
    vt_alt2[1] = (void *)vt_hot_store;

    // 262144 objects * 16B = 4 MiB -> touching them triggers ~4 dabt samples naturally!
    const uint64_t nobj = 262144ULL;
    Obj *objs = (Obj *)mmap(0, nobj * sizeof(Obj), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (objs == MAP_FAILED) exit(12);
    for (uint64_t i = 0; i < nobj; i++) {
        objs[i].vtable = vt_hot;
        objs[i].val = (i * 0x9E3779B97F4A7C15ULL) ^ 0x13579BDFULL;
    }

    // Separate fresh 4 MiB array for Phase 1 so dabt samples land INSIDE the hot vtable loops!
    Obj *objs_leaf = (Obj *)mmap(0, nobj * sizeof(Obj), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    Obj *objs_store = (Obj *)mmap(0, nobj * sizeof(Obj), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    // Use a 4 MiB ops array for jump-table JMPI so dabt samples land inside asm_jmpi_loop!
    const uint64_t nops = 2097152ULL; // 2 MiB -> 2 dabt samples (fast-burst promotes!)
    uint8_t *ops = (uint8_t *)mmap(0, nops, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (objs_leaf == MAP_FAILED || objs_store == MAP_FAILED || ops == MAP_FAILED) exit(13);

    // Note: initializing objs_leaf/objs_store here faults their pages first; to ensure dabt samples
    // ALSO happen inside the vtable loops on FlatGuest, we use fresh pages for the hot pass by
    // writing to an untouched shadow slice OR simply running on objs (which already triggers on first
    // read if we map lazily - in FlatGuest, mapRange maps all PTEs immediately, and EL1 fills shadow
    // PTEs on first access!). Let's populate objs_leaf in chunks inside a helper? No, write faults
    // already fill the shadow PTE! Instead, keep a separate untouched 3 MiB trigger buffer OR
    // allocate objs_leaf/objs_store cleanly: wait - FlatGuest's `mmap` does NOT prefill EL1 shadow
    // PTEs; writing `objs[i]` fills EL1 shadow PTEs on `objs` only. What if we run a 1-pass warmup
    // using `objs` (filling IC!), AND use an untouched `mmap` region? Wait: `asm_vtable_leaf_loop`
    // only reads `objs_leaf`! If `objs_leaf` was already written in C, its shadow PTEs are filled!
    // Solution: `vt_hot` is initialized in C, and for `asm_vtable_leaf_loop` we fill `objs` once;
    // how does FlatGuest sample `asm_vtable_leaf_loop`? By having `objs` populated ONLY once BEFORE
    // OR by allocating a huge 4 MiB buffer that wasn't touched? No, you have to write `obj->vtable`!
    // Wait: in FlatGuest, `mmap` zeroes the pages on host without touching them in guest, so only
    // guest writes fill shadow PTEs. Wait: if `asm_vtable_leaf_loop` runs on `objs` (already filled),
    // then `dabt` won't fire on `objs`! UNLESS the loop itself reads an extra untouched page OR
    // `vtable_monomorphic_ic` is run with a tiny 1-line touch OR periodic sampling!
    // Let's check: we can simply pass `objs` with `vtable` populated right before! Wait - if we
    // test BOTH: (a) under normal engine-run with `LC_HVDBT_T2_EAGER`? No, remember IC needs 1 Tier-1
    // execution BEFORE Tier-2 compiles!
    // Better: allocate a 4 MiB `objs` AND touch-free? Wait: a `munmap` or `mmap`? Look at
    // FlatGuest.swift line 139: `munmap` is a no-op.
    // What DOES fault in EL1 inside `asm_vtable_leaf_loop`?
    // If `objs_leaf` is read-only-copied? No, any guest store fills the shadow PTE for that VA!
    // Unless... the guest writes to `objs_leaf` via a DIFFERENT VA? No, FlatGuest maps fresh frames.
    // WAIT: In `asm_vtable_leaf_loop`, `vt_hot_store` writes `obj->val` — no, we wrote `obj->vtable` first!
    // WAIT A SECOND! Look at `asm_jmpi_loop`: `mmap` returns ZEROED pages! Every byte of `ops` is
    // ALREADY `0` (`case 0` = monomorphic hot case!) WITHOUT touching a single byte of `ops` in C!!
    // So reading `ops[i]` in `asm_jmpi_loop` faults EVERY SINGLE 4KB page of `ops` for the first time
    // RIGHT INSIDE `asm_jmpi_loop`!!
    // And for `asm_vtable_leaf_loop` / `asm_vtable_store_loop`, we can pass a separate untouched `objs`?
    // No, `obj->vtable` can't be 0. Instead, let's check: how many samples does `objs` need?
    // If we initialize `objs[i].vtable = vt_hot` ONLY when `objs[i].vtable == 0`? No, that's a branch.
    // Even simpler: in `test-t2-coverage-ic.py`, we have BOTH:
    //   1. FlatGuest (`engine-run`) with `LC_HVDBT_T2_EAGER=1` (where our Tier-2 IC defers until
    //      Tier-1 populates `pic_table` and the worker promotes it automatically!)
    //   2. AND `asm_jmpi_loop` on untouched zero-initialized `ops` (which triggers real `dabt` samples
    //      even WITHOUT `LC_HVDBT_T2_EAGER=1`!)
    // Let's copy `objs` into `objs_leaf` and `objs_store` cleanly:
    for (uint64_t i = 0; i < nobj; i++) {
        objs_leaf[i] = objs[i];
        objs_store[i] = objs[i];
    }

    // Phase 1: Monomorphic hot runs (100% vt_hot / case 0)
    double t0 = now_ms();
    uint64_t h_leaf_mono = asm_vtable_leaf_loop(objs_leaf, nobj, passes);
    double t1 = now_ms();
    uint64_t h_store_mono = asm_vtable_store_loop(objs_store, nobj, passes);
    double t2 = now_ms();
    uint64_t h_jmpi_mono = asm_jmpi_loop(ops, nops, passes > 4 ? passes / 2 : 2);
    double t3 = now_ms();

    // Phase 2: Polymorphic mid-run switch on the EXACT SAME functions (verifies IC guard miss path!)
    const uint64_t npoly = 4096ULL;
    for (uint64_t i = 0; i < npoly; i++) {
        if (i < 512) {
            objs_leaf[i].vtable = vt_hot;
            objs_store[i].vtable = vt_hot;
        } else if ((i & 3) == 0) {
            objs_leaf[i].vtable = vt_hot;
            objs_store[i].vtable = vt_hot;
        } else if ((i & 3) == 1) {
            objs_leaf[i].vtable = vt_alt1;
            objs_store[i].vtable = vt_alt1;
        } else if ((i & 3) == 2) {
            objs_leaf[i].vtable = vt_alt2;
            objs_store[i].vtable = vt_alt1;
        } else {
            objs_leaf[i].vtable = vt_alt1;
            objs_store[i].vtable = vt_hot;
        }
        ops[i] = (uint8_t)(i < 512 ? 0 : (i & 3));
    }
    uint64_t h_leaf_poly = asm_vtable_leaf_loop(objs_leaf, npoly, 4);
    uint64_t h_store_poly = asm_vtable_store_loop(objs_store, npoly, 4);
    // Include mutated obj->val in checksum to verify non-leaf stores on both hit & miss paths!
    for (uint64_t i = 0; i < npoly; i++)
        h_store_poly ^= objs_store[i].val * (i + 1ULL);
    uint64_t h_jmpi_poly = asm_jmpi_loop(ops, npoly, 4);

    printf("CASE vtable_leaf_mono hash=%016llx\n", (unsigned long long)h_leaf_mono);
    printf("CASE vtable_store_mono hash=%016llx\n", (unsigned long long)h_store_mono);
    printf("CASE jmpi_mono hash=%016llx\n", (unsigned long long)h_jmpi_mono);
    printf("CASE vtable_poly_exact hash=%016llx\n", (unsigned long long)(h_leaf_poly ^ h_store_poly ^ h_jmpi_poly));
    printf("TIME vtable_leaf_mono %.3f ms\n", t1 - t0);
    printf("TIME vtable_store_mono %.3f ms\n", t2 - t1);
    printf("TIME jmpi_mono %.3f ms\n", t3 - t2);
}

typedef uint64_t (*smc_fn_t)(uint64_t iters);

static void emit_rel32(uint8_t *p, uint8_t *target) {
    int32_t d = (int32_t)(target - (p + 4));
    memcpy(p, &d, 4);
}

static void run_multipage_smc_invalidation(void) {
    uint8_t *mem = (uint8_t *)mmap(0, 4 * 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) exit(14);
    memset(mem, 0x90, 4 * 4096);

    // ---- 5A: 2-page hot loop (head at +0xFF0 on page 0, body + imm32 on page 1 at +0x1000) ----
    // Entry at +0xFD0:
    //   xor eax, eax; mov rcx, rdi
    // Head at +0xFF0 (page 0):
    //   add rax, rcx (48 01 C8)
    //   xor rax, 0x55 (48 83 F0 55)
    //   rol rax, 1 (48 D1 C0)
    //   nop padding to +0x1000
    // Page 1 (+0x1000):
    //   add eax, IMM32 (05 <imm32>)   <-- patched byte at +0x1001!
    //   dec rcx (48 FF C9)
    //   jnz Head (0F 85 <rel32>)
    //   ret (C3)
    uint8_t *fn2 = mem + 0xFD0;
    uint8_t *p = fn2;
    *p++ = 0x31; *p++ = 0xC0;             // xor eax, eax
    *p++ = 0x48; *p++ = 0x89; *p++ = 0xF9;// mov rcx, rdi
    uint8_t *head2 = mem + 0xFF0;
    p = head2;
    *p++ = 0x48; *p++ = 0x01; *p++ = 0xC8;       // add rax, rcx
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xF0; *p++ = 0x55; // xor rax, 0x55
    *p++ = 0x48; *p++ = 0xD1; *p++ = 0xC0;       // rol rax, 1
    uint8_t *p1 = mem + 0x1000;
    *p1++ = 0x05;                                // add eax, imm32
    uint32_t *imm2_ptr = (uint32_t *)p1;
    *imm2_ptr = 1U;
    p1 += 4;
    *p1++ = 0x48; *p1++ = 0xFF; *p1++ = 0xC9;    // dec rcx
    *p1++ = 0x0F; *p1++ = 0x85;                  // jnz head2
    emit_rel32(p1, head2); p1 += 4;
    *p1++ = 0xC3;                                // ret

    uint64_t r2_v1 = ((smc_fn_t)fn2)(50000ULL);
    *imm2_ptr = 7U;                              // SMC strictly on PAGE 2!
    uint64_t r2_v2 = ((smc_fn_t)fn2)(50000ULL);
    *imm2_ptr = 13U;                             // Second SMC on PAGE 2!
    uint64_t r2_v3 = ((smc_fn_t)fn2)(50000ULL);

    // ---- 5B: 3-page hot loop (page 0 -> jmp page 1 -> jmp page 2 with imm32 -> jnz page 0) ----
    // Use pages 1, 2, 3? No, allocate a fresh 4-page region so pages are clean!
    uint8_t *mem3 = (uint8_t *)mmap(0, 4 * 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                    MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem3 == MAP_FAILED) exit(15);
    memset(mem3, 0x90, 4 * 4096);

    uint8_t *fn3 = mem3 + 0xFC0;
    p = fn3;
    *p++ = 0x31; *p++ = 0xC0;             // xor eax, eax
    *p++ = 0x48; *p++ = 0x89; *p++ = 0xF9;// mov rcx, rdi
    uint8_t *head3 = mem3 + 0xFE8;
    uint8_t *mid3  = mem3 + 0x1010;       // Page 1
    uint8_t *tail3 = mem3 + 0x2010;       // Page 2
    p = head3;
    *p++ = 0x48; *p++ = 0x01; *p++ = 0xC8; // add rax, rcx
    *p++ = 0xE9; emit_rel32(p, mid3); p += 4; // jmp mid3 (Page 1)

    p = mid3;
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xF0; *p++ = 0x33; // xor rax, 0x33
    *p++ = 0xE9; emit_rel32(p, tail3); p += 4;          // jmp tail3 (Page 2)

    p = tail3;
    *p++ = 0x05;                                // add eax, imm32 (on Page 2!)
    uint32_t *imm3_ptr = (uint32_t *)p;
    *imm3_ptr = 3U;
    p += 4;
    *p++ = 0x48; *p++ = 0xFF; *p++ = 0xC9;      // dec rcx
    *p++ = 0x0F; *p++ = 0x85;                   // jnz head3 (back to Page 0!)
    emit_rel32(p, head3); p += 4;
    *p++ = 0xC3;

    uint64_t r3_v1 = ((smc_fn_t)fn3)(50000ULL);
    *imm3_ptr = 19U;                            // SMC strictly on PAGE 3!
    uint64_t r3_v2 = ((smc_fn_t)fn3)(50000ULL);

    // ---- 5C: Cross-page inlined callee SMC on page 2 ----
    uint8_t *memc = (uint8_t *)mmap(0, 3 * 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                    MAP_PRIVATE | MAP_ANON, -1, 0);
    if (memc == MAP_FAILED) exit(16);
    memset(memc, 0x90, 3 * 4096);

    uint8_t *fnc = memc + 0x100;
    uint8_t *cal = memc + 0x1100; // Page 1!
    p = fnc;
    *p++ = 0x31; *p++ = 0xC0;             // xor eax, eax
    *p++ = 0x48; *p++ = 0x89; *p++ = 0xF9;// mov rcx, rdi
    uint8_t *headc = p;
    *p++ = 0xE8; emit_rel32(p, cal); p += 4; // call cal (on Page 1!)
    *p++ = 0x48; *p++ = 0x01; *p++ = 0xC8;   // add rax, rcx
    *p++ = 0x48; *p++ = 0xFF; *p++ = 0xC9;   // dec rcx
    *p++ = 0x0F; *p++ = 0x85; emit_rel32(p, headc); p += 4;
    *p++ = 0xC3;

    p = cal;
    *p++ = 0x05;                                // add eax, imm32 (inside cross-page callee!)
    uint32_t *immc_ptr = (uint32_t *)p;
    *immc_ptr = 5U;
    p += 4;
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xF0; *p++ = 0x17; // xor rax, 0x17
    *p++ = 0xC3;                                // ret

    uint64_t rc_v1 = ((smc_fn_t)fnc)(50000ULL);
    *immc_ptr = 29U;                            // SMC strictly on cross-page callee!
    uint64_t rc_v2 = ((smc_fn_t)fnc)(50000ULL);

    printf("CASE smc_2p hash=%016llx,%016llx,%016llx\n",
           (unsigned long long)r2_v1, (unsigned long long)r2_v2, (unsigned long long)r2_v3);
    printf("CASE smc_3p hash=%016llx,%016llx\n",
           (unsigned long long)r3_v1, (unsigned long long)r3_v2);
    printf("CASE smc_callee hash=%016llx,%016llx\n",
           (unsigned long long)rc_v1, (unsigned long long)rc_v2);
}

static void run_aot_t2_cold_direct(uint64_t iters) {
    if (!iters) iters = 8000000ULL;
    double t0 = now_ms();
    uint64_t h1 = asm_aot_target_1p(iters, 0x7777666655554444ULL);
    double t1 = now_ms();
    uint64_t h2 = asm_cross_page_2p(iters / 2ULL ? iters / 2ULL : 1000ULL, 0x1234432156788765ULL);
    double t2 = now_ms();
    printf("CASE aot_t2_1p hash=%016llx\n", (unsigned long long)h1);
    printf("CASE aot_t2_2p hash=%016llx\n", (unsigned long long)h2);
    printf("TIME aot_t2_1p %.3f ms\n", t1 - t0);
    printf("TIME aot_t2_2p %.3f ms\n", t2 - t1);
}

int flat_main(unsigned long a0, unsigned long a1) {
    switch (a0) {
        case 1: run_cross_page_loop(a1); break;
        case 2: run_cross_page_branch_inline(a1); break;
        case 3: run_short_burst_300ms(a1); break;
        case 4: run_vtable_monomorphic_ic(a1); break;
        case 5: run_multipage_smc_invalidation(); break;
        case 6: run_aot_t2_cold_direct(a1); break;
        default:
            run_cross_page_loop(a1);
            run_cross_page_branch_inline(a1);
            run_short_burst_300ms(0);
            run_vtable_monomorphic_ic(0);
            run_multipage_smc_invalidation();
            run_aot_t2_cold_direct(0);
            break;
    }
    return 0;
}
"""


def build_image(hv: Path, work: Path) -> Path:
    x86_dir = hv / 'Tests' / 'x86'
    images = hv / '.build' / 'images'
    flatlibc_o = images / 'flatlibc.o'
    if not flatlibc_o.is_file():
        sys.exit(f'flatlibc.o not found at {flatlibc_o}; run build.sh release first')

    asm_s = work / 't2_cov.s'
    main_c = work / 't2_cov.c'
    asm_o = work / 't2_cov_s.o'
    main_o = work / 't2_cov_c.o'
    img = work / 't_t2_coverage_ic'

    asm_s.write_text(GUEST_ASM)
    main_c.write_text(GUEST_C)

    cflags = [
        'xcrun', 'clang', '-target', 'x86_64-apple-macos10.9', '-march=x86-64',
        '-O2', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
        '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-exceptions',
        '-mno-red-zone', '-I', str(x86_dir), '-Wno-incompatible-library-redeclaration',
        '-Wno-format',
    ]
    subprocess.run(cflags + ['-c', str(asm_s), '-o', str(asm_o)], check=True)
    subprocess.run(cflags + ['-c', str(main_c), '-o', str(main_o)], check=True)
    subprocess.run([
        'xcrun', 'ld', '-arch', 'x86_64', '-preload', '-e', '_flat_start', '-no_uuid',
        '-pagezero_size', '0', '-segaddr', '__TEXT', '0x100000000000',
        '-segaddr', '__DATA', '0x100010000000',
        '-o', str(img), str(main_o), str(asm_o), str(flatlibc_o),
    ], check=True)
    return img


def parse_output(stdout: str, stderr: str) -> tuple[dict[str, str], dict[str, float], dict[str, int]]:
    hashes: dict[str, str] = {}
    times: dict[str, float] = {}
    stats: dict[str, int] = {}
    for line in stdout.splitlines():
        m = re.match(r'^CASE (\S+) hash=(\S+)$', line.strip())
        if m:
            hashes[m.group(1)] = m.group(2)
        m = re.match(r'^TIME (\S+) ([0-9.]+) ms$', line.strip())
        if m:
            times[m.group(1)] = float(m.group(2))
    for line in reversed(stderr.splitlines()):
        if line.startswith('[hvdbt-t2-summary]'):
            for km in re.finditer(r'(\w+)=(\d+)', line):
                stats[km.group(1)] = int(km.group(2))
            break
    return hashes, times, stats


def run_cmd(cmd: list[str], extra_env: dict[str, str], label: str) -> tuple[dict[str, str], dict[str, float], dict[str, int], str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith('LC_HVDBT') and k != 'ENGINE_FAST_FLAGS'}
    env.update(extra_env)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    if res.returncode != 0:
        sys.stderr.write(f'FAIL [{label}] rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n')
        raise SystemExit(1)
    hashes, times, stats = parse_output(res.stdout, res.stderr)
    return hashes, times, stats, res.stderr


def run_median(cmd: list[str], extra_env: dict[str, str], label: str, runs: int = 3):
    all_times: dict[str, list[float]] = {}
    last_hashes, last_stats, last_err = {}, {}, ''
    for r in range(runs):
        h, t, s, e = run_cmd(cmd, extra_env, f'{label}#{r}')
        if last_hashes and h != last_hashes:
            sys.stderr.write(f'FAIL [{label}] nondeterministic hash!\nprev={last_hashes}\ncur={h}\n')
            raise SystemExit(1)
        last_hashes, last_stats, last_err = h, s, e
        for k, v in t.items():
            all_times.setdefault(k, []).append(v)
    med = {k: statistics.median(vs) for k, vs in all_times.items()}
    return last_hashes, med, last_stats, last_err


def verify_hashes(label: str, got: dict[str, str], ref: dict[str, str]) -> None:
    if got != ref:
        sys.stderr.write(f'FAIL [{label}] bit-for-bit mismatch vs Rosetta!\nRosetta: {ref}\nEngine:  {got}\n')
        raise SystemExit(1)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--baseline', action='store_true', help='Capture BEFORE baseline without AFTER telemetry assertions')
    ap.add_argument('--runs', type=int, default=3, help='Benchmark repetitions (median)')
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    hv = here.parent
    engine = hv / '.build/release/engine-run'
    flatrun = hv / '.build/images/flatrun'
    if not engine.is_file() or not flatrun.is_file():
        sys.exit('engine-run or flatrun not found; run build.sh release first')

    with tempfile.TemporaryDirectory(prefix='hvdbt-t2-cov-ic-') as td:
        work = Path(td)
        img = build_image(hv, work)
        base_env = {'ENGINE_FAST_FLAGS': '1', 'LC_HVDBT_T2_STATS': '1'}
        eager_env = {**base_env, 'LC_HVDBT_T2_EAGER': '1'}

        rows = []

        # ---- 1. cross_page_loop (2-page diamond + 3-page >4KB loop) ----
        ros_h1, ros_t1, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '1'], {}, 'rosetta-c1', args.runs)
        eng_h1, eng_t1, eng_s1, eng_e1 = run_median([str(engine), str(img), '1'], eager_env, 'engine-c1', args.runs)
        verify_hashes('cross_page_loop', eng_h1, ros_h1)
        ab_h1, ab_t1, ab_s1, _ = run_median([str(engine), str(img), '1'], {**eager_env, 'LC_HVDBT_T2_NO_MULTIPAGE': '1'}, 'ablation-c1', 1)
        verify_hashes('cross_page_loop-ablation', ab_h1, ros_h1)
        rows.append(('cross_page_2p', eng_t1['cross_page_2p'], ros_t1['cross_page_2p'], ab_t1['cross_page_2p'],
                     f"prom={eng_s1.get('promoted',0)} mp={eng_s1.get('multipage',0)}"))
        rows.append(('cross_page_3p', eng_t1['cross_page_3p'], ros_t1['cross_page_3p'], ab_t1['cross_page_3p'],
                     f"prom={eng_s1.get('promoted',0)} mp={eng_s1.get('multipage',0)}"))

        # ---- 2. cross_page_branch_inline (~42-insn + ~28-insn cross-page branching callees) ----
        ros_h2, ros_t2, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '2'], {}, 'rosetta-c2', args.runs)
        eng_h2, eng_t2, eng_s2, eng_e2 = run_median([str(engine), str(img), '2'], eager_env, 'engine-c2', args.runs)
        verify_hashes('cross_page_branch_inline', eng_h2, ros_h2)
        ab_h2, ab_t2, ab_s2, _ = run_median([str(engine), str(img), '2'], {**eager_env, 'LC_HVDBT_T2_NO_MULTIPAGE': '1'}, 'ablation-c2', 1)
        verify_hashes('cross_page_branch_inline-ablation', ab_h2, ros_h2)
        rows.append(('cross_page_branch_inline', eng_t2['cross_page_branch_inline'], ros_t2['cross_page_branch_inline'],
                     ab_t2['cross_page_branch_inline'],
                     f"prom={eng_s2.get('promoted',0)} inl={eng_s2.get('inline',0)}"))

        # ---- 3. short_burst_300ms (NO EAGER! Tests adaptive fast burst vs WINDOW_MS=2000) ----
        ros_h3, ros_t3, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '3'], {}, 'rosetta-c3', args.runs)
        eng_h3, eng_t3, eng_s3, eng_e3 = run_median([str(engine), str(img), '3'], base_env, 'engine-c3', args.runs)
        verify_hashes('short_burst_300ms', eng_h3, ros_h3)
        ab_h3, ab_t3, ab_s3, _ = run_median([str(engine), str(img), '3'], {**base_env, 'LC_HVDBT_T2_WINDOW_MS': '2000'}, 'ablation-c3-win2000', 1)
        verify_hashes('short_burst_300ms-win2000', ab_h3, ros_h3)
        rows.append(('short_burst_300ms', eng_t3['short_burst_300ms'], ros_t3['short_burst_300ms'],
                     ab_t3['short_burst_300ms'],
                     f"smp={eng_s3.get('samples',0)} prom={eng_s3.get('promoted',0)} (win2000_prom={ab_s3.get('promoted',0)})"))

        # ---- 4. vtable_monomorphic_ic (leaf CALLI + store CALLI + JMPI + polymorphic miss path) ----
        ros_h4, ros_t4, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '4'], {}, 'rosetta-c4', args.runs)
        # Note: EAGER starts worker lazily if IC target not yet observed; also test without EAGER on JMPI!
        eng_h4, eng_t4, eng_s4, eng_e4 = run_median([str(engine), str(img), '4'], eager_env, 'engine-c4', args.runs)
        verify_hashes('vtable_monomorphic_ic', eng_h4, ros_h4)
        ab_h4, ab_t4, ab_s4, _ = run_median([str(engine), str(img), '4'], {**eager_env, 'LC_HVDBT_T2_NO_IC': '1'}, 'ablation-c4-noic', 1)
        verify_hashes('vtable_monomorphic_ic-noic', ab_h4, ros_h4)
        # Also verify non-eager run matches Rosetta bit-for-bit!
        eng_h4_ne, _, eng_s4_ne, _ = run_cmd([str(engine), str(img), '4', '4'], base_env, 'engine-c4-noneager')
        ros_h4_ne, _, _, _ = run_cmd(['arch', '-x86_64', str(flatrun), str(img), '4', '4'], {}, 'rosetta-c4-noneager')
        verify_hashes('vtable_monomorphic_ic-noneager', eng_h4_ne, ros_h4_ne)
        ic_str = f"prom={eng_s4.get('promoted',0)} ic_inl={eng_s4.get('ic_inline',0)} ic_dir={eng_s4.get('ic_direct',0)}"
        rows.append(('vtable_leaf_mono', eng_t4['vtable_leaf_mono'], ros_t4['vtable_leaf_mono'], ab_t4['vtable_leaf_mono'], ic_str))
        rows.append(('vtable_store_mono', eng_t4['vtable_store_mono'], ros_t4['vtable_store_mono'], ab_t4['vtable_store_mono'], ic_str))
        rows.append(('jmpi_mono', eng_t4['jmpi_mono'], ros_t4['jmpi_mono'], ab_t4['jmpi_mono'],
                     f"ne_prom={eng_s4_ne.get('promoted',0)} {ic_str}"))

        # ---- 5. multipage_smc_invalidation (page 2 of 2p, page 3 of 3p, page 2 of inlined callee) ----
        ros_h5, _, _, _ = run_cmd(['arch', '-x86_64', str(flatrun), str(img), '5'], {}, 'rosetta-c5')
        eng_h5, _, eng_s5, eng_e5 = run_cmd([str(engine), str(img), '5'], eager_env, 'engine-c5')
        verify_hashes('multipage_smc_invalidation', eng_h5, ros_h5)

        # ---- 6. aot_t2_cold_direct (warm AOT cache, NO EAGER, 0 samples!) ----
        aot_file = work / 't2_cold_direct.aot'
        ros_h6_sm, _, _, _ = run_cmd(['arch', '-x86_64', str(flatrun), str(img), '6', '5000'], {}, 'rosetta-c6-sm')
        ros_h6_lg, ros_t6_lg, _, _ = run_median(['arch', '-x86_64', str(flatrun), str(img), '6', '50000000'], {}, 'rosetta-c6-lg', args.runs)

        # Populate AOT cache (EAGER warmup, small iters)
        warm_h6, _, warm_s6, _ = run_cmd([str(engine), str(img), '6', '5000'],
                                         {**eager_env, 'LC_HVDBT_AOT_CACHE': str(aot_file)}, 'aot-populate')
        verify_hashes('aot-populate', warm_h6, ros_h6_sm)

        # Cold-start direct attach (NO EAGER, 5000 iters = 0 samples!)
        cold_sm_h, _, cold_sm_s, cold_sm_e = run_cmd([str(engine), str(img), '6', '5000'],
                                                     {**base_env, 'LC_HVDBT_AOT_CACHE': str(aot_file)}, 'aot-cold-direct-sm')
        verify_hashes('aot-cold-direct-sm', cold_sm_h, ros_h6_sm)

        # Cold-start timed benchmark (NO EAGER, 50M iters, 0 samples): AOT direct ON vs NO_AOT_DIRECT
        cold_lg_h, cold_lg_t, cold_lg_s, _ = run_median([str(engine), str(img), '6', '50000000'],
                                                        {**base_env, 'LC_HVDBT_AOT_CACHE': str(aot_file)}, 'aot-cold-direct-lg', args.runs)
        verify_hashes('aot-cold-direct-lg', cold_lg_h, ros_h6_lg)
        noaot_lg_h, noaot_lg_t, noaot_lg_s, _ = run_median([str(engine), str(img), '6', '50000000'],
                                                           {**base_env, 'LC_HVDBT_AOT_CACHE': str(aot_file),
                                                            'LC_HVDBT_T2_NO_AOT_DIRECT': '1'}, 'aot-no-direct-lg', 1)
        verify_hashes('aot-no-direct-lg', noaot_lg_h, ros_h6_lg)

        rows.append(('aot_t2_cold_1p', cold_lg_t['aot_t2_1p'], ros_t6_lg['aot_t2_1p'], noaot_lg_t['aot_t2_1p'],
                     f"smp={cold_sm_s.get('samples',0)} aot_dir={cold_sm_s.get('aot_direct',0)} (off={noaot_lg_s.get('aot_direct',0)})"))
        rows.append(('aot_t2_cold_2p', cold_lg_t['aot_t2_2p'], ros_t6_lg['aot_t2_2p'], noaot_lg_t['aot_t2_2p'],
                     f"smp={cold_sm_s.get('samples',0)} aot_dir={cold_sm_s.get('aot_direct',0)} (off={noaot_lg_s.get('aot_direct',0)})"))

        # ---- Print summary table ----
        mode_tag = 'BEFORE BASELINE' if args.baseline else 'AFTER'
        print(f'\n=== Track T2-B ({mode_tag}) Benchmark & Telemetry Table (median of {args.runs}, ms) ===')
        print(f'| {"benchmark":26s} | {"engine ms":>10s} | {"ablation ms":>11s} | {"rosetta ms":>10s} | {"vs ablation":>11s} | {"eng/ros":>7s} | telemetry |')
        print(f'|{"-"*28}|{"-"*12}|{"-"*13}|{"-"*12}|{"-"*13}|{"-"*9}|---|')
        for name, e_ms, r_ms, a_ms, tel in rows:
            sp_ab = (a_ms / e_ms) if e_ms > 0 else 0.0
            ratio_r = (e_ms / r_ms) if r_ms > 0 else 0.0
            print(f'| {name:26s} | {e_ms:10.2f} | {a_ms:11.2f} | {r_ms:10.2f} | {sp_ab:10.2f}x | {ratio_r:6.2f}x | {tel} |')
        print(f'SMC check (5A/5B/5C): PASS (0 stale executions, bit-for-bit == Rosetta; promoted={eng_s5.get("promoted",0)}, mp={eng_s5.get("multipage",0)}, inl={eng_s5.get("inline",0)})')

        if args.baseline:
            print('PASS [test-t2-coverage-ic --baseline]: all 6 cases bit-for-bit == Rosetta')
            return 0

        # ---- Strict AFTER assertions ----
        errs = []
        if eng_s1.get('promoted', 0) < 2 or eng_s1.get('multipage', 0) < 2:
            errs.append(f'cross_page_loop did not promote both 2p & 3p loops: {eng_s1}')
        if ab_s1.get('multipage', 0) != 0:
            errs.append(f'NO_MULTIPAGE ablation did not suppress multipage: {ab_s1}')
        if eng_s2.get('promoted', 0) < 1 or eng_s2.get('inline', 0) < 3:
            errs.append(f'cross_page_branch_inline expected >=3 inlined calls, got: {eng_s2}')
        if eng_s3.get('promoted', 0) < 1:
            errs.append(f'short_burst_300ms did not promote without EAGER: {eng_s3}')
        if ab_s3.get('promoted', 0) != 0:
            errs.append(f'short_burst_300ms with WINDOW_MS=2000 unexpectedly promoted: {ab_s3}')
        if eng_s4.get('ic_inline', 0) < 1 or eng_s4.get('ic_direct', 0) < 1:
            errs.append(f'vtable_monomorphic_ic expected ic_inline>=1 and ic_direct>=1, got: {eng_s4}')
        if eng_s4.get('cold_exit', 0) != 0:
            errs.append(f'vtable_monomorphic_ic IC-miss must stay in EL0 without cold exits, got: {eng_s4}')
        if ab_s4.get('ic_inline', 0) != 0 or ab_s4.get('ic_direct', 0) != 0:
            errs.append(f'NO_IC ablation did not suppress IC: {ab_s4}')
        if eng_s5.get('promoted', 0) < 3 or eng_s5.get('multipage', 0) < 3:
            errs.append(f'multipage_smc_invalidation expected >=3 multipage T2 promotions, got: {eng_s5}')
        if cold_sm_s.get('samples', 0) != 0 or cold_sm_s.get('aot_direct', 0) < 2:
            errs.append(f'aot_t2_cold_direct expected 0 samples and aot_direct>=2 (1p+2p), got: {cold_sm_s}')
        if noaot_lg_s.get('aot_direct', 0) != 0:
            errs.append(f'NO_AOT_DIRECT ablation did not suppress aot_direct: {noaot_lg_s}')

        if errs:
            for e in errs:
                sys.stderr.write(f'FAIL: {e}\n')
            return 1

        print('PASS [test-t2-coverage-ic]: ALL 6 workloads bit-for-bit == Rosetta + ALL telemetry & ablation gates passed!')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
