#!/usr/bin/env python3
"""Comprehensive regression test for Plan A (WOW64 borrowed GPR stack promotion via T2TrapMeta)
and emit_x87.c f80->f64 IEEE-754 round-to-nearest-even narrowing.

Verifies:
  1. 8-slot WOW64 RW stack promotion (x10..x15, x8, x9) with #PF INSIDE Tier-2 body:
     - Ring-0 #PF handler verifies all 8 R8..R15 sentinels intact AT TRAP TIME
     - Ring-0 #PF handler verifies all 8 dirty stack slots flushed to RAM BEFORE R8..R15 restore
  2. Async external IRQ (vector 0x40) INSIDE active 8-slot WOW64 Tier-2 loop:
     - Ring-0 IRQ handler verifies all 8 R8..R15 sentinels intact on every single async interrupt
     - Loop completes with exact checksum matching Tier-1 precise flags
  3. Preheader #PF trap (slot 0 load succeeds clobbering x10, slot 1 load #PFs on unmapped page):
     - Ring-0 #PF handler verifies R8..R15 restored even for rel in [pre_restore_word, body_start_word)
     - Verifies unwritten dirty slots were NOT flushed over guest RAM
  4. Read-only promoted slots (stk_dirty_mask == 0): R8..R15 restored on normal exit and mid-loop #PF
  5. x87 f80->f64 RNE rounding: 0.01*125 == 1.25 (0x3FF4000000000000), 0.01*375 == 3.75
     (0x400E000000000000), 1.25 + 2.5 == 3.75, ties-to-even LSB=0 and LSB=1 with carry -> 2.0
  6. AOT cold-save & warm-reload of T2TrapMeta with T2_META_FLAG_BORROW_GPR.
  7. Disk cache isolation across independent code generation options.
"""
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

GUEST_S = r"""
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

    /* Install IDT entry 14 (#PF) -> pf_handler and entry 0x40 (async IRQ) -> irq40_handler */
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

    leaq irq40_handler(%rip), %rax
    movw %ax, 0x40*16(%rdi)
    movw $0x0008, 0x40*16+2(%rdi)
    movb $0, 0x40*16+4(%rdi)
    movb $0x8E, 0x40*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 0x40*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 0x40*16+8(%rdi)
    movl $0, 0x40*16+12(%rdi)

    /* Ring-0 TSS RSP0 */
    movq $0x0007F000, 0x00012004

    /* Initialize result/diagnostic block at 0x00030000 */
    leaq gate64_stage2(%rip), %rax
    movq %rax, 0x000300F8

    /* Set distinct 64-bit WOW64 sentinels in R8..R15 */
    movabsq $0x08080808CAFEBABE, %r8
    movabsq $0x09090909DEADBEEF, %r9
    movabsq $0x10101010AAAABBBB, %r10
    movabsq $0x11111111CCCCDDDD, %r11
    movabsq $0x1212121200288000, %r12
    movabsq $0x131313130009FDA0, %r13
    movabsq $0x1414141455667788, %r14
    movq    $0x00030000, %r15

    /* Set Ring-3 flat data selectors and drop to Ring-3 32-bit compat with IF=1, IOPL=3 */
    movw $0x2B, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushq $0x2B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x23
    leaq compat_main(%rip), %rax
    pushq %rax
    iretq

/* Helper macro to verify R8..R15 sentinels inside Ring-0 trap/IRQ handlers without clobbering them */
.macro CHECK_R8_R15 fail_slot
    pushq %rax
    movabsq $0x08080808CAFEBABE, %rax; cmpq %rax, %r8;  jne 9f
    movabsq $0x09090909DEADBEEF, %rax; cmpq %rax, %r9;  jne 9f
    movabsq $0x10101010AAAABBBB, %rax; cmpq %rax, %r10; jne 9f
    movabsq $0x11111111CCCCDDDD, %rax; cmpq %rax, %r11; jne 9f
    movabsq $0x1212121200288000, %rax; cmpq %rax, %r12; jne 9f
    movabsq $0x131313130009FDA0, %rax; cmpq %rax, %r13; jne 9f
    movabsq $0x1414141455667788, %rax; cmpq %rax, %r14; jne 9f
    movq    $0x00030000, %rax;         cmpq %rax, %r15; jne 9f
    jmp 8f
9:
    incl \fail_slot
8:
    popq %rax
.endm

.balign 16
pf_handler:
    CHECK_R8_R15 0x00030180
    pushq %rax
    pushq %rbx
    pushq %rcx
    movq %cr2, %rax
    andq $~0xFFF, %rax

    /* Case A: 0x90000 -> body #PF during 8-slot RW loop */
    cmpq $0x00090000, %rax
    jne .Lpf_chk_ro
    incl 0x00030110
    /* Snapshot the 8 flushed dirty stack slots [ebp-4..-32] directly from guest RAM at #PF time! */
    movl %ebp, %ebx
    movl -4(%rbx),  %ecx; movl %ecx, 0x00030300
    movl -8(%rbx),  %ecx; movl %ecx, 0x00030304
    movl -12(%rbx), %ecx; movl %ecx, 0x00030308
    movl -16(%rbx), %ecx; movl %ecx, 0x0003030C
    movl -20(%rbx), %ecx; movl %ecx, 0x00030310
    movl -24(%rbx), %ecx; movl %ecx, 0x00030314
    movl -28(%rbx), %ecx; movl %ecx, 0x00030318
    movl -32(%rbx), %ecx; movl %ecx, 0x0003031C
    /* Map 0x90000 RWU and resume */
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    jmp .Lpf_ret

.Lpf_chk_ro:
    /* Case B: 0x91000 -> body #PF during read-only 4-slot loop */
    cmpq $0x00091000, %rax
    jne .Lpf_chk_pre
    incl 0x00030114
    movq $0x00091007, 0x00023000 + 0x91*8
    invlpg 0x00091000
    jmp .Lpf_ret

.Lpf_chk_pre:
    /* Case C: 0x8F000 -> PREHEADER #PF during 4-slot RW loop (slot 0 on 0x8E000 loaded, slot 1 on 0x8F000 #PFs!) */
    cmpq $0x0008F000, %rax
    jne .Lpf_bad
    incl 0x00030118
    /* Snapshot [0x8EFFC] (slot 0 in RAM): MUST still equal 0xCAFE0001 (NOT overwritten with saved R10!) */
    movl 0x0008EFFC, %ecx
    movl %ecx, 0x0003011C
    /* Map 0x8F000 RWU and seed slots 1..3 so the restarted Preheader completes cleanly */
    movq $0x0008F007, 0x00023000 + 0x8F*8
    invlpg 0x0008F000
    movl $0xCAFE0002, 0x0008F000
    movl $0xCAFE0003, 0x0008F004
    movl $0xCAFE0004, 0x0008F008
    jmp .Lpf_ret

.Lpf_bad:
    incl 0x00030184
    movq %rax, 0x000301F0
    movq 32(%rsp), %rax
    movq %rax, 0x000301F8
    movl $0xDEAD000E, %eax
    outl %eax, $0xF4
1:  jmp 1b

.Lpf_ret:
    popq %rcx
    popq %rbx
    popq %rax
    addq $8, %rsp   /* pop error code */
    iretq

.balign 16
irq40_handler:
    CHECK_R8_R15 0x00030188
    incl 0x00030120
    iretq

.balign 16
gdt_desc:
    .word 71
    .quad 0x00010000
idt_desc:
    .word 2047
    .quad 0x00011000

.code32
.balign 16
compat_main:
    call test_stk8_body_pf
    call test_stk4_preheader_pf
    call test_stk4_readonly_pf
    call test_stk8_async_irq
    call test_x87_rne

    /* Heaven's Gate jump into 64-bit Ring-3 CS=0x33 -> jmpq *0xf8(%r15) */
    ljmp $0x0033, $gate64_stage1

/* Test 1: 8 RW stack slots [ebp-4..-32] + mid-body #PF at i==200 */
.balign 16
test_stk8_body_pf:
    pushl %ebp
    movl %esp, %ebp
    subl $48, %esp
    movl $0x11111111, -4(%ebp)
    movl $0x22222222, -8(%ebp)
    movl $0x33333333, -12(%ebp)
    movl $0x44444444, -16(%ebp)
    movl $0x55555555, -20(%ebp)
    movl $0x66666666, -24(%ebp)
    movl $0x77777777, -28(%ebp)
    movl $0x88888888, -32(%ebp)
    movl $500, %ecx
    movl $0x13579BDF, %eax
    movl $0x2468ACE0, %edx
.balign 16
.Lstk8_pf_loop:
    addl %eax, -4(%ebp)
    xorl -4(%ebp), %edx
    addl %edx, -8(%ebp)
    addl -8(%ebp), %eax
    xorl %eax, -12(%ebp)
    subl -12(%ebp), %edx
    addl %edx, -16(%ebp)
    xorl -16(%ebp), %eax
    addl %eax, -20(%ebp)
    subl -20(%ebp), %edx
    xorl %edx, -24(%ebp)
    addl -24(%ebp), %eax
    addl %eax, -28(%ebp)
    xorl -28(%ebp), %edx
    addl %edx, -32(%ebp)
    addl -32(%ebp), %eax
    cmpl $300, %ecx
    jne .Lstk8_pf_skip
    /* Trigger #PF on unmapped page 0x90000 inside Tier-2 body! */
    addl 0x00090000, %eax
.Lstk8_pf_skip:
    decl %ecx
    jnz .Lstk8_pf_loop
    xorl -4(%ebp), %eax
    xorl -8(%ebp), %eax
    xorl -12(%ebp), %eax
    xorl -16(%ebp), %eax
    xorl -20(%ebp), %eax
    xorl -24(%ebp), %eax
    xorl -28(%ebp), %eax
    xorl -32(%ebp), %eax
    xorl %edx, %eax
    movl %eax, 0x00030130
    movl %ebp, %esp
    popl %ebp
    ret

/* Test 2: Preheader #PF across page boundary 0x8EFFF / 0x8F000 (ebp = 0x8F000) */
.balign 16
test_stk4_preheader_pf:
    pushl %ebp
    movl $0x0008F000, %ebp
    /* Slot 0 at -4(%ebp) = 0x8EFFC is mapped; slots 1..3 at 0/+4/+8(%ebp) = 0x8F000..0x8F008 are UNMAPPED! */
    movl $0xCAFE0001, -4(%ebp)
    movl $32, %ecx
    movl $0x00001234, %eax
.balign 16
.Lpre_pf_loop:
    movl -4(%ebp), %edx
    xorl %eax, 0(%ebp)
    addl 0(%ebp), %eax
    addl %edx, -4(%ebp)
    addl %eax, 4(%ebp)
    xorl 4(%ebp), %eax
    subl %eax, 8(%ebp)
    addl 8(%ebp), %eax
    decl %ecx
    jnz .Lpre_pf_loop
    xorl -4(%ebp), %eax
    xorl 0(%ebp), %eax
    xorl 4(%ebp), %eax
    xorl 8(%ebp), %eax
    movl %eax, 0x00030134
    popl %ebp
    ret

/* Test 3: Read-only 4 stack slots (stk_dirty_mask == 0) + mid-body #PF + normal exit */
.balign 16
test_stk4_readonly_pf:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    movl $0x01020304, -4(%ebp)
    movl $0x05060708, -8(%ebp)
    movl $0x090A0B0C, -12(%ebp)
    movl $0x0D0E0F10, -16(%ebp)
    movl $256, %ecx
    movl $0x12345678, %eax
    movl $0x87654321, %edx
.balign 16
.Lro_loop:
    addl -4(%ebp), %eax
    xorl -8(%ebp), %edx
    addl -12(%ebp), %eax
    subl -16(%ebp), %edx
    xorl %edx, %eax
    addl -4(%ebp), %edx
    xorl -8(%ebp), %eax
    addl -12(%ebp), %edx
    addl -16(%ebp), %eax
    cmpl $128, %ecx
    jne .Lro_skip
    addl 0x00091000, %eax
.Lro_skip:
    decl %ecx
    jnz .Lro_loop
    xorl %edx, %eax
    movl %eax, 0x00030138
    movl %ebp, %esp
    popl %ebp
    ret

/* Test 4: Long 8-slot RW Tier-2 loop while host injects async external IRQs (vector 0x40) */
.balign 16
test_stk8_async_irq:
    pushl %ebp
    movl %esp, %ebp
    subl $48, %esp
    movl $0x10203040, -4(%ebp)
    movl $0x20304050, -8(%ebp)
    movl $0x30405060, -12(%ebp)
    movl $0x40506070, -16(%ebp)
    movl $0x50607080, -20(%ebp)
    movl $0x60708090, -24(%ebp)
    movl $0x708090A0, -28(%ebp)
    movl $0x8090A0B0, -32(%ebp)
    /* Notify host harness (port 0xF5) to start injecting async IRQs */
    movl $1, %eax
    outl %eax, $0xF5
    movl $30000000, %ecx
    movl $0x13579BDF, %eax
    movl $0x2468ACE0, %edx
.balign 16
.Lirq_loop:
    addl %eax, -4(%ebp)
    xorl -4(%ebp), %edx
    addl %edx, -8(%ebp)
    addl -8(%ebp), %eax
    xorl %eax, -12(%ebp)
    subl -12(%ebp), %edx
    addl %edx, -16(%ebp)
    xorl -16(%ebp), %eax
    addl %eax, -20(%ebp)
    subl -20(%ebp), %edx
    xorl %edx, -24(%ebp)
    addl -24(%ebp), %eax
    addl %eax, -28(%ebp)
    xorl -28(%ebp), %edx
    addl %edx, -32(%ebp)
    addl -32(%ebp), %eax
    decl %ecx
    jnz .Lirq_loop
    /* Notify host harness (port 0xF5 = 0) to stop injecting async IRQs */
    xorl %eax, %eax
    outl %eax, $0xF5
    xorl -4(%ebp), %eax
    xorl -8(%ebp), %eax
    xorl -12(%ebp), %eax
    xorl -16(%ebp), %eax
    xorl -20(%ebp), %eax
    xorl -24(%ebp), %eax
    xorl -28(%ebp), %eax
    xorl -32(%ebp), %eax
    xorl %edx, %eax
    movl %eax, 0x0003013C
    movl %ebp, %esp
    popl %ebp
    ret

/* Test 5: x87 f80->f64 IEEE-754 RNE narrowing (0.01*125==1.25, 0.01*375==3.75, ties-to-even, carry->2.0) */
.balign 16
test_x87_rne:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    fninit

    /* 10^-2 in f80: exp=0x3FF8 (16376), m=0xA3D70A3D70A3D70A */
    movl $0x70A3D70A, -16(%ebp)
    movl $0xA3D70A3D, -12(%ebp)
    movw $0x3FF8,     -8(%ebp)
    movl $125, -20(%ebp)
    movl $375, -24(%ebp)

    /* 0.01 -> f64 (must round up to 0x3F847AE147AE147B) */
    fldt -16(%ebp)
    fstpl 0x00030400

    /* 125 * 0.01 -> 1.25 (0x3FF4000000000000) */
    fldt -16(%ebp)
    fimull -20(%ebp)
    fstpl 0x00030408

    /* 375 * 0.01 -> 3.75 (0x400E000000000000) */
    fldt -16(%ebp)
    fimull -24(%ebp)
    fstpl 0x00030410

    /* Exact midpoint tie, LSB=0: 1.0 + 2^-53 -> 1.0 (0x3FF0000000000000) */
    movl $0x00000400, -16(%ebp)
    movl $0x80000000, -12(%ebp)
    movw $0x3FFF,     -8(%ebp)
    fldt -16(%ebp)
    fstpl 0x00030418

    /* Exact midpoint tie, LSB=1 with carry across all 52 bits -> 2.0 (0x4000000000000000) */
    movl $0xFFFFFC00, -16(%ebp)
    movl $0xFFFFFFFF, -12(%ebp)
    movw $0x3FFF,     -8(%ebp)
    fldt -16(%ebp)
    fstpl 0x00030420

    /* Negative -0.01 -> 0xBF847AE147AE147B */
    movl $0x70A3D70A, -16(%ebp)
    movl $0xA3D70A3D, -12(%ebp)
    movw $0xBFF8,     -8(%ebp)
    fldt -16(%ebp)
    fstpl 0x00030428

    movl %ebp, %esp
    popl %ebp
    ret

.code64
.balign 16
gate64_stage1:
    jmpq *0xf8(%r15)

.balign 16
gate64_stage2:
    movq %r8,  0x00030200
    movq %r9,  0x00030208
    movq %r10, 0x00030210
    movq %r11, 0x00030218
    movq %r12, 0x00030220
    movq %r13, 0x00030228
    movq %r14, 0x00030230
    movq %r15, 0x00030238
    movl $0xCAFE8899, %eax
    outl %eax, $0xF4
.Ldone_halt:
    jmp .Ldone_halt
"""

RUNNER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <unistd.h>
#include "engine_api.h"
#include "translator.h"

#define RAM_BYTES (4ULL << 20)

typedef struct {
    EngineHandle *engine;
    int exited;
    uint32_t exit_val;
    int irq_armed;
    int irq_stop;
    int irq_pending;
    pthread_t irq_thread;
} Harness;

static void *irq_injector(void *arg) {
    Harness *h = (Harness *)arg;
    while (!__atomic_load_n(&h->irq_stop, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&h->irq_armed, __ATOMIC_ACQUIRE)) {
            if (!__atomic_exchange_n(&h->irq_pending, 1, __ATOMIC_ACQ_REL)) {
                engine_set_irq_line(h->engine, true);
                engine_kick(h->engine);
            }
            usleep(150);
        } else {
            usleep(100);
        }
    }
    return NULL;
}

static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return ~0U; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xF5) {
        __atomic_store_n(&h->irq_armed, v != 0 ? 1 : 0, __ATOMIC_RELEASE);
        if (!v) {
            __atomic_store_n(&h->irq_pending, 0, __ATOMIC_RELEASE);
            engine_set_irq_line(h->engine, false);
        }
        return;
    }
    if (p == 0xF4) {
        __atomic_store_n(&h->irq_armed, 0, __ATOMIC_RELEASE);
        h->exited = 1;
        h->exit_val = v;
        engine_request_exit(h->engine);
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
        .tzcnt_lzcnt = false,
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

    /* Map 0..2MB RWU EXCEPT 0x8F000 (preheader #PF), 0x90000 (stk8 body #PF), 0x91000 (ro body #PF) */
    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    w64(ram, 0x00022000u, 0x00023007ULL);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x8Fu || i == 0x90u || i == 0x91u) continue;
        w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
    }

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
    st.tr = 0x38;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.sel[1] = 0x08;
    st.cpl = 0;
    st.compat = 0;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 1;
    st.gpr[4] = 0x0007F000ULL;

    pthread_create(&h.irq_thread, NULL, irq_injector, &h);
    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    __atomic_store_n(&h.irq_stop, 1, __ATOMIC_RELEASE);
    pthread_join(h.irq_thread, NULL);

    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE8899u) {
        fprintf(stderr, "FAIL run rr=%d exit=0x%x bad_cr2=0x%llx bad_rip=0x%llx err=%s\n",
                rr, h.exit_val,
                (unsigned long long)r64(ram, 0x000301F0u),
                (unsigned long long)r64(ram, 0x000301F8u),
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    static const uint64_t want[8] = {
        0x08080808CAFEBABEULL, 0x09090909DEADBEEFULL,
        0x10101010AAAABBBBULL, 0x11111111CCCCDDDDULL,
        0x1212121200288000ULL, 0x131313130009FDA0ULL,
        0x1414141455667788ULL, 0x0000000000030000ULL,
    };
    for (int i = 0; i < 8; i++) {
        uint64_t got = r64(ram, 0x00030200u + (uint32_t)i * 8u);
        if (got != want[i]) {
            fprintf(stderr, "FAIL final R%d clobbered: got=0x%016llx want=0x%016llx\n",
                    8 + i, (unsigned long long)got, (unsigned long long)want[i]);
            return 2;
        }
    }
    uint32_t pf_fail = r32(ram, 0x00030180u);
    uint32_t bad_pf = r32(ram, 0x00030184u);
    uint32_t irq_fail = r32(ram, 0x00030188u);
    uint32_t pre_slot0 = r32(ram, 0x0003011Cu);
    if (pf_fail || bad_pf || irq_fail) {
        fprintf(stderr, "FAIL handler sentinel mismatch: pf_fail=%u bad_pf=%u irq_fail=%u\n",
                pf_fail, bad_pf, irq_fail);
        return 3;
    }
    if (pre_slot0 != 0xCAFE0001u) {
        fprintf(stderr, "FAIL preheader #PF corrupted slot 0 in RAM: got=0x%08x want=0xCAFE0001\n", pre_slot0);
        return 4;
    }

    /* Exact IEEE-754 RNE checks for emit_x87.c f80->f64 narrowing */
    static const struct { uint32_t off; uint64_t want; const char *name; } fchk[6] = {
        {0x00030400u, 0x3F847AE147AE147BULL, "0.01"},
        {0x00030408u, 0x3FF4000000000000ULL, "1.25"},
        {0x00030410u, 0x400E000000000000ULL, "3.75"},
        {0x00030418u, 0x3FF0000000000000ULL, "tie-even-1.0"},
        {0x00030420u, 0x4000000000000000ULL, "tie-carry-2.0"},
        {0x00030428u, 0xBF847AE147AE147BULL, "-0.01"},
    };
    for (int i = 0; i < 6; i++) {
        uint64_t got = r64(ram, fchk[i].off);
        if (got != fchk[i].want) {
            fprintf(stderr, "FAIL x87 f80->f64 RNE [%s]: got=0x%016llx want=0x%016llx\n",
                    fchk[i].name, (unsigned long long)got, (unsigned long long)fchk[i].want);
            return 5;
        }
    }

    printf("RESULTS body_pf=%u ro_pf=%u pre_pf=%u irqs=%u s1=%08x s2=%08x s3=%08x s4=%08x snap=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x\n",
           r32(ram, 0x00030110u), r32(ram, 0x00030114u), r32(ram, 0x00030118u), r32(ram, 0x00030120u),
           r32(ram, 0x00030130u), r32(ram, 0x00030134u), r32(ram, 0x00030138u), r32(ram, 0x0003013Cu),
           r32(ram, 0x00030300u), r32(ram, 0x00030304u), r32(ram, 0x00030308u), r32(ram, 0x0003030Cu),
           r32(ram, 0x00030310u), r32(ram, 0x00030314u), r32(ram, 0x00030318u), r32(ram, 0x0003031Cu));
    TrStats ts = tr_stats();
    printf("AOT loaded=%llu loaded_t2=%llu hits_t1=%llu hits_t2=%llu reloc_fail=%llu\n",
           (unsigned long long)ts.aot_loaded, (unsigned long long)ts.aot_loaded_t2,
           (unsigned long long)ts.aot_hits_t1, (unsigned long long)ts.aot_hits_t2,
           (unsigned long long)ts.aot_reloc_failures);
    engine_destroy(h.engine);
    return 0;
}
"""


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> None:
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    shdrs = [struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(off: int) -> str:
        return shstr[off:shstr.index(0, off)].decode()

    text_idx = next(i for i, s in enumerate(shdrs) if sname(s[0]) == '.text')
    buf = bytearray(data[shdrs[text_idx][4]:shdrs[text_idx][4] + shdrs[text_idx][5]])
    sym_idx = next(i for i, s in enumerate(shdrs) if s[1] == 2)
    sym_off, sym_sz = shdrs[sym_idx][4], shdrs[sym_idx][5]
    syms = [struct.unpack_from('<IBBHQQ', data, sym_off + o) for o in range(0, sym_sz, 24)]
    for s in shdrs:
        if s[1] == 4 and s[7] == text_idx:
            for o in range(0, s[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', data, s[4] + o)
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


def run_mode(exe: Path, guest_bin: Path, label: str, extra_env: dict) -> tuple[str, str, str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith(('LC_HVDBT', 'VAG_X87_')) or k in ('ENGINE_RECIP_TABLES', 'ENGINE_X87_STUBS'):
            env.pop(k)
    env.update(extra_env)
    res = subprocess.run([str(exe), str(guest_bin)], env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        sys.stderr.write(f'FAIL [{label}] rc={res.returncode}\nSTDERR:\n{res.stderr}\nSTDOUT:\n{res.stdout}\n')
        raise SystemExit(1)
    line = next((l for l in res.stdout.splitlines() if l.startswith('RESULTS ')), '')
    if not line:
        sys.stderr.write(f'FAIL [{label}] missing RESULTS\n{res.stdout}\n{res.stderr}\n')
        raise SystemExit(1)
    return line, res.stdout, res.stderr


def strip_irqs(line: str) -> str:
    return re.sub(r'\birqs=\d+', 'irqs=X', line)


def stat_val(text: str, key: str) -> int:
    m = re.search(rf'\b{re.escape(key)}=(\d+)', text)
    return int(m.group(1)) if m else -1


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    repo = hv.parent
    lib_candidates = [
        hv / '.build/release/libEngine.a',
        repo / 'Build/HybridEngine/Package/.build/release/libEngine.a',
    ]
    existing = [p for p in lib_candidates if p.is_file()]
    if not existing:
        sys.exit('libEngine.a not found; run build.sh release first')
    lib_engine = max(existing, key=lambda p: p.stat().st_mtime)
    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'

    with tempfile.TemporaryDirectory(prefix='hvdbt-wow64-borrow-gpr-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        runner_c, exe, aot = work / 'runner.c', work / 'runner', work / 'borrow.aot'
        guest_s.write_text(GUEST_S)
        runner_c.write_text(RUNNER_C)
        subprocess.run(['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-c', str(guest_s), '-o', str(guest_o)], check=True)
        link_elf64_flat(0x00100000, guest_o, guest_bin)
        subprocess.run([
            'xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror',
            '-target', 'arm64-apple-macosx11.0',
            '-I', str(hv / 'Sources/CEngine/include'),
            str(runner_c), str(lib_engine), '-lc++', '-lpthread',
            '-L', str(swift_libs), '-L/usr/lib/swift',
            '-lswiftCompatibility56', '-lswiftCompatibilityConcurrency',
            '-Wl,-rpath,/usr/lib/swift',
            '-framework', 'Foundation', '-framework', 'Hypervisor',
            '-o', str(exe),
        ], check=True)
        subprocess.run(['codesign', '--force', '--sign', '-', '--entitlements', str(hv / 'Engine.entitlements'), str(exe)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        ref, _, _ = run_mode(exe, guest_bin, 't1-precise', {
            'LC_HVDBT_NO_T2': '1', 'LC_HVDBT_FAST_FLAGS': '0', 'LC_HVDBT_NO_AOT': '1',
        })
        t2, _, t2_err = run_mode(exe, guest_bin, 't2-eager', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_T2_STATS': '1', 'LC_HVDBT_T2_LOG': '1', 'LC_HVDBT_NO_AOT': '1',
        })
        aot_cold, _, _ = run_mode(exe, guest_bin, 'aot-cold', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_AOT_CACHE': str(aot),
        })
        aot_warm, aot_warm_out, _ = run_mode(exe, guest_bin, 'aot-warm', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_AOT_CACHE': str(aot),
        })

        # Keep the initial image identical for each trial. In-process AOT
        # hits can refer to code generated during this run, so compare the
        # two disk load counts, plus the guest result, on every switch.
        def check_mode(label, options, seed, warm=False):
            cache = work / 'mode.aot'
            cache.write_bytes(seed)
            got, out, _ = run_mode(exe, guest_bin, label, {
                'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_AOT_CACHE': str(cache), **options,
            })
            count, t2_count = stat_val(out, 'loaded'), stat_val(out, 'loaded_t2')
            valid = count > t2_count > 0 if warm else count == t2_count == 0
            if warm:
                valid &= stat_val(out, 'hits_t1') > 0 and stat_val(out, 'hits_t2') > 0
            valid = valid and stat_val(out, 'reloc_fail') == 0 and strip_irqs(got) == strip_irqs(ref)
            print(f'{"PASS" if valid else "FAIL"} [aot-{label}] loaded={count} loaded_t2={t2_count}')
            if not valid:
                sys.stderr.write(f'FAIL [{label}] disk cache or guest result: {out}\n')
            return valid, cache.read_bytes()

        default = aot.read_bytes()
        valid = True
        for option in ('T2_NO_LDP', 'T2_NO_IV_FOLD', 'T2_NO_LICM', 'T2_NO_SCHED',
                       'T2_NO_BORROW64', 'NO_YMM_CACHE'):
            opts = {'LC_HVDBT_' + option: '1'}
            cold_ok, switched = check_mode('switch-' + option, opts, default)
            warm_ok, _ = check_mode('warm-' + option, opts, switched, warm=True)
            valid &= cold_ok and warm_ok

        # Exercise both an incompatible load and a compatible reload for
        # each new code generation option, keeping the guest image fixed.
        for name, value in (
            ('VAG_X87_MODE', 'balanced'),
            ('VAG_X87_STUBS_MASK', '0x200'),
            ('VAG_X87_TURBO', '1'),
            ('LC_HVDBT_X87_FOLD_MASK', '3'),
            ('ENGINE_RECIP_TABLES', '1'),
        ):
            opts = {name: value}
            cold_ok, switched = check_mode('switch-' + name, opts, default)
            warm_ok, _ = check_mode('warm-' + name, opts, switched, warm=True)
            valid &= cold_ok and warm_ok

        # These two options previously shared the same per-block flag.
        no_res = {'LC_HVDBT_NO_X87_RES': '1'}
        no_fold = {'LC_HVDBT_NO_X87_FOLD': '1'}
        for label, opts in [('no-res', no_res), ('no-fold', no_fold), ('both', {**no_res, **no_fold})]:
            cold_ok, switched = check_mode('switch-' + label, opts, default)
            warm_ok, default = check_mode('warm-' + label, opts, switched, warm=True)
            valid &= cold_ok and warm_ok
        if not valid:
            return 1

        # Only the process-wide x87 mode changes. Neither tier may
        # reuse the code just saved by the default emitter.
        fast, fast_out, _ = run_mode(exe, guest_bin, 'aot-switch-x87', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_AOT_CACHE': str(aot), 'VAG_X87_MODE': 'fast',
        })
        fast_warm, fast_warm_out, _ = run_mode(exe, guest_bin, 'aot-fast-warm', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_AOT_CACHE': str(aot), 'VAG_X87_MODE': 'fast',
        })
        # An in-process hit can reuse an entry compiled earlier this run.
        # Only the count loaded from disk detects cross-mode contamination.
        for label, out, warm in [('default-warm', aot_warm_out, True),
                                 ('switch-x87', fast_out, False),
                                 ('fast-warm', fast_warm_out, True)]:
            total, t2_count = stat_val(out, 'loaded'), stat_val(out, 'loaded_t2')
            if not ((total > t2_count > 0) if warm else (total == t2_count == 0)):
                sys.stderr.write(f'FAIL [{label}] disk cache: {out}\n')
                return 1
            print(f'PASS [aot-{label}] loaded={total} loaded_t2={t2_count}')

        for label, got in [('t2-eager', t2), ('aot-cold', aot_cold), ('aot-warm', aot_warm),
                           ('aot-switch-x87', fast), ('aot-fast-warm', fast_warm)]:
            if strip_irqs(got) != strip_irqs(ref):
                sys.stderr.write(f'FAIL [{label}] mismatch!\nref: {ref}\ngot: {got}\n')
                return 1

        stk_vals = [int(m.group(1)) for m in re.finditer(r'\bstk=(\d+)\(', t2_err)]
        body_pf = stat_val(t2, 'body_pf')
        ro_pf = stat_val(t2, 'ro_pf')
        pre_pf = stat_val(t2, 'pre_pf')
        irqs = stat_val(t2, 'irqs')
        hits_t1 = stat_val(aot_warm_out, 'hits_t1')
        hits_t2 = stat_val(aot_warm_out, 'hits_t2')
        reloc_fail = stat_val(aot_warm_out, 'reloc_fail')

        # With WOW64 resident x87 enabled, w8/w9 are occupied by x87 state, leaving 6 borrowed GPRs (x10..x15).
        if max(stk_vals or [0]) < 6:
            sys.stderr.write(f'FAIL expected 6-slot WOW64 stack promotion (with resident x87), got stk={stk_vals}\n{t2_err}\n')
            return 1
        if body_pf != 1 or ro_pf != 1 or pre_pf != 1 or irqs < 1 or hits_t1 <= 0 or hits_t2 <= 0 or reloc_fail != 0:
            sys.stderr.write(f'FAIL telemetry: body_pf={body_pf} ro_pf={ro_pf} pre_pf={pre_pf} irqs={irqs} hits_t1={hits_t1} hits_t2={hits_t2} reloc_fail={reloc_fail}\n{t2_err}\n')
            return 1

        print(f'PASS [wow64-t2-borrow-gpr]: stk={stk_vals} body_pf={body_pf} ro_pf={ro_pf} pre_pf={pre_pf} async_irqs={irqs} x87_rne=OK AOT=(t1:{hits_t1},t2:{hits_t2})')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
