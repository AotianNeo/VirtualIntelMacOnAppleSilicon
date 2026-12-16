#!/usr/bin/env python3
"""Gate 2 Adversarial Regression Suite (Shard 1: Tier-3 / Tier-2 / AOT Epoch).

Probes R3 architectural invariants, AOT epoch integrity, and boundary/differential
edge cases against Tier-1 reference:
  1. R3 static invariants (0 PC-literal LDR, 0 sret/[x8], pure-int v24..v31 isolation).
  2. AOT epoch integrity & stale ABI seed rejection.
  3. T3 guarded_mem_ok (#PF on unprobed conditional pointer inside fn_start: 3a1, 3a2).
  4. T3 page-aligned Chunk >= 2 #PF at probe_word (3b) and inline_straddle straddle_lbl (3c).
  5. T3 VEX128->SSE->AVX2 entry live-in XMM preservation (3f) & untaken VEX128/vzeroupper (3d, 3g).
  6. T2 polymorphic OP_CALLI + cross-page SMC target invalidation (4a).
  7. T2 Legacy32 Pass 3B t2_emit_stk_alias_chk + iv_fold_active u_iv_fix preservation (4b).
  8. Tier-3 long register loops resume across multiple exits in x64 and Legacy32.
"""
from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HYBRID = ROOT / "Source" / "HybridHypervisor"
TIER3_OPT = HYBRID / "Tier3LLVM" / "hvdbt-tier3-opt"
T3_LIFT = HYBRID / ".build" / "tier3" / "t3_lift"
T3_INJECT = HYBRID / ".build" / "tier3" / "t3_aot_inject"
LIB_ENGINE = ROOT / "Source" / "Build" / "HybridEngine" / "Package" / ".build" / "release" / "libEngine.a"
LD_LLD = os.environ.get("LLD") or "/opt/homebrew/bin/ld.lld"
LLVM_OBJCOPY = "/opt/homebrew/opt/llvm/bin/llvm-objcopy"
LLVM_OBJDUMP = "/opt/homebrew/opt/llvm/bin/llvm-objdump"
sys.path.insert(0, str(HYBRID / "Tier3LLVM"))
import t3_compile  # noqa: E402


RUNNER_C = r'''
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
    if (argc < 4) return 64;
    int is_leg32 = (strcmp(argv[1], "leg32") == 0);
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
    w32(ram, 0x00030000u, (uint32_t)atoi(argv[3]));

    FILE *f = fopen(argv[2], "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x00100000u, 1, 0x00080000u, f);
    fclose(f);
    if (nr == 0) return 3;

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
        gdt[4] = make_desc(0, 0xFFFFFu, 0xFA, 0xC);
        gdt[5] = make_desc(0, 0xFFFFFu, 0xF2, 0xC);
        gdt[6] = make_desc(0, 0xFFFFFu, 0xFA, 0xA);
        gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);
        gdt[8] = 0;
        w64(ram, 0x00020000u, 0x00021007ULL);
        w64(ram, 0x00021000u, 0x00022007ULL);
        w64(ram, 0x00022000u, 0x00023007ULL);
        for (uint32_t i = 0; i < 512; i++) {
            if (i == 0x90u || i == 0x91u) continue;
            w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
        }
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
    }

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited) {
        fprintf(stderr, "ENGINE_FAIL rr=%d exited=%d exit=0x%x err=%s\n",
                rr, h.exited, h.exit_val, engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 2;
    }
    printf("EXIT=%08x PF_CNT=%u PF_CR2=%016llx PF_RIP=%016llx "
           "R0=%016llx R1=%016llx R2=%016llx "
           "Y1=%016llx%016llx%016llx%016llx Y8=%016llx%016llx%016llx%016llx\n",
           h.exit_val,
           r32(ram, 0x34020), (unsigned long long)r64(ram, 0x34028), (unsigned long long)r64(ram, 0x34040),
           (unsigned long long)r64(ram, 0x34100), (unsigned long long)r64(ram, 0x34108),
           (unsigned long long)r64(ram, 0x34110),
           (unsigned long long)r64(ram, 0x34098), (unsigned long long)r64(ram, 0x34090),
           (unsigned long long)r64(ram, 0x34088), (unsigned long long)r64(ram, 0x34080),
           (unsigned long long)r64(ram, 0x340B8), (unsigned long long)r64(ram, 0x340B0),
           (unsigned long long)r64(ram, 0x340A8), (unsigned long long)r64(ram, 0x340A0));
    engine_destroy(h.engine);
    return 0;
}
'''

T3_GUEST_S = r'''
.code64
.globl _start
_start:
    cli
    lgdt gdt_desc(%rip)
    lidt idt_desc(%rip)
    movq $0x00011000, %rdi
    leaq pf_handler(%rip), %rax
    movw %ax, 14*16(%rdi); movw $0x0008, 14*16+2(%rdi); movb $0, 14*16+4(%rdi); movb $0x8E, 14*16+5(%rdi)
    shrq $16, %rax; movw %ax, 14*16+6(%rdi); shrq $16, %rax; movl %eax, 14*16+8(%rdi); movl $0, 14*16+12(%rdi)

    movq $0x0007F000, 0x00012004
    movw $0x2B, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %fs; movw %ax, %gs
    pushq $0x2B; pushq $0x00088000; pushq $0x00003202; pushq $0x33
    leaq user_main(%rip), %rax; pushq %rax
    iretq

pf_handler:
    pushq %rax; pushq %rbx; pushq %rcx
    movq %cr2, %rax
    andq $~0xFFF, %rax
    cmpq $0x00090000, %rax
    je pf_ok
    movl $0xBAD00001, %eax; outl %eax, $0xF4
1:  hlt; jmp 1b
pf_ok:
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    incl 0x00034020
    movq %cr2, %rbx; movq %rbx, 0x00034028
    movq 32(%rsp), %rbx; movq %rbx, 0x00034040
    movq %rax, %rbx
    movl $1024, %ecx
    movl $0x3f800000, %eax
4:  movl %eax, (%rbx); addl $0x00010000, %eax; addq $4, %rbx; decl %ecx; jnz 4b
    popq %rcx; popq %rbx; popq %rax
    addq $8, %rsp
    iretq

user_main:
    movq $0x0008F000, %rdi
    movl $1024, %ecx
    movl $0x3f000000, %eax
1:  movl %eax, (%rdi); addl $0x10000, %eax; addq $4, %rdi; decl %ecx; jnz 1b
    movq $0x0008E000, %rsi
    movl $1024, %ecx
2:  movl $1, (%rsi); addq $4, %rsi; decl %ecx; jnz 2b

    movl 0x00030000, %eax
    cmpl $1, %eax; je t_3a1
    cmpl $2, %eax; je t_3a2
    cmpl $3, %eax; je t_3b
    cmpl $4, %eax; je t_3c_jmp
    cmpl $5, %eax; je t_3d
    cmpl $6, %eax; je t_3f
    cmpl $7, %eax; je t_3g
    cmpl $8, %eax; je t_slice
    movl $0xBAD00002, %eax; outl %eax, $0xF4

t_slice:
    movq $65539, %rcx
    movl $0x12345678, %eax
    movl $0x9abcdef0, %edx
    call loop_slice
    pushfq
    popq %rdx
    andl $0x8d5, %edx
    movq %rax, 0x34100
    movq %rcx, 0x34108
    movq %rdx, 0x34110
    jmp done
t_3a1:
    movq $0x0008E000, %rsi
    movq $0x0008FFE0, %rdi
    movq $16, %rcx
    movq $0x11223344, %rax
    call loop_3a1
    movq %rax, 0x34100; movq %rdi, 0x34108; movq %rcx, 0x34110
    jmp done
t_3a2:
    movq $0x00090000, %rdi
    movq $1, %rdx
    movq $4, %rcx
    movq $0x55667788, %rax
    call loop_3a2
    movq %rax, 0x34100; movq %rdi, 0x34108
    jmp done
t_3b:
    vmovups f_a(%rip), %ymm1
    vmovups f_b(%rip), %ymm2
    vmovups f_c(%rip), %ymm3
    vmovups f_a(%rip), %ymm9
    movq $0x0008FFE0, %rdi
    movq $4, %rcx
    call loop_3b
    vmovdqu %ymm1, 0x34080; vmovdqu %ymm9, 0x340A0
    jmp done
t_3c_jmp:
    vmovups f_a(%rip), %ymm1
    vmovups f_b(%rip), %ymm2
    vmovups f_a(%rip), %ymm8
    movq $0x0008FFDF, %rdi
    movq $1, %rdx
    movq $4, %rcx
    xorl %eax, %eax
    call loop_3c_jmp
    vmovdqu %ymm1, 0x34080; vmovdqu %ymm8, 0x340A0; movq %rax, 0x34100
    jmp done
t_3d:
    vmovups f_a(%rip), %ymm1
    xorl %edx, %edx
    movq $16, %rcx
    xorl %eax, %eax
    call loop_3d
    vmovdqu %ymm1, 0x34080; movq %rax, 0x34100
    jmp done
t_3f:
    vmovups f_a(%rip), %ymm1
    vmovups f_b(%rip), %ymm2
    vmovups f_c(%rip), %ymm3
    movq $16, %rcx
    call loop_3f
    vmovdqu %ymm1, 0x34080
    jmp done
t_3g:
    vmovups f_a(%rip), %ymm1
    vmovups f_b(%rip), %ymm2
    xorl %edx, %edx
    movq $16, %rcx
    xorl %eax, %eax
    call loop_3g
    vmovdqu %ymm1, 0x34080; movq %rax, 0x34100
    jmp done

done:
    vzeroupper
    movl $0xCAFE9999, %eax
    outl %eax, $0xF4
1:  hlt; jmp 1b

.balign 16
.globl loop_3a1
loop_3a1:
    cmpl $0, (%rsi)
    je 1f
    addl (%rdi), %eax
1:  addq $4, %rsi; addq $4, %rdi; decq %rcx; jnz loop_3a1; ret

.balign 16
.globl loop_3a2
loop_3a2:
    testq %rdx, %rdx
    jz 1f
    addl (%rdi), %eax
1:  addq $4, %rax; decq %rcx; jnz loop_3a2; ret

.balign 16
.globl loop_3b
loop_3b:
    vmovups (%rdi), %ymm0
    vfmadd231ps %ymm2, %ymm0, %ymm1
    vfmadd231ps %ymm3, %ymm0, %ymm9
    addq $32, %rdi; decq %rcx; jnz loop_3b; ret

.balign 16
.globl loop_3c_jmp
loop_3c_jmp:
    vmovups (%rdi), %ymm0
    testq %rdx, %rdx
    jz 1f
    vfmadd231ps %ymm2, %ymm0, %ymm8
    addl $3, %eax
    jmp 2f
1:  addl $5, %eax
2:  vaddps %ymm0, %ymm1, %ymm1
    addq $32, %rdi; decq %rcx; jnz loop_3c_jmp; ret

.balign 16
.globl loop_3d
loop_3d:
    testq %rdx, %rdx
    jz 1f
    vzeroupper
1:  addl $1, %eax; decq %rcx; jnz loop_3d; ret

.balign 16
.globl loop_3f
loop_3f:
    vaddps %xmm2, %xmm1, %xmm1
    addps %xmm3, %xmm1
    vaddps %ymm3, %ymm1, %ymm1
    decq %rcx; jnz loop_3f; ret

.balign 16
.globl loop_3g
loop_3g:
    testq %rdx, %rdx
    jz 1f
    vaddps %xmm2, %xmm1, %xmm1
1:  addl $1, %eax; decq %rcx; jnz loop_3g; ret

.balign 16
.globl loop_slice
loop_slice:
    .rept 20
    addl %edx, %eax
    xorl %edx, %eax
    .endr
    decq %rcx
    jnz loop_slice
    ret

.balign 32
f_a: .float 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
f_b: .float 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5
f_c: .float 0.25, 0.25, 0.25, 0.25, 0.25, 0.25, 0.25, 0.25
gdt_desc: .word 0x47; .quad 0x00010000
idt_desc: .word 0x7FF; .quad 0x00011000
'''

POLY_SMC_S = r'''
.code64
.text
.globl _start
_start:
    movq $0x0007F000, 0x00012004
    movw $0x2B, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %fs; movw %ax, %gs
    pushq $0x2B; pushq $0x00088000; pushq $0x00003202; pushq $0x33
    leaq user_main(%rip), %rax; pushq %rax
    iretq

user_main:
    leaq fn3(%rip), %rax
    movq %rax, 0x35000; movq %rax, 0x35008; movq %rax, 0x35010; movq %rax, 0x35018
    movq %rax, 0x35020; movq %rax, 0x35028; movq %rax, 0x35030; movq %rax, 0x35038
    movq $2000, %rcx; movq $0x12345678, %rax
    call poly_loop
    movq %rax, 0x34100

    leaq fn0(%rip), %rax; movq %rax, 0x35000
    leaq fn1(%rip), %rax; movq %rax, 0x35008
    leaq fn2(%rip), %rax; movq %rax, 0x35010
    leaq fn3(%rip), %rax; movq %rax, 0x35018
    leaq fn4(%rip), %rax; movq %rax, 0x35020
    leaq fn5(%rip), %rax; movq %rax, 0x35028
    leaq fn6(%rip), %rax; movq %rax, 0x35030
    leaq fn7(%rip), %rax; movq %rax, 0x35038
    movq $2000, %rcx; movq $0x12345678, %rax
    call poly_loop
    movq %rax, 0x34108

    leaq fn3_imm(%rip), %rbx
    movl $0x00777777, (%rbx)
    movq $2000, %rcx; movq $0x12345678, %rax
    call poly_loop
    movq %rax, 0x34110

    movl $0xCAFE4A4A, %eax; outl %eax, $0xF4
1:  hlt; jmp 1b

.balign 16
poly_loop:
    movq $0x35000, %rsi
.Lp_head:
    movq %rcx, %rdx; andq $7, %rdx
    movq (%rsi,%rdx,8), %r8
    call *%r8
    xorq %rcx, %rax; decq %rcx; jnz .Lp_head; ret

.balign 4096
fn0: addq $0x111111, %rax; ret
fn1: addq $0x222222, %rax; ret
fn2: addq $0x333333, %rax; ret
fn3: .byte 0x48, 0x05
fn3_imm: .long 0x00444444
     ret
fn4: addq $0x555555, %rax; ret
fn5: addq $0x666666, %rax; ret
fn6: addq $0x777777, %rax; ret
fn7: addq $0x888888, %rax; ret
'''

LEG32_ALIAS_S = r'''
.code32
.text
.globl _start
_start:
    movl $0x00018000, %eax; movl %eax, 0x00012004
    movl $0x00000010, 0x00012008
    movw $0x0023, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %fs; movw %ax, %gs
    pushl $0x00000023; pushl $0x00088000; pushl $0x00003202; pushl $0x0000001B; pushl $user_main
    iretl

user_main:
    cmpl $8, 0x00030000
    jne 2f
    movl $65539, %ecx
    movl $0x12345678, %eax
    movl $0x9abcdef0, %edx
    call loop_slice32
    pushfl
    popl %edx
    andl $0x8d5, %edx
    movl %eax, 0x34100
    movl %ecx, 0x34108
    movl %edx, 0x34110
    movl $0xCAFE4B4C, %eax; outl %eax, $0xF4
2:  call test_stk_chk_ivfold
    movl %eax, 0x34100; movl %edi, 0x34108
    movl $0xCAFE4B4B, %eax; outl %eax, $0xF4
1:  hlt; jmp 1b

.balign 16
test_stk_chk_ivfold:
    pushl %ebp; movl %esp, %ebp; subl $0x464, %esp
    movl $0x11111111, -96(%ebp)
    movl $0x22222222, -64(%ebp)
    movl $0x33333333, -32(%ebp)
    movl $0x44444444, -4(%ebp)
    xorl %eax, %eax; xorl %edi, %edi; movl $64, %ecx
.L2_loop:
    addl $7, -4(%ebp)
    movl 0x404(%esp, %edi, 1), %edx
    addl %edx, %eax
    addl $32, %edi
    decl %ecx
    jnz .L2_loop
    addl -4(%ebp), %eax
    movl %ebp, %esp; popl %ebp; ret

.org 0x200
loop_slice32:
    .rept 20
    addl %edx, %eax
    xorl %edx, %eax
    .endr
    decl %ecx
    jnz loop_slice32
    ret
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
    sym_addrs = {}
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
    out.write_bytes(buf)
    return sym_addrs


def main() -> int:
    failures: list[str] = []
    swift_libs = Path(subprocess.check_output(["xcrun", "-f", "swiftc"], text=True).strip()).resolve().parent.parent / "lib/swift/macosx"

    # 1. Epoch-26 & Stale Seed Rejection
    aot_h = (HYBRID / "Sources" / "CEngine" / "aot_cache.h").read_text()
    m = re.search(r"#define\s+AOT_EMITTER_EPOCH\s+(\d+)U", aot_h)
    if not (m and int(m.group(1)) == 26):
        failures.append(f"epoch: expected AOT_EMITTER_EPOCH==26U, got {m.group(1) if m else None}")
    else:
        print("PASS [epoch-26]: AOT_EMITTER_EPOCH == 26U")

    with tempfile.TemporaryDirectory(prefix="gate2-adv-") as td:
        w = Path(td)
        rc, rexe = w / "r.c", w / "r"
        rc.write_text(RUNNER_C)
        subprocess.run([
            "xcrun", "clang", "-O2", "-target", "arm64-apple-macosx11.0",
            "-I", str(HYBRID / "Sources/CEngine/include"),
            str(rc), str(LIB_ENGINE), "-lc++", "-lpthread",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift", "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(rexe),
        ], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(HYBRID / "Engine.entitlements"), str(rexe)], check=True, capture_output=True)

        # Assemble T3 guest
        gs, go, gb = w / "t3.S", w / "t3.o", w / "t3.bin"
        gs.write_text(T3_GUEST_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(gs), "-o", str(go)], check=True)
        syms = link_elf64_flat(0x100000, go, gb)

        # Verify stale ABI rejection
        ll, meta, outj = w / "ep.ll", w / "ep.meta.json", w / "ep.out.json"
        subprocess.run([str(T3_LIFT), "--raw", str(gb), "--base", "0x100000", "--rip", hex(syms["loop_3b"]), "--out-ll", str(ll), "--out-meta", str(meta)], check=True, capture_output=True)
        t3_compile.compile_loop(ll, meta, outj, mcpu="apple-m4", profitability_gate=False)
        current_aot, stale_aot, aot_re = w / "current.aot", w / "stale.aot", w / "re.aot"
        subprocess.run([str(T3_INJECT), "--out", str(current_aot), "--block", str(w / "ep.out.t3bin")], check=True, capture_output=True)
        stale_header = bytearray(current_aot.read_bytes())
        struct.pack_into("<Q", stale_header, 16, struct.unpack_from("<Q", stale_header, 16)[0] ^ 1)
        stale_aot.write_bytes(stale_header)
        inj = subprocess.run([str(T3_INJECT), "--seed", str(stale_aot), "--out", str(aot_re), "--block", str(w / "ep.out.t3bin")], capture_output=True, text=True, check=True)
        if "carried=0 skipped_seed=1" not in inj.stderr:
            failures.append(f"stale-abi-reject: {inj.stderr.strip()}")
        else:
            print("PASS [stale-abi-reject]: t3_aot_inject rejected stale ABI seed (carried=0 skipped_seed=1)")

        # R3 static + live Tier-3 boundary probes
        t3_cases = [
            (1, "loop_3a1", "guarded_mem_pf_with_stream"),
            (2, "loop_3a2", "guarded_mem_pf_no_stream"),
            (3, "loop_3b", "avx2_aligned_chunk2_pf"),
            (4, "loop_3c_jmp", "avx2_diamond_straddle_pf"),
            (5, "loop_3d", "untaken_vzeroupper"),
            (6, "loop_3f", "vex128_sse_avx2_livein"),
            (7, "loop_3g", "untaken_vex128_ymm_hi"),
            (8, "loop_slice", "bounded_register_loop_restart"),
        ]
        for tid, lname, desc in t3_cases:
            aot_p = w / f"{lname}.aot"
            wdir = w / f"w_{lname}"
            subprocess.run([
                str(TIER3_OPT), "--raw", str(gb), "--base", "0x100000",
                "--rips", hex(syms[lname]), "--cpl", "3",
                "--work-dir", str(wdir), "--out", str(aot_p),
            ], check=True, capture_output=True)
            tj = json.loads(next(wdir.glob("*.t3bin.json")).read_text())
            if tid == 8:
                # The synthetic exit must commit registers and re-enter at the guest head.
                ir = next(path for path in wdir.glob("*.ll") if not path.name.endswith(".opt.ll")).read_text()
                if "slice_left" not in ir or "slice_body" not in ir:
                    failures.append("long register loop is missing its periodic exit")
            bad_ldr = [idx for idx, wd in enumerate(tj["code_words"]) if (wd & 0x3B000000) == 0x18000000]
            if bad_ldr:
                failures.append(f"r3-pc-literal[{lname}]: {bad_ldr}")
            r1 = subprocess.run([str(rexe), "x64", str(gb), str(tid)], env={**os.environ, "LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
            try:
                r3 = subprocess.run([str(rexe), "x64", str(gb), str(tid)], env={**os.environ, "LC_HVDBT_AOT_CACHE": str(aot_p)}, capture_output=True, text=True, timeout=3)
            except subprocess.TimeoutExpired:
                print(f"FAIL [{desc} / {lname}]: T3 timed out (infinite loop)")
                failures.append(f"{desc}: timeout")
                continue
            if tid == 8 and not re.search(r"hits_t3=[1-9]", r3.stderr):
                failures.append("long loop did not use cached Tier-3 code")
            if r1.returncode or r3.returncode or r1.stdout.strip() != r3.stdout.strip():
                t1_msg = r1.stdout.strip() or f"<empty stdout rc={r1.returncode} stderr={r1.stderr.strip()!r}>"
                t3_msg = r3.stdout.strip() or f"<empty stdout rc={r3.returncode} stderr={r3.stderr.strip()!r}>"
                print(f"FAIL [{desc} / {lname}]:\n  T1(rc={r1.returncode}): {t1_msg}\n  T3(rc={r3.returncode}): {t3_msg}")
                failures.append(f"{desc}: T1!=T3")
            else:
                print(f"PASS [{desc} / {lname}]")

        # 4A: T2 polymorphic OP_CALLI + SMC
        s4a, o4a, b4a = w / "4a.S", w / "4a.o", w / "4a.bin"
        s4a.write_text(POLY_SMC_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(s4a), "-o", str(o4a)], check=True)
        link_elf64_flat(0x100000, o4a, b4a)
        r4a1 = subprocess.run([str(rexe), "x64", str(b4a), "0"], env={**os.environ, "LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        r4a2 = subprocess.run([str(rexe), "x64", str(b4a), "0"], env={**os.environ, "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        if r4a1.returncode != r4a2.returncode or r4a1.stdout.strip() != r4a2.stdout.strip():
            t1_msg = r4a1.stdout.strip() or f"<empty stdout rc={r4a1.returncode} stderr={r4a1.stderr.strip()!r}>"
            t2_msg = r4a2.stdout.strip() or f"<empty stdout rc={r4a2.returncode} stderr={r4a2.stderr.strip()!r}>"
            print(f"FAIL [t2_poly_calli_smc]:\n  T1(rc={r4a1.returncode}): {t1_msg}\n  T2(rc={r4a2.returncode}): {t2_msg}")
            failures.append("t2_poly_calli_smc")
        else:
            print("PASS [t2_poly_calli_smc]: mono->poly + cross-page SMC matches Tier-1")

        # 4B: Legacy32 Pass 3B t2_emit_stk_alias_chk + iv_fold
        s4b, o4b, b4b = w / "4b.S", w / "4b.o", w / "4b.bin"
        s4b.write_text(LEG32_ALIAS_S)
        subprocess.run(["xcrun", "clang", "-target", "i686-unknown-none-elf", "-c", str(s4b), "-o", str(o4b)], check=True)
        ld32, elf32 = w / "l32.ld", w / "4b.elf"
        ld32.write_text("ENTRY(_start)\nSECTIONS { . = 0x100000; .text : { *(.text*) } }\n")
        subprocess.run([LD_LLD, "-m", "elf_i386", "-T", str(ld32), str(o4b), "-o", str(elf32)], check=True)
        subprocess.run([LLVM_OBJCOPY, "-O", "binary", str(elf32), str(b4b)], check=True)
        r4b1 = subprocess.run([str(rexe), "leg32", str(b4b), "0"], env={**os.environ, "LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        r4b2 = subprocess.run([str(rexe), "leg32", str(b4b), "0"], env={**os.environ, "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        if r4b1.returncode != r4b2.returncode or r4b1.stdout.strip() != r4b2.stdout.strip():
            t1_msg = r4b1.stdout.strip() or f"<empty stdout rc={r4b1.returncode} stderr={r4b1.stderr.strip()!r}>"
            t2_msg = r4b2.stdout.strip() or f"<empty stdout rc={r4b2.returncode} stderr={r4b2.stderr.strip()!r}>"
            print(f"FAIL [t2_leg32_stk_alias_ivfold]:\n  T1(rc={r4b1.returncode}): {t1_msg}\n  T2(rc={r4b2.returncode}): {t2_msg}")
            failures.append("t2_leg32_stk_alias_ivfold")
        else:
            print("PASS [t2_leg32_stk_alias_ivfold]")

        # Re-run the same arithmetic at the fixed .org offset in XP's 32-bit mode.
        seed32 = w / "slice32.aot"
        subprocess.run([str(TIER3_OPT), "--raw", str(b4b), "--base", "0x100000", "--legacy32",
                        "--rips", "0x100200", "--cpl", "3", "--work-dir", str(w / "slice32"),
                        "--out", str(seed32)], check=True, capture_output=True)
        cmd32 = [str(rexe), "leg32", str(b4b), "8"]
        ref32 = subprocess.run(cmd32, env={**os.environ, "LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"},
                               capture_output=True, text=True, timeout=5, check=True)
        run32 = subprocess.run(cmd32, env={**os.environ, "LC_HVDBT_AOT_CACHE": str(seed32)},
                               capture_output=True, text=True, timeout=5, check=True)
        if run32.stdout != ref32.stdout or not re.search(r"hits_t3=[1-9]", run32.stderr):
            failures.append(f"legacy32 slice mismatch or missing T3 hit: {run32.stdout} {run32.stderr}")
        else:
            print("PASS [bounded_register_loop_restart / legacy32]")

    if failures:
        print(f"\nSUMMARY: {len(failures)} adversarial probe(s) FAILED: {failures}")
        return 1
    print("\nSUMMARY: ALL adversarial probes PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
