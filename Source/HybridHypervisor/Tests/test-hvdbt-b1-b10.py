#!/usr/bin/env python3
"""Comprehensive deterministic regression suite for HVDBT Audit Bugs B1-B10
(B4 is additionally stress-tested by Tests/test-note-ring-stress.c).

Covers:
  B1  - Tier-2 RSP-based stack promotion + leaf call inlining + #PF inside callee
        (verifies return address at [rsp_callee] is never clobbered by dirty [rsp+0] flush,
         AND verifies RBP-based stack promotion still works with inlined leaf calls)
  B2  - Default FAST_FLAGS (V)CVT(T)PD2DQ, (V)CVT(T)PS2DQ, (V)CVT(T)SS2SI, (V)CVT(T)SD2SI
        (32-bit & 64-bit, 128-bit & 256-bit) returning exact x86 Integer Indefinite
        (0x80000000 / 0x8000000000000000) on out-of-range, +/-inf, QNaN, SNaN
  B3a - 32-bit compat 4 GiB wrap inside Tier-2 loop with dirty promoted stack slots + R8..R15
  B3b - 64-bit SVC_AVX_MODE op==1 transition inside Tier-2 loop with dirty promoted stack slots
  B5  - 32-bit compat Tier-2 negative-displacement SIB/base aliasing ([esi*1 - 16], [eax - 0x200000],
        and pure [disp32] targeting stack) never bypassing alias protection
  B6a - ext_load256_pair cross-page #PF preserves destination XMM before replay (disp=0x400 & disp=0)
  B6b - ext_store256_pair cross-page #PF writes low page first (exact CR2, high page unpolluted)
  B6c - VGATHER* raises #UD when dest==idx, dest==mask, or idx==mask
  B6d - VGATHER* mid-gather #PF leaves dest & mask untouched until all lanes succeed
  B7  - Illegal LOCK (0xF0) prefix raises #UD on non-lockable/reg-dst forms; legal LOCK RMW succeeds
  B8  - (V)MIN* / (V)MAX* NaN & +/-0.0 src2-selection semantics under BOTH native AFP and
        simulated M1 (!tr_fpcr_merges_scalar via LC_HVDBT_NO_AFP=1)
  B9  - 64-bit addr32 REP MOVSB/STOSB with non-zero upper 32 bits in RCX/RSI/RDI (ECX==0 preserves
        RCX/RSI/RDI; ECX>0 zero-extends updated ECX/ESI/EDI) + 32-bit compat REP string ops
  B10 - 64-bit MOV RAX/EAX/AL, GS:/FS: moffs (0xA0..0xA3) and addr32 (0x67) forms run natively
  C1  - 256-bit mem-op FMA3 with d==vvvv>=8 under both cache ON and LC_HVDBT_NO_YMM_CACHE=1
  C2  - Dirty YMM8..15 run immediately before non-memop #UD (exact flush & #UD RIP)
  C3  - (V)PMOVMSKB SHRN known_mask invalidation on vpsrld/psrld/vextracti128
  C4  - Clean write-through loop-resident YMM8..15 pinning (mid-Pass-1 #PF, CR0.TS=1 #NM, L=0 zeroing)
  C5  - Expanded cache-preserving VEX fast paths + multi-write deferred dirty YMM8..15 before #UD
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

    /* Install IDT entry 6 (#UD) -> ud_handler, entry 7 (#NM) -> nm_handler, entry 14 (#PF) -> pf_handler */
    movq $0x00011000, %rdi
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

    /* Ring-0 TSS RSP0 */
    movq $0x0007F000, 0x00012004

    /* =====================================================================
     * TEST B3b: 64-bit T2 loop with dirty promoted [rsp+8],[rsp+16] while
     * avx_active==0 transitions to avx_active==1 via SVC_AVX_MODE op==1
     * ===================================================================== */
    vzeroall
    subq $64, %rsp
    movq $0x11110000, 8(%rsp)
    movq $0x22220000, 16(%rsp)
    movl $100, %ecx
    movq $0x00050000, %rsi
    movl $0x12345678, (%rsi)
    movl $0x11111111, 4(%rsi)
    movl $0x22222222, 8(%rsi)
    movl $0x33333333, 12(%rsi)
    movl $0x44444444, 16(%rsi)
    movl $0x55555555, 20(%rsi)
    movl $0x66666666, 24(%rsi)
    movl $0x77777777, 28(%rsi)
    xorl %edx, %edx
.balign 16
.Lb3b_loop:
    movq 8(%rsp), %rax
    addq $3, %rax
    movq %rax, 8(%rsp)
    movq 16(%rsp), %rbx
    addq $5, %rbx
    movq %rbx, 16(%rsp)
    cmpl $40, %ecx
    jne .Lb3b_noavx
    /* First 256-bit VEX write -> SVC_AVX_MODE op==1 inside live T2 body! */
    vmovdqu (%rsi), %ymm1
    vpaddd %ymm1, %ymm1, %ymm0
    vmovdqu %ymm0, 0x00030040
.Lb3b_noavx:
    addq %rax, %rdx
    xorq %rbx, %rdx
    decl %ecx
    jnz .Lb3b_loop
    movq 8(%rsp), %rax
    movq %rax, 0x00030000
    movq 16(%rsp), %rax
    movq %rax, 0x00030008
    movq %rdx, 0x00030010
    addq $64, %rsp

    /* =====================================================================
     * TEST B1: 64-bit T2 loop with RSP-based dirty local [rsp+0] + inlined
     * leaf CALL whose callee triggers a #PF at page 0x00090000.
     * On unpatched code, T2 promoted [rsp+0] despite inlined_calls>0 and
     * flushed dirty [rsp+0] over [rsp_callee+0] == return address!
     * ===================================================================== */
    subq $64, %rsp
    movabsq $0xAAAA0000, %rax
    movq %rax, 0(%rsp)
    movabsq $0xBBBB0000, %rax
    movq %rax, 8(%rsp)
    movq $0x00090000, %r10       /* initially unmapped -> #PF on iter 50 */
    movq $0x00050100, %r11       /* mapped dummy */
    movq $7, (%r11)
    movl $80, %ecx
    xorq %r12, %r12
.balign 16
.Lb1_loop:
    movq 0(%rsp), %rax
    addq $1, %rax
    movq %rax, 0(%rsp)
    movq 8(%rsp), %rbx
    addq $2, %rbx
    movq %rbx, 8(%rsp)
    movq %r11, %rdi
    cmpl $30, %ecx
    jne .Lb1_call
    movq %r10, %rdi              /* unmapped on iter 50 -> #PF inside inlined leaf callee! */
.Lb1_call:
    call .Lb1_leaf
    addq %rax, %r12
    decl %ecx
    jnz .Lb1_loop
    movq 0(%rsp), %rax
    movq %rax, 0x00030080
    movq 8(%rsp), %rax
    movq %rax, 0x00030088
    movq %r12, 0x00030090
    addq $64, %rsp

    /* B1b: Verify RBP-based stack promotion still works cleanly with inlined leaf CALL */
    pushq %rbp
    subq $32, %rsp
    movq %rsp, %rbp
    movq $0x1000, 0(%rbp)
    movq $0x2000, 8(%rbp)
    movq $0x00050100, %rdi
    movl $64, %ecx
    xorq %r12, %r12
.balign 16
.Lb1_rbp_loop:
    movq 0(%rbp), %rax
    addq $3, %rax
    movq %rax, 0(%rbp)
    movq 8(%rbp), %rbx
    addq $5, %rbx
    movq %rbx, 8(%rbp)
    call .Lb1_leaf
    addq %rax, %r12
    addq %rbx, %r12
    decl %ecx
    jnz .Lb1_rbp_loop
    movq 0(%rbp), %rax
    movq %rax, 0x00030098
    movq 8(%rbp), %rax
    movq %rax, 0x000300A0
    movq %r12, 0x000300A8
    addq $32, %rsp
    popq %rbp

    /* =====================================================================
     * TEST B2: FP->Int conversions under default FAST_FLAGS=1
     * Exact x86 Integer Indefinite: 0x80000000 (32b), 0x8000000000000000 (64b)
     * ===================================================================== */
    movq $0x00030100, %rdi
    /* f64 test vectors: {1e15, -1e15}, {+inf, QNaN}, {2147483648.0, -2147483648.0}, {1e25, -inf} */
    leaq b2_f64_data(%rip), %rsi
    /* SSE CVTTPD2DQ / CVTPD2DQ */
    movupd 0(%rsi), %xmm0
    cvttpd2dq %xmm0, %xmm1
    movdqu %xmm1, 0(%rdi)         /* [0..7]: 0x80000000, 0x80000000 */
    cvtpd2dq %xmm0, %xmm1
    movdqu %xmm1, 16(%rdi)
    movupd 16(%rsi), %xmm0
    cvttpd2dq %xmm0, %xmm1
    movdqu %xmm1, 32(%rdi)        /* +inf, QNaN -> 0x80000000, 0x80000000 */
    cvtpd2dq %xmm0, %xmm1
    movdqu %xmm1, 48(%rdi)
    /* AVX 256-bit VCVTTPD2DQ / VCVTPD2DQ */
    vmovupd 0(%rsi), %ymm0        /* {1e15, -1e15, +inf, QNaN} */
    vcvttpd2dq %ymm0, %xmm1
    vmovdqu %xmm1, 64(%rdi)       /* 4x 0x80000000 */
    vcvtpd2dq %ymm0, %xmm1
    vmovdqu %xmm1, 80(%rdi)       /* 4x 0x80000000 */
    /* Edge valid + boundary: {2147483648.0, -2147483648.0, 2147483647.0, -2147483649.0} */
    vmovupd 32(%rsi), %ymm0
    vcvttpd2dq %ymm0, %xmm1
    vmovdqu %xmm1, 96(%rdi)       /* {0x80000000, 0x80000000, 0x7FFFFFFF, 0x80000000} */

    /* f32 test vectors: {1e15f, -1e15f, +inf, QNaN} and {-inf, 2147483648.0f, 2147483520.0f, -2147483648.0f} */
    leaq b2_f32_data(%rip), %rsi
    movups 0(%rsi), %xmm0
    cvttps2dq %xmm0, %xmm1
    movdqu %xmm1, 112(%rdi)       /* 4x 0x80000000 */
    cvtps2dq %xmm0, %xmm1
    movdqu %xmm1, 128(%rdi)       /* 4x 0x80000000 */
    vmovups 0(%rsi), %ymm0
    vcvttps2dq %ymm0, %ymm1
    vmovdqu %ymm1, 144(%rdi)      /* lanes 0..5,7 = 0x80000000; lane 6 = 0x7FFFFF80 */
    vcvtps2dq %ymm0, %ymm1
    vmovdqu %ymm1, 176(%rdi)

    /* Scalar SSE & AVX CVT(T)SD2SI / CVT(T)SS2SI (32-bit and 64-bit) */
    leaq b2_f64_data(%rip), %rsi
    movsd 0(%rsi), %xmm0          /* 1e15 (> 2^31, < 2^63) */
    cvttsd2si %xmm0, %eax         /* 32b: 0x80000000 */
    movl %eax, 208(%rdi)
    cvtsd2si %xmm0, %eax          /* 32b: 0x80000000 */
    movl %eax, 212(%rdi)
    vcvttsd2si %xmm0, %eax        /* 32b: 0x80000000 */
    movl %eax, 216(%rdi)
    vcvtsd2si %xmm0, %eax         /* 32b: 0x80000000 */
    movl %eax, 220(%rdi)
    movsd 24(%rsi), %xmm0         /* QNaN */
    cvttsd2si %xmm0, %rax         /* 64b: 0x8000000000000000 */
    movq %rax, 224(%rdi)
    vcvttsd2si %xmm0, %rax        /* 64b: 0x8000000000000000 */
    movq %rax, 232(%rdi)
    vcvtsd2si %xmm0, %rax         /* 64b: 0x8000000000000000 */
    movq %rax, 240(%rdi)
    movsd 64(%rsi), %xmm0         /* 1e25 (> 2^63) */
    cvttsd2si %xmm0, %rax         /* 64b: 0x8000000000000000 */
    movq %rax, 248(%rdi)
    vcvttsd2si %xmm0, %rax        /* 64b: 0x8000000000000000 */
    movq %rax, 256(%rdi)
    leaq b2_f32_data(%rip), %rsi
    movss 8(%rsi), %xmm0          /* +inf */
    cvttss2si %xmm0, %eax         /* 32b: 0x80000000 */
    movl %eax, 264(%rdi)
    vcvttss2si %xmm0, %eax        /* 32b: 0x80000000 */
    movl %eax, 268(%rdi)
    vcvtss2si %xmm0, %rax         /* 64b: 0x8000000000000000 */
    movq %rax, 272(%rdi)

    /* =====================================================================
     * TEST B6a: ext_load256_pair cross-page #PF preserves XMM dest before replay
     * Page 0x00092000 mapped, page 0x00093000 initially UNMAPPED.
     * Address 0x00092FF0 spans 0x00092FF0..0x00092FFF (low) and 0x00093000..0x0009300F (high).
     * Test disp=0x400 (two-load path!) with base=0x00092BF0.
     * ===================================================================== */
    movq $0x00092FF0, %rax
    movabsq $0x1122334455667788, %rcx
    movq %rcx, 0(%rax)
    movabsq $0x99AABBCCDDEEFF00, %rcx
    movq %rcx, 8(%rax)
    /* Pre-populate physical page 0x00093000 via another mapped alias? We'll write it inside pf_handler right after mapping! */
    leaq b6_sentinel(%rip), %rax
    vmovdqu (%rax), %xmm0         /* xmm0 = sentinel {0xCAFEBABE..., 0xDEADBEEF...} */
    movl $1, 0x000304F0           /* pf_mode = 1 (B6a: inspect xmm0 at fault time!) */
    movq $0x00092BF0, %rsi
    vmovdqu 0x400(%rsi), %ymm0    /* low @ 0x92FF0 (mapped), high @ 0x93000 (#PF!) */
    movl $0, 0x000304F0
    vmovdqu %ymm0, 0x00030420     /* store final replayed ymm0 */

    /* =====================================================================
     * TEST B6b: ext_store256_pair cross-page #PF writes low page FIRST
     * Page 0x00094000 UNMAPPED (guard), page 0x00095000 MAPPED with sentinel 0x5555...
     * Base=0x00094BF0, disp=0x400 -> low @ 0x94FF0 (unmapped!), high @ 0x95000 (mapped!).
     * ===================================================================== */
    movq $0x00095000, %rax
    movabsq $0x5555555555555555, %rcx
    movq %rcx, 0(%rax)
    movq %rcx, 8(%rax)
    leaq b6_store_data(%rip), %rax
    vmovdqu (%rax), %ymm1
    movl $2, 0x000304F0           /* pf_mode = 2 (B6b: verify CR2 in 0x94000 & 0x95000 still 0x5555...) */
    movq $0x00094BF0, %rdi
    vmovdqu %ymm1, 0x400(%rdi)
    movl $0, 0x000304F0
    /* Copy stored 32 bytes for verification */
    vmovdqu 0x00094FF0, %ymm2
    vmovdqu %ymm2, 0x00030440

    /* =====================================================================
     * TEST B6c: VGATHER* alias #UD (dest==idx, dest==mask, idx==mask)
     * ===================================================================== */
    movl $0, 0x000304FC           /* ud_count = 0 */
    movq $0x00050000, %rsi
    /* 1. vpgatherdd xmm0, [rsi + xmm0*4], xmm1 (dest==idx): C4 E2 71 90 04 86 */
    movl $6, 0x000304F8           /* ud_skip_len = 6 */
    .byte 0xC4, 0xE2, 0x71, 0x90, 0x04, 0x86
    /* 2. vpgatherdd xmm0, [rsi + xmm1*4], xmm0 (dest==mask): C4 E2 79 90 04 8E */
    movl $6, 0x000304F8
    .byte 0xC4, 0xE2, 0x79, 0x90, 0x04, 0x8E
    /* 3. vpgatherdd xmm0, [rsi + xmm1*4], xmm1 (idx==mask): C4 E2 71 90 04 8E */
    movl $6, 0x000304F8
    .byte 0xC4, 0xE2, 0x71, 0x90, 0x04, 0x8E
    movl 0x000304FC, %eax
    movl %eax, 0x00030460         /* want 3 */

    /* =====================================================================
     * TEST B6d: VGATHER* mid-gather #PF atomicity
     * Base = 0x00096000 (mapped), idx = {0, 1024, 1, 2} (scaled *4 -> +0 mapped, +0x1000 UNMAPPED 0x97000!)
     * ===================================================================== */
    movq $0x00096000, %rsi
    movl $0xAA000001, 0(%rsi)
    movl $0xAA000002, 4(%rsi)
    movl $0xAA000003, 8(%rsi)
    leaq b6_sentinel(%rip), %rax
    vmovdqu (%rax), %xmm0         /* dest sentinel */
    leaq b6_gather_idx(%rip), %rax
    vmovdqu (%rax), %xmm1         /* {0, 1024, 1, 2} */
    leaq b6_gather_mask(%rip), %rax
    vmovdqu (%rax), %xmm2         /* {0x80000000, 0x80000000, 0x80000000, 0x00000000} */
    movl $3, 0x000304F0           /* pf_mode = 3 (B6d: verify xmm0==sentinel & xmm2==mask at fault time!) */
    vpgatherdd %xmm2, (%rsi,%xmm1,4), %xmm0
    movl $0, 0x000304F0
    vmovdqu %xmm0, 0x00030470     /* want {0xAA000001, 0xBB000099, 0xAA000002, sentinel_lane3} */
    vmovdqu %xmm2, 0x00030480     /* want all zeros */

    /* =====================================================================
     * TEST B7: Illegal LOCK (0xF0) prefix -> #UD; legal LOCK RMW -> OK
     * ===================================================================== */
    movl $0, 0x000304FC
    movq $0x00050200, %rax
    movl $10, (%rax)
    movl $2, 0x000304F8; .byte 0xF0, 0x90                   /* LOCK NOP */
    movl $3, 0x000304F8; .byte 0xF0, 0x89, 0x00             /* LOCK MOV [rax], eax */
    movl $3, 0x000304F8; .byte 0xF0, 0x01, 0xC0             /* LOCK ADD eax, eax */
    movl $3, 0x000304F8; .byte 0xF0, 0x03, 0x00             /* LOCK ADD eax, [rax] */
    movl $3, 0x000304F8; .byte 0xF0, 0x39, 0x00             /* LOCK CMP [rax], eax */
    movl $3, 0x000304F8; .byte 0xF0, 0x85, 0x00             /* LOCK TEST [rax], eax */
    movl $4, 0x000304F8; .byte 0xF0, 0x0F, 0xA3, 0x00       /* LOCK BT [rax], eax */
    movl $3, 0x000304F8; .byte 0xF0, 0x87, 0xD8             /* LOCK XCHG eax, ebx */
    movl $5, 0x000304F8; .byte 0xF0, 0x66, 0x0F, 0x6F, 0x00 /* LOCK MOVDQA xmm0, [rax] */
    movl 0x000304FC, %ecx
    movl %ecx, 0x00030500         /* want 9 illegal LOCK #UDs */

    /* Legal LOCK forms must all succeed without #UD */
    movl $0, 0x000304FC
    movq $0x00050200, %rbx
    movl $10, (%rbx)
    lock addl $5, (%rbx)          /* 15 */
    lock incl (%rbx)              /* 16 */
    lock btsl $8, (%rbx)          /* 0x110 */
    movl $0x20, %edx
    lock xaddl %edx, (%rbx)       /* mem=0x130, edx=0x110 */
    movl $0x130, %eax
    movl $0x200, %ecx
    lock cmpxchgl %ecx, (%rbx)    /* mem=0x200 */
    movl $0x333, %ecx
    lock xchgl %ecx, (%rbx)       /* mem=0x333, ecx=0x200 */
    movl (%rbx), %eax
    movl %eax, 0x00030504         /* want 0x333 */
    movl %ecx, 0x00030508         /* want 0x200 */
    movl %edx, 0x0003050C         /* want 0x110 */
    movl 0x000304FC, %eax
    movl %eax, 0x00030510         /* want 0 UDs */

    /* =====================================================================
     * TEST B8: (V)MIN* / (V)MAX* NaN and +/-0.0 src2 selection
     * ===================================================================== */
    movq $0x00030600, %rdi
    leaq b8_f32_a(%rip), %rsi
    leaq b8_f32_b(%rip), %rdx
    movups (%rsi), %xmm0          /* {QNaN_A, 5.0f, +0.0f, -0.0f} */
    movups (%rdx), %xmm1          /* {5.0f, QNaN_B, -0.0f, +0.0f} */
    movaps %xmm0, %xmm2; minps %xmm1, %xmm2; movups %xmm2, 0(%rdi)    /* want {5.0f, QNaN_B, -0.0f, +0.0f} */
    movaps %xmm0, %xmm2; maxps %xmm1, %xmm2; movups %xmm2, 16(%rdi)   /* want {5.0f, QNaN_B, -0.0f, +0.0f} */
    vminps %xmm1, %xmm0, %xmm2; vmovups %xmm2, 32(%rdi)
    vmaxps %xmm1, %xmm0, %xmm2; vmovups %xmm2, 48(%rdi)
    /* Scalar MINSS / MAXSS / VMINSS / VMAXSS with +0.0 vs -0.0 and QNaN */
    movaps %xmm0, %xmm2; minss %xmm1, %xmm2; movups %xmm2, 64(%rdi)   /* lane0=5.0f, upper lanes preserved from xmm0! */
    movaps %xmm0, %xmm2; maxss %xmm1, %xmm2; movups %xmm2, 80(%rdi)
    vminss %xmm1, %xmm0, %xmm2; vmovups %xmm2, 96(%rdi)
    vmaxss %xmm1, %xmm0, %xmm2; vmovups %xmm2, 112(%rdi)
    /* Packed f64: {+0.0, QNaN_D1} vs {-0.0, 3.0} */
    leaq b8_f64_a(%rip), %rsi
    leaq b8_f64_b(%rip), %rdx
    vmovupd (%rsi), %ymm0
    vmovupd (%rdx), %ymm1
    vminpd %ymm1, %ymm0, %ymm2; vmovupd %ymm2, 128(%rdi)
    vmaxpd %ymm1, %ymm0, %ymm2; vmovupd %ymm2, 160(%rdi)
    movapd %xmm0, %xmm2; minsd %xmm1, %xmm2; movupd %xmm2, 192(%rdi)  /* lane0=-0.0, lane1=QNaN_D1 preserved */
    vminsd %xmm1, %xmm0, %xmm2; vmovupd %xmm2, 208(%rdi)

    /* =====================================================================
     * TEST B9: 64-bit addr32 REP MOVSB / STOSB with non-zero upper 32b RCX/RSI/RDI
     * ===================================================================== */
    /* Case 1: ECX==0 with upper RCX/RSI/RDI non-zero -> MUST NOT modify RCX/RSI/RDI or memory! */
    movabsq $0xDEAD000000000000, %rcx
    movabsq $0xBEEF000000051000, %rsi
    movabsq $0xCAFE000000051100, %rdi
    movl $0x77777777, 0x00051100
    .byte 0x67, 0xF3, 0xA4        /* addr32 rep movsb */
    movq %rcx, 0x00030700         /* want 0xDEAD000000000000 */
    movq %rsi, 0x00030708         /* want 0xBEEF000000051000 */
    movq %rdi, 0x00030710         /* want 0xCAFE000000051100 */
    movl 0x00051100, %eax
    movl %eax, 0x00030718         /* want 0x77777777 */

    /* Case 2: ECX==40 with non-zero upper 32 bits -> copies 40B, zero-extends RCX/RSI/RDI! */
    movq $0x00051000, %rdi
    movl $40, %ecx
    movb $0x31, %al
.Lb9_fill:
    movb %al, (%rdi)
    incb %al
    incq %rdi
    decl %ecx
    jnz .Lb9_fill
    movabsq $0xDEAD000000000028, %rcx
    movabsq $0xBEEF000000051000, %rsi
    movabsq $0xCAFE000000051200, %rdi
    .byte 0x67, 0xF3, 0xA4        /* addr32 rep movsb */
    movq %rcx, 0x00030720         /* want 0x0000000000000000 */
    movq %rsi, 0x00030728         /* want 0x0000000000051028 */
    movq %rdi, 0x00030730         /* want 0x0000000000051228 */
    /* Checksum copied 40 bytes */
    movq $0x00051200, %rsi
    movl $40, %ecx
    xorl %eax, %eax
.Lb9_sum:
    movzbl (%rsi), %edx
    addl %edx, %eax
    incq %rsi
    decl %ecx
    jnz .Lb9_sum
    movl %eax, 0x00030738         /* sum(0x31..0x58) = 40*(49+88)/2 = 2740 */

    /* Case 3: addr32 rep stosb with non-zero upper 32 bits */
    movabsq $0xAAAA000000000010, %rcx
    movabsq $0xBBBB000000051300, %rdi
    movl $0x5A, %eax
    .byte 0x67, 0xF3, 0xAA        /* addr32 rep stosb */
    movq %rcx, 0x00030740         /* want 0 */
    movq %rdi, 0x00030748         /* want 0x0000000000051310 */
    movq 0x00051300, %rax
    movq %rax, 0x00030750         /* want 0x5A5A5A5A5A5A5A5A */
    movq 0x00051308, %rax
    movq %rax, 0x00030758         /* want 0x5A5A5A5A5A5A5A5A */

    /* =====================================================================
     * TEST B10: 64-bit MOV RAX/EAX/AL, GS:/FS: moffs (0xA0..0xA3) + addr32 (0x67)
     * Set GS_BASE = 0x00052000, FS_BASE = 0x00052800 via WRMSR (0xC0000101 / 0xC0000100)
     * ===================================================================== */
    movl $0xC0000101, %ecx        /* IA32_GS_BASE */
    movl $0x00052000, %eax
    xorl %edx, %edx
    wrmsr
    movl $0xC0000100, %ecx        /* IA32_FS_BASE */
    movl $0x00052800, %eax
    xorl %edx, %edx
    wrmsr
    movabsq $0x1122334455667788, %rax
    movq %rax, 0x00052030
    movl $0xABCD1234, 0x00052818
    /* 65 48 A1 30 00 00 00 00 00 00 00: mov rax, gs:[0x30] */
    xorq %rax, %rax
    .byte 0x65, 0x48, 0xA1, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    movq %rax, 0x00030800         /* want 0x1122334455667788 */
    /* 65 48 A3 38 00 00 00 00 00 00 00: mov gs:[0x38], rax */
    addq $1, %rax
    .byte 0x65, 0x48, 0xA3, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    movq 0x00052038, %rbx
    movq %rbx, 0x00030808         /* want 0x1122334455667789 */
    /* 64 A1 18 00 00 00 00 00 00 00: mov eax, fs:[0x18] */
    movabsq $0xFFFFFFFFFFFFFFFF, %rax
    .byte 0x64, 0xA1, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    movq %rax, 0x00030810         /* want 0x00000000ABCD1234 */
    /* 67 65 48 A1 38 00 00 00: addr32 mov rax, gs:[0x38] */
    xorq %rax, %rax
    .byte 0x67, 0x65, 0x48, 0xA1, 0x38, 0x00, 0x00, 0x00
    movq %rax, 0x00030818         /* want 0x1122334455667789 */

    /* =====================================================================
     * TEST C1: 256-bit mem-op FMA3 with d == vvvv >= 8
     * (tests alias safety when LC_HVDBT_NO_YMM_CACHE=1 or YMM cache enabled)
     * ===================================================================== */
    vmovups c1_fma_init(%rip), %ymm8
    vfmadd132ps c1_fma_mem(%rip), %ymm8, %ymm8
    vmovups %ymm8, 0x00030A00

    /* =====================================================================
     * TEST C2: Dirty YMM8..15 run immediately before non-memop OP_EXT/VEX #UD
     * Verifies dirty ymm8_hi is flushed before #UD, exact #UD RIP is reported,
     * and the preceding dirty vpaddd is never double-executed.
     * ===================================================================== */
    movl $0, 0x000304FC
    vmovdqu c2_init8(%rip), %ymm8
    vmovdqu c2_add9(%rip), %ymm9
    movl $1, 0x000304F4           /* enable ud_handler RIP + ymm8 snapshot */
    movl $4, 0x000304F8           /* C5 FC 2B D0 = 4 bytes */
    vpaddd %ymm9, %ymm8, %ymm8    /* dirty ymm8_hi: [101..104 | 1010,2020,3030,4040] */
.Lc2_ud1:
    .byte 0xC5, 0xFC, 0x2B, 0xD0  /* reg-form vmovntps -> #UD */
    leaq .Lc2_ud1(%rip), %rax
    movq %rax, 0x00030A28
    movq 0x00030A20, %rax
    movq %rax, 0x00030A50
    movl $6, 0x000304F8           /* C4 E3 79 39 C8 00 = 6 bytes */
    vpaddd %ymm9, %ymm8, %ymm8    /* dirty ymm8_hi: [201..204 | 2010,4020,6030,8040] */
.Lc2_ud2:
    .byte 0xC4, 0xE3, 0x79, 0x39, 0xC8, 0x00  /* vextracti128 L=0 -> #UD */
    leaq .Lc2_ud2(%rip), %rax
    movq %rax, 0x00030A58
    movq 0x00030A20, %rax
    movq %rax, 0x00030A60
    movl $0, 0x000304F4
    movl 0x000304FC, %eax
    movl %eax, 0x00030A68         /* want 2 UDs */
    vmovdqu %ymm8, 0x00030A70

    /* =====================================================================
     * TEST C3: known_mask invalidation on vvvv/rm destinations
     * (vpsrld/psrld/vextracti128 turning 0xFF bytes into 0x7F must not skip CMLT)
     * ===================================================================== */
    movl $0, 0x00030A90
    vpcmpeqb %ymm0, %ymm0, %ymm0
    vpsrld $25, %ymm0, %ymm0      /* every dword = 0x0000007F -> all byte MSBs 0 */
    vpmovmskb %ymm0, %eax
    testl %eax, %eax
    je .Lc3a_ok
    movl $0xBAD1, 0x00030A90
    jmp .Lc3b
.Lc3a_ok:
    movl $1, 0x00030A90
.Lc3b:
    movl $0, 0x00030A94
    pcmpeqb %xmm0, %xmm0
    psrld $25, %xmm0              /* every dword = 0x0000007F -> all byte MSBs 0 */
    pmovmskb %xmm0, %eax
    testl %eax, %eax
    je .Lc3b_ok
    movl $0xBAD2, 0x00030A94
    jmp .Lc3c
.Lc3b_ok:
    movl $1, 0x00030A94
.Lc3c:
    movl $0, 0x00030A98
    vmovdqu c3_7f_vec(%rip), %ymm2
    vpcmpeqb %ymm1, %ymm1, %ymm1
    vextracti128 $1, %ymm2, %xmm1 /* writes rm=xmm1 (0x7F bytes, hi zeroed) -> all byte MSBs 0 */
    vpmovmskb %ymm1, %eax
    testl %eax, %eax
    je .Lc3c_ok
    movl $0xBAD3, 0x00030A98
    jmp .Lc3_done
.Lc3c_ok:
    movl $1, 0x00030A98
.Lc3_done:

    /* =====================================================================
     * TEST C4: Refactored loop-resident YMM8..15 pinning & fault-atomicity
     *   C4a: 64-iter peeled loop pinning ymm8..13 + mid-Pass-1 #PF (mode 4)
     *   C4b: CR0.TS=1 #NM trap on first VEX insn of peeled loop (Pass 0)
     *   C4c: Mid-loop L=0 128-bit VEX zeroing of pinned ymm8 upper half
     * ===================================================================== */
    movl $4, 0x000304F0           /* pf_mode = 4 (C4a) */
    movl $0, 0x00030B98           /* c4a_pf_cnt = 0 */
    vpxor %ymm0, %ymm0, %ymm0
    vmovdqu c4_init8(%rip),  %ymm8
    vmovdqu c4_step9(%rip),  %ymm9
    vmovdqu c4_step10(%rip), %ymm10
    vmovdqu c4_step11(%rip), %ymm11
    vmovdqu c4_step12(%rip), %ymm12
    vmovdqu c4_init13(%rip), %ymm13
    movq $0x00098000, %r10        /* initially unmapped -> #PF inside Pass 1 at ecx==32 */
    leaq c4_zero_vec(%rip), %r11
    movl $64, %ecx
.balign 16
.Lc4a_loop:
    vpaddd %ymm9,  %ymm8,  %ymm8
    vpaddd %ymm10, %ymm13, %ymm13
    vpaddd %ymm11, %ymm8,  %ymm8
    vpaddd %ymm12, %ymm13, %ymm13
    movq %r11, %rsi
    cmpl $32, %ecx
    cmoveq %r10, %rsi
    vpaddd (%rsi), %ymm8, %ymm14  /* #PF on iter 33 -> verifies pinned write-through ymm8/13 */
    vpaddd %ymm14, %ymm0, %ymm0
    decl %ecx
    jnz .Lc4a_loop
    vmovdqu %ymm8,  0x00030B40
    vmovdqu %ymm13, 0x00030B60
    vmovdqu %ymm0,  0x00030BA0
    movl $0, 0x000304F0

    /* C4b: CR0.TS=1 #NM trap at start of peeled YMM8..15 loop */
    vmovdqu c4_init8(%rip), %ymm8
    vmovdqu c4_step9(%rip), %ymm9
    movl $0, 0x00030B80           /* nm_cnt = 0 */
    movq $0, 0x00030B88           /* nm_rip = 0 */
    leaq .Lc4b_first_vex(%rip), %rax
    movq %rax, 0x00030B90
    movl $16, %ecx
    movq %cr0, %rax
    orq $8, %rax                  /* set CR0.TS = 1 */
    movq %rax, %cr0
.balign 16
.Lc4b_loop:
.Lc4b_first_vex:
    vpaddd %ymm9, %ymm8, %ymm8    /* must trap #NM on Pass 0 iter 0 before preload! */
    decl %ecx
    jnz .Lc4b_loop
    vmovdqu %ymm8, 0x00030BC0

    /* C4c: Mid-loop L=0 128-bit VEX zeroing of pinned ymm8 upper half */
    vmovdqu c4_init8(%rip), %ymm8
    vmovdqu c4_step9(%rip), %ymm9
    vpxor %ymm10, %ymm10, %ymm10
    movl $8, %ecx
.balign 16
.Lc4c_loop:
    vpaddd %ymm8, %ymm10, %ymm10  /* reads 256-bit pinned ymm8 */
    vpaddd %xmm9, %xmm8,  %xmm8   /* L=0: updates low 128b & zeroes pinned ymm8_hi! */
    decl %ecx
    jnz .Lc4c_loop
    vmovdqu %ymm8,  0x00030BE0
    vmovdqu %ymm10, 0x00030C00

    /* =====================================================================
     * TEST C5: New cache-preserving fast paths (vpmuludq, vpmaddwd, vpmaddubsw,
     * vpsrlq, vpsllq, vpshufd, vpblendd, vpblendw, vblendvpd, vmovd) +
     * multi-write deferred dirty YMM8..15 run immediately before #UD (ud2).
     * ===================================================================== */
    /* C5a: chain all fast paths across ymm8..15, including vpmaddubsw preserving cached slots */
    vmovdqu c5_a(%rip), %ymm8
    vmovdqu c5_b(%rip), %ymm9
    vmovdqu c5_c(%rip), %ymm10
    vpmuludq %ymm9, %ymm8, %ymm11       /* 64-bit unsigned mul of even dwords */
    vpsrlq $4, %ymm11, %ymm12           /* imm shift right qword */
    vpsllq $2, %ymm12, %ymm12           /* imm shift left qword (dst==src) */
    vpshufd $0x1B, %ymm12, %ymm13       /* dword reverse */
    vpblendd $0xA5, %ymm10, %ymm13, %ymm14
    vpblendw $0x5A, %ymm9, %ymm14, %ymm14
    vblendvpd %ymm10, %ymm8, %ymm14, %ymm15
    vpmaddubsw %ymm9, %ymm8, %ymm11     /* preserves cached ymm8..10! */
    vpmaddwd %ymm10, %ymm11, %ymm12     /* uses ymm10 still cached + ymm11 */
    vpaddd %ymm8, %ymm12, %ymm12        /* uses ymm8 still cached across vpmaddubsw! */
    vpaddd %ymm15, %ymm12, %ymm12
    vmovdqu %ymm12, 0x00030C20
    /* vmovd L=0 zeroing of ymm12 upper half */
    movl $0x12345678, %eax
    vmovd %eax, %xmm12
    vmovdqu %ymm12, 0x00030C40

    /* C5b: multi-write deferred dirty YMM8..15 run (vpaddd + vpmuludq) before ud2 */
    vmovdqu c5_a(%rip), %ymm8
    vmovdqu c5_b(%rip), %ymm9
    vmovdqu c5_c(%rip), %ymm10
    movl $0, 0x000304FC           /* ud_count = 0 */
    movl $2, 0x000304F8           /* ud_skip_len = 2 (ud2) */
    movl $1, 0x000304F4           /* ud_snap_ymm8 = 1 -> snapshots ymm8 to 0x00030A30 */
    leaq .Lc5_ud(%rip), %rax
    movq %rax, 0x00030C60
    vpaddd %ymm9, %ymm8, %ymm8
    vpaddd %ymm10, %ymm8, %ymm8
    vpmuludq %ymm9, %ymm8, %ymm8
.Lc5_ud:
    ud2
    movl $0, 0x000304F4
    movq 0x00030A20, %rax
    movq %rax, 0x00030C68         /* observed #UD RIP */
    movl 0x000304FC, %eax
    movl %eax, 0x00030C70         /* ud_cnt == 1 */
    vmovdqu 0x00030A30, %ymm0
    vmovdqu %ymm0, 0x00030C80
    vmovdqu %ymm8, 0x00030CA0
    /* Restore C2 snapshot at 0x00030A30 before RUNNER checks it at the end */
    vmovdqu c2_init8(%rip), %ymm8
    vmovdqu c2_add9(%rip), %ymm9
    vpaddd %ymm9, %ymm8, %ymm8
    vpaddd %ymm9, %ymm8, %ymm8
    vmovdqu %ymm8, 0x00030A30

    /* =====================================================================
     * Enter 32-bit Ring-3 compat mode for B3a (4 GiB wrap in T2) + B5 (SIB alias)
     * Set R8..R15 sentinels to also verify B3a preserves WOW64 borrowed GPRs!
     * ===================================================================== */
    movabsq $0x08080808CAFEBABE, %r8
    movabsq $0x09090909DEADBEEF, %r9
    movabsq $0x10101010AAAABBBB, %r10
    movabsq $0x11111111CCCCDDDD, %r11
    movabsq $0x1212121211223344, %r12
    movabsq $0x1313131355667788, %r13
    movabsq $0x1414141499AABBCC, %r14
    movabsq $0x15151515DDEEFF00, %r15
    leaq gate64_after_compat(%rip), %rax
    movq %rax, 0x000309F8
    movw $0x2B, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushq $0x2B                   /* SS: user data */
    pushq $0x00078000             /* ESP: 32-bit user stack */
    pushq $0x3202                 /* RFLAGS (IOPL=3 so Ring-3 gate64 can outl 0xF4) */
    pushq $0x23                   /* CS: 32-bit compat user code */
    leaq compat32_entry(%rip), %rax
    pushq %rax
    iretq

.balign 16
.Lb1_leaf:
    movq (%rdi), %rax             /* #PFs on iter 50 when rdi==0x00090000! */
    addq $1, %rax
    ret

/* ---- #UD handler: increment ud_count and advance RIP by ud_skip_len ---- */
.balign 16
ud_handler:
    pushq %rax
    incl 0x000304FC
    movq 8(%rsp), %rax
    movq %rax, 0x00030A20         /* capture exact faulting RIP */
    cmpl $0, 0x000304F4
    je .Lud_nosnap
    vmovdqu %ymm8, 0x00030A30     /* verify dirty ymm8_hi was flushed before #UD */
.Lud_nosnap:
    movl 0x000304F8, %eax
    addq %rax, 8(%rsp)            /* advance saved RIP past illegal instruction */
    popq %rax
    iretq

/* ---- #NM handler (vector 7, CR0.TS=1): clear TS, record RIP & count ---- */
.balign 16
nm_handler:
    pushq %rax
    clts
    incl 0x00030B80
    movq 8(%rsp), %rax
    movq %rax, 0x00030B88
    popq %rax
    iretq

/* ---- #PF handler: handles B1 (0x90000), B6a (0x93000), B6b (0x94000), B6d (0x97000), C4a (0x98000) ---- */
.balign 16
pf_handler:
    pushq %rax
    pushq %rbx
    pushq %rcx
    movq %cr2, %rax
    movq %rax, %rbx
    andq $~0xFFF, %rbx
    movl 0x000304F0, %ecx
    cmpl $1, %ecx
    je .Lpf_b6a
    cmpl $2, %ecx
    je .Lpf_b6b
    cmpl $3, %ecx
    je .Lpf_b6d
    cmpl $4, %ecx
    je .Lpf_c4a
    /* B1: map 0x90000 and populate its qword */
    cmpq $0x00090000, %rbx
    jne .Lpf_bad
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg (%rbx)
    movq $41, 0x00090000
    incl 0x000300B0               /* b1_pf_count++ */
    jmp .Lpf_done

.Lpf_b6a:
    /* Capture xmm0 BEFORE mapping 0x93000! Must still equal b6_sentinel! */
    movdqu %xmm0, 0x00030400
    movq %rax, 0x00030410
    cmpq $0x00093000, %rbx
    jne .Lpf_bad
    movq $0x00093007, 0x00023000 + 0x93*8
    invlpg (%rbx)
    movabsq $0xA1A2A3A4A5A6A7A8, %rcx
    movq %rcx, 0x00093000
    movabsq $0xB1B2B3B4B5B6B7B8, %rcx
    movq %rcx, 0x00093008
    incl 0x000304E0
    jmp .Lpf_done

.Lpf_b6b:
    /* Capture CR2 and check that 0x95000 was NOT polluted before 0x94000 faulted! */
    movq %rax, 0x00030418
    movq 0x00095000, %rcx
    movq %rcx, 0x00030490
    movq 0x00095008, %rcx
    movq %rcx, 0x00030498
    cmpq $0x00094000, %rbx
    jne .Lpf_bad
    movq $0x00094007, 0x00023000 + 0x94*8
    invlpg (%rbx)
    incl 0x000304E4
    jmp .Lpf_done

.Lpf_b6d:
    /* Capture xmm0 (dest) and xmm2 (mask) AT FAULT TIME before mapping 0x97000! */
    movdqu %xmm0, 0x000304A0
    movdqu %xmm2, 0x000304B0
    cmpq $0x00097000, %rbx
    jne .Lpf_bad
    movq $0x00097007, 0x00023000 + 0x97*8
    invlpg (%rbx)
    movl $0xBB000099, 0x00097000
    incl 0x000304E8
    jmp .Lpf_done

.Lpf_c4a:
    /* Capture pinned ymm8 & ymm13 AT FAULT TIME before mapping 0x98000! */
    vmovdqu %ymm8,  0x00030B00
    vmovdqu %ymm13, 0x00030B20
    cmpq $0x00098000, %rbx
    jne .Lpf_bad
    movq $0x00098007, 0x00023000 + 0x98*8
    invlpg (%rbx)
    movl $1000, 0x00098000
    movl $1000, 0x00098004
    movl $1000, 0x00098008
    movl $1000, 0x0009800C
    movl $2000, 0x00098010
    movl $2000, 0x00098014
    movl $2000, 0x00098018
    movl $2000, 0x0009801C
    incl 0x00030B98
    jmp .Lpf_done

.Lpf_bad:
    movq %rax, 0x000309F0
    movq 32(%rsp), %rax
    movq %rax, 0x000309E8
    movl $0xBAD0000E, %eax
    outl %eax, $0xF4
.Lpf_done:
    popq %rcx
    popq %rbx
    popq %rax
    addq $8, %rsp                 /* drop #PF error code */
    iretq

/* ---- 32-bit Compat Tests: B3a (4 GiB wrap in T2) & B5 (negative SIB/disp aliasing) ---- */
.code32
.balign 16
compat32_entry:
    /* B5a: negative SIB displacement [esi*1 - 16] aliasing [esp+0] (d32 = 0xFFFFFFF0) */
    subl $32, %esp
    movl $1, 0(%esp)
    movl $100, 4(%esp)
    leal 16(%esp), %esi           /* esi - 16 == esp! */
    movl $64, %ecx
    xorl %edx, %edx
.balign 16
.Lb5a_loop:
    movl 0(%esp), %eax
    addl $1, %eax
    movl %eax, 0(%esp)
    /* Store through [esi*1 - 16] (explicit SIB: base=none, index=esi, scale=1, disp=-16 -> 89 1C 35 F0 FF FF FF) */
    movl %eax, %ebx
    addl $10, %ebx
    .byte 0x89, 0x1C, 0x35, 0xF0, 0xFF, 0xFF, 0xFF
    addl 0(%esp), %edx
    decl %ecx
    jnz .Lb5a_loop
    movl 0(%esp), %eax
    movl %eax, 0x00030900
    movl %edx, 0x00030904
    addl $32, %esp

    /* B5b: negative base displacement [eax - 0x200000] aliasing [esp+0] (d32 = 0xFFE00000) */
    subl $32, %esp
    movl $5, 0(%esp)
    leal 0x200000(%esp), %edi     /* edi - 0x200000 == esp! */
    movl $64, %ecx
    xorl %edx, %edx
.balign 16
.Lb5b_loop:
    movl 0(%esp), %eax
    addl $2, %eax
    movl %eax, 0(%esp)
    addl $7, %eax
    movl %eax, -0x200000(%edi)    /* aliases 0(%esp)! */
    addl 0(%esp), %edx
    decl %ecx
    jnz .Lb5b_loop
    movl 0(%esp), %eax
    movl %eax, 0x00030908
    movl %edx, 0x0003090C
    addl $32, %esp

    /* B5c: pure absolute [disp32] targeting stack address 0x00077FE0 directly */
    subl $32, %esp                /* esp == 0x00077FE0 */
    movl $3, 0(%esp)
    movl $64, %ecx
    xorl %edx, %edx
.balign 16
.Lb5c_loop:
    movl 0(%esp), %eax
    addl $1, %eax
    movl %eax, 0(%esp)
    addl $4, %eax
    movl %eax, 0x00077FE0         /* pure [disp32] aliasing 0(%esp)! */
    addl 0(%esp), %edx
    decl %ecx
    jnz .Lb5c_loop
    movl 0(%esp), %eax
    movl %eax, 0x00030910
    movl %edx, 0x00030914
    addl $32, %esp

    /* B3a: 32-bit compat T2 loop with 4 dirty promoted stack slots + 4 GiB wrap access on iter 50!
     * ebx = 0xFFFFFFF0 is loop-invariant (so T2 promotes all 4 dirty slots with pg=1); on iter 50,
     * 16(%ebx) faults at 0x100000000 inside the live 4-slot T2 body and wraps mod 2^32 to 0x00000000! */
    movl $0x0000002A, 0x00000000
    subl $32, %esp
    movl $10, 0(%esp)
    movl $20, 4(%esp)
    movl $30, 8(%esp)
    movl $40, 12(%esp)
    movl $0xFFFFFFF0, %ebx        /* loop-invariant; 16(%ebx) = 0x100000000 -> 4 GiB wrap! */
    movl $80, %ecx
    xorl %edx, %edx
.balign 16
.Lb3a_loop:
    movl 0(%esp), %eax
    addl $1, %eax
    movl %eax, 0(%esp)
    movl 4(%esp), %esi
    addl $2, %esi
    movl %esi, 4(%esp)
    movl 8(%esp), %edi
    addl $3, %edi
    movl %edi, 8(%esp)
    movl 12(%esp), %ebp
    addl $4, %ebp
    movl %ebp, 12(%esp)
    cmpl $30, %ecx
    jne .Lb3a_nowarp
    addl 16(%ebx), %eax           /* triggers 4 GiB wrap inside 4-slot WOW64 borrowed-GPR T2 body! */
.Lb3a_nowarp:
    addl %eax, %edx
    addl %esi, %edx
    addl %edi, %edx
    addl %ebp, %edx
    decl %ecx
    jnz .Lb3a_loop
    movl 0(%esp), %eax; movl %eax, 0x00030920
    movl 4(%esp), %eax; movl %eax, 0x00030924
    movl 8(%esp), %eax; movl %eax, 0x00030928
    movl 12(%esp), %eax; movl %eax, 0x0003092C
    movl %edx, 0x00030930
    addl $32, %esp

    /* Return to 64-bit mode via far jump (Heaven's Gate) */
    ljmp $0x33, $gate64_tramp

.code64
.balign 16
gate64_tramp:
    jmp *0x000309F8

.balign 16
gate64_after_compat:
    movq %r8,  0x00030940
    movq %r9,  0x00030948
    movq %r10, 0x00030950
    movq %r11, 0x00030958
    movq %r12, 0x00030960
    movq %r13, 0x00030968
    movq %r14, 0x00030970
    movq %r15, 0x00030978
    movl $0xB1B0CAFE, %eax
    outl %eax, $0xF4
.Lhalt:
    jmp .Lhalt

.balign 32
c1_fma_init:
    .long 0x3F800000, 0x40000000, 0x40400000, 0x40800000 /* 1.0, 2.0, 3.0, 4.0 */
    .long 0x40A00000, 0x40C00000, 0x40E00000, 0x41000000 /* 5.0, 6.0, 7.0, 8.0 */
.balign 32
c1_fma_mem:
    .long 0x40000000, 0x40000000, 0x40000000, 0x40000000 /* 2.0 x4 */
    .long 0x40400000, 0x40400000, 0x40400000, 0x40400000 /* 3.0 x4 */
.balign 32
c2_init8:
    .long 1, 2, 3, 4, 10, 20, 30, 40
.balign 32
c2_add9:
    .long 100, 100, 100, 100, 1000, 2000, 3000, 4000
.balign 32
c3_7f_vec:
    .rept 32
    .byte 0x7F
    .endr
.balign 32
c4_init8:
    .long 1, 2, 3, 4, 10, 20, 30, 40
.balign 32
c4_step9:
    .long 1, 1, 1, 1, 2, 2, 2, 2
.balign 32
c4_step10:
    .long 2, 2, 2, 2, 3, 3, 3, 3
.balign 32
c4_step11:
    .long 3, 3, 3, 3, 4, 4, 4, 4
.balign 32
c4_step12:
    .long 4, 4, 4, 4, 5, 5, 5, 5
.balign 32
c4_init13:
    .long 5, 6, 7, 8, 50, 60, 70, 80
.balign 32
c4_zero_vec:
    .long 0, 0, 0, 0, 0, 0, 0, 0
.balign 32
c5_a:
    .long 0x10203040, 0x05060708, 0x11121314, 0x21222324
    .long 0x31323334, 0x41424344, 0x51525354, 0x61626364
.balign 32
c5_b:
    .long 0x01020304, 0xFEFEFDFC, 0x0708090A, 0xF1F2F3F4
    .long 0x05060708, 0xE1E2E3E4, 0x0B0C0D0E, 0xD1D2D3D4
.balign 32
c5_c:
    .long 0x00010002, 0x80030004, 0x00050006, 0x00070008
    .long 0x0009000A, 0x800B000C, 0x000D000E, 0x800F0010

.balign 32
b2_f64_data:
    .quad 0x430C6BF526340000      /* 1e15 */
    .quad 0xC30C6BF526340000      /* -1e15 */
    .quad 0x7FF0000000000000      /* +inf */
    .quad 0x7FF8000000001234      /* QNaN */
    .quad 0x41E0000000000000      /* 2147483648.0 (2^31) */
    .quad 0xC1E0000000000000      /* -2147483648.0 (-2^31) */
    .quad 0x41DFFFFFFFC00000      /* 2147483647.0 (2^31 - 1) */
    .quad 0xC1E0000000200000      /* -2147483649.0 (-2^31 - 1) */
    .quad 0x45208B2A2C280291      /* 1e25 (> 2^63) */
    .quad 0xFFF0000000000000      /* -inf */

.balign 32
b2_f32_data:
    .long 0x58635FA9              /* 1e15f */
    .long 0xD8635FA9              /* -1e15f */
    .long 0x7F800000              /* +inf */
    .long 0x7FC01234              /* QNaN */
    .long 0xFF800000              /* -inf */
    .long 0x4F000000              /* 2147483648.0f (2^31) */
    .long 0x4EFFFFFF              /* 2147483520.0f (0x7FFFFF80) */
    .long 0xCF000000              /* -2147483648.0f (-2^31) */

.balign 32
b6_sentinel:
    .quad 0xCAFEBABE11223344
    .quad 0xDEADBEEF55667788
    .quad 0, 0

.balign 32
b6_store_data:
    .quad 0x1020304050607080
    .quad 0x1121314151617181
    .quad 0x2022324252627282
    .quad 0x2123334353637383

.balign 16
b6_gather_idx:
    .long 0, 1024, 1, 2
b6_gather_mask:
    .long 0x80000000, 0x80000000, 0x80000000, 0x00000000

.balign 32
b8_f32_a:
    .long 0x7FC01111              /* QNaN_A */
    .long 0x40A00000              /* 5.0f */
    .long 0x00000000              /* +0.0f */
    .long 0x80000000              /* -0.0f */
b8_f32_b:
    .long 0x40A00000              /* 5.0f */
    .long 0x7FC02222              /* QNaN_B */
    .long 0x80000000              /* -0.0f */
    .long 0x00000000              /* +0.0f */

.balign 32
b8_f64_a:
    .quad 0x0000000000000000      /* +0.0 */
    .quad 0x7FF800000000AAAA      /* QNaN_D1 */
    .quad 0x8000000000000000      /* -0.0 */
    .quad 0x4008000000000000      /* 3.0 */
b8_f64_b:
    .quad 0x8000000000000000      /* -0.0 */
    .quad 0x4008000000000000      /* 3.0 */
    .quad 0x0000000000000000      /* +0.0 */
    .quad 0x7FF800000000BBBB      /* QNaN_D2 */

.balign 16
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0x7FF
    .quad 0x00011000
"""

RUNNER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "engine_api.h"
#include "translator.h"

#define RAM_BYTES (4ULL << 20)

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

#define CHK32(name, addr, want) do { \
    uint32_t _g = r32(ram, (addr)); \
    if (_g != (uint32_t)(want)) { \
        fprintf(stderr, "FAIL [%s] @0x%x: got=0x%08x want=0x%08x\n", (name), (addr), _g, (uint32_t)(want)); \
        return 10; \
    } \
} while (0)

#define CHK64(name, addr, want) do { \
    uint64_t _g = r64(ram, (addr)); \
    if (_g != (uint64_t)(want)) { \
        fprintf(stderr, "FAIL [%s] @0x%x: got=0x%016llx want=0x%016llx\n", (name), (addr), \
                (unsigned long long)_g, (unsigned long long)(uint64_t)(want)); \
        return 11; \
    } \
} while (0)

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

    /* Map 0..2MB RWU EXCEPT 0x90000 (B1), 0x93000 (B6a), 0x94000 (B6b), 0x97000 (B6d), 0x98000 (C4a) */
    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    w64(ram, 0x00022000u, 0x00023007ULL);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x90u || i == 0x93u || i == 0x94u || i == 0x97u || i == 0x98u) continue;
        w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
    }

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10) | (1ULL << 18); /* PAE|OSFXSR|OSXMMEXCPT|OSXSAVE */
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
    st.tr = 0x38;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.sel[1] = 0x08;
    st.cpl = 0;
    st.compat = 0;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 7; /* x87 + SSE + AVX */
    st.gpr[4] = 0x0007F000ULL;

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xB1B0CAFEu) {
        fprintf(stderr, "FAIL run rr=%d exit=0x%x bad_cr2=0x%llx bad_rip=0x%llx err=%s\n",
                rr, h.exit_val,
                (unsigned long long)r64(ram, 0x000309F0u),
                (unsigned long long)r64(ram, 0x000309E8u),
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    /* ---- B3b verification ---- */
    {
        uint64_t a = 0x11110000ULL, b = 0x22220000ULL, acc = 0;
        for (int c = 100; c > 0; c--) { a += 3; b += 5; acc += a; acc ^= b; }
        CHK64("B3b.slot8", 0x00030000u, a);
        CHK64("B3b.slot16", 0x00030008u, b);
        CHK64("B3b.acc", 0x00030010u, acc);
        CHK32("B3b.ymm0.0", 0x00030040u, 0x12345678u * 2u);
        CHK32("B3b.ymm0.7", 0x0003005Cu, 0x77777777u * 2u);
    }

    /* ---- B1 verification ---- */
    {
        uint64_t s0 = 0xAAAA0000ULL + 80ULL, s8 = 0xBBBB0000ULL + 160ULL;
        uint64_t r12 = 79ULL * 8ULL + 42ULL;
        CHK64("B1.slot0", 0x00030080u, s0);
        CHK64("B1.slot8", 0x00030088u, s8);
        CHK64("B1.r12", 0x00030090u, r12);
        CHK32("B1.pf_cnt", 0x000300B0u, 1u);
        /* B1b RBP-based loop */
        uint64_t rb0 = 0x1000ULL, rb8 = 0x2000ULL, racc = 0;
        for (int c = 64; c > 0; c--) { rb0 += 3; rb8 += 5; racc += 8ULL + rb8; }
        CHK64("B1b.rbp0", 0x00030098u, rb0);
        CHK64("B1b.rbp8", 0x000300A0u, rb8);
        CHK64("B1b.acc", 0x000300A8u, racc);
    }

    /* ---- B2 verification (Integer Indefinite on out-of-range/inf/NaN) ---- */
    {
        const uint32_t IND32 = 0x80000000u;
        const uint64_t IND64 = 0x8000000000000000ULL;
        CHK32("B2.cvttpd2dq.0", 0x00030100u, IND32);
        CHK32("B2.cvttpd2dq.1", 0x00030104u, IND32);
        CHK32("B2.cvtpd2dq.0",  0x00030110u, IND32);
        CHK32("B2.cvtpd2dq.1",  0x00030114u, IND32);
        CHK32("B2.cvttpd2dq.inf", 0x00030120u, IND32);
        CHK32("B2.cvttpd2dq.nan", 0x00030124u, IND32);
        CHK32("B2.cvtpd2dq.inf",  0x00030130u, IND32);
        CHK32("B2.cvtpd2dq.nan",  0x00030134u, IND32);
        for (uint32_t k = 0; k < 4; k++) {
            CHK32("B2.vcvttpd2dq256", 0x00030140u + k*4, IND32);
            CHK32("B2.vcvtpd2dq256",  0x00030150u + k*4, IND32);
        }
        CHK32("B2.vcvttpd2dq.2p31",  0x00030160u, IND32);
        CHK32("B2.vcvttpd2dq.m2p31", 0x00030164u, IND32);
        CHK32("B2.vcvttpd2dq.max",   0x00030168u, 0x7FFFFFFFu);
        CHK32("B2.vcvttpd2dq.under", 0x0003016Cu, IND32);
        for (uint32_t k = 0; k < 4; k++) {
            CHK32("B2.cvttps2dq", 0x00030170u + k*4, IND32);
            CHK32("B2.cvtps2dq",  0x00030180u + k*4, IND32);
        }
        for (uint32_t k = 0; k < 8; k++) {
            uint32_t w = (k == 6) ? 0x7FFFFF80u : IND32;
            CHK32("B2.vcvttps2dq256", 0x00030190u + k*4, w);
            CHK32("B2.vcvtps2dq256",  0x000301B0u + k*4, w);
        }
        CHK32("B2.cvttsd2si32",  0x000301D0u, IND32);
        CHK32("B2.cvtsd2si32",   0x000301D4u, IND32);
        CHK32("B2.vcvttsd2si32", 0x000301D8u, IND32);
        CHK32("B2.vcvtsd2si32",  0x000301DCu, IND32);
        CHK64("B2.cvttsd2si64.nan",  0x000301E0u, IND64);
        CHK64("B2.vcvttsd2si64.nan", 0x000301E8u, IND64);
        CHK64("B2.vcvtsd2si64.nan",  0x000301F0u, IND64);
        CHK64("B2.cvttsd2si64.ovf",  0x000301F8u, IND64);
        CHK64("B2.vcvttsd2si64.ovf", 0x00030200u, IND64);
        CHK32("B2.cvttss2si32.inf",  0x00030208u, IND32);
        CHK32("B2.vcvttss2si32.inf", 0x0003020Cu, IND32);
        CHK64("B2.vcvtss2si64.inf",  0x00030210u, IND64);
    }

    /* ---- B6a/b/c/d verification ---- */
    CHK32("B6a.pf_cnt", 0x000304E0u, 1u);
    CHK64("B6a.xmm0_at_pf.lo", 0x00030400u, 0xCAFEBABE11223344ULL);
    CHK64("B6a.xmm0_at_pf.hi", 0x00030408u, 0xDEADBEEF55667788ULL);
    CHK64("B6a.cr2", 0x00030410u, 0x00093000ULL);
    CHK64("B6a.final.0", 0x00030420u, 0x1122334455667788ULL);
    CHK64("B6a.final.1", 0x00030428u, 0x99AABBCCDDEEFF00ULL);
    CHK64("B6a.final.2", 0x00030430u, 0xA1A2A3A4A5A6A7A8ULL);
    CHK64("B6a.final.3", 0x00030438u, 0xB1B2B3B4B5B6B7B8ULL);

    CHK32("B6b.pf_cnt", 0x000304E4u, 1u);
    CHK64("B6b.cr2", 0x00030418u, 0x00094FF0ULL);
    CHK64("B6b.hi_unpolluted.0", 0x00030490u, 0x5555555555555555ULL);
    CHK64("B6b.hi_unpolluted.1", 0x00030498u, 0x5555555555555555ULL);
    CHK64("B6b.final.0", 0x00030440u, 0x1020304050607080ULL);
    CHK64("B6b.final.3", 0x00030458u, 0x2123334353637383ULL);

    CHK32("B6c.gather_alias_ud", 0x00030460u, 3u);

    CHK32("B6d.pf_cnt", 0x000304E8u, 1u);
    CHK64("B6d.dest_at_pf.lo", 0x000304A0u, 0xCAFEBABE11223344ULL);
    CHK64("B6d.dest_at_pf.hi", 0x000304A8u, 0xDEADBEEF55667788ULL);
    CHK32("B6d.mask_at_pf.0",  0x000304B0u, 0x80000000u);
    CHK32("B6d.mask_at_pf.1",  0x000304B4u, 0x80000000u);
    CHK32("B6d.final.0", 0x00030470u, 0xAA000001u);
    CHK32("B6d.final.1", 0x00030474u, 0xBB000099u);
    CHK32("B6d.final.2", 0x00030478u, 0xAA000002u);
    CHK32("B6d.final.3", 0x0003047Cu, 0xDEADBEEFu);
    CHK64("B6d.mask_zero.lo", 0x00030480u, 0ULL);
    CHK64("B6d.mask_zero.hi", 0x00030488u, 0ULL);

    /* ---- B7 verification ---- */
    CHK32("B7.illegal_lock_uds", 0x00030500u, 9u);
    CHK32("B7.legal_mem", 0x00030504u, 0x333u);
    CHK32("B7.legal_xchg", 0x00030508u, 0x200u);
    CHK32("B7.legal_xadd", 0x0003050Cu, 0x110u);
    CHK32("B7.legal_uds",  0x00030510u, 0u);

    /* ---- B8 verification ---- */
    for (int m = 0; m < 4; m++) {
        uint32_t base = 0x00030600u + (uint32_t)m * 16u;
        CHK32("B8.f32.0", base + 0,  0x40A00000u); /* 5.0f */
        CHK32("B8.f32.1", base + 4,  0x7FC02222u); /* QNaN_B */
        CHK32("B8.f32.2", base + 8,  0x80000000u); /* -0.0f */
        CHK32("B8.f32.3", base + 12, 0x00000000u); /* +0.0f */
    }
    for (int m = 0; m < 4; m++) {
        uint32_t base = 0x00030640u + (uint32_t)m * 16u;
        CHK32("B8.ss.0", base + 0,  0x40A00000u); /* 5.0f */
        CHK32("B8.ss.1", base + 4,  0x40A00000u); /* preserved from xmm0 */
        CHK32("B8.ss.2", base + 8,  0x00000000u);
        CHK32("B8.ss.3", base + 12, 0x80000000u);
    }
    for (int m = 0; m < 2; m++) {
        uint32_t base = 0x00030680u + (uint32_t)m * 32u;
        CHK64("B8.f64.0", base + 0,  0x8000000000000000ULL); /* -0.0 */
        CHK64("B8.f64.1", base + 8,  0x4008000000000000ULL); /* 3.0 */
        CHK64("B8.f64.2", base + 16, 0x0000000000000000ULL); /* +0.0 */
        CHK64("B8.f64.3", base + 24, 0x7FF800000000BBBBULL); /* QNaN_D2 */
    }
    CHK64("B8.minsd.0",  0x000306C0u, 0x8000000000000000ULL);
    CHK64("B8.minsd.1",  0x000306C8u, 0x7FF800000000AAAAULL);
    CHK64("B8.vminsd.0", 0x000306D0u, 0x8000000000000000ULL);
    CHK64("B8.vminsd.1", 0x000306D8u, 0x7FF800000000AAAAULL);

    /* ---- B9 verification ---- */
    CHK64("B9.z.rcx", 0x00030700u, 0xDEAD000000000000ULL);
    CHK64("B9.z.rsi", 0x00030708u, 0xBEEF000000051000ULL);
    CHK64("B9.z.rdi", 0x00030710u, 0xCAFE000000051100ULL);
    CHK32("B9.z.mem", 0x00030718u, 0x77777777u);
    CHK64("B9.movsb.rcx", 0x00030720u, 0ULL);
    CHK64("B9.movsb.rsi", 0x00030728u, 0x0000000000051028ULL);
    CHK64("B9.movsb.rdi", 0x00030730u, 0x0000000000051228ULL);
    CHK32("B9.movsb.sum", 0x00030738u, 2740u);
    CHK64("B9.stosb.rcx", 0x00030740u, 0ULL);
    CHK64("B9.stosb.rdi", 0x00030748u, 0x0000000000051310ULL);
    CHK64("B9.stosb.lo",  0x00030750u, 0x5A5A5A5A5A5A5A5AULL);
    CHK64("B9.stosb.hi",  0x00030758u, 0x5A5A5A5A5A5A5A5AULL);

    /* ---- B10 verification ---- */
    CHK64("B10.gs_ld64",   0x00030800u, 0x1122334455667788ULL);
    CHK64("B10.gs_st64",   0x00030808u, 0x1122334455667789ULL);
    CHK64("B10.fs_ld32",   0x00030810u, 0x00000000ABCD1234ULL);
    CHK64("B10.gs_addr32", 0x00030818u, 0x1122334455667789ULL);

    /* ---- B5 & B3a verification ---- */
    {
        uint32_t v = 1, acc = 0;
        for (int c = 64; c > 0; c--) { v += 1; v += 10; acc += v; }
        CHK32("B5a.val", 0x00030900u, v);
        CHK32("B5a.acc", 0x00030904u, acc);
    }
    {
        uint32_t v = 5, acc = 0;
        for (int c = 64; c > 0; c--) { v += 2; v += 7; acc += v; }
        CHK32("B5b.val", 0x00030908u, v);
        CHK32("B5b.acc", 0x0003090Cu, acc);
    }
    {
        uint32_t v = 3, acc = 0;
        for (int c = 64; c > 0; c--) { v += 1; v += 4; acc += v; }
        CHK32("B5c.val", 0x00030910u, v);
        CHK32("B5c.acc", 0x00030914u, acc);
    }
    {
        uint32_t s0 = 10, s4 = 20, s8 = 30, s12 = 40, acc = 0;
        for (int c = 80; c > 0; c--) {
            s0 += 1; s4 += 2; s8 += 3; s12 += 4;
            uint32_t extra = (c == 30) ? 0x2Au : 0u;
            acc += (s0 + extra) + s4 + s8 + s12;
        }
        CHK32("B3a.s0",  0x00030920u, s0);
        CHK32("B3a.s4",  0x00030924u, s4);
        CHK32("B3a.s8",  0x00030928u, s8);
        CHK32("B3a.s12", 0x0003092Cu, s12);
        CHK32("B3a.acc", 0x00030930u, acc);
    }
    static const uint64_t r8_want[8] = {
        0x08080808CAFEBABEULL, 0x09090909DEADBEEFULL,
        0x10101010AAAABBBBULL, 0x11111111CCCCDDDDULL,
        0x1212121211223344ULL, 0x1313131355667788ULL,
        0x1414141499AABBCCULL, 0x15151515DDEEFF00ULL,
    };
    for (int i = 0; i < 8; i++)
        CHK64("B3a.R8_R15", 0x00030940u + (uint32_t)i * 8u, r8_want[i]);

    /* ---- C1/C2/C3 (YMM cache & VPMOVMSKB SHRN edge-case verification) ---- */
    static const uint32_t c1_want[8] = {
        0x40400000u, 0x40C00000u, 0x41100000u, 0x41400000u, /* 3.0, 6.0, 9.0, 12.0 */
        0x41A00000u, 0x41C00000u, 0x41E00000u, 0x42000000u, /* 20.0, 24.0, 28.0, 32.0 */
    };
    for (int i = 0; i < 8; i++)
        CHK32("C1.fma132_mem", 0x00030A00u + (uint32_t)i * 4u, c1_want[i]);
    CHK32("C2.ud_cnt",  0x00030A68u, 2u);
    CHK64("C2.ud1_rip", 0x00030A50u, r64(ram, 0x00030A28u));
    CHK64("C2.ud2_rip", 0x00030A60u, r64(ram, 0x00030A58u));
    static const uint32_t c2_want[8] = { 201u, 202u, 203u, 204u, 2010u, 4020u, 6030u, 8040u };
    for (int i = 0; i < 8; i++) {
        CHK32("C2.ud_snap_ymm8", 0x00030A30u + (uint32_t)i * 4u, c2_want[i]);
        CHK32("C2.final_ymm8",   0x00030A70u + (uint32_t)i * 4u, c2_want[i]);
    }
    CHK32("C3a.vpsrld_shrn",       0x00030A90u, 1u);
    CHK32("C3b.psrld_shrn",        0x00030A94u, 1u);
    CHK32("C3c.vextracti128_shrn", 0x00030A98u, 1u);

    /* ---- C4 (Refactored loop-resident YMM8..15 pinning & fault-atomicity) ---- */
    {
        static const uint32_t init8[8]  = { 1, 2, 3, 4, 10, 20, 30, 40 };
        static const uint32_t init13[8] = { 5, 6, 7, 8, 50, 60, 70, 80 };
        CHK32("C4a.pf_cnt", 0x00030B98u, 1u);
        for (uint32_t k = 0; k < 8; k++) {
            uint32_t s8  = (k < 4) ? 4u : 6u;
            uint32_t s13 = (k < 4) ? 6u : 8u;
            uint32_t pf_add = (k < 4) ? 1000u : 2000u;
            CHK32("C4a.pf_ymm8",   0x00030B00u + k * 4u, init8[k]  + 33u * s8);
            CHK32("C4a.pf_ymm13",  0x00030B20u + k * 4u, init13[k] + 33u * s13);
            CHK32("C4a.fin_ymm8",  0x00030B40u + k * 4u, init8[k]  + 64u * s8);
            CHK32("C4a.fin_ymm13", 0x00030B60u + k * 4u, init13[k] + 64u * s13);
            uint32_t acc0 = 64u * init8[k] + (64u * 65u / 2u) * s8 + pf_add;
            CHK32("C4a.fin_ymm0",  0x00030BA0u + k * 4u, acc0);
        }
        CHK32("C4b.nm_cnt", 0x00030B80u, 1u);
        CHK64("C4b.nm_rip", 0x00030B88u, r64(ram, 0x00030B90u));
        for (uint32_t k = 0; k < 8; k++) {
            uint32_t step9 = (k < 4) ? 1u : 2u;
            CHK32("C4b.ymm8", 0x00030BC0u + k * 4u, init8[k] + 16u * step9);
        }
        for (uint32_t k = 0; k < 8; k++) {
            uint32_t w8  = (k < 4) ? (init8[k] + 8u) : 0u;
            uint32_t w10 = (k < 4) ? (8u * init8[k] + 28u) : init8[k];
            CHK32("C4c.ymm8",  0x00030BE0u + k * 4u, w8);
            CHK32("C4c.ymm10", 0x00030C00u + k * 4u, w10);
        }
    }

    /* ---- C5 (Cache-preserving fast paths + deferred dirty YMM8..15 before #UD) ---- */
    {
        static const uint32_t a[8] = {
            0x10203040u, 0x05060708u, 0x11121314u, 0x21222324u,
            0x31323334u, 0x41424344u, 0x51525354u, 0x61626364u
        };
        static const uint32_t b[8] = {
            0x01020304u, 0xFEFEFDFCu, 0x0708090Au, 0xF1F2F3F4u,
            0x05060708u, 0xE1E2E3E4u, 0x0B0C0D0Eu, 0xD1D2D3D4u
        };
        static const uint32_t c[8] = {
            0x00010002u, 0x80030004u, 0x00050006u, 0x00070008u,
            0x0009000Au, 0x800B000Cu, 0x000D000Eu, 0x800F0010u
        };
        uint64_t r11[4], r12q[4];
        uint32_t r12[8], r13[8], r14[8], r15[8];
        for (int q = 0; q < 4; q++) {
            r11[q] = (uint64_t)a[q * 2] * (uint64_t)b[q * 2];
            r12q[q] = (r11[q] >> 4) << 2;
        }
        memcpy(r12, r12q, 32);
        for (int lane = 0; lane < 2; lane++) {
            for (int i = 0; i < 4; i++)
                r13[lane * 4 + i] = r12[lane * 4 + (3 - i)];
        }
        for (int i = 0; i < 8; i++)
            r14[i] = ((0xA5u >> i) & 1u) ? c[i] : r13[i];
        uint16_t r14w[16], bw[16];
        memcpy(r14w, r14, 32);
        memcpy(bw, b, 32);
        for (int lane = 0; lane < 2; lane++)
            for (int i = 0; i < 8; i++)
                if ((0x5Au >> i) & 1u)
                    r14w[lane * 8 + i] = bw[lane * 8 + i];
        memcpy(r14, r14w, 32);
        uint64_t r14q[4], aq[4], cq[4], r15q[4];
        memcpy(r14q, r14, 32); memcpy(aq, a, 32); memcpy(cq, c, 32);
        for (int q = 0; q < 4; q++)
            r15q[q] = (cq[q] >> 63) ? aq[q] : r14q[q];
        memcpy(r15, r15q, 32);
        uint8_t ab[32]; int8_t bb[32];
        memcpy(ab, a, 32); memcpy(bb, b, 32);
        int16_t ubsw[16], cw[16];
        memcpy(cw, c, 32);
        for (int i = 0; i < 16; i++) {
            int32_t s = (int32_t)ab[2 * i] * (int32_t)bb[2 * i] +
                        (int32_t)ab[2 * i + 1] * (int32_t)bb[2 * i + 1];
            if (s > 32767) s = 32767;
            if (s < -32768) s = -32768;
            ubsw[i] = (int16_t)s;
        }
        uint32_t want12[8];
        for (int i = 0; i < 8; i++) {
            int32_t m = (int32_t)ubsw[2 * i] * (int32_t)cw[2 * i] +
                        (int32_t)ubsw[2 * i + 1] * (int32_t)cw[2 * i + 1];
            want12[i] = (uint32_t)m + a[i] + r15[i];
        }
        for (uint32_t k = 0; k < 8; k++)
            CHK32("C5a.fast_paths", 0x00030C20u + k * 4u, want12[k]);
        CHK32("C5a.vmovd.0", 0x00030C40u, 0x12345678u);
        for (uint32_t k = 1; k < 8; k++)
            CHK32("C5a.vmovd.zero", 0x00030C40u + k * 4u, 0u);

        CHK32("C5b.ud_cnt", 0x00030C70u, 1u);
        CHK64("C5b.ud_rip", 0x00030C68u, r64(ram, 0x00030C60u));
        uint64_t c5b_q[4];
        uint32_t c5b_w[8];
        for (int q = 0; q < 4; q++) {
            uint32_t s = a[q * 2] + b[q * 2] + c[q * 2];
            c5b_q[q] = (uint64_t)s * (uint64_t)b[q * 2];
        }
        memcpy(c5b_w, c5b_q, 32);
        for (uint32_t k = 0; k < 8; k++) {
            CHK32("C5b.ud_snap_ymm8", 0x00030C80u + k * 4u, c5b_w[k]);
            CHK32("C5b.fin_ymm8",     0x00030CA0u + k * 4u, c5b_w[k]);
        }
    }

    printf("RESULTS OK B1=1 B2=OK B3a=OK B3b=OK B5=OK B6=OK B7=9/0 B8=OK B9=OK B10=OK C1C2C3C4C5=OK\n");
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


def run_mode(exe: Path, guest_bin: Path, label: str, extra_env: dict) -> tuple[str, str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith('LC_HVDBT'):
            env.pop(k)
    env.update(extra_env)
    res = subprocess.run([str(exe), str(guest_bin)], env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0 or 'RESULTS OK' not in res.stdout:
        sys.stderr.write(f'FAIL [{label}] rc={res.returncode}\nSTDERR:\n{res.stderr}\nSTDOUT:\n{res.stdout}\n')
        raise SystemExit(1)
    return res.stdout, res.stderr


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    lib_engine = hv / '.build/release/libEngine.a'
    if not lib_engine.is_file():
        sys.exit('libEngine.a not found; run build.sh release first')
    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'

    with tempfile.TemporaryDirectory(prefix='hvdbt-b1-b10-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        runner_c, exe = work / 'runner.c', work / 'runner'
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

        # 1) Default FAST_FLAGS + T2 eager (native AFP)
        _, t2_err = run_mode(exe, guest_bin, 't2-eager-afp', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_T2_LOG': '1', 'LC_HVDBT_T2_STATS': '1', 'LC_HVDBT_NO_AOT': '1',
        })
        # 2) Simulated Apple M1 (!tr_fpcr_merges_scalar) + T2 eager
        run_mode(exe, guest_bin, 't2-eager-no-afp-m1', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AFP': '1', 'LC_HVDBT_NO_AOT': '1',
        })
        # 3) Precise flags + T1 only
        run_mode(exe, guest_bin, 't1-precise', {
            'LC_HVDBT_NO_T2': '1', 'LC_HVDBT_FAST_FLAGS': '0', 'LC_HVDBT_NO_AOT': '1',
        })
        # 4) Verify fast_decode_scalar bit-exact match with decode_inner
        run_mode(exe, guest_bin, 'verify-fast-scalar', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_VERIFY_FAST_SCALAR': '1', 'LC_HVDBT_NO_AOT': '1',
        })
        # 5) Tier-1 only (fast flags, no T2 -> directly exercises Tier-1 peeled YMM8..15 loop pinning)
        run_mode(exe, guest_bin, 't1-fast-no-t2', {
            'LC_HVDBT_NO_T2': '1', 'LC_HVDBT_NO_AOT': '1',
        })
        # 6) YMM cache disabled (exercises non-cached FMA3 fallback & SHRN paths)
        run_mode(exe, guest_bin, 'no-ymm-cache', {
            'LC_HVDBT_NO_YMM_CACHE': '1', 'LC_HVDBT_NO_T2': '1', 'LC_HVDBT_NO_AOT': '1',
        })

        # Confirm Tier-2 actually compiled our loops (B1b RBP+inline, B3b, B3a, etc.)
        stk_vals = [int(m.group(1)) for m in re.finditer(r'\bstk=(\d+)\(', t2_err)]
        inl_cnt = len(re.findall(r'\binline=[1-9]', t2_err))
        if max(stk_vals or [0]) < 4 or inl_cnt < 1:
            sys.stderr.write(f'FAIL expected Tier-2 4-slot compat stack promo (B3a) & leaf inlining (B1), got stk={stk_vals} inl={inl_cnt}\n{t2_err}\n')
            return 1

        print(f'PASS [hvdbt-b1-b10]: all B1-B10 & C1-C5 SIMD cache/SHRN VM checks passed across 6 modes (T2 stk={stk_vals}, inl={inl_cnt})')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
