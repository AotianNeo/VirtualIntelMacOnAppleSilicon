#!/usr/bin/env python3
"""Deterministic correctness + paired A/B benchmark test for Wave 2 HVDBT optimizations:
  2.1: 64-bit Tier-2 Cold Guest GPR Borrowing (6-slot stack promotion + #PF/preheader #PF/async IRQ unwind + AOT)
  2.2: (V)PMOVMSKB (128b & 256b, known-mask & arbitrary non-mask bytes) + TEST/CMP 0 + JE/JNE & TZCNT/BSF -> NEON SHRN
  2.3: FEAT_FlagM2 RMIF for 32-bit/64-bit dual ADCX/ADOX chains + SETF8/SETF16 narrow OR/XOR flags
  2.4: Constant-mask PEXT/PDEP branchless UBFX/BFI unrolling (0, all-1s, 1..6 runs, >6 runs fallback, dst==src)
"""
import os
import re
import statistics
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

    /* Install IDT entry 14 (#PF) and entry 0x40 (async IRQ) */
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

    movq $0x0007F000, 0x00012004 /* TSS RSP0 */

    /* Drop to Ring-3 64-bit user mode (CS=0x33, SS=0x2B, IF=1, IOPL=3) so Tier-2 64-bit user loops run */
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

/* Check R8..R15 sentinels inside Ring-0 trap/IRQ handlers without clobbering any GPR */
.macro CHECK_R8_R15 fail_slot
    pushq %rax
    movabsq $0x08080808CAFEBABE, %rax; cmpq %rax, %r8;  jne 9f
    movabsq $0x09090909DEADBEEF, %rax; cmpq %rax, %r9;  jne 9f
    movabsq $0x10101010AAAABBBB, %rax; cmpq %rax, %r10; jne 9f
    movabsq $0x11111111CCCCDDDD, %rax; cmpq %rax, %r11; jne 9f
    movabsq $0x1212121200288000, %rax; cmpq %rax, %r12; jne 9f
    movabsq $0x131313130009FDA0, %rax; cmpq %rax, %r13; jne 9f
    movabsq $0x1414141455667788, %rax; cmpq %rax, %r14; jne 9f
    movabsq $0x1515151599AABBCC, %rax; cmpq %rax, %r15; jne 9f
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

    /* Case A: 0x90000 -> body #PF inside 6-slot 64-bit borrowed-GPR RW loop */
    cmpq $0x00090000, %rax
    jne .Lpf_pre
    incl 0x00030110
    /* Snapshot all 6 flushed 64-bit stack slots [rbp-8..-48] at trap time */
    movq -8(%rbp),  %rcx; movq %rcx, 0x00030300
    movq -16(%rbp), %rcx; movq %rcx, 0x00030308
    movq -24(%rbp), %rcx; movq %rcx, 0x00030310
    movq -32(%rbp), %rcx; movq %rcx, 0x00030318
    movq -40(%rbp), %rcx; movq %rcx, 0x00030320
    movq -48(%rbp), %rcx; movq %rcx, 0x00030328
    movq $0x00090007, 0x00023000 + 0x90*8
    invlpg 0x00090000
    jmp .Lpf_ret

.Lpf_pre:
    /* Case B: 0x8F000 -> preheader #PF (slot 0 on 0x8EFF8 loaded, slot 1 on 0x8F000 #PFs) */
    cmpq $0x0008F000, %rax
    jne .Lpf_bad
    incl 0x00030118
    movq -8(%rbp), %rcx
    movq %rcx, 0x00030120 /* must equal unmodified initial value 0xCAFE0001CAFE0001 */
    movq $0x0008F007, 0x00023000 + 0x8F*8
    invlpg 0x0008F000
    jmp .Lpf_ret

.Lpf_bad:
    incl 0x00030184
    movq %cr2, %rax
    movq %rax, 0x000301F0
    movq 32(%rsp), %rax
    movq %rax, 0x000301F8
    movl $0xBAD00001, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.Lpf_ret:
    popq %rcx
    popq %rbx
    popq %rax
    addq $8, %rsp
    iretq

.balign 16
irq40_handler:
    CHECK_R8_R15 0x00030188
    incl 0x00030190
    iretq

.balign 16
user64_main:
    /* Set R8..R15 sentinels */
    movabsq $0x08080808CAFEBABE, %r8
    movabsq $0x09090909DEADBEEF, %r9
    movabsq $0x10101010AAAABBBB, %r10
    movabsq $0x11111111CCCCDDDD, %r11
    movabsq $0x1212121200288000, %r12
    movabsq $0x131313130009FDA0, %r13
    movabsq $0x1414141455667788, %r14
    movabsq $0x1515151599AABBCC, %r15

    /* =====================================================================
     * TEST 2.1a: 64-bit 6-slot stack promotion (S5 clobbered by shl %cl!) + body #PF + async IRQ
     * Uses only RAX, RBX, RCX, RDX, RSI, RDI, RBP (R8..R15 untouched -> 6 borrowed cold GPRs!)
     * ===================================================================== */
    movq $0x00087000, %rbp
    movq $0x101, -8(%rbp)
    movq $0x202, -16(%rbp)
    movq $0x303, -24(%rbp)
    movq $0x404, -32(%rbp)
    movq $0x505, -40(%rbp)
    movq $0x606, -48(%rbp)

    /* Arm async IRQ 0x40 during loop */
    movl $1, %eax
    outl %eax, $0xF5

    /* Start timer 0 (Wave 2.1 6-slot 64-bit loop) */
    movl $0x10, %eax
    outl %eax, $0xF6

    movq $0x00090000, %rsi /* unmapped page for body #PF on iter == 500 */
    movq $300000, %rdi     /* enough iterations for T2 + async IRQs + clean timing */
    xorl %edx, %edx
.balign 16
.L_w21_body:
    movq -8(%rbp),  %rax
    addq $1, %rax
    movq %rax, -8(%rbp)

    movq -16(%rbp), %rbx
    addq %rax, %rbx
    movq %rbx, -16(%rbp)

    movq -24(%rbp), %rax
    movl $1, %ecx
    shlq %cl, %rax          /* clobbers S5 -> forces borrowed cold GPRs! */
    xorq %rbx, %rax
    movq %rax, -24(%rbp)

    movq -32(%rbp), %rbx
    addq %rax, %rbx
    movq %rbx, -32(%rbp)

    movq -40(%rbp), %rax
    xorq %rbx, %rax
    movq %rax, -40(%rbp)

    movq -48(%rbp), %rbx
    addq %rax, %rbx
    movq %rbx, -48(%rbp)
    addq %rbx, %rdx

    cmpq $299500, %rdi
    jne .L_w21_nopf
    movq (%rsi), %rax       /* triggers body #PF on 0x90000! */
    addq %rax, %rdx
.L_w21_nopf:
    decq %rdi
    jnz .L_w21_body

    /* Stop timer 0 and disarm IRQ */
    movl $0x20, %eax
    outl %eax, $0xF6
    xorl %eax, %eax
    outl %eax, $0xF5

    /* Save 2.1a checksum and final 6 slots */
    movq %rdx, 0x00030000
    movq -8(%rbp),  %rax; movq %rax, 0x00030008
    movq -16(%rbp), %rax; movq %rax, 0x00030010
    movq -24(%rbp), %rax; movq %rax, 0x00030018
    movq -32(%rbp), %rax; movq %rax, 0x00030020
    movq -40(%rbp), %rax; movq %rax, 0x00030028
    movq -48(%rbp), %rax; movq %rax, 0x00030030

    /* =====================================================================
     * TEST 2.1b: Preheader #PF across page boundary (slot 0 on 0x8EFF8, slot 1 on 0x8F000 unmapped!)
     * Warm call 1 on mapped 0x8E800 so T2_EAGER compiles & patches the loop, then call 2 enters
     * the patched Tier-2 preheader directly with 0x8F000 unmapped!
     * ===================================================================== */
    movq $0x0008E800, %rbp
    movq $0x1111, -8(%rbp)
    movq $0x2222, 0(%rbp)
    movq $64, %rdi
    xorl %edx, %edx
    call .L_w21_pre_fn

    movq $0x0008F000, %rbp
    movabsq $0xCAFE0001CAFE0001, %rax
    movq %rax, -8(%rbp)
    /* 0(%rbp) == 0x8F000 is unmapped! Tier-2 preheader loads slot 0 (-8) then #PFs on slot 1 (0)! */
    movq $64, %rdi
    call .L_w21_pre_fn
    movq %rdx, 0x00030038
    jmp .L_w21_pre_done

.balign 16
.L_w21_pre_fn:
.L_w21_pre:
    movq -8(%rbp), %rax
    movq 0(%rbp), %rbx
    addq $3, %rax
    addq %rax, %rbx
    movq %rax, -8(%rbp)
    movq %rbx, 0(%rbp)
    addq %rbx, %rdx
    decq %rdi
    jnz .L_w21_pre
    ret

.L_w21_pre_done:

    /* Verify R8..R15 still intact after Wave 2.1 */
    movq %r8,  0x00030200
    movq %r9,  0x00030208
    movq %r10, 0x00030210
    movq %r11, 0x00030218
    movq %r12, 0x00030220
    movq %r13, 0x00030228
    movq %r14, 0x00030230
    movq %r15, 0x00030238

    /* =====================================================================
     * TEST 2.2: (V)PMOVMSKB + TEST/CMP 0 + JE/JNE & TZCNT/BSF (known-mask & non-mask!)
     * ===================================================================== */
    /* Prepare 64 KiB buffer at 0x000A0000 filled with 0x41 ('A'), with 0x00 needles every 1024B */
    movq $0x000A0000, %rdi
    movl $0x41414141, %eax
    movl $16384, %ecx
.L_fill_buf:
    movl %eax, (%rdi)
    addq $4, %rdi
    decl %ecx
    jnz .L_fill_buf
    /* Place needles (0x00) at offsets 1021, 2045, ..., 65533 and one high-bit non-mask byte 0x80 at 0x000B1000 */
    movq $0x000A0000, %rdi
    movl $64, %ecx
.L_place_needles:
    movb $0x00, 1021(%rdi)
    addq $1024, %rdi
    decl %ecx
    jnz .L_place_needles

    /* 2.2a Correctness: non-mask arbitrary bytes (0x7F vs 0x80, 0x01..0x7F has bit 7 == 0!) */
    /* Wait: if SHRN ran WITHOUT cmlt on 0x0F/0x7F, SHRN #4 would be NON-ZERO even though PMOVMSKB == 0! */
    movq $0x000B1000, %rdi
    movabsq $0x7F7E7D7C7B7A7978, %rax
    movq %rax, 0(%rdi)
    movabsq $0x0F1F2F3F4F5F6F7F, %rax
    movq %rax, 8(%rdi)
    movq %rax, 16(%rdi)
    movq %rax, 24(%rdi)
    vmovdqu 0(%rdi), %xmm0
    vmovdqu 0(%rdi), %ymm1
    xorl %edx, %edx

    /* Non-mask 128b PMOVMSKB (all bit7==0 -> must take JE and rd==0!) */
    pmovmskb %xmm0, %eax
    testl %eax, %eax
    je .L_nm128_z_ok
    orq $1, %rdx
.L_nm128_z_ok:
    shlq $16, %rax
    orq %rax, %rdx

    /* Non-mask 256b VPMOVMSKB (all bit7==0 -> must NOT take JNE and rd==0!) */
    vpmovmskb %ymm1, %eax
    testl %eax, %eax
    jne .L_nm256_bad
    jmp .L_nm256_ok
.L_nm256_bad:
    orq $2, %rdx
.L_nm256_ok:
    shlq $16, %rax
    orq %rax, %rdx

    /* Set byte 19 (bit 7 = 1, value 0x81) and byte 7 (0x80) to test non-mask non-zero exact masks */
    movb $0x80, 7(%rdi)
    movb $0x81, 19(%rdi)
    vmovdqu 0(%rdi), %xmm0
    vmovdqu 0(%rdi), %ymm1
    pmovmskb %xmm0, %eax
    testl %eax, %eax
    je .L_nm128_nz_bad
    movl %eax, 0x00030040   /* want 0x0080 */
    jmp .L_nm128_nz_done
.L_nm128_nz_bad:
    movl $0xDEAD0001, 0x00030040
.L_nm128_nz_done:
    vpmovmskb %ymm1, %eax
    cmpl $0, %eax
    jne .L_nm256_nz_ok
    movl $0xDEAD0002, 0x00030044
    jmp .L_nm256_nz_done
.L_nm256_nz_ok:
    movl %eax, 0x00030044   /* want 0x00080080 */
.L_nm256_nz_done:

    /* Non-mask 128b PMOVMSKB + TZCNT (both zero and non-zero!) and + BSF */
    movb $0x7F, 7(%rdi)
    vmovdqu 0(%rdi), %xmm0  /* all bit7 == 0 */
    pmovmskb %xmm0, %eax
    tzcntl %eax, %eax
    movl %eax, 0x00030048   /* want 32 */
    pmovmskb %xmm0, %eax
    tzcntq %rax, %rax
    movl %eax, 0x0003004C   /* want 64 */
    pmovmskb %xmm0, %eax
    bsfl %eax, %eax
    movl %eax, 0x00030050   /* want 0 (bsf preserves rd=0 from pmovmskb) */
    movb $0x80, 11(%rdi)
    vmovdqu 0(%rdi), %xmm0  /* bit 11 set */
    pmovmskb %xmm0, %eax
    tzcntl %eax, %eax
    movl %eax, 0x00030054   /* want 11 */
    pmovmskb %xmm0, %eax
    bsfl %eax, %eax
    movl %eax, 0x00030058   /* want 11 */
    movq %rdx, 0x0003005C

    /* 2.2b Benchmark: hot AVX2 memchr-like 32B/iter scan (VPCMPEQB + VPMOVMSKB + TEST + JE + TZCNT) */
    movl $0x11, %eax
    outl %eax, $0xF6
    vpxor %ymm2, %ymm2, %ymm2
    xorq %r8, %r8           /* hit sum */
    movl $4000, %ecx
.L_w22_outer:
    movq $0x000A0000, %rsi
    movq $0x000B0000, %rdi
.balign 16
.L_w22_scan:
    vpcmpeqb (%rsi), %ymm2, %ymm0
    vpmovmskb %ymm0, %eax
    testl %eax, %eax
    je .L_w22_next
    tzcntl %eax, %edx
    addq %rdx, %r8
.L_w22_next:
    addq $32, %rsi
    cmpq %rdi, %rsi
    jb .L_w22_scan
    decl %ecx
    jnz .L_w22_outer
    movl $0x21, %eax
    outl %eax, $0xF6
    movq %r8, 0x00030068

    /* 2.2c Benchmark: hot SSE2 16B/iter scan (PCMPEQB + PMOVMSKB + TEST + JE) + TZCNT */
    movl $0x12, %eax
    outl %eax, $0xF6
    pxor %xmm2, %xmm2
    xorq %r8, %r8
    movl $2000, %ecx
.L_w22s_outer:
    movq $0x000A0000, %rsi
    movq $0x000B0000, %rdi
.balign 16
.L_w22s_scan:
    movdqu (%rsi), %xmm0
    pcmpeqb %xmm2, %xmm0
    pmovmskb %xmm0, %eax
    testl %eax, %eax
    je .L_w22s_next
    tzcntl %eax, %edx
    addq %rdx, %r8
.L_w22s_next:
    addq $16, %rsi
    cmpq %rdi, %rsi
    jb .L_w22s_scan
    decl %ecx
    jnz .L_w22s_outer
    movl $0x22, %eax
    outl %eax, $0xF6
    movq %r8, 0x00030070

    vzeroupper

    /* =====================================================================
     * TEST 2.3: FEAT_FlagM2 RMIF dual ADCX/ADOX carry chains (64b & 32b) + SETF8/SETF16
     * ===================================================================== */
    /* Correctness: verify ADCX touches ONLY CF and ADOX touches ONLY OF, preserving ZF/SF/PF/AF */
    xorq %rax, %rax         /* ZF=1, PF=1, SF=0, CF=0, OF=0 */
    movq $-1, %rbx
    movq $1, %rcx
    movq $-1, %rdx
    movq $1, %rsi
    adcxq %rcx, %rbx        /* rbx=0, CF=1, OF=0, ZF still 1! */
    adoxq %rsi, %rdx        /* rdx=0, OF=1 (unsigned carry!), CF still 1, ZF still 1! */
    pushfq
    popq %r9
    andq $0x8D5, %r9        /* mask CF|PF|AF|ZF|SF|OF -> want CF(1)|PF(4)|ZF(64)|OF(2048)=0x845 */
    movq %r9, 0x00030078

    /* Narrow OR/XOR SETF8/SETF16 correctness: verify SF/ZF/PF/CF/OF */
    xorl %r9d, %r9d
    movl $0x00000080, %eax
    movl $0x00000001, %ebx
    orb %bl, %al            /* 0x81 -> SF=1, ZF=0, PF=1 (even parity: 2 bits!), CF=0, OF=0 */
    pushfq; popq %rcx; andq $0x8C5, %rcx; shlq $0, %rcx; orq %rcx, %r9
    movl $0x00008001, %eax
    movl $0x00008001, %ebx
    xorw %bx, %ax           /* 0x0000 -> SF=0, ZF=1, PF=1, CF=0, OF=0 */
    pushfq; popq %rcx; andq $0x8C5, %rcx; shlq $16, %rcx; orq %rcx, %r9
    movl $0x00008003, %eax
    movl $0x00000000, %ebx
    orw %bx, %ax            /* 0x8003 -> low byte 0x03 (even parity PF=1), SF=1, ZF=0 */
    pushfq; popq %rcx; andq $0x8C5, %rcx; shlq $32, %rcx; orq %rcx, %r9
    movq %r9, 0x00030080

    /* 2.3b Benchmark: tight dual-carry 512-bit big-int ADCX/ADOX chain (crypto Montgomery style) */
    movl $0x13, %eax
    outl %eax, $0xF6
    movabsq $0x9E3779B97F4A7C15, %r8
    movabsq $0xBF58476D1CE4E5B9, %r9
    movabsq $0x94D049BB133111EB, %r10
    movabsq $0xD6E8FEB86659FD93, %r11
    movabsq $0xFEDCBA9876543211, %rax
    movabsq $0x1122334455667789, %rbx
    movabsq $0x8877665544332211, %rcx
    movabsq $0xA5A5A5A55A5A5A5B, %rdx
    movl $1000000, %edi
.balign 16
.L_w23_adx:
    xorl %esi, %esi         /* clear CF & OF */
    adcxq %r8,  %rax
    adoxq %r9,  %rbx
    adcxq %r10, %rcx
    adoxq %r11, %rdx
    adcxq %rbx, %r8
    adoxq %rcx, %r9
    adcxq %rdx, %r10
    adoxq %rax, %r11
    /* Also 32-bit adcx/adox pair */
    adcxl %r8d, %eax
    adoxl %r9d, %ebx
    decl %edi
    jnz .L_w23_adx
    movl $0x23, %eax
    outl %eax, $0xF6
    xorq %rbx, %rax
    xorq %rcx, %rax
    xorq %rdx, %rax
    xorq %r8,  %rax
    xorq %r9,  %rax
    xorq %r10, %rax
    xorq %r11, %rax
    movq %rax, 0x00030088

    /* =====================================================================
     * TEST 2.4: Constant-mask PEXT / PDEP (corner cases + benchmark)
     * ===================================================================== */
    /* Corner cases: mask=0, mask=~0, 1 run, 4 runs, 6 runs, 7 runs (fallback), dst==src, 32b & 64b */
    movabsq $0x0123456789ABCDEF, %rsi
    xorq %r12, %r12

    /* mask = 0 */
    xorl %edx, %edx
    pextq %rdx, %rsi, %rax; addq %rax, %r12
    pdepq %rdx, %rsi, %rax; addq %rax, %r12

    /* mask = all 1s (64b & 32b) */
    movq $-1, %rdx
    pextq %rdx, %rsi, %rax; xorq %rax, %r12
    pdepq %rdx, %rsi, %rax; xorq %rax, %r12
    movl $0xFFFFFFFF, %edx
    pextl %edx, %esi, %eax; xorq %rax, %r12
    pdepl %edx, %esi, %eax; xorq %rax, %r12

    /* 4 runs (64b RGBA-style mask 0x00FF00FF00FF00FF), including dst==src */
    movabsq $0x00FF00FF00FF00FF, %rdx
    movq %rsi, %rax
    pextq %rdx, %rax, %rax  /* dst == src! */
    movq %rax, 0x00030090
    pdepq %rdx, %rax, %rax  /* dst == src! round-trip must equal rsi & rdx */
    movq %rax, 0x00030098

    /* 6 runs (64b max unroll) + 7 runs (fallback) + dst == mask */
    movabsq $0x070707070707, %rdx     /* 6 runs of 3 bits */
    pextq %rdx, %rsi, %rax; xorq %rax, %r12
    pdepq %rdx, %rax, %rbx; xorq %rbx, %r12
    movabsq $0x07070707070707, %rdx   /* 7 runs -> generic loop fallback */
    pextq %rdx, %rsi, %rax; xorq %rax, %r12
    pdepq %rdx, %rax, %rbx; xorq %rbx, %r12
    /* dst == mask! */
    movl $0x0F0F00FF, %edx
    pextl %edx, %esi, %edx; xorq %rdx, %r12
    movl $0x0F0F00FF, %edx
    pdepl %edx, %esi, %edx; xorq %rdx, %r12
    movq %r12, 0x000300A0

    /* 2.4b Benchmark: hot constant-mask PEXT/PDEP loop (2 runs + 4 runs back-to-back) */
    movl $0x14, %eax
    outl %eax, $0xF6
    movabsq $0x0123456789ABCDEF, %rsi
    xorq %r12, %r12
    movl $2000000, %edi
.balign 16
.L_w24_pext:
    movabsq $0x00FF00FF00FF00FF, %rdx
    pextq %rdx, %rsi, %rax
    pdepq %rdx, %rax, %rbx
    movl $0x00FF00FF, %ecx
    pextl %ecx, %esi, %r8d
    pdepl %ecx, %r8d, %r9d
    addq %rbx, %r12
    xorq %r9, %r12
    addq $0x1010101, %rsi
    decl %edi
    jnz .L_w24_pext
    movl $0x24, %eax
    outl %eax, $0xF6
    movq %r12, 0x000300A8

    movl $0xCAFE2222, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

.balign 16
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0x7FF
    .quad 0x00011000
"""

RUNNER_C = r"""
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "engine_api.h"
#include "translator.h"

#define RAM_BYTES (16u * 1024u * 1024u)

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct {
    EngineHandle *engine;
    int exited;
    uint32_t exit_val;
    int irq_armed;
    int irq_pending;
    int irq_stop;
    pthread_t irq_thread;
    uint64_t t_start[8];
    uint64_t t_ns[8];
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
    if (p == 0xF6) {
        uint32_t id = v & 7u;
        if ((v & 0xF0u) == 0x10u) h->t_start[id] = now_ns();
        else if ((v & 0xF0u) == 0x20u) h->t_ns[id] = now_ns() - h->t_start[id];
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
static bool cb_has_irq(void *o) { return __atomic_load_n(&((Harness *)o)->irq_pending, __ATOMIC_ACQUIRE) != 0; }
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

    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x00100000u, 1, 0x00080000u, f);
    fclose(f);
    if (nr == 0) return 3;

    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA); /* 0x08 Ring-0 64b code */
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC); /* 0x10 Ring-0 data */
    gdt[3] = 0;
    gdt[4] = make_desc(0, 0xFFFFFu, 0xFA, 0xC); /* 0x23 Ring-3 32b code */
    gdt[5] = make_desc(0, 0xFFFFFu, 0xF2, 0xC); /* 0x2B Ring-3 data */
    gdt[6] = make_desc(0, 0xFFFFFu, 0xFA, 0xA); /* 0x33 Ring-3 64b code */
    gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0); /* 0x38 TSS */
    gdt[8] = 0;

    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    w64(ram, 0x00022000u, 0x00023007ULL);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x8Fu || i == 0x90u) continue;
        w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
    }

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10) | (1ULL << 18); /* OSXSAVE for AVX */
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

    pthread_create(&h.irq_thread, NULL, irq_injector, &h);
    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    __atomic_store_n(&h.irq_stop, 1, __ATOMIC_RELEASE);
    pthread_join(h.irq_thread, NULL);

    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE2222u) {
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
        0x1414141455667788ULL, 0x1515151599AABBCCULL,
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
    uint64_t pre_slot0 = r64(ram, 0x00030120u);
    if (pf_fail || bad_pf || irq_fail) {
        fprintf(stderr, "FAIL sentinel mismatch: pf_fail=%u bad_pf=%u irq_fail=%u\n", pf_fail, bad_pf, irq_fail);
        return 3;
    }
    if (pre_slot0 != 0xCAFE0001CAFE0001ULL) {
        fprintf(stderr, "FAIL preheader #PF corrupted slot 0: got=0x%016llx\n", (unsigned long long)pre_slot0);
        return 4;
    }
    if (r32(ram, 0x00030040u) != 0x0080u || r32(ram, 0x00030044u) != 0x00080080u ||
        r32(ram, 0x00030048u) != 32u || r32(ram, 0x0003004Cu) != 64u ||
        r32(ram, 0x00030050u) != 0u || r32(ram, 0x00030054u) != 11u ||
        r32(ram, 0x00030058u) != 11u || r64(ram, 0x0003005Cu) != 0ULL) {
        fprintf(stderr, "FAIL wave2.2 non-mask/tzcnt checks: 40=%x 44=%x 48=%u 4c=%u 50=%u 54=%u 58=%u 5c=%llx\n",
                r32(ram, 0x30040), r32(ram, 0x30044), r32(ram, 0x30048), r32(ram, 0x3004C),
                r32(ram, 0x30050), r32(ram, 0x30054), r32(ram, 0x30058), (unsigned long long)r64(ram, 0x3005C));
        return 5;
    }
    if (r64(ram, 0x00030078u) != 0x845ULL) {
        fprintf(stderr, "FAIL wave2.3 adcx/adox flags: got=0x%llx want=0x845\n", (unsigned long long)r64(ram, 0x30078));
        return 6;
    }
    if (r64(ram, 0x00030090u) != 0x2367ABEFULL || r64(ram, 0x00030098u) != 0x0023006700AB00EFULL) {
        fprintf(stderr, "FAIL wave2.4 pext/pdep dst==src: pext=%llx pdep=%llx\n",
                (unsigned long long)r64(ram, 0x30090), (unsigned long long)r64(ram, 0x30098));
        return 7;
    }

    printf("RESULTS w21_sum=%016llx w21_s=%016llx,%016llx,%016llx,%016llx,%016llx,%016llx "
           "pf_s=%016llx,%016llx,%016llx,%016llx,%016llx,%016llx w21_pre=%016llx "
           "w22_avx=%016llx w22_sse=%016llx w23_setf=%016llx w23_adx=%016llx w24_c=%016llx w24_b=%016llx "
           "body_pf=%u pre_pf=%u irqs=%u\n",
           (unsigned long long)r64(ram, 0x30000),
           (unsigned long long)r64(ram, 0x30008), (unsigned long long)r64(ram, 0x30010),
           (unsigned long long)r64(ram, 0x30018), (unsigned long long)r64(ram, 0x30020),
           (unsigned long long)r64(ram, 0x30028), (unsigned long long)r64(ram, 0x30030),
           (unsigned long long)r64(ram, 0x30300), (unsigned long long)r64(ram, 0x30308),
           (unsigned long long)r64(ram, 0x30310), (unsigned long long)r64(ram, 0x30318),
           (unsigned long long)r64(ram, 0x30320), (unsigned long long)r64(ram, 0x30328),
           (unsigned long long)r64(ram, 0x30038),
           (unsigned long long)r64(ram, 0x30068), (unsigned long long)r64(ram, 0x30070),
           (unsigned long long)r64(ram, 0x30080), (unsigned long long)r64(ram, 0x30088),
           (unsigned long long)r64(ram, 0x300A0), (unsigned long long)r64(ram, 0x300A8),
           r32(ram, 0x30110), r32(ram, 0x30118), r32(ram, 0x30190));
    printf("TIMING_MS w21=%.3f w22_avx=%.3f w22_sse=%.3f w23_adx=%.3f w24_pext=%.3f\n",
           h.t_ns[0] / 1e6, h.t_ns[1] / 1e6, h.t_ns[2] / 1e6, h.t_ns[3] / 1e6, h.t_ns[4] / 1e6);

    TrStats ts = tr_stats();
    printf("AOT hits_t1=%llu hits_t2=%llu reloc_fail=%llu\n",
           (unsigned long long)ts.aot_hits_t1,
           (unsigned long long)ts.aot_hits_t2,
           (unsigned long long)ts.aot_reloc_failures);
    engine_destroy(h.engine);
    return 0;
}
"""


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


def run_mode(exe: Path, guest_bin: Path, label: str, extra_env: dict) -> tuple[str, dict[str, float], str, str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith('LC_HVDBT'):
            env.pop(k)
    env.update(extra_env)
    res = subprocess.run([str(exe), str(guest_bin)], env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        sys.stderr.write(f'FAIL [{label}] rc={res.returncode}\nSTDERR:\n{res.stderr}\nSTDOUT:\n{res.stdout}\n')
        raise SystemExit(1)
    line = next((l for l in res.stdout.splitlines() if l.startswith('RESULTS ')), '')
    tline = next((l for l in res.stdout.splitlines() if l.startswith('TIMING_MS ')), '')
    if not line or not tline:
        sys.stderr.write(f'FAIL [{label}] missing RESULTS/TIMING_MS\n{res.stdout}\n{res.stderr}\n')
        raise SystemExit(1)
    timings = {}
    for m in re.finditer(r'(\w+)=([0-9.]+)', tline):
        timings[m.group(1)] = float(m.group(2))
    return line, timings, res.stdout, res.stderr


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

    with tempfile.TemporaryDirectory(prefix='hvdbt-wave2-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        runner_c, exe, aot = work / 'runner.c', work / 'runner', work / 'wave2.aot'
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

        ref, _, _, _ = run_mode(exe, guest_bin, 't1-precise', {
            'LC_HVDBT_NO_T2': '1', 'LC_HVDBT_FAST_FLAGS': '0', 'LC_HVDBT_NO_AOT': '1',
            'LC_HVDBT_NO_PMOVMSKB_SHRN': '1', 'LC_HVDBT_NO_CONST_PEXT': '1', 'LC_HVDBT_NO_RMIF_ADX': '1',
        })
        t2_on, _, _, t2_err = run_mode(exe, guest_bin, 'wave2-all-on', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_T2_LOG': '1', 'LC_HVDBT_NO_AOT': '1',
        })
        t2_off, _, _, _ = run_mode(exe, guest_bin, 'wave2-all-off', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1',
            'LC_HVDBT_T2_NO_BORROW64': '1', 'LC_HVDBT_NO_PMOVMSKB_SHRN': '1',
            'LC_HVDBT_NO_CONST_PEXT': '1', 'LC_HVDBT_NO_RMIF_ADX': '1',
        })
        aot_cold, _, _, _ = run_mode(exe, guest_bin, 'aot-cold', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_AOT_CACHE': str(aot),
        })
        aot_warm, _, aot_warm_out, _ = run_mode(exe, guest_bin, 'aot-warm', {
            'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_AOT_CACHE': str(aot),
        })

        for label, got in [('wave2-all-on', t2_on), ('wave2-all-off', t2_off), ('aot-cold', aot_cold), ('aot-warm', aot_warm)]:
            if strip_irqs(got) != strip_irqs(ref):
                sys.stderr.write(f'FAIL [{label}] mismatch vs t1-precise!\nref: {ref}\ngot: {got}\n')
                return 1

        stk_vals = [int(m.group(1)) for m in re.finditer(r'\bstk=(\d+)\(', t2_err)]
        body_pf = stat_val(t2_on, 'body_pf')
        pre_pf = stat_val(t2_on, 'pre_pf')
        irqs = stat_val(t2_on, 'irqs')
        hits_t1 = stat_val(aot_warm_out, 'hits_t1')
        hits_t2 = stat_val(aot_warm_out, 'hits_t2')
        reloc_fail = stat_val(aot_warm_out, 'reloc_fail')

        if max(stk_vals or [0]) < 6:
            sys.stderr.write(f'FAIL expected >=6-slot 64-bit borrowed-GPR stack promotion, got stk={stk_vals}\n{t2_err}\n')
            return 1
        if body_pf != 1 or pre_pf != 1 or irqs < 1 or hits_t1 <= 0 or hits_t2 <= 0 or reloc_fail != 0:
            sys.stderr.write(f'FAIL telemetry: body_pf={body_pf} pre_pf={pre_pf} irqs={irqs} hits_t1={hits_t1} hits_t2={hits_t2} reloc_fail={reloc_fail}\n{t2_err}\n')
            return 1

        if os.environ.get('HVDBT_WAVE2_BENCH') == '1':
            ab_specs = [
                ('2.1_borrow64', 'w21', {'LC_HVDBT_T2_NO_BORROW64': '1'}),
                ('2.2_pmovmskb_avx', 'w22_avx', {'LC_HVDBT_NO_PMOVMSKB_SHRN': '1'}),
                ('2.2_pmovmskb_sse', 'w22_sse', {'LC_HVDBT_NO_PMOVMSKB_SHRN': '1'}),
                ('2.3_rmif_adx', 'w23_adx', {'LC_HVDBT_NO_RMIF_ADX': '1'}),
                ('2.4_const_pext', 'w24_pext', {'LC_HVDBT_NO_CONST_PEXT': '1'}),
            ]
            base_env = {'LC_HVDBT_T2_EAGER': '1', 'LC_HVDBT_NO_AOT': '1'}
            on_samples = {k: [] for _, k, _ in ab_specs}
            off_samples = {name: [] for name, _, _ in ab_specs}
            for _ in range(5):
                _, t_on, _, _ = run_mode(exe, guest_bin, 'bench-on', base_env)
                for _, k, _ in ab_specs:
                    on_samples[k].append(t_on[k])
                for name, k, dis in ab_specs:
                    env_off = dict(base_env)
                    env_off.update(dis)
                    _, t_off, _, _ = run_mode(exe, guest_bin, f'bench-off-{name}', env_off)
                    off_samples[name].append(t_off[k])
            print('=== WAVE 2 PAIRED A/B BENCHMARKS (median of 5 runs, ms) ===')
            for name, k, _ in ab_specs:
                med_off = statistics.median(off_samples[name])
                med_on = statistics.median(on_samples[k])
                speedup = med_off / med_on if med_on > 0 else 0.0
                print(f'  {name:18s}: OFF={med_off:7.2f} ms  ON={med_on:7.2f} ms  speedup={speedup:5.2f}x')

        print(f'PASS [hvdbt-wave2]: stk={stk_vals} body_pf={body_pf} pre_pf={pre_pf} async_irqs={irqs} AOT=(t1:{hits_t1},t2:{hits_t2})')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
