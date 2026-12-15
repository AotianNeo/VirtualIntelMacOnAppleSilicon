#!/usr/bin/env python3
"""Verify 32-bit Compat Tier-2, x10..x13 stack promotion + #PF trap sync, 64-bit pair fusion, leaf inlining, and AOT persistence."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile


GUEST_S = r"""
.code32
.text
.globl _start
_start:
    /* Ring 0 entry at 0x00100000: install #PF gate (vec 14), TSS.esp0, and jump to Ring 3 */
    movl $0x00018000, %eax
    movl %eax, 0x00012004          /* TSS.esp0 */
    movl $0x00000010, 0x00012008   /* TSS.ss0 */

    movl $pf_handler, %eax
    movw %ax, 0x00011000 + 14 * 8
    movw $0x0008, 0x00011000 + 14 * 8 + 2
    movw $0x8E00, 0x00011000 + 14 * 8 + 4
    shrl $16, %eax
    movw %ax, 0x00011000 + 14 * 8 + 6

    /* Drop to Ring 3 (CS=0x1B, SS/DS/ES/FS/GS=0x23, EFLAGS=0x3202 IOPL=3, ESP=0x00088000) */
    movw $0x0023, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushl $0x00000023
    pushl $0x00088000
    pushl $0x00003202
    pushl $0x0000001B
    pushl $user_main
    iretl

pf_handler:
    /* Stack on entry: [esp+0]=err, [esp+4]=eip, [esp+8]=cs, [esp+12]=eflags, [esp+16]=uesp */
    pushl %eax
    pushl %ebx
    pushw %ds
    pushw %es
    movw $0x0010, %ax
    movw %ax, %ds
    movw %ax, %es
    /* Snapshot all 4 Ring-3 stack slots [ebp-4..-16] from guest RAM */
    movl -4(%ebp), %eax
    movl %eax, 0x00030100
    movl -8(%ebp), %eax
    movl %eax, 0x00030104
    movl -12(%ebp), %eax
    movl %eax, 0x00030108
    movl -16(%ebp), %eax
    movl %eax, 0x0003010C
    incl 0x00030110
    /* Skip 2-byte faulting instruction (`mov (%esi), %edx` = 8B 16) */
    addl $2, 16(%esp)
    popw %es
    popw %ds
    popl %ebx
    popl %eax
    addl $4, %esp
    iretl

/* ---- Ring-3 Test Helpers ---- */
.balign 16
fn_stdcall_add64:
    /* (lo, hi) -> returns eax=lo+0x11112223, edx=hi+carry */
    pushl %ebp
    movl %esp, %ebp
    movl 8(%ebp), %eax
    movl 12(%ebp), %edx
    addl $0x11112223, %eax
    adcl $0x00000005, %edx
    popl %ebp
    ret $8

.balign 16
fn_cdecl_mix:
    pushl %ebp
    movl %esp, %ebp
    movl 8(%ebp), %eax
    xorl 12(%ebp), %eax
    addl $0x13572468, %eax
    popl %ebp
    ret

/* ---- Test 1: x10..x13 4-slot promotion + CBZ/CBNZ + mid-loop #PF trap writeback ---- */
.balign 16
test_stk4_trap:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    movl $0x10000001, -4(%ebp)
    movl $0x20000002, -8(%ebp)
    movl $0x00000000, -12(%ebp)
    movl $0x40000004, -16(%ebp)
    movl $0x00090000, %esi         /* unmapped page -> #PF on iter 7 */
    xorl %ecx, %ecx
.Lstk_loop:
    addl $0x01020304, -4(%ebp)
    xorl %ecx, -16(%ebp)
    addl $1, -12(%ebp)
    cmpl $0, -12(%ebp)             /* exercises CBZ/CBNZ after stack-slot sub */
    je .Lstk_zero
    addl $0x00100003, -8(%ebp)
.Lstk_zero:
    subl $3, -12(%ebp)
    cmpl $7, %ecx
    jne .Lstk_nopf
    movl (%esi), %edx              /* 8B 16 (2 bytes) -> #PF while x10..x13 dirty */
.Lstk_nopf:
    incl %ecx
    cmpl $32, %ecx
    jl .Lstk_loop

    movl -4(%ebp), %eax
    movl %eax, 0x00030120
    movl -8(%ebp), %eax
    movl %eax, 0x00030124
    movl -12(%ebp), %eax
    movl %eax, 0x00030128
    movl -16(%ebp), %eax
    movl %eax, 0x0003012C
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 2: RAW alias check (dirty promoted [ebp-4] read via [esi]) ---- */
.balign 16
test_raw_alias:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    movl $0x55550000, -4(%ebp)
    leal -4(%ebp), %esi
    xorl %eax, %eax
    xorl %ecx, %ecx
.Lalias_loop:
    addl $0x00010003, -4(%ebp)
    movl (%esi), %edx              /* MUST observe dirty -4(%ebp) */
    xorl %edx, %eax
    incl %ecx
    cmpl $24, %ecx
    jl .Lalias_loop
    movl %eax, 0x00030130
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 3: 64-bit Pair Fusion (ADD+ADC, SUB+SBB, SHLD+SHL, SHRD+SHR/SAR imm & CL) ---- */
.balign 16
test_pair64:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    /* Seed 8-byte memory operand at 0x00030400 */
    movl $0x80000001, 0x00030400
    movl $0x00000001, 0x00030404
    movl $0x80000001, %eax
    movl $0x00000002, %edx
    movl $0x00000000, -4(%ebp)
    movl $0x00000000, -8(%ebp)
    movl $0x00030400, %esi
    xorl %edi, %edi                /* accumulate live CF results */
    movl $32, %ecx
.Lp64_loop:
    /* Reg-reg ADD+ADC with live CF out into adc %edi */
    pushl %ecx
    movl $0xFFFFFFFF, %ebx
    movl $0x00000001, %ecx
    addl %ebx, %eax
    adcl %ecx, %edx
    adcl $0, %edi                  /* live CF test after ADD+ADC */
    /* Reg-reg SUB+SBB with borrow and live CF out */
    movl $0x00000003, %ebx
    subl %ebx, %eax
    sbbl $0, %edx
    sbbl $0, %edi                  /* live borrow test after SUB+SBB */
    /* Contiguous 8-byte [esi]/[esi+4] ADD+ADC and SUB+SBB */
    addl (%esi), %eax
    adcl 4(%esi), %edx
    subl (%esi), %eax
    sbbl 4(%esi), %edx
    /* Promoted stack-slot ADD+ADC */
    addl %eax, -4(%ebp)
    adcl %edx, -8(%ebp)
    /* SHLD+SHL imm & SHRD+SAR imm */
    shldl $13, %eax, %edx
    shll $13, %eax
    shrdl $7, %edx, %eax
    sarl $7, %edx
    /* Variable %cl SHLD+SHL and SHRD+SHR across cl=0..37 */
    popl %ecx
    pushl %ecx
    shldl %cl, %eax, %edx
    shll %cl, %eax
    shrdl %cl, %edx, %eax
    shrl %cl, %edx
    /* Test TBZ/TBNZ patterns */
    testl $0x80, %eax
    jnz .Lbit_set
    addl $0x11, %edi
.Lbit_set:
    testl %edx, %edx
    js .Lneg_hi
    addl $0x22, %edi
.Lneg_hi:
    popl %ecx
    decl %ecx
    jnz .Lp64_loop

    movl %eax, 0x00030140
    movl %edx, 0x00030144
    movl %edi, 0x00030148
    movl -4(%ebp), %eax
    movl %eax, 0x0003014C
    movl -8(%ebp), %eax
    movl %eax, 0x00030150
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 4: Leaf Call Inlining (stdcall + cdecl) & PUSH/POP/MOV-pair Peepholes ---- */
.balign 16
test_inline_and_peep:
    pushl %ebp
    movl %esp, %ebp
    /* Self-clobbering MOV-pair check: must NOT fuse to illegal/misordered LDP */
    movl $0x00030480, 0x00030480
    movl $0xCAFEBABE, 0x00030484
    movl $0x00030480, %eax
    movl (%eax), %eax
    movl 4(%eax), %edx
    movl %eax, 0x00030160
    movl %edx, 0x00030164

    movl $0x11111111, %eax
    movl $0x22222222, %edx
    movl $32, %ecx
.Linl_loop:
    pushl %edx                     /* PUSH+PUSH peephole */
    pushl %eax
    call fn_leaf_stdcall           /* __stdcall ret $8 frameless leaf inlining */
    addl $0x01010101, %edx
    pushl %eax
    pushl %edx
    popl %ebx                      /* POP+POP peephole */
    popl %eax
    xorl %ebx, %edx
    decl %ecx
    jnz .Linl_loop

    movl %eax, 0x00030168
    movl %edx, 0x0003016C
    movl %esp, 0x00030170          /* verify ESP exact balance across stdcall inlining */
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 5: Balanced OP_X87 loop in Tier-2 + x10..x13 counter + FXCH/FADD/FMUL ---- */
.balign 16
test_x87_t2_loop:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    /* Store constants a=1.25 (0x3FF4000000000000), b=0.875 (0x3FEC000000000000), acc=0.5 (0x3FE0000000000000) */
    movl $0x00000000, 0x00030500
    movl $0x3FF40000, 0x00030504
    movl $0x00000000, 0x00030508
    movl $0x3FEC0000, 0x0003050C
    movl $0x00000000, 0x00030510
    movl $0x3FE00000, 0x00030514
    movl $32, -4(%ebp)
    movl $0x00030500, %esi
    fninit
.Lx87_loop:
    fldl 0(%esi)                   /* ST0=a */
    fldl 8(%esi)                   /* ST0=b, ST1=a */
    fxch %st(1)                    /* ST0=a, ST1=b */
    fmul %st(1), %st(0)            /* ST0=a*b, ST1=b */
    faddl 16(%esi)                 /* ST0=a*b+acc, ST1=b */
    fxch %st(1)                    /* ST0=b, ST1=a*b+acc */
    fstp %st(0)                    /* ST0=a*b+acc */
    fstpl 16(%esi)                 /* balanced net delta == 0 */
    subl $1, -4(%ebp)
    cmpl $0, -4(%ebp)
    jg .Lx87_loop
    movl 0x00030510, %eax
    movl %eax, 0x00030174
    movl 0x00030514, %eax
    movl %eax, 0x00030178
    movl %ebp, %esp
    popl %ebp
    ret

/* Placed AFTER caller loop on same page so t2_decode_leaf_callee inlines it */
.balign 16
fn_leaf_stdcall:
    movl 4(%esp), %esi
    movl 8(%esp), %edi
    addl $0x11112223, %eax
    adcl $0x00000005, %edx
    xorl %esi, %eax
    addl %edi, %edx
    ret $8

/* ---- Test 6: Cross-Page (page -> page+4096) T2 Loop on R/O page (KEY_USER_FRAME) ---- */
.balign 4096
/* Pad to 0xFA0 on this page so loop header + body cross the 4KB boundary into the next page */
.space 0xFA0, 0x90
test_cross_page_loop:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    movl $0x12345678, -4(%ebp)
    movl $0x01010203, -8(%ebp)
    movl $32, %ecx
    nop
.Lxp_head:
    addl -8(%ebp), %eax
    xorl $0x5A5A5A5A, -4(%ebp)
    addl $0x00100007, -4(%ebp)
    rorl $3, -4(%ebp)
    addl -4(%ebp), %eax
    addl $3, -8(%ebp)
    /* Following instructions cross page boundary */
    xorl -8(%ebp), %eax
    addl $0x00010001, -4(%ebp)
    decl %ecx
    jnz .Lxp_head
    movl -4(%ebp), %edx
    xorl %edx, %eax
    movl %eax, 0x0003017C
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 7: Outer Loop + Small Inner Loop + Negative Aliasing Check ---- */
.balign 4096
fn_same_page_back_leaf:
    xorl $0x3C6EF372, %eax
    addl %ebx, %eax
    ret

.balign 16
test_outer_inner_loops:
    pushl %ebp
    movl %esp, %ebp
    subl $48, %esp
    /* Seed static read buffer at 0x00030600 */
    movl $0x00030600, %edi
    movl $0x10203040, (%edi)
    movl $0x55667788, 4(%edi)
    movl $0x99AABBCC, 8(%edi)
    movl $0xDDEEFF00, 12(%edi)
    movl $0x00000001, -4(%ebp)
    movl $0x22223333, -8(%ebp)
    xorl %ebx, %ebx
    movl $16, %ecx
.Loi_outer:
    xorl %edx, %edx
.Loi_inner:
    addl (%edi), %ebx
    addl $0x00010003, -4(%ebp)
    incl %edx
    cmpl $4, %edx
    jl .Loi_inner
    xorl %ebx, -8(%ebp)
    addl -8(%ebp), %eax
    addl -4(%ebp), %eax
    call fn_same_page_back_leaf    /* backward same-page leaf inside outer loop (x10..x13 active!) */
    decl %ecx
    jnz .Loi_outer
    movl %eax, 0x00030180

    /* Negative soundness check: inner loop modifies %esi stepping onto -12(%ebp) */
    movl $0x11110000, -12(%ebp)
    movl $8, %ecx
.Lneg_outer:
    leal -24(%ebp), %esi
    xorl %edx, %edx
.Lneg_inner:
    movl $0xCAFE0001, (%esi)       /* MUST overwrite -12(%ebp) when edx==3 -> esi==ebp-12 */
    addl $4, %esi
    incl %edx
    cmpl $4, %edx
    jl .Lneg_inner
    addl $5, -12(%ebp)
    decl %ecx
    jnz .Lneg_outer
    movl -12(%ebp), %eax
    movl %eax, 0x00030184
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 8: Backward Previous-Page (page - 4096) Leaf Callee + #PF PcMap Check ---- */
.balign 4096
fn_prev_page_leaf:
    movl 4(%esp), %esi
    addl $0x0708090A, %eax
    xorl %esi, %eax
    cmpl $5, %ecx
    jne .Lppl_ok
    movl (%edi), %edx              /* 2-byte #PF on 0x00090000 inside page-4096 inlined callee */
.Lppl_ok:
    ret $4

.balign 4096
test_prev_page_inline:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    movl $0xAA000001, -4(%ebp)
    movl $0xBB000002, -8(%ebp)
    movl $0xCC000003, -12(%ebp)
    movl $0xDD000004, -16(%ebp)
    movl $0x00090000, %edi
    movl $0x12340000, %eax
    /* Warm up fn_prev_page_leaf before loop so page is translated/protected cleanly */
    movl $1, %ecx
    pushl $0x11223344
    call fn_prev_page_leaf
    movl $16, %ecx
.Lppi_loop:
    addl $0x00020001, -4(%ebp)
    pushl -4(%ebp)
    call fn_prev_page_leaf
    decl %ecx
    jnz .Lppi_loop
    movl %eax, 0x00030188
    movl %esp, 0x0003018C
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 9: WinRAR 0x47d850-shaped Outer Loop (2 Disjoint Inner Loops + Internal Forward JMP) ---- */
.balign 4096
test_winrar_2inner:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    movl $0x13579BDF, %eax
    movl $0x2468ACE0, %ebx
    movl $0x00000101, -4(%ebp)
    movl $0x0F0F0F0F, -8(%ebp)
    movl $16, %ecx
.Lwr_outer:
    addl $0x00010005, -4(%ebp)
    xorl %edx, %edx
.Lwr_in1:
    addl $0x11111111, %eax
    roll $3, %eax
    xorl %edx, %ebx
    incl %edx
    cmpl $4, %edx
    jl .Lwr_in1
    testl $1, %eax
    jz .Lwr_mid_skip
    addl -4(%ebp), %ebx
.Lwr_mid_skip:
    xorl %edi, %edi
.Lwr_in2:
    leal (%eax,%edi,4), %esi
    testl $1, %esi
    jz .Lwr_in2_else
    xorl $0x5A5A5A5A, %ebx
    jmp .Lwr_in2_join
.Lwr_in2_else:
    addl $0x10203040, %ebx
.Lwr_in2_join:
    addl %esi, %eax
    incl %edi
    cmpl $5, %edi
    jl .Lwr_in2
    xorl %ebx, -8(%ebp)
    addl -8(%ebp), %eax
    xorl %esi, %esi
.Lwr_in3:
    cmpl $0x01000000, %eax
    jae .Lwr_norm_ok
    shll $8, %eax
    xorl $0xA5, %eax
.Lwr_norm_ok:
    subl $0x00234567, %eax
    incl %esi
    cmpl $3, %esi
    jl .Lwr_in3
    decl %ecx
    jnz .Lwr_outer
    movl %eax, 0x00030190
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 10: MOV+SHIFT/ALU & SHIFT+ALU Edge-Case Audit (partial reg, imm=0, ROR/ROL, SUB order, r_s==r_d, ZEXT, x10..x13) ---- */
.balign 16
test_shift_alu_edge:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    movl $0x13579BDF, -4(%ebp)
    movl $0x2468ACE1, -8(%ebp)
    movl $0xA5A55A5A, %esi
    movl $0x0F0F00FF, %ebx
    movl $16, %ecx
.Lsae_loop:
    /* 1) Promoted [ebp-4] -> reg + SHR, eff+nx_eff ADD, imm==0 ($32), ROR/ROL, SAR */
    movl -4(%ebp), %eax
    shrl $5, %eax
    addl -8(%ebp), %eax
    movl %eax, %edx
    shll $32, %edx
    movl %edx, %edi
    rorl $5, %edi
    movl %edi, %edx
    roll $7, %edx
    addl %edx, %eax
    movl %eax, %edx
    sarl $3, %edx
    xorl %edx, %eax

    /* 2) MOV r, r + ALU: r_s==r_d (add %edx,%edx), SUB operand order, neg imm, lsl12 imm, logimm */
    movl %eax, %edx
    addl %edx, %edx
    movl %edx, %edi
    subl %ebx, %edi
    movl %edi, %edx
    addl $-4, %edx
    movl %edx, %edi
    addl $0x2000, %edi
    movl %edi, %edx
    andl $0xFFFF, %edx
    addl %edx, %eax

    /* 3) SHIFT + ALU (same dst != src), negative checks (dst==src must not fuse, SUB must not swap) */
    shrl $5, %ebx
    addl %esi, %ebx
    shll $8, %ebx
    orl %esi, %ebx
    shrl $3, %esi
    addl %esi, %esi
    movl %ebx, %edx
    addl $0x123, %edx
    shrl $5, %edx
    subl %eax, %edx
    addl %edx, %eax

    /* 4) Promoted [ebp-4] writeback fusion + 8/16-bit partial-reg/high-byte & ZEXT clear/set + CMP 0x80000000 */
    movl %eax, -4(%ebp)
    addl %ebx, -4(%ebp)
    cmpl $0x80000000, %eax
    jae .Lsae_hi
    xorl $0x55AA55AA, %esi
.Lsae_hi:
    movl $0xAABBCCDD, %edx
    movb %al, %dl
    addb %bl, %dl
    movb %ah, %dh
    addb %bh, %dh
    movw %ax, %si
    subw %bx, %si
    movl %eax, %edx
    shrl $24, %edx
    movzbl %dl, %edi
    movl %ebx, %eax
    andl $0xFF, %eax
    testw %ax, %ax
    jz .Lsae_z
    addl %edi, %eax
.Lsae_z:
    /* Stale tr_zext8 poison check: mov+and sets zext8, then mov+add MUST clear zext8 so testb %al,%al checks only low byte! */
    movl %edi, %eax
    andl $0xFF, %eax
    movl $0x100, %edi
    movl %edi, %eax
    addl $0x100, %eax
    testb %al, %al
    jnz .Lsae_bad_zext
    addl $0x11, %eax
.Lsae_bad_zext:
    addl %esi, %eax
    xorl %edx, -8(%ebp)
    decl %ecx
    jnz .Lsae_loop
    movl -4(%ebp), %eax
    addl -8(%ebp), %eax
    movl %eax, 0x00030194
    xorl %esi, %edx
    movl %edx, 0x00030198
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 11: 32-bit IV-Fold + LICM + 0xFFFFF000 4 GiB Wrap Safety + Scaled-Index Bt4 LDP/STP ---- */
.balign 16
test_32bit_iv_licm_wrap_and_scaled_ldp:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    /* Seed LICM invariant struct at 0x00030700 and 64-word array at 0x00030800 */
    movl $0x00030700, %ebx
    movl $0x13572468, 8(%ebx)
    movl $0x00030800, %edi
    xorl %ecx, %ecx
.Lseed11:
    leal 0x1001(,%ecx,8), %eax
    movl %eax, (%edi,%ecx,8)
    xorl $0x5A5AA5A5, %eax
    movl %eax, 4(%edi,%ecx,8)
    incl %ecx
    cmpl $32, %ecx
    jl .Lseed11

    /* 11A) Scaled-index [base + idx*8 + 0/+4] STP & LDP pair loop (7z Bt4 son[cur*2..+1]) */
    xorl %edx, %edx
    xorl %esi, %esi
.Lbt4_ldp_loop:
    movl (%edi,%edx,8), %eax
    movl 4(%edi,%edx,8), %ecx
    addl $0x01010101, %eax
    xorl $0x02020202, %ecx
    movl %eax, (%edi,%edx,8)
    movl %ecx, 4(%edi,%edx,8)
    addl %eax, %esi
    xorl %ecx, %esi
    incl %edx
    cmpl $32, %edx
    jl .Lbt4_ldp_loop
    movl %esi, 0x0003019C

    /* 11B) Seed top page 0xFFFFF000 (+0xFF0..0xFFF) and page 0 (+0x000..0x01F) for 4 GiB wrap test! */
    movl $0xFFFFFFF0, %edi
    movl $0x11110001, (%edi)
    movl $0x22220002, 4(%edi)
    movl $0x33330003, 8(%edi)
    movl $0x44440004, 12(%edi)
    xorl %edi, %edi
    movl $0x55550005, (%edi)
    movl $0x66660006, 4(%edi)
    movl $0x77770007, 8(%edi)
    movl $0x88880008, 12(%edi)
    movl $0x99990009, 16(%edi)
    movl $0xAAAA000A, 20(%edi)

    /* First run 64 normal iterations at 0x00030800 so T2 promotes .Liv32_wrap_loop with 4x iv_fold + licm_ptr! */
    movl $0x00030800, %esi
    movl $64, %ecx
    xorl %eax, %eax
    call fn_iv32_licm_sum
    movl %eax, 0x000301A0

    /* Now run the EXACT SAME promoted 4x iv_fold loop across 0xFFFFFFF4 -> 0x00000014 (4 GiB wrap!) */
    movl $0xFFFFFFF4, %esi
    movl $8, %ecx
    xorl %eax, %eax
    call fn_iv32_licm_sum
    xorl %esi, %eax            /* mixes exact wrapped final %esi (MUST be 0x00000014!) */
    movl %eax, 0x000301A4

    movl %ebp, %esp
    popl %ebp
    ret

.balign 16
fn_iv32_licm_sum:
.balign 16
.Liv32_wrap_loop:
    movl 8(%ebx), %edx         /* loop-invariant pointer load -> 32-bit LICM */
    xorl (%esi), %edx          /* IV-folded 32-bit load */
    addl %edx, %eax
    addl $4, %esi
    decl %ecx
    jnz .Liv32_wrap_loop
    ret

.balign 16
user_main:
    call test_stk4_trap
    call test_raw_alias
    call test_pair64
    call test_inline_and_peep
    call test_x87_t2_loop
    call test_cross_page_loop
    call test_outer_inner_loops
    call test_prev_page_inline
    call test_winrar_2inner
    call test_shift_alu_edge
    call test_32bit_iv_licm_wrap_and_scaled_ldp

    movl $0xCAFE3202, %eax
    outl %eax, $0xF4
.Lhalt:
    jmp .Lhalt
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
static void cb_cpuid(void *o, uint32_t l, uint32_t sl, uint32_t out[4]) {
    (void)o; (void)l; (void)sl;
    memset(out, 0, 16);
}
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
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }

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
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xC); /* 0x08 R0 code */
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC); /* 0x10 R0 data */
    gdt[3] = make_desc(0, 0xFFFFFu, 0xFA, 0xC); /* 0x18 R3 code */
    gdt[4] = make_desc(0, 0xFFFFFu, 0xF2, 0xC); /* 0x20 R3 data */
    gdt[5] = make_desc(0x00012000u, 0x67u, 0x89, 0x0); /* 0x28 TSS */

    /* Non-PAE PD at 0x20000, PT0 at 0x21000: map 0..2MB except 0x00090000; map 0x102..0x109 R/O user to test KEY_USER_FRAME.
     * Also map virtual page 0xFFFFF000 (PD[0x3FF] -> PT_top at 0x22000, PT_top[0x3FF] -> physical 0x00040000) for 32-bit 4 GiB wrap test! */
    w32(ram, 0x00020000u, 0x00021007u);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x90u) continue;
        uint32_t flags = (i >= 0x102u && i <= 0x109u) ? 5u : 7u;
        w32(ram, 0x00021000u + i * 4, (i << 12) | flags);
    }
    w32(ram, 0x00020000u + 0x3FFu * 4u, 0x00022007u);
    w32(ram, 0x00022000u + 0x3FFu * 4u, 0x00040007u);

    EngineX86State st = {0};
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

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE3202u) {
        fprintf(stderr, "FAIL run rr=%d exit=0x%x err=%s\n", rr, h.exit_val,
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    printf("RESULTS");
    for (uint32_t off = 0x00030100u; off <= 0x000301A4u; off += 4)
        printf(" %08x", r32(ram, off));
    printf("\n");
    TrStats ts = tr_stats();
    tr_aot_flush();
    printf("AOT enabled=%llu loaded=%llu loaded_t2=%llu lookups=%llu hits_t1=%llu hits_t2=%llu misses=%llu rec_t1=%llu rec_t2=%llu reloc_fail=%llu saves=%llu\n",
           (unsigned long long)ts.aot_enabled, (unsigned long long)ts.aot_loaded,
           (unsigned long long)ts.aot_loaded_t2, (unsigned long long)ts.aot_lookups,
           (unsigned long long)ts.aot_hits_t1, (unsigned long long)ts.aot_hits_t2,
           (unsigned long long)ts.aot_misses, (unsigned long long)ts.aot_recorded_t1,
           (unsigned long long)ts.aot_recorded_t2, (unsigned long long)ts.aot_reloc_failures,
           (unsigned long long)ts.aot_saves_ok);
    return 0;
}
"""


def run_mode(exe: Path, payload: Path, label: str, extra_env: dict[str, str]) -> tuple[str, str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith('LC_HVDBT')}
    env.update(extra_env)
    res = subprocess.run([str(exe), str(payload)], env=env, capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(f'FAIL [{label}] rc={res.returncode}\n{res.stderr}\n{res.stdout}\n')
        raise SystemExit(1)
    line = next((l for l in res.stdout.splitlines() if l.startswith('RESULTS ')), '')
    if not line:
        sys.stderr.write(f'FAIL [{label}] missing RESULTS\n{res.stdout}\n{res.stderr}\n')
        raise SystemExit(1)
    return line, res.stdout, res.stderr


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    repo = hv.parent
    lib_candidates = [
        repo / 'Build/HybridEngine/Package/.build/release/libEngine.a',
        hv / '.build/release/libEngine.a',
    ]
    lib_engine = next((p for p in lib_candidates if p.is_file()), None)
    if lib_engine is None:
        sys.exit('libEngine.a not found; run build-hybrid-engine first')

    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'
    link32 = here / 'x86/compat/link32.py'

    with tempfile.TemporaryDirectory(prefix='hvdbt-t2-compat-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        runner_c, exe, aot = work / 'runner.c', work / 'runner', work / 'compat32.aot'
        guest_s.write_text(GUEST_S)
        runner_c.write_text(RUNNER_C)

        subprocess.run(['xcrun', 'clang', '-target', 'i386-unknown-none-elf', '-c',
                        str(guest_s), '-o', str(guest_o)], check=True)
        subprocess.run(['python3', str(link32), '0x00100000', str(guest_bin), str(guest_o)], check=True)
        subprocess.run([
            'xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror',
            '-target', 'arm64-apple-macosx11.0',
            '-I', str(hv / 'Sources/CEngine/include'),
            str(runner_c), str(lib_engine), '-lc++',
            '-L', str(swift_libs), '-L/usr/lib/swift',
            '-lswiftCompatibility56', '-lswiftCompatibilityConcurrency',
            '-Wl,-rpath,/usr/lib/swift',
            '-framework', 'Foundation', '-framework', 'Hypervisor',
            '-o', str(exe),
        ], check=True)
        subprocess.run([
            'codesign', '--force', '--sign', '-',
            '--entitlements', str(hv / 'Engine.entitlements'),
            str(exe),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        ref, _, _ = run_mode(exe, guest_bin, 't1-no-peep', {
            'LC_HVDBT_NO_T2': '1',
            'LC_HVDBT_T2_NO_PAIR64': '1',
            'LC_HVDBT_NO_NATIVE_PEEP': '1',
        })
        t1_peep, _, _ = run_mode(exe, guest_bin, 't1-baseline', {
            'LC_HVDBT_NO_T2': '1',
            'LC_HVDBT_T2_NO_PAIR64': '1',
        })
        t1_p64, _, _ = run_mode(exe, guest_bin, 't1-pair64', {'LC_HVDBT_NO_T2': '1'})
        t2_eager, _, t2_err = run_mode(exe, guest_bin, 't2-eager', {
            'LC_HVDBT_T2_EAGER': '1',
            'LC_HVDBT_T2_STATS': '1',
            'LC_HVDBT_T2_LOG': '1',
        })
        aot_cold, aot_cold_out, _ = run_mode(exe, guest_bin, 'aot-cold', {
            'LC_HVDBT_T2_EAGER': '1',
            'LC_HVDBT_AOT_CACHE': str(aot),
        })
        aot_warm, aot_warm_out, _ = run_mode(exe, guest_bin, 'aot-warm', {
            'LC_HVDBT_T2_EAGER': '1',
            'LC_HVDBT_AOT_CACHE': str(aot),
        })

        for label, got in [('t1-baseline', t1_peep), ('t1-pair64', t1_p64), ('t2-eager', t2_eager),
                           ('aot-cold', aot_cold), ('aot-warm', aot_warm)]:
            if got != ref:
                sys.stderr.write(f'FAIL [{label}] mismatch!\nref: {ref}\ngot: {got}\n')
                return 1

        # Verify Tier-2 stats actually fired pair64, x10..x13 stack-slot promotion, leaf inlining, and AOT reload
        summary_line = next((l for l in reversed(t2_err.splitlines()) if l.startswith('[hvdbt-t2-summary]')), t2_err)
        def stat_val(text: str, key: str) -> int:
            m = re.search(rf'\b{re.escape(key)}=(\d+)', text)
            return int(m.group(1)) if m else -1

        vals = ref.split()
        pf_cnt = int(vals[1 + 0x10 // 4], 16)       # 0x00030110 (#PF snapshot count)
        esp_after = int(vals[1 + 0x70 // 4], 16)    # 0x00030170 (ESP after __stdcall inlining)
        neg_alias_val = int(vals[1 + 0x84 // 4], 16) # 0x00030184 (negative aliasing check: MUST == 0xCAFE0006)
        esp_prev_pg = int(vals[1 + 0x8C // 4], 16)  # 0x0003018C (ESP after prev-page __stdcall)
        wr_2inner = int(vals[1 + 0x90 // 4], 16)    # 0x00030190 (WinRAR-shaped 2-inner outer loop)
        sae_res1 = int(vals[1 + 0x94 // 4], 16)     # 0x00030194 (MOV+SHIFT/ALU & SHIFT+ALU edge audit)
        sae_res2 = int(vals[1 + 0x98 // 4], 16)
        stk_promo = stat_val(summary_line, 'stk_promo')
        pair64 = stat_val(summary_line, 'pair64')
        inline = stat_val(summary_line, 'inline')
        x87_loops = stat_val(summary_line, 'x87')
        iv_fold32 = stat_val(summary_line, 'iv_fold')
        licm_ptr32 = stat_val(summary_line, 'licm_ptr')
        ldp_stp32 = stat_val(summary_line, 'ldp_stp')
        compiled = stat_val(summary_line, 'compiled')
        wrap_res = int(vals[1 + 0xA4 // 4], 16)     # 0x000301A4 (32-bit 0xFFFFF000 -> 0x00000014 wrap result)
        aot_hit_t1 = stat_val(aot_warm_out, 'hits_t1')
        aot_hit_t2 = stat_val(aot_warm_out, 'hits_t2')
        aot_reloc_fail = stat_val(aot_warm_out, 'reloc_fail')

        print(f't2-eager stats: compiled={compiled} stk_promo={stk_promo} pair64={pair64} inline={inline} x87={x87_loops} iv_fold={iv_fold32} licm_ptr={licm_ptr32} ldp_stp={ldp_stp32} wrap=0x{wrap_res:08x} pf_trap={pf_cnt} esp=0x{esp_after:08x} neg=0x{neg_alias_val:08x} esp_prev=0x{esp_prev_pg:08x} wr2=0x{wr_2inner:08x} sae=(0x{sae_res1:08x},0x{sae_res2:08x})')
        print(f'aot-cold: {aot_cold_out.splitlines()[-1]}')
        print(f'aot-warm: {aot_warm_out.splitlines()[-1]}')
        if (pf_cnt != 2 or neg_alias_val != 0xCAFE0006 or compiled < 12 or compiled > 64 or
                stk_promo < 6 or pair64 <= 0 or
                inline < 3 or x87_loops <= 0 or iv_fold32 < 1 or licm_ptr32 < 1 or ldp_stp32 < 2 or
                aot_hit_t1 <= 0 or aot_reloc_fail != 0):
            sys.stderr.write(f'FAIL telemetry assertion!\n--- t2_err ---\n{t2_err}\n--- aot_warm_out ---\n{aot_warm_out}\n')
            return 1

        print(f'PASS [t2-compat]: no-peep == baseline == t1-pair64 == t2-eager == aot-cold == aot-warm (hits_t1={aot_hit_t1}, hits_t2={aot_hit_t2})')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
