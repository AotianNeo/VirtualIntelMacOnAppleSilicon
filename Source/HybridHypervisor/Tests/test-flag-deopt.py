#!/usr/bin/env python3
"""Verify exact fault-time RFLAGS reconstruction (FlagDeopt) under precise_flags=true.

Runs 64-bit long-mode cases that intentionally take #PF (unmapped 2 MiB page)
and #GP (unaligned movaps) between a FlagDeopt-elided ADD/SUB/AND/OR/XOR/INC/DEC
and its subsequent flag killer (and at the killer's own memory operand). Compares
captured hardware IDT RFLAGS against the VAG_FLAG_DEOPT=0 oracle bit-for-bit.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

GUEST_S = r"""
.code64
.text
.globl _guest_start
_guest_start:
    // Clear result slots at 0x10000..0x10400
    xorl %ecx, %ecx
    // Setup cases indexed sequentially; store RFLAGS in 0x10000 + 8*idx, pass/sentinel at end.
    // r14 = output base 0x10000, r15 = 0x200000 (unmapped #PF target), r13 = 0x180008 (unaligned #GP target)
    movq $0x10000, %r14
    movq $0x200000, %r15
    movq $0x180008, %r13
    xorq %r12, %r12 // slot index

    // Helper macro-pattern per case:
    // Case 0: ADD32 reg-reg before #PF load, killed by CMP
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, %ebx
    movl $1, %ebp
    addl %ebp, %ebx
    movq (%r15), %r8
    cmpl $0, %r8d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 1: ADD64 reg-imm negative carry+overflow before #GP movaps, killed by TEST
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $-1, %rbx
    addq $5, %rbx
    movaps (%r13), %xmm0
    testq %r8, %r8
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 2: SUB32 reg-reg borrow before #PF load, killed by ADD
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $5, %ebx
    movl $9, %ebp
    subl %ebp, %ebx
    movq (%r15), %r8
    addl $3, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 3: SUB64 reg-imm signed overflow before #PF load, killed by XOR
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x8000000000000000, %rbx
    subq $1, %rbx
    movq (%r15), %r8
    xorq %r9, %r9
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 4: AND32 imm before #PF load, killed by OR
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x800000f0, %ebx
    andl $0x80000010, %ebx
    movq (%r15), %r8
    orl $1, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 5: OR64 reg-reg (zero -> ZF=1, PF=1) before #GP, killed by SUB
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    xorq %rbx, %rbx
    xorq %rbp, %rbp
    orq %rbp, %rbx
    movaps (%r13), %xmm0
    subq $1, %r9
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 6: XOR32 self (dst == src -> ZF=1, PF=1) before #PF, killed by CMP
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x12345678, %ebx
    xorl %ebx, %ebx
    movq (%r15), %r8
    cmpl $1, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 7: INC32 with CF=1 preserved before #PF load, killed by ADD (includes CF)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    stc
    movl $0x7fffffff, %ebx
    incl %ebx
    movq (%r15), %r8
    addl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 8: INC64 with CF=0 preserved before #GP, killed by NEG
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    clc
    movq $0x0f, %rbx
    incq %rbx
    movaps (%r13), %xmm0
    negq %r9
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 9: DEC32 with CF=1 preserved before #PF, killed by CMP
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    stc
    movl $0x80000000, %ebx
    decl %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 10: DEC64 with CF=0 preserved before #PF, killed by SUB
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    clc
    movq $0, %rbx
    decq %rbx
    movq (%r15), %r8
    subq $2, %r9
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 11: Killer itself faults on memory operand (CMP (%r15), %r8d) after deferred ADD
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x1f, %ebx
    addl $3, %ebx
    cmpl %r8d, (%r15)
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 12: Post-killer normal path check (dead flags before, live after killer)
    movl $0x7fffffff, %ebx
    addl $1, %ebx
    movl $42, %r8d
    subl $50, %r8d
    pushfq
    popq %rax
    movq %rax, (%r14,%r12,8)
    incq %r12

    // Case 13: FDEOPT_CONST_EQ via cmpb + jne fallthrough before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x5a, (%rsp)
    movb $0x5a, %cl
    movl $0x7fffffff, %eax
    addl $2, %eax
    cmpb %cl, (%rsp)
    jne 2f
    movq (%r15), %r8
    xorl %r9d, %r9d
2:  jmp 1f
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 14: FDEOPT_CONST_EQ via testb + jne fallthrough before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0xf0, (%rsp)
    movl $1, %eax
    subl $5, %eax
    testb $0x0f, (%rsp)
    jne 2f
    movq (%r15), %r8
    cmpl $0, %r8d
2:  jmp 1f
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 15: Chained FDEOPT_CONST_EQ -> FDEOPT_CONST_EQ across mapped read before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x12345678, (%rsp)
    movl $0x12345678, %ebx
    cmpl (%rsp), %ebx
    jne 2f
    movl (%rsp), %r8d
    cmpl %r8d, %ebx
    jne 2f
    movq (%r15), %r8
    xorq %r9, %r9
2:  jmp 1f
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 16: FDEOPT_F_MEMVAL INC32 [mem] + safe SSE (movss/cvttss2si) with CF=1 preserved before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x40200000, (%rsp)
    stc
    incl (%rsp)
    movss (%rsp), %xmm0
    cvttss2si %xmm0, %r8d
    movq (%r15), %r9
    incl (%rsp)
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 17: FDEOPT_F_MEMVAL DEC32 [mem] with CF=0 preserved before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000000, (%rsp)
    clc
    decl (%rsp)
    movq (%r15), %r9
    xorl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 18: FDEOPT_F_MEMVAL ADD64 [mem], imm before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $-2, (%rsp)
    addq $7, (%rsp)
    movq (%r15), %r9
    xorq %r9, %r9
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 19: FDEOPT_F_MEMVAL ADD32 [mem], reg before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7ffffff0, (%rsp)
    movl $0x20, %ebp
    addl %ebp, (%rsp)
    movq (%r15), %r9
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 20: same_addr_rmw_run on unmapped address (#PF preserves pre-run RFLAGS)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x8000000000000001, %rbx
    addq %rbx, %rbx
    movq $3, %rax
    addq %rax, (%r15)
    addq %rax, (%r15)
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 21: emit_incdec CF-only passthrough across decl+incl before #PF and live CF read
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $10, %eax
    movl $20, %ebx
    stc
    decl %eax
    incl %ebx
    movq (%r15), %rdx
    addl $0, %edx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 22: FDEOPT_F_MEMVAL INC32 [mem] via R_PF where second incl (%r15) faults on its load
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, (%rsp)
    stc
    incl (%rsp)
    movss (%rsp), %xmm0
    incl (%r15)
    xorl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 23: FDEOPT_SHL via movl+shll before #PF, killed by xorl (non-adjacent src test)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x81, %r8d
    movl %r8d, %ebx
    shll $24, %ebx
    movq (%r15), %r9
    xorl %ecx, %ecx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 24: FDEOPT_SHL n=1 (checks CF + OF=msb^cf) standalone before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0xc0000001, %ebx
    shll $1, %ebx
    movq (%r15), %r9
    addl $1, %ecx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 25: FDEOPT_SHR n=1 (checks CF + OF=old_msb) & FDEOPT_SAR n=7 standalone before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000001, %ebx
    shrl $1, %ebx
    movq (%r15), %r9
    shll $8, %ecx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $-256, %rbx
    sarq $7, %rbx
    movq (%r15), %r9
    shrl $3, %ecx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 27: FDEOPT_IMUL_NO_OVF (movzbl + imull) before #PF, killed by shll
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0xa5, %r8d
    movzbl %r8b, %ecx
    imull $0x79b1, %ecx, %ecx
    movq (%r15), %r9
    shll $8, %edx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 28: FDEOPT_IMUL 32-bit overflow case before #PF (IMUL defines CF & OF; mask 0x801)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $-1, %eax
    testl %eax, %eax
    movl $0x100000, %r8d
    imull $0x10000, %r8d, %ebx
    movq (%r15), %r9
    orl $1, %edx
1:  movq captured_rflags(%rip), %rax; andq $0x801, %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 29: FDEOPT_IMUL 64-bit non-overflow before #PF (IMUL defines CF & OF; mask 0x801)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x40000000, %r8
    imulq $0x7fffffff, %r8, %rbx
    movq (%r15), %r9
    xorl %edx, %edx
1:  movq captured_rflags(%rip), %rax; andq $0x801, %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 30: mov+alu fusion + FlagDeopt (mov+orl) & shift+alu fusion + FlagDeopt (shrl+addl)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x10, %r8d
    movl %r8d, %ebx
    orl $0x20, %ebx
    movq (%r15), %r9
    cmpl $0, %edx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x800, %ebx
    movl $10, %ebp
    shrl $5, %ebx
    addl %ebp, %ebx
    movq (%r15), %r9
    cmpl $0, %edx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 32: Forward-diamond tail duplication #PF on jmp arm (orl $1)
    movl $0, (%rsp)
    movq %rsp, %rsi
    jmp 4f
    .p2align 4
4:
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $1, %eax
    testl %eax, %eax
    jz 2f
    orl $1, %ebx
    movq %r15, %rsi
    jmp 3f
2:
    movl $0x40, %ebx
    shrl $3, %ebx
    addl $7, %ebx
3:
    movl %ebx, (%rsi)
    cmpl $0, %edx
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 33: Forward-diamond tail duplication #PF on fallthrough arm (shrl+addl)
    jmp 4f
    .p2align 4
4:
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    xorl %eax, %eax
    testl %eax, %eax
    jz 2f
    orl $1, %ebx
    movq %rsp, %rsi
    jmp 3f
2:
    movq %r15, %rsi
    movl $0x800, %ebx
    shrl $5, %ebx
    addl $5, %ebx
3:
    movl %ebx, (%rsi)
    cmpl $0, %edx
    jmp 1f
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 34: FDEOPT_MMX_SPILL Case B (#PF on movq %mm0, (%r15) before blind overwrite)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movabsq $0x0001000200030004, %rax
    movq %rax, (%rsp)
    movq (%rsp), %mm0
    paddw %mm0, %mm0
    movq %mm0, (%r15)
    movq (%rsp), %mm0
    emms
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12
    movq captured_mm0(%rip), %rax; movq %rax, 0x400(%r14)

    // Case 35: FDEOPT_MMX_SPILL Case C peeled-loop #PF on iter 1 (0x200000 unmapped)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movabsq $0x1111222233334444, %rax
    movq %rax, 0x10(%rsp)
    movl $0x1ffff0, %esi
    movl $3, %ebp
    .p2align 4
5:
    movq 0x10(%rsp), %mm0
    paddw %mm0, %mm0
    movq %mm0, (%rsi)
    addq $0x10, %rsi
    decl %ebp
    jnz 5b
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12
    movq captured_mm0(%rip), %rax; movq %rax, 0x408(%r14)

    // Case 36: FDEOPT_MMX_SPILL Case C peeled-loop normal exit into epilogue (verifies mm0 spill)
    movabsq $0x0102030405060708, %rax
    movq %rax, 0x10(%rsp)
    movq %rsp, %rsi
    movl $3, %ebp
    .p2align 4
6:
    movq 0x10(%rsp), %mm0
    paddw %mm0, %mm0
    movq %mm0, 0x18(%rsi)
    decl %ebp
    jnz 6b
    movq %mm0, 0x410(%r14)
    emms

    // Case 36: FDEOPT_F_CF0 with XOR + INC before #PF (CF must become 0 even if prior CF=1)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    stc
    movl $0x0f0f0f0f, %ebx
    movl $0x00000000, %ebp
    xorl %ebp, %ebx
    incl %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 37: FDEOPT_F_CF0 with AND + DEC before #PF (CF must become 0 even if prior CF=1)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    stc
    movl $0x80000000, %ebx
    andl $0x80000000, %ebx
    decl %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 38: Join-point FlagDeopt termination across merge into flag-killing label
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $1, %edx
    testl %edx, %edx
    jz 2f
    movl $0x7ffffffe, %ebx
    addl $3, %ebx
    movq (%r15), %r8
    jmp 3f
2:
    movl $20, %ebx
3:
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 39: Last-memop dst clobber allowance (add dst clobbered by faulting load itself)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, %ebx
    movl $5, %ebp
    addl %ebp, %ebx
    movq (%r15), %rbx
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 40: Last-memop src clobber allowance (sub src clobbered by faulting load itself)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $5, %ebx
    movl $9, %ebp
    subl %ebp, %ebx
    movq (%r15), %rbp
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 41: Middle-clobber dst saved into R_PF before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $99, (%rdi)
    movl $5, %ebx
    subl $8, %ebx
    movl (%rdi), %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 42: Middle-clobber src saved into R_AF before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $77, (%rdi)
    movl $0x7fffffff, %ebx
    movl $1, %ebp
    addl %ebp, %ebx
    movl (%rdi), %ebp
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 43: Middle-clobber BOTH dst (R_PF) and src (R_AF) before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000001, %ebx
    movl $0x80000002, %ebp
    addl %ebp, %ebx
    movl $11, %ebx
    movl $22, %ebp
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 44: Memory-source OP_ALU ADD before #PF (R_AF saves mem operand)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $0x7fffffff, (%rdi)
    movl $1, %ebx
    addl (%rdi), %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 45: Memory-source OP_ALU SUB before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $0x80000001, (%rdi)
    movl $2, %ebx
    subl (%rdi), %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 46: CMP+JCC FlagDeopt Case A (cmp imm; je fallthrough -> #PF)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $5, %ebx
    cmpl $9, %ebx
    je 2f
    movq (%r15), %r8
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 47: TEST+JCC FlagDeopt Case A (test reg, reg; jz fallthrough -> #PF on clobbering dst)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000000, %ebx
    testl %ebx, %ebx
    jz 2f
    movq (%r15), %rbx
2:  xorl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 48: TEST+JCC FlagDeopt Case A (test reg, reg; jnz fallthrough when 0 -> #PF)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    xorl %ebx, %ebx
    testl %ebx, %ebx
    jnz 2f
    movq (%r15), %r8
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 49: CMP [mem], 0; je Case A (mem_dst_pf -> #PF)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $0x80000005, (%rdi)
    cmpl $0, (%rdi)
    je 2f
    movq (%r15), %r8
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 50: CMP/TEST+JCC Case B short forward skip taken -> #PF at target
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000001, %ebx
    testl %ebx, %ebx
    jne 2f
    movl $123, %ecx
2:  movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 51: CMP/TEST+JCC Case B fallthrough -> #PF before target
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    xorl %ebx, %ebx
    testl %ebx, %ebx
    jne 2f
    movq (%r15), %r8
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 52: Separated CMP + middle faulting memop + JCC
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $10, %ebx
    cmpl $3, %ebx
    movq (%r15), %r8
    ja 2f
    nop
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 53: DEC+JE cold-exit flag sinking with CF=1 -> #PF on taken target
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    stc
    movl $1, %ebx
    decl %ebx
    je 2f
    cmpl $0, %r9d
    jmp 1f
2:  movq (%r15), %r8
    adcl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 54: INC+JNE cold-exit flag sinking with CF=1 -> #PF on fallthrough
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    stc
    movl $-1, %ebx
    incl %ebx
    jne 2f
    movq (%r15), %r8
    adcl $0, %r9d
    jmp 1f
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 55: FDEOPT_SHL_CL with cl==0 preserving all prior flags before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, %ebx
    addl $1, %ebx
    xorl %ecx, %ecx
    shll %cl, %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 56: FDEOPT_SHR_CL with cl==5 before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000020, %ebx
    movl $5, %ecx
    shrl %cl, %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 57: FDEOPT_SAR_CL with cl==1 before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000001, %ebx
    movl $1, %ecx
    sarl %cl, %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 58: Same-page OP_CALL FlagDeopt kill before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, %ebx
    addl $1, %ebx
    movq (%r15), %r8
    call _local_flag_killer
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 59: FDEOPT_ROL n=1 (32-bit, preserves SF/ZF/PF/AF) before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000001, %r9d
    addl $0, %r9d
    movl $0xc0000001, %ebx
    roll $1, %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 60: FDEOPT_ROL n=5 (32-bit, preserves OF/SF/ZF/PF/AF) before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, %r9d
    addl $1, %r9d
    movl $0x08000001, %ebx
    roll $5, %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 61: FDEOPT_ROL where faulting memop overwrites dst (%rbx) before kill
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x80000002, %ebx
    roll $1, %ebx
    movq (%r15), %rbx
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 62: FDEOPT_ROR n=1 (64-bit, preserves SF/ZF/PF/AF) before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $3, %r9d
    addl $0, %r9d
    movq $0x8000000000000001, %rbx
    rorq $1, %rbx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 63: FDEOPT_ROR n=7 (32-bit, preserves OF/SF/ZF/PF/AF) before #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, %r9d
    addl $1, %r9d
    movl $0x00000040, %ebx
    rorl $7, %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 64: Chained FDEOPT_ROL -> valid mem -> FDEOPT_ROL -> #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $0x04000001, %ebx
    roll $5, %ebx
    movl %ebx, (%rdi)
    roll $3, %ebx
    movq (%r15), %r8
    cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 65: cmp reg, [mem]; jae (mem_save=2 -> R_AF) -> #PF before kill
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $0x00000020, (%rdi)
    movl $0x00000015, %ebx
    cmpl (%rdi), %ebx
    jae 2f
    movq (%r15), %r8
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 66: cmp [mem], reg; jle (mem_save=1 -> R_PF, taken/fallthrough) -> #PF clobbering reg
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $0x80000001, (%rdi)
    movl $0x00000010, %ebx
    cmpl %ebx, (%rdi)
    jle 2f
    movq (%r15), %rbx
2:  xorl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 67: cmp [mem], imm; jb (mem_save=1 -> R_PF) -> #PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movl $0x00000005, (%rdi)
    cmpl $-3, (%rdi)
    jb 2f
    movq (%r15), %r8
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 68: prior FlagDeopt active when cmp reg, [unmapped] #PF fires (must reconstruct addl flags, not overwrite R_AF)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movl $0x7fffffff, %r9d
    addl $1, %r9d
    movl $0x12345678, %ebx
    cmpl (%r15), %ebx
    ja 2f
    nop
2:  cmpl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 69: btq %rbx,(%rdi); adcq $0,%r8 with FlagDeopt active (bit=0) -> faulting [unmapped] before killer
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movabsq $0x123456789abcdef0, %rax
    movq %rax, (%rdi)
    movq $0, %rbx               // bit 0 is 0 -> CF=0
    movq $0x10, %r8
    btq %rbx, (%rdi)
    adcq $0, %r8
    movq (%r15), %r9
    testl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 70: btq %rbx,(%rdi); adcq $0,%r8 with FlagDeopt active (bit=1, r8=0xFFFFFFFFFFFFFFFF -> carry wrap) -> faulting [unmapped]
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movabsq $0x8000000000000010, %rax
    movq %rax, (%rdi)
    movq $63, %rbx              // bit 63 is 1 -> CF=1
    movq $-1, %r8
    btq %rbx, (%rdi)
    adcq $0, %r8
    movq (%r15), %r9
    testl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 71: btq %rbx,(%rdi); adcq $0,%r8 with FlagDeopt active (bit=1, r8=0x7FFFFFFFFFFFFFFF -> OF=1 wrap) -> faulting [unmapped]
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rdi
    movq $1, (%rdi)
    movq $0, %rbx
    movabsq $0x7fffffffffffffff, %r8
    btq %rbx, (%rdi)
    adcq $0, %r8
    movq (%r15), %r9
    testl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 72: prior FlagDeopt active (addq %rcx,%r9) before faulting btl %ebx,(%r15); adcl $0,%r8d -> killer
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movabsq $0x7fffffffffffffff, %r9
    movq $1, %rcx
    addq %rcx, %r9
    movl $3, %ebx
    movl $0x1234, %r8d
    btl %ebx, (%r15)
    adcl $0, %r8d
    xorl %r9d, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 73: 19A peeled loop #PF on iter 1 inside loop body with flive != 0 on backedge
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x1ffff0, %rsi
    xorl %ebp, %ebp
    .p2align 4
7:
    movq (%rsi), %r8
    addq $0x10, %rsi
    incl %ebp
    cmpl $3, %ebp
    jb 7b
    adcl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 74: 19A peeled loop exit (cold exit flive materialization) -> immediate #PF reading CF/ZF/PF
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    movq $0x180000, %rsi
    xorl %ebp, %ebp
    .p2align 4
8:
    movl %ebp, (%rsi)
    incl %ebp
    cmpl $2, %ebp
    jb 8b
    movq (%r15), %r8
    adcl $0, %r9d
1:  movq captured_rflags(%rip), %rax; movq %rax, (%r14,%r12,8); incq %r12

    // Case 75: 19B fused fldt+fstpt m80 faulting on store (verifies exact TOP decrement before #PF & RFLAGS)
    leaq 1f(%rip), %rax; movq %rax, resume_rip(%rip)
    fninit
    movq $0x180000, %rdi
    movabsq $0xC000000000000000, %rax
    movq %rax, (%rdi)
    movw $0x3FFF, 8(%rdi)
    xorl %eax, %eax
    cmpl $1, %eax
    fldt (%rdi)
    fstpt (%r15)
1:  movzwl captured_fsw(%rip), %eax
    andl $0x3800, %eax
    movq %rax, 0x418(%r14)
    fninit
    movq captured_rflags(%rip), %rax
    movq %rax, (%r14,%r12,8); incq %r12

    movq %r12, %rax
    outl %eax, $0xF4
    hlt

.p2align 4
_local_flag_killer:
    subl $0, %r9d
    ret

.globl _fault_handler
.p2align 4
_fault_handler:
    // stack on entry (64-bit #PF / #GP with error code): [rsp+0]=err, [rsp+8]=rip, [rsp+16]=cs, [rsp+24]=rflags
    pushq %rax
    movq 32(%rsp), %rax
    movq %rax, captured_rflags(%rip)
    fnstsw captured_fsw(%rip)
    movq %mm0, captured_mm0(%rip)
    movq resume_rip(%rip), %rax
    movq %rax, 16(%rsp)
    popq %rax
    addq $8, %rsp
    iretq

.data
.p2align 3
captured_rflags: .quad 0
captured_mm0:    .quad 0
resume_rip:      .quad 0
captured_fsw:    .word 0
"""

HARNESS_C = r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "engine_api.h"

#define RAM_BYTES (16ULL << 20)
#define GPA_GDT   0x00001000ULL
#define GPA_IDT   0x00002000ULL
#define GPA_OUT   0x00010000ULL
#define GPA_PML4  0x00020000ULL
#define GPA_PDPT  0x00021000ULL
#define GPA_PD    0x00022000ULL
#define GPA_STACK 0x00040000ULL
#define GPA_CODE  0x00100000ULL

typedef struct {
    EngineHandle *engine;
    uint32_t exit_val;
} Ctx;

static uint64_t cb_mmio_read(void *op, uint64_t g, unsigned s) { (void)op; (void)g; (void)s; return 0; }
static void cb_mmio_write(void *op, uint64_t g, unsigned s, uint64_t v) { (void)op; (void)g; (void)s; (void)v; }
static uint32_t cb_port_read(void *op, uint16_t p, unsigned s) { (void)op; (void)p; (void)s; return 0; }
static void cb_port_write(void *op, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    if (p == 0xF4) {
        Ctx *c = (Ctx *)op;
        c->exit_val = v;
        engine_request_exit(c->engine);
    }
}
static bool cb_read_msr(void *op, uint32_t m, uint64_t *v) { (void)op; (void)m; *v = 0; return false; }
static bool cb_write_msr(void *op, uint32_t m, uint64_t v) { (void)op; (void)m; (void)v; return false; }
static void cb_cpuid(void *op, uint32_t l, uint32_t s, uint32_t o[4]) { (void)op; (void)l; (void)s; o[0]=o[1]=o[2]=o[3]=0; }
static int cb_ack_irq(void *op) { (void)op; return -1; }
static bool cb_has_irq(void *op) { (void)op; return false; }
static bool cb_wait_irq(void *op, uint64_t dl) { (void)op; (void)dl; return false; }
static void cb_eoi(void *op, uint8_t v) { (void)op; (void)v; }
static void cb_icr(void *op, uint64_t icr) { (void)op; (void)icr; }

static void set_idt64(uint8_t *idt, int vec, uint64_t handler, uint16_t sel) {
    uint64_t *e = (uint64_t *)(idt + vec * 16);
    e[0] = (handler & 0xFFFFULL) | ((uint64_t)sel << 16) | (0x8E00ULL << 32) | ((handler & 0xFFFF0000ULL) << 32);
    e[1] = handler >> 32;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    uint64_t entry_off = strtoull(argv[2], NULL, 0);
    uint64_t hdl_off = strtoull(argv[3], NULL, 0);
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) return 3;
    uint8_t *ram = mmap(NULL, RAM_BYTES, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (ram == MAP_FAILED) return 4;
    size_t n = fread(ram + GPA_CODE, 1, 0x40000, fp);
    fclose(fp);
    if (!n) return 5;

    // 3-level 2 MiB identity page table for [0..2 MiB); [2 MiB..4 MiB) stays unmapped for #PF.
    *(uint64_t *)(ram + GPA_PML4) = GPA_PDPT | 3ULL;
    *(uint64_t *)(ram + GPA_PDPT) = GPA_PD | 3ULL;
    *(uint64_t *)(ram + GPA_PD) = 0x83ULL; // Present | RW | PS(2M)

    // 64-bit GDT: [1]=0x08 64-bit code, [2]=0x10 data
    uint64_t *gdt = (uint64_t *)(ram + GPA_GDT);
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00CF92000000FFFFULL;

    set_idt64(ram + GPA_IDT, 13, GPA_CODE + hdl_off, 0x08);
    set_idt64(ram + GPA_IDT, 14, GPA_CODE + hdl_off, 0x08);

    Ctx ctx = {0};
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .ram_host = ram,
        .kernel_model = true,
        .precise_flags = true,
        .tso = true,
        .tzcnt_lzcnt = true,
    };
    EngineMachineOps ops = {
        .opaque = &ctx,
        .mmio_read = cb_mmio_read, .mmio_write = cb_mmio_write,
        .port_read = cb_port_read, .port_write = cb_port_write,
        .read_msr = cb_read_msr, .write_msr = cb_write_msr,
        .cpuid = cb_cpuid,
        .acknowledge_interrupt = cb_ack_irq,
        .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wait_irq,
        .apic_eoi = cb_eoi, .apic_icr = cb_icr,
    };
    EngineHandle *eng = engine_create(&cfg, &ops);
    if (!eng) return 6;
    ctx.engine = eng;

    EngineX86State st = {0};
    st.rip = GPA_CODE + entry_off;
    st.gpr[4] = GPA_STACK + 0x2000ULL;
    st.rflags = 0x202ULL;
    st.cr0 = 0x80050033ULL; // PG | WP | NE | ET | MP | PE
    st.cr3 = GPA_PML4;
    st.cr4 = 0x00000620ULL; // OSFXSR | OSXMMEXCPT | PAE
    st.efer = 0xD01ULL;     // NXE | LMA | LME | SCE
    st.gdt_base = GPA_GDT; st.gdt_limit = 0x1F;
    st.idt_base = GPA_IDT; st.idt_limit = 0xFF;
    st.sel[0] = 0x10; st.sel[1] = 0x08; st.sel[2] = 0x10; st.sel[3] = 0x10;
    st.mxcsr = 0x1F80;
    engine_set_state(eng, &st);

    EngineRunResult res = engine_run(eng);
    if (res != ENGINE_RUN_EXIT) {
        fprintf(stderr, "engine_run=%d err=%s\n", res, engine_error_text(eng));
        return 7;
    }
    const uint64_t *out = (const uint64_t *)(ram + GPA_OUT);
    const uint64_t *mmx_out = (const uint64_t *)(ram + GPA_OUT + 0x400);
    printf("count=%u\n", ctx.exit_val);
    for (uint32_t i = 0; i < ctx.exit_val && i < 128; i++)
        printf("case%02u=%016llx\n", i, (unsigned long long)(out[i] & 0x8D5ULL));
    for (uint32_t m = 0; m < 3; m++)
        printf("mmx%u=%016llx\n", m, (unsigned long long)mmx_out[m]);
    printf("fsw=%04llx\n", (unsigned long long)mmx_out[3]);
    engine_destroy(eng);
    return 0;
}
"""


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    repo = hv.parent
    lib_candidates = [
        hv / ".build/release/libEngine.a",
        repo / "Build/HybridEngine/Package/.build/release/libEngine.a",
    ]
    existing = [p for p in lib_candidates if p.is_file()]
    lib_engine = max(existing, key=lambda p: p.stat().st_mtime) if existing else None
    if lib_engine is None:
        sys.exit("libEngine.a not found; run build.sh release first")

    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib/swift/macosx"

    with tempfile.TemporaryDirectory(prefix="hvdbt-flag-deopt-") as td:
        work = Path(td)
        g_s = work / "guest.s"
        g_o = work / "guest.o"
        g_bin = work / "guest.bin"
        h_c = work / "harness.c"
        exe = work / "test-flag-deopt"
        g_s.write_text(GUEST_S)
        h_c.write_text(HARNESS_C)

        subprocess.run([
            "xcrun", "clang", "-target", "x86_64-unknown-none-elf",
            "-c", str(g_s), "-o", str(g_o),
        ], check=True)
        # Extract flat binary at VA 0x100000 using ld + llvm-objcopy / otool? Use macho ld + flat extractor via python or objcopy.
        # Note x86_64-unknown-none-elf produces ELF, so link with ld.lld or link macho x86_64 and strip? Let's check llvm-objcopy!
        g_elf = work / "guest.elf"
        subprocess.run([
            "xcrun", "clang", "-target", "x86_64-apple-macos10.9", "-c", str(g_s), "-o", str(g_o),
        ], check=True)
        subprocess.run([
            "ld", "-arch", "x86_64", "-preload", "-e", "_guest_start", "-no_uuid", "-pagezero_size", "0",
            "-segaddr", "__TEXT", "0x00100000", "-segaddr", "__DATA", "0x00110000",
            "-o", str(g_elf), str(g_o),
        ], check=True)
        syms = {}
        for line in subprocess.check_output(["nm", str(g_elf)], text=True).splitlines():
            parts = line.split()
            if len(parts) == 3:
                syms[parts[2]] = int(parts[0], 16)
        entry_off = syms["_guest_start"] - 0x100000
        hdl_off = syms["_fault_handler"] - 0x100000

        # Extract flat memory image [0x100000..0x120000) directly from Mach-O segments via otool/python.
        image = bytearray(0x20000)
        ot = subprocess.check_output(["otool", "-l", str(g_elf)], text=True)
        cur = {}
        segs = []
        for l in ot.splitlines():
            ls = l.strip()
            if ls.startswith("segname "):
                if cur: segs.append(cur)
                cur = {"name": ls.split()[1]}
            elif ls.startswith("vmaddr "): cur["vmaddr"] = int(ls.split()[1], 16)
            elif ls.startswith("fileoff "): cur["fileoff"] = int(ls.split()[1])
            elif ls.startswith("filesize "): cur["filesize"] = int(ls.split()[1])
        if cur: segs.append(cur)
        raw = g_elf.read_bytes()
        for s in segs:
            if s.get("vmaddr", 0) >= 0x100000 and s.get("filesize", 0) > 0:
                off = s["vmaddr"] - 0x100000
                image[off:off + s["filesize"]] = raw[s["fileoff"]:s["fileoff"] + s["filesize"]]
        g_bin.write_bytes(bytes(image))

        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-target", "arm64-apple-macosx11.0",
            "-I", str(hv / "Sources/CEngine/include"),
            str(h_c), str(lib_engine),
            "-lc++",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift",
            "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(exe),
        ], check=True)
        subprocess.run([
            "codesign", "--force", "--sign", "-",
            "--entitlements", str(hv / "Engine.entitlements"),
            str(exe),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        out_on = subprocess.check_output([str(exe), str(g_bin), hex(entry_off), hex(hdl_off)], text=True).strip()
        out_off = subprocess.check_output(
            [str(exe), str(g_bin), hex(entry_off), hex(hdl_off)],
            env={**os.environ, "VAG_FLAG_DEOPT": "0"},
            text=True,
        ).strip()
        out_bal = subprocess.check_output(
            [str(exe), str(g_bin), hex(entry_off), hex(hdl_off)],
            env={**os.environ, "VAG_X87_MODE": "balanced"},
            text=True,
        ).strip()
        if out_on != out_off or out_bal != out_off:
            print("FAIL: FlagDeopt/X87 mismatch vs VAG_FLAG_DEOPT=0!")
            print("=== ON ===\n" + out_on)
            print("=== BAL ===\n" + out_bal)
            print("=== OFF ===\n" + out_off)
            return 1
        lines = out_on.splitlines()
        if lines[0] != "count=76" or "fsw=3800" not in lines:
            print(f"FAIL: unexpected output head/fsw {lines[0]!r} / {lines[-1]!r}")
            return 1
        print(f"PASS test-flag-deopt ({lines[0]}, fsw=3800): exact RFLAGS, MMX & TOP match on all #PF/#GP faults")
        return 0


if __name__ == "__main__":
    sys.exit(main())
