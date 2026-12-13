#!/usr/bin/env python3
"""Comprehensive standalone HVDBT AMD-V / SVM unit test suite.

Covers all five architectural & EL1 fast-path pillars deterministically:
  1. Shadow-on-NPT (64-bit paged L2):
     - L1 sets up HSAVE, 4-level NPT (non-identity L2 GPA -> L1 PA), L2 4-level PTs
       (non-identity L2 VA -> L2 GPA), VMCB (nested_ctl=1, asid=1), and runs
       CLGI -> VMLOAD -> VMRUN.
     - L2 runs compute + paged memory reads/writes + FS/GS reads -> exits via VMMCALL.
     - Verifies exact checksum, exit_code == 0x81, save.rip, next_rip (NRIPSAVE), and
       L1 physical page contents.
  2. NPT Demand Fault (SVM_EXIT_NPF = 0x400) & PI_NPT Coherence:
     - 2A: L2 accesses unmapped L2 GPA -> SVM_EXIT_NPF (0x400), exit_info_1 & SVM_NPTEXIT_GPA,
       exit_info_2 == faulting_l2_gpa, next_rip == 0, DECODEASSIST insn_len > 0.
       L1 maps missing NPT PTE, re-enters VMRUN, L2 completes read+write cleanly.
     - 2B: L1 modifies an ALREADY-MAPPED NPT PTE to point the SAME L2 GPA to a DIFFERENT
       L1 physical page (NO tlb_ctl, NO INVLPGA) -> triggers PI_NPT write-protection zap
       (stat_svm_npt_zaps increments) -> L2 immediately reads NEW L1 page's value.
  3. VMCB Intercepts & Semantics:
     - 3A: CPUID intercept (0x72) + next_rip + injected synthetic CPUID values.
     - 3B: IOIO intercept (0x7B) with IOPM bitmap (OUTB intercepted + INL intercepted with
       exact exit_info_1 port/size/type/addrsize & exit_info_2 == next_rip; unintercepted
       port executes INL/OUTL directly without #VMEXIT).
     - 3C: MSR intercept (0x7C) with MSRPM bitmap (MSR_TSC_AUX intercepted for WRMSR
       info1==1 and RDMSR info1==0; unintercepted WRMSR/RDMSR/RDTSCP updates MSR_TSC_AUX).
     - 3D: RDTSC + tsc_offset (unintercepted RDTSC reflects VMCB tsc_offset while host TSC
       is restored on #VMEXIT; intercepted RDTSC exits with 0x6E + next_rip).
     - 3E: EXCP #PF intercept (0x4E) for read & write faults: exit_info_2 == faulting_va,
       exact PF error code in exit_info_1, AND L2 saved CR2 is NOT modified.
     - 3F: HLT (0x78), PAUSE (0x77), PUSHF (0x70, RSP untouched), POPF (0x71),
       CR0 read (0x000) & CR0 write (0x010) intercepts + next_rip.
     - 3G: V_IRQ injection / SVM_EXIT_VINTR (0x64) + V_INTR_MASKING (CR8 <-> V_TPR):
       masked while V_INTR_PRIO <= V_TPR, CR8 read returns V_TPR, CR8 write lowers V_TPR
       triggering immediate SVM_EXIT_VINTR (0x64); then clearing VINTR intercept delivers
       virtual vector 0x55 directly into L2's IDT and clears V_IRQ.
  4. EL1 Fast Path Verification (CLGI / STGI / VMLOAD / VMSAVE / VMRUN / #VMEXIT / INVLPGA):
     - VMLOAD/VMSAVE lossless round-trip of FS.base, GS.base, KERNEL_GS_BASE, STAR, LSTAR,
       SFMASK (verified via both RDMSR and VMSAVE output VMCB).
     - CLGI / STGI toggle SVM_F_GIF cleanly (verified via EngineSvmState probe).
     - INVLPGA drops ASID view cleanly (verified via stat_svm_npt_zaps increment).
     - Asserts stat_svm_fast_vmrun > 0, stat_svm_fast_vmexit > 0, stat_svm_fast_misc > 0,
       stat_svm_npf > 0, stat_svm_npt_zaps > 0, and stat_svm_exits == 0 (pure EL1 fast path).
  5. Unpaged 32-bit Protected-Mode L2 under NPT (CR0.PE=1, CR0.PG=0):
     - Flat 32-bit L2 (EFER=SVME only, CR0.PG=0, nested_ctl=1, asid=2) runs compute,
       NPT-mapped data reads/writes, and 32-bit stack ops -> exits via VMMCALL (0x81)
       with exact checksum and L1 R8..R15 preserved across the 64b <-> 32b switch.
"""
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

# ============================================================================
# L2 64-bit Paged Guest (linked flat at L2 VA 0x10000000)
#   L2 VA 0x10000000..0x10007FFF -> L2 GPA 0x00400000..0x00407FFF -> L1 PA 0x00600000..0x00607FFF
#   L2 VA 0x10010000 (Data)      -> L2 GPA 0x00410000             -> L1 PA 0x00610000
#   L2 VA 0x10011000 (NPF test)  -> L2 GPA 0x00411000             -> UNMAPPED -> L1 PA 0x00611000
#   L2 VA 0x10012000 (Coherence) -> L2 GPA 0x00412000             -> L1 PA 0x00612000 -> 0x00613000
#   L2 VA 0x10020000 (#PF test)  -> NOT PRESENT in L2 PT
# ============================================================================
GUEST_L2_64_S = r"""
.code64
.text

/* ---- Test 1: 64-bit Paged Shadow-on-NPT compute + memory R/W + FS/GS ---- */
.globl l2_test1_entry
.globl l2_test1_vmmcall
.globl l2_test1_after_vmmcall
.balign 16
l2_test1_entry:
    movq $0x10010000, %rdi
    xorq %rcx, %rcx
    movabsq $0x9E3779B97F4A7C15, %rax
    movabsq $0x0101010101010101, %r8
    movabsq $0x13579BDF2468ACE0, %r9
.Lt1_loop:
    leaq 1(%rcx), %rdx
    imulq %r8, %rdx
    addq %r9, %rdx
    movq %rdx, (%rdi,%rcx,8)
    /* Read back through paged shadow mapping and fold into checksum */
    movq (%rdi,%rcx,8), %rbx
    imulq $131, %rax, %rax
    xorq %rbx, %rax
    incq %rcx
    cmpq $32, %rcx
    jb .Lt1_loop

    /* Exercise L2 paged stack and VMLOAD'd FS.base (0x10010100) / GS.base (0x10010200) */
    pushq %rax
    popq %rax
    movq %fs:0, %rbx
    xorq %rbx, %rax
    movq %gs:0, %rbx
    addq %rbx, %rax
l2_test1_vmmcall:
    .byte 0x0F, 0x01, 0xD9        /* vmmcall */
l2_test1_after_vmmcall:
    nop

/* ---- Test 2A: NPT Demand Fault (SVM_EXIT_NPF = 0x400) ---- */
.globl l2_test2_npf_entry
.globl l2_test2_npf_load_insn
.globl l2_test2_npf_vmmcall
.balign 16
l2_test2_npf_entry:
    movq $0x10011000, %rsi
l2_test2_npf_load_insn:
    movq (%rsi), %rbx             /* initially unmapped in NPT -> SVM_EXIT_NPF! */
    addq $0x100, %rbx
    movq %rbx, 8(%rsi)            /* store into newly mapped NPT page */
    movq %rbx, %rax
l2_test2_npf_vmmcall:
    .byte 0x0F, 0x01, 0xD9

/* ---- Test 2B: PI_NPT Coherence (remap already-mapped NPT PTE -> new L1 PA) ---- */
.globl l2_test2_coh_entry
.globl l2_test2_coh_vmmcall1
.globl l2_test2_coh_after1
.globl l2_test2_coh_vmmcall2
.balign 16
l2_test2_coh_entry:
    movq $0x10012000, %rsi
    movq (%rsi), %rax             /* read 1: old L1 PA 0x00612000 */
l2_test2_coh_vmmcall1:
    .byte 0x0F, 0x01, 0xD9
l2_test2_coh_after1:
    movq (%rsi), %rax             /* read 2: MUST see NEW L1 PA 0x00613000 (no stale shadow!) */
l2_test2_coh_vmmcall2:
    .byte 0x0F, 0x01, 0xD9

/* ---- Test 3A: CPUID intercept (0x72) + next_rip ---- */
.globl l2_test3_cpuid_entry
.globl l2_test3_cpuid_insn
.globl l2_test3_cpuid_after
.globl l2_test3_cpuid_vmmcall
.balign 16
l2_test3_cpuid_entry:
    movl $0x13370001, %eax
    xorl %ecx, %ecx
l2_test3_cpuid_insn:
    cpuid
l2_test3_cpuid_after:
    xorq %rbx, %rax
    xorq %rcx, %rax
    xorq %rdx, %rax
l2_test3_cpuid_vmmcall:
    .byte 0x0F, 0x01, 0xD9

/* ---- Test 3B: IOIO intercept (0x7B) with IOPM + unintercepted port ---- */
.globl l2_test3_io_entry
.globl l2_test3_io_out_insn
.globl l2_test3_io_out_after
.globl l2_test3_io_in_insn
.globl l2_test3_io_in_after
.globl l2_test3_io_vmmcall
.balign 16
l2_test3_io_entry:
    movw $0x0120, %dx
    movb $0xAB, %al
l2_test3_io_out_insn:
    outb %al, %dx                 /* intercepted in IOPM: port 0x120, OUT, 8-bit */
l2_test3_io_out_after:
    movw $0x0124, %dx
l2_test3_io_in_insn:
    inl %dx, %eax                 /* intercepted in IOPM: port 0x124, IN, 32-bit */
l2_test3_io_in_after:
    /* Unintercepted port 0x128: must execute WITHOUT #VMEXIT */
    movw $0x0128, %dx
    movl $0x55AA1234, %eax
    outl %eax, %dx
    xorl %eax, %eax
    inl %dx, %eax
l2_test3_io_vmmcall:
    .byte 0x0F, 0x01, 0xD9

/* ---- Test 3C: MSR intercept (0x7C) with MSRPM + unintercepted MSR_TSC_AUX ---- */
.globl l2_test3_msr_entry
.globl l2_test3_wrmsr_insn
.globl l2_test3_wrmsr_after
.globl l2_test3_rdmsr_insn
.globl l2_test3_rdmsr_after
.globl l2_test3_msr_vmmcall
.balign 16
l2_test3_msr_entry:
    movl $0xC0000103, %ecx        /* MSR_TSC_AUX */
    movl $0x00004242, %eax
    xorl %edx, %edx
l2_test3_wrmsr_insn:
    wrmsr                         /* intercepted write (info1 == 1) */
l2_test3_wrmsr_after:
    movl $0xC0000103, %ecx
l2_test3_rdmsr_insn:
    rdmsr                         /* intercepted read (info1 == 0) */
l2_test3_rdmsr_after:
    /* L1 clears MSRPM bit for MSR_TSC_AUX before resuming here! */
    movl $0xC0000103, %ecx
    movl $0x0000BEEF, %eax
    xorl %edx, %edx
    wrmsr                         /* unintercepted: updates MSR_TSC_AUX */
    xorl %eax, %eax
    xorl %edx, %edx
    rdmsr                         /* unintercepted: reads 0x0000BEEF */
    movl %eax, %ebx
    xorl %ecx, %ecx
    rdtscp                        /* unintercepted: ECX == 0x0000BEEF */
    shlq $32, %rcx
    movl %ebx, %eax
    orq %rcx, %rax
l2_test3_msr_vmmcall:
    .byte 0x0F, 0x01, 0xD9

/* ---- Test 3D: RDTSC + tsc_offset (unintercepted, then intercepted 0x6E) ---- */
.globl l2_test3_rdtsc_entry
.globl l2_test3_rdtsc_vmmcall
.globl l2_test3_rdtsc_int_insn
.globl l2_test3_rdtsc_int_after
.balign 16
l2_test3_rdtsc_entry:
    rdtsc                         /* unintercepted: must include VMCB tsc_offset! */
    shlq $32, %rdx
    orq %rdx, %rax
l2_test3_rdtsc_vmmcall:
    .byte 0x0F, 0x01, 0xD9
l2_test3_rdtsc_int_insn:
    rdtsc                         /* intercepted: SVM_EXIT_RDTSC (0x6E) */
l2_test3_rdtsc_int_after:
    nop

/* ---- Test 3E: EXCP #PF intercept (0x4E) without modifying L2 CR2 ---- */
.globl l2_test3_pf_entry
.globl l2_test3_pf_rd_insn
.globl l2_test3_pf_wr_insn
.balign 16
l2_test3_pf_entry:
    movq $0x10020000, %rsi        /* L2_PT[0x20] == 0 (not present) */
l2_test3_pf_rd_insn:
    movq (%rsi), %rax             /* read #PF at 0x10020000 */
l2_test3_pf_wr_insn:
    movq %rax, 0x18(%rsi)         /* write #PF at 0x10020018 */
    nop

/* ---- Test 3F: HLT, PAUSE, PUSHF, POPF, CR0 read/write intercepts ---- */
.globl l2_test3_misc_entry
.globl l2_test3_hlt_insn
.globl l2_test3_hlt_after
.globl l2_test3_pause_insn
.globl l2_test3_pause_after
.globl l2_test3_pushf_insn
.globl l2_test3_pushf_after
.globl l2_test3_popf_insn
.globl l2_test3_popf_after
.globl l2_test3_crrd_insn
.globl l2_test3_crrd_after
.globl l2_test3_crwr_insn
.globl l2_test3_crwr_after
.globl l2_test3_misc_vmmcall
.balign 16
l2_test3_misc_entry:
l2_test3_hlt_insn:
    hlt
l2_test3_hlt_after:
l2_test3_pause_insn:
    .byte 0xF3, 0x90              /* pause */
l2_test3_pause_after:
l2_test3_pushf_insn:
    pushfq
l2_test3_pushf_after:
    pushq $0x00000202             /* stage valid flags on stack for popfq probe */
l2_test3_popf_insn:
    popfq
l2_test3_popf_after:
    addq $8, %rsp                 /* clean up staged flags since popfq intercepted */
l2_test3_crrd_insn:
    movq %cr0, %rax
l2_test3_crrd_after:
l2_test3_crwr_insn:
    movq %rax, %cr0
l2_test3_crwr_after:
l2_test3_misc_vmmcall:
    .byte 0x0F, 0x01, 0xD9

/* ---- Test 3G: V_IRQ / SVM_EXIT_VINTR (0x64) + V_INTR_MASKING (CR8 <-> V_TPR) ---- */
.globl l2_test3_vintr_entry
.globl l2_test3_vintr_after_cr8
.globl l2_test3_vintr_vmmcall
.globl l2_irq55_handler
.balign 16
l2_test3_vintr_entry:
    xorq %rbx, %rbx
    xorq %r12, %r12
    movq %cr8, %rbx               /* V_TPR == 6, V_INTR_PRIO == 5 -> masked, RBX == 6 */
    movq $4, %rax
    movq %rax, %cr8               /* V_TPR := 4 < V_INTR_PRIO (5) -> immediate SVM_EXIT_VINTR! */
l2_test3_vintr_after_cr8:
    /* On re-entry with SVM_EXIT_VINTR cleared, vector 0x55 is delivered BEFORE vmmcall! */
l2_test3_vintr_vmmcall:
    .byte 0x0F, 0x01, 0xD9

.balign 16
l2_irq55_handler:
    pushq %rax
    movq $0x5555CAFE, %r12
    movq $0x10010300, %rax
    incl (%rax)
    popq %rax
    iretq
"""

# ============================================================================
# L2 32-bit Unpaged Protected-Mode Guest (CR0.PE=1, CR0.PG=0, NPT active)
#   Linked flat at L2 GPA 0x00440000 -> mapped via NPT to L1 PA 0x00640000
#   Data page at L2 GPA 0x00444000   -> L1 PA 0x00644000
#   Stack page at L2 GPA 0x00445000  -> L1 PA 0x00645000 (ESP = 0x00445F00)
# ============================================================================
GUEST_L2_32_S = r"""
.code32
.text
.globl l2_32_entry
.globl l2_32_vmmcall
.globl l2_32_after_vmmcall
.balign 16
l2_32_entry:
    movl $0x00444000, %esi
    movl $0x00444100, %edi
    xorl %ecx, %ecx
    movl $0x12345678, %eax
.L32_loop:
    movl (%esi,%ecx,4), %edx
    leal (%edx,%edx,2), %edx      /* val * 3 */
    addl %ecx, %edx               /* + idx */
    movl %edx, (%edi,%ecx,4)
    pushl %edx
    popl %ebx
    imull $33, %eax, %eax
    xorl %ebx, %eax
    incl %ecx
    cmpl $16, %ecx
    jb .L32_loop
    movl %eax, 0x00444200
l2_32_vmmcall:
    .byte 0x0F, 0x01, 0xD9        /* vmmcall */
l2_32_after_vmmcall:
    nop
"""

# ============================================================================
# L1 64-bit Hypervisor Guest (linked flat at L1 VA==PA 0x00100000)
# ============================================================================
GUEST_L1_S = r"""
.code64
.include "l2_syms.inc"

.equ RES_BASE,       0x00030000
.equ HSAVE_PA,       0x00040000
.equ VMCB64_PA,      0x00041000
.equ VMCB32_PA,      0x00042000
.equ VMCB_AUX_PA,    0x00043000
.equ VMCB_SAVE_PA,   0x00044000
.equ VMCB_HOST_PA,   0x00045000
.equ IOPM_PA,        0x00048000
.equ MSRPM_PA,       0x0004C000
.equ NPT_PT_PA,      0x00203000

/* VMCB control offsets */
.equ V_CR_RD,        0x000
.equ V_CR_WR,        0x002
.equ V_EXCP,         0x008
.equ V_INTERCEPT,    0x00C
.equ V_TSC_OFF,      0x050
.equ V_TLB_CTL,      0x05C
.equ V_INT_CTL,      0x060
.equ V_INT_VEC,      0x064
.equ V_EXIT_CODE,    0x070
.equ V_EXIT_INFO1,   0x078
.equ V_EXIT_INFO2,   0x080
.equ V_NEXT_RIP,     0x0C8
.equ V_INSN_LEN,     0x0D0

/* VMCB save offsets */
.equ S_RFLAGS,       0x570
.equ S_RIP,          0x578
.equ S_RSP,          0x5D8
.equ S_RAX,          0x5F8
.equ S_CR2,          0x640

/* Intercept bits (offset from 0x60) */
.equ INT_VINTR,      (1 << 4)      /* 0x64 */
.equ INT_RDTSC,      (1 << 14)     /* 0x6E */
.equ INT_PUSHF,      (1 << 16)     /* 0x70 */
.equ INT_POPF,       (1 << 17)     /* 0x71 */
.equ INT_CPUID,      (1 << 18)     /* 0x72 */
.equ INT_PAUSE,      (1 << 23)     /* 0x77 */
.equ INT_HLT,        (1 << 24)     /* 0x78 */
.equ INT_IOIO,       (1 << 27)     /* 0x7B */
.equ INT_MSR,        (1 << 28)     /* 0x7C */
.equ INT_VMRUN_LO,   0             /* bit 32 = 1 << 32 */

.macro OP_VMRUN
    .byte 0x0F, 0x01, 0xD8
.endm
.macro OP_VMLOAD
    .byte 0x0F, 0x01, 0xDA
.endm
.macro OP_VMSAVE
    .byte 0x0F, 0x01, 0xDB
.endm
.macro OP_STGI
    .byte 0x0F, 0x01, 0xDC
.endm
.macro OP_CLGI
    .byte 0x0F, 0x01, 0xDD
.endm
.macro OP_INVLPGA
    .byte 0x0F, 0x01, 0xDF
.endm

/* Store 64-bit reg into RES_BASE + idx*8 */
.macro STORE_RES idx, reg
    movq \reg, RES_BASE + (\idx)*8
.endm

/* Helper: run VMCB64_PA once with CLGI -> VMLOAD -> VMRUN -> VMSAVE -> VMLOAD(host) -> STGI.
 * Preserves L2's RBX..R15 except RAX (which becomes VMCB64_PA on exit; L2 RAX is in VMCB->save.rax). */
.macro RUN_VMCB64
    movq $VMCB_HOST_PA, %rax
    OP_VMSAVE
    OP_CLGI
    movq $VMCB64_PA, %rax
    OP_VMLOAD
    OP_VMRUN
    OP_VMSAVE
    movq $VMCB_HOST_PA, %rax
    OP_VMLOAD
    OP_STGI
.endm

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

    /* Program MSR_VM_HSAVE_PA (0xC0010117) via real WRMSR */
    movl $0xC0010117, %ecx
    movl $HSAVE_PA, %eax
    xorl %edx, %edx
    wrmsr

    /* =====================================================================
     * TEST 4A: EL1 Fast Path — CLGI / STGI GIF toggle + VMLOAD / VMSAVE
     * lossless round-trip of FS.base, GS.base, KERNEL_GS_BASE, STAR, LSTAR, SFMASK
     * ===================================================================== */
    movq $VMCB_HOST_PA, %rax
    OP_VMSAVE

    OP_CLGI
    movl $1, %eax                 /* probe 1: verify SVM_F_GIF == 0 after CLGI */
    outl %eax, $0xF7
    OP_STGI
    movl $2, %eax                 /* probe 2: verify SVM_F_GIF != 0 after STGI */
    outl %eax, $0xF7

    /* VMLOAD from VMCB_AUX_PA -> verify all 6 MSRs via RDMSR -> VMSAVE to VMCB_SAVE_PA */
    movq $VMCB_AUX_PA, %rax
    OP_VMLOAD

    movl $0xC0000100, %ecx; rdmsr; shlq $32, %rdx; orq %rdx, %rax; STORE_RES 84, %rax
    movl $0xC0000101, %ecx; rdmsr; shlq $32, %rdx; orq %rdx, %rax; STORE_RES 85, %rax
    movl $0xC0000102, %ecx; rdmsr; shlq $32, %rdx; orq %rdx, %rax; STORE_RES 86, %rax
    movl $0xC0000081, %ecx; rdmsr; shlq $32, %rdx; orq %rdx, %rax; STORE_RES 87, %rax
    movl $0xC0000082, %ecx; rdmsr; shlq $32, %rdx; orq %rdx, %rax; STORE_RES 88, %rax
    movl $0xC0000084, %ecx; rdmsr; shlq $32, %rdx; orq %rdx, %rax; STORE_RES 89, %rax

    movq $VMCB_SAVE_PA, %rax
    OP_VMSAVE

    /* Restore host FS/GS/TR/STAR/LSTAR/SFMASK */
    movq $VMCB_HOST_PA, %rax
    OP_VMLOAD

    /* =====================================================================
     * TEST 1: Shadow-on-NPT (64-bit paged L2) compute + paged R/W + VMMCALL
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $0x0000000300000000, %rax   /* VMRUN (bit 32) | VMMCALL (bit 33) */
    movq %rax, V_INTERCEPT(%r14)
    movq $l2_test1_entry, S_RIP(%r14)
    movq $0x1000FF00, S_RSP(%r14)
    movq $0x00000002, S_RFLAGS(%r14)

    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 0, %rax
    movq S_RIP(%r14), %rax;       STORE_RES 1, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 2, %rax
    movq S_RAX(%r14), %rax;       STORE_RES 3, %rax
    movq 0x00610000, %rax;        STORE_RES 4, %rax
    movq 0x006100F8, %rax;        STORE_RES 5, %rax

    /* =====================================================================
     * TEST 2A: NPT Demand Fault (SVM_EXIT_NPF = 0x400) on L2 GPA 0x00411000
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movq $l2_test2_npf_entry, S_RIP(%r14)
    movq $0x1000FF00, S_RSP(%r14)

    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 6, %rax
    movq V_EXIT_INFO1(%r14), %rax; STORE_RES 7, %rax
    movq V_EXIT_INFO2(%r14), %rax; STORE_RES 8, %rax
    movq S_RIP(%r14), %rax;       STORE_RES 9, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 10, %rax
    movzbq V_INSN_LEN(%r14), %rax; STORE_RES 11, %rax

    /* Map missing NPT PTE for L2 GPA 0x00411000 (index 17) -> L1 PA 0x00611000 */
    movq $0x00611007, NPT_PT_PA + 17*8

    /* Re-enter at the same faulting RIP; L2 completes load + store + VMMCALL */
    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 12, %rax
    movq S_RAX(%r14), %rax;       STORE_RES 13, %rax
    movq 0x00611008, %rax;        STORE_RES 14, %rax

    /* =====================================================================
     * TEST 2B: PI_NPT Coherence — modify ALREADY-MAPPED NPT PTE (index 18)
     * from L1 PA 0x00612000 -> 0x00613000 WITHOUT tlb_ctl or INVLPGA!
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movq $l2_test2_coh_entry, S_RIP(%r14)
    movb $0, V_TLB_CTL(%r14)

    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 15, %rax
    movq S_RAX(%r14), %rax;       STORE_RES 16, %rax

    /* Snapshot stat_svm_npt_zaps before writing PI_NPT-protected NPT_PT page */
    movl $3, %eax
    outl %eax, $0xF7

    /* Remap L2 GPA 0x00412000 (index 18) -> NEW L1 PA 0x00613000 (triggers PI_NPT zap!) */
    movq $0x00613007, NPT_PT_PA + 18*8

    /* Snapshot stat_svm_npt_zaps immediately after NPT PTE write */
    movl $4, %eax
    outl %eax, $0xF7

    /* Advance past VMMCALL1 with tlb_ctl == 0 and re-enter: L2 MUST see NEW value! */
    movq $VMCB64_PA, %r14
    movq V_NEXT_RIP(%r14), %rax
    movq %rax, S_RIP(%r14)
    movb $0, V_TLB_CTL(%r14)

    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 17, %rax
    movq S_RAX(%r14), %rax;       STORE_RES 18, %rax

    /* =====================================================================
     * TEST 3A: CPUID intercept (0x72) + next_rip
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $(0x0000000300000000 | INT_CPUID), %rax
    movq %rax, V_INTERCEPT(%r14)
    movq $l2_test3_cpuid_entry, S_RIP(%r14)

    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 19, %rax
    movq S_RIP(%r14), %rax;       STORE_RES 20, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 21, %rax
    movq S_RAX(%r14), %rax;       STORE_RES 22, %rax

    /* Inject synthetic CPUID results and resume at next_rip */
    movq V_NEXT_RIP(%r14), %rax
    movq %rax, S_RIP(%r14)
    movq $0x11223344, S_RAX(%r14)
    movq $0x55667788, %rbx
    movq $0x99AABBCC, %rcx
    movq $0x13579BDF, %rdx

    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 23, %rax
    movq S_RAX(%r14), %rax;       STORE_RES 24, %rax

    /* =====================================================================
     * TEST 3B: IOIO intercept (0x7B) with IOPM bitmap + unintercepted port
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $(0x0000000300000000 | INT_IOIO), %rax
    movq %rax, V_INTERCEPT(%r14)
    movq $l2_test3_io_entry, S_RIP(%r14)

    /* 1) Intercepted OUTB to port 0x120 */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 25, %rax
    movq V_EXIT_INFO1(%r14), %rax; STORE_RES 26, %rax
    movq V_EXIT_INFO2(%r14), %rax; STORE_RES 27, %rax
    movq V_NEXT_RIP(%r14), %rax;   STORE_RES 28, %rax
    movq %rax, S_RIP(%r14)

    /* 2) Intercepted INL from port 0x124 */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 29, %rax
    movq V_EXIT_INFO1(%r14), %rax; STORE_RES 30, %rax
    movq V_EXIT_INFO2(%r14), %rax; STORE_RES 31, %rax
    movq V_NEXT_RIP(%r14), %rax;   STORE_RES 32, %rax
    movq %rax, S_RIP(%r14)

    /* 3) Unintercepted OUTL + INL on port 0x128 -> completes without #VMEXIT until VMMCALL */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 33, %rax
    movq S_RAX(%r14), %rax;        STORE_RES 34, %rax

    /* =====================================================================
     * TEST 3C: MSR intercept (0x7C) with MSRPM bitmap + unintercepted MSR_TSC_AUX
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $(0x0000000300000000 | INT_MSR), %rax
    movq %rax, V_INTERCEPT(%r14)
    movq $l2_test3_msr_entry, S_RIP(%r14)
    /* Set read+write intercept bits (bits 6 & 7 -> 0xC0) for MSR_TSC_AUX (0xC0000103) at msrpm+0x840 */
    movb $0xC0, MSRPM_PA + 0x840

    /* 1) Intercepted WRMSR (info1 == 1) */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 35, %rax
    movq V_EXIT_INFO1(%r14), %rax; STORE_RES 36, %rax
    movq V_NEXT_RIP(%r14), %rax;   STORE_RES 37, %rax
    movq %rax, S_RIP(%r14)

    /* 2) Intercepted RDMSR (info1 == 0) */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 38, %rax
    movq V_EXIT_INFO1(%r14), %rax; STORE_RES 39, %rax
    movq V_NEXT_RIP(%r14), %rax;   STORE_RES 40, %rax
    movq %rax, S_RIP(%r14)

    /* 3) Clear MSRPM bits for MSR_TSC_AUX -> unintercepted WRMSR + RDMSR + RDTSCP */
    movb $0x00, MSRPM_PA + 0x840
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 41, %rax
    movq S_RAX(%r14), %rax;        STORE_RES 42, %rax
    movl $0xC0000103, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    STORE_RES 43, %rax

    /* =====================================================================
     * TEST 3D: RDTSC + tsc_offset (unintercepted, then intercepted 0x6E)
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $0x0000000300000000, %rax
    movq %rax, V_INTERCEPT(%r14)
    movabsq $0x0001000000000000, %rax   /* +2^48 TSC offset for L2 */
    movq %rax, V_TSC_OFF(%r14)
    movq $l2_test3_rdtsc_entry, S_RIP(%r14)

    rdtsc
    shlq $32, %rdx
    orq %rdx, %rax
    STORE_RES 44, %rax

    RUN_VMCB64

    rdtsc
    shlq $32, %rdx
    orq %rdx, %rax
    STORE_RES 46, %rax

    movq $VMCB64_PA, %r14
    movq S_RAX(%r14), %rax;       STORE_RES 45, %rax
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 47, %rax

    /* Now intercept RDTSC (0x6E) */
    movabsq $(0x0000000300000000 | INT_RDTSC), %rax
    movq %rax, V_INTERCEPT(%r14)
    movq V_NEXT_RIP(%r14), %rax
    movq %rax, S_RIP(%r14)

    RUN_VMCB64

    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 48, %rax
    movq S_RIP(%r14), %rax;       STORE_RES 49, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 50, %rax
    movq $0, V_TSC_OFF(%r14)

    /* =====================================================================
     * TEST 3E: EXCP #PF intercept (0x4E) — exit_info_2 == faulting_va AND
     * L2 saved CR2 MUST NOT be modified!
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $0x0000000300000000, %rax
    movq %rax, V_INTERCEPT(%r14)
    movl $(1 << 14), V_EXCP(%r14)
    movabsq $0x123456789ABCDEF0, %rax
    movq %rax, S_CR2(%r14)
    movq $l2_test3_pf_entry, S_RIP(%r14)

    /* Read #PF at 0x10020000 */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 51, %rax
    movq V_EXIT_INFO1(%r14), %rax; STORE_RES 52, %rax
    movq V_EXIT_INFO2(%r14), %rax; STORE_RES 53, %rax
    movq S_CR2(%r14), %rax;        STORE_RES 54, %rax
    movq S_RIP(%r14), %rax;        STORE_RES 55, %rax

    /* Write #PF at 0x10020018 (RSI still holds 0x10020000 from L2!) */
    movq $l2_test3_pf_wr_insn, S_RIP(%r14)
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 56, %rax
    movq V_EXIT_INFO1(%r14), %rax; STORE_RES 57, %rax
    movq V_EXIT_INFO2(%r14), %rax; STORE_RES 58, %rax
    movq S_CR2(%r14), %rax;        STORE_RES 59, %rax
    movq S_RIP(%r14), %rax;        STORE_RES 60, %rax
    movl $0, V_EXCP(%r14)

    /* =====================================================================
     * TEST 3F: HLT (0x78), PAUSE (0x77), PUSHF (0x70), POPF (0x71),
     * CR0 read (0x000), CR0 write (0x010)
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $(0x0000000300000000 | INT_HLT | INT_PAUSE | INT_PUSHF | INT_POPF), %rax
    movq %rax, V_INTERCEPT(%r14)
    movw $1, V_CR_RD(%r14)        /* CR0 read */
    movw $1, V_CR_WR(%r14)        /* CR0 write */
    movq $l2_test3_misc_entry, S_RIP(%r14)
    movq $0x1000FF00, S_RSP(%r14)

    /* 1) HLT */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 61, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 62, %rax
    movq %rax, S_RIP(%r14)

    /* 2) PAUSE */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 63, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 64, %rax
    movq %rax, S_RIP(%r14)

    /* 3) PUSHF (verify RSP is NOT modified!) */
    movq S_RSP(%r14), %rax;       STORE_RES 67, %rax
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 65, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 66, %rax
    movq S_RSP(%r14), %rbx;       STORE_RES 68, %rbx
    movq %rax, S_RIP(%r14)

    /* 4) POPF */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 69, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 70, %rax
    movq %rax, S_RIP(%r14)

    /* 5) CR0 read */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 71, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 72, %rax
    movq %rax, S_RIP(%r14)

    /* 6) CR0 write */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 73, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 74, %rax
    movq %rax, S_RIP(%r14)

    /* 7) Final VMMCALL */
    RUN_VMCB64
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 75, %rax
    movw $0, V_CR_RD(%r14)
    movw $0, V_CR_WR(%r14)

    /* =====================================================================
     * TEST 3G: V_IRQ injection / SVM_EXIT_VINTR (0x64) + V_INTR_MASKING (CR8 <-> V_TPR)
     * ===================================================================== */
    movq $VMCB64_PA, %r14
    movabsq $(0x0000000300000000 | INT_VINTR), %rax
    movq %rax, V_INTERCEPT(%r14)
    /* int_ctl: V_INTR_MASKING(bit24) | V_INTR_PRIO=5(bits19:16) | V_IRQ(bit8) | V_TPR=6(bits3:0) */
    movl $0x01050106, V_INT_CTL(%r14)
    movl $0x00000055, V_INT_VEC(%r14)
    movq $0x00000202, S_RFLAGS(%r14)   /* IF = 1 in L2! */
    movq $l2_test3_vintr_entry, S_RIP(%r14)
    movq $0x1000FF00, S_RSP(%r14)

    /* 1) L2 reads CR8 -> 6 (masked), then writes CR8 := 4 -> immediate SVM_EXIT_VINTR (0x64)! */
    RUN_VMCB64
    STORE_RES 78, %rbx                 /* save L2's RBX (value read from CR8) BEFORE clobbering! */
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 76, %rax
    movq S_RIP(%r14), %rax;        STORE_RES 77, %rax
    movl V_INT_CTL(%r14), %eax;    STORE_RES 79, %rax

    /* 2) Clear SVM_EXIT_VINTR intercept, keep V_IRQ + int_vector=0x55 -> delivers into L2 IDT! */
    movabsq $0x0000000300000000, %rax
    movq %rax, V_INTERCEPT(%r14)

    RUN_VMCB64
    STORE_RES 81, %r12                 /* save L2's R12 (set by l2_irq55_handler to 0x5555CAFE)! */
    movq $VMCB64_PA, %r14
    movq V_EXIT_CODE(%r14), %rax;  STORE_RES 80, %rax
    movl 0x00610300, %eax;         STORE_RES 82, %rax
    movl V_INT_CTL(%r14), %eax;    STORE_RES 83, %rax
    movl $0, V_INT_CTL(%r14)
    movq $0x00000002, S_RFLAGS(%r14)

    /* =====================================================================
     * TEST 4B: INVLPGA on live ASID=1 view -> verifies EL1 fast INVLPGA + view zap
     * ===================================================================== */
    movl $5, %eax
    outl %eax, $0xF7                   /* snapshot zaps before INVLPGA */
    movq $0x10010000, %rax
    movl $1, %ecx                      /* ASID = 1 */
    OP_INVLPGA
    movl $6, %eax
    outl %eax, $0xF7                   /* snapshot zaps after INVLPGA */

    /* =====================================================================
     * TEST 5: Unpaged 32-bit Protected-Mode L2 under NPT (CR0.PE=1, CR0.PG=0)
     * Also verify L1 64-bit R8..R15 sentinels are preserved across 64b <-> 32b!
     * ===================================================================== */
    movq $VMCB_HOST_PA, %rax
    OP_VMSAVE
    OP_CLGI
    movq $VMCB32_PA, %rax
    OP_VMLOAD

    /* Set L1 high-GPR sentinels */
    movabsq $0x08080808CAFEBABE, %r8
    movabsq $0x09090909DEADBEEF, %r9
    movabsq $0x10101010AAAABBBB, %r10
    movabsq $0x11111111CCCCDDDD, %r11
    movabsq $0x1212121211223344, %r12
    movabsq $0x1313131355667788, %r13
    movabsq $0x1414141499AABBCC, %r14
    movabsq $0x15151515DDEEFF00, %r15

    movq $VMCB32_PA, %rax
    OP_VMRUN
    OP_VMSAVE

    /* Check R8..R15 sentinels BEFORE touching them */
    movl $1, %ebx
    movabsq $0x08080808CAFEBABE, %rcx; cmpq %rcx, %r8;  je 1f; xorl %ebx, %ebx
1:  movabsq $0x09090909DEADBEEF, %rcx; cmpq %rcx, %r9;  je 2f; xorl %ebx, %ebx
2:  movabsq $0x10101010AAAABBBB, %rcx; cmpq %rcx, %r10; je 3f; xorl %ebx, %ebx
3:  movabsq $0x11111111CCCCDDDD, %rcx; cmpq %rcx, %r11; je 4f; xorl %ebx, %ebx
4:  movabsq $0x1212121211223344, %rcx; cmpq %rcx, %r12; je 5f; xorl %ebx, %ebx
5:  movabsq $0x1313131355667788, %rcx; cmpq %rcx, %r13; je 6f; xorl %ebx, %ebx
6:  movabsq $0x1414141499AABBCC, %rcx; cmpq %rcx, %r14; je 7f; xorl %ebx, %ebx
7:  movabsq $0x15151515DDEEFF00, %rcx; cmpq %rcx, %r15; je 8f; xorl %ebx, %ebx
8:
    movq $VMCB_HOST_PA, %rax
    OP_VMLOAD
    OP_STGI

    movq $VMCB32_PA, %r14
    movq V_EXIT_CODE(%r14), %rax; STORE_RES 90, %rax
    movq S_RIP(%r14), %rax;       STORE_RES 91, %rax
    movq V_NEXT_RIP(%r14), %rax;  STORE_RES 92, %rax
    movq S_RAX(%r14), %rax;       STORE_RES 93, %rax
    movl 0x00644200, %eax;        STORE_RES 94, %rax
    movq %rbx, %rax;              STORE_RES 95, %rax

    /* Signal completion to runner */
    movl $0x5F10CAFE, %eax
    outl %eax, $0xF4
.Lhalt:
    hlt
    jmp .Lhalt

.balign 16
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0x7FF
    .quad 0x00011000
"""

# ============================================================================
# Native ARM64 Runner Harness linking libEngine.a directly
# ============================================================================
RUNNER_C = r"""
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "engine_api.h"
#include "engine_abi.h"
#include "l2_syms.h"

#define RAM_BYTES (16ULL << 20)

#define HSAVE_PA      0x00040000u
#define VMCB64_PA     0x00041000u
#define VMCB32_PA     0x00042000u
#define VMCB_AUX_PA   0x00043000u
#define VMCB_SAVE_PA  0x00044000u
#define VMCB_HOST_PA  0x00045000u
#define IOPM_PA       0x00048000u
#define MSRPM_PA      0x0004C000u

#define NPT_PML4_PA   0x00200000u
#define NPT_PDPT_PA   0x00201000u
#define NPT_PD_PA     0x00202000u
#define NPT_PT_PA     0x00203000u

#define RES_BASE      0x00030000u

/* Exact packed VMCB layout matching Monitor/monitor.c & QEMU target/i386/svm.h */
typedef struct __attribute__((packed)) {
    uint16_t selector;
    uint16_t attrib;
    uint32_t limit;
    uint64_t base;
} SvmVmcbSeg;

typedef struct __attribute__((packed)) {
    uint16_t intercept_cr_read;
    uint16_t intercept_cr_write;
    uint16_t intercept_dr_read;
    uint16_t intercept_dr_write;
    uint32_t intercept_exceptions;
    uint64_t intercept;
    uint8_t  reserved_1[44];
    uint64_t iopm_base_pa;
    uint64_t msrpm_base_pa;
    uint64_t tsc_offset;
    uint32_t asid;
    uint8_t  tlb_ctl;
    uint8_t  reserved_2[3];
    uint32_t int_ctl;
    uint32_t int_vector;
    uint32_t int_state;
    uint8_t  reserved_3[4];
    uint64_t exit_code;
    uint64_t exit_info_1;
    uint64_t exit_info_2;
    uint32_t exit_int_info;
    uint32_t exit_int_info_err;
    uint64_t nested_ctl;
    uint8_t  reserved_4[16];
    uint32_t event_inj;
    uint32_t event_inj_err;
    uint64_t nested_cr3;
    uint64_t lbr_ctl;
    uint32_t clean;
    uint32_t reserved_clean;
    uint64_t next_rip;
    uint8_t  insn_len;
    uint8_t  insn_bytes[15];
    uint8_t  reserved_5[800];
} SvmVmcbControl;

typedef struct __attribute__((packed)) {
    SvmVmcbSeg es, cs, ss, ds, fs, gs, gdtr, ldtr, idtr, tr;
    uint8_t  reserved_1[43];
    uint8_t  cpl;
    uint8_t  reserved_2[4];
    uint64_t efer;
    uint8_t  reserved_3[112];
    uint64_t cr4, cr3, cr0, dr7, dr6, rflags, rip;
    uint8_t  reserved_4[88];
    uint64_t rsp;
    uint8_t  reserved_5[24];
    uint64_t rax, star, lstar, cstar, sfmask, kernel_gs_base;
    uint64_t sysenter_cs, sysenter_esp, sysenter_eip, cr2;
    uint8_t  reserved_6[32];
    uint64_t g_pat, dbgctl, br_from, br_to, last_excp_from, last_excp_to;
} SvmVmcbSave;

typedef struct __attribute__((packed)) {
    SvmVmcbControl control;
    SvmVmcbSave    save;
} SvmVmcb;

_Static_assert(offsetof(SvmVmcb, save) == 0x400, "VMCB save offset");
_Static_assert(offsetof(SvmVmcbSave, cr2) == 0x240, "VMCB save.cr2 offset");
_Static_assert(offsetof(SvmVmcbControl, next_rip) == 0x0C8, "VMCB next_rip offset");

typedef struct {
    EngineHandle *engine;
    int exited;
    uint32_t exit_val;
    uint64_t hsave_msr_written;
    uint32_t io_unint_writes;
    uint32_t io_unint_reads;
    uint32_t io_unint_last_val;
    uint32_t io_int_leaked;
    int gif_after_clgi;
    int gif_after_stgi;
    uint64_t zaps_before_remap;
    uint64_t zaps_after_remap;
    uint64_t zaps_before_invlpga;
    uint64_t zaps_after_invlpga;
} Harness;

static bool parse_u64_field(const char *txt, const char *key, uint64_t *out) {
    const char *p = strstr(txt, key);
    if (!p) return false;
    p += strlen(key);
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 10);
    if (end == p) return false;
    *out = (uint64_t)v;
    return true;
}

static uint64_t read_npt_zaps(EngineHandle *eng) {
    char buf[4096];
    engine_debug_text(eng, buf, sizeof(buf));
    uint64_t v = 0;
    parse_u64_field(buf, "npt_zaps=", &v);
    return v;
}

static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }

static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0x0120 || p == 0x0124) {
        h->io_int_leaked++;
        return 0xDEAD0001u;
    }
    if (p == 0x0128) {
        h->io_unint_reads++;
        return h->io_unint_last_val ^ 0xCAFE0000u;
    }
    return ~0U;
}

static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0x0120 || p == 0x0124) {
        h->io_int_leaked++;
        return;
    }
    if (p == 0x0128) {
        h->io_unint_writes++;
        h->io_unint_last_val = v;
        return;
    }
    if (p == 0xF7) {
        if (v == 1u || v == 2u) {
            EngineSvmState svm = {0};
            engine_get_svm_state(h->engine, &svm);
            int gif = (svm.flags & SVM_F_GIF) ? 1 : 0;
            if (v == 1u) h->gif_after_clgi = gif;
            else h->gif_after_stgi = gif;
        } else if (v == 3u) {
            h->zaps_before_remap = read_npt_zaps(h->engine);
        } else if (v == 4u) {
            h->zaps_after_remap = read_npt_zaps(h->engine);
        } else if (v == 5u) {
            h->zaps_before_invlpga = read_npt_zaps(h->engine);
        } else if (v == 6u) {
            h->zaps_after_invlpga = read_npt_zaps(h->engine);
        }
        return;
    }
    if (p == 0xF4) {
        h->exited = 1;
        h->exit_val = v;
        engine_request_exit(h->engine);
    }
}

static bool cb_rdmsr(void *o, uint32_t m, uint64_t *v) {
    Harness *h = (Harness *)o;
    if (m == 0xC0010117u) {
        *v = h->hsave_msr_written;
        return true;
    }
    *v = 0;
    return true;
}

static bool cb_wrmsr(void *o, uint32_t m, uint64_t v) {
    Harness *h = (Harness *)o;
    if (m == 0xC0010117u) {
        h->hsave_msr_written = v;
        EngineSvmState svm = {0};
        engine_get_svm_state(h->engine, &svm);
        svm.hsave_pa = v;
        engine_set_svm_state(h->engine, &svm);
        return true;
    }
    return true;
}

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

static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }
static void w32(uint8_t *r, uint32_t a, uint32_t v) { memcpy(r + a, &v, 4); }
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }
static uint64_t r64(const uint8_t *r, uint32_t a) { uint64_t v; memcpy(&v, r + a, 8); return v; }
static uint64_t res(const uint8_t *r, uint32_t idx) { return r64(r, RES_BASE + idx * 8u); }

static void load_bin(uint8_t *ram, uint32_t pa, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "FAIL open %s\n", path); exit(2); }
    size_t nr = fread(ram + pa, 1, 0x00040000u, f);
    fclose(f);
    if (nr == 0) { fprintf(stderr, "FAIL empty %s\n", path); exit(3); }
}

static void install_idt64_gate(uint8_t *idt, uint8_t vec, uint64_t handler) {
    uint8_t *e = idt + (uint32_t)vec * 16u;
    uint16_t lo = (uint16_t)(handler & 0xFFFFu);
    uint16_t sel = 0x0008u;
    uint16_t mid = (uint16_t)((handler >> 16) & 0xFFFFu);
    uint32_t hi = (uint32_t)(handler >> 32);
    memcpy(e + 0, &lo, 2);
    memcpy(e + 2, &sel, 2);
    e[4] = 0;
    e[5] = 0x8Eu; /* present, DPL=0, 64-bit interrupt gate */
    memcpy(e + 6, &mid, 2);
    memcpy(e + 8, &hi, 4);
    memset(e + 12, 0, 4);
}

#define CHK_EQ(name, got, want) do { \
    uint64_t _g = (uint64_t)(got), _w = (uint64_t)(want); \
    if (_g != _w) { \
        fprintf(stderr, "FAIL [%s]: got=0x%016llx (%llu) want=0x%016llx (%llu)\n", \
                (name), (unsigned long long)_g, (unsigned long long)_g, \
                (unsigned long long)_w, (unsigned long long)_w); \
        return 10; \
    } \
} while (0)

#define CHK_COND(name, cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s]: " fmt "\n", (name), ##__VA_ARGS__); \
        return 11; \
    } \
} while (0)

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <l1.bin> <l2_64.bin> <l2_32.bin>\n", argv[0]);
        return 64;
    }

    Harness h = { .gif_after_clgi = -1, .gif_after_stgi = -1 };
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
    if (!h.engine) { fprintf(stderr, "FAIL engine_create\n"); return 1; }
    uint8_t *ram = (uint8_t *)engine_ram(h.engine);
    memset(ram, 0, RAM_BYTES);

    /* Load L1 (0x00100000), L2 64-bit (L1 PA 0x00600000), L2 32-bit (L1 PA 0x00640000) */
    load_bin(ram, 0x00100000u, argv[1]);
    load_bin(ram, 0x00600000u, argv[2]);
    load_bin(ram, 0x00640000u, argv[3]);

    /* ---- L1 GDT (0x00010000) ---- */
    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA);        /* 0x08 Ring-0 64b code */
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);        /* 0x10 Ring-0 data */
    gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0); /* 0x38 TSS */
    gdt[8] = 0;

    /* ---- L1 4-level Page Tables (identity-map 0..8 MiB with 4 KiB PTEs) ---- */
    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    for (uint32_t pd = 0; pd < 4; pd++) {
        w64(ram, 0x00022000u + pd * 8u, (0x00023000ULL + (uint64_t)pd * 0x1000ULL) | 7ULL);
        for (uint32_t pt = 0; pt < 512; pt++) {
            uint64_t pa = ((uint64_t)pd * 512ULL + pt) << 12;
            w64(ram, 0x00023000u + pd * 0x1000u + pt * 8u, pa | 7ULL);
        }
    }

    /* ---- 4-level NPT (0x00200000..0x00203FFF): maps L2 GPA 0x00400000..0x005FFFFF -> L1 PA 0x00600000..0x007FFFFF ---- */
    w64(ram, NPT_PML4_PA + 0 * 8u, NPT_PDPT_PA | 7ULL);
    w64(ram, NPT_PDPT_PA + 0 * 8u, NPT_PD_PA   | 7ULL);
    w64(ram, NPT_PD_PA   + 2 * 8u, NPT_PT_PA   | 7ULL); /* L2 GPA [0x00400000, 0x00600000) */
    /* Map L2 64-bit code/PTs/GDT/IDT/stack/data (idx 0..16), SKIP idx 17 (NPF test!), map idx 18 (coherence) */
    for (uint32_t idx = 0; idx <= 18; idx++) {
        if (idx == 17u) continue; /* L2 GPA 0x00411000 intentionally UNMAPPED for Test 2A! */
        /* Exercise x86-64 software-available PTE bits 62:52 (used by Microsoft hvax64.exe
         * for SLAT/NPT metadata) on idx 16 (data page) to guard against false PF_RSVD #NPF. */
        uint64_t avl_hi = (idx == 16u) ? 0x5A30000000000000ULL : 0ULL;
        w64(ram, NPT_PT_PA + idx * 8u, (0x00600000ULL + ((uint64_t)idx << 12)) | 7ULL | avl_hi);
    }
    /* Map L2 32-bit unpaged code/data/stack (idx 0x40..0x45: L2 GPA 0x00440000..0x00445FFF -> L1 PA 0x00640000..0x00645FFF) */
    for (uint32_t idx = 0x40; idx <= 0x45; idx++) {
        w64(ram, NPT_PT_PA + idx * 8u, (0x00600000ULL + ((uint64_t)idx << 12)) | 7ULL);
    }

    /* ---- L2 64-bit 4-level Page Tables (at L2 GPA 0x00408000..0x0040BFFF == L1 PA 0x00608000..0x0060BFFF) ----
     * Maps L2 VA 0x10000000..0x10012FFF (PML4[0], PDPT[0], PD[128], PT[0..18]) -> L2 GPA 0x00400000..0x00412FFF.
     * Note: L2_PT[0x20] (L2 VA 0x10020000) stays 0 (NOT PRESENT) for Test 3E (#PF intercept). */
    w64(ram, 0x00608000u + 0 * 8u,   0x00409007ULL); /* L2 PML4[0] -> L2 PDPT GPA */
    w64(ram, 0x00609000u + 0 * 8u,   0x0040A007ULL); /* L2 PDPT[0] -> L2 PD GPA */
    w64(ram, 0x0060A000u + 128 * 8u, 0x0040B007ULL); /* L2 PD[128] (VA 0x10000000) -> L2 PT GPA */
    for (uint32_t idx = 0; idx <= 18; idx++) {
        w64(ram, 0x0060B000u + idx * 8u, (0x00400000ULL + ((uint64_t)idx << 12)) | 7ULL);
    }

    /* ---- L2 64-bit GDT (L1 PA 0x0060C000, L2 VA 0x1000C000) & IDT (L1 PA 0x0060D000, L2 VA 0x1000D000) ---- */
    uint64_t *l2_gdt = (uint64_t *)(ram + 0x0060C000u);
    l2_gdt[0] = 0;
    l2_gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA); /* 0x08 64-bit Ring-0 code */
    l2_gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC); /* 0x10 Ring-0 data */
    install_idt64_gate(ram + 0x0060D000u, 0x55u, SYM_l2_irq55_handler);

    /* ---- Pre-populate test backing pages ---- */
    w64(ram, 0x00610100u, 0x1111AAAA2222BBBBULL); /* Test 1 FS:[0] */
    w64(ram, 0x00610200u, 0x3333CCCC4444DDDDULL); /* Test 1 GS:[0] */
    w64(ram, 0x00611000u, 0xFEEDFACECAFEBABEULL); /* Test 2A NPF target page */
    w64(ram, 0x00612000u, 0x1111222233334444ULL); /* Test 2B Coherence OLD L1 page */
    w64(ram, 0x00613000u, 0xAABBCCDDEEFF9988ULL); /* Test 2B Coherence NEW L1 page */
    for (uint32_t i = 0; i < 16; i++) {
        w32(ram, 0x00644000u + i * 4u, 0x1001u + i * 0x11u); /* Test 5 32-bit inputs */
    }

    /* ---- IOPM (0x00048000, 12 KiB): intercept port 0x120 (bit 0) & port 0x124 (bit 4); 0x128 clear ---- */
    ram[IOPM_PA + (0x0120u >> 3)] = (uint8_t)((1u << (0x0120u & 7u)) | (1u << (0x0124u & 7u)));

    /* ---- VMCB64 (0x00041000): 64-bit paged L2 ---- */
    SvmVmcb *v64 = (SvmVmcb *)(ram + VMCB64_PA);
    v64->control.intercept = (1ULL << 32) | (1ULL << 33); /* VMRUN | VMMCALL */
    v64->control.iopm_base_pa = IOPM_PA;
    v64->control.msrpm_base_pa = MSRPM_PA;
    v64->control.asid = 1u;
    v64->control.nested_ctl = 1ULL;
    v64->control.nested_cr3 = NPT_PML4_PA;
    v64->save.es = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v64->save.cs = (SvmVmcbSeg){ 0x08, 0x029B, 0xFFFFFFFFu, 0ULL };
    v64->save.ss = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v64->save.ds = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v64->save.fs = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0x0000000010010100ULL };
    v64->save.gs = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0x0000000010010200ULL };
    v64->save.gdtr = (SvmVmcbSeg){ 0, 0, 0x3Fu,  0x000000001000C000ULL };
    v64->save.idtr = (SvmVmcbSeg){ 0, 0, 0xFFFu, 0x000000001000D000ULL };
    v64->save.tr   = (SvmVmcbSeg){ 0x38, 0x008B, 0x67u, 0x00012000ULL };
    v64->save.cpl = 0;
    v64->save.efer = (1ULL << 0) | (1ULL << 8) | (1ULL << 10) | (1ULL << 11) | (1ULL << 12) | (1ULL << 21); /* SCE|LME|LMA|NXE|SVME|AUTOIBRS */
    v64->save.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    v64->save.cr3 = 0x00408000ULL; /* L2 GPA of L2 PML4 */
    v64->save.cr0 = 0x80010033ULL;
    v64->save.dr7 = 0x00000400ULL;
    v64->save.dr6 = 0xFFFF0FF0ULL;
    v64->save.rflags = 0x00000002ULL;
    v64->save.rip = SYM_l2_test1_entry;
    v64->save.rsp = 0x1000FF00ULL;
    v64->save.g_pat = 0x0007040600070406ULL;

    /* ---- VMCB32 (0x00042000): Unpaged 32-bit protected-mode L2 (CR0.PE=1, CR0.PG=0) ---- */
    SvmVmcb *v32 = (SvmVmcb *)(ram + VMCB32_PA);
    v32->control.intercept = (1ULL << 32) | (1ULL << 33); /* VMRUN | VMMCALL */
    v32->control.iopm_base_pa = IOPM_PA;
    v32->control.msrpm_base_pa = MSRPM_PA;
    v32->control.asid = 2u;
    v32->control.nested_ctl = 1ULL;
    v32->control.nested_cr3 = NPT_PML4_PA;
    v32->save.es = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v32->save.cs = (SvmVmcbSeg){ 0x08, 0x0C9B, 0xFFFFFFFFu, 0ULL }; /* 32-bit flat code: D=1, L=0 */
    v32->save.ss = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v32->save.ds = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v32->save.fs = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v32->save.gs = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, 0ULL };
    v32->save.tr = (SvmVmcbSeg){ 0x38, 0x008B, 0x67u, 0x00012000ULL };
    v32->save.cpl = 0;
    v32->save.efer = (1ULL << 12); /* EFER.SVME only (LME=0, LMA=0) */
    v32->save.cr4 = 0ULL;
    v32->save.cr3 = 0ULL;
    v32->save.cr0 = 0x00000031ULL; /* PE | ET | NE, PG=0 */
    v32->save.dr7 = 0x00000400ULL;
    v32->save.dr6 = 0xFFFF0FF0ULL;
    v32->save.rflags = 0x00000002ULL;
    v32->save.rip = SYM_l2_32_entry;
    v32->save.rsp = 0x00445F00ULL;
    v32->save.g_pat = 0x0007040600070406ULL;

    /* ---- VMCB_AUX (0x00043000): VMLOAD/VMSAVE lossless round-trip patterns ---- */
    const uint64_t PAT_FS_BASE  = 0xFFFF880011223340ULL;
    const uint64_t PAT_GS_BASE  = 0x00007FFF44556670ULL;
    const uint64_t PAT_KGS_BASE = 0xFFFF9900778899A0ULL;
    const uint64_t PAT_STAR     = 0x001B000800000000ULL;
    const uint64_t PAT_LSTAR    = 0xFFFFFFFF80123456ULL;
    const uint64_t PAT_CSTAR    = 0xFFFFFFFF80654321ULL;
    const uint64_t PAT_SFMASK   = 0x0000000000047700ULL;
    const uint64_t PAT_SE_CS    = 0x0000000000000008ULL;
    const uint64_t PAT_SE_ESP   = 0xFFFF8800CAFE0000ULL;
    const uint64_t PAT_SE_EIP   = 0xFFFFFFFF80ABCDEFULL;

    SvmVmcb *vaux = (SvmVmcb *)(ram + VMCB_AUX_PA);
    vaux->save.fs = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, PAT_FS_BASE };
    vaux->save.gs = (SvmVmcbSeg){ 0x10, 0x0C93, 0xFFFFFFFFu, PAT_GS_BASE };
    vaux->save.tr = (SvmVmcbSeg){ 0x38, 0x008B, 0x67u, 0x00012000ULL };
    vaux->save.ldtr = (SvmVmcbSeg){ 0, 0, 0, 0 };
    vaux->save.kernel_gs_base = PAT_KGS_BASE;
    vaux->save.star = PAT_STAR;
    vaux->save.lstar = PAT_LSTAR;
    vaux->save.cstar = PAT_CSTAR;
    vaux->save.sfmask = PAT_SFMASK;
    vaux->save.sysenter_cs = PAT_SE_CS;
    vaux->save.sysenter_esp = PAT_SE_ESP;
    vaux->save.sysenter_eip = PAT_SE_EIP;

    /* ---- L1 initial architectural CPU state (with EFER.SVME=1) ---- */
    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    st.efer = (1ULL << 0) | (1ULL << 8) | (1ULL << 10) | (1ULL << 11) | (1ULL << 12); /* SCE|LME|LMA|NXE|SVME */
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
    st.tr = 0x38;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.sel[1] = 0x08;
    st.cpl = 0;
    st.compat = 0;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 3;
    st.gpr[4] = 0x0007F000ULL;
    st.dr[6] = 0xFFFF0FF0ULL;
    st.dr[7] = 0x00000400ULL;

    engine_set_state(h.engine, &st);
    engine_set_tsc(h.engine, 0ULL, 0ULL, 0ULL, 1ULL);

    EngineSvmState svm = {0};
    svm.flags = SVM_F_GIF | SVM_F_HOST_NXE;
    svm.pat = 0x0007040600070406ULL;
    svm.host_pat = 0x0007040600070406ULL;
    svm.svm_features = (1u << 3) | (1u << 7) | (1u << 16); /* NRIPSAVE | DECODEASSIST | VGIF */
    svm.el1_fast_enable = 1u;
    engine_set_svm_state(h.engine, &svm);

    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0x5F10CAFEu) {
        char dbg[4096];
        engine_debug_text(h.engine, dbg, sizeof(dbg));
        fprintf(stderr, "FAIL run rr=%d exited=%d exit=0x%x err=%s\n%s\n",
                rr, h.exited, h.exit_val,
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "",
                dbg);
        return 1;
    }

    /* =====================================================================
     * VERIFY 1: Shadow-on-NPT (64-bit paged L2)
     * ===================================================================== */
    {
        uint64_t acc = 0x9E3779B97F4A7C15ULL;
        uint64_t val0 = 0, val31 = 0;
        for (uint64_t i = 0; i < 32; i++) {
            uint64_t v = (i + 1ULL) * 0x0101010101010101ULL + 0x13579BDF2468ACE0ULL;
            if (i == 0) val0 = v;
            if (i == 31) val31 = v;
            acc = acc * 131ULL;
            acc ^= v;
        }
        acc ^= 0x1111AAAA2222BBBBULL;
        acc += 0x3333CCCC4444DDDDULL;

        CHK_EQ("T1.hsave_msr",   h.hsave_msr_written, HSAVE_PA);
        CHK_EQ("T1.exit_code",   res(ram, 0), 0x81ULL);
        CHK_EQ("T1.rip",         res(ram, 1), SYM_l2_test1_vmmcall);
        CHK_EQ("T1.next_rip",    res(ram, 2), SYM_l2_test1_after_vmmcall);
        CHK_EQ("T1.checksum",    res(ram, 3), acc);
        CHK_EQ("T1.l1_mem0",     res(ram, 4), val0);
        CHK_EQ("T1.l1_mem31",    res(ram, 5), val31);
        printf("PASS [1] Shadow-on-NPT 64-bit paged L2: checksum=0x%016llx exit=0x81 nrip=0x%llx\n",
               (unsigned long long)acc, (unsigned long long)res(ram, 2));
    }

    /* =====================================================================
     * VERIFY 2: NPT Demand Fault (0x400) & PI_NPT Coherence
     * ===================================================================== */
    {
        CHK_EQ("T2A.npf_exit",     res(ram, 6),  0x400ULL);
        CHK_COND("T2A.npf_gpa_bit", (res(ram, 7) & (1ULL << 32)) != 0,
                 "info1=0x%llx missing SVM_NPTEXIT_GPA", (unsigned long long)res(ram, 7));
        CHK_EQ("T2A.npf_info1",    res(ram, 7),  (1ULL << 32) | 4ULL); /* GPA | USER, !P, !W */
        CHK_EQ("T2A.npf_info2",    res(ram, 8),  0x00411000ULL);
        CHK_EQ("T2A.npf_rip",      res(ram, 9),  SYM_l2_test2_npf_load_insn);
        CHK_EQ("T2A.npf_next_rip", res(ram, 10), 0ULL);
        CHK_COND("T2A.npf_decassist", res(ram, 11) > 0, "insn_len=%llu", (unsigned long long)res(ram, 11));
        CHK_EQ("T2A.after_exit",   res(ram, 12), 0x81ULL);
        CHK_EQ("T2A.after_rax",    res(ram, 13), 0xFEEDFACECAFEBBBEULL);
        CHK_EQ("T2A.l1_written",   res(ram, 14), 0xFEEDFACECAFEBBBEULL);

        CHK_EQ("T2B.exit1",        res(ram, 15), 0x81ULL);
        CHK_EQ("T2B.val1_old",     res(ram, 16), 0x1111222233334444ULL);
        CHK_EQ("T2B.exit2",        res(ram, 17), 0x81ULL);
        CHK_EQ("T2B.val2_new",     res(ram, 18), 0xAABBCCDDEEFF9988ULL);
        CHK_COND("T2B.pi_npt_zap", h.zaps_after_remap > h.zaps_before_remap,
                 "zaps did not increase on PI_NPT write: before=%llu after=%llu",
                 (unsigned long long)h.zaps_before_remap, (unsigned long long)h.zaps_after_remap);
        printf("PASS [2] NPT Demand Fault (0x400 gpa=0x411000) & PI_NPT Coherence (zaps %llu->%llu, new=0x%016llx)\n",
               (unsigned long long)h.zaps_before_remap, (unsigned long long)h.zaps_after_remap,
               (unsigned long long)res(ram, 18));
    }

    /* =====================================================================
     * VERIFY 3: VMCB Intercepts & Semantics
     * ===================================================================== */
    {
        /* 3A: CPUID */
        CHK_EQ("T3A.cpuid_exit", res(ram, 19), 0x72ULL);
        CHK_EQ("T3A.cpuid_rip",  res(ram, 20), SYM_l2_test3_cpuid_insn);
        CHK_EQ("T3A.cpuid_nrip", res(ram, 21), SYM_l2_test3_cpuid_after);
        CHK_EQ("T3A.cpuid_rax",  res(ram, 22), 0x13370001ULL);
        CHK_EQ("T3A.done_exit",  res(ram, 23), 0x81ULL);
        CHK_EQ("T3A.done_xor",   res(ram, 24),
               0x11223344ULL ^ 0x55667788ULL ^ 0x99AABBCCULL ^ 0x13579BDFULL);

        /* 3B: IOIO + IOPM */
        CHK_EQ("T3B.out_exit",   res(ram, 25), 0x7BULL);
        CHK_EQ("T3B.out_info1",  res(ram, 26), (0x0120ULL << 16) | (1ULL << 4) | (1ULL << 9)); /* SZ8|A64|OUT */
        CHK_EQ("T3B.out_info2",  res(ram, 27), SYM_l2_test3_io_out_after);
        CHK_EQ("T3B.out_nrip",   res(ram, 28), SYM_l2_test3_io_out_after);
        CHK_EQ("T3B.in_exit",    res(ram, 29), 0x7BULL);
        CHK_EQ("T3B.in_info1",   res(ram, 30), (0x0124ULL << 16) | 1ULL | (1ULL << 6) | (1ULL << 9)); /* IN|SZ32|A64 */
        CHK_EQ("T3B.in_info2",   res(ram, 31), SYM_l2_test3_io_in_after);
        CHK_EQ("T3B.in_nrip",    res(ram, 32), SYM_l2_test3_io_in_after);
        CHK_EQ("T3B.unint_exit", res(ram, 33), 0x81ULL);
        CHK_EQ("T3B.unint_rax",  res(ram, 34), 0x55AA1234ULL ^ 0xCAFE0000ULL);
        CHK_EQ("T3B.no_leak",    h.io_int_leaked, 0u);
        CHK_EQ("T3B.unint_wr",   h.io_unint_writes, 1u);
        CHK_EQ("T3B.unint_rd",   h.io_unint_reads, 1u);

        /* 3C: MSR + MSRPM */
        uint64_t aux_tsc = 0, aux_dbg = 0;
        engine_get_aux_msrs(h.engine, &aux_tsc, &aux_dbg);
        CHK_EQ("T3C.wr_exit",    res(ram, 35), 0x7CULL);
        CHK_EQ("T3C.wr_info1",   res(ram, 36), 1ULL);
        CHK_EQ("T3C.wr_nrip",    res(ram, 37), SYM_l2_test3_wrmsr_after);
        CHK_EQ("T3C.rd_exit",    res(ram, 38), 0x7CULL);
        CHK_EQ("T3C.rd_info1",   res(ram, 39), 0ULL);
        CHK_EQ("T3C.rd_nrip",    res(ram, 40), SYM_l2_test3_rdmsr_after);
        CHK_EQ("T3C.unint_exit", res(ram, 41), 0x81ULL);
        CHK_EQ("T3C.unint_rax",  res(ram, 42), 0x0000BEEF0000BEEFULL);
        CHK_EQ("T3C.host_rdmsr", res(ram, 43), 0x0000BEEFULL);
        CHK_EQ("T3C.ctx_tscaux", aux_tsc,      0x0000BEEFULL);

        /* 3D: RDTSC + tsc_offset */
        uint64_t t_before = res(ram, 44), t_l2 = res(ram, 45), t_after = res(ram, 46);
        uint64_t l2_delta = t_l2 - t_before;
        uint64_t l1_delta = t_after - t_before;
        CHK_EQ("T3D.unint_exit", res(ram, 47), 0x81ULL);
        CHK_COND("T3D.tsc_offset_applied",
                 l2_delta >= 0x0001000000000000ULL && l2_delta < 0x0001000100000000ULL,
                 "l2_delta=0x%016llx (t_before=0x%llx t_l2=0x%llx)",
                 (unsigned long long)l2_delta, (unsigned long long)t_before, (unsigned long long)t_l2);
        CHK_COND("T3D.host_tsc_restored", l1_delta < 0x0000000100000000ULL,
                 "l1_delta=0x%016llx (host tsc_offset leaked!)", (unsigned long long)l1_delta);
        CHK_EQ("T3D.int_exit",   res(ram, 48), 0x6EULL);
        CHK_EQ("T3D.int_rip",    res(ram, 49), SYM_l2_test3_rdtsc_int_insn);
        CHK_EQ("T3D.int_nrip",   res(ram, 50), SYM_l2_test3_rdtsc_int_after);

        /* 3E: EXCP #PF (0x4E) preserving CR2 */
        CHK_EQ("T3E.rd_exit",    res(ram, 51), 0x4EULL);
        CHK_EQ("T3E.rd_info1",   res(ram, 52), 0ULL);
        CHK_EQ("T3E.rd_info2",   res(ram, 53), 0x10020000ULL);
        CHK_EQ("T3E.rd_cr2",     res(ram, 54), 0x123456789ABCDEF0ULL);
        CHK_EQ("T3E.rd_rip",     res(ram, 55), SYM_l2_test3_pf_rd_insn);
        CHK_EQ("T3E.wr_exit",    res(ram, 56), 0x4EULL);
        CHK_EQ("T3E.wr_info1",   res(ram, 57), 2ULL);
        CHK_EQ("T3E.wr_info2",   res(ram, 58), 0x10020018ULL);
        CHK_EQ("T3E.wr_cr2",     res(ram, 59), 0x123456789ABCDEF0ULL);
        CHK_EQ("T3E.wr_rip",     res(ram, 60), SYM_l2_test3_pf_wr_insn);

        /* 3F: HLT, PAUSE, PUSHF, POPF, CR0 read/write */
        CHK_EQ("T3F.hlt_exit",   res(ram, 61), 0x78ULL);
        CHK_EQ("T3F.hlt_nrip",   res(ram, 62), SYM_l2_test3_hlt_after);
        CHK_EQ("T3F.pause_exit", res(ram, 63), 0x77ULL);
        CHK_EQ("T3F.pause_nrip", res(ram, 64), SYM_l2_test3_pause_after);
        CHK_EQ("T3F.pushf_exit", res(ram, 65), 0x70ULL);
        CHK_EQ("T3F.pushf_nrip", res(ram, 66), SYM_l2_test3_pushf_after);
        CHK_EQ("T3F.pushf_rsp",  res(ram, 68), res(ram, 67)); /* intercepted PUSHF leaves RSP untouched */
        CHK_EQ("T3F.popf_exit",  res(ram, 69), 0x71ULL);
        CHK_EQ("T3F.popf_nrip",  res(ram, 70), SYM_l2_test3_popf_after);
        CHK_EQ("T3F.crrd_exit",  res(ram, 71), 0x000ULL);
        CHK_EQ("T3F.crrd_nrip",  res(ram, 72), SYM_l2_test3_crrd_after);
        CHK_EQ("T3F.crwr_exit",  res(ram, 73), 0x010ULL);
        CHK_EQ("T3F.crwr_nrip",  res(ram, 74), SYM_l2_test3_crwr_after);
        CHK_EQ("T3F.done_exit",  res(ram, 75), 0x81ULL);

        /* 3G: V_IRQ / SVM_EXIT_VINTR (0x64) + V_INTR_MASKING (CR8 <-> V_TPR) */
        CHK_EQ("T3G.vintr_exit",   res(ram, 76), 0x64ULL);
        CHK_EQ("T3G.vintr_rip",    res(ram, 77), SYM_l2_test3_vintr_after_cr8);
        CHK_EQ("T3G.cr8_rd_vtpr",  res(ram, 78), 6ULL);
        CHK_EQ("T3G.int_ctl_vtpr", res(ram, 79), 0x01050104ULL); /* V_TPR updated to 4, V_IRQ still set */
        CHK_EQ("T3G.deliv_exit",   res(ram, 80), 0x81ULL);
        CHK_EQ("T3G.deliv_r12",    res(ram, 81), 0x5555CAFEULL);
        CHK_EQ("T3G.deliv_cnt",    res(ram, 82), 1ULL);
        CHK_EQ("T3G.virq_cleared", res(ram, 83) & (1ULL << 8), 0ULL);

        printf("PASS [3] VMCB Intercepts: CPUID(0x72) IOIO(0x7B/IOPM) MSR(0x7C/MSRPM) "
               "RDTSC(off+0x6E) #PF(0x4E,CR2-intact) HLT/PAUSE/PUSHF/POPF/CR0(rw) VINTR(0x64)+V_IRQ(vec=0x55)+CR8<->V_TPR\n");
    }

    /* =====================================================================
     * VERIFY 4: EL1 Fast Path (VMLOAD/VMSAVE, CLGI/STGI, INVLPGA, Counters)
     * ===================================================================== */
    {
        const SvmVmcb *vsav = (const SvmVmcb *)(ram + VMCB_SAVE_PA);
        CHK_EQ("T4.gif_clgi",       h.gif_after_clgi, 0);
        CHK_EQ("T4.gif_stgi",       h.gif_after_stgi, 1);
        CHK_EQ("T4.rdmsr_fs_base",  res(ram, 84), PAT_FS_BASE);
        CHK_EQ("T4.rdmsr_gs_base",  res(ram, 85), PAT_GS_BASE);
        CHK_EQ("T4.rdmsr_kgs_base", res(ram, 86), PAT_KGS_BASE);
        CHK_EQ("T4.rdmsr_star",     res(ram, 87), PAT_STAR);
        CHK_EQ("T4.rdmsr_lstar",    res(ram, 88), PAT_LSTAR);
        CHK_EQ("T4.rdmsr_sfmask",   res(ram, 89), PAT_SFMASK);
        CHK_EQ("T4.vmsave_fs",      vsav->save.fs.base, PAT_FS_BASE);
        CHK_EQ("T4.vmsave_gs",      vsav->save.gs.base, PAT_GS_BASE);
        CHK_EQ("T4.vmsave_kgs",     vsav->save.kernel_gs_base, PAT_KGS_BASE);
        CHK_EQ("T4.vmsave_star",    vsav->save.star, PAT_STAR);
        CHK_EQ("T4.vmsave_lstar",   vsav->save.lstar, PAT_LSTAR);
        CHK_EQ("T4.vmsave_cstar",   vsav->save.cstar, PAT_CSTAR);
        CHK_EQ("T4.vmsave_sfmask",  vsav->save.sfmask, PAT_SFMASK);
        CHK_EQ("T4.vmsave_se_cs",   vsav->save.sysenter_cs, PAT_SE_CS);
        CHK_EQ("T4.vmsave_se_esp",  vsav->save.sysenter_esp, PAT_SE_ESP);
        CHK_EQ("T4.vmsave_se_eip",  vsav->save.sysenter_eip, PAT_SE_EIP);
        CHK_COND("T4.invlpga_zap",  h.zaps_after_invlpga > h.zaps_before_invlpga,
                 "INVLPGA did not zap ASID=1 view: before=%llu after=%llu",
                 (unsigned long long)h.zaps_before_invlpga, (unsigned long long)h.zaps_after_invlpga);

        char dbg[4096];
        engine_debug_text(h.engine, dbg, sizeof(dbg));
        uint64_t fast_vmrun = 0, fast_vmexit = 0, fast_misc = 0, q_exits = 0, npf = 0, npt_zaps = 0;
        CHK_COND("T4.dbg_fast_vmrun",  parse_u64_field(dbg, "fast_vmrun=",  &fast_vmrun),  "missing fast_vmrun in:\n%s", dbg);
        CHK_COND("T4.dbg_fast_vmexit", parse_u64_field(dbg, "fast_vmexit=", &fast_vmexit), "missing fast_vmexit in:\n%s", dbg);
        CHK_COND("T4.dbg_fast_misc",   parse_u64_field(dbg, "fast_misc=",   &fast_misc),   "missing fast_misc in:\n%s", dbg);
        CHK_COND("T4.dbg_q_exits",     parse_u64_field(dbg, "q_exits=",     &q_exits),     "missing q_exits in:\n%s", dbg);
        CHK_COND("T4.dbg_npf",         parse_u64_field(dbg, "npf=",         &npf),         "missing npf in:\n%s", dbg);
        CHK_COND("T4.dbg_npt_zaps",    parse_u64_field(dbg, "npt_zaps=",    &npt_zaps),    "missing npt_zaps in:\n%s", dbg);

        CHK_COND("T4.cnt_fast_vmrun",  fast_vmrun > 0,  "fast_vmrun=%llu",  (unsigned long long)fast_vmrun);
        CHK_COND("T4.cnt_fast_vmexit", fast_vmexit > 0, "fast_vmexit=%llu", (unsigned long long)fast_vmexit);
        CHK_COND("T4.cnt_fast_eq",     fast_vmrun == fast_vmexit, "fast_vmrun=%llu != fast_vmexit=%llu",
                 (unsigned long long)fast_vmrun, (unsigned long long)fast_vmexit);
        CHK_COND("T4.cnt_fast_misc",   fast_misc > 0,   "fast_misc=%llu",   (unsigned long long)fast_misc);
        CHK_COND("T4.cnt_npf",         npf > 0,         "npf=%llu",         (unsigned long long)npf);
        CHK_COND("T4.cnt_npt_zaps",    npt_zaps > 0,    "npt_zaps=%llu",    (unsigned long long)npt_zaps);
        CHK_EQ("T4.cnt_q_exits_zero",  q_exits, 0ULL);

        printf("PASS [4] EL1 Fast Path: VMLOAD/VMSAVE round-trip OK, CLGI/STGI GIF(0->1) OK, "
               "INVLPGA zaps(%llu->%llu) OK, stats(fast_vmrun=%llu fast_vmexit=%llu fast_misc=%llu npf=%llu npt_zaps=%llu q_exits=%llu)\n",
               (unsigned long long)h.zaps_before_invlpga, (unsigned long long)h.zaps_after_invlpga,
               (unsigned long long)fast_vmrun, (unsigned long long)fast_vmexit,
               (unsigned long long)fast_misc, (unsigned long long)npf,
               (unsigned long long)npt_zaps, (unsigned long long)q_exits);
    }

    /* =====================================================================
     * VERIFY 5: Unpaged 32-bit Protected-Mode L2 under NPT (CR0.PE=1, CR0.PG=0)
     * ===================================================================== */
    {
        uint32_t acc32 = 0x12345678u;
        for (uint32_t i = 0; i < 16; i++) {
            uint32_t in_v = 0x1001u + i * 0x11u;
            uint32_t out_v = in_v * 3u + i;
            CHK_EQ("T5.out_elem", r32(ram, 0x00644100u + i * 4u), out_v);
            acc32 = acc32 * 33u;
            acc32 ^= out_v;
        }
        CHK_EQ("T5.exit_code",  res(ram, 90), 0x81ULL);
        CHK_EQ("T5.rip",        res(ram, 91), SYM_l2_32_vmmcall);
        CHK_EQ("T5.next_rip",   res(ram, 92), SYM_l2_32_after_vmmcall);
        CHK_EQ("T5.rax_sum",    res(ram, 93), acc32);
        CHK_EQ("T5.mem_sum",    res(ram, 94), acc32);
        CHK_EQ("T5.r8_r15_ok",  res(ram, 95), 1ULL);
        printf("PASS [5] Unpaged 32-bit Protected-Mode L2 under NPT (CR0.PG=0): checksum=0x%08x exit=0x81 nrip=0x%llx R8..R15=OK\n",
               acc32, (unsigned long long)res(ram, 92));
    }

    printf("RESULTS OK SVM_ALL_PASS\n");
    engine_destroy(h.engine);
    return 0;
}
"""


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> dict[str, int]:
    """Link a single-.text ELF64 object flat at load_va and return global symbol VA map."""
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    shdrs = [
        struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(off: int) -> str:
        return shstr[off:shstr.index(0, off)].decode()

    text_idx = next(i for i, s in enumerate(shdrs) if sname(s[0]) == '.text')
    buf = bytearray(data[shdrs[text_idx][4]:shdrs[text_idx][4] + shdrs[text_idx][5]])
    sym_idx = next(i for i, s in enumerate(shdrs) if s[1] == 2)
    str_idx = shdrs[sym_idx][6]
    strtab = data[shdrs[str_idx][4]:shdrs[str_idx][4] + shdrs[str_idx][5]]
    sym_off, sym_sz, sym_entsz = shdrs[sym_idx][4], shdrs[sym_idx][5], shdrs[sym_idx][9]
    syms = [
        struct.unpack_from('<IBBHQQ', data, sym_off + o)
        for o in range(0, sym_sz, sym_entsz)
    ]

    sym_map: dict[str, int] = {}
    for st_name, st_info, _st_other, st_shndx, st_value, _st_size in syms:
        if st_shndx == text_idx and st_name:
            name = strtab[st_name:strtab.index(0, st_name)].decode()
            if name:
                sym_map[name] = load_va + st_value

    for s in shdrs:
        if s[1] == 4 and s[7] == text_idx:
            for o in range(0, s[5], s[9]):
                r_off, r_info, r_add = struct.unpack_from('<QQq', data, s[4] + o)
                r_sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                sym_val = load_va + syms[r_sym][4]
                if r_type == 1:
                    struct.pack_into('<Q', buf, r_off, (sym_val + r_add) & 0xFFFFFFFFFFFFFFFF)
                elif r_type in (2, 4):
                    struct.pack_into('<i', buf, r_off, (sym_val + r_add) - (load_va + r_off))
                elif r_type in (10, 11):
                    struct.pack_into('<I', buf, r_off, (sym_val + r_add) & 0xFFFFFFFF)
                else:
                    raise RuntimeError(f'unsupported reloc type {r_type} at off 0x{r_off:x}')

    out.write_bytes(buf)
    return sym_map


def run_mode(exe: Path, bins: list[Path], label: str, extra_env: dict[str, str]) -> str:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith('LC_HVDBT'):
            env.pop(k)
    env.update(extra_env)
    res = subprocess.run(
        [str(exe), *(str(b) for b in bins)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if res.returncode != 0 or 'RESULTS OK SVM_ALL_PASS' not in res.stdout:
        sys.stderr.write(
            f'FAIL [{label}] rc={res.returncode}\nSTDERR:\n{res.stderr}\nSTDOUT:\n{res.stdout}\n'
        )
        raise SystemExit(1)
    return res.stdout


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

    with tempfile.TemporaryDirectory(prefix='hvdbt-svm-') as td:
        work = Path(td)

        # 1) Assemble and link L2 64-bit guest (at L2 VA 0x10000000) and L2 32-bit guest (at L2 GPA 0x00440000)
        l2_64_s, l2_64_o, l2_64_bin = work / 'l2_64.S', work / 'l2_64.o', work / 'l2_64.bin'
        l2_32_s, l2_32_o, l2_32_bin = work / 'l2_32.S', work / 'l2_32.o', work / 'l2_32.bin'
        l2_64_s.write_text(GUEST_L2_64_S)
        l2_32_s.write_text(GUEST_L2_32_S)

        subprocess.run(
            ['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-c', str(l2_64_s), '-o', str(l2_64_o)],
            check=True,
        )
        subprocess.run(
            ['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-c', str(l2_32_s), '-o', str(l2_32_o)],
            check=True,
        )

        syms_64 = link_elf64_flat(0x10000000, l2_64_o, l2_64_bin)
        syms_32 = link_elf64_flat(0x00440000, l2_32_o, l2_32_bin)
        all_syms = {**syms_64, **syms_32}

        # Emit exact L2 symbol headers for L1 assembly and C verifier
        inc_lines = [f'.equ {k}, 0x{v:016x}' for k, v in sorted(all_syms.items()) if k.startswith('l2_')]
        hdr_lines = [f'#define SYM_{k} 0x{v:016x}ULL' for k, v in sorted(all_syms.items()) if k.startswith('l2_')]
        (work / 'l2_syms.inc').write_text('\n'.join(inc_lines) + '\n')
        (work / 'l2_syms.h').write_text('\n'.join(hdr_lines) + '\n')

        # 2) Assemble and link L1 hypervisor guest (at L1 VA==PA 0x00100000)
        l1_s, l1_o, l1_bin = work / 'l1.S', work / 'l1.o', work / 'l1.bin'
        l1_s.write_text(GUEST_L1_S)
        subprocess.run(
            ['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-I', str(work), '-c', str(l1_s), '-o', str(l1_o)],
            check=True,
        )
        link_elf64_flat(0x00100000, l1_o, l1_bin)

        # 3) Compile & sign native ARM64 runner linked against libEngine.a
        runner_c, exe = work / 'runner.c', work / 'runner'
        runner_c.write_text(RUNNER_C)
        subprocess.run(
            [
                'xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror',
                '-target', 'arm64-apple-macosx11.0',
                '-I', str(work),
                '-I', str(hv / 'Sources/CEngine/include'),
                str(runner_c), str(lib_engine), '-lc++', '-lpthread',
                '-L', str(swift_libs), '-L/usr/lib/swift',
                '-lswiftCompatibility56', '-lswiftCompatibilityConcurrency',
                '-Wl,-rpath,/usr/lib/swift',
                '-framework', 'Foundation', '-framework', 'Hypervisor',
                '-o', str(exe),
            ],
            check=True,
        )
        subprocess.run(
            ['codesign', '--force', '--sign', '-', '--entitlements', str(hv / 'Engine.entitlements'), str(exe)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        # 4) Execute under default FAST_FLAGS (with LC_HVDBT=1 LC_HVDBT_SVM=1) and precise T1-only mode
        out_fast = run_mode(exe, [l1_bin, l2_64_bin, l2_32_bin], 'svm-el1-fast', {
            'LC_HVDBT': '1',
            'LC_HVDBT_SVM': '1',
            'LC_HVDBT_NO_AOT': '1',
        })
        out_prec = run_mode(exe, [l1_bin, l2_64_bin, l2_32_bin], 'svm-t1-precise', {
            'LC_HVDBT': '1',
            'LC_HVDBT_SVM': '1',
            'LC_HVDBT_NO_T2': '1',
            'LC_HVDBT_FAST_FLAGS': '0',
            'LC_HVDBT_NO_AOT': '1',
        })

        # Confirm EL1 SVM stats are strictly positive in both runs
        for label, out in [('svm-el1-fast', out_fast), ('svm-t1-precise', out_prec)]:
            m = re.search(
                r'stats\(fast_vmrun=(\d+) fast_vmexit=(\d+) fast_misc=(\d+) npf=(\d+) npt_zaps=(\d+) q_exits=(\d+)\)',
                out,
            )
            if not m:
                sys.stderr.write(f'FAIL [{label}] missing stats line:\n{out}\n')
                return 1
            fv, fe, fm, npf, zaps, qe = (int(x) for x in m.groups())
            if fv <= 0 or fe <= 0 or fm <= 0 or npf <= 0 or zaps <= 0 or qe != 0:
                sys.stderr.write(f'FAIL [{label}] bad counters: {m.group(0)}\n')
                return 1

        print(out_fast.strip())
        print(f'PASS [hvdbt-svm]: all 5 suites verified across svm-el1-fast and svm-t1-precise (lib={lib_engine.name})')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
