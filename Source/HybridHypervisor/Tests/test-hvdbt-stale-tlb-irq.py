#!/usr/bin/env python3
"""
Bare-metal x86_64 Multiboot1 regression test for HVDBT lazy TCG soft-TLB
invalidation across ENGINE_RUN_BOUNDARY -> TCG interrupt delivery (#436 BSOD 0x1E).

Exact mechanism reproduced:
  1. Stack VA 0xffff800000207000 (soft-TLB slot 7, non-colliding with kernel
     code at 0xffff800000100000) is initially mapped to Physical Page A (0x210000).
  2. Enable Hyper-V SynIC SIMP + SINT3 (vector 0xD1, AutoEOI, without setting
     SCONTROL, matching Win10 1507 hal.dll) and periodic message-mode STIMER0.
  3. Take tick 1 on Page A -> async_run_on_cpu -> ENGINE_RUN_BOUNDARY ->
     TCG do_interrupt64() populates TCG's kernel soft-TLB with
     0xffff800000207000 -> Page A (0x210000).
  4. Inside HVDBT (with no fallback to TCG), remap PTE for 0xffff800000207000
     from Page A -> Page B (0x211000) and execute INVLPG, poison Page B
     [0xef0..0xf20] with CS=0x4540 sentinel, and fill Page A alias with
     0xAAAAAAAAAAAAAAAA.
  5. Take subsequent STIMER0 (0xD1) interrupts on Page B:
     - Unpatched (#434): do_interrupt64() hits stale soft-TLB entry for Page A,
       silently clobbers Page A with the 5-QWORD hardware frame while advancing
       RSP to 0xffff800000207ef8; HVDBT then runs 0xD1 ISR on live Page B and
       faults with #GP(0x4540) on IRETQ!
     - Patched: prepare_tcg() flushes stale soft-TLB before do_interrupt64(),
       the 5-QWORD frame lands on live Page B, Page A stays untouched, and
       IRETQ returns cleanly.
  6. T2_HLT: remap Page B -> Page E (0x213000) and run STI;HLT loop (verifies
     both stale-TLB flush and hv_hlt_next_rip retirement).
  7. T3_IF0: remap Page E -> Page F (0x214000) across an IF=0 ENGINE_RUN_BOUNDARY
     window, then open IF=1 and verify delivery lands cleanly on Page F.
  8. T4_CHURN: 8 consecutive stack-page remaps under live 1 kHz STIMER0.

Exit status: 0 if all tests pass under both TCG and HVDBT; non-zero otherwise.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
DEFAULT_QEMU = os.path.join(REPO, "Source/Build/QEMU-arm64/qemu-system-x86_64")
CLANG = shutil.which("clang") or "/usr/bin/clang"
LLD = shutil.which("ld.lld") or "/opt/homebrew/bin/ld.lld"

MULTIBOOT_ASM = r"""
.intel_syntax noprefix
.code32
.section .text
.align 4
.long 0x1BADB002
.long 0x00000000
.long -(0x1BADB002 + 0x00000000)

.globl _start
_start:
    cli
    mov esp, 0x180000

    /* Mask legacy 8259 PIC so PIT IRQ0 cannot fire spuriously */
    mov al, 0xFF
    out 0x21, al
    out 0xA1, al

    /* Zero page tables + IDT: PML4 (0x190000), PDPT (0x191000), PD0 (0x192000),
     * PD3 (0x193000), PT_TEST (0x194000), IDT (0x195000) -> 6 * 4096 bytes */
    mov edi, 0x190000
    xor eax, eax
    mov ecx, 6144
    rep stosd

    /* Zero test physical pages 0x210000..0x216FFF (7 * 4096 bytes) */
    mov edi, 0x210000
    xor eax, eax
    mov ecx, 7168
    rep stosd

    /* PML4[0] and PML4[256] (0xffff800000000000) -> PDPT (0x191000) */
    mov dword ptr [0x190000], 0x191003
    mov dword ptr [0x190000 + 256*8], 0x191003

    /* PDPT[0] -> PD0 (0..1GB), PDPT[3] -> PD3 (3..4GB, LAPIC 0xFEE00000) */
    mov dword ptr [0x191000], 0x192003
    mov dword ptr [0x191000 + 3*8], 0x193003

    /* PD0[0] = 0..2MB (2MB page: kernel, boot stack, page tables, IDT, bss) */
    mov dword ptr [0x192000], 0x000083
    /* PD0[1] = 2..4MB -> PT_TEST (0x194000, 4KB pages) */
    mov dword ptr [0x192008], 0x194003

    /* PT_TEST[1] (VA 0xffff800000201000): fixed alias -> Page A (0x210000) */
    mov dword ptr [0x194000 + 1*8], 0x210003
    /* PT_TEST[2] (VA 0xffff800000202000): fixed alias -> Page B (0x211000) */
    mov dword ptr [0x194000 + 2*8], 0x211003
    /* PT_TEST[3] (VA 0xffff800000203000): SynIC SIMP page (0x212000) */
    mov dword ptr [0x194000 + 3*8], 0x212003
    /* PT_TEST[4] (VA 0xffff800000204000): fixed alias -> Page E (0x213000) */
    mov dword ptr [0x194000 + 4*8], 0x213003
    /* PT_TEST[5] (VA 0xffff800000205000): fixed alias -> Page F (0x214000) */
    mov dword ptr [0x194000 + 5*8], 0x214003
    /* PT_TEST[7] (VA 0xffff800000207000): remappable stack VA (TLB slot 7) -> Page A */
    mov dword ptr [0x194000 + 7*8], 0x210003

    /* PD3[503] = phys 0xFEE00000 (2MB uncacheable LAPIC MMIO) */
    mov dword ptr [0x193000 + 503*8], 0xFEE0009B

    lgdt [gdt_desc]
    mov eax, cr4
    or eax, (1 << 5) | (1 << 9) | (1 << 10)
    mov cr4, eax
    mov eax, 0x190000
    mov cr3, eax
    mov ecx, 0xC0000080 /* IA32_EFER */
    rdmsr
    or eax, (1 << 8)    /* LME */
    wrmsr
    mov eax, cr0
    and eax, ~(1 << 2)
    or eax, (1 << 31) | (1 << 1) | (1 << 0)
    mov cr0, eax
    ljmp 0x08, offset long_entry

.code64
long_entry:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax

    /* Jump to canonical high-half VA -> HVDBT takes over here! */
    movabs rax, 0xffff800000000000
    lea rdx, [rip + high_start]
    or rax, rdx
    movabs rsp, 0xffff800000180000
    jmp rax

/* ---------------------------------------------------------------------------
 * 64-bit high-half kernel (runs inside HVDBT when LC_HVDBT=1)
 * --------------------------------------------------------------------------- */
high_start:
    movabs rbx, 0xffff800000195000

    lea rax, [rip + isr_gp]
    mov rdi, rbx
    add rdi, 13 * 16
    call set_idt_gate

    lea rax, [rip + isr_pf]
    mov rdi, rbx
    add rdi, 14 * 16
    call set_idt_gate

    lea rax, [rip + isr_d1]
    mov rdi, rbx
    add rdi, 0xD1 * 16
    call set_idt_gate

    lea rax, [rip + isr_spurious]
    mov rdi, rbx
    add rdi, 0xFF * 16
    call set_idt_gate

    mov word ptr [rip + idtr], 4095
    mov qword ptr [rip + idtr + 2], rbx
    lidt [rip + idtr]

    /* Enable Local APIC (SVR = 0x1FF, TPR = 0) */
    movabs rbx, 0xffff8000FEE00000
    mov dword ptr [rbx + 0x0F0], 0x1FF
    mov dword ptr [rbx + 0x080], 0

    /* Configure Hyper-V SynIC SIMP (GPA 0x212000 | enable) + SINT3 (vector 0xD1 | AutoEOI)
     * Deliberately do NOT write HV_X64_MSR_SCONTROL (matching Win10 1507 hal.dll). */
    mov ecx, 0x40000083 /* HV_X64_MSR_SIMP */
    mov eax, 0x00212001
    xor edx, edx
    wrmsr

    mov ecx, 0x40000093 /* HV_X64_MSR_SINT3 */
    mov eax, 0x000200D1 /* vector 0xD1, AutoEOI=1, Masked=0 */
    xor edx, edx
    wrmsr

    /* Arm STIMER0 periodic 1 ms (10000 * 100ns), message-mode -> SINT3 (0xD1) */
    mov ecx, 0x400000B0 /* HV_X64_MSR_STIMER0_CONFIG */
    mov eax, 0x0003000B
    xor edx, edx
    wrmsr
    mov ecx, 0x400000B1 /* HV_X64_MSR_STIMER0_COUNT */
    mov eax, 10000
    xor edx, edx
    wrmsr

    /* =========================================================================
     * TEST 1: Populate TCG soft-TLB for 0xffff800000207000 -> Page A via Tick 1,
     * then remap 0xffff800000207000 -> Page B INSIDE HVDBT (zero fallbacks!),
     * poison Page B with CS=0x4540, and take 5 more ticks on Page B.
     * ========================================================================= */
    mov qword ptr [rip + cur_test], 1
    mov qword ptr [rip + d1_count], 0
    mov qword ptr [rip + bad_frame_count], 0

    mov qword ptr [rip + saved_boot_rsp], rsp
    movabs rsp, 0xffff800000207f20
    sti
.Lt1_prime:
    cmp qword ptr [rip + d1_count], 1
    jb .Lt1_prime
    cli

    /* Remap PT_TEST[7] -> Page B (0x211003) and INVLPG inside HVDBT */
    movabs rdx, 0xffff800000194038
    mov qword ptr [rdx], 0x211003
    movabs rax, 0xffff800000207000
    invlpg [rax]

    /* Poison Page B [0xef0..0xf20] with CS=0x4540 sentinel (mimicking #436!) */
    movabs rdi, 0xffff800000207ef0
    movabs rax, 0xdead000000004540
    mov qword ptr [rdi + 0x00], rax
    mov qword ptr [rdi + 0x08], rax
    mov qword ptr [rdi + 0x10], rax
    mov qword ptr [rdi + 0x18], rax
    mov qword ptr [rdi + 0x20], rax
    mov qword ptr [rdi + 0x28], rax

    /* Fill Page A (fixed alias 0xffff800000201000) with sentinel 0xAAAAAAAAAAAAAAAA */
    movabs rdi, 0xffff800000201000
    movabs rax, 0xAAAAAAAAAAAAAAAA
    mov ecx, 512
.Lt1_fill_a:
    mov qword ptr [rdi], rax
    add rdi, 8
    dec ecx
    jnz .Lt1_fill_a

    mov qword ptr [rip + d1_count], 0
    mov qword ptr [rip + bad_frame_count], 0
    sti
.Lt1_wait:
    cmp qword ptr [rip + d1_count], 5
    jb .Lt1_wait
    cli
    mov rsp, qword ptr [rip + saved_boot_rsp]

    /* Verify Page A was NEVER clobbered by stale soft-TLB writes! */
    movabs rsi, 0xffff800000201000
    movabs rdx, 0xAAAAAAAAAAAAAAAA
    xor r8d, r8d
    mov ecx, 512
.Lchk_page_a:
    cmp qword ptr [rsi], rdx
    je .Lchk_page_a_ok
    inc r8
.Lchk_page_a_ok:
    add rsi, 8
    dec ecx
    jnz .Lchk_page_a
    mov qword ptr [rip + t1_page_a_clobbered], r8
    mov rax, qword ptr [rip + d1_count]
    mov qword ptr [rip + t1_d1_count], rax
    mov rax, qword ptr [rip + bad_frame_count]
    mov qword ptr [rip + t1_bad_frame], rax

    lea rsi, [rip + msg_t1]
    call print_str
    mov rax, qword ptr [rip + t1_d1_count]
    call print_hex64
    lea rsi, [rip + msg_bad_frame]
    call print_str
    mov rax, qword ptr [rip + t1_bad_frame]
    call print_hex64
    lea rsi, [rip + msg_clobber]
    call print_str
    mov rax, qword ptr [rip + t1_page_a_clobbered]
    call print_hex64
    call print_nl

    /* =========================================================================
     * TEST 2: Remap stack VA 0xffff800000207000 from Page B -> Page E (0x213000)
     * inside HVDBT, poison Page E, and execute STI;HLT loop 5 times.
     * Verifies BOTH stale-TLB flush AND hv_hlt_next_rip retirement!
     * ========================================================================= */
    mov qword ptr [rip + cur_test], 2
    mov qword ptr [rip + d1_count], 0
    mov qword ptr [rip + bad_frame_count], 0

    movabs rdi, 0xffff800000202000
    movabs rax, 0xBBBBBBBBBBBBBBBB
    mov ecx, 512
.Lfill_page_b:
    mov qword ptr [rdi], rax
    add rdi, 8
    dec ecx
    jnz .Lfill_page_b

    movabs rdx, 0xffff800000194038
    mov qword ptr [rdx], 0x213003
    movabs rax, 0xffff800000207000
    invlpg [rax]

    movabs rdi, 0xffff800000207ef0
    movabs rax, 0xdead000000004540
    mov qword ptr [rdi + 0x00], rax
    mov qword ptr [rdi + 0x08], rax
    mov qword ptr [rdi + 0x10], rax
    mov qword ptr [rdi + 0x18], rax
    mov qword ptr [rdi + 0x20], rax
    mov qword ptr [rdi + 0x28], rax

    mov qword ptr [rip + saved_boot_rsp], rsp
    movabs rsp, 0xffff800000207f20
    xor r14d, r14d
.Lt2_hlt_loop:
    cli
    cmp qword ptr [rip + d1_count], 5
    jae .Lt2_done
    sti
    hlt
    inc r14
    jmp .Lt2_hlt_loop
.Lt2_done:
    cli
    mov rsp, qword ptr [rip + saved_boot_rsp]
    mov qword ptr [rip + t2_hlt_wakes], r14

    movabs rsi, 0xffff800000202000
    movabs rdx, 0xBBBBBBBBBBBBBBBB
    xor r8d, r8d
    mov ecx, 512
.Lchk_page_b:
    cmp qword ptr [rsi], rdx
    je .Lchk_page_b_ok
    inc r8
.Lchk_page_b_ok:
    add rsi, 8
    dec ecx
    jnz .Lchk_page_b
    mov qword ptr [rip + t2_page_b_clobbered], r8
    mov rax, qword ptr [rip + d1_count]
    mov qword ptr [rip + t2_d1_count], rax
    mov rax, qword ptr [rip + bad_frame_count]
    mov qword ptr [rip + t2_bad_frame], rax

    lea rsi, [rip + msg_t2]
    call print_str
    mov rax, qword ptr [rip + t2_d1_count]
    call print_hex64
    lea rsi, [rip + msg_wakes]
    call print_str
    mov rax, qword ptr [rip + t2_hlt_wakes]
    call print_hex64
    lea rsi, [rip + msg_bad_frame]
    call print_str
    mov rax, qword ptr [rip + t2_bad_frame]
    call print_hex64
    lea rsi, [rip + msg_clobber]
    call print_str
    mov rax, qword ptr [rip + t2_page_b_clobbered]
    call print_hex64
    call print_nl

    /* =========================================================================
     * TEST 3: Remap stack VA 0xffff800000207000 from Page E -> Page F (0x214000)
     * with IF=0, spin ~5ms across IF=0 ENGINE_RUN_BOUNDARY ticks, then STI and
     * take 3 ticks on Page F without clobbering Page E.
     * ========================================================================= */
    mov qword ptr [rip + cur_test], 3
    mov qword ptr [rip + d1_count], 0
    mov qword ptr [rip + bad_frame_count], 0

    movabs rdi, 0xffff800000204000
    movabs rax, 0xCCCCCCCCCCCCCCCC
    mov ecx, 512
.Lfill_page_e:
    mov qword ptr [rdi], rax
    add rdi, 8
    dec ecx
    jnz .Lfill_page_e

    movabs rdx, 0xffff800000194038
    mov qword ptr [rdx], 0x214003
    movabs rax, 0xffff800000207000
    invlpg [rax]

    movabs rdi, 0xffff800000207ef0
    movabs rax, 0xdead000000004540
    mov qword ptr [rdi + 0x00], rax
    mov qword ptr [rdi + 0x08], rax
    mov qword ptr [rdi + 0x10], rax
    mov qword ptr [rdi + 0x18], rax
    mov qword ptr [rdi + 0x20], rax
    mov qword ptr [rdi + 0x28], rax

    mov qword ptr [rip + saved_boot_rsp], rsp
    movabs rsp, 0xffff800000207f20

    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r12, rax
    add r12, 10000000
.Lt3_if0_spin:
    rdtsc
    shl rdx, 32
    or rax, rdx
    cmp rax, r12
    jb .Lt3_if0_spin

    sti
.Lt3_wait:
    cmp qword ptr [rip + d1_count], 3
    jb .Lt3_wait
    cli
    mov rsp, qword ptr [rip + saved_boot_rsp]

    movabs rsi, 0xffff800000204000
    movabs rdx, 0xCCCCCCCCCCCCCCCC
    xor r8d, r8d
    mov ecx, 512
.Lchk_page_e:
    cmp qword ptr [rsi], rdx
    je .Lchk_page_e_ok
    inc r8
.Lchk_page_e_ok:
    add rsi, 8
    dec ecx
    jnz .Lchk_page_e
    mov qword ptr [rip + t3_page_e_clobbered], r8
    mov rax, qword ptr [rip + d1_count]
    mov qword ptr [rip + t3_d1_count], rax
    mov rax, qword ptr [rip + bad_frame_count]
    mov qword ptr [rip + t3_bad_frame], rax

    lea rsi, [rip + msg_t3]
    call print_str
    mov rax, qword ptr [rip + t3_d1_count]
    call print_hex64
    lea rsi, [rip + msg_bad_frame]
    call print_str
    mov rax, qword ptr [rip + t3_bad_frame]
    call print_hex64
    lea rsi, [rip + msg_clobber]
    call print_str
    mov rax, qword ptr [rip + t3_page_e_clobbered]
    call print_hex64
    call print_nl

    /* =========================================================================
     * TEST 4: Rapid 8x alternating remap (Page A <-> Page B) under live STIMER0
     * ========================================================================= */
    mov qword ptr [rip + cur_test], 4
    mov qword ptr [rip + bad_frame_count], 0
    mov qword ptr [rip + t4_clobbered], 0
    mov qword ptr [rip + saved_boot_rsp], rsp
    movabs rsp, 0xffff800000207f20
    xor r15d, r15d
.Lt4_iter:
    test r15d, 1
    jnz .Lt4_use_b
    mov rax, 0x210003               /* active = Page A */
    movabs r12, 0xffff800000202000  /* inactive alias = Page B */
    jmp .Lt4_do_remap
.Lt4_use_b:
    mov rax, 0x211003               /* active = Page B */
    movabs r12, 0xffff800000201000  /* inactive alias = Page A */
.Lt4_do_remap:
    movabs rdx, 0xffff800000194038
    mov qword ptr [rdx], rax
    movabs rcx, 0xffff800000207000
    invlpg [rcx]

    /* Poison active page [0xef0..0xf20] */
    movabs rdi, 0xffff800000207ef0
    movabs rax, 0xdead000000004540
    mov qword ptr [rdi + 0x00], rax
    mov qword ptr [rdi + 0x08], rax
    mov qword ptr [rdi + 0x10], rax
    mov qword ptr [rdi + 0x18], rax
    mov qword ptr [rdi + 0x20], rax
    mov qword ptr [rdi + 0x28], rax

    /* Sentinel on inactive page [0xef0..0xf20] */
    movabs rax, 0x5555555555555555
    mov qword ptr [r12 + 0xef0], rax
    mov qword ptr [r12 + 0xef8], rax
    mov qword ptr [r12 + 0xf00], rax
    mov qword ptr [r12 + 0xf08], rax
    mov qword ptr [r12 + 0xf10], rax
    mov qword ptr [r12 + 0xf18], rax

    mov qword ptr [rip + d1_count], 0
    sti
.Lt4_wait:
    cmp qword ptr [rip + d1_count], 1
    jb .Lt4_wait
    cli

    movabs rax, 0x5555555555555555
    cmp qword ptr [r12 + 0xef8], rax
    je .Lt4_inact_ok
    inc qword ptr [rip + t4_clobbered]
.Lt4_inact_ok:
    inc r15d
    cmp r15d, 8
    jb .Lt4_iter

    mov rsp, qword ptr [rip + saved_boot_rsp]

    /* Stop STIMER0 */
    mov ecx, 0x400000B0
    xor eax, eax
    xor edx, edx
    wrmsr

    mov rax, qword ptr [rip + bad_frame_count]
    mov qword ptr [rip + t4_bad_frame], rax

    lea rsi, [rip + msg_t4]
    call print_str
    mov rax, r15
    call print_hex64
    lea rsi, [rip + msg_bad_frame]
    call print_str
    mov rax, qword ptr [rip + t4_bad_frame]
    call print_hex64
    lea rsi, [rip + msg_clobber]
    call print_str
    mov rax, qword ptr [rip + t4_clobbered]
    call print_hex64
    call print_nl

    /* Total failures */
    mov rax, qword ptr [rip + gp_count]
    add rax, qword ptr [rip + pf_count]
    add rax, qword ptr [rip + t1_bad_frame]
    add rax, qword ptr [rip + t1_page_a_clobbered]
    add rax, qword ptr [rip + t2_bad_frame]
    add rax, qword ptr [rip + t2_page_b_clobbered]
    add rax, qword ptr [rip + t3_bad_frame]
    add rax, qword ptr [rip + t3_page_e_clobbered]
    add rax, qword ptr [rip + t4_bad_frame]
    add rax, qword ptr [rip + t4_clobbered]
    mov r15, rax

    lea rsi, [rip + msg_summary]
    call print_str
    mov rax, r15
    call print_hex64
    call print_nl

    xor eax, eax
    test r15, r15
    setnz al
    out 0xf4, eax
    hlt

/* ---------------------------------------------------------------------------
 * Vector 0xD1 ISR (mimics Win10 KxIsrLinkage + HalpHvTimerAcknowledgeInterrupt)
 * --------------------------------------------------------------------------- */
.align 16
isr_d1:
    push -0x2f
    push rax
    push rdx
    mov rax, qword ptr [rsp + 32]
    cmp rax, 0x08
    jne .Ld1_bad_frame
    mov rax, qword ptr [rsp + 48]
    movabs rdx, 0xffff800000207f20
    cmp rax, rdx
    jne .Ld1_bad_frame
    jmp .Ld1_ack
.Ld1_bad_frame:
    inc qword ptr [rip + bad_frame_count]
.Ld1_ack:
    movabs rdx, 0xffff800000203000
    mov dword ptr [rdx + 0x300], 0
    mov al, byte ptr [rdx + 0x305]
    test al, 1
    jz .Ld1_no_eom
    push rcx
    mov ecx, 0x40000084 /* HV_X64_MSR_EOM */
    xor eax, eax
    xor edx, edx
    wrmsr
    pop rcx
.Ld1_no_eom:
    inc qword ptr [rip + d1_count]
    pop rdx
    pop rax
    add rsp, 8
    iretq

.align 16
isr_gp:
    mov r12, qword ptr [rsp + 0]
    mov r13, qword ptr [rsp + 8]
    mov r14, qword ptr [rsp + 32]
    inc qword ptr [rip + gp_count]
    movabs rsp, 0xffff800000180000
    lea rsi, [rip + msg_gp]
    call print_str
    mov rax, qword ptr [rip + cur_test]
    call print_hex64
    lea rsi, [rip + msg_err]
    call print_str
    mov rax, r12
    call print_hex64
    lea rsi, [rip + msg_rip]
    call print_str
    mov rax, r13
    call print_hex64
    lea rsi, [rip + msg_rsp]
    call print_str
    mov rax, r14
    call print_hex64
    call print_nl
    mov eax, 1
    out 0xf4, eax
    hlt

.align 16
isr_pf:
    mov r12, qword ptr [rsp + 0]
    mov r13, qword ptr [rsp + 8]
    mov r14, cr2
    inc qword ptr [rip + pf_count]
    movabs rsp, 0xffff800000180000
    lea rsi, [rip + msg_pf]
    call print_str
    mov rax, r12
    call print_hex64
    lea rsi, [rip + msg_rip]
    call print_str
    mov rax, r13
    call print_hex64
    lea rsi, [rip + msg_cr2]
    call print_str
    mov rax, r14
    call print_hex64
    call print_nl
    mov eax, 1
    out 0xf4, eax
    hlt

.align 16
isr_spurious:
    iretq

set_idt_gate:
    mov word ptr [rdi + 0], ax
    mov word ptr [rdi + 2], 0x08
    mov byte ptr [rdi + 4], 0
    mov byte ptr [rdi + 5], 0x8E
    shr rax, 16
    mov word ptr [rdi + 6], ax
    shr rax, 16
    mov dword ptr [rdi + 8], eax
    mov dword ptr [rdi + 12], 0
    ret

print_str:
    push rax
.Lps_loop:
    mov al, byte ptr [rsi]
    test al, al
    jz .Lps_done
    out 0xe9, al
    inc rsi
    jmp .Lps_loop
.Lps_done:
    pop rax
    ret

print_nl:
    push rax
    mov al, 10
    out 0xe9, al
    pop rax
    ret

print_hex64:
    push rax
    push rcx
    push rdx
    mov rdx, rax
    mov al, '0'
    out 0xe9, al
    mov al, 'x'
    out 0xe9, al
    mov ecx, 16
.Lhex_loop:
    rol rdx, 4
    mov eax, edx
    and eax, 0xF
    cmp al, 10
    jb .Lhex_digit
    add al, ('a' - 10)
    jmp .Lhex_emit
.Lhex_digit:
    add al, '0'
.Lhex_emit:
    out 0xe9, al
    dec ecx
    jnz .Lhex_loop
    pop rdx
    pop rcx
    pop rax
    ret

.section .rodata
msg_t1:        .asciz "T1_RUN d1="
msg_t2:        .asciz "T2_HLT d1="
msg_t3:        .asciz "T3_IF0 d1="
msg_t4:        .asciz "T4_CHURN iters="
msg_wakes:     .asciz " wakes="
msg_bad_frame: .asciz " bad_frame="
msg_clobber:   .asciz " stale_page_clobbered="
msg_gp:        .asciz "FATAL_GP test="
msg_pf:        .asciz "FATAL_PF err="
msg_err:       .asciz " err="
msg_rip:       .asciz " rip="
msg_rsp:       .asciz " rsp="
msg_cr2:       .asciz " cr2="
msg_summary:   .asciz "SUMMARY total_bad="

.align 16
gdt_start:
    .quad 0x0000000000000000 /* 0x00: null */
    .quad 0x00af9a000000ffff /* 0x08: 64-bit code */
    .quad 0x00cf92000000ffff /* 0x10: data */
gdt_desc:
    .word gdt_desc - gdt_start - 1
    .long gdt_start

.section .bss
.align 64
idtr:                .space 16
saved_boot_rsp:      .space 8
cur_test:            .space 8
d1_count:            .space 8
bad_frame_count:     .space 8
gp_count:            .space 8
pf_count:            .space 8
t1_d1_count:         .space 8
t1_bad_frame:        .space 8
t1_page_a_clobbered: .space 8
t2_d1_count:         .space 8
t2_hlt_wakes:        .space 8
t2_bad_frame:        .space 8
t2_page_b_clobbered: .space 8
t3_d1_count:         .space 8
t3_bad_frame:        .space 8
t3_page_e_clobbered: .space 8
t4_bad_frame:        .space 8
t4_clobbered:        .space 8
"""


def build_elf(tmpdir):
    asm_path = os.path.join(tmpdir, "stale_tlb_irq.S")
    obj_path = os.path.join(tmpdir, "stale_tlb_irq.o")
    ld_path = os.path.join(tmpdir, "stale_tlb_irq.ld")
    elf_path = os.path.join(tmpdir, "stale_tlb_irq.elf")

    with open(asm_path, "w") as f:
        f.write(MULTIBOOT_ASM)
    with open(ld_path, "w") as f:
        f.write(
            "ENTRY(_start)\n"
            "SECTIONS {\n"
            "  . = 0x100000;\n"
            "  .text : { *(.text*) *(.rodata*) *(.data*) }\n"
            "  . = ALIGN(0x10000);\n"
            "  .bss : { *(.bss*) *(COMMON) }\n"
            "}\n"
        )
    subprocess.run([CLANG, "-target", "i386-elf", "-c", asm_path, "-o", obj_path], check=True)
    subprocess.run([LLD, "-m", "elf_i386", "-N", "-T", ld_path, obj_path, "-o", elf_path], check=True)
    return elf_path


def run_mode(qemu, elf_path, label, extra_env):
    env = os.environ.copy()
    for k in ("LC_HVDBT", "LC_HVDBT_FAST_FLAGS"):
        env.pop(k, None)
    env.update(extra_env)

    cmd = [
        qemu,
        "-M", "q35",
        "-accel", "tcg,thread=multi",
        "-cpu", "Skylake-Client-v3,hv-time,hv-vpindex,hv-synic,hv-stimer,+x2apic",
        "-smp", "1",
        "-m", "256M",
        "-display", "none",
        "-no-reboot",
        "-chardev", "stdio,id=dbg",
        "-device", "isa-debugcon,iobase=0xe9,chardev=dbg",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
        "-kernel", elf_path,
    ]
    firmware = os.path.join(os.getenv("VIM_QEMU_SOURCE", os.path.join(REPO, "Source/vendor/qemu")), "pc-bios")
    if os.path.isfile(os.path.join(firmware, "bios-256k.bin")):
        cmd[1:1] = ["-L", firmware]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20)
    print(f"=== {label} (qemu rc={res.returncode}) ===")
    for line in res.stdout.splitlines():
        print("  " + line)
    for line in res.stderr.splitlines():
        if "hvdbt:" in line or "error" in line.lower():
            print("  [stderr] " + line)
    m_sum = re.search(r"SUMMARY total_bad=0x([0-9a-f]+)", res.stdout)
    m_t1 = re.search(r"T1_RUN d1=0x([0-9a-f]+) bad_frame=0x([0-9a-f]+) stale_page_clobbered=0x([0-9a-f]+)", res.stdout)
    m_t2 = re.search(r"T2_HLT d1=0x([0-9a-f]+) wakes=0x([0-9a-f]+) bad_frame=0x([0-9a-f]+) stale_page_clobbered=0x([0-9a-f]+)", res.stdout)
    m_t3 = re.search(r"T3_IF0 d1=0x([0-9a-f]+) bad_frame=0x([0-9a-f]+) stale_page_clobbered=0x([0-9a-f]+)", res.stdout)
    m_t4 = re.search(r"T4_CHURN iters=0x([0-9a-f]+) bad_frame=0x([0-9a-f]+) stale_page_clobbered=0x([0-9a-f]+)", res.stdout)
    total_bad = int(m_sum.group(1), 16) if m_sum else -1
    active = "hvdbt: the engine takes over" in res.stderr and "staying on TCG" not in res.stderr
    ok = (
        active == (env.get("LC_HVDBT") == "1")
        and res.returncode == 1
        and total_bad == 0
        and m_t1 is not None and int(m_t1.group(1), 16) >= 5 and int(m_t1.group(2), 16) == 0 and int(m_t1.group(3), 16) == 0
        and m_t2 is not None and int(m_t2.group(1), 16) >= 5 and int(m_t2.group(2), 16) >= 5 and int(m_t2.group(3), 16) == 0 and int(m_t2.group(4), 16) == 0
        and m_t3 is not None and int(m_t3.group(1), 16) >= 3 and int(m_t3.group(2), 16) == 0 and int(m_t3.group(3), 16) == 0
        and m_t4 is not None and int(m_t4.group(1), 16) == 8 and int(m_t4.group(2), 16) == 0 and int(m_t4.group(3), 16) == 0
    )
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default=DEFAULT_QEMU)
    args = ap.parse_args()

    if not os.path.isfile(args.qemu):
        print(f"error: qemu binary not found at {args.qemu}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="mb-stale-tlb-") as tmp:
        elf = build_elf(tmp)
        modes = [
            ("TCG (golden reference)", {}),
            ("HVDBT (LC_HVDBT=1)", {"LC_HVDBT": "1"}),
        ]
        failed = False
        for label, extra_env in modes:
            if not run_mode(args.qemu, elf, label, extra_env):
                failed = True
        return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
