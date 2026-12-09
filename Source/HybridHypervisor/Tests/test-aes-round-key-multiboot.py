#!/usr/bin/env python3
"""
Bare-metal x86_64 Multiboot1 regression test for HVDBT register-key AES round-key
deferral corruption (PR #1 / Windows cng.sys bug).

Tests two real-world exit paths directly inside qemu-system-x86_64 (LC_HVDBT=1):
  1. Synchronous #PF mid-AES: `aesdec/aesenc xmm4, xmm0` followed immediately by
     `aesdeclast/aesenclast xmm4, [rsi]` faulting on an unmapped 4 KiB page.
     The #PF handler maps the page and executes `iretq`.
  2. Asynchronous LAPIC periodic timer IRQ inside the exact Windows cng.sys
     8-way AES-256 decrypt loop (`aesdec xmm4..xmm11, xmm0` x 13 rounds +
     `aesdeclast xmm4..xmm11, [mem]`). Every 128-byte output is compared against
     a CLI reference; any mismatch counts as a corrupted 16-byte block.

Exit status: 0 if all tests pass under TCG, HVDBT Tier-1, and HVDBT Tier-1+Tier-2;
non-zero otherwise.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
DEFAULT_QEMU = os.path.join(REPO, "Source/Build/qemu-win-hvdbt/qemu-system-x86_64")
NASM = shutil.which("nasm") or "/opt/homebrew/bin/nasm"
LLD = shutil.which("ld.lld") or "/opt/homebrew/bin/ld.lld"

MULTIBOOT_ASM = r"""
bits 32
section .text
align 4
dd 0x1BADB002
dd 0x00000000
dd -(0x1BADB002 + 0x00000000)

global _start
_start:
    cli
    mov esp, 0x180000

    ; Zero page tables: PML4 (0x190000), PDPT (0x191000), PD0 (0x192000),
    ; PD3 (0x193000), PT_FAULT (0x194000), IDT (0x195000) -> 6 * 4096 = 24576 bytes
    mov edi, 0x190000
    xor eax, eax
    mov ecx, 6144
    rep stosd

    ; PML4[0] and PML4[256] (0xffff800000000000) -> PDPT (0x191000)
    mov dword [0x190000], 0x191003
    mov dword [0x190000 + 256*8], 0x191003

    ; PDPT[0] -> PD0 (0..1GB), PDPT[3] -> PD3 (3..4GB, covers LAPIC 0xFEE00000)
    mov dword [0x191000], 0x192003
    mov dword [0x191000 + 3*8], 0x193003

    ; PD0[0] = 0..2MB (2MB page, code + stack + page tables + bss)
    mov dword [0x192000], 0x000083
    ; PD0[1] = 2..4MB -> PT_FAULT (0x194000, 4KB pages)
    mov dword [0x192008], 0x194003
    ; PT_FAULT[0] = phys 0x200000 (4KB page, present & writable initially)
    mov dword [0x194000], 0x200003

    ; PD3[503] = phys 0xFEE00000 (2MB uncacheable page for Local APIC MMIO)
    mov dword [0x193000 + 503*8], 0xFEE0009B

    lgdt [gdt_desc]
    mov eax, cr4
    or eax, (1 << 5) | (1 << 9) | (1 << 10) | (1 << 18) ; PAE|OSFXSR|OSXMMEXCPT|OSXSAVE
    mov cr4, eax
    mov eax, 0x190000
    mov cr3, eax
    mov ecx, 0xC0000080 ; IA32_EFER
    rdmsr
    or eax, (1 << 8)    ; LME
    wrmsr
    mov eax, cr0
    and eax, ~(1 << 2)  ; clear EM
    or eax, (1 << 31) | (1 << 1) | (1 << 0) ; PG|MP|PE
    mov cr0, eax
    jmp 0x08:long_entry

bits 64
long_entry:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax

    ; Enable x87 + SSE + AVX in XCR0
    xor ecx, ecx
    mov eax, 7
    xor edx, edx
    xsetbv

    ; Mask all SSE exceptions in MXCSR
    mov rcx, 0x180000
    mov dword [rcx], 0x1F80
    ldmxcsr [rcx]

    ; Jump to canonical negative high-half VA so HVDBT takes over immediately
    mov rax, 0xffff800000000000
    lea rdx, [rel high_start]
    or rax, rdx
    mov rsp, 0xffff800000180000
    jmp rax

; ---------------------------------------------------------------------------
; 64-bit high-half kernel entry
; ---------------------------------------------------------------------------
high_start:
    ; Install 64-bit IDT at 0xffff800000195000
    mov rbx, 0xffff800000195000

    ; Vector 14 (#PF) -> isr_pf
    lea rax, [rel isr_pf]
    mov rdi, rbx
    add rdi, 14 * 16
    call set_idt_gate

    ; Vector 0x40 (LAPIC Timer IRQ) -> isr_timer
    lea rax, [rel isr_timer]
    mov rdi, rbx
    add rdi, 0x40 * 16
    call set_idt_gate

    ; Vector 0xFF (Spurious IRQ) -> isr_spurious
    lea rax, [rel isr_spurious]
    mov rdi, rbx
    add rdi, 0xFF * 16
    call set_idt_gate

    mov word [rel idtr], 4095
    mov [rel idtr + 2], rbx
    lidt [rel idtr]

    ; Deterministic PRNG seed for AES keys (15*16 = 240B), cipher (128B), last_tweak (128B)
    mov r8, 0x9E3779B97F4A7C15
    lea rdi, [rel aes_keys]
    mov rcx, 240 + 128 + 128
.seed_loop:
    mov rax, r8
    shl rax, 13
    xor r8, rax
    mov rax, r8
    shr rax, 7
    xor r8, rax
    mov rax, r8
    shl rax, 17
    xor r8, rax
    mov [rdi], r8b
    inc rdi
    dec rcx
    jnz .seed_loop

    ; Copy last round key into the faultable 4 KiB page at 0xffff800000200000
    mov rsi, 0xffff800000200000
    movdqu xmm0, [rel aes_last_tweak]
    movdqu [rsi], xmm0

    ; =========================================================================
    ; TEST 1A: Synchronous #PF between `aesdec xmm4, xmm0` and `aesdeclast xmm4, [rsi]`
    ; =========================================================================
    mov qword [rel pf_count], 0
    ; Reference run (page present)
    lea rdi, [rel ref_pf_dec]
    call run_pf_aesdec_seq

    ; Unmap 0xffff800000200000 (clear P bit in PT_FAULT[0]) + invlpg
    mov rdx, 0xffff800000194000
    and qword [rdx], ~1
    mov rsi, 0xffff800000200000
    invlpg [rsi]

    ; Faulting run (triggers #PF on aesdeclast [rsi] while xmm4 has deferred key)
    lea rdi, [rel got_pf_dec]
    call run_pf_aesdec_seq

    ; Compare 16 bytes
    mov rax, [rel got_pf_dec]
    xor rax, [rel ref_pf_dec]
    mov rcx, [rel got_pf_dec + 8]
    xor rcx, [rel ref_pf_dec + 8]
    or rax, rcx
    setnz bl
    movzx r12, bl
    mov [rel bad_pf_dec], r12

    lea rsi, [rel msg_pf_dec]
    call print_str
    mov rax, [rel pf_count]
    call print_hex64
    lea rsi, [rel msg_bad]
    call print_str
    mov rax, r12
    call print_hex64
    lea rsi, [rel msg_got]
    call print_str
    mov rax, [rel got_pf_dec + 8]
    call print_hex64
    mov rax, [rel got_pf_dec]
    call print_hex64
    lea rsi, [rel msg_want]
    call print_str
    mov rax, [rel ref_pf_dec + 8]
    call print_hex64
    mov rax, [rel ref_pf_dec]
    call print_hex64
    call print_nl

    ; =========================================================================
    ; TEST 1B: Synchronous #PF between `aesenc xmm4, xmm0` and `aesenclast xmm4, [rsi]`
    ; =========================================================================
    mov qword [rel pf_count], 0
    lea rdi, [rel ref_pf_enc]
    call run_pf_aesenc_seq

    mov rdx, 0xffff800000194000
    and qword [rdx], ~1
    mov rsi, 0xffff800000200000
    invlpg [rsi]

    lea rdi, [rel got_pf_enc]
    call run_pf_aesenc_seq

    mov rax, [rel got_pf_enc]
    xor rax, [rel ref_pf_enc]
    mov rcx, [rel got_pf_enc + 8]
    xor rcx, [rel ref_pf_enc + 8]
    or rax, rcx
    setnz bl
    movzx r12, bl
    mov [rel bad_pf_enc], r12

    lea rsi, [rel msg_pf_enc]
    call print_str
    mov rax, [rel pf_count]
    call print_hex64
    lea rsi, [rel msg_bad]
    call print_str
    mov rax, r12
    call print_hex64
    lea rsi, [rel msg_got]
    call print_str
    mov rax, [rel got_pf_enc + 8]
    call print_hex64
    mov rax, [rel got_pf_enc]
    call print_hex64
    lea rsi, [rel msg_want]
    call print_str
    mov rax, [rel ref_pf_enc + 8]
    call print_hex64
    mov rax, [rel ref_pf_enc]
    call print_hex64
    call print_nl

    ; =========================================================================
    ; TEST 2: Asynchronous LAPIC Periodic Timer IRQ in cng.sys 8-way AES-256 loop
    ; =========================================================================
    ; Compute golden reference with interrupts disabled (CLI)
    lea rsi, [rel aes_cipher]
    lea rdi, [rel ref_cng]
    mov rcx, 16
    rep movsq
    lea rdi, [rel ref_cng]
    call cng_decrypt_chunk

    ; Mask legacy 8259 PIC IRQs so PIT IRQ0 (vector 0x08) never triple-faults
    mov al, 0xFF
    out 0x21, al
    out 0xA1, al

    ; Configure Local APIC (MMIO at 0xffff8000FEE00000) for high-rate periodic timer IRQ
    mov rbx, 0xffff8000FEE00000
    mov dword [rbx + 0x0F0], 0x000001FF ; SVR: enable APIC + spurious vector 0xFF
    mov dword [rbx + 0x080], 0x00000000 ; TPR = 0 (accept all priorities)
    mov dword [rbx + 0x350], 0x00010000 ; Mask LINT0 (ExtINT)
    mov dword [rbx + 0x360], 0x00010000 ; Mask LINT1 (NMI)
    mov dword [rbx + 0x3E0], 0x00000003 ; Timer Divide = 16
    mov dword [rbx + 0x320], 0x00020040 ; LVT Timer: periodic (bit 17), vector 0x40
    mov dword [rbx + 0x380], 0x00003000 ; Initial count: fires thousands of IRQs/sec

    mov qword [rel irq_count], 0
    mov qword [rel irq_bad_blocks], 0
    mov qword [rel irq_iters], 0

    sti

    ; Run until >= 250 IRQs observed AND >= 40000 iterations (capped at 20000000 iters)
    xor r14, r14 ; iter counter
.cng_stress_loop:
    ; Copy 128-byte ciphertext into work_buf
    lea rsi, [rel aes_cipher]
    lea rdi, [rel work_buf]
    movdqu xmm12, [rsi + 0]
    movdqu xmm13, [rsi + 16]
    movdqu xmm14, [rsi + 32]
    movdqu xmm15, [rsi + 48]
    movdqu [rdi + 0], xmm12
    movdqu [rdi + 16], xmm13
    movdqu [rdi + 32], xmm14
    movdqu [rdi + 48], xmm15
    movdqu xmm12, [rsi + 64]
    movdqu xmm13, [rsi + 80]
    movdqu xmm14, [rsi + 96]
    movdqu xmm15, [rsi + 112]
    movdqu [rdi + 64], xmm12
    movdqu [rdi + 80], xmm13
    movdqu [rdi + 96], xmm14
    movdqu [rdi + 112], xmm15

    ; Run exact cng.sys 8-way decrypt loop with IRQs enabled!
    lea rdi, [rel work_buf]
    call cng_decrypt_chunk

    ; Verify all 8 x 16-byte blocks against ref_cng
    lea rsi, [rel work_buf]
    lea rdi, [rel ref_cng]
    xor ecx, ecx
.chk_block:
    mov rax, [rsi + rcx]
    xor rax, [rdi + rcx]
    mov rdx, [rsi + rcx + 8]
    xor rdx, [rdi + rcx + 8]
    or rax, rdx
    jz .chk_next
    inc qword [rel irq_bad_blocks]
.chk_next:
    add ecx, 16
    cmp ecx, 128
    jb .chk_block

    inc r14
    cmp r14, 20000000
    jae .cng_stress_done
    cmp r14, 40000
    jb .cng_stress_loop
    cmp qword [rel irq_count], 250
    jb .cng_stress_loop

.cng_stress_done:
    cli
    mov rbx, 0xffff8000FEE00000
    mov dword [rbx + 0x320], 0x00010000 ; mask LVT Timer
    mov dword [rbx + 0x380], 0          ; stop timer
    mov [rel irq_iters], r14

    lea rsi, [rel msg_irq_cng]
    call print_str
    mov rax, [rel irq_iters]
    call print_hex64
    lea rsi, [rel msg_irqs]
    call print_str
    mov rax, [rel irq_count]
    call print_hex64
    lea rsi, [rel msg_bad_blocks]
    call print_str
    mov rax, [rel irq_bad_blocks]
    call print_hex64
    call print_nl

    ; Total failures across all tests
    mov rax, [rel bad_pf_dec]
    add rax, [rel bad_pf_enc]
    add rax, [rel irq_bad_blocks]
    mov r15, rax

    lea rsi, [rel msg_summary]
    call print_str
    mov rax, r15
    call print_hex64
    call print_nl

    ; Exit QEMU via isa-debug-exit (0xf4): exit_code = (val << 1) | 1
    xor eax, eax
    test r15, r15
    setnz al
    out 0xf4, eax
    hlt

; ---------------------------------------------------------------------------
; Test 1A kernel: aesdec reg-key followed directly by faulting aesdeclast mem
; Input: rdi = 16-byte output buffer
; ---------------------------------------------------------------------------
align 16
run_pf_aesdec_seq:
    mov rsi, 0xffff800000200000
    movdqu xmm4, [rel aes_cipher]
    movdqu xmm0, [rel aes_keys + 16]
    pxor xmm4, xmm0
    movdqu xmm0, [rel aes_keys + 32]
    aesdec xmm4, xmm0          ; defers ^ xmm0 in buggy engine
    aesdeclast xmm4, [rsi]     ; faults here on unmapped page before flush!
    movdqu [rdi], xmm4
    ret

; ---------------------------------------------------------------------------
; Test 1B kernel: aesenc reg-key followed directly by faulting aesenclast mem
; ---------------------------------------------------------------------------
align 16
run_pf_aesenc_seq:
    mov rsi, 0xffff800000200000
    movdqu xmm4, [rel aes_cipher]
    movdqu xmm0, [rel aes_keys + 16]
    pxor xmm4, xmm0
    movdqu xmm0, [rel aes_keys + 32]
    aesenc xmm4, xmm0          ; defers ^ xmm0 in buggy engine
    aesenclast xmm4, [rsi]     ; faults here on unmapped page before flush!
    movdqu [rdi], xmm4
    ret

; ---------------------------------------------------------------------------
; Test 2 kernel: Exact Windows cng.sys 8-way AES-256 decrypt chunk (128 bytes)
; Input: rdi = pointer to 128-byte buffer (in-place)
; ---------------------------------------------------------------------------
align 16
cng_decrypt_chunk:
    lea r8, [rel aes_keys]
    lea r9, [rel aes_keys + 14*16]
    lea r10, [rel aes_last_tweak]

    movdqu xmm4,  [rdi + 0]
    movdqu xmm5,  [rdi + 16]
    movdqu xmm6,  [rdi + 32]
    movdqu xmm7,  [rdi + 48]
    movdqu xmm8,  [rdi + 64]
    movdqu xmm9,  [rdi + 80]
    movdqu xmm10, [rdi + 96]
    movdqu xmm11, [rdi + 112]

    movdqu xmm0, [r8]
    pxor xmm4,  xmm0
    pxor xmm5,  xmm0
    pxor xmm6,  xmm0
    pxor xmm7,  xmm0
    pxor xmm8,  xmm0
    pxor xmm9,  xmm0
    pxor xmm10, xmm0
    pxor xmm11, xmm0

    lea r11, [r8 + 16]
.round_loop:
    movdqu xmm0, [r11]
    add r11, 16
    aesdec xmm4,  xmm0
    aesdec xmm5,  xmm0
    aesdec xmm6,  xmm0
    aesdec xmm7,  xmm0
    aesdec xmm8,  xmm0
    aesdec xmm9,  xmm0
    aesdec xmm10, xmm0
    aesdec xmm11, xmm0
    cmp r11, r9
    jb .round_loop

    aesdeclast xmm4,  [r10 + 0]
    movdqu [rdi + 0],   xmm4
    aesdeclast xmm5,  [r10 + 16]
    movdqu [rdi + 16],  xmm5
    aesdeclast xmm6,  [r10 + 32]
    movdqu [rdi + 32],  xmm6
    aesdeclast xmm7,  [r10 + 48]
    movdqu [rdi + 48],  xmm7
    aesdeclast xmm8,  [r10 + 64]
    movdqu [rdi + 64],  xmm8
    aesdeclast xmm9,  [r10 + 80]
    movdqu [rdi + 80],  xmm9
    aesdeclast xmm10, [r10 + 96]
    movdqu [rdi + 96],  xmm10
    aesdeclast xmm11, [r10 + 112]
    movdqu [rdi + 112], xmm11
    ret

; ---------------------------------------------------------------------------
; Interrupt & Exception Handlers (preserve ALL registers, zero XMM touch)
; ---------------------------------------------------------------------------
align 16
isr_pf:
    push rax
    push rdx
    mov rax, cr2
    mov rdx, 0xffff800000194000
    or qword [rdx], 1
    invlpg [rax]
    inc qword [rel pf_count]
    pop rdx
    pop rax
    add rsp, 8          ; pop #PF error code
    iretq

align 16
isr_timer:
    push rax
    inc qword [rel irq_count]
    mov rax, 0xffff8000FEE000B0 ; LAPIC EOI
    mov dword [rax], 0
    pop rax
    iretq

align 16
isr_spurious:
    iretq

; set_idt_gate: rax = handler VA, rdi = pointer to 16-byte IDT slot
set_idt_gate:
    mov word [rdi + 0], ax
    mov word [rdi + 2], 0x0008
    mov byte [rdi + 4], 0x00
    mov byte [rdi + 5], 0x8E
    shr rax, 16
    mov word [rdi + 6], ax
    shr rax, 16
    mov dword [rdi + 8], eax
    mov dword [rdi + 12], 0
    ret

; Debugcon (port 0xe9) helpers
print_str:
    mov al, [rsi]
    test al, al
    jz .done
    out 0xe9, al
    inc rsi
    jmp print_str
.done:
    ret

print_nl:
    mov al, 10
    out 0xe9, al
    ret

print_hex64:
    push rcx
    push rdx
    mov ecx, 16
.hex_loop:
    rol rax, 4
    mov edx, eax
    and edx, 0xf
    cmp dl, 10
    jb .dig
    add dl, 'a' - 10
    jmp .emit
.dig:
    add dl, '0'
.emit:
    push rax
    mov al, dl
    out 0xe9, al
    pop rax
    dec ecx
    jnz .hex_loop
    pop rdx
    pop rcx
    ret

section .rodata
msg_pf_dec:     db "PF_AESDEC pf=0x", 0
msg_pf_enc:     db "PF_AESENC pf=0x", 0
msg_bad:        db " bad=0x", 0
msg_got:        db " got=0x", 0
msg_want:       db " want=0x", 0
msg_irq_cng:    db "IRQ_CNG8 iters=0x", 0
msg_irqs:       db " irqs=0x", 0
msg_bad_blocks: db " bad_blocks=0x", 0
msg_summary:    db "SUMMARY total_bad=0x", 0

align 16
gdt_start:
    dq 0x0000000000000000
    dq 0x00af9a000000ffff ; 0x08: 64-bit code
    dq 0x00cf92000000ffff ; 0x10: data
gdt_desc:
    dw gdt_desc - gdt_start - 1
    dd gdt_start

section .bss
align 64
idtr:           resb 16
aes_keys:       resb 240
aes_cipher:     resb 128
aes_last_tweak: resb 128
ref_pf_dec:     resb 16
got_pf_dec:     resb 16
ref_pf_enc:     resb 16
got_pf_enc:     resb 16
ref_cng:        resb 128
work_buf:       resb 128
pf_count:       resq 1
bad_pf_dec:     resq 1
bad_pf_enc:     resq 1
irq_count:      resq 1
irq_iters:      resq 1
irq_bad_blocks: resq 1
"""


def build_elf(tmpdir):
    asm_path = os.path.join(tmpdir, "aes_multiboot.asm")
    obj_path = os.path.join(tmpdir, "aes_multiboot.o")
    ld_path = os.path.join(tmpdir, "aes_multiboot.ld")
    elf_path = os.path.join(tmpdir, "aes_multiboot.elf")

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
    subprocess.run([NASM, "-f", "elf32", asm_path, "-o", obj_path], check=True)
    subprocess.run([LLD, "-m", "elf_i386", "-N", "-T", ld_path, obj_path, "-o", elf_path], check=True)
    return elf_path


def run_mode(qemu, elf_path, label, extra_env):
    env = os.environ.copy()
    for k in ("LC_HVDBT", "LC_HVDBT_NO_T2", "LC_HVDBT_AOT_CACHE", "LC_HVDBT_FAST_FLAGS"):
        env.pop(k, None)
    env.update(extra_env)

    cmd = [
        qemu,
        "-M", "q35,accel=tcg",
        "-cpu", "Skylake-Client-v3,+avx,+avx2,+fma,+bmi1,+bmi2,+adx,+sha-ni,+aes,+vaes,+pclmulqdq,+vpclmulqdq,+movbe,+x2apic",
        "-smp", "1",
        "-m", "256M",
        "-display", "none",
        "-no-reboot",
        "-chardev", "stdio,id=dbg",
        "-device", "isa-debugcon,iobase=0xe9,chardev=dbg",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
        "-kernel", elf_path,
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    print(f"=== {label} (qemu rc={res.returncode}) ===")
    for line in res.stdout.splitlines():
        print("  " + line)
    for line in res.stderr.splitlines():
        if "hvdbt:" in line:
            print("  [stderr] " + line)
    m_sum = re.search(r"SUMMARY total_bad=0x([0-9a-f]+)", res.stdout)
    m_pf_dec = re.search(r"PF_AESDEC pf=0x([0-9a-f]+) bad=0x([0-9a-f]+)", res.stdout)
    m_pf_enc = re.search(r"PF_AESENC pf=0x([0-9a-f]+) bad=0x([0-9a-f]+)", res.stdout)
    m_irq = re.search(r"IRQ_CNG8 iters=0x([0-9a-f]+) irqs=0x([0-9a-f]+) bad_blocks=0x([0-9a-f]+)", res.stdout)
    total_bad = int(m_sum.group(1), 16) if m_sum else -1
    pf_dec = int(m_pf_dec.group(1), 16) if m_pf_dec else 0
    pf_enc = int(m_pf_enc.group(1), 16) if m_pf_enc else 0
    irqs = int(m_irq.group(2), 16) if m_irq else 0
    ok = (
        res.returncode == 1
        and total_bad == 0
        and pf_dec == 1
        and pf_enc == 1
        and irqs >= 100
    )
    return ok, res.returncode, total_bad, res.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default=DEFAULT_QEMU)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="mb-aes-") as tmp:
        elf = build_elf(tmp)
        modes = [
            ("TCG (golden reference)", {}),
            ("HVDBT Tier-1 only (LC_HVDBT=1 LC_HVDBT_NO_T2=1)", {"LC_HVDBT": "1", "LC_HVDBT_FAST_FLAGS": "1", "LC_HVDBT_NO_T2": "1"}),
            ("HVDBT Tier-1 + Tier-2 (LC_HVDBT=1)", {"LC_HVDBT": "1", "LC_HVDBT_FAST_FLAGS": "1"}),
        ]
        failed = False
        for label, extra_env in modes:
            ok, _, _, _ = run_mode(args.qemu, elf, label, extra_env)
            if not ok:
                failed = True
        return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
