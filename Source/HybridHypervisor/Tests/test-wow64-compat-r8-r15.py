#!/usr/bin/env python3
"""Verify 32-bit WOW64 Compat (Long Mode EFER.LMA=1, CS=0x23/0x33) preserves R8..R15 across:
1) Tier-1 pair64 variable-CL 64-bit shifts and [esp+disp] 8-byte add+adc/sub+sbb (no x14/x15 clobber),
2) Tier-2 Pass 3B stack-slot promotion + #PF trap sync (uses {S5,S4}, never x10..x13 clobbering R10..R13),
3) Tier-2 loop mixing stack slots, narrow ALU flags, and parity (no S5 clobber) plus Tier-1 x87,
4) Heaven's Gate ljmp 0x33 -> jmpq *0xf8(%r15) (wow64cpu.dll+0x6009 crash shape), and AOT reload."""
from pathlib import Path
import os
import re
import struct
import subprocess
import sys
import tempfile


GUEST_S = r"""
.code64
.text
.globl _start
_start:
    /* Ring-0 64-bit entry at 0x00100000 */
    movq $0x00018000, %rax
    movq %rax, 0x00012004          /* 64-bit TSS.rsp0 */

    /* Install 64-bit #PF interrupt gate (vec 14) at IDT 0x00011000 + 14*16 */
    leaq pf_handler64(%rip), %rax
    movw %ax, 0x00011000 + 14 * 16
    movw $0x0008, 0x00011000 + 14 * 16 + 2
    movw $0x8E00, 0x00011000 + 14 * 16 + 4
    shrq $16, %rax
    movw %ax, 0x00011000 + 14 * 16 + 6
    shrq $16, %rax
    movl %eax, 0x00011000 + 14 * 16 + 8
    movl $0, 0x00011000 + 14 * 16 + 12

    /* Initialize WOW64 CPU area target at [0x00050000 + 0xf8] for jmpq *0xf8(%r15) */
    leaq gate64_stage2(%rip), %rax
    movq %rax, 0x000500F8

    /* Set Ring-3 data selectors */
    movw $0x002B, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs

    /* Sentinel 64-bit R8..R15 that MUST survive 32-bit WOW64 compat execution */
    movabsq $0x08080808CAFEBABE, %r8
    movabsq $0x09090909DEADBEEF, %r9
    movabsq $0x10101010AAAABBBB, %r10
    movabsq $0x11111111CCCCDDDD, %r11
    movabsq $0x1212121200288000, %r12
    movabsq $0x131313130009FDA0, %r13
    movabsq $0xFFFFFFFFFFFFFFFF, %r14
    movabsq $0x0000000000050000, %r15

    /* Drop to Ring-3 32-bit Compat Mode (SS=0x2B, RSP=0x88000, RFLAGS=0x3202, CS=0x23) */
    pushq $0x0000002B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x00000023
    pushq $compat_main
    iretq

.balign 16
pf_handler64:
    /* Long-mode #PF frame: [rsp+0]=err, [rsp+8]=rip, [rsp+16]=cs, [rsp+24]=rflags, [rsp+32]=rsp, [rsp+40]=ss */
    pushq %rax
    pushq %rdx
    movq %cr2, %rax
    cmpq $0x00090000, %rax
    je .Lexpected_pf
    movq %rax, 0x000301F0          /* unexpected CR2 */
    movq 24(%rsp), %rax
    movq %rax, 0x000301F8          /* unexpected RIP */
    movl $0xDEAD000E, %eax
    outl %eax, $0xF4
.Lbad_halt:
    jmp .Lbad_halt

.Lexpected_pf:
    movl %ebp, %edx                /* zero-extend 32-bit guest EBP */
    movl -4(%rdx), %eax
    movl %eax, 0x00030100
    movl -8(%rdx), %eax
    movl %eax, 0x00030104
    movl -12(%rdx), %eax
    movl %eax, 0x00030108
    movl -16(%rdx), %eax
    movl %eax, 0x0003010C
    incl 0x00030110
    addq $2, 24(%rsp)              /* skip 2-byte `mov (%esi), %edx` (8B 16) */
    popq %rdx
    popq %rax
    addq $8, %rsp                  /* pop error code */
    iretq

.code32
.balign 16
compat_test_pair64:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp

    /* 1) Variable-CL SHLD+SHL / SHRD+SHR / SHRD+SAR (previously clobbered x14=R14, x15=R15!) */
    movl $0x80000001, %eax
    movl $0x12345678, %edx
    movl $1, %ecx
    shld %cl, %eax, %edx
    shll %cl, %eax
    movl %eax, 0x00030120
    movl %edx, 0x00030124

    movl $13, %ecx
    shrd %cl, %edx, %eax
    shrl %cl, %edx
    movl %eax, 0x00030128
    movl %edx, 0x0003012C

    movl $0xCAFEBABE, %eax
    movl $0x80001234, %edx
    movl $7, %ecx
    shrd %cl, %edx, %eax
    sarl %cl, %edx
    movl %eax, 0x00030130
    movl %edx, 0x00030134

    /* 2) Ring-3 contiguous [esp+disp] 8-byte ADD+ADC and SUB+SBB (previously clobbered x14=R14, x15=R15!) */
    movl $0xF0000011, 0(%esp)
    movl $0x11223344, 4(%esp)
    movl $0x20000022, 8(%esp)
    movl $0x00000005, 12(%esp)

    movl $0x300000FF, %eax
    movl $0x01020304, %edx
    addl 0(%esp), %eax
    adcl 4(%esp), %edx
    movl %eax, 0x00030138
    movl %edx, 0x0003013C

    movl $0x10000010, %ebx
    movl $0x00000020, %esi
    subl 8(%esp), %ebx
    sbbl 12(%esp), %esi
    movl %ebx, 0x00030140
    movl %esi, 0x00030144

    movl %ebp, %esp
    popl %ebp
    ret

.balign 16
compat_test_stk4_t2_trap:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    movl $0x11111111, -4(%ebp)
    movl $0x22222222, -8(%ebp)
    movl $0x33333333, -12(%ebp)
    movl $0x44444444, -16(%ebp)
    movl $0x00090000, %esi
    movl $5000, %ecx
.Lstk_loop:
    addl $0x00010001, -4(%ebp)
    xorl %ecx, -16(%ebp)
    addl $0x00100003, -8(%ebp)
    addl $7, -12(%ebp)
    cmpl $0, -12(%ebp)
    je .Lstk_skip
    subl $3, -12(%ebp)
.Lstk_skip:
    cmpl $4000, %ecx
    je .Ldo_pf
    cmpl $1000, %ecx
    jne .Lno_pf
.Ldo_pf:
    movl (%esi), %edx             /* 2-byte 8B 16: #PF when ecx==4000 or 1000 (invariant %esi) */
    xorl %edx, -4(%ebp)
.Lno_pf:
    decl %ecx
    jnz .Lstk_loop

    movl -4(%ebp), %eax
    movl %eax, 0x00030150
    movl -8(%ebp), %eax
    movl %eax, 0x00030154
    movl -12(%ebp), %eax
    movl %eax, 0x00030158
    movl -16(%ebp), %eax
    movl %eax, 0x0003015C
    movl %ebp, %esp
    popl %ebp
    ret

.balign 16
compat_test_x87_parity_stk:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    /* Seed f64 values a=1.25, acc=0.5 at 0x00030500..0x00030510 */
    movl $0x00000000, 0x00030500
    movl $0x3FF40000, 0x00030504
    movl $0x00000000, 0x00030508
    movl $0x3FE00000, 0x0003050C
    movl $0x00030500, %esi
    fninit
    /* Non-resident Tier-1 x87 FILD m64 + FCHS + FADDP + FPREM1 check under WOW64 compat (exact oleaut32!VarNumFromParseNum sequence) */
    movl $125, -24(%ebp)
    movl $0, -20(%ebp)
    movl $0, -16(%ebp)
    movl $0, -12(%ebp)
    fildll -24(%ebp)
    fildll -16(%ebp)
    fchs
    faddp %st(0), %st(1)
    fstpl 0x00030164            /* 125.0 = 0x405F400000000000 */
    fildll -16(%ebp)
    fstpl 0x0003016C            /* 0.0 = 0x0000000000000000 */

    fldl 0(%esi)
    fldl 8(%esi)
    fprem1
    fstpl 8(%esi)
    fstp %st(0)

    fldl 0(%esi)
    faddl 8(%esi)
    fstpl 8(%esi)
    movl $0x01020304, -4(%ebp)
    movl $0x11223344, -8(%ebp)
    movl $256, %ecx
.Lx87_loop:
    addl %ecx, -4(%ebp)
    xorl $0x00001357, -8(%ebp)

    /* Narrow addb + jp (uses S5 inside alu_flags / emit_parity; must not clobber promoted -4/-8(%ebp)!) */
    movl %ecx, %ebx
    addb $0x3D, %bl
    jp .Lx87_next
    addl $0x11, -4(%ebp)
    addl $0x22, -8(%ebp)
.Lx87_next:
    addl $0x07, -4(%ebp)
    decl %ecx
    jnz .Lx87_loop

    movl -4(%ebp), %eax
    xorl -8(%ebp), %eax
    xorl 0x00030508, %eax
    xorl 0x0003050C, %eax
    movl %eax, 0x00030160
    movl %ebp, %esp
    popl %ebp
    ret

.balign 16
compat_main:
    call compat_test_pair64
    call compat_test_stk4_t2_trap
    call compat_test_x87_parity_stk

    /* Heaven's Gate jump into 64-bit Ring-3 CS=0x33, followed immediately by jmpq *0xf8(%r15) */
    ljmp $0x0033, $gate64_stage1

.code64
.balign 16
gate64_stage1:
    /* Exact wow64cpu.dll+0x6009 failing sequence: 41 FF A7 F8 00 00 00 */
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

    /* Second pass: check full 64-bit sentinel in R15 across pair64 as well */
    movabsq $0x15151515ABCD1234, %r15
    pushq $0x0000002B
    pushq $0x00088000
    pushq $0x00003202
    pushq $0x00000023
    leaq compat_pass2(%rip), %rax
    pushq %rax
    iretq

.code32
.balign 16
compat_pass2:
    call compat_test_pair64
    ljmp $0x0033, $gate64_pass2

.code64
.balign 16
gate64_pass2:
    movq %r14, 0x00030240
    movq %r15, 0x00030248

    movl $0xCAFE6432, %eax
    outl %eax, $0xF4
.Ldone_halt:
    jmp .Ldone_halt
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

    /* 64-bit GDT matching WOW64 selectors: 0x08 R0 code64, 0x10 R0 data, 0x23 R3 compat32, 0x2B R3 data, 0x33 R3 code64, 0x38 TSS64 */
    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA); /* 0x08 R0 64-bit code */
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC); /* 0x10 R0 data */
    gdt[3] = 0;
    gdt[4] = make_desc(0, 0xFFFFFu, 0xFA, 0xC); /* 0x20 (+3=0x23) R3 32-bit compat code */
    gdt[5] = make_desc(0, 0xFFFFFu, 0xF2, 0xC); /* 0x28 (+3=0x2B) R3 data/stack */
    gdt[6] = make_desc(0, 0xFFFFFu, 0xFA, 0xA); /* 0x30 (+3=0x33) R3 64-bit code */
    gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0); /* 0x38 TSS64 low */
    gdt[8] = 0;                                        /* 0x38 TSS64 high */

    /* 4-level paging: PML4 0x20000 -> PDPT 0x21000 -> PD 0x22000 -> PT 0x23000 (0..2MB, unmap 0x90000) */
    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    w64(ram, 0x00022000u, 0x00023007ULL);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x90u) continue;
        w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
    }

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11); /* LME | LMA | NXE */
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
    st.tr = 0x38;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.sel[1] = 0x08;
    st.cpl = 0;
    st.compat = 0;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 1;
    st.gpr[4] = 0x00018000ULL;

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE6432u) {
        fprintf(stderr, "FAIL run rr=%d exit=0x%x bad_cr2=0x%llx bad_rip=0x%llx err=%s\n",
                rr, h.exit_val,
                (unsigned long long)r64(ram, 0x000301F0u),
                (unsigned long long)r64(ram, 0x000301F8u),
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    static const uint64_t expected_regs[8] = {
        0x08080808CAFEBABEULL,
        0x09090909DEADBEEFULL,
        0x10101010AAAABBBBULL,
        0x11111111CCCCDDDDULL,
        0x1212121200288000ULL,
        0x131313130009FDA0ULL,
        0xFFFFFFFFFFFFFFFFULL,
        0x0000000000050000ULL,
    };
    for (int i = 0; i < 8; i++) {
        uint64_t got = r64(ram, 0x00030200u + (uint32_t)i * 8u);
        if (got != expected_regs[i]) {
            fprintf(stderr, "FAIL R%d clobbered! expected=0x%016llx got=0x%016llx\n",
                    8 + i, (unsigned long long)expected_regs[i], (unsigned long long)got);
            return 2;
        }
    }
    uint64_t got_r14_p2 = r64(ram, 0x00030240u);
    uint64_t got_r15_p2 = r64(ram, 0x00030248u);
    if (got_r14_p2 != 0xFFFFFFFFFFFFFFFFULL || got_r15_p2 != 0x15151515ABCD1234ULL) {
        fprintf(stderr, "FAIL pass2 R14/R15 clobbered! r14=0x%016llx r15=0x%016llx\n",
                (unsigned long long)got_r14_p2, (unsigned long long)got_r15_p2);
        return 2;
    }

    printf("RESULTS");
    for (uint32_t off = 0x00030100u; off <= 0x00030170u; off += 4)
        printf(" %08x", r32(ram, off));
    printf("\n");
    TrStats ts = tr_stats();
    tr_aot_flush();
    printf("AOT enabled=%llu loaded=%llu loaded_t2=%llu lookups=%llu hits_t1=%llu hits_t2=%llu misses=%llu rec_t1=%llu rec_t2=%llu reloc_fail=%llu\n",
           (unsigned long long)ts.aot_enabled, (unsigned long long)ts.aot_loaded,
           (unsigned long long)ts.aot_loaded_t2, (unsigned long long)ts.aot_lookups,
           (unsigned long long)ts.aot_hits_t1, (unsigned long long)ts.aot_hits_t2,
           (unsigned long long)ts.aot_misses, (unsigned long long)ts.aot_recorded_t1,
           (unsigned long long)ts.aot_recorded_t2, (unsigned long long)ts.aot_reloc_failures);
    return 0;
}
"""


def link_elf64_flat(base: int, obj_path: Path, out_path: Path) -> None:
    """Flatten a single ELF64 relocatable object to raw image loaded at `base`."""
    d = obj_path.read_bytes()
    assert d[:6] == b"\x7fELF\x02\x01", f"not ELF64 LE: {obj_path}"
    shoff, = struct.unpack_from("<Q", d, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 64 - 6)
    sh = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize) for i in range(shnum)]
    str_off = sh[shstrndx][4]
    names = [d[str_off + s[0]:d.index(b"\0", str_off + s[0])].decode() for s in sh]

    SHT_SYMTAB, SHT_RELA, SHT_NOBITS, SHF_ALLOC = 2, 4, 8, 2
    alloc_secs = [i for i, s in enumerate(sh) if s[2] & SHF_ALLOC]
    alloc_secs.sort(key=lambda i: (not names[i].startswith(".text"), i))

    at = base
    image = bytearray()
    addr = {}
    for i in alloc_secs:
        s = sh[i]
        align = max(s[7], 1)
        at = (at + align - 1) & ~(align - 1)
        image.extend(b"\0" * (at - base - len(image)))
        addr[i] = at
        image.extend(b"\0" * s[5] if s[1] == SHT_NOBITS else d[s[4]:s[4] + s[5]])
        at += s[5]

    sym_sec = next(s for s in sh if s[1] == SHT_SYMTAB)
    sym_str = sh[sym_sec[6]][4]
    syms = []
    for n in range(sym_sec[5] // 24):
        st_name, st_info, st_other, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", d, sym_sec[4] + n * 24)
        nm = d[sym_str + st_name:d.index(b"\0", sym_str + st_name)].decode()
        syms.append((nm, st_info, st_shndx, st_val))

    for s in sh:
        if s[1] != SHT_RELA or s[7] not in addr:
            continue
        target = s[7]
        for n in range(s[5] // 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", d, s[4] + n * 24)
            kind, sym_idx = r_info & 0xFFFFFFFF, r_info >> 32
            nm, st_info, st_shndx, st_val = syms[sym_idx]
            if st_shndx == 0xFFF1:
                sv = st_val
            elif st_shndx in addr:
                sv = addr[st_shndx] + st_val
            else:
                raise RuntimeError(f"unresolved symbol {nm} shndx={st_shndx}")
            place_at = addr[target] + r_off
            p = place_at - base
            if kind == 1:  # R_X86_64_64
                struct.pack_into("<Q", image, p, (sv + r_add) & 0xFFFFFFFFFFFFFFFF)
            elif kind in (2, 4):  # R_X86_64_PC32 / R_X86_64_PLT32
                struct.pack_into("<i", image, p, sv + r_add - place_at)
            elif kind == 10:  # R_X86_64_32
                struct.pack_into("<I", image, p, (sv + r_add) & 0xFFFFFFFF)
            elif kind == 11:  # R_X86_64_32S
                struct.pack_into("<i", image, p, sv + r_add)
            else:
                raise RuntimeError(f"unsupported ELF64 relocation kind={kind} sym={nm}")

    out_path.write_bytes(image)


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
        sys.exit('libEngine.a not found; run build.sh release or build-hybrid-engine first')
    lib_engine = max(existing, key=lambda p: p.stat().st_mtime)

    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'

    with tempfile.TemporaryDirectory(prefix='hvdbt-wow64-r8-r15-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        runner_c, exe, aot = work / 'runner.c', work / 'runner', work / 'wow64.aot'
        guest_s.write_text(GUEST_S)
        runner_c.write_text(RUNNER_C)

        subprocess.run(['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-c',
                        str(guest_s), '-o', str(guest_o)], check=True)
        link_elf64_flat(0x00100000, guest_o, guest_bin)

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

        ref, _, _ = run_mode(exe, guest_bin, 't1-precise', {
            'LC_HVDBT_NO_T2': '1',
            'LC_HVDBT_FAST_FLAGS': '0',
            'LC_HVDBT_NO_AOT': '1',
        })
        t1_p64, _, _ = run_mode(exe, guest_bin, 't1-pair64', {
            'LC_HVDBT_NO_T2': '1',
            'LC_HVDBT_NO_AOT': '1',
        })
        t2_eager, _, t2_err = run_mode(exe, guest_bin, 't2-eager', {
            'LC_HVDBT_T2_EAGER': '1',
            'LC_HVDBT_T2_STATS': '1',
            'LC_HVDBT_T2_LOG': '1',
            'LC_HVDBT_NO_AOT': '1',
        })
        aot_cold, aot_cold_out, _ = run_mode(exe, guest_bin, 'aot-cold', {
            'LC_HVDBT_T2_EAGER': '1',
            'LC_HVDBT_AOT_CACHE': str(aot),
        })
        aot_warm, aot_warm_out, _ = run_mode(exe, guest_bin, 'aot-warm', {
            'LC_HVDBT_T2_EAGER': '1',
            'LC_HVDBT_AOT_CACHE': str(aot),
        })

        for label, got in [('t1-pair64', t1_p64), ('t2-eager', t2_eager),
                           ('aot-cold', aot_cold), ('aot-warm', aot_warm)]:
            if got != ref:
                sys.stderr.write(f'FAIL [{label}] mismatch!\nref: {ref}\ngot: {got}\n')
                return 1

        summary_line = next((l for l in reversed(t2_err.splitlines()) if l.startswith('[hvdbt-t2-summary]')), t2_err)
        compiled = stat_val(summary_line, 'compiled')
        stk_promo = stat_val(summary_line, 'stk_promo')
        x87_loops = stat_val(summary_line, 'x87')
        aot_hit_t1 = stat_val(aot_warm_out, 'hits_t1')
        aot_reloc_fail = stat_val(aot_warm_out, 'reloc_fail')

        vals = ref.split()
        pf_cnt = int(vals[1 + 0x10 // 4], 16)
        shld_lo = int(vals[1 + 0x20 // 4], 16)
        shld_hi = int(vals[1 + 0x24 // 4], 16)
        add64_lo = int(vals[1 + 0x38 // 4], 16)
        add64_hi = int(vals[1 + 0x3C // 4], 16)
        sub64_lo = int(vals[1 + 0x40 // 4], 16)
        sub64_hi = int(vals[1 + 0x44 // 4], 16)
        fild125_lo = int(vals[1 + 0x64 // 4], 16)
        fild125_hi = int(vals[1 + 0x68 // 4], 16)
        fild0_lo = int(vals[1 + 0x6C // 4], 16)
        fild0_hi = int(vals[1 + 0x70 // 4], 16)

        # Verify exact arithmetic and telemetry assertions
        if fild125_lo != 0x00000000 or fild125_hi != 0x405F4000 or fild0_lo != 0 or fild0_hi != 0:
            sys.stderr.write(f'FAIL non-resident FILD m64 mismatch: 125=0x{fild125_hi:08x}{fild125_lo:08x} 0=0x{fild0_hi:08x}{fild0_lo:08x}\n')
            return 1
        if shld_lo != 0x00000002 or shld_hi != 0x2468ACF1:
            sys.stderr.write(f'FAIL shld+shl mismatch: lo=0x{shld_lo:08x} hi=0x{shld_hi:08x}\n')
            return 1
        if add64_lo != 0x20000110 or add64_hi != 0x12243649:
            sys.stderr.write(f'FAIL add+adc mismatch: lo=0x{add64_lo:08x} hi=0x{add64_hi:08x}\n')
            return 1
        if sub64_lo != 0xEFFFFFEE or sub64_hi != 0x0000001A:
            sys.stderr.write(f'FAIL sub+sbb mismatch: lo=0x{sub64_lo:08x} hi=0x{sub64_hi:08x}\n')
            return 1
        if pf_cnt != 2 or compiled < 2 or stk_promo < 1 or aot_hit_t1 <= 0 or aot_reloc_fail != 0:
            sys.stderr.write(f'FAIL telemetry assertion! pf={pf_cnt} compiled={compiled} stk_promo={stk_promo} hits_t1={aot_hit_t1} reloc_fail={aot_reloc_fail}\n{t2_err}\n{aot_warm_out}\n')
            return 1

        # Verify Tier-2 log in long-mode compat promoted >= 4 stack slots via Plan A borrowed GPRs
        stk_vals = [int(m.group(1)) for m in re.finditer(r'\bstk=(\d+)\(', t2_err)]
        if not stk_vals or max(stk_vals) < 4:
            sys.stderr.write(f'FAIL WOW64 compat Plan A stk slot count too low: {stk_vals}\n{t2_err}\n')
            return 1

        print(f'PASS [wow64-compat-r8-r15]: R8..R15 intact across T1 pair64, T2 stk={stk_vals} + #PF={pf_cnt}, compiled={compiled}, AOT hits_t1={aot_hit_t1}')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
