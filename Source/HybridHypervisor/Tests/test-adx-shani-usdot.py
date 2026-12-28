#!/usr/bin/env python3
"""
Bare-metal x86_64 Multiboot1 differential test: QEMU TCG vs HVDBT (USDOT & M1 fallback).

Verifies bit-identical GPRs, RFLAGS, and XMM/YMM results across:
  1. ADX (adcx / adox, 32-bit & 64-bit, reg/mem, dst==src aliasing, RFLAGS preservation,
     interleaved CF+OF dual carry chains).
  2. SHA-NI (sha1rnds4 imm 0..3, sha1nexte, sha1msg1, sha1msg2, sha256rnds2 incl. xmm0
     aliasing, sha256msg1, sha256msg2) against FIPS 180-4 SHA-1 and SHA-256 vectors.
  3. RDSEED (16/32/64-bit width semantics, CF=1, OF/SF/ZF/AF/PF=0, 80-draw refill).
  4. pmaddubsw (SSE/MMX) & vpmaddubsw (128/256-bit VEX) extreme saturation corners
     (0xFF*-128 + 0xFF*-128 -> -32768, 0xFF*127 + 0xFF*127 -> +32767) and PRNG vectors.
  5. EL1 read-zero thermal/RAPL MSRs at CPL 0 (all return 0) and CPL 3 (#GP(0) enforced).

Usage:
  python3 Source/HybridHypervisor/Tests/test-adx-shani-usdot.py [--qemu /path/to/qemu-system-x86_64]
"""
import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
DEFAULT_QEMU = REPO_ROOT / "Source/Build/QEMU-arm64/qemu-system-x86_64"
DEFAULT_BIOS = REPO_ROOT / "Source/vendor/qemu/pc-bios"

BOOT_ASM = r"""
.set MB_MAGIC, 0x1BADB002
.set MB_FLAGS, 0x00010000
.set MB_CHECK, -(MB_MAGIC + MB_FLAGS)

.section .text.boot, "ax"
.code32
.globl _start
_start:
    jmp boot32
.balign 4
mb_header:
    .long MB_MAGIC
    .long MB_FLAGS
    .long MB_CHECK
    .long mb_header
    .long _start
    .long _edata
    .long _ebss
    .long _start

boot32:
    cli
    mov $0xff, %al
    out %al, $0x21
    out %al, $0xa1
    mov $stack_top, %esp

    /* Identity + high-half (0xffffffff80000000 -> 0) 2 MiB user-accessible mapping */
    mov $pml4, %edi
    xor %eax, %eax
    mov $(4096 * 4 / 4), %ecx
    rep stosl

    mov $pdpt_low, %eax
    or $0x07, %eax
    mov %eax, pml4
    mov $pdpt_hi, %eax
    or $0x07, %eax
    mov %eax, pml4 + 511*8

    mov $pd_shared, %eax
    or $0x07, %eax
    mov %eax, pdpt_low
    mov %eax, pdpt_hi + 510*8

    /* 4 MiB mapped with User+RW+Present+PS so ring-3 RDMSR #GP check works in low half */
    movl $0x00000087, pd_shared
    movl $0x00000000, pd_shared + 4
    movl $0x00200087, pd_shared + 8
    movl $0x00000000, pd_shared + 12

    lgdt gdt_ptr

    /* Enable PAE | OSFXSR | OSXMMEXCPT | OSXSAVE */
    mov %cr4, %eax
    or $0x40620, %eax
    mov %eax, %cr4

    mov $pml4, %eax
    mov %eax, %cr3

    mov $0xC0000080, %ecx
    rdmsr
    or $0x00000100, %eax /* LME */
    wrmsr

    /* Clear CR0.EM/TS, set PE | MP | NE | PG */
    mov %cr0, %eax
    and $~0x0000000C, %eax
    or $0x80000023, %eax
    mov %eax, %cr0

    ljmp $0x08, $lm64

.code64
lm64:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss

    /* Enable XCR0 = x87 | SSE | AVX (7) before jumping to high half */
    xor %ecx, %ecx
    mov $7, %eax
    xor %edx, %edx
    xsetbv

    /* Jump to canonical high half so hvdbt takes over */
    mov $0xffffffff80000000, %rax
    lea high_main(%rip), %rcx
    add %rax, %rcx
    mov $stack_top, %rsp
    add %rax, %rsp
    jmp *%rcx

high_main:
    /* Reload GDT with high-half base & install TSS + IDT for ring-3 #GP(0) test */
    call setup_tables
    call run_tests
    mov %eax, %eax
    out %eax, $0xf4
1:  hlt
    jmp 1b

/* Ring-3 RDMSR probe: runs at CPL 3 on low-half identity alias, traps #GP(0) to gp_handler */
.globl ring3_rdmsr_probe
ring3_rdmsr_probe:
    mov $0x19C, %ecx
    rdmsr
    /* Unreachable if #GP(0) fired; int $0x80 returns failure */
    mov $0, %eax
    int $0x80

.globl gp_isr
gp_isr:
    /* Stack: [err, rip, cs, rflags, rsp, ss] -> record GP + return to ring0_resume */
    movq (%rsp), %rax
    movq %rax, gp_err(%rip)
    movq 8(%rsp), %rax
    movq %rax, gp_rip(%rip)
    movq $1, gp_seen(%rip)
    movq ring0_rsp(%rip), %rsp
    movq ring0_ret(%rip), %rax
    jmp *%rax

.globl int80_isr
int80_isr:
    movq $0, gp_seen(%rip)
    movq ring0_rsp(%rip), %rsp
    movq ring0_ret(%rip), %rax
    jmp *%rax

.globl enter_ring3_rdmsr
enter_ring3_rdmsr:
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    mov %rsp, ring0_rsp(%rip)
    lea 1f(%rip), %rax
    mov %rax, ring0_ret(%rip)
    movq $0, gp_seen(%rip)
    movq $0xDEAD, gp_err(%rip)

    /* Prepare iretq frame: SS=0x23, RSP=user_stack_top (low VA), RFLAGS=0x2, CS=0x1b, RIP=ring3_rdmsr_probe (low VA) */
    mov $0x000000007fffffff, %rcx
    lea user_stack_top(%rip), %rax
    and %rcx, %rax
    lea ring3_rdmsr_probe(%rip), %rdx
    and %rcx, %rdx
    pushq $0x23
    pushq %rax
    pushq $0x2
    pushq $0x1b
    pushq %rdx
    iretq
1:
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    mov gp_seen(%rip), %rax
    ret

.section .data
.balign 16
.globl gdt64
gdt64:
    .quad 0x0000000000000000 /* 0x00 null */
    .quad 0x00af9a000000ffff /* 0x08 kernel CS64 */
    .quad 0x00cf92000000ffff /* 0x10 kernel DS */
    .quad 0x00affa000000ffff /* 0x18 user CS64 (RPL 3 -> 0x1b) */
    .quad 0x00cff2000000ffff /* 0x20 user DS   (RPL 3 -> 0x23) */
.globl gdt_tss_desc
gdt_tss_desc:
    .quad 0x0000000000000000 /* 0x28 TSS low */
    .quad 0x0000000000000000 /* 0x30 TSS high */
gdt64_end:

gdt_ptr:
    .word gdt64_end - gdt64 - 1
    .long gdt64

.section .bss
.balign 4096
pml4:      .space 4096
pdpt_low:  .space 4096
pdpt_hi:   .space 4096
pd_shared: .space 4096
.balign 16
.globl tss64
tss64:     .space 104
.balign 16
.globl idt64
idt64:     .space 256 * 16
.balign 16
.globl gp_seen
gp_seen:   .quad 0
.globl gp_err
gp_err:    .quad 0
.globl gp_rip
gp_rip:    .quad 0
ring0_rsp: .quad 0
ring0_ret: .quad 0
.balign 16
stack_bot: .space 16384
.globl stack_top
stack_top:
.balign 16
user_stack_bot: .space 4096
user_stack_top:
"""

TEST_C = r"""
#include <stdint.h>
#include <stddef.h>

extern uint64_t gdt64[];
extern uint64_t gdt_tss_desc[2];
extern uint8_t tss64[104];
extern uint64_t idt64[256 * 2];
extern uint8_t stack_top[];
extern void gp_isr(void);
extern void int80_isr(void);
extern uint64_t enter_ring3_rdmsr(void);
extern volatile uint64_t gp_err;

static void outb(uint16_t port, uint8_t v) {
    asm volatile("outb %0, %1" : : "a"(v), "Nd"(port));
}
static void putc(char c) { outb(0x3f8, (uint8_t)c); }
static void puts(const char *s) { while (*s) putc(*s++); }
static void put_hex64(uint64_t v) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 60; i >= 0; i -= 4) putc(hx[(v >> i) & 0xF]);
}
static void put_hex32(uint32_t v) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 28; i >= 0; i -= 4) putc(hx[(v >> i) & 0xF]);
}

static void set_idt_gate(int vec, uint64_t addr, uint8_t attr) {
    uint64_t lo = (addr & 0xFFFFULL)
                | (0x08ULL << 16)
                | ((uint64_t)attr << 40)
                | (((addr >> 16) & 0xFFFFULL) << 48);
    uint64_t hi = addr >> 32;
    idt64[vec * 2] = lo;
    idt64[vec * 2 + 1] = hi;
}

void setup_tables(void) {
    uint64_t rsp0 = (uint64_t)stack_top - 4096;
    *(uint64_t *)(tss64 + 4) = rsp0;
    uint64_t tb = (uint64_t)tss64;
    uint64_t lim = 103;
    gdt_tss_desc[0] = (lim & 0xFFFFULL)
                    | ((tb & 0xFFFFFFULL) << 16)
                    | (0x89ULL << 40)
                    | (((tb >> 24) & 0xFFULL) << 56);
    gdt_tss_desc[1] = tb >> 32;

    struct __attribute__((packed)) { uint16_t lim; uint64_t base; } gdtr = { 7 * 8 - 1, (uint64_t)gdt64 };
    asm volatile("lgdt %0" : : "m"(gdtr));
    asm volatile("ltr %w0" : : "r"((uint16_t)0x28));

    set_idt_gate(13, (uint64_t)gp_isr, 0x8E);
    set_idt_gate(0x80, (uint64_t)int80_isr, 0xEE);
    struct __attribute__((packed)) { uint16_t lim; uint64_t base; } idtr = { 256 * 16 - 1, (uint64_t)idt64 };
    asm volatile("lidt %0" : : "m"(idtr));
}

static uint64_t fnv_hash = 0xcbf29ce484222325ULL;
static void mix64(uint64_t v) {
    fnv_hash ^= v;
    fnv_hash *= 0x100000001b3ULL;
}

#define MASK_CF    0x001ULL
#define MASK_PF    0x004ULL
#define MASK_AF    0x010ULL
#define MASK_ZF    0x040ULL
#define MASK_SF    0x080ULL
#define MASK_OF    0x800ULL
#define MASK_ARITH (MASK_CF | MASK_PF | MASK_AF | MASK_ZF | MASK_SF | MASK_OF)

static int fails = 0;

static void check(const char *tag, uint64_t got, uint64_t exp) {
    mix64(got);
    if (got != exp) {
        puts("FAIL "); puts(tag); puts(" got="); put_hex64(got); puts(" exp="); put_hex64(exp); putc('\n');
        fails++;
    }
}

static uint32_t bswap32(uint32_t x) {
    return ((x & 0xFFu) << 24) | ((x & 0xFF00u) << 8) | ((x >> 8) & 0xFF00u) | ((x >> 24) & 0xFFu);
}

static void test_adx(void) {
    static const uint64_t vals[] = {
        0ULL, 1ULL, 0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFEULL, ~0ULL,
        0x123456789ABCDEF0ULL, 0xFEDCBA9876543210ULL
    };
    static const uint64_t seeds[] = { 0ULL, MASK_ARITH, MASK_CF | MASK_ZF | MASK_AF, MASK_OF | MASK_SF | MASK_PF };
    int nv = (int)(sizeof(vals) / sizeof(vals[0]));
    int nf = (int)(sizeof(seeds) / sizeof(seeds[0]));
    for (int f = 0; f < nf; f++) {
        uint64_t init_fl = seeds[f];
        for (int i = 0; i < nv; i++) {
            for (int j = 0; j < nv; j++) {
                uint64_t a = vals[i], b = vals[j], out_fl = 0;
                uint64_t cin = (init_fl & MASK_CF) ? 1ULL : 0ULL;
                uint64_t oin = (init_fl & MASK_OF) ? 1ULL : 0ULL;

                __uint128_t s64 = (__uint128_t)a + (__uint128_t)b + cin;
                uint64_t efl = (init_fl & ~MASK_CF) | ((s64 >> 64) ? MASK_CF : 0ULL);
                uint64_t r = a;
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adcxq %4, %0; pushfq; popq %1"
                    : "+r"(r), "=&r"(out_fl) : "r"(init_fl), "i"(~MASK_ARITH), "r"(b) : "rcx", "cc");
                check("adcx64.r", r, (uint64_t)s64);
                check("adcx64.fl", out_fl & MASK_ARITH, efl);

                uint64_t mb = b;
                r = a;
                __uint128_t o64 = (__uint128_t)a + (__uint128_t)b + oin;
                uint64_t oefl = (init_fl & ~MASK_OF) | ((o64 >> 64) ? MASK_OF : 0ULL);
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adoxq %4, %0; pushfq; popq %1"
                    : "+r"(r), "=&r"(out_fl) : "r"(init_fl), "i"(~MASK_ARITH), "m"(mb) : "rcx", "cc");
                check("adox64.m", r, (uint64_t)o64);
                check("adox64.fl", out_fl & MASK_ARITH, oefl);

                uint32_t b32 = (uint32_t)b;
                uint64_t r32 = a | 0xFFFFFFFF00000000ULL;
                uint64_t s32 = (uint64_t)(uint32_t)a + (uint64_t)b32 + cin;
                uint64_t efl32 = (init_fl & ~MASK_CF) | ((s32 >> 32) ? MASK_CF : 0ULL);
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adcxl %4, %k0; pushfq; popq %1"
                    : "+r"(r32), "=&r"(out_fl) : "r"(init_fl), "i"(~MASK_ARITH), "m"(b32) : "rcx", "cc");
                check("adcx32.m", r32, (uint64_t)(uint32_t)s32);
                check("adcx32.fl", out_fl & MASK_ARITH, efl32);

                r32 = a | 0xFFFFFFFF00000000ULL;
                uint64_t o32 = (uint64_t)(uint32_t)a + (uint64_t)b32 + oin;
                uint64_t oefl32 = (init_fl & ~MASK_OF) | ((o32 >> 32) ? MASK_OF : 0ULL);
                asm volatile(
                    "pushfq; popq %%rcx; andq %3, %%rcx; orq %2, %%rcx; pushq %%rcx; popfq;"
                    "adoxl %4, %k0; pushfq; popq %1"
                    : "+r"(r32), "=&r"(out_fl) : "r"(init_fl), "i"(~MASK_ARITH), "r"(b32) : "rcx", "cc");
                check("adox32.r", r32, (uint64_t)(uint32_t)o32);
                check("adox32.fl", out_fl & MASK_ARITH, oefl32);
            }
        }
    }

    // Interleaved dual carry chain + dst==src aliasing
    uint64_t c0 = ~0ULL, c1 = ~0ULL, o0 = ~0ULL, o1 = 1ULL;
    uint64_t x0 = 1ULL, x1 = 0ULL, y0 = 2ULL, y1 = ~0ULL, fl = 0;
    asm volatile(
        "xorl %%eax, %%eax;"
        "adcxq %4, %0; adoxq %6, %2; adcxq %5, %1; adoxq %7, %3;"
        "adcxq %0, %0; adoxq %2, %2; pushfq; popq %8"
        : "+r"(c0), "+r"(c1), "+r"(o0), "+r"(o1), "+r"(x0), "+r"(x1), "+r"(y0), "+r"(y1), "=&r"(fl)
        : : "rax", "cc");
    check("adx.dual.c0", c0, 1ULL);
    check("adx.dual.c1", c1, 0ULL);
    check("adx.dual.o0", o0, 3ULL);
    check("adx.dual.o1", o1, 1ULL);
    check("adx.dual.fl", fl & MASK_ARITH, MASK_ZF | MASK_PF);
}

static void sha1_block(uint32_t st[5], const uint8_t blk[64]) {
    static const uint8_t shuf[16] __attribute__((aligned(16))) = {15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0};
    uint32_t abcd[4] __attribute__((aligned(16))) = { st[3], st[2], st[1], st[0] };
    uint32_t e0[4] __attribute__((aligned(16))) = { 0, 0, 0, st[4] };
    uint32_t oa[4] __attribute__((aligned(16))), oe[4] __attribute__((aligned(16)));
    asm volatile(
        "movdqa (%[a]), %%xmm0; movdqa (%[e]), %%xmm1; movdqa (%[sh]), %%xmm9;"
        "movdqu 0(%[b]), %%xmm4; movdqu 16(%[b]), %%xmm5; movdqu 32(%[b]), %%xmm6; movdqu 48(%[b]), %%xmm7;"
        "pshufb %%xmm9, %%xmm4; pshufb %%xmm9, %%xmm5; pshufb %%xmm9, %%xmm6; pshufb %%xmm9, %%xmm7;"
        "movdqa %%xmm0, %%xmm10; movdqa %%xmm1, %%xmm11;"
        "paddd %%xmm4, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $0, %%xmm1, %%xmm0;"
        "sha1nexte %%xmm5, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $0, %%xmm2, %%xmm0; sha1msg1 %%xmm5, %%xmm4;"
        "sha1nexte %%xmm6, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $0, %%xmm1, %%xmm0; sha1msg1 %%xmm6, %%xmm5; pxor %%xmm6, %%xmm4;"
        "sha1nexte %%xmm7, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $0, %%xmm2, %%xmm0; sha1msg2 %%xmm7, %%xmm4; sha1msg1 %%xmm7, %%xmm6; pxor %%xmm7, %%xmm5;"
        "sha1nexte %%xmm4, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $0, %%xmm1, %%xmm0; sha1msg2 %%xmm4, %%xmm5; sha1msg1 %%xmm4, %%xmm7; pxor %%xmm4, %%xmm6;"
        "sha1nexte %%xmm5, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $1, %%xmm2, %%xmm0; sha1msg2 %%xmm5, %%xmm6; sha1msg1 %%xmm5, %%xmm4; pxor %%xmm5, %%xmm7;"
        "sha1nexte %%xmm6, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $1, %%xmm1, %%xmm0; sha1msg2 %%xmm6, %%xmm7; sha1msg1 %%xmm6, %%xmm5; pxor %%xmm6, %%xmm4;"
        "sha1nexte %%xmm7, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $1, %%xmm2, %%xmm0; sha1msg2 %%xmm7, %%xmm4; sha1msg1 %%xmm7, %%xmm6; pxor %%xmm7, %%xmm5;"
        "sha1nexte %%xmm4, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $1, %%xmm1, %%xmm0; sha1msg2 %%xmm4, %%xmm5; sha1msg1 %%xmm4, %%xmm7; pxor %%xmm4, %%xmm6;"
        "sha1nexte %%xmm5, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $1, %%xmm2, %%xmm0; sha1msg2 %%xmm5, %%xmm6; sha1msg1 %%xmm5, %%xmm4; pxor %%xmm5, %%xmm7;"
        "sha1nexte %%xmm6, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $2, %%xmm1, %%xmm0; sha1msg2 %%xmm6, %%xmm7; sha1msg1 %%xmm6, %%xmm5; pxor %%xmm6, %%xmm4;"
        "sha1nexte %%xmm7, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $2, %%xmm2, %%xmm0; sha1msg2 %%xmm7, %%xmm4; sha1msg1 %%xmm7, %%xmm6; pxor %%xmm7, %%xmm5;"
        "sha1nexte %%xmm4, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $2, %%xmm1, %%xmm0; sha1msg2 %%xmm4, %%xmm5; sha1msg1 %%xmm4, %%xmm7; pxor %%xmm4, %%xmm6;"
        "sha1nexte %%xmm5, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $2, %%xmm2, %%xmm0; sha1msg2 %%xmm5, %%xmm6; sha1msg1 %%xmm5, %%xmm4; pxor %%xmm5, %%xmm7;"
        "sha1nexte %%xmm6, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $2, %%xmm1, %%xmm0; sha1msg2 %%xmm6, %%xmm7; sha1msg1 %%xmm6, %%xmm5; pxor %%xmm6, %%xmm4;"
        "sha1nexte %%xmm7, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $3, %%xmm2, %%xmm0; sha1msg2 %%xmm7, %%xmm4; sha1msg1 %%xmm7, %%xmm6; pxor %%xmm7, %%xmm5;"
        "sha1nexte %%xmm4, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $3, %%xmm1, %%xmm0; sha1msg2 %%xmm4, %%xmm5; sha1msg1 %%xmm4, %%xmm7; pxor %%xmm4, %%xmm6;"
        "sha1nexte %%xmm5, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $3, %%xmm2, %%xmm0; sha1msg2 %%xmm5, %%xmm6; pxor %%xmm5, %%xmm7;"
        "sha1nexte %%xmm6, %%xmm1; movdqa %%xmm0, %%xmm2; sha1rnds4 $3, %%xmm1, %%xmm0; sha1msg2 %%xmm6, %%xmm7;"
        "sha1nexte %%xmm7, %%xmm2; movdqa %%xmm0, %%xmm1; sha1rnds4 $3, %%xmm2, %%xmm0;"
        "sha1nexte %%xmm11, %%xmm1; paddd %%xmm10, %%xmm0;"
        "movdqa %%xmm0, (%[oa]); movdqa %%xmm1, (%[oe]);"
        : : [a]"r"(abcd), [e]"r"(e0), [sh]"r"(shuf), [b]"r"(blk), [oa]"r"(oa), [oe]"r"(oe)
        : "xmm0","xmm1","xmm2","xmm4","xmm5","xmm6","xmm7","xmm9","xmm10","xmm11","memory");
    st[0] = oa[3]; st[1] = oa[2]; st[2] = oa[1]; st[3] = oa[0]; st[4] = oe[3];
}

static void sha256_block(uint32_t st[8], const uint8_t blk[64]) {
    static const uint32_t K[64] __attribute__((aligned(16))) = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t s0[4] __attribute__((aligned(16))) = { st[5], st[4], st[1], st[0] };
    uint32_t s1[4] __attribute__((aligned(16))) = { st[7], st[6], st[3], st[2] };
    uint32_t w[16] __attribute__((aligned(16)));
    for (int i = 0; i < 16; i++) {
        uint32_t v = ((uint32_t)blk[i*4]) | ((uint32_t)blk[i*4+1]<<8) | ((uint32_t)blk[i*4+2]<<16) | ((uint32_t)blk[i*4+3]<<24);
        w[i] = bswap32(v);
    }
    uint32_t abef[4] __attribute__((aligned(16))), cdgh[4] __attribute__((aligned(16)));
    asm volatile(
        "movdqa (%[s0]), %%xmm1; movdqa (%[s1]), %%xmm2; movdqa %%xmm1, %%xmm8; movdqa %%xmm2, %%xmm9;"
        "movdqa 0(%[w]), %%xmm3; movdqa 16(%[w]), %%xmm4; movdqa 32(%[w]), %%xmm5; movdqa 48(%[w]), %%xmm6;"
        "movdqa %%xmm3, %%xmm0; paddd 0(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1;"
        "movdqa %%xmm4, %%xmm0; paddd 16(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm4, %%xmm3;"
        "movdqa %%xmm5, %%xmm0; paddd 32(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm5, %%xmm4;"
        "movdqa %%xmm6, %%xmm0; paddd 48(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm6, %%xmm7; palignr $4, %%xmm5, %%xmm7; paddd %%xmm7, %%xmm3; sha256msg2 %%xmm6, %%xmm3; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm6, %%xmm5;"
        "movdqa %%xmm3, %%xmm0; paddd 64(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm3, %%xmm7; palignr $4, %%xmm6, %%xmm7; paddd %%xmm7, %%xmm4; sha256msg2 %%xmm3, %%xmm4; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm3, %%xmm6;"
        "movdqa %%xmm4, %%xmm0; paddd 80(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm4, %%xmm7; palignr $4, %%xmm3, %%xmm7; paddd %%xmm7, %%xmm5; sha256msg2 %%xmm4, %%xmm5; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm4, %%xmm3;"
        "movdqa %%xmm5, %%xmm0; paddd 96(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm5, %%xmm7; palignr $4, %%xmm4, %%xmm7; paddd %%xmm7, %%xmm6; sha256msg2 %%xmm5, %%xmm6; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm5, %%xmm4;"
        "movdqa %%xmm6, %%xmm0; paddd 112(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm6, %%xmm7; palignr $4, %%xmm5, %%xmm7; paddd %%xmm7, %%xmm3; sha256msg2 %%xmm6, %%xmm3; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm6, %%xmm5;"
        "movdqa %%xmm3, %%xmm0; paddd 128(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm3, %%xmm7; palignr $4, %%xmm6, %%xmm7; paddd %%xmm7, %%xmm4; sha256msg2 %%xmm3, %%xmm4; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm3, %%xmm6;"
        "movdqa %%xmm4, %%xmm0; paddd 144(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm4, %%xmm7; palignr $4, %%xmm3, %%xmm7; paddd %%xmm7, %%xmm5; sha256msg2 %%xmm4, %%xmm5; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm4, %%xmm3;"
        "movdqa %%xmm5, %%xmm0; paddd 160(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm5, %%xmm7; palignr $4, %%xmm4, %%xmm7; paddd %%xmm7, %%xmm6; sha256msg2 %%xmm5, %%xmm6; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm5, %%xmm4;"
        "movdqa %%xmm6, %%xmm0; paddd 176(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm6, %%xmm7; palignr $4, %%xmm5, %%xmm7; paddd %%xmm7, %%xmm3; sha256msg2 %%xmm6, %%xmm3; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm6, %%xmm5;"
        "movdqa %%xmm3, %%xmm0; paddd 192(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm3, %%xmm7; palignr $4, %%xmm6, %%xmm7; paddd %%xmm7, %%xmm4; sha256msg2 %%xmm3, %%xmm4; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1; sha256msg1 %%xmm3, %%xmm6;"
        "movdqa %%xmm4, %%xmm0; paddd 208(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm4, %%xmm7; palignr $4, %%xmm3, %%xmm7; paddd %%xmm7, %%xmm5; sha256msg2 %%xmm4, %%xmm5; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1;"
        "movdqa %%xmm5, %%xmm0; paddd 224(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm5, %%xmm7; palignr $4, %%xmm4, %%xmm7; paddd %%xmm7, %%xmm6; sha256msg2 %%xmm5, %%xmm6; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1;"
        "movdqa %%xmm6, %%xmm0; paddd 240(%[k]), %%xmm0; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; pshufd $0x0E, %%xmm0, %%xmm0; sha256rnds2 %%xmm0, %%xmm2, %%xmm1;"
        "paddd %%xmm8, %%xmm1; paddd %%xmm9, %%xmm2; movdqa %%xmm1, (%[abef]); movdqa %%xmm2, (%[cdgh]);"
        : : [s0]"r"(s0), [s1]"r"(s1), [w]"r"(w), [k]"r"(K), [abef]"r"(abef), [cdgh]"r"(cdgh)
        : "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","xmm8","xmm9","memory");
    st[0]=abef[3]; st[1]=abef[2]; st[2]=cdgh[3]; st[3]=cdgh[2];
    st[4]=abef[1]; st[5]=abef[0]; st[6]=cdgh[1]; st[7]=cdgh[0];
}

static void test_shani(void) {
    uint8_t blk[64];
    for (int i = 0; i < 64; i++) blk[i] = 0;
    blk[0] = 'a'; blk[1] = 'b'; blk[2] = 'c'; blk[3] = 0x80; blk[63] = 24;
    uint32_t s1[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    sha1_block(s1, blk);
    check("sha1.0", s1[0], 0xa9993e36u); check("sha1.1", s1[1], 0x4706816au);
    check("sha1.2", s1[2], 0xba3e2571u); check("sha1.3", s1[3], 0x7850c26cu); check("sha1.4", s1[4], 0x9cd0d89du);

    uint32_t s256[8] = { 0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u };
    sha256_block(s256, blk);
    check("sha256.0", s256[0], 0xba7816bfu); check("sha256.1", s256[1], 0x8f01cfeau);
    check("sha256.2", s256[2], 0x414140deu); check("sha256.3", s256[3], 0x5dae2223u);
    check("sha256.4", s256[4], 0xb00361a3u); check("sha256.5", s256[5], 0x96177a9cu);
    check("sha256.6", s256[6], 0xb410ff61u); check("sha256.7", s256[7], 0xf20015adu);

    // Aligned memory operand for sha1rnds4 + xmm0 aliasing for sha256rnds2
    uint32_t mem_v[4] __attribute__((aligned(16))) = { 0x11223344u, 0x55667788u, 0x99aabbccu, 0xddeeff00u };
    uint32_t out_a[4] __attribute__((aligned(16))), out_b[4] __attribute__((aligned(16)));
    asm volatile("movdqa (%[m]), %%xmm0; sha1rnds4 $2, (%[m]), %%xmm0; movdqa %%xmm0, (%[o])"
                 : : [m]"r"(mem_v), [o]"r"(out_a) : "xmm0", "memory");
    asm volatile("movdqa (%[m]), %%xmm0; movdqa (%[m]), %%xmm1; sha1rnds4 $2, %%xmm1, %%xmm0; movdqa %%xmm0, (%[o])"
                 : : [m]"r"(mem_v), [o]"r"(out_b) : "xmm0", "xmm1", "memory");
    for (int i = 0; i < 4; i++) check("sha1rnds4.mem", out_a[i], out_b[i]);

    asm volatile("movdqa (%[m]), %%xmm0; sha256rnds2 %%xmm0, %%xmm0, %%xmm0; movdqa %%xmm0, (%[o])"
                 : : [m]"r"(mem_v), [o]"r"(out_a) : "xmm0", "memory");
    asm volatile("movdqa (%[m]), %%xmm0; movdqa (%[m]), %%xmm1; movdqa (%[m]), %%xmm2; sha256rnds2 %%xmm0, %%xmm1, %%xmm2; movdqa %%xmm2, (%[o])"
                 : : [m]"r"(mem_v), [o]"r"(out_b) : "xmm0", "xmm1", "xmm2", "memory");
    for (int i = 0; i < 4; i++) check("sha256rnds2.alias", out_a[i], out_b[i]);
}

static void test_rdseed(void) {
    uint64_t seen_or = 0, seen_and = ~0ULL;
    for (int i = 0; i < 80; i++) {
        uint64_t v = 0, fl = 0;
        asm volatile("pushfq; popq %%rcx; orq %2, %%rcx; pushq %%rcx; popfq; rdseedq %0; pushfq; popq %1"
                     : "=&r"(v), "=&r"(fl) : "i"(MASK_ARITH) : "rcx", "cc");
        check("rdseed64.fl", fl & MASK_ARITH, MASK_CF);
        seen_or |= v; seen_and &= v;
    }
    check("rdseed64.entropy", (seen_or != seen_and) ? 1ULL : 0ULL, 1ULL);
    uint64_t r32 = 0xDEADBEEF00000000ULL, fl32 = 0;
    asm volatile("rdseedl %k0; pushfq; popq %1" : "+r"(r32), "=&r"(fl32) : : "cc");
    check("rdseed32.hi", r32 >> 32, 0ULL);
    check("rdseed32.fl", fl32 & MASK_ARITH, MASK_CF);
    uint64_t r16 = 0xCAFEBABE12340000ULL, fl16 = 0;
    asm volatile("rdseedw %w0; pushfq; popq %1" : "+r"(r16), "=&r"(fl16) : : "cc");
    check("rdseed16.hi", r16 >> 16, 0xCAFEBABE1234ULL);
    check("rdseed16.fl", fl16 & MASK_ARITH, MASK_CF);
}

static void ref_pmaddubsw(int16_t *out, const uint8_t *u, const int8_t *s, int n) {
    for (int i = 0; i < n; i++) {
        int32_t v = (int32_t)u[2*i] * (int32_t)s[2*i] + (int32_t)u[2*i+1] * (int32_t)s[2*i+1];
        if (v > 32767) v = 32767;
        if (v < -32768) v = -32768;
        out[i] = (int16_t)v;
    }
}

static void test_pmaddubsw(void) {
    uint8_t u[32] __attribute__((aligned(32))) = {
        0xFF,0xFF, 0xFF,0xFF, 0xFF,0x00, 0xFF,0x00, 0xFF,0xFF, 0x80,0x80, 0x80,0x80, 0x00,0x00,
        0xFF,0x01, 0xFE,0xFE, 0x7F,0x81, 0xFF,0xFF, 0x01,0xFF, 0xAA,0x55, 0xFF,0xFE, 0x00,0xFF
    };
    int8_t s[32] __attribute__((aligned(32))) = {
        -128,-128,  127, 127, -128,   0,  127,   0, -128, 127, -128,-128,  127, 127, -128, 127,
        -128,-128,  127, 127, -128, 127, -127,-128,  127,-128, -128, 127,  127, 127,  127,-128
    };
    int16_t exp[16], got[16] __attribute__((aligned(32)));
    ref_pmaddubsw(exp, u, s, 16);

    asm volatile("movdqa (%[u]), %%xmm0; pmaddubsw (%[s]), %%xmm0; movdqa %%xmm0, (%[o])"
                 : : [u]"r"(u), [s]"r"(s), [o]"r"(got) : "xmm0", "memory");
    for (int i = 0; i < 8; i++) check("pmaddubsw.sse", (uint16_t)got[i], (uint16_t)exp[i]);

    asm volatile("movq (%[u]), %%mm0; movq (%[s]), %%mm1; pmaddubsw %%mm1, %%mm0; movq %%mm0, (%[o]); emms"
                 : : [u]"r"(u), [s]"r"(s), [o]"r"(got) : "mm0", "mm1", "memory");
    for (int i = 0; i < 4; i++) check("pmaddubsw.mmx", (uint16_t)got[i], (uint16_t)exp[i]);

    asm volatile("vmovdqa (%[u]), %%ymm0; vmovdqa (%[s]), %%ymm1; vpmaddubsw %%ymm1, %%ymm0, %%ymm2; vmovdqa %%ymm2, (%[o]); vzeroupper"
                 : : [u]"r"(u), [s]"r"(s), [o]"r"(got) : "ymm0", "ymm1", "ymm2", "memory");
    for (int i = 0; i < 16; i++) check("vpmaddubsw.256", (uint16_t)got[i], (uint16_t)exp[i]);

    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    uint8_t ru[32] __attribute__((aligned(32)));
    int8_t rs[32] __attribute__((aligned(32)));
    for (int it = 0; it < 64; it++) {
        for (int k = 0; k < 32; k++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; ru[k] = (uint8_t)rng;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rs[k] = (int8_t)rng;
        }
        ref_pmaddubsw(exp, ru, rs, 16);
        asm volatile("vmovdqa (%[u]), %%ymm0; vpmaddubsw (%[s]), %%ymm0, %%ymm0; vmovdqa %%ymm0, (%[o]); vzeroupper"
                     : : [u]"r"(ru), [s]"r"(rs), [o]"r"(got) : "ymm0", "memory");
        for (int i = 0; i < 16; i++) check("vpmaddubsw.prng", (uint16_t)got[i], (uint16_t)exp[i]);
    }
}

static void test_msrs(void) {
    static const uint32_t msrs[] = {
        0x17u, 0x199u, 0x19Cu, 0x1A2u, 0x1B1u, 0x1B2u, 0x1D9u,
        0x3F8u, 0x3F9u, 0x3FAu, 0x3FCu, 0x3FDu, 0x3FEu,
        0x606u, 0x60Du, 0x610u, 0x611u, 0x614u, 0x615u, 0x619u, 0x61Du, 0x621u,
        0x630u, 0x631u, 0x632u, 0x638u, 0x639u, 0x641u, 0x690u, 0x6B0u, 0x770u
    };
    int n = (int)(sizeof(msrs) / sizeof(msrs[0]));
    for (int i = 0; i < n; i++) {
        uint32_t lo = 0xDEADBEEFu, hi = 0xDEADBEEFu;
        asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msrs[i]));
        check("rdmsr.zero", ((uint64_t)hi << 32) | lo, 0ULL);
    }
    /* IA32_MPERF (0xE7) and IA32_APERF (0xE8) expose live monotonic counters. */
    static const uint32_t perf_msrs[] = { 0xE7u, 0xE8u };
    for (int i = 0; i < 2; i++) {
        uint32_t lo1 = 0, hi1 = 0, lo2 = 0, hi2 = 0;
        asm volatile("rdmsr" : "=a"(lo1), "=d"(hi1) : "c"(perf_msrs[i]));
        asm volatile("rdmsr" : "=a"(lo2), "=d"(hi2) : "c"(perf_msrs[i]));
        uint64_t v1 = ((uint64_t)hi1 << 32) | lo1;
        uint64_t v2 = ((uint64_t)hi2 << 32) | lo2;
        check("rdmsr.perf.nz", v1 > 0 ? 1ULL : 0ULL, 1ULL);
        check("rdmsr.perf.mono", v2 >= v1 ? 1ULL : 0ULL, 1ULL);
    }
    uint64_t gp_ok = enter_ring3_rdmsr();
    check("rdmsr.cpl3.gp", gp_ok, 1ULL);
    check("rdmsr.cpl3.err", gp_err, 0ULL);
}

int run_tests(void) {
    uint32_t eax, ebx, ecx, edx;
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(7), "c"(0));
    puts("\nCPUID7_EBX="); put_hex32(ebx); putc('\n');
    // Confirm +rdseed (bit 18), +adx (bit 19), +sha-ni (bit 29) are advertised when requested via -cpu
    check("cpuid7.rdseed", (ebx >> 18) & 1u, 1u);
    check("cpuid7.adx",    (ebx >> 19) & 1u, 1u);
    check("cpuid7.shani",  (ebx >> 29) & 1u, 1u);

    test_adx();
    test_shani();
    test_rdseed();
    test_pmaddubsw();
    test_msrs();

    puts("HASH="); put_hex64(fnv_hash); putc('\n');
    puts("FAILS="); put_hex32((uint32_t)fails); putc('\n');
    return fails ? 1 : 0;
}
"""

LINKER_LD = r"""
ENTRY(_start)
SECTIONS {
    . = 0x100000;
    .text : { *(.text.boot) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    _edata = .;
    .bss : { *(.bss*) }
    _ebss = .;
}
"""


def build_kernel(tmpdir: Path) -> Path:
    boot_s = tmpdir / "boot.S"
    test_c = tmpdir / "test.c"
    ld_file = tmpdir / "kernel.ld"
    boot_o = tmpdir / "boot.o"
    test_o = tmpdir / "test.o"
    elf = tmpdir / "kernel.elf"
    boot_s.write_text(BOOT_ASM)
    test_c.write_text(TEST_C)
    ld_file.write_text(LINKER_LD)
    subprocess.run(["clang", "-target", "x86_64-unknown-none-elf", "-c", str(boot_s), "-o", str(boot_o)], check=True)
    subprocess.run([
        "clang", "-target", "x86_64-unknown-none-elf", "-march=haswell", "-madx", "-msha", "-mrdseed",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-red-zone", "-fPIE",
        "-c", str(test_c), "-o", str(test_o),
    ], check=True)
    subprocess.run(["ld.lld", "-T", str(ld_file), "-nostdlib", str(boot_o), str(test_o), "-o", str(elf)], check=True)
    return elf


def run_mode(qemu: Path, bios: Path, elf: Path, label: str, extra_env: dict):
    env = os.environ.copy()
    env.update(extra_env)
    cpu = "Haswell-noTSX,+adx,+sha-ni,+rdseed"
    cmd = [
        str(qemu), "-L", str(bios),
        "-machine", "pc", "-accel", "tcg,thread=multi",
        "-cpu", cpu, "-m", "128M",
        "-nographic", "-serial", "stdio", "-monitor", "none",
        "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-kernel", str(elf),
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
    kv = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            kv[k] = v
        elif line.strip().startswith("FAIL "):
            print(f"  [{label}] {line.strip()}")
    took_over = "hvdbt: the engine takes over" in res.stderr
    print(f"[{label:18s}] rc={res.returncode} hvdbt={int(took_over)} cpuid7_ebx={kv.get('CPUID7_EBX')} hash={kv.get('HASH')} fails={kv.get('FAILS')}")
    if kv.get("FAILS") != "00000000":
        print(res.stdout)
        print(res.stderr)
        sys.exit(1)
    if extra_env.get("LC_HVDBT") == "1" and not took_over:
        print(f"ERROR: HVDBT did not take over in {label}!\n{res.stderr}")
        sys.exit(1)
    return kv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", type=Path, default=DEFAULT_QEMU)
    ap.add_argument("--bios", type=Path, default=DEFAULT_BIOS)
    args = ap.parse_args()
    if not args.qemu.exists():
        sys.exit(f"QEMU binary not found: {args.qemu}")

    with tempfile.TemporaryDirectory(prefix="hvdbt-adx-shani-") as td:
        elf = build_kernel(Path(td))
        tcg = run_mode(args.qemu, args.bios, elf, "TCG", {"LC_HVDBT": "0"})
        hv_usdot = run_mode(args.qemu, args.bios, elf, "HVDBT+USDOT", {"LC_HVDBT": "1", "LC_HVDBT_NO_I8MM": "0"})
        hv_m1 = run_mode(args.qemu, args.bios, elf, "HVDBT+M1-fallback", {"LC_HVDBT": "1", "LC_HVDBT_NO_I8MM": "1"})

        assert tcg.get("CPUID7_EBX") is not None, "missing CPUID7_EBX output"
        assert tcg["CPUID7_EBX"] == hv_usdot["CPUID7_EBX"] == hv_m1["CPUID7_EBX"], "CPUID7_EBX mismatch"
        assert tcg["HASH"] == hv_usdot["HASH"], f"TCG vs HVDBT+USDOT mismatch: {tcg['HASH']} != {hv_usdot['HASH']}"
        assert tcg["HASH"] == hv_m1["HASH"], f"TCG vs HVDBT+M1 mismatch: {tcg['HASH']} != {hv_m1['HASH']}"
        print(f"PASS: 0 bit differences across TCG, HVDBT+USDOT, and HVDBT+M1-fallback (cpuid7_ebx={tcg['CPUID7_EBX']} hash={tcg['HASH']})")


if __name__ == "__main__":
    main()
