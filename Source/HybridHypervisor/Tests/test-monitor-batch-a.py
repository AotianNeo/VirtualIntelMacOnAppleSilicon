#!/usr/bin/env python3
"""Focused HVDBT Monitor + x87 + narrow SBB regression test suite (Batch A).

Verifies:
  1. H1: Clearing Accessed bit (X_A 1->0) via plain 64-bit store, LOCK AND (LSE),
         and LOCK CMPXCHG (CAS) invalidates PTE_X_MARK so re-executing the code
         page re-walks the guest PT and sets X_A back to 1 (tested under both
         standalone engine-run and QEMU LC_HVDBT=1 hybrid mode).
  2. M6: do_mov_seg() validates GDT descriptors when gdtr_limit != 0 (#GP on invalid
         selector) and skips descriptor validation in 64-bit model_kernel when
         gdtr_limit == 0.
  3. H3: do_xsave() checks CR4.OSXSAVE == 0 (#UD) BEFORE CR0.TS == 1 (#NM), does NOT
         trap #NM on CR0.EM == 1 (only CR0.TS == 1), and do_fx() defers x87_flush_d()
         until after the CR0.TS|EM check without losing pending fp_d state.
  4. L1: Narrow 8-bit (AL..R15B, AH/CH/DH/BH) and 16-bit (AX..R15W) `sbb r, r`
         preserves upper/adjacent bits and produces exact CF/PF/AF/ZF/SF/OF for
         both CF=0 and CF=1 across all flag-liveness patterns, without miscompiling
         distinct-register `sbb al, ah` / `sbb ah, al`.

Usage:
  python3 Source/HybridHypervisor/Tests/test-monitor-batch-a.py [--no-qemu] [--qemu PATH]
"""
import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HV_ROOT = os.path.abspath(os.path.join(HERE, ".."))
REPO_ROOT = os.path.abspath(os.path.join(HV_ROOT, "..", ".."))
X86_DIR = os.path.join(HERE, "x86")
COMPAT_DIR = os.path.join(X86_DIR, "compat")
ENGINE = os.path.join(HV_ROOT, ".build", "release", "engine-run")


def find_qemu(explicit):
    if explicit:
        return explicit
    env_q = os.environ.get("QEMU")
    if env_q and os.path.isfile(env_q) and os.access(env_q, os.X_OK):
        return env_q
    candidates = [
        os.path.join(REPO_ROOT, "Source", "Build", "QEMU-arm64", "qemu-system-x86_64"),
        *sorted(
            glob.glob(os.path.join(REPO_ROOT, "Source", "Build", "AppRuntime-*", "qemu-system-x86_64")),
            key=os.path.getmtime,
            reverse=True,
        ),
    ]
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


KSTUBS_S = r"""
.text
.macro ISR n, has_err
    .globl _isr\n
_isr\n:
    .if \has_err == 0
    pushq $0
    .endif
    pushq $\n
    jmp isr_common
.endm
ISR 6, 0
ISR 7, 0
ISR 13, 1
ISR 14, 1

isr_common:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, %rdi
    cld
    call _trap_dispatch
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $16, %rsp
    iretq

// Faultable probes: on exception, trap_dispatch redirects RIP to the paired _end label.
.globl _probe_mov_ds, _probe_mov_ds_end
_probe_mov_ds:
    movw %di, %ds
_probe_mov_ds_end:
    ret

.globl _probe_xsave, _probe_xsave_end
_probe_xsave:
    movl $7, %eax
    xorl %edx, %edx
    xsave64 (%rdi)
_probe_xsave_end:
    ret

.globl _probe_xrstor, _probe_xrstor_end
_probe_xrstor:
    movl $7, %eax
    xorl %edx, %edx
    xrstor64 (%rdi)
_probe_xrstor_end:
    ret

.globl _probe_fxsave, _probe_fxsave_end
_probe_fxsave:
    fxsave64 (%rdi)
_probe_fxsave_end:
    ret

// Narrow SBB probes: uint64_t fn(uint64_t init_val, uint64_t cf_in, uint64_t *flags_out)
.macro SBB_PROBE name, insn, reg_out
.p2align 4
.globl _\name
_\name:
    pushq %rbx
    pushq %r15
    movq %rdi, \reg_out
    cmpq $1, %rsi
    cmc
    \insn
    pushfq
    popq %r11
    movq %r11, (%rdx)
    movq \reg_out, %rax
    popq %r15
    popq %rbx
    ret
.endm

SBB_PROBE sbb_al_al,     "sbb %al, %al",     %rax
SBB_PROBE sbb_ah_ah,     "sbb %ah, %ah",     %rax
SBB_PROBE sbb_bl_bl,     "sbb %bl, %bl",     %rbx
SBB_PROBE sbb_bh_bh,     "sbb %bh, %bh",     %rbx
SBB_PROBE sbb_r15b_r15b, "sbb %r15b, %r15b", %r15
SBB_PROBE sbb_ax_ax,     "sbb %ax, %ax",     %rax
SBB_PROBE sbb_r15w_r15w, "sbb %r15w, %r15w", %r15
SBB_PROBE sbb_al_ah,     "sbb %ah, %al",     %rax
SBB_PROBE sbb_ah_al,     "sbb %al, %ah",     %rax

// Dead-flags variant (next insn clobbers all flags)
.p2align 4
.globl _sbb_ah_ah_dead
_sbb_ah_ah_dead:
    movq %rdi, %rax
    cmpq $1, %rsi
    cmc
    sbb %ah, %ah
    xorl %ecx, %ecx
    ret

// ZF-only live variant
.p2align 4
.globl _sbb_al_al_zf
_sbb_al_al_zf:
    movq %rdi, %rax
    cmpq $1, %rsi
    cmc
    sbb %al, %al
    sete %cl
    movzbl %cl, %ecx
    movq %rcx, (%rdx)
    ret

// Live CF-only variant (chained sbb)
.p2align 4
.globl _sbb_ax_ax_cf
_sbb_ax_ax_cf:
    movq %rdi, %rax
    cmpq $1, %rsi
    cmc
    sbb %ax, %ax
    setc %cl
    movzbl %cl, %ecx
    movq %rcx, (%rdx)
    ret
"""

KERNEL_C = r"""
#include <stdbool.h>
#include <stdint.h>

#define PHYSMAP 0xFFFF880000000000ULL
#define P       1ULL
#define W       2ULL
#define U       4ULL
#define X_A     0x20ULL
#define ADDR    0x000FFFFFFFFFF000ULL
#define CODE_VA 0x0000000005000000ULL

static inline void outb(uint16_t port, uint8_t v) { __asm__ __volatile__("outb %0, %1" : : "a"(v), "Nd"(port)); }
static inline void outl(uint16_t port, uint32_t v) { __asm__ __volatile__("outl %0, %1" : : "a"(v), "Nd"(port)); }
static void putc_(char c) { outb(0xE9, (uint8_t)c); }
static void puts_(const char *s) { while (*s) putc_(*s++); }
static void putu(uint64_t v) {
    char b[24]; int n = 0;
    do { b[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (n) putc_(b[--n]);
}
static void putx(uint64_t v) {
    char b[24]; int n = 0;
    do { b[n++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    while (n) putc_(b[--n]);
}
static void mem_zero(void *p, uint32_t n) {
    uint8_t *b = (uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) b[i] = 0;
}
static __attribute__((noreturn)) void kexit(uint32_t code) { for (;;) outl(0xF4, code); }

static uint64_t next_frame, ram_size;
static inline uint64_t *phys(uint64_t pa) { return (uint64_t *)(PHYSMAP + pa); }
static uint64_t frame_alloc(void) {
    uint64_t f = next_frame; next_frame += 4096;
    if (next_frame > ram_size) { puts_("OOM\n"); kexit(90); }
    mem_zero(phys(f), 4096);
    return f;
}
static uint64_t *pte_slot(uint64_t root, uint64_t va, bool create) {
    uint64_t table = root;
    for (int level = 3; level > 0; level--) {
        uint64_t *e = phys(table) + ((va >> (12 + 9 * level)) & 0x1ff);
        if (!(*e & P)) {
            if (!create) return 0;
            *e = frame_alloc() | P | W | U;
        }
        table = *e & ADDR;
    }
    return phys(table) + ((va >> 12) & 0x1ff);
}

static uint64_t gdt[8] __attribute__((aligned(16)));
typedef struct { uint16_t off0, sel; uint8_t ist, attr; uint16_t off1; uint32_t off2, r; } __attribute__((packed)) Gate;
static Gate idt[256] __attribute__((aligned(16)));
static uint64_t kernel_pml4[512] __attribute__((aligned(4096)));

extern char isr6[], isr7[], isr13[], isr14[];
extern char probe_mov_ds[], probe_mov_ds_end[];
extern char probe_xsave[], probe_xsave_end[];
extern char probe_xrstor[], probe_xrstor_end[];
extern char probe_fxsave[], probe_fxsave_end[];

extern uint64_t sbb_al_al(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_ah_ah(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_bl_bl(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_bh_bh(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_r15b_r15b(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_ax_ax(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_r15w_r15w(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_al_ah(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_ah_al(uint64_t init, uint64_t cf, uint64_t *fl);
extern uint64_t sbb_ah_ah_dead(uint64_t init, uint64_t cf);
extern uint64_t sbb_al_al_zf(uint64_t init, uint64_t cf, uint64_t *z_out);
extern uint64_t sbb_ax_ax_cf(uint64_t init, uint64_t cf, uint64_t *c_out);

typedef struct {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rdx, rcx, rbx, rax, vector, err, rip, cs, rflags, rsp, ss;
} Frame;

static volatile uint64_t g_trap_vec, g_trap_err, g_trap_rip, g_trap_cr2, g_resume_rip;

void trap_dispatch(Frame *f) {
    g_trap_vec = f->vector;
    g_trap_err = f->err;
    g_trap_rip = f->rip;
    if (f->vector == 14) __asm__ __volatile__("mov %%cr2, %0" : "=r"(g_trap_cr2));
    if (g_resume_rip) {
        f->rip = g_resume_rip;
        return;
    }
    puts_("UNEXPECTED TRAP vec="); putu(f->vector);
    puts_(" rip=0x"); putx(f->rip); puts_(" err=0x"); putx(f->err); puts_("\n");
    kexit(99);
}

static void set_gate(int v, void *h) {
    uint64_t a = (uint64_t)h;
    idt[v] = (Gate){(uint16_t)a, 8, 0, 0x8E, (uint16_t)(a >> 16), (uint32_t)(a >> 32), 0};
}

static inline uint64_t read_cr0(void) { uint64_t v; __asm__ __volatile__("mov %%cr0, %0" : "=r"(v)); return v; }
static inline void write_cr0(uint64_t v) { __asm__ __volatile__("mov %0, %%cr0" : : "r"(v) : "memory"); }
static inline uint64_t read_cr4(void) { uint64_t v; __asm__ __volatile__("mov %%cr4, %0" : "=r"(v)); return v; }
static inline void write_cr4(uint64_t v) { __asm__ __volatile__("mov %0, %%cr4" : : "r"(v) : "memory"); }

static void load_gdt(uint16_t limit, uint64_t base) {
    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) d = { limit, base };
    __asm__ __volatile__("lgdt %0" : : "m"(d));
}

static uint32_t test_h1_xa_clear(uint64_t root) {
    uint32_t fails = 0;
    uint64_t pa = frame_alloc();
    uint8_t *code = (uint8_t *)phys(pa);
    // mov eax, 0x13572468; ret
    code[0] = 0xB8; code[1] = 0x68; code[2] = 0x24; code[3] = 0x57; code[4] = 0x13; code[5] = 0xC3;

    volatile uint64_t *pte = pte_slot(root, CODE_VA, true);
    *pte = pa | P | W; // X_A initially 0
    __asm__ __volatile__("invlpg (%0)" : : "r"(CODE_VA) : "memory");

    uint32_t (*fn)(void) = (uint32_t (*)(void))CODE_VA;
    if (fn() != 0x13572468u) { puts_("FAIL H1 initial exec\n"); return 1; }
    if (!(*pte & X_A)) { puts_("FAIL H1 initial X_A not set\n"); fails++; }

    // Method 0: plain 64-bit store clearing X_A (1->0)
    *pte = *pte & ~X_A;
    if (*pte & X_A) { puts_("FAIL H1 plain clear failed\n"); fails++; }
    if (fn() != 0x13572468u || !(*pte & X_A)) {
        puts_("FAIL H1 plain store X_A 1->0 did not re-set X_A pte=0x"); putx(*pte); puts_("\n");
        fails++;
    }

    // Method 1: LOCK AND clearing X_A (1->0) (LSE atomic path)
    __asm__ __volatile__("lock andq %1, (%0)" : : "r"(pte), "r"(~X_A) : "memory");
    if (*pte & X_A) { puts_("FAIL H1 lock-and clear failed\n"); fails++; }
    if (fn() != 0x13572468u || !(*pte & X_A)) {
        puts_("FAIL H1 lock-and X_A 1->0 did not re-set X_A pte=0x"); putx(*pte); puts_("\n");
        fails++;
    }

    // Method 2: LOCK CMPXCHG clearing X_A (1->0) (CAS path)
    uint64_t old = *pte, want = old & ~X_A;
    __asm__ __volatile__("lock cmpxchgq %2, (%1)" : "+a"(old) : "r"(pte), "r"(want) : "memory");
    if (*pte & X_A) { puts_("FAIL H1 cmpxchg clear failed\n"); fails++; }
    if (fn() != 0x13572468u || !(*pte & X_A)) {
        puts_("FAIL H1 cmpxchg X_A 1->0 did not re-set X_A pte=0x"); putx(*pte); puts_("\n");
        fails++;
    }

    if (!fails) puts_("PASS H1 pte-x-mark-xa-clear\n");
    return fails;
}

static uint32_t test_m6_mov_seg_gdtr(void) {
    uint32_t fails = 0;
    // With valid GDT (gdtr_limit != 0), invalid selector 0x78 must raise #GP(0x78).
    g_trap_vec = 0; g_trap_err = 0; g_resume_rip = (uint64_t)probe_mov_ds_end;
    ((void (*)(uint16_t))probe_mov_ds)(0x78);
    g_resume_rip = 0;
    if (g_trap_vec != 13 || g_trap_err != 0x78) {
        puts_("FAIL M6 invalid sel with GDT vec="); putu(g_trap_vec);
        puts_(" err=0x"); putx(g_trap_err);
        puts_(" rip=0x"); putx(g_trap_rip);
        puts_(" cr2=0x"); putx(g_trap_cr2); puts_("\n");
        fails++;
    }

    // With gdtr_limit == 0 in 64-bit model_kernel, mov ds, 0x10 must not raise #GP.
    load_gdt(0, (uint64_t)gdt);
    g_trap_vec = 0; g_trap_err = 0; g_resume_rip = (uint64_t)probe_mov_ds_end;
    ((void (*)(uint16_t))probe_mov_ds)(0x10);
    g_resume_rip = 0;
    load_gdt((uint16_t)(sizeof gdt - 1), (uint64_t)gdt);
    if (g_trap_vec != 0) {
        puts_("FAIL M6 gdtr_limit=0 trapped vec="); putu(g_trap_vec);
        puts_(" err=0x"); putx(g_trap_err); puts_("\n");
        fails++;
    }

    if (!fails) puts_("PASS M6 mov-seg-gdtr-limit\n");
    return fails;
}

static uint8_t xsave_buf[1024] __attribute__((aligned(64)));

static uint32_t test_h3_xsave_fx(void) {
    uint32_t fails = 0;
    uint64_t cr0_orig = read_cr0();
    uint64_t cr4_orig = read_cr4();

    // Ensure OSFXSR (bit 9) and OSXSAVE (bit 18) enabled first to initialize valid XSAVE image.
    write_cr0(cr0_orig & ~0xCULL);
    write_cr4(cr4_orig | (1ULL << 9) | (1ULL << 18));
    mem_zero(xsave_buf, sizeof xsave_buf);
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_xsave_end;
    ((void (*)(void *))probe_xsave)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 0) {
        puts_("FAIL H3 baseline xsave trapped vec="); putu(g_trap_vec); puts_("\n");
        fails++;
    }

    // Case 1: CR4.OSXSAVE=0 AND CR0.EM=1 (TS=0) -> reaches do_xsave(), MUST raise #UD (6), NOT #NM (7)!
    write_cr4((cr4_orig | (1ULL << 9)) & ~(1ULL << 18));
    write_cr0((cr0_orig & ~0xCULL) | 4ULL);
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_xsave_end;
    ((void (*)(void *))probe_xsave)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 6) {
        puts_("FAIL H3 xsave OSXSAVE=0 EM=1 got vec="); putu(g_trap_vec); puts_(" want=6\n");
        fails++;
    }
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_xrstor_end;
    ((void (*)(void *))probe_xrstor)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 6) {
        puts_("FAIL H3 xrstor OSXSAVE=0 EM=1 got vec="); putu(g_trap_vec); puts_(" want=6\n");
        fails++;
    }

    // Case 2: CR4.OSXSAVE=1, CR0.EM=1, CR0.TS=0 -> XSAVE & XRSTOR MUST succeed (no #NM)!
    write_cr4(cr4_orig | (1ULL << 9) | (1ULL << 18));
    write_cr0((cr0_orig & ~0xCULL) | 4ULL);
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_xsave_end;
    ((void (*)(void *))probe_xsave)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 0) {
        puts_("FAIL H3 xsave EM=1 TS=0 trapped vec="); putu(g_trap_vec); puts_("\n");
        fails++;
    }
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_xrstor_end;
    ((void (*)(void *))probe_xrstor)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 0) {
        puts_("FAIL H3 xrstor EM=1 TS=0 trapped vec="); putu(g_trap_vec); puts_("\n");
        fails++;
    }

    // Case 3: CR4.OSXSAVE=1, CR0.TS=1 -> XSAVE & XRSTOR MUST raise #NM (7)!
    write_cr0((cr0_orig & ~0xCULL) | 8ULL);
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_xsave_end;
    ((void (*)(void *))probe_xsave)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 7) {
        puts_("FAIL H3 xsave OSXSAVE=1 TS=1 got vec="); putu(g_trap_vec); puts_(" want=7\n");
        fails++;
    }
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_xrstor_end;
    ((void (*)(void *))probe_xrstor)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 7) {
        puts_("FAIL H3 xrstor OSXSAVE=1 TS=1 got vec="); putu(g_trap_vec); puts_(" want=7\n");
        fails++;
    }

    // Case 4: do_fx() with CR0.TS=1 raises #NM without corrupting hot x87 state; CLTS + FXSAVE preserves ST(0)=5.0.
    write_cr0(cr0_orig & ~0xCULL);
    double two = 2.0, three = 3.0;
    __asm__ __volatile__("fninit\n fldl (%0)\n faddl (%1)\n" : : "r"(&two), "r"(&three) : "memory");
    write_cr0((cr0_orig & ~0xCULL) | 8ULL);
    g_trap_vec = 0; g_resume_rip = (uint64_t)probe_fxsave_end;
    ((void (*)(void *))probe_fxsave)(xsave_buf);
    g_resume_rip = 0;
    if (g_trap_vec != 7) {
        puts_("FAIL H3 fxsave TS=1 got vec="); putu(g_trap_vec); puts_(" want=7\n");
        fails++;
    }
    write_cr0(cr0_orig & ~0xCULL);
    mem_zero(xsave_buf, 512);
    ((void (*)(void *))probe_fxsave)(xsave_buf);
    uint64_t st0_mm = *(uint64_t *)(xsave_buf + 32);
    uint16_t st0_exp = *(uint16_t *)(xsave_buf + 40);
    // 5.0 = 1.25 * 2^2 -> mm = 0xA000000000000000, exp = 0x4001
    if (st0_mm != 0xA000000000000000ULL || st0_exp != 0x4001u) {
        puts_("FAIL H3 fxsave post-NM ST0 mm=0x"); putx(st0_mm);
        puts_(" exp=0x"); putx(st0_exp); puts_("\n");
        fails++;
    }

    write_cr0(cr0_orig);
    write_cr4(cr4_orig);
    if (!fails) puts_("PASS H3 xsave-fx-priority\n");
    return fails;
}

static uint32_t test_l1_narrow_sbb(void) {
    uint32_t fails = 0;
    const uint64_t init = 0x1122334455667788ULL;
    const uint64_t fmask = 0x8D5ULL; // OF(0x800)|SF(0x80)|ZF(0x40)|AF(0x10)|PF(0x04)|CF(0x01)
    // CF=0 -> res=0: ZF=1, PF=1 -> 0x44
    // CF=1 -> res=-1: SF=1, AF=1, PF=1, CF=1 -> 0x95
    const uint64_t want_fl[2] = {0x44ULL, 0x95ULL};

    typedef uint64_t (*sbb_fn)(uint64_t, uint64_t, uint64_t *);
    struct { const char *name; sbb_fn fn; uint64_t want0; uint64_t want1; } cases[] = {
        {"sbb_al_al",     sbb_al_al,     0x1122334455667700ULL, 0x11223344556677FFULL},
        {"sbb_ah_ah",     sbb_ah_ah,     0x1122334455660088ULL, 0x112233445566FF88ULL},
        {"sbb_bl_bl",     sbb_bl_bl,     0x1122334455667700ULL, 0x11223344556677FFULL},
        {"sbb_bh_bh",     sbb_bh_bh,     0x1122334455660088ULL, 0x112233445566FF88ULL},
        {"sbb_r15b_r15b", sbb_r15b_r15b, 0x1122334455667700ULL, 0x11223344556677FFULL},
        {"sbb_ax_ax",     sbb_ax_ax,     0x1122334455660000ULL, 0x112233445566FFFFULL},
        {"sbb_r15w_r15w", sbb_r15w_r15w, 0x1122334455660000ULL, 0x112233445566FFFFULL},
    };
    for (uint32_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (uint64_t cf = 0; cf <= 1; cf++) {
            uint64_t fl = 0;
            uint64_t got = cases[i].fn(init, cf, &fl);
            uint64_t want = cf ? cases[i].want1 : cases[i].want0;
            if (got != want || (fl & fmask) != want_fl[cf]) {
                puts_("FAIL L1 "); puts_(cases[i].name); puts_(" cf="); putu(cf);
                puts_(" got=0x"); putx(got); puts_(" want=0x"); putx(want);
                puts_(" fl=0x"); putx(fl & fmask); puts_(" want_fl=0x"); putx(want_fl[cf]); puts_("\n");
                fails++;
            }
        }
    }

    // Distinct high/low halves on same GPR must NOT be miscompiled as sbb r, r!
    // init: al=0x88, ah=0x77.
    // sbb al, ah: CF=0 -> 0x88 - 0x77 = 0x11; CF=1 -> 0x88 - 0x77 - 1 = 0x10.
    // sbb ah, al: CF=0 -> 0x77 - 0x88 = 0xEF (CF=1); CF=1 -> 0x77 - 0x88 - 1 = 0xEE (CF=1).
    uint64_t fl = 0;
    if (sbb_al_ah(init, 0, &fl) != 0x1122334455667711ULL) { puts_("FAIL L1 sbb_al_ah cf=0\n"); fails++; }
    if (sbb_al_ah(init, 1, &fl) != 0x1122334455667710ULL) { puts_("FAIL L1 sbb_al_ah cf=1\n"); fails++; }
    if (sbb_ah_al(init, 0, &fl) != 0x112233445566EF88ULL) { puts_("FAIL L1 sbb_ah_al cf=0\n"); fails++; }
    if (sbb_ah_al(init, 1, &fl) != 0x112233445566EE88ULL) { puts_("FAIL L1 sbb_ah_al cf=1\n"); fails++; }

    // Dead flags, ZF-only, and CF-only live variants.
    if (sbb_ah_ah_dead(init, 0) != 0x1122334455660088ULL || sbb_ah_ah_dead(init, 1) != 0x112233445566FF88ULL) {
        puts_("FAIL L1 sbb_ah_ah_dead\n"); fails++;
    }
    uint64_t z0 = 99, z1 = 99;
    if (sbb_al_al_zf(init, 0, &z0) != 0x1122334455667700ULL || z0 != 1 ||
        sbb_al_al_zf(init, 1, &z1) != 0x11223344556677FFULL || z1 != 0) {
        puts_("FAIL L1 sbb_al_al_zf\n"); fails++;
    }
    uint64_t c0 = 99, c1 = 99;
    if (sbb_ax_ax_cf(init, 0, &c0) != 0x1122334455660000ULL || c0 != 0 ||
        sbb_ax_ax_cf(init, 1, &c1) != 0x112233445566FFFFULL || c1 != 1) {
        puts_("FAIL L1 sbb_ax_ax_cf\n"); fails++;
    }

    if (!fails) puts_("PASS L1 narrow-sbb-rr\n");
    return fails;
}

static inline void do_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t out[4]) {
    __asm__ __volatile__("cpuid"
                         : "=a"(out[0]), "=b"(out[1]), "=c"(out[2]), "=d"(out[3])
                         : "a"(leaf), "c"(subleaf));
}

static void putx8(uint32_t v) {
    for (int i = 28; i >= 0; i -= 4)
        putc_("0123456789abcdef"[(v >> i) & 15u]);
}

static void print_cpuid_row(uint32_t leaf, uint32_t subleaf, const uint32_t r[4]) {
    puts_("CPUID "); putx8(leaf); putc_(':'); putx8(subleaf);
    for (int i = 0; i < 4; i++) { putc_(' '); putx8(r[i]); }
    putc_('\n');
}

static bool cpuid_eq4(const uint32_t a[4], const uint32_t b[4]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

static uint32_t test_cpuid_subleaf_cache(void) {
    uint32_t fails = 0;
    uint32_t ref0[4], ref1[4], ref80[4], ref81[4];
    do_cpuid(0x0u, 0u, ref0);
    do_cpuid(0x1u, 0u, ref1);
    do_cpuid(0x80000000u, 0u, ref80);
    do_cpuid(0x80000001u, 0u, ref81);

    // Chimera serves leaf zero inline after its first lookup. Exercise 512
    // repetitions so at least 1536 calls still reach the EL1 CPUID cache.
    for (uint32_t i = 0; i < 512u; i++) {
        uint32_t r[4];
        do_cpuid(0x0u, i * 7u + 1u, r);
        if (!cpuid_eq4(r, ref0)) { fails++; break; }
        do_cpuid(0x1u, i * 13u + 3u, r);
        if (!cpuid_eq4(r, ref1)) { fails++; break; }
        do_cpuid(0x80000000u, i * 17u + 5u, r);
        if (!cpuid_eq4(r, ref80)) { fails++; break; }
        do_cpuid(0x80000001u, i * 19u + 7u, r);
        if (!cpuid_eq4(r, ref81)) { fails++; break; }
    }

    print_cpuid_row(0x0u, 0u, ref0);
    print_cpuid_row(0x1u, 0u, ref1);
    print_cpuid_row(0x80000001u, 0u, ref81);

    // Subleaf leaves 0x4, 0x7, 0xB, 0xD: query twice (cold + cached) and verify exactness & distinct subleaves.
    static const struct { uint32_t leaf, count; } sub_leaves[] = {
        {0x4u, 5u},
        {0x7u, 4u},
        {0xBu, 3u},
        {0xDu, 4u},
    };
    uint32_t saved[4][5][4];
    for (uint32_t li = 0; li < 4u; li++) {
        uint32_t leaf = sub_leaves[li].leaf;
        uint32_t cnt = sub_leaves[li].count;
        for (uint32_t s = 0; s < cnt; s++) {
            uint32_t r0[4], r1[4];
            do_cpuid(leaf, s, r0);
            do_cpuid(leaf, s, r1);
            if (!cpuid_eq4(r0, r1)) {
                puts_("FAIL CPUID repeat mismatch leaf=0x"); putx(leaf); puts_(" sub="); putu(s); puts_("\n");
                fails++;
            }
            for (int k = 0; k < 4; k++) saved[li][s][k] = r0[k];
            print_cpuid_row(leaf, s, r0);
        }
    }

    if (ref0[0] >= 0xDu) {
        // Under QEMU (-cpu max), subleaves of 0x4, 0x7, 0xB, 0xD MUST NOT collapse to subleaf 0.
        if (cpuid_eq4(saved[0][0], saved[0][1]) || cpuid_eq4(saved[0][0], saved[0][2])) {
            puts_("FAIL CPUID leaf 0x4 subleaves collapsed\n");
            fails++;
        }
        if (cpuid_eq4(saved[1][0], saved[1][3])) {
            puts_("FAIL CPUID leaf 0x7 subleaves collapsed\n");
            fails++;
        }
        if (cpuid_eq4(saved[2][0], saved[2][1]) || (saved[2][1][2] & 0xFFu) != 1u) {
            puts_("FAIL CPUID leaf 0xB subleaves collapsed\n");
            fails++;
        }
        if (cpuid_eq4(saved[3][0], saved[3][1]) || cpuid_eq4(saved[3][0], saved[3][2])) {
            puts_("FAIL CPUID leaf 0xD subleaves collapsed\n");
            fails++;
        }
    }

    if (!fails) puts_("PASS CPUID subleaf-cache-norm\n");
    return fails;
}

void kmain(uint64_t ram) {
    ram_size = ram;
    next_frame = 32ULL << 20;

    gdt[1] = 0x00AF9A000000FFFFULL; // 0x08: 64-bit kernel code (engine-run)
    gdt[2] = 0x00CF92000000FFFFULL; // 0x10: kernel data
    gdt[3] = 0x00AF9A000000FFFFULL; // 0x18: 64-bit kernel code (mkqemu boot.s)
    load_gdt((uint16_t)(sizeof gdt - 1), (uint64_t)gdt);
    __asm__ __volatile__("mov %0, %%ds\n mov %0, %%es\n mov %0, %%ss" : : "r"(0x10));
    set_gate(6, isr6);
    set_gate(7, isr7);
    set_gate(13, isr13);
    set_gate(14, isr14);
    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) idtr = { sizeof idt - 1, (uint64_t)idt };
    __asm__ __volatile__("lidt %0" : : "m"(idtr));

    uint64_t boot_root;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(boot_root));
    uint64_t *bp = phys(boot_root & ADDR);
    for (int i = 0; i < 512; i++) kernel_pml4[i] = bp[i];

    uint64_t root = frame_alloc();
    uint64_t *r = phys(root);
    for (int i = 256; i < 512; i++) r[i] = kernel_pml4[i];
    __asm__ __volatile__("mov %0, %%cr3" : : "r"(root) : "memory");

    uint32_t fails = 0;
#ifndef CPUID_ONLY
    fails += test_h1_xa_clear(root);
    fails += test_m6_mov_seg_gdtr();
    fails += test_h3_xsave_fx();
    fails += test_l1_narrow_sbb();
#endif
    fails += test_cpuid_subleaf_cache();

    if (fails == 0)
        puts_("PASS ALL BATCH-A MONITOR/X87/INT CHECKS\n");
    else {
        puts_("FAIL BATCH-A TOTAL="); putu(fails); puts_("\n");
    }
    kexit(fails ? 1 : 0);
}
"""


def build_image(tmp: str, cpuid_only: bool = False) -> str:
    tag = "cpuid_only" if cpuid_only else "full"
    with open(os.path.join(tmp, "kstubs.s"), "w") as f:
        f.write(KSTUBS_S)
    with open(os.path.join(tmp, "kernel.c"), "w") as f:
        f.write(KERNEL_C)
    run = lambda cmd: subprocess.run(cmd, check=True)
    extra = ["-DCPUID_ONLY=1"] if cpuid_only else []
    run(["clang", "-target", "x86_64-apple-macos10.9", "-march=core2", "-O2",
         "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
         "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-static",
         "-mno-implicit-float", "-fno-vectorize", "-fno-slp-vectorize", *extra,
         "-c", os.path.join(tmp, "kernel.c"), "-o", os.path.join(tmp, f"kernel_{tag}.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9",
         "-c", os.path.join(X86_DIR, "kernel", "kentry.s"), "-o", os.path.join(tmp, "kentry.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9",
         "-c", os.path.join(tmp, "kstubs.s"), "-o", os.path.join(tmp, "kstubs.o")])
    img = os.path.join(tmp, f"monitor_batch_a_{tag}")
    run(["ld", "-arch", "x86_64", "-preload", "-e", "_kstart", "-no_uuid", "-pagezero_size", "0",
         "-segaddr", "__TEXT", "0xFFFF800000100000", "-segaddr", "__DATA", "0xFFFF800000800000",
         "-o", img, os.path.join(tmp, "kentry.o"), os.path.join(tmp, f"kernel_{tag}.o"), os.path.join(tmp, "kstubs.o")])
    return img


def parse_cpuid_rows(text: str) -> dict[str, str]:
    rows = {}
    for line in text.splitlines():
        m = re.match(r"^CPUID ([0-9a-f]{8}:[0-9a-f]{8}) ([0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{8})$", line.strip())
        if m:
            rows[m.group(1)] = m.group(2)
    return rows


def parse_tally_cpuid_counts(tally_text: str) -> tuple[int, int]:
    hc_cpuid = 0
    svc_cpuid = 0
    in_hc = False
    in_svc = False
    for line in tally_text.splitlines():
        s = line.strip()
        if s.startswith("count") and "host call" in s:
            in_hc = True
            in_svc = False
            continue
        if s.startswith("monitor calls by SVC_"):
            in_hc = False
            in_svc = True
            continue
        if s.startswith("time in the monitor") or s.startswith("=="):
            in_hc = False
            in_svc = False
            continue
        if in_hc:
            m = re.match(r"^(\d+)\s+[\d.]+\s+[\d.]+\s+(\d+)$", s)
            if m and int(m.group(2)) == 10:  # HC_CPUID = 10
                hc_cpuid = int(m.group(1))
        elif in_svc:
            m = re.match(r"^(\d+),\s+[\d.]+/s\s+(\d+)$", s)
            if m and int(m.group(2)) == 26:  # SVC_CPUID = 26
                svc_cpuid = int(m.group(1))
    return svc_cpuid, hc_cpuid


def run_qemu_case(qemu: str, rom_bin: str, ram_bin: str, con_path: str, hvdbt: bool, tally_path: str | None = None) -> str:
    env = os.environ.copy()
    if hvdbt:
        env["LC_HVDBT"] = "1"
        env["VAG_X87_MODE"] = "balanced"
        if tally_path:
            env["LC_HVDBT_TALLY"] = tally_path
    else:
        env.pop("LC_HVDBT", None)
        env.pop("LC_HVDBT_TALLY", None)
    cmd = [
        qemu, "-display", "none", "-no-user-config", "-nodefaults",
        # Match Chimera's HVDBT_ALDER_VERSION on both sides so leaf 1 is
        # compared verbatim, including the model and stepping.
        "-M", "pc", "-accel", "tcg,thread=multi", "-cpu", "max,vendor=GenuineIntel,family=6,model=151,stepping=2",
        "-smp", "1", "-m", "2G", "-bios", rom_bin,
        "-device", f"loader,file={ram_bin},addr=0x100000,force-raw=on",
        "-chardev", f"file,id=con,path={con_path}",
        "-device", "isa-debugcon,iobase=0xe9,chardev=con",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
    ]
    res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    out = open(con_path).read() if os.path.exists(con_path) else ""
    if res.returncode != 1 or "PASS ALL BATCH-A MONITOR/X87/INT CHECKS" not in out:
        tag = "QEMU hybrid" if hvdbt else "QEMU TCG"
        raise RuntimeError(f"{tag} failed (rc={res.returncode}):\n{out}\n{res.stderr}")
    if hvdbt and ("hvdbt: the engine takes over" not in res.stderr or "staying on TCG" in res.stderr):
        raise RuntimeError(f"QEMU hybrid did not activate HVDBT:\n{res.stderr}")
    return out


def run_qemu_hybrid(qemu: str, img: str, tcg_img: str, tmp: str) -> str:
    boot_o = os.path.join(tmp, "boot.o")
    boot_bin = os.path.join(tmp, "boot.bin")
    rom_bin = os.path.join(tmp, "rom.bin")
    ram_bin = os.path.join(tmp, "ram.bin")
    rom_tcg = os.path.join(tmp, "rom_tcg.bin")
    ram_tcg = os.path.join(tmp, "ram_tcg.bin")
    con_hyb = os.path.join(tmp, "hybrid.raw")
    con_tcg = os.path.join(tmp, "tcg.raw")
    tally_path = os.path.join(tmp, "hybrid.tally")
    subprocess.run(["clang", "-target", "i386-unknown-none-elf", "-c", os.path.join(COMPAT_DIR, "boot.s"), "-o", boot_o], check=True)
    subprocess.run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0xF0000", boot_bin, boot_o], check=True)
    subprocess.run([sys.executable, os.path.join(COMPAT_DIR, "mkqemu.py"), img, boot_bin, rom_bin, ram_bin, "0x80000000"], check=True)
    subprocess.run([sys.executable, os.path.join(COMPAT_DIR, "mkqemu.py"), tcg_img, boot_bin, rom_tcg, ram_tcg, "0x80000000"], check=True)

    out_hyb = run_qemu_case(qemu, rom_bin, ram_bin, con_hyb, hvdbt=True, tally_path=tally_path)
    out_tcg = run_qemu_case(qemu, rom_tcg, ram_tcg, con_tcg, hvdbt=False)

    rows_hyb = parse_cpuid_rows(out_hyb)
    rows_tcg = parse_cpuid_rows(out_tcg)
    if len(rows_hyb) < 19 or set(rows_hyb) != set(rows_tcg):
        raise RuntimeError(f"QEMU hybrid CPUID row set mismatch vs TCG: {len(rows_hyb)} vs {len(rows_tcg)}")
    diffs = []
    for k in sorted(rows_tcg):
        if rows_hyb[k] == rows_tcg[k]:
            continue
        t_words = [int(x, 16) for x in rows_tcg[k].split()]
        h_words = [int(x, 16) for x in rows_hyb[k].split()]
        if k == "00000000:00000000" and h_words[0] >= 0x16 and h_words[1:] == t_words[1:]:
            continue  # hvdbt_apply_cpuid_overrides raises basic max leaf to 0x16 for TSC/freq leaves
        if k == "00000007:00000000" and h_words[0] == t_words[0] and h_words[3] == t_words[3] and \
           (h_words[1] & ~t_words[1]) == 0 and (h_words[2] & ~t_words[2]) == 0 and h_words[1] != 0:
            continue  # HVDBT masks unsupported leaf-7 feature bits at realize time
        diffs.append((k, rows_tcg[k], rows_hyb[k]))
    if diffs:
        raise RuntimeError(f"QEMU hybrid CPUID mismatch vs TCG ({len(diffs)} diffs): {diffs[:10]}")

    if not os.path.exists(tally_path):
        raise RuntimeError(f"Missing tally file {tally_path}")
    svc_cpuid, hc_cpuid = parse_tally_cpuid_counts(open(tally_path).read())
    if svc_cpuid < 1536 or hc_cpuid == 0 or hc_cpuid > 40:
        raise RuntimeError(f"EL1 CPUID cache normalization check failed: SVC_CPUID={svc_cpuid} HC_CPUID={hc_cpuid} (expected SVC>=1536, 1<=HC<=40)")
    print(f"PASS CPUID EL1 cache hit proof: SVC_CPUID={svc_cpuid} HC_CPUID={hc_cpuid} ({100.0*(svc_cpuid-hc_cpuid)/svc_cpuid:.1f}% hit rate) + {len(rows_hyb)}/{len(rows_hyb)} subleaf rows match QEMU TCG")
    return out_hyb


def main() -> int:
    ap = argparse.ArgumentParser(description="Batch A Monitor + x87 + narrow SBB regression test")
    ap.add_argument("--no-qemu", action="store_true")
    ap.add_argument("--qemu", default=None)
    args = ap.parse_args()

    qemu = None if args.no_qemu else find_qemu(args.qemu)
    with tempfile.TemporaryDirectory(prefix="monitor-batch-a-") as tmp:
        img = build_image(tmp)
        for mode in ("accurate", "balanced"):
            env = os.environ.copy()
            env["ENGINE_TZCNT"] = "1"
            env["VAG_X87_MODE"] = mode
            env["ENGINE_ALARM"] = "60"
            res = subprocess.run([ENGINE, "--kernel", img], env=env, capture_output=True, text=True, timeout=60)
            if res.returncode != 0 or "PASS ALL BATCH-A MONITOR/X87/INT CHECKS" not in res.stdout:
                print(f"FAIL engine-run ({mode}) rc={res.returncode}:\n{res.stdout}\n{res.stderr}")
                return 1
            print(f"=== engine-run --kernel ({mode}) ===")
            print(res.stdout.strip())
        if qemu:
            tcg_img = build_image(tmp, cpuid_only=True)
            out = run_qemu_hybrid(qemu, img, tcg_img, tmp)
            print("=== QEMU LC_HVDBT=1 (hybrid balanced) ===")
            print(out.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
