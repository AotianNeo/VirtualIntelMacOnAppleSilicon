#!/usr/bin/env python3
"""Tier-1 precise fault boundaries for adjacent MOV, stack and carry pairs.

Run the same Ring-3 program with and without native peepholes. The Ring-0
handler records the trap frame and first result before skipping the pair.
"""
import os
import runpy
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HV = HERE.parent
LINK = runpy.run_path(str(HERE / "test-wow64-t2-borrow-gpr.py"))["link_elf64_flat"]

# name, setup, instruction one, expected faulting instruction, expected snapshot
# The first data page ends in dwords 0x12345678, 1. Page 0x90 is absent,
# 0x92 is read-only, 0x93 is absent. EBX names the word to observe on a store.
CASES32 = [
    ("load32", "movl $0x8fffc, %ebp", "movl (%ebp), %eax", "movl 4(%ebp), %edx",
     dict(ax=1)),
    ("indexed-store32", "movl $0x91ff4, %ebp; movl 0x8fffc, %ecx; movl $0x91ffc, %ebx",
     "movl %eax, 4(%ebp,%ecx,4)", "movl %edx, 8(%ebp,%ecx,4)",
     dict(cr2=0x92000, error=7, word=0x11223344)),
    ("push32", "movl $0x94004, %esp; movl $0x94000, %ebx", "pushl %eax", "pushl %edx",
     dict(cr2=0x93ffc, error=6, word=0x11223344, sp=0x94000)),
    ("pop32", "movl $0x8fffc, %esp", "popl %eax", "popl %edx",
     dict(ax=1, sp=0x90000)),
    ("pop-ret32", "movl $0x8fffc, %esp", "popl %eax", "retl $8",
     dict(ax=1, sp=0x90000)),
    ("add-adc", "movl $0x8fffc, %ebp; movl $-1, %eax", "addl (%ebp), %eax", "adcl 4(%ebp), %edx",
     dict(ax=0, carry=1)),
    ("sub-sbb", "movl $0x8fffc, %ebp; movl $0, %eax", "subl (%ebp), %eax", "sbbl 4(%ebp), %edx",
     dict(ax=0xffffffff, carry=1)),
    # A known same-page *original* address cannot justify a pair if the first
    # operation updates the base. The second address uses the updated EAX.
    ("add-base-alias", "movl $-0x6004, 0x96000; movl $0x96000, %eax",
     "addl (%eax), %eax", "adcl 4(%eax), %edx", dict(ax=0x8fffc, carry=1)),
]

CASES64 = [
    ("dynamic-load64", "movl $0x8fff8, 0x30000; movl 0x30000, %ebp",
     "movq (%rbp), %rax", "movq 8(%rbp), %rdx", dict(ax=0x112345678)),
    ("reverse-load64", "movl $0x94000, %ebp; movq $0x54321, (%rbp)",
     "movq (%rbp), %rax", "movq -8(%rbp), %rdx", dict(cr2=0x93ff8, ax=0x54321)),
    ("push64", "movl $0x94008, %esp; movl $0x94000, %ebx", "pushq %rax", "pushq %rdx",
     dict(cr2=0x93ff8, error=6, word=0x11223344, sp=0x94000)),
    ("pop64", "movl $0x8fff8, %esp", "popq %rax", "popq %rdx",
     dict(ax=0x112345678, sp=0x90000)),
    ("pop-ret64", "movl $0x8fff8, %esp", "popq %rax", "retq",
     dict(ax=0x112345678, sp=0x90000)),
]

GUEST = r"""
.code64
.globl _start
_start:
    leaq gdt_desc(%rip), %rax
    lgdt (%rax)
    leaq idt_desc(%rip), %rax
    lidt (%rax)
    movl $0x7f000, %esp
    movw $0x38, %ax
    ltr %ax
    movq $0x7f000, 0x12004
    leaq pf_handler(%rip), %rax
    movl $0x110e0, %edi
    movw %ax, (%rdi)
    movw $0x08, 2(%rdi)
    movb $0x8e, 5(%rdi)
    shrq $16, %rax
    movw %ax, 6(%rdi)
    movw $0x2b, %ax
    movw %ax, %ds
    movw %ax, %es
    pushq $0x2b
    pushq $0x88000
    pushq $0x3002
    pushq $0x23
    leaq start32(%rip), %rax
    pushq %rax
    iretq

pf_handler:
    movq %rax, 8(%rdi)
    movq %rdx, 16(%rdi)
    movq 8(%rsp), %rax
    movq %rax, 24(%rdi)
    movq %cr2, %rax
    movq %rax, 32(%rdi)
    movq 32(%rsp), %rax
    movq %rax, 40(%rdi)
    movq (%rsp), %rax
    movq %rax, 48(%rdi)
    movq 24(%rsp), %rax
    andl $1, %eax
    movl %eax, 56(%rdi)
    movl (%rbx), %eax
    movl %eax, 60(%rdi)
    movl 4(%rdi), %eax
    movq %rax, 8(%rsp)
    addq $8, %rsp
    iretq

gdt_desc:
    .word 71
    .quad 0x10000
idt_desc:
    .word 2047
    .quad 0x11000

.code32
start32:
"""


def guest_program():
    guest = GUEST
    for i, (_, setup, first, second, _) in enumerate(CASES32 + CASES64):
        if i == len(CASES32):
            guest += "    ljmp $0x33, $start64\n.code64\nstart64:\n"
        ptr = "%edi" if i < len(CASES32) else "%rdi"
        guest += f"""
    movl $0x88000, %esp
    movl ${0x31000 + i * 64}, %edi
    movl $.Lfault{i}, 0({ptr})
    movl $.Lresume{i}, 4({ptr})
    movl $0x11223344, %eax
    movl $0x55667788, %edx
    movl $0x8fffc, %ebx
    {setup}
    {first}
.Lfault{i}:
    {second}
    xorl %ecx, %ecx
.Lresume{i}:
"""
    return guest + "    movl $0x1234, %eax\n    outl %eax, $0xf4\n1:  jmp 1b\n"


RUNNER = r"""

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "engine_api.h"

#define RAM_BYTES (4ULL << 20)
typedef struct {
    EngineHandle *engine;
    uint32_t exit_val;
} Harness;

static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return ~0U; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xF4) {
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
int main(int argc, char **argv) {
    if (argc != 3) return 64;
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
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA);
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);
    gdt[3] = 0;
    gdt[4] = make_desc(0, 0xFFFFFu, 0xFA, 0xC);
    gdt[5] = make_desc(0, 0xFFFFFu, 0xF2, 0xC);
    gdt[6] = make_desc(0, 0xFFFFFu, 0xFA, 0xA);
    gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);
    gdt[8] = 0;

    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    w64(ram, 0x00022000u, 0x00023007ULL);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x90u || i == 0x93u) continue;
        w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | (i == 0x92u ? 5ULL : 7ULL));
    }

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
    st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
    st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
    st.tr = 0x38;
    st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
    st.sel[1] = 0x08;
    st.cpl = 0;
    st.compat = 0;
    st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 1;
    st.gpr[4] = 0x0007F000ULL;

    w64(ram, 0x8fff8, 0x112345678ULL);
    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || h.exit_val != 0x1234) {
        fprintf(stderr, "FAIL rr=%d exit=0x%x\n", rr, h.exit_val);
        return 1;
    }
    for (int i = 0; i < atoi(argv[2]); ++i) {
        uint32_t *p = (uint32_t *)(ram + 0x31000 + i * 64);
        printf("CASE");
        for (int j = 0; j < 16; j++) printf(" %08x", p[j]);
        printf("\n");
    }
    engine_destroy(h.engine);
    return 0;
}
"""


def check(exe, binary, mode, settings):
    env = {k: v for k, v in os.environ.items() if not k.startswith("LC_HVDBT")}
    env.update(LC_HVDBT_NO_T2="1", LC_HVDBT_NO_AOT="1", LC_HVDBT_FAST_FLAGS="1", **settings)
    cases = CASES32 + CASES64
    result = subprocess.run([str(exe), str(binary), str(len(cases))], env=env, timeout=30,
                            stdout=subprocess.PIPE, text=True, check=True)
    rows = [line.split()[1:] for line in result.stdout.splitlines() if line.startswith("CASE ")]
    if len(rows) != len(cases):
        raise SystemExit(f"FAIL {mode}: expected {len(cases)} snapshots, got {len(rows)}")
    failures = []
    for row, (name, _, _, _, want) in zip(rows, cases):
        words = [int(x, 16) for x in row]
        q = [lo | hi << 32 for lo, hi in zip(words[::2], words[1::2])]
        got = dict(ax=q[1], dx=q[2], rip=q[3], cr2=q[4], sp=q[5], error=q[6], carry=words[14], word=words[15])
        expected = dict(ax=0x11223344, dx=0x55667788, rip=words[0], cr2=0x90000, sp=0x88000, error=4)
        expected.update(want)
        for key, value in expected.items():
            if got[key] != value:
                failures.append(f"{name} {key}={got[key]:#x} expected={value:#x}")
    if failures:
        raise SystemExit(f"FAIL {mode}\n" + "\n".join(failures))
    print(f"PASS {mode}: {len(rows)} Tier-1 #PF frames")


def main():
    hv = HV
    repo = hv.parent
    lib_candidates = [
        hv / '.build/release/libEngine.a',
        repo / 'Build/HybridEngine/Package/.build/release/libEngine.a',
    ]
    existing = [p for p in lib_candidates if p.is_file()]
    if not existing:
        raise SystemExit('libEngine.a not found; run build.sh release first')
    lib_engine = max(existing, key=lambda p: p.stat().st_mtime)
    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'

    with tempfile.TemporaryDirectory(prefix='hvdbt-t1-pair-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        runner_c, exe = work / 'runner.c', work / 'runner'
        guest_s.write_text(guest_program())
        runner_c.write_text(RUNNER)
        subprocess.run(['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-c', str(guest_s), '-o', str(guest_o)], check=True)
        LINK(0x00100000, guest_o, guest_bin)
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

        check(exe, guest_bin, "scalar", {"LC_HVDBT_NO_NATIVE_PEEP": "1"})
        check(exe, guest_bin, "serial", {"LC_HVDBT_NO_PAR_TRANSLATE": "1"})
        check(exe, guest_bin, "default", {})


if __name__ == "__main__":
    main()
