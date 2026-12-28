#!/usr/bin/env python3
"""Regression test for deferred MMX register spills (FDEOPT_MMX_SPILL) under
LC_HVDBT_FAST_FLAGS=1 (precise_flags=false) and SMC PI_CODE data aborts.

Covers four real-world failure modes (including Vista/Win7 x86 pidgenx.dll
Montgomery bignum MMX loops):
  1. Case A (reg-reg MMX chain, e.g. movq %mm4, %mm1; psrlq $32, %mm1) under
     high-rate asynchronous IRQ delivery: without FDEOPT_MMX_SPILL under
     precise_flags=false, an IRQ landing at psrlq loses the unspilled d28 value
     and resumes with stale c->mm[1].
  2. Case B (#PF on movq %mm0, (%r15) before blind overwrite): captured %mm0
     in #PF handler must reflect the deferred result under both precise_flags=0
     and precise_flags=1.
  3. Case B (SMC write to a PI_CODE page via movq %mm0, (%rsi)): monitor.c
     must call rflags_sync_deferred() before re-translating the faulting store
     as single-step, otherwise the store writes stale c->mm[0].
  4. Case C (peeled MMX loop with per-iteration changing %mm0): #PF on iter 1
     must observe iter 1's %mm0 (not stale iter 0 or zero), and normal loop
     exit must spill final %mm0 in the epilogue.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

GUEST_S = r"""
.code64
.globl _guest_start
.globl _irq_handler
.globl _pf_handler

_guest_start:
    /* Output area at 0x00030000:
     * [0x00] = irq_count
     * [0x08] = case_a_mismatches (must be 0)
     * [0x10] = case_a_last_got
     * [0x18] = case_a_last_exp
     * [0x20] = case_b_pf_mm0       (must be 0x0002000400060008)
     * [0x28] = case_b_smc_written  (must be 0x2222444466668888)
     * [0x30] = case_c_peel_pf_mm0  (must be 0x00040008000C0010)
     * [0x38] = case_c_peel_exit    (must be 0x00040008000C0010)
     */
    movq $0x00030000, %r14
    xorq %rax, %rax
    movq %rax, 0x00(%r14)
    movq %rax, 0x08(%r14)
    movq %rax, 0x10(%r14)
    movq %rax, 0x18(%r14)
    movq %rax, 0x20(%r14)
    movq %rax, 0x28(%r14)
    movq %rax, 0x30(%r14)
    movq %rax, 0x38(%r14)

    /* --- Test 1: Case A (exact pidgenx 0x4f621b..0x4f621e) under async IRQ --- */
    sti
    movl $3000000, %ecx
    movl $1, %edx
    movabsq $0xDEADBEEF12345678, %r8
    movq %r8, 0x00(%rsp)
.p2align 4
1:
    movq %rdx, %rax
    shlq $32, %rax
    orq $0x12345678, %rax
    movq %rax, 0x08(%rsp)
    movq 0x00(%rsp), %mm1        /* poison mm1 = 0xDEADBEEF12345678 */
    movq 0x08(%rsp), %mm4        /* mm4 = (edx << 32) | 0x12345678 */
    movq %mm4, %mm1              /* Case A defer_mmx */
    psrlq $32, %mm1              /* IRQ landing here must trigger FDEOPT_MMX_SPILL */
    movd %mm1, %eax
    cmpl %edx, %eax
    je 2f
    incq 0x08(%r14)
    movq %rax, 0x10(%r14)
    movq %rdx, 0x18(%r14)
2:
    incl %edx
    decl %ecx
    jnz 1b
    cli
    emms

    /* --- Test 2: Case B #PF on movq %mm0, (%r15) before blind overwrite --- */
    movq $0x00200000, %r15       /* unmapped */
    leaq .Lafter_pf(%rip), %rax
    movq %rax, resume_rip(%rip)
    movabsq $0x0001000200030004, %rax
    movq %rax, (%rsp)
    movq (%rsp), %mm0
    paddw %mm0, %mm0             /* mm0 = 0x0002000400060008 */
    movq %mm0, (%r15)            /* #PF */
    movq (%rsp), %mm0
.Lafter_pf:
    movq captured_mm0(%rip), %rax
    movq %rax, 0x20(%r14)
    emms

    /* --- Test 3: Case B SMC on PI_CODE page (monitor.c:6642) --- */
    call _smc_target_fn          /* marks smc_page as PI_CODE */
    leaq _smc_write_slot(%rip), %rsi
    movabsq $0x1111222233334444, %rax
    movq %rax, (%rsp)
    movq (%rsp), %mm0
    paddw %mm0, %mm0             /* mm0 = 0x2222444466668888 */
    movq %mm0, (%rsi)            /* write to PI_CODE page -> SMC single-step */
    movq (%rsp), %mm0            /* blind overwrite enables Case B deferral */
    movq (%rsi), %rax
    movq %rax, 0x28(%r14)
    emms

    /* --- Test 4a: Case C peeled loop with changing per-iter %mm0 + #PF on iter 1 --- */
    leaq .Lafter_peel_pf(%rip), %rax
    movq %rax, resume_rip(%rip)
    movabsq $0x0001000200030004, %rax
    movq %rax, 0x10(%rsp)
    movabsq $0x0002000400060008, %rax
    movq %rax, 0x18(%rsp)
    leaq 0x10(%rsp), %rbx
    movl $0x001FFFF0, %esi       /* iter 0 writes 0x1FFFF0, iter 1 faults on 0x200000 */
    movl $3, %ebp
.p2align 4
5:
    movq (%rbx), %mm0
    paddw %mm0, %mm0             /* iter0=0x0002000400060008, iter1=0x00040008000C0010 */
    movq %mm0, (%rsi)
    addq $8, %rbx
    addq $0x10, %rsi
    decl %ebp
    jnz 5b
.Lafter_peel_pf:
    movq captured_mm0(%rip), %rax
    movq %rax, 0x30(%r14)
    emms

    /* --- Test 4b: Case C peeled loop normal exit into epilogue --- */
    leaq 0x10(%rsp), %rbx
    leaq 0x40(%rsp), %rsi
    movl $2, %ebp
.p2align 4
6:
    movq (%rbx), %mm0
    paddw %mm0, %mm0
    movq %mm0, (%rsi)
    addq $8, %rbx
    addq $8, %rsi
    decl %ebp
    jnz 6b
    movq %mm0, 0x38(%r14)
    emms

    movl $0, %eax
    outl %eax, $0xF4
9:  hlt
    jmp 9b

.p2align 12
_smc_target_fn:
    ret
.space 2048
_smc_write_slot:
    .quad 0
.space 2040

_irq_handler:
    pushq %rax
    movq $0x00030000, %rax
    incq 0x00(%rax)
    popq %rax
    iretq

_pf_handler:
    movq %mm0, captured_mm0(%rip)
    movq resume_rip(%rip), %rax
    movq %rax, 8(%rsp)
    addq $8, %rsp
    iretq

.data
resume_rip:   .quad 0
captured_mm0: .quad 0
"""

HARNESS_C = r"""
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "engine_api.h"

#define RAM_BYTES (4ULL << 20)
#define GPA_GDT   0x00010000ULL
#define GPA_IDT   0x00011000ULL
#define GPA_PML4  0x00020000ULL
#define GPA_PDPT  0x00021000ULL
#define GPA_PD    0x00022000ULL
#define GPA_OUT   0x00030000ULL
#define GPA_STACK 0x00040000ULL
#define GPA_CODE  0x00100000ULL

typedef struct {
    EngineHandle *engine;
    _Atomic int irq_pending;
    _Atomic int stop;
} Ctx;

static uint64_t cb_mmio_read(void *op, uint64_t g, unsigned s) { (void)op; (void)g; (void)s; return 0; }
static void cb_mmio_write(void *op, uint64_t g, unsigned s, uint64_t v) { (void)op; (void)g; (void)s; (void)v; }
static uint32_t cb_port_read(void *op, uint16_t p, unsigned s) { (void)op; (void)p; (void)s; return 0; }
static void cb_port_write(void *op, uint16_t p, unsigned s, uint32_t v) {
    (void)s; (void)v;
    if (p == 0xF4) {
        Ctx *c = (Ctx *)op;
        atomic_store(&c->stop, 1);
        engine_request_exit(c->engine);
    }
}
static bool cb_read_msr(void *op, uint32_t m, uint64_t *v) { (void)op; (void)m; *v = 0; return false; }
static bool cb_write_msr(void *op, uint32_t m, uint64_t v) { (void)op; (void)m; (void)v; return false; }
static void cb_cpuid(void *op, uint32_t l, uint32_t s, uint32_t o[4]) { (void)op; (void)l; (void)s; o[0]=o[1]=o[2]=o[3]=0; }
static int cb_ack_irq(void *op) {
    Ctx *c = (Ctx *)op;
    if (atomic_exchange(&c->irq_pending, 0)) {
        engine_set_irq_line(c->engine, false);
        return 0x40;
    }
    return -1;
}
static bool cb_has_irq(void *op) {
    Ctx *c = (Ctx *)op;
    return atomic_load(&c->irq_pending) != 0;
}
static bool cb_wait_irq(void *op, uint64_t dl) { (void)op; (void)dl; return false; }
static void cb_eoi(void *op, uint8_t v) { (void)op; (void)v; }
static void cb_icr(void *op, uint64_t icr) { (void)op; (void)icr; }

static void *irq_thread(void *arg) {
    Ctx *c = (Ctx *)arg;
    while (!atomic_load(&c->stop)) {
        usleep(20);
        if (atomic_load(&c->stop)) break;
        atomic_store(&c->irq_pending, 1);
        engine_set_irq_line(c->engine, true);
        engine_kick(c->engine);
    }
    return NULL;
}

static void set_idt64(uint8_t *idt, int vec, uint64_t handler, uint16_t sel) {
    uint64_t *e = (uint64_t *)(idt + vec * 16);
    e[0] = (handler & 0xFFFFULL) | ((uint64_t)sel << 16) | (0x8E00ULL << 32) | ((handler & 0xFFFF0000ULL) << 32);
    e[1] = handler >> 32;
}

int main(int argc, char **argv) {
    if (argc < 6) return 2;
    uint64_t entry_off = strtoull(argv[2], NULL, 0);
    uint64_t irq_off = strtoull(argv[3], NULL, 0);
    uint64_t pf_off = strtoull(argv[4], NULL, 0);
    bool precise = atoi(argv[5]) != 0;

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) return 3;
    uint8_t *ram = mmap(NULL, RAM_BYTES, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (ram == MAP_FAILED) return 4;
    size_t n = fread(ram + GPA_CODE, 1, 0x40000, fp);
    fclose(fp);
    if (!n) return 5;

    *(uint64_t *)(ram + GPA_PML4) = GPA_PDPT | 3ULL;
    *(uint64_t *)(ram + GPA_PDPT) = GPA_PD | 3ULL;
    *(uint64_t *)(ram + GPA_PD) = 0x83ULL;

    uint64_t *gdt = (uint64_t *)(ram + GPA_GDT);
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00CF92000000FFFFULL;
    set_idt64(ram + GPA_IDT, 14, GPA_CODE + pf_off, 0x08);
    set_idt64(ram + GPA_IDT, 0x40, GPA_CODE + irq_off, 0x08);

    Ctx ctx = {0};
    EngineConfig cfg = {
        .ram_bytes = RAM_BYTES,
        .ram_host = ram,
        .kernel_model = true,
        .precise_flags = precise,
        .tso = true,
        .tzcnt_lzcnt = true,
        .hybrid = true,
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
    st.rflags = 0x2ULL;
    st.cr0 = 0x80050033ULL;
    st.cr3 = GPA_PML4;
    st.cr4 = 0x00000620ULL;
    st.efer = 0xD01ULL;
    st.gdt_base = GPA_GDT; st.gdt_limit = 0x1F;
    st.idt_base = GPA_IDT; st.idt_limit = 0x4FF;
    st.sel[0] = 0x10; st.sel[1] = 0x08; st.sel[2] = 0x10; st.sel[3] = 0x10;
    st.mxcsr = 0x1F80;
    engine_set_state(eng, &st);

    pthread_t th;
    pthread_create(&th, NULL, irq_thread, &ctx);
    EngineRunResult res = engine_run(eng);
    atomic_store(&ctx.stop, 1);
    pthread_join(th, NULL);
    if (res != ENGINE_RUN_EXIT) {
        fprintf(stderr, "engine_run=%d err=%s\n", res, engine_error_text(eng));
        engine_destroy(eng);
        return 7;
    }
    const uint64_t *out = (const uint64_t *)(ram + GPA_OUT);
    uint64_t irqs = out[0];
    uint64_t case_a_err = out[1];
    uint64_t case_b_pf = out[4];
    uint64_t case_b_smc = out[5];
    uint64_t case_c_pf = out[6];
    uint64_t case_c_exit = out[7];
    printf("precise=%d irqs=%llu case_a_err=%llu (got=0x%llx exp=0x%llx) "
           "case_b_pf=0x%016llx case_b_smc=0x%016llx case_c_pf=0x%016llx case_c_exit=0x%016llx\n",
           precise, (unsigned long long)irqs, (unsigned long long)case_a_err,
           (unsigned long long)out[2], (unsigned long long)out[3],
           (unsigned long long)case_b_pf, (unsigned long long)case_b_smc,
           (unsigned long long)case_c_pf, (unsigned long long)case_c_exit);
    engine_destroy(eng);
    if (irqs < 20) {
        fprintf(stderr, "FAIL: insufficient async IRQs delivered (%llu < 20)\n", (unsigned long long)irqs);
        return 8;
    }
    if (case_a_err != 0 ||
        case_b_pf != 0x0002000400060008ULL ||
        case_b_smc != 0x2222444466668888ULL ||
        case_c_pf != 0x00040008000C0010ULL ||
        case_c_exit != 0x00040008000C0010ULL) {
        return 1;
    }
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

    with tempfile.TemporaryDirectory(prefix="hvdbt-mmx-fast-flags-") as td:
        w = Path(td)
        (w / "guest.s").write_text(GUEST_S)
        (w / "harness.c").write_text(HARNESS_C)
        subprocess.run(
            ["xcrun", "clang", "-target", "x86_64-apple-macos10.9", "-c", str(w / "guest.s"), "-o", str(w / "guest.o")],
            check=True,
        )
        subprocess.run(
            [
                "ld", "-arch", "x86_64", "-preload", "-e", "_guest_start", "-no_uuid", "-pagezero_size", "0",
                "-segaddr", "__TEXT", "0x00100000", "-segaddr", "__DATA", "0x00110000",
                "-o", str(w / "guest.elf"), str(w / "guest.o"),
            ],
            check=True,
        )
        syms = {}
        for line in subprocess.check_output(["nm", str(w / "guest.elf")], text=True).splitlines():
            parts = line.split()
            if len(parts) == 3:
                syms[parts[2]] = int(parts[0], 16)

        ot = subprocess.check_output(["otool", "-l", str(w / "guest.elf")], text=True)
        cur = {}
        segs = []
        for line in ot.splitlines():
            ls = line.strip()
            if ls.startswith("segname "):
                if cur:
                    segs.append(cur)
                cur = {"name": ls.split()[1]}
            elif ls.startswith("vmaddr "):
                cur["vmaddr"] = int(ls.split()[1], 16)
            elif ls.startswith("fileoff "):
                cur["fileoff"] = int(ls.split()[1])
            elif ls.startswith("filesize "):
                cur["filesize"] = int(ls.split()[1])
        if cur:
            segs.append(cur)
        raw = (w / "guest.elf").read_bytes()
        img = bytearray(0x20000)
        for s in segs:
            if s.get("vmaddr", 0) >= 0x100000 and s.get("filesize", 0) > 0:
                off = s["vmaddr"] - 0x100000
                img[off : off + s["filesize"]] = raw[s["fileoff"] : s["fileoff"] + s["filesize"]]
        (w / "guest.bin").write_bytes(bytes(img))

        exe = w / "test-mmx-fast-flags-deopt"
        subprocess.run(
            [
                "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
                "-target", "arm64-apple-macosx11.0",
                "-I", str(hv / "Sources/CEngine/include"),
                str(w / "harness.c"), str(lib_engine),
                "-lc++", "-lpthread",
                "-L", str(swift_libs), "-L/usr/lib/swift",
                "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
                "-Wl,-rpath,/usr/lib/swift",
                "-framework", "Foundation", "-framework", "Hypervisor",
                "-o", str(exe),
            ],
            check=True,
        )
        subprocess.run(
            ["codesign", "--force", "--sign", "-", "--entitlements", str(hv / "Engine.entitlements"), str(exe)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        matrix = [
            ("fast-flags/balanced", "0", {"VAG_X87_MODE": "balanced"}),
            ("fast-flags/accurate", "0", {"VAG_X87_MODE": "accurate"}),
            ("fast-flags/deopt-off", "0", {"VAG_FLAG_DEOPT": "0"}),
            ("precise-flags/balanced", "1", {"VAG_X87_MODE": "balanced"}),
        ]
        for label, prec, extra_env in matrix:
            env = {k: v for k, v in os.environ.items() if not k.startswith(("VAG_", "LC_HVDBT_"))}
            env.update(extra_env)
            proc = subprocess.run(
                [
                    str(exe),
                    str(w / "guest.bin"),
                    hex(syms["_guest_start"] - 0x100000),
                    hex(syms["_irq_handler"] - 0x100000),
                    hex(syms["_pf_handler"] - 0x100000),
                    prec,
                ],
                env=env,
                text=True,
                capture_output=True,
            )
            if proc.returncode != 0:
                print(f"FAIL [{label}]: rc={proc.returncode}")
                if proc.stdout:
                    print(proc.stdout.strip())
                if proc.stderr:
                    print(proc.stderr.strip())
                return 1
            print(f"PASS [{label}]: {proc.stdout.strip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
