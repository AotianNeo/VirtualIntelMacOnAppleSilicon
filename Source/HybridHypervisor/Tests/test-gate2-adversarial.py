#!/usr/bin/env python3
"""Check AOT epoch, x64 polymorphic calls with SMC, and Legacy32 stack aliasing against Tier-1."""
from __future__ import annotations

import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HYBRID = ROOT / "Source" / "HybridHypervisor"
LIB_ENGINE = HYBRID / ".build" / "release" / "libEngine.a"
if not LIB_ENGINE.is_file():
    LIB_ENGINE = ROOT / "Source" / "Build" / "HybridEngine" / "Package" / ".build" / "release" / "libEngine.a"
LD_LLD = os.environ.get("LLD") or "/opt/homebrew/bin/ld.lld"
LLVM_OBJCOPY = "/opt/homebrew/opt/llvm/bin/llvm-objcopy"
LLVM_OBJDUMP = "/opt/homebrew/opt/llvm/bin/llvm-objdump"

RUNNER_C = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "engine_api.h"

#define RAM_BYTES (16u * 1024u * 1024u)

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
static void w32(uint8_t *r, uint32_t a, uint32_t v) { memcpy(r + a, &v, 4); }
static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }
static uint64_t r64(const uint8_t *r, uint32_t a) { uint64_t v; memcpy(&v, r + a, 8); return v; }

int main(int argc, char **argv) {
    if (argc < 4) return 64;
    int is_leg32 = (strcmp(argv[1], "leg32") == 0);
    Harness h = {0};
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
    if (!h.engine) return 1;
    uint8_t *ram = (uint8_t *)engine_ram(h.engine);
    memset(ram, 0, RAM_BYTES);
    w32(ram, 0x00030000u, (uint32_t)atoi(argv[3]));

    FILE *f = fopen(argv[2], "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x00100000u, 1, 0x00080000u, f);
    fclose(f);
    if (nr == 0) return 3;

    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    EngineX86State st = {0};
    if (is_leg32) {
        gdt[0] = 0;
        gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xC);
        gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);
        gdt[3] = make_desc(0, 0xFFFFFu, 0xFA, 0xC);
        gdt[4] = make_desc(0, 0xFFFFFu, 0xF2, 0xC);
        gdt[5] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);
        w32(ram, 0x00020000u, 0x00021007u);
        for (uint32_t i = 0; i < 512; i++)
            w32(ram, 0x00021000u + i * 4, (i << 12) | 7u);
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
    } else {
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
            if (i == 0x90u || i == 0x91u) continue;
            w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
        }
        st.rip = 0x00100000ULL;
        st.rflags = 0x002;
        st.cr0 = 0x80010033ULL;
        st.cr3 = 0x00020000ULL;
        st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
        st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
        st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47u;
        st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FFu;
        st.tss_base = 0x00012000ULL; st.tss_limit = 0x67u;
        st.tr = 0x38;
        st.sel[0] = st.sel[2] = st.sel[3] = st.sel[4] = st.sel[5] = 0x10;
        st.sel[1] = 0x08;
        st.cpl = 0;
        st.mxcsr = 0x1F80; st.fcw = 0x037F; st.xcr0 = 7;
        st.gpr[4] = 0x0007F000ULL;
    }

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited) {
        fprintf(stderr, "ENGINE_FAIL rr=%d exited=%d exit=0x%x err=%s\n",
                rr, h.exited, h.exit_val, engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 2;
    }
    printf("EXIT=%08x PF_CNT=%u PF_CR2=%016llx PF_RIP=%016llx "
           "R0=%016llx R1=%016llx R2=%016llx "
           "Y1=%016llx%016llx%016llx%016llx Y8=%016llx%016llx%016llx%016llx\n",
           h.exit_val,
           r32(ram, 0x34020), (unsigned long long)r64(ram, 0x34028), (unsigned long long)r64(ram, 0x34040),
           (unsigned long long)r64(ram, 0x34100), (unsigned long long)r64(ram, 0x34108),
           (unsigned long long)r64(ram, 0x34110),
           (unsigned long long)r64(ram, 0x34098), (unsigned long long)r64(ram, 0x34090),
           (unsigned long long)r64(ram, 0x34088), (unsigned long long)r64(ram, 0x34080),
           (unsigned long long)r64(ram, 0x340B8), (unsigned long long)r64(ram, 0x340B0),
           (unsigned long long)r64(ram, 0x340A8), (unsigned long long)r64(ram, 0x340A0));
    engine_destroy(h.engine);
    return 0;
}
'''

POLY_SMC_S = r'''
.code64
.text
.globl _start
_start:
    movq $0x0007F000, 0x00012004
    movw $0x2B, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %fs; movw %ax, %gs
    pushq $0x2B; pushq $0x00088000; pushq $0x00003202; pushq $0x33
    leaq user_main(%rip), %rax; pushq %rax
    iretq

user_main:
    leaq fn3(%rip), %rax
    movq %rax, 0x35000; movq %rax, 0x35008; movq %rax, 0x35010; movq %rax, 0x35018
    movq %rax, 0x35020; movq %rax, 0x35028; movq %rax, 0x35030; movq %rax, 0x35038
    movq $2000, %rcx; movq $0x12345678, %rax
    call poly_loop
    movq %rax, 0x34100

    leaq fn0(%rip), %rax; movq %rax, 0x35000
    leaq fn1(%rip), %rax; movq %rax, 0x35008
    leaq fn2(%rip), %rax; movq %rax, 0x35010
    leaq fn3(%rip), %rax; movq %rax, 0x35018
    leaq fn4(%rip), %rax; movq %rax, 0x35020
    leaq fn5(%rip), %rax; movq %rax, 0x35028
    leaq fn6(%rip), %rax; movq %rax, 0x35030
    leaq fn7(%rip), %rax; movq %rax, 0x35038
    movq $2000, %rcx; movq $0x12345678, %rax
    call poly_loop
    movq %rax, 0x34108

    leaq fn3_imm(%rip), %rbx
    movl $0x00777777, (%rbx)
    movq $2000, %rcx; movq $0x12345678, %rax
    call poly_loop
    movq %rax, 0x34110

    movl $0xCAFE4A4A, %eax; outl %eax, $0xF4
1:  hlt; jmp 1b

.balign 16
poly_loop:
    movq $0x35000, %rsi
.Lp_head:
    movq %rcx, %rdx; andq $7, %rdx
    movq (%rsi,%rdx,8), %r8
    call *%r8
    xorq %rcx, %rax; decq %rcx; jnz .Lp_head; ret

.balign 4096
fn0: addq $0x111111, %rax; ret
fn1: addq $0x222222, %rax; ret
fn2: addq $0x333333, %rax; ret
fn3: .byte 0x48, 0x05
fn3_imm: .long 0x00444444
     ret
fn4: addq $0x555555, %rax; ret
fn5: addq $0x666666, %rax; ret
fn6: addq $0x777777, %rax; ret
fn7: addq $0x888888, %rax; ret
'''

LEG32_ALIAS_S = r'''
.code32
.text
.globl _start
_start:
    movl $0x00018000, %eax; movl %eax, 0x00012004
    movl $0x00000010, 0x00012008
    movw $0x0023, %ax; movw %ax, %ds; movw %ax, %es; movw %ax, %fs; movw %ax, %gs
    pushl $0x00000023; pushl $0x00088000; pushl $0x00003202; pushl $0x0000001B; pushl $user_main
    iretl

user_main:
    call test_stk_chk_ivfold
    movl %eax, 0x34100; movl %edi, 0x34108
    movl $0xCAFE4B4B, %eax; outl %eax, $0xF4
1:  hlt; jmp 1b

.balign 16
test_stk_chk_ivfold:
    pushl %ebp; movl %esp, %ebp; subl $0x464, %esp
    movl $0x11111111, -96(%ebp)
    movl $0x22222222, -64(%ebp)
    movl $0x33333333, -32(%ebp)
    movl $0x44444444, -4(%ebp)
    xorl %eax, %eax; xorl %edi, %edi; movl $64, %ecx
.L2_loop:
    addl $7, -4(%ebp)
    movl 0x404(%esp, %edi, 1), %edx
    addl %edx, %eax
    addl $32, %edi
    decl %ecx
    jnz .L2_loop
    addl -4(%ebp), %eax
    movl %ebp, %esp; popl %ebp; ret
'''


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> dict[str, int]:
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = secs[e_shstrndx][4]
    def sname(idx: int) -> str:
        p = shstr_off + idx
        return data[p : data.index(0, p)].decode()
    text_idx = next(i for i, s in enumerate(secs) if sname(s[0]) == ".text")
    text_off, text_sz = secs[text_idx][4], secs[text_idx][5]
    buf = bytearray(data[text_off : text_off + text_sz])
    symtab_idx = next(i for i, s in enumerate(secs) if s[1] == 2)
    sym_off, sym_sz, sym_entsz = secs[symtab_idx][4], secs[symtab_idx][5], secs[symtab_idx][9]
    strtab_off = secs[secs[symtab_idx][6]][4]
    syms = [struct.unpack_from("<IBBHQQ", data, sym_off + o) for o in range(0, sym_sz, sym_entsz)]
    sym_addrs = {}
    for sym in syms:
        p = strtab_off + sym[0]
        nm = data[p : data.index(0, p)].decode()
        if nm:
            sym_addrs[nm] = load_va + sym[4]
    for s in secs:
        if s[1] == 4 and s[7] == text_idx:
            r_off0, r_sz, r_entsz = s[4], s[5], s[9]
            for o in range(0, r_sz, r_entsz):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, r_off0 + o)
                r_sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                sym_val = load_va + syms[r_sym][4]
                if r_type == 1:
                    struct.pack_into("<Q", buf, r_off, (sym_val + r_add) & 0xFFFFFFFFFFFFFFFF)
                elif r_type in (2, 4):
                    struct.pack_into("<i", buf, r_off, (sym_val + r_add) - (load_va + r_off))
                elif r_type in (10, 11):
                    struct.pack_into("<I", buf, r_off, (sym_val + r_add) & 0xFFFFFFFF)
    out.write_bytes(buf)
    return sym_addrs


def main() -> int:
    failures: list[str] = []
    swift_libs = Path(subprocess.check_output(["xcrun", "-f", "swiftc"], text=True).strip()).resolve().parent.parent / "lib/swift/macosx"

    aot_h = (HYBRID / "Sources" / "CEngine" / "aot_cache.h").read_text()
    m = re.search(r"#define\s+AOT_EMITTER_EPOCH\s+(\d+)U", aot_h)
    expected_epoch = 38
    if not (m and int(m.group(1)) == expected_epoch):
        failures.append(f"epoch: expected AOT_EMITTER_EPOCH=={expected_epoch}U, got {m.group(1) if m else None}")
    else:
        print(f"PASS [epoch-{expected_epoch}]: AOT_EMITTER_EPOCH == {expected_epoch}U")

    with tempfile.TemporaryDirectory(prefix="gate2-adv-") as td:
        w = Path(td)
        rc, rexe = w / "r.c", w / "r"
        rc.write_text(RUNNER_C)
        subprocess.run([
            "xcrun", "clang", "-O2", "-target", "arm64-apple-macosx11.0",
            "-I", str(HYBRID / "Sources/CEngine/include"),
            str(rc), str(LIB_ENGINE), "-lc++", "-lpthread",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift", "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(rexe),
        ], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(HYBRID / "Engine.entitlements"), str(rexe)], check=True, capture_output=True)

        # 4A: T2 polymorphic OP_CALLI + SMC
        s4a, o4a, b4a = w / "4a.S", w / "4a.o", w / "4a.bin"
        s4a.write_text(POLY_SMC_S)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(s4a), "-o", str(o4a)], check=True)
        link_elf64_flat(0x100000, o4a, b4a)
        r4a1 = subprocess.run([str(rexe), "x64", str(b4a), "0"], env={**os.environ, "LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        r4a2 = subprocess.run([str(rexe), "x64", str(b4a), "0"], env={**os.environ, "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        if r4a1.returncode != 0 or r4a2.returncode != 0 or r4a1.stdout.strip() != r4a2.stdout.strip():
            t1_msg = r4a1.stdout.strip() or f"<empty stdout rc={r4a1.returncode} stderr={r4a1.stderr.strip()!r}>"
            t2_msg = r4a2.stdout.strip() or f"<empty stdout rc={r4a2.returncode} stderr={r4a2.stderr.strip()!r}>"
            print(f"FAIL [t2_poly_calli_smc]:\n  T1(rc={r4a1.returncode}): {t1_msg}\n  T2(rc={r4a2.returncode}): {t2_msg}")
            failures.append("t2_poly_calli_smc")
        else:
            print("PASS [t2_poly_calli_smc]: mono->poly + cross-page SMC matches Tier-1")

        # 4B: Legacy32 Pass 3B t2_emit_stk_alias_chk + iv_fold
        s4b, o4b, b4b = w / "4b.S", w / "4b.o", w / "4b.bin"
        s4b.write_text(LEG32_ALIAS_S)
        subprocess.run(["xcrun", "clang", "-target", "i686-unknown-none-elf", "-c", str(s4b), "-o", str(o4b)], check=True)
        ld32, elf32 = w / "l32.ld", w / "4b.elf"
        ld32.write_text("ENTRY(_start)\nSECTIONS { . = 0x100000; .text : { *(.text*) } }\n")
        subprocess.run([LD_LLD, "-m", "elf_i386", "-T", str(ld32), str(o4b), "-o", str(elf32)], check=True)
        subprocess.run([LLVM_OBJCOPY, "-O", "binary", str(elf32), str(b4b)], check=True)
        r4b1 = subprocess.run([str(rexe), "leg32", str(b4b), "0"], env={**os.environ, "LC_HVDBT_NO_T2": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        r4b2 = subprocess.run([str(rexe), "leg32", str(b4b), "0"], env={**os.environ, "LC_HVDBT_T2_EAGER": "1", "LC_HVDBT_NO_AOT": "1"}, capture_output=True, text=True, timeout=3)
        if r4b1.returncode != 0 or r4b2.returncode != 0 or r4b1.stdout.strip() != r4b2.stdout.strip():
            t1_msg = r4b1.stdout.strip() or f"<empty stdout rc={r4b1.returncode} stderr={r4b1.stderr.strip()!r}>"
            t2_msg = r4b2.stdout.strip() or f"<empty stdout rc={r4b2.returncode} stderr={r4b2.stderr.strip()!r}>"
            print(f"FAIL [t2_leg32_stk_alias_ivfold]:\n  T1(rc={r4b1.returncode}): {t1_msg}\n  T2(rc={r4b2.returncode}): {t2_msg}")
            failures.append("t2_leg32_stk_alias_ivfold")
        else:
            print("PASS [t2_leg32_stk_alias_ivfold]")

    if failures:
        print(f"\nSUMMARY: {len(failures)} adversarial probe(s) FAILED: {failures}")
        return 1
    print("\nSUMMARY: ALL adversarial probes PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
