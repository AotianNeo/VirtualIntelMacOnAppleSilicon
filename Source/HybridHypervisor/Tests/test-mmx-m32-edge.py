#!/usr/bin/env python3
"""Regression test for MMX PUNPCKLBW/PUNPCKLWD/PUNPCKLDQ m32 operand size.

Per Intel SDM Vol. 2B, MMX PUNPCKLBW/PUNPCKLWD/PUNPCKLDQ with a memory source
reads only 32 bits (m32), whereas PUNPCKHBW/PUNPCKHWD/PUNPCKHDQ reads 64 bits
(m64). Placing the memory operand at page_end - 4 (0x00080FFC) with the next
page (0x00081000) unmapped must NOT raise #PF for the low unpacks and MUST
raise #PF (CR2=0x00081000) for the high unpacks.
"""
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

GUEST_S = r"""
.code64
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

    /* Install IDT entry 14 (#PF) -> pf_handler */
    movq $0x00011000, %rdi
    leaq pf_handler(%rip), %rax
    movw %ax, 14*16(%rdi)
    movw $0x0008, 14*16+2(%rdi)
    movb $0, 14*16+4(%rdi)
    movb $0x8E, 14*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 14*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 14*16+8(%rdi)
    movl $0, 14*16+12(%rdi)

    /* Ring-0 TSS RSP0 */
    movq $0x0007F000, 0x00012004

    /* Clear fault log at 0x00030000 */
    movq $0, 0x00030000          /* pf_count */
    movq $0, 0x00030008          /* last_cr2 */

    /* Page 0x00080000 is mapped; 0x00081000 is UNMAPPED.
     * Place 4-byte source operands at 0x00080FFC (last 4 bytes of mapped page). */
    movq $0x00080FFC, %rsi

    /* 1. PUNPCKLBW mm0, m32 @ 0x80FFC (also tests cached mm0 -> mem op) */
    movl $0xA3A2A1A0, (%rsi)
    movabsq $0x1716151413121110, %rax
    movq %rax, %mm0
    punpcklbw (%rsi), %mm0
    movq %mm0, 0x00030010

    /* 2. PUNPCKLWD mm1, m32 @ 0x80FFC */
    movl $0xB3B2B1B0, (%rsi)
    movabsq $0x3332313023222120, %rax
    movq %rax, %mm1
    punpcklwd (%rsi), %mm1
    movq %mm1, 0x00030018

    /* 3. PUNPCKLDQ mm2, m32 @ 0x80FFC */
    movl $0xC3C2C1C0, (%rsi)
    movabsq $0x5554535244434241, %rax
    movq %rax, %mm2
    punpckldq (%rsi), %mm2
    movq %mm2, 0x00030020

    /* Record pf_count after the 3 low unpacks (must be 0) */
    movq 0x00030000, %rax
    movq %rax, 0x00030028

    /* 4. PUNPCKHBW mm3, m64 @ 0x80FF8 (8 bytes in mapped page -> must succeed) */
    movq $0x00080FF8, %rdi
    movabsq $0xE7E6E5E4E3E2E1E0, %rax
    movq %rax, (%rdi)
    movabsq $0x7776757473727170, %rax
    movq %rax, %mm3
    punpckhbw (%rdi), %mm3
    movq %mm3, 0x00030030

    /* 5. PUNPCKHBW mm4, m64 @ 0x80FFC (crosses into unmapped 0x81000 -> MUST #PF!) */
    movabsq $0x8877665544332211, %rax
    movq %rax, %mm4
    leaq .Lafter_hbw_pf(%rip), %r15
.Lfault_hbw:
    punpckhbw (%rsi), %mm4
.Lafter_hbw_pf:
    movq %mm4, 0x00030038
    emms

    /* Done: exit via port 0xF4 */
    movl $0, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

pf_handler:
    pushq %rax
    movq 0x00030000, %rax
    incq %rax
    movq %rax, 0x00030000
    movq %cr2, %rax
    movq %rax, 0x00030008
    /* Advance RIP past faulting instruction to %r15 */
    movq %r15, 16(%rsp)
    popq %rax
    addq $8, %rsp                /* pop error code */
    iretq

.balign 16
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0x7FF
    .quad 0x00011000
"""

GUEST32_S = r"""
.code32
.globl _start
_start:
    lgdt gdt32_desc
    lidt idt32_desc
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movl $0x0007F000, %esp

    /* Install 32-bit IDT entry 14 (#PF) -> pf32_handler */
    movl $0x00011000, %edi
    movl $pf32_handler, %eax
    movw %ax, 14*8(%edi)
    movw $0x0008, 14*8+2(%edi)
    movb $0, 14*8+4(%edi)
    movb $0x8E, 14*8+5(%edi)
    shrl $16, %eax
    movw %ax, 14*8+6(%edi)

    /* Clear fault log at 0x00030000 */
    movl $0, 0x00030000
    movl $0, 0x00030004
    movl $0, 0x00030008
    movl $0, 0x0003000C

    movl $0x00080FFC, %esi

    /* 1. PUNPCKLBW mm0, m32 @ 0x80FFC (resident MMX path!) */
    movl $.Lafter32_1, %ebp
    movl $0xA3A2A1A0, (%esi)
    movl $0x13121110, 0x00030100
    movl $0x17161514, 0x00030104
    movq 0x00030100, %mm0
    punpcklbw (%esi), %mm0
.Lafter32_1:
    movq %mm0, 0x00030010

    /* 2. PUNPCKLWD mm1, m32 @ 0x80FFC */
    movl $.Lafter32_2, %ebp
    movl $0xB3B2B1B0, (%esi)
    movl $0x23222120, 0x00030108
    movl $0x33323130, 0x0003010C
    movq 0x00030108, %mm1
    punpcklwd (%esi), %mm1
.Lafter32_2:
    movq %mm1, 0x00030018

    /* 3. PUNPCKLDQ mm2, m32 @ 0x80FFC */
    movl $.Lafter32_3, %ebp
    movl $0xC3C2C1C0, (%esi)
    movl $0x44434241, 0x00030110
    movl $0x55545352, 0x00030114
    movq 0x00030110, %mm2
    punpckldq (%esi), %mm2
.Lafter32_3:
    movq %mm2, 0x00030020

    /* Record pf_count after the 3 low unpacks (must be 0) */
    movl 0x00030000, %eax
    movl %eax, 0x00030028
    movl $0, 0x0003002C

    /* 4. PUNPCKHBW mm3, m64 @ 0x80FF8 (8 bytes in mapped page -> must succeed) */
    movl $0x00080FF8, %edi
    movl $0xE3E2E1E0, (%edi)
    movl $0xE7E6E5E4, 4(%edi)
    movl $0x73727170, 0x00030118
    movl $0x77767574, 0x0003011C
    movq 0x00030118, %mm3
    punpckhbw (%edi), %mm3
    movq %mm3, 0x00030030

    /* 5. PUNPCKHBW mm4, m64 @ 0x80FFC (crosses into unmapped 0x81000 -> MUST #PF!) */
    movl $0x44332211, 0x00030120
    movl $0x88776655, 0x00030124
    movq 0x00030120, %mm4
    movl $.Lafter32_hbw_pf, %ebp
.Lfault32_hbw:
    punpckhbw (%esi), %mm4
.Lafter32_hbw_pf:
    movq %mm4, 0x00030038
    emms

    xorl %eax, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

pf32_handler:
    pushl %eax
    incl 0x00030000
    movl %cr2, %eax
    movl %eax, 0x00030008
    movl %ebp, 8(%esp)
    popl %eax
    addl $4, %esp
    iret

.balign 16
gdt32_desc:
    .word 0x27
    .long 0x00010000
idt32_desc:
    .word 0x7FF
    .long 0x00011000
"""

RUNNER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "engine_api.h"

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
static uint64_t r64(const uint8_t *r, uint32_t a) { uint64_t v; memcpy(&v, r + a, 8); return v; }

#define CHK64(name, addr, want) do { \
    uint64_t _g = r64(ram, (addr)); \
    if (_g != (uint64_t)(want)) { \
        fprintf(stderr, "FAIL [%s] @0x%x: got=0x%016llx want=0x%016llx\n", (name), (addr), \
                (unsigned long long)_g, (unsigned long long)(uint64_t)(want)); \
        return 11; \
    } \
} while (0)

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    int legacy32 = atoi(argv[1]);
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

    FILE *f = fopen(argv[2], "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x00100000u, 1, 0x00080000u, f);
    fclose(f);
    if (nr == 0) return 3;

    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    EngineX86State st = {0};
    if (!legacy32) {
        gdt[0] = 0;
        gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xA);
        gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);
        gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);

        /* Map 0..2MB RWU EXCEPT page 0x81000 (immediately after 0x80000). */
        w64(ram, 0x00020000u, 0x00021007ULL);
        w64(ram, 0x00021000u, 0x00022007ULL);
        w64(ram, 0x00022000u, 0x00023007ULL);
        for (uint32_t i = 0; i < 512; i++) {
            if (i == 0x81u) continue;
            w64(ram, 0x00023000u + i * 8, ((uint64_t)i << 12) | 7ULL);
        }

        st.rip = 0x00100000ULL;
        st.rflags = 0x002;
        st.cr0 = 0x80010033ULL;
        st.cr3 = 0x00020000ULL;
        st.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
        st.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
        st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x47;
        st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FF;
        st.tss_base = 0x00012000ULL; st.tss_limit = 0x67;
        st.sel[0] = 0x10; st.sel[1] = 0x08; st.sel[2] = 0x10;
        st.sel[3] = 0x10; st.sel[4] = 0x10; st.sel[5] = 0x10;
        st.tr = 0x38;
    } else {
        gdt[0] = 0;
        gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xC); /* 32-bit flat code */
        gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC); /* 32-bit flat data */

        /* 32-bit non-PAE paging: PD at 0x20000, PT0 at 0x21000 covering 0..4MB EXCEPT page 0x81000. */
        uint32_t *pd = (uint32_t *)(ram + 0x00020000u);
        uint32_t *pt = (uint32_t *)(ram + 0x00021000u);
        pd[0] = 0x00021007u;
        for (uint32_t i = 0; i < 1024; i++) {
            if (i == 0x81u) continue;
            pt[i] = (i << 12) | 7u;
        }

        st.rip = 0x00100000ULL;
        st.rflags = 0x002;
        st.cr0 = 0x80010033ULL;
        st.cr3 = 0x00020000ULL;
        st.cr4 = (1ULL << 9) | (1ULL << 10); /* OSFXSR | OSXMMEXCPT, non-PAE */
        st.efer = 0; /* legacy32 -> activates tr_x87_resident MMX path! */
        st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x27;
        st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FF;
        st.sel[0] = 0x10; st.sel[1] = 0x08; st.sel[2] = 0x10;
        st.sel[3] = 0x10; st.sel[4] = 0x10; st.sel[5] = 0x10;
        st.compat = true;
    }
    st.fcw = 0x037F;
    st.mxcsr = 0x1F80;
    engine_set_state(h.engine, &st);

    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0) {
        fprintf(stderr, "FAIL run rr=%d exited=%d exit_val=%u err=%s\n",
                (int)rr, h.exited, h.exit_val, engine_error_text(h.engine));
        return 4;
    }

    CHK64("punpcklbw.m32", 0x00030010u, 0xA313A212A111A010ULL);
    CHK64("punpcklwd.m32", 0x00030018u, 0xB3B22322B1B02120ULL);
    CHK64("punpckldq.m32", 0x00030020u, 0xC3C2C1C044434241ULL);
    CHK64("low_pf_count",  0x00030028u, 0ULL);
    CHK64("punpckhbw.m64", 0x00030030u, 0xE777E676E575E474ULL);
    CHK64("hbw_pf_count",  0x00030000u, 1ULL);
    CHK64("hbw_pf_cr2",    0x00030008u, 0x00081000ULL);
    CHK64("hbw_mm4_intact", 0x00030038u, 0x8877665544332211ULL);

    printf("RESULTS OK punpcklbw/wd/dq m32=0 #PF, punpckhbw m64=1 #PF @0x81000\n");
    engine_destroy(h.engine);
    return 0;
}
"""


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> None:
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    shdrs = [struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(off: int) -> str:
        return shstr[off:shstr.index(0, off)].decode()

    text_idx = next(i for i, s in enumerate(shdrs) if sname(s[0]) == '.text')
    buf = bytearray(data[shdrs[text_idx][4]:shdrs[text_idx][4] + shdrs[text_idx][5]])
    sym_idx = next(i for i, s in enumerate(shdrs) if s[1] == 2)
    sym_off, sym_sz = shdrs[sym_idx][4], shdrs[sym_idx][5]
    syms = [struct.unpack_from('<IBBHQQ', data, sym_off + o) for o in range(0, sym_sz, 24)]
    for s in shdrs:
        if s[1] == 4 and s[7] == text_idx:
            for o in range(0, s[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', data, s[4] + o)
                r_sym, r_type = r_info >> 32, r_info & 0xffffffff
                sym_val = load_va + syms[r_sym][4]
                if r_type == 1:
                    struct.pack_into('<Q', buf, r_off, (sym_val + r_add) & 0xffffffffffffffff)
                elif r_type in (2, 4):
                    struct.pack_into('<i', buf, r_off, (sym_val + r_add) - (load_va + r_off))
                elif r_type in (10, 11):
                    struct.pack_into('<I', buf, r_off, (sym_val + r_add) & 0xffffffff)
                else:
                    raise RuntimeError(f'unsupported reloc type {r_type}')
    out.write_bytes(buf)


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    lib_engine = hv / '.build/release/libEngine.a'
    if not lib_engine.is_file():
        sys.exit('libEngine.a not found; run build.sh release first')
    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'

    with tempfile.TemporaryDirectory(prefix='hvdbt-mmx-m32-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        guest32_s, guest32_o, guest32_bin = work / 'guest32.S', work / 'guest32.o', work / 'guest32.bin'
        runner_c, exe = work / 'runner.c', work / 'runner'
        guest_s.write_text(GUEST_S)
        guest32_s.write_text(GUEST32_S)
        runner_c.write_text(RUNNER_C)
        subprocess.run(['xcrun', 'clang', '-target', 'x86_64-unknown-none-elf', '-c', str(guest_s), '-o', str(guest_o)], check=True)
        link_elf64_flat(0x00100000, guest_o, guest_bin)
        subprocess.run(['xcrun', 'clang', '-target', 'i386-unknown-none-elf', '-c', str(guest32_s), '-o', str(guest32_o)], check=True)
        subprocess.run([sys.executable, str(here / 'x86/compat/link32.py'), '0x00100000', str(guest32_bin), str(guest32_o)], check=True)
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
        rc = 0
        for mode_label, flag, gbin in [('x64-fallback', '0', guest_bin), ('legacy32-resident', '1', guest32_bin)]:
            res = subprocess.run([str(exe), flag, str(gbin)], capture_output=True, text=True, timeout=30)
            if res.returncode != 0 or 'RESULTS OK' not in res.stdout:
                sys.stderr.write(f'FAIL [mmx-m32-edge:{mode_label}] rc={res.returncode}\nSTDERR:\n{res.stderr}\nSTDOUT:\n{res.stdout}\n')
                rc = 1
            else:
                print(f'PASS [mmx-m32-edge:{mode_label}]: {res.stdout.strip()}')
        return rc


if __name__ == '__main__':
    raise SystemExit(main())
