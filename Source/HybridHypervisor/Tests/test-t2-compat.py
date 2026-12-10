#!/usr/bin/env python3
"""Verify 32-bit Compat Tier-2, x10..x13 stack promotion + #PF trap sync, 64-bit pair fusion, leaf inlining, and AOT persistence."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile


GUEST_S = r"""
.code32
.text
.globl _start
_start:
    /* Ring 0 entry at 0x00100000: install #PF gate (vec 14), TSS.esp0, and jump to Ring 3 */
    movl $0x00018000, %eax
    movl %eax, 0x00012004          /* TSS.esp0 */
    movl $0x00000010, 0x00012008   /* TSS.ss0 */

    movl $pf_handler, %eax
    movw %ax, 0x00011000 + 14 * 8
    movw $0x0008, 0x00011000 + 14 * 8 + 2
    movw $0x8E00, 0x00011000 + 14 * 8 + 4
    shrl $16, %eax
    movw %ax, 0x00011000 + 14 * 8 + 6

    /* Drop to Ring 3 (CS=0x1B, SS/DS/ES/FS/GS=0x23, EFLAGS=0x3202 IOPL=3, ESP=0x00088000) */
    movw $0x0023, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    pushl $0x00000023
    pushl $0x00088000
    pushl $0x00003202
    pushl $0x0000001B
    pushl $user_main
    iretl

pf_handler:
    /* Stack on entry: [esp+0]=err, [esp+4]=eip, [esp+8]=cs, [esp+12]=eflags, [esp+16]=uesp */
    pushl %eax
    pushl %ebx
    pushw %ds
    pushw %es
    movw $0x0010, %ax
    movw %ax, %ds
    movw %ax, %es
    /* Snapshot all 4 Ring-3 stack slots [ebp-4..-16] from guest RAM */
    movl -4(%ebp), %eax
    movl %eax, 0x00030100
    movl -8(%ebp), %eax
    movl %eax, 0x00030104
    movl -12(%ebp), %eax
    movl %eax, 0x00030108
    movl -16(%ebp), %eax
    movl %eax, 0x0003010C
    incl 0x00030110
    /* Skip 2-byte faulting instruction (`mov (%esi), %edx` = 8B 16) */
    addl $2, 16(%esp)
    popw %es
    popw %ds
    popl %ebx
    popl %eax
    addl $4, %esp
    iretl

/* ---- Ring-3 Test Helpers ---- */
.balign 16
fn_stdcall_add64:
    /* (lo, hi) -> returns eax=lo+0x11112223, edx=hi+carry */
    pushl %ebp
    movl %esp, %ebp
    movl 8(%ebp), %eax
    movl 12(%ebp), %edx
    addl $0x11112223, %eax
    adcl $0x00000005, %edx
    popl %ebp
    ret $8

.balign 16
fn_cdecl_mix:
    pushl %ebp
    movl %esp, %ebp
    movl 8(%ebp), %eax
    xorl 12(%ebp), %eax
    addl $0x13572468, %eax
    popl %ebp
    ret

/* ---- Test 1: x10..x13 4-slot promotion + CBZ/CBNZ + mid-loop #PF trap writeback ---- */
.balign 16
test_stk4_trap:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    movl $0x10000001, -4(%ebp)
    movl $0x20000002, -8(%ebp)
    movl $0x00000000, -12(%ebp)
    movl $0x40000004, -16(%ebp)
    movl $0x00090000, %esi         /* unmapped page -> #PF on iter 7 */
    xorl %ecx, %ecx
.Lstk_loop:
    addl $0x01020304, -4(%ebp)
    xorl %ecx, -16(%ebp)
    addl $1, -12(%ebp)
    cmpl $0, -12(%ebp)             /* exercises CBZ/CBNZ after stack-slot sub */
    je .Lstk_zero
    addl $0x00100003, -8(%ebp)
.Lstk_zero:
    subl $3, -12(%ebp)
    cmpl $7, %ecx
    jne .Lstk_nopf
    movl (%esi), %edx              /* 8B 16 (2 bytes) -> #PF while x10..x13 dirty */
.Lstk_nopf:
    incl %ecx
    cmpl $32, %ecx
    jl .Lstk_loop

    movl -4(%ebp), %eax
    movl %eax, 0x00030120
    movl -8(%ebp), %eax
    movl %eax, 0x00030124
    movl -12(%ebp), %eax
    movl %eax, 0x00030128
    movl -16(%ebp), %eax
    movl %eax, 0x0003012C
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 2: RAW alias check (dirty promoted [ebp-4] read via [esi]) ---- */
.balign 16
test_raw_alias:
    pushl %ebp
    movl %esp, %ebp
    subl $16, %esp
    movl $0x55550000, -4(%ebp)
    leal -4(%ebp), %esi
    xorl %eax, %eax
    xorl %ecx, %ecx
.Lalias_loop:
    addl $0x00010003, -4(%ebp)
    movl (%esi), %edx              /* MUST observe dirty -4(%ebp) */
    xorl %edx, %eax
    incl %ecx
    cmpl $24, %ecx
    jl .Lalias_loop
    movl %eax, 0x00030130
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 3: 64-bit Pair Fusion (ADD+ADC, SUB+SBB, SHLD+SHL, SHRD+SHR/SAR imm & CL) ---- */
.balign 16
test_pair64:
    pushl %ebp
    movl %esp, %ebp
    subl $32, %esp
    /* Seed 8-byte memory operand at 0x00030400 */
    movl $0x80000001, 0x00030400
    movl $0x00000001, 0x00030404
    movl $0x80000001, %eax
    movl $0x00000002, %edx
    movl $0x00000000, -4(%ebp)
    movl $0x00000000, -8(%ebp)
    movl $0x00030400, %esi
    xorl %edi, %edi                /* accumulate live CF results */
    movl $32, %ecx
.Lp64_loop:
    /* Reg-reg ADD+ADC with live CF out into adc %edi */
    pushl %ecx
    movl $0xFFFFFFFF, %ebx
    movl $0x00000001, %ecx
    addl %ebx, %eax
    adcl %ecx, %edx
    adcl $0, %edi                  /* live CF test after ADD+ADC */
    /* Reg-reg SUB+SBB with borrow and live CF out */
    movl $0x00000003, %ebx
    subl %ebx, %eax
    sbbl $0, %edx
    sbbl $0, %edi                  /* live borrow test after SUB+SBB */
    /* Contiguous 8-byte [esi]/[esi+4] ADD+ADC and SUB+SBB */
    addl (%esi), %eax
    adcl 4(%esi), %edx
    subl (%esi), %eax
    sbbl 4(%esi), %edx
    /* Promoted stack-slot ADD+ADC */
    addl %eax, -4(%ebp)
    adcl %edx, -8(%ebp)
    /* SHLD+SHL imm & SHRD+SAR imm */
    shldl $13, %eax, %edx
    shll $13, %eax
    shrdl $7, %edx, %eax
    sarl $7, %edx
    /* Variable %cl SHLD+SHL and SHRD+SHR across cl=0..37 */
    popl %ecx
    pushl %ecx
    shldl %cl, %eax, %edx
    shll %cl, %eax
    shrdl %cl, %edx, %eax
    shrl %cl, %edx
    /* Test TBZ/TBNZ patterns */
    testl $0x80, %eax
    jnz .Lbit_set
    addl $0x11, %edi
.Lbit_set:
    testl %edx, %edx
    js .Lneg_hi
    addl $0x22, %edi
.Lneg_hi:
    popl %ecx
    decl %ecx
    jnz .Lp64_loop

    movl %eax, 0x00030140
    movl %edx, 0x00030144
    movl %edi, 0x00030148
    movl -4(%ebp), %eax
    movl %eax, 0x0003014C
    movl -8(%ebp), %eax
    movl %eax, 0x00030150
    movl %ebp, %esp
    popl %ebp
    ret

/* ---- Test 4: Leaf Call Inlining (stdcall + cdecl) & PUSH/POP/MOV-pair Peepholes ---- */
.balign 16
test_inline_and_peep:
    pushl %ebp
    movl %esp, %ebp
    /* Self-clobbering MOV-pair check: must NOT fuse to illegal/misordered LDP */
    movl $0x00030480, 0x00030480
    movl $0xCAFEBABE, 0x00030484
    movl $0x00030480, %eax
    movl (%eax), %eax
    movl 4(%eax), %edx
    movl %eax, 0x00030160
    movl %edx, 0x00030164

    movl $0x11111111, %eax
    movl $0x22222222, %edx
    movl $32, %ecx
.Linl_loop:
    pushl %edx                     /* PUSH+PUSH peephole */
    pushl %eax
    call fn_leaf_stdcall           /* __stdcall ret $8 frameless leaf inlining */
    addl $0x01010101, %edx
    pushl %eax
    pushl %edx
    popl %ebx                      /* POP+POP peephole */
    popl %eax
    xorl %ebx, %edx
    decl %ecx
    jnz .Linl_loop

    movl %eax, 0x00030168
    movl %edx, 0x0003016C
    movl %esp, 0x00030170          /* verify ESP exact balance across stdcall inlining */
    movl %ebp, %esp
    popl %ebp
    ret

/* Placed AFTER caller loop on same page so t2_decode_leaf_callee inlines it */
.balign 16
fn_leaf_stdcall:
    movl 4(%esp), %esi
    movl 8(%esp), %edi
    addl $0x11112223, %eax
    adcl $0x00000005, %edx
    xorl %esi, %eax
    addl %edi, %edx
    ret $8

.balign 16
user_main:
    call test_stk4_trap
    call test_raw_alias
    call test_pair64
    call test_inline_and_peep

    movl $0xCAFE3202, %eax
    outl %eax, $0xF4
.Lhalt:
    jmp .Lhalt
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

static void w32(uint8_t *r, uint32_t a, uint32_t v) { memcpy(r + a, &v, 4); }
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }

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

    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xC); /* 0x08 R0 code */
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC); /* 0x10 R0 data */
    gdt[3] = make_desc(0, 0xFFFFFu, 0xFA, 0xC); /* 0x18 R3 code */
    gdt[4] = make_desc(0, 0xFFFFFu, 0xF2, 0xC); /* 0x20 R3 data */
    gdt[5] = make_desc(0x00012000u, 0x67u, 0x89, 0x0); /* 0x28 TSS */

    /* Non-PAE PD at 0x20000, PT0 at 0x21000: map 0..2MB except 0x00090000 (PT index 0x90) */
    w32(ram, 0x00020000u, 0x00021007u);
    for (uint32_t i = 0; i < 512; i++) {
        if (i == 0x90u) continue;
        w32(ram, 0x00021000u + i * 4, (i << 12) | 7u);
    }

    EngineX86State st = {0};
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

    engine_set_state(h.engine, &st);
    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0xCAFE3202u) {
        fprintf(stderr, "FAIL run rr=%d exit=0x%x err=%s\n", rr, h.exit_val,
                engine_error_text(h.engine) ? engine_error_text(h.engine) : "");
        return 1;
    }

    printf("RESULTS");
    for (uint32_t off = 0x00030100u; off <= 0x00030170u; off += 4)
        printf(" %08x", r32(ram, off));
    printf("\n");
    TrStats ts = tr_stats();
    tr_aot_flush();
    printf("AOT enabled=%llu loaded=%llu loaded_t2=%llu lookups=%llu hits_t1=%llu hits_t2=%llu misses=%llu rec_t1=%llu rec_t2=%llu reloc_fail=%llu saves=%llu\n",
           (unsigned long long)ts.aot_enabled, (unsigned long long)ts.aot_loaded,
           (unsigned long long)ts.aot_loaded_t2, (unsigned long long)ts.aot_lookups,
           (unsigned long long)ts.aot_hits_t1, (unsigned long long)ts.aot_hits_t2,
           (unsigned long long)ts.aot_misses, (unsigned long long)ts.aot_recorded_t1,
           (unsigned long long)ts.aot_recorded_t2, (unsigned long long)ts.aot_reloc_failures,
           (unsigned long long)ts.aot_saves_ok);
    return 0;
}
"""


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


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    repo = hv.parent
    lib_candidates = [
        repo / 'Build/HybridEngine/Package/.build/release/libEngine.a',
        hv / '.build/release/libEngine.a',
    ]
    lib_engine = next((p for p in lib_candidates if p.is_file()), None)
    if lib_engine is None:
        sys.exit('libEngine.a not found; run build-hybrid-engine first')

    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'
    link32 = here / 'x86/compat/link32.py'

    with tempfile.TemporaryDirectory(prefix='hvdbt-t2-compat-') as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / 'guest.S', work / 'guest.o', work / 'guest.bin'
        runner_c, exe, aot = work / 'runner.c', work / 'runner', work / 'compat32.aot'
        guest_s.write_text(GUEST_S)
        runner_c.write_text(RUNNER_C)

        subprocess.run(['xcrun', 'clang', '-target', 'i386-unknown-none-elf', '-c',
                        str(guest_s), '-o', str(guest_o)], check=True)
        subprocess.run(['python3', str(link32), '0x00100000', str(guest_bin), str(guest_o)], check=True)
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

        ref, _, _ = run_mode(exe, guest_bin, 't1-baseline', {
            'LC_HVDBT_NO_T2': '1',
            'LC_HVDBT_T2_NO_PAIR64': '1',
        })
        t1_p64, _, _ = run_mode(exe, guest_bin, 't1-pair64', {'LC_HVDBT_NO_T2': '1'})
        t2_eager, _, t2_err = run_mode(exe, guest_bin, 't2-eager', {
            'LC_HVDBT_T2_EAGER': '1',
            'LC_HVDBT_T2_STATS': '1',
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

        # Verify Tier-2 stats actually fired pair64, x10..x13 stack-slot promotion, leaf inlining, and AOT reload
        def stat_val(text: str, key: str) -> int:
            m = re.search(rf'\b{re.escape(key)}=(\d+)', text)
            return int(m.group(1)) if m else -1

        pf_cnt = int(ref.split()[1 + 4], 16)  # 0x00030110 (#PF snapshot count)
        esp_after = int(ref.split()[-1], 16)  # 0x00030170 (ESP after __stdcall inlining)
        stk_promo = stat_val(t2_err, 'stk_promo')
        pair64 = stat_val(t2_err, 'pair64')
        inline = stat_val(t2_err, 'inline')
        compiled = stat_val(t2_err, 'compiled')
        aot_hit_t1 = stat_val(aot_warm_out, 'hits_t1')
        aot_hit_t2 = stat_val(aot_warm_out, 'hits_t2')
        aot_reloc_fail = stat_val(aot_warm_out, 'reloc_fail')

        print(f't2-eager stats: compiled={compiled} stk_promo={stk_promo} pair64={pair64} inline={inline} pf_trap={pf_cnt} esp=0x{esp_after:08x}')
        print(f'aot-cold: {aot_cold_out.splitlines()[-1]}')
        print(f'aot-warm: {aot_warm_out.splitlines()[-1]}')
        if (pf_cnt != 1 or compiled <= 0 or stk_promo <= 0 or pair64 <= 0 or
                inline <= 0 or aot_hit_t1 <= 0 or aot_reloc_fail != 0):
            sys.stderr.write(f'FAIL telemetry assertion!\n--- t2_err ---\n{t2_err}\n--- aot_warm_out ---\n{aot_warm_out}\n')
            return 1

        print(f'PASS [t2-compat]: baseline == t1-pair64 == t2-eager == aot-cold == aot-warm (hits_t1={aot_hit_t1}, hits_t2={aot_hit_t2})')
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
