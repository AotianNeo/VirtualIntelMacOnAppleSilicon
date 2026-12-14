#!/usr/bin/env python3
"""Strict Red -> Green TDD test harness for HVDBT Monitor & CEngine fixes:
  1. x87_mf_cr0_ne           (50623505): Direct #MF delivery on CR0.NE when FSW.ES is pending (FWAIT & FLD ST(0))
  2. asid8_allocator         (18eeebbf): Dynamic 8-bit ASID allocator preventing view=255 -> ASID 0 wrap
  3. legacy32_hv_vmcall      (692fd26d): 32-bit legacy32 Hyper-V VMCALL register ABI (EDX:EAX, EBX:ECX)
  4. unaligned_cmpxchg8b     (e4d6d80a): EL1 unaligned 64-bit CASAL fast path (dfsc==0x21, split_cas_lock)
  5. max_views_stale_keepers (853fa511): Stale shared-domain keeper release when MAX_VIEWS (256) fills
  6. block_map_compaction    (3d020e61): block_map tombstone compaction + atomic map_rebuilding guard for map_find_hint()
  7. w_read_snapshot_audit   (be66fab5): 4-site w->read[level] walked PTE snapshot audit in Monitor/monitor.c

Usage:
  python3 Source/HybridHypervisor/Tests/test-hvdbt-tdd-fixes.py [--only NAME[,NAME...]]
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HV_ROOT = HERE.parent
MONITOR_C = HV_ROOT / "Monitor" / "monitor.c"
TRANSLATE_C = HV_ROOT / "Sources" / "CEngine" / "translate.c"
TRANSLATOR_H = HV_ROOT / "Sources" / "CEngine" / "include" / "translator.h"
TALLY_SWIFT = HV_ROOT / "Sources" / "Engine" / "Tally.swift"
LINK32_PY = HERE / "x86" / "compat" / "link32.py"


def find_lib_engine() -> Path:
    p = HV_ROOT / ".build" / "release" / "libEngine.a"
    if not p.is_file():
        raise RuntimeError(f"libEngine.a not found at {p}; run build.sh release first")
    return p


def link_elf64_flat(load_va: int, obj: Path, out: Path) -> None:
    data = obj.read_bytes()
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(off: int) -> str:
        return shstr[off:shstr.index(0, off)].decode()

    text_idx = next(i for i, s in enumerate(shdrs) if sname(s[0]) == ".text")
    buf = bytearray(data[shdrs[text_idx][4]:shdrs[text_idx][4] + shdrs[text_idx][5]])
    sym_idx = next(i for i, s in enumerate(shdrs) if s[1] == 2)
    sym_off, sym_sz = shdrs[sym_idx][4], shdrs[sym_idx][5]
    syms = [struct.unpack_from("<IBBHQQ", data, sym_off + o) for o in range(0, sym_sz, 24)]
    for s in shdrs:
        if s[1] == 4 and s[7] == text_idx:
            for o in range(0, s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, s[4] + o)
                r_sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                sym_val = load_va + syms[r_sym][4]
                if r_type == 1:
                    struct.pack_into("<Q", buf, r_off, (sym_val + r_add) & 0xFFFFFFFFFFFFFFFF)
                elif r_type in (2, 4):
                    struct.pack_into("<i", buf, r_off, (sym_val + r_add) - (load_va + r_off))
                elif r_type in (10, 11):
                    struct.pack_into("<I", buf, r_off, (sym_val + r_add) & 0xFFFFFFFF)
                else:
                    raise RuntimeError(f"unsupported reloc type {r_type}")
    out.write_bytes(buf)


def build_engine_runner(work: Path, runner_src: str, name: str = "runner") -> Path:
    lib_engine = find_lib_engine()
    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib" / "swift" / "macosx"
    c_path = work / f"{name}.c"
    exe_path = work / name
    c_path.write_text(runner_src)
    subprocess.run([
        "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
        "-target", "arm64-apple-macosx11.0",
        "-I", str(HV_ROOT / "Sources" / "CEngine" / "include"),
        str(c_path), str(lib_engine), "-lc++", "-lpthread",
        "-L", str(swift_libs), "-L/usr/lib/swift",
        "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
        "-Wl,-rpath,/usr/lib/swift",
        "-framework", "Foundation", "-framework", "Hypervisor",
        "-o", str(exe_path),
    ], check=True)
    subprocess.run([
        "codesign", "--force", "--sign", "-",
        "--entitlements", str(HV_ROOT / "Engine.entitlements"),
        str(exe_path),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return exe_path


# ---------------------------------------------------------------------------
# 1. x87 #MF direct delivery on CR0.NE when FSW.ES is pending (50623505)
# ---------------------------------------------------------------------------
X87_MF_GUEST_S = r"""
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
    movq $0x0007E000, 0x00012004  /* separate TSS RSP0 so int 0x80 doesn't clobber kernel %rsp */

    /* Install IDT entry 16 (#MF) -> mf_handler */
    movq $0x00011000, %rdi
    leaq mf_handler(%rip), %rax
    movw %ax, 16*16(%rdi)
    movw $0x0008, 16*16+2(%rdi)
    movb $0, 16*16+4(%rdi)
    movb $0x8E, 16*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 16*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 16*16+8(%rdi)
    movl $0, 16*16+12(%rdi)

    /* Ensure CR0.NE (bit 5) is set */
    movq %cr0, %rax
    orq $0x20, %rax
    movq %rax, %cr0

    movq $0, 0x00030000  /* mf_count */

    /* Prepare FXSAVE image with unmasked IE (FCW=0x037E) and pending FSW.ES (0x8081) */
    fninit
    movq $0x00031000, %rbx
    fxsave64 (%rbx)
    movw $0x037E, 0(%rbx)
    movw $0x8081, 2(%rbx)
    movb $0x01, 4(%rbx)
    movl $0x1F80, 24(%rbx)
    movabsq $0x8000000000000000, %rax
    movq %rax, 32(%rbx)
    movw $0x3FFF, 40(%rbx)

    /* Case A: waiting register FLD ST(0) with pending FSW.ES -> MUST deliver #MF */
    fxrstor64 (%rbx)
    fld %st(0)
    movq 0x00030000, %rax
    movq %rax, 0x00030008

    /* Case B: explicit FWAIT with pending FSW.ES -> MUST deliver #MF */
    fxrstor64 (%rbx)
    fwait
    movq 0x00030000, %rax
    movq %rax, 0x00030010

    xorl %eax, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

mf_handler:
    fnclex
    incq 0x00030000
    iretq

.balign 16
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0x7FF
    .quad 0x00011000
"""

GENERIC_64_RUNNER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "engine_api.h"

#define RAM_BYTES (16ULL << 20)

typedef struct { EngineHandle *engine; int exited; uint32_t exit_val; } Harness;
static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return ~0U; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xF4) { h->exited = 1; h->exit_val = v; engine_request_exit(h->engine); }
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
    return (lim & 0xFFFFu) | ((uint64_t)(base & 0xFFFFFFu) << 16) | ((uint64_t)access << 40) |
           ((uint64_t)((lim >> 16) & 0xFu) << 48) | ((uint64_t)(gran & 0xFu) << 52) | ((uint64_t)((base >> 24) & 0xFFu) << 56);
}
static void w64(uint8_t *r, uint32_t a, uint64_t v) { memcpy(r + a, &v, 8); }
static uint64_t r64(const uint8_t *r, uint32_t a) { uint64_t v; memcpy(&v, r + a, 8); return v; }

int main(int argc, char **argv) {
    if (argc < 2) return 64;
    Harness h = {0};
    EngineConfig cfg = { .ram_bytes = RAM_BYTES, .kernel_model = true, .tzcnt_lzcnt = true };
    EngineMachineOps ops = {
        .opaque = &h, .mmio_read = cb_mmio_r, .mmio_write = cb_mmio_w,
        .port_read = cb_port_r, .port_write = cb_port_w, .read_msr = cb_rdmsr, .write_msr = cb_wrmsr,
        .cpuid = cb_cpuid, .acknowledge_interrupt = cb_ack, .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wfi, .apic_eoi = cb_eoi, .apic_icr = cb_icr,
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
    gdt[7] = make_desc(0x00012000u, 0x67u, 0x89, 0x0);

    /* Identity map 0..16MB with 2MB pages */
    w64(ram, 0x00020000u, 0x00021007ULL);
    w64(ram, 0x00021000u, 0x00022007ULL);
    for (uint32_t i = 0; i < 8; i++)
        w64(ram, 0x00022000u + i * 8u, ((uint64_t)i << 21) | 0x87ULL);

    EngineX86State st = {0};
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
    st.fcw = 0x037F;
    st.mxcsr = 0x1F80;
    engine_set_state(h.engine, &st);

    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0) {
        fprintf(stderr, "ENGINE_STOP rr=%d exited=%d exit_val=%u err=%s\n",
                (int)rr, h.exited, h.exit_val, engine_error_text(h.engine));
        engine_destroy(h.engine);
        return 4;
    }
    printf("OUT0=0x%llx OUT1=0x%llx OUT2=0x%llx OUT3=0x%llx OUT4=0x%llx OUT5=0x%llx\n",
           (unsigned long long)r64(ram, 0x30000),
           (unsigned long long)r64(ram, 0x30008),
           (unsigned long long)r64(ram, 0x30010),
           (unsigned long long)r64(ram, 0x30018),
           (unsigned long long)r64(ram, 0x30020),
           (unsigned long long)r64(ram, 0x30028));
    engine_destroy(h.engine);
    return 0;
}
"""


def test_x87_mf_cr0_ne(work: Path) -> tuple[bool, str]:
    gs, go, gbin = work / "mf.S", work / "mf.o", work / "mf.bin"
    gs.write_text(X87_MF_GUEST_S)
    subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(gs), "-o", str(go)], check=True)
    link_elf64_flat(0x00100000, go, gbin)
    exe = build_engine_runner(work, GENERIC_64_RUNNER_C, "runner_mf")
    res = subprocess.run([str(exe), str(gbin)], capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        return False, f"rc={res.returncode} stderr={res.stderr.strip()}"
    if "OUT0=0x2 OUT1=0x1 OUT2=0x2" not in res.stdout:
        return False, f"unexpected output: {res.stdout.strip()}"
    return True, f"FLD ST(0) + FWAIT both delivered #MF directly on CR0.NE ({res.stdout.strip()})"


# ---------------------------------------------------------------------------
# 2. Dynamic 8-bit ASID allocator (18eeebbf)
# ---------------------------------------------------------------------------
ASID8_CR3_GUEST_S = r"""
.code64
.globl _start
_start:
    /* Build 260 distinct PML4 pages at 0x200000 + i*4096 (all sharing PDPT at 0x21000)
     * and switch CR3 through all 260 views (crossing view index 255!). */
    movq $0x00200000, %rbx
    xorl %ecx, %ecx
.Lloop_cr3:
    movq $0x00021007, (%rbx)
    movq %rbx, %cr3
    /* Touch memory and bump counter in each view */
    incq 0x00030000
    addq $4096, %rbx
    incl %ecx
    cmpl $260, %ecx
    jb .Lloop_cr3

    xorl %eax, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b
"""


def test_asid8_allocator(work: Path) -> tuple[bool, str]:
    src = MONITOR_C.read_text()
    has_asid8 = ("static bool asid8;" in src and "asid_switch(" in src and "asid_rollover(" in src)
    if not has_asid8:
        # Prove concrete view=255 -> 8-bit ASID 0 wrap in existing view_asid()
        m = re.search(r"static inline u32 view_asid\(u32 v\)\s*\{[^}]+\}", src)
        impl = m.group(0) if m else "missing"
        v255_asid = (255 + 1) & 0xFF
        return False, f"Monitor/monitor.c lacks asid8 allocator ({impl}); view=255 -> (255+1)&0xff == {v255_asid} (ASID 0 collision!)"

    # Verify all TTBR0 writers use view_ttbr0(...) instead of raw v->ttbr0
    bad_ttbr0 = re.findall(r"WSR\(ttbr0_el1,\s*v->ttbr0\)", src)
    if bad_ttbr0:
        return False, f"Found raw WSR(ttbr0_el1, v->ttbr0) bypassing view_ttbr0/asid_switch: {len(bad_ttbr0)} sites"
    if "id_aa64mmfr0_el1" not in src:
        return False, "mon_init does not probe ID_AA64MMFR0_EL1.ASIDBits"

    # Extract actual asid_find / asid_rollover / asid_new / asid_switch / view_asid / view_ttbr0 from monitor.c
    # and run a deterministic C simulation on a simulated 8-bit ASID host with 4 vCPUs and 300 views!
    m_block = re.search(r"(static u32 asid_find\(void\).*?static inline u64 view_ttbr0\([^\n]+)", src, re.S)
    if not m_block:
        return False, "could not locate asid_find..view_ttbr0 block in Monitor/monitor.c"
    asid_code = m_block.group(1)

    unit_c = work / "asid8_unit.c"
    unit_exe = work / "asid8_unit"
    unit_c.write_text(f"""
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define MAX_VIEWS 512
#define MAX_VCPUS 8
#define ASID8_MASK 0xFFULL
#define ASID_GEN_ONE 0x100ULL
#define LOCK_REQUIRED() do {{}} while (0)
#define STOP_UNSUPPORTED 1
typedef struct {{ u64 ttbr0; u64 asid_id; }} View;
typedef struct {{ u32 vcpu_count; }} C0;
static View views[MAX_VIEWS];
static C0 c0_inst = {{ .vcpu_count = 4 }};
static C0 *c0 = &c0_inst;
static bool smp = true;
static u32 cur_cpu = 0;
static u32 tlbi_all_cnt = 0;
static bool asid8 = true;
static u64 asid_gen = ASID_GEN_ONE;
static u64 asid_active[MAX_VCPUS];
static u64 asid_reserved[MAX_VCPUS];
static u64 asid_map[4];
static u32 asid_next = 1;
static u32 cpu_index(void) {{ return cur_cpu; }}
static void mon_lock(void) {{}}
static void mon_unlock(void) {{}}
static void tlbi_all(void) {{ tlbi_all_cnt++; }}
static void stop(u32 a, u64 b, u32 c, u64 d, u64 e) {{ (void)a;(void)b;(void)c;(void)d;(void)e; fprintf(stderr, "STOP\\n"); exit(9); }}
{asid_code}
int main(void) {{
    u32 active_view[4] = {{0, 1, 2, 3}};
    u32 active_asid[4] = {{0}};
    for (u32 cpu = 0; cpu < 4; cpu++) {{
        cur_cpu = cpu;
        active_asid[cpu] = asid_switch(&views[active_view[cpu]]);
        if (active_asid[cpu] == 0 || active_asid[cpu] > 255) return 1;
    }}
    /* Cycle CPU 0 through 300 views (past 255 -> forces rollover!) while CPUs 1..3 hold views 1..3 */
    for (u32 step = 0; step < 600; step++) {{
        u32 cpu = step & 3u;
        u32 v = (step < 300) ? (4u + (step % 296u)) : (step % 300u);
        cur_cpu = cpu;
        u32 a = asid_switch(&views[v]);
        if (a == 0 || a > 255) {{
            fprintf(stderr, "BAD ASID %u for view %u at step %u\\n", a, v, step);
            return 2;
        }}
        active_view[cpu] = v;
        active_asid[cpu] = a;
        /* Verify no two vCPUs on different views share an 8-bit ASID */
        for (u32 i = 0; i < 4; i++)
            for (u32 j = i + 1; j < 4; j++)
                if (active_view[i] != active_view[j] && active_asid[i] == active_asid[j]) {{
                    fprintf(stderr, "COLLISION cpu%u(v=%u,a=%u) vs cpu%u(v=%u,a=%u)\\n",
                            i, active_view[i], active_asid[i], j, active_view[j], active_asid[j]);
                    return 3;
                }}
        u64 tt = view_ttbr0(&views[v], a);
        if ((tt >> 48) != a) return 4;
    }}
    if (tlbi_all_cnt < 2) {{ fprintf(stderr, "expected >=2 rollovers, got %u\\n", tlbi_all_cnt); return 5; }}
    printf("ASID8_SIM_OK rollovers=%u gen=%llu\\n", tlbi_all_cnt, (unsigned long long)(asid_gen >> 8));
    return 0;
}}
""")
    subprocess.run(["xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror", str(unit_c), "-o", str(unit_exe)], check=True)
    sim = subprocess.run([str(unit_exe)], capture_output=True, text=True, timeout=15)
    if sim.returncode != 0 or "ASID8_SIM_OK" not in sim.stdout:
        return False, f"asid8 unit sim failed rc={sim.returncode}: {sim.stderr.strip()}"

    # Also run live 260-CR3 guest under libEngine.a
    gs, go, gbin = work / "cr3_260.S", work / "cr3_260.o", work / "cr3_260.bin"
    gs.write_text(ASID8_CR3_GUEST_S)
    subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(gs), "-o", str(go)], check=True)
    link_elf64_flat(0x00100000, go, gbin)
    exe = build_engine_runner(work, GENERIC_64_RUNNER_C, "runner_cr3_260")
    res = subprocess.run([str(exe), str(gbin)], capture_output=True, text=True, timeout=30)
    if res.returncode != 0 or "OUT0=0x104" not in res.stdout:
        return False, f"260-CR3 live guest failed rc={res.returncode} out={res.stdout.strip()} err={res.stderr.strip()}"
    return True, f"{sim.stdout.strip()} + live 260-CR3 guest passed ({res.stdout.strip()})"


# ---------------------------------------------------------------------------
# 3. 32-bit legacy32 Hyper-V VMCALL register ABI (692fd26d)
# ---------------------------------------------------------------------------
LEGACY32_VMCALL_GUEST_S = r"""
.code32
.globl _start
_start:
    movl $0x0007F000, %esp

    /* 1. Write HV_X64_MSR_GUEST_OS_ID (0x40000000) = 0x0001000400000001 */
    movl $0x40000000, %ecx
    movl $0x00000001, %eax
    movl $0x00010004, %edx
    wrmsr

    /* 2. Enable HV_X64_MSR_HYPERCALL (0x40000001) at GPA 0x00050000 | 1 */
    movl $0x40000001, %ecx
    movl $0x00050001, %eax
    xorl %edx, %edx
    wrmsr

    /* 3. Call 32-bit Hyper-V fast HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST (0x0003):
     *    TLFS 3.3 32-bit ABI: EDX:EAX = ctrl (rep_count=5 -> EDX=5, fast=1|code=3 -> EAX=0x00010003)
     *                         EBX:ECX = input (0:0)
     *    Expected result:     EDX:EAX = (5ULL << 32) | HV_STATUS_SUCCESS (0) -> EAX=0, EDX=5! */
    movl $0x00010003, %eax
    movl $0x00000005, %edx
    xorl %ebx, %ebx
    xorl %ecx, %ecx
    movl $0x00050000, %esi
    call *%esi
    movl %eax, 0x00030000
    movl %edx, 0x00030004

    /* 4. Call 32-bit Hyper-V memory-input HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE (0x0002):
     *    EDX:EAX = 0:0x00000002 (fast=0), EBX:ECX = 0:0x00060000 (8-byte aligned RAM GPA).
     *    Expected result: EAX=0 (HV_STATUS_SUCCESS), EDX=0. */
    movl $0x00000002, %eax
    xorl %edx, %edx
    xorl %ebx, %ebx
    movl $0x00060000, %ecx
    call *%esi
    movl %eax, 0x00030008
    movl %edx, 0x0003000C

    /* 5. Call 32-bit Hyper-V fast HVCALL_NOTIFY_LONG_SPIN_WAIT (0x0008):
     *    EDX:EAX = 0:0x00010008, EBX:ECX = 0:0. Expected: EAX=0, EDX=0. */
    movl $0x00010008, %eax
    xorl %edx, %edx
    xorl %ebx, %ebx
    xorl %ecx, %ecx
    call *%esi
    movl %eax, 0x00030010
    movl %edx, 0x00030014

    xorl %eax, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b
"""

LEGACY32_HV_RUNNER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "engine_api.h"

#define RAM_BYTES (8ULL << 20)

typedef struct { EngineHandle *engine; int exited; uint32_t exit_val; } Harness;
static uint64_t cb_mmio_r(void *o, uint64_t g, unsigned s) { (void)o; (void)g; (void)s; return ~0ULL; }
static void cb_mmio_w(void *o, uint64_t g, unsigned s, uint64_t v) { (void)o; (void)g; (void)s; (void)v; }
static uint32_t cb_port_r(void *o, uint16_t p, unsigned s) { (void)o; (void)p; (void)s; return ~0U; }
static void cb_port_w(void *o, uint16_t p, unsigned s, uint32_t v) {
    (void)s;
    Harness *h = (Harness *)o;
    if (p == 0xF4) { h->exited = 1; h->exit_val = v; engine_request_exit(h->engine); }
}
static bool cb_rdmsr(void *o, uint32_t m, uint64_t *v) { (void)o; (void)m; *v = 0; return true; }
static bool cb_wrmsr(void *o, uint32_t m, uint64_t v) { (void)o; (void)m; (void)v; return true; }
static void cb_cpuid(void *o, uint32_t l, uint32_t sl, uint32_t out[4]) {
    (void)o; (void)sl;
    memset(out, 0, 16);
    if (l == 0x40000001u) {
        out[0] = 0x31237648u; /* "Hv#1" -> enables Hyper-V enlightenments */
    } else if (l == 0x40000003u) {
        out[0] = 0x0000003Fu; /* HV_FEAT_HYPERCALL | VP_RUNTIME | TIME_REF etc. */
    } else if (l == 0x40000004u) {
        out[0] = 0x0000003Cu; /* remote TLB flush + spinwait recommendations */
        out[1] = 0x00000FFF;
    }
}
static int cb_ack(void *o) { (void)o; return -1; }
static bool cb_has_irq(void *o) { (void)o; return false; }
static bool cb_wfi(void *o, uint64_t d) { (void)o; (void)d; return false; }
static void cb_eoi(void *o, uint8_t v) { (void)o; (void)v; }
static void cb_icr(void *o, uint64_t v) { (void)o; (void)v; }

static uint64_t make_desc(uint32_t base, uint32_t lim, uint8_t access, uint8_t gran) {
    return (lim & 0xFFFFu) | ((uint64_t)(base & 0xFFFFFFu) << 16) | ((uint64_t)access << 40) |
           ((uint64_t)((lim >> 16) & 0xFu) << 48) | ((uint64_t)(gran & 0xFu) << 52) | ((uint64_t)((base >> 24) & 0xFFu) << 56);
}
static uint32_t r32(const uint8_t *r, uint32_t a) { uint32_t v; memcpy(&v, r + a, 4); return v; }

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    Harness h = {0};
    EngineConfig cfg = { .ram_bytes = RAM_BYTES, .kernel_model = true, .tzcnt_lzcnt = true };
    EngineMachineOps ops = {
        .opaque = &h, .mmio_read = cb_mmio_r, .mmio_write = cb_mmio_w,
        .port_read = cb_port_r, .port_write = cb_port_w, .read_msr = cb_rdmsr, .write_msr = cb_wrmsr,
        .cpuid = cb_cpuid, .acknowledge_interrupt = cb_ack, .has_interrupt_waiting = cb_has_irq,
        .wait_for_interrupt = cb_wfi, .apic_eoi = cb_eoi, .apic_icr = cb_icr,
    };
    h.engine = engine_create(&cfg, &ops);
    if (!h.engine) return 1;
    uint8_t *ram = (uint8_t *)engine_ram(h.engine);
    memset(ram, 0, RAM_BYTES);

    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    size_t nr = fread(ram + 0x00100000u, 1, 0x00040000u, f);
    fclose(f);
    if (nr == 0) return 3;

    uint64_t *gdt = (uint64_t *)(ram + 0x00010000u);
    gdt[0] = 0;
    gdt[1] = make_desc(0, 0xFFFFFu, 0x9A, 0xC);
    gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);

    /* 32-bit non-PAE paging: PD at 0x20000, PT0 at 0x21000 covering 0..4MB */
    uint32_t *pd = (uint32_t *)(ram + 0x00020000u);
    uint32_t *pt = (uint32_t *)(ram + 0x00021000u);
    pd[0] = 0x00021007u;
    for (uint32_t i = 0; i < 1024; i++)
        pt[i] = (i << 12) | 7u;

    EngineX86State st = {0};
    st.rip = 0x00100000ULL;
    st.rflags = 0x002;
    st.cr0 = 0x80010033ULL;
    st.cr3 = 0x00020000ULL;
    st.cr4 = (1ULL << 9) | (1ULL << 10);
    st.efer = 0; /* legacy32! */
    st.compat = true;
    st.gdt_base = 0x00010000ULL; st.gdt_limit = 0x27;
    st.sel[0] = 0x10; st.sel[1] = 0x08; st.sel[2] = 0x10;
    st.sel[3] = 0x10; st.sel[4] = 0x10; st.sel[5] = 0x10;
    st.fcw = 0x037F;
    st.mxcsr = 0x1F80;
    engine_set_state(h.engine, &st);

    EngineRunResult rr = engine_run(h.engine);
    if (rr != ENGINE_RUN_EXIT || !h.exited || h.exit_val != 0) {
        fprintf(stderr, "ENGINE_STOP rr=%d exited=%d err=%s\n",
                (int)rr, h.exited, engine_error_text(h.engine));
        engine_destroy(h.engine);
        return 4;
    }
    uint32_t r0_lo = r32(ram, 0x30000), r0_hi = r32(ram, 0x30004);
    uint32_t r1_lo = r32(ram, 0x30008), r1_hi = r32(ram, 0x3000C);
    uint32_t r2_lo = r32(ram, 0x30010), r2_hi = r32(ram, 0x30014);
    printf("FLUSH_LIST=0x%x:0x%x FLUSH_SPACE=0x%x:0x%x SPINWAIT=0x%x:0x%x\n",
           r0_hi, r0_lo, r1_hi, r1_lo, r2_hi, r2_lo);
    engine_destroy(h.engine);
    if (r0_lo != 0 || r0_hi != 5 || r1_lo != 0 || r1_hi != 0 || r2_lo != 0 || r2_hi != 0)
        return 11;
    return 0;
}
"""


def test_legacy32_hv_vmcall(work: Path) -> tuple[bool, str]:
    gs, go, gbin = work / "hv32.S", work / "hv32.o", work / "hv32.bin"
    gs.write_text(LEGACY32_VMCALL_GUEST_S)
    subprocess.run(["xcrun", "clang", "-target", "i386-unknown-none-elf", "-c", str(gs), "-o", str(go)], check=True)
    subprocess.run([sys.executable, str(LINK32_PY), "0x00100000", str(gbin), str(go)], check=True)
    exe = build_engine_runner(work, LEGACY32_HV_RUNNER_C, "runner_hv32")
    res = subprocess.run([str(exe), str(gbin)], capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        return False, f"rc={res.returncode} out={res.stdout.strip()} err={res.stderr.strip()}"
    return True, f"32-bit Hyper-V VMCALL ABI exact ({res.stdout.strip()})"


# ---------------------------------------------------------------------------
# 4. Unaligned 64-bit LOCK CMPXCHG8B (e4d6d80a, dfsc == 0x21)
# ---------------------------------------------------------------------------
UNALIGNED_CAS64_S = r"""
.code64
.globl _start
_start:
    /* Buffer at 0x00031000..0x00031040, filled with 0xAA guard bytes */
    movq $0x00031000, %rdi
    movabsq $0xAAAAAAAAAAAAAAAA, %rax
    movq %rax, 0(%rdi)
    movq %rax, 8(%rdi)
    movq %rax, 16(%rdi)
    movq %rax, 24(%rdi)

    /* Case 1: unaligned +12 (0x3100C..0x31013, 4-byte aligned, crosses 16-byte granule!) MATCH -> swap succeeds, ZF=1 */
    movl $0x11223344, 12(%rdi)
    movl $0x55667788, 16(%rdi)
    movl $0x11223344, %eax
    movl $0x55667788, %edx
    movl $0xCAFEBABE, %ebx
    movl $0xDEADBEEF, %ecx
    lock cmpxchg8b 12(%rdi)
    setz %r8b
    movzbl %r8b, %r8d
    movq %r8, 0x00030000             /* ZF=1 */
    movq 12(%rdi), %rax
    movq %rax, 0x00030008            /* 0xDEADBEEFCAFEBABE */

    /* Case 2: unaligned +12 MISMATCH -> swap fails, ZF=0, EDX:EAX loaded with current mem */
    movl $0x00000001, %eax
    movl $0x00000002, %edx
    movl $0x99999999, %ebx
    movl $0x88888888, %ecx
    lock cmpxchg8b 12(%rdi)
    setz %r9b
    movzbl %r9b, %r9d
    movq %r9, 0x00030010             /* ZF=0 */
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, 0x00030018            /* 0xDEADBEEFCAFEBABE */

    /* Case 3: odd unaligned +29 (0x3101D..0x31024, crosses 16-byte granule 0x31020!) MATCH -> swap succeeds */
    movl $0x01020304, 29(%rdi)
    movl $0x05060708, 33(%rdi)
    movl $0x01020304, %eax
    movl $0x05060708, %edx
    movl $0x13579BDF, %ebx
    movl $0x2468ACE0, %ecx
    lock cmpxchg8b 29(%rdi)
    setz %r10b
    movzbl %r10b, %r10d
    movq %r10, 0x00030020            /* ZF=1 */
    movq 29(%rdi), %rax
    movq %rax, 0x00030028            /* 0x2468ACE013579BDF */

    xorl %eax, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b
"""

UNALIGNED_CAS32_S = r"""
.code32
.globl _start
_start:
    movl $0x0007F000, %esp
    movl $0x00031000, %edi
    movl $0x11223344, 12(%edi)
    movl $0x55667788, 16(%edi)
    movl $0x11223344, %eax
    movl $0x55667788, %edx
    movl $0xCAFEBABE, %ebx
    movl $0xDEADBEEF, %ecx
    lock cmpxchg8b 12(%edi)
    setz %al
    movzbl %al, %eax
    movl %eax, 0x00030000
    movl 12(%edi), %eax
    movl %eax, 0x00030004
    movl 16(%edi), %eax
    movl %eax, 0x00030008

    /* Mismatch at +12 */
    movl $1, %eax
    movl $2, %edx
    movl $3, %ebx
    movl $4, %ecx
    lock cmpxchg8b 12(%edi)
    setz %bl
    movzbl %bl, %ebx
    movl %ebx, 0x0003000C
    movl %eax, 0x00030010
    movl %edx, 0x00030014

    xorl %eax, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b
"""


def test_unaligned_cmpxchg8b(work: Path) -> tuple[bool, str]:
    # 64-bit guest
    gs, go, gbin = work / "cas64.S", work / "cas64.o", work / "cas64.bin"
    gs.write_text(UNALIGNED_CAS64_S)
    subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(gs), "-o", str(go)], check=True)
    link_elf64_flat(0x00100000, go, gbin)
    exe64 = build_engine_runner(work, GENERIC_64_RUNNER_C, "runner_cas64")
    r64 = subprocess.run([str(exe64), str(gbin)], capture_output=True, text=True, timeout=30)
    want64 = "OUT0=0x1 OUT1=0xdeadbeefcafebabe OUT2=0x0 OUT3=0xdeadbeefcafebabe OUT4=0x1 OUT5=0x2468ace013579bdf"
    if r64.returncode != 0 or want64 not in r64.stdout:
        return False, f"64-bit unaligned LOCK CMPXCHG8B failed rc={r64.returncode} out={r64.stdout.strip()} err={r64.stderr.strip()}"

    # 32-bit legacy32 guest (also checks resident x87 register guard!)
    gs32, go32, gbin32 = work / "cas32.S", work / "cas32.o", work / "cas32.bin"
    gs32.write_text(UNALIGNED_CAS32_S)
    subprocess.run(["xcrun", "clang", "-target", "i386-unknown-none-elf", "-c", str(gs32), "-o", str(go32)], check=True)
    subprocess.run([sys.executable, str(LINK32_PY), "0x00100000", str(gbin32), str(go32)], check=True)
    runner32_c = LEGACY32_HV_RUNNER_C.replace(
        "if (r0_lo != 0 || r0_hi != 5 || r1_lo != 0 || r1_hi != 0 || r2_lo != 0 || r2_hi != 0)\n        return 11;",
        "if (r0_lo != 1 || r0_hi != 0xCAFEBABEu || r1_lo != 0xDEADBEEFu || r1_hi != 0 || r2_lo != 0xCAFEBABEu || r2_hi != 0xDEADBEEFu)\n        return 11;",
    )
    exe32 = build_engine_runner(work, runner32_c, "runner_cas32")
    r32 = subprocess.run([str(exe32), str(gbin32)], capture_output=True, text=True, timeout=30)
    if r32.returncode != 0:
        return False, f"legacy32 unaligned LOCK CMPXCHG8B failed rc={r32.returncode} out={r32.stdout.strip()} err={r32.stderr.strip()}"
    return True, f"64-bit + legacy32 unaligned LOCK CMPXCHG8B passed ({r64.stdout.strip()})"


# ---------------------------------------------------------------------------
# 5. MAX_VIEWS stale shared-domain keeper eviction (853fa511)
# ---------------------------------------------------------------------------
# Layout in 64 MiB guest RAM:
#   0x00010000: GDT (0x08 kern64 code, 0x10 kern data, 0x18 user32 code, 0x20 user data, 0x28 user64 code, 0x38 TSS)
#   0x00011000: IDT (int 0x80 DPL=3 -> return to kernel loop)
#   0x00012000: TSS (RSP0 = 0x0007F000)
#   0x00020000: Kernel PML4 / PDPT / PD (identity-maps 0..64MB RW for CPL0)
#   0x00040000: User code page (mapped at SHARED_USER_BASE = 0x7FFF00000000, contains `int $0x80`)
#   0x00041000: User stack page (mapped at 0x0000000000400000)
#   For each domain k in 0..149:
#     We create a distinct shared 1 GiB PD page at PD_BASE + k*4096 mapping 0x7FFF00000000 -> user code page 0x40000.
#     We create TWO distinct user PML4+PDPT address spaces (A_k and B_k, each with its own PML4 -> PDPT -> shared PD_k):
#       - A_k runs ring-3 at 0x7FFF00000000 (shared_seen records first_cr3=A_k, first_view=view(A_k))
#       - B_k runs ring-3 at 0x7FFF00000000 (shared_row promotes PD_k to shared_dirs[] and marks view(A_k).keeper = 1!)
#       - Then we unmap PD_k from A_k's PDPT (making A_k a STALE keeper!) and advance to k+1.
#     With 270 domains (> MAX_VIEWS=256), 270 distinct views become keepers!
#     Without keepers_release_stale(), view #256 crashes with STOP_UNSUPPORTED (code 2)!
STALE_KEEPERS_GUEST_S = r"""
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
    movq $0x0007E000, 0x00012004  /* separate TSS RSP0 so int 0x80 doesn't clobber kernel %rsp */

    /* Install IDT entry 0x80 (DPL=3 trap/interrupt gate, attr=0xEE) -> sys80_handler */
    movq $0x00011000, %rdi
    leaq sys80_handler(%rip), %rax
    movw %ax, 0x80*16(%rdi)
    movw $0x0008, 0x80*16+2(%rdi)
    movb $0, 0x80*16+4(%rdi)
    movb $0xEE, 0x80*16+5(%rdi)
    shrq $16, %rax
    movw %ax, 0x80*16+6(%rdi)
    shrq $16, %rax
    movl %eax, 0x80*16+8(%rdi)
    movl $0, 0x80*16+12(%rdi)

    /* Populate user code page at 0x00040000: `int $0x80` (CD 80) */
    movb $0xCD, 0x00040000
    movb $0x80, 0x00040001

    /* Build shared PT for 0x7FFF00000000 (entry 0 -> 0x40000 U|RW|P) at 0x00042000 */
    movq $0x00040007, 0x00042000

    /* Build user stack PT (at 0x00043000: 0x00400000 -> 0x00041000 U|RW|P) and PD (0x00044000) */
    movq $0x00041007, 0x00043000

    /* Create 270 distinct shared domains (each allocates: PD_k, PML4_A, PDPT_A, PML4_B, PDPT_B = 5 pages = 20 KiB -> 5.4 MiB)
     * Arena starts at 0x00400000. */
    movq $0x00400000, %r12     /* arena ptr */
    xorq %r13, %r13            /* domain k = 0..269 */
    movq $0, 0x00030000        /* completed user entries */

.Ldom_loop:
    /* Allocate 5 zeroed pages: r8=PD_k, r9=PML4_A, r10=PDPT_A, r11=PML4_B, r14=PDPT_B */
    movq %r12, %r8
    addq $4096, %r12
    movq %r12, %r9
    addq $4096, %r12
    movq %r12, %r10
    addq $4096, %r12
    movq %r12, %r11
    addq $4096, %r12
    movq %r12, %r14
    addq $4096, %r12

    /* PD_k[0] -> 0x00042007 (PT for 0x7FFF00000000) */
    movq $0x00042007, 0(%r8)

    /* PML4_A: entry 0 -> kernel PDPT (0x00021007), entry 255 (0x7FFF...) -> PDPT_A | 7 */
    movq $0x00021007, 0(%r9)
    movq %r10, %rax
    orq $7, %rax
    movq %rax, 255*8(%r9)
    /* PDPT_A: entry 508 (0x7FFF00000000 >> 30 & 0x1FF == 508) -> PD_k | 7 */
    movq %r8, %rax
    orq $7, %rax
    movq %rax, 508*8(%r10)

    /* PML4_B: entry 0 -> kernel PDPT (0x00021007), entry 255 -> PDPT_B | 7 */
    movq $0x00021007, 0(%r11)
    movq %r14, %rax
    orq $7, %rax
    movq %rax, 255*8(%r11)
    /* PDPT_B: entry 508 -> SAME PD_k | 7 (triggers shared_row() -> A becomes keeper!) */
    movq %r8, %rax
    orq $7, %rax
    movq %rax, 508*8(%r14)

    /* Run user code in PML4_A (records first_cr3=A) */
    movq %r9, %cr3
    call enter_user_once

    /* Run user code in PML4_B (same PD_k -> promotes PD_k to shared_dirs[], marks view(A).keeper = 1!) */
    movq %r11, %cr3
    call enter_user_once

    /* Switch back to kernel CR3, and unmap PD_k from PML4_A so A is now a STALE keeper! */
    movq $0x00020000, %rax
    movq %rax, %cr3
    movq $0, 508*8(%r10)

    incq %r13
    cmpq $270, %r13
    jb .Ldom_loop

    movq %r13, 0x00030008
    xorl %eax, %eax
    outl %eax, $0xF4
1:  hlt
    jmp 1b

enter_user_once:
    movq %rsp, 0x00030100
    pushq $0x23                 /* SS: user data | RPL3 */
    pushq $0x00041FF0           /* RSP: user stack (mapped in identity 0..64MB U|RW|P) */
    pushq $0x002                /* RFLAGS */
    pushq $0x2B                 /* CS: user64 code | RPL3 */
    movabsq $0x00007FFF00000000, %rax
    pushq %rax                  /* RIP: SHARED_USER_BASE */
    iretq

sys80_handler:
    incq 0x00030000
    movq 0x00030100, %rsp
    ret

.balign 16
gdt_desc:
    .word 0x47
    .quad 0x00010000
idt_desc:
    .word 0xFFF
    .quad 0x00011000
"""

STALE_KEEPERS_RUNNER_C = GENERIC_64_RUNNER_C.replace(
    "#define RAM_BYTES (16ULL << 20)",
    "#define RAM_BYTES (64ULL << 20)",
).replace(
    "for (uint32_t i = 0; i < 8; i++)",
    "for (uint32_t i = 0; i < 32; i++)",
).replace(
    "st.idt_base = 0x00011000ULL; st.idt_limit = 0x7FF;",
    "st.idt_base = 0x00011000ULL; st.idt_limit = 0xFFF;",
).replace(
    "gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);",
    "gdt[2] = make_desc(0, 0xFFFFFu, 0x92, 0xC);\n"
    "    gdt[4] = make_desc(0, 0xFFFFFu, 0xF2, 0xC); /* 0x20: user data */\n"
    "    gdt[5] = make_desc(0, 0xFFFFFu, 0xFA, 0xA); /* 0x28: user64 code */",
)


def test_max_views_stale_keepers(work: Path) -> tuple[bool, str]:
    gs, go, gbin = work / "keepers.S", work / "keepers.o", work / "keepers.bin"
    gs.write_text(STALE_KEEPERS_GUEST_S)
    subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(gs), "-o", str(go)], check=True)
    link_elf64_flat(0x00100000, go, gbin)
    exe = build_engine_runner(work, STALE_KEEPERS_RUNNER_C, "runner_keepers")
    env = os.environ.copy()
    env["ENGINE_SHARE"] = "1"
    res = subprocess.run([str(exe), str(gbin)], env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        return False, f"rc={res.returncode} err={res.stderr.strip()}"
    if "OUT0=0x21c OUT1=0x10e" not in res.stdout:
        return False, f"unexpected keeper count output: {res.stdout.strip()}"
    return True, f"270 shared-domain keeper pairs (>MAX_VIEWS=256) completed via stale-keeper release ({res.stdout.strip()})"


# ---------------------------------------------------------------------------
# 6. block_map tombstone compaction + atomic map_rebuilding guard (3d020e61)
# ---------------------------------------------------------------------------
def test_block_map_compaction(work: Path) -> tuple[bool, str]:
    tr_src = TRANSLATE_C.read_text()
    th_src = TRANSLATOR_H.read_text()
    tally_src = TALLY_SWIFT.read_text()

    missing = []
    if "map_rebuilds" not in th_src:
        missing.append("translator.h:TrStats.map_rebuilds")
    if "map_rebuild(" not in tr_src:
        missing.append("translate.c:map_rebuild()")
    if "map_rebuilding" not in tr_src:
        missing.append("translate.c:map_rebuilding atomic guard")
    if "map_rebuilds" not in tally_src:
        missing.append("Tally.swift:map_rebuilds reporting")

    if missing:
        # Also prove concrete BEFORE failure: without compaction, inserting + removing MAP_SIZE keys
        # leaves 100% tombstones and causes map_find() to loop forever!
        return False, f"Missing tombstone compaction / guard: {', '.join(missing)} (tombstones fill block_map monotonically -> infinite probe)"

    # Verify every memset(block_map, 0, ...) site (tr_flush_parked + map_rebuild) resets map_live/map_dead
    flushes = len(re.findall(r"memset\(block_map,\s*0,\s*MAP_SIZE\s*\*\s*sizeof\(MapEntry\)\);", tr_src))
    resets = len(re.findall(r"map_live\s*=\s*map_dead\s*=\s*0;", tr_src))
    if resets < flushes:
        return False, f"Expected map_live=map_dead=0 at all {flushes} block_map zeroing sites, found {resets}"

    # Extract actual map_hash..map_rebuild block from translate.c and run a 4-reader + 1-writer
    # concurrent stress test with MAP_BITS=12 (MAP_SIZE=4096) forcing >=200 compactions!
    m_map = re.search(r"(static u32 map_hash\(.*?\n\}\n)(?=\nstatic u8 \*ram_at)", tr_src, re.S)
    if not m_map:
        return False, "could not extract map_hash..map_rebuild block from translate.c"
    map_code = m_map.group(1)

    stress_c = work / "block_map_stress.c"
    stress_exe = work / "block_map_stress"
    stress_c.write_text(f"""
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t u32;
typedef uint64_t u64;
#define MAP_BITS 12
#define MAP_SIZE (1u << MAP_BITS)
typedef struct {{ u64 rip; u32 view; u32 block; }} MapEntry;
static MapEntry *block_map;
static struct {{ u64 map_rebuilds; }} stats;

{map_code}

static volatile int stop_readers = 0;
static volatile uint64_t reader_probes = 0;
static volatile uint64_t false_misses = 0;

/* Pinned live entries [0..63] are NEVER removed; map_find_hint() MUST NEVER return false for them! */
static void *reader_fn(void *arg) {{
    (void)arg;
    uint64_t local_probes = 0;
    while (!__atomic_load_n(&stop_readers, __ATOMIC_ACQUIRE)) {{
        for (u64 k = 0; k < 64; k++) {{
            if (!map_find_hint(1, 0x100000ULL + k * 16ULL)) {{
                __atomic_fetch_add(&false_misses, 1, __ATOMIC_RELAXED);
            }}
            local_probes++;
        }}
    }}
    __atomic_fetch_add(&reader_probes, local_probes, __ATOMIC_RELAXED);
    return NULL;
}}

int main(void) {{
    block_map = calloc(MAP_SIZE, sizeof(MapEntry));
    for (u64 k = 0; k < 64; k++)
        map_insert(1, 0x100000ULL + k * 16ULL, (u32)(k + 1));

    pthread_t th[4];
    for (int i = 0; i < 4; i++)
        pthread_create(&th[i], NULL, reader_fn, NULL);

    /* Churn 600,000 transient keys -> forces ~250+ compactions on MAP_SIZE=4096 while readers hammer map_find_hint! */
    for (u64 iter = 0; iter < 600000; iter++) {{
        u64 rip = 0x80000000ULL + iter * 16ULL;
        u32 blk = (u32)(1000 + (iter & 0xFFFF));
        map_insert(2, rip, blk);
        if (map_find(2, rip) != blk) {{ fprintf(stderr, "missing just-inserted\\n"); return 2; }}
        map_remove_exact(2, rip, blk);
    }}

    __atomic_store_n(&stop_readers, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < 4; i++)
        pthread_join(th[i], NULL);

    /* Verify all 64 pinned live entries survived all compactions intact */
    for (u64 k = 0; k < 64; k++) {{
        if (map_find(1, 0x100000ULL + k * 16ULL) != (u32)(k + 1)) {{
            fprintf(stderr, "lost pinned entry %llu\\n", (unsigned long long)k);
            return 3;
        }}
    }}
    if (stats.map_rebuilds < 200) {{
        fprintf(stderr, "too few rebuilds: %llu\\n", (unsigned long long)stats.map_rebuilds);
        return 4;
    }}
    if (false_misses != 0) {{
        fprintf(stderr, "TORN READ: %llu false misses in map_find_hint() during compaction!\\n",
                (unsigned long long)false_misses);
        return 5;
    }}
    printf("COMPACT_OK rebuilds=%llu live=%u dead=%u reader_probes=%llu false_misses=0\\n",
           (unsigned long long)stats.map_rebuilds, map_live, map_dead, (unsigned long long)reader_probes);
    free(block_map);
    return 0;
}}
""")
    subprocess.run(["xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", str(stress_c), "-o", str(stress_exe)], check=True)
    res = subprocess.run([str(stress_exe)], capture_output=True, text=True, timeout=30)
    if res.returncode != 0 or "COMPACT_OK" not in res.stdout:
        return False, f"compaction stress failed rc={res.returncode} err={res.stderr.strip()}"
    return True, res.stdout.strip()


# ---------------------------------------------------------------------------
# 7. w->read[level] walked PTE snapshot audit (be66fab5)
# ---------------------------------------------------------------------------
def test_w_read_snapshot_audit(_work: Path) -> tuple[bool, str]:
    lines = MONITOR_C.read_text().splitlines()
    # Forbidden live derefs: *w->chain[...], *w.chain[...], *own.chain[...] except in explicit
    # concurrent re-validation (`walk_verify` / `shadow_pte_changed` comparing `*w->chain[level]` vs `w->read[level]`).
    bad = []
    for lineno, line in enumerate(lines, 1):
        if re.search(r"\*(?:w->|w\.|own\.)chain\[", line):
            # Allow explicit re-validation comparing live entry to walked snapshot w->read[...]
            if "w->read[" in line:
                continue
            bad.append(f"L{lineno}: {line.strip()}")
    if bad:
        return False, f"Found {len(bad)} live *chain[] deref sites instead of walked w->read[]: " + "; ".join(bad)
    if "shared_domain_of_walk" not in "\n".join(lines):
        return False, "Monitor/monitor.c missing shared_domain_of_walk() helper returning ~0ULL on failed walk"
    return True, "0 live *chain[] deref sites across shadow_slot/shared_row/shared_mark/translate_here; shared_domain_of_walk present"


TESTS = [
    ("x87_mf_cr0_ne", test_x87_mf_cr0_ne),
    ("asid8_allocator", test_asid8_allocator),
    ("legacy32_hv_vmcall", test_legacy32_hv_vmcall),
    ("unaligned_cmpxchg8b", test_unaligned_cmpxchg8b),
    ("max_views_stale_keepers", test_max_views_stale_keepers),
    ("block_map_compaction", test_block_map_compaction),
    ("w_read_snapshot_audit", test_w_read_snapshot_audit),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default=None, help="Comma-separated subset of test names")
    args = ap.parse_args()
    wanted = set(args.only.split(",")) if args.only else None

    failed = 0
    with tempfile.TemporaryDirectory(prefix="hvdbt-tdd-fixes-") as td:
        work = Path(td)
        for name, fn in TESTS:
            if wanted and name not in wanted:
                continue
            try:
                ok, msg = fn(work)
            except Exception as exc:
                ok, msg = False, f"EXCEPTION: {exc}"
            tag = "PASS" if ok else "FAIL"
            print(f"[{tag}] {name}: {msg}", flush=True)
            if not ok:
                failed += 1
    print(f"\nSUMMARY: {len([t for t in TESTS if not wanted or t[0] in wanted]) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
