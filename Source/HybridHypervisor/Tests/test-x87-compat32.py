#!/usr/bin/env python3
"""Standalone 32-bit compatibility-mode x87 differential fuzz test.

Ported from samhenrigold@72a9bbbaa5 without modifying Tests/x86/compat/* or
changing run-all.sh's recorded TCG transcript hash. Builds a temporary compat
kernel image containing the 104 32-bit x87 arithmetic forms (D8/DC/DE register
forms C0..CF & E0..EF, plus D8/DC memory forms /0, /1, /4, /5) with x87 state
loading/saving (fuzz_load_x87 / fuzz_save_x87), then compares:
  1. engine-run --kernel (VAG_X87_MODE=accurate) vs QEMU LC_HVDBT=1 (VAG_X87_MODE=accurate)
  2. engine-run --kernel (VAG_X87_MODE=balanced) vs QEMU LC_HVDBT=1 (VAG_X87_MODE=balanced)

Usage:
  python3 Source/HybridHypervisor/Tests/test-x87-compat32.py [--no-qemu] [--qemu PATH]
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HV_ROOT = os.path.abspath(os.path.join(HERE, ".."))
REPO_ROOT = os.path.abspath(os.path.join(HV_ROOT, "..", ".."))
X86_DIR = os.path.join(HERE, "x86")
COMPAT_DIR = os.path.join(X86_DIR, "compat")
IMAGES_DIR = os.path.join(HV_ROOT, ".build", "images")
ENGINE = os.path.join(HV_ROOT, ".build", "release", "engine-run")

# 32-bit x87 arithmetic forms from samhenrigold@72a9bbbaa5 (104 forms total).
F_ALL = 1 | 4 | 0x10 | 0x40 | 0x80 | 0x800


def find_qemu(explicit):
    if explicit:
        return explicit
    env_q = os.environ.get("QEMU")
    if env_q and os.path.isfile(env_q) and os.access(env_q, os.X_OK):
        return env_q
    candidates = [
        os.path.join(REPO_ROOT, "Source", "Build", "qemu-win-appkit", "qemu-system-x86_64"),
        os.path.join(REPO_ROOT, "Source", "Build", "qemu-win-hvdbt", "qemu-system-x86_64"),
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


def patch_fuzz_support32(src: str) -> str:
    old_globl = ".globl fuzz_load, fuzz_load_fp, fuzz_save, fuzz_call, fuzz_st"
    new_globl = ".globl fuzz_load, fuzz_load_fp, fuzz_load_x87, fuzz_save, fuzz_save_x87, fuzz_call, fuzz_st"
    assert old_globl in src, "unexpected fuzz_support32.s header"
    src = src.replace(old_globl, new_globl, 1)

    old_fp = "fuzz_load_fp:\n"
    x87_load = """// A control word and `depth` registers, the last one loaded ST0, as the 64-bit fuzz has them.
fuzz_load_x87:
    movl $fuzz_x87_in, %eax
    fninit
    fldcw (%eax)
    movzbl 2(%eax), %ecx
    addl $16, %eax
1:
    testl %ecx, %ecx
    jz 2f
    fldt (%eax)
    addl $16, %eax
    decl %ecx
    jmp 1b
2:
fuzz_load_fp:
"""
    assert old_fp in src, "unexpected fuzz_support32.s fuzz_load_fp"
    src = src.replace(old_fp, x87_load, 1)

    old_save = "fuzz_save:\n"
    x87_save = """fuzz_save_x87:
    fxsave fuzz_x87_out
    fninit
fuzz_save:
"""
    assert old_save in src, "unexpected fuzz_support32.s fuzz_save"
    src = src.replace(old_save, x87_save, 1)

    old_bss = ".globl fuzz_x87_in, fuzz_x87_out // fuzz_driver.c names them; no form here uses them\nfuzz_x87_in: .space 1024\nfuzz_x87_out: .space 512"
    new_bss = ".globl fuzz_x87_in, fuzz_x87_out\n.p2align 4\nfuzz_x87_in: .space 1024\n.p2align 4\nfuzz_x87_out: .space 512"
    assert old_bss in src, "unexpected fuzz_support32.s x87 buffers"
    return src.replace(old_bss, new_bss, 1)


def generate_x87_forms32_s() -> tuple[str, int]:
    forms = []
    for esc in (0xD8, 0xDC, 0xDE):
        for m in list(range(0xC0, 0xD0)) + list(range(0xE0, 0xF0)):
            forms.append((f"x87 {esc:02x} {m:02x}", [f".byte {esc}, {m}"]))
    for esc in (0xD8, 0xDC):
        for reg in (0, 1, 4, 5):
            forms.append((f"x87 {esc:02x} /{reg} m", [f".byte {esc}, {0x45 | (reg << 3)}, 32"]))

    out = [".text", ".p2align 4"]
    for i, (_name, body) in enumerate(forms):
        out.append(f"Lf{i}:")
        out.append("  call fuzz_load_x87")
        out.extend("  " + b for b in body)
        out.append("  jmp fuzz_save_x87")
        out.append(".p2align 2")
    out.extend([".data", ".globl fuzz_table", ".p2align 2", "fuzz_table:"])
    for i, _ in enumerate(forms):
        out.append(f"  .long Lf{i}, Ln{i}, {F_ALL}, 2")
    out.append("  .long 0, 0, 0, 0")
    for i, (name, _) in enumerate(forms):
        esc_name = name.replace("\\", "\\\\").replace('"', '\\"')
        out.append(f'Ln{i}: .asciz "{esc_name}"')
    out.extend([".bss", ".globl moff_cell", "moff_cell: .space 8"])
    return "\n".join(out) + "\n", len(forms)


def build_compat_x87_image(tmp: str) -> tuple[str, int]:
    sysroot_inc = os.path.join(tmp, "sysroot")
    os.makedirs(os.path.join(sysroot_inc, "sys"), exist_ok=True)
    for h in ("stdio", "string", "inttypes", "math", "signal", "setjmp", "errno", "unistd", "sys/ucontext", "sys/mman"):
        with open(os.path.join(sysroot_inc, f"{h}.h"), "w") as f:
            f.write("#include <stdlib.h>\n")

    forms_s, n_forms = generate_x87_forms32_s()
    forms_s_path = os.path.join(tmp, "fuzz_forms32.s")
    with open(forms_s_path, "w") as f:
        f.write(forms_s)

    support_src = open(os.path.join(COMPAT_DIR, "fuzz_support32.s")).read()
    support_s_path = os.path.join(tmp, "fuzz_support32.s")
    with open(support_s_path, "w") as f:
        f.write(patch_fuzz_support32(support_src))

    # Minimal 32-bit user entry: only runs fuzz_main(0, 0) on mode == 100 and skips test-i386 on mode == 101.
    user32_c_path = os.path.join(tmp, "user32_x87.c")
    with open(user32_c_path, "w") as f:
        f.write(
            "extern void exit(int);\n"
            "int fuzz_main(unsigned long a0, unsigned long a1);\n"
            "void abort(void) { exit(4); }\n"
            "typedef unsigned long long u64_;\n"
            "static u64_ divmod(u64_ n, u64_ d, u64_ *rem) {\n"
            "    u64_ q = 0, r = 0;\n"
            "    for (int i = 63; i >= 0; i--) { r = r << 1 | (n >> i & 1); if (r >= d) { r -= d; q |= 1ULL << i; } }\n"
            "    *rem = r; return q;\n"
            "}\n"
            "u64_ __udivdi3(u64_ n, u64_ d) { u64_ r; return divmod(n, d, &r); }\n"
            "u64_ __umoddi3(u64_ n, u64_ d) { u64_ r; divmod(n, d, &r); return r; }\n"
            "void c_main(int mode) { exit(mode == 100 ? fuzz_main(0, 0) : 0); }\n"
        )

    f32 = [
        "clang", "-target", "i386-unknown-none-elf", "-march=pentium4", "-mfpmath=sse",
        "-fno-pic", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables", "-nostdlibinc", "-w",
        f"-I{os.path.join(COMPAT_DIR, 'sysroot')}", f"-I{sysroot_inc}", f"-I{X86_DIR}",
        "-Dflat_main=fuzz_main",
    ]
    run = lambda cmd: subprocess.run(cmd, check=True)
    run(["clang", "-target", "i386-unknown-none-elf", "-c", os.path.join(COMPAT_DIR, "user32.s"), "-o", os.path.join(tmp, "user32_s.o")])
    run(f32 + ["-c", user32_c_path, "-o", os.path.join(tmp, "user32_c.o")])
    run(f32 + ["-c", os.path.join(X86_DIR, "fuzz_driver.c"), "-o", os.path.join(tmp, "fuzz_driver32.o")])
    run(f32 + ["-c", os.path.join(X86_DIR, "flatlibc.c"), "-o", os.path.join(tmp, "flatlibc32.o")])
    run(["clang", "-target", "i386-unknown-none-elf", "-c", forms_s_path, "-o", os.path.join(tmp, "fuzz_forms32.o")])
    run(["clang", "-target", "i386-unknown-none-elf", "-c", support_s_path, "-o", os.path.join(tmp, "fuzz_support32.o")])

    user_bin = os.path.join(tmp, "compat_user.bin")
    run([
        sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0x100000", user_bin,
        os.path.join(tmp, "user32_s.o"), os.path.join(tmp, "user32_c.o"),
        os.path.join(tmp, "fuzz_driver32.o"), os.path.join(tmp, "fuzz_forms32.o"),
        os.path.join(tmp, "fuzz_support32.o"), os.path.join(tmp, "flatlibc32.o"),
    ])
    # ckernel.c's T_REP_RESUME copies 200000 bytes from user_blob.
    if os.path.getsize(user_bin) < 256 * 1024:
        with open(user_bin, "ab") as f:
            f.write(b"\x00" * (256 * 1024 - os.path.getsize(user_bin)))

    run(["clang", "-target", "i386-unknown-none-elf", "-c", os.path.join(COMPAT_DIR, "kernel32.s"), "-o", os.path.join(tmp, "kernel32.o")])
    kernel32_bin = os.path.join(tmp, "compat_kernel32.bin")
    run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0x700000", kernel32_bin, os.path.join(tmp, "kernel32.o")])

    kflags = [
        "clang", "-target", "x86_64-apple-macos10.9", "-march=x86-64", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-static", "-w",
        "-mno-implicit-float", "-fno-vectorize", "-fno-slp-vectorize",
    ]
    run(kflags + ["-c", os.path.join(COMPAT_DIR, "ckernel.c"), "-o", os.path.join(tmp, "ckernel.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9", "-c", os.path.join(X86_DIR, "kernel", "kentry.s"), "-o", os.path.join(tmp, "kentry.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9", f"-I{tmp}", "-c", os.path.join(COMPAT_DIR, "kstubs.s"), "-o", os.path.join(tmp, "ckstubs.o")])

    compat_img = os.path.join(tmp, "compat_x87")
    run([
        "ld", "-arch", "x86_64", "-preload", "-e", "_kstart", "-no_uuid", "-pagezero_size", "0",
        "-segaddr", "__TEXT", "0xFFFF800000100000", "-segaddr", "__DATA", "0xFFFF800000800000",
        "-o", compat_img,
        os.path.join(tmp, "kentry.o"), os.path.join(tmp, "ckernel.o"), os.path.join(tmp, "ckstubs.o"),
    ])
    return compat_img, n_forms


def parse_x87_hashes(text: str) -> dict[str, str]:
    hashes = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+([0-9a-fA-F]{16})\s+(x87 .+)$", line)
        if m:
            hashes[m.group(3).strip()] = m.group(2).lower()
    return hashes


def run_engine(compat_img: str, mode: str, capi: bool = False, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["ENGINE_TZCNT"] = "1"
    env["ENGINE_ALARM"] = "120"
    env["VAG_X87_MODE"] = mode
    if extra_env:
        env.update(extra_env)
    flag = "--kernel-capi" if capi else "--kernel"
    res = subprocess.run([ENGINE, flag, compat_img], env=env, capture_output=True, text=True, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"engine-run {flag} ({mode}) exited {res.returncode}:\n{res.stderr}\n{res.stdout[-500:]}")
    return parse_x87_hashes(res.stdout)


def run_qemu_hybrid(qemu: str, compat_img: str, tmp: str, mode: str) -> dict[str, str]:
    boot_o = os.path.join(tmp, "boot.o")
    boot_bin = os.path.join(tmp, "boot.bin")
    rom_bin = os.path.join(tmp, "rom.bin")
    ram_bin = os.path.join(tmp, "ram.bin")
    if not os.path.exists(ram_bin):
        subprocess.run(["clang", "-target", "i386-unknown-none-elf", "-c", os.path.join(COMPAT_DIR, "boot.s"), "-o", boot_o], check=True)
        subprocess.run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0xF0000", boot_bin, boot_o], check=True)
        subprocess.run([sys.executable, os.path.join(COMPAT_DIR, "mkqemu.py"), compat_img, boot_bin, rom_bin, ram_bin, "0x80000000"], check=True)

    con_path = os.path.join(tmp, f"hybrid_{mode}.raw")
    env = os.environ.copy()
    env["LC_HVDBT"] = "1"
    env["VAG_X87_MODE"] = mode
    cmd = [
        qemu, "-display", "none", "-no-user-config", "-nodefaults",
        "-M", "pc", "-accel", "tcg,thread=multi", "-cpu", "max,vendor=GenuineIntel",
        "-smp", "1", "-m", "2G", "-bios", rom_bin,
        "-device", f"loader,file={ram_bin},addr=0x100000,force-raw=on",
        "-chardev", f"file,id=con,path={con_path}",
        "-device", "isa-debugcon,iobase=0xe9,chardev=con",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
    ]
    res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180)
    if res.returncode != 1:
        raise RuntimeError(f"QEMU hybrid ({mode}) exited {res.returncode} (expected 1):\n{res.stderr}")
    if "hvdbt: the engine takes over" not in res.stderr or "staying on TCG" in res.stderr:
        raise RuntimeError(f"QEMU hybrid ({mode}) did not become active:\n{res.stderr}")
    return parse_x87_hashes(open(con_path).read())


def compare(label: str, ref: dict[str, str], dut: dict[str, str], expected_n: int) -> int:
    if len(ref) != expected_n or len(dut) != expected_n:
        print(f"FAIL {label}: expected {expected_n} forms, got ref={len(ref)} dut={len(dut)}")
        return 1
    diffs = []
    for name in ref:
        if dut.get(name) != ref[name]:
            diffs.append((name, ref[name], dut.get(name)))
    if diffs:
        print(f"FAIL {label}: {len(diffs)}/{expected_n} form diffs:")
        for name, a, b in diffs[:20]:
            print(f"  {name}: ref={a} dut={b}")
        return len(diffs)
    print(f"PASS {label}: {expected_n}/{expected_n} forms match (0 diffs)")
    return 0


FSTP80_PF_USER32_S = r"""
.text
.globl _start
_start:
    // ebx = (kind << 28) | target_va
    // kind 0: FSTP m80 of double-cached 2.0 (fast path)
    // kind 1: FSTP m80 of raw 80-bit FLDPI (use_raw80 fast path)
    // kind 2: FSTP m80 of +Inf (slow path via call_monitor)
    // kind 3: FBSTP m80 of 123456.0 (STORE80 slow path)
    movl %ebx, %eax
    andl $0x0FFFFFFF, %eax
    shrl $28, %ebx
    fninit
    cmpl $0, %ebx
    je 10f
    cmpl $1, %ebx
    je 11f
    cmpl $2, %ebx
    je 12f
    // kind 3: FBSTP of 123456
    pushl $123456
    fildl (%esp)
    addl $4, %esp
    fbstp (%eax)
    jmp 99f
10: // kind 0: double-cached 2.0
    fld1
    fadd %st(0), %st(0)
    fstpt (%eax)
    jmp 99f
11: // kind 1: raw 80-bit pi
    fldpi
    fstpt (%eax)
    jmp 99f
12: // kind 2: +Inf in fp_d (forces store_m80_fast slow path via exp==0x7FF)
    pushl $0x7FF00000
    pushl $0x00000000
    fldl (%esp)
    addl $8, %esp
    fstpt (%eax)
99:
    movl $1, %eax
    xorl %ebx, %ebx
    int $0x80
1:  hlt
    jmp 1b
"""

FSTP80_PF_KSTUBS_S = r"""
.set USER_CS, 0x17
.set USER_DS, 0x1f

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
ISR 13, 1
ISR 14, 1
ISR 128, 0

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

.globl _enter_compat
_enter_compat:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, _resume_rsp(%rip)
    movw $USER_DS, %ax
    movw %ax, %ds
    movw %ax, %es
    xorl %eax, %eax
    movw %ax, %fs
    movw %ax, %gs
    pushq $USER_DS
    pushq %rsi
    pushq $0x202
    pushq $USER_CS
    pushq %rdi
    movq %rdx, %rbx
    iretq

.globl _return_from_user
_return_from_user:
    movq _resume_rsp(%rip), %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

.data
.p2align 3
.globl _resume_rsp
_resume_rsp: .quad 0

.const
.p2align 12
.globl _user_blob, _user_blob_end
_user_blob:
    .incbin "user32_pf.bin"
_user_blob_end:
.p2align 12
"""

FSTP80_PF_KERNEL_C = r"""
#include <stdbool.h>
#include <stdint.h>

#define PHYSMAP    0xFFFF880000000000ULL
#define P          1ULL
#define W          2ULL
#define U          4ULL
#define ADDR       0x000FFFFFFFFFF000ULL
#define UCODE      0x00100000ULL
#define USTACK_TOP 0x00200000ULL
#define TEST_P0    0x04000000ULL
#define TEST_P1    0x04001000ULL
#define KERNEL_LDT 0x40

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
static void mem_fill(void *p, uint8_t v, uint32_t n) {
    uint8_t *b = (uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) b[i] = v;
}
static __attribute__((noreturn)) void kexit(uint32_t code) { for (;;) outl(0xF4, code); }

static uint64_t next_frame, ram_size, g_root;
static inline uint64_t *phys(uint64_t pa) { return (uint64_t *)(PHYSMAP + pa); }
static uint64_t frame_alloc(void) {
    uint64_t f = next_frame; next_frame += 4096;
    if (next_frame > ram_size) { puts_("OOM\n"); kexit(90); }
    mem_fill(phys(f), 0, 4096);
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
static void map4k(uint64_t root, uint64_t va, uint64_t pa, uint64_t flags) {
    *pte_slot(root, va, true) = flags ? (pa | flags) : 0ULL;
    __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
}

static uint64_t gdt[10] __attribute__((aligned(16)));
static uint64_t ldt[8]  __attribute__((aligned(16)));
static struct { uint32_t r0; uint64_t rsp[3]; uint64_t r1; uint64_t ist[7]; uint64_t r2; uint16_t r3, iomap; } __attribute__((packed)) tss;
typedef struct { uint16_t off0, sel; uint8_t ist, attr; uint16_t off1; uint32_t off2, r; } __attribute__((packed)) Gate;
static Gate idt[256] __attribute__((aligned(16)));
static uint8_t kstack[32768] __attribute__((aligned(16)));
static uint64_t kernel_pml4[512] __attribute__((aligned(4096)));

extern char isr6[], isr13[], isr14[], isr128[], user_blob[], user_blob_end[];
extern void enter_compat(uint64_t eip, uint64_t esp, uint64_t ebx_arg);
extern __attribute__((noreturn)) void return_from_user(void);

static void set_gate(int v, void *h, int dpl) {
    uint64_t a = (uint64_t)h;
    idt[v] = (Gate){(uint16_t)a, 8, 0, (uint8_t)(0x8E | (dpl << 5)), (uint16_t)(a >> 16), (uint32_t)(a >> 32), 0};
}
static void setup_tables(void) {
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00CF92000000FFFFULL;
    uint64_t t = (uint64_t)&tss;
    gdt[6] = ((t & 0xffff) << 16) | (((t >> 16) & 0xff) << 32) | (0x89ULL << 40) | (((t >> 24) & 0xff) << 56) | (sizeof tss - 1);
    gdt[7] = t >> 32;
    uint64_t l = (uint64_t)ldt;
    gdt[8] = ((l & 0xffff) << 16) | (((l >> 16) & 0xff) << 32) | (0x82ULL << 40) | (((l >> 24) & 0xff) << 56) | (sizeof ldt - 1);
    gdt[9] = l >> 32;
    ldt[2] = 0x00CFFA000000FFFFULL;
    ldt[3] = 0x00CFF2000000FFFFULL;
    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) d = { sizeof gdt - 1, (uint64_t)gdt };
    __asm__ __volatile__("lgdt %0" : : "m"(d));
    __asm__ __volatile__("mov %0, %%ds\n mov %0, %%es\n mov %0, %%ss" : : "r"(0x10));
    __asm__ __volatile__("lldt %%ax" : : "a"(KERNEL_LDT));
    tss.rsp[0] = (uint64_t)kstack + sizeof kstack;
    __asm__ __volatile__("ltr %%ax" : : "a"(0x30));
    set_gate(6, isr6, 0);
    set_gate(13, isr13, 0);
    set_gate(14, isr14, 0);
    set_gate(128, isr128, 3);
    d.limit = sizeof idt - 1; d.base = (uint64_t)idt;
    __asm__ __volatile__("lidt %0" : : "m"(d));
}

typedef struct {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rdx, rcx, rbx, rax, vector, err, rip, cs, rflags, rsp, ss;
} Frame;

static uint8_t fx_snap[512] __attribute__((aligned(16)));
static volatile uint64_t g_last_vec, g_last_err, g_last_cr2;
static volatile uint32_t g_pf_count;
static uint64_t g_pa0, g_pa1;
static bool g_demand_replay;

static inline uint64_t read_cr2(void) {
    uint64_t v;
    __asm__ __volatile__("mov %%cr2, %0" : "=r"(v));
    return v;
}

void trap_dispatch(Frame *f) {
    if (f->vector == 14) {
        uint64_t cr2 = read_cr2();
        g_pf_count++;
        g_last_vec = 14;
        g_last_err = f->err;
        g_last_cr2 = cr2;
        if (g_demand_replay && g_pf_count == 1 && (cr2 & ~0xfffULL) == TEST_P1) {
            map4k(g_root, TEST_P1, g_pa1, P | W | U);
            return; // replay faulting FSTP/FBSTP
        }
        mem_fill(fx_snap, 0, sizeof fx_snap);
        __asm__ __volatile__("fxsave (%0)" : : "r"(fx_snap) : "memory");
        return_from_user();
    }
    if (f->vector == 128 && f->rax == 1) {
        g_last_vec = 128;
        mem_fill(fx_snap, 0, sizeof fx_snap);
        __asm__ __volatile__("fxsave (%0)" : : "r"(fx_snap) : "memory");
        return_from_user();
    }
    puts_("UNEXPECTED TRAP vec="); putu(f->vector);
    puts_(" rip=0x"); putx(f->rip); puts_(" err=0x"); putx(f->err); puts_("\n");
    kexit(99);
}

static uint32_t check_all_byte(const uint8_t *p, uint8_t want) {
    for (uint32_t i = 0; i < 4096; i++)
        if (p[i] != want)
            return i + 1;
    return 0;
}

void kmain(uint64_t ram) {
    ram_size = ram;
    next_frame = 32ULL << 20;
    setup_tables();

    uint64_t boot_root;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(boot_root));
    uint64_t *bp = phys(boot_root & ADDR);
    for (int i = 0; i < 512; i++) kernel_pml4[i] = bp[i];

    g_root = frame_alloc();
    uint64_t *r = phys(g_root);
    for (int i = 256; i < 512; i++) r[i] = kernel_pml4[i];
    uint64_t usize = (uint64_t)(user_blob_end - user_blob);
    for (uint64_t off = 0; off < usize + 4096; off += 4096) {
        uint64_t f = frame_alloc();
        if (off < usize) {
            uint64_t n = usize - off; if (n > 4096) n = 4096;
            uint8_t *dst = (uint8_t *)phys(f);
            for (uint64_t j = 0; j < n; j++) dst[j] = (uint8_t)user_blob[off + j];
        }
        map4k(g_root, UCODE + off, f, P | W | U);
    }
    for (uint64_t off = 0; off < 16384; off += 4096)
        map4k(g_root, USTACK_TOP - 16384 + off, frame_alloc(), P | W | U);

    g_pa0 = frame_alloc();
    g_pa1 = frame_alloc();
    __asm__ __volatile__("mov %0, %%cr3" : : "r"(g_root) : "memory");

    static const uint8_t want_st0[4][10] = {
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x40}, // 2.0
#if TEST_MODE_FAST
        {0x00, 0xC0, 0x68, 0x21, 0xA2, 0xDA, 0x0F, 0xC9, 0x00, 0x40}, // pi (53-bit f64 in fast mode)
#else
        {0x35, 0xC2, 0x68, 0x21, 0xA2, 0xDA, 0x0F, 0xC9, 0x00, 0x40}, // pi (exact 64-bit mantissa)
#endif
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0x7F}, // +Inf
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0xF1, 0x0F, 0x40}, // 123456.0
    };
    static const uint8_t want_mem[4][10] = {
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x40}, // 2.0
#if TEST_MODE_FAST
        {0x00, 0xC0, 0x68, 0x21, 0xA2, 0xDA, 0x0F, 0xC9, 0x00, 0x40}, // pi (53-bit f64 in fast mode)
#else
        {0x35, 0xC2, 0x68, 0x21, 0xA2, 0xDA, 0x0F, 0xC9, 0x00, 0x40}, // pi (exact 64-bit mantissa)
#endif
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xFF, 0x7F}, // +Inf
        {0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // BCD +123456
    };
    static const uint32_t offs[3] = {0xFF7, 0xFF8, 0xFFC};
    static const uint64_t perm_cases[4][4] = {
        // {p0_flags, p1_flags, expected_fault_page, require_pf_write}
        {P | W | U, 0,         TEST_P1, 0}, // P0=RW, P1=NP
        {P | W | U, P | U,     TEST_P1, 1}, // P0=RW, P1=RO
        {P | U,     P | W | U, TEST_P0, 1}, // P0=RO, P1=RW
        {0,         P | W | U, TEST_P0, 0}, // P0=NP, P1=RW
    };

    uint8_t *p0 = (uint8_t *)phys(g_pa0);
    uint8_t *p1 = (uint8_t *)phys(g_pa1);
    uint32_t fails = 0, checks = 0;

    for (uint32_t kind = 0; kind < 4; kind++) {
        for (uint32_t oi = 0; oi < 3; oi++) {
            uint32_t off = offs[oi];
            uint32_t va = (uint32_t)(TEST_P0 + off);
            uint32_t arg = (kind << 28) | va;

            // 1. Fault-precision checks across all 4 permission combinations.
            for (uint32_t ci = 0; ci < 4; ci++) {
                checks++;
                mem_fill(p0, 0xA5, 4096);
                mem_fill(p1, 0x5A, 4096);
                map4k(g_root, TEST_P0, g_pa0, perm_cases[ci][0]);
                map4k(g_root, TEST_P1, g_pa1, perm_cases[ci][1]);
                g_demand_replay = false;
                g_pf_count = 0;
                g_last_vec = 0;
                g_last_err = 0;
                g_last_cr2 = 0;
                enter_compat(UCODE, USTACK_TOP - 64, arg);

                uint32_t bad0 = check_all_byte(p0, 0xA5);
                uint32_t bad1 = check_all_byte(p1, 0x5A);
                uint16_t fsw = (uint16_t)fx_snap[2] | ((uint16_t)fx_snap[3] << 8);
                uint32_t top = (fsw >> 11) & 7u;
                uint8_t ftw = fx_snap[4];
                bool st0_ok = true;
                for (int b = 0; b < 10; b++)
                    if (fx_snap[32 + b] != want_st0[kind][b])
                        st0_ok = false;

                bool ok = (g_last_vec == 14) &&
                          ((g_last_cr2 & ~0xfffULL) == perm_cases[ci][2]) &&
                          (!perm_cases[ci][3] || (g_last_err & 2ULL) != 0) &&
                          (bad0 == 0) && (bad1 == 0) &&
                          (top == 7u) && (ftw == 0x80u) && st0_ok;
                if (!ok) {
                    fails++;
                    puts_("FAIL straddle-pf kind="); putu(kind);
                    puts_(" off=0x"); putx(off);
                    puts_(" case="); putu(ci);
                    puts_(" vec="); putu(g_last_vec);
                    puts_(" cr2=0x"); putx(g_last_cr2);
                    puts_(" err=0x"); putx(g_last_err);
                    puts_(" bad0="); putu(bad0);
                    puts_(" bad1="); putu(bad1);
                    puts_(" top="); putu(top);
                    puts_(" ftw=0x"); putx(ftw);
                    puts_(" st0_ok="); putu(st0_ok ? 1 : 0);
                    puts_("\n");
                }
            }

            // 2. Demand-paged replay: P0=RW, P1=NP -> #PF maps P1=RW -> replay writes exact 10B & pops ST(0).
            checks++;
            mem_fill(p0, 0xA5, 4096);
            mem_fill(p1, 0x5A, 4096);
            map4k(g_root, TEST_P0, g_pa0, P | W | U);
            map4k(g_root, TEST_P1, g_pa1, 0);
            g_demand_replay = true;
            g_pf_count = 0;
            g_last_vec = 0;
            enter_compat(UCODE, USTACK_TOP - 64, arg);

            uint16_t fsw = (uint16_t)fx_snap[2] | ((uint16_t)fx_snap[3] << 8);
            uint32_t top = (fsw >> 11) & 7u;
            uint8_t ftw = fx_snap[4];
            bool mem_ok = true;
            for (uint32_t b = 0; b < 10; b++) {
                uint32_t idx = off + b;
                uint8_t got = (idx < 4096) ? p0[idx] : p1[idx - 4096];
                if (got != want_mem[kind][b])
                    mem_ok = false;
            }
            if (g_last_vec != 128 || g_pf_count != 1 || !mem_ok || top != 0u || ftw != 0u) {
                fails++;
                puts_("FAIL straddle-replay kind="); putu(kind);
                puts_(" off=0x"); putx(off);
                puts_(" vec="); putu(g_last_vec);
                puts_(" pf="); putu(g_pf_count);
                puts_(" mem_ok="); putu(mem_ok ? 1 : 0);
                puts_(" top="); putu(top);
                puts_(" ftw=0x"); putx(ftw);
                puts_("\n");
            }
        }
    }

    if (fails == 0) {
        puts_("PASS fstp80-straddle-pf checks="); putu(checks); puts_("\n");
    } else {
        puts_("FAIL fstp80-straddle-pf fails="); putu(fails); puts_("\n");
    }
    kexit(fails ? 1 : 0);
}
"""


def run_fstp80_straddle_pf_regression(tmp: str) -> int:
    sub = os.path.join(tmp, "fstp80_pf")
    os.makedirs(sub, exist_ok=True)
    with open(os.path.join(sub, "user32_pf.s"), "w") as f:
        f.write(FSTP80_PF_USER32_S)
    with open(os.path.join(sub, "kstubs.s"), "w") as f:
        f.write(FSTP80_PF_KSTUBS_S)
    with open(os.path.join(sub, "kernel.c"), "w") as f:
        f.write(FSTP80_PF_KERNEL_C)

    run = lambda cmd: subprocess.run(cmd, check=True)
    run(["clang", "-target", "i386-unknown-none-elf", "-march=pentium4",
         "-c", os.path.join(sub, "user32_pf.s"), "-o", os.path.join(sub, "user32_pf.o")])
    user_bin = os.path.join(sub, "user32_pf.bin")
    run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0x100000", user_bin,
         os.path.join(sub, "user32_pf.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9",
         "-c", os.path.join(X86_DIR, "kernel", "kentry.s"), "-o", os.path.join(sub, "kentry.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9", f"-I{sub}",
         "-c", os.path.join(sub, "kstubs.s"), "-o", os.path.join(sub, "kstubs.o")])

    rc = 0
    for mode in ("accurate", "balanced", "fast"):
        kobj = os.path.join(sub, f"kernel_{mode}.o")
        img = os.path.join(sub, f"fstp80_pf_kernel_{mode}")
        run(["clang", "-target", "x86_64-apple-macos10.9", "-march=core2", "-O2",
             "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
             "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-static",
             "-mno-implicit-float", "-fno-vectorize", "-fno-slp-vectorize",
             f"-DTEST_MODE_FAST={1 if mode == 'fast' else 0}",
             "-c", os.path.join(sub, "kernel.c"), "-o", kobj])
        run(["ld", "-arch", "x86_64", "-preload", "-e", "_kstart", "-no_uuid", "-pagezero_size", "0",
             "-segaddr", "__TEXT", "0xFFFF800000100000", "-segaddr", "__DATA", "0xFFFF800000800000",
             "-o", img, os.path.join(sub, "kentry.o"), kobj, os.path.join(sub, "kstubs.o")])
        env = os.environ.copy()
        env["VAG_X87_MODE"] = mode
        env["ENGINE_ALARM"] = "60"
        res = subprocess.run([ENGINE, "--kernel", img], env=env, capture_output=True, text=True, timeout=60)
        if res.returncode != 0 or "PASS fstp80-straddle-pf" not in res.stdout:
            print(f"FAIL fstp80-straddle-pf ({mode}): rc={res.returncode}\n{res.stdout}\n{res.stderr}")
            rc = 1
        else:
            line = [ln for ln in res.stdout.splitlines() if "PASS fstp80-straddle-pf" in ln][-1]
            print(f"{line} ({mode})")
    return rc


FCMOV32_START_S = r"""
.text
.globl _start
_start:
    call fcmov_main
    movl %eax, %ebx
    movl $1, %eax
    int $0x80
1:  hlt
    jmp 1b
"""

FCMOV32_USER_C = r"""
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    uint32_t fails;
    uint32_t checks;
    uint32_t first_fail_id;
    uint32_t pad;
    uint64_t first_fail_got;
    uint64_t first_fail_want;
    uint64_t h_common;
    uint64_t h_ext80;
} FcmovResult;

#define RES ((volatile FcmovResult *)0x180000u)

static uint64_t g_h_common = 0xcbf29ce484222325ULL;
static uint64_t g_h_ext80 = 0xcbf29ce484222325ULL;
static uint32_t g_checks = 0, g_fails = 0, g_first_id = 0;
static uint64_t g_first_got = 0, g_first_want = 0;

static inline void mix64(uint64_t *h, uint64_t v) {
    *h ^= v;
    *h *= 0x100000001b3ULL;
}

static inline uint64_t d_bits(double d) {
    union { double d; uint64_t u; } u;
    u.d = d;
    return u.u;
}

static inline double u_double(uint64_t bits) {
    union { double d; uint64_t u; } u;
    u.u = bits;
    return u.d;
}

static void check_eq(uint32_t id, uint64_t got, uint64_t want, bool ext80) {
    g_checks++;
    mix64(ext80 ? &g_h_ext80 : &g_h_common, got);
    if (got != want) {
        if (!g_fails) {
            g_first_id = id;
            g_first_got = got;
            g_first_want = want;
        }
        g_fails++;
    }
}

static inline bool cc_taken(int cc, bool cf, bool zf, bool pf) {
    switch (cc) {
        case 0: return cf;            // B  (DA C0..C7)
        case 1: return zf;            // E  (DA C8..CF)
        case 2: return cf || zf;      // BE (DA D0..D7)
        case 3: return pf;            // U  (DA D8..DF)
        case 4: return !cf;           // NB (DB C0..C7)
        case 5: return !zf;           // NE (DB C8..CF)
        case 6: return !cf && !zf;    // NBE(DB D0..D7)
        default: return !pf;          // NU (DB D8..DF)
    }
}

static inline bool byte_even_parity(uint8_t b) {
    b ^= b >> 4;
    b ^= b >> 2;
    b ^= b >> 1;
    return (b & 1u) == 0;
}

// 1. All 8 FCMOVcc after FCOMI / FUCOMI / FCOMIP / FUCOMIP across LT, EQ, GT, UN(NaN), -0.0==+0.0
//    in BOTH folded spans and standalone (pushfl/popfl barrier) paths, checking exact double bits and EFLAGS preservation.
#define RUN_FCOMI_CASE(CC_OP, CMP_OP, POP_CMP, STANDALONE, A, B, SRC, OUT_D, FL_BEFORE, FL_AFTER) do { \
    double _out = 0.0; \
    uint32_t _fb = 0, _fa = 0; \
    if (!(POP_CMP)) { \
        if (!(STANDALONE)) { \
            __asm__ volatile( \
                "fninit\n\tfldl %[b]\n\tfldl %[a]\n\t" \
                CMP_OP " %%st(1), %%st(0)\n\t" \
                CC_OP " %%st(1), %%st(0)\n\t" \
                "fstpl %[out]\n\tfstp %%st(0)\n\t" \
                "pushfl\n\tpopl %[fa]\n\t" \
                : [out] "=m"(_out), [fa] "=&r"(_fa) \
                : [a] "m"(A), [b] "m"(B) : "cc", "memory"); \
            _fb = _fa; \
        } else { \
            __asm__ volatile( \
                "fninit\n\tfldl %[b]\n\tfldl %[a]\n\t" \
                CMP_OP " %%st(1), %%st(0)\n\t" \
                "pushfl\n\tpopl %[fb]\n\tpushl %[fb]\n\tpopfl\n\t" \
                CC_OP " %%st(1), %%st(0)\n\t" \
                "pushfl\n\tpopl %[fa]\n\t" \
                "fstpl %[out]\n\tfstp %%st(0)\n\t" \
                : [out] "=m"(_out), [fb] "=&r"(_fb), [fa] "=&r"(_fa) \
                : [a] "m"(A), [b] "m"(B) : "cc", "memory"); \
        } \
    } else { \
        if (!(STANDALONE)) { \
            __asm__ volatile( \
                "fninit\n\tfldl %[src]\n\tfldl %[b]\n\tfldl %[a]\n\t" \
                CMP_OP " %%st(1), %%st(0)\n\t" \
                CC_OP " %%st(1), %%st(0)\n\t" \
                "fstpl %[out]\n\tfstp %%st(0)\n\t" \
                "pushfl\n\tpopl %[fa]\n\t" \
                : [out] "=m"(_out), [fa] "=&r"(_fa) \
                : [a] "m"(A), [b] "m"(B), [src] "m"(SRC) : "cc", "memory"); \
            _fb = _fa; \
        } else { \
            __asm__ volatile( \
                "fninit\n\tfldl %[src]\n\tfldl %[b]\n\tfldl %[a]\n\t" \
                CMP_OP " %%st(1), %%st(0)\n\t" \
                "pushfl\n\tpopl %[fb]\n\tpushl %[fb]\n\tpopfl\n\t" \
                CC_OP " %%st(1), %%st(0)\n\t" \
                "pushfl\n\tpopl %[fa]\n\t" \
                "fstpl %[out]\n\tfstp %%st(0)\n\t" \
                : [out] "=m"(_out), [fb] "=&r"(_fb), [fa] "=&r"(_fa) \
                : [a] "m"(A), [b] "m"(B), [src] "m"(SRC) : "cc", "memory"); \
        } \
    } \
    (OUT_D) = _out; (FL_BEFORE) = _fb; (FL_AFTER) = _fa; \
} while (0)

static void run_fcomi_one_cc(int cc, int cmp_kind, int standalone, double a, double b, double src,
                             double *out_d, uint32_t *fb, uint32_t *fa) {
    #define DISP_CC(CMP_S, IS_POP) do { \
        switch (cc) { \
            case 0: RUN_FCOMI_CASE("fcmovb",   CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
            case 1: RUN_FCOMI_CASE("fcmove",   CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
            case 2: RUN_FCOMI_CASE("fcmovbe",  CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
            case 3: RUN_FCOMI_CASE("fcmovu",   CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
            case 4: RUN_FCOMI_CASE("fcmovnb",  CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
            case 5: RUN_FCOMI_CASE("fcmovne",  CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
            case 6: RUN_FCOMI_CASE("fcmovnbe", CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
            default:RUN_FCOMI_CASE("fcmovnu",  CMP_S, IS_POP, standalone, a, b, src, *out_d, *fb, *fa); break; \
        } \
    } while (0)
    switch (cmp_kind) {
        case 0: DISP_CC("fcomi",   0); break;
        case 1: DISP_CC("fucomi",  0); break;
        case 2: DISP_CC("fcomip",  1); break;
        default:DISP_CC("fucomip", 1); break;
    }
    #undef DISP_CC
}

static void test_fcomi_all8(void) {
    double qnan = u_double(0x7FF8000000001234ULL);
    double mzero = u_double(0x8000000000000000ULL);
    double pzero = u_double(0x0000000000000000ULL);
    double pairs[5][2] = {
        {1.25, 4.5},     // LT: CF=1, ZF=0, PF=0
        {3.5, 3.5},      // EQ: CF=0, ZF=1, PF=0
        {7.5, -2.0},     // GT: CF=0, ZF=0, PF=0
        {qnan, 2.0},     // UN: CF=1, ZF=1, PF=1
        {mzero, pzero},  // EQ: -0.0 == +0.0, distinct sign bit
    };
    const bool exp_cf[5] = {true,  false, false, true,  false};
    const bool exp_zf[5] = {false, true,  false, true,  true};
    const bool exp_pf[5] = {false, false, false, true,  false};
    double src = -99.75;

    for (int p = 0; p < 5; p++) {
        for (int ck = 0; ck < 4; ck++) {
            bool is_pop = (ck >= 2);
            for (int st = 0; st < 2; st++) {
                for (int cc = 0; cc < 8; cc++) {
                    double out = 0.0;
                    uint32_t fb = 0, fa = 0;
                    run_fcomi_one_cc(cc, ck, st, pairs[p][0], pairs[p][1], src, &out, &fb, &fa);
                    bool take = cc_taken(cc, exp_cf[p], exp_zf[p], exp_pf[p]);
                    double init_st0 = is_pop ? pairs[p][1] : pairs[p][0];
                    double src_val = is_pop ? src : pairs[p][1];
                    double want = take ? src_val : init_st0;
                    uint32_t id = 10000u + (uint32_t)(p * 100 + ck * 20 + st * 10 + cc);
                    check_eq(id, d_bits(out), d_bits(want), false);
                    uint32_t want_fl = (exp_cf[p] ? 1u : 0u) | (exp_pf[p] ? 4u : 0u) | (exp_zf[p] ? 64u : 0u);
                    check_eq(id + 5000u, fa & 0x8D5u, want_fl, false);
                    check_eq(id + 6000u, (fa & 0x8D5u), (fb & 0x8D5u), false);
                }
            }
        }
    }
}

// 2. All 64 opcodes (8 conditions x ST(0..7)), taken & not-taken, folded & standalone, plus rotating runtime TOP 0..7.
typedef double (*StRunFn)(const double *vals, uint32_t a, uint32_t b);

#define DEF_ST_FN(NAME, INS_BYTES, BARRIER) \
static __attribute__((noinline)) double NAME(const double *vals, uint32_t a, uint32_t b) { \
    double out = 0.0; \
    __asm__ volatile( \
        "fninit\n\t" \
        "fldl 56(%[v])\n\tfldl 48(%[v])\n\tfldl 40(%[v])\n\tfldl 32(%[v])\n\t" \
        "fldl 24(%[v])\n\tfldl 16(%[v])\n\tfldl 8(%[v])\n\tfldl 0(%[v])\n\t" \
        "cmpl %[b], %[a]\n\t" \
        BARRIER \
        INS_BYTES "\n\t" \
        "fstpl %[out]\n\tfninit\n\t" \
        : [out] "=m"(out) \
        : [v] "r"(vals), [a] "r"(a), [b] "r"(b) \
        : "cc", "memory"); \
    return out; \
}

#define DEF_ST8_PAIR(PFX, ESC, BASE) \
    DEF_ST_FN(PFX##_f_0, ".byte " #ESC ", " #BASE "+0", "") \
    DEF_ST_FN(PFX##_f_1, ".byte " #ESC ", " #BASE "+1", "") \
    DEF_ST_FN(PFX##_f_2, ".byte " #ESC ", " #BASE "+2", "") \
    DEF_ST_FN(PFX##_f_3, ".byte " #ESC ", " #BASE "+3", "") \
    DEF_ST_FN(PFX##_f_4, ".byte " #ESC ", " #BASE "+4", "") \
    DEF_ST_FN(PFX##_f_5, ".byte " #ESC ", " #BASE "+5", "") \
    DEF_ST_FN(PFX##_f_6, ".byte " #ESC ", " #BASE "+6", "") \
    DEF_ST_FN(PFX##_f_7, ".byte " #ESC ", " #BASE "+7", "") \
    DEF_ST_FN(PFX##_s_0, ".byte " #ESC ", " #BASE "+0", "pushfl\n\tpopfl\n\t") \
    DEF_ST_FN(PFX##_s_1, ".byte " #ESC ", " #BASE "+1", "pushfl\n\tpopfl\n\t") \
    DEF_ST_FN(PFX##_s_2, ".byte " #ESC ", " #BASE "+2", "pushfl\n\tpopfl\n\t") \
    DEF_ST_FN(PFX##_s_3, ".byte " #ESC ", " #BASE "+3", "pushfl\n\tpopfl\n\t") \
    DEF_ST_FN(PFX##_s_4, ".byte " #ESC ", " #BASE "+4", "pushfl\n\tpopfl\n\t") \
    DEF_ST_FN(PFX##_s_5, ".byte " #ESC ", " #BASE "+5", "pushfl\n\tpopfl\n\t") \
    DEF_ST_FN(PFX##_s_6, ".byte " #ESC ", " #BASE "+6", "pushfl\n\tpopfl\n\t") \
    DEF_ST_FN(PFX##_s_7, ".byte " #ESC ", " #BASE "+7", "pushfl\n\tpopfl\n\t")

DEF_ST8_PAIR(st_b,   0xDA, 0xC0)
DEF_ST8_PAIR(st_e,   0xDA, 0xC8)
DEF_ST8_PAIR(st_be,  0xDA, 0xD0)
DEF_ST8_PAIR(st_u,   0xDA, 0xD8)
DEF_ST8_PAIR(st_nb,  0xDB, 0xC0)
DEF_ST8_PAIR(st_ne,  0xDB, 0xC8)
DEF_ST8_PAIR(st_nbe, 0xDB, 0xD0)
DEF_ST8_PAIR(st_nu,  0xDB, 0xD8)

#define ROW_F(P) { P##_f_0, P##_f_1, P##_f_2, P##_f_3, P##_f_4, P##_f_5, P##_f_6, P##_f_7 }
#define ROW_S(P) { P##_s_0, P##_s_1, P##_s_2, P##_s_3, P##_s_4, P##_s_5, P##_s_6, P##_s_7 }

static const StRunFn g_st_fns[2][8][8] = {
    { ROW_F(st_b), ROW_F(st_e), ROW_F(st_be), ROW_F(st_u), ROW_F(st_nb), ROW_F(st_ne), ROW_F(st_nbe), ROW_F(st_nu) },
    { ROW_S(st_b), ROW_S(st_e), ROW_S(st_be), ROW_S(st_u), ROW_S(st_nb), ROW_S(st_ne), ROW_S(st_nbe), ROW_S(st_nu) },
};

static void test_st0_to_st7_all8(void) {
    static const double vals[8] = {10.5, 20.5, 30.5, 40.5, 50.5, 60.5, 70.5, 80.5};
    // 4 (a,b) pairs for cmpl b, a (computes a - b):
    //   0: (1, 2) -> diff=0xFFFFFFFF (CF=1, ZF=0, PF=1)
    //   1: (1, 3) -> diff=0xFFFFFFFE (CF=1, ZF=0, PF=0)
    //   2: (5, 5) -> diff=0x00000000 (CF=0, ZF=1, PF=1)
    //   3: (5, 4) -> diff=0x00000001 (CF=0, ZF=0, PF=0)
    static const uint32_t ab[4][2] = {{1, 2}, {1, 3}, {5, 5}, {5, 4}};
    for (int st = 0; st < 2; st++) {
        for (int cc = 0; cc < 8; cc++) {
            for (int rm = 0; rm < 8; rm++) {
                for (int k = 0; k < 4; k++) {
                    uint32_t a = ab[k][0], b = ab[k][1];
                    uint32_t diff = a - b;
                    bool cf = a < b, zf = (diff == 0), pf = byte_even_parity((uint8_t)diff);
                    bool take = cc_taken(cc, cf, zf, pf);
                    double got = g_st_fns[st][cc][rm](vals, a, b);
                    double want = take ? vals[rm] : vals[0];
                    check_eq(20000u + (uint32_t)(st * 1000 + cc * 100 + rm * 10 + k), d_bits(got), d_bits(want), false);
                }
            }
        }
    }

    // Rotating runtime TOP (0..7) so dynamic res_dyn_xfer and alt_plan cover every physical d8..d15 slot.
    for (int rot = 0; rot < 8; rot++) {
        double x0 = 100.0 + rot, x1 = 200.0 + rot, x2 = 300.0 + rot;
        for (int take = 0; take < 2; take++) {
            double out = 0.0;
            uint32_t a = take ? 1u : 5u, b = 3u; // CF=1/0, PF=0/0
            __asm__ volatile(
                "fninit\n\t"
                "movl %[rot], %%ecx\n\t"
                "1:\n\ttestl %%ecx, %%ecx\n\tjz 2f\n\t"
                "fdecstp\n\tdecl %%ecx\n\tjmp 1b\n\t"
                "2:\n\t"
                "fldl %[x2]\n\tfldl %[x1]\n\tfldl %[x0]\n\t"
                "cmpl %[b], %[a]\n\t"
                "fcmovb %%st(1), %%st(0)\n\t"
                "fcmovnb %%st(2), %%st(0)\n\t"
                "fstpl %[out]\n\tfninit\n\t"
                : [out] "=m"(out)
                : [rot] "m"(rot), [x0] "m"(x0), [x1] "m"(x1), [x2] "m"(x2), [a] "r"(a), [b] "r"(b)
                : "ecx", "cc", "memory");
            // When take==1 (CF=1): fcmovb moves x1 into ST(0); fcmovnb does not move -> x1.
            // When take==0 (CF=0): fcmovb does not move; fcmovnb moves x2 into ST(0) -> x2.
            check_eq(25000u + (uint32_t)(rot * 2 + take), d_bits(out), d_bits(take ? x1 : x2), false);
        }
    }
}

// 3. Lazy integer flag producers (TEST, CMP, SUB) including odd/even parity + upper-byte noise + live GPR preservation.
static void test_int_flags_lazy_pf(void) {
    static const uint32_t test_vals[] = {
        0x00u, 0x01u, 0x03u, 0x07u, 0x0Fu, 0xFFu, 0xFEu,
        0x100u, 0x101u, 0x103u, 0x107u, 0x80000003u, 0x80000001u
    };
    double s0 = 11.25, s1 = -44.5;
    for (uint32_t i = 0; i < sizeof(test_vals) / sizeof(test_vals[0]); i++) {
        uint32_t v = test_vals[i];
        bool cf = false, zf = (v == 0), pf = byte_even_parity((uint8_t)v);
        double o[8] = {0};
        // Folded span with TEST directly before each FCMOVcc:
        __asm__ volatile(
            "fninit\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmovb   %%st(1), %%st(0)\n\tfstpl %[o0]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmove   %%st(1), %%st(0)\n\tfstpl %[o1]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmovbe  %%st(1), %%st(0)\n\tfstpl %[o2]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmovu   %%st(1), %%st(0)\n\tfstpl %[o3]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmovnb  %%st(1), %%st(0)\n\tfstpl %[o4]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmovne  %%st(1), %%st(0)\n\tfstpl %[o5]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmovnbe %%st(1), %%st(0)\n\tfstpl %[o6]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\ttestl %[v], %[v]\n\tfcmovnu  %%st(1), %%st(0)\n\tfstpl %[o7]\n\tfstp %%st(0)\n\t"
            : [o0] "=m"(o[0]), [o1] "=m"(o[1]), [o2] "=m"(o[2]), [o3] "=m"(o[3]),
              [o4] "=m"(o[4]), [o5] "=m"(o[5]), [o6] "=m"(o[6]), [o7] "=m"(o[7])
            : [s0] "m"(s0), [s1] "m"(s1), [v] "r"(v)
            : "cc", "memory");
        for (int cc = 0; cc < 8; cc++) {
            double want = cc_taken(cc, cf, zf, pf) ? s1 : s0;
            check_eq(30000u + i * 10u + (uint32_t)cc, d_bits(o[cc]), d_bits(want), false);
        }
    }

    // SUB inside folded span + live GPR (ebx, ecx, edx, esi, edi) and EFLAGS preservation check.
    static const uint32_t sub_pairs[6][2] = {
        {1, 2}, {1, 3}, {5, 5}, {5, 2}, {5, 4}, {0x205, 0x104}
    };
    for (int i = 0; i < 6; i++) {
        uint32_t a = sub_pairs[i][0], b = sub_pairs[i][1];
        uint32_t diff = a - b;
        bool cf = a < b, zf = (diff == 0), pf = byte_even_parity((uint8_t)diff);
        double o[8] = {0};
        uint32_t gpr_sum = 0;
        __asm__ volatile(
            "fninit\n\t"
            "movl $0x11223344, %%ecx\n\t"
            "movl $0x55667788, %%edx\n\t"
            "movl $0x99AABBCC, %%esi\n\t"
            "movl %[a], %%eax\n\tsubl %[b], %%eax\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmovb   %%st(1), %%st(0)\n\tfstpl %[o0]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmove   %%st(1), %%st(0)\n\tfstpl %[o1]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmovbe  %%st(1), %%st(0)\n\tfstpl %[o2]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmovu   %%st(1), %%st(0)\n\tfstpl %[o3]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmovnb  %%st(1), %%st(0)\n\tfstpl %[o4]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmovne  %%st(1), %%st(0)\n\tfstpl %[o5]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmovnbe %%st(1), %%st(0)\n\tfstpl %[o6]\n\tfstp %%st(0)\n\t"
            "fldl %[s1]\n\tfldl %[s0]\n\tfcmovnu  %%st(1), %%st(0)\n\tfstpl %[o7]\n\tfstp %%st(0)\n\t"
            "xorl %%ecx, %%eax\n\txorl %%edx, %%eax\n\txorl %%esi, %%eax\n\t"
            "movl %%eax, %[gsum]\n\t"
            : [o0] "=m"(o[0]), [o1] "=m"(o[1]), [o2] "=m"(o[2]), [o3] "=m"(o[3]),
              [o4] "=m"(o[4]), [o5] "=m"(o[5]), [o6] "=m"(o[6]), [o7] "=m"(o[7]),
              [gsum] "=m"(gpr_sum)
            : [a] "m"(a), [b] "m"(b), [s0] "m"(s0), [s1] "m"(s1)
            : "eax", "ecx", "edx", "esi", "cc", "memory");
        for (int cc = 0; cc < 8; cc++) {
            double want = cc_taken(cc, cf, zf, pf) ? s1 : s0;
            check_eq(35000u + (uint32_t)(i * 10 + cc), d_bits(o[cc]), d_bits(want), false);
        }
        uint32_t want_gsum = diff ^ 0x11223344u ^ 0x55667788u ^ 0x99AABBCCu;
        check_eq(36000u + (uint32_t)i, gpr_sum, want_gsum, false);
    }
}

// 4. FSW.C1 clearing, stack underflow (#IS) when empty (taken & not-taken, rm=0 & rm=1),
//    QNaN payload preservation, and d3d9.dll Red Valley SWVP FCOMI+FCMOVB/NB+FXCH folded loop.
static void test_c1_underflow_and_loop(void) {
    // 4a. FSW.C1 cleared by FCMOVcc after FXAM on -2.0 (which sets C1=1):
    double neg = -2.0, pos = 3.0;
    for (int take = 0; take < 2; take++) {
        uint16_t sw_f = 0xFFFF, sw_s = 0xFFFF, sw_self = 0xFFFF;
        uint32_t a = take ? 1u : 5u, b = 3u;
        __asm__ volatile(
            "fninit\n\tfldl %[pos]\n\tfldl %[neg]\n\tfxam\n\t"
            "cmpl %[b], %[a]\n\tfcmovb %%st(1), %%st(0)\n\tfnstsw %[swf]\n\tfninit\n\t"
            "fldl %[pos]\n\tfldl %[neg]\n\tfxam\n\t"
            "cmpl %[b], %[a]\n\tpushfl\n\tpopfl\n\tfcmovb %%st(1), %%st(0)\n\tfnstsw %[sws]\n\tfninit\n\t"
            "fldl %[neg]\n\tfxam\n\t"
            "cmpl %[b], %[a]\n\tfcmovb %%st(0), %%st(0)\n\tfnstsw %[sw0]\n\tfninit\n\t"
            : [swf] "=m"(sw_f), [sws] "=m"(sw_s), [sw0] "=m"(sw_self)
            : [neg] "m"(neg), [pos] "m"(pos), [a] "r"(a), [b] "r"(b)
            : "cc", "memory");
        check_eq(40000u + (uint32_t)take * 3u + 0u, (sw_f & 0x0200u), 0u, false);
        check_eq(40000u + (uint32_t)take * 3u + 1u, (sw_s & 0x0200u), 0u, false);
        check_eq(40000u + (uint32_t)take * 3u + 2u, (sw_self & 0x0200u), 0u, false);
    }

    // 4b. Stack underflow (#IS) on empty ST(0) or empty ST(i), BOTH when condition is true AND false!
    uint16_t sw_uf[5] = {0};
    __asm__ volatile(
        "fninit\n\tstc\n\tfcmovb %%st(1), %%st(0)\n\tfnstsw %[u0]\n\t"
        "fninit\n\tclc\n\tfcmovb %%st(1), %%st(0)\n\tfnstsw %[u1]\n\t"
        "fninit\n\tfld1\n\tclc\n\tfcmovnb %%st(1), %%st(0)\n\tfnstsw %[u2]\n\t"
        "fninit\n\tfld1\n\tstc\n\tfcmovnb %%st(1), %%st(0)\n\tfnstsw %[u3]\n\t"
        "fninit\n\tclc\n\tfcmovb %%st(0), %%st(0)\n\tfnstsw %[u4]\n\tfninit\n\t"
        : [u0] "=m"(sw_uf[0]), [u1] "=m"(sw_uf[1]), [u2] "=m"(sw_uf[2]), [u3] "=m"(sw_uf[3]), [u4] "=m"(sw_uf[4])
        : : "cc", "memory");
    for (int i = 0; i < 5; i++)
        check_eq(41000u + (uint32_t)i, sw_uf[i] & 0x0241u, 0x0041u, false); // IE=1, SF=1, C1=0

    // 4c. QNaN payload preservation across folded and standalone FCMOVB.
    double qnan_pay = u_double(0x7FF800000000CAFEULL), base = 1.0, out_q0 = 0.0, out_q1 = 0.0;
    __asm__ volatile(
        "fninit\n\tfldl %[q]\n\tfldl %[b]\n\tstc\n\tfcmovb %%st(1), %%st(0)\n\tfstpl %[o0]\n\tfstp %%st(0)\n\t"
        "fldl %[q]\n\tfldl %[b]\n\tstc\n\tpushfl\n\tpopfl\n\tfcmovb %%st(1), %%st(0)\n\tfstpl %[o1]\n\tfstp %%st(0)\n\t"
        : [o0] "=m"(out_q0), [o1] "=m"(out_q1) : [q] "m"(qnan_pay), [b] "m"(base) : "cc", "memory");
    check_eq(42000u, d_bits(out_q0), 0x7FF800000000CAFEULL, false);
    check_eq(42001u, d_bits(out_q1), 0x7FF800000000CAFEULL, false);

    // 4d. d3d9.dll Red Valley SWVP pattern: clamp/min-max folded loop using DA C1, DB C1, DA C2, DB C2 + FXCH + FCOMI.
    double lo = -1.5, hi = 2.25;
    for (int i = 0; i < 64; i++) {
        double v = ((double)(i - 32)) * 0.125;
        double out_clamp = 0.0, out_fxch = 0.0;
        __asm__ volatile(
            "fninit\n\t"
            "fldl %[hi]\n\tfldl %[lo]\n\tfldl %[v]\n\t" // ST0=v, ST1=lo, ST2=hi
            "fcomi %%st(1), %%st(0)\n\t"                 // compare v vs lo
            "fcmovb %%st(1), %%st(0)\n\t"                // DA C1: if v < lo -> ST0 = lo
            "fcomi %%st(2), %%st(0)\n\t"                 // compare ST0 vs hi
            "fcmovnbe %%st(2), %%st(0)\n\t"              // DB D2: if ST0 > hi -> ST0 = hi
            "fstpl %[oc]\n\tfstp %%st(0)\n\tfstp %%st(0)\n\t"
            // Same with FXCH + DB C1 + DA C2 + FCOMIP inside a single folded span:
            "fldl %[lo]\n\tfldl %[hi]\n\tfldl %[v]\n\t"  // ST0=v, ST1=hi, ST2=lo
            "fxch %%st(1)\n\t"                           // ST0=hi, ST1=v, ST2=lo
            "fcomi %%st(1), %%st(0)\n\t"                 // compare hi vs v
            "fcmovnb %%st(1), %%st(0)\n\t"               // DB C1: if hi >= v -> ST0 = v (min(v, hi))
            "fcomi %%st(2), %%st(0)\n\t"                 // compare ST0 vs lo
            "fcmovb %%st(2), %%st(0)\n\t"                // DA C2: if ST0 < lo -> ST0 = lo (max(ST0, lo))
            "fstpl %[of]\n\tfstp %%st(0)\n\tfstp %%st(0)\n\t"
            : [oc] "=m"(out_clamp), [of] "=m"(out_fxch)
            : [lo] "m"(lo), [hi] "m"(hi), [v] "m"(v)
            : "cc", "memory");
        double want = v < lo ? lo : (v > hi ? hi : v);
        check_eq(43000u + (uint32_t)i * 2u, d_bits(out_clamp), d_bits(want), false);
        check_eq(43000u + (uint32_t)i * 2u + 1u, d_bits(out_fxch), d_bits(want), false);
    }
}

// 5. 80-bit source and destination preservation via FLDPI (exact 80-bit in accurate & balanced; f64-rounded pi in fast).
static void test_ext80_pi(void) {
#if TEST_MODE_FAST
    static const uint8_t want_pi[10] = {0x00, 0xC0, 0x68, 0x21, 0xA2, 0xDA, 0x0F, 0xC9, 0x00, 0x40};
#else
    static const uint8_t want_pi[10] = {0x35, 0xC2, 0x68, 0x21, 0xA2, 0xDA, 0x0F, 0xC9, 0x00, 0x40};
#endif
    static const uint8_t want_15[10] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xFF, 0x3F}; // 1.5
    double d15 = 1.5;
    uint8_t out_taken[10] = {0}, out_nt[10] = {0}, out_keep80[10] = {0}, out_fold_fb[10] = {0};
    __asm__ volatile(
        "fninit\n\t"
        "fldpi\n\tfldl %[d15]\n\tstc\n\tpushfl\n\tpopfl\n\tfcmovb %%st(1), %%st(0)\n\tfstpt (%[o0])\n\tfstp %%st(0)\n\t"
        "fldpi\n\tfldl %[d15]\n\tstc\n\tpushfl\n\tpopfl\n\tfcmovnb %%st(1), %%st(0)\n\tfstpt (%[o1])\n\tfstp %%st(0)\n\t"
        "fldl %[d15]\n\tfldpi\n\tclc\n\tpushfl\n\tpopfl\n\tfcmovb %%st(1), %%st(0)\n\tfstpt (%[o2])\n\tfstp %%st(0)\n\t"
        "fldpi\n\tfldl %[d15]\n\tstc\n\tfcmovb %%st(1), %%st(0)\n\tfstpt (%[o3])\n\tfstp %%st(0)\n\t"
        : : [d15] "m"(d15), [o0] "r"(out_taken), [o1] "r"(out_nt), [o2] "r"(out_keep80), [o3] "r"(out_fold_fb)
        : "cc", "memory");
    for (int b = 0; b < 10; b++) {
        check_eq(50000u + (uint32_t)b, out_taken[b], want_pi[b], true);
        check_eq(50010u + (uint32_t)b, out_nt[b], want_15[b], true);
        check_eq(50020u + (uint32_t)b, out_keep80[b], want_pi[b], true);
        check_eq(50030u + (uint32_t)b, out_fold_fb[b], want_pi[b], true);
    }
}

int fcmov_main(void) {
    test_fcomi_all8();
    test_st0_to_st7_all8();
    test_int_flags_lazy_pf();
    test_c1_underflow_and_loop();
    test_ext80_pi();
    RES->fails = g_fails;
    RES->checks = g_checks;
    RES->first_fail_id = g_first_id;
    RES->first_fail_got = g_first_got;
    RES->first_fail_want = g_first_want;
    RES->h_common = g_h_common;
    RES->h_ext80 = g_h_ext80;
    return g_fails ? 1 : 0;
}
"""

FCMOV32_KSTUBS_S = FSTP80_PF_KSTUBS_S.replace("user32_pf.bin", "fcmov32_user.bin")

FCMOV32_KERNEL_C = r"""
#include <stdbool.h>
#include <stdint.h>

#define PHYSMAP    0xFFFF880000000000ULL
#define P          1ULL
#define W          2ULL
#define U          4ULL
#define ADDR       0x000FFFFFFFFFF000ULL
#define UCODE      0x00100000ULL
#define URES_VA    0x00180000ULL
#define USTACK_TOP 0x00200000ULL
#define KERNEL_LDT 0x40

static inline void outb(uint16_t port, uint8_t v) { __asm__ __volatile__("outb %0, %1" : : "a"(v), "Nd"(port)); }
static inline void outl(uint16_t port, uint32_t v) { __asm__ __volatile__("outl %0, %1" : : "a"(v), "Nd"(port)); }
static void putc_(char c) { outb(0xE9, (uint8_t)c); }
static void puts_(const char *s) { while (*s) putc_(*s++); }
static void putu(uint64_t v) {
    char b[24]; int n = 0;
    do { b[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (n) putc_(b[--n]);
}
static void putx16(uint64_t v) {
    for (int i = 60; i >= 0; i -= 4)
        putc_("0123456789abcdef"[(v >> i) & 15]);
}
static void mem_fill(void *p, uint8_t v, uint32_t n) {
    uint8_t *b = (uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) b[i] = v;
}
static __attribute__((noreturn)) void kexit(uint32_t code) { for (;;) outl(0xF4, code); }

static uint64_t next_frame, ram_size, g_root;
static inline uint64_t *phys(uint64_t pa) { return (uint64_t *)(PHYSMAP + pa); }
static uint64_t frame_alloc(void) {
    uint64_t f = next_frame; next_frame += 4096;
    if (next_frame > ram_size) { puts_("OOM\n"); kexit(90); }
    mem_fill(phys(f), 0, 4096);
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
static void map4k(uint64_t root, uint64_t va, uint64_t pa, uint64_t flags) {
    *pte_slot(root, va, true) = flags ? (pa | flags) : 0ULL;
    __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
}

static uint64_t gdt[10] __attribute__((aligned(16)));
static uint64_t ldt[8]  __attribute__((aligned(16)));
static struct { uint32_t r0; uint64_t rsp[3]; uint64_t r1; uint64_t ist[7]; uint64_t r2; uint16_t r3, iomap; } __attribute__((packed)) tss;
typedef struct { uint16_t off0, sel; uint8_t ist, attr; uint16_t off1; uint32_t off2, r; } __attribute__((packed)) Gate;
static Gate idt[256] __attribute__((aligned(16)));
static uint8_t kstack[32768] __attribute__((aligned(16)));
static uint64_t kernel_pml4[512] __attribute__((aligned(4096)));

extern char isr6[], isr13[], isr14[], isr128[], user_blob[], user_blob_end[];
extern void enter_compat(uint64_t eip, uint64_t esp, uint64_t ebx_arg);
extern __attribute__((noreturn)) void return_from_user(void);

static void set_gate(int v, void *h, int dpl) {
    uint64_t a = (uint64_t)h;
    idt[v] = (Gate){(uint16_t)a, 8, 0, (uint8_t)(0x8E | (dpl << 5)), (uint16_t)(a >> 16), (uint32_t)(a >> 32), 0};
}
static void setup_tables(void) {
    gdt[1] = 0x00AF9A000000FFFFULL;
    gdt[2] = 0x00CF92000000FFFFULL;
    uint64_t t = (uint64_t)&tss;
    gdt[6] = ((t & 0xffff) << 16) | (((t >> 16) & 0xff) << 32) | (0x89ULL << 40) | (((t >> 24) & 0xff) << 56) | (sizeof tss - 1);
    gdt[7] = t >> 32;
    uint64_t l = (uint64_t)ldt;
    gdt[8] = ((l & 0xffff) << 16) | (((l >> 16) & 0xff) << 32) | (0x82ULL << 40) | (((l >> 24) & 0xff) << 56) | (sizeof ldt - 1);
    gdt[9] = l >> 32;
    ldt[2] = 0x00CFFA000000FFFFULL;
    ldt[3] = 0x00CFF2000000FFFFULL;
    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) d = { sizeof gdt - 1, (uint64_t)gdt };
    __asm__ __volatile__("lgdt %0" : : "m"(d));
    __asm__ __volatile__("mov %0, %%ds\n mov %0, %%es\n mov %0, %%ss" : : "r"(0x10));
    __asm__ __volatile__("lldt %%ax" : : "a"(KERNEL_LDT));
    tss.rsp[0] = (uint64_t)kstack + sizeof kstack;
    __asm__ __volatile__("ltr %%ax" : : "a"(0x30));
    set_gate(6, isr6, 0);
    set_gate(13, isr13, 0);
    set_gate(14, isr14, 0);
    set_gate(128, isr128, 3);
    d.limit = sizeof idt - 1; d.base = (uint64_t)idt;
    __asm__ __volatile__("lidt %0" : : "m"(d));
}

typedef struct {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rdx, rcx, rbx, rax, vector, err, rip, cs, rflags, rsp, ss;
} Frame;

typedef struct {
    uint32_t fails;
    uint32_t checks;
    uint32_t first_fail_id;
    uint32_t pad;
    uint64_t first_fail_got;
    uint64_t first_fail_want;
    uint64_t h_common;
    uint64_t h_ext80;
} FcmovResult;

void trap_dispatch(Frame *f) {
    if (f->vector == 128 && f->rax == 1)
        return_from_user();
    puts_("UNEXPECTED TRAP vec="); putu(f->vector);
    puts_(" rip=0x"); putx16(f->rip); puts_(" err=0x"); putx16(f->err); puts_("\n");
    kexit(99);
}

void kmain(uint64_t ram) {
    ram_size = ram;
    next_frame = 32ULL << 20;
    setup_tables();

    uint64_t boot_root;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(boot_root));
    uint64_t *bp = phys(boot_root & ADDR);
    for (int i = 0; i < 512; i++) kernel_pml4[i] = bp[i];

    g_root = frame_alloc();
    uint64_t *r = phys(g_root);
    for (int i = 256; i < 512; i++) r[i] = kernel_pml4[i];
    uint64_t usize = (uint64_t)(user_blob_end - user_blob);
    for (uint64_t off = 0; off < usize + 4096; off += 4096) {
        uint64_t f = frame_alloc();
        if (off < usize) {
            uint64_t n = usize - off; if (n > 4096) n = 4096;
            uint8_t *dst = (uint8_t *)phys(f);
            for (uint64_t j = 0; j < n; j++) dst[j] = (uint8_t)user_blob[off + j];
        }
        map4k(g_root, UCODE + off, f, P | W | U);
    }
    uint64_t res_pa = frame_alloc();
    map4k(g_root, URES_VA, res_pa, P | W | U);
    for (uint64_t off = 0; off < 32768; off += 4096)
        map4k(g_root, USTACK_TOP - 32768 + off, frame_alloc(), P | W | U);

    __asm__ __volatile__("mov %0, %%cr3" : : "r"(g_root) : "memory");
    enter_compat(UCODE, USTACK_TOP - 64, 0);

    const FcmovResult *res = (const FcmovResult *)phys(res_pa);
    if (res->fails == 0) {
        puts_("PASS fcmov-compat32 checks="); putu(res->checks);
        puts_(" h_common="); putx16(res->h_common);
        puts_(" h_ext80="); putx16(res->h_ext80);
        puts_("\n");
    } else {
        puts_("FAIL fcmov-compat32 fails="); putu(res->fails);
        puts_(" checks="); putu(res->checks);
        puts_(" first_id="); putu(res->first_fail_id);
        puts_(" got=0x"); putx16(res->first_fail_got);
        puts_(" want=0x"); putx16(res->first_fail_want);
        puts_("\n");
    }
    kexit(res->fails ? 1 : 0);
}
"""


def parse_fcmov_line(text: str) -> tuple[int, str, str] | None:
    for line in text.splitlines():
        m = re.match(r"^PASS fcmov-compat32 checks=(\d+) h_common=([0-9a-f]{16}) h_ext80=([0-9a-f]{16})$", line.strip())
        if m:
            return int(m.group(1)), m.group(2), m.group(3)
    return None


def run_fcmov_compat32_regression(tmp: str, qemu: str | None) -> int:
    sub = os.path.join(tmp, "fcmov32")
    os.makedirs(sub, exist_ok=True)
    with open(os.path.join(sub, "start32.s"), "w") as f:
        f.write(FCMOV32_START_S)
    with open(os.path.join(sub, "fcmov32.c"), "w") as f:
        f.write(FCMOV32_USER_C)
    with open(os.path.join(sub, "kstubs.s"), "w") as f:
        f.write(FCMOV32_KSTUBS_S)
    with open(os.path.join(sub, "kernel.c"), "w") as f:
        f.write(FCMOV32_KERNEL_C)

    run = lambda cmd: subprocess.run(cmd, check=True)
    run(["clang", "-target", "i386-unknown-none-elf", "-march=pentium4",
         "-c", os.path.join(sub, "start32.s"), "-o", os.path.join(sub, "start32.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9",
         "-c", os.path.join(X86_DIR, "kernel", "kentry.s"), "-o", os.path.join(sub, "kentry.o")])
    run(["clang", "-target", "x86_64-apple-macos10.9", "-march=core2", "-O2",
         "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
         "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-static",
         "-mno-implicit-float", "-fno-vectorize", "-fno-slp-vectorize",
         "-c", os.path.join(sub, "kernel.c"), "-o", os.path.join(sub, "kernel.o")])

    imgs = {}
    for is_fast in (0, 1):
        tag = "fast" if is_fast else "std"
        uobj = os.path.join(sub, f"fcmov32_{tag}.o")
        ubin = os.path.join(sub, "fcmov32_user.bin")
        ksobj = os.path.join(sub, f"kstubs_{tag}.o")
        img = os.path.join(sub, f"fcmov32_kernel_{tag}")
        run(["clang", "-target", "i386-unknown-none-elf", "-march=pentium4", "-mfpmath=sse",
             "-fno-pic", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-fno-asynchronous-unwind-tables", f"-DTEST_MODE_FAST={is_fast}",
             "-c", os.path.join(sub, "fcmov32.c"), "-o", uobj])
        run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0x100000", ubin,
             os.path.join(sub, "start32.o"), uobj])
        run(["clang", "-target", "x86_64-apple-macos10.9", f"-I{sub}",
             "-c", os.path.join(sub, "kstubs.s"), "-o", ksobj])
        run(["ld", "-arch", "x86_64", "-preload", "-e", "_kstart", "-no_uuid", "-pagezero_size", "0",
             "-segaddr", "__TEXT", "0xFFFF800000100000", "-segaddr", "__DATA", "0xFFFF800000800000",
             "-o", img, os.path.join(sub, "kentry.o"), os.path.join(sub, "kernel.o"), ksobj])
        imgs[tag] = img

    def run_eng_case(label: str, img: str, mode: str, capi: bool = False, extra_env: dict[str, str] | None = None):
        env = os.environ.copy()
        env["VAG_X87_MODE"] = mode
        env["ENGINE_ALARM"] = "60"
        if extra_env:
            env.update(extra_env)
        flag = "--kernel-capi" if capi else "--kernel"
        res = subprocess.run([ENGINE, flag, img], env=env, capture_output=True, text=True, timeout=60)
        parsed = parse_fcmov_line(res.stdout) if res.returncode == 0 else None
        if not parsed:
            print(f"FAIL fcmov-compat32 ({label}): rc={res.returncode}\n{res.stdout}\n{res.stderr}")
            return None
        return parsed

    def run_qemu_case(label: str, img: str, mode: str):
        qdir = os.path.join(sub, f"qemu_{mode}")
        os.makedirs(qdir, exist_ok=True)
        boot_o = os.path.join(qdir, "boot.o")
        boot_bin = os.path.join(qdir, "boot.bin")
        rom_bin = os.path.join(qdir, "rom.bin")
        ram_bin = os.path.join(qdir, "ram.bin")
        run(["clang", "-target", "i386-unknown-none-elf", "-c", os.path.join(COMPAT_DIR, "boot.s"), "-o", boot_o])
        run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0xF0000", boot_bin, boot_o])
        run([sys.executable, os.path.join(COMPAT_DIR, "mkqemu.py"), img, boot_bin, rom_bin, ram_bin, "0x80000000"])
        con_path = os.path.join(qdir, "con.raw")
        env = os.environ.copy()
        env["LC_HVDBT"] = "1"
        env["VAG_X87_MODE"] = mode
        cmd = [
            qemu, "-display", "none", "-no-user-config", "-nodefaults",
            "-M", "pc", "-accel", "tcg,thread=multi", "-cpu", "max,vendor=GenuineIntel",
            "-smp", "1", "-m", "2G", "-bios", rom_bin,
            "-device", f"loader,file={ram_bin},addr=0x100000,force-raw=on",
            "-chardev", f"file,id=con,path={con_path}",
            "-device", "isa-debugcon,iobase=0xe9,chardev=con",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
        ]
        res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180)
        text = open(con_path).read() if os.path.exists(con_path) else ""
        parsed = parse_fcmov_line(text) if res.returncode == 1 else None
        if not parsed or "hvdbt: the engine takes over" not in res.stderr or "staying on TCG" in res.stderr:
            print(f"FAIL fcmov-compat32 ({label}): rc={res.returncode}\n{text}\n{res.stderr}")
            return None
        return parsed

    rc = 0
    results = {}
    cases = [
        ("engine accurate",             imgs["std"],  "accurate", False, None),
        ("engine balanced (folded)",    imgs["std"],  "balanced", False, None),
        ("engine balanced (dyn)",       imgs["std"],  "balanced", False, {"LC_HVDBT_X87_FOLD_MASK": "0"}),
        ("engine fast (folded)",        imgs["fast"], "fast",     False, None),
        ("engine fast (dyn)",           imgs["fast"], "fast",     False, {"LC_HVDBT_X87_FOLD_MASK": "0"}),
        ("capi accurate",               imgs["std"],  "accurate", True,  None),
        ("capi balanced",               imgs["std"],  "balanced", True,  None),
        ("capi fast",                   imgs["fast"], "fast",     True,  None),
    ]
    for label, img, mode, capi, extra_env in cases:
        r = run_eng_case(label, img, mode, capi=capi, extra_env=extra_env)
        if r is None:
            rc = 1
        else:
            results[label] = r

    if qemu:
        for mode, tag in (("accurate", "std"), ("balanced", "std"), ("fast", "fast")):
            label = f"QEMU_HYBRID {mode}"
            r = run_qemu_case(label, imgs[tag], mode)
            if r is None:
                rc = 1
            else:
                results[label] = r

    if rc == 0:
        ref_checks, ref_common, ref_ext80 = results["engine accurate"]
        ref_fast_ext80 = results["engine fast (folded)"][2]
        for label, (chk, hc, he) in results.items():
            if chk != ref_checks or hc != ref_common:
                print(f"FAIL fcmov-compat32 hash mismatch ({label}): got ({chk}, {hc}) != ref ({ref_checks}, {ref_common})")
                rc = 1
            want_e = ref_fast_ext80 if "fast" in label else ref_ext80
            if he != want_e:
                print(f"FAIL fcmov-compat32 ext80 hash mismatch ({label}): got {he} != want {want_e}")
                rc = 1
        if rc == 0:
            print(f"PASS fcmov-compat32 ({len(results)} configs, {ref_checks} checks each, h_common={ref_common}, h_ext80={ref_ext80}/{ref_fast_ext80})")
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(description="32-bit compatibility-mode x87 differential fuzz test")
    ap.add_argument("--no-qemu", action="store_true", help="Skip QEMU LC_HVDBT=1 comparison (engine-run self-checks only)")
    ap.add_argument("--qemu", default=None, help="Path to qemu-system-x86_64 binary")
    args = ap.parse_args()

    if not os.path.isfile(ENGINE):
        print(f"FAIL: missing {ENGINE}; run Source/HybridHypervisor/build.sh release first")
        return 2

    qemu = None if args.no_qemu else find_qemu(args.qemu)
    if not args.no_qemu and not qemu:
        print("FAIL: qemu-system-x86_64 not found (set QEMU=... or pass --qemu / --no-qemu)")
        return 2

    with tempfile.TemporaryDirectory(prefix="x87-compat32-") as tmp:
        compat_img, n_forms = build_compat_x87_image(tmp)
        print(f"Built standalone 32-bit x87 compat fuzz image ({n_forms} x87 forms x 256 rounds)")

        eng_acc = run_engine(compat_img, "accurate")
        eng_acc_capi = run_engine(compat_img, "accurate", capi=True)

        rc = 0
        rc |= compare("engine-run accurate vs engine-run --kernel-capi accurate", eng_acc, eng_acc_capi, n_forms)
        for mode in ("balanced", "fast"):
            rc |= compare(f"engine-run {mode} vs C API", run_engine(compat_img, mode),
                          run_engine(compat_img, mode, capi=True), n_forms)
        rc |= run_fstp80_straddle_pf_regression(tmp)
        rc |= run_fcmov_compat32_regression(tmp, qemu)
        if qemu:
            eng_bal = run_engine(compat_img, "balanced")
            hyb_acc = run_qemu_hybrid(qemu, compat_img, tmp, "accurate")
            hyb_bal = run_qemu_hybrid(qemu, compat_img, tmp, "balanced")
            rc |= compare("engine-run accurate vs QEMU_HYBRID accurate", eng_acc, hyb_acc, n_forms)
            rc |= compare("engine-run balanced vs QEMU_HYBRID balanced", eng_bal, hyb_bal, n_forms)
    return 1 if rc else 0


if __name__ == "__main__":
    sys.exit(main())
