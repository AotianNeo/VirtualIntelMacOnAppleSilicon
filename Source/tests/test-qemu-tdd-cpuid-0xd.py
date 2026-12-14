#!/usr/bin/env python3
"""
Red -> Green TDD test for commit 41906499:
CPUID leaf 0xD subleaves >= 2 XSAVE component masking in target/i386/cpu.c.

Tests:
  1. Runtime QEMU check (-cpu Haswell,-avx):
     Queries CPUID(0xD, 0), CPUID(0xD, 1), CPUID(0xD, 2..9) from a bare-metal x86 ROM.
     Verifies that any subleaf c >= 2 not present in (XCR0_mask | XSS_mask) returns
     EAX=EBX=ECX=EDX=0 (specifically subleaf 2 YMM_Hi128 when AVX is disabled).
  2. Source/64-bit component mask check (cpu.c:case 0xD):
     Verifies that subleaves >= 2 check the full 64-bit x86_cpu_xsave_xcr0_components(cpu) |
     x86_cpu_xsave_xss_components(cpu) mask with (1ULL << count) rather than only the 32-bit
     LO feature words with (1U << count) (which shifts UB for count >= 32 and ignores HI words).
"""
import os
import re
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
QEMU_BIN = os.environ.get(
    "QEMU_BIN",
    os.path.join(REPO_ROOT, "Source", "Build", "qemu-win-appkit", "qemu-system-x86_64"),
)
CPU_C = os.path.join(REPO_ROOT, "Source", "vendor", "qemu", "target", "i386", "cpu.c")

ROM_ASM = r"""
.code16
.section .text
.globl _start
_start:
    cli
    xor %ax, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x7000, %sp
    lgdtl %cs:gdt_desc
    mov %cr0, %eax
    or $1, %eax
    mov %eax, %cr0
    ljmpl $0x08, $(0xF0000 + pm32_entry)

.align 8
gdt:
    .quad 0x0000000000000000
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
gdt_desc:
    .word (3 * 8 - 1)
    .long (0xF0000 + gdt)

.code32
pm32_entry:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x00010000, %esp

    /* COM1 init */
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x80, %al; out %al, %dx
    mov $0x3F8, %dx; mov $0x01, %al; out %al, %dx
    mov $0x3F9, %dx; mov $0x00, %al; out %al, %dx
    mov $0x3FB, %dx; mov $0x03, %al; out %al, %dx

    /* Query CPUID(0xD, subleaf = 0..10) */
    xor %esi, %esi
leaf_loop:
    mov $0x0D, %eax
    mov %esi, %ecx
    cpuid
    /* Save registers on stack */
    push %edx
    push %ecx
    push %ebx
    push %eax

    /* Print "SUB=XX EAX=XXXXXXXX EBX=XXXXXXXX ECX=XXXXXXXX EDX=XXXXXXXX\n" */
    mov $'S', %al; call putc
    mov $'=', %al; call putc
    mov %esi, %eax; call puthex8
    mov $' ', %al; call putc
    pop %eax; call puthex32
    mov $' ', %al; call putc
    pop %eax; call puthex32
    mov $' ', %al; call putc
    pop %eax; call puthex32
    mov $' ', %al; call putc
    pop %eax; call puthex32
    mov $'\n', %al; call putc

    inc %esi
    cmp $11, %esi
    jb leaf_loop

    /* Also print CPUID(1).ECX and CPUID(7,0).ECX */
    mov $1, %eax
    xor %ecx, %ecx
    cpuid
    push %ecx
    mov $'F', %al; call putc
    mov $'1', %al; call putc
    mov $'=', %al; call putc
    pop %eax; call puthex32
    mov $'\n', %al; call putc

    mov $7, %eax
    xor %ecx, %ecx
    cpuid
    push %ecx
    mov $'F', %al; call putc
    mov $'7', %al; call putc
    mov $'=', %al; call putc
    pop %eax; call puthex32
    mov $'\n', %al; call putc

    mov $0xF4, %dx
    xor %al, %al
    out %al, %dx
1:  hlt
    jmp 1b

putc:
    push %edx
    push %eax
1:  mov $0x3FD, %dx
    in %dx, %al
    test $0x20, %al
    jz 1b
    pop %eax
    mov $0x3F8, %dx
    out %al, %dx
    pop %edx
    ret

puthex8:
    push %ecx
    push %ebx
    mov %eax, %ebx
    shl $24, %ebx
    mov $2, %ecx
    jmp puthex_common

puthex32:
    push %ecx
    push %ebx
    mov %eax, %ebx
    mov $8, %ecx
puthex_common:
1:  rol $4, %ebx
    mov %bl, %al
    and $0x0F, %al
    cmp $10, %al
    jb 2f
    add $('a' - 10), %al
    jmp 3f
2:  add $'0', %al
3:  call putc
    dec %ecx
    jnz 1b
    pop %ebx
    pop %ecx
    ret

.section .reset, "ax"
.code16
    ljmp $0xF000, $0x0000
"""

LINKER_SCRIPT = """
SECTIONS {
    . = 0x0000;
    .text : { *(.text) }
    . = 0xFFF0;
    .reset : { *(.reset) }
    . = 0x10000;
    .end : { BYTE(0x90); }
}
"""


def build_rom(tmpdir: str) -> str:
    asm_path = os.path.join(tmpdir, "rom.S")
    obj_path = os.path.join(tmpdir, "rom.o")
    ld_path = os.path.join(tmpdir, "rom.ld")
    rom_path = os.path.join(tmpdir, "rom.bin")
    with open(asm_path, "w") as f:
        f.write(ROM_ASM)
    with open(ld_path, "w") as f:
        f.write(LINKER_SCRIPT)
    subprocess.run(
        ["clang", "-target", "i386-none-elf", "-c", asm_path, "-o", obj_path],
        check=True,
    )
    subprocess.run(
        ["/opt/homebrew/bin/ld.lld", "--oformat=binary", "-T", ld_path, obj_path, "-o", rom_path],
        check=True,
    )
    with open(rom_path, "rb") as f:
        data = f.read()
    data = data[:65536].ljust(65536, b"\x00")
    with open(rom_path, "wb") as f:
        f.write(data)
    return rom_path


def run_cpuid_probe(rom_path: str, cpu_arg: str, extra_env: dict | None = None) -> dict:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    cmd = [
        QEMU_BIN,
        "-M", "pc",
        "-m", "16",
        "-accel", "tcg",
        "-cpu", cpu_arg,
        "-nodefaults",
        "-nographic",
        "-bios", rom_path,
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-chardev", "stdio,id=ser0",
        "-device", "isa-serial,chardev=ser0",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=env)
    subleaves = {}
    f1_ecx = 0
    f7_ecx = 0
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("S="):
            parts = line.split()
            sub = int(parts[0].split("=")[1], 16)
            regs = tuple(int(p, 16) for p in parts[1:5])
            subleaves[sub] = regs
        elif line.startswith("F1="):
            f1_ecx = int(line.split("=")[1], 16)
        elif line.startswith("F7="):
            f7_ecx = int(line.split("=")[1], 16)
    return {"subleaves": subleaves, "f1_ecx": f1_ecx, "f7_ecx": f7_ecx, "stdout": res.stdout, "stderr": res.stderr}


def check_cpu_c_64bit_xstate_mask() -> tuple[bool, str]:
    with open(CPU_C, "r") as f:
        src = f.read()
    m = re.search(
        r"else if \(count < ARRAY_SIZE\(x86_ext_save_areas\)\)\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}",
        src,
    )
    if not m:
        return False, "Could not locate CPUID 0xD subleaf >= 2 block in cpu.c"
    block = m.group(1)
    has_64bit_helpers = (
        "x86_cpu_xsave_xcr0_components(cpu)" in block
        and "x86_cpu_xsave_xss_components(cpu)" in block
        and "1ULL << count" in block
    )
    return has_64bit_helpers, block.strip()


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory(prefix="tdd_cpuid0xd_") as tmpdir:
        rom_path = build_rom(tmpdir)

        # 1. Runtime check: Haswell with AVX disabled (-avx) -> XCR0 bit 2 must be 0 & subleaf 2 must be all-zero
        r_noavx = run_cpuid_probe(rom_path, "Haswell,-avx")
        sub0 = r_noavx["subleaves"].get(0)
        sub1 = r_noavx["subleaves"].get(1)
        sub2 = r_noavx["subleaves"].get(2)
        if not sub0 or not sub2:
            print(f"FAIL: missing CPUID 0xD output: stdout={r_noavx['stdout']!r} stderr={r_noavx['stderr']!r}")
            return 1
        xcr0_mask = sub0[0] | (sub0[3] << 32)
        xss_mask = sub1[2] | (sub1[3] << 32)
        xstate = xcr0_mask | xss_mask
        print(
            f"[Haswell,-avx] F1.ECX=0x{r_noavx['f1_ecx']:08x} (XSAVE={(r_noavx['f1_ecx']>>26)&1}, AVX={(r_noavx['f1_ecx']>>28)&1}) "
            f"XCR0=0x{xcr0_mask:x} XSS=0x{xss_mask:x} "
            f"CPUID(0xD,2)=({sub2[0]:#x}, {sub2[1]:#x}, {sub2[2]:#x}, {sub2[3]:#x})"
        )
        if (xcr0_mask & (1 << 2)) != 0:
            failures.append(f"Haswell,-avx unexpectedly advertises XCR0 bit 2: 0x{xcr0_mask:x}")
        if sub2 != (0, 0, 0, 0):
            failures.append(f"Haswell,-avx leaked non-zero CPUID(0xD,2)={sub2}")

        # Verify ALL subleaves 2..10 match xstate mask
        for c in range(2, 11):
            regs = r_noavx["subleaves"][c]
            enabled = bool(xstate & (1 << c))
            if not enabled and regs != (0, 0, 0, 0):
                failures.append(f"Haswell,-avx leaked disabled CPUID(0xD,{c})={regs}")

        # 2. Runtime check: Haswell with AVX enabled -> subleaf 2 MUST be non-zero (size=0x100, offset=0x240)
        r_avx = run_cpuid_probe(rom_path, "Haswell")
        sub2_avx = r_avx["subleaves"].get(2)
        print(
            f"[Haswell]      F1.ECX=0x{r_avx['f1_ecx']:08x} (AVX={(r_avx['f1_ecx']>>28)&1}) "
            f"CPUID(0xD,2)=({sub2_avx[0]:#x}, {sub2_avx[1]:#x}, {sub2_avx[2]:#x}, {sub2_avx[3]:#x})"
        )
        if sub2_avx[:2] != (0x100, 0x240):
            failures.append(f"Haswell with AVX enabled expected (0x100, 0x240), got {sub2_avx}")

    # 3. 64-bit xstate helper check from commit 41906499
    ok_64, block = check_cpu_c_64bit_xstate_mask()
    print(f"[cpu.c 41906499 64-bit xstate mask check] ok={ok_64}")
    if not ok_64:
        failures.append(
            "cpu.c CPUID 0xD subleaf >= 2 uses 32-bit LO-only (1U << count) instead of 64-bit "
            "x86_cpu_xsave_xcr0_components(cpu) | x86_cpu_xsave_xss_components(cpu) with (1ULL << count):\n"
            f"{block}"
        )

    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        return 1

    print("PASS: CPUID 0xD subleaves >= 2 properly masked with 64-bit xcr0|xss components")
    return 0


if __name__ == "__main__":
    sys.exit(main())
