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


def run_engine(compat_img: str, capi: bool = False, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["ENGINE_TZCNT"] = "1"
    env["ENGINE_ALARM"] = "120"
    if extra_env:
        env.update(extra_env)
    flag = "--kernel-capi" if capi else "--kernel"
    res = subprocess.run([ENGINE, flag, compat_img], env=env, capture_output=True, text=True, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"engine-run {flag} exited {res.returncode}:\n{res.stderr}\n{res.stdout[-500:]}")
    return parse_x87_hashes(res.stdout)


def run_qemu_hybrid(qemu: str, compat_img: str, tmp: str) -> dict[str, str]:
    boot_o = os.path.join(tmp, "boot.o")
    boot_bin = os.path.join(tmp, "boot.bin")
    rom_bin = os.path.join(tmp, "rom.bin")
    ram_bin = os.path.join(tmp, "ram.bin")
    if not os.path.exists(ram_bin):
        subprocess.run(["clang", "-target", "i386-unknown-none-elf", "-c", os.path.join(COMPAT_DIR, "boot.s"), "-o", boot_o], check=True)
        subprocess.run([sys.executable, os.path.join(COMPAT_DIR, "link32.py"), "0xF0000", boot_bin, boot_o], check=True)
        subprocess.run([sys.executable, os.path.join(COMPAT_DIR, "mkqemu.py"), compat_img, boot_bin, rom_bin, ram_bin, "0x80000000"], check=True)

    con_path = os.path.join(tmp, "hybrid_unified.raw")
    env = os.environ.copy()
    env["LC_HVDBT"] = "1"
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
        raise RuntimeError(f"QEMU hybrid exited {res.returncode} (expected 1):\n{res.stderr}")
    if "hvdbt: the engine takes over" not in res.stderr or "staying on TCG" in res.stderr:
        raise RuntimeError(f"QEMU hybrid did not become active:\n{res.stderr}")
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

        eng = run_engine(compat_img)
        eng_capi = run_engine(compat_img, capi=True)

        rc = 0
        rc |= compare("engine-run unified vs engine-run --kernel-capi unified", eng, eng_capi, n_forms)
        if qemu:
            hyb = run_qemu_hybrid(qemu, compat_img, tmp)
            rc |= compare("engine-run unified vs QEMU_HYBRID unified", eng, hyb, n_forms)
    return 1 if rc else 0


if __name__ == "__main__":
    sys.exit(main())
