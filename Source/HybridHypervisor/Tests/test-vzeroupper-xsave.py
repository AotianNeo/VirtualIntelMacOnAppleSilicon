#!/usr/bin/env python3
"""VZEROUPPER must also clear the saved upper halves of YMM0..7.

A trap doesn't spill YMM0..7's upper halves once VZEROUPPER has marked them unused, so an XSAVE
after it wrote whatever the last trap had spilled, and the next XRSTOR made that live again.
Linux guests saw it as wrong strlen() results after a context switch.
"""
import os
import runpy
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HV = HERE.parent
LINK = runpy.run_path(str(HERE / "test-wow64-t2-borrow-gpr.py"))["link_elf64_flat"]
RUNNER = runpy.run_path(str(HERE / "test-t1-pair-fault.py"))["RUNNER"]
AREAS = {"before": 0x40000, "after": 0x41000, "restored": 0x42000}
ROUNDS = 3

GUEST = r"""
.code64
.globl _start
_start:
    movl $0x7f000, %esp
    movl $0x31000, %r12d
    movl $ROUNDS, %r13d
round:
""" + "".join(f"    vpcmpeqd %ymm{r}, %ymm{r}, %ymm{r}\n" for r in range(16)) + r"""
    movl $7, %eax
    xorl %edx, %edx
    xsave64 0x40000             /* spills the ones, and shows the test sees live upper halves */
    vzeroupper
    xsave64 0x41000             /* must store zeros */
""" + "".join(f"    vpcmpeqd %ymm{r}, %ymm{r}, %ymm{r}\n" for r in range(16)) + r"""
    xrstor64 0x41000            /* must overwrite the dirty ones back to zero */
    xsave64 0x42000             /* what a process gets back after a context switch */
    vzeroupper
    movl $0x40240, %esi
    xorl %ebx, %ebx
area:
    movl $-1, %r8d              /* 32-bit AND and OR across every dword of upper halves of 0..7, then 8..15 */
    xorl %r9d, %r9d
    movl $32, %ecx
1:  andl (%rsi), %r8d
    orl (%rsi), %r9d
    addq $4, %rsi
    decl %ecx
    jnz 1b
    movl %r8d, (%r12,%rbx,8)
    movl %r9d, 4(%r12,%rbx,8)
    incl %ebx
    testl $1, %ebx
    jnz area
    addq $0x1000-256, %rsi
    cmpl $6, %ebx
    jb area
    addq $64, %r12
    decl %r13d
    jnz round
    movl $0x1234, %eax
    outl %eax, $0xf4
1:  jmp 1b
"""
GUEST = GUEST.replace("$ROUNDS", f"${ROUNDS}")


def main():
    lib = HV / ".build/release/libEngine.a"
    if not lib.is_file():
        raise SystemExit("libEngine.a not found; run build.sh release first")
    runner = RUNNER
    for old, new in ((".tzcnt_lzcnt = false,", ".tzcnt_lzcnt = true,"), ("st.cr4 = (1ULL << 5) |", "st.cr4 = (1ULL << 18) | (1ULL << 5) |"), ("st.xcr0 = 1;", "st.xcr0 = 7;")):
        if old not in runner:
            raise SystemExit("FAIL: the shared runner changed")
        runner = runner.replace(old, new)
    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib/swift/macosx"
    with tempfile.TemporaryDirectory(prefix="hvdbt-vzeroupper-") as td:
        work = Path(td)
        guest_s, guest_o, guest_bin = work / "guest.S", work / "guest.o", work / "guest.bin"
        runner_c, exe = work / "runner.c", work / "runner"
        guest_s.write_text(GUEST)
        runner_c.write_text(runner)
        subprocess.run(["xcrun", "clang", "-target", "x86_64-unknown-none-elf", "-c", str(guest_s), "-o", str(guest_o)], check=True)
        LINK(0x00100000, guest_o, guest_bin)
        subprocess.run(["xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror", "-target", "arm64-apple-macosx11.0",
                        "-I", str(HV / "Sources/CEngine/include"), str(runner_c), str(lib), "-lc++", "-lpthread",
                        "-L", str(swift_libs), "-L/usr/lib/swift", "-lswiftCompatibility56",
                        "-lswiftCompatibilityConcurrency", "-Wl,-rpath,/usr/lib/swift",
                        "-framework", "Foundation", "-framework", "Hypervisor", "-o", str(exe)], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(HV / "Engine.entitlements"), str(exe)],
                       check=True, stderr=subprocess.DEVNULL)
        env = {k: v for k, v in os.environ.items() if not k.startswith("LC_HVDBT")}
        env["LC_HVDBT_NO_AOT"] = "1"
        out = subprocess.run([str(exe), str(guest_bin), str(ROUNDS)], env=env, timeout=30,
                             stdout=subprocess.PIPE, text=True, check=True).stdout
    rows = [[int(x, 16) for x in line.split()[1:]] for line in out.splitlines() if line.startswith("CASE ")]
    if len(rows) != ROUNDS:
        raise SystemExit(f"FAIL: {len(rows)} of {ROUNDS} rounds ran")
    bad = []
    for n, row in enumerate(rows):
        for a, area in enumerate(AREAS):
            for h, regs in enumerate(("ymm0-7", "ymm8-15")):
                got_and, got_or = row[(a * 2 + h) * 2:(a * 2 + h) * 2 + 2]
                if area == "before" and got_and != 0xFFFFFFFF or area != "before" and got_or != 0:
                    bad.append(f"round {n}, {area} VZEROUPPER, {regs}: and {got_and:#x} or {got_or:#x}")
    if bad:
        raise SystemExit("FAIL\n" + "\n".join(bad))
    print(f"PASS: {ROUNDS} rounds, VZEROUPPER's zeros survive XSAVE and XRSTOR")


if __name__ == "__main__":
    main()
