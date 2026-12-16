#!/usr/bin/env python3
"""
Differential AVX-VNNI + CPUID(+avx-vnni) + Cross-ISA AOT Cache Isolation Verifier.
Verifies:
  1. QEMU CPUID(eax=7,ecx=1).eax bit 4 (avx-vnni) exposed cleanly ONLY when LC_HVDBT=1
     (auto-cleared safely when LC_HVDBT=0 pure TCG).
  2. Intel SDM bit-exactness across all 4 AVX-VNNI mnemonics (VPDPBUSD, VPDPBUSDS,
     VPDPWSSD, VPDPWSSDS) in 128-bit & 256-bit, reg/mem operands, d==n / d==s aliasing,
     128-bit upper-half zeroing, INT32_MAX/INT32_MIN saturation edges (including
     (-32768)*(-32768)*2 + (-100) for VPDPWSSDS), and hot-loop Tier-2 residency, under:
       - Native M5 (I8MM=1, DotProd=1, CSSC=1)
       - Simulated M1 (LC_HVDBT_NO_CSSC=1 LC_HVDBT_NO_I8MM=1)
       - Double ablation (LC_HVDBT_NO_CSSC=1 LC_HVDBT_NO_I8MM=1 LC_HVDBT_NO_ISA_DOT=1)
  3. Cross-ISA persistent AOT cache isolation between M5 and simulated M1 toggles.
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.environ.get(
    "VIM_ROOT",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")),
)
QEMU = os.environ.get(
    "QEMU",
    os.path.join(ROOT, "Source", "Build", "qemu-win-hvdbt", "qemu-system-x86_64"),
)
NASM = os.environ.get("NASM") or shutil.which("nasm") or "/opt/homebrew/bin/nasm"
LLD = os.environ.get("LLD") or shutil.which("ld.lld") or "/opt/homebrew/bin/ld.lld"


def u8(v):
    return v & 0xFF


def s8(v):
    v &= 0xFF
    return v - 256 if v >= 128 else v


def s16(v):
    v &= 0xFFFF
    return v - 65536 if v >= 32768 else v


def s32(v):
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def sat_s32(x):
    if x > 0x7FFFFFFF:
        return 0x7FFFFFFF
    if x < -0x80000000:
        return -0x80000000
    return x


def sdm_vpdp(op, dst_bytes, src1_bytes, src2_bytes, lanes_128=2):
    out = bytearray(32)
    n_dwords = lanes_128 * 4
    for j in range(n_dwords):
        d = struct.unpack_from("<i", dst_bytes, j * 4)[0]
        if op in ("vpdpbusd", "vpdpbusds"):
            acc = d
            for k in range(4):
                a = u8(src1_bytes[j * 4 + k])
                b = s8(src2_bytes[j * 4 + k])
                acc += a * b
            res = sat_s32(acc) if op == "vpdpbusds" else s32(acc)
        else:
            acc = d
            for k in range(2):
                a = struct.unpack_from("<h", src1_bytes, j * 4 + k * 2)[0]
                b = struct.unpack_from("<h", src2_bytes, j * 4 + k * 2)[0]
                acc += a * b
            res = sat_s32(acc) if op == "vpdpwssds" else s32(acc)
        struct.pack_into("<i", out, j * 4, res)
    # 128-bit VEX zeroes upper 128 bits; 256-bit fills all 32 bytes.
    return bytes(out)


def bytes_to_u64x4(b):
    return struct.unpack("<4Q", b)


def pack_u32x8(vals):
    return struct.pack("<8I", *(v & 0xFFFFFFFF for v in vals))


def pack_i16x16(vals):
    return struct.pack("<16h", *vals)


def pack_bytes32(vals):
    assert len(vals) == 32
    return bytes((v & 0xFF) for v in vals)


def initial_ymm(r):
    # Deterministic state matching test pattern with distinct upper/lower halves
    words = []
    seed = 0x10203041 + r * 0x01010101
    for i in range(8):
        seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
        words.append(seed)
    return struct.pack("<8I", *words)


MEM_DATA = {
    "mem_busd": pack_bytes32([
        255, 254, 128, 127, 0, 1, 2, 200,
        0xFE, 0x80, 0x7F, 0x03, 17, 33, 250, 99,
        129, 255, 0, 64, 15, 240, 100, 155,
        200, 201, 202, 203, 1, 255, 128, 127,
    ]),
    "mem_wssd": pack_i16x16([
        -32768, -32768, 32767, 32767, -32768, 32767, 0, -1,
        1000, -2000, 30000, -30000, 1234, -5678, 32767, -32768,
    ]),
    "mem_wssd_ones": pack_i16x16([
        -32768, -32768, -32768, 32767, -1, 1, 100, -200,
        -32768, -32768, 32767, -32767, 16384, 16384, -10, 20,
    ]),
    "mem_sat_dst_busds": pack_u32x8([
        0x7FFFFFF5, 0x8000000A, 0x7FFFFF00, 0x80000100,
        0x00001000, 0xFFFFF000, 0x7FFFFFFF, 0x80000000,
    ]),
    "mem_sat_u8": pack_bytes32([
        255, 255, 255, 255,  255, 255, 255, 255,
        200, 100, 50, 25,    255, 0, 128, 64,
        1, 2, 3, 4,          250, 251, 252, 253,
        255, 255, 255, 255,  255, 255, 255, 255,
    ]),
    "mem_sat_s8": pack_bytes32([
        127, 127, 127, 127,  0x80, 0x80, 0x80, 0x80,
        127, 127, 127, 127,  0x80, 0x80, 0x80, 0x80,
        10, -20, 30, -40,    -50, 60, -70, 80,
        127, 127, 127, 127,  0x80, 0x80, 0x80, 0x80,
    ]),
    "mem_sat_dst_wssds": pack_u32x8([
        (-100) & 0xFFFFFFFF,  # + (-32768)*(-32768)*2 = +2147483548 (0x7FFFFF9C), NO false wrap to INT32_MIN!
        0x7FFFFFFF,           # + 1*100 + 1*(-200) = 0x7FFFFFFF - 100 (NO intermediate clamp!)
        0x7FFFF000,           # + 32767*32767*2 -> saturate +INT32_MAX
        0x80001000,           # + (-32768)*32767*2 -> saturate INT32_MIN
        (-50) & 0xFFFFFFFF,   # + (-32768)*(-32768)*2 = +2147483598
        0x80000000,           # + 1*(-100) + 1*200 = 0x80000000 + 100
        0x00000000,           # + (-32768)*(-32768)*2 = +2^31 -> saturate INT32_MAX
        0x7FFFFFFF,           # + 0 -> stay 0x7FFFFFFF
    ]),
    "mem_sat_w1": pack_i16x16([
        -32768, -32768,  1, 1,      32767, 32767,  -32768, -32768,
        -32768, -32768,  1, 1,      -32768, -32768, 0, 0,
    ]),
    "mem_sat_w2": pack_i16x16([
        -32768, -32768,  100, -200, 32767, 32767,   32767, 32767,
        -32768, -32768,  -100, 200, -32768, -32768, 123, 456,
    ]),
}


def compute_expected():
    expected = {}
    ymms = [initial_ymm(r) for r in range(16)]

    # T0: 128-bit reg + mem + upper zero check
    y = [bytearray(x) for x in ymms]
    y[0] = sdm_vpdp("vpdpbusd", y[0], y[1], y[2], lanes_128=1)
    y[3] = sdm_vpdp("vpdpbusds", y[3], y[4], MEM_DATA["mem_sat_s8"][:16], lanes_128=1)
    y[6] = sdm_vpdp("vpdpwssd", y[6], y[7], y[8], lanes_128=1)
    y[9] = sdm_vpdp("vpdpwssds", y[9], y[10], MEM_DATA["mem_wssd"][:16], lanes_128=1)
    expected[0] = [bytes(v) for v in y]

    # T1: 256-bit reg + mem + high regs ymm8..15
    y = [bytearray(x) for x in ymms]
    y[0] = sdm_vpdp("vpdpbusd", y[0], y[1], y[2], lanes_128=2)
    y[3] = sdm_vpdp("vpdpbusds", y[3], y[4], MEM_DATA["mem_busd"], lanes_128=2)
    y[8] = sdm_vpdp("vpdpwssd", y[8], y[9], y[10], lanes_128=2)
    y[11] = sdm_vpdp("vpdpwssds", y[11], y[12], MEM_DATA["mem_wssd"], lanes_128=2)
    expected[1] = [bytes(v) for v in y]

    # T2: Aliasing d==n, d==s, d==n==s in both 128-bit and 256-bit
    y = [bytearray(x) for x in ymms]
    y[2] = sdm_vpdp("vpdpbusd", y[2], y[2], y[3], lanes_128=2)
    y[4] = sdm_vpdp("vpdpbusds", y[4], y[5], y[4], lanes_128=2)
    y[6] = sdm_vpdp("vpdpwssd", y[6], y[6], y[6], lanes_128=2)
    y[12] = sdm_vpdp("vpdpwssds", y[12], y[12], y[13], lanes_128=2)
    y[14] = sdm_vpdp("vpdpwssds", y[14], y[15], y[14], lanes_128=2)
    y[1] = sdm_vpdp("vpdpbusds", y[1], y[1], y[1], lanes_128=1)
    expected[2] = [bytes(v) for v in y]

    # T3: Extreme saturation & INT32 boundary cases (busds + wssds)
    y = [bytearray(x) for x in ymms]
    y[0] = bytearray(MEM_DATA["mem_sat_dst_busds"])
    y[1] = bytearray(MEM_DATA["mem_sat_u8"])
    y[2] = bytearray(MEM_DATA["mem_sat_s8"])
    y[0] = sdm_vpdp("vpdpbusds", y[0], y[1], y[2], lanes_128=2)

    y[4] = bytearray(MEM_DATA["mem_sat_dst_wssds"])
    y[5] = bytearray(MEM_DATA["mem_sat_w1"])
    y[6] = bytearray(MEM_DATA["mem_sat_w2"])
    y[4] = sdm_vpdp("vpdpwssds", y[4], y[5], y[6], lanes_128=2)

    # Also test aliasing with extreme (-32768)*(-32768)*2 path and wssd wrapping
    y[7] = bytearray(MEM_DATA["mem_sat_dst_wssds"])
    y[8] = bytearray(MEM_DATA["mem_sat_w1"])
    y[7] = sdm_vpdp("vpdpwssds", y[7], y[8], MEM_DATA["mem_sat_w2"], lanes_128=2)

    y[9] = bytearray(MEM_DATA["mem_sat_dst_wssds"])
    y[9] = sdm_vpdp("vpdpwssd", y[9], y[8], MEM_DATA["mem_sat_w2"], lanes_128=2)
    expected[3] = [bytes(v) for v in y]

    # T4: Hot loop (Tier-2 OSR + YMM cache RW accumulator)
    y = [bytearray(x) for x in ymms]
    for _ in range(12):
        y[8] = sdm_vpdp("vpdpbusd", y[8], y[9], y[10], lanes_128=2)
        y[11] = sdm_vpdp("vpdpwssds", y[11], y[12], MEM_DATA["mem_sat_w1"], lanes_128=2)
    expected[4] = [bytes(v) for v in y]

    return ymms, expected


def build_asm():
    ymms, _ = compute_expected()
    lines = [
        "bits 32",
        "section .text",
        "align 4",
        "dd 0x1BADB002",
        "dd 0x00000000",
        "dd -(0x1BADB002 + 0x00000000)",
        "",
        "global _start",
        "_start:",
        "    cli",
        "    mov esp, 0x180000",
        "    mov edi, 0x190000",
        "    xor eax, eax",
        "    mov ecx, 3072",
        "    rep stosd",
        "    mov dword [0x190000], 0x191003",
        "    mov dword [0x190000 + 256*8], 0x191003",
        "    mov dword [0x191000], 0x192003",
        "    mov dword [0x192000], 0x000083",
        "    mov dword [0x192008], 0x200083",
        "    lgdt [gdt_desc]",
        "    mov eax, cr4",
        "    or eax, (1 << 5) | (1 << 9) | (1 << 10) | (1 << 18)",
        "    mov cr4, eax",
        "    mov eax, 0x190000",
        "    mov cr3, eax",
        "    mov ecx, 0xC0000080",
        "    rdmsr",
        "    or eax, (1 << 8)",
        "    wrmsr",
        "    mov eax, cr0",
        "    and eax, ~(1 << 2)",
        "    or eax, (1 << 31) | (1 << 1) | (1 << 0)",
        "    mov cr0, eax",
        "    jmp 0x08:long_entry",
        "",
        "bits 64",
        "long_entry:",
        "    mov ax, 0x10",
        "    mov ds, ax",
        "    mov es, ax",
        "    mov ss, ax",
        "    xor ax, ax",
        "    mov fs, ax",
        "    mov gs, ax",
        "    xor ecx, ecx",
        "    mov eax, 7",
        "    xor edx, edx",
        "    xsetbv",
        "    mov rax, 0xffff800000000000",
        "    lea rdx, [rel high_start]",
        "    or rax, rdx",
        "    mov rsp, 0xffff800000180000",
        "    jmp rax",
        "",
        "high_start:",
        "    ; Query CPUID(7, 1).EAX for AVX-VNNI (bit 4)",
        "    mov eax, 7",
        "    mov ecx, 1",
        "    cpuid",
        "    mov r15d, eax",
        "    mov al, 'C'",
        "    out 0xe9, al",
        "    mov eax, r15d",
        "    call print_hex32",
        "    mov al, 10",
        "    out 0xe9, al",
        "    ; Skip AVX-VNNI execution when CPUID bit 4 is not advertised (pure TCG)",
        "    bt r15d, 4",
        "    jnc .done_all",
        "",
        "    ; T0: 128-bit reg/mem + verify upper 128 bits zeroed",
        "    call init_vecs",
        "    {vex} vpdpbusd xmm0, xmm1, xmm2",
        "    {vex} vpdpbusds xmm3, xmm4, [rel mem_sat_s8]",
        "    {vex} vpdpwssd xmm6, xmm7, xmm8",
        "    {vex} vpdpwssds xmm9, xmm10, [rel mem_wssd]",
        "    xor rdi, rdi",
        "    call dump_vecs",
        "",
        "    ; T1: 256-bit reg/mem + high YMM8..15",
        "    call init_vecs",
        "    {vex} vpdpbusd ymm0, ymm1, ymm2",
        "    {vex} vpdpbusds ymm3, ymm4, [rel mem_busd]",
        "    {vex} vpdpwssd ymm8, ymm9, ymm10",
        "    {vex} vpdpwssds ymm11, ymm12, [rel mem_wssd]",
        "    mov rdi, 1",
        "    call dump_vecs",
        "",
        "    ; T2: Aliasing d==n, d==s, d==n==s (128 & 256)",
        "    call init_vecs",
        "    {vex} vpdpbusd ymm2, ymm2, ymm3",
        "    {vex} vpdpbusds ymm4, ymm5, ymm4",
        "    {vex} vpdpwssd ymm6, ymm6, ymm6",
        "    {vex} vpdpwssds ymm12, ymm12, ymm13",
        "    {vex} vpdpwssds ymm14, ymm15, ymm14",
        "    {vex} vpdpbusds xmm1, xmm1, xmm1",
        "    mov rdi, 2",
        "    call dump_vecs",
        "",
        "    ; T3: Saturation boundaries and (-32768)*(-32768)*2 + (-100)",
        "    call init_vecs",
        "    vmovdqu ymm0, [rel mem_sat_dst_busds]",
        "    vmovdqu ymm1, [rel mem_sat_u8]",
        "    vmovdqu ymm2, [rel mem_sat_s8]",
        "    {vex} vpdpbusds ymm0, ymm1, ymm2",
        "    vmovdqu ymm4, [rel mem_sat_dst_wssds]",
        "    vmovdqu ymm5, [rel mem_sat_w1]",
        "    vmovdqu ymm6, [rel mem_sat_w2]",
        "    {vex} vpdpwssds ymm4, ymm5, ymm6",
        "    vmovdqu ymm7, [rel mem_sat_dst_wssds]",
        "    vmovdqu ymm8, [rel mem_sat_w1]",
        "    {vex} vpdpwssds ymm7, ymm8, [rel mem_sat_w2]",
        "    vmovdqu ymm9, [rel mem_sat_dst_wssds]",
        "    {vex} vpdpwssd ymm9, ymm8, [rel mem_sat_w2]",
        "    mov rdi, 3",
        "    call dump_vecs",
        "",
        "    ; T4: Hot loop exercising Tier-2 rw dependency & ymm_cache",
        "    call init_vecs",
        "    mov ecx, 12",
        ".hot_loop:",
        "    {vex} vpdpbusd ymm8, ymm9, ymm10",
        "    {vex} vpdpwssds ymm11, ymm12, [rel mem_sat_w1]",
        "    dec ecx",
        "    jnz .hot_loop",
        "    mov rdi, 4",
        "    call dump_vecs",
        "",
        ".done_all:",
        "    xor eax, eax",
        "    out 0xf4, eax",
        "    hlt",
        "",
        "init_vecs:",
    ]
    for r in range(16):
        lines.append(f"    vmovdqu ymm{r}, [rel init_ymm_{r}]")
    lines += [
        "    ret",
        "",
        "dump_vecs:",
        "    lea rbx, [rel saved_vecs]",
    ]
    for r in range(16):
        lines.append(f"    vmovdqu [rbx + {r * 32}], ymm{r}")
    lines += [
        "    mov al, 'V'",
        "    out 0xe9, al",
        "    mov eax, edi",
        "    call print_hex32",
        "    mov al, ':'",
        "    out 0xe9, al",
        "    xor rsi, rsi",
        ".dump_loop:",
        "    mov rax, rsi",
        "    shl rax, 5",
        "    push rax",
        "    mov al, ' '",
        "    out 0xe9, al",
        "    mov rax, [rsp]",
        "    mov rax, [rbx + rax + 24]",
        "    call print_hex64",
        "    mov rax, [rsp]",
        "    mov rax, [rbx + rax + 16]",
        "    call print_hex64",
        "    mov rax, [rsp]",
        "    mov rax, [rbx + rax + 8]",
        "    call print_hex64",
        "    pop rax",
        "    mov rax, [rbx + rax + 0]",
        "    call print_hex64",
        "    inc rsi",
        "    cmp rsi, 16",
        "    jb .dump_loop",
        "    mov al, 10",
        "    out 0xe9, al",
        "    ret",
        "",
        "print_hex32:",
        "    mov ecx, 8",
        "    shl rax, 32",
        "    jmp print_hex_n",
        "print_hex64:",
        "    mov ecx, 16",
        "print_hex_n:",
        "    rol rax, 4",
        "    mov edx, eax",
        "    and edx, 0xf",
        "    cmp dl, 10",
        "    jb .d",
        "    add dl, 'a' - 10",
        "    jmp .o",
        ".d:",
        "    add dl, '0'",
        ".o:",
        "    push rax",
        "    mov al, dl",
        "    out 0xe9, al",
        "    pop rax",
        "    dec ecx",
        "    jnz print_hex_n",
        "    ret",
        "",
        "section .rodata",
        "align 32",
    ]
    for r in range(16):
        qs = ", ".join(f"0x{q:016x}" for q in bytes_to_u64x4(ymms[r]))
        lines.append(f"init_ymm_{r}: dq {qs}")
    for name, data in MEM_DATA.items():
        qs = ", ".join(f"0x{q:016x}" for q in bytes_to_u64x4(data))
        lines.append(f"{name}: dq {qs}")
    lines += [
        "align 16",
        "gdt_start:",
        "    dq 0x0000000000000000",
        "    dq 0x00af9a000000ffff",
        "    dq 0x00cf92000000ffff",
        "gdt_desc:",
        "    dw gdt_desc - gdt_start - 1",
        "    dd gdt_start",
        "section .bss",
        "align 64",
        "saved_vecs: resb 512",
    ]
    return "\n".join(lines) + "\n"


def run_case(elf_path, extra_env, hvdbt=True, tally_path=None):
    env = os.environ.copy()
    for k in ("LC_HVDBT", "LC_HVDBT_NO_CSSC", "LC_HVDBT_NO_I8MM", "LC_HVDBT_NO_ISA_I8MM",
              "LC_HVDBT_NO_ISA_DOT", "LC_HVDBT_TALLY", "LC_HVDBT_AOT_CACHE"):
        env.pop(k, None)
    if hvdbt:
        env["LC_HVDBT"] = "1"
        if tally_path:
            env["LC_HVDBT_TALLY"] = tally_path
    env.update(extra_env)
    cmd = [
        QEMU,
        *(["-L", env["QEMU_BIOS"]] if env.get("QEMU_BIOS") else []),
        "-M", "q35,accel=tcg",
        "-cpu", "Skylake-Client-v3,+avx,+avx2,+avx-vnni,+x2apic",
        "-smp", "1",
        "-m", "256M",
        "-display", "none",
        "-no-reboot",
        "-chardev", "stdio,id=dbg",
        "-device", "isa-debugcon,iobase=0xe9,chardev=dbg",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
        "-kernel", elf_path,
    ]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20)


def check_run(label, res, expected, expect_vnni_cpuid, tally_path=None):
    cpuid_line = next((l.strip() for l in res.stdout.splitlines() if re.match(r"^C[0-9a-f]{8}$", l.strip())), None)
    if cpuid_line is None:
        raise AssertionError(f"{label}: missing CPUID output; stderr:\n{res.stderr}")
    eax_val = int(cpuid_line[1:], 16)
    has_vnni = bool(eax_val & (1 << 4))
    if has_vnni != expect_vnni_cpuid:
        raise AssertionError(f"{label}: expected CPUID AVX-VNNI={expect_vnni_cpuid}, got eax=0x{eax_val:08x}")
    if expect_vnni_cpuid and "avx-vnni" in res.stderr:
        raise AssertionError(f"{label}: unexpected avx-vnni TCG feature warning in stderr:\n{res.stderr}")

    if not expect_vnni_cpuid:
        print(f"PASS [{label}] CPUID(7,1).EAX=0x{eax_val:08x} (avx-vnni safely cleared in pure TCG)")
        return

    if "the engine takes over" not in res.stderr:
        raise AssertionError(f"{label}: hvdbt did not take over; stderr:\n{res.stderr}")

    vlines = {}
    for l in res.stdout.splitlines():
        m = re.match(r"^V([0-9a-f]{8}):\s*(.+)$", l.strip())
        if m:
            idx = int(m.group(1), 16)
            vlines[idx] = m.group(2).split()
    if len(vlines) != len(expected):
        raise AssertionError(f"{label}: expected {len(expected)} V-lines, got {len(vlines)}")

    diffs = 0
    for idx, exp_ymms in expected.items():
        got_strs = vlines[idx]
        if len(got_strs) != 16:
            raise AssertionError(f"{label} T{idx}: expected 16 vectors, got {len(got_strs)}")
        for r in range(16):
            q0, q1, q2, q3 = bytes_to_u64x4(exp_ymms[r])
            exp_s = f"{q3:016x}{q2:016x}{q1:016x}{q0:016x}"
            if got_strs[r] != exp_s:
                print(f"MISMATCH [{label}] T{idx} ymm{r}:\n  SDM: {exp_s}\n  DUT: {got_strs[r]}")
                diffs += 1
    if tally_path and os.path.exists(tally_path):
        txt = open(tally_path).read()
        for line in txt.splitlines():
            if "unknown opcode" in line or "unhandled" in line:
                print(f"FALLBACK [{label}]: {line}")
                diffs += 1
    if diffs:
        raise AssertionError(f"{label}: {diffs} mismatches/fallbacks")
    print(f"PASS [{label}] CPUID(7,1).EAX=0x{eax_val:08x} (avx-vnni=1), all {len(expected)} VNNI cases = 0 bit diffs vs Intel SDM!")


def main():
    _, expected = compute_expected()
    with tempfile.TemporaryDirectory(prefix="vnni-diff-") as tmp:
        asm_path = os.path.join(tmp, "test.asm")
        obj_path = os.path.join(tmp, "test.o")
        ld_path = os.path.join(tmp, "test.ld")
        elf_path = os.path.join(tmp, "test.elf")
        aot_path = os.path.join(tmp, "isa_iso.aot")
        with open(asm_path, "w") as f:
            f.write(build_asm())
        with open(ld_path, "w") as f:
            f.write(
                "ENTRY(_start)\nSECTIONS { . = 0x100000; "
                ".text : { *(.text*) *(.rodata*) *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n"
            )
        subprocess.run([NASM, "-f", "elf32", asm_path, "-o", obj_path], check=True)
        subprocess.run([LLD, "-m", "elf_i386", "-N", "-T", ld_path, obj_path, "-o", elf_path], check=True)

        # 1. Pure TCG check (must clear CPUID avx-vnni cleanly)
        check_run("Pure TCG (LC_HVDBT=0)", run_case(elf_path, {}, hvdbt=False), expected, False)

        # 2. Native M5 (I8MM=1, CSSC=1, USDOT/SQADD)
        t_m5 = os.path.join(tmp, "m5.tally")
        check_run("Native M5 (I8MM=1, CSSC=1)", run_case(elf_path, {}, hvdbt=True, tally_path=t_m5), expected, True, t_m5)

        # 3. Simulated M1 (LC_HVDBT_NO_CSSC=1 LC_HVDBT_NO_I8MM=1 -> SDOT bias + NEON)
        t_m1 = os.path.join(tmp, "m1.tally")
        check_run(
            "Simulated M1 (NO_CSSC=1 NO_I8MM=1)",
            run_case(elf_path, {"LC_HVDBT_NO_CSSC": "1", "LC_HVDBT_NO_I8MM": "1"}, hvdbt=True, tally_path=t_m1),
            expected,
            True,
            t_m1,
        )

        # 4. Pure-NEON double ablation (NO_I8MM=1 NO_ISA_DOT=1)
        t_ab = os.path.join(tmp, "ablate.tally")
        check_run(
            "Ablated NEON (NO_CSSC=1 NO_I8MM=1 NO_ISA_DOT=1)",
            run_case(elf_path, {"LC_HVDBT_NO_CSSC": "1", "LC_HVDBT_NO_I8MM": "1", "LC_HVDBT_NO_ISA_DOT": "1"}, hvdbt=True, tally_path=t_ab),
            expected,
            True,
            t_ab,
        )

        # 5. Cross-ISA AOT Cache isolation: warm under M5, verify clean isolation under Simulated M1
        check_run(
            "AOT Cache Warm (M5)",
            run_case(elf_path, {"LC_HVDBT_AOT_CACHE": aot_path}, hvdbt=True),
            expected,
            True,
        )
        check_run(
            "AOT Cache Cross-ISA Isolation (Simulated M1 reusing M5 .aot)",
            run_case(elf_path, {"LC_HVDBT_AOT_CACHE": aot_path, "LC_HVDBT_NO_CSSC": "1", "LC_HVDBT_NO_I8MM": "1"}, hvdbt=True),
            expected,
            True,
        )


if __name__ == "__main__":
    main()
