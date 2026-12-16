#!/usr/bin/env python3
"""Unit tests for hvdbt-tier3-opt Windows XP x64 (mixed PE32+/PE32) vs 32-bit XP mode detection."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HV_DIR = HERE.parent
TIER3_DIR = HV_DIR / "Tier3LLVM"
TOOLS_DIR = HV_DIR / ".build/tier3"
OPT_SCRIPT = TIER3_DIR / "hvdbt-tier3-opt"
LLVM_BIN = Path(os.environ.get("LC_HVDBT_LLVM_BIN") or "/opt/homebrew/opt/llvm/bin")


def load_hvdbt_tier3_opt():
    loader = importlib.machinery.SourceFileLoader("hvdbt_tier3_opt", str(OPT_SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def build_minimal_pe(out_path: Path, is_pe64: bool) -> None:
    """Build a minimal valid PE32 or PE32+ image containing one clean counted .text loop."""
    buf = bytearray(0x800)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, 0x80)

    pe_off = 0x80
    buf[pe_off:pe_off + 4] = b"PE\0\0"
    machine = 0x8664 if is_pe64 else 0x014C
    opt_size = 0xF0 if is_pe64 else 0xE0
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, machine, 1, 0, 0, 0, opt_size, 0x0022)

    opt_off = pe_off + 24
    opt_magic = 0x020B if is_pe64 else 0x010B
    struct.pack_into("<H", buf, opt_off, opt_magic)
    struct.pack_into("<I", buf, opt_off + 16, 0x1000)  # AddressOfEntryPoint
    if is_pe64:
        struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)  # ImageBase
        struct.pack_into("<II", buf, opt_off + 32, 0x1000, 0x200)  # SectionAlign, FileAlign
        struct.pack_into("<II", buf, opt_off + 56, 0x2000, 0x400)  # SizeOfImage, SizeOfHeaders
        struct.pack_into("<I", buf, opt_off + 108, 16)
    else:
        struct.pack_into("<I", buf, opt_off + 28, 0x00400000)  # ImageBase
        struct.pack_into("<II", buf, opt_off + 32, 0x1000, 0x200)
        struct.pack_into("<II", buf, opt_off + 56, 0x2000, 0x400)
        struct.pack_into("<I", buf, opt_off + 92, 16)

    sec_off = opt_off + opt_size
    buf[sec_off:sec_off + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIII", buf, sec_off + 8,
                     0x400, 0x1000, 0x400, 0x400, 0, 0)
    struct.pack_into("<I", buf, sec_off + 36, 0x60000020)  # CNT_CODE | MEM_EXECUTE | MEM_READ

    if is_pe64:
        # xor eax, eax; mov ecx, 0x400; .loop: add rax, rdx; add rdx, 4; dec rcx; jnz .loop; ret
        code = bytes([
            0x31, 0xC0,
            0xB9, 0x00, 0x04, 0x00, 0x00,
            0x48, 0x01, 0xD0,
            0x48, 0x83, 0xC2, 0x04,
            0x48, 0xFF, 0xC9,
            0x75, 0xF4,
            0xC3,
        ])
    else:
        # xor eax, eax; mov ecx, 0x400; .loop: add eax, edx; add edx, 4; dec ecx; jnz .loop; ret
        code = bytes([
            0x31, 0xC0,
            0xB9, 0x00, 0x04, 0x00, 0x00,
            0x01, 0xD0,
            0x83, 0xC2, 0x04,
            0x49,
            0x75, 0xF8,
            0xC3,
        ])
    buf[0x400:0x400 + len(code)] = code
    out_path.write_bytes(buf)


def inspect_aot_lines(t3_inject: Path, aot_path: Path) -> list[str]:
    res = subprocess.run([str(t3_inject), "--inspect", str(aot_path)],
                         capture_output=True, text=True, check=True)
    return [line.strip() for line in res.stdout.splitlines() if line.strip().startswith("[")]


def rewrite_seed_priorities(aot_path: Path, prio_by_tag: dict[str, int]) -> None:
    """Adjust stored DiskRecHdr.priority in a synthetic seed.aot so tests can place live T2 (prio=2)
    and stale T3 (prio=4) entries cleanly without modifying t3_aot_inject.c.
    """
    data = bytearray(aot_path.read_bytes())
    magic, ver, hbytes, _abi, _buckets, entry_cnt, _t2, _pin, _idx_off, pay_off, _fbytes, _crc = (
        struct.unpack_from("<8sIIQIIIIQQQQ", data, 0)
    )
    assert magic == b"HVDBTAOT" and ver == 2 and hbytes == 72
    pos = pay_off
    for _ in range(entry_cnt):
        _ph, _r_abi, mb, _poff, flags, _orig_rip, cw, pcm_c, rel_c = struct.unpack_from("<QQIHHQIHH", data, pos)
        has_meta = data[pos + 60]
        if flags & (1 << 6):
            tag = "leg32"
        elif mb & (1 << 2):
            tag = "wow64"
        else:
            tag = "x64"
        if tag in prio_by_tag:
            struct.pack_into("<I", data, pos + 52, prio_by_tag[tag])
        stride = 64 + cw * 4 + pcm_c * 4 + rel_c * 8 + (64 if has_meta else 0)
        pos += (stride + 7) & ~7
    aot_path.write_bytes(data)


def run_opt(pe_dir: Path, out_aot: Path, seed_aot: Path | None = None,
            guest_mode: str = "auto", replace_tier3: bool = True) -> list[str]:
    cmd = [
        sys.executable, str(OPT_SCRIPT),
        "--pe-dir", str(pe_dir),
        "--out", str(out_aot),
        "--guest-mode", guest_mode,
        "--hybrid", "--smp",
        "--max-loops", "32",
        "--jobs", "2",
        "--no-profitability-gate",
        "--tools-dir", str(TOOLS_DIR),
        "--llvm-bin", str(LLVM_BIN),
    ]
    if seed_aot is not None:
        cmd += ["--seed", str(seed_aot)]
    if replace_tier3:
        cmd.append("--replace-tier3")
    subprocess.run(cmd, check=True)
    return inspect_aot_lines(TOOLS_DIR / "t3_aot_inject", out_aot)


def main() -> int:
    if not (TOOLS_DIR / "t3_lift").is_file() or not (TOOLS_DIR / "t3_aot_inject").is_file():
        subprocess.run(["make", "-C", str(TIER3_DIR)], check=True)
    assert (LLVM_BIN / "opt").is_file(), f"Missing LLVM opt at {LLVM_BIN}"

    mod = load_hvdbt_tier3_opt()

    with tempfile.TemporaryDirectory(prefix="test-hvdbt-tier3-opt-") as td:
        work = Path(td)
        pe_64 = work / "pe64"
        pe_32 = work / "pe32"
        pe_mixed = work / "pe_mixed"
        for d in (pe_64, pe_32, pe_mixed):
            d.mkdir(parents=True, exist_ok=True)

        app64 = pe_64 / "app64.exe"
        app32 = pe_32 / "app32.exe"
        build_minimal_pe(app64, is_pe64=True)
        build_minimal_pe(app32, is_pe64=False)
        shutil.copy2(app64, pe_mixed / "app64.exe")
        shutil.copy2(app32, pe_mixed / "app32.exe")

        # --------------------------------------------------------------------
        # Scenario A: XP x64 seed poisoned with stale prio==4 legacy32 entries
        #             + live prio==2 long64 (x64) entries.
        # --------------------------------------------------------------------
        leg32_dir = work / "leg32_seed_src"
        leg32_dir.mkdir()
        shutil.copy2(app32, leg32_dir / "legacy_only.exe")
        stale_leg32_aot = work / "stale_leg32.aot"
        # Lift legacy_only.exe as legacy32 (prio=4)
        subprocess.run([
            sys.executable, str(OPT_SCRIPT),
            "--pe-dir", str(leg32_dir),
            "--out", str(stale_leg32_aot),
            "--guest-mode", "legacy32",
            "--no-profitability-gate",
            "--hybrid", "--tools-dir", str(TOOLS_DIR), "--llvm-bin", str(LLVM_BIN),
        ], check=True)

        # Now inject a live long64 record onto the same seed using --pe-dir pe64 + --seed stale_leg32_aot
        # (Wait: mark stale_leg32_aot entries prio=4, and the long64 entries prio=2).
        poisoned_seed = work / "xp64_poisoned_seed.aot"
        run_opt(pe_64, poisoned_seed, seed_aot=stale_leg32_aot, guest_mode="auto", replace_tier3=False)
        rewrite_seed_priorities(poisoned_seed, {"x64": 2, "leg32": 4})

        # Verify inspect_seed_aot_ex ignores stale prio=4 legacy32 and returns has_leg32=False, has_64=True!
        has_leg32, has_64, hint_cnt = mod.inspect_seed_aot_ex(poisoned_seed, None)
        assert not has_leg32, f"Expected has_leg32=False when live long64 coexists with stale prio=4 legacy32, got {has_leg32}"
        assert has_64, "Expected has_64=True from live prio=2 long64 record"
        assert hint_cnt > 0, "Expected non-zero seed hints from live prio=2 long64 record"

        # Run hvdbt-tier3-opt in --guest-mode auto on mixed PE32+ + PE32 with poisoned seed
        out_xp64 = work / "out_xp64.aot"
        lines_xp64 = run_opt(pe_mixed, out_xp64, seed_aot=poisoned_seed, guest_mode="auto", replace_tier3=True)
        print("XP x64 (poisoned seed) records:", lines_xp64)
        assert any("[T3/x64]" in ln for ln in lines_xp64), f"Missing T3/x64 in XP x64 output: {lines_xp64}"
        assert any("[T3/wow64]" in ln for ln in lines_xp64), f"Missing T3/wow64 in XP x64 output: {lines_xp64}"
        assert not any("[T3/leg32]" in ln for ln in lines_xp64), f"Unexpected T3/leg32 in XP x64 output: {lines_xp64}"

        # Also test XP x64 WITHOUT any seed .aot on mixed PE32+ + PE32
        out_xp64_noseed = work / "out_xp64_noseed.aot"
        lines_noseed = run_opt(pe_mixed, out_xp64_noseed, seed_aot=None, guest_mode="auto", replace_tier3=True)
        print("XP x64 (no seed) records:", lines_noseed)
        assert any("[T3/x64]" in ln for ln in lines_noseed), f"Missing T3/x64 without seed: {lines_noseed}"
        assert any("[T3/wow64]" in ln for ln in lines_noseed), f"Missing T3/wow64 without seed: {lines_noseed}"
        assert not any("[T3/leg32]" in ln for ln in lines_noseed), f"Unexpected T3/leg32 without seed: {lines_noseed}"

        # --------------------------------------------------------------------
        # Scenario B: 32-bit XP (all PE32, no long64) -> still lifts as legacy32!
        # --------------------------------------------------------------------
        # B1: No seed .aot, only PE32 binaries
        out_xp32_noseed = work / "out_xp32_noseed.aot"
        lines_xp32 = run_opt(pe_32, out_xp32_noseed, seed_aot=None, guest_mode="auto", replace_tier3=True)
        print("XP 32-bit (no seed) records:", lines_xp32)
        assert any("[T3/leg32]" in ln for ln in lines_xp32), f"Expected T3/leg32 for 32-bit XP (no seed): {lines_xp32}"
        assert not any("[T3/x64]" in ln or "[T3/wow64]" in ln for ln in lines_xp32), (
            f"Unexpected 64-bit/wow64 records for 32-bit XP: {lines_xp32}"
        )

        # B2: 32-bit XP seed with live prio=2 legacy32 (no long64)
        xp32_live_seed = work / "xp32_live_seed.aot"
        shutil.copy2(out_xp32_noseed, xp32_live_seed)
        rewrite_seed_priorities(xp32_live_seed, {"leg32": 2})
        has_leg32_b, has_64_b, _ = mod.inspect_seed_aot_ex(xp32_live_seed, None)
        assert has_leg32_b and not has_64_b, f"Expected (True, False) for 32-bit XP seed, got ({has_leg32_b}, {has_64_b})"
        out_xp32_seeded = work / "out_xp32_seeded.aot"
        lines_xp32_s = run_opt(pe_32, out_xp32_seeded, seed_aot=xp32_live_seed, guest_mode="auto", replace_tier3=True)
        print("XP 32-bit (live seed) records:", lines_xp32_s)
        assert any("[T3/leg32]" in ln for ln in lines_xp32_s), f"Expected T3/leg32 for 32-bit XP (seeded): {lines_xp32_s}"
        assert not any("[T3/wow64]" in ln for ln in lines_xp32_s), f"Unexpected wow64 for 32-bit XP: {lines_xp32_s}"

        # Scenario C: PE32-only binary set on XP x64 poisoned seed (live long64 + stale prio=4 leg32)
        # must still emit wow64 (NOT legacy32).
        out_pe32_on_xp64 = work / "out_pe32_on_xp64.aot"
        lines_pe32_xp64 = run_opt(pe_32, out_pe32_on_xp64, seed_aot=poisoned_seed, guest_mode="auto", replace_tier3=True)
        assert any("[T3/wow64]" in ln for ln in lines_pe32_xp64), f"Expected T3/wow64 for PE32 on XP x64 seed: {lines_pe32_xp64}"
        assert not any("[T3/leg32]" in ln for ln in lines_pe32_xp64), f"Unexpected T3/leg32 for PE32 on XP x64 seed: {lines_pe32_xp64}"

        # Scenario D: Corrupted/truncated seed files (short header / bad magic) must not crash auto-detection
        trunc_seed = work / "trunc_seed.aot"
        trunc_seed.write_bytes(b"HVDBTAOT\x02\x00\x00\x00")
        out_trunc = work / "out_trunc.aot"
        lines_trunc = run_opt(pe_mixed, out_trunc, seed_aot=trunc_seed, guest_mode="auto", replace_tier3=True)
        assert any("[T3/x64]" in ln for ln in lines_trunc) and any("[T3/wow64]" in ln for ln in lines_trunc)

        bad_magic_seed = work / "bad_magic_seed.aot"
        bad_magic_seed.write_bytes(b"BADMAGIC" + b"\x00" * 128)
        out_bad = work / "out_bad.aot"
        lines_bad = run_opt(pe_mixed, out_bad, seed_aot=bad_magic_seed, guest_mode="auto", replace_tier3=True)
        assert any("[T3/x64]" in ln for ln in lines_bad) and any("[T3/wow64]" in ln for ln in lines_bad)

        # Scenario E (Challenger): Corrupted index_offset / index_buckets beyond EOF must not SIGSEGV t3_aot_inject
        corrupt_idx_seed = work / "corrupt_idx_seed.aot"
        raw_c = bytearray(out_xp32_noseed.read_bytes())
        # Corrupt index_buckets (offset 24) & index_offset (offset 40) in DiskFileHdr beyond EOF -> must NOT SIGSEGV
        struct.pack_into("<I", raw_c, 24, 0x0FFFFFFF)  # index_buckets
        struct.pack_into("<Q", raw_c, 40, 0x0FFFFFF0)  # index_offset
        corrupt_idx_seed.write_bytes(raw_c)
        t3_inj = TOOLS_DIR / "t3_aot_inject"
        insp_c = subprocess.run([str(t3_inj), "--inspect", str(corrupt_idx_seed)], capture_output=True, text=True)
        assert insp_c.returncode != 0 and insp_c.returncode >= 0, f"t3_aot_inject --inspect crashed on corrupted index: rc={insp_c.returncode}"
        out_corrupt = work / "out_corrupt.aot"
        lines_corrupt = run_opt(pe_mixed, out_corrupt, seed_aot=corrupt_idx_seed, guest_mode="auto", replace_tier3=True)
        assert any("[T3/x64]" in ln for ln in lines_corrupt) and any("[T3/wow64]" in ln for ln in lines_corrupt)

    print("PASS: test-hvdbt-tier3-opt (XP x64 mixed PE32+/PE32, poisoned prio=4 seed recovery, 32-bit XP legacy32 preserved)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
