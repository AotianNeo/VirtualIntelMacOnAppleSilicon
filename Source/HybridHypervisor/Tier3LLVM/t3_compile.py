#!/usr/bin/env python3
"""Offline Tier-3 LLVM 23 Compiler, Mach-O Verifier, and HVDBT EL0 ABI Wrapper.

Pipeline:
  <loop>.ll + <loop>.meta.json
    -> /opt/homebrew/opt/llvm/bin/opt -passes="default<O3>"
    -> /opt/homebrew/opt/llvm/bin/llc -mtriple=arm64-apple-macosx -mcpu=apple-m4
         -mattr=+reserve-x18,+reserve-x26,+reserve-x27,+reserve-x28 -fp-contract=off
    -> Mach-O ARM64 extraction + literal-pool PC-relative rewriting + safety verification
    -> Minimal HVDBT EL0 prologue/epilogue + #PF-safe page-chunking + SVC_DIRECT exit stubs
    -> <loop>.t3bin.json (ready for t3_aot_inject)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

LLVM_BIN = Path(os.environ.get("HVDBT_LLVM_BIN", "/opt/homebrew/opt/llvm/bin"))
OPT_BIN = LLVM_BIN / "opt"
LLC_BIN = LLVM_BIN / "llc"
MC_BIN = LLVM_BIN / "llvm-mc"
OBJDUMP_BIN = LLVM_BIN / "llvm-objdump"

# HVDBT AOT constants (mirroring Sources/CEngine/aot_cache.h & engine_abi.h)
AOT_RELOC_GVA64_LIT = 1
AOT_RELOC_CC_BRANCH = 6
AOT_RELOC_T2_BAILOUT = 7
AOT_CC_DIRECT = 0
SVC_DIRECT = 1
SVC_AVX_MODE = 75
SVC_AVX_TRAP = 78

# Per-vCPU scratch layout inside CTX_SLOT (64 KiB at x18; EngineCtx <= 32 KiB)
# T3State sits at x18 + 0x8400 (33792, 16-byte aligned):
#   +0x000..+0x07F : gpr[0..15]
#   +0x080..+0x17F : xmm[0..15]
#   +0x180         : nzcv
#   +0x188         : pfr (R_PF = x21)
#   +0x190         : afr (R_AF = x25)
#   +0x198         : saved_rem (page-chunk remaining iterations)
#   +0x1A0..+0x1BF : saved_x19_pad
#   +0x1C0..+0x2BF : saved_ymm_hi[0..15] (q16..q23 + EngineCtx.ymm_hi[8..15])
# Private EL0 stack top (if LLVM spills): x18 + 0x10000 (64 KiB)
T3_OFF_XMM = 0x80
T3_OFF_NZCV = 0x180
T3_OFF_PFR = 0x188
T3_OFF_AFR = 0x190
T3_OFF_REM = 0x198
T3_OFF_X19 = 0x1A0
T3_OFF_FP_MODE = 0x1A8
T3_OFF_YMM_HI = 0x1C0
T3_OFF_LIT_POOL = 0x2C0  # x16 + 0x2C0 == x18 + 0x86C0 (16B-aligned EL0-RW literal pool; OFF_CC is execute-only!)
T3_CTX_LIT_POOL_OFF = 0x400 + T3_OFF_LIT_POOL  # offset from (x18 + 0x8000) = 0x6C0
CTX_CR0_OFF = 416
CTX_CR4_OFF = 440
CTX_FP_TOP_WORD_OFF = 4784
CTX_MON_FP_MODE_OFF = 4836
CTX_FP_D_VALID_OFF = 30696
CTX_FP_D_OFF = 30704
CTX_XCR0_OFF = 30768
CTX_AVX_ACTIVE_OFF = 30776
CTX_YMM_HI_OFF = 30784


# ---- Exact ARM64 Instruction Encoders ----
def enc_nop() -> int:
    return 0xD503201F


def enc_add_imm(rd: int, rn: int, imm12: int, shift12: bool = False) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x91000000 | ((1 if shift12 else 0) << 22) | (imm12 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_sub_imm(rd: int, rn: int, imm12: int, shift12: bool = False) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0xD1000000 | ((1 if shift12 else 0) << 22) | (imm12 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_uxth_w(rd: int, rn: int) -> int:
    return 0x53003C00 | ((rn & 31) << 5) | (rd & 31)


def enc_add_imm_w(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x11000000 | (imm12 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_sub_reg(rd: int, rn: int, rm: int) -> int:
    return 0xCB000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)


def enc_cmp_reg(rn: int, rm: int) -> int:
    return 0xEB00001F | ((rm & 31) << 16) | ((rn & 31) << 5)


def enc_cmp_imm_w(rn: int, imm12: int) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x7100001F | (imm12 << 10) | ((rn & 31) << 5)


def enc_sub_imm_w(rd: int, rn: int, imm12: int) -> int:
    # 32-bit SUB Wd, Wn, #imm12 (does NOT modify NZCV flags!)
    assert 0 <= imm12 <= 0xFFF
    return 0x51000000 | (imm12 << 10) | ((rn & 31) << 5) | (rd & 31)


def enc_csel(rd: int, rn: int, rm: int, cond: int) -> int:
    return 0x9A800000 | ((rm & 31) << 16) | ((cond & 15) << 12) | ((rn & 31) << 5) | (rd & 31)


def enc_mov_x(rd: int, rm: int) -> int:
    return 0xAA0003E0 | ((rm & 31) << 16) | (rd & 31)


def enc_mov_w(rd: int, rm: int) -> int:
    return 0x2A0003E0 | ((rm & 31) << 16) | (rd & 31)


def enc_orr_v16b(vd: int, vn: int) -> int:
    # MOV Vd.16B, Vn.16B (ORR Vd.16B, Vn.16B, Vn.16B)
    return 0x4EA01C00 | ((vn & 31) << 16) | ((vn & 31) << 5) | (vd & 31)


def enc_movz_x(rd: int, imm16: int, shift: int = 0) -> int:
    assert shift in (0, 16, 32, 48)
    hw = shift // 16
    return 0xD2800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def enc_movk_x(rd: int, imm16: int, shift: int) -> int:
    assert shift in (0, 16, 32, 48)
    hw = shift // 16
    return 0xF2800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def enc_and_imm_0xfff(rd: int, rn: int) -> int:
    # 64-bit AND Xd, Xn, #0xFFF: sf=1, opc=00, N=1, immr=0, imms=11
    return 0x92402C00 | ((rn & 31) << 5) | (rd & 31)


def enc_lsr_imm_x(rd: int, rn: int, shift: int) -> int:
    assert 0 <= shift < 64
    if shift == 0:
        return enc_mov_x(rd, rn)
    return 0xD340FC00 | (shift << 16) | ((rn & 31) << 5) | (rd & 31)


def enc_stp_x(rt1: int, rt2: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0 and -512 <= byte_off <= 504
    imm7 = (byte_off // 8) & 0x7F
    return 0xA9000000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31)


def enc_ldp_x(rt1: int, rt2: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0 and -512 <= byte_off <= 504
    imm7 = (byte_off // 8) & 0x7F
    return 0xA9400000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31)


def enc_str_x(rt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0 and 0 <= byte_off < 32768
    imm12 = byte_off // 8
    return 0xF9000000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_ldr_x(rt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0 and 0 <= byte_off < 32768
    imm12 = byte_off // 8
    return 0xF9400000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_ldr_w(rt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 4 == 0 and 0 <= byte_off < 16384
    imm12 = byte_off // 4
    return 0xB9400000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_str_w(rt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 4 == 0 and 0 <= byte_off < 16384
    imm12 = byte_off // 4
    return 0xB9000000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_uxtb_w(rd: int, rn: int) -> int:
    return 0x53001C00 | ((rn & 31) << 5) | (rd & 31)


def enc_bfc_w_bit1(rd: int) -> int:
    # BFI Wd, WZR, #1, #1 (clears MON_FP_RES_X87 bit 1 without touching NZCV)
    return 0x331F03E0 | (rd & 31)


def enc_stp_d(dt1: int, dt2: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0 and -512 <= byte_off <= 504
    imm7 = (byte_off // 8) & 0x7F
    return 0x6D000000 | (imm7 << 15) | ((dt2 & 31) << 10) | ((rn & 31) << 5) | (dt1 & 31)


def enc_fmov_x_d(rd: int, dn: int) -> int:
    return 0x9E660000 | ((dn & 31) << 5) | (rd & 31)


def enc_tbz_w(rt: int, bit: int, words: int) -> int:
    assert 0 <= bit < 32 and -8192 <= words < 8192
    return 0x36000000 | ((bit & 31) << 19) | ((words & 0x3FFF) << 5) | (rt & 31)


def enc_tbnz_w(rt: int, bit: int, words: int) -> int:
    assert 0 <= bit < 32 and -8192 <= words < 8192
    return 0x37000000 | ((bit & 31) << 19) | ((words & 0x3FFF) << 5) | (rt & 31)


def enc_ldrb(rt: int, rn: int, byte_off: int = 0) -> int:
    assert 0 <= byte_off < 4096
    return 0x39400000 | (byte_off << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_strb(rt: int, rn: int, byte_off: int = 0) -> int:
    assert 0 <= byte_off < 4096
    return 0x39000000 | (byte_off << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_stp_q(qt1: int, qt2: int, rn: int, byte_off: int) -> int:
    assert byte_off % 16 == 0 and -1024 <= byte_off <= 1008
    imm7 = (byte_off // 16) & 0x7F
    return 0xAD000000 | (imm7 << 15) | ((qt2 & 31) << 10) | ((rn & 31) << 5) | (qt1 & 31)


def enc_ldp_q(qt1: int, qt2: int, rn: int, byte_off: int) -> int:
    assert byte_off % 16 == 0 and -1024 <= byte_off <= 1008
    imm7 = (byte_off // 16) & 0x7F
    return 0xAD400000 | (imm7 << 15) | ((qt2 & 31) << 10) | ((rn & 31) << 5) | (qt1 & 31)


def enc_tst_w_0xc(rn: int) -> int:
    # TST Wn, #0xc (ANDS WZR, Wn, #0xc)
    return 0x721E041F | ((rn & 31) << 5)


def enc_str_q(qt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 16 == 0 and 0 <= byte_off < 65536
    imm12 = byte_off // 16
    return 0x3D800000 | (imm12 << 10) | ((rn & 31) << 5) | (qt & 31)


def enc_ldr_q(qt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 16 == 0 and 0 <= byte_off < 65536
    imm12 = byte_off // 16
    return 0x3DC00000 | (imm12 << 10) | ((rn & 31) << 5) | (qt & 31)


def enc_movi_v0(vd: int) -> int:
    # movi vD.2d, #0
    return 0x6F00E400 | (vd & 31)


def enc_mrs_nzcv(rt: int) -> int:
    return 0xD53B4200 | (rt & 31)


def enc_msr_nzcv(rt: int) -> int:
    return 0xD51B4200 | (rt & 31)


def enc_b(words: int) -> int:
    return 0x14000000 | (words & 0x3FFFFFF)


def enc_bl(words: int) -> int:
    return 0x94000000 | (words & 0x3FFFFFF)


def enc_b_cond(cond: int, words: int) -> int:
    return 0x54000000 | ((words & 0x7FFFF) << 5) | (cond & 15)


def enc_cbz_x(rt: int, words: int) -> int:
    return 0xB4000000 | ((words & 0x7FFFF) << 5) | (rt & 31)


def enc_cbz_w(rt: int, words: int) -> int:
    return 0x34000000 | ((words & 0x7FFFF) << 5) | (rt & 31)


def enc_cbnz_w(rt: int, words: int) -> int:
    return 0x35000000 | ((words & 0x7FFFF) << 5) | (rt & 31)


def enc_svc(imm: int) -> int:
    return 0xD4000001 | ((imm & 0xFFFF) << 5)


def enc_udiv_x(rd: int, rn: int, rm: int) -> int:
    return 0x9AC00800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)


def enc_add_reg_x(rd: int, rn: int, rm: int) -> int:
    return 0x8B000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)


def enc_add_reg_w(rd: int, rn: int, rm: int) -> int:
    return 0x0B000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)


# ---- Mach-O 64-bit Object Parser & Literal Pool Rewriter ----
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
ARM64_RELOC_BRANCH26 = 2
ARM64_RELOC_PAGE21 = 3
ARM64_RELOC_PAGEOFF12 = 4


def parse_macho_arm64_obj(obj_path: Path) -> tuple[list[int], list[int]]:
    """Extract ARM64 instruction words from __TEXT,__text and resolve any local constant pool."""
    data = obj_path.read_bytes()
    magic, cputype, _, filetype, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise RuntimeError(f"{obj_path}: not a 64-bit Mach-O object")

    sections: list[dict] = []
    syms: list[tuple[str, int, int]] = []  # (name, n_sect, n_value)
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                sectname = data[soff : soff + 16].split(b"\0", 1)[0].decode()
                segname = data[soff + 16 : soff + 32].split(b"\0", 1)[0].decode()
                addr, size, foff, align, reloff, nreloc, flags = struct.unpack_from("<QQIIIII", data, soff + 32)
                sections.append({
                    "sect": sectname,
                    "seg": segname,
                    "addr": addr,
                    "size": size,
                    "foff": foff,
                    "align": align,
                    "reloff": reloff,
                    "nreloc": nreloc,
                    "bytes": data[foff : foff + size] if foff else b"\0" * size,
                })
                soff += 80
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
            for k in range(nsyms):
                strx, ntype, nsect, ndesc, nval = struct.unpack_from("<IBBHQ", data, symoff + k * 16)
                end = data.index(0, stroff + strx)
                nm = data[stroff + strx : end].decode(errors="replace")
                syms.append((nm, nsect, nval))
        off += cmdsize

    text_sec = next((s for s in sections if s["seg"] == "__TEXT" and s["sect"] == "__text"), None)
    if not text_sec:
        raise RuntimeError(f"{obj_path}: missing __TEXT,__text")
    if text_sec["size"] % 4 != 0:
        raise RuntimeError(f"{obj_path}: __text size not 4-byte aligned")

    words = list(struct.unpack(f"<{text_sec['size'] // 4}I", text_sec["bytes"]))

    # Inspect relocations in __TEXT,__text
    relocs = []
    for k in range(text_sec["nreloc"]):
        r_addr, r_val = struct.unpack_from("<iI", data, text_sec["reloff"] + k * 8)
        r_sym = r_val & 0xFFFFFF
        r_pcrel = (r_val >> 24) & 1
        r_len = (r_val >> 25) & 3
        r_extern = (r_val >> 27) & 1
        r_type = (r_val >> 28) & 0xF
        relocs.append((r_addr, r_sym, r_pcrel, r_len, r_extern, r_type))

    # Rewrite local literal-pool ADRP (PAGE21) + LDR/ADD (PAGEOFF12) to read from per-vCPU EL0-RW T3State
    # (`x18 + 0x86C0`, i.e. `[xN, #(0x6C0 + poff)]` with `ADRP xN -> add xN, x18, #8, lsl #12`).
    # CRITICAL: Stage-1 maps OFF_CC / OFF_CC2 as EL0 execute-only (AP=00, UXN=0), so PC-relative `LDR #imm19`
    # into OFF_CC would raise an EL0 Data Abort permission fault!
    lit_pool_bytes = bytearray()
    lit_map: dict[tuple[int, int], int] = {}  # (sect_1based, offset) -> byte offset in lit_pool_bytes

    def alloc_literal(sect_idx1: int, sect_off: int, nbytes: int) -> int:
        key = (sect_idx1, sect_off)
        if key in lit_map:
            return lit_map[key]
        sec = sections[sect_idx1 - 1]
        if sect_off < 0 or sect_off + nbytes > len(sec["bytes"]):
            raise RuntimeError(f"literal out of bounds in {sec['seg']},{sec['sect']}+{sect_off}")
        while len(lit_pool_bytes) % 16 != 0:
            lit_pool_bytes.append(0)
        pos = len(lit_pool_bytes)
        lit_pool_bytes.extend(sec["bytes"][sect_off : sect_off + nbytes])
        while len(lit_pool_bytes) % 8 != 0:
            lit_pool_bytes.append(0)
        lit_map[key] = pos
        return pos

    page21_by_reg: dict[int, tuple[int, int, int]] = {}  # reg -> (word_idx, sect_1based, sym_off)

    # Sort relocs by r_addr ascending
    relocs.sort(key=lambda x: x[0])
    for r_addr, r_sym, r_pcrel, r_len, r_extern, r_type in relocs:
        widx = r_addr // 4
        if r_extern:
            sym_name, sym_sect, sym_val = syms[r_sym]
            if sym_sect == 0:
                raise RuntimeError(f"Forbidden unresolved external symbol in LLVM output: {sym_name}")
            sec_idx1 = sym_sect
            target_off = sym_val - sections[sec_idx1 - 1]["addr"]
        else:
            sec_idx1 = r_sym
            target_off = 0

        if r_type == ARM64_RELOC_PAGE21:
            insn = words[widx]
            if (insn & 0x9F000000) != 0x90000000:
                raise RuntimeError(f"PAGE21 reloc on non-ADRP instruction 0x{insn:08x}")
            rd = insn & 31
            page21_by_reg[rd] = (widx, sec_idx1, target_off)
            # xRd = x18 + 0x8000 (works even when one ADRP feeds multiple PAGEOFF12 loads/adds!)
            words[widx] = enc_add_imm(rd, 18, 8, shift12=True)
        elif r_type == ARM64_RELOC_PAGEOFF12:
            insn = words[widx]
            rn = (insn >> 5) & 31
            rt = insn & 31
            if rn not in page21_by_reg:
                raise RuntimeError(f"PAGEOFF12 without matching PAGE21 for x{rn}")
            _, p_sec, p_off = page21_by_reg[rn]
            imm12 = (insn >> 10) & 0xFFF
            if (insn & 0xFFC00000) == 0x3DC00000:  # LDR Qt, [Xn, #imm12*16]
                poff = alloc_literal(p_sec, p_off + imm12 * 16, 16)
                boff = T3_CTX_LIT_POOL_OFF + poff
                assert boff % 16 == 0 and (boff // 16) <= 0xFFF
                words[widx] = 0x3DC00000 | ((boff // 16) << 10) | (rn << 5) | rt
            elif (insn & 0xFFC00000) == 0xFD400000:  # LDR Dt, [Xn, #imm12*8]
                poff = alloc_literal(p_sec, p_off + imm12 * 8, 8)
                boff = T3_CTX_LIT_POOL_OFF + poff
                assert boff % 8 == 0 and (boff // 8) <= 0xFFF
                words[widx] = 0xFD400000 | ((boff // 8) << 10) | (rn << 5) | rt
            elif (insn & 0xFFC00000) == 0xBD400000:  # LDR St, [Xn, #imm12*4]
                poff = alloc_literal(p_sec, p_off + imm12 * 4, 4)
                boff = T3_CTX_LIT_POOL_OFF + poff
                assert boff % 4 == 0 and (boff // 4) <= 0xFFF
                words[widx] = 0xBD400000 | ((boff // 4) << 10) | (rn << 5) | rt
            elif (insn & 0xFFC00000) == 0xF9400000:  # LDR Xt, [Xn, #imm12*8]
                poff = alloc_literal(p_sec, p_off + imm12 * 8, 8)
                boff = T3_CTX_LIT_POOL_OFF + poff
                assert boff % 8 == 0 and (boff // 8) <= 0xFFF
                words[widx] = 0xF9400000 | ((boff // 8) << 10) | (rn << 5) | rt
            elif (insn & 0xFFC00000) == 0xB9400000:  # LDR Wt, [Xn, #imm12*4]
                poff = alloc_literal(p_sec, p_off + imm12 * 4, 4)
                boff = T3_CTX_LIT_POOL_OFF + poff
                assert boff % 4 == 0 and (boff // 4) <= 0xFFF
                words[widx] = 0xB9400000 | ((boff // 4) << 10) | (rn << 5) | rt
            elif (insn & 0xFFC00000) == 0x91000000:  # ADD Xd, Xn, #imm12
                rem_sec = len(sections[p_sec - 1]["bytes"]) - (p_off + imm12)
                if rem_sec <= 0 or rem_sec > 256:
                    raise RuntimeError(f"Unsupported PAGEOFF12 ADD span={rem_sec} at word {widx}")
                poff = alloc_literal(p_sec, p_off + imm12, rem_sec)
                boff = T3_CTX_LIT_POOL_OFF + poff
                if boff > 0xFFF:
                    raise RuntimeError(f"PAGEOFF12 ADD offset {boff} exceeds imm12")
                words[widx] = enc_add_imm(rt, rn, boff)
            else:
                raise RuntimeError(f"Unsupported PAGEOFF12 insn 0x{insn:08x} at word {widx}")
        elif r_type == ARM64_RELOC_BRANCH26:
            raise RuntimeError(f"Forbidden external/branch relocation in LLVM output at word {widx}")
        else:
            raise RuntimeError(f"Unsupported Mach-O reloc type {r_type} at word {widx}")

    pool_words: list[int] = []
    if lit_pool_bytes:
        while len(lit_pool_bytes) % 8 != 0:
            lit_pool_bytes.append(0)
        if len(lit_pool_bytes) > 4096:
            raise RuntimeError(f"Tier-3 literal pool too large ({len(lit_pool_bytes)} bytes)")
        pool_words = list(struct.unpack(f"<{len(lit_pool_bytes) // 4}I", lit_pool_bytes))

    return words, pool_words


def rewrite_tier3_asm(asm_text: str, strict_v24_31: bool, rename_leg32_x8: bool) -> tuple[str, bool]:
    """Zero-runtime-overhead static register renaming on LLVM .s output:
    - When `strict_v24_31=True` (ALL pure-integer loops on x64, WOW64, and Legacy32):
      remaps EVERY vector register `v0..v23` strictly into caller-saved scratch `v24..v31` (0 guest XMM/YMM/x87
      touches, 0 save/restore, 0 CR0.TS traps/bailouts under CPACR_EL1.FPEN=3).
    - When `strict_v24_31=False` (Legacy32 guest-FP loops): remaps `v8..v15` away from resident x87 `d8..d15`,
      prioritizing `v24..v31`, then `v16..v23`, then unused `v0..v7`.
    - When `rename_leg32_x8=True` (Legacy32): also renames GPR scratch `x8/w8 -> x15/w15` (with `x9,x15` reserved).
    Preserves contiguity for ARM64 multi-register list instructions (`ld2 { v0.4s, v1.4s }`, `{ v0.16b - v3.16b }`).
    """
    lines = asm_text.splitlines()
    parsed: list[tuple[bool, str, str, str]] = []  # (is_insn, code_part, sep, comment)
    used_vregs: set[int] = set()
    brace_ranges: list[tuple[int, int]] = []

    forbid_v_lo, forbid_v_hi = (0, 23) if strict_v24_31 else (8, 15)
    vreg_re = re.compile(r"\b([vqdsbh])([0-9]{1,2})(?=\b|\.)")
    gpr_forbid_re = re.compile(r"\b[xw](?:9|15)\b")

    for line in lines:
        code_part, sep, comment = line.partition(";")
        st = code_part.strip()
        if not st or st.startswith(".") or st.endswith(":"):
            parsed.append((False, code_part, sep, comment))
            continue
        # Handle inline label prefix if any (`LBB0_1: mov ...`)
        if ":" in st:
            lbl, _, rest = code_part.partition(":")
            if not rest.strip() or rest.strip().startswith("."):
                parsed.append((False, code_part, sep, comment))
                continue
        if rename_leg32_x8 and gpr_forbid_re.search(code_part):
            return asm_text, False
        for vm in vreg_re.finditer(code_part):
            vn = int(vm.group(2))
            if 0 <= vn <= 31:
                used_vregs.add(vn)
        # Detect multi-register NEON lists `{ ... }` so sequential tuples remap contiguously
        for bm in re.finditer(r"\{([^}]*)\}", code_part):
            bbody = bm.group(1)
            bnums = [int(m.group(2)) for m in vreg_re.finditer(bbody) if 0 <= int(m.group(2)) <= 31]
            if len(bnums) >= 2:
                lo, hi = min(bnums), max(bnums)
                if "-" in bbody and bnums[0] > bnums[-1]:
                    if (
                        any(forbid_v_lo <= x <= forbid_v_hi for x in range(bnums[0], 32))
                        or any(forbid_v_lo <= x <= forbid_v_hi for x in range(0, bnums[-1] + 1))
                    ):
                        return asm_text, False
                elif hi - lo != len(bnums) - 1 and "-" not in bbody:
                    if any(forbid_v_lo <= x <= forbid_v_hi for x in bnums):
                        return asm_text, False
                if lo <= forbid_v_hi and hi >= forbid_v_lo:
                    brace_ranges.append((lo, hi))
        parsed.append((True, code_part, sep, comment))

    vmap: dict[int, int] = {}
    need_remap = {v for v in used_vregs if forbid_v_lo <= v <= forbid_v_hi}
    if need_remap:
        # Build exact minimal contiguous components from brace_ranges + remaining singletons
        parent = {v: v for v in range(32)}
        active = set(need_remap)
        for lo, hi in brace_ranges:
            for r in range(lo, hi + 1):
                active.add(r)
                if r > lo:
                    ra, rb = parent[lo], parent[r]
                    for k in range(32):
                        if parent[k] == rb:
                            parent[k] = ra
        groups_by_root: dict[int, list[int]] = {}
        for r in sorted(active):
            groups_by_root.setdefault(parent[r], []).append(r)
        groups: list[tuple[int, int]] = []
        for regs in groups_by_root.values():
            lo, hi = min(regs), max(regs)
            if regs != list(range(lo, hi + 1)):
                return asm_text, False
            groups.append((lo, hi))
        # Allocate longest contiguous groups first
        groups.sort(key=lambda g: -(g[1] - g[0] + 1))

        if strict_v24_31:
            avail = set(range(24, 32)) - (used_vregs - active)
            cand_windows = [range(24, 32)]
        else:
            avail = set(range(32)) - set(range(8, 16)) - (used_vregs - active)
            cand_windows = [range(24, 32), range(16, 32), range(0, 8)]

        for lo, hi in groups:
            width = hi - lo + 1
            placed = None
            for win in cand_windows:
                wlist = list(win)
                for idx in range(len(wlist) - width + 1):
                    span = wlist[idx : idx + width]
                    if span[-1] - span[0] == width - 1 and all(r in avail for r in span):
                        placed = span
                        break
                if placed is not None:
                    break
            if placed is None:
                return asm_text, False
            for src_r, dst_r in zip(range(lo, hi + 1), placed):
                vmap[src_r] = dst_r
                avail.remove(dst_r)

    if rename_leg32_x8:
        token_re = re.compile(r"\b([xw])8\b|\b([vqdsbh])([0-9]{1,2})(?=\b|\.)")
    else:
        token_re = re.compile(r"(?!x)x|\b([vqdsbh])([0-9]{1,2})(?=\b|\.)")

    def repl_tok(m: re.Match) -> str:
        if rename_leg32_x8:
            if m.group(1) is not None:
                return f"{m.group(1)}15"
            pfx = m.group(2)
            vn = int(m.group(3))
        else:
            pfx = m.group(1)
            vn = int(m.group(2))
        return f"{pfx}{vmap.get(vn, vn)}"

    out_lines: list[str] = []
    for is_insn, code_part, sep, comment in parsed:
        if not is_insn:
            out_lines.append(code_part + sep + comment)
            continue
        if ":" in code_part and not code_part.lstrip().startswith(":"):
            first_ws = code_part.strip().split(None, 1)[0]
            if first_ws.endswith(":"):
                lbl_part, colon, rest_part = code_part.partition(":")
                new_code = lbl_part + colon + token_re.sub(repl_tok, rest_part)
                out_lines.append(new_code + sep + comment)
                continue
        new_code = token_re.sub(repl_tok, code_part)
        out_lines.append(new_code + sep + comment)

    return "\n".join(out_lines) + "\n", True


def isolate_pure_int_asm(asm_text: str, is_legacy32: bool = False) -> tuple[str, bool]:
    return rewrite_tier3_asm(asm_text, strict_v24_31=True, rename_leg32_x8=is_legacy32)


def rename_legacy32_asm(asm_text: str) -> tuple[str, bool]:
    return rewrite_tier3_asm(asm_text, strict_v24_31=False, rename_leg32_x8=True)


def analyze_objdump(obj_path: Path, had_rewritten_adrp: bool, objdump_bin: Path = OBJDUMP_BIN,
                    legacy32_x87_clean: bool = False, pure_int_v24_only: bool = False) -> dict:
    """Use llvm-objdump to audit every instruction in <loop>.o and collect exact clobbered reg masks."""
    res = subprocess.run(
        [str(objdump_bin), "-d", "--no-show-raw-insn", str(obj_path)],
        capture_output=True, text=True, check=True,
    )
    gpr_mask = 0
    vreg_mask = 0
    uses_sp = False
    neon_ops: dict[str, int] = {}
    hw_scalar_ops: dict[str, int] = {}
    insn_cnt = 0
    forbidden_mnems = {"svc", "hvc", "smc", "brk", "hlt", "mrs", "msr", "bl", "blr", "br"}
    hw_scalar_mnems = {
        "crc32b", "crc32h", "crc32w", "crc32x",
        "crc32cb", "crc32ch", "crc32cw", "crc32cx",
        "rbit", "clz", "cls", "cnt", "ctz",
        "udiv", "sdiv", "umulh", "smulh",
    }
    reserved_gprs = {18, 26, 27, 28}
    if legacy32_x87_clean:
        reserved_gprs |= {8, 9}

    for line in res.stdout.splitlines():
        m = re.match(r"^\s*[0-9a-f]+:\s+([a-z0-9_.]+)\s*(.*)$", line.strip())
        if not m:
            continue
        mnem = m.group(1).lower()
        ops = m.group(2).split(";", 1)[0].strip()
        insn_cnt += 1

        if mnem == "adrp" and not had_rewritten_adrp:
            raise RuntimeError(f"Unexpected ADRP in LLVM output: {line}")
        if mnem in forbidden_mnems:
            raise RuntimeError(f"Forbidden instruction '{mnem}' in LLVM output: {line}")

        if mnem in ("fmla.4s", "fmla.2d", "fmul.4s", "fmul.2d", "fadd.4s", "fadd.2d",
                    "add.4s", "add.2d", "addv.4s", "csel", "csinc", "csinv", "madd", "msub") or (
            "." in mnem and not mnem.startswith("b.")
        ):
            neon_ops[mnem] = neon_ops.get(mnem, 0) + 1
        if mnem in hw_scalar_mnems:
            hw_scalar_ops[mnem] = hw_scalar_ops.get(mnem, 0) + 1

        if re.search(r"\bsp\b", ops):
            uses_sp = True
        for rm in re.finditer(r"\b[xw]([0-9]{1,2})\b", ops):
            r = int(rm.group(1))
            if r <= 30:
                if r in reserved_gprs:
                    raise RuntimeError(f"LLVM touched reserved HVDBT register x{r}: {line}")
                gpr_mask |= (1 << r)
        for vm in re.finditer(r"\b[vqdsbh]([0-9]{1,2})\b", ops):
            v = int(vm.group(1))
            if v <= 31:
                if pure_int_v24_only and v < 24:
                    raise RuntimeError(f"Pure-integer Tier-3 loop touched guest-visible v{v} (must stay in v24..v31): {line}")
                if legacy32_x87_clean and 8 <= v <= 15:
                    raise RuntimeError(f"Legacy32 static x87 rename left forbidden v{v} (d8..d15) in LLVM output: {line}")
                vreg_mask |= (1 << v)

    if pure_int_v24_only and (vreg_mask & 0x00FFFFFF) != 0:
        raise RuntimeError(f"Pure-integer Tier-3 loop vreg_mask=0x{vreg_mask:08x} touched v0..v23")

    # Also treat x0 as always clobbered (carries &T3State in and exit_id out)
    gpr_mask |= 1
    return {
        "insn_count": insn_cnt,
        "gpr_mask": gpr_mask,
        "vreg_mask": vreg_mask,
        "uses_sp": uses_sp,
        "neon_ops": neon_ops,
        "hw_scalar_ops": hw_scalar_ops,
        "disasm": res.stdout,
    }


def emit_wrapper_and_link(meta: dict, fn_words: list[int], pool_words: list[int], audit: dict,
                          disable_chunking: bool = False, legacy32_x87_clean: bool = False) -> dict:
    """Assemble the complete position-independent HVDBT Tier-3 block:
    [Preheader/Page-Chunk Wrapper] + [SVC_DIRECT Exit Stubs] + [Bailout Stub] + [LLVM -O3 Body + LitPool]
    """
    code: list[int] = []
    relocs: list[dict] = []
    pcmaps: list[dict] = []

    def emit(w: int) -> int:
        idx = len(code)
        code.append(w & 0xFFFFFFFF)
        return idx

    def patch_b(site: int, target: int) -> None:
        code[site] = enc_b(target - site)

    def patch_bl(site: int, target: int) -> None:
        code[site] = enc_bl(target - site)

    def patch_cbz_x(site: int, rt: int, target: int) -> None:
        code[site] = enc_cbz_x(rt, target - site)

    def patch_cbz_w(site: int, rt: int, target: int) -> None:
        code[site] = enc_cbz_w(rt, target - site)

    def patch_cbnz_w(site: int, rt: int, target: int) -> None:
        code[site] = enc_cbnz_w(rt, target - site)

    def patch_b_cond(site: int, cond: int, target: int) -> None:
        code[site] = enc_b_cond(cond, target - site)

    def patch_tbz_w(site: int, rt: int, bit: int, target: int) -> None:
        code[site] = enc_tbz_w(rt, bit, target - site)

    def patch_tbnz_w(site: int, rt: int, bit: int, target: int) -> None:
        code[site] = enc_tbnz_w(rt, bit, target - site)

    gpr_read = meta["gpr_read_mask"]
    gpr_write = meta["gpr_write_mask"]
    xmm_read = meta["xmm_read_mask"]
    xmm_write = meta["xmm_write_mask"]
    vex128_xmm_write = meta.get("vex128_xmm_write_mask", xmm_write if meta["uses_vex"] else 0)
    ymm256_read = meta.get("ymm256_read_mask", 0)
    ymm256_write = meta.get("ymm256_write_mask", 0)
    ymm256_used = ymm256_read | ymm256_write
    uses_ymm256 = bool(ymm256_used != 0)
    clob_gpr = audit["gpr_mask"]
    clob_vreg = audit["vreg_mask"]
    uses_sp = audit["uses_sp"]
    uses_vex = meta["uses_vex"]
    first_avx_at_head = bool(meta.get("first_avx_at_head", False))
    compat = bool(meta.get("compat", False))
    legacy32 = bool(meta.get("legacy32", False))
    is_32 = compat or legacy32
    has_internal_jmp = bool(meta.get("has_internal_jmp", False))
    single_bb = bool(meta.get("single_bb", not has_internal_jmp))
    has_inner_backedge = bool(meta.get("has_inner_backedge", False))
    nested_inner_ok = bool(meta.get("nested_inner_ok", False))
    has_mem_writes = bool(meta.get("has_mem_writes", True))
    deopt_ro = bool(meta.get("deopt_ro", False)) and (not has_mem_writes)
    has_vzeroupper_uncond = bool(meta.get("has_vzeroupper_uncond", False))
    has_vzeroupper_cond = bool(meta.get("has_vzeroupper_cond", False))
    latch_exit_id = int(meta.get("latch_exit_id", 0))
    has_mem_ops = bool(meta.get("has_mem_ops", False))
    exits: list[int] = [(x & 0xFFFFFFFF) if is_32 else x for x in meta["exits"]]
    chunk_ok = meta.get("chunk_ok", False) and (not disable_chunking) and (not has_inner_backedge) and (not deopt_ro)
    fixed_probes = meta.get("fixed_probes", [])
    # Enforce forward-only fixed_mem_ok defense-in-depth (0 <= base_reg < 16, zero inner backedges)
    fixed_mem_ok = (
        bool(meta.get("fixed_mem_ok", False))
        and (not has_inner_backedge)
        and (not deopt_ro)
        and len(fixed_probes) > 0
        and all(0 <= int(fp.get("base_reg", -1)) < 16 for fp in fixed_probes)
    )
    # Multi-BB strict-dominance guarded memory accesses (counted loop, !has_inner_backedge, all uncond mem covered)
    guarded_mem_ok = (
        bool(meta.get("guarded_mem_ok", False))
        and (not single_bb)
        and (not has_inner_backedge)
        and (not deopt_ro)
    )
    if has_mem_ops and not chunk_ok and not fixed_mem_ok and not guarded_mem_ok and not deopt_ro and not disable_chunking:
        raise RuntimeError(
            f"Refusing #PF/spinlock-unsafe Tier-3 loop at 0x{meta.get('head_rip', 0):x}: "
            "has_mem_ops=True without proven page-safe chunk_ok, counted stack fixed_mem_ok, guarded_mem_ok, or deopt_ro"
        )
    streams = meta.get("streams", [])
    counter_reg = meta.get("counter_reg", 1)

    # Minimal exact guest register save/restore sets using upward-exposed live-in masks & direct ABI args.
    reg_args: list[int] = [int(r) for r in meta.get("reg_args", [])]
    pass_ctx_ymm_hi: bool = bool(meta.get("pass_ctx_ymm_hi", False))
    ctx_hi_reg: int = (1 + len(reg_args)) if pass_ctx_ymm_hi else -1
    vec_args: list[dict] = list(meta.get("vec_args", []))
    ret_gpr: int = int(meta.get("ret_gpr", -1))

    need_x87_mode_sync = bool(legacy32 and not legacy32_x87_clean)
    arch_gpr_mask = (0x00FF | (0x0300 if need_x87_mode_sync else 0)) if legacy32 else 0xFFFF
    guest_rd_mask = (gpr_read & 0x00FF) if is_32 else (gpr_read & 0xFFFF)
    guest_wr_mask = (gpr_write & 0x00FF) if is_32 else (gpr_write & 0xFFFF)
    guest_live_in_gpr = (meta.get("gpr_live_in_mask", gpr_read) & 0x00FF) if is_32 else (meta.get("gpr_live_in_mask", gpr_read) & 0xFFFF)
    guest_live_in_xmm = meta.get("xmm_live_in_mask", xmm_read) & 0xFFFF
    guest_live_in_ymm = meta.get("ymm256_live_in_mask", ymm256_read) & 0xFFFF

    reg_arg_mask = 0
    for r in reg_args:
        reg_arg_mask |= (1 << r)
    arg_dst_gpr_mask = ((1 << (len(reg_args) + (1 if pass_ctx_ymm_hi else 0))) - 1) << 1  # x1..xK[, x(K+1)]
    clob_arch = (clob_gpr | 1 | arg_dst_gpr_mask) & arch_gpr_mask

    vec_arg_lo_mask = 0
    vec_arg_hi_mask = 0
    for va in vec_args:
        if int(va.get("half", 0)) == 0:
            vec_arg_lo_mask |= (1 << int(va["reg"]))
        else:
            vec_arg_hi_mask |= (1 << int(va["reg"]))
    arg_dst_vreg_mask = (1 << len(vec_args)) - 1  # v0..vM-1

    vec_wr_any = (xmm_write | ymm256_write | vex128_xmm_write) & 0xFFFF
    clob_xmms_all = ((clob_vreg & 0xFFFF) | arg_dst_vreg_mask) & 0xFFFF
    ymm_wr_lo8 = (ymm256_write | (ymm256_used & vex128_xmm_write)) & 0xFF
    clob_ymm_lo8 = (clob_vreg >> 16) & 0xFF

    # Entry saves (executed ONCE before chunk_top, never per chunk!):
    # - Any live-in reg NOT passed via register argument (x1..x7 / v0..v7)
    # - Any caller-clobbered reg NOT overwritten by @t3_loop
    save_gprs = ((guest_live_in_gpr & ~reg_arg_mask) | (clob_arch & ~guest_wr_mask)) & arch_gpr_mask
    restore_gprs = (guest_wr_mask | clob_arch) & arch_gpr_mask
    if deopt_ro:
        # T3_DEOPT_RO: save complete entry snapshot of all 16 GPRs (0..15) so #PF mid-body can restore
        # full unmodified entry state (including RSP and Legacy32 x8..x15!) from T3State.
        save_gprs = 0xFFFF
    if need_x87_mode_sync:
        save_gprs |= (1 << 8) | (1 << 9)
        restore_gprs |= (1 << 8) | (1 << 9)

    save_xmms = ((guest_live_in_xmm & ~vec_arg_lo_mask) | (clob_xmms_all & ~vec_wr_any)) & 0xFFFF
    restore_xmms = (vec_wr_any | clob_xmms_all) & 0xFFFF

    save_ymm_hi_lo8 = (((guest_live_in_ymm & 0xFF) & ~vec_arg_hi_mask) | (clob_ymm_lo8 & ~ymm_wr_lo8)) & 0xFF
    save_ymm_hi_hi8 = 0  # YMM8..15 high lanes are read/written directly in EngineCtx.ymm_hi[8..15] (%st - 3008 + x*16)
    restore_ymm_hi_lo8 = (ymm_wr_lo8 | clob_ymm_lo8) & 0xFF
    restore_ymm_hi_hi8 = 0
    save_x19 = bool(clob_gpr & (1 << 19)) or deopt_ro
    flags_live_in = bool(meta.get("flags_live_in", True))
    flags_modified = bool(meta.get("flags_modified", True))
    guest_uses_fp_simd = bool((xmm_read | xmm_write | ymm256_used) != 0 or uses_vex)
    if deopt_ro and guest_uses_fp_simd:
        save_xmms = 0xFFFF
        save_ymm_hi_lo8 = 0xFF
    save_ymm_hi = save_ymm_hi_lo8 | (save_ymm_hi_hi8 << 8)
    if not guest_uses_fp_simd:
        if (clob_vreg & 0x00FFFFFF) != 0 or save_xmms != 0 or restore_xmms != 0 or save_ymm_hi != 0 or restore_ymm_hi_lo8 != 0:
            raise RuntimeError(
                f"Pure-integer Tier-3 loop at 0x{meta.get('head_rip', 0):x} violated v24..v31 isolation "
                f"(clob_vreg=0x{clob_vreg:08x}, save_xmms=0x{save_xmms:x}, save_ymm_hi=0x{save_ymm_hi:x})"
            )

    def emit_x16_t3state() -> None:
        emit(enc_add_imm(16, 18, 8, shift12=True))  # x16 = x18 + 0x8000
        emit(enc_add_imm(16, 16, 0x400))            # x16 = x18 + 0x8400

    def emit_gpr_stores(mask: int) -> None:
        for p in range(0, 16, 2):
            m2 = (mask >> p) & 3
            if m2 == 3:
                emit(enc_stp_x(p, p + 1, 16, p * 8))
            elif m2 == 1:
                emit(enc_str_x(p, 16, p * 8))
            elif m2 == 2:
                emit(enc_str_x(p + 1, 16, (p + 1) * 8))

    def emit_gpr_loads(mask: int) -> None:
        for p in range(0, 16, 2):
            m2 = (mask >> p) & 3
            if m2 == 3:
                emit(enc_ldp_x(p, p + 1, 16, p * 8))
            elif m2 == 1:
                emit(enc_ldr_x(p, 16, p * 8))
            elif m2 == 2:
                emit(enc_ldr_x(p + 1, 16, (p + 1) * 8))

    def emit_q_stores(mask: int, base_off: int, q_off: int = 0) -> None:
        for p in range(0, 16, 2):
            m2 = (mask >> p) & 3
            if m2 == 3:
                emit(enc_stp_q(q_off + p, q_off + p + 1, 16, base_off + p * 16))
            elif m2 == 1:
                emit(enc_str_q(q_off + p, 16, base_off + p * 16))
            elif m2 == 2:
                emit(enc_str_q(q_off + p + 1, 16, base_off + (p + 1) * 16))

    def emit_q_loads(mask: int, base_off: int, q_off: int = 0) -> None:
        for p in range(0, 16, 2):
            m2 = (mask >> p) & 3
            if m2 == 3:
                emit(enc_ldp_q(q_off + p, q_off + p + 1, 16, base_off + p * 16))
            elif m2 == 1:
                emit(enc_ldr_q(q_off + p, 16, base_off + p * 16))
            elif m2 == 2:
                emit(enc_ldr_q(q_off + p + 1, 16, base_off + (p + 1) * 16))

    def emit_parallel_move_gpr(moves: list[tuple[int, int]], tmp: int = 22) -> None:
        """Cycle-safe parallel register copy: dst_i <- src_i for distinct dst_i."""
        pending = {d: s for d, s in moves if d != s}
        while pending:
            srcs = set(pending.values())
            ready = [d for d in sorted(pending) if d not in srcs]
            if ready:
                for d in ready:
                    s = pending.pop(d)
                    emit(enc_mov_x(d, s))
            else:
                d0 = min(pending)
                s0 = pending[d0]
                emit(enc_mov_x(tmp, d0))
                # Chain moves ending at d0: d0 <- s0 <- ... <- prev
                cur = d0
                while cur in pending:
                    nxt = pending.pop(cur)
                    if nxt == d0:
                        emit(enc_mov_x(cur, tmp))
                        break
                    emit(enc_mov_x(cur, nxt))
                    cur = nxt

    def emit_parallel_move_v16b(moves: list[tuple[int, int]], tmp: int = 24) -> None:
        """Cycle-safe parallel 128-bit vector copy: v_dst <- v_src."""
        pending = {d: s for d, s in moves if d != s}
        while pending:
            srcs = set(pending.values())
            ready = [d for d in sorted(pending) if d not in srcs]
            if ready:
                for d in ready:
                    s = pending.pop(d)
                    emit(enc_orr_v16b(d, s))
            else:
                d0 = min(pending)
                emit(enc_orr_v16b(tmp, d0))
                cur = d0
                while cur in pending:
                    nxt = pending.pop(cur)
                    if nxt == d0:
                        emit(enc_orr_v16b(cur, tmp))
                        break
                    emit(enc_orr_v16b(cur, nxt))
                    cur = nxt

    def emit_prep_gpr_args(use_chunk_cnt: bool) -> None:
        if use_chunk_cnt and reg_args and reg_args[0] == counter_reg:
            g_moves = [(1 + idx, reg_args[idx]) for idx in range(1, len(reg_args))]
            emit_parallel_move_gpr(g_moves, tmp=22)
            emit(enc_mov_x(1, 23))
        else:
            g_moves = [(1 + idx, reg_args[idx]) for idx in range(len(reg_args))]
            emit_parallel_move_gpr(g_moves, tmp=22)
        if pass_ctx_ymm_hi:
            emit(enc_add_imm(ctx_hi_reg, 18, 7, shift12=True))
            emit(enc_add_imm(ctx_hi_reg, ctx_hi_reg, (CTX_YMM_HI_OFF - 0x7000) + 8 * 16))

    def emit_prep_vec_args() -> None:
        if vec_args:
            v_lo_moves = [(idx, int(va["reg"])) for idx, va in enumerate(vec_args) if int(va.get("half", 0)) == 0]
            emit_parallel_move_v16b(v_lo_moves, tmp=24)
            for idx, va in enumerate(vec_args):
                if int(va.get("half", 0)) == 1:
                    r = int(va["reg"])
                    if r < 8:
                        emit(enc_orr_v16b(idx, 16 + r))
                    else:
                        emit(enc_ldr_q(idx, 16, T3_OFF_YMM_HI + r * 16))

    def emit_prep_call_args(use_chunk_cnt: bool) -> None:
        emit_prep_gpr_args(use_chunk_cnt)
        emit_prep_vec_args()

    def emit_save_guest() -> None:
        emit_gpr_stores(save_gprs)
        if flags_live_in or deopt_ro:
            emit(enc_stp_x(21, 25, 16, T3_OFF_PFR))
        if save_x19:
            emit(enc_str_x(19, 16, T3_OFF_X19))
        emit_q_stores(save_xmms, T3_OFF_XMM, 0)
        emit_q_stores(save_ymm_hi_lo8, T3_OFF_YMM_HI, 16)
        if save_ymm_hi_hi8:
            emit(enc_add_imm(20, 18, 7, shift12=True))
            emit(enc_add_imm(20, 20, CTX_YMM_HI_OFF - 0x7000))
            for p in range(0, 8, 2):
                m2 = (save_ymm_hi_hi8 >> p) & 3
                if m2 == 3:
                    emit(enc_ldp_q(24, 25, 20, (8 + p) * 16))
                    emit(enc_stp_q(24, 25, 16, T3_OFF_YMM_HI + (8 + p) * 16))
                elif m2 == 1:
                    emit(enc_ldr_q(24, 20, (8 + p) * 16))
                    emit(enc_str_q(24, 16, T3_OFF_YMM_HI + (8 + p) * 16))
                elif m2 == 2:
                    emit(enc_ldr_q(24, 20, (8 + p + 1) * 16))
                    emit(enc_str_q(24, 16, T3_OFF_YMM_HI + (8 + p + 1) * 16))
        if need_x87_mode_sync:
            emit(enc_ldr_w(22, 18, CTX_MON_FP_MODE_OFF))
            emit(enc_str_w(22, 16, T3_OFF_FP_MODE))
            skip_x87 = emit(0)
            emit(enc_str_w(8, 18, CTX_FP_TOP_WORD_OFF))
            emit(enc_uxtb_w(20, 9))
            emit(enc_str_x(20, 18, CTX_FP_D_VALID_OFF))
            if save_xmms & 0xFF00:
                emit(enc_add_imm(20, 18, 7, shift12=True))
                emit(enc_add_imm(20, 20, CTX_FP_D_OFF - 0x7000))
                for p in range(0, 8, 2):
                    emit(enc_stp_d(8 + p, 9 + p, 20, p * 8))
            emit(enc_bfc_w_bit1(22))
            emit(enc_str_w(22, 18, CTX_MON_FP_MODE_OFF))
            patch_tbz_w(skip_x87, 22, 1, len(code))

    def emit_restore_guest() -> None:
        if restore_ymm_hi_hi8:
            emit(enc_add_imm(20, 18, 7, shift12=True))
            emit(enc_add_imm(20, 20, CTX_YMM_HI_OFF - 0x7000))
            for p in range(0, 8, 2):
                m2 = (restore_ymm_hi_hi8 >> p) & 3
                if m2 == 3:
                    emit(enc_ldp_q(24, 25, 16, T3_OFF_YMM_HI + (8 + p) * 16))
                    emit(enc_stp_q(24, 25, 20, (8 + p) * 16))
                elif m2 == 1:
                    emit(enc_ldr_q(24, 16, T3_OFF_YMM_HI + (8 + p) * 16))
                    emit(enc_str_q(24, 20, (8 + p) * 16))
                elif m2 == 2:
                    emit(enc_ldr_q(24, 16, T3_OFF_YMM_HI + (8 + p + 1) * 16))
                    emit(enc_str_q(24, 20, (8 + p + 1) * 16))
        emit_q_loads(restore_ymm_hi_lo8, T3_OFF_YMM_HI, 16)
        emit_q_loads(restore_xmms, T3_OFF_XMM, 0)
        if save_x19:
            emit(enc_ldr_x(19, 16, T3_OFF_X19))
        if flags_modified:
            emit(enc_ldp_x(21, 25, 16, T3_OFF_PFR))
        mem_restore_gprs = restore_gprs & ~(1 << ret_gpr) if ret_gpr >= 0 else restore_gprs
        emit_gpr_loads(mem_restore_gprs)
        if ret_gpr >= 0 and (restore_gprs & (1 << ret_gpr)):
            emit(enc_mov_x(ret_gpr, 23))
        if is_32:
            for r in range(8):
                if gpr_write & (1 << r):
                    emit(enc_mov_w(r, r))
        if need_x87_mode_sync:
            emit(enc_ldr_w(22, 16, T3_OFF_FP_MODE))
            emit(enc_str_w(22, 18, CTX_MON_FP_MODE_OFF))
        emit(enc_ldr_x(22, 16, T3_OFF_NZCV))
        emit(enc_msr_nzcv(22))

    # PcMap 0: exact block entry at head_rip (arm_word = 0, rip_off = 0)
    pcmaps.append({"arm_word": 0, "rip_off": 0})

    if deopt_ro:
        # Word 0 marker for Monitor T3_DEOPT_RO fast detection (pure-GPR NOP immediately overwritten at word 1)
        emit(0xAA1103F1 if guest_uses_fp_simd else 0xAA1003F0)
    emit_x16_t3state()
    emit(enc_mrs_nzcv(22))
    emit(enc_str_x(22, 16, T3_OFF_NZCV))

    bail_fixups: list[tuple[str, int, int]] = []  # (kind, site, reg)
    avx_trap_fixups: list[tuple[str, int, int]] = []

    # YMM/VEX architectural guard & MON_FP_AVX_YMM materialization:
    # - Guard (CR0 & 0xC) != 0 (#NM/#UD), !CR4.OSXSAVE, !XCR0.AVX -> bail to Tier-1 (or SVC_AVX_TRAP if AS_T1).
    # - When 256-bit YMM is used and (mon_fp_mode & MON_FP_AVX_YMM) == 0: invoke SVC_AVX_MODE (x16 = 1).
    if (uses_ymm256 or uses_vex) and not legacy32:
        can_bail = (not first_avx_at_head) and (not has_internal_jmp)
        target_fixups = bail_fixups if can_bail else avx_trap_fixups
        emit(enc_ldr_w(22, 18, CTX_CR0_OFF))
        emit(enc_tst_w_0xc(22))
        target_fixups.append(("bne", emit(0), 0))
        emit(enc_ldr_w(22, 18, CTX_CR4_OFF))
        target_fixups.append(("tbz_w18", emit(0), 22))
        emit(enc_add_imm(20, 18, 7, shift12=True))
        emit(enc_ldr_w(22, 20, CTX_XCR0_OFF - 0x7000))
        target_fixups.append(("tbz_w2", emit(0), 22))
        if uses_ymm256:
            emit(enc_ldr_w(22, 18, CTX_MON_FP_MODE_OFF))
            s_avx_ok = emit(0)
            emit(enc_ldr_x(22, 16, T3_OFF_NZCV))
            emit(enc_msr_nzcv(22))
            emit(enc_movz_x(16, 1))
            emit(enc_svc(SVC_AVX_MODE))
            emit_x16_t3state()
            patch_tbnz_w(s_avx_ok, 22, 0, len(code))

    # Zero-Trap Dual-View Lazy-FPU invariant:
    # - CPACR_EL1.FPEN=3 is permanently enabled.
    # - Pure-integer Tier-3 loops (`not guest_uses_fp_simd`) isolate all NEON strictly to scratch v24..v31
    #   (0 guest XMM/YMM/x87 touches, 0 CR0.TS checks/bailouts, full NEON speed under both TS=0 and TS=1).
    # - Guest-FP/SIMD Tier-3 loops (`guest_uses_fp_simd`, tagged T3BIN_FLAG_GUEST_FP) attach ONLY in TS=0&&EM=0
    #   views (0 fmov/CR0 checks!), while TS=1/EM=1 views stay in Tier-1 and deliver exact #NM/#UD.

    def emit_mov_u64(rd: int, val: int) -> None:
        chunks = [(sh, (val >> sh) & 0xFFFF) for sh in (0, 16, 32, 48) if ((val >> sh) & 0xFFFF) != 0]
        if not chunks:
            emit(enc_movz_x(rd, 0, 0))
            return
        emit(enc_movz_x(rd, chunks[0][1], chunks[0][0]))
        for sh, imm16 in chunks[1:]:
            emit(enc_movk_x(rd, imm16, sh))

    def emit_stage_lit_pool() -> None:
        if not pool_words:
            return
        assert len(pool_words) % 2 == 0
        for pw_i in range(0, len(pool_words), 2):
            v64 = (pool_words[pw_i] & 0xFFFFFFFF) | ((pool_words[pw_i + 1] & 0xFFFFFFFF) << 32)
            boff = T3_OFF_LIT_POOL + pw_i * 4
            if v64 == 0:
                emit(enc_str_x(31, 16, boff))
            else:
                emit_mov_u64(20, v64)
                emit(enc_str_x(20, 16, boff))

    def emit_fixed_probes() -> None:
        if not fixed_probes:
            return
        pcmaps.append({"arm_word": len(code), "rip_off": 0})
        for fp in fixed_probes:
            breg = fp["base_reg"]
            if int(breg) not in (4, 5):
                continue
            d_lo = int(fp["min_disp"])
            d_hi = int(fp["max_end"]) - 1
            offsets = [d_lo] if d_hi <= d_lo else [d_lo, d_hi]
            for off in offsets:
                if is_32:
                    if off >= 0:
                        emit(enc_add_imm_w(24, breg, off))
                    else:
                        emit(enc_sub_imm_w(24, breg, -off))
                else:
                    if off >= 0:
                        emit(enc_add_imm(24, breg, off))
                    else:
                        emit(enc_sub_imm(24, breg, -off))
                emit(enc_ldrb(20, 24, 0))
                if fp["is_write"]:
                    emit(enc_strb(20, 24, 0))

    def emit_vzeroupper_runtime() -> None:
        emit(enc_ldr_w(22, 18, CTX_MON_FP_MODE_OFF))
        skip_lo = emit(0)
        for k in range(8):
            emit(enc_movi_v0(16 + k))
        patch_tbz_w(skip_lo, 22, 0, len(code))
        emit(enc_add_imm(20, 18, 7, shift12=True))
        emit(enc_ldr_w(22, 20, CTX_AVX_ACTIVE_OFF - 0x7000))
        skip_hi = emit(0)
        emit(enc_movi_v0(24))
        for k in range(8, 16):
            emit(enc_str_q(24, 20, (CTX_YMM_HI_OFF - 0x7000) + k * 16))
        patch_cbz_w(skip_hi, 22, len(code))

    inline_straddle = bool(meta.get("has_internal_jmp", False))
    if chunk_ok:
        # Hoist entry save ONCE before s_cbz0 / chunk_top so neither s_cbz0 nor chunk loop skips it!
        emit_save_guest()
        if inline_straddle:
            emit_fixed_probes()
            emit_stage_lit_pool()
            s_cbz0 = emit(0)
        else:
            # Guard: if counter == 0 (2^64 or 2^32 wraps in dec;jnz), bail out immediately to Tier-1
            s_cbz0 = emit(0)
            bail_fixups.append(("cbz_w" if is_32 else "cbz_x", s_cbz0, counter_reg))
            emit_fixed_probes()
            emit_stage_lit_pool()
            emit(enc_mov_w(17, 31))

        # ---- Page-Safe Chunk Loop Header ----
        chunk_top = len(code)
        emit(enc_mov_w(23, counter_reg) if is_32 else enc_mov_x(23, counter_reg))  # x23 = best_chunk = remaining
        for st in streams:
            breg = st["base_reg"]
            stride = st["stride"]
            emit(enc_and_imm_0xfff(24, breg))       # x24 = base & 0xFFF
            emit(enc_movz_x(20, 0x1000))            # x20 = 4096
            emit(enc_sub_reg(20, 20, 24))           # x20 = bytes left on 4 KiB page (1..4096)
            if (stride & (stride - 1)) == 0:
                sh = (stride & -stride).bit_length() - 1
                if sh > 0:
                    emit(enc_lsr_imm_x(20, 20, sh))     # x20 = full iters on this page
            else:
                emit(enc_movz_x(24, stride & 0xFFFF))
                emit(enc_udiv_x(20, 20, 24))            # x20 = full iters on this page (non-pow2 stride)
            emit(enc_cmp_reg(20, 23))
            emit(enc_csel(23, 20, 23, 3))           # cond 3 = LO (unsigned <): x23 = min(x20, x23)
        s_cbz_chunk = emit(0)
        chunk_bail_sites: list[int] = []
        if not inline_straddle:
            chunk_bail_sites.append(s_cbz_chunk)

        # Restore NZCV right before page probe so even #PF handler sees clean guest state
        emit(enc_ldr_x(22, 16, T3_OFF_NZCV))
        emit(enc_msr_nzcv(22))

        # Exact PcMap boundary right at the page probe!
        probe_word = len(code)
        pcmaps.append({"arm_word": probe_word, "rip_off": 0})
        for st in streams:
            breg = st["base_reg"]
            disp = st["min_disp"]
            if is_32:
                emit(enc_mov_w(24, breg))
                emit(enc_ldrb(20, 24, disp))
                if st["is_write"]:
                    emit(enc_strb(20, 24, disp))
            else:
                emit(enc_ldrb(20, breg, disp))
                if st["is_write"]:
                    emit(enc_strb(20, breg, disp))

        if inline_straddle:
            b_after_straddle = emit(0)
            straddle_lbl = len(code)
            if is_32:
                patch_cbz_w(s_cbz0, counter_reg, straddle_lbl)
            else:
                patch_cbz_x(s_cbz0, counter_reg, straddle_lbl)
            patch_cbz_x(s_cbz_chunk, 23, straddle_lbl)
            emit(enc_movz_x(23, 1))
            emit(enc_ldr_x(22, 16, T3_OFF_NZCV))
            emit(enc_msr_nzcv(22))
            pcmaps.append({"arm_word": len(code), "rip_off": 0})
            for st in streams:
                breg = st["base_reg"]
                d0 = int(st["min_disp"])
                d1 = max(d0, int(st["max_end"]) - 1)
                offs = [d0] if d1 == d0 else [d0, d1]
                for idx_off, off in enumerate(offs):
                    page_align_straddle = (idx_off > 0)
                    if is_32:
                        if off >= 0:
                            emit(enc_add_imm_w(24, breg, off))
                        else:
                            emit(enc_sub_imm_w(24, breg, -off))
                        if page_align_straddle:
                            emit(0x1214CC00 | (24 << 5) | 24)  # AND W24, W24, #~0xFFF
                        emit(enc_ldrb(20, 24, 0))
                        if st["is_write"]:
                            emit(enc_strb(20, 24, 0))
                    else:
                        if off >= 0:
                            emit(enc_add_imm(24, breg, off))
                        else:
                            emit(enc_sub_imm(24, breg, -off))
                        if page_align_straddle:
                            emit(0x9274CC00 | (24 << 5) | 24)  # AND X24, X24, #~0xFFF
                        emit(enc_ldrb(20, 24, 0))
                        if st["is_write"]:
                            emit(enc_strb(20, 24, 0))
            patch_b(b_after_straddle, len(code))

        # Compute new_remaining = counter - best_chunk, save in T3State.saved_rem
        if is_32:
            emit(enc_mov_w(24, counter_reg))
            emit(enc_sub_reg(24, 24, 23))
            emit(enc_mov_w(24, 24))
        else:
            emit(enc_sub_reg(24, counter_reg, 23))
        emit(enc_str_x(24, 16, T3_OFF_REM))

        emit_prep_gpr_args(use_chunk_cnt=True)
        if vec_args:
            emit_prep_vec_args()
        if uses_sp:
            emit(enc_add_imm(31, 18, 16, shift12=True))  # sp = x18 + 64 KiB
        emit(enc_mov_x(0, 16))
        bl_site = emit(0)
        emit(enc_mov_w(17, 0))
        emit(enc_mov_x(23, 1))
        emit_x16_t3state()

        # If a multi-exit chunked loop exited early (eid != latch_exit_id), adjust counter += saved_rem and exit!
        early_exit_b = None
        if len(exits) > 1:
            if has_vzeroupper_cond:
                emit(enc_uxth_w(22, 17))
            else:
                emit(enc_mov_w(22, 17))
            if latch_exit_id == 0:
                norm_cbz = emit(0)
            else:
                emit(enc_sub_imm_w(22, 22, latch_exit_id))
                norm_cbz = emit(0)
            emit(enc_ldr_x(24, 16, T3_OFF_REM))
            if ret_gpr == counter_reg:
                if is_32:
                    emit(enc_add_reg_w(23, 23, 24))
                else:
                    emit(enc_add_reg_x(23, 23, 24))
            else:
                emit(enc_ldr_x(22, 16, counter_reg * 8))
                if is_32:
                    emit(enc_add_reg_w(22, 22, 24))
                else:
                    emit(enc_add_reg_x(22, 22, 24))
                emit(enc_str_x(22, 16, counter_reg * 8))
            early_exit_b = emit(0)
            patch_cbz_w(norm_cbz, 22, len(code))

        # Check remaining iterations: fast-path exit straight to hoisted restore!
        emit(enc_ldr_x(24, 16, T3_OFF_REM))
        done_cbz = emit(0)

        # Cross-page chunk continuation ONLY (executed at 4 KiB page boundaries):
        # Sync ALL modified guest state from T3State back into architectural guest ARM64 regs + EngineCtx
        # BEFORE looping to chunk_top / probe_word / straddle_lbl, so any #PF + iretq sees 100% consistent regs!
        if has_vzeroupper_cond:
            skip_cvz = emit(0)
            emit_vzeroupper_runtime()
            patch_tbz_w(skip_cvz, 17, 30, len(code))
        emit_restore_guest()
        if ret_gpr >= 0 and (restore_gprs & (1 << ret_gpr)):
            emit(enc_str_x(ret_gpr, 16, ret_gpr * 8))
        emit(enc_ldr_x(24, 16, T3_OFF_REM))
        emit(enc_mov_w(counter_reg, 24) if is_32 else enc_mov_x(counter_reg, 24))
        emit(enc_str_x(counter_reg, 16, counter_reg * 8))
        if not inline_straddle:
            emit(enc_movz_x(17, 1))
        emit(enc_b(chunk_top - len(code)))

        if not inline_straddle and chunk_bail_sites:
            chunk_bail_lbl = len(code)
            for s in chunk_bail_sites:
                patch_cbz_x(s, 23, chunk_bail_lbl)
            s_skip_flush = emit(0)
            bail_fixups.append(("cbz_w", s_skip_flush, 17))
            # Chunk >= 2 already ran @t3_loop into T3State: flush remaining modified state back to guest regs before Tier-1 bailout!
            if restore_ymm_hi_hi8:
                emit(enc_add_imm(20, 18, 7, shift12=True))
                emit(enc_add_imm(20, 20, CTX_YMM_HI_OFF - 0x7000))
                for p in range(0, 8, 2):
                    m2 = (restore_ymm_hi_hi8 >> p) & 3
                    if m2 == 3:
                        emit(enc_ldp_q(24, 25, 16, T3_OFF_YMM_HI + (8 + p) * 16))
                        emit(enc_stp_q(24, 25, 20, (8 + p) * 16))
                    elif m2 == 1:
                        emit(enc_ldr_q(24, 16, T3_OFF_YMM_HI + (8 + p) * 16))
                        emit(enc_str_q(24, 20, (8 + p) * 16))
                    elif m2 == 2:
                        emit(enc_ldr_q(24, 16, T3_OFF_YMM_HI + (8 + p + 1) * 16))
                        emit(enc_str_q(24, 20, (8 + p + 1) * 16))
            emit_q_loads(restore_ymm_hi_lo8, T3_OFF_YMM_HI, 16)
            emit_q_loads(restore_xmms, T3_OFF_XMM, 0)
            if save_x19:
                emit(enc_ldr_x(19, 16, T3_OFF_X19))
            if flags_modified:
                emit(enc_ldp_x(21, 25, 16, T3_OFF_PFR))
            emit_gpr_loads(restore_gprs & ~(1 << counter_reg))
            if is_32:
                for r in range(8):
                    if (gpr_write & (1 << r)) and r != counter_reg:
                        emit(enc_mov_w(r, r))
            if need_x87_mode_sync:
                emit(enc_ldr_w(22, 16, T3_OFF_FP_MODE))
                emit(enc_str_w(22, 18, CTX_MON_FP_MODE_OFF))
            b_chunk_bail = emit(0)
            bail_fixups.append(("b", b_chunk_bail, 0))

        done_word = len(code)
        patch_cbz_x(done_cbz, 24, done_word)
        if early_exit_b is not None:
            patch_b(early_exit_b, done_word)
        emit_restore_guest()
    else:
        # Pure-register loop OR counted stack-frame fixed-address / guarded multi-BB loop
        if fixed_mem_ok or (guarded_mem_ok and fixed_probes):
            emit_fixed_probes()
        emit_stage_lit_pool()
        emit_save_guest()
        emit_prep_call_args(use_chunk_cnt=False)
        if uses_sp:
            emit(enc_add_imm(31, 18, 16, shift12=True))
        emit(enc_mov_x(0, 16))
        bl_site = emit(0)
        emit(enc_mov_w(17, 0))
        emit(enc_mov_x(23, 1))
        emit_x16_t3state()
        emit_restore_guest()

    # VEX128 architectural upper-128-bit zeroing (ONLY for unconditional VEX128 ops NOT managed as 256-bit YMM,
    # plus conditional/unconditional VZEROUPPER upper-half clearing).
    vex_zero_mask = (vex128_xmm_write | (0xFFFF if has_vzeroupper_uncond else 0)) & (~ymm256_used & 0xFFFF)
    if uses_vex and vex_zero_mask and not legacy32:
        if vex_zero_mask & 0x00FF:
            emit(enc_ldr_w(22, 18, CTX_MON_FP_MODE_OFF))
            skip_lo_hi = emit(0)
            for k in range(8):
                if vex_zero_mask & (1 << k):
                    emit(enc_movi_v0(16 + k))
            patch_tbz_w(skip_lo_hi, 22, 0, len(code))
        if vex_zero_mask & 0xFF00:
            emit(enc_add_imm(20, 18, 7, shift12=True))
            emit(enc_ldr_w(22, 20, CTX_AVX_ACTIVE_OFF - 0x7000))
            skip_hi = emit(0)
            emit(enc_movi_v0(24))
            for k in range(8, 16):
                if vex_zero_mask & (1 << k):
                    emit(enc_str_q(24, 20, (CTX_YMM_HI_OFF - 0x7000) + k * 16))
            patch_cbz_w(skip_hi, 22, len(code))
    if has_vzeroupper_cond and not legacy32:
        skip_vz_exit = emit(0)
        emit_vzeroupper_runtime()
        patch_tbz_w(skip_vz_exit, 17, 30, len(code))
        emit(enc_uxth_w(17, 17))

    # ---- Dispatch exit_id (w17) to exact SVC_DIRECT exit stubs ----
    if len(exits) == 1:
        svc_word = emit(enc_svc(SVC_DIRECT))
        lit_word = emit(exits[0] & 0xFFFFFFFF)
        emit((exits[0] >> 32) & 0xFFFFFFFF)
        relocs.append({"word_off": lit_word, "type": AOT_RELOC_GVA64_LIT, "aux": 0, "aux2": 0})
        relocs.append({"word_off": svc_word, "type": AOT_RELOC_CC_BRANCH, "aux": AOT_CC_DIRECT, "aux2": lit_word})
    else:
        br_sites = []
        for eid in range(len(exits) - 1):
            if eid == 0:
                s = emit(0)
                br_sites.append(("cbz_w17", s, eid))
            else:
                # SUB W22, W17, #eid + CBZ W22 NEVER clobbers restored guest NZCV!
                emit(enc_sub_imm_w(22, 17, eid))
                s = emit(0)
                br_sites.append(("cbz_w22", s, eid))
        # Fallthrough is last exit (len(exits) - 1)
        last_eid = len(exits) - 1
        svc_word = emit(enc_svc(SVC_DIRECT))
        lit_word = emit(exits[last_eid] & 0xFFFFFFFF)
        emit((exits[last_eid] >> 32) & 0xFFFFFFFF)
        relocs.append({"word_off": lit_word, "type": AOT_RELOC_GVA64_LIT, "aux": 0, "aux2": 0})
        relocs.append({"word_off": svc_word, "type": AOT_RELOC_CC_BRANCH, "aux": AOT_CC_DIRECT, "aux2": lit_word})

        for kind, s, eid in br_sites:
            stub = len(code)
            if kind == "cbz_w17":
                patch_cbz_w(s, 17, stub)
            else:
                patch_cbz_w(s, 22, stub)
            sw = emit(enc_svc(SVC_DIRECT))
            lw = emit(exits[eid] & 0xFFFFFFFF)
            emit((exits[eid] >> 32) & 0xFFFFFFFF)
            relocs.append({"word_off": lw, "type": AOT_RELOC_GVA64_LIT, "aux": 0, "aux2": 0})
            relocs.append({"word_off": sw, "type": AOT_RELOC_CC_BRANCH, "aux": AOT_CC_DIRECT, "aux2": lw})

    # ---- Tier-1 Bailout Trampoline (patched by tr_t2_publish_mp to B (t1_patch + 1)) ----
    if bail_fixups:
        bail_stub = len(code)
        for kind, site, reg in bail_fixups:
            if kind == "b":
                patch_b(site, bail_stub)
            elif kind == "cbz_x":
                patch_cbz_x(site, reg, bail_stub)
            elif kind == "cbz_w":
                patch_cbz_w(site, reg, bail_stub)
            elif kind == "tbnz_w3":
                patch_tbnz_w(site, reg, 3, bail_stub)
            elif kind == "bne":
                patch_b_cond(site, 1, bail_stub)
            elif kind == "tbz_w18":
                patch_tbz_w(site, reg, 18, bail_stub)
            elif kind == "tbz_w2":
                patch_tbz_w(site, reg, 2, bail_stub)
            else:
                raise RuntimeError(f"Unknown bail_fixup kind: {kind}")
        emit(enc_ldr_x(22, 16, T3_OFF_NZCV))
        emit(enc_msr_nzcv(22))
        bail_b = emit(enc_b(0))
        relocs.append({"word_off": bail_b, "type": AOT_RELOC_T2_BAILOUT, "aux": 0, "aux2": 0})

    if avx_trap_fixups:
        trap_stub = len(code)
        for kind, site, reg in avx_trap_fixups:
            if kind == "bne":
                patch_b_cond(site, 1, trap_stub)
            elif kind == "tbz_w18":
                patch_tbz_w(site, reg, 18, trap_stub)
            elif kind == "tbz_w2":
                patch_tbz_w(site, reg, 2, trap_stub)
            else:
                raise RuntimeError(f"Unknown avx_trap_fixup kind: {kind}")
        emit(enc_ldr_x(22, 16, T3_OFF_NZCV))
        emit(enc_msr_nzcv(22))
        emit(enc_svc(SVC_AVX_TRAP))

    # ---- Embed LLVM -O3 ARM64 Function Body (16-byte aligned; 0 pool_words in execute-only OFF_CC!) ----
    while len(code) % 4 != 0:
        emit(enc_nop())
    fn_start = len(code)
    patch_bl(bl_site, fn_start)
    code.extend(fn_words)
    for w_idx, w_val in enumerate(code):
        if (w_val & 0x3B000000) == 0x18000000:
            raise RuntimeError(
                f"Refusing Tier-3 loop at 0x{meta.get('head_rip', 0):x}: "
                f"PC-relative literal load 0x{w_val:08x} at word {w_idx} violates EL0 execute-only OFF_CC!"
            )

    if len(code) > 12288 or len(pcmaps) > 1536 or len(relocs) > 512:
        raise RuntimeError(
            f"Tier-3 loop at 0x{meta.get('head_rip', 0):x} exceeds HVDBT AOT limits "
            f"(words={len(code)}/12288, pcm={len(pcmaps)}/1536, relocs={len(relocs)}/512)"
        )

    head_rip = (meta["head_rip"] & 0xFFFFFFFF) if is_32 else meta["head_rip"]
    page_va = (meta["page_va"] & 0xFFFFFFFF) if is_32 else meta["page_va"]
    return {
        "head_rip": head_rip,
        "page_va": page_va,
        "page_offset": meta["page_offset"],
        "min_off": meta["min_off"],
        "span_bytes": meta["span_bytes"],
        "compat": compat or legacy32,
        "legacy32": legacy32,
        "guest_uses_fp_simd": guest_uses_fp_simd,
        "has_internal_jmp": has_internal_jmp,
        "has_bailout": bool(bail_fixups),
        "deopt_ro": deopt_ro,
        "page_hex": meta["page_hex"],
        "code_words": code,
        "pcmaps": pcmaps,
        "relocs": relocs,
        "stats": {
            "x86_insns": meta["x86_insn_count"],
            "llvm_arm_insns": len(fn_words),
            "wrapper_arm_insns": fn_start,
            "total_arm_words": len(code),
            "uses_sp": uses_sp,
            "chunked": chunk_ok,
            "compat": compat or legacy32,
            "legacy32": legacy32,
            "legacy32_x87_static_clean": bool(legacy32 and legacy32_x87_clean),
            "neon_ops": audit["neon_ops"],
            "hw_scalar_ops": audit.get("hw_scalar_ops", {}),
            "has_vector_regs": bool(clob_vreg != 0),
            "lit_pool_words": len(pool_words),
            "save_gprs_mask": save_gprs,
            "restore_gprs_mask": restore_gprs,
            "save_xmms_mask": save_xmms,
            "save_ymm_hi_mask": save_ymm_hi,
            "reg_args": reg_args,
            "vec_args": vec_args,
            "ret_gpr": ret_gpr,
            "hoisted_save_restore": True,
        },
    }


def verify_no_self_branches(fn_words: list[int], head_rip: int) -> None:
    """Reject any LLVM-emitted ARM64 zero-offset self-branch or PC-relative literal load into execute-only OFF_CC."""
    for idx, w in enumerate(fn_words):
        if (w & 0x3B000000) == 0x18000000:
            raise RuntimeError(f"Refusing Tier-3 loop at 0x{head_rip:x}: PC-relative literal LDR 0x{w:08x} at word {idx} violates execute-only OFF_CC")
        if w == 0x14000000:
            raise RuntimeError(f"Refusing Tier-3 loop at 0x{head_rip:x}: LLVM emitted literal `b #0` infinite loop at word {idx}")
        if (w & 0xFF000010) == 0x54000000 and ((w >> 5) & 0x7FFFF) == 0:
            raise RuntimeError(f"Refusing Tier-3 loop at 0x{head_rip:x}: LLVM emitted `b.cond #0` self-branch at word {idx}")
        if (w & 0x7E000000) == 0x34000000 and ((w >> 5) & 0x7FFFF) == 0:
            raise RuntimeError(f"Refusing Tier-3 loop at 0x{head_rip:x}: LLVM emitted `cbz/cbnz #0` self-branch at word {idx}")
        if (w & 0x7E000000) == 0x36000000 and ((w >> 5) & 0x3FFF) == 0:
            raise RuntimeError(f"Refusing Tier-3 loop at 0x{head_rip:x}: LLVM emitted `tbz/tbnz #0` self-branch at word {idx}")


def check_profitability_gate(meta: dict, audit: dict, guest_uses_fp_simd: bool) -> None:
    """Reject scalar loops where T3State marshaling + chunk wrapper costs more than Tier-1/Tier-2."""
    head_rip = int(meta.get("head_rip", 0))
    has_vec = any("." in k for k in audit.get("neon_ops", {})) or guest_uses_fp_simd
    if has_vec:
        return
    hw_ops = audit.get("hw_scalar_ops", {})
    x86_insns = int(meta.get("x86_insn_count", 0))
    has_mem = bool(meta.get("has_mem_ops", False))
    has_ijmp = bool(meta.get("has_internal_jmp", False))
    exits = meta.get("exits", [])
    arm_insns = int(audit.get("insn_count", 0))

    # Hardware-accelerated scalar instructions (CRC32, UDIV/SDIV, RBIT/CLZ, UMULH/SMULH)
    if hw_ops and x86_insns >= 4:
        return

    # Dense pure-register arithmetic / branchless-if-converted CRC/ALU loops
    if (not has_mem) and x86_insns >= 8 and arm_insns <= max(x86_insns * 3, 40):
        return

    # Short-trip (<32-insn) scalar deopt_ro byte-compare/scan loops lose to Tier-2 from wrapper marshaling;
    # require LLVM SIMD vectorization (handled above) or substantial unrolled body (>=32 x86 or >=48 ARM insns).
    is_deopt_ro_only = (
        bool(meta.get("deopt_ro", False))
        and not bool(meta.get("chunk_ok", False))
        and not bool(meta.get("fixed_mem_ok", False))
    )
    if is_deopt_ro_only:
        if (x86_insns >= 32 or arm_insns >= 48) and arm_insns <= max(x86_insns * 4, 96):
            return
    else:
        # Scalar memory / multi-BB loops under hoisted register-passing ABI
        chunk_or_guarded = bool(meta.get("chunk_ok", False) or meta.get("guarded_mem_ok", False) or meta.get("fixed_mem_ok", False))
        if has_mem and chunk_or_guarded and (x86_insns >= 12 or has_ijmp or len(exits) > 1 or meta.get("nested_inner_ok", False)) and arm_insns <= max(x86_insns * 4, 64):
            return

    raise RuntimeError(
        f"Tier-3 profitability gate rejected scalar loop at 0x{head_rip:x} "
        f"(x86={x86_insns}, arm={arm_insns}, mem={int(has_mem)}, ijmp={int(has_ijmp)}, "
        f"deopt_ro={int(bool(meta.get('deopt_ro', False)))}, vec=0, hw_ops=0)"
    )


def compile_loop(ll_path: Path, meta_path: Path, out_json: Path,
                 mcpu: str = "apple-m4", opt_pipeline: str = "default<O3>",
                 disable_chunking: bool = False, keep_temps: bool = False,
                 verbose: bool = False, llvm_bin: Path | None = None,
                 profitability_gate: bool = False) -> dict:
    bin_dir = Path(llvm_bin) if llvm_bin else LLVM_BIN
    opt_bin = bin_dir / "opt"
    llc_bin = bin_dir / "llc"
    mc_bin = bin_dir / "llvm-mc"
    objdump_bin = bin_dir / "llvm-objdump"

    meta = json.loads(meta_path.read_text())
    is_legacy32 = bool(meta.get("legacy32", False))
    opt_ll = ll_path.with_suffix(".opt.ll")
    asm_s = ll_path.with_suffix(".s")
    ren_s = ll_path.with_suffix(".renamed.s")
    obj_o = ll_path.with_suffix(".o")

    # 1. Run LLVM 23 opt -O3
    raw_ll_txt = ll_path.read_text()
    if '"no-builtin"' in raw_ll_txt and '"no-builtins"' not in raw_ll_txt:
        ll_path.write_text(raw_ll_txt.replace('"no-builtin"', '"no-builtins"'))
    subprocess.run(
        [str(opt_bin), f"-passes={opt_pipeline}", "-S", str(ll_path), "-o", str(opt_ll)],
        check=True,
    )
    opt_text = opt_ll.read_text()
    if "sret" in opt_text:
        raise RuntimeError(f"Tier-3 loop at 0x{int(meta.get('head_rip', 0)):x} emitted stack sret in optimized IR!")

    # 2. Run LLVM 23 llc -> ARM64 Mach-O object:
    #    - Pure-integer loops (`not guest_uses_fp_simd`, across x64, WOW64, AND Legacy32): auto-vectorize with NEON
    #      and statically remap ALL vector registers strictly into scratch `v24..v31` (plus `x8->x15` in Legacy32).
    #      If a pure-int loop exceeds 8 live vector registers or uses a 4-bit `.h[lane]` v0..v15-only indexed op,
    #      fall back cleanly to `,-neon` scalar GPRs so `v0..v23` remain 100% untouched.
    #    - Guest-FP/SIMD loops (`guest_uses_fp_simd`): in Legacy32 remap `v8..v15` + `x8->x15`; in x64/WOW64 emit `.o` directly.
    base_mattr = "+reserve-x18,+reserve-x26,+reserve-x27,+reserve-x28"
    guest_uses_fp_simd = bool(
        meta.get("xmm_read_mask", 0)
        or meta.get("xmm_write_mask", 0)
        or meta.get("ymm256_read_mask", 0)
        or meta.get("ymm256_write_mask", 0)
        or meta.get("uses_vex", False)
    )
    legacy32_x87_clean = False

    def try_asm_pipeline(mattr: str, strict_v24_31: bool) -> bool:
        subprocess.run([
            str(llc_bin),
            "-mtriple=arm64-apple-macosx",
            f"-mcpu={mcpu}",
            f"-mattr={mattr}",
            "-fp-contract=off",
            "-aarch64-enable-promote-const=false",
            "-filetype=asm",
            str(opt_ll),
            "-o", str(asm_s),
        ], check=True)
        rewritten, ok = rewrite_tier3_asm(
            asm_s.read_text(),
            strict_v24_31=strict_v24_31,
            rename_leg32_x8=is_legacy32,
        )
        if not ok:
            return False
        ren_s.write_text(rewritten)
        mc_res = subprocess.run([
            str(mc_bin),
            "-triple=arm64-apple-macosx",
            f"-mcpu={mcpu}",
            "-filetype=obj",
            str(ren_s),
            "-o", str(obj_o),
        ], capture_output=True, text=True)
        return mc_res.returncode == 0

    if not guest_uses_fp_simd:
        leg_gpr_attr = ",+reserve-x9,+reserve-x15" if is_legacy32 else ""
        if try_asm_pipeline(base_mattr + leg_gpr_attr, strict_v24_31=True):
            if is_legacy32:
                legacy32_x87_clean = True
        elif is_legacy32 and try_asm_pipeline(base_mattr + leg_gpr_attr + ",-neon", strict_v24_31=True):
            legacy32_x87_clean = True
        else:
            mattr_scalar = base_mattr + (",+reserve-x9" if is_legacy32 else "") + ",-neon"
            subprocess.run([
                str(llc_bin),
                "-mtriple=arm64-apple-macosx",
                f"-mcpu={mcpu}",
                f"-mattr={mattr_scalar}",
                "-fp-contract=off",
                "-aarch64-enable-promote-const=false",
                "-filetype=obj",
                str(opt_ll),
                "-o", str(obj_o),
            ], check=True)
    else:
        if is_legacy32 and try_asm_pipeline(base_mattr + ",+reserve-x9,+reserve-x15", strict_v24_31=False):
            legacy32_x87_clean = True
        else:
            mattr_obj = base_mattr + (",+reserve-x9" if is_legacy32 else "")
            subprocess.run([
                str(llc_bin),
                "-mtriple=arm64-apple-macosx",
                f"-mcpu={mcpu}",
                f"-mattr={mattr_obj}",
                "-fp-contract=off",
                "-aarch64-enable-promote-const=false",
                "-filetype=obj",
                str(opt_ll),
                "-o", str(obj_o),
            ], check=True)

    # 3. Extract raw ARM64 code + resolve any local constant pool
    fn_words, pool_words = parse_macho_arm64_obj(obj_o)

    # 3b. Hard post-compile verifier: reject ANY zero-offset self-branch (e.g. LICM-hoisted `b #0`)
    verify_no_self_branches(fn_words, int(meta.get("head_rip", 0)))

    # 4. Audit EVERY instruction with llvm-objdump (exact clobbered regs + zero forbidden insns + strict v24..v31 on pure-int)
    audit = analyze_objdump(
        obj_o,
        had_rewritten_adrp=(len(pool_words) > 0),
        objdump_bin=objdump_bin,
        legacy32_x87_clean=legacy32_x87_clean,
        pure_int_v24_only=(not guest_uses_fp_simd),
    )

    if profitability_gate and os.environ.get("LC_HVDBT_T3_NO_GATE") != "1":
        try:
            check_profitability_gate(meta, audit, guest_uses_fp_simd)
        except Exception:
            if not keep_temps:
                opt_ll.unlink(missing_ok=True)
                asm_s.unlink(missing_ok=True)
                ren_s.unlink(missing_ok=True)
                obj_o.unlink(missing_ok=True)
            raise

    # 5. Assemble HVDBT EL0 wrapper + exit stubs + bailout + embedded LLVM body
    t3bin = emit_wrapper_and_link(
        meta, fn_words, pool_words, audit,
        disable_chunking=disable_chunking,
        legacy32_x87_clean=legacy32_x87_clean,
    )
    out_json.write_text(json.dumps(t3bin, indent=2))

    # Also write compact binary .t3bin for t3_aot_inject
    bin_path = out_json.with_suffix(".t3bin")
    page_bytes = bytes.fromhex(t3bin["page_hex"])
    assert len(page_bytes) == 4096
    with bin_path.open("wb") as bf:
        t3_flags = (1 if (t3bin["has_internal_jmp"] and not t3bin["has_bailout"]) else 0)
        if t3bin["compat"]:
            t3_flags |= 2
        if t3bin["legacy32"]:
            t3_flags |= 4 | 2
        if t3bin["guest_uses_fp_simd"]:
            t3_flags |= 8
        if t3bin.get("deopt_ro", False):
            t3_flags |= 16
        bf.write(struct.pack(
            "<8sQHHHHIII",
            b"HVDBTT3B",
            t3bin["head_rip"],
            t3bin["page_offset"],
            t3bin["min_off"],
            t3bin["span_bytes"],
            t3_flags,
            len(t3bin["code_words"]),
            len(t3bin["pcmaps"]),
            len(t3bin["relocs"]),
        ))
        bf.write(page_bytes)
        for w in t3bin["code_words"]:
            bf.write(struct.pack("<I", w))
        for pm in t3bin["pcmaps"]:
            bf.write(struct.pack("<HH", pm["arm_word"], pm["rip_off"]))
        for r in t3bin["relocs"]:
            bf.write(struct.pack("<HBBHH", r["word_off"], r["type"], r["aux"], r["aux2"], 0))

    st = t3bin["stats"]
    neon_str = ",".join(f"{k}:{v}" for k, v in sorted(st["neon_ops"].items())) or "scalar"
    mode_tag = "legacy32" if st["legacy32"] else ("compat32" if st["compat"] else "x64")
    sys.stderr.write(
        f"[t3_compile] OK rip=0x{t3bin['head_rip']:x} mode={mode_tag} x86={st['x86_insns']} -> "
        f"llvm_arm={st['llvm_arm_insns']} total={st['total_arm_words']}w "
        f"sp={int(st['uses_sp'])} chunk={int(st['chunked'])} ops=[{neon_str}]\n"
    )
    if verbose:
        sys.stderr.write(audit["disasm"] + "\n")

    if not keep_temps:
        opt_ll.unlink(missing_ok=True)
        asm_s.unlink(missing_ok=True)
        ren_s.unlink(missing_ok=True)
        obj_o.unlink(missing_ok=True)
    return t3bin


def main() -> int:
    ap = argparse.ArgumentParser(description="Compile lifted x86/x86-64 LLVM IR to HVDBT Tier-3 ARM64 block")
    ap.add_argument("--ll", required=True, type=Path)
    ap.add_argument("--meta", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--mcpu", default="apple-m4")
    ap.add_argument("--opt-passes", default="default<O3>")
    ap.add_argument("--llvm-bin", type=Path, help="Path to LLVM bin directory containing opt/llc/llvm-objdump")
    ap.add_argument("--no-chunk", action="store_true")
    ap.add_argument("--profitability-gate", action="store_true",
                    help="Reject unvectorized scalar memory/branchy loops where T3 wrapper overhead dominates")
    ap.add_argument("--keep-temps", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    compile_loop(args.ll, args.meta, args.out, mcpu=args.mcpu,
                 opt_pipeline=args.opt_passes, disable_chunking=args.no_chunk,
                 keep_temps=args.keep_temps, verbose=args.verbose, llvm_bin=args.llvm_bin,
                 profitability_gate=args.profitability_gate)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
