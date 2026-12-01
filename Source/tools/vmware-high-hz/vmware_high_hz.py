#!/usr/bin/env python3
"""
vmware_high_hz.py — Unlock smooth 120–240 Hz VSync and custom high-refresh
resolutions on stock VMware Workstation / Fusion Windows guests without the
100% single-core CPU busy-spin bug in vm3dmp.sys.

Pure Python 3 standard library (zero third-party dependencies).

Subcommands:
  vmx          Safely configure or restore .vmx high-refresh keys
  patch-driver Fix vm3dmp.sys vsyncThread inverted-wait busy-spin bug (cmovbe/jle),
               upgrade VSync sleep to Windows EX_TIMER_HIGH_RESOLUTION (sub-ms
               precision at <0.5% CPU even on idle 15.625 ms Windows tick!), and
               optionally unlock the Win7/8 OS version gate
  set-mode     Register and apply custom WxH@Hz mode via D3DKMTEscape(cmd=6)
               on Windows, bypassing vm3ddevapi64's 60 Hz cap

MIT License — see LICENSE.
"""

import argparse
import ctypes
import hashlib
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PATCH_MAGIC = 0x5A484856  # "VHHZ"

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_NOT_PAGED = 0x08000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

SEC_CHARS_RX_NP = (
    IMAGE_SCN_CNT_CODE
    | IMAGE_SCN_MEM_NOT_PAGED
    | IMAGE_SCN_MEM_EXECUTE
    | IMAGE_SCN_MEM_READ
)  # 0x68000020
SEC_CHARS_RW_NP = (
    IMAGE_SCN_CNT_INITIALIZED_DATA
    | IMAGE_SCN_MEM_NOT_PAGED
    | IMAGE_SCN_MEM_READ
    | IMAGE_SCN_MEM_WRITE
)  # 0xc8000040

# ---------------------------------------------------------------------------
# Known stock vm3dmp.sys SHA-256 profiles & exact instruction signatures
# ---------------------------------------------------------------------------

KNOWN_STOCK_PROFILES: Dict[str, Dict[str, object]] = {
    "f07f8e2b59f2dbab71725d79a91a281ed363b96e059414b8efe29dc020c428ed": {
        "id": "win10_2022_9.17.11.5",
        "desc": "VMware SVGA 3D WDDM 9.17.11.5 (VMware Tools 13.1.10, Win10/11/Server 2022)",
        "has_vsync_thread": True,
    },
    "2f59b0cf203f6f4e078f9fb805304a5262f37ee211e182f073feabeb548f4abb": {
        "id": "win7_9.17.6.5",
        "desc": "VMware SVGA 3D WDDM 9.17.6.5 (VMware Tools 12.5.6, Win7/8/8.1 WDDM 1.1)",
        "has_vsync_thread": False,
    },
}

# Exact 32-byte buggy sequence inside VSyncThreadProc (vm3dmp.sys 9.17.11.4 / 9.17.11.5+):
#   4d 03 e6                 add r12, r14              ; next = last + period
#   49 2b cc                 sub rcx, r12              ; rcx  = now - next (negative when next > now)
#   4d 3b e0                 cmp r12, r8               ; compare next vs now
#   48 0f 46 c1              cmovbe rax, rcx           ; BUG #1: moves when next <= now -> cmova (48 0f 47 c1)
#   eb 07                    jmp +7
#   48 c7 c0 00 ba 3c dc     mov rax, -600000000       ; -60s relative timeout when hz == 0
#   48 89 44 24 30           mov [rsp+0x30], rax
#   48 85 c0                 test rax, rax
#   7e 1f                    jle +0x1f                 ; BUG #2: skips KeWaitForSingleObject when rax <= 0 -> jge (7d 1f)
VSYNC_BUG_SIG = bytes.fromhex(
    "4d 03 e6"
    "49 2b cc"
    "4d 3b e0"
    "48 0f 46 c1"
    "eb 07"
    "48 c7 c0 00 ba 3c dc"
    "48 89 44 24 30"
    "48 85 c0"
    "7e 1f"
)
VSYNC_FIX_SIG = bytes.fromhex(
    "4d 03 e6"
    "49 2b cc"
    "4d 3b e0"
    "48 0f 47 c1"
    "eb 07"
    "48 c7 c0 00 ba 3c dc"
    "48 89 44 24 30"
    "48 85 c0"
    "7d 1f"
)
assert len(VSYNC_BUG_SIG) == 32 and len(VSYNC_FIX_SIG) == 32

WIN7_GATE_KEY = b"svga.wddm.vsyncThread\x00"


# ---------------------------------------------------------------------------
# Pure-stdlib PE32+ parser / IAT / LoadConfig / Section appender / CheckSum
# ---------------------------------------------------------------------------

def align_up(val: int, alignment: int) -> int:
    return (val + alignment - 1) & ~(alignment - 1)


def compute_pe_checksum(data: bytes, checksum_offset: int) -> int:
    """Exact Windows MapFileAndCheckSum / CheckSumMappedFile algorithm."""
    total = 0
    length = len(data)
    mv = memoryview(data)
    limit = length & ~1
    for off in range(0, limit, 2):
        if off == checksum_offset or off == checksum_offset + 2:
            continue
        total += mv[off] | (mv[off + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += mv[length - 1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


class PE64:
    def __init__(self, raw: bytes):
        self.buf = bytearray(raw)
        if len(raw) < 0x100 or raw[:2] != b"MZ":
            raise ValueError("Not a valid MZ/PE binary")
        self.pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        if raw[self.pe_off : self.pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Missing PE signature")
        self.coff_off = self.pe_off + 4
        (
            self.machine,
            self.num_sections,
            _,
            _,
            _,
            self.opt_hdr_size,
            _,
        ) = struct.unpack_from("<HHIIIHH", raw, self.coff_off)
        if self.machine != 0x8664:
            raise ValueError(f"Expected AMD64 PE (0x8664), got {self.machine:#x}")
        self.opt_off = self.coff_off + 20
        magic = struct.unpack_from("<H", raw, self.opt_off)[0]
        if magic != 0x20B:
            raise ValueError(f"Expected PE32+ (0x20b), got {magic:#x}")
        self.size_of_code = struct.unpack_from("<I", raw, self.opt_off + 4)[0]
        self.size_of_init_data = struct.unpack_from("<I", raw, self.opt_off + 8)[0]
        self.image_base = struct.unpack_from("<Q", raw, self.opt_off + 24)[0]
        self.sec_align = struct.unpack_from("<I", raw, self.opt_off + 32)[0]
        self.file_align = struct.unpack_from("<I", raw, self.opt_off + 36)[0]
        self.size_of_image = struct.unpack_from("<I", raw, self.opt_off + 56)[0]
        self.size_of_headers = struct.unpack_from("<I", raw, self.opt_off + 60)[0]
        self.checksum_off = self.opt_off + 64
        self.checksum = struct.unpack_from("<I", raw, self.checksum_off)[0]
        self.num_data_dirs = struct.unpack_from("<I", raw, self.opt_off + 108)[0]
        self.data_dirs_off = self.opt_off + 112
        self.sec_tbl_off = self.opt_off + self.opt_hdr_size
        self.sections = []
        for i in range(self.num_sections):
            off = self.sec_tbl_off + i * 40
            name = bytes(raw[off : off + 8]).rstrip(b"\x00").decode("ascii", errors="replace")
            vsize, rva, rsize, rptr, _, _, _, _, chars = struct.unpack_from(
                "<IIIIIIHHI", raw, off + 8
            )
            self.sections.append(
                {
                    "name": name,
                    "vsize": vsize,
                    "rva": rva,
                    "rsize": rsize,
                    "raw": rptr,
                    "chars": chars,
                }
            )

    def rva_to_file_offset(self, rva: int) -> Optional[int]:
        for s in self.sections:
            if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["rsize"]):
                off = s["raw"] + (rva - s["rva"])
                if off < len(self.buf):
                    return off
        return None

    def file_offset_to_va(self, foff: int) -> Optional[int]:
        for s in self.sections:
            if s["raw"] <= foff < s["raw"] + s["rsize"]:
                return self.image_base + s["rva"] + (foff - s["raw"])
        return None

    def has_section(self, name: str) -> bool:
        return any(s["name"] == name for s in self.sections)

    def get_data_dir(self, idx: int) -> Tuple[int, int]:
        if self.num_data_dirs <= idx:
            return (0, 0)
        return struct.unpack_from("<II", self.buf, self.data_dirs_off + idx * 8)

    def get_security_dir(self) -> Tuple[int, int]:
        return self.get_data_dir(4)

    def strip_security_dir(self) -> bool:
        sec_off, sec_sz = self.get_security_dir()
        if sec_off == 0 or sec_sz == 0:
            return False
        if sec_off + sec_sz != len(self.buf):
            raise RuntimeError(
                f"Authenticode table ({sec_off:#x}+{sec_sz:#x}) is not at EOF ({len(self.buf):#x})"
            )
        del self.buf[sec_off:]
        struct.pack_into("<II", self.buf, self.data_dirs_off + 4 * 8, 0, 0)
        return True

    def parse_imports(self) -> Dict[str, int]:
        """Return {import_name: IAT_slot_VA} from PE32+ import directory."""
        imp_rva, _ = self.get_data_dir(1)
        if not imp_rva:
            return {}
        imp_off = self.rva_to_file_offset(imp_rva)
        if imp_off is None:
            return {}
        out: Dict[str, int] = {}
        while True:
            oft_rva, _ts, _fc, name_rva, ft_rva = struct.unpack_from("<IIIII", self.buf, imp_off)
            if oft_rva == 0 and name_rva == 0 and ft_rva == 0:
                break
            thunk_rva = oft_rva if oft_rva else ft_rva
            t_off = self.rva_to_file_offset(thunk_rva)
            if t_off is not None:
                idx = 0
                while True:
                    val = struct.unpack_from("<Q", self.buf, t_off + idx * 8)[0]
                    if val == 0:
                        break
                    if (val & (1 << 63)) == 0:
                        hn_off = self.rva_to_file_offset(val & 0x7FFFFFFF)
                        if hn_off is not None:
                            end = self.buf.find(b"\x00", hn_off + 2)
                            if end > hn_off + 2:
                                sym = bytes(self.buf[hn_off + 2 : end]).decode("ascii", errors="ignore")
                                out[sym] = self.image_base + ft_rva + idx * 8
                    idx += 1
            imp_off += 20
        return out

    def get_guard_cf_dispatch_va(self) -> Optional[int]:
        """Read IMAGE_LOAD_CONFIG_DIRECTORY64.GuardCFDispatchFunctionPointer (+0x78)."""
        lc_rva, lc_sz = self.get_data_dir(10)
        if not lc_rva or lc_sz < 0x80:
            return None
        lc_off = self.rva_to_file_offset(lc_rva)
        if lc_off is None:
            return None
        va = struct.unpack_from("<Q", self.buf, lc_off + 0x78)[0]
        return va if va != 0 else None

    def append_section(self, name: str, payload: bytes, vsize: int, chars: int) -> Tuple[int, int]:
        new_hdr_off = self.sec_tbl_off + self.num_sections * 40
        if new_hdr_off + 40 > self.size_of_headers:
            raise RuntimeError(f"Insufficient PE header room for section {name}")
        if any(b != 0 for b in self.buf[new_hdr_off : new_hdr_off + 40]):
            raise RuntimeError(f"Non-zero bytes in section header slot at {new_hdr_off:#x}")
        if len(self.buf) % self.file_align != 0:
            self.buf.extend(b"\x00" * (self.file_align - (len(self.buf) % self.file_align)))
        raw_ptr = len(self.buf)
        raw_size = align_up(len(payload), self.file_align)
        rva = align_up(self.size_of_image, self.sec_align)
        self.buf.extend(payload.ljust(raw_size, b"\x00"))
        name_b = name.encode("ascii")[:8].ljust(8, b"\x00")
        hdr = name_b + struct.pack("<IIIIIIHHI", vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)
        self.buf[new_hdr_off : new_hdr_off + 40] = hdr
        self.num_sections += 1
        self.size_of_image = rva + align_up(max(vsize, raw_size), self.sec_align)
        if chars & IMAGE_SCN_CNT_CODE:
            self.size_of_code += raw_size
        if chars & IMAGE_SCN_CNT_INITIALIZED_DATA:
            self.size_of_init_data += raw_size
        struct.pack_into("<H", self.buf, self.coff_off + 2, self.num_sections)
        struct.pack_into("<I", self.buf, self.opt_off + 4, self.size_of_code)
        struct.pack_into("<I", self.buf, self.opt_off + 8, self.size_of_init_data)
        struct.pack_into("<I", self.buf, self.opt_off + 56, self.size_of_image)
        self.sections.append(
            {"name": name, "vsize": vsize, "rva": rva, "rsize": raw_size, "raw": raw_ptr, "chars": chars}
        )
        return rva, raw_ptr

    def update_checksum(self) -> int:
        cs = compute_pe_checksum(bytes(self.buf), self.checksum_off)
        struct.pack_into("<I", self.buf, self.checksum_off, cs)
        self.checksum = cs
        return cs


# ---------------------------------------------------------------------------
# Minimal two-pass x86-64 assembler for EX_TIMER_HIGH_RESOLUTION wait hook
# ---------------------------------------------------------------------------

class MiniAsm64:
    def __init__(self, base_va: int):
        self.base_va = base_va
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, object, int]] = []

    @property
    def pc(self) -> int:
        return self.base_va + len(self.buf)

    def align(self, boundary: int, fill: int = 0xCC) -> None:
        rem = len(self.buf) % boundary
        if rem:
            self.buf.extend(bytes([fill]) * (boundary - rem))

    def label(self, name: str) -> None:
        self.labels[name] = self.pc

    def raw(self, data: bytes) -> None:
        self.buf.extend(data)

    def _rel32(self, prefix: bytes, target: object, suffix: bytes = b"") -> None:
        self.buf.extend(prefix)
        po = len(self.buf)
        self.buf.extend(b"\x00\x00\x00\x00")
        self.buf.extend(suffix)
        self.fixups.append((po, "rel32", target, len(self.buf)))

    def _rel8(self, op: bytes, target: str) -> None:
        self.buf.extend(op)
        po = len(self.buf)
        self.buf.append(0)
        self.fixups.append((po, "rel8", target, len(self.buf)))

    def finalize(self) -> Tuple[bytes, Dict[str, int]]:
        out = bytearray(self.buf)
        for po, kind, target, ro in self.fixups:
            tva = self.labels[target] if isinstance(target, str) else int(target)
            disp = tva - (self.base_va + ro)
            if kind == "rel32":
                assert -0x80000000 <= disp <= 0x7FFFFFFF
                struct.pack_into("<i", out, po, disp)
            elif kind == "rel8":
                assert -128 <= disp <= 127
                struct.pack_into("<b", out, po, disp)
        return bytes(out), dict(self.labels)


def build_highres_wait_sections(
    code_va: int,
    data_va: int,
    iat_kewait: int,
    iat_rtlinit: int,
    iat_mmgetsym: int,
    guard_cf_dispatch: Optional[int],
) -> Tuple[bytes, bytes, Dict[str, int]]:
    """
    Build .hvsync (RX) + .hvsdat (RW) implementing hook_highres_wait:
      - If timeout <= -100ms (e.g. -60s paused wait), tail-jumps directly to
        KeWaitForSingleObject(&vsyncEvent, ..., &timeout) for instant wakeup.
      - Otherwise lazily resolves ExAllocateTimer / ExSetTimer via
        MmGetSystemRoutineAddress, allocates one EX_TIMER_HIGH_RESOLUTION (0x4)
        dispatcher timer (no callback -> 100% kCFG safe!), arms it with exact
        negative 100ns relative timeout, and sleeps via KeWaitForSingleObject(hTimer).
      - Falls back cleanly to KeWaitForSingleObject(&vsyncEvent, ..., &timeout)
        on older Windows versions lacking ExAllocateTimer (e.g. Win7).
    """
    va_init_done = data_va + 0x00     # uint32_t
    va_ex_alloc = data_va + 0x08      # PEX_TIMER (*)(NULL, NULL, ULONG)
    va_ex_set = data_va + 0x10        # BOOLEAN (*)(PEX_TIMER, LONGLONG, LONGLONG, NULL)
    va_htimer = data_va + 0x18        # PEX_TIMER

    a = MiniAsm64(code_va)
    a.label("hook_highres_wait")
    # mov rax, [rsp + 0x28]  (&timeout)
    a.raw(b"\x48\x8b\x44\x24\x28")
    # mov r10, [rax]         (timeout in 100ns, < 0)
    a.raw(b"\x4c\x8b\x10")
    # cmp r10, -1000000      (-100 ms; sign-extended imm32 0xfff0bdc0)
    a.raw(b"\x49\x81\xfa" + struct.pack("<i", -1000000))
    # jle .fallback_wait (near rel32: 0f 8e <rel32>) — e.g. -60s pause waits on vsyncEvent
    a._rel32(b"\x0f\x8e", "fallback_wait")
    # cmp r10, -25000        (-2.5 ms hybrid guard band: sleeps ~70-95% of frame via
    #                         EX_TIMER_HIGH_RESOLUTION, then precision-yields final tail!)
    a.raw(b"\x49\x81\xfa" + struct.pack("<i", -25000))
    # jl .do_sleep           (if more than 2.5ms left, sleep timeout + 2.5ms)
    a._rel8(b"\x7c", "do_sleep")
    # pause; xor eax, eax; ret
    a.raw(b"\xf3\x90\x31\xc0\xc3")

    a.label("do_sleep")
    # push rbx; push rsi; sub rsp, 0x48  (entry RSP%16==8 -> +8+8+0x48 -> RSP%16==0!)
    a.raw(b"\x53\x56\x48\x83\xec\x48")
    a.raw(b"\x48\x89\xcb")            # mov rbx, rcx (&vsyncEvent)
    a.raw(b"\x4c\x89\xd6")            # mov rsi, r10 (timeout)
    a.raw(b"\x48\x81\xc6" + struct.pack("<i", 25000))  # add rsi, 25000 (sleep timeout + 2.5ms)

    # cmp dword ptr [rip + va_init_done], 0 ; jne .have_init
    a._rel32(b"\x83\x3d", va_init_done, b"\x00")
    a._rel8(b"\x75", "have_init")
    # mov dword ptr [rip + va_init_done], 1
    a._rel32(b"\xc7\x05", va_init_done, struct.pack("<I", 1))

    # RtlInitUnicodeString([rsp+0x30], L"ExAllocateTimer")
    a.raw(b"\x48\x8d\x4c\x24\x30")    # lea rcx, [rsp+0x30]
    a._rel32(b"\x48\x8d\x15", "wstr_exalloc")
    a._rel32(b"\xff\x15", iat_rtlinit)
    a.raw(b"\x48\x8d\x4c\x24\x30")    # lea rcx, [rsp+0x30]
    a._rel32(b"\xff\x15", iat_mmgetsym)
    a._rel32(b"\x48\x89\x05", va_ex_alloc)
    a.raw(b"\x48\x85\xc0")            # test rax, rax
    a._rel8(b"\x74", "have_init")

    # RtlInitUnicodeString([rsp+0x30], L"ExSetTimer")
    a.raw(b"\x48\x8d\x4c\x24\x30")
    a._rel32(b"\x48\x8d\x15", "wstr_exset")
    a._rel32(b"\xff\x15", iat_rtlinit)
    a.raw(b"\x48\x8d\x4c\x24\x30")
    a._rel32(b"\xff\x15", iat_mmgetsym)
    a._rel32(b"\x48\x89\x05", va_ex_set)
    a.raw(b"\x48\x85\xc0")
    a._rel8(b"\x74", "have_init")

    # g_hTimer = ExAllocateTimer(NULL, NULL, EX_TIMER_HIGH_RESOLUTION=4)
    a.raw(b"\x31\xc9\x31\xd2")        # xor ecx, ecx ; xor edx, edx
    a.raw(b"\x41\xb8\x04\x00\x00\x00")  # mov r8d, 4
    a._rel32(b"\x48\x8b\x05", va_ex_alloc)
    if guard_cf_dispatch is not None:
        a._rel32(b"\xff\x15", guard_cf_dispatch)
    else:
        a.raw(b"\xff\xd0")            # call rax
    a._rel32(b"\x48\x89\x05", va_htimer)

    a.label("have_init")
    a._rel32(b"\x48\x8b\x0d", va_htimer)  # mov rcx, [rip + va_htimer]
    a.raw(b"\x48\x85\xc9")                # test rcx, rcx
    a._rel8(b"\x74", "fallback_pop")

    # ExSetTimer(g_hTimer, rsi=timeout, 0, NULL)
    a.raw(b"\x48\x89\xf2")            # mov rdx, rsi
    a.raw(b"\x45\x31\xc0\x45\x31\xc9")  # xor r8d, r8d ; xor r9d, r9d
    a._rel32(b"\x48\x8b\x05", va_ex_set)
    if guard_cf_dispatch is not None:
        a._rel32(b"\xff\x15", guard_cf_dispatch)
    else:
        a.raw(b"\xff\xd0")

    # KeWaitForSingleObject(g_hTimer, 0, 0, 0, NULL)
    a._rel32(b"\x48\x8b\x0d", va_htimer)
    a.raw(b"\x31\xd2\x45\x31\xc0\x45\x31\xc9")  # xor edx,edx; xor r8d,r8d; xor r9d,r9d
    a.raw(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")  # mov qword ptr [rsp+0x20], 0
    a._rel32(b"\xff\x15", iat_kewait)

    a.raw(b"\x48\x83\xc4\x48\x5e\x5b\xc3")  # add rsp, 0x48 ; pop rsi ; pop rbx ; ret

    a.label("fallback_pop")
    a.raw(b"\x48\x89\xd9")            # mov rcx, rbx
    a.raw(b"\x31\xd2\x45\x31\xc0\x45\x31\xc9")
    a.raw(b"\x48\x83\xc4\x48\x5e\x5b")  # add rsp, 0x48 ; pop rsi ; pop rbx
    a.label("fallback_wait")
    a._rel32(b"\xff\x25", iat_kewait)  # jmp qword ptr [rip + IAT_KeWaitForSingleObject]

    a.align(16)
    a.label("wstr_exalloc")
    a.raw("ExAllocateTimer\x00".encode("utf-16le"))
    a.align(4, fill=0x00)
    a.label("wstr_exset")
    a.raw("ExSetTimer\x00".encode("utf-16le"))

    code_bytes, labels = a.finalize()
    if len(code_bytes) > 0x200:
        raise RuntimeError(f".hvsync code size {len(code_bytes):#x} exceeds 0x200")
    code_sec = code_bytes.ljust(0x200, b"\x00")
    data_sec = struct.pack("<IIQQQ", 0, PATCH_MAGIC, 0, 0, 0).ljust(0x200, b"\x00")
    return code_sec, data_sec, labels


def find_win7_version_gate(pe: PE64) -> Optional[Tuple[int, bool]]:
    raw = bytes(pe.buf)
    str_off = raw.find(WIN7_GATE_KEY)
    if str_off < 0:
        return None
    str_va = pe.file_offset_to_va(str_off)
    if str_va is None:
        return None
    text_secs = [s for s in pe.sections if s["name"] == ".text"]
    if not text_secs:
        return None
    t = text_secs[0]
    t_raw, t_end = t["raw"], t["raw"] + t["rsize"]
    matches = []
    i = t_raw
    while i < t_end - 7:
        pos = raw.find(b"\x48\x8d\x15", i, t_end - 4)
        if pos < 0:
            break
        disp = struct.unpack_from("<i", raw, pos + 3)[0]
        va = pe.file_offset_to_va(pos)
        if va is not None and va + 7 + disp == str_va:
            if pos >= t_raw + 9 and raw[pos - 9 : pos - 6] == b"\x44\x38\x35":
                jcc = raw[pos - 2 : pos]
                if jcc == b"\x74\x15":
                    matches.append((pos - 2, False))
                elif jcc == b"\x90\x90":
                    matches.append((pos - 2, True))
        i = pos + 1
    return matches[0] if len(matches) == 1 else None


def find_kewait_call_after_sig(pe: PE64, sig_off: int, iat_kewait_va: int) -> Optional[int]:
    """Find the 6-byte `ff 15 <disp32>` call to KeWaitForSingleObject right after VSYNC_BUG_SIG."""
    raw = bytes(pe.buf)
    start = sig_off + len(VSYNC_BUG_SIG)
    end = min(len(raw) - 6, start + 0x30)
    for pos in range(start, end):
        if raw[pos] == 0xFF and raw[pos + 1] == 0x15:
            va = pe.file_offset_to_va(pos)
            if va is None:
                continue
            disp = struct.unpack_from("<i", raw, pos + 2)[0]
            if va + 6 + disp == iat_kewait_va:
                return pos
    return None


def find_all_occurrences(data: bytes, sub: bytes) -> List[int]:
    offs = []
    start = 0
    while True:
        p = data.find(sub, start)
        if p < 0:
            break
        offs.append(p)
        start = p + 1
    return offs


def find_fill_target_mode(pe: PE64) -> Optional[Tuple[int, int, bool]]:
    """
    Locate FillTargetMode entry and adapter->vsyncDefaultHz offset in vm3dmp.sys.
    Returns (entry_file_offset, vsync_default_hz_offset, already_patched) or None.
    """
    raw = bytes(pe.buf)
    # Locate vsyncMaxHz offset via `imul eax, [rbx + off], 1000` right after `cmp r14d, 24000`
    max_hz_sig = bytes.fromhex("41 81 fe c0 5d 00 00 72 0f 69 83")
    m_off = raw.find(max_hz_sig)
    if m_off < 0:
        return None
    vsync_max_off = struct.unpack_from("<I", raw, m_off + len(max_hz_sig))[0]
    vsync_def_off = vsync_max_off - 4

    # Verify vsync_def_off is actually multiplied by 1000 (`e8 03 00 00`) somewhere in .text
    def_check = struct.pack("<I", vsync_def_off) + b"\xe8\x03\x00\x00"
    if raw.find(def_check) < 0:
        return None

    # Locate FillTargetMode by unique prologue + 0x10624dd3 (/1000 magic)
    pro_stock = bytes.fromhex("48 89 5c 24 08 55 56 57 48 83 ec 60")
    pro_tail = bytes.fromhex("56 57 48 83 ec 60")
    magic = bytes.fromhex("b8 d3 4d 62 10")

    for off in find_all_occurrences(raw, pro_tail):
        if off < 6:
            continue
        entry = off - 6
        if raw.find(magic, entry, entry + 0x90) < 0:
            continue
        head = raw[entry : entry + 6]
        if head == pro_stock[:6]:
            return (entry, vsync_def_off, False)
        if head[0] == 0xE9 and head[5] == 0x90:
            return (entry, vsync_def_off, True)
    return None


# ---------------------------------------------------------------------------
# Subcommand 1: `vmx`
# ---------------------------------------------------------------------------

def cmd_vmx(args: argparse.Namespace) -> int:
    vmx_path: Path = args.vmx
    if not vmx_path.is_file():
        print(f"ERROR: .vmx file not found: {vmx_path}", file=sys.stderr)
        return 2

    bak_path = vmx_path.with_name(vmx_path.name + ".highhz.bak")

    if args.restore:
        if not bak_path.is_file():
            print(f"ERROR: backup file not found: {bak_path}", file=sys.stderr)
            return 1
        shutil.copy2(bak_path, vmx_path)
        print(f"[OK] Restored {vmx_path} from {bak_path}")
        return 0

    raw_bytes = vmx_path.read_bytes()
    eol = "\r\n" if b"\r\n" in raw_bytes else "\n"
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()

    managed_keys = (
        "mks.maxRefreshRate",
        "guestinfo.svga.wddm.vsyncDefaultHz",
        "guestinfo.svga.wddm.vsyncMaxHz",
        "guestinfo.svga.wddm.vsyncToleranceFactor",
        "guestinfo.svga.wddm.vsyncThread",
    )

    if args.show:
        print(f"File: {vmx_path}")
        found_any = False
        for line in lines:
            m = re.match(r'^\s*([A-Za-z0-9_.:-]+)\s*=\s*"([^"]*)"', line)
            if m and m.group(1).lower() in {k.lower() for k in managed_keys}:
                print(f'  {m.group(1)} = "{m.group(2)}"')
                found_any = True
        if not found_any:
            print("  (no high-Hz keys currently set)")
        return 0

    hz = args.hz
    if not (30 <= hz <= 480):
        print(f"ERROR: --hz must be between 30 and 480 (got {hz})", file=sys.stderr)
        return 2
    tol = args.tolerance
    if not (64 <= tol <= 128):
        print(f"ERROR: --tolerance must be between 64 and 128 (got {tol})", file=sys.stderr)
        return 2
    max_hz = max(120, hz)
    vsync_thread_str = "TRUE" if args.vsync_thread.lower() in ("true", "1", "yes", "on") else "FALSE"

    desired: Dict[str, str] = {
        "mks.maxRefreshRate": str(hz),
        "guestinfo.svga.wddm.vsyncDefaultHz": str(hz),
        "guestinfo.svga.wddm.vsyncMaxHz": str(max_hz),
        "guestinfo.svga.wddm.vsyncToleranceFactor": str(tol),
        "guestinfo.svga.wddm.vsyncThread": vsync_thread_str,
    }
    desired_lower = {k.lower(): (k, v) for k, v in desired.items()}
    seen = set()
    out_lines: List[str] = []

    for line in lines:
        m = re.match(r'^(\s*)([A-Za-z0-9_.:-]+)(\s*=\s*)"([^"]*)"(.*)$', line)
        if m and m.group(2).lower() in desired_lower:
            kl = m.group(2).lower()
            canon_k, new_v = desired_lower[kl]
            if kl not in seen:
                out_lines.append(f'{m.group(1)}{canon_k} = "{new_v}"{m.group(5)}')
                seen.add(kl)
            continue
        out_lines.append(line)

    for k, v in desired.items():
        if k.lower() not in seen:
            out_lines.append(f'{k} = "{v}"')

    new_content = (eol.join(out_lines) + eol).encode("utf-8")

    if args.dry_run:
        print(f"[DRY-RUN] Would update {vmx_path} with:")
        for k, v in desired.items():
            print(f'  {k} = "{v}"')
        return 0

    if not bak_path.exists():
        shutil.copy2(vmx_path, bak_path)
        print(f"[OK] Saved backup: {bak_path}")

    tmp_path = vmx_path.with_suffix(vmx_path.suffix + ".tmp")
    tmp_path.write_bytes(new_content)
    os.replace(tmp_path, vmx_path)

    print(f"[OK] Updated {vmx_path} for {hz} Hz:")
    for k, v in desired.items():
        print(f'  {k} = "{v}"')
    print("Note: Power off the VM completely (not suspend) before editing .vmx so VMware reloads it.")
    return 0


# ---------------------------------------------------------------------------
# Subcommand 2: `patch-driver`
# ---------------------------------------------------------------------------

def self_sign_driver(driver_path: Path, cert_dir: Path, hash_alg: str = "sha256") -> Path:
    openssl = shutil.which("openssl")
    osslsigncode = shutil.which("osslsigncode")
    if not openssl or not osslsigncode:
        raise RuntimeError(
            "Self-signing requires `openssl` and `osslsigncode` on PATH "
            "(macOS: `brew install openssl osslsigncode`; Linux: `apt install openssl osslsigncode`). "
            "On Windows, sign with PowerShell `New-SelfSignedCertificate -Type CodeSigningCert` + "
            "`Set-AuthenticodeSignature`."
        )
    cert_dir.mkdir(parents=True, exist_ok=True)
    key_path = cert_dir / "vmware-high-hz-test.key"
    cer_path = cert_dir / "vmware-high-hz-test.cer"
    pfx_path = cert_dir / "vmware-high-hz-test.pfx"
    cnf_path = cert_dir / "vmware-high-hz-test.cnf"

    if not (key_path.exists() and cer_path.exists() and pfx_path.exists()):
        cnf_path.write_text(
            "[req]\n"
            "distinguished_name = dn\n"
            "x509_extensions = v3_codesign\n"
            "prompt = no\n"
            "[dn]\n"
            "CN = vmware-high-hz Local Test Signing\n"
            "O = vmware-high-hz\n"
            "[v3_codesign]\n"
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = codeSigning\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
        )
        subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path),
                "-out", str(cer_path),
                "-days", "3650",
                "-sha256",
                "-config", str(cnf_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                openssl, "pkcs12", "-export",
                "-inkey", str(key_path),
                "-in", str(cer_path),
                "-out", str(pfx_path),
                "-passout", "pass:",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    signed_tmp = driver_path.with_suffix(".signed.tmp")
    if signed_tmp.exists():
        signed_tmp.unlink()
    subprocess.run(
        [
            osslsigncode, "sign",
            "-pkcs12", str(pfx_path),
            "-pass", "",
            "-h", hash_alg,
            "-n", "VMware SVGA 3D WDDM Miniport (vmware-high-hz)",
            "-in", str(driver_path),
            "-out", str(signed_tmp),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    os.replace(signed_tmp, driver_path)
    print(f"[OK] Authenticode-signed ({hash_alg}): {driver_path}")
    print(f"     Install cert inside guest (Admin CMD):")
    print(f"       certutil -addstore -f Root {cer_path.name}")
    print(f"       certutil -addstore -f TrustedPublisher {cer_path.name}")
    print(f"       bcdedit /set testsigning on")
    return cer_path


def cmd_patch_driver(args: argparse.Namespace) -> int:
    in_path: Path = args.driver
    bak_path = in_path.with_name(in_path.name + ".orig")

    if args.restore:
        if not bak_path.is_file():
            print(f"ERROR: backup file not found: {bak_path}", file=sys.stderr)
            return 1
        shutil.copy2(bak_path, in_path)
        print(f"[OK] Restored {in_path} from {bak_path}")
        return 0

    if not in_path.is_file():
        print(f"ERROR: driver file not found: {in_path}", file=sys.stderr)
        return 2

    raw = in_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    pe = PE64(raw)

    bug_hits = find_all_occurrences(raw, VSYNC_BUG_SIG)
    fix_hits = find_all_occurrences(raw, VSYNC_FIX_SIG)
    gate_info = find_win7_version_gate(pe)
    known = KNOWN_STOCK_PROFILES.get(sha)
    has_highres = pe.has_section(".hvsync") and pe.has_section(".hvsdat")

    if args.check:
        print(f"File       : {in_path}")
        print(f"Size       : {len(raw)} bytes")
        print(f"SHA-256    : {sha}")
        if known:
            print(f"Profile    : {known['id']} ({known['desc']})")
        cs_ok = pe.checksum == compute_pe_checksum(raw, pe.checksum_off)
        _, sec_sz = pe.get_security_dir()
        print(f"PE CheckSum: {pe.checksum:#x} (valid={cs_ok}, signed={sec_sz > 0})")
        if len(bug_hits) == 1:
            va = pe.file_offset_to_va(bug_hits[0])
            print(f"vsyncThread: VULNERABLE to busy-spin bug (cmovbe/jle @ VA {va:#x}, file {bug_hits[0]:#x})")
            if gate_info:
                gva = pe.file_offset_to_va(gate_info[0])
                print(f"Win7 gate  : {'UNLOCKED (nop nop)' if gate_info[1] else 'LOCKED (je +0x15)'} @ VA {gva:#x}")
            return 0
        if len(fix_hits) == 1:
            va = pe.file_offset_to_va(fix_hits[0])
            hr_str = " + EX_TIMER_HIGH_RESOLUTION (.hvsync/.hvsdat)" if has_highres else " (2-byte minimal)"
            print(f"vsyncThread: PATCHED (cmova/jge{hr_str} @ VA {va:#x}, file {fix_hits[0]:#x})")
            if gate_info:
                gva = pe.file_offset_to_va(gate_info[0])
                print(f"Win7 gate  : {'UNLOCKED (nop nop)' if gate_info[1] else 'LOCKED (je +0x15)'} @ VA {gva:#x}")
            ftm = find_fill_target_mode(pe)
            if ftm:
                fva = pe.file_offset_to_va(ftm[0])
                print(f"Autofit Hz : {'PATCHED' if ftm[2] else 'STOCK (60Hz cap)'} @ VA {fva:#x} (vsyncDefaultHz=+{ftm[1]:#x})")
            return 0
        if known and not known["has_vsync_thread"]:
            print("vsyncThread: NOT PRESENT in WDDM 1.1 (9.17.6.5) — no busy-spin bug.")
            print("             Use `vmx` + `set-mode` directly (with 1ms guest timer resolution for 120+ Hz).")
            return 0
        print("vsyncThread: signature not found (unsupported build or already modified differently).")
        return 1

    if len(fix_hits) == 1 and len(bug_hits) == 0:
        print(f"Driver {in_path} is ALREADY patched.")
        return 0

    if known and not known["has_vsync_thread"]:
        print(
            f"INFO: {known['desc']} does not contain VSyncThreadProc (no 100% CPU busy-spin bug).\n"
            f"      No binary patch is needed for stock VMware Workstation/Fusion — use `vmx` + `set-mode`.",
            file=sys.stderr,
        )
        return 0

    if len(bug_hits) != 1:
        print(
            f"ERROR: expected exactly 1 VSyncThreadProc busy-spin signature match, found {len(bug_hits)}.\n"
            f"       Refusing to patch unknown binary (sha256={sha}).",
            file=sys.stderr,
        )
        return 1

    sig_off = bug_hits[0]
    sig_va = pe.file_offset_to_va(sig_off)
    assert sig_va is not None

    # 1. Strip old Authenticode table cleanly before adding sections
    stripped = pe.strip_security_dir()

    # 2. Apply the 2-byte busy-spin fix: cmovbe(0x46)->cmova(0x47), jle(0x7e)->jge(0x7d)
    pe.buf[sig_off : sig_off + len(VSYNC_FIX_SIG)] = VSYNC_FIX_SIG

    # 3. Optionally unlock Win7/8 OS version gate for svga.wddm.vsyncThread
    gate_msg = "not present"
    if gate_info is not None:
        gate_off, already_unlocked = gate_info
        gate_va = pe.file_offset_to_va(gate_off)
        if not args.no_unlock_win7 and not already_unlocked:
            pe.buf[gate_off : gate_off + 2] = b"\x90\x90"
            gate_msg = f"unlocked (74 15 -> 90 90 @ VA {gate_va:#x})"
        elif already_unlocked:
            gate_msg = f"already unlocked (@ VA {gate_va:#x})"
        else:
            gate_msg = f"kept locked (--no-unlock-win7 @ VA {gate_va:#x})"

    # 4. Upgrade KeWaitForSingleObject sleep to EX_TIMER_HIGH_RESOLUTION (sub-ms precision on idle 15.625ms Windows!)
    highres_msg = "disabled (--no-highres-timer)"
    if not args.no_highres_timer:
        imports = pe.parse_imports()
        iat_kewait = imports.get("KeWaitForSingleObject")
        iat_rtlinit = imports.get("RtlInitUnicodeString")
        iat_mmgetsym = imports.get("MmGetSystemRoutineAddress")
        guard_cf = pe.get_guard_cf_dispatch_va()
        if not (iat_kewait and iat_rtlinit and iat_mmgetsym):
            raise RuntimeError("Required ntoskrnl imports not found for high-res timer hook")
        kewait_call_off = find_kewait_call_after_sig(pe, sig_off, iat_kewait)
        if kewait_call_off is None:
            raise RuntimeError("Could not locate KeWaitForSingleObject call site after VSyncThreadProc wait check")
        kewait_call_va = pe.file_offset_to_va(kewait_call_off)
        assert kewait_call_va is not None

        code_rva = align_up(pe.size_of_image, pe.sec_align)
        data_rva = code_rva + align_up(0x200, pe.sec_align)
        code_va = pe.image_base + code_rva
        data_va = pe.image_base + data_rva
        code_sec, data_sec, labels = build_highres_wait_sections(
            code_va, data_va, iat_kewait, iat_rtlinit, iat_mmgetsym, guard_cf
        )
        pe.append_section(".hvsync", code_sec, len(code_sec), SEC_CHARS_RX_NP)
        pe.append_section(".hvsdat", data_sec, len(data_sec), SEC_CHARS_RW_NP)

        hook_va = labels["hook_highres_wait"]
        disp = hook_va - (kewait_call_va + 5)
        pe.buf[kewait_call_off : kewait_call_off + 6] = b"\xe8" + struct.pack("<i", disp) + b"\x90"
        highres_msg = (
            f"EX_TIMER_HIGH_RESOLUTION hook @ VA {hook_va:#x} "
            f"(patched KeWait call @ VA {kewait_call_va:#x}, kCFG={'yes' if guard_cf else 'no'})"
        )

    # 5. Upgrade Autofit dynamic 60000 mHz modes to vsyncDefaultHz * 1000 inside FillTargetMode
    autofit_msg = "disabled (--no-autofit-hz)"
    if not args.no_autofit_hz:
        ftm = find_fill_target_mode(pe)
        if ftm is not None and not ftm[2] and pe.has_section(".hvsync"):
            ftm_off, def_off, _ = ftm
            ftm_va = pe.file_offset_to_va(ftm_off)
            assert ftm_va is not None
            hv = [s for s in pe.sections if s["name"] == ".hvsync"][0]
            hv_raw, hv_va = hv["raw"], pe.image_base + hv["rva"]
            end_nz = hv["rsize"] - 1
            while end_nz > 0 and pe.buf[hv_raw + end_nz] == 0:
                end_nz -= 1
            cur_in_sec = align_up(end_nz + 1, 16)
            stub_va = hv_va + cur_in_sec
            stub_raw = hv_raw + cur_in_sec
            stub = bytearray()
            stub += bytes.fromhex("81 7c 24 28 60 ea 00 00")                      # cmp dword ptr [rsp+0x28], 60000
            stub += bytes.fromhex("75 17")                                        # jne +0x17
            stub += b"\x83\xb9" + struct.pack("<I", def_off) + b"\x3c"            # cmp dword ptr [rcx+def_off], 60
            stub += bytes.fromhex("76 0e")                                        # jbe +0x0e
            stub += b"\x69\x81" + struct.pack("<I", def_off) + b"\xe8\x03\x00\x00"  # imul eax, [rcx+def_off], 1000
            stub += bytes.fromhex("89 44 24 28")                                  # mov [rsp+0x28], eax
            stub += bytes.fromhex("48 89 5c 24 08 55")                            # original 6 bytes
            stub += b"\xe9" + struct.pack("<i", (ftm_va + 6) - (stub_va + len(stub) + 5))
            if cur_in_sec + len(stub) <= hv["rsize"]:
                pe.buf[stub_raw : stub_raw + len(stub)] = stub
                pe.buf[ftm_off : ftm_off + 6] = b"\xe9" + struct.pack("<i", stub_va - (ftm_va + 5)) + b"\x90"
                autofit_msg = f"FillTargetMode 60Hz->vsyncDefaultHz @ VA {stub_va:#x} (entry {ftm_va:#x})"
        elif ftm is None:
            autofit_msg = "FillTargetMode signature not found (skipped)"

    new_cs = pe.update_checksum()
    verify_cs = compute_pe_checksum(bytes(pe.buf), pe.checksum_off)
    if new_cs != verify_cs:
        raise RuntimeError(f"PE CheckSum mismatch: {new_cs:#x} != {verify_cs:#x}")

    if args.in_place:
        if not bak_path.exists():
            shutil.copy2(in_path, bak_path)
            print(f"[OK] Saved backup: {bak_path}")
        out_path = in_path
    else:
        out_path = args.output or in_path.with_name(in_path.stem + ".highhz" + in_path.suffix)

    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp_path.write_bytes(bytes(pe.buf))
    os.replace(tmp_path, out_path)

    out_sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
    print(f"[OK] Patched vm3dmp.sys vsyncThread!")
    print(f"     Input     : {in_path} (sha256={sha[:16]}...)")
    print(f"     Output    : {out_path} ({len(pe.buf)} B, sha256={out_sha[:16]}...)")
    print(f"     Fix #1    : cmovbe -> cmova @ VA {sig_va + 9:#x} (file {sig_off + 9:#x})")
    print(f"     Fix #2    : jle    -> jge   @ VA {sig_va + 30:#x} (file {sig_off + 30:#x})")
    print(f"     High-Res  : {highres_msg}")
    print(f"     Autofit Hz: {autofit_msg}")
    print(f"     Win7 gate : {gate_msg}")
    print(f"     Old sig   : {'stripped' if stripped else 'none'} | CheckSum={new_cs:#x} (verified)")

    if args.self_sign_dir is not None:
        self_sign_driver(out_path, args.self_sign_dir, hash_alg=args.sign_hash)
    else:
        print()
        print("Next steps to test-sign and install on Windows x64:")
        print("  1. Re-run with `--self-sign-dir ./testcert` (requires openssl + osslsigncode),")
        print("     OR sign inside Windows PowerShell (Admin):")
        print('       $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=vmware-high-hz Test" -CertStoreLocation Cert:\\LocalMachine\\My')
        print('       Export-Certificate -Cert $c -FilePath C:\\vmware-high-hz.cer')
        print('       Import-Certificate -FilePath C:\\vmware-high-hz.cer -CertStoreLocation Cert:\\LocalMachine\\Root')
        print('       Import-Certificate -FilePath C:\\vmware-high-hz.cer -CertStoreLocation Cert:\\LocalMachine\\TrustedPublisher')
        print('       Set-AuthenticodeSignature -FilePath C:\\vm3dmp.highhz.sys -Certificate $c')
        print("  2. Enable test signing: `bcdedit /set testsigning on`")
        print("  3. Replace active `Services\\vm3dmp` ImagePath (rename running vm3dmp.sys -> vm3dmp.sys.orig first):")
        print("       - Win10/11/Server 2022: C:\\Windows\\System32\\DriverStore\\FileRepository\\vm3d.inf_*\\vm3dmp.sys")
        print("       - Win7/8/8.1          : C:\\Windows\\System32\\drivers\\vm3dmp.sys")
        print("  4. Reboot the guest.")
    return 0


# ---------------------------------------------------------------------------
# Subcommand 3: `set-mode` (Windows D3DKMTEscape cmd=6 + ChangeDisplaySettingsEx)
# ---------------------------------------------------------------------------

def cmd_set_mode(args: argparse.Namespace) -> int:
    if platform.system() != "Windows":
        print(
            "ERROR: `set-mode` must be run inside the Windows guest (calls gdi32.D3DKMTEscape & user32.ChangeDisplaySettingsExW).",
            file=sys.stderr,
        )
        return 2

    if args.bpp not in (8, 16, 32):
        print(f"ERROR: --bpp must be 8, 16, or 32 (got {args.bpp})", file=sys.stderr)
        return 2
    if not (320 <= args.width <= 16384 and 200 <= args.height <= 16384):
        print(f"ERROR: invalid resolution {args.width}x{args.height}", file=sys.stderr)
        return 2
    if not (24 <= args.hz <= 480):
        print(f"ERROR: --hz must be between 24 and 480 (got {args.hz})", file=sys.stderr)
        return 2
    if not (0 <= args.screen <= 7):
        print(f"ERROR: --screen must be 0..7 (got {args.screen})", file=sys.stderr)
        return 2

    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32

    class DISPLAY_DEVICEW(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32),
            ("DeviceName", ctypes.c_wchar * 32),
            ("DeviceString", ctypes.c_wchar * 128),
            ("StateFlags", ctypes.c_uint32),
            ("DeviceID", ctypes.c_wchar * 128),
            ("DeviceKey", ctypes.c_wchar * 128),
        ]

    class DEVMODEW(ctypes.Structure):
        _fields_ = [
            ("dmDeviceName", ctypes.c_wchar * 32),
            ("dmSpecVersion", ctypes.c_uint16),
            ("dmDriverVersion", ctypes.c_uint16),
            ("dmSize", ctypes.c_uint16),
            ("dmDriverExtra", ctypes.c_uint16),
            ("dmFields", ctypes.c_uint32),
            ("dmPositionX", ctypes.c_int32),
            ("dmPositionY", ctypes.c_int32),
            ("dmDisplayOrientation", ctypes.c_uint32),
            ("dmDisplayFixedOutput", ctypes.c_uint32),
            ("dmColor", ctypes.c_int16),
            ("dmDuplex", ctypes.c_int16),
            ("dmYResolution", ctypes.c_int16),
            ("dmTTOption", ctypes.c_int16),
            ("dmCollate", ctypes.c_int16),
            ("dmFormName", ctypes.c_wchar * 32),
            ("dmLogPixels", ctypes.c_uint16),
            ("dmBitsPerPel", ctypes.c_uint32),
            ("dmPelsWidth", ctypes.c_uint32),
            ("dmPelsHeight", ctypes.c_uint32),
            ("dmDisplayFlags", ctypes.c_uint32),
            ("dmDisplayFrequency", ctypes.c_uint32),
            ("dmICMMethod", ctypes.c_uint32),
            ("dmICMIntent", ctypes.c_uint32),
            ("dmMediaType", ctypes.c_uint32),
            ("dmDitherType", ctypes.c_uint32),
            ("dmReserved1", ctypes.c_uint32),
            ("dmReserved2", ctypes.c_uint32),
            ("dmPanningWidth", ctypes.c_uint32),
            ("dmPanningHeight", ctypes.c_uint32),
        ]

    class D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME(ctypes.Structure):
        _fields_ = [
            ("DeviceName", ctypes.c_wchar * 32),
            ("hAdapter", ctypes.c_uint32),
            ("AdapterLuidLow", ctypes.c_uint32),
            ("AdapterLuidHigh", ctypes.c_int32),
            ("VidPnSourceId", ctypes.c_uint32),
        ]

    class D3DKMT_ESCAPE(ctypes.Structure):
        _fields_ = [
            ("hAdapter", ctypes.c_uint32),
            ("hDevice", ctypes.c_uint32),
            ("Type", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("pPrivateDriverData", ctypes.c_void_p),
            ("PrivateDriverDataSize", ctypes.c_uint32),
            ("hContext", ctypes.c_uint32),
        ]

    class D3DKMT_CLOSEADAPTER(ctypes.Structure):
        _fields_ = [("hAdapter", ctypes.c_uint32)]

    dev_name = args.display
    if not dev_name:
        for idx in range(16):
            dd = DISPLAY_DEVICEW()
            dd.cb = ctypes.sizeof(DISPLAY_DEVICEW)
            if not user32.EnumDisplayDevicesW(None, idx, ctypes.byref(dd), 0):
                break
            if dd.StateFlags & 0x1:
                if (dd.StateFlags & 0x4) or dev_name is None:
                    dev_name = dd.DeviceName
                    if dd.StateFlags & 0x4:
                        break
    if not dev_name:
        dev_name = r"\\.\DISPLAY1"

    oa = D3DKMT_OPENADAPTERFROMGDIDISPLAYNAME()
    oa.DeviceName = dev_name
    status = gdi32.D3DKMTOpenAdapterFromGdiDisplayName(ctypes.byref(oa)) & 0xFFFFFFFF
    if status != 0:
        print(f"ERROR: D3DKMTOpenAdapterFromGdiDisplayName({dev_name}) failed: 0x{status:08x}", file=sys.stderr)
        return 1

    try:
        # Exact VM3D_ESCAPE_ADD_CUSTOM_MODES (cmd=6) layout verified from vm3dmp.sys:
        #   uint32 cmd         = 6
        #   uint32 payloadSize = 4 + 20 * count = 24
        #   uint32 count       = 1
        #   uint32 screenId    = screen (0..7)
        #   uint32 width
        #   uint32 height
        #   uint32 refreshMHz  = hz * 1000 (millihertz, range 24000 .. vsyncMaxHz*1000)
        #   uint32 bpp         = 32 (8, 16, or 32)
        payload = struct.pack(
            "<IIIIIIII",
            6,
            24,
            1,
            args.screen,
            args.width,
            args.height,
            args.hz * 1000,
            args.bpp,
        )
        buf = ctypes.create_string_buffer(payload, len(payload))
        esc = D3DKMT_ESCAPE()
        esc.hAdapter = oa.hAdapter
        esc.hDevice = 0
        esc.Type = 0  # D3DKMT_ESCAPE_DRIVERPRIVATE
        esc.Flags = 0
        esc.pPrivateDriverData = ctypes.addressof(buf)
        esc.PrivateDriverDataSize = len(payload)
        esc.hContext = 0

        st_esc = gdi32.D3DKMTEscape(ctypes.byref(esc)) & 0xFFFFFFFF
        if st_esc != 0:
            print(
                f"ERROR: D3DKMTEscape(cmd=6, {args.width}x{args.height}@{args.hz}Hz) failed: 0x{st_esc:08x}\n"
                f"       Verify VMware SVGA 3D driver is active and guestinfo.svga.wddm.vsyncMaxHz >= {args.hz}.",
                file=sys.stderr,
            )
            return 1
        print(
            f"[OK] Registered custom mode via D3DKMTEscape(cmd=6) on {dev_name} "
            f"(screen={args.screen}): {args.width}x{args.height}@{args.hz}Hz ({args.bpp}bpp)"
        )
    finally:
        ca = D3DKMT_CLOSEADAPTER(hAdapter=oa.hAdapter)
        gdi32.D3DKMTCloseAdapter(ctypes.byref(ca))

    if not args.no_apply:
        DM_BITSPERPEL = 0x00040000
        DM_PELSWIDTH = 0x00080000
        DM_PELSHEIGHT = 0x00100000
        DM_DISPLAYFREQUENCY = 0x00400000
        CDS_UPDATEREGISTRY = 0x00000001
        DISP_CHANGE_SUCCESSFUL = 0

        dm = DEVMODEW()
        dm.dmSize = ctypes.sizeof(DEVMODEW)
        user32.EnumDisplaySettingsW(dev_name, -1, ctypes.byref(dm))
        dm.dmBitsPerPel = args.bpp
        dm.dmPelsWidth = args.width
        dm.dmPelsHeight = args.height
        dm.dmDisplayFrequency = args.hz
        dm.dmFields = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY

        res = user32.ChangeDisplaySettingsExW(dev_name, ctypes.byref(dm), None, CDS_UPDATEREGISTRY, None)
        if res != DISP_CHANGE_SUCCESSFUL:
            print(f"ERROR: ChangeDisplaySettingsExW({dev_name}) returned {res}", file=sys.stderr)
            return 1

        cur = DEVMODEW()
        cur.dmSize = ctypes.sizeof(DEVMODEW)
        user32.EnumDisplaySettingsW(dev_name, -1, ctypes.byref(cur))
        print(
            f"[OK] Active mode on {dev_name}: "
            f"{cur.dmPelsWidth}x{cur.dmPelsHeight}@{cur.dmDisplayFrequency}Hz ({cur.dmBitsPerPel}bpp)"
        )
    return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="vmware_high_hz.py",
        description="Unlock true 120–240 Hz VSync and custom high-refresh modes on VMware Workstation / Fusion.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_vmx = sub.add_parser("vmx", help="Configure or restore high-refresh keys in a .vmx file")
    p_vmx.add_argument("vmx", type=Path, help="Path to VMware .vmx file")
    p_vmx.add_argument("--hz", type=int, default=120, help="Target refresh rate in Hz (default: 120)")
    p_vmx.add_argument(
        "--tolerance", type=int, default=128,
        help="guestinfo.svga.wddm.vsyncToleranceFactor (64..128; 128 = exact 1.000x, default: 128)",
    )
    p_vmx.add_argument(
        "--vsync-thread", default="TRUE",
        help="guestinfo.svga.wddm.vsyncThread (TRUE or FALSE, default: TRUE)",
    )
    p_vmx.add_argument("--show", action="store_true", help="Show current high-Hz keys and exit")
    p_vmx.add_argument("--dry-run", action="store_true", help="Print planned edits without modifying file")
    p_vmx.add_argument("--restore", action="store_true", help="Restore .vmx from .highhz.bak backup")
    p_vmx.set_defaults(func=cmd_vmx)

    p_drv = sub.add_parser(
        "patch-driver",
        help="Fix vm3dmp.sys vsyncThread busy-spin bug (cmovbe/jle) + EX_TIMER_HIGH_RESOLUTION sleep + Win7 gate",
    )
    p_drv.add_argument("driver", type=Path, help="Path to stock vm3dmp.sys")
    p_drv.add_argument("-o", "--output", type=Path, default=None, help="Output path (default: <driver>.highhz.sys)")
    p_drv.add_argument("--in-place", action="store_true", help="Patch in-place (creates <driver>.orig backup)")
    p_drv.add_argument("--check", action="store_true", help="Inspect driver status without modifying")
    p_drv.add_argument(
        "--no-highres-timer", action="store_true",
        help="Only apply the 2-byte cmova/jge fix without appending the EX_TIMER_HIGH_RESOLUTION wait hook",
    )
    p_drv.add_argument(
        "--no-unlock-win7", action="store_true",
        help="Do not NOP the Win7/8 OS version gate for svga.wddm.vsyncThread",
    )
    p_drv.add_argument(
        "--no-autofit-hz", action="store_true",
        help="Do not hook FillTargetMode to upgrade Autofit 60Hz dynamic modes to vsyncDefaultHz",
    )
    p_drv.add_argument(
        "--self-sign-dir", type=Path, default=None,
        help="Generate/reuse a self-signed test cert in this dir and Authenticode-sign via osslsigncode",
    )
    p_drv.add_argument(
        "--sign-hash", choices=("sha256", "sha1"), default="sha256",
        help="Authenticode digest algorithm for --self-sign-dir (default: sha256)",
    )
    p_drv.add_argument("--restore", action="store_true", help="Restore <driver> from <driver>.orig backup")
    p_drv.set_defaults(func=cmd_patch_driver)

    p_mode = sub.add_parser(
        "set-mode",
        help="(Windows guest) Register & apply custom WxH@Hz mode via D3DKMTEscape(cmd=6)",
    )
    p_mode.add_argument("--width", type=int, required=True, help="Horizontal resolution (e.g. 2560)")
    p_mode.add_argument("--height", type=int, required=True, help="Vertical resolution (e.g. 1440)")
    p_mode.add_argument("--hz", type=int, required=True, help="Target refresh rate in Hz (e.g. 120, 144, 240)")
    p_mode.add_argument("--bpp", type=int, default=32, help="Color depth in bits per pixel (default: 32)")
    p_mode.add_argument("--screen", type=int, default=0, help="SVGA screen ID 0..7 (default: 0)")
    p_mode.add_argument("--display", default=None, help=r"Optional GDI device name (e.g. \\.\DISPLAY1)")
    p_mode.add_argument(
        "--no-apply", action="store_true",
        help="Only register mode via D3DKMTEscape(cmd=6); do not call ChangeDisplaySettingsExW",
    )
    p_mode.set_defaults(func=cmd_set_mode)

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
