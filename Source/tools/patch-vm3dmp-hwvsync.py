#!/usr/bin/env python3
"""
patch-vm3dmp-hwvsync.py — Deterministic binary patcher for VMware SVGA 3D WDDM
kernel display miniport driver (vm3dmp.sys) adding true Host CVDisplayLink
Hardware-IRQ VSync support (SVGA_IRQFLAG_HOST_VSYNC = 0x100).

Hardware/Driver Contract:
  - Discovery : Queries QEMU vmport via VM3DCfg_GetUInt / VM3DCfg_GetBool for
                "svga.wddm.hostVsyncIrq" (sends "info-get guestinfo.svga.wddm.hostVsyncIrq").
                Accepts "1" (non-zero integer) or "TRUE".
                If absent or 0/FALSE, falls back 100% cleanly to the stock
                KeSetTimerEx software VSync timer.
  - Enable    : Instead of arming KeSetTimerEx(slot 2), sets SVGA_IRQFLAG_HOST_VSYNC
                (0x100) in devExt->irqMask (+0x64) and writes SVGA_REG_IRQMASK (0x21).
  - Disable   : Clears bit 0x100 in devExt->irqMask and SVGA_REG_IRQMASK, then
                chains to stock VM3D_CancelTimer(devExt, 2).
  - Re-enable : VM3D_EnableInterrupts DIRQL callback preserves bit 0x100 while
                VSync is active (0x19 | 0x100 = 0x119).
  - ISR       : DxgkDdiInterruptRoutine (which already acks 0xffffffff and masks
                by devExt->irqMask) tests bit 0x100 and calls VM3D_QueueDpc(devExt, 2)
                to run VMware's own VSync DPC -> DirectFlip/VSync flush ->
                DxgkCbNotifyInterrupt(CRTC_VSYNC) + DxgkCbNotifyDpc immediately.

Security / Kernel Integrity Properties:
  - Pure Python 3 stdlib (zero external dependencies).
  - Strict SHA-256 and per-site original byte verification before patching.
  - Appends strictly W^X non-paged PE sections:
      .hvsync (0x68000020: CODE | NOT_PAGED | EXECUTE | READ)
      .hvsdat (0xc8000040: INITIALIZED_DATA | NOT_PAGED | READ | WRITE)
  - 100% position-independent (RIP-relative + rel32 direct calls/jumps only):
      zero base relocations required (ASLR safe), zero indirect calls (kCFG safe).
  - Strips original Authenticode directory and recalculates Windows PE CheckSum.
  - Requires test-signing (`bcdedit /set testsigning on` + self-signed Authenticode
    cert installed in Root + TrustedPublisher) on Windows x64.

Supported stock vm3dmp.sys builds:
  1. Win10/11/Server 2022  vm3dmp.sys 9.17.11.5  (VMware Tools 13.1.10)
  2. Win7/8/8.1            vm3dmp.sys 9.17.6.5   (VMware Tools 12.5.6)
"""

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SVGA_REG_IRQMASK = 0x21
SVGA_REG_HOST_VSYNC_HZ = 85
SVGA_IRQFLAG_HOST_VSYNC = 0x100
PATCH_MAGIC = 0x56534857  # "WHSV"
CFG_KEY = b"svga.wddm.hostVsyncIrq\x00"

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


@dataclass(frozen=True)
class PatchSite:
    name: str
    va: int
    expected: bytes
    hook_symbol: str
    pad_nops: int = 0
    is_jmp: bool = False


@dataclass(frozen=True)
class DriverProfile:
    id: str
    description: str
    sha256: str
    file_size: int
    image_base: int
    # Helper routine virtual addresses
    va_cfg_get_bool: int
    va_cfg_get_uint: int
    va_svga_read_reg_locked: int
    va_svga_write_reg: int
    va_queue_dpc: int
    va_set_vsync_inner: int
    va_cancel_timer: int
    va_validate_custom_mode: int
    va_fill_target_mode: int
    va_rec_vidpn: int
    va_enum_vidpn: int
    va_rec_mon_modes: int
    va_mode_table: int
    va_mode_count: int
    va_custom_modes: int
    va_query_adapter_hz: Optional[int]
    # Architecture / driver struct details
    isr_status_reg: str  # "esi" (W22) or "edi" (W7)
    vsync_thread_offset: Optional[int]  # 0x1968 on W22, None on W7
    vsync_default_hz_offset: int        # 0x1960 on W22, 0x1780 on W7
    irq_mask_offset: int
    mmio_flag_offset: int
    # Patch sites in .text
    sites: Tuple[PatchSite, ...]


PROFILES: Tuple[DriverProfile, ...] = (
    DriverProfile(
        id="win2022_9.17.11.5",
        description="Windows 10/11/Server 2022 vm3dmp.sys 9.17.11.5 (VMware Tools 13.1.10)",
        sha256="f07f8e2b59f2dbab71725d79a91a281ed363b96e059414b8efe29dc020c428ed",
        file_size=347728,
        image_base=0x140000000,
        va_cfg_get_bool=0x140032A0C,
        va_cfg_get_uint=0x140032A68,
        va_svga_read_reg_locked=0x140015F04,
        va_svga_write_reg=0x1400169E0,
        va_queue_dpc=0x14001A420,
        va_set_vsync_inner=0x140012958,
        va_cancel_timer=0x140017300,
        va_validate_custom_mode=0x140022540,
        va_fill_target_mode=0x140021A70,
        va_rec_vidpn=0x140054A50,
        va_enum_vidpn=0x1400545A0,
        va_rec_mon_modes=0x1400227A8,
        va_mode_table=0x14004D7C0,
        va_mode_count=0x14004D9D0,
        va_custom_modes=0x140049D70,
        va_query_adapter_hz=0x140017691,
        isr_status_reg="esi",
        vsync_thread_offset=0x1968,
        vsync_default_hz_offset=0x1960,
        irq_mask_offset=0x64,
        mmio_flag_offset=0x60,
        sites=(
            PatchSite(
                name="config_probe",
                va=0x1400198C5,
                expected=bytes.fromhex("e8 9e 91 01 00"),
                hook_symbol="hook_probe_cfg",
            ),
            PatchSite(
                name="start_timers_vsync",
                va=0x1400128C0,
                expected=bytes.fromhex("e8 93 00 00 00"),
                hook_symbol="hook_set_vsync_enable",
            ),
            PatchSite(
                name="set_vsync_interval",
                va=0x140012940,
                expected=bytes.fromhex("e8 13 00 00 00"),
                hook_symbol="hook_set_vsync_enable",
            ),
            PatchSite(
                name="control_interrupt_disable",
                va=0x140011B05,
                expected=bytes.fromhex("e8 f6 57 00 00"),
                hook_symbol="hook_vsync_disable",
            ),
            PatchSite(
                name="enable_interrupts_dirql",
                va=0x140013C26,
                expected=bytes.fromhex("41 b8 19 00 00 00"),
                hook_symbol="hook_get_irqmask",
                pad_nops=1,
            ),
            PatchSite(
                name="isr_dispatch",
                va=0x140011C7D,
                expected=bytes.fromhex("8b 43 64 45 33 f6 23 f0"),
                hook_symbol="hook_isr_vsync",
                pad_nops=3,
            ),
            PatchSite(
                name="escape_custom_mode_hz",
                va=0x14002C00C,
                expected=bytes.fromhex("e8 2f 65 ff ff"),
                hook_symbol="hook_custom_mode_hz",
            ),
            PatchSite(
                name="escape_custom_mode_hz_page",
                va=0x140054B1F,
                expected=bytes.fromhex("e8 1c da fc ff"),
                hook_symbol="hook_custom_mode_hz",
            ),
            PatchSite(
                name="normalize_topo_screen_hz",
                va=0x140023A1E,
                expected=bytes.fromhex("41 83 78 20 00 75 0b 41 8b 83 60 19 00 00 41 89 40 20"),
                hook_symbol="hook_topo_screen_hz",
                pad_nops=13,
            ),
            PatchSite(
                name="fill_target_mode_autofit_hz",
                va=0x140021A70,
                expected=bytes.fromhex("48 89 5c 24 08 55"),
                hook_symbol="hook_fill_target_mode",
                pad_nops=1,
                is_jmp=True,
            ),
            PatchSite(
                name="rec_vidpn_hz",
                va=0x140054A50,
                expected=bytes.fromhex("48 89 5c 24 18"),
                hook_symbol="hook_rec_vidpn_hz",
                is_jmp=True,
            ),
            PatchSite(
                name="enum_vidpn_hz",
                va=0x1400545A0,
                expected=bytes.fromhex("48 89 5c 24 18"),
                hook_symbol="hook_enum_vidpn_hz",
                is_jmp=True,
            ),
            PatchSite(
                name="rec_mon_modes_hz",
                va=0x1400227A8,
                expected=bytes.fromhex("48 89 5c 24 10"),
                hook_symbol="hook_rec_mon_modes_hz",
                is_jmp=True,
            ),
            PatchSite(
                name="query_adapter_hz",
                va=0x140017691,
                expected=bytes.fromhex("8b 83 60 19 00 00 89 47 48"),
                hook_symbol="hook_query_adapter_hz",
                pad_nops=4,
            ),
        ),
    ),
    DriverProfile(
        id="win7_9.17.6.5",
        description="Windows 7/8/8.1 vm3dmp.sys 9.17.6.5 (VMware Tools 12.5.6)",
        sha256="2f59b0cf203f6f4e078f9fb805304a5262f37ee211e182f073feabeb548f4abb",
        file_size=338984,
        image_base=0x140000000,
        va_cfg_get_bool=0x140033544,
        va_cfg_get_uint=0x1400335A0,
        va_svga_read_reg_locked=0x140014C50,
        va_svga_write_reg=0x140015BEC,
        va_queue_dpc=0x14001987C,
        va_set_vsync_inner=0x1400116AC,
        va_cancel_timer=0x1400165B0,
        va_validate_custom_mode=0x140021214,
        va_fill_target_mode=0x14002079C,
        va_rec_vidpn=0x140052850,
        va_enum_vidpn=0x1400523A0,
        va_rec_mon_modes=0x140021484,
        va_mode_table=0x140049A20,
        va_mode_count=0x140049C30,
        va_custom_modes=0x140046D00,
        va_query_adapter_hz=None,
        isr_status_reg="edi",
        vsync_thread_offset=None,
        vsync_default_hz_offset=0x1780,
        irq_mask_offset=0x64,
        mmio_flag_offset=0x60,
        sites=(
            PatchSite(
                name="config_probe",
                va=0x14001890E,
                expected=bytes.fromhex("e8 8d ac 01 00"),
                hook_symbol="hook_probe_cfg",
            ),
            PatchSite(
                name="start_timers_vsync",
                va=0x140011607,
                expected=bytes.fromhex("e8 a0 00 00 00"),
                hook_symbol="hook_set_vsync_enable",
            ),
            PatchSite(
                name="set_vsync_interval",
                va=0x14001168F,
                expected=bytes.fromhex("e8 18 00 00 00"),
                hook_symbol="hook_set_vsync_enable",
            ),
            PatchSite(
                name="control_interrupt1_disable",
                va=0x140010DF5,
                expected=bytes.fromhex("e8 b6 57 00 00"),
                hook_symbol="hook_vsync_disable",
            ),
            PatchSite(
                name="control_interrupt2_disable",
                va=0x140010E4C,
                expected=bytes.fromhex("e8 5f 57 00 00"),
                hook_symbol="hook_vsync_disable",
            ),
            PatchSite(
                name="enable_interrupts_dirql",
                va=0x1400129B6,
                expected=bytes.fromhex("41 b8 19 00 00 00"),
                hook_symbol="hook_get_irqmask",
                pad_nops=1,
            ),
            PatchSite(
                name="isr_dispatch",
                va=0x140011011,
                expected=bytes.fromhex("8b 43 64 45 33 f6 23 f8"),
                hook_symbol="hook_isr_vsync",
                pad_nops=3,
            ),
            PatchSite(
                name="escape_custom_mode_hz",
                va=0x14002AF16,
                expected=bytes.fromhex("e8 f9 62 ff ff"),
                hook_symbol="hook_custom_mode_hz",
            ),
            PatchSite(
                name="escape_custom_mode_hz_page",
                va=0x14005291F,
                expected=bytes.fromhex("e8 f0 e8 fc ff"),
                hook_symbol="hook_custom_mode_hz",
            ),
            PatchSite(
                name="normalize_topo_screen_hz",
                va=0x14002273A,
                expected=bytes.fromhex("41 83 78 20 00 75 0b 41 8b 83 80 17 00 00 41 89 40 20"),
                hook_symbol="hook_topo_screen_hz",
                pad_nops=13,
            ),
            PatchSite(
                name="fill_target_mode_autofit_hz",
                va=0x14002079C,
                expected=bytes.fromhex("48 89 5c 24 08 55"),
                hook_symbol="hook_fill_target_mode",
                pad_nops=1,
                is_jmp=True,
            ),
            PatchSite(
                name="rec_vidpn_hz",
                va=0x140052850,
                expected=bytes.fromhex("48 89 5c 24 18"),
                hook_symbol="hook_rec_vidpn_hz",
                is_jmp=True,
            ),
            PatchSite(
                name="enum_vidpn_hz",
                va=0x1400523A0,
                expected=bytes.fromhex("48 89 5c 24 18"),
                hook_symbol="hook_enum_vidpn_hz",
                is_jmp=True,
            ),
            PatchSite(
                name="rec_mon_modes_hz",
                va=0x140021484,
                expected=bytes.fromhex("48 89 5c 24 10"),
                hook_symbol="hook_rec_mon_modes_hz",
                is_jmp=True,
            ),
        ),
    ),
)

PROFILE_BY_SHA256: Dict[str, DriverProfile] = {p.sha256: p for p in PROFILES}


# ---------------------------------------------------------------------------
# Minimal two-pass x86-64 assembler for .hvsync hooks
# ---------------------------------------------------------------------------

class MiniAsm64:
    """Symbolic x86-64 emitter with strict rel8/rel32 bounds checking."""

    def __init__(self, base_va: int):
        self.base_va = base_va
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        # fixups: (patch_offset, kind, target_label_or_va, rip_offset_after_insn)
        self.fixups: List[Tuple[int, str, object, int]] = []

    @property
    def pc(self) -> int:
        return self.base_va + len(self.buf)

    def align(self, boundary: int, fill: int = 0xCC) -> None:
        rem = len(self.buf) % boundary
        if rem:
            self.buf.extend(bytes([fill]) * (boundary - rem))

    def label(self, name: str) -> None:
        if name in self.labels:
            raise ValueError(f"Duplicate label: {name}")
        self.labels[name] = self.pc

    def raw(self, data: bytes) -> None:
        self.buf.extend(data)

    def _emit_rel32(self, prefix: bytes, target: object, suffix: bytes = b"") -> None:
        self.buf.extend(prefix)
        patch_off = len(self.buf)
        self.buf.extend(b"\x00\x00\x00\x00")
        self.buf.extend(suffix)
        rip_off = len(self.buf)
        self.fixups.append((patch_off, "rel32", target, rip_off))

    def _emit_rel8(self, opcode: bytes, target: str) -> None:
        self.buf.extend(opcode)
        patch_off = len(self.buf)
        self.buf.append(0)
        rip_off = len(self.buf)
        self.fixups.append((patch_off, "rel8", target, rip_off))

    # --- Instructions ---
    def push_rbx(self) -> None:
        self.raw(b"\x53")

    def pop_rbx(self) -> None:
        self.raw(b"\x5b")

    def sub_rsp_imm8(self, n: int) -> None:
        assert 0 <= n <= 0x7F
        self.raw(bytes([0x48, 0x83, 0xEC, n]))

    def add_rsp_imm8(self, n: int) -> None:
        assert 0 <= n <= 0x7F
        self.raw(bytes([0x48, 0x83, 0xC4, n]))

    def ret(self) -> None:
        self.raw(b"\xc3")

    def xor_ecx_ecx(self) -> None:
        self.raw(b"\x31\xc9")

    def xor_r14d_r14d(self) -> None:
        self.raw(b"\x45\x33\xf6")

    def mov_ebx_eax(self) -> None:
        self.raw(b"\x89\xc3")

    def mov_eax_ebx(self) -> None:
        self.raw(b"\x89\xd8")

    def mov_rbx_rcx(self) -> None:
        self.raw(b"\x48\x89\xcb")

    def mov_rcx_rbx(self) -> None:
        self.raw(b"\x48\x89\xd9")

    def movzx_eax_al(self) -> None:
        self.raw(b"\x0f\xb6\xc0")

    def test_eax_eax(self) -> None:
        self.raw(b"\x85\xc0")

    def mov_eax_imm32(self, imm: int) -> None:
        self.raw(b"\xb8" + struct.pack("<I", imm & 0xFFFFFFFF))

    def mov_edx_imm32(self, imm: int) -> None:
        self.raw(b"\xba" + struct.pack("<I", imm & 0xFFFFFFFF))

    def mov_r8d_imm32(self, imm: int) -> None:
        self.raw(b"\x41\xb8" + struct.pack("<I", imm & 0xFFFFFFFF))

    def or_r8d_imm32(self, imm: int) -> None:
        self.raw(b"\x41\x81\xc8" + struct.pack("<I", imm & 0xFFFFFFFF))

    def mov_eax_rbx_disp8(self, disp: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0x8B, 0x43, disp & 0xFF]))

    def mov_r8d_rcx_disp8(self, disp: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0x44, 0x8B, 0x41, disp & 0xFF]))

    def mov_r8d_rbx_disp8(self, disp: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0x44, 0x8B, 0x43, disp & 0xFF]))

    def and_esi_eax(self) -> None:
        self.raw(b"\x23\xf0")

    def and_edi_eax(self) -> None:
        self.raw(b"\x23\xf8")

    def test_esi_imm32(self, imm: int) -> None:
        self.raw(b"\xf7\xc6" + struct.pack("<I", imm & 0xFFFFFFFF))

    def test_edi_imm32(self, imm: int) -> None:
        self.raw(b"\xf7\xc7" + struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_byte_rcx_disp8_0(self, disp: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0x80, 0x79, disp & 0xFF, 0x00]))

    def cmp_byte_rcx_disp32_0(self, disp: int) -> None:
        self.raw(b"\x80\xb9" + struct.pack("<i", disp) + b"\x00")

    def cmp_dword_rcx_disp8_0(self, disp: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0x83, 0x79, disp & 0xFF, 0x00]))

    def test_dword_rcx_disp8_imm32(self, disp: int, imm: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0xF7, 0x41, disp & 0xFF]) + struct.pack("<I", imm & 0xFFFFFFFF))

    def lock_or_dword_rcx_disp8_imm32(self, disp: int, imm: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0xF0, 0x81, 0x49, disp & 0xFF]) + struct.pack("<I", imm & 0xFFFFFFFF))

    def lock_and_dword_rbx_disp8_imm32(self, disp: int, imm: int) -> None:
        assert -128 <= disp <= 127
        self.raw(bytes([0xF0, 0x81, 0x63, disp & 0xFF]) + struct.pack("<I", imm & 0xFFFFFFFF))

    def lea_rdx_rip(self, target: object) -> None:
        self._emit_rel32(b"\x48\x8d\x15", target)

    def mov_rip_dword_eax(self, target: object) -> None:
        self._emit_rel32(b"\x89\x05", target)

    def mov_rip_dword_imm32(self, target: object, imm: int) -> None:
        self._emit_rel32(b"\xc7\x05", target, struct.pack("<I", imm & 0xFFFFFFFF))

    def cmp_rip_dword_0(self, target: object) -> None:
        self._emit_rel32(b"\x83\x3d", target, b"\x00")

    def inc_rip_dword(self, target: object) -> None:
        self._emit_rel32(b"\xff\x05", target)

    def call(self, target: object) -> None:
        self._emit_rel32(b"\xe8", target)

    def jmp(self, target: object) -> None:
        self._emit_rel32(b"\xe9", target)

    def je_short(self, label: str) -> None:
        self._emit_rel8(b"\x74", label)

    def jne_short(self, label: str) -> None:
        self._emit_rel8(b"\x75", label)

    def jbe_short(self, label: str) -> None:
        self._emit_rel8(b"\x76", label)

    def finalize(self) -> Tuple[bytes, Dict[str, int]]:
        out = bytearray(self.buf)
        for patch_off, kind, target, rip_off in self.fixups:
            if isinstance(target, str):
                if target not in self.labels:
                    raise KeyError(f"Undefined label: {target}")
                target_va = self.labels[target]
            else:
                target_va = int(target)
            rip_va = self.base_va + rip_off
            disp = target_va - rip_va
            if kind == "rel32":
                if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                    raise OverflowError(f"rel32 out of range: {disp:#x}")
                struct.pack_into("<i", out, patch_off, disp)
            elif kind == "rel8":
                if not (-128 <= disp <= 127):
                    raise OverflowError(f"rel8 out of range for {target}: {disp}")
                struct.pack_into("<b", out, patch_off, disp)
            else:
                raise ValueError(f"Unknown fixup kind: {kind}")
        return bytes(out), dict(self.labels)


def build_hvsync_sections(
    profile: DriverProfile, code_va: int, data_va: int, autofit_hz: bool = True
) -> Tuple[bytes, bytes, Dict[str, int]]:
    """Assemble .hvsync (RX) and .hvsdat (RW) sections for a given profile."""
    va_supported = data_va + 0x00  # uint32_t g_hostVsyncSupported
    va_wanted = data_va + 0x04     # uint32_t g_hostVsyncWanted
    va_irq_count = data_va + 0x08  # uint32_t g_hostVsyncIrqCount

    a = MiniAsm64(code_va)

    # ------------------------------------------------------------------
    # Hook 1: hook_probe_cfg
    # Replaces `call VM3DCfg_GetUInt` (ecx=60, rdx="svga.wddm.vsyncDefaultHz").
    # Calls original VM3DCfg_GetUInt, preserves return value in ebx, then
    # probes guestinfo.svga.wddm.hostVsyncIrq (accepting "1" or "TRUE").
    # ------------------------------------------------------------------
    a.label("hook_probe_cfg")
    a.push_rbx()
    a.sub_rsp_imm8(0x20)
    a.call(profile.va_cfg_get_uint)
    a.mov_ebx_eax()
    a.xor_ecx_ecx()
    a.lea_rdx_rip("str_cfg_key")
    a.call(profile.va_cfg_get_uint)
    a.test_eax_eax()
    a.jne_short("probe_yes")
    a.xor_ecx_ecx()
    a.lea_rdx_rip("str_cfg_key")
    a.call(profile.va_cfg_get_bool)
    a.movzx_eax_al()
    a.test_eax_eax()
    a.je_short("probe_store")
    a.label("probe_yes")
    a.mov_eax_imm32(1)
    a.label("probe_store")
    a.mov_rip_dword_eax(va_supported)
    a.mov_eax_ebx()
    a.add_rsp_imm8(0x20)
    a.pop_rbx()
    a.ret()

    # ------------------------------------------------------------------
    # Hook 2: hook_set_vsync_enable
    # Replaces `call SetVSyncTimerInterval_Inner` (rcx = devExt).
    # If hostVsyncIrq is active (and W22 vsyncThread == 0):
    #   - records g_hostVsyncWanted = 1
    #   - if interrupts are already enabled ([rcx+0x64] != 0), atomically
    #     ORs 0x100 into devExt->irqMask and tail-calls SVGA_WriteReg.
    #   - if interrupts are not yet enabled ([rcx+0x64] == 0), returns
    #     cleanly and Hook 4 will enable 0x100 during VM3D_EnableInterrupts.
    # Otherwise tail-calls stock SetVSyncTimerInterval_Inner.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_set_vsync_enable")
    a.cmp_rip_dword_0(va_supported)
    a.je_short("en_fallback")
    if profile.vsync_thread_offset is not None:
        a.cmp_byte_rcx_disp32_0(profile.vsync_thread_offset)
        a.jne_short("en_fallback")
    a.mov_rip_dword_imm32(va_wanted, 1)
    a.cmp_dword_rcx_disp8_0(profile.irq_mask_offset)
    a.je_short("en_done")
    a.lock_or_dword_rcx_disp8_imm32(profile.irq_mask_offset, SVGA_IRQFLAG_HOST_VSYNC)
    a.mov_r8d_rcx_disp8(profile.irq_mask_offset)
    a.mov_edx_imm32(SVGA_REG_IRQMASK)
    a.jmp(profile.va_svga_write_reg)
    a.label("en_done")
    a.ret()
    a.label("en_fallback")
    a.jmp(profile.va_set_vsync_inner)

    # ------------------------------------------------------------------
    # Hook 3: hook_vsync_disable
    # Replaces `call VM3D_CancelTimer(rcx=devExt, edx=2)` in
    # DxgkDdiControlInterrupt / DxgkDdiControlInterrupt2 disable paths.
    # Clears g_hostVsyncWanted, clears bit 0x100 in devExt->irqMask and
    # SVGA_REG_IRQMASK if currently set, then tail-calls VM3D_CancelTimer.
    # Preserves rbx (Win7 caller holds return NTSTATUS in rbx).
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_vsync_disable")
    a.cmp_rip_dword_0(va_supported)
    a.je_short("dis_cancel")
    a.mov_rip_dword_imm32(va_wanted, 0)
    a.test_dword_rcx_disp8_imm32(profile.irq_mask_offset, SVGA_IRQFLAG_HOST_VSYNC)
    a.je_short("dis_cancel")
    a.push_rbx()
    a.sub_rsp_imm8(0x20)
    a.mov_rbx_rcx()
    a.lock_and_dword_rbx_disp8_imm32(
        profile.irq_mask_offset, (~SVGA_IRQFLAG_HOST_VSYNC) & 0xFFFFFFFF
    )
    a.mov_r8d_rbx_disp8(profile.irq_mask_offset)
    a.mov_edx_imm32(SVGA_REG_IRQMASK)
    a.mov_rcx_rbx()
    a.call(profile.va_svga_write_reg)
    a.mov_rcx_rbx()
    a.mov_edx_imm32(2)
    a.add_rsp_imm8(0x20)
    a.pop_rbx()
    a.label("dis_cancel")
    a.jmp(profile.va_cancel_timer)

    # ------------------------------------------------------------------
    # Hook 4: hook_get_irqmask (runs at DIRQL inside VM3D_EnableInterrupts)
    # Replaces `mov r8d, 0x19` (6B) right between `cmp byte [rcx+0x60], 0`
    # and `mov [rcx+0x64], r8d; je <pio_path>`.
    # Leaf routine: returns r8d = 0x119 if hostVsyncSupported && wanted,
    # else 0x19, and MUST re-establish ZF via `cmp byte [rcx+0x60], 0`!
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_get_irqmask")
    a.mov_r8d_imm32(0x19)
    a.cmp_rip_dword_0(va_supported)
    a.je_short("mask_flags")
    a.cmp_rip_dword_0(va_wanted)
    a.je_short("mask_flags")
    a.or_r8d_imm32(SVGA_IRQFLAG_HOST_VSYNC)
    a.label("mask_flags")
    a.cmp_byte_rcx_disp8_0(profile.mmio_flag_offset)
    a.ret()

    # ------------------------------------------------------------------
    # Hook 5: hook_isr_vsync (runs at DIRQL inside DxgkDdiInterruptRoutine)
    # Replaces the 8-byte masked-status sequence:
    #   mov eax, [rbx+0x64]; xor r14d, r14d; and <esi|edi>, eax
    # If bit 0x100 is set in masked status, increments diagnostic counter
    # and queues VMware's VSync DPC slot 2 via VM3D_QueueDpc(rbx, 2).
    # All non-volatile registers (rbx, rsi, rdi, rbp, r14) are preserved.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_isr_vsync")
    a.mov_eax_rbx_disp8(profile.irq_mask_offset)
    a.xor_r14d_r14d()
    if profile.isr_status_reg == "esi":
        a.and_esi_eax()
        a.test_esi_imm32(SVGA_IRQFLAG_HOST_VSYNC)
    elif profile.isr_status_reg == "edi":
        a.and_edi_eax()
        a.test_edi_imm32(SVGA_IRQFLAG_HOST_VSYNC)
    else:
        raise ValueError(f"Unsupported ISR status reg: {profile.isr_status_reg}")
    a.je_short("isr_done")
    a.inc_rip_dword(va_irq_count)
    a.sub_rsp_imm8(0x28)
    a.mov_edx_imm32(2)
    a.mov_rcx_rbx()
    a.call(profile.va_queue_dpc)
    a.add_rsp_imm8(0x28)
    a.label("isr_done")
    a.ret()

    # ------------------------------------------------------------------
    # Helper: helper_sync_host_hz(rcx = devExt)
    # Reads live host physical refresh rate from SVGA_REG_HOST_VSYNC_HZ
    # (reg 85) via VMware's own IO-spinlock-safe SVGA_ReadReg_Locked,
    # updates devExt->vsyncDefaultHz, raises devExt->vsyncMaxHz if lower,
    # and updates g_modeTable[*] and active g_customModes[*] entries to
    # liveHz * 1000 so runtime VidPn/DisplaySettings queries match the
    # active host display on any boot Hz (60/75/120+).
    # Preserves ALL caller registers except rax (returns eax = live Hz
    # in [24..240], or 0 when skipped / unsupported).
    # Guards: devExt != NULL, cr8 <= DISPATCH_LEVEL (2), iobase != 0.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("helper_sync_host_hz")
    # push rbx, rcx, rdx, r8, r9, r10, r11 (7 * 8 = 56B -> rsp%16==0)
    a.raw(b"\x53\x51\x52\x41\x50\x41\x51\x41\x52\x41\x53")
    a.sub_rsp_imm8(0x20)
    # test rcx, rcx ; je sync_zero
    a.raw(b"\x48\x85\xc9")
    a.je_short("sync_zero")
    # mov rax, cr8 ; cmp eax, 2 ; ja sync_zero
    a.raw(b"\x44\x0f\x20\xc0\x83\xf8\x02")
    a._emit_rel8(b"\x77", "sync_zero")
    # cmp qword ptr [rcx + 0x10], 0 ; je sync_zero
    a.raw(b"\x48\x83\x79\x10\x00")
    a.je_short("sync_zero")
    a.mov_rbx_rcx()
    a.mov_edx_imm32(SVGA_REG_HOST_VSYNC_HZ)
    a.call(profile.va_svga_read_reg_locked)
    # cmp eax, 24 ; jb sync_zero ; cmp eax, 240 ; ja sync_zero
    a.raw(b"\x83\xf8\x18")
    a._emit_rel8(b"\x72", "sync_zero")
    a.raw(b"\x3d" + struct.pack("<I", 240))
    a._emit_rel8(b"\x77", "sync_zero")
    # devExt->vsyncDefaultHz = liveHz
    a.raw(b"\x89\x83" + struct.pack("<i", profile.vsync_default_hz_offset))
    # Raise devExt->vsyncMaxHz if lower than liveHz
    a.raw(b"\x39\x83" + struct.pack("<i", profile.vsync_default_hz_offset + 4))
    a._emit_rel8(b"\x73", "sync_tables")
    a.raw(b"\x89\x83" + struct.pack("<i", profile.vsync_default_hz_offset + 4))
    a._emit_rel8(b"\xeb", "sync_tables")
    a.label("sync_zero")
    a.raw(b"\x31\xc0")
    a.label("sync_done")
    a.add_rsp_imm8(0x20)
    # pop r11, r10, r9, r8, rdx, rcx, rbx
    a.raw(b"\x41\x5b\x41\x5a\x41\x59\x41\x58\x5a\x59\x5b")
    a.ret()
    a.label("sync_tables")
    # Preserve eax = liveHz across table updates; r10d = liveHz * 1000
    a.raw(b"\x44\x69\xd0" + struct.pack("<I", 1000))
    # edx = g_modeCount; skip if 0 or > 44
    a._emit_rel32(b"\x8b\x15", profile.va_mode_count)
    a.raw(b"\x85\xd2")
    a._emit_rel8(b"\x74", "sync_custom")
    a.raw(b"\x83\xfa\x2c")
    a._emit_rel8(b"\x77", "sync_custom")
    a._emit_rel32(b"\x4c\x8d\x0d", profile.va_mode_table)
    a.label("sync_mt_loop")
    a.raw(b"\x45\x89\x51\x08")  # mov dword ptr [r9 + 8], r10d
    a.raw(b"\x49\x83\xc1\x0c")  # add r9, 12
    a.raw(b"\x83\xea\x01")      # sub edx, 1
    a._emit_rel8(b"\x75", "sync_mt_loop")
    a.label("sync_custom")
    a.raw(b"\xba\x10\x00\x00\x00")  # mov edx, 16 (8 screens * 2 custom slots)
    a._emit_rel32(b"\x4c\x8d\x0d", profile.va_custom_modes)
    a.label("sync_cm_loop")
    a.raw(b"\x41\x83\x39\x00")      # cmp dword ptr [r9], 0
    a._emit_rel8(b"\x74", "sync_cm_next")
    a.raw(b"\x41\x83\x79\x04\x00")  # cmp dword ptr [r9 + 4], 0
    a._emit_rel8(b"\x74", "sync_cm_next")
    a.raw(b"\x45\x89\x51\x08")      # mov dword ptr [r9 + 8], r10d
    a.label("sync_cm_next")
    a.raw(b"\x49\x83\xc1\x0c")      # add r9, 12
    a.raw(b"\x83\xea\x01")          # sub edx, 1
    a._emit_rel8(b"\x75", "sync_cm_loop")
    a._emit_rel8(b"\xeb", "sync_done")

    # ------------------------------------------------------------------
    # Hook 6: hook_custom_mode_hz (D3DKMTEscape cmd=6 auto-Hz sync)
    # Replaces `call ValidateCustomMode(rcx=devExt, rdx=&entry)`.
    # When SVGA_REG_HOST_VSYNC_HZ returns active liveHz (>= 24), applies
    # liveHz * 1000 unconditionally so stale 60/75/120 cached requests in
    # vm3ddevapi64 update cleanly; otherwise falls back to 0/60000/64000
    # upgrade to devExt->vsyncDefaultHz * 1000.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_custom_mode_hz")
    a.sub_rsp_imm8(0x28)
    a.call("helper_sync_host_hz")
    a.add_rsp_imm8(0x28)
    a.raw(b"\x83\xf8\x18")
    a._emit_rel8(b"\x73", "cm_upgrade")
    # Legacy fallback when reg 85 is 0:
    # mov eax, dword ptr [rcx + vsync_default_hz_offset]
    a.raw(b"\x8b\x81" + struct.pack("<i", profile.vsync_default_hz_offset))
    # cmp eax, 24 ; jb .cm_orig
    a.raw(b"\x83\xf8\x18")
    a._emit_rel8(b"\x72", "cm_orig")
    # mov r8d, dword ptr [rdx + 0x0c]
    a.raw(b"\x44\x8b\x42\x0c")
    # test r8d, r8d ; jz .cm_upgrade
    a.raw(b"\x45\x85\xc0")
    a._emit_rel8(b"\x74", "cm_upgrade")
    # cmp r8d, 60000 ; je .cm_upgrade
    a.raw(b"\x41\x81\xf8" + struct.pack("<I", 60000))
    a._emit_rel8(b"\x74", "cm_upgrade")
    # cmp r8d, 64000 ; jne .cm_orig
    a.raw(b"\x41\x81\xf8" + struct.pack("<I", 64000))
    a._emit_rel8(b"\x75", "cm_orig")
    a.label("cm_upgrade")
    # imul eax, eax, 1000
    a.raw(b"\x69\xc0" + struct.pack("<I", 1000))
    # mov dword ptr [rdx + 0x0c], eax
    a.raw(b"\x89\x42\x0c")
    a.label("cm_orig")
    a.jmp(profile.va_validate_custom_mode)

    # ------------------------------------------------------------------
    # Hook 7: hook_topo_screen_hz (NormalizeTopologyScreen TR path)
    # Replaces the 18-byte `if (screen->refreshRate == 0) screen->refreshRate = devExt->vsyncDefaultHz`
    # block (r11 = devExt, r8 = &screen).
    # When liveHz is active (>= 24), sets screen->refreshRate = liveHz;
    # otherwise falls back to replacing 0 / 60 / 64 with vsyncDefaultHz.
    # Preserves ALL registers except eax.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_topo_screen_hz")
    # push rcx ; sub rsp, 0x20 ; mov rcx, r11 ; call helper_sync_host_hz
    a.raw(b"\x51\x48\x83\xec\x20\x4c\x89\xd9")
    a.call("helper_sync_host_hz")
    a.add_rsp_imm8(0x20)
    a.raw(b"\x59")  # pop rcx
    a.raw(b"\x83\xf8\x18")
    a._emit_rel8(b"\x73", "ts_store")
    # Fallback when reg 85 is 0:
    # mov eax, dword ptr [r8 + 0x20]
    a.raw(b"\x41\x8b\x40\x20")
    # test eax, eax ; jz .ts_use_default
    a.raw(b"\x85\xc0")
    a._emit_rel8(b"\x74", "ts_use_default")
    # cmp eax, 60 ; je .ts_use_default
    a.raw(b"\x83\xf8\x3c")
    a._emit_rel8(b"\x74", "ts_use_default")
    # cmp eax, 64 ; jne .ts_done
    a.raw(b"\x83\xf8\x40")
    a._emit_rel8(b"\x75", "ts_done")
    a.label("ts_use_default")
    # mov eax, dword ptr [r11 + vsync_default_hz_offset]
    a.raw(b"\x41\x8b\x83" + struct.pack("<i", profile.vsync_default_hz_offset))
    # cmp eax, 24 ; jb .ts_done
    a.raw(b"\x83\xf8\x18")
    a._emit_rel8(b"\x72", "ts_done")
    a.label("ts_store")
    # mov dword ptr [r8 + 0x20], eax
    a.raw(b"\x41\x89\x40\x20")
    a.label("ts_done")
    a.ret()

    if autofit_hz:
        # ------------------------------------------------------------------
        # Hook 8: hook_fill_target_mode (de9160ea FillTargetMode Autofit high-Hz)
        # Entry jump target from FillTargetMode prologue (replaces 6B:
        #   mov [rsp+8], rbx; push rbp).
        # When live host Hz reg 85 is active (eax in [24..240]), sets
        # target mode refreshMHz = liveHz * 1000 so both 60Hz and 75Hz/120Hz
        # boots track live host switches; when reg 85 == 0, preserves legacy
        # 60000 -> devExt->vsyncDefaultHz * 1000 upgrade whenever > 60 Hz.
        # ------------------------------------------------------------------
        a.align(16)
        a.label("hook_fill_target_mode")
        a.sub_rsp_imm8(0x28)
        a.call("helper_sync_host_hz")
        a.add_rsp_imm8(0x28)
        a.raw(b"\x83\xf8\x18")
        a._emit_rel8(b"\x73", "ftm_apply")
        # Fallback when reg 85 is 0:
        # cmp dword ptr [rsp + 0x28], 60000 ; jne .ftm_orig
        a.raw(b"\x81\x7c\x24\x28" + struct.pack("<I", 60000))
        a.jne_short("ftm_orig")
        # cmp dword ptr [rcx + vsync_default_hz_offset], 60 ; jbe .ftm_orig
        a.raw(b"\x83\xb9" + struct.pack("<i", profile.vsync_default_hz_offset) + b"\x3c")
        a.jbe_short("ftm_orig")
        # mov eax, dword ptr [rcx + vsync_default_hz_offset]
        a.raw(b"\x8b\x81" + struct.pack("<i", profile.vsync_default_hz_offset))
        a.label("ftm_apply")
        # imul eax, eax, 1000
        a.raw(b"\x69\xc0" + struct.pack("<I", 1000))
        # mov dword ptr [rsp + 0x28], eax
        a.raw(b"\x89\x44\x24\x28")
        a.label("ftm_orig")
        a.raw(b"\x48\x89\x5c\x24\x08\x55")
        a.jmp(profile.va_fill_target_mode + 6)

    # ------------------------------------------------------------------
    # Hook 9: hook_rec_vidpn_hz (DxgkDdiRecommendFunctionalVidPn prologue)
    # Entry jump replacing 5B `mov qword ptr [rsp+0x18], rbx` (rcx=devExt).
    # Refreshes devExt->vsyncDefaultHz, vsyncMaxHz, and mode tables from reg 85.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_rec_vidpn_hz")
    a.sub_rsp_imm8(0x28)
    a.call("helper_sync_host_hz")
    a.add_rsp_imm8(0x28)
    a.raw(b"\x48\x89\x5c\x24\x18")
    a.jmp(profile.va_rec_vidpn + 5)

    # ------------------------------------------------------------------
    # Hook 10: hook_enum_vidpn_hz (DxgkDdiEnumVidPnCofuncModality prologue)
    # Entry jump replacing 5B `mov qword ptr [rsp+0x18], rbx` (rcx=devExt).
    # Refreshes devExt->vsyncDefaultHz, vsyncMaxHz, and mode tables from reg 85.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_enum_vidpn_hz")
    a.sub_rsp_imm8(0x28)
    a.call("helper_sync_host_hz")
    a.add_rsp_imm8(0x28)
    a.raw(b"\x48\x89\x5c\x24\x18")
    a.jmp(profile.va_enum_vidpn + 5)

    # ------------------------------------------------------------------
    # Hook 12: hook_rec_mon_modes_hz (AddAllModesToMonitorSourceModeSet prologue)
    # Called by DxgkDdiRecommendMonitorModes & DxgkDdiRecommendFunctionalVidPn.
    # Entry jump replacing 5B `mov qword ptr [rsp+0x10], rbx` (rcx=devExt).
    # Refreshes devExt->vsyncDefaultHz, vsyncMaxHz, g_modeTable, g_customModes.
    # ------------------------------------------------------------------
    a.align(16)
    a.label("hook_rec_mon_modes_hz")
    a.sub_rsp_imm8(0x28)
    a.call("helper_sync_host_hz")
    a.add_rsp_imm8(0x28)
    a.raw(b"\x48\x89\x5c\x24\x10")
    a.jmp(profile.va_rec_mon_modes + 5)

    if profile.va_query_adapter_hz is not None:
        # ------------------------------------------------------------------
        # Hook 11: hook_query_adapter_hz (DxgkDdiQueryAdapterInfo live Hz)
        # Replaces 9B `mov eax, [rbx+vsyncDefaultHz]; mov [rdi+0x48], eax`.
        # Updates devExt->vsyncDefaultHz & vsyncMaxHz before filling outbuf.
        # ------------------------------------------------------------------
        a.align(16)
        a.label("hook_query_adapter_hz")
        a.raw(b"\x51\x48\x83\xec\x20")  # push rcx; sub rsp, 0x20
        a.mov_rcx_rbx()
        a.call("helper_sync_host_hz")
        a.add_rsp_imm8(0x20)
        a.raw(b"\x59")  # pop rcx
        a.raw(b"\x8b\x83" + struct.pack("<i", profile.vsync_default_hz_offset))
        a.raw(b"\x89\x47\x48")
        a.ret()

    # Read-only config key string inside .hvsync
    a.align(16)
    a.label("str_cfg_key")
    a.raw(CFG_KEY)

    code_bytes, labels = a.finalize()
    if len(code_bytes) > 0x800:
        raise RuntimeError(f".hvsync code size {len(code_bytes):#x} exceeds 0x800")
    code_sec = code_bytes.ljust(0x800, b"\x00")

    # .hvsdat: [supported=0, wanted=0, irqCount=0, magic="WHSV"]
    data_sec = struct.pack("<IIII", 0, 0, 0, PATCH_MAGIC).ljust(0x200, b"\x00")
    return code_sec, data_sec, labels


# ---------------------------------------------------------------------------
# Pure-stdlib PE32+ parser / checksum / section appender
# ---------------------------------------------------------------------------

def align_up(val: int, alignment: int) -> int:
    return (val + alignment - 1) & ~(alignment - 1)


def compute_pe_checksum(data: bytes, checksum_offset: int) -> int:
    """Exact Windows MapFileAndCheckSum / CheckSumMappedFile algorithm."""
    total = 0
    length = len(data)
    # Sum 16-bit little-endian words, skipping the 4-byte CheckSum field
    mv = memoryview(data)
    limit = length & ~1
    for off in range(0, limit, 2):
        if off == checksum_offset or off == checksum_offset + 2:
            continue
        word = mv[off] | (mv[off + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += mv[length - 1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


class PE64:
    """Minimal zero-dependency PE32+ reader/writer for Windows x64 .sys drivers."""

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
            _timestamp,
            _sym_ptr,
            _sym_cnt,
            self.opt_hdr_size,
            _chars,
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

        self.sections: List[Dict[str, object]] = []
        for i in range(self.num_sections):
            off = self.sec_tbl_off + i * 40
            name_b = bytes(raw[off : off + 8])
            vsize, va, rsize, rptr, _, _, _, _, chars = struct.unpack_from(
                "<IIIIIIHHI", raw, off + 8
            )
            self.sections.append(
                {
                    "name": name_b.rstrip(b"\x00").decode("ascii", errors="replace"),
                    "vsize": vsize,
                    "rva": va,
                    "rsize": rsize,
                    "raw": rptr,
                    "chars": chars,
                }
            )

    def va_to_file_offset(self, va: int) -> int:
        rva = va - self.image_base
        for s in self.sections:
            s_rva = int(s["rva"])
            s_rsize = int(s["rsize"])
            if s_rva <= rva < s_rva + s_rsize:
                return int(s["raw"]) + (rva - s_rva)
        raise ValueError(f"VA {va:#x} (RVA {rva:#x}) not mapped in any section")

    def get_security_dir(self) -> Tuple[int, int]:
        if self.num_data_dirs <= 4:
            return (0, 0)
        off = self.data_dirs_off + 4 * 8
        return struct.unpack_from("<II", self.buf, off)

    def clear_security_dir(self) -> None:
        if self.num_data_dirs > 4:
            off = self.data_dirs_off + 4 * 8
            struct.pack_into("<II", self.buf, off, 0, 0)

    def has_section(self, name: str) -> bool:
        return any(s["name"] == name for s in self.sections)

    def append_section(
        self, name: str, payload: bytes, vsize: int, chars: int
    ) -> Tuple[int, int]:
        """Append a new PE section and return (section_rva, section_raw_offset)."""
        new_hdr_off = self.sec_tbl_off + self.num_sections * 40
        if new_hdr_off + 40 > self.size_of_headers:
            raise RuntimeError(
                f"Insufficient PE header room for section {name}: "
                f"need {new_hdr_off + 40:#x}, SizeOfHeaders={self.size_of_headers:#x}"
            )
        if any(b != 0 for b in self.buf[new_hdr_off : new_hdr_off + 40]):
            raise RuntimeError(f"Non-zero bytes in section header slot at {new_hdr_off:#x}")

        # Align file end to FileAlignment
        if len(self.buf) % self.file_align != 0:
            pad = self.file_align - (len(self.buf) % self.file_align)
            self.buf.extend(b"\x00" * pad)

        raw_ptr = len(self.buf)
        raw_size = align_up(len(payload), self.file_align)
        rva = align_up(self.size_of_image, self.sec_align)

        self.buf.extend(payload.ljust(raw_size, b"\x00"))

        name_b = name.encode("ascii")[:8].ljust(8, b"\x00")
        hdr = name_b + struct.pack(
            "<IIIIIIHHI", vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars
        )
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
            {
                "name": name,
                "vsize": vsize,
                "rva": rva,
                "rsize": raw_size,
                "raw": raw_ptr,
                "chars": chars,
            }
        )
        return rva, raw_ptr

    def update_checksum(self) -> int:
        cs = compute_pe_checksum(bytes(self.buf), self.checksum_off)
        struct.pack_into("<I", self.buf, self.checksum_off, cs)
        self.checksum = cs
        return cs


# ---------------------------------------------------------------------------
# Patch / Inspect / Self-sign workflows
# ---------------------------------------------------------------------------

def inspect_binary(path: Path) -> int:
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    print(f"File    : {path}")
    print(f"Size    : {len(raw)} bytes")
    print(f"SHA-256 : {sha}")

    if sha in PROFILE_BY_SHA256:
        p = PROFILE_BY_SHA256[sha]
        print(f"Status  : SUPPORTED STOCK DRIVER [{p.id}]")
        print(f"Target  : {p.description}")
        return 0

    try:
        pe = PE64(raw)
        if pe.has_section(".hvsync") and pe.has_section(".hvsdat"):
            hvsync = [s for s in pe.sections if s["name"] == ".hvsync"][0]
            hvsdat = [s for s in pe.sections if s["name"] == ".hvsdat"][0]
            magic = struct.unpack_from("<I", raw, int(hvsdat["raw"]) + 0x0C)[0]
            cs_ok = pe.checksum == compute_pe_checksum(raw, pe.checksum_off)
            sec_off, sec_sz = pe.get_security_dir()
            hvs_start = pe.image_base + int(hvsync["rva"])
            hvs_end = hvs_start + int(hvsync["vsize"])
            ftm_status = "unknown"
            live_hz_status = "unknown"
            for p in PROFILES:
                try:
                    foff = pe.va_to_file_offset(p.va_fill_target_mode)
                    if raw[foff] == 0xE9:
                        rel = struct.unpack_from("<i", raw, foff + 1)[0]
                        dst = p.va_fill_target_mode + 5 + rel
                        if hvs_start <= dst < hvs_end:
                            ftm_status = f"FillTargetMode HOOKED [{p.id}]"
                            ev_off = pe.va_to_file_offset(p.va_enum_vidpn)
                            live_hz_status = (
                                "LiveHzSync=ON"
                                if raw[ev_off] == 0xE9
                                else "LiveHzSync=OFF"
                            )
                            break
                    elif raw[foff : foff + 6] == bytes.fromhex("48 89 5c 24 08 55"):
                        ftm_status = f"FillTargetMode stock [{p.id}]"
                except ValueError:
                    continue
            print(
                f"Status  : ALREADY PATCHED (magic={magic:#x}, "
                f"checksum_ok={cs_ok}, signed={sec_sz > 0}, "
                f"{ftm_status}, {live_hz_status})"
            )
            return 0
    except Exception as exc:
        print(f"Status  : UNRECOGNIZED / INVALID PE ({exc})")
        return 2

    print("Status  : UNSUPPORTED vm3dmp.sys build (SHA-256 not in known profiles)")
    print("Known stock SHA-256 profiles:")
    for p in PROFILES:
        print(f"  - {p.id}: {p.sha256} ({p.description})")
    return 1


def patch_driver(
    input_path: Path, output_path: Path, autofit_hz: bool = True
) -> Tuple[DriverProfile, Dict[str, int]]:
    raw = input_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()

    pe = PE64(raw)
    if pe.has_section(".hvsync") or pe.has_section(".hvsdat"):
        raise RuntimeError(
            f"{input_path} already contains .hvsync/.hvsdat sections (already patched)."
        )

    profile = PROFILE_BY_SHA256.get(sha)
    if profile is None:
        known = "\n".join(f"  - {p.id}: {p.sha256}" for p in PROFILES)
        raise RuntimeError(
            f"Unsupported vm3dmp.sys SHA-256: {sha}\nKnown stock profiles:\n{known}"
        )

    if len(raw) != profile.file_size:
        raise RuntimeError(
            f"Unexpected file size {len(raw)} (expected {profile.file_size})"
        )
    if pe.image_base != profile.image_base:
        raise RuntimeError(
            f"Unexpected ImageBase {pe.image_base:#x} (expected {profile.image_base:#x})"
        )

    # Verify original bytes at every patch site BEFORE modifying anything
    active_sites = [
        site
        for site in profile.sites
        if autofit_hz or site.hook_symbol != "hook_fill_target_mode"
    ]
    site_file_offsets: List[Tuple[PatchSite, int]] = []
    for site in active_sites:
        foff = pe.va_to_file_offset(site.va)
        actual = bytes(pe.buf[foff : foff + len(site.expected)])
        if actual != site.expected:
            raise RuntimeError(
                f"Byte mismatch at {site.name} ({site.va:#x}, file {foff:#x}): "
                f"expected {site.expected.hex()}, found {actual.hex()}"
            )
        site_file_offsets.append((site, foff))

    # Strip old Authenticode certificate table (must sit cleanly at end of file)
    sec_off, sec_size = pe.get_security_dir()
    if sec_off != 0 and sec_size != 0:
        if sec_off + sec_size != len(pe.buf):
            raise RuntimeError(
                f"Authenticode table ({sec_off:#x}+{sec_size:#x}) is not at EOF ({len(pe.buf):#x})"
            )
        del pe.buf[sec_off:]
        pe.clear_security_dir()

    # Reserve virtual addresses for .hvsync (RX) and .hvsdat (RW)
    code_rva = align_up(pe.size_of_image, pe.sec_align)
    data_rva = code_rva + align_up(0x800, pe.sec_align)
    code_va = pe.image_base + code_rva
    data_va = pe.image_base + data_rva

    code_sec, data_sec, labels = build_hvsync_sections(
        profile, code_va, data_va, autofit_hz=autofit_hz
    )

    actual_code_rva, code_raw = pe.append_section(
        ".hvsync", code_sec, len(code_sec), SEC_CHARS_RX_NP
    )
    actual_data_rva, data_raw = pe.append_section(
        ".hvsdat", data_sec, len(data_sec), SEC_CHARS_RW_NP
    )
    assert actual_code_rva == code_rva and actual_data_rva == data_rva

    # Apply direct rel32 `call <hook>` / `jmp <hook>` + trailing NOPs at each verified site
    for site, foff in site_file_offsets:
        hook_va = labels[site.hook_symbol]
        disp = hook_va - (site.va + 5)
        opcode = b"\xe9" if site.is_jmp else b"\xe8"
        patch = opcode + struct.pack("<i", disp) + (b"\x90" * site.pad_nops)
        assert len(patch) == len(site.expected), f"Patch length mismatch for {site.name}"
        pe.buf[foff : foff + len(patch)] = patch

    # Recompute and verify PE CheckSum
    new_cs = pe.update_checksum()
    verify_cs = compute_pe_checksum(bytes(pe.buf), pe.checksum_off)
    if new_cs != verify_cs:
        raise RuntimeError(f"PE CheckSum verification failed: {new_cs:#x} != {verify_cs:#x}")

    out_bytes = bytes(pe.buf)
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    tmp_path.write_bytes(out_bytes)
    os.replace(tmp_path, output_path)

    out_sha = hashlib.sha256(out_bytes).hexdigest()
    print(f"[OK] Patched {profile.id} ({profile.description})")
    print(f"     Input   : {input_path} ({len(raw)} B, sha256={sha[:16]}...)")
    print(f"     Output  : {output_path} ({len(out_bytes)} B, sha256={out_sha[:16]}...)")
    print(f"     .hvsync : VA={code_va:#x} RVA={code_rva:#x} Raw={code_raw:#x} Chars={SEC_CHARS_RX_NP:#x}")
    print(f"     .hvsdat : VA={data_va:#x} RVA={data_rva:#x} Raw={data_raw:#x} Chars={SEC_CHARS_RW_NP:#x}")
    print(
        f"     Hooks   : "
        + ", ".join(
            f"{k}={v:#x}"
            for k, v in labels.items()
            if k.startswith("hook_") or k.startswith("helper_")
        )
    )
    print(f"     Autofit : {'HOOKED' if autofit_hz else 'disabled'} (FillTargetMode)")
    print(f"     CheckSum: {new_cs:#x} (verified)")
    return profile, labels


def self_sign_driver(
    driver_path: Path, cert_dir: Path, hash_alg: str = "sha256"
) -> Tuple[Path, Path]:
    """Generate/reuse a local self-signed Code Signing cert and Authenticode-sign the driver."""
    openssl = shutil.which("openssl")
    osslsigncode = shutil.which("osslsigncode")
    if not openssl or not osslsigncode:
        raise RuntimeError(
            "Self-signing on macOS/Linux requires `openssl` and `osslsigncode` on PATH "
            "(e.g. `brew install openssl osslsigncode`). On Windows, sign with PowerShell "
            "`New-SelfSignedCertificate -Type CodeSigningCert` + `Set-AuthenticodeSignature`."
        )

    cert_dir.mkdir(parents=True, exist_ok=True)
    key_path = cert_dir / "vm3dmp-hwvsync-test.key"
    cer_path = cert_dir / "vm3dmp-hwvsync-test.cer"
    pfx_path = cert_dir / "vm3dmp-hwvsync-test.pfx"
    cnf_path = cert_dir / "vm3dmp-hwvsync-test.cnf"

    if not (key_path.exists() and cer_path.exists() and pfx_path.exists()):
        cnf_path.write_text(
            "[req]\n"
            "distinguished_name = dn\n"
            "x509_extensions = v3_codesign\n"
            "prompt = no\n"
            "[dn]\n"
            "CN = VirtualIntelMac VM3DMP HW-VSync Test\n"
            "O = VirtualIntelMac Local Test Signing\n"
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
        # Use -legacy-compatible PBE so osslsigncode + Windows CertUtil both read it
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
            "-n", "VMware SVGA 3D WDDM Miniport (HW-VSync)",
            "-in", str(driver_path),
            "-out", str(signed_tmp),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    os.replace(signed_tmp, driver_path)
    print(f"[OK] Authenticode-signed ({hash_alg}): {driver_path}")
    print(f"     Install test root cert inside guest (Admin CMD):")
    print(f"       certutil -addstore Root {cer_path.name}")
    print(f"       certutil -addstore TrustedPublisher {cer_path.name}")
    print(f"       bcdedit /set testsigning on")
    return cer_path, pfx_path


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Patch VMware vm3dmp.sys for true Host CVDisplayLink Hardware-IRQ VSync (SVGA IRQ 0x100)."
    )
    ap.add_argument("input", type=Path, help="Path to stock vm3dmp.sys")
    ap.add_argument(
        "-o", "--output", type=Path, default=None,
        help="Output patched .sys path (default: <input>.hwvsync.sys)",
    )
    ap.add_argument(
        "--check", action="store_true",
        help="Inspect input binary and exit without modifying anything",
    )
    ap.add_argument(
        "--self-sign-dir", type=Path, default=None,
        help="Generate/reuse a self-signed test cert in this dir and Authenticode-sign output via osslsigncode",
    )
    ap.add_argument(
        "--sign-hash", choices=("sha256", "sha1"), default="sha256",
        help="Authenticode digest algorithm for --self-sign-dir (default: sha256; use sha1 for unpatched Win7 RTM)",
    )
    ap.add_argument(
        "--no-autofit-hz", action="store_true",
        help="Disable FillTargetMode Autofit dynamic 60->high-Hz upgrade hook",
    )
    args = ap.parse_args(argv)

    if not args.input.is_file():
        print(f"ERROR: input file not found: {args.input}", file=sys.stderr)
        return 2

    if args.check:
        return inspect_binary(args.input)

    out_path = args.output
    if out_path is None:
        out_path = args.input.with_name(args.input.stem + ".hwvsync" + args.input.suffix)

    try:
        patch_driver(args.input, out_path, autofit_hz=not args.no_autofit_hz)
        if args.self_sign_dir is not None:
            self_sign_driver(out_path, args.self_sign_dir, hash_alg=args.sign_hash)
        else:
            print()
            print("Next steps to test-sign and install on Windows x64:")
            print("  1. Re-run with `--self-sign-dir ./testcert` (requires openssl + osslsigncode),")
            print("     OR sign inside Windows PowerShell (Admin):")
            print('       $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=VM3DMP HW-VSync Test" -CertStoreLocation Cert:\\LocalMachine\\My')
            print('       Export-Certificate -Cert $c -FilePath C:\\vm3dmp-test.cer')
            print('       Import-Certificate -FilePath C:\\vm3dmp-test.cer -CertStoreLocation Cert:\\LocalMachine\\Root')
            print('       Import-Certificate -FilePath C:\\vm3dmp-test.cer -CertStoreLocation Cert:\\LocalMachine\\TrustedPublisher')
            print('       Set-AuthenticodeSignature -FilePath C:\\vm3dmp.hwvsync.sys -Certificate $c')
            print("  2. Enable test signing: `bcdedit /set testsigning on`")
            print("  3. Replace the active `Services\\vm3dmp` ImagePath target (rename running .sys to .orig first):")
            print("       - Win10/11/Server 2022: C:\\Windows\\System32\\DriverStore\\FileRepository\\vm3d.inf_*\\vm3dmp.sys")
            print("       - Win7/8/8.1          : C:\\Windows\\System32\\drivers\\vm3dmp.sys")
            print("  4. Reboot the guest.")
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
